// perftest benchmarks regexped WASM against the regex crate and prints a summary table.
//
// Run from the perftest/ directory:
//
//	cd perftest && make run
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/benchshim"
	"github.com/qrdl/regexped/internal/searchblock"
	"github.com/qrdl/regexped/internal/utils"
)

// --------------------------------------------------------------------------
// Test case definitions

type matchMode int

const (
	anchored matchMode = iota
	find
	anchoredGroups // OnePass: (ptr, len, out_ptr) → i32
)

type testCase struct {
	name    string
	pattern string
	mode    matchMode
	inputs  []namedInput
}

type namedInput struct {
	label string
	value string
}

var tests = []testCase{
	{
		name:    "email",
		pattern: `[a-zA-Z0-9_%+\-]+(?:\.[a-zA-Z0-9_%+\-]+)*@[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z][a-zA-Z]+`,
		mode:    anchored,
		inputs: []namedInput{
			{"match", "user@example.com"},
			{"match-complex", "user.name+tag@sub.domain.org"},
			{"no-match", "not-an-email"},
		},
	},
	{
		name:    "url-ipv4",
		pattern: `[Hh][Tt][Tt][Pp][Ss]?://(?:[a-zA-Z0-9._~!$&'()*+,;=:-]+@)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)(?::(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:[/?#][/a-zA-Z0-9._~!$&'()*+,;=:@%?#-]*)?`,
		mode:    anchored,
		inputs: []namedInput{
			{"ipv4-short", "https://192.168.1.1:8080/path/to/resource?q=1&r=2#section"},
			{"ipv4-auth", "https://user:pass@sub.example.com:8443/path/to/resource?q=1&r=2#section"},
			{"ipv4-long", "https://user:password@sub.domain.example.com:8443/path/to/some/resource/page.html?param1=value1&param2=value2&param3=value3#section-anchor"},
			{"no-match", "not-a-url"},
		},
	},
	{
		name:    "url-ipv6",
		pattern: `[Hh][Tt][Tt][Pp][Ss]?://(?:[a-zA-Z0-9._~!$&'()*+,;=:-]+@)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|\[(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|:(?::[0-9a-fA-F]{1,4}){1,7}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|::)\]|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)(?::(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-9][0-9]{3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:[/?#][/a-zA-Z0-9._~!$&'()*+,;=:@%?#-]*)?`,
		mode:    anchored,
		inputs: []namedInput{
			{"ipv6-auth", "https://user:pass@[2001:db8:85a3::8a2e:370:7334]:8443/path/to/resource?q=1#section"},
			{"ipv6-short", "https://[::1]/path"},
			{"ipv6-long", "https://user:password@sub.domain.example.com:8443/path/to/some/resource/page.html?param1=value1&param2=value2&param3=value3#section-anchor"},
			{"no-match", "not-a-url"},
		},
	},
	// ── Secret detection ─────────────────────────────────────────────────────
	// All three patterns have a well-defined literal prefix; find mode scans a
	// ~10 KB config file. These cases establish a baseline before literal-prefix
	// optimisation is implemented.
	{
		// JWT: prefix "eyJ" (base64url of '{"'). 'e' is very common in config
		// files, so the DFA restarts frequently — ideal for prefix optimisation.
		name:    "secrets-jwt",
		pattern: `eyJ[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
			{"with-secret ~10KB", secretBaseInput(
				"export AUTH_TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
					"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
					"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")},
		},
	},
	{
		// GitHub PAT: prefix "ghp_". 'g' is moderately common.
		name:    "secrets-github",
		pattern: `ghp_[A-Za-z0-9]{36}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
			{"with-secret ~10KB", secretBaseInput("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab")},
		},
	},
	{
		// AWS access key: prefix "AKIA". 'A' is common (API, AWS, APP variables).
		name:    "secrets-aws",
		pattern: `AKIA[A-Z0-9]{16}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
			{"with-secret ~10KB", secretBaseInput("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")},
		},
	},
	{
		// Combined: single DFA covering all three secret types.
		// Fast-skip uses union first-byte set {e, g, A} — skips all other bytes.
		name:    "secrets-combined",
		pattern: `eyJ[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+|ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
			{"JWT ~10KB", secretBaseInput("export AUTH_TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")},
			{"GitHub ~10KB", secretBaseInput("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab")},
			{"AWS ~10KB", secretBaseInput("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")},
		},
	},
	{
		// Combined secrets in a large 100KB file — realistic log/config scanning scenario.
		// Contains multiple secret occurrences spread throughout the file.
		name:    "secrets-combined-100kb",
		pattern: `eyJ[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+|ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret 100KB", secretLargeInput(nil)},
			{"3 secrets 100KB", secretLargeInput([]string{
				"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
				"ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab",
				"export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
			})},
		},
	},
	{
		// Same 3-way secret-detection shape as secrets-combined, but the
		// JWT branch is replaced with a Stripe-style key using an explicit
		// {N,M} range on a SINGLE <literal><class> segment. This is the
		// shape analyseLitChainAltRange actually accepts (branches must be
		// exactly [literal, repeat(class)] or the 3-element mixed-
		// prefix shape) — secrets-combined's JWT branch is a multi-segment
		// chain (literal, class+, literal ".", class+, literal ".", class+)
		// that analyseLitChainAltRange rejects outright (only 2- or
		// 3-element branches allowed), so that pattern actually falls
		// through to analyseLitChainAltLenient instead. This case exists
		// to exercise buildLitChainAltRangeFindBody specifically (confirmed
		// via compile-time instrumentation: secrets-combined never reaches
		// it, so it was otherwise untested by any perftest/re2test case).
		name:    "secrets-combined-range",
		pattern: `ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}|sk_live_[a-zA-Z0-9]{20,40}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
			{"GitHub ~10KB", secretBaseInput("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab")},
			{"AWS ~10KB", secretBaseInput("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")},
			{"Stripe ~10KB", secretBaseInput("export STRIPE_KEY=sk_live_aBcD1234EfGh5678IjKl90mN")},
		},
	},
	{
		// TEMP probe (not yet decided as permanent): same all-bounded,
		// no-unbounded-branch shape as secrets-combined-range, but with
		// rare control-byte literal prefixes instead of common 'g'/'A'/'s' —
		// isolates whether DFA-vs-lit-chain-alt routing depends on
		// first-byte density or on branch composition (all-bounded vs
		// has-an-unbounded-branch).
		name:    "probe-sparse-allbounded",
		pattern: "\x01[A-Za-z0-9]{36}|\x02[A-Z0-9]{16}|\x03[a-zA-Z0-9]{20,40}",
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
		},
	},
	{
		// TEMP probe: sparse first bytes AND an unbounded branch (mirrors
		// secrets-combined's composition but with rare literal prefixes) —
		// isolates whether "has an unbounded branch" alone predicts a DFA
		// win regardless of density, completing the 2x2.
		name:    "probe-sparse-hasunbounded",
		pattern: "\x01" + `[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+\.[A-Za-z0-9+/\-_]+|` + "\x02" + `[A-Za-z0-9]{36}|` + "\x03" + `[A-Z0-9]{16}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret ~10KB", secretBaseInput("")},
		},
	},
	{
		// 100KB counterpart of secrets-combined-range, mirroring
		// secrets-combined-100kb.
		name:    "secrets-combined-range-100kb",
		pattern: `ghp_[A-Za-z0-9]{36}|AKIA[A-Z0-9]{16}|sk_live_[a-zA-Z0-9]{20,40}`,
		mode:    find,
		inputs: []namedInput{
			{"no-secret 100KB", secretLargeInput(nil)},
			{"3 secrets 100KB", secretLargeInput([]string{
				"ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab",
				"export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
				"export STRIPE_KEY=sk_live_aBcD1234EfGh5678IjKl90mN",
			})},
		},
	},
	{
		// URL find in prose — benchmarks non-prefix mandatory literal extraction.
		// First-byte set [a-zA-Z] matches ~20% of bytes in typical text, but
		// "://" is very rare. This is the ideal pattern for mandatory-literal
		// optimisation: noisy prefix, highly selective interior literal.
		name:    "url-find-100kb",
		pattern: `[a-zA-Z]{2,8}://[^\s]+`,
		mode:    find,
		inputs: []namedInput{
			{"no-url 100KB", urlProseInput(nil)},
			{"5 urls 100KB", urlProseInput([]string{
				"https://example.com/path/to/page?q=hello&lang=en",
				"http://api.internal/v2/users/42/profile",
				"ftp://files.example.org/pub/release-2.3.tar.gz",
				"https://cdn.example.net/static/js/bundle.min.js?v=8a3f1b",
				"https://auth.example.com/oauth2/token?grant_type=client_credentials",
			})},
		},
	},
	{
		// URL parsing with named capture groups — benchmarks OnePass engine
		// against regex crate's capture group extraction.
		// Credentials omitted: [^@]+ and [^/:+] overlap making it non-one-pass.
		name: "url-parse",
		pattern: `(?<scheme>https?)://(?<host>[^/:?#]+)` +
			`(?::(?<port>[0-9]+))?(?<path>/[^?#]*)?` +
			`(?:\?(?<query>[^#]*))?(?:#(?<fragment>.*))?`,
		mode: anchoredGroups,
		inputs: []namedInput{
			{"full URL", "https://example.com:8080/path/to/page?q=1&r=2#section"},
			{"simple URL", "https://example.com/path"},
			{"no-match", "not-a-url"},
		},
	},
	{
		// Non-anchored groups: find URLs anywhere in 10KB prose and capture host.
		// This exercises the wrapper's internal find_internal scan over a large buffer.
		name:    "url-domains-10k",
		pattern: `https?://(?<host>[^/:?#\s]+)`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"no-url 10KB", urlProseInputSmall(nil)},
			{"5 urls 10KB", urlProseInputSmall([]string{
				"https://example.com",
				"https://api.github.com/repos",
				"https://storage.googleapis.com/bucket",
				"https://cdn.cloudflare.net/assets",
				"https://docs.anthropic.com/api",
			})},
		},
	},
	{
		// Email domain filter — non-anchored find with alternating literal "@foo.com"|"@bar.com".
		// Baseline for the literal-anchored matching non-anchored optimisation.
		// The literal alternation (foo|bar) sits at a bounded interior offset;
		// currently the firstByteFlags scan fires on every alphabetic character.
		name:    "email-domain-find",
		pattern: `[a-zA-Z0-9_%+\-]+(?:\.[a-zA-Z0-9_%+\-]+)*@(foo|bar)\.com`,
		mode:    find,
		inputs: []namedInput{
			{"no-match 10KB", emailDomainInput(nil)},
			{"5 matches 10KB", emailDomainInput([]string{
				"alice@foo.com",
				"bob.smith@bar.com",
				"carol@foo.com",
				"dave.r@bar.com",
				"eve@foo.com",
			})},
		},
	},
	{
		name:    "sql-inject",
		pattern: `'\s*(?:OR|AND)\s+[0-9]+\s*=\s*[0-9]+|UNION\s+(?:ALL\s+)?SELECT|'\s*;\s*(?:DROP|TRUNCATE)\s+TABLE`,
		mode:    find,
		inputs: []namedInput{
			{"no-inject ~1KB", sqlCleanInput()},
			{"injected ~1KB", sqlInjectInput()},
		},
	},
	{
		// CSV row parsing with 3 capture groups — benchmarks non-anchored Backtracking engine.
		// Fields can be unquoted or double-quoted (RFC 4180); quoted fields may contain commas
		// and doubled quotes (""). The alternation "..."|[^,\n]* is non-OnePass (overlapping
		// first-char sets), so the Backtracking engine is used automatically.
		// Input is a 16-line CSV file; groups_func scans for each row and extracts 3 columns.
		name:    "csv-parse",
		pattern: `((?:"(?:[^"]|"")*"|[^,\n]*)),((?:"(?:[^"]|"")*"|[^,\n]*)),((?:"(?:[^"]|"")*"|[^,\n]*))`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"16-line CSV", csvInput()},
		},
	},
	{
		// Comment extraction from source code — benchmarks per-state SIMD in DFA inner loop.
		// Two self-loop states qualify (255/256 bytes each):
		//   - inside // comment: [^\n]+ self-loops until newline
		//   - inside /* */ comment body: everything except '*' self-loops
		// Block comments can be hundreds of bytes long, making long self-loop runs likely.
		// (?s) enables DOTALL so /* */ spans newlines correctly.
		name:    "comments-100kb",
		pattern: `//[^\n]+|/\*(?s:.*?)\*/`,
		mode:    find,
		inputs: []namedInput{
			{"no-comments 100KB", sourceCodeInput(nil, nil)},
			{"comments 100KB", sourceCodeInput(
				[]string{"// initialise connection pool", "// retry with exponential backoff", "// validate request parameters"},
				[]string{"/*\n * Copyright 2026 Example Corp.\n * Licensed under the Apache License, Version 2.0.\n */",
					"/* TODO: replace with proper error handling once the new\n   error framework is merged into main branch */"},
			)},
		},
	},
	// ── Backtracking engine benchmark ────────────────────────────────────────
	// .* before (ERROR|WARNING|FATAL) makes this non-OnePass: the .* loop and
	// the keyword alternation share overlapping first-character sets.
	// The Backtracking engine is used automatically as a fallback.
	// (?m:^...multiline...$) makes ^ and $ match at line boundaries so the
	// non-anchored groups wrapper scans a multi-line log and extracts one
	// match per ERROR/WARNING/FATAL line.
	{
		name:    "log-capture",
		pattern: `(?m:^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}) .*(ERROR|WARNING|FATAL): (.+)$)`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"few matches", logInput(true)},
			{"no matches", logInput(false)},
		},
	},
	{
		// HTML tag extraction — benchmarks the Backtracking fallback body's
		// memo overhead. The outer *? loop body (\s*(attr)?(="val")?) can match
		// zero bytes — a zero-width cycle — so every BT capture call is answered
		// by the memoised fallback, which places its run-time memo per call.
		// Each '<' in the input triggers one such call, including closing tags
		// that fail immediately (the '/' is not \w).
		// "bare-tags": 18 '<' positions, 0 lazy iterations per matching tag.
		// "attr-tags": same '<' count; each opening tag requires multiple lazy
		// iterations to step past attributes, adding BT work atop zeroing overhead.
		name:    "html-tags",
		pattern: `<(?<tag>\w+)(?:\s*(?<attr>\w+)?(?:="(?<val>[^"]*)")?)*?>`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"bare-tags", htmlTagInput(false)},
			{"attr-tags", htmlTagInput(true)},
		},
	},
	// ── BT find-mode baselines ────────────────────────────────────────────────
	// NOTE: These cases do NOT exercise the BT find code path.  Despite having
	// Backtracking capture engines, both patterns have compact LeftmostFirst DFAs
	// (25 and 27 states respectively), so their find bodies use DFA find.  The BT
	// find path (dfaTooLarge=true) requires the LF DFA to exceed 1024 states,
	// which almost never happens because LeftmostFirst construction is inherently
	// compact.  These cases are kept as performance baselines for the BT capture
	// engine on log-structured input.
	{
		// BT capture baseline on a 100KB log file.  The LF DFA (25 states) handles
		// the find phase; the BT engine handles the capture phase.  Groups_func
		// scans the log and captures worker/id/severity/message for each event line.
		name:    "bt-find-mand-lit",
		pattern: `(\w+)\[(\d+)\] .*(ERROR|FAILURE|CRASH): (.+)`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"no events 100KB", largeLogInput(nil)},
			{"5 events 100KB", largeLogInput([]string{
				"2026-03-22T14:30:01 worker[12] info: connect attempt 3, ERROR: connection refused: CRASH: code=1",
				"2026-03-22T14:30:15 worker[7] info: query timed out, FAILURE: deadline exceeded after 30s",
				"2026-03-22T14:30:28 worker[3] info: task aborted, ERROR: out of memory allocating 512MB",
				"2026-03-22T14:30:42 worker[19] info: upstream unreachable, CRASH: signal 11 received",
				"2026-03-22T14:30:57 worker[5] info: retry limit reached, FAILURE: giving up after 5 attempts",
			})},
		},
	},
	{
		// BT capture baseline on a 100KB log file.  The LF DFA (27 states) handles
		// the find phase; the BT engine handles the capture phase.  The pattern
		// starts with one of three keywords (E/F/W first bytes); groups_func scans
		// and captures severity/component/elapsed for each event line.
		name:    "bt-find-prefix",
		pattern: `(ERROR|FAILURE|WARNING): (\w+) .+ (\d+)ms`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"no events 100KB", largeLogInput(nil)},
			{"5 events 100KB", largeLogInput([]string{
				"ERROR: worker[12] connection refused after retry, elapsed 3000ms",
				"FAILURE: worker[7] query deadline exceeded, total wait 15000ms",
				"WARNING: worker[3] memory pressure detected, threshold 85%, check 500ms",
				"ERROR: worker[19] upstream timeout, attempted 3 retries over 9000ms",
				"FAILURE: worker[5] task aborted, cleanup finished in 250ms",
			})},
		},
	},

	// ── Compatibility baseline coverage ───────────────────────────────────────
	// These four patterns extend the baseline corpus to cover engine paths that
	// pattern grouping touches.

	{
		// 0.1: word-boundary pattern.
		// \bERROR\b exercises the doubled DFA state space caused by the
		// prevWasWord context bit (CLAUDE.md "Word Boundaries in DFA").
		// BFS relabelling of DFA states touches this state-numbering path.
		name:    "word-boundary",
		pattern: `\bERROR\b`,
		mode:    find,
		inputs: []namedInput{
			{"no-error 100KB", largeLogInput(nil)},
			{"5 errors 100KB", largeLogInput([]string{
				"2026-03-22T14:05:02 db.pool[3] ERROR: connection refused after 3 retries",
				"2026-03-22T14:05:08 app[1] ERROR: panic in handler: index out of range",
				"2026-03-22T14:05:12 service[1] ERROR: unable to acquire lock on table users",
				"2026-03-22T14:05:20 cache[2] ERROR: eviction policy enforcement failed",
				"2026-03-22T14:05:35 worker[5] ERROR: job 7f3a exceeded deadline of 30s",
			})},
		},
	},
	{
		// 0.2: scalar firstByteFlags fallback pattern.
		// [a-zA-Z_] has 53 distinct first bytes (> 16 threshold in prefix_scan.go:217),
		// forcing the 256-byte scalar flag-table path instead of Teddy or multi-eq SIMD.
		// No mandatory literal — the full first-byte filter is exercised each scan.
		name:    "identifier-scan",
		pattern: `[a-zA-Z_][a-zA-Z0-9_]{7,}`,
		mode:    find,
		inputs: []namedInput{
			{"source 100KB", sourceCodeInput(nil, nil)},
		},
	},
	{
		// 0.3: high-register TDFA pattern — 10 named capture groups.
		// Uses narrow character classes (\d, [A-Z], [a-z]) so getFirstRuneSet
		// can prove each quantifier-loop alternation is deterministic → TDFA.
		// Stresses register allocation (20 register slots) and tag-op emission.
		name:    "log-fields-10g",
		pattern: `(?<y>\d+)-(?<mo>\d+)-(?<d>\d+) (?<H>\d+):(?<mi>\d+):(?<s>\d+) (?<lv>[A-Z]+) (?<comp>[a-z]+) (?<msg>[a-z]+) (?<dur>\d+)`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"match", "2026-01-15 14:30:00 INFO worker completed 350"},
			{"no-match", strings.Repeat("not-a-log-line ", 20)},
		},
	},
	{
		// 0.4: TDFA → Backtracking fallback pattern.
		// 17 deeply nested capture groups create 34 tag slots, exceeding
		// MaxTDFARegs=32, so selectBestEngine falls back to Backtracking.
		// Verified: SelectEngine returns Backtracking with default options,
		// TDFA with MaxTDFARegs=100 (confirming the cause is register count).
		name:    "deep-captures",
		pattern: `(?<l1>(?<l2>(?<l3>(?<l4>(?<l5>(?<l6>(?<l7>(?<l8>(?<l9>(?<l10>(?<l11>(?<l12>(?<l13>(?<l14>(?<l15>(?<l16>(?<l17>.+)))))))))))))))))`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"short match", "hello world"},
			{"long match", strings.Repeat("abcdefghij", 100)},
		},
	},
	{
		// an earlier task population: quantifier-loop class whose terminator
		// overlaps the class itself. hasAmbiguousCaptures flags the loop's
		// InstAlt as ambiguous (continue-vs-exit can't be resolved by
		// first-byte lookahead alone) and routes this to Backtracking today,
		// even though an earlier measurement made forced-TDFA faster on this exact
		// shape (68.07 vs 114.12 fuel/byte, -40%). This case exists to
		// measure that population at scale if/when the gate is narrowed —
		// not to demonstrate a win yet.
		name:    "overlap-terminator-groups",
		pattern: `X([a-zA-Z]+)Y`,
		mode:    anchoredGroups,
		inputs: []namedInput{
			{"match", "X" + strings.Repeat("aB", 500) + "Y"},
			{"no-match missing terminator", "X" + strings.Repeat("aB", 500)},
		},
	},

	// ── LikelyNoMatch / dominant bulk-skip coverage on 100 KB workloads ─────────────────────────────
	// These three patterns surface the wins (or absence thereof) of recent
	// shipping work on a realistic-scale perftest.
	{
		// Amplifier for the multi-byte-exit bulk skip: mid-accept dominant body with a multi-byte exit
		// set. Pattern matches URLs delimited by whitespace, comma, or
		// semicolon. Body `[^\s,;]+` is mid-accept (every byte while in
		// it is a valid match end) and has 8-byte exit set
		// (\t\n\v\f\r space , ;) → triggers the Shufti-style nibble-
		// table SIMD bulk-skip in `emitDominantBulkSkip`. Without it the
		// body would scan byte-by-byte at DFA per-byte cost.
		name:    "phase5-url-find-100kb",
		pattern: `http://[^\s,;]+`,
		mode:    find,
		inputs: []namedInput{
			{"5 urls 100KB", urlProseInput([]string{
				"http://example.com/path/to/page?q=hello&lang=en",
				"http://api.internal/v2/users/42/profile/settings",
				"http://cdn.example.net/static/js/bundle.min.js?v=8a3f1b",
				"http://auth.example.com/oauth2/token?grant_type=client_credentials&scope=read",
				"http://logs.internal.example.org/api/v1/query?start=now-1h&limit=1000&format=json",
			})},
			{"no-url 100KB", urlProseInput(nil)},
		},
	},
	{
		// Shufti 9..16 first-byte-set amplifier.
		// Pattern's first-byte set is `[0-9a-f]` (exactly 16
		// chars) — before Shufti, the prefix scan emitted 4*16=64 multi-
		// eq SIMD ops per chunk; Shufti reduces to ~17 ops/chunk. On 100KB
		// log-like input with sparse hex strings, this exercises both the
		// scan throughput and verifier path.
		name:    "shufti-hex-find-100kb",
		pattern: `[0-9a-f]{32,}`,
		mode:    find,
		inputs: []namedInput{
			{"5 hashes 100KB", hexHashInput([]string{
				"a3f7c8b9d2e4501f6a8b9c0d1e2f3456789abcdef0123456789abcdef0123456",
				"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
				"01234567890abcdef01234567890abcdef01234567890abcdef0123456789ab",
				"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
				"abc123def456789012345678901234567890abcdef01234567890abcdef0123",
			})},
			{"no-hash 100KB", hexHashInput(nil)},
		},
	},
	{
		// Density-heuristic-NEGATIVE case: `[A-Z]` is 26 chars and each
		// uppercase letter is rarity class 2 → rarity sum = 52 ≥ threshold
		// 40, so the density heuristic keeps this on scalar (correctly:
		// uppercase is sparse enough in prose that scalar's per-byte
		// early-exit beats Shufti's fixed per-chunk SIMD cost). Pattern
		// kept as a regression guard: if the heuristic later flips this
		// to Shufti, expect ~no-change or modest regression.
		name:    "shufti-upper-find-100kb",
		pattern: `[A-Z]{8,}`,
		mode:    find,
		inputs: []namedInput{
			{"5 runs 100KB", uppercaseRunInput([]string{
				"HELLOWORLD",
				"FOOBARBAZQUX",
				"SOMECONSTANTNAME",
				"ANOTHER_LONG_RUN",
				"YETMOREUPPERCASE",
			})},
			{"no-runs 100KB", uppercaseRunInput(nil)},
		},
	},
	{
		// Density-heuristic-POSITIVE case (shipped
		// 2026-06-17): `[\x00-\x1f]` is 32 chars, all control
		// bytes, every byte rarity class 0 → sum = 0 < threshold 40 →
		// Shufti emitted. Scalar would scan every byte (no early exit
		// since prose has zero control bytes); Shufti's 4-half nibble
		// lookup at 16 bytes/chunk should crush it. This is the canonical
		// "narrow-but-large first-byte set" the density-heuristic was
		// designed to surface.
		name:    "shufti-ctrl-find-100kb",
		pattern: `[\x00-\x1f]{4,}`,
		mode:    find,
		inputs: []namedInput{
			{"5 runs 100KB", controlByteRunInput([]string{
				"\x01\x02\x03\x04\x05",
				"\x10\x11\x12\x13\x14",
				"\x07\x08\x0b\x0c\x0e",
				"\x06\x09\x0a\x0d\x0f",
				"\x00\x01\x02\x03\x04",
			})},
			{"no-runs 100KB", controlByteRunInput(nil)},
		},
	},
}

// secretBaseInput returns a ~10KB environment/config file with many 'e', 'g', 'A'
// characters (common prefix chars for JWT, GitHub, AWS patterns) but no secrets.
// insertAt controls where the secret is spliced in (use -1 for no secret).
// unicodeTests replace tests under -unicode: patterns a Unicode-mode compile
// is for — letter classes, scripts, non-ASCII literals, codepoint `.`, folding
// across Unicode — over mixed-script text, against the regex crate, whose
// classes are Unicode by default as these are. A byte-mode run cannot compile
// them, which is why they are a table of their own and not rows of tests.
var unicodeTests = []testCase{
	{name: "u-letters", pattern: `\pL+`, mode: find, inputs: []namedInput{
		{"mixed ~10KB", unicodeText(10<<10, "")},
		{"no-letter ~10KB", strings.Repeat("0123456789 ,.;:!?-+ ", 512)},
	}},
	{name: "u-cyrillic-word", pattern: `\p{Cyrillic}{4,}`, mode: find, inputs: []namedInput{
		{"mixed ~10KB", unicodeText(10<<10, "")},
	}},
	{name: "u-intl-email", pattern: `[\pL\pN._%+-]+@[\pL\pN-]+\.\pL{2,}`, mode: find, inputs: []namedInput{
		{"no-email ~10KB", unicodeText(10<<10, "")},
		{"with-email ~10KB", unicodeText(10<<10, " пользователь@пример.рф ")},
	}},
	{name: "u-literal", pattern: `привет\s+\pL+`, mode: find, inputs: []namedInput{
		{"absent ~10KB", unicodeText(10<<10, "")},
		{"present ~10KB", unicodeText(10<<10, " привет мир ")},
	}},
	{name: "u-fold", pattern: `(?i)straße|ΣΟΦΙΑ`, mode: find, inputs: []namedInput{
		{"absent ~10KB", unicodeText(10<<10, "")},
		{"present ~10KB", unicodeText(10<<10, " STRASSE Straße σοφια ")},
	}},
	{name: "u-dot-count", pattern: `x.{3}y`, mode: find, inputs: []namedInput{
		{"mixed ~10KB", unicodeText(10<<10, " xé日😀y ")},
	}},
	{name: "u-greek-anchored", pattern: `\p{Greek}+(?:\s\p{Greek}+)*`, mode: anchored, inputs: []namedInput{
		{"match", "Ωμέγα αλφα βήτα γάμμα δέλτα"},
		{"no-match", "Grüße aus Köln"},
	}},
	{name: "u-groups", pattern: `(\pL+)\s(\pN+)`, mode: anchoredGroups, inputs: []namedInput{
		{"match", "Straße 42"},
		{"no-match", "42 Straße"},
		{"long match", strings.Repeat("Straße", 50) + " 42"},
	}},
	{name: "u-tag-groups", pattern: `<([^>]+)>`, mode: anchoredGroups, inputs: []namedInput{
		{"match", "<" + unicodeText(300, "") + ">"},
	}},
	{name: "u-field-groups", pattern: `([^,]+),`, mode: anchoredGroups, inputs: []namedInput{
		{"match", strings.ReplaceAll(unicodeText(300, ""), ",", ";") + ","},
	}},
	{name: "u-email-groups", pattern: `(\pL+)@(\pL+)`, mode: anchoredGroups, inputs: []namedInput{
		{"match", "пользователь@пример"},
	}},
	{name: "u-dot-groups", pattern: `(.+)=(.+)`, mode: anchoredGroups, inputs: []namedInput{
		{"match", "название=значение"},
		{"long match", strings.Repeat("ключ", 40) + "=" + strings.Repeat("значение", 20)},
	}},
}

// unicodeText is n bytes of mixed-script prose, with needle once in the
// middle when it is not empty.
func unicodeText(n int, needle string) string {
	const block = "Grüße aus Köln, здравствуй мир! 東京タワー abc x 12 Ωμέγα. Gassen und Plätze; " +
		"съешь же ещё этих мягких французских булок, да выпей чаю. 日本語のテキスト 2024年. "
	var b strings.Builder
	for b.Len() < n/2 {
		b.WriteString(block)
	}
	b.WriteString(needle)
	for b.Len() < n {
		b.WriteString(block)
	}
	return b.String()
}

func secretBaseInput(secret string) string {
	// Realistic env file block — high density of 'e', 'g', 'A' characters.
	const block = `# Application Configuration
export APP_ENV=production
export DATABASE_URL=postgres://appuser:secure_password@db.example.com:5432/appdb
export REDIS_URL=redis://cache.example.com:6379/0
export EMAIL_HOST=smtp.example.com
export EMAIL_FROM=noreply@example.com
export ENABLE_METRICS=true
export METRICS_ENDPOINT=http://metrics.example.com:9090/metrics
export LOG_LEVEL=error
export LOG_FORMAT=json
export API_BASE_URL=https://api.example.com/v2
export API_TIMEOUT=30000
export MAX_CONNECTIONS=100
export ENABLE_CACHE=true
export CACHE_TTL=3600
export SESSION_SECRET=change_me_in_production
export GITHUB_ORG=example-org
export GITHUB_REPO=example-repo
export AWS_REGION=us-east-1
export AWS_S3_BUCKET=example-data-bucket
export ENCRYPTION_KEY=replace_with_actual_key
`
	base := strings.Repeat(block, 14) // ~10 KB
	if secret == "" {
		return base
	}
	mid := len(base) / 2
	return base[:mid] + secret + "\n" + base[mid:]
}

// secretLargeInput returns a ~100KB environment/config file. If secrets is non-nil,
// they are spread evenly throughout the file.
func secretLargeInput(secrets []string) string {
	const block = `# Application Configuration
export APP_ENV=production
export DATABASE_URL=postgres://appuser:secure_password@db.example.com:5432/appdb
export REDIS_URL=redis://cache.example.com:6379/0
export EMAIL_HOST=smtp.example.com
export EMAIL_FROM=noreply@example.com
export ENABLE_METRICS=true
export METRICS_ENDPOINT=http://metrics.example.com:9090/metrics
export LOG_LEVEL=error
export LOG_FORMAT=json
export API_BASE_URL=https://api.example.com/v2
export API_TIMEOUT=30000
export MAX_CONNECTIONS=100
export ENABLE_CACHE=true
export CACHE_TTL=3600
export SESSION_SECRET=change_me_in_production
export GITHUB_ORG=example-org
export GITHUB_REPO=example-repo
export AWS_REGION=us-east-1
export AWS_S3_BUCKET=example-data-bucket
export ENCRYPTION_KEY=replace_with_actual_key
`
	// ~100KB: block is ~450 bytes, repeat ~230 times
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)

	if len(secrets) == 0 {
		return base
	}

	// Spread secrets evenly through the file.
	result := []byte(base)
	step := len(result) / (len(secrets) + 1)
	offset := 0
	for i, secret := range secrets {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte(secret + "\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// logLargeInput returns a ~100KB server log file with timestamps and 2xx/3xx status
// codes only. None of the log-level keywords (ERR, WRN, INF, DBG, CRT, FAT, TRC, NOT)
// appear in the baseline text. If matches is non-nil they are spread evenly through it.
func logLargeInput(matches []string) string {
	const block = `2026-05-04T12:00:01Z host1 access: 200 GET /api/v1/users 42ms
2026-05-04T12:00:02Z host1 access: 200 POST /api/v1/sessions 18ms
2026-05-04T12:00:03Z host1 access: 301 GET /old/path 1ms
2026-05-04T12:00:04Z host2 access: 200 GET /api/v1/items?page=2 55ms
2026-05-04T12:00:05Z host2 access: 200 PUT /api/v1/items/42 29ms
2026-05-04T12:00:06Z host1 access: 304 GET /static/app.js 2ms
2026-05-04T12:00:07Z host2 access: 200 GET /health 3ms
2026-05-04T12:00:08Z host1 access: 200 DELETE /api/v1/items/17 11ms
2026-05-04T12:00:09Z host2 access: 302 GET /login 1ms
2026-05-04T12:00:10Z host1 access: 200 GET /api/v1/stats 88ms
`
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(matches) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(matches) + 1)
	offset := 0
	for i, m := range matches {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("2026-05-04T12:00:99Z host1 app: " + m + "\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// logDenseInput returns a ~100KB log file where every line begins with one of the
// 8 log-level keywords (ERR, WRN, INF, DBG, CRT, FAT, TRC, NOT). Every line is a
// match — maximises suffix DFA call rate to stress-test suffix DFA verification.
func logDenseInput() string {
	const block = `ERR connection refused: timeout after 30s on host db.example.com
WRN memory usage at 85 percent: consider scaling up the instance
INF request processed in 42ms: GET /api/v1/users HTTP/1.1 200 OK
DBG state machine transition from IDLE to ACTIVE on event CONNECT
CRT disk usage at 95 percent on /var/data: immediate action required
FAT unable to allocate 512MB: kernel OOM kill triggered for process
TRC entering function processRequest with args=[42, true, hello]
NOT configuration reloaded from /etc/app/config.yaml successfully
`
	repeat := (100 * 1024) / len(block)
	return strings.Repeat(block, repeat)
}

// urlProseInput returns a ~100KB block of prose-like text dense with alphabetic
// characters (high false-positive rate for [a-zA-Z] prefix) but containing no
// "://" sequences unless URLs are explicitly injected. Ideal for benchmarking
// non-prefix mandatory literal extraction for the [a-zA-Z]{2,8}://[^\s]+ pattern.
// sourceCodeInput returns ~100KB of C-style source code. singleLine comments are
// injected as // ... lines, blockComments as /* ... */ blocks, spread evenly.
// With nil slices the output contains no comment tokens at all.
func sourceCodeInput(singleLine, blockComments []string) string {
	const block = `int processRequest(Request *req, Response *resp) {
    if (req == NULL || resp == NULL) {
        return ERR_INVALID_ARG;
    }
    int status = validateHeaders(req->headers, req->headerCount);
    if (status != OK) {
        resp->statusCode = 400;
        setBody(resp, "Bad Request");
        return status;
    }
    Connection *conn = poolAcquire(globalPool, POOL_TIMEOUT_MS);
    if (conn == NULL) {
        resp->statusCode = 503;
        setBody(resp, "Service Unavailable");
        return ERR_NO_CONNECTION;
    }
    QueryResult result = executeQuery(conn, req->path, req->params);
    poolRelease(globalPool, conn);
    if (result.error != 0) {
        resp->statusCode = 500;
        setBody(resp, "Internal Server Error");
        return result.error;
    }
    resp->statusCode = 200;
    resp->body = result.data;
    resp->bodyLen = result.dataLen;
    return OK;
}

`
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)

	if len(singleLine) == 0 && len(blockComments) == 0 {
		return base
	}

	all := make([]string, 0, len(singleLine)+len(blockComments))
	all = append(all, singleLine...)
	all = append(all, blockComments...)

	result := []byte(base)
	step := len(result) / (len(all) + 1)
	offset := 0
	for i, comment := range all {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte(comment + "\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

func urlProseInputSmall(urls []string) string {
	const block = `The application encountered an error while processing the request from the
client. The server returned status code four hundred and three, indicating that
the user does not have permission to access the requested resource. Please
contact your system administrator if you believe this is a mistake. The event
has been logged for review by the security team. Timestamp of the failure was
recorded along with the originating address and the affected service name.
`
	repeat := (10 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(urls) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(urls) + 1)
	offset := 0
	for i, url := range urls {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("See " + url + " for details.\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

func urlProseInput(urls []string) string {
	const block = `The application encountered an error while processing the request from the
client. The server returned status code four hundred and three, indicating that
the user does not have permission to access the requested resource. Please
contact your system administrator if you believe this is a mistake. The event
has been logged for review by the security team. Timestamp of the failure was
recorded along with the originating address and the affected service name.
The retry policy specifies that failed requests are retried up to three times
with exponential backoff before being sent to the dead letter queue. Operators
should monitor the queue depth and alert threshold configured in the service
manifest. Configuration values must not contain unescaped special characters.
All field names are case sensitive and must match the schema definition exactly.
`
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)

	if len(urls) == 0 {
		return base
	}

	result := []byte(base)
	step := len(result) / (len(urls) + 1)
	offset := 0
	for i, url := range urls {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("See " + url + " for details.\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// hexHashInput returns ~100 KB of prose with optional hex hashes
// embedded. The prose is engineered to have very few raw hex characters
// (0-9, a-f) so the Shufti prefix scan candidate-rate is sparse — the
// scan-throughput end of the engine dominates, not the DFA verifier.
func hexHashInput(hashes []string) string {
	const block = `The quick orange wolf jumps over the lazy puppy. ` +
		`This sentence has no overlap with the hex alphabet. ` +
		`Strong intuition pumps lots of work into the system. ` +
		`Outputs trip the inspector while running through tests. ` +
		`So-so reports unify the project structure with the goals. `
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(hashes) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(hashes) + 1)
	offset := 0
	for i, h := range hashes {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("hash: " + h + " end\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// controlByteRunInput returns ~100 KB of pure ASCII prose with optional
// control-byte runs (`[\x00-\x1f]`) embedded. Prose contains zero
// control bytes, so scalar firstByteFlags scans every byte without
// finding a candidate — maximum work case. Shufti at 16 bytes/chunk
// should crush this on no-match input.
func controlByteRunInput(runs []string) string {
	const block = `Plain ASCII prose with letters digits punctuation. ` +
		`No control bytes here at all, only printable seven bit chars. ` +
		`The scan should walk every byte without finding a candidate. `
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(runs) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(runs) + 1)
	offset := 0
	for i, r := range runs {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("ctrl: " + r + " end\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// uppercaseRunInput returns ~100 KB of mostly-lowercase prose with
// optional uppercase runs embedded. Uppercase density on the base
// (without runs) is ~3 %, matching typical English prose.
func uppercaseRunInput(runs []string) string {
	const block = `the quick brown fox jumps over the lazy dog. ` +
		`this is a fairly standard prose paragraph. ` +
		`there are occasional capital letters but mostly lowercase. ` +
		`scan rates and selectivity matter here, not match content. ` +
		`our pattern is uppercase runs of at least eight characters. `
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(runs) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(runs) + 1)
	offset := 0
	for i, r := range runs {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("token: " + r + " end\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// csvInput returns a 16-line CSV with 3 columns per row. Rows use a mix of
// unquoted fields, quoted fields containing commas, and fields with doubled
// quotes (RFC 4180 escaping). Exercises the Backtracking engine's
// non-anchored groups path.
func csvInput() string {
	return `John,Doe,john.doe@example.com
"Smith, Jr.",Alice,alice@example.com
Bob,"O'Brien, Jr.","bob@example.com"
"""Admin""",root,root@localhost
Carol,White,"carol.white@corp.example.com"
Dave,"Sales, EMEA",dave@corp.com
Eve,"R&D ""Lab""",eve@lab.example.com
Frank,,frank@example.com
"Grace, PhD","AI, ML",grace@uni.edu
Heidi,Blue,heidi@example.com
"Ivan ""The Terrible""","Marketing, Global",ivan@corp.com
Judy,Green,judy@example.com
"Karl, III","Finance, APAC",karl@corp.com
Laura,Red,laura@example.com
"Mallory ""M""","Ops, EU",mallory@corp.com
Niaj,Black,niaj@example.com
`
}

// logInput returns a 20-line structured log. If withErrors is true, 4 lines
// are ERROR/WARNING/FATAL entries that match the log-capture pattern; the
// rest are INFO/DEBUG lines that do not match.
func logInput(withErrors bool) string {
	info := "2026-03-22T14:05:00 app[1] INFO: server started on port 8080\n" +
		"2026-03-22T14:05:01 app[1] DEBUG: accepted connection from 10.0.0.5:54321\n" +
		"2026-03-22T14:05:02 db.pool[3] INFO: acquired connection from pool (idle=4)\n" +
		"2026-03-22T14:05:03 cache[2] DEBUG: cache hit for key user:1042\n" +
		"2026-03-22T14:05:04 app[1] INFO: GET /api/v1/users/1042 200 3ms\n" +
		"2026-03-22T14:05:05 app[1] DEBUG: accepted connection from 10.0.0.6:54322\n" +
		"2026-03-22T14:05:06 cache[2] DEBUG: cache miss for key user:9999\n" +
		"2026-03-22T14:05:07 db.pool[3] INFO: query executed in 12ms rows=1\n" +
		"2026-03-22T14:05:08 app[1] INFO: GET /api/v1/users/9999 200 15ms\n" +
		"2026-03-22T14:05:09 app[1] DEBUG: connection from 10.0.0.5:54321 closed\n" +
		"2026-03-22T14:05:10 app[1] INFO: GET /healthz 200 1ms\n" +
		"2026-03-22T14:05:11 db.pool[3] DEBUG: pool stats: active=2 idle=3 waiting=0\n" +
		"2026-03-22T14:05:12 cache[2] INFO: evicted 128 entries (maxmem reached)\n" +
		"2026-03-22T14:05:13 app[1] INFO: POST /api/v1/jobs 202 8ms\n" +
		"2026-03-22T14:05:14 worker[5] DEBUG: job 7f3a picked up by worker pool\n" +
		"2026-03-22T14:05:15 worker[5] INFO: job 7f3a completed in 340ms\n"
	if !withErrors {
		return info
	}
	return "2026-03-22T14:05:00 app[1] INFO: server started on port 8080\n" +
		"2026-03-22T14:05:01 app[1] DEBUG: accepted connection from 10.0.0.5:54321\n" +
		"2026-03-22T14:05:02 db.pool[3] ERROR: connection refused after 3 retries\n" +
		"2026-03-22T14:05:03 cache[2] DEBUG: cache miss for key user:9999\n" +
		"2026-03-22T14:05:04 app[1] INFO: GET /api/v1/users/1042 200 3ms\n" +
		"2026-03-22T14:05:05 service.worker.pool[7] WARNING: queue depth 9823 exceeds threshold 5000, consider scaling\n" +
		"2026-03-22T14:05:06 cache[2] DEBUG: cache miss for key session:abc\n" +
		"2026-03-22T14:05:07 db.pool[3] INFO: query executed in 12ms rows=1\n" +
		"2026-03-22T14:05:08 app[1] ERROR: panic in handler: runtime error: index out of range [3] with length 3\n" +
		"2026-03-22T14:05:09 app[1] DEBUG: connection from 10.0.0.5:54321 closed\n" +
		"2026-03-22T14:05:10 app[1] INFO: GET /healthz 200 1ms\n" +
		"2026-03-22T14:05:11 db.pool[3] DEBUG: pool stats: active=2 idle=3 waiting=0\n" +
		"2026-03-22T14:05:12 db.connection.manager[1] FATAL: unable to acquire lock on table users after 30000ms, shutting down\n" +
		"2026-03-22T14:05:13 app[1] INFO: POST /api/v1/jobs 202 8ms\n" +
		"2026-03-22T14:05:14 worker[5] DEBUG: job 7f3a picked up by worker pool\n" +
		"2026-03-22T14:05:15 worker[5] INFO: job 7f3a completed in 340ms\n"
}

// largeLogInput returns a ~100KB structured log file. Each line is realistic
// log output dense with words starting with E, F, W (event, elapsed, function,
// fetching, worker, writing, etc.) so the BT first-byte scan fires frequently,
// but without ERROR/FAILURE/CRASH/WARNING occurrences unless injected.
// Used as input for the bt-find-mand-lit and bt-find-prefix BT capture baselines.
func largeLogInput(events []string) string {
	const block = `2026-03-22T14:05:00 worker[1] info: function started, event_id=7f3a received from event queue
2026-03-22T14:05:00 worker[2] info: fetching resource from storage backend, elapsed=2ms
2026-03-22T14:05:01 worker[3] info: event processed, writing result to database, rows=1
2026-03-22T14:05:01 scheduler[4] info: worker allocated for task execution, waiting for slot
2026-03-22T14:05:02 worker[1] info: finished processing event, elapsed=12ms, events_total=3
2026-03-22T14:05:02 worker[2] info: enqueueing follow-up event for downstream worker, queue_depth=4
2026-03-22T14:05:03 worker[3] info: fetching next event from queue, worker_id=3, attempt=1
2026-03-22T14:05:03 scheduler[4] info: evaluating worker load, free_slots=2, enqueued=7
2026-03-22T14:05:04 worker[1] info: event forwarded to external endpoint, waited=5ms
2026-03-22T14:05:04 worker[2] info: writing event metadata, fields=8, elapsed=1ms
`
	repeat := (100 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(events) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(events) + 1)
	offset := 0
	for i, event := range events {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte(event + "\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

// htmlTagInput returns a small HTML document (~165 / ~355 bytes). The pattern
// <(\w+)(?:\s*(\w+)?(="([^"]*)")?)*?> has a zero-width cycle because the outer
// *? loop body is entirely optional (can match zero bytes); every BT capture
// call — one per '<' character, closing tags included (they fail after one
// byte) — is therefore answered by the memoised fallback body.
// withAttrs=false: bare tags, 0 lazy iterations per matching tag.
// withAttrs=true:  attribute-bearing tags, multiple lazy iterations per match.
func htmlTagInput(withAttrs bool) string {
	if !withAttrs {
		return "<html><head><title>Test Page</title></head>" +
			"<body><div><h1>Hello World</h1>" +
			"<p>First paragraph text here.</p>" +
			"<a>Click here</a>" +
			"<span>Some note.</span>" +
			"</div></body></html>\n"
	}
	return `<html lang="en"><head><meta charset="UTF-8"><title>Test Page</title></head>` +
		`<body class="page" id="main"><div class="container" id="content">` +
		`<h1 class="title">Hello World</h1>` +
		`<p class="intro" id="p1">First paragraph text here.</p>` +
		`<a href="https://example.com" class="link" target="_blank">Click here</a>` +
		`<span class="note">Some note.</span>` +
		`</div></body></html>` + "\n"
}

// emailDomainInput returns a ~10KB block of prose with realistic email addresses
// at various domains (example.com, corp.org, etc.) but no @foo.com or @bar.com
// occurrences unless explicitly injected. The '@' character appears frequently,
// giving the first-byte scanner many false-positive candidates.
func emailDomainInput(emails []string) string {
	const block = `Team update: contact support@example.com or helpdesk@corp.org for account issues.
New registrations: user@company.org, admin@example.net, noreply@platform.io.
Deployment alerts go to devops@internal.io and pagerduty@monitoring.net.
Unsubscribe via newsletter@example.com; billing queries to billing@vendor.example.com.
Security events forwarded to sec@example.com and abuse@example.com for triage.
Service account: service@platform.example.com; CI notifications: ci@build.example.com.
`
	repeat := (10 * 1024) / len(block)
	base := strings.Repeat(block, repeat)
	if len(emails) == 0 {
		return base
	}
	result := []byte(base)
	step := len(result) / (len(emails) + 1)
	offset := 0
	for i, email := range emails {
		pos := (i+1)*step + offset
		if pos > len(result) {
			pos = len(result)
		}
		line := []byte("Contact " + email + " for domain-specific support.\n")
		result = append(result[:pos], append(line, result[pos:]...)...)
		offset += len(line)
	}
	return string(result)
}

func sqlCleanInput() string {
	return "POST /search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=" +
		strings.Repeat("a", 400) +
		"&page=1&sort=name&order=asc&limit=20&offset=0&filter=active&category=electronics"
}

func sqlInjectInput() string {
	return "POST /search HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=" +
		strings.Repeat("a", 200) + "' OR 1=1 --" + strings.Repeat("b", 200) +
		"&page=1"
}

// --------------------------------------------------------------------------
// Constants and types

const (
	// inputBase is where test inputs are written in regexped WASM memory.
	inputBase = int32(0)
	// tableBase is the start of DFA/OnePass tables; must be page-aligned and above input.
	// The largest test inputs are ~100 KB (102400 bytes), so tableBase must be at least
	// pageAlign(102400) = 131072 to prevent inputs written at inputBase=0 from overwriting
	// the DFA table data segment.
	tableBase = int64(131072) // page 2; pages 0-1 are reserved for input
	// slotsBase is where capture output slots are written for groups calls.
	slotsBase = int32(512)
)

type benchResult struct {
	instantiation time.Duration
	compilation   time.Duration // zero means n/a (regexped has no runtime compilation)
	avgExec       time.Duration
	wasmSize      int
}

// --------------------------------------------------------------------------
// Bench shim WASM modules — built at startup by shims.go.
//
// Each shim imports wasi_snapshot_preview1.clock_time_get and one regexped
// function, times each of benchIters iterations individually, and writes the
// u32 nanosecond samples into its exported memory starting at offset 0.
// find/groups shims exhaust all matches per iteration for a fair comparison.
// See shims.go for details.

var (
	matchBenchShim  = buildMatchBenchShim()
	findBenchShim   = buildFindBenchShim()
	groupsBenchShim = buildGroupsBenchShim()
)

// --------------------------------------------------------------------------
// Warmup

// minimalWASM is the smallest valid WASM module: magic + version, no sections.
var minimalWASM = []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}

// warmup compiles a trivial WASM module to bring Cranelift's JIT machinery into CPU
// i-cache before the first real instantiation measurement.
func warmup(engine *wasmtime.Engine) {
	mod, err := wasmtime.NewModule(engine, minimalWASM)
	if err != nil {
		return
	}
	store := wasmtime.NewStore(engine)
	_, _ = wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
}

// --------------------------------------------------------------------------
// Benchmark helpers

// regexpedEngineName returns the name of the engine regexped uses for this test case.
func regexpedEngineName(tc testCase) string {
	if tc.mode != anchoredGroups {
		// Captures are stripped for anchored/find modes; engine is always DFA.
		return "DFA"
	}
	opts := withMode(compile.CompileOptions{MaxDFAStates: 100000})
	et, err := compile.SelectEngine(tc.pattern, opts)
	if err != nil {
		return "?"
	}
	return et.String()
}

// benchRegexped compiles tc.pattern to a standalone WASM module and benchmarks
// instantiation and execution. Execution is timed via a bench shim WASM that
// imports the regexped function and loops benchIters times internally — only
// one CGo crossing for the entire measurement.
func benchRegexped(tc testCase, input string, engine *wasmtime.Engine, pct int) benchResult {
	re := config.PatternEntry{Regexp: tc.pattern}
	var fnExport string
	switch tc.mode {
	case anchored:
		re.MatchFunc = "match"
		fnExport = "match"
	case find:
		re.FindFunc = "find"
		fnExport = "find"
	case anchoredGroups:
		re.GroupsFunc = "groups"
		fnExport = "groups"
	}
	wasmBytes, _, searchSizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{re}, tableBase, true, 0, withMode(compile.CompileOptions{}))
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped compile(%s): %v\n", tc.name, err)
		return benchResult{}
	}

	// Measure JIT instantiation of the regexped module.
	t0 := time.Now()
	mod, err := wasmtime.NewModule(engine, wasmBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped NewModule(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	store := wasmtime.NewStore(engine)
	store.SetWasi(wasmtime.NewWasiConfig())
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped NewInstance(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	// Stopped HERE, before the scratch global below. Only a module carrying a
	// Backtracking program exports that global, so timing its setup would add
	// two host calls to the Backtracking rows and none to the others —
	// a difference between engines that is not instantiation.
	instantiation := time.Since(t0)

	// Inputs live in pages 0-1, below the tables. Left at 0 a Backtracking
	// fallback would take fresh pages on every call that reaches it.
	if g := inst.GetExport(store, abi.ScratchBaseExport); g != nil && g.Global() != nil {
		if err := g.Global().Set(store, wasmtime.ValI32(int32(tableBase))); err != nil {
			fmt.Fprintf(os.Stderr, "  regexped set %s(%s): %v\n", abi.ScratchBaseExport, tc.name, err)
			return benchResult{}
		}
	}

	// Get memory and the exported function.
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	rpdFn := inst.GetFunc(store, fnExport)
	if rpdFn == nil || mem == nil {
		fmt.Fprintf(os.Stderr, "  regexped: missing export for %s\n", tc.name)
		return benchResult{instantiation: instantiation}
	}
	// An export that keeps per-search notes is driven the way a generated stub
	// drives it: a block per drive, handed over before every call.
	if g := inst.GetExport(store, abi.SearchExport); tc.mode != anchored && g != nil && g.Global() != nil {
		r := benchRegexpedSearch(tc, input, engine, store, inst, mem, rpdFn, g.Global(), searchblock.Of(searchSizes[fnExport]), pct)
		r.instantiation, r.wasmSize = instantiation, len(wasmBytes)
		return r
	}

	// Instantiate the bench shim via a linker (needs WASI for clock_time_get).
	var shimBytes []byte
	switch tc.mode {
	case anchored:
		shimBytes = matchBenchShim
	case find:
		shimBytes = findBenchShim
	case anchoredGroups:
		shimBytes = groupsBenchShim
	}
	shimMod, err := wasmtime.NewModule(engine, shimBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped shim parse(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	linker := wasmtime.NewLinker(engine)
	if err = linker.DefineWasi(); err != nil {
		fmt.Fprintf(os.Stderr, "  regexped shim DefineWasi(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	if err = linker.Define(store, "regexped", fnExport, rpdFn); err != nil {
		fmt.Fprintf(os.Stderr, "  regexped shim Define(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	shimInst, err := linker.Instantiate(store, shimMod)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped shim instantiate(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	var shimMem *wasmtime.Memory
	if exp := shimInst.GetExport(store, "memory"); exp != nil {
		shimMem = exp.Memory()
	}
	benchFn := shimInst.GetFunc(store, "bench")
	if benchFn == nil || shimMem == nil {
		fmt.Fprintf(os.Stderr, "  regexped shim: missing bench/memory export for %s\n", tc.name)
		return benchResult{instantiation: instantiation}
	}

	// Write input into regexped's memory and call the bench function.
	buf := mem.UnsafeData(store)
	copy(buf[inputBase:], []byte(input))
	inputLen := int32(len(input))

	warmupEnd := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(warmupEnd) {
		if tc.mode == anchoredGroups {
			wcall(benchFn, store, inputBase, inputLen, slotsBase, int32(benchIters)) //nolint:errcheck
		} else {
			wcall(benchFn, store, inputBase, inputLen, int32(benchIters)) //nolint:errcheck
		}
	}

	var callErr error
	if tc.mode == anchoredGroups {
		_, callErr = wcall(benchFn, store, inputBase, inputLen, slotsBase, int32(benchIters))
	} else {
		_, callErr = wcall(benchFn, store, inputBase, inputLen, int32(benchIters))
	}
	if callErr != nil {
		fmt.Fprintf(os.Stderr, "  regexped bench(%s): %v\n", tc.name, callErr)
		return benchResult{instantiation: instantiation}
	}

	shimBuf := shimMem.UnsafeData(store)
	return benchResult{
		instantiation: instantiation,
		avgExec:       computeStat(shimBuf[:timingsBytes], pct),
		wasmSize:      len(wasmBytes),
	}
}

// benchRegexpedSearch times a find or groups drive through the search shims
// (benchshim.BuildFindSearch / BuildGroupsSearch): the block, the notes region
// and the samples live in the regexped module's memory, above everything else,
// with the scratch base raised past them.
func benchRegexpedSearch(tc testCase, input string, engine *wasmtime.Engine, store *wasmtime.Store,
	inst *wasmtime.Instance, mem *wasmtime.Memory, fn *wasmtime.Func, search *wasmtime.Global, sizes []searchblock.Size, pct int) benchResult {
	shimBytes, name := benchshim.BuildFindSearch(), "find"
	if tc.mode == anchoredGroups {
		shimBytes, name = benchshim.BuildGroupsSearch(), "groups"
	}
	shimMod, err := wasmtime.NewModule(engine, shimBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped search shim parse(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	tbase := (int64(mem.DataSize(store)) + 65535) &^ 65535
	blk := tbase + ((int64(timingsBytes) + 8 + 7) &^ 7)
	// The notes and the Backtracking memo a drive hands over, sized from what
	// the export's searches keep (internal/searchblock).
	var sz searchblock.Size
	if len(sizes) > 0 {
		sz = sizes[0]
	}
	notes := blk + abi.SearchBlockBytes
	notesCap := int64(len(input)+1) * int64(sz.Notes)
	memo := (notes + notesCap + 7) &^ 7
	memoCap := int64(len(input)+1) * int64(sz.Memo)
	top := memo + memoCap
	if grow := (top - int64(mem.DataSize(store)) + 65535) / 65536; grow > 0 {
		if _, err := mem.Grow(store, uint64(grow)); err != nil {
			fmt.Fprintf(os.Stderr, "  regexped search region(%s): %v\n", tc.name, err)
			return benchResult{}
		}
	}
	if g := inst.GetExport(store, abi.ScratchBaseExport); g != nil && g.Global() != nil {
		if err := g.Global().Set(store, wasmtime.ValI32(int32((top+65535)&^65535))); err != nil {
			return benchResult{}
		}
	}
	linker := wasmtime.NewLinker(engine)
	if err = linker.DefineWasi(); err != nil {
		return benchResult{}
	}
	for _, d := range []struct {
		name string
		item wasmtime.AsExtern
	}{{name, fn}, {"memory", mem}, {abi.SearchExport, search}} {
		if err = linker.Define(store, "regexped", d.name, d.item); err != nil {
			fmt.Fprintf(os.Stderr, "  regexped search shim Define(%s, %s): %v\n", tc.name, d.name, err)
			return benchResult{}
		}
	}
	shimInst, err := linker.Instantiate(store, shimMod)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped search shim instantiate(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	benchFn := shimInst.GetFunc(store, "bench")
	buf := mem.UnsafeData(store)
	copy(buf[inputBase:], []byte(input))
	args := []any{inputBase, int32(len(input)), slotsBase, int32(benchIters), int32(blk), int32(notes), int32(notesCap),
		int32(memo), int32(memoCap), int32(tbase)}
	warmupEnd := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(warmupEnd) {
		wcall(benchFn, store, args...) //nolint:errcheck
	}
	if _, err := wcall(benchFn, store, args...); err != nil {
		fmt.Fprintf(os.Stderr, "  regexped search bench(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	buf = mem.UnsafeData(store)
	return benchResult{avgExec: computeStat(buf[tbase:tbase+int64(timingsBytes)], pct)}
}

// benchRegex instantiates regex_bench.wasm, compiles the pattern via regex_init,
// and times execution via the internal-timing regex_bench_* functions.
// Each iteration is timed individually inside WASM; the timings buffer is read
// back by Go to compute avg or a percentile.
func benchRegex(regexWasmBytes []byte, tc testCase, input string, engine *wasmtime.Engine, pct int) benchResult {
	// Measure JIT instantiation (NewModule + linker.Instantiate).
	t0 := time.Now()
	mod, err := wasmtime.NewModule(engine, regexWasmBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexp NewModule(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	linker := wasmtime.NewLinker(engine)
	if err = linker.DefineWasi(); err != nil {
		fmt.Fprintf(os.Stderr, "  regexp DefineWasi(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	store := wasmtime.NewStore(engine)
	store.SetWasi(wasmtime.NewWasiConfig())
	inst, err := linker.Instantiate(store, mod)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexp Instantiate(%s): %v\n", tc.name, err)
		return benchResult{}
	}
	instantiation := time.Since(t0)

	// Get exported functions and memory.
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	getPtrFn := inst.GetFunc(store, "get_input_ptr")
	getTimingsPtrFn := inst.GetFunc(store, "get_timings_ptr")
	initFn := inst.GetFunc(store, "regex_init")
	var benchExecFn *wasmtime.Func
	switch tc.mode {
	case anchored:
		benchExecFn = inst.GetFunc(store, "regex_bench_match")
	case find:
		benchExecFn = inst.GetFunc(store, "regex_bench_find")
	case anchoredGroups:
		benchExecFn = inst.GetFunc(store, "regex_bench_groups")
	}
	if mem == nil || getPtrFn == nil || getTimingsPtrFn == nil || initFn == nil || benchExecFn == nil {
		fmt.Fprintf(os.Stderr, "  regexp: missing export for %s\n", tc.name)
		return benchResult{instantiation: instantiation}
	}

	// Get the addresses of the static input and timings buffers inside WASM.
	ptrRes, err := wcall(getPtrFn, store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexp get_input_ptr(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	timPtrRes, err := wcall(getTimingsPtrFn, store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexp get_timings_ptr(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}
	inputPtr := int(ptrRes.(int32))
	timingsPtr := int(timPtrRes.(int32))
	buf := mem.UnsafeData(store)

	// Write pattern and time regexp compilation.
	pat := tc.pattern
	if tc.mode == anchored {
		pat = "^(?:" + tc.pattern + ")$"
	}
	patBytes := []byte(pat)
	copy(buf[inputPtr:], patBytes)
	t1 := time.Now()
	_, err = wcall(initFn, store, int32(len(patBytes)))
	compilation := time.Since(t1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regex_init(%s): %v\n", tc.name, err)
		return benchResult{instantiation: instantiation}
	}

	// Write input and run the bench function; it times each iteration individually
	// and writes u32 ns samples to the timings buffer.
	copy(buf[inputPtr:], []byte(input))
	inputLen := int32(len(input))

	warmupEnd := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(warmupEnd) {
		wcall(benchExecFn, store, inputLen, int32(benchIters)) //nolint:errcheck
	}

	_, callErr := wcall(benchExecFn, store, inputLen, int32(benchIters))
	if callErr != nil {
		fmt.Fprintf(os.Stderr, "  regexp bench(%s): %v\n", tc.name, callErr)
		return benchResult{instantiation: instantiation, compilation: compilation}
	}

	return benchResult{
		instantiation: instantiation,
		compilation:   compilation,
		avgExec:       computeStat(buf[timingsPtr:timingsPtr+timingsBytes], pct),
		wasmSize:      len(regexWasmBytes),
	}
}

// --------------------------------------------------------------------------
// Output

func fmtDur(d time.Duration) string {
	if d == 0 {
		return "n/a"
	}
	if d >= time.Millisecond {
		return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
	}
	if d >= time.Microsecond {
		return fmt.Sprintf("%.1f µs", float64(d)/float64(time.Microsecond))
	}
	return fmt.Sprintf("%d ns", d.Nanoseconds())
}

func fmtSize(n int) string {
	if n == 0 {
		return "n/a"
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%d B", n)
}

func execLabel(pct int) string {
	if pct == 0 {
		return "avg execution:"
	}
	return fmt.Sprintf("p%d execution:", pct)
}

func fmtRatio(rped, rxp time.Duration) string {
	if rped == 0 || rxp == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.2fx", float64(rxp)/float64(rped))
}

type inputResult struct {
	label   string
	size    int
	rxpAvg  time.Duration
	rpedAvg time.Duration
}

func printResults(tc testCase, engineName string, rxp, rped benchResult, inputs []inputResult, full bool, pct int) {
	modeStr := "anchored"
	switch tc.mode {
	case find:
		modeStr = "find"
	case anchoredGroups:
		modeStr = "groups"
	}
	fmt.Printf("\n=== %s  [%s, %s] ===\n", tc.name, engineName, modeStr)
	fmt.Printf("  %-26s  %14s  %14s  %8s\n", "", "regexp", "regexped", "ratio")
	if full {
		fmt.Printf("  %-26s  %14s  %14s  %8s\n",
			"instantiation:",
			fmtDur(rxp.instantiation),
			fmtDur(rped.instantiation),
			fmtRatio(rped.instantiation, rxp.instantiation))
		fmt.Printf("  %-26s  %14s  %14s\n",
			"wasm size:",
			fmtSize(rxp.wasmSize),
			fmtSize(rped.wasmSize))
		fmt.Printf("  %-26s  %14s\n",
			"compilation:",
			fmtDur(rxp.compilation))
	}
	for _, inp := range inputs {
		fmt.Printf("\n  input: %s (%d bytes)\n", inp.label, inp.size)
		fmt.Printf("    %-24s  %14s  %14s  %8s\n",
			execLabel(pct),
			fmtDur(inp.rxpAvg),
			fmtDur(inp.rpedAvg),
			fmtRatio(inp.rpedAvg, inp.rxpAvg))
	}
}

// --------------------------------------------------------------------------
// Fuel measurement

const fuelBudget = uint64(10_000_000_000) // 10 billion units; enough for any test input

type fuelInputResult struct {
	label    string
	size     int
	rxpFuel  uint64
	rpedFuel uint64
}

// measFuelRegexped compiles tc.pattern, instantiates the module with a fuel-enabled
// store, then measures fuel consumed by a single exported function call.
func measFuelRegexped(tc testCase, input string, fuelEngine *wasmtime.Engine) (uint64, bool) {
	re := config.PatternEntry{Regexp: tc.pattern}
	var fnExport string
	switch tc.mode {
	case anchored:
		re.MatchFunc = "match"
		fnExport = "match"
	case find:
		re.FindFunc = "find"
		fnExport = "find"
	case anchoredGroups:
		re.GroupsFunc = "groups"
		fnExport = "groups"
	}
	wasmBytes, _, searchSizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{re}, tableBase, true, 0, withMode(compile.CompileOptions{}))
	if err != nil {
		fmt.Fprintf(os.Stderr, "  fuel regexped compile(%s): %v\n", tc.name, err)
		return 0, false
	}
	mod, err := wasmtime.NewModule(fuelEngine, wasmBytes)
	if err != nil {
		return 0, false
	}
	store := wasmtime.NewStore(fuelEngine)
	if err := store.SetFuel(fuelBudget); err != nil {
		return 0, false
	}
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
	if err != nil {
		return 0, false
	}
	// Inputs live in pages 0-1, below the tables.
	if g := inst.GetExport(store, abi.ScratchBaseExport); g != nil && g.Global() != nil {
		if err := g.Global().Set(store, wasmtime.ValI32(int32(tableBase))); err != nil {
			return 0, false
		}
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	fn := inst.GetFunc(store, fnExport)
	if fn == nil || mem == nil {
		return 0, false
	}
	buf := mem.UnsafeData(store)
	copy(buf[inputBase:], []byte(input))
	inputLen := int32(len(input))
	// A single call is a drive's FIRST call: a fresh block, as a stub hands it.
	if tc.mode != anchored {
		sb, err := newSearchBlock(store, inst, mem, len(input), searchblock.Of(searchSizes[fnExport]))
		if err != nil {
			return 0, false
		}
		sb.begin(store)
		sb.before(store)
	}

	before, _ := store.GetFuel()
	var callErr error
	switch tc.mode {
	case anchoredGroups:
		_, callErr = wcall(fn, store, inputBase, inputLen, slotsBase, int32(0))
	case find:
		// find is (ptr, len, from); a one-shot find starts at 0.
		_, callErr = wcall(fn, store, inputBase, inputLen, int32(0))
	default:
		_, callErr = wcall(fn, store, inputBase, inputLen)
	}
	after, _ := store.GetFuel()
	if callErr != nil {
		fmt.Fprintf(os.Stderr, "  fuel regexped call(%s): %v\n", tc.name, callErr)
		return 0, false
	}
	return before - after, true
}

// measFuelRegex instantiates the regexp harness, compiles the pattern, warms up the
// lazy DFA with one uncounted call, then measures fuel for a single direct match call.
// Uses regex_match/find/groups directly (no bench wrapper) to avoid Instant::now overhead.
func measFuelRegex(regexWasmBytes []byte, tc testCase, input string, fuelEngine *wasmtime.Engine) (uint64, bool) {
	mod, err := wasmtime.NewModule(fuelEngine, regexWasmBytes)
	if err != nil {
		return 0, false
	}
	linker := wasmtime.NewLinker(fuelEngine)
	if err = linker.DefineWasi(); err != nil {
		return 0, false
	}
	store := wasmtime.NewStore(fuelEngine)
	store.SetWasi(wasmtime.NewWasiConfig())
	if err := store.SetFuel(fuelBudget); err != nil {
		return 0, false
	}
	inst, err := linker.Instantiate(store, mod)
	if err != nil {
		return 0, false
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	getPtrFn := inst.GetFunc(store, "get_input_ptr")
	initFn := inst.GetFunc(store, "regex_init")
	// Use direct match functions (no bench wrapper) to avoid Instant::now/elapsed fuel.
	var execFn *wasmtime.Func
	switch tc.mode {
	case anchored:
		execFn = inst.GetFunc(store, "regex_match")
	case find:
		execFn = inst.GetFunc(store, "regex_find")
	case anchoredGroups:
		execFn = inst.GetFunc(store, "regex_groups")
	}
	if mem == nil || getPtrFn == nil || initFn == nil || execFn == nil {
		return 0, false
	}
	ptrRes, err := wcall(getPtrFn, store)
	if err != nil {
		return 0, false
	}
	inputPtr := int(ptrRes.(int32))
	buf := mem.UnsafeData(store)
	pat := tc.pattern
	if tc.mode == anchored {
		pat = "^(?:" + tc.pattern + ")$"
	}
	copy(buf[inputPtr:], []byte(pat))
	if _, err = wcall(initFn, store, int32(len([]byte(pat)))); err != nil {
		return 0, false
	}
	copy(buf[inputPtr:], []byte(input))
	// Warm-up call: the regex crate uses a lazy DFA that builds states on first use.
	// This uncounted call lets it reach steady state before we measure fuel.
	if _, err = wcall(execFn, store, int32(len(input))); err != nil {
		return 0, false
	}
	// Measure a single steady-state call.
	before, _ := store.GetFuel()
	if _, err = wcall(execFn, store, int32(len(input))); err != nil {
		fmt.Fprintf(os.Stderr, "  fuel regexp call(%s): %v\n", tc.name, err)
		return 0, false
	}
	after, _ := store.GetFuel()
	return before - after, true
}

func fmtFuel(n uint64) string {
	if n == 0 {
		return "n/a"
	}
	s := fmt.Sprintf("%d", n)
	var b []byte
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b = append(b, ',')
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func printFuelResults(tc testCase, engineName string, inputs []fuelInputResult) {
	modeStr := "anchored"
	switch tc.mode {
	case find:
		modeStr = "find"
	case anchoredGroups:
		modeStr = "groups"
	}
	fmt.Printf("\n=== %s  [%s, %s] ===\n", tc.name, engineName, modeStr)
	fmt.Printf("  %-26s  %14s  %14s  %8s\n", "", "regexp", "regexped", "ratio")
	for _, inp := range inputs {
		fmt.Printf("\n  input: %s (%d bytes)\n", inp.label, inp.size)
		ratio := "n/a"
		if inp.rpedFuel > 0 && inp.rxpFuel > 0 {
			ratio = fmt.Sprintf("%.2fx", float64(inp.rxpFuel)/float64(inp.rpedFuel))
		}
		fmt.Printf("    %-24s  %14s  %14s  %8s\n",
			"fuel consumed:",
			fmtFuel(inp.rxpFuel),
			fmtFuel(inp.rpedFuel),
			ratio)
	}
}

// --------------------------------------------------------------------------
// WASM size helpers (for -size-only mode)

func tcModeStr(tc testCase) string {
	switch tc.mode {
	case find:
		return "find"
	case anchoredGroups:
		return "groups"
	default:
		return "anchored"
	}
}

func compileTestWasm(tc testCase) ([]byte, error) {
	re := config.PatternEntry{Regexp: tc.pattern}
	switch tc.mode {
	case anchored:
		re.MatchFunc = "match"
	case find:
		re.FindFunc = "find"
	case anchoredGroups:
		re.GroupsFunc = "groups"
	}
	wasmBytes, _, err := compile.Compile([]config.PatternEntry{re}, tableBase, true)
	return wasmBytes, err
}

func runSizeOnly() {
	for _, tc := range tests {
		wasmBytes, err := compileTestWasm(tc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "size-only compile(%s): %v\n", tc.name, err)
			continue
		}
		fmt.Printf("%s:%s %d\n", tc.name, tcModeStr(tc), len(wasmBytes))
	}
}

// --------------------------------------------------------------------------
// Speedup-ratio baseline comparison (for -compare-time mode)

// parseDur parses the output of fmtDur back into a time.Duration.
func parseDur(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasSuffix(s, " ms"):
		f, err := strconv.ParseFloat(strings.TrimSuffix(s, " ms"), 64)
		return time.Duration(math.Round(f * float64(time.Millisecond))), err
	case strings.HasSuffix(s, " µs"):
		f, err := strconv.ParseFloat(strings.TrimSuffix(s, " µs"), 64)
		return time.Duration(math.Round(f * float64(time.Microsecond))), err
	case strings.HasSuffix(s, " ns"):
		n, err := strconv.ParseInt(strings.TrimSuffix(s, " ns"), 10, 64)
		return time.Duration(n), err
	case s == "n/a":
		return 0, nil
	}
	return 0, fmt.Errorf("unknown duration format: %q", s)
}

type timeBaseline struct{ rxp, rped time.Duration }

// parseTimeBaseline reads baseline_time.txt and returns a map of
// "name:mode:input_label" → {rxp, rped} durations.
func parseTimeBaseline(path string) (map[string]timeBaseline, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	result := make(map[string]timeBaseline)
	var curKey string
	var curInput string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trimmed, "==="), "==="))
			bracketIdx := strings.LastIndex(inner, "  [")
			if bracketIdx < 0 {
				continue
			}
			name := strings.TrimSpace(inner[:bracketIdx])
			rest := strings.TrimSuffix(strings.TrimPrefix(inner[bracketIdx:], "  ["), "]")
			parts := strings.SplitN(rest, ", ", 2)
			if len(parts) != 2 {
				continue
			}
			curKey = name + ":" + strings.TrimSpace(parts[1])
			curInput = ""
			continue
		}

		if strings.HasPrefix(trimmed, "input: ") {
			after := strings.TrimPrefix(trimmed, "input: ")
			if idx := strings.LastIndex(after, " ("); idx >= 0 {
				curInput = strings.TrimSpace(after[:idx])
			} else {
				curInput = strings.TrimSpace(after)
			}
			continue
		}

		if strings.Contains(trimmed, "execution:") && curKey != "" && curInput != "" {
			idx := strings.Index(trimmed, "execution:")
			after := trimmed[idx+len("execution:"):]
			fields := strings.Fields(after)
			// fields: [rxp_val, rxp_unit, rped_val, rped_unit, ratio]
			if len(fields) >= 4 {
				rxpD, err1 := parseDur(fields[0] + " " + fields[1])
				rpedD, err2 := parseDur(fields[2] + " " + fields[3])
				if err1 == nil && err2 == nil && rxpD > 0 && rpedD > 0 {
					result[curKey+":"+curInput] = timeBaseline{rxp: rxpD, rped: rpedD}
				}
			}
			continue
		}
	}
	return result, scanner.Err()
}

// benchMedianPair measures the (regexp, regexped) timing pair `runs` times and
// returns the pair whose speedup ratio (rxp/rped) is the median. This is the
// same noise suppression the -compare-time gate uses (see runCompareTime),
// applied to the benchmark-table / baseline path so a captured baseline is not
// a single noisy shot — a noisy baseline entry is worse than a noisy current
// measurement because it is frozen into the file and can silently mask a real
// regression. rxp and rped are measured back-to-back each iteration so they
// share the run's instantaneous machine state (that co-location is what makes
// the ratio cancel per-run noise). runs<=1 measures once (original behaviour).
func benchMedianPair(regexWasmBytes []byte, tc testCase, input string, engine *wasmtime.Engine, pct, runs int) (benchResult, benchResult) {
	if runs < 1 {
		runs = 1
	}
	type pair struct {
		rxp, rped benchResult
		ratio     float64
	}
	pairs := make([]pair, 0, runs)
	for r := 0; r < runs; r++ {
		rxp := benchRegex(regexWasmBytes, tc, input, engine, pct)
		rped := benchRegexped(tc, input, engine, pct)
		var ratio float64
		if rxp.avgExec > 0 && rped.avgExec > 0 {
			ratio = float64(rxp.avgExec) / float64(rped.avgExec)
		}
		pairs = append(pairs, pair{rxp, rped, ratio})
	}
	// Pick the pair whose ratio is the median. Failed measurements (ratio==0)
	// sort to the front and are only selected if every run failed.
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].ratio < pairs[j].ratio })
	med := pairs[len(pairs)/2]
	return med.rxp, med.rped
}

// medianFloat returns the median of xs (xs is copied, not mutated). Empty → 0.
func medianFloat(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// runCompareTime measures the speedup ratio (rxp/rped) and compares against a
// baseline. Patterns where min(rxp_base, rped_base) < 1µs are skipped — too
// noisy. Tolerance: ±10%.
//
// Noise handling: absolute wall-time drifts between process invocations (CPU
// frequency scaling, contention, JIT variance) by as much as ±100% on the same
// binary. The ratio to the regex-crate reference — measured back-to-back with
// regexped in the SAME invocation — cancels that per-run machine-speed factor,
// because both measurements share it multiplicatively (ratio = rxp_work/rped_work,
// independent of the run's speed). That leaves only a small residual per-run
// variance in the ratio itself (~4% observed). `runs` repeats the (rxp, rped)
// pair N times and uses the MEDIAN ratio, suppressing that residual plus any
// one-off transient (a scheduler preemption landing in a single measurement).
// runs=1 reproduces the original single-shot behaviour. The reported spread
// (max-min over the N ratios, as ± half-range) exposes the live noise floor so
// a flagged drift can be read against it.
func runCompareTime(baselinePath string, regexWasmBytes []byte, engine *wasmtime.Engine, runs int) bool {
	baseline, err := parseTimeBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-time: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}

	const pct = 50
	const tolerance = 0.10
	const minBaseline = 1 * time.Microsecond
	if runs < 1 {
		runs = 1
	}
	ok := true
	nCompared, nFlagged := 0, 0

	for _, tc := range tests {
		wcallCase = tc.name
		fmt.Fprintf(os.Stderr, "==> %s\n", tc.name)
		modeKey := tcModeStr(tc)
		for _, inp := range tc.inputs {
			key := tc.name + ":" + modeKey + ":" + inp.label
			base, found := baseline[key]
			if !found {
				fmt.Fprintf(os.Stderr, "  compare-time: no baseline for %q\n", key)
				continue
			}
			if base.rxp < minBaseline || base.rped < minBaseline {
				continue // too noisy
			}
			baseRatio := float64(base.rxp) / float64(base.rped)

			// Collect `runs` ratio samples. rxp and rped are measured
			// back-to-back within each iteration so they share the same
			// instantaneous machine state — that co-location is what makes
			// the ratio cancel per-run noise.
			ratios := make([]float64, 0, runs)
			for r := 0; r < runs; r++ {
				rxp := benchRegex(regexWasmBytes, tc, inp.value, engine, pct)
				rped := benchRegexped(tc, inp.value, engine, pct)
				if rxp.avgExec <= 0 || rped.avgExec <= 0 {
					continue
				}
				ratios = append(ratios, float64(rxp.avgExec)/float64(rped.avgExec))
			}
			if len(ratios) == 0 {
				continue
			}
			med := medianFloat(ratios)
			lo, hi := ratios[0], ratios[0]
			for _, v := range ratios {
				if v < lo {
					lo = v
				}
				if v > hi {
					hi = v
				}
			}
			spreadPct := (hi - lo) / med * 100 // full range as % of median
			drift := (med - baseRatio) / baseRatio
			nCompared++

			status := "ok"
			if math.Abs(drift) > tolerance {
				status = "REGRESSION"
				ok = false
				nFlagged++
				fmt.Printf("REGRESSION %s input=%q: baseline ratio=%.2fx median=%.2fx over %d runs (%.1f%% drift, spread ±%.1f%%, limit ±%.0f%%)\n",
					tc.name, inp.label, baseRatio, med, runs, drift*100, spreadPct/2, tolerance*100)
			}
			fmt.Fprintf(os.Stderr, "  %-30s base=%6.2fx med=%6.2fx drift=%+6.1f%% spread=±%4.1f%% [%s]\n",
				inp.label, baseRatio, med, drift*100, spreadPct/2, status)
		}
	}
	fmt.Fprintf(os.Stderr, "compare-time: %d cases compared, %d flagged (runs=%d, tolerance ±%.0f%%)\n",
		nCompared, nFlagged, runs, tolerance*100)
	return ok
}

// --------------------------------------------------------------------------
// Fuel baseline comparison (for -compare-fuel mode)

// parseFuelValue parses a comma-formatted fuel count like "2,863,498" → uint64.
func parseFuelValue(s string) (uint64, error) {
	s = strings.ReplaceAll(s, ",", "")
	return strconv.ParseUint(s, 10, 64)
}

// parseFuelBaseline reads baseline_fuel.txt and returns a map of
// "name:mode:input_label" → regexped fuel consumed.
func parseFuelBaseline(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	result := make(map[string]uint64)
	var curKey string
	var curInput string

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") {
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trimmed, "==="), "==="))
			bracketIdx := strings.LastIndex(inner, "  [")
			if bracketIdx < 0 {
				continue
			}
			name := strings.TrimSpace(inner[:bracketIdx])
			rest := strings.TrimPrefix(inner[bracketIdx:], "  [")
			rest = strings.TrimSuffix(rest, "]")
			parts := strings.SplitN(rest, ", ", 2)
			if len(parts) != 2 {
				continue
			}
			curKey = name + ":" + strings.TrimSpace(parts[1])
			curInput = ""
			continue
		}

		if strings.HasPrefix(trimmed, "input: ") {
			after := strings.TrimPrefix(trimmed, "input: ")
			if idx := strings.LastIndex(after, " ("); idx >= 0 {
				curInput = strings.TrimSpace(after[:idx])
			} else {
				curInput = strings.TrimSpace(after)
			}
			continue
		}

		if strings.HasPrefix(trimmed, "fuel consumed:") && curKey != "" && curInput != "" {
			fields := strings.Fields(trimmed)
			// fields: ["fuel", "consumed:", REGEX_fuel, RPED_fuel, ratio]
			if len(fields) >= 4 {
				v, err := parseFuelValue(fields[3])
				if err == nil {
					key := curKey + ":" + curInput
					result[key] = v
				}
			}
			continue
		}
	}
	return result, scanner.Err()
}

// runCompareFuel measures fuel and compares against a baseline with exact (0%) tolerance.
// Fuel is fully deterministic after the TDFA setOps sort fix (engine_tdfa.go): both DFA
// and TDFA now produce identical WASM bytecode across runs, giving identical fuel counts.
func runCompareFuel(baselinePath string, regexWasmBytes []byte, fuelEngine *wasmtime.Engine) bool {
	baseline, err := parseFuelBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-fuel: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}

	const tolerancePct = 0.0 // exact match — TDFA is now deterministic after fixing setOps sort
	ok := true

	for _, tc := range tests {
		modeKey := tcModeStr(tc)
		for _, inp := range tc.inputs {
			rpedF, measured := measFuelRegexped(tc, inp.value, fuelEngine)
			if !measured {
				continue
			}
			key := tc.name + ":" + modeKey + ":" + inp.label
			base, found := baseline[key]
			if !found {
				fmt.Fprintf(os.Stderr, "  compare-fuel: no baseline for %q\n", key)
				continue
			}
			if base == 0 {
				continue
			}
			ratio := math.Abs(float64(rpedF)-float64(base)) / float64(base)
			if ratio > tolerancePct {
				fmt.Printf("REGRESSION %s input=%q: baseline=%s current=%s (%.1f%% drift, limit ±%.0f%%)\n",
					tc.name, inp.label, fmtFuel(base), fmtFuel(rpedF), ratio*100, tolerancePct*100)
				ok = false
			}
		}
	}
	return ok
}

// --------------------------------------------------------------------------
// Size baseline comparison (for -compare-size mode)

// parseSizeBaseline reads baseline_size.txt ("name:mode bytes" per line).
func parseSizeBaseline(path string) (map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	result := make(map[string]int)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		result[parts[0]] = n
	}
	return result, scanner.Err()
}

// runCompareSize compiles each test case and compares WASM size against baseline.
// Exact match (0% tolerance) — WASM emission is deterministic after the TDFA setOps sort fix.
func runCompareSize(baselinePath string) bool {
	baseline, err := parseSizeBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-size: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}

	const tolerancePct = 0.0
	ok := true

	for _, tc := range tests {
		wasmBytes, err := compileTestWasm(tc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "compare-size compile(%s): %v\n", tc.name, err)
			continue
		}
		key := tc.name + ":" + tcModeStr(tc)
		base, found := baseline[key]
		if !found {
			fmt.Fprintf(os.Stderr, "  compare-size: no baseline for %q\n", key)
			continue
		}
		if base == 0 {
			continue
		}
		ratio := math.Abs(float64(len(wasmBytes))-float64(base)) / float64(base)
		if ratio > tolerancePct {
			fmt.Printf("REGRESSION %s: baseline=%d bytes current=%d bytes (%.1f%% drift, limit ±%.0f%%)\n",
				key, base, len(wasmBytes), ratio*100, tolerancePct*100)
			ok = false
		}
	}
	return ok
}

// --------------------------------------------------------------------------
// Set composition benchmarks
//
// Compares:
//   (a) regexped `find` via CompileFile — one WASM call returns all
//       (pattern_id, start, length) tuples for all patterns simultaneously.
//   (b) regex crate RegexSet::matches + per-pattern Regex::find_iter — the
//       idiomatic two-pass approach needed because RegexSet returns only which
//       patterns matched, not where. This is the real-world cost users pay.

type setTestCase struct {
	name     string
	patterns []string
	inputs   []namedInput
}

var setTests = []setTestCase{
	{
		// 20 patterns with 2-byte mandatory literals starting with 'q' and 'z'.
		// 20 > 16 → frontendAC; 23 AC nodes ≤ 32 cap.
		// The secretLargeInput has virtually no 'q' or 'z' bytes, giving near-zero
		// firstByteFlags hit rate — ideal for measuring AC prefilter fast-skip speedup.
		name: "ac-20-set",
		patterns: func() []string {
			pats := make([]string, 20)
			for i := 0; i < 10; i++ {
				pats[i] = "q" + string(rune('a'+i)) + `[0-9a-zA-Z]{4,}`
			}
			for i := 0; i < 10; i++ {
				pats[10+i] = "z" + string(rune('a'+i)) + `[0-9a-zA-Z]{4,}`
			}
			return pats
		}(),
		inputs: []namedInput{
			{"no-match 100KB", secretLargeInput(nil)},
			{"5 matches 100KB", secretLargeInput([]string{"qa12345", "zb67890", "qcABCDE", "zdFGHIJ", "qeKLMNO"})},
		},
	},
	{
		// 8 patterns × dense input: every line starts with a keyword → stresses suffix DFA path.
		// Measures how fast suffix DFA verification is (not the fast-skip scan).
		name: "log-levels-dense",
		patterns: []string{
			`ERR\b[^\n]*`,
			`WRN\b[^\n]*`,
			`INF\b[^\n]*`,
			`DBG\b[^\n]*`,
			`CRT\b[^\n]*`,
			`FAT\b[^\n]*`,
			`TRC\b[^\n]*`,
			`NOT\b[^\n]*`,
		},
		inputs: []namedInput{
			{"dense matches 100KB", logDenseInput()},
		},
	},
	{
		// 8 patterns with 3-byte mandatory literals → Teddy SIMD path (16 bytes/cycle).
		name: "log-levels-8-set",
		patterns: []string{
			`ERR\b[^\n]*`,
			`WRN\b[^\n]*`,
			`INF\b[^\n]*`,
			`DBG\b[^\n]*`,
			`CRT\b[^\n]*`,
			`FAT\b[^\n]*`,
			`TRC\b[^\n]*`,
			`NOT\b[^\n]*`,
		},
		inputs: []namedInput{
			{"no-match 100KB", logLargeInput(nil)},
			{"5 matches 100KB", logLargeInput([]string{"ERR disk full", "WRN low memory", "ERR timeout", "FAT panic", "CRT cpu overload"})},
		},
	},
	{
		name: "secrets-10-set",
		patterns: []string{
			`AKIA[0-9A-Z]{16}`,
			`aws_secret_access_key\s*=\s*[0-9a-zA-Z/+]{40}`,
			`ghp_[0-9a-zA-Z]{36}`,
			`gho_[0-9a-zA-Z]{36}`,
			`ghu_[0-9a-zA-Z]{36}`,
			`eyJ[0-9a-zA-Z_\-]{20,}\.[0-9a-zA-Z_\-]{20,}\.`,
			`xox[baprs]-[0-9a-zA-Z\-]{10,}`,
			`sk_live_[0-9a-zA-Z]{24,}`,
			`sk_test_[0-9a-zA-Z]{24,}`,
			`AIza[0-9A-Za-z\-_]{35}`,
		},
		inputs: []namedInput{
			{"no-secret 100KB", secretLargeInput(nil)},
			{"3 secrets 100KB", secretLargeInput([]string{
				"AKIAIOSFODNN7EXAMPLE",
				"ghp_abcdefghijklmnopqrstuvwxyz123456789",
				"sk_live_abcdefghijklmnopqrstuvwx",
			})},
		},
	},
}

// benchRegexSet runs the regex crate RegexSet+rescan benchmark via the Rust harness.
// Each iteration: (1) RegexSet::matches → which patterns, (2) Regex::find_iter per hit → positions.
func benchRegexSet(sc setTestCase, input string, regexWasmBytes []byte, engine *wasmtime.Engine, pct int) benchResult {
	mod, err := wasmtime.NewModule(engine, regexWasmBytes)
	if err != nil {
		return benchResult{}
	}
	linker := wasmtime.NewLinker(engine)
	_ = linker.DefineWasi()
	store := wasmtime.NewStore(engine)
	store.SetWasi(wasmtime.NewWasiConfig())
	inst, err := linker.Instantiate(store, mod)
	if err != nil {
		return benchResult{}
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	getPatternsPtr := inst.GetFunc(store, "get_set_patterns_ptr")
	getTimingsPtr := inst.GetFunc(store, "get_timings_ptr")
	getInputPtr := inst.GetFunc(store, "get_input_ptr")
	setInit := inst.GetFunc(store, "regex_set_init")
	benchFn := inst.GetFunc(store, "regex_bench_set_find")
	if mem == nil || getPatternsPtr == nil || getTimingsPtr == nil || getInputPtr == nil || setInit == nil || benchFn == nil {
		return benchResult{}
	}

	// Write patterns (newline-delimited) to the patterns buffer.
	patStr := strings.Join(sc.patterns, "\n")
	patternsPtr, _ := wcall(getPatternsPtr, store)
	buf := mem.UnsafeData(store)
	copy(buf[patternsPtr.(int32):], []byte(patStr))
	if _, err := wcall(setInit, store, int32(len(patStr))); err != nil {
		return benchResult{}
	}

	// Write input to the input buffer.
	inputPtrRes, _ := wcall(getInputPtr, store)
	copy(buf[inputPtrRes.(int32):], []byte(input))

	// Warmup.
	for warmupEnd := time.Now().Add(50 * time.Millisecond); time.Now().Before(warmupEnd); {
		wcall(benchFn, store, int32(len(input)), int32(benchIters)) //nolint:errcheck
	}

	// Benchmark.
	if _, err := wcall(benchFn, store, int32(len(input)), int32(benchIters)); err != nil {
		return benchResult{}
	}
	timingsPtrRes, _ := wcall(getTimingsPtr, store)
	return benchResult{avgExec: computeStat(buf[timingsPtrRes.(int32):timingsPtrRes.(int32)+timingsBytes], pct)}
}

// benchRegexpedSet compiles the patterns as a regexped set and benchmarks find_all.
//
// Timed INSIDE wasm, through benchshim.BuildSetFind, as the regex crate side
// and every single-pattern row are. It used to be timed from Go, one wasmtime
// call per matching position, on the belief that the crossing was negligible
// against a 100 KB scan. It is not on dense input: 1,545 matches cost 3.5 µs of
// crossing each, ~80% of the drive, which made log-levels-dense read 0.16×
// against a regex crate that crosses once per pass. Rows measured before
// 2026-09-26 are not comparable with rows after it.
func benchRegexpedSet(sc setTestCase, input string, engine *wasmtime.Engine, pct int) benchResult {
	entries := make([]config.PatternEntry, len(sc.patterns))
	for i, p := range sc.patterns {
		entries[i] = config.PatternEntry{Regexp: p}
	}
	cfg := config.BuildConfig{
		Patterns: entries,
		Sets: []config.SetConfig{
			{Name: "bench_set", Find: "set_find", Patterns: config.PatternSelector{All: true}},
		},
	}
	wasmBytes, tableEnd, diags, err := compile.CompileFileDiag(cfg, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped set compile: %v\n", err)
		return benchResult{}
	}
	blocks := setSearchBlocks(diags)

	mod, err := wasmtime.NewModule(engine, wasmBytes)
	if err != nil {
		return benchResult{}
	}
	store := wasmtime.NewStore(engine)
	store.SetWasi(wasmtime.NewWasiConfig())
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
	if err != nil {
		return benchResult{}
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	findFn := inst.GetFunc(store, "set_find")
	if mem == nil || findFn == nil {
		return benchResult{}
	}
	shimMod, err := wasmtime.NewModule(engine, benchshim.BuildSetFind())
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped set shim parse: %v\n", err)
		return benchResult{}
	}
	linker := wasmtime.NewLinker(engine)
	if err := linker.DefineWasi(); err != nil {
		return benchResult{}
	}
	if err := linker.Define(store, "regexped", "set_find", findFn); err != nil {
		return benchResult{}
	}
	if err := linker.Define(store, "regexped", "memory", mem); err != nil {
		return benchResult{}
	}
	shimInst, err := linker.Instantiate(store, shimMod)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  regexped set shim instantiate: %v\n", err)
		return benchResult{}
	}
	benchFn := shimInst.GetFunc(store, "bench")
	if benchFn == nil {
		return benchResult{}
	}

	// Determine memory layout: input goes after tables, output after input.
	// tableEnd covers per-pattern tables; set DFA tables also start near 0.
	// ParseDataSectionBytes finds the actual highest data segment address so
	// we never write input on top of DFA data.
	const pageSize = 65536
	actualTop := tableEnd
	if top, err2 := utils.ParseDataSectionBytes(wasmBytes); err2 == nil && top > actualTop {
		actualTop = top
	}
	inBase := int32((actualTop + pageSize - 1) / pageSize * pageSize)
	outBase := inBase + int32(len(input)) + 4096
	// out_cap is patterns_in_set: the exact worst case for a single position,
	// so the exhaustion loop never overflows. Above the tuples: the gate
	// array, the scratch descriptor, then the shim's samples and clock scratch.
	outCap := int32(len(sc.patterns))
	gatePtr := outBase + outCap*abi.SetMatchTupleBytes
	// The split members' search blocks, right after the gate array, so the
	// shim's per-pass zeroing of the gates zeroes them too — a fresh block per
	// drive, as a generated iterator hands over. No notes: this corpus is
	// ordinary text, where a search does not arm.
	gateBytes := outCap * 4
	blocksPtr := int32(0)
	if len(blocks) > 0 {
		blocksPtr = (gatePtr + gateBytes + 7) &^ 7
		gateBytes = blocksPtr - gatePtr + int32(len(blocks)*abi.SearchBlockBytes)
	}
	scratchPtr := gatePtr + gateBytes
	timingsBase := (scratchPtr + abi.FindScratchBlocksBytes + 7) &^ 7
	// Ensure enough memory pages for all of it.
	neededPages := uint64((int64(timingsBase) + int64(timingsBytes) + 8 + pageSize - 1) / pageSize)
	curPages := mem.Size(store)
	if neededPages > curPages {
		mem.Grow(store, neededPages-curPages) //nolint:errcheck
	}
	// Input, tuples and gate array all lie ABOVE the tables, below
	// neededPages. Left at 0 a Backtracking member's fallback would take fresh
	// pages on every call that reaches it, inside the timed loop.
	if g := inst.GetExport(store, abi.ScratchBaseExport); g != nil && g.Global() != nil {
		if err := g.Global().Set(store, wasmtime.ValI32(int32(neededPages*pageSize))); err != nil {
			return benchResult{}
		}
	}

	// Write the input and the scratch descriptor (no answer cache: every set
	// this harness drives is non-overlapping) into WASM memory.
	buf := mem.UnsafeData(store)
	copy(buf[inBase:], []byte(input))
	abi.WriteFindScratch(buf, scratchPtr, gatePtr, 0, 0)
	if len(blocks) > 0 {
		abi.WriteFindScratchBlocks(buf, scratchPtr, gatePtr, 0, 0, blocksPtr, int32(len(blocks)))
	}

	bench := func(iters int32) error {
		_, err := wcall(benchFn, store, inBase, int32(len(input)), scratchPtr, outBase, outCap,
			gatePtr, gateBytes, iters, timingsBase)
		return err
	}
	// Warmup, then one timed call of benchIters exhaustion passes, each timed
	// inside wasm.
	for warmupEnd := time.Now().Add(50 * time.Millisecond); time.Now().Before(warmupEnd); {
		if err := bench(10); err != nil {
			fmt.Fprintf(os.Stderr, "  regexped set bench: %v\n", err)
			return benchResult{}
		}
	}
	if err := bench(int32(benchIters)); err != nil {
		fmt.Fprintf(os.Stderr, "  regexped set bench: %v\n", err)
		return benchResult{}
	}
	buf = mem.UnsafeData(store)
	return benchResult{avgExec: computeStat(buf[timingsBase:timingsBase+timingsBytes], pct), wasmSize: len(wasmBytes)}
}

// exhaustSetFindBlocks drives a set `find` export to exhaustion, the way a
// generated iterator does: zero the gate array, then call
//
//	find(ptr, len, from, gate_ptr, out_ptr, out_cap) -> total at that position
//
// advancing `from` to start+1 each time. Every tuple in one call shares a
// start, so reading the first tuple is enough to resume. gatePtr points at the
// gate array; the SCRATCH DESCRIPTOR the export actually takes is built
// immediately above it (internal/abi), so one argument still describes all of
// the caller's scratch. The set's split members get their search blocks as a
// generated iterator hands them over (sb nil: none).
func exhaustSetFindBlocks(store *wasmtime.Store, mem *wasmtime.Memory, findFn *wasmtime.Func,
	inBase, inLen, gatePtr, outBase, outCap int32, sb *searchblock.Blocks) int {
	buf := mem.UnsafeData(store)
	for i := int32(0); i < outCap*4; i++ {
		buf[gatePtr+i] = 0
	}
	scratchPtr := gatePtr + outCap*4
	// No answer cache: every set this harness drives is non-overlapping, and
	// only an overlapping `find` reads one.
	abi.WriteFindScratch(buf, scratchPtr, gatePtr, 0, 0)
	data := func() []byte { return mem.UnsafeData(store) }
	if err := sb.Begin(data, int(inLen)); err != nil {
		return total0(err)
	}
	sb.Describe(buf, scratchPtr)
	total := 0
	from := int32(0)
	for {
		res, err := wcall(findFn, store, inBase, inLen, from, scratchPtr, outBase, outCap)
		if err != nil {
			return total
		}
		n := res.(int32)
		if n <= 0 {
			return total
		}
		if err := sb.After(data); err != nil {
			return total0(err)
		}
		total += int(n)
		b := mem.UnsafeData(store)
		start := int32(b[int(outBase)+4]) | int32(b[int(outBase)+5])<<8 |
			int32(b[int(outBase)+6])<<16 | int32(b[int(outBase)+7])<<24
		from = start + 1
	}
}

// benchRegexpedSetFuel measures WASM fuel consumed by one complete `find` exhaustion
// pass over the input using a fuel-enabled wasmtime engine.
func benchRegexpedSetFuel(sc setTestCase, input string, fuelEngine *wasmtime.Engine) uint64 {
	entries := make([]config.PatternEntry, len(sc.patterns))
	for i, p := range sc.patterns {
		entries[i] = config.PatternEntry{Regexp: p}
	}
	cfg := config.BuildConfig{
		Patterns: entries,
		Sets: []config.SetConfig{
			{Name: "bench_set", Find: "set_find", Patterns: config.PatternSelector{All: true}},
		},
	}
	wasmBytes, tableEnd, diags, err := compile.CompileFileDiag(cfg, "")
	if err != nil {
		return 0
	}
	blocks := setSearchBlocks(diags)
	mod, err := wasmtime.NewModule(fuelEngine, wasmBytes)
	if err != nil {
		return 0
	}
	store := wasmtime.NewStore(fuelEngine)
	store.SetWasi(wasmtime.NewWasiConfig())
	if err := store.SetFuel(fuelBudget); err != nil {
		return 0
	}
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
	if err != nil {
		return 0
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	findFn := inst.GetFunc(store, "set_find")
	if mem == nil || findFn == nil {
		return 0
	}
	const pageSize = 65536
	actualTop := tableEnd
	if top, err2 := utils.ParseDataSectionBytes(wasmBytes); err2 == nil && top > actualTop {
		actualTop = top
	}
	inBase := int32((actualTop + pageSize - 1) / pageSize * pageSize)
	outBase := inBase + int32(len(input)) + 4096
	end := int64(outBase) + 4096*4
	sb := searchblock.Layout(end, blocks, len(input), searchblock.Fresh)
	if sb != nil {
		end = sb.End() + 16
	}
	neededPages := uint64((end + pageSize - 1) / pageSize)
	if cur := mem.Size(store); neededPages > cur {
		mem.Grow(store, neededPages-cur) //nolint:errcheck
	}
	// Everything this host writes lies below neededPages; see benchRegexpedSet.
	if g := inst.GetExport(store, abi.ScratchBaseExport); g != nil && g.Global() != nil {
		if err := g.Global().Set(store, wasmtime.ValI32(int32(neededPages*pageSize))); err != nil {
			return 0
		}
	}
	buf := mem.UnsafeData(store)
	copy(buf[inBase:], []byte(input))

	outCap := int32(len(sc.patterns))
	gatePtr := outBase + outCap*abi.SetMatchTupleBytes

	// Warmup call (uncounted).
	exhaustSetFindBlocks(store, mem, findFn, inBase, int32(len(input)), gatePtr, outBase, outCap, sb)
	store.SetFuel(fuelBudget) //nolint:errcheck

	before, _ := store.GetFuel()
	exhaustSetFindBlocks(store, mem, findFn, inBase, int32(len(input)), gatePtr, outBase, outCap, sb)
	after, _ := store.GetFuel()
	return before - after
}

// benchRegexSetFuel is the regex crate side of a set row in fuel: one
// uncounted call to warm its lazy DFAs, then one metered two-pass scan through
// regex_set_find, which carries no timing (as measFuelRegex does for a single
// pattern). 0 when the harness cannot be run.
func benchRegexSetFuel(sc setTestCase, input string, regexWasmBytes []byte, fuelEngine *wasmtime.Engine) uint64 {
	mod, err := wasmtime.NewModule(fuelEngine, regexWasmBytes)
	if err != nil {
		return 0
	}
	linker := wasmtime.NewLinker(fuelEngine)
	if err := linker.DefineWasi(); err != nil {
		return 0
	}
	store := wasmtime.NewStore(fuelEngine)
	store.SetWasi(wasmtime.NewWasiConfig())
	if err := store.SetFuel(fuelBudget); err != nil {
		return 0
	}
	inst, err := linker.Instantiate(store, mod)
	if err != nil {
		return 0
	}
	var mem *wasmtime.Memory
	if exp := inst.GetExport(store, "memory"); exp != nil {
		mem = exp.Memory()
	}
	getPatternsPtr := inst.GetFunc(store, "get_set_patterns_ptr")
	getInputPtr := inst.GetFunc(store, "get_input_ptr")
	setInit := inst.GetFunc(store, "regex_set_init")
	findFn := inst.GetFunc(store, "regex_set_find")
	if mem == nil || getPatternsPtr == nil || getInputPtr == nil || setInit == nil || findFn == nil {
		return 0
	}
	patStr := strings.Join(sc.patterns, "\n")
	patternsPtr, err := wcall(getPatternsPtr, store)
	if err != nil {
		return 0
	}
	buf := mem.UnsafeData(store)
	copy(buf[patternsPtr.(int32):], []byte(patStr))
	if _, err := wcall(setInit, store, int32(len(patStr))); err != nil {
		return 0
	}
	inputPtr, err := wcall(getInputPtr, store)
	if err != nil {
		return 0
	}
	copy(buf[inputPtr.(int32):], []byte(input))
	if _, err := wcall(findFn, store, int32(len(input))); err != nil {
		return 0
	}
	before, _ := store.GetFuel()
	if _, err := wcall(findFn, store, int32(len(input))); err != nil {
		return 0
	}
	after, _ := store.GetFuel()
	return before - after
}

// runSetBenchmarks runs all set composition benchmarks and prints the results.
func runSetBenchmarks(regexWasmBytes []byte, engine *wasmtime.Engine, fuelEngine *wasmtime.Engine, pct int) {
	const setFindLabel = "set find (regexped) vs RegexSet+rescan (regex crate)"
	fmt.Printf("\n%s\n%s\n\n", setFindLabel, strings.Repeat("─", len(setFindLabel)))
	if fuelEngine != nil {
		fmt.Printf("%-32s  %14s\n", "", "regexped-set fuel")
		fmt.Println(strings.Repeat("─", 50))
	} else {
		fmt.Printf("%-32s  %14s  %14s  %8s\n", "", "regex-crate", "regexped-set", "speedup")
		fmt.Printf("%-32s  %14s  %14s  %8s\n", "", "(RegexSet+rescan)", "(find)", "")
		fmt.Println(strings.Repeat("─", 75))
	}

	for _, sc := range setTests {
		fmt.Printf("\n=== %s (%d patterns) ===\n", sc.name, len(sc.patterns))
		for _, inp := range sc.inputs {
			fmt.Printf("  input: %s (%d bytes)\n", inp.label, len(inp.value))
			if fuelEngine != nil {
				f := benchRegexpedSetFuel(sc, inp.value, fuelEngine)
				fmt.Printf("    fuel consumed:  %14s\n", fmtFuel(f))
				// On its own line: the baseline parser reads the first number
				// of a "fuel consumed:" line as regexped's.
				if rx := benchRegexSetFuel(sc, inp.value, regexWasmBytes, fuelEngine); rx > 0 && f > 0 {
					fmt.Printf("    regex crate fuel: %12s  %8.2fx\n", fmtFuel(rx), float64(rx)/float64(f))
				}
			} else {
				rxp := benchRegexSet(sc, inp.value, regexWasmBytes, engine, pct)
				rped := benchRegexpedSet(sc, inp.value, engine, pct)
				ratio := ""
				if rxp.avgExec > 0 && rped.avgExec > 0 {
					ratio = fmt.Sprintf("%.2fx", float64(rxp.avgExec)/float64(rped.avgExec))
				}
				fmt.Printf("    p%d execution:  %14s  %14s  %8s\n",
					pct, fmtDur(rxp.avgExec), fmtDur(rped.avgExec), ratio)
				if rped.wasmSize > 0 {
					fmt.Printf("    WASM size:  %d bytes\n", rped.wasmSize)
				}
			}
		}
	}
}

// --------------------------------------------------------------------------
// Sets baseline comparison helpers

// setKey builds the baseline map key: "set_name:input_label".
func setKey(name, inputLabel string) string { return name + ":" + inputLabel }

// parseSetName extracts the set name from a line like "=== name (N patterns) ===".
func parseSetName(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "===") || !strings.HasSuffix(trimmed, "===") {
		return "", false
	}
	inner := strings.TrimSpace(trimmed[3 : len(trimmed)-3])
	if idx := strings.LastIndex(inner, " ("); idx >= 0 {
		return strings.TrimSpace(inner[:idx]), true
	}
	return inner, true
}

// parseSetInputLabel extracts the label from "  input: LABEL (N bytes)".
func parseSetInputLabel(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "input: ") {
		return "", false
	}
	after := strings.TrimPrefix(trimmed, "input: ")
	if idx := strings.LastIndex(after, " ("); idx >= 0 {
		return strings.TrimSpace(after[:idx]), true
	}
	return strings.TrimSpace(after), true
}

// parseSetTimeBaseline reads a set timing baseline file (output of --sets -pN)
// and returns map["set_name:input_label"] → regexped p50 duration.
func parseSetTimeBaseline(path string) (map[string]time.Duration, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	result := make(map[string]time.Duration)
	var name, input string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if n, ok := parseSetName(line); ok {
			name, input = n, ""
			continue
		}
		if l, ok := parseSetInputLabel(line); ok {
			input = l
			continue
		}
		trimmed := strings.TrimSpace(line)
		if name != "" && input != "" && strings.Contains(trimmed, "execution:") {
			fields := strings.Fields(trimmed)
			// "p50 execution:  RXP_VAL RXP_UNIT  RPED_VAL RPED_UNIT  RATIO"
			// Find "execution:" and take the 3rd+4th field after it (regexped time).
			for i, f2 := range fields {
				if strings.HasPrefix(f2, "execution:") && i+4 < len(fields) {
					d, err2 := parseDur(fields[i+3] + " " + fields[i+4])
					if err2 == nil && d > 0 {
						result[setKey(name, input)] = d
					}
					break
				}
			}
		}
	}
	return result, scanner.Err()
}

// parseSetFuelBaseline reads a set fuel baseline file (output of --sets -fuel).
func parseSetFuelBaseline(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	result := make(map[string]uint64)
	var name, input string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if n, ok := parseSetName(line); ok {
			name, input = n, ""
			continue
		}
		if l, ok := parseSetInputLabel(line); ok {
			input = l
			continue
		}
		trimmed := strings.TrimSpace(line)
		if name != "" && input != "" && strings.HasPrefix(trimmed, "fuel consumed:") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 {
				v, err2 := parseFuelValue(fields[2])
				if err2 == nil {
					result[setKey(name, input)] = v
				}
			}
		}
	}
	return result, scanner.Err()
}

// parseSetSizeBaseline reads a set size baseline file (output of --sets --size-only-sets).
func parseSetSizeBaseline(path string) (map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	result := make(map[string]int)
	var name string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if n, ok := parseSetName(line); ok {
			name = n
			continue
		}
		trimmed := strings.TrimSpace(line)
		if name != "" && strings.HasPrefix(trimmed, "WASM size:") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 {
				n, err2 := strconv.Atoi(fields[2])
				if err2 == nil {
					result[name] = n
				}
			}
		}
	}
	return result, scanner.Err()
}

// runSizeOnlySets prints WASM module sizes for all set test cases and exits.
func runSizeOnlySets() {
	for _, sc := range setTests {
		entries := make([]config.PatternEntry, len(sc.patterns))
		for i, p := range sc.patterns {
			entries[i] = config.PatternEntry{Regexp: p}
		}
		cfg := config.BuildConfig{
			Patterns: entries,
			Sets: []config.SetConfig{
				{Name: "bench_set", Find: "set_find", Patterns: config.PatternSelector{All: true}},
			},
		}
		wasmBytes, _, err := compile.CompileFile(cfg, "")
		fmt.Printf("\n=== %s (%d patterns) ===\n", sc.name, len(sc.patterns))
		if err != nil {
			fmt.Printf("    WASM size: ERROR %v\n", err)
		} else {
			fmt.Printf("    WASM size: %d bytes\n", len(wasmBytes))
		}
	}
}

// runCompareSetTime measures set p50 timing and compares against baseline (±10%).
func runCompareSetTime(baselinePath string, regexWasmBytes []byte, engine *wasmtime.Engine, pct int) bool {
	baseline, err := parseSetTimeBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-sets-time: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}
	const tolerance = 0.10
	ok := true
	for _, sc := range setTests {
		for _, inp := range sc.inputs {
			k := setKey(sc.name, inp.label)
			base, found := baseline[k]
			if !found {
				fmt.Fprintf(os.Stderr, "  compare-sets-time: no baseline for %q\n", k)
				continue
			}
			if base < time.Microsecond {
				continue // too noisy
			}
			rped := benchRegexpedSet(sc, inp.value, engine, pct)
			if rped.avgExec <= 0 {
				continue
			}
			ratio := math.Abs(float64(rped.avgExec)-float64(base)) / float64(base)
			if ratio > tolerance {
				fmt.Printf("REGRESSION %s: baseline=%s current=%s (%.1f%% drift, limit ±%.0f%%)\n",
					k, fmtDur(base), fmtDur(rped.avgExec), ratio*100, tolerance*100)
				ok = false
			}
		}
	}
	return ok
}

// runCompareSetFuel measures set fuel and compares against baseline (±5%).
func runCompareSetFuel(baselinePath string, fuelEngine *wasmtime.Engine) bool {
	baseline, err := parseSetFuelBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-sets-fuel: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}
	const tolerance = 0.05
	ok := true
	for _, sc := range setTests {
		for _, inp := range sc.inputs {
			k := setKey(sc.name, inp.label)
			base, found := baseline[k]
			if !found {
				fmt.Fprintf(os.Stderr, "  compare-sets-fuel: no baseline for %q\n", k)
				continue
			}
			if base == 0 {
				continue
			}
			cur := benchRegexpedSetFuel(sc, inp.value, fuelEngine)
			if cur == 0 {
				continue
			}
			ratio := math.Abs(float64(cur)-float64(base)) / float64(base)
			if ratio > tolerance {
				fmt.Printf("REGRESSION %s: baseline=%s current=%s (%.1f%% drift, limit ±%.0f%%)\n",
					k, fmtFuel(base), fmtFuel(cur), ratio*100, tolerance*100)
				ok = false
			}
		}
	}
	return ok
}

// runCompareSetSize compiles all sets and compares WASM sizes against baseline (±5%).
func runCompareSetSize(baselinePath string) bool {
	baseline, err := parseSetSizeBaseline(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compare-sets-size: cannot read baseline %s: %v\n", baselinePath, err)
		return false
	}
	const tolerance = 0.05
	ok := true
	for _, sc := range setTests {
		base, found := baseline[sc.name]
		if !found {
			fmt.Fprintf(os.Stderr, "  compare-sets-size: no baseline for %q\n", sc.name)
			continue
		}
		entries := make([]config.PatternEntry, len(sc.patterns))
		for i, p := range sc.patterns {
			entries[i] = config.PatternEntry{Regexp: p}
		}
		cfg := config.BuildConfig{
			Patterns: entries,
			Sets: []config.SetConfig{
				{Name: "bench_set", Find: "set_find", Patterns: config.PatternSelector{All: true}},
			},
		}
		wasmBytes, _, err2 := compile.CompileFile(cfg, "")
		if err2 != nil {
			fmt.Fprintf(os.Stderr, "  compare-sets-size compile(%s): %v\n", sc.name, err2)
			continue
		}
		cur := len(wasmBytes)
		if base == 0 {
			continue
		}
		ratio := math.Abs(float64(cur)-float64(base)) / float64(base)
		if ratio > tolerance {
			fmt.Printf("REGRESSION %s: baseline=%d bytes current=%d bytes (%.1f%% drift, limit ±%.0f%%)\n",
				sc.name, base, cur, ratio*100, tolerance*100)
			ok = false
		}
	}
	return ok
}

// --------------------------------------------------------------------------
// Main

// unicodeFlag puts every compile of this run in Unicode mode
// (CompileOptions.Unicode); without it every compile is forced to byte mode
// (ForceByteMode), so no run is ever in a mode it did not ask for.
var unicodeFlag = flag.Bool("unicode", false, "compile in Unicode mode (CompileOptions.Unicode); without it, byte mode (ForceByteMode)")

// withMode sets the mode -unicode asks for on o.
func withMode(o compile.CompileOptions) compile.CompileOptions {
	if *unicodeFlag {
		o.Unicode = true
	} else {
		o.ForceByteMode = true
	}
	return o
}

func main() {
	// Silence library log output — only the benchmark table goes to stdout.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	full := flag.Bool("full", false, "show wasm size and instantiation/compilation time")
	fuel := flag.Bool("fuel", false, "measure fuel (WASM instruction count) for a single call instead of timing")
	pct := flag.Int("p", 0, "report this percentile (1-99) instead of average (e.g. -p 95)")
	sizeOnly := flag.Bool("size-only", false, "print WASM module sizes per test case and exit (no harness required)")
	sets := flag.Bool("sets", false, "run set composition benchmarks (regexped find vs regex crate RegexSet+rescan)")
	sizeOnlySets := flag.Bool("size-only-sets", false, "print WASM sizes for set test cases and exit")
	compareSetsTime := flag.String("compare-sets-time", "", "compare set p50 times against baseline file; exit 1 if outside ±10%")
	compareSetsFuel := flag.String("compare-sets-fuel", "", "compare set fuel counts against baseline file; exit 1 if outside ±5%")
	compareSetsSizeFlag := flag.String("compare-sets-size", "", "compare set WASM sizes against baseline file; exit 1 if outside ±5%")
	compareTime := flag.String("compare-time", "", "compare speedup ratio (rxp/rped p50) against baseline file; exit 1 if outside ±10%")
	compareRuns := flag.Int("runs", 3, "repeat each timing N times and use the median-ratio run (noise suppression; governs both the -p benchmark/baseline table and -compare-time; 1 = original single-shot)")
	compareFuel := flag.String("compare-fuel", "", "compare fuel counts against baseline file; exit 1 if outside ±20% (TDFA non-determinism budget)")
	compareSize := flag.String("compare-size", "", "compare WASM sizes against baseline file; exit 1 if outside ±5%")
	flag.Parse()
	if *unicodeFlag {
		tests = unicodeTests
	}

	// PERFTEST_FILTER (debugging env var, mirrors likelytest's LIKELYTEST_FILTER):
	// comma-separated substrings; only test cases whose name contains one of
	// them are run. Unset/empty runs the full suite (default behaviour).
	if filter := os.Getenv("PERFTEST_FILTER"); filter != "" {
		terms := strings.Split(filter, ",")
		var filtered []testCase
		for _, tc := range tests {
			for _, term := range terms {
				// "=name" matches tc.name exactly; otherwise substring match.
				if exact, ok := strings.CutPrefix(term, "="); ok {
					if tc.name == exact {
						filtered = append(filtered, tc)
						break
					}
				} else if strings.Contains(tc.name, term) {
					filtered = append(filtered, tc)
					break
				}
			}
		}
		tests = filtered
	}

	// Sets-specific modes that don't need the regex_bench.wasm harness.
	if *sizeOnlySets {
		runSizeOnlySets()
		return
	}
	if *compareSetsSizeFlag != "" {
		if !runCompareSetSize(*compareSetsSizeFlag) {
			os.Exit(1)
		}
		return
	}

	// -size-only and -compare-size do not need the regex_bench.wasm harness.
	if *sizeOnly {
		runSizeOnly()
		return
	}
	if *compareSize != "" {
		if !runCompareSize(*compareSize) {
			os.Exit(1)
		}
		return
	}

	// -stream-fuel-sets: the sets' streams, likewise.
	if *streamFuelSetsFlag {
		cfg := wasmtime.NewConfig()
		cfg.SetConsumeFuel(true)
		if !runStreamFuelSets(newWatchedEngine(cfg)) {
			os.Exit(1)
		}
		return
	}

	// -stream / -compare-stream: the stream column, fuel; no harness.
	if *streamColFlag || *compareStreamCol != "" {
		cfg := wasmtime.NewConfig()
		cfg.SetConsumeFuel(true)
		if !runStreamColumn(newWatchedEngine(cfg), *compareStreamCol) {
			os.Exit(1)
		}
		return
	}

	// -stream-fuel needs no harness: both drives are regexped's.
	if *streamFuelFlag {
		cfg := wasmtime.NewConfig()
		cfg.SetConsumeFuel(true)
		if !runStreamFuel(newWatchedEngine(cfg)) {
			os.Exit(1)
		}
		return
	}

	// Load the pre-built regex_bench.wasm harness.
	dir, _ := os.Getwd()
	regexWasmPath := filepath.Join(dir, "regex_bench", "target", "wasm32-wasip1", "release", "regex_bench.wasm")
	regexWasmBytes, err := os.ReadFile(regexWasmPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot read %s: %v\n", regexWasmPath, err)
		fmt.Fprintf(os.Stderr, "hint: run 'make harnesses' first\n")
		os.Exit(1)
	}

	engine := newWatchedEngine(nil)

	// Warm up Cranelift before the first real measurement.
	warmup(engine)

	// -compare-time measures speedup ratio and compares against a baseline.
	if *compareTime != "" {
		if !runCompareTime(*compareTime, regexWasmBytes, engine, *compareRuns) {
			os.Exit(1)
		}
		return
	}

	var fuelEngine *wasmtime.Engine
	if *fuel || *compareFuel != "" || *compareSetsFuel != "" {
		fuelCfg := wasmtime.NewConfig()
		fuelCfg.SetConsumeFuel(true)
		fuelEngine = newWatchedEngine(fuelCfg)
	}

	// -compare-fuel measures fuel and compares against a baseline.
	if *compareFuel != "" {
		if !runCompareFuel(*compareFuel, regexWasmBytes, fuelEngine) {
			os.Exit(1)
		}
		return
	}

	// Sets comparison modes.
	if *compareSetsTime != "" {
		pctVal := *pct
		if pctVal == 0 {
			pctVal = 50
		}
		if !runCompareSetTime(*compareSetsTime, regexWasmBytes, engine, pctVal) {
			os.Exit(1)
		}
		return
	}
	if *compareSetsFuel != "" {
		if !runCompareSetFuel(*compareSetsFuel, fuelEngine) {
			os.Exit(1)
		}
		return
	}

	// --sets runs set composition benchmarks.
	if *sets {
		pctVal := *pct
		if pctVal == 0 {
			pctVal = 50
		}
		runSetBenchmarks(regexWasmBytes, engine, fuelEngine, pctVal)
		return
	}

	for _, tc := range tests {
		wcallCase = tc.name
		fmt.Fprintf(os.Stderr, "==> %s\n", tc.name)
		engineName := regexpedEngineName(tc)

		if *fuel {
			var fuelInputs []fuelInputResult
			for _, inp := range tc.inputs {
				rxpF, _ := measFuelRegex(regexWasmBytes, tc, inp.value, fuelEngine)
				rpedF, _ := measFuelRegexped(tc, inp.value, fuelEngine)
				fuelInputs = append(fuelInputs, fuelInputResult{
					label:    inp.label,
					size:     len(inp.value),
					rxpFuel:  rxpF,
					rpedFuel: rpedF,
				})
			}
			printFuelResults(tc, engineName, fuelInputs)
			continue
		}

		// Benchmark all inputs; use the first input's instantiation timing for display
		// (instantiation depends only on pattern/module, not on input content).
		var rxpInst, rpedInst benchResult
		var inputResults []inputResult

		for i, inp := range tc.inputs {
			rxp, rped := benchMedianPair(regexWasmBytes, tc, inp.value, engine, *pct, *compareRuns)
			if i == 0 {
				rxpInst = rxp
				rpedInst = rped
			}
			inputResults = append(inputResults, inputResult{
				label:   inp.label,
				size:    len(inp.value),
				rxpAvg:  rxp.avgExec,
				rpedAvg: rped.avgExec,
			})
		}

		printResults(tc, engineName, benchResult{
			instantiation: rxpInst.instantiation,
			compilation:   rxpInst.compilation,
			wasmSize:      rxpInst.wasmSize,
		}, benchResult{
			instantiation: rpedInst.instantiation,
			wasmSize:      rpedInst.wasmSize,
		}, inputResults, *full, *pct)
	}
	fmt.Println()
}

// setSearchBlocks is the set's split member search blocks, from the compile's
// diagnostics (one set per module here).
func setSearchBlocks(diags []compile.SetDiag) []searchblock.Size {
	for _, d := range diags {
		if len(d.SearchBlocks) > 0 {
			sizes := make([]searchblock.Size, len(d.SearchBlocks))
			for k, n := range d.SearchBlocks {
				sizes[k].Notes = n
				if d.SearchBlocksBTMemo != nil {
					sizes[k].Memo = d.SearchBlocksBTMemo[k]
				}
			}
			return sizes
		}
	}
	return nil
}

// total0 reports a search-block layout error, which is a harness bug, and
// ends the drive as a failed call does.
func total0(err error) int {
	fmt.Fprintf(os.Stderr, "  set search blocks: %v\n", err)
	return 0
}
