package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

func parseTestRe(t *testing.T, pattern string) *syntax.Regexp {
	t.Helper()
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		t.Fatalf("syntax.Parse(%q): %v", pattern, err)
	}
	return re
}

func hasCapture(re *syntax.Regexp) bool {
	if re.Op == syntax.OpCapture {
		return true
	}
	for _, sub := range re.Sub {
		if hasCapture(sub) {
			return true
		}
	}
	return false
}

func TestStripCaptures(t *testing.T) {
	cases := []struct {
		pattern string
	}{
		{"(a)(b)"},
		{"(?<x>foo)(?<y>bar)"},
		{"(a|(b|c))"},
		{"abc"}, // no captures — should be a no-op
	}
	for _, c := range cases {
		re := parseTestRe(t, c.pattern)
		stripCaptures(re)
		if hasCapture(re) {
			t.Errorf("stripCaptures(%q): capture groups remain after stripping", c.pattern)
		}
	}
}

func TestExtractGroupNames(t *testing.T) {
	cases := []struct {
		pattern string
		want    []string
	}{
		// Named groups: first slot is group 0 (unnamed whole match).
		{"(?<x>a)(?<y>b)", []string{"x", "y"}},
		// Mix of named and unnamed.
		{"(a)(?<z>b)(c)", []string{"", "z", ""}},
		// No captures.
		{"abc", nil},
	}
	for _, c := range cases {
		re := parseTestRe(t, c.pattern)
		got := extractGroupNames(re)
		if len(got) != len(c.want) {
			t.Errorf("extractGroupNames(%q): got %v, want %v", c.pattern, got, c.want)
			continue
		}
		for i, name := range got {
			if name != c.want[i] {
				t.Errorf("extractGroupNames(%q)[%d]: got %q, want %q", c.pattern, i, name, c.want[i])
			}
		}
	}
}

func TestSelectEnginePublic(t *testing.T) {
	cases := []struct {
		pattern string
		want    EngineType
	}{
		{"abc", EngineCompiledDFA},
		{"(a)(b)", EngineTDFA},
		{"(a+?)(b)", EngineBacktrack},
	}
	for _, c := range cases {
		got, err := SelectEngine(c.pattern, CompileOptions{})
		if err != nil {
			t.Errorf("SelectEngine(%q): unexpected error: %v", c.pattern, err)
			continue
		}
		if got != c.want {
			t.Errorf("SelectEngine(%q) = %v, want %v", c.pattern, got, c.want)
		}
	}
}

// wasmMagic is the 4-byte WASM magic header.
var wasmMagic = []byte{0x00, 0x61, 0x73, 0x6d}

// wasmValidator locates a WASM validator once per test binary.
//
// This whole file used to accept any byte string starting
// with the magic header as "a valid WASM module", which is how a u16 TDFA
// table addressing — an operand order that never once produced a well-typed
// function — sat behind a green TestTDFAU16TableAddressing. Compiling a module
// nothing can instantiate is exactly the failure a compiler test suite exists
// to catch, and the magic-prefix check cannot catch any of it.
//
// The main module deliberately has no wasmtime dependency (CLAUDE.md lists it
// under tools/ only), so validation shells out instead. `wasm-tools validate`
// is preferred; `wasmtime compile` is accepted as a fallback since it type-
// checks the module on the way to Cranelift. Everything the emitters use —
// simd, bulk-memory, multi-memory — is enabled by default in both, so no
// feature flags are needed.
var wasmValidator = sync.OnceValue(func() []string {
	if p, err := exec.LookPath("wasm-tools"); err == nil {
		return []string{p, "validate"}
	}
	if p, err := exec.LookPath("wasmtime"); err == nil {
		return []string{p, "compile", "-o", os.DevNull}
	}
	return nil
})

// validateWASM type-checks a compiled module. Missing validator → the test
// still runs, with a warning, rather than failing on a toolchain gap; the
// point is that a machine which HAS the tool cannot miss an invalid module.
func validateWASM(t *testing.T, wasm []byte) {
	t.Helper()
	argv := wasmValidator()
	if argv == nil {
		t.Log("neither wasm-tools nor wasmtime found in PATH: skipping WASM validation")
		return
	}
	path := filepath.Join(t.TempDir(), "m.wasm")
	if err := os.WriteFile(path, wasm, 0o600); err != nil {
		t.Fatalf("write module for validation: %v", err)
	}
	cmd := exec.Command(argv[0], append(append([]string{}, argv[1:]...), path)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("emitted module fails %s: %v\n%s", argv[0], err, out)
	}
}

// mustCompileEntries calls Compile with standalone=true, fails on error, and
// validates the emitted module.
func mustCompileEntries(t *testing.T, entries []config.PatternEntry, opts ...CompileOptions) {
	t.Helper()
	wasm, _, err := Compile(entries, 0, true, opts...)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if !bytes.HasPrefix(wasm, wasmMagic) {
		t.Fatalf("Compile: output is not a valid WASM module (len=%d)", len(wasm))
	}
	validateWASM(t, wasm)
}

func TestCompileIntegrationDFA(t *testing.T) {
	t.Run("match_only", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}})
	})
	t.Run("find_only", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", FindFunc: "f"}})
	})
	t.Run("match_and_find", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", MatchFunc: "m", FindFunc: "f"}})
	})
	t.Run("find_word_boundary", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `\bfoo\b`, FindFunc: "f"}})
	})
	t.Run("find_lit_anchor", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `.*foo.*`, FindFunc: "f"}})
	})
	// Alternation with 2 first bytes and selective tails → T1/T2/T3 Teddy tables.
	t.Run("find_teddy_t3", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `(http|ftp)://[^\s]+`, FindFunc: "f"}})
	})
	t.Run("no_func_entry", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc"}})
	})
	t.Run("multiple_entries", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{
			{Regexp: "abc", MatchFunc: "m1"},
			{Regexp: "def", FindFunc: "f2"},
		})
	})
}

func TestCompileIntegrationTDFA(t *testing.T) {
	t.Run("groups", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "(a)(b)", GroupsFunc: "g"}})
	})
	t.Run("named_groups", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "(?<x>a)(?<y>b)", GroupsFunc: "g"}})
	})
	t.Run("find_and_groups", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "(a+)(b+)", FindFunc: "f", GroupsFunc: "g"}})
	})
	t.Run("match_and_groups", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "(a)(b)", MatchFunc: "m", GroupsFunc: "g"}})
	})
	t.Run("anchored_groups", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "^(a)(b)$", GroupsFunc: "g"}})
	})
}

func TestCompileIntegrationBacktrack(t *testing.T) {
	t.Run("groups_forced", func(t *testing.T) {
		_, _, err := CompileForced(
			[]config.PatternEntry{{Regexp: "(a)(b)", GroupsFunc: "g"}},
			0, true, EngineBacktrack,
		)
		if err != nil {
			t.Fatalf("CompileForced(BT groups): %v", err)
		}
	})
	t.Run("named_groups_forced", func(t *testing.T) {
		_, _, err := CompileForced(
			[]config.PatternEntry{{Regexp: "(?<x>a)(?<y>b)", GroupsFunc: "g"}},
			0, true, EngineBacktrack,
		)
		if err != nil {
			t.Fatalf("CompileForced(BT named_groups): %v", err)
		}
	})
	t.Run("natural_bt_nongreedy", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "(a+?)(b)", GroupsFunc: "g"}})
	})
	t.Run("match_dfa_overflow", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}}, CompileOptions{MaxDFAStates: 1})
	})
	t.Run("find_dfa_overflow", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", FindFunc: "f"}}, CompileOptions{MaxDFAStates: 1})
	})
	// btCheckRuneRanges: char-class range in backtracking engine.
	t.Run("bt_char_range", func(t *testing.T) {
		_, _, err := CompileForced(
			[]config.PatternEntry{{Regexp: "([a-z]+)", GroupsFunc: "g"}},
			0, true, EngineBacktrack,
		)
		if err != nil {
			t.Fatalf("CompileForced(BT char range): %v", err)
		}
	})
	// btWordBoundary: word-boundary assertion in backtracking engine.
	t.Run("bt_word_boundary", func(t *testing.T) {
		_, _, err := CompileForced(
			[]config.PatternEntry{{Regexp: `(\bfoo\b)`, GroupsFunc: "g"}},
			0, true, EngineBacktrack,
		)
		if err != nil {
			t.Fatalf("CompileForced(BT word boundary): %v", err)
		}
	})
	// btFoldRune: case-insensitive single-character match in backtracking engine.
	t.Run("bt_case_fold_char", func(t *testing.T) {
		_, _, err := CompileForced(
			[]config.PatternEntry{{Regexp: "((?i:a)+)", GroupsFunc: "g"}},
			0, true, EngineBacktrack,
		)
		if err != nil {
			t.Fatalf("CompileForced(BT case-fold): %v", err)
		}
	})
	// buildBTScanTables: BT find mode (no-capture find path).
	t.Run("bt_find_mode", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "[a-z]+", FindFunc: "f"}}, CompileOptions{MaxDFAStates: 1})
	})
	// A non-greedy loop with a zero-matchable body is a zero-width cycle: the
	// memoised fallback body alone.
	t.Run("bt_memo_nongreedy_loop", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "((?:a*?)+)", GroupsFunc: "g"}})
	})
}

// noHybridOpts returns CompileOptions that disable the hybrid/compiled-DFA dispatch,
// forcing buildMatchBody and buildAnchoredFindBody / buildFindBody to be exercised.
func noHybridOpts() CompileOptions {
	return CompileOptions{CompiledDFAThreshold: -1}
}

func TestReverseRegexp(t *testing.T) {
	parse := func(pattern string) *syntax.Regexp {
		t.Helper()
		re, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatalf("Parse(%q): %v", pattern, err)
		}
		return re
	}

	t.Run("literal reversed", func(t *testing.T) {
		re := parse("abc")
		rev := reverseRegexp(re)
		// Traversal: find the OpLiteral node and check its runes are reversed.
		var check func(*syntax.Regexp)
		check = func(r *syntax.Regexp) {
			if r.Op == syntax.OpLiteral {
				runes := r.Rune
				if len(runes) >= 2 && runes[0] != 'c' {
					t.Errorf("reversed literal runes[0] = %c, want c", runes[0])
				}
			}
			for _, sub := range r.Sub {
				check(sub)
			}
		}
		check(rev)
	})

	t.Run("concat reversed", func(t *testing.T) {
		// a[bc] → OpConcat{OpLiteral['a'], OpCharClass}
		// reversed → OpConcat{OpCharClass, OpLiteral['a']}
		re := parse("a[bc]")
		rev := reverseRegexp(re)
		if rev.Op != syntax.OpConcat {
			t.Fatalf("expected OpConcat, got %v", rev.Op)
		}
		if len(rev.Sub) != 2 {
			t.Fatalf("expected 2 subs, got %d", len(rev.Sub))
		}
		if rev.Sub[0].Op != syntax.OpCharClass {
			t.Errorf("sub[0] = %v, want OpCharClass", rev.Sub[0].Op)
		}
		if rev.Sub[1].Op != syntax.OpLiteral {
			t.Errorf("sub[1] = %v, want OpLiteral", rev.Sub[1].Op)
		}
	})

	t.Run("begin text becomes end text", func(t *testing.T) {
		re := parse(`\A`)
		rev := reverseRegexp(re)
		var found bool
		var check func(*syntax.Regexp)
		check = func(r *syntax.Regexp) {
			if r.Op == syntax.OpEndText {
				found = true
			}
			for _, sub := range r.Sub {
				check(sub)
			}
		}
		check(rev)
		if !found {
			t.Error("expected OpEndText after reversing OpBeginText, not found")
		}
	})

	t.Run("end text becomes begin text", func(t *testing.T) {
		re := parse(`\z`)
		rev := reverseRegexp(re)
		var found bool
		var check func(*syntax.Regexp)
		check = func(r *syntax.Regexp) {
			if r.Op == syntax.OpBeginText {
				found = true
			}
			for _, sub := range r.Sub {
				check(sub)
			}
		}
		check(rev)
		if !found {
			t.Error("expected OpBeginText after reversing OpEndText, not found")
		}
	})

	t.Run("star sub reversed", func(t *testing.T) {
		re := parse("(ab)*")
		rev := reverseRegexp(re)
		_ = rev // must not panic; sub structure recursively reversed
	})

	t.Run("char class unchanged", func(t *testing.T) {
		re := parse("[a-z]")
		rev := reverseRegexp(re)
		var check func(*syntax.Regexp)
		check = func(r *syntax.Regexp) {
			if r.Op == syntax.OpCharClass {
				if len(r.Rune) != len(re.Rune) {
					t.Errorf("char class runes changed after reverse: got %v", r.Rune)
				}
			}
			for _, sub := range r.Sub {
				check(sub)
			}
		}
		check(rev)
	})
}

func TestCompileEmbeddedMode(t *testing.T) {
	entries := []config.PatternEntry{
		{Regexp: "abc", MatchFunc: "m"},
		{Regexp: "(x)(y)", GroupsFunc: "g"},
	}
	wasm, _, err := Compile(entries, 0, false)
	if err != nil {
		t.Fatalf("Compile(embedded): %v", err)
	}
	if !bytes.HasPrefix(wasm, wasmMagic) {
		t.Fatalf("Compile(embedded): output is not a valid WASM module")
	}
	// Embedded mode must import memory from "main".
	if !bytes.Contains(wasm, []byte("main")) {
		t.Error(`Compile(embedded): missing "main" import module name`)
	}
	if !bytes.Contains(wasm, []byte("memory")) {
		t.Error(`Compile(embedded): missing "memory" import field name`)
	}
	// Standalone mode must NOT have the "main" import.
	wasmSA, _, err := Compile(entries, 0, true)
	if err != nil {
		t.Fatalf("Compile(standalone): %v", err)
	}
	if bytes.Contains(wasmSA, []byte("main")) {
		t.Error(`Compile(standalone): unexpected "main" import`)
	}
}

func TestCompileInvalidPattern(t *testing.T) {
	cases := []string{
		"[invalid", // unclosed character class
		"(?<>foo)", // empty group name
		"(?Pfoo)",  // malformed named group
	}
	for _, pat := range cases {
		_, _, err := Compile([]config.PatternEntry{{Regexp: pat, MatchFunc: "m"}}, 0, true)
		if err == nil {
			t.Errorf("Compile(%q): expected error, got nil", pat)
		}
	}
}

func TestCompileIntegrationNonHybridDFA(t *testing.T) {
	// buildMatchBody: non-hybrid match path (u8 simple).
	t.Run("match_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}}, noHybridOpts())
	})
	// buildAnchoredFindBody: non-hybrid anchored find (^ pattern).
	t.Run("find_anchored_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "^abc", FindFunc: "f"}}, noHybridOpts())
	})
	// buildFindBody: non-hybrid non-anchored find.
	t.Run("find_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", FindFunc: "f"}}, noHybridOpts())
	})
	// Non-hybrid match+find combined.
	t.Run("match_and_find_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "abc", MatchFunc: "m", FindFunc: "f"}}, noHybridOpts())
	})
	// buildAnchoredFindBody with word boundary.
	t.Run("find_anchored_word_boundary_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `^\bfoo`, FindFunc: "f"}}, noHybridOpts())
	})
	// buildLitAnchorFindBody / buildLitAnchorBackScanBody: literal-anchor find path.
	t.Run("find_lit_anchor_non_hybrid", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `.*foo.*`, FindFunc: "f"}}, noHybridOpts())
	})
}

func TestSelectEngineOptions(t *testing.T) {
	// MaxDFAStates: -1 disables TDFA → falls back to Backtrack for capture patterns.
	t.Run("max_dfa_states_disabled_forces_bt", func(t *testing.T) {
		got, err := SelectEngine("(a)(b)", CompileOptions{MaxDFAStates: -1})
		if err != nil {
			t.Fatalf("SelectEngine: %v", err)
		}
		if got != EngineBacktrack {
			t.Errorf("SelectEngine with MaxDFAStates=-1 = %v, want Backtrack", got)
		}
	})
	// MaxTDFARegs: -1 disables TDFA → falls back to Backtrack.
	t.Run("max_tdfa_regs_disabled_forces_bt", func(t *testing.T) {
		got, err := SelectEngine("(a)(b)", CompileOptions{MaxTDFARegs: -1})
		if err != nil {
			t.Fatalf("SelectEngine: %v", err)
		}
		if got != EngineBacktrack {
			t.Errorf("SelectEngine with MaxTDFARegs=-1 = %v, want Backtrack", got)
		}
	})
	// Negative CompiledDFAThreshold disables compiled dispatch → plain DFA.
	t.Run("compiled_dfa_threshold_disabled", func(t *testing.T) {
		got, err := SelectEngine("abc", CompileOptions{CompiledDFAThreshold: -1})
		if err != nil {
			t.Fatalf("SelectEngine: %v", err)
		}
		if got != EngineDFA {
			t.Errorf("SelectEngine with CompiledDFAThreshold=-1 = %v, want DFA", got)
		}
	})
}

func TestEngineTypeString(t *testing.T) {
	cases := []struct {
		e    EngineType
		want string
	}{
		{EngineDFA, "DFA"},
		{EngineCompiledDFA, "Compiled DFA"},
		{EngineTDFA, "TDFA"},
		{EngineBacktrack, "Backtracking"},
	}
	for _, c := range cases {
		if got := c.e.String(); got != c.want {
			t.Errorf("EngineType(%d).String() = %q, want %q", c.e, got, c.want)
		}
	}
}

func TestEngineTypeMethod(t *testing.T) {
	dfaEngine, err := compile(bytePat("abc"), CompileOptions{ForceEngine: EngineDFA})
	if err != nil {
		t.Fatalf("compile DFA: %v", err)
	}
	if dfaEngine.Type() != EngineDFA {
		t.Errorf("dfa.Type() = %v, want DFA", dfaEngine.Type())
	}

	re, err := syntax.Parse("(a+?)", syntax.Perl)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatalf("compile prog: %v", err)
	}
	btEngine := newBacktrack(byteProg(prog))
	if btEngine.Type() != EngineBacktrack {
		t.Errorf("backtrack.Type() = %v, want Backtracking", btEngine.Type())
	}
}

func TestCmdCompile(t *testing.T) {
	entries := []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}}

	t.Run("file output standalone", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "out.wasm")
		cfg := config.BuildConfig{Patterns: entries} // no Output field → standalone
		if err := CmdCompile(cfg, out); err != nil {
			t.Fatalf("CmdCompile: %v", err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !bytes.HasPrefix(data, wasmMagic) {
			t.Error("output is not valid WASM")
		}
	})

	t.Run("file output embedded", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "out.wasm")
		cfg := config.BuildConfig{Patterns: entries, Output: "final.wasm", ImportModule: "rx"} // Output set → embedded
		if err := CmdCompile(cfg, out); err != nil {
			t.Fatalf("CmdCompile: %v", err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !bytes.HasPrefix(data, wasmMagic) {
			t.Error("output is not valid WASM")
		}
		// An embedded module names the module its stubs import from, which
		// is what `regexped merge` names it by.
		if name, ok := utils.CustomSection(data, abi.ImportModuleSection); !ok || string(name) != "rx" {
			t.Errorf("import_module record = %q, %v; want \"rx\"", name, ok)
		}
		validateWASM(t, data)
	})

	t.Run("standalone carries no import_module record", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out.wasm")
		if err := CmdCompile(config.BuildConfig{Patterns: entries, ImportModule: "rx"}, out); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := utils.CustomSection(data, abi.ImportModuleSection); ok {
			t.Error("a standalone module, which is never merged, records an import_module")
		}
	})

	t.Run("stdout", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		orig := os.Stdout
		os.Stdout = w

		cfg := config.BuildConfig{Patterns: entries}
		compErr := CmdCompile(cfg, "-")

		w.Close()
		os.Stdout = orig

		if compErr != nil {
			t.Fatalf("CmdCompile stdout: %v", compErr)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(r); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(buf.Bytes(), wasmMagic) {
			t.Error("stdout output is not valid WASM")
		}
	})
}

// TestCompileHybridAnchoredFind exercises buildHybridAnchoredFindBody —
// anchored (^) find with compiled DFA dispatch (default options, small DFA).
// ^[a-z]+ has no interior literal anchor so findLitAnchorPoint returns nil,
// falling through to appendFindCodeEntry which picks buildHybridAnchoredFindBody.
func TestCompileHybridAnchoredFind(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `^[a-z]+`, FindFunc: "f"}})
}

// TestCompileU16DFA exercises the u16 DFA table path (appendTableLoad16u) by
// compiling a pattern whose DFA has > 256 states.
func TestCompileU16DFA(t *testing.T) {
	// a{512} produces a linear DFA with 514 states (> 256 → u16 table).
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "a{512}", MatchFunc: "m"}},
		CompileOptions{MaxDFAStates: 100000})
}

// TestCompileBTMatchMemo exercises the memoised fallback match body — BT for
// the match path when the DFA is forced too large and the program has a
// zero-width cycle, so the fallback answers every call.
// The trailing `b` forces the LL DFA to have >1 states (preventing the
// (?:a?)+? part from collapsing to a single state), while the (?:a?)+?
// prefix supplies the cycle. MaxDFAStates=1 forces BT fallback.
func TestCompileBTMatchMemo(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "(?:a?)+?b", MatchFunc: "m"}},
		CompileOptions{MaxDFAStates: 1})
}

// TestCompileBTFindMemo is TestCompileBTMatchMemo for the find path: the LF DFA
// forced too large and a zero-width cycle, so the memoised fallback find body.
func TestCompileBTFindMemo(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "(?:a?)+?", FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 1})
}

// TestCompileMatchBodyCompressed exercises the u8 compressed path in buildMatchBody.
// a{130} produces ~132 DFA states: 132*256 = 33792 > 32KB → useCompression=true.
// noHybridOpts forces the non-hybrid (non-compiled-DFA) match body path.
func TestCompileMatchBodyCompressed(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "a{130}", MatchFunc: "m"}},
		CompileOptions{MaxDFAStates: 100000, CompiledDFAThreshold: -1})
}

// TestCompileMatchBodyImmediateAccept compiles a pattern whose start state is
// immediate-accepting (a* matches empty at position 0) through the non-hybrid
// match body.
//
// It does NOT exercise an immediate-accept check, despite the name: match mode
// is compiled LL, and buildDFALayout raises hasImmAccept only under LF, so the
// match body has never emitted one. (The original comment here claimed the
// opposite; coverage showed the branch at 0.) The dead plumbing was removed in
// 2026-08-18. Kept as a compile smoke test
// for the empty-match-at-start shape.
func TestCompileMatchBodyImmediateAccept(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "a*", MatchFunc: "m"}},
		CompileOptions{CompiledDFAThreshold: -1})
}

// TestCompileDFADataSegmentsNewlineBoundary exercises the midAcceptNLBytes path
// in dfaDataSegments. (?m:foo$) has hasNewlineBoundary=true.
func TestCompileDFADataSegmentsNewlineBoundary(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `(?m:foo$)`, FindFunc: "f"}})
}

// TestCompileBTInstHandlerAnyRune exercises InstRuneAny and InstRuneAnyNotNL
// in emitBTInstHandler. (?s:.+) uses InstRuneAny (DOTALL), .+ uses InstRuneAnyNotNL.
// The trailing empty group gives groups_func a capture group without making
// the pattern one whole capture, which a shortcut would serve instead.
func TestCompileBTInstHandlerAnyRune(t *testing.T) {
	_, _, err := CompileForced(
		[]config.PatternEntry{{Regexp: "(?s:.+)()", GroupsFunc: "g"}},
		0, true, EngineBacktrack,
	)
	if err != nil {
		t.Fatalf("CompileForced((?s:.+) BT): %v", err)
	}
	_, _, err = CompileForced(
		[]config.PatternEntry{{Regexp: ".+()", GroupsFunc: "g"}},
		0, true, EngineBacktrack,
	)
	if err != nil {
		t.Fatalf("CompileForced(.+ BT): %v", err)
	}
}

// TestCompileBTInstHandlerNonLoopAlt exercises the non-loop alternation path
// (btPushFrame) in emitBTInstHandler. (a|b) has an Alt that is not a loop.
func TestCompileBTInstHandlerNonLoopAlt(t *testing.T) {
	_, _, err := CompileForced(
		[]config.PatternEntry{{Regexp: "(a|b)", GroupsFunc: "g"}},
		0, true, EngineBacktrack,
	)
	if err != nil {
		t.Fatalf("CompileForced((a|b) BT): %v", err)
	}
}

// TestCompileAnchoredFindBodyNLBoundary exercises the hasNewlineBoundary path in
// buildAnchoredFindBody (u8 simple path). ^[a-z]+(?m:$): ^ anchors the find,
// (?m:$) sets hasNewlineBoundary=true; [a-z] has no fixed literal so
// findLitAnchorPoint returns nil and appendFindCodeEntry reaches buildAnchoredFindBody.
func TestCompileAnchoredFindBodyNLBoundary(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `^[a-z]+(?m:$)`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileAnchoredFindBodyCompressedNL exercises the useU8&&useCompression path in
// buildAnchoredFindBody. ^[a-z]{130}(?m:$): ~132 DFA states → table >32KB → useCompression=true.
func TestCompileAnchoredFindBodyCompressedNL(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `^[a-z]{130}(?m:$)`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileAnchoredFindBodyU16NL exercises the u16 path in buildAnchoredFindBody.
// ^[a-z]{512}(?m:$): ~513 DFA states > 256 → useU8=false → u16 table path.
func TestCompileAnchoredFindBodyU16NL(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `^[a-z]{512}(?m:$)`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileFindBodyFlags exercises flag-dependent branches in buildFindBody
// (non-hybrid mode), each requiring a specific DFA property.
func TestCompileFindBodyFlags(t *testing.T) {
	// hasImmAccept: a* accepts the empty string → immediateAccept at start state.
	t.Run("imm_accept", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "a*", FindFunc: "f"}}, noHybridOpts())
	})
	// hasWordBoundary: non-anchored find with \b emits word-char table and midAcceptW/NW.
	t.Run("word_boundary", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `\bfoo\b`, FindFunc: "f"}}, noHybridOpts())
	})
	// hasNewlineBoundary: (?m:$) emits midAcceptNL table.
	t.Run("newline_boundary", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `(?m:foo$)`, FindFunc: "f"}}, noHybridOpts())
	})
	// useMandatoryLit: pattern has a mandatory interior literal ("://") with no fixed prefix.
	t.Run("mandatory_lit", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `[a-z]+://\S+`, FindFunc: "f"}}, noHybridOpts())
	})
}

// TestCompileAnchoredFindBodyFlags exercises flag-dependent branches in buildAnchoredFindBody
// (non-hybrid mode).
func TestCompileAnchoredFindBodyFlags(t *testing.T) {
	// hasImmAccept: ^a* is anchored and has immediateAccept at the start state.
	t.Run("imm_accept", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: "^a*", FindFunc: "f"}}, noHybridOpts())
	})
	// hasNewlineBoundary: \A anchors the find; (?m:$) adds EmptyEndLine → midAcceptNL.
	// midStartNewline is dead because \A requires ecBeginText which ecBeginLine cannot satisfy.
	t.Run("newline_boundary", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `\Afoo(?m:$)`, FindFunc: "f"}}, noHybridOpts())
	})
}

// TestCompileHybridMatchBodyCompressed exercises the useCompression branch in buildHybridMatchBody.
// a{130} produces ~132 states: 132×256 = 33 792 > 32 KB → useCompression=true;
// 133 states ≤ default threshold 256 → useHybridDispatch=true.
func TestCompileHybridMatchBodyCompressed(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "a{130}", MatchFunc: "m"}},
		CompileOptions{MaxDFAStates: 100000})
}

// TestCompileHybridMatchBodyImmAccept exercises the hasImmAccept branch in buildHybridMatchBody.
// a* accepts the empty string → immediateAccept at start state → hybrid match with hasImmAccept=true.
func TestCompileHybridMatchBodyImmAccept(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "a*", MatchFunc: "m"}})
}

// TestCompileEmbeddedFindPaths exercises tableMemIdx=1 branches in the DFA find WASM emitter.
func TestCompileEmbeddedFindPaths(t *testing.T) {
	embed := func(t *testing.T, entries []config.PatternEntry, opts ...CompileOptions) {
		t.Helper()
		var o CompileOptions
		if len(opts) > 0 {
			o = opts[0]
		}
		wasm, _, err := Compile(entries, 0, false, o)
		if err != nil {
			t.Fatalf("Compile(embedded): %v", err)
		}
		if !bytes.HasPrefix(wasm, wasmMagic) {
			t.Fatal("output is not a valid WASM module")
		}
	}
	// appendTableLoad16u tableMemIdx=1: u16 find (>256 states) in embedded mode.
	t.Run("u16_find", func(t *testing.T) {
		embed(t, []config.PatternEntry{{Regexp: "a{512}", FindFunc: "f"}},
			CompileOptions{MaxDFAStates: 100000})
	})
	// appendTableVLoad tableMemIdx=1: Teddy find in embedded mode.
	// (foo|bar)[0-9]+ has 2 first bytes (f/b), no mandatory interior literal →
	// useMandatoryLit=false → emitOuterPrologue → Teddy VLoad with tableMemIdx=1.
	t.Run("teddy_find", func(t *testing.T) {
		embed(t, []config.PatternEntry{{Regexp: `(foo|bar)[0-9]+`, FindFunc: "f"}})
	})
	// word char table with tableMemIdx=1: word boundary find in embedded mode.
	t.Run("word_boundary_find", func(t *testing.T) {
		embed(t, []config.PatternEntry{{Regexp: `\bfoo\b`, FindFunc: "f"}})
	})
	// appendTableStore32/Store8 tableMemIdx=1: BT find fallback in embedded mode.
	t.Run("bt_find", func(t *testing.T) {
		embed(t, []config.PatternEntry{{Regexp: "(?:a?)+?", FindFunc: "f"}},
			CompileOptions{MaxDFAStates: 1})
	})
}

// TestCompileEmbeddedBTMatch exercises appendTableStore32/Load32 with tableMemIdx=1
// in the BT match (groups) path when compiled in embedded mode.
func TestCompileEmbeddedBTMatch(t *testing.T) {
	wasm, _, err := CompileForced(
		[]config.PatternEntry{{Regexp: "(a)(b)", GroupsFunc: "g"}},
		0, false, EngineBacktrack,
	)
	if err != nil {
		t.Fatalf("CompileForced(embedded BT match): %v", err)
	}
	if !bytes.HasPrefix(wasm, wasmMagic) {
		t.Fatal("output is not a valid WASM module")
	}
}

// TestStripSegCountEmpty exercises the len(data)==0 early return in stripSegCount.
func TestStripSegCountEmpty(t *testing.T) {
	data, n := stripSegCount(nil)
	if data != nil || n != 0 {
		t.Errorf("stripSegCount(nil) = (%v, %d), want (nil, 0)", data, n)
	}
}

// TestEngineTypeStringUnknown exercises the default case of EngineType.String().
func TestEngineTypeStringUnknown(t *testing.T) {
	if got := EngineType(99).String(); got == "" {
		t.Error("EngineType(99).String() returned empty string, want non-empty")
	}
}

// TestCompileBTInstHandlerEmptyWidth exercises the EmptyWidth cases in emitBTInstHandler
// that are only reached when captures are compiled with the BT engine.
func TestCompileBTInstHandlerEmptyWidth(t *testing.T) {
	// EmptyBeginLine: (?m:^) routes captures to BT via hasLineAnchors.
	t.Run("begin_line", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `((?m:^)a)`, GroupsFunc: "g"}})
	})
	// EmptyEndLine: (?m:$) routes captures to BT via hasLineAnchors.
	t.Run("end_line", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `(a(?m:$))`, GroupsFunc: "g"}})
	})
	// EmptyNoWordBoundary: \B routes captures to BT via hasWordBoundary.
	t.Run("no_word_boundary", func(t *testing.T) {
		mustCompileEntries(t, []config.PatternEntry{{Regexp: `(a\Bb)`, GroupsFunc: "g"}})
	})
}

// TestCompileFindBodyWBNoPrefix exercises the word-boundary prev-byte state-selection
// path in buildFindBody's emitOuterPrologue. \b[a-z] has hasWordBoundary=true and an
// empty computePrefix (char class has many first bytes), so the OnMatch callback takes
// the "check previous byte" branch rather than the fixed-prefix branch.
func TestCompileFindBodyWBNoPrefix(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `\b[a-z]`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileFindBodyMandLitWBNL exercises the mandatory-literal DFA prologue
// (emitDFAPrologue) when both hasWordBoundary and hasNewlineBoundary are true.
// (?m:\b[a-z]{1,5}foo$) finds "foo" as mandatory literal (minOff=1, maxOff=5),
// has an empty prefix (char class first bytes), and sets both flag bits.
func TestCompileFindBodyMandLitWBNL(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `(?m:\b[a-z]{1,5}foo$)`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileFindBodyCompressed exercises the u8-compressed non-anchored find path in
// buildFindBody. [a-z]{130} produces 131 DFA states: 131×256 = 33 536 B > 32 KB →
// useCompression=true, useU8=true. No fixed literal or prefix → non-mandatory-lit path.
func TestCompileFindBodyCompressed(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "[a-z]{130}", FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 100000, CompiledDFAThreshold: -1})
}

// TestCompileMultiEqSIMD exercises the multi-eq SIMD path in emitPrefixScan.
// [a-i]+ has exactly 9 distinct first bytes, which puts it in the 9–16 range
// that uses multi-eq rather than Teddy tables.
func TestCompileMultiEqSIMD(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "[a-i]+", FindFunc: "f"}}, noHybridOpts())
}

// TestCompileLitAnchorFindCompressed exercises the useCompression branch in
// buildLitAnchorFindBody. .*[a-z]{130}foo.* has "foo" as a lit-anchor point and a
// forward DFA with ~134 states (131 for [a-z]{130} + a few for foo), making the
// forward-scan table exceed 32 KB → useCompression=true in the forward layout.
func TestCompileLitAnchorFindCompressed(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `.*[a-z]{130}foo.*`, FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 100000, CompiledDFAThreshold: -1})
}

// TestCompileFindBodyU16 exercises the u16 (>256 states) non-anchored find path in
// buildFindBody. [a-z]{512} produces ~513 DFA states → useU8=false → u16 table path.
func TestCompileFindBodyU16(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "[a-z]{512}", FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 100000, CompiledDFAThreshold: -1})
}

// TestCompileFindBodyWBAndNL exercises buildFindBody when both hasWordBoundary and
// hasNewlineBoundary are true simultaneously. (?m:\bfoo$) has \b (word boundary)
// and (?m:$) (EmptyEndLine), causing both emitWBPreAcceptCheck and emitNLPreAcceptCheck
// to emit code in the same find loop body.
func TestCompileFindBodyWBAndNL(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `(?m:\bfoo$)`, FindFunc: "f"}}, noHybridOpts())
}

// TestCompileBTCaptureWithMemo exercises the memo locals of the capture path's
// fallback body. ((?:a?)+?) selects BT (non-greedy +?) and has a zero-width
// cycle (non-greedy loop with zero-matchable body a?), so the memoised fallback
// is the only body it gets.
func TestCompileBTCaptureWithMemo(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "((?:a?)+?)", GroupsFunc: "g"}})
}

// TestCompileNFAFirstBytesFold exercises the fold-case alternative byte path
// in nfaFirstBytes. (?i:abc) has first byte 'a' with fold alternative 'A'.
func TestCompileNFAFirstBytesFold(t *testing.T) {
	// FindFunc + MaxDFAStates=1 forces BT find fallback, which calls nfaFirstBytes.
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "(?i:abc)", FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 1})
}

// TestCompileBTScanTablesTeddy exercises Teddy nibble-table generation in
// buildBTScanTables. (a|b|c) has 3 first bytes (≤8) → 1-byte Teddy tables.
func TestCompileBTScanTablesTeddy(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "(a|b|c)x", FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 1})
}

// TestCompileBTFindBodyMandatoryLit exercises the mandatory-literal path in
// buildBTFindBody. [a-z]+://[^\s]+ has mandatory literal "://" with minOff=2.
func TestCompileBTFindBodyMandatoryLit(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: `[a-z]+://[^\s]+`, FindFunc: "f"}},
		CompileOptions{MaxDFAStates: 1})
}

// TestT3Triggered verifies that 4-byte Teddy tables are generated for patterns
// where the first-byte set is ≤8 and each successive byte is also selective.
// Patterns with a single unambiguous literal prefix use the hybrid-SIMD prefix
// scan instead (computePrefix returns a non-empty slice → Teddy is skipped).
func TestT3Triggered(t *testing.T) {
	cases := []struct {
		pattern string
		wantT1  bool
		wantT2  bool
		wantT3  bool
		desc    string
	}{
		// Two first bytes (h/f), then each has selective tails → T1, T2, T3 expected.
		{`(http|ftp)://[^\s]+`, true, true, true, "http|ftp alternation"},
		// Single-prefix patterns use computePrefix, not Teddy → no T* tables.
		{`ghp_[a-zA-Z0-9]{36}`, false, false, false, "single literal prefix ghp_"},
		{`AKIA[0-9A-Z]{16}`, false, false, false, "single literal prefix AKIA"},
		// Many first bytes → no Teddy at all.
		{`[a-z]+@[a-z]+`, false, false, false, "many first bytes"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.desc, func(t *testing.T) {
			re, err := syntax.Parse(tc.pattern, syntax.Perl|syntax.OneLine)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			re = re.Simplify()
			prog, err := syntax.Compile(re)
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			dfa, ok := newDFA(byteProg(prog), true, maxHelperDFAStates)
			if !ok {
				t.Fatalf("newDFA: state limit exceeded")
			}
			tbl := dfaTableFrom(dfa)
			l := buildDFALayout(dfaLayoutParams{
				t:                    tbl,
				tableBase:            0,
				needFind:             true,
				leftmostFirst:        true,
				compiledDFAThreshold: 0,
				useAcceptSideTable:   false,
				lmBareShufti:         false,
				lmNonMidShufti:       false,
				lmWideShufti:         false,
			})

			gotT1 := len(l.teddyT1LoBytes) > 0
			gotT2 := len(l.teddyT2LoBytes) > 0
			gotT3 := len(l.teddyT3LoBytes) > 0

			t.Logf("prefix=%q firstBytes=%d T1=%v T2=%v T3=%v", l.prefix, len(l.firstBytes), gotT1, gotT2, gotT3)

			if gotT1 != tc.wantT1 {
				t.Errorf("T1: got %v, want %v", gotT1, tc.wantT1)
			}
			if gotT2 != tc.wantT2 {
				t.Errorf("T2: got %v, want %v", gotT2, tc.wantT2)
			}
			if gotT3 != tc.wantT3 {
				t.Errorf("T3: got %v, want %v", gotT3, tc.wantT3)
			}
		})
	}
}

func TestCompile_ParseError(t *testing.T) {
	if _, err := compile(bytePat("[invalid")); err == nil {
		t.Error("compile(invalid): expected parse error, got nil")
	}
}

func TestCompile_UnicodeWithoutOpt(t *testing.T) {
	if _, err := compile(bytePat(`\p{Greek}`)); err == nil {
		t.Error("compile(\\p{Greek}): want Unicode error, got nil")
	}
}

// TestCompile_RejectsNonDFAEngine pins compile() as a DFA builder: asking it
// for another engine is a programming error, not a request it can serve.
func TestCompile_RejectsNonDFAEngine(t *testing.T) {
	for _, eng := range []EngineType{EngineTDFA, EngineCompiledDFA, EngineBacktrack} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("compile(ForceEngine=%v): want a panic", eng)
				}
			}()
			_, _ = compile(bytePat("abc"), CompileOptions{ForceEngine: eng})
		}()
	}
}

func TestNeedsUnicodeSupport(t *testing.T) {
	mkProg := func(t *testing.T, p string) *syntax.Prog {
		t.Helper()
		re, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			t.Fatalf("Parse(%q): %v", p, err)
		}
		prog, err := syntax.Compile(re.Simplify())
		if err != nil {
			t.Fatalf("Compile(%q): %v", p, err)
		}
		return prog
	}

	// Non-ASCII only → rejected.
	if !needsUnicodeSupport(mkProg(t, `\p{Greek}`)) {
		t.Error("needsUnicodeSupport(\\p{Greek}) = false, want true")
	}
	// Pure ASCII → accepted.
	if needsUnicodeSupport(mkProg(t, `[a-z]`)) {
		t.Error("needsUnicodeSupport([a-z]) = true, want false")
	}
	// MIXED ASCII + non-ASCII → rejected. This case asserted `false` until
	// 2026-09-01, which is precisely the silent divergence it hid: `[a-zé]+`
	// on "zzé" returned [0,2) where Go returns [0,4), because the engine
	// truncated é to a byte and the old `hasNonASCII && !hasASCII` gate let
	// the pattern through. Such a pattern now needs byte_mode.
	if !needsUnicodeSupport(mkProg(t, `[a-é]`)) {
		t.Error("needsUnicodeSupport([a-é]) = false, want true")
	}
	// The fold artifact, which must NOT be rejected: Go's parser expands
	// `(?i)` over a class eagerly, so this arrives carrying U+017F and
	// U+212A — runes the pattern never wrote, manufactured from its own
	// ASCII `s` and `k`. Rejecting it would reject `(?i)` over any letter
	// class.
	if needsUnicodeSupport(mkProg(t, `(?i:[a-z])`)) {
		t.Error("needsUnicodeSupport((?i:[a-z])) = true, want false")
	}
	// The same phenomenon reached through inst.Arg's FoldCase rather than an
	// expanded class.
	if needsUnicodeSupport(mkProg(t, `(?i)k`)) {
		t.Error("needsUnicodeSupport((?i)k) = true, want false")
	}
	// Byte mode moves the limit to 0xFF, not beyond it.
	if unsupportedRune(mkProg(t, `[a\x80]`), true) >= 0 {
		t.Error("unsupportedRune([a\\x80], byteMode) rejected, want accepted")
	}
	if got := unsupportedRune(mkProg(t, `[α-ω]`), true); got < 0 {
		t.Error("unsupportedRune([α-ω], byteMode) accepted, want rejected")
	}
	// A negated class names every rune up to U+0010FFFF and must stay legal
	// in both modes — rejecting it would reject `.` too.
	if needsUnicodeSupport(mkProg(t, `[^,]`)) {
		t.Error("needsUnicodeSupport([^,]) = true, want false")
	}
}

func TestCmdCompile_WithSets(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.wasm")
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{{Name: "p", Regexp: `foo\w+`}},
		Sets: []config.SetConfig{
			{Name: "s", Find: "s_all", Patterns: config.PatternSelector{All: true}},
		},
	}
	if err := CmdCompile(cfg, out); err != nil {
		t.Fatalf("CmdCompile(sets): %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.HasPrefix(data, wasmMagic) {
		t.Error("output is not valid WASM")
	}
}

// TestReportJSONCarriesTheSets pins that the JSON report — which replaced
// --diag-json — carries every set's composition at the full level, the
// module's counts, and nothing for a set-less config but an empty list.
func TestReportJSONCarriesTheSets(t *testing.T) {
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{
			{Name: "p1", Regexp: `foo\w+`},
			{Name: "p2", Regexp: `bar\d+`},
			{Name: "p3", Regexp: `(quux)`, GroupsFunc: "qg"},
		},
		Sets: []config.SetConfig{
			{Name: "s1", Find: "s1_all", Patterns: config.PatternSelector{All: true}},
			{Name: "s2", Find: "s2_any", Patterns: config.PatternSelector{Names: []string{"p1", "p2"}}},
		},
	}
	report := func(t *testing.T, cfg config.BuildConfig, level VerboseLevel) Report {
		t.Helper()
		rep := &Reporter{}
		if _, err := CompileModule(cfg, rep); err != nil {
			t.Fatalf("CompileModule: %v", err)
		}
		var b bytes.Buffer
		if err := rep.Write(&b, level, VerboseJSON); err != nil {
			t.Fatalf("Write: %v", err)
		}
		var out Report
		if err := json.Unmarshal(b.Bytes(), &out); err != nil {
			t.Fatalf("the report is not JSON: %v\n%s", err, b.Bytes())
		}
		return out
	}
	t.Run("full", func(t *testing.T) {
		r := report(t, cfg, VerboseFull)
		if r.Schema != ReportSchema || r.Level != VerboseFull || r.Module == nil {
			t.Fatalf("schema %d, level %q, module %v", r.Schema, r.Level, r.Module)
		}
		if r.Module.PatternsTotal != 3 || r.Module.InSet != 5 {
			t.Errorf("patterns_total %d, in_set %d; want 3, 5", r.Module.PatternsTotal, r.Module.InSet)
		}
		if len(r.Sets) != 2 || r.Sets[0].SetDiag == nil || r.Sets[0].Members != 3 || r.Sets[1].Members != 2 {
			t.Fatalf("sets: %+v", r.Sets)
		}
	})
	t.Run("brief", func(t *testing.T) {
		r := report(t, cfg, VerboseBrief)
		if r.Module != nil || len(r.Sets) != 2 || r.Sets[0].SetDiag != nil {
			t.Errorf("a brief report carries full fields: module %v, sets %+v", r.Module, r.Sets)
		}
	})
	t.Run("no sets", func(t *testing.T) {
		r := report(t, config.BuildConfig{Patterns: cfg.Patterns}, VerboseFull)
		if r.Sets == nil || len(r.Sets) != 0 {
			t.Errorf("sets = %v, want an empty list", r.Sets)
		}
	})
}

// TestCompileLenientAltFindBody exercises the Phase 2a lenient-alternation
// find body in compilePattern, reached when analyseLitChainAltLenient
// succeeds after the strict analysers fail, gated by
// shouldTryLitChainAlt(pattern). The real sql-inject perftest
// pattern's first branch contains a nested (?:OR|AND) alternation
// (OpAlternate), which makes shouldTryLitChainAlt bail out early and keep
// the pattern lit-chain-alt-eligible; confirmed live that
// compile_matrix_test.go's "lenient_alt_find_only" case does NOT trip this
// gate (its second branch's \s* is unbounded with no nested OpAlternate/
// OpQuest, so shouldTryLitChainAlt short-circuits to false first).
func TestCompileLenientAltFindBody(t *testing.T) {
	const pattern = `'\s*(?:OR|AND)\s+[0-9]+\s*=\s*[0-9]+|UNION\s+(?:ALL\s+)?SELECT|'\s*;\s*(?:DROP|TRUNCATE)\s+TABLE`
	if !shouldTryLitChainAlt(pattern) {
		t.Fatalf("shouldTryLitChainAlt(%q) = false, want true (test pattern no longer trips the lit-chain-alt gate)", pattern)
	}
	mustCompileEntries(t, []config.PatternEntry{{Regexp: pattern, FindFunc: "sql_inject_find"}})
}

// TestCompileTDFARegLimitExceededForced exercises the
// "ok && tt.numRegs > resolveMaxTDFARegs(&buildOpts)" fallback-to-Backtrack
// re-check in compilePattern. Only reachable when
// forceGroupsEngine bypasses the selector's own register estimate (unlike
// TestCompileTDFARegLimit, which goes through the normal, unforced
// selectBestEngine path and so never reaches TDFA construction at all for a
// register-starved MaxTDFARegs).
func TestCompileTDFARegLimitExceededForced(t *testing.T) {
	_, err := compilePattern(
		config.PatternEntry{Regexp: "(a)(b)(c)(d)(e)(f)", GroupsFunc: "g"},
		// The allocator: the pattern falls back to Backtracking, whose fallback
		// body reads the module's scratch globals.
		0, EngineTDFA, CompileOptions{MaxTDFARegs: 1, globals: &moduleGlobals{}},
	)
	if err != nil {
		t.Fatalf("compilePattern: %v", err)
	}
}

// TestCompileBTManyLoopsCompile pins shapes that two compile-time limits used
// to refuse: one on the number of per-loop trackers every backtrack frame
// carried (a wasmtime JIT-time cost), one on chains of loops whose body can
// match empty (a runtime cost in the trackers' replay). The trackers are gone,
// and with them what either limit measured, so each shape now compiles to a
// valid module — through find, match and groups alike.
//
// Measured when the limits were removed: the largest, 256 chained
// `(?:(?:$|l)*llllllll0)` through find, is a 327 KB module that wasmtime loads
// in about 0.5 s and that answers a 100 KB input in about 14 ms.
func TestCompileBTManyLoopsCompile(t *testing.T) {
	loops := func(n int) string { return strings.Repeat(`(?:(?:$|l)*llllllll0)`, n) }
	chain := `(?m:` + strings.Repeat(`(?:$|a)*`, 16) + `0$)`
	for _, c := range []struct {
		name  string
		entry config.PatternEntry
		opts  []CompileOptions
	}{
		{"find/114", config.PatternEntry{Regexp: loops(114), FindFunc: "f"}, nil},
		{"find/256", config.PatternEntry{Regexp: loops(256), FindFunc: "f"}, nil},
		{"match/114", config.PatternEntry{Regexp: loops(114), MatchFunc: "m"}, nil},
		{"groups/114", config.PatternEntry{Regexp: loops(114) + `(x)y`, GroupsFunc: "g"}, nil},
		{"groups/nullable-40", config.PatternEntry{Regexp: strings.Repeat(`(?:(?:$|a)*a)`, 40) + `(x)y`, GroupsFunc: "g"}, nil},
		{"find/chain-16", config.PatternEntry{Regexp: chain, FindFunc: "f"}, nil},
		{"match/chain-16", config.PatternEntry{Regexp: chain, MatchFunc: "m"}, []CompileOptions{{MaxDFAStates: 1}}},
		{"groups/chain-16", config.PatternEntry{Regexp: chain + `(x)y`, GroupsFunc: "g"}, nil},
		{"find/lazy-70", config.PatternEntry{Regexp: strings.Repeat(`(?:[a-z]+?)`, 70) + `0`, FindFunc: "f"}, []CompileOptions{{MaxDFAStates: 1}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, _, err := Compile([]config.PatternEntry{c.entry}, 65536, true, c.opts...)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			validateWASM(t, w)
		})
	}
}

// TestCompileFuzzRepro143548 directly regression-tests the fuzz-discovered
// hang:
// tools/fuzz/found/20260815-142901/143548-4c06db1f6419e310 and four
// byte-identical-root-cause siblings all hung `go test -fuzz` on
// `(?m:$*$*$*$*$*$*$*$*$*$*$*$*$*$*$*$*0$)` (16 chained `$*`) against a
// single-byte input, because compiling it succeeded but each `find` call
// took over a second — with no bound, since this project's "runtime over
// compile time" design principle means find-mode calls have no watchdog in
// production. A limit on chained nullable loops first rejected it at Compile()
// time.
//
// It now COMPILES: every `$*` repeats a body that only asserts, so
// collapseZeroWidthRepeats removes the whole chain and the pattern is `0$`,
// which never reaches Backtracking. The refusal was the mitigation; this is
// the fix, and the find call it produces costs 48 fuel on the repro's input.
func TestCompileFuzzRepro143548(t *testing.T) {
	pattern := `(?m:$*$*$*$*$*$*$*$*$*$*$*$*$*$*$*$*0$)`
	if _, _, err := Compile([]config.PatternEntry{{Regexp: pattern, FindFunc: "find"}}, 65536, true); err != nil {
		t.Fatalf("Compile: %v", err)
	}
}

// TestCompileFuzzRepro092700 directly regression-tests the fuzz-discovered
// crash: tools/fuzz/testdata/fuzz/FuzzCorrectness/
// 092700-8c386fe83b176a61 crashed `go test -fuzz` because compiling
// `(?:$*llllllll0){200}` succeeded but took ~6s of wasmtime JIT time with
// no bound, exceeding the fuzz worker's hang-classification threshold. The
// cost was the per-loop trackers every backtrack frame carried; a limit on
// their count refused the pattern for a while, and with the trackers gone it
// compiles again — to a module wasmtime loads in about 0.4 s. The loop is
// `(?:$|l)*` because the repro's own `$*` is now collapsed before any engine
// sees it (collapseZeroWidthRepeats).
func TestCompileFuzzRepro092700(t *testing.T) {
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `(?:(?:$|l)*llllllll0){200}`, FindFunc: "find"}}, 65536, true); err != nil {
		t.Fatalf("Compile: %v", err)
	}
}

// TestCollapseZeroWidthRepeats pins the rewrite that keeps a chain of repeated
// assertions off Backtracking's exponential empty-body-loop path. It asserts
// meaning rather than the printed form: Regexp.String owns the spelling, and a
// rewrite that prints differently but finds the same matches is still right.
func TestCollapseZeroWidthRepeats(t *testing.T) {
	collapsible := []string{
		`(?m:$*$*$*$*$*$*$*$*$*$*)*0$`,
		"(?m:$*$*$*$*$*$*$*$*$*$*<*)*\t$*$",
		"(?m:$*$*$*$*$*$*$*$*)*$*$*$*\x01*\x01$",
		`(?m:$*$*$*$*$*$*$*$*$*$*)*$dd*`,
		`(?m:$*0*$*\x01*$*$*$*$$*0*$*$*)*$*$* $*$`,
		`(?m:$*$*$*$*$*$*$+$+$*$*)*$*0$`,
		`a\b*b`,
		`a\b+b`,
		`x(?:^|$)+y`,
		`(?:\b\B)?z`,
		`(?:(?:)*)+q`,
		`a$*?b`,
		`a\b{2,5}\w`,
		`a\b{0,3}\w`,
	}
	kept := []string{
		`(\b)*a`,     // a capture group records where it matched
		`(?:$|a)*b`,  // the body can consume a byte
		`a*`,         // nothing zero-width at all
		`\b\w+\b`,    // assertions, but none repeated
		`(?:\b|x?)+`, // x? consumes
	}
	inputs := []string{"", "0", "D", "0\n", "\n0\n", "ab", "a b", "xy", "x\ny", "q", "z", "a\x01\n", "\t$", "dd", "a0b\n0"}

	for _, pat := range collapsible {
		out := collapseZeroWidthRepeats(bytePat(pat)).src
		if out == pat {
			t.Errorf("%q: not rewritten", pat)
			continue
		}
		re, err := syntax.Parse(out, syntax.Perl)
		if err != nil {
			t.Errorf("%q -> %q: does not parse: %v", pat, out, err)
			continue
		}
		if collapseZeroWidthRepeatsRe(re) {
			t.Errorf("%q -> %q: still holds a repeat of a zero-width body", pat, out)
		}
		want, got := regexp.MustCompile(pat), regexp.MustCompile(out)
		for _, in := range inputs {
			if w, g := want.FindAllStringIndex(in, -1), got.FindAllStringIndex(in, -1); !slices.EqualFunc(w, g, slices.Equal) {
				t.Errorf("%q -> %q over %q: matches %v, want %v", pat, out, in, g, w)
			}
		}
	}
	for _, pat := range kept {
		if out := collapseZeroWidthRepeats(bytePat(pat)).src; out != pat {
			t.Errorf("%q: rewritten to %q, want it untouched", pat, out)
		}
	}
}

// TestCompileNestedEmptyBodyLoopChain is the fuzz-found shape: a chain of `$*`
// under an outer `*`. The empty-body-loop-chain cap counts the loops but was
// calibrated on a
// flat chain, and nesting made the same count exponential again; with the
// repeats collapsed the pattern is `0$` and must compile without reaching
// Backtracking's loop guards at all.
func TestCompileNestedEmptyBodyLoopChain(t *testing.T) {
	pattern := `(?m:$*$*$*$*$*$*$*$*$*$*$*)*0$`
	for _, entry := range []config.PatternEntry{
		{Regexp: pattern, FindFunc: "f"},
		{Regexp: pattern, MatchFunc: "m"},
	} {
		if _, _, err := Compile([]config.PatternEntry{entry}, 65536, true); err != nil {
			t.Errorf("Compile(%+v): %v", entry, err)
		}
	}
}

// TestCompileBTCaptureWithMemoTwoGroups exercises the useMemo=true
// initialization block in buildBacktrackBody for the capture path.
// TestCompileBTCaptureWithMemo's pattern ((?:a?)+?) has a
// single capture spanning the whole pattern (MaxCap()==1) and is not
// itself ^-anchored, so the whole-pattern-single-capture shortcut
// (compile.go, isWholePatternSingleCapture) now intercepts it before it
// ever reaches TDFA/BT selection — confirmed live via isAnchoredFind/
// isWholePatternSingleCapture probing. ((?:a?)+?)(b) has two capture
// groups, so the shortcut's MaxCap()==1 requirement fails and the pattern
// reaches Backtracking's memoised fallback body as originally intended.
func TestCompileBTCaptureWithMemoTwoGroups(t *testing.T) {
	mustCompileEntries(t, []config.PatternEntry{{Regexp: "((?:a?)+?)(b)", GroupsFunc: "g"}})
}

// TestCompileEmbeddedLitAnchorTableMemIdx exercises the tableMemIdx = 1
// branch (!standalone) inside both the single-pattern lit-anchor and the
// alt-lit-anchor dispatch-body-generation paths in assembleModule.
// All existing lit-anchor/alt-lit-anchor tests use
// standalone=true; this compiles the same pattern shapes with
// standalone=false.
func TestCompileEmbeddedLitAnchorTableMemIdx(t *testing.T) {
	wasm, _, err := Compile([]config.PatternEntry{
		{Regexp: `[0-9]{8}ghp_[^\s]+`, FindFunc: "f1"},
		{Regexp: `[0-9]{8}ghp_[^\s]+|[a-f]{8}secret_[^\s]+|[0-9]{8}akey_[^\s]+`, FindFunc: "f2"},
	}, 0, false)
	if err != nil {
		t.Fatalf("Compile(embedded lit-anchor): %v", err)
	}
	if !bytes.HasPrefix(wasm, wasmMagic) {
		t.Fatal("output is not a valid WASM module")
	}
}

// TestCmdCompile_ErrorPaths exercises the four distinct error/IO branches in
// CmdCompile.
func TestCmdCompile_ErrorPaths(t *testing.T) {
	t.Run("compile_file_error_with_sets", func(t *testing.T) {
		cfg := config.BuildConfig{
			Patterns: []config.PatternEntry{{Name: "bad", Regexp: `[`}},
			Sets: []config.SetConfig{
				{Name: "s", Find: "f", Patterns: config.PatternSelector{All: true}},
			},
		}
		if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "out.wasm")); err == nil {
			t.Fatal("expected CompileFile error, got nil")
		}
	})
	t.Run("compile_error_no_sets", func(t *testing.T) {
		cfg := config.BuildConfig{
			Patterns: []config.PatternEntry{{Regexp: "[", MatchFunc: "m"}},
		}
		if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "out.wasm")); err == nil {
			t.Fatal("expected Compile error, got nil")
		}
	})
	t.Run("stdout_write_failure", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		w.Close() // both ends closed before use — write to w now fails safely, no SIGPIPE
		orig := os.Stdout
		os.Stdout = w
		cfg := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}}}
		compErr := CmdCompile(cfg, "-")
		os.Stdout = orig
		if compErr == nil {
			t.Fatal("expected stdout write error, got nil")
		}
	})
	t.Run("write_file_failure", func(t *testing.T) {
		cfg := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: "abc", MatchFunc: "m"}}}
		// A missing directory is made now; an output that IS a directory
		// still cannot be written.
		badPath := t.TempDir()
		if err := CmdCompile(cfg, badPath); err == nil {
			t.Fatal("expected os.WriteFile error, got nil")
		}
	})
}

// TestReportComesFromTheBuild pins that a config the build refuses gets no
// clean report: the report is filled by that build, so the two cannot
// disagree (the old --diag-json re-ran the set compile, and once described a
// set with a broken pattern quietly missing).
func TestReportComesFromTheBuild(t *testing.T) {
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{
			{Name: "bad", Regexp: `[`},
			{Name: "good", Regexp: `foo`},
		},
		Sets: []config.SetConfig{
			{Name: "s", Find: "f", Patterns: config.PatternSelector{All: true}},
		},
	}
	_, _, buildErr := CompileFile(cfg, "")
	if buildErr == nil {
		t.Fatal("CompileFile accepted an unparseable set member")
	}
	var b bytes.Buffer
	err := CmdCompileReport(cfg, filepath.Join(t.TempDir(), "out.wasm"), &b, VerboseFull, VerboseJSON)
	if err == nil || err.Error() != "compile: "+buildErr.Error() {
		t.Errorf("CmdCompileReport error %v, want the build's %v", err, buildErr)
	}
}

// TestBTWorkBudgetRejectsUnnamedNegative pins that a negative BTWorkBudget
// other than the two named knobs is an error at both entry points. btWorkK
// reads every negative value as "no counter", so without the check a stale
// constant compiles a module with no work budget and no fallback, silently.
func TestBTWorkBudgetRejectsUnnamedNegative(t *testing.T) {
	entries := []config.PatternEntry{{Regexp: `^(aa|a)*b`, GroupsFunc: "groups"}}
	for _, budget := range []int{0, 8, BTWorkBudgetOff, BTWorkBudgetForceFallback, -3} {
		wantErr := budget == -3
		_, _, err := Compile(entries, 0, true, CompileOptions{BTWorkBudget: budget})
		if got := errors.Is(err, errBTWorkBudget); got != wantErr || (!wantErr && err != nil) {
			t.Errorf("Compile, BTWorkBudget %d: err = %v, want error %v", budget, err, wantErr)
		}
		_, _, _, err = CompileFileOpts(config.BuildConfig{Patterns: entries}, "", CompileSetOptions{BTWorkBudget: budget})
		if got := errors.Is(err, errBTWorkBudget); got != wantErr || (!wantErr && err != nil) {
			t.Errorf("CompileFileOpts, BTWorkBudget %d: err = %v, want error %v", budget, err, wantErr)
		}
	}
}

// TestUnsupportedRuneRejection pins the contract the byte-mode parameter and
// its gate were built for.
//
// regexped is a byte engine, so a rune it cannot hold in a byte used to be
// silently truncated — five verified divergences from Go, of which four were
// reachable through the old `hasNonASCII && !hasASCII` gate. The rule now is:
//
//   - a rune NAMED AS A MEMBER above the mode's limit is a compile error;
//   - the limit is 127 by default and 0xFF under byte_mode;
//   - runes above 0xFF are rejected in both modes, since no byte holds one;
//   - case-fold artifacts of ASCII, and a range whose top endpoint is
//     U+10FFFF, name no member above the limit and stay legal — including a
//     negated class whose tail (?i) cut holes into at those artifacts, and
//     adjacent artifacts the parser merged into one range.
//
// TestWrittenFoldRunes pins the scan the rune gate reads a pattern's text
// with: which spellings write a rune, and which text only looks like one.
func TestWrittenFoldRunes(t *testing.T) {
	cases := []struct {
		pattern string
		limit   rune
		want    []rune
	}{
		{`abc`, 127, nil},
		{`ſ`, 127, []rune{0x17F}},
		{`\x{17f}x\x{212A}`, 127, []rune{0x17F, 0x212A}},
		{`\577`, 127, []rune{0x17F}},
		{`\0`, 127, nil},
		{`\Qſ\x{212A}\E`, 127, []rune{0x17F}},
		{`\Qa\x{212A}`, 127, nil},
		{`\\x{17F}\\577`, 127, nil},
		{`\x{17F`, 127, nil},
		{`\x{zz}`, 127, nil},
		{`é`, 127, nil},
		{`\x{3A9}`, 127, nil},
		{`\x{212B}`, 127, nil},
		{`\x{212B}`, 0xFF, []rune{0x212B}},
		{`a\`, 127, nil},
	}
	for _, c := range cases {
		got := writtenFoldRunes(c.pattern, c.limit)
		if len(got) != len(c.want) {
			t.Errorf("writtenFoldRunes(%q, %#x) = %v, want %U", c.pattern, c.limit, got, c.want)
			continue
		}
		for _, r := range c.want {
			if !got[r] {
				t.Errorf("writtenFoldRunes(%q, %#x) = %v, want %U", c.pattern, c.limit, got, c.want)
			}
		}
	}
}

func TestUnsupportedRuneRejection(t *testing.T) {
	cases := []struct {
		pattern              string
		rejectDef, rejectByt bool
		why                  string
	}{
		// Written non-ASCII: rejected in byte mode, legal as bytes.
		{`[a-zé]+`, true, false, "é truncated to a byte, [0,2) where Go gives [0,4)"},
		{`\xe9`, true, false, "matched a raw Latin-1 byte where Go matched nothing"},
		{`[a\x80]+`, true, false, "mixed byte escape riding along with ASCII"},
		{`[\x80-\xff]+`, true, false, "a byte range: the capability byte_mode exists to allow"},
		{`[\xc0-\xdf]`, true, false, "UTF-8 two-byte lead range"},

		// Above 0xFF: no byte can hold it, so no mode accepts it.
		{`\p{Greek}+`, true, true, "\\p classes compiled and dropped their runes"},
		{`[α-ω]+`, true, true, "explicit codepoints past the byte range"},
		{`\pL+`, true, true, "reaches past 0xFF even though its low members fit"},

		// Not "written" runes — must stay legal in both modes.
		{`(?i:[a-z]+)`, false, false, "Go expands (?i) classes eagerly: U+017F and U+212A are its artifacts"},
		{`(?i:([a-z]+)@([a-z]+))`, false, false, "same, with captures"},
		{`(?i)^\s*SELECT\b`, false, false, "fold orbit escaping 0xFF from an ASCII literal"},
		{`(?i)k`, false, false, "the Kelvin sign, declared byte semantics"},
		{`(?i)abc`, false, false, "plain ASCII folding"},
		{`[^,]+`, false, false, "a negated class names every rune; rejecting it would reject `.`"},
		// The same class in both spellings. See TestOpenEndedTailSpellings for
		// why no rule can separate them, and the one below for where the line
		// actually falls.
		{`[a-\x{10ffff}]+`, false, false, "an explicit range to U+10FFFF IS the complement of everything below"},
		{"[^\\x00-`]+", false, false, "the same class, spelled as a complement"},
		{`[a-\x{ffff}]+`, true, true, "a top endpoint below U+10FFFF names members no byte holds"},
		{`a.c`, false, false, "dot is one byte, declared byte semantics"},
		{`[a-z]+`, false, false, "plain ASCII"},
		{`\w+`, false, false, "plain ASCII class"},

		// (?i) over a NEGATED class: the parser leaves HOLES at U+017F and
		// U+212A (the artifacts of s and k), so the class arrives as
		// [\x7b-\x{17e}] [\x{180}-\x{2129}] [\x{212b}-\x{10ffff}] — no single
		// range reaches U+10FFFF from below the limit, and none is one rune.
		// Every one of these was refused, with a message pointing at byte_mode.
		{`(?i)[^a-z]+`, false, false, "holes at the fold artifacts of s and k"},
		{`(?i)\W+`, false, false, "\\W is a negated class; the same holes"},
		{`(?i)[^0-9A-Z_a-z]+`, false, false, "\\W spelled out"},
		{`(?i:[^k])`, false, false, "one hole, at U+212A"},
		{`(?i)[^s]x`, false, false, "one hole, at U+017F"},
		// Under byte_mode, (?i) over Latin-1 adds U+212B (Å, the Angstrom sign,
		// from å) next to U+212A (from k): the parser MERGES them into one
		// two-rune range, which the single-rune fold check did not cover.
		{`(?i)[A-Z_a-z\x7f-\xff]+`, true, false, "adjacent artifacts U+212A..U+212B merged into one range"},
		{`(?i)[\x7f-\xff]+`, true, false, "the Latin-1 range alone"},
		{`(?i)[^\xe0-\xfe]`, true, false, "a hole at U+212B, an artifact of å"},
		// Byte mode leaves out exactly the high bytes: the tail starts at
		// U+0100, the first rune no byte holds, so nothing above 0xFF is left
		// out. Refused before the hole rule; the ASCII bytes are what it means.
		{`[^\x80-\xff]`, true, false, "byte mode: the complement of the high bytes is the ASCII bytes"},
		// A rune the pattern WROTE stays refused, negated or not: the hole is
		// only an artifact when every member of its fold orbit is excluded too.
		{`[^ſ]`, true, true, "hand-written ſ: s and S are still IN the class"},
		{`[^\x{212A}]`, true, true, "hand-written Kelvin sign: k and K still in the class"},
		{`(?i)[^a-z\x{100}]`, true, true, "U+0100 has no fold partner below the limit"},
		// A WHOLE orbit written by hand compiles to exactly what (?i)
		// manufactures, so only the source text tells them apart: Go does not
		// match the input "ſ" with [^sSſ], and matches it with [sSſ] — a byte
		// engine can do neither.
		{`[^sSſ]`, true, true, "the whole orbit left out by hand"},
		{`[sSſ]`, true, true, "the whole orbit named by hand"},
		{`[kK\x{212A}]`, true, true, "the Kelvin sign's orbit, by escape"},
		{`[^kK\x{212A}]`, true, true, "the same, negated"},
		{`[sS\577]`, true, true, "ſ spelled as an octal escape"},
		{`(?i)[sſ]`, true, true, "(?i) or not, the byte engine cannot match the ſ written"},
		{`[åÅ\x{212B}]`, true, true, "byte mode: å's orbit by hand"},
		// A folded LITERAL is stored as the lowest rune of its orbit, so the
		// program of `(?i)ſ` names only `S`: the written rune is refused from
		// the text, or byte mode would never match the character written.
		{`(?i)ſ`, true, true, "folded literal stored as S; ſ never matched"},
		{`(?i)\x{17F}`, true, true, "the same, by escape"},
		{"(?i)\u212A", true, true, "the Kelvin sign as a folded literal, stored as K"},
		{`(?i)\x{212A}`, true, true, "the same, by escape"},
		{"(?i)\u212Aelvin", true, true, "a word starting with the Kelvin sign"},
		{`(?i)ſtraße`, true, true, "ſ refused under byte_mode too, whatever ß does"},
		// ...while ASCII text that merely LOOKS like such a spelling stays
		// legal, and so do (?i) artifacts the parser merged into a class
		// without the FoldCase flag.
		{`\\x{17F}`, false, false, "an escaped backslash, then plain text"},
		{`[0-9]|(?i)k`, false, false, "Go merges these into one class without FoldCase"},
		{`x|(?i:s)`, false, false, "the same, for s"},
	}

	// The byte gate's two settings: byte mode as the harnesses force it
	// (ForceByteMode, runes above 0x7F refused), and byte_mode (0x80-0xFF
	// are bytes). Left to resolve, every pattern here compiles: one the gate
	// refuses asks for Unicode mode.
	compileWith := func(pattern string, byteMode bool) error {
		e := config.PatternEntry{Regexp: pattern, FindFunc: "find", ByteMode: byteMode}
		_, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{ForceByteMode: !byteMode})
		return err
	}

	for _, c := range cases {
		e := config.PatternEntry{Regexp: c.pattern, FindFunc: "find"}
		if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{}); err != nil {
			t.Errorf("resolved %q: %v, want it compiled", c.pattern, err)
		}
		// Detection and refusal are one predicate: what byte mode refuses
		// asks for Unicode mode when left to resolve.
		if need, err := NeedsUnicodeSupport(c.pattern); err != nil || need != c.rejectDef {
			t.Errorf("NeedsUnicodeSupport(%q) = %v, %v; want %v (%s)", c.pattern, need, err, c.rejectDef, c.why)
		}
		if err := compileWith(c.pattern, false); (err != nil) != c.rejectDef {
			t.Errorf("byte mode %q: rejected=%v, want %v (%s) [%v]",
				c.pattern, err != nil, c.rejectDef, c.why, err)
		}
		if err := compileWith(c.pattern, true); (err != nil) != c.rejectByt {
			t.Errorf("byte_mode %q: rejected=%v, want %v (%s) [%v]",
				c.pattern, err != nil, c.rejectByt, c.why, err)
		}
	}
}

// TestUnsupportedRuneErrorText checks that a byte-mode rejection tells the
// reader which of the two situations they are in. The distinction is the
// whole point: one is a flag away, the other is out of the byte range
// altogether, and a single "contains Unicode features" message (what this
// replaced) said neither. Left to resolve, both patterns compile, in Unicode
// mode.
// TestGroupsWithoutCaptureGroupRefused: a groups_func on a pattern with no
// capture group that can take part in a match used to compile to a module with
// no groups export, which every stub calls; it is refused instead, in both
// modes.
func TestGroupsWithoutCaptureGroupRefused(t *testing.T) {
	for _, c := range []struct {
		pattern string
		opts    CompileOptions
	}{
		{`a*`, CompileOptions{ForceByteMode: true}},
		{`(?:(a){0})b`, CompileOptions{ForceByteMode: true}},
		{`\pL+`, CompileOptions{Unicode: true}},
	} {
		_, _, err := Compile([]config.PatternEntry{{Regexp: c.pattern, GroupsFunc: "g"}}, 65536, true, c.opts)
		if !errors.Is(err, ErrNoCaptureGroup) || !strings.Contains(err.Error(), `groups_func "g"`) {
			t.Errorf("Compile(%q, groups_func) = %v, want ErrNoCaptureGroup naming the export", c.pattern, err)
		}
	}
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `(a)*`, GroupsFunc: "g"}}, 65536, true, CompileOptions{ForceByteMode: true}); err != nil {
		t.Errorf("Compile((a)*, groups_func): %v", err)
	}
}

func TestUnsupportedRuneErrorText(t *testing.T) {
	byteMode := CompileOptions{ForceByteMode: true}
	e := config.PatternEntry{Regexp: `[a\x80]+`, FindFunc: "find"}
	_, _, err := Compile([]config.PatternEntry{e}, 65536, true, byteMode)
	if err == nil {
		t.Fatal("expected a rejection")
	}
	if !strings.Contains(err.Error(), "byte_mode") || !strings.Contains(err.Error(), "U+0080") {
		t.Errorf("a byte-range rejection must name the rune and the way out, got: %v", err)
	}
	if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{}); err != nil {
		t.Errorf("resolved: %v, want it compiled in Unicode mode", err)
	}

	e = config.PatternEntry{Regexp: `[α-ω]+`, FindFunc: "find"}
	_, _, err = Compile([]config.PatternEntry{e}, 65536, true, byteMode)
	if err == nil || !strings.Contains(err.Error(), "above U+00FF") || strings.Contains(err.Error(), "byte_mode") {
		t.Errorf("a rune above U+00FF must be named as such and must NOT suggest byte_mode, which cannot help: %v", err)
	}
	if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{}); err != nil {
		t.Errorf("resolved: %v, want it compiled in Unicode mode", err)
	}
}

// TestUnicodeOptionSetsUnicodeMode guards the option several selector tests
// depend on: CompileOptions.Unicode puts a pattern in Unicode mode without
// resolving it. Left to resolve, a pattern with a Unicode class reaches the
// same mode by itself; forced to byte mode it is refused.
func TestUnicodeOptionSetsUnicodeMode(t *testing.T) {
	if _, err := SelectEngine(`[α-ω]+`, CompileOptions{ForceByteMode: true}); err == nil {
		t.Error("SelectEngine([α-ω]+) accepted in byte mode, want rejected")
	}
	if _, err := SelectEngine(`[α-ω]+`, CompileOptions{}); err != nil {
		t.Errorf("SelectEngine([α-ω]+) left to resolve: %v, want Unicode mode", err)
	}
	if _, err := SelectEngine(`[α-ω]+`, CompileOptions{Unicode: true}); err != nil {
		t.Errorf("SelectEngine([α-ω]+) in Unicode mode: %v", err)
	}
}

// TestByteModeGateAppliesBeforeFastPaths pins the placement of the gate rather
// than only its rule.
//
// compilePattern chooses between a dozen emitters, and only some of them route
// through compile(), where the gate used to live alone. A literal-chain shape
// carrying a written non-ASCII rune therefore has to be rejected by the check
// at the top of compilePattern — otherwise a pattern's acceptability would
// depend on which emitter it happened to qualify for, which is exactly the
// kind of difference nobody would think to test for.
func TestByteModeGateAppliesBeforeFastPaths(t *testing.T) {
	// A literal chain (analyseLitChain territory) with a byte escape in it.
	for _, p := range []string{`caf\xe9[0-9]{8}`, `\xe9[0-9]{8}`, `AKIA[0-9A-Z\xe9]{16}`} {
		e := config.PatternEntry{Regexp: p, FindFunc: "find"}
		if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{ForceByteMode: true}); err == nil {
			t.Errorf("byte mode without byte_mode %q: accepted, want rejected before the fast path", p)
		}
		if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{}); err != nil {
			t.Errorf("resolved %q: %v, want it compiled in Unicode mode", p, err)
		}
		e.ByteMode = true
		if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{}); err != nil {
			t.Errorf("byte mode %q: %v", p, err)
		}
	}
}

// TestOpenEndedTailSpellings pins the boundary of the U+10FFFF exemption and
// the reason it cannot be drawn any tighter.
//
// A review asked for explicit range endpoints (`[a-\x{10ffff}]`) to be
// separated from parser-generated negated-class tails, on the grounds that the
// first is a rune the user wrote. They cannot be separated: Go applies negation
// while PARSING, so the complement spelling and the explicit spelling produce
// one identical AST and one identical rune pair long before this gate runs. A
// rule rejecting the explicit form would reject every negated class with it.
//
// Nor is anything lost by accepting them. The tail SATURATES at 0xFF in both
// modes rather than truncating at the mode's limit, so the class means "every
// byte from the low endpoint up" — exactly what the complement means to a byte
// engine. The accepted byte set is asserted, not just the acceptance: a change
// that truncated the tail at 0x7F would still compile, and would be a silent
// wrong answer.
//
// Where the line DOES fall is the top endpoint. `[a-\x{ffff}]` names members
// no byte can hold and is rejected in both modes.
func TestOpenEndedTailSpellings(t *testing.T) {
	const explicit = `[a-\x{10ffff}]`
	const complement = "[^\\x00-`]"

	// Same AST, so nothing downstream can tell them apart.
	pe, err := syntax.Parse(explicit, syntax.Perl)
	if err != nil {
		t.Fatalf("parse %q: %v", explicit, err)
	}
	pc, err := syntax.Parse(complement, syntax.Perl)
	if err != nil {
		t.Fatalf("parse %q: %v", complement, err)
	}
	if pe.String() != pc.String() {
		t.Errorf("%q and %q parse differently (%q vs %q) — the exemption could be narrowed after all",
			explicit, complement, pe.String(), pc.String())
	}

	// Same accepted bytes, saturating at 0xFF, in both modes.
	for _, byteMode := range []bool{false, true} {
		gotE := acceptedByteRange(t, explicit, byteMode)
		gotC := acceptedByteRange(t, complement, byteMode)
		if gotE != gotC {
			t.Errorf("byteMode=%v: %q accepts %s but %q accepts %s — one spelling compiles differently",
				byteMode, explicit, gotE, complement, gotC)
		}
		if want := "61..ff"; gotE != want {
			t.Errorf("byteMode=%v: %q accepts %s, want %s (the tail must saturate, not truncate)",
				byteMode, explicit, gotE, want)
		}
	}

	// And the endpoint below U+10FFFF is still rejected in byte mode, with
	// byte_mode or without (ForceByteMode, as a harness compiles).
	for _, byteMode := range []bool{false, true} {
		e := config.PatternEntry{Regexp: `[a-\x{ffff}]+`, FindFunc: "find", ByteMode: byteMode}
		if _, _, err := Compile([]config.PatternEntry{e}, 65536, true, CompileOptions{ForceByteMode: !byteMode}); err == nil {
			t.Errorf("byteMode=%v: [a-\\x{ffff}] accepted, want rejected", byteMode)
		}
	}
}

// acceptedByteRange reports the span of single bytes that reach an accepting
// state from the start state, as "lo..hi".
func acceptedByteRange(t *testing.T, pattern string, byteMode bool) string {
	t.Helper()
	m, err := compile(bytePat(pattern), CompileOptions{ForceEngine: EngineDFA, LeftmostFirst: true, ByteMode: byteMode})
	if err != nil {
		t.Fatalf("compile %q (byteMode=%v): %v", pattern, byteMode, err)
	}
	tbl := dfaTableFrom(m.(*dfa))
	lo, hi := -1, -1
	for b := 0; b < 256; b++ {
		ns := tbl.transitions[tbl.startState*256+b]
		if ns < 0 {
			continue
		}
		if _, ok := tbl.acceptStates[ns]; !ok {
			continue
		}
		if lo < 0 {
			lo = b
		}
		hi = b
	}
	if lo < 0 {
		return "none"
	}
	return fmt.Sprintf("%02x..%02x", lo, hi)
}

// minMaxLen's mode decides what a rune WEIGHS. In byte mode it is a byte:
// under `byte_mode: true` a rune 0x80-0xFF means exactly that byte and
// consumes one. In Unicode mode it is its UTF-8 encoding, 1 to 4 bytes, and a
// class or `.` weighs from its narrowest rune's encoding to its widest.
//
// Getting it wrong makes the function an OVER-estimate of the minimum or an
// UNDER-estimate of the maximum, and every caller reads it as a true bound —
// the exported find wrapper turns the minimum into an early exit, so an
// over-estimate refuses an input that matches.
//
// The end-to-end consequence is pinned in tools/fuzz (TestByteModeLengths-
// AcrossEmitters, TestUnicodeModeLengthsAcrossEmitters); this pins the
// function, so a caller added later cannot be misled by a value that was
// wrong before it ever reached them.
func TestMinMaxLenByteAndUnicodeMode(t *testing.T) {
	for _, tc := range []struct {
		pattern          string
		byteMin, byteMax int
		utf8Min, utf8Max int
		note             string
	}{
		{`\xe9ab`, 3, 3, 4, 4, "one high rune plus two ASCII"},
		{`\xe9\xe9`, 2, 2, 4, 4, "two high runes"},
		{`abc`, 3, 3, 3, 3, "pure ASCII is mode-independent"},
		{`\xe9{2}xy`, 4, 4, 6, 6, "counted repeat multiplies the width"},
		{`\xe9?ab`, 2, 3, 2, 4, "optional high rune moves only the maximum"},
		{`(?:\xe9ab|cd)`, 2, 3, 2, 4, "alternation takes min of mins, max of maxes"},
		{`é+`, 1, -1, 2, -1, "2-byte literal under a plus"},
		{`中+`, 1, -1, 3, -1, "3-byte literal"},
		{`𐀀+`, 1, -1, 4, -1, "4-byte literal"},
		// A class is one byte in byte mode; in Unicode mode it spans its
		// lowest rune's width to its highest's.
		{`[\x80-\xff]ab`, 3, 3, 4, 4, "a class of 2-byte runes only"},
		{`[a-z]+`, 1, -1, 1, -1, "unbounded stays unbounded"},
		{`[aé]`, 1, 1, 1, 2, "a class from ASCII to 2-byte"},
		{`[^a]`, 1, 1, 1, 4, "a negated class reaches U+10FFFF"},
		{`[\x{800}-\x{FFFF}]`, 1, 1, 3, 3, "a class entirely 3-byte has min 3"},
		{`\pL`, 1, 1, 1, 4, "a Unicode class"},
		{`[α-ω]{2}`, 2, 2, 4, 4, "a counted Greek class"},
		{`[a\x{D800}-\x{DFFF}]`, 1, 1, 1, 1, "a surrogate-only range weighs nothing"},
		{`[\x{D800}-\x{DFFF}]x`, 2, 2, 1, 1, "a class of surrogates only matches nothing"},
		{`.`, 1, 1, 1, 4, "dot"},
		{`(?s).`, 1, 1, 1, 4, "dot with s"},
		// A (?i) literal weighs its fold orbit's narrowest to widest.
		{`(?i)k`, 1, 1, 1, 3, "k folds to U+212A KELVIN SIGN"},
		{`(?i)s`, 1, 1, 1, 2, "s folds to U+017F LONG S"},
		{`(?i)é`, 1, 1, 2, 2, "é folds to É, both 2 bytes"},
		{`(?i)ok`, 2, 2, 2, 4, "a folded string sums per rune"},
		{`(?i)1`, 1, 1, 1, 1, "a rune with no fold"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			re, err := syntax.Parse(tc.pattern, syntax.Perl)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.pattern, err)
			}
			if gotMin, gotMax := byteTree(re).minMaxLen(); gotMin != tc.byteMin || gotMax != tc.byteMax {
				t.Errorf("byte mode: got (%d,%d), want (%d,%d) — %s",
					gotMin, gotMax, tc.byteMin, tc.byteMax, tc.note)
			}
			if gotMin, gotMax := unicodeTree(re).minMaxLen(); gotMin != tc.utf8Min || gotMax != tc.utf8Max {
				t.Errorf("Unicode mode: got (%d,%d), want (%d,%d) — %s",
					gotMin, gotMax, tc.utf8Min, tc.utf8Max, tc.note)
			}
		})
	}
}

// A pattern's minLen must be attached by compilePattern itself, not by one of
// its callers: CompileFile compiles a set config's per-pattern entries through
// the same function, and while minLen was set in compileAll only, those
// entries' find exports silently lost the early exit — the same pattern
// behaving differently depending on whether the config happened to declare a
// set.
func TestCompilePatternAttachesMinLen(t *testing.T) {
	for _, tc := range []struct {
		pattern  string
		byteMode bool
		want     int32
	}{
		{`foobar`, false, 6},
		{`\xe9ab`, true, 3},
		{`[a-z]{4}`, false, 4},
		{`a*`, false, 0}, // matches empty: no early exit to emit
	} {
		entry := configRegexEntryForMinLen(tc.pattern, tc.byteMode)
		p, err := compilePattern(entry, 0, 0, CompileOptions{})
		if err != nil {
			t.Fatalf("compile %q: %v", tc.pattern, err)
		}
		if p == nil {
			t.Fatalf("compile %q: no pattern", tc.pattern)
		}
		if p.minLen != tc.want {
			t.Errorf("%q (byteMode=%v): minLen = %d, want %d",
				tc.pattern, tc.byteMode, p.minLen, tc.want)
		}
	}
}

func configRegexEntryForMinLen(pattern string, byteMode bool) config.PatternEntry {
	return config.PatternEntry{Regexp: pattern, FindFunc: "find", ByteMode: byteMode}
}

// TestParseHints covers parseHints directly (40% covered without this — only
// one of the three outcomes was reached via existing tests).
func TestParseHints(t *testing.T) {
	cases := []struct {
		hints   []string
		want    LikelyMode
		wantSet bool
	}{
		{[]string{"prefer-match"}, LikelyMatch, true},
		{[]string{"prefer-no-match"}, LikelyNoMatch, true},
		{nil, LikelyNeutral, false},
		{[]string{}, LikelyNeutral, false},
		// Unrecognised entries fall through to the neutral/unset default —
		// config.ValidHints is what actually rejects bad YAML at load time.
		{[]string{"unknown"}, LikelyNeutral, false},
	}
	for _, c := range cases {
		mode, set := parseHints(c.hints)
		if mode != c.want || set != c.wantSet {
			t.Errorf("parseHints(%v) = (%v, %v), want (%v, %v)", c.hints, mode, set, c.want, c.wantSet)
		}
	}
}

// TestResolveHints covers resolveHints' precedence chain (75% covered
// without this): the first entry in the chain that expresses an explicit
// choice wins, regardless of position.
func TestResolveHints(t *testing.T) {
	t.Run("first_link_wins", func(t *testing.T) {
		got := resolveHints([]string{"prefer-match"}, []string{"prefer-no-match"})
		if got != LikelyMatch {
			t.Errorf("resolveHints(pattern=match, set=no-match) = %v, want LikelyMatch", got)
		}
	})
	t.Run("falls_through_to_second_link", func(t *testing.T) {
		got := resolveHints(nil, []string{"prefer-no-match"})
		if got != LikelyNoMatch {
			t.Errorf("resolveHints(pattern=unset, set=no-match) = %v, want LikelyNoMatch", got)
		}
	})
	t.Run("neutral_when_nothing_set", func(t *testing.T) {
		got := resolveHints(nil, nil)
		if got != LikelyNeutral {
			t.Errorf("resolveHints(unset, unset) = %v, want LikelyNeutral", got)
		}
	})
	t.Run("no_chain_links", func(t *testing.T) {
		if got := resolveHints(); got != LikelyNeutral {
			t.Errorf("resolveHints() = %v, want LikelyNeutral", got)
		}
	})
}

// TestPatternHintsOverridesCallerLikelyMode verifies the actual wiring in
// compilePattern (compile.go): a pattern's own `hints:` YAML field takes
// precedence over whatever LikelyMode the caller passed in CompileOptions.
// Observed via the same LikelyNoMatch-gated
// buildSimplePrefixCheckBody shortcut TestCompileLikelyNoMatchSimpleClassPrefix
// uses, but this time the mode comes from re.Hints, not CompileOptions,
// which is what's actually under test here.
func TestPatternHintsOverridesCallerLikelyMode(t *testing.T) {
	pattern := `[0-9]{8}ghp_[^\s]+`

	// Caller says neutral, but the pattern's own hint says no-match — the
	// hint must win and take the SIMD-verify shortcut.
	entry := config.PatternEntry{Regexp: pattern, FindFunc: "f", Hints: []string{"prefer-no-match"}}
	p, err := compilePattern(entry, 0, 0, CompileOptions{LikelyMode: LikelyNeutral})
	if err != nil {
		t.Fatalf("compilePattern: %v", err)
	}
	if p.litAnchorBackScanBody == nil {
		t.Fatal("expected the lit-anchor path to fire")
	}

	// The reverse: caller says no-match, but the pattern's own hint says
	// neutral — the hint must still win, so the shortcut must NOT fire.
	entryNeutralHint := config.PatternEntry{Regexp: pattern, FindFunc: "f", Hints: []string{}}
	pNeutral, err := compilePattern(entryNeutralHint, 0, 0, CompileOptions{LikelyMode: LikelyNoMatch})
	if err != nil {
		t.Fatalf("compilePattern (caller no-match, no pattern hint): %v", err)
	}
	// An empty hints list doesn't "set" anything (parseHints returns set=false),
	// so the caller's LikelyNoMatch should still apply here — both bodies
	// should therefore match (this is the non-override case, not
	// a mismatch check like the block above).
	if len(p.litAnchorBackScanBody) == 0 || len(pNeutral.litAnchorBackScanBody) == 0 {
		t.Fatal("expected both compiles to produce a lit-anchor backscan body")
	}

	entryOverride := config.PatternEntry{Regexp: pattern, FindFunc: "f", Hints: []string{"prefer-match"}}
	pOverride, err := compilePattern(entryOverride, 0, 0, CompileOptions{LikelyMode: LikelyNoMatch})
	if err != nil {
		t.Fatalf("compilePattern (caller no-match, pattern hint=match): %v", err)
	}
	if string(pOverride.litAnchorBackScanBody) == string(p.litAnchorBackScanBody) {
		t.Error("pattern hint 'prefer-match' should override the caller's LikelyNoMatch, but the shortcut still fired")
	}
}

// TestSetHintsSelectsShuftiFrontend verifies the wiring in CompileFile
// (set_emit.go): a set's own `hints: [prefer-no-match]` resolves through
// resolveHints(sc.Hints) into CompileSetOptions.LikelyMode, which is what
// TestCompileFile_ShuftiFrontend's "prefer-no-match" hint actually depends
// on. This test isolates that dependency by comparing hinted vs unhinted
// compiles of the identical pattern set directly through CompileSet, reading
// back the chosen frontend (cs.fe) rather than only checking the module
// compiles. The chosen literals' first-byte rarity sum is 66 (> the 40
// shuftiBeatsScalar threshold — digits and uppercase letters are "mid"
// rarity), so density alone would NOT select Shufti; only the LikelyNoMatch
// hint does.
//
// Shufti is only ever reachable through the SCALAR branch, so this test has
// to keep both literal frontends off the table to exercise the hint at all.
// It originally reached Shufti by accident: 33 literals blew the old 32-NODE
// AC cap and were silently demoted to scalar. Two
// measured changes have since taken that route away — the budget now holds a
// real automaton, and above the first-byte crossover bucketed Teddy
// beats AC outright — so the set is built with more literals than
// teddyMaxLiterals and compiled with ACBudgetBytes pinned to 1. What is
// asserted is the hint→LikelyMode→Shufti wiring, not a frontend ranking that
// measurement has overturned twice.
func TestSetHintsSelectsShuftiFrontend(t *testing.T) {
	// LOWERCASE on purpose. This alphabet was digits-and-uppercase until the
	// byte-rarity weights were corrected, at which point the density heuristic
	// started selecting Shufti for it unaided and the "unhinted" arm below
	// stopped asserting anything — rightly, since forcing Shufti on `[A-Z0-9]`
	// measures -79% on prose, so picking it unhinted is the correct call, not
	// a bug. What this test needs is a set the heuristic genuinely declines,
	// and dense lowercase is that set: sum 78 against a threshold of 40, and
	// measured at +13% if Shufti is forced on it.
	const alphabet = "abcdefghijklmnopqrstuvwxyz"
	// Above teddyMaxLiterals so Teddy declines; first bytes cycle the 26-char
	// alphabet, keeping the union inside Shufti's 17..64 band.
	n := teddyMaxLiterals + 1
	buildSpec := func(t *testing.T) (SetSpec, *dfaPool, *dfaPool) {
		t.Helper()
		var prefixPool, suffixPool dfaPool
		var patterns []*PatternInfo
		var patternIDs []int
		for i := 0; i < n; i++ {
			pat := fmt.Sprintf("%cq%02dx[a-z]+", alphabet[i%len(alphabet)], i)
			info, err := analyzePattern(config.PatternEntry{Regexp: pat}, &prefixPool, &suffixPool)
			if err != nil {
				t.Fatalf("analyzePattern(%q): %v", pat, err)
			}
			patterns = append(patterns, info)
			patternIDs = append(patternIDs, i)
		}
		return SetSpec{Name: "s", Find: "find_all", Patterns: patterns, PatternIDs: patternIDs}, &prefixPool, &suffixPool
	}

	// ACBudgetBytes: 1 puts AC out of budget so the scalar branch — the only
	// place Shufti is selected — is reached. See the doc comment above.
	noAC := func(lm LikelyMode) CompileSetOptions {
		return CompileSetOptions{LikelyMode: lm, ACBudgetBytes: 1}
	}

	specHinted, prefixPool, suffixPool := buildSpec(t)
	csHinted := CompileSet(specHinted, prefixPool, suffixPool, noAC(LikelyNoMatch))
	if csHinted.fe != frontendShufti {
		t.Errorf("CompileSet with LikelyNoMatch: fe = %v, want frontendShufti", csHinted.fe)
	}

	specUnhinted, prefixPool2, suffixPool2 := buildSpec(t)
	csUnhinted := CompileSet(specUnhinted, prefixPool2, suffixPool2, noAC(LikelyNeutral))
	if csUnhinted.fe == frontendShufti {
		t.Error("CompileSet without a LikelyNoMatch hint unexpectedly selected frontendShufti (density heuristic alone shouldn't for this byte set)")
	}

	// The default build takes AC for this set (it is past teddyMaxLiterals),
	// and the hint does not change that. Asserted explicitly so a future
	// change to the budget or to chooseLiteralFrontend surfaces here rather
	// than as a silent frontend downgrade.
	specDefault, prefixPool3, suffixPool3 := buildSpec(t)
	csDefault := CompileSet(specDefault, prefixPool3, suffixPool3, CompileSetOptions{LikelyMode: LikelyNoMatch})
	if csDefault.fe != frontendAC {
		t.Errorf("CompileSet with default budget: fe = %v, want frontendAC", csDefault.fe)
	}
}

// ── The --verbose reporter ─────────────────────────────────────────────────
//
// This is the only output that tells a user their pattern was DEMOTED to
// Backtracking by a state limit, or DROPPED from a set entirely. A dropped
// pattern is the expensive one: a set that does not contain a pattern does not
// report its matches, and nothing else says so.
//
// It is pure formatting over structs, so it is exactly testable — and it was
// almost entirely uncovered, because the unit tests never pass --verbose and
// the harnesses that do never assert on what it prints.

// TestReporterNilSafety pins the contract the compile path depends on: every
// method is nil-safe, so the emitters call them unconditionally and pay one
// nil check when reporting is off. A panic here is a panic in every compile
// that does NOT ask for a report.
func TestReporterNilSafety(t *testing.T) {
	var r *Reporter // nil
	r.Begin("n", "p")
	r.Engine(EngineDFA, "why")
	r.Limit("states", 1, 2)
	r.Note("note")
	r.Reason("reason")
	r.End()
	r.Render(&bytes.Buffer{})
	r.truncateNotes(r.noteMark())
	if r.HasEngine() {
		t.Error("nil Reporter reports HasEngine")
	}

	// Non-nil but with no scope open: same requirement, different branch.
	r2 := &Reporter{}
	r2.Engine(EngineDFA, "why")
	r2.Limit("states", 1, 2)
	r2.Note("note")
	r2.Reason("reason")
	r2.End()
	if r2.HasEngine() {
		t.Error("Reporter with no open scope reports HasEngine")
	}
	if len(r2.Patterns) != 0 {
		t.Errorf("closing an unopened scope recorded %d patterns", len(r2.Patterns))
	}
	// Render on an empty reporter must produce nothing at all, not a header.
	var b bytes.Buffer
	r2.Render(&b)
	if b.Len() != 0 {
		t.Errorf("empty Reporter rendered %q, want nothing", b.String())
	}
	// A nil writer is tolerated too.
	r2.Render(nil)
}

// TestReporterBeginFlushesOpenScope pins the property Begin's comment promises:
// a compile path that returns early between two Begins must not LOSE the first
// record. That is the whole reason Begin calls End.
func TestReporterBeginFlushesOpenScope(t *testing.T) {
	r := &Reporter{}
	r.Begin("first", "a+")
	r.Engine(EngineDFA, "no captures")
	r.Begin("second", "b+") // no End between them
	r.Engine(EngineBacktrack, "captures")
	r.End()
	if len(r.Patterns) != 2 {
		t.Fatalf("got %d patterns, want 2 — an open scope was dropped", len(r.Patterns))
	}
	if r.Patterns[0].Name != "first" || r.Patterns[1].Name != "second" {
		t.Errorf("scopes recorded out of order: %q, %q",
			r.Patterns[0].Name, r.Patterns[1].Name)
	}
}

// TestReporterHasEngine covers the predicate compilePattern uses to decide
// whether a later, more specific gate already named the engine.
func TestReporterHasEngine(t *testing.T) {
	r := &Reporter{}
	r.Begin("n", "p")
	if r.HasEngine() {
		t.Error("HasEngine before any Engine call")
	}
	r.Engine(EngineTDFA, "captures")
	if !r.HasEngine() {
		t.Error("HasEngine false after Engine")
	}
}

// TestReporterRenderPatterns walks every branch of the per-pattern half of
// Render: a named and an unnamed pattern, an engine with and without a reason,
// the no-engine arm in both its spellings, limits, and notes (which are sorted,
// so the emitters need not agree on an order).
func TestReporterRenderPatterns(t *testing.T) {
	r := &Reporter{}
	r.Begin("url", "https?://[^/]+/.*")
	r.Engine(EngineDFA, "no capture groups")
	r.Limit("dfa states", 1030, 1024)
	r.Note("zebra")
	r.Note("alpha")
	r.End()

	r.Begin("", strings.Repeat("x", 80)) // unnamed, and over the 60-col truncation
	r.Engine(EngineBacktrack, "")        // engine with no reason
	r.End()

	r.Begin("litchain", "AKIA[A-Z0-9]{16}")
	r.Reason("literal chain body") // no engine, but a reason
	r.End()

	r.Begin("skipped", "(?:)") // no engine and no reason
	r.End()

	var b bytes.Buffer
	r.Render(&b)
	out := b.String()

	for _, want := range []string{
		"Patterns (4)",
		"url",
		"engine: DFA — no capture groups",
		"limit:  dfa states 1030 of 1024",
		"opts:   alpha, zebra", // sorted, not insertion order
		"(unnamed)",
		"engine: Backtracking\n", // no reason, no em dash
		"engine: literal chain body",
		"engine: none",
		"…", // the truncation marker
	} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q\n--- got ---\n%s", want, out)
		}
	}
	// Truncation must cap the pattern column, not merely mark it.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "xxxx") && len(strings.TrimSpace(line)) > 90 {
			t.Errorf("pattern column not truncated: %q", line)
		}
	}
}

// TestReporterRenderSets covers the set half, including the drop lines that
// are the reason this reporter exists.
func TestReporterRenderSets(t *testing.T) {
	r := &Reporter{
		Sets: []SetDiag{{
			Name:         "creds",
			Frontend:     "teddy",
			Capabilities: []string{"find", "scan_any"},
			Overlapping:  true,
			IDSpaceSize:  9, // deliberately != len(Buckets), so the line prints
			Buckets: []BucketDiag{
				{
					ID: 0, Type: "merged", AcceptKind: "bitmask", Literal: "AKIA",
					Patterns: []PatternRef{{ID: 0, Name: "aws"}}, SuffixStates: 12, TableBytes: 340,
				},
				{
					ID: 1, Type: "fallback", AcceptKind: "bitmask", Literal: "",
					Patterns: []PatternRef{{ID: 1}}, SuffixStates: 4, TableBytes: 80,
				},
				{
					ID: 2, Type: "bt-fallback", AcceptKind: "bitmask", Literal: "",
					Patterns: []PatternRef{{ID: 2, Name: "ambig"}},
				},
			},
			// Members whose anchored pair runs on Backtracking.
			AnchoredBacktracking: []PatternRef{{ID: 10, Name: "anch"}, {ID: 8}}, // unnamed → "#8"
			FrontendDemotion:     &FrontendDemotionDiag{From: "ac", To: "shufti", Reason: "budget"},
			// Members served outside the buckets and the work counters: each
			// changes the set's cost by large factors and shows nowhere else.
			SplitMembers:             []int{3, 4},
			SplitBacktracking:        []int{4},
			ScanUnion:                &ScanUnionDiag{Direct: true, States: 17},
			InCallCounter:            true,
			WholeSetSweep:            &WholeSetSweepDiag{States: 40, Cells: 12},
			NoCacheSplitMembers:      []int{5, 6},
			NoCacheSplitBacktracking: []int{6},
		}, {
			Name:      "counted",
			Frontend:  "scalar",
			ScanUnion: &ScanUnionDiag{Counter: true, States: 9},
		}},
	}
	var b bytes.Buffer
	r.Render(&b)
	out := b.String()

	for _, want := range []string{
		`Set "creds"`,
		"frontend:   teddy",
		"capabilities: find, scan_any",
		"overlapping: true",
		"buckets:    3",
		"AKIA",
		"(fallback — no lite…", // truncated to the 24-col bucket-literal width
		// Each bucket names its engine: a Backtracking one used to read
		// exactly like the DFA fallback bucket above it.
		"#0   AKIA                     bitmask  DFA",
		"#1   (fallback — no lite…     bitmask  DFA",
		"#2   (fallback — no lite…     bitmask  Backtracking",
		"match_any/match_all on Backtracking (anchored DFA over the limits): anch, #8", // #8: the unnamed spelling
		"id space:   9",
		"DOWNGRADED frontend:",
		"split out (not provably linear; own linear search): #3 (start-anywhere), #4 (Backtracking)",
		"scan pair: one union automaton over every member (17 states)",
		"overlapping find: in-call counter sweeps the answer cache",
		"overlapping find: the answer cache sweeps a whole-set automaton (40 states, 12 cells)",
		"overlapping find without a usable cache: companion splits out #5 (start-anywhere), #6 (Backtracking)",
		"scan pair: work counter switching to a union automaton (9 states)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing %q\n--- got ---\n%s", want, out)
		}
	}
}

// TestReporterRenderSetOmissions is the negative half: the optional lines must
// be ABSENT when they have nothing to say, or the report becomes noise and the
// drop lines stop standing out.
func TestReporterRenderSetOmissions(t *testing.T) {
	r := &Reporter{
		Sets: []SetDiag{{
			Name: "plain", Frontend: "scalar",
			IDSpaceSize: 1,
			Buckets:     []BucketDiag{{ID: 0, Type: "singleton", AcceptKind: "bitmask", Literal: "x"}},
		}},
	}
	var b bytes.Buffer
	r.Render(&b)
	out := b.String()
	for _, unwanted := range []string{
		"capabilities:", "overlapping:", "dropped", "id space:", "DOWNGRADED",
	} {
		if strings.Contains(out, unwanted) {
			t.Errorf("render includes %q with nothing to report\n--- got ---\n%s", unwanted, out)
		}
	}
}

// TestTruncate pins the helper's boundary, since it decides a column width the
// two Render halves share.
func TestTruncate(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 5, "abc"},
		{"abcde", 5, "abcde"}, // exactly n is not truncated
		{"abcdef", 5, "ab…"},  // "…" is 3 bytes, so only 2 fit under n=5
		{"", 3, ""},
		// The cut must land on a RUNE boundary. Slicing by byte index here
		// produced "αα\xce…" — a lone lead byte, invalid UTF-8, printed
		// straight to the terminal.
		{"ααααα", 6, "α…"},
		{"日本語です", 9, "日本…"},
		// No room for anything but the marker.
		{"abcdef", 3, "…"},
		{"abcdef", 1, "…"},
	}
	for _, c := range cases {
		if got := truncate(c.in, c.n); got != c.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

// TestVerboseDFAConstructionLimit pins the one --verbose path with no table to
// report on. When newDFA's own ceiling fires, compilePattern holds a nil
// *dfaTable and only the demotion is knowable; reading numStates off it to fill
// the "DFA states N of M" line panicked, so `compile --verbose` crashed on
// exactly the pattern the flag exists to explain.
func TestVerboseDFAConstructionLimit(t *testing.T) {
	// Exponential subset construction: `.*a.{14}b` needs a state per
	// 15-byte window, far past newDFA's internal ceiling.
	re := config.PatternEntry{Name: "blowup", Regexp: `(?s).*a.{14}b`, FindFunc: "find"}
	rep := &Reporter{}
	if _, err := compilePattern(re, 0, 0, CompileOptions{Report: rep, MaxDFAStates: 64, globals: &moduleGlobals{}}); err != nil {
		t.Fatalf("compilePattern: %v", err)
	}
	if len(rep.Patterns) != 1 {
		t.Fatalf("reported %d patterns, want 1", len(rep.Patterns))
	}
	got := rep.Patterns[0]
	if got.Engine != EngineBacktrack {
		t.Errorf("engine = %v, want Backtracking", got.Engine)
	}
	if !strings.Contains(got.Reason, "state limit") {
		t.Errorf("reason = %q, want it to name the state limit", got.Reason)
	}
	// No table means no measurement: the limit line must be omitted rather
	// than invented.
	for _, l := range got.Limits {
		if strings.HasPrefix(l, "DFA states") {
			t.Errorf("reported %q with no table constructed", l)
		}
	}
}

func TestIsWholePatternSingleCapture_Accepts(t *testing.T) {
	cases := []string{
		`(\w+)`,
		`\b([a-z]+)\b`,
		`^(.*)$`,
		`(a+)`,
		`^(a+)`,
		`(a+)$`,
	}
	for _, pat := range cases {
		re, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			t.Fatalf("pattern=%q parse: %v", pat, err)
		}
		if !isWholePatternSingleCapture(re) {
			t.Errorf("pattern=%q: expected accept, got reject", pat)
		}
	}
}

func TestIsWholePatternSingleCapture_Rejects(t *testing.T) {
	cases := []string{
		`(a)(b)`,
		`((a))`,
		`x(a+)`,
		`(a+)x`,
		`(?m)^(a)$`,
		`a+`,      // no captures at all
		`(a)x(b)`, // multiple captures, neither spans the whole match
		`x(a+)y`,  // capture sandwiched between non-zero-width literals
	}
	for _, pat := range cases {
		re, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			t.Fatalf("pattern=%q parse: %v", pat, err)
		}
		if isWholePatternSingleCapture(re) {
			t.Errorf("pattern=%q: expected reject, got accept", pat)
		}
	}
}

// A groups export whose capture group can never participate — `(?:(a){0})` —
// gets NO capture body, so there is nothing for the exported
// (ptr, len, out_ptr, from) wrapper to call. Emitting one anyway produced a
// call to function index -1, which wasm-tools rejects as "function index out
// of bounds". Such a pattern is now refused before any body is built
// (ErrNoCaptureGroup); the two fixtures assert that, and the wrapper guard
// stays behind it.
//
// Found by `make groupsonly` on the RE2 corpus, at case 3931250 — the only
// configuration that compiles capture patterns with groups_func alone. Kept
// because the guard it checks is easy to drop again: three places (funcCount,
// the layout, the export/code sections) all have to agree that the wrapper is
// absent, and disagreeing produces a module that only fails at load.
// The guard is not optional politeness. Without it, `exec.Command` fails with
// "executable file not found in $PATH", CombinedOutput returns EMPTY, and every
// case reports `INVALID: ` with nothing after the colon — a module the compiler
// never got wrong, condemned by a missing validator. That is exactly how this
// read in GitHub Actions, where wasm-tools is not preinstalled: ten identical
// failures including plain `(a)`. The same guard is in the matrix sweeps and
// tools/fuzz/set_caps_test.go, and this was the one place in compile/
// that shelled out without it.
func TestGroupsWrapperValidWithoutCaptureBody(t *testing.T) {
	if _, err := exec.LookPath("wasm-tools"); err != nil {
		t.Skip("wasm-tools not in PATH: cannot validate the emitted modules")
	}
	// The two identical entries this loop used to build were a leftover from
	// `named_groups_func`, now retired — every pattern was
	// compiled and validated twice with the same config.
	for _, pat := range []string{`(?:(a){0})`, `(a){0}`} {
		if _, _, err := Compile([]config.PatternEntry{{Regexp: pat, GroupsFunc: "groups"}}, 65536, true); !errors.Is(err, ErrNoCaptureGroup) {
			t.Errorf("%-12q compile: %v, want ErrNoCaptureGroup", pat, err)
		}
	}
	pats := []string{`(a)`, `\A(a)(b)`, `\b(?<x>a)`}
	validated := 0
	for _, pat := range pats {
		w, _, err := Compile([]config.PatternEntry{{Regexp: pat, GroupsFunc: "groups"}}, 65536, true)
		if err != nil {
			// A FAILURE, not a logged note. These are fixtures the compiler is
			// expected to handle; treating a compile error as "skip this one"
			// let a regression take every fixture out of the run while the
			// test still passed.
			t.Errorf("%-12q compile: %v", pat, err)
			continue
		}
		f := t.TempDir() + "/m.wasm"
		if err := writeFile(f, w); err != nil {
			t.Fatal(err)
		}
		out, vErr := exec.Command("wasm-tools", "validate", "--features", "all", f).CombinedOutput()
		if vErr != nil {
			// vErr as well as out: a validation failure puts its
			// diagnostic in out, but a failure to RUN the validator
			// leaves out empty and says everything in vErr. Reporting
			// only out is what made the CI failure unreadable.
			t.Errorf("%-12q INVALID: %v\n%s", pat, vErr, out)
			continue
		}
		validated++
	}
	// The coverage this test claims, asserted rather than assumed: without it
	// a run that validated NOTHING is indistinguishable from a clean one.
	if validated != len(pats) {
		t.Errorf("validated %d of %d fixtures; the wrapper-validity coverage is incomplete",
			validated, len(pats))
	}
}

func writeFile(p string, b []byte) error {
	return os.WriteFile(p, b, 0644)
}

// twinLayout builds a find layout the way compilePattern does, with
// lnmAction5 set as a prefer-no-match compile would set it.
func twinLayout(t *testing.T, pattern string, lnm bool) (*dfaLayout, *dfaTable) {
	t.Helper()
	m, err := compile(bytePat(pattern), CompileOptions{
		MaxDFAStates: 4096, ForceEngine: EngineDFA, LeftmostFirst: true,
	})
	if err != nil {
		t.Fatalf("compile(%q): %v", pattern, err)
	}
	table := dfaTableFrom(m.(*dfa))
	l := buildDFALayout(dfaLayoutParams{
		t: table, tableBase: 0, needFind: true, leftmostFirst: true,
		compiledDFAThreshold: resolveCompiledDFAThreshold(&CompileOptions{}),
	})
	l.lnmAction5 = lnm
	return l, table
}

// TestFindNeutralTwinEmission pins WHEN a neutral twin is emitted and, just as
// importantly, when it is not.
//
// The twin exists so the adaptive dense switch can hand the rest of a call to a
// body with no gate at all, rather than paying two instructions per attempt for
// the remainder — ~40,000 of them on a 50 KB scan. It is worth emitting only
// where that switch exists, so the predicate here and the one inside
// emitPrefixScan have to agree; they are the same call to shuftiPrefixPlan for
// that reason.
//
// Both DISPATCH SHAPES are covered on purpose. `[a-zA-Z]{20,}` stays under the
// 256-state threshold and compiles through the hybrid (Compiled DFA) body;
// `[a-zA-Z]{300,}` does not, and takes the plain table-driven one. The two are
// separate emitters with separate params literals, and a field filled in only
// one of them is exactly how the chain probe and soleMidDominant each went
// silently dead on their own target pattern earlier.
func TestFindNeutralTwinEmission(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		lnm      bool
		wantTwin bool
		hybrid   bool
	}{
		{"hybrid, hinted", `[a-zA-Z]{20,}`, true, true, true},
		{"hybrid, neutral", `[a-zA-Z]{20,}`, false, false, true},
		{"plain dfa, hinted", `[a-zA-Z]{300,}`, true, true, false},
		{"plain dfa, neutral", `[a-zA-Z]{300,}`, false, false, false},
		// A mandatory literal fronts the scan, so there is no dense switch to
		// escape from and nothing to hand off to.
		{"mandatory literal", `ERROR[a-zA-Z]{20,}`, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, table := twinLayout(t, tc.pattern, tc.lnm)
			if l.useHybridDispatch != tc.hybrid {
				t.Fatalf("useHybridDispatch = %v, want %v — the case no longer "+
					"covers the dispatch shape it was written for",
					l.useHybridDispatch, tc.hybrid)
			}
			e := buildFindCodeEntry(l, table, findMandatoryLit(bytePat(tc.pattern)), 0)
			twin, patch := e.twin, e.twinPatch
			if (twin != nil) != tc.wantTwin {
				t.Errorf("twin emitted = %v, want %v", twin != nil, tc.wantTwin)
			}
			// The twin and its handoff call-site patch are emitted together or
			// not at all; compilePattern panics on the mismatch, so the pairing
			// is worth asserting where it is cheap to.
			if (twin != nil) != (patch >= 0) {
				t.Errorf("twin=%v but patch offset=%d — the two must agree",
					twin != nil, patch)
			}
			if twin != nil && len(twin) == 0 {
				t.Error("twin is non-nil but empty")
			}
			// Callers route around the hinted body by its first test, so the
			// route comes with the twin and reads the body's own table.
			if (e.twinRoute != nil) != tc.wantTwin {
				t.Errorf("twinRoute = %v, want one iff a twin", e.twinRoute)
			}
			if e.twinRoute != nil && e.twinRoute.firstByteOff != l.firstByteOff {
				t.Errorf("twinRoute reads %d, the body's firstByteFlags is at %d", e.twinRoute.firstByteOff, l.firstByteOff)
			}
		})
	}
}

// TestVerboseReporterNotes covers the --verbose reporting arms in
// compilePatternBody: they only run when a Reporter is attached, and the rest
// of the suite compiles without one.
// TestCmdCompileVerboseSets drives CmdCompileVerbose down its set branch with
// a report writer: the per-set diagnostics must reach the rendered report.
func TestCmdCompileVerboseSets(t *testing.T) {
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{{Name: "p1", Regexp: `foo\w+`}, {Name: "p2", Regexp: `bar\d+`}},
		Sets:     []config.SetConfig{{Name: "s1", Find: "s1_find", Patterns: config.PatternSelector{All: true}}},
	}
	var report bytes.Buffer
	out := filepath.Join(t.TempDir(), "out.wasm")
	if err := CmdCompileVerbose(cfg, out, &report); err != nil {
		t.Fatalf("CmdCompileVerbose: %v", err)
	}
	if !strings.Contains(report.String(), "s1") {
		t.Errorf("verbose report does not mention set s1:\n%s", report.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	validateWASM(t, data)
}

// TestVerboseReportsMode: --verbose names each pattern's mode, and a pattern
// refused for asking for Unicode mode is still reported, with the mode it
// asked for and why it was refused; --diag-json names each set's mode.
func TestVerboseReportsMode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.wasm")
	var report bytes.Buffer
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{{Name: "ascii", Regexp: `a.c`, FindFunc: "f"}}}
	if err := CmdCompileVerbose(cfg, out, &report); err != nil {
		t.Fatalf("CmdCompileVerbose: %v", err)
	}
	if !strings.Contains(report.String(), "mode:   byte") {
		t.Errorf("report does not name byte mode:\n%s", report.String())
	}
	report.Reset()
	cfg = config.BuildConfig{Patterns: []config.PatternEntry{{Name: "letters", Regexp: `\pL+`, FindFunc: "f"}}}
	if err := CmdCompileVerbose(cfg, out, &report); err != nil {
		t.Fatalf("CmdCompileVerbose(\\pL+): %v", err)
	}
	if r := report.String(); !strings.Contains(r, "mode:   unicode") {
		t.Errorf("report does not name Unicode mode:\n%s", r)
	}
	// A pattern refused for its mode is reported with it.
	report.Reset()
	yes := true
	cfg = config.BuildConfig{Patterns: []config.PatternEntry{{Name: "both", Regexp: `a`, FindFunc: "f", Unicode: &yes, ByteMode: true}}}
	err := CmdCompileVerbose(cfg, out, &report)
	if err == nil || !strings.Contains(err.Error(), "contradict") || !strings.Contains(report.String(), "refused") {
		t.Errorf("unicode: true with byte_mode: true: err = %v, report:\n%s", err, report.String())
	}
	cfg = config.BuildConfig{
		Patterns: []config.PatternEntry{{Name: "p1", Regexp: `foo\w+`}},
		Sets:     []config.SetConfig{{Name: "s1", Find: "s1_find", Patterns: config.PatternSelector{All: true}}},
	}
	_, _, diags, err := CompileFileDiag(cfg, "")
	if err != nil || len(diags) != 1 || diags[0].Mode != "byte" {
		t.Errorf("CompileFileDiag: diags %+v, err %v; want one set in byte mode", diags, err)
	}
	// A set's mode, and what its answer cache costs per input byte.
	report.Reset()
	cfg = config.BuildConfig{
		Patterns: []config.PatternEntry{{Name: "p1", Regexp: `[a-zé]+`}, {Name: "p2", Regexp: `a*`}},
		Sets:     []config.SetConfig{{Name: "s1", Find: "s1_find", Overlapping: true, Patterns: config.PatternSelector{All: true}}},
	}
	if err := CmdCompileVerbose(cfg, out, &report); err != nil {
		t.Fatalf("CmdCompileVerbose(set): %v", err)
	}
	if r := report.String(); !strings.Contains(r, "  mode:       unicode") || !strings.Contains(r, "    answer cache [find, caller memory] about len × ") {
		t.Errorf("set report does not name its mode and cache memory:\n%s", r)
	}
}

// TestCompileProgress: a construction that runs long prints a progress line
// naming the pattern or set, the step and the states against their limit; a
// short one prints nothing, and a compile with no Progress writer has no sink
// active. The clock is a fake that moves a second per read.
func TestCompileProgress(t *testing.T) {
	var out bytes.Buffer
	clock := time.Unix(0, 0)
	rep := func() *Reporter {
		return &Reporter{Progress: &out, progressAfter: time.Second, progressNow: func() time.Time {
			clock = clock.Add(time.Second)
			return clock
		}}
	}
	for _, c := range []struct {
		pat, groups, want string
	}{
		{`\pL{5}x`, "", `regexped: compiling pattern "p": DFA construction, `},
		// Not `([α-ω]{80})x`: a capture between plain literals takes its
		// span from the match and builds no TDFA.
		{`([α-ω]{80})x+`, "g", `regexped: compiling pattern "p": TDFA construction, `},
	} {
		out.Reset()
		re := config.PatternEntry{Name: "p", Regexp: c.pat, FindFunc: "f", GroupsFunc: c.groups}
		if _, _, err := Compile([]config.PatternEntry{re}, 0, true, CompileOptions{Report: rep(), GroupsWay: GroupsWayEngines}); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); !strings.Contains(got, c.want) || !strings.Contains(got, " of 16384 states so far (") {
			t.Errorf("%s: progress output %q, want a line with %q", c.pat, got, c.want)
		}
	}
	// A set: its union automaton, under the set's name.
	out.Reset()
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{{Name: "g", Regexp: `[α-ω]{40}\d`}, {Name: "c", Regexp: `[а-я]{40}\d`}},
		Sets:     []config.SetConfig{{Name: "s", ScanAll: "sl", Patterns: config.PatternSelector{All: true}}},
	}
	if _, _, _, err := compileFileDiagReport(cfg, "", CompileSetOptions{}, rep()); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, `regexped: compiling set "s": DFA construction, `) {
		t.Errorf("set progress output %q", got)
	}
	// A short construction never reads the clock often enough to print.
	out.Reset()
	if _, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: `abc`, FindFunc: "f"}}, 0, true, CompileOptions{Report: rep()}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("a short compile printed %q", out.String())
	}
	// No writer, no sink; and none left behind once a compile with one ends.
	noWriter := &Reporter{}
	if _, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: `\pL{5}x`, FindFunc: "f"}}, 0, true,
		CompileOptions{Report: noWriter}); err != nil || noWriter.sink != nil {
		t.Errorf("err %v, sink %v", err, noWriter.sink)
	}
	withWriter := rep()
	if _, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: `abc`, FindFunc: "f"}}, 0, true,
		CompileOptions{Report: withWriter}); err != nil || withWriter.sink != nil {
		t.Errorf("err %v, sink left behind %v", err, withWriter.sink)
	}
}

// TestCompileProgressConcurrent: compiles in flight at the same time, each
// with its own Reporter, print only their own lines, and one with no Progress
// writer prints into neither. The sink used to be one process-global pointer,
// so a compile that started while another ran took over its output and
// restored a stale sink when it ended.
func TestCompileProgressConcurrent(t *testing.T) {
	newRep := func(out *bytes.Buffer) *Reporter {
		clock := time.Unix(0, 0)
		return &Reporter{Progress: out, progressAfter: time.Second, progressNow: func() time.Time {
			clock = clock.Add(time.Second)
			return clock
		}}
	}
	var outA, outB bytes.Buffer
	compileOne := func(wg *sync.WaitGroup, name string, rep *Reporter) {
		defer wg.Done()
		re := config.PatternEntry{Name: name, Regexp: `\pL{5}x`, FindFunc: "f"}
		if _, _, err := Compile([]config.PatternEntry{re}, 0, true, CompileOptions{Report: rep}); err != nil {
			t.Error(err)
		}
	}
	for range 3 {
		var wg sync.WaitGroup
		wg.Add(3)
		go compileOne(&wg, "a", newRep(&outA))
		go compileOne(&wg, "b", newRep(&outB))
		go compileOne(&wg, "c", nil)
		wg.Wait()
	}
	for _, c := range []struct {
		out        string
		own, other string
	}{{outA.String(), "a", "b"}, {outB.String(), "b", "a"}} {
		if !strings.Contains(c.out, `pattern "`+c.own+`"`) || strings.Contains(c.out, `pattern "`+c.other+`"`) ||
			strings.Contains(c.out, `pattern "c"`) {
			t.Errorf("compile %q printed %q, want only its own lines", c.own, c.out)
		}
	}
}

// TestUnicodeModeLimits pins what a Unicode-mode pattern meets at the DFA
// limits: the 16,384-state default keeps `\pL{5}x` (1,452 states) on its DFA
// where byte mode's 1,024 would not; a pattern over the limit whose
// Backtracking program is also too large is an error naming the limit, the key
// that raises it and Backtracking's fixed ceiling — for each body; --verbose
// reports the working memory a search keeps per input byte, and a failed
// compile as failed rather than as a specialised body.
func TestUnicodeModeLimits(t *testing.T) {
	compileReport := func(re config.PatternEntry, opts CompileOptions) (string, error) {
		rep := &Reporter{}
		opts.Unicode, opts.Report = true, rep
		_, _, err := Compile([]config.PatternEntry{re}, 0, true, opts)
		var b bytes.Buffer
		rep.Render(&b)
		return b.String(), err
	}

	r, err := compileReport(config.PatternEntry{Name: "p", Regexp: `\pL{5}x`, FindFunc: "f"}, CompileOptions{})
	if err != nil || !strings.Contains(r, "engine: DFA") || !strings.Contains(r, "DFA states 1502 of 16384") {
		t.Errorf("\\pL{5}x at the Unicode default: err %v, report:\n%s", err, r)
	}

	for _, c := range []struct {
		name string
		re   config.PatternEntry
		want []string
	}{
		{"find", config.PatternEntry{Name: "p", Regexp: `\pL{25}`, FindFunc: "f"},
			[]string{"the find body went to Backtracking", "needs 7501 states, over 1024 (max_dfa_states; raise it",
				"over max_bt_instructions (20000); raise max_bt_instructions to at least 24352"}},
		{"match", config.PatternEntry{Name: "p", Regexp: `\pL{25}`, MatchFunc: "m"},
			[]string{"the match body went to Backtracking", "needs 7501 states, over 1024 (max_dfa_states; raise it",
				"over max_bt_instructions (20000); raise max_bt_instructions to at least 24352"}},
		// groups_func alone: the body that finds where a match starts is named
		// for what the config declared, not as a find it never declared.
		{"groups", config.PatternEntry{Name: "p", Regexp: `\pL{25}(x)`, GroupsFunc: "g"},
			[]string{"the groups_func search body (the part that finds where a match starts) went to Backtracking " +
				"because its search DFA needs 7502 states, over 1024 (max_dfa_states; raise it",
				"over max_bt_instructions (20000); raise max_bt_instructions to at least 24353"}},
	} {
		r, err := compileReport(c.re, CompileOptions{MaxDFAStates: 1024, GroupsWay: GroupsWayEngines})
		if !errors.Is(err, ErrBTProgramTooLarge) {
			t.Fatalf("%s: err = %v, want ErrBTProgramTooLarge", c.name, err)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q lacks %q", c.name, err, w)
			}
		}
		if !strings.Contains(r, "engine: ") || strings.Contains(r, "specialised body") {
			t.Errorf("%s: report calls a failed compile something else:\n%s", c.name, r)
		}
	}

	// The capture body: anchored, so it has no find body, and the non-greedy
	// `\pL+?` makes the captures TDFA-ineligible (a wide class alone no longer
	// does in Unicode mode); their Backtracking program is over the ceiling —
	// twenty-five `\pL`s of about 970 instructions each.
	_, err = compileReport(config.PatternEntry{Name: "p", Regexp: `^(\pL+?)(\pL{24})`, GroupsFunc: "g"}, CompileOptions{GroupsWay: GroupsWayEngines})
	if !errors.Is(err, ErrBTProgramTooLarge) || !strings.Contains(err.Error(), "the capture body went to Backtracking because TDFA could not take it") {
		t.Errorf("capture: err = %v, want the capture body's ErrBTProgramTooLarge", err)
	}

	// A body that misses only the program size, with no reason to name; and
	// one under max_bt_instructions: 0, which names the key and the size.
	if got := newBTTooLarge("find", 20001, "", buildLimits{}).Error(); !strings.Contains(got,
		"the find body went to Backtracking, but its program there has 20001 instructions, over max_bt_instructions (20000)") {
		t.Errorf("btTooLarge without a reason: %q", got)
	}
	if got := newBTTooLarge("find", 77, "", buildLimits{btInsts: -1}).Error(); !strings.Contains(got,
		"max_bt_instructions: 0 turns Backtracking off; set max_bt_instructions to at least 77") {
		t.Errorf("btTooLarge with Backtracking off: %q", got)
	}

	// Non-greedy, so Backtracking takes the captures.
	r, err = compileReport(config.PatternEntry{Name: "p", Regexp: `(\pL+?)@(\pL+)`, GroupsFunc: "g"}, CompileOptions{GroupsWay: GroupsWayEngines})
	if err != nil || !strings.Contains(r, "Backtracking fallback memo (capture) [groups, module memory] (len + 1) × 7 B, once its work budget trips") ||
		!strings.Contains(r, "  per-search notes [groups, caller memory] ") {
		t.Errorf("(\\pL+?)@(\\pL+): err %v, report lacks its memory lines:\n%s", err, r)
	}
	r, err = compileReport(config.PatternEntry{Name: "p", Regexp: `\pL+x`, MatchFunc: "m"}, CompileOptions{MaxDFAStates: 1})
	if err != nil || !strings.Contains(r, "Backtracking fallback memo (match) [match, module memory]") {
		t.Errorf("forced Backtracking match: err %v, report lacks its memo line:\n%s", err, r)
	}
	// Byte mode reports its memory too.
	rep := &Reporter{}
	if _, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: `(\w+)@(\w+)`, GroupsFunc: "g"}}, 0, true,
		CompileOptions{ForceByteMode: true, Report: rep, ForceEngine: EngineBacktrack}); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	rep.Render(&b)
	if !strings.Contains(b.String(), "  per-search notes [groups, caller memory] ") {
		t.Errorf("byte mode reports no memory lines:\n%s", b.String())
	}

	r, _ = compileReport(config.PatternEntry{Name: "p", Regexp: `a{2000}`, FindFunc: "f"}, CompileOptions{})
	if !strings.Contains(r, "engine: failed — ") {
		t.Errorf("a pattern that does not parse is not reported as failed:\n%s", r)
	}
}

// TestWarnUnboundedMemory: `regexped compile` warns, once, when the module
// carries Backtracking code and the config sets no max_memory — through a
// pattern's own engine and through a set-bearing build alike — and is silent
// with a cap, or with no Backtracking code at all; and once per streaming
// find with max_input_buffer, a pattern's or a set's, with no max_memory.
func TestWarnUnboundedMemory(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	capped, err := config.ParseMemorySize("64MiB")
	if err != nil {
		t.Fatal(err)
	}
	// Over the one-read states and max_dfa_states both, so Backtracking takes it.
	bt := config.PatternEntry{Name: "bt", Regexp: `(a|b)*?a[ab]{12}(c)`, GroupsFunc: "bt_groups"}
	dfa := config.PatternEntry{Name: "dfa", Regexp: `abc`, FindFunc: "dfa_find"}
	set := []config.SetConfig{{Name: "s", Find: "s_find", Patterns: config.PatternSelector{Names: []string{"dfa"}}}}
	kb, err := config.ParseMemorySize("64KiB")
	if err != nil {
		t.Fatal(err)
	}
	unb := config.StreamingConfig{On: true, MaxInputBuffer: kb}
	ubuf := config.PatternEntry{Name: "u", Regexp: `a\w*z|a`, FindFunc: "u_find", Streaming: unb}
	ubuf2 := config.PatternEntry{Name: "u2", Regexp: `b\w*z|b`, FindFunc: "u2_find", Streaming: unb}
	ubufSet := []config.SetConfig{{Name: "us", Find: "us_find", Regexps: []string{`a\w*z|a`}, Streaming: unb}}
	cases := []struct {
		name string
		cfg  config.BuildConfig
		want int
	}{
		{"backtracking, no cap", config.BuildConfig{Patterns: []config.PatternEntry{bt}}, 1},
		{"backtracking, capped", config.BuildConfig{Patterns: []config.PatternEntry{bt}, MaxMemory: capped}, 0},
		{"no backtracking", config.BuildConfig{Patterns: []config.PatternEntry{dfa}}, 0},
		{"backtracking beside a set, no cap", config.BuildConfig{Patterns: []config.PatternEntry{bt, dfa}, Sets: set}, 1},
		{"a set, no backtracking", config.BuildConfig{Patterns: []config.PatternEntry{dfa}, Sets: set}, 0},
		// A streaming find with max_input_buffer: once per entry, a set's too.
		{"max_input_buffer, no cap", config.BuildConfig{Patterns: []config.PatternEntry{ubuf, ubuf2}}, 2},
		{"max_input_buffer, capped", config.BuildConfig{Patterns: []config.PatternEntry{ubuf}, MaxMemory: capped}, 0},
		{"bounded streaming find", config.BuildConfig{Patterns: []config.PatternEntry{
			{Name: "b", Regexp: `abc`, FindFunc: "b_find", Streaming: config.StreamingConfig{On: true}}}}, 0},
		{"a set's find with max_input_buffer", config.BuildConfig{Patterns: []config.PatternEntry{dfa}, Sets: ubufSet}, 1},
		// The key set where the read-past is bounded: the stream never keeps
		// more than K bytes, so there is nothing to warn about.
		{"max_input_buffer on a bounded find", config.BuildConfig{Patterns: []config.PatternEntry{
			{Name: "b", Regexp: `abc`, FindFunc: "b_find", Streaming: unb}}}, 0},
		{"max_input_buffer on a bounded set find", config.BuildConfig{Patterns: []config.PatternEntry{dfa},
			Sets: []config.SetConfig{{Name: "bs", Find: "bs_find", Regexps: []string{`abc`}, Streaming: unb}}}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var log bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
			if err := CmdCompileVerbose(c.cfg, filepath.Join(t.TempDir(), "out.wasm"), nil); err != nil {
				t.Fatalf("CmdCompileVerbose: %v", err)
			}
			if got := strings.Count(log.String(), "max_memory is not set"); got != c.want {
				t.Errorf("warned %d times, want %d:\n%s", got, c.want, log.String())
			}
		})
	}
	WarnUnboundedMemory(config.BuildConfig{}, nil) // no compile ran: nothing to say
}

func TestVerboseReporterNotes(t *testing.T) {
	cases := []struct {
		name string
		pat  string
		opts CompileOptions
	}{
		// u16 state ids AND the u16 row-dedup note.
		{"u16_rowdedup", `^.{0,170}0`, CompileOptions{}},
		// Small enough to be promoted to direct-index dispatch.
		{"compiled_dfa", `abc`, CompileOptions{}},
		// Over the DFA memory bound, so the reporter names that limit.
		{"memory_bound", `[a-z]{0,80}x`, CompileOptions{MaxDFAMemory: 64}},
		{"memory_bound_big", `[a-z]{0,300}x`, CompileOptions{MaxDFAMemory: 1024}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := c.opts
			o.Report = &Reporter{}
			if _, _, err := Compile([]config.PatternEntry{{Regexp: c.pat, FindFunc: "f"}}, 65536, true, o); err != nil {
				t.Fatalf("Compile(%q): %v", c.pat, err)
			}
		})
	}
}

// TestFindClassifierVerdicts pins the compile-time find classifier
// (start_anywhere.go) on one example of every shape it distinguishes: today's
// find where it is provably linear, the start-anywhere find alone for the two
// shapes that start with a repeat of a class common in prose, and today's
// find with the work counter for the rest — and how the prefer-* hints move
// each. A group-A pattern must also compile to exactly today's bytes.
func TestFindClassifierVerdicts(t *testing.T) {
	cases := []struct {
		pat   string
		hints []string
		want  string
	}{
		{`a*b`, nil, "switch"},
		{`[^,]*,`, nil, "switch"},
		// A one-byte inner literal behind a wide leading repeat takes the
		// literal-anchored find, always with the counter; with no literal at
		// all the leading repeat gets the start-anywhere find.
		{`\w+@\w+`, nil, "switch"},
		{`[a-z]+[0-9]{3}`, nil, "start-anywhere"},
		{`[a-z]+[0-9]+z`, nil, "switch"},
		{`\w+[0-9]+`, nil, "start-anywhere"},
		{`(?:ab)+c`, nil, "switch"},
		{`\w+abc\d`, nil, "switch"},
		{`\w+_x\d`, nil, "switch"},
		{`.*foo\d`, nil, "switch"},
		{`(?i)select\s+.*\s+from`, nil, "switch"},
		{`ERROR\w*y|WARN\w*z`, nil, "switch"},
		{`foo[a-z]+bar`, nil, "switch"},
		{`a+b`, nil, "today"},
		{`[a-z]+@example\.com`, nil, "today"},
		{`\w+@\w+\.com`, nil, "today"},
		{`foo[a-z]+`, nil, "today"},
		{`[0-9]{3}-[0-9]{4}`, nil, "today"},
		// The hints. A hint never keeps today's find unswitched: prefer-match
		// keeps today's BODY under the leading word repeat, with the counter.
		{`\w+@\w+`, []string{"prefer-match"}, "switch"},
		{`\w+@\w+`, []string{"prefer-no-match"}, "switch"},
		{`\w+[0-9]+`, []string{"prefer-no-match"}, "start-anywhere"},
		{`[^,]*,`, []string{"prefer-no-match"}, "start-anywhere"},
		{`[^,]*,`, []string{"prefer-match"}, "switch"},
		{`a*b`, []string{"prefer-match"}, "switch"},
		{`a*b`, []string{"prefer-no-match"}, "switch"},
		{`[a-zA-Z][^;]*[;,]`, []string{"prefer-no-match"}, "switch"}, // with a neutral twin
		// Empty-width assertions: classified like any pattern, the accept
		// conditions taken into account. `\b\w+@\w+\b` and `a+\b` (every
		// attempt over `a`×N then `b` walks the run and fails) get the switch;
		// `a+$`, whose every match ends at the end of the input, the suffix
		// find (one backward pass from there); `(?m:^)ERROR:.*(?m:$)` and
		// `\bfoo\w*\b` are linear — their loops can only end where the
		// condition holds.
		{`\b\w+@\w+\b`, nil, "switch"},
		{`a+$`, nil, "suffix"},
		{`a+\b`, nil, "switch"},
		{`(?m:^)ERROR:.*(?m:$)`, nil, "today"},
		{`\bfoo\w*\b`, nil, "today"},
		{`^a*b`, nil, "today"},
		// A case-folded leading repeat is the SAME repeat under both cases,
		// and a bounded one is not a leading repeat at all.
		{`(?i)a+x\w*y`, nil, "switch"},
		{`(?i)A+x\w*y`, nil, "switch"},
		{`a{2,5}\w*y`, nil, "switch"},
		// A lenient literal-chain alternation whose DFA branch can walk
		// without accepting: its specialised body has no counter, so it takes
		// the ordinary find and the switch.
		{`ab?c|x[a-z]*Y`, nil, "switch"},
		// Unicode mode: a class of characters above 0x7F counts as common in
		// text (commonInText) — but takes the start-anywhere find alone only
		// when it starts on at most eight bytes, which the forward pass can
		// skip between: `[α-ω]` on two, `\p{Han}` on nine.
		{`[α-ω]+\d`, nil, "start-anywhere"},
		{`[α-ω]+@[α-ω]+`, nil, "switch"},
		{`\p{Han}+\d`, nil, "switch"},
	}
	for _, c := range cases {
		entry := config.PatternEntry{Regexp: c.pat, FindFunc: "f", Hints: c.hints}
		r := &Reporter{}
		w, _, err := Compile([]config.PatternEntry{entry}, 0, true, CompileOptions{Report: r})
		if err != nil {
			t.Fatalf("%s %v: %v", c.pat, c.hints, err)
		}
		r.End()
		got := ""
		for _, n := range r.Patterns[0].Notes {
			if rest, ok := strings.CutPrefix(n, "find: "); ok {
				got, _, _ = strings.Cut(rest, " ")
			}
		}
		if got != c.want {
			t.Errorf("%s %v: find %q, want %q (notes %v)", c.pat, c.hints, got, c.want, r.Patterns[0].Notes)
		}
		if c.want == "today" {
			today, _, err := Compile([]config.PatternEntry{entry}, 0, true, CompileOptions{TodayFind: true})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(w, today) {
				t.Errorf("%s %v: classified today's find but the module differs from TodayFind's", c.pat, c.hints)
			}
		}
	}
}

// TestLenientAltLinear pins the gate on the lenient literal-chain alternation
// find, which carries no work counter: it keeps its specialised body only for
// patterns proven linear — by a bounded failed walk, or by no branch's
// continuation being able to read a branch literal.
func TestLenientAltLinear(t *testing.T) {
	for _, c := range []struct {
		pat    string
		linear bool
	}{
		{`ab?c|x[a-z]*Y`, false},    // [a-z]* runs over `x`×N from every x
		{`ab?c|x[a-z]{2,5}Y`, true}, // bounded walks
		{`'\s*(?:OR|AND)\s+[0-9]+\s*=\s*[0-9]+|UNION\s+(?:ALL\s+)?SELECT|'\s*;\s*(?:DROP|TRUNCATE)\s+TABLE`, true},
		{`ab\w*c|b\w*d`, false},            // \w* can read the other literal
		{`ab[^a]*c|bc[0-9]*d`, false},      // [^a]* can read "bc"
		{`ab[0-9]*c|bc[0-9]*d`, true},      // neither continuation reads a literal
		{`(?i)ab[0-9]*c|bc[0-9]*d`, false}, // a folded literal is not a fence
		{`(ab[0-9]*c|bc[0-9]*d)`, true},    // a capture around the alternation
	} {
		if got := lenientAltLinear(bytePat(c.pat), CompileOptions{}); got != c.linear {
			t.Errorf("%s: linear = %v, want %v", c.pat, got, c.linear)
		}
	}
}

// TestVerboseReportsTheStartAnywhereFind pins that a find the start-anywhere
// find replaced is reported as what shipped: not today's engine, dispatch or
// SIMD skip, which describe a body that was never emitted.
func TestVerboseReportsTheStartAnywhereFind(t *testing.T) {
	for _, c := range []struct {
		pat string
		lm  LikelyMode
	}{
		{`[^,]*,foo`, LikelyNoMatch},
		// No literal at all: `\w+@\w+` now scans for its `@` (the one-byte
		// literal-anchored find).
		{`[a-z]+[0-9]{3}`, LikelyNeutral},
	} {
		r := &Reporter{}
		if _, _, err := Compile([]config.PatternEntry{{Regexp: c.pat, FindFunc: "f"}}, 0, true,
			CompileOptions{LikelyMode: c.lm, Report: r}); err != nil {
			t.Fatal(err)
		}
		r.End()
		pr := r.Patterns[0]
		if pr.Engine != EngineDFA || !strings.Contains(pr.Reason, "start-anywhere") {
			t.Errorf("%s: engine %v (%s), want the start-anywhere find", c.pat, pr.Engine, pr.Reason)
		}
		for _, n := range pr.Notes {
			if strings.Contains(n, "SIMD bulk skip") || strings.Contains(n, "state ids") ||
				strings.Contains(n, "literal-anchored") || strings.Contains(n, "mandatory literal") {
				t.Errorf("%s: note %q describes a body that was not emitted", c.pat, n)
			}
		}
	}
	// And the other way round: a note-mark past the end truncates nothing.
	r := &Reporter{}
	r.Begin("n", "p")
	r.Note("kept")
	r.truncateNotes(5)
	r.End()
	if len(r.Patterns[0].Notes) != 1 {
		t.Errorf("truncateNotes past the end dropped notes: %v", r.Patterns[0].Notes)
	}
}

// TestSwitchCounterArithmetic runs the work counter's arithmetic: an i64
// counter against an i64 budget. In i32 the budget N × dist + 64 wraps past
// 1 GiB and the counter past 4 GiB of work, and either wrap makes the check
// pass forever on exactly the input it exists to catch. Executed through the
// wasmtime CLI; skipped without it.
func TestSwitchCounterArithmetic(t *testing.T) {
	wt, err := exec.LookPath("wasmtime")
	if err != nil {
		t.Skip("wasmtime not in PATH")
	}
	local := func(i byte) func([]byte) []byte { return func(b []byte) []byte { return append(b, 0x20, i) } }
	body := func(code []byte) []byte {
		fn := append([]byte{0x00}, code...) // no locals
		fn = append(fn, 0x0B)
		return append(utils.AppendULEB128(nil, uint32(len(fn))), fn...)
	}
	// over(walked i64, dist i32) i32 and add(w i64, walk i32) i64.
	over := body(emitSwitchOverBudget(nil, local(0), local(1), 4))
	add := body(append(emitAddWalk(nil, local(0),
		func(b []byte) []byte { return append(b, 0x21, 0) }, local(1)), 0x20, 0))
	var m []byte
	m = append(m, 0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00)
	m = appendSection(m, 1, []byte{0x02,
		0x60, 0x02, 0x7E, 0x7F, 0x01, 0x7F,
		0x60, 0x02, 0x7E, 0x7F, 0x01, 0x7E})
	m = appendSection(m, 3, []byte{0x02, 0x00, 0x01})
	m = appendSection(m, 7, []byte{0x02, 0x04, 'o', 'v', 'e', 'r', 0x00, 0x00, 0x03, 'a', 'd', 'd', 0x00, 0x01})
	m = appendSection(m, 10, append(append([]byte{0x02}, over...), add...))
	path := filepath.Join(t.TempDir(), "m.wasm")
	if err := os.WriteFile(path, m, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(fn string, a uint64, b uint32) uint64 {
		t.Helper()
		out, err := exec.Command(wt, "run", "--invoke", fn, path,
			fmt.Sprint(int64(a)), fmt.Sprint(int32(b))).Output()
		if err != nil {
			t.Fatalf("%s(%d, %d): %v", fn, a, b, err)
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			t.Fatalf("%s(%d, %d): output %q", fn, a, b, out)
		}
		return uint64(v)
	}
	for _, c := range []struct {
		walked uint64
		dist   uint32
		want   uint64
	}{
		{104, 10, 0},                // 4 × 10 + 64: at the line
		{105, 10, 1},                // past it
		{1<<32 + 64, 0x40000000, 0}, // budget 2^32 + 64, at the line: an i32 wraps it to 64
		{1<<32 + 65, 0x40000000, 1}, // past it
		{1 << 34, 0xFFFFFFFF, 0},    // budget 4 × (2^32 − 1) + 64 > 2^34
	} {
		if got := call("over", c.walked, c.dist); got != c.want {
			t.Errorf("over(%#x, %#x) = %d, want %d", c.walked, c.dist, got, c.want)
		}
	}
	for _, c := range []struct {
		w    uint64
		walk uint32
		want uint64
	}{
		{5, 7, 12},
		{0xFFFFFFF0, 0x20, 0x100000010},       // an i32 counter wraps this to 0x10
		{0xFFFFFFFF, 0xFFFFFFFF, 0x1FFFFFFFE}, // the walk is unsigned
	} {
		if got := call("add", c.w, c.walk); got != c.want {
			t.Errorf("add(%#x, %#x) = %#x, want %#x", c.w, c.walk, got, c.want)
		}
	}
}

// TestFindStrategyOverrides pins the three measurement knobs: each forces its
// strategy whatever the classifier would pick, and the report says so — a knob
// that quietly fell back to the classifier would measure the wrong body.
func TestFindStrategyOverrides(t *testing.T) {
	for _, c := range []struct {
		opts CompileOptions
		want string
	}{
		{CompileOptions{TodayFind: true}, "find: today — forced"},
		{CompileOptions{StartAnywhereFind: true}, "find: start-anywhere — forced"},
		{CompileOptions{StartAnywhereSwitchN: 2}, "find: switch — forced"},
	} {
		r := &Reporter{}
		o := c.opts
		o.Report = r
		if _, _, err := Compile([]config.PatternEntry{{Regexp: `[a-z]+@example\.com`, FindFunc: "f"}}, 0, true, o); err != nil {
			t.Fatal(err)
		}
		r.End()
		found := false
		for _, n := range r.Patterns[0].Notes {
			found = found || n == c.want
		}
		if !found {
			t.Errorf("%+v: notes %v, want %q", c.opts, r.Patterns[0].Notes, c.want)
		}
	}
	if got := switchNFor(CompileOptions{StartAnywhereSwitchN: 7}); got != 7 {
		t.Errorf("switchNFor with the override = %d, want 7", got)
	}
}

// TestFindStrategiesValidate compiles find-strategy shapes under every hint and
// every forced strategy and validates each module. The strategies change the
// find body's local declarations and its tail (the counter, the handover), and
// the hints change which body they are added to, so the product reaches
// emitter arms no single configuration does: 16-bit state ids, a mandatory
// literal, a begin anchor that accepts at 0, and a prefer-no-match twin.
func TestFindStrategiesValidate(t *testing.T) {
	shapes := []string{
		`a*b`, `[^,]*,`, `\w+@\w+`, `<[^>]+>`, `[a-zA-Z][^;]*[;,]`,
		`[a-z]+@example\.com`, `x{3}abc\w*z|y{3}ghi\w*z`, `a+b\b`, `(?m:^)ab+`,
		`[ab]*a[ab]{8}X`, `[ab]*a[ab]{8}FOO\w*X`, `(?:^|x)y*z`, `^b*|ab*c`,
	}
	strategies := []CompileOptions{{}, {TodayFind: true}, {StartAnywhereFind: true}, {StartAnywhereSwitchN: 1}}
	for _, pat := range shapes {
		for _, lm := range []LikelyMode{LikelyNeutral, LikelyMatch, LikelyNoMatch} {
			for _, st := range strategies {
				o := st
				o.LikelyMode = lm
				w, _, err := Compile([]config.PatternEntry{{Regexp: pat, FindFunc: "f"}}, 0, true, o)
				if err != nil {
					t.Fatalf("%s %v %+v: %v", pat, lm, st, err)
				}
				validateWASM(t, w)
			}
		}
	}
}

// TestOddShapesValidate compiles shapes that sit at the edges of the
// literal-chain, literal-anchored and boundary analysers — an end anchor that
// can never hold, a multiline anchor, more branches than the one-byte Teddy
// holds, lazy ranges, a range after a prefix — as match, find and groups under
// every hint, and validates each module. Most are refused by some analyser and
// served by another; what must hold is that whichever serves them emits a
// valid module.
func TestOddShapesValidate(t *testing.T) {
	for _, p := range []string{
		`ab{3}\A|cd{3}`, `ab{2,3}\A|cd{2,3}`, `(?m:^)ab{3}|cd{3}`, `ab{2,5}?|cd{2,5}?`, `ab{2,5}?x|cd{2,5}?y`,
		`a1{3}|b2{3}|c3{3}|d4{3}|e5{3}|f6{3}|g7{3}|h8{3}|i9{3}`,
		`a1{2,4}|b2{2,4}|c3{2,4}|d4{2,4}|e5{2,4}|f6{2,4}|g7{2,4}|h8{2,4}|i9{2,4}`,
		`[0-9]{8}ghp_[a-z]{3,5}`, `(?<d>[0-9]{8})ghp_(?<k>[a-z]{3,5})`,
		`ab[a-z]{3}|cd[a-z]{3}`, `a[a-z]{3}|b[b-z]{3}`, `ab[b-z]{3}`,
		`x{3}abc\w*z|y{3}ghi\w*z|z{3}jkl\w*q`, `\w{3}abc\w*z|\d{3}ghi\w*z`, `[^a]{3}abc\w*z|[^b]{3}ghi\w*z`,
		`abc|abd|x+`, `\b`, `\B`, `a?\b`, `\b|x`, `(?:\B|y)`, `\bx?`, `(?:\b|\B)a`,
		`a(?m:$)`, `(?m:$)`, `(?m:^)[^\n]*x`, `[^\n]*(?m:$)`, `^?abc`, `(?:^|x)abc`, `(?:\A|x)abcd`,
		`(?s:.)*abcd`, `ab(?m:$)|cd`, `(?i)abcd{3}`, `(?:abcd|efgh)[a-z]*X`, `abcd[a-z]*X|efgh[0-9]*Y`,
		`[a-z]{0,200}X\w*Y`, `(?:[ab]{9})+X`, `\bab{3}\b|cd{3}`, `ab{3}\b|cd{3}\B`, `\Bab{3}|cd{3}\z`,
	} {
		for _, lm := range []LikelyMode{LikelyNeutral, LikelyMatch, LikelyNoMatch} {
			// groups on `(?:p)()`: most shapes have no capture group of their
			// own, and groups_func on one is refused (ErrNoCaptureGroup).
			for _, e := range []config.PatternEntry{
				{Regexp: p, MatchFunc: "m"}, {Regexp: p, FindFunc: "f"}, {Regexp: "(?:" + p + ")()", GroupsFunc: "g"},
			} {
				w, _, err := Compile([]config.PatternEntry{e}, 0, true, CompileOptions{LikelyMode: lm})
				if err != nil {
					t.Fatalf("%s %v: %v", p, lm, err)
				}
				validateWASM(t, w)
			}
		}
	}
}

// TestVerboseSkipNoteFollowsTheEmitter: --verbose says "SIMD bulk skip" only
// when a body emitted one, not when the layout merely detected a dominant
// state. The u16 find path detected and encoded its skip and never ran it, and
// the report said it did: `[^,]+,\pL` 86.7 fuel/byte where its u8 sibling
// runs 14.1. It runs it now, and the note is set by the emitter.
func TestVerboseSkipNoteFollowsTheEmitter(t *testing.T) {
	rep := &Reporter{}
	e := config.PatternEntry{Name: "p", Regexp: `[^,]+,\pL`, FindFunc: "f"}
	if _, _, err := Compile([]config.PatternEntry{e}, 0, true, CompileOptions{Unicode: true, Report: rep}); err != nil {
		t.Fatal(err)
	}
	rep.End()
	var sb strings.Builder
	rep.Render(&sb)
	if !strings.Contains(sb.String(), "u16 state ids") || !strings.Contains(sb.String(), "SIMD bulk skip") {
		t.Errorf("the u16 find reports no skip:\n%s", sb.String())
	}

	// The flag itself: detection leaves it clear, an emitted skip sets it.
	parsed, err := syntax.Parse(`[^,]+,`, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	d, ok := newDFA(byteProg(prog), true, maxHelperDFAStates)
	if !ok {
		t.Fatal("newDFA: state limit exceeded")
	}
	tbl := dfaTableFrom(d)
	l := buildDFALayout(dfaLayoutParams{t: tbl, needFind: true, leftmostFirst: true})
	if len(l.dominantStates) == 0 {
		t.Fatal("no dominant state detected for [^,]+,")
	}
	if l.skipEmitted {
		t.Error("skipEmitted set by detection alone")
	}
	emitDominantBulkSkip(nil, l.dominantStates[0], true, 3, 1, 5, 0, 7, 6, 8)
	if !l.skipEmitted {
		t.Error("an emitted skip did not set skipEmitted")
	}
}

// TestUnicodeCharLoopSkipsValidate compiles prefer-match's character skips in
// Unicode mode — the find and match bodies' loop over SOME characters (a
// letter class, charLoopAllowSet), the TDFA capture body's copy of it, a set
// bucket's, and a sparse bucket's member CHARACTER sets — and validates every
// module. Leads of every width are among the classes: E0 and ED (the
// structural test refuses them, so Keiser-Lemire's runs), and 4-byte ones
// only (its F0 term). Answers are checked against Go in tools/fuzz
// (TestUnicodeCharLoopSkip, TestSetCharLoopSkipMatchesGo,
// TestSparseMemberCharSkipMatchesGo); here every shape must take the skip, or
// the test exercises nothing.
func TestUnicodeCharLoopSkipsValidate(t *testing.T) {
	lm := CompileOptions{Unicode: true, LikelyMode: LikelyMatch}
	for _, pat := range []string{
		`\p{Cyrillic}+`, `\pL+`, `\p{Han}+`, `[\x{0400}-\x{047F}]+`, `x\p{Cyrillic}*,`, `\pL{3,}1`,
		`[\x{0800}-\x{FFFF}]+`, `[\x{40000}-\x{FFFFF}]+`, `\pL+=\pL+`, `(?m:\pL+$)`,
		`[a-zа-я]+`, `(?m)[а-я]+$`, // partial leads (charLoopPairs) with ASCII members, and with a (?m)$ accept
	} {
		for _, e := range []config.PatternEntry{{Name: "p", Regexp: pat, FindFunc: "f"}, {Name: "p", Regexp: pat, MatchFunc: "m"}} {
			rep := &Reporter{}
			o := lm
			o.Report = rep
			w, _, err := Compile([]config.PatternEntry{e}, 0, true, o)
			if err != nil {
				t.Fatalf("%s: %v", pat, err)
			}
			validateWASM(t, w)
			rep.End()
			var sb strings.Builder
			rep.Render(&sb)
			// The note comes from the emitter (dominantInfo.emitted). Three of
			// these finds run no skip. The first two's literal-anchored and
			// start-anywhere bodies over 16-bit tables do not take one:
			// measured 39.8 and 53.6 fuel/byte over a 32 KB Cyrillic run
			// against 4.3 for their match bodies — and the layout-based note
			// used to say they did. `(?m)[а-я]+$`'s find is a Teddy prefix scan.
			noFindSkip := pat == `\pL{3,}1` || pat == `(?m:\pL+$)` || pat == `(?m)[а-я]+$`
			if e.FindFunc != "" && strings.Contains(sb.String(), "SIMD bulk skip") == noFindSkip {
				t.Errorf("%s: find skip reported %v, want %v:\n%s", pat, !noFindSkip, noFindSkip, sb.String())
			}
		}
	}
	// A capture loop with no ASCII byte in it (`\p{Han}+`) takes the skip
	// too: detectTDFAUTF8Skip learns its batch from its first character. The
	// shapes reach a TDFA capture body (a single capture that is group 0 less
	// a literal affix would take the single-capture shortcut instead).
	for _, c := range []struct {
		pat  string
		skip bool
	}{
		{`(\pL+)=(\pL+)`, true}, {`^(\pL+)=(\pL+)`, true}, {`(\d)([^\d,]+)`, true},
		{`(\p{Cyrillic}+)\s(\d*)`, true}, {`(\p{Han}+)=(\p{Han}+)`, true},
		{`([\x{0800}-\x{FFFF}]+)=(\d+)`, true}, {`([\x{40000}-\x{FFFFF}]+)=(\d+)`, true},
	} {
		pat := c.pat
		w, _, err := Compile([]config.PatternEntry{{Regexp: pat, GroupsFunc: "g"}}, 0, true, lm)
		if err != nil {
			t.Fatalf("%s: %v", pat, err)
		}
		validateWASM(t, w)
		rp, err := resolvePattern(pat, nil, &lm)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := rp.parse()
		if err != nil {
			t.Fatal(err)
		}
		mp, err := compileProg(tree)
		if err != nil {
			t.Fatal(err)
		}
		tt, ok := newTDFA(mp, 1<<14)
		if !ok {
			t.Fatalf("%s: no TDFA", pat)
		}
		if got := slices.ContainsFunc(tdfaWithCharLoops(tt, mp, LikelyMatch).utf8Skip,
			func(i tdfaUTF8SkipInfo) bool { return i.allowSet != nil }); got != c.skip {
			t.Errorf("%s: the capture body takes a character skip = %v, want %v", pat, got, c.skip)
		}
	}

	on := true
	sets := [][]string{{`val:\pL+=\pL+`, `ключ0=\p{Cyrillic}+;`, `ключ1=\p{Cyrillic}+;`, `ключ2=[\x{0800}-\x{FFFF}]+;`}}
	// Two sparse buckets: tails that loop on ASCII bytes too, and tails that
	// loop on no ASCII byte, only on every non-ASCII character (a member
	// CHARACTER set with no ASCII members).
	var sparse, sparseHigh []string
	for i := 0; i < 40; i++ {
		sparse = append(sparse, fmt.Sprintf(`union[ \t]+k%02d[^;]+`, i))
		sparseHigh = append(sparseHigh, fmt.Sprintf(`union[ \t]+k%02d[^\x00-\x7F]+`, i))
	}
	sets = append(sets, sparse, sparseHigh)
	for _, pats := range sets {
		entries := make([]config.PatternEntry, len(pats))
		for i, p := range pats {
			entries[i] = config.PatternEntry{Name: fmt.Sprintf("p%d", i), Regexp: p}
		}
		for _, sc := range []config.SetConfig{
			{Name: "s", Find: "f", Patterns: config.PatternSelector{All: true}},
			{Name: "s", Find: "f", Overlapping: true, Patterns: config.PatternSelector{All: true}},
			{Name: "s", Find: "f", Hints: []string{"batch-find"}, Patterns: config.PatternSelector{All: true}},
			{Name: "s", ScanAny: "sa", ScanAll: "sl", MatchAny: "ma", MatchAll: "ml", Patterns: config.PatternSelector{All: true}},
		} {
			sc.Unicode = &on
			sc.Hints = append(sc.Hints, "prefer-match")
			w, _, diags, err := CompileFileDiag(config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{sc}}, "")
			if err != nil {
				t.Fatalf("%v: %v", sc, err)
			}
			validateWASM(t, w)
			if len(pats) == 40 && sc.Find != "" && !sc.Overlapping {
				chars := 0
				for _, b := range diags[0].Buckets {
					chars += b.MemberSkipCharStates
				}
				if chars == 0 {
					t.Errorf("%v: no member state strides whole characters", sc)
				}
			}
		}
	}
}

// TestRareSinglePatternPaths compiles single patterns that each reach a branch
// no other test does — limits a pattern exceeds (a reversed prefix automaton
// over 255 or 2,048 states, per-search notes that cannot cover the cycle
// states, a find DFA over max_dfa_memory), a switch with nothing to hand over
// to once Backtracking is off, shapes at the edges of the literal-chain and
// alternation analysers — and validates every module. Where the branch ends
// the compile, the error must say why; where it shows in the report, the
// report must say so.
func TestRareSinglePatternPaths(t *testing.T) {
	// prefixAlt(n): n alternatives whose forward automaton stays small and
	// whose reversed one needs about 2^n states.
	prefixAlt := func(n int) string {
		alts := make([]string, 0, n)
		for k := 0; k < n; k++ {
			s := string(rune('a' + k))
			if k > 0 {
				s += fmt.Sprintf("[xy]{%d}", k)
			}
			s += "x"
			if r := n - 1 - k; r > 0 {
				s += fmt.Sprintf("[xy]{%d}", r)
			}
			alts = append(alts, s)
		}
		return "(?:" + strings.Join(alts, "|") + ")"
	}
	var nine, ten []string
	for c := 'a'; c <= 'i'; c++ {
		nine = append(nine, string(c)+"0[0-9]{24}") // one past the two-byte Teddy's eight
	}
	for c := 'a'; c <= 'j'; c++ {
		ten = append(ten, string(c)+"[0-9]{230}x") // the lenient alternation over 2,048 states
	}
	const btOff = -1
	find := func(re string) config.PatternEntry { return config.PatternEntry{Name: "p", Regexp: re, FindFunc: "f"} }
	groups := func(re string) config.PatternEntry {
		return config.PatternEntry{Name: "p", Regexp: re, GroupsFunc: "g"}
	}
	for _, c := range []struct {
		e        config.PatternEntry
		o        CompileOptions
		wantErr  string // the compile must fail with this
		wantNote string // the report must carry this
	}{
		{e: find(prefixAlt(12) + "foo|[a-z]{13}bar")}, // reversed prefix over the build cap
		{e: find(prefixAlt(8) + "foo|[a-z]{9}bar")},   // reversed prefix over u8 ids
		{e: find(`[a-z]+x`), o: CompileOptions{MaxDFAMemory: 1, MaxBTInstructions: btOff},
			wantErr: "its find DFA table is over the memory bound (1 bytes)"},
		{e: find(` (?:\b|0*)0`), o: CompileOptions{MaxBTInstructions: btOff},
			wantErr: "its find DFA has an ambiguous word-boundary target"},
		{e: find(`[a-k][ab]{6}foo`), o: CompileOptions{MaxDFAStates: 20, StartAnywhereSwitchN: 1, MaxBTInstructions: btOff},
			wantNote: "find: switch — forced"},
		{e: find(`a(?:\b*b|c)`)}, // the zero-width collapse changes the program, so it is undone
		{e: find(`[^\x{17E}-\x{180}]`)},
		{e: config.PatternEntry{Name: "p", Regexp: `x{130}[^y]*y`, MatchFunc: "m"}, wantNote: "byte-class compressed table"},
		{e: find(`xy[a-z]{130}(?m:$)|zz[0-9]{24}`)},
		{e: find(`[a-z]{2}foo[a-z]{130}x|[0-9]{2}bar[0-9]+y`), wantNote: "byte-class compressed table"},
		{e: find(`[a-z]{2}ab[^\n]*c[^\n]*|[0-9]{2}xy[^\n]*z[^\n]*`), wantNote: "alternation literal-anchored find"},
		{e: find(`[a-z]{2}(?:ab|cb|db|eb|fb)x|[0-9]{2}(?:gb|hb|ib|jb|kb)y`), wantNote: "alternation literal-anchored find"},
		{e: find(`foo[a-z]{13,20}^|bar[0-9]{13,20}`)},
		{e: find(`[ab]{4}XY[0-9]{24,30}`), wantNote: "literal-anchored find"},
		{e: groups(`foo([a-z]){24}`)},
		{e: groups(`foo([a-z]){24,30}`)},
		{e: groups(`foo([a-z]){24}|bar([0-9]){24}`)},
		{e: find(strings.Join(nine, "|"))},
		{e: groups(`^(a)^(b)`)},
		{e: find(strings.Join(ten, "|"))},
		{e: find(`foo,\b[a-z]*y?x|bar[0-9]{24}`), wantNote: "find: switch — not provably linear"},
		// A switch whose start-anywhere find is over the limits and whose
		// Backtracking find is off keeps today's find, plain and literal-anchored.
		{e: find(`a[ab]{11}[ab]*x`), o: CompileOptions{MaxBTInstructions: btOff}, wantNote: "find: switch unavailable — today's find kept"},
		{e: find(`a[ab]{11}[ab]*xyz[a-z]*q`), o: CompileOptions{MaxBTInstructions: btOff}, wantNote: "find: switch unavailable — today's find kept"},
		// 2,048 cycle states: more than per-search notes cover.
		{e: find(`(?:a|b)*a(?:a|b){10}c|a`), o: CompileOptions{MaxDFAStates: 20000}},
		{e: find(`(?:a|b)*a(?:a|b){10}c|a`), o: CompileOptions{MaxDFAStates: 20000, MaxBTInstructions: btOff},
			wantErr: "more than per-search notes cover"},
		// The part after the literal is over the build cap when unanchored, so
		// whether it can contain the literal is answered "yes".
		{e: find(`[0-9]+xyz(?:|[ab]*a[ab]{11})`), wantNote: "find: switch — not provably linear"},
		// More looping states than the start-anywhere forward pass skips over.
		{e: find(`x[^\n]*|y[^\n]*1|z[^\n]*2`), o: CompileOptions{StartAnywhereFind: true}, wantNote: "find: start-anywhere — forced"},
		// Shapes from tools/re2test's custom corpora, each the one input there
		// that reaches its branch.
		{e: find(`\bfoo\b`), o: CompileOptions{Unicode: true, LikelyMode: LikelyMatch}},
		{e: groups(`((a*)+)`), o: CompileOptions{Unicode: true}},
		{e: find(`[0-9]{8}ghp_[A-Za-z0-9]{36}|[a-f]{8}gzork[0-9]{4}`), wantNote: "alternation literal-anchored find"},
		{e: find(`^A[0-9]{24,30}?|zz[0-9]{24}`)},
		{e: find(`[a-z]{12,}[0-9]`), o: CompileOptions{LikelyMode: LikelyMatch}},
		{e: find(`^(\B|0)*`)}, // a fallback-only find that matches only at 0
		{e: find(`0$|-(\b|0*)0`)},
		{e: find(`[^\p{L}\s]+`), o: CompileOptions{Unicode: true, LikelyMode: LikelyNoMatch}},
		{e: config.PatternEntry{Name: "p", Regexp: `\P{Any}`, MatchFunc: "m"}, o: CompileOptions{Unicode: true}},
		{e: groups(`([^,]+),[0-9]*`)}, // not the single-capture affix shape
	} {
		r := &Reporter{}
		o := c.o
		o.Report = r
		w, _, err := Compile([]config.PatternEntry{c.e}, 0, true, o)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want %q", c.e.Regexp, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.e.Regexp, err)
		}
		validateWASM(t, w)
		r.End()
		var sb strings.Builder
		r.Render(&sb)
		if !strings.Contains(sb.String(), c.wantNote) {
			t.Errorf("%s: report lacks %q:\n%s", c.e.Regexp, c.wantNote, sb.String())
		}
	}
	if _, err := SelectEngine(`^(a)^(b)`, CompileOptions{}); err != nil {
		t.Error(err)
	}
}

// TestAnchorLiteralHint: a find's `anchor_literal:` reaches both extractors,
// and the one verbose note says what each did with it. A hint either takes
// effect or leaves the module exactly as it was without one — named a literal
// no top-level part is, refused by a guard of the literal-anchored find (which
// then builds today's split), or equal to the literal already chosen.
func TestAnchorLiteralHint(t *testing.T) {
	const url = `https?://[^/ ]+/api/v1/[a-z]+`
	find := func(re, hint string) config.PatternEntry {
		return config.PatternEntry{Name: "p", Regexp: re, FindFunc: "f", AnchorLiteral: hint}
	}
	build := func(e config.PatternEntry, o CompileOptions) ([]byte, string) {
		t.Helper()
		r := &Reporter{}
		o.Report = r
		w, _, err := Compile([]config.PatternEntry{e}, 0, true, o)
		if err != nil {
			t.Fatalf("%s: %v", e.Regexp, err)
		}
		validateWASM(t, w)
		r.End()
		for _, n := range r.Patterns[0].Notes {
			if strings.HasPrefix(n, "anchor literal") {
				return w, n
			}
		}
		return w, ""
	}
	const bound = "it can start more than 256 bytes into a match, or after a part of unbounded length"
	for _, c := range []struct {
		e       config.PatternEntry
		o       CompileOptions
		note    string // the whole note; "" = none
		changed bool   // the module differs from the one without the hint
	}{
		{e: find(url, "/api/v1/"), changed: true, note: `anchor literal "/api/v1/": taken — the literal-anchored find scans for it`},
		{e: find(url, "http"), note: `anchor literal "http": taken — it begins the pattern, and the find's prefix scan looks for it`},
		{e: find(url, "v1"), note: `anchor literal "v1" not taken — literal-anchored find: ` + hintNotALiteral + "; mandatory literal: " + hintNotALiteral},
		// The mandatory-literal scan, read by a find with no literal prefix:
		// today's DFA find, and the Backtracking find past max_dfa_states.
		{e: find(`\b[A-Z]{3} /[a-z]{1,8} HTTP`, " HTTP"), changed: true,
			note: `anchor literal " HTTP": taken — the find's mandatory-literal scan looks for it`},
		{e: find(`[A-Z]{3} /[a-z]{1,8} HTTP`, " HTTP"), o: CompileOptions{MaxDFAStates: 4}, changed: true,
			note: `anchor literal " HTTP": taken — the find's mandatory-literal scan looks for it`},
		{e: find(`\bGET /[a-z]{1,8} HTTP`, " HTTP"), note: `anchor literal " HTTP" not taken — literal-anchored find: the pattern has a word boundary ` +
			"(\\b or \\B); mandatory literal: the find scans for the literal the pattern begins with instead"},
		// Guards of the literal-anchored find: each refuses the hinted split,
		// and today's is built or refused as without the hint.
		{e: find(`zz(?:a|b){9}a(?:a|b)*yy[0-9]+`, "yy"), note: `anchor literal "yy" not taken — literal-anchored find: ` +
			"the backward DFA over the part before it is too large; mandatory literal: " + bound},
		{e: find(`x*ab[0-9]`, "ab"), note: `anchor literal "ab" not taken — literal-anchored find: the part before it can match the empty string; ` +
			"mandatory literal: " + bound},
		{e: find(`ab[a-z]+(?m:^)cd[0-9]`, "cd"), note: `anchor literal "cd" not taken — literal-anchored find: a line anchor comes before it; ` +
			"mandatory literal: " + bound},
		// A multi-line anchor after the literal refuses the split too, and the
		// note names that guard, not the one before it.
		{e: find(`[a-z]+foo[a-z]*(?m:$)`, "foo"), note: `anchor literal "foo" not taken — literal-anchored find: ` +
			"a multi-line anchor, (?m:^) or (?m:$), comes after it; mandatory literal: " + bound},
		// A one-byte hint is refused, but where the pattern's own one-byte
		// rule anchors the find on that byte the find scans for it.
		{e: find(`[\w.]+@[\w.]+`, "@"), note: `anchor literal "@": taken — the literal-anchored find scans for it`},
		{e: find(`[a-z]+@[a-z]+\.example\.com`, "@"), note: `anchor literal "@" not taken — literal-anchored find: ` +
			"it takes a literal of two bytes or more; mandatory literal: " + bound},
		// The mandatory literal takes it, but the find is today's
		// literal-anchored one, which scans for zz.
		{e: find(`[0-9]{2}zz(?:a|b){9}a(?:a|b){0,6}yy[0-9]`, "yy"), note: `anchor literal "yy" not taken — literal-anchored find: ` +
			"the backward DFA over the part before it is too large; mandatory literal: the find does not scan for one"},
		// A body that returns before either extractor runs: the prefixed
		// literal chain scans for the literal its shape fixes.
		{e: find(`[a-z]{3}AKIA[A-Z0-9]{24}`, "AKIA"), note: `anchor literal "AKIA" not taken — ` +
			"the find body this pattern compiles to scans for what its own shape decides, not a chosen literal"},
		{e: find(`zz(?:a|b)*a(?:a|b){8}yy`, "yy"), note: `anchor literal "yy" not taken — literal-anchored find: the pattern's DFA has more than 256 states; ` +
			"mandatory literal: " + bound},
		{e: find(url, "/api/v1/"), o: CompileOptions{StartAnywhereFind: true}, note: `anchor literal "/api/v1/" not taken — literal-anchored find: ` +
			"the find is the start-anywhere search, which scans for no literal; mandatory literal: " + bound},
		// A byte-mode pattern cannot hold a rune above U+00FF.
		{e: find(`ab[a-z]+cd`, "αβ"), note: `anchor literal "αβ" not taken — it holds a character above U+00FF, which a byte-mode pattern cannot contain`},
		// No find: nothing scans, so no note.
		{e: config.PatternEntry{Name: "p", Regexp: url, MatchFunc: "m", AnchorLiteral: "/api/v1/"}},
	} {
		hinted, note := build(c.e, c.o)
		plain := c.e
		plain.AnchorLiteral = ""
		want, _ := build(plain, c.o)
		if note != c.note {
			t.Errorf("%s hint %q: note\n  %q\nwant\n  %q", c.e.Regexp, c.e.AnchorLiteral, note, c.note)
		}
		if changed := !bytes.Equal(hinted, want); changed != c.changed {
			t.Errorf("%s hint %q: module changed %v, want %v", c.e.Regexp, c.e.AnchorLiteral, changed, c.changed)
		}
	}
}

// TestCompileRejectsTablesPastTwoGiB: tables are laid out with int32
// addresses, so a table base past 2 GiB — or tables that grow past it — used
// to wrap and compile without an error into a module whose memory did not hold
// its own tables. Each such base must now be refused, naming the address; a
// base whose tables fit must still compile.
func TestCompileRejectsTablesPastTwoGiB(t *testing.T) {
	entry := config.PatternEntry{Regexp: `[a-z]+@example\.com`, FindFunc: "f"}
	for _, c := range []struct {
		name    string
		base    int64
		entries []config.PatternEntry
		want    string // "" = compiles
	}{
		{"negative base", -1, []config.PatternEntry{entry}, "the table base is -1"},
		{"base at 2 GiB", 1 << 31, []config.PatternEntry{entry}, "the table base is 2147483648"},
		{"base just under 4 GiB", 1<<32 - 1<<16, []config.PatternEntry{entry}, "the table base is 4294901760"},
		{"base of 8 GiB", 1 << 33, []config.PatternEntry{entry}, "the table base is 8589934592"},
		{"tables crossing 2 GiB", 1<<31 - 1000, []config.PatternEntry{entry}, "reach past it"},
		// The first pattern fits; the page boundary after it is 2 GiB, where
		// the second would start.
		{"second pattern past 2 GiB", 1<<31 - 1<<16, []config.PatternEntry{entry, {Regexp: `x[0-9]+`, FindFunc: "g"}},
			"reach past it"},
		{"tables below 2 GiB", 1 << 30, []config.PatternEntry{entry}, ""},
	} {
		w, _, err := Compile(c.entries, c.base, true)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			validateWASM(t, w)
			continue
		}
		if !errors.Is(err, ErrTablesOutOfRange) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want ErrTablesOutOfRange with %q", c.name, err, c.want)
		}
	}
}

// TestFailedWalkBound pins the bounded-walk clause on both sides of it: a
// pattern whose failed attempts can only walk a few bytes, and one whose
// non-accepting loop lets them walk to the end — including the case where
// that loop is reached only THROUGH an accepting state, which a successful
// attempt walks after its last accept.
func TestFailedWalkBound(t *testing.T) {
	for _, c := range []struct {
		pat     string
		bounded bool
	}{
		{`foo[a-z]+`, true},
		{`[0-9]{3}-[0-9]{4}`, true},
		{`[0-9]+`, true},
		{`a*b`, false},
		{`x[a-z]*y`, false},
		{`a*b|a`, false}, // the loop is behind the accept of `a`
	} {
		m, err := compile(bytePat(c.pat), CompileOptions{ForceEngine: EngineDFA, LeftmostFirst: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := failedWalkBound(dfaTableFrom(m.(*dfa))); ok != c.bounded {
			t.Errorf("%s: bounded = %v, want %v", c.pat, ok, c.bounded)
		}
	}
}

// TestScanSplitOnlyAgreesOnAllForm: an overlapping set whose `scan_all` alone
// needs the split, with the split member on the Backtracking find. The scan
// copy's `_all` form is the wide one; the unsplit half, which keeps the answer
// cache for `find`, must take the same form instead of making the whole set
// split (which cost that `find` its cache: ×4 per doubling).
func TestScanSplitOnlyAgreesOnAllForm(t *testing.T) {
	sc := config.SetConfig{Name: "s", Find: "f", ScanAll: "sa", Overlapping: true,
		Patterns: config.PatternSelector{All: true}}
	cfg := config.BuildConfig{
		Patterns: []config.PatternEntry{
			{Name: "a", Regexp: `foo\w+`},
			{Name: "b", Regexp: `a[ab]{12}c[a-z]*z`},
			{Name: "c", Regexp: `\bbar\b`},
		},
		Sets: []config.SetConfig{sc},
	}
	cs, err := compileSetForInspection(sc, cfg, CompileSetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cs.scanComp == nil {
		t.Fatal("the scan pair did not forward to a split copy")
	}
	if len(cs.split) != 0 {
		t.Errorf("the set itself split %d members; only its scan copy should", len(cs.split))
	}
	if !cs.usesOverlapDP() {
		t.Error("the unsplit half lost the answer cache")
	}
	if !cs.scanComp.btSplit || !cs.wideAll() || !cs.scanComp.wideAll() {
		t.Errorf("wide forms: set %v, scan copy %v (Backtracking split %v), want both wide",
			cs.wideAll(), cs.scanComp.wideAll(), cs.scanComp.btSplit)
	}
	if !SetAdmitsBacktracking(sc, cfg) {
		t.Error("SetAdmitsBacktracking = false, but the scan copy's member can answer unknown")
	}
}

// TestSetSplitRule pins which members a gated set splits out of its buckets
// (set_split.go): those that are not provably linear in the set's bodies.
func TestSetSplitRule(t *testing.T) {
	for _, c := range []struct {
		pat   string
		split bool
	}{
		{`[a-z]+X`, true},
		{`foo[a-z]+bar`, true},
		{`a+b`, true},
		{`[a-z]+@example\.com`, true},
		{`\w+@\w+`, true},
		{`(?:a*b)?`, true},
		{`union[ \t]+k00a+`, false},
		{`union[ \t]+[a-z]{6}[0-9]{2}`, false},
		{`union[ \t]+k00\w+`, false},
		{`A="[a-z0-9]+"`, false},
		{`AKIA[A-Z0-9]{16}`, false},
		{`[a-z]{4}[0-9]{3}`, false},
		{`a+`, false},
		{`foo[a-z]+`, false},
		// Assertions: judged with their conditions; the start-anywhere find
		// serves them through its context passes.
		{`\b[a-z]+X`, true},
		{`[a-z]+X\b`, true},
		{`\bfoo\w*\b`, false},
		// Its start-anywhere automaton is over the state limit (2^11 states
		// for `a[ab]{11}`), so the Backtracking find serves it.
		{`a[ab]{11}c[a-z]*X`, true},
	} {
		cfg := config.BuildConfig{
			Patterns: []config.PatternEntry{{Name: "p", Regexp: c.pat}},
			Sets:     []config.SetConfig{{Name: "s", Find: "f", Patterns: config.PatternSelector{All: true}}},
		}
		_, _, diags, err := CompileFileDiag(cfg, "")
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		if got := len(diags[0].SplitMembers) > 0; got != c.split {
			t.Errorf("%s: split = %v, want %v", c.pat, got, c.split)
		}
		wantBT := c.pat == `a[ab]{11}c[a-z]*X`
		if got := len(diags[0].SplitBacktracking) > 0; got != wantBT {
			t.Errorf("%s: Backtracking split = %v, want %v", c.pat, got, wantBT)
		}
	}

	// No count cap: the merge wrapper's per-member locals are full width, so
	// a set with more members than one byte of local indices addresses splits
	// every one of them.
	for _, n := range []int{24, 40} {
		var regexps []config.PatternEntry
		for i := 0; i < n; i++ {
			regexps = append(regexps, config.PatternEntry{Name: fmt.Sprintf("p%d", i), Regexp: fmt.Sprintf(`[a-z]+Q%d`, i)})
		}
		cfg := config.BuildConfig{Patterns: regexps,
			Sets: []config.SetConfig{{Name: "s", Find: "f", Patterns: config.PatternSelector{All: true}}}}
		_, _, diags, err := CompileFileDiag(cfg, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(diags[0].SplitMembers); got != n {
			t.Errorf("%d members: %d split, want %d", n, got, n)
		}
	}
}

// TestSetSplitPaths drives the split paths the rule table above does not: a
// scan pair whose split member needs the start-anywhere find's context passes,
// an overlapping set whose no-cache companion splits a member onto
// Backtracking, a second set compiled after a first allocated i64 globals, and
// a spec built without its id space.
func TestSetSplitPaths(t *testing.T) {
	compileDiag := func(t *testing.T, regexps []config.PatternEntry, sets []config.SetConfig) []SetDiag {
		t.Helper()
		_, _, diags, err := CompileFileDiag(config.BuildConfig{Patterns: regexps, Sets: sets}, "")
		if err != nil {
			t.Fatal(err)
		}
		return diags
	}
	all := config.PatternSelector{All: true}

	t.Run("scan pair with an assertion member", func(t *testing.T) {
		d := compileDiag(t, []config.PatternEntry{{Name: "p", Regexp: `\b[a-z]+X`}},
			[]config.SetConfig{{Name: "s", Find: "f", ScanAny: "sa", ScanAll: "sl", Patterns: all}})
		if len(d[0].SplitMembers) != 1 {
			t.Errorf("split members %v, want the one member", d[0].SplitMembers)
		}
	})

	t.Run("no-cache companion on Backtracking", func(t *testing.T) {
		d := compileDiag(t, []config.PatternEntry{{Name: "a", Regexp: `a+`}, {Name: "b", Regexp: `a[ab]{11}c[a-z]*X`}},
			[]config.SetConfig{{Name: "s", Find: "f", Overlapping: true, Patterns: all}})
		if len(d[0].NoCacheSplitBacktracking) != 1 {
			t.Errorf("companion Backtracking members %v, want member 1", d[0].NoCacheSplitBacktracking)
		}
	})

	t.Run("a second set after i64 globals", func(t *testing.T) {
		d := compileDiag(t,
			[]config.PatternEntry{{Name: "b", Regexp: `a[ab]{11}c[a-z]*X`}, {Name: "c", Regexp: `[a-z]+Q`}},
			[]config.SetConfig{
				{Name: "s1", Find: "f1", Patterns: config.PatternSelector{Names: []string{"b"}}},
				{Name: "s2", Find: "f2", Patterns: config.PatternSelector{Names: []string{"c"}}},
			})
		if len(d) != 2 || len(d[0].SplitBacktracking) != 1 || len(d[1].SplitMembers) != 1 {
			t.Errorf("diags %+v, want s1 split onto Backtracking and s2 split", d)
		}
	})

	t.Run("merge state in memory", func(t *testing.T) {
		// Past splitMergeLocalMembers the merge keeps its per-member values in
		// the table memory: a valid module in both memory layouts, with the
		// merge's locals no longer growing with the member count.
		prev := splitMergeLocalMembers
		splitMergeLocalMembers = 0
		defer func() { splitMergeLocalMembers = prev }()
		regexps := []config.PatternEntry{
			{Name: "a", Regexp: `[a-z]+Q`}, {Name: "b", Regexp: `foo\w+bar|foo`},
			{Name: "c", Regexp: `a[ab]{11}c[a-z]*X`}, {Name: "d", Regexp: `AKIA[A-Z0-9]{16}`},
		}
		for _, output := range []string{"", "merged.wasm"} {
			wasm, _, d, err := CompileFileDiag(config.BuildConfig{Output: output, Patterns: regexps,
				Sets: []config.SetConfig{{Name: "s", Find: "f", ScanAll: "sl", Patterns: all}}}, "")
			if err != nil {
				t.Fatal(err)
			}
			validateWASM(t, wasm)
			if len(d[0].SplitMembers) < 2 {
				t.Errorf("output %q: split members %v, want at least two", output, d[0].SplitMembers)
			}
		}
	})

	t.Run("Backtracking split of a zero-width cycle", func(t *testing.T) {
		// The start-anywhere automaton is over the state limit (2^12 states
		// from [ab]{11}), so the member is split onto the Backtracking find;
		// `(?:a|)+` is a cycle that consumes nothing, so that find is the
		// fallback body alone.
		pat := `(?:a|)+a[ab]{11}c[a-z]*X`
		if !btFindBuildable(bytePat(pat)) {
			t.Fatal("btFindBuildable = false; want the Backtracking find to take it")
		}
		wasm, _, d, err := CompileFileDiag(config.BuildConfig{
			Patterns: []config.PatternEntry{{Name: "z", Regexp: pat}},
			Sets:     []config.SetConfig{{Name: "s", Find: "f", Patterns: all}},
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		validateWASM(t, wasm)
		if len(d[0].SplitBacktracking) != 1 {
			t.Errorf("split onto Backtracking %v, want the member", d[0].SplitBacktracking)
		}
	})

	t.Run("wide scan pair with the counter", func(t *testing.T) {
		// Past 64 ids `scan_all` answers through the caller's bitmap, so the
		// counter's hand-over carries the out pointer and adds the automaton's
		// hits to the ones already counted.
		pats := []string{`foo[a-z]+bar`}
		for i := 0; i < 70; i++ {
			pats = append(pats, fmt.Sprintf("kw%02dX", i))
		}
		wasm, _, diags, err := CompileFileDiag(setConfigWith(pats, false, "scan_any", "scan_all"), "")
		if err != nil {
			t.Fatal(err)
		}
		validateWASM(t, wasm)
		if u := diags[0].ScanUnion; u == nil || !u.Counter || !u.Wide || u.Direct {
			t.Errorf("scan union %+v, want a wide automaton behind the counter", u)
		}
	})

	t.Run("suffix members in every capability", func(t *testing.T) {
		// Members whose every match ends at the input's end are searched by
		// the backward pass alone, in the find's merge and the scan pair's —
		// with and without an assertion beside them; the full report names
		// their search.
		for _, pats := range [][]string{
			{`foo[0-9]+`, `[a-z]+\.(?:exe|dll)$`, `a\w*z`, `admin[a-z]*@example\.com$`},
			{`foo[0-9]+`, `\b[a-z]+\.(?:exe|dll)$`, `a\w*z\b`, `admin[a-z]*@example\.com$`},
		} {
			for _, out := range []string{"", "merged.wasm"} {
				cfg := setConfigWith(pats, false, "find", "scan_any", "scan_all")
				cfg.Output = out
				rep := &Reporter{}
				wasm, err := CompileModule(cfg, rep)
				if err != nil {
					t.Fatal(err)
				}
				validateWASM(t, wasm)
				var b strings.Builder
				if err := rep.Write(&b, VerboseFull, VerbosePlain); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(b.String(), "(suffix)") {
					t.Errorf("%v, output %q: the report names no suffix search:\n%s", pats, out, b.String())
				}
			}
		}
	})

	t.Run("a spec without its id space", func(t *testing.T) {
		var prefixPool, suffixPool dfaPool
		info, err := analyzePattern(config.PatternEntry{Regexp: `[a-z]+X`}, &prefixPool, &suffixPool)
		if err != nil {
			t.Fatal(err)
		}
		spec := SetSpec{Name: "s", Find: "f", ScanAny: "sa",
			DeclaredPatternCount: 1, Patterns: []*PatternInfo{info}, PatternIDs: []int{0}}
		cs := CompileSet(spec, &prefixPool, &suffixPool, CompileSetOptions{})
		if len(cs.split) != 1 || cs.wideAll() {
			t.Errorf("split %d members, wideAll %v; want 1 and narrow", len(cs.split), cs.wideAll())
		}
	})
}

// TestModuleGlobalsCloneIsIndependent pins what the split trial relies on: a
// clone allocates, and gives initial values, without touching the original.
func TestModuleGlobalsCloneIsIndependent(t *testing.T) {
	g := &moduleGlobals{}
	a := g.AllocInit(5)
	b := g.AllocI64(7)
	c := g.clone()
	c.setInit(a, 9)
	c.AllocI64(1)
	c.i64[b] = 8
	if g.inits[a] != 5 || g.i64[b] != 7 || g.Count() != 3 {
		t.Errorf("the original changed: inits %v, i64 %v, count %d", g.inits, g.i64, g.Count())
	}
	if c.inits[a] != 9 || c.i64[b] != 8 || c.Count() != 4 {
		t.Errorf("the clone did not keep its own values: inits %v, i64 %v, count %d", c.inits, c.i64, c.Count())
	}
}

// TestSetSplitBudget pins the start-anywhere tables' budget: the smallest
// tables get the start-anywhere find while the total fits, the rest the
// Backtracking find, and a candidate already on Backtracking stays there.
func TestSetSplitBudget(t *testing.T) {
	pats := []*PatternInfo{{fullPattern: `[a-z]+Q1`, rp: bytePat(`[a-z]+Q1`)}, {fullPattern: `[a-z]+Q2`, rp: bytePat(`[a-z]+Q2`)}, {fullPattern: `[a-z]+Q3`, rp: bytePat(`[a-z]+Q3`)}, {fullPattern: `\b[a-z]+X`, rp: bytePat(`\b[a-z]+X`)}}
	cands := []splitCand{{idx: 0, saBytes: 300}, {idx: 1, saBytes: 100}, {idx: 2, saBytes: 200}, {idx: 3, bt: true}}
	got := budgetSplit(cands, pats, CompileSetOptions{}, 350)
	want := []bool{true, false, false, true} // 100 + 200 fit; 300 does not
	for i, c := range got {
		if c.bt != want[i] {
			t.Errorf("candidate %d (%d bytes): Backtracking = %v, want %v", c.idx, c.saBytes, c.bt, want[i])
		}
	}
}

// TestSearchSizes pins what a stub is told to allocate per search, through
// both public entry points: notes for a find or groups export whose automaton
// has a cycle state; the Backtracking budget for a Backtracking find, and its
// kept memo only where the memo's memory is the input's (a standalone build,
// not a merged one); nothing for an export that keeps no block; and one block
// per split member for a set, under `find` and its batch entry's names alike.
func TestSearchSizes(t *testing.T) {
	regexps := []config.PatternEntry{
		{Name: "overrun", Regexp: `a*b|a`, FindFunc: "overrun_find"},
		{Name: "overrun_groups", Regexp: `(x)(?:[a-z]*y)?`, GroupsFunc: "overrun_groups"},
		{Name: "bt", Regexp: `(?:a|b)*a(?:a|b){12}c|a`, FindFunc: "bt_find"},
		{Name: "plain", Regexp: `abc`, FindFunc: "plain_find"},
		{Name: "split_member", Regexp: `foo\w+bar|foo`},
		{Name: "aws", Regexp: `AKIA[A-Z0-9]{16}`},
	}
	sets := []config.SetConfig{{Name: "split", Find: "scan_split",
		Patterns: config.PatternSelector{Names: []string{"split_member", "aws"}}},
		{Name: "plain", Find: "scan_plain", Patterns: config.PatternSelector{Names: []string{"aws"}}}}
	for _, merged := range []bool{false, true} {
		cfg := config.BuildConfig{ImportModule: "m", Patterns: regexps, Sets: sets}
		if merged {
			cfg.Output = "merged.wasm"
		}
		sz, err := SearchSizes(cfg)
		if err != nil {
			t.Fatalf("merged=%v: %v", merged, err)
		}
		for _, f := range []string{"overrun_find", "overrun_groups"} {
			if sz[f].NotesBytes == 0 {
				t.Errorf("merged=%v: %s keeps no notes", merged, f)
			}
		}
		// Every build keeps a tripped search's memo: a merged one in the
		// host's memory, through its second fallback body.
		if bt := sz["bt_find"]; !bt.BTBudget || bt.BTMemoBytes == 0 {
			t.Errorf("merged=%v: bt_find = %+v: want the budget and a memo", merged, bt)
		}
		if sz["plain_find"].Block() {
			t.Errorf("merged=%v: plain_find keeps a block it has no use for", merged)
		}
		if _, ok := sz["scan_plain"]; ok {
			t.Errorf("merged=%v: a set with no split member was given blocks", merged)
		}
		for _, f := range []string{"scan_split", config.SetBatchExportName("scan_split")} {
			if b := sz[f].Blocks; len(b) != 1 || b[0].NotesBytes == 0 {
				t.Errorf("merged=%v: %s blocks = %+v, want the split member's, with notes", merged, f, b)
			}
		}
	}
	if _, err := SearchSizes(config.BuildConfig{ImportModule: "m",
		Patterns: []config.PatternEntry{{Name: "x", Regexp: `(`, FindFunc: "f"}}}); err == nil {
		t.Error("a config that does not compile gave sizes rather than an error")
	}

	w, _, m, err := CompileWithSearchSizes(regexps[:4], 0, true, 0, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	validateWASM(t, w)
	if m["overrun_find"].NotesBytes == 0 || !m["bt_find"].BTBudget || m["plain_find"].Block() {
		t.Errorf("CompileWithSearchSizes = %+v", m)
	}
}

// ── Pattern references ─────────────────────────────────────────────────────
//
// config.ExpandReferences rewrites a regexp written with references into the
// regexp it stands for. The compiler sees only that, so the module must be
// byte for byte the module of the same config written out by hand.

// refsConfig is a config written with references, and handConfig the same
// config written out by hand.
func refsConfig(t *testing.T, withSet bool) (refs, hand config.BuildConfig) {
	t.Helper()
	pieces := []config.PatternEntry{
		{Name: "scheme", Regexp: `[a-zA-Z][a-zA-Z0-9+.-]*`},
		{Name: "hostname", Regexp: `[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*`},
		{Name: "path", Regexp: `[^?#\s]*`},
	}
	refs = config.BuildConfig{ImportModule: "m", Patterns: append(slices.Clone(pieces),
		config.PatternEntry{Name: "url", Regexp: `(?&scheme)://(?<&hostname>)(?:/(?&path))?`, GroupsFunc: "url_groups", FindFunc: "url_find"},
		config.PatternEntry{Name: "email", Regexp: `[a-z.]+@(?&hostname)`, MatchFunc: "email_match"},
	)}
	hand = config.BuildConfig{ImportModule: "m", Patterns: append(slices.Clone(pieces),
		config.PatternEntry{Name: "url", Regexp: `(?:[a-zA-Z][a-zA-Z0-9+.-]*)://(?<hostname>[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)(?:/(?:[^?#\s]*))?`, GroupsFunc: "url_groups", FindFunc: "url_find"},
		config.PatternEntry{Name: "email", Regexp: `[a-z.]+@(?:[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)`, MatchFunc: "email_match"},
	)}
	if withSet {
		refs.Sets = []config.SetConfig{{Name: "links", Find: "links_find", Patterns: config.PatternSelector{Names: []string{"url"}},
			Regexps: []string{`ftp://(?&hostname)`, `mailto:[a-z]+`}}}
		hand.Sets = []config.SetConfig{{Name: "links", Find: "links_find", Patterns: config.PatternSelector{Names: []string{"url"}},
			Regexps: []string{`ftp://(?:[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)`, `mailto:[a-z]+`}}}
	}
	if err := config.ExpandReferences(&refs); err != nil {
		t.Fatal(err)
	}
	return refs, hand
}

func TestReferencesCompileByteIdentical(t *testing.T) {
	for _, withSet := range []bool{false, true} {
		refs, hand := refsConfig(t, withSet)
		a, _, err := CompileFile(refs, "")
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := CompileFile(hand, "")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("withSet=%v: references compile to %d bytes, the same config by hand to %d — not identical", withSet, len(a), len(b))
		}
	}
}

// `--verbose` shows what a pattern written with references stands for, and
// lists a set's own regexps the way it lists patterns.
func TestReferencesVerbose(t *testing.T) {
	refs, _ := refsConfig(t, true)
	// A piece's byte_mode is its own: the pattern using it decides its mode.
	refs.Patterns = append(refs.Patterns,
		config.PatternEntry{Name: "high", Regexp: `[\x80-\xff]+`, ByteMode: true},
		config.PatternEntry{Name: "blob", Regexp: `X(?&high)`, FindFunc: "blob_find"})
	refs.Patterns[3].Regexp, refs.Patterns[3].Expanded = `(?&scheme)://(?<&hostname>)(?:/(?&path))?`, nil
	refs.Patterns[4].Regexp, refs.Patterns[4].Expanded = `[a-z.]+@(?&hostname)`, nil
	refs.Sets[0].Regexps, refs.Sets[0].Expansions = []string{`ftp://(?&hostname)`, `mailto:[a-z]+`}, nil
	if err := config.ExpandReferences(&refs); err != nil {
		t.Fatal(err)
	}
	rep := &Reporter{}
	if _, _, _, err := compileFileDiagReport(refs, "", CompileSetOptions{}, rep); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	rep.Render(&b)
	out := b.String()
	for _, want := range []string{
		"  url                  (?&scheme)://(?<&hostname>)(?:/(?&path))?\n" +
			`    expanded: (?:[a-zA-Z][a-zA-Z0-9+.-]*)://(?<hostname>[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)(?:/(?:[^?#\s]*))?` + "\n",
		"  links: regexps[0]    ftp://(?&hostname)\n    expanded: ftp://(?:[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*)\n    mode:   byte\n    engine: none",
		"  links: regexps[1]    mailto:[a-z]+\n    mode:   byte\n",
		"  blob                 X(?&high)\n    expanded: X(?:[\\x80-\\xff]+)\n    mode:   unicode\n",
		"  hostname             [a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*\n    mode:   byte\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("render missing\n%s\n--- got ---\n%s", want, out)
		}
	}
	if strings.Count(out, "expanded:") != 4 {
		t.Errorf("want 4 expanded lines (url, email, blob, links: regexps[0])\n%s", out)
	}
	var nilRep *Reporter
	nilRep.Expanded("x")
	(&Reporter{}).Expanded("x") // no scope open
}

// A pattern written with references is named as written wherever the set
// path names one: a mode conflict, a member that does not parse, a pattern's
// owner label.
func TestReferencesNamedAsWrittenInSets(t *testing.T) {
	yes := true
	cfg := config.BuildConfig{ImportModule: "m",
		Patterns: []config.PatternEntry{
			{Name: "ascii", Regexp: `[a-z]+`},
			{Regexp: `(?&ascii)`, Unicode: &yes},
			{Name: "b", Regexp: `x`, ByteMode: true},
		},
		Sets: []config.SetConfig{{Name: "s", Find: "sf", Patterns: config.PatternSelector{All: true}}}}
	if err := config.ExpandReferences(&cfg); err != nil {
		t.Fatal(err)
	}
	_, _, err := CompileFile(cfg, "")
	if err == nil || !strings.Contains(err.Error(), `member "(?&ascii)" asks for Unicode mode`) || strings.Contains(err.Error(), `(?:[a-z]+)`) {
		t.Errorf("mode conflict: err = %v, want the member named as written", err)
	}

	// A member whose expanded text does not parse — only a config built in
	// code can carry one: ExpandReferences parses every piece first.
	bad := config.BuildConfig{ImportModule: "m",
		Patterns: []config.PatternEntry{{Name: "u", Regexp: `x`, FindFunc: "f"}},
		Sets: []config.SetConfig{{Name: "s", Find: "sf", Regexps: []string{`(`},
			Expansions: []*config.Expansion{{Source: `(?&p)(`}}}}}
	_, _, err = CompileFile(bad, "")
	if err == nil || !strings.Contains(err.Error(), `analyzePattern: parse "(?&p)("`) {
		t.Errorf("parse error: err = %v, want the member named as written", err)
	}

	p, err := compilePattern(config.PatternEntry{Regexp: `a+`, FindFunc: "f", Expanded: &config.Expansion{Source: `(?&p)`}},
		0, 0, CompileOptions{globals: &moduleGlobals{}})
	if err != nil || p.label != `(?&p)` {
		t.Errorf("owner label = %q (%v), want the pattern as written", p.label, err)
	}
}

// A set's own regexps are listed in the mode the set runs them in, not the
// one they would pick alone: `.` alone is byte mode.
func TestVerboseSetRegexpsInSetMode(t *testing.T) {
	yes := true
	for _, c := range []struct {
		name string
		cfg  config.BuildConfig
		want string
	}{
		{"unicode key", config.BuildConfig{ImportModule: "m",
			Patterns: []config.PatternEntry{{Name: "u", Regexp: `x`, FindFunc: "f"}},
			Sets:     []config.SetConfig{{Name: "s", Find: "sf", Unicode: &yes, Regexps: []string{`.`}}}}, "unicode"},
		{"a Unicode member", config.BuildConfig{ImportModule: "m",
			Patterns: []config.PatternEntry{{Name: "letters", Regexp: `\pL+`}},
			Sets:     []config.SetConfig{{Name: "s", Find: "sf", Patterns: config.PatternSelector{Names: []string{"letters"}}, Regexps: []string{`a.c`}}}}, "unicode"},
		{"byte set", config.BuildConfig{ImportModule: "m",
			Patterns: []config.PatternEntry{{Name: "u", Regexp: `x`, FindFunc: "f"}},
			Sets:     []config.SetConfig{{Name: "s", Find: "sf", Regexps: []string{`a.c`}}}}, "byte"},
	} {
		rep := &Reporter{}
		_, _, diags, err := compileFileDiagReport(c.cfg, "", CompileSetOptions{}, rep)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var b bytes.Buffer
		rep.Render(&b)
		if want := "  s: regexps[0]        " + c.cfg.Sets[0].Regexps[0] + "\n    mode:   " + c.want + "\n"; !strings.Contains(b.String(), want) {
			t.Errorf("%s: render missing\n%s\n--- got ---\n%s", c.name, want, b.String())
		}
		// --diag-json reports the same mode for the set.
		if len(diags) != 1 || diags[0].Mode != c.want {
			t.Errorf("%s: diag mode = %+v, want %q like the verbose line", c.name, diags, c.want)
		}
	}
}

// A refusal whose cause is in a piece names the piece; one whose cause is in
// the pattern's own text names the pattern as written.
func TestReferencesRuneGateNamesPiece(t *testing.T) {
	load := func(patterns []config.PatternEntry, sets []config.SetConfig) config.BuildConfig {
		cfg := config.BuildConfig{ImportModule: "m", Patterns: patterns, Sets: sets}
		if err := config.ExpandReferences(&cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	const gate = "pattern contains the rune U+0430, above U+00FF, which byte mode cannot match; without byte mode the pattern compiles in Unicode mode"
	set := []config.SetConfig{{Name: "s", Find: "sf", Regexps: []string{`zz`}}}
	for _, sets := range [][]config.SetConfig{nil, set} {
		cfg := load([]config.PatternEntry{
			{Name: "cyrname", Regexp: `[а-я]+`},
			{Name: "word", Regexp: `w(?&cyrname)`},
			{Name: "login", Regexp: `user=(?&word)`, ByteMode: true, FindFunc: "f"},
		}, sets)
		_, _, err := CompileFile(cfg, "")
		want := `compile pattern "login", piece "cyrname" (used by "word", used by "login"): ` + gate
		if err == nil || err.Error() != want {
			t.Errorf("sets=%v: err = %v\nwant %s", sets != nil, err, want)
		}
	}
	// A hand-written pattern is named the same way with a set as without.
	for _, sets := range [][]config.SetConfig{nil, set} {
		cfg := load([]config.PatternEntry{{Regexp: `user=а`, ByteMode: true, FindFunc: "f"}}, sets)
		_, _, err := CompileFile(cfg, "")
		if want := `compile pattern "user=а": pattern contains the rune U+0430`; err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("hand-written, sets=%v: err = %v\nwant %s…", sets != nil, err, want)
		}
	}
	// The rune is the pattern's own: it is named as written.
	cfg := load([]config.PatternEntry{
		{Name: "ascii", Regexp: `[a-z]+`},
		{Regexp: `user=(?&ascii)а`, ByteMode: true, FindFunc: "f"},
	}, nil)
	_, _, err := CompileFile(cfg, "")
	if want := `compile pattern "user=(?&ascii)а": ` + gate; err == nil || err.Error() != want {
		t.Errorf("own rune: err = %v\nwant %s", err, want)
	}
	// The piece blamed is the one holding the REPORTED rune: not one the
	// pattern cut away, which still fails alone for a rune of its own, and none
	// when the rune is the pattern's own.
	cfg = load([]config.PatternEntry{
		{Name: "unused", Regexp: `[а-я]`},
		{Name: "greek", Regexp: `[α-ω]`},
		{Name: "p", Regexp: `(?&unused){0}(?&greek)`, ByteMode: true, FindFunc: "f"},
	}, nil)
	_, _, err = CompileFile(cfg, "")
	if want := `compile pattern "p", piece "greek" (used by "p"): pattern contains the rune U+03B1, above U+00FF`; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("cut-away piece: err = %v\nwant %s…", err, want)
	}
	cfg = load([]config.PatternEntry{
		{Name: "greek", Regexp: `[α-ω]`},
		{Name: "p", Regexp: `ж(?&greek)`, ByteMode: true, FindFunc: "f"},
	}, nil)
	_, _, err = CompileFile(cfg, "")
	if want := `compile pattern "ж(?&greek)": pattern contains the rune U+0436, above U+00FF`; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("the pattern's own rune: err = %v\nwant %s…", err, want)
	}
	// An unnamed pattern whose cause is in a piece is named as written.
	cfg = load([]config.PatternEntry{
		{Name: "cyrname", Regexp: `[а-я]+`},
		{Regexp: `user=(?&cyrname)`, ByteMode: true, FindFunc: "f"},
	}, nil)
	_, _, err = CompileFile(cfg, "")
	if want := `compile pattern "user=(?&cyrname)", piece "cyrname" (used by pattern "user=(?&cyrname)"): ` + gate; err == nil || err.Error() != want {
		t.Errorf("unnamed: err = %v\nwant %s", err, want)
	}
	// The error reads the same unwrapped, as the verbose refusal shows it.
	pe := &pieceError{use: config.PieceUse{Name: "p", UsedBy: []string{`"u"`}}, err: errors.New("boom")}
	if pe.Error() != `piece "p" (used by "u"): boom` || pe.Unwrap().Error() != "boom" {
		t.Errorf("pieceError = %q", pe.Error())
	}
	if err := pieceWithRune(nil, true, 'а', pe.err); err != pe.err {
		t.Errorf("pieceWithRune with no expansion = %v", err)
	}
}

// Python's named-group spelling, (?P<name>…), compiles to the same module as
// the documented (?<name>…): Go parses both to one tree.
func TestNamedGroupOldSpellingCompilesIdentically(t *testing.T) {
	entries := func(open string) []config.PatternEntry {
		return []config.PatternEntry{
			{Name: "e", Regexp: open + "user>[a-z]+)@" + open + "host>[a-z.]+)", GroupsFunc: "g", FindFunc: "f", MatchFunc: "m"},
		}
	}
	old, _, err := Compile(entries("(?P<"), 0, true, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cur, _, err := Compile(entries("(?<"), 0, true, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, cur) {
		t.Errorf("(?P<name>…) compiles to %d bytes, (?<name>…) to %d — not identical", len(old), len(cur))
	}
}

// TestNotesOverflowWarningNamesThePattern: the warning for a find automaton
// with more cycle states than notes cover names the pattern as written, and
// for a pattern with groups_func alone calls the body what it is to it — the
// search that finds where a match starts — not a find the config never
// declared.
func TestNotesOverflowWarningNamesThePattern(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	const pat = `(?:a|b)*a(?:a|b){10}c|a`
	for _, c := range []struct {
		entry config.PatternEntry
		want  string
	}{
		{config.PatternEntry{Name: "big", Regexp: pat, FindFunc: "f"}, "its find automaton has more cycle states"},
		{config.PatternEntry{Name: "big", Regexp: `(?:a|b)*a(?:a|b){10}c|(a)`, GroupsFunc: "g"}, "groups_func search (the part that finds where a match starts)"},
	} {
		var log bytes.Buffer
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
		if _, _, err := Compile([]config.PatternEntry{c.entry}, 0, true, CompileOptions{MaxDFAStates: 20000}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(log.String(), c.want) || !strings.Contains(log.String(), "pattern=big") {
			t.Errorf("%+v: warning %q, want %q naming pattern=big", c.entry, log.String(), c.want)
		}
	}
}

// TestVerboseFuncLessMemberInSetMode: a top-level entry with no function is
// compiled only inside the sets that hold it, so --verbose reports their mode
// — and says so when sets of both modes hold it.
func TestVerboseFuncLessMemberInSetMode(t *testing.T) {
	yes := true
	cfg := config.BuildConfig{ImportModule: "m",
		Patterns: []config.PatternEntry{{Name: "u", Regexp: `ab+`}, {Name: "v", Regexp: `cd+`}, {Name: "w", Regexp: `ef+`}},
		Sets: []config.SetConfig{
			{Name: "s", Find: "sf", Unicode: &yes, Patterns: config.PatternSelector{Names: []string{"u", "v"}}},
			{Name: "t", Find: "tf", Patterns: config.PatternSelector{Names: []string{"v", "w"}}},
			{Name: "x", Find: "xf", Unicode: &yes, Patterns: config.PatternSelector{Names: []string{"u"}}},
		}}
	rep := &Reporter{}
	if _, _, _, err := compileFileDiagReport(cfg, "", CompileSetOptions{}, rep); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	rep.Render(&b)
	for _, want := range []string{"  u                    ab+\n    mode:   unicode\n", "  v                    cd+\n    mode:   byte or unicode, by set\n",
		"  w                    ef+\n    mode:   byte\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("render missing\n%s\n--- got ---\n%s", want, b.String())
		}
	}
	(*Reporter)(nil).setLastMode("x") // no reporter: nothing to change
}

// TestVerboseNamesTheSingleCaptureShortcut: a groups_func pattern the
// single-capture shortcut serves has one capture, read off the match, and the
// report says so instead of "no captures".
func TestVerboseNamesTheSingleCaptureShortcut(t *testing.T) {
	for _, c := range []struct{ pat, want string }{
		{`<([^>]+)>`, "one capture, the match less its literal affixes (no capture pass)"},
		{`(abc+)`, "one capture, the whole match (no capture pass)"},
	} {
		rep := &Reporter{}
		if _, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: c.pat, GroupsFunc: "g"}}, 0, true, CompileOptions{Report: rep}); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		rep.Render(&b)
		if r := b.String(); !strings.Contains(r, c.want) || strings.Contains(r, "no captures") {
			t.Errorf("%s: report\n%s\nwant %q", c.pat, r, c.want)
		}
	}
}

// TestCmdCompileCreatesTheOutputDirectory: a module `compile` makes the
// directory its output names, as `generate` and a component compile do.
func TestCmdCompileCreatesTheOutputDirectory(t *testing.T) {
	out := filepath.Join(t.TempDir(), "build", "wasm", "out.wasm")
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: `abc`, FindFunc: "f"}}}
	if err := CmdCompileVerbose(cfg, out, nil); err != nil {
		t.Fatalf("CmdCompileVerbose: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
	// A directory that cannot be made is the error, named.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CmdCompileVerbose(cfg, filepath.Join(blocker, "sub", "out.wasm"), nil); err == nil || !strings.Contains(err.Error(), "mkdir") {
		t.Errorf("an output under a file: err = %v, want the mkdir error", err)
	}
}

// TestCharLoopPairsDecideTheSkip: under prefer-match a Unicode letter loop
// that takes no lead byte whole gets the character skip through partial
// two-byte leads — one or two ranges a lead, four in all — and none when a
// lead the loop takes cannot be carried or a three-byte character loops.
func TestCharLoopPairsDecideTheSkip(t *testing.T) {
	for _, c := range []struct {
		pat  string
		skip bool
	}{
		{`[а-я]+`, true},              // D0 B0-BF, D1 80-8F
		{`[а-яё]+`, true},             // D1 80-8F and 91: two ranges
		{`x[а-я]*,`, true},            // behind a literal, a match body too
		{`\p{Ll}+`, false},            // D1 alternates case: no range holds it
		{`[а-я東]+`, false},            // a three-byte character loops
		{`[агеи]+`, false},            // four ranges under D0
		{`[а-бд-ер-сф-хα-β]+`, false}, // five ranges in all
	} {
		rep := &Reporter{}
		yes := true
		w, _, err := Compile([]config.PatternEntry{{Name: "p", Regexp: c.pat, FindFunc: "f", MatchFunc: "m", Unicode: &yes}}, 0, true,
			CompileOptions{Unicode: true, LikelyMode: LikelyMatch, Report: rep})
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		validateWASM(t, w)
		var b bytes.Buffer
		rep.Render(&b)
		if got := strings.Contains(b.String(), "over whole UTF-8 characters"); got != c.skip {
			t.Errorf("%s: character skip %v, want %v\n%s", c.pat, got, c.skip, b.String())
		}
	}
}

// TestReporterBrief: the brief report is one line per pattern and per set,
// and a Reporter with an open scope, or none, still writes one.
func TestReporterBrief(t *testing.T) {
	cfg := config.BuildConfig{ImportModule: "m",
		Patterns: []config.PatternEntry{{Name: "url", Regexp: `https?://[a-z]+`, FindFunc: "f"}, {Regexp: `(\d+)-(\d+)`, GroupsFunc: "g"},
			{Regexp: `abc`}, {Name: "m", Regexp: `GET /[a-z]+`, MatchFunc: "mm"}},
		Sets: []config.SetConfig{{Name: "s", Find: "sf", Patterns: config.PatternSelector{Names: []string{"url"}}}}}
	rep := &Reporter{}
	if _, err := CompileModule(cfg, rep); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := rep.Write(&b, VerboseBrief, VerbosePlain); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("want 5 lines, got %d:\n%s", len(lines), b.String())
	}
	for i, want := range [][]string{
		{"url ", "find", "Compiled DFA", "scan: SIMD pair probe", "memory: "},
		{`(\d+)-(\d+)`, "groups", "one read", "memory: "},
		{"abc ", " — ", "none", "memory: constant"},
		{"m ", "match", "Compiled DFA", "memory: constant"},
		{"set s ", "find", "1 members", "frontend ", "split out", "memory: "},
	} {
		for _, w := range want {
			if !strings.Contains(lines[i], w) {
				t.Errorf("line %d missing %q: %q", i, w, lines[i])
			}
		}
	}
	if err := (*Reporter)(nil).Write(&b, VerboseBrief, VerbosePlain); err != nil {
		t.Error(err)
	}
	if err := rep.Write(nil, VerboseBrief, VerbosePlain); err != nil {
		t.Error(err)
	}
	r := &Reporter{}
	r.Begin("p", "x")
	r.setLastMode("unicode")
	r.Engine(EngineDFA, "")
	var c bytes.Buffer
	if err := r.Write(&c, VerboseFull, VerbosePlain); err != nil || !strings.Contains(c.String(), "    mode:   unicode\n") ||
		!strings.Contains(c.String(), "    engine: DFA\n") {
		t.Errorf("an open scope's mode: %v %q", err, c.String())
	}
}

// TestLitAltACShapes: a keyword list the Aho-Corasick find takes in its
// compressed layout when the plain one is over budget, and the shapes it
// refuses — a product past the literal cap, a class of every byte, a budget
// no layout fits, too few first bytes — which keep the find they had.
func TestLitAltACShapes(t *testing.T) {
	var words []string
	for i := 0; i < 3000; i++ {
		words = append(words, fmt.Sprintf("%c%c%c%c", 'a'+i%16, 'a'+(i/16)%16, 'a'+(i/256)%16, 'q'+i%8))
	}
	words = append(words, words[0]) // a repeated literal: the later copy never wins
	rep := &Reporter{}
	w, _, err := Compile([]config.PatternEntry{{Name: "k", Regexp: `\b(?:` + strings.Join(words, "|") + `)\b`, FindFunc: "f"}}, 0, true,
		CompileOptions{Report: rep})
	if err != nil {
		t.Fatal(err)
	}
	validateWASM(t, w)
	var b bytes.Buffer
	rep.Render(&b)
	if !strings.Contains(b.String(), "Aho-Corasick over 3000 literals") || !strings.Contains(b.String(), "byte-class compressed") {
		t.Errorf("3,000 words: not the compressed Aho-Corasick find:\n%s", b.String())
	}
	keywords := `(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk)`
	var trie []string // 4,500 literals of 23 bytes, no shared tail: over 65,536 nodes
	for i := 0; i < 4500; i++ {
		trie = append(trie, fmt.Sprintf("%c%c%c%s", 'a'+i%26, 'a'+(i/26)%26, 'a'+(i/676)%26, strings.Repeat("z", 20)))
	}
	bigTrie := strings.Join(trie, "|")
	for _, c := range []struct {
		pat    string
		budget int
		take   bool
	}{
		{keywords + `x??`, litAltACBudget, true},                   // a lazy optional tail
		{keywords + `[a-z][a-z][a-z][a-z]`, litAltACBudget, false}, // 9 × 26^4 literals
		{`(?:a.c|bcd|cde|def|efg|fgh|ghi|hij|ijk)`, litAltACBudget, false},
		{keywords, 1, false},
		{`(?:abc|abd|abe)`, litAltACBudget, false}, // one first byte
		{`(?:abc|bcd|cde|def|efg|fgh|ghi|hij|[a-z][a-z][a-z][a-z])`, litAltACBudget, false}, // a branch of 26^4 literals
		{bigTrie, litAltACBudget, false}, // a trie over acMaxNodes
	} {
		rp, err := resolvePattern(c.pat, nil, &CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := analyseLitAltAC(rp, "", c.budget) != nil; got != c.take {
			t.Errorf("%s (budget %d): taken %v, want %v", c.pat, c.budget, got, c.take)
		}
	}
}

// A group Simplify removed (`(a){0}`) still gets its -1 slots in every groups
// wrapper — plain, from an offset, batched — and the helpers behind that and
// the Backtracking memory floor take their edge cases.
func TestRemovedGroupSlotsAndHelperEdges(t *testing.T) {
	for _, hints := range [][]string{nil, {"batch-find"}} {
		for _, re := range []string{`(b)(a){0}`, `(b+)c(a){0}`, `(b)\b(a){0}`} {
			mustCompileEntries(t, []config.PatternEntry{{Regexp: re, GroupsFunc: "g", FindFunc: "f", MatchFunc: "m", Hints: hints}})
		}
	}
	if n := declaredGroups(`(b)(a){0}`); n != 3 {
		t.Errorf("declaredGroups: %d, want 3", n)
	}
	if n := declaredGroups(`(`); n != 0 {
		t.Errorf("declaredGroups of a syntax error: %d, want 0", n)
	}
	if n := btRunPages(nil, 0, true, false); n != 0 {
		t.Errorf("btRunPages with no globals: %d, want 0", n)
	}
}
