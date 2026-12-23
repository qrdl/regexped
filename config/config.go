package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// BuildConfig is the top-level structure of the YAML config file.
type BuildConfig struct {
	// The external tools regexped shells out to. Each key is a PATH: a directory
	// holding the tool, or the executable itself (so a tool installed under
	// another name can be used). Omitted, the tool is looked up in $PATH. There
	// is no environment variable. Resolved at load — see resolveToolPath — and
	// used through internal/tools.Resolve.
	WasmMergePath string `yaml:"wasm_merge_path"` // `regexped merge` under wasm_format: module
	WasmToolsPath string `yaml:"wasm_tools_path"` // wrapping a component under wasm_format: component
	WacPath       string `yaml:"wac_path"`        // `regexped merge` under wasm_format: component

	// toolPathsAsWritten keeps the three tool path keys as the user wrote them,
	// before load-time resolution, so an error can quote them. Unset for a
	// config built in code, whose values are as written already.
	toolPathsAsWritten toolPaths

	Output       string `yaml:"output"`        // output path for merge command; overridable with -o
	WasmFile     string `yaml:"wasm_file"`     // output WASM file for compile command; overridable with -o
	ImportModule string `yaml:"import_module"` // WASM import module name used by wasm-merge and Rust FFI
	StubFile     string `yaml:"stub_file"`     // stub output file (Rust, Go, JS, TS, AS, or C)
	StubType     string `yaml:"stub_type"`     // stub type: "rust", "go", "js", "ts", "c", "as"; inferred from stub_file extension if absent

	// WasmFormat selects the OUTPUT KIND: "module" (default, today's core WASM
	// module, unchanged bytes) or "component" (a Component Model component with
	// a WIT interface). Empty means "module". It is a config key rather than a
	// CLI flag because `generate` has to make the same choice as `compile`; a
	// flag would let the two diverge.
	WasmFormat string `yaml:"wasm_format"`

	// Wasi is the WASI version a COMPONENT is built for (wasi.go): 0.2, the
	// default, loads in every component host; 0.3.0 gives every streaming
	// export a `stream<u8>` input — one copy, the host's — and loads in WASI
	// 0.3 hosts only. A load error in a module config.
	Wasi WasiVersion `yaml:"wasi"`

	// ImportModule above is the WASM import-module name — a WIRE string, which
	// WASM lets be almost any UTF-8. The keys below are the SOURCE IDENTIFIER
	// roles it used to serve alone, split out because their rules conflict: WIT
	// demands hyphens where Rust and Go forbid them, `url_ipv6` is a fine WASM
	// name and a lint-flagged Go package, and `import_module: match` was a hard
	// error purely because it became `pub mod match`.
	//
	// All are OPTIONAL and fall back to ImportModule, so a config that sets
	// none of them behaves exactly as it always has.
	RustModule string `yaml:"rust_module"` // Rust `pub mod` name; default ImportModule
	GoPackage  string `yaml:"go_package"`  // Go `package` name; default ImportModule

	// WitPackage names the WIT package (component only); default
	// kebab(ImportModule). WitWorld names the WORLD, falling back to
	// WitPackage — it gets its own key because it is the one name here that no
	// ABI depends on: it is absent from every export name and only names the
	// consumer's generated bindings, so changing it is always safe, while
	// changing the package renames every export.
	WitPackage string `yaml:"wit_package"`
	WitWorld   string `yaml:"wit_world"`

	// WitVersion is the OPTIONAL interface version. UNSET MEANS NO VERSION:
	// the package is `package regexped:<name>;` and exports are
	// `…/matcher#<func>`. Set, it is appended as `@<value>` to the package and
	// therefore to every canonical export name — so adding, removing or
	// changing it renames every export and breaks that user's consumers. One
	// time, opt-in, and loud.
	WitVersion string `yaml:"wit_version"`

	// Namespace prefixes the symbols a stub generates that are NOT named by
	// the user — Span, SetMatch, the error type, the pattern-name helper, C's
	// rx_*_t typedefs. Optional; empty means the names as they have always
	// been.
	//
	// It exists because two stubs generated from two configs into ONE package
	// collide on exactly those shared names. Today only C guards against that,
	// with its REGEXPED_TYPES_DEFINED include guard; Go and TS have no
	// equivalent, and the shared Span and error type widen the
	// exposure. A NO-OP for Rust, whose `pub mod <import_module>` wrapper
	// already isolates every stub.
	Namespace string `yaml:"namespace"`
	// MaxDFAStates is the largest DFA or TDFA, in states, any automaton may
	// be: a single pattern's, and a set's per-member and per-bucket automata
	// alike. Over it a pattern or member runs on Backtracking. Unset is the
	// mode's default (1,024; 16,384 in Unicode mode); 0 means always
	// Backtracking. See Limit for how the YAML value decodes.
	MaxDFAStates Limit `yaml:"max_dfa_states"`
	MaxTDFARegs  Count `yaml:"max_tdfa_regs"` // unset = default (32)
	// MaxBTInstructions caps a Backtracking program, in instructions — the
	// size its emitted body grows with. Unset is 20,000; 0 means never
	// Backtracking, so a pattern or set member that needs it does not compile.
	MaxBTInstructions Limit `yaml:"max_bt_instructions"`
	// MaxMemory caps ALL of the module's memory — its tables, the buffers a
	// JS/TS stub copies inputs into, and a search's working memory — and is
	// declared as the WASM memory's maximum, so the engine refuses every grow
	// past it. Unset means no cap. See MemorySize for the spelling.
	MaxMemory MemorySize `yaml:"max_memory"`
	// MaxRegexpSize caps every regexp's size once its references expand
	// (references.go): a chain where each pattern uses the one before it twice
	// doubles with every line, and 20 lines took past 2 GB at load. Unset is
	// DefaultMaxRegexpSize. See MemorySize for the spelling; no page rounding.
	MaxRegexpSize MemorySize `yaml:"max_regexp_size"`
	// MaxSetBucketSize caps one set BUCKET's table — the automaton several
	// members share, so the input is walked once for all of them. A member
	// that would push a bucket past it goes to another bucket, or one of its
	// own; fewer, bigger buckets are cheaper per input byte. Unset is 128
	// bytes per max_dfa_states state (128 KB; 2 MB in Unicode mode).
	MaxSetBucketSize MemorySize `yaml:"max_set_bucket_size"`
	// MaxSplitTableSize caps the TOTAL tables of one set's split members —
	// members served by a search of their own, outside the buckets. Members
	// get the table-driven search smallest first while the total fits; the
	// rest get the Backtracking search, which needs no table and is slower.
	// Unset is 4 MB (64 MB for a Unicode-mode set).
	MaxSplitTableSize MemorySize `yaml:"max_split_table_size"`
	// MaxUnionStates caps the construction of a SET's union automata — the
	// one pass that serves scan_any / scan_all for members with no literal,
	// and the anchored one serving match_any / match_all. Past it the set
	// falls back to the per-position walk, or splits members out to searches
	// of their own, both dearer per byte. A larger cap costs compile time and
	// compiler memory, not correctness. The default follows the set's mode:
	// 16,384 in Unicode mode, where a letter class costs hundreds of states.
	MaxUnionStates Count          `yaml:"max_union_states"` // unset = default (4096; 16384 for a Unicode-mode set)
	Patterns       []PatternEntry `yaml:"patterns"`
	Sets           []SetConfig    `yaml:"sets"` // optional set composition entries
}

// SetConfig describes one `sets:` entry in the YAML config.
//
// The five capability fields are a 2x2 grid plus `find`. The KEY names the
// capability; the VALUE is the WASM export / generated-function name the user
// picks.
//
//	match_*  — anchored: the match must span the whole input (0..len).
//	scan_*   — non-anchored: takes an `offset`.
//	_any     — one arbitrary matching pattern id (a set is unordered).
//	_all     — every matching pattern id.
//	find     — reports positions and extents.
//
// TWO KEYS WERE RETIRED, and both are load errors rather than
// silently-accepted no-ops (strict YAML decoding does that for free):
//
//   - `match:` and `scan:`. `match_any(...) >= 0` is exactly
//     what `match` returned and `scan_any(...) >= 0` what `scan` returned, and
//     the redundancy measured at 1-3% of module size. They are DROPPED rather
//     than repurposed: a surviving `match:` with match_any semantics would
//     leave every existing config compiling while its callers silently
//     switched from reading 0/1 to reading an id — and id 0 would read as "no
//     match". A removed key fails at build; a redefined one fails in
//     production.
//   - `find_batch:`. Batching is no longer a second
//     capability but a property of `find`, requested with
//     `hints: [batch-find]` on the set. At the API level the two were never
//     distinguishable — both iterate the same matches in the same order, and
//     the cursor and gate array are stub-owned and invisible. The only
//     caller-visible difference is how much work one host crossing does,
//     which is a parameter, not a name.
type SetConfig struct {
	Name string `yaml:"name"` // set name; must be unique within the file

	MatchAny string `yaml:"match_any"` // anchored, pattern id or -1
	MatchAll string `yaml:"match_all"` // anchored, bitmask / bitmap of ids
	ScanAny  string `yaml:"scan_any"`  // non-anchored, pattern id or -1
	ScanAll  string `yaml:"scan_all"`  // non-anchored, bitmask / bitmap of ids
	Find     string `yaml:"find"`      // non-anchored, positions and extents

	// Overlapping selects which `find` body is emitted. Absent or false
	// (the DEFAULT) emits the gated body:
	// per-pattern non-overlapping output matching Go FindAllIndex's rule.
	// True emits the ungated body, which reports every start position; it
	// takes the same scratch descriptor, whose gate array it uses for its
	// preflight verdicts. On a set without `find:` it changes nothing — no
	// other capability gates — and loads.
	Overlapping bool `yaml:"overlapping"`

	// Patterns selects members from the top-level `patterns:` list: "all", or
	// a list of their names. Regexps adds members of the set's own: bare
	// regexps, private to this set — `all` in another set never sees them,
	// and their ids are numbered per set (Members). A set needs at least one
	// member from the two together.
	Patterns PatternSelector `yaml:"patterns"`
	Regexps  []string        `yaml:"regexps"`
	// Expansions parallels Regexps once ExpandReferences has run: the record
	// of a regexp that used a reference, nil for one that did not, and nil
	// as a whole when none did. Not a config key.
	Expansions []*Expansion `yaml:"-"`
	// EmitNameMap generates this set's own name lookup in the stubs,
	// <set>_pattern_name(id) in each language's spelling: the `name:` of a
	// named top-level member, "" for an unnamed one and for an inline regexp.
	// It does not change the WASM.
	EmitNameMap bool `yaml:"emit_name_map"`
	// Hints biases which suffix-DFA optimisation path to favour for this set.
	// Also serves as the per-set default for unhinted patterns in this set
	// when they reach the set's suffix DFA body. Accepted values: nil/empty
	// (no hint), ["prefer-match"], or ["prefer-no-match"] — mutually
	// exclusive with each other.
	// "batch-find" is accepted too, on a set that declares `find`: it adds
	// the batch entry beside `find` (validateHints refuses it without).
	Hints []string `yaml:"hints"`
	// Unicode states the set's mode: true for Unicode mode, false for byte
	// mode. Unset, the set takes its mode from its members. A set runs in ONE
	// mode; the rules that combine this key with its members' are in the
	// compiler, because a member's own choice can come from its pattern text.
	Unicode *bool `yaml:"unicode"`
	// Batch lets the caller of the set's streaming find take several results
	// per call into the module: the stubs' open functions take the number.
	Batch bool `yaml:"batch"`
	// Streaming turns every capability of the set into a STREAM that reads
	// the input in chunks (streaming.go). Off when absent.
	Streaming StreamingConfig `yaml:"streaming"`
}

// SetCapability is one (yaml key, export name) pair from a set entry.
type SetCapability struct {
	Field string // YAML key, e.g. "scan_any"
	Name  string // user-chosen export / function name
}

// Capabilities returns the set's declared capabilities in a stable order
// (the grid order: match_any, match_all, scan_any, scan_all, find).
// Undeclared capabilities are omitted.
func (s SetConfig) Capabilities() []SetCapability {
	all := []SetCapability{
		{"match_any", s.MatchAny},
		{"match_all", s.MatchAll},
		{"scan_any", s.ScanAny},
		{"scan_all", s.ScanAll},
		{"find", s.Find},
	}
	out := all[:0:0]
	for _, c := range all {
		if c.Name != "" {
			out = append(out, c)
		}
	}
	return out
}

// HasExports reports whether the set declares at least one capability.
func (s SetConfig) HasExports() bool { return len(s.Capabilities()) > 0 }

// Gated reports whether this set emits the default gated (per-pattern
// non-overlapping) `find` body, which threads a caller-owned gate array
// through the suffix functions. A set without
// `find:` gates nothing.
func (s SetConfig) Gated() bool {
	return s.Find != "" && !s.Overlapping
}

// HasFind reports whether the set declares the position-reporting capability.
// `overlapping` is meaningful only for it, and only it emits the
// tuple-writing suffix functions.
func (s SetConfig) HasFind() bool { return s.Find != "" }

// BatchFind reports whether this set asked for `find` to work several
// positions ahead per host crossing, via `hints: [batch-find]`.
//
// The hint is meaningless without something to batch, so it implies `find`.
// Emission is keyed on the HINT and never on stub_type: docs/cli.md states
// that the language-agnostic rules exist "so that changing stub_type never
// breaks a working config", and keying a module's export surface on it would
// break exactly that — a merged module loaded from more than one host would
// silently lack the export.
func (s SetConfig) BatchFind() bool {
	if s.Find == "" {
		return false
	}
	for _, h := range s.Hints {
		if h == "batch-find" {
			return true
		}
	}
	return false
}

// SanitizeSetName turns a set name into an identifier stem for the constants
// and types the stubs emit for it (<SET>_PATTERN_COUNT, <SET>_ID_SPACE, C's
// scanner struct). `sets[].name` is deliberately not identifier-validated — it
// is a selection key, and shipped configs use names like "sql-validator" — so
// it cannot be interpolated verbatim.
//
// It lives here, rather than in generate/, so ValidateSets can reject two set
// names that sanitize to the SAME stem before they become duplicate
// declarations in generated code.
func SanitizeSetName(name string) string {
	var b []rune
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	if len(b) == 0 {
		return "SET"
	}
	if b[0] >= '0' && b[0] <= '9' {
		b = append([]rune{'_'}, b...)
	}
	return string(b)
}

// SetMember is one member of a set: the entry it compiles from and the
// pattern id the set reports it under.
type SetMember struct {
	// Entry is the top-level entry for a selected member. For an inline
	// regexp it is an entry holding only Regexp: no name, no exports, no
	// mode keys — the set's own `unicode:` and `hints:` apply to it.
	Entry PatternEntry
	// ID is the pattern id: a selected member's index into the top-level
	// `patterns:` list, an inline regexp's len(patterns) + its position in
	// the set's `regexps:`. Inline ids are numbered PER SET, so editing one
	// set's regexps never renumbers another set.
	ID int
	// Inline reports whether the member came from the set's `regexps:`.
	Inline bool
}

// Members returns the set's members in id order within each source: the
// selected top-level patterns (`all` in list order, names in the order
// listed), then the set's own regexps. It is THE member list: the compiler,
// the stub generators and the harnesses all read it, so the ids a module
// reports and the ids a stub sizes for cannot disagree. A name that is not
// declared is skipped here; ValidateSets reports it.
func (s SetConfig) Members(cfg BuildConfig) []SetMember {
	var out []SetMember
	if s.Patterns.All {
		for i, e := range cfg.Patterns {
			out = append(out, SetMember{Entry: e, ID: i})
		}
	} else {
		idx := patternNameIndex(cfg)
		for _, name := range s.Patterns.Names {
			if i, ok := idx[name]; ok {
				out = append(out, SetMember{Entry: cfg.Patterns[i], ID: i})
			}
		}
	}
	for k := range s.Regexps {
		out = append(out, SetMember{Entry: s.InlineEntry(k), ID: len(cfg.Patterns) + k, Inline: true})
	}
	return out
}

// expansion is the record of the set's own regexp k, nil when it used no
// reference.
func (s SetConfig) expansion(k int) *Expansion {
	if k < len(s.Expansions) {
		return s.Expansions[k]
	}
	return nil
}

// InlineEntry is the set's own regexp k as an entry, labelled for
// `compile --verbose` (`s: regexps[0]`): what the compiler runs through the
// per-pattern step a `patterns:` entry with no function goes through.
func (s SetConfig) InlineEntry(k int) PatternEntry {
	return PatternEntry{Regexp: s.Regexps[k], Expanded: s.expansion(k), Label: fmt.Sprintf("%s: regexps[%d]", s.Name, k)}
}

// patternNameIndex maps each named top-level pattern to its index; the first
// of two equal names wins (ValidateSets refuses the second).
func patternNameIndex(cfg BuildConfig) map[string]int {
	idx := make(map[string]int, len(cfg.Patterns))
	for i, re := range cfg.Patterns {
		if re.Name != "" {
			if _, dup := idx[re.Name]; !dup {
				idx[re.Name] = i
			}
		}
	}
	return idx
}

// PatternCount returns the number of patterns the set holds: those it
// selects plus its own regexps.
//
// This is <SET>_PATTERN_COUNT: the worst-case number of matches at a
// single `find` position, and therefore the size of the tuple buffer. It is
// NOT a bound on pattern id values — see IDSpaceSize.
func (s SetConfig) PatternCount(cfg BuildConfig) int {
	n := len(s.Patterns.Names)
	if s.Patterns.All {
		n = len(cfg.Patterns)
	}
	return n + len(s.Regexps)
}

// IDSpaceSize returns one past the largest pattern id this set can report.
//
// A selected member's pattern_id is its index into the top-level `patterns:`
// in YAML order (docs/sets.md), so a set selecting the last two of seventy
// patterns reports ids 68 and 69 even though it holds two patterns. A set's
// own regexps follow every top-level pattern: with seventy declared, its
// first inline regexp is id 70, whatever it selects. Everything indexed BY that
// id — the gate array, the `_all` bitmask/bitmap, and hence the narrow-vs-wide
// `_all` ABI choice — must be sized from this, not from PatternCount.
//
// Sizing them from PatternCount was a memory-safety defect: the emitted WASM
// wrote gate[68] into a stub-allocated two-slot array, `_all` decode loops
// stopped before the bits the module had set, and the two sides could even
// disagree about which `_all` signature the module exported.
//
// This is deliberately an UPPER BOUND computed from the config alone, and it
// is THE definition for both sides: the compiler calls it (through
// SetSpec.IDSpaceSize) and so does every stub generator, so the two cannot
// drift. The ids a set actually emits never exceed it, so an upper bound
// stays safe. Deriving it instead from what survived compilation
// would be tighter but unavailable to the generators, which never see the
// compiled module.
func (s SetConfig) IDSpaceSize(cfg BuildConfig) int {
	if len(s.Regexps) > 0 {
		return len(cfg.Patterns) + len(s.Regexps)
	}
	if s.Patterns.All {
		return len(cfg.Patterns)
	}
	idx := patternNameIndex(cfg)
	max := -1
	for _, name := range s.Patterns.Names {
		if i, ok := idx[name]; ok && i > max {
			max = i
		}
	}
	return max + 1
}

// SetBatchExportName is the WASM export a `hints: [batch-find]` set emits
// alongside its `find`.
//
// It lives here, next to the cursor layout, for the same reason: the compiler
// and all six stub generators must agree on it exactly, and a second
// definition anywhere is a module whose stub calls an export that does not
// exist. It is derived rather than configured because the stubs hide
// batching behind `find`'s optional batchSize parameter — the user never
// writes this name.
func SetBatchExportName(find string) string { return find + "_batch" }

// SetCursorMaxPatterns is the largest number of patterns a BATCHING set may
// hold: the cursor's k field is capped at SetCursorKBits' 24 bits, so past
// this the field cannot represent every intra-position resume index and a
// split position would resume at the wrong tuple.
const SetCursorMaxPatterns = 1 << 24

// setBatchPatternCount returns a set's member count and whether it is within
// SetCursorMaxPatterns. A set with no `batch-find` hint has no cursor at all
// and is always ok.
//
// Extracted from ValidateSets so the bound is testable: tripping it in place
// would mean building a slice of 16,777,217 pattern names.
func setBatchPatternCount(s SetConfig, cfg *BuildConfig) (n int, ok bool) {
	if !s.BatchFind() {
		return 0, true
	}
	n = s.PatternCount(*cfg)
	return n, n <= SetCursorMaxPatterns
}

// SetCursorKBits returns how many bits the find_batch cursor reserves for
// its intra-position resume index, for a set of patternCount patterns: the
// smallest width holding every value in [0, patternCount].
//
// It lives here, next to IDSpaceSize and for the same reason: the compiler
// encodes the cursor and all six stub generators decode it,
// so the layout must have ONE definition both sides call rather than two that
// can drift.
//
// Capped at 24 so count keeps at least 8 bits. Past 2^24 patterns the cap is
// no longer merely "a shorter batch": k can no longer represent every
// intra-position index, and a set that large is REJECTED at config load
// (see ValidateSets) rather than compiled to a cursor that silently wraps.
func SetCursorKBits(patternCount int) int {
	kb := 0
	for kb < 24 && (1<<uint(kb)) <= patternCount {
		kb++
	}
	return kb
}

// WideBitmapThreshold is the ID SPACE above which the `_all` pair switches from
// an i64 bitmask return to a caller-provided bitmap (docs/sets.md).
//
// It lives in config because BOTH sides of the ABI must agree on it: the
// compiler picks the emitted signature from it, and the six stub generators
// pick the declared one — and generate/set_stub.go's comment says its copy
// "MUST track compiledSet.wideAll() exactly". A threshold spelled as a bare
// literal in two packages is one that can drift.
const WideBitmapThreshold = 64

// SetCursorCountBits is the width of the find_batch cursor's count field.
func SetCursorCountBits(patternCount int) int { return 32 - SetCursorKBits(patternCount) }

// SetCursorMaxCount is the largest tuple count one find_batch call can report.
// The emitted body clamps out_cap to it.
//
// Computed in uint64 and narrowed AFTER the subtraction. The old form built
// `uint32(1) << countBits` first, which is 0 when countBits is 32 (a set with
// no patterns) and relies on int32 wraparound to come back to -1 — a clamp of
// -1 would make every call report "no room".
func SetCursorMaxCount(patternCount int) int32 {
	return int32((uint64(1) << uint(SetCursorCountBits(patternCount))) - 1)
}

// PatternBatchCap is the matches a generated JS/TS find or groups iterator's
// batch buffer holds per host call, for a pattern with the "batch-find" hint.
// One constant, because the stubs size the buffer with it and the --verbose
// report counts it.
const PatternBatchCap = 256

// SetDefaultBatchCap is the tuples a generated batch iterator's buffer holds
// when the caller names no batch size: 256, never below one position's worst
// case (the pattern count), never above what the cursor's count field holds.
// One function, because the stubs size the buffer with it and the --verbose
// report counts it.
func SetDefaultBatchCap(patternCount int) int {
	n := max(patternCount, 256)
	if m := int(SetCursorMaxCount(patternCount)); n > m {
		n = m
	}
	return n
}

// SetCursorOverflowPos is the resume-position word reserved to mean "the
// search could not get the memory it needed (out of memory), and this scan's
// result is UNKNOWN". A find_batch call returning it has
// answered nothing: its count field is zero and no tuples were written.
//
// It lives in the POSITION word, beside 0xFFFFFFFF for "done", rather than in
// the return value as a whole. That is forced: every done return already has
// bit 63 set, so "negative means unknown" — the convention every other
// capability uses — cannot work here, and the count and k fields together can
// span all 32 low bits, so no value of the packed word as a whole is reserved
// either. The position word is the only field with room, and it already
// reserves a value for exactly this kind of out-of-band answer.
//
// A real resume position can never collide: it is bounded by the input length,
// and an input long enough to reach 0xFFFFFFFE cannot coexist with the set's
// tables inside a 4 GiB wasm32 memory.
const SetCursorOverflowPos = 0xFFFFFFFE

// SetCursorMalformedPos is the resume-position word reserved to mean "the
// overlapping answer cache's header contradicted itself, and this scan's
// result is UNKNOWN". Its count field is zero. Tuples for earlier positions may
// already have been written THIS call — the batch entry can meet a malformed
// header after serving some — and a decoder discards them: -4 aborts the
// drive, so the call's output is unknown as a whole and there is nothing to
// gain by reporting it one call later.
//
// It is the second reserved position word, for the same reason the first one
// exists: the count half is countBits wide and every decoder MASKS it, so a
// negative packed into it reads back as a large positive tuple count. A
// decoder must test both reserved words BEFORE the 0xFFFFFFFF done test, since
// all three have the high bit set.
//
// A generated `init` cannot produce this: it writes the stride from the same
// formula that sized the region. A hand-written caller can.
const SetCursorMalformedPos = 0xFFFFFFFD

// SetCursorOutOfOrderPos is the THIRD reserved resume-position word: the cursor
// handed to the batch entry resumes BELOW the floor its engaged answer cache was
// swept from — the batch form of abi.OverlapCacheOutOfOrder. Its count field is
// zero and no tuples were written: the check runs before the call serves
// anything. Like the other two it must be tested BEFORE the 0xFFFFFFFF done
// test, and detection is best effort exactly as it is for `find`.
const SetCursorOutOfOrderPos = 0xFFFFFFFC

// SetCursorCacheWantedPos is the FOURTH reserved resume-position word: the
// batch form of abi.OverlapCacheWanted. Its count field is zero and no tuples
// were written by the call. Tested, like the others, before the 0xFFFFFFFF done
// test; a caller that never hands a lazy cache over never sees it.
const SetCursorCacheWantedPos = 0xFFFFFFFB

// SetOverlapCacheMaxBytes is the ceiling a GENERATED STUB puts on that
// allocation before it declines to offer a cache at all.
//
// The requirement grows with input length TIMES pattern count, so an
// uncapped stub would try to reserve gigabytes for a large input and fail at
// the grow rather than at the regexp. Past the ceiling the stub offers
// nothing and the drive walks, which is exactly what it did before the cache
// existed.
//
// The stub passes either the FULL requirement or nothing — never a truncated
// region. A short region makes the sweep run and then discover it cannot
// finish, which is the one outcome strictly worse than not sweeping.
const SetOverlapCacheMaxBytes = 64 << 20

// PatternSelector selects top-level patterns for a set. It can be the scalar
// string "all" — every entry of the top-level `patterns:`, named or not, and
// never another set's own regexps — or a list of pattern names. Absent, it
// selects nothing, and the set's own `regexps:` are its only members.
type PatternSelector struct {
	All   bool     // true when the YAML value was the scalar "all"
	Names []string // pattern names when All is false
}

// UnmarshalYAML implements yaml.NodeUnmarshaler for PatternSelector.
// Accepts either the scalar string "all" or a sequence of strings. It takes
// the node so that a refusal carries its token — a line-numbered error like
// every other load error; as an InterfaceUnmarshaler its errors had no line.
func (p *PatternSelector) UnmarshalYAML(node ast.Node) error {
	refuse := func(n ast.Node, msg string) error {
		return &yaml.SyntaxError{Message: msg, Token: n.GetToken()}
	}
	switch n := node.(type) {
	case *ast.StringNode:
		if n.Value == "all" {
			p.All = true
			return nil
		}
		return refuse(n, fmt.Sprintf("patterns: expected \"all\" or a list of pattern names, got %q", n.Value))
	case *ast.SequenceNode:
		for _, item := range n.Values {
			s, ok := item.(*ast.StringNode)
			if !ok {
				return refuse(item, "patterns: list items must be pattern names (strings)")
			}
			p.Names = append(p.Names, s.Value)
		}
		return nil
	}
	return refuse(node, "patterns: expected \"all\" or a list of pattern names")
}

// ValidHints reports whether hints is a valid `hints:` list for a pattern
// entry: every entry must be "prefer-match", "prefer-no-match", or
// "batch-find"; "prefer-match" and "prefer-no-match" are mutually exclusive
// (both cannot appear in the same list) but "batch-find" may combine with
// either. An empty or nil list is valid (means "no hint"). The same list is
// valid on a sets: entry, where "batch-find" additionally requires `find` —
// checked in validateHints, which can see the whole entry.
func ValidHints(hints []string) bool {
	return validateHintList(hints) == nil
}

// validateHintList returns a descriptive error for the first problem found in
// hints, or nil if the list is valid.
//
// "batch-find" USED TO BE rejected on a sets: entry, on the reasoning that a
// set's `find` returns one complete position per call and there was nothing
// left for a batch knob to size. reverses that: it
// is now how a set asks for batching at all, replacing the retired
// `find_batch:` key. It still requires `find` on the same set — see
// SetConfig.BatchFind — which is checked where the set is validated rather
// than here, since this function sees only the list.
func validateHintList(hints []string) error {
	var hasMatch, hasNoMatch bool
	for _, h := range hints {
		switch h {
		case "prefer-match":
			hasMatch = true
		case "prefer-no-match":
			hasNoMatch = true
		case "batch-find":
			// valid in both contexts now
		default:
			return fmt.Errorf("unknown value %q (want \"prefer-match\", \"prefer-no-match\", or \"batch-find\")", h)
		}
	}
	if hasMatch && hasNoMatch {
		return fmt.Errorf("\"prefer-match\" and \"prefer-no-match\" are mutually exclusive")
	}
	return nil
}

// validateHints checks the hints fields of every pattern and set entry in
// cfg. Returns an error naming the first offending entry and problem found.
func validateHints(cfg *BuildConfig) error {
	// The top-level patterns a SCANNING set selects: a set's find and scan
	// pair scan for a member's literal as a pattern's find does. The anchored
	// pair walks the whole input from byte 0 and scans for nothing, so a set
	// declaring only match_any / match_all does not count.
	inSet := make(map[int]bool)
	for _, sc := range cfg.Sets {
		if sc.Find == "" && sc.ScanAny == "" && sc.ScanAll == "" {
			continue
		}
		for _, m := range sc.Members(*cfg) {
			if !m.Inline {
				inSet[m.ID] = true
			}
		}
	}
	for i, re := range cfg.Patterns {
		label := re.DisplayName()
		// anchor_literal chooses what a find scans for. On an entry nothing
		// scans for — no find, no groups, in no set with find, scan_any or
		// scan_all — it would be accepted and do nothing, which is the same
		// silent no-op batch-find refuses.
		if re.AnchorLiteral != "" && re.FindFunc == "" && re.GroupsFunc == "" && !inSet[i] {
			return fmt.Errorf("pattern %q: anchor_literal requires find_func or groups_func on the same entry, or a set with find, scan_any or scan_all that selects the pattern", label)
		}
		// match_prefix changes what match_func answers; with no match_func
		// it would change nothing.
		if re.MatchPrefix && re.MatchFunc == "" {
			return fmt.Errorf("pattern %q: match_prefix requires match_func on the same entry", label)
		}
		if err := validateHintList(re.Hints); err != nil {
			return fmt.Errorf("pattern %q: hints: %w", label, err)
		}
		// "batch-find" batches a find or groups DRIVE. On an entry with
		// neither there is nothing to batch, and accepting the hint silently
		// left the caller believing they had asked for something — the same
		// reasoning the set arm below already applied.
		for _, h := range re.Hints {
			if h == "batch-find" && re.FindFunc == "" && re.GroupsFunc == "" {
				return fmt.Errorf("pattern %q: hints: \"batch-find\" requires find_func or groups_func on the same entry", label)
			}
		}
	}
	for _, sc := range cfg.Sets {
		if err := validateHintList(sc.Hints); err != nil {
			return fmt.Errorf("set %q: hints: %w", sc.Name, err)
		}
		// "batch-find" asks for `find` to work several positions ahead per
		// host crossing. On a set with no `find:` there is nothing to batch,
		// and silently ignoring it would leave the caller believing they had
		// asked for something.
		for _, h := range sc.Hints {
			if h == "batch-find" && sc.Find == "" {
				return fmt.Errorf("set %q: hints: \"batch-find\" requires \"find\" on the same set", sc.Name)
			}
		}
	}
	return nil
}

// ValidateSets validates the `sets:` block against the top-level `patterns:`
// list. Returns an error if any set name is not unique, any pattern reference
// is unknown, a set entry declares none of the five capabilities, a set has no
// members, or an inline regexp is empty. Two equivalent members are refused
// by validateSetMembers, at config load only. `overlapping` on a set with no `find` is ignored, not rejected — it
// selects between two find bodies, and with no find body it has no effect.
func ValidateSets(cfg *BuildConfig) error {
	// Build name → index map.
	nameIdx := make(map[string]int, len(cfg.Patterns))
	for i, re := range cfg.Patterns {
		if re.Name != "" {
			if _, dup := nameIdx[re.Name]; dup {
				return fmt.Errorf("duplicate pattern name %q", re.Name)
			}
			nameIdx[re.Name] = i
		}
	}

	setNames := make(map[string]bool)
	setStems := make(map[string]string)    // sanitized stem → the set name that claimed it
	exportNames := make(map[string]string) // export name → owner ("set X" or "pattern Y")
	// Seed with per-pattern export names so set exports can't collide with them.
	for _, re := range cfg.Patterns {
		owner := re.Owner()
		for _, name := range []string{re.MatchFunc, re.FindFunc, re.GroupsFunc} {
			if name == "" {
				continue
			}
			if strings.HasSuffix(name, "_batch") {
				return fmt.Errorf("%s: export name %q must not end in \"_batch\" (reserved for the compiler-synthesized batch export)", owner, name)
			}
			if prior, dup := exportNames[name]; dup {
				return fmt.Errorf("duplicate WASM export name %q (used by %s and %s)", name, prior, owner)
			}
			exportNames[name] = owner
			// No `name+"_batch"` reservation here. ONE mechanism, and it is
			// the suffix ban above: nothing may be named `*_batch` at all, so
			// a reservation of a name that is already unusable can never fire.
			// The comment that stood here described the opposite design —
			// "set names ending in _batch no longer need a blanket ban" —
			// which the ban three lines up contradicts, and it cited
			// `find_batch:` as the name it kept available, a config key
			// retired.
		}
	}
	for _, s := range cfg.Sets {
		if s.Name == "" {
			return fmt.Errorf("sets entry missing required name field")
		}
		if setNames[s.Name] {
			return fmt.Errorf("duplicate set name %q", s.Name)
		}
		setNames[s.Name] = true
		// Two DISTINCT set names can sanitize to one identifier stem
		// ("url-guard" and "url_guard" both give URL_GUARD), which emits the
		// same <SET>_PATTERN_COUNT / <SET>_ID_SPACE constant twice and breaks
		// the generated Rust/Go/C at compile time with no diagnostic from us.
		stem := SanitizeSetName(s.Name)
		if prior, dup := setStems[stem]; dup {
			return fmt.Errorf("set names %q and %q both produce the identifier %q "+
				"used for their generated constants; rename one", prior, s.Name, stem)
		}
		setStems[stem] = s.Name
		caps := s.Capabilities()
		if len(caps) == 0 {
			return fmt.Errorf("set %q: at least one of match_any, match_all, scan_any, scan_all, or find must be set", s.Name)
		}
		// `overlapping` on a set declaring no find is silently IGNORED rather
		// than rejected: it selects between two find bodies, and with no find
		// body to select it simply has no effect. Rejecting it made a harmless
		// key a build failure.
		owner := fmt.Sprintf("set %q", s.Name)
		for _, c := range caps {
			name := c.Name
			// A set's `find` synthesizes <find>_batch under
			// `hints: [batch-find]`, exactly as a pattern's find_func does,
			// so the same rule applies: the user may not name a capability
			// into that space, and the synthesized name is reserved whether
			// or not this set asks for it today. Conditioning the check on
			// the hint would mean ADDING the hint to a working config turns a
			// valid export into a duplicate.
			if strings.HasSuffix(name, "_batch") {
				return fmt.Errorf("%s: export name %q must not end in \"_batch\" (reserved for the compiler-synthesized batch export)", owner, name)
			}
			if prior, dup := exportNames[name]; dup {
				return fmt.Errorf("duplicate WASM export name %q (used by %s and %s)", name, prior, owner)
			}
			exportNames[name] = owner
			// See the pattern side above: the `*_batch` suffix ban is the one
			// mechanism, so there is nothing to reserve.
		}
		for k, r := range s.Regexps {
			if r == "" {
				return fmt.Errorf("set %q: regexps item %d is empty", s.Name, k)
			}
		}
		if s.PatternCount(*cfg) == 0 {
			return fmt.Errorf("set %q has no members: select top-level patterns with `patterns` "+
				"(\"all\" or a list of names), or give it its own `regexps` list", s.Name)
		}
		// The find_batch cursor's k field is capped at 24 bits, so past
		// 2^24 members it cannot hold every intra-position resume index and a
		// split position would resume at the wrong tuple. Rejected rather than
		// compiled to a cursor that wraps. Only a batching
		// set has a cursor at all.
		if n, ok := setBatchPatternCount(s, cfg); !ok {
			return fmt.Errorf("set %q: %d patterns exceeds the find_batch cursor's %d-pattern limit; drop the \"batch-find\" hint or split the set",
				s.Name, n, SetCursorMaxPatterns)
		}
		if !s.Patterns.All {
			seen := make(map[string]bool, len(s.Patterns.Names))
			for _, pname := range s.Patterns.Names {
				if _, ok := nameIdx[pname]; !ok {
					return fmt.Errorf("set %q: unknown pattern name %q", s.Name, pname)
				}
				if seen[pname] {
					return fmt.Errorf("set %q: pattern %q listed more than once", s.Name, pname)
				}
				seen[pname] = true
			}
		}
	}
	return nil
}

// validateSetMembers refuses a set holding two equivalent members
// (EquivalentMembers). It runs at config LOAD only, like ValidateConfig's
// identifier rules, and not inside CompileFile: a config built in code — the
// corpus harnesses' chunked sets, which hold the corpus's equivalent patterns
// side by side — compiles such a set as it always has, every member reported
// under its own id.
func validateSetMembers(cfg *BuildConfig) error {
	for _, s := range cfg.Sets {
		if a, b, ok := EquivalentMembers(s.Members(*cfg)); ok {
			return fmt.Errorf("set %q: %s and %s are equivalent", s.Name, a.label(), b.label())
		}
	}
	return nil
}

// label names a member in a message: a named pattern by its name, an unnamed
// one and an inline regexp by their text.
func (m SetMember) label() string {
	switch {
	case m.Entry.Name != "":
		return fmt.Sprintf("pattern %q", m.Entry.Name)
	case m.Inline:
		return "regexp '" + m.Entry.Written() + "'"
	}
	return "pattern '" + m.Entry.Written() + "'"
}

// EquivalentMembers returns the first two members, in member order, that
// compile to the SAME program — Go's syntax.Prog of the regexp with its
// capture groups removed (a set reports group 0 only) and simplified.
// Identical programs give identical answers on every input, so this never
// reports two members that a set could tell apart; it does not catch every
// pair that matches alike (`a+` and `aa*` compile differently). A set runs
// its members in one mode, so the program alone decides. A member that does
// not parse is skipped: compile reports it.
func EquivalentMembers(members []SetMember) (a, b SetMember, ok bool) {
	seen := make(map[string]int, len(members))
	for i, m := range members {
		key, valid := memberProgram(m.Entry.Regexp)
		if !valid {
			continue
		}
		if j, dup := seen[key]; dup {
			return members[j], m, true
		}
		seen[key] = i
	}
	return SetMember{}, SetMember{}, false
}

// memberProgram is the printed program EquivalentMembers compares.
func memberProgram(src string) (string, bool) {
	re, err := syntax.Parse(src, syntax.Perl)
	if err == nil {
		var prog *syntax.Prog
		if prog, err = syntax.Compile(withoutCaptures(re).Simplify()); err == nil {
			return prog.String(), true
		}
	}
	return "", false
}

// withoutCaptures replaces every capture group in re by its contents.
func withoutCaptures(re *syntax.Regexp) *syntax.Regexp {
	if re.Op == syntax.OpCapture {
		return withoutCaptures(re.Sub[0])
	}
	for i, sub := range re.Sub {
		re.Sub[i] = withoutCaptures(sub)
	}
	return re
}

// PatternEntry describes one top-level pattern: a regexp plus optional metadata
// (a name, the functions to generate for it, mode keys, hints).
// One or more of the Func fields must be set; only those stubs are generated.
// The WASM export names are derived automatically from the function type.
type PatternEntry struct {
	Name   string `yaml:"name"`   // optional; used by sets: for pattern selection
	Regexp string `yaml:"regexp"` // the bare expression; required

	// ByteMode declares this pattern BYTE-oriented, which is what regexped
	// has always been: `.` consumes one byte, classes are byte classes, `\b`
	// is ASCII. Setting it makes runes 0x80-0xFF legal and mean exactly that
	// byte, so `[a\x80]+` and `[\xc0-\xdf]` compile and match raw bytes.
	//
	// Without it (the default), a rune above 127 that the pattern actually
	// WROTE is a compile error rather than a silent wrong answer — the engine
	// would truncate it to a byte and diverge from Go on any non-ASCII input.
	// Runes above 0xFF are rejected in both modes: no byte can hold one.
	//
	// It is a per-pattern property because it is a statement about the
	// pattern's own text, not about the build. Rust's regex crate spells the
	// same distinction `(?-u)` / `regex::bytes`; an inline flag was rejected
	// here because Go's parser refuses `(?-u)` outright, so it would have to
	// be stripped from the source before syntax.Parse.
	ByteMode bool `yaml:"byte_mode"`

	// Unicode states the pattern's mode explicitly: true compiles it in
	// Unicode mode, where the input is read as UTF-8 and `.` and classes
	// consume a whole character; false is exactly ByteMode: true, and
	// LoadConfig sets ByteMode for it. Unset, the pattern picks its own mode:
	// Unicode when it names a character above U+007F or uses a \p class, byte
	// mode otherwise. With ByteMode, true is a load error, and so is false
	// with an explicit `byte_mode: false`. IsByteMode is the one reading of the
	// pair.
	Unicode *bool `yaml:"unicode"`

	// Optional function names — only those set are compiled and stubbed.
	MatchFunc  string `yaml:"match_func"`  // anchored match → the end position, or none
	FindFunc   string `yaml:"find_func"`   // non-anchored find → an iterator of (start, end)
	GroupsFunc string `yaml:"groups_func"` // captures → an iterator of matches, each carrying its groups

	// MatchPrefix makes match_func a PREFIX match: a match that starts at
	// the input's first byte and may end before its end — `\A(?:regexp)`,
	// leftmost-first, Go's FindIndex of it (`a|ab` over "ab" answers 1). The
	// whole-input export and the stream give the same answers; a stream
	// answers as soon as the end is decided. Off: match_func matches the whole
	// input. Requires match_func on the same entry.
	MatchPrefix bool `yaml:"match_prefix"`

	// `named_groups_func:` was RETIRED and is a load error,
	// which strict YAML decoding gives for free. It was never a separate
	// capability: both stubs called the SAME WASM export, and the two differed
	// only in how the item was assembled — a map keyed by name instead of a
	// slice indexed by number, minus the whole match and minus the groups that
	// did not participate. `groups_func` now carries both, with generated
	// name→index constants and a `<func>_index` lookup, which also gives C and
	// AssemblyScript named access they never had.

	// Hints biases which suffix-DFA optimisation path to favour for this
	// specific pattern, and/or requests extra WASM exports. Accepted values:
	// nil/empty (no hint, falls back to the enclosing set's hints for the
	// suffix-DFA choice), "prefer-match", "prefer-no-match" — mutually
	// exclusive with each other — and "batch-find", which is independent
	// of the other two and may
	// be combined with either (or neither): it requests a `<func>_batch` WASM
	// export for this pattern's find_func/groups_func, consumed only by the
	// JS and TS generators (a no-op for Rust/Go/C/AS stubs).
	Hints []string `yaml:"hints"`

	// AnchorLiteral names one of the pattern's own literals for its find to
	// scan for, instead of the first one in the pattern: `/api/v1/` in
	// `https?://[^/ ]+/api/v1/[a-z]+`, where every URL carries the `http` the
	// find would otherwise stop at. Which literal is rare depends on the
	// traffic, which the compiler cannot see. It changes no answer, only
	// which literal the literal-anchored find and the mandatory-literal scan
	// look for, and a literal they cannot use is reported by `compile
	// --verbose` and not taken. Empty means unset. Its bytes are read in the
	// pattern's mode (compile's literalBytes), so config checks only that an
	// entry carrying it has a find to scan with.
	AnchorLiteral string `yaml:"anchor_literal"`

	// Batch lets the caller of a streaming find_func or groups_func take
	// several results per call into the module: the stubs' open functions
	// take the number.
	Batch bool `yaml:"batch"`

	// Streaming turns the entry's match_func and find_func into STREAMS that
	// read the input in chunks (streaming.go). Off when absent.
	Streaming StreamingConfig `yaml:"streaming"`

	// Expanded is set by ExpandReferences when the regexp used a reference:
	// Regexp then holds the expanded text, and Expanded the text as written
	// and the patterns it used. Nil otherwise. Not a config key.
	Expanded *Expansion `yaml:"-"`
	// Label names the entry in `compile --verbose` when it has no name of
	// its own to go by: a set's own regexp, `s: regexps[0]`. Not a config key.
	Label string `yaml:"-"`
}

// CaptureStubsRequested reports whether any capture-returning stub is requested.
func (r PatternEntry) CaptureStubsRequested() bool {
	return r.GroupsFunc != ""
}

// NoCaptureGroupProblem is why a groups_func on a pattern with no capture
// group is refused (GroupsWithoutCaptures). compile returns the same words.
const NoCaptureGroupProblem = "the pattern has no capture group that can take part in a match, " +
	"so there are no groups to report; use find_func for the match's span"

// GroupsWithoutCaptures reports whether groups_func is set on a pattern with
// no capture group that can take part in a match: `a*`, or `(?:(a){0})b`,
// whose only group simplification removes. Such a pattern compiles to no
// groups export while every stub would call one, so it is refused —
// ValidateConfig at load, `compile`, and `generate`. A pattern that does not
// parse answers false; its own error is reported elsewhere.
func (r PatternEntry) GroupsWithoutCaptures() bool {
	if r.GroupsFunc == "" {
		return false
	}
	re, err := syntax.Parse(r.Regexp, syntax.Perl)
	if err != nil {
		return false
	}
	prog, err := syntax.Compile(re.Simplify())
	return err == nil && prog.NumCap <= 2
}

// GroupsExportName returns the WASM export name for the groups function.
func (r PatternEntry) GroupsExportName() string {
	return r.GroupsFunc
}

// IsByteMode reports whether the entry is explicitly byte-oriented:
// `byte_mode: true`, or `unicode: false`, which means the same.
func (e PatternEntry) IsByteMode() bool {
	return e.ByteMode || (e.Unicode != nil && !*e.Unicode)
}

// validateModeKeys rejects the two mode-key conflicts on one entry, which
// need no parse: `unicode: true` with `byte_mode: true`, and `unicode: false`
// with an explicit `byte_mode: false`. byteModeSet[i] says whether entry i
// wrote `byte_mode:` at all, which the decoded bool cannot tell. It then
// makes `unicode: false` set ByteMode, so every later reader sees one field.
func validateModeKeys(cfg *BuildConfig, byteModeSet []bool) error {
	for i := range cfg.Patterns {
		re := &cfg.Patterns[i]
		if re.Unicode == nil {
			continue
		}
		label := re.DisplayName()
		explicit := i < len(byteModeSet) && byteModeSet[i]
		switch {
		case *re.Unicode && re.ByteMode:
			return fmt.Errorf("pattern %q: unicode: true and byte_mode: true contradict each other", label)
		case !*re.Unicode && explicit && !re.ByteMode:
			return fmt.Errorf("pattern %q: unicode: false and byte_mode: false contradict each other "+
				"(unicode: false means byte_mode: true)", label)
		case !*re.Unicode:
			re.ByteMode = true
		}
	}
	return nil
}

// anyInlineRegexp reports whether some set carries regexps of its own.
func anyInlineRegexp(cfg BuildConfig) bool {
	for _, s := range cfg.Sets {
		if len(s.Regexps) > 0 {
			return true
		}
	}
	return false
}

// LoadConfig reads and parses the YAML config at configPath.
// If configPath is empty it looks for regexped.yaml in the current directory.
func LoadConfig(configPath string) (BuildConfig, error) {
	if configPath == "" {
		configPath = "regexped.yaml"
	}
	absConfig, err := filepath.Abs(configPath)
	if err != nil {
		return BuildConfig{}, fmt.Errorf("resolve config path: %w", err)
	}
	configDir := filepath.Dir(absConfig)

	raw, err := os.ReadFile(absConfig)
	if err != nil {
		return BuildConfig{}, fmt.Errorf("read config %s: %w", configPath, err)
	}
	if err := checkUTF8(raw); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s:%w", configPath, err)
	}
	// Strict decoding: every unknown YAML key
	// anywhere in the file is a line-numbered load error. That catches the
	// set keys retired by this redesign — find_any, find_all, batch_size —
	// and all future typos (`mach_func:` …), with no tombstone fields and
	// no targeted "renamed to" messages.
	var cfg BuildConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw), yaml.Strict())
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return BuildConfig{}, fmt.Errorf("parse config %s: %w", configPath, err)
	}
	// Every regexp may live inside sets, so the top-level list is optional —
	// but a file with no regexp anywhere has nothing to build.
	if len(cfg.Patterns) == 0 && !anyInlineRegexp(cfg) {
		return BuildConfig{}, fmt.Errorf("config %s has no patterns: declare a top-level `patterns` list, "+
			"or give a set its own `regexps` list", configPath)
	}
	// An EMPTY regexp was accepted and compiled to something that matches the
	// empty string everywhere — almost certainly a YAML slip (a missing value,
	// or a quoting mistake that ate the regexp) rather than an intent.
	for i, re := range cfg.Patterns {
		if re.Regexp == "" {
			label := re.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			return BuildConfig{}, fmt.Errorf("config %s: pattern %s has an empty regexp", configPath, label)
		}
	}

	// References first: every check below reads the expanded regexps.
	if err := ExpandReferences(&cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := checkRegexpSyntax(raw, &cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("parse config %s: %w", configPath, err)
	}

	// Resolve all paths relative to the config file's directory.
	cfg.Output = resolveFilePath(configDir, cfg.Output)
	cfg.WasmFile = resolveFilePath(configDir, cfg.WasmFile)
	cfg.StubFile = resolveFilePath(configDir, cfg.StubFile)
	cfg.toolPathsAsWritten = toolPaths{
		set: true, merge: cfg.WasmMergePath, tools: cfg.WasmToolsPath, wac: cfg.WacPath,
	}
	cfg.WasmMergePath = resolveToolPath(configDir, cfg.WasmMergePath)
	cfg.WasmToolsPath = resolveToolPath(configDir, cfg.WasmToolsPath)
	cfg.WacPath = resolveToolPath(configDir, cfg.WacPath)

	// Identifier validation runs first: every later stage interpolates these
	// names into generated source, so nothing should touch them until they are
	// known to be well-formed. See identifier.go.
	if err := ValidateConfig(&cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := ValidateSets(&cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := validateSetMembers(&cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := validateStreaming(raw, &cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := validateHints(&cfg); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	// Whether each entry WROTE `byte_mode:`, which the decoded bool cannot
	// say: a second, lenient pass over the same bytes reads only that key.
	var written struct {
		Patterns []struct {
			ByteMode *bool `yaml:"byte_mode"`
		} `yaml:"patterns"`
	}
	// It cannot fail: the strict decode of the same bytes above succeeded.
	_ = yaml.Unmarshal(raw, &written)
	byteModeSet := make([]bool, len(written.Patterns))
	for i, r := range written.Patterns {
		byteModeSet[i] = r.ByteMode != nil
	}
	if err := validateModeKeys(&cfg, byteModeSet); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	// An unrecognised `stub_type` used to pass the `compile` command silently
	// and only fail at `generate`. It is a typo either way, and the config
	// that carries it is wrong from the moment it is loaded.
	if cfg.StubType != "" {
		if _, err := ResolveStubType(cfg); err != nil {
			return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
		}
	}
	// wasm_format and the keys that only mean anything under it. Checked here
	// rather than per-command so that `compile` and `generate` cannot disagree
	// about the output kind — the reason it is a config key and not a flag.
	if err := validateFormat(&cfg, warnToStderr); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if err := validateWasi(raw, &cfg, warnToStderr); err != nil {
		return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
	}
	if stubType, err := ResolveStubType(cfg); err == nil {
		if err := ValidateStubTypeForFormat(&cfg, stubType); err != nil {
			return BuildConfig{}, fmt.Errorf("config %s: %w", configPath, err)
		}
	}

	return cfg, nil
}

// toolPaths is the three tool path keys as written; set records that a load
// captured them.
type toolPaths struct {
	set               bool
	merge, tools, wac string
}

// ToolPathAsWritten returns a tool path key's value as the user wrote it:
// "wasm_merge_path", "wasm_tools_path" or "wac_path". For a config built in code
// that is the field itself.
func (c BuildConfig) ToolPathAsWritten(key string) string {
	merge, tools, wac := c.WasmMergePath, c.WasmToolsPath, c.WacPath
	if c.toolPathsAsWritten.set {
		merge, tools, wac = c.toolPathsAsWritten.merge, c.toolPathsAsWritten.tools, c.toolPathsAsWritten.wac
	}
	switch key {
	case "wasm_merge_path":
		return merge
	case "wasm_tools_path":
		return tools
	case "wac_path":
		return wac
	}
	return ""
}

// resolveToolPath resolves a tool path key at load: an absolute value as is,
// `~` and `~/…` against the home directory, and anything else against the
// config file's directory. `~user/…` is NOT expanded — it is taken literally, as
// a relative path — because only the shell knows another user's home.
func resolveToolPath(base, p string) string {
	switch {
	case p == "":
		return ""
	case p == "~":
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	case strings.HasPrefix(p, "~/"):
		return ExpandHome(p)
	case filepath.IsAbs(p):
		return p
	default:
		return filepath.Join(base, p)
	}
}

// resolveFilePath resolves path relative to base unless path is empty or
// absolute. A leading "~/" is expanded to the user's home directory rather
// than being passed through: every caller of this function feeds the result
// to os.MkdirAll/os.WriteFile/exec, none of which do shell expansion, so a
// pass-through creates a literal "~" directory in cwd.
func resolveFilePath(base, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	if strings.HasPrefix(path, "~/") {
		return ExpandHome(path)
	}
	return filepath.Join(base, path)
}

// ExpandHome replaces a leading "~/" with the user's home directory. A bare
// "~" and the "~user" form are left alone: only the shell knows how to resolve
// another user's home, and expanding "~" alone would silently turn a relative
// path into an absolute one. If the home directory cannot be determined the
// path is returned unchanged.
func ExpandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// ---------------------------------------------------------------------------
// max_memory.

// MaxWasmMemoryPages is the most a 32-bit WebAssembly memory can hold: 65,536
// pages of 64 KiB, 4 GiB — in every output kind, components included. A
// max_memory above it is treated as it, with a compile warning.
const MaxWasmMemoryPages = 1 << 16

// wasmPageBytes is one WebAssembly memory page; a cap is rounded DOWN to whole
// pages, because a memory's maximum is declared in pages.
const wasmPageBytes = 64 << 10

// Limit is a count limit in the config — `max_dfa_states:` and
// `max_bt_instructions:` — whose three cases are not three numbers:
//
//   - UNSET (the key absent, or null) is the zero value, and means the
//     limit's default;
//   - 0, written, means the thing it bounds is OFF: no DFA at all for
//     max_dfa_states (always Backtracking), no Backtracking at all for
//     max_bt_instructions. It decodes to -1, which is how CompileOptions
//     spells "off", so a written 0 cannot be mistaken for "unset" anywhere
//     downstream;
//   - a positive number is that limit.
//
// A negative value, a fraction or anything that is not a number is a
// line-numbered load error.
type Limit int

// LimitOff is the value a written 0 decodes to.
const LimitOff Limit = -1

// UnmarshalYAML implements yaml.NodeUnmarshaler; see MemorySize.UnmarshalYAML
// for why it takes the node.
func (l *Limit) UnmarshalYAML(node ast.Node) error {
	n, ok := node.(*ast.IntegerNode)
	if !ok {
		return &yaml.SyntaxError{
			Message: "want a whole number, 0 or more, got " + node.Type().String(),
			Token:   node.GetToken(),
		}
	}
	v, err := strconv.ParseInt(n.GetToken().Value, 0, 64)
	if err != nil || v < 0 || v > math.MaxInt32 {
		return &yaml.SyntaxError{
			Message: fmt.Sprintf("want a whole number from 0 to %d, got %s", math.MaxInt32, n.GetToken().Value),
			Token:   node.GetToken(),
		}
	}
	if v == 0 {
		*l = LimitOff
		return nil
	}
	*l = Limit(v)
	return nil
}

// Count is a limit key that only bounds: max_tdfa_regs, max_union_states.
// Unset (0) means the key's default; a written value is a whole number of 1
// or more. A negative value, 0, a fraction or a string is a line-numbered load
// error: `max_tdfa_regs: -5` used to load and turn TDFA off for every pattern,
// and `1.5` and `"1"` decoded to 1. (0 is refused rather than read as "off",
// as max_dfa_states and max_bt_instructions read it: neither key has an off.)
type Count int

// UnmarshalYAML implements yaml.NodeUnmarshaler; see MemorySize.UnmarshalYAML
// for why it takes the node.
func (c *Count) UnmarshalYAML(node ast.Node) error {
	n, ok := node.(*ast.IntegerNode)
	if !ok {
		return &yaml.SyntaxError{
			Message: "want a whole number, 1 or more, got " + node.Type().String(),
			Token:   node.GetToken(),
		}
	}
	v, err := strconv.ParseInt(n.GetToken().Value, 0, 64)
	if err != nil || v < 1 || v > math.MaxInt32 {
		return &yaml.SyntaxError{
			Message: fmt.Sprintf("want a whole number from 1 to %d, got %s", math.MaxInt32, n.GetToken().Value),
			Token:   node.GetToken(),
		}
	}
	*c = Count(v)
	return nil
}

// DefaultMaxRegexpSize is max_regexp_size unset: 1 MiB, 65 times the largest
// regexp in the repository's configs (15.7 KB, waf/waf.yaml).
const DefaultMaxRegexpSize = 1 << 20

// RegexpSizeCap is the most bytes a regexp may take after its references
// expand: max_regexp_size, or DefaultMaxRegexpSize when it is unset.
func (c BuildConfig) RegexpSizeCap() uint64 {
	if c.MaxRegexpSize.IsSet() {
		return c.MaxRegexpSize.Bytes()
	}
	return DefaultMaxRegexpSize
}

// regexpSizeProblem is the message for a regexp of n bytes over the cap, or
// "" when it fits.
func (c BuildConfig) regexpSizeProblem(owner string, n uint64) string {
	limit := c.RegexpSizeCap()
	if n <= limit {
		return ""
	}
	set := "the default"
	if c.MaxRegexpSize.IsSet() {
		set = c.MaxRegexpSize.String()
	}
	return fmt.Sprintf("%s: is %d bytes once its references expand, over max_regexp_size (%s, %d bytes); raise max_regexp_size to at least %d",
		owner, n, set, limit, n)
}

// MemorySize is a size in the config — `max_memory:`, `max_set_bucket_size:`,
// `max_split_table_size:`, `max_regexp_size:` — a number, fractions allowed, optionally
// followed by a unit — KB, MB, GB (powers of 1,000) or KiB, MiB, GiB (powers
// of 1,024), in any letter case, with or without a space before it. A bare
// number is bytes. Anything else is a load error.
//
// The ZERO VALUE MEANS UNSET — no cap — and is what a config without the key
// decodes to. That is why "set" is its own field rather than a sentinel byte
// count: 0 is a value a user can write, and it caps memory at 0 pages, which
// no module fits under.
type MemorySize struct {
	set   bool
	bytes uint64 // whole bytes, rounded down; saturates at MaxUint64
	text  string // as written, for messages
}

// memorySizeRE is the whole grammar: a decimal with an optional fraction, then
// an optional unit. No sign and no exponent, so a typo cannot read as a size.
var memorySizeRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]*)?|\.[0-9]+)[ \t]*([A-Za-z]*)$`)

// memoryUnits maps a lower-cased unit to its size in bytes.
var memoryUnits = map[string]int64{
	"":    1,
	"kb":  1_000,
	"mb":  1_000_000,
	"gb":  1_000_000_000,
	"kib": 1 << 10,
	"mib": 1 << 20,
	"gib": 1 << 30,
}

// ParseMemorySize parses s as a max_memory value. The product is computed
// exactly, as a rational, so "0.1GB" is 100,000,000 bytes and not one short of
// it, and only then rounded down to whole bytes.
func ParseMemorySize(s string) (MemorySize, error) {
	m := memorySizeRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return MemorySize{}, fmt.Errorf("%q is not a size: want a number of bytes, optionally followed by KB, MB, GB, KiB, MiB or GiB (e.g. 100MB)", s)
	}
	unit, ok := memoryUnits[strings.ToLower(m[2])]
	if !ok {
		return MemorySize{}, fmt.Errorf("%q: unknown unit %q; want KB, MB, GB (powers of 1,000) or KiB, MiB, GiB (powers of 1,024)", s, m[2])
	}
	num := m[1]
	if strings.HasPrefix(num, ".") {
		num = "0" + num
	}
	num = strings.TrimSuffix(num, ".")
	// Cannot fail: memorySizeRE admits only digits with at most one dot, and
	// the two lines above turn ".5" and "1." into "0.5" and "1", all of which
	// big.Rat parses.
	r, _ := new(big.Rat).SetString(num)
	r.Mul(r, new(big.Rat).SetInt64(unit))
	whole := new(big.Int).Quo(r.Num(), r.Denom()) // both non-negative: truncation is rounding down
	bytes := uint64(math.MaxUint64)
	if whole.IsUint64() {
		bytes = whole.Uint64()
	}
	return MemorySize{set: true, bytes: bytes, text: strings.TrimSpace(s)}, nil
}

// MemorySizeOf is the size of n bytes.
func MemorySizeOf(n uint64) MemorySize {
	return MemorySize{set: true, bytes: n, text: strconv.FormatUint(n, 10)}
}

// UnmarshalYAML implements yaml.NodeUnmarshaler. It takes the NODE, not a
// decoded value, for two reasons: the value is parsed from the text as written
// (`1.5GB` and `1048576` alike), and a refusal carries the node's token, which
// is what makes it a line-numbered error like every other load error. A null
// value never reaches here and leaves the cap unset, as it leaves every other
// key at its default.
func (m *MemorySize) UnmarshalYAML(node ast.Node) error {
	switch node.(type) {
	case *ast.StringNode, *ast.IntegerNode, *ast.FloatNode:
	default:
		return &yaml.SyntaxError{
			Message: "want a size such as 100MB, got " + node.Type().String(),
			Token:   node.GetToken(),
		}
	}
	v, err := ParseMemorySize(node.GetToken().Value)
	if err != nil {
		return &yaml.SyntaxError{Message: err.Error(), Token: node.GetToken()}
	}
	*m = v
	return nil
}

// IsSet reports whether max_memory was given.
func (m MemorySize) IsSet() bool { return m.set }

// Bytes is the value in whole bytes, before rounding to pages.
func (m MemorySize) Bytes() uint64 { return m.bytes }

// String is the value as written.
func (m MemorySize) String() string { return m.text }

// Pages is the cap in whole 64 KiB pages, rounded down, and whether the value
// was above MaxWasmMemoryPages and had to be lowered to it.
func (m MemorySize) Pages() (pages uint32, clamped bool) {
	if m.bytes > MaxWasmMemoryPages*wasmPageBytes {
		return MaxWasmMemoryPages, true
	}
	return uint32(m.bytes / wasmPageBytes), false
}

// ---------------------------------------------------------------------------
// The CHECKPOINTED answer cache. One place, because the
// compiler's sweep VALIDATES what the stubs compute, and six stub languages
// plus two harnesses each spell it independently — exactly the drift the
// find_batch cursor layout is kept here to avoid.
//
// The region is
//
//	hdr + nb*(C + 4) + k*B      nb = ceil(m/k), C = cells*4, B = per-position bytes
//
// minimised at k = sqrt(m*C/B), giving ~ 2*sqrt(m*C*B): SQUARE-ROOT in the
// input where the whole-drive tuple cache is linear in it.
//
// `cells` is the sweep's column width — states x patterns, or fewer cells when
// the column is projected — and comes from the compiler, never from the YAML: it
// falls out of the DFA subset construction. generate/ obtains it by recompiling
// the set.

// SetOverlapCheckpointHeaderBytes is the header of the checkpointed cache.
//
// Eight i32 fields and four reserved words (the layout is in
// compile/set_overlap_ckpt.go), which keeps the 4-byte alignment set_abi_test
// asserts. The caller zeroes it to start a drive and then writes the stride,
// exactly as it zeroes the gate array.
const SetOverlapCheckpointHeaderBytes = 48

// The header fields a CALLER touches, by byte offset. A caller zeroes the
// header and writes the stride; afterwards it may read `ready` (1 swept, -1
// asked and refused, 0 never asked) and `work` (the matched bytes the walk
// accumulated). Every other field is the engine's own. Stubs, harnesses and
// the emitters all name these offsets rather than spelling them.
const (
	SetOverlapHdrReadyOff  = 8
	SetOverlapHdrWorkOff   = 12
	SetOverlapHdrStrideOff = 16
	// SetOverlapHdrLazyOff is the LAZY word: a caller that hands the header
	// alone writes abi.OverlapCacheLazy here and is answered
	// abi.OverlapCacheWanted when the drive would use the region. Zero — what
	// zeroing the header leaves — is an ordinary region.
	SetOverlapHdrLazyOff = 44
)

// SetOverlapRowMaskOff is where a row's shape starts, stated once: the mask at
// 0, then pattern k's end at SetOverlapRowEndOff(k, patterns).
//
// The writer and both readers spelled `4 + k*4` separately, which is the kind
// of arithmetic that is right in two places and wrong in the third.
const SetOverlapRowMaskOff = 0

// SetOverlapRowMaskBytes is the width of a row's mask, bit k for pattern k: an
// i32 up to 32 patterns, an i64 up to 64, and above that one i64 word per 64
// patterns, word k/64 holding pattern k at bit k%64. Little-endian, so the
// first two forms are the bitmap's first word read at its own width, and a set
// of up to 32 patterns keeps the four-byte row it always had.
func SetOverlapRowMaskBytes(patterns int) int {
	switch {
	case patterns > 64:
		return 8 * ((patterns + 63) / 64)
	case patterns > 32:
		return 8
	}
	return 4
}

// SetOverlapRowEndOff is the byte offset of pattern k's END within a row of a
// set of `patterns` patterns.
func SetOverlapRowEndOff(k, patterns int) int { return SetOverlapRowMaskBytes(patterns) + 4*k }

// SetOverlapBlockRowBytes is one position's worth of block buffer: the mask
// plus one end per pattern.
//
// A row is indexed by POSITION, so `id` and `start` are its own coordinates and
// are not stored — that is the whole of the saving over the tuple form this
// replaced, and it is why a dead cell may hold garbage: every reader consults
// the mask first.
func SetOverlapBlockRowBytes(patterns int) int {
	return SetOverlapRowMaskBytes(patterns) + 4*patterns
}

// SetOverlapCheckpointStride is the k an init should choose: the one that
// minimises the region.
//
// Computed in float64 on purpose. m*cells reaches 2^43 on a large input and
// wraps in int32, and every stub language must reproduce this exactly or it
// allocates a region the sweep's validation rejects.
func SetOverlapCheckpointStride(inputLen, cells, patterns int) int {
	m := inputLen + 1
	if m < 1 {
		m = 1
	}
	// SINGLE-BLOCK MODE, and it is what makes checkpointing free when memory is
	// not the problem.
	//
	// A stride equal to the whole span IS the whole-drive cache: one block, so
	// the pass sweeps once and materialises it on the way, nothing is ever
	// re-swept, and serving binary-searches the one block exactly as the
	// whole-drive form searched the whole region. So the two designs need not
	// both exist in the module — the second sweep that checkpointing costs is
	// bought only when the region would otherwise be too large, and below the
	// budget a drive pays exactly what it paid before any of this.
	//
	// The budget is SetOverlapCacheMaxBytes. Above it the stride drops to the
	// square-root optimum and the region becomes sqrt-sized, which is the whole
	// point; below it nothing changes but a column's worth of bytes.
	if n := singleBlockBytes(m, cells, patterns); n > 0 && n <= SetOverlapCacheMaxBytes {
		return m
	}
	c := float64(cells) * 4
	bb := float64(SetOverlapBlockRowBytes(patterns))
	k := int(math.Sqrt(float64(m) * c / bb))
	if k < 16 {
		k = 16
	}
	if k > m {
		k = m
	}
	return k
}

// singleBlockBytes is the region a one-block (whole-drive) cache needs, or 0
// when it overflows an int on this platform — which is itself a reason to
// checkpoint.
func singleBlockBytes(m, cells, patterns int) int {
	b := SetOverlapBlockRowBytes(patterns)
	if b > 0 && m > (1<<62)/b {
		return 0
	}
	n := SetOverlapCheckpointHeaderBytes + (cells*4 + 4) + 4 + m*b
	if n < 0 {
		return 0
	}
	return n
}

// SetOverlapCheckpointSizingRow is SetOverlapCheckpointBytes and …Stride for
// a region whose per-position row is rowBytes wide rather than one pattern
// mask and end per pattern: a set's program sweep (compile/program_sweep.go)
// keeps one answer per swept member a position, checkpointed by the very same
// formula. Same rules: one block while it fits SetOverlapCacheMaxBytes, the
// square-root stride above. bytes over the budget means the region cannot be
// had (the caller reserves none of it).
func SetOverlapCheckpointSizingRow(inputLen, cells, rowBytes int) (bytes, stride int) {
	m := inputLen + 1
	if m < 1 {
		m = 1
	}
	cell := cells*4 + 4
	k := m
	if rowBytes > 0 && m > (1<<62)/rowBytes || SetOverlapCheckpointHeaderBytes+cell+4+m*rowBytes > SetOverlapCacheMaxBytes {
		k = int(math.Sqrt(float64(m) * float64(cells) * 4 / float64(rowBytes)))
		if k < 16 {
			k = 16
		}
		if k > m {
			k = m
		}
	}
	nb := (m + k - 1) / k
	return SetOverlapCheckpointHeaderBytes + nb*cell + 4 + k*rowBytes, k
}

// SetOverlapCheckpointBytesForStride is the region for a CHOSEN stride.
//
// The stride is a continuous knob, not a switch. At the square-root optimum it
// minimises MEMORY; at the whole span it is one block, which minimises FUEL
// because no column is ever copied and nothing is re-swept. Everything between
// trades one for the other, and this is what lets a caller sit anywhere on that
// curve rather than at one of its ends.
func SetOverlapCheckpointBytesForStride(inputLen, cells, patterns, k int) int {
	m := inputLen + 1
	if m < 1 {
		m = 1
	}
	if k < 1 {
		k = 1
	}
	if k > m {
		k = m
	}
	nb := (m + k - 1) / k
	return SetOverlapCheckpointHeaderBytes +
		nb*(cells*4+4) + 4 + k*SetOverlapBlockRowBytes(patterns)
}

// SetOverlapCheckpointBytes is the region for that stride.
func SetOverlapCheckpointBytes(inputLen, cells, patterns int) int {
	m := inputLen + 1
	if m < 1 {
		m = 1
	}
	k := SetOverlapCheckpointStride(inputLen, cells, patterns)
	nb := (m + k - 1) / k
	return SetOverlapCheckpointHeaderBytes +
		nb*(cells*4+4) + // checkpoints, plus one cumulative count each
		4 + // the final cum[nb] total
		k*SetOverlapBlockRowBytes(patterns)
}

// checkUTF8 refuses a config that is not UTF-8. YAML is UTF-8 text, and the
// decoder replaced an invalid byte with U+FFFD silently: `ab<0xFF>+` compiled
// as `ab\uFFFD+`, in Unicode mode, a pattern nobody wrote. The error names
// the line and the byte, and how to write a byte in a regexp.
func checkUTF8(raw []byte) error {
	line, col := 1, 1
	for i := 0; i < len(raw); {
		r, n := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && n <= 1 {
			return fmt.Errorf("%d:%d: byte 0x%02X is not valid UTF-8, and a config is UTF-8 text; "+
				"in a regexp write the byte as \\x%02x (with byte_mode: true, a pattern's \\x80-\\xff mean those bytes)",
				line, col, raw[i], raw[i])
		}
		if r == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
		i += n
	}
	return nil
}

// checkRegexpSyntax parses every regexp — top-level and each set's own — as
// the compiler will, so a syntax error is a load error at its line, for every
// command: `generate` accepted a config `compile` refused, and a pattern with
// no _func compiled to an empty module and exit 0. raw is the file, for the
// position. A regexp written with references was parsed as written by
// ExpandReferences already (references.go, parseOwn) — and its expanded text,
// which can be large, is not parsed again here.
func checkRegexpSyntax(raw []byte, cfg *BuildConfig) error {
	at := func(path *yaml.Path) *token.Token {
		file, err := parser.ParseBytes(raw, 0)
		if err != nil {
			return nil
		}
		n, err := path.FilterFile(file)
		if err != nil || n == nil {
			return nil
		}
		return n.GetToken()
	}
	fail := func(path *yaml.Path, owner string, err error) error {
		msg := owner + ": " + err.Error()
		if tok := at(path); tok != nil {
			return &yaml.SyntaxError{Message: msg, Token: tok}
		}
		return errors.New(msg)
	}
	for i, p := range cfg.Patterns {
		if p.Expanded != nil {
			continue
		}
		if _, err := syntax.Parse(p.Regexp, syntax.Perl); err != nil {
			path := (&yaml.PathBuilder{}).Root().Child("patterns").Index(uint(i)).Child("regexp").Build() //nolint:gosec // an index
			return fail(path, "pattern "+strconv.Quote(p.DisplayName()), err)
		}
	}
	for j, s := range cfg.Sets {
		for k, re := range s.Regexps {
			if k < len(s.Expansions) && s.Expansions[k] != nil {
				continue
			}
			if _, err := syntax.Parse(re, syntax.Perl); err != nil {
				path := (&yaml.PathBuilder{}).Root().Child("sets").Index(uint(j)).Child("regexps").Index(uint(k)).Build() //nolint:gosec // indices
				return fail(path, fmt.Sprintf("set %q: regexps[%d]", s.Name, k), err)
			}
		}
	}
	return nil
}
