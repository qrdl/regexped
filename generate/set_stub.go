package generate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// hasSetExports reports whether cfg has any sets with at least one declared
// capability.
func hasSetExports(cfg config.BuildConfig) bool {
	for _, s := range cfg.Sets {
		if s.HasExports() {
			return true
		}
	}
	return false
}

// hasSuspendableExports reports whether cfg generates any GENERATOR — the only
// exports that suspend, and therefore the only ones that reserve a region of
// their own (_open / _close / _att).
//
// This gates their EMISSION rather than just their use: a stub is a file the
// caller compiles, and TypeScript under --noUnusedLocals rejects a declared
// helper nothing calls. Before regions existed the question could not arise,
// because _w and _resize were used by every shape.
func hasSuspendableExports(cfg config.BuildConfig) bool {
	for _, re := range cfg.Patterns {
		if (re.FindFunc != "" || re.GroupsFunc != "") && !re.Streaming.On {
			return true
		}
	}
	for _, s := range cfg.Sets {
		if s.Find != "" && !s.Streaming.On {
			return true
		}
	}
	return false
}

// needsRegions reports whether a JS/TS stub keeps regions (_regs): a
// whole-input iterator's, or a stream's (js_stream.go).
func needsRegions(cfg config.BuildConfig) bool {
	return hasSuspendableExports(cfg) || cfg.AnyStreaming()
}

// usesJSWrite reports whether a JS/TS stub calls _write: a whole-input call
// or iterator, or a one-shot stream's push (a find stream writes its chunks
// into its own buffer).
func usesJSWrite(cfg config.BuildConfig) bool {
	if hasOneShotExports(cfg) || hasSuspendableExports(cfg) {
		return true
	}
	for _, re := range cfg.Patterns {
		if re.Streaming.On && re.MatchFunc != "" {
			return true
		}
	}
	for _, s := range cfg.Sets {
		if s.Streaming.On && (s.MatchAny != "" || s.MatchAll != "" || s.ScanAny != "" || s.ScanAll != "") {
			return true
		}
	}
	return false
}

// hasOneShotExports reports whether cfg generates any export that CANNOT
// suspend, and so stages into the transient area above the bump (_stage)
// instead of reserving. Same emission-gating reason as hasSuspendableExports.
func hasOneShotExports(cfg config.BuildConfig) bool {
	for _, re := range cfg.Patterns {
		if re.MatchFunc != "" && !re.Streaming.On {
			return true
		}
	}
	for _, s := range cfg.Sets {
		if !s.Streaming.On && (s.MatchAny != "" || s.MatchAll != "" || s.ScanAny != "" || s.ScanAll != "") {
			return true
		}
	}
	return false
}

// nameMapSets returns the sets with emit_name_map: true, in config order.
// Each gets its own lookup (config.SetPatternNameFunc): a set's inline
// regexps are numbered per set, so one lookup for the whole file could not
// tell two sets' id 4 apart.
func nameMapSets(cfg config.BuildConfig) []config.SetConfig {
	var out []config.SetConfig
	for _, s := range cfg.Sets {
		if s.EmitNameMap {
			out = append(out, s)
		}
	}
	return out
}

// namedMembers returns the members of s that have a `name:`, in member order:
// the cases of the set's lookup. Every other id — an unnamed member, an inline
// regexp, an id the set does not hold — answers "".
func namedMembers(s config.SetConfig, cfg config.BuildConfig) []config.SetMember {
	var out []config.SetMember
	for _, m := range s.Members(cfg) {
		if m.Entry.Name != "" {
			out = append(out, m)
		}
	}
	return out
}

// nameMapDoc is the one-line description every language's lookup carries.
func nameMapDoc(s config.SetConfig) string {
	return fmt.Sprintf("returns the name of set %q's pattern with the given id: "+
		"its `name:`, or \"\" for an unnamed pattern, an inline regexp or an id the set does not hold.", s.Name)
}

// patternsInSet returns the number of patterns in s — a safe upper bound on
// how many matches `find` can report at a single start position (each pattern
// emits at most once per start), and therefore the size of the tuple buffer.
// Emitted as the public <SET>_PATTERN_COUNT constant.
//
// It is NOT a bound on pattern id VALUES: ids index the top-level `patterns:`
// (a set's own `regexps:` after them), so a set holding two patterns can report
// id 69. Anything indexed
// by a pattern id — gate arrays, `_all` bitmasks and bitmaps — must be sized
// with idSpaceSize instead.
func patternsInSet(s config.SetConfig, cfg config.BuildConfig) int {
	return s.PatternCount(cfg)
}

// idSpaceSize returns one past the largest pattern id this set can report.
//
// This calls the SAME config method the compiler uses (through
// SetSpec.IDSpaceSize), which is what makes the stub's arrays and the emitted
// module's indexing provably agree. Do not re-derive it here.
func idSpaceSize(s config.SetConfig, cfg config.BuildConfig) int {
	return s.IDSpaceSize(cfg)
}

// setConstBase sanitises a set name into an identifier stem for the emitted
// pattern-count and id-space constants.
//
// Delegates to config.SanitizeSetName so that ValidateSets — which rejects two
// set names that collapse to one stem — and the generators cannot disagree
// about what a name sanitises to.
func setConstBase(name string) string {
	return config.SanitizeSetName(name)
}

// screamingCase returns the SCREAMING_SNAKE_CASE form of a sanitised set name,
// inserting an underscore at lower→upper transitions so "sqlValidator" becomes
// "SQL_VALIDATOR" rather than "SQLVALIDATOR".
//
// Delegated, like setConstBase, so that ValidateExports — which must reserve
// the constants these stems name (config.setDerivedNames) — cannot disagree
// with what the generators actually emit.
func screamingCase(name string) string {
	return config.ScreamingSetName(name)
}

// pascalSet returns the PascalCase form of a sanitised set name.
func pascalSet(name string) string {
	return config.PascalSetName(name)
}

// camelSet returns the camelCase form of a sanitised set name.
func camelSet(name string) string {
	return config.CamelSetName(name)
}

// wideAllForm reports whether a set's `_all` capabilities use the out_ptr
// bitmap form rather than an i64 bitmask return.
//
// This MUST track compiledSet.wideAll() exactly. A disagreement is not a build
// error — both sides are just integers to WASM — it is a stub that reads a
// count as a bitmask, so both conditions live here in the same order the
// emitter tests them:
//
//   - ID SPACE > 64: the form exists to carry bit positions, and a bit position
//     is a pattern id. Keying this on the pattern count instead let the stub
//     declare one signature while the module exported the other.
//
//   - A BACKTRACKING MEMBER: BT can answer "unknown" (abi.BTStackOverflow), and
//     the narrow form has nowhere to put it — its i64 return IS the bitmask, so
//     every value is already a legal answer. Moving the bitmap into memory frees
//     the return to carry a count that can go negative.
//
// The second condition is a COMPILE-time fact, which is why it comes from
// compile.SetAdmitsBacktracking rather than from arithmetic on the config: the
// admission depends on which patterns exceeded max_fallback_states and whether
// BT accepted them. Asking the compiler keeps one source of truth; `generate`
// still needs nothing but the config to run.
func wideAllForm(s config.SetConfig, cfg config.BuildConfig) bool {
	return idSpaceSize(s, cfg) > config.WideBitmapThreshold || compile.SetAdmitsBacktracking(s, cfg)
}

// bitmapBytes is the size of the >64-pattern bitmap: ceil(idSpace/8).
func bitmapBytes(s config.SetConfig, cfg config.BuildConfig) int {
	return (idSpaceSize(s, cfg) + 7) / 8
}

// cursorCountBits is the width of the find_batch cursor's count field for this
// set.
//
// It calls the SAME config function the compiler encodes with, for the reason
// idSpaceSize gives: a layout each side derives independently is a layout that
// can drift. Do not re-derive it here.
func cursorCountBits(s config.SetConfig, cfg config.BuildConfig) int {
	return config.SetCursorCountBits(patternsInSet(s, cfg))
}

// cursorCountMask masks the count out of a find_batch return value.
func cursorCountMask(s config.SetConfig, cfg config.BuildConfig) int64 {
	return int64(1)<<uint(cursorCountBits(s, cfg)) - 1
}

// cursorMaxCount is the largest count one find_batch call can report. The
// emitted body clamps out_cap to it, so a stub must not hand it a larger
// capacity and then expect the extra slots to be filled.
func cursorMaxCount(s config.SetConfig, cfg config.BuildConfig) int64 {
	return int64(config.SetCursorMaxCount(patternsInSet(s, cfg)))
}

// defaultBatchCap is the buffer size a generated batch iterator uses when the
// caller does not name one, in tuples.
//
// 256 is arbitrary but not accidental: at 12 bytes a tuple that is a 3 KB
// buffer, small enough to be uninteresting to allocate and large enough that
// the per-call host crossing find_batch exists to amortise is amortised over a
// few hundred matches. Callers who care pass their own.
//
// It is never below one position's worst case, so a single call always makes
// progress even on a set whose every pattern matches at one spot.
func defaultBatchCap(s config.SetConfig, cfg config.BuildConfig) int {
	return config.SetDefaultBatchCap(patternsInSet(s, cfg))
}

// setInlineByteLimit is the byte budget for arrays a generated iterator holds
// BY VALUE. Above it the generator boxes them instead.
//
// The arrays are sized by the set — 12 bytes per pattern for the tuple buffer,
// 4 per id for the gate array — so a large set turns an iterator into a large
// value, and a value is what Rust MOVES: returning it from the constructor,
// handing it to `for`, wrapping it in `.take()` or `.map()`. Measured on a
// 2,000-pattern set, `find(input, 0).take(3).map(..)` compiled to a memset, a
// memcpy and a 60 KB stack frame for a struct of 32,032 bytes.
//
// 4 KB is a threshold, not a measurement: it is roughly a page, it keeps the
// iterator comfortably inside any stack a wasm host provides, and it leaves
// every set small enough to be typed out by hand on the zero-allocation path
// unchanged. A set crosses it at about 250 patterns.
//
// Below the limit nothing changes, which is the point: `find` allocating
// NOTHING is a property worth keeping where it costs nothing, and
// only sets that cannot honour it pay an allocation.
const setInlineByteLimit = 4096

// boxSetBuffers reports whether a set's iterator arrays exceed the by-value
// budget and must be boxed. tupleSlots is the number of 12-byte tuples held
// inline (0 when the buffer is the caller's), gateSlots the number of 4-byte
// gate entries (0 when the set's find is not gated).
func boxSetBuffers(tupleSlots, gateSlots int) bool {
	return tupleSlots*abi.SetMatchTupleBytes+gateSlots*4 > setInlineByteLimit
}

// ---------------------------------------------------------------------------
// The capability descriptor table.
//
// A set capability's WASM signature is ONE fact. Before this it was six: each
// generator in this package hand-rolled the same chain over the five
// capabilities and restated the parameter list from memory. That duplication is
// what let an array size diverge — a stub sized an array by PATTERN_COUNT where the module
// indexed it by ID_SPACE, which is a memory-safety hazard rather than a wrong
// answer — so the ORDER and MEANING of the parameters live here and nowhere
// else.
//
// What stays per-generator is SPELLING: `ptr: *const u8` against
// `const char *ptr` against `ptr unsafe.Pointer` is each language's own
// business, and C even puts the return type first. A generator therefore
// iterates the descriptor and renders each parameter in its own syntax; it no
// longer decides WHICH parameters there are.

// abiParam is one argument of a set capability's WASM export.
type abiParam int

const (
	// abiInputPtr is a pointer to the input bytes. It always describes the
	// WHOLE input — `abiFrom` bounds where the search starts, it does not
	// truncate what the engine can see behind that point, which is what lets
	// `\b`, `\B` and `(?m:^)` judge the real preceding byte.
	abiInputPtr abiParam = iota
	// abiInputLen is the input length in bytes.
	abiInputLen
	// abiFrom is the position the search starts at.
	abiFrom
	// abiScratchPtr is the caller-owned SCRATCH DESCRIPTOR (internal/abi):
	// four u32s holding a magic word, the gate-array pointer, and the
	// overlapping answer cache or 0.
	//
	// It replaced a bare gate pointer in the same position. The gate array is
	// still the caller's and still zeroed to start a drive, and is still sized
	// by ID_SPACE and never by PATTERN_COUNT — a set of two patterns can report
	// id 69, which is the memory-safety hazard. What changed is only that its address
	// travels inside a descriptor, so the answer cache has somewhere to travel
	// with it: the cache is what makes an overlapping drive linear instead of
	// quadratic, and it needs caller-owned memory for the same reason the gates
	// do.
	//
	// The magic word is why a caller that misses this change fails loudly: the
	// parameter has the same type as before, so a bare gate pointer would have
	// gate[0] read as an address. The module compares the magic and traps.
	abiScratchPtr
	// abiBitmapPtr is the caller-owned `_all` bitmap, ceil(ID_SPACE/8) bytes.
	// Present only in the WIDE form (see wideAllForm).
	abiBitmapPtr
	// abiTuplePtr is the caller-owned tuple buffer: {id, start, end} i32
	// triples, so 12 bytes per tuple.
	abiTuplePtr
	// abiOutCap is the tuple buffer's capacity in TUPLES, not bytes.
	abiOutCap
	// abiCursor is the batch entry's opaque i64 resume cursor.
	abiCursor
	// The batching entry's answer cache has NO abiParam of its own, and since
	// 2026-09-11 it needs none: it travels in the scratch descriptor above,
	// which is also how the plain `find` reaches it.
)

// abiRet is a capability's WASM return type.
type abiRet int

const (
	abiRetI32 abiRet = iota
	abiRetI64
)

// setCapability describes one DECLARED capability of one set.
//
// Export is the config value verbatim, because that value IS the WASM export
// name (see the "Export-name rules" section of docs/cli.md).
type setCapability struct {
	Kind   string // "match_any", "match_all", "scan_any", "scan_all", "find"
	Export string
	Params []abiParam
	Ret    abiRet
}

// setCapabilities returns every capability this set declares, in a fixed
// order, with the exact parameter list each one's WASM export takes.
//
// The two conditional shapes are resolved HERE rather than in each generator:
//
//   - `_all` takes a memory bitmap and returns a count in the WIDE form, and
//     returns an i64 bitmask in the narrow one. wideAllForm decides, and it
//     must track compiledSet.wideAll() exactly.
//   - `find` ALWAYS takes the gate array, in both the gated and the
//     `overlapping: true` flavours — one signature, both bodies. The overlapping body records no match gates and uses the array
//     as the per-drive home of its "matches nowhere" preflight verdict, which
//     is indistinguishable from the stub's side.
//
// wide is wideAllForm's answer for s, which the caller already holds: it is a
// compile of the set, and see setShapes for why it is asked once.
func setCapabilities(s config.SetConfig, cfg config.BuildConfig, wide bool) []setCapability {
	var caps []setCapability
	add := func(kind, export string, params []abiParam, ret abiRet) {
		if export == "" {
			return
		}
		caps = append(caps, setCapability{Kind: kind, Export: export, Params: params, Ret: ret})
	}

	add("match_any", s.MatchAny, []abiParam{abiInputPtr, abiInputLen}, abiRetI32)
	if wide {
		add("match_all", s.MatchAll, []abiParam{abiInputPtr, abiInputLen, abiBitmapPtr}, abiRetI32)
	} else {
		add("match_all", s.MatchAll, []abiParam{abiInputPtr, abiInputLen}, abiRetI64)
	}
	add("scan_any", s.ScanAny, []abiParam{abiInputPtr, abiInputLen, abiFrom}, abiRetI32)
	if wide {
		add("scan_all", s.ScanAll, []abiParam{abiInputPtr, abiInputLen, abiFrom, abiBitmapPtr}, abiRetI32)
	} else {
		add("scan_all", s.ScanAll, []abiParam{abiInputPtr, abiInputLen, abiFrom}, abiRetI64)
	}
	add("find", s.Find, []abiParam{abiInputPtr, abiInputLen, abiFrom, abiScratchPtr, abiTuplePtr, abiOutCap}, abiRetI32)
	return caps
}

// render spells this capability's parameter list with a per-language speller
// and joins it. The speller receives each abiParam in ABI order and returns
// that language's declaration for it.
func (c setCapability) render(spell func(abiParam) string, sep string) string {
	parts := make([]string, 0, len(c.Params))
	for _, p := range c.Params {
		parts = append(parts, spell(p))
	}
	return strings.Join(parts, sep)
}

// capByKind returns the declared capability of the given kind, or nil. Kinds
// are the config key names: "match_any", "match_all", "scan_any", "scan_all",
// "find".
func capByKind(caps []setCapability, kind string) *setCapability {
	for i := range caps {
		if caps[i].Kind == kind {
			return &caps[i]
		}
	}
	return nil
}

// mustCapByKind is capByKind for the three stub generators that ask for a
// signature only inside `if s.<Cap> != ""`, where the capability is present by
// construction: a nil there means setCapabilities and the emitter disagree
// about what a set declares, and a nil dereference would report that as a
// crash in whichever spelling function ran next.
//
// ONE copy. The three generators spelled this check separately, which is the
// kind of guard that is right in two places and wrong in the third.
func mustCapByKind(caps []setCapability, kind, language string) *setCapability {
	c := capByKind(caps, kind)
	if c == nil {
		panic("generate: " + language + " stub asked for the signature of an undeclared capability " + kind)
	}
	return c
}

// ---------------------------------------------------------------------------
// Deriving symbol names from a user's function name.
//
// Function names are emitted VERBATIM — whatever the user wrote in the config
// is what a caller writes — so anything DERIVED from one has to follow the
// same style, or a config full of snake_case grows camelCase relatives. The
// style is detected from the name itself rather than imposed by the language.
//
// CONSTANTS FOLLOW THE SAME RULE, on purpose. A language's own convention
// (SCREAMING_SNAKE in Rust and C, PascalCase in Go) is NOT imposed on a name
// derived from one the user chose — a config written in snake_case must not
// sprout SCREAMING relatives. Where that produces a name a language's linter
// dislikes, the generator suppresses the lint rather than renaming the symbol:
// Rust gets #[allow(non_upper_case_globals)]. Set constants keep their
// existing SCREAMING form because they derive from a SET NAME, which is not a
// symbol the user calls.

// derivedFuncName joins a user-chosen base name with a suffix in the base's own
// style: url_groups + index -> url_groups_index, urlGroups + index ->
// urlGroupsIndex.
func derivedFuncName(base, suffix string) string {
	if suffix == "" {
		return base
	}
	if isCamelStyle(base) {
		return base + strings.ToUpper(suffix[:1]) + suffix[1:]
	}
	return base + "_" + suffix
}

// isCamelStyle reports whether a name reads as camelCase rather than
// snake_case. An underscore anywhere settles it as snake; otherwise an
// uppercase letter after the first character settles it as camel. A name with
// neither (`find`) is treated as snake, which is what appending `_index` to it
// looks like anyway.
func isCamelStyle(name string) bool {
	if strings.Contains(name, "_") {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' {
			return true
		}
	}
	return false
}

// derivedConstName names a constant a function contributes, in the function's
// own style: url_groups + host -> url_groups_host, urlGroups + host ->
// urlGroupsHost. Identical to derivedFuncName — named separately only so a
// call site says which kind of symbol it is asking for.
func derivedConstName(base, suffix string) string {
	return derivedFuncName(base, suffix)
}

// groupNameSlots turns the parser's name→slot map into a slice aligned with
// group INDICES, "" where a group has no name — the shape
// regexp.SubexpNames uses, index 0 (the whole match) included.
//
// numGroups already counts group 0 (extractGroupInfo returns MaxCap()+1), so
// the slice is exactly that long.
func groupNameSlots(numGroups int, namedGroups map[string]int) []string {
	names := make([]string, numGroups)
	for name, idx := range namedGroups {
		if idx >= 0 && idx < len(names) {
			names[idx] = name
		}
	}
	return names
}

// namespaced prefixes a generated symbol with the config's `namespace:`, in
// the namespace's own casing style so the result reads as one name rather than
// two glued together.
//
// It applies ONLY to names the user did not choose — Span, SetMatch, the error
// type, the pattern-name helper, C's typedefs. A user-chosen export name is
// emitted verbatim and never prefixed: the point of the key is to let two
// stubs share a package, not to rename the API.
func namespaced(cfg config.BuildConfig, name string) string {
	if cfg.Namespace == "" {
		return name
	}
	return derivedFuncName(cfg.Namespace, name)
}

// sharedSymbols lists, per stub language, the identifiers a generated file
// declares that are NOT named by the user. These are exactly the names two
// stubs generated into one package collide on.
//
// A user-chosen export name never appears here: the `namespace:` key exists to
// let two stubs coexist, not to rename anyone's API. Nor do symbols DERIVED
// from a user name (`<func>_index`, `<func>_iter_t`), whose uniqueness
// config.ValidateConfig checks directly.
// Two entries were removed because no generator emits
// them: an out-of-memory error class in JS/TS (both throw a plain Error) and
// `SetMatch` in JS (a TS-only interface — JS yields a plain object literal).
// A name listed here that is never emitted is not harmless: config-side
// validation denies it as a user export name for nothing.
var sharedSymbols = map[string][]string{
	"go": {"Span", "ErrOutOfMemory", "ErrMalformedCache", "ErrOutOfOrder", "SetMatch",
		"searchBlock", "searchNotes", "searchBTMemo", "ffi_regexped_search",
		"rxMemHeld", "rxMemTake", "rxMemGive", "rxMaxMemory", "rxModuleMemory", "rxStreamError"},
	"ts": {"SetMatch"},
	"as": {"SetMatch", "RX_ERR_OUT_OF_MEMORY", "RX_ERR_MALFORMED_CACHE", "RX_ERR_OUT_OF_ORDER", "RX_ITER_ERROR",
		// A streaming config's constants (as_stream.go, asStreamShared): with
		// the three older error codes prefixed and these not, a namespaced
		// stub's error constants were half prefixed.
		"STEP_DONE", "STEP_MATCH", "STEP_NEED_INPUT", "PUSH_COMPLETE", "GROUP_UNSET",
		"RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR", "RX_ERR_POSITION_OVERFLOW",
		"RX_ERR_UNBOUNDED_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD", "RX_ERR_PENDING_STARTS_CAP",
		"RX_ERR_INPUT_CLOSED"},
	"c": {
		"rx_match_t", "rx_group_t", "rx_set_match_t",
		"RX_ERR_OUT_OF_MEMORY", "RX_ERR_MALFORMED_CACHE", "RX_ERR_OUT_OF_ORDER", "RX_ERR_NULL_ARG", "RX_ERR_RANGE",
		"REGEXPED_TYPES_DEFINED", "rx_search_set_",
		// A streaming config's (c_stream.go, cStreamSymbols).
		"RX_STREAM_DEFINED", "RX_STREAM_ALLOC", "RX_STEP_MATCH", "RX_STEP_NEED_INPUT", "RX_STEP_DONE",
		"RX_PUSH_COMPLETE", "RX_ERR_BLOCK_TOO_SMALL", "RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR", "RX_ERR_POSITION_OVERFLOW",
		"RX_ERR_UNBOUNDED_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD", "RX_ERR_PENDING_STARTS_CAP",
		"RX_ERR_INPUT_CLOSED",
		// The stream preamble's copy helper and its macros. RX_STREAM_DEFINED
		// is prefixed, so each namespaced header emits the preamble; with the
		// helper under one name, two such headers in one translation unit
		// defined it twice in a build with neither libc nor bulk memory.
		"rx_stream_copy_", "RX_STREAM_COPY_", "RX_STREAM_MOVE_",
		// A streaming groups_func's result type and unset-group sentinel: in
		// the preamble every namespaced header emits, so under one name two
		// such headers in one translation unit declared the typedef twice.
		"rx_stream_group_t", "RX_GROUP_UNSET",
	},
	// Rust is deliberately absent: `pub mod <import_module>` already isolates
	// every stub, so the key is a no-op there.
}

// applyNamespace rewrites the shared symbols of a finished stub to carry the
// config's `namespace:` prefix.
//
// A whole-file rewrite rather than a parameter threaded through forty emission
// sites. That is a real trade and worth stating: it works because the list
// above is FIXED and every entry is a whole identifier, so a word-boundary
// match cannot touch a substring of something else, and because it runs on
// source this package just generated rather than on anything a user wrote. If
// the list ever grows a name that is also a common English word, thread the
// parameter instead.
func applyNamespace(cfg config.BuildConfig, stubType, src string) string {
	if cfg.Namespace == "" || src == "" {
		return src
	}
	names, ok := sharedSymbols[stubType]
	if !ok {
		return src
	}
	for _, name := range names {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		src = re.ReplaceAllString(src, namespaced(cfg, name))
	}
	return src
}

// anyStubExport reports whether cfg asks for any generated symbol at all: a
// per-pattern export, or a set capability. A config with none produces no
// stub file, which is what every generator does — JS and TS used to emit a
// module of helpers with nothing to call them.
func anyStubExport(cfg config.BuildConfig) bool {
	if hasSetExports(cfg) {
		return true
	}
	for _, re := range cfg.Patterns {
		if re.MatchFunc != "" || re.FindFunc != "" || re.GroupsFunc != "" {
			return true
		}
	}
	return false
}

// jsArgSpelling maps each ABI parameter to the JS/TS expression the set
// wrappers use for it. The two languages spell them identically — only the
// type annotations around them differ — so one table serves both.
type jsArgSpelling struct {
	inPtr, inLen, from, gate, bitmap, tuple, outCap, cursor string
}

// spellJSArgs renders one capability's argument list in ABI order.
//
// The JS and TS set templates are ~260 pairwise-duplicated lines that each
// hand-rolled these lists, while rust/go/c/as had already adopted the shared
// descriptor. They were in sync; the risk is FORWARD drift, which is exactly
// how the cross-batch empty-match suppression came to exist in the find path
// and not the groups path. Deriving the order from
// setCapabilities gives it one source; the generate goldens pin the output.
func spellJSArgs(c *setCapability, s jsArgSpelling) string {
	if c == nil {
		return ""
	}
	return c.render(func(p abiParam) string {
		switch p {
		case abiInputPtr:
			return s.inPtr
		case abiInputLen:
			return s.inLen
		case abiFrom:
			return s.from
		case abiScratchPtr:
			return s.gate
		case abiBitmapPtr:
			return s.bitmap
		case abiTuplePtr:
			return s.tuple
		case abiOutCap:
			return s.outCap
		case abiCursor:
			return s.cursor
		}
		panic("generate: no JS spelling for an ABI parameter")
	}, ", ")
}

// scratchDescriptorBytes is the size of the scratch descriptor a stub reserves
// beside the gate array (internal/abi).
//
// A local alias rather than the constant itself, because the generators reserve
// memory in EXPRESSIONS built as text — `_outBase + 12*N + 4*M + 16` — and an
// untyped constant reads better there than a qualified name repeated four
// times. It is one line and it is checked by a test that compares the two.
const scratchDescriptorBytes = abi.FindScratchBytes

// overlapCacheShapeFor reports the sizing an overlapping set's `find` needs, or
// a zero shape when the set gets no backward sweep.
//
// IT RECOMPILES THE SET, which is the route decision 1 of the checkpointed
// cache task chose over exporting a sizing function from the module or baking a
// constant into the stub. The column width falls out of the DFA subset
// construction and is not derivable from the YAML, so a generator that wants it
// has to build the automaton; doing that in the SAME RUN that writes the stub
// is what stops the number going stale between `compile` and `generate`.
//
// The YAML alone excludes most sets — no `find`, or not `overlapping`, means no
// sweep and nothing to size — and that filter is applied FIRST so stub
// generation does not compile a set it has no question about. A set that passes
// it may still come back ineligible, which is ordinary and not an error.
func overlapCacheShapeFor(s config.SetConfig, cfg config.BuildConfig) compile.OverlapCacheShape {
	// A streaming set's find is a stream, which keeps no answer cache.
	if s.Find == "" || !s.Overlapping || s.Streaming.On {
		return compile.OverlapCacheShape{}
	}
	sh, err := compile.SetOverlapCacheShape(s, cfg)
	if err != nil {
		// A set that cannot be compiled here cannot be compiled by `compile`
		// either, and that path reports it properly. Declining the cache is the
		// safe answer: the drive walks.
		return compile.OverlapCacheShape{}
	}
	return sh
}

// setShapes holds, per set, the two facts a generator can only learn by
// compiling the set: the answer cache's geometry and whether the `_all` pair
// takes the wide form.
//
// Each is a full compile of the set, and generators used to ask for each several
// times per set — the Go and C generators once to decide an import or a header
// feature and again inside the set loop, `setCapabilities` again for the wide
// form, and a batching set's JS and TS `find` built its cache block twice — so a
// several-thousand-pattern set paid several whole compiles per `generate`. A
// generator makes ONE of these and asks it. Each answer is computed on first use,
// so a generator that never needs the wide form never compiles for it.
type setShapes struct {
	cfg   config.BuildConfig
	cache []*compile.OverlapCacheShape
	wide  []*bool
}

// cacheShape names the answer cache's geometry for the generators, which
// otherwise have no reason to import compile/.
type cacheShape = compile.OverlapCacheShape

func newSetShapes(cfg config.BuildConfig) *setShapes {
	return &setShapes{
		cfg:   cfg,
		cache: make([]*compile.OverlapCacheShape, len(cfg.Sets)),
		wide:  make([]*bool, len(cfg.Sets)),
	}
}

// cacheShape is overlapCacheShapeFor for cfg.Sets[i], computed once.
func (p *setShapes) cacheShape(i int) cacheShape {
	if p.cache[i] == nil {
		sh := overlapCacheShapeFor(p.cfg.Sets[i], p.cfg)
		p.cache[i] = &sh
	}
	return *p.cache[i]
}

// wideAll is wideAllForm for cfg.Sets[i], computed once.
func (p *setShapes) wideAll(i int) bool {
	if p.wide[i] == nil {
		w := wideAllForm(p.cfg.Sets[i], p.cfg)
		p.wide[i] = &w
	}
	return *p.wide[i]
}

// anyWantsCache reports whether any set in this config gets a region — an
// overlapping answer cache, or a program sweep's part after a bare header —
// which is what decides whether the C header carries the allocator machinery
// (and rx_sqrt_) at all, and whether the Go stub imports `math`. A sweep-only
// set sizes its part with the same square root, and testing Eligible alone
// left both out for a config whose only region was a sweep's.
//
// A config with no sets, or none overlapping, must not: the header documents
// itself as needing no libc, and emitting the feature test would pull
// <stdlib.h> into builds that rely on that.
func (p *setShapes) anyWantsCache() bool {
	for i := range p.cfg.Sets {
		if p.cacheShape(i).Offered() {
			return true
		}
	}
	return false
}

// overlapCacheConsts are the numbers a stub's cache-sizing prelude needs as
// LITERALS, derived once from the compiled shape.
//
// Six languages spell that prelude, and each spelled these three itself:
// the mask plus 4*P for a row, `cells*4 + 4` for a checkpoint column, and the header
// beside them. The arithmetic that remains language-specific is only the
// stride and the block count — a square root and a ceiling — because those are
// the parts that need the input length, which exists only at call time.
//
// A stub that computes any of these differently from config does not merely
// allocate oddly: the sweep validates the stride against the region and reports
// a header it cannot parse, so the set's overlapping find stops working.
type overlapCacheConsts struct {
	// Row is one position's block-buffer row, Cell one checkpoint column plus
	// its cum[] word, Hdr the header, and Base the fixed part of a single-block
	// region (Hdr + Cell + 4), which is what the budget test compares against
	// m*Row.
	Row, Cell, Hdr, Base, Max int
	// Cells is the column width itself, for the square root's numerator.
	Cells int
}

func overlapCacheConstsFor(sh compile.OverlapCacheShape) overlapCacheConsts {
	return overlapCacheConsts{
		Row:   config.SetOverlapBlockRowBytes(sh.Patterns),
		Cell:  sh.Cells*4 + 4,
		Hdr:   config.SetOverlapCheckpointHeaderBytes,
		Base:  config.SetOverlapCheckpointHeaderBytes + sh.Cells*4 + 4 + 4,
		Max:   config.SetOverlapCacheMaxBytes,
		Cells: sh.Cells,
	}
}
