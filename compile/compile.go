package compile

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/ownership"
	"github.com/qrdl/regexped/internal/utils"
)

// ErrDFAStateLimit is returned by compile() when EngineDFA subset
// construction (newDFA) hits its internal state cap. Callers with a BT
// fallback (compile.go's match/find DFA construction) must treat this the
// same as the existing "table.numStates > maxStates" post-construction
// check — NOT as a hard compile failure — since it signals exactly the same
// outcome the post-check exists to catch, just detected earlier and
// cheaply. Callers with an all-or-nothing "fall through cleanly on
// rejection" contract (e.g. compileAltLitAnchorBranches) already handle any
// non-nil error from compile() correctly with no changes needed.
//
// On the SET path there is no fallback: analyzePattern, mergeSuffixDFA and
// mergeAnchoredDFA all wrap or return this, and the set compile fails. That
// is deliberate — maxHelperDFAStates is not a tunable but a "this
// construction never finishes" guard (see selector.go) — so it is a
// legitimate resource ceiling, and it is EXPORTED for the same reason
// ErrBTProgramTooLarge is: so external callers, notably tools/fuzz, can tell
// a refused construction from a disagreement with Go via errors.Is. A fuzz
// target that reports it as a defect is reporting the ceiling, not a bug.
var ErrDFAStateLimit = errors.New("compile: DFA state limit exceeded during construction")

// ErrBTProgramTooLarge is returned whenever a pattern is routed to the
// Backtracking engine — whether because the primary DFA was rejected as too
// large, TDFA was ineligible for a capture pattern, CompileForced requested
// it directly, or a set member took the Backtracking route — but the
// underlying NFA program is itself too
// large for the Backtracking engine's br_table-per-instruction WASM
// emission to produce a module the WASM runtime can load. Without this
// check, such patterns silently compile to a WASM module that fails to
// even parse at load time (observed: a 123,695-instruction program
// produced a 7,966,121-byte module, exceeding wasmtime's own
// ~7,654,321-byte function-body-size limit) instead of failing compilation
// with a clear error.
//
// Exported (like ErrDFAStateLimit) so external callers — e.g.
// tools/fuzz's FuzzCorrectness — can distinguish this legitimate,
// no-further-fallback-possible resource ceiling from any other compile
// error via errors.Is.
var ErrBTProgramTooLarge = errors.New("compile: backtracking fallback program exceeds size limit")

// btTooLarge is ErrBTProgramTooLarge for one body, saying what a user can do
// about it: the program's size against max_bt_instructions, and why the body
// went to Backtracking at all — with the key that would keep it on its
// automaton, when one would. A Unicode-mode program is far larger than its
// byte-mode counterpart (a lowered `\pL` is hundreds of instructions), so this
// is where a pattern over max_dfa_states usually lands.
type btTooLarge struct {
	body  string // "find", "match", "capture" or groupsSearchBody
	insts int
	why   string // why the body is on Backtracking; "" when unknown
	limit int    // max_bt_instructions in force
	off   bool   // max_bt_instructions: 0 — Backtracking is off
}

// newBTTooLarge is btTooLarge under lim.
func newBTTooLarge(body string, insts int, why string, lim buildLimits) *btTooLarge {
	return &btTooLarge{body: body, insts: insts, why: why, limit: lim.btLimit(), off: lim.btOff()}
}

func (e *btTooLarge) Error() string {
	why := ""
	if e.why != "" {
		why = " because " + e.why
	}
	body := e.body + " body"
	if e.body == groupsSearchBody {
		body += " (the part that finds where a match starts)"
	}
	if e.off {
		return fmt.Sprintf("%v: the %s needs Backtracking%s, and max_bt_instructions: 0 turns Backtracking off; "+
			"set max_bt_instructions to at least %d", ErrBTProgramTooLarge, body, why, e.insts)
	}
	return fmt.Sprintf("%v: the %s went to Backtracking%s, but its program there has %d instructions, "+
		"over max_bt_instructions (%d); raise max_bt_instructions to at least %d",
		ErrBTProgramTooLarge, body, why, e.insts, e.limit, e.insts)
}

// groupsSearchBody is btTooLarge.body for the find body a pattern that
// declares groups_func and no find_func is built: groups_func searches from
// an offset, and this body finds where the match starts before the capture
// body fills the groups. The error used to call it the find body and its find
// DFA, naming a find the config never declared.
const groupsSearchBody = "groups_func search"

// asGroupsSearch renames a find body's error for a pattern that declares no
// find_func (groupsSearchBody).
func (e *btTooLarge) asGroupsSearch() {
	if e.body == "find" {
		e.body = groupsSearchBody
		e.why = strings.ReplaceAll(e.why, "its find ", "its search ")
	}
}

func (e *btTooLarge) Is(target error) bool { return target == ErrBTProgramTooLarge }

// dfaLimitWhy is btTooLarge.why for a DFA refused for its size: tooMany when
// its construction stopped at the limit with no count, else its count.
func dfaLimitWhy(what string, states, maxStates int, tooMany bool) string {
	if tooMany {
		return fmt.Sprintf("its %s needs more than %d states (max_dfa_states; raise it to keep the DFA)", what, maxStates)
	}
	return fmt.Sprintf("its %s needs %d states, over %d (max_dfa_states; raise it to keep the DFA)", what, states, maxStates)
}

// maxBTFallbackInstructions is max_bt_instructions' DEFAULT: the NFA program
// size (len(prog.Inst)) any
// Backtracking engine construction site — no-capture find/match fallback,
// capture-tracking fallback when TDFA is ineligible, and the general
// engine-executor path — is willing to turn into WASM.
// buildBTFindBody/buildBTMatchBody/appendBT{Match,Find}CodeEntry emit one
// br_table case per instruction; the confirmed pathological repro (123,695
// instructions) produced ~64 bytes of WASM per instruction. This cap
// assumes a 3x-worse ratio (~200 bytes/instruction) and targets a
// worst-case body size comfortably below wasmtime's ~7,654,321-byte
// function-body-size limit, while staying well above any NFA program size
// this package's own test suite produces via the legitimate (small-pattern,
// tiny-MaxDFAStates-forced) DFA-too-large fallback path.
const maxBTFallbackInstructions = 20000

// maxBTFallbackPrefixLen caps the length of the mandatory-literal prefix
// (computePrefix's result) used to build the Backtracking find fallback's
// SIMD/scalar prefix-scan optimisation. The prefix is
// purely a candidate pre-filter — the BT matcher re-verifies every
// candidate position independently, so truncating it changes nothing about
// correctness, only how many candidate positions the scan lets through.
// Without a cap, computePrefix(table) can return the DFA-too-large table's
// entire literal chain (confirmed: ~1800-2000 bytes on the repro patterns,
// one DFA state per byte of chain), and emitPrefixScan's scalar tail
// (prefix_scan.go) unrolls one fixed WASM comparison block per prefix byte
// with no length cap of its own — ~24-27 bytes/prefix-byte, additive to
// whatever maxBTFallbackInstructions already allows the rest of the BT
// body to cost. 64 bytes keeps that addition negligible (~1.7KB worst
// case) while still filtering effectively for any realistic literal
// prefix.
const maxBTFallbackPrefixLen = 64

// ErrBTStackTooLarge is returned when a Backtracking capture body's tables
// would start past what WASM32 can declare (65536 pages × 64KiB = 4GiB).
// Backtracking frame stacks used to be RESERVED in the tables — numAlts × 4,096
// frames, which an unremarkable bounded-repeat pattern could push past the
// ceiling — and this error attributed that to the pattern instead of letting
// Compile return a module whose memory section was already invalid. Every
// Backtracking frame stack now grows at call time in the run-time scratch, so
// only the table base is left to check.
var ErrBTStackTooLarge = errors.New("compile: backtracking tables would start past WASM's 4GiB memory limit")

// ErrTablesOutOfRange is returned when a module's tables would not all lie in
// [0, 2 GiB): the caller's tableBase is negative or past it, or the tables
// laid out from it reach past it. Table addresses are held as int32 here, so
// such a module used to compile without an error — its offsets wrapped, its
// memory was sized from the wrapped end, and its code read outside it (a base
// just under 4 GiB) or on top of the caller's own data (a base of 8 GiB).
// WebAssembly addresses up to 4 GiB; this compiler places tables below 2.
var ErrTablesOutOfRange = errors.New("compile: tables must lie below 2 GiB (2147483648 bytes)")

// maxWasmMemoryBytes is WASM32's hard linear-memory ceiling: a memory
// section cannot declare more than 65536 pages of 65536 bytes each.
const maxWasmMemoryBytes = 1 << 32

// checkBTMemoryBudget returns ErrBTStackTooLarge if base+extra bytes would
// require declaring more linear memory than maxWasmMemoryBytes allows.
// base is the page-aligned address a Backtracking capture body's tables start
// at (btBase); extra is what it reserves there — nothing since its frame stack
// moved to the run-time scratch, so the only caller passes 0.
func checkBTMemoryBudget(base int64, extra int64) error {
	if base+extra > maxWasmMemoryBytes {
		return ErrBTStackTooLarge
	}
	return nil
}

// ErrMemoryCapTooSmall is the compile error for a max_memory below what the
// module needs: its tables and every region reserved at compile time before
// any call runs, and, with Backtracking code, the page its frame stack starts
// with (and a standalone module's default search state) before a Backtracking
// call can answer. A memory whose minimum is above its maximum does
// not validate, so without this the module would fail at load, with a message
// about memory limits rather than about the config.
var ErrMemoryCapTooSmall = errors.New("compile: max_memory is below what the module needs")

// ErrNoCaptureGroup is returned for a groups_func on a pattern with no capture
// group that can take part in a match (config.PatternEntry.GroupsWithoutCaptures):
// it would compile to no groups export while every stub calls one.
var ErrNoCaptureGroup = errors.New("compile: " + config.NoCaptureGroupProblem)

// memoryMaxPages resolves max_memory for a module that declares declPages
// pages and needs runPages more before its first Backtracking call can push a
// frame (btRunPages): the maximum its memory declares, 0 meaning none. A value
// above what a 32-bit memory can hold is treated as that much, with a warning
// — it caps nothing, but the user asked for a cap and should know it is not
// one.
func memoryMaxPages(m config.MemorySize, declPages, runPages int32) (uint32, error) {
	if !m.IsSet() {
		return 0, nil
	}
	pages, clamped := m.Pages()
	if clamped {
		slog.Warn("max_memory is above 4 GiB, the most a WebAssembly memory can hold; treating it as 4 GiB",
			"max_memory", m.String())
	}
	if int64(pages) < int64(declPages) {
		return 0, fmt.Errorf("%w: max_memory %s rounds down to %s (%d bytes), but the module needs %s (%d bytes) before any call — its tables and every region reserved at compile time",
			ErrMemoryCapTooSmall, m.String(), pagesOf(int64(pages)), int64(pages)*65536, pagesOf(int64(declPages)), int64(declPages)*65536)
	}
	// It compiled before and then answered -2 to every Backtracking call that
	// pushed a frame, even on a 2-byte input: the cap fit the tables and left
	// nothing for the frame stack.
	if need := int64(declPages) + int64(runPages); int64(pages) < need {
		return 0, fmt.Errorf("%w: max_memory %s rounds down to %s (%d bytes), but the module needs %s (%d bytes) before its first Backtracking call: its tables and every region reserved at compile time, plus %s for the Backtracking frame stack and, in a standalone module, the default search state; under %s every Backtracking call would answer \"unknown\" (-2) — raise max_memory to at least %d bytes",
			ErrMemoryCapTooSmall, m.String(), pagesOf(int64(pages)), int64(pages)*65536, pagesOf(need), need*65536, pagesOf(int64(runPages)), pagesOf(need), need*65536)
	}
	return pages, nil
}

// btRunPages is the memory a module with Backtracking code needs above its
// static pages before a Backtracking call can push a frame: the frame stack's
// first allocation and, standalone, the default search area the first call
// that hands no block grows. 0 for a module with no Backtracking code.
func btRunPages(globals *moduleGlobals, stackStartOpt int, standalone, component bool) int32 {
	if globals == nil {
		return 0
	}
	if _, ok := globals.btScratchGlobals(); !ok {
		return 0
	}
	n := (int64(btStackStart(stackStartOpt, 1)) + 65535) / 65536
	if standalone && !component {
		n++
	}
	return int32(n) //nolint:gosec // a page count
}

// pagesOf spells a page count for a message.
func pagesOf(n int64) string {
	if n == 1 {
		return "1 page of 64 KiB"
	}
	return fmt.Sprintf("%d pages of 64 KiB", n)
}

// EngineType represents the type of regexp engine implementation.
type EngineType byte

const (
	EngineDFA EngineType = iota + 1
	EngineBacktrack
	EngineCompiledDFA // DFA with compiled (br_table) dispatch; no transition table at runtime
	EngineTDFA        // Tagged DFA: O(n) matching with full capture support
)

// String returns the human-readable name of the engine type.
func (e EngineType) String() string {
	switch e {
	case EngineBacktrack:
		return "Backtracking"
	case EngineDFA:
		return "DFA"
	case EngineCompiledDFA:
		return "Compiled DFA"
	case EngineTDFA:
		return "TDFA"
	default:
		return "Unknown"
	}
}

// matcher is the common interface implemented by all regexp engines.
type matcher interface {
	Type() EngineType
}

// LikelyMode hints which suffix-DFA optimisation path the compiler should
// favour for a pattern. The optimisations it steers are the SIMD
// counted-chain verifier and the SIMD dominant-self-loop skip.
//
// The field is presently a stub: it is plumbed through CompileOptions but does
// not yet alter WASM emission, so all three modes produce identical output. It
// exists so the likelytest harness can compile every pattern in three modes
// without depending on optimisation work that lands later.
type LikelyMode int

const (
	LikelyNeutral LikelyMode = iota // default; no structural hint
	LikelyMatch                     // bias for fast-accept (counted-chain SIMD verify)
	LikelyNoMatch                   // bias for fast-reject (dominant-self-loop SIMD skip)
)

func (m LikelyMode) String() string {
	switch m {
	case LikelyMatch:
		return "likely-match"
	case LikelyNoMatch:
		return "likely-nomatch"
	default:
		return "neutral"
	}
}

// parseHints converts the YAML `hints:` list form into a LikelyMode value and
// a "set" flag indicating whether the list expressed an explicit choice.
// Unknown/contradictory hints are rejected at config load (config.ValidHints),
// so we treat anything else here as unset defensively.
func parseHints(hints []string) (mode LikelyMode, set bool) {
	for _, h := range hints {
		switch h {
		case "prefer-match":
			return LikelyMatch, true
		case "prefer-no-match":
			return LikelyNoMatch, true
		}
	}
	return LikelyNeutral, false
}

// resolveHints applies the hints precedence chain. The first entry expressing
// an explicit choice wins; if none do, resolves to LikelyNeutral. Order is
// significant — pass hint lists in highest-priority-first order (typically
// pattern, then enclosing set).
func resolveHints(chain ...[]string) LikelyMode {
	for _, hints := range chain {
		if mode, set := parseHints(hints); set {
			return mode
		}
	}
	return LikelyNeutral
}

// hasBatchHint reports whether hints contains "batch-find" — the sole
// trigger for emitting a pattern's `_batch` WASM export.
// Unlike LikelyMode, this is not a chain/precedence value: it's a per-pattern
// opt-in with no set-level fallback (config.validateHintList rejects
// "batch-find" on a sets: entry, so there is nothing to resolve down from).
// Unknown/contradictory hints are rejected at config load (config.ValidHints),
// so unrecognised entries are silently ignored here, same discipline as
// parseHints.
func hasBatchHint(hints []string) bool {
	for _, h := range hints {
		if h == "batch-find" {
			return true
		}
	}
	return false
}

// CompileOptions contains optional parameters for engine selection.
type CompileOptions struct {
	// Component emits the canonical-ABI adapters (cabi_realloc, the
	// post-return, one lifted adapter per export) so the module can be wrapped
	// into a Component Model component by `wasm-tools component new`. It FORCES
	// standalone memory: the allocator grows memory 0, which is the module's
	// own only when standalone. Off means today's bytes, unchanged.
	//
	// Filled from the config's `wasm_format` by CmdCompile, the way
	// MaxDFAStates is filled from max_dfa_states.
	Component bool
	// ComponentPackage is the WIT interface prefix every canonical export name
	// is built from, e.g. "regexped:regexps/matcher".
	ComponentPackage string
	// ComponentExportNames maps a pattern's configured func name to the
	// canonical export name for its adapter. Supplied by the caller (generate
	// derives it from the same WIT it writes) so the .wit and the core module
	// cannot disagree.
	ComponentExportNames map[string]string
	// ComponentPatternResources is the name table for the ITERATING exports.
	// `find` and `groups` are WIT resources — the input crosses into the
	// component once, in the constructor, instead of on every step — so they
	// carry a constructor/next/dtor trio rather than one function name.
	ComponentPatternResources map[string]ComponentPatternResource
	// MaxDFAStates is the maximum number of states allowed when building a DFA
	// (match/find) or TDFA (capture groups). If the DFA/TDFA exceeds this limit
	// the engine falls back to Backtracking. 0 means the pattern's mode's
	// default: 1024 in byte mode, 16384 in Unicode mode (resolveMaxDFAStates).
	// Exposed as max_dfa_states in the YAML config.
	MaxDFAStates int
	// MaxTDFARegs is the maximum number of WASM capture registers a TDFA may
	// use before falling back to Backtracking. 0 means use the default (32).
	// Exposed as max_tdfa_regs in the YAML config.
	MaxTDFARegs  int
	MaxDFAMemory int // Maximum DFA table bytes, checked beside MaxDFAStates; 0 = no limit (not a config key)
	// MaxBTInstructions caps a Backtracking program, in instructions — the
	// size its emitted body grows with (buildLimits.btLimit). 0 means the
	// default (maxBTFallbackInstructions, 20,000); negative means no
	// Backtracking at all, so a pattern that needs it does not compile.
	// Exposed as max_bt_instructions in the YAML config, whose written 0
	// arrives here as -1.
	MaxBTInstructions int
	// The three mode fields answer three DIFFERENT questions; none stands in
	// for another (resolvePattern reads them):
	//
	//   Unicode  ForceByteMode  ByteMode  → mode
	//   false    false          false       resolved: the entry's `unicode:`
	//                                       key, else the pattern's own text
	//   false    false          true        byte, runes 0x80-0xFF are bytes
	//   false    true           false       byte, ASCII only: a rune above
	//                                       0x7F is refused with the byte
	//                                       gate's message, never detected
	//   false    true           true        byte, runes 0x80-0xFF are bytes
	//   true     false          false       Unicode, whatever the pattern
	//   true     true           either      panic: a programming error
	//   true     false          true        panic: a programming error
	//
	// ByteMode is config.PatternEntry.IsByteMode for the pattern being compiled
	// (`byte_mode: true` or `unicode: false`): runes 0x80-0xFF are legal and
	// mean that byte. It implies byte mode; ForceByteMode does not imply it,
	// and every `byteMode bool` parameter downstream means this field.
	ByteMode bool
	// Unicode, set by a caller, compiles the pattern in Unicode mode without
	// resolving it — the route tests and CompileForced callers take to a
	// definite mode. Unset, compilePattern
	// sets it to the RESOLVED mode, for the options it derives.
	Unicode bool
	// ForceByteMode compiles in byte mode without resolving: a pattern that
	// would ask for Unicode mode is refused with the byte gate's message
	// instead. Every harness sets it unless it asks for Unicode mode, so no
	// harness run is ever in a mode it did not ask for. Read by
	// resolvePattern only; it is NOT ByteMode.
	ForceByteMode bool
	ForceEngine   EngineType // If non-zero, skip engine selection and use this engine type
	LeftmostFirst bool       // Use leftmost-first (RE2/Perl) semantics for alternations
	// LikelyMode hints which suffix-DFA structural optimisation to favour.
	// Currently no-op; reserved for the LikelyMode design's fast-accept /
	// fast-reject paths.
	LikelyMode LikelyMode

	// Report, when non-nil, accumulates the compiler's per-pattern decisions
	// for `regexped compile --verbose`. Nil on every other path, and every
	// Reporter method is nil-safe, so the compile path calls them
	// unconditionally. See compile/verbose.go.
	Report *Reporter
	// CompiledDFAThreshold is the maximum minimised WASM state count for which the
	// compiled dispatch path (EngineCompiledDFA) is used instead of the table-driven
	// interpreter. 0 means use the default (256). Capped at 256 (u8 state index
	// constraint). Negative value disables the compiled path entirely.
	// NOT exposed in the YAML config schema — internal/programmatic use only.
	CompiledDFAThreshold int
	// BTWorkBudget is the multiplier k of the Backtracking WORK BUDGET: every
	// Backtracking body may pop at most (span+1)·k·len(prog.Inst) backtrack
	// frames per call, and when that runs out it tail-calls its memoised
	// FALLBACK body, which answers the call from scratch. A backtracker is
	// exponential whenever a loop can split its input more than one way, and
	// nothing else bounds the search — see btWorkK and planBT.
	//
	// 0 → the default (1); a positive value → that k; BTWorkBudgetOff → no
	// counter and no fallback, the bytes every body had before the budget
	// existed; BTWorkBudgetForceFallback → the fallback answers every call.
	// NOT exposed in the YAML config schema — internal/programmatic use only.
	BTWorkBudget int
	// BTStackStart is how many bytes a Backtracking body's frame stack
	// is given when a call starts, before it first doubles; 0 means
	// defaultBTStackStart. The stack lives in the run-time scratch region, not
	// in the module's tables, so this is claimed per call and only where memory
	// does not already have it. A measurement knob.
	// NOT exposed in the YAML config schema — internal/programmatic use only.
	BTStackStart int
	// KeepUnreadTables keeps every droppable table in the module, read or
	// not (dropUnaddressedTables). TEST-ONLY: the differential test that
	// holds the drop to its rule compiles each pattern both ways.
	// NOT exposed in the YAML config schema — internal/programmatic use only.
	KeepUnreadTables bool
	// MaxMemory is the config's max_memory: the module's memory declares it as
	// its maximum, and a module whose static memory already exceeds it does not
	// compile. The zero value is no cap.
	MaxMemory config.MemorySize
	// The three FIND-STRATEGY overrides, for tests and measurement only — no
	// YAML key sets them. Unset, classifyFind (start_anywhere.go) decides.
	// TodayFind keeps today's find with nothing added (the baseline);
	// StartAnywhereFind serves the find with the start-anywhere find alone,
	// wherever it can be built; StartAnywhereSwitchN > 0 gives today's find
	// the work counter with that N. The first one set wins.
	TodayFind            bool
	StartAnywhereFind    bool
	StartAnywhereSwitchN int
	// GroupsWay forces the way a whole-input groups_func takes
	// (whole_groups.go). For tests and measurement: no YAML key sets it.
	GroupsWay GroupsWay
	// streamGroups: the entry's groups_func streams, and planWholeGroups
	// chooses for a stream.
	streamGroups *streamGroupsPlan
	// groupsPass is the state limit of the groups pass that fills the groups
	// of a match the find reported; 0: the TDFA or Backtracking does.
	groupsPass int

	tableMemIdx int // 0 = standalone (own memory[0]), 1 = embedded (memory[1] for tables)

	// globals is the module's WASM global allocator, shared by every pattern
	// in one module so their indices cannot collide. A POINTER, because
	// CompileOptions is passed by value: an allocation made inside
	// compilePattern has to be visible to the assembler afterwards. Nil on the
	// paths that compile a body without assembling a module (helper DFAs,
	// SelectEngine); those allocate nothing, so nothing dereferences it.
	globals *moduleGlobals
	// wordTable is the pattern's one word table (patternWordTable), reserved by
	// compilePattern and shared by every layout built for the pattern.
	wordTable *patternWordTable
	// skipFlag is the pattern's "a body emitted a bulk skip" flag
	// (dominantInfo.emitted), which --verbose reports: set by compilePattern
	// and handed to every layout the pattern builds (pointSkipsAt).
	skipFlag *bool

	// searchSizes, when non-nil, receives each export's SearchSize: what a
	// generated stub allocates for its searches (SearchSizes).
	searchSizes map[string]SearchSize

	// btDrive is the set's call-scoped Backtracking state when this pattern is
	// a SPLIT member of a set whose bucket members keep fallback regions for
	// the host call: its bodies' scratch starts above them (btScratch.drive).
	btDrive *btDrive
}

// btScratch returns the module's Backtracking scratch globals, which every
// Backtracking body's run-time memory is found through — a fallback's region
// and an ordinary body's growing frame stack. Read on every call that reaches
// such a body, so unlike the capture channel it has no global-free form to
// degrade to: a nil allocator here is a caller that compiles one without
// assembling a module, which is a bug.
func (o *CompileOptions) btScratch() btScratch {
	if o.globals == nil {
		panic("compile: a Backtracking body needs the module's global allocator")
	}
	sc := o.globals.BTScratch()
	sc.drive = o.btDrive
	return sc
}

// compiledPattern holds the intermediate compilation result for one PatternEntry.
// All function bodies are size-prefixed (ready for the WASM code section).
type compiledPattern struct {
	// report and reportIdx name the pattern's entry in the verbose report,
	// for the emitters that run at assembly (report.go scanFor).
	report      *Reporter
	reportIdx   int
	matchBody   []byte // (i32,i32)→i32; nil if not requested
	findBody    []byte // (i32,i32)→i64; nil if not needed. Set via setFind, never directly.
	captureBody []byte // (i32,i32,i32)→i32; nil if no groups; always internal

	// stream is the pattern's streaming exports (stream_emit.go), nil when
	// it streams nothing.
	stream *patternStream

	// label is the pattern's name, or its source when it has none: who owns
	// its function bodies, for messages (codeOwners).
	label       string
	matchExport string // empty = not exported
	// prefixMatch: matchExport is a match_prefix match_func, served by this
	// pattern's find — of `\A(?:regexp)`, internal — called from 0
	// (prefixMatchEntry, slotPrefixMatch); matchBody is nil.
	prefixMatch  bool
	findExport   string // empty = internal-only (for wrapper use)
	groupsExport string

	// anchored means "captureBody IS the exported groups function" — no
	// find+capture wrapper composition. On the DFA/TDFA/BT paths it also
	// implies the body can only match at position 0. It does NOT on the
	// lit-chain A.3 paths, whose capture body is a non-anchored
	// find-with-captures that scans; captureFromMode records which.
	anchored bool
	// captureFromMode records how captureBody receives `from` when it is
	// itself the export (anchored). ffAnchoredZeroOnly means the body can only
	// report a match at 0 and the wrapper answers from != 0 without calling
	// it; ffNative means the body reads the find-from channel and the wrapper
	// seeds it. Meaningless (and left ffUnset) when !anchored, where the
	// composed wrapper's find half carries the mode instead.
	captureFromMode findFromMode
	// affix: group 1 is the match less this many bytes at its start and end,
	// and captureBody says no more than that (whole_capture.go).
	affix *[2]int32
	// oneRead: captureBody answers a groups search on its own, in one read of
	// the text (whole_groups.go), and keeps nothing between calls.
	oneRead bool

	numGroups int // capture group count (for wrapper slot adjustment)
	// declGroups is the group count the STUBS use: MaxCap+1 of the pattern
	// as written, counted before Simplify, which removes a group that can
	// never take part (`(b){0}`) from the program numGroups counts. The
	// exported groups wrappers write declGroups slots, -1 for every removed
	// group (outGroups); 0 when the pattern exports no groups.
	declGroups int
	isTDFA     bool // true = TDFA capture; false = Backtracking (controls sentinel data segment)

	// capStartGlobalP1 is the module global through which the groups wrappers
	// hand this pattern's capture body the match's start offset, so the body
	// writes ABSOLUTE slot positions and the wrappers need no per-slot
	// rebasing pass — PLUS ONE, so that the field's zero value means "no such
	// channel" rather than naming global 0.
	//
	// Read it through capStartGlobal(), which returns the emitters' -1 for
	// "none". The plus-one encoding is the point: global 0 is the find-from
	// channel, so a field left at its Go zero value would silently make every
	// capture body add the CALLER'S SEARCH POSITION to every slot it writes.
	// That is the defect class compile/find_from.go opens by describing, and
	// the reason the window pair below is stored the same way; an -1 spelled
	// at each of the fourteen construction sites is a rule the fifteenth will
	// break.
	//
	// A global rather than a fourth parameter because the capture body's
	// (ptr,len,out_ptr)->i32 type is SHARED with the Backtracking bodies, and
	// because compile/find_from.go already established this exact channel shape
	// for the same reason.
	capStartGlobalP1 int32

	// minLen is the shortest string this pattern can match, or 0 when it can
	// match empty. The exported find wrapper turns it into a one-test early
	// exit: a remainder shorter than this cannot contain a match, so there is
	// nothing to scan.
	//
	// Unconditional by decision — not gated on any declared input length. It is
	// exact at every length (minMaxLen is a true lower bound and already
	// gates lmBareShuftiEligible, lit-anchor and set analysis), and one code
	// path is cheaper to keep right than two.
	minLen     int32
	groupNames []string // groupNames[i] = name for group i+1; "" = unnamed

	// winGlobal is the first of TWO consecutive module globals holding the
	// (startOff, endOff) pair of the DFA-narrowed match slice, written by the
	// groups/batch-groups wrapper right before it calls captureBody and read by
	// captureBody's word-boundary (\b/\B) checks at the slice's two edges.
	// Only meaningful when !anchored && !isTDFA (a Backtracking captureBody
	// composed behind a find wrapper): Backtracking's own pos==0/pos==len
	// checks otherwise treat the narrowed slice's edges as the true start and
	// end of the input, losing real \b context beyond the match. -1 when this
	// pattern is not in window mode.
	//
	// A global is exactly as module-scoped as the table slot it replaces — the
	// sharing semantics do not change — but the index comes from an allocator
	// rather than from address arithmetic whose zero value is a real, writable
	// table offset. That value is what an earlier shortcut left unset, and the
	// wrapper then wrote 8 bytes over table offset 0 on every groups() call:
	// standalone, that offset is the CALLER'S OWN INPUT BUFFER, corrupted in
	// place. A body reading a global its assembler never declared does not
	// validate, so the same mistake is now a load-time error.
	// PLUS ONE, for the same reason as capStartGlobalP1 above: the zero value
	// has to mean "not in window mode". Read it through winGlobal().
	winGlobalP1 int32
	// passOriginP1, plus one: the global a STREAM's groups pass finds the
	// address of position 0 in (jgPass), after the window's two.
	passOriginP1 int32

	// findFromMode records how this pattern's find function receives the
	// `from` position of an exported find call. It is
	// REQUIRED whenever the pattern contributes a find function of any shape,
	// and its zero value (ffUnset) is invalid: both assemblers panic on it
	// rather than emit a module whose find silently restarts every scan at 0.
	// That panic is the whole point — the first attempt at this task failed
	// because a missed emitter produced an infinite iteration instead of a
	// build error. Set by setFind for body-carrying shapes; set explicitly for
	// the two shapes whose find function is generated at assembleModule time
	// (lit-anchor and alt-lit-anchor).
	findFromMode findFromMode

	dataSegCount int    // number of data segments in dataBytes
	dataBytes    []byte // raw data segments (no count prefix)

	tableEnd int64

	// Literal-anchored matching fields.
	// litAnchorBackScanBody != nil means this pattern uses the literal-anchored find path:
	//   an internal backward_scan function + a lit_anchor_find function generated at
	//   assembleModule time (when the function index is known).
	litAnchorBackScanBody []byte     // size-prefixed backward_scan body; nil = no lit-anchor
	litAnchorFindLayout   *dfaLayout // LF DFA layout for the forward scan in lit_anchor_find
	litAnchorFindTable    *dfaTable  // LF DFA table for the forward scan in lit_anchor_find
	// SIMD scan tables for the literal set (stored in data segment, offsets known at compile time).
	litAnchorFirstByteOff   int32
	litAnchorFirstByteFlags [256]byte
	litAnchorFirstBytes     []byte
	litAnchorTeddyLoOff     int32
	litAnchorTeddyHiOff     int32
	litAnchorTeddyLoBytes   []byte
	litAnchorTeddyHiBytes   []byte
	litAnchorTeddyT1LoOff   int32
	litAnchorTeddyT1HiOff   int32
	litAnchorTeddyT1LoBytes []byte
	litAnchorTeddyT1HiBytes []byte
	litAnchorLitSet         [][]byte // raw literals for post-Teddy scalar verification
	// litAnchorRevL / litAnchorRevTable: the reversed-prefix DFA the backward
	// walker was built from, kept so a start-anywhere switch can rebuild the
	// walker stamping where it stopped.
	litAnchorRevL     *dfaLayout
	litAnchorRevTable *dfaTable
	// The start-anywhere find (start_anywhere.go): saFwdBody and saRevBody
	// are its two passes, laid out in slotSAFwd/slotSARev with the glue that
	// joins them (slotSAGlue) built at assembly time. startAnywhere: the glue
	// IS the pattern's find. saSwitch: today's find stays and carries the work
	// counter, and a dispatcher (slotSADispatch) fronts both — every caller of
	// the find reaches it. switchN is the counter's N for a body built at
	// assembly time (the literal-anchored ones); the general body reads its
	// layout's. backStampP1 is one PAST the global the counting
	// literal-anchored bodies' backward walkers stamp with where they
	// stopped (0 = none) — plus one because the zero value is a real index.
	startAnywhere bool
	saSwitch      bool
	saFwdBody     []byte
	saRevBody     []byte
	switchN       int32
	// switchChargeAll: the literal-anchored bodies' counter charges every
	// failed walk (switchChargesEveryWalk).
	switchChargeAll bool
	backStampP1     int32
	// saBT is what a switch hands over to when the start-anywhere find cannot
	// be built for the pattern (an empty-width assertion, or an automaton over
	// the limits): the Backtracking find, linear per call, laid out in
	// slotSABT / slotSABTFallback. Its fields are buildBTFindParts's.
	saBT *btFindParts
	// saCtx: saFwdBody/saRevBody are the context passes of a pattern with an
	// empty-width assertion, and the backward one takes (ptr, len, end), laid
	// out in slotSARevCtx.
	saCtx bool
	// saSuffix: the find is the backward pass alone, run from the end of the
	// input (findSuffix); the forward pass is built but never called.
	saSuffix bool
	// saNotes is the start-anywhere forward pass's per-search notes rows, nil
	// for none (search_notes.go).
	saNotes *notesRows
	// Non-mid-accept bulk-skip helper fields (nonMidHelperBody,
	// findBodyCallSites) were removed with the rest of that infrastructure.

	// Alternation literal-anchored matching fields.
	// altLitAnchorBranches != nil means this pattern's top-level op is
	// OpAlternate with every branch independently literal-anchored and
	// sharing the same fixed prefix length (see findAltLitAnchorPoints).
	// Mutually exclusive with litAnchorBackScanBody (OpConcat vs
	// OpAlternate top-level gates never both fire for the same pattern).
	//
	// Unlike the single-pattern case (one backward_scan + one deferred
	// lit_anchor_find), this needs N backward_scan_i + N forward_verify_i
	// functions (both fully built during compilePattern, since neither
	// calls another function by index) plus ONE deferred dispatcher built
	// at assembleModule time once all branch function indices are known
	// (same reason litAnchorFindBody is deferred today).
	altLitAnchorBranches []altLitAnchorCompiledBranch

	// Shared Teddy/first-byte frontend over the union of all branches'
	// literals — same field shape as litAnchorFirstByte*/litAnchorTeddy*
	// above, computed over the union set instead of one pattern's litSet.
	altLitAnchorFirstByteOff   int32
	altLitAnchorFirstByteFlags [256]byte
	altLitAnchorFirstBytes     []byte
	altLitAnchorTeddyLoOff     int32
	altLitAnchorTeddyHiOff     int32
	altLitAnchorTeddyLoBytes   []byte
	altLitAnchorTeddyHiBytes   []byte
	altLitAnchorTeddyT1LoOff   int32
	altLitAnchorTeddyT1HiOff   int32
	altLitAnchorTeddyT1LoBytes []byte
	altLitAnchorTeddyT1HiBytes []byte
	// findNeutralBody is a SECOND copy of the find body, emitted exactly as a
	// NEUTRAL compile would emit it, for patterns whose hinted body carries a
	// runtime escape that can judge its own hint wrong.
	//
	// The pair exists because a disabled mechanism still costs something per
	// attempt: the adaptive dense switch's gate is two instructions on every
	// attempt for the whole remainder of a call once it has tripped, which on a
	// 50 KB no-match buffer is ~40,000 attempts and was the entire margin by
	// which `prefer-no-match` cost more than neutral. A second FUNCTION has no
	// such residue — the neutral copy is the neutral body, instruction for
	// instruction — and unlike duplicating the loop inside one body it does not
	// shift any of the hardcoded branch depths the engine emits.
	//
	// Nil when the hinted body has no escape to judge, which is every neutral
	// compile and most hinted ones.
	findNeutralBody []byte

	// findTwinCallOff is the byte offset within findBody (INCLUDING its size
	// prefix) of the five-byte zero-padded LEB128 immediate on the handoff
	// call to findNeutralBody. -1 when there is no twin. Patched in
	// assembleModule, where the twin's function index is finally known.
	findTwinCallOff int

	// findTwinRoute is how a caller of the find body can make its first
	// decision for it and call findNeutralBody directly (twinRoute). nil when
	// there is no twin.
	findTwinRoute *twinRoute

	// findMarkedBody is the MARKED copy of the find body under per-search
	// notes (search_notes.go), laid out after findBody and its neutral twin.
	// findMarkedCallOff and findTwinMarkedCallOff are the handoffs to it in
	// findBody and findNeutralBody, findMarkedBackOff its handback to
	// findBody; all four are patched in the assemblers, like findTwinCallOff.
	findMarkedBody        []byte
	findMarkedCallOff     int
	findTwinMarkedCallOff int
	findMarkedBackOff     int
	// startRule is the Unicode start rule every find body of the pattern must
	// keep (find_from.go); the assemblers check each body's findFromMode
	// against it.
	startRule startRule
	// btSearch: a Backtracking body of the pattern keeps its work budget per
	// search in the caller's block (bt_search.go); btMemoBytes is the memo
	// bytes per position the stub gives a search that tripped (0: none).
	btSearch    bool
	btSearchG   uint32
	btMemoBytes int
	// notes is the pattern's per-search notes, nil for none. Its bytes per
	// position is the constant a generated stub allocates a search's notes by.
	notes *notesPlan

	// Backtracking FALLBACK bodies, one per budgeted fast body (matchBody,
	// findBody, captureBody): the memoised body a fast body tail-calls when
	// its work budget trips or its frame stack overflows (see planBT). Each is laid out
	// directly after its fast body — after findNeutralBody, for find — and
	// has the fast body's own signature. Nil when that body has no budget.
	//
	// The *FallbackCallOffs fields are the byte offsets within the FAST body
	// (INCLUDING its size prefix) of each call's five-byte placeholder
	// immediate, patched by both assemblers through appendWithBTFallback.
	// Meaningful only when the matching fallback body is non-nil.
	matchFallbackBody     []byte
	matchFallbackCallOffs []int
	findFallbackBody      []byte
	findFallbackCallOffs  []int
	// findFallbackMemoBody is an embedded build's second find fallback, which
	// keeps the search's memo in the host's memory (btFindParts.memoFallback);
	// findFallbackMemoCallOffs are its call sites in findFallbackBody.
	findFallbackMemoBody     []byte
	findFallbackMemoCallOffs []int

	// The default search state of each export that keeps state, for a
	// standalone module's callers that hand no block over
	// (default_search.go); nil for none. Set by assignDefaults.
	defFind, defGroups, defBatchFind, defBatchGroups *defaultSearch
	captureFallbackBody                              []byte
	captureFallbackCallOffs                          []int

	// altLitAnchorFindBody (the dispatcher) is NOT a field here — like
	// litAnchorFindBody, it's built at assembleModule time and appended
	// directly, since it calls branch functions by index.

	// Batch find/groups exports (multiple matches per host call, modelled on
	// the set find ABI). Set by compileAll
	// (not compilePattern) once findExport/groupsExport/namedGroupsExport are
	// known, gated on the pattern's "batch-find" hint (see hasBatchHint) —
	// independent of LikelyMode. Empty = not requested.
	//
	// batchGroupsExport's base name prefers groupsExport, falling back to
	// namedGroupsExport (same priority as config.PatternEntry.GroupsExportName)
	// — a named_groups_func-only pattern gets a batch export too, since at
	// the WASM level namedGroupsExport is always a pass-through wrapper over
	// the same captureFuncIdx (see appendNamedGroupsWrapperCodeEntry), so one
	// batch export correctly serves both consumers.
	//
	// batchGroupsExport covers both shapes: !anchored (composed find+capture,
	// buildBatchGroupsWrapperBody) and anchored (native lit-chain groups body
	// IS captureBody, buildBatchLitChainGroupsWrapperBody,
	// "Path B"); assembleModule's code-section emission branches on
	// p.anchored to pick the right wrapper builder.
	//
	// Always laid out last (see batchOffsets). Wired into both assembleModule
	// and assembleModuleWithSets for a pattern's own find/groups exports; a
	// compiledSet's own capabilities are never given a batch
	// wrapper — they already cover multi-match natively.
	batchFindExport   string
	batchGroupsExport string
}

// altLitAnchorCompiledBranch holds one alternation branch's precomputed WASM
// bodies and literal set. backScanBody and forwardVerifyBody are
// both fully built during compilePattern — unlike the dispatcher, neither
// calls another function in this module by index, so both can be built
// eagerly instead of deferred to assembleModule time.
type altLitAnchorCompiledBranch struct {
	litSet            [][]byte // this branch's own literal(s), for the scalar verify chain
	backScanBody      []byte   // size-prefixed; built by buildLitAnchorBackScanBody, reused unchanged
	forwardVerifyBody []byte   // size-prefixed; built by buildAltLitAnchorForwardVerifyBody
	// The tables both bodies were built from, kept so a start-anywhere switch
	// can rebuild them stamping where they stopped (stampAltLitAnchorBranches).
	revL     *dfaLayout
	revTable *dfaTable
	fwdL     *dfaLayout
	fwdTable *dfaTable
}

// setFind records this pattern's find body together with the way its
// exported wrapper must pass `from` to it. The two travel together because
// they have to agree: a body that reads the find-from global paired with a
// wrapper that also narrows would double-count the offset, and a body that
// ignores it paired with a wrapper that does not narrow would ignore `from`
// entirely. Every find emitter returns its own mode, so `p.setFind(emit(...))`
// forwards both in one call and a new emitter cannot compile without
// producing one.
func (p *compiledPattern) setFind(body []byte, mode findFromMode) {
	if mode == ffUnset {
		panic("compile: setFind with unset findFromMode")
	}
	p.findBody = body
	p.findFromMode = mode
}

// setCaptureBody records a capture body together with how it receives `from`,
// for the A.3 paths where that body IS the exported groups function. Same
// contract as setFind: the mode comes from the emitter, and ffUnset is a build
// failure rather than a silent scan-from-0.
func (p *compiledPattern) setCaptureBody(body []byte, mode findFromMode) {
	if mode == ffUnset {
		panic("compile: setCaptureBody with unset findFromMode")
	}
	p.captureBody = body
	p.captureFromMode = mode
}

// funcSlotKind names one function a pattern contributes to the module, in the
// order they are laid out.
type funcSlotKind uint8

const (
	slotMatch             funcSlotKind = iota
	slotAltBackScan                    // one per alternation branch
	slotAltForwardVerify               // one per alternation branch
	slotAltDispatch                    // the branch dispatcher, laid out last
	slotLitAnchorBackScan              // the lit-anchor pair's backward half
	slotLitAnchorFind                  // the lit-anchor pair's forward half
	slotFind                           // a plain find body
	slotFindNeutral                    // the neutral twin of a plain find body
	slotCapture                        // captureBody
	slotGroupsWrapper                  // the composed (find, capture) wrapper
	slotBatchFind
	slotBatchGroups
	slotFindWrapper       // the exported (ptr, len, from) find wrapper
	slotGroupsFromWrapper // the exported (ptr, len, out_ptr, from) groups wrapper
	slotPrefixMatch       // a match_prefix match_func: the find wrapper from 0 (prefixMatch)
	slotMatchFallback     // a Backtracking matchBody's fallback, right after it
	slotFindFallback      // a Backtracking findBody's fallback, after it and its twin
	slotCaptureFallback   // a Backtracking captureBody's fallback, right after it
	slotSAFwd             // the start-anywhere find's forward pass
	slotSARev             // …its backward pass
	slotSAGlue            // …and the find body joining them
	slotSADispatch        // today's find or the start-anywhere find, for a switch
	slotSARevCtx          // the context backward pass (saCtx)
	slotSABT              // a switch's Backtracking handover find (saBT)
	slotSABTFallback      // …and its memoised fallback
	slotFindMarked        // the marked copy of a plain find body, after its twin
	// An embedded build's second Backtracking find fallback, which keeps the
	// search's memo in the host's memory, right after the first.
	slotFindFallbackMemo
	slotSABTFallbackMemo
	// A streaming match_func's four exports (stream_emit.go), laid out after
	// every other slot.
	slotStreamMatchOpen
	slotStreamMatchPush
	slotStreamMatchFinish
	slotStreamMatchRebase
	// A streaming find_func's six exports (stream_find_emit.go).
	slotStreamFindOpen
	slotStreamFindDiscardable
	slotStreamFindPush
	slotStreamFindNext
	slotStreamFindFinish
	slotStreamFindRebase
	slotStreamJumpScan
	slotStreamJumpDecide
	// A streaming set find's internal functions, six per automaton
	// (stream_set_find.go): its rebase takes (a, y, apply).
	slotStreamSubOpen
	slotStreamSubDiscardable
	slotStreamSubPush
	slotStreamSubNext
	slotStreamSubFinish
	slotStreamSubRebase
)

// funcSlot is one entry of a pattern's function layout. branch is the
// alternation branch index for the two slotAlt* kinds and 0 otherwise.
type funcSlot struct {
	kind   funcSlotKind
	branch int
}

// funcLayout is THE definition of which functions a pattern contributes and in
// what order. funcCount, offsets, batchOffsets, findWrapperOffset,
// groupsFromWrapperOffsets and altLitAnchorBranchFuncIdx are all derived from
// it, and both assemblers' function sections walk it.
//
// It replaces five hand-synchronised ladders and two emission loops that each
// wrote the same sequence of `if` tests out again. They were verified to agree
// — and then the sets assembler was found missing the
// alt-lit-anchor arm entirely, which is exactly what this failure mode
// produces: a module declaring more functions than it emits, with no
// diagnostic.
func (p *compiledPattern) funcLayout() []funcSlot {
	var out []funcSlot
	add := func(k funcSlotKind) { out = append(out, funcSlot{kind: k}) }
	if p.matchBody != nil {
		add(slotMatch)
		if p.matchFallbackBody != nil {
			add(slotMatchFallback)
		}
	}
	switch {
	case p.altLitAnchorBranches != nil:
		for j := range p.altLitAnchorBranches {
			out = append(out,
				funcSlot{kind: slotAltBackScan, branch: j},
				funcSlot{kind: slotAltForwardVerify, branch: j})
		}
		add(slotAltDispatch)
	case p.litAnchorBackScanBody != nil:
		add(slotLitAnchorBackScan)
		add(slotLitAnchorFind)
	case p.findBody != nil:
		add(slotFind)
		if p.findNeutralBody != nil {
			add(slotFindNeutral)
		}
		if p.findMarkedBody != nil {
			add(slotFindMarked)
		}
		if p.findFallbackBody != nil {
			add(slotFindFallback)
			if p.findFallbackMemoBody != nil {
				add(slotFindFallbackMemo)
			}
		}
	}
	if p.saFwdBody != nil {
		add(slotSAFwd)
		if p.saCtx {
			add(slotSARevCtx)
		} else {
			add(slotSARev)
		}
		add(slotSAGlue)
	}
	if p.saBT != nil {
		add(slotSABT)
		if p.saBT.fallback != nil {
			add(slotSABTFallback)
			if p.saBT.memoFallback != nil {
				add(slotSABTFallbackMemo)
			}
		}
	}
	if p.saSwitch {
		add(slotSADispatch)
	}
	if p.captureBody != nil {
		add(slotCapture)
		if p.captureFallbackBody != nil {
			add(slotCaptureFallback)
		}
		if p.hasGroupsWrapper() {
			add(slotGroupsWrapper)
		}
	}
	if p.batchFindExport != "" {
		add(slotBatchFind)
	}
	if p.batchGroupsExport != "" {
		add(slotBatchGroups)
	}
	if p.hasFindFunc() {
		add(slotFindWrapper)
	}
	if p.hasGroupsFromWrapper() {
		add(slotGroupsFromWrapper)
	}
	if p.prefixMatch {
		add(slotPrefixMatch)
	}
	for _, k := range p.streamSlots() {
		add(k)
	}
	return out
}

// slotIndex returns the sub-index of the first slot of kind k, or -1.
// shortCaptureFuncIdx is the function index, with the pattern's functions
// starting at base, of a TDFA capture body's copy without its character
// skips (tdfaCaptureBodies) — which the groups wrapper calls itself for a
// short match — or -1 when the body has no such copy. A Backtracking capture
// body's second function is its fallback, not a copy.
func (p *compiledPattern) shortCaptureFuncIdx(base int) int {
	if !p.isTDFA || p.captureFallbackBody == nil {
		return -1
	}
	return base + p.slotIndex(slotCaptureFallback)
}

func (p *compiledPattern) slotIndex(k funcSlotKind) int {
	for i, s := range p.funcLayout() {
		if s.kind == k {
			return i
		}
	}
	return -1
}

// hasFindFunc reports whether this pattern contributes a find function in any
// of its three shapes: a plain body, the lit-anchor pair (whose find half is
// generated at assembleModule time), or the alt-lit-anchor branch dispatcher.
func (p *compiledPattern) hasFindFunc() bool {
	return p.findBody != nil || p.litAnchorBackScanBody != nil || p.altLitAnchorBranches != nil ||
		p.saFwdBody != nil
}

// findWrapperOffset returns the sub-index of the exported find wrapper — the
// (ptr, len, from) → i64 function that fronts the find body — or -1 when this
// pattern has no find function at all.
//
// The wrapper is emitted even when the find function is not exported, so that
// EVERY caller of a find body goes through it. That is what makes the
// find-from global safe to introduce: there is exactly one place that writes
// it, so a body cannot inherit a stale position from an unrelated call.
//
// Laid out last, after the batch wrappers, so adding it moved no existing
// sub-index.
func (p *compiledPattern) findWrapperOffset() int {
	return p.slotIndex(slotFindWrapper)
}

// hasGroupsFromWrapper reports whether this pattern actually emits the
// exported (ptr, len, out_ptr, from) groups wrapper.
//
// groupsExport being set is NOT enough: a pattern whose only group can never
// participate — `(?:(a){0})` — gets no captureBody, and therefore neither a
// captureOff nor a groups wrapper for the new wrapper to call. Emitting one
// anyway produced a call to function index -1, which WASM validation rejects
// as "function index out of bounds". The pre-existing export condition had
// this guard; the wrapper has to carry it too.
func (p *compiledPattern) hasGroupsFromWrapper() bool {
	return p.groupsExport != "" && p.captureBody != nil
}

// hasGroupsWrapper reports whether the pattern joins its find and its capture
// body in a wrapper: not where the capture body is the whole search, nor where
// only a stream uses it (stream_groups.go).
func (p *compiledPattern) hasGroupsWrapper() bool {
	return p.captureBody != nil && !p.anchored && (p.stream == nil || p.stream.jumpGroups == nil)
}

// groupsFromWrapperOffsets returns the sub-index of the exported
// (ptr, len, out_ptr, from) groups wrapper, or -1 when that export is absent.
// It is laid out last, after the find wrapper, so adding it moved no existing
// sub-index.
//
// It once returned a second offset for a separate named-groups wrapper. TODO
// named_groups_func was retired — both stubs always called the SAME
// export — so there is one wrapper and one offset.
func (p *compiledPattern) groupsFromWrapperOffsets() (groupsOff int) {
	return p.slotIndex(slotGroupsFromWrapper)
}

// funcCount returns the number of WASM functions this pattern contributes.
func (p *compiledPattern) funcCount() int {
	return len(p.funcLayout())
}

// batchOffsets returns the sub-indices of the optional batch wrapper
// functions, which are always laid out last (after everything offsets()
// accounts for). -1 if the corresponding export was not requested. Kept
// separate from offsets() so its widely-shared 4-return signature (used by
// both assembleModule and assembleModuleWithSets) does not need to change.
func (p *compiledPattern) batchOffsets() (batchFindOff, batchGroupsOff int) {
	return p.slotIndex(slotBatchFind), p.slotIndex(slotBatchGroups)
}

// offsets returns the sub-indices of each function within this pattern.
// backwardScanOff is the index of backward_scan (-1 if no split).
// findOff is the index of the find function (normal or lit_anchor_find, -1 if absent).
// Returns -1 for absent functions.
//
// When p.altLitAnchorBranches != nil, backwardScanOff is left -1 — there is
// no single backward-scan slot for the multi-branch case (N of them);
// altLitAnchorBranchFuncIdx addresses those individually. findOff is the
// dispatcher, laid out after all branch functions.
func (p *compiledPattern) offsets() (matchOff, backwardScanOff, findOff, captureOff, wrapperOff int) {
	matchOff = p.slotIndex(slotMatch)
	if p.prefixMatch {
		matchOff = p.slotIndex(slotPrefixMatch)
	}
	backwardScanOff = p.slotIndex(slotLitAnchorBackScan)
	captureOff = p.slotIndex(slotCapture)
	wrapperOff = p.slotIndex(slotGroupsWrapper)
	// findOff names whichever function fronts the find: the start-anywhere
	// dispatcher of a switch, the alt dispatcher, the lit-anchor forward half,
	// a plain body, or — for the start-anywhere find alone — its glue.
	findOff = -1
	for _, k := range []funcSlotKind{slotSADispatch, slotAltDispatch, slotLitAnchorFind, slotFind, slotSAGlue} {
		if i := p.slotIndex(k); i >= 0 {
			findOff = i
			break
		}
	}
	return
}

// todayFindOff is the sub-index of TODAY'S find function — findOff minus the
// start-anywhere dispatcher a switch puts in front of it — or -1.
// twinRouteFor is the route a caller of the function at calleeOff may take:
// the find body's own, when calleeOff IS the find body. A caller of a
// start-anywhere dispatcher gets none — the dispatcher is the one caller of
// today's find that may, since it consumes the twin's switch sentinel.
func (p *compiledPattern) twinRouteFor(calleeOff int) *twinRoute {
	if p.findTwinRoute == nil || calleeOff < 0 || calleeOff != p.slotIndex(slotFind) {
		return nil
	}
	if p.slotIndex(slotFindNeutral) != calleeOff+1 {
		panic("compile: the neutral twin is not laid out right after the find body it routes from")
	}
	return p.findTwinRoute
}

func (p *compiledPattern) todayFindOff() int {
	for _, k := range []funcSlotKind{slotAltDispatch, slotLitAnchorFind, slotFind} {
		if i := p.slotIndex(k); i >= 0 {
			return i
		}
	}
	return -1
}

// appendFindBodyWithTwin appends the plain-find body, patching its handoff call
// to the neutral twin and appending that twin, when one exists.
//
// findFuncIdx is the module-wide function index of the find body itself;
// funcLayout places slotFindNeutral immediately after slotFind, so the twin is
// that index plus one. The immediate was emitted as five zero-padded LEB128
// bytes (twinCallImmWidth), so overwriting it in place moves nothing.
//
// BOTH assemblers call this. The twin was added to funcLayout and to the
// single-pattern assembler alone, so a module combining any set with a
// prefer-no-match find that emits an adaptive-Shufti twin panicked in the
// function section — and, past that, would have declared one more function than
// it emitted with the handoff still pointing at function 0. Sharing the
// emission is what keeps the two sides of that layout from drifting again.
func (p *compiledPattern) appendFindBodyWithTwin(cs []byte, findFuncIdx int) []byte {
	if p.findFallbackBody != nil {
		// Nothing emits both today: a twin or a marked copy comes from the DFA
		// find path, a fallback from the Backtracking one. Refuse rather than
		// guess an order the fallback's index would silently depend on.
		if p.findNeutralBody != nil {
			panic("compile: a find body with both a neutral twin and a Backtracking fallback")
		}
		if p.findMarkedBody != nil {
			panic("compile: a find body with both a marked copy and a Backtracking fallback")
		}
		// funcLayout places slotFindFallback directly after slotFind, and
		// slotFindFallbackMemo after that.
		return appendBTFindParts(cs, p.findBody, btFindParts{fallback: p.findFallbackBody, callOffs: p.findFallbackCallOffs,
			memoFallback: p.findFallbackMemoBody, memoCallOffs: p.findFallbackMemoCallOffs}, findFuncIdx)
	}
	if p.findNeutralBody == nil && p.findMarkedBody == nil {
		return append(cs, p.findBody...)
	}
	// funcLayout: slotFind, then slotFindNeutral, then slotFindMarked.
	twinIdx, markedIdx := findFuncIdx+1, findFuncIdx+1
	if p.findNeutralBody != nil {
		markedIdx++
	}
	patch := func(body []byte, off, target int, what string) []byte {
		if off < 0 || off+twinCallImmWidth > len(body) {
			panic("compile: find " + what + " patch offset outside the body")
		}
		copy(body[off:off+twinCallImmWidth],
			utils.AppendPaddedULEB128(nil, uint32(target), twinCallImmWidth))
		return body
	}
	body := append([]byte(nil), p.findBody...)
	if p.findNeutralBody != nil {
		body = patch(body, p.findTwinCallOff, twinIdx, "twin handoff")
	}
	if p.findMarkedBody != nil {
		body = patch(body, p.findMarkedCallOff, markedIdx, "marked-copy handoff")
	}
	cs = append(cs, body...)
	if p.findNeutralBody != nil {
		twin := p.findNeutralBody
		if p.findMarkedBody != nil {
			twin = patch(append([]byte(nil), twin...), p.findTwinMarkedCallOff, markedIdx, "twin's marked-copy handoff")
		}
		cs = append(cs, twin...)
	}
	if p.findMarkedBody != nil {
		cs = append(cs, patch(append([]byte(nil), p.findMarkedBody...), p.findMarkedBackOff, findFuncIdx, "marked-copy handback")...)
	}
	return cs
}

// appendWithBTFallback appends a Backtracking fast body and, when it has one,
// the fallback it tail-calls, pointing that call at fallbackFuncIdx. BOTH
// assemblers call it for the match, find and capture bodies, which is what
// keeps the patch from being written into one assembler and forgotten in the
// other — the drift funcLayout's comment records. fallback == nil appends the
// fast body unchanged.
func appendWithBTFallback(cs, fast, fallback []byte, callOffs []int, fallbackFuncIdx int) []byte {
	if fallback == nil {
		return append(cs, fast...)
	}
	cs = append(cs, patchBTFallbackCall(fast, callOffs, fallbackFuncIdx)...)
	return append(cs, fallback...)
}

// btFindParts is a no-capture Backtracking find laid out above some address:
// its body (the ordinary one, or the bare tail call to the fallback), the
// memoised fallback, the call sites to patch with the fallback's index, and the
// tables and frame stack placed for them.
type btFindParts struct {
	fast, fallback []byte
	callOffs       []int
	// memoFallback is an EMBEDDED build's second fallback, laid out right
	// after the first, which hands it a call whose search has a usable memo
	// (memoCallOffs, in the first fallback): the memo is in the host's
	// memory, the first fallback's region in the table memory, and a memory
	// index is an immediate. nil in every other build.
	memoFallback []byte
	memoCallOffs []int
	mode         findFromMode
	data         []byte
	segs         int
	end          int64
	// search: the bodies keep the budget per search in the caller's block
	// (bt_search.go); memoBytes is the memo bytes per text position the stub
	// gives a search that tripped, 0 when the fallback keeps this call's.
	search    bool
	searchG   uint32
	memoBytes int
	// report describes the bodies' run-time scratch (report.go).
	report btBodyReport
}

// buildBTFindParts builds the Backtracking find for pattern at cur: the find a
// pattern whose DFA is too large gets, and what a start-anywhere switch hands
// over to when the start-anywhere find cannot be built. table is the
// pattern's (large) find DFA when one was built, for its literal prefix; nil
// otherwise. Its frame stack is not laid out here: the ordinary body places a
// growing one at call time through the scratch globals (btGrowth), and a set's
// split member hands those globals the set's drive (CompileOptions.btDrive).
func buildBTFindParts(pattern resolvedPattern, table *dfaTable, mandLit *mandatoryLit, cur int64, o *CompileOptions) (btFindParts, error) {
	var parts btFindParts
	btProg := compileBTProg(pattern)
	if !btProg.lim.btFits(len(btProg.prog.Inst)) {
		return parts, newBTTooLarge("find", len(btProg.prog.Inst), "", btProg.lim)
	}
	bt := newBacktrack(btProg)
	bt.numGroups = 0
	bt.startRule = startRuleFor(pattern)
	// Choose scan strategy (in priority order):
	//   1. Multi-byte literal prefix from the (large) LF DFA — no data tables, pure SIMD.
	//   2. Mandatory interior literal via two-level outer loop.
	//   3. First-byte SIMD/Teddy tables from NFA (fallback).
	var btScanParams prefixScanParams
	var btScanDataBytes []byte
	var btScanSegCnt int
	var btMandLit *mandatoryLit
	// table is nil only in the rare dfaStateLimitExceeded backstop
	// case (construction itself was too expensive to finish, not
	// just "too many states to use as the primary engine") — no
	// prefix optimisation is available then, falls through to
	// btMandLit/nfaFirstBytes below.
	var btPrefix []byte
	if table != nil {
		btPrefix = computePrefix(table)
		if len(btPrefix) > maxBTFallbackPrefixLen {
			btPrefix = btPrefix[:maxBTFallbackPrefixLen]
		}
	}
	if len(btPrefix) >= 2 {
		// Multi-byte prefix: use SIMD prefix scan; no memory tables needed.
		btScanParams = prefixScanParams{
			Prefix:   btPrefix,
			UTF8Text: pattern.unicode(),
			// The layout is buildBTFindBody's, and comes from the
			// allocation that decides it — not from five indices
			// written out here, in a different file.
			Locals:        btScanLocalsOnly(),
			EngineDepth:   2,
			LikelyNoMatch: o.LikelyMode == LikelyNoMatch,
		}
	} else if mandLit != nil {
		// Mandatory interior literal: two-level outer loop; no first-byte tables needed.
		btMandLit = mandLit
	} else {
		// Fallback: first-byte SIMD/Teddy tables from NFA.
		btFirstBytes, btFirstByteFlags, btAllBytes := nfaFirstBytes(btProg.prog)
		btScanParams, btScanDataBytes, btScanSegCnt = buildBTScanTables(btFirstBytes, btFirstByteFlags, btAllBytes, cur)
		btScanParams.TableMemIdx = o.tableMemIdx
		btScanParams.LikelyNoMatch = o.LikelyMode == LikelyNoMatch
	}
	btScanParams.Report = o.report()
	parts.data, parts.segs = btScanDataBytes, btScanSegCnt
	// Nothing is reserved above the scan tables: the ordinary body's frame
	// stack grows at call time, and the fallback's region is sized then too.
	btBase := cur + int64(len(btScanDataBytes))
	plan := planBT(bt, o.BTWorkBudget)
	parts.report = newBTBodyReport("find", nil, bt, plan, btNoCaptureFrameSize, int(btStackStart(o.BTStackStart, btNoCaptureFrameSize)))
	o.report().btBody(parts.report)
	bt.search = btSearchFor(o)
	var fallbackMode findFromMode
	if plan.fallback {
		scratch := o.btScratch()
		if o.tableMemIdx != 0 && bt.search != nil {
			// Embedded: the per-call body, and the one that keeps the
			// search's memo in the host's memory (btScratch.memoInInput).
			memo := scratch
			memo.memoInInput = true
			parts.memoFallback, _, _ = appendBTFindCodeEntry(nil, bt, btScanParams, btNoCaptureFrameSize, btMandLit, o.tableMemIdx, 0, false, &memo, nil)
			scratch.searchTwin = true
		}
		parts.fallback, fallbackMode, parts.memoCallOffs = appendBTFindCodeEntry(nil, bt, btScanParams, btNoCaptureFrameSize, btMandLit, o.tableMemIdx, 0, false, &scratch, nil)
		if parts.memoFallback == nil {
			parts.memoCallOffs = nil
		}
	}
	if plan.force {
		// The stub forwards (ptr, len) and never reads `from`; the
		// fallback it calls does, so the stub reports the fallback's mode.
		//
		// With a search, the stub marks it tripped first: a program with a
		// zero-width cycle runs its fallback alone, so nothing else would ever
		// trip it, and the stub would never hand the fallback the memo it
		// keeps for the search — each call would walk the rest of the input
		// again (`(0*\b|)*0` over 0×4096: 359 K fuel/byte, 820 with the memo).
		// A program that matches only at 0 makes one attempt per search, so
		// a memo kept across its calls would buy nothing: it is not tripped.
		var stub []byte
		stubSearch := bt.search
		if btStartAnchored(bt.prog) {
			stubSearch = nil
		}
		stub, parts.callOffs = btTailCallBodySearch(2, stubSearch)
		parts.fast, parts.mode = stub, fallbackMode
	} else {
		growth := &btGrowth{scratch: o.btScratch(), start: btStackStart(o.BTStackStart, btNoCaptureFrameSize)}
		fast, mode, offs := appendBTFindCodeEntry(nil, bt, btScanParams, btNoCaptureFrameSize, btMandLit, o.tableMemIdx, plan.k, plan.fallback, nil, growth)
		if plan.fallback && mode != fallbackMode {
			panic("compile: a Backtracking find body and its fallback read `from` differently")
		}
		parts.fast, parts.mode = fast, mode
		parts.callOffs = offs
	}
	parts.end = btBase
	// A program with no budget and no fallback reads no block (planBT: no
	// Alt), so its callers hand it none.
	if bt.search != nil && (plan.k > 0 || plan.fallback) {
		parts.search, parts.searchG = true, bt.search.g
		// Every output kind: an embedded build keeps it through its second
		// fallback.
		parts.memoBytes = btMemoBytes(bt)
	}
	return parts, nil
}

// funcs is how many functions the parts lay out: the find body, its fallback
// and an embedded build's memo fallback.
func (parts btFindParts) funcs() int {
	n := 1
	if parts.fallback != nil {
		n++
	}
	if parts.memoFallback != nil {
		n++
	}
	return n
}

// appendBTFindParts appends the parts' functions, the find body at fastIdx and
// each fallback right after it, with every call patched.
func appendBTFindParts(cs []byte, fast []byte, parts btFindParts, fastIdx int) []byte {
	if parts.memoFallback == nil {
		return appendWithBTFallback(cs, fast, parts.fallback, parts.callOffs, fastIdx+1)
	}
	cs = append(cs, patchBTFallbackCall(fast, parts.callOffs, fastIdx+1)...)
	cs = append(cs, patchBTFallbackCall(parts.fallback, parts.memoCallOffs, fastIdx+2)...)
	return append(cs, parts.memoFallback...)
}

// btFindBuildable reports whether Backtracking can take pattern's find at all:
// its program fits max_bt_instructions. Nothing else is sized at compile
// time — the find's frame stack grows at call time.
func btFindBuildable(pattern resolvedPattern) bool {
	p := compileBTProg(pattern)
	return p.lim.btFits(len(p.prog.Inst))
}

// appendMatchBodies appends matchBody and its fallback, if any; matchFuncIdx is
// matchBody's own index, and funcLayout puts the fallback right after it.
func (p *compiledPattern) appendMatchBodies(cs []byte, matchFuncIdx int) []byte {
	return appendWithBTFallback(cs, p.matchBody, p.matchFallbackBody, p.matchFallbackCallOffs, matchFuncIdx+1)
}

// appendCaptureBodies appends captureBody and its fallback, if any;
// captureFuncIdx is captureBody's own index, and funcLayout puts the fallback
// right after it.
func (p *compiledPattern) appendCaptureBodies(cs []byte, captureFuncIdx int) []byte {
	return appendWithBTFallback(cs, p.captureBody, p.captureFallbackBody, p.captureFallbackCallOffs, captureFuncIdx+1)
}

// altLitAnchorBranchFuncIdx returns the (local, pattern-relative) function
// indices of branch i's backward_scan and forward_verify functions — the
// offset to add to baseIdx[patternIndex] in assembleModule. Layout: after
// an optional matchBody slot, branches are laid out as
// [backward_scan_0, forward_verify_0, backward_scan_1, forward_verify_1, ...],
// dispatcher last (see offsets() above).
func (p *compiledPattern) altLitAnchorBranchFuncIdx(i int) (backOff, fwdOff int) {
	backOff, fwdOff = -1, -1
	for idx, slot := range p.funcLayout() {
		if slot.branch != i {
			continue
		}
		switch slot.kind {
		case slotAltBackScan:
			backOff = idx
		case slotAltForwardVerify:
			fwdOff = idx
		}
	}
	return
}

// patchPaddedLEB128CallSites and nonMidHelperOff were removed along with
// the rest of the non-mid bulk-skip helper infrastructure.

// stripSegCount strips the LEB128 count prefix from a data section payload,
// returning the raw segment bytes and the count.
//
// data is always a buffer this compiler produced microseconds earlier
// (dfaDataSegments → appendDataSegment), never anything a user supplied, so a
// decode failure is an internal invariant violation rather than bad input —
// same class as emitSetMatchFnAnchored's fallback-bucket panic in set_emit.go.
// Threading an error out instead would have to pass through six callers that
// have no error return (assembleModule, CompileSet, genSuffixWASM,
// planLenAltLayout, …), converting a compiler bug into a silent nil result.
func stripSegCount(data []byte) ([]byte, int) {
	if len(data) == 0 {
		return nil, 0
	}
	count, n, err := utils.DecodeULEB128(data)
	if err != nil {
		panic(fmt.Sprintf("stripSegCount: malformed segment count in self-emitted data section: %v — invariant violation", err))
	}
	return data[n:], int(count)
}

// extractGroupNames returns the capture group names (1-indexed) from a parsed regexp.
// groupNames[i] is the name of group i+1; empty string if unnamed.
func extractGroupNames(re *syntax.Regexp) []string {
	var names []string
	var walk func(*syntax.Regexp)
	walk = func(r *syntax.Regexp) {
		if r.Op == syntax.OpCapture {
			names = append(names, r.Name)
		}
		for _, sub := range r.Sub {
			walk(sub)
		}
	}
	walk(re)
	return names
}

// capStartGlobal is the ABSOLUTE-SLOT channel's module global index, or -1
// when this pattern has none — the spelling every emitter takes. The field
// behind it is stored plus one so that "none" is the Go zero value and cannot
// be reached by forgetting to initialise it; see capStartGlobalP1.
func (p *compiledPattern) capStartGlobal() int32 { return p.capStartGlobalP1 - 1 }

// winGlobal is the first of the window pair's two module globals, or -1 when
// this pattern is not in window mode. Same encoding, same reason.
func (p *compiledPattern) winGlobal() int32 { return p.winGlobalP1 - 1 }

// compilePattern compiles one PatternEntry into an intermediate compiledPattern.
// It does not build the final WASM module; call assembleModule for that.
// forceGroupsEngine overrides engine selection for the capture path (0 = auto).
//
// The body is compilePatternBody; this wrapper exists to attach the facts that
// belong to EVERY compiled pattern regardless of which emitter produced it.
// The body reaches its several returns through as many parse branches, so a
// fact stated at each of them is a fact that will be forgotten at the next one
// added — and stating it at a CALLER is worse still, which is how minLen came
// to exist on the compileAll path and not on CompileFile's.
func compilePattern(re config.PatternEntry, tableBase int64, forceGroupsEngine EngineType, buildOpts CompileOptions) (*compiledPattern, error) {
	var rp resolvedPattern
	// The body opens the pattern's verbose scope; it is closed here, after
	// the facts below are recorded in it.
	defer buildOpts.report().End()
	// One word table for all of the pattern's layouts, reserved where no
	// layout lives — below them all — and emitted after the body, so a layout
	// the body builds and then discards (the switch's start-anywhere trial
	// truncates the pattern's data back to a mark) can neither own it nor
	// take its data along.
	buildOpts.skipFlag = new(bool)
	firstTable := tableBase
	var wt *patternWordTable
	if (re.FindFunc != "" || re.GroupsFunc != "") && patternHasWordBoundary(re.Regexp) {
		wt = &patternWordTable{off: int32(tableBase)} //nolint:gosec // a table address
		buildOpts.wordTable = wt
		tableBase += 256
	}
	// A streaming export gets its stream exports and no whole-input export
	// (stream_emit.go). find_func's stream runs the whole-input find, which
	// compiles as always and is not exported (addStreamJump); so does a
	// groups_func whose groups are filled behind the find (addStreamGroups).
	// The rest of the entry compiles as before.
	body := re
	streamMatch := re.Streaming.On && re.MatchFunc != ""
	streamFind := re.StreamsFind()
	streamGroups := re.StreamsGroups()
	if streamMatch {
		body.MatchFunc = ""
	}
	if streamGroups {
		buildOpts.streamGroups = &streamGroupsPlan{entry: re}
	}
	p, err := compilePatternBody(body, tableBase, forceGroupsEngine, buildOpts, &rp)
	if err == nil && p != nil && streamMatch {
		err = p.addStreamMatch(re, rp, buildOpts.report())
	}
	if err == nil && p != nil && streamFind {
		err = p.addStreamJump(re, rp, buildOpts.report())
	}
	if err == nil && p != nil && streamGroups {
		err = p.addStreamGroups(re, rp, buildOpts.streamGroups, buildOpts.report())
	}
	if tl := (*btTooLarge)(nil); body.FindFunc == "" && errors.As(err, &tl) {
		tl.asGroupsSearch()
	}
	if err == nil && p != nil && wt != nil && wt.used {
		p.dataBytes = append(p.dataBytes, appendDroppableDataSegment(nil, wt.off, wordCharTableBytes[:])...)
		p.dataSegCount++
	}
	if rep := buildOpts.report(); rep != nil && !rep.HasEngine() && !rep.hasReason() {
		// Nothing recorded an engine or a refusal. A specialised body (the
		// literal-chain family and its kin) never builds a general DFA; a
		// failed compile may have stopped before recording one. Say which of
		// the three this is rather than guess.
		switch {
		case err != nil:
			rep.Reason("failed — " + err.Error())
		case body.MatchFunc != "" || body.FindFunc != "" || body.GroupsFunc != "":
			rep.Reason("specialised body — no general engine (literal-chain family)")
		case streamMatch || streamFind || streamGroups:
			rep.Reason("streaming only — no whole-input export")
		default:
			rep.Reason("none — set member only, or declares no *_func")
		}
	}
	if err != nil || p == nil {
		return p, err
	}
	p.label = re.DisplayName()
	p.startRule = startRuleFor(rp)
	if body.GroupsFunc != "" {
		p.declGroups = declaredGroups(re.Regexp)
	}
	// What a search keeps in the caller's block, and the tables the pattern
	// takes, for the report (its Backtracking bodies are recorded where they
	// are built).
	buildOpts.report().searchSize(SearchSize{NotesBytes: int(p.notes.bytesPerPos()), BTBudget: p.btSearch, BTMemoBytes: p.btMemoBytes})
	buildOpts.report().tableRange(firstTable, p.tableEnd)
	buildOpts.report().outputs(p.outGroups(), hasBatchHint(re.Hints))
	p.report, p.reportIdx = buildOpts.report(), buildOpts.report().openIndex()
	if rep := buildOpts.report(); rep != nil && rep.cur != nil && rep.cur.Find == "" &&
		(body.FindFunc != "" || body.GroupsFunc != "" && !p.oneRead) {
		// Every find the classifier, the Backtracking find and the literal
		// alternation do not name is a literal-chain body.
		rep.findKind(findKindSpecialised, "a literal-chain body: one pass over the literal's hits")
	}
	// minLen: the shortest string this pattern can match, which the exported
	// find wrapper turns into a one-test early exit.
	//
	// It is measured in the mode the body resolved, and handed back here, so
	// the two cannot disagree — an over-estimate REFUSES an input that
	// matches.
	if t, perr := rp.parse(); perr == nil {
		if n, _ := t.minMaxLen(); n > 0 {
			p.minLen = int32(n)
		}
	}
	return p, nil
}

// declaredGroups is the group count generate's stubs use for regexp: its
// MaxCap + 1 as written, before Simplify. 0 when it does not parse (the
// compile has refused it already).
func declaredGroups(regexp string) int {
	re, err := syntax.Parse(regexp, syntax.Perl)
	if err != nil {
		return 0
	}
	return re.MaxCap() + 1
}

// outGroups is the groups a pattern's exported groups wrappers write: every
// group the stubs count, those Simplify removed included (as -1).
func (p *compiledPattern) outGroups() int {
	return max(p.numGroups, p.declGroups)
}

// emitRemovedGroupSlots stores -1 in both slots of every group from numGroups
// to outGroups — the ones Simplify removed, which no capture body writes — at
// local base + off0 + 8 × group. Nothing for a pattern that lost none, so its
// wrappers are byte-identical to what they were.
func emitRemovedGroupSlots(b []byte, base byte, off0 uint32, numGroups, outGroups int) []byte {
	for g := numGroups; g < outGroups; g++ {
		b = append(b, 0x20, base, 0x42, 0x7F, 0x37, 0x02) // local.get base; i64.const -1; i64.store align=4
		b = utils.AppendULEB128(b, off0+uint32(8*g))      //nolint:gosec // a slot offset
	}
	return b
}

// compilePatternBody is compilePattern's body. It stores the pattern it
// resolved in *resolved — the form its bodies are built from, after
// collapseZeroWidthRepeats, which changes no length — for the facts
// compilePattern attaches.
func compilePatternBody(re config.PatternEntry, tableBase int64, forceGroupsEngine EngineType, buildOpts CompileOptions, resolved *resolvedPattern) (*compiledPattern, error) {
	// The mode is a property of the PATTERN, so it is adopted here rather than
	// being expected in the build-wide options every caller would have to
	// thread.
	buildOpts.ByteMode = buildOpts.ByteMode || re.IsByteMode()
	// Opens the verbose scope every decision below records into, which
	// compilePattern closes. Nil-safe, and End is idempotent. Opened before
	// the mode is resolved, so that a pattern refused for its mode is reported
	// with it.
	label := re.Name
	if re.Label != "" {
		label = re.Label
	}
	buildOpts.report().Begin(label, re.Written())
	buildOpts.report().setExports(re)
	if re.Expanded != nil {
		buildOpts.report().Expanded(re.Regexp)
	}
	// The pattern's mode is decided here, once: every tree and program built
	// for it below comes from rp, and buildOpts.Unicode records it for the
	// options derived from buildOpts.
	rp, err := resolvePattern(re.Regexp, re.Unicode, &buildOpts)
	if err != nil {
		buildOpts.report().Reason("refused — " + err.Error())
		return nil, err
	}
	*resolved = rp
	buildOpts.report().Mode(rp.modeName())
	buildOpts.Unicode = rp.unicode()
	// Rejected BEFORE any fast path. compile() carries the same gate, but half
	// of this function's bodies (the lit-chain family, lit-anchor, the
	// alternation shapes) never reach it — so gating only there would let a
	// pattern's acceptability depend on which emitter it happened to qualify
	// for. Byte mode only: a Unicode-mode pattern names its runes legally.
	if !rp.unicode() {
		if parsed, perr := rp.parse(); perr == nil {
			if prog, cerr := compileProg(parsed); cerr == nil {
				if bad := unsupportedRuneIn(re.Regexp, prog.prog, buildOpts.ByteMode); bad >= 0 {
					err := pieceWithRune(re.Expanded, buildOpts.ByteMode, bad, unsupportedRuneError(bad))
					buildOpts.report().Reason("refused — " + err.Error())
					return nil, err
				}
			}
		}
	}
	// Every body below parses re.Regexp for itself, so the rewrite is applied
	// to the string, once, before any of them sees it. The verbose scope above
	// keeps the pattern as the user wrote it.
	rp = collapseZeroWidthRepeats(rp)
	*resolved = rp // no length or emptiness changed: compilePattern's facts hold
	re.Regexp = rp.src
	needMatch := re.MatchFunc != ""
	needFind := re.FindFunc != ""
	needGroups := re.CaptureStubsRequested()

	if !needMatch && !needFind && !needGroups {
		return &compiledPattern{tableEnd: tableBase}, nil
	}
	// Checked on the program compiled here rather than through the config's
	// own parse, so the refusal answers for exactly what would be built.
	if needGroups {
		if t, err := rp.parse(); err == nil {
			if mp, _ := compileProg(t); mp.prog.NumCap <= 2 {
				return nil, fmt.Errorf("groups_func %q: %w", re.GroupsFunc, ErrNoCaptureGroup)
			}
		}
	}

	// Per-pattern hints (from YAML `hints:`) override whatever the caller
	// passed in buildOpts.LikelyMode, so the precedence resolves to
	// pattern > caller's default.
	if mode, set := parseHints(re.Hints); set {
		buildOpts.LikelyMode = mode
	}
	// The RESOLVED mode, after the pattern's own hints have overridden the
	// caller's default — which is the precedence a user cannot otherwise see.
	if buildOpts.LikelyMode != LikelyNeutral {
		buildOpts.report().Note("LikelyMode " + buildOpts.LikelyMode.String())
	}
	// `anchor_literal:` — the literal the find scans for (anchorHint). Only a
	// find or groups export scans; a match-only entry carries it for a set,
	// which reads it from the entry itself (analyzeSetMember). The extractors
	// record their verdicts, and the note is written once every body is
	// decided, which is when this function returns.
	var hint *anchorHint
	if needFind || needGroups {
		hint = newAnchorHint(re.AnchorLiteral, rp.unicode())
	}
	if hint != nil {
		defer func() { buildOpts.report().Note(hint.note()) }()
	}

	if !needGroups {
		return compileWithoutGroups(re, rp, tableBase, forceGroupsEngine, buildOpts, hint)
	}
	return compilePatternBodies(re, rp, tableBase, forceGroupsEngine, buildOpts, hint)
}

// compileWithoutGroups builds the bodies of an entry with no groups_func: a
// find over a literal alternation walks an Aho-Corasick automaton of its
// literals (lit_alt_ac.go).
func compileWithoutGroups(re config.PatternEntry, rp resolvedPattern, tableBase int64,
	forceGroupsEngine EngineType, buildOpts CompileOptions, hint *anchorHint) (*compiledPattern, error) {
	if re.FindFunc != "" {
		if a := analyseLitAltAC(rp, re.AnchorLiteral, litAltACBudget); a != nil {
			return compileLitAltACFind(re, rp, a, tableBase, forceGroupsEngine, buildOpts)
		}
	}
	return compilePatternBodies(re, rp, tableBase, forceGroupsEngine, buildOpts, hint)
}

// litAltACBudget is the literal alternation's automaton budget: the set
// literal frontend's default (CompileSetOptions.acBudgetBytes).
const litAltACBudget = 512 * 1024

// compilePatternBodies builds an entry's bodies once compilePatternBody has
// settled its mode, hints and anchor hint.
func compilePatternBodies(re config.PatternEntry, rp resolvedPattern, tableBase int64,
	forceGroupsEngine EngineType, buildOpts CompileOptions, hint *anchorHint) (*compiledPattern, error) {
	needMatch := re.MatchFunc != ""
	needGroups := re.CaptureStubsRequested()
	// A groups stream searches with the find, whatever its capture body can do
	// on its own.
	needFind := re.FindFunc != "" || needGroups && buildOpts.streamGroups != nil

	// Counted-chain SIMD verifier, default-on for every
	// LikelyMode (promoted 2026-07-10 after a clean broad sweep).
	// Replaces the DFA match/find bodies
	// entirely when the pattern matches the strict <literal><charclass>{N,N}
	// shape or a strict alternation of such branches.

	// Capture path (groups_func / named_groups_func): if the pattern is a
	// lit-chain shape with compile-time-resolvable capture offsets, emit a
	// lit-chain findBody alongside an anchored lit-chain captureBody and let
	// the standard groups wrapper compose them. The wrapper handles the
	// scan-to-find-extent → fill-captures pipeline and adjusts slot positions
	// by the match start.
	if needGroups {
		// Lit-chain range: single pattern with captures (greedy).
		if lcp, lcc, ok := analyseLitChainGroupsRange(re.Regexp); ok {
			lcp.report = buildOpts.report()
			p := &compiledPattern{
				tableEnd:  tableBase,
				numGroups: lcc.numGroups,
				anchored:  true,
			}
			p.groupsExport = re.GroupsFunc
			if needFind {
				p.findExport = re.FindFunc
				p.setFind(appendLitChainRangeFindCodeEntry(nil, lcp, buildOpts.tableMemIdx))
			}
			if needMatch {
				p.matchExport = re.MatchFunc
				p.matchBody = appendLitChainRangeMatchCodeEntry(nil, lcp)
			}
			p.setCaptureBody(appendLitChainRangeFindGroupsCodeEntry(nil, lcp, lcc, buildOpts.tableMemIdx))
			parsed, perr := syntax.Parse(re.Regexp, syntax.Perl)
			if perr == nil {
				p.groupNames = extractGroupNames(parsed)
			}
			return p, nil
		}
		if lcp, lcc, ok := analyseLitChainGroups(re.Regexp); ok {
			lcp.report = buildOpts.report()
			p := &compiledPattern{
				tableEnd:  tableBase,
				numGroups: lcc.numGroups,
				anchored:  true, // captureBody IS the exported groups function (native A.3 path)
			}
			p.groupsExport = re.GroupsFunc
			if needMatch {
				p.matchExport = re.MatchFunc
				p.matchBody = appendLitChainMatchCodeEntry(nil, lcp)
			}
			if needFind {
				p.findExport = re.FindFunc
				p.setFind(appendLitChainFindCodeEntry(nil, lcp, buildOpts.tableMemIdx))
			}
			// Native find-with-captures body — replaces the find+capture wrapper
			// composition. Single SIMD pass with inline slot writes.
			p.setCaptureBody(appendLitChainFindGroupsCodeEntry(nil, lcp, lcc, buildOpts.tableMemIdx))
			parsed, err := syntax.Parse(re.Regexp, syntax.Perl)
			if err == nil {
				p.groupNames = extractGroupNames(parsed)
			}
			return p, nil
		}
		if altp, branchCaps, ok := analyseLitChainAltGroups(re.Regexp); ok {
			altp.report = buildOpts.report()
			if needMatch {
				// Anchored alt match for the capture path is not specialised
				// here. Fall through to the standard pipeline.
			} else {
				p := &compiledPattern{
					tableEnd:  tableBase,
					numGroups: branchCaps[0].numGroups,
					anchored:  true, // captureBody IS the exported groups function (native A.3 path)
				}
				p.groupsExport = re.GroupsFunc
				layout := planLitChainAltLayout(altp, tableBase)
				dataBytes, segCount := buildLitChainAltDataSegments(altp, layout)
				if needFind {
					p.findExport = re.FindFunc
					findBodyInner, ffMode := buildLitChainAltFindBody(altp, layout, buildOpts.tableMemIdx)
					var findBody []byte
					findBody = utils.AppendULEB128(findBody, uint32(len(findBodyInner)))
					findBody = append(findBody, findBodyInner...)
					p.setFind(findBody, ffMode)
				}
				p.dataBytes = dataBytes
				p.dataSegCount = segCount
				p.tableEnd = layout.tableEnd
				// Native single-function alt find-with-captures.
				p.setCaptureBody(appendLitChainAltFindGroupsCodeEntry(nil, altp, branchCaps, layout, buildOpts.tableMemIdx))
				parsed, err := syntax.Parse(re.Regexp, syntax.Perl)
				if err == nil {
					p.groupNames = extractGroupNames(parsed)
				}
				return p, nil
			}
		}

		if buildOpts.groupsPass == 0 {
			p, pass, err := planWholeGroups(re, rp, tableBase, forceGroupsEngine, buildOpts, hint)
			if p != nil || err != nil {
				return p, err
			}
			buildOpts.groupsPass = pass
		}

		// Lenient alternation with captures. Composes the lit-chain
		// lenient-alt findBody (fast Teddy + per-branch verify) with the
		// standard TDFA captureBody via the groups wrapper. Win: replace
		// TDFA's find phase (linear DFA scan) with the Teddy frontend; keep
		// TDFA-correct capture semantics for DFA branches.
		if !needMatch && buildOpts.groupsPass == 0 {
			if lenAltp, ok := analyseLitChainAltLenient(rp, true); ok && lenientAltLinear(rp, buildOpts) {
				lenAltp.report = buildOpts.report()
				pt, perr := rp.parse()
				parsed := pt.re
				if perr == nil && parsed.MaxCap() > 0 {
					prog, cerr := compileProg(pt)
					if cerr == nil && !prog.refusedByByteGate() {
						// Go through the selector rather than calling newTDFA
						// directly. newTDFA happily builds a table for patterns
						// TDFA cannot express correctly — non-greedy
						// quantifiers, line/text anchors, word boundaries,
						// ambiguous greedy alternations — and its bool result
						// only reports the state-count ceiling, not eligibility.
						// selectBestEngineWithTDFA applies all four gates plus
						// both limits and hands back the very table it built, so
						// an ineligible pattern falls through to the standard
						// pipeline (which routes it to Backtracking) instead of
						// silently getting a wrong TDFA capture body here.
						// A past regression: `(0$|a0??)` reached this
						// path with hasLineAnchors(prog) == true and returned
						// no match from groups() where find() was correct.
						selEng, tt := selectBestEngineWithTDFA(prog, &buildOpts)
						if selEng == EngineTDFA && tt != nil {
							plainTT := tt
							tt = tdfaWithCharLoops(tt, prog, buildOpts.LikelyMode)
							p := &compiledPattern{
								tableEnd:  tableBase,
								numGroups: tt.numGroups,
								isTDFA:    true,
							}
							p.groupsExport = re.GroupsFunc
							p.groupNames = extractGroupNames(parsed)

							// Lenient-alt data + find body.
							lenLayout := planLenAltLayout(lenAltp, tableBase, true, buildOpts.wordTable)
							pointLenAltSkipsAt(lenAltp, buildOpts.skipFlag)
							lenData, lenSeg := buildLenAltDataSegments(lenAltp, lenLayout)
							if needFind {
								p.findExport = re.FindFunc
							}
							findBodyInner, ffMode := buildLitChainAltLenientFindBody(lenAltp, lenLayout, buildOpts.tableMemIdx)
							var findBody []byte
							findBody = utils.AppendULEB128(findBody, uint32(len(findBodyInner)))
							findBody = append(findBody, findBodyInner...)
							p.setFind(findBody, ffMode)
							p.dataBytes = lenData
							p.dataSegCount = lenSeg

							// TDFA capture body placed after lenient-alt tables.
							tdfaBase := utils.PageAlign(lenLayout.tableEnd)
							tdfaLayout := buildDFALayout(dfaLayoutParams{
								skipFlag:             buildOpts.skipFlag,
								t:                    tt.dfaTable,
								tableBase:            tdfaBase,
								needFind:             false,
								leftmostFirst:        true,
								compiledDFAThreshold: resolveCompiledDFAThreshold(&buildOpts),
								useAcceptSideTable:   true,
								lmBareShufti:         false,
								lmNonMidShufti:       false,
								lmWideShufti:         false,
							})
							p.captureBody, p.captureFallbackBody, p.captureFallbackCallOffs = tdfaCaptureBodies(tt, plainTT, tdfaLayout, buildOpts.tableMemIdx, false, -1)
							rawTDFA, cntTDFA := stripSegCount(dfaDataSegments(tdfaLayout, false, false))
							p.dataBytes = append(p.dataBytes, rawTDFA...)
							p.dataSegCount += cntTDFA
							p.tableEnd = tdfaLayout.tableEnd
							// p.anchored stays false → wrapper composes find + capture.
							return p, nil
						}
					}
				}
			}
		}
	}

	if !needGroups {
		// Mixed-prefix shape `<class>{M}<literal><class>{N,N}`.
		if lcp, ok := analyseLitChainPrefixed(re.Regexp); ok {
			lcp.report = buildOpts.report()
			p := &compiledPattern{
				matchExport: re.MatchFunc,
				findExport:  re.FindFunc,
				anchored:    false,
				tableEnd:    tableBase,
			}
			if needMatch {
				p.matchBody = appendLitChainPrefixedMatchCodeEntry(nil, lcp)
			}
			if needFind {
				p.setFind(appendLitChainPrefixedFindCodeEntry(nil, lcp, buildOpts.tableMemIdx))
			}
			return p, nil
		}
		// Relax the N≥24 single-pattern gate to N≥1 under LikelyMatch.
		litChainMinCount := 24
		if buildOpts.LikelyMode == LikelyMatch {
			litChainMinCount = 1
		}
		if lcp, ok := analyseLitChain(re.Regexp, litChainMinCount); ok {
			lcp.report = buildOpts.report()
			p := &compiledPattern{
				matchExport: re.MatchFunc,
				findExport:  re.FindFunc,
				anchored:    false,
				tableEnd:    tableBase,
			}
			if needMatch {
				p.matchBody = appendLitChainMatchCodeEntry(nil, lcp)
			}
			if needFind {
				p.setFind(appendLitChainFindCodeEntry(nil, lcp, buildOpts.tableMemIdx))
			}
			return p, nil
		}
		// Lit-chain range `{N,M}`, single pattern.
		//
		// Anchored range shapes are excluded from the FIND half of this path
		// (they fall through to the classic DFA below):
		//
		//   - buildLitChainRangeFindBody never consults
		//     startAnchor/endAnchor — unlike its fixed-count sibling, which
		//     has a full hasAnchors path — so `^A[0-9]{24,30}` matched at any
		//     position and `A[0-9]{24,30}$` matched without reaching len.
		//   - the non-greedy collapse below freezes countMax at
		//     count, but Perl lets `{N,M}?` extend past N when a trailing
		//     anchor demands it (`A[0-9]{24,30}?$` on "A"+26 digits matches in
		//     Go, and the collapsed body reports no match).
		//
		// The anchored *match* body handles anchors correctly (it requires
		// full input consumption, which also makes greedy and non-greedy
		// equivalent), so a match-only compile keeps the fast path.
		if lcp, ok := analyseLitChainRange(re.Regexp, litChainMinCount); ok &&
			(!needFind || !lcp.hasAnchor()) {
			lcp.report = buildOpts.report()
			// Greedy and non-greedy paths split by function:
			//   anchored match: greedy/non-greedy same → range match body
			//   find/groups greedy: range find/groups body
			//   find/groups non-greedy: collapses to {N,N} via existing emission
			//   (just normalise countMax = count and use buildLitChainFindBody)
			p := &compiledPattern{
				matchExport: re.MatchFunc,
				findExport:  re.FindFunc,
				anchored:    false,
				tableEnd:    tableBase,
			}
			if needMatch {
				p.matchBody = appendLitChainRangeMatchCodeEntry(nil, lcp)
			}
			if needFind {
				if lcp.greedy {
					p.setFind(appendLitChainRangeFindCodeEntry(nil, lcp, buildOpts.tableMemIdx))
				} else {
					// Non-greedy find: match length is fixed at K+N. Reuse the
					// {N,N} emission with countMax normalised to count.
					normalised := *lcp
					normalised.countMax = normalised.count
					p.setFind(appendLitChainFindCodeEntry(nil, &normalised, buildOpts.tableMemIdx))
				}
			}
			if needMatch || needFind {
				return p, nil
			}
		}
		// Anchored match for strict lit-chain alternation.
		if needMatch && !needFind {
			if altp, ok := analyseLitChainAlt(re.Regexp); ok {
				altp.report = buildOpts.report()
				p := &compiledPattern{
					matchExport: re.MatchFunc,
					anchored:    false,
					tableEnd:    tableBase,
				}
				p.matchBody = appendLitChainAltMatchCodeEntry(nil, altp)
				return p, nil
			}
			// Lenient: anchored match for mixed lit-chain + DFA branches.
			if lenAltp, ok := analyseLitChainAltLenient(rp, false); ok {
				lenAltp.report = buildOpts.report()
				layout := planLenAltLayout(lenAltp, tableBase, false, buildOpts.wordTable)
				pointLenAltSkipsAt(lenAltp, buildOpts.skipFlag)
				dataBytes, segCount := buildLenAltDataSegments(lenAltp, layout)
				p := &compiledPattern{
					matchExport:  re.MatchFunc,
					anchored:     false,
					tableEnd:     layout.tableEnd,
					dataBytes:    dataBytes,
					dataSegCount: segCount,
				}
				p.matchBody = appendLenAltMatchCodeEntry(nil, lenAltp, layout, buildOpts.tableMemIdx)
				return p, nil
			}
		}

		// Strict alt of mixed-prefix branches.
		if needFind && !needMatch {
			if altp, ok := analyseLitChainAltPrefixed(re.Regexp); ok {
				altp.report = buildOpts.report()
				layout := planLitChainAltLayout(altp, tableBase)
				dataBytes, segCount := buildLitChainAltDataSegments(altp, layout)
				findBody, ffMode := appendLitChainAltPrefixedFindCodeEntry(nil, altp, layout, buildOpts.tableMemIdx)
				p := &compiledPattern{
					findExport:   re.FindFunc,
					anchored:     false,
					dataBytes:    dataBytes,
					dataSegCount: segCount,
					tableEnd:     layout.tableEnd,
				}
				p.setFind(findBody, ffMode)
				return p, nil
			}
		}

		// An alternation of strict lit-chain branches. Find-mode only;
		// anchored match is handled above. Skipped (falls through to the
		// classic DFA below) only for the specific shape measured to regress
		// there — every branch a simple chain with at least one unbounded
		// (`+`/`*`/open `{N,}`) segment; see shouldTryLitChainAlt.
		if needFind && !needMatch && shouldTryLitChainAlt(re.Regexp) {
			if altp, ok := analyseLitChainAlt(re.Regexp); ok {
				altp.report = buildOpts.report()
				layout := planLitChainAltLayout(altp, tableBase)
				dataBytes, segCount := buildLitChainAltDataSegments(altp, layout)
				body, ffMode := buildLitChainAltFindBody(altp, layout, buildOpts.tableMemIdx)
				var findBody []byte
				findBody = utils.AppendULEB128(findBody, uint32(len(body)))
				findBody = append(findBody, body...)
				p := &compiledPattern{
					findExport:   re.FindFunc,
					anchored:     false,
					findBody:     findBody,
					findFromMode: ffMode,
					dataBytes:    dataBytes,
					dataSegCount: segCount,
					tableEnd:     layout.tableEnd,
				}
				return p, nil
			}
			// Strict alt of lit-chain branches with at least one range.
			if altp, ok := analyseLitChainAltRange(re.Regexp); ok {
				altp.report = buildOpts.report()
				layout := planLitChainAltLayout(altp, tableBase)
				dataBytes, segCount := buildLitChainAltDataSegments(altp, layout)
				findBody, ffMode := appendLitChainAltRangeFindCodeEntry(nil, altp, layout, buildOpts.tableMemIdx)
				p := &compiledPattern{
					findExport:   re.FindFunc,
					anchored:     false,
					dataBytes:    dataBytes,
					dataSegCount: segCount,
					tableEnd:     layout.tableEnd,
				}
				p.setFind(findBody, ffMode)
				return p, nil
			}
			// Phase 2a: lenient alternation — at least one branch is non-lit-chain
			// but starts with a literal. DFA branches are inlined as anchored DFA
			// verifies from the candidate position. Only where its failed walks
			// are bounded: the body has no work counter, and a DFA branch that
			// keeps walking without accepting makes it quadratic, so such a
			// pattern takes the ordinary find, which gets the switch.
			if lenAltp, ok := analyseLitChainAltLenient(rp, true); ok && lenientAltLinear(rp, buildOpts) {
				lenAltp.report = buildOpts.report()
				layout := planLenAltLayout(lenAltp, tableBase, true, buildOpts.wordTable)
				pointLenAltSkipsAt(lenAltp, buildOpts.skipFlag)
				dataBytes, segCount := buildLenAltDataSegments(lenAltp, layout)
				body, ffMode := buildLitChainAltLenientFindBody(lenAltp, layout, buildOpts.tableMemIdx)
				var findBody []byte
				findBody = utils.AppendULEB128(findBody, uint32(len(body)))
				findBody = append(findBody, body...)
				p := &compiledPattern{
					findExport:   re.FindFunc,
					anchored:     false,
					findBody:     findBody,
					findFromMode: ffMode,
					dataBytes:    dataBytes,
					dataSegCount: segCount,
					tableEnd:     layout.tableEnd,
				}
				return p, nil
			}
		}
	}

	maxStates := resolveMaxDFAStates(&buildOpts, rp.unicode())
	memLimit := resolveMaxDFAMemory(&buildOpts)

	// Match function uses LL (leftmostFirst=false): finds the longest full-string
	// match from pos 0, matching RE2/Go anchored-match semantics.
	// Find/groups use LF (leftmostFirst=true): leftmost-first Perl semantics.
	// These require separate DFA compilations.

	var matchBody []byte
	var matchFallbackBody []byte
	var matchFallbackCallOffs []int
	var matchData []byte
	var matchSegCnt int
	var matchEnd int64

	cur := tableBase

	if needMatch {
		// Match uses LL (leftmostFirst=false): all NFA alternative paths are kept in each
		// DFA state, so the DFA can find ANY path that consumes the full input string.
		// LF would discard lower-priority alternatives after a higher-priority one matches,
		// making full-string match fail for patterns like `a|aa` on "aa" (LF picks `a` at
		// pos 0, loses the `aa` path, then can't reach the end of input).
		// This matches Go stdlib semantics: regexp.MustCompile("^(a|aa)$").MatchString("aa") = true.
		llOpts := CompileOptions{MaxDFAStates: maxStates, ForceEngine: EngineDFA, LeftmostFirst: false,
			ByteMode: buildOpts.ByteMode}
		llMatch, llErr := compile(rp, llOpts)
		if llErr != nil && !errors.Is(llErr, ErrDFAStateLimit) {
			return nil, fmt.Errorf("compile match DFA: %w", llErr)
		}
		var llTable *dfaTable
		if llErr == nil {
			llTable = dfaTableFrom(llMatch.(*dfa))
		}
		if llErr != nil || llTable.numStates > maxStates || (memLimit > 0 && dfaTableBytes(llTable) > memLimit) {
			// DFA too large — fall back to Backtracking match.
			btProg := compileBTProg(rp)
			if !btProg.lim.btFits(len(btProg.prog.Inst)) {
				why := fmt.Sprintf("its match DFA table is over the memory bound (%d bytes)", memLimit)
				if llErr != nil || llTable.numStates > maxStates {
					n := 0
					if llErr == nil {
						n = llTable.numStates
					}
					why = dfaLimitWhy("match DFA", n, maxStates, llErr != nil)
				}
				return nil, newBTTooLarge("match", len(btProg.prog.Inst), why, btProg.lim)
			}
			bt := newBacktrack(btProg)
			bt.numGroups = 0
			// Nothing is reserved: the fast body's frame stack grows at call
			// time (btGrowth) and the fallback's memo and stack are sized then
			// too (bt_scratch.go), through the same scratch globals.
			plan := planBT(bt, buildOpts.BTWorkBudget)
			buildOpts.report().btBody(newBTBodyReport("match", []string{"match"}, bt, plan, btNoCaptureFrameSize, int(btStackStart(buildOpts.BTStackStart, btNoCaptureFrameSize))))
			if plan.force {
				matchBody, matchFallbackCallOffs = btTailCallBody(2)
			} else {
				growth := &btGrowth{scratch: buildOpts.btScratch(), start: btStackStart(buildOpts.BTStackStart, btNoCaptureFrameSize)}
				matchBody, matchFallbackCallOffs = appendBTMatchCodeEntry(nil, bt, btNoCaptureFrameSize, buildOpts.tableMemIdx, plan.k, plan.fallback, nil, growth)
			}
			if plan.fallback {
				scratch := buildOpts.btScratch()
				matchFallbackBody, _ = appendBTMatchCodeEntry(nil, bt, btNoCaptureFrameSize, buildOpts.tableMemIdx, 0, false, &scratch, nil)
			}
			matchEnd = cur
		} else {
			lm := buildDFALayout(dfaLayoutParams{
				skipFlag:             buildOpts.skipFlag,
				t:                    llTable,
				tableBase:            cur,
				sharedWordTable:      buildOpts.wordTable,
				needFind:             false,
				leftmostFirst:        false,
				compiledDFAThreshold: resolveCompiledDFAThreshold(&buildOpts),
				useAcceptSideTable:   false,
				lmBareShufti:         false,
				lmNonMidShufti:       buildOpts.LikelyMode == LikelyMatch,
				lmWideShufti:         buildOpts.LikelyMode == LikelyMatch,
				lmCharLoop:           buildOpts.LikelyMode == LikelyMatch,
				// In Unicode mode a loop over whole characters is a
				// dominant state too, as it is for the find layout: without
				// it a match body walked `.+` byte by byte, 24 fuel/byte
				// against 4.9 with the skip.
				utf8Text: rp.unicode(),
			})
			// Since 2026-07-18: non-mid dominants are default-on for
			// every LikelyMode again, replacing the LikelyMatch-only
			// gate, which was lossy in both directions — neutral callers
			// lost the −90% long-run fuel win, LikelyMatch callers still
			// paid the short-run penalty. Two runtime mechanisms make this
			// safe (fuel-verified):
			//   1. encodeNonMid=true: non-mid dispatch piggybacks on the
			//      midAccept[state] load via reserved values 254+, so
			//      bytes outside the dominant state pay zero (the old
			//      per-byte `state == K` compare chain was the dominant
			//      harm — perftest html-tags +474% with zero attempts).
			//   2. emitHystBulkSkip: after nonMidHystStreak consecutive
			//      attempts advancing < 16 bytes, dispatch self-disables
			//      for the rest of the call (bounds attempt waste on
			//      dense short-run inputs).
			// The wall-time "codegen tax" that originally motivated the
			// gate was proven to be instruction-placement noise
			// (padding-scan experiment, 2026-07-18); decisions here are
			// gated on fuel only.
			applyDominantStateEncoding(lm, true)
			matchBody = appendMatchCodeEntry(nil, lm, llTable, buildOpts.tableMemIdx)
			rawM, cntM := stripSegCount(dfaDataSegments(lm, false, false))
			matchData = rawM
			matchSegCnt = cntM
			matchEnd = lm.tableEnd
		}
		cur = utils.PageAlign(matchEnd)
	}

	// LF DFA for find and/or groups.
	lfOpts := CompileOptions{MaxDFAStates: maxStates, ForceEngine: EngineDFA, LeftmostFirst: true,
		ByteMode: buildOpts.ByteMode}
	matcher, err := compile(rp, lfOpts)
	if err != nil && !errors.Is(err, ErrDFAStateLimit) {
		return nil, fmt.Errorf("compile DFA: %w", err)
	}
	// dfaStateLimitExceeded: newDFA's own internal cap already fired, so
	// there is no table to inspect — treat it the same as the ordinary
	// "table.numStates > maxStates" post-construction check below (both
	// mean "DFA too large, fall back to BT"), rather than as a hard error.
	dfaStateLimitExceeded := errors.Is(err, ErrDFAStateLimit)
	var table *dfaTable
	var anchored, needFindBody bool
	if !dfaStateLimitExceeded {
		table = dfaTableFrom(matcher.(*dfa))
		anchored = isAnchoredFind(table)
		needFindBody = needFind || (needGroups && !anchored)
	} else {
		// anchored is unknowable without a table; assume false (the safe
		// direction — it only widens needFindBody, it never narrows it, so
		// a genuinely-anchored pattern just gets a find body it technically
		// didn't strictly need, never a missing one for a genuinely
		// non-anchored needGroups-only pattern).
		needFindBody = needFind || needGroups
	}

	// Check if the LF DFA exceeds the state limit — if so, use BT find body.
	// dfaHasAmbiguousBoundaryTarget: resolving a \b/\B/(?m:$) assertion needs
	// one more mandatory byte before Match, and that byte's own Rune is ALSO
	// reachable via some other, already-live, lower-priority path in the same
	// NFA set (e.g. ` (\b|0*)0`) — the ordinary transition table permanently
	// loses the higher-priority derivation. See nfaBoundaryTargetIsAmbiguous's
	// doc comment.
	//
	// dfaHasOutrankedState is deliberately NOT a reason any more. It used to
	// route every pattern with an outranked boundary channel to Backtracking,
	// on the theory that the scan loops let a later, lower-priority accept
	// overwrite a higher-priority one. The wrong answers that route was hiding
	// had one cause, in construction: isImmediateAccepting did not count a
	// pending (?m:$) as a live blocker, so the DFA stopped at a Match that a
	// higher-priority end-of-line thread still outranked. With that fixed the
	// DFA answers these patterns itself; custom-tests.txt Category 39 guards it.
	dfaTooLarge := dfaStateLimitExceeded || table.numStates > maxStates || (memLimit > 0 && dfaTableBytes(table) > memLimit) ||
		dfaHasAmbiguousBoundaryTarget(table)
	// A find whose automaton has more cycle states than a search's notes can
	// carry rows for would run with NO notes, and a drive over input that
	// makes each call re-read (`aaaa…` for `…|a`) would be quadratic again.
	// It goes to the Backtracking find instead, whose budget lasts the search
	// and whose memo is kept once it trips: linear, at about 2.5× the cost on
	// ordinary text (`(?:a|b)*a(?:a|b){10}c|a` under max_dfa_states 20000:
	// 75,904 → 10,339 fuel/byte at 4 KB of `a`, 12.9 → 32.2 on prose). Only
	// reachable with max_dfa_states raised past what the rows hold.
	notesOverflow := !dfaTooLarge && needFindBody && !anchored && buildOpts.globals != nil && notesRowsOverflow(table)
	if notesOverflow {
		dfaTooLarge = true
		// Named as written (DisplayName), and, for a pattern with groups_func
		// and no find_func, by what the body is to it: the search groups_func
		// runs to find where a match starts.
		what := "Pattern runs on Backtracking: its find automaton has more cycle states than per-search notes can cover"
		if re.FindFunc == "" {
			what = "Pattern's groups_func search (the part that finds where a match starts) runs on Backtracking: " +
				"its automaton has more cycle states than per-search notes can cover"
		}
		slog.Warn(what,
			"pattern", re.DisplayName(), "cycle_states", countCycleStates(table), "limit", maxNotesBytesPerPos*8,
			"effect", "linear on every input, about 2.5x the cost on ordinary text",
			"hint", "lower max_dfa_states or simplify the pattern to keep it on a DFA with notes")
	}

	// The real DFA-vs-Backtracking decision for the no-capture paths, recorded
	// where it is MADE. An earlier version of --verbose asked SelectEngine
	// instead and reported a DFA the compiler had not built: the selector
	// answers for the capture path, and does not model the memory bound or
	// the ambiguous-boundary refusal below. A verbose mode
	// that lies is worse than none.
	if rep := buildOpts.report(); rep != nil {
		// table is nil exactly when construction itself hit the ceiling —
		// there is no state count to report against the limit, only the
		// demotion the switch records below.
		if table != nil {
			rep.Limit("DFA states", table.numStates, maxStates)
		}
		switch {
		case dfaStateLimitExceeded:
			rep.Engine(EngineBacktrack, "DFA construction hit the state limit — raise max_dfa_states to keep the O(n) engine")
		case table.numStates > maxStates:
			rep.Engine(EngineBacktrack, "DFA over max_dfa_states — raise it to keep the O(n) engine")
		case memLimit > 0 && dfaTableBytes(table) > memLimit:
			rep.Engine(EngineBacktrack, "DFA table over the memory bound")
			rep.Limit("DFA table bytes", dfaTableBytes(table), memLimit)
		case dfaHasAmbiguousBoundaryTarget(table):
			rep.Engine(EngineBacktrack, "DFA has an ambiguous word-boundary target")
		case notesOverflow:
			rep.Engine(EngineBacktrack, "find automaton has more cycle states than per-search notes cover")
		}
	}

	var l *dfaLayout
	// saReplaced is set when the start-anywhere find replaces today's: the
	// layout below then ships nothing, and layoutNotes marks where the notes
	// describing it (and the literal-anchored find it also replaced) begin,
	// so the report can drop them rather than describe a body that was never
	// emitted.
	var saReplaced bool
	var layoutNotes int
	// What the report says of the captures: a groups_func pattern the
	// single-capture shortcut serves has one, read off the match the find
	// reports (whole_capture.go), and used to be reported as having none.
	captures := "no captures"
	if !dfaTooLarge {
		defer func() {
			rep := buildOpts.report()
			if rep == nil || l == nil {
				return
			}
			if saReplaced {
				if !rep.HasEngine() {
					rep.Engine(EngineDFA, captures+"; start-anywhere find — a forward and a backward DFA pass")
				}
				return
			}
			if !rep.HasEngine() {
				if l.useHybridDispatch {
					rep.Engine(EngineCompiledDFA, captures+"; promoted to direct-index dispatch")
				} else {
					rep.Engine(EngineDFA, captures+"; table-driven DFA")
				}
			}
			// Read back off the layout rather than re-deriving: these fields
			// ARE the decisions, so the report cannot drift from what was
			// emitted the way an independent recomputation would.
			if l.useU8 {
				rep.Note("u8 state ids")
			} else {
				rep.Note("u16 state ids")
			}
			if l.useCompression {
				rep.Note("byte-class compressed table")
			}
			if l.useRowDedup {
				rep.Note("u16 row dedup")
			}
			if len(l.dominantStates) > 0 && (l.skipEmitted || buildOpts.skipFlag != nil && *buildOpts.skipFlag) {
				note := fmt.Sprintf("SIMD bulk skip (%d dominant state(s))", len(l.dominantStates))
				if n := countUTF8Dominants(l.dominantStates); n > 0 {
					note += fmt.Sprintf(", %d over whole UTF-8 characters", n)
				}
				rep.Note(note)
			}
			if l.skipSafeOnDead {
				rep.Note("skip-safe-on-dead")
			}
		}()
		if needFindBody && rp.unicode() && buildOpts.LikelyMode != LikelyMatch && table.numStates >= 256 {
			splitASCIIRunStates(table)
		}
		layoutNotes = buildOpts.report().noteMark()
		l = buildDFALayout(dfaLayoutParams{
			skipFlag:             buildOpts.skipFlag,
			report:               buildOpts.report(),
			t:                    table,
			tableBase:            cur,
			sharedWordTable:      buildOpts.wordTable,
			needFind:             needFindBody,
			leftmostFirst:        true,
			compiledDFAThreshold: resolveCompiledDFAThreshold(&buildOpts),
			useAcceptSideTable:   false,
			lmBareShufti:         buildOpts.LikelyMode == LikelyMatch && lmBareShuftiEligible(rp),
			lmNonMidShufti:       buildOpts.LikelyMode == LikelyMatch,
			lmWideShufti:         buildOpts.LikelyMode == LikelyMatch,
			lmCharLoop:           buildOpts.LikelyMode == LikelyMatch,
			startRule:            startRuleFor(rp),
			utf8Text:             rp.unicode(),
		})
	}
	patMandLit := findHintedMandatoryLit(rp, hint)
	if patMandLit != nil {
		buildOpts.report().Note("mandatory literal extracted")
	}

	p := &compiledPattern{
		matchExport: re.MatchFunc,
		findExport:  re.FindFunc,
		anchored:    anchored,
		// The address past everything laid out so far — tableBase, or past the
		// match table. Every site below either replaces it or allocates from
		// it, so it must never be left at 0: an anchored groups pattern whose
		// DFA is dfaTooLarge builds no layout and no find fallback, reaches the
		// capture branch with nothing else having set it, and used to place
		// its Backtracking stack (or TDFA table) at address 0 — over the
		// caller's input and the module's own tables.
		tableEnd: cur,
	}
	if anchored {
		// On this path `anchored` really does mean "can only match at 0" —
		// isAnchoredFind proved it of the DFA, and the capture body below is
		// emitted with anchored=true. The groups export can therefore answer
		// any from != 0 without calling it. (The lit-chain A.3 paths set
		// p.anchored for the OTHER reason and are ffNative; see
		// captureFromMode's doc.)
		p.captureFromMode = ffAnchoredZeroOnly
		if needGroups && !needFind {
			// No find body: the capture body is the whole search.
			buildOpts.report().findKind(findKindAnchored, "the pattern can only match at 0: the capture body runs there once")
			buildOpts.report().scan("anchored at 0", "anchored groups search: the capture body runs at the input's start only")
		}
	}

	if needMatch {
		p.matchBody = matchBody
		p.matchFallbackBody = matchFallbackBody
		p.matchFallbackCallOffs = matchFallbackCallOffs
		p.dataBytes = matchData
		p.dataSegCount = matchSegCnt
		if !needFind && !needGroups {
			p.tableEnd = matchEnd
			return p, nil
		}
	}

	if needFindBody {
		if dfaTooLarge {
			// DFA too large — fall back to Backtracking find.
			parts, err := buildBTFindParts(rp, table, patMandLit, cur, &buildOpts)
			if hint != nil {
				// It reads the mandatory literal failing a prefix of two
				// bytes or more (buildBTFindParts' scan strategy).
				var pre []byte
				if table != nil {
					pre = computePrefix(table)
				}
				hint.settle(len(pre) < 2, pre)
			}
			// Why the DFA find was refused: the refusal message and the report
			// both name it.
			var why string
			switch {
			case dfaStateLimitExceeded || table.numStates > maxStates:
				n := 0
				if !dfaStateLimitExceeded {
					n = table.numStates
				}
				why = dfaLimitWhy("find DFA", n, maxStates, dfaStateLimitExceeded)
			case memLimit > 0 && dfaTableBytes(table) > memLimit:
				why = fmt.Sprintf("its find DFA table is over the memory bound (%d bytes)", memLimit)
			case notesOverflow:
				why = fmt.Sprintf("its find automaton has %d cycle states, more than per-search notes cover (%d)",
					countCycleStates(table), maxNotesBytesPerPos*8)
			default:
				why = "its find DFA has an ambiguous word-boundary target"
			}
			if tl := (*btTooLarge)(nil); errors.As(err, &tl) {
				tl.why = why
			}
			if err != nil {
				return nil, err
			}
			p.dataBytes = append(p.dataBytes, parts.data...)
			p.dataSegCount += parts.segs
			p.findFallbackBody = parts.fallback
			p.findFallbackMemoBody, p.findFallbackMemoCallOffs = parts.memoFallback, parts.memoCallOffs
			p.setFind(parts.fast, parts.mode)
			p.findFallbackCallOffs = parts.callOffs
			p.tableEnd = parts.end
			p.btSearch, p.btSearchG, p.btMemoBytes = parts.search, parts.searchG, parts.memoBytes
			buildOpts.report().findKind(findKindBacktrack, why+"; the Backtracking find serves it")
		} else {
			// Where today's literal-anchored tables start: a pattern the
			// classifier sends to the start-anywhere find drops them again.
			dataMark, segMark := len(p.dataBytes), p.dataSegCount
			// DFA find path: check for lit-anchor optimisation first.
			lap := findLitAnchorPoint(re.Regexp, rp.unicode())
			// An anchor_literal hint chooses the split; one no top-level part
			// holds keeps today's, reported.
			hintedLap := false
			if hint.bytes() != nil {
				if hlap, why := findHintedLitAnchorPoint(re.Regexp, rp.unicode(), hint.bytes()); hlap != nil {
					lap, hintedLap = hlap, true
				} else {
					hint.litAnchor = why
				}
			}
			// Reject prefixes containing `\b`/`\B` explicitly. The
			// reversed-prefix DFA doesn't evaluate word boundaries backward,
			// and the lit-anchor find body doesn't verify them at candidate
			// positions. Previously this was blocked only incidentally by
			// the acceptStates[startState] check below (a reversed `\b`-only
			// DFA accepts at its start), but that gate is fragile against
			// future DFA-construction changes.
			//
			// a past defect: the same class of gap exists for
			// `(?m:^)`/`(?m:$)` in the prefix — reject those too. The forward
			// continuation resumes suffixRe's own freshly-compiled DFA at the
			// backward-verified match-start position with no independent way
			// to re-derive whether that position's own newline-boundary
			// context was correctly resolved, so a prefix containing a line
			// anchor is rejected the same way one containing `\b`/`\B` is.
			//
			// ...unless the prefix is provably line-scoped:
			// a leading `^`/`(?m:^)` followed by nothing that can consume a
			// '\n' makes the backward scan's stop-at-'\n' exact rather than
			// premature, and the forward continuation is already newline-aware
			// (its third step picks wasmMidStartNewline; the forward loop emits
			// emitNLPreAcceptCheck). See lineAnchoredPrefixSafe.
			// buildLitAnchor builds the literal-anchored find over lap into p,
			// and answers "" when it did, else why not — which only an
			// anchor_literal hint reports. A refusal changes nothing, so a refused
			// hinted split can be followed by today's.
			buildLitAnchor := func(lap *litAnchorPoint) string {
				// Each guard answers its own reason, so a note cannot name a
				// different guard from the one that refused.
				if lap == nil {
					return hintNotALiteral
				}
				// Tables past 256 states (u16 ids) are taken in Unicode mode, where
				// a lowered letter class alone makes them common: the e-mail-like
				// `[\pL\pN._%+-]+@[\pL\pN-]+\.\pL{2,}` has a 1,219-state forward
				// DFA. Byte mode keeps the u8 tables it had.
				if !l.useU8 && !rp.unicode() {
					return "the pattern's DFA has more than 256 states"
				}
				if table.hasWordBoundary || prefixContainsWordBoundary(lap.prefixRe) {
					return "the pattern has a word boundary (\\b or \\B)"
				}
				if !lineAnchoredPrefixSafe(lap.prefixRe) {
					if prefixContainsLineAnchor(lap.prefixRe) {
						return "a line anchor comes before it"
					}
					if table.hasNewlineBoundary {
						return "a multi-line anchor, (?m:^) or (?m:$), comes after it"
					}
				}
				// A split that passes every other guard must also keep
				// match-start order, or the find answers a later match than
				// the leftmost one (litAnchorMissesLeftmost).
				if litAnchorMissesLeftmost(rp, lap) {
					return litAnchorOrderReason
				}
				// Compile the reversed prefix DFA for the backward scan.
				revProg, revCompErr := compileProg(rp.tree(lap.prefixRe).reversed())
				if revCompErr == nil && !revProg.refusedByByteGate() {
					revDFA, revOk := newDFA(revProg, false, revProg.dfaBuildCap())
					var revTable *dfaTable
					if revOk {
						revTable = dfaTableFrom(revDFA)
					}
					if revOk && (revTable.numStates+1 <= 256 || rp.unicode()) &&
						(lap.anchored || (revTable.acceptStates[revTable.startState] == 0 &&
							revTable.midAcceptStates[revTable.startState] == 0)) {
						revTableBase := utils.PageAlign(l.tableEnd)
						revL := buildDFALayout(dfaLayoutParams{
							skipFlag:             buildOpts.skipFlag,
							t:                    revTable,
							tableBase:            revTableBase,
							sharedWordTable:      buildOpts.wordTable,
							needFind:             true,
							leftmostFirst:        false,
							compiledDFAThreshold: 0,
							useAcceptSideTable:   false,
							lmBareShufti:         false,
							lmNonMidShufti:       false,
							lmWideShufti:         false,
						})
						bsBody := buildLitAnchorBackScanBody(revL, revTable, buildOpts.tableMemIdx, true, false)
						// When the prefix is a bare `[class]{M}` (M<=16),
						// a single SIMD chunk verify replaces the scalar reverse
						// walk above with no runtime trade-off. LikelyNoMatch-gated
						// for this initial landing (see buildSimplePrefixCheckBody's
						// doc comment); the unused reverse-DFA table bytes computed
						// above are harmless dead weight when this fires, not wired
						// into anything the WASM module executes.
						if buildOpts.LikelyMode == LikelyNoMatch {
							if tlo, count, ok := simpleClassPrefix(lap.prefixRe); ok {
								bsBody = buildSimplePrefixCheckBody(tlo, count)
							}
						}

						var litFirstBytes []byte
						var litFirstByteFlags [256]byte
						for _, lit := range lap.litSet {
							b0 := lit[0]
							if litFirstByteFlags[b0] == 0 {
								litFirstByteFlags[b0] = 1
								litFirstBytes = append(litFirstBytes, b0)
							}
						}

						litFirstByteOff := int32(revL.tableEnd)
						litTeddyLoOff := litFirstByteOff + 256
						litTeddyHiOff := litTeddyLoOff + 16
						var litTeddyLoBytes, litTeddyHiBytes []byte
						var litTeddyT1LoOff, litTeddyT1HiOff int32
						var litTeddyT1LoBytes, litTeddyT1HiBytes []byte

						if len(litFirstBytes) <= 8 {
							litTeddyLoBytes = make([]byte, 16)
							litTeddyHiBytes = make([]byte, 16)
							for i, fb := range litFirstBytes {
								litTeddyLoBytes[fb&0x0F] |= byte(1 << uint(i))
								litTeddyHiBytes[fb>>4] |= byte(1 << uint(i))
							}
							// The two-byte tables need every literal's second byte. A
							// one-byte inner literal is a SINGLE literal, which the
							// find scans for with the prefix scan and never reads
							// these tables for.
							if len(lap.litSet[0]) >= 2 {
								t1Lo := make([]byte, 16)
								t1Hi := make([]byte, 16)
								fbToBit := make(map[byte]int)
								for i, fb := range litFirstBytes {
									fbToBit[fb] = i
								}
								for _, lit := range lap.litSet {
									// lit[0] is guaranteed present: fbToBit was built from
									// litFirstBytes, which was deduped from this same litSet.
									bit := fbToBit[lit[0]]
									t1Lo[lit[1]&0x0F] |= byte(1 << uint(bit))
									t1Hi[lit[1]>>4] |= byte(1 << uint(bit))
								}
								litTeddyT1LoOff = litTeddyHiOff + 16
								litTeddyT1HiOff = litTeddyT1LoOff + 16
								litTeddyT1LoBytes = t1Lo
								litTeddyT1HiBytes = t1Hi
							}
						}

						revRawData, revSegCnt := stripSegCount(dfaDataSegments(revL, true, false))
						var litSegs segAccum
						litSegs.add(litFirstByteOff, litFirstByteFlags[:])
						if litTeddyLoBytes != nil {
							litSegs.add(litTeddyLoOff, litTeddyLoBytes)
							litSegs.add(litTeddyHiOff, litTeddyHiBytes)
							if litTeddyT1LoBytes != nil {
								litSegs.add(litTeddyT1LoOff, litTeddyT1LoBytes)
								litSegs.add(litTeddyT1HiOff, litTeddyT1HiBytes)
							}
						}

						buildOpts.report().Note("literal-anchored find (SIMD literal scan + backward DFA)")
						p.litAnchorBackScanBody = bsBody
						p.litAnchorRevL, p.litAnchorRevTable = revL, revTable
						// findFromMode is deliberately NOT set here. This
						// pair's find half is built at assembleModule time and
						// records its own mode there. Leaving the field at its
						// invalid zero value keeps the "missed emitter is a
						// build failure" property: a placeholder would instead
						// wrap a native body in a narrowing wrapper.
						p.litAnchorFindLayout = l
						p.litAnchorFindTable = table
						p.litAnchorFirstByteOff = litFirstByteOff
						p.litAnchorFirstByteFlags = litFirstByteFlags
						p.litAnchorFirstBytes = litFirstBytes
						p.litAnchorTeddyLoOff = litTeddyLoOff
						p.litAnchorTeddyHiOff = litTeddyHiOff
						p.litAnchorTeddyLoBytes = litTeddyLoBytes
						p.litAnchorTeddyHiBytes = litTeddyHiBytes
						p.litAnchorTeddyT1LoOff = litTeddyT1LoOff
						p.litAnchorTeddyT1HiOff = litTeddyT1HiOff
						p.litAnchorTeddyT1LoBytes = litTeddyT1LoBytes
						p.litAnchorTeddyT1HiBytes = litTeddyT1HiBytes
						p.litAnchorLitSet = lap.litSet
						p.dataBytes = append(p.dataBytes, revRawData...)
						p.dataSegCount += revSegCnt
						p.dataBytes = append(p.dataBytes, litSegs.bytes...)
						p.dataSegCount += litSegs.count
						// Derived from the segments actually appended, not from
						// litTeddyT1HiOff: that offset is only assigned when
						// len(litFirstBytes) <= 8, and while litAnchorPoint.litSet
						// is hard-capped at 8 literals in lit_anchor.go, nothing
						// links that invariant to this arithmetic. If it ever broke,
						// tableEnd would silently collapse to 16 and the next
						// pattern's tables would overwrite this one's. Every lit
						// segment sits at or above revL.tableEnd (litFirstByteOff is
						// exactly revL.tableEnd), so the reverse DFA is covered too.
						p.tableEnd = litSegs.end
						return ""
					}
					if !revOk || (revTable.numStates+1 > 256 && !rp.unicode()) {
						return "the backward DFA over the part before it is too large"
					}
					if lap.prefixRe.Op == syntax.OpEmptyMatch {
						return "it begins the pattern"
					}
					return "the part before it can match the empty string"
				}
				return "the part before it cannot be compiled reversed"
			}
			if why := buildLitAnchor(lap); hintedLap && why != "" {
				hint.litAnchor = why
				lap = findLitAnchorPoint(re.Regexp, rp.unicode())
				buildLitAnchor(lap)
			} else if hintedLap {
				hint.litAnchor = hintTaken
			}
			// A hint the hinted split could not take can still be the one
			// literal today's split scans for — a one-byte hint the pattern's
			// own one-byte rule picks (`[\w.]+@[\w.]+` hinted `@`) — and the
			// note must say the find scans for it.
			if h := hint.bytes(); h != nil && p.litAnchorBackScanBody != nil &&
				len(p.litAnchorLitSet) == 1 && string(p.litAnchorLitSet[0]) == string(h) {
				hint.litAnchor = hintTaken
			}

			// Alternation lit-anchor — only tried
			// when the single-pattern check above didn't fire (their
			// top-level Op gates, OpConcat vs OpAlternate, are mutually
			// exclusive, so this check is defensive) and only for find-only
			// patterns (captures are out of scope for v1, matching the roadmap’s
			// own non-conflict note). See findAltLitAnchorPoints for the
			// equal-fixed-prefix-length restriction and why it's required
			// for v1's simple "return on first success" dispatch to be
			// correct.
			if p.litAnchorBackScanBody == nil && !needGroups {
				if altBranches, ok := findAltLitAnchorPoints(rp); ok {
					if altCompiled, altOK := compileAltLitAnchorBranches(rp, altBranches, l.tableEnd, buildOpts); altOK {
						buildOpts.report().Note("alternation literal-anchored find")
						p.altLitAnchorBranches = altCompiled.branches
						// findFromMode not set here either — the branch
						// dispatcher records it at assembleModule time. See
						// the lit-anchor comment above.
						p.altLitAnchorFirstByteOff = altCompiled.firstByteOff
						p.altLitAnchorFirstByteFlags = altCompiled.firstByteFlags
						p.altLitAnchorFirstBytes = altCompiled.firstBytes
						p.altLitAnchorTeddyLoOff = altCompiled.teddyLoOff
						p.altLitAnchorTeddyHiOff = altCompiled.teddyHiOff
						p.altLitAnchorTeddyLoBytes = altCompiled.teddyLoBytes
						p.altLitAnchorTeddyHiBytes = altCompiled.teddyHiBytes
						p.altLitAnchorTeddyT1LoOff = altCompiled.teddyT1LoOff
						p.altLitAnchorTeddyT1HiOff = altCompiled.teddyT1HiOff
						p.altLitAnchorTeddyT1LoBytes = altCompiled.teddyT1LoBytes
						p.altLitAnchorTeddyT1HiBytes = altCompiled.teddyT1HiBytes
						p.dataBytes = append(p.dataBytes, altCompiled.dataBytes...)
						p.dataSegCount += altCompiled.dataSegCount
						p.tableEnd = altCompiled.tableEnd
					}
				}
			}

			// Which find: today's, the start-anywhere find alone, or today's
			// with the work counter (start_anywhere.go). Decided HERE — after
			// today's body is known, before it is built — because the
			// classifier's proofs are about that body.
			strategy, why := p.chooseFindStrategy(rp, table, l, lap, patMandLit, anchored, buildOpts)
			if strategy == findNewSearch || strategy == findSuffix {
				trial := &compiledPattern{}
				var nr *walkNotesReq
				// The suffix find never runs the forward pass, whose notes
				// are the only ones a start-anywhere find keeps.
				if buildOpts.globals != nil && strategy == findNewSearch {
					nr = &walkNotesReq{globals: buildOpts.globals, checkResume: true}
				}
				if trial.buildStartAnywhereFind(rp, cur, buildOpts, nr) {
					p.dataBytes = append(p.dataBytes[:dataMark], trial.dataBytes...)
					p.dataSegCount = segMark + trial.dataSegCount
					p.clearLitAnchor()
					p.saFwdBody, p.saRevBody, p.saCtx = trial.saFwdBody, trial.saRevBody, trial.saCtx
					if trial.saNotes != nil {
						p.notes = &notesPlan{walk: trial.saNotes, search: buildOpts.globals.SearchRef()}
					}
					p.startAnywhere = true
					p.saSuffix = strategy == findSuffix
					p.tableEnd = trial.tableEnd
					saReplaced = true
					buildOpts.report().truncateNotes(layoutNotes)
					if strategy == findSuffix {
						buildOpts.report().scan("none, backward pass from the end", "suffix find: one backward pass from the input's end")
					} else {
						buildOpts.report().scan("one forward pass", "start-anywhere find: one forward pass finds the end, a backward pass the start")
					}
				} else {
					// Today's body with the counter, handing over to the
					// Backtracking find (buildSwitchHandover) — linear either way.
					strategy, why = findSwitch, why+"; start-anywhere find refused: "+startAnywhereRefusal(rp)
				}
			}
			buildOpts.report().Note("find: " + strategy.String() + " — " + why)
			buildOpts.report().findKind(strategy.kind(), why)
			if p.startAnywhere && hint != nil && hint.litAnchor == hintTaken {
				hint.litAnchor = "the find is the start-anywhere search, which scans for no literal"
			}
			// Only today's DFA find body reads the mandatory literal, and only
			// with no literal prefix to scan for (buildFindBody's
			// useMandatoryLit).
			if !p.startAnywhere && p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil && !isAnchoredFind(table) {
				hint.settle(len(l.prefix) == 0, l.prefix)
			}
			if !p.startAnywhere {
				// Dominant-self-loop SIMD bulk-skip. Default-on for all
				// modes, mid-accept and non-mid-accept alike (2026-07-05).
				// Non-mid was
				// previously LM-gated because the original side-table dispatch
				// caused a 48-57% no-match regression; replaced with a
				// state-ID-compare emission (commit dbb4dfa9) that shrinks the
				// no-match cost to ~18-21% wall time (0% fuel) on the patterns
				// that show it at all — a real, measured trade-off against a
				// much larger match-path win, not a fully regression-free win.
				// Anchored find uses a separate builder (buildAnchoredFindBody)
				// whose midAccept consumers don't decode the encoding, so we
				// skip it there.
				//
				// Lit-anchor's forward DFA scan (buildLitAnchorFindBody) also
				// decodes the encoding; both channels (mid + non-mid) are kept
				// unconditionally there. History: commit 36f91ab (2026-07-12)
				// dropped the MID channel at this site to fix a fuel-flat
				// wall-time regression on url-find-100kb — that delta was later
				// proven to be instruction-placement noise on the Kaby Lake dev
				// machine (2026-07-18 padding-scan experiment), and the drop
				// cost a real 20x fuel / ~40x time
				// regression on lit-anchor patterns whose post-literal body IS
				// the mid-accept dominant state (likelytest
				// lit-anchor-dominant-body, `[0-9]{4}INFO:[^\n]+`: match fuel
				// 40,600 -> 813,127, bisect-confirmed to that commit). Reverted
				// 2026-07-18. The non-mid channel here carries bt-find-mand-lit's
				// genuine -58% fuel win (the `.*` before its alternation), so it
				// stays too.
				//
				// Since 2026-07-18: buildFindBody's own call site (the
				// litAnchorBackScanBody == nil branch below) emits the
				// non-mid channel for every LikelyMode again, replacing task
				// 36's LikelyMatch-only gate. The short-run fuel harm that
				// gate protected against (dense short runs in the dominant
				// state — an input property no compile-time gate can see) is
				// now handled at runtime by the hysteresis wrapped around the
				// dispatch (emitNonMidBulkSkipHyst), so neutral callers keep
				// the −90% long-run win and short-run inputs self-disable the
				// channel after nonMidHystStreak wasted attempts.
				canEmitOpt1 := !isAnchoredFind(table)
				if canEmitOpt1 {
					// encodeNonMid only when buildFindBody is the consumer of
					// this layout's midAcceptBytes — the lit-anchor forward
					// scan and alt-lit branches read the table with plain
					// `!= 0` accept semantics and dispatch non-mid via
					// state-ID compares (unchanged).
					applyDominantStateEncoding(l,
						p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil)
					if p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil {
						placePlainMidAccept(l)
					}
				} else {
					l.dominantStates = nil
				}
				l.lnmAction5 = buildOpts.LikelyMode == LikelyNoMatch
				// Per-search notes for the plain find (search_notes.go): rows
				// for the automaton's cycle states, placed above its tables and
				// below the switch's, which are laid out from l.tableEnd next.
				// The search global needs the module's allocator, so a compile
				// without one keeps today's find.
				if p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil &&
					!isAnchoredFind(table) && buildOpts.globals != nil {
					if l.notes = newNotesRows(table, l); l.notes != nil {
						l.notesSearch = buildOpts.globals.SearchRef()
					}
				}
				// A switch builds the start-anywhere find FIRST, above today's
				// tables, because whether it can be built decides whether today's
				// body may carry the counter: a body that can answer the handover
				// sentinel with nothing to hand over to would be a wrong answer.
				var sw *compiledPattern
				if strategy == findSwitch && p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil {
					sw = &compiledPattern{}
					var notesAt int32
					if l.notes != nil {
						notesAt = l.notes.bytes
					}
					if sw.buildSwitchHandover(rp, utils.PageAlign(l.tableEnd), table, patMandLit, buildOpts, handoverNotesReq(notesAt, buildOpts)) {
						l.switchN = switchNFor(buildOpts)
						l.switchChargeAll = switchChargesEveryWalk(why)
						if sw.saNotes != nil && l.notes != nil {
							// One record per position holds both automata's rows.
							l.notes.stride = sw.saNotes.stride
						}
					} else {
						sw = nil
					}
				}
				if p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil {
					e := buildFindCodeEntry(l, table, patMandLit, buildOpts.tableMemIdx)
					p.setFind(e.body, e.mode)
					p.findNeutralBody = e.twin
					p.findTwinCallOff = e.twinPatch
					p.findTwinRoute = e.twinRoute
					if (e.twin != nil) != (e.twinPatch >= 0) {
						panic("compile: find twin and its handoff call-site patch must be emitted together")
					}
					if e.marked != nil {
						p.findMarkedBody = e.marked
						p.findMarkedCallOff, p.findTwinMarkedCallOff, p.findMarkedBackOff = e.markedCall, e.twinMarkedCall, e.markedBack
						p.notes = &notesPlan{find: l.notes, search: l.notesSearch}
					}
					if sw != nil && sw.saNotes != nil {
						if p.notes == nil {
							p.notes = &notesPlan{search: buildOpts.globals.SearchRef()}
						}
						p.notes.walk = sw.saNotes
					}
				}

				// Note the asymmetry with the single-pattern lit-anchor case just
				// above: that path unconditionally emits l/table's data segments
				// because it REUSES the whole pattern's forward LF DFA for its
				// own Phase 3 (litAnchorFindLayout/litAnchorFindTable = l/table).
				// The alternation path does NOT reuse l/table at all — each
				// branch compiles its own independent forward DFA inside
				// compileAltLitAnchorBranches — so l's combined-alternation
				// tables would be dead weight here and are skipped.
				rawData, segCount := stripSegCount(dfaDataSegments(l, needFindBody, false))
				if p.altLitAnchorBranches == nil {
					p.dataBytes = append(p.dataBytes, rawData...)
					p.dataSegCount += segCount
				}
				if p.findMarkedBody != nil {
					p.dataBytes = append(p.dataBytes, l.notes.dataSegment()...)
					p.dataSegCount++
				}
				if p.litAnchorBackScanBody == nil && p.altLitAnchorBranches == nil {
					p.tableEnd = l.tableEnd
				}
				// The literal-anchored bodies are built at assembly time, so their
				// counter is decided here, above their own tables. It needs a
				// module global for the backward walkers (and the alternation's
				// forward verifiers) to stamp where they stopped, so a compile
				// with no global allocator keeps today's body.
				// Per-search notes for their forward walks, placed above their
				// tables and below a switch's.
				if (p.litAnchorBackScanBody != nil || p.altLitAnchorBranches != nil) && buildOpts.globals != nil {
					p.buildLitNotes(table, l, buildOpts)
				}
				if strategy == findSwitch && sw == nil && (p.litAnchorBackScanBody != nil || p.altLitAnchorBranches != nil) &&
					buildOpts.globals != nil {
					sw = &compiledPattern{}
					if sw.buildSwitchHandover(rp, utils.PageAlign(p.tableEnd), table, patMandLit, buildOpts, handoverNotesReq(p.notes.bytesPerPos(), buildOpts)) {
						p.switchN = switchNFor(buildOpts)
						p.switchChargeAll = switchChargesEveryWalk(why)
						if sw.saNotes != nil {
							if p.notes == nil {
								p.notes = &notesPlan{search: buildOpts.globals.SearchRef()}
							}
							p.notes.walk = sw.saNotes
							p.notes.setStride()
						}
						p.backStampP1 = int32(buildOpts.globals.Alloc()) + 1 //nolint:gosec // a global index
						if p.litAnchorBackScanBody != nil {
							p.litAnchorBackScanBody = buildLitAnchorBackScanBodyStamped(p.litAnchorRevL, p.litAnchorRevTable,
								buildOpts.tableMemIdx, true, false, p.backStampP1-1)
						} else {
							p.stampAltLitAnchorBranches(buildOpts.tableMemIdx)
						}
					} else {
						sw = nil
					}
				}
				if sw != nil {
					// A prefer-no-match body's NEUTRAL TWIN is built from the
					// same layout, so it carries the counter too, and the
					// handoff seeds find_from with the twin's first start: the
					// twin's budget counts its own part of the call, and its
					// sentinel returns through the handoff to the dispatcher.
					p.saFwdBody, p.saRevBody, p.saBT, p.saCtx = sw.saFwdBody, sw.saRevBody, sw.saBT, sw.saCtx
					if sw.saBT != nil {
						p.btSearch, p.btSearchG, p.btMemoBytes = sw.saBT.search, sw.saBT.searchG, sw.saBT.memoBytes
					}
					p.dataBytes = append(p.dataBytes, sw.dataBytes...)
					p.dataSegCount += sw.dataSegCount
					p.tableEnd = sw.tableEnd
					p.saSwitch = true
					if sw.saBT != nil {
						buildOpts.report().Note("switch handover: Backtracking — start-anywhere find refused: " +
							startAnywhereRefusal(rp))
						buildOpts.report().switchTo(findKindBacktrack)
					} else {
						buildOpts.report().switchTo(findKindStartAny)
					}
				} else if strategy == findSwitch {
					buildOpts.report().Note("find: switch unavailable — today's find kept")
					buildOpts.report().findKind(findKindUnswitched, "the switch could not be built; today's find kept, without a work counter")
				}
				if p.notes.altRows() != nil {
					p.noteAltLitAnchorBranches(buildOpts.tableMemIdx)
				}
			}
		}
	} else if !dfaTooLarge {
		// needFindBody is false but we still need the DFA data segments (for match only).
		rawData, segCount := stripSegCount(dfaDataSegments(l, false, false))
		p.dataBytes = append(p.dataBytes, rawData...)
		p.dataSegCount += segCount
		p.tableEnd = l.tableEnd
	}

	if !needGroups {
		return p, nil
	}

	p.groupsExport = re.GroupsFunc // only set when groups_func explicitly requested

	// Neither can fail here: compile() above parsed this same string, and
	// returned for an unsupported rune under these same ByteMode and Unicode
	// options, on every path to this line. syntax.Compile never returns a
	// non-nil error (see its stdlib source).
	pt, _ := rp.parse()
	parsed := pt.re
	mp, _ := compileProg(pt)
	prog := mp.prog

	p.groupNames = extractGroupNames(parsed)

	// Whole-pattern single-capture shortcut. Only valid on the
	// find-wrapper composition path (captureBody re-traverses the
	// wrapper-supplied [start,end) substring, so group 0 there is always
	// (0,len) — a sole capture spanning the whole match is therefore
	// always (0,len) too, with no TDFA/BT re-walk needed). Native/anchored
	// paths above (where captureBody IS the exported groups function) are
	// out of scope and unaffected.
	//
	// !dfaStateLimitExceeded is required too: in that (rare, pathological)
	// case `anchored` is a conservative default, not a real answer — firing
	// this shortcut on an actually-anchored pattern would silently produce
	// wrong (0,len) captures instead of the correct native-anchored body.
	// Falling through to normal TDFA/BT capture construction is always
	// correct regardless of anchoring, just without this fast path.
	if !dfaStateLimitExceeded && !anchored && isWholePatternSingleCapture(parsed) {
		captures = "one capture, the whole match (no capture pass)"
		p.numGroups = 2
		p.captureBody = appendTrivialSingleCaptureCodeEntry(nil)
		p.affix = &[2]int32{}
		// winGlobal must be an explicit -1 here: the field's zero value
		// is 0, a real table-memory offset, and this path is !isTDFA &&
		// !anchored — exactly the combination the wrapper-emission call site
		// (compile.go, appendWrapperCodeEntry's winOff) treats as "read
		// p.winGlobal", so leaving it unset made the wrapper scribble an
		// 8-byte (origPtr,origEnd) scratch value over table-memory offset 0
		// on every groups() call. In a standalone module (tableMemIdx 0) that
		// memory IS the caller's own memory — offset 0 is the input buffer's
		// own base — so this corrupted the caller's input text in place; in
		// an embedded module (tableMemIdx 1) it corrupts the DFA table's own
		// base instead. Either way, the next find()/groups() call in the
		// same instance reads back garbage.
		// winGlobalP1 stays 0: not in window mode. No -1 to remember.
		return p, nil
	}
	// One capture between fixed literals: the same shortcut, the span
	// offset by the literals' bytes (affixSingleCapture).
	if !dfaStateLimitExceeded && !anchored {
		if pre, suf, ok := affixSingleCapture(parsed, rp.unicode()); ok {
			captures = "one capture, the match less its literal affixes (no capture pass)"
			p.numGroups = 2
			p.captureBody = appendAffixSingleCaptureCodeEntry(nil, pre, suf)
			p.affix = &[2]int32{int32(pre), int32(suf)} //nolint:gosec // a literal's length
			return p, nil
		}
	}

	if buildOpts.groupsPass > 0 && !anchored && p.addGroupsPass(mp, buildOpts.groupsPass, buildOpts) {
		return p, nil
	}

	// selTDFA is the table the selector already built to decide eligibility; it
	// is non-nil only when groupsEngine came back as EngineTDFA, so a
	// forceGroupsEngine override onto TDFA still falls through to a fresh build
	// below (CompileForced deliberately bypasses the eligibility gate, so the
	// selector may never have attempted a table for this pattern).
	//
	// A force onto BACKTRACKING reads NEITHER return value: groupsEngine is
	// overwritten and selTDFA is only consulted on the TDFA arm. Calling the
	// selector anyway means building a tagged DFA and throwing it away, which is
	// 94% to 98% of such a compile — 1.68 s of 1.78 s for a 41-instruction
	// pattern — and the harnesses that force Backtracking pay it per compile
	// (FuzzGroupsBothBodies three times per case, for its three budgets).
	// Every pattern that reaches here has a capture group: groups_func on one
	// without is refused at the top of compilePatternBody (ErrNoCaptureGroup).
	var groupsEngine EngineType
	var selTDFA *tdfaTable
	if forceGroupsEngine == EngineBacktrack {
		groupsEngine = EngineBacktrack
	} else {
		groupsEngine, selTDFA = selectBestEngineWithTDFA(mp, &buildOpts)
		if forceGroupsEngine != 0 {
			groupsEngine = forceGroupsEngine
		}
	}

	if groupsEngine == EngineTDFA {
		tt, ok := selTDFA, selTDFA != nil
		if !ok {
			tt, ok = newTDFA(mp, resolveMaxDFAStates(&buildOpts, mp.unicode()))
		}
		if ok && tt.numRegs > resolveMaxTDFARegs(&buildOpts) {
			ok = false
		}
		if !ok {
			// Fallback: TDFA limit exceeded during actual compilation (should match selector).
			groupsEngine = EngineBacktrack
		} else {
			p.isTDFA = true
			plainTT := tt
			tt = tdfaWithCharLoops(tt, mp, buildOpts.LikelyMode)
			tdfaBase := utils.PageAlign(p.tableEnd)
			tdfaLayout := buildDFALayout(dfaLayoutParams{
				skipFlag:             buildOpts.skipFlag,
				t:                    tt.dfaTable,
				tableBase:            tdfaBase,
				needFind:             false,
				leftmostFirst:        true,
				compiledDFAThreshold: resolveCompiledDFAThreshold(&buildOpts),
				useAcceptSideTable:   true,
				lmBareShufti:         false,
				lmNonMidShufti:       false,
				lmWideShufti:         false,
			})
			p.numGroups = tt.numGroups
			// A nil allocator DEGRADES here rather than panicking or inventing
			// one, and that is the deliberate opposite of the set path's answer
			// (see CompileSet). A pattern compiled alone is assembled by a
			// caller holding its own allocator, which never saw an allocation
			// made here — so a body reading an invented global would be one the
			// module never declares, and would not validate. Emitting the
			// no-channel form instead is always correct: the groups wrapper
			// then runs its per-slot rebasing pass, which is what every pattern
			// did before the channel existed.
			//
			// Only a body behind the groups wrapper needs the channel: the
			// anchored export is called with the caller's own ptr, so its
			// slots are already absolute.
			if !anchored && buildOpts.globals != nil {
				p.capStartGlobalP1 = int32(buildOpts.globals.Alloc()) + 1
			}
			p.captureBody, p.captureFallbackBody, p.captureFallbackCallOffs = tdfaCaptureBodies(tt, plainTT, tdfaLayout, buildOpts.tableMemIdx, anchored, p.capStartGlobal())
			// TDFA only needs the transition table (no stack/memo).
			p.tableEnd = tdfaLayout.tableEnd
			rawTDFA, cntTDFA := stripSegCount(dfaDataSegments(tdfaLayout, false, false))
			p.dataBytes = append(p.dataBytes, rawTDFA...)
			p.dataSegCount += cntTDFA
		}
	}

	if groupsEngine == EngineBacktrack {
		if !mp.lim.btFits(len(prog.Inst)) {
			return nil, newBTTooLarge("capture", len(prog.Inst),
				"TDFA could not take it (--verbose says why; a TDFA over max_dfa_states is one reason)", mp.lim)
		}
		bt := newBacktrack(mp)

		// Nothing is reserved in the tables for this body: its frame stack is
		// placed at call time, in the run-time scratch region, and grows with the
		// search (btGrowth) — and the fallback's memo and stack are sized at call
		// time too (bt_scratch.go). The tables stay page-aligned, as they were
		// when the stack sat directly after them.
		btBase := utils.PageAlign(p.tableEnd)
		numCapLocs := bt.numGroups * 2
		frameSize := 4 + numCapLocs*4 + 4 // pos, captures, retryPC

		plan := planBT(bt, buildOpts.BTWorkBudget)
		buildOpts.report().btBody(newBTBodyReport("capture", []string{"groups"}, bt, plan, int(frameSize), int(btStackStart(buildOpts.BTStackStart, int32(frameSize)))))

		// Window mode: patterns whose assertions are defined against the
		// true input edges (\b/\B, \A, \z, (?m:^), (?m:$)) get the match
		// extent through a PAIR OF MODULE GLOBALS, and the groups/batch-groups
		// wrappers stop narrowing (ptr,len) for them entirely — see
		// buildBacktrackBody, a past defect.
		// Only needed when this captureBody is composed behind a find
		// wrapper (!anchored); the native/anchored export already gets the
		// caller's real ptr/len and has no such gap.
		//
		// No table bytes are reserved for it. The budget check below used to
		// add 8 for the scratch slot the globals replaced; the addend outlived
		// the region, which is harmless only because it can merely reject and
		// eight bytes never decided a verdict.
		needWindow := !anchored && (btHasWordBoundary(prog) || btHasTextLineAnchors(prog))

		if err := checkBTMemoryBudget(btBase, 0); err != nil {
			return nil, err
		}

		// The window offsets are two module globals, so no table region is
		// reserved for them any more.
		winGlobal := int32(-1)
		if needWindow {
			if buildOpts.globals == nil {
				panic("compile: a window-mode Backtracking body needs the module's global allocator")
			}
			winGlobal = int32(buildOpts.globals.Alloc())
			buildOpts.globals.Alloc() // endOff, at winGlobal+1
		}
		p.tableEnd = btBase

		p.numGroups = bt.numGroups
		p.winGlobalP1 = winGlobal + 1
		// Absolute capture slots, for the same reason and by the same means as
		// the TDFA body: only when this body sits behind the groups wrapper and
		// is NOT in window mode, which already writes absolute slots of its own.
		// A nil allocator degrades to the no-channel form here too — see the
		// TDFA site above for why that, and not a panic, is the right answer on
		// the pattern path.
		if !anchored && !needWindow && buildOpts.globals != nil {
			p.capStartGlobalP1 = int32(buildOpts.globals.Alloc()) + 1
		}
		if plan.force {
			p.captureBody, p.captureFallbackCallOffs = btTailCallBody(3)
		} else {
			// The same scratch globals as the fallback: the two bodies share
			// the region, one after the other.
			growth := &btGrowth{
				scratch: buildOpts.btScratch(),
				start:   btStackStart(buildOpts.BTStackStart, int32(frameSize)),
			}
			bt.search = btSearchFor(&buildOpts)
			p.captureBody, p.captureFallbackCallOffs = appendBacktrackCodeEntry(nil, bt, int32(frameSize), anchored, buildOpts.tableMemIdx, winGlobal, p.capStartGlobal(), plan.k, plan.fallback, nil, nil, false, growth)
			if bt.search != nil && (plan.k > 0 || plan.fallback) {
				p.btSearch, p.btSearchG = true, bt.search.g
			}
			bt.search = nil
		}
		if plan.fallback {
			// The same globals and frame layout as the fast body; its own
			// run-time memory.
			scratch := buildOpts.btScratch()
			p.captureFallbackBody, _ = appendBacktrackCodeEntry(nil, bt, int32(frameSize), anchored, buildOpts.tableMemIdx, winGlobal, p.capStartGlobal(), 0, false, &scratch, nil, false, nil)
		}
	}

	return p, nil
}

// moduleDeclPages is the minimum a module's own memory declares: the pages its
// tables span, plus, for a component, one for the allocator's free-list heads,
// which sit at the static top and are written without a bounds check.
func moduleDeclPages(memPages int32, component bool) int32 {
	if component {
		return memPages + 1
	}
	return memPages
}

// appendMemoryLimits appends one memory's limits: the minimum, and the maximum
// when max_memory set one. With no maximum the bytes are the ones every module
// has always had.
func appendMemoryLimits(b []byte, minPages int32, maxPages uint32) []byte {
	if maxPages == 0 {
		b = append(b, 0x00) // flags: no maximum
		return utils.AppendULEB128(b, uint32(minPages))
	}
	b = append(b, 0x01) // flags: a maximum follows
	b = utils.AppendULEB128(b, uint32(minPages))
	return utils.AppendULEB128(b, maxPages)
}

// assembleModule builds a single WASM module from multiple compiled patterns.
// standalone=true: module defines its own memory.
// standalone=false: module imports memory from "main" (for wasm-merge).
// Both modes emit active data segments; in non-standalone mode the host stub's
// reservation variable ensures the host runtime declares enough initial memory.
// assembleModule emits the core WASM module.
//
// opts carries the component configuration; its ZERO VALUE MEANS MODULE, so
// every call site that predates components passes asmOpts{} and gets today's
// bytes exactly — which `make byteident` is the proof of.
func assembleModule(patterns []*compiledPattern, memPages int32, standalone bool, globals *moduleGlobals, opts asmOpts) []byte {
	// Pre-collect data segments.
	totalSegs := 0
	var rawData []byte
	for _, p := range patterns {
		totalSegs += p.dataSegCount
		rawData = append(rawData, p.dataBytes...)
	}

	// A component with an ITERATING export imports the `[resource-new]` canon
	// builtin once per resource, and a function import occupies a function
	// index — so every DEFINED function starts past them, pattern bodies
	// included. Their internal `call` targets all derive from baseIdx, so the
	// offset reaches them without any emitter knowing about it.
	// Under wasi: 0.3.0 each stream resource also imports the three builtins
	// it reads its input stream with, after every `[resource-new]`.
	numFuncImports := 0
	var resources []patternResource
	if opts.Component {
		resources = orderedPatternResources(patterns, opts.PatternResources, 0)
		numFuncImports = len(resources) + streamInputImports(resources)
	}

	// Pass 1: assign base function indices, past the imports.
	baseIdx, definedTotal := patternBaseIndices(patterns)
	for i := range baseIdx {
		baseIdx[i] += numFuncImports
	}
	total := numFuncImports + definedTotal

	// Component adapters are APPENDED after every pattern function, so no
	// baseIdx and no per-pattern offset moves. Their own indices start at
	// `total`: cabi_realloc, then cm_free, then cm_post, then one adapter each.
	var adapters []componentAdapter
	reallocIdx, freeIdx, postIdx, firstAdapterIdx := -1, -1, -1, -1
	if opts.Component {
		adapters = componentAdapters(patterns, opts.ExportNames, opts.PatternResources, numFuncImports, len(resources))
		reallocIdx = total
		freeIdx = total + 1
		postIdx = total + 2
		firstAdapterIdx = total + 3
		total += 3 + len(adapters)
	}
	// The embedded search setter (search_notes.go) is the last function.
	searchG, searchKind := searchExportFor(globals, standalone, opts.Component)
	searchSetterIdx := -1
	if searchKind == searchExportSetter {
		searchSetterIdx = total
		total++
	}

	var out []byte
	out = append(out, 0x00, 0x61, 0x73, 0x6D)
	out = append(out, 0x01, 0x00, 0x00, 0x00)

	// Type section: 4 fixed types (match, find, capture/groups, and
	// alt-lit-anchor's forward_verify_i), plus an
	// optional 5th (the batch find/groups wrapper signature) — added
	// only when some pattern actually has a batch export, so modules with
	// no batch export (including LikelyMatch modules where every pattern's
	// batch shape is out of v1 scope) don't pay its few bytes. Nothing else
	// ever references type index 4, so omitting it is always safe.
	// (A different 4th type — for the LNM non-mid bulk-skip helper — was
	// removed; this is an unrelated, newly-added type reusing the same
	// slot number.)
	anyBatch := false
	for _, p := range patterns {
		if p.batchFindExport != "" || p.batchGroupsExport != "" {
			anyBatch = true
			break
		}
	}
	typeSection := []byte{
		0x04,
		0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F, // type 0: (i32,i32)→i32
		0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7E, // type 1: (i32,i32)→i64
		0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 2: (i32,i32,i32)→i32
		0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x01, 0x7E, // type 3: (i32,i32,i32)→i64 — alt-lit-anchor forward_verify_i
	}
	numTypes := 4
	if anyBatch {
		typeSection = append(typeSection,
			0x60, 0x05, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F) // (i32×5)→i32 — batch wrapper
		numTypes++
	}
	// (i32,i32,i32,i32)→i32 — the groups/named-groups export with a `from`
	// position. Appended AFTER the batch type so that type's index
	// does not move. Emitted only when some pattern exports groups.
	groupsFromTypeIdx := -1
	if anyGroupsExport(patterns) {
		groupsFromTypeIdx = numTypes
		typeSection = append(typeSection,
			0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F)
		numTypes++
	}
	// cabi_realloc has the same (i32,i32,i32,i32)→i32 shape as the groups-from
	// wrapper, so it reuses that type when one is already declared and adds it
	// otherwise. cm_post's (i32)→() has no existing equivalent.
	reallocTypeIdx, postTypeIdx := -1, -1
	if opts.Component {
		reallocTypeIdx = groupsFromTypeIdx
		if reallocTypeIdx < 0 {
			reallocTypeIdx = numTypes
			typeSection = append(typeSection,
				0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F)
			numTypes++
		}
		postTypeIdx = numTypes
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x00)
		numTypes++
	}
	// (i32)→i32 — a resource's `next`, and the `[resource-new]` builtin it is
	// imported with. Declared only when the config has an iterating export, so
	// a component with nothing but `match` is unchanged.
	nextTypeIdx := -1
	if opts.Component && numFuncImports > 0 {
		nextTypeIdx = numTypes
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x01, 0x7F)
		numTypes++
	}
	// ()→i32 — a stream resource's constructor (component_stream.go).
	streamCtorTypeIdx := -1
	if anyStreamAdapter(adapters) {
		streamCtorTypeIdx = numTypes
		typeSection = append(typeSection, 0x60, 0x00, 0x01, 0x7F)
		numTypes++
	}
	setterTypeIdx := -1
	if searchSetterIdx >= 0 {
		setterTypeIdx = numTypes
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x00) // (i32)→()
		numTypes++
	}
	// The stream types, declared only when a stream needs them.
	st := streamTypesFor(patterns)
	streamPushTypeIdx, streamI32TypeIdx, streamNextTypeIdx := -1, -1, -1
	if st.oneShotPush {
		streamPushTypeIdx = numTypes
		typeSection = append(typeSection, 0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7E) // (i32×4)→i64
		numTypes++
	}
	if st.find {
		streamI32TypeIdx, streamNextTypeIdx = numTypes, numTypes+1
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x01, 0x7F, // (i32)→i32
			0x60, 0x06, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F) // (i32×6)→i32
		numTypes += 2
	}
	typeSection[0] = byte(numTypes)
	out = appendSection(out, 1, typeSection)

	// Import section (embedded only): import "main" memory as memory[0].
	// In the merged binary, main keeps memory[0] and our own memory becomes memory[1].
	// Input data loads use implicit memory[0]; DFA table loads use explicit memory[1].
	//
	// A COMPONENT never imports memory — it owns its own — but it does import
	// one `[resource-new]` canon builtin per iterating export, which is what a
	// constructor calls to turn its representation into a handle. Returning the
	// representation instead type-checks, builds, and traps at the first use
	// with "unknown handle index".
	if !standalone || numFuncImports > 0 {
		var importSec []byte
		n := 0
		if !standalone {
			n++
		}
		n += numFuncImports
		importSec = utils.AppendULEB128(importSec, uint32(n))
		if !standalone {
			importSec = appendString(importSec, "main")   // module name
			importSec = appendString(importSec, "memory") // field name
			importSec = append(importSec, 0x02)           // kind: memory
			importSec = append(importSec, 0x00)           // limits flags: no max
			importSec = append(importSec, 0x00)           // min = 0 pages
		}
		// Same order as orderedPatternResources, which is what makes each
		// constructor's import index the one the adapter list assigned it.
		for _, r := range resources {
			importSec = appendString(importSec, r.res.ResourceImport)
			importSec = appendString(importSec, r.res.ResourceNew)
			importSec = append(importSec, 0x00) // kind: function
			importSec = utils.AppendULEB128(importSec, uint32(nextTypeIdx))
		}
		importSec = appendStreamInputImports(importSec, resources, 0x02, nextTypeIdx, postTypeIdx)
		out = appendSection(out, 2, importSec)
	}

	// Function section: pattern functions only.
	// Walks funcLayout, so the entries here cannot drift from what funcCount
	// counted or what the code section emits. Only the
	// TYPE INDEX is decided per assembler, because the two modules have
	// different type tables.
	singlePatternSlotType := map[funcSlotKind]byte{
		slotMatch:             0x00, // (i32,i32)→i32
		slotAltBackScan:       0x00,
		slotAltForwardVerify:  0x03, // (i32,i32,i32)→i64
		slotAltDispatch:       0x01, // (i32,i32)→i64
		slotLitAnchorBackScan: 0x00,
		slotLitAnchorFind:     0x01,
		slotFind:              0x01,
		slotFindNeutral:       0x01, // same (i32,i32)→i64 shape as the body it twins
		slotFindMarked:        0x01,
		slotCapture:           0x02, // (i32,i32,i32)→i32
		slotGroupsWrapper:     0x02,
		// A fallback has its fast body's signature.
		slotMatchFallback:         0x00,
		slotFindFallback:          0x01,
		slotCaptureFallback:       0x02,
		slotBatchFind:             0x04, // (i32×5)→i32
		slotBatchGroups:           0x04,
		slotFindWrapper:           0x03,
		slotGroupsFromWrapper:     byte(groupsFromTypeIdx), // (i32×4)→i32
		slotPrefixMatch:           0x00,                    // (i32,i32)→i32
		slotSAFwd:                 0x00,
		slotSARev:                 0x00,
		slotSAGlue:                0x01,
		slotSADispatch:            0x01,
		slotSARevCtx:              0x02,
		slotSABT:                  0x01,
		slotSABTFallback:          0x01,
		slotFindFallbackMemo:      0x01,
		slotSABTFallbackMemo:      0x01,
		slotStreamMatchOpen:       0x00, // (a, a_size)→i32
		slotStreamMatchPush:       byte(streamPushTypeIdx),
		slotStreamMatchFinish:     0x01, // (a, out)→i64
		slotStreamMatchRebase:     0x00, // (a, y)→i32
		slotStreamFindOpen:        0x00,
		slotStreamFindDiscardable: byte(streamI32TypeIdx),
		slotStreamFindPush:        0x02, // (a, dropped, written)→i32
		slotStreamFindNext:        byte(streamNextTypeIdx),
		slotStreamFindFinish:      byte(streamI32TypeIdx),
		slotStreamFindRebase:      0x00,
		slotStreamJumpScan:        0x02, // (a, bias, list)→i32
		slotStreamJumpDecide:      0x02, // (a, bias, row)→i32
		slotStreamSubOpen:         0x00,
		slotStreamSubDiscardable:  byte(streamI32TypeIdx),
		slotStreamSubPush:         0x02,
		slotStreamSubNext:         byte(streamNextTypeIdx),
		slotStreamSubFinish:       byte(streamI32TypeIdx),
		slotStreamSubRebase:       0x02, // (a, y, apply)→i32
	}
	var fs []byte
	// `total` counts every function index INCLUDING the imported builtins; the
	// function section declares only the defined ones.
	fs = utils.AppendULEB128(fs, uint32(total-numFuncImports))
	for _, p := range patterns {
		for _, slot := range p.funcLayout() {
			t, ok := singlePatternSlotType[slot.kind]
			if !ok {
				panic("compile: no type index for function slot kind")
			}
			fs = append(fs, t)
		}
	}
	if opts.Component {
		// cm_free and cm_post share the (i32)→() shape.
		fs = append(fs, byte(reallocTypeIdx), byte(postTypeIdx), byte(postTypeIdx))
		for _, a := range adapters {
			switch a.kind {
			case adapterMatch:
				fs = append(fs, 0x00) // (i32,i32)→i32
			case adapterPatCtor:
				fs = append(fs, 0x02) // (ptr, len, start) → handle
			case adapterPatFindNext, adapterPatGroupsNext:
				fs = append(fs, byte(nextTypeIdx)) // (rep) → retptr
			case adapterPatDtor:
				fs = append(fs, byte(postTypeIdx)) // (rep) → ()
			case adapterStreamCtor, adapterStreamPush, adapterStreamNext, adapterStreamFinish, adapterStreamRebase, adapterStreamDtor:
				fs = append(fs, byte([]int{streamCtorTypeIdx, 0x02, nextTypeIdx, 0x00, postTypeIdx}[a.streamType()]))
			default:
				fs = append(fs, 0x02) // (i32,i32,i32)→i32 — find and groups alike
			}
		}
	}
	if searchSetterIdx >= 0 {
		fs = append(fs, byte(setterTypeIdx))
	}
	out = appendSection(out, 3, fs)

	// Memory section: own memory for both standalone and embedded.
	// standalone modules export it; embedded modules do not (wasm-merge renumbers).
	{
		var mem []byte
		mem = append(mem, 0x01) // one memory
		mem = appendMemoryLimits(mem, moduleDeclPages(memPages, opts.Component), opts.MaxPages)
		out = appendSection(out, 5, mem)
	}

	// Global section: the find-from channel (see find_from.go). Emitted
	// whenever some pattern contributes a find function, so that a body which
	// reads the global can never end up in a module that failed to declare
	// it — that pairing is a WASM VALIDATION error, caught at load by every
	// harness, rather than a silent read of the wrong thing.
	if globals == nil {
		globals = &moduleGlobals{}
	}
	// The component allocator's two globals, allocated here so they land in the
	// section emitted immediately below. See component.go for the layout.
	//
	// classHeadsBase is the static top — everything BELOW it is DFA tables
	// written by data segments — and the heap proper starts past the free-list
	// head array. The memory section above declares one extra page for
	// components precisely so that array is in bounds before the first
	// allocation grows anything.
	heapGlobal, callListGlobal := uint32(0), uint32(0)
	staticTop := memPages * 65536
	classHeadsBase := staticTop
	if opts.Component {
		heapGlobal = componentHeapGlobal(globals, staticTop)
		callListGlobal = globals.AllocInit(0)
	}
	scratch, exportScratch := placeBTScratch(globals, staticTop, standalone, opts.Component)
	// The module's own search state for callers that hand none over
	// (default_search.go): its globals before the section is written.
	assignDefaults(newDefaultModule(globals, standalone, opts.Component), patterns, nil)
	if moduleUsesFindFrom(patterns) || globals.Count() > 1 {
		out = appendSection(out, 6, globals.Section())
	}

	// Export section.
	numExports := 0
	if standalone {
		numExports++
	}
	if exportScratch {
		numExports++
	}
	if searchKind != searchExportNone {
		numExports++
	}
	for _, p := range patterns {
		matchOff, _, findOff, _, _ := p.offsets()
		if p.matchExport != "" && matchOff >= 0 {
			numExports++
		}
		if p.findExport != "" && findOff >= 0 {
			numExports++
		}
		if p.hasGroupsFromWrapper() {
			numExports++
		}
		if p.batchFindExport != "" {
			numExports++
		}
		if p.batchGroupsExport != "" {
			numExports++
		}
		names, _ := p.streamExports()
		numExports += len(names)
	}
	if opts.Component {
		// cabi_realloc, plus one canonical name and one cabi_post_ name per
		// adapter. Every post name points at the SAME function: a WASM function
		// may be exported under any number of names, so one shared reset body
		// serves them all.
		numExports++
		for _, a := range adapters {
			numExports++
			if a.kind.needsPost() {
				numExports++
			}
		}
	}
	var es []byte
	es = utils.AppendULEB128(es, uint32(numExports))
	if standalone {
		es = appendString(es, "memory")
		es = append(es, 0x02, 0x00)
	}
	if exportScratch {
		es = appendBTScratchExport(es, scratch)
	}
	if searchKind != searchExportNone {
		es = appendSearchExport(es, searchKind, searchG, searchSetterIdx)
	}
	for i, p := range patterns {
		base := baseIdx[i]
		matchOff, _, findOff, _, _ := p.offsets()
		if p.matchExport != "" && matchOff >= 0 {
			es = appendString(es, p.matchExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+matchOff))
		}
		if p.findExport != "" && findOff >= 0 {
			// What gets exported is the (ptr, len, from) wrapper, not the
			// two-argument body it fronts.
			es = appendString(es, p.findExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+p.findWrapperOffset()))
		}
		gFromOff := p.groupsFromWrapperOffsets()
		if p.hasGroupsFromWrapper() {
			// The (ptr, len, out_ptr, from) wrapper, not the body it fronts.
			es = appendString(es, p.groupsExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+gFromOff))
		}
		batchFindOff, batchGroupsOff := p.batchOffsets()
		if p.batchFindExport != "" && batchFindOff >= 0 {
			es = appendString(es, p.batchFindExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+batchFindOff))
		}
		if p.batchGroupsExport != "" && batchGroupsOff >= 0 {
			es = appendString(es, p.batchGroupsExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+batchGroupsOff))
		}
		es = p.appendStreamExports(es, base)
	}
	if opts.Component {
		// The raw exports above are KEPT. They are unreachable from a component
		// host — `component new` exposes only what the WIT declares — but they
		// cost a few bytes and they keep the core module drivable by the
		// module-path harnesses after `wasm-tools component unbundle`.
		es = appendString(es, "cabi_realloc")
		es = append(es, 0x00)
		es = utils.AppendULEB128(es, uint32(reallocIdx))
		for i, a := range adapters {
			es = appendString(es, a.export)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(firstAdapterIdx+i))
			if !a.kind.needsPost() {
				continue
			}
			es = appendString(es, "cabi_post_"+a.export)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(postIdx))
		}
	}
	out = appendSection(out, 7, es)

	// Code section. Defined functions only — `total` counts the imported canon
	// builtins too.
	var cs []byte
	cs = utils.AppendULEB128(cs, uint32(total-numFuncImports))
	for i, p := range patterns {
		opts.owners.mark(len(cs), p.ownerName())
		base := baseIdx[i]
		matchOff, backwardScanOff, findOff, captureOff, wrapperOff := p.offsets()
		if p.matchBody != nil {
			cs = p.appendMatchBodies(cs, base+matchOff)
		}
		if p.altLitAnchorBranches != nil {
			for _, br := range p.altLitAnchorBranches {
				cs = append(cs, br.backScanBody...)
				cs = append(cs, br.forwardVerifyBody...)
			}
			// Generate the dispatcher body now that function indices are known.
			tableMemIdx := 0
			if !standalone {
				tableMemIdx = 1
			}
			branchFuncIdxs := make([]altLitAnchorFuncIdx, len(p.altLitAnchorBranches))
			for j := range p.altLitAnchorBranches {
				backOff, fwdOff := p.altLitAnchorBranchFuncIdx(j)
				branchFuncIdxs[j] = altLitAnchorFuncIdx{backScan: base + backOff, forwardVerify: base + fwdOff}
			}
			altDispatchBody, altDispatchMode := buildAltLitAnchorFindBody(p, branchFuncIdxs, tableMemIdx)
			p.findFromMode = altDispatchMode
			cs = utils.AppendULEB128(cs, uint32(len(altDispatchBody)))
			cs = append(cs, altDispatchBody...)
		} else if p.litAnchorBackScanBody != nil {
			cs = append(cs, p.litAnchorBackScanBody...)
			// Generate lit_anchor_find body now that function indices are known.
			tableMemIdx := 0
			if !standalone {
				tableMemIdx = 1
			}
			litAnchorFindBody, litAnchorMode := buildLitAnchorFindBody(p.litAnchorFindTable, p.litAnchorFindLayout, p, base+backwardScanOff, tableMemIdx)
			p.findFromMode = litAnchorMode
			cs = utils.AppendULEB128(cs, uint32(len(litAnchorFindBody)))
			cs = append(cs, litAnchorFindBody...)
		} else if p.findBody != nil {
			// LNM non-mid bulk-skip helper call-site patching was here —
			// see archive Section 16.
			cs = p.appendFindBodyWithTwin(cs, base+p.todayFindOff())
		}
		cs = p.appendStartAnywhereBodies(cs, base)
		if p.captureBody != nil {
			cs = p.appendCaptureBodies(cs, base+captureOff)
			if p.hasGroupsWrapper() {
				wrapperTableMemIdx := 0
				if !standalone {
					wrapperTableMemIdx = 1
				}
				winOff := int32(-1)
				if !p.isTDFA {
					winOff = p.winGlobal()
				}
				cs = appendWrapperCodeEntry(cs, base+findOff, base+captureOff, p.shortCaptureFuncIdx(base), p.numGroups, wrapperTableMemIdx, winOff, p.capStartGlobal(), p.twinRouteFor(findOff))
			}
		}
		// LNM non-mid bulk-skip helper body append was here —
		// see archive Section 16.
		if p.batchFindExport != "" {
			cs = appendBatchFindWrapperCodeEntry(cs, base+findOff, p.findFromMode, p.defBatchFind, p.twinRouteFor(findOff))
		}
		if p.batchGroupsExport != "" {
			if p.anchored {
				// Path B: captureBody IS the exported groups
				// function — no separate find function to compose over.
				cs = appendBatchLitChainGroupsWrapperCodeEntry(cs, base+captureOff, p.numGroups, p.outGroups(), p.captureFromMode, p.minLen)
			} else {
				batchTableMemIdx := 0
				if !standalone {
					batchTableMemIdx = 1
				}
				winOff := int32(-1)
				if !p.isTDFA {
					winOff = p.winGlobal()
				}
				cs = appendBatchGroupsWrapperCodeEntry(cs, base+findOff, base+captureOff, p.numGroups, p.outGroups(), batchTableMemIdx, winOff, p.findFromMode, p.capStartGlobal(), p.minLen, p.defBatchGroups, p.twinRouteFor(findOff))
			}
		}
		if p.hasFindFunc() {
			if p.findFromMode == ffUnset {
				panic("compile: pattern contributes a find function but no findFromMode was recorded — " +
					"a find emitter bypassed setFind (see find_from.go)")
			}
			checkStartRule(p.startRule, p.findFromMode)
			cs = appendFindFromWrapperCodeEntry(cs, base+findOff, p.findFromMode, p.minLen, p.defFind, p.twinRouteFor(findOff))
		}
		if p.hasGroupsFromWrapper() {
			inner, anchoredOnly := base+wrapperOff, false
			if p.anchored {
				// The export IS captureBody. Whether it can only match at 0
				// is captureFromMode's to say — the lit-chain A.3 bodies
				// SCAN, and answering their every nonzero `from` with -1 lost
				// every match after the first.
				inner = base + captureOff
				anchoredOnly = p.captureFromMode == ffAnchoredZeroOnly
			}
			assertGroupsFromWrapperMode(p, anchoredOnly)
			cs = appendGroupsFromWrapperCodeEntry(cs, inner, anchoredOnly, p.defGroups, p.numGroups, p.outGroups())
		}
		if p.prefixMatch {
			cs = appendPrefixMatchCodeEntry(cs, base+p.findWrapperOffset(), globals)
		}
		if p.stream != nil {
			opts.owners.markStream(len(cs), p.ownerName())
		}
		cs = p.appendStreamBodies(cs, tableMemIdxFor(standalone), base, globals)
	}
	opts.owners.mark(len(cs), "")
	if opts.Component {
		cs = appendCodeEntry(cs, buildComponentReallocBody(heapGlobal, callListGlobal, classHeadsBase))
		cs = appendCodeEntry(cs, buildComponentFreeBody(heapGlobal, classHeadsBase))
		cs = appendCodeEntry(cs, buildComponentPostBody(callListGlobal, freeIdx))
		for _, a := range adapters {
			switch a.kind {
			case adapterMatch:
				cs = appendCodeEntry(cs, buildMatchAdapterBody(reallocIdx, a.funcIdx))
			case adapterFind:
				cs = appendCodeEntry(cs, buildFindAdapterBody(reallocIdx, a.funcIdx))
			case adapterGroups:
				cs = appendCodeEntry(cs, buildGroupsAdapterBody(reallocIdx, a.funcIdx, a.numGroups))
			default:
				cs = appendCodeEntry(cs, buildPatternAdapterBody(a, reallocIdx, freeIdx, callListGlobal, heapGlobal, classHeadsBase))
			}
		}
	}
	if searchSetterIdx >= 0 {
		cs = appendCodeEntry(cs, searchSetterBody(searchG))
	}
	return appendCodeAndData(out, cs, rawData, totalSegs, standalone, opts.keepUnreadTables)
}

// ownerName is how a message about one of p's function bodies names p.
func (p *compiledPattern) ownerName() string {
	if p.stream != nil && p.stream.set != nil {
		return fmt.Sprintf("set %q", p.stream.set.name)
	}
	return fmt.Sprintf("pattern %q", p.label)
}

// Compile compiles multiple regexp patterns to a single WASM module.
//   - standalone=false: module imports "main" memory as memory[0] (input) and declares its own memory for DFA tables (becomes memory[1] after wasm-merge)
//   - standalone=true:  module declares its own memory and exports it as "memory" (for JS/TS/browser direct use)
//   - tableBase: starting address for DFA/capture tables within the module's memory; use 0 for
//     embedded modules (tables start at address 0 of own memory). Callers like re2test/perftest
//     pass a non-zero value to reserve low pages for their own test input buffers.
//
// All patterns must compile successfully; any error stops compilation immediately.
func Compile(patterns []config.PatternEntry, tableBase int64, standalone bool, userOpts ...CompileOptions) ([]byte, int64, error) {
	var opts CompileOptions
	if len(userOpts) > 0 {
		opts = userOpts[0]
	}
	return compileAll(patterns, tableBase, standalone, 0, opts)
}

// CompileForced is like Compile, but overrides engine selection for the
// capture path (groups_func / named_groups_func) of every pattern that
// requests one, forcing forceGroupsEngine (EngineTDFA or EngineBacktrack)
// instead of letting selectBestEngine choose. Pass 0 for forceGroupsEngine
// to get ordinary auto-selection (equivalent to Compile).
//
// This has no effect on match_func/find_func: those have no independent
// engine-selection axis (always DFA, with Backtracking only as an overflow
// fallback when the DFA exceeds CompileOptions.MaxDFAStates/MaxDFAMemory —
// see the MaxDFAStates doc comment for forcing that path instead). It also
// has no effect on capture-path patterns that hit one of compilePattern's
// literal-chain fast paths (analyseLitChainGroupsRange and friends), which
// bypass selectBestEngine entirely.
func CompileForced(patterns []config.PatternEntry, tableBase int64, standalone bool, forceGroupsEngine EngineType, userOpts ...CompileOptions) ([]byte, int64, error) {
	if forceGroupsEngine != 0 && forceGroupsEngine != EngineTDFA && forceGroupsEngine != EngineBacktrack {
		return nil, 0, fmt.Errorf("CompileForced: forceGroupsEngine must be 0, EngineTDFA, or EngineBacktrack, got %v", forceGroupsEngine)
	}
	var opts CompileOptions
	if len(userOpts) > 0 {
		opts = userOpts[0]
	}
	return compileAll(patterns, tableBase, standalone, forceGroupsEngine, opts)
}

func compileAll(patterns []config.PatternEntry, tableBase int64, standalone bool, forceGroupsEngine EngineType, opts CompileOptions) ([]byte, int64, error) {
	defer opts.Report.startProgress()()
	if !standalone {
		opts.tableMemIdx = 1
		// A component's allocator grows memory 0 and its exported "memory" is
		// what the canonical ABI lowers into; embedded modules IMPORT memory 0
		// from the host and keep their own as memory 1, so neither holds. This
		// is a caller error, not a config one: CmdCompile forces standalone
		// under `wasm_format: component`.
		if opts.Component {
			return nil, 0, errComponentNeedsStandalone
		}
	}
	if err := opts.asmOpts(nil).validate(); err != nil {
		return nil, 0, err
	}
	if err := validateBTWorkBudget(opts.BTWorkBudget); err != nil {
		return nil, 0, err
	}
	// One allocator per module, created before the loop so every pattern draws
	// from the same counter and the assembler below declares exactly what they
	// allocated.
	globals := &moduleGlobals{wantEpoch: standalone && !opts.Component}
	opts.globals = globals
	var compiled []*compiledPattern
	// A base past int32 loses its high bits outright (8 GiB lays the tables
	// out at 0); one inside it wraps only the tables that reach past it, which
	// the assembled module's data segments show below.
	if tableBase < 0 || tableBase > math.MaxInt32 {
		return nil, 0, fmt.Errorf("%w: the table base is %d", ErrTablesOutOfRange, tableBase)
	}
	cur := tableBase
	for _, entry := range patterns {
		re, prefix := prefixMatchEntry(entry)
		restOpts, alone := prefixRestOpts(re, prefix, false, opts)
		p, err := compilePattern(re, cur, forceGroupsEngine, restOpts)
		if err != nil {
			return nil, 0, patternError(re, err)
		}
		if alone {
			// It has no report entry and no code: its owner mark must not
			// take the entry its prefix match reports under the same name
			// (report.go noteCode).
			p.label = ""
		}
		// Batch find/groups export trigger. Sole
		// trigger for batchFindExport/batchGroupsExport — independent of
		// LikelyMode. find_func is always eligible; groups_func is eligible
		// for both the composed (!anchored) and native lit-chain (anchored,
		// "Path B") shapes — see the compiledPattern field doc.
		if hasBatchHint(re.Hints) {
			if p.findExport != "" {
				p.batchFindExport = p.findExport + "_batch"
			}
			if p.groupsExport != "" {
				p.batchGroupsExport = p.groupsExport + "_batch"
			}
		}
		compiled = append(compiled, p)
		if p.tableEnd > cur {
			cur = utils.PageAlign(p.tableEnd)
		}
		if prefix != nil {
			// The match_prefix match_func: its own pattern, after this one.
			q, err := compilePrefixMatch(*prefix, entry, alone, cur, opts)
			if err != nil {
				return nil, 0, patternError(entry, err)
			}
			compiled = append(compiled, q)
			if q.tableEnd > cur {
				cur = utils.PageAlign(q.tableEnd)
			}
		}
	}
	fillSearchSizes(compiled, opts.searchSizes)
	if len(compiled) == 0 {
		return nil, tableBase, nil
	}
	lastTableEnd := compiled[len(compiled)-1].tableEnd
	memPages := int32(utils.PageAlign(lastTableEnd) / 65536)
	if memPages < 1 {
		memPages = 1
	}
	asm := opts.asmOpts(nil)
	maxPages, err := memoryMaxPages(opts.MaxMemory, moduleDeclPages(memPages, opts.Component),
		btRunPages(globals, opts.BTStackStart, standalone, opts.Component))
	if err != nil {
		return nil, 0, err
	}
	asm.MaxPages = maxPages
	var owners codeOwners
	asm.owners = &owners
	w := assembleModule(compiled, memPages, standalone, globals, asm)
	if err := checkFunctionSizes(w, owners); err != nil {
		return nil, 0, err
	}
	opts.Report.noteCode(w, owners)
	// A table whose int32 address wrapped is a segment at a negative offset;
	// literal-anchored tables are laid out here, at assembly, so this is the
	// one place every table's address is known.
	if low, high, err := utils.DataSegmentBounds(sectionContent(w, 11)); err == nil && (low < 0 || high > math.MaxInt32+1) {
		return nil, 0, fmt.Errorf("%w: tables from the base %d reach past it", ErrTablesOutOfRange, tableBase)
	}
	opts.Report.noteModule(globals)
	return w, lastTableEnd, nil
}

// CmdCompile compiles all regexp patterns (and optional sets) from cfg to a
// single WASM module. When cfg.Sets is non-empty, CompileFile is used instead
// of the bare Compile path, so set-match functions are included in the output.
// output is the output path (absolute, relative to cwd, or "-" for stdout).
// Mode is auto-selected from cfg.Output: empty → standalone; non-empty → embedded.
func CmdCompile(cfg config.BuildConfig, output string) error {
	return CmdCompileVerbose(cfg, output, nil)
}

// CompileModule compiles cfg to the module `compile` writes, in memory: the
// standalone or embedded module its `output:` key selects, with the import
// module section an embedded one carries. rep (non-nil) records what was
// decided, for --verbose and `regexped check`.
func CompileModule(cfg config.BuildConfig, rep *Reporter) ([]byte, error) {
	var wasmBytes []byte
	if len(cfg.Sets) > 0 {
		var err error
		var diags []SetDiag
		wasmBytes, _, diags, err = compileFileDiagReport(cfg, cfg.Output, CompileSetOptions{}, rep)
		if err != nil {
			return nil, fmt.Errorf("compile: %w", err)
		}
		rep.Sets = diags
	} else {
		compOpts := CompileOptions{
			MaxDFAStates:      int(cfg.MaxDFAStates),
			MaxBTInstructions: int(cfg.MaxBTInstructions),
			MaxTDFARegs:       int(cfg.MaxTDFARegs),
			MaxMemory:         cfg.MaxMemory,
			Report:            rep,
		}
		standalone := cfg.Output == ""
		var err error
		wasmBytes, _, err = Compile(cfg.Patterns, 0, standalone, compOpts)
		if err != nil {
			return nil, fmt.Errorf("compile: %w", err)
		}
	}
	// An embedded module records the module name its stubs import from, which
	// is what `regexped merge` names it by (abi.ImportModuleSection).
	if cfg.Output != "" && cfg.ImportModule != "" {
		wasmBytes = appendImportModuleSection(wasmBytes, cfg.ImportModule)
	}
	rep.NoteCompile(cfg, wasmBytes, false)
	return wasmBytes, nil
}

// CmdCompileVerbose is CmdCompile that, when report is non-nil, writes the
// full report to it as text (CmdCompileReport).
func CmdCompileVerbose(cfg config.BuildConfig, output string, report io.Writer) error {
	return CmdCompileReport(cfg, output, report, VerboseFull, VerbosePlain)
}

// CmdCompileReport is CmdCompile that, when report is non-nil, writes the
// --verbose report to it at level, in format.
//
// Separate from --debug on purpose: that flag raises the slog level to diagnose
// the COMPILER, whereas this reports on the user's PATTERNS. It exists because
// two outcomes a user must act on are otherwise silent — a pattern demoted to
// Backtracking by a state limit, and a pattern dropped from a set.
func CmdCompileReport(cfg config.BuildConfig, output string, report io.Writer, level VerboseLevel, format VerboseFormat) error {
	if err := cfg.CheckWasi(); err != nil {
		return err
	}
	if output != "-" {
		// As `generate` and a component compile do: a build that names a
		// directory not made yet should not fail at its last step.
		if err := ownership.MkdirAll(filepath.Dir(output), 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", filepath.Dir(output), err)
		}
	}
	outPath := output
	slog.Info("Compiling patterns", "count", len(cfg.Patterns), "output", outPath)

	// Always a Reporter: it only records, and WarnUnboundedMemory reads what
	// the compile found. It is written only under --verbose. Progress lines
	// from a long construction go to stderr whatever the flags (progress.go).
	rep := &Reporter{Progress: os.Stderr}
	wasmBytes, err := CompileModule(cfg, rep)
	if werr := rep.Write(report, level, format); werr != nil && err == nil {
		err = fmt.Errorf("write the report: %w", werr)
	}
	if err != nil {
		// What was decided before the error — a refused pattern's mode
		// among it — is worth showing, and was.
		return err
	}
	WarnUnboundedMemory(cfg, rep)

	if outPath == "-" {
		if _, err := os.Stdout.Write(wasmBytes); err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}
		slog.Info("Done", "bytes", len(wasmBytes))
		return nil
	}
	if err := os.WriteFile(outPath, wasmBytes, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	ownership.Fix(outPath)
	slog.Info("Done", "bytes", len(wasmBytes))
	return nil
}

// stripCaptures converts all capture groups in the regexp tree to non-capturing
// by replacing each OpCapture node with its single sub-expression in-place.
// Used when the pattern has captures but capture stubs are not requested.
func stripCaptures(re *syntax.Regexp) {
	for _, sub := range re.Sub {
		stripCaptures(sub)
	}
	if re.Op == syntax.OpCapture && len(re.Sub) == 1 {
		*re = *re.Sub[0]
	}
}

// collapseZeroWidthRepeats returns pattern with every repetition of a body
// that can only match the empty string removed, or pattern itself when there
// is nothing to remove.
//
// An assertion's outcome depends only on the position it is tested at, so
// repeating one never moves the position and succeeds every time it succeeds
// once. For a capture-free body x built only from assertions and empty
// matches, x*, x? and x{0,n} (greedy or not) are the empty match — zero
// iterations always succeed, and every path ends where it began with the same
// capture state, so leftmost-first priority cannot select a different match —
// and x+ and x{n,m} with n >= 1 are x.
//
// It exists because Backtracking treats each such repeat as an empty-body
// greedy loop, and a chain of them costs exponential time per call:
// `(?m:$*$*$*$*$*$*$*$*$*$*)*0$` spent over 2e10 fuel on a one-byte input to
// answer "no match", correctly. Rewritten it is `0$`.
//
// The rewritten tree is printed with Regexp.String and kept only when the
// printed pattern compiles to the same NFA program as the tree it came from,
// so nothing the printer fails to round-trip can change what a pattern means.
// The rewritten pattern keeps pattern's mode.
func collapseZeroWidthRepeats(pattern resolvedPattern) resolvedPattern {
	t, err := pattern.parse()
	if err != nil || !collapseZeroWidthRepeatsRe(t.re) {
		return pattern
	}
	out := t.re.String()
	back, err := syntax.Parse(out, syntax.Perl)
	if err != nil {
		return pattern
	}
	want, err1 := compileProg(t)
	got, err2 := compileProg(t.tree(back))
	if err1 != nil || err2 != nil || want.prog.String() != got.prog.String() {
		return pattern
	}
	return pattern.source(out)
}

// collapseZeroWidthRepeatsRe applies collapseZeroWidthRepeats' rewrite to re
// in place, bottom-up so a repeat sees its body already collapsed, and reports
// whether anything changed.
func collapseZeroWidthRepeatsRe(re *syntax.Regexp) bool {
	changed := false
	for _, sub := range re.Sub {
		if collapseZeroWidthRepeatsRe(sub) {
			changed = true
		}
	}
	switch re.Op {
	case syntax.OpStar, syntax.OpQuest, syntax.OpPlus, syntax.OpRepeat:
		if !matchesOnlyEmpty(re.Sub[0]) {
			return changed
		}
		if re.Op == syntax.OpPlus || (re.Op == syntax.OpRepeat && re.Min >= 1) {
			*re = *re.Sub[0]
		} else {
			*re = syntax.Regexp{Op: syntax.OpEmptyMatch, Flags: re.Flags}
		}
		return true
	case syntax.OpConcat:
		if !changed {
			return false
		}
		// A collapsed repeat leaves an empty match behind, which inside a
		// concatenation contributes nothing but a node — and a node is enough
		// to keep a shape-matching emitter from recognising what remains:
		// `a\b*b` has to arrive as `ab`, not `a(?:)b`.
		kept := re.Sub[:0]
		for _, sub := range re.Sub {
			if sub.Op != syntax.OpEmptyMatch {
				kept = append(kept, sub)
			}
		}
		switch len(kept) {
		case 0:
			*re = syntax.Regexp{Op: syntax.OpEmptyMatch, Flags: re.Flags}
		case 1:
			*re = *kept[0]
		default:
			re.Sub = kept
		}
		return true
	}
	return changed
}

// matchesOnlyEmpty reports whether re can match nothing but the empty string
// and holds no capture group: assertions and empty matches, and
// concatenations, alternations and repeats built only from them.
func matchesOnlyEmpty(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpConcat, syntax.OpAlternate, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		for _, sub := range re.Sub {
			if !matchesOnlyEmpty(sub) {
				return false
			}
		}
		return true
	}
	return false
}

// NeedsUnicodeSupport reports whether pattern requires CompileOptions.Unicode
// to compile — i.e. its NFA program contains a rune class reachable only via
// non-ASCII codepoints (see needsUnicodeSupport). Exported so external
// correctness harnesses (e.g. tools/fuzz) can pre-filter Unicode-requiring
// patterns using the exact predicate compile() applies internally, instead
// of approximating it by scanning the raw pattern string — which misses
// escapes like `\x80` that are pure ASCII text but denote a non-ASCII
// codepoint once parsed. Returns an error if the pattern cannot be parsed.
func NeedsUnicodeSupport(pattern string) (bool, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false, fmt.Errorf("parse error: %w", err)
	}
	// Byte mode, not a resolved one: this is the detector's public face, and
	// what it detects is exactly what byte mode cannot express.
	prog, _ := compileProg(resolvedTree{re: re, pm: progModeByte})
	// The text as well as the program: Compile refuses a fold-artifact rune
	// the pattern writes (`[sSſ]`), which the program alone cannot see.
	return unsupportedRuneIn(pattern, prog.prog, false) >= 0, nil
}

// BacktrackHasZeroWidthCycle reports whether pattern's GROUPS program — the
// capture-bearing one — can go round a cycle without consuming a byte. Every
// build answers such a program with its fallback body alone, BTWorkBudgetOff
// included: it has no ordinary body. Exported for harnesses that drive the
// ordinary body on purpose (tools/fuzz's FuzzGroupsBothBodies), so they know a
// build of such a program under BTWorkBudgetOff is the fallback, not the
// ordinary body.
//
// It does not answer for the match or find program. Those are compiled with
// the captures stripped, and Go's simplifier can then collapse the cycle:
// `(a*)*b` has one here, while its find program has none and keeps its ordinary
// body.
//
// opts are the options the caller compiles pattern with: its mode is resolved
// from them, so the program inspected is the one that build compiles.
func BacktrackHasZeroWidthCycle(pattern string, opts CompileOptions) (bool, error) {
	rp, err := resolvePattern(pattern, nil, &opts)
	if err != nil {
		return false, err
	}
	re, err := rp.parse()
	if err != nil {
		return false, fmt.Errorf("parse error: %w", err)
	}
	// syntax.Compile never returns a non-nil error (see its stdlib source).
	prog, _ := compileProg(re)
	return progHasZeroWidthCycle(prog.prog), nil
}

// SelectEngine returns the EngineType that would be chosen for the given pattern,
// without actually compiling it. Returns an error if the pattern cannot be parsed
// or compiled to NFA bytecode.
func SelectEngine(pattern string, opts CompileOptions) (EngineType, error) {
	rp, err := resolvePattern(pattern, nil, &opts)
	if err != nil {
		return 0, err
	}
	re, err := rp.parse()
	if err != nil {
		return 0, fmt.Errorf("parse error: %w", err)
	}
	prog, _ := compileProg(re)
	if !rp.unicode() {
		if bad := unsupportedRuneIn(pattern, prog.prog, opts.ByteMode); bad >= 0 {
			return 0, unsupportedRuneError(bad)
		}
	}
	return selectBestEngine(prog, &opts), nil
}

// compile parses pattern and builds its DFA, the table the match and find
// construction reads for its layout and literal analysis.
//
// It does NOT choose an engine. compilePatternBody decides that with
// selectBestEngineWithTDFA and only then asks here for a DFA. This function
// used to carry an auto-select branch, a Backtracking arm and a "not yet
// supported" arm left over from the first version, when it was the entry
// point; no production caller reached any of them. ForceEngine is accepted
// for the callers that still spell out EngineDFA, and any other value is a
// programming error.
func compile(pattern resolvedPattern, opts ...CompileOptions) (matcher, error) {
	re, err := pattern.parse()
	if err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	prog, _ := compileProg(re)

	var options CompileOptions
	if len(opts) > 0 {
		options = opts[0]
	}

	if !pattern.unicode() {
		if bad := unsupportedRuneIn(pattern.src, prog.prog, options.ByteMode); bad >= 0 {
			return nil, unsupportedRuneError(bad)
		}
	}

	if options.ForceEngine != 0 && options.ForceEngine != EngineDFA {
		panic(fmt.Sprintf("compile: builds a DFA only, asked for engine %v", options.ForceEngine))
	}

	// The larger of the mode's construction cap and the state limit
	// (buildLimits.dfaBuildCap): callers (compile.go's match/find
	// construction) deliberately set MaxDFAStates arbitrarily low to force a
	// BT fallback while still expecting a real (if oversized) table back for
	// prefix-extraction optimisations — see maxHelperDFAStates' doc comment.
	// But a caller that configures a MaxDFAStates ABOVE the cap (e.g.
	// re2test's 100000) must have construction actually reach that budget,
	// or the cap silently downgrades DFA-eligible patterns to Backtracking
	// regardless of the configured threshold.
	ceiling := buildLimits{dfaStates: options.MaxDFAStates}.dfaBuildCap(pattern.unicode())
	d, ok := newDFA(prog, options.LeftmostFirst, ceiling)
	if !ok {
		return nil, ErrDFAStateLimit
	}
	return d, nil
}

// maxUnicodeRune is the upper bound syntax.Compile writes for an open-ended
// range — the tail of every negated class. It is never a rune the pattern
// named, so it must not be read as one.
const maxUnicodeRune = 0x10ffff

// unsupportedRune returns the first rune in prog that this compiler cannot
// match correctly, or -1 when the whole program is representable.
//
// regexped is a BYTE engine. A rune above the mode's limit has no byte to be,
// so the automaton silently truncates it — which is a wrong answer rather than
// a missing feature, and was for a long time an entirely silent one (five
// verified divergences from Go). This is the gate that turns those
// into compile errors.
//
// The limit is 127 by default and 0xFF in byte mode. Three things are
// deliberately NOT rejected:
//
//   - **A range whose top is U+10FFFF.** `[^,]` compiles to `[\x00-\x2b]`
//     plus `[\x2d-\U0010ffff]`; the second range names every rune there is,
//     not a non-ASCII intention. Rejecting it would reject `.` and every
//     negated class, which is a non-starter. That these consume ONE BYTE is
//     documented byte semantics.
//
//     The top endpoint is the whole test, and it does not — cannot — ask how
//     the class was SPELLED. A complement is not merely like an explicit range
//     to U+10FFFF, it IS one: Go's parser applies negation while parsing and
//     leaves no trace, so the complement of everything up to a backtick and
//     `[a-\x{10ffff}]` produce the same AST, print the same String(), and
//     compile to the same [97, 1114111] rune pair. No rule can accept the
//     first and reject the second, and a rule keyed on the source text would
//     compile two spellings of one class differently.
//
//     Nothing is lost by accepting them: the tail SATURATES at 0xFF rather
//     than truncating, in both modes, so `[a-\x{10ffff}]` matches every byte
//     >= 0x61 — exactly what the complement means to a byte engine. That is
//     the opposite of the fold-artifact case below, where the rune is a class
//     MEMBER with no byte to be and would vanish from the class in silence.
//
//     A range topping out anywhere else is rejected in both modes, which is
//     why `[a-\x{ffff}]` is refused while `[a-\x{10ffff}]` is not. Pinned by
//     TestOpenEndedTailSpellings.
//
//   - **Case-fold artifacts of ASCII.** Go's parser expands `(?i)` over a
//     class EAGERLY, so `(?i:[a-z])` arrives carrying U+017F (long s) and
//     U+212A (Kelvin sign) — runes the user never wrote, manufactured from
//     the ASCII `s` and `k` in the same instruction. A rune above the limit is
//     therefore tolerated when the same instruction names its WHOLE fold
//     orbit, which is what the expansion produces and what a hand-written
//     `[sſ]` does not — see foldArtifactOf — and when the pattern does not
//     WRITE it (writtenFoldRunes): `[sSſ]` names the whole orbit too, by
//     hand, and is refused. Without this the gate rejects
//     `(?i:[a-z]+)` and `(?i)^\s*SELECT\b` — measured over the four corpora,
//     that is 8 rows of working, tested patterns, and `(?i)` over a letter
//     class or `\w` is a common shape rather than an exotic one.
//
//   - **`(?i)` on an ASCII literal whose orbit escapes 0xFF.** `(?i)k` keeps
//     `FoldCase` in inst.Arg rather than expanding, and markFold drops the
//     Kelvin sign at the 0xFF boundary. It is the same phenomenon as the case
//     above and cannot be separated from it — no rule rejects `(?i)k` while
//     keeping `(?i:[a-z]+)`, since both are an ASCII rune whose fold orbit
//     leaves the byte range. Declared byte semantics, alongside `.`.
//
//   - **The same artifacts as HOLES in a negated class.** Go complements a
//     class after expanding `(?i)`, so `(?i)[^a-z]` (and `(?i)\W`) arrives as
//     `[\x7b-\x{17e}]`, `[\x{180}-\x{2129}]`, `[\x{212b}-\x{10ffff}]`: the
//     tail is cut at exactly the runes the expansion manufactured. A class
//     reaching U+10FFFF from at or below the limit is therefore still the
//     open-ended tail when every rune ABOVE the limit it leaves out is an
//     artifact whose whole fold orbit is left out too (foldArtifactHole). A
//     hand-written `[^ſ]` leaves ſ out but keeps s and S, and stays refused;
//     `[^sSſ]` leaves the whole orbit out, but by hand, and is refused too.
//
//   - **Adjacent artifacts merged into one range.** Under byte_mode, `(?i)`
//     over Latin-1 adds U+212B (Å, the Angstrom sign, from å) beside U+212A
//     (from k), and the parser merges the two into one range — each rune of a
//     short range is checked, not only a range of one.
//
// What IS rejected is a rune NAMED AS A MEMBER above the mode's limit —
// `[a-zé]+`, `\pL+`, `[a\x80]+` outside byte mode, `[sſ]` in either — and
// anything above U+00FF in either mode.
//
// The program cannot tell an artifact from the same rune WRITTEN by the
// pattern: `[^sSſ]` and `(?i)[^s]`, or `[kK\x{212A}]` and `(?i)k`, compile to
// the same instructions. unsupportedRuneIn therefore reads the source text as
// well, and the tolerance is withdrawn for every rune the pattern writes
// (writtenFoldRunes) — `(?i)[sſ]` included: the byte engine cannot match the ſ
// it was asked for, whatever (?i) does with the rest. Anything this refuses is
// a pattern that names a rune no byte holds, which is what Unicode support will
// pick up. "Named as a member" rather than
// "written by the pattern" on purpose: a range endpoint of U+10FFFF is a
// spelling of "the complement of everything below", not a demand to match that
// codepoint, and the two are indistinguishable by the time this runs.
func unsupportedRune(prog *syntax.Prog, byteMode bool) rune {
	return unsupportedRuneWritten(prog, byteMode, nil)
}

// unsupportedRuneIn is unsupportedRune for a pattern whose source text is at
// hand: no rune the text writes is tolerated as a fold artifact. Every gate
// that has the text calls this; the guards that see only a derived program
// (start_anywhere.go, needsUnicodeSupport) run after one that did.
func unsupportedRuneIn(pattern string, prog *syntax.Prog, byteMode bool) rune {
	limit := rune(127)
	if byteMode {
		limit = 0xFF
	}
	return unsupportedRuneWritten(prog, byteMode, writtenFoldRunes(pattern, limit))
}

// unsupportedRuneWritten is the gate, with written the runes the pattern's
// text writes (writtenFoldRunes; nil when unknown or none).
func unsupportedRuneWritten(prog *syntax.Prog, byteMode bool, written map[rune]bool) rune {
	limit := rune(127)
	if byteMode {
		limit = 0xFF
	}
	for i := range prog.Inst {
		inst := &prog.Inst[i]
		if inst.Op != syntax.InstRune && inst.Op != syntax.InstRune1 {
			continue
		}
		if r, tail := openTailRune(inst, limit, written); tail {
			if r >= 0 {
				return r
			}
			continue
		}
		for j := 0; j < len(inst.Rune); j += 2 {
			lo := inst.Rune[j]
			hi := lo
			if j+1 < len(inst.Rune) {
				hi = inst.Rune[j+1]
			}
			if hi <= limit {
				continue
			}
			if lo > limit && hi-lo < maxFoldArtifactRun && allFoldArtifacts(lo, hi, inst, limit, written) {
				continue
			}
			if lo > limit {
				return lo
			}
			return limit + 1
		}
	}
	// A rune the text WROTE is refused even when the program does not name
	// it. Go stores a folded LITERAL as the lowest member of its fold orbit
	// (`(?i)ſ` is literal `S` with FoldCase, `(?i)K` with the Kelvin sign is
	// `K`), so the program names only ASCII and the loop above saw nothing —
	// and in byte mode, where folding stays inside the byte range, the very
	// character written could never match: `(?i)ſ` over "ſ" found nothing,
	// Go [0,2). Every rune in written lies above the limit (writtenFoldRunes),
	// so this is the same refusal a class naming it gets, and through
	// detectUnicodeRune the same request for Unicode mode.
	low := rune(-1)
	for r := range written {
		if low < 0 || r < low {
			low = r
		}
	}
	return low
}

// maxFoldArtifactRun bounds how many consecutive runes above the limit a class
// may name, or leave out, as fold artifacts. The real ones come in ones and
// twos (U+017F; U+212A..U+212B); anything longer was written by the pattern.
const maxFoldArtifactRun = 8

// openTailRune decides an instruction whose last range reaches U+10FFFF from at
// or below the limit — a negated class, or its explicit `[a-\x{10ffff}]`
// spelling. tail is false for any other instruction. For one that is, r is -1
// when every rune above the limit it LEAVES OUT is a fold-artifact hole, and
// otherwise the first rune it leaves out that is not.
func openTailRune(inst *syntax.Inst, limit rune, written map[rune]bool) (r rune, tail bool) {
	n := len(inst.Rune)
	if n < 2 || n%2 != 0 || inst.Rune[n-1] != maxUnicodeRune || inst.Rune[0] > limit {
		return -1, false
	}
	next := limit + 1 // the lowest rune above the limit not yet accounted for
	for j := 0; j < n; j += 2 {
		lo, hi := inst.Rune[j], inst.Rune[j+1]
		if hi < next {
			continue
		}
		if lo > next {
			if lo-next >= maxFoldArtifactRun {
				return next, true
			}
			for g := next; g < lo; g++ {
				if written[g] || !foldArtifactHole(g, inst, limit) {
					return g, true
				}
			}
		}
		next = hi + 1
	}
	return -1, true
}

// foldArtifactHole reports whether r — a rune above the limit that inst leaves
// OUT — is a hole `(?i)` cut into a negated class: its fold orbit reaches the
// limit, and inst leaves out every member of it, as negating an expanded class
// does. `[^ſ]` leaves ſ out but keeps s and S, so it is not one.
func foldArtifactHole(r rune, inst *syntax.Inst, limit rune) bool {
	inRange := false
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if instNamesRune(inst, f) {
			return false
		}
		if f >= 0 && f <= limit {
			inRange = true
		}
	}
	return inRange
}

// allFoldArtifacts reports whether every rune in lo..hi is a fold artifact of
// inst (foldArtifactOf) — a range of more than one when the parser merged
// adjacent artifacts, as it does with U+212A and U+212B.
func allFoldArtifacts(lo, hi rune, inst *syntax.Inst, limit rune, written map[rune]bool) bool {
	for r := lo; r <= hi; r++ {
		if written[r] || !foldArtifactOf(r, inst, limit) {
			return false
		}
	}
	return true
}

// foldArtifactOf reports whether r — a single rune above the byte limit — was
// MANUFACTURED by the parser's eager `(?i)` expansion from an in-range rune the
// same instruction names, rather than written by the pattern itself.
//
// The discriminator is ORBIT COMPLETENESS, and the weaker test it replaces is
// the reason: "some in-range rune in this class folds to r" also holds for
// `[sſ]`, where the user wrote U+017F next to an `s` that happens to be its
// fold partner. That was accepted and then silently ignored — the class
// compiled to a matcher for the single byte 0x73, with no diagnostic, while a
// bare `ſ` was correctly rejected.
//
// `(?i)` expansion always emits the WHOLE fold orbit: `(?i:[a-z])` carries
// `s`, `S` and `ſ` together, because the parser closed the orbit of every rune
// in the class. A hand-written `[sſ]` carries `s` and `ſ` but NOT `S`, since
// nothing asked for it. So requiring every other orbit member to be present in
// the same instruction admits the artifacts and rejects the hand-written ones
// — checked against `(?i:[a-z])`, `(?i:[a-z]+)`, `(?i:\w+)`, `(?i)k`,
// `(?i)^\s*SELECT\b` and `(?i)Kelvin` on the tolerate side and `[sſ]`,
// `[s\x{17F}]` and `[a-zſ]` on the reject side.
//
// Orbit completeness alone still admits a hand-written FULL orbit — `[sSſ]`,
// `(?i)[sſ]` — which compiles to the same instruction as `(?i)s`. Those are
// told apart by the source text instead (writtenFoldRunes): the ſ the pattern
// wrote is one the byte engine cannot match, so it is refused.
//
// At least one orbit member must be in range, or there is nothing this rune
// could be an artifact OF.
func foldArtifactOf(r rune, inst *syntax.Inst, limit rune) bool {
	inRangePartner := false
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if !instNamesRune(inst, f) {
			return false
		}
		if f >= 0 && f <= limit {
			inRangePartner = true
		}
	}
	return inRangePartner
}

// writtenFoldRunes returns the runes above limit that pattern WRITES — as a
// literal character, a \x{…} escape or an octal escape (`\577` is U+017F) —
// and that have a fold partner at or below the limit: the only runes the
// gate's fold-artifact tolerance could otherwise take for something `(?i)`
// manufactured. nil when there are none, which is every ASCII pattern.
//
// A scan rather than a parse, because the parse tree cannot say it either:
// Go merges single-rune alternatives into one class carrying ONE of their
// flags, so `[0-9]|(?i)k` arrives as a class naming the Kelvin sign without
// the FoldCase flag, exactly like a hand-written `[0-9kK\x{212A}]`. \xHH
// (at most 0xFF) cannot spell such a rune, and \p classes that contain one
// contain runes the gate refuses anyway.
func writtenFoldRunes(pattern string, limit rune) map[rune]bool {
	var out map[rune]bool
	add := func(r rune) {
		if r <= limit || !foldsAtOrBelow(r, limit) {
			return
		}
		if out == nil {
			out = map[rune]bool{}
		}
		out[r] = true
	}
	for i := 0; i < len(pattern); {
		if pattern[i] != '\\' || i+1 == len(pattern) {
			r, n := utf8.DecodeRuneInString(pattern[i:])
			add(r)
			i += n
			continue
		}
		switch c := pattern[i+1]; {
		case c == 'Q':
			// Literal text up to \E: only characters can write a rune there.
			end := strings.Index(pattern[i+2:], `\E`)
			lit := pattern[i+2:]
			if end >= 0 {
				lit = lit[:end]
			}
			for _, r := range lit {
				add(r)
			}
			i += 2 + len(lit)
			if end >= 0 {
				i += 2
			}
		case c == 'x' && i+2 < len(pattern) && pattern[i+2] == '{':
			end := strings.IndexByte(pattern[i+3:], '}')
			if end < 0 {
				i += 2
				continue
			}
			if v, err := strconv.ParseUint(pattern[i+3:i+3+end], 16, 32); err == nil && v <= unicode.MaxRune {
				add(rune(v))
			}
			i += 3 + end + 1
		case c >= '0' && c <= '7':
			// Up to three octal digits, as Go's parser reads them.
			v, j := rune(0), i+1
			for ; j < len(pattern) && j < i+4 && pattern[j] >= '0' && pattern[j] <= '7'; j++ {
				v = v*8 + rune(pattern[j]-'0')
			}
			add(v)
			i = j
		default:
			// Any other escape, `\\` included: the escaped character is not
			// the start of another one.
			_, n := utf8.DecodeRuneInString(pattern[i+1:])
			i += 1 + n
		}
	}
	return out
}

// foldsAtOrBelow reports whether r's simple fold orbit has a member at or
// below limit.
func foldsAtOrBelow(r, limit rune) bool {
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f >= 0 && f <= limit {
			return true
		}
	}
	return false
}

// instNamesRune reports whether inst's rune ranges cover r.
func instNamesRune(inst *syntax.Inst, r rune) bool {
	for j := 0; j < len(inst.Rune); j += 2 {
		lo := inst.Rune[j]
		hi := lo
		if j+1 < len(inst.Rune) {
			hi = inst.Rune[j+1]
		}
		if r >= lo && r <= hi {
			return true
		}
	}
	return false
}

// unsupportedRuneError phrases a rejection so the reader knows which of the
// two situations they are in: a byte they could opt into, or a codepoint no
// byte can hold.
func unsupportedRuneError(r rune) error {
	if r <= 0xFF {
		return fmt.Errorf("pattern contains the non-ASCII rune U+%04X; regexped matches bytes, "+
			"so set byte_mode: true to match it as the single byte 0x%02X, or remove it", r, r)
	}
	return fmt.Errorf("pattern contains the rune U+%04X, above U+00FF, which byte mode cannot "+
		"match; without byte mode the pattern compiles in Unicode mode", r)
}

// pieceError is a refusal whose cause is in the text of a pattern the refused
// one used by reference.
type pieceError struct {
	use config.PieceUse
	err error
}

func (e *pieceError) Error() string { return e.use.Describe() + ": " + e.err.Error() }
func (e *pieceError) Unwrap() error { return e.err }

// pieceWithRune names the piece whose own text holds bad, the rune the byte
// gate refused, when the refused pattern was written with references: each
// piece is checked alone, in the pattern's mode, deepest first, and the first
// one whose own refusal is that SAME rune is the one that wrote it. Failing for
// some other rune is not enough: a piece the pattern cut away (`(?&cyr){0}`)
// still fails alone, and the rune may be the pattern's own (`ж(?&greek)`).
// err is returned unchanged when the pattern used no reference, or no piece
// refuses bad.
func pieceWithRune(x *config.Expansion, byteMode bool, bad rune, err error) error {
	if x == nil {
		return err
	}
	for _, u := range x.Pieces {
		// Every piece parsed when the config loaded (config.ExpandReferences);
		// resolvePattern's error arm is the unicode key, which a piece's text
		// does not carry.
		rp, _ := resolvePattern(u.Text, nil, &CompileOptions{ForceByteMode: true})
		if parsed, perr := rp.parse(); perr == nil {
			if prog, cerr := compileProg(parsed); cerr == nil && unsupportedRuneIn(u.Text, prog.prog, byteMode) == bad {
				return &pieceError{use: u, err: err}
			}
		}
	}
	return err
}

// patternError names the pattern a compile error belongs to. A pattern
// written with references is named as written, and an error whose cause is in
// a piece names the piece too: `compile pattern "login", piece "cyrname"
// (used by "login"): …`.
func patternError(re config.PatternEntry, err error) error {
	var pe *pieceError
	if errors.As(err, &pe) {
		return fmt.Errorf("compile pattern %q, %s: %w", re.DisplayName(), pe.use.Describe(), pe.err)
	}
	return fmt.Errorf("compile pattern %q: %w", re.Written(), err)
}

// needsUnicodeSupport reports whether prog names a rune the byte gate refuses
// at the ASCII limit.
func needsUnicodeSupport(prog *syntax.Prog) bool {
	return unsupportedRune(prog, false) >= 0
}

// refusedByByteGate is the internal optimisation guards' question, "can a
// byte automaton represent this sub-program": no, for a byte-mode program
// naming a rune the gate refuses; always yes for a Unicode-mode one, which is
// lowered to bytes. Asking needsUnicodeSupport of a lowered program instead
// read its bytes 0x80-0xFF as refused runes, and declined every fast path the
// guards protect — `é+@example\.com` lost its literal-anchored find.
func (p resolvedProg) refusedByByteGate() bool {
	return !p.unicode() && needsUnicodeSupport(p.prog)
}

// buildGroupsWrapperBody emits the WASM body for the exported groups wrapper function.
// See engine_dfa.go for the full documentation — this function was moved to compile.go
// because it is not DFA-specific; it is used by the module assembler.
//
// Signature: (ptr i32, len i32, out_ptr i32) → i32
//
// winGlobal (-1 = not applicable, e.g. TDFA or a captureBody with no
// edge-sensitive assertion) turns on WINDOW MODE: instead of narrowing
// (ptr,len) to the match extent, this wrapper passes the caller's real
// (ptr,len) and writes the extent as an (startOff,endOff) pair to that
// table-memory offset. The capture body then sees true input edges for
// \b/\B, \A, \z, (?m:^) and (?m:$), and returns slot values already relative
// to ptr — so this wrapper adds nothing to them. See buildBacktrackBody in
// engine_backtrack.go for the reading side.
//
// shortFuncIdx >= 0 (a TDFA capture body with character-loop skips, outside
// window mode) is the body's copy without them (tdfaCaptureBodies), which this
// wrapper calls itself for a match under tdfaShortMatchBytes: a length test
// here costs a match 5 fuel, where the body's own test and second call cost a
// short one 9. The body keeps its own test, for the batch-groups wrapper.
func buildGroupsWrapperBody(findFuncIdx, captureFuncIdx, shortFuncIdx, numGroups, tableMemIdx int, winGlobal int32, capStartGlobal int32, route *twinRoute) []byte {
	var b []byte
	b = append(b, 0x02)
	b = append(b, 0x03, 0x7F) // 3 × i32
	b = append(b, 0x01, 0x7E) // 1 × i64
	// The channel is NOT written here. The exported (ptr, len, out_ptr, from)
	// wrapper in front of this one sets it, and zeroing it here would discard
	// the caller's position. This body is only ever reached through that
	// wrapper.
	b = emitFindBodyCall(b, findFuncIdx, route, true)
	b = append(b, 0x22, 0x06)
	// Any negative find result is forwarded verbatim (wrapped to i32), not
	// collapsed to -1: a BT find body can return abi.BTStackOverflow (-2), and
	// rewriting that to abi.NoMatch here would re-create the silent-overflow
	// bug one layer up. Both
	// sentinels are small negatives, so i32.wrap_i64 preserves them exactly.
	b = append(b, 0x42, 0x00) // i64.const 0
	b = append(b, 0x53)       // i64.lt_s
	b = append(b, 0x04, 0x7F) // if (result i32)
	b = append(b, 0x20, 0x06) //   local.get r
	b = append(b, 0xA7)       //   i32.wrap_i64
	b = append(b, 0x05)       // else
	// start = wrap(r >> 32)
	b = append(b, 0x20, 0x06)
	b = append(b, 0x42, 0x20)
	b = append(b, 0x88)
	b = append(b, 0xA7)
	b = append(b, 0x21, 0x03)
	if capStartGlobal >= 0 {
		// Hand the capture body the match's start so it writes ABSOLUTE slot
		// positions. Must be set before the call below and after `start` is
		// known — the body reads it at register-init time, before any tag op
		// can fire.
		b = append(b, 0x20, 0x03)
		b = append(b, 0x24)
		b = utils.AppendULEB128(b, uint32(capStartGlobal))
	}
	if winGlobal >= 0 {
		// Window mode: hand the capture body the caller's real (ptr,len)
		// and pass the match extent out of band, so its \b/\A/\z/(?m:^)/
		// (?m:$) checks see true input edges. Capture slots come back
		// already relative to ptr, so no rebasing pass is needed below.
		b = append(b, 0x20, 0x03) // startOff
		b = append(b, 0x24)
		b = utils.AppendULEB128(b, uint32(winGlobal))
		b = append(b, 0x20, 0x06)
		b = append(b, 0xA7) // endOff = wrap(r)
		b = append(b, 0x24)
		b = utils.AppendULEB128(b, uint32(winGlobal+1))

		b = append(b, 0x20, 0x00)
		b = append(b, 0x20, 0x01)
	} else if shortFuncIdx >= 0 {
		// n = end - start into local 5 (the slot pass's scratch, free until
		// then); n < tdfaShortMatchBytes calls the copy, else the body.
		b = append(b, 0x20, 0x06)
		b = append(b, 0xA7)
		b = append(b, 0x20, 0x03)
		b = append(b, 0x6B)
		b = append(b, 0x22, 0x05) // local.tee n
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(tdfaShortMatchBytes))
		b = append(b, 0x49, 0x04, 0x7F) // i32.lt_u; if (result i32)
		for i, fn := range []int{shortFuncIdx, captureFuncIdx} {
			if i == 1 {
				b = append(b, 0x05) // else
			}
			b = append(b, 0x20, 0x00, 0x20, 0x03, 0x6A) // ptr + start
			b = append(b, 0x20, 0x05)                   // n
			b = append(b, 0x20, 0x02)                   // out_ptr
			b = append(b, 0x10)
			b = utils.AppendULEB128(b, uint32(fn))
		}
		b = append(b, 0x0B)
	} else {
		b = append(b, 0x20, 0x00)
		b = append(b, 0x20, 0x03)
		b = append(b, 0x6A)
		b = append(b, 0x20, 0x06)
		b = append(b, 0xA7)
		b = append(b, 0x20, 0x03)
		b = append(b, 0x6B)
	}
	if winGlobal >= 0 || shortFuncIdx < 0 {
		b = append(b, 0x20, 0x02)
		b = append(b, 0x10)
		b = utils.AppendULEB128(b, uint32(captureFuncIdx))
	}
	b = append(b, 0x22, 0x04)
	// Same rule as the find result above: forward the capture body's own
	// negative verbatim so a BT captureBody's abi.BTStackOverflow survives to
	// the export instead of being reported as abi.NoMatch.
	b = append(b, 0x41, 0x00) // i32.const 0
	b = append(b, 0x48)       // i32.lt_s
	b = append(b, 0x04, 0x7F) // if (result i32)
	b = append(b, 0x20, 0x04) //   local.get capRes
	b = append(b, 0x05)       // else
	if winGlobal >= 0 {
		// Window mode: slots and the returned end are already relative to
		// ptr — no per-slot rebasing pass.
		b = append(b, 0x20, 0x04)
	} else {
		// capStartGlobal >= 0 means the TDFA body already wrote ABSOLUTE slot
		// positions, so the per-slot pass is skipped — but its RETURN is still
		// relative to the narrowed ptr, so the `+ start` below stays.
		//
		// Only the slots are moved into the body, deliberately. Making the
		// return absolute too would mean biasing localLastAcceptPos, which has
		// no explicit -1 initialiser and leans on the WASM local default —
		// reasoning this change does not need to take on for two instructions.
		//
		// The pass this replaces was ~13 instructions per slot (load, `>= 0`
		// test, add, store) times 2*numGroups, on EVERY call. The absolute form
		// costs one add per slot inside the body plus one biased register init.
		for i := 0; capStartGlobal < 0 && i < numGroups*2; i++ {
			offset := uint32(i * 4)
			b = append(b, 0x20, 0x02)
			b = append(b, 0x28, 0x02)
			b = utils.AppendULEB128(b, offset)
			b = append(b, 0x22, 0x05)
			b = append(b, 0x41, 0x00)
			b = append(b, 0x4E)
			b = append(b, 0x04, 0x40)
			b = append(b, 0x20, 0x02)
			b = append(b, 0x20, 0x05)
			b = append(b, 0x20, 0x03)
			b = append(b, 0x6A)
			b = append(b, 0x36, 0x02)
			b = utils.AppendULEB128(b, offset)
			b = append(b, 0x0B)
		}
		b = append(b, 0x20, 0x04)
		b = append(b, 0x20, 0x03)
		b = append(b, 0x6A)
	}
	b = append(b, 0x0B)
	b = append(b, 0x0B)
	b = append(b, 0x0B)
	return b
}

// appendWrapperCodeEntry appends a size-prefixed groups wrapper body to cs.
func appendWrapperCodeEntry(cs []byte, findFuncIdx, captureFuncIdx, shortFuncIdx, numGroups, tableMemIdx int, winGlobal int32, capStartGlobal int32, route *twinRoute) []byte {
	body := buildGroupsWrapperBody(findFuncIdx, captureFuncIdx, shortFuncIdx, numGroups, tableMemIdx, winGlobal, capStartGlobal, route)
	cs = utils.AppendULEB128(cs, uint32(len(body)))
	return append(cs, body...)
}

// emitBTOverflowGuardI64 emits `if (local[idx] < -1) return abi.BTStackOverflow`
// for an i64 local holding the result of a find call, in a function whose own
// result type is i32.
//
// The test is `< -1` rather than `== -2` because it must stay correct if a
// third sentinel is ever added: every failure value is negative and
// abi.NoMatch (-1) is the only one that means "no match", so "more negative
// than NoMatch" is exactly the set of values a batch count cannot represent.
func emitBTOverflowGuardI64(b []byte, localIdx byte) []byte {
	b = append(b, 0x20, localIdx) // local.get r
	b = append(b, 0x42)           // i64.const abi.NoMatch
	b = utils.AppendSLEB128(b, abi.NoMatch)
	b = append(b, 0x53)       // i64.lt_s
	b = append(b, 0x04, 0x40) // if (void)
	b = append(b, 0x41)       //   i32.const abi.BTStackOverflow
	b = utils.AppendSLEB128(b, abi.BTStackOverflow)
	b = append(b, 0x0F) //   return
	return append(b, 0x0B)
}

// emitBTOverflowGuardI32 is emitBTOverflowGuardI64 for an i32 local holding the
// result of a capture-body call.
func emitBTOverflowGuardI32(b []byte, localIdx byte) []byte {
	b = append(b, 0x20, localIdx) // local.get capRes
	b = append(b, 0x41)           // i32.const abi.NoMatch
	b = utils.AppendSLEB128(b, abi.NoMatch)
	b = append(b, 0x48)       // i32.lt_s
	b = append(b, 0x04, 0x40) // if (void)
	b = append(b, 0x41)       //   i32.const abi.BTStackOverflow
	b = utils.AppendSLEB128(b, abi.BTStackOverflow)
	b = append(b, 0x0F) //   return
	return append(b, 0x0B)
}

// litAnchorOneByte reports whether the literal-anchored find scans for a
// single one-byte literal (findLitAnchorPoint's wide-repeat fallback), whose
// failed candidates the start-anywhere switch's counter charges every one of
// (emitFindSwitchChargeEvery).
func (p *compiledPattern) litAnchorOneByte() bool {
	return len(p.litAnchorLitSet) == 1 && len(p.litAnchorLitSet[0]) == 1
}

// clearLitAnchor drops every literal-anchored find artifact, for a pattern
// whose find the start-anywhere find replaced after they were built: the two
// bodies are what the assembler keys on, but a reader keying on any other
// field — a layout, a table, the literal set, a prefilter offset — would find
// a find this pattern no longer has.
func (p *compiledPattern) clearLitAnchor() {
	p.litAnchorBackScanBody = nil
	p.litAnchorFindLayout, p.litAnchorFindTable = nil, nil
	p.litAnchorFirstByteOff, p.litAnchorFirstByteFlags, p.litAnchorFirstBytes = 0, [256]byte{}, nil
	p.litAnchorTeddyLoOff, p.litAnchorTeddyHiOff = 0, 0
	p.litAnchorTeddyLoBytes, p.litAnchorTeddyHiBytes = nil, nil
	p.litAnchorTeddyT1LoOff, p.litAnchorTeddyT1HiOff = 0, 0
	p.litAnchorTeddyT1LoBytes, p.litAnchorTeddyT1HiBytes = nil, nil
	p.litAnchorLitSet = nil
	p.litAnchorRevL, p.litAnchorRevTable = nil, nil
	p.altLitAnchorBranches = nil
	p.altLitAnchorFirstByteOff, p.altLitAnchorFirstByteFlags, p.altLitAnchorFirstBytes = 0, [256]byte{}, nil
	p.altLitAnchorTeddyLoOff, p.altLitAnchorTeddyHiOff = 0, 0
	p.altLitAnchorTeddyLoBytes, p.altLitAnchorTeddyHiBytes = nil, nil
	p.altLitAnchorTeddyT1LoOff, p.altLitAnchorTeddyT1HiOff = 0, 0
	p.altLitAnchorTeddyT1LoBytes, p.altLitAnchorTeddyT1HiBytes = nil, nil
}

// buildBatchFindWrapperBody emits the WASM body for the batch find
// export. Signature (type 4):
//
//	(ptr i32, len i32, out_ptr i32, out_cap i32, start_pos i32) → i32 (count)
//
// Loops calling the existing find function (findFuncIdx, type 1:
// (i32,i32)→i64, unchanged) at successive scan positions, writing each
// match as a (start, end) u32 pair — absolute, i.e. relative to ptr, same
// convention as a single find call — at out_ptr + count*8, until out_cap
// matches have been written or the scan reaches len or no-match. The
// empty-match advance rule (relEnd > relStart ? relEnd : relStart+1)
// mirrors the host-side loop in the JS/TS find generators exactly.
//
// Locals (beyond params 0-4): 5=pos i32, 6=count i32, 7=r i64,
// 8=relStart i32, 9=relEnd i32.
//
// def, when non-nil, is the export's default search state for a caller that
// hands no block over (default_search.go).
func buildBatchFindWrapperBody(findFuncIdx int, mode findFromMode, def *defaultSearch, route *twinRoute) []byte {

	var b []byte
	// Locals: 2×i32 (pos, count), 1×i64 (r), 3×i32 (relStart, relEnd, prevEnd)
	// — and with a default, 3×i32 (area, scratch) and 2×i64 (sizes) after.
	if def != nil {
		b = append(b, 0x05)
	} else {
		b = append(b, 0x03)
	}
	b = append(b, 0x02, 0x7F)
	b = append(b, 0x01, 0x7E)
	b = append(b, 0x03, 0x7F)
	dl := defLocals{a: 11, t: 12, s: 13, n: 14, n2: 15}
	if def != nil {
		b = append(b, 0x03, 0x7F, 0x02, 0x7E)
	}

	// pos = start_pos; count = 0; prevEnd = -1
	b = append(b, 0x20, 0x04, 0x21, 0x05)
	b = append(b, 0x41, 0x00, 0x21, 0x06)
	b = append(b, 0x41, 0x7F, 0x21, 0x0A)
	if def != nil {
		b = def.emitEnter(b, 0, 1, 4, dl)
	}

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $L

	// if count >= out_cap: br $done
	b = append(b, 0x20, 0x06, 0x20, 0x03, 0x4F, 0x0D, 0x01)
	// if pos > len: br $done
	b = append(b, 0x20, 0x05, 0x20, 0x01, 0x4B, 0x0D, 0x01)

	// r = find(...), searching from pos
	b = emitFindCallFromPos(b, findFuncIdx, mode, 0x05, 0x07, route)

	// if r < -1: return abi.BTStackOverflow. Must be tested BEFORE the
	// r < 0 exit below, which would otherwise report the batch collected so
	// far as a complete result — a silent truncation with no way for the host
	// to tell it from a finished scan. The count return is non-negative
	// for every successful call, so a negative count is unambiguous.
	b = emitBTOverflowGuardI64(b, 0x07)

	// if r < 0: br $done
	b = append(b, 0x20, 0x07, 0x42, 0x00, 0x53, 0x0D, 0x01)

	// relStart, relEnd — relative to pos whichever way the body reported them
	b = emitUnpackRelative(b, mode, 0x07, 0x05, 0x08, 0x09)

	// Go's FindAllIndex rule: an EMPTY match beginning
	// exactly where the previous REPORTED match ended is suppressed. Emitted
	// here as well as in the stubs so a direct WASM caller of the batch export
	// gets the same answer.
	//
	// Suppression cannot truncate the batch: the loop still exits only on a
	// full buffer or an exhausted input, so "n < cap" keeps meaning
	// "exhausted" for the caller's termination test.
	//
	// absStart == absEnd iff relStart == relEnd, so the emptiness test needs
	// no addition.
	b = append(b, 0x20, 0x08, 0x20, 0x09, 0x46) // relStart == relEnd
	b = append(b, 0x20, 0x05, 0x20, 0x08, 0x6A) // absStart
	b = append(b, 0x20, 0x0A, 0x46)             // == prevEnd
	b = append(b, 0x71)                         // and
	b = append(b, 0x45)                         // eqz -> report it
	b = append(b, 0x04, 0x40)                   // if (void)

	// store absolute start at out_ptr + count*8
	b = append(b, 0x20, 0x02, 0x20, 0x06, 0x41, 0x08, 0x6C, 0x6A)
	b = append(b, 0x20, 0x05, 0x20, 0x08, 0x6A)
	b = append(b, 0x36, 0x02, 0x00)
	// store absolute end at out_ptr + count*8 + 4
	b = append(b, 0x20, 0x02, 0x20, 0x06, 0x41, 0x08, 0x6C, 0x6A)
	b = append(b, 0x20, 0x05, 0x20, 0x09, 0x6A)
	b = append(b, 0x36, 0x02, 0x04)

	// count += 1; prevEnd = absEnd
	b = append(b, 0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06)
	b = append(b, 0x20, 0x05, 0x20, 0x09, 0x6A, 0x21, 0x0A)
	b = append(b, 0x0B) // end if

	// pos = relEnd > relStart ? pos+relEnd : pos+relStart+1
	b = append(b, 0x20, 0x09, 0x20, 0x08, 0x4B)
	b = append(b, 0x04, 0x7F)
	b = append(b, 0x20, 0x05, 0x20, 0x09, 0x6A)
	b = append(b, 0x05)
	b = append(b, 0x20, 0x05, 0x20, 0x08, 0x6A, 0x41, 0x01, 0x6A)
	b = append(b, 0x0B)
	b = append(b, 0x21, 0x05)

	b = append(b, 0x0C, 0x00) // br $L (continue)
	b = append(b, 0x0B)       // end loop
	b = append(b, 0x0B)       // end block $done

	if def != nil {
		b = emitBatchWindow(b, def, dl, 0x06, 0x05)
	}
	b = append(b, 0x20, 0x06) // return count
	b = append(b, 0x0B)       // end function
	return b
}

// emitBatchWindow records a batch call's continuation for its default: the
// next call starts where this one left off (pos), and a call that found
// nothing ended the drive.
func emitBatchWindow(b []byte, def *defaultSearch, l defLocals, count, pos byte) []byte {
	return def.emitWindow(b, l,
		func(b []byte) []byte { return append(b, 0x20, count, 0x41, 0x00, 0x4A) }, // count > 0
		func(b []byte) []byte { return append(b, 0x20, pos) },
		func(b []byte) []byte { return append(b, 0x20, pos) })
}

// appendBatchFindWrapperCodeEntry appends a size-prefixed batch find wrapper body to cs.
func appendBatchFindWrapperCodeEntry(cs []byte, findFuncIdx int, mode findFromMode, def *defaultSearch, route *twinRoute) []byte {
	body := buildBatchFindWrapperBody(findFuncIdx, mode, def, route)
	cs = utils.AppendULEB128(cs, uint32(len(body)))
	return append(cs, body...)
}

// buildBatchGroupsWrapperBody emits the WASM body for the batch groups
// export. Signature (type 4), same as the batch
// find wrapper:
//
//	(ptr i32, len i32, out_ptr i32, out_cap i32, start_pos i32) → i32 (count)
//
// v1 scope: only for the non-anchored (composed find+capture) shape —
// same restriction as buildGroupsWrapperBody itself. Calls findFuncIdx
// (type 1) and captureFuncIdx (type 2, (i32,i32,i32)→i32 — absStart,
// matchLen, slots_out_ptr) directly per match, exactly mirroring
// buildGroupsWrapperBody's composition, but inside a loop writing
// fixed-size records into a caller-provided batch buffer instead of a
// single fixed out_ptr.
//
// Record layout at out_ptr + count*recordSize, recordSize = 8 + numGroups*8:
//
//	[0:4]  start (absolute, i.e. relative to ptr — same convention as find)
//	[4:8]  end
//	[8:]   numGroups*2 × i32 slot values (group i = [8+i*8 : 8+i*8+8]);
//	       group 0 is the whole match, duplicating [0:4]/[4:8] — kept for a
//	       uniform per-group access pattern in the consuming stub.
//
// winGlobal (-1 = not applicable) turns on window mode, exactly as in
// buildGroupsWrapperBody: the capture body is called with this wrapper's
// own (ptr,len) and the per-match extent is written to the (startOff,endOff)
// scratch inside the loop, once per match.
//
// capStartGlobal (-1 = not applicable) is the ABSOLUTE-SLOT channel, and it
// works exactly as in buildGroupsWrapperBody: the match's start relative to
// ptr is handed to the capture body through a module global, the body adds it
// to every slot it writes, and the per-slot rebasing pass below is skipped.
//
// Both wrappers MUST agree on this, because they call the SAME capture body.
// This one used to take neither the parameter nor the channel while still
// running its own `+adj` pass, so a batch call made after any groups() call on
// the same instance added that call's leftover start on top of its own — every
// slot of every record off by the previous match's offset, silently. Nothing
// covered it: no byteident fixture combines groups_func with hints:
// [batch-find], and the batch groups export is the only caller of a capture
// body that is not the groups wrapper.
//
// Locals (beyond params 0-4): 5=pos i32, 6=count i32, 7=r i64,
// 8=relStart i32, 9=relEnd i32, 10=absStart i32, 11=matchLen i32,
// 12=recBase i32, 13=capRes i32, 14=adj i32, 15=slotVal i32.
func buildBatchGroupsWrapperBody(findFuncIdx, captureFuncIdx, numGroups, outGroups, tableMemIdx int, winGlobal int32, mode findFromMode, capStartGlobal, minLen int32, def *defaultSearch, route *twinRoute) []byte {
	// The `mode` parameter is what decides how this wrapper hands the find
	// body its position: emitFindCallFromPos seeds the find-from channel for
	// an ffNative body and narrows for an ffLegacyNarrow one. A comment here
	// used to say the conversion had not happened and that "panicking is
	// deliberate" — on a function that neither panics nor needs to.

	recordSize := 8 + outGroups*8

	var b []byte
	// Locals: 2×i32 (pos, count), 1×i64 (r), 9×i32 (relStart, relEnd,
	// absStart, matchLen, recBase, capRes, adj, slotVal, prevEnd) — and with
	// a default (default_search.go), 3×i32 and 2×i64 after.
	if def != nil {
		b = append(b, 0x05)
	} else {
		b = append(b, 0x03)
	}
	b = append(b, 0x02, 0x7F)
	b = append(b, 0x01, 0x7E)
	b = append(b, 0x09, 0x7F)
	dl := defLocals{a: 17, t: 18, s: 19, n: 20, n2: 21}
	if def != nil {
		b = append(b, 0x03, 0x7F, 0x02, 0x7E)
	}

	// pos = start_pos; count = 0 (as every local starts); prevEnd = -1, read
	// only where a match can be empty.
	b = append(b, 0x20, 0x04, 0x21, 0x05)
	if minLen == 0 {
		b = append(b, 0x41, 0x7F, 0x21, 0x10)
	}
	if def != nil {
		b = def.emitEnter(b, 0, 1, 4, dl)
	}

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $L

	// if count >= out_cap: br $done
	b = append(b, 0x20, 0x06, 0x20, 0x03, 0x4F, 0x0D, 0x01)
	// if pos > len: br $done
	b = append(b, 0x20, 0x05, 0x20, 0x01, 0x4B, 0x0D, 0x01)

	// r = find(...), searching from pos
	b = emitFindCallFromPos(b, findFuncIdx, mode, 0x05, 0x07, route)

	// if r < -1: return abi.BTStackOverflow — see the batch find wrapper's
	// matching comment for why this precedes the r < 0 exit.
	b = emitBTOverflowGuardI64(b, 0x07)

	// if r < 0: br $done
	b = append(b, 0x20, 0x07, 0x42, 0x00, 0x53, 0x0D, 0x01)

	// Locals 8 and 9 hold the match's start and end: ABSOLUTE for a body that
	// reports them so (mode.native()), which saves re-adding pos at every use
	// below, else relative to pos. absStart / absEnd push them absolute.
	abs := mode.native()
	if abs {
		b = append(b, 0x20, 0x07, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x08) // start = wrap(r >> 32)
		b = append(b, 0x20, 0x07, 0xA7, 0x21, 0x09)                   // end = wrap(r)
	} else {
		b = emitUnpackRelative(b, mode, 0x07, 0x05, 0x08, 0x09)
	}
	absStart := func(b []byte) []byte {
		if abs {
			return append(b, 0x20, 0x08)
		}
		return append(b, 0x20, 0x05, 0x20, 0x08, 0x6A)
	}
	absEnd := func(b []byte) []byte {
		if abs {
			return append(b, 0x20, 0x09)
		}
		return append(b, 0x20, 0x05, 0x20, 0x09, 0x6A)
	}

	if winGlobal >= 0 {
		// Window mode: the capture body gets the caller's real (ptr,len)
		// and this match's extent out of band — see buildGroupsWrapperBody.
		// adj = pos + relStart (window start, also the slot rebase that
		// window mode makes unnecessary below)
		b = append(absStart(b), 0x21, 0x0E)
		// matchLen local reused as the window end = pos + relEnd
		b = append(absEnd(b), 0x21, 0x0B)
		b = append(b, 0x20, 0x0E)
		b = append(b, 0x24)
		b = utils.AppendULEB128(b, uint32(winGlobal))
		b = append(b, 0x20, 0x0B)
		b = append(b, 0x24)
		b = utils.AppendULEB128(b, uint32(winGlobal+1))
	} else {
		// absStart = ptr + pos + relStart
		b = append(absStart(append(b, 0x20, 0x00)), 0x6A, 0x21, 0x0A)
		// matchLen = relEnd - relStart
		b = append(b, 0x20, 0x09, 0x20, 0x08, 0x6B, 0x21, 0x0B)
		if capStartGlobal >= 0 {
			// adj = pos + relStart, hoisted above the call because the capture
			// body reads the channel at register-init time. Below the call it
			// is computed only for the rebasing pass, which absolute slots do
			// not need — so a body with the channel computes it HERE and one
			// without computes it THERE, and neither pays for the other.
			b = append(absStart(b), 0x22, 0x0E)
			b = append(b, 0x24)
			b = utils.AppendULEB128(b, uint32(capStartGlobal))
		}
	}
	// recBase = out_ptr + count*recordSize
	b = append(b, 0x20, 0x02, 0x20, 0x06, 0x41)
	b = utils.AppendSLEB128(b, int32(recordSize))
	b = append(b, 0x6C, 0x6A, 0x21, 0x0C)
	b = emitRemovedGroupSlots(b, 0x0C, 8, numGroups, outGroups)

	// capRes = call capture(absStart, matchLen, recBase+8)
	// (window mode: capture(ptr, len, recBase+8))
	if winGlobal >= 0 {
		b = append(b, 0x20, 0x00, 0x20, 0x01)
	} else {
		b = append(b, 0x20, 0x0A, 0x20, 0x0B)
	}
	b = append(b, 0x20, 0x0C, 0x41, 0x08, 0x6A)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(captureFuncIdx))
	b = append(b, 0x21, 0x0D)

	// if capRes < -1: return abi.BTStackOverflow (before the capRes < 0 exit,
	// same reason as the find result above).
	b = emitBTOverflowGuardI32(b, 0x0D)

	// if capRes < 0: br $done
	b = append(b, 0x20, 0x0D, 0x41, 0x00, 0x48, 0x0D, 0x01)

	// adj = pos + relStart
	// (window mode already computed it, and its slots need no adjusting;
	// so did the absolute-slot channel, above the call, for the same reason)
	if winGlobal < 0 && capStartGlobal < 0 {
		b = append(absStart(b), 0x21, 0x0E)
	}

	// Adjust each of numGroups*2 slot ints at recBase+8+g*4 by +adj (skip
	// unmatched groups, encoded as -1). Skipped whenever the slots already
	// arrive absolute: window mode makes them relative to ptr, and
	// capStartGlobal makes the body add the start itself.
	for g := 0; winGlobal < 0 && capStartGlobal < 0 && g < numGroups*2; g++ {
		off := uint32(8 + g*4)
		b = append(b, 0x20, 0x0C)
		b = append(b, 0x28, 0x02)
		b = utils.AppendULEB128(b, off)
		b = append(b, 0x22, 0x0F) // tee slotVal
		b = append(b, 0x41, 0x00, 0x4E)
		b = append(b, 0x04, 0x40) // if (void)
		b = append(b, 0x20, 0x0C)
		b = append(b, 0x20, 0x0F, 0x20, 0x0E, 0x6A)
		b = append(b, 0x36, 0x02)
		b = utils.AppendULEB128(b, off)
		b = append(b, 0x0B) // end if
	}

	// Copy the (now-adjusted) whole-match slot0/slot1 into the record's
	// start/end prefix.
	b = append(b, 0x20, 0x0C, 0x20, 0x0C, 0x28, 0x02, 0x08, 0x36, 0x02, 0x00)
	b = append(b, 0x20, 0x0C, 0x20, 0x0C, 0x28, 0x02, 0x0C, 0x36, 0x02, 0x04)

	// Go's FindAllSubmatchIndex rule: an EMPTY match
	// beginning exactly where the previous REPORTED match ended is suppressed.
	// The batch FIND wrapper has carried this since (B) shipped; this one was
	// missed, so `(a*)` on "bab" reported a 2-2 Go does not.
	//
	// Suppressing means simply not counting the record: recBase is derived
	// from count, so the next match overwrites the slots just written. As in
	// the find wrapper, this cannot truncate the batch — the loop still exits
	// only on a full buffer or an exhausted input.
	//
	// A pattern that cannot match empty (minLen > 0) has nothing to suppress
	// and always advances to the match's end: the test and the choice were
	// ~26 of the ~105 instructions a record cost, which made a batch 23% dearer
	// per match than one groups call per match (`(a)(b?)` 278 vs 342 fuel).
	if minLen > 0 {
		b = append(b, 0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06) // count += 1
		b = append(absEnd(b), 0x21, 0x05)                       // pos = the match's end
	} else {
		b = append(b, 0x20, 0x08, 0x20, 0x09, 0x46) // relStart == relEnd
		b = absStart(b)
		b = append(b, 0x20, 0x10, 0x46) // == prevEnd
		b = append(b, 0x71)             // and
		b = append(b, 0x45)             // eqz → report it
		b = append(b, 0x04, 0x40)       // if (void)
		// count += 1; prevEnd = pos + relEnd
		b = append(b, 0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06)
		b = append(absEnd(b), 0x21, 0x10)
		b = append(b, 0x0B) // end if

		// pos = relEnd > relStart ? pos+relEnd : pos+relStart+1
		b = append(b, 0x20, 0x09, 0x20, 0x08, 0x4B)
		b = append(b, 0x04, 0x7F)
		b = absEnd(b)
		b = append(b, 0x05)
		b = append(absStart(b), 0x41, 0x01, 0x6A)
		b = append(b, 0x0B)
		b = append(b, 0x21, 0x05)
	}

	b = append(b, 0x0C, 0x00) // br $L (continue)
	b = append(b, 0x0B)       // end loop
	b = append(b, 0x0B)       // end block $done

	if def != nil {
		b = emitBatchWindow(b, def, dl, 0x06, 0x05)
	}
	b = append(b, 0x20, 0x06) // return count
	b = append(b, 0x0B)       // end function
	return b
}

// appendBatchGroupsWrapperCodeEntry appends a size-prefixed batch groups wrapper body to cs.
func appendBatchGroupsWrapperCodeEntry(cs []byte, findFuncIdx, captureFuncIdx, numGroups, outGroups, tableMemIdx int, winGlobal int32, mode findFromMode, capStartGlobal, minLen int32, def *defaultSearch, route *twinRoute) []byte {
	body := buildBatchGroupsWrapperBody(findFuncIdx, captureFuncIdx, numGroups, outGroups, tableMemIdx, winGlobal, mode, capStartGlobal, minLen, def, route)
	cs = utils.AppendULEB128(cs, uint32(len(body)))
	return append(cs, body...)
}

// buildBatchLitChainGroupsWrapperBody emits the WASM body for the batch
// groups export over a Path B native lit-chain groups body. Signature
// (type 4), same ABI as buildBatchGroupsWrapperBody:
//
//	(ptr i32, len i32, out_ptr i32, out_cap i32, start_pos i32) → i32 (count)
//
// Unlike buildBatchGroupsWrapperBody there is only one function to call:
// captureFuncIdx (type 2, (i32,i32,i32)→i32 meaning (ptr,len,out_ptr), NOT
// buildGroupsWrapperBody's captureFuncIdx meaning (absStart,matchLen,
// slots_out_ptr) — same WASM type, different convention, hence a dedicated
// wrapper rather than reusing buildBatchGroupsWrapperBody) IS the exported
// groups function for this pattern shape (compiledPattern.anchored's native
// A.3 meaning — see appendLitChainFindGroupsCodeEntry and siblings).
//
// How the scan position reaches captureFuncIdx depends on `mode`, which is
// compiledPattern.captureFromMode:
//
//   - ffNative (the three lit-chain A.3 bodies): through the FIND-FROM CHANNEL
//     (find_from.go), with the WHOLE buffer handed to the body. That is what
//     makes this export agree with the plain groups export on the same input —
//     `\b` and `(?m:^)` at the resume position judge the real preceding byte
//     rather than a slice edge — and it makes every slot the body writes
//     ABSOLUTE, so this wrapper adjusts nothing.
//
//   - ffAnchoredZeroOnly (the general native-anchored TDFA/Backtracking
//     capture body, compiledPattern.anchored set via isAnchoredFind): the body
//     does not read the channel, so the buffer is NARROWED to (ptr+pos,
//     len-pos) and every returned slot is rebased by +pos, unchanged from
//     before.
//
// captureFuncIdx returns the match end position (absolute under ffNative,
// relative to the ptr it was given under narrowing), or -1. It writes group 0
// (the whole match) at slots [0:8), so writing directly into the record's slot
// area (recBase+8) lines group 0 up with the record's [8:16) group-0 slots for
// free; the group-0 start/end are then copied into the record's [0:8) header —
// the same record layout buildBatchGroupsWrapperBody produces, so the JS/TS
// consumer needs no path-specific branching.
//
// The advance step cannot assume the body always strictly advances (a capture
// body that CAN match zero-length, e.g. `^(a*)?` at end of input), so it uses
// the same end>start-guarded rule as buildBatchGroupsWrapperBody, read back
// from the record's just-written, absolute start/end header.
//
// Locals (beyond params 0-4): 5=pos i32, 6=count i32, 7=recBase i32,
// 8=r i32, 9=slotVal i32 (narrowing form only).
func buildBatchLitChainGroupsWrapperBody(captureFuncIdx, numGroups, outGroups int, mode findFromMode, minLen int32) []byte {
	if !mode.native() && mode != ffAnchoredZeroOnly {
		panic("compile: batch groups over an anchored capture body with mode " +
			mode.String() + " — see find_from.go")
	}
	native := mode.native()
	recordSize := 8 + outGroups*8

	var b []byte
	// Locals: 5 × i32 (pos, count, recBase, r, slotVal). slotVal is unused by
	// the native form; declaring it regardless keeps the local indices of the
	// two forms identical.
	// With an empty match to suppress, prevEnd after them.
	b = append(b, 0x01)
	if minLen == 0 {
		b = append(b, 0x06, 0x7F)
	} else {
		b = append(b, 0x05, 0x7F)
	}

	// pos = start_pos; count = 0
	b = append(b, 0x20, 0x04, 0x21, 0x05)
	b = append(b, 0x41, 0x00, 0x21, 0x06)
	if minLen == 0 {
		b = append(b, 0x41, 0x7F, 0x21, 0x0A) // prevEnd = -1
	}

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $L

	// if count >= out_cap: br $done
	b = append(b, 0x20, 0x06, 0x20, 0x03, 0x4F, 0x0D, 0x01)
	// if pos > len: br $done
	b = append(b, 0x20, 0x05, 0x20, 0x01, 0x4B, 0x0D, 0x01)

	// recBase = out_ptr + count*recordSize
	b = append(b, 0x20, 0x02, 0x20, 0x06, 0x41)
	b = utils.AppendSLEB128(b, int32(recordSize))
	b = append(b, 0x6C, 0x6A, 0x21, 0x07)
	b = emitRemovedGroupSlots(b, 0x07, 8, numGroups, outGroups)

	if native {
		// Tell the body where to resume, then hand it the WHOLE buffer.
		b = emitFindFromSet(b, 0x05)
		// r = call capture(ptr, len, recBase+8)
		b = append(b, 0x20, 0x00)
		b = append(b, 0x20, 0x01)
	} else {
		// r = call capture(ptr+pos, len-pos, recBase+8)
		b = append(b, 0x20, 0x00, 0x20, 0x05, 0x6A)
		b = append(b, 0x20, 0x01, 0x20, 0x05, 0x6B)
	}
	b = append(b, 0x20, 0x07, 0x41, 0x08, 0x6A)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(captureFuncIdx))
	b = append(b, 0x21, 0x08)

	// if r < 0: br $done
	b = append(b, 0x20, 0x08, 0x41, 0x00, 0x48, 0x0D, 0x01)

	if !native {
		// Adjust each of numGroups*2 slot ints at recBase+8+g*4 by +pos (skip
		// unmatched groups, encoded as -1). The native form's slots are
		// absolute already.
		for g := 0; g < numGroups*2; g++ {
			off := uint32(8 + g*4)
			b = append(b, 0x20, 0x07)
			b = append(b, 0x28, 0x02)
			b = utils.AppendULEB128(b, off)
			b = append(b, 0x22, 0x09) // tee slotVal
			b = append(b, 0x41, 0x00, 0x4E)
			b = append(b, 0x04, 0x40) // if (void)
			b = append(b, 0x20, 0x07)
			b = append(b, 0x20, 0x09, 0x20, 0x05, 0x6A)
			b = append(b, 0x36, 0x02)
			b = utils.AppendULEB128(b, off)
			b = append(b, 0x0B) // end if
		}
	}

	// Copy the whole-match slot0/slot1 into the record's start/end prefix.
	b = append(b, 0x20, 0x07, 0x20, 0x07, 0x28, 0x02, 0x08, 0x36, 0x02, 0x00)
	b = append(b, 0x20, 0x07, 0x20, 0x07, 0x28, 0x02, 0x0C, 0x36, 0x02, 0x04)

	if minLen > 0 {
		// count += 1
		b = append(b, 0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06)
	} else {
		// An empty match where the last reported one ended is not reported
		// (buildBatchGroupsWrapperBody): not counted, its record is reused.
		b = append(b, 0x20, 0x07, 0x28, 0x02, 0x00, 0x20, 0x07, 0x28, 0x02, 0x04, 0x46) // start == end
		b = append(b, 0x20, 0x07, 0x28, 0x02, 0x00, 0x20, 0x0A, 0x46)                   // start == prevEnd
		b = append(b, 0x71, 0x45, 0x04, 0x40)                                           // unless both: if
		b = append(b, 0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06)                         // count += 1
		b = append(b, 0x20, 0x07, 0x28, 0x02, 0x04, 0x21, 0x0A)                         // prevEnd = end
		b = append(b, 0x0B)
	}

	// pos = end > start ? end : start + 1, reading the absolute start/end
	// just written to the record header at recBase+0/recBase+4.
	b = append(b, 0x20, 0x07, 0x28, 0x02, 0x04) // adjEnd = mem32[recBase+4]
	b = append(b, 0x20, 0x07, 0x28, 0x02, 0x00) // adjStart = mem32[recBase+0]
	b = append(b, 0x4B)                         // i32.gt_u
	b = append(b, 0x04, 0x7F)                   // if (result i32)
	b = append(b, 0x20, 0x07, 0x28, 0x02, 0x04)
	b = append(b, 0x05) // else
	b = append(b, 0x20, 0x07, 0x28, 0x02, 0x00, 0x41, 0x01, 0x6A)
	b = append(b, 0x0B) // end if
	b = append(b, 0x21, 0x05)

	b = append(b, 0x0C, 0x00) // br $L (continue)
	b = append(b, 0x0B)       // end loop
	b = append(b, 0x0B)       // end block $done

	b = append(b, 0x20, 0x06) // return count
	b = append(b, 0x0B)       // end function
	return b
}

// appendBatchLitChainGroupsWrapperCodeEntry appends a size-prefixed Path B
// batch groups wrapper body to cs.
func appendBatchLitChainGroupsWrapperCodeEntry(cs []byte, captureFuncIdx, numGroups, outGroups int, mode findFromMode, minLen int32) []byte {
	body := buildBatchLitChainGroupsWrapperBody(captureFuncIdx, numGroups, outGroups, mode, minLen)
	cs = utils.AppendULEB128(cs, uint32(len(body)))
	return append(cs, body...)
}
