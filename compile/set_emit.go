package compile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sort"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/utils"
)

// --------------------------------------------------------------------------
// Phase 4c: per-set WASM compilation

// compiledSet is the WASM artefact for one `sets:` entry.
// The match function body is not stored here — it is built at assemble time
// (when function-table indices are known) by emitSetMatchFnFinal.
type compiledSet struct {
	// triggerIDs: the split members whose literal prefix stays in the buckets
	// as a TRIGGER (set_split.go "Triggers"); trigDone, per such id, the
	// global the kept `scan_any` walk marks its member's search run in, and
	// trigHitIdx the hidden trigHit function that search is, by id.
	triggerIDs map[int]bool
	trigDone   map[int]uint32
	trigHitIdx map[int]int

	// err is a member that fits no engine (setFailure): the set does not
	// compile. Every caller of CompileSet that builds a module checks it.
	err error

	// midSweepWork / midSweepBudget are the module globals of the
	// overlapping `find`'s in-call counter, emitted wherever the answer cache
	// is: once the walk has cost what the sweep would, the body bails out and
	// the wrapper sweeps and answers from the cache. -1 = none.
	midSweepWork, midSweepBudget int32
	// companion is the split variant of an overlapping set whose answer cache
	// serves its not-provably-linear members: the exported `find` (and batch
	// entry) hand a drive with no usable cache to it. internal marks such a
	// companion — compiled into the module, never exported.
	// companionFindIdx / companionBatchIdx are its entries' function indices,
	// settled by the assembler. regionEnd is the set's table-region frontier,
	// where a companion's tables may start.
	// btSplit: a split member is served by the Backtracking find, which can
	// answer "unknown" (abi.BTStackOverflow) — so the `_all` form is the wide
	// one, as for a Backtracking bucket, and the batch entry guards the answer.
	btSplit bool
	// forceWideAll: the `_all` form is the wide one by the caller's decision
	// (CompileSetOptions.forceWideAll).
	forceWideAll bool
	// sweepBudget: the program sweep's single-block budget, 0 meaning
	// config.SetOverlapCacheMaxBytes (CompileSetOptions.WithSweepBudget).
	sweepBudget int64
	// def is the set's default state for a standalone module's callers that
	// hand none over (default_search.go); nil for none.
	def                                 *setDefault
	companion                           *compiledSet
	internal                            bool
	companionFindIdx, companionBatchIdx int
	regionEnd                           int32
	// scanComp is the SPLIT copy of a set whose scan pair alone needs the
	// split (scanSplitOnly): the set itself is compiled without the
	// scan pair, so its overlapping `find` keeps the answer cache a split
	// compile cannot read, and its two scan exports, named fwdScanAny /
	// fwdScanAll, forward to scanComp's — scanCompIdx, settled by the
	// assembler.
	scanComp *compiledSet
	// keptCache is the KEPT members of an overlapping set that splits
	// members, compiled as an internal set that reads the answer cache; the
	// merge wrapper calls its `find` at keptCacheFindIdx, settled by the
	// assembler (keptCacheSet). trustDesc marks such a set: its `find` skips
	// the descriptor check the merge in front of it already made.
	// progSweep is the split members' program sweeps (program_sweep.go), nil
	// for none.
	progSweep *setSweep
	// sweepIdx is its function's index, settled by the assembler.
	sweepIdx         int
	keptCache        *compiledSet
	keptCacheFindIdx int
	trustDesc        bool
	// keptDescGlobal / keptBatchGlobal: a batching split set's descriptor and
	// entry kind, for the merge in its worker (emitKeptCacheEntry); -1 for
	// none.
	keptDescGlobal, keptBatchGlobal int32
	fwdScanAny, fwdScanAll          string
	scanCompIdx                     map[setCapKind]int
	// scanSwWork is the scan pair's work counter, emitted where scanUnion is
	// its switch target (see scanSwitch); -1 = none. scanSwMark is the i64
	// global a `scan_all` body snapshots its answer in before each probe, so
	// the counter can tell a probe that recorded a NEW pattern from one that
	// found only patterns already recorded.
	scanSwWork, scanSwMark int32
	// scanUnion is a start-anywhere union automaton over the set's members
	// for the scan pair, beside the one unionScan holds: either the switch
	// target of a literal frontend's work counter, or — scanUnionDirect — the
	// scan pair's whole body, over EVERY member, when members are split out.
	scanUnion       *unionScanDFA
	scanUnionDirect bool
	scanUnionMask   uint64 // the ids below 64 it can report: its early exit
	scanUnionIDs    []int  // the ids it can report (a local automaton's mask, bodyMask)
	// split holds the members served by their own start-anywhere find instead
	// of by the buckets (set_split.go); splitData / splitSegs their tables.
	split     []splitMember
	splitData []byte
	splitSegs int
	// keptEmpty: every member the non-anchored capabilities serve is split,
	// so the merge wrappers have no bucket body to call.
	keptEmpty bool
	// keptPosGlobal is the module global the bucket `find` stamps with the
	// position it answered for, which a split set's merge wrapper reads
	// back even when out_cap = 0 wrote nothing. -1 = none.
	keptPosGlobal int32
	// splitSearch is the module's search global, which the merge hands each
	// split member's search its block through (valid when splitBlocks()).
	splitSearch uint32
	// splitBlocksGlobal carries the descriptor's blocks pointer from the
	// wrappers that read it to a batching set's merged worker, which takes
	// the gate pointer alone (valid when splitBlocks() && mergedWorker()).
	splitBlocksGlobal uint32
	// mergeState is the table address of the split merge's per-member state
	// (mslot), -1 when the merge keeps it in locals.
	mergeState int32
	// btBlockMembers is the Backtracking bucket members whose budget lasts
	// a `find` drive, in block order (btBlocksBase); btBlocksG the global
	// every exported capability sets on entry to the address of the first of
	// their blocks, 0 for none (emitBTBlocksPrologue).
	btBlockMembers []*btDriveMember
	btBlocksG      uint32
	// sparseCtr is the sparse buckets' work counter (set_sparse.go), nil for
	// none; companion is then the split copy it hands a drive over to.
	sparseCtr *sparseCounter
	// blocksSkip is how many leading search blocks are NOT this set's: in a
	// companion, its owner's (attachCompanion). forceAcceptBlocks: the owner
	// hands this set the caller's descriptor whichever magic it carries.
	blocksSkip int
	// blocksOwner is the set a companion's blocks belong to (attachCompanion):
	// the caller's array is that set's whole list (blocksTotal).
	blocksOwner       *compiledSet
	forceAcceptBlocks bool
	// noSweep withholds the overlapping answer cache (see compileSetWith).
	noSweep bool
	name    string

	// Capability export names; "" = not declared. `match` and `scan` were
	// retired — `match_any(...) >= 0` and
	// `scan_any(...) >= 0` are exactly what they returned.
	matchAny string // anchored, pattern id or -1
	matchAll string // anchored, bitmask / bitmap of ids
	scanAny  string // non-anchored, pattern id or -1
	scanAll  string // non-anchored, bitmask / bitmap of ids
	find     string // non-anchored, tuples at the next matching position
	// batchFind is `hints: [batch-find]` on the set. It adds
	// the batching multi-position export ALONGSIDE `find` — it is no longer a
	// capability of its own, so it cannot be declared without `find`.
	batchFind bool
	// patternCount is the worst-case number of tuples at ONE position, and
	// therefore how many bits the batch cursor reserves for its intra-position
	// index. It is the same quantity the stubs know as <SET>_PATTERN_COUNT.
	patternCount int
	// batchPos is a transient emission flag: while it is set, the shared find
	// emitters build the shared per-position WORKER rather than an exported
	// `find` body. Set and cleared around one emitSetMatchFnFinal call by
	// emitSetWorkerBody; never read outside emission.
	//
	// The worker is what BOTH the exported `find` and the
	// batch loop call, so a batching set carries ONE set of bucket code rather
	// than two. The gate rule that used to be chosen here at compile time is
	// now a runtime parameter — see setFindCtx.pBatchMode.
	batchPos bool
	// suffixHasSkip mirrors SetSpec.suffixNeedsSkip: the tuple-writing suffix
	// functions carry a trailing `skip` parameter.
	suffixHasSkip bool

	// overlapping selects the ungated `find` body. The default
	// (false) is the gated, per-pattern non-overlapping body.
	overlapping bool

	// declaredIDSpace is SetSpec.IDSpaceSize — the id-space bound agreed with
	// the stub generators. Zero means "derive it";
	// read it through idSpaceSize(), never directly.
	declaredIDSpace int

	// maxLookback (M) is the largest distance between a mandatory literal and
	// the match start it can serve, over every pattern in the set. It bounds
	// the first-position drain.
	//
	// Never negative. A "-1 = unbounded" state was documented here and is
	// unreachable: a pattern whose prefix is variable-length is fallback-routed
	// by analyzePattern and never contributes a fixed prefix length at all, so
	// setMaxLookback only ever maximises over non-negative values. Nothing at
	// the use site handles a negative, which is what made the sentence a
	// hazard rather than a note.
	maxLookback int

	// prefixLenGroups[bi] partitions bucket bi's patterns by fixed prefix
	// length so each suffix-DFA call covers exactly one match start.
	prefixLenGroups [][]prefixLenGroup

	// suffixFnBodies[i] is the body for bucket i's suffix DFA function.
	suffixFnBodies [][]byte

	// scanProbeBodies[i] is bucket i's cheap bitmask-only probe
	// (compile/set_probe.go), emitted only when the set declares one of the
	// scan capabilities.
	scanProbeBodies [][]byte

	// scanProbeAnyBodies[i] is bucket i's first-hit-exit probe, used by `scan`
	// and `scan_any` only. Empty when the set
	// declares neither; `scan_all` always uses scanProbeBodies.
	scanProbeAnyBodies [][]byte

	// anyProbeIdx[bucket] = slot in scanProbeAnyBodies, or -1 when that
	// bucket has no separate first-hit body (single-pattern buckets, or a set
	// that needs only one exit rule).
	anyProbeIdx []int

	// anchoredBuckets / anchoredIDs / anchoredProbeBodies belong to the
	// anchored trio. They are a SEPARATE packing over the full patterns,
	// merged without leftmost-first pruning, because full consumption is not
	// a question a leftmost-first automaton can answer — see
	// compileAnchoredBuckets.
	anchoredBuckets     []*bucket
	anchoredIDs         [][]int
	anchoredProbeBodies [][]byte
	anchoredDataBytes   []byte
	anchoredDataSegs    int
	// anchoredUnion replaces that packing with ONE automaton when it can be
	// built. Non-nil means anchoredBuckets and
	// anchoredProbeBodies are EMPTY: the two are alternatives, never both, and
	// anchoredIDs then holds the whole set's ids as a single group because the
	// automaton reports for every pattern.
	anchoredUnion *anchoredUnion
	// anchoredBT are the anchored pair's Backtracking buckets — a member whose
	// own anchored DFA cannot be built inside the limits — one pattern each,
	// anchoredBTIDs their global ids. Their probes (anchoredBTProbeBodies,
	// filled by buildBTBodies) sit after the anchored DFA probes and are
	// called after the DFA part, by the bucket body and the union body alike.
	anchoredBT            []*bucket
	anchoredBTIDs         []int
	anchoredBTProbeBodies [][]byte

	// btFnBodies[i] is the Backtracking driver for the i-th BT fallback bucket
	//: (ptr, len, out_ptr) -> i32, the same shape a
	// single-pattern capture body has. Laid out LAST among a set's functions so
	// adding them moves no existing offset. btRegions is the one shared
	// stack/memo/scratch allocation they all use.
	// numBTFns is the count of Backtracking functions this set will emit — one
	// driver per BT bucket, plus one fallback per budgeted bucket (planBT),
	// laid out after every driver. It is
	// known in CompileSet, whereas btFnBodies is only FILLED at assembleModule
	// time (a driver's suffix body needs function indices). Every layout
	// question — funcCount, the function section, btFnBaseOffset — must use
	// this, never len(btFnBodies), or the declared function count comes up
	// short of the code section and the module fails to parse.
	numBTFns int
	// tableMemIdx is the memory this set's tables live in, kept so emitters
	// reached through setFindCtx can address them.
	tableMemIdx int
	btFnBodies  [][]byte
	btFnOwners  []string // the member each btFnBodies entry serves, for messages
	btRegions   *btSharedRegions
	// btWorkBudget and btStackStart are CompileSetOptions.BTWorkBudget and
	// BTStackStart, kept for buildBTBodies, which builds the drivers at
	// assembly time when the options are gone.
	btWorkBudget int
	btStackStart int

	// prefixFnBodies[i] is the body for the i-th unique prefix DFA (backward scan).
	// Signature: (ptr i32, scan_end i32) → i32  (type 0)
	prefixFnBodies [][]byte

	// prefixDataBytes/prefixDataSegCount: data segments for prefix DFA tables.
	prefixDataBytes    []byte
	prefixDataSegCount int

	// unionScan is the start-anywhere union automaton serving `scan` and the
	// narrow `scan_all` when the set has no literal frontend to skip with.
	// Nil when the set is ineligible or kept its
	// per-position path.
	unionScan *unionScanDFA

	// phase2Union is the start-anywhere automaton over this set's FALLBACK
	// patterns ONLY, and it exists exactly for the sets unionScan cannot
	// serve: a MIXED set, with a literal frontend AND at least one fallback
	// bucket.
	//
	// Such a set is the expensive shape. One fallback pattern must be tried at
	// every position, which switches the frontend's SIMD skip off for the
	// WHOLE scan, so `error` and `warning` crawl because `[0-9]{16}` is in the
	// same set. Measured ~102 fuel/byte against 27 for a union walk.
	//
	// The split refuses to interleave them: the frontend pass runs the literal
	// frontend with its skip intact over the literal buckets alone, the union pass walks the
	// fallback patterns in one pass. Nil when the set is not mixed, when the
	// fallback subset cannot be determinised (word boundaries, (?m) anchors,
	// ids >= 64, state budget), or when no capability wants it.
	phase2Union *unionScanDFA

	// phase1Only switches the frontend emitters to the phase-1 VIEW of this
	// set: the fallback buckets are not emitted, and the guards that disable a
	// prefilter because fallback buckets exist are lifted. Set only around the
	// phase-1 body emission, the same way set_batch.go drives batchPos.
	phase1Only bool

	// prefixFnIdx[bi][k]: index into prefixFnBodies for pattern at bitPos k in bucket bi.
	// -1 means trivial prefix (always passes; bit is always set in validMask).
	prefixFnIdx [][]int

	// trivialPrefixMasks[bi]: bitmask of patterns in bucket bi with trivial prefix.
	trivialPrefixMasks []uint32

	// startAnchorMasks[bi]: bitmask of patterns anchored with \A / ^ — eligible
	// only at input position 0.
	startAnchorMasks []uint32

	// lineAnchorMasks[bi]: bitmask of patterns anchored with (?m:^) — eligible
	// at position 0 and at any position whose preceding byte is a newline.
	lineAnchorMasks []uint32

	// wordGuardMasks[bi] / noWordGuardMasks[bi]: bitmasks of patterns whose
	// prefix is a bare \b / \B (PatternInfo.wordGuard) — eligible where the
	// word-ness of input[pos-1] (none at 0) and input[pos] differs / agrees.
	// wordGuardOff is the 256-byte word table they read, or -1 when no bucket
	// carries a guard (every such set stays byte-identical).
	wordGuardMasks   []uint32
	noWordGuardMasks []uint32
	wordGuardOff     int32

	// prefixFixedLens[bi][k]: fixed prefix length for pattern k (minLen==maxLen>0); else 0.
	// Used for compile-time match start adjustment.
	prefixFixedLens [][]int

	// numSuffixFns == len(suffixFnBodies).
	numSuffixFns int

	// Data segments for literal tables, Teddy/AC tables, etc.
	dataBytes    []byte
	dataSegCount int

	// Bucket list and pattern-ID mapping used by the match function.
	buckets    []*bucket
	patternIDs [][]int // patternIDs[bucketIdx][bitPos] = global 0-based pattern index

	// Frontend strategy chosen for this set's literal scan.
	fe frontendKind

	// First-byte eligibility masks, one 256 x u32 table
	// per FALLBACK bucket that has something to clear. startableOff[bi] is the
	// table's address, or -1 when bucket bi has none — which is every bucket
	// on a set that does not qualify, so those sets stay byte-identical.
	startableOff       []int32
	startableDataBytes []byte
	startableDataSegs  int

	// Literal-existence absence prefilter.
	// absenceLits carries one literal per pattern that has one; absenceAlive
	// is the mask of patterns that have none and are therefore always reported
	// alive. absenceOK is false when the prefilter cannot serve this set.
	absenceLits  []absenceLit
	absenceAlive uint64
	absenceOK    bool

	// AC frontend (fe == frontendAC): Aho-Corasick automaton tables.
	acL                 *acLayout
	acDataBytes         []byte
	acDataSegCount      int
	acFirstByteSet      []byte // distinct first bytes for SIMD prefilter
	acFirstByteFlagsOff int32  // data offset of firstByteFlags[256] table
	// acProbe, when set, replaces the root-state prefilter's first-byte test
	// with a two-column one: a position is a candidate iff input[p+Off1] is
	// in Bytes1 AND input[p+Off2] is in Bytes2 (chooseACProbe says when).
	acProbe *packedPairPlan
	// acVerify: at a probe hit, dispatch on input[p+Col] and compare the
	// literals carrying that byte there; a matching ELIGIBLE literal jumps
	// straight to its trie node, no literal at all skips the position
	// (planACVerify, emitACVerify).
	acVerify *acVerifyPlan

	// Teddy frontend (fe == frontendTeddy): SIMD nibble tables.
	teddyTabs         *teddyTables
	teddyDataOffset   int32
	teddyDataBytes    []byte
	teddyDataSegCount int

	// Shufti frontend (fe == frontendShufti): distinct first bytes of all
	// literal buckets. Tables are inlined as v128.const in the emission,
	// so no data segment is needed.
	shuftiFirstByteSet []byte

	// Packed-pair frontend (fe == frontendPackedPair): the two probe
	// columns. Like Shufti this needs no data segment — the probe bytes are
	// emitted as i32.const/i8x16.splat pairs hoisted out of the scan loop.
	packedPair *packedPairPlan

	// shuftiAdaptive: true when Shufti was selected ONLY because
	// set-level LikelyNoMatch overrode a static verdict that scalar would
	// win (shuftiBeatsScalar(union) == false). Mirrors EmitPrefixScan's
	// `adaptive` gate for the single-pattern path: the
	// static heuristic can't tell "sparse runtime data" (override
	// genuinely wins) from "dense runtime data" (override regresses), so
	// emitSetMatchFnFinalShufti adds a runtime DenseCounter/DenseSkipFlag
	// switch that falls back to the scalar tail once density is confirmed,
	// instead of trusting the static override for the whole scan.
	shuftiAdaptive bool

	// unionSkipLNM enables emitUnionSkip — the SIMD stride through a union
	// state's self-loop run — in this set's scan bodies. Set-level
	// LikelyNoMatch only: the stride wins on input SPARSE in the exit set and
	// pays a probe for nothing on dense input, and the compiler cannot tell
	// the two apart. That is a hint's job, and the runtime staleness counter
	// bounds the cost of a wrong one.
	unionSkipLNM bool

	// overlapDPColOff is the module address of the backward sweep's two
	// working columns. Zero when the set emits no
	// sweep.
	overlapDPColOff int32

	// The answer cache's sweep, resolved once by sweepSrc: what it runs over
	// and the column's projection. wholeSweep is the whole-set automaton
	// compileSetWith built for a set whose buckets the sweep cannot run over
	// (planWholeSetSweep), nil otherwise.
	wholeSweep *overlapSweep
	sweep      *overlapSweep
	sweepDone  bool
	// The projected sweep's step table (cell x class -> the successor's cell
	// byte offset), overlapStepTabBytes.
	overlapStepTabOff int32

	// walkEndGlobal is the module global the tuple-writing suffix body stamps
	// with the farthest position its walk reached, or -1 when no body carries
	// the store. The answer cache's trigger reads it: charging a drive for the
	// extent it DELIVERED cannot see a pattern that walks far and matches
	// empty, and such a drive stayed quadratic with the counter reading zero.
	walkEndGlobal int32

	// litToBuckets[litID] = list of bucket indices sharing this literal.
	// Multiple buckets can share a literal when bin-packing splits large groups.
	litToBuckets [][]int
	litLens      []int

	// Diagnostics.
	diag *SetDiag
}

// setCapFn describes one exported capability function of a set.
type setCapFn struct {
	name    string     // WASM export name
	kind    setCapKind // which body to emit
	typeIdx byte       // WASM type-section index for its signature
}

// capFns returns the set's declared capabilities in a fixed order. The order
// is what assigns their function indices, so it must be stable between the
// function, export and code sections.
func (cs *compiledSet) capFns() []setCapFn {
	wide := cs.wideAll()
	allType := byte(setTypeI32I32ToI64)
	if wide {
		allType = setTypeI32x3ToI32
	}
	scanAllType := byte(setTypeI32x3ToI64)
	if wide {
		scanAllType = setTypeI32x4ToI32
	}
	// The gate-array slot is present on BOTH `find` bodies. Under
	// `overlapping: true` the array carries no match gates — it carries the
	// once-per-drive preflight's verdict instead, which is what lets that
	// verdict be computed once rather than on
	// every call. It is declared unconditionally rather than only when a
	// preflight is emitted, because the alternative makes an exported
	// signature depend on pattern analysis the caller cannot predict.
	findType := byte(setTypeI32x6ToI32)
	batchType := byte(setTypeBatchGated)
	batchName := ""
	if cs.batchFind {
		batchName = config.SetBatchExportName(cs.find)
	}
	scanAny, scanAll := cs.scanAny, cs.scanAll
	if cs.scanComp != nil {
		// Forwarded to the scan companion, whose `_all` form must be this
		// set's (scanSplitOnly checks).
		scanAny, scanAll = cs.fwdScanAny, cs.fwdScanAll
	}
	all := []setCapFn{
		{cs.find, capFind, findType},
		{batchName, capFindBatch, batchType},
		{scanAny, capScanAny, setTypeI32x3ToI32},
		{scanAll, capScanAll, scanAllType},
		{cs.matchAny, capMatchAny, setTypeI32I32ToI32},
		{cs.matchAll, capMatchAll, allType},
	}
	out := all[:0:0]
	for _, c := range all {
		if c.name != "" {
			out = append(out, c)
		}
	}
	return out
}

// capFnOffset is the index of capability kind's export within the set's
// functions, or -1 when it is not declared.
func (cs *compiledSet) capFnOffset(kind setCapKind) int {
	for i, c := range cs.capFns() {
		if c.kind == kind {
			return i
		}
	}
	return -1
}

// funcCount returns the number of WASM functions contributed by this compiled set:
// one per declared capability, plus the per-bucket suffix, prefix and probe helpers.
func (cs *compiledSet) funcCount() int {
	return len(cs.capFns()) + cs.hiddenFnCount() + cs.numSuffixFns + len(cs.prefixFnBodies) +
		len(cs.scanProbeBodies) + len(cs.scanProbeAnyBodies) + len(cs.anchoredProbeBodies) +
		len(cs.anchoredBTProbeBodies) + cs.numBTFns + cs.extraFnCount()
}

// btFnBaseOffset returns the index of the first Backtracking driver, which sit
// last so that adding them moved no existing sub-index.
func (cs *compiledSet) btFnBaseOffset() int {
	return cs.anchoredBTProbeBaseOffset() + len(cs.anchoredBTProbeBodies)
}

// anchoredBTProbeBaseOffset returns the index of the first anchored-pair
// Backtracking probe, right after the anchored DFA probes.
func (cs *compiledSet) anchoredBTProbeBaseOffset() int {
	return cs.anchoredProbeBaseOffset() + len(cs.anchoredProbeBodies)
}

// suffixFnBaseOffset returns the index of the first suffix function within this
// set's functions (relative to the set's base).
func (cs *compiledSet) suffixFnBaseOffset() int {
	return len(cs.capFns()) + cs.hiddenFnCount()
}

// prefixFnBaseOffset returns the index of the first backward-prefix function.
func (cs *compiledSet) prefixFnBaseOffset() int {
	return cs.suffixFnBaseOffset() + cs.numSuffixFns
}

// scanProbeBaseOffset returns the index of the first scan-probe function.
func (cs *compiledSet) scanProbeBaseOffset() int {
	return cs.prefixFnBaseOffset() + len(cs.prefixFnBodies)
}

// scanProbeAnyBaseOffset returns the index of the first first-hit-exit probe.
// Equal to anchoredProbeBaseOffset when the set emits none.
func (cs *compiledSet) scanProbeAnyBaseOffset() int {
	return cs.scanProbeBaseOffset() + len(cs.scanProbeBodies)
}

// anchoredProbeBaseOffset returns the index of the first anchored-probe function.
func (cs *compiledSet) anchoredProbeBaseOffset() int {
	return cs.scanProbeAnyBaseOffset() + len(cs.scanProbeAnyBodies)
}

// WASM type-section indices used by the set path. The full table is written
// by assembleModuleWithSets; these names keep the emitters readable.
const (
	setTypeI32I32ToI32 = 0 // (i32,i32)→i32      match / match_any / backward prefix
	setTypeI32I32ToI64 = 1 // (i32,i32)→i64      match_all, <= 64 patterns
	setTypeI32x3ToI32  = 2 // (i32,i32,i32)→i32  scan; scan_any; match_all bitmap form
	setMatchTypeSuffix = 3 // (i32×7)→i32        suffix DFA (tuple-writing)
	setTypeI32x5ToI32  = 5 // (i32×5)→i32        per-pattern batch wrappers; the DP sweep
	setTypeI32x4ToI32  = 6 // (i32×4)→i32        bucket probes; scan_all bitmap form
	setTypeI32x3ToI64  = 7 // (i32,i32,i32)→i64  scan_all <= 64 patterns
	setTypeI32x6ToI32  = 8 // (i32×6)→i32        find, gated (default)
	setTypeSuffixGated = 9 // (i32×8)→i32        suffix DFA with a gate pointer

	// find_batch. The cursor is an i64 in and an i64 out: the value the
	// export returns is passed back verbatim as the next call's cursor.
	setTypeBatchGated = 10 // (i32,i32,i64,i32,i32,i32)→i64  find_batch
	//                          ptr, len, cursor, SCRATCH, out, cap
	//
	// SIX parameters since 2026-09-11, not eight. The answer cache used to
	// arrive as a trailing (ptr, len) pair; it now comes from the scratch
	// descriptor the fourth parameter points at, which is the same place the
	// gate pointer comes from.
	//
	// There is no separate type for the OVERLAPPING batch entry. Both overlap
	// policies share ONE signature, so the second type was declared in every
	// set module and referenced by none.

	// Component-only, APPENDED so the indices above do not move. Emitted only
	// under `wasm_format: component`; a module build declares neither.
	setTypeCompVoid = 11 // (i32)→()      cm_free, cm_post, [dtor]<res>
	setTypeCompNext = 12 // (i32)→i32     [method]<res>.next, [resource-new]<res>
)

// numSetTypesBase is how many types the set assembler always declares. The two
// component types sit past it.
const numSetTypesBase = 11

// findWrapped reports whether the exported `find` is a thin WRAPPER over a
// hidden inner body rather than being that body itself.
//
// Two independent reasons put a wrapper there, and they compose:
//
//   - batching: both entries drive ONE per-position
//     worker, so the module carries one set of bucket code rather than two.
//   - the overlapping answer cache: `find` has to read the cache header, test
//     the trigger, possibly sweep and serve — all BEFORE the walk — and then
//     charge the walk's matched bytes to the drive's work counter AFTER it. An
//     epilogue cannot be spliced into a body that returns from several places,
//     so the body becomes a callee.
//
// A sparse counter needs a wrapper for its handover only in a set that does
// not split: in a split set the merge wrapper does it, and a second wrapper
// in the kept body's slot cost ~2% of the split set's fuel on match-dense
// text for nothing.
func (cs *compiledSet) findWrapped() bool {
	return cs.hasFind() && (cs.batchFind || cs.usesOverlapDP() || cs.sparseCtr != nil && len(cs.split) == 0)
}

// findInnerFnOffset returns the index of the hidden body the exported `find`
// wraps, or -1 when `find` IS the body. It sits immediately after the exported
// capability functions.
//
// A batching set's inner body is the shared per-position worker (`find`'s
// signature plus the batch-only trailing argument); a non-batching one's is the
// ordinary find body, unchanged and still taking a bare gate pointer.
func (cs *compiledSet) findInnerFnOffset() int {
	if !cs.findWrapped() {
		return -1
	}
	return len(cs.capFns())
}

// hiddenFnCount is how many non-exported functions the set contributes between
// its capability functions and its suffix functions.
func (cs *compiledSet) hiddenFnCount() int {
	n := 0
	if cs.findWrapped() {
		n++
	}
	// Two per split capability: the frontend pass over the literal buckets and
	// the union pass over the fallback patterns.
	n += 2 * len(cs.twoPhaseCaps())
	if cs.usesOverlapDP() {
		// TWO now: the checkpoint pass and the block materialiser. The
		// checkpointed cache splits what the whole-drive sweep did in one
		// function — sweep-and-store — into sweep-and-checkpoint plus
		// materialise-on-demand, because storing every tuple is the only
		// reason the region was linear in the input. A wide column adds its
		// update function (overlapAdvanceFnMinCells).
		n += 2
		if cs.overlapAdvanceFn() {
			n++
		}
	}
	return n
}

// overlapDPFnOffset is the index of the backward sweep within this set's
// functions, or -1. It sits after the two-phase bodies, so adding it moves no
// existing sub-index.
func (cs *compiledSet) overlapDPFnOffset() int {
	if !cs.usesOverlapDP() {
		return -1
	}
	n := len(cs.capFns())
	if cs.findWrapped() {
		n++
	}
	return n + 2*len(cs.twoPhaseCaps())
}

// overlapBlockFnOffset is the block materialiser, immediately after the
// checkpoint pass.
func (cs *compiledSet) overlapBlockFnOffset() int {
	if off := cs.overlapDPFnOffset(); off >= 0 {
		return off + 1
	}
	return -1
}

// overlapAdvanceFnOffset is the column-update function, immediately after the
// block materialiser; only when overlapAdvanceFn.
func (cs *compiledSet) overlapAdvanceFnOffset() int {
	return cs.overlapDPFnOffset() + 2
}

// gatedFind reports whether this set emits the default (per-pattern
// non-overlapping) `find` body, which threads a gate array through the suffix
// functions.
func (cs *compiledSet) gatedFind() bool { return cs.hasFind() && !cs.overlapping }

// findGateSlot reports whether the exported `find`, its batch entry and their
// shared worker carry a gate-array POINTER.
//
// Distinct from gatedFind on purpose, and the distinction is the whole of
// the one-signature ABI. gatedFind asks "does this body apply the
// per-pattern non-overlapping rule"; this asks "is there an array in
// the argument list". An overlapping `find` answers no to the first and yes
// to the second: it applies no match gates, but it needs somewhere
// caller-owned to keep the preflight's verdict across the calls of one drive,
// and the gate array already has exactly the contract that needs — caller
// zeroes it to start a drive, one drive per unchanging input.
//
// The suffix functions are NOT affected: only the top-level body reads the
// array, and only through emitGateMask.
func (cs *compiledSet) findGateSlot() bool { return cs.hasFind() }

// hasFind reports whether either position-reporting capability is declared.
func (cs *compiledSet) hasFind() bool { return cs.find != "" }

// setMatchTypeMatch is kept as the historical alias for the ungated find
// signature, which the per-pattern batch wrappers also reuse.
const setMatchTypeMatch = setTypeI32x5ToI32

// SetSpec is the resolved specification for one set, ready for compilation.
type SetSpec struct {
	Name string

	// Capability export names; "" = not declared. `Match` and `Scan` were
	// retired.
	MatchAny string
	MatchAll string
	ScanAny  string
	ScanAll  string
	Find     string
	// BatchFind is `hints: [batch-find]` on the set: emit the
	// Multi-position batch entry alongside Find, both driven by one shared
	// per-position worker. Meaningless without Find, and rejected at config
	// load in that case.
	BatchFind bool

	Overlapping bool // true = ungated `find` body

	// IDSpaceSize is one past the largest pattern id this set can report —
	// config.SetConfig.IDSpaceSize, the SAME function every stub generator
	// calls, so the two sides provably agree on the size of everything
	// indexed by pattern id (gate array, `_all` bitmap, and the narrow-vs-wide
	// `_all` ABI). Zero means "derive it from the
	// pattern ids", which is what the internal harnesses that build a SetSpec
	// directly (rather than from a config) get.
	IDSpaceSize int

	// MaxUnionStates is config.BuildConfig.MaxUnionStates: the union
	// automaton's construction cap (maxUnionStates); 0 for the default.
	MaxUnionStates int

	// DeclaredPatternCount is config.SetConfig.PatternCount — the number of
	// patterns the set SELECTS, before any are dropped for carrying captures
	// or exceeding the state limit. It sizes the stubs' tuple buffer, and with
	// it the batch cursor's k field, so it must be the DECLARED count both sides
	// can compute rather than the surviving one only the compiler sees —
	// a mismatch there is a memory-safety hazard, not a wrong answer.
	// Zero means "use the resolved count",
	// which is what the internal harnesses building a SetSpec directly get.
	DeclaredPatternCount int

	Patterns   []*PatternInfo // resolved, every selected entry
	PatternIDs []int          // pattern ids: top-level indices, then the set's own regexps (config.SetMember)
}

// patternCount is the count the batch cursor and the stubs' buffer are sized
// from: the declared one when the caller supplied it.
func (s SetSpec) patternCount() int {
	if s.DeclaredPatternCount > 0 {
		return s.DeclaredPatternCount
	}
	return len(s.Patterns)
}

// HasFind reports whether the set declares the position-reporting capability.
// It needs the tuple-writing suffix functions and is what Overlapping selects
// between; nothing else is affected.
func (s SetSpec) HasFind() bool { return s.Find != "" }

// gated reports whether the set's find bodies carry a gate array.
func (s SetSpec) gated() bool { return s.HasFind() && !s.Overlapping }

// suffixNeedsSkip reports whether the tuple-writing suffix functions carry the
// batch `skip` parameter. Only the OVERLAPPING batch body needs it: the gated
// one resumes a split position through the gate array instead, since the
// tuples it already delivered have gates recorded for them and the gate
// pre-mask therefore excludes exactly those patterns on re-entry.
//
// The parameter is added for every caller of the suffix function once it
// exists, not just the batch body — `find` passes a constant 0. One extra
// argument and one signed compare, on the tuple-write path only.
func (s SetSpec) suffixNeedsSkip() bool { return s.BatchFind && s.Overlapping }

// needsScanProbes reports whether the set declares one of the non-anchored
// capabilities other than `find`. Those answer "which patterns match here?"
// and use the cheap bitmask probe over the find-path buckets rather than the
// tuple-writing suffix function.
func (s SetSpec) needsScanProbes() bool {
	return s.ScanAny != "" || s.ScanAll != ""
}

// needsFirstHitProbes reports whether the set declares a capability that may
// stop at the first matching bit. `scan_all` is
// deliberately absent: its answer is the full bitmask at a position.
func (s SetSpec) needsFirstHitProbes() bool {
	return s.ScanAny != ""
}

// needsAnchoredBuckets reports whether the set declares one of the anchored
// capabilities, which require their own non-leftmost-first automata.
func (s SetSpec) needsAnchoredBuckets() bool {
	return s.MatchAny != "" || s.MatchAll != ""
}

// CompileSet compiles one set specification into a compiledSet.
// prefixPool and suffixPool are shared dedup pools across all sets in the file.
// assertBucketEmittable enforces the invariant that a bucket reaching suffix
// emission has a table to emit.
//
// genSuffixWASM answers a nil table with a body that returns 0, which is
// indistinguishable from "no match at this position". A bucket that got this
// far without one would therefore be gated by its literal, dispatched to, and
// silently report nothing at every candidate — the pattern would never match,
// with no warning and no --diag-json entry. That bug's live half
// was binPack's literal-singleton arm keeping a mergeSuffixDFA failure.
//
// A BUILD failure rather than a diagnostic, because by this point every packer
// is supposed to have dropped such a pattern already: admitOrDropFallback does
// it for the two fallback packers, and binPack's literal singleton now does it
// too. This is what stops a fourth site reintroducing the hole quietly.
//
// Backtracking buckets are excluded by the caller before this runs — having no
// table is the whole point of one.
func assertBucketEmittable(bi int, bkt *bucket) {
	if bkt.suffixDFA == nil {
		panic(fmt.Sprintf("set bucket %d (literal %q, %d patterns) has no suffix DFA and no BT "+
			"fallback: a packer admitted a bucket that can never match", bi, bkt.literal, len(bkt.patterns)))
	}
}

func CompileSet(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions) *compiledSet {
	if opts.globals == nil {
		opts.globals = &moduleGlobals{}
	}
	opts = opts.resolvedFor(spec)
	cs := compileSetSplit(spec, prefixPool, suffixPool, opts)
	cs.err = opts.fail.err
	return cs
}

// memorySizeLimit is a config size spelled as the set options spell a limit
// (exactLimit): unset is 0, "derive it"; a written 0 is negative.
func memorySizeLimit(m config.MemorySize) int {
	if !m.IsSet() {
		return 0
	}
	return exactLimit(int(min(m.Bytes(), math.MaxInt32)))
}

// compileSetWith is CompileSet with the members at the spec.Patterns indices
// in split served by their own start-anywhere find (set_split.go) rather than
// by the buckets. They stay in the anchored packing: only the non-anchored
// capabilities are split. nonLinear says a member is not provably linear in
// the set's bodies, which is what the work counters exist for.
func compileSetWith(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions, split []splitCand, nonLinear bool) *compiledSet {
	opts = opts.resolvedFor(spec)
	// THE nil-allocator fallback for the whole set path. A nil allocator means
	// this set is being compiled outside a module assembly — CompileSet is
	// reachable that way from tests that inspect the result rather than run
	// it — and numbering from a fresh allocator keeps the emitted bodies
	// self-consistent with each other.
	//
	// It belongs HERE, once, and not in the emitters. planBTRegions used to
	// carry a fallback of its own and genSuffixWASM a panic, so the same
	// condition had two answers a caller could not predict from either site;
	// with the allocator guaranteed from this entry, the emitters need no
	// policy at all and genSuffixWASM's panic is a real assertion again.
	//
	// The PATTERN path deliberately does the opposite — see the two
	// `buildOpts.globals != nil` guards in compilePatternBody. There a nil
	// allocator must NOT be replaced: a pattern compiled alone is assembled by
	// a caller whose own allocator never saw the allocation, so inventing one
	// here would emit a body reading a global the module never declares.
	// Those emitters degrade to the equivalent no-global form instead, which
	// is why they can afford to and these cannot.
	if opts.globals == nil {
		opts.globals = &moduleGlobals{}
	}
	diag := &SetDiag{Name: spec.Name, Mode: "byte"}
	if len(spec.Patterns) > 0 {
		diag.Mode = spec.Patterns[0].rp.modeName() // one mode for the whole set
	}
	// full is the whole set; spec, from here on, is what the buckets serve —
	// with a trigger member's pseudo-member in its place (set_split.go
	// "Triggers"). keptNT is spec without them: what a union automaton serves.
	full := spec
	keptNT := keptSpec(full, splitIndices(split))
	spec = keptNT
	trig := triggerPseudos(full, split, prefixPool, suffixPool)
	// A split BATCHING set gets no answer cache: its batch entry serves the
	// cache itself, without calling the worker the merge lives in, so a
	// cache would answer for the kept members alone.
	noSweep := len(split) > 0 && (spec.BatchFind || opts.noCache)
	for _, c := range split {
		diag.SplitMembers = append(diag.SplitMembers, full.PatternIDs[c.idx])
		if c.bt {
			diag.SplitBacktracking = append(diag.SplitBacktracking, full.PatternIDs[c.idx])
		}
	}
	// Sparse accept. Probes are served too: a sparse probe cannot return
	// a bucket-local bitmask — that is the 32-pattern ceiling it exists to
	// escape — so it returns a COUNT and leaves the matching GLOBAL ids in the
	// bucket's scratch, which emitRecordSparseProbe reads back.
	opts.AllowSparseAccept = true
	if len(trig) > 0 {
		// A trial packing decides whether the triggers fit; packing is
		// compile time only.
		ts := keptSpecTrig(full, splitIndices(split), trig)
		if triggersFit(ts, trig, binPack(ts.Patterns, opts, &SetDiag{}), opts) {
			spec = ts
		} else {
			trig = nil
		}
	}
	// Only find and the scan pair read these buckets: the anchored pair has a
	// packing of its own (compileAnchoredBuckets / the anchored union), so a
	// set declaring neither gets none — their tables were 34,282 of a
	// match_any-only SQL validator's 40,775 bytes, read by nothing, and
	// --diag-json reported a literal frontend the set did not have.
	var buckets []*bucket
	scans := spec.HasFind() || spec.ScanAny != "" || spec.ScanAll != ""
	if scans {
		buckets = binPack(spec.Patterns, opts, diag)
	}
	// A sparse bucket whose walk can outlive its members gets a work counter
	// that hands a gated drive over to a split copy of the set (set_sparse.go)
	// — beside split members and in a batching set too, where the merge
	// wrapper and the batch entry do the handover.
	var sparseCtr *sparseCounter
	if spec.gated() && !opts.noSparseCounter && !opts.noCache && anySparseCycle(buckets) {
		sparseCtr = &sparseCounter{
			work: opts.globals.AllocI64(0), first: opts.globals.Alloc(),
			blk: opts.globals.Alloc(), loaded: opts.globals.Alloc(),
		}
	}

	// Per-pattern absence literals, used by the preflights in place of
	// the union walk when available.
	absLits, absAlive, absOK := buildAbsenceLits(spec)

	// Build per-bucket pattern-ID mapping: patternIDs[bucketIdx][bitPos] = globalID.
	//
	// Through a map built once, not a linear search through spec.Patterns per
	// bucket member — that was O(P^2) in the pattern count, twice over (the
	// anchored packing below repeated it).
	globalIDOf := make(map[*PatternInfo]int, len(full.Patterns))
	for k, sp := range full.Patterns {
		globalIDOf[sp] = full.PatternIDs[k]
	}
	for k, sp := range spec.Patterns { // a trigger's pseudo-member is in spec only
		globalIDOf[sp] = spec.PatternIDs[k]
	}
	patternIDs := make([][]int, len(buckets))
	for bi, b := range buckets {
		ids := make([]int, len(b.patterns))
		for j, p := range b.patterns {
			ids[j] = globalIDOf[p]
		}
		patternIDs[bi] = ids
	}

	// An overlapping set whose buckets the answer cache's sweep cannot run
	// over directly is swept over a whole-set automaton instead. Decided HERE,
	// before any bucket body is emitted: every one of them must then stamp how
	// far it walked, which is what the cache's trigger charges.
	wholeSet := planWholeSetSweep(spec, buckets, patternIDs, opts, noSweep, len(split) > 0)

	// Determine frontend and collect unique literals.
	var lits [][]byte
	litSeen := make(map[string]bool)
	for _, b := range buckets {
		if !b.isFallback && b.literal != "" {
			if !litSeen[b.literal] {
				litSeen[b.literal] = true
				lits = append(lits, []byte(b.literal))
			}
		}
	}
	unicodeSet := len(spec.Patterns) > 0 && spec.Patterns[0].rp.unicode()
	fe := chooseLiteralFrontend(lits, unicodeSet)
	// TEST-ONLY measurement override. Placed here, before every
	// structural refusal below, so a forced frontend is still subject to the
	// rules that exist for correctness rather than for speed — a fallback
	// bucket still disables a position-skipping prefilter, AC still demotes
	// over budget, packed-pair still needs a qualifying probe window. Only the
	// crossover VERDICT is overridden.
	if opts.forceFrontend && len(lits) > 0 {
		fe = opts.ForceFrontend
	}

	// The scan pair's own union automaton (see planScanUnion). Planned here,
	// before anything reads the scan capabilities: a counter's probes must be
	// built to stamp their walks, and a set whose scan pair the union serves
	// directly builds no scan machinery in its buckets at all.
	// A sparse bucket that can walk for ever is the scan pair's case for the
	// counter and its union automaton too (a scan is one call).
	scanPlan := planScanUnion(full, keptNT, splitIndices(split), buckets, nonLinear || anySparseCycle(buckets), anyBTSplit(split))
	if scanPlan.direct {
		spec.ScanAny, spec.ScanAll = "", ""
	}

	// First pass: compute per-bucket prefix metadata (before building suffix DFAs).
	prefixFnIdx := make([][]int, len(buckets))
	prefixFixedLens := make([][]int, len(buckets))
	trivialPrefixMasks := make([]uint32, len(buckets))
	startAnchorMasks := make([]uint32, len(buckets))
	lineAnchorMasks := make([]uint32, len(buckets))
	wordGuardMasks := make([]uint32, len(buckets))
	noWordGuardMasks := make([]uint32, len(buckets))

	var prefixFnBodies [][]byte
	var prefixDataBytes []byte
	var prefixDataSegCount int
	prefixPoolToFnIdx := make(map[int]int) // prefixID → index in prefixFnBodies
	// prefixTableOffset is set after suffix DFA data; computed after suffix loop below.

	// Pre-compute prefix metadata but defer prefix DFA body generation until after suffix DFAs.
	for bi, bkt := range buckets {
		idxes := make([]int, len(bkt.patterns))
		pml := make([]int, len(bkt.patterns))
		var tm, sam, lam, wgm, nwgm uint32
		for j, p := range bkt.patterns {
			if j >= bucketMaskBits {
				idxes[j] = -1
				continue
			}
			if p.startAnchor {
				sam |= uint32(1) << uint(j)
			}
			if p.lineAnchor {
				lam |= uint32(1) << uint(j)
			}
			switch p.wordGuard {
			case wordGuardBoundary:
				wgm |= uint32(1) << uint(j)
			case wordGuardNoBoundary:
				nwgm |= uint32(1) << uint(j)
			}
			if p.trivialPrefix || p.prefixDFA == nil {
				idxes[j] = -1
				tm |= uint32(1) << uint(j)
				// pml[j] = 0 (trivial)
			} else {
				// analyzePattern guarantees a non-trivial prefix is
				// fixed-length: variable-length prefixes route to fallback.
				idxes[j] = p.prefixID
				pml[j] = p.prefixMaxLen
			}
		}
		prefixFnIdx[bi] = idxes
		prefixFixedLens[bi] = pml
		trivialPrefixMasks[bi] = tm
		startAnchorMasks[bi] = sam
		lineAnchorMasks[bi] = lam
		wordGuardMasks[bi] = wgm
		noWordGuardMasks[bi] = nwgm
	}

	// Build suffix DFA function bodies, one per bucket.
	// The suffix DFA now writes match tuples directly (Option C); no startMask needed.
	needScanProbes := spec.needsScanProbes()
	gatedFind := spec.gated()
	var suffixFnBodies [][]byte
	if spec.HasFind() {
		suffixFnBodies = make([][]byte, len(buckets))
	}
	var scanProbeBodies [][]byte
	if needScanProbes {
		scanProbeBodies = make([][]byte, len(buckets))
	}
	// Two probe variants are only needed when the set wants BOTH exit rules.
	// With no `scan_all` declared, nothing needs the mask-complete walk, so
	// the single probe simply IS the first-hit one and no second body — and
	// no module bytes — are spent.
	// The per-bucket liveness table the PROBES read (not the walk-entry exit
	// a bucket body carries, bucketLivenessExit) is only worth its per-byte
	// cost where a preflight will narrow the wanted mask; elsewhere it is the
	// reverted Candidate A all over again — a check that costs every byte and
	// can never fire. So it is built for gated `find`, and for an overlapping
	// body with a preflight of its own, on the scalar frontend, when some
	// bucket has a never-dying walk and NO bucket has a word-boundary or (?m)
	// member — asserted here rather than inherited, since buildUnionScanDFA
	// refuses such sets and they would get the table with no preflight to make
	// it fire. A scalar-frontend `scan_any` compiles to the union walk itself
	// and never consults one.
	//
	// For the overlapping body the structural half is overlapCanPreflight; the
	// other half is whether anything can actually COMPUTE the verdict, settled
	// by a trial construction of the union automaton. Deciding it by
	// construction rather than by a predicate is the point: buildUnionScanDFA
	// refuses for reasons no cheap test can predict — a union state count over
	// maxUnionScanStates, most of all — and every one of those refusals would
	// otherwise leave a set carrying the table with no preflight to fire it.
	// Building it twice costs compile time only, which CLAUDE.md's second
	// design principle spends freely to avoid runtime cost.
	overlapPreflight := overlapCanPreflight(spec, buckets) &&
		((absOK && len(absLits) > 0) || buildUnionScanDFA(spec, 0, false) != nil)
	needLiveness := (spec.gated() || overlapPreflight) && fe == frontendScalar
	if needLiveness {
		anyNeverDying, anyBoundary := false, false
		for _, bkt := range buckets {
			if bkt.suffixDFA == nil {
				// Includes BT fallback buckets, which have no table to
				// inspect. A liveness table is a per-DFA artefact; a BT bucket
				// simply never contributes one.
				continue
			}
			if hasNeverDyingState(bkt.suffixDFA) {
				anyNeverDying = true
			}
			if bkt.suffixDFA.hasWordBoundary || bkt.suffixDFA.hasNewlineBoundary {
				anyBoundary = true
			}
		}
		needLiveness = anyNeverDying && !anyBoundary
	}
	needFirstHit := spec.needsFirstHitProbes()
	soleFirstHit := needFirstHit && spec.ScanAll == ""
	needBothProbes := needFirstHit && spec.ScanAll != ""
	// ...and only for buckets where the two rules can actually differ. A
	// SINGLE-pattern bucket has one bit in validMask, so `lBits == validMask`
	// already fires at the first bit — the variant would be a byte-for-byte
	// duplicate. keywords-* is entirely single-pattern buckets, which is why
	// this check turns a ~21% module-size regression into ~0 there.
	// anyProbeIdx[bi] is the bucket's slot in scanProbeAnyBodies, or -1 to
	// use the ordinary probe.
	var scanProbeAnyBodies [][]byte
	anyProbeIdx := make([]int, len(buckets))
	for bi := range anyProbeIdx {
		anyProbeIdx[bi] = -1
	}
	// A bucket holding a trigger's pseudo-member stops at no first hit: the
	// pseudo accepts at its literal's end, before the kept members beside it
	// can, and a trigger the member's own search then refuses would leave
	// those members' bits unread.
	holdsTrigger := func(bkt *bucket) bool {
		for _, p := range bkt.patterns {
			if p.trigger {
				return true
			}
		}
		return false
	}
	if needScanProbes && needBothProbes {
		for bi, bkt := range buckets {
			if len(bkt.patterns) > 1 && !holdsTrigger(bkt) {
				anyProbeIdx[bi] = len(scanProbeAnyBodies)
				scanProbeAnyBodies = append(scanProbeAnyBodies, nil)
			}
		}
	}
	var allDataBytes []byte
	var totalDataSegs int
	tableOffset := opts.TableBase // data segment base for this set's tables

	// The tuple-writing suffix function is `find`'s alone:
	// it is the per-pattern extent machinery, and the other six capabilities
	// answer their question from the bitmask probe instead. A set that does
	// not declare `find` therefore emits no suffix FUNCTIONS at all — only
	// their DFA tables, which the probes share.
	needSuffixFns := spec.HasFind()
	// Suffix-table dedup. Buckets very often share a
	// suffix: `kw%03d[0-9a-z]{3}` gives every pattern its own literal and its
	// own bucket, but one identical `[0-9a-z]{3}` table, re-emitted once per
	// bucket. The tables are the bulk of such a module.
	//
	// Sound because genSuffixWASM's DATA is a function of (table, base) alone:
	// the bitmask tables are built from the table's own accept maps, whose bits
	// are per-bucket BIT POSITIONS, not global pattern ids. Global ids and
	// prefix lengths reach only the BODY, which is why each bucket still calls
	// genSuffixWASM with its own — we reuse the address, never the body.
	//
	// Identity is dfaFingerprint + dfaTableEqual, the same exact test dfaPool
	// uses. Both are exact rather than heuristic, so a table that is not
	// canonical simply fails to dedup; it can never alias onto a different one.
	//
	// The "DATA is a function of (table, base) alone" argument holds ONLY for
	// bitmask buckets. A SPARSE bucket's data additionally carries an
	// idMap of GLOBAL pattern ids plus per-state accept lists sized by its own
	// pattern count — none of which the table identity sees — so two sparse
	// buckets with structurally identical suffix DFAs would alias onto one
	// idMap and report the second bucket's matches under the first bucket's
	// ids (with different pattern counts, under baked offsets that no longer
	// match the emitted layout at all). Sparse buckets therefore never enter
	// the pool and never reuse a base.
	//
	// The pool is the MODULE's (moduleGlobals.suffixShare), so a set compiled
	// after this one — its no-cache companion above all, "the same set with
	// some members split out" — names these tables too. Across sets the
	// argument above does not hold (their options differ: a companion has
	// `find` alone), so a reuse is taken only when the data emitted at the
	// shared base is byte-for-byte the data already there; within a set it
	// always is.
	if opts.globals.suffixShare == nil {
		opts.globals.suffixShare = map[uint64][]sharedSuffix{}
	}
	suffixDedup := opts.globals.suffixShare
	// The module global the tuple-writing bodies stamp with their walk's reach,
	// or -1 when no bucket carries the store. ONE global: a single-bucket set's
	// one body allocates it, and under a whole-set sweep every later bucket
	// stamps the one the first allocated (genSuffixWASMWalkEnd), since the
	// trigger reads one.
	walkEndGlobal := int32(-1)
	for bi, bkt := range buckets {
		// A Backtracking fallback bucket has no table at all — that is the
		// point of it. Its suffix body is emitted later,
		// once the shared BT regions and the BT body's function index are
		// known, so this pass simply leaves its slot empty and advances
		// nothing.
		if bkt.btFallback != nil {
			continue
		}
		assertBucketEmittable(bi, bkt)
		var ctr *sparseCounter
		if bkt.sparse && sparseCycle(bkt) {
			ctr = sparseCtr
		}
		gen := func(base int32, g *moduleGlobals) (suffixArtifacts, []byte, int, int32) {
			return genSuffixWASMWalkEndCtr(ctr, walkEndGlobal, bkt.suffixDFA, int64(base), opts.TableMemIdx, patternIDs[bi], prefixFixedLens[bi], opts.LikelyMode, unicodeSet, needScanProbes, gatedFind, g, needBothProbes && anyProbeIdx[bi] >= 0, soleFirstHit && !holdsTrigger(bkt), needLiveness, spec.suffixNeedsSkip(), !noSweep && (wantsWalkExtent(spec, buckets, bi) || wholeSet != nil), scanPlan.counter,
				bucketLivenessExit(bkt))
		}
		var (
			art        suffixArtifacts
			dataBytes  []byte
			dataSegs   int
			nextOffset int32
			reused     bool
			fp         uint64
		)
		if bkt.suffixDFA != nil && !bkt.sparse {
			fp = dfaFingerprint(bkt.suffixDFA)
			for _, slot := range suffixDedup[fp] {
				if !dfaTableEqual(slot.t, bkt.suffixDFA) {
					continue
				}
				// Emitted at the shared base on a copy of the allocator, so a
				// body that does not fit the data there leaves nothing behind.
				g := opts.globals.clone()
				a, d, n, e := gen(slot.base, g)
				if bytes.Equal(d, slot.data) {
					opts.globals.adopt(g)
					art, dataBytes, dataSegs, nextOffset, reused = a, d, n, e, true
					break
				}
			}
		}
		if !reused {
			art, dataBytes, dataSegs, nextOffset = gen(tableOffset, opts.globals)
		}
		bkt.dp = art.dp
		if art.probeWalkEndGlobal >= 0 {
			bkt.probeWalkEndP1 = art.probeWalkEndGlobal + 1
		}
		if art.walkEndGlobal >= 0 {
			walkEndGlobal = art.walkEndGlobal
		}
		if art.sparseProbeReady {
			// The scratch address is decided by the emitter; the driver reads
			// probe results from it, so it is written back here rather than
			// recomputed.
			bkt.sparseScratch = art.sparseScratch
			bkt.sparseIDMapOff = art.sparseIDMapOff
			bkt.sparseMemberGlobalP1 = art.memberGlobalP1
		}
		if needSuffixFns {
			suffixFnBodies[bi] = art.fnBody
		}
		if needScanProbes {
			scanProbeBodies[bi] = art.scanProbe
			if needBothProbes && anyProbeIdx[bi] >= 0 {
				scanProbeAnyBodies[anyProbeIdx[bi]] = art.scanProbeAny
			}
		}
		if reused {
			// Bodies point at the tables emitted for the first bucket with
			// this suffix; emitting the identical bytes again would only
			// duplicate them. tableOffset must NOT advance.
			continue
		}
		if bkt.suffixDFA != nil && !bkt.sparse {
			suffixDedup[fp] = append(suffixDedup[fp], sharedSuffix{bkt.suffixDFA, tableOffset, dataBytes})
		}
		tableOffset = nextOffset // use actual memory end, not encoded size
		allDataBytes = append(allDataBytes, dataBytes...)
		totalDataSegs += dataSegs
	}

	// The whole-set automaton's tables, after every bucket's: its own layout,
	// read by the sweep alone.
	var wholeSweep *overlapSweep
	if wholeSet != nil {
		dp, dataBytes, dataSegs, nextOffset := genSweepTables(wholeSet.t, int64(tableOffset))
		wholeSweep = vetSweep(&overlapSweep{dp: dp, ids: wholeSet.ids, wholeSet: true}, func() bool { return true })
		if wholeSweep == nil {
			panic("compile: a whole-set sweep passed its trial layout and failed at its real base")
		}
		tableOffset = nextOffset
		allDataBytes = append(allDataBytes, dataBytes...)
		totalDataSegs += dataSegs
	}

	// Second pass: build prefix DFA function bodies (after suffix data, to avoid address overlap).
	prefixTableOffset := tableOffset // start after all suffix DFA data
	for bi, bkt := range buckets {
		// Resolve prefixID → fnIdx for non-trivial patterns in this bucket.
		for j, p := range bkt.patterns {
			if j >= bucketMaskBits || prefixFnIdx[bi][j] < 0 {
				continue // trivial or out of range
			}
			prefixID := p.prefixID
			fnIdx, ok := prefixPoolToFnIdx[prefixID]
			if !ok {
				revL := buildDFALayout(dfaLayoutParams{
					t:                    p.prefixDFA,
					tableBase:            int64(prefixTableOffset),
					needFind:             false,
					leftmostFirst:        false,
					compiledDFAThreshold: 0,
					useAcceptSideTable:   false,
					lmBareShufti:         false,
					lmNonMidShufti:       false,
					lmWideShufti:         false,
					// The backward scan reads the newline pre-accept table at
					// every '\n' of a prefix with a line anchor. Without this
					// it was never built, and the scan read whatever bytes sat
					// at offset 0 + state: `(?m:^)\d\d:\d\d ERROR` missed every
					// line after the first.
					forceNewline: p.prefixDFA.hasNewlineBoundary,
				})
				body := buildLitAnchorBackScanBody(revL, p.prefixDFA, opts.TableMemIdx, false, true)
				fnIdx = len(prefixFnBodies)
				prefixFnBodies = append(prefixFnBodies, body)
				prefixPoolToFnIdx[prefixID] = fnIdx
				rawPfx, cnt := stripSegCount(dfaDataSegments(revL, false, false))
				// buildLitAnchorBackScanBody reads midAcceptOff; emit it explicitly.
				midAccSeg := appendDataSegment(nil, revL.midAcceptOff, revL.midAcceptBytes)
				rawPfx = append(rawPfx, midAccSeg...)
				cnt++
				prefixDataBytes = append(prefixDataBytes, rawPfx...)
				prefixDataSegCount += cnt
				// Reserve whichever is larger: the encoded segments' length,
				// which is what this advanced by alone and which over-covers
				// tables laid out back to back, or the layout's own end,
				// which is the one that holds when a table sits past a gap
				// (the newline table follows the space immAcceptSize and
				// wbAcceptSize leave). tableEnd is a plain maximum over table
				// ends, so the second wins only where a table really ends
				// past the encoded length — anywhere else the advance, and
				// every later prefix table's address, is unchanged.
				adv := int32(len(rawPfx))
				if span := int32(revL.tableEnd) - prefixTableOffset; span > adv {
					adv = span
				}
				prefixTableOffset += adv
			}
			prefixFnIdx[bi][j] = fnIdx
		}
	}

	// Build literal-to-bucket(s) mapping and frontend data (AC or Teddy).
	// Multiple buckets can share a literal when bin-packing splits large groups
	// (> bitmaskWidth patterns with the same mandatory literal).
	var litToBuckets [][]int
	var litLens []int
	if len(lits) > 0 {
		litToBuckets = make([][]int, len(lits))
		litLens = make([]int, len(lits))
		for litID, lit := range lits {
			litLens[litID] = len(lit)
			for bi, bkt := range buckets {
				if !bkt.isFallback && bkt.literal == string(lit) {
					litToBuckets[litID] = append(litToBuckets[litID], bi)
				}
			}
		}
	}

	var acL *acLayout
	var acDataBytes []byte
	acDataSegCount := 0
	var acFirstByteSet []byte
	var acProbe *packedPairPlan
	var acVerify *acVerifyPlan
	var acFirstByteFlagsOff int32
	if fe == frontendAC {
		ac := buildAC(lits)
		// Cap: the AC goto table is the single largest table a set emits, so
		// it gets its own byte budget rather than sharing the per-bucket one.
		//
		// The previous cap was 32 NODES, justified in-comment by "epoch
		// timeouts during re2test instantiation" — a test-harness constraint
		// shaping production codegen, and one that no longer reproduces:
		// instantiating a 128-literal AC module measures ~8 us, flat in AC
		// size. What it cost was 86-414x the
		// scan fuel, because past the cap the set silently lost its literal
		// frontend entirely and visited every input position against every
		// bucket. See acBudgetBytes for why this is denominated in
		// bytes and why the default is what it is.
		// Uncompressed first, byte-class compression only as a RESCUE.
		// Compression costs one table load per input
		// byte to map byte→class, so spending it on a set that already fits
		// would trade fuel — this project's first-priority metric — for
		// module bytes, its second. It earns that cost only against the
		// alternative of losing the literal frontend altogether, which
		// measures 86-414x worse.
		cand := buildACLayoutMode(ac, prefixTableOffset, false)
		acBytes := cand.bytes()
		if acBytes > opts.acBudgetBytes() {
			if packed := buildACLayoutMode(ac, prefixTableOffset, true); packed.compressed && packed.bytes() <= opts.acBudgetBytes() {
				cand = packed
			}
		}
		// Node ids are u16 in the goto table. Compression can fit far more
		// nodes than the id space addresses (see acMaxNodes), so this is
		// checked alongside the budget rather than assumed away.
		acOutputs := acTotalOutputs(ac)
		if len(ac.nodes) > acMaxNodes {
			fe = frontendScalar
			diag.FrontendDemotion = &FrontendDemotionDiag{
				From:   frontendAC.String(),
				To:     frontendScalar.String(),
				Reason: "ac_nodes_exceed_u16",
				Detail: map[string]interface{}{
					"literals":  len(lits),
					"ac_nodes":  len(ac.nodes),
					"max_nodes": acMaxNodes,
				},
			}
		} else if acOutputs > acMaxOutputs {
			// Output OFFSETS are u16 too, and they are bounded by the
			// propagated output count rather than by the node count — a nested
			// literal family reaches the offset limit from a few hundred nodes
			// (see acMaxOutputs). Passing acMaxNodes and acBudgetBytes says
			// nothing about this one, so it gets its own arm.
			fe = frontendScalar
			diag.FrontendDemotion = &FrontendDemotionDiag{
				From:   frontendAC.String(),
				To:     frontendScalar.String(),
				Reason: "ac_outputs_exceed_u16",
				Detail: map[string]interface{}{
					"literals":    len(lits),
					"ac_nodes":    len(ac.nodes),
					"ac_outputs":  acOutputs,
					"max_outputs": acMaxOutputs,
				},
			}
		} else if cand.bytes() <= opts.acBudgetBytes() {
			acL = cand
			acDataBytes = emitACDataSegments(acL)
			acDataSegCount = acDataSegments(acL)
			diag.ACTable = &ACTableDiag{
				Nodes:      acL.numNodes,
				Bytes:      acL.bytes(),
				Compressed: acL.compressed,
			}
			if acL.compressed {
				diag.ACTable.ByteClasses = acL.numClasses
				diag.ACTable.Stride = acL.stride
			}

			// Build firstByteFlags[256] table for SIMD prefilter.
			fbFlags := make([]byte, 256)
			fbSeen := make(map[byte]bool)
			for _, lit := range lits {
				fb := lit[0]
				fbFlags[fb] = 1
				if !fbSeen[fb] {
					fbSeen[fb] = true
					acFirstByteSet = append(acFirstByteSet, fb)
				}
			}
			acFirstByteFlagsOff = acL.tableEnd
			acDataBytes = append(acDataBytes, appendDataSegment(nil, acFirstByteFlagsOff, fbFlags)...)
			acDataSegCount++ // one more segment for firstByteFlags
			// Both modes: chooseACProbe declines unless every literal begins
			// with a byte 0xC2-0xF4, which in byte mode only a `byte_mode`
			// literal can — UTF-8 keywords written as bytes, whose first byte
			// stalls the first-byte probe exactly as in Unicode mode (20
			// Russian keywords as bytes, no match: 42.5 → 2.7 fuel/byte).
			acProbe = chooseACProbe(lits)
			if acProbe != nil {
				acVerify = planACVerify(ac, acL, lits)
				diag.ACTable.ProbeColumns = []int{acProbe.Off1, acProbe.Off2}
				if acVerify != nil {
					col := acVerify.Col
					diag.ACTable.VerifyColumn = &col
				}
			}
		} else {
			fe = frontendScalar
			diag.FrontendDemotion = &FrontendDemotionDiag{
				From:   frontendAC.String(),
				To:     frontendScalar.String(),
				Reason: "ac_table_over_budget",
				Detail: map[string]interface{}{
					"literals":         len(lits),
					"ac_nodes":         len(ac.nodes),
					"table_bytes":      acBytes,
					"compressed_bytes": cand.bytes(),
					"byte_classes":     cand.numClasses,
					"budget_bytes":     opts.acBudgetBytes(),
				},
			}
		}
	}

	var teddyTabs *teddyTables
	var teddyTableEnd int32
	var teddyDataOffset int32
	var teddyDataBytes []byte
	teddyDataSegCount := 0
	if fe == frontendTeddy {
		// chooseLiteralFrontend only returns frontendTeddy for 1..16 non-empty
		// literals, which is exactly buildTeddyTablesMulti's success condition.
		tt, _ := buildTeddyTablesMulti(lits)
		teddyTabs = tt
		teddyDataOffset = prefixTableOffset
		rawTeddy := buildTeddyRawBytes(tt)
		teddyDataBytes = appendDataSegment(nil, teddyDataOffset, rawTeddy)
		teddyDataSegCount = 1
		teddyTableEnd = teddyDataOffset + int32(len(rawTeddy))
	}

	// Packed pair: no tables, so nothing is laid out here —
	// only the plan the emitter reads. chooseLiteralFrontend returns this
	// kind only when choosePackedPair succeeded on the same literals.
	var packedPair *packedPairPlan
	if fe == frontendPackedPair {
		packedPair, _ = choosePackedPair(lits, unicodeSet)
	}

	// density-heuristic / LikelyNoMatch Shufti for the
	// scalar fallback case. Requires zero fallback buckets (Shufti can't
	// skip positions that fallback patterns must visit) and a first-byte
	// union in the 17..64 band. The selection trigger is either the
	// rarity-based density heuristic or set-level LikelyNoMatch.
	var shuftiFirstByteSet []byte
	var shuftiAdaptive bool
	// maxShuftiUnionLNM is the widened upper bound on the first-byte union,
	// under set-level LikelyNoMatch only. The SIMD probe itself is
	// width-agnostic — emitShuftiPrefixCheck just builds one more nibble-table
	// pair per 8 members — but this body's SCALAR TAIL is not: it tests
	// membership with an unrolled per-first-byte compare chain, which is
	// O(|union|) per byte and runs for the rest of the call once the adaptive
	// density switch disables the probe.
	//
	// So this bound is limited by MEASUREMENT, not by the mechanism. 79 is the
	// widest union measured (−54% fuel on input outside the union, +4% on
	// input dense in it) and 70 is the widest checked against Go
	// (tools/fuzz's TestSetWideUnionShuftiAgainstOracle). 128 stays within
	// interpolation of that; raising it to detectShuftiSelfLoop's 239 is an
	// extrapolation of the tail's cost, and should not happen without either a
	// measurement at that width or replacing the compare chain with a 256-byte
	// membership table — which is what would make the bound mechanism-limited
	// instead.
	const maxShuftiUnionLNM = 128
	if fe == frontendScalar {
		hasFallback := false
		for _, b := range buckets {
			if b.isFallback {
				hasFallback = true
				break
			}
		}
		if !hasFallback {
			union := litUnionFirstBytes(lits)
			lnm := opts.LikelyMode == LikelyNoMatch
			// The band's upper bound is 64 for a static verdict and
			// maxShuftiUnionLNM under LikelyNoMatch. Shufti's nibble tables
			// express any byte set — 64 is a productivity heuristic, not a
			// structural limit, and the single-pattern side already runs the
			// same mechanism at 239 (detectShuftiSelfLoop's maxWidthLM).
			//
			// Above 64 the static heuristic is NOT consulted, and that is
			// deliberate rather than an oversight: shuftiBeatsScalar's density
			// model was calibrated inside the narrow band, so asking it about a
			// 90-byte union is asking a question it was never fitted for. The
			// widened band is therefore force-plus-adapt — LNM asserts it, and
			// shuftiAdaptive's runtime counter is what bounds a wrong
			// assertion.
			hi := 64
			if lnm {
				hi = maxShuftiUnionLNM
			}
			if len(union) >= 17 && len(union) <= hi {
				rare := len(union) <= 64 && shuftiBeatsScalar(union)
				if lnm || rare {
					fe = frontendShufti
					shuftiFirstByteSet = union
					shuftiAdaptive = lnm && !rare
					// TEST-ONLY measurement override. Inside the
					// selection branch on purpose: it answers "does the switch
					// still earn its cost on a set that ships Shufti", not
					// "emit the switch somewhere it has nothing to guard".
					if opts.forceShuftiAdaptive {
						shuftiAdaptive = opts.ForceShuftiAdaptive
					}
				}
			}
		}
	}

	// diag.Frontend is recorded at the END of this function, from
	// emittedFrontend(cs) — `fe` alone is the SELECTED frontend, and the body
	// can still fall back to scalar when the set has fallback buckets.

	// Member self-loop skip counts, recorded HERE rather than at emission.
	//
	// `--diag-json` is produced by CmdWriteDiagJSON, which re-runs CompileSet
	// and never reaches assembleModuleWithSets — so anything written when the
	// body is emitted is invisible to it. buildMemberSets is a pure function
	// of (suffix DFA, state count), so asking it twice is safe: the emitter
	// and this report cannot disagree about what qualified.
	if opts.LikelyMode == LikelyMatch {
		for bi, bkt := range buckets {
			if bi >= len(diag.Buckets) || bkt.suffixDFA == nil || !bkt.sparse {
				continue
			}
			idTab, setTab, firstChar := buildMemberSets(bkt.suffixDFA, bkt.suffixDFA.numStates+1, unicodeSet)
			n, chars := 0, 0
			for _, id := range idTab {
				if id != 0 {
					n++
					if firstChar > 0 && int(id) >= firstChar {
						chars++
					}
				}
			}
			diag.Buckets[bi].MemberSkipStates = n
			diag.Buckets[bi].MemberSkipSets = len(setTab) / memberSetBytes
			diag.Buckets[bi].MemberSkipCharStates = chars
		}
	}

	// The set match function body is built at assemble time (when function table
	// indices are known). Store nil here; assembleModuleWithSets fills it in.
	// Everything from here down claims its region through `ra`, which tracks a
	// REAL end-of-region rather than a sum of serialized data-segment lengths.
	//
	// Those two differ. A data segment's bytes include its own header, which
	// over-counts, but a REGION can also contain gaps between segments — the
	// anchored automaton leaves one between its transition table and its
	// eofBitmask — and the byte sum under-counts those. The proxy this
	// replaced got it wrong in the unsafe direction: for a set declaring all
	// seven capabilities it placed the union-scan table 8 bytes INSIDE the
	// anchored eofBitmask, silently overwriting the last state's accept mask.
	// That was an anchored false positive which appeared only when
	// unrelated capabilities were also declared.
	//
	// The allocator exists so that class cannot recur by inspection: a base
	// comes only from Reserve, so no block can lay a table at an address
	// derived from a stale cursor, and Commit refuses an extent below the
	// frontier. See compile/region.go.
	frontier := prefixTableOffset
	if acL != nil {
		frontier = acFirstByteFlagsOff + 256 // firstByteFlags is last
	}
	if teddyTableEnd > frontier {
		frontier = teddyTableEnd
	}
	ra := newRegionAlloc(frontier)

	// ── Backtracking fallback buckets ────────────────────
	// They lay out nothing: every frame stack and fallback region is run-time
	// scratch (btGrowth, bt_scratch.go), and a member writes no slots.
	//
	// A budgeted bucket — every BT bucket unless the budget is off — also gets a
	// fallback driver. It reserves no region: its frame stack and memo are
	// sized from the input at call time and found through the module's
	// scratch globals (bt_scratch.go), allocated here while the allocator is
	// still open.
	numBTFallbacks := 0
	for _, bkt := range buckets {
		if bkt.btFallback == nil || !planBT(bkt.btFallback.bt, opts.BTWorkBudget).fallback {
			continue
		}
		numBTFallbacks++
	}
	btRegions := planBTRegions(buckets, opts.globals)
	var btBlockMembers []*btDriveMember
	var btBlocksG uint32
	if btRegions != nil {
		// Every BT bucket's ordinary body grows its frame stack through these,
		// and the call-scoped state lets one host call's candidates share a
		// member's budget, region and visited set (btDriveMember) — and the
		// scratch base the call's first body found, so a host global of 0 does
		// not take fresh pages per candidate (emitBTScratchBase).
		btRegions.scratch = opts.globals.BTScratch()
		btRegions.drive = allocBTDrive(opts.globals)
		btRegions.hasDrive = true
	}
	if btRegions != nil && numBTFallbacks > 0 {
		btRegions.members = map[int]*btDriveMember{}
		for bi, bkt := range buckets {
			if bkt.btFallback != nil && planBT(bkt.btFallback.bt, opts.BTWorkBudget).fallback {
				m := allocBTDriveMember(opts.globals, btRegions.drive)
				m.rowBytes = int32(bkt.btFallback.bt.memoRowBytes()) //nolint:gosec // a program's Alts / 8
				btRegions.members[bi] = m
				// A member with an ordinary body keeps its budget per
				// `find` drive in a search block (emitBTWorkInitMember).
				if spec.Find != "" && !planBT(bkt.btFallback.bt, opts.BTWorkBudget).force {
					m.blk = len(btBlockMembers)
					btBlockMembers = append(btBlockMembers, m)
				}
			}
		}
		if len(btBlockMembers) > 0 {
			btBlocksG = opts.globals.Alloc()
			for _, m := range btBlockMembers {
				m.blocksG = btBlocksG
			}
		}
	}
	numBTFns := numBTFallbacks
	for bi, bkt := range buckets {
		if bkt.btFallback == nil {
			continue
		}
		// A BT bucket holds exactly ONE pattern: BT has no merged form, and
		// buildSetBTSuffixBody answers for patternIDs[bi][0] / validMask bit 0
		// alone. This invariant was violated silently once — compileFallback's
		// bin-packer merged later fallback patterns INTO a BT bucket, and every
		// merged-in pattern vanished from every bucketed capability with no
		// error anywhere. Panic
		// rather than emit: there is no correct module to produce from this
		// state, and the alternative is another silent under-report.
		if n := len(bkt.patterns); n != 1 {
			panic(fmt.Sprintf("compile: set %q bucket %d is a Backtracking "+
				"fallback holding %d patterns — a BT bucket must hold exactly "+
				"one; the bin-packer merged into it",
				spec.Name, bi, n))
		}
		numBTFns++
	}

	cs := &compiledSet{
		btSplit:             anyBTSplit(split),
		forceWideAll:        opts.forceWideAll,
		sweepBudget:         opts.sweepBudget,
		absenceLits:         absLits,
		absenceAlive:        absAlive,
		absenceOK:           absOK,
		name:                spec.Name,
		matchAny:            spec.MatchAny,
		matchAll:            spec.MatchAll,
		scanAny:             full.ScanAny,
		scanAll:             full.ScanAll,
		find:                spec.Find,
		batchFind:           spec.BatchFind,
		patternCount:        full.patternCount(),
		suffixHasSkip:       spec.suffixNeedsSkip(),
		overlapping:         spec.Overlapping,
		midSweepWork:        -1,
		midSweepBudget:      -1,
		scanSwWork:          -1,
		scanSwMark:          -1,
		keptPosGlobal:       -1,
		keptDescGlobal:      -1,
		keptBatchGlobal:     -1,
		noSweep:             noSweep,
		walkEndGlobal:       walkEndGlobal,
		wholeSweep:          wholeSweep,
		declaredIDSpace:     spec.IDSpaceSize,
		suffixFnBodies:      suffixFnBodies,
		scanProbeBodies:     scanProbeBodies,
		scanProbeAnyBodies:  scanProbeAnyBodies,
		anyProbeIdx:         anyProbeIdx,
		numSuffixFns:        len(suffixFnBodies),
		numBTFns:            numBTFns,
		tableMemIdx:         opts.TableMemIdx,
		btRegions:           btRegions,
		btBlockMembers:      btBlockMembers,
		mergeState:          -1,
		btBlocksG:           btBlocksG,
		btWorkBudget:        opts.BTWorkBudget,
		btStackStart:        opts.BTStackStart,
		dataBytes:           allDataBytes,
		dataSegCount:        totalDataSegs,
		prefixFnBodies:      prefixFnBodies,
		prefixDataBytes:     prefixDataBytes,
		prefixDataSegCount:  prefixDataSegCount,
		prefixFnIdx:         prefixFnIdx,
		trivialPrefixMasks:  trivialPrefixMasks,
		startAnchorMasks:    startAnchorMasks,
		lineAnchorMasks:     lineAnchorMasks,
		wordGuardMasks:      wordGuardMasks,
		noWordGuardMasks:    noWordGuardMasks,
		wordGuardOff:        -1,
		prefixFixedLens:     prefixFixedLens,
		buckets:             buckets,
		patternIDs:          patternIDs,
		fe:                  fe,
		acL:                 acL,
		acDataBytes:         acDataBytes,
		acDataSegCount:      acDataSegCount,
		acFirstByteSet:      acFirstByteSet,
		acProbe:             acProbe,
		acVerify:            acVerify,
		acFirstByteFlagsOff: acFirstByteFlagsOff,
		teddyTabs:           teddyTabs,
		teddyDataOffset:     teddyDataOffset,
		teddyDataBytes:      teddyDataBytes,
		teddyDataSegCount:   teddyDataSegCount,
		shuftiFirstByteSet:  shuftiFirstByteSet,
		packedPair:          packedPair,
		shuftiAdaptive:      shuftiAdaptive,
		unionSkipLNM:        opts.LikelyMode == LikelyNoMatch,
		litToBuckets:        litToBuckets,
		litLens:             litLens,
		diag:                diag,
	}
	cs.sparseCtr = sparseCtr
	// The overlapping `find`'s in-call counter, wherever the answer cache is
	// and a member is not provably linear: the between-calls trigger cannot
	// fire inside the ONE call a no-match input makes, and that call is
	// quadratic only through such a member's failed walks.
	if nonLinear && cs.usesOverlapDP() && walkEndGlobal >= 0 {
		cs.midSweepWork = int32(opts.globals.Alloc())   //nolint:gosec // a global index
		cs.midSweepBudget = int32(opts.globals.Alloc()) //nolint:gosec // a global index
		diag.InCallCounter = true
	}
	if sw := cs.sweepSrc(); sw != nil && sw.wholeSet {
		diag.WholeSetSweep = &WholeSetSweepDiag{States: sw.dp.numWASM - 1, Cells: cs.overlapCells()}
	}
	// Anchored-capability automata: a separate packing over the full
	// patterns with leftmost-first pruning disabled.
	//
	// ONE automaton when it can be built, buckets
	// otherwise. The union serves match_any and match_all together — there is
	// no way to give one of them the automaton and the other the buckets, since
	// both read the same packing — so the staging the item describes collapses
	// into a single step, which is recorded there.
	if spec.needsAnchoredBuckets() {
		// Anchored tables go after every other table this set emits; the data
		// segment bytes include their own headers, so this over-estimates the
		// end of the preceding regions, which is harmless.
		// 8-aligned. Every union table this base leads to is read with an
		// i64 or i32 load, and their own internal alignment is relative to
		// it — so a base at an odd address makes the alignment inside the
		// builder a promise it cannot keep.
		anchoredTableBase := ra.Reserve("anchored", 8)
		// Both arms below lay their tables from this base; whichever runs sets
		// anchoredEnd, and the single Commit after them records the extent.
		anchoredEnd := anchoredTableBase
		// The packer runs FIRST, because whether it produces one automaton is
		// itself part of the union's eligibility — see anchoredUnionBeatsBuckets.
		// Its result is discarded when the union wins, which costs compile time
		// only (CLAUDE.md: runtime over compile time).
		abuckets, amembers, abt := compileAnchoredBuckets(full.Patterns, opts, diag)
		if len(abt) > 0 {
			// Counted before anything asks hasBTMember(): the set's `_all`
			// pair goes to the out_ptr form, where -2 is unambiguous.
			var fns int
			cs.btRegions, fns = allocAnchoredBTRegions(cs.btRegions, abt, opts.BTWorkBudget, opts.globals)
			cs.numBTFns += fns
			cs.anchoredBT = abt
			cs.anchoredBTProbeBodies = make([][]byte, len(abt))
			for _, b := range abt {
				cs.anchoredBTIDs = append(cs.anchoredBTIDs, globalIDOf[b.patterns[0]])
			}
		}
		// The union must answer for exactly the patterns the PACKER kept.
		//
		// It is built from a spec, and the packer leaves out a pattern whose
		// solo anchored DFA exceeds the limits — that one runs on its own
		// Backtracking probe after the union. Building the union from the
		// unfiltered spec made the two
		// halves of one capability disagree: with the union, match_any and
		// match_all reported patterns that with buckets they do not, and the
		// --set-bt corpus leg found exactly that.
		anchoredSpec := full
		kept := make(map[*PatternInfo]bool, len(full.Patterns))
		for _, members := range amembers {
			for _, p := range members {
				kept[p] = true
			}
		}
		if len(kept) != len(full.Patterns) {
			anchoredSpec.Patterns = nil
			anchoredSpec.PatternIDs = nil
			for i, p := range full.Patterns {
				if kept[p] {
					anchoredSpec.Patterns = append(anchoredSpec.Patterns, p)
					anchoredSpec.PatternIDs = append(anchoredSpec.PatternIDs, full.PatternIDs[i])
				}
			}
		}
		var au *anchoredUnion
		if len(anchoredSpec.Patterns) > 0 && anchoredUnionBeatsBuckets(abuckets) {
			// The `_all` ABI is cs.wideAll()'s to decide, and the automaton
			// must be built to match it — see buildAnchoredUnionDFA's
			// forceWideAll. cs.idSpaceSize() is not usable here yet (an
			// anchored-only set has no packing to read ids from until this
			// block fills cs.anchoredIDs), so the same quantity is computed
			// from the spec.
			idSpace := spec.IDSpaceSize
			if idSpace <= 0 {
				maxID := -1
				for _, id := range full.PatternIDs {
					if id > maxID {
						maxID = id
					}
				}
				idSpace = maxID + 1
			}
			forceWideAll := idSpace > wideBitmapThreshold || cs.hasBTMember() || cs.btSplit || cs.forceWideAll
			au = buildAnchoredUnionDFA(anchoredSpec, anchoredTableBase, spec.MatchAll != "", forceWideAll)
		}
		if au != nil {
			cs.anchoredUnion = au
			// The union covers every pattern of the set, so the ids it can
			// report are exactly the set's — no packing to read them from.
			// idSpaceSize and checkIDSpace consult this, and an anchored-only
			// set has no other packing at all.
			cs.anchoredIDs = [][]int{append([]int(nil), anchoredSpec.PatternIDs...)}
			cs.anchoredDataBytes = append(cs.anchoredDataBytes, au.dataBytes...)
			cs.anchoredDataSegs += au.dataSegs
			if au.tableEnd > anchoredEnd {
				anchoredEnd = au.tableEnd
			}
			diag.AnchoredUnion = &AnchoredUnionDiag{
				Used: true, States: au.numStates, Wide: au.isWide(),
				StateWidth: au.stateWidth, NumClasses: au.numClasses,
			}
		} else {
			diag.AnchoredUnion = &AnchoredUnionDiag{Refused: "construction"}
			if !anchoredUnionBeatsBuckets(abuckets) {
				diag.AnchoredUnion.Refused = "single_sparse_bucket"
			}
			cs.anchoredBuckets = abuckets
			cs.anchoredIDs = make([][]int, len(abuckets))
			anchoredOffset := anchoredTableBase
			for bi, ab := range abuckets {
				ids := make([]int, len(ab.patterns))
				for j, ap := range ab.patterns {
					ids[j] = globalIDOf[ap]
				}
				cs.anchoredIDs[bi] = ids
				body, data, segs, next, sp := genAnchoredWASM(ab.suffixDFA, int64(anchoredOffset), opts.TableMemIdx, ids, unicodeSet, opts.LikelyMode == LikelyMatch)
				if sp != nil {
					ab.sparseScratch = sp.scratch
					ab.sparseIDMapOff = sp.idMapOff
				}
				cs.anchoredProbeBodies = append(cs.anchoredProbeBodies, body)
				cs.anchoredDataBytes = append(cs.anchoredDataBytes, data...)
				cs.anchoredDataSegs += segs
				anchoredOffset = next
			}
			if anchoredOffset > anchoredEnd {
				anchoredEnd = anchoredOffset
			}
		}
		ra.Commit(anchoredEnd)
	}

	// Start-anywhere union DFA for the scan trio.
	//
	// Built here, last, so its tables sit past every other region this set
	// emits — the anchored automata are laid out immediately above AC/Teddy
	// and would otherwise overlap.
	//
	// Restricted to sets that ended up on the SCALAR frontend. A literal
	// frontend already skips input and beats a table lookup per byte; this
	// path is for the sets that have nothing to skip with, where the
	// alternative is visiting every position with every bucket.
	//
	// A find-only OVERLAPPING set needs it too, for its own preflight: the
	// alive verdict is what retires a never-dying pattern from validMask, and
	// without the automaton there is nothing to compute it with.
	//
	// So does a find-only GATED set. Its
	// preflight had always been silently dormant on such a set — the automaton
	// it reads was only ever built for the scan capabilities — which is why
	// the losing classchain row got one at all (setperf declares the scan pair
	// beside `find`) while a `find`-only module got nothing. Building it here
	// is what makes the extended eligibility mean anything.
	needUnionForOverlap := cs.overlapPreflightShape() && !cs.usesAbsencePrefilter()
	needUnionForGated := cs.gatedPreflightShape() && !cs.usesAbsencePrefilter()
	if fe == frontendScalar && (spec.ScanAll != "" || spec.ScanAny != "" || needUnionForOverlap || needUnionForGated) {
		unionBase := ra.Reserve("union-scan", 8) // 8-aligned, see anchoredTableBase
		// needUnionForGated also asks for the per-state accept ROWS, which a
		// WIDE automaton emits only on request and the wide alive walk reads in
		// place of the u64 pair it has no room for. On a
		// narrow build the flag changes nothing: that arm emits the u64 pair and
		// returns before the rows exist at all.
		cs.unionScan = buildUnionScanDFA(spec, unionBase, needUnionForGated)
		if cs.unionScan != nil && cs.unionScan.tableEnd > unionBase {
			ra.Commit(cs.unionScan.tableEnd)
		} else {
			ra.Skip()
		}
		diag.UnionScan = unionScanDiagOf(cs.unionScan, spec, false)
	} else if spec.ScanAll != "" || spec.ScanAny != "" {
		diag.UnionScan = &UnionScanDiag{Refused: "frontend"}
	}

	// Phase 2 of the two-phase scan, for the MIXED sets
	// the block above cannot serve: a literal frontend plus at least one
	// fallback bucket, where today the fallback's every-position obligation
	// costs the whole set its skip. The automaton covers the FALLBACK
	// patterns only; the frontend pass covers the literal buckets.
	//
	// `scan` is not consulted: it is a retired key.
	//
	// NOT taken when the set has a Backtracking member. Phase 2's union walk
	// answers with an i64 accumulator and
	// has no out_ptr parameter at all — it implements the NARROW `_all` ABI
	// only — while a BT member forces every `_all` capability into the memory
	// form, so emitTwoPhaseScanBody would be composing two phases of different
	// shapes. Skipping the split costs those sets the frontend pass's skip and nothing
	// else: the ordinary bucketed path serves every pattern, BT buckets
	// included. A set that pays for Backtracking is already the slow case.
	if fe != frontendScalar && (spec.ScanAny != "" || spec.ScanAll != "") &&
		hasSetFallbackBucketsIn(buckets) && hasLiteralBuckets(buckets) &&
		!hasBTBucketIn(buckets) {
		p2Base := ra.Reserve("phase2-union", 8) // 8-aligned, see anchoredTableBase
		sub := fallbackSubSpec(spec, buckets)
		// No accept rows on request: the union pass serves the scan pair only, and
		// `find` — the preflight's capability — is excluded from the split.
		cs.phase2Union = buildUnionScanDFA(sub, p2Base, false)
		if cs.phase2Union != nil && cs.phase2Union.tableEnd > p2Base {
			ra.Commit(cs.phase2Union.tableEnd)
		} else {
			ra.Skip()
		}
		diag.UnionScan = unionScanDiagOf(cs.phase2Union, sub, true)
	}

	// The scan pair's own union automaton, and the split members' two passes.
	// Both after every region above, for the reason the union DFA is.
	cs.buildScanUnion(scanPlan, ra, opts)
	if len(trig) > 0 {
		cs.triggerIDs = map[int]bool{}
		for idx := range trig {
			cs.triggerIDs[full.PatternIDs[idx]] = true
			diag.TriggerMembers = append(diag.TriggerMembers, full.PatternIDs[idx])
		}
		sort.Ints(diag.TriggerMembers)
	}
	cs.buildSplitMembers(full, split, ra, opts)
	if len(cs.trigHitMembers()) > 0 {
		cs.trigDone = map[int]uint32{}
		for _, k := range cs.trigHitMembers() {
			cs.trigDone[cs.split[k].id] = uint32(opts.globals.Alloc()) //nolint:gosec // a global index
		}
	}

	// First-byte eligibility tables, laid out after every other
	// region for the same reason the union DFA is: whatever is built last must
	// start above what is already placed, or two tables share an address.
	//
	// Only the scalar frontend, and only its FALLBACK buckets: a literal
	// frontend has already proved a literal sits at the candidate position, so
	// the first byte tells it nothing it does not know.
	cs.startableOff = make([]int32, len(buckets))
	for bi := range cs.startableOff {
		cs.startableOff[bi] = -1
	}
	// Built for the SCAN pair as well as `find`. The scan bodies take exactly
	// the same per-position probe call on exactly the same fallback buckets —
	// literal-less past 256 ids, or a mixed set whose fallback cannot
	// determinise into phase2Union — so withholding the table from them left
	// every position paying a full probe the first-byte eligibility mask would have skipped. On `find`
	// that skip was worth 251 -> 94 fuel/byte on greedy-3's no-match row.
	if fe == frontendScalar && (spec.Find != "" || spec.ScanAny != "" || spec.ScanAll != "") {
		for bi, bkt := range buckets {
			if !bkt.isFallback {
				continue
			}
			tab := buildStartableTable(bkt)
			if tab == nil {
				continue
			}
			raw := make([]byte, 256*4)
			for b, m := range tab {
				binary.LittleEndian.PutUint32(raw[b*4:], m)
			}
			off := ra.Bump("startable", int32(len(raw)), 1)
			cs.startableOff[bi] = off
			cs.startableDataBytes = append(cs.startableDataBytes,
				appendDataSegment(nil, off, raw)...)
			cs.startableDataSegs++
		}
	}

	// The sweep's two working columns. Module memory, and that is allowed:
	// they live only for the duration of one call, which is what the
	// no-module-state rule
	// permits. The tuples — the part that must survive BETWEEN calls — go in
	// the caller's scratch.
	//
	// Reserved as a zero-filled DATA SEGMENT even though every byte is written
	// before it is read. That is not waste, it is the contract: a caller
	// decides where its own input may go by asking where the module's data
	// ends, and every harness in this repo does it by walking the data
	// section. A region that exists only in an internal offset is invisible to
	// that question, and the first call lays the column straight over the
	// caller's input — which is exactly what happened when stage B tried it.
	if n := cs.overlapDPColumnBytes(); n > 0 {
		// Bump, not a bare offset: the columns are the last region placed
		// today, and "correct because nothing follows it" is a property of the
		// current order rather than of this code. Leaving a region out of the
		// running end is the accounting slip X1 exists to end.
		cs.overlapDPColOff = ra.Bump("overlap-dp-column", int32(n), 1)
		cs.startableDataBytes = append(cs.startableDataBytes,
			appendDataSegment(nil, cs.overlapDPColOff, make([]byte, n))...)
		cs.startableDataSegs++

		// The projected step's table (overlapStepTabBytes), Bumped like the
		// columns.
		if tab := cs.overlapStepTabBytes(); len(tab) > 0 {
			cs.overlapStepTabOff = ra.Bump("overlap-step-tab", int32(len(tab)), 2)
			cs.startableDataBytes = append(cs.startableDataBytes,
				appendDataSegment(nil, cs.overlapStepTabOff, tab)...)
			cs.startableDataSegs++
		}
	}

	// The word guards' table (PatternInfo.wordGuard): 1 for a word byte.
	// Placed like the startable tables, and only when some bucket has a guard.
	for bi := range buckets {
		if cs.wordGuardMasks[bi]|cs.noWordGuardMasks[bi] == 0 {
			continue
		}
		var tab [256]byte
		for c := range tab {
			if isWordCharByte(byte(c)) {
				tab[c] = 1
			}
		}
		cs.wordGuardOff = ra.Bump("word-guard", 256, 1)
		cs.startableDataBytes = append(cs.startableDataBytes,
			appendDataSegment(nil, cs.wordGuardOff, tab[:])...)
		cs.startableDataSegs++
		break
	}

	// First-position routing data, derived from the finished bucket list.
	cs.prefixLenGroups = make([][]prefixLenGroup, len(buckets))
	for bi := range buckets {
		cs.prefixLenGroups[bi] = buildPrefixLenGroups(cs, bi)
	}
	cs.checkIDSpace()
	cs.maxLookback = setMaxLookback(cs)
	diag.MaxLookback = cs.maxLookback
	diag.IDSpaceSize = cs.idSpaceSize()
	diag.Overlapping = spec.Overlapping
	for _, c := range []struct{ field, name string }{
		{"match_any", full.MatchAny}, {"match_all", full.MatchAll},
		{"scan_any", full.ScanAny}, {"scan_all", full.ScanAll},
		{"find", full.Find},
	} {
		if c.name != "" {
			diag.Capabilities = append(diag.Capabilities, c.field)
		}
	}
	if spec.BatchFind {
		// Not a capability any more, but the module does emit
		// an extra entry for it, so --diag-json must still say so.
		diag.Capabilities = append(diag.Capabilities, "find+batch-find")
	}
	// The frontend the module will actually contain, not the one selection
	// picked — see emittedFrontend. Recorded here rather than at selection
	// time because it depends on the finished bucket list.
	diag.Frontend = emittedFrontend(cs).String()
	if !scans {
		diag.Frontend = "none" // an anchored-only set scans nothing
	}
	cs.regionEnd = ra.End()
	return cs
}

// --------------------------------------------------------------------------
// CompileFile — orchestrates all patterns and sets into one WASM module.

// CompileFile compiles all regexp patterns and sets from cfg into a single WASM module.
// When cfg.Sets is empty, it is byte-identical to the existing Compile() path.
//
// The second return value is ONE PAST the highest address the module's tables
// occupy — set tables included — so a caller can place its input above it.
func CompileFile(cfg config.BuildConfig, output string) ([]byte, int64, error) {
	w, top, _, err := CompileFileDiag(cfg, output)
	return w, top, err
}

// CompileFileOpts is CompileFileDiag with per-set options the YAML config does
// not expose, for tests that need to reach a frontend the config cannot select.
//
// It exists for exactly one such frontend today. Shufti is chosen only from the
// SCALAR branch, which needs Aho-Corasick to decline first — and AC declines
// only when its table would exceed ACBudgetBytes, default 512 KB. A set large
// enough to do that naturally is reachable in production but far too large to
// build in a test, so `ACBudgetBytes: 1` simulates the condition cheaply.
//
// Without this entry point there was no way for a harness that can RUN a module
// to produce a Shufti one: `CompileSet` is exported but returns an unexported
// type, and every module-building path took only a config.BuildConfig. The
// result was 215 lines of SIMD prefilter emitter — emitSetMatchFnFinalShufti —
// whose output nothing had ever executed and compared against an oracle, while
// `make set-coverage` reported every other set emitter reached.
//
// The zero value reproduces CompileFileDiag exactly; only fields the caller
// sets take effect, and none of them is reachable from YAML.
func CompileFileOpts(cfg config.BuildConfig, output string, over CompileSetOptions) ([]byte, int64, []SetDiag, error) {
	return compileFileDiag(cfg, output, over)
}

// CompileFileComponent is CompileFile for `wasm_format: component`, including
// configs that declare `sets:`.
//
// The names come in rather than being derived here: they are the WIT's, and
// generate/ imports compile/, so compile/ cannot reach the derivation. The
// component/ package sits above both and is what calls this.
func CompileFileComponent(cfg config.BuildConfig, pkg string, exportNames map[string]string,
	resources map[string]ComponentPatternResource, setNames map[string]ComponentSetNames, rep *Reporter,
) ([]byte, int64, error) {
	w, top, diags, err := compileFileComponentReport(cfg, "", CompileSetOptions{}, rep, CompileOptions{
		Component:                 true,
		ComponentPackage:          pkg,
		ComponentExportNames:      exportNames,
		ComponentPatternResources: resources,
	}.asmOpts(setNames))
	// The twin of CmdCompileVerbose's own line: the diags belong to the
	// Reporter, and dropping them here is why `compile --verbose` printed the
	// patterns of a set-bearing COMPONENT and then stopped, where the module
	// path printed every set's frontend, capabilities and buckets.
	if rep != nil {
		rep.Sets = diags
	}
	return w, top, err
}

// CompileFileDiag is CompileFile plus the per-set diagnostics the same compile
// already produced — one SetDiag per entry of cfg.Sets, in that order.
//
// It exists so a differential test can see how the set was built — which
// frontend, which members split, which members' anchored pair runs on
// Backtracking (SetDiag.AnchoredBacktracking) — without compiling it twice.
//
// CmdWriteDiagJSON answers the same question by RE-RUNNING the whole set
// compilation. That is fine for a CLI flag and wrong for a caller in a hot
// loop, which is why this returns what the first compile already knew.
func CompileFileDiag(cfg config.BuildConfig, output string) ([]byte, int64, []SetDiag, error) {
	return compileFileDiag(cfg, output, CompileSetOptions{})
}

// compileFileDiag carries the optional per-set overrides. `over` is the zero
// value on every path but CompileFileOpts.
func compileFileDiag(cfg config.BuildConfig, output string, over CompileSetOptions) ([]byte, int64, []SetDiag, error) {
	return compileFileDiagReport(cfg, output, over, nil)
}

// compileFileDiagReport is compileFileDiag with an optional verbose Reporter.
// nil on every path but `regexped compile --verbose`.
func compileFileDiagReport(cfg config.BuildConfig, output string, over CompileSetOptions, rep *Reporter) ([]byte, int64, []SetDiag, error) {
	return compileFileComponentReport(cfg, output, over, rep, asmOpts{})
}

// compileFileComponentReport is compileFileDiagReport plus the component
// options. `comp` is the zero value — meaning MODULE — on every path but
// CompileFileComponent, which is the arm component/ drives.
func compileFileComponentReport(cfg config.BuildConfig, output string, over CompileSetOptions, rep *Reporter, comp asmOpts) ([]byte, int64, []SetDiag, error) {
	defer rep.startProgress()()
	if err := config.ValidateSets(&cfg); err != nil {
		return nil, 0, nil, err
	}
	if err := comp.validate(); err != nil {
		return nil, 0, nil, err
	}
	if err := validateBTWorkBudget(over.BTWorkBudget); err != nil {
		return nil, 0, nil, err
	}
	comp.keepUnreadTables = over.KeepUnreadTables

	// A component owns and exports its own memory, so the embedded shape — and
	// the `output:` key that selects it for a module — has no meaning here.
	standalone := cfg.Output == "" || comp.Component

	// No sets: delegate to Compile so the output is byte-identical (including
	// per-pattern page alignment and final memory page count). Replicating
	// that logic here is bug-prone — earlier versions produced under-sized
	// memory for standalone modules whose DFA tables exceeded 64 KiB.
	if len(cfg.Sets) == 0 {
		w, top, err := Compile(cfg.Patterns, 0, standalone, CompileOptions{
			MaxDFAStates:              int(cfg.MaxDFAStates),
			MaxBTInstructions:         int(cfg.MaxBTInstructions),
			MaxTDFARegs:               int(cfg.MaxTDFARegs),
			MaxMemory:                 cfg.MaxMemory,
			Report:                    rep,
			BTWorkBudget:              over.BTWorkBudget, // test-only overrides, as below
			BTStackStart:              over.BTStackStart,
			GroupsWay:                 over.GroupsWay,
			searchSizes:               over.searchSizes,
			Component:                 comp.Component,
			ComponentPackage:          comp.ComponentPackage,
			ComponentExportNames:      comp.ExportNames,
			ComponentPatternResources: comp.PatternResources,
		})
		return w, top, nil, err
	}

	tableBase := int64(0)

	// Compile per-pattern entries (existing path).
	var compiled []*compiledPattern
	var lastTableEnd int64
	opts := CompileOptions{
		MaxDFAStates:      int(cfg.MaxDFAStates),
		MaxBTInstructions: int(cfg.MaxBTInstructions),
		MaxTDFARegs:       int(cfg.MaxTDFARegs),
		Report:            rep,
		// Test-only overrides (CompileFileOpts); zero everywhere else.
		BTWorkBudget: over.BTWorkBudget,
		BTStackStart: over.BTStackStart,
		GroupsWay:    over.GroupsWay,
	}
	if !standalone {
		opts.tableMemIdx = 1
	}
	// One allocator for the whole module, shared by the per-pattern entries
	// below and by every set — the same rule compileAll follows.
	globals := &moduleGlobals{wantEpoch: standalone && !opts.Component}
	opts.globals = globals
	heldIn := funcLessMemberModes(cfg)
	for i, entry := range cfg.Patterns {
		re, prefix := prefixMatchEntry(entry)
		o := opts
		// An entry with no function is compiled only inside the sets that
		// hold it, so --verbose reports their mode, not the one it would pick
		// alone (`ab+` in a Unicode set said byte).
		modes := heldIn[i]
		if len(modes) == 1 && modes[0] {
			o.Unicode = true
		}
		o, alone := prefixRestOpts(re, prefix, len(modes) > 0, o)
		p, err := compilePattern(re, tableBase, 0, o)
		if err != nil {
			return nil, 0, nil, patternError(re, err)
		}
		if alone {
			// It has no report entry and no code: its owner mark must not
			// take the entry its prefix match reports under the same name
			// (report.go noteCode).
			p.label = ""
		}
		if len(modes) > 1 {
			rep.setLastMode("byte or unicode, by set")
		}
		// Batch find/groups export trigger — same
		// trigger compileAll applies; see compileAll's comment for the
		// eligibility rules. Only the per-pattern exports get a batch
		// wrapper here: a set's `find` already returns every match at one
		// position per call and needs no batch knob, so
		// assembleModuleWithSets does not add batch wrappers for
		// compiledSet functions.
		if hasBatchHint(re.Hints) {
			if p.findExport != "" {
				p.batchFindExport = p.findExport + "_batch"
			}
			if p.groupsExport != "" {
				p.batchGroupsExport = p.groupsExport + "_batch"
			}
		}
		tableBase = p.tableEnd
		compiled = append(compiled, p)
		if prefix != nil {
			// The match_prefix match_func: its own pattern, after this one.
			q, err := compilePrefixMatch(*prefix, entry, alone, tableBase, opts)
			if err != nil {
				return nil, 0, nil, patternError(entry, err)
			}
			tableBase = q.tableEnd
			compiled = append(compiled, q)
		}
	}
	if len(compiled) > 0 {
		lastTableEnd = compiled[len(compiled)-1].tableEnd
	}
	fillSearchSizes(compiled, over.searchSizes)

	// Resolve and compile sets.
	var prefixPool, suffixPool dfaPool
	var compiledSets []*compiledSet
	setTableBase := lastTableEnd // each set's tables start after all preceding data
	var streamPats []*compiledPattern
	for _, sc := range cfg.Sets {
		rep.progressSubject("set %q", sc.Name)
		if sc.Streaming.On {
			// A streaming set's exports are all streams: a pattern carries
			// them (stream_set_emit.go), its functions after the patterns'.
			p, err := setStreamPattern(cfg, sc, setTableBase, rep)
			if err != nil {
				return nil, 0, nil, err
			}
			setTableBase = p.tableEnd
			streamPats = append(streamPats, p)
			continue
		}
		// Build PatternInfos, one per member: selected and inline.
		infos, globalIDs, err := setPatternInfos(sc, sc.Members(cfg), cfg, &prefixPool, &suffixPool, rep.progress())
		if err != nil {
			return nil, 0, nil, err
		}

		spec, setOpts := setSpecAndOptions(sc, cfg, infos, globalIDs, over, globals)
		if !standalone {
			setOpts.TableMemIdx = 1
		}
		setOpts.TableBase = int32(setTableBase)
		cs := CompileSet(spec, &prefixPool, &suffixPool, setOpts)
		if cs.err != nil {
			return nil, 0, nil, fmt.Errorf("set %q: %w", sc.Name, cs.err)
		}
		compiledSets = append(compiledSets, cs)
		fillSetSearchSizes(sc, cs, over.searchSizes)
		rep.noteSet(sc, cs, len(infos))
		if cs.diag != nil {
			cs.diag.SearchBlocks, cs.diag.SearchBlocksBTMemo = diagSearchBlocks(cs.searchBlocks())
			cs.diag.CacheBytesPerByte = overlapShapeOf(cs).bytesPerByte()
		}
		if cs.companion != nil {
			// Its tables sit above the set's own; its functions follow the
			// set's in the module.
			compiledSets = append(compiledSets, cs.companion)
			if top := max(cs.companion.dataTop(), int64(cs.companion.regionEnd)); top > setTableBase {
				setTableBase = top
			}
		}
		if cs.scanComp != nil {
			// Above the set's and its no-cache companion's tables.
			compiledSets = append(compiledSets, cs.scanComp)
			if top := max(cs.scanComp.dataTop(), int64(cs.scanComp.regionEnd)); top > setTableBase {
				setTableBase = top
			}
		}
		if cs.keptCache != nil {
			// Above the split set's own tables.
			compiledSets = append(compiledSets, cs.keptCache)
			if top := max(cs.keptCache.dataTop(), int64(cs.keptCache.regionEnd)); top > setTableBase {
				setTableBase = top
			}
		}
		// Advance to where this set's tables ACTUALLY end. This used to
		// add up the encoded blob lengths, which is not
		// the extent of anything: the blobs carry per-segment headers, and
		// CompileSet places tables at explicit offsets with alignment gaps.
		// The sum ran short, which under-sized the module's memory whenever the
		// shortfall straddled a page boundary — and would have laid a second
		// set's tables on top of this one's.
		if top := cs.dataTop(); top > setTableBase {
			setTableBase = top
		}
	}
	// A set's own regexps go through the per-pattern step a `patterns:` entry
	// with no function goes through, so `--verbose` lists them as it lists
	// patterns. Such an entry emits no code and takes no table space, and the
	// set above has already parsed and checked every one of them in its own
	// mode, so the step has no effect but the report: it runs only for one.
	// After the sets, which report any error in them first, as they always
	// have.
	//
	// In the set's MODE: a regexp of a Unicode-mode set is matched in Unicode
	// mode, whatever it would pick alone (`.` would pick byte mode). A
	// byte-mode set's own regexps need nothing: one naming a rune above U+007F
	// asks for Unicode mode, which a byte-mode set refuses before this point,
	// so alone they pick byte mode too.
	if rep != nil {
		for _, sc := range cfg.Sets {
			inlineOpts := opts
			// The set compiled above, so its mode resolves.
			if mode, err := resolveSetMode(sc, sc.Members(cfg)); err == nil && mode.member("").unicode() {
				inlineOpts.Unicode = true
			}
			for k := range sc.Regexps {
				re := sc.InlineEntry(k)
				if _, err := compilePattern(re, tableBase, 0, inlineOpts); err != nil {
					return nil, 0, nil, fmt.Errorf("set %q: regexp %q: %w", sc.Name, re.Written(), err)
				}
			}
		}
	}

	fillSearchSizes(streamPats, over.searchSizes)
	compiled = append(compiled, streamPats...)
	// Compute required memory pages from the largest data address used.
	// setTableBase already holds the end of all set data (per-set accumulation above).
	dataTop := lastTableEnd
	if setTableBase > dataTop {
		dataTop = setTableBase
	}
	// One page minimum, and the clamp below the division is the only one
	// needed: memPages starts at 1 and the ceiling division of a positive
	// dataTop cannot produce less than 1, so the two arms that re-clamped it
	// afterwards were unreachable.
	var memPages int32 = 1
	if dataTop > 0 {
		if n := int32((dataTop + 65535) / 65536); n > 1 {
			memPages = n
		}
	}
	diags := make([]SetDiag, 0, len(compiledSets))
	for _, cs := range compiledSets {
		if cs.diag != nil && !cs.internal {
			diags = append(diags, *cs.diag)
		}
	}
	maxPages, err := memoryMaxPages(cfg.MaxMemory, moduleDeclPages(memPages, comp.Component),
		btRunPages(globals, over.BTStackStart, standalone, comp.Component))
	if err != nil {
		return nil, 0, nil, err
	}
	comp.MaxPages = maxPages
	// dataTop, not lastTableEnd. The second return value is "where is it safe
	// to put input", and lastTableEnd covers only the PER-PATTERN tables — a
	// caller trusting it on a set-bearing module wrote its input over the
	// first set's tables. tools/perftest already worked around this by
	// re-parsing the data section; nothing else did.
	var owners codeOwners
	comp.owners = &owners
	w := assembleModuleWithSets(compiled, compiledSets, memPages, standalone, globals, comp)
	if err := checkFunctionSizes(w, owners); err != nil {
		return nil, 0, nil, err
	}
	rep.noteModule(globals)
	rep.noteCode(w, owners)
	if rep != nil {
		rep.mod.prefixPool = len(prefixPool.tables)
	}
	return w, dataTop, diags, nil
}

// assembleModuleWithSets builds a WASM module from per-pattern compilations
// plus per-set compiled sets. When sets is empty it produces the same bytes
// as assembleModule.
func assembleModuleWithSets(patterns []*compiledPattern, sets []*compiledSet, memPages int32, standalone bool, globals *moduleGlobals, opts asmOpts) []byte {
	if globals == nil {
		globals = &moduleGlobals{}
	}
	if len(sets) == 0 {
		return assembleModule(patterns, memPages, standalone, globals, opts)
	}

	// Reuse assembleModule for the base (patterns only), then we'll handle sets separately.
	// For a clean implementation, build the module from scratch.

	// Pre-collect data.
	totalSegs := 0
	var rawData []byte
	for _, p := range patterns {
		totalSegs += p.dataSegCount
		rawData = append(rawData, p.dataBytes...)
	}
	for _, cs := range sets {
		// ONE authority for what a set contributes, shared with dataTop — see
		// dataBlobs.
		for _, blob := range cs.dataBlobs() {
			totalSegs += blob.segs
			rawData = append(rawData, blob.bytes...)
		}
	}

	// A set-bearing COMPONENT imports the `[resource-new]` canon builtin once
	// per `find` resource, and a function import occupies a function index. So
	// every DEFINED function here starts past them — including the pattern
	// bodies, whose internal `call` targets are all derived from baseIdx, so the
	// offset reaches them without any emitter knowing about it.
	//
	// resNewIdx[si] is set-si's builtin, or -1 when the set has no `find`.
	resNewIdx := make([]int, len(sets))
	for si := range resNewIdx {
		// -1 is "this set imports nothing", and it has to be the DEFAULT rather
		// than something the component arm fills in: the import and export
		// sections both skip on it, and a zero value made a MODULE build emit a
		// fourth-byte-perfect but entirely bogus import for every set.
		resNewIdx[si] = -1
	}
	// The PATTERN resources come first in the import section, so their builtin
	// indices are 0..n-1 — which is exactly what componentAdapters assigns them
	// — and only the set indices below have to shift. Ordering them the other
	// way round would make both sides carry an offset.
	var patResources []patternResource
	if opts.Component {
		patResources = orderedPatternResources(patterns, opts.PatternResources, 0)
	}
	numFuncImports := len(patResources)
	if opts.Component {
		for si, cs := range sets {
			// BOTH conditions. The name table having a resource is not enough:
			// the set must actually declare `find`, or the module imports a
			// builtin for a resource the WIT does not define and `component new`
			// refuses. Production callers keep the two in step; this does not
			// depend on it.
			n, ok := opts.SetNames[cs.name]
			if ok && n.ResourceNew != "" && cs.find != "" && !cs.internal {
				resNewIdx[si] = numFuncImports
				numFuncImports++
			}
		}
	}
	// wasi: 0.3.0 stream builtins, after every `[resource-new]`.
	streamInBase := numFuncImports
	numFuncImports += streamInputImports(patResources)

	// Assign function indices.
	baseIdx := make([]int, len(patterns))
	total := numFuncImports
	for i, p := range patterns {
		baseIdx[i] = total
		total += p.funcCount()
	}

	// Set suffix DFA functions + match functions.
	// Each set contributes: 1 match fn + N suffix fns.
	setBaseIdx := make([]int, len(sets))
	for si, cs := range sets {
		setBaseIdx[si] = total
		total += cs.funcCount()
	}
	// A no-cache companion's entries, for the set that routes to it.
	for si, cs := range sets {
		if cs.companion == nil {
			continue
		}
		for cj, c := range sets {
			if c == cs.companion {
				cs.companionFindIdx = setBaseIdx[cj] + c.capFnOffset(capFind)
				cs.companionBatchIdx = -1
				if off := c.capFnOffset(capFindBatch); off >= 0 {
					cs.companionBatchIdx = setBaseIdx[cj] + off
				}
			}
		}
		if cs.companionFindIdx == 0 {
			panic(fmt.Sprintf("compile: set %d's no-cache companion is not in the module", si))
		}
	}
	// A kept-members set's `find`, for the split set whose merge calls it.
	for si, cs := range sets {
		if cs.keptCache == nil {
			continue
		}
		for cj, c := range sets {
			if c == cs.keptCache {
				cs.keptCacheFindIdx = setBaseIdx[cj] + c.capFnOffset(capFind)
			}
		}
		if cs.keptCacheFindIdx == 0 {
			panic(fmt.Sprintf("compile: set %d's kept-members set is not in the module", si))
		}
	}
	// A scan companion's two entries, for the set whose scan exports forward.
	for si, cs := range sets {
		if cs.scanComp == nil {
			continue
		}
		cs.scanCompIdx = map[setCapKind]int{}
		for cj, c := range sets {
			if c == cs.scanComp {
				for _, kind := range []setCapKind{capScanAny, capScanAll} {
					if off := c.capFnOffset(kind); off >= 0 {
						cs.scanCompIdx[kind] = setBaseIdx[cj] + off
					}
				}
			}
		}
		if len(cs.scanCompIdx) == 0 {
			panic(fmt.Sprintf("compile: set %d's scan companion is not in the module", si))
		}
	}

	// Count suffix functions and compute their global function indices.
	totalSuffixFns := 0
	suffixFnBase := make([]int, len(sets))
	for si, cs := range sets {
		suffixFnBase[si] = setBaseIdx[si] + cs.suffixFnBaseOffset()
		totalSuffixFns += cs.numSuffixFns
	}

	// Compute prefix function global indices (placed after suffix fns within each set).
	prefixFnBase := make([]int, len(sets))
	for si, cs := range sets {
		prefixFnBase[si] = setBaseIdx[si] + cs.prefixFnBaseOffset()
	}

	// Component machinery, APPENDED after every pattern and set function so no
	// index above moves: cabi_realloc, cm_free, cm_post, then one adapter per
	// exported capability.
	var patAdapters []componentAdapter
	var setAdapters []setAdapter
	reallocIdx, freeIdx, postIdx, firstAdapterIdx := -1, -1, -1, -1
	if opts.Component {
		reallocIdx = total
		freeIdx = total + 1
		postIdx = total + 2
		firstAdapterIdx = total + 3
		// A config may declare BOTH single patterns and sets, and this assembler
		// is the only one such a config reaches. The pattern adapters come first
		// and are exactly the ones assembleModule emits — omitting them made a
		// mixed config lose every single-pattern export while the WIT still
		// declared them, which `component new` then refused as a missing
		// interface function.
		patAdapters = componentAdapters(patterns, opts.ExportNames, opts.PatternResources, numFuncImports, streamInBase)
		setAdapters = componentSetAdapters(sets, setBaseIdx, resNewIdx, opts.SetNames,
			setTypeI32I32ToI32, setTypeI32x3ToI32, setTypeCompNext, setTypeCompVoid)
		total += 3 + len(patAdapters) + len(setAdapters)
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

	// Type section. Index 4 is emitted but referenced by NOTHING: it is a
	// duplicate of type 0 kept only so the indices below do not renumber, and
	// removing it would move every constant in the setType* block. Its comment
	// used to describe it as the prefix backward DFA, which reads as a live
	// slot.
	// Type section: 11 types.
	// 0: (i32,i32)→i32          match/backward-prefix
	// 1: (i32,i32)→i64          find
	// 2: (i32,i32,i32)→i32      capture/groups
	// 3: (i32×7)→i32            suffix DFA (ptr,start,len,lPos,out_ptr,out_cap,validMask)→count
	// 4: (i32,i32)→i32          UNREFERENCED duplicate of 0 (see above)
	// 5: (i32×5)→i32            per-pattern batch wrappers; the DP sweep
	// 6: (i32×4)→i32            bucket probe / bitmap-form _all
	// 7: (i32×3)→i64            scan_any, scan_all (<= 64 patterns)
	// 8: (i32×6)→i32            set find body, gated (default)
	// 9: (i32×8)→i32            suffix DFA with a gate pointer; also the
	//                            ungated suffix DFA carrying the batch `skip`
	// 10: (i32,i32,i64,i32,i32,i32)→i64  find_batch: ptr, len, cursor,
	//                                     scratch, out, cap — ONE signature
	//                                     for both overlap policies
	typeSection := []byte{
		0x0B,
		0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F, // type 0
		0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7E, // type 1
		0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 2
		0x60, 0x07, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 3
		0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F, // type 4
		0x60, 0x05, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 5
		0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 6
		0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x01, 0x7E, // type 7
		0x60, 0x06, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 8
		0x60, 0x08, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F, // type 9
		0x60, 0x06, 0x7F, 0x7F, 0x7E, 0x7F, 0x7F, 0x7F, 0x01, 0x7E, // type 10
	}
	if opts.Component {
		typeSection[0] = numSetTypesBase + 2
		typeSection = append(typeSection,
			0x60, 0x01, 0x7F, 0x00, // type 11: (i32)→()
			0x60, 0x01, 0x7F, 0x01, 0x7F) // type 12: (i32)→i32
	} else if searchSetterIdx >= 0 {
		// The embedded search setter's (i32)→(), at the same index 11 a
		// component gives it.
		typeSection[0] = numSetTypesBase + 1
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x00)
	}
	// ()→i32 — a stream resource's constructor (component_stream.go).
	streamCtorTypeIdx := -1
	if anyStreamAdapter(patAdapters) {
		streamCtorTypeIdx = int(typeSection[0])
		typeSection[0]++
		typeSection = append(typeSection, 0x60, 0x00, 0x01, 0x7F)
	}
	// The stream types a pattern's streams need, after every other type.
	st := streamTypesFor(patterns)
	streamPushTypeIdx, streamI32TypeIdx := -1, -1
	if st.oneShotPush {
		streamPushTypeIdx = int(typeSection[0])
		typeSection[0]++
		typeSection = append(typeSection, 0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7E) // (i32×4)→i64
	}
	if st.find {
		streamI32TypeIdx = int(typeSection[0])
		typeSection[0]++
		typeSection = append(typeSection, 0x60, 0x01, 0x7F, 0x01, 0x7F) // (i32)→i32
	}
	out = appendSection(out, 1, typeSection)

	// Import section. A module build imports the host memory when embedded; a
	// component imports one `[resource-new]` canon builtin per find resource
	// and never imports memory, since `component` forces standalone.
	if !standalone || numFuncImports > 0 {
		var importSec []byte
		n := 0
		if !standalone {
			n++
		}
		n += numFuncImports
		importSec = utils.AppendULEB128(importSec, uint32(n))
		if !standalone {
			importSec = appendString(importSec, "main")
			importSec = appendString(importSec, "memory")
			importSec = append(importSec, 0x02, 0x00, 0x00)
		}
		for _, r := range patResources {
			importSec = appendString(importSec, r.res.ResourceImport)
			importSec = appendString(importSec, r.res.ResourceNew)
			importSec = append(importSec, 0x00) // kind: function
			importSec = utils.AppendULEB128(importSec, uint32(setTypeCompNext))
		}
		for si, cs := range sets {
			if resNewIdx[si] < 0 {
				continue
			}
			nm := opts.SetNames[cs.name]
			importSec = appendString(importSec, nm.ResourceImport)
			importSec = appendString(importSec, nm.ResourceNew)
			importSec = append(importSec, 0x00) // kind: function
			importSec = utils.AppendULEB128(importSec, uint32(setTypeCompNext))
		}
		importSec = appendStreamInputImports(importSec, patResources, setTypeI32x3ToI32, setTypeCompNext, setTypeCompVoid)
		out = appendSection(out, 2, importSec)
	}

	// Function section: patterns + set functions.
	// Walks the SAME funcLayout the single-pattern assembler does; only the
	// TYPE INDICES differ, because this module has its own type table. That
	// remapping is the hazard this indirection exists for — the alt-lit-anchor
	// arm was once missing here entirely — and reading the layout from one place
	// leaves exactly this table to get right.
	setSlotType := map[funcSlotKind]byte{
		slotMatch:             setTypeI32I32ToI32, // (i32,i32)→i32
		slotAltBackScan:       setTypeI32I32ToI32,
		slotAltForwardVerify:  setTypeI32x3ToI64, // (i32,i32,i32)→i64 — 7 here, 3 there
		slotAltDispatch:       setTypeI32I32ToI64,
		slotLitAnchorBackScan: setTypeI32I32ToI32,
		slotLitAnchorFind:     setTypeI32I32ToI64,
		slotFind:              setTypeI32I32ToI64,
		slotFindNeutral:       setTypeI32I32ToI64, // same shape as the body it twins
		slotFindMarked:        setTypeI32I32ToI64,
		slotCapture:           setTypeI32x3ToI32, // (i32,i32,i32)→i32
		slotGroupsWrapper:     setTypeI32x3ToI32,
		// A fallback has its fast body's signature.
		slotMatchFallback:   setTypeI32I32ToI32,
		slotFindFallback:    setTypeI32I32ToI64,
		slotCaptureFallback: setTypeI32x3ToI32,
		// The start-anywhere find: two (i32,i32)→i32 passes, and the glue and
		// a switch's dispatcher in the find body's own shape.
		slotSAFwd:      setTypeI32I32ToI32,
		slotSARev:      setTypeI32I32ToI32,
		slotSAGlue:     setTypeI32I32ToI64,
		slotSADispatch: setTypeI32I32ToI64,
		// A switch's Backtracking handover and its fallback: find bodies.
		slotSARevCtx:     setTypeI32x3ToI32,
		slotSABT:         setTypeI32I32ToI64,
		slotSABTFallback: setTypeI32I32ToI64,
		// An embedded build's second fallback of each.
		slotFindFallbackMemo: setTypeI32I32ToI64,
		slotSABTFallbackMemo: setTypeI32I32ToI64,
		// The batch wrappers share the set match body's
		// (i32×5)→i32 shape rather than needing a type of their own.
		slotBatchFind:             setMatchTypeMatch,
		slotBatchGroups:           setMatchTypeMatch,
		slotFindWrapper:           setTypeI32x3ToI64, // 7 here, 3 there
		slotPrefixMatch:           setTypeI32I32ToI32,
		slotGroupsFromWrapper:     setTypeI32x4ToI32, // (i32×4)→i32
		slotStreamMatchOpen:       setTypeI32I32ToI32,
		slotStreamMatchPush:       byte(streamPushTypeIdx),
		slotStreamMatchFinish:     setTypeI32I32ToI64,
		slotStreamMatchRebase:     setTypeI32I32ToI32,
		slotStreamFindOpen:        setTypeI32I32ToI32,
		slotStreamFindDiscardable: byte(streamI32TypeIdx),
		slotStreamFindPush:        setTypeI32x3ToI32,
		slotStreamFindNext:        setTypeI32x6ToI32,
		slotStreamFindFinish:      byte(streamI32TypeIdx),
		slotStreamFindRebase:      setTypeI32I32ToI32,
		slotStreamJumpScan:        setTypeI32x3ToI32,
		slotStreamJumpDecide:      setTypeI32x3ToI32,
		slotStreamSubOpen:         setTypeI32I32ToI32,
		slotStreamSubDiscardable:  byte(streamI32TypeIdx),
		slotStreamSubPush:         setTypeI32x3ToI32,
		slotStreamSubNext:         setTypeI32x6ToI32,
		slotStreamSubFinish:       byte(streamI32TypeIdx),
		slotStreamSubRebase:       setTypeI32x3ToI32,
	}
	var fs []byte
	// `total` counts every function index INCLUDING the imported builtins; the
	// function section declares only the defined ones.
	fs = utils.AppendULEB128(fs, uint32(total-numFuncImports))
	for _, p := range patterns {
		for _, slot := range p.funcLayout() {
			t, ok := setSlotType[slot.kind]
			if !ok {
				panic("compile: no set-module type index for function slot kind")
			}
			fs = append(fs, t)
		}
	}
	for _, cs := range sets {
		for _, c := range cs.capFns() {
			fs = append(fs, c.typeIdx)
		}
		// The hidden body the exported `find` wraps. A batching set's is the
		// per-position worker — gated, `find`'s own signature; ungated, that
		// signature plus the batch `skip`, which is the same arity. A set
		// wrapped only for the answer cache calls the ordinary find body, so
		// its type IS `find`'s.
		if cs.findWrapped() {
			t := byte(setTypeI32x6ToI32)
			if cs.batchFind {
				t = byte(cs.workerTypeIdx())
			}
			fs = append(fs, t)
		}
		// The split's hidden phase bodies take and return exactly what the
		// capability they serve does, so they reuse its type.
		for _, kind := range cs.twoPhaseCaps() {
			t := byte(setTypeI32x3ToI32)
			if kind == capScanAll {
				// The wide form takes the caller's bitmap and returns a count,
				// so both phases carry the out_ptr the wrapper threads through.
				t = setTypeI32x3ToI64
				if cs.wideAll() {
					t = setTypeI32x4ToI32
				}
			}
			fs = append(fs, t, t)
		}
		// The checkpointed sweep, two functions, and a third for a wide column:
		//   the pass:        (ptr, len, from, scratch, scratch_len) -> i32
		//   materialise:     (ptr, len, scratch, block)             -> i32
		//   column update:   (ptr, pos, cur, prev)                  -> 0
		if cs.usesOverlapDP() {
			fs = append(fs, byte(setTypeI32x5ToI32), byte(setTypeI32x4ToI32))
			if cs.overlapAdvanceFn() {
				fs = append(fs, byte(setTypeI32x4ToI32))
			}
		}
		suffixType := byte(setMatchTypeSuffix)
		if cs.gatedFind() || cs.suffixHasSkip {
			suffixType = setTypeSuffixGated
		}
		for range cs.suffixFnBodies {
			fs = append(fs, suffixType)
		}
		for range cs.prefixFnBodies {
			fs = append(fs, byte(setTypeI32I32ToI32)) // backward-prefix fn
		}
		for range cs.scanProbeBodies {
			fs = append(fs, byte(setTypeI32x4ToI32))
		}
		for range cs.scanProbeAnyBodies {
			fs = append(fs, byte(setTypeI32x4ToI32))
		}
		for range cs.anchoredProbeBodies {
			fs = append(fs, byte(setTypeI32x4ToI32))
		}
		for range cs.anchoredBTProbeBodies {
			fs = append(fs, byte(setTypeI32x4ToI32))
		}
		for i := 0; i < cs.numBTFns; i++ {
			// (ptr, len, out_ptr) -> i32, the capture-body shape.
			fs = append(fs, byte(setTypeI32x3ToI32))
		}
		// A split set's kept bodies, switch targets and member passes.
		fs = append(fs, cs.extraFnTypes()...)
	}
	if opts.Component {
		// cabi_realloc reuses the (i32×4)→i32 probe type; cm_free and cm_post
		// share (i32)→().
		fs = append(fs, byte(setTypeI32x4ToI32), byte(setTypeCompVoid), byte(setTypeCompVoid))
		for _, a := range patAdapters {
			switch a.kind {
			case adapterMatch:
				fs = append(fs, byte(setTypeI32I32ToI32))
			case adapterPatCtor:
				fs = append(fs, byte(setTypeI32x3ToI32)) // (ptr, len, start) → handle
			case adapterPatFindNext, adapterPatGroupsNext:
				fs = append(fs, byte(setTypeCompNext)) // (rep) → retptr
			case adapterPatDtor:
				fs = append(fs, byte(setTypeCompVoid)) // (rep) → ()
			case adapterStreamCtor, adapterStreamPush, adapterStreamNext, adapterStreamFinish, adapterStreamRebase, adapterStreamDtor:
				fs = append(fs, byte([]int{streamCtorTypeIdx, setTypeI32x3ToI32, setTypeCompNext, setTypeI32I32ToI32, setTypeCompVoid}[a.streamType()]))
			default:
				// find and groups alike: (ptr, len, start) → retptr.
				fs = append(fs, byte(setTypeI32x3ToI32))
			}
		}
		for _, a := range setAdapters {
			fs = append(fs, a.typeIdx)
		}
	}
	if searchSetterIdx >= 0 {
		fs = append(fs, byte(setTypeCompVoid))
	}
	out = appendSection(out, 3, fs)

	// No function table needed: suffix DFAs are called via direct call, not call_indirect.
	// This avoids multi-table conflicts when merging with host modules (e.g. Go WASM).

	// Memory section. A component declares one page more: the allocator's
	// free-list heads sit at the static top and are written without a bounds
	// check, so the page has to exist before the first allocation.
	{
		var mem []byte
		mem = append(mem, 0x01) // one memory
		mem = appendMemoryLimits(mem, moduleDeclPages(memPages, opts.Component), opts.MaxPages)
		out = appendSection(out, 5, mem)
	}

	// The component allocator's two globals, on the same terms as the
	// single-pattern assembler: the bump frontier starts past the free-list
	// head array, which sits at the static top.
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
	assignDefaults(newDefaultModule(globals, standalone, opts.Component), patterns, sets)

	// Global section: the find-from channel (see find_from.go), on the same
	// terms as the single-pattern assembler. Set capabilities take their own
	// `from` as a real parameter; only a split member's backward pass reads
	// the channel, as its floor.
	setsSplit := false
	for _, cs := range sets {
		setsSplit = setsSplit || len(cs.split) > 0
	}
	if moduleUsesFindFrom(patterns) || globals.Count() > 1 || setsSplit {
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
		// The conditions here MUST be character-for-character the ones the
		// emission loop below uses: a count larger than the number of entries
		// written produces a malformed module with no diagnostic, and the two
		// assemblers have drifted before.
		matchOff, _, findOff, _, _ := p.offsets()
		batchFindOff, batchGroupsOff := p.batchOffsets()
		if p.matchExport != "" && matchOff >= 0 {
			numExports++
		}
		if p.findExport != "" && findOff >= 0 {
			numExports++
		}
		if p.hasGroupsFromWrapper() {
			numExports++
		}
		if p.batchFindExport != "" && batchFindOff >= 0 {
			numExports++
		}
		if p.batchGroupsExport != "" && batchGroupsOff >= 0 {
			numExports++
		}
		names, _ := p.streamExports()
		numExports += len(names)
	}
	for _, cs := range sets {
		if !cs.internal {
			numExports += len(cs.capFns())
		}
	}
	if opts.Component {
		// cabi_realloc, plus each adapter under its canonical name and — for
		// the ones returning a result area — a `cabi_post_` alias of the single
		// shared post-return.
		numExports++
		for _, a := range patAdapters {
			numExports++
			if a.kind.needsPost() {
				numExports++
			}
		}
		for _, a := range setAdapters {
			numExports++
			if a.post {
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
			// The (ptr, len, from) wrapper, not the body — see find_from.go.
			es = appendString(es, p.findExport)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+p.findWrapperOffset()))
		}
		gFromOff := p.groupsFromWrapperOffsets()
		if p.hasGroupsFromWrapper() {
			// The (ptr, len, out_ptr, from) wrapper — see find_from.go.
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
	for si, cs := range sets {
		if cs.internal {
			continue
		}
		base := setBaseIdx[si]
		for i, c := range cs.capFns() {
			es = appendString(es, c.name)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(base+i))
		}
	}
	if opts.Component {
		// The raw set exports above are KEPT, for the reason the single-pattern
		// assembler keeps its own: they are unreachable from a component host,
		// and they leave the core module drivable by the module-path harnesses
		// after `wasm-tools component unbundle`.
		es = appendString(es, "cabi_realloc")
		es = append(es, 0x00)
		es = utils.AppendULEB128(es, uint32(reallocIdx))
		for i, a := range patAdapters {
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
		for i, a := range setAdapters {
			es = appendString(es, a.export)
			es = append(es, 0x00)
			es = utils.AppendULEB128(es, uint32(firstAdapterIdx+len(patAdapters)+i))
			if a.post {
				es = appendString(es, "cabi_post_"+a.export)
				es = append(es, 0x00)
				es = utils.AppendULEB128(es, uint32(postIdx))
			}
		}
	}
	out = appendSection(out, 7, es)

	// Code section.
	var cs_bytes []byte
	// Defined functions only — `total` counts the imported canon builtins too.
	cs_bytes = utils.AppendULEB128(cs_bytes, uint32(total-numFuncImports))
	for i, p := range patterns {
		opts.owners.mark(len(cs_bytes), p.ownerName())
		base := baseIdx[i]
		matchOff, backwardScanOff, findOff, captureOff, wrapperOff := p.offsets()
		if p.matchBody != nil {
			cs_bytes = p.appendMatchBodies(cs_bytes, base+matchOff)
		}
		if p.altLitAnchorBranches != nil {
			for _, br := range p.altLitAnchorBranches {
				cs_bytes = append(cs_bytes, br.backScanBody...)
				cs_bytes = append(cs_bytes, br.forwardVerifyBody...)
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
			cs_bytes = utils.AppendULEB128(cs_bytes, uint32(len(altDispatchBody)))
			cs_bytes = append(cs_bytes, altDispatchBody...)
		} else if p.litAnchorBackScanBody != nil {
			cs_bytes = append(cs_bytes, p.litAnchorBackScanBody...)
			tableMemIdx := 0
			if !standalone {
				tableMemIdx = 1
			}
			litAnchorFindBody, litAnchorMode := buildLitAnchorFindBody(p.litAnchorFindTable, p.litAnchorFindLayout, p, base+backwardScanOff, tableMemIdx)
			p.findFromMode = litAnchorMode
			cs_bytes = utils.AppendULEB128(cs_bytes, uint32(len(litAnchorFindBody)))
			cs_bytes = append(cs_bytes, litAnchorFindBody...)
		} else if p.findBody != nil {
			cs_bytes = p.appendFindBodyWithTwin(cs_bytes, base+p.todayFindOff())
		}
		cs_bytes = p.appendStartAnywhereBodies(cs_bytes, base)
		if p.captureBody != nil {
			cs_bytes = p.appendCaptureBodies(cs_bytes, base+captureOff)
			if p.hasGroupsWrapper() {
				wrapperTableMemIdx := 0
				if !standalone {
					wrapperTableMemIdx = 1
				}
				winOff := int32(-1)
				if !p.isTDFA {
					winOff = p.winGlobal()
				}
				cs_bytes = appendWrapperCodeEntry(cs_bytes, base+findOff, base+captureOff, p.shortCaptureFuncIdx(base), p.numGroups, wrapperTableMemIdx, winOff, p.capStartGlobal(), p.twinRouteFor(findOff))
			}
		}
		if p.batchFindExport != "" {
			cs_bytes = appendBatchFindWrapperCodeEntry(cs_bytes, base+findOff, p.findFromMode, p.defBatchFind, p.twinRouteFor(findOff))
		}
		if p.batchGroupsExport != "" {
			if p.anchored {
				cs_bytes = appendBatchLitChainGroupsWrapperCodeEntry(cs_bytes, base+captureOff, p.numGroups, p.outGroups(), p.captureFromMode, p.minLen)
			} else {
				batchTableMemIdx := 0
				if !standalone {
					batchTableMemIdx = 1
				}
				winOff := int32(-1)
				if !p.isTDFA {
					winOff = p.winGlobal()
				}
				cs_bytes = appendBatchGroupsWrapperCodeEntry(cs_bytes, base+findOff, base+captureOff, p.numGroups, p.outGroups(), batchTableMemIdx, winOff, p.findFromMode, p.capStartGlobal(), p.minLen, p.defBatchGroups, p.twinRouteFor(findOff))
			}
		}
		if p.hasFindFunc() {
			if p.findFromMode == ffUnset {
				panic("compile: pattern contributes a find function but no findFromMode was recorded — " +
					"a find emitter bypassed setFind (see find_from.go)")
			}
			checkStartRule(p.startRule, p.findFromMode)
			cs_bytes = appendFindFromWrapperCodeEntry(cs_bytes, base+findOff, p.findFromMode, p.minLen, p.defFind, p.twinRouteFor(findOff))
		}
		if p.hasGroupsFromWrapper() {
			inner, anchoredOnly := base+wrapperOff, false
			if p.anchored {
				// See assembleModule's twin: anchored means "captureBody is
				// the export", not "matches only at 0".
				inner = base + captureOff
				anchoredOnly = p.captureFromMode == ffAnchoredZeroOnly
			}
			assertGroupsFromWrapperMode(p, anchoredOnly)
			cs_bytes = appendGroupsFromWrapperCodeEntry(cs_bytes, inner, anchoredOnly, p.defGroups, p.numGroups, p.outGroups())
		}
		if p.prefixMatch {
			cs_bytes = appendPrefixMatchCodeEntry(cs_bytes, base+p.findWrapperOffset(), globals)
		}
		if p.stream != nil {
			opts.owners.markStream(len(cs_bytes), p.ownerName())
		}
		cs_bytes = p.appendStreamBodies(cs_bytes, tableMemIdxFor(standalone), base, globals)
	}
	// Set function bodies: find fn (if any), anchored match fn (if any), suffix DFA fns, prefix DFA fns.
	tableMemIdx := 0
	if !standalone {
		tableMemIdx = 1
	}
	for si, cs := range sets {
		opts.owners.mark(len(cs_bytes), fmt.Sprintf("set %q", cs.name))
		base := setBaseIdx[si]
		scanProbeBase := base + cs.scanProbeBaseOffset()
		anchoredProbeBase := base + cs.anchoredProbeBaseOffset()
		// The backward sweep, shared by BOTH position-reporting entries since
		// the cache logic became common code.
		dpIdx, blkIdx := -1, -1
		if off := cs.overlapDPFnOffset(); off >= 0 {
			dpIdx = base + off
			blkIdx = base + cs.overlapBlockFnOffset()
		}
		// capBody is the code entry a capability's export gets on an unsplit
		// set. A split set's merged capabilities get a merge wrapper there
		// instead, and this body moves behind it (keptFnOffset).
		capBody := func(c setCapFn) []byte {
			var out []byte
			if cs.scanComp != nil && (c.kind == capScanAny || c.kind == capScanAll) {
				return emitForwardBody(setTypeParams(c.typeIdx), cs.scanCompIdx[c.kind])
			}
			switch c.kind {
			case capFind:
				if cs.findWrapped() {
					// The export forwards into the shared
					// worker instead of carrying its own copy of the bucket
					// code. A non-batching set is wrapped for the answer cache
					// alone, and forwards into the ordinary find body.
					if cs.sparseCtr != nil {
						out = append(out, emitSparseFindWrapperBody(cs, base+cs.findInnerFnOffset(), cs.companionFindIdx)...)
					} else {
						out = append(out, emitSetFindWrapperBody(cs, base+cs.findInnerFnOffset(), dpIdx, blkIdx)...)
					}
				} else {
					// The EXPORTED find takes a scratch descriptor where the
					// body reads a gate pointer, so the prologue converts one
					// into the other in the parameter itself. The batching
					// set's export is the wrapper above, which does the same
					// thing by hand; the shared worker keeps taking a gate,
					// because both of its callers have already dereferenced.
					out = append(out, injectScratchPrologueBlocks(
						rebuildSetMatchBody(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx), 3, cs.acceptsBlocks())...)
				}
			case capFindBatch:
				out = append(out, emitSetFindBatchBody(cs, base+cs.findInnerFnOffset(), base+cs.capFnOffset(capFindBatch), dpIdx, blkIdx)...)
			case capMatchAny, capMatchAll:
				if cs.anchoredUnion != nil {
					out = append(out,
						emitAnchoredUnionBody(cs.anchoredUnion, c.kind, cs.wideAll(), tableMemIdx,
							base+cs.anchoredBTProbeBaseOffset(), cs.anchoredBTIDs)...)
					break
				}
				out = append(out, emitSetAnchoredCapBody(cs, c.kind, anchoredProbeBase)...)
			default:
				var body []byte
				if cs.usesTwoPhaseScan(c.kind) {
					// The exported body is a wrapper; the work is in the two
					// hidden phase bodies emitted below.
					body = emitTwoPhaseScanBody(cs, c.kind, base+cs.twoPhaseFnOffset(c.kind))
				} else if cs.usesUnionScan(c.kind) {
					// One pass over the start-anywhere automaton instead of
					// the per-position bucket walk. Which body depends on the
					// automaton's accept representation, not on the
					// capability: above 64 ids there is no u64 accumulator to
					// answer with.
					if cs.unionScan.isWide() {
						body = emitUnionScanWideBody(cs.unionScan, c.kind, tableMemIdx, cs.unionSkipLNM)
					} else {
						body = emitUnionScanBody(cs.unionScan, c.kind, cs.unionScan.bodyMask(cs.fullIDMask(), cs.allIDs()), tableMemIdx, cs.unionSkipLNM)
					}
				} else {
					// `scan` / `scan_any` may stop at the first bit and get
					// the first-hit probes; `scan_all` needs every bit at the
					// position and keeps the mask-complete ones.
					body = emitSetMatchFnFinal(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx, c.kind, scanProbeBase)
				}
				out = append(out, body...)
			}
			// Every exported capability that can reach a Backtracking member
			// starts a new host call for it — the anchored pair when it has
			// Backtracking probes of its own.
			anchoredCap := c.kind == capMatchAny || c.kind == capMatchAll
			if cs.btRegions != nil && cs.btRegions.hasDrive && (!anchoredCap || len(cs.anchoredBT) > 0) {
				out = injectBTDrivePrologue(out, cs.btRegions.drive, cs.emitBTBlocksPrologue(c.kind))
			}
			return out
		}
		if cs.progSweep != nil {
			cs.sweepIdx = base + cs.sweepFnOffset()
		}
		splitFwd := make([]int, len(cs.split))
		splitRev := make([]int, len(cs.split))
		for i, sm := range cs.split {
			splitFwd[i], splitRev[i] = base+cs.splitFwdOffset(i), base+cs.splitRevOffset(i)
			if sm.bt != nil {
				splitRev[i] = -1 // one function answers start and end
			}
		}
		// The kept `scan_any` walk calls a trigger member's trigHit.
		cs.trigHitIdx = nil
		for j, k := range cs.trigHitMembers() {
			if cs.trigHitIdx == nil {
				cs.trigHitIdx = map[int]int{}
			}
			cs.trigHitIdx[cs.split[k].id] = base + cs.trigHitFnOffset(j)
		}
		keptIdx := func(kind setCapKind) int {
			if kind == capFind && cs.keptCache != nil {
				// The kept members' own set's cache-reading `find`.
				return cs.keptCacheFindIdx
			}
			if off := cs.keptFnOffset(kind); off >= 0 {
				return base + off
			}
			return -1
		}
		for _, c := range cs.capFns() {
			switch {
			case c.kind == capFind && cs.mergedCap(c.kind):
				body := emitSplitFindBody(cs, keptIdx(c.kind), splitFwd, splitRev, false)
				if cs.btRegions != nil && cs.btRegions.hasDrive {
					// The merge calls the kept body only when its lower bound
					// is the smallest (with a kept-members set, never), so a
					// call can run a split member alone: the merge starts the
					// host call itself. The scan merge calls the kept body
					// first on every call and needs no bump of its own.
					body = injectBTDrivePrologue(body, cs.btRegions.drive, nil)
				}
				cs_bytes = append(cs_bytes, cs.withDefault(body, c.kind)...)
			case cs.mergedCap(c.kind):
				cs_bytes = append(cs_bytes, emitSplitScanBody(cs, c.kind, keptIdx(c.kind), splitFwd, splitRev)...)
			case cs.scanUnionDirect && (c.kind == capScanAny || c.kind == capScanAll):
				// Members are split out and one union over all of them
				// answers the scan pair: no bucket body, no merge.
				cs_bytes = append(cs_bytes, cs.scanUnionBody(c.kind, tableMemIdx)...)
			default:
				cs_bytes = append(cs_bytes, cs.withDefault(capBody(c), c.kind)...)
			}
		}
		if cs.findWrapped() {
			if cs.mergedWorker() {
				// A split batching set: the worker slot holds the MERGE, over
				// the bucket worker (emitted with the split set's other
				// functions, below) and the split members.
				kw := -1
				if off := cs.keptWorkerFnOffset(); off >= 0 {
					kw = base + off
				}
				cs_bytes = append(cs_bytes, emitSplitFindBody(cs, kw, splitFwd, splitRev, true)...)
			} else if cs.batchFind {
				cs_bytes = append(cs_bytes, emitSetWorkerBody(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx)...)
			} else {
				// Wrapped for the answer cache alone: the inner body is the
				// ordinary find body, emitted unchanged. It keeps taking a
				// BARE gate pointer — the wrapper has already dereferenced the
				// descriptor, exactly as the batching worker's callers have.
				cs_bytes = append(cs_bytes,
					rebuildSetMatchBody(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx)...)
			}
		}
		// The split's hidden bodies, in twoPhaseCaps order so they line up
		// with twoPhaseFnOffset. Phase 1 is the ordinary frontend emitter
		// run against the frontend VIEW of the set; the union pass is the union walk
		// over the fallback patterns.
		for _, kind := range cs.twoPhaseCaps() {
			cs.phase1Only = true
			p1 := emitSetMatchFnFinal(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx, kind, scanProbeBase)
			cs.phase1Only = false
			cs_bytes = append(cs_bytes, p1...)
			if cs.phase2Union.isWide() {
				cs_bytes = append(cs_bytes, emitUnionScanWideBody(cs.phase2Union, kind, tableMemIdx, cs.unionSkipLNM)...)
			} else {
				cs_bytes = append(cs_bytes, emitUnionScanBody(cs.phase2Union, kind, cs.phase2Union.bodyMask(cs.phase2Mask(), cs.phase2IDs()), tableMemIdx, cs.unionSkipLNM)...)
			}
		}
		if cs.usesOverlapDP() {
			advFn := -1
			if cs.overlapAdvanceFn() {
				advFn = base + cs.overlapAdvanceFnOffset()
			}
			cs_bytes = append(cs_bytes, emitCkptPassBody(cs, tableMemIdx, cs.overlapDPColOff, advFn)...)
			cs_bytes = append(cs_bytes, emitCkptBlockBody(cs, tableMemIdx, cs.overlapDPColOff, advFn)...)
			if advFn >= 0 {
				cs_bytes = append(cs_bytes, emitCkptAdvanceBody(cs, tableMemIdx, cs.overlapDPColOff)...)
			}
		}
		// A Backtracking fallback bucket's suffix body CALLS its driver, so it
		// can only be built here, where function indices exist. Everything
		// else about it is decided in CompileSet; this fills the slot the
		// suffix pass deliberately left empty.
		btBodies := cs.buildBTBodies(base+cs.btFnBaseOffset(), tableMemIdx)
		for bi, sfn := range cs.suffixFnBodies {
			if repl, ok := btBodies[bi]; ok {
				sfn = repl
			}
			cs_bytes = append(cs_bytes, sfn...)
		}
		for _, pfn := range cs.prefixFnBodies {
			cs_bytes = append(cs_bytes, pfn...)
		}
		for _, pb := range cs.scanProbeBodies {
			cs_bytes = append(cs_bytes, pb...)
		}
		for _, pb := range cs.scanProbeAnyBodies {
			cs_bytes = append(cs_bytes, pb...)
		}
		for _, pb := range cs.anchoredProbeBodies {
			cs_bytes = append(cs_bytes, pb...)
		}
		for _, pb := range cs.anchoredBTProbeBodies {
			cs_bytes = append(cs_bytes, pb...)
		}
		// Backtracking drivers last, matching btFnBaseOffset.
		for bi, bb := range cs.btFnBodies {
			opts.owners.mark(len(cs_bytes), fmt.Sprintf("member %q of set %q", cs.btFnOwners[bi], cs.name))
			cs_bytes = append(cs_bytes, bb...)
		}
		opts.owners.mark(len(cs_bytes), fmt.Sprintf("set %q", cs.name))
		// Then a split set's functions, in extraFnTypes' order.
		for _, c := range cs.keptCaps() {
			cs_bytes = append(cs_bytes, capBody(c)...)
		}
		if cs.keptWorkerFnOffset() >= 0 {
			cs_bytes = append(cs_bytes, emitSetWorkerBody(cs, suffixFnBase[si], prefixFnBase[si], tableMemIdx)...)
		}
		for _, c := range cs.switchCaps() {
			cs_bytes = append(cs_bytes, cs.scanUnionBody(c.kind, tableMemIdx)...)
		}
		for i, sm := range cs.split {
			if sm.bt != nil {
				opts.owners.mark(len(cs_bytes), fmt.Sprintf("member %q of set %q", sm.name, cs.name))
				cs_bytes = appendBTFindParts(cs_bytes, sm.bt.fast, *sm.bt, base+cs.splitFwdOffset(i))
				opts.owners.mark(len(cs_bytes), fmt.Sprintf("set %q", cs.name))
				continue
			}
			cs_bytes = append(cs_bytes, sm.fwdBody...)
			cs_bytes = append(cs_bytes, sm.revBody...)
		}
		if cs.progSweep != nil {
			cs_bytes = append(cs_bytes, cs.emitSweepFnBody(tableMemIdx)...)
		}
		for _, k := range cs.trigHitMembers() {
			cs_bytes = append(cs_bytes, emitTrigHitBody(cs, k, splitFwd, splitRev)...)
		}
	}
	opts.owners.mark(len(cs_bytes), "")
	if opts.Component {
		cs_bytes = appendCodeEntry(cs_bytes, buildComponentReallocBody(heapGlobal, callListGlobal, classHeadsBase))
		cs_bytes = appendCodeEntry(cs_bytes, buildComponentFreeBody(heapGlobal, classHeadsBase))
		cs_bytes = appendCodeEntry(cs_bytes, buildComponentPostBody(callListGlobal, freeIdx))
		for _, a := range patAdapters {
			switch a.kind {
			case adapterMatch:
				cs_bytes = appendCodeEntry(cs_bytes, buildMatchAdapterBody(reallocIdx, a.funcIdx))
			case adapterFind:
				cs_bytes = appendCodeEntry(cs_bytes, buildFindAdapterBody(reallocIdx, a.funcIdx))
			case adapterGroups:
				cs_bytes = appendCodeEntry(cs_bytes, buildGroupsAdapterBody(reallocIdx, a.funcIdx, a.numGroups))
			default:
				cs_bytes = appendCodeEntry(cs_bytes, buildPatternAdapterBody(a, reallocIdx, freeIdx, callListGlobal, heapGlobal, classHeadsBase))
			}
		}
		for _, a := range setAdapters {
			cs_bytes = appendCodeEntry(cs_bytes, buildSetAdapterBody(a, reallocIdx, freeIdx, callListGlobal, heapGlobal, classHeadsBase))
		}
	}
	if searchSetterIdx >= 0 {
		cs_bytes = appendCodeEntry(cs_bytes, searchSetterBody(searchG))
	}
	return appendCodeAndData(out, cs_bytes, rawData, totalSegs, standalone, opts.keepUnreadTables)
}

// rebuildSetMatchBody re-emits the set match function with correct function indices.
func rebuildSetMatchBody(cs *compiledSet, suffixFnBase, prefixFnBaseIdx, tableMemIdx int) []byte {
	return emitSetMatchFnFinal(cs, suffixFnBase, prefixFnBaseIdx, tableMemIdx, capFind, 0)
}

// emitSetMatchFnFinal dispatches to the appropriate scan implementation based on the
// frontend strategy chosen during compilation.
//
// mode selects what is recorded at a matching position: capFind writes tuples,
// the scan trio records a bitmask (see setFindCtx.mode). The frontend choice is
// shared, which is the whole point — routing the scan trio through the scalar
// body cost 17x the fuel on a literal-frontend set.
func emitSetMatchFnFinal(cs *compiledSet, suffixFnBase, prefixFnBaseIdx, tableMemIdx int, mode setCapKind, probeFnBase int) []byte {
	switch emittedFrontend(cs) {
	case frontendAC:
		return emitSetMatchFnFinalAC(cs, suffixFnBase, prefixFnBaseIdx, tableMemIdx, mode, probeFnBase)
	case frontendTeddy:
		return emitSetMatchFnFinalTeddy(cs, suffixFnBase, prefixFnBaseIdx, tableMemIdx, mode, probeFnBase)
	case frontendShufti:
		return emitSetMatchFnFinalShufti(cs, suffixFnBase, prefixFnBaseIdx, mode, probeFnBase)
	case frontendPackedPair:
		return emitSetMatchFnFinalPackedPair(cs, suffixFnBase, prefixFnBaseIdx, mode, probeFnBase)
	}
	return emitSetMatchFnFinalScalar(cs, suffixFnBase, prefixFnBaseIdx, tableMemIdx, mode, probeFnBase)
}

// emittedFrontend reports the frontend emitSetMatchFnFinal will ACTUALLY use,
// which is not always the one selection chose.
//
// A fallback bucket has no literal gating it and must be tried at EVERY
// position, so a prefilter that skips positions cannot serve it and the body
// falls back to the scalar scan. Selection does not know that — chooseLiteral-
// Frontend sees only the literals — so `cs.fe` can say Teddy while the emitted
// body is scalar.
//
// This exists because `--diag-json` used to report `cs.fe` and was therefore
// WRONG for exactly those sets: it named a frontend the module did
// not contain. Selection and emission now answer through one function, so they
// cannot drift apart again.
//
// Answers for the VIEW: under phase1Only the fallback buckets belong to phase
// 2, so hasSetFallbackBuckets reports false and the prefilter stays on.
// cs.packedPair is nil only if selection and build disagreed; scalar is the
// safe answer if they ever do.
func emittedFrontend(cs *compiledSet) frontendKind {
	switch cs.fe {
	case frontendAC:
		return frontendAC
	case frontendTeddy:
		if !hasSetFallbackBuckets(cs) {
			return frontendTeddy
		}
	case frontendShufti:
		// Selection guarantees no fallback buckets — see the set-level Shufti selection above.
		if !hasSetFallbackBuckets(cs) {
			return frontendShufti
		}
	case frontendPackedPair:
		if !hasSetFallbackBuckets(cs) && cs.packedPair != nil {
			return frontendPackedPair
		}
	}
	return frontendScalar
}

// hasSetFallbackBuckets reports whether the body being emitted must visit
// every position for a fallback bucket.
//
// It answers for the VIEW being emitted, not for the set: under phase1Only the
// fallback buckets belong to the union pass and are not this body's problem, so the
// prefilters that a fallback bucket would otherwise disable stay on. That is
// the entire mechanism of the two-phase split — the skip is not made safe, the
// work that made it unsafe is moved to a pass of its own.
func hasSetFallbackBuckets(cs *compiledSet) bool {
	if cs.phase1Only {
		return false
	}
	return hasSetFallbackBucketsIn(cs.buckets)
}

// overlapCanPreflight is usesOverlappingFindPreflight's structural half,
// answered from the raw spec and bucket list — early enough to decide whether
// the per-bucket liveness table is worth emitting.
//
// It must refuse everything the real predicate refuses, or a set gets the
// table and the per-byte check with no preflight to make either fire, which
// is the reverted Candidate A: cost on every byte, no exit ever taken.
// The never-dying and boundary tests are applied by the caller, which is
// already walking the buckets for them.
// It must be a SUPERSET of compiledSet.overlapPreflightShape
// (set_union_scan.go), which asks the same question later, from the finished
// compiledSet, to decide whether the union TABLES must be built. If this one
// admits a set the other refuses, the preflight is emitted with no table to
// read. TestOverlapPreflightPredicatesAgree pins the containment.
func overlapCanPreflight(spec SetSpec, buckets []*bucket) bool {
	if spec.Find == "" || !spec.Overlapping {
		return false
	}
	maxID := -1
	for _, bkt := range buckets {
		if bkt.sparse {
			return false
		}
		for _, p := range bkt.patterns {
			if p.globalID > maxID {
				maxID = p.globalID
			}
		}
	}
	if spec.IDSpaceSize > maxID+1 {
		maxID = spec.IDSpaceSize - 1
	}
	return maxID+1 <= 64
}

// setTailProbeParams configures emitSetTailProbe, the ONE backward tail probe
// shared by all four literal frontends.
//
// See emitSetTailProbe for what the probe is and why it is correct. This struct
// is the record of what legitimately differs between the four, which was the
// whole problem with four hand-written copies: the differences were real, but
// indistinguishable from drift because nothing named them.
type setTailProbeParams struct {
	// The scan's own locals.
	lPos, pInPtr, pInLen byte

	// The probe's four. base and mask hold the probe's result; probed makes it
	// once-per-call (the tail block is re-entered once per remaining position);
	// skip is the hoisted "this input is shorter than one window" verdict,
	// which is a local rather than a re-taken compare because an input with no
	// window enters the block at every position — as a compare it measured
	// +3.7% on a 16-byte call.
	lTailBase, lTailMask, lTailProbed, lTailSkip byte

	// survivor holds the mask of candidates at or above lPos.
	survivor byte

	// window is how many bytes the probe reads backwards from the end. It is
	// the largest position a legal SIMD lap could have started at, so every
	// byte it reads is one such a lap would have read and no over-read is
	// introduced. 16 where a lap needs only a chunk (Shufti, Aho-Corasick),
	// MinLen+15 or the Teddy guard where a lap also needs the literal to fit.
	window int32

	// minLeft is a cutoff: with fewer than this many positions left, take the
	// per-position path instead. Only Aho-Corasick sets one, because only its
	// per-byte tail is cheap enough for the probe to lose to — a table load and
	// a branch, about the price of the probe itself. Shufti's per-byte tail is
	// a compare chain over the whole first-byte union, so the probe wins there
	// even for a single leftover position.
	minLeft int32

	// wideShift emits a SIGNED shift guard and an explicit `shift < 16` range
	// test instead of the plain `0xFFFF << shift`.
	//
	// Only packed-pair needs it, and for a reason its siblings do not share:
	// its scan loop needs MinLen+31 bytes while its probe needs only MinLen+15,
	// so the tail can begin up to 16 positions BEFORE the window starts. Those
	// positions are not described by the mask, and reading it for them treats
	// "no lane at or above lPos" as "nothing can match here", silently dropping
	// every match in that band — which is what the first one-block version did
	// and what setcaps caught. The range test is needed for the same reason:
	// MinLen is a whole literal length, so the shift can reach 32 and wrap.
	wideShift bool

	// exitsPrefilter picks which of the two tails to emit.
	//
	// true (Shufti, Aho-Corasick): the probe drives a prefilter LOOP, so both
	// outcomes leave it — a survivor becomes the candidate, and a dead
	// remainder sets lPos past the end so the loop's own bounds test retires
	// it. false (packed-pair, Teddy): the probe is a FILTER in front of the
	// per-position literal chain, so a survivor falls through into that chain
	// and only the dead case branches away.
	exitsPrefilter bool

	// brContinue is the branch target after the decision, as a depth from the
	// TOP LEVEL of the block this emitter opens. The emitter adds one where it
	// branches from inside an `if`.
	brContinue byte

	// emitMask leaves the 16-bit candidate bitmask for the chunk at the given
	// base local ON THE STACK. Each frontend has its own — a Shufti nibble
	// probe, Aho-Corasick's compare chain or Shufti, packed-pair's two probe
	// columns, Teddy's fingerprint — and passing it in is what lets one emitter
	// serve all four without knowing any of them.
	emitMask func([]byte, byte) []byte
}

// emitSetTailProbe emits the backward tail probe: the recovery for the last
// bytes of a call, which every 16-byte SIMD scan has to abandon.
//
// A scan working in chunks stops as soon as fewer than one chunk remains,
// because it cannot load another without reading past the input. What follows
// is a per-position walk over the last few bytes, and that walk is FLAT
// per-call cost — it does not shrink with the input, so it is a rounding error
// on a 100 KB scan and most of the work in a 32-byte one. On an 8-keyword set a
// 16-byte call cost MORE than a 100-byte one for exactly this reason.
//
// One more probe recovers it, loaded BACKWARDS from the end of the input so
// that it still fits: the window is the last `window` bytes, it overlaps
// positions already scanned, and the lanes below lPos are masked out. Every
// byte it reads is inside the input.
//
// A zero mask proves the WHOLE remainder dead, which is what lets the probe
// retire the per-position walk rather than merely shorten it: the positions the
// mask does not cover are ones with fewer than a literal's length left, so no
// match can begin at them.
//
// An input shorter than one window gets nothing — there is no full chunk
// anywhere in it — and keeps the per-position path.
func emitSetTailProbe(b []byte, p setTailProbeParams) []byte {
	b = append(b, 0x02, 0x40) // block $tail
	// Depths inside: 0=$tail, and one more per enclosing `if` below.

	// A previous position already found this input too short: nothing to do.
	b = append(b, 0x20, p.lTailSkip, 0x0D, 0x00)

	b = append(b, 0x20, p.lTailProbed, 0x45, 0x04, 0x40) // if not yet probed
	b = append(b, 0x41, 0x01, 0x21, p.lTailProbed)

	// Whether a window exists is decided HERE and recorded, not once per call
	// in the prologue: a `find` over match-dense input returns from the first
	// matching position and never reaches this block, and a prologue store
	// measured +1.0 to +1.6% on setperf's dense rows for a fact those calls
	// never read. Later positions pay the two instructions above instead.
	b = append(b, 0x20, p.pInLen, 0x41)
	b = utils.AppendSLEB128(b, p.window)
	b = append(b, 0x49, 0x04, 0x40) // if inLen < window: no window, ever
	b = append(b, 0x41, 0x01, 0x21, p.lTailSkip)
	b = append(b, 0x0C, 0x02) // br 2 → $tail
	b = append(b, 0x0B)       // end if

	if p.minLeft > 0 {
		// Too few positions left for the probe to pay for itself. The verdict
		// is taken once and recorded in lTailSkip, so the positions after it
		// pay the same two instructions as an input with no window at all
		// rather than this compare again.
		b = append(b, 0x20, p.pInLen, 0x20, p.lPos, 0x6B, 0x41)
		b = utils.AppendSLEB128(b, p.minLeft)
		b = append(b, 0x49)
		b = append(b, 0x04, 0x40) // if fewer than minLeft positions left
		b = append(b, 0x41, 0x01, 0x21, p.lTailSkip)
		b = append(b, 0x0C, 0x02) // br 2 → $tail
		b = append(b, 0x0B)       // end if
	}

	// base = inLen - window, then the frontend's own fingerprinting there.
	b = append(b, 0x20, p.pInLen, 0x41)
	b = utils.AppendSLEB128(b, p.window)
	b = append(b, 0x6B, 0x21, p.lTailBase)
	b = p.emitMask(b, p.lTailBase)
	b = append(b, 0x21, p.lTailMask)
	b = append(b, 0x0B) // end if not yet probed

	// Candidates at or above lPos.
	if p.wideShift {
		b = append(b, 0x20, p.lPos, 0x20, p.lTailBase, 0x6B, 0x22, p.survivor)
		b = append(b, 0x41, 0x00)
		b = append(b, 0x48, 0x0D, 0x00) // shift < 0 (signed) → $tail

		b = append(b, 0x20, p.survivor)
		b = append(b, 0x41, 0x10)
		b = append(b, 0x49)       // i32.lt_u
		b = append(b, 0x04, 0x7F) // if (result i32)
		b = append(b, 0x20, p.lTailMask, 0x41, 0x7F, 0x20, p.survivor, 0x74, 0x71)
		b = append(b, 0x05)       // else
		b = append(b, 0x41, 0x00) // shifted past the mask: no lane survives
		b = append(b, 0x0B)       // end if
	} else {
		// The shift is lPos - base, which the scan's own bounds test keeps in
		// [1, window] — inside i32.shl's 5-bit count, so a shift at or past 16
		// legitimately clears the 16-bit mask rather than wrapping.
		b = append(b, 0x20, p.lTailMask)
		b = append(b, 0x41, 0xFF, 0xFF, 0x03) // i32.const 0xFFFF
		b = append(b, 0x20, p.lPos, 0x20, p.lTailBase, 0x6B)
		b = append(b, 0x74) // i32.shl
		b = append(b, 0x71) // i32.and
	}

	b = append(b, 0x22, p.survivor, 0x04, 0x40) // tee; if a candidate survives
	b = append(b, 0x20, p.lTailBase, 0x20, p.survivor, 0x68, 0x6A, 0x21, p.lPos)
	b = append(b, 0x05) // else: nothing left can begin a literal
	if p.exitsPrefilter {
		b = append(b, 0x20, p.pInLen, 0x21, p.lPos)
		b = append(b, 0x0B) // end if
		b = append(b, 0x0C, p.brContinue)
	} else {
		b = append(b, 0x20, p.pInLen, 0x41, 0x01, 0x6A, 0x21, p.lPos)
		b = append(b, 0x0C, p.brContinue+1)
		b = append(b, 0x0B) // end if
	}
	b = append(b, 0x0B) // end block $tail
	return b
}

// acTailProbeMinLeft is how many positions must remain for the AC prefilter's
// backward tail probe to be worth taking. The probe costs about one chunk load
// plus the candidate mask; the per-byte tail it replaces costs about the same
// per POSITION, so at one position left the probe is a pure loss (+22% measured
// on a 17-byte call) and at two it is already ahead.
const acTailProbeMinLeft = 2

// chooseACProbe picks a two-column probe for the Aho-Corasick root-state
// prefilter, or nil to keep the first-byte probe.
//
// Taken only when every literal begins with a UTF-8 lead byte (0xC2-0xF4) —
// in Unicode mode a non-ASCII first character, in byte mode a `byte_mode`
// literal whose first byte is in that range (UTF-8 keywords written as
// bytes). Such a byte begins a large share of its own script's characters —
// D0/D1 half of all Russian letters — so on text in that script the
// first-byte probe stops every byte or two and the trie walks nearly every
// byte: 27-35 fuel per byte with no match, against 5-7 with this probe.
// packed-pair's column chooser refuses a lead-only column for the same reason.
//
// Columns lie in 0..min(minLen,4)-1; the pair with the fewest distinct bytes
// wins, ties toward the earlier columns, and at least one of its columns must
// not be lead bytes only. For a 2-byte script that is the whole first
// character. The probe is a SUPERSET filter: every literal has its own bytes
// at both columns, so every real start passes, and the trie resolves the rest.
func chooseACProbe(literals [][]byte) *packedPairPlan {
	minLen := 1 << 30
	for _, lit := range literals {
		if len(lit) < minLen {
			minLen = len(lit)
		}
	}
	window := minLen
	if window > 4 {
		window = 4
	}
	if window < 2 {
		return nil
	}
	cols := make([][]byte, window)
	for o := 0; o < window; o++ {
		var seen [256]bool
		for _, lit := range literals {
			seen[lit[o]] = true
		}
		for i := 0; i < 256; i++ {
			if seen[i] {
				cols[o] = append(cols[o], byte(i))
			}
		}
	}
	leadsOnly := func(col []byte) bool {
		for _, c := range col {
			if c < 0xC2 || c > 0xF4 {
				return false
			}
		}
		return true
	}
	if !leadsOnly(cols[0]) {
		return nil
	}
	var best *packedPairPlan
	bestN := 1 << 30
	for o1 := 0; o1 < window; o1++ {
		for o2 := o1 + 1; o2 < window; o2++ {
			if leadsOnly(cols[o1]) && leadsOnly(cols[o2]) {
				continue
			}
			if n := len(cols[o1]) + len(cols[o2]); n < bestN {
				bestN = n
				best = &packedPairPlan{Off1: o1, Off2: o2, Bytes1: cols[o1], Bytes2: cols[o2], MinLen: minLen}
			}
		}
	}
	return best
}

// acVerifyPlan is the per-candidate verify in front of the Aho-Corasick trie
// walk, taken at every probe hit.
//
// A br_table on input[p+Col] — Col the column, inside the shortest literal,
// with the most distinct bytes — selects the literals carrying that byte
// there, and a compare chain tests just those. Two exits beside "walk the trie
// as before":
//
//   - an ELIGIBLE literal that matches sets the trie state to the literal's
//     node and the position to its last byte, and the walk's transition for
//     that byte is skipped: exactly where Aho-Corasick from the root at p
//     arrives after consuming the literal, so its output list (the literal
//     and its suffix literals) is processed as before. A literal is
//     INELIGIBLE when another literal occurs inside it ending before its end:
//     the walk would report that one first, a jump would not. An ineligible
//     literal stays in the chain and, when it matches, falls through to the
//     trie walk unchanged.
//   - no literal of the chain matching (or fitting) means no literal starts
//     at p, and the scan resumes at p+1: the root-state walk from p finds
//     only literals starting at or after p, and the prefilter finds the later
//     ones itself.
//
// Cases are tried in literal order, and the order cannot matter: two
// literals matching at p are a prefix pair, the longer is ineligible (the
// shorter ends inside it), and jumping to the shorter's node walks on into
// the longer.
type acVerifyPlan struct {
	Col      int      // dispatch column: input[p+Col] selects the case
	Cases    [][]int  // literal ids per distinct byte value at Col, in Vals order
	Vals     []byte   // the distinct byte values at Col
	Eligible []bool   // per literal: no other literal ends INSIDE it before its end
	Node     []int    // per literal: the emitted id of its trie node
	Lits     [][]byte // the literals, by literal id (cs.litToBuckets' ids)
	MinLen   int
}

func planACVerify(ac *acAutomaton, acL *acLayout, lits [][]byte) *acVerifyPlan {
	minLen := 1 << 30
	for _, lit := range lits {
		if len(lit) < minLen {
			minLen = len(lit)
		}
	}
	if minLen < 1 {
		return nil
	}
	// The column with the most distinct bytes; ties toward the earlier one.
	bestCol, bestN := -1, 0
	for o := 0; o < minLen; o++ {
		var seen [256]bool
		n := 0
		for _, lit := range lits {
			if !seen[lit[o]] {
				seen[lit[o]] = true
				n++
			}
		}
		if n > bestN {
			bestN, bestCol = n, o
		}
	}
	pl := &acVerifyPlan{Col: bestCol, MinLen: minLen, Lits: lits}
	var byVal [256][]int
	for i, lit := range lits {
		byVal[lit[bestCol]] = append(byVal[lit[bestCol]], i)
	}
	for v := 0; v < 256; v++ {
		if len(byVal[v]) > 0 {
			pl.Vals = append(pl.Vals, byte(v))
			pl.Cases = append(pl.Cases, byVal[v])
		}
	}
	pl.Eligible = make([]bool, len(lits))
	pl.Node = make([]int, len(lits))
	for i, lit := range lits {
		pl.Eligible[i] = true
		for j, m := range lits {
			if j == i {
				continue
			}
			// m occurring in lit and ending before lit's end: AC would report
			// it first, a direct jump to lit's node would not.
			for off := 0; off+len(m) < len(lit); off++ {
				if string(lit[off:off+len(m)]) == string(m) {
					pl.Eligible[i] = false
				}
			}
		}
		cur := 0
		for _, c := range lit {
			cur = ac.nodes[cur].gotoTable[c]
		}
		pl.Node[i] = acL.oldToNew[cur]
	}
	return pl
}

// emitACVerify emits the verify at a probe hit (lACState == 0, lPos the
// candidate or pInLen). Leaves lPos/lACState/lVerified set for a direct
// report, lPos unchanged for a literal the trie must walk, or restarts the
// scan at lPos+1 when no literal starts at lPos.
func emitACVerify(b []byte, cs *compiledSet, st *blockStack, lPos, pInPtr, pInLen, lACState, lVerified byte) []byte {
	pl := cs.acVerify
	pp := cs.acProbe
	b = append(b, 0x02, 0x40) // block $vdone
	st.Push("vdone")
	// lPos + Col >= pInLen: cannot dispatch; the trie walk handles it.
	b = append(b, 0x20, lPos, 0x41)
	b = utils.AppendSLEB128(b, int32(pl.Col))
	b = append(b, 0x6A, 0x20, pInLen, 0x4F, 0x0D, st.Depth("vdone"))

	n := len(pl.Vals)
	b = append(b, 0x02, 0x40) // block $vdefault
	st.Push("vdefault")
	for i := 0; i < n; i++ {
		b = append(b, 0x02, 0x40)
		st.Push(fmt.Sprintf("vcase%d", i))
	}
	b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A, 0x2D, 0x00)
	b = utils.AppendULEB128(b, uint32(pl.Col))
	b = append(b, 0x0E) // br_table
	b = utils.AppendULEB128(b, 256)
	caseOf := map[byte]int{}
	for i, v := range pl.Vals {
		caseOf[v] = i
	}
	for v := 0; v < 256; v++ {
		if i, ok := caseOf[byte(v)]; ok {
			b = utils.AppendULEB128(b, uint32(i))
		} else {
			b = utils.AppendULEB128(b, uint32(n)) // default
		}
	}
	b = utils.AppendULEB128(b, uint32(n))
	for i := 0; i < n; i++ {
		b = append(b, 0x0B) // end $vcase_i
		st.Pop()
		for _, li := range pl.Cases[i] {
			lit := pl.Lits[li]
			b = append(b, 0x02, 0x40) // block $no
			st.Push("vno")
			b = append(b, 0x20, lPos, 0x41)
			b = utils.AppendSLEB128(b, int32(len(lit)))
			b = append(b, 0x6A, 0x20, pInLen, 0x4B, 0x0D, st.Depth("vno")) // does not fit
			for j, c := range lit {
				if j == pl.Col || (j == pp.Off1 && len(pp.Bytes1) == 1) || (j == pp.Off2 && len(pp.Bytes2) == 1) {
					continue
				}
				b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A, 0x2D, 0x00)
				b = utils.AppendULEB128(b, uint32(j))
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(c))
				b = append(b, 0x47, 0x0D, st.Depth("vno")) // ne → $no
			}
			if pl.Eligible[li] {
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(pl.Node[li]))
				b = append(b, 0x21, lACState)
				b = append(b, 0x20, lPos, 0x41)
				b = utils.AppendSLEB128(b, int32(len(lit)-1))
				b = append(b, 0x6A, 0x21, lPos)
				b = append(b, 0x41, 0x01, 0x21, lVerified)
			}
			b = append(b, 0x0C, st.Depth("vdone"))
			b = append(b, 0x0B) // end $no
			st.Pop()
		}
		// No literal of this case starts here.
		b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos)
		b = append(b, 0x0C, st.Depth("scan"))
	}
	b = append(b, 0x0B) // end $vdefault
	st.Pop()
	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, st.Depth("scan"))
	b = append(b, 0x0B) // end $vdone
	st.Pop()
	return b
}

// emitACColumnMask leaves on the stack the 16-bit mask of lanes of the chunk
// in chunkLocal whose byte is in set: a compare chain up to 3 bytes, Shufti
// above (the AC first-byte probe's own crossover).
func emitACColumnMask(b []byte, set []byte, chunkLocal byte) []byte {
	if len(set) > 3 {
		return emitShuftiPrefixCheck(b, set, chunkLocal)
	}
	for i, c := range set {
		b = append(b, 0x20, chunkLocal, 0x41)
		b = utils.AppendSLEB128(b, int32(c))
		b = append(b, 0xFD, 0x0F, 0xFD, 0x23) // i8x16.splat; i8x16.eq
		if i > 0 {
			b = append(b, 0xFD, 0x50) // v128.or
		}
	}
	return append(b, 0xFD, 0x64) // i8x16.bitmask
}

// hasSetFallbackBucketsIn is the same question about a raw bucket list, for
// use during compilation before a compiledSet exists.
func hasSetFallbackBucketsIn(buckets []*bucket) bool {
	for _, bkt := range buckets {
		if bkt.isFallback {
			return true
		}
	}
	return false
}

// emitSetMatchFnFinalScalar emits the scalar (byte-by-byte) set `find` body.
//
// Signature: (ptr, len, from, out_ptr, out_cap) -> i32,
// returning the TOTAL number of matches at the first matching position at or
// after `from`. See compile/set_find.go for the first-position machinery.
func emitSetMatchFnFinalScalar(cs *compiledSet, suffixFnBase, prefixFnBaseIdx, tableMemIdx int, mode setCapKind, probeFnBase int) []byte {
	// The old `scan_any` preflight is GONE. It ran
	// the start-anywhere union automaton once over [from,len) and used the
	// result to drop never-matching patterns from every bucket's validMask —
	// a way to make the per-position walk cheaper for a capability that could
	// not use the union walk directly, because it had to report a START.
	// With the start dropped, `scan_any` IS the union walk (usesUnionScan),
	// so this body is never reached with mode == capScanAny on a set that
	// qualified, and the narrowing has nothing left to narrow.
	// The gated `find` body runs the same union pass once per
	// drive and writes its result back as gate sentinels. Still live —
	// `find` reports positions and cannot become a union walk.
	// The OVERLAPPING body runs the same pass, keeping its verdict
	// in the gate array the caller now supplies for exactly this purpose.
	// Without it that body walks a never-dying suffix DFA from every start
	// position and one call is O(n^2).
	overlapPreflight := mode == capFind && cs.usesOverlappingFindPreflight()
	findPreflight := mode == capFind && cs.usesGatedFindPreflight() || overlapPreflight

	// The absence prefilter needs one more i32 (its SIMD mask) and a
	// v128 chunk; the union walk needs neither.
	absence := findPreflight && cs.usesAbsencePrefilter()

	// One further i32 in every arm, LAST in the i32 block: lAllElig, the
	// per-call "every pattern is eligible from here on" bound.
	// Declared only in this body — see setFindCtx.lAllElig for why the
	// literal-frontend bodies do not get it.
	// A preflight arm carries ONE more i32 still: lEnd, the union walk's
	// `pInPtr + len` bound. It exists because that walk's cursor is an
	// absolute input pointer rather than an offset (see emitUnionTransition),
	// which is what takes three instructions per byte down to one.

	// The alive mask is one i64 per 64 ids, so the i64
	// group grows with the set's id space. Every other local keeps its index:
	// the extra words are appended AFTER the mask's first word, which is the
	// last local of the narrow preflight arm.
	aliveWords := 1
	if findPreflight {
		aliveWords = cs.preflightAliveWords()
	}
	// F2: one i32 per global id, holding the call-invariant gate value. The
	// count is decided here so the local declaration and the base index below
	// cannot disagree; 0 means the body keeps reading the caller's array.
	gateLocals := 0
	{
		// The trailing locals already declared, in the widest arm, so the
		// 256-index bound is checked against the real frame.
		frame := 17
		if gateLocalsProfitable(cs, cs.gatedFind() && mode == capFind, frame) {
			gateLocals = cs.idSpaceSize()
		}
	}

	c := newSetFindCtx(cs, suffixFnBase, prefixFnBaseIdx, 0, mode, probeFnBase)
	c.tableMemIdx = tableMemIdx
	c.perPositionDrain = true
	lPos := c.lPos
	pInLen := c.pInLen

	// Locals come from the allocator, in declaration order. This body
	// had THREE layouts — plain, find-preflight, absence-prefilter — each with
	// its own hand-written declaration vector and its own map of indices, and
	// it additionally passed three raw indices ACROSS a function boundary into
	// emitFindPreflight. Allocating says each arm once.
	a := c.locals // the shared five are already allocated
	c.lMinStart = a.I32()
	c.lBase = a.I32()
	c.lStart = a.I32()

	// lFirstByte is the hoisted input[lPos]; lPfPos/lPfState/lPfMask are the
	// find preflight's own scratch, named here rather than computed at its call
	// site.
	var lFirstByte, lEnd, lChunk, lCand, lPfPos, lPfState, lPfMask byte
	switch {
	case absence:
		// 13 i32 (preflight pos, state, mask, allElig, end), 2 i64 (acc,
		// alive), 1 v128 chunk, then lFirstByte and the absence drain's
		// candidate position. Always one alive word: the absence prefilter is
		// capped at 64 ids.
		lPfPos, lPfState, lPfMask = a.I32(), a.I32(), a.I32()
		c.lAllElig = a.I32()
		lEnd = a.I32()
		c.lAcc = a.I64()
		c.aliveMask = a.I64()
		lChunk = a.V128()
		lFirstByte = a.I32()
		lCand = a.I32()
	case findPreflight:
		// The union walk's pos and state, then allElig and end, then the i64
		// accumulator and the alive mask's words, then lFirstByte.
		lPfPos, lPfState = a.I32(), a.I32()
		c.lAllElig = a.I32()
		// The preflight's mask scratch IS lAllElig. That aliasing is safe only
		// because the preflight runs before emitFindPrologue, which is what
		// writes lAllElig for the scan proper — and it was previously invisible,
		// spelled as two separate `c.localBase + 10` expressions 30 lines apart.
		lPfMask = c.lAllElig
		lEnd = a.I32()
		c.lAcc = a.I64()
		c.aliveMask = a.I64()
		for w := 1; w < aliveWords; w++ {
			a.I64() // one alive word per 64 ids, after the mask's first
		}
		lFirstByte = a.I32()
	default:
		c.lAllElig = a.I32()
		c.lAcc = a.I64()
		lFirstByte = a.I32()
	}

	if gateLocals > 0 {
		// F2's gate locals are the last group of every arm.
		c.gateLocalBase = a.I32()
		a.Reserve(valI32, gateLocals-1)
	}

	var b []byte
	b = a.EmitDecls(b)

	if findPreflight {
		// Before the prologue: emitGateJump reads the gate array, so the
		// sentinels must already be in place for it to skip ahead correctly.
		// One emitter serves both bodies — see emitFindPreflight's header for
		// why the gated and overlapping forms converged.
		b = emitFindPreflight(b, cs, lPfPos, lPfState, c.aliveMask,
			c.pGate, c.pInLen, c.pFrom, lEnd, tableMemIdx, absence, lPfMask, lChunk, lCand)
	}
	// AFTER the preflight, which WRITES gate sentinels into the caller's
	// array: locals captured before it hold the pre-preflight values, and the
	// per-candidate pre-mask then clears nothing the preflight had retired.
	// Safe (a gate value is a lower bound, so a stale one only
	// over-approximates eligibility) but measured at +93% fuel on greedy-3's
	// no-match `find` — which is exactly what the preflight exists to avoid.
	b = c.emitGateLocalsPrologue(b)
	b = c.emitFindPrologue(b, lPos)
	// Not under phase1Only, where the fallback buckets are the union pass's.
	if !cs.phase1Only {
		b = c.emitStepStart(b, lPos)
	}

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $scan

	// lPos > pInLen: allows position 0 to be processed on empty input (pInLen=0),
	// so patterns like (aa)* that match "" get their zero-length match at position 0.
	// Position pInLen is processed once (for EOF-anchored patterns like (aa)*$);
	// buildSetSuffixBody's eofBitmaskOff table (paired with newDFA's bootstrap-alias
	// guard giving midStart its own correct accept bits) avoids false positives.
	// An out-of-range `from` (> len) lands here on the first iteration and returns
	// 0, which is the documented offset-past-end contract.
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4B, 0x0D, 0x01) // lPos > pInLen (i32.gt_u)
	b = c.emitDrainCheck(b, lPos, 0x01)

	// Fallback buckets first: they have no literal gate, so they must be
	// evaluated at every position. Skipped entirely under phase1Only, where
	// they are the union pass's job instead.
	if !cs.phase1Only {
		b = c.emitFallbackBuckets(b, lPos)
	}

	// The position's first byte is loaded once for the whole bucket chain: an
	// AC-demoted scalar set can carry dozens to hundreds of buckets, and every
	// one of them opened by reading the same byte again.
	b = c.emitLiteralBucketsHoisted(b, lPos, lFirstByte)

	b = c.emitAdvance(b, lPos)
	b = append(b, 0x0C, 0x00)
	b = append(b, 0x0B) // end loop $scan
	b = append(b, 0x0B) // end block $done

	b = c.emitGateWriteback(b, lPos)
	b = c.emitEpilogue(b)
	b = append(b, 0x0B)

	funcBody := utils.AppendULEB128(nil, uint32(len(b)))
	funcBody = append(funcBody, b...)
	return funcBody
}

// emitSetMatchFnFinalShufti emits the set match function body using a SIMD
// Shufti first-byte pre-filter. The per-position bucket
// check is identical to the scalar path — the only addition is a 16-bytes-
// per-chunk SIMD skip loop at the top of each iteration that advances lPos
// to the next position where any literal's first byte appears.
//
// Selection in CompileSet guarantees:
//   - no fallback buckets (otherwise we'd need to visit every position),
//   - 17 ≤ |shuftiFirstByteSet| ≤ 64 (matches emitShuftiPrefixCheck's bounds),
//   - rarity-based density supports Shufti OR set-level LikelyNoMatch is set.
//
// When cs.shuftiAdaptive (ported from EmitPrefixScan's own
// DenseCounter/DenseSkipFlag switch): adds a runtime density counter that
// disables the SIMD probe for the rest of the call once `denseSwitchThreshold`
// consecutive "attempts" (one $scan iteration each) found a candidate in the
// very first chunk probed, i.e. gained no real 16-byte skip. Non-adaptive
// sets (rarity-based Shufti selection, no LikelyNoMatch override) emit
// byte-identical code to before this existed — the extra locals and gating
// only appear when shuftiAdaptive is true.
func emitSetMatchFnFinalShufti(cs *compiledSet, suffixFnBase, prefixFnBaseIdx int, mode setCapKind, probeFnBase int) []byte {
	var b []byte
	adaptive := cs.shuftiAdaptive
	c := newSetFindCtx(cs, suffixFnBase, prefixFnBaseIdx, 0, mode, probeFnBase)
	c.perPositionDrain = true
	lPos, lTmp := c.lPos, c.lTmp
	pInPtr, pInLen := c.pInPtr, c.pInLen

	// Locals come from the allocator, in declaration order. This body
	// is the one that most needed it: the adaptive dense switch adds two i32s
	// in the MIDDLE of the frame, so every index after them moved, and the
	// previous form spelled that as two index maps and two hand-written
	// declaration vectors — six or seven groups each — that had to agree with
	// each other and with the reads below. Allocating conditionally says it
	// once.
	a := c.locals // the shared five are already allocated

	lSkipMask := a.I32()
	lChunk := a.V128()
	var lDenseCounter, lDenseSkipFlag byte
	if adaptive {
		lDenseCounter = a.I32()
		lDenseSkipFlag = a.I32()
	}
	c.lMinStart = a.I32()
	c.lBase = a.I32()
	c.lStart = a.I32()
	c.lAcc = a.I64()
	lFirstByte := a.I32()
	// The backward tail probe's four.
	lTailBase, lTailMask, lTailProbed, lTailSkip := a.I32(), a.I32(), a.I32(), a.I32()

	b = a.EmitDecls(b)

	b = c.emitFindPrologue(b, lPos)
	if adaptive {
		b = append(b, 0x41, 0x00, 0x21, lDenseCounter) // DenseCounter = 0
	}

	// Branch depths come from st, not from counted literals — see
	// compile/blockstack.go. This body is the reason that matters: the
	// adaptive $dense_gate adds a level on some paths and not others, so every
	// depth below used to be written twice, once per arm of `if adaptive`.
	st := &blockStack{}
	b = append(b, 0x02, 0x40) // block $batch_done
	st.Push("batch_done")
	if adaptive {
		// Left for good when the density switch trips: the scan continues in
		// a plain per-position loop below, with no prefilter and no gate.
		b = append(b, 0x02, 0x40) // block $tripped
		st.Push("tripped")
	}
	b = append(b, 0x03, 0x40) // loop $scan
	st.Push("scan")

	// Exit conditions.
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4B, 0x0D, st.Depth("batch_done")) // lPos > pInLen
	b = c.emitDrainCheck(b, lPos, st.Depth("batch_done"))

	if adaptive {
		// Reset once per attempt (one $scan iteration = one search for the
		// next candidate position), NOT per $skip_loop retry — mirrors
		// EmitPrefixScan's reset site, which sits outside its retry loop
		// for the same reason.
		b = append(b, 0x41, 0x00, 0x21, lDenseSkipFlag)
	}

	// --- SIMD pre-filter: advance lPos to the next candidate position ---
	// Block depths inside the prefilter (non-adaptive):
	//   loop $scan (0), block $batch_done (1)
	// After entering $skip_done block, $skip_loop loop:
	//   loop $skip_loop (0), block $skip_done (1), loop $scan (2), block $batch_done (3)
	// When adaptive, the $dense_gate if wraps the SIMD-if (opened below,
	// inside $skip_loop) and adds one level to every depth computed from
	// inside it.
	b = append(b, 0x02, 0x40) // block $skip_done
	st.Push("skip_done")
	b = append(b, 0x03, 0x40) // loop $skip_loop
	st.Push("skip_loop")

	// If lPos >= pInLen: exit $skip_done.
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("skip_done"))

	if adaptive {
		// DenseCounter < threshold? If so, try SIMD (+ its scalar
		// tail below, unmodified). Once tripped, the else branch skips
		// BOTH the SIMD probe and the scalar tail's own candidate-membership
		// chain entirely and treats the current lPos as the candidate
		// directly — this is what makes the fallback actually as cheap as
		// the plain scalar frontend: emitSetMatchFnFinalScalar has no
		// first-byte pre-filter of its own at all, it goes straight into
		// the per-bucket check loop below for every position. Falling back
		// to this function's own "scalar tail" instead would re-pay a
		// second full first-byte membership chain on top of the per-bucket
		// loop's own first-byte compares — redundant, and would erase most
		// of the savings this switch exists to deliver.
		b = append(b, 0x20, lDenseCounter)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, denseSwitchThreshold)
		b = append(b, 0x48)       // i32.lt_s
		b = append(b, 0x04, 0x40) // if $dense_gate (void)
		st.Push("dense_gate")
	}

	// SIMD path: lPos + 15 < pInLen → load 16 bytes.
	// Depths inside this `if` (innermost outward), non-adaptive:
	//   0=SIMD if, 1=$skip_loop, 2=$skip_done.
	// Adaptive adds $dense_gate between SIMD-if and $skip_loop/$skip_done.
	b = append(b, 0x20, lPos, 0x41, 15, 0x6A, 0x20, pInLen, 0x49) // lt_u
	b = append(b, 0x04, 0x40)                                     // if (void) — SIMD path
	st.Push("simd_if")
	b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A) // pInPtr + lPos
	b = append(b, 0xFD, 0x00, 0x00, 0x00)         // v128.load align=0 offset=0
	b = append(b, 0x21, lChunk)                   // local.set lChunk
	b = emitShuftiPrefixCheck(b, cs.shuftiFirstByteSet, lChunk)
	b = append(b, 0x22, lSkipMask) // local.tee lSkipMask
	b = append(b, 0x04, 0x40)      // if mask != 0
	st.Push("mask_if")
	if adaptive {
		// No skip yet this attempt (DenseSkipFlag==0) → this probe bought
		// nothing, bump the streak. Otherwise a skip already happened this
		// attempt → SIMD paid off, reset the streak.
		b = append(b, 0x20, lDenseSkipFlag)
		b = append(b, 0x45)       // i32.eqz
		b = append(b, 0x04, 0x40) // if (void)
		b = append(b, 0x20, lDenseCounter)
		b = append(b, 0x41, 0x01)
		b = append(b, 0x6A) // i32.add
		b = append(b, 0x21, lDenseCounter)
		b = append(b, 0x05) // else
		b = append(b, 0x41, 0x00)
		b = append(b, 0x21, lDenseCounter)
		b = append(b, 0x0B) // end if
	}
	// Inside the nested mask `if`, non-adaptive: 0=mask if, 1=SIMD if,
	// 2=$skip_loop, 3=$skip_done. Adaptive: 0=mask if, 1=SIMD if,
	// 2=$dense_gate, 3=$skip_loop, 4=$skip_done.
	// Candidate found: lPos += ctz(mask); exit $skip_done.
	b = append(b, 0x20, lPos, 0x20, lSkipMask, 0x68, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, st.Depth("skip_done"))
	b = append(b, 0x0B) // end if mask != 0
	st.Pop()
	// No candidate in chunk: lPos += 16, continue $skip_loop.
	if adaptive {
		b = append(b, 0x41, 0x01)
		b = append(b, 0x21, lDenseSkipFlag) // this attempt did skip ≥16 bytes
	}
	b = append(b, 0x20, lPos, 0x41, 0x10, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, st.Depth("skip_loop"))
	b = append(b, 0x0B) // end if SIMD path
	st.Pop()

	// ── Backward tail probe ──────────────────────────────────────────────
	//
	// Fewer than 16 bytes remain, and the membership chain below is O(|union|)
	// PER BYTE — up to 64 compares, 128 under prefer-no-match — so the last
	// ≤15 positions can cost more than the whole SIMD scan that preceded them.
	// One Shufti probe at inLen-16 answers for all of them at the same ~7 ops
	// per 8 set members the main path pays, and the mask is over the same
	// first-byte set, so no bit at or above lPos proves no candidate remains.
	// See emitSetTailProbe.
	//
	// No minLeft here, unlike Aho-Corasick's otherwise identical probe: the
	// per-byte alternative is that compare chain, which the probe beats even
	// for a single leftover position.
	b = emitSetTailProbe(b, setTailProbeParams{
		lPos: lPos, pInPtr: pInPtr, pInLen: pInLen,
		lTailBase: lTailBase, lTailMask: lTailMask,
		lTailProbed: lTailProbed, lTailSkip: lTailSkip,
		survivor:       lSkipMask,
		window:         16,
		exitsPrefilter: true,
		// One deeper than the block this emitter is about to open.
		brContinue: st.Depth("skip_done") + 1,
		emitMask: func(bb []byte, base byte) []byte {
			bb = append(bb, 0x20, pInPtr, 0x20, base, 0x6A)
			bb = append(bb, 0xFD, 0x00, 0x00, 0x00) // v128.load align=0 offset=0
			bb = append(bb, 0x21, lChunk)
			return emitShuftiPrefixCheck(bb, cs.shuftiFirstByteSet, lChunk)
		},
	})

	// Scalar tail: byte-by-byte, for an input shorter than the probe's window.
	// For simplicity check membership via the
	// inline byte set (≤ 64 entries) — emit a chained i32.eq + br.
	// Non-adaptive depths: loop $skip_loop (0), block $skip_done (1).
	// Adaptive: this now lives INSIDE $dense_gate's then-branch (a sibling
	// of the SIMD if above, not a peer of $skip_loop) — depths become
	// $dense_gate (0), $skip_loop (1), $skip_done (2).
	// We need to: if input[lPos] ∈ set → br to $skip_done; else lPos++; br to $skip_loop.
	skipDoneFromTail := byte(0x01)
	skipLoopFromTail := byte(0x00)
	if adaptive {
		skipDoneFromTail = 0x02
		skipLoopFromTail = 0x01
	}
	b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A, 0x2D, 0x00, 0x00, 0x21, lTmp) // lTmp = input[lPos]
	for _, fb := range cs.shuftiFirstByteSet {
		b = append(b, 0x20, lTmp, 0x41)
		b = utils.AppendSLEB128(b, int32(fb))
		b = append(b, 0x46)                   // i32.eq
		b = append(b, 0x0D, skipDoneFromTail) // br_if → $skip_done
	}
	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos) // lPos++
	b = append(b, 0x0C, skipLoopFromTail)                   // br → $skip_loop

	if adaptive {
		// Dense-confirmed: skip both the SIMD probe and the chained
		// membership check above entirely. lPos already points at the
		// position to process — the per-bucket loop below does its own
		// first-byte compares regardless, exactly like the plain scalar
		// frontend (emitSetMatchFnFinalScalar) which never pre-filters at
		// all. Depths from the else branch: $dense_gate (0, current),
		// $skip_loop (1), $skip_done (2).
		b = append(b, 0x05) // else — tripped: leave for the plain loop
		b = append(b, 0x0C, st.Depth("tripped"))
		b = append(b, 0x0B) // end if $dense_gate
		st.Pop()
	}

	b = append(b, 0x0B) // end loop $skip_loop
	st.Pop()
	b = append(b, 0x0B) // end block $skip_done
	st.Pop()

	// Re-check bounds: prefilter may have walked to lPos >= pInLen with no hit.
	// $batch_done, not $skip_done: the prefilter's block has already closed.
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("batch_done"))
	// The prefilter also moved lPos past the drain bound checked at the top of
	// $scan, so re-check it here — that is what keeps perPositionDrain true for
	// this body (the bucket work below sees exactly one candidate position).
	b = c.emitDrainCheck(b, lPos, st.Depth("batch_done"))

	// Literal buckets only (selection requires no fallback). Shortest literal
	// first for the same ordering reason as the scalar path, and with the
	// position's first byte loaded once for the whole chain.
	b = c.emitLiteralBucketsHoisted(b, lPos, lFirstByte)

	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos) // lPos++
	b = append(b, 0x0C, st.Depth("scan"))
	b = append(b, 0x0B) // end loop $scan
	st.Pop()
	if adaptive {
		b = append(b, 0x0B) // end block $tripped
		st.Pop()
		// The plain loop: exactly what the tripped arm did per position —
		// no prefilter, every position goes to the buckets, which do their
		// own first-byte compares (the scalar frontend's loop).
		b = append(b, 0x03, 0x40) // loop $plain
		st.Push("plain")
		b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("batch_done")) // lPos >= pInLen
		b = c.emitDrainCheck(b, lPos, st.Depth("batch_done"))
		b = c.emitLiteralBucketsHoisted(b, lPos, lFirstByte)
		b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos) // lPos++
		b = append(b, 0x0C, st.Depth("plain"))
		b = append(b, 0x0B) // end loop $plain
		st.Pop()
	}
	b = append(b, 0x0B) // end block $batch_done
	st.Pop()
	if st.Open() != 0 {
		panic("compile: emitSetMatchFnFinalShufti left blocks open")
	}

	b = c.emitGateWriteback(b, lPos)
	b = c.emitEpilogue(b)
	b = append(b, 0x0B)

	funcBody := utils.AppendULEB128(nil, uint32(len(b)))
	funcBody = append(funcBody, b...)
	return funcBody
}

// emitSetMatchFnFinalAC emits the set match function body using an Aho-Corasick
// automaton for literal scanning. Replaces the O(n*m) scalar path with O(m) AC.
func emitSetMatchFnFinalAC(cs *compiledSet, suffixFnBase, prefixFnBaseIdx, tableMemIdx int, mode setCapKind, probeFnBase int) []byte {
	acL := cs.acL

	// usePrefilter: apply SIMD first-byte prefilter when at root state and no fallback buckets.
	usePrefilter := !hasSetFallbackBuckets(cs) && len(cs.acFirstByteSet) > 0

	maxLitLen := 0
	for _, l := range cs.litLens {
		if l > maxLitLen {
			maxLitLen = l
		}
	}
	c := newSetFindCtx(cs, suffixFnBase, prefixFnBaseIdx, maxLitLen-1, mode, probeFnBase)
	lPos := c.lPos
	pInPtr, pInLen := c.pInPtr, c.pInLen
	// Locals come from the allocator, in declaration order. The five
	// setFindCtx allocates first are reserved, not re-allocated.
	//
	// The prefilter's locals are ALLOCATED only when the prefilter is emitted,
	// which is what the previous form spelled as two index maps and two
	// hand-written declaration vectors that had to agree with them — the shape
	// most likely to drift.
	a := c.locals // the shared five are already allocated

	lACState := a.I32()
	lMatchPos := a.I32()
	lOutIdx := a.I32()
	lACOutEnd := a.I32()
	lLitID := a.I32()

	// Prefilter locals: the skip mask, the backward tail probe's four, and a
	// v128 chunk.
	var lSkipMask, lTailBase, lTailMask, lTailProbed, lTailSkip, lChunk, lChunk2, lCol1 byte
	if usePrefilter {
		lSkipMask = a.I32()
		lTailBase = a.I32()
		lTailMask = a.I32()
		lTailProbed = a.I32()
		lTailSkip = a.I32()
		lChunk = a.V128()
		if cs.acProbe != nil {
			lCol1 = a.I32()
			lChunk2 = a.V128()
		}
	}
	var lVerified byte
	useVerify := usePrefilter && cs.acVerify != nil
	if useVerify {
		lVerified = a.I32()
	}
	// probeOff2 is how many bytes past a chunk's last lane the two-column
	// probe reads: its second column. 0 for the one-column probe.
	probeOff2 := int32(0)
	if usePrefilter && cs.acProbe != nil {
		probeOff2 = int32(cs.acProbe.Off2)
	}

	c.lMinStart = a.I32()
	c.lBase = a.I32()
	c.lStart = a.I32()
	c.lAcc = a.I64()

	var b []byte
	b = a.EmitDecls(b)

	// Init
	b = c.emitFindPrologue(b, lPos)
	b = append(b, 0x41, 0x00, 0x21, lACState)

	// Branch depths come from st, not from counted literals — see
	// compile/blockstack.go. A wrong depth here is a well-typed module that
	// branches to the wrong enclosing block, which no validator rejects.
	st := &blockStack{}
	b = append(b, 0x02, 0x40) // block $batch_done
	st.Push("batch_done")
	b = append(b, 0x03, 0x40) // loop $scan
	st.Push("scan")

	// Exit conditions
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4B, 0x0D, st.Depth("batch_done")) // lPos > pInLen
	b = c.emitDrainCheck(b, lPos, 0x01)

	// Fallback buckets at every position — the union pass's job under phase1Only.
	if !cs.phase1Only {
		b = c.emitFallbackBuckets(b, lPos)
	}

	// AC transition: only when lPos < pInLen (there is a byte to consume)
	b = append(b, 0x02, 0x40) // block $end_ac_pos
	st.Push("end_ac_pos")
	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("end_ac_pos")) // lPos >= pInLen

	// SIMD first-byte prefilter: when at root state, fast-skip to next candidate position.
	// Only emitted when there are no fallback buckets (those require visiting every position).
	// Block structure (depths from inside loop $skip_loop):
	//   block $skip_done (1), loop $skip_loop (0)
	//   Inside if(SIMD): depths are 0=if, 1=loop, 2=$skip_done
	//   Inside if(mask): depths are 0=if, 1=outer_if, 2=loop, 3=$skip_done
	if usePrefilter {
		b = append(b, 0x20, lACState, 0x45, 0x04, 0x40) // if lACState == 0 (eqz; if)
		st.Push("ac_state_zero")

		b = append(b, 0x02, 0x40) // block $skip_done
		st.Push("skip_done")
		b = append(b, 0x03, 0x40) // loop $skip_loop
		st.Push("skip_loop")

		// Exhaustion check: if lPos >= pInLen → br 1 → exit $skip_done
		b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("skip_done"))

		// emitCandMask loads the 16-byte chunk at posLocal and leaves the
		// candidate bitmask — the positions whose byte can begin some literal —
		// on the stack. A closure because the backward tail probe below runs
		// exactly this at a different position.
		// loadAt loads the 16-byte chunk at posLocal+off into dst.
		loadAt := func(b []byte, posLocal byte, off int, dst byte) []byte {
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A)
			if off > 0 {
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(off))
				b = append(b, 0x6A)
			}
			b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
			return append(b, 0x21, dst)
		}
		emitCandMask := func(b []byte, posLocal byte) []byte {
			if pp := cs.acProbe; pp != nil {
				// Two-column probe: each column's membership mask, AND-ed.
				// The second column is loaded and tested only when the first
				// has a hit in the chunk. This mask-on-the-stack form serves
				// the tail probe, once per call; the SIMD path below tests
				// the same two columns with its own branch structure, and
				// TestACProbeTailAndChunkMasksAgree pins that they agree.
				b = loadAt(b, posLocal, pp.Off1, lChunk)
				b = emitACColumnMask(b, pp.Bytes1, lChunk)
				b = append(b, 0x22, lCol1) // local.tee lCol1
				b = append(b, 0x04, 0x7F)  // if (result i32)
				b = loadAt(b, posLocal, pp.Off2, lChunk2)
				b = emitACColumnMask(b, pp.Bytes2, lChunk2)
				b = append(b, 0x20, lCol1, 0x71) // i32.and
				b = append(b, 0x05, 0x41, 0x00)  // else: i32.const 0
				return append(b, 0x0B)           // end if
			}
			// Load 16-byte chunk from memory[0] (input)
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A)
			b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load align=0 offset=0

			// Candidate bitmask for this chunk, by one of two strategies.
			//
			// The compare chain below costs 4 SIMD ops PER DISTINCT FIRST BYTE
			// per chunk, so it scales linearly in the size of the first-byte set:
			// 36 distinct first bytes means ~144 ops to probe 16 input bytes,
			// which is what made AC 7-10M fuel on the "diverse" shape against
			// 0.4M on a shared-prefix one. Shufti answers
			// the same membership question in ~7 ops per 8 bytes of the SET —
			// ~35 ops for those same 36 first bytes — because the set lives in
			// nibble tables rather than in the instruction stream.
			//
			// Below the crossover the chain still wins: at 1-3 bytes it is 4-12
			// ops against Shufti's ~7 plus its constant setup, and the chain
			// needs no table constants. The cutoff mirrors aho-corasick's, which
			// uses memchr/memchr2/memchr3 for 1-3 bytes and a different structure
			// above (util/prefilter.rs). Sets at or below 3 first bytes therefore
			// emit byte-identical code to before this split existed.
			if len(cs.acFirstByteSet) > 3 {
				b = append(b, 0x21, lChunk) // local.set lChunk
				b = emitShuftiPrefixCheck(b, cs.acFirstByteSet, lChunk)
			} else {
				// local.SET, not tee: the chunk is re-read from the local by
				// every compare below, so a tee's copy is dead. It survived
				// because the only call site ended in an unconditional br,
				// which puts validation into its polymorphic state and lets a
				// leftover value through; the tail probe below has no such
				// cover, and a dead v128 on the stack is a validation error
				// there rather than a wasted slot.
				b = append(b, 0x21, lChunk) // local.set lChunk
				// Compute bitmask: OR of bitmask(eq(chunk, splat(fb))) for each first byte.
				b = append(b, 0x41, 0x00) // accumulator = 0
				for _, fb := range cs.acFirstByteSet {
					b = append(b, 0x20, lChunk)
					b = append(b, 0x41)
					b = utils.AppendSLEB128(b, int32(fb))
					b = append(b, 0xFD, 0x0F) // i8x16.splat
					b = append(b, 0xFD, 0x23) // i8x16.eq
					b = append(b, 0xFD, 0x64) // i8x16.bitmask
					b = append(b, 0x72)       // i32.or
				}
			}
			return b
		}

		// SIMD path: if lPos + 15 (+ the probe's second column) < pInLen
		b = append(b, 0x20, lPos, 0x41)
		b = utils.AppendSLEB128(b, 15+probeOff2)
		b = append(b, 0x6A, 0x20, pInLen, 0x49) // lt_u
		b = append(b, 0x04, 0x40)               // if (void) — SIMD path
		st.Push("simd_if")

		if pp := cs.acProbe; pp != nil {
			// The first column's mask is tested ONCE; only a chunk with a
			// first-column hit loads and tests the second. Chaining the two
			// tests into one mask cost text where the literals' lead byte is
			// rare 3.5% over the first-byte probe; tested this way it costs
			// 6.9% less (67,601 against 72,583 fuel over 40 KB of English
			// for Russian keywords).
			b = loadAt(b, lPos, pp.Off1, lChunk)
			b = emitACColumnMask(b, pp.Bytes1, lChunk)
			b = append(b, 0x22, lSkipMask) // local.tee lSkipMask
			b = append(b, 0x04, 0x40)      // if (void) — first column hit
			st.Push("col1_if")
			b = loadAt(b, lPos, pp.Off2, lChunk2)
			b = emitACColumnMask(b, pp.Bytes2, lChunk2)
			b = append(b, 0x20, lSkipMask, 0x71, 0x22, lSkipMask) // i32.and; local.tee
			b = append(b, 0x04, 0x40)                             // if (void) — mask non-zero
			st.Push("mask_if")
			b = append(b, 0x20, lPos, 0x20, lSkipMask, 0x68, 0x6A, 0x21, lPos) // lPos += ctz(mask)
			b = append(b, 0x0C, st.Depth("skip_done"))
			b = append(b, 0x0B) // end if mask
			st.Pop()
			b = append(b, 0x0B) // end if first column
			st.Pop()
		} else {
			b = emitCandMask(b, lPos)
			b = append(b, 0x22, lSkipMask) // local.tee lSkipMask

			// if mask != 0: candidate found at lPos + ctz(mask)
			b = append(b, 0x04, 0x40) // if (void) — mask non-zero
			st.Push("mask_if")
			b = append(b, 0x20, lPos, 0x20, lSkipMask, 0x68, 0x6A, 0x21, lPos) // lPos += ctz(mask)
			b = append(b, 0x0C, st.Depth("skip_done"))
			b = append(b, 0x0B) // end if mask
			st.Pop()
		}

		// No candidate: advance 16 and restart
		b = append(b, 0x20, lPos, 0x41, 0x10, 0x6A, 0x21, lPos) // lPos += 16
		b = append(b, 0x0C, st.Depth("skip_loop"))
		b = append(b, 0x0B) // end if (SIMD path)
		st.Pop()

		// ── Backward tail probe ──────────────────────────────────────────
		//
		// Fewer than 16 bytes remain, and the per-byte tail below costs a
		// table load, an address computation and a branch at every one of
		// them — ~21 fuel per byte, so up to ~315 per call whatever the input
		// length. One probe at inLen-16 answers for all of them: the mask is
		// over FIRST bytes, every literal begins with one, so no bit at or
		// above lPos proves no candidate remains. See emitSetTailProbe.
		//
		// This is the only frontend that sets minLeft. Its per-byte tail is a
		// table load and a branch — about what the probe itself costs — so at
		// one leftover position the probe is a pure loss (+22% measured on a
		// 17-byte call). Shufti's per-byte tail is a compare chain over the
		// whole first-byte union, which the probe beats even at one position.
		b = emitSetTailProbe(b, setTailProbeParams{
			lPos: lPos, pInPtr: pInPtr, pInLen: pInLen,
			lTailBase: lTailBase, lTailMask: lTailMask,
			lTailProbed: lTailProbed, lTailSkip: lTailSkip,
			survivor:       lSkipMask,
			window:         16 + probeOff2,
			wideShift:      probeOff2 > 0,
			minLeft:        acTailProbeMinLeft,
			exitsPrefilter: true,
			// One deeper than the block this emitter is about to open.
			brContinue: st.Depth("skip_done") + 1,
			emitMask:   emitCandMask,
		})

		// Per-byte tail, for an input shorter than the probe's window:
		// check firstByteFlags[input[lPos]]
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, cs.acFirstByteFlagsOff)              // firstByteFlags base
		b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A, 0x2D, 0x00, 0x00) // + input[lPos]
		b = append(b, 0x6A)                                             // add → flags address
		b = appendTableLoad8u(b, tableMemIdx)                           // load flag byte
		b = append(b, 0x04, 0x40)                                       // if (void) non-zero
		st.Push("scalar_if")
		b = append(b, 0x0C, st.Depth("skip_done")) // candidate at lPos
		b = append(b, 0x0B)                        // end if
		st.Pop()

		b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos) // lPos++
		b = append(b, 0x0C, st.Depth("skip_loop"))
		b = append(b, 0x0B) // end loop $skip_loop
		st.Pop()
		b = append(b, 0x0B) // end block $skip_done
		st.Pop()

		if useVerify {
			b = emitACVerify(b, cs, st, lPos, pInPtr, pInLen, lACState, lVerified)
		}

		b = append(b, 0x0B) // end if lACState == 0
		st.Pop()

		// Re-check bounds: prefilter may have exhausted input (lPos = pInLen)
		b = append(b, 0x20, lPos, 0x20, pInLen, 0x4F, 0x0D, st.Depth("end_ac_pos")) // ge_u
	}

	// lACState = goto_table[lACState * stride*2 + col(input[lPos]) * 2] as u16,
	// where col is the byte itself, or its equivalence class when the table is
	// byte-class compressed (one extra table load per input byte).
	if useVerify {
		// A verified literal has already set lACState and lPos to what this
		// transition would reach at its last byte: skip it, once.
		b = append(b, 0x20, lVerified, 0x04, 0x40) // if lVerified
		b = append(b, 0x41, 0x00, 0x21, lVerified)
		b = append(b, 0x05) // else
		st.Push("verified_if")
	}
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, acL.gotoOff)
	b = append(b, 0x20, lACState, 0x41, byte(acL.strideShift), 0x74, 0x6A) // + lACState * stride*2
	if acL.compressed {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, acL.classMapOff)
		b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A) // pInPtr + lPos
		b = append(b, 0x2D, 0x00, 0x00)               // i32.load8_u (input byte, memory 0)
		b = append(b, 0x6A)                           // classMapOff + byte
		b = appendTableLoad8u(b, tableMemIdx)         // classMap[byte]
	} else {
		b = append(b, 0x20, pInPtr, 0x20, lPos, 0x6A) // pInPtr + lPos
		b = append(b, 0x2D, 0x00, 0x00)               // i32.load8_u 0 0 (input byte, memory 0)
	}
	b = append(b, 0x41, 0x01, 0x74, 0x6A) // * 2; add
	b = appendTableLoad16u(b, tableMemIdx)
	b = append(b, 0x21, lACState)
	if useVerify {
		b = append(b, 0x0B) // end if lVerified
		st.Pop()
	}

	// Does this node report anything? ONE unsigned compare against a
	// constant, and the two u16 loads below happen only when it does.
	//
	// buildACLayoutMode renumbers nodes so the root is 0 and every
	// output-bearing node lands in [1, outLimit] (acLayout.outLimit), which
	// makes the test `(state - 1) u< outLimit` — the root's 0 underflows to
	// 0xFFFFFFFF and fails it, as it must. Before this the walk paid two
	// table loads per INPUT BYTE for a list that is empty at almost every
	// position.
	//
	// Emitted as a br_if out of $end_ac_pos rather than an `if` block so no
	// branch depth inside the output machinery moves.
	b = append(b, 0x20, lACState, 0x41, 0x01, 0x6B) // state - 1
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(acL.outLimit))
	b = append(b, 0x4F)                         // i32.ge_u
	b = append(b, 0x0D, st.Depth("end_ac_pos")) // br_if → $end_ac_pos

	// lOutIdx = nodeOut[lACState]
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, acL.nodeOutOff)
	b = append(b, 0x20, lACState, 0x41, 0x01, 0x74, 0x6A)
	b = appendTableLoad16u(b, tableMemIdx)
	b = append(b, 0x21, lOutIdx)

	// lACOutEnd = nodeOut[lACState + 1]
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, acL.nodeOutOff+2)
	b = append(b, 0x20, lACState, 0x41, 0x01, 0x74, 0x6A)
	b = appendTableLoad16u(b, tableMemIdx)
	b = append(b, 0x21, lACOutEnd)

	// Inner output loop: while lOutIdx < lACOutEnd
	b = append(b, 0x02, 0x40) // block $no_output
	st.Push("no_output")
	b = append(b, 0x03, 0x40) // loop $outputs
	st.Push("outputs")
	b = append(b, 0x20, lOutIdx, 0x20, lACOutEnd, 0x4F, 0x0D, st.Depth("no_output")) // ge_u

	// lLitID = output[lOutIdx]; lOutIdx++
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, acL.outputOff)
	b = append(b, 0x20, lOutIdx, 0x41, 0x01, 0x74, 0x6A)
	b = appendTableLoad16u(b, tableMemIdx)
	b = append(b, 0x21, lLitID)
	b = append(b, 0x20, lOutIdx, 0x41, 0x01, 0x6A, 0x21, lOutIdx)

	// Dispatch on lLitID via br_table: O(1) jump instead of an O(K) linear
	// if-chain. Structure (case 0 outermost, case K-1 innermost):
	//   block $end
	//     block $default
	//       block $case0
	//         …
	//           block $caseK-1
	//             local.get lLitID
	//             br_table K-1 K-2 … 1 0 K   ;; default → K = $default
	//           end $caseK-1
	//           ;; case K-1 handler ; br $end
	//         …
	//         end $case0
	//         ;; case 0 handler ; br $end
	//       end $default
	//     end $end
	K := len(cs.litToBuckets)
	if K > 0 {
		// Tracked on st even though the br_table below computes its own depths
		// from K: a stack that is silently short while these are open would
		// hand a wrong answer to any Depth() added inside them later.
		b = append(b, 0x02, 0x40) // block $end
		st.Push("brtable_end")
		b = append(b, 0x02, 0x40) // block $default
		st.Push("brtable_default")
		for i := 0; i < K; i++ { // K nested case blocks
			b = append(b, 0x02, 0x40)
			st.Push(fmt.Sprintf("brtable_case%d", i))
		}
		b = append(b, 0x20, lLitID)           // local.get lLitID
		b = append(b, 0x0E)                   // br_table
		b = utils.AppendULEB128(b, uint32(K)) // count
		for i := 0; i < K; i++ {
			b = utils.AppendULEB128(b, uint32(K-1-i))
		}
		b = utils.AppendULEB128(b, uint32(K)) // default depth → $default
		for i := K - 1; i >= 0; i-- {
			b = append(b, 0x0B) // end $case_i
			st.Pop()
			buckets := cs.litToBuckets[i]
			if len(buckets) > 0 {
				litLen := cs.litLens[i]
				// lMatchPos = lPos - (litLen - 1)
				if litLen <= 1 {
					b = append(b, 0x20, lPos, 0x21, lMatchPos)
				} else {
					b = append(b, 0x20, lPos, 0x41)
					b = utils.AppendSLEB128(b, int32(litLen-1))
					b = append(b, 0x6B, 0x21, lMatchPos)
				}
				for _, bucketIdx := range buckets {
					b = c.emitBucketAt(b, bucketIdx, litLen, lMatchPos)
				}
			}
			b = append(b, 0x0C) // br depth (i+1) → $end
			b = utils.AppendULEB128(b, uint32(i+1))
		}
		b = append(b, 0x0B) // end $default
		st.Pop()
		b = append(b, 0x0B) // end $end
		st.Pop()
	}

	b = append(b, 0x0C, st.Depth("outputs"))
	b = append(b, 0x0B) // end loop $outputs
	st.Pop()
	b = append(b, 0x0B) // end block $no_output
	st.Pop()
	b = append(b, 0x0B) // end block $end_ac_pos
	st.Pop()

	// lPos++; restart loop
	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, st.Depth("scan"))
	b = append(b, 0x0B) // end loop $scan
	st.Pop()
	b = append(b, 0x0B) // end block $batch_done
	st.Pop()
	if st.Open() != 0 {
		panic("compile: emitSetMatchFnFinalAC left blocks open")
	}
	b = c.emitGateWriteback(b, lPos)
	b = c.emitEpilogue(b)
	b = append(b, 0x0B)

	funcBody := utils.AppendULEB128(nil, uint32(len(b)))
	funcBody = append(funcBody, b...)
	return funcBody
}

// emitExtractLane extracts the byte at lane lLaneOff (a RUNTIME value, 0-15)
// from v128 local lCands into lLaneBit.
//
// One swizzle, not a 16-way br_table. i8x16.swizzle indexes a vector by
// another vector's bytes, so splatting the lane number and swizzling puts the
// wanted byte in every lane — after which lane 0 is a static extract. The
// br_table form this replaces was 16 nested blocks and 16 handlers, entered
// once per candidate lane (twice under TwoGroups).
//
// Operand order for i8x16.swizzle is DATA then INDICES: the byte at index
// indices[i] of `data` lands in lane i.
func emitExtractLane(b []byte, lCands, lLaneOff, lLaneBit byte) []byte {
	b = append(b, 0x20, lCands)     // v128 data
	b = append(b, 0x20, lLaneOff)   // i32 lane number
	b = append(b, 0xFD, 0x0F)       // i8x16.splat  -> indices
	b = append(b, 0xFD, 0x0E)       // i8x16.swizzle
	b = append(b, 0xFD, 0x16, 0x00) // i8x16.extract_lane_u 0
	b = append(b, 0x21, lLaneBit)
	return b
}

// emitSetMatchFnFinalPackedPair emits the set match body using a two-column
// byte-equality SIMD prefilter.
//
// Per 16-byte chunk it loads the two probe columns, tests each against the
// distinct bytes that column can hold, ANDs the two results and extracts a
// lane mask — against Teddy's four chunk loads and four nibble-table swizzle
// pairs for the same 16 positions. The pair pins only two bytes, so every
// candidate is verified against EVERY literal from offset 0 before any bucket
// runs; correctness therefore does not depend on the pair being selective,
// only its speed does.
//
// Like the Teddy body, this serves `find` AND the scan trio through
// setFindCtx.mode, and is only used when there are no fallback buckets.
func emitSetMatchFnFinalPackedPair(cs *compiledSet, suffixFnBase, prefixFnBaseIdx int, mode setCapKind, probeFnBase int) []byte {
	pp := cs.packedPair
	c := newSetFindCtx(cs, suffixFnBase, prefixFnBaseIdx, 0, mode, probeFnBase)
	lPos := c.lPos
	pInPtr, pInLen := c.pInPtr, c.pInLen
	// Locals come from the allocator, in declaration order. The five
	// setFindCtx allocates first are reserved, not re-allocated: they are
	// already named by c.lPos and friends.
	a := c.locals // the shared five are already allocated

	lLaneMask := a.I32()
	lMatchPos := a.I32()
	lLaneOff := a.I32()
	// The backward tail probe's four locals; see the probe below. lTailProbed
	// is what keeps the probe once-per-call, since the tail block is re-entered
	// once per surviving candidate. lTailSkip is the hoisted "this input is
	// shorter than one probe window" verdict — a local rather than the compare
	// itself because the tail block is entered once per remaining POSITION, and
	// an input with no window enters it at every one of them: as a compare
	// against inLen it measured +3.7% on a 16-byte call, half of what the probe
	// saves at 100.
	lTailBase := a.I32()
	lTailMask := a.I32()
	lTailProbed := a.I32()
	lTailSkip := a.I32()

	// Blocks of 16 bytes handled per loop iteration. The probe
	// work scales linearly with this, but the per-iteration scaffolding —
	// bounds guard, drain check, position bump, loop branch — does not, so
	// widening amortises it. Two blocks fill a 32-bit lane mask exactly,
	// which is why 2 is the measured optimum and 4 would need a second mask.
	blocks := packedPairChunks

	// v128 locals: two input chunks per block, then one hoisted splat per
	// probe byte. Hoisting matters: the splats are loop-invariant and would
	// otherwise cost an i32.const + i8x16.splat per chunk per byte.
	lChunk1 := make([]byte, blocks)
	lChunk2 := make([]byte, blocks)
	for i := 0; i < blocks; i++ {
		lChunk1[i], lChunk2[i] = a.V128(), a.V128()
	}
	splat1 := make([]byte, len(pp.Bytes1))
	splat2 := make([]byte, len(pp.Bytes2))
	for i := range splat1 {
		splat1[i] = a.V128()
	}
	for i := range splat2 {
		splat2[i] = a.V128()
	}

	// First-position locals sit after the v128 group so the v128 indices
	// above stay stable.
	c.lMinStart = a.I32()
	c.lBase = a.I32()
	c.lStart = a.I32()
	c.lAcc = a.I64()

	var b []byte
	// 12 i32, the v128 group, 3 i32, then the scan_all i64 accumulator — all of
	// it derived from the allocation above rather than restated here.
	b = a.EmitDecls(b)

	// Hoist the probe-byte splats.
	emitSplat := func(b []byte, val, dst byte) []byte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(int8(val)))
		b = append(b, 0xFD, 0x0F) // i8x16.splat
		return append(b, 0x21, dst)
	}
	for i, v := range pp.Bytes1 {
		b = emitSplat(b, v, splat1[i])
	}
	for i, v := range pp.Bytes2 {
		b = emitSplat(b, v, splat2[i])
	}

	b = c.emitFindPrologue(b, lPos)

	b = append(b, 0x02, 0x40) // block $batch_done
	b = append(b, 0x03, 0x40) // loop $scan

	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4B, 0x0D, 0x01) // lPos > pInLen → done
	b = c.emitDrainCheck(b, lPos, 0x01)

	// SIMD guard, identical in shape and reasoning to the Teddy body's: the
	// last lane of the widest block is a literal occupying
	// [lPos+span-1, lPos+span-1+MinLen), and all of it must be inside the
	// input. This also covers every chunk load, whose furthest byte is
	// lPos+span-1+Off2 <= lPos+span-2+MinLen. See the comment on Teddy's
	// simdGuard — the off-by-one there was a real out-of-bounds read that
	// produced a phantom match on a NUL literal.
	span := 16 * blocks
	simdGuard := int32(pp.MinLen + span - 1)

	b = append(b, 0x02, 0x40) // block $not_simd
	b = append(b, 0x20, lPos, 0x41)
	b = utils.AppendSLEB128(b, simdGuard)
	b = append(b, 0x6A, 0x20, pInLen, 0x4B, 0x0D, 0x00) // lPos+guard > pInLen → $not_simd

	// emitLaneMask emits the probe-column loads and the per-block equality
	// masks for the span positions starting at posLocal, leaving the combined
	// candidate bitmask in lLaneMask.
	//
	// A closure because the backward tail probe below runs exactly this at a
	// different position; a second hand-written copy is how the two would drift.
	emitLaneMask := func(b []byte, posLocal byte, nblocks int) []byte {
		// Load the two probe columns for each block.
		emitChunkLoad := func(b []byte, off int, dst byte) []byte {
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A)
			if off > 0 {
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(off))
				b = append(b, 0x6A)
			}
			b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load align=0 offset=0
			return append(b, 0x21, dst)
		}
		// column mask = OR over the column's bytes of i8x16.eq(chunk, splat(b)).
		emitColumnMask := func(b []byte, chunk byte, splats []byte) []byte {
			for i, s := range splats {
				b = append(b, 0x20, chunk, 0x20, s, 0xFD, 0x23) // i8x16.eq
				if i > 0 {
					b = append(b, 0xFD, 0x50) // v128.or
				}
			}
			return b
		}
		for blk := 0; blk < nblocks; blk++ {
			b = emitChunkLoad(b, pp.Off1+16*blk, lChunk1[blk])
			b = emitChunkLoad(b, pp.Off2+16*blk, lChunk2[blk])
		}
		// Fold each block's 16-bit bitmask into one lane mask, block k occupying
		// bits [16k, 16k+16). ctz over the combined mask then yields the position
		// offset from posLocal directly, exactly as in the single-block case.
		for blk := 0; blk < nblocks; blk++ {
			b = emitColumnMask(b, lChunk1[blk], splat1)
			b = emitColumnMask(b, lChunk2[blk], splat2)
			b = append(b, 0xFD, 0x4E) // v128.and — both columns must hit
			// i8x16.eq lanes are 0xFF/0x00, so the bitmask (which reads each
			// lane's high bit) needs no separate compare-against-zero step.
			b = append(b, 0xFD, 0x64) // i8x16.bitmask
			if blk > 0 {
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(16*blk))
				b = append(b, 0x74, 0x72) // i32.shl; i32.or
			}
		}
		b = append(b, 0x21, lLaneMask)
		return b
	}

	b = emitLaneMask(b, lPos, blocks)

	// Process candidate lanes.
	b = append(b, 0x02, 0x40)                                                                // block $lanes_done
	b = append(b, 0x03, 0x40)                                                                // loop $lanes
	b = append(b, 0x20, lLaneMask, 0x45, 0x0D, 0x01)                                         // mask == 0 → done
	b = append(b, 0x20, lLaneMask, 0x68, 0x21, lLaneOff)                                     // ctz
	b = append(b, 0x20, lLaneMask, 0x20, lLaneMask, 0x41, 0x01, 0x6B, 0x71, 0x21, lLaneMask) // clear low bit
	b = append(b, 0x20, lPos, 0x20, lLaneOff, 0x6A, 0x21, lMatchPos)                         // lMatchPos = lPos + lLaneOff

	// Verify every literal at lMatchPos, from offset 0.
	//
	// Never stop at the first hit: several literals can genuinely match the
	// same position and each owns buckets that must run. This is the rule
	// bucketed Teddy applies for the same reason (see the comment in
	// emitSetMatchFnFinalTeddy's lane dispatch), and unlike aho-corasick's
	// verify_bucket we have no leftmost-first contract letting us return early.
	for _, bi := range litOrderFor(cs) {
		bkt := cs.buckets[bi]
		lit := []byte(bkt.literal)
		litLen := len(lit)
		b = append(b, 0x02, 0x40) // block $lit_no
		// Fit check: lMatchPos + litLen > pInLen → skip this literal.
		b = append(b, 0x20, lMatchPos, 0x41)
		b = utils.AppendSLEB128(b, int32(litLen))
		b = append(b, 0x6A, 0x20, pInLen, 0x4B, 0x0D, 0x00)
		for li, lb := range lit {
			// A probe column may be skipped ONLY when its candidate set holds
			// a single byte.
			//
			// The lane mask is an OR over every literal's probe bytes, so a
			// set lane means "SOME literal's probe bytes matched here", not
			// this one's. Skipping the column unconditionally therefore treats
			// another literal's hit as proof of this literal's — and when a
			// literal's bytes lie entirely inside the two probe columns,
			// nothing is verified at all and every candidate lane fires.
			// `01` + `00` over a run of '0' reported `01` at every SIMD-served
			// start: column 1's set is {'0','1'}, so "00" lit the lane and
			// "01" verified zero bytes.
			//
			// With a one-byte set the union IS this literal's byte, so the
			// original reasoning holds and the skip is kept — which is the
			// common case that made this pay.
			if li == pp.Off1 && len(pp.Bytes1) == 1 {
				continue
			}
			if li == pp.Off2 && len(pp.Bytes2) == 1 {
				continue
			}
			b = append(b, 0x20, pInPtr, 0x20, lMatchPos, 0x6A)
			b = append(b, 0x2D, 0x00)
			b = utils.AppendULEB128(b, uint32(li))
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, int32(lb))
			b = append(b, 0x47, 0x0D, 0x00) // i32.ne → skip
		}
		b = c.emitBucketAt(b, bi, litLen, lMatchPos)
		b = append(b, 0x0B) // end $lit_no
	}

	b = append(b, 0x0C, 0x00) // br 0 → restart $lanes
	b = append(b, 0x0B)       // end loop $lanes
	b = append(b, 0x0B)       // end block $lanes_done

	b = append(b, 0x20, lPos, 0x41)
	b = utils.AppendSLEB128(b, int32(span))
	b = append(b, 0x6A, 0x21, lPos) // lPos += span
	b = append(b, 0x0C, 0x01)       // br 1 → restart $scan
	b = append(b, 0x0B)             // end block $not_simd

	// ── Backward tail probe ──────────────────────────────────────────────
	//
	// Same mechanism, and the same reason, as the other three frontends': the
	// guard above abandons SIMD with up to simdGuard-1 positions left, and the
	// chain below then runs a fit test plus a compare chain per bucket at every
	// one of them. That is flat per-call cost, so it is the WHOLE of a short
	// call and noise on a long one. See emitSetTailProbe.
	//
	// The probe uses ONE block, not the scan loop's `blocks`. Nothing about the
	// tail needs the wider stride — the mask only has to cover the positions
	// that can still host a literal — and the window costs what it covers: a
	// two-block probe needs MinLen+31 bytes of input to exist at all, so a set
	// with a 5-byte literal got no probe below 36 bytes and paid the entry
	// check at every length under it (+7.4 to +14.6% measured, 4 B through
	// 32 B). One block needs MinLen+15, which puts the crossover beside Teddy's
	// — and is also why this is the one frontend needing wideShift, since its
	// scan guard and its probe window no longer agree.
	//
	// base = inLen - (MinLen+15) is the last position a one-block lap could
	// start at, so every load here is a load such a lap would issue. base+16 =
	// inLen-MinLen+1, so a position past the mask's last lane has fewer than
	// MinLen bytes left and can host no literal.
	b = emitSetTailProbe(b, setTailProbeParams{
		lPos: lPos, pInPtr: pInPtr, pInLen: pInLen,
		lTailBase: lTailBase, lTailMask: lTailMask,
		lTailProbed: lTailProbed, lTailSkip: lTailSkip,
		survivor:   c.lTmp,
		window:     int32(pp.MinLen + 15),
		wideShift:  true,
		brContinue: 1, // $scan, one out from the probe's own block
		emitMask: func(bb []byte, base byte) []byte {
			bb = emitLaneMask(bb, base, 1)
			return append(bb, 0x20, lLaneMask)
		},
	})

	// Per-position literal chain: every position of an input too short for the
	// probe's window, and the probe's surviving candidates.
	// The same chain the scalar and Shufti bodies run —
	// verified opcode-identical (same litOrderFor order, same fit test, same
	// compare chain, same emitBucketAt) before being folded into the one
	// emitter.
	b = c.emitLiteralBuckets(b, lPos)

	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos) // lPos += 1
	b = append(b, 0x0C, 0x00)                               // br 0 → restart $scan
	b = append(b, 0x0B)                                     // end loop $scan
	b = append(b, 0x0B)                                     // end block $batch_done
	b = c.emitGateWriteback(b, lPos)
	b = c.emitEpilogue(b)
	b = append(b, 0x0B)

	funcBody := utils.AppendULEB128(nil, uint32(len(b)))
	funcBody = append(funcBody, b...)
	return funcBody
}

// emitSetMatchFnFinalTeddy emits the set match function body using SIMD Teddy
// for literal scanning. Supports up to 16 literals (two groups of 8) and partial
// probing for literals longer than 4 bytes (first 4 bytes probed; remainder verified
// in the dispatch). Only used when there are no fallback buckets.
func emitSetMatchFnFinalTeddy(cs *compiledSet, suffixFnBase, prefixFnBaseIdx, tableMemIdx int, mode setCapKind, probeFnBase int) []byte {
	tt := cs.teddyTabs
	c := newSetFindCtx(cs, suffixFnBase, prefixFnBaseIdx, 0, mode, probeFnBase)
	lPos := c.lPos
	pInPtr, pInLen := c.pInPtr, c.pInLen
	// Locals come from the allocator, in declaration order, so no index in this
	// body is written twice. The five setFindCtx allocates first are
	// reserved rather than re-allocated: they are already named by c.lPos and
	// friends, and reserving keeps this body's numbering identical to theirs.
	a := c.locals // the shared five are already allocated

	lLaneMask := a.I32()
	lMatchPos := a.I32()
	lLaneBit := a.I32()  // Group A lane bit
	lLaneOff := a.I32()  //nolint:wastedassign // read by emitExtractLane
	lLaneBitB := a.I32() // Group B lane bit (only used when TwoGroups)
	// The backward tail probe's four locals. lTailProbed is what makes the
	// probe once-per-call: the tail block below is re-entered once per
	// surviving candidate, and re-probing there would pay for the chunk loads
	// and nibble tables again at every one of them. WASM zero-initialises
	// locals per call, so no reset is emitted. lTailSkip is the hoisted
	// "shorter than one probe window" verdict; see the packed-pair body, where
	// leaving it as a per-position compare measured +3.7% on a 16-byte call.
	lTailBase := a.I32()
	lTailMask := a.I32()
	lTailProbed := a.I32()
	lTailSkip := a.I32()

	// v128 locals. Which ones exist depends on the fingerprint width and on
	// whether the tables are bucketed into two groups, and the allocator emits
	// the right group vector either way — the previous form had to keep a
	// hand-run `off` counter in step with a hand-written declaration.
	lChunk := a.V128()
	lTLo := a.V128()
	lTHi := a.V128()
	lCands := a.V128() // Group A result

	var lChunk1, lT1Lo, lT1Hi, lChunk2, lT2Lo, lT2Hi, lChunk3, lT3Lo, lT3Hi byte
	if tt.TwoByte {
		lChunk1, lT1Lo, lT1Hi = a.V128(), a.V128(), a.V128()
	}
	if tt.ThreeByte {
		lChunk2, lT2Lo, lT2Hi = a.V128(), a.V128(), a.V128()
	}
	if tt.FourByte {
		lChunk3, lT3Lo, lT3Hi = a.V128(), a.V128(), a.V128()
	}
	var lBT0Lo, lBT0Hi, lCandsB, lBT1Lo, lBT1Hi, lBT2Lo, lBT2Hi, lBT3Lo, lBT3Hi byte
	if tt.TwoGroups {
		lBT0Lo, lBT0Hi, lCandsB = a.V128(), a.V128(), a.V128()
		if tt.TwoByte {
			lBT1Lo, lBT1Hi = a.V128(), a.V128()
		}
		if tt.ThreeByte {
			lBT2Lo, lBT2Hi = a.V128(), a.V128()
		}
		if tt.FourByte {
			lBT3Lo, lBT3Hi = a.V128(), a.V128()
		}
	}

	// The first-position locals sit after the v128 group so the v128
	// indices above stay unchanged.
	c.lMinStart = a.I32()
	c.lBase = a.I32()
	c.lStart = a.I32()
	c.lAcc = a.I64()

	// Collect literal strings for tail-byte verification.
	litStr := make([]string, len(cs.litToBuckets))
	for litID, buckets := range cs.litToBuckets {
		if len(buckets) > 0 {
			litStr[litID] = cs.buckets[buckets[0]].literal
		}
	}

	// emitLitDispatch emits the inner lit_bits loop for one group.
	// groupOffset is 0 for group A, 8 for group B.
	// lLaneBitLocal is the local holding the lane bitmask for this group.
	emitLitDispatch := func(b []byte, groupOffset int, lLaneBitLocal byte) []byte {
		numInGroup := len(tt.LaneToIDs) - groupOffset
		if numInGroup > 8 {
			numInGroup = 8
		}
		b = append(b, 0x02, 0x40)                            // block $lit_bits_done
		b = append(b, 0x03, 0x40)                            // loop $lit_bits
		b = append(b, 0x20, lLaneBitLocal, 0x45, 0x0D, 0x01) // i32.eqz → $lit_bits_done

		b = append(b, 0x20, lLaneBitLocal, 0x68, 0x21, lLaneOff)                                             // ctz
		b = append(b, 0x20, lLaneBitLocal, 0x20, lLaneBitLocal, 0x41, 0x01, 0x6B, 0x71, 0x21, lLaneBitLocal) // clear bit

		for k := 0; k < numInGroup; k++ {
			lane := groupOffset + k
			if lane >= len(tt.LaneToIDs) || len(tt.LaneToIDs[lane]) == 0 {
				continue
			}

			b = append(b, 0x20, lLaneOff, 0x41)
			b = utils.AppendSLEB128(b, int32(k))
			b = append(b, 0x46, 0x04, 0x40) // i32.eq; if

			// Every literal in the lane is checked. A lane bit means only
			// "some member may start here": with one member that is exact on
			// the probed bytes, but a bucketed lane's tables are ORs over its
			// members, so the bit can survive a cross-product that matches no
			// member at all — and, more importantly here, SEVERAL members can
			// genuinely match the same position and every one of them owns
			// patterns that must appear in the result bitmask. So this never
			// stops at the first hit, unlike aho-corasick's verify_bucket,
			// whose leftmost-first contract lets it return immediately.
			for _, litID := range tt.LaneToIDs[lane] {
				litLen := cs.litLens[litID]
				fullLit := litStr[litID]
				// Bucketed lanes must re-check the probe bytes too: the
				// nibble tables no longer pin them for an individual member.
				verifyFrom := tt.MinLen
				if tt.Bucketed {
					verifyFrom = 0
				}
				if verifyFrom < litLen {
					// Wrap in block so verification can break out on mismatch.
					b = append(b, 0x02, 0x40) // block $tail_ok
					// Fit check: lMatchPos + litLen > pInLen → skip
					b = append(b, 0x20, lMatchPos, 0x41)
					b = utils.AppendSLEB128(b, int32(litLen))
					b = append(b, 0x6A, 0x20, pInLen, 0x4B, 0x0D, 0x00) // gt_u → br 0 ($tail_ok)
					for j := verifyFrom; j < litLen; j++ {
						b = append(b, 0x20, pInPtr, 0x20, lMatchPos, 0x6A)
						b = append(b, 0x2D, 0x00) // i32.load8_u align=0
						b = utils.AppendULEB128(b, uint32(j))
						b = append(b, 0x41)
						b = utils.AppendSLEB128(b, int32(fullLit[j]))
						b = append(b, 0x47, 0x0D, 0x00) // i32.ne; br_if 0 ($tail_ok)
					}
					for _, bi := range cs.litToBuckets[litID] {
						b = c.emitBucketAt(b, bi, litLen, lMatchPos)
					}
					b = append(b, 0x0B) // end block $tail_ok
				} else {
					for _, bi := range cs.litToBuckets[litID] {
						b = c.emitBucketAt(b, bi, litLen, lMatchPos)
					}
				}
			}
			b = append(b, 0x0B) // end if
		}
		b = append(b, 0x0C, 0x00) // br 0 → restart $lit_bits
		b = append(b, 0x0B)       // end loop $lit_bits
		b = append(b, 0x0B)       // end block $lit_bits_done
		return b
	}

	var b []byte
	// 14 i32, the v128 group, 3 i32, then the scan_all i64 accumulator — all of
	// it derived from the allocation above rather than restated here.
	b = a.EmitDecls(b)

	// Pre-load group A Teddy tables (loop-invariant)
	groupAOff := cs.teddyDataOffset
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, groupAOff)
	b = appendTableVLoad(b, tableMemIdx)
	b = append(b, 0x21, lTLo)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, groupAOff+16)
	b = appendTableVLoad(b, tableMemIdx)
	b = append(b, 0x21, lTHi)
	if tt.TwoByte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+32)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT1Lo)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+48)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT1Hi)
	}
	if tt.ThreeByte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+64)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT2Lo)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+80)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT2Hi)
	}
	if tt.FourByte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+96)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT3Lo)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupAOff+112)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lT3Hi)
	}

	// Pre-load group B Teddy tables (if TwoGroups)
	if tt.TwoGroups {
		groupBOff := cs.teddyDataOffset + teddyGroupABytes(tt)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupBOff)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lBT0Lo)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, groupBOff+16)
		b = appendTableVLoad(b, tableMemIdx)
		b = append(b, 0x21, lBT0Hi)
		if tt.TwoByte {
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+32)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT1Lo)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+48)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT1Hi)
		}
		if tt.ThreeByte {
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+64)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT2Lo)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+80)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT2Hi)
		}
		if tt.FourByte {
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+96)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT3Lo)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, groupBOff+112)
			b = appendTableVLoad(b, tableMemIdx)
			b = append(b, 0x21, lBT3Hi)
		}
	}

	b = c.emitFindPrologue(b, lPos)

	b = append(b, 0x02, 0x40) // block $batch_done
	b = append(b, 0x03, 0x40) // loop $scan

	b = append(b, 0x20, lPos, 0x20, pInLen, 0x4B, 0x0D, 0x01)
	b = c.emitDrainCheck(b, lPos, 0x01)

	minLen := tt.MinLen
	// A 16-byte chunk at lPos produces candidates for lanes 0..15, and lane 15
	// is a literal occupying [lPos+15, lPos+15+minLen). All of it must be
	// inside the input, so the SIMD path needs lPos + 15 + minLen <= inLen.
	//
	// This was `minLen + 14`, one short, and the last chunk of an input whose
	// length is 15 mod 16 therefore fingerprinted one byte PAST the end —
	// reading whatever the caller's memory held there. On a fresh WASM page
	// that byte is 0, so a set containing a NUL literal reported a phantom
	// match at the very last position: {"\x00", "0"} over 15 '0's reported
	// the NUL pattern. `find` hid it (the phantom start is never the minimum,
	// so the first-position rule discarded it), but scan_all, which
	// accumulates every pattern seen anywhere, showed it immediately.
	simdGuard := int32(minLen + 15)

	b = append(b, 0x02, 0x40) // block $not_simd
	b = append(b, 0x20, lPos, 0x41)
	b = utils.AppendSLEB128(b, simdGuard)
	b = append(b, 0x6A, 0x20, pInLen, 0x4B, 0x0D, 0x00) // lPos+guard > pInLen → $not_simd

	// emitLaneMask emits the chunk loads and both groups' nibble checks for the
	// 16 positions starting at posLocal, leaving the OR of their candidate bits
	// in lLaneMask (and the per-group vectors in lCands/lCandsB, which the lane
	// dispatch reads).
	//
	// It is a closure because the backward tail probe below runs exactly this
	// fingerprinting at a different position, and a second hand-written copy is
	// how the two would drift.
	emitLaneMask := func(b []byte, posLocal byte) []byte {
		// Load input chunks from memory[0]
		b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A, 0xFD, 0x00, 0x00, 0x00, 0x21, lChunk)
		if tt.TwoByte {
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A, 0x41, 0x01, 0x6A, 0xFD, 0x00, 0x00, 0x00, 0x21, lChunk1)
		}
		if tt.ThreeByte {
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A, 0x41, 0x02, 0x6A, 0xFD, 0x00, 0x00, 0x00, 0x21, lChunk2)
		}
		if tt.FourByte {
			b = append(b, 0x20, pInPtr, 0x20, posLocal, 0x6A, 0x41, 0x03, 0x6A, 0xFD, 0x00, 0x00, 0x00, 0x21, lChunk3)
		}

		// emitNibbleCheck: cands = swizzle(Lo, chunk&0xF) & swizzle(Hi, chunk>>4) [ANDed onto stack]
		emitNibbleCheck := func(b []byte, chunkLocal, loLocal, hiLocal byte, andWithStack bool) []byte {
			b = append(b, 0x20, loLocal, 0x20, chunkLocal, 0x41, 0x0F, 0xFD, 0x0F, 0xFD, 0x4E, 0xFD, 0x0E)
			b = append(b, 0x20, hiLocal, 0x20, chunkLocal, 0x41, 0x04, 0xFD, 0x6D, 0xFD, 0x0E, 0xFD, 0x4E)
			if andWithStack {
				b = append(b, 0xFD, 0x4E) // v128.and with previous result
			}
			return b
		}

		// Compute group A candidates
		b = emitNibbleCheck(b, lChunk, lTLo, lTHi, false)
		if tt.TwoByte {
			b = emitNibbleCheck(b, lChunk1, lT1Lo, lT1Hi, true)
		}
		if tt.ThreeByte {
			b = emitNibbleCheck(b, lChunk2, lT2Lo, lT2Hi, true)
		}
		if tt.FourByte {
			b = emitNibbleCheck(b, lChunk3, lT3Lo, lT3Hi, true)
		}
		b = append(b, 0x21, lCands) // store group A candidates

		// Compute lLaneMask: positions where group A or group B has any hit
		b = append(b, 0x20, lCands, 0x41, 0x00, 0xFD, 0x0F, 0xFD, 0x24, 0xFD, 0x64) // bitmask(A != 0)
		if tt.TwoGroups {
			// Compute group B candidates
			b = emitNibbleCheck(b, lChunk, lBT0Lo, lBT0Hi, false)
			if tt.TwoByte {
				b = emitNibbleCheck(b, lChunk1, lBT1Lo, lBT1Hi, true)
			}
			if tt.ThreeByte {
				b = emitNibbleCheck(b, lChunk2, lBT2Lo, lBT2Hi, true)
			}
			if tt.FourByte {
				b = emitNibbleCheck(b, lChunk3, lBT3Lo, lBT3Hi, true)
			}
			b = append(b, 0x21, lCandsB)                                                 // store group B candidates
			b = append(b, 0x20, lCandsB, 0x41, 0x00, 0xFD, 0x0F, 0xFD, 0x24, 0xFD, 0x64) // bitmask(B != 0)
			b = append(b, 0x72)                                                          // i32.or with mask A
		}
		b = append(b, 0x21, lLaneMask)
		return b
	}

	b = emitLaneMask(b, lPos)

	// Process candidate lanes
	b = append(b, 0x02, 0x40) // block $lanes_done
	b = append(b, 0x03, 0x40) // loop $lanes
	b = append(b, 0x20, lLaneMask, 0x45, 0x0D, 0x01)

	b = append(b, 0x20, lLaneMask, 0x68, 0x21, lLaneOff)                                     // ctz → chunk position
	b = append(b, 0x20, lLaneMask, 0x20, lLaneMask, 0x41, 0x01, 0x6B, 0x71, 0x21, lLaneMask) // clear bit
	b = append(b, 0x20, lPos, 0x20, lLaneOff, 0x6A, 0x21, lMatchPos)                         // lMatchPos = lPos + lLaneOff

	// Extract BOTH groups' lane bits before either is dispatched.
	//
	// emitExtractLane selects a byte of the candidate vector using lLaneOff,
	// which at this point holds the position within the 16-byte chunk. But
	// emitLitDispatch reuses lLaneOff as its own scratch (ctz of the lane
	// bitmask), so running group A's dispatch first leaves a LANE INDEX
	// there — and group B would then extract from the wrong chunk position
	// and silently lose every literal in its lanes.
	//
	// The hazard predates bucketing: any set over 8 literals has two groups.
	// It stayed invisible because with one literal per lane a group A
	// candidate meant a true fingerprint match on all probed bytes, so the
	// two groups rarely had candidates at the same position. Bucketed lanes
	// OR several literals into one bit, group A candidates become common, and
	// the clobber fires routinely.
	b = emitExtractLane(b, lCands, lLaneOff, lLaneBit)
	if tt.TwoGroups {
		b = emitExtractLane(b, lCandsB, lLaneOff, lLaneBitB)
	}
	b = emitLitDispatch(b, 0, lLaneBit)
	if tt.TwoGroups {
		b = emitLitDispatch(b, 8, lLaneBitB)
	}

	b = append(b, 0x0C, 0x00) // br 0 → restart $lanes
	b = append(b, 0x0B)       // end loop $lanes
	b = append(b, 0x0B)       // end block $lanes_done

	b = append(b, 0x20, lPos, 0x41, 0x10, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, 0x01) // br 1 → restart $scan
	b = append(b, 0x0B)       // end block $not_simd

	// ── Backward tail probe ──────────────────────────────────────────────
	//
	// The guard above abandons SIMD with up to simdGuard-1 (<= 18) positions
	// left, and the chain below then costs a fit test plus a compare chain PER
	// BUCKET at every one of them. That is a flat per-call price no input
	// length amortises: on an 8-keyword set a 16-byte call cost MORE than a
	// 100-byte one, because the tail is the whole of the first and 0.3% of the
	// second. See emitSetTailProbe.
	//
	// base = inLen - simdGuard is the largest position the guard itself would
	// have accepted, so every load it issues is a load a legal lap would issue.
	// Lane 15 sits at inLen-MinLen, and a position past that has fewer than
	// MinLen bytes left, so no literal can start there. Unlike packed-pair the
	// probe window and the scan guard are the SAME here, which is why this one
	// needs no signed-shift arm.
	//
	// The mask is a FILTER in front of the chain below rather than a second
	// dispatch site. Reusing the lane loop instead measured +4KB on the
	// byteident Teddy fixture alone, for candidate positions that are rare by
	// construction — the chain is what the tail already paid, and it now runs
	// only where a fingerprint hit.
	b = emitSetTailProbe(b, setTailProbeParams{
		lPos: lPos, pInPtr: pInPtr, pInLen: pInLen,
		lTailBase: lTailBase, lTailMask: lTailMask,
		lTailProbed: lTailProbed, lTailSkip: lTailSkip,
		survivor:   c.lTmp,
		window:     simdGuard,
		brContinue: 1, // $scan, one out from the probe's own block
		emitMask: func(bb []byte, base byte) []byte {
			bb = emitLaneMask(bb, base)
			return append(bb, 0x20, lLaneMask)
		},
	})

	// Per-position literal chain: every position of an input too short for the
	// probe's window, and the probe's surviving candidates.
	// The same chain the scalar and Shufti bodies run —
	// verified opcode-identical (same litOrderFor order, same fit test, same
	// compare chain, same emitBucketAt) before being folded into the one
	// emitter.
	b = c.emitLiteralBuckets(b, lPos)

	b = append(b, 0x20, lPos, 0x41, 0x01, 0x6A, 0x21, lPos)
	b = append(b, 0x0C, 0x00)
	b = append(b, 0x0B) // end loop $scan
	b = append(b, 0x0B) // end block $batch_done
	b = c.emitGateWriteback(b, lPos)
	b = c.emitEpilogue(b)
	b = append(b, 0x0B)

	funcBody := utils.AppendULEB128(nil, uint32(len(b)))
	funcBody = append(funcBody, b...)
	return funcBody
}

// setSpecAndOptions builds the SetSpec and CompileSetOptions for one `sets:`
// entry.
//
// EXTRACTED so there is exactly ONE of it. Any second construction of these two
// values is a place where a real build and an inspection of that build can
// disagree about which automaton the set has — `CmdWriteDiagJSON` built its own
// and omitted `LikelyMode`, and therefore reported the NEUTRAL frontend, union
// scan body and member-skip counts whatever the config's `hints:` said. The
// checkpointed cache makes that class of divergence worse than a wrong report:
// `SetOverlapCacheShape` sizes a caller's memory from it, so a different
// automaton is a region sized for the wrong sweep.
//
// TableBase and TableMemIdx are deliberately NOT set here. They are placement,
// not identity: they move every table's address without changing the automaton,
// and only the emitting caller knows them.
func setSpecAndOptions(sc config.SetConfig, cfg config.BuildConfig, infos []*PatternInfo, globalIDs []int, over CompileSetOptions, globals *moduleGlobals) (SetSpec, CompileSetOptions) {
	spec := SetSpec{
		Name:                 sc.Name,
		MatchAny:             sc.MatchAny,
		MatchAll:             sc.MatchAll,
		ScanAny:              sc.ScanAny,
		ScanAll:              sc.ScanAll,
		Find:                 sc.Find,
		BatchFind:            sc.BatchFind(),
		DeclaredPatternCount: sc.PatternCount(cfg),
		Overlapping:          sc.Overlapping,
		IDSpaceSize:          sc.IDSpaceSize(cfg),
		MaxUnionStates:       int(cfg.MaxUnionStates),
		Patterns:             infos,
		PatternIDs:           globalIDs,
	}
	setOpts := CompileSetOptions{
		// Set-level LikelyMode precedence: set hints > neutral.
		// Used by the set frontend density gate.
		LikelyMode: resolveHints(sc.Hints),
		// The state limits (MaxFallbackStates, BudgetStates) are
		// max_dfa_states, which every member carries (buildLimits):
		// resolvedFor reads them there. The two sizes are the config's own.
		BudgetBytes:      memorySizeLimit(cfg.MaxSetBucketSize),
		SplitTableBudget: int64(memorySizeLimit(cfg.MaxSplitTableSize)),
		// Test-only overrides (CompileFileOpts); zero everywhere else.
		ACBudgetBytes: over.ACBudgetBytes,
		BTWorkBudget:  over.BTWorkBudget,
		BTStackStart:  over.BTStackStart,
		// Test-only frontend pin; see CompileSetOptions.ForceFrontend.
		ForceFrontend: over.ForceFrontend,
		forceFrontend: over.forceFrontend,
		// Test-only Shufti density-switch pin; see
		// CompileSetOptions.ForceShuftiAdaptive.
		ForceShuftiAdaptive: over.ForceShuftiAdaptive,
		forceShuftiAdaptive: over.forceShuftiAdaptive,
		NoSplit:             over.NoSplit,
		sweepBudget:         over.sweepBudget,
		// The module's allocator, shared with the per-pattern entries above.
		globals: globals,
	}

	return spec, setOpts
}

// compileSetForInspection compiles one `sets:` entry the way a real build
// would, for callers that need to LOOK at the result rather than emit it.
//
// Standalone placement (TableBase 0, memory 0) because nothing here reads a
// table address; the automaton is identical either way. `over` carries the same
// overrides CompileFileOpts takes, and is the zero value on every real build.
func compileSetForInspection(sc config.SetConfig, cfg config.BuildConfig, over CompileSetOptions) (*compiledSet, error) {
	if !sc.Patterns.All {
		idx := make(map[string]bool, len(cfg.Patterns))
		for _, re := range cfg.Patterns {
			idx[re.Name] = re.Name != ""
		}
		for _, name := range sc.Patterns.Names {
			if !idx[name] {
				return nil, fmt.Errorf("set %q: unknown pattern %q", sc.Name, name)
			}
		}
	}
	var prefixPool, suffixPool dfaPool
	infos, globalIDs, err := setPatternInfos(sc, sc.Members(cfg), cfg, &prefixPool, &suffixPool, nil)
	if err != nil {
		return nil, err
	}
	spec, opts := setSpecAndOptions(sc, cfg, infos, globalIDs, over, &moduleGlobals{})
	cs := CompileSet(spec, &prefixPool, &suffixPool, opts)
	if cs.err != nil {
		return nil, fmt.Errorf("set %q: %w", sc.Name, cs.err)
	}
	return cs, nil
}

// wantsWalkExtent reports whether this bucket's tuple-writing body should
// record how far its walk reached, for the overlapping answer cache's trigger.
//
// It is a PRE-CONDITION, deliberately weaker than overlapDPBucket's full test:
// the suffix body is emitted before `bkt.dp` exists, so the table-level
// conditions the sweep also requires — u8 ids, no word-boundary or newline
// channel, a column within its bound — cannot be consulted yet. Everything
// knowable at emission time is checked here, which is what keeps a set that
// could never carry a sweep byte-for-byte unchanged; a set that passes this and
// then fails a table-level test carries a store nothing reads, which costs a
// global and a handful of bytes and answers exactly as before.
//
// Keep in step with overlapDPBucket: a condition that moves from "knowable
// late" to "knowable here" belongs in both.
func wantsWalkExtent(spec SetSpec, buckets []*bucket, bi int) bool {
	if spec.Find == "" || !spec.Overlapping || len(buckets) != 1 || bi != 0 {
		return false
	}
	bkt := buckets[0]
	return bkt.isFallback && !bkt.sparse && bkt.btFallback == nil &&
		len(bkt.patterns) > 0 && len(bkt.patterns) <= bucketMaskBits
}

// bucketLivenessExit reports whether a bucket's walk carries the liveness exit
// (compile/liveness.go): stop once no member this call still wants — and, in
// a probe, has not yet recorded — can accept from the current state. Emitted
// wherever such a walk can outlive a member indefinitely (livenessCanFire), on
// EVERY frontend and for fallback buckets too: a member gated out or recorded
// keeps the merged walk going for its siblings otherwise, quadratic in ONE
// call (`{[A-Z], [A-Za-z]+}` over `A`×n). Sound with `\b` and `(?m)` members:
// futureAccepts folds in every accept channel, so the exit can only fire
// late. Not sparse buckets, whose accept is a per-state LIST no mask names.
func bucketLivenessExit(bkt *bucket) bool {
	return !bkt.sparse && livenessCanFire(bkt.suffixDFA)
}

// setTypeParams is how many i32 parameters a set capability's function type
// takes.
func setTypeParams(typeIdx byte) int {
	switch typeIdx {
	case setTypeI32I32ToI32, setTypeI32I32ToI64:
		return 2
	case setTypeI32x3ToI32, setTypeI32x3ToI64:
		return 3
	case setTypeI32x4ToI32:
		return 4
	}
	panic(fmt.Sprintf("compile: setTypeParams for set function type %d", typeIdx))
}

// emitForwardBody is a code entry that calls fnIdx with its own n parameters
// and returns what it returns.
func emitForwardBody(n, fnIdx int) []byte {
	b := []byte{0x00} // no locals
	for i := 0; i < n; i++ {
		b = append(b, 0x20, byte(i))
	}
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(fnIdx)) //nolint:gosec // a function index
	b = append(b, 0x0B)
	return append(utils.AppendULEB128(nil, uint32(len(b))), b...)
}

// funcLessMemberModes is, for each top-level entry with no _func that some set
// holds, the distinct modes of those sets (true = Unicode), in first-held
// order. A set whose mode does not resolve is left out: its error comes from
// its own compile.
func funcLessMemberModes(cfg config.BuildConfig) map[int][]bool {
	out := map[int][]bool{}
	for _, sc := range cfg.Sets {
		members := sc.Members(cfg)
		mode, err := resolveSetMode(sc, members)
		if err != nil {
			continue
		}
		uni := mode.member("").unicode()
		for _, m := range members {
			e := m.Entry
			if m.Inline || e.MatchFunc != "" || e.FindFunc != "" || e.GroupsFunc != "" {
				continue
			}
			have := out[m.ID]
			if len(have) == 0 || have[0] != uni && (len(have) == 1 || have[1] != uni) {
				out[m.ID] = append(have, uni)
			}
		}
	}
	return out
}
