package compile

import (
	"bytes"
	"fmt"
	"log/slog"
	"regexp"
	"regexp/syntax"
	"sort"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// ── Splitting a set: members served by their own start-anywhere find ───────
//
// A set's non-anchored bodies try candidate positions one at a time, like the
// single-pattern find does, and a member whose failed attempts can walk an
// unbounded number of bytes (`\w+@\w+` over a long word, `a*b` over `a`×N)
// makes them quadratic. The single-pattern find proves some shapes linear by
// looking at the body that will run them; a set member is walked by the SET's
// code, so only two proofs carry over: the engine-independent one
// (failedWalkBound: no reachable cycle on which a walk keeps going without
// accepting), and the set's own literal-anchored one (setLiteralMemberLinear).
// Every other member is SPLIT OUT:
//
//   - the buckets serve the members that stay ("kept"), exactly as before;
//   - each split member gets its own linear search: its start-anywhere find's
//     two passes (start_anywhere.go), or the Backtracking find where those
//     cannot be built, past the start-anywhere tables' budget, or for a
//     member the set had put on a Backtracking bucket (splitCand.bt);
//   - `find`, `scan_any` and `scan_all` become MERGE WRAPPERS over the kept
//     body and the split members — unless a start-anywhere union over EVERY
//     member can serve the scan pair, which then answers it alone;
//   - match_any / match_all are anchored and do not change.
//
// A set is split when one of its non-anchored capabilities would otherwise
// stay quadratic: gated `find` always; overlapping `find` when the answer
// cache cannot serve it; the scan pair when no union automaton serves it (a
// literal frontend's counter needs one to switch to). In a set with
// `hints: [batch-find]` the merge sits in the shared per-position WORKER, so
// both entries reach it, and follows the batch resume rules there; such a set
// gets no answer cache once split, because the batch entry serves the cache
// without calling the worker.
//
// THE MERGE (`find`). Each call answers the matches at the smallest start at
// or after `from`, which is the smallest of the kept body's answer and every
// split member's next match. Two per-drive caches keep that linear, both in
// the caller's gate array and both in the gate encoding the kept body already
// reads:
//
//   - a split member's slot holds a LOWER BOUND on its next start (2s after
//     a search found its next match at s; the ordinary report gate after it
//     was reported; dead when it has none left). No other code reads it.
//   - the kept members' slots are raised to 2·p when the kept body answered p
//     but a split member answered earlier: nothing kept starts before p, and
//     the next call skips straight there — or does not call the kept body at
//     all while every split answer is still earlier.
//
// Candidates are processed in the order of their lower bounds, and one whose
// bound is past the best start found so far is not processed at all. So a
// member's search from its bound is repeated only on the call that reports
// it: each byte is walked a bounded number of times over the whole drive.

// splitTableBudget and splitTableBudgetUnicode are max_split_table_size's
// defaults: the start-anywhere tables one set's split members may add to the
// module. Members get the start-anywhere find smallest tables first while the
// total stays within it; the rest are served by the Backtracking find
// (buildBTFindParts), linear per call too, whose own tables are a few scan
// bytes and whose frame stack all of them share — the merge wrapper calls one
// member at a time. Without a bound a set with hundreds of such members
// compiled hundreds of automata, each up to ~1 MB. Unicode-mode tables are
// larger (a lowered letter class costs hundreds of states), and 12 members
// like `\pL*\p{Greek}\pN{3}` put 5 on Backtracking at 4 MB: `find` cost
// 872/904/132 fuel per byte over mixed-script / English / digit text, 310/90/90
// with all 12 on the start-anywhere find, for 0.38 MB more module.
const (
	splitTableBudget        = 4 << 20
	splitTableBudgetUnicode = 64 << 20
)

// splitMember is one member a set serves outside its buckets: by its
// start-anywhere find's two passes, or — bt non-nil — by the Backtracking find.
type splitMember struct {
	id               int    // global pattern id
	name             string // its name, or its pattern, for messages
	fwdBody, revBody []byte // size-prefixed code entries
	// ctx: the passes are the context ones (startAnywherePasses.ctx) — the
	// forward pass reads the whole input from the find-from global and
	// answers an absolute end, the backward one takes (ptr, len, end).
	ctx bool
	bt  *btFindParts
	// notes: the forward pass keeps per-search notes (search_notes.go) in
	// the member's own search block (searchBlocks).
	notes *notesRows
	// roundFrom: the passes' search position must be rounded up to a start
	// position before they run (the member's startRule is not none). The
	// glue that does it for a single pattern is not used here, and the
	// Backtracking find rounds its own.
	roundFrom bool
	// suffix: every match of the member ends at the input's end
	// (suffixOnlyFind), so its search is the single-pattern SUFFIX find — the
	// backward pass alone, from the end, down to the search position — and
	// the forward pass is never called (nor keeps notes).
	suffix bool
}

// splitMemberSuffix reports whether p's search in the split is the suffix
// find: every match ends at the input's end, the test a single pattern's find
// takes it by (classifyFind), on the automaton setMemberNeedsSplit judges.
func splitMemberSuffix(p *PatternInfo, opts CompileSetOptions) bool {
	limit := max(opts.maxFallbackStates(), splitAnalysisStates)
	m, err := compile(p.rp, CompileOptions{MaxDFAStates: limit, ForceEngine: EngineDFA,
		LeftmostFirst: true, ByteMode: p.byteMode})
	if err != nil {
		return false
	}
	t := dfaTableFrom(m.(*dfa))
	return t.numStates <= limit && suffixOnlyFind(t)
}

// mslot is one of the merge's per-member values: a local, or a word of the
// set's merge state region (compiledSet.mergeState) in the table memory.
type mslot struct {
	local uint32
	mem   bool
	addr  uint32
}

// splitMergeLocalMembers is how many split members a merge keeps in locals.
// Past it the per-member values move to memory: a function with four locals
// per member is one Cranelift cannot compile in 4 GB at seven hundred members
// (the RE2 corpus's whole-block sets), and loading a value costs little
// against the member search the merge is about to run. A variable so a test
// can drive the memory form with a small set.
var splitMergeLocalMembers = 64

// splitMergeSlotBytes is one member's merge state: four i32 words.
const splitMergeSlotBytes = 16

// hasBlock reports whether the member's search keeps state in a search block
// of its own: notes, or a Backtracking find's budget per search.
func (sm splitMember) hasBlock() bool {
	return sm.notes != nil || (sm.bt != nil && sm.bt.search)
}

// block is what the member's search keeps in its block (SearchSize.Blocks).
func (sm splitMember) block() SearchSize {
	var s SearchSize
	if sm.notes != nil {
		s.NotesBytes = int(sm.notes.bytes)
	}
	if sm.bt != nil && sm.bt.search {
		s.BTBudget, s.BTMemoBytes = true, sm.bt.memoBytes
	}
	return s
}

// splitCand is a member the split serves: its index into the set's patterns,
// and how — the Backtracking find (bt), or the start-anywhere find, whose two
// automata take saBytes of tables.
type splitCand struct {
	idx     int
	bt      bool
	saBytes int64
}

// splitAnalysisStates is the state limit setMemberNeedsSplit judges a member's
// automaton under when max_fallback_states is lower.
const splitAnalysisStates = 4096

// anyBTSplit reports whether a candidate is served by the Backtracking find.
func anyBTSplit(split []splitCand) bool {
	for _, c := range split {
		if c.bt {
			return true
		}
	}
	return false
}

// splitIndices is the candidates' pattern indices.
func splitIndices(split []splitCand) []int {
	out := make([]int, len(split))
	for i, c := range split {
		out[i] = c.idx
	}
	return out
}

// budgetSplit gives the start-anywhere find to the candidates with the
// smallest tables while their total stays within budget, and the Backtracking
// find to the rest (a candidate Backtracking cannot take keeps the
// start-anywhere find: over the budget, but linear).
func budgetSplit(cands []splitCand, pats []*PatternInfo, opts CompileSetOptions, budget int64) []splitCand {
	var order []int
	for k, c := range cands {
		if !c.bt {
			order = append(order, k)
		}
	}
	sort.SliceStable(order, func(a, b int) bool { return cands[order[a]].saBytes < cands[order[b]].saBytes })
	var total int64
	for _, k := range order {
		if total+cands[k].saBytes > budget {
			if btFindBuildable(pats[cands[k].idx].rp) {
				cands[k].bt = true
				continue
			}
		}
		total += cands[k].saBytes
	}
	return cands
}

// keptSpec is spec without the members at the split indices. It keeps the
// full set's pattern count and id space, which size the caller's buffers.
func keptSpec(full SetSpec, split []int) SetSpec { return keptSpecTrig(full, split, nil) }

// keptSpecTrig is keptSpec with each split member that has a TRIGGER
// (triggerPseudos) replaced by its pseudo-member, under the member's id.
func keptSpecTrig(full SetSpec, split []int, trig map[int]*PatternInfo) SetSpec {
	if len(split) == 0 {
		return full
	}
	out := full
	out.Patterns, out.PatternIDs = nil, nil
	skip := make(map[int]bool, len(split))
	for _, i := range split {
		skip[i] = true
	}
	for i, p := range full.Patterns {
		if t := trig[i]; t != nil {
			out.Patterns = append(out.Patterns, t)
			out.PatternIDs = append(out.PatternIDs, full.PatternIDs[i])
		} else if !skip[i] {
			out.Patterns = append(out.Patterns, p)
			out.PatternIDs = append(out.PatternIDs, full.PatternIDs[i])
		}
	}
	out.DeclaredPatternCount = full.patternCount()
	if out.IDSpaceSize <= 0 {
		for _, id := range full.PatternIDs {
			if id+1 > out.IDSpaceSize {
				out.IDSpaceSize = id + 1
			}
		}
	}
	return out
}

// ── Triggers ──────────────────────────────────────────────────────────────
//
// A split member every match of which BEGINS with an ASCII literal of 2+
// bytes (`eyJ` of a JWT pattern) keeps that literal in the buckets, as a
// pseudo-member under the member's own id: a TRIGGER. The literal frontend
// finds it in the pass it makes for the kept members anyway, and the member's
// own search runs only from where the trigger is — a split member's search
// otherwise reads the whole input on its own, once per drive, whatever the
// buckets saw. The trigger is never an answer: the merges take it out.
//
//   - `find` (and its batch worker): a kept answer is a position; a trigger
//     tuple there is taken out and becomes the member's lower bound; a kept
//     answer without one proves the member cannot start before the position
//     after it; no kept answer at all, that it cannot match.
//   - `scan_any`: the kept walk, at the trigger's first hit, runs the member's
//     search once (trigHit, a hidden function) and answers its id on a match.
//   - `scan_all`: the trigger's bit runs the member's search, and is cleared.
//
// Measured on a ten-member secrets set over 100 KB: no secret −13.8% fuel for
// `find`, an early JWT −99.3% for `scan_any`; input dense in `eyJ` without a
// JWT +35% to +51%, a kept call per trigger hit.

// triggerPseudos is the pseudo-members of the split members that take a
// trigger, by their index in full.Patterns. None for an overlapping set (its
// merge reads no kept position), and none unless a kept member has a literal
// of its own: the trigger rides a literal frontend's pass, which a set with
// no such member would not make.
func triggerPseudos(full SetSpec, split []splitCand, prefixPool, suffixPool *dfaPool) map[int]*PatternInfo {
	if len(split) == 0 || full.Overlapping {
		return nil
	}
	isSplit := make(map[int]bool, len(split))
	for _, c := range split {
		isSplit[c.idx] = true
	}
	litKept := false
	for i, p := range full.Patterns {
		if !isSplit[i] && p.mandLit != nil && p.splittable {
			litKept = true
			break
		}
	}
	if !litKept {
		return nil
	}
	var out map[int]*PatternInfo
	for _, c := range split {
		p := full.Patterns[c.idx]
		ml := p.mandLit
		if ml == nil || ml.minOff != 0 || ml.maxOff != 0 || len(ml.bytes) < 2 || !asciiBytes(ml.bytes) {
			continue
		}
		u := p.rp.unicode()
		ent := config.PatternEntry{Regexp: regexp.QuoteMeta(string(ml.bytes))}
		rp, err := resolvePattern(ent.Regexp, &u, &CompileOptions{ByteMode: p.byteMode})
		if err != nil {
			continue
		}
		pi, err := analyzeSetMember(ent, rp, prefixPool, suffixPool)
		if err != nil || pi.mandLit == nil || !pi.splittable {
			continue
		}
		pi.globalID, pi.name, pi.trigger = p.globalID, p.name, true
		if out == nil {
			out = map[int]*PatternInfo{}
		}
		out[c.idx] = pi
	}
	return out
}

// asciiBytes reports whether every byte is below 0x80.
func asciiBytes(bs []byte) bool {
	for _, x := range bs {
		if x >= 0x80 {
			return false
		}
	}
	return true
}

// triggersFit reports whether the buckets packed with the pseudo-members
// serve them as triggers: each in a literal bucket that is not sparse, a
// literal frontend over them, and no sparse counter they would bring.
func triggersFit(spec SetSpec, trig map[int]*PatternInfo, buckets []*bucket, opts CompileSetOptions) bool {
	pseudo := make(map[*PatternInfo]bool, len(trig))
	for _, t := range trig {
		pseudo[t] = true
	}
	var lits [][]byte
	seen := map[string]bool{}
	placed := 0
	for _, b := range buckets {
		if !b.isFallback && b.literal != "" && !seen[b.literal] {
			seen[b.literal] = true
			lits = append(lits, []byte(b.literal))
		}
		for _, p := range b.patterns {
			if pseudo[p] {
				if b.isFallback || b.sparse || b.btFallback != nil {
					return false
				}
				placed++
			}
		}
	}
	if placed != len(trig) {
		return false
	}
	if spec.gated() && !opts.noSparseCounter && !opts.noCache && anySparseCycle(buckets) {
		return false
	}
	unicodeSet := len(spec.Patterns) > 0 && spec.Patterns[0].rp.unicode()
	fe := chooseLiteralFrontend(lits, unicodeSet)
	if opts.forceFrontend && len(lits) > 0 {
		fe = opts.ForceFrontend
	}
	return fe != frontendScalar
}

// isTrigger reports whether id is a trigger member's.
func (cs *compiledSet) isTrigger(id int) bool { return cs.triggerIDs[id] }

// trigScan reports whether kind's kept body is the bucket walk that sees the
// triggers. A union automaton is built without them, and the two-phase and
// counter-switched bodies are not counted on to see them: there the merge
// runs the member as it would with no trigger.
func (cs *compiledSet) trigScan(kind setCapKind) bool {
	return len(cs.triggerIDs) > 0 && cs.capName(kind) != "" && !cs.scanUnionDirect &&
		!cs.usesUnionScan(kind) && !cs.usesTwoPhaseScan(kind) && !cs.scanSwitch(kind)
}

// trigHitMembers is the split members, by index, whose trigger the kept
// `scan_any` walk answers through a hidden trigHit function, in layout order.
func (cs *compiledSet) trigHitMembers() []int {
	if !cs.trigScan(capScanAny) || cs.keptFnOffset(capScanAny) < 0 {
		return nil
	}
	var out []int
	for k, sm := range cs.split {
		if cs.isTrigger(sm.id) {
			out = append(out, k)
		}
	}
	return out
}

// compileSetSplit is CompileSet: it compiles the set, and compiles it again
// with members split out when the first compile shows a capability that
// needs it. Compile time only — CLAUDE.md's second design principle.
//
// A set whose members are all provably linear compiles once, exactly as it
// always has: nothing here — no split, no counter — can change its answers or
// its cost, since the quadratic cases need a member that fails the rule.
func compileSetSplit(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions) *compiledSet {
	cs := compileSetSplitPrimary(spec, prefixPool, suffixPool, opts)
	if cs.sparseCtr != nil {
		cs.attachCompanion(sparseCompanion(spec, prefixPool, suffixPool, opts, cs))
	}
	return cs
}

// sparseSplitCands is the members of every counted sparse bucket that keep
// its walk going, as split candidates: without them the bucket's walks are
// bounded again.
func sparseSplitCands(spec SetSpec, opts CompileSetOptions, buckets []*bucket, idx map[*PatternInfo]int) []splitCand {
	var cands []splitCand
	for _, bkt := range buckets {
		if !sparseCycle(bkt) {
			continue
		}
		unb := sparseUnboundedMembers(bkt)
		for k, p := range bkt.patterns {
			if !unb[k] {
				continue
			}
			i := idx[p]
			if sa, ok := buildStartAnywherePasses(p.rp, splitPassOpts(p, opts), 0, align8, nil); ok {
				cands = append(cands, splitCand{idx: i, saBytes: sa.end})
			} else if btFindBuildable(p.rp) {
				cands = append(cands, splitCand{idx: i, bt: true})
			}
		}
	}
	return cands
}

// sparseCompanion builds what a set's sparse counter hands a drive over to:
// the SAME set with the members of its counted sparse buckets split out, each
// served by its own linear search — `find` only, internal, never exported.
// A member the primary already splits stays split, on the search the primary
// gave it.
func sparseCompanion(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions, primary *compiledSet) *compiledSet {
	idx := map[*PatternInfo]int{}
	for i, p := range spec.Patterns {
		idx[p] = i
	}
	cands := sparseSplitCands(spec, opts, primary.buckets, idx)
	have := map[int]bool{}
	for _, c := range cands {
		have[c.idx] = true
	}
	for _, sm := range primary.split {
		for k, pid := range spec.PatternIDs {
			if pid != sm.id || have[k] {
				continue
			}
			p := spec.Patterns[k]
			if sa, ok := buildStartAnywherePasses(p.rp, splitPassOpts(p, opts), 0, align8, nil); ok && sm.bt == nil {
				cands = append(cands, splitCand{idx: k, saBytes: sa.end})
			} else {
				cands = append(cands, splitCand{idx: k, bt: true})
			}
			have[k] = true
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].idx < cands[j].idx })
	c := spec
	c.Name = spec.Name + "\x00sparse"
	c.Find = spec.Find + "\x00sparse" // never exported
	c.MatchAny, c.MatchAll, c.ScanAny, c.ScanAll = "", "", "", ""
	o := opts
	o.noSparseCounter, o.quiet = true, true
	base := max(int64(primary.regionEnd), primary.dataTop())
	o.TableBase = int32(align8(base)) //nolint:gosec // table addresses fit in i32
	comp := compileSetWith(c, prefixPool, suffixPool, o, budgetSplit(cands, spec.Patterns, opts, opts.splitTableBudget()), true)
	comp.internal = true
	comp.forceAcceptBlocks = true
	if primary.diag != nil && comp.diag != nil {
		primary.diag.SparseSplitMembers = comp.diag.SplitMembers
		primary.diag.SparseSplitBacktracking = comp.diag.SplitBacktracking
		primary.diag.SparseSplitSuffix = comp.diag.SplitSuffix
	}
	return comp
}

// compileSetSplitPrimary is compileSetSplit before the sparse counter's
// companion is attached.
func compileSetSplitPrimary(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions) *compiledSet {
	cands := setSplitCandidates(spec, opts)
	if len(cands) == 0 {
		return compileSetWith(spec, prefixPool, suffixPool, opts, nil, false)
	}
	if opts.NoSplit {
		// The counters still apply.
		return compileSetWith(spec, prefixPool, suffixPool, opts, nil, true)
	}
	// The trial takes its globals from a copy, so a set that turns out to need
	// the split leaves no allocation of the trial's behind in the module.
	trialOpts := opts
	trialOpts.globals = opts.globals.clone()
	trial := compileSetWith(spec, prefixPool, suffixPool, trialOpts, nil, true)
	cands = trial.keepsOnDFA(spec, cands)
	if len(cands) > 0 && trial.needsSplit() && trial.scanAloneNeedsSplit() {
		if cs := scanSplitOnly(spec, prefixPool, suffixPool, opts, cands); cs != nil {
			return cs
		}
	}
	if len(cands) == 0 || !trial.needsSplit() {
		*opts.globals = *trialOpts.globals
		if len(cands) > 0 {
			trial.attachCompanion(noCacheCompanion(spec, prefixPool, suffixPool, opts, trial, cands))
		}
		return trial
	}
	cands = budgetSplit(cands, spec.Patterns, opts, opts.splitTableBudget())
	// The trial has already warned about every pattern this compile drops or
	// puts on Backtracking: the split members are neither, and the others
	// are packed by the same per-pattern rules.
	opts.quiet = true
	cs := compileSetWith(spec, prefixPool, suffixPool, opts, cands, true)
	cs.keptCache = keptCacheSet(spec, prefixPool, suffixPool, opts, cs, cands)
	if cs.keptCache != nil && cs.diag != nil {
		cs.diag.KeptCache = true
	}
	return cs
}

// keptCacheSet is the KEPT members of an overlapping set that splits members,
// compiled as an internal unsplit overlapping set of their own: a split
// compile reads no answer cache, so the kept members' walk was quadratic on
// long overlapping matches (`{foo\w+, k[a-z]+?z}` over `foo`×n: 45,296
// fuel/byte, ×4 per doubling, with a cache offered) while the split members'
// own searches were linear. The merge wrapper calls this set's cache-reading
// `find` for the kept part, passing the caller's descriptor through — the
// cache region is the caller's and this set alone reads it, so the stubs size
// it from this set's column (SetOverlapCacheShape); the gate array is shared,
// which is sound because every value either side writes is a lower bound in
// the one gate encoding (the preflight's dead and alive marks, the merge's
// raised bounds). Measured: 740 fuel/byte linear on that input, +10.7% on
// match-dense text, 0% on prose.
//
// A BATCHING set's merge is in its worker, which delivers part of a position
// that does not fit the room left; the kept set's `find` cannot, so the batch
// entry ends its call before such a position instead (keptNoFitSentinel) and
// only a position larger than its whole buffer is delivered in part — through
// the kept members' own bucket worker, which walks.
//
// nil — the merge keeps the kept body — when the set is not an overlapping
// `find`, keeps nothing, has no cache, or the kept set would need a split,
// search blocks or a sweep of its own it cannot have.
func keptCacheSet(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions, cs *compiledSet, cands []splitCand) *compiledSet {
	if !spec.Overlapping || !spec.HasFind() || cs.keptEmpty || opts.noCache {
		return nil
	}
	split := map[int]bool{}
	for _, c := range cands {
		split[c.idx] = true
	}
	ks := spec
	ks.Patterns, ks.PatternIDs = nil, nil
	for i, p := range spec.Patterns {
		if !split[i] {
			ks.Patterns = append(ks.Patterns, p)
			ks.PatternIDs = append(ks.PatternIDs, spec.PatternIDs[i])
		}
	}
	ks.Name = spec.Name + "\x00kept"
	ks.Find = spec.Find + "\x00kept" // never exported
	ks.MatchAny, ks.MatchAll, ks.ScanAny, ks.ScanAll = "", "", "", ""
	saved := opts.globals.clone()
	ko := opts
	ko.quiet = true
	base := max(int64(cs.regionEnd), cs.dataTop())
	ko.TableBase = int32(align8(base)) //nolint:gosec // table addresses fit in i32
	inner := compileSetWith(ks, prefixPool, suffixPool, ko, nil, true)
	if !inner.usesOverlapDP() || inner.needsSplit() || len(inner.ownBlocks()) > 0 || inner.sparseCtr != nil {
		*opts.globals = *saved
		return nil
	}
	inner.internal = true
	inner.keptPosGlobal = cs.keptPosGlobal
	// The merge has already checked the descriptor it passes through.
	inner.trustDesc = true
	inner.forceAcceptBlocks = cs.acceptsBlocks()
	if spec.BatchFind {
		// The merge sits in the worker, which takes the gate pointer: the
		// entries in front of it leave the descriptor and their kind here.
		if cs.keptDescGlobal < 0 {
			cs.keptDescGlobal = int32(opts.globals.Alloc()) //nolint:gosec // a global index
		}
		cs.keptBatchGlobal = int32(opts.globals.Alloc()) //nolint:gosec // a global index
	}
	return inner
}

// What the entry in front of a batching split set's worker says about the
// position the worker's merge is asked for, when the kept members have a set
// of their own (keptBatchGlobal): `find` takes a position that does not fit
// whole the transactional way; the batch entry wants to hear that it does not
// fit (keptNoFitSentinel), so it can end its call before the position; and,
// asked again with an empty buffer, wants it delivered in part.
const (
	keptBatchFind    = 0
	keptBatchWhole   = 1
	keptBatchPartial = 2
)

// keptNoFitSentinel is what the worker's merge answers the batch entry for a
// position that does not fit the room left. It never leaves the module.
const keptNoFitSentinel = -11

// emitKeptCacheEntry, in an entry in front of a batching split set's worker
// (descLocal holds the descriptor), records the descriptor and the entry's
// kind for the merge (keptCacheSet). Nothing for any other set.
func (cs *compiledSet) emitKeptCacheEntry(b []byte, descLocal byte, batch bool) []byte {
	if cs.keptDescGlobal < 0 {
		return b
	}
	b = append(b, 0x20, descLocal, 0x24)
	b = utils.AppendULEB128(b, uint32(cs.keptDescGlobal)) //nolint:gosec // a global index
	if cs.keptBatchGlobal < 0 {
		return b
	}
	kind := int32(keptBatchFind)
	if batch {
		kind = keptBatchWhole
	}
	b = append(i32c(b, kind), 0x24)
	return utils.AppendULEB128(b, uint32(cs.keptBatchGlobal)) //nolint:gosec // a global index
}

// noCacheCompanion builds what an overlapping set falls back to when its
// answer cache is what keeps its not-provably-linear members linear and a drive
// has no usable cache: no cache pointer (a raw caller, a C build with
// -DRX_SET_CACHE=0, a component whose region was declined), or a sweep refused.
// There the in-call counter has nothing to hand over to. The companion is the
// SAME set split — those members served by their own linear searches, the rest
// by buckets with no cache at all — compiled beside it, `find` (and the batch
// entry) only, never exported; the exported entries route a cacheless drive to
// it. nil when the set has no such cache to lose.
func noCacheCompanion(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions, primary *compiledSet, cands []splitCand) *compiledSet {
	if !primary.hasFind() || !primary.overlapping || !primary.usesOverlapDP() {
		return nil
	}
	c := spec
	// Internal, and NAMED so: every consumer keyed by a set's name or export
	// name (SetNames, the component resources, the stubs) misses it by
	// construction rather than by each remembering to test cs.internal.
	c.Name = spec.Name + "\x00no-cache"
	c.Find = spec.Find + "\x00no-cache" // never exported
	c.MatchAny, c.MatchAll, c.ScanAny, c.ScanAll = "", "", "", ""
	o := opts
	o.noCache, o.quiet = true, true
	base := max(int64(primary.regionEnd), primary.dataTop())
	o.TableBase = int32(align8(base)) //nolint:gosec // table addresses fit in i32
	comp := compileSetWith(c, prefixPool, suffixPool, o, budgetSplit(cands, spec.Patterns, opts, opts.splitTableBudget()), true)
	comp.internal = true
	if primary.diag != nil && comp.diag != nil {
		primary.diag.NoCacheSplitMembers = comp.diag.SplitMembers
		primary.diag.NoCacheSplitBacktracking = comp.diag.SplitBacktracking
		primary.diag.NoCacheSplitSuffix = comp.diag.SplitSuffix
	}
	// The companion compiles quietly — its packing repeats the primary's, and
	// so would every warning — but a member it serves by the Backtracking find
	// is the companion's alone, and would otherwise go unmentioned.
	if !opts.quiet && comp.diag != nil {
		for _, id := range comp.diag.SplitBacktracking {
			for k, pid := range spec.PatternIDs {
				if pid == id {
					warnNoCacheOnBacktracking(spec.Patterns[k])
				}
			}
		}
	}
	return comp
}

// warnNoCacheOnBacktracking reports a member the no-cache companion serves by
// the Backtracking find: its start-anywhere find cannot be built, or is past
// the tables' budget.
func warnNoCacheOnBacktracking(p *PatternInfo) {
	ref := patternRefFor(p)
	slog.Warn("Set member runs on Backtracking when no answer cache is offered",
		"pattern", ref.Name, "id", ref.ID,
		"effect", "an overlapping find with no cache (a raw caller, C with -DRX_SET_CACHE=0) searches it with the Backtracking find, which answers 'unknown' when memory cannot grow",
		"hint", "offer the answer cache, as every generated stub does")
}

// setSplitCandidates returns the members the split would serve — those not
// provably linear in a set — and how: the start-anywhere find where it can be
// built for the member, the Backtracking find where it cannot (an empty-width
// assertion, or an automaton over the limits).
func setSplitCandidates(spec SetSpec, opts CompileSetOptions) []splitCand {
	if !spec.HasFind() && spec.ScanAny == "" && spec.ScanAll == "" {
		return nil
	}
	var out []splitCand
	for i, p := range spec.Patterns {
		if !setMemberNeedsSplit(p, opts) {
			continue
		}
		if sa, ok := buildStartAnywherePasses(p.rp, splitPassOpts(p, opts), 0, align8, nil); ok {
			out = append(out, splitCand{idx: i, saBytes: sa.end})
		} else if btFindBuildable(p.rp) {
			out = append(out, splitCand{idx: i, bt: true})
		}
	}
	return out
}

// setMemberNeedsSplit applies the set's group-A rule — the bounded-walk
// clause, or the set's literal-anchored clause — and reports whether p fails
// it. A member that matches only at 0 is linear; one whose automaton cannot be
// built to be judged is not provably linear.
//
// The automaton is built for the JUDGEMENT under the larger of
// max_fallback_states and splitAnalysisStates: that option bounds the table a
// bucket walks at run time, not what the compiler may examine, and a member it
// puts on a Backtracking bucket (`a+` under max_fallback_states: 1) is still
// linear there when its automaton says so.
func setMemberNeedsSplit(p *PatternInfo, opts CompileSetOptions) bool {
	parsed, err := syntax.Parse(p.fullPattern, syntax.Perl)
	if err != nil {
		return false
	}
	stripCaptures(parsed)
	limit := max(opts.maxFallbackStates(), splitAnalysisStates)
	m, err := compile(p.rp, CompileOptions{MaxDFAStates: limit, ForceEngine: EngineDFA,
		LeftmostFirst: true, ByteMode: p.byteMode})
	if err != nil {
		return true
	}
	t := dfaTableFrom(m.(*dfa))
	if t.numStates > limit {
		return true
	}
	if isAnchoredFind(t) {
		return false
	}
	if _, bounded := failedWalkBound(t); bounded {
		return false
	}
	// The literal clause judges accepts without the context an assertion puts
	// on them, so it does not speak for a member that has one.
	if !hasEmptyWidthAssertion(parsed) && setLiteralMemberLinear(p) {
		return false
	}
	return true
}

// setLiteralMemberLinear is the set's own literal-anchored clause. A member
// placed in a LITERAL bucket is walked only from occurrences of its literal —
// backwards over a fixed-length prefix, forwards over the part after the
// literal. A walk that accepts has matched, and the gate skips the pattern's
// later occurrences inside the match; so what can make the forward walks
// quadratic is ONE walk crossing unboundedly many occurrences without
// accepting. When no walk can, each walk ends within a bounded number of
// occurrences past its own, and each byte is walked a bounded number of
// times. `union[ \t]+k00a+`, `union[ \t]+[a-z]{6}[0-9]{2}` (the literal can be
// read once, in the bounded tail) and `A="[a-z0-9]+"` qualify; `foo[a-z]+bar`
// (the `[a-z]+` loop reads `foo` over and over) does not, and neither does
// `[a-z]+@example\.com`, whose variable-length prefix routes it to a fallback
// bucket.
func setLiteralMemberLinear(p *PatternInfo) bool {
	if p.mandLit == nil || !p.splittable || len(p.mandLit.bytes) == 0 {
		return false
	}
	return !regexpCrossesLiteralUnboundedly(patternSuffixAST(p), p.mandLit.bytes)
}

// maxLiteralCrossingNodes bounds regexpCrossesLiteralUnboundedly's product
// graph; past it the answer is the safe "yes".
const maxLiteralCrossingNodes = 1 << 18

// regexpCrossesLiteralUnboundedly reports whether a walk of re's automaton
// through NON-ACCEPTING states can read lit arbitrarily many times: whether
// the product of those states with a matcher for lit has a cycle containing a
// completed occurrence. Unsure answers are true, the safe direction.
func regexpCrossesLiteralUnboundedly(re resolvedTree, lit []byte) bool {
	// syntax.Compile never returns a non-nil error (see its stdlib source).
	prog, _ := compileProg(re)
	d, ok := newDFA(prog, false, prog.dfaBuildCap())
	if !ok {
		return true
	}
	return dfaCrossesLiteralUnboundedly(dfaTableFrom(d), lit, false)
}

// dfaCrossesLiteralUnboundedly reports whether a walk of t can read lit
// arbitrarily many times: whether the product of t's states with a matcher for
// lit has a cycle containing a completed occurrence. throughAccepts lets the
// walk pass accepting states, as a walk no accept ends does; without it only
// non-accepting states count. Unsure answers are true, the safe direction.
func dfaCrossesLiteralUnboundedly(t *dfaTable, lit []byte, throughAccepts bool) bool {
	L := len(lit)
	if t.numStates*L > maxLiteralCrossingNodes {
		return true
	}
	// The literal matcher: KMP over lit. step[j][c] is the state after c from
	// j (0..L-1); reaching L completes an occurrence and continues from fail[L].
	fail := make([]int, L+1)
	fail[0] = -1
	for i := 1; i <= L; i++ {
		k := fail[i-1]
		for k >= 0 && lit[k] != lit[i-1] {
			k = fail[k]
		}
		fail[i] = k + 1
	}
	next := func(j int, c byte) (int, bool) {
		for j >= 0 && (j == L || lit[j] != c) {
			j = fail[j]
		}
		j++
		if j == L {
			return fail[L], true
		}
		return j, false
	}
	accepting := func(s int) bool {
		return !throughAccepts && (t.midAcceptStates[s] != 0 || t.acceptStates[s] != 0)
	}
	node := func(q, j int) int { return q*L + j }
	// The components of (state, matcher state) with the state non-accepting; an
	// edge that completes an occurrence inside one is a cycle that reads the
	// literal.
	n := t.numStates * L
	comp := sccs(n, 256, func(v int) bool { return !accepting(v / L) }, func(v, c int) int {
		q2 := t.transitions[v/L*256+c]
		if q2 < 0 {
			return -1
		}
		j2, _ := next(v%L, byte(c)) //nolint:gosec // a byte
		return node(q2, j2)
	})
	for v := 0; v < n; v++ {
		if comp[v] < 0 {
			continue
		}
		q, j := v/L, v%L
		for c := 0; c < 256; c++ {
			q2 := t.transitions[q*256+c]
			if q2 < 0 || accepting(q2) {
				continue
			}
			if j2, done := next(j, byte(c)); done && comp[node(q2, j2)] == comp[v] {
				return true
			}
		}
	}
	return false
}

// splitPassOpts is the CompileOptions a split member's two passes are built
// under: the set's state ceiling, and the member's own byte mode.
// splitShareKey names a split member's start-anywhere passes as
// splitPassOpts builds them (moduleGlobals.splitShare).
type splitShareKey struct {
	p      *PatternInfo
	states int
	mem    int
	notes  bool
}

// sharedSplit is one emitted split member's passes: their base and data.
type sharedSplit struct {
	base int32
	data []byte
}

func splitPassOpts(p *PatternInfo, opts CompileSetOptions) CompileOptions {
	return CompileOptions{MaxDFAStates: opts.dfaStatesOption(), ByteMode: p.byteMode, tableMemIdx: opts.TableMemIdx}
}

func align8(v int64) int64 { return (v + 7) &^ 7 }

// keepsOnDFA filters cands to the members this (unsplit) compile placed in a
// bucket. A member it dropped stays dropped: splitting it out would make the
// set report a pattern it does not otherwise serve. A member it put on a
// Backtracking bucket is split out on the Backtracking find: the bucket's
// visited set lasts one host call, so a drive whose other members match often
// re-walks the member's long failed walks on every call, while the merge's
// lower bound retires a member that cannot match.
func (cs *compiledSet) keepsOnDFA(spec SetSpec, cands []splitCand) []splitCand {
	inBucket, onBT := map[int]bool{}, map[int]bool{}
	for bi, bkt := range cs.buckets {
		for _, id := range cs.patternIDs[bi] {
			inBucket[id] = true
			if bkt.btFallback != nil {
				onBT[id] = true
			}
		}
	}
	var out []splitCand
	for _, c := range cands {
		id := spec.PatternIDs[c.idx]
		if !inBucket[id] {
			continue
		}
		if onBT[id] {
			c.bt = true
		}
		out = append(out, c)
	}
	return out
}

// needsSplit reports whether one of the unsplit set's non-anchored
// capabilities has nothing that makes it linear.
func (cs *compiledSet) needsSplit() bool {
	if cs.gatedFind() {
		return true
	}
	if cs.hasFind() && cs.overlapping && !cs.usesOverlapDP() {
		return true
	}
	for _, kind := range []setCapKind{capScanAny, capScanAll} {
		if cs.capName(kind) != "" && !cs.usesUnionScan(kind) && !cs.scanSwitch(kind) {
			return true
		}
	}
	return false
}

// capName is the export name of a scan capability, "" when not declared. Any
// other kind is a caller's mistake, refused rather than answered with a scan
// capability's name.
func (cs *compiledSet) capName(kind setCapKind) string {
	switch kind {
	case capScanAny:
		return cs.scanAny
	case capScanAll:
		return cs.scanAll
	}
	panic(fmt.Sprintf("compile: capName asked for capability %d, which is not a scan", kind))
}

// clone returns an independent copy of the allocator.
func (g *moduleGlobals) clone() *moduleGlobals {
	c := *g
	if g.inits != nil {
		c.inits = make(map[uint32]int32, len(g.inits))
		for k, v := range g.inits {
			c.inits[k] = v
		}
	}
	if g.suffixShare != nil {
		c.suffixShare = make(map[uint64][]sharedSuffix, len(g.suffixShare))
		for k, v := range g.suffixShare {
			c.suffixShare[k] = append([]sharedSuffix(nil), v...)
		}
	}
	if g.splitShare != nil {
		c.splitShare = make(map[splitShareKey][]sharedSplit, len(g.splitShare))
		for k, v := range g.splitShare {
			c.splitShare[k] = append([]sharedSplit(nil), v...)
		}
	}
	if g.i64 != nil {
		c.i64 = make(map[uint32]int64, len(g.i64))
		for k, v := range g.i64 {
			c.i64[k] = v
		}
	}
	return &c
}

// ── The scan pair's own union automaton ──────────────────────────────────

// scanUnionPlan is what planScanUnion decided.
type scanUnionPlan struct {
	target *SetSpec // the members the automaton covers; nil = none
	direct bool     // it IS the scan pair's body (members are split out)
	// counter: the frontend's scan bodies count their probes' walks and
	// switch to the automaton; their probes must stamp how far they walked.
	counter bool
}

// planScanUnion decides the scan pair's union automaton, by a trial build.
//
//   - Members split out: a union over EVERY member answers the scan pair on
//     its own — one linear pass, where the kept body plus one forward pass
//     per split member would cost a pass each.
//   - Otherwise, on a set with literal buckets and a member that is not
//     provably linear: a union over the set is what the frontend's work
//     counter switches to. A literal-less set is served by unionScan already.
//
// Whether the counter is actually emitted is settled later (buildScanUnion),
// once the frontend is final; this decides whether the probes stamp.
func planScanUnion(full, kept SetSpec, split []int, buckets []*bucket, nonLinear, btSplit bool) scanUnionPlan {
	if !nonLinear || (full.ScanAny == "" && full.ScanAll == "") {
		return scanUnionPlan{}
	}
	wide := setWideAll(full, buckets) || btSplit
	if len(split) > 0 && unionServesScan(buildUnionScanDFA(full, 0, false), full, wide) {
		return scanUnionPlan{target: &full, direct: true}
	}
	if len(kept.Patterns) == 0 || !hasLiteralBuckets(buckets) {
		return scanUnionPlan{}
	}
	if unionServesScan(buildUnionScanDFA(kept, 0, false), kept, wide) {
		return scanUnionPlan{target: &kept, counter: true}
	}
	return scanUnionPlan{}
}

// setWideAll is compiledSet.wideAll before the set exists.
func setWideAll(spec SetSpec, buckets []*bucket) bool {
	idSpace := spec.IDSpaceSize
	if idSpace <= 0 {
		for _, id := range spec.PatternIDs {
			if id+1 > idSpace {
				idSpace = id + 1
			}
		}
	}
	return idSpace > wideBitmapThreshold || hasBTBucketIn(buckets)
}

// unionServesScan reports whether u can answer every scan capability spec
// declares under the `_all` ABI wide selects — usesUnionScan's rule.
func unionServesScan(u *unionScanDFA, spec SetSpec, wide bool) bool {
	if u == nil {
		return false
	}
	if spec.ScanAll == "" {
		return true
	}
	if u.isWide() {
		return wide && u.midWordsOff >= 0
	}
	return wide == u.isLocal() // see usesUnionScan
}

// buildScanUnion builds the planned automaton at its real address, and
// allocates the counter's global when the frontend the set ended up with
// needs one.
func (cs *compiledSet) buildScanUnion(plan scanUnionPlan, ra *regionAlloc, opts CompileSetOptions) {
	if plan.target == nil {
		return
	}
	if plan.counter {
		served := true
		for _, kind := range []setCapKind{capScanAny, capScanAll} {
			if cs.capName(kind) != "" && !cs.usesUnionScan(kind) {
				served = false
			}
		}
		if served {
			return
		}
	}
	base := ra.Reserve("scan-union", 8)
	u := buildUnionScanDFA(*plan.target, base, false)
	if u == nil {
		// planScanUnion built the same automaton, so this cannot happen.
		panic("compile: the scan pair's union automaton was planned and then refused")
	}
	if u.tableEnd > base {
		ra.Commit(u.tableEnd)
	} else {
		ra.Skip()
	}
	cs.scanUnion = u
	cs.scanUnionDirect = plan.direct
	cs.scanUnionIDs = plan.target.PatternIDs
	for _, id := range plan.target.PatternIDs {
		if id < 64 {
			cs.scanUnionMask |= 1 << uint(id)
		}
	}
	if plan.counter {
		cs.scanSwWork = int32(opts.globals.AllocI64(0)) //nolint:gosec // a global index; i64, see emitAddWalk
		if cs.scanAll != "" {
			cs.scanSwMark = int32(opts.globals.AllocI64(0)) //nolint:gosec // a global index
		}
	}
	cs.diag.ScanUnion = &ScanUnionDiag{Direct: plan.direct, Counter: plan.counter,
		States: u.numStates, Wide: u.isWide()}
}

// scanSwitch reports whether kind's bucket body carries the work counter
// that switches to the scan pair's union automaton.
func (cs *compiledSet) scanSwitch(kind setCapKind) bool {
	return (kind == capScanAny || kind == capScanAll) && cs.capName(kind) != "" &&
		cs.scanUnion != nil && !cs.scanUnionDirect && cs.scanSwWork >= 0 && !cs.usesUnionScan(kind)
}

// ── Split members ─────────────────────────────────────────────────────────

// buildSplitMembers builds the split members' two passes, laying their tables
// out through ra, and the global the kept body reports its position in.
func (cs *compiledSet) buildSplitMembers(full SetSpec, split []splitCand, ra *regionAlloc, opts CompileSetOptions) {
	if len(split) == 0 {
		return
	}
	// A Backtracking member's frame stack and fallback region are run-time
	// scratch. When the set's bucket members keep regions for the whole host
	// call, a split member's scratch starts above them (btScratch.drive): the
	// merge wrapper calls the buckets and the split members in one call.
	var drive *btDrive
	if cs.btRegions != nil && cs.btRegions.hasDrive {
		drive = &cs.btRegions.drive
	}
	for _, c := range split {
		p := full.Patterns[c.idx]
		if c.bt {
			base := ra.Reserve("split-bt-member", 8)
			// Its budget lasts the member's search, across the set's calls,
			// in the member's own block, as a pattern's find keeps it.
			o := CompileOptions{ByteMode: p.byteMode, LikelyMode: opts.LikelyMode, BTWorkBudget: opts.BTWorkBudget, BTStackStart: opts.BTStackStart,
				tableMemIdx: opts.TableMemIdx, globals: opts.globals, btDrive: drive}
			bt, err := buildBTFindParts(p.rp, nil, findHintedMandatoryLit(p.rp, p.anchorLit), int64(base), &o)
			if err != nil {
				panic("compile: a split member Backtracking was classified to take refused it: " + err.Error())
			}
			ra.Commit(int32(bt.end)) //nolint:gosec // table addresses fit in i32
			cs.split = append(cs.split, splitMember{id: full.PatternIDs[c.idx], name: patternRefFor(p).Name, bt: &bt})
			cs.splitData = append(cs.splitData, bt.data...)
			cs.splitSegs += bt.segs
			continue
		}
		base := ra.Reserve("split-member", 8)
		// The member's own search, across the set's calls, keeps notes in a
		// block of its own: a member whose walks overran stays split, and its
		// search keeps the counter that arms the notes. Not a suffix member's:
		// its forward pass, the one that would keep them, never runs.
		suffix := splitMemberSuffix(p, opts)
		var nr *walkNotesReq
		if opts.globals != nil && !suffix {
			nr = &walkNotesReq{globals: opts.globals}
		}
		// Another set of the module may have split this member already — the
		// no-cache companion and a scan-only split copy both do: its passes
		// are then named at that set's base, when the data they would emit
		// there is the data already there (moduleGlobals.splitShare). url-guard
		// as an overlapping set carried one 491,008-byte forward table twice.
		key := splitShareKey{p: p, states: opts.dfaStatesOption(), mem: opts.TableMemIdx, notes: nr != nil}
		var sa startAnywherePasses
		reused := false
		if nr != nil {
			for _, sh := range opts.globals.splitShare[key] {
				g := opts.globals.clone()
				s2, ok := buildStartAnywherePasses(p.rp, splitPassOpts(p, opts), int64(sh.base), align8, &walkNotesReq{globals: g})
				if ok && bytes.Equal(s2.data, sh.data) {
					opts.globals.adopt(g)
					sa, reused = s2, true
					break
				}
			}
		}
		if reused {
			ra.Skip()
		} else {
			var ok bool
			sa, ok = buildStartAnywherePasses(p.rp, splitPassOpts(p, opts), int64(base), align8, nr)
			if !ok {
				panic("compile: a split member's start-anywhere find was classified buildable and then refused")
			}
			ra.Commit(int32(sa.end)) //nolint:gosec // table addresses fit in i32
			if nr != nil {
				if opts.globals.splitShare == nil {
					opts.globals.splitShare = map[splitShareKey][]sharedSplit{}
				}
				opts.globals.splitShare[key] = append(opts.globals.splitShare[key], sharedSplit{base: base, data: sa.data})
			}
		}
		cs.split = append(cs.split, splitMember{id: full.PatternIDs[c.idx], name: patternRefFor(p).Name, fwdBody: sa.fwdBody, revBody: sa.revBody, ctx: sa.ctx, notes: sa.fwdNotes,
			roundFrom: startRuleFor(p.rp) != startRuleNone, suffix: suffix})
		if suffix && cs.diag != nil {
			cs.diag.SplitSuffix = append(cs.diag.SplitSuffix, full.PatternIDs[c.idx])
		}
		if !reused {
			cs.splitData = append(cs.splitData, sa.data...)
			cs.splitSegs += sa.segs
		}
	}
	// Each member's overlapping answers in one backward pass, once its
	// searches have shown the drive needs them (program_sweep.go). Not in the
	// no-cache companion: it serves drives with no region to keep them in —
	// none offered, or one too small for the cache, which a generated stub
	// never hands over — so there it would be code that never runs.
	var sweepData []byte
	var sweepSegs int
	if !opts.noCache {
		cs.progSweep, sweepData, sweepSegs = placeProgramSweeps(full, split, ra)
	}
	cs.splitData = append(cs.splitData, sweepData...)
	cs.splitSegs += sweepSegs
	if cs.progSweep != nil && full.BatchFind {
		// The merge sits in the worker, which takes the gate pointer: the
		// entries in front of it leave the descriptor here.
		cs.keptDescGlobal = int32(opts.globals.Alloc()) //nolint:gosec // a global index
	}
	cs.mergeState = -1
	if len(cs.split) > splitMergeLocalMembers {
		// The merge's per-member state, in the table memory rather than in
		// four locals per member (mergeSlots).
		base := ra.Reserve("split-merge-state", 8)
		end := base + int32(len(cs.split)*splitMergeSlotBytes) //nolint:gosec // a small size
		ra.Commit(end)
		cs.mergeState = base
		// Declared in the data section, as the frame stack above is.
		cs.splitData = append(cs.splitData, appendDataSegment(nil, end-1, []byte{0})...)
		cs.splitSegs++
	}
	if cs.splitBlocks() {
		cs.splitSearch = opts.globals.Search()
		if cs.mergedWorker() {
			cs.splitBlocksGlobal = opts.globals.Alloc()
		}
	}
	cs.keptEmpty = len(cs.patternIDs) == 0
	if cs.hasFind() && !cs.keptEmpty {
		cs.keptPosGlobal = int32(opts.globals.Alloc()) //nolint:gosec // a global index
	}
}

// mergedCap reports whether kind's export is a merge wrapper over the kept
// body and the split members. A batching set's `find` is not: its export stays
// the wrapper over the shared worker, and the worker is merged instead
// (mergedWorker).
func (cs *compiledSet) mergedCap(kind setCapKind) bool {
	if len(cs.split) == 0 {
		return false
	}
	switch kind {
	case capFind:
		return !cs.batchFind
	case capScanAny, capScanAll:
		return !cs.scanUnionDirect
	}
	return false
}

// mergedWorker reports whether the shared per-position worker of a batching
// set is a merge over the bucket worker and the split members.
func (cs *compiledSet) mergedWorker() bool { return len(cs.split) > 0 && cs.batchFind }

// keptIDs is every global id the buckets serve.
func (cs *compiledSet) keptIDs() []int { return setPatternIDs(cs) }

// ── Function layout: appended after the Backtracking drivers ─────────────

// extraFnBaseOffset is the first function after the Backtracking drivers,
// where everything this file adds sits — so none of it moves an existing
// sub-index.
func (cs *compiledSet) extraFnBaseOffset() int { return cs.btFnBaseOffset() + cs.numBTFns }

// keptCaps is the merged capabilities that call a kept body, in capFns order.
func (cs *compiledSet) keptCaps() []setCapFn {
	if cs.keptEmpty {
		return nil
	}
	var out []setCapFn
	for _, c := range cs.capFns() {
		if cs.mergedCap(c.kind) && (c.kind != capFind || cs.keptCache == nil) {
			// With a kept-members set the merge calls ITS `find`, so the
			// bucket body for `find` is not emitted.
			out = append(out, c)
		}
	}
	return out
}

// switchCaps is the scan capabilities carrying the counter, in capFns order.
func (cs *compiledSet) switchCaps() []setCapFn {
	var out []setCapFn
	for _, c := range cs.capFns() {
		if cs.scanSwitch(c.kind) {
			out = append(out, c)
		}
	}
	return out
}

// keptFnOffset is the index of kind's kept body, or -1.
func (cs *compiledSet) keptFnOffset(kind setCapKind) int {
	for i, c := range cs.keptCaps() {
		if c.kind == kind {
			return cs.extraFnBaseOffset() + i
		}
	}
	return -1
}

// keptWorkerFnOffset is the index of the bucket worker a merged worker calls,
// or -1. It follows the kept capability bodies.
func (cs *compiledSet) keptWorkerFnOffset() int {
	if !cs.mergedWorker() || cs.keptEmpty {
		return -1
	}
	return cs.extraFnBaseOffset() + len(cs.keptCaps())
}

// keptWorkerCount is 1 when the kept worker exists, else 0.
func (cs *compiledSet) keptWorkerCount() int {
	if cs.keptWorkerFnOffset() >= 0 {
		return 1
	}
	return 0
}

// scanSwitchFnOffset is the index of the union body kind's counter switches
// to, or -1.
func (cs *compiledSet) scanSwitchFnOffset(kind setCapKind) int {
	for i, c := range cs.switchCaps() {
		if c.kind == kind {
			return cs.extraFnBaseOffset() + len(cs.keptCaps()) + cs.keptWorkerCount() + i
		}
	}
	return -1
}

// splitFnCount is how many functions member i contributes: its two passes,
// or its Backtracking find and — when it has them — that find's fallback and
// an embedded build's memo fallback (btFindParts.funcs).
func (cs *compiledSet) splitFnCount(i int) int {
	if bt := cs.split[i].bt; bt != nil {
		return bt.funcs()
	}
	return 2
}

// splitFwdOffset is member i's first function: its forward pass, or its
// Backtracking find. splitRevOffset is a start-anywhere member's backward
// pass, right after.
func (cs *compiledSet) splitFwdOffset(i int) int {
	off := cs.extraFnBaseOffset() + len(cs.keptCaps()) + cs.keptWorkerCount() + len(cs.switchCaps())
	for j := 0; j < i; j++ {
		off += cs.splitFnCount(j)
	}
	return off
}
func (cs *compiledSet) splitRevOffset(i int) int { return cs.splitFwdOffset(i) + 1 }

// extraFnCount is how many functions this file adds.
func (cs *compiledSet) extraFnCount() int {
	n := len(cs.keptCaps()) + cs.keptWorkerCount() + len(cs.switchCaps())
	for i := range cs.split {
		n += cs.splitFnCount(i)
	}
	if cs.progSweep != nil {
		n++ // the program sweep's one function (program_sweep.go)
	}
	return n + len(cs.trigHitMembers())
}

// trigHitFnOffset is the j-th trigHit function, after every other function
// this file adds.
func (cs *compiledSet) trigHitFnOffset(j int) int {
	return cs.extraFnBaseOffset() + cs.extraFnCount() - len(cs.trigHitMembers()) + j
}

// sweepFnOffset is the program sweep's function, after every split member's
// functions. -1 for a set with no sweep.
func (cs *compiledSet) sweepFnOffset() int {
	if cs.progSweep == nil {
		return -1
	}
	off := cs.splitFwdOffset(len(cs.split) - 1)
	return off + cs.splitFnCount(len(cs.split)-1)
}

// extraFnTypes lists the added functions' type indices, in layout order.
func (cs *compiledSet) extraFnTypes() []byte {
	var out []byte
	for _, c := range cs.keptCaps() {
		out = append(out, c.typeIdx)
	}
	if cs.keptWorkerCount() > 0 {
		out = append(out, byte(cs.workerTypeIdx()))
	}
	for _, c := range cs.switchCaps() {
		out = append(out, c.typeIdx)
	}
	for i, sm := range cs.split {
		if sm.bt != nil {
			for j := 0; j < cs.splitFnCount(i); j++ {
				out = append(out, setTypeI32I32ToI64)
			}
			continue
		}
		if sm.ctx {
			out = append(out, setTypeI32I32ToI32, setTypeI32x3ToI32)
			continue
		}
		out = append(out, setTypeI32I32ToI32, setTypeI32I32ToI32)
	}
	if cs.progSweep != nil {
		out = append(out, setTypeI32x5ToI32)
	}
	for range cs.trigHitMembers() {
		out = append(out, setTypeI32x3ToI32)
	}
	return out
}

// scanUnionBody is the union automaton's body for a scan capability.
func (cs *compiledSet) scanUnionBody(kind setCapKind, tableMemIdx int) []byte {
	if cs.scanUnion.isWide() {
		return emitUnionScanWideBody(cs.scanUnion, kind, tableMemIdx, cs.unionSkipLNM)
	}
	return emitUnionScanBody(cs.scanUnion, kind, cs.scanUnion.bodyMask(cs.scanUnionMask, cs.scanUnionIDs), tableMemIdx, cs.unionSkipLNM)
}

// ── The merge wrappers ────────────────────────────────────────────────────

// emitSplitFindBody is a split set's exported `find`: the kept body (keptIdx,
// -1 for none) merged with the split members' start-anywhere finds (fwd[i],
// rev[i]). Same signature and contract as the kept body. See the file header
// for the algorithm; the transactional rule is `find`'s: a position that does
// not fit records no gate for any pattern, kept or split.
//
// worker selects the other shape: the per-position WORKER a batching set's
// `find` and batch entry share, merged the same way. It
// takes the gate pointer itself rather than the descriptor, calls the kept
// WORKER, and carries the worker's trailing argument through the batch
// resume rules: gated, `batch_mode` — 1 records a gate for every match
// DELIVERED (index < cap) even when the position overflows, so re-entering
// the position yields exactly the rest; overlapping, `skip` — the first k
// matches of the position are not written. Within a position the kept
// buckets' matches come first, then the split members' in id order, so a
// match's index is the same on every call.
func emitSplitFindBody(cs *compiledSet, keptIdx int, fwd, rev []int, worker bool) []byte {
	const (
		pPtr = iota
		pLen
		pFrom
		pDesc // the gate pointer itself when worker
		pOut
		pCap
		pMode // worker only: batch_mode (gated) or skip (overlapping)
	)
	nparams := uint32(6)
	if worker {
		nparams = 7
	}
	gated := cs.gatedFind()
	m := len(cs.split)
	a := newLocalAlloc(nparams)
	lGate, lK, lS, lR := a.I32(), a.I32(), a.I32(), a.I32()
	lU := a.I32() // how many of the kept body's report gates to undo
	lKeptPos, lKeptDone, lBest, lBestLb := a.I32(), a.I32(), a.I32(), a.I32()
	lQ, lE, lSt, lN, lIdx, lTmp, lDead, lV := a.I32(), a.I32(), a.I32(), a.I32(), a.I32(), a.I32(), a.I32(), a.I32()
	// The FAST PATH (139 finding 1): when no split member may start before K,
	// the kept body runs first, and an answer of its that starts before every
	// split member's lower bound is returned at once — no selection loop, no
	// bookkeeping after it. The exported `find` only, with no sparse counter,
	// kept-members cache set or program sweep: the shapes it was measured on
	// (WAF and example sets, dense kept-only input up to −10.8% fuel).
	fast := keptIdx >= 0 && !worker && cs.sparseCtr == nil && cs.progSweep == nil && cs.keptCache == nil
	var lMin byte
	if fast {
		lMin = a.I32() // the smallest split member lower bound
	}
	// The triggers (see "Triggers"): the members that have one, by index.
	var trigK []int
	if gated && keptIdx >= 0 && cs.keptCache == nil && cs.progSweep == nil && cs.sparseCtr == nil {
		for k, sm := range cs.split {
			if cs.isTrigger(sm.id) {
				trigK = append(trigK, k)
			}
		}
	}
	var lTw, lTi, lTa byte
	if len(trigK) > 0 {
		lTw, lTi, lTa = a.I32(), a.I32(), a.I32()
	}
	// The members' search blocks, and the search global's value at entry,
	// restored after every member call: the global belongs to whoever calls
	// the module next. Byte-indexed, so allocated before the per-member
	// locals, whose count grows with the set.
	notes := cs.splitBlocks()
	var lBlocks, lSaved byte
	if notes {
		lBlocks, lSaved = a.I32(), a.I32()
	}
	// A counted sparse bucket's handover: the exported merge does it; the
	// merge in a batching set's worker slot leaves it to the batch entry and
	// the find wrapper in front of the worker.
	sparse := cs.sparseCtr != nil && !worker
	var lBlk0 byte
	if sparse {
		lBlk0 = a.I32()
	}
	// The program sweep's (program_sweep.go): the caller's cache region and
	// its length, whether this call has located the sweep's part of it, and
	// the locals emitSweepArea fills. Byte-indexed ones before the per-member
	// locals, as above.
	var lSwRegion, lSwRegionLen, lSwLocated byte
	var swGeo sweepGeo
	if cs.progSweep != nil {
		lSwRegion, lSwRegionLen, lSwLocated = a.I32(), a.I32(), a.I32()
		swGeo = sweepGeo{region: lSwRegion, regionLen: lSwRegionLen}
		swGeo.area, swGeo.k, swGeo.rows, swGeo.off, swGeo.nb = uint32(a.I32()), uint32(a.I32()), uint32(a.I32()), uint32(a.I32()), uint32(a.I32())
		swGeo.m64, swGeo.k64, swGeo.b64 = uint32(a.I64()), uint32(a.I64()), uint32(a.I64())
	}
	swIdx := cs.sweepIdx
	// The Unicode start rule's scratch, for rounding a member's search
	// position (splitMember.roundFrom).
	var u8 utf8StartLocals
	for _, sm := range cs.split {
		if sm.roundFrom {
			u8 = utf8StartLocals{ptr: pPtr, len: pLen, pos: uint32(lQ), c: uint32(a.I32()), k: uint32(a.I32()), n: uint32(a.I32())}
			break
		}
	}
	// Four values per member — its lower bound, the start and end of its
	// answer, its done flag — in four locals each, or past
	// splitMergeLocalMembers in the set's merge state region; every
	// reference to one goes through lw.
	lLb, lSk, lTk, lDone := make([]mslot, m), make([]mslot, m), make([]mslot, m), make([]mslot, m)
	var lSlot byte
	if cs.mergeState >= 0 {
		lSlot = a.I32()
		for k := 0; k < m; k++ {
			at := uint32(cs.mergeState) + uint32(k*splitMergeSlotBytes) //nolint:gosec // a table address
			lLb[k], lSk[k], lTk[k], lDone[k] = mslot{mem: true, addr: at}, mslot{mem: true, addr: at + 4},
				mslot{mem: true, addr: at + 8}, mslot{mem: true, addr: at + 12}
		}
	} else {
		for k := 0; k < m; k++ {
			lLb[k], lSk[k], lTk[k], lDone[k] = mslot{local: a.I32W()}, mslot{local: a.I32W()}, mslot{local: a.I32W()}, mslot{local: a.I32W()}
		}
	}
	// Per trigger: whether the kept answer held its tuple, and its gate
	// while a kept call runs without it.
	lTf, lTsv := make([]mslot, len(trigK)), make([]mslot, len(trigK))
	for j := range trigK {
		lTf[j], lTsv[j] = mslot{local: a.I32W()}, mslot{local: a.I32W()}
	}
	// A Backtracking member's search answers one i64: (start << 32) | end.
	var lR64 mslot
	for _, sm := range cs.split {
		if sm.bt != nil {
			lR64 = mslot{local: a.I64W()}
			break
		}
	}
	lw := func(b []byte, op byte, s mslot) []byte {
		if !s.mem {
			return utils.AppendULEB128(append(b, op), s.local)
		}
		switch op {
		case 0x20: // get
			return appendTableLoad32(append(b, 0x41, 0x00), cs.tableMemIdx, s.addr)
		case 0x21: // set
			b = append(b, 0x21, lSlot, 0x41, 0x00, 0x20, lSlot)
			return appendTableStore32(b, cs.tableMemIdx, s.addr)
		default: // tee
			b = append(b, 0x21, lSlot, 0x41, 0x00, 0x20, lSlot)
			b = appendTableStore32(b, cs.tableMemIdx, s.addr)
			return append(b, 0x20, lSlot)
		}
	}
	// pushSkip pushes how many of the position's first matches are not
	// written: the overlapping worker's `skip`, 0 everywhere else.
	pushSkip := func(b []byte) []byte {
		if worker && !gated {
			return append(b, 0x20, pMode)
		}
		return append(b, 0x41, 0x00)
	}
	// setUndo sets lU: the kept body's report gates are recorded for the
	// matches it DELIVERED under batch_mode, for the whole position or none
	// otherwise (`find`'s transactional rule).
	setUndo := func(b []byte) []byte {
		if worker {
			// batch_mode: min(r, cap) — select's first operand wins when
			// the mode is non-zero.
			b = append(b, 0x20, lR, 0x20, pCap, 0x20, lR, 0x20, pCap, 0x49, 0x1B)
		}
		b = append(b, 0x20, lR, 0x20, pCap, 0x4C) // r <= cap
		b = append(b, 0x04, 0x7F, 0x20, lR, 0x05, 0x41, 0x00, 0x0B)
		if worker {
			b = append(b, 0x20, pMode, 0x1B)
		}
		return append(b, 0x21, lU)
	}
	kept := keptIdx >= 0
	keptIDs := cs.keptIDs()
	loadGate := func(b []byte, id int) []byte {
		b = append(b, 0x20, lGate, 0x28, 0x02)
		return utils.AppendULEB128(b, uint32(id*4)) //nolint:gosec // an id offset
	}
	storeGate := func(b []byte, id int, val func([]byte) []byte) []byte {
		b = append(b, 0x20, lGate)
		b = val(b)
		b = append(b, 0x36, 0x02)
		return utils.AppendULEB128(b, uint32(id*4)) //nolint:gosec // an id offset
	}
	// gate[id] = max(gate[id], local v), unsigned.
	raiseGate := func(b []byte, id int, v byte) []byte {
		b = loadGate(b, id)
		b = append(b, 0x20, v, 0x49, 0x04, 0x40) // gate < v
		b = storeGate(b, id, func(b []byte) []byte { return append(b, 0x20, v) })
		return append(b, 0x0B)
	}
	// For the first lU tuples the kept body wrote, gate[id] = local v: undoes
	// the report gates it recorded for them.
	undoKept := func(b []byte, v byte) []byte {
		b = append(b, 0x41, 0x00, 0x21, lIdx)
		b = append(b, 0x02, 0x40, 0x03, 0x40) // block, loop
		b = append(b, 0x20, lIdx, 0x20, lU, 0x4E, 0x0D, 0x01)
		b = append(b, 0x20, lGate)
		b = append(b, 0x20, pOut, 0x20, lIdx, 0x41, abi.SetMatchTupleBytes, 0x6C, 0x6A)
		b = append(b, 0x28, 0x02, 0x00) // id
		b = append(b, 0x41, 0x02, 0x74, 0x6A)
		b = append(b, 0x20, v, 0x36, 0x02, 0x00)
		b = append(b, 0x20, lIdx, 0x41, 0x01, 0x6A, 0x21, lIdx)
		b = append(b, 0x0C, 0x00, 0x0B, 0x0B)
		return b
	}

	isTrig := func(id int) bool { return len(trigK) > 0 && cs.isTrigger(id) }
	// trigger runs after a kept call that answered r (lR), 0 <= r <= cap,
	// all of its tuples at the kept position. With r = 0 there is no trigger
	// from K on, so a trigger member not yet run cannot match. Otherwise its
	// trigger's tuple is taken out of the answer and becomes its lower bound;
	// none there proves it cannot start before the position after. A member
	// already run keeps its own answer's gate. An answer of triggers alone
	// says no other kept member starts up to the position: the kept body
	// runs again, past it.
	trigger := func(b []byte) []byte {
		b = append(b, 0x20, lR, 0x45, 0x04, 0x40) // r == 0: if
		for _, k := range trigK {
			b = append(lw(b, 0x20, lDone[k]), 0x45, 0x04, 0x40)
			b = lw(append(b, 0x41, 0x01), 0x21, lDone[k])
			b = storeGate(b, cs.split[k].id, func(b []byte) []byte { return append(b, 0x20, lDead) })
			b = append(b, 0x0B)
		}
		b = append(b, 0x05)
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, uint32(cs.keptPosGlobal)) //nolint:gosec // a global index
		b = append(b, 0x21, lTa)
		for j := range trigK {
			b = lw(append(b, 0x41, 0x00), 0x21, lTf[j])
		}
		// Compact the answer: every tuple but a trigger's, in order.
		b = append(b, 0x41, 0x00, 0x21, lTw, 0x41, 0x00, 0x21, lTi)
		b = append(b, 0x02, 0x40, 0x03, 0x40)
		b = append(b, 0x20, lTi, 0x20, lR, 0x4F, 0x0D, 0x01) // i >= r: out
		b = append(b, 0x20, pOut, 0x20, lTi, 0x41, abi.SetMatchTupleBytes, 0x6C, 0x6A, 0x28, 0x02, 0x00, 0x21, lTmp)
		for j, k := range trigK {
			b = append(b, 0x20, lTmp, 0x41)
			b = utils.AppendSLEB128(b, int32(cs.split[k].id)) //nolint:gosec // a pattern id
			b = append(b, 0x46, 0x04, 0x40)
			b = lw(append(b, 0x41, 0x01), 0x21, lTf[j])
			b = append(b, 0x05)
		}
		for off := byte(0); off < abi.SetMatchTupleBytes; off += 4 {
			b = append(b, 0x20, pOut, 0x20, lTw, 0x41, abi.SetMatchTupleBytes, 0x6C, 0x6A)
			b = append(b, 0x20, pOut, 0x20, lTi, 0x41, abi.SetMatchTupleBytes, 0x6C, 0x6A, 0x28, 0x02, off)
			b = append(b, 0x36, 0x02, off)
		}
		b = append(b, 0x20, lTw, 0x41, 0x01, 0x6A, 0x21, lTw)
		for range trigK {
			b = append(b, 0x0B)
		}
		b = append(b, 0x20, lTi, 0x41, 0x01, 0x6A, 0x21, lTi, 0x0C, 0x00, 0x0B, 0x0B)
		b = append(b, 0x20, lTw, 0x21, lR)
		b = append(b, 0x20, lTa, 0x41, 0x01, 0x6A, 0x22, lTi, 0x41, 0x01, 0x74, 0x21, lTw) // i = T+1, w = 2(T+1)
		for j, k := range trigK {
			t := cs.split[k].id
			b = lw(b, 0x20, lDone[k])
			b = append(b, 0x04, 0x40) // already run: if
			b = lw(b, 0x20, lTf[j])
			b = append(b, 0x04, 0x40)
			b = storeGate(b, t, func(b []byte) []byte {
				b = append(lw(b, 0x20, lSk[k]), 0x41, 0x01, 0x74)
				b = append(b, 0x20, lDead)
				return append(lw(b, 0x20, lSk[k]), 0x41, 0x7F, 0x47, 0x1B) // sk != -1 ? 2sk : dead
			})
			b = append(b, 0x0B)
			b = append(b, 0x05)
			b = lw(b, 0x20, lTf[j])
			b = append(b, 0x04, 0x40) // its trigger at T: the bound is T
			b = storeGate(b, t, func(b []byte) []byte { return append(b, 0x20, lTa, 0x41, 0x01, 0x74) })
			b = lw(append(b, 0x20, lTa), 0x21, lLb[k])
			b = append(b, 0x05) // none up to T: the bound is past it
			b = append(lw(b, 0x20, lLb[k]), 0x20, lTi, 0x49, 0x04, 0x40)
			b = lw(append(b, 0x20, lTi), 0x21, lLb[k])
			b = append(b, 0x0B)
			b = raiseGate(b, t, lTw)
			b = append(b, 0x0B, 0x0B)
		}
		b = append(b, 0x20, lR, 0x45, 0x04, 0x40) // triggers alone: if
		b = append(b, 0x41, 0x00, 0x21, lKeptDone, 0x20, lTi, 0x21, lK)
		for _, id := range keptIDs {
			if !isTrig(id) {
				b = raiseGate(b, id, lTw)
			}
		}
		b = append(b, 0x0B)
		b = append(b, 0x0B) // r == 0 else
		return b
	}
	// keptCall calls the kept body from K, leaving its answer in lR, marking
	// it run, and passing an error on. With triggers its first call is
	// TRANSACTIONAL (no gate recorded unless the position fits): a position
	// over the buffer is asked again with every trigger's gate dead — its
	// tuple must not count — and the trigger members keep their bounds.
	keptCall := func(b []byte, call func(b []byte, first bool) []byte) []byte {
		b = call(b, len(trigK) > 0)
		b = append(b, 0x22, lR, 0x41, 0x00, 0x48, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B) // error: pass it on
		b = append(b, 0x41, 0x01, 0x21, lKeptDone)
		if len(trigK) == 0 {
			return b
		}
		b = append(b, 0x20, lR, 0x20, pCap, 0x4A, 0x04, 0x40) // r > cap: if
		for j, k := range trigK {
			b = lw(loadGate(b, cs.split[k].id), 0x21, lTsv[j])
			b = storeGate(b, cs.split[k].id, func(b []byte) []byte { return append(b, 0x20, lDead) })
		}
		b = call(b, false)
		b = append(b, 0x21, lR)
		for j, k := range trigK {
			b = storeGate(b, cs.split[k].id, func(b []byte) []byte { return lw(b, 0x20, lTsv[j]) })
		}
		b = append(b, 0x20, lR, 0x41, 0x00, 0x48, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B)
		b = append(b, 0x05)
		b = trigger(b)
		return append(b, 0x0B)
	}

	var b []byte
	b = a.EmitDecls(b)

	if worker {
		b = append(b, 0x20, pDesc, 0x21, lGate)
		if notes {
			// The wrapper in front of the worker read the descriptor.
			b = append(b, 0x23)
			b = utils.AppendULEB128(b, cs.splitBlocksGlobal)
			b = append(b, 0x21, lBlocks)
		}
	} else {
		// The descriptor: check the magic, take the gate pointer.
		b = cs.emitScratchMagicCheck(b, pDesc, lTmp)
		b = append(b, 0x20, pDesc, 0x28, 0x02, abi.FindScratchGateOff, 0x21, lGate)
		if notes {
			b = cs.emitScratchBlocks(b, pDesc)
			if base := cs.blocksBase(); base > 0 {
				// Past the blocks before the set's own, or 0 with no blocks.
				b = append(b, 0x22, lBlocks, 0x41)
				b = utils.AppendSLEB128(b, int32(base*abi.SearchBlockBytes)) //nolint:gosec // a small offset
				b = append(b, 0x6A, 0x41, 0x00, 0x20, lBlocks, 0x1B)
			}
			b = append(b, 0x21, lBlocks)
		}
	}
	if notes {
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, cs.splitSearch)
		b = append(b, 0x21, lSaved)
	}
	if cs.progSweep != nil {
		// The cache region the sweep's answers live after: the descriptor's,
		// from the global a batching set's entries leave it in.
		desc := func(b []byte) []byte {
			if worker {
				b = append(b, 0x23)
				return utils.AppendULEB128(b, uint32(cs.keptDescGlobal)) //nolint:gosec // a global index
			}
			return append(b, 0x20, pDesc)
		}
		b = desc(b)
		b = ld32(b, abi.FindScratchCacheLenOff)
		b = append(b, 0x22, lSwRegionLen, 0x04, 0x7F)
		b = desc(b)
		b = ld32(b, abi.FindScratchCacheOff)
		b = append(b, 0x05, 0x41, 0x00, 0x0B)
		b = append(b, 0x21, lSwRegion)
		// A cache shorter than its 48-byte header is malformed (-4), as in
		// the kept members' find. A lazy header marked wanted — a program
		// sweep asked for the region it does not have yet (emitSweptMember) —
		// is answered at the start of the call, with nothing delivered
		// (abi.OverlapCacheWanted).
		b = append(b, 0x20, lSwRegion, 0x04, 0x40) // region != 0: if
		b = append(b, 0x20, lSwRegionLen, 0x41)
		b = utils.AppendSLEB128(b, int32(ckptHdrBytes))
		b = append(b, 0x49, 0x04, 0x40, 0x41) // len < header: if
		b = utils.AppendSLEB128(b, int32(abi.OverlapCacheMalformed))
		b = append(b, 0x0F, 0x0B)
		b = emitLazyIs(b, lSwRegion, abi.OverlapCacheWantedMark)
		b = append(b, 0x04, 0x40, 0x41)
		b = utils.AppendSLEB128(b, int32(abi.OverlapCacheWanted))
		b = append(b, 0x0F, 0x0B, 0x0B)
	}
	callComp := func(b []byte) []byte {
		b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, pFrom, 0x20, pDesc, 0x20, pOut, 0x20, pCap, 0x10)
		return utils.AppendULEB128(b, uint32(cs.companionFindIdx)) //nolint:gosec
	}
	if sparse {
		// The sparse counter's handover is done HERE, not by a wrapper in the
		// kept body's slot: one wrapper per call (findWrapped).
		b = cs.emitScratchBlocks(b, pDesc)
		b = append(b, 0x21, lBlk0)
		b = cs.sparseCtr.emitEnter(b, lBlk0,
			func(b []byte) []byte { return append(b, 0x20, pFrom) },
			callComp)
	}
	// from > len answers nothing.
	b = append(b, 0x20, pFrom, 0x20, pLen, 0x4B, 0x04, 0x40, 0x41, 0x00, 0x0F, 0x0B)
	b = append(b, 0x20, pLen, 0x41, 0x01, 0x74, 0x41, 0x02, 0x6A, 0x21, lDead) // 2*len + 2

	// K: nothing kept starts before max(from, min gate >> 1).
	b = append(b, 0x41, 0x7F, 0x21, lK)
	if kept {
		for _, id := range keptIDs {
			b = loadGate(b, id)
			b = append(b, 0x41, 0x01, 0x76, 0x22, lTmp) // >> 1
			b = append(b, 0x20, lK, 0x49, 0x04, 0x40, 0x20, lTmp, 0x21, lK, 0x0B)
		}
		b = append(b, 0x20, lK, 0x20, pFrom, 0x49, 0x04, 0x40, 0x20, pFrom, 0x21, lK, 0x0B)
	}
	// Each split member's lower bound, and its done flag.
	for k, sm := range cs.split {
		b = loadGate(b, sm.id)
		b = lw(append(b, 0x41, 0x01, 0x76), 0x22, lLb[k])
		b = append(lw(append(b, 0x20, pFrom, 0x49, 0x04, 0x40, 0x20, pFrom), 0x21, lLb[k]), 0x0B)
		b = lw(append(b, 0x41, 0x00), 0x21, lDone[k])
		b = lw(append(b, 0x41, 0x7F), 0x21, lSk[k])
	}
	b = append(b, 0x41, 0x7F, 0x21, lS)
	b = append(b, 0x41, 0x00, 0x21, lR)
	b = append(b, 0x41, 0x7F, 0x21, lKeptPos)
	if kept {
		b = append(b, 0x41, 0x00, 0x21, lKeptDone)
	} else {
		b = append(b, 0x41, 0x01, 0x21, lKeptDone)
	}

	if fast {
		b = append(b, 0x41, 0x7F, 0x21, lMin)
		for k := range cs.split {
			b = append(lw(b, 0x20, lLb[k]), 0x20, lMin, 0x49, 0x04, 0x40) // lb < min
			b = append(lw(b, 0x20, lLb[k]), 0x21, lMin, 0x0B)
		}
		b = append(b, 0x20, lK, 0x20, lMin, 0x4D, 0x04, 0x40) // K <= min: if
		b = keptCall(b, func(b []byte, _ bool) []byte {
			b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, lK, 0x20, pDesc, 0x20, pOut, 0x20, pCap, 0x10)
			return utils.AppendULEB128(b, uint32(keptIdx)) //nolint:gosec // a function index
		})
		if len(trigK) > 0 {
			// The triggers moved bounds: the smallest again.
			b = append(b, 0x41, 0x7F, 0x21, lMin)
			for k := range cs.split {
				b = append(lw(b, 0x20, lLb[k]), 0x20, lMin, 0x49, 0x04, 0x40)
				b = append(lw(b, 0x20, lLb[k]), 0x21, lMin, 0x0B)
			}
		}
		b = append(b, 0x20, lR, 0x04, 0x40) // a match: S is its start
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, uint32(cs.keptPosGlobal)) //nolint:gosec // a global index
		b = append(b, 0x22, lKeptPos, 0x21, lS)
		b = append(b, 0x20, lKeptPos, 0x20, lMin, 0x49, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B) // before every split bound: return it
		b = append(b, 0x0B, 0x0B)
	}

	// The selection loop: process the unprocessed candidate with the smallest
	// lower bound, while that bound is at or before the best start so far.
	b = append(b, 0x02, 0x40, 0x03, 0x40) // block $exit, loop $sel
	b = append(b, 0x41, 0x7F, 0x21, lBest, 0x41, 0x7F, 0x21, lBestLb)
	consider := func(b []byte, doneLocal, lbLocal mslot, idx int32) []byte {
		b = append(lw(b, 0x20, doneLocal), 0x45)
		b = append(lw(b, 0x20, lbLocal), 0x20, lS, 0x4D, 0x71) // lb <= S
		b = append(lw(b, 0x20, lbLocal), 0x20, lBestLb, 0x49, 0x71)
		b = append(b, 0x04, 0x40, 0x41)
		b = utils.AppendSLEB128(b, idx)
		b = append(lw(append(b, 0x21, lBest), 0x20, lbLocal), 0x21, lBestLb, 0x0B)
		return b
	}
	if kept {
		b = consider(b, mslot{local: uint32(lKeptDone)}, mslot{local: uint32(lK)}, int32(m)) //nolint:gosec // a small count
	}
	for k := 0; k < m; k++ {
		b = consider(b, lDone[k], lLb[k], int32(k)) //nolint:gosec // a small count
	}
	b = append(b, 0x20, lBest, 0x41, 0x7F, 0x46, 0x0D, 0x01) // none → $exit

	keptWorker := func(b []byte, skip func([]byte) []byte) []byte {
		b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, lK, 0x20, pDesc, 0x20, pOut, 0x20, pCap)
		b = skip(b)
		b = append(b, 0x10)
		return utils.AppendULEB128(b, uint32(keptIdx)) //nolint:gosec // a function index
	}
	if kept {
		b = append(b, 0x20, lBest, 0x41)
		b = utils.AppendSLEB128(b, int32(m)) //nolint:gosec // a small count
		b = append(b, 0x46, 0x04, 0x40)
		switch {
		case worker && cs.keptCache != nil:
			// The kept members' own set answers a position the batch entry
			// starts (skip 0) from the cache; a position it does not fit
			// whole is the batch entry's to decide (emitKeptCacheEntry), and
			// one it resumes is the kept bucket worker's, which walks.
			b = append(b, 0x20, pMode, 0x45, 0x04, 0x7F) // skip == 0: if (result i32)
			b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, lK, 0x23)
			b = utils.AppendULEB128(b, uint32(cs.keptDescGlobal)) //nolint:gosec // a global index
			b = append(b, 0x20, pOut, 0x20, pCap, 0x10)
			b = utils.AppendULEB128(b, uint32(cs.keptCacheFindIdx)) //nolint:gosec // a function index
			b = append(b, 0x22, lR, 0x20, pCap, 0x4A)               // r > cap (an error is negative)
			b = append(b, 0x04, 0x40)
			b = append(b, 0x23)
			b = utils.AppendULEB128(b, uint32(cs.keptBatchGlobal)) //nolint:gosec // a global index
			b = append(b, 0x41, keptBatchWhole, 0x46, 0x04, 0x40)
			b = i32c(b, keptNoFitSentinel)
			b = append(b, 0x0F, 0x0B)
			b = append(b, 0x23)
			b = utils.AppendULEB128(b, uint32(cs.keptBatchGlobal)) //nolint:gosec // a global index
			b = append(b, 0x41, keptBatchPartial, 0x46, 0x04, 0x40)
			b = keptWorker(b, func(b []byte) []byte { return append(b, 0x41, 0x00) })
			b = append(b, 0x21, lR, 0x0B)
			b = append(b, 0x0B)
			b = append(b, 0x20, lR)
			b = append(b, 0x05) // else: resuming inside the position
			b = keptWorker(b, func(b []byte) []byte { return append(b, 0x20, pMode) })
			b = append(b, 0x0B)
		case worker && len(trigK) > 0:
			// The transactional first call is batch_mode 0.
			b = keptCall(b, func(b []byte, first bool) []byte {
				return keptWorker(b, func(b []byte) []byte {
					if first {
						return append(b, 0x41, 0x00)
					}
					return append(b, 0x20, pMode)
				})
			})
		case worker:
			b = keptWorker(b, func(b []byte) []byte { return append(b, 0x20, pMode) })
		case len(trigK) > 0:
			b = keptCall(b, func(b []byte, _ bool) []byte { return keptWorker(b, func(b []byte) []byte { return b }) })
		default:
			// With a kept-members set (keptCacheSet) this is its
			// cache-reading `find`, which takes the descriptor this wrapper
			// was given.
			b = keptWorker(b, func(b []byte) []byte { return b })
		}
		if sparse {
			// The counter tripped: this call and the rest of the drive go to
			// the split copy, from this call's own `from`.
			b = append(b, 0x22, lR, 0x41)
			b = utils.AppendSLEB128(b, sparseHandoverSentinel)
			b = append(b, 0x46, 0x04, 0x40)
			b = emitSparseSwitch(b, lBlk0)
			b = callComp(b)
			b = append(b, 0x0F, 0x0B)
			b = append(b, 0x20, lR)
		}
		if len(trigK) == 0 {
			b = append(b, 0x22, lR, 0x41, 0x00, 0x48, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B) // error: pass it on
			b = append(b, 0x41, 0x01, 0x21, lKeptDone)
		}
		b = append(b, 0x20, lR, 0x04, 0x40)
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, uint32(cs.keptPosGlobal)) //nolint:gosec // a global index
		b = append(b, 0x22, lKeptPos, 0x20, lS, 0x49, 0x04, 0x40, 0x20, lKeptPos, 0x21, lS, 0x0B)
		b = append(b, 0x0B)
		b = append(b, 0x0C, 0x01, 0x0B) // continue $sel; end if
	}
	for k, sm := range cs.split {
		b = append(b, 0x20, lBest, 0x41)
		b = utils.AppendSLEB128(b, int32(k)) //nolint:gosec // a small count
		b = append(b, 0x46, 0x04, 0x40)
		b = lw(append(b, 0x41, 0x01), 0x21, lDone[k])
		b = append(lw(b, 0x20, lLb[k]), 0x21, lQ)
		b = append(b, 0x02, 0x40, 0x03, 0x40) // block $found, loop $retry
		// search is the member's own search from q, leaving its answer in lSt
		// and lE; with none it runs onNone, records the member done and
		// branches `depth` out to $found.
		search := func(b []byte, depth byte, onNone func([]byte) []byte) []byte {
			if sm.roundFrom {
				b = emitUTF8Start(b, u8, nil) // q up to a start position
			}
			if sm.bt != nil {
				// The Backtracking find from q: (start << 32) | end, -1 for no
				// match, or its "gave up" error, which is this call's answer.
				b = append(b, 0x20, lQ, 0x20, pLen, 0x4B)
				b = append(b, 0x04, 0x7E, 0x42, 0x7F, 0x05) // if (i64) -1 else
				b = append(b, 0x20, lQ)
				b = emitFindFromSetFromStack(b)
				b = cs.emitMemberBlock(b, k, lBlocks)
				b = append(b, 0x20, pPtr, 0x20, pLen, 0x10)
				b = utils.AppendULEB128(b, uint32(fwd[k])) //nolint:gosec // a function index
				b = cs.emitRestoreSearch(b, k, lSaved)
				b = append(b, 0x0B)
				b = lw(b, 0x22, lR64)
				b = append(b, 0x42, 0x00, 0x53, 0x04, 0x40) // r < 0
				b = append(lw(b, 0x20, lR64), 0x42, 0x7F, 0x53, 0x04, 0x40)
				b = append(lw(b, 0x20, lR64), 0xA7, 0x0F, 0x0B) // r < -1: pass the error on
				b = onNone(b)
				b = storeGate(b, sm.id, func(b []byte) []byte { return append(b, 0x20, lDead) })
				b = append(b, 0x0C, depth, 0x0B) // br $found (with sk = -1)
				b = append(lw(b, 0x20, lR64), 0x42, 0x20, 0x88, 0xA7, 0x21, lSt)
				b = append(lw(b, 0x20, lR64), 0xA7, 0x21, lE)
			} else if sm.suffix {
				// The suffix find: no match can start at or past the end (none is
				// empty), else the backward pass from the end, down to q (the
				// global), whose answer is the start; the end is len.
				b = append(b, 0x20, lQ, 0x20, pLen, 0x4F)
				b = append(b, 0x04, 0x7F, 0x41, 0x7F, 0x05) // q >= len: -1 else
				b = append(b, 0x20, lQ)
				b = emitFindFromSetFromStack(b)
				if sm.ctx {
					b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, pLen)
				} else {
					b = append(b, 0x20, pPtr, 0x20, pLen, 0x41, 0x01, 0x6B) // ptr, len - 1
				}
				b = append(b, 0x10)
				b = utils.AppendULEB128(b, uint32(rev[k])) //nolint:gosec // a function index
				b = append(b, 0x0B)
				b = append(b, 0x22, lSt, 0x41, 0x00, 0x48, 0x04, 0x40)
				b = onNone(b)
				b = storeGate(b, sm.id, func(b []byte) []byte { return append(b, 0x20, lDead) })
				b = append(b, 0x0C, depth, 0x0B) // br $found (with sk = -1)
				b = append(b, 0x20, pLen, 0x21, lE)
			} else if sm.ctx {
				// The context passes: both read the whole input, the forward one
				// from q and the backward one down to q, through the global.
				b = append(b, 0x20, lQ, 0x20, pLen, 0x4B)
				b = append(b, 0x04, 0x7F, 0x41, 0x7F, 0x05)
				b = append(b, 0x20, lQ)
				b = emitFindFromSetFromStack(b)
				b = cs.emitMemberBlock(b, k, lBlocks)
				b = append(b, 0x20, pPtr, 0x20, pLen, 0x10)
				b = utils.AppendULEB128(b, uint32(fwd[k])) //nolint:gosec // a function index
				b = cs.emitRestoreSearch(b, k, lSaved)
				b = append(b, 0x0B)
				b = append(b, 0x22, lE, 0x41, 0x00, 0x48, 0x04, 0x40)
				b = onNone(b)
				b = storeGate(b, sm.id, func(b []byte) []byte { return append(b, 0x20, lDead) })
				b = append(b, 0x0C, depth, 0x0B) // br $found (with sk = -1)
				b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, lE, 0x10)
				b = utils.AppendULEB128(b, uint32(rev[k]))                         //nolint:gosec // a function index
				b = append(b, 0x22, lSt, 0x41, 0x00, 0x48, 0x04, 0x40, 0x00, 0x0B) // the forward pass proved a match
			} else {
				// Past the end, or no match from q: the member is done for the drive.
				b = append(b, 0x20, lQ, 0x20, pLen, 0x4B)
				b = append(b, 0x04, 0x7F, 0x41, 0x7F, 0x05)
				if sm.notes != nil {
					// The pass is handed input[q:]; it reads q from the global.
					b = append(b, 0x20, lQ)
					b = emitFindFromSetFromStack(b)
				}
				b = cs.emitMemberBlock(b, k, lBlocks)
				b = append(b, 0x20, pPtr, 0x20, lQ, 0x6A, 0x20, pLen, 0x20, lQ, 0x6B, 0x10)
				b = utils.AppendULEB128(b, uint32(fwd[k])) //nolint:gosec // a function index
				b = cs.emitRestoreSearch(b, k, lSaved)
				b = append(b, 0x0B)
				b = append(b, 0x22, lE, 0x41, 0x00, 0x48, 0x04, 0x40)
				b = onNone(b)
				b = storeGate(b, sm.id, func(b []byte) []byte { return append(b, 0x20, lDead) })
				b = append(b, 0x0C, depth, 0x0B) // br $found (with sk = -1)
				b = append(b, 0x20, lE, 0x20, lQ, 0x6A, 0x21, lE)
				b = append(b, 0x20, lQ)
				b = emitFindFromSetFromStack(b)
				b = append(b, 0x20, pPtr, 0x20, lE, 0x41, 0x01, 0x6B, 0x10)
				b = utils.AppendULEB128(b, uint32(rev[k]))                         //nolint:gosec // a function index
				b = append(b, 0x22, lSt, 0x41, 0x00, 0x48, 0x04, 0x40, 0x00, 0x0B) // the forward pass proved a match
			}
			return b
		}
		if sw := cs.progSweep; sw != nil && sw.members[k] != nil {
			b = cs.emitSweptMember(b, k, sweepMerge{pPtr: pPtr, pLen: pLen, lQ: lQ, lSt: lSt, lE: lE, lV: lV, lTmp: lTmp,
				lRegion: lSwRegion, lRegionLen: lSwRegionLen, lLocated: lSwLocated, g: swGeo,
				sweepIdx: swIdx},
				func(b []byte) []byte {
					b = storeGate(b, sm.id, func(b []byte) []byte { return append(b, 0x20, lDead) })
					return append(b, 0x0C, 0x03) // br $found: 0 = $got, 1 = swept if, 2 = $retry, 3 = $found
				},
				func(b []byte, onNone func([]byte) []byte) []byte { return search(b, 3, onNone) })
		} else {
			b = search(b, 2, func(b []byte) []byte { return b })
		}
		if gated {
			// An empty match where the gate forbids one (right after this
			// member's previous match): the next start may still match.
			b = append(b, 0x20, lSt, 0x20, lE, 0x46)
			b = append(b, 0x20, lSt, 0x41, 0x01, 0x74)
			b = loadGate(b, sm.id)
			b = append(b, 0x49, 0x71, 0x04, 0x40)                                  // 2s < gate
			b = append(b, 0x20, lSt, 0x41, 0x01, 0x6A, 0x21, lQ, 0x0C, 0x01, 0x0B) // retry
		}
		b = lw(append(lw(append(b, 0x20, lSt), 0x21, lSk[k]), 0x20, lE), 0x21, lTk[k])
		b = append(b, 0x20, lSt, 0x41, 0x01, 0x74, 0x21, lV)
		b = raiseGate(b, sm.id, lV)
		b = append(b, 0x20, lSt, 0x20, lS, 0x49, 0x04, 0x40, 0x20, lSt, 0x21, lS, 0x0B)
		b = append(b, 0x0B, 0x0B)       // end loop $retry, end block $found
		b = append(b, 0x0C, 0x01, 0x0B) // continue $sel; end if
	}
	b = append(b, 0x0B, 0x0B) // end loop $sel, end block $exit

	// The kept body's answer lost, or it had none: raise every kept gate to
	// what it proved. Its report gates, recorded when its position fitted,
	// are undone first — the position was not the answer.
	if kept {
		b = append(b, 0x20, lKeptDone, 0x20, lR, 0x45, 0x71, 0x04, 0x40) // processed, no match
		for _, id := range keptIDs {
			if isTrig(id) {
				continue // the member's own gate (trigger)
			}
			b = storeGate(b, id, func(b []byte) []byte { return append(b, 0x20, lDead) })
		}
		b = append(b, 0x0B)
		b = append(b, 0x20, lR, 0x41, 0x00, 0x4A, 0x20, lKeptPos, 0x20, lS, 0x47, 0x71, 0x04, 0x40)
		b = append(b, 0x20, lKeptPos, 0x41, 0x01, 0x74, 0x21, lV)
		if gated {
			b = setUndo(b)
			b = undoKept(b, lV)
		}
		for _, id := range keptIDs {
			if isTrig(id) {
				continue
			}
			b = raiseGate(b, id, lV)
		}
		b = append(b, 0x0B)
	}
	b = append(b, 0x20, lS, 0x41, 0x7F, 0x46, 0x04, 0x40, 0x41, 0x00, 0x0F, 0x0B) // nothing anywhere

	// The answer is the matches at S: the kept body's when its position is S,
	// then every split member whose next match starts there.
	// lIdx is a match's index within the position — kept matches first — and
	// a split member's match is written at out[lIdx] when skip <= lIdx < cap.
	b = append(b, 0x41, 0x00, 0x21, lIdx, 0x41, 0x00, 0x21, lN)
	if kept {
		b = append(b, 0x20, lR, 0x41, 0x00, 0x4A, 0x20, lKeptPos, 0x20, lS, 0x46, 0x71, 0x04, 0x40)
		b = append(b, 0x20, lR, 0x21, lN, 0x20, lR, 0x21, lIdx)
		b = append(b, 0x05, 0x41, 0x00, 0x21, lR, 0x0B) // else: none of its tuples count
	}
	reportGate := func(b []byte, k int, id int) []byte {
		return storeGate(b, id, func(b []byte) []byte {
			b = append(lw(b, 0x20, lTk[k]), 0x41, 0x01, 0x74)
			b = append(lw(lw(append(b, 0x41, 0x01, 0x41, 0x02), 0x20, lTk[k]), 0x20, lSk[k]), 0x4A, 0x1B, 0x6A)
			return b
		})
	}
	for k, sm := range cs.split {
		b = append(lw(b, 0x20, lSk[k]), 0x20, lS, 0x46, 0x04, 0x40)
		b = append(b, 0x20, lN, 0x41, 0x01, 0x6A, 0x21, lN)
		b = append(b, 0x20, lIdx, 0x20, pCap, 0x49) // idx < cap
		if worker && !gated {
			b = append(b, 0x20, lIdx)
			b = pushSkip(b)
			b = append(b, 0x4F, 0x71) // && idx >= skip
		}
		b = append(b, 0x04, 0x40)
		b = append(b, 0x20, pOut, 0x20, lIdx, 0x41, abi.SetMatchTupleBytes, 0x6C, 0x6A, 0x22, lTmp)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(sm.id)) //nolint:gosec // a pattern id
		b = append(b, 0x36, 0x02, 0x00)
		b = append(lw(append(b, 0x20, lTmp), 0x20, lSk[k]), 0x36, 0x02, 0x04)
		b = append(lw(append(b, 0x20, lTmp), 0x20, lTk[k]), 0x36, 0x02, 0x08)
		if worker && gated {
			// batch_mode: this match was delivered, so it is gated now.
			b = append(b, 0x20, pMode, 0x04, 0x40)
			b = reportGate(b, k, sm.id)
			b = append(b, 0x0B)
		}
		b = append(b, 0x0B)
		b = append(b, 0x20, lIdx, 0x41, 0x01, 0x6A, 0x21, lIdx)
		b = append(b, 0x0B)
	}
	if gated && worker {
		// batch_mode has recorded every gate it owes already.
		b = append(b, 0x20, pMode, 0x45, 0x04, 0x40)
	}
	if gated {
		b = append(b, 0x20, lN, 0x20, pCap, 0x4D, 0x04, 0x40) // total <= cap: record every gate
		for k, sm := range cs.split {
			b = append(lw(b, 0x20, lSk[k]), 0x20, lS, 0x46, 0x04, 0x40)
			b = reportGate(b, k, sm.id)
			b = append(b, 0x0B)
		}
		if kept {
			// Over the buffer: the kept body recorded its gates if ITS count
			// fitted, and the position as a whole did not.
			b = append(b, 0x05)
			b = append(b, 0x20, lR, 0x41, 0x00, 0x4A, 0x20, lR, 0x20, pCap, 0x4C, 0x71, 0x04, 0x40)
			b = append(b, 0x20, lR, 0x21, lU)
			b = append(b, 0x20, lS, 0x41, 0x01, 0x74, 0x21, lV)
			b = undoKept(b, lV)
			b = append(b, 0x0B)
		}
		b = append(b, 0x0B)
	}
	if gated && worker {
		b = append(b, 0x0B)
	}
	if worker && cs.keptCache != nil {
		// A position the batch entry starts that does not fit the room left
		// whole: say so, and the entry ends its call before it (see the kept
		// part above).
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, uint32(cs.keptBatchGlobal)) //nolint:gosec // a global index
		b = append(b, 0x41, keptBatchWhole, 0x46)
		b = append(b, 0x20, pMode, 0x45, 0x71)
		b = append(b, 0x20, lN, 0x20, pCap, 0x4A, 0x71) // n > cap
		b = append(b, 0x04, 0x40)
		b = i32c(b, keptNoFitSentinel)
		b = append(b, 0x0F, 0x0B)
	}
	b = append(b, 0x20, lN, 0x0B)
	return append(utils.AppendULEB128(nil, uint32(len(b))), b...)
}

// emitSplitScanBody is a split set's exported scan capability: the kept body
// (keptIdx, -1 for none), then each split member's forward pass (a suffix
// member's backward pass from the end, rev).
func emitSplitScanBody(cs *compiledSet, kind setCapKind, keptIdx int, fwd, rev []int) []byte {
	const (
		pPtr = iota
		pLen
		pOff
		pOut
	)
	wide := kind == capScanAll && cs.wideAll()
	nparams := uint32(3)
	if wide {
		nparams = 4
	}
	a := newLocalAlloc(nparams)
	lR, lID := a.I32(), a.I32()
	var lAcc byte
	if kind == capScanAll && !wide {
		lAcc = a.I64()
	}
	var lR64 byte
	for _, sm := range cs.split {
		if sm.bt != nil {
			lR64 = a.I64()
			break
		}
	}
	// A member whose pass keeps notes runs with NO block here: a scan is one
	// call, with no search to keep notes across, and the global still holds
	// whatever its last setter left.
	var lSaved byte
	if cs.splitBlocks() {
		lSaved = a.I32()
	}
	// The triggers (see "Triggers"): which members have one, and for the
	// `_all` form which of them the kept body saw (bit j, j-th trigger).
	var trigK []int
	if keptIdx >= 0 {
		for k, sm := range cs.split {
			if cs.isTrigger(sm.id) {
				trigK = append(trigK, k)
			}
		}
	}
	trigSeen := cs.trigScan(kind)
	var lSeen byte
	if kind == capScanAll && len(trigK) > 0 {
		lSeen = a.I64()
	}
	var b []byte
	b = a.EmitDecls(b)
	if cs.splitBlocks() {
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, cs.splitSearch)
		b = append(b, 0x21, lSaved)
	}
	callKept := func(b []byte) []byte {
		for i := uint32(0); i < nparams; i++ {
			b = append(b, 0x20, byte(i))
		}
		b = append(b, 0x10)
		return utils.AppendULEB128(b, uint32(keptIdx)) //nolint:gosec // a function index
	}
	h := splitHit{cs: cs, fwd: fwd, rev: rev, pPtr: pPtr, pLen: pLen, pOff: pOff,
		lR64: lR64, lSaved: lSaved, i64Ret: kind == capScanAll && !wide}
	fwdHit := h.emit
	trigIdx := func(k int) int {
		for j, t := range trigK {
			if t == k {
				return j
			}
		}
		return -1
	}
	// seenGuard opens an `if` on the j-th trigger having been seen.
	seenGuard := func(b []byte, j int) []byte {
		b = append(b, 0x20, lSeen, 0x42)
		b = utils.AppendSLEB128_64(b, int64(1)<<uint(j))
		return append(b, 0x83, 0x50, 0x45, 0x04, 0x40) // and, eqz, eqz: if
	}
	switch {
	case kind == capScanAny:
		if keptIdx >= 0 {
			if trigSeen {
				// The kept walk runs a trigger member once a call, at its
				// first hit (emitSetAnyIDTrig): it has not run yet.
				for _, k := range trigK {
					b = append(b, 0x41, 0x00, 0x24)
					b = utils.AppendULEB128(b, cs.trigDone[cs.split[k].id])
				}
			}
			b = callKept(b)
			b = append(b, 0x22, lR, 0x41, 0x7F, 0x47, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B)
		}
		b = append(b, 0x20, pOff, 0x20, pLen, 0x4B, 0x04, 0x40, 0x41, 0x7F, 0x0F, 0x0B)
		for k, sm := range cs.split {
			if trigSeen && trigIdx(k) >= 0 {
				continue // the kept walk answered for it
			}
			b = fwdHit(b, k)
			b = append(b, 0x04, 0x40, 0x41)
			b = utils.AppendSLEB128(b, int32(sm.id)) //nolint:gosec // a pattern id
			b = append(b, 0x0F, 0x0B)
		}
		b = append(b, 0x41, 0x7F)
	case !wide:
		if keptIdx >= 0 {
			b = callKept(b)
		} else {
			b = append(b, 0x42, 0x00)
		}
		b = append(b, 0x21, lAcc)
		// A trigger's bit is not an answer: taken out, and remembered.
		for j, k := range trigK {
			bit := int64(1) << uint(cs.split[k].id)
			b = append(b, 0x20, lAcc, 0x42)
			b = utils.AppendSLEB128_64(b, bit)
			b = append(b, 0x83, 0x50, 0x45, 0x04, 0x40) // bit set: if
			b = append(b, 0x20, lAcc, 0x42)
			b = utils.AppendSLEB128_64(b, ^bit)
			b = append(b, 0x83, 0x21, lAcc)
			b = append(b, 0x20, lSeen, 0x42)
			b = utils.AppendSLEB128_64(b, int64(1)<<uint(j))
			b = append(b, 0x84, 0x21, lSeen, 0x0B)
		}
		b = append(b, 0x20, pOff, 0x20, pLen, 0x4B, 0x04, 0x40, 0x20, lAcc, 0x0F, 0x0B)
		// Every id is below 64 here: a larger one makes the set wideAll.
		for k, sm := range cs.split {
			j := trigIdx(k)
			if trigSeen && j >= 0 {
				b = seenGuard(b, j)
			}
			b = fwdHit(b, k)
			b = append(b, 0x04, 0x40, 0x20, lAcc, 0x42)
			b = utils.AppendSLEB128_64(b, int64(1)<<uint(sm.id))
			b = append(b, 0x84, 0x21, lAcc, 0x0B)
			if trigSeen && j >= 0 {
				b = append(b, 0x0B)
			}
		}
		b = append(b, 0x20, lAcc)
	default:
		if keptIdx >= 0 {
			b = callKept(b)
			b = append(b, 0x22, lR, 0x41, 0x00, 0x48, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B)
		} else {
			b = append(b, 0x41, 0x00, 0x21, lR)
		}
		// A trigger's bit is not an answer: cleared, uncounted, remembered.
		for j, k := range trigK {
			id := cs.split[k].id
			byteOff, bit := int32(id/8), int32(1)<<uint(id%8) //nolint:gosec // a small id
			b = append(b, 0x20, pOut, 0x2D, 0x00)
			b = utils.AppendULEB128(b, uint32(byteOff)) //nolint:gosec // a small offset
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, bit)
			b = append(b, 0x71, 0x04, 0x40) // bit set: if
			b = append(b, 0x20, pOut, 0x20, pOut, 0x2D, 0x00)
			b = utils.AppendULEB128(b, uint32(byteOff)) //nolint:gosec // a small offset
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, ^bit)
			b = append(b, 0x71, 0x3A, 0x00)
			b = utils.AppendULEB128(b, uint32(byteOff)) //nolint:gosec // a small offset
			b = append(b, 0x20, lR, 0x41, 0x01, 0x6B, 0x21, lR)
			b = append(b, 0x20, lSeen, 0x42)
			b = utils.AppendSLEB128_64(b, int64(1)<<uint(j))
			b = append(b, 0x84, 0x21, lSeen, 0x0B)
		}
		b = append(b, 0x20, pOff, 0x20, pLen, 0x4B, 0x04, 0x40, 0x20, lR, 0x0F, 0x0B)
		for k, sm := range cs.split {
			j := trigIdx(k)
			if trigSeen && j >= 0 {
				b = seenGuard(b, j)
			}
			b = fwdHit(b, k)
			b = append(b, 0x04, 0x40, 0x41)
			b = utils.AppendSLEB128(b, int32(sm.id)) //nolint:gosec // a pattern id
			b = append(b, 0x21, lID)
			b = emitWideBitmapSet(b, pOut, lID, lR)
			b = append(b, 0x0B)
			if trigSeen && j >= 0 {
				b = append(b, 0x0B)
			}
		}
		b = append(b, 0x20, lR)
	}
	b = append(b, 0x0B)
	return append(utils.AppendULEB128(nil, uint32(len(b))), b...)
}

// splitHit emits split member k's search from off over (ptr, len), leaving 1
// (a match) or 0 on the stack. A Backtracking member's "gave up" error is
// returned from the function at once — as the i64 it is when i64Ret, wrapped
// to i32 otherwise.
type splitHit struct {
	cs           *compiledSet
	fwd, rev     []int
	pPtr, pLen   byte
	pOff         byte
	lR64, lSaved byte
	i64Ret       bool
}

// noBlock clears the search global for member k's call: a scan keeps no
// search across calls.
func (h splitHit) noBlock(b []byte, k int) []byte {
	if !h.cs.split[k].hasBlock() {
		return b
	}
	b = append(b, 0x41, 0x00, 0x24)
	return utils.AppendULEB128(b, h.cs.splitSearch)
}

func (h splitHit) emit(b []byte, k int) []byte {
	cs, pPtr, pLen, pOff, lR64 := h.cs, h.pPtr, h.pLen, h.pOff, h.lR64
	if cs.split[k].bt != nil {
		// The Backtracking find from off; its "gave up" error is the
		// capability's answer.
		b = append(b, 0x20, pOff)
		b = emitFindFromSetFromStack(b)
		b = h.noBlock(b, k)
		b = append(b, 0x20, pPtr, 0x20, pLen, 0x10)
		b = utils.AppendULEB128(b, uint32(h.fwd[k])) //nolint:gosec // a function index
		b = cs.emitRestoreSearch(b, k, h.lSaved)
		b = append(b, 0x22, lR64, 0x42, 0x7F, 0x53, 0x04, 0x40, 0x20, lR64)
		if h.i64Ret {
			b = append(b, 0x0F, 0x0B) // the i64 answer as it is
		} else {
			b = append(b, 0xA7, 0x0F, 0x0B)
		}
		return append(b, 0x20, lR64, 0x42, 0x00, 0x59) // >= 0
	}
	if cs.split[k].suffix {
		// The suffix find (the merge's search): the backward pass from the
		// end down to off; none at or past the end.
		b = append(b, 0x20, pOff, 0x20, pLen, 0x4F)
		b = append(b, 0x04, 0x7F, 0x41, 0x7F, 0x05) // off >= len: -1 else
		b = append(b, 0x20, pOff)
		b = emitFindFromSetFromStack(b)
		if cs.split[k].ctx {
			b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, pLen)
		} else {
			b = append(b, 0x20, pPtr, 0x20, pLen, 0x41, 0x01, 0x6B)
		}
		b = append(b, 0x10)
		b = utils.AppendULEB128(b, uint32(h.rev[k])) //nolint:gosec // a function index
		b = append(b, 0x0B)
		return append(b, 0x41, 0x00, 0x4E) // >= 0
	}
	if cs.split[k].ctx {
		b = append(b, 0x20, pOff)
		b = emitFindFromSetFromStack(b)
		b = h.noBlock(b, k)
		b = append(b, 0x20, pPtr, 0x20, pLen, 0x10)
		b = utils.AppendULEB128(b, uint32(h.fwd[k])) //nolint:gosec // a function index
		b = cs.emitRestoreSearch(b, k, h.lSaved)
		return append(b, 0x41, 0x00, 0x4E) // >= 0
	}
	b = h.noBlock(b, k)
	b = append(b, 0x20, pPtr, 0x20, pOff, 0x6A, 0x20, pLen, 0x20, pOff, 0x6B, 0x10)
	b = utils.AppendULEB128(b, uint32(h.fwd[k])) //nolint:gosec // a function index
	b = cs.emitRestoreSearch(b, k, h.lSaved)
	return append(b, 0x41, 0x00, 0x4E) // >= 0
}

// emitTrigHitBody is the hidden trigHit function of split member k:
// (ptr, len, off) → 1 when the member matches at or after off, 0 when not,
// or its search's negative error. The kept `scan_any` walk calls it at the
// member's trigger (emitSetAnyIDTrig).
func emitTrigHitBody(cs *compiledSet, k int, fwd, rev []int) []byte {
	a := newLocalAlloc(3)
	var lR64, lSaved byte
	if cs.split[k].bt != nil {
		lR64 = a.I64()
	}
	if cs.splitBlocks() {
		lSaved = a.I32()
	}
	b := a.EmitDecls(nil)
	if cs.splitBlocks() {
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, cs.splitSearch)
		b = append(b, 0x21, lSaved)
	}
	h := splitHit{cs: cs, fwd: fwd, rev: rev, pPtr: 0, pLen: 1, pOff: 2, lR64: lR64, lSaved: lSaved}
	b = h.emit(b, k)
	b = append(b, 0x0B)
	return append(utils.AppendULEB128(nil, uint32(len(b))), b...)
}

// ── The search blocks ────────────────────────────────────────────────────
//
// A set's `find` drive takes one search block per search that spans its
// calls, through the scratch descriptor's second form
// (abi.FindScratchMagicBlocks), in this order:
//
//   - the drive state of a counted sparse bucket (one block, sparseCtr);
//   - the set's OWN blocks (ownBlocks): its split members', one per member
//     in the merge's order when any keeps state, then one per Backtracking
//     bucket member that keeps its budget per search (btBlockMembers);
//   - its companion's own blocks, in the same order.
//
// A caller zeroes them when a scan starts and, after each call, gives a block
// its notes or its Backtracking memo exactly as a single pattern's stub does.

// splitBlocks reports whether any split member's search keeps a block.
func (cs *compiledSet) splitBlocks() bool {
	for _, sm := range cs.split {
		if sm.hasBlock() {
			return true
		}
	}
	return false
}

// ownBlocks is the blocks this set's own code indexes, from blocksBase: its
// split members' (every member's, when any keeps one), then its Backtracking
// bucket members'.
func (cs *compiledSet) ownBlocks() []SearchSize {
	var out []SearchSize
	if cs.splitBlocks() {
		for _, sm := range cs.split {
			out = append(out, sm.block())
		}
	}
	for range cs.btBlockMembers {
		out = append(out, SearchSize{BTBudget: true})
	}
	return out
}

// blocksBase is the index of the set's first own block among the blocks the
// caller passes: past its owner's (blocksSkip) and its sparse counter's.
func (cs *compiledSet) blocksBase() int {
	n := cs.blocksSkip
	if cs.sparseCtr != nil {
		n++
	}
	return n
}

// btBlocksBase is the index of the set's first Backtracking bucket member
// block.
func (cs *compiledSet) btBlocksBase() int {
	n := cs.blocksBase()
	if cs.splitBlocks() {
		n += len(cs.split)
	}
	return n
}

// acceptsBlocks reports whether the set's descriptor parsers accept
// abi.FindScratchMagicBlocks: the set, or the companion its entries route
// to, has a block.
func (cs *compiledSet) acceptsBlocks() bool {
	return len(cs.ownBlocks()) > 0 || cs.forceAcceptBlocks || cs.sparseCtr != nil ||
		(cs.companion != nil && len(cs.companion.ownBlocks()) > 0)
}

// emitScratchMagicCheck traps unless the descriptor in descLocal carries the
// magic — either magic, for a set that accepts blocks (tmp is i32 scratch).
func (cs *compiledSet) emitScratchMagicCheck(b []byte, descLocal, tmp byte) []byte {
	b = append(b, 0x20, descLocal, 0x28, 0x02, abi.FindScratchMagicOff)
	if cs.acceptsBlocks() {
		b = append(b, 0x22, tmp, 0x41)
		b = utils.AppendSLEB128(b, abi.FindScratchMagic)
		b = append(b, 0x47, 0x20, tmp, 0x41)
		b = utils.AppendSLEB128(b, abi.FindScratchMagicBlocks)
		return append(b, 0x47, 0x71, 0x04, 0x40, 0x00, 0x0B) // ne; ne; and; if unreachable
	}
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, abi.FindScratchMagic)
	return append(b, 0x47, 0x04, 0x40, 0x00, 0x0B)
}

// emitScratchBlocks pushes the descriptor's blocks pointer: its fifth field
// under abi.FindScratchMagicBlocks when its sixth, the block count, is the
// count the caller's array must hold (blocksTotal); 0 (no blocks) under the
// plain magic or a count that disagrees, so a stub generated for another
// build of the config cannot make the module index past the caller's array.
func (cs *compiledSet) emitScratchBlocks(b []byte, descLocal byte) []byte {
	b = append(b, 0x20, descLocal, 0x28, 0x02, abi.FindScratchMagicOff, 0x41)
	b = utils.AppendSLEB128(b, abi.FindScratchMagicBlocks)
	b = append(b, 0x46, 0x20, descLocal, 0x28, 0x02, abi.FindScratchBlocksCountOff, 0x41)
	b = utils.AppendSLEB128(b, int32(cs.blocksTotal())) //nolint:gosec // a small count
	b = append(b, 0x46, 0x71, 0x04, 0x7F)               // eq; eq; and; if (result i32)
	b = append(b, 0x20, descLocal, 0x28, 0x02, abi.FindScratchBlocksOff)
	return append(b, 0x05, 0x41, 0x00, 0x0B)
}

// blocksTotal is how many blocks the caller's array holds: the exported set's
// whole list, which a companion's blocks are a slice of.
func (cs *compiledSet) blocksTotal() int {
	if cs.blocksOwner != nil {
		return cs.blocksOwner.blocksTotal()
	}
	return len(cs.searchBlocks())
}

// searchBlocks is every search block the set's `find` takes, in order
// (fillSetSearchSizes); nil when it takes none.
func (cs *compiledSet) searchBlocks() []SearchSize {
	var out []SearchSize
	if cs.sparseCtr != nil {
		// Block 0 is the drive's sparse counter state.
		out = append(out, SearchSize{})
	}
	out = append(out, cs.ownBlocks()...)
	if cs.companion != nil {
		out = append(out, cs.companion.ownBlocks()...)
	}
	return out
}

// scanAloneNeedsSplit reports whether it is only the scan pair that needs the
// split: `find` is overlapping and served by the answer cache. A split compile
// cannot read the cache, so splitting the whole set for its scan pair's sake
// made that `find` quadratic again on long overlapping matches
// ({`foo\w+`, `k[a-z]+z`, `\bbar\b`} with `scan_all`: 90,441 fuel/byte at
// 8 KB, ×4 per doubling, against 1,342 for the same set without `scan_all`).
func (cs *compiledSet) scanAloneNeedsSplit() bool {
	if !cs.hasFind() || !cs.overlapping || !cs.usesOverlapDP() {
		return false
	}
	for _, kind := range []setCapKind{capScanAny, capScanAll} {
		if cs.capName(kind) != "" && !cs.usesUnionScan(kind) && !cs.scanSwitch(kind) {
			return true
		}
	}
	return false
}

// scanSplitOnly compiles a set whose scan pair alone needs the split as two:
// the set without its scan pair — unsplit, so its `find` keeps the answer
// cache (and the no-cache companion a cacheless drive needs) — and an internal
// SPLIT copy with only the scan pair, to which the set's scan exports forward.
//
// The two must agree on the `_all` ABI, which a stub reads off the set once.
// They are compiled as they choose first; when they disagree — a member split
// onto the Backtracking find makes the copy's form the wide one, while the
// unsplit half has no Backtracking at all — both are compiled again with the
// wide form forced. Before that retry such a set was split WHOLE, and its
// `find` then read no cache: 90,441 fuel/byte at 8 KB, ×4 per doubling.
// nil only when the set without its scan pair still needs the split; the
// caller then splits the whole set.
func scanSplitOnly(spec SetSpec, prefixPool, suffixPool *dfaPool, opts CompileSetOptions, cands []splitCand) *compiledSet {
	saved := opts.globals.clone()
	for _, wide := range []bool{false, true} {
		*opts.globals = *saved.clone()
		ps := spec
		ps.ScanAny, ps.ScanAll = "", ""
		// Quiet: the trial has already warned about every pattern this compile
		// drops or puts on Backtracking, by the same per-pattern rules.
		po := opts
		po.quiet, po.forceWideAll = true, wide
		primary := compileSetWith(ps, prefixPool, suffixPool, po, nil, true)
		if primary.needsSplit() {
			*opts.globals = *saved
			return nil
		}
		primary.attachCompanion(noCacheCompanion(spec, prefixPool, suffixPool, opts, primary, cands))
		sc := spec
		sc.Name = spec.Name + "\x00scan"
		sc.Find, sc.BatchFind, sc.MatchAny, sc.MatchAll = "", false, "", ""
		so := opts
		so.quiet, so.forceWideAll = true, wide
		base := max(int64(primary.regionEnd), primary.dataTop())
		if primary.companion != nil {
			base = max(base, int64(primary.companion.regionEnd), primary.companion.dataTop())
		}
		so.TableBase = int32(align8(base)) //nolint:gosec // table addresses fit in i32
		comp := compileSetWith(sc, prefixPool, suffixPool, so, budgetSplit(cands, spec.Patterns, opts, opts.splitTableBudget()), true)
		if comp.wideAll() != primary.wideAll() {
			continue
		}
		comp.internal = true
		primary.scanComp, primary.fwdScanAny, primary.fwdScanAll = comp, spec.ScanAny, spec.ScanAll
		return primary
	}
	panic("compile: a set and its scan copy disagree on the `_all` form with both forced wide")
}

// attachCompanion makes comp the set's companion, its blocks after the set's
// own; nil leaves the set without one.
func (cs *compiledSet) attachCompanion(comp *compiledSet) {
	cs.companion = comp
	if comp != nil {
		comp.blocksSkip = cs.blocksBase() + len(cs.ownBlocks())
		comp.blocksOwner = cs
	}
}

// emitWorkerBlocks, in a wrapper in front of a batching set's merged worker,
// hands the worker the descriptor's blocks pointer through
// splitBlocksGlobal.
func (cs *compiledSet) emitWorkerBlocks(b []byte, descLocal byte) []byte {
	if !cs.splitBlocks() || !cs.mergedWorker() {
		return b
	}
	b = cs.emitScratchBlocks(b, descLocal)
	b = append(b, 0x24)
	return utils.AppendULEB128(b, cs.splitBlocksGlobal)
}

// emitMemberBlock hands member k's search its block, when it keeps one —
// none (0) when the caller gave the set no blocks.
func (cs *compiledSet) emitMemberBlock(b []byte, k int, lBlocks byte) []byte {
	if !cs.split[k].hasBlock() {
		return b
	}
	b = append(b, 0x20, lBlocks)
	if k > 0 {
		// lBlocks + k × block, or 0 with no blocks.
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(k*abi.SearchBlockBytes)) //nolint:gosec // a small offset
		b = append(b, 0x6A, 0x41, 0x00, 0x20, lBlocks, 0x1B)
	}
	b = append(b, 0x24)
	return utils.AppendULEB128(b, cs.splitSearch)
}

// emitRestoreSearch puts the search global back after member k's search.
func (cs *compiledSet) emitRestoreSearch(b []byte, k int, lSaved byte) []byte {
	if !cs.split[k].hasBlock() {
		return b
	}
	b = append(b, 0x20, lSaved, 0x24)
	return utils.AppendULEB128(b, cs.splitSearch)
}
