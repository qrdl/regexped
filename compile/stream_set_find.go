package compile

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// A SET's streaming FIND, in WASM: the `find` stream shape of a pattern's
// find_func (stream_find_emit.go), its results {id, start, end} — 12 bytes.
//
// The set runs several AUTOMATA over the one input buffer I: PRODUCTS of the
// members whose read-past is bounded, stepped in lockstep and never
// re-reading a byte (stream_product.go), and the other members SIDE BY SIDE,
// each a pattern's find automaton in set mode (sfSetMode). Each automaton is
// six internal functions over its own part of the state block, and the set's
// six exports drive them:
//
//   - next runs the automaton furthest behind, up to the WINDOW limit — the
//     second furthest behind's position plus setSwitchWindow — so none
//     reads far ahead of another (E1 (b)); once every automaton has read
//     every byte pushed, it asks each in turn, and answers NEED INPUT with
//     the largest keep count when none has more to say.
//   - discardable is the smallest of theirs; push, finish and rebase reach
//     every automaton not yet done (rebase checks every one before shifting
//     any).
//
// A product's states that an attempt loops in take LOOP SKIPS, as a
// pattern's do (stream_loop_skip.go; planLoops here).
//
// Within one member the matches come in FindAll order; between members the
// order is unspecified (A1). A member that keeps notes has its column of the
// ONE notes buffer: a record holds every such member's bytes.

// The set find stream's header, before its automata's blocks.
const (
	sshFlags    = 0 // sshFinished
	sshFatal    = 4
	sshILen     = 8
	sshEnd      = 12
	sshBytes    = 16
	sshFinished = 1
)

// The product block: as a pattern find's, with the emits' resume index.
const (
	ppState = 0
	ppPos   = 4
	ppEnd   = 8
	ppILen  = 12
	ppFlags = 16 // sfbFinish | sfbDone | sfbRebase
	ppFatal = 20
	ppEmitK = 24
	ppRegs  = 28
)

// A product table entry: the next state (16 bits), the action (15 bits) and
// bit 31 when the next state is dead.
const (
	ppActShift = 16
	ppActMask  = 1<<15 - 1
)

// sfProductEmit is a find product's tables, laid out.
type sfProductEmit struct {
	p       *streamProduct
	ids     []uint32 // product member → global id
	actions []spAction
	eofAct  []int32 // state → action, 0 none
	// cm4: the class map holds class × 4 (≤ 64 classes), so the step
	// multiplies the state by 4 × classes and shifts nothing.
	cm4      bool
	cmapOff  int32
	transOff int32
	eofOff   int32 // state → action, u32
	keepOff  int32 // state → (first, count) into keepRegs, two u32
	regsOff  int32 // u32 register indices: each live member's first register
	// skip: the idle skip (the product renumbered, its idle states first);
	// idleOff the per-byte idle state (u16).
	skip    *productSkip
	idleOff int32
	deadOff int32 // state → 1 dead, a byte each
	// loops: the loop skips (stream_loop_skip.go), quiet ones only — a
	// product keeps no match end; loopAt the skip a state takes (0 none), and
	// actSkip the skip an action enters after its work (0 none): a
	// transition that arrives in a state with a skip has an action of its
	// own, its base action's work and the skip.
	loops   []*loopSkip
	loopAt  []int32
	actSkip []int32
}

// skipOf is the loop skip action k enters, 0 none.
func (e *sfProductEmit) skipOf(k int) int32 {
	if k < len(e.actSkip) {
		return e.actSkip[k]
	}
	return 0
}

// productSkipLocalsFit: the skips' locals are byte indices.
func productSkipLocalsFit(p *streamProduct) bool { return 6+14+p.maxRegs+3 < 128 }

// planLoops plans the product's loop skips: over its transition table, a
// step quiet when it has no action and does not lead to a dead state.
func (e *sfProductEmit) planLoops() {
	p := e.p
	if !productSkipLocalsFit(p) {
		return // no room for the skip's locals
	}
	nc := len(p.reps)
	v := &loopView{n: len(p.tuples), nc: nc, classOf: &p.classOf, unicode: p.autos[0].unicode,
		kinds: []int{stepQuiet},
		stepKind: func(s int32, cl int) (int32, int) {
			i := int(s)*nc + cl
			to := p.trans[i]
			if p.act[i] != 0 || p.dead[to] {
				return to, stepOther
			}
			return to, stepQuiet
		},
		// An idle state has the idle skip.
		skip: func(s int32) bool { return p.dead[s] || e.skip != nil && s < e.skip.nIdle }}
	all := v.plan()
	if len(all) == 0 {
		return
	}
	e.loops = all
	e.loopAt = make([]int32, v.n)
	for i, l := range all {
		for _, s := range l.states {
			e.loopAt[s] = int32(i + 1) //nolint:gosec // ≤ maxLoopSkips
		}
	}
}

// checkLoops checks every planned skip against the EMITTED table (trans: the
// entries, state × class), as checkLoopSkips does for a pattern.
func (e *sfProductEmit) checkLoops(trans []uint32) error {
	p := e.p
	nc := len(p.reps)
	at := func(s int32, c int) uint32 { return trans[int(s)*nc+int(p.classOf[c])] }
	// A step with no effect but, perhaps, entering a loop.
	quiet := func(v uint32) bool {
		k := int(v >> ppActShift & ppActMask)
		return v>>31 == 0 && (k == 0 || e.skipOf(k) != 0 && e.actions[k].empty())
	}
	bad := func(what string, s int32, c int) error {
		return fmt.Errorf("internal error: a streaming find product's loop skip is not borne out by its table: %s at state %d, byte %#x", what, s, c)
	}
	for s := 0; s < len(p.tuples); s++ {
		for cl := 0; cl < nc; cl++ {
			v := trans[s*nc+cl]
			want := int32(0)
			if v>>31 == 0 {
				want = e.loopAt[v&0xFFFF]
			}
			if e.skipOf(int(v>>ppActShift&ppActMask)) != want {
				return bad("the skip a step enters", int32(s), p.reps[cl]) //nolint:gosec // under 2^16
			}
		}
	}
	for _, l := range e.loops {
		for _, s := range l.loopStates() {
			for c := 0; c < 256; c++ {
				if !l.loop[c] {
					continue
				}
				v := at(s, c)
				switch {
				case int32(v&0xFFFF) != l.after[c]: //nolint:gosec // 16 bits
					return bad("the next state", s, c)
				case !quiet(v):
					return bad("an action", s, c)
				}
			}
			if !l.pair() {
				continue
			}
			var sec [256]bool
			for _, b := range l.second {
				sec[b] = true
			}
			for _, x := range l.soft {
				v := at(s, int(x))
				if !quiet(v) {
					return bad("an action on a soft exit byte", s, int(x))
				}
				for c2 := 0; c2 < 256; c2++ {
					if sec[c2] {
						continue
					}
					v2 := at(int32(v&0xFFFF), c2)                                     //nolint:gosec // 16 bits
					if !l.loop[c2] || !quiet(v2) || int32(v2&0xFFFF) != l.after[c2] { //nolint:gosec // 16 bits
						return bad("the byte after a soft exit byte", s, c2)
					}
				}
			}
		}
	}
	return nil
}

func (e *sfProductEmit) blockBytes() int { return ppRegs + 4*e.p.maxRegs }

// buildProductEmit lays out p's tables from at.
func buildProductEmit(p *streamProduct, ids []uint32, at int32) (*sfProductEmit, []byte, int32, error) {
	p, sk := planProductSkip(p)
	e := &sfProductEmit{p: p, ids: ids, skip: sk}
	n, nc := len(p.tuples), len(p.reps)
	if n > 0xFFFF+1 {
		return nil, nil, 0, fmt.Errorf("a streaming find product of it has %d states, over 65,536", n)
	}
	e.actions = append([]spAction(nil), p.actions...)
	actIdx := map[string]int32{}
	for i, a := range e.actions {
		actIdx[a.key()] = int32(i) //nolint:gosec // checked below
	}
	addAct := func(a spAction) int32 {
		if a.empty() {
			return 0
		}
		k := a.key()
		if i, ok := actIdx[k]; ok {
			return i
		}
		i := int32(len(e.actions)) //nolint:gosec // checked below
		actIdx[k] = i
		e.actions = append(e.actions, a)
		return i
	}
	for s := 0; s < n; s++ {
		e.eofAct = append(e.eofAct, addAct(spAction{emit: p.eof[s]}))
	}
	// A step that arrives in a state with a loop skip: its action, and the
	// skip.
	e.planLoops()
	act := append([]int32(nil), p.act...)
	if e.loops != nil {
		e.actSkip = make([]int32, len(e.actions))
		entering := map[[2]int32]int32{}
		for i, to := range p.trans {
			sk := e.loopAt[to]
			if sk == 0 || p.dead[to] {
				continue
			}
			k := [2]int32{p.act[i], sk}
			a, ok := entering[k]
			if !ok {
				a = int32(len(e.actions)) //nolint:gosec // checked below
				entering[k] = a
				e.actions = append(e.actions, p.actions[p.act[i]])
				e.actSkip = append(e.actSkip, sk)
			}
			act[i] = a
		}
	}
	if len(e.actions) > ppActMask+1 {
		return nil, nil, 0, fmt.Errorf("a streaming find product of it has %d actions, over %d", len(e.actions)-1, ppActMask)
	}
	// Per state, the list of its live members' first registers — lists
	// shared between the states that have the same one.
	var keepRegs []uint32
	keep := make([][2]uint32, n) // (first, count)
	lists := map[string][2]uint32{}
	for s, v := range p.tuples {
		var regs []uint32
		for i, d := range p.autos {
			// A dead member reports nothing more: its threads keep nothing.
			if !d.dead[v[i]] && d.nregs[v[i]] > 0 {
				regs = append(regs, uint32(p.offs[i])) //nolint:gosec // a register
			}
		}
		k := fmt.Sprint(regs)
		e, ok := lists[k]
		if !ok {
			e = [2]uint32{uint32(len(keepRegs)), uint32(len(regs))} //nolint:gosec // table sizes
			lists[k] = e
			keepRegs = append(keepRegs, regs...)
		}
		keep[s] = e
	}
	e.cmapOff = at
	e.transOff = e.cmapOff + 256
	e.eofOff = e.transOff + int32(4*n*nc)          //nolint:gosec // a table size
	e.keepOff = e.eofOff + int32(4*n)              //nolint:gosec // a table size
	e.regsOff = e.keepOff + int32(8*n)             //nolint:gosec // a table size
	e.deadOff = e.regsOff + int32(4*len(keepRegs)) //nolint:gosec // a table size
	end := e.deadOff + int32(n)                    //nolint:gosec // a table size
	if sk != nil {
		e.idleOff = (end + 1) &^ 1
		end = e.idleOff + 512
	}
	for _, l := range e.loops {
		l.tabOff = (end + 1) &^ 1
		end = l.tabOff + 512
	}
	data := make([]byte, end-at)
	for _, l := range e.loops {
		for c := 0; c < 256; c++ {
			if l.loop[c] {
				binary.LittleEndian.PutUint16(data[l.tabOff-at+int32(2*c):], uint16(l.after[c])) //nolint:gosec // under 2^16
			}
		}
	}
	entries := make([]uint32, n*nc)
	if sk != nil {
		for c := 0; c < 256; c++ {
			binary.LittleEndian.PutUint16(data[e.idleOff-at+int32(2*c):], uint16(sk.idleOf[c])) //nolint:gosec // under 2^16
		}
	}
	copy(data, p.classOf[:])
	if nc <= 64 {
		e.cm4 = true
		for c := 0; c < 256; c++ {
			data[c] = p.classOf[c] * 4
		}
	}
	for s := 0; s < n; s++ {
		for c := 0; c < nc; c++ {
			i := s*nc + c
			to := p.trans[i]
			v := uint32(to) | uint32(act[i])<<ppActShift //nolint:gosec // checked
			if p.dead[to] {
				v |= 1 << 31
			}
			entries[i] = v
			binary.LittleEndian.PutUint32(data[e.transOff-at+int32(4*i):], v) //nolint:gosec // a table index
		}
		binary.LittleEndian.PutUint32(data[e.eofOff-at+int32(4*s):], uint32(e.eofAct[s])) //nolint:gosec // an action
		binary.LittleEndian.PutUint32(data[e.keepOff-at+int32(8*s):], keep[s][0])         //nolint:gosec // a table index
		binary.LittleEndian.PutUint32(data[e.keepOff-at+int32(8*s)+4:], keep[s][1])       //nolint:gosec // a table index
		if p.dead[s] {
			data[e.deadOff-at+int32(s)] = 1 //nolint:gosec // a table index
		}
	}
	for i, r := range keepRegs {
		binary.LittleEndian.PutUint32(data[e.regsOff-at+int32(4*i):], r) //nolint:gosec // a table index
	}
	if e.loops != nil {
		if err := e.checkLoops(entries); err != nil {
			return nil, nil, 0, err
		}
	}
	return e, data, end, nil
}

// productSkip is a find product's idle skip: its idle states — every member
// at its idle state of one kind of byte before — are the first nIdle; exit
// the bytes that leave them; idleOf the idle state after each byte.
type productSkip struct {
	nIdle int32
	exit  []byte
	// pair: the skip also probes second one byte after an exit byte (the
	// bytes that keep what the exit byte started), as a pattern's does.
	pair   bool
	second []byte
	idleOf [256]int32
	// idleNext: per idle state, its idle successor by kind (existence
	// products, whose idle states fall in groups).
	idleNext [][4]int32
}

// planProductSkip renumbers p so its idle states come first, the start state
// (the stream's start's idle state) at 0, and plans the skip — none where
// the exit set is not sparse in text, as for a pattern's stream.
func planProductSkip(p *streamProduct) (*streamProduct, *productSkip) {
	n, nc := len(p.tuples), len(p.reps)
	idx := map[string]int32{}
	key := func(v []int32) string { return fmt.Sprint(v) }
	for s, v := range p.tuples {
		idx[key(v)] = int32(s) //nolint:gosec // under 2^16
	}
	var idleOfKind [4]int32
	var idle []int32
	seen := map[int32]bool{}
	for k := int8(0); k < 4; k++ { // skBound (0) first: the start state
		t := make([]int32, len(p.autos))
		for i, d := range p.autos {
			t[i] = d.restart[k]
		}
		s, ok := idx[key(t)]
		if !ok {
			idleOfKind[k] = -1
			continue
		}
		idleOfKind[k] = s
		if !seen[s] {
			seen[s] = true
			idle = append(idle, s)
		}
	}
	if len(idle) == 0 || idle[0] != 0 {
		return p, nil
	}
	var exit [256]bool
	nExit := 0
	for c := 0; c < 256; c++ {
		t := idleOfKind[streamKind(c)]
		if t < 0 {
			exit[c] = true
		} else {
			for _, s := range idle {
				i := int(s)*nc + int(p.classOf[c])
				if p.trans[i] != t || p.act[i] != 0 {
					exit[c] = true
				}
			}
		}
		if exit[c] {
			nExit++
		}
	}
	ex := setBytes(&exit)
	var sec []byte
	if nExit <= maxSkipExitBytes {
		sec = productPairSet(&exit, ex, func(c1 int, second *[256]bool) bool {
			for _, s := range idle {
				i := int(s)*nc + int(p.classOf[c1])
				s1 := p.trans[i]
				if len(p.actions[p.act[i]].emit) > 0 || p.dead[s1] {
					return false
				}
				for c2 := 0; c2 < 256; c2++ {
					t := idleOfKind[streamKind(c2)]
					j := int(s1)*nc + int(p.classOf[c2])
					if t < 0 || p.trans[j] != t || p.act[j] != 0 {
						second[c2] = true
					}
				}
			}
			return true
		})
	}
	if nExit > maxSkipExitBytes || !shuftiBeatsScalar(ex) && (sec == nil || !shuftiBeatsScalar(sec)) {
		return p, nil
	}
	perm := make([]int32, n)
	for i := range perm {
		perm[i] = -1
	}
	next := int32(0)
	for _, s := range idle {
		perm[s] = next
		next++
	}
	for s := range perm {
		if perm[s] < 0 {
			perm[s] = next
			next++
		}
	}
	q := *p
	q.tuples = make([][]int32, n)
	q.trans = make([]int32, len(p.trans))
	q.act = make([]int32, len(p.act))
	q.eof = make([][][3]int32, n)
	q.dead = make([]bool, n)
	for s := 0; s < n; s++ {
		ns := perm[s]
		q.tuples[ns], q.eof[ns], q.dead[ns] = p.tuples[s], p.eof[s], p.dead[s]
		for c := 0; c < nc; c++ {
			q.trans[int(ns)*nc+c] = perm[p.trans[s*nc+c]]
			q.act[int(ns)*nc+c] = p.act[s*nc+c]
		}
	}
	sk := &productSkip{nIdle: int32(len(idle)), exit: ex, pair: sec != nil, second: sec} //nolint:gosec // ≤ 4
	for c := 0; c < 256; c++ {
		if t := idleOfKind[streamKind(c)]; t >= 0 {
			sk.idleOf[c] = perm[t]
		}
	}
	return &q, sk
}

// ── The set ─────────────────────────────────────────────────────────────────

// ssfSub is one automaton of a set's find: a product or a side member.
type ssfSub struct {
	prod   *sfProductEmit
	side   *streamFindEmit
	ovl    *sfOverlapEmit // an overlapping find's one automaton (stream_set_overlap.go)
	off    uint32         // its block's offset in the state block
	blk    int            // its block's bytes (the window limit follows)
	posOff uint32
	flOff  uint32
	ftOff  uint32
}

// setFindEmit is a streaming set find.
type setFindEmit struct {
	export  string
	window  uint32
	batch   bool              // the set's batch: true
	limit   config.MemorySize // max_input_buffer
	subs    []ssfSub
	block   int
	inMin   int
	notes   int64 // NotesMax
	idSpace int
}

func (f *setFindEmit) size() StreamSize {
	sz := StreamSize{StateBytes: f.block, OutBytes: abi.StreamSetFindEntryBytes,
		InputMin: f.inMin, MaxInputBuffer: f.limit, NotesMax: f.notes, IDSpace: f.idSpace, Answer: StreamAnswerSetFind, Batch: f.batch}
	for _, s := range f.subs {
		if s.side != nil && s.side.unbounded {
			sz.ArmFlags = append(sz.ArmFlags, int(s.off)+sfbFlags)
		}
	}
	return sz
}

// setSwitchWindow is how many bytes one automaton of a set find walks past
// the others' positions before the next one takes over: enough that the
// switches cost nothing, little enough to stay in the first-level cache.
var setSwitchWindow uint32 = 4096

// ForceSetSwitchWindow sets that window for every later compile: a harness's
// switch, which makes the automata of a set take turns at every byte. It
// returns the one before.
func ForceSetSwitchWindow(n uint32) uint32 {
	was := setSwitchWindow
	setSwitchWindow = n
	return was
}

// buildSetFindEmit lays out sc's streaming find over ss from tableBase.
func buildSetFindEmit(sc config.SetConfig, ss *streamSet, ids []uint32, idSpace int, tableBase int64) (*setFindEmit, []byte, int64, error) {
	owner := "set " + strconv.Quote(sc.Name)
	st := sc.Streaming
	f := &setFindEmit{export: sc.Find, window: setSwitchWindow, batch: sc.Batch,
		limit: st.MaxInputBuffer, idSpace: idSpace}
	at := int32(tableBase) //nolint:gosec // a table address
	var data []byte
	off := uint32(sshBytes)
	place := func(blk int) uint32 {
		o := (off + 7) &^ 7
		off = o + uint32(blk) + 4 //nolint:gosec // a small block
		return o
	}
	k := 1 // read-past of a product member
	bounded := 1
	if ss.overlap != nil {
		o, d, end, err := buildOverlapEmit(ss.overlap, ids, ss.overlapLabels, owner, st, at)
		if err != nil {
			return nil, nil, 0, err
		}
		data = append(data, d...)
		at = (end + 3) &^ 3
		for int32(len(data)) < at-int32(tableBase) { //nolint:gosec // a table size
			data = append(data, 0)
		}
		f.notes = o.notes
		f.subs = append(f.subs, ssfSub{ovl: o, off: place(o.blockBytes()), blk: o.blockBytes(), posOff: ovPos, flOff: ovFlags, ftOff: ovFatal})
	}
	for _, p := range ss.findProducts {
		pids := make([]uint32, len(p.members))
		for i, m := range p.members {
			pids[i] = ids[m]
		}
		e, d, end, err := buildProductEmit(p, pids, at)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%s: %w", owner, err)
		}
		data = append(data, d...)
		at = (end + 3) &^ 3
		for int32(len(data)) < at-int32(tableBase) { //nolint:gosec // a table size
			data = append(data, 0)
		}
		f.subs = append(f.subs, ssfSub{prod: e, off: place(e.blockBytes()), blk: e.blockBytes(), posOff: ppPos, flOff: ppFlags, ftOff: ppFatal})
	}
	// The side members: a notes column each for those that keep notes.
	stride := int32(0)
	for _, d := range ss.findSide {
		if d.readPast() == streamReadPastUnbounded {
			stride += int32(d.notesRecordBytes()) //nolint:gosec // ≤ 255 each
		}
	}
	col := int32(0)
	for j, d := range ss.findSide {
		m := ss.sideIdx[j]
		var sm = &sfSetMode{id: ids[m], stride: stride, col: col}
		fe, raw, end, err := newStreamFindEmit(d, owner, sc.Find, st, int64(at), sm)
		if err != nil {
			return nil, nil, 0, err
		}
		data = append(data, raw...)
		at = int32((end + 3) &^ 3)                   //nolint:gosec // a table address
		for int32(len(data)) < at-int32(tableBase) { //nolint:gosec // a table size
			data = append(data, 0)
		}
		if fe.unbounded {
			col += fe.recBytes
			f.notes = max(f.notes, int64(stride)*int64(fe.maxRecs))
		}
		k = max(k, fe.readPast)
		if fe.unbounded {
			f.limit = fe.limit
		} else {
			bounded = max(bounded, fe.readPast)
		}
		f.subs = append(f.subs, ssfSub{side: fe, off: place(fe.blockBytes()), blk: fe.blockBytes(), posOff: sfbPos, flOff: sfbFlags, ftOff: sfbFatal})
	}
	f.block = int((off + 7) &^ 7)
	f.inMin = k + 4
	if mib := st.MaxInputBuffer; mib.IsSet() && mib.Bytes() < uint64(bounded+4) { //nolint:gosec // a small bound
		return nil, nil, 0, fmt.Errorf("%s: streaming: {max_input_buffer: %s} is below the %d bytes a STREAMING find of it needs "+
			"(%d bytes it may keep past a match, plus 4); raise max_input_buffer to at least %d, or turn streaming off for it",
			owner, mib, bounded+4, bounded, bounded+4)
	}
	return f, appendDataSegment(nil, int32(tableBase), data), int64(at), nil //nolint:gosec // a table address
}

// The set find's function slots: its six exports, then six internal
// functions per automaton.
var streamSubSlots = []funcSlotKind{slotStreamSubOpen, slotStreamSubDiscardable, slotStreamSubPush,
	slotStreamSubNext, slotStreamSubFinish, slotStreamSubRebase}

func (f *setFindEmit) slots() []funcSlotKind {
	out := append([]funcSlotKind(nil), streamFindSlots...)
	for range f.subs {
		out = append(out, streamSubSlots...)
	}
	return out
}

// sub's function of kind i (0 open … 5 rebase), base the first export's index.
func (f *setFindEmit) subFn(base, sub, i int) uint32 {
	return uint32(base + 6 + 6*sub + i) //nolint:gosec // a function index
}

// appendBodies appends the set find's functions, in slots' order; base is the
// function index of its first.
func (f *setFindEmit) appendBodies(cs []byte, memIdx, base int) []byte {
	cs = appendCodeEntry(cs, f.openBody(base))
	cs = appendCodeEntry(cs, f.discardableBody(base))
	cs = appendCodeEntry(cs, f.pushBody(base))
	cs = appendCodeEntry(cs, f.nextBody(base))
	cs = appendCodeEntry(cs, f.finishBody(base))
	cs = appendCodeEntry(cs, f.rebaseBody(base))
	for _, s := range f.subs {
		if s.side != nil {
			cs = s.side.appendBodies(cs, memIdx)
			continue
		}
		if s.ovl != nil {
			cs = s.ovl.appendBodies(cs, memIdx)
			continue
		}
		cs = appendCodeEntry(cs, s.prod.openBody())
		cs = appendCodeEntry(cs, s.prod.discardableBody())
		cs = appendCodeEntry(cs, s.prod.pushBody())
		cs = appendCodeEntry(cs, s.prod.nextBody(memIdx))
		cs = appendCodeEntry(cs, s.prod.finishBody())
		cs = appendCodeEntry(cs, s.prod.rebaseBody(memIdx))
	}
	return cs
}

func (w *wbuf) call(idx uint32) { w.b = utils.AppendULEB128(append(w.b, 0x10), idx) }

// subA pushes a + the sub's offset.
func subA(w *wbuf, s ssfSub) {
	w.get(0)
	w.i32(int32(s.off)) //nolint:gosec // a small offset
	w.op(0x6A)
}

// notDone opens an if over "the sub is not done".
func notDone(w *wbuf, s ssfSub) {
	w.aLoad(0, s.off+s.flOff)
	w.i32(sfbDone)
	w.op(0x71, 0x45)
	w.ifThen()
}

// openBody: (a, a_size) → i32.
func (f *setFindEmit) openBody(base int) []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(int32(f.block)) //nolint:gosec // a small block
	w.op(0x49)
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	for _, o := range []uint32{sshFlags, sshFatal, sshILen, sshEnd} {
		w.get(0)
		w.i32(0)
		w.b = st32(w.b, o)
	}
	for k, s := range f.subs {
		subA(w, s)
		w.i32(int32(s.blk)) //nolint:gosec // a small block
		w.call(f.subFn(base, k, 0))
		w.op(0x1A) // drop
	}
	w.i32(0)
	return w.endBody()
}

// discardableBody: (a) → i32, the smallest of the automata not done.
func (f *setFindEmit) discardableBody(base int) []byte {
	w := newWbuf(1)
	var ld, lt uint32
	w.i32s(&ld, &lt)
	w.aLoad(0, sshILen)
	w.set(ld)
	w.aLoad(0, sshFatal)
	w.ifThen()
	w.get(ld)
	w.op(0x0F)
	w.end()
	for k, s := range f.subs {
		notDone(w, s)
		subA(w, s)
		w.call(f.subFn(base, k, 1))
		w.tee(lt)
		w.get(ld)
		w.get(lt)
		w.get(ld)
		w.op(0x49) // lt_u
		w.op(0x1B)
		w.set(ld)
		w.end()
	}
	w.get(ld)
	return w.endBody()
}

// pushBody: (a, dropped, written) → i32.
func (f *setFindEmit) pushBody(base int) []byte {
	const la, ldrop, lwr = 0, 1, 2
	w := newWbuf(3)
	lalive := w.i32L()
	w.get(la)
	w.aLoad(la, sshILen)
	w.get(ldrop)
	w.op(0x6B)
	w.b = st32(w.b, sshILen)
	for k, s := range f.subs {
		notDone(w, s)
		subA(w, s)
		w.get(ldrop)
		w.i32(0)
		w.call(f.subFn(base, k, 2))
		w.op(0x1A)
		w.i32(1)
		w.set(lalive)
		w.end()
	}
	w.aLoad(la, sshFatal)
	w.ifThen()
	w.aLoad(la, sshFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(la, sshFlags)
	w.i32(sshFinished)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamFinished)
	w.op(0x0F)
	w.end()
	w.get(lalive)
	w.op(0x45)
	w.ifThen()
	w.i32(abi.StreamComplete)
	w.op(0x0F)
	w.end()
	w.get(la)
	w.op(0x35, 0x02) // i64.load32_u
	w.b = utils.AppendULEB128(w.b, sshEnd)
	w.get(lwr)
	w.op(0xAD, 0x7C)
	w.b = i64c(w.b, 0xFFFFFFFF)
	w.op(0x56)
	w.ifThen()
	w.i32(abi.StreamPositionOverflow)
	w.op(0x0F)
	w.end()
	w.get(lwr)
	w.ifThen()
	for _, o := range []uint32{sshILen, sshEnd} {
		w.get(la)
		w.aLoad(la, o)
		w.get(lwr)
		w.op(0x6A)
		w.b = st32(w.b, o)
	}
	for k, s := range f.subs {
		notDone(w, s)
		subA(w, s)
		w.i32(0)
		w.get(lwr)
		w.call(f.subFn(base, k, 2))
		w.op(0x1A)
		w.end()
	}
	w.end()
	w.i32(0)
	return w.endBody()
}

// finishBody: (a) → i32.
func (f *setFindEmit) finishBody(base int) []byte {
	w := newWbuf(1)
	w.aLoad(0, sshFatal)
	w.ifThen()
	w.aLoad(0, sshFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(0, sshFlags)
	w.i32(sshFinished)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamFinished)
	w.op(0x0F)
	w.end()
	w.get(0)
	w.i32(sshFinished)
	w.b = st32(w.b, sshFlags)
	for k, s := range f.subs {
		notDone(w, s)
		subA(w, s)
		w.call(f.subFn(base, k, 4))
		w.op(0x1A)
		w.end()
	}
	w.i32(0)
	return w.endBody()
}

// rebaseBody: (a, y) → i32. Every automaton checked first, then shifted.
func (f *setFindEmit) rebaseBody(base int) []byte {
	w := newWbuf(2)
	lr := w.i32L()
	w.aLoad(0, sshFatal)
	w.ifThen()
	w.aLoad(0, sshFatal)
	w.op(0x0F)
	w.end()
	for _, apply := range []int32{0, 1} {
		for k, s := range f.subs {
			notDone(w, s)
			subA(w, s)
			w.get(1)
			w.i32(apply)
			w.call(f.subFn(base, k, 5))
			if apply == 0 {
				w.tee(lr)
				w.ifThen()
				w.get(lr)
				w.op(0x0F)
				w.end()
			} else {
				w.op(0x1A)
			}
			w.end()
		}
	}
	w.get(0)
	w.get(1)
	w.b = st32(w.b, sshEnd)
	w.i32(0)
	return w.endBody()
}

// nextBody: (a, i, n, n_size, out, cap) → i32.
func (f *setFindEmit) nextBody(base int) []byte {
	const la, li, ln, lns, lout, lcap = 0, 1, 2, 3, 4, 5
	w := newWbuf(6)
	var lcnt, lm1, lm2, lj, lr, lkeep, lgot, llim, lse uint32
	w.i32s(&lcnt, &lm1, &lm2, &lj, &lr, &lkeep, &lgot, &llim, &lse)
	w.aLoad(la, sshFatal)
	w.ifThen()
	w.aLoad(la, sshFatal)
	w.op(0x0F)
	w.end()
	w.get(lcap)
	w.op(0x45)
	w.ifThen()
	w.i32(1)
	w.set(lcap)
	w.end()
	w.aLoad(la, sshEnd)
	w.set(lse)
	// call sub k's next with the window limit in llim; r in lr.
	callNext := func(k int, s ssfSub) {
		w.get(la)
		w.get(llim)
		w.b = st32(w.b, s.off+uint32(s.blk)) //nolint:gosec // a small offset
		subA(w, s)
		w.get(li)
		w.get(ln)
		w.get(lns)
		w.get(lout)
		w.get(lcnt)
		w.i32(abi.StreamSetFindEntryBytes)
		w.op(0x6C)
		w.op(0x6A)
		w.get(lcap)
		w.get(lcnt)
		w.op(0x6B)
		w.call(f.subFn(base, k, 3))
		w.set(lr)
	}
	// What every answer but a count does: a fatal code — kept for the next
	// call when this one already wrote results, which it returns first —
	// WANT NOTES.
	common := func() {
		w.get(lr)
		w.i32(0)
		w.op(0x48) // lt_s
		w.ifThen()
		w.get(la)
		w.get(lr)
		w.b = st32(w.b, sshFatal)
		w.get(lcnt)
		w.get(lr)
		w.get(lcnt)
		w.op(0x1B) // select: the count when non-zero
		w.op(0x0F)
		w.end()
		w.get(lr)
		w.i32(abi.StreamNextWantNotes)
		w.op(0x46)
		w.ifThen()
		w.get(lcnt)
		w.get(lr)
		w.get(lcnt)
		w.op(0x1B)
		w.op(0x0F)
		w.end()
	}
	// A count of results: added; a full buffer returns.
	results := func(got bool) {
		w.get(lr)
		w.i32(0)
		w.op(0x4B) // gt_u
		w.get(lr)
		w.i32(abi.StreamNextDone)
		w.op(0x49) // lt_u
		w.op(0x71)
		w.ifThen()
		w.get(lcnt)
		w.get(lr)
		w.op(0x6A)
		w.tee(lcnt)
		w.get(lcap)
		w.op(0x46)
		w.ifThen()
		w.get(lcnt)
		w.op(0x0F)
		w.end()
		if got {
			w.i32(1)
			w.set(lgot)
		}
		w.end()
	}
	outer := w.loop()
	{
		w.i32(-1)
		w.tee(lm1)
		w.tee(lm2)
		w.set(lj)
		for k, s := range f.subs {
			notDone(w, s)
			w.aLoad(la, s.off+s.posOff)
			w.tee(lr)
			w.get(lm1)
			w.op(0x49)
			// The first one counts whatever its position: −1 is a position too.
			w.get(lj)
			w.i32(-1)
			w.op(0x46)
			w.op(0x72)
			w.ifThen()
			w.get(lm1)
			w.set(lm2)
			w.get(lr)
			w.set(lm1)
			w.i32(int32(k)) //nolint:gosec // a small index
			w.set(lj)
			w.els()
			w.get(lr)
			w.get(lm2)
			w.op(0x49)
			w.ifThen()
			w.get(lr)
			w.set(lm2)
			w.end()
			w.end()
			w.end()
		}
		// None left: done.
		w.get(lj)
		w.i32(-1)
		w.op(0x46)
		w.ifThen()
		w.get(lcnt)
		w.i32(abi.StreamNextDone)
		w.get(lcnt)
		w.op(0x1B)
		w.op(0x0F)
		w.end()
		w.get(lm1)
		w.get(lse)
		w.op(0x47)
		w.ifThen()
		{
			// The one furthest behind, up to the window past the next.
			w.get(lse)
			w.get(lm2)
			w.i32(int32(f.window)) //nolint:gosec // capped at 2^31
			w.op(0x6A)
			w.get(lse)
			w.get(lm2)
			w.op(0x6B)
			w.i32(int32(f.window)) //nolint:gosec // capped at 2^31
			w.op(0x4D)             // le_u: end − m2 ≤ window (m2 = −1 included)
			w.get(lm2)
			w.i32(-1)
			w.op(0x46)
			w.op(0x72)
			w.op(0x1B) // select: end : m2 + window
			w.set(llim)
			blocks := make([]int, len(f.subs))
			done := w.block()
			for k := len(f.subs) - 1; k >= 0; k-- {
				blocks[k] = w.block()
			}
			w.get(lj)
			w.op(0x0E)
			w.b = utils.AppendULEB128(w.b, uint32(len(f.subs))) //nolint:gosec // a small count
			for k := range f.subs {
				w.b = utils.AppendULEB128(w.b, w.depth(blocks[k]))
			}
			w.b = utils.AppendULEB128(w.b, w.depth(blocks[0]))
			for k, s := range f.subs {
				w.end() // block k
				callNext(k, s)
				w.br(done)
			}
			w.end() // done
			common()
			results(false)
			w.br(outer)
		}
		w.end()
		// Every automaton has read every byte pushed: ask each in turn.
		w.i32(0)
		w.set(lkeep)
		w.i32(0)
		w.set(lgot)
		w.get(lse)
		w.set(llim)
		for k, s := range f.subs {
			notDone(w, s)
			callNext(k, s)
			common()
			results(true)
			w.get(lr)
			w.i32(abi.StreamNextDone)
			w.op(0x46)
			w.ifThen()
			w.i32(1)
			w.set(lgot)
			w.end()
			w.get(lr)
			w.op(0x45)
			w.ifThen()
			// Its keep count, at its out.
			w.get(lout)
			w.get(lcnt)
			w.i32(abi.StreamSetFindEntryBytes)
			w.op(0x6C)
			w.op(0x6A)
			w.b = ld32(w.b, 0)
			w.tee(lr)
			w.get(lkeep)
			w.get(lr)
			w.get(lkeep)
			w.op(0x4B) // gt_u
			w.op(0x1B)
			w.set(lkeep)
			w.end()
			w.end()
		}
		w.get(lgot)
		w.brIf(outer)
	}
	w.end() // outer
	// Results of this call first: the next call answers NEED INPUT.
	w.get(lcnt)
	w.ifThen()
	w.get(lcnt)
	w.op(0x0F)
	w.end()
	w.get(lout)
	w.get(lkeep)
	w.b = st32(w.b, 0)
	w.i32(0)
	return w.endBody()
}

// ── A product's six functions ───────────────────────────────────────────────

// openBody: (a, a_size) → i32.
func (e *sfProductEmit) openBody() []byte {
	w := newWbuf(2)
	for _, o := range []uint32{ppState, ppPos, ppEnd, ppILen, ppFatal, ppEmitK} {
		w.get(0)
		w.i32(0)
		w.b = st32(w.b, o)
	}
	w.get(0)
	fl := int32(sfbRebase)
	if e.p.dead[0] {
		fl |= sfbDone
	}
	w.i32(fl)
	w.b = st32(w.b, ppFlags)
	w.i32(0)
	return w.endBody()
}

// discardableBody: (a) → i32. Nothing behind the read position is needed.
func (e *sfProductEmit) discardableBody() []byte {
	w := newWbuf(1)
	w.aLoad(0, ppFatal)
	w.aLoad(0, ppFlags)
	w.i32(sfbDone)
	w.op(0x71, 0x72)
	w.ifThen()
	w.aLoad(0, ppILen)
	w.op(0x0F)
	w.end()
	w.aLoad(0, ppPos)
	w.aLoad(0, ppEnd)
	w.op(0x6B)
	w.aLoad(0, ppILen)
	w.op(0x6A)
	return w.endBody()
}

// pushBody: (a, dropped, written) → i32; the set checked the refusals.
func (e *sfProductEmit) pushBody() []byte {
	const la, ldrop, lwr = 0, 1, 2
	w := newWbuf(3)
	w.get(la)
	w.aLoad(la, ppILen)
	w.get(ldrop)
	w.op(0x6B)
	w.b = st32(w.b, ppILen)
	w.get(lwr)
	w.ifThen()
	for _, off := range []uint32{ppILen, ppEnd} {
		w.get(la)
		w.aLoad(la, off)
		w.get(lwr)
		w.op(0x6A)
		w.b = st32(w.b, off)
	}
	w.get(la)
	w.aLoad(la, ppFlags)
	w.i32(^int32(sfbRebase))
	w.op(0x71)
	w.b = st32(w.b, ppFlags)
	w.end()
	w.i32(0)
	return w.endBody()
}

// finishBody: (a) → i32.
func (e *sfProductEmit) finishBody() []byte {
	w := newWbuf(1)
	w.get(0)
	w.aLoad(0, ppFlags)
	w.i32(sfbFinish)
	w.op(0x72)
	w.b = st32(w.b, ppFlags)
	w.i32(0)
	return w.endBody()
}

// keepFloor pushes the product's floor from its block: the smallest first
// register of its live members, or end with none. a in local la; lk, lc, lv,
// lr scratch.
func (e *sfProductEmit) keepFloor(w *wbuf, memIdx int, la, lk, lc, lv, lr uint32) {
	w.aLoad(la, ppEnd)
	w.set(lv)
	w.aLoad(la, ppState)
	w.i32(3)
	w.op(0x74)
	w.tee(lk)
	w.tLoad32(memIdx, e.keepOff+4)
	w.set(lc)
	w.get(lk)
	w.tLoad32(memIdx, e.keepOff)
	w.set(lk)
	brk := w.block()
	l := w.loop()
	w.get(lc)
	w.op(0x45)
	w.brIf(brk)
	// r = regs[keepRegs[lk]]
	w.get(la)
	w.get(lk)
	w.i32(2)
	w.op(0x74)
	w.tLoad32(memIdx, e.regsOff)
	w.i32(2)
	w.op(0x74)
	w.op(0x6A)
	w.b = ld32(w.b, ppRegs)
	w.tee(lr)
	w.get(lv)
	w.get(lr)
	w.get(lv)
	w.op(0x49) // lt_u
	w.op(0x1B)
	w.set(lv)
	w.get(lk)
	w.i32(1)
	w.op(0x6A)
	w.set(lk)
	w.get(lc)
	w.i32(1)
	w.op(0x6B)
	w.set(lc)
	w.br(l)
	w.end()
	w.end()
	w.get(lv)
}

// rebaseBody: (a, y, apply) → i32.
func (e *sfProductEmit) rebaseBody(memIdx int) []byte {
	const la, ly, lapply = 0, 1, 2
	w := newWbuf(3)
	var lk, lc, lv, lsh, lr uint32
	w.i32s(&lk, &lc, &lv, &lsh, &lr)
	w.get(lapply)
	w.op(0x45)
	w.ifThen()
	{
		w.aLoad(la, ppFlags)
		w.i32(sfbRebase)
		w.op(0x71, 0x45)
		w.ifThen()
		w.i32(abi.StreamRebaseNotNow)
		w.op(0x0F)
		w.end()
		// The keep count: end − the floor; y below it is refused.
		w.aLoad(la, ppEnd)
		e.keepFloor(w, memIdx, la, lk, lc, lv, lr)
		w.op(0x6B)
		w.get(ly)
		w.op(0x4B)
		w.ifThen()
		w.i32(abi.StreamBelowFloor)
		w.op(0x0F)
		w.end()
		w.i32(0)
		w.op(0x0F)
	}
	w.end()
	w.aLoad(la, ppEnd)
	w.get(ly)
	w.op(0x6B)
	w.set(lsh)
	offs := []uint32{ppPos, ppEnd}
	for r := 0; r < e.p.maxRegs; r++ {
		offs = append(offs, uint32(ppRegs+4*r)) //nolint:gosec // a small offset
	}
	for _, off := range offs {
		w.get(la)
		w.aLoad(la, off)
		w.get(lsh)
		w.op(0x6B)
		w.b = st32(w.b, off)
	}
	w.i32(0)
	return w.endBody()
}

// The product next's parameters; nextBody allocates its locals.
const (
	pnA, pnI, pnN, pnNS, pnOut, pnCap = 0, 1, 2, 3, 4, 5
)

// nextBody: (a, i, n, n_size, out, cap) → i32; the window limit follows the
// block.
func (e *sfProductEmit) nextBody(memIdx int) []byte {
	p := e.p
	R := uint32(p.maxRegs) //nolint:gosec // a register count
	w := newWbuf(6)
	var pnSt, pnP, pnPE, pnBias, pnCnt, pnE, pnAct, pnReal, pnRet, pnFl, pnK, pnNeedKeep, pnT1, pnT2 uint32
	w.i32s(&pnSt, &pnP, &pnPE, &pnBias, &pnCnt, &pnE, &pnAct, &pnReal, &pnRet, &pnFl, &pnK, &pnNeedKeep, &pnT1, &pnT2)
	pnR0 := w.loc.Next()
	for range R {
		w.i32L()
	}
	// The skip's locals after the walk's: from, mask, and two v128s — byte
	// indices, so a product whose locals would pass 127 goes without.
	var x *sfNext
	var sk skipLocals
	if (e.skip != nil || e.loops != nil) && productSkipLocalsFit(p) {
		fe := &streamFindEmit{auto: &streamAuto{}}
		if e.skip != nil {
			fe = &streamFindEmit{nIdle: e.skip.nIdle, exit: e.skip.exit, pair: e.skip.pair, second: e.skip.second,
				idleOff: e.idleOff, auto: &streamAuto{}}
		}
		x = newSFNext(fe, memIdx)
		x.w = w
		x.kSt, x.kP, x.kPE, x.kI = pnSt, pnP, pnPE, pnI
		w.i32s(&sk.from, &sk.mask)
		sk.v0, sk.v1 = w.v128L(), w.v128L()
	}
	pos := func() {
		w.get(pnP)
		w.get(pnBias)
		w.op(0x6A)
	}
	reg := func(r int32) uint32 { return pnR0 + uint32(r) } //nolint:gosec // a register
	w.aLoad(pnA, ppFatal)
	w.ifThen()
	w.aLoad(pnA, ppFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(pnA, ppFlags)
	w.tee(pnFl)
	w.i32(sfbDone)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamNextDone)
	w.op(0x0F)
	w.end()
	w.get(pnCap)
	w.op(0x45)
	w.ifThen()
	w.i32(1)
	w.set(pnCap)
	w.end()
	w.aLoad(pnA, ppState)
	w.set(pnSt)
	w.aLoad(pnA, ppEnd)
	w.aLoad(pnA, ppILen)
	w.op(0x6B)
	w.get(pnI)
	w.op(0x6B)
	w.set(pnBias)
	w.aLoad(pnA, ppPos)
	w.get(pnBias)
	w.op(0x6B)
	w.set(pnP)
	w.get(pnI)
	w.aLoad(pnA, ppILen)
	w.op(0x6A)
	w.tee(pnReal)
	w.aLoad(pnA, uint32(e.blockBytes())) //nolint:gosec // a small block
	w.get(pnBias)
	w.op(0x6B)
	w.tee(pnPE)
	w.get(pnPE)
	w.get(pnReal)
	w.op(0x49)
	w.op(0x1B)
	w.set(pnPE)
	w.aLoad(pnA, ppEmitK)
	w.set(pnK)
	for r := uint32(0); r < R; r++ {
		w.aLoad(pnA, ppRegs+4*r)
		w.set(pnR0 + r)
	}
	out := w.block()
	// emits writes an action's emits from the resume index; a full buffer
	// saves the index and leaves with nothing else of the byte done.
	emits := func(a spAction) {
		for j, em := range a.emit {
			w.get(pnK)
			w.i32(int32(j)) //nolint:gosec // a small index
			w.op(0x4D)      // le_u: not written yet
			w.ifThen()
			w.get(pnCnt)
			w.get(pnCap)
			w.op(0x46)
			w.ifThen()
			w.i32(int32(j)) //nolint:gosec // a small index
			w.set(pnK)
			w.get(pnCnt)
			w.set(pnRet)
			w.br(out)
			w.end()
			w.get(pnOut)
			w.get(pnCnt)
			w.i32(abi.StreamSetFindEntryBytes)
			w.op(0x6C)
			w.op(0x6A)
			w.tee(pnT1)
			w.i32(int32(e.ids[em[0]])) //nolint:gosec // a pattern id
			w.b = st32(w.b, 0)
			w.get(pnT1)
			end := func() {
				pos()
				if em[2] != 0 {
					w.i32(em[2])
					w.op(0x6B)
				}
			}
			if em[1] == sfFreshReg {
				end()
			} else {
				w.get(reg(em[1]))
			}
			w.b = st32(w.b, 4)
			w.get(pnT1)
			end()
			w.b = st32(w.b, 8)
			w.get(pnCnt)
			w.i32(1)
			w.op(0x6A)
			w.set(pnCnt)
			w.end()
		}
		w.i32(0)
		w.set(pnK)
	}
	// skipLb: the label of each loop skip, open while a byte's step runs.
	var skipLb []int
	// dispatch runs the action in local act: eof — the emits only.
	dispatch := func(eof bool) {
		n := len(e.actions)
		blocks := make([]int, n)
		after := w.block()
		for k := n - 1; k >= 0; k-- {
			blocks[k] = w.block()
		}
		w.get(pnAct)
		w.op(0x0E)
		w.b = utils.AppendULEB128(w.b, uint32(n)) //nolint:gosec // ≤ 32,768
		for k := 0; k < n; k++ {
			w.b = utils.AppendULEB128(w.b, w.depth(blocks[k]))
		}
		w.b = utils.AppendULEB128(w.b, w.depth(blocks[0]))
		w.end() // block 0: no action
		w.br(after)
		for k := 1; k < n; k++ {
			w.end() // block k
			a := e.actions[k]
			emits(a)
			if !eof {
				for _, cp := range a.copies {
					w.get(reg(cp[1]))
					w.set(reg(cp[0]))
				}
				for _, fr := range a.fresh {
					pos()
					w.set(reg(fr))
				}
				if sk := e.skipOf(k); sk != 0 {
					w.br(skipLb[sk-1])
					continue
				}
			}
			w.br(after)
		}
		w.end() // after
	}
	l := w.loop()
	{
		w.get(pnP)
		w.get(pnPE)
		w.op(0x46)
		w.ifThen()
		{
			w.get(pnPE)
			w.get(pnReal)
			w.op(0x47)
			w.ifThen()
			w.get(pnCnt)
			w.i32(sfWindow)
			w.get(pnCnt)
			w.op(0x1B)
			w.set(pnRet)
			w.br(out)
			w.end()
			w.get(pnFl)
			w.i32(sfbFinish)
			w.op(0x71)
			w.ifThen()
			{
				w.get(pnSt)
				w.i32(2)
				w.op(0x74)
				w.tLoad32(memIdx, e.eofOff)
				w.set(pnAct)
				dispatch(true)
				w.get(pnFl)
				w.i32(sfbDone)
				w.op(0x72)
				w.set(pnFl)
				w.get(pnCnt)
				w.i32(abi.StreamNextDone)
				w.get(pnCnt)
				w.op(0x1B)
				w.set(pnRet)
				w.br(out)
			}
			w.end()
			w.get(pnCnt)
			w.ifThen()
			w.get(pnCnt)
			w.set(pnRet)
			w.br(out)
			w.end()
			// NEED INPUT: the keep count once the block is saved.
			w.i32(1)
			w.set(pnNeedKeep)
			w.get(pnFl)
			w.i32(sfbRebase)
			w.op(0x72)
			w.set(pnFl)
			w.i32(0)
			w.set(pnRet)
			w.br(out)
		}
		w.end()
		if x != nil && e.skip != nil {
			x.skipIfIdle(func() { x.idleSkip(sk) }, func() {
				// The skip may have reached the end of what may be read.
				w.get(pnP)
				w.get(pnPE)
				w.op(0x46)
				w.brIf(l)
			})
		}
		skipLb = make([]int, len(e.loops))
		for k := len(e.loops) - 1; k >= 0; k-- {
			skipLb[k] = w.block()
		}
		w.get(pnSt)
		if e.cm4 {
			w.i32(4 * int32(len(p.reps))) //nolint:gosec // ≤ 64
		} else {
			w.i32(int32(len(p.reps))) //nolint:gosec // ≤ 256
		}
		w.op(0x6C)
		w.get(pnP)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(memIdx, e.cmapOff)
		w.op(0x6A)
		if !e.cm4 {
			w.i32(2)
			w.op(0x74)
		}
		w.tLoad32(memIdx, e.transOff)
		w.tee(pnE)
		w.i32(0x10000)
		w.op(0x4F) // ge_u: an action or a dead next state
		w.ifThen()
		{
			w.get(pnE)
			w.i32(ppActShift)
			w.op(0x76)
			w.i32(ppActMask)
			w.op(0x71)
			w.set(pnAct)
			dispatch(false)
			w.get(pnE)
			w.i32(0xFFFF)
			w.op(0x71)
			w.set(pnSt)
			w.get(pnP)
			w.i32(1)
			w.op(0x6A)
			w.set(pnP)
			w.get(pnE)
			w.i32(0)
			w.op(0x48) // lt_s: dead
			w.ifThen()
			w.get(pnFl)
			w.i32(sfbDone)
			w.op(0x72)
			w.set(pnFl)
			w.get(pnCnt)
			w.i32(abi.StreamNextDone)
			w.get(pnCnt)
			w.op(0x1B)
			w.set(pnRet)
			w.br(out)
			w.end()
			w.get(pnCnt)
			w.get(pnCap)
			w.op(0x46)
			w.ifThen()
			w.get(pnCnt)
			w.set(pnRet)
			w.br(out)
			w.end()
			w.br(l)
		}
		w.end()
		w.get(pnE)
		w.set(pnSt)
		w.get(pnP)
		w.i32(1)
		w.op(0x6A)
		w.set(pnP)
		// After a quiet step out of the idle states, 8 bytes a turn. Not
		// from the loop's top: there the walk has often just left an idle
		// state on a byte whose step is an action, and log text leaves idle
		// states for 1-2 bytes at a time — a turn entered at the top cost
		// +11% to +18% fuel there, entered here +0.8%.
		t := productTurn{st: pnSt, p: pnP, end: pnPE, e: pnE, rowMul: int32(len(p.reps)), cm4: e.cm4, //nolint:gosec // ≤ 256
			cmapOff: e.cmapOff, transOff: e.transOff, memIdx: memIdx}
		if x != nil && e.skip != nil {
			t.nIdle = e.skip.nIdle
			w.get(pnSt)
			w.i32(t.nIdle)
			w.op(0x49) // lt_u: idle, the skip at the top
			w.brIf(l)
		}
		t.emit(w, l, l, nil)
		w.br(l)
		// A loop was entered (never a dead state): past the byte, the
		// results buffer's test, then across the run. The loop's top has the
		// end test.
		for k := range skipLb {
			w.end()
			w.get(pnE)
			w.i32(0xFFFF)
			w.op(0x71)
			w.set(pnSt)
			w.get(pnP)
			w.i32(1)
			w.op(0x6A)
			w.set(pnP)
			w.get(pnCnt)
			w.get(pnCap)
			w.op(0x46)
			w.ifThen()
			w.get(pnCnt)
			w.set(pnRet)
			w.br(out)
			w.end()
			x.loopSkip(e.loops[k], sk)
			w.br(l)
		}
	}
	w.end() // loop
	w.end() // out
	w.aStoreLocal(pnA, ppState, pnSt)
	w.get(pnA)
	pos()
	w.b = st32(w.b, ppPos)
	w.aStoreLocal(pnA, ppFlags, pnFl)
	w.aStoreLocal(pnA, ppEmitK, pnK)
	for r := uint32(0); r < R; r++ {
		w.aStoreLocal(pnA, ppRegs+4*r, pnR0+r)
	}
	w.get(pnNeedKeep)
	w.ifThen()
	{
		// keep = end − floor; past 2^31 the attempt is too old.
		w.aLoad(pnA, ppEnd)
		e.keepFloor(w, memIdx, pnA, pnT1, pnT2, pnE, pnAct)
		w.op(0x6B)
		w.tee(pnT1)
		w.b = i32c(w.b, int32(-0x80000000))
		w.op(0x4B)
		w.ifThen()
		w.get(pnA)
		w.i32(abi.StreamAttemptTooOld)
		w.b = st32(w.b, ppFatal)
		w.i32(abi.StreamAttemptTooOld)
		w.op(0x0F)
		w.end()
		w.get(pnOut)
		w.get(pnT1)
		w.b = st32(w.b, 0)
	}
	w.end()
	w.get(pnRet)
	return w.endBody()
}
