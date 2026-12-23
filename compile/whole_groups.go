package compile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/utils"
)

// groups_func over a text given WHOLE, by the code a groups STREAM runs
// (stream_find_emit.go): streaming is another way to get the input, not
// another way to match. One of three WAYS serves a pattern, chosen when
// compiling (planWholeGroups):
//
//   - ONE READ: the streaming groups automaton (buildStreamGroups) reads the
//     text once from `from`, its capture slots in registers, and answers at
//     the first decided match. No find runs before it, nothing is read twice,
//     and it keeps nothing between calls.
//   - JUMP: the pattern's find gives the match's extent, and one forward PASS
//     of the anchored automaton over that match fills the groups. For a find
//     that goes straight to a literal inside the match (`(\w+)@(\w+)\.com`),
//     where one read would step through every word before it, and for a
//     pattern that may read any distance past a match (`a*b|a`), where one
//     read would need notes to stay linear and the find has its own.
//   - The find, then the TDFA or Backtracking (selectBestEngine): where the
//     automaton is over its limits.
//
// Both bodies keep the capture body's signature, (ptr, len, out) → i32. The
// one-read body is itself the exported groups function
// (compiledPattern.anchored: it searches from the find-from global); the pass
// is a capture body in window mode, given the extent through the window
// globals and the whole text, so its assertions see the real bytes around the
// match.

// GroupsWay forces the way a groups_func over a whole text takes. For tests
// and measurements; the zero value is the compiler's choice.
type GroupsWay int

const (
	GroupsWayAuto    GroupsWay = iota
	GroupsWayEngines           // the find, then the TDFA or Backtracking
	GroupsWayOneRead
	GroupsWayJump
)

// wholeGroupsStates is the state limit of the automata here: a written
// max_dfa_states replaces it.
const (
	wholeGroupsStates        = 4096
	wholeGroupsStatesUnicode = 16384
)

// wholeNeedWindow: a search that does not begin at the text's start reads
// this many bytes before it looks for the pattern's needed words
// (needed_words.go). A search that begins at 0 looks at once: a text with no
// match is mostly found out in the first call, and a drive's later calls
// mostly find their match near.
const wholeNeedWindow = 512

// errWholeTooLarge: the body or its tables would be too large.
var errWholeTooLarge = errors.New("too many actions for one function")

// minimizeStream merges d's states that no text tells apart: the same actions
// on every byte and at the end of the input, and equivalent next states. The
// subset construction keeps states apart by the kind of the byte before them
// even where no assertion reads it, by whether a match is recorded, and by
// threads that end the same way. Registers are named by their numbers in the
// actions, so two states with equal actions use them alike. For a search
// that ends at its first match: the state after a match (restart's guard) is
// not looked at.
func minimizeStream(d *streamAuto) *streamAuto {
	n, nc := len(d.states), d.nclass()
	label := stateLabels(n, func(s int) string {
		var b strings.Builder
		fmt.Fprint(&b, d.dead[s], d.eof[s])
		for cl := range nc {
			i := s*nc + cl
			fmt.Fprint(&b, " ", d.act[i], int(d.trans[i]) == d.final)
		}
		return b.String()
	})
	to, num := hopcroftClasses(n, nc, d.trans, label)
	if num == n {
		return d
	}
	q := *d
	q.states, q.eof, q.dead = make([]*sfState, num), make([]sfEOF, num), make([]bool, num)
	q.trans, q.act, q.final, q.rows = make([]int32, num*nc), make([]int32, num*nc), num, nil
	for s := n - 1; s >= 0; s-- { // the first state of a block written last
		k := int(to[s])
		q.states[k], q.eof[k], q.dead[k] = d.states[s], d.eof[s], d.dead[s]
		for cl := range nc {
			i := s*nc + cl
			q.act[k*nc+cl] = d.act[i]
			if int(d.trans[i]) == d.final {
				q.trans[k*nc+cl] = int32(num) //nolint:gosec // a state count
			} else {
				q.trans[k*nc+cl] = to[d.trans[i]]
			}
		}
	}
	for c := range d.restart {
		for g := range d.restart[c] {
			for u := range d.restart[c][g] {
				q.restart[c][g][u] = to[d.restart[c][g][u]]
			}
		}
	}
	return &q
}

// startStates is the states a search may start in, by the byte before it.
func (f *streamFindEmit) startStates() []int32 {
	var out []int32
	seen := map[int32]bool{}
	for k := range f.auto.restart {
		if s := f.auto.restart[k][0][0]; !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// codeOps is about how many operations f's actions take, each a few bytes of
// code.
func (f *streamFindEmit) codeOps() int {
	n := 0
	for _, c := range f.codes {
		n += 2 + 2*len(c.copies)
		if c.rec != sfNoRec {
			n += 4 + 3*len(c.recCaps)
		}
	}
	return n
}

// wholeEmit is a body here: its tables laid out, and what the emitter needs.
type wholeEmit struct {
	f *streamFindEmit
	// words: a one-read body stops when none of them is in the text left.
	words []needWord
	rule  startRule // the Unicode start rule, for the search's first position
	// The PASS: the globals of the match's extent, the match's slots by the
	// state its walk ends in and the class of the byte after it — vecs, and
	// each state's row of indices into it (u16, nc of them and one for the end
	// of the text) at vecOff in the state's row.
	pass bool
	win  int32
	// originP1, plus one: a stream's pass's global of the address of position 0,
	// which its positions are relative to; 0: the text's first byte is.
	originP1 int32
	vecs     [][]int32
	vecOff   int32
	single   bool // one vector, whatever the state
}

// wholeOneReadAuto builds a pattern's one-read groups automaton.
func wholeOneReadAuto(pg resolvedProg, groups, limit int) (*streamAuto, error) {
	d, err := buildStreamAuto(pg, limit, streamAutoOpts{nslots: 2 * (groups - 1), once: true})
	if err != nil {
		return nil, err
	}
	if d.readPast() == streamReadPastUnbounded {
		return nil, errWholeReadPast
	}
	if d.maxRegs > sfiRegsMask {
		return nil, errWholeTooLarge
	}
	return minimizeStream(d), nil
}

// layOneRead lays the tables of rp's one-read automaton d out from tableBase.
func layOneRead(d *streamAuto, rp resolvedPattern, groups int, tableBase int64, noMatch bool) (*wholeEmit, []byte, int64, error) {
	f := &streamFindEmit{auto: d, whole: true, groups: groups, noMatch: noMatch}
	f, data, end, err := f.layout("", config.StreamingConfig{}, tableBase)
	if err != nil {
		return nil, nil, 0, err
	}
	if f.codeOps() > streamProductMaxOps {
		return nil, nil, 0, errWholeTooLarge
	}
	x := &wholeEmit{f: f, rule: startRuleFor(rp)}
	if d.prog.StartCond()&syntax.EmptyBeginText == 0 { // else the read soon ends
		x.words = neededWords(rp)
	}
	return x, appendDataSegment(nil, f.cmapOff, data), end, nil
}

// errWholeReadPast: one read of the pattern may read any distance past a
// match, again and again.
var errWholeReadPast = errors.New("the bytes read past a match are not bounded")

// buildWholePass builds the groups pass over a match whose extent is known:
// the anchored automaton with its records dropped — they mark ends the match
// already has — so its loops are quiet. win is the first of the two window
// globals.
func buildWholePass(pg resolvedProg, groups, limit int, tableBase int64, win int32, longRuns bool) (*wholeEmit, []byte, int64, error) {
	full, err := buildStreamAuto(pg, limit, streamAutoOpts{anchored: true, overlap: true, nslots: 2 * (groups - 1)})
	if err != nil {
		return nil, nil, 0, err
	}
	if full.maxRegs > sfiRegsMask {
		return nil, nil, 0, errWholeTooLarge
	}
	x := &wholeEmit{pass: true, win: win}
	n, nc := len(full.states), full.nclass()
	// The slots a match ending here has: the record on the byte after it, or
	// the one at the end of the text. 0: no match ends here.
	idx := map[string]int32{}
	vec := func(rec int32, caps []int32) int32 {
		if rec == sfNoRec {
			return 0
		}
		k := fmt.Sprint(caps)
		if _, ok := idx[k]; !ok {
			x.vecs = append(x.vecs, caps)
			idx[k] = int32(len(x.vecs)) //nolint:gosec // checked below
		}
		return idx[k]
	}
	accept := make([]int32, n*(nc+1))
	for s := range n {
		for cl := range nc {
			a := full.actions[full.act[s*nc+cl]]
			accept[s*(nc+1)+cl] = vec(a.rec, a.recCaps)
		}
		if e := full.eof[s]; e.kind == sfEOFHit {
			accept[s*(nc+1)+nc] = vec(e.rec, e.recCaps)
		}
	}
	x.single = len(x.vecs) == 1
	// The walk: the moves alone. A step that decides is never taken inside a
	// match: it traps. Nor is a step to a state no match can end from, which
	// is made the same step. (Counting such a byte in the state's own loop, so
	// that `\w+` before an `@` is left at the `@` alone and crossed 16 bytes at
	// a time, costs more than it saves: such runs are mostly short.)
	d := *full
	d.act, d.actions, d.eof, d.dead = make([]int32, n*nc), []sfAction{{rec: sfNoRec, fresh: -1}}, make([]sfEOF, n), endless(full, accept)
	d.trans = slices.Clone(full.trans)
	acts := map[string]int32{d.actions[0].key(): 0}
	for i, a := range full.act {
		m := full.actions[a]
		if to := int(full.trans[i]); to == full.final || d.dead[to] {
			d.trans[i] = int32(full.final) //nolint:gosec // a state number
			m = sfAction{rec: sfNoRec, fresh: -1, final: true}
		}
		m.rec, m.recEmpty, m.recCaps, m.rej = sfNoRec, false, nil, false
		k := m.key()
		if _, ok := acts[k]; !ok {
			acts[k] = int32(len(d.actions)) //nolint:gosec // under len(full.actions)
			d.actions = append(d.actions, m)
		}
		d.act[i] = acts[k]
	}
	// States are merged where their accept rows agree too: the row stands in
	// for the end-of-input action, which the pass has no use for.
	rowIdx := map[string]int32{}
	var rows [][]int32
	for s := range n {
		row := accept[s*(nc+1) : (s+1)*(nc+1)]
		if x.single {
			row = nil
		}
		k := fmt.Sprint(row)
		if _, ok := rowIdx[k]; !ok {
			rowIdx[k] = int32(len(rows)) //nolint:gosec // a state count
			rows = append(rows, row)
		}
		d.eof[s] = sfEOF{rec: rowIdx[k]}
	}
	m := minimizeStream(&d)
	rowOf := make([]int32, len(m.states))
	for s := range rowOf {
		rowOf[s] = m.eof[s].rec
		m.eof[s] = sfEOF{}
	}
	f := &streamFindEmit{auto: m, whole: true, noIdle: true, groups: groups, longRuns: longRuns}
	f, data, end, err := f.layout("", config.StreamingConfig{}, tableBase)
	if err != nil {
		return nil, nil, 0, err
	}
	if f.codeOps()+3*len(x.vecs)*(groups-1) > streamProductMaxOps || len(x.vecs) > 0xFFFF {
		return nil, nil, 0, errWholeTooLarge
	}
	x.f = f
	segs := appendDataSegment(nil, f.cmapOff, data)
	if !x.single {
		// By the emitted state: state × (nc + 1), u16.
		x.vecOff = int32(end) //nolint:gosec // a table address
		tab := make([]byte, 2*len(m.states)*(nc+1))
		for s, r := range rowOf {
			for cl, v := range rows[r] {
				binary.LittleEndian.PutUint16(tab[2*(int(f.perm[s])*(nc+1)+cl):], uint16(v)) //nolint:gosec // checked above
			}
		}
		segs = append(segs, appendDataSegment(nil, x.vecOff, tab)...)
		end += int64(len(tab))
	}
	return x, segs, end, nil
}

// endless is, by state, whether no match can end from it on: accept is the
// states' rows, a cell per class of the byte after the match and one for the
// end of the text.
func endless(d *streamAuto, accept []int32) []bool {
	n, nc := len(d.states), d.nclass()
	from := make([][]int32, n) // the states that step into each
	out := make([]bool, n)
	var stack []int32
	for s := range n {
		out[s] = true
		for cl := range nc {
			if to := int(d.trans[s*nc+cl]); to != d.final {
				from[to] = append(from[to], int32(s)) //nolint:gosec // a state number
			}
		}
		if slices.ContainsFunc(accept[s*(nc+1):(s+1)*(nc+1)], func(v int32) bool { return v != 0 }) {
			out[s] = false
			stack = append(stack, int32(s)) //nolint:gosec // a state number
		}
	}
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, q := range from[s] {
			if out[q] {
				out[q] = false
				stack = append(stack, q)
			}
		}
	}
	return out
}

// note describes the body for the report.
func (x *wholeEmit) note() string {
	s := fmt.Sprintf("%d states, %d byte classes", len(x.f.auto.states), x.f.auto.nclass())
	if n := x.f.idleSkipNote(); n != "" {
		s += "; while no match is open: " + n
	}
	if n := x.f.loopSkipNote(); n != "" {
		s += "; in a looping state: " + n
	}
	if len(x.words) > 0 {
		var ws []string
		for _, w := range x.words {
			ws = append(ws, fmt.Sprintf("%q", w.b))
		}
		s += "; stops where the text left holds none of " + strings.Join(ws, ", ")
	}
	return s
}

// segs is how many data segments the body's tables take.
func (x *wholeEmit) segs() int {
	if x.pass && !x.single {
		return 2
	}
	return 1
}

// The bodies' parameters.
const (
	wgPtr, wgLen, wgOut = 0, 1, 2
)

// body emits (ptr, len, out) → i32: the match's end, or abi.NoMatch.
func (e *wholeEmit) body(memIdx int) ([]byte, findFromMode) {
	f := e.f
	x := &sfNext{f: f, w: newWbuf(3), memIdx: memIdx, kI: wgPtr, whole: e}
	w := x.w
	cur := w.loc.ScanCursor()
	// First the locals the skips and the word scan address as bytes.
	x.lP = uint32(cur.Local())
	w.i32s(&x.lSt, &x.lPE)
	x.kSt, x.kP, x.kPE = x.lSt, x.lP, x.lPE
	if kind := f.locsKind(); kind != skipNone {
		x.skipLocs(kind)
	}
	mode := ffNative
	var ul utf8StartLocals
	if !e.pass && e.rule != startRuleNone {
		ul = utf8StartLocals{ptr: wgPtr, len: wgLen}
		w.i32s(&ul.k, &ul.c, &ul.n)
	}
	var sc *needScan
	if !e.pass && e.words != nil {
		sc = newNeedScan(w, e.words)
		w.i32s(&x.lreal)
	}
	w.i32s(&x.lE, &x.lAct, &x.lMS, &x.lME)
	x.lR0 = w.loc.Next()
	for range f.auto.maxRegs {
		w.i32L()
	}
	for range f.auto.nslots {
		x.lMC = append(x.lMC, w.i32L())
	}
	x.needs = sc
	at := func(l uint32) { // local l, a position, as an address
		w.get(l)
		x.origin()
		w.op(0x6A)
		w.set(l)
	}
	if e.pass {
		for i, l := range []uint32{x.lP, x.lPE} {
			w.op(0x23)                                              // global.get
			w.b = utils.AppendULEB128(w.b, uint32(e.win)+uint32(i)) //nolint:gosec // a global index
			w.set(l)
			at(l)
		}
	} else {
		rule := e.rule
		if rule == startRuleScan {
			// The automaton's decoder keeps every later start off the inside of
			// a character; it begins at a start position.
			rule = startRuleSeed
		}
		w.b, mode = emitFindFromSeedRule(w.b, cur, rule, ul)
		// The end of what may be read: the text's, or, where the needed words
		// are looked for, the first window's — empty for a search from 0,
		// which looks before it reads.
		w.get(wgPtr)
		w.get(wgLen)
		w.op(0x6A)
		if sc != nil {
			w.tee(x.lreal)
		}
		w.set(x.lPE)
		at(x.lP)
		if sc != nil {
			w.get(x.lP)
			w.get(x.lP)
			w.i32(wholeNeedWindow)
			w.op(0x6A)
			w.get(x.lP)
			w.get(wgPtr)
			w.op(0x46) // eq
			w.op(0x1B) // select
			w.tee(x.lPE)
			w.get(x.lreal)
			w.get(x.lPE)
			w.get(x.lreal)
			w.op(0x49) // lt_u
			w.op(0x1B) // select
			w.set(x.lPE)
		}
	}
	x.wholeStart()
	x.walk(false, 0)
	w.op(0x00) // the walk leaves by returning
	return w.endBody(), mode
}

// wholeStart sets the state a search starts in: one state, or by the kind of
// the byte before it.
func (x *sfNext) wholeStart() {
	f, w := x.f, x.w
	starts := f.startStates()
	if len(starts) == 1 {
		w.i32(f.stateOf(f.perm[starts[0]]))
		w.set(x.lSt)
	} else {
		w.get(x.lP)
		w.get(wgPtr)
		w.op(0x46) // eq: the text's start
		w.ifResult(0x7F)
		w.i32(f.stateOf(f.perm[f.auto.restart[skBound][0][0]]))
		w.els()
		w.get(x.lP)
		w.i32(1)
		w.op(0x6B)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.i32(1)
		w.op(0x74)
		w.tLoad16(x.memIdx, f.startOff)
		x.rowScale()
		w.end()
		w.set(x.lSt)
	}
	for _, s := range starts {
		if f.auto.dead[s] {
			// `^a` from anywhere but the start.
			f.infoOf(w, x.memIdx, x.lSt)
			w.i32(sfiDead)
			w.op(0x71)
			w.ifThen()
			x.complete(0)
			w.end()
			break
		}
	}
}

// wholeEnd is what the walk does at the end of what may be read.
func (x *sfNext) wholeEnd(loop, disp int) {
	f, w, e := x.f, x.w, x.whole
	if e.pass {
		x.passAccept()
		return
	}
	if x.needs != nil {
		// The window's end: with no needed word from here on, no match. An
		// attempt under way began at the search's start or later.
		w.get(x.lPE)
		w.get(x.lreal)
		w.op(0x47) // ne
		w.ifThen()
		if f.nIdle > 0 {
			w.get(x.lP)
		}
		w.get(wgPtr)
		w.op(0x23) // global.get
		w.b = utils.AppendULEB128(w.b, findFromGlobalIdx)
		w.op(0x6A)
		if f.nIdle > 0 {
			w.get(x.lSt)
			w.i32(f.stateOf(f.nIdle))
			w.op(0x49) // lt_u
			w.op(0x1B) // select: idle, from here
		}
		x.needs.emit(w, x.lreal, func() { x.complete(0) })
		if f.nIdle > 0 && x.needs.before >= 0 {
			// No match begins before the first word but by a known distance:
			// with none open, on to there.
			w.get(x.lSt)
			w.i32(f.stateOf(f.nIdle))
			w.op(0x49) // lt_u
			w.ifThen()
			before := int32(x.needs.before) //nolint:gosec // a match's bytes before a word
			w.get(x.needs.q)
			w.get(x.lP)
			w.op(0x6B)
			w.i32(before)
			w.op(0x4B) // gt_u
			w.ifThen()
			w.get(x.lP)
			w.set(x.needs.m)
			w.get(x.needs.q)
			w.i32(before)
			w.op(0x6B)
			w.set(x.lP)
			x.idleAfterSkip(skipLocals{from: x.needs.m})
			w.end()
			w.end()
		}
		w.get(x.lreal)
		w.set(x.lPE)
		w.br(loop)
		w.end()
	}
	// The end of the text: the state's end-of-input action.
	f.infoOf(w, x.memIdx, x.lSt)
	w.i32(sfiEOFShift)
	w.op(0x76)
	w.tee(x.lAct)
	w.op(0x45)
	w.ifThen()
	x.complete(0)
	w.end()
	w.br(disp)
}

// origin pushes the address of position 0: the text's first byte, or, in a
// stream's pass, where the bytes dropped before it began.
func (x *sfNext) origin() {
	w := x.w
	if g := x.whole.originP1; g > 0 {
		w.op(0x23)                                  // global.get
		w.b = utils.AppendULEB128(w.b, uint32(g-1)) //nolint:gosec // a global index
		return
	}
	w.get(wgPtr)
}

// slot pushes a capture slot of a record: register r's, the position itself,
// or, not set, the address one below the text, which is reported as −1.
func (x *sfNext) slot(r int32) {
	w := x.w
	switch r {
	case capUnset:
		x.origin()
		w.i32(1)
		w.op(0x6B)
	case sfFreshReg:
		w.get(x.lP)
	default:
		w.get(x.lR0 + uint32(r)) //nolint:gosec // a register
	}
}

// store writes the address push leaves as a position, at out + off.
func (x *sfNext) store(off int, push func()) {
	w := x.w
	w.get(wgOut)
	push()
	x.origin()
	w.op(0x6B)
	w.b = st32(w.b, uint32(off)) //nolint:gosec // a slot offset
}

// storeSlots writes a record's capture slots.
func (x *sfNext) storeSlots(caps []int32) {
	for k, r := range caps {
		if r == capUnset {
			x.w.get(wgOut)
			x.w.i32(-1)
			x.w.b = st32(x.w.b, uint32(8+4*k)) //nolint:gosec // a slot offset
			continue
		}
		x.store(8+4*k, func() { x.slot(r) })
	}
}

// wholeAction is an action's record, and a decision: a match recorded by the
// deciding step is written from the registers and returned; one recorded
// before it by the shared code at dec.
func (x *sfNext) wholeAction(c sfCode, dec int) {
	w := x.w
	if x.whole.pass {
		if c.final {
			w.op(0x00) // a match ends where the find said, never before
		}
		return
	}
	start := func() { x.slot(c.rec) }
	end := func() {
		if c.recEmpty {
			x.slot(c.rec)
		} else {
			w.get(x.lP)
		}
	}
	if c.final && c.rec == sfNoRec {
		w.br(dec)
		return
	}
	if c.final {
		x.store(0, start)
		x.store(4, end)
		x.storeSlots(c.recCaps)
		end()
		w.get(wgPtr)
		w.op(0x6B)
		w.op(0x0F)
		return
	}
	if c.rec == sfNoRec {
		return
	}
	start()
	w.set(x.lMS)
	end()
	w.set(x.lME)
	for k, r := range c.recCaps {
		x.slot(r)
		w.set(x.lMC[k])
	}
}

// wholeReport writes the match recorded earlier and returns its end.
func (x *sfNext) wholeReport() {
	w := x.w
	if x.whole.pass {
		w.op(0x00)
		return
	}
	x.store(0, func() { w.get(x.lMS) })
	x.store(4, func() { w.get(x.lME) })
	for k, l := range x.lMC {
		x.store(8+4*k, func() { w.get(l) })
	}
	w.get(x.lME)
	w.get(wgPtr)
	w.op(0x6B)
	w.op(0x0F)
}

// passAccept: the pass is at the match's end: its groups, by the state and
// the byte after it.
func (x *sfNext) passAccept() {
	f, w, e := x.f, x.w, x.whole
	x.w.get(wgOut)
	w.op(0x23)                                    // global.get
	w.b = utils.AppendULEB128(w.b, uint32(e.win)) //nolint:gosec // a global index
	w.b = st32(w.b, 0)
	x.store(4, func() { w.get(x.lP) })
	done := func(v []int32) {
		x.storeSlots(v)
		w.get(x.lP)
		w.get(wgPtr)
		w.op(0x6B)
		w.op(0x0F)
	}
	if e.single {
		done(e.vecs[0])
		return
	}
	nc := int32(f.auto.nclass()) //nolint:gosec // ≤ 256
	labels := make([]int, len(e.vecs)+1)
	for k := len(labels) - 1; k >= 0; k-- {
		labels[k] = w.block()
	}
	// vecOff + 2 × (state × (nc + 1) + class).
	w.get(x.lSt)
	if f.rowR > 0 {
		w.i32(f.rowR)
		w.op(0x6E) // div_u: the row's state
	}
	w.i32(nc + 1)
	w.op(0x6C)
	w.get(x.lP)
	w.get(wgPtr)
	w.get(wgLen)
	w.op(0x6A)
	w.op(0x46) // eq
	w.ifResult(0x7F)
	w.i32(nc)
	w.els()
	w.get(x.lP)
	w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	w.tLoad8(x.memIdx, f.cmapOff)
	if f.rowR > 0 {
		w.i32(2)
		w.op(0x76) // the class map holds class × 4
	}
	w.end()
	w.op(0x6A)
	w.i32(1)
	w.op(0x74)
	w.tLoad16(x.memIdx, e.vecOff)
	w.op(0x0E)
	w.b = utils.AppendULEB128(w.b, uint32(len(labels)-1)) //nolint:gosec // ≤ 65,535
	for _, l := range labels {
		w.b = utils.AppendULEB128(w.b, w.depth(l))
	}
	w.end()
	w.op(0x00) // no match ends here
	for _, v := range e.vecs {
		w.end()
		done(v)
	}
}

// ── Which way ───────────────────────────────────────────────────────────────

const (
	whyReadPast        = "one read may read any distance past a match, again and again"
	engineFallbackNote = "the find, then the TDFA or Backtracking: one read of the text is not possible — "
)

// planWholeGroups decides how re's groups_func fills its groups, once the
// literal-chain bodies have refused it. It answers the pattern compiled with
// a one-read body, or nil and the state limit of a groups pass (0: the TDFA or
// Backtracking) for the caller, which compiles the find.
func planWholeGroups(re config.PatternEntry, rp resolvedPattern, tableBase int64,
	forceGroupsEngine EngineType, buildOpts CompileOptions, hint *anchorHint) (*compiledPattern, int, error) {
	rep := buildOpts.report()
	way := buildOpts.GroupsWay
	if forceGroupsEngine != 0 || way == GroupsWayEngines {
		return nil, 0, nil
	}
	limit := wholeGroupsLimit(&buildOpts, rp.unicode())
	if g := buildOpts.streamGroups; g != nil {
		var err error
		if limit, err = streamMaxStates(re.Owner(), g.entry.Streaming, rp.unicode()); err != nil {
			return nil, 0, err
		}
	}
	if limit == 0 {
		rep.groupsWay("the find, then Backtracking: max_dfa_states is 0")
		return nil, 0, nil
	}
	pt, err := rp.parse()
	if err != nil {
		return nil, 0, nil //nolint:nilerr // the caller parses it again and reports it
	}
	_, _, affix := affixSingleCapture(pt.re, rp.unicode())
	if (affix || isWholePatternSingleCapture(pt.re)) && (way != GroupsWayOneRead || buildOpts.streamGroups == nil) {
		return nil, 0, nil // read off the match (whole_capture.go)
	}
	pg, _ := compileProg(pt) // syntax.Compile never fails (see detectUnicodeRune)
	jump := func(why string) (*compiledPattern, int, error) {
		rep.groupsWay("the find, then one pass over the match: " + why)
		return nil, limit, nil
	}
	if buildOpts.globals == nil {
		return nil, 0, nil // a body alone, with no module to hold the pass's globals
	}
	if way == GroupsWayJump {
		return jump("asked for")
	}
	if way == GroupsWayAuto {
		if why := findJumps(re, rp, pg, tableBase, limit, buildOpts, hint); why != "" {
			return jump(why)
		}
	}
	if buildOpts.streamGroups != nil {
		return planStreamGroups(re, rp, pg, tableBase, limit, forceGroupsEngine, buildOpts, hint, jump)
	}
	groups := pg.prog.NumCap / 2
	noMatch := buildOpts.LikelyMode == LikelyNoMatch
	d, err := wholeOneReadAuto(pg, groups, limit)
	if err == nil {
		// Whether it fits, before the rest of the entry is compiled.
		_, _, _, err = layOneRead(d, rp, groups, 0, noMatch)
	}
	switch {
	case errors.Is(err, errWholeReadPast):
		return jump(whyReadPast)
	case err != nil:
		why := err.Error()
		if over := (*errStreamStates)(nil); errors.As(err, &over) {
			why = fmt.Sprintf("the groups automaton has more than %d states", over.limit)
		}
		rep.groupsWay(engineFallbackNote + why)
		return nil, 0, nil
	}
	// The rest of the entry first, then the groups body and its tables.
	rest := re
	rest.GroupsFunc = ""
	p := &compiledPattern{tableEnd: tableBase}
	if rest.MatchFunc != "" || rest.FindFunc != "" {
		if p, err = compileWithoutGroups(rest, rp, tableBase, forceGroupsEngine, buildOpts, hint); err != nil {
			return nil, 0, err
		}
	}
	x, segs, end, err := layOneRead(d, rp, groups, (p.tableEnd+15)&^15, noMatch)
	if err != nil {
		return nil, 0, err
	}
	body, mode := x.body(buildOpts.tableMemIdx)
	p.setCaptureBody(append(utils.AppendULEB128(nil, uint32(len(body))), body...), mode)
	p.anchored, p.oneRead = true, true
	p.groupsExport = re.GroupsFunc
	p.groupNames = extractGroupNames(pt.re)
	p.numGroups = groups
	p.dataBytes = append(p.dataBytes, segs...)
	p.dataSegCount += x.segs()
	p.tableEnd = end
	rep.oneRead(x, rest.MatchFunc == "" && rest.FindFunc == "")
	return p, 0, nil
}

// findJumps is why re's find leaves out text one read would step through, ""
// when it does not.
func findJumps(re config.PatternEntry, rp resolvedPattern, pg resolvedProg, tableBase int64, limit int, buildOpts CompileOptions, hint *anchorHint) string {
	if m := findHintedMandatoryLit(rp, hint); m != nil && m.minOff > 0 {
		// `(\d{2}):(\d{2})`: a scan for the `:`, where one read opens a match
		// at every digit.
		return "the find looks for a literal inside the match, a bounded distance from its start"
	}
	lap := findLitAnchorPoint(re.Regexp, rp.unicode())
	if hint.bytes() != nil {
		if h, _ := findHintedLitAnchorPoint(re.Regexp, rp.unicode(), hint.bytes()); h != nil {
			lap = h
		}
	}
	if lap != nil && !unskippableLoop(lap.prefixRe, rp.unicode()) {
		lap = nil
	}
	if !hasEndText(pg.prog) && lap == nil {
		return ""
	}
	// Whether the find takes the literal, or reads backward from the end, is
	// its own to say: a trial compile, which leaves nothing behind.
	trial := buildOpts
	trial.Report, trial.globals, trial.groupsPass = nil, buildOpts.globals.clone(), limit
	trial.skipFlag = new(bool)
	if buildOpts.wordTable != nil {
		wt := *buildOpts.wordTable
		trial.wordTable = &wt
	}
	var h *anchorHint
	if hint != nil {
		h = newAnchorHint(re.AnchorLiteral, rp.unicode())
	}
	p, err := compilePatternBodies(re, rp, tableBase, 0, trial, h)
	switch {
	case err != nil:
		return ""
	case p.saSuffix:
		return "every match ends at the text's end, and the find reads backward from there"
	case lap != nil && p.litAnchorBackScanBody != nil:
		return "the find goes straight to a literal, behind a loop one read would step through"
	}
	return ""
}

// hasEndText reports whether p tests for the end of the text.
func hasEndText(p *syntax.Prog) bool {
	return slices.ContainsFunc(p.Inst, func(i syntax.Inst) bool {
		return i.Op == syntax.InstEmptyWidth && syntax.EmptyOp(i.Arg)&syntax.EmptyEndText != 0
	})
}

// addGroupsPass adds the groups pass to p, whose find is compiled, and
// reports whether it fits.
func (p *compiledPattern) addGroupsPass(pg resolvedProg, limit int, buildOpts CompileOptions) bool {
	groups := pg.prog.NumCap / 2
	win := int32(buildOpts.globals.Alloc()) //nolint:gosec // a global index
	buildOpts.globals.Alloc()               // the match's end, at win + 1
	origin := int32(-1)
	if buildOpts.streamGroups != nil {
		origin = int32(buildOpts.globals.Alloc()) //nolint:gosec // a global index
	}
	x, segs, end, err := buildWholePass(pg, groups, limit, (p.tableEnd+15)&^15, win, buildOpts.LikelyMode == LikelyMatch)
	if err != nil {
		buildOpts.report().groupsWay("the find, then the TDFA or Backtracking: one pass is not possible — " + err.Error())
		return false
	}
	x.originP1 = origin + 1
	p.passOriginP1 = origin + 1
	body, _ := x.body(buildOpts.tableMemIdx)
	p.captureBody = append(utils.AppendULEB128(nil, uint32(len(body))), body...)
	p.winGlobalP1 = win + 1
	p.numGroups = groups
	p.dataBytes = append(p.dataBytes, segs...)
	p.dataSegCount += x.segs()
	p.tableEnd = end
	buildOpts.report().groupsPass(x)
	return true
}

// wholeGroupsLimit is the automata's state limit: 0 when max_dfa_states: 0
// asks for Backtracking.
func wholeGroupsLimit(o *CompileOptions, unicode bool) int {
	if o.MaxDFAStates != 0 {
		return resolveMaxDFAStates(o, unicode)
	}
	if unicode {
		return wholeGroupsStatesUnicode
	}
	return wholeGroupsStates
}

// unskippableLoop reports whether re holds an unbounded loop over one
// character that one read cannot cross 16 bytes at a time: the bytes that end
// it are common in text (`\w+`, `\S+`; not `[^"]*`).
func unskippableLoop(re *syntax.Regexp, unicode bool) bool {
	if (re.Op == syntax.OpStar || re.Op == syntax.OpPlus || re.Op == syntax.OpRepeat && re.Max < 0) &&
		!loopSkippable(re.Sub[0], unicode) {
		return true
	}
	for _, s := range re.Sub {
		if unskippableLoop(s, unicode) {
			return true
		}
	}
	return false
}

// loopSkippable reports whether a loop over re, one character, has a loop
// skip (stream_loop_skip.go).
func loopSkippable(re *syntax.Regexp, unicode bool) bool {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	var in func(r rune) bool
	switch re.Op {
	case syntax.OpAnyChar:
		return true
	case syntax.OpAnyCharNotNL:
		in = func(r rune) bool { return r != '\n' }
	case syntax.OpCharClass:
		in = func(r rune) bool {
			for i := 0; i < len(re.Rune); i += 2 {
				if re.Rune[i] <= r && r <= re.Rune[i+1] {
					return true
				}
			}
			return false
		}
	default:
		return false
	}
	var exit []byte
	for c := rune(0); c < 256; c++ {
		// Above ASCII in Unicode mode: a class that holds all of it is crossed
		// by whole characters, any other stops at every such byte.
		if unicode && c >= 0x80 {
			if n := len(re.Rune); re.Op == syntax.OpCharClass && (n == 0 || re.Rune[n-2] > 0x80 || re.Rune[n-1] < 0x10FFFF) {
				exit = append(exit, byte(c))
			}
			continue
		}
		if !in(c) {
			exit = append(exit, byte(c))
		}
	}
	return shuftiBeatsScalar(exit)
}
