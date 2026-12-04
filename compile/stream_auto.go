package compile

import (
	"encoding/binary"
	"fmt"
	"regexp/syntax"
)

// THE STREAMING FIND AUTOMATON.
//
// A streaming find reads its input in chunks, forward only: it cannot walk
// back from an inner literal to a match's start, as the whole-input
// literal-anchored find does, nor re-read from a start it tried. So it is a
// determinized Pike VM over the pattern's syntax.Prog with Go's leftmost-first
// rules:
//
//   - a state is an ORDERED list of threads, highest priority first;
//   - while no match has been recorded in the current attempt, a fresh thread
//     at the program's start is appended at lowest priority at every position
//     (a later start can only win when no earlier one matches);
//   - the closure is evaluated when the next byte is known, which is what
//     gives `\b`, `$` and `(?m)$` their right-hand context; the previous
//     byte's kind is in the state, which gives `\b`, `^` and `(?m)^` their
//     left-hand one;
//   - a thread reaching Match records the match and cuts every
//     lower-priority thread; the attempt goes on while a higher-priority
//     thread lives, and is DECIDED when none does.
//
// Each thread's START lives in a register; threads of one start share it.
// Starts are in priority order (an earlier start is a higher priority), so a
// transition's register work is a compaction — copies to lower indices only —
// plus at most one `reg = pos`.
//
// Go's FindAll loop is built in: a decided match [s,e) is reported, and the
// search restarts at e, or at the next position after an empty match; an
// empty match at a restart position that abuts the previous match is dropped
// (the restart state's GUARD). The restart re-reads the bytes past e that the
// attempt read before it was decided — its READ-PAST (stream_readpast.go).
//
// Every state is DOMINANCE-PRUNED (stream_prune.go): a thread that can never
// decide an answer is dropped when it is created.
//
// UNICODE MODE. The program is lowered to UTF-8 bytes, and no match, empty
// included, starts inside a character (Go's reading: a position inside a
// VALID sequence; a stray continuation byte, and every byte of an invalid
// sequence, is a character of its own). A lowered program never consumes a
// continuation byte as a first byte, so only an EMPTY match could start inside
// a character. Whether a continuation byte is inside a valid sequence can need
// up to two bytes AFTER it (the sequence may still break), so where the
// program's empty match can hold between two such bytes (uE), the state
// carries a UTF-8 decoder and, at a position not yet decidable, a PENDING
// start: a register holding the position whose empty match is recorded if the
// sequence breaks (the position was a character of its own after all), and
// dropped if it completes. At most 3 bytes later, or at the end of the input.

// sfNoRec / sfFreshReg are the special values of a record source.
const (
	sfNoRec    int32 = -2 // nothing recorded
	sfFreshReg int32 = -1 // the match starts here, at the current position
)

// sfThr is one thread: its pc and the register holding its start.
type sfThr struct {
	pc  uint32
	src int32
}

// sfState is one automaton state.
type sfState struct {
	thr   []sfThr
	nregs int  // registers: the threads' starts in order, then the pending start
	ctx   int8 // the kind of the byte before the current position
	u8    u8State
	// searching: no match recorded yet in this attempt, so a fresh start is
	// added at every start position.
	searching bool
	matched   bool // a match is recorded and waits for its decision
	rejected  bool // the recorded match is the empty one a guard drops
	guard     bool // a restart state after a non-empty match
	pend      bool // a pending start (Unicode mode, uE): the last register
}

func (s *sfState) key() string {
	b := make([]byte, 0, 8+8*len(s.thr))
	flags := byte(0)
	for i, f := range []bool{s.searching, s.matched, s.rejected, s.guard, s.pend} {
		if f {
			flags |= 1 << i
		}
	}
	b = append(b, byte(s.ctx), byte(s.u8), flags)
	b = binary.LittleEndian.AppendUint32(b, uint32(s.nregs))
	for _, t := range s.thr {
		b = binary.LittleEndian.AppendUint32(b, t.pc)
		b = binary.LittleEndian.AppendUint32(b, uint32(t.src))
	}
	return string(b)
}

// sfAction is what a transition does besides moving to its next state. The
// record is applied first, against the OLD registers; then the copies, in
// order; then the fresh register.
type sfAction struct {
	// rec is the register holding the recorded match's start (its end is the
	// current position), sfFreshReg for a match starting here, sfNoRec for
	// none.
	rec int32
	// recEmpty: the record is the empty match at register rec's position (a
	// pending start that turned out to be one): its end is its start.
	recEmpty bool
	copies   [][2]int32 // new register ← old register; dst < src
	fresh    int32      // new register ← the current position; -1 none
	final    bool       // the attempt is decided: report unless rej, restart
	rej      bool
}

func (a sfAction) key() string { return fmt.Sprint(a) }

// sfEOF is what a state does at the end of the input.
type sfEOF struct {
	kind     int8 // sfEOFNone, sfEOFRecorded (report the match recorded earlier), sfEOFHit (record, then report)
	rec      int32
	recEmpty bool
	rej      bool
}

const (
	sfEOFNone int8 = iota
	sfEOFRecorded
	sfEOFHit
)

// streamAuto is a built streaming find (or, anchored, a prefix match) automaton.
type streamAuto struct {
	prog     *syntax.Prog
	unicode  bool
	anchored bool // a PREFIX match: one attempt, from position 0 (no export yet, TODO 146)
	// uE: the program can match empty inside a character, so the state
	// carries the UTF-8 decoder and pending starts (see above).
	uE bool

	classOf [256]uint8
	reps    []int // the smallest byte of each class

	states []*sfState
	// final is the pseudo-state a decided attempt moves to: len(states).
	final   int
	trans   []int32 // state × class → next state (final included)
	act     []int32 // state × class → action index, 0 none
	actions []sfAction
	eof     []sfEOF
	// restart is the state an attempt starts in: by the kind of the byte
	// before the position, the guard, and the decoder's state there. The
	// stream's first state is restart[skBound][0][0].
	restart [4][2][u8States]int32
	maxRegs int
	// rows: the notes rows (stream_notes.go), set after the build.
	rows []int32
	// dead: from this state no match can be recorded any more (it holds
	// none): the stream is COMPLETE there.
	dead []bool
}

func (d *streamAuto) nclass() int { return len(d.reps) }

// at is the index of (state, byte) in trans and act.
func (d *streamAuto) at(state, c int) int { return state*len(d.reps) + int(d.classOf[c]) }

// errStreamStates is a streaming automaton over its state limit.
type errStreamStates struct{ limit int }

func (e *errStreamStates) Error() string {
	return fmt.Sprintf("its streaming automaton has more than %d states", e.limit)
}

// sfBuilder builds one streamAuto.
type sfBuilder struct {
	d     *streamAuto
	dom   *domProg
	idx   map[string]int32
	seen  []uint32
	gen   uint32
	limit int
	// startHits[ctx][next]: the start's closure reaches Match between a byte
	// of kind ctx and one of kind next.
	startHits [4][4]bool
}

// buildStreamFind builds the streaming find automaton of rp — anchored, a
// PREFIX match: one attempt, from position 0 — within limit states.
func buildStreamFind(rp resolvedProg, limit int, anchored bool) (*streamAuto, error) {
	prog := rp.prog
	d := &streamAuto{prog: prog, unicode: rp.unicode(), anchored: anchored}
	b := &sfBuilder{d: d, dom: newDomProg(prog), idx: map[string]int32{}, seen: make([]uint32, len(prog.Inst)), limit: limit}
	for ctx := int8(0); ctx < 4; ctx++ {
		for next := int8(0); next < 4; next++ {
			b.startHits[ctx][next] = b.dom.closure(b.dom.intern([]uint32{uint32(prog.Start)}), ctx, next).match
		}
	}
	// Only a continuation byte after a lead or a continuation can be inside a
	// character, so only the start's empty match between two OTHER bytes
	// needs the decoder.
	d.uE = d.unicode && !anchored && b.startHits[skOther][skOther]
	streamByteClasses(d, []*syntax.Prog{prog}, d.uE)

	if anchored {
		s := &sfState{ctx: skBound, searching: true}
		id, err := b.add(s)
		if err != nil {
			return nil, err
		}
		for i := range d.restart {
			for g := range d.restart[i] {
				for u := range d.restart[i][g] {
					d.restart[i][g][u] = id
				}
			}
		}
	} else {
		for ctx := int8(0); ctx < 4; ctx++ {
			for g := 0; g < 2; g++ {
				for u := u8State(0); u < u8States; u++ {
					if u != 0 && !d.uE {
						d.restart[ctx][g][u] = d.restart[ctx][g][0]
						continue
					}
					id, err := b.add(&sfState{ctx: ctx, searching: true, guard: g == 1, u8: u})
					if err != nil {
						return nil, err
					}
					d.restart[ctx][g][u] = id
				}
			}
		}
	}
	d.actions = []sfAction{{rec: sfNoRec, fresh: -1}}
	actIdx := map[string]int32{d.actions[0].key(): 0}
	addAct := func(a sfAction) int32 {
		if a.rec == sfNoRec && len(a.copies) == 0 && a.fresh < 0 && !a.final {
			return 0
		}
		k := a.key()
		if i, ok := actIdx[k]; ok {
			return i
		}
		i := int32(len(d.actions))
		actIdx[k] = i
		d.actions = append(d.actions, a)
		return i
	}
	type pend struct{ to, act int32 }
	var out []pend
	for i := 0; i < len(d.states); i++ {
		s := d.states[i]
		clos := map[int8]sfClosure{}
		for _, c := range d.reps {
			r := b.step(s, c, clos)
			to := int32(-1)
			if !r.final {
				id, err := b.add(r.next)
				if err != nil {
					return nil, err
				}
				to = id
			}
			out = append(out, pend{to, addAct(r.act)})
		}
		r := b.step(s, -1, clos)
		d.eof = append(d.eof, r.eof)
	}
	n := len(d.states)
	d.final = n
	d.trans = make([]int32, len(out))
	d.act = make([]int32, len(out))
	for i, p := range out {
		if p.to < 0 {
			d.trans[i] = int32(n)
		} else {
			d.trans[i] = p.to
		}
		d.act[i] = p.act
	}
	if !anchored {
		d.noteRows()
	}
	d.markDead()
	return d, nil
}

// markDead fills d.dead: a state holding no recorded match or pending start,
// from which no transition and no end of the input can record one. Such a
// walk is never decided again, so it never restarts.
func (d *streamAuto) markDead() {
	n, nc := len(d.states), d.nclass()
	live := make([]bool, n)
	rev := make([][]int32, n)
	var q []int32
	for i := 0; i < n; i++ {
		rec := d.eof[i].kind != sfEOFNone || d.states[i].matched || d.states[i].pend
		for cl := 0; cl < nc; cl++ {
			to := d.trans[i*nc+cl]
			if d.actions[d.act[i*nc+cl]].rec != sfNoRec {
				rec = true
			}
			if int(to) != d.final {
				rev[to] = append(rev[to], int32(i))
			}
		}
		if rec {
			live[i] = true
			q = append(q, int32(i))
		}
	}
	for len(q) > 0 {
		u := q[len(q)-1]
		q = q[:len(q)-1]
		for _, v := range rev[u] {
			if !live[v] {
				live[v] = true
				q = append(q, v)
			}
		}
	}
	d.dead = make([]bool, n)
	for i := range live {
		d.dead[i] = !live[i]
	}
}

func (b *sfBuilder) add(s *sfState) (int32, error) {
	k := s.key()
	if i, ok := b.idx[k]; ok {
		return i, nil
	}
	if len(b.d.states) >= b.limit {
		return 0, &errStreamStates{limit: b.limit}
	}
	i := int32(len(b.d.states))
	b.idx[k] = i
	b.d.states = append(b.d.states, s)
	if s.nregs > b.d.maxRegs {
		b.d.maxRegs = s.nregs
	}
	return i, nil
}

// sfClosure is a thread list's closure before a byte of one kind: the
// consuming threads in priority order, and the source of the first Match
// reached (cutting every lower-priority thread), if any.
type sfClosure struct {
	cons   []sfThr
	hit    bool
	hitSrc int32
}

// closure computes the closure of list, the previous byte of kind ctx, the
// next of kind next.
func (b *sfBuilder) closure(list []sfThr, ctx, next int8) sfClosure {
	prog := b.d.prog
	flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
	b.gen++
	g := b.gen
	var r sfClosure
	var visit func(pc uint32, src int32) bool
	visit = func(pc uint32, src int32) bool {
		if b.seen[pc] == g {
			return false
		}
		b.seen[pc] = g
		in := &prog.Inst[pc]
		switch in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			if visit(in.Out, src) {
				return true
			}
			return visit(in.Arg, src)
		case syntax.InstNop, syntax.InstCapture:
			return visit(in.Out, src)
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(in.Arg)&^flag == 0 {
				return visit(in.Out, src)
			}
			return false
		case syntax.InstMatch:
			r.hit, r.hitSrc = true, src
			return true
		case syntax.InstFail:
			return false
		}
		r.cons = append(r.cons, sfThr{pc, src})
		return false
	}
	for _, t := range list {
		if visit(t.pc, t.src) {
			break
		}
	}
	return r
}

// sfStep is one transition (or, at the end of the input, the EOF entry).
type sfStep struct {
	next  *sfState
	final bool
	act   sfAction
	eof   sfEOF
}

// step computes the transition of s on byte c, or the end of the input when
// c < 0. clos memoises s's closures by the next byte's kind and whether a
// fresh thread was added.
func (b *sfBuilder) step(s *sfState, c int, clos map[int8]sfClosure) sfStep {
	d := b.d
	prog := d.prog
	next := streamKind(c)

	// The UTF-8 decoder: is this a start position, a position still pending,
	// or one inside a character? And does a pending start resolve here?
	startPos, pendingPos := true, false
	nu := u8State(0)
	pendAlive, retro := s.pend, false
	if d.uE {
		var brk, done bool
		nu, brk, done = u8Step(s.u8, c)
		cont := c >= 0x80 && c < 0xC0
		startPos = c < 0 || !cont || s.u8 == 0 || brk
		pendingPos = !startPos && !done
		if pendAlive && brk {
			retro, pendAlive = true, false
		} else if pendAlive && done {
			pendAlive = false
		}
	}
	searching := s.searching && !retro

	list := s.thr
	fresh := false
	if searching && startPos {
		dominated := false
		for _, t := range s.thr {
			if b.dom.dominates(t.pc, uint32(prog.Start), s.ctx) {
				dominated = true
				break
			}
		}
		if !dominated {
			list = append(append(make([]sfThr, 0, len(s.thr)+1), s.thr...), sfThr{uint32(prog.Start), sfFreshReg})
			fresh = true
		}
	}
	ck := next
	if fresh {
		ck += 4
	}
	cl, ok := clos[ck]
	if !ok {
		cl = b.closure(list, s.ctx, next)
		clos[ck] = cl
	}
	// A pending start: a position whose empty match is recorded only if the
	// sequence turns out to break. Only the earliest one matters.
	newPend := false
	if pendingPos && searching && !cl.hit && !pendAlive && b.startHits[s.ctx][next] {
		newPend = true
	}

	act := sfAction{rec: sfNoRec, fresh: -1}
	rej := s.rejected
	switch {
	case cl.hit:
		act.rec = cl.hitSrc
		rej = s.guard && cl.hitSrc == sfFreshReg
		pendAlive, newPend = false, false
	case retro:
		act.rec, act.recEmpty = int32(s.nregs-1), true
		rej = false
	}
	matched := s.matched || cl.hit || retro

	if c < 0 {
		e := sfEOF{kind: sfEOFNone}
		switch {
		case act.rec != sfNoRec:
			e = sfEOF{kind: sfEOFHit, rec: act.rec, recEmpty: act.recEmpty, rej: rej}
		case s.matched:
			e = sfEOF{kind: sfEOFRecorded, rej: s.rejected}
		}
		return sfStep{eof: e}
	}

	// Consume c.
	var nt []sfThr
	used := map[uint32]bool{}
	for _, t := range cl.cons {
		in := &prog.Inst[t.pc]
		if in.MatchRune(rune(c)) && !used[in.Out] {
			used[in.Out] = true
			nt = append(nt, sfThr{in.Out, t.src})
		}
	}
	if len(nt) > 1 {
		kept := nt[:0:0]
		for _, t := range nt {
			dom := false
			for _, k := range kept {
				if b.dom.dominates(k.pc, t.pc, next) {
					dom = true
					break
				}
			}
			if !dom {
				kept = append(kept, t)
			}
		}
		nt = kept
	}

	// Canonical registers: the threads' starts in order of first appearance,
	// then the pending start.
	m := map[int32]int32{}
	var order []int32
	for k := range nt {
		src := nt[k].src
		j, ok := m[src]
		if !ok {
			j = int32(len(order))
			m[src] = j
			order = append(order, src)
		}
		nt[k].src = j
	}
	for j, o := range order {
		switch {
		case o == sfFreshReg:
			act.fresh = int32(j)
		case o != int32(j):
			act.copies = append(act.copies, [2]int32{int32(j), o})
		}
	}
	nregs := len(order)
	if pendAlive {
		if old := int32(s.nregs - 1); old != int32(nregs) {
			act.copies = append(act.copies, [2]int32{int32(nregs), old})
		}
		nregs++
	} else if newPend {
		act.fresh = int32(nregs)
		nregs++
	}
	pendNext := pendAlive || newPend

	if len(nt) == 0 && matched {
		act.final, act.rej = true, rej
		act.copies, act.fresh = nil, -1
		return sfStep{final: true, act: act}
	}
	ns := &sfState{
		thr: nt, nregs: nregs, ctx: next, u8: nu,
		searching: searching && !cl.hit && !d.anchored,
		matched:   matched, rejected: rej, pend: pendNext,
	}
	return sfStep{next: ns, act: act}
}

// streamByteClasses fills d's byte classes: bytes every consuming instruction
// of progs, the context kind and — with the decoder — the UTF-8 decoder treat
// alike.
func streamByteClasses(d *streamAuto, progs []*syntax.Prog, decoder bool) {
	sig := map[string]int{}
	var buf []byte
	for c := 0; c < 256; c++ {
		buf = append(buf[:0], byte(streamKind(c)))
		if decoder {
			buf = append(buf, u8Category(c))
		}
		for _, prog := range progs {
			for pc := range prog.Inst {
				in := &prog.Inst[pc]
				if !isConsuming(in) {
					continue
				}
				if in.MatchRune(rune(c)) {
					buf = append(buf, '1')
				} else {
					buf = append(buf, '0')
				}
			}
		}
		k := string(buf)
		id, ok := sig[k]
		if !ok {
			id = len(d.reps)
			sig[k] = id
			d.reps = append(d.reps, c)
		}
		d.classOf[c] = uint8(id)
	}
}

// The UTF-8 decoder the Unicode start rule needs: which bytes still complete
// the sequence the bytes so far began.
type u8State uint8

const (
	u8None    u8State = iota
	u8Need1           // one more continuation byte, 80-BF
	u8Need2           // two more, the next 80-BF
	u8Need2E0         // two more, the next A0-BF (after E0)
	u8Need2ED         // two more, the next 80-9F (after ED)
	u8Need3           // three more, the next 80-BF
	u8Need3F0         // three more, the next 90-BF (after F0)
	u8Need3F4         // three more, the next 80-8F (after F4)
	u8States          // the number of decoder states
)

// u8Lead is the decoder's state after byte c read at a character boundary:
// the sequence c begins, or u8None for ASCII, a continuation byte, an invalid
// byte and the end of the input.
func u8Lead(c int) u8State {
	switch {
	case c >= 0xC2 && c <= 0xDF:
		return u8Need1
	case c == 0xE0:
		return u8Need2E0
	case c == 0xED:
		return u8Need2ED
	case c >= 0xE1 && c <= 0xEF:
		return u8Need2
	case c == 0xF0:
		return u8Need3F0
	case c == 0xF4:
		return u8Need3F4
	case c >= 0xF1 && c <= 0xF3:
		return u8Need3
	}
	return u8None
}

// u8Step reads byte c (-1: the end of the input) in decoder state u: the next
// state; brk when an open sequence breaks here (c is not its next byte); done
// when c completes it.
func u8Step(u u8State, c int) (next u8State, brk, done bool) {
	if u == u8None {
		return u8Lead(c), false, false
	}
	lo, hi := 0x80, 0xBF
	switch u {
	case u8Need2E0:
		lo = 0xA0
	case u8Need2ED:
		hi = 0x9F
	case u8Need3F0:
		lo = 0x90
	case u8Need3F4:
		hi = 0x8F
	}
	if c < lo || c > hi {
		return u8Lead(c), true, false
	}
	switch u {
	case u8Need1:
		return u8None, false, true
	case u8Need2, u8Need2E0, u8Need2ED:
		return u8Need1, false, false
	}
	return u8Need2, false, false
}

// u8Category groups the bytes the decoder treats alike.
func u8Category(c int) byte {
	switch {
	case c < 0x80:
		return 0
	case c < 0x90:
		return 1
	case c < 0xA0:
		return 2
	case c < 0xC0:
		return 3
	case c < 0xC2:
		return 4
	case c < 0xE0:
		return 5
	case c == 0xE0:
		return 6
	case c == 0xED:
		return 7
	case c < 0xF0:
		return 8
	case c == 0xF0:
		return 9
	case c == 0xF4:
		return 10
	case c < 0xF4:
		return 11
	}
	return 12
}
