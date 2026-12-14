package compile

import "encoding/binary"

// LOCKSTEP automata: a set's `find` member as a product (stream_product.go)
// can step it — one step per byte, no byte ever read again.
//
// A member's own find automaton restarts at a match's END once the match is
// decided, and the bytes read in between (the read-past, stream_readpast.go)
// are read again: `abcd|ab` over `abcx` decides [0,2) at the `x` and goes
// back to the `c`. Members of one product share one position, so none can go
// back. Instead, from the byte after a recorded end, the state carries a
// second search beside the first: the one restarted at that end, stepped over
// the same bytes. When the match is decided the second search becomes the
// first; when the first records a longer match, the second is dropped and
// another starts at the new end. The second search can record a match of its
// own and then carries a third: a state is a list of LAYERS, the first
// undecided. A search that records a match on every next byte (`x+` inside a
// run of x) needs no second one: each would be dropped a byte later.
//
// How far back a layer's recorded end is, is part of the state, so the state
// count is finite only where the read-past is BOUNDED; an emit's end is then
// the position less a constant. In a set's Unicode mode almost every member
// that ends in a class of multi-byte characters has a read-past of 4: its
// match is decided only when the next character is whole.

// lockAct is a lockAuto transition's work: emits first (against the old
// registers), then copies, then fresh registers.
type lockAct struct {
	emit   [][2]int32 // (start register, sfFreshReg an empty match; how many bytes back it ends)
	copies [][2]int32 // new ← old, new < old
	fresh  []int32    // registers ← the current position
}

// lockAuto is a member's lockstep automaton.
type lockAuto struct {
	unicode bool
	classOf [256]uint8
	reps    []int
	trans   []int32
	act     []lockAct
	eof     [][][2]int32 // state → the emits at the end of the input
	dead    []bool       // state → it can report nothing more
	nregs   []int        // state → live registers; 0 the earliest start
	restart [4]int32     // the idle state after a byte of each kind
	maxRegs int
	layers  int // the most layers of a state
}

func (l *lockAuto) at(s, c int) int { return s*len(l.reps) + int(l.classOf[c]) }

// lockLayer is one search of a state.
type lockLayer struct {
	s    int32   // the find automaton's state; lockDecided once its match is decided, to be reported
	dist int32   // bytes read since the recorded end; 0 nothing recorded
	rec  int32   // the recorded start's register; sfFreshReg the match is empty
	rej  bool    // the recorded match is not reported (the empty-match guard's)
	regs []int32 // the state's registers → the lockAuto's
}

// lockDecided: the layer's match is decided, and waits for the layers before
// it — a longer match there would drop it.
const lockDecided int32 = -1

// lockstep is d's lockstep automaton within limit states, or nil where it has
// none: the read-past is unbounded, the states are over the limit, a start is
// pending (Unicode mode's empty matches), or the search is anchored.
func (d *streamAuto) lockstep(limit int) *lockAuto {
	if d.anchored || d.uE || d.readPast() == streamReadPastUnbounded {
		return nil
	}
	l := &lockAuto{unicode: d.unicode, classOf: d.classOf, reps: d.reps}
	b := &lockBuilder{streamAuto: d, again: d.recordsAgain()}
	idx := map[string]int32{}
	var states [][]lockLayer
	add := func(v []lockLayer) (int32, bool) {
		k := lockKey(v)
		if i, ok := idx[k]; ok {
			return i, true
		}
		if len(states) >= limit {
			return 0, false
		}
		i := int32(len(states)) //nolint:gosec // within limit
		idx[k] = i
		states = append(states, v)
		n := 0
		for _, y := range v {
			for _, r := range y.regs {
				n = max(n, int(r)+1)
			}
			n = max(n, int(y.rec)+1)
		}
		l.nregs = append(l.nregs, n)
		l.maxRegs = max(l.maxRegs, n)
		l.layers = max(l.layers, len(v))
		l.dead = append(l.dead, len(v) == 1 && d.dead[v[0].s])
		return i, true
	}
	for k := range l.restart {
		i, ok := add([]lockLayer{{s: d.restart[k][0][0], rec: sfFreshReg}})
		if !ok {
			return nil
		}
		l.restart[k] = i
	}
	for si := 0; si < len(states); si++ {
		for _, c := range d.reps {
			out, a := b.step(states[si], c)
			to, ok := add(out)
			if !ok {
				return nil
			}
			l.trans = append(l.trans, to)
			l.act = append(l.act, a)
		}
		l.eof = append(l.eof, b.eofEmits(states[si]))
	}
	return l
}

// lockBuilder steps a find automaton's layers.
type lockBuilder struct {
	*streamAuto
	again []bool // recordsAgain
}

// recordsAgain: per state, whether a match recorded by then is never the one
// reported — every next byte, and the end of the input, records another.
func (d *streamAuto) recordsAgain() []bool {
	nc := d.nclass()
	out := make([]bool, len(d.states))
	for s := range out {
		out[s] = d.eof[s].kind == sfEOFHit
		for _, a := range d.act[s*nc : (s+1)*nc] {
			out[s] = out[s] && d.actions[a].rec != sfNoRec
		}
	}
	return out
}

func lockKey(v []lockLayer) string {
	var b []byte
	put := func(x int32) { b = binary.LittleEndian.AppendUint32(b, uint32(x)) } //nolint:gosec // a key
	for _, y := range v {
		put(y.s)
		put(y.dist)
		put(y.rec)
		put(int32(len(y.regs))) //nolint:gosec // a few
		if y.rej {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		for _, r := range y.regs {
			put(r)
		}
	}
	return string(b)
}

// step steps the layers of cur on byte c: the next state, its registers
// renumbered, and the work — the decided layers at the front emitted.
func (d *lockBuilder) step(cur []lockLayer, c int) ([]lockLayer, lockAct) {
	var out []lockLayer
	for _, y := range cur {
		o, last := d.layerStep(y, c)
		out = append(out, o...)
		if last {
			break
		}
	}
	var a lockAct
	for out[0].s == lockDecided { // a decided layer always has one after it
		a.emit = append(a.emit, [2]int32{out[0].rec, out[0].dist - 1})
		out = out[1:]
	}
	// The registers in order of appearance. Starts only grow along the list —
	// a layer's threads start no later than its recorded match, the next
	// layer's after its end — so a register only ever moves down.
	num := map[int32]int32{}
	reg := func(old int32) int32 {
		j, ok := num[old]
		if ok {
			return j
		}
		j = int32(len(num)) //nolint:gosec // a few
		num[old] = j
		switch {
		case old == sfFreshReg:
			a.fresh = append(a.fresh, j)
		case j > old:
			panic("regexped: lockBuilder: a register moves up")
		case j < old:
			a.copies = append(a.copies, [2]int32{j, old})
		}
		return j
	}
	for i := range out {
		y := &out[i]
		for j, r := range y.regs {
			y.regs[j] = reg(r)
		}
		if y.rec != sfFreshReg {
			y.rec = reg(y.rec)
		}
	}
	return out, a
}

// layerStep steps one layer on byte c, registers still the old state's
// (sfFreshReg: this position). Where it records, the search restarted at the
// recorded end follows it. last: the layers after y are dropped.
func (d *lockBuilder) layerStep(y lockLayer, c int) (out []lockLayer, last bool) {
	if y.s == lockDecided {
		y.dist++
		return []lockLayer{y}, false
	}
	i := d.at(int(y.s), c)
	to, a := d.trans[i], &d.actions[d.act[i]]
	n := lockLayer{s: to, rec: sfFreshReg}
	recorded := a.rec != sfNoRec
	switch {
	case recorded:
		n.dist = 1
		if a.rec != sfFreshReg {
			n.rec = y.regs[a.rec]
		}
	case y.dist > 0:
		n.dist, n.rec = y.dist+1, y.rec
	}
	if int(to) == d.final {
		n.s = lockDecided
	} else {
		st := d.states[to]
		n.rej = st.rejected
		n.regs = make([]int32, st.nregs)
		for j := range n.regs {
			n.regs[j] = y.regAfter(a, int32(j)) //nolint:gosec // a few
		}
	}
	again := n.s != lockDecided && d.again[to]
	if n.rej || again {
		n.rec, n.dist = sfFreshReg, 0 // never read: one state for every distance
	}
	if n.s != lockDecided || !a.rej { // a match decided and not reported leaves nothing
		out = append(out, n)
	}
	if !recorded || again {
		return out, again
	}
	if a.rec == sfFreshReg {
		// An empty match here: the next search starts after this byte.
		return append(out, lockLayer{s: d.restart[streamKind(c)][0][0], rec: sfFreshReg}), true
	}
	// A match ending here: the next search starts here, behind the guard, and
	// reads this byte.
	next, _ := d.layerStep(lockLayer{s: d.restart[d.states[y.s].ctx][1][0], rec: sfFreshReg}, c)
	return append(out, next...), true
}

// regAfter is the register (the old state's) that the find automaton's
// register j holds after action a.
func (y *lockLayer) regAfter(a *sfAction, j int32) int32 {
	if a.fresh == j {
		return sfFreshReg
	}
	for _, cp := range a.copies {
		if cp[0] == j {
			return y.regs[cp[1]]
		}
	}
	return y.regs[j]
}

// eofEmits is what a state reports at the end of the input.
func (d *lockBuilder) eofEmits(cur []lockLayer) (emit [][2]int32) {
	for _, y := range cur {
		if y.s == lockDecided {
			emit = append(emit, [2]int32{y.rec, y.dist})
			continue
		}
		e := &d.eof[y.s]
		switch {
		case e.kind == sfEOFHit:
			// A match ending at the end: nothing after it counts.
			if !e.rej {
				r := e.rec
				if r != sfFreshReg {
					r = y.regs[r]
				}
				emit = append(emit, [2]int32{r, 0})
			}
			return emit
		case e.kind == sfEOFRecorded && !e.rej:
			emit = append(emit, [2]int32{y.rec, y.dist})
		}
	}
	return emit
}
