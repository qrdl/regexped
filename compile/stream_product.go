package compile

import (
	"encoding/binary"
	"fmt"
	"slices"
)

// PRODUCTS of streaming find automata: a set's `find` members stepped in
// LOCKSTEP by one automaton. A member qualifies when its read-past is at most
// 1 — every decision is made by the byte right after the match's end, so the
// member restarts at the position every other member is at and never re-reads
// an earlier byte — and it has no pending starts. Members that do not qualify run SIDE BY SIDE, each its own
// automaton. The qualifying members are grouped greedily, in declaration
// order, into as many products as fit the entry's max_states.
//
// A member's registers are renumbered into the product's: member k's start
// registers follow member k−1's. A transition EMITS a member's decided match
// with its member index and the register holding its start (or "here" for an
// empty match), its end the current position; the member's own restart is
// folded into the product's next state.

// spAction is a product transition's work: emits first (against the old
// registers), then copies, then fresh registers.
type spAction struct {
	emit   [][2]int32 // (member index in the product, start register or sfFreshReg)
	copies [][2]int32 // new ← old, dst < src within a member's range
	fresh  []int32    // registers ← the current position
}

func (a spAction) key() string { return fmt.Sprint(a) }

func (a spAction) empty() bool { return len(a.emit) == 0 && len(a.copies) == 0 && len(a.fresh) == 0 }

// streamProduct is a built product of lockstep find members.
type streamProduct struct {
	members []int // the members' indices in the set (local)
	autos   []*streamAuto
	offs    []int32 // each member's first register
	classOf [256]uint8
	reps    []int
	tuples  [][]int32 // product state → each member's state
	trans   []int32
	act     []int32
	actions []spAction
	eof     [][][2]int32 // product state → the emits at the end of the input
	dead    []bool       // product state → no member can report again
	maxRegs int
}

func (p *streamProduct) at(state, c int) int { return state*len(p.reps) + int(p.classOf[c]) }

// lockstepOK reports whether d can be stepped in a product.
func (d *streamAuto) lockstepOK() bool {
	if d.anchored || d.uE {
		return false
	}
	// Read-past <= 1 also means no match recorded earlier is decided at the
	// end of the input: every state holding a match is entered by a recording
	// transition and records again before every byte — of every kind, word,
	// newline and other — and no assertion holds before all three of those
	// and not at the end.
	rp := d.readPast()
	return rp >= 0 && rp <= 1
}

// productClasses refines the members' byte classes into the product's.
func productClasses(classOfs [][256]uint8) (classOf [256]uint8, reps []int) {
	sig := map[string]int{}
	buf := make([]byte, len(classOfs))
	for c := 0; c < 256; c++ {
		for i, co := range classOfs {
			buf[i] = co[c]
		}
		k := string(buf)
		id, ok := sig[k]
		if !ok {
			id = len(reps)
			sig[k] = id
			reps = append(reps, c)
		}
		classOf[c] = uint8(id)
	}
	return classOf, reps
}

// memberStep steps one lockstep member from state s on byte c: its next
// state, and its part of the product's action.
func memberStep(d *streamAuto, s int, c int, k int32, off int32, a *spAction) int32 {
	i := d.at(s, c)
	to := int(d.trans[i])
	ma := &d.actions[d.act[i]]
	if to != d.final {
		for _, cp := range ma.copies {
			a.copies = append(a.copies, [2]int32{cp[0] + off, cp[1] + off})
		}
		if ma.fresh >= 0 {
			a.fresh = append(a.fresh, ma.fresh+off)
		}
		return int32(to)
	}
	// Decided at this byte: with read-past <= 1 the deciding transition is
	// the one that records.
	if !ma.rej {
		src := ma.rec
		if src != sfFreshReg {
			src += off
		}
		a.emit = append(a.emit, [2]int32{k, src})
	}
	if ma.rec == sfFreshReg {
		// An empty match here: the next attempt starts after this byte.
		return d.restart[streamKind(c)][0][0]
	}
	// A non-empty match ending here: the next attempt starts here, behind the
	// guard, and reads this byte.
	r := int(d.restart[d.states[s].ctx][1][0])
	j := d.at(r, c)
	t2 := int(d.trans[j])
	if t2 == d.final {
		// Only the guard's rejected empty match: skip to after this byte.
		return d.restart[streamKind(c)][0][0]
	}
	if a2 := &d.actions[d.act[j]]; a2.fresh >= 0 {
		a.fresh = append(a.fresh, a2.fresh+off)
	}
	return int32(t2)
}

// buildStreamProduct builds the product of autos (every one lockstepOK), the
// set's members members, within limit states; nil when over it.
func buildStreamProduct(autos []*streamAuto, members []int, limit int) *streamProduct {
	p := &streamProduct{members: members, autos: autos}
	var regs int32
	cos := make([][256]uint8, len(autos))
	for i, d := range autos {
		p.offs = append(p.offs, regs)
		regs += int32(d.maxRegs)
		cos[i] = d.classOf
	}
	p.maxRegs = int(regs)
	p.classOf, p.reps = productClasses(cos)
	idx := map[string]int32{}
	add := func(v []int32) (int32, bool) {
		b := make([]byte, 0, 4*len(v))
		for _, x := range v {
			b = binary.LittleEndian.AppendUint32(b, uint32(x))
		}
		k := string(b)
		if i, ok := idx[k]; ok {
			return i, true
		}
		if len(p.tuples) >= limit {
			return 0, false
		}
		i := int32(len(p.tuples))
		idx[k] = i
		p.tuples = append(p.tuples, v)
		return i, true
	}
	start := make([]int32, len(autos))
	for i, d := range autos {
		start[i] = d.restart[skBound][0][0]
	}
	if _, ok := add(start); !ok {
		return nil
	}
	p.actions = []spAction{{}}
	actIdx := map[string]int32{p.actions[0].key(): 0}
	for si := 0; si < len(p.tuples); si++ {
		cur := p.tuples[si]
		for _, c := range p.reps {
			nv := make([]int32, len(autos))
			var a spAction
			for i, d := range autos {
				nv[i] = memberStep(d, int(cur[i]), c, int32(i), p.offs[i], &a)
			}
			to, ok := add(nv)
			if !ok {
				return nil
			}
			ai := int32(0)
			if !a.empty() {
				k := a.key()
				v, ok := actIdx[k]
				if !ok {
					v = int32(len(p.actions))
					actIdx[k] = v
					p.actions = append(p.actions, a)
				}
				ai = v
			}
			p.trans = append(p.trans, to)
			p.act = append(p.act, ai)
		}
		var emits [][2]int32
		for i, d := range autos {
			e := d.eof[cur[i]]
			if e.kind == sfEOFHit && !e.rej {
				src := e.rec
				if src != sfFreshReg {
					src += p.offs[i]
				}
				emits = append(emits, [2]int32{int32(i), src})
			}
		}
		p.eof = append(p.eof, emits)
	}
	p.dead = make([]bool, len(p.tuples))
	for si, v := range p.tuples {
		dead := true
		for i, d := range autos {
			dead = dead && d.dead[v[i]]
		}
		p.dead[si] = dead
	}
	return p
}

// partitionGreedy groups items, in order, into as few consecutive-greedy
// groups as build accepts: an item joins the current group when the group
// with it still builds, and starts the next group otherwise. build of one item
// alone must succeed.
func partitionGreedy[T any](items []int, build func(group []int) (T, bool)) (groups [][]int, built []T) {
	var cur []int
	var curB T
	for _, it := range items {
		try := append(slices.Clone(cur), it)
		if b, ok := build(try); ok {
			cur, curB = try, b
			continue
		}
		if len(cur) > 0 {
			groups, built = append(groups, cur), append(built, curB)
		}
		b, ok := build([]int{it})
		if !ok {
			panic("regexped: partitionGreedy: one item alone does not build")
		}
		cur, curB = []int{it}, b
	}
	if len(cur) > 0 {
		groups, built = append(groups, cur), append(built, curB)
	}
	return groups, built
}

// minimizeStreamProduct merges p's indistinguishable states: the same action
// on each class, the same emits at the end, the same deadness, the same live
// members' registers (the keep count reads them), transitions into the same
// blocks. A restart tuple — each kind's idle state, which the idle skip finds
// by its tuple — merges with no other state. State 0 (the start) stays 0; a
// merged state keeps its first state's tuple.
func minimizeStreamProduct(p *streamProduct) *streamProduct {
	n, nc := len(p.tuples), len(p.reps)
	restart := map[string]string{}
	for k := int8(0); k < 4; k++ {
		t := make([]int32, len(p.autos))
		for i, d := range p.autos {
			t[i] = d.restart[k][0][0]
		}
		restart[fmt.Sprint(t)] += fmt.Sprint(k)
	}
	label := stateLabels(n, func(s int) string {
		v := p.tuples[s]
		var regs []int32
		for i, d := range p.autos {
			if !d.dead[v[i]] && d.states[v[i]].nregs > 0 {
				regs = append(regs, p.offs[i])
			}
		}
		return fmt.Sprint(p.dead[s], p.eof[s], regs, restart[fmt.Sprint(v)], p.act[s*nc:(s+1)*nc])
	})
	to, num := hopcroftClasses(n, nc, p.trans, label)
	if num == n {
		return p
	}
	q := *p
	q.tuples, q.trans, q.act = make([][]int32, num), make([]int32, num*nc), make([]int32, num*nc)
	q.eof, q.dead = make([][][2]int32, num), make([]bool, num)
	for s := n - 1; s >= 0; s-- { // the first state of a block written last
		k := int(to[s])
		q.tuples[k], q.eof[k], q.dead[k] = p.tuples[s], p.eof[s], p.dead[s]
		for c := range nc {
			q.trans[k*nc+c] = to[p.trans[s*nc+c]]
			q.act[k*nc+c] = p.act[s*nc+c]
		}
	}
	return &q
}
