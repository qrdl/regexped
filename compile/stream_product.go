package compile

import (
	"encoding/binary"
	"fmt"
	"slices"
)

// PRODUCTS of streaming find automata: a set's `find` members stepped in
// LOCKSTEP by one automaton. A member qualifies when it has a lockstep
// automaton (stream_lock.go): its read-past is bounded and it has no pending
// starts. Members that do not qualify run SIDE BY SIDE, each its own
// automaton, and so does one whose product is over the limits alone. The
// qualifying members are grouped greedily, in declaration order, into as few
// products as fit the entry's max_states and streamProductMaxOps.
//
// A member's registers are renumbered into the product's: member k's start
// registers follow member k−1's. A transition EMITS a member's decided match
// with its member index, the register holding its start (or "here" for an
// empty match), and how many bytes before the current position it ends.

// spAction is a product transition's work: emits first (against the old
// registers), then copies, then fresh registers.
type spAction struct {
	emit   [][3]int32 // (member index in the product, start register or sfFreshReg — the end itself —, how many bytes back the end is)
	copies [][2]int32 // new ← old, dst < src within a member's range
	fresh  []int32    // registers ← the current position
}

func (a spAction) key() string { return fmt.Sprint(a) }

func (a spAction) empty() bool { return len(a.emit) == 0 && len(a.copies) == 0 && len(a.fresh) == 0 }

// streamProductMaxOps limits a product's OPERATIONS (spAction.ops, summed
// over its distinct actions), beside max_states: each action is a block of code
// in one function, and members that can begin a match almost anywhere multiply
// each other's actions with few states to show for it. Unlimited, an 11-member
// set passed WebAssembly's function size cap, and modules under the cap (5 MB)
// took wasmtime past 8 GB to compile; at the limit it needs 3.5 GB. A
// variable for the tests alone.
var streamProductMaxOps = 65536

// ops is how many operations a's code takes: 4 for each match written, 1 for
// each register set.
func (a spAction) ops() int { return 4*len(a.emit) + len(a.copies) + len(a.fresh) }

// streamProduct is a built product of lockstep find members.
type streamProduct struct {
	members []int // the members' indices in the set (local)
	autos   []*lockAuto
	offs    []int32 // each member's first register
	classOf [256]uint8
	reps    []int
	tuples  [][]int32 // product state → each member's state
	trans   []int32
	act     []int32
	actions []spAction
	eof     [][][3]int32 // product state → the emits at the end of the input
	dead    []bool       // product state → no member can report again
	maxRegs int
}

func (p *streamProduct) at(state, c int) int { return state*len(p.reps) + int(p.classOf[c]) }

// productClasses refines the members' byte classes into the product's.
func productClasses(classOfs [][256]uint8) (classOf [256]uint8, reps []int) {
	return byteClassesBy(func(buf []byte, c int) []byte {
		for _, co := range classOfs {
			buf = append(buf, co[c])
		}
		return buf
	})
}

// memberStep steps member k, its registers from off, from state s on byte c:
// its next state, and its part of the product's action.
func memberStep(l *lockAuto, s, c int, k, off int32, a *spAction) int32 {
	i := l.at(s, c)
	ma := &l.act[i]
	for _, e := range ma.emit {
		a.emit = append(a.emit, productEmit(k, off, e))
	}
	for _, cp := range ma.copies {
		a.copies = append(a.copies, [2]int32{cp[0] + off, cp[1] + off})
	}
	for _, f := range ma.fresh {
		a.fresh = append(a.fresh, f+off)
	}
	return l.trans[i]
}

// productEmit is member k's emit e, its registers from off, in the product.
func productEmit(k, off int32, e [2]int32) [3]int32 {
	src := e[0]
	if src != sfFreshReg {
		src += off
	}
	return [3]int32{k, src, e[1]}
}

// buildStreamProduct builds the product of the set's members members, by
// their lockstep automata autos, within limit states and streamProductMaxOps
// operations; nil when over either.
func buildStreamProduct(autos []*lockAuto, members []int, limit int) *streamProduct {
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
		start[i] = d.restart[skBound]
	}
	if _, ok := add(start); !ok {
		return nil
	}
	p.actions = []spAction{{}}
	actIdx := map[string]int32{p.actions[0].key(): 0}
	// charge counts a distinct action's operations against
	// streamProductMaxOps: a transition's, and a state's end-of-input emits,
	// which buildProductEmit adds to the same table — uncharged, a set whose
	// members each match at the end of the input (`[a-n]*a[a-n]*\z`, …, 14 of
	// them) built one product whose function was twice WebAssembly's cap.
	// false when over.
	ops, charged := 0, map[string]bool{}
	charge := func(a spAction) bool {
		k := a.key()
		if charged[k] {
			return true
		}
		charged[k] = true
		ops += a.ops()
		return ops <= streamProductMaxOps
	}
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
					if !charge(a) {
						return nil
					}
					v = int32(len(p.actions))
					actIdx[k] = v
					p.actions = append(p.actions, a)
				}
				ai = v
			}
			p.trans = append(p.trans, to)
			p.act = append(p.act, ai)
		}
		var emits [][3]int32
		for i, d := range autos {
			for _, e := range d.eof[cur[i]] {
				emits = append(emits, productEmit(int32(i), p.offs[i], e)) //nolint:gosec // a member index
			}
		}
		if len(emits) > 0 && !charge(spAction{emit: emits}) {
			return nil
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
			t[i] = d.restart[k]
		}
		restart[fmt.Sprint(t)] += fmt.Sprint(k)
	}
	label := stateLabels(n, func(s int) string {
		v := p.tuples[s]
		var regs []int32
		for i, d := range p.autos {
			if !d.dead[v[i]] && d.nregs[v[i]] > 0 {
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
	q.eof, q.dead = make([][][3]int32, num), make([]bool, num)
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
