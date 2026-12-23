package compile

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"regexp/syntax"
	"slices"
)

// THE CHECKS of a stream that JUMPS (stream_jump.go): the entry's whole-input
// find runs over the bytes received so far, and the checks say which of its
// answers more input could still change.
//
//   - The BACKWARD check reads the received bytes from their end and lists
//     every OPEN start: one from which some continuation of the input
//     reaches a match, or another match, that the bytes received do not
//     already give. A start that is not open is settled, whatever comes.
//   - The FORWARD check reads from one open start and says when its answer is
//     settled, noting where its match ends. It is the anchored automaton an
//     overlapping stream starts at every byte (buildStreamOverlap).
//
// Both may err only towards "open": a start called settled too early is a
// wrong match.

// openCheckLoosen are the repeat counts over which the backward check's
// counted repeats are loosened, tried in order while the automaton is over
// its limit; 0 is the exact program. `x{1,200}` read as `x+` accepts more
// continuations, so a start may stay open longer than it is.
var openCheckLoosen = []int{0, 64, 8}

// openCheck is the backward check's automaton, read from the end of the
// received bytes: state 0 has no open start, state 1 is the end itself. After
// a byte, open[state][kind] is the set of members (bit k) whose start before
// that byte is open when the byte before it is of that kind.
type openCheck struct {
	classOf [256]uint8
	reps    []int
	trans   []int32 // state × class
	open    [][4]uint64
	n       int
	// loosened is the repeat count its programs were loosened at, 0 exact.
	loosened int
}

// pcSet is a set of instructions of several programs numbered as one.
type pcSet []uint64

func (b pcSet) set(i int)      { b[i>>6] |= 1 << (i & 63) }
func (b pcSet) has(i int) bool { return b[i>>6]>>(i&63)&1 != 0 }
func (b pcSet) empty() bool    { return !slices.ContainsFunc(b, func(w uint64) bool { return w != 0 }) }
func (b pcSet) meets(c pcSet) bool {
	for w := range b {
		if b[w]&c[w] != 0 {
			return true
		}
	}
	return false
}
func (b pcSet) each(f func(i int)) {
	for w, x := range b {
		for ; x != 0; x &= x - 1 {
			f(w<<6 + bits.TrailingZeros64(x))
		}
	}
}

// openBuilder builds one openCheck.
type openBuilder struct {
	progs  []*syntax.Prog
	base   []int // program k's instructions start at base[k]
	owner  []int // instruction → program
	total  int
	assert bool // some program has an empty-width assertion
	takes  []pcSet
	kinds  [4]pcSet // kind → the consuming instructions taking a byte of it…
	leads  [4]pcSet // …from which a match can still be reached
	closes map[[3]int]openClosure
	preds  map[[2]int8]*openPreds
}

// openClosure is an instruction's epsilon closure between two bytes: its
// consuming instructions, and whether it reaches Match.
type openClosure struct {
	cons  pcSet
	match bool
}

// openPreds, for one pair of byte kinds: by consuming instruction t, the
// consuming instructions whose successor's closure holds t; by program, the
// closure of its start.
type openPreds struct {
	preds  [][]int32
	starts []pcSet
}

func (b *openBuilder) inst(pc int) *syntax.Inst {
	k := b.owner[pc]
	return &b.progs[k].Inst[pc-b.base[k]]
}

func (b *openBuilder) out(pc int) int { return b.base[b.owner[pc]] + int(b.inst(pc).Out) }

func (b *openBuilder) newSet() pcSet { return make(pcSet, (b.total+63)/64) }

// kind is k where a program asserts something, else one kind for all: the
// kinds then separate nothing.
func (b *openBuilder) kind(k int8) int8 {
	if b.assert {
		return k
	}
	return skOther
}

func (b *openBuilder) closure(pc0 int, before, after int8) openClosure {
	before, after = b.kind(before), b.kind(after)
	key := [3]int{pc0, int(before), int(after)}
	if c, ok := b.closes[key]; ok {
		return c
	}
	ops := syntax.EmptyOpContext(streamKindRune(before), streamKindRune(after))
	r := openClosure{cons: b.newSet()}
	seen := map[int]bool{}
	base := b.base[b.owner[pc0]]
	for st := []int{pc0}; len(st) > 0; {
		pc := st[len(st)-1]
		st = st[:len(st)-1]
		if seen[pc] {
			continue
		}
		seen[pc] = true
		switch i := b.inst(pc); i.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			st = append(st, base+int(i.Out), base+int(i.Arg))
		case syntax.InstNop, syntax.InstCapture:
			st = append(st, base+int(i.Out))
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(i.Arg)&^ops == 0 {
				st = append(st, base+int(i.Out))
			}
		case syntax.InstFail:
		case syntax.InstMatch:
			r.match = true
		default:
			r.cons.set(pc)
		}
	}
	b.closes[key] = r
	return r
}

// openAtEnd reports whether a thread standing at pc where the received bytes
// end is open there: a next byte can carry it on, or decides whether it
// matches.
func (b *openBuilder) openAtEnd(pc int, before int8) bool {
	every, some := true, false
	for after := int8(0); after < 4; after++ {
		c := b.closure(pc, before, after)
		if after != skBound && c.cons.meets(b.leads[after]) {
			return true
		}
		every, some = every && c.match, some || c.match
	}
	return some && !every
}

// findLeads fills leads: an instruction whose byte is of a kind leads to a
// match when one is reached right behind it, or through one that leads there.
// (`0*^0`: no byte of a run of 0s can be followed by the text's beginning.)
func (b *openBuilder) findLeads() {
	for k := range b.leads {
		b.leads[k] = b.newSet()
	}
	leads := func(pc int, kind int8) bool {
		for after := int8(0); after < 4; after++ {
			c := b.closure(b.out(pc), kind, after)
			if c.match || after != skBound && c.cons.meets(b.leads[after]) {
				return true
			}
		}
		return false
	}
	for again := true; again; {
		again = false
		for pc := b.total - 1; pc >= 0; pc-- {
			for k := range b.kinds {
				if b.kinds[k].has(pc) && !b.leads[k].has(pc) && leads(pc, int8(k)) { //nolint:gosec // a kind
					b.leads[k].set(pc)
					again = true
				}
			}
		}
	}
}

func (b *openBuilder) predsOf(before, after int8) *openPreds {
	key := [2]int8{b.kind(before), b.kind(after)}
	if p := b.preds[key]; p != nil {
		return p
	}
	p := &openPreds{preds: make([][]int32, b.total)}
	for pc := range b.total {
		if isConsuming(b.inst(pc)) {
			b.closure(b.out(pc), key[0], key[1]).cons.each(func(t int) {
				p.preds[t] = append(p.preds[t], int32(pc)) //nolint:gosec // an instruction
			})
		}
	}
	for k, g := range b.progs {
		p.starts = append(p.starts, b.closure(b.base[k]+g.Start, key[0], key[1]).cons)
	}
	b.preds[key] = p
	return p
}

// buildOpenCheck builds the backward check of progs together — a set's
// members, at most 64 — within limit states, minimized. nil: over the limit.
func buildOpenCheck(progs []*syntax.Prog, limit int) *openCheck {
	b := &openBuilder{progs: progs, closes: map[[3]int]openClosure{}, preds: map[[2]int8]*openPreds{}}
	for k, g := range progs {
		b.base = append(b.base, b.total)
		b.total += len(g.Inst)
		for i := range g.Inst {
			b.owner = append(b.owner, k)
			b.assert = b.assert || g.Inst[i].Op == syntax.InstEmptyWidth
		}
	}
	a := &openCheck{}
	a.classOf, a.reps = byteClassesBy(func(buf []byte, c int) []byte {
		buf = append(buf, byte(streamKind(c)))
		for pc := range b.total {
			if i := b.inst(pc); isConsuming(i) {
				if i.MatchRune(rune(c)) {
					buf = append(buf, 1)
				} else {
					buf = append(buf, 0)
				}
			}
		}
		return buf
	})
	for k := range b.kinds {
		b.kinds[k] = b.newSet()
	}
	for _, c := range a.reps {
		t := b.newSet()
		for pc := range b.total {
			if i := b.inst(pc); isConsuming(i) && i.MatchRune(rune(c)) {
				t.set(pc)
				b.kinds[streamKind(c)].set(pc)
			}
		}
		b.takes = append(b.takes, t)
	}

	b.findLeads()

	// A state is the consuming instructions some open thread stands before,
	// and the kind of the byte it stands before.
	type state struct {
		s    pcSet
		kind int8
	}
	states := []state{{}, {}} // no open start; the end
	ids := map[string]int32{}
	nc := len(a.reps)
	a.trans = make([]int32, nc) // state 0 keeps to itself
	for i := 1; i < len(states); i++ {
		for cl, c := range a.reps {
			kind := streamKind(c)
			ns := b.newSet()
			if i == 1 {
				b.takes[cl].each(func(pc int) {
					if b.openAtEnd(b.out(pc), kind) {
						ns.set(pc)
					}
				})
			} else {
				p := b.predsOf(kind, states[i].kind)
				states[i].s.each(func(t int) {
					for _, pc := range p.preds[t] {
						if b.takes[cl].has(int(pc)) {
							ns.set(int(pc))
						}
					}
				})
			}
			to := int32(0)
			if !ns.empty() {
				key := make([]byte, 0, 8*len(ns)+1)
				for _, w := range ns {
					key = binary.LittleEndian.AppendUint64(key, w)
				}
				key = append(key, byte(b.kind(kind)))
				var ok bool
				if to, ok = ids[string(key)]; !ok {
					if len(states) >= limit {
						return nil
					}
					to = int32(len(states)) //nolint:gosec // under the limit
					ids[string(key)] = to
					states = append(states, state{ns, kind})
				}
			}
			a.trans = append(a.trans, to)
		}
	}
	a.n = len(states)
	a.open = make([][4]uint64, a.n)
	for i := 2; i < a.n; i++ {
		for before := int8(0); before < 4; before++ {
			for k, s := range b.predsOf(before, states[i].kind).starts {
				if s.meets(states[i].s) {
					a.open[i][before] |= 1 << k
				}
			}
		}
	}
	a.minimize()
	return a
}

// minimize merges the states no byte tells apart. State 0 and the end keep
// their numbers: hopcroftClasses numbers a block by its first state.
func (a *openCheck) minimize() {
	label := make([]int32, a.n)
	label[1] = 1
	ids := map[[4]uint64]int32{{}: 0}
	for i := 2; i < a.n; i++ {
		id, ok := ids[a.open[i]]
		if !ok {
			id = int32(len(ids)) + 1 //nolint:gosec // a state count
			ids[a.open[i]] = id
		}
		label[i] = id
	}
	nc := len(a.reps)
	to, n := hopcroftClasses(a.n, nc, a.trans, label)
	trans, open := make([]int32, n*nc), make([][4]uint64, n)
	for i, b := range to {
		open[b] = a.open[i]
		for c := range nc {
			trans[int(b)*nc+c] = to[a.trans[i*nc+c]]
		}
	}
	a.trans, a.open, a.n = trans, open, n
}

// loopState is the state most text keeps the check in, and the bytes — at
// most 4 — that leave it: a run of other bytes is crossed 16 at a time. It
// must hold no open start the run would pass over: one open only at the
// input's start is met when the walk ends there, and one open only behind a
// newline when the walk reads on from it, the newline being one of the bytes
// that leave. ok is false without such a state.
func (a *openCheck) loopState() (st int32, exits []byte, ok bool) {
	nc := len(a.reps)
	st = 1
	for range 64 {
		to := a.trans[int(st)*nc+int(a.classOf['a'])]
		if to == st || to == 0 {
			break
		}
		st = to
	}
	for c := range 256 {
		if a.trans[int(st)*nc+int(a.classOf[c])] != st {
			exits = append(exits, byte(c))
		}
	}
	if st == 1 || len(exits) == 0 || len(exits) > 4 {
		return 0, nil, false
	}
	nl := slices.Contains(exits, '\n')
	for k, m := range a.open[st] {
		if m != 0 && int8(k) != skBound && (int8(k) != skNL || !nl) { //nolint:gosec // a kind
			return 0, nil, false
		}
	}
	return st, exits, true
}

// settleCheck is the forward check's automaton: from an attempt's start —
// state k for a byte of kind k before it — to the state where its answer is
// settled (−1).
type settleCheck struct {
	classOf [256]uint8
	nc      int
	trans   []int32 // state × class
	rec     []bool  // state × class: the step records a match ending before its byte
	n       int
}

// buildSettleCheck builds the forward check of pg within limit states; nil:
// over the limit.
func buildSettleCheck(pg resolvedProg, limit int) *settleCheck {
	d, err := buildStreamOverlap(pg, limit)
	if err != nil {
		return nil
	}
	x := &settleCheck{classOf: d.classOf, nc: d.nclass(), n: len(d.states),
		trans: make([]int32, len(d.trans)), rec: make([]bool, len(d.trans))}
	for i, t := range d.trans {
		// An anchored automaton rejects no match and records none late, so a
		// record is exactly the match's end so far.
		x.rec[i] = d.actions[d.act[i]].rec != sfNoRec
		x.trans[i] = t
		if int(t) == d.final || d.dead[t] {
			x.trans[i] = -1
		}
	}
	x.shareTargets(func(s int) bool { return d.eof[s].kind == sfEOFHit })
	return x
}

// shareTargets points every step at the first of the states equal to its
// target, so that a loop is a loop on one state, and at −1 where the target
// can record no more: neither by a byte nor, atEnd, where the input ends. The
// states keep their numbers: the first four are the starts.
func (x *settleCheck) shareTargets(atEnd func(s int) bool) {
	nc := x.nc
	label, trans := make([]int32, x.n+1), make([]int32, (x.n+1)*nc)
	never := fmt.Sprint(make([]bool, nc), false)
	ids := map[string]int32{never: 0}
	for s := range x.n {
		k := fmt.Sprint(x.rec[s*nc:(s+1)*nc], atEnd(s))
		if _, ok := ids[k]; !ok {
			ids[k] = int32(len(ids)) //nolint:gosec // a state count
		}
		label[s] = ids[k]
	}
	for i := range trans {
		trans[i] = int32(x.n) //nolint:gosec // a state count
		if i < len(x.trans) && x.trans[i] >= 0 {
			trans[i] = x.trans[i]
		}
	}
	to, num := hopcroftClasses(x.n+1, nc, trans, label)
	first := make([]int32, num)
	for s := x.n; s >= 0; s-- {
		first[to[s]] = int32(s) //nolint:gosec // a state
	}
	for i, t := range x.trans {
		if t >= 0 {
			x.trans[i] = first[to[t]]
			if to[t] == to[x.n] {
				x.trans[i] = -1
			}
		}
	}
}

// loopOf reports whether state s is a loop a skip can cross: every byte but
// at most 4 keeps it, every such step recording or none of them. rec: they
// record.
func (x *settleCheck) loopOf(s int) (exits []byte, rec, ok bool) {
	n := map[bool]int{}
	for c := range 256 {
		if i := s*x.nc + int(x.classOf[c]); int(x.trans[i]) == s {
			n[x.rec[i]]++
		}
	}
	rec = n[true] > n[false]
	for c := range 256 {
		if i := s*x.nc + int(x.classOf[c]); int(x.trans[i]) != s || x.rec[i] != rec {
			exits = append(exits, byte(c))
		}
	}
	return exits, rec, len(exits) > 0 && len(exits) <= 4
}

// loosenRepeats turns every counted repeat of re over n into its unbounded
// form, in place.
func loosenRepeats(re *syntax.Regexp, n int) {
	for _, s := range re.Sub {
		loosenRepeats(s, n)
	}
	if re.Op == syntax.OpRepeat && (re.Max > n || re.Max < 0 && re.Min > n) {
		re.Op = syntax.OpStar
		if re.Min > 0 {
			re.Op = syntax.OpPlus
		}
		re.Min, re.Max = 0, 0
	}
}

// openCheckOf builds the backward check of the patterns ps together, loosened
// as far as limit asks (openCheckLoosen); nil when even the loosest is over it.
// The patterns have been compiled before: parsing them again cannot fail.
func openCheckOf(ps []resolvedPattern, limit int) *openCheck {
	for _, n := range openCheckLoosen {
		var progs []*syntax.Prog
		for _, rp := range ps {
			t, _ := rp.parse()
			stripCaptures(t.re)
			if n > 0 {
				loosenRepeats(t.re, n)
			}
			pg, _ := compileProg(t)
			progs = append(progs, pg.prog)
		}
		if a := buildOpenCheck(progs, limit); a != nil {
			a.loosened = n
			return a
		}
	}
	return nil
}
