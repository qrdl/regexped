package compile

import (
	"encoding/binary"
	"fmt"
	"regexp/syntax"
	"slices"
)

// The ANCHORED streams: a set's `match_any` / `match_all`, and a pattern's
// `match_func`.
//
// `match_any` / `match_all` ask which members match the WHOLE input, from its
// first byte to its end (`\A(?:p)\z`). The question needs no priorities and
// no starts: a member's automaton is the subset automaton of its program, over
// pc sets, the previous byte's context carried, started once at position 0,
// and the member matches when the closure at the end of the input reaches
// Match. A member whose set empties can never match (dead). The members are
// combined into products under max_states as the other set automata are; a
// product whose members are all dead is COMPLETE before the end, and every
// answer comes out at the end otherwise. No pruning: a pc that would match
// earlier says nothing about matching at the end. A member whose own
// automaton is over max_states is a compile error in streaming mode — the
// whole-input build gives such a member a Backtracking probe over the whole
// input, which cannot stream.
//
// `match_func` is the same question for one pattern: a WHOLE-INPUT match, as
// the plain export answers it (`a+` over "aab" does not match) — this
// automaton, alone, its answer the end of the input (stream_emit.go). A
// PREFIX match from position 0 with leftmost-first priorities, whose end could
// be returned before the end of the input, is the streaming find automaton
// with one attempt (buildStreamFind, anchored); no export uses it yet (TODO
// 146).

// anState is an anchored automaton state.
type anState struct {
	pcs []uint32 // before the closure, sorted
	ctx int8
}

// anchoredAuto is one member's anchored (full-match) automaton.
type anchoredAuto struct {
	prog    *syntax.Prog
	classOf [256]uint8
	reps    []int
	states  []*anState
	trans   []int32 // state × class → next state; dead is the empty set
	accept  []bool  // state → matches at the end of the input
	start   int32
	dead    []bool
}

func (a *anchoredAuto) at(state, c int) int { return state*len(a.reps) + int(a.classOf[c]) }

// buildAnchoredAuto builds rp's anchored automaton within limit states.
func buildAnchoredAuto(rp resolvedProg, limit int) (*anchoredAuto, error) {
	prog := rp.prog
	a := &anchoredAuto{prog: prog}
	var tmp streamAuto
	streamByteClasses(&tmp, []*syntax.Prog{prog}, false)
	a.classOf, a.reps = tmp.classOf, tmp.reps
	idx := map[string]int32{}
	add := func(s *anState) (int32, error) {
		b := []byte{byte(s.ctx)}
		for _, pc := range s.pcs {
			b = binary.LittleEndian.AppendUint32(b, pc)
		}
		k := string(b)
		if i, ok := idx[k]; ok {
			return i, nil
		}
		if len(a.states) >= limit {
			return 0, &errStreamStates{limit: limit}
		}
		i := int32(len(a.states))
		idx[k] = i
		a.states = append(a.states, s)
		return i, nil
	}
	var err error
	if a.start, err = add(&anState{pcs: []uint32{uint32(prog.Start)}, ctx: skBound}); err != nil {
		return nil, err
	}
	seen := make([]uint32, len(prog.Inst))
	gen := uint32(0)
	closure := func(list []uint32, ctx, next int8) (cons []uint32, hit bool) {
		flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
		gen++
		var visit func(pc uint32)
		visit = func(pc uint32) {
			if seen[pc] == gen {
				return
			}
			seen[pc] = gen
			in := &prog.Inst[pc]
			switch in.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				visit(in.Out)
				visit(in.Arg)
			case syntax.InstNop, syntax.InstCapture:
				visit(in.Out)
			case syntax.InstEmptyWidth:
				if syntax.EmptyOp(in.Arg)&^flag == 0 {
					visit(in.Out)
				}
			case syntax.InstMatch:
				hit = true
			case syntax.InstFail:
			default:
				cons = append(cons, pc)
			}
		}
		for _, pc := range list {
			visit(pc)
		}
		return cons, hit
	}
	for i := 0; i < len(a.states); i++ {
		s := a.states[i]
		for _, c := range a.reps {
			cons, _ := closure(s.pcs, s.ctx, streamKind(c))
			var nx []uint32
			for _, pc := range cons {
				if in := &prog.Inst[pc]; in.MatchRune(rune(c)) {
					nx = append(nx, in.Out)
				}
			}
			slices.Sort(nx)
			nx = slices.Compact(nx)
			to, err := add(&anState{pcs: nx, ctx: streamKind(c)})
			if err != nil {
				return nil, err
			}
			a.trans = append(a.trans, to)
		}
		_, hit := closure(s.pcs, s.ctx, skBound)
		a.accept = append(a.accept, hit)
	}
	a.dead = make([]bool, len(a.states))
	for i, s := range a.states {
		a.dead[i] = len(s.pcs) == 0
	}
	return a, nil
}

// minimizeAnchored merges a's indistinguishable states — same accept, same
// deadness, transitions into the same blocks — by Hopcroft's partition
// refinement over the byte classes, to the coarsest stable partition at any
// size: n·log n splitter work against the n passes the round-by-round (Moore)
// method needs on a chain (60 × `[0-9a-f]{1000}` 269 s that way, 0.26 s
// this way). A state carries the previous byte's kind (ctx) whether or not
// the program has an assertion that reads it, so `[^,\n]*` is two or three
// states that alternate with the kind of byte read, and none of them loops on
// itself; merged, it is one state that does, which the push's loop skip needs
// (stream_emit.go). Every dead state merges into one, whose row loops to
// itself — the push's one dead test relies on that. The merged states are
// numbered by their first state, as a Moore pass numbers its classes.
func minimizeAnchored(a *anchoredAuto) *anchoredAuto {
	label := make([]int32, len(a.states))
	for s := range a.states {
		switch {
		case a.dead[s]:
			label[s] = 0
		case a.accept[s]:
			label[s] = 1
		default:
			label[s] = 2
		}
	}
	to, num := hopcroftClasses(len(a.states), len(a.reps), a.trans, label)
	if num == len(a.states) {
		return a
	}
	return mergeAnchored(a, to, num)
}

// hopcroftClasses is the coarsest partition of n states (transitions trans,
// state × nc classes) that separates states of different label and is stable
// under every class: Hopcroft's refinement, n·log n splitter work. A label
// carries everything a state is judged by apart from where it goes — its
// outputs on each class included, so a transition's output (an action, the
// members found) counts as the state's. to[s] is s's block, blocks numbered
// by their first state (state 0 keeps 0), num the block count.
func hopcroftClasses(n, nc int, trans, label []int32) (to []int32, num int) {
	// Inverse transitions per class: inv[invOff[c*(n+1)+t] : invOff[c*(n+1)+t+1]]
	// are the states that move to t on class c.
	invOff := make([]int32, nc*(n+1)+1)
	for s := range n {
		for c := range nc {
			invOff[c*(n+1)+int(trans[s*nc+c])+1]++
		}
	}
	for i := 1; i < len(invOff); i++ {
		invOff[i] += invOff[i-1]
	}
	inv := make([]int32, n*nc)
	fill := slices.Clone(invOff)
	for s := range n {
		for c := range nc {
			k := c*(n+1) + int(trans[s*nc+c])
			inv[fill[k]] = int32(s) //nolint:gosec // below n
			fill[k]++
		}
	}
	// The partition: elems grouped by block, block b at [bstart[b], bend[b]);
	// a block's marked states are moved to its front while a splitter runs.
	elems := make([]int32, 0, n)
	pos := make([]int32, n)
	blk := make([]int32, n)
	var bstart, bend, marked []int32
	// The initial blocks: one per label, in order of first appearance.
	labelBlock := map[int32]int32{}
	byBlock := [][]int32{}
	for s := range n {
		b, ok := labelBlock[label[s]]
		if !ok {
			b = int32(len(byBlock)) //nolint:gosec // below n
			labelBlock[label[s]] = b
			byBlock = append(byBlock, nil)
		}
		byBlock[b] = append(byBlock[b], int32(s)) //nolint:gosec // below n
	}
	for b, ss := range byBlock {
		first := int32(len(elems)) //nolint:gosec // below n
		for _, s := range ss {
			pos[s] = int32(len(elems)) //nolint:gosec // below n
			blk[s] = int32(b)          //nolint:gosec // below n
			elems = append(elems, s)
		}
		bstart, bend, marked = append(bstart, first), append(bend, int32(len(elems))), append(marked, 0) //nolint:gosec // below n
	}
	// The splitters waiting: (block, class), and which are waiting.
	type splitter struct{ b, c int32 }
	var work []splitter
	waiting := make([]bool, 0, nc*len(bstart))
	wait := func(b, c int32) {
		waiting[int(b)*nc+int(c)] = true
		work = append(work, splitter{b, c})
	}
	for b := range bstart {
		waiting = append(waiting, make([]bool, nc)...)
		for c := range nc {
			wait(int32(b), int32(c)) //nolint:gosec // small
		}
	}
	var into, touched []int32
	for len(work) > 0 {
		w := work[len(work)-1]
		work = work[:len(work)-1]
		waiting[int(w.b)*nc+int(w.c)] = false
		// The states that move into block w.b on class w.c, gathered before
		// any block moves.
		into = into[:0]
		for i := bstart[w.b]; i < bend[w.b]; i++ {
			k := int(w.c)*(n+1) + int(elems[i])
			into = append(into, inv[invOff[k]:invOff[k+1]]...)
		}
		touched = touched[:0]
		for _, s := range into {
			b := blk[s]
			if marked[b] == 0 {
				touched = append(touched, b)
			}
			j := bstart[b] + marked[b]
			o := elems[j]
			elems[j], elems[pos[s]] = s, o
			pos[o], pos[s] = pos[s], j
			marked[b]++
		}
		for _, b := range touched {
			m := marked[b]
			marked[b] = 0
			if m == bend[b]-bstart[b] {
				continue
			}
			// The marked front becomes a block of its own.
			nb := int32(len(bstart)) //nolint:gosec // below n
			bstart, bend, marked = append(bstart, bstart[b]), append(bend, bstart[b]+m), append(marked, 0)
			waiting = append(waiting, make([]bool, nc)...)
			bstart[b] += m
			for i := bstart[nb]; i < bend[nb]; i++ {
				blk[elems[i]] = nb
			}
			smaller := nb
			if bend[b]-bstart[b] < m {
				smaller = b
			}
			for c := range nc {
				if waiting[int(b)*nc+c] {
					wait(nb, int32(c)) //nolint:gosec // a class
				} else {
					wait(smaller, int32(c)) //nolint:gosec // a class
				}
			}
		}
	}
	num = len(bstart)
	// Blocks numbered by their first state.
	id := make([]int32, num)
	for i := range id {
		id[i] = -1
	}
	to = make([]int32, n)
	next := int32(0)
	for s := range n {
		if id[blk[s]] < 0 {
			id[blk[s]] = next
			next++
		}
		to[s] = id[blk[s]]
	}
	return to, num
}

// mergeAnchored is a with state s renamed to to[s], over num states; states
// given one name must behave alike (one representative is kept).
func mergeAnchored(a *anchoredAuto, to []int32, num int) *anchoredAuto {
	nc := len(a.reps)
	b := &anchoredAuto{prog: a.prog, classOf: a.classOf, reps: a.reps,
		states: make([]*anState, num), trans: make([]int32, num*nc),
		accept: make([]bool, num), dead: make([]bool, num), start: to[a.start]}
	for s := range a.states {
		k := int(to[s])
		b.states[k], b.accept[k], b.dead[k] = a.states[s], a.accept[s], a.dead[s]
		for c := range nc {
			b.trans[k*nc+c] = to[a.trans[s*nc+c]]
		}
	}
	return b
}

// anchoredProduct is a product of anchored automata.
type anchoredProduct struct {
	members []int
	autos   []*anchoredAuto
	classOf [256]uint8
	reps    []int
	tuples  [][]int32 // a dead member is existSink
	trans   []int32
	accept  [][]int32 // state → the product members that match at the end
	start   int32
	done    []bool // every member dead: COMPLETE
}

func (p *anchoredProduct) at(state, c int) int { return state*len(p.reps) + int(p.classOf[c]) }

// buildAnchoredProduct builds the product of autos within limit states; nil
// when over it.
func buildAnchoredProduct(autos []*anchoredAuto, members []int, limit int) *anchoredProduct {
	p := &anchoredProduct{members: members, autos: autos}
	cos := make([][256]uint8, len(autos))
	for i, a := range autos {
		cos[i] = a.classOf
	}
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
	for i, a := range autos {
		start[i] = a.start
	}
	var ok bool
	if p.start, ok = add(start); !ok {
		return nil
	}
	for si := 0; si < len(p.tuples); si++ {
		cur := p.tuples[si]
		for _, c := range p.reps {
			nv := make([]int32, len(autos))
			for i, a := range autos {
				if cur[i] == existSink {
					nv[i] = existSink
					continue
				}
				t := a.trans[a.at(int(cur[i]), c)]
				if a.dead[t] {
					t = existSink
				}
				nv[i] = t
			}
			to, ok := add(nv)
			if !ok {
				return nil
			}
			p.trans = append(p.trans, to)
		}
		var acc []int32
		for i, a := range autos {
			if cur[i] != existSink && a.accept[cur[i]] {
				acc = append(acc, int32(i))
			}
		}
		p.accept = append(p.accept, acc)
	}
	p.done = make([]bool, len(p.tuples))
	for si, v := range p.tuples {
		done := true
		for _, x := range v {
			done = done && x == existSink
		}
		p.done[si] = done
	}
	return p
}

// stateLabels numbers the distinct keys key(s) of n states, for
// hopcroftClasses.
func stateLabels(n int, key func(s int) string) []int32 {
	ids := map[string]int32{}
	label := make([]int32, n)
	for s := range n {
		k := key(s)
		id, ok := ids[k]
		if !ok {
			id = int32(len(ids)) //nolint:gosec // below n
			ids[k] = id
		}
		label[s] = id
	}
	return label
}

// minimizeAnchoredProduct merges p's indistinguishable states: the same
// members matching at the end, the same doneness, transitions into the same
// blocks. A merged state keeps its first state's tuple.
func minimizeAnchoredProduct(p *anchoredProduct) *anchoredProduct {
	n, nc := len(p.tuples), len(p.reps)
	label := stateLabels(n, func(s int) string { return fmt.Sprint(p.done[s], p.accept[s]) })
	to, num := hopcroftClasses(n, nc, p.trans, label)
	if num == n {
		return p
	}
	q := *p
	q.tuples, q.trans, q.accept, q.done = make([][]int32, num), make([]int32, num*nc), make([][]int32, num), make([]bool, num)
	q.start = to[p.start]
	for s := n - 1; s >= 0; s-- { // the first state of a block written last
		k := int(to[s])
		q.tuples[k], q.accept[k], q.done[k] = p.tuples[s], p.accept[s], p.done[s]
		for c := range nc {
			q.trans[k*nc+c] = to[p.trans[s*nc+c]]
		}
	}
	return &q
}
