package compile

import (
	"encoding/binary"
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
// deadness, transitions into the same classes — by Moore refinement over the
// byte classes. A state carries the previous byte's kind (ctx) whether or not
// the program has an assertion that reads it, so `[^,\n]*` is two or three
// states that alternate with the kind of byte read, and none of them loops on
// itself; merged, it is one state that does, which the push's loop skip needs
// (stream_emit.go). Every dead state merges into one, whose row loops to
// itself. Past maxMinimizeDFAPasses passes a is returned unchanged:
// merging over a partition that has not settled would be unsound.
func minimizeAnchored(a *anchoredAuto) *anchoredAuto {
	n, nc := len(a.states), len(a.reps)
	cls := make([]int32, n)
	for s := range n {
		switch {
		case a.dead[s]:
			cls[s] = 0
		case a.accept[s]:
			cls[s] = 1
		default:
			cls[s] = 2
		}
	}
	key := make([]byte, 4*(nc+1))
	// The classes there are: refinement has settled when a pass makes no new
	// one, so the count must be the real one (a state set with no accepting
	// state has two, not three).
	num := 0
	for _, has := range [3]bool{slices.Contains(cls, 0), slices.Contains(cls, 1), slices.Contains(cls, 2)} {
		if has {
			num++
		}
	}
	for pass := 0; ; pass++ {
		if pass >= maxMinimizeDFAPasses {
			return a
		}
		ids := make(map[string]int32, num)
		next := make([]int32, n)
		for s := range n {
			binary.LittleEndian.PutUint32(key, uint32(cls[s])) //nolint:gosec // a class, below n
			for c := range nc {
				binary.LittleEndian.PutUint32(key[4+4*c:], uint32(cls[a.trans[s*nc+c]])) //nolint:gosec // a class
			}
			id, ok := ids[string(key)]
			if !ok {
				id = int32(len(ids)) //nolint:gosec // below n
				ids[string(key)] = id
			}
			next[s] = id
		}
		cls = next
		if len(ids) == num {
			break
		}
		num = len(ids)
	}
	if num == n {
		return a
	}
	return mergeAnchored(a, cls, num)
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
