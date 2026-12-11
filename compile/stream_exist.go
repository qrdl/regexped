package compile

import (
	"encoding/binary"
	"fmt"
	"regexp/syntax"
	"slices"
)

// EXISTENCE automata: the streaming scan pair. `scan_any` and `scan_all` ask
// only WHETHER a member matches somewhere, so a member's automaton needs no
// start registers and no priorities: it is the subset automaton of the
// unanchored program, over pc sets, the previous byte's context carried, and
// a member is FOUND the moment the closure before a byte (or before the end of
// the input) reaches Match — the end of its first match. The start is added at
// every start position unless a pc already in the set dominates it, and
// dominated pcs are dropped (stream_prune.go): a dominating pc matches no later
// than the one it replaces, so the member is found no later.
//
// Unicode mode: an empty match inside a character does not count, so a member
// whose empty match can hold between two continuation bytes carries the UTF-8
// decoder and a PENDING found, as the find automaton carries a pending start
// (stream_auto.go): found if the sequence breaks, dropped if it completes.
//
// The members are combined into PRODUCTS, greedily under max_states like
// find's. A found member leaves its product's state (a sink), so a product
// whose members are all found has one state, and `scan_all` stops stepping it.
// Members are LOCAL indices 0..n-1 of the set's members; a global id is looked
// up only where one is reported.

// exState is an existence automaton state.
type exState struct {
	pcs  []uint32 // before the closure, sorted
	ctx  int8
	u8   u8State
	pend bool // a pending found
}

func (s *exState) key() string {
	b := []byte{byte(s.ctx), byte(s.u8), 0}
	if s.pend {
		b[2] = 1
	}
	for _, pc := range s.pcs {
		b = binary.LittleEndian.AppendUint32(b, pc)
	}
	return string(b)
}

// existAuto is one member's existence automaton.
type existAuto struct {
	prog    *syntax.Prog
	unicode bool
	uE      bool
	classOf [256]uint8
	reps    []int
	states  []*exState
	trans   []int32 // state × class → next state
	found   []bool  // state × class → found before or at this byte
	eof     []bool  // state → found at the end of the input
	start   int32
	dead    []bool // never found from here
}

func (e *existAuto) at(state, c int) int { return state*len(e.reps) + int(e.classOf[c]) }

// buildExistAuto builds rp's existence automaton within limit states.
func buildExistAuto(rp resolvedProg, limit int) (*existAuto, error) {
	prog := rp.prog
	dom := newDomProg(prog)
	e := &existAuto{prog: prog, unicode: rp.unicode()}
	startID := dom.intern([]uint32{uint32(prog.Start)})
	e.uE = rp.unicode() && dom.closure(startID, skOther, skOther).match
	var tmp streamAuto
	streamByteClasses(&tmp, []*syntax.Prog{prog}, e.uE)
	e.classOf, e.reps = tmp.classOf, tmp.reps

	idx := map[string]int32{}
	add := func(s *exState) (int32, error) {
		k := s.key()
		if i, ok := idx[k]; ok {
			return i, nil
		}
		if len(e.states) >= limit {
			return 0, &errStreamStates{limit: limit}
		}
		i := int32(len(e.states))
		idx[k] = i
		e.states = append(e.states, s)
		return i, nil
	}
	var err error
	if e.start, err = add(&exState{ctx: skBound}); err != nil {
		return nil, err
	}
	seen := make([]uint32, len(prog.Inst))
	gen := uint32(0)
	closure := func(list []uint32, ctx, next int8) (cons []uint32, hit bool) {
		flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
		gen++
		var visit func(pc uint32)
		visit = func(pc uint32) {
			if seen[pc] == gen || hit {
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
	step := func(s *exState, c int) (next *exState, found bool) {
		kind := streamKind(c)
		startPos, pendingPos := true, false
		nu := u8None
		pend := s.pend
		if e.uE {
			var brk, done bool
			nu, brk, done = u8Step(s.u8, c)
			cont := c >= 0x80 && c < 0xC0
			startPos = c < 0 || !cont || s.u8 == u8None || brk
			pendingPos = !startPos && !done
			if pend && brk {
				return nil, true
			}
			if pend && done {
				pend = false
			}
		}
		list := s.pcs
		if startPos {
			dominated := false
			for _, pc := range s.pcs {
				if dom.dominates(pc, uint32(prog.Start), s.ctx) {
					dominated = true
					break
				}
			}
			if !dominated {
				list = append(slices.Clone(s.pcs), uint32(prog.Start))
			}
		}
		cons, hit := closure(list, s.ctx, kind)
		if hit {
			return nil, true
		}
		if pendingPos && !pend && dom.closure(startID, s.ctx, kind).match {
			pend = true
		}
		if c < 0 {
			return nil, false
		}
		var nx []uint32
		for _, pc := range cons {
			if in := &prog.Inst[pc]; in.MatchRune(rune(c)) {
				nx = append(nx, in.Out)
			}
		}
		slices.Sort(nx)
		nx = slices.Compact(nx)
		if len(nx) > 1 {
			// No priorities: a pc is dropped when ANY other pc dominates it
			// (of two that dominate each other, the first is kept).
			kept := nx[:0:0]
			for i, p := range nx {
				d := false
				for j, k := range nx {
					if j != i && dom.dominates(k, p, kind) && (j < i || !dom.dominates(p, k, kind)) {
						d = true
						break
					}
				}
				if !d {
					kept = append(kept, p)
				}
			}
			nx = kept
		}
		return &exState{pcs: nx, ctx: kind, u8: nu, pend: pend}, false
	}
	for i := 0; i < len(e.states); i++ {
		s := e.states[i]
		for _, c := range e.reps {
			ns, found := step(s, c)
			to := int32(-1)
			if !found {
				if to, err = add(ns); err != nil {
					return nil, err
				}
			}
			e.trans = append(e.trans, to)
			e.found = append(e.found, found)
		}
		_, found := step(s, -1)
		e.eof = append(e.eof, found)
	}
	// dead: no found reachable.
	n, nc := len(e.states), len(e.reps)
	live := make([]bool, n)
	rev := make([][]int32, n)
	var q []int32
	for i := 0; i < n; i++ {
		f := e.eof[i]
		for cl := 0; cl < nc; cl++ {
			if e.found[i*nc+cl] {
				f = true
			} else {
				rev[e.trans[i*nc+cl]] = append(rev[e.trans[i*nc+cl]], int32(i))
			}
		}
		if f {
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
	e.dead = make([]bool, n)
	for i := range live {
		e.dead[i] = !live[i]
	}
	return e, nil
}

// existSink is a product member's state once it is found or dead: it no
// longer changes and is no longer stepped.
const existSink int32 = -1

// existProduct is a product of existence automata.
type existProduct struct {
	members []int // the members' indices in the set (local)
	autos   []*existAuto
	classOf [256]uint8
	reps    []int
	tuples  [][]int32
	trans   []int32
	found   [][]int32 // state × class → the product members found there
	eof     [][]int32 // state → the members found at the end of the input
	start   int32
	// done: every member found or dead — the product is no longer stepped.
	done []bool
}

func (p *existProduct) at(state, c int) int { return state*len(p.reps) + int(p.classOf[c]) }

// buildExistProduct builds the product of autos within limit states; nil when
// over it.
func buildExistProduct(autos []*existAuto, members []int, limit int) *existProduct {
	p := &existProduct{members: members, autos: autos}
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
		if a.dead[a.start] {
			start[i] = existSink
		}
	}
	var ok bool
	if p.start, ok = add(start); !ok {
		return nil
	}
	for si := 0; si < len(p.tuples); si++ {
		cur := p.tuples[si]
		for _, c := range p.reps {
			nv := make([]int32, len(autos))
			var f []int32
			for i, a := range autos {
				if cur[i] == existSink {
					nv[i] = existSink
					continue
				}
				j := a.at(int(cur[i]), c)
				switch {
				case a.found[j]:
					f = append(f, int32(i))
					nv[i] = existSink
				case a.dead[a.trans[j]]:
					nv[i] = existSink
				default:
					nv[i] = a.trans[j]
				}
			}
			to, ok := add(nv)
			if !ok {
				return nil
			}
			p.trans = append(p.trans, to)
			p.found = append(p.found, f)
		}
		var f []int32
		for i, a := range autos {
			if cur[i] != existSink && a.eof[cur[i]] {
				f = append(f, int32(i))
			}
		}
		p.eof = append(p.eof, f)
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

// minimizeExistProduct merges p's indistinguishable states: the same members
// found on each class and at the end, the same doneness, the same idleness
// (existIdleKey: the idle skip's groups are read from the tuples, so an idle
// state merges only with states idle alike), transitions into the same
// blocks. A merged state keeps its first state's tuple.
func minimizeExistProduct(p *existProduct) *existProduct {
	n, nc := len(p.tuples), len(p.reps)
	idle := existIdleKinds(p.autos)
	label := stateLabels(n, func(s int) string {
		return fmt.Sprint(p.done[s], p.eof[s], existIdleKey(p, idle, s), p.found[s*nc:(s+1)*nc])
	})
	to, num := hopcroftClasses(n, nc, p.trans, label)
	if num == n {
		return p
	}
	q := *p
	q.tuples, q.trans, q.found = make([][]int32, num), make([]int32, num*nc), make([][]int32, num*nc)
	q.eof, q.done = make([][]int32, num), make([]bool, num)
	q.start = to[p.start]
	for s := n - 1; s >= 0; s-- { // the first state of a block written last
		k := int(to[s])
		q.tuples[k], q.eof[k], q.done[k] = p.tuples[s], p.eof[s], p.done[s]
		for c := range nc {
			q.trans[k*nc+c] = to[p.trans[s*nc+c]]
			q.found[k*nc+c] = p.found[s*nc+c]
		}
	}
	return &q
}

// existIdleKinds: per member, its idle states — no thread, not dead — and
// the kind of byte before each.
func existIdleKinds(autos []*existAuto) []map[int32]int8 {
	kinds := make([]map[int32]int8, len(autos))
	for i, a := range autos {
		kinds[i] = map[int32]int8{}
		for si, st := range a.states {
			if len(st.pcs) == 0 && !st.pend && st.u8 == u8None && !a.dead[si] {
				kinds[i][int32(si)] = st.ctx //nolint:gosec // under 2^16
			}
		}
	}
	return kinds
}

// existIdleKey is product state si's idle group and kind — every member not
// found or dead at an idle state, all of one kind of byte before; the group
// is which members are sinks — or "" when si is not idle.
func existIdleKey(p *existProduct, kinds []map[int32]int8, si int) string {
	if p.done[si] {
		return ""
	}
	v := p.tuples[si]
	k := int8(-1)
	mask := make([]byte, len(v))
	for i, x := range v {
		if x == existSink {
			mask[i] = 1
			continue
		}
		mk, ok := kinds[i][x]
		if !ok || (k >= 0 && mk != k) {
			return ""
		}
		k = mk
	}
	if k < 0 {
		return ""
	}
	return fmt.Sprintf("%d %v", k, mask)
}

// innerLiteral is the member's inner literal (stream_innerlit.go), nil for
// none or where its empty match can sit inside a character (uE): a scan
// would resume inside one.
func (e *existAuto) innerLiteral() *innerLit {
	if e.uE || len(streamPrefix(e.prog)) >= 2 {
		return nil
	}
	return streamInnerLiteral(e.prog, e.unicode)
}
