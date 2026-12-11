package compile

import (
	"encoding/binary"
	"regexp/syntax"
	"slices"
)

// DOMINANCE PRUNING for the streaming automata.
//
// A streaming find carries every live attempt as a thread, so a literal
// followed by a counted class holding the literal's own letters
// (`AKIA[0-9A-Z]{16}`) starts a new candidate at every occurrence of the
// literal inside a run, and a determinized automaton carries every
// combination of them: 2,475 states for that pattern. Most of those threads
// can never decide an answer. A lower-priority thread b is DOMINATED by a
// higher-priority thread a of the same state when, on every input on which b
// reaches a match, a reaches one too, at the same point or earlier: under
// leftmost-first, a's match is then the one reported and b can be dropped.
// Pruned, `AKIA[0-9A-Z]{16}` is 28 states.
//
// The check is a breadth-first exploration of the PRODUCT of the two
// threads' closures, the previous byte's context carried (so `\b`, `^`, `$`
// judge their real neighbours). It answers false — keep both — as soon as a
// node of the product sees b reach a match where a has not, and also when the
// exploration passes domBudget nodes: conservative, never wrong.
//
// Cost. Done naively — a closure per node per byte, pc sets keyed as strings —
// the WAF config's patterns took 86 minutes to build. The closure of a set
// depends on the next byte only through its CONTEXT KIND (end of input, word
// byte, newline, other), so a node has at most four; successors are computed
// per BYTE CLASS (bytes every consuming instruction and the context treat
// alike); pc sets are interned to integer ids; the product nodes are keyed by
// integers. Same answers, same order of discovery, same budget: 98 s for WAF.
//
// Most checks answer false, and most of those only by running out of budget:
// a Unicode-mode member over `\pL` (110 byte classes) made 12,416 checks,
// 12,415 false, 9,410 of them at the budget — 291 s to refuse it as over
// max_states. Two things cut that to 2.9 s with the same answers. The memoised
// closures and successors are dense tables indexed by set id, and the visited
// set is reused across checks (maps were 90% of the time). And DOOMED nodes: a
// check answers false when it meets a counterexample or passes the budget, and
// either is then true of every node it explored on the way there — the path
// to the counterexample reaches it; the root, past the budget, reaches more
// than domBudget nodes, and so does any node the root is reached from. Every
// later check that reaches a doomed node would end false too, so it stops
// there (37.9 million product nodes explored → 4.7 million).

// domBudget is the most product nodes one dominance check explores before it
// gives up and keeps both threads.
const domBudget = 4000

// streamKind is a byte's CONTEXT KIND for the empty-width assertions: word
// byte (`\b`), newline (`(?m)^` / `$`), any other byte; -1 (begin or end of
// the input) is skBound.
const (
	skBound int8 = 0
	skWord  int8 = 1
	skNL    int8 = 2
	skOther int8 = 3
)

func streamKind(c int) int8 {
	switch {
	case c < 0:
		return skBound
	case c == '\n':
		return skNL
	case c < 0x80 && syntax.IsWordChar(rune(c)):
		return skWord
	}
	return skOther
}

// streamKindRune is a rune of kind k, which is all syntax.EmptyOpContext
// needs to judge the assertions between two positions.
func streamKindRune(k int8) rune {
	switch k {
	case skBound:
		return -1
	case skWord:
		return 'a'
	case skNL:
		return '\n'
	}
	return ' '
}

// isConsuming reports whether in consumes a byte.
func isConsuming(in *syntax.Inst) bool {
	switch in.Op {
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		return true
	}
	return false
}

// domClo is a closure: the consuming pcs it reaches (an interned set) and
// whether it reaches Match.
type domClo struct {
	cons  int32
	match bool
}

// domProg is one program's dominance state: its byte classes, its interned
// pc sets, and the memoised closures, successors and verdicts.
type domProg struct {
	prog    *syntax.Prog
	classOf [256]int
	reps    []int  // the smallest byte of each class, ascending
	kinds   []int8 // each class's context kind
	setIdx  map[string]int32
	sets    [][]uint32
	// clo and succ are DENSE, indexed by set id: clo[id][ctx<<2|next] (cons
	// -1: not computed yet), succ[id][class] (-1: not computed yet, nil: no
	// successor asked for yet). They were maps keyed by integers, and their
	// lookups were 90% of a Unicode-mode build that ran to max_states
	// (a member over `\pL`: 291 s).
	clo    [][16]domClo
	succ   [][]int32
	memo   map[[3]int64]bool
	vis    domVisited          // one check's visited product nodes, reused
	doomed map[uint64]struct{} // product nodes from which every check answers false
	queue  []domNode
	seen   []uint32
	gen    uint32
}

func newDomProg(prog *syntax.Prog) *domProg {
	z := &domProg{prog: prog, setIdx: map[string]int32{},
		memo: map[[3]int64]bool{}, doomed: map[uint64]struct{}{}, seen: make([]uint32, len(prog.Inst))}
	sig := map[string]int{}
	buf := make([]byte, 0, len(prog.Inst)+1)
	for c := 0; c < 256; c++ {
		buf = append(buf[:0], byte(streamKind(c)))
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
		k := string(buf)
		id, ok := sig[k]
		if !ok {
			id = len(z.reps)
			sig[k] = id
			z.reps = append(z.reps, c)
			z.kinds = append(z.kinds, streamKind(c))
		}
		z.classOf[c] = id
	}
	z.intern(nil)
	return z
}

func (z *domProg) intern(set []uint32) int32 {
	b := make([]byte, 4*len(set))
	for i, v := range set {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	k := string(b)
	if id, ok := z.setIdx[k]; ok {
		return id
	}
	id := int32(len(z.sets))
	z.setIdx[k] = id
	z.sets = append(z.sets, set)
	var clo [16]domClo
	for i := range clo {
		clo[i].cons = -1
	}
	z.clo = append(z.clo, clo)
	z.succ = append(z.succ, nil)
	return id
}

// closure is the closure of set id after a byte of kind ctx, before a byte of
// kind next (skBound: the end of the input).
func (z *domProg) closure(id int32, ctx, next int8) domClo {
	if r := z.clo[id][ctx<<2|next]; r.cons >= 0 {
		return r
	}
	prog := z.prog
	flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
	z.gen++
	g := z.gen
	var cons []uint32
	match := false
	var visit func(pc uint32)
	visit = func(pc uint32) {
		if z.seen[pc] == g || match {
			return
		}
		z.seen[pc] = g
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
			match = true
		case syntax.InstFail:
		default:
			cons = append(cons, pc)
		}
	}
	for _, pc := range z.sets[id] {
		visit(pc)
	}
	slices.Sort(cons)
	r := domClo{z.intern(cons), match}
	z.clo[id][ctx<<2|next] = r
	return r
}

// next is the set the consuming pcs of set cons move to on a byte of class.
func (z *domProg) next(cons int32, class int) int32 {
	row := z.succ[cons]
	if row == nil {
		row = make([]int32, len(z.reps))
		for i := range row {
			row[i] = -1
		}
		z.succ[cons] = row
	}
	if r := row[class]; r >= 0 {
		return r
	}
	c := z.reps[class]
	var out []uint32
	for _, pc := range z.sets[cons] {
		in := &z.prog.Inst[pc]
		if in.MatchRune(rune(c)) {
			out = append(out, in.Out)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	r := z.intern(out)
	z.succ[cons][class] = r
	return r
}

// dominates reports whether a thread at pc a dominates one at pc b, both
// before their closure, the previous byte of kind ctx: on every input on
// which b reaches a match, a reaches one at the same point or earlier.
func (z *domProg) dominates(a, b uint32, ctx int8) bool {
	if a == b {
		return true
	}
	mk := [3]int64{int64(a), int64(b), int64(ctx)}
	if v, ok := z.memo[mk]; ok {
		return v
	}
	enc := func(n domNode) uint64 { return uint64(n.sa)<<34 | uint64(n.sb)<<4 | uint64(n.ctx) }
	q := z.queue[:0]
	q = append(q, domNode{z.intern([]uint32{a}), z.intern([]uint32{b}), ctx, -1})
	vis := &z.vis
	vis.reset()
	vis.add(enc(q[0]))
	// doom marks node i and the nodes it was found from: each reaches what
	// the check just ran into, so a later check that reaches one of them
	// answers false too.
	doom := func(i int32) {
		for ; i >= 0; i = q[i].parent {
			z.doomed[enc(q[i])] = struct{}{}
		}
	}
	res := true
	if _, ok := z.doomed[enc(q[0])]; ok {
		res = false
	}
	for head := int32(0); int(head) < len(q) && res; head++ {
		n := q[head]
		// The end of the input first, then the classes in order of their
		// smallest byte.
		if ea := z.closure(n.sa, n.ctx, skBound); !ea.match {
			if eb := z.closure(n.sb, n.ctx, skBound); eb.match {
				res = false
				doom(head)
				break
			}
		}
		// The closures depend on the class only through its kind.
		var ck [4]bool
		var cas, cbs [4]domClo
		for cl, kind := range z.kinds {
			if !ck[kind] {
				ck[kind] = true
				cas[kind] = z.closure(n.sa, n.ctx, kind)
				cbs[kind] = z.closure(n.sb, n.ctx, kind)
			}
			ca, cb := cas[kind], cbs[kind]
			if ca.match {
				continue
			}
			if cb.match {
				res = false
				doom(head)
				break
			}
			nb := z.next(cb.cons, cl)
			if len(z.sets[nb]) == 0 {
				continue
			}
			nn := domNode{z.next(ca.cons, cl), nb, kind, head}
			e := enc(nn)
			if !vis.has(e) {
				if _, ok := z.doomed[e]; ok {
					res = false
					doom(head)
					break
				}
				if vis.n > domBudget {
					// More than domBudget nodes reach from the root, so
					// from any node the root is reached from.
					res = false
					doom(0)
					break
				}
				vis.add(e)
				q = append(q, nn)
			}
		}
	}
	z.queue = q
	z.memo[mk] = res
	return res
}

// domNode is a node of a dominance check's product: the two threads' sets,
// the previous byte's kind and the node it was found from (-1: the root).
type domNode struct {
	sa, sb int32
	ctx    int8
	parent int32
}

// domVisited is a set of product nodes holding at most domBudget + 2: open
// addressing over a table reused by every check, emptied by bumping gen. A
// map here was 43% of a Unicode-mode build that ran to max_states.
type domVisited struct {
	keys []uint64
	gens []uint32
	gen  uint32
	n    int
}

// domVisitedBits sizes the table at four times the most it holds.
const domVisitedBits = 14

func (v *domVisited) reset() {
	if v.keys == nil {
		v.keys = make([]uint64, 1<<domVisitedBits)
		v.gens = make([]uint32, 1<<domVisitedBits)
	}
	v.gen++
	if v.gen == 0 {
		clear(v.gens)
		v.gen = 1
	}
	v.n = 0
}

// slot is where k is, or the empty slot where it would go.
func (v *domVisited) slot(k uint64) int {
	const mask = 1<<domVisitedBits - 1
	i := int((k * 0x9E3779B97F4A7C15) >> (64 - domVisitedBits))
	for v.gens[i] == v.gen && v.keys[i] != k {
		i = (i + 1) & mask
	}
	return i
}

func (v *domVisited) has(k uint64) bool { return v.gens[v.slot(k)] == v.gen }

func (v *domVisited) add(k uint64) {
	i := v.slot(k)
	if v.gens[i] != v.gen {
		v.gens[i], v.keys[i] = v.gen, k
		v.n++
	}
}
