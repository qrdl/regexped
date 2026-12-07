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
	reps    []int // the smallest byte of each class, ascending
	setIdx  map[string]int32
	sets    [][]uint32
	clo     map[uint64]domClo
	succ    map[uint64]int32
	memo    map[[3]int64]bool
	seen    []uint32
	gen     uint32
}

func newDomProg(prog *syntax.Prog) *domProg {
	z := &domProg{prog: prog, setIdx: map[string]int32{}, clo: map[uint64]domClo{},
		succ: map[uint64]int32{}, memo: map[[3]int64]bool{}, seen: make([]uint32, len(prog.Inst))}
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
	return id
}

// closure is the closure of set id after a byte of kind ctx, before a byte of
// kind next (skBound: the end of the input).
func (z *domProg) closure(id int32, ctx, next int8) domClo {
	key := uint64(id)<<8 | uint64(ctx)<<4 | uint64(next)
	if r, ok := z.clo[key]; ok {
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
	z.clo[key] = r
	return r
}

// next is the set the consuming pcs of set cons move to on a byte of class.
func (z *domProg) next(cons int32, class int) int32 {
	key := uint64(cons)<<16 | uint64(class)
	if r, ok := z.succ[key]; ok {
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
	z.succ[key] = r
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
	type node struct {
		sa, sb int32
		ctx    int8
	}
	enc := func(n node) uint64 { return uint64(n.sa)<<34 | uint64(n.sb)<<4 | uint64(n.ctx) }
	q := []node{{z.intern([]uint32{a}), z.intern([]uint32{b}), ctx}}
	vis := map[uint64]bool{enc(q[0]): true}
	res := true
	for len(q) > 0 && res {
		n := q[0]
		q = q[1:]
		// The end of the input first, then the classes in order of their
		// smallest byte.
		if ea := z.closure(n.sa, n.ctx, skBound); !ea.match {
			if eb := z.closure(n.sb, n.ctx, skBound); eb.match {
				res = false
				break
			}
		}
		for cl, c := range z.reps {
			kind := streamKind(c)
			ca := z.closure(n.sa, n.ctx, kind)
			if ca.match {
				continue
			}
			cb := z.closure(n.sb, n.ctx, kind)
			if cb.match {
				res = false
				break
			}
			nb := z.next(cb.cons, cl)
			if len(z.sets[nb]) == 0 {
				continue
			}
			nn := node{z.next(ca.cons, cl), nb, kind}
			e := enc(nn)
			if !vis[e] {
				if len(vis) > domBudget {
					res = false
					break
				}
				vis[e] = true
				q = append(q, nn)
			}
		}
	}
	z.memo[mk] = res
	return res
}
