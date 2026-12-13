package compile

import "regexp/syntax"

// What the automaton builders share, whole-input and streaming: walks over a
// program's empty instructions, byte classes, and cycles in a graph of states.

// isConsuming reports whether in consumes a byte.
func isConsuming(in *syntax.Inst) bool {
	switch in.Op {
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		return true
	}
	return false
}

// progWalk walks a program's empty instructions — its epsilon closures — in
// priority order, each pc at most once per walk: Go's rule, the second arrival
// at a pc drops, which also ends a cycle that consumes nothing.
type progWalk struct {
	prog *syntax.Prog
	ops  syntax.EmptyOp
	seen []uint32 // the walk that last visited a pc
	gen  uint32
}

func newProgWalk(prog *syntax.Prog) *progWalk {
	return &progWalk{prog: prog, seen: make([]uint32, len(prog.Inst))}
}

// begin starts a walk in which the assertions in ops hold.
func (w *progWalk) begin(ops syntax.EmptyOp) {
	w.gen++
	w.ops = ops
}

// from visits what pc reaches that this walk has not: leaf gets each consuming
// instruction and each Match, in priority order, and ends the walk by
// answering false. from reports whether the walk may go on.
func (w *progWalk) from(pc uint32, leaf func(pc uint32, match bool) bool) bool {
	if w.seen[pc] == w.gen {
		return true
	}
	w.seen[pc] = w.gen
	in := &w.prog.Inst[pc]
	switch in.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		return w.from(in.Out, leaf) && w.from(in.Arg, leaf)
	case syntax.InstNop, syntax.InstCapture:
		return w.from(in.Out, leaf)
	case syntax.InstEmptyWidth:
		return syntax.EmptyOp(in.Arg)&^w.ops != 0 || w.from(in.Out, leaf)
	case syntax.InstFail:
		return true
	}
	return leaf(pc, in.Op == syntax.InstMatch)
}

// consuming is the consuming instructions pcs reach, the assertions in ops
// holding, and whether they reach a Match, which ends the walk there.
func (w *progWalk) consuming(pcs []uint32, ops syntax.EmptyOp) (cons []uint32, match bool) {
	w.begin(ops)
	leaf := func(pc uint32, m bool) bool {
		if m {
			match = true
			return false
		}
		cons = append(cons, pc)
		return true
	}
	for _, pc := range pcs {
		if !w.from(pc, leaf) {
			break
		}
	}
	return cons, match
}

// byteClassesBy groups the 256 bytes by signature: sign appends byte c's to
// buf. A class is numbered by its smallest byte, which is its representative.
func byteClassesBy(sign func(buf []byte, c int) []byte) (classOf [256]uint8, reps []int) {
	ids := map[string]int{}
	var buf []byte
	for c := 0; c < 256; c++ {
		buf = sign(buf[:0], c)
		id, ok := ids[string(buf)]
		if !ok {
			id = len(reps)
			ids[string(buf)] = id
			reps = append(reps, c)
		}
		classOf[c] = uint8(id) //nolint:gosec // at most 256 classes
	}
	return classOf, reps
}

// spread marks in set every node the marked ones reach over adj.
func spread(adj [][]int32, set []bool) {
	var todo []int32
	for v, in := range set {
		if in {
			todo = append(todo, int32(v)) //nolint:gosec // a state
		}
	}
	for len(todo) > 0 {
		u := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, v := range adj[u] {
			if !set[v] {
				set[v] = true
				todo = append(todo, v)
			}
		}
	}
}

// sccs numbers the strongly connected components of the graph over the nodes
// in admits, -1 for the others: Tarjan's algorithm, iterative, so a long chain
// costs no stack. next(v, i) is v's i-th edge, i below degree, -1 for none; an
// edge to a node in refuses is ignored.
func sccs(n, degree int, in func(v int) bool, next func(v, i int) int) []int {
	index, low, comp := make([]int, n), make([]int, n), make([]int, n)
	for v := range index {
		index[v], comp[v] = -1, -1
	}
	type frame struct{ v, i int }
	var stack []int
	var frames []frame
	counter, ncomp := 0, 0
	enter := func(v int) {
		index[v], low[v] = counter, counter
		counter++
		stack = append(stack, v)
		frames = append(frames, frame{v, 0})
	}
	for root := 0; root < n; root++ {
		if index[root] >= 0 || !in(root) {
			continue
		}
		enter(root)
		for len(frames) > 0 {
			f := &frames[len(frames)-1]
			if f.i < degree {
				v := f.v
				w := next(v, f.i)
				f.i++
				if w < 0 || !in(w) {
					continue
				}
				if index[w] < 0 {
					enter(w)
				} else if comp[w] < 0 { // still on the stack
					low[v] = min(low[v], index[w])
				}
				continue
			}
			v := f.v
			frames = frames[:len(frames)-1]
			if len(frames) > 0 {
				u := frames[len(frames)-1].v
				low[u] = min(low[u], low[v])
			}
			if low[v] != index[v] {
				continue
			}
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				comp[w] = ncomp
				if w == v {
					break
				}
			}
			ncomp++
		}
	}
	return comp
}

// onCycles is which nodes of that graph lie on a cycle: in a component of two
// nodes or more, or with an edge to themselves.
func onCycles(n, degree int, in func(v int) bool, next func(v, i int) int) []bool {
	comp := sccs(n, degree, in, next)
	size := make([]int, n)
	for _, c := range comp {
		if c >= 0 {
			size[c]++
		}
	}
	out := make([]bool, n)
	for v, c := range comp {
		if c < 0 {
			continue
		}
		out[v] = size[c] > 1
		for i := 0; i < degree && !out[v]; i++ {
			out[v] = next(v, i) == v
		}
	}
	return out
}
