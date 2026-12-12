package compile

import (
	"regexp/syntax"
	"unicode/utf8"
)

// sfAll runs d over in, cut into chunks at the given positions (ascending,
// inside the input), and returns the reported matches.
func sfAll(d *streamAuto, in []byte, cuts []int, armed bool) ([][2]int, int) {
	r := newSFRun(d, armed)
	prev := 0
	for _, c := range cuts {
		r.push(in[prev:c])
		prev = c
	}
	r.push(in[prev:])
	r.finish()
	return r.out, r.steps
}

// refFindAll is the REFERENCE the automata are checked against where Go's
// regexp cannot be (byte_mode, Unicode mode over invalid UTF-8): FindAll's
// loop over a plain leftmost-first Pike VM run from every start position,
// over the same program — no determinization, no registers, no pruning.
func refFindAll(prog *syntax.Prog, unicode bool, in []byte) [][2]int {
	n := len(in)
	var out [][2]int
	pos, prev := 0, -1
	for pos <= n {
		s, e, ok := -1, -1, false
		for st := pos; st <= n && !ok; st++ {
			if unicode && !refIsStart(in, st) {
				continue
			}
			if end, hit := refMatchAt(prog, in, st); hit {
				s, e, ok = st, end, true
			}
		}
		if !ok {
			break
		}
		accept := true
		if e == pos {
			if s == prev {
				accept = false
			}
			pos = refNextStart(in, pos, unicode)
		} else {
			pos = e
		}
		prev = e
		if accept {
			out = append(out, [2]int{s, e})
		}
	}
	return out
}

// refMatchAt is the leftmost-first match anchored at st: its end, if any.
func refMatchAt(prog *syntax.Prog, in []byte, st int) (int, bool) {
	threads := []uint32{uint32(prog.Start)}
	end, hit := -1, false
	for p := st; ; p++ {
		ctx, next := skBound, skBound
		if p > 0 {
			ctx = streamKind(int(in[p-1]))
		}
		if p < len(in) {
			next = streamKind(int(in[p]))
		}
		flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
		seen := map[uint32]bool{}
		var cons []uint32
		var visit func(pc uint32) bool
		visit = func(pc uint32) bool {
			if seen[pc] {
				return false
			}
			seen[pc] = true
			in := &prog.Inst[pc]
			switch in.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				return visit(in.Out) || visit(in.Arg)
			case syntax.InstNop, syntax.InstCapture:
				return visit(in.Out)
			case syntax.InstEmptyWidth:
				return syntax.EmptyOp(in.Arg)&^flag == 0 && visit(in.Out)
			case syntax.InstMatch:
				return true
			case syntax.InstFail:
				return false
			}
			cons = append(cons, pc)
			return false
		}
		for _, t := range threads {
			if visit(t) {
				end, hit = p, true
				break
			}
		}
		if p == len(in) || len(cons) == 0 {
			return end, hit
		}
		threads = threads[:0]
		used := map[uint32]bool{}
		for _, pc := range cons {
			if i := &prog.Inst[pc]; i.MatchRune(rune(in[p])) && !used[i.Out] {
				used[i.Out] = true
				threads = append(threads, i.Out)
			}
		}
		if len(threads) == 0 {
			return end, hit
		}
	}
}

// refIsStart is Go's reading of a character boundary: a position inside a
// valid UTF-8 sequence is not one; every other position is.
func refIsStart(in []byte, p int) bool {
	if p >= len(in) || in[p] < 0x80 || in[p] >= 0xC0 {
		return true
	}
	for q := p - 1; q >= 0 && q >= p-3; q-- {
		if in[q] >= 0x80 && in[q] < 0xC0 {
			continue
		}
		r, size := utf8.DecodeRune(in[q:])
		return (r == utf8.RuneError && size <= 1) || size <= p-q
	}
	return true
}

func refNextStart(in []byte, p int, unicode bool) int {
	if unicode && p < len(in) {
		if r, size := utf8.DecodeRune(in[p:]); r != utf8.RuneError || size > 1 {
			return p + size
		}
	}
	return p + 1
}

// spRun drives a find product: lockstep, nothing re-read.
type spRun struct {
	p    *streamProduct
	in   []byte
	eof  bool
	st   int
	pos  int
	regs []int
	out  [][3]int // (member, start, end)
	dead bool
}

func newSPRun(p *streamProduct) *spRun {
	return &spRun{p: p, regs: make([]int, p.maxRegs+1)}
}

func (r *spRun) run() {
	p := r.p
	for r.pos < len(r.in) {
		if p.dead[r.st] {
			r.dead = true
			return
		}
		i := p.at(r.st, int(r.in[r.pos]))
		a := &p.actions[p.act[i]]
		for _, e := range a.emit {
			end := r.pos - int(e[2])
			s := end
			if e[1] != sfFreshReg {
				s = r.regs[e[1]]
			}
			r.out = append(r.out, [3]int{p.members[e[0]], s, end})
		}
		for _, cp := range a.copies {
			r.regs[cp[0]] = r.regs[cp[1]]
		}
		for _, f := range a.fresh {
			r.regs[f] = r.pos
		}
		r.st = int(p.trans[i])
		r.pos++
	}
	if r.eof && !r.dead {
		for _, e := range p.eof[r.st] {
			end := r.pos - int(e[2])
			s := end
			if e[1] != sfFreshReg {
				s = r.regs[e[1]]
			}
			r.out = append(r.out, [3]int{p.members[e[0]], s, end})
		}
		r.dead = true
	}
}

// setFindAll runs a streaming set's find over in, cut at cuts, and returns
// every member's matches, per member in reported order.
func setFindAll(ss *streamSet, nMembers int, in []byte, cuts []int, armed bool) [][][2]int {
	out := make([][][2]int, nMembers)
	var prs []*spRun
	for _, p := range ss.findProducts {
		prs = append(prs, newSPRun(p))
	}
	var srs []*sfRun
	for _, d := range ss.findSide {
		srs = append(srs, newSFRun(d, armed))
	}
	feed := func(chunk []byte, eof bool) {
		for _, r := range prs {
			r.in = append(r.in, chunk...)
			r.eof = eof
			r.run()
		}
		for _, r := range srs {
			if eof {
				r.finish()
			} else {
				r.push(chunk)
			}
		}
	}
	prev := 0
	for _, c := range cuts {
		feed(in[prev:c], false)
		prev = c
	}
	feed(in[prev:], false)
	feed(nil, true)
	for _, r := range prs {
		for _, m := range r.out {
			out[m[0]] = append(out[m[0]], [2]int{m[1], m[2]})
		}
	}
	for k, r := range srs {
		out[ss.sideIdx[k]] = append(out[ss.sideIdx[k]], r.out...)
	}
	return out
}

// setScan runs a streaming set's existence products over in, cut at cuts:
// which members are found, and the position each was found at (the end of
// the input for one found there).
func setScan(ss *streamSet, nMembers int, in []byte, cuts []int) []int {
	found := make([]int, nMembers)
	for i := range found {
		found[i] = -1
	}
	for _, p := range ss.scan {
		st := int(p.start)
		pos := 0
		run := func(upto int) {
			for ; pos < upto && !p.done[st]; pos++ {
				i := p.at(st, int(in[pos]))
				for _, k := range p.found[i] {
					found[p.members[k]] = pos
				}
				st = int(p.trans[i])
			}
		}
		for _, c := range cuts {
			run(c)
		}
		run(len(in))
		if !p.done[st] {
			for _, k := range p.eof[st] {
				found[p.members[k]] = len(in)
			}
		}
	}
	return found
}

// setAnchored runs a streaming set's anchored products over in: which members
// match the whole input.
func setAnchored(ss *streamSet, nMembers int, in []byte) []bool {
	out := make([]bool, nMembers)
	for _, p := range ss.anchored {
		st := int(p.start)
		for pos := 0; pos < len(in) && !p.done[st]; pos++ {
			st = int(p.trans[p.at(st, int(in[pos]))])
		}
		if !p.done[st] {
			for _, k := range p.accept[st] {
				out[p.members[k]] = true
			}
		}
	}
	return out
}

// refFullMatch: does prog match the whole of in (`\A(?:p)\z`)? A plain NFA
// simulation, no priorities.
func refFullMatch(prog *syntax.Prog, in []byte) bool {
	set := []uint32{uint32(prog.Start)}
	for p := 0; ; p++ {
		ctx, next := skBound, skBound
		if p > 0 {
			ctx = streamKind(int(in[p-1]))
		}
		if p < len(in) {
			next = streamKind(int(in[p]))
		}
		flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
		seen := map[uint32]bool{}
		var cons []uint32
		hit := false
		var visit func(pc uint32)
		visit = func(pc uint32) {
			if seen[pc] {
				return
			}
			seen[pc] = true
			i := &prog.Inst[pc]
			switch i.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				visit(i.Out)
				visit(i.Arg)
			case syntax.InstNop, syntax.InstCapture:
				visit(i.Out)
			case syntax.InstEmptyWidth:
				if syntax.EmptyOp(i.Arg)&^flag == 0 {
					visit(i.Out)
				}
			case syntax.InstMatch:
				hit = true
			case syntax.InstFail:
			default:
				cons = append(cons, pc)
			}
		}
		for _, pc := range set {
			visit(pc)
		}
		if p == len(in) {
			return hit
		}
		set = set[:0]
		for _, pc := range cons {
			if i := &prog.Inst[pc]; i.MatchRune(rune(in[p])) {
				set = append(set, i.Out)
			}
		}
		if len(set) == 0 {
			return false
		}
	}
}

// refFirstEnd: the earliest position any match of prog ends at, over every
// start position (Unicode mode: character boundaries only), -1 for none —
// where an existence automaton finds the member.
func refFirstEnd(prog *syntax.Prog, unicode bool, in []byte) int {
	best := -1
	for st := 0; st <= len(in); st++ {
		if unicode && !refIsStart(in, st) {
			continue
		}
		if e := refEarliestEnd(prog, in, st); e >= 0 && (best < 0 || e < best) {
			best = e
		}
	}
	return best
}

// refEarliestEnd: the earliest end of any match of prog anchored at st.
func refEarliestEnd(prog *syntax.Prog, in []byte, st int) int {
	set := []uint32{uint32(prog.Start)}
	for p := st; ; p++ {
		ctx, next := skBound, skBound
		if p > 0 {
			ctx = streamKind(int(in[p-1]))
		}
		if p < len(in) {
			next = streamKind(int(in[p]))
		}
		flag := syntax.EmptyOpContext(streamKindRune(ctx), streamKindRune(next))
		seen := map[uint32]bool{}
		var cons []uint32
		hit := false
		var visit func(pc uint32)
		visit = func(pc uint32) {
			if seen[pc] {
				return
			}
			seen[pc] = true
			i := &prog.Inst[pc]
			switch i.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				visit(i.Out)
				visit(i.Arg)
			case syntax.InstNop, syntax.InstCapture:
				visit(i.Out)
			case syntax.InstEmptyWidth:
				if syntax.EmptyOp(i.Arg)&^flag == 0 {
					visit(i.Out)
				}
			case syntax.InstMatch:
				hit = true
			case syntax.InstFail:
			default:
				cons = append(cons, pc)
			}
		}
		for _, pc := range set {
			visit(pc)
		}
		if hit {
			return p
		}
		if p == len(in) {
			return -1
		}
		set = set[:0]
		for _, pc := range cons {
			if i := &prog.Inst[pc]; i.MatchRune(rune(in[p])) {
				set = append(set, i.Out)
			}
		}
		if len(set) == 0 {
			return -1
		}
	}
}
