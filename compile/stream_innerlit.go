package compile

import (
	"fmt"
	"regexp/syntax"
)

// The INNER LITERAL of a streaming idle skip (TODO 143): a literal every
// match passes through, behind a BOUNDED prefix — `[a-zA-Z]{2,8}://\S+` has
// `://` at most 8 bytes in. While no attempt is alive the walk scans for the
// literal and resumes `lead` bytes before a hit, in the idle state of the
// byte before: a match beginning earlier would have its literal earlier, and
// the scan saw none there. With no hit it resumes lead + len − 1 bytes before
// the end of what was pushed, where a literal cut by the chunk's end may
// begin. Exact by construction (streamInnerLiteral): the literal's first
// instruction DOMINATES Match (no match avoids it), the literal is a chain
// of one-byte instructions it leads into with no choice, and no path from
// the start to it consumes more than lead bytes.
//
// A pattern's find stream and a set's existence products (scan_any,
// scan_all) take it; a set member with one is put in a product of its own.

// innerLitMin is the shortest inner literal used: a one-byte literal stops
// the scan too often in text (measured, TODO 143: folded `a` 3.65 → 86.3
// fuel/byte, `=` 1.25 → 30.3).
const innerLitMin = 2

// innerLit is a pattern's inner literal: its bytes (an ASCII letter folded
// in lower case, fold true), and the most bytes a match has before it.
type innerLit struct {
	lit  []byte
	fold []bool
	lead int32
}

// folded is the literal's fold flags, nil when it folds no letter.
func (l *innerLit) folded() []bool {
	for _, f := range l.fold {
		if f {
			return l.fold
		}
	}
	return nil
}

// note is the report's line for the skip that scans for l.
func (l *innerLit) note() string {
	kind := ""
	if l.folded() != nil {
		kind = "case-insensitive "
	}
	return fmt.Sprintf("%sinner literal %q, at most %d B into a match, SIMD scan", kind, l.lit, l.lead)
}

// streamInnerLiteral is p's inner literal, or nil: the longest chain (at
// most 16 bytes) of one-byte instructions — then the one with the fewest
// bytes before it — whose first instruction no match avoids and which no
// path from the start reaches after more than a bounded number of bytes.
// Nil for a literal under innerLitMin bytes, or with none before it (a
// prefix, which the prefix skip serves when it folds nothing). unicode: a
// chain beginning with a continuation byte is not one.
func streamInnerLiteral(p *syntax.Prog, unicode bool) *innerLit {
	var best *innerLit
	var prev [][]uint32 // built at the first candidate that needs it
	for c := range p.Inst {
		b, f, ok := literalByte(&p.Inst[c])
		if !ok || unicode && b >= 0x80 && b < 0xC0 {
			continue
		}
		l := &innerLit{lit: []byte{b}, fold: []bool{f}}
		for pc := p.Inst[c].Out; len(l.lit) < 16; {
			in := &p.Inst[pc]
			if in.Op == syntax.InstNop || in.Op == syntax.InstCapture {
				pc = in.Out
				continue
			}
			b, f, ok := literalByte(in)
			if !ok {
				break
			}
			l.lit, l.fold = append(l.lit, b), append(l.fold, f)
			pc = in.Out
		}
		if len(l.lit) < innerLitMin || best != nil && len(l.lit) < len(best.lit) || matchAvoids(p, uint32(c)) { //nolint:gosec // a pc
			continue
		}
		if prev == nil {
			prev = instPrev(p)
		}
		lead, bounded := mostBytesTo(p, prev, uint32(c)) //nolint:gosec // a pc
		if !bounded {
			continue
		}
		l.lead = int32(lead) //nolint:gosec // a bounded path in a program
		if best == nil || len(l.lit) > len(best.lit) || l.lead < best.lead {
			best = l
		}
	}
	if best == nil || best.lead == 0 {
		return nil
	}
	return best
}

// literalByte is the one byte an instruction consumes, fold true for an
// ASCII letter in either case (the byte in lower case); ok false for any
// other instruction.
func literalByte(in *syntax.Inst) (b byte, fold, ok bool) {
	folded := syntax.Flags(in.Arg)&syntax.FoldCase != 0
	letter := func(r rune) bool { return r|0x20 >= 'a' && r|0x20 <= 'z' }
	var one rune
	switch in.Op {
	case syntax.InstRune1:
		one = in.Rune[0]
	case syntax.InstRune:
		if folded {
			if len(in.Rune) != 1 {
				return 0, false, false
			}
			one = in.Rune[0]
			break
		}
		// Unfolded ranges: one byte, or a letter in both cases. A range
		// above 0xFF is no byte (byte mode's fold partners, `(?i)[s]`'s
		// U+017F); one crossing 0xFF is not one byte.
		var low []rune
		for i := 0; i+1 < len(in.Rune); i += 2 {
			lo, hi := in.Rune[i], in.Rune[i+1]
			if lo > 0xFF {
				continue
			}
			if hi > 0xFF || len(low)+int(hi-lo)+1 > 2 {
				return 0, false, false
			}
			for r := lo; r <= hi; r++ {
				low = append(low, r)
			}
		}
		switch {
		case len(low) == 1:
			return byte(low[0]), false, true
		case len(low) == 2 && letter(low[0]) && low[1] == low[0]|0x20:
			return byte(low[1]), true, true
		}
		return 0, false, false
	default:
		return 0, false, false
	}
	switch {
	case one > 0xFF:
		return 0, false, false
	case folded && letter(one):
		return byte(one | 0x20), true, true
	case folded && one >= 0x80:
		return 0, false, false // a fold the scan does not know
	}
	return byte(one), false, true
}

// instNext is the instructions in leads to.
func instNext(in *syntax.Inst) []uint32 {
	switch in.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		return []uint32{in.Out, in.Arg}
	case syntax.InstMatch, syntax.InstFail:
		return nil
	}
	return []uint32{in.Out}
}

// instPrev is, per instruction, the instructions that lead to it.
func instPrev(p *syntax.Prog) [][]uint32 {
	prev := make([][]uint32, len(p.Inst))
	for pc := range p.Inst {
		for _, s := range instNext(&p.Inst[pc]) {
			prev[s] = append(prev[s], uint32(pc)) //nolint:gosec // a pc
		}
	}
	return prev
}

// matchAvoids: Match is reachable from the start without passing c.
func matchAvoids(p *syntax.Prog, c uint32) bool {
	seen := make([]bool, len(p.Inst))
	stack := []uint32{uint32(p.Start)} //nolint:gosec // a pc
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if pc == c || seen[pc] {
			continue
		}
		seen[pc] = true
		if p.Inst[pc].Op == syntax.InstMatch {
			return true
		}
		stack = append(stack, instNext(&p.Inst[pc])...)
	}
	return false
}

// mostBytesTo is the most bytes a path from the start consumes before it
// reaches c (c not passed before); bounded false when such a path can loop.
// prev is instPrev(p). One call is linear in the program: nearly every
// instruction of a long literal asks.
func mostBytesTo(p *syntax.Prog, prev [][]uint32, c uint32) (int, bool) {
	n := len(p.Inst)
	// reaches[pc]: c is reachable from pc without passing it.
	reaches := make([]bool, n)
	reaches[c] = true
	for stack := []uint32{c}; len(stack) > 0; {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, q := range prev[pc] {
			if !reaches[q] {
				reaches[q] = true
				stack = append(stack, q)
			}
		}
	}
	const onPath, done = 1, 2
	state, memo := make([]int8, n), make([]int, n)
	bounded := true
	var most func(pc uint32) int
	most = func(pc uint32) int {
		if pc == c {
			return 0
		}
		switch state[pc] {
		case onPath:
			bounded = false
			return 0
		case done:
			return memo[pc]
		}
		state[pc] = onPath
		m := 0
		for _, s := range instNext(&p.Inst[pc]) {
			if reaches[s] {
				m = max(m, most(s))
			}
		}
		switch p.Inst[pc].Op {
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			m++
		}
		state[pc], memo[pc] = done, m
		return m
	}
	m := most(uint32(p.Start)) //nolint:gosec // a pc
	return m, bounded
}
