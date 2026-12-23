package compile

import (
	"regexp/syntax"
	"slices"

	"github.com/qrdl/regexped/internal/utils"
)

// The NEEDED WORDS: every match of `(\w+): status=(\d+)` holds `: status=`,
// every match of `(ERROR|FATAL) (\w+)` one of `ERROR ` and `FATAL `. A search
// that finds none of them in the text left has no match in it and stops
// (whole_groups.go). The look costs well under a fuel a byte, one read of a
// text without a match two to four.
//
// It stays linear over a drive: a match holds a word, so a look never passes
// the end of the next match, except where there is none.

// needWord is one of them: its bytes, a letter in lower case where fold (any
// case matches).
type needWord struct {
	b    []byte
	fold bool
	// lead is the most bytes of a match before the word, −1 any number.
	lead int
}

// maxNeedWords: more alternatives than this get no look.
const maxNeedWords = 8

// needWordMax: a longer word is cut to this many bytes around its rarest pair.
const needWordMax = 12

func (x needWord) letter(i int) bool { return x.fold && x.b[i] >= 'a' && x.b[i] <= 'z' }

// freq is the share of text of x's byte i, per 1,000.
func (x needWord) freq(i int) int {
	n := int(byteFreq[x.b[i]]) + 1
	if x.letter(i) {
		n += int(byteFreq[x.b[i]-0x20])
	}
	return n
}

// pair is where x's two neighbouring bytes rarest in text begin, and their
// weight; a one-byte word's is its byte's, times 1,000.
func (x needWord) pair() (at, weight int) {
	if len(x.b) == 1 {
		return 0, x.freq(0) * 1000
	}
	weight = 1 << 30
	for i := 0; i+1 < len(x.b); i++ {
		if n := x.freq(i) * x.freq(i+1); n < weight {
			at, weight = i, n
		}
	}
	return at, weight
}

// needWordsWeight is what looking for ws costs a text, in instructions per
// 1,000 bytes: a compare of every word every 16 bytes, the false hits of its
// pair, and, where a text of 10 KB without a match likely holds one of them,
// the read the look was to save.
func needWordsWeight(ws []needWord) int {
	t, held := 0.0, 0.0
	for _, x := range ws {
		_, w := x.pair()
		t += 350 + 40*float64(w)/1000
		p := 1e4
		for i := range x.b {
			p *= float64(x.freq(i)) / 1000
		}
		held += p
	}
	return int(t + 6000*min(held, 1))
}

// addNeedWord adds w to ws, once, with the longer lead.
func addNeedWord(ws []needWord, w needWord) []needWord {
	i := slices.IndexFunc(ws, func(o needWord) bool { return o.fold == w.fold && string(o.b) == string(w.b) })
	if i < 0 {
		return append(ws, w)
	}
	ws[i].lead = addLead(ws[i].lead, w.lead, max(ws[i].lead, w.lead))
	return ws
}

// addLead is sum, or −1 when a or b, a number of bytes, has no bound.
func addLead(a, b, sum int) int {
	if a < 0 || b < 0 {
		return -1
	}
	return sum
}

// wordsOf is words of which every match of re, a part of rp behind at most
// lead bytes of the match, holds one: the cheapest set of them to look for, or
// nil.
func wordsOf(rp resolvedPattern, re *syntax.Regexp, lead int) []needWord {
	switch re.Op {
	case syntax.OpLiteral:
		return literalWord(rp, re, lead)
	case syntax.OpCapture, syntax.OpPlus:
		return wordsOf(rp, re.Sub[0], lead)
	case syntax.OpConcat:
		var best []needWord
		for _, s := range re.Sub {
			if ws := wordsOf(rp, s, lead); ws != nil && (best == nil || needWordsWeight(ws) < needWordsWeight(best)) {
				best = ws
			}
			_, n := rp.tree(s).minMaxLen()
			lead = addLead(lead, n, lead+n)
		}
		return best
	case syntax.OpAlternate:
		var all []needWord
		for _, s := range re.Sub {
			ws := wordsOf(rp, s, lead)
			if ws == nil {
				return nil
			}
			for _, w := range ws {
				all = addNeedWord(all, w)
			}
			if len(all) > maxNeedWords {
				return nil
			}
		}
		return all
	}
	return nil
}

// literalWord is the longest stretch of a literal whose bytes are the same,
// but for a letter's case, in every text it matches.
func literalWord(rp resolvedPattern, re *syntax.Regexp, lead int) []needWord {
	unicode := rp.unicode()
	fold := re.Flags&syntax.FoldCase != 0
	var best, cur []byte
	bestAt, curAt := 0, 0 // the most bytes of the literal before each
	flush := func(next int) {
		if len(cur) > len(best) {
			best, bestAt = cur, curAt
		}
		_, n := rp.tree(&syntax.Regexp{Op: syntax.OpLiteral, Flags: re.Flags, Rune: re.Rune[:next]}).minMaxLen()
		cur, curAt = nil, n
	}
	for i, r := range re.Rune {
		if fold && r >= 'A' && r <= 'Z' {
			r += 0x20
		}
		// Folded, a letter above ASCII has another spelling, and in Unicode
		// mode so have k and s (the Kelvin sign and the long s).
		if fold && (r > 0x7F || unicode && (r == 'k' || r == 's')) {
			flush(i + 1)
			continue
		}
		bs, ok := literalBytes([]rune{r}, unicode)
		if !ok {
			flush(i + 1)
			continue
		}
		cur = append(cur, bs...)
	}
	flush(len(re.Rune))
	if len(best) == 0 {
		return nil
	}
	w := needWord{b: best, fold: fold, lead: addLead(lead, 0, lead+bestAt)}
	if len(best) > needWordMax {
		at, _ := w.pair()
		at = min(at, len(best)-needWordMax)
		w.b, w.lead = best[at:at+needWordMax], addLead(lead, 0, w.lead+at)
	}
	return []needWord{w}
}

// neededWords is the words for all of rps together: every match of any of
// them holds one. nil when some pattern has none, there are too many, or one is
// a single letter in either case.
func neededWords(rps ...resolvedPattern) []needWord {
	var all []needWord
	for _, p := range rps {
		t, err := p.parse()
		if err != nil {
			return nil
		}
		ws := wordsOf(p, t.re.Simplify(), 0)
		if ws == nil {
			return nil
		}
		for _, w := range ws {
			all = addNeedWord(all, w)
		}
	}
	if len(all) > maxNeedWords {
		return nil
	}
	if slices.ContainsFunc(all, func(w needWord) bool { return len(w.b) == 1 && w.letter(0) }) {
		return nil
	}
	return all
}

// needScan emits the look for words: 16 bytes a turn, a word's rarest pair of
// bytes first, then the word.
type needScan struct {
	words []needWord
	at    []int // each word's pair
	// The start of the text looked at, the position, its end, the last
	// position a turn may load from, a mask and a candidate.
	ps, p, end, last, m, q uint32
	// The text at the position and one byte on, and both in lower case: what
	// hits reads more than once.
	v, lo [2]needReg
	// before: the most bytes of a match before a word's pair begins, −1 any
	// number; q, where a word was found, is then a floor for a match's start.
	before int
}

// needReg is one of hits' 16-byte values: its local, used only where it is
// read more than once.
type needReg struct {
	local byte
	uses  int
	set   bool // in the code being emitted
}

// newNeedScan allocates the look's locals.
func newNeedScan(w *wbuf, words []needWord) *needScan {
	s := &needScan{words: words}
	for _, x := range words {
		at, _ := x.pair()
		s.at = append(s.at, at)
		s.before = addLead(s.before, x.lead, max(s.before, x.lead+at))
		for k := range min(len(x.b), 2) {
			if x.letter(at + k) {
				s.lo[k].uses++
			} else {
				s.v[k].uses++
			}
		}
	}
	w.i32s(&s.ps, &s.p, &s.last, &s.m, &s.q)
	for k := range s.v {
		if s.lo[k].uses > 0 {
			s.v[k].uses++ // it is made from the plain one
		}
		for _, r := range []*needReg{&s.v[k], &s.lo[k]} {
			if r.uses > 1 {
				r.local = w.v128L()
			}
		}
	}
	return s
}

// emit looks from the address on the stack to the address in local end;
// absent is the code for no word there and must leave. With a word there, q is
// where the first one's pair begins, or before it.
func (s *needScan) emit(w *wbuf, end uint32, absent func()) {
	w.tee(s.p)
	w.set(s.ps)
	s.end = end
	found := w.block()
	w.get(end)
	w.i32(17)
	w.op(0x6B)
	w.set(s.last)
	w.get(end)
	w.get(s.p)
	w.op(0x6B)
	w.i32(17)
	w.op(0x49) // lt_u
	w.ifThen()
	s.short(w, found)
	w.els()
	// The turns, the last one ending at the text's end.
	turns := w.loop()
	l := w.loop()
	s.hits(w)
	w.op(0xFD, 0x53) // v128.any_true
	w.ifThen()
	s.verify(w, found)
	w.end()
	w.get(s.p)
	w.i32(16)
	w.op(0x6A)
	w.tee(s.p)
	w.get(s.last)
	w.op(0x49) // lt_u
	w.brIf(l)
	w.end()
	w.get(s.p)
	w.get(s.last)
	w.op(0x6B)
	w.i32(16)
	w.op(0x49) // lt_u
	w.ifThen()
	w.get(s.last)
	w.set(s.p)
	w.br(turns)
	w.end()
	w.end()
	w.end()
	// The last byte of the text begins no pair: a one-byte word there.
	for _, x := range s.words {
		if len(x.b) == 1 {
			w.get(end)
			w.get(s.ps)
			w.op(0x4B) // gt_u
			w.ifThen()
			w.get(end)
			w.i32(1)
			w.op(0x6B)
			w.tee(s.q)
			w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
			w.i32(int32(x.b[0]))
			w.op(0x46)
			w.brIf(found)
			w.end()
		}
	}
	absent()
	w.end()
}

// short is the look over fewer than 17 bytes: one turn that ends at the
// text's end — or, at the memory's very start, begins there — the lanes before
// the text's start dropped. A pair alone counts as its word.
func (s *needScan) short(w *wbuf, found int) {
	w.get(s.last)
	w.i32(0)
	w.get(s.end)
	w.i32(17)
	w.op(0x4F) // ge_u
	w.op(0x1B) // select
	w.set(s.p)
	s.hits(w)
	w.op(0xFD, 0x64) // i8x16.bitmask
	w.get(s.ps)
	w.get(s.p)
	w.op(0x6B)
	w.op(0x76) // shr_u
	w.tee(s.m)
	w.ifThen()
	w.get(s.ps)
	w.get(s.m)
	w.op(0x68, 0x6A) // ctz; add
	w.tee(s.q)
	w.get(s.end)
	w.op(0x49) // lt_u
	w.brIf(found)
	w.end()
}

// hits pushes the lanes of the 16 positions from p where some word's pair
// begins.
func (s *needScan) hits(w *wbuf) {
	splat := func(b byte) {
		w.op(0xFD, 0x0C) // v128.const
		for range 16 {
			w.op(b)
		}
	}
	for k := range s.v {
		s.v[k].set, s.lo[k].set = false, false
	}
	read := func(r *needReg, make func()) {
		if r.set {
			w.op(0x20, r.local)
			return
		}
		make()
		if r.uses > 1 {
			w.op(0x22, r.local) // local.tee
			r.set = true
		}
	}
	plain := func(k int) {
		read(&s.v[k], func() {
			w.get(s.p)
			w.op(0xFD, 0x00, 0x00, byte(k)) // v128.load offset k
		})
	}
	for i, x := range s.words {
		for k := range min(len(x.b), 2) {
			at := s.at[i] + k
			if x.letter(at) {
				read(&s.lo[k], func() {
					plain(k)
					splat(0x20)
					w.op(0xFD, 0x50) // v128.or
				})
			} else {
				plain(k)
			}
			splat(x.b[at])
			w.op(0xFD, 0x23) // i8x16.eq
			if k == 1 {
				w.op(0xFD, 0x4E) // v128.and
			}
		}
		if i > 0 {
			w.op(0xFD, 0x50)
		}
	}
}

// verify tests every hit lane of the turn at p for a whole word, and branches
// to found at one.
func (s *needScan) verify(w *wbuf, found int) {
	s.hits(w)
	w.op(0xFD, 0x64) // i8x16.bitmask
	w.set(s.m)
	hit := w.loop()
	w.get(s.p)
	w.get(s.m)
	w.op(0x68, 0x6A) // ctz; add
	w.set(s.q)
	for i, x := range s.words {
		at := int32(s.at[i]) //nolint:gosec // under needWordMax
		no := w.block()
		if at > 0 {
			w.get(s.q)
			w.get(s.ps)
			w.op(0x6B)
			w.i32(at)
			w.op(0x49) // lt_u: it would begin before the text
			w.brIf(no)
		}
		w.get(s.end)
		w.get(s.q)
		w.op(0x6B)
		w.i32(int32(len(x.b)) - at) //nolint:gosec // ≤ needWordMax
		w.op(0x49)                  // lt_u: it would end past it
		w.brIf(no)
		for j, c := range x.b {
			w.get(s.q)
			if at > 0 {
				w.i32(at)
				w.op(0x6B)
			}
			w.op(0x2D, 0x00) // i32.load8_u (memory 0)
			w.b = utils.AppendULEB128(w.b, uint32(j))
			if x.letter(j) {
				w.i32(0x20)
				w.op(0x72)
			}
			w.i32(int32(c))
			w.op(0x47)
			w.brIf(no)
		}
		w.br(found)
		w.end()
	}
	w.get(s.m)
	w.get(s.m)
	w.i32(1)
	w.op(0x6B)
	w.op(0x71)
	w.tee(s.m)
	w.brIf(hit)
	w.end()
}
