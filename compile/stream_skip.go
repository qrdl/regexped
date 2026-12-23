package compile

import (
	"regexp/syntax"
	"slices"
)

// The IDLE SKIP of a streaming find (the prototype's self-loop skip, A3/D19):
// while no attempt is alive the walk is in an IDLE state — a start state of
// the automaton, one per kind of the byte before (word, newline, other, the
// stream's start). A byte that takes EVERY idle state to the idle state of
// its own kind, with no action, changes nothing but the position, so a run of
// such bytes is crossed 16 at a time: a SIMD set test finds the first byte
// that can leave idleness (the EXIT set) and the walk resumes there in the
// idle state of the byte before it. Where it narrows things, a second probe
// (the PAIR) keeps only exit bytes followed by a byte that keeps the attempt
// alive — an exit byte whose attempt dies at the next byte with no effect is
// crossed too. Exact by construction: both sets are read from the
// transition table. The last bytes of a chunk, fewer than a probe, take one
// masked probe over 16 bytes ending at the chunk's end (the exit set alone),
// when I holds 16 bytes.
//
// The marked walk (notes) takes it too, but only at the frontier, where
// every byte crossed is read for the first time: it clears their records
// itself (markedSkip, stream_find_emit.go).

// maxSkipExitBytes: past this many exit bytes the skip stops too often to pay.
const maxSkipExitBytes = 128

// prefixScanMin: the prefix scan runs from this many bytes pushed past the
// read position; below it the exit-set skip is cheaper (measured, the
// stream drive against the whole-input find, phase5-url-find at 64 B chunks
// +464% exit set, +744% prefix scan; at 4 KB +115% and +12%; the two cross
// near 256 B).
const prefixScanMin = 256

// openIdle opens what a skip runs in: `if state < nIdle`, or a plain block
// where the caller has tested it (idleKnown).
func (x *sfNext) openIdle() {
	w := x.w
	if x.idleKnown {
		w.block()
		return
	}
	w.get(x.kSt)
	w.i32(x.f.stateOf(x.f.nIdle))
	w.op(0x49) // lt_u
	w.ifThen()
}

// skipIfIdle emits skip behind ONE `state < nIdle` test, with then — the
// caller's end-of-input test after the skip — inside it: a byte in a state
// that is not idle runs neither (secrets-jwt with a secret −6.7%).
func (x *sfNext) skipIfIdle(skip, then func()) {
	w := x.w
	w.get(x.kSt)
	w.i32(x.f.stateOf(x.f.nIdle))
	w.op(0x49) // lt_u
	w.ifThen()
	x.idleKnown = true
	skip()
	x.idleKnown = false
	then()
	w.end()
}

// prefixOrExitSkip: the prefix scan over at least prefixScanMin bytes, the
// exit-set skip over fewer.
func (x *sfNext) prefixOrExitSkip(sk skipLocals) {
	w := x.w
	if x.f.lead > 0 {
		// An inner literal: the scan over any number of bytes (TODO 143,
		// measured: the exit-set skip below 256 B saved less than it cost).
		x.prefixSkip(sk)
		return
	}
	w.get(x.kPE)
	w.get(x.kP)
	w.op(0x6B)
	w.i32(prefixScanMin)
	w.op(0x4F) // ge_u
	w.ifThen()
	x.prefixSkip(sk)
	w.els() // else
	x.idleSkip(sk)
	w.end()
}

// planIdleSkip numbers the states (perm), and decides whether the skip is
// emitted and with which sets.
func (f *streamFindEmit) planIdleSkip() {
	d := f.auto
	n := len(d.states)
	f.perm = make([]int32, n)
	for s := range f.perm {
		f.perm[s] = int32(s) //nolint:gosec // under 2^16
	}
	if f.noIdle {
		return
	}
	var idle []int32
	seen := map[int32]bool{}
	for k := 0; k < 4; k++ {
		s := d.restart[k][0][0]
		if !seen[s] {
			seen[s] = true
			idle = append(idle, s)
		}
	}
	nc := d.nclass()
	next := func(s int32, c int) (int32, int32) {
		i := int(s)*nc + int(d.classOf[c])
		return d.trans[i], d.act[i]
	}
	idleOf := func(c int) int32 { return d.restart[streamKind(c)][0][0] }
	var exit, second [256]bool
	nExit := 0
	for c := 0; c < 256; c++ {
		for _, s := range idle {
			if to, a := next(s, c); int(to) != int(idleOf(c)) || a != 0 {
				exit[c] = true
			}
		}
		if exit[c] {
			nExit++
		}
	}
	if nExit > maxSkipExitBytes {
		return
	}
	if pre := streamPrefix(d.prog); len(pre) >= 2 {
		f.prefix = pre
	} else if l := streamInnerLiteral(d.prog, d.unicode); l != nil && f.sm == nil && !d.uE {
		// A literal behind a bounded prefix (stream_innerlit.go): a
		// pattern's find only, not a set member's.
		f.prefix, f.fold, f.lead = l.lit, l.folded(), l.lead
	}
	all := false                    // an exit byte that acts by itself: no pair
	follow := map[byte]*[256]bool{} // an exit byte's own second bytes
	for c1 := 0; c1 < 256 && !all; c1++ {
		if !exit[c1] {
			continue
		}
		own := new([256]bool)
		follow[byte(c1)] = own
		for _, s := range idle {
			s1, ai := next(s, c1)
			a := d.actions[ai]
			if int(s1) == d.final || d.dead[s1] || a.rec != sfNoRec || a.final {
				all = true
				break
			}
			for c2 := 0; c2 < 256; c2++ {
				// What c1 started is over where c2 leads as from idleness: a c2
				// that starts an attempt of its own is probed in its own lane.
				to, a2 := next(s1, c2)
				if to0, a0 := next(idleOf(c1), c2); to != to0 || a2 != a0 {
					second[c2], own[c2] = true, true
				}
			}
		}
	}
	nSecond := 256
	if !all {
		nSecond = 0
		for _, in := range second {
			if in {
				nSecond++
			}
		}
	}
	f.nIdle = int32(len(idle)) //nolint:gosec // ≤ 4
	f.exit = setBytes(&exit)
	if nSecond <= maxSkipExitBytes {
		f.pair = true
		f.second = setBytes(&second)
		if !lazyPair(f.exit) {
			f.fused = fusedPair(f.exit, f.second, follow)
		}
	}
	// A probe that stops at nearly every byte costs more than the walk it
	// replaces: the skip is emitted only where its set — or the pair's
	// second set — is sparse in text, by the rarity model the find's
	// Shufti gate uses (url-find's letters: the drive +2,369% → +3,525%
	// over the whole-input find with the skip, at 64 KB chunks).
	// prefer-no-match says text rarely holds what starts a match — not that it
	// holds few characters above ASCII, whose bytes are most of an exit set
	// over letters in Unicode mode.
	f.noMatch = f.noMatch && !(d.unicode && len(f.exit) > 0 && f.exit[len(f.exit)-1] >= 0x80)
	f.skip = f.prefix != nil || f.noMatch || shuftiBeatsScalar(f.exit) || f.pair && shuftiBeatsScalar(f.second)
	// Idle states first: the walk tests `state < nIdle`.
	k := int32(len(idle)) //nolint:gosec // ≤ 4
	isIdle := map[int32]int32{}
	for i, s := range idle {
		isIdle[s] = int32(i) //nolint:gosec // ≤ 4
	}
	for s := int32(0); s < int32(n); s++ { //nolint:gosec // under 2^16
		if i, ok := isIdle[s]; ok {
			f.perm[s] = i
		} else {
			f.perm[s] = k
			k++
		}
	}
}

func setBytes(in *[256]bool) []byte {
	var out []byte
	for c, ok := range in {
		if ok {
			out = append(out, byte(c))
		}
	}
	return out
}

// skipLocals are the skip's locals in next: the position before it, the
// mask, and the two v128 chunks.
type skipLocals struct {
	from, mask uint32
	zero       uint32 // never written: a base of 0 (utf8Run); only with such a loop
	v0, v1     byte
	// The prefix scan's length and position, relative to I (prefix only).
	ln, as uint32
	// guard: an inner literal's scan runs only from here (an address): a
	// hit resumes the walk up to lead bytes BEFORE it, and the walk may be
	// idle again before it passes the hit.
	guard uint32
}

// streamPrefix is the literal every match begins with, as bytes (the
// program's runes are bytes in both modes), up to the 16 one SIMD probe
// checks: the program's first instructions, captures and no-ops skipped, while
// each consumes one byte with no case folding.
func streamPrefix(p *syntax.Prog) []byte {
	var out []byte
	pc := uint32(p.Start) //nolint:gosec // a pc
	for len(out) < 16 {
		in := &p.Inst[pc]
		switch {
		case in.Op == syntax.InstNop || in.Op == syntax.InstCapture:
		case syntax.Flags(in.Arg)&syntax.FoldCase != 0 && (in.Op == syntax.InstRune1 || in.Op == syntax.InstRune):
			return out
		case in.Op == syntax.InstRune1 && in.Rune[0] <= 0xFF,
			in.Op == syntax.InstRune && len(in.Rune) == 2 && in.Rune[0] == in.Rune[1] && in.Rune[0] <= 0xFF:
			out = append(out, byte(in.Rune[0]))
		default:
			return out
		}
		pc = in.Out
	}
	return out
}

// prefixSkip is the idle skip of a pattern with a prefix literal (D19 (b)):
// at an idle state, on to the next position the literal begins at with all
// of it pushed — emitPrefixScan over I — or, with none, to len − 1 bytes
// before the end of what was pushed (a literal there may straddle the next
// chunk), the state then the idle state of the byte before. An inner literal
// (lead > 0): on to lead bytes before the hit, or lead + len − 1 bytes before
// the end, never back; no scan again until the walk passes the hit (guard).
func (x *sfNext) prefixSkip(sk skipLocals) {
	f, w := x.f, x.w
	// Idle (a prefix: the caller has checked that prefixScanMin bytes are
	// pushed).
	x.openIdle()
	var guarded int
	if f.lead > 0 {
		guarded = w.block()
		w.get(x.kP)
		w.get(sk.guard)
		w.op(0x49) // lt_u: a hit not yet passed
		w.brIf(guarded)
	}
	{
		w.get(x.kP)
		w.set(sk.from)
		w.get(x.kPE)
		w.get(x.kI)
		w.op(0x6B)
		w.set(sk.ln)
		w.get(x.kP)
		w.get(x.kI)
		w.op(0x6B)
		w.set(sk.as)
		w.block() // done
		w.block() // $nm
		w.loop()
		// The scan's own blocks are counted by EngineDepth (2: the loop and
		// $nm), so wbuf's depth bookkeeping sees none of them.
		pp := prefixScanParams{
			Prefix:      f.prefix,
			UTF8Text:    f.auto.unicode,
			EngineDepth: 2,
			Locals: prefixScanLocals{
				Ptr: byte(x.kI), Len: byte(sk.ln), AttemptStart: byte(sk.as), //nolint:gosec // < 128
				SimdMask: byte(sk.mask), Chunk: sk.v0, //nolint:gosec // < 128
			},
			OnMatch: func(b []byte) []byte {
				if f.lead > 0 {
					// guard = I + as + 1; as −= lead; p = I + as when that
					// is further (signed: I may hold fewer than lead bytes
					// before the hit); leave both blocks.
					b = append(b, 0x20, byte(x.kI), 0x20, byte(sk.as), 0x6A, 0x41, 0x01, 0x6A, 0x21, byte(sk.guard)) //nolint:gosec // < 128
					b = append(b, 0x20, byte(sk.as))                                                                 //nolint:gosec // < 128
					b = i32c(b, f.lead)
					b = append(b, 0x6B, 0x22, byte(sk.as))                                                       //nolint:gosec // < 128
					b = append(b, 0x20, byte(x.kP), 0x20, byte(x.kI), 0x6B, 0x4A)                                //nolint:gosec // gt_s
					b = append(b, 0x04, 0x40, 0x20, byte(x.kI), 0x20, byte(sk.as), 0x6A, 0x21, byte(x.kP), 0x0B) //nolint:gosec // < 128
					return append(b, 0x0C, 0x02)
				}
				// p = I + as; leave both blocks.
				b = append(b, 0x20, byte(x.kI), 0x20, byte(sk.as), 0x6A, 0x21, byte(x.kP)) //nolint:gosec // < 128
				return append(b, 0x0C, 0x02)
			},
		}
		if f.fold != nil {
			// A folded letter: the case-insensitive scan.
			pp.Prefix, pp.FoldPrefix, pp.FoldLetter = nil, f.prefix, f.fold
		}
		w.b, _ = emitPrefixScan(w.b, pp)
		w.end() // loop
		w.end() // nm
		// No literal begins with all of it pushed: on to len − 1 bytes before
		// the end, if that is further.
		// Relative to I, signed: I may hold fewer than len − 1 bytes.
		if f.lead > 0 {
			// The rest is walked: no scan again in what was pushed.
			w.get(x.kPE)
			w.set(sk.guard)
		}
		w.get(sk.ln)
		w.i32(int32(len(f.prefix)-1) + f.lead) //nolint:gosec // ≤ 15 + a bounded lead
		w.op(0x6B)
		w.tee(sk.as)
		w.get(x.kP)
		w.get(x.kI)
		w.op(0x6B)
		w.get(sk.as)
		w.get(x.kP)
		w.get(x.kI)
		w.op(0x6B)
		w.op(0x4A) // gt_s
		w.op(0x1B) // select
		w.get(x.kI)
		w.op(0x6A)
		w.set(x.kP)
		w.end() // done
		x.idleAfterSkip(sk)
	}
	if f.lead > 0 {
		w.end() // guarded
	}
	w.end()
}

// idleAfterSkip: moved, the idle state of the byte before.
func (x *sfNext) idleAfterSkip(sk skipLocals) {
	f, w := x.f, x.w
	if f.nIdle == 1 && f.idleNextOff == 0 {
		return // one idle state
	}
	w.get(x.kP)
	w.get(sk.from)
	w.op(0x47) // ne
	w.ifThen()
	if f.idleNextOff != 0 {
		// Several groups of idle states: the state's own idle successor for
		// the kind of the byte before (kindOff: byte → kind). A product's
		// only: its states are numbers (rowR 0).
		w.get(x.kSt)
		w.i32(2)
		w.op(0x74)
		w.get(x.kP)
		w.i32(1)
		w.op(0x6B)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(x.memIdx, f.kindOff)
		w.op(0x6A)
		w.i32(1)
		w.op(0x74)
		w.tLoad16(x.memIdx, f.idleNextOff)
		w.set(x.kSt)
		w.end()
		return
	}
	w.get(x.kP)
	w.i32(1)
	w.op(0x6B)
	w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	w.i32(1)
	w.op(0x74)
	w.tLoad16(x.memIdx, f.idleOff)
	x.rowScale()
	w.set(x.kSt)
	w.end()
}

// idleSkip crosses the idle run from the read position: at an idle state,
// on to the first byte the probe keeps (or the chunk's end), the state then
// the idle state of the byte before.
func (x *sfNext) idleSkip(sk skipLocals) {
	f, w := x.f, x.w
	need := int32(16)
	if f.pair {
		need = 17
	}
	x.openIdle()
	{
		x.probeRun(sk, need, f.exit, func() {
			if f.fused != nil {
				w.b = f.fused.emit(w.b, x.kP, byte(sk.v0), byte(sk.v1)) //nolint:gosec // < 128
				return
			}
			w.b = emitShuftiMask(w.b, f.exit, sk.v0, false)
			if f.pair && f.lazyIdle() {
				emitLazyPair(w, x.kP, sk, f.second)
			} else if f.pair {
				w.get(x.kP)
				w.op(0xFD, 0x00, 0x00, 0x01) // v128.load offset 1
				w.op(0x21, sk.v1)
				w.b = emitShuftiMask(w.b, f.second, sk.v1, false)
				w.op(0x71)
			}
		})
		x.idleAfterSkip(sk)
	}
	w.end()
}

// probeRun moves the read position on to the first byte a probe keeps, or to
// the end of what may be read; sk.from is the position it began at. mask
// leaves the probe's mask of the 16 bytes loaded into sk.v0 from the read
// position (need: the bytes it reads, 16 or 17). Fewer than need left: one
// masked probe over the 16 bytes ending at the end, for the exit set alone,
// when I holds them.
func (x *sfNext) probeRun(sk skipLocals, need int32, exit []byte, mask func()) {
	w := x.w
	w.get(x.kP)
	w.set(sk.from)
	found := w.block()
	tail := w.block()
	w.get(x.kP)
	w.i32(need)
	w.op(0x6A)
	w.get(x.kPE)
	w.op(0x4B) // gt_u: fewer than a probe left
	w.brIf(tail)
	l := w.loop()
	w.get(x.kP)
	w.op(0xFD, 0x00, 0x00, 0x00) // v128.load
	w.op(0x21, sk.v0)
	mask()
	w.tee(sk.mask)
	w.ifThen()
	w.get(x.kP)
	w.get(sk.mask)
	w.op(0x68, 0x6A) // ctz; add
	w.set(x.kP)
	w.br(found)
	w.end()
	w.get(x.kP)
	w.i32(16)
	w.op(0x6A)
	w.tee(x.kP)
	w.i32(need)
	w.op(0x6A)
	w.get(x.kPE)
	w.op(0x4D) // le_u: another probe's bytes left
	w.brIf(l)
	w.end() // loop
	w.end() // tail
	// Fewer than a probe left: one masked probe over the 16 bytes ending
	// at the chunk's end (the exit set alone); what lies before the chunk is
	// read and not looked at.
	w.get(x.kPE)
	w.i32(16)
	w.op(0x4F) // ge_u: there are 16 bytes to load
	w.get(x.kP)
	w.get(x.kPE)
	w.op(0x49) // lt_u
	w.op(0x71)
	w.ifThen()
	w.b = emitMaskedTailProbe(w.b, exit, x.kP, x.kPE, uint32(sk.v0), sk.mask)
	w.end()
	w.end() // found
}

// emitMaskedTailProbe moves p to the first byte of exit at or past it, or to
// end, with one probe over the 16 bytes ending at end, the lanes below p cut
// from its mask: p < end, fewer than 16 bytes from p to end, and the 16 bytes
// before end readable (the caller tests all three). v is a v128 scratch, mask
// an i32 one.
func emitMaskedTailProbe(b []byte, exit []byte, p, end, v, mask uint32) []byte {
	base := func(b []byte) []byte { return append(i32c(lget(b, end), 16), 0x6B) }
	b = emitTailProbeMask(b, base,
		func(b []byte) []byte { return emitShuftiMask(b, exit, byte(v), false) }, //nolint:gosec // < 128
		func(b []byte) []byte { return append(base(lget(b, p)), 0x6B) }, v)
	b = append(ltee(b, mask), 0x04, 0x40)
	b = lset(append(lget(base(b), mask), 0x68, 0x6A), p) // the first one left: end − 16 + ctz
	b = append(b, 0x05)                                  // else: every byte left crossed
	b = lset(lget(b, end), p)
	return append(b, 0x0B)
}

// emitTailProbeMask is the masked last-bytes probe every skip shares (the
// streams' emitMaskedTailProbe, the whole-input dominant skip's bounds exit):
// v = the 16 bytes at addr, then mask(v) & −1 << shift on the stack — the
// lanes from the first byte still to be probed on. addr pushes the address of
// the 16 bytes ending at the input's end, mask pushes the i32 lane mask of the
// bytes that stop the skip, shift pushes the first byte's lane, 0-15.
func emitTailProbeMask(b []byte, addr, mask, shift func([]byte) []byte, v uint32) []byte {
	b = lset(append(addr(b), 0xFD, 0x00, 0x00, 0x00), v) // v128.load
	b = mask(b)
	b = shift(i32c(b, -1))
	return append(b, 0x74, 0x71) // shl, and
}

// hasTopByte reports whether set holds one of the commonest bytes in text
// (byteRank ≥ 240: `etaoinshrdlu` and the space).
func hasTopByte(set []byte) bool {
	for _, b := range set {
		if byteRank[b] >= 240 {
			return true
		}
	}
	return false
}

// pairTables probe two neighbouring bytes at once: a lane's bit k is set when
// its byte is one of group k's exit bytes and the next byte one of the bytes
// that keep what THOSE start — `us`, `st`, `to` and `ER`, where the two sets
// apart also stop at every `te` and `so`. Nibble tables, so a group stands for
// the product of its nibbles: a stop too many costs a step of the walk.
type pairTables struct{ lo0, hi0, lo1, hi1 [16]byte }

// fusedPair is the pair tables of exit's bytes by their own second bytes
// (follow), or nil: over 8 different sets of them, or not worth it — the two
// sets probed apart stop hardly more often (by byteFreq).
func fusedPair(exit, second []byte, follow map[byte]*[256]bool) *pairTables {
	freq := func(set []byte) (n int) {
		for _, b := range set {
			n += int(byteFreq[b]) + 1
		}
		return n
	}
	var groups []*[256]bool
	t := &pairTables{}
	own := 0
	for _, c := range exit {
		k := slices.IndexFunc(groups, func(g *[256]bool) bool { return *g == *follow[c] })
		if k < 0 {
			k = len(groups)
			groups = append(groups, follow[c])
		}
		if k == 8 {
			return nil
		}
		t.lo0[c&15] |= 1 << k
		t.hi0[c>>4] |= 1 << k
		next := setBytes(follow[c])
		for _, d := range next {
			t.lo1[d&15] |= 1 << k
			t.hi1[d>>4] |= 1 << k
		}
		own += freq([]byte{c}) * freq(next)
	}
	if 10*own > 7*freq(exit)*freq(second) {
		return nil
	}
	return t
}

// emit pushes the mask of the 16 positions from local p where a pair begins;
// v0 holds the bytes there, v1 is a scratch.
func (t *pairTables) emit(b []byte, p uint32, v0, v1 byte) []byte {
	con := func(c [16]byte) { b = append(append(b, 0xFD, 0x0C), c[:]...) } // v128.const
	var low [16]byte
	for i := range low {
		low[i] = 0x0F
	}
	probe := func(v byte, lo, hi [16]byte) {
		con(lo)
		b = append(b, 0x20, v)
		con(low)
		b = append(b, 0xFD, 0x4E, 0xFD, 0x0E) // v128.and; i8x16.swizzle
		con(hi)
		b = append(b, 0x20, v, 0x41, 0x04, 0xFD, 0x6D, 0xFD, 0x0E) // i32.const 4; i8x16.shr_u; swizzle
		b = append(b, 0xFD, 0x4E)
	}
	probe(v0, t.lo0, t.hi0)
	b = append(lget(b, p), 0xFD, 0x00, 0x00, 0x01, 0x21, v1) // v128.load offset 1
	probe(v1, t.lo1, t.hi1)
	b = append(b, 0xFD, 0x4E)
	con([16]byte{})
	return append(b, 0xFD, 0x24, 0xFD, 0x64) // i8x16.ne; i8x16.bitmask
}

// lazyPairMaxFreq: an idle skip's pair probe is lazy while the exit set's
// bytes are together under this share of text, per mille (byteFreq).
const lazyPairMaxFreq = 100

// lazyPair reports whether an idle skip probes the PAIR set only when the
// exit probe has a hit: so while the exit set's bytes are together under
// lazyPairMaxFreq per mille of text. Above it the exit probe hits in nearly
// every block and the branch costs more than the pair probe it saves
// (measured at 4 KB chunks: lazy everywhere comments −38%, sql-inject −20% to
// −27%, but secrets-combined — exit `Aeg`, 150 — +6% to +7% and shufti-hex
// +5%; lazy for `Ags`, 86, secrets-combined-range −8% and the secrets-10
// set's streams −3% to −4%, no row worse). The rule was "no top byte"
// (byteRank ≥ 240) before, which could not tell `s` from `e`.
func lazyPair(exit []byte) bool {
	sum := 0
	for _, b := range exit {
		sum += int(byteFreq[b])
	}
	return sum < lazyPairMaxFreq
}

// lazyIdle: the idle skip probes the pair's second byte on an exit hit alone
// — where the exit bytes are rare in text, or said to be (prefer-no-match).
func (f *streamFindEmit) lazyIdle() bool { return f.noMatch || lazyPair(f.exit) }

// emitLazyPair follows the exit probe's mask on the stack: when it has a
// hit, ANDs it with the pair probe one byte on (the second set); the mask
// is left on the stack. Uses sk.mask and sk.v1.
func emitLazyPair(w *wbuf, at uint32, sk skipLocals, second []byte) {
	w.tee(sk.mask)
	w.ifThen()
	w.get(sk.mask)
	w.get(at)
	w.op(0xFD, 0x00, 0x00, 0x01) // v128.load offset 1
	w.op(0x21, sk.v1)
	w.b = emitShuftiMask(w.b, second, sk.v1, false)
	w.op(0x71) // and
	w.set(sk.mask)
	w.end()
	w.get(sk.mask)
}

// productPairSet is a set product's PAIR set — the bytes that, one after an
// exit byte, keep what the exit byte started — or nil when it is not
// planned. walk(c1, second) adds those for exit byte c1 and answers false
// where c1's step reports or ends the product (no pair then). An exit byte
// is in the set too. Planned only when the exit set holds a top byte or the
// pair set holds none: otherwise the pair costs more than it saves (ac-20
// +11% with a pair everywhere). Whether a planned pair is probed lazily is
// lazyPair's rule, as for a pattern's stream.
func productPairSet(exit *[256]bool, ex []byte, walk func(c1 int, second *[256]bool) bool) []byte {
	var second [256]bool
	for c1 := 0; c1 < 256; c1++ {
		if !exit[c1] {
			continue
		}
		second[c1] = true
		if !walk(c1, &second) {
			return nil
		}
	}
	k := 0
	for _, in := range second {
		if in {
			k++
		}
	}
	sec := setBytes(&second)
	if k > maxSkipExitBytes || !hasTopByte(ex) && hasTopByte(sec) {
		return nil
	}
	return sec
}

// rowScale turns the state number on the stack into the walk's terms (a row
// offset; streamFindEmit.rowR): the skips' tables hold state numbers.
func (x *sfNext) rowScale() {
	if x.f.rowR > 0 {
		x.w.i32(x.f.rowR)
		x.w.op(0x6C) // i32.mul
	}
}
