package compile

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// The LOOP SKIP of a streaming find: the idle skip's method (stream_skip.go)
// for states an attempt is alive in. `(?m)^[^\n]* ERROR [^\n]*` is never
// idle inside a line — its attempt started at the line's first byte — so the
// idle skip serves it nothing and the walk paid a table step for every byte
// (29.5 fuel a byte, 14.6× the whole-input find).
//
// A state has a loop skip when there is a set of bytes L and a table T, byte
// → state, such that from the state, and from every state T names, a byte b
// of L leads to T[b] by a step of one kind:
//
//   - QUIET: the step has no action. A run of L bytes changes nothing but
//     the position and the state, which after the run is T of its last byte.
//   - RECORD: the step's action records a match that ends at the byte (the
//     `[^\n]*` after a match was first seen: every byte moves the end) and
//     does nothing else. Each record overwrites the one before it whole, so
//     a run is crossed up to its LAST byte, which the walk then reads: the
//     state before it is T of the byte before it (or the state the run
//     began in), and its own action leaves what the whole run would have.
//
// Both are read from the transition table, so they are exact by
// construction, and newStreamFindEmit checks every planned skip against the
// emitted table again (checkLoopSkips). No grouping of equivalent states is
// involved: the automaton is not minimized — a state carries the kind of
// the byte before it even where nothing reads it — but states that differ
// only so name each other in T and end up with the same (L, T).
//
// The run is found as the idle run is: a SIMD probe for the EXIT set, the
// bytes outside L, 16 bytes at a time. A quiet skip may take a PAIR: an exit
// byte whose step is quiet too, and after which every byte outside the
// second set leads back to T of that byte, is crossed with the byte after it
// (the space of ` ERROR ` not followed by `E`). The exit bytes with no such
// second set are HARD: the probe stops at them whatever follows.
//
// A skip is ENTERED from the step that arrives in a state with one: the
// step's action carries it (sfCode.skip), and the plain walk crosses the run
// right after the byte. So a byte that enters no loop pays nothing — a test
// of the state on every byte cost url-find +14% on text with no URL in it —
// and a stream resumed inside a loop walks one byte before it skips again.
//
// In Unicode mode a skip may cross WHOLE CHARACTERS (loopSkip.utf8): the
// ASCII bytes of the loop lead where T says, and every valid character of two
// to four bytes leads, from every state of the run, to one state U — by quiet
// steps, or in a RECORD skip by quiet steps and records, one at least. Without
// it a skip stops at every byte above 0x7F, whose steps lead through the
// states inside a character: `[^\n]*` over Cyrillic text 41 fuel a byte.
//
// The plain walk only: the marked walk (notes) clears a record per byte read.
//
// A set's lockstep PRODUCT takes the same skips (stream_set_find.go): the
// planner reads an automaton through a loopView, and a product's table gives
// it QUIET steps only — a product keeps no match end, so a member's record is
// no work of the product's. Three whole-line patterns in one product, a log:
// 23.9 → 4.7 fuel a byte.

// maxLoopSkips: the skips one find stream emits, each a probe loop of its
// own and a 512-byte table: about 850 bytes of module a skip. A row pattern
// has a skip per column, and at 8 one of nine or more columns walked the
// rest byte by byte: a CSV row of 16 columns 22.3 → 11.6 fuel a byte at 32,
// of 24 columns 24.6 → 11.1 (16: 12.8 and 18.2), no measured cell dearer;
// the 24-column module 9,401 → 23,800 bytes.
const maxLoopSkips = 32

// minLongRun: in a groups pass for long runs, a whole-character skip is tried
// only where at least this much of the match is left.
const minLongRun = 16

// loopPlanBudget bounds the planning, in table reads; past it the states not
// looked at yet get no skip.
const loopPlanBudget = 1 << 27

// The kind of a step.
const (
	stepOther = iota
	stepQuiet
	stepRecord
	// stepNever is a step no text takes: in the groups pass (whole_groups.go),
	// which walks a match already found, a step no match can end after. Only
	// a pass for long runs (streamFindEmit.longRuns) tells it from stepOther.
	stepNever
)

// loopSkip is one loop skip: the states that take it share its bytes and its
// table.
type loopSkip struct {
	record bool
	loop   [256]bool
	after  [256]int32 // T, in the automaton's numbering; loop bytes only
	exit   []byte
	// The pair (quiet only; second nil: none): the exit bytes crossed when
	// the next byte is outside second, and the others.
	soft, hard, second []byte
	// utf8: whole characters above ASCII are crossed too; after is U at every
	// byte ≥ 0x80 that is an exit byte, and ascii is the exit bytes below it.
	utf8   bool
	ascii  []byte
	states []int32 // the automaton's numbering, ascending
	freq   int     // the exit set's share of text, per mille
	tabOff int32
}

func (l *loopSkip) pair() bool { return l.second != nil }

// constAfter is the one state every run of l ends in, when there is one.
func (l *loopSkip) constAfter() (int32, bool) {
	to := int32(-1)
	for c := 0; c < 256; c++ {
		if !l.loop[c] && !(l.utf8 && c >= 0x80) {
			continue
		}
		if to >= 0 && l.after[c] != to {
			return 0, false
		}
		to = l.after[c]
	}
	return to, to >= 0
}

// stepKind is the kind of state s's step on class cl, and where it leads.
func (f *streamFindEmit) stepKind(s int32, cl int) (int32, int) {
	d := f.auto
	i := int(s)*d.nclass() + cl
	to := d.trans[i]
	a := d.actions[d.act[i]]
	if f.longRuns && a.final {
		return to, stepNever
	}
	if int(to) == d.final || d.dead[to] || a.final || len(a.copies) > 0 || a.fresh >= 0 {
		return to, stepOther
	}
	switch {
	case a.rec == sfNoRec:
		return to, stepQuiet
	case a.rec >= 0 && !a.recEmpty:
		return to, stepRecord
	}
	return to, stepOther
}

// loopOf is a loop of steps of kind through state s: the classes in it, and
// the state each leads to. Every state it names agrees with s on every class
// in it; where one does not — on class c2, reached by class cl — one of the
// two classes has to leave (a CONFLICT). `[^\n]* ERROR` from "in a line": the
// state after a space differs on `E` alone, so `E` leaves and the space
// stays; the state after a newline differs on everything, so the newline
// leaves. Which class leaves is the mode's rule (loopDropLight in byte mode,
// loopDropRarer in Unicode mode). found is false when s is not in its own
// loop (it only leads into one: the states there have the skip), and ok when
// the planning budget ran out.
func (v *loopView) loopOf(s int32, kind int, classFreq []int, work *int) (in []bool, to []int32, found, ok bool) {
	nc := v.nc
	in, to = make([]bool, nc), make([]int32, nc)
	for cl := 0; cl < nc; cl++ {
		t, k := v.stepKind(s, cl)
		in[cl], to[cl] = k == kind, t
	}
	if v.unicode {
		ok = v.loopDropRarer(kind, in, to, classFreq, work)
	} else {
		ok = v.loopDropLight(kind, in, to, classFreq, work)
	}
	if !ok {
		return nil, nil, false, false
	}
	for cl := 0; cl < nc; cl++ {
		if in[cl] && to[cl] == s {
			return in, to, true, true
		}
	}
	return nil, nil, false, true
}

// never reports whether no text holds a byte of class cl anywhere in a run
// over whole characters: from s, from u, and from every state the loop's
// classes lead to.
func (v *loopView) never(s, u int32, in []bool, to []int32, cl int) bool {
	is := func(s int32) bool { _, k := v.stepKind(s, cl); return k == stepNever }
	if !is(s) || !is(u) {
		return false
	}
	for c, y := range in {
		if y && !is(to[c]) {
			return false
		}
	}
	return true
}

// utf8Seqs is the valid UTF-8 characters of two to four bytes, as ranges of
// their bytes.
var utf8Seqs = [][][2]int{
	{{0xC2, 0xDF}, {0x80, 0xBF}},
	{{0xE0, 0xE0}, {0xA0, 0xBF}, {0x80, 0xBF}},
	{{0xE1, 0xEC}, {0x80, 0xBF}, {0x80, 0xBF}},
	{{0xED, 0xED}, {0x80, 0x9F}, {0x80, 0xBF}},
	{{0xEE, 0xEF}, {0x80, 0xBF}, {0x80, 0xBF}},
	{{0xF0, 0xF0}, {0x90, 0xBF}, {0x80, 0xBF}, {0x80, 0xBF}},
	{{0xF1, 0xF3}, {0x80, 0xBF}, {0x80, 0xBF}, {0x80, 0xBF}},
	{{0xF4, 0xF4}, {0x80, 0x8F}, {0x80, 0xBF}, {0x80, 0xBF}},
}

// utf8To is the one state every valid character of several bytes leads to
// from s, by steps a loop of kind may take (see the top); ok is false when
// they lead to more than one, or do anything else. step is a step's state and
// kind.
func utf8To(s int32, kind int, step func(s int32, c int) (int32, int), work *int) (to int32, ok bool) {
	type at struct {
		s   int32
		rec bool
	}
	to = -1
	for _, seq := range utf8Seqs {
		cur := []at{{s: s}}
		for _, rg := range seq {
			var next []at
			for _, q := range cur {
				for c := rg[0]; c <= rg[1]; c++ {
					*work++
					t, k := step(q.s, c)
					if k == stepNever {
						continue
					}
					if k != stepQuiet && (kind != stepRecord || k != stepRecord) {
						return 0, false
					}
					if n := (at{t, q.rec || k == stepRecord}); !slices.Contains(next, n) {
						next = append(next, n)
					}
				}
			}
			cur = next // none left: no text holds such a character here
		}
		for _, q := range cur {
			if to < 0 {
				to = q.s
			}
			if q.s != to || kind == stepRecord && !q.rec {
				return 0, false
			}
		}
	}
	return to, to >= 0
}

// loopUTF8 is loopOf for whole characters: the loop's ASCII classes, T over
// them, and U. found is false when s has no such loop.
func (v *loopView) loopUTF8(s int32, kind int, classFreq []int, work *int) (in []bool, to []int32, u int32, found, ok bool) {
	step := func(s int32, c int) (int32, int) { return v.stepKind(s, int(v.classOf[c])) }
	u, yes := utf8To(s, kind, step, work)
	if !yes {
		return nil, nil, 0, false, true
	}
	if u2, y := utf8To(u, kind, step, work); !y || u2 != u {
		return nil, nil, 0, false, true
	}
	in, to = make([]bool, v.nc), make([]int32, v.nc)
	for cl := range v.nc {
		t, k := v.stepKind(s, cl)
		in[cl], to[cl] = k == kind, t
	}
	for c := 0x80; c < 256; c++ {
		in[v.classOf[c]] = false
	}
	// A class leaves where U disagrees with s on it, or where a character of
	// several bytes after it leads elsewhere than to U.
	for cl := range v.nc {
		if !in[cl] {
			continue
		}
		if t, k := v.stepKind(u, cl); k != kind || t != to[cl] {
			in[cl] = false
			continue
		}
		if t, y := utf8To(to[cl], kind, step, work); !y || t != u {
			in[cl] = false
		}
	}
	if *work > loopPlanBudget || !v.loopDropRarer(kind, in, to, classFreq, work) {
		return nil, nil, 0, false, false
	}
	found = s == u
	for cl := range v.nc {
		found = found || in[cl] && to[cl] == s
	}
	return in, to, u, found, true
}

// loopDropRarer settles the conflicts one at a time, as they are found: of
// the two classes the one whose bytes are rarer in text leaves (classFreq),
// so the loop keeps the common bytes and stops at the rare ones. Unicode
// mode's rule: the weights are a table of English text, where a byte of a
// multi-byte character weighs nothing, and loopDropLight drops those first —
// `(?m)^[ -~]*провал` over Cyrillic text 2.8 → 22.7 fuel a byte with it. It
// is false when the planning budget ran out.
func (v *loopView) loopDropRarer(kind int, in []bool, to []int32, classFreq []int, work *int) bool {
	nc := len(in)
	for changed := true; changed; {
		changed = false
		for cl := 0; cl < nc; cl++ {
			for c2 := 0; c2 < nc && in[cl]; c2++ {
				if !in[c2] {
					continue
				}
				if *work++; *work > loopPlanBudget {
					return false
				}
				if t2, k := v.stepKind(to[cl], c2); k != kind || t2 != to[c2] {
					if classFreq[cl] <= classFreq[c2] {
						in[cl] = false
					} else {
						in[c2] = false
					}
					changed = true
				}
			}
		}
	}
	return true
}

// loopDropLight settles the conflicts together. They are fixed pairs — the
// states the classes lead to do not change as classes leave — so the classes
// that leave are a set that holds one class of every pair, and a light one
// (in text) is looked for: the class whose conflicts weigh most against its
// own weight leaves first, until no pair is left. A class in conflict with
// itself leaves at once. Byte mode's rule: one conflict at a time
// (loopDropRarer) drops the wrong class where the byte that ends a loop is
// commoner than a class inside it — `[^ ]+;` lost every class but the
// letters' and got no skip (CSV 29.2 → 5.5 fuel a byte; nine space-separated
// fields a line, a log 26.2 → 8.8). Over 1,917 measured cells 130 cheaper, 24
// dearer (the worst +16%: `0` and `4` weigh the same in the table, and the
// log held more of the one kept as an exit), 7.9% less fuel in total. It is
// false when the planning budget ran out.
func (v *loopView) loopDropLight(kind int, in []bool, to []int32, classFreq []int, work *int) bool {
	nc := len(in)
	var conf [][2]int
	for cl := 0; cl < nc; cl++ {
		for c2 := 0; c2 < nc && in[cl]; c2++ {
			if !in[c2] {
				continue
			}
			if *work++; *work > loopPlanBudget {
				return false
			}
			if t2, k := v.stepKind(to[cl], c2); k != kind || t2 != to[c2] {
				if cl == c2 {
					in[cl] = false
					break
				}
				conf = append(conf, [2]int{cl, c2})
			}
		}
	}
	// w: per class, the weight of the classes it is still in conflict with.
	w := make([]float64, nc)
	with := make([][]int, nc)
	for _, p := range conf {
		if in[p[0]] && in[p[1]] {
			w[p[0]] += float64(classFreq[p[1]])
			w[p[1]] += float64(classFreq[p[0]])
			with[p[0]] = append(with[p[0]], p[1])
			with[p[1]] = append(with[p[1]], p[0])
		}
	}
	for {
		if *work += nc; *work > loopPlanBudget {
			return false
		}
		best, bestR := -1, 0.0
		for cl := 0; cl < nc; cl++ {
			if in[cl] && w[cl] > 0 {
				if r := w[cl] / float64(classFreq[cl]); r > bestR {
					best, bestR = cl, r
				}
			}
		}
		if best < 0 {
			return true
		}
		in[best] = false
		for _, o := range with[best] {
			w[o] -= float64(classFreq[best])
		}
	}
}

// planLoopSkips gives the states that qualify their loop skips (loopAt). It
// runs after planIdleSkip.
func (f *streamFindEmit) planLoopSkips() {
	d := f.auto
	kind := f.skipKind()
	if kind == skipNone && !f.whole && 6+f.baseLocals()+5 > 128 {
		return // no room for the skip's locals
	}
	v := &loopView{n: len(d.states), nc: d.nclass(), classOf: &d.classOf, unicode: d.unicode, chars: true,
		kinds: []int{stepQuiet, stepRecord}, stepKind: f.stepKind,
		// An idle state has the idle skip.
		skip: func(s int32) bool { return d.dead[s] || kind != skipNone && f.perm[s] < f.nIdle }}
	all := v.plan()
	if len(all) == 0 {
		return
	}
	f.loops = all
	f.loopAt = make([]int32, v.n)
	for i, l := range all {
		for _, s := range l.states {
			f.loopAt[s] = int32(i + 1) //nolint:gosec // ≤ maxLoopSkips
		}
	}
}

// loopView is what the loop planner reads of an automaton: a pattern's find
// automaton, or a set's product.
type loopView struct {
	n, nc    int
	classOf  *[256]uint8
	unicode  bool
	chars    bool  // loops over whole characters are looked for (Unicode mode)
	kinds    []int // the kinds of loop looked for, in order
	stepKind func(s int32, cl int) (int32, int)
	skip     func(s int32) bool // a state that takes no loop skip
}

// plan is the automaton's loop skips, the sparsest exit sets first.
func (v *loopView) plan() []*loopSkip {
	n, nc := v.n, v.nc
	// A class's bytes, and their weight in text (a byte no text holds still
	// weighs something: of two such classes the smaller leaves a loop).
	classBytes, classFreq := make([]int, nc), make([]int, nc)
	for c := 0; c < 256; c++ {
		classBytes[v.classOf[c]]++
		classFreq[v.classOf[c]] += 256*int(byteFreq[c]) + 1
	}
	byKey := map[string]*loopSkip{}
	var all []*loopSkip
	work := 0
	for s := int32(0); s < int32(n); s++ { //nolint:gosec // under 2^16
		if v.skip(s) {
			continue
		}
		for _, k := range v.kinds {
			// Some byte takes a step of this kind, before the closure is
			// worked out.
			cnt := 0
			for cl := 0; cl < nc; cl++ {
				if _, sk := v.stepKind(s, cl); sk == k {
					cnt += classBytes[cl]
				}
			}
			if cnt == 0 {
				continue
			}
			var in []bool
			var to []int32
			u, found, ok := int32(0), false, true
			if v.unicode && v.chars {
				in, to, u, found, ok = v.loopUTF8(s, k, classFreq, &work)
			}
			chars := found
			if ok && !found {
				in, to, found, ok = v.loopOf(s, k, classFreq, &work)
			}
			if !ok {
				break
			}
			if !found {
				continue
			}
			l := &loopSkip{record: k == stepRecord, utf8: chars}
			var key strings.Builder
			fmt.Fprint(&key, k)
			if chars {
				fmt.Fprint(&key, "u", u)
			}
			for c := 0; c < 256; c++ {
				cl := int(v.classOf[c])
				if in[cl] {
					l.loop[c], l.after[c] = true, to[cl]
				} else if chars && c < 0x80 && v.never(s, u, in, to, cl) {
					// Not probed for: a run of characters stops at the match's
					// end at the latest, and before it this byte is not found.
					continue
				} else {
					l.exit = append(l.exit, byte(c))
					if c < 0x80 {
						l.ascii = append(l.ascii, byte(c))
					} else if chars {
						l.after[c] = u
					}
				}
			}
			for cl := 0; cl < nc; cl++ {
				if in[cl] {
					fmt.Fprint(&key, ",", cl, ":", to[cl])
				}
			}
			if chars {
				fmt.Fprint(&key, ",", l.ascii)
			}
			// The exit set's sparseness in text is the one test; its SIZE
			// has no limit. The idle skip's 128 bytes refused loops over
			// printable ASCII, whose 161 exit bytes text hardly holds
			// (`(?m)^[ -~]* ERROR [ -~]*` 29.5 → 3.5 fuel a byte; byte mode,
			// 36 of 1,917 measured cells cheaper without it, none dearer),
			// and every Unicode-mode `[^\n]*`, which a byte of a multi-byte
			// character leaves (129 exit bytes): there the skip stops at
			// every such character, so text of them alone costs more with
			// it (30 → 41 fuel a byte) and ASCII text far less (29 →
			// 3.5); over 630 measured cells half the fuel in total, 411
			// cheaper, 53 dearer (36 of them on all-Cyrillic text).
			// Over whole characters the ASCII exit bytes decide: the others
			// do not end the run.
			if ex := l.exit; chars && !shuftiBeatsScalar(l.ascii) || !chars && !shuftiBeatsScalar(ex) {
				continue
			}
			if have := byKey[key.String()]; have != nil {
				have.states = append(have.states, s)
			} else {
				l.states = []int32{s}
				for _, b := range l.exit {
					l.freq += int(byteFreq[b])
				}
				byKey[key.String()] = l
				all = append(all, l)
			}
			break // quiet first: a state has one skip
		}
		if work > loopPlanBudget {
			break
		}
	}
	// The sparsest exit sets first: where a skip runs longest.
	sort.SliceStable(all, func(i, j int) bool { return all[i].freq < all[j].freq })
	if len(all) > maxLoopSkips {
		all = all[:maxLoopSkips]
	}
	for _, l := range all {
		if !l.record && !l.utf8 {
			v.planLoopPair(l)
		}
	}
	return all
}

// loopStates is every state a run of l's skip can be in: the states that
// take it and the states its table names.
func (l *loopSkip) loopStates() []int32 {
	seen := map[int32]bool{}
	var out []int32
	add := func(s int32) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range l.states {
		add(s)
	}
	for c := 0; c < 256; c++ {
		if l.loop[c] || l.utf8 && c >= 0x80 {
			add(l.after[c])
		}
	}
	return out
}

// planLoopPair gives a quiet skip its pair, where it has one: the SOFT exit
// bytes are those whose step is quiet from every state of the run and after
// which at most maxSkipExitBytes bytes do anything but lead back into the
// loop as if the exit byte had not been there (to T of that byte, quietly;
// an exit byte never does); second is those bytes, over all soft bytes. No
// pair when second is not sparse in text: it would cross almost nothing.
func (v *loopView) planLoopPair(l *loopSkip) {
	ms := l.loopStates()
	var second [256]bool
	var soft, hard []byte
	for _, e := range l.exit {
		cl := int(v.classOf[e])
		var sec [256]bool
		ok, k := true, 0
		for _, m := range ms {
			s1, sk := v.stepKind(m, cl)
			if sk != stepQuiet {
				ok = false
				break
			}
			for c2 := 0; c2 < 256; c2++ {
				if sec[c2] {
					continue
				}
				if t, sk2 := v.stepKind(s1, int(v.classOf[c2])); !l.loop[c2] || sk2 != stepQuiet || t != l.after[c2] {
					sec[c2] = true
					k++
				}
			}
		}
		if !ok || k > maxSkipExitBytes {
			hard = append(hard, e)
			continue
		}
		soft = append(soft, e)
		for c2, in := range sec {
			second[c2] = second[c2] || in
		}
	}
	sec := setBytes(&second)
	if len(soft) == 0 || len(sec) > maxSkipExitBytes || !shuftiBeatsScalar(sec) {
		return
	}
	l.soft, l.hard, l.second = soft, hard, sec
}

// checkLoopSkips checks every planned skip against the EMITTED transition
// table (trans: state × class → next | code << 16), so a skip the table does
// not bear out is a build failure and never a wrong answer.
func (f *streamFindEmit) checkLoopSkips(trans []uint32) error {
	d := f.auto
	nc := d.nclass()
	at := func(s int32, c int) uint32 { return trans[int(f.perm[s])*nc+int(d.classOf[c])] }
	// A step with no effect but, perhaps, entering a loop.
	quiet := func(v uint32) bool {
		if v>>16 == 0 {
			return true // no action
		}
		c := f.codes[v>>16]
		return c.rec == sfNoRec && len(c.copies) == 0 && c.fresh < 0 && !c.final && !c.deadNext && !c.eof
	}
	record := func(v uint32) bool {
		c := f.codes[v>>16]
		return v>>16 != 0 && c.rec >= 0 && !c.recEmpty && len(c.copies) == 0 && c.fresh < 0 && !c.final && !c.deadNext && !c.eof
	}
	bad := func(l *loopSkip, what string, s int32, c int) error {
		return fmt.Errorf("internal error: %s: a streaming find's loop skip (record %v) is not borne out by its table: %s at state %d, byte %#x",
			f.export, l.record, what, s, c)
	}
	inv := make([]int32, len(f.perm)) // emitted → the automaton's numbering
	for s, e := range f.perm {
		inv[e] = int32(s) //nolint:gosec // under 2^16
	}
	for _, l := range f.loops {
		for _, s := range l.loopStates() {
			if l.utf8 {
				kind, work := stepQuiet, 0
				if l.record {
					kind = stepRecord
				}
				to, ok := utf8To(s, kind, func(s int32, c int) (int32, int) {
					v := at(s, c)
					switch {
					case quiet(v):
						return inv[v&0xFFFF], stepQuiet
					case record(v):
						return inv[v&0xFFFF], stepRecord
					case f.longRuns && f.codes[v>>16].final:
						return 0, stepNever
					}
					return 0, stepOther
				}, &work)
				if !ok || to != l.after[0x80] {
					return bad(l, "a character of several bytes", s, 0x80)
				}
			}
			for c := 0; c < 256; c++ {
				if !l.loop[c] {
					// Neither crossed nor probed for: no text holds it here.
					if v := at(s, c); !slices.Contains(l.exit, byte(c)) && !(f.longRuns && f.codes[v>>16].final) {
						return bad(l, "a byte the probe does not look for", s, c)
					}
					continue
				}
				v := at(s, c)
				switch {
				case int32(v&0xFFFF) != f.perm[l.after[c]]: //nolint:gosec // 16 bits
					return bad(l, "the next state", s, c)
				case !l.record && !quiet(v):
					return bad(l, "an action", s, c)
				case l.record && !record(v):
					return bad(l, "not a plain record", s, c)
				}
			}
			if !l.pair() {
				continue
			}
			var sec [256]bool
			for _, b := range l.second {
				sec[b] = true
			}
			for _, e := range l.soft {
				v := at(s, int(e))
				if !quiet(v) {
					return bad(l, "an action on a soft exit byte", s, int(e))
				}
				for c2 := 0; c2 < 256; c2++ {
					if sec[c2] {
						continue
					}
					v2 := trans[int(v&0xFFFF)*nc+int(d.classOf[c2])]
					if !l.loop[c2] || !quiet(v2) || int32(v2&0xFFFF) != f.perm[l.after[c2]] { //nolint:gosec // 16 bits
						return bad(l, "the byte after a soft exit byte", s, c2)
					}
				}
			}
		}
	}
	return nil
}

// loopSkipNote is the report's line for the loop skips.
func (f *streamFindEmit) loopSkipNote() string { return loopsNote(f.loops) }

// loopsNote describes loop skips for the report.
func loopsNote(loops []*loopSkip) string { return strings.Join(loopNotes(loops), "; ") }

// loopsNoteGrouped is loopsNote with equal descriptions counted — a product
// has the same loop once per combination of its other members' states.
func loopsNoteGrouped(loops []*loopSkip) string {
	var parts []string
	count := map[string]int{}
	for _, s := range loopNotes(loops) {
		if count[s] == 0 {
			parts = append(parts, s)
		}
		count[s]++
	}
	for i, s := range parts {
		if n := count[s]; n > 1 {
			parts[i] = fmt.Sprintf("%d × (%s)", n, s)
		}
	}
	return strings.Join(parts, "; ")
}

// loopNotes is a description of each loop skip.
func loopNotes(loops []*loopSkip) []string {
	parts := make([]string, 0, len(loops))
	for _, l := range loops {
		what := "quiet"
		if l.record {
			what = "recording"
		}
		s := fmt.Sprintf("%d %s states, SIMD probe for %d bytes that leave the loop", len(l.states), what, len(l.exit))
		if l.utf8 {
			s = fmt.Sprintf("%d %s states, SIMD probe over whole UTF-8 characters for %d bytes that leave the loop", len(l.states), what, len(l.ascii))
		}
		if l.pair() {
			s += fmt.Sprintf(" (%d of them only before one of %d bytes)", len(l.soft), len(l.second))
		}
		parts = append(parts, s)
	}
	return parts
}

// utf8Run moves the read position across a run of l's (utf8): by the probe
// every skip takes while the text is ASCII, and from the first byte above
// 0x7F over whole valid characters (emitUTF8BulkSkip), stopping at an ASCII
// exit byte, before an invalid sequence, or where fewer than 16 bytes are
// left. sk.from is the position the run began at.
func (x *sfNext) utf8Run(l *loopSkip, sk skipLocals) {
	w := x.w
	ascii := func() {
		x.probeRun(sk, 16, l.exit, func() { w.b = emitShuftiMask(w.b, l.exit, sk.v0, false) })
	}
	chars := func() {
		// The bulk skip's position is the last byte consumed, relative to a
		// base of 0 (sk.zero).
		w.get(x.kP)
		w.i32(1)
		w.op(0x6B)
		w.set(x.kP)
		w.b = emitUTF8BulkSkip(w.b, dominantInfo{exitBytes: l.ascii, utf8: true}, false,
			byte(x.kP), byte(x.kPE), 0, byte(sk.zero), sk.v0, byte(sk.mask), sk.v1, nil) //nolint:gosec // skipKind keeps them under 128
		w.get(x.kP)
		w.i32(1)
		w.op(0x6A)
		w.set(x.kP)
	}
	ifHigh := func() { // the next byte is above ASCII
		w.get(x.kP)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.i32(0x80)
		w.op(0x4F) // ge_u
		w.ifThen()
	}
	if x.f.longRuns {
		// A run of letters is mostly above ASCII from its first byte. At
		// least minLongRun bytes are left.
		w.get(x.kP)
		w.set(sk.from)
		ifHigh()
		chars()
		w.els()
	}
	ascii()
	w.get(x.kP)
	w.get(x.kPE)
	w.op(0x49) // lt_u
	w.ifThen()
	ifHigh()
	chars()
	w.end()
	w.end()
	if x.f.longRuns {
		w.end()
	}
}

// loopSkip crosses l's run from the read position: on to the first byte the
// probe keeps (or the chunk's end), the state then T of the byte before — or,
// a record skip, back one byte with the state the run's last byte is read in.
func (x *sfNext) loopSkip(l *loopSkip, sk skipLocals) {
	w := x.w
	need := int32(16)
	if l.pair() {
		need = 17
	}
	probe := func(mask func()) { x.probeRun(sk, need, l.exit, mask) }
	if l.utf8 && x.f.longRuns {
		// A match too short for the skip to pay is walked: the pass knows
		// where it ends.
		w.get(x.kPE)
		w.get(x.kP)
		w.op(0x6B)
		w.i32(minLongRun)
		w.op(0x4F) // ge_u
		w.ifThen()
		defer w.end()
	}
	if l.utf8 {
		x.utf8Run(l, sk)
		probe = func(func()) {}
	}
	probe(func() {
		w.b = emitShuftiMask(w.b, l.exit, sk.v0, false)
		if !l.pair() {
			return
		}
		// Keep an exit lane that is hard, or is followed by a second byte.
		refine := func() {
			w.get(x.kP)
			w.op(0xFD, 0x00, 0x00, 0x01) // v128.load offset 1
			w.op(0x21, sk.v1)
			w.b = emitShuftiMask(w.b, l.second, sk.v1, false)
			if len(l.hard) > 0 {
				w.b = emitShuftiMask(w.b, l.hard, sk.v0, false)
				w.op(0x72) // or
			}
			w.op(0x71) // and
		}
		if lazyPair(l.exit) {
			w.tee(sk.mask)
			w.ifThen()
			w.get(sk.mask)
			refine()
			w.set(sk.mask)
			w.end()
			w.get(sk.mask)
			return
		}
		refine()
	})
	stateAfter := func() {
		if to, ok := l.constAfter(); ok {
			// A run of any bytes ends in one state.
			if len(l.states) != 1 || l.states[0] != to {
				w.i32(x.f.stateOf(x.f.emitted(to)))
				w.set(x.kSt)
			}
			return
		}
		w.get(x.kP)
		w.i32(1)
		w.op(0x6B)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.i32(1)
		w.op(0x74)
		w.tLoad16(x.memIdx, l.tabOff)
		x.rowScale()
		w.set(x.kSt)
	}
	w.get(x.kP)
	w.get(sk.from)
	w.op(0x47) // ne
	w.ifThen()
	if l.record {
		// The run's last byte is the walk's: its record is the run's.
		w.get(x.kP)
		w.i32(1)
		w.op(0x6B)
		w.tee(x.kP)
		if l.utf8 {
			// …or its last CHARACTER, from the first byte: the record is one
			// of the character's steps.
			w.op(0x1A) // drop
			back := w.loop()
			w.get(x.kP)
			w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
			w.i32(0xC0)
			w.op(0x71)
			w.i32(0x80)
			w.op(0x46)
			w.ifThen()
			w.get(x.kP)
			w.i32(1)
			w.op(0x6B)
			w.set(x.kP)
			w.br(back)
			w.end()
			w.end()
			w.get(x.kP)
		}
		w.get(sk.from)
		w.op(0x47) // ne
		w.ifThen()
		stateAfter()
		w.end()
	} else {
		stateAfter()
	}
	w.end()
}
