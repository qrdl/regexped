package compile

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/qrdl/regexped/config"
)

// loopSkipEmit is pattern's streaming find, laid out at 0, and its tables.
func loopSkipEmit(t *testing.T, pattern string) (*streamFindEmit, []byte) {
	t.Helper()
	var opts CompileOptions
	rp, err := resolvePattern(pattern, nil, &opts)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := collapseZeroWidthRepeats(rp).parse()
	if err != nil {
		t.Fatal(err)
	}
	pg, _ := compileProg(tree)
	st := config.StreamingConfig{On: true, UnboundedBuffer: streamMIB(t, "64KiB").MaxInputBuffer}
	d, err := buildStreamFind(pg, st.MaxStatesFor(pg.unicode()), false)
	if err != nil {
		t.Fatal(err)
	}
	f, data, _, err := newStreamFindEmit(d, pattern, "f", st, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f, data
}

// loopSkipWalk is the plain walk of next over in, pushed whole and finished,
// read from the EMITTED tables: every match reported. With skip, a step that
// enters a loop crosses its run after the byte, as loopSkip's code does —
// the probe 16 bytes at a time while need bytes are left, then one probe for
// the exit set alone over the last 16 bytes.
func loopSkipWalk(f *streamFindEmit, data, in []byte, skip bool) [][2]int {
	// The row-offset table (streamFindEmit.rowR), read in state numbers.
	if f.rowR == 0 {
		panic("loopSkipWalk reads the row-offset table")
	}
	r := int(f.rowR)
	info := func(s int32) uint32 { return binary.LittleEndian.Uint32(data[int(f.infoOff-f.cmapOff)+r*int(s):]) }
	trans := func(s int32, c byte) uint32 {
		v := binary.LittleEndian.Uint32(data[int(f.transOff-f.cmapOff)+r*int(s)+int(data[c]):])
		act := v >> roActShift
		if act == roIdle {
			act = 0
		}
		return (v&(1<<roRowBits-1))/uint32(r) | act<<16 //nolint:gosec // a row size
	}
	after := func(l *loopSkip, c byte) int32 {
		return int32(binary.LittleEndian.Uint16(data[int(l.tabOff)+2*int(c):]))
	}
	var out [][2]int
	regs := make([]uint32, f.auto.maxRegs+1)
	st, p, end := f.start/f.rowR, uint32(0), uint32(len(in)) //nolint:gosec // short
	var ms, me, rp uint32
	var rs int32
	for steps := 0; ; steps++ {
		if steps > 100*len(in)+1000 {
			panic("the walk does not end")
		}
		var c sfCode
		if p == end {
			act := info(st) >> sfiEOFShift
			if act == 0 {
				return out
			}
			c = f.codes[act]
		} else {
			v := trans(st, in[p])
			st = int32(v & 0xFFFF) //nolint:gosec // 16 bits
			if v>>16 == 0 {
				p++
				continue
			}
			c = f.codes[v>>16]
		}
		if c.rec != sfNoRec {
			switch {
			case c.recEmpty:
				ms, me = regs[c.rec], regs[c.rec]
			case c.rec == sfFreshReg:
				ms, me = p, p
			default:
				ms, me = regs[c.rec], p
			}
			rp, rs = me, c.rs
			if c.rec == sfFreshReg || c.recEmpty {
				rp++
			}
		}
		for _, cp := range c.copies {
			regs[cp[0]] = regs[cp[1]]
		}
		if c.fresh >= 0 {
			regs[c.fresh] = p
		}
		switch {
		case c.deadNext:
			return out
		case c.final:
			if !c.rej {
				out = append(out, [2]int{int(ms), int(me)})
			}
			st, p = rs, rp
			if rp-1 >= end || info(st)&sfiDead != 0 {
				return out
			}
		default:
			p++
			if !skip || c.skip == 0 || p == end {
				continue
			}
			// The step entered a loop: across its run.
			l := f.loops[c.skip-1]
			from := p
			p = loopRunEnd(l, in, p)
			if p != from {
				if l.record {
					p--
				}
				if p != from {
					st = after(l, in[p-1])
				}
			}
		}
	}
}

// loopRunEnd is where l's probe leaves the read position p, as loopSkip's
// code does: 16 bytes at a time while need bytes are left, then one probe for
// the exit set alone over the last 16 bytes.
func loopRunEnd(l *loopSkip, in []byte, p uint32) uint32 {
	in256 := func(set []byte) (out [256]bool) {
		for _, b := range set {
			out[b] = true
		}
		return out
	}
	end := uint32(len(in)) //nolint:gosec // short
	exit, hard, second := in256(l.exit), in256(l.hard), in256(l.second)
	need := uint32(16)
	if l.pair() {
		need = 17
	}
	found := false
	for !found && p+need <= end {
		k := uint32(0)
		for ; k < 16; k++ {
			if b := in[p+k]; exit[b] && (!l.pair() || hard[b] || second[in[p+k+1]]) {
				break
			}
		}
		found = k < 16
		p += k
	}
	if !found && end >= 16 && p < end {
		for q := max(p, end-16); ; q++ {
			if q == end || exit[in[q]] {
				return q
			}
		}
	}
	return p
}

// The loop skips a pattern's find stream plans, and that crossing a run as
// the emitted code does — the pair's two-byte rule and the record skip's last
// byte included — changes no match: the walk over the emitted tables, with
// and without the skips, against Go, on inputs of loop bytes, exit bytes and
// the bytes of the pattern's literals in runs of every length around a probe.
func TestStreamFindLoopSkip(t *testing.T) {
	cases := []struct {
		pattern  string
		alphabet string
		want     []string // each a part of the report's line; none: no skip
	}{
		{`(?m)^[^\n]* ERROR [^\n]*`, "abc xyz  ERROR EROR\n", []string{"quiet states", "recording states", "only before one of"}},
		{`(?m)^[0-9]+,[^,\n]*,[^,\n]*,failed,[^\n]*`, "12,ab,failed,fail\n", []string{"quiet states", "recording states"}},
		{`"?[0-9]+"?,[^,\n]+,[^\n]+`, "12\",ab x\n", []string{"recording states"}},
		{`(?s)BEGIN.*?END`, "BEGINEND abc EN E\n", []string{"quiet states"}},
		{`<[^>]*>`, "<a b> c<<>>", []string{"quiet states"}},
		{`--[^\n]*`, "-- a-b\n", []string{"recording states"}},
		{`(?m)^\S+ \S+ INFO Account \w+ activated$`, "ab INFO Account x activated\n", []string{"quiet states"}},
		{`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}`, "2026-12-06T10 x", nil}, // no loop: a miss leads back to idleness
		{`took [0-9]{4,}ms`, "took 12345ms x", nil},
		{`[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`, "ab.c@d.ef -", nil}, // its loops leave on most bytes
	}
	r := rand.New(rand.NewSource(1))
	for _, c := range cases {
		f, data := loopSkipEmit(t, c.pattern)
		note := f.loopSkipNote()
		if (len(c.want) == 0) != (note == "") {
			t.Errorf("%s: loop skips %q, want %q", c.pattern, note, c.want)
		}
		for _, w := range c.want {
			if !strings.Contains(note, w) {
				t.Errorf("%s: loop skips %q lack %q", c.pattern, note, w)
			}
		}
		re := regexp.MustCompile(c.pattern)
		for trial := 0; trial < 3000; trial++ {
			var in []byte
			for size := r.Intn(200); len(in) < size; {
				b := c.alphabet[r.Intn(len(c.alphabet))]
				run := 1
				if r.Intn(3) == 0 {
					run = []int{2, 14, 15, 16, 17, 18, 31, 32, 33, 40}[r.Intn(10)]
				}
				for ; run > 0; run-- {
					in = append(in, b)
				}
				if r.Intn(4) == 0 {
					in = append(in, c.alphabet...)
				}
			}
			var want [][2]int
			for _, m := range re.FindAllIndex(in, -1) {
				want = append(want, [2]int{m[0], m[1]})
			}
			for _, skip := range []bool{false, true} {
				if got := loopSkipWalk(f, data, in, skip); fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("%s over %q, skips %v: %v, want %v", c.pattern, in, skip, got, want)
				}
			}
		}
	}
}

// productLoopEmit is the lockstep product of patterns' streaming finds, laid
// out at 0, and its tables.
func productLoopEmit(t *testing.T, patterns []string) (*sfProductEmit, []byte) {
	t.Helper()
	st := config.StreamingConfig{On: true}
	autos := make([]*lockAuto, len(patterns))
	members := make([]int, len(patterns))
	ids := make([]uint32, len(patterns))
	limit := 0
	for i, pattern := range patterns {
		var opts CompileOptions
		rp, err := resolvePattern(pattern, nil, &opts)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := collapseZeroWidthRepeats(rp).parse()
		if err != nil {
			t.Fatal(err)
		}
		pg, _ := compileProg(tree)
		limit = st.MaxStatesFor(pg.unicode())
		d, err := buildStreamFind(pg, limit, false)
		if err != nil {
			t.Fatal(err)
		}
		l := d.lockstep(limit)
		if l == nil {
			t.Fatalf("%s cannot be stepped in a product", pattern)
		}
		autos[i], members[i], ids[i] = l, i, uint32(i) //nolint:gosec // a few
	}
	p := buildStreamProduct(autos, members, limit)
	if p == nil {
		t.Fatalf("%q: no product within %d states", patterns, limit)
	}
	e, data, _, err := buildProductEmit(p, ids, 0)
	if err != nil {
		t.Fatal(err)
	}
	return e, data
}

// productLoopWalk is the walk of a product's next over in, pushed whole and
// finished, read from the EMITTED tables: every {id, start, end} reported.
// With skip, a step that enters a loop crosses its run after the byte.
func productLoopWalk(e *sfProductEmit, data, in []byte, skip bool) [][3]int {
	nc := len(e.p.reps)
	trans := func(s uint32, c byte) uint32 {
		cl := int(data[int(e.cmapOff)+int(c)])
		if e.cm4 {
			cl /= 4
		}
		return binary.LittleEndian.Uint32(data[int(e.transOff)+4*(int(s)*nc+cl):])
	}
	var out [][3]int
	regs := make([]uint32, e.p.maxRegs)
	emit := func(a spAction, p uint32) {
		for _, em := range a.emit {
			end := p - uint32(em[2]) //nolint:gosec // a few bytes
			start := end
			if em[1] != sfFreshReg {
				start = regs[em[1]]
			}
			out = append(out, [3]int{int(e.ids[em[0]]), int(start), int(end)})
		}
	}
	st, p, end := uint32(0), uint32(0), uint32(len(in)) //nolint:gosec // short
	for steps := 0; p < end; steps++ {
		if steps > len(in) {
			panic("the walk does not end")
		}
		v := trans(st, in[p])
		k := int(v >> ppActShift & ppActMask)
		a := e.actions[k]
		emit(a, p)
		for _, cp := range a.copies {
			regs[cp[0]] = regs[cp[1]]
		}
		for _, fr := range a.fresh {
			regs[fr] = p
		}
		st = v & 0xFFFF
		p++
		if v>>31 != 0 {
			return out // dead: the stream is done
		}
		if sk := e.skipOf(k); skip && sk != 0 && p < end {
			l := e.loops[sk-1]
			from := p
			if p = loopRunEnd(l, in, p); p != from {
				st = uint32(binary.LittleEndian.Uint16(data[int(l.tabOff)+2*int(in[p-1]):]))
			}
		}
	}
	emit(e.actions[binary.LittleEndian.Uint32(data[int(e.eofOff)+4*int(st):])], end)
	return out
}

// A set's lockstep PRODUCT takes loop skips too: the loops it plans, and that
// crossing a run as the emitted code does changes no result — the walk over
// the emitted product tables, with and without the skips, against Go for
// every member.
func TestStreamProductLoopSkip(t *testing.T) {
	cases := []struct {
		patterns []string
		alphabet string
		loops    bool
	}{
		{[]string{`(?m)^[^\n]* ERROR [^\n]*`, `(?m)^[^\n]* WARN [^\n]*`, `(?m)^[^\n]*timeout[^\n]*`}, "abc xyz  ERROR EROR WARN WAR timeout timeou\n", true},
		{[]string{`(?m)^[^,\n]*,`, `(?m)^[^,\n]*,[^,\n]*,[^,\n]*,`}, "ab,cd ,,x\n", true},
		{[]string{`"[^"\n]*"`, `<[^>\n]*>`, `\([^()\n]*\)`}, "ab \"c\" <d> (e) \"<(\n", true},
		{[]string{`user=[^\n]*`, `status=[^\n]*`}, "user=ab status=5 use stat\n", true},
		{[]string{`(?m)^[^ \n]+ [^ \n]+ [^ \n]+ `, `(?m)^[^ \n]+ +ERROR`}, "ab cd  ERROR ERRO\n", true},
		{[]string{`AKIA[0-9A-Z]{16}`, `ghp_[0-9a-zA-Z]{36}`}, "AKIA0123456789ABCDEF ghp_abc", false},
		{[]string{`[0-9]+`, `[A-Z][a-z]+`}, "12 Ab cD 3e", false},
	}
	r := rand.New(rand.NewSource(1))
	for _, c := range cases {
		e, data := productLoopEmit(t, c.patterns)
		if note := loopsNote(e.loops); c.loops != (note != "") {
			t.Errorf("%q: loop skips %q, want some: %v", c.patterns, note, c.loops)
		}
		res := make([]*regexp.Regexp, len(c.patterns))
		for i, p := range c.patterns {
			res[i] = regexp.MustCompile(p)
		}
		sorted := func(v [][3]int) [][3]int {
			sort.Slice(v, func(i, j int) bool {
				return v[i][0] < v[j][0] || v[i][0] == v[j][0] && v[i][1] < v[j][1]
			})
			return v
		}
		for trial := 0; trial < 3000; trial++ {
			var in []byte
			for size := r.Intn(200); len(in) < size; {
				b := c.alphabet[r.Intn(len(c.alphabet))]
				run := 1
				if r.Intn(3) == 0 {
					run = []int{2, 14, 15, 16, 17, 18, 31, 32, 33, 40}[r.Intn(10)]
				}
				for ; run > 0; run-- {
					in = append(in, b)
				}
				if r.Intn(4) == 0 {
					in = append(in, c.alphabet...)
				}
			}
			var want [][3]int
			for id, re := range res {
				for _, m := range re.FindAllIndex(in, -1) {
					want = append(want, [3]int{id, m[0], m[1]})
				}
			}
			for _, skip := range []bool{false, true} {
				if got := sorted(productLoopWalk(e, data, in, skip)); fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("%q over %q, skips %v: %v, want %v", c.patterns, in, skip, got, want)
				}
			}
		}
	}
}

// loopCheckFailures mutates each entry of trans in turn — each mutation in
// muts — and collects what check reports: the part of each "not borne out"
// error naming what disagrees.
func loopCheckFailures(t *testing.T, trans []uint32, muts func(v uint32) []uint32, check func([]uint32) error) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	if err := check(trans); err != nil {
		t.Fatalf("the table as built: %v", err)
	}
	mut := make([]uint32, len(trans))
	for i, v := range trans {
		for _, m := range muts(v) {
			if m == v {
				continue
			}
			copy(mut, trans)
			mut[i] = m
			err := check(mut)
			if err == nil {
				continue
			}
			msg := err.Error()
			a, b := strings.Index(msg, "is not borne out by its table: "), strings.LastIndex(msg, " at state ")
			if !strings.HasPrefix(msg, "internal error: ") || a < 0 || b < a {
				t.Fatalf("not the checker's error: %v", err)
			}
			seen[msg[a+len("is not borne out by its table: "):b]] = true
		}
	}
	return seen
}

// The loop skips' checkers refuse a table that does not bear a skip out: a
// pattern's (checkLoopSkips) and a product's (checkLoops), each mutation of
// the emitted table caught by the test it breaks.
func TestStreamLoopSkipCheckers(t *testing.T) {
	f, data := loopSkipEmit(t, `<[^>]* e=[^>]*>`+`|(?m)^[^\n]* ERROR [^\n]*`)
	if f.rowR == 0 {
		t.Fatal("the pattern's find no longer keeps row offsets: this test reads the row-offset table")
	}
	trans := emittedTrans(f, data)
	seen := loopCheckFailures(t, trans, func(v uint32) []uint32 {
		out := []uint32{v ^ 1}
		for k := range f.codes {
			out = append(out, v&0xFFFF|uint32(k)<<16) //nolint:gosec // an action
		}
		return out
	}, f.checkLoopSkips)
	for _, want := range []string{"the next state", "an action", "not a plain record", "an action on a soft exit byte", "the byte after a soft exit byte"} {
		if !seen[want] {
			t.Errorf("pattern: no mutation reported %q (%v)", want, seen)
		}
	}

	e, pdata := productLoopEmit(t, []string{`<[^>\n]* e=[^>\n]*>`, `(?m)^[^\n]* ERROR [^\n]*`, `(?m)^[^\n]* WARN [^\n]*`})
	pn, pnc := len(e.p.tuples), len(e.p.reps)
	ptrans := make([]uint32, pn*pnc)
	for i := range ptrans {
		ptrans[i] = binary.LittleEndian.Uint32(pdata[int(e.transOff)+4*i:])
	}
	seen = loopCheckFailures(t, ptrans, func(v uint32) []uint32 {
		out := []uint32{v ^ 1, v | 1<<31}
		for k := range e.actions {
			out = append(out, v&^(ppActMask<<ppActShift)|uint32(k)<<ppActShift) //nolint:gosec // an action
		}
		return out
	}, e.checkLoops)
	for _, want := range []string{"the skip a step enters", "the next state", "an action", "an action on a soft exit byte", "the byte after a soft exit byte"} {
		if !seen[want] {
			t.Errorf("product: no mutation reported %q (%v)", want, seen)
		}
	}
}

// emittedTrans reads a pattern find's entries back from its emitted
// row-offset table (streamFindEmit.rowR) as next state | action << 16.
func emittedTrans(f *streamFindEmit, data []byte) []uint32 {
	n, nc, cols := len(f.auto.states), f.auto.nclass(), int(f.rowR)/4
	out := make([]uint32, n*nc)
	base := int(f.transOff - f.cmapOff)
	for i := range out {
		v := binary.LittleEndian.Uint32(data[base+4*((i/nc)*cols+i%nc):])
		act := v >> roActShift
		if act == roIdle {
			act = 0
		}
		out[i] = (v&(1<<roRowBits-1))/uint32(f.rowR) | act<<16 //nolint:gosec // a row size
	}
	return out
}

// The loop planning stops, refusing the loop, once its budget is spent: in
// each mode's conflict rule and in loopOf, which hands the refusal on.
func TestLoopPlanBudgetRefuses(t *testing.T) {
	// Two classes, every step a quiet one back to state 0: no conflict.
	v := &loopView{n: 1, nc: 2, stepKind: func(int32, int) (int32, int) { return 0, stepQuiet }}
	freq := []int{1, 1}
	all := func() ([]bool, []int32) { return []bool{true, true}, []int32{0, 0} }
	for _, c := range []struct {
		name string
		work int
		drop func(in []bool, to []int32, work *int) bool
	}{
		{"loopDropRarer", loopPlanBudget, func(in []bool, to []int32, w *int) bool { return v.loopDropRarer(stepQuiet, in, to, freq, w) }},
		{"loopDropLight, the pairs", loopPlanBudget, func(in []bool, to []int32, w *int) bool { return v.loopDropLight(stepQuiet, in, to, freq, w) }},
		// The four pair reads fit; the settling pass's does not.
		{"loopDropLight, the settling", loopPlanBudget - 4, func(in []bool, to []int32, w *int) bool { return v.loopDropLight(stepQuiet, in, to, freq, w) }},
	} {
		in, to := all()
		work := c.work
		if c.drop(in, to, &work) {
			t.Errorf("%s planned past its budget", c.name)
		}
		in, to = all()
		work = 0
		if !c.drop(in, to, &work) {
			t.Errorf("%s refused within its budget", c.name)
		}
	}
	for _, unicode := range []bool{false, true} {
		v.unicode = unicode
		work := loopPlanBudget
		if _, _, found, ok := v.loopOf(0, stepQuiet, freq, &work); found || ok {
			t.Errorf("unicode %v: loopOf past its budget found %v ok %v", unicode, found, ok)
		}
		work = 0
		if _, _, found, ok := v.loopOf(0, stepQuiet, freq, &work); !found || !ok {
			t.Errorf("unicode %v: loopOf within its budget found %v ok %v", unicode, found, ok)
		}
	}
}

// The dominance pruning's visited set starts a new generation per reset,
// and clears its marks when the generation counter wraps.
func TestDomVisitedResetWraps(t *testing.T) {
	var v domVisited
	v.reset()
	v.gens[5] = 7
	v.gen = ^uint32(0)
	v.n = 3
	v.reset()
	if v.gen != 1 || v.gens[5] != 0 || v.n != 0 {
		t.Errorf("after the wrap: gen %d, gens[5] %d, n %d", v.gen, v.gens[5], v.n)
	}
}

// A step that records an EMPTY match is no loop step: its record is not the
// run's last byte's.
func TestStepKindRecordEmptyIsOther(t *testing.T) {
	f := &streamFindEmit{auto: &streamAuto{reps: []int{0}, final: 2, trans: []int32{0}, act: []int32{1},
		actions: []sfAction{{fresh: -1}, {rec: 0, recEmpty: true, fresh: -1}}, dead: []bool{false}}}
	if to, k := f.stepKind(0, 0); to != 0 || k != stepOther {
		t.Errorf("stepKind = %d, %d; want 0, stepOther", to, k)
	}
}

// An existence product's idle key: none for a tuple whose every member is
// found or dead (no member left to be idle).
func TestExistIdleKeyAllSunk(t *testing.T) {
	p := &existProduct{tuples: [][]int32{{existSink, existSink}}, done: []bool{false}}
	if k := existIdleKey(p, []map[int32]int8{{}, {}}, 0); k != "" {
		t.Errorf("existIdleKey = %q, want none", k)
	}
}
