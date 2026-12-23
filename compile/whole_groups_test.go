package compile

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/utils"
)

// wholeProg is pat resolved and compiled as a groups body reads it.
func wholeProg(t *testing.T, pat string, unicode bool) (resolvedPattern, resolvedProg) {
	t.Helper()
	rp, err := resolvePattern(pat, &unicode, &CompileOptions{Unicode: unicode})
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	pt, err := rp.parse()
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	pg, err := compileProg(pt)
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	return rp, pg
}

// TestNeededWords: the words a search looks for in the text left — one of them
// in every match — with the most bytes a match holds before each, and none
// where a pattern has no such word, too many, or one that is a single letter in
// either case.
func TestNeededWords(t *testing.T) {
	for _, c := range []struct {
		pat     string
		unicode bool
		want    string // word/lead, fold marked "i"
	}{
		{`(\w+): status=(\d+)`, false, ": status=/-1"},
		{`(\w{2,4}): status=(\d+)`, false, ": status=/4"},
		{`(ERROR|WARN) \[([a-z]+)\]`, false, "ERROR/0 WARN/0"},
		{`x(?:ab|cd)*(?:ERROR)+`, false, "ERROR/-1"},
		{`(a|)(b?)(.*)`, false, ""},    // no word
		{`(foo|b*)(\d+)`, false, ""},   // an alternative without one
		{`(\d+)-(\d+)`, false, "-/-1"}, // one byte, rare in text
		{`(\d+) (\d+)`, false, " /-1"},
		{`(\d+)(?i:q)(\d+)`, false, ""}, // one byte in two cases
		{`(?i)(\d+)select(\d+)`, false, "select/-1i"},
		{`(?i)(\d+)select(\d+)`, true, "elect/-1i"}, // ſ is an s there
		{`(?i)(\d+)likéxyz(\d+)`, true, "xyz/-1i"},  // so are k and é spelled two ways
		{`(\d+)привет(\d+)`, true, "привет/-1"},
		{`(\d+)a_long_word_and_a_Zebra(\d+)`, false, "_and_a_Zebra/-1"},
		{`(aa|bb|cc|dd|ee|ff|gg|hh|ii)(\d+)`, false, ""}, // nine words
		{`(?:foo|foo|fooo?)(\d+)`, false, "foo/0"},
	} {
		rp, _ := wholeProg(t, c.pat, c.unicode)
		var got []string
		for _, w := range neededWords(rp) {
			s := fmt.Sprintf("%s/%d", w.b, w.lead)
			if w.fold {
				s += "i"
			}
			got = append(got, s)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s (unicode %v): words %q, want %q", c.pat, c.unicode, s, c.want)
		}
	}
	// Several patterns: a word of each, or none at all.
	a, _ := wholeProg(t, `foo(\d+)`, false)
	b, _ := wholeProg(t, `(\d+)barx`, false)
	n, _ := wholeProg(t, `(\d+)`, false)
	if ws := neededWords(a, b); len(ws) != 2 {
		t.Errorf("two patterns: %v", ws)
	}
	if ws := neededWords(a, n); ws != nil {
		t.Errorf("a pattern without a word: %v", ws)
	}
	// Eight words between them at most.
	c, _ := wholeProg(t, `(ab1|cd2|ef3|gh4|ij5)`, false)
	d, _ := wholeProg(t, `(kl1|mn2|op3|qr4|st5)`, false)
	if ws := neededWords(c, d); ws != nil {
		t.Errorf("ten words: %v", ws)
	}
	if ws := neededWords(resolvedPattern{src: `(`, pm: a.pm}); ws != nil {
		t.Errorf("a pattern that does not parse: %v", ws)
	}
}

// TestMinimizeStreamKeepsActions: a minimized automaton does what the one it
// came from does — walked together over every byte from each start state, their
// actions, ends of input and final steps are the same — and has fewer states
// where the construction told apart what no text does.
func TestMinimizeStreamKeepsActions(t *testing.T) {
	for _, c := range []struct {
		pat     string
		unicode bool
		smaller bool
	}{
		{`(\w+)=(\w+)`, false, true},
		{`(a|ab)(c|bcd)(d*)`, false, false},
		{`(?m)^([^,\n]*),([^,\n]*)$`, false, true},
		{`"([^"]*)": "([^"]*)"`, false, true},
		{`\b(\w+?)(x|\d\B)`, false, false},
		{`(\pL+) (\d+)`, true, true},
	} {
		_, pg := wholeProg(t, c.pat, c.unicode)
		d, err := buildStreamAuto(pg, 1<<14, streamAutoOpts{nslots: pg.prog.NumCap - 2, once: true})
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		m := minimizeStream(d)
		if len(m.states) > len(d.states) || c.smaller && len(m.states) == len(d.states) {
			t.Errorf("%s: %d states of %d", c.pat, len(m.states), len(d.states))
		}
		type pair struct{ d, m int32 }
		seen := map[pair]bool{}
		var todo []pair
		push := func(p pair) {
			if !seen[p] {
				seen[p] = true
				todo = append(todo, p)
			}
		}
		for k := range d.restart {
			push(pair{d.restart[k][0][0], m.restart[k][0][0]})
		}
		for len(todo) > 0 {
			p := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if !slices.Equal([]any{d.eof[p.d].kind, d.eof[p.d].rec, fmt.Sprint(d.eof[p.d].recCaps), d.dead[p.d]},
				[]any{m.eof[p.m].kind, m.eof[p.m].rec, fmt.Sprint(m.eof[p.m].recCaps), m.dead[p.m]}) {
				t.Fatalf("%s: states %v differ at the end of the input", c.pat, p)
			}
			for cl := range d.nclass() {
				i, j := int(p.d)*d.nclass()+cl, int(p.m)*d.nclass()+cl
				a, b := d.actions[d.act[i]], m.actions[m.act[j]]
				df, mf := int(d.trans[i]) == d.final, int(m.trans[j]) == m.final
				if a.key() != b.key() || df != mf {
					t.Fatalf("%s: states %v differ on class %d", c.pat, p, cl)
				}
				if !df {
					push(pair{d.trans[i], m.trans[j]})
				}
			}
		}
		if q := minimizeStream(m); q != m {
			t.Errorf("%s: minimized again to %d states of %d", c.pat, len(q.states), len(m.states))
		}
	}
}

// TestEndlessStates: endless marks the states no match can end from, and no
// other: a walk forward from each says the same.
func TestEndlessStates(t *testing.T) {
	marked := 0
	for _, pat := range []string{`(\w+)@(\w+)\.com`, `(a*b)|(a)`, `(x+)(\b|y)z`, `(a)(b$|c)`} {
		_, pg := wholeProg(t, pat, false)
		d, err := buildStreamAuto(pg, 1<<14, streamAutoOpts{anchored: true, overlap: true, nslots: pg.prog.NumCap - 2})
		if err != nil {
			t.Fatal(err)
		}
		n, nc := len(d.states), d.nclass()
		accept := make([]int32, n*(nc+1))
		for s := range n {
			for cl := range nc {
				if d.actions[d.act[s*nc+cl]].rec != sfNoRec {
					accept[s*(nc+1)+cl] = 1
				}
			}
			if d.eof[s].kind == sfEOFHit {
				accept[s*(nc+1)+nc] = 1
			}
		}
		got := endless(d, accept)
		for s := range n {
			seen, todo, ends := map[int]bool{s: true}, []int{s}, false
			for len(todo) > 0 && !ends {
				q := todo[len(todo)-1]
				todo = todo[:len(todo)-1]
				ends = slices.Contains(accept[q*(nc+1):(q+1)*(nc+1)], 1)
				for cl := range nc {
					if to := int(d.trans[q*nc+cl]); to != d.final && !seen[to] {
						seen[to] = true
						todo = append(todo, to)
					}
				}
			}
			if got[s] == ends {
				t.Errorf("%s: state %d: endless %v, a match can end from it %v", pat, s, got[s], ends)
			}
			if got[s] {
				marked++
			}
		}
	}
	if marked == 0 {
		t.Error("no state was endless: the test shows nothing")
	}
}

// TestFusedPairTables: the fused probe stops at every pair it must, tells the
// pairs of one exit byte from another's, and is not built where two probes
// apart stop hardly more often, or for more than eight sets of second bytes.
func TestFusedPairTables(t *testing.T) {
	follow := map[byte]*[256]bool{}
	add := func(e byte, next string) {
		follow[e] = &[256]bool{}
		for i := range len(next) {
			follow[e][next[i]] = true
		}
	}
	add('e', "R")
	add('s', "t")
	add('t', "o")
	exit, second := []byte("est"), []byte("Rot")
	ft := fusedPair(exit, second, follow)
	if ft == nil {
		t.Fatal("no fused probe for three pairs of common bytes")
	}
	hit := func(a, b byte) bool {
		return ft.lo0[a&15]&ft.hi0[a>>4]&ft.lo1[b&15]&ft.hi1[b>>4] != 0
	}
	for _, e := range exit {
		for d := range 256 {
			if want := follow[e][d]; hit(e, byte(d)) != want { //nolint:gosec // < 256
				t.Errorf("pair %q%q: hit %v, want %v", e, rune(d), !want, want)
			}
		}
	}
	// Every exit byte with the same second bytes: nothing to tell apart.
	for _, e := range exit {
		add(e, "Rot")
	}
	if fusedPair(exit, second, follow) != nil {
		t.Error("a fused probe for one set of second bytes")
	}
	var many []byte
	for i := range 9 {
		e := byte('a' + i) //nolint:gosec // < 256
		add(e, string(rune('A'+i)))
		many = append(many, e)
	}
	if fusedPair(many, []byte("ABCDEFGHI"), follow) != nil {
		t.Error("a fused probe for nine sets of second bytes")
	}
}

// passTable is the groups pass of pat, for long runs or not, and its entries.
func passTable(t *testing.T, pat string, longRuns bool) (*streamFindEmit, []uint32) {
	t.Helper()
	_, pg := wholeProg(t, pat, true)
	x, segs, _, err := buildWholePass(pg, pg.prog.NumCap/2, 1<<14, 0, 0, longRuns)
	if err != nil {
		t.Fatalf("%s: %v", pat, err)
	}
	f := x.f
	if f.rowR == 0 {
		t.Fatalf("%s: the pass keeps no row offsets: this test reads the row-offset table", pat)
	}
	// Past the segment's header: a mode byte, i32.const of its offset, end,
	// the length.
	at := 3 + len(utils.AppendSLEB128(nil, f.cmapOff))
	_, n, err := utils.DecodeULEB128(segs[at:])
	if err != nil {
		t.Fatal(err)
	}
	return f, emittedTrans(f, segs[at+n:])
}

// TestGroupsPassLongRunsCheck: a pass for long runs crosses a run of whole
// characters without looking for the bytes no match can hold there, and the
// checker refuses a table in which such a byte, or a character, does something
// else.
func TestGroupsPassLongRunsCheck(t *testing.T) {
	const pat = `([α-ω]+)=([^\n]+)`
	f, trans := passTable(t, pat, true)
	utf8 := 0
	for _, l := range f.loops {
		if l.utf8 {
			utf8++
		}
	}
	if utf8 == 0 {
		t.Fatalf("%s: no loop over whole characters", pat)
	}
	final := -1
	for k, c := range f.codes {
		if c.final {
			final = k
		}
	}
	if final < 0 {
		t.Fatal("no step that no text takes")
	}
	seen := loopCheckFailures(t, trans, func(v uint32) []uint32 {
		return []uint32{v ^ 1, v&0xFFFF | uint32(final)<<16} //nolint:gosec // an action
	}, f.checkLoopSkips)
	for _, want := range []string{"a character of several bytes", "the next state"} {
		if !seen[want] {
			t.Errorf("no mutation reported %q (%v)", want, seen)
		}
	}
	// A byte the probe leaves out must stay one no text holds.
	var plain uint32
	left := -1
	nc := f.auto.nclass()
	for _, l := range f.loops {
		for _, s := range l.loopStates() {
			for c := range 128 {
				if !l.loop[c] && !slices.Contains(l.exit, byte(c)) {
					left = int(f.perm[s])*nc + int(f.auto.classOf[c])
				}
			}
		}
	}
	if left < 0 {
		t.Skip("every ASCII byte is crossed or probed for")
	}
	old := trans[left]
	trans[left] = plain
	if err := f.checkLoopSkips(trans); err == nil || !strings.Contains(err.Error(), "a byte the probe does not look for") {
		t.Errorf("a left-out byte that leads on: %v", err)
	}
	trans[left] = old
}

// TestGroupsWayChosen: which way each shape of pattern takes, and what the
// report says of it.
func TestGroupsWayChosen(t *testing.T) {
	const jump = "the find, then one pass over the match: "
	for _, c := range []struct {
		pat, note string
		way       GroupsWay
		opts      CompileOptions
	}{
		{`(\d+)-(\d+)`, "one read of the text, no find before it", GroupsWayOneRead, CompileOptions{}},
		{`(?m)^(\S+) (ERROR|WARN) (.*)`, `none of "ERROR", "WARN"`, GroupsWayOneRead, CompileOptions{}},
		{`(a+?)(b+)`, "one read", GroupsWayOneRead, CompileOptions{}},
		{`\b(\w+) (\w+)\b`, "one read", GroupsWayOneRead, CompileOptions{}},
		{`(\w+)=(\w+)`, jump + "the find goes straight to a literal", GroupsWayJump, CompileOptions{}},
		{`(\d{2}):(\d{2})`, jump + "the find looks for a literal inside the match", GroupsWayJump, CompileOptions{}},
		{`(\w+)\.(\w+)$`, jump + "every match ends at the text's end", GroupsWayJump, CompileOptions{}},
		{`(a*b)|(a)`, jump + "one read may read any distance past a match", GroupsWayJump, CompileOptions{}},
		{`(a*b)|(a)`, jump + "one read may read any distance past a match", GroupsWayJump, CompileOptions{GroupsWay: GroupsWayOneRead}},
		{`(\d+)-(\d+)`, jump + "asked for", GroupsWayJump, CompileOptions{GroupsWay: GroupsWayJump}},
		{`(\d+)-(\d+)`, "", GroupsWayAuto, CompileOptions{GroupsWay: GroupsWayEngines}},
		{`(\d+)-(\d+)`, "the find, then Backtracking: max_dfa_states is 0", GroupsWayAuto, CompileOptions{MaxDFAStates: -1}},
		{`(\d+)-(\d+)`, "one read of the text is not possible — the groups automaton has more than 2 states", GroupsWayAuto, CompileOptions{MaxDFAStates: 2}},
		{`<([^>]+)>`, "", GroupsWayAuto, CompileOptions{}},
	} {
		rep := &Reporter{}
		c.opts.Report = rep
		w, _, err := Compile([]config.PatternEntry{{Regexp: c.pat, GroupsFunc: "g"}}, 0, true, c.opts)
		if err != nil {
			t.Errorf("%s: %v", c.pat, err)
			continue
		}
		validateWASM(t, w)
		p := rep.Patterns[0]
		if p.GroupsWay != c.way || c.note == "" && p.Groups != "" || !strings.Contains(p.Groups, c.note) {
			t.Errorf("%s: way %v, %q; want %v, %q", c.pat, p.GroupsWay, p.Groups, c.way, c.note)
		}
	}
	// Beside a match and a find: their bodies as without the groups.
	rep := &Reporter{}
	w, _, err := Compile([]config.PatternEntry{{Regexp: `(\d+)-(\d+)`, MatchFunc: "m", FindFunc: "f", GroupsFunc: "g"}}, 0, false, CompileOptions{Report: rep})
	if err != nil {
		t.Fatal(err)
	}
	validateWASM(t, w)
	if p := rep.Patterns[0]; p.GroupsWay != GroupsWayOneRead || p.Engine == 0 {
		t.Errorf("beside a find: way %v, engine %v", p.GroupsWay, p.Engine)
	}
}
