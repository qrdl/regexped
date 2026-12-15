package compile

import (
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/qrdl/regexped/config"
)

// sfBuildTest builds pattern's streaming find automaton, in Unicode mode or
// byte mode.
func sfBuildTest(t testing.TB, pattern string, unicode bool, limit int, anchored bool) *streamAuto {
	t.Helper()
	d, err := buildStreamFind(sfProgTest(t, pattern, unicode), limit, anchored)
	if err != nil {
		t.Fatalf("%q: %v", pattern, err)
	}
	return d
}

// sfProgTest is pattern's program in Unicode mode or byte mode.
func sfProgTest(t testing.TB, pattern string, unicode bool) resolvedProg {
	t.Helper()
	opts := CompileOptions{Unicode: unicode, ForceByteMode: !unicode}
	rp, err := resolvePattern(pattern, nil, &opts)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := rp.parse()
	if err != nil {
		t.Fatal(err)
	}
	pg, _ := compileProg(tr)
	return pg
}

func goFindAll(pattern string, in []byte) [][2]int {
	var out [][2]int
	for _, m := range regexp.MustCompile(pattern).FindAllIndex(in, -1) {
		out = append(out, [2]int{m[0], m[1]})
	}
	return out
}

func sameMatches(a, b [][2]int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestStreamFindSmall(t *testing.T) {
	pats := []string{`a`, `abc`, `a+`, `a*`, `abcd|ab`, `a\w*z|a`, `\bfoo\b`, `foo\b`, `^a`, `(?m)^a`, `a$`, `(?m)a$`,
		`x*`, `\B`, `[a-z]+@[a-z]+\.com`, `AKIA[0-9A-Z]{16}`, `a|b|ab`, `(?:ab)*`, `a??`, `a*?b`, `\Ab`, `b\z`, ``}
	alpha := []byte("abxzfoAKI09 @.\nc")
	rnd := rand.New(rand.NewSource(1))
	for _, p := range pats {
		d := sfBuildTest(t, p, false, 4096, false)
		for k := 0; k < 300; k++ {
			in := make([]byte, rnd.Intn(24))
			for i := range in {
				in[i] = alpha[rnd.Intn(len(alpha))]
			}
			want := goFindAll(p, in)
			got, _ := sfAll(d, in, nil, false)
			if !sameMatches(got, want) {
				t.Fatalf("%q over %q: got %v want %v", p, in, got, want)
			}
		}
	}
}

func TestStreamFindCutsAndCounts(t *testing.T) {
	d := sfBuildTest(t, `AKIA[0-9A-Z]{16}`, false, 4096, false)
	t.Logf("AKIA states=%d regs=%d classes=%d", len(d.states), d.maxRegs, d.nclass())
	for _, p := range []string{`abcd|ab`, `a\w*z|a`, `\bfoo\b`, `x*`, `a$`} {
		d := sfBuildTest(t, p, false, 4096, false)
		in := []byte("abcd abx foo foox  aaaz aab\nfoo")
		want := goFindAll(p, in)
		for cut := 0; cut <= len(in); cut++ {
			got, _ := sfAll(d, in, []int{cut}, false)
			if !sameMatches(got, want) {
				t.Fatalf("%q cut %d: got %v want %v", p, cut, got, want)
			}
		}
		var ones []int
		for i := 1; i < len(in); i++ {
			ones = append(ones, i)
		}
		if got, _ := sfAll(d, in, ones, false); !sameMatches(got, want) {
			t.Fatalf("%q 1-byte: got %v want %v", p, got, want)
		}
	}
}

// TestStreamFindAgainstReference: random patterns' worth of shapes, byte and
// Unicode mode, inputs valid and invalid UTF-8, against refFindAll, whole and
// at every cut.
func TestStreamFindAgainstReference(t *testing.T) {
	type tc struct {
		p   string
		uni bool
	}
	cases := []tc{
		{`x*`, true}, {`\B`, true}, {`\b`, true}, {`é+`, true}, {`\pL+`, true}, {`.`, true}, {`a|`, true},
		{`(?:é|)`, true}, {`[^a]`, true}, {`.?`, true}, {`\PL*`, true},
		{`x*`, false}, {`[\x80-\xff]+`, false}, {`a\w*z|a`, false}, {`a🚀|\B`, true},
	}
	alpha := [][]byte{[]byte("a"), []byte("x"), []byte(" "), []byte("é"), []byte("€"), []byte("😀"), {0xC3}, {0x80}, {0xE2, 0x82}, {0xF0, 0x9F}, {0xFF}, []byte("z")}
	rnd := rand.New(rand.NewSource(2))
	for _, c := range cases {
		d := sfBuildTest(t, c.p, c.uni, 16384, false)
		pg := sfProgTest(t, c.p, c.uni)
		for k := 0; k < 400; k++ {
			var in []byte
			for j := rnd.Intn(8); j > 0; j-- {
				in = append(in, alpha[rnd.Intn(len(alpha))]...)
			}
			want := refFindAll(d.prog, c.uni, in)
			if e, err := buildExistAuto(pg, 16384); err == nil {
				if got, fe := existFirst(e, in), refFirstEnd(d.prog, c.uni, in); (got >= 0) != (fe >= 0) || fe >= 0 && (got < fe || got > fe+pendRecordReadPast) {
					t.Fatalf("exist %q over %x: found at %d, first end %d", c.p, in, got, fe)
				}
			}
			for cut := -1; cut <= len(in); cut++ {
				var cuts []int
				if cut >= 0 {
					cuts = []int{cut}
				}
				for _, armed := range []bool{false, true} {
					got, _ := sfAll(d, in, cuts, armed)
					if !sameMatches(got, want) {
						t.Fatalf("%q (unicode %v, armed %v) over %x cut %d: got %v want %v", c.p, c.uni, armed, in, cut, got, want)
					}
				}
			}
			if utf8.Valid(in) && c.uni || !c.uni && isASCII(in) {
				if g := goFindAll(c.p, in); !sameMatches(g, want) {
					t.Fatalf("reference disagrees with Go: %q over %x: ref %v go %v", c.p, in, want, g)
				}
			}
		}
	}
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

func TestStreamReadPastAndNotes(t *testing.T) {
	for _, c := range []struct {
		p    string
		want int
	}{{`abcd|ab`, 2}, {`a\w*z|a`, streamReadPastUnbounded}, {`AKIA[0-9A-Z]{16}`, 1}, {`a+`, 1}, {`abc`, 1}} {
		d := sfBuildTest(t, c.p, false, 4096, false)
		if got := d.readPast(); got != c.want {
			t.Errorf("%q: read-past %d, want %d", c.p, got, c.want)
		}
	}
	d := sfBuildTest(t, `a\w*z|a`, false, 4096, false)
	t.Logf("rows=%d record=%dB", len(d.rows), d.notesRecordBytes())
	steps := func(n int, armed bool) int {
		in := make([]byte, n)
		for i := range in {
			in[i] = 'a'
		}
		got, s := sfAll(d, in, nil, armed)
		if len(got) != n {
			t.Fatalf("armed %v: %d matches, want %d", armed, len(got), n)
		}
		return s
	}
	a1, a2 := steps(4096, true), steps(8192, true)
	u1, u2 := steps(1024, false), steps(2048, false)
	t.Logf("armed %d -> %d (x%.2f); unarmed %d -> %d (x%.2f)", a1, a2, float64(a2)/float64(a1), u1, u2, float64(u2)/float64(u1))
	if float64(a2)/float64(a1) > 2.2 {
		t.Errorf("armed drive not linear: %d -> %d", a1, a2)
	}
}

// TestStreamReproducesPlanNumbers: the state counts and read-past bounds the
// prototype measured (plans: §5.1, §5.3, §6.16) come out of this build too.
func TestStreamReproducesPlanNumbers(t *testing.T) {
	for _, c := range []struct {
		p            string
		states, regs int
	}{
		{`AKIA[0-9A-Z]{16}`, 28, 1},
		{`eyJ[0-9a-zA-Z_\-]{16,}\.[0-9a-zA-Z_\-]+\.[0-9a-zA-Z_\-]*`, 49, 1},
		{`AIza[0-9A-Za-z\-_]{35}`, 82, 1},
		{`eyJ[0-9a-zA-Z_\-]{20,}\.[0-9a-zA-Z_\-]{20,}\.`, 93, 1},
		{`ghp_[A-Za-z0-9]{36}`, 147, 2},
		{`AKIA[0-9A-Z]{16}\b`, 2475, 7},
	} {
		d := sfBuildTest(t, c.p, false, 4096, false)
		if len(d.states) != c.states || d.maxRegs != c.regs {
			t.Errorf("%q: %d states, %d registers; the prototype measured %d, %d", c.p, len(d.states), d.maxRegs, c.states, c.regs)
		}
	}
	if os.Getenv("REGEXPED_STREAM_CORPUS") == "all" {
		t0 := time.Now()
		d := sfBuildTest(t, `(\pL{1,10})x`, true, 16384, false)
		t.Logf(`(\pL{1,10})x: %d states, %d classes, built in %.0fs`, len(d.states), d.nclass(), time.Since(t0).Seconds())
		if len(d.states) != 5265 {
			t.Errorf(`(\pL{1,10})x: %d states; the prototype measured 5,265`, len(d.states))
		}
	}
	cfg, err := config.LoadConfig("../examples/fastedge/url-guard/regexped.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sc := cfg.Sets[0]
	sc.Streaming = config.StreamingConfig{On: true}
	sc.Streaming.UnboundedBuffer, _ = config.ParseMemorySize("64KB")
	sc.Find, sc.Overlapping, sc.Hints = "f", false, nil
	ss, err := buildStreamSet(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	unb := 0
	for _, d := range ss.findSide {
		if d.readPast() == streamReadPastUnbounded {
			unb++
		}
	}
	if unb != 4 {
		t.Errorf("url-guard: %d unbounded members; the prototype measured 4", unb)
	}
	t.Logf("url-guard: %d members, %d side by side (%d unbounded), %d find products, %d scan products", len(sc.Members(cfg)), len(ss.findSide), unb, len(ss.findProducts), len(ss.scan))
}

// existFirst runs e over in: where the member is found, -1 if never.
func existFirst(e *existAuto, in []byte) int {
	st := int(e.start)
	for p, c := range in {
		i := e.at(st, int(c))
		if e.found[i] {
			return p
		}
		st = int(e.trans[i])
	}
	if e.eof[st] {
		return len(in)
	}
	return -1
}

// TestStreamStartOverLimit: an automaton whose very first states are over the
// limit is refused.
func TestStreamStartOverLimit(t *testing.T) {
	pg, _ := streamProgFor(`a`, false)
	for _, an := range []bool{false, true} {
		if _, err := buildStreamFind(pg, 0, an); err == nil {
			t.Errorf("find (anchored %v) built under 0 states", an)
		}
	}
	if _, err := buildStreamFind(pg, 3, false); err == nil {
		t.Error("find built its 8 restart states under 3")
	}
	if _, err := buildExistAuto(pg, 0); err == nil {
		t.Error("existence built under 0 states")
	}
	if _, err := buildAnchoredAuto(pg, 0); err == nil {
		t.Error("anchored built under 0 states")
	}
}

// TestStreamDominanceSharedChecksAnswerAlike: the checks of one build share
// their memoised tables and DOOMED nodes, which must change no answer: every
// verdict of one shared domProg equals the verdict of a fresh one, which
// knows nothing earlier checks found. Thread pcs are what the builder asks
// about — the start and every consuming instruction's Out.
func TestStreamDominanceSharedChecksAnswerAlike(t *testing.T) {
	for _, c := range []struct {
		pattern string
		unicode bool
	}{
		{`AKIA[0-9A-Z]{16}`, false},
		{`AKIA[0-9A-Z]{16}\b`, false},
		{`a\w*z|a`, false},
		{`(?m)^[^\n]* ERROR [^\n]*`, false},
		{`((a\pL{1,5})[^,]+){2,}[^ \n]{3,4} c|c[^ \n]*`, true},
		{`\pL+@\pL+\.com`, true},
	} {
		prog := sfProgTest(t, c.pattern, c.unicode).prog
		pcs := []uint32{uint32(prog.Start)}
		for pc := range prog.Inst {
			if isConsuming(&prog.Inst[pc]) {
				pcs = append(pcs, prog.Inst[pc].Out)
			}
		}
		rnd := rand.New(rand.NewSource(1))
		shared := newDomProg(prog)
		trues, falses := 0, 0
		for k := 0; k < 150; k++ {
			a, b := pcs[rnd.Intn(len(pcs))], pcs[rnd.Intn(len(pcs))]
			ctx := int8(rnd.Intn(4))
			got := shared.dominates(a, b, ctx)
			if want := newDomProg(prog).dominates(a, b, ctx); got != want {
				t.Fatalf("%q: dominates(%d, %d, %d) = %v shared, %v alone", c.pattern, a, b, ctx, got, want)
			}
			if got {
				trues++
			} else {
				falses++
			}
		}
		if trues == 0 || falses == 0 || len(shared.doomed) == 0 {
			t.Fatalf("%q: vacuous: %d true, %d false, %d doomed nodes", c.pattern, trues, falses, len(shared.doomed))
		}
	}
}

// sfGroups runs a groups automaton over in, cut at cuts, and returns each
// match's groups' starts and ends (−1 unset), group 0 first.
func sfGroups(d *streamAuto, in []byte, cuts []int, armed bool) [][]int {
	r := newSFRun(d, armed)
	prev := 0
	for _, c := range cuts {
		r.push(in[prev:c])
		prev = c
	}
	r.push(in[prev:])
	r.finish()
	return (&StreamFindOracle{r: r}).Groups()
}

// TestStreamGroupsAgainstGo: a groups automaton's captures, whole, at every
// cut and armed, against Go's FindAllSubmatchIndex — capture-priority shapes
// in byte mode, and Unicode-mode shapes whose empty match can sit inside a
// character (pending starts) over 2- to 4-byte characters and invalid bytes.
func TestStreamGroupsAgainstGo(t *testing.T) {
	type tc struct {
		p   string
		uni bool
	}
	var cases []tc
	for _, p := range []string{`(a*)(a*)`, `(a*?)(a*)`, `(a|ab)(c|bcd)(d*)`, `(a+)(b+)?`, `((a)|b)+`, `(a|b)*c`,
		`(x)?(y)?z`, `(a*)+b`, `(a*)*`, `((a*)b)*`, `(\w+)\s(\w+)`, `([a-c]*)(b|c)`, `(a)|(b)|(ab)`, `(?:(a)|(b))+`,
		`^(a+)$`, `(?m)^(\w+)$`, `\b(\w+)\b`, `(a+?)(a*?)b`, `((?:ab)*)(a?)`, `(a*)b|(a*)c`, `(\w*)(\d)`,
		`((a|b)(c|d))*`, `(a?)((ab)?)(b?)`, `(.*)x(.*)`, `(a)(?:b){0}(c)?`, `(?P<k>\w+)=(?P<v>[^&]*)&?`,
		// Register moves that form a cycle (broken through a spare register),
		// and a program with a Fail instruction.
		// One whose spare register is past every state's registers.
		`(a*)*(b)*(b)+(a?)`, `(ab)+(a?)*|(b)`, `(ab)*(a)+|a`, `(a)[^\x00-\x{10FFFF}]|(b)`} {
		cases = append(cases, tc{p, false})
	}
	for _, p := range []string{`(a*)`, `(x?)`, `()`, `(a*)(b*)`, `(\pL*)`, `(\pL*?)`, `(a|)`, `(|a)`, `(a*)|(b)`,
		`(\pL+)?`, `((a)|(я))*`, `(я*)(a?)`, `(\pL*)(\d*)`, `\b(\w*)`, `(?m)^(\pL*)`, `(a*)$`, `(a?)(я?)(中?)`,
		`((?:я|a)*?)`, `(\PL*)`, `([^a]*)`, `(\pL+)\s(\pN+)`,
		`()[^\x00-\x{10FFFF}]|(b*)`} { // a Fail instruction in the pending start's walk
		cases = append(cases, tc{p, true})
	}
	byteAlpha := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("x"), []byte("y"), []byte("z"),
		[]byte(" "), []byte("1"), []byte("\n"), []byte("=")}
	uniAlpha := [][]byte{[]byte("a"), []byte("b"), []byte("я"), []byte("é"), []byte("中"), []byte("😀"), []byte(" "),
		[]byte("1"), []byte("\n"), {0xFF}, {0xC3}, {0xE4, 0xB8}}
	rnd := rand.New(rand.NewSource(3))
	for _, c := range cases {
		d, err := buildStreamGroups(sfProgTest(t, c.p, c.uni), 16384, declaredGroups(c.p))
		if err != nil {
			t.Fatalf("%q: %v", c.p, err)
		}
		re := regexp.MustCompile(c.p)
		// Go reads an invalid byte as U+FFFD: where the pattern can match
		// one, the inputs stay valid.
		valid := false
		for _, m := range re.FindAllStringIndex("�", -1) {
			valid = valid || m[1] > m[0]
		}
		alpha := byteAlpha
		if c.uni {
			alpha = uniAlpha
		}
		for k := 0; k < 300; k++ {
			var in []byte
			for j := rnd.Intn(10); j > 0; j-- {
				a := alpha[rnd.Intn(len(alpha))]
				if valid && !utf8.Valid(a) {
					a = []byte("b")
				}
				in = append(in, a...)
			}
			want := re.FindAllSubmatchIndex(in, -1)
			for cut := -1; cut <= len(in); cut++ {
				var cuts []int
				if cut >= 0 {
					cuts = []int{cut}
				}
				for _, armed := range []bool{false, true} {
					if got := sfGroups(d, in, cuts, armed); fmt.Sprint(got) != fmt.Sprint(want) {
						t.Fatalf("%q (unicode %v, armed %v) over %q cut %d: got %v want %v", c.p, c.uni, armed, in, cut, got, want)
					}
				}
			}
		}
	}
}

// A groups automaton with no capture slots is the find automaton: the same
// states and actions.
func TestStreamGroupsWithoutSlotsIsFind(t *testing.T) {
	for _, p := range []string{`a\w*z|a`, `(?:ab)*`, `\bfoo\b`} {
		pg := sfProgTest(t, p, false)
		f, err1 := buildStreamFind(pg, 4096, false)
		g, err2 := buildStreamGroups(pg, 4096, 1)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		if len(f.states) != len(g.states) || fmt.Sprint(f.actions) != fmt.Sprint(g.actions) || fmt.Sprint(f.trans) != fmt.Sprint(g.trans) {
			t.Errorf("%q: find %d states, groups without slots %d", p, len(f.states), len(g.states))
		}
	}
}
