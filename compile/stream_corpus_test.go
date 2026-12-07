package compile

import (
	"bufio"
	"compress/bzip2"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/qrdl/regexped/config"
)

// The streaming automata against the re2test corpora: every pattern built as
// a streaming find, a prefix match (TODO 146) and a set member, driven by the interpreter
// over every input — whole, cut once at every position (long inputs: at 16
// random positions), and in 1-byte chunks — with the notes armed from the
// first byte as well as unarmed, against Go's regexp where Go answers as the
// mode does (ASCII input in byte mode, valid UTF-8 in Unicode mode) and against
// the reference Pike VM (refFindAll) everywhere.
//
// The default run takes a sample; REGEXPED_STREAM_CORPUS=all runs every
// corpus whole (minutes), and also times the streaming compiles.

type corpusBlock struct {
	strs [][]byte
	pats []string
}

// readCorpus parses a re2test corpus file: blocks of `strings` then
// `regexps`, each a quoted line.
func readCorpus(t testing.TB, path string) []corpusBlock {
	f, err := os.Open(path)
	if err != nil {
		t.Skipf("corpus %s: %v", path, err)
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".bz2") {
		r = bzip2.NewReader(f)
	}
	var out []corpusBlock
	var cur *corpusBlock
	inStrings := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "strings":
			out = append(out, corpusBlock{})
			cur = &out[len(out)-1]
			inStrings = true
		case line == "regexps":
			inStrings = false
		case strings.HasPrefix(line, `"`) && cur != nil:
			q, err := strconv.Unquote(line)
			if err != nil {
				continue
			}
			if inStrings {
				cur.strs = append(cur.strs, []byte(q))
			} else {
				cur.pats = append(cur.pats, q)
			}
		}
	}
	return out
}

// corpusFiles is the corpora, each with whether it runs in Unicode mode.
// goRoot is the GOROOT of the go command on PATH, where Go's RE2 corpora
// are ("" when there is none: those corpora are then skipped).
func goRoot() string {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func corpusFiles() []struct {
	path string
	uni  bool
} {
	re2 := filepath.Join("..", "tools", "re2test")
	goroot := goRoot()
	return []struct {
		path string
		uni  bool
	}{
		{filepath.Join(goroot, "src", "regexp", "testdata", "re2-search.txt"), false},
		{filepath.Join(re2, "custom-tests.txt"), false},
		{filepath.Join(re2, "custom-tests-unicode.txt"), true},
		{filepath.Join(re2, "re2-adjusted.txt"), false},
		{filepath.Join(re2, "re2-unicode.txt"), true},
		{filepath.Join(goroot, "src", "regexp", "testdata", "re2-exhaustive.txt.bz2"), false},
		{filepath.Join(re2, "custom-sets.txt"), false},
		{filepath.Join(re2, "custom-sets-unicode.txt"), true},
	}
}

// corpusStats counts what a corpus run did.
type corpusStats struct {
	patterns, rows, drives, overLimit, unbounded, skipped int
	compile                                               time.Duration
	reasons                                               []string
}

// cutsFor are the cuttings an input is driven under: none, every single cut
// (or 16 random ones for a long input), and 1-byte chunks.
func cutsFor(n int, rnd *rand.Rand) [][]int {
	out := [][]int{nil}
	if n <= 64 {
		for c := 0; c <= n; c++ {
			out = append(out, []int{c})
		}
	} else {
		for k := 0; k < 16; k++ {
			out = append(out, []int{rnd.Intn(n + 1)})
		}
	}
	if n > 1 {
		ones := make([]int, n-1)
		for i := range ones {
			ones[i] = i + 1
		}
		out = append(out, ones)
	}
	return out
}

// goAgrees reports whether Go's regexp answers in for the mode.
func goAgrees(in []byte, uni bool) bool {
	if uni {
		return utf8.Valid(in)
	}
	return isASCII(in)
}

// streamProgFor resolves, parses and compiles pattern as a streaming entry
// would: Unicode mode when uni, else the pattern's own.
func streamProgFor(pattern string, uni bool) (resolvedProg, bool) {
	opts := CompileOptions{Unicode: uni}
	rp, err := resolvePattern(pattern, nil, &opts)
	if err != nil {
		return resolvedProg{}, false
	}
	if !rp.unicode() {
		// The byte-mode gate: a rune no byte can be is refused by compile.
		if re, err := syntax.Parse(pattern, syntax.Perl); err != nil {
			return resolvedProg{}, false
		} else if mp, _ := compileProg(resolvedTree{re: re, pm: progModeByte}); unsupportedRuneIn(pattern, mp.prog, false) >= 0 {
			return resolvedProg{}, false
		}
	}
	tr, err := rp.parse()
	if err != nil {
		return resolvedProg{}, false
	}
	pg, err := compileProg(tr)
	return pg, err == nil
}

func runCorpusPatterns(t *testing.T, blocks []corpusBlock, uni bool, sample int, st *corpusStats) {
	rnd := rand.New(rand.NewSource(7))
	seen := map[string]bool{}
	for bi, b := range blocks {
		if sample > 1 && bi%sample != 0 {
			continue
		}
		for _, p := range b.pats {
			if strings.Contains(p, `\C`) || seen[p] {
				continue
			}
			seen[p] = true
			pg, ok := streamProgFor(p, uni)
			if !ok {
				st.skipped++
				continue
			}
			st.patterns++
			limit := DefaultStreamMaxStatesFor(pg.unicode())
			t0 := time.Now()
			d, err := buildStreamFind(pg, limit, false)
			am, err2 := buildStreamFind(pg, limit, true)
			st.compile += time.Since(t0)
			if err != nil || err2 != nil {
				st.overLimit++
				st.reasons = append(st.reasons, fmt.Sprintf("%q: %v %v", p, err, err2))
				continue
			}
			if d.readPast() == streamReadPastUnbounded {
				st.unbounded++
			}
			var gore *regexp.Regexp
			var goAnch *regexp.Regexp
			if pg.unicode() || isASCIIString(p) {
				gore, _ = regexp.Compile(p)
				goAnch, _ = regexp.Compile(`\A(?:` + p + `)`)
			}
			for _, in := range b.strs {
				st.rows++
				want := refFindAll(pg.prog, pg.unicode(), in)
				if gore != nil && goAgrees(in, pg.unicode()) {
					var g [][2]int
					for _, m := range gore.FindAllIndex(in, -1) {
						g = append(g, [2]int{m[0], m[1]})
					}
					if !sameMatches(g, want) {
						t.Fatalf("reference disagrees with Go: %q over %q: ref %v go %v", p, in, want, g)
					}
				}
				for _, cuts := range cutsFor(len(in), rnd) {
					for _, armed := range []bool{false, true} {
						if armed && len(d.rows) == 0 {
							continue
						}
						st.drives++
						got, _ := sfAll(d, in, cuts, armed)
						if !sameMatches(got, want) {
							t.Fatalf("find %q (unicode %v, armed %v) over %q cuts %v: got %v want %v", p, pg.unicode(), armed, in, cuts, got, want)
						}
					}
					// The prefix match (TODO 146): the leftmost-first match anchored at 0.
					end, hit := refMatchAt(pg.prog, in, 0)
					got, _ := sfAll(am, in, cuts, false)
					if hit != (len(got) == 1) || hit && got[0][1] != end {
						t.Fatalf("prefix match %q over %q cuts %v: got %v want end %d (%v)", p, in, cuts, got, end, hit)
					}
					if goAnch != nil && goAgrees(in, pg.unicode()) {
						if m := goAnch.FindIndex(in); (m != nil) != hit || hit && m[1] != end {
							t.Fatalf("prefix-match reference disagrees with Go: %q over %q", p, in)
						}
					}
				}
			}
		}
	}
}

// DefaultStreamMaxStatesFor is max_states unset, by mode.
func DefaultStreamMaxStatesFor(unicode bool) int {
	return config.StreamingConfig{}.MaxStatesFor(unicode)
}

func isASCIIString(s string) bool { return isASCII([]byte(s)) }

func runCorpusSets(t *testing.T, blocks []corpusBlock, uni bool, sample, chunk int, st *corpusStats) {
	rnd := rand.New(rand.NewSource(11))
	for bi, b := range blocks {
		if sample > 1 && bi%sample != 0 {
			continue
		}
		var pats []string
		seen := map[string]bool{}
		for _, p := range b.pats {
			if strings.Contains(p, `\C`) || seen[p] {
				continue
			}
			if _, ok := streamProgFor(p, uni); !ok {
				continue
			}
			seen[p] = true
			pats = append(pats, p)
		}
		rnd.Shuffle(len(pats), func(i, j int) { pats[i], pats[j] = pats[j], pats[i] })
		for lo := 0; lo < len(pats); lo += chunk {
			members := pats[lo:min(lo+chunk, len(pats))]
			runOneSet(t, members, b.strs, uni, rnd, st)
		}
	}
}

func runOneSet(t *testing.T, pats []string, strs [][]byte, uni bool, rnd *rand.Rand, st *corpusStats) {
	var entries []config.PatternEntry
	for _, p := range pats {
		entries = append(entries, config.PatternEntry{Regexp: p})
	}
	tru := true
	sc := config.SetConfig{Name: "s", Find: "f", ScanAll: "sa", MatchAll: "ma", Patterns: config.PatternSelector{All: true},
		Streaming: config.StreamingConfig{On: true}}
	sc.Streaming.UnboundedBuffer, _ = config.ParseMemorySize("1MB")
	if uni {
		sc.Unicode = &tru
	}
	cfg := config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{sc}}
	members := sc.Members(cfg)
	if _, err := resolveSetMode(sc, members); err != nil {
		return // a byte-mode member beside a Unicode one
	}
	t0 := time.Now()
	ss, err := buildStreamSet(cfg, sc)
	st.compile += time.Since(t0)
	if err != nil {
		st.overLimit++
		st.reasons = append(st.reasons, err.Error())
		return
	}
	st.patterns += len(pats)
	sm, _ := resolveSetMode(sc, members)
	progs := make([]resolvedProg, len(pats))
	for i, p := range pats {
		tr, _ := sm.member(p).parse()
		progs[i], _ = compileProg(tr)
	}
	for _, in := range strs {
		st.rows++
		want := make([][][2]int, len(pats))
		for i := range pats {
			want[i] = refFindAll(progs[i].prog, progs[i].unicode(), in)
		}
		for _, cuts := range cutsFor(len(in), rnd) {
			st.drives++
			got := setFindAll(ss, len(pats), in, cuts, len(cuts) > 1)
			for i := range pats {
				if !sameMatches(got[i], want[i]) {
					t.Fatalf("set find member %q over %q cuts %v: got %v want %v (members %q)", pats[i], in, cuts, got[i], want[i], pats)
				}
			}
			found := setScan(ss, len(pats), in, cuts)
			for i := range pats {
				fe := refFirstEnd(progs[i].prog, progs[i].unicode(), in)
				if (found[i] >= 0) != (fe >= 0) || fe >= 0 && (found[i] < fe || found[i] > fe+pendRecordReadPast) {
					t.Fatalf("set scan member %q over %q cuts %v: found at %d, first end %d", pats[i], in, cuts, found[i], fe)
				}
			}
		}
		an := setAnchored(ss, len(pats), in)
		for i := range pats {
			if w := refFullMatch(progs[i].prog, in); an[i] != w {
				t.Fatalf("set match_all member %q over %q: got %v want %v", pats[i], in, an[i], w)
			}
		}
	}
}

// TestStreamCorpus: the sample, or every corpus with REGEXPED_STREAM_CORPUS=all.
func TestStreamCorpus(t *testing.T) {
	all := os.Getenv("REGEXPED_STREAM_CORPUS") == "all"
	for _, f := range corpusFiles() {
		base := filepath.Base(f.path)
		isSets := strings.Contains(base, "sets")
		big := strings.Contains(base, "exhaustive") || strings.Contains(base, "adjusted") || strings.Contains(base, "re2-unicode")
		sample := 1
		if !all {
			switch {
			case big:
				continue
			case strings.Contains(base, "custom-tests-unicode"), strings.Contains(base, "custom-sets-unicode"):
				sample = 7
			}
		}
		blocks := readCorpus(t, f.path)
		var st, ss corpusStats
		t0 := time.Now()
		if !isSets {
			runCorpusPatterns(t, blocks, f.uni, sample, &st)
		}
		runCorpusSets(t, blocks, f.uni, sample, 8, &ss)
		msg := fmt.Sprintf("%s: patterns %d rows %d drives %d over max_states %d unbounded %d skipped %d, stream compile %.1fs; "+
			"sets: members %d rows %d drives %d refused %d, compile %.1fs; wall %.1fs",
			filepath.Base(f.path), st.patterns, st.rows, st.drives, st.overLimit, st.unbounded, st.skipped, st.compile.Seconds(),
			ss.patterns, ss.rows, ss.drives, ss.overLimit, ss.compile.Seconds(), time.Since(t0).Seconds())
		t.Log(msg)
		for _, r := range append(st.reasons, ss.reasons...) {
			t.Log("  refused: " + r)
		}
		if all {
			fmt.Println("STREAMCORPUS " + msg)
		}
		if st.drives+ss.drives == 0 {
			t.Errorf("%s: no stream driven", f.path)
		}
	}
}

// TestStreamWAFCompileTime: the WAF config's 420 patterns built as streaming
// finds, timed — at the prototype's 2,048 cap (it measured 98 s, 39 over) and
// at the default max_states. REGEXPED_STREAM_WAF=1; needs waf/waf.yaml.
func TestStreamWAFCompileTime(t *testing.T) {
	if os.Getenv("REGEXPED_STREAM_WAF") == "" {
		t.Skip("REGEXPED_STREAM_WAF not set")
	}
	cfg, err := config.LoadConfig("../waf/waf.yaml")
	if err != nil {
		t.Skip(err)
	}
	for _, limit := range []int{2048, 0} {
		var total time.Duration
		var times []float64
		over, unb := 0, 0
		for _, re := range cfg.Patterns {
			rp, err := resolvePattern(re.Regexp, re.Unicode, &CompileOptions{ByteMode: re.IsByteMode()})
			if err != nil {
				t.Fatal(err)
			}
			tr, _ := rp.parse()
			pg, _ := compileProg(tr)
			lim := limit
			if lim == 0 {
				lim = DefaultStreamMaxStatesFor(pg.unicode())
			}
			t0 := time.Now()
			d, err := buildStreamFind(pg, lim, false)
			el := time.Since(t0)
			total += el
			times = append(times, el.Seconds())
			if err != nil {
				over++
				continue
			}
			if d.readPast() == streamReadPastUnbounded {
				unb++
			}
		}
		slices.Sort(times)
		q := func(f float64) float64 { return times[int(f*float64(len(times)-1))] }
		msg := fmt.Sprintf("WAF limit %d (0 = default): %d patterns, %d over, %d unbounded; build %.1fs (p50 %.2fs p90 %.2fs p99 %.2fs max %.2fs)",
			limit, len(cfg.Patterns), over, unb, total.Seconds(), q(.5), q(.9), q(.99), q(1))
		t.Log(msg)
		fmt.Println("STREAMWAF " + msg)
	}
}
