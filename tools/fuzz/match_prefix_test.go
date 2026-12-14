package fuzz

import (
	"errors"
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// matchPrefixCases are match_prefix patterns and inputs: leftmost-first
// choices (`a|ab`), a match decided long before the end, one that waits for
// the end, assertions at its end, captures, a Backtracking-only shape, and
// Unicode mode.
var matchPrefixCases = []struct {
	pat    string
	inputs []string
}{
	{`a|ab`, []string{"ab", "a", "b", "", "aab"}},
	{`ab|a`, []string{"ab", "a", "ac"}},
	{`a+`, []string{"aab", "aaa", "baa", ""}},
	{`a+?`, []string{"aab", "aaa"}},
	{`a(?:b*c)?`, []string{"abbbc", "abbb", "a", "ac", "x"}},
	{`[A-Z]+ /\S* HTTP/1\.[01]\r\n`, []string{"GET /index.html HTTP/1.1\r\nHost: x\r\n", "GET / HTTP/2\r\n", "get / HTTP/1.0\r\n"}},
	{`\x89PNG\r\n\x1a\n`, []string{"\x89PNG\r\n\x1a\nrest", "\x89PNG\r\n", "PNG"}},
	{`\w+\b`, []string{"hello world", "hello", " x"}},
	{`(?m)\w+$`, []string{"abc\ndef", "abc", "ab c"}},
	{`x*`, []string{"", "xxy", "y"}},
	{`(a)(b)?c`, []string{"abc", "ac", "abd"}},
	{`(a|ab)(c|bcd)(d*)`, []string{"abcd", "abcdd", "ab"}},
	{`(?:a*)*b`, []string{"aaab", "aaa", "b"}},
	{`\pL+`, []string{"Straße 42", "42", "été"}},
	{`[^,]*,`, []string{"a,b,c", "abc", ",x"}},
	// A quote left open: the `)` closing `\A(?:…)` must not land inside it.
	{`ab\Qc.d`, []string{"abc.dx", "abcxd", "ab"}},
	{`x|\Q)`, []string{")y", "xy", "y"}},
}

// prefixOracle is Go's `\A(?:pat)`, a quote pat leaves open closed first.
func prefixOracle(pat string) *regexp.Regexp {
	if config.EndsInQuote(pat) {
		pat += `\E`
	}
	return regexp.MustCompile(`\A(?:` + pat + `)`)
}

// TestMatchPrefixWholeInput: a match_prefix match_func is Go's FindIndex of
// `\A(?:regexp)` — the end of the leftmost-first match from the first byte —
// in a module alone, beside the entry's own (non-prefix) find_func, and in a
// config with a set selecting the pattern.
func TestMatchPrefixWholeInput(t *testing.T) {
	for _, c := range matchPrefixCases {
		oracle := prefixOracle(c.pat)
		find := regexp.MustCompile(c.pat)
		q := "'" + strings.ReplaceAll(c.pat, "'", "''") + "'"
		for _, cfg := range []struct {
			name string
			yml  string
		}{
			{"alone", "import_module: t\npatterns:\n  - regexp: " + q + "\n    match_func: m\n    match_prefix: true\n"},
			{"with find_func", "import_module: t\npatterns:\n  - regexp: " + q + "\n    match_func: m\n    match_prefix: true\n    find_func: f\n"},
			{"with a set", "import_module: t\npatterns:\n  - regexp: 'zz'\n    match_func: z\n  - regexp: " + q + "\n    name: p\n    match_func: m\n    match_prefix: true\n" +
				"sets:\n  - name: s\n    patterns: all\n    match_any: sa\n"},
		} {
			res, err := compileJob{Kind: jobStream, YAML: cfg.yml}.run()
			if err != nil {
				t.Fatalf("%s %q: %v", cfg.name, c.pat, err)
			}
			engine, _ := sharedEngine()
			mod, err := wasmtime.NewModule(engine, res.Wasm)
			if err != nil {
				t.Fatalf("%s %q: module: %v", cfg.name, c.pat, err)
			}
			d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
			for _, in := range c.inputs {
				m, done := d.instance()
				at, err := m.alloc(len(in) + 1)
				if err != nil {
					t.Fatal(err)
				}
				copy(m.Mem()[at:], in)
				got, err := m.Call("m", at, int32(len(in))) //nolint:gosec // short inputs
				if err != nil {
					t.Fatalf("%s %q over %q: %v", cfg.name, c.pat, in, err)
				}
				want := int64(-1)
				if loc := oracle.FindStringIndex(in); loc != nil {
					want = int64(loc[1])
				}
				if got != want {
					t.Errorf("%s: match_prefix %q over %q = %d, want %d", cfg.name, c.pat, in, got, want)
				}
				if strings.Contains(cfg.yml, "find_func: f") {
					r, err := m.Call("f", at, int32(len(in)), 0) //nolint:gosec // short inputs
					if err != nil {
						t.Fatalf("%s %q find over %q: %v", cfg.name, c.pat, in, err)
					}
					wantF := "-1"
					if loc := find.FindStringIndex(in); loc != nil {
						wantF = fmt.Sprint(int64(loc[0])<<32 | int64(loc[1]))
					}
					if fmt.Sprint(r) != wantF {
						t.Errorf("%s: find_func %q over %q = %d, want %s", cfg.name, c.pat, in, r, wantF)
					}
				}
				done()
			}
			mod.Close()
		}
	}
}

// TestMatchPrefixOneInstance drives a whole-input match_prefix match the way
// a stub does: ONE instance for every call, every input at the same address,
// beside a find_func whose searches keep a block. A match is one call per
// text, so nothing may carry from one call to the next: the module's default
// search state once did (a text of the previous one's length at the same
// address took its state: `(?:a|aa)*b|a` over a×399+b after two a×400
// answered 1, not 400), and so did the block a finished find iterator leaves
// named by the search global (the match hung, trapped, and wrote into it).
// Under the default engines and with every program Backtracking.
func TestMatchPrefixOneInstance(t *testing.T) {
	cases := append(slices.Clone(matchPrefixCases), struct {
		pat    string
		inputs []string
	}{`(?:a|aa)*b|a`, []string{strings.Repeat("a", 400), strings.Repeat("a", 399) + "b", strings.Repeat("a", 400)}})
	// mutate is in with its last byte changed: same length, other text.
	mutate := func(in string) string {
		if in == "" {
			return in
		}
		c := byte('b')
		if in[len(in)-1] == 'b' {
			c = 'c'
		}
		return in[:len(in)-1] + string(c)
	}
	for _, mode := range []struct {
		name, limit, neighbour, text string
	}{
		{"default engines", "", `[a-z]+@[a-z]+\.com`, "ab@cd.com xy@zw.com "},
		{"Backtracking", "max_dfa_states: 0\n", `(?:a|aa)*c|a`, strings.Repeat("a", 10)},
	} {
		for _, c := range cases {
			oracle := prefixOracle(c.pat)
			want := func(in string) int64 {
				if loc := oracle.FindStringIndex(in); loc != nil {
					return int64(loc[1])
				}
				return -1
			}
			q := "'" + strings.ReplaceAll(c.pat, "'", "''") + "'"
			yml := "import_module: t\n" + mode.limit + "patterns:\n  - regexp: '" + mode.neighbour + "'\n    find_func: f\n" +
				"  - regexp: " + q + "\n    match_func: m\n    match_prefix: true\n"
			res, err := compileJob{Kind: jobStream, YAML: yml}.run()
			if err != nil {
				t.Fatalf("%s %q: %v", mode.name, c.pat, err)
			}
			engine, _ := sharedEngine()
			mod, err := wasmtime.NewModule(engine, res.Wasm)
			if err != nil {
				t.Fatalf("%s %q: module: %v", mode.name, c.pat, err)
			}
			d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
			m, done := d.instance()
			ext := m.inst.GetExport(m.st, "regexped:search")
			if ext == nil || ext.Global() == nil {
				t.Fatalf("%s %q: the find keeps no search block, so the test checks nothing", mode.name, c.pat)
			}
			search := ext.Global()
			var seq []string
			for _, in := range append(slices.Clone(c.inputs), strings.Repeat(c.inputs[0], 40)) {
				seq = append(seq, in, in, mutate(in), in)
			}
			longest := 0
			for _, in := range seq {
				longest = max(longest, len(in))
			}
			at, err := m.alloc(longest + 1)
			if err != nil {
				t.Fatal(err)
			}
			call := func(what string, ptr int32, in string) {
				t.Helper()
				copy(m.Mem()[ptr:], in)
				got, err := m.Call("m", ptr, int32(len(in))) //nolint:gosec // short inputs
				if err != nil {
					t.Fatalf("%s: %s: match_prefix %q over %q: %v", mode.name, what, c.pat, in, err)
				}
				if got != want(in) {
					t.Errorf("%s: %s: match_prefix %q over %q = %d, want %d", mode.name, what, c.pat, in, got, want(in))
				}
			}
			for _, in := range seq {
				call("same address", at, in)
			}
			// A find drive as a stub runs it: the block named before every
			// call, and still named once the drive is over.
			blk, err := m.alloc(max(4096, longest+1))
			if err != nil {
				t.Fatal(err)
			}
			txt, err := m.alloc(len(mode.text))
			if err != nil {
				t.Fatal(err)
			}
			copy(m.Mem()[txt:], mode.text)
			for from, n := int32(0), 0; ; n++ {
				if err := search.Set(m.st, wasmtime.ValI32(blk)); err != nil {
					t.Fatal(err)
				}
				r, err := m.Call("f", txt, int32(len(mode.text)), from) //nolint:gosec // short text
				if err != nil {
					t.Fatalf("%s %q: find: %v", mode.name, c.pat, err)
				}
				if r < 0 || n > len(mode.text) {
					break
				}
				start, end := int32(r>>32), int32(r) //nolint:gosec // packed positions
				from = end
				if end == start {
					from++
				}
			}
			before := slices.Clone(m.Mem()[blk : blk+4096])
			for _, in := range seq {
				call("after a find, block left named", at, in)
			}
			if !slices.Equal(before, m.Mem()[blk:blk+4096]) {
				t.Errorf("%s %q: the match wrote into the finished find's search block", mode.name, c.pat)
			}
			// The input where that block was: memory a stub reuses once the
			// iterator is done.
			for _, in := range seq {
				call("input over the left block", blk, in)
			}
			if g := search.Get(m.st).I32(); g != blk {
				t.Errorf("%s %q: the match left the search global at %d, want %d (as it found it)", mode.name, c.pat, g, blk)
			}
			done()
			mod.Close()
		}
	}
}

// prefix drives the match_prefix stream fn over chunks — a step after every
// push, then finish — and returns its answer as a byte index of the input
// (-1: none). With r, it rebases after random pushes: below the keep count
// it must answer StreamBelowFloor, at or above it the answers move with the
// origin, which prefix undoes.
func (d *streamFuzzDrive) prefix(fn string, chunks [][]byte, r *rand.Rand) int64 {
	m, done := d.instance()
	defer done()
	s, err := streamstub.Open(m, fn, d.res.Streams[fn], m.alloc, d.opts.Options)
	if err != nil {
		d.t.Fatalf("%s open: %v", fn, err)
	}
	var got []int64
	pushed, origin := int64(0), int64(0) // origin: the input index of position 0
	take := func() {
		for o := s.Step(); ; o = s.Step() {
			switch o.Kind {
			case streamstub.Match:
				got = append(got, int64(o.Value)+origin)
				continue
			case streamstub.NeedInput:
				if int64(o.Value) > pushed {
					d.t.Fatalf("%s: keep count %d over the %d bytes pushed", fn, o.Value, pushed)
				}
				if r == nil || r.Intn(2) == 0 {
					return
				}
				if o.Value > 0 {
					var se *streamstub.Error
					if err := s.Rebase(o.Value - 1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
						d.t.Fatalf("%s: rebase(%d) under the keep count %d: %v", fn, o.Value-1, o.Value, err)
					}
				}
				y := o.Value + uint32(r.Intn(3)) //nolint:gosec // small
				if err := s.Rebase(y); err != nil {
					d.t.Fatalf("%s: rebase(%d) at the keep count %d: %v", fn, y, o.Value, err)
				}
				origin = pushed - int64(y)
			}
			return
		}
	}
	for _, ch := range chunks {
		complete, err := s.Push(ch)
		if err != nil {
			d.t.Fatalf("%s push: %v", fn, err)
		}
		pushed += int64(len(ch))
		take()
		if complete {
			break
		}
	}
	if err := s.Finish(); err != nil {
		d.t.Fatalf("%s finish: %v", fn, err)
	}
	take()
	switch len(got) {
	case 0:
		return -1
	case 1:
		return got[0]
	}
	d.t.Fatalf("%s: %d answers %v", fn, len(got), got)
	return 0
}

// TestMatchPrefixStream: a streaming match_prefix match_func answers Go's
// `\A(?:regexp)` end, over the whole input, 1-byte chunks and random cuts,
// rebased at random (at and below the keep count), its state block moved
// and its chunks overwritten.
func TestMatchPrefixStream(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, c := range matchPrefixCases {
		oracle := prefixOracle(c.pat)
		q := "'" + strings.ReplaceAll(c.pat, "'", "''") + "'"
		yml := "import_module: t\npatterns:\n  - regexp: " + q + "\n    match_func: m\n    match_prefix: true\n    streaming: true\n"
		res, err := compileJob{Kind: jobStream, YAML: yml}.run()
		if err != nil {
			t.Fatalf("%q: %v", c.pat, err)
		}
		if sz := res.Streams["m"]; !sz.Prefix {
			t.Fatalf("%q: not a prefix stream: %+v", c.pat, sz)
		}
		engine, _ := sharedEngine()
		mod, err := wasmtime.NewModule(engine, res.Wasm)
		if err != nil {
			t.Fatalf("%q: module: %v", c.pat, err)
		}
		inputs := append(slices.Clone(c.inputs), strings.Repeat(c.inputs[0], 40))
		for _, in := range inputs {
			want := int64(-1)
			if loc := oracle.FindStringIndex(in); loc != nil {
				want = int64(loc[1])
			}
			b := []byte(in)
			for k, chunks := range [][][]byte{{b}, streamOnes(b), streamCuts(r, b, 7), streamCuts(r, b, 7)} {
				var rr *rand.Rand
				d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
				if k > 0 {
					rr = r
					d.opts = streamFuzzOptions(r)
				}
				if got := d.prefix("m", chunks, rr); got != want {
					t.Errorf("match_prefix stream %q over %q in %d chunk(s), options %+v: %d, want %d", c.pat, in, len(chunks), d.opts.Options, got, want)
				}
			}
		}
		mod.Close()
	}
}
