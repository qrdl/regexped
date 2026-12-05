package fuzz

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"
	"testing"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// FuzzStreamCuts: STREAMS against Go. A pattern — or a set of three — from
// FuzzLongInput's generator, compiled with every stream it can have
// (find_func and match_func; a set's find, scan_any, scan_all, match_any and
// match_all), the input from the same generator pushed whole, one byte at a
// time and cut at random places, a find stream rebased at every NEED INPUT
// or never, under one of three settings (none, unbounded_buffer, and that
// with a small max_input_buffer, so pushes take only part of their chunk).
// Every answer is checked against Go's regexp over the whole input (in
// Unicode mode without U+FFFD, so an invalid byte matches nothing). A
// pattern a stream cannot be built for (over max_states, a read-past with no
// unbounded_buffer, a buffer under the bound) is skipped.
func FuzzStreamCuts(f *testing.F) {
	for _, seed := range []int64{1, 11, 21, 33, 44, 55} {
		for _, uni := range []bool{false, true} {
			f.Add(seed, uni, false)
			f.Add(seed, uni, true)
		}
	}
	f.Fuzz(func(t *testing.T, seed int64, uni, set bool) {
		defer func(v bool) { *unicodeMode = v }(*unicodeMode)
		*unicodeMode = uni
		defer func(v bool) { budgetByteMode = v }(budgetByteMode)
		budgetByteMode = true
		beginFuzzInput()
		r := rand.New(rand.NewSource(seed))
		g := longGen{r: r, uni: uni}
		n := 1
		if set {
			n = 3
		}
		var pats []string
		var parsed []*syntax.Regexp
		for tries := 0; len(pats) < n; tries++ {
			if tries == 50 {
				t.Skip()
			}
			p := g.alt(2)
			if len(p) > 60 || slices.Contains(pats, p) { // equal members are a load error
				continue
			}
			if _, err := regexp.Compile(p); err != nil {
				continue
			}
			tree, err := syntax.Parse(p, syntax.Perl)
			if err != nil {
				continue
			}
			if prog, err := syntax.Compile(tree.Simplify()); err != nil || len(prog.Inst) > maxNFAInsts() {
				continue
			}
			pats = append(pats, p)
			parsed = append(parsed, tree)
		}
		settings := []string{"true", "{unbounded_buffer: 64KiB}", "{unbounded_buffer: 64KiB, max_input_buffer: 256}"}
		setting := r.Intn(len(settings))
		limit := 0
		if setting == 2 {
			limit = 256
		}
		yml := streamFuzzConfig(pats, uni, set, settings[setting])
		res, err := streamCompile(yml)
		if err != nil {
			t.Skip()
		}
		engine, _ := sharedEngine()
		mod, err := wasmtime.NewModule(engine, res.Wasm)
		if err != nil {
			t.Fatalf("module: %v", err)
		}
		defer mod.Close()

		oracle := make([]*regexp.Regexp, len(pats))
		whole := make([]*regexp.Regexp, len(pats))
		for i, p := range pats {
			if uni {
				p = noReplacement(t, p)
			}
			oracle[i] = regexp.MustCompile(p)
			whole[i] = regexp.MustCompile(`\A(?:` + p + `)\z`)
		}
		for k := range 4 {
			i := k % len(pats)
			in := g.input(parsed[i], g.alphabet(parsed[i]), k%2 == 0)
			b := []byte(in)
			cuts := [][][]byte{{b}, streamOnes(b), streamCuts(r, b), streamCuts(r, b)}
			for c, chunks := range cuts {
				rebase := c%2 == 1
				d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, limit: limit, rebase: rebase}
				fail := func(what string, got, want any) {
					t.Errorf("%s: seed %d unicode=%v set=%v setting %s rebase=%v\n  patterns %q\n  input    %q\n  chunks   %d\n  got      %v\n  want     %v",
						what, seed, uni, set, settings[setting], rebase, pats, in, len(chunks), got, want)
				}
				if !set {
					var want [][3]uint32
					for _, m := range oracle[0].FindAllStringIndex(in, -1) {
						want = append(want, [3]uint32{0, uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
					}
					if got := d.find("f", chunks); fmt.Sprint(got) != fmt.Sprint(want) {
						fail("find_func", got, want)
					}
					var end []uint32
					if whole[0].MatchString(in) {
						end = []uint32{uint32(len(in))} //nolint:gosec // short inputs
					}
					if got := d.oneShot("m", chunks); fmt.Sprint(got) != fmt.Sprint(end) {
						fail("match_func", got, end)
					}
					continue
				}
				var want [][3]uint32
				var scan, anchored []uint32
				for id := range pats {
					for _, m := range oracle[id].FindAllStringIndex(in, -1) {
						want = append(want, [3]uint32{uint32(id), uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
					}
					if oracle[id].MatchString(in) {
						scan = append(scan, uint32(id)) //nolint:gosec // an id
					}
					if whole[id].MatchString(in) {
						anchored = append(anchored, uint32(id)) //nolint:gosec // an id
					}
				}
				if got := sortTriples(d.find("sf", chunks)); fmt.Sprint(got) != fmt.Sprint(sortTriples(want)) {
					fail("set find", got, sortTriples(want))
				}
				for _, c := range []struct {
					fn   string
					want []uint32
					any  bool
				}{{"ssa", scan, true}, {"ssl", scan, false}, {"sma", anchored, true}, {"sml", anchored, false}} {
					got := d.oneShot(c.fn, chunks)
					slices.Sort(got)
					switch {
					case c.any && (len(got) > 1 || (len(got) == 1) != (len(c.want) > 0) || len(got) == 1 && !slices.Contains(c.want, got[0])):
						fail(c.fn, got, fmt.Sprint("one of ", c.want))
					case !c.any && fmt.Sprint(got) != fmt.Sprint(c.want):
						fail(c.fn, got, c.want)
					}
				}
			}
		}
	})
}

// streamFuzzConfig is the YAML of one FuzzStreamCuts compile.
func streamFuzzConfig(pats []string, uni, set bool, setting string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	var b strings.Builder
	b.WriteString("import_module: t\npatterns:\n")
	for i, p := range pats {
		fmt.Fprintf(&b, "  - name: p%d\n    regexp: %s\n    unicode: %v\n", i, q(p), uni)
		if !set {
			fmt.Fprintf(&b, "    find_func: f\n    match_func: m\n    streaming: %s\n", setting)
		}
	}
	if set {
		fmt.Fprintf(&b, "sets:\n  - name: s\n    find: sf\n    scan_any: ssa\n    scan_all: ssl\n    match_any: sma\n    match_all: sml\n    patterns: all\n    unicode: %v\n    streaming: %s\n", uni, setting)
	}
	return b.String()
}

// streamCompile compiles yml in the compile child when the input is under
// the budget, here otherwise.
func streamCompile(yml string) (compileResult, error) {
	j := compileJob{Kind: jobStream, YAML: yml}
	if budgeted() {
		r, _, err := runBudgeted(j)
		return r, err
	}
	return j.run()
}

func streamOnes(b []byte) [][]byte {
	var out [][]byte
	for i := range b {
		out = append(out, b[i:i+1])
	}
	return out
}

// streamCuts is b cut at random places, empty chunks included.
func streamCuts(r *rand.Rand, b []byte) [][]byte {
	var out [][]byte
	for at := 0; at < len(b); {
		n := r.Intn(min(len(b)-at, 40) + 1)
		out = append(out, b[at:at+n])
		at += n
	}
	return out
}

func sortTriples(m [][3]uint32) [][3]uint32 {
	out := slices.Clone(m)
	sort.Slice(out, func(i, j int) bool {
		if out[i][0] != out[j][0] {
			return out[i][0] < out[j][0]
		}
		return out[i][1] < out[j][1]
	})
	return out
}

// streamFuzzDrive drives one compiled module's streams, each on a fresh
// instance.
type streamFuzzDrive struct {
	t      *testing.T
	engine *wasmtime.Engine
	mod    *wasmtime.Module
	res    compileResult
	limit  int
	rebase bool
}

func (d *streamFuzzDrive) instance() (*streamFuelModule, func()) {
	st := wasmtime.NewStore(d.engine)
	st.SetEpochDeadline(1 << 40)
	inst, err := wasmtime.NewInstance(st, d.mod, nil)
	if err != nil {
		d.t.Fatalf("instantiate: %v", err)
	}
	return &streamFuelModule{st: st, inst: inst, mem: inst.GetExport(st, "memory").Memory(), cur: int32((d.res.Top + 65535) &^ 65535)}, st.Close //nolint:gosec // a table top
}

// find is every result of the find stream fn over chunks, in stream
// positions from the input's start.
func (d *streamFuzzDrive) find(fn string, chunks [][]byte) [][3]uint32 {
	m, done := d.instance()
	defer done()
	s, err := streamstub.OpenFind(m, fn, d.res.Streams[fn], m.alloc, streamstub.FindOptions{Limit: d.limit})
	if err != nil {
		d.t.Fatalf("%s open: %v", fn, err)
	}
	var got [][3]uint32
	base, pushed := uint32(0), uint32(0)
	drain := func() {
		for {
			o, r, err := s.Step()
			if err != nil {
				d.t.Fatalf("%s step: %v", fn, err)
			}
			switch o.Kind {
			case streamstub.Match:
				got = append(got, [3]uint32{r.ID, r.Start + base, r.End + base})
				continue
			case streamstub.NeedInput:
				if d.rebase {
					if err := s.Rebase(o.Value); err != nil {
						d.t.Fatalf("%s rebase %d: %v", fn, o.Value, err)
					}
					base = pushed - o.Value
				}
			}
			return
		}
	}
	for _, ch := range chunks {
		for stalls := 0; ; {
			n, complete, err := s.Push(ch)
			if err != nil {
				d.t.Fatalf("%s push: %v", fn, err)
			}
			if complete {
				break
			}
			if n == 0 && len(ch) > 0 {
				if stalls++; stalls > 2 {
					d.t.Fatalf("%s: push takes nothing after a step", fn)
				}
			}
			ch = ch[n:]
			pushed += uint32(n) //nolint:gosec // short inputs
			drain()
			if len(ch) == 0 {
				break
			}
		}
	}
	if err := s.Finish(); err != nil {
		d.t.Fatalf("%s finish: %v", fn, err)
	}
	for {
		o, r, err := s.Step()
		if err != nil {
			d.t.Fatalf("%s step: %v", fn, err)
		}
		if o.Kind != streamstub.Match {
			break
		}
		got = append(got, [3]uint32{r.ID, r.Start + base, r.End + base})
	}
	return got
}

// oneShot is every answer of the one-shot stream fn over chunks: a step
// after every push, then finish and the rest.
func (d *streamFuzzDrive) oneShot(fn string, chunks [][]byte) []uint32 {
	m, done := d.instance()
	defer done()
	s, err := streamstub.Open(m, fn, d.res.Streams[fn], m.alloc, streamstub.Options{})
	if err != nil {
		d.t.Fatalf("%s open: %v", fn, err)
	}
	var got []uint32
	take := func() {
		for o := s.Step(); o.Kind == streamstub.Match; o = s.Step() {
			got = append(got, o.Value)
		}
	}
	for _, ch := range chunks {
		complete, err := s.Push(ch)
		if err != nil {
			d.t.Fatalf("%s push: %v", fn, err)
		}
		take()
		if complete {
			break
		}
	}
	if err := s.Finish(); err != nil {
		d.t.Fatalf("%s finish: %v", fn, err)
	}
	take()
	return got
}

// A set's find stream whose `next` call writes results and then meets a
// member's fatal answer (here the unbounded member past its unbounded_buffer)
// returns the results first and the fatal code on the next call: it returned
// the code at once, and the results it had written were lost.
func TestStreamSetFindResultsBeforeFatal(t *testing.T) {
	const yml = `import_module: t
patterns:
  - name: b
    regexp: 'b'
  - name: a
    regexp: 'a\w*z|a'
sets:
  - name: s
    find: sf
    patterns: all
    streaming: {unbounded_buffer: 32, results_per_call: 8}
`
	res, err := compileJob{Kind: jobStream, YAML: yml}.run()
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, res.Wasm)
	if err != nil {
		t.Fatalf("module: %v", err)
	}
	defer mod.Close()
	d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
	m, done := d.instance()
	defer done()
	s, err := streamstub.OpenFind(m, "sf", res.Streams["sf"], m.alloc, streamstub.FindOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Push([]byte("b b b " + strings.Repeat("a", 100))); err != nil {
		t.Fatal(err)
	}
	var got []streamstub.Result
	var se *streamstub.Error
	for {
		o, r, err := s.Step()
		if err != nil {
			if !errors.As(err, &se) || se.Code != abi.StreamUnboundedBufferCap {
				t.Fatalf("step: %v, want the unbounded_buffer cap", err)
			}
			break
		}
		if o.Kind != streamstub.Match {
			t.Fatalf("step: %+v before the unbounded_buffer cap", o)
		}
		got = append(got, r)
	}
	want := []streamstub.Result{{ID: 0, Start: 0, End: 1}, {ID: 0, Start: 2, End: 3}, {ID: 0, Start: 4, End: 5}}
	if !slices.Equal(got, want) {
		t.Errorf("results before the error: %v, want %v", got, want)
	}
}

// A match_func stream walks 8 bytes between dead tests and crosses a run that
// keeps it in one looping state with a SIMD probe, the last 1-15 bytes of a
// chunk with one masked probe over the 16 bytes ending at the chunk's end —
// not when that address is under 16, as a chunk at address 0 is (a JS stub's
// input sits there). Every chunk size around those edges, chunks at address 0
// and at 70,000, inputs left at every position by a byte that ends the run
// (or kills the match): each answer is Go's whole-input match.
func TestStreamMatchLoopSkipChunks(t *testing.T) {
	type tc struct {
		pat  string
		good string // matches; long runs in the looping state
		bad  []byte // put at each position in turn
	}
	csv := strings.Repeat("alpha beta,gamma delta epsilon,zeta eta theta iota kappa\n", 3)
	cases := []tc{
		{`(?:[^,\n]*(?:,[^,\n]*)*\n)*`, csv, []byte{'\n', 'x', 0}},
		{`"(?:[^"\\]|\\.)*"`, `"` + strings.Repeat(`plain text \n then more plain text and \"quotes\" `, 3) + `"`, []byte{'"', '\\', 'q'}},
		{`[^\x00-\x08\x0e-\x1f]*`, strings.Repeat("no control bytes in this text at all, ", 5), []byte{0x01, 'a'}},
		{`a[^z]*z`, "a" + strings.Repeat("everything but the last letter ", 5) + "z", []byte{'z', 'q'}},
		{`(?:\d{4}-\d\d-\d\d [^\n]*\n)*`, strings.Repeat("2026-12-05 INFO a long log line with words and numbers 12345\n", 3), []byte{'\n', 'x'}},
	}
	engine := wasmtime.NewEngine()
	sizes := []int{1, 2, 3, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 64, 100, 1000, 1 << 20}
	for _, c := range cases {
		re := regexp.MustCompile(`\A(?:` + c.pat + `)\z`)
		w, _, err := compile.Compile([]config.PatternEntry{{Regexp: c.pat, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}}}, 1<<17, true)
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		mod, err := wasmtime.NewModule(engine, w)
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		st := wasmtime.NewStore(engine)
		inst, err := wasmtime.NewInstance(st, mod, nil)
		if err != nil {
			t.Fatal(err)
		}
		mem := inst.GetExport(st, "memory").Memory()
		open, push, finish := inst.GetFunc(st, "m_open"), inst.GetFunc(st, "m_push"), inst.GetFunc(st, "m_finish")
		const blk, out = 100000, 100100
		run := func(in []byte, size int, at int) bool {
			if r, err := open.Call(st, blk, 64); err != nil || r.(int32) != 0 {
				t.Fatalf("open: %v %v", r, err)
			}
			for p := 0; p < len(in); p += size {
				ch := in[p:min(p+size, len(in))]
				copy(mem.UnsafeData(st)[at:], ch)
				r, err := push.Call(st, blk, int32(at), int32(len(ch)), out) //nolint:gosec // short
				if err != nil {
					t.Fatal(err)
				}
				if s := int32(r.(int64) >> 32); s == abi.StreamComplete {
					break
				} else if s != 0 {
					t.Fatalf("push: status %d", s)
				}
			}
			r, err := finish.Call(st, blk, out)
			if err != nil {
				t.Fatal(err)
			}
			if uint32(r.(int64)) == 0 {
				return false
			}
			if e := binary.LittleEndian.Uint32(mem.UnsafeData(st)[out:]); int(e) != len(in) {
				t.Fatalf("%s: end %d, want %d", c.pat, e, len(in))
			}
			return true
		}
		inputs := [][]byte{[]byte(c.good)}
		for i := range len(c.good) {
			for _, b := range c.bad {
				in := []byte(c.good)
				in[i] = b
				inputs = append(inputs, in)
			}
		}
		for _, in := range inputs {
			want := re.Match(in)
			for _, size := range sizes {
				for _, at := range []int{0, 3, 70000} {
					if got := run(in, size, at); got != want {
						t.Fatalf("%s over %q, chunks of %d at %d: %v, want %v", c.pat, in, size, at, got, want)
					}
				}
			}
		}
	}
}
