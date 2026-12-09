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
// (find_func, match_func, and match_func with match_prefix on a second entry;
// a set's find, scan_any, scan_all, match_any and match_all), the input from
// the same generator pushed whole, one byte at a time and cut at random
// places, a find stream rebased at every NEED INPUT or never (a match_prefix
// stream at random ones, below its keep count too), under one of three settings (none, unbounded_buffer, and that
// with a small max_input_buffer, so pushes take only part of their chunk).
// Every drive but the first takes random memory switches as a stub's caller
// may cause them (streamFuzzOptions: the state block, the input buffer and
// the notes moved, the caller's buffer overwritten after a push) and arms a
// find stream's notes from its first byte at random. Every answer is checked
// against Go's regexp over the whole input (in Unicode mode without U+FFFD,
// so an invalid byte matches nothing). A pattern a stream cannot be built for
// (over max_states, a read-past with no unbounded_buffer, a buffer under the
// bound) is skipped.
func FuzzStreamCuts(f *testing.F) {
	for _, seed := range []int64{1, 11, 21, 33, 44, 55} {
		for _, uni := range []bool{false, true} {
			f.Add(seed, uni, false)
			f.Add(seed, uni, true)
		}
	}
	f.Fuzz(func(t *testing.T, seed int64, uni, set bool) {
		streamFuzzCase(t, seed, uni, set, false)
	})
}

// FuzzStreamLong: FuzzStreamCuts over LONG inputs, 1-32 KB of the generator's
// inputs end to end, cut into chunks of up to 64 bytes or up to 4 KB, under
// unbounded_buffer caps of 32 B, 256 B, 8 KiB, and 8 KiB with max_input_buffer
// 9 KiB: what a short input never reaches — a kept stretch past its cap
// (the stream's −15, checked to come only from a stream with notes, after
// more bytes than the cap, and with every result before it right), notes
// grown over many records, the input buffer moved and grown many times.
func FuzzStreamLong(f *testing.F) {
	for _, seed := range []int64{2, 12, 22, 34, 45, 56} {
		for _, uni := range []bool{false, true} {
			f.Add(seed, uni, false)
			f.Add(seed, uni, true)
		}
	}
	f.Fuzz(func(t *testing.T, seed int64, uni, set bool) {
		streamFuzzCase(t, seed, uni, set, true)
	})
}

// streamFuzzSetting is one `streaming:` value of a fuzz case: limit is its
// max_input_buffer (0: none), ubuf its unbounded_buffer (0: none).
type streamFuzzSetting struct {
	yaml        string
	limit, ubuf int
}

// streamFuzzCase is one case of FuzzStreamCuts (long: FuzzStreamLong).
func streamFuzzCase(t *testing.T, seed int64, uni, set, long bool) {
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
	settings := []streamFuzzSetting{
		{yaml: "true"},
		{yaml: "{unbounded_buffer: 64KiB}", ubuf: 64 << 10},
		{yaml: "{unbounded_buffer: 64KiB, max_input_buffer: 256}", limit: 256, ubuf: 64 << 10},
	}
	if long {
		settings = []streamFuzzSetting{
			{yaml: "true"},
			{yaml: "{unbounded_buffer: 32}", ubuf: 32},
			{yaml: "{unbounded_buffer: 256}", ubuf: 256},
			{yaml: "{unbounded_buffer: 8KiB}", ubuf: 8 << 10},
			{yaml: "{unbounded_buffer: 8KiB, max_input_buffer: 9KiB}", limit: 9 << 10, ubuf: 8 << 10},
		}
	}
	setting := settings[r.Intn(len(settings))]
	yml := streamFuzzConfig(pats, uni, set, setting.yaml)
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
	prefix := make([]*regexp.Regexp, len(pats))
	for i, p := range pats {
		if uni {
			p = noReplacement(t, p)
		}
		oracle[i] = regexp.MustCompile(p)
		whole[i] = regexp.MustCompile(`\A(?:` + p + `)\z`)
		prefix[i] = regexp.MustCompile(`\A(?:` + p + `)`)
	}
	inputs := 4
	if long {
		inputs = 2
	}
	for k := range inputs {
		var in string
		if long {
			in = streamLongInput(g, parsed)
		} else {
			i := k % len(pats)
			in = g.input(parsed[i], g.alphabet(parsed[i]), k%2 == 0)
		}
		b := []byte(in)
		cuts := [][][]byte{{b}, streamOnes(b), streamCuts(r, b, 40), streamCuts(r, b, 40)}
		if long {
			cuts = [][][]byte{{b}, streamCuts(r, b, 64), streamCuts(r, b, 4096), streamCuts(r, b, 64)}
		}
		for c, chunks := range cuts {
			rebase := c%2 == 1
			var opts streamstub.FindOptions
			if c > 0 {
				opts = streamFuzzOptions(r)
			}
			opts.Limit = setting.limit
			d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: opts, ubuf: setting.ubuf, rebase: rebase}
			shown := in
			if len(shown) > 400 {
				shown = shown[:200] + "…" + shown[len(shown)-200:]
			}
			fail := func(what string, got, want any) {
				t.Errorf("%s: seed %d unicode=%v set=%v long=%v setting %s rebase=%v options %+v\n  patterns %q\n  input    %q (%d bytes)\n  chunks   %d\n  got      %v\n  want     %v",
					what, seed, uni, set, long, setting.yaml, rebase, opts, pats, shown, len(in), len(chunks), got, want)
			}
			if !set {
				var want [][3]uint32
				for _, m := range oracle[0].FindAllStringIndex(in, -1) {
					want = append(want, [3]uint32{0, uint32(m[0]), uint32(m[1])}) //nolint:gosec // inputs under 4 GiB
				}
				got, capped := d.find("f", chunks)
				if !streamFindAgrees(got, want, capped) {
					fail("find_func", got, want)
				}
				var end []uint32
				if whole[0].MatchString(in) {
					end = []uint32{uint32(len(in))} //nolint:gosec // inputs under 4 GiB
				}
				if got := d.oneShot("m", chunks); fmt.Sprint(got) != fmt.Sprint(end) {
					fail("match_func", got, end)
				}
				pend := int64(-1)
				if loc := prefix[0].FindStringIndex(in); loc != nil {
					pend = int64(loc[1])
				}
				var rr *rand.Rand
				if rebase {
					rr = r
				}
				if got := d.prefix("mp", chunks, rr); got != pend {
					fail("match_func (match_prefix)", got, pend)
				}
				continue
			}
			var want [][3]uint32
			var scan, anchored []uint32
			for id := range pats {
				for _, m := range oracle[id].FindAllStringIndex(in, -1) {
					want = append(want, [3]uint32{uint32(id), uint32(m[0]), uint32(m[1])}) //nolint:gosec // inputs under 4 GiB
				}
				if oracle[id].MatchString(in) {
					scan = append(scan, uint32(id)) //nolint:gosec // an id
				}
				if whole[id].MatchString(in) {
					anchored = append(anchored, uint32(id)) //nolint:gosec // an id
				}
			}
			got, capped := d.find("sf", chunks)
			if !streamFindAgrees(sortTriples(got), sortTriples(want), capped) {
				fail("set find", sortTriples(got), sortTriples(want))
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
}

// streamFuzzOptions is a random choice of the memory switches a stub's
// caller may cause, and of notes armed from the first byte (a `find`
// stream's; a one-shot stream takes MoveState and Overwrite only).
func streamFuzzOptions(r *rand.Rand) streamstub.FindOptions {
	bits := r.Intn(32)
	return streamstub.FindOptions{
		Options:   streamstub.Options{MoveState: bits&1 != 0, Overwrite: bits&2 != 0},
		MoveInput: bits&4 != 0,
		MoveNotes: bits&8 != 0,
		Armed:     bits&16 != 0,
	}
}

// streamLongInput is 1-32 KB of the generator's inputs end to end, each
// walking one of the patterns (half of them with witnesses).
func streamLongInput(g longGen, parsed []*syntax.Regexp) string {
	n := (1 << 10) << g.r.Intn(5)
	n += g.r.Intn(n)
	var b strings.Builder
	for b.Len() < n {
		re := parsed[g.r.Intn(len(parsed))]
		b.WriteString(g.input(re, g.alphabet(re), g.r.Intn(2) == 0))
	}
	return b.String()
}

// streamFindAgrees reports whether a find stream's results got are Go's
// want — or, when the stream stopped at its unbounded_buffer cap (capped),
// each pattern's results a prefix of its own in want. got and want are in
// the same order: a pattern's, or a set's by id.
func streamFindAgrees(got, want [][3]uint32, capped bool) bool {
	if !capped {
		return fmt.Sprint(got) == fmt.Sprint(want)
	}
	for i := 0; i < len(got); {
		id := got[i][0]
		j := i
		for j < len(got) && got[j][0] == id {
			j++
		}
		k := slices.IndexFunc(want, func(w [3]uint32) bool { return w[0] == id })
		if k < 0 || k+j-i > len(want) || !slices.Equal(got[i:j], want[k:k+j-i]) {
			return false
		}
		i = j
	}
	return true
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
			fmt.Fprintf(&b, "  - regexp: %s\n    unicode: %v\n    match_func: mp\n    match_prefix: true\n    streaming: true\n", q(p), uni)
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

// streamCuts is b cut at random places into chunks of up to max bytes,
// empty chunks included.
func streamCuts(r *rand.Rand, b []byte, max int) [][]byte {
	var out [][]byte
	for at := 0; at < len(b); {
		n := r.Intn(min(len(b)-at, max) + 1)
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
// instance, with opts (a one-shot stream its Options); ubuf is the entry's
// unbounded_buffer (0: none).
type streamFuzzDrive struct {
	t      *testing.T
	engine *wasmtime.Engine
	mod    *wasmtime.Module
	res    compileResult
	opts   streamstub.FindOptions
	ubuf   int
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
// positions from the input's start; capped: the stream stopped at its
// unbounded_buffer cap (−15), which only a stream with notes may answer,
// and only after more bytes than the cap. An armed stream with notes that
// never asks for them fails the test.
func (d *streamFuzzDrive) find(fn string, chunks [][]byte) (got [][3]uint32, capped bool) {
	m, done := d.instance()
	defer done()
	size := d.res.Streams[fn]
	s, err := streamstub.OpenFind(m, fn, size, m.alloc, d.opts)
	if err != nil {
		d.t.Fatalf("%s open: %v", fn, err)
	}
	base, pushed := uint32(0), uint32(0)
	stepped := false
	// stop reports whether err is the unbounded_buffer cap, failing the
	// test when it is anything else or comes where it cannot.
	stop := func(what string, err error) bool {
		var se *streamstub.Error
		if !errors.As(err, &se) || se.Code != abi.StreamUnboundedBufferCap {
			d.t.Fatalf("%s %s: %v", fn, what, err)
		}
		if size.NotesMax == 0 || d.ubuf == 0 || int(pushed) <= d.ubuf {
			d.t.Fatalf("%s %s: the unbounded_buffer cap after %d bytes (unbounded_buffer %d, notes %d)", fn, what, pushed, d.ubuf, size.NotesMax)
		}
		return true
	}
	drain := func() bool {
		for {
			o, r, err := s.Step()
			stepped = true
			if err != nil {
				return stop("step", err)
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
			return false
		}
	}
	for _, ch := range chunks {
		for stalls := 0; ; {
			// A copy: an Overwrite drive changes the chunk push was given.
			n, complete, err := s.Push(slices.Clone(ch))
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
			pushed += uint32(n) //nolint:gosec // inputs under 4 GiB
			if drain() {
				return got, true
			}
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
		stepped = true
		if err != nil {
			return got, stop("step after finish", err)
		}
		if o.Kind != streamstub.Match {
			break
		}
		got = append(got, [3]uint32{r.ID, r.Start + base, r.End + base})
	}
	if d.opts.Armed && size.NotesMax > 0 && stepped && s.NotesAsked == 0 {
		d.t.Errorf("%s: an armed stream with notes never asked for them", fn)
	}
	return got, false
}

// oneShot is every answer of the one-shot stream fn over chunks: a step
// after every push, then finish and the rest.
func (d *streamFuzzDrive) oneShot(fn string, chunks [][]byte) []uint32 {
	m, done := d.instance()
	defer done()
	s, err := streamstub.Open(m, fn, d.res.Streams[fn], m.alloc, d.opts.Options)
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

// A set's scan_any stream over SEVERAL existence products walks a push in
// 4 KiB strides, every product a stride before the next. Three products
// (max_states 32), one member matching at stride edges, in a later stride,
// across one, in the short last one, after an earlier product's attempt
// alive across an edge, or none: pushed whole and in chunks around the
// stride, the answer is Go's.
func TestStreamScanAnyStrides(t *testing.T) {
	regexps := []string{`ab{0,9}c`, `xy{0,9}z`, `pq{0,9}r`}
	bcfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", ScanAny: "ssa", Regexps: regexps,
		Streaming: config.StreamingConfig{On: true, MaxStates: 32}}}}
	rep := &compile.Reporter{}
	if _, err := compile.CompileModule(bcfg, rep); err != nil {
		t.Fatal(err)
	}
	var report strings.Builder
	if err := rep.Write(&report, compile.VerboseFull, compile.VerbosePlain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.String(), "existence products (3)") {
		t.Fatalf("not three products, no strides:\n%s", report.String())
	}
	const yml = `import_module: t
sets:
  - name: s
    scan_any: ssa
    regexps: ['ab{0,9}c', 'xy{0,9}z', 'pq{0,9}r']
    streaming: {max_states: 32}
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
	oracle := make([]*regexp.Regexp, len(regexps))
	for i, p := range regexps {
		oracle[i] = regexp.MustCompile(p)
	}
	const n = 2*4096 + 1000 // a short last stride
	put := func(in []byte, at int, s string) []byte { copy(in[at:], s); return in }
	filler := func() []byte { return []byte(strings.Repeat("k", n)) }
	var inputs [][]byte
	for _, m := range []string{"abbbc", "xyyyz", "pqqqr"} {
		for _, at := range []int{0, 4091, 4094, 4096, 8189, 8192, n - 5} {
			inputs = append(inputs, put(filler(), at, m))
		}
	}
	inputs = append(inputs,
		filler(),
		put(filler(), n-5, "pqqqq"), // an attempt alive at the end
		put(put(filler(), 4090, "abbbbbb"), 8500, "pqr"), // product 0 alive across an edge, then dead
		put(put(filler(), 4094, "xyy"), 9000, "pqqr"),
		put(put(filler(), 100, "pqr"), 8300, "abc"), // two members
	)
	for _, in := range inputs {
		var want []uint32
		for id, re := range oracle {
			if re.Match(in) {
				want = append(want, uint32(id)) //nolint:gosec // an id
			}
		}
		for _, size := range []int{n, 4096, 4097, 5000, 100, 1} {
			var chunks [][]byte
			for p := 0; p < len(in); p += size {
				chunks = append(chunks, in[p:min(p+size, len(in))])
			}
			got := d.oneShot("ssa", chunks)
			if len(got) > 1 || (len(got) == 1) != (len(want) > 0) || len(got) == 1 && !slices.Contains(want, got[0]) {
				t.Fatalf("scan_any in chunks of %d, matches at %v: %v, want one of %v", size, matchSpots(oracle, in), got, want)
			}
		}
	}
}

// matchSpots is every member's matches over in, for a failure message.
func matchSpots(oracle []*regexp.Regexp, in []byte) [][]int {
	var out [][]int
	for _, re := range oracle {
		out = append(out, re.FindAllIndex(in, -1)...)
	}
	return out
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

// A find stream's LOOP SKIPS (compile/stream_loop_skip.go): a state an attempt
// loops in crosses its run with a SIMD probe, 16 bytes at a time — a quiet
// loop to the first byte that leaves it (one that leaves it only before
// certain bytes is crossed with the byte after it), a recording loop to its
// last byte — and the last 1-15 bytes of what was pushed with one masked
// probe. Inputs with long runs, left at every position by each byte that
// ends a run or is part of the pattern's literal, in chunks of every size
// around a probe, rebased or not, as a pattern, as a set member and in a
// set's lockstep product: every result is Go's.
func TestStreamFindLoopSkipChunks(t *testing.T) {
	type tc struct {
		pat  string
		good string
		bad  []byte // put at each position in turn
	}
	logText := "2026-12-06 web-1 INFO  GET /api/v1/users status=200 took 12ms client=10.0.0.1\n" +
		"2026-12-06 web-2 ERROR connection refused by the upstream server: E ER ERR ERRO\n" +
		"2026-12-06 web-1 DEBUG nothing here\n"
	csvText := "1001,Alice Brown,alice@example.com,active,12.50\n1002,Bob Smith,bob@example.org,failed,7.25\n" +
		"1003,\"Carol, Jones\",carol@example.net,failed,100.00\n"
	cases := []tc{
		{`(?m)^[^\n]* ERROR [^\n]*`, logText, []byte{'\n', ' ', 'E', 'R'}},
		{`(?m)^[0-9]+,[^,\n]*,[^,\n]*,failed,[^\n]*`, csvText, []byte{'\n', ',', 'f', '7'}},
		{`"?[0-9]+"?,[^,\n]+,[^\n]+`, csvText, []byte{'\n', ',', '"'}},
		{`(?s)BEGIN.*?END`, "x BEGIN " + strings.Repeat("some text with E and EN and BEGIN inside ", 3) + "END y BEGIN END", []byte{'E', 'N', 'D'}},
		{`<[^>]*>`, "a <" + strings.Repeat("tag with attributes and words ", 3) + "> b <c> " + strings.Repeat("d", 40), []byte{'<', '>'}},
		{`--[^\n]*`, "select 1 -- " + strings.Repeat("a comment that goes on ", 4) + "\nselect 2 - 3 --x\n", []byte{'\n', '-'}},
		{`(?m)^\S+ \S+ INFO Account \w+ activated$`, logText + "2026-12-06 web-3 INFO Account alice_1 activated\nx y INFO Account b activated\n", []byte{'\n', ' ', 'I'}},
	}
	engine, _ := sharedEngine()
	sizes := []int{1, 2, 7, 15, 16, 17, 18, 31, 32, 33, 64, 1 << 20}
	fixed := func(b []byte, size int) [][]byte {
		var out [][]byte
		for p := 0; p < len(b); p += size {
			out = append(out, b[p:min(p+size, len(b))])
		}
		return out
	}
	setting := "" // a streaming setting of its own for the runs that follow
	run := func(name string, pats []string, fn string, set bool, limit int, inputs [][]byte) {
		var res compileResult
		var err error
		settings := []string{"true", "{unbounded_buffer: 64KiB}"}
		if limit > 0 {
			settings = []string{fmt.Sprintf("{max_input_buffer: %d}", limit)}
		}
		if setting != "" {
			settings = []string{setting}
		}
		for _, setting := range settings {
			if res, err = streamCompile(streamFuzzConfig(pats, false, set, setting)); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		mod, err := wasmtime.NewModule(engine, res.Wasm)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer mod.Close()
		oracle := make([]*regexp.Regexp, len(pats))
		for i, p := range pats {
			oracle[i] = regexp.MustCompile(p)
		}
		for _, in := range inputs {
			var want [][3]uint32
			for id, re := range oracle {
				for _, m := range re.FindAllIndex(in, -1) {
					want = append(want, [3]uint32{uint32(id), uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
				}
			}
			want = sortTriples(want)
			for _, size := range sizes {
				for _, rebase := range []bool{false, true} {
					d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: streamstub.FindOptions{Limit: limit}, rebase: rebase}
					if found, _ := d.find(fn, fixed(in, size)); fmt.Sprint(sortTriples(found)) != fmt.Sprint(want) {
						t.Fatalf("%s over %q, chunks of %d, rebase %v:\n  got  %v\n  want %v", name, in, size, rebase, sortTriples(found), want)
					}
				}
			}
		}
	}
	mutated := func(c tc) [][]byte {
		inputs := [][]byte{[]byte(c.good)}
		for i := range len(c.good) {
			for _, b := range c.bad {
				in := []byte(c.good)
				in[i] = b
				inputs = append(inputs, in)
			}
		}
		return inputs
	}
	for _, c := range cases {
		run(c.pat, []string{c.pat}, "f", false, 0, mutated(c))
	}
	// As set members, side by side and in a product.
	run("a set", []string{cases[0].pat, cases[1].pat, cases[5].pat}, "sf", true, 0,
		append(mutated(tc{good: logText + csvText, bad: []byte{'\n', ' '}}), mutated(tc{good: cases[5].good, bad: []byte{'-'}})...))
	// Lockstep products whose loops take skips: whole-line patterns, and
	// column patterns; then with one result a call, so the results buffer
	// is full at the very step that enters a loop.
	lines := []string{`(?m)^[^\n]* ERROR [^\n]*`, `(?m)^[^\n]* DEBUG [^\n]*`, `(?m)^[^\n]*refused[^\n]*`}
	columns := []string{`(?m)^[^,\n]*,`, `(?m)^[^,\n]*,[^,\n]*,[^,\n]*,`}
	for _, setting = range []string{"", "{results_per_call: 1}"} {
		run("a product of line patterns", lines, "sf", true, 0, mutated(tc{good: logText, bad: []byte{'\n', ' ', 'E', 'r'}}))
		run("a product of column patterns", columns, "sf", true, 0, mutated(tc{good: csvText, bad: []byte{'\n', ','}}))
	}
	setting = ""
	// A recording run far longer than max_input_buffer: the module needs the
	// input only from the recorded match's end, which a recording skip has
	// to leave where the walk would — at the run's last byte — or the buffer
	// fills with bytes the module still asks for and the stream stops.
	long := []byte("select 1 -- " + strings.Repeat("a comment that goes on and on ", 100) + "\nselect 2 --" + strings.Repeat("x", 700))
	run("a long recording run", []string{`--[^\n]*`}, "f", false, 256, [][]byte{long})
	run("a long line", []string{`(?m)^[^\n]* ERROR [^\n]*`}, "f", false, 256,
		[][]byte{[]byte("a ERROR " + strings.Repeat("the rest of a long line ", 100) + "\nb\n")})
}

// A RECORDING loop skip leaves the recorded match's end where the walk would:
// at the run's last byte. The module needs its input only from there
// (`_discardable`), so inside a long recording run it needs one byte of what
// was pushed, whatever the chunk size — not the whole chunk, which is what a
// skip that crossed the run's records without redoing the last would ask the
// caller to keep.
func TestStreamFindRecordSkipKeepsEnd(t *testing.T) {
	res, err := streamCompile(streamFuzzConfig([]string{`--[^\n]*`}, false, false, "true"))
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, res.Wasm)
	if err != nil {
		t.Fatal(err)
	}
	defer mod.Close()
	in := []byte("select 1 -- " + strings.Repeat("a comment that goes on and on ", 200))
	for _, size := range []int{17, 64, 100, 1000} {
		d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
		m, done := d.instance()
		s, err := streamstub.OpenFind(m, "f", res.Streams["f"], m.alloc, streamstub.FindOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for p := 0; p < len(in); p += size {
			ch := in[p:min(p+size, len(in))]
			if n, _, err := s.Push(ch); err != nil || n != len(ch) {
				t.Fatalf("push: %d of %d, %v", n, len(ch), err)
			}
			if o, _, err := s.Step(); err != nil || o.Kind != streamstub.NeedInput {
				t.Fatalf("step: %+v, %v", o, err)
			}
			if need, err := s.Needed(); err != nil || p >= 100 && need != 1 {
				t.Fatalf("chunks of %d, after %d bytes: the module needs %d bytes of its input, want 1 (%v)", size, p+len(ch), need, err)
			}
		}
		done()
	}
}
