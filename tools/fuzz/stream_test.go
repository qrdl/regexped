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
	"unicode/utf8"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/generate"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// FuzzStreamCuts: STREAMS against Go. A pattern — or a set of 1-8 members,
// some of them its own `regexps:`, some top-level patterns left unselected —
// from FuzzLongInput's generator, compiled with every stream it can have
// (find_func, match_func, and match_func with match_prefix on a second entry;
// a set's find, scan_any, scan_all, match_any and match_all), the input from
// the same generator pushed whole, one byte at a time and cut at random
// places, a find stream rebased at every NEED INPUT or never (a match_prefix
// stream at random ones, below its keep count too), under one of three
// settings (none, a large max_input_buffer and a small one), with a batch
// size and how far one automaton of a set may read ahead at random, as a
// standalone module or an
// embedded one (the input in the host's memory), and in byte mode a third of
// the cases under byte_mode: true, the patterns naming bytes 0x80-0xFF (Go
// runs them over the input read as Latin-1). A setting the patterns cannot
// take is changed to one they can (max_input_buffer for an unbounded
// read-past or a match of any length, a larger one than the bytes the stream
// needs, the largest max_states), so the case is driven rather than skipped.
// Every drive but the first takes random memory switches as a stub's caller
// may cause them (streamFuzzOptions: the state block, the input buffer and the
// notes moved, the smallest buffers and neither growing, so pushes take only
// part of their chunk, the caller's buffer overwritten after a push), starts a
// find stream with no re-reading allowance and arms its notes from its first
// byte at random; a quarter of the find drives start at
// position 0xFFFFFFF0 and rebase when a push would cross 4 GiB. Every answer
// is checked against Go's regexp over the whole input (in Unicode mode
// without U+FFFD, so an invalid byte matches nothing). A third of the cases
// are also built as a component's core module and their stream resources
// driven through its canonical-ABI adapters over the random cuts, rebased or
// not, against the same answers.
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
// max_input_buffer caps of 32 B, 256 B and 8 KiB: what a short input never reaches — a kept stretch past its cap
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

// streamFuzzSetting is one `streaming:` value of a fuzz case: ubuf is its
// max_input_buffer and states its max_states (each 0: unset); batch, the size
// its streams are opened with (0: no `batch: true`), and window, how far one
// automaton of a set may read ahead (compileJob.Window), are not in it.
type streamFuzzSetting struct {
	ubuf, batch, window, states int
}

func (s streamFuzzSetting) yaml() string {
	var kv []string
	for _, f := range []struct {
		key string
		v   int
	}{{"max_input_buffer", s.ubuf}, {"max_states", s.states}} {
		if f.v > 0 {
			kv = append(kv, fmt.Sprintf("%s: %d", f.key, f.v))
		}
	}
	if len(kv) == 0 {
		return "true"
	}
	return "{" + strings.Join(kv, ", ") + "}"
}

// streamFuzzShape is one fuzz case's config: its top-level patterns, and
// for a set the ones it selects (sel; nil: all) and its own regexps.
type streamFuzzShape struct {
	uni, byteMode, set, embedded bool
	// overlap: the set's find is `overlapping: true`.
	overlap bool
	top     []string
	sel     []int
	own     []string
	setting streamFuzzSetting
	// core and names: the config built as a component's core module (a
	// third of the cases), driven through its canonical-ABI adapters by
	// streamHarness; nil otherwise.
	core  []byte
	names map[string]generate.PatternResourceNames
	// p3: the component is built under wasi: 0.3.0 (half of them), its
	// streams' input through stream<u8> pipes.
	p3 bool
}

// componentConfig is the config as a component: wasm_format: component, and
// no output: (a component holds its own memory).
func (c *streamFuzzShape) componentConfig() string {
	w := ""
	if c.p3 {
		w = "wasi: 0.3.0\n"
	}
	return "wasm_format: component\n" + w + strings.Replace(c.config(), "output: merged.wasm\n", "", 1)
}

// members is the set's members — one pattern's only entry — and their ids:
// a top-level pattern's index in patterns:, a set's own regexp's after every
// top-level pattern.
func (c *streamFuzzShape) members() (ids []uint32, pats []string) {
	if !c.set {
		return []uint32{0}, c.top[:1]
	}
	sel := c.sel
	if sel == nil {
		for i := range c.top {
			sel = append(sel, i)
		}
	}
	for _, i := range sel {
		ids = append(ids, uint32(i)) //nolint:gosec // an index
		pats = append(pats, c.top[i])
	}
	for j, p := range c.own {
		ids = append(ids, uint32(len(c.top)+j)) //nolint:gosec // an index
		pats = append(pats, p)
	}
	return ids, pats
}

// config is the case's YAML: a pattern with every stream it can have
// (find_func and match_func on one entry, match_func with match_prefix on a
// second), or a set with all five capabilities.
func (c *streamFuzzShape) config() string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	batch := ""
	if c.setting.batch > 0 {
		batch = "    batch: true\n"
	}
	var b strings.Builder
	b.WriteString("import_module: t\n")
	if c.embedded {
		b.WriteString("output: merged.wasm\n")
	}
	mode := "    unicode: " + fmt.Sprint(c.uni) + "\n"
	if c.byteMode {
		mode = "    byte_mode: true\n"
	}
	b.WriteString("patterns:\n")
	for i, p := range c.top {
		fmt.Fprintf(&b, "  - name: p%d\n    regexp: %s\n%s", i, q(p), mode)
		if !c.set {
			if c.groups() {
				b.WriteString("    groups_func: gr\n")
			}
			fmt.Fprintf(&b, "    find_func: f\n    match_func: m\n%s    streaming: %s\n", batch, c.setting.yaml())
			fmt.Fprintf(&b, "  - regexp: %s\n%s    match_func: mp\n    match_prefix: true\n    streaming: true\n", q(p), mode)
		}
	}
	if c.set {
		b.WriteString("sets:\n  - name: s\n    find: sf\n    scan_any: ssa\n    scan_all: ssl\n    match_any: sma\n    match_all: sml\n")
		if c.sel == nil {
			b.WriteString("    patterns: all\n")
		} else {
			var names []string
			for _, i := range c.sel {
				names = append(names, fmt.Sprintf("p%d", i))
			}
			b.WriteString("    patterns: [" + strings.Join(names, ", ") + "]\n")
		}
		if len(c.own) > 0 {
			var rs []string
			for _, p := range c.own {
				rs = append(rs, q(p))
			}
			b.WriteString("    regexps: [" + strings.Join(rs, ", ") + "]\n")
		}
		if c.overlap {
			b.WriteString("    overlapping: true\n")
		}
		fmt.Fprintf(&b, "    unicode: %v\n%s    streaming: %s\n", c.uni, batch, c.setting.yaml())
	}
	return b.String()
}

// groups reports whether a pattern's case has a groups_func stream too: its
// pattern has a capture group that can take part in a match.
func (c *streamFuzzShape) groups() bool {
	return !c.set && !(config.PatternEntry{Regexp: c.top[0], GroupsFunc: "gr"}).GroupsWithoutCaptures()
}

// streamFuzzText is an input as Go reads it (text) and as the engine does
// (b), with at mapping an offset of text to one of b: the same bytes, except
// under byte_mode, where each rune of text up to U+00FF is the one byte it
// means (text is what Go's regexp, which reads UTF-8, can run).
type streamFuzzText struct {
	text string
	b    []byte
	at   map[int]uint32
}

func newStreamFuzzText(text string, byteMode bool) streamFuzzText {
	if !byteMode {
		return streamFuzzText{text: text, b: []byte(text)}
	}
	t := streamFuzzText{text: text, at: map[int]uint32{}}
	for i, c := range text {
		t.at[i] = uint32(len(t.b)) //nolint:gosec // inputs under 4 GiB
		t.b = append(t.b, byte(c))
	}
	t.at[len(text)] = uint32(len(t.b)) //nolint:gosec // inputs under 4 GiB
	return t
}

func (t streamFuzzText) pos(i int) uint32 {
	if t.at == nil {
		return uint32(i) //nolint:gosec // inputs under 4 GiB
	}
	return t.at[i]
}

// streamFuzzCase is one case of FuzzStreamCuts (long: FuzzStreamLong).
func streamFuzzCase(t *testing.T, seed int64, uni, set, long bool) {
	defer func(v bool) { *unicodeMode = v }(*unicodeMode)
	*unicodeMode = uni
	defer func(v bool) { budgetByteMode = v }(budgetByteMode)
	budgetByteMode = true
	beginFuzzInput()
	r := rand.New(rand.NewSource(seed))
	c, g, parsed, res := streamFuzzBuild(t, r, uni, set, long)
	streamFuzzDriveAll(t, r, c, g, parsed, res, seed, long)
}

// streamFuzzBuild draws one case's config from r and compiles it, skipping
// the case (t.Skip) when no config the patterns can take compiles.
func streamFuzzBuild(t *testing.T, r *rand.Rand, uni, set, long bool) (*streamFuzzShape, longGen, []*syntax.Regexp, compileResult) {
	c := &streamFuzzShape{uni: uni, set: set, byteMode: !uni && r.Intn(3) == 0}
	g := longGen{r: r, uni: uni, byteMode: c.byteMode}
	// A set: 1-8 members, a third of them with regexps of its own (not under
	// byte_mode, where a bare regexp naming a high byte would ask for Unicode
	// mode) and a third selecting a subset of the top-level patterns.
	n, own, extra := 1, 0, 0
	if set {
		n = []int{1, 2, 2, 3, 3, 3, 4, 4, 5, 6, 8}[r.Intn(11)]
		if !c.byteMode && n > 1 && r.Intn(3) == 0 {
			own = 1 + r.Intn(n-1)
		}
		if r.Intn(3) == 0 {
			extra = 1 + r.Intn(2)
		}
	}
	var pats []string
	var parsed []*syntax.Regexp
	for tries := 0; len(pats) < n+extra; tries++ {
		if tries == 50+20*(n+extra) {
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
	// pats[:n-own] are the selected top-level patterns, pats[n-own:n] the
	// set's own regexps and pats[n:] top-level patterns it does not select,
	// placed among the selected ones.
	c.top = slices.Clone(pats[:n-own])
	c.own = slices.Clone(pats[n-own : n])
	if extra > 0 {
		var sel []int
		for _, p := range pats[n:] {
			at := r.Intn(len(c.top) + 1)
			c.top = slices.Insert(c.top, at, p)
		}
		for i, p := range c.top {
			if slices.Index(pats[:n-own], p) >= 0 {
				sel = append(sel, i)
			}
		}
		c.sel = sel
	}
	parsed = parsed[:n]
	settings := []streamFuzzSetting{{}, {ubuf: 64 << 10}, {ubuf: 256}}
	capUbuf := 64 << 10
	if long {
		settings = []streamFuzzSetting{{}, {ubuf: 32}, {ubuf: 256}, {ubuf: 8 << 10}}
		capUbuf = 8 << 10
	}
	c.setting = settings[r.Intn(len(settings))]
	c.setting.batch = []int{0, 0, 2, 8, 64}[r.Intn(5)]
	// A third of the short set cases find OVERLAPPING (no switch window: one
	// automaton). Not the long ones: the oracle probes every start.
	if set && !long && r.Intn(3) == 0 {
		c.overlap = true
	} else if set {
		c.setting.window = []int{0, 0, 1, 64, 4096}[r.Intn(5)]
	}
	c.embedded = r.Intn(2) == 0
	// A setting the patterns cannot take is changed to one they can, so the
	// case is driven rather than skipped: max_input_buffer for an unbounded
	// read-past or a match of any length, a larger one than the bytes the
	// stream needs, the largest max_states for an automaton over the default.
	var res compileResult
	for try := 0; ; try++ {
		var err error
		if res, err = streamCompile(c.config(), uint32(c.setting.window)); err == nil { //nolint:gosec // small
			break
		}
		msg := err.Error()
		switch {
		case try == 3:
			t.Skip()
		case strings.Contains(msg, "max_input_buffer") && c.setting.ubuf < capUbuf:
			c.setting.ubuf = capUbuf
		case strings.Contains(msg, "over max_states") && c.setting.states == 0:
			c.setting.states = config.MaxStreamStates
		default:
			t.Skip()
		}
	}
	// A third of the cases also as a component's core module: a config whose
	// module compiles must compile as a component too.
	if r.Intn(3) == 0 {
		c.p3 = r.Intn(2) == 0
		yml := c.componentConfig()
		j := compileJob{Kind: jobStreamComponent, YAML: yml, Window: uint32(c.setting.window)} //nolint:gosec // small
		var cr compileResult
		var err error
		if budgeted() {
			cr, _, err = runBudgeted(j)
		} else {
			cr, err = j.run()
		}
		switch {
		case errors.Is(err, errCompileTooSlow):
		case err != nil:
			t.Fatalf("the component of a config whose module compiles: %v\n%s", err, yml)
		default:
			cfg, err := loadYAML(yml)
			if err != nil {
				t.Fatal(err)
			}
			_, _, names, _, _, err := generate.ComponentArtifactsWithSets(cfg)
			if err != nil {
				t.Fatal(err)
			}
			c.core, c.names = cr.Wasm, names
		}
	}
	return c, g, parsed, res
}

// streamFuzzDriveAll drives every stream of a built case over its inputs,
// each pushed whole, a byte at a time and cut at random, against Go.
func streamFuzzDriveAll(t *testing.T, r *rand.Rand, c *streamFuzzShape, g longGen, parsed []*syntax.Regexp, res compileResult, seed int64, long bool) {
	uni, set := c.uni, c.set
	setting := c.setting
	ids, members := c.members()
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, res.Wasm)
	if err != nil {
		t.Fatalf("module: %v", err)
	}
	defer mod.Close()

	oracle := make([]*regexp.Regexp, len(members))
	whole := make([]*regexp.Regexp, len(members))
	prefix := make([]*regexp.Regexp, len(members))
	for i, p := range members {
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
	// compH is the component harness for chunking ci: the random cuts (2 and
	// 3, without and with rebase) of a case built as a component; a fresh
	// instance for each, as a resource holds its input.
	// The component's module is compiled once for the case, at its first
	// harness, and each store closed when the fuzz input ends.
	var compMod *wasmtime.Module
	compH := func(ci int) *streamHarness {
		if c.core == nil || ci < 2 {
			return nil
		}
		if compMod == nil {
			compMod = compileCore(t, c.core)
			t.Cleanup(compMod.Close)
		}
		store, inst, mem, pipes := instantiateCoreModulePipes(t, compMod)
		t.Cleanup(store.Close)
		h := &streamHarness{setHarness: &setHarness{t: t, store: store, inst: inst, mem: mem}, names: c.names, pipes: pipes,
			batch: int32(setting.batch)} //nolint:gosec // small
		cfg, err := loadYAML(c.componentConfig())
		if err != nil {
			t.Fatal(err)
		}
		return h.describe(cfg)
	}
	// compCapped: a component find may stop at the max_input_buffer cap only
	// with notes, and only after it accepted more bytes than the cap — the
	// module drive's rule (streamFuzzDrive.find).
	compCapped := func(fn string, capped bool, taken uint32) bool {
		if c.overlap {
			return capped && setting.ubuf > 0 && 16*len(ids)*(int(taken)+1) > setting.ubuf
		}
		return capped && res.Streams[fn].NotesMax > 0 && setting.ubuf > 0 && int(taken) > setting.ubuf
	}
	for k := range inputs {
		var text string
		if long {
			text = streamLongInput(g, parsed)
		} else {
			i := k % len(parsed)
			text = g.input(parsed[i], g.alphabet(parsed[i]), k%2 == 0)
		}
		in := newStreamFuzzText(text, c.byteMode)
		b := in.b
		cuts := [][][]byte{{b}, streamOnes(b), streamCuts(r, b, 40), streamCuts(r, b, 40)}
		if long {
			cuts = [][][]byte{{b}, streamCuts(r, b, 64), streamCuts(r, b, 4096), streamCuts(r, b, 64)}
		}
		for ci, chunks := range cuts {
			rebase := ci%2 == 1
			var opts streamstub.FindOptions
			if ci > 0 {
				opts = streamFuzzOptions(r)
			}
			opts.Cap = setting.batch
			d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: opts, ubuf: setting.ubuf, rebase: rebase,
				embedded: c.embedded, high: r.Intn(4) == 0}
			if c.overlap {
				d.overlap = len(ids)
			}
			shown := text
			if len(shown) > 400 {
				shown = shown[:200] + "…" + shown[len(shown)-200:]
			}
			fail := func(what string, got, want any) {
				t.Errorf("%s: seed %d unicode=%v set=%v long=%v\n  config:\n%s  rebase=%v near 4 GiB=%v options %+v\n  input    %q (%d bytes)\n  chunks   %d\n  got      %v\n  want     %v",
					what, seed, uni, set, long, c.config(), rebase, d.high, opts, shown, len(b), len(chunks), got, want)
			}
			if !set {
				var want [][3]uint32
				for _, m := range oracle[0].FindAllStringIndex(text, -1) {
					want = append(want, [3]uint32{0, in.pos(m[0]), in.pos(m[1])})
				}
				got, capped := d.find("f", chunks)
				if !streamFindAgrees(got, want, capped) {
					fail("find_func", got, want)
				}
				if c.groups() {
					var wantG [][]uint32
					for _, m := range oracle[0].FindAllStringSubmatchIndex(text, -1) {
						g := make([]uint32, len(m))
						for k, v := range m {
							g[k] = abi.StreamGroupNone
							if v >= 0 {
								g[k] = in.pos(v)
							}
						}
						wantG = append(wantG, g)
					}
					gotG, capped := d.groups("gr", chunks)
					if !streamGroupsAgree(gotG, wantG, capped) {
						fail("groups_func", gotG, wantG)
					}
					if h := compH(ci); h != nil {
						if got, capped, taken, err := h.groupsDriveRebase("gr", chunks, rebase); err != nil && !compCapped("gr", capped, taken) {
							fail("component groups_func", err, wantG)
						} else if !streamGroupsAgree(got, wantG, capped) {
							fail("component groups_func", got, wantG)
						}
					}
				}
				var end []uint32
				if whole[0].MatchString(text) {
					end = []uint32{uint32(len(b))} //nolint:gosec // inputs under 4 GiB
				}
				if got := d.oneShot("m", chunks); fmt.Sprint(got) != fmt.Sprint(end) {
					fail("match_func", got, end)
				}
				pend := int64(-1)
				if loc := prefix[0].FindStringIndex(text); loc != nil {
					pend = int64(in.pos(loc[1]))
				}
				var rr *rand.Rand
				if rebase {
					rr = r
				}
				if got := d.prefix("mp", chunks, rr); got != pend {
					fail("match_func (match_prefix)", got, pend)
				}
				if h := compH(ci); h != nil {
					if got, capped, taken, err := h.findDriveRebase("f", false, chunks, rebase); err != nil && !compCapped("f", capped, taken) {
						fail("component find_func", err, want)
					} else if !streamFindAgrees(got, want, capped) {
						fail("component find_func", got, want)
					}
					if got, err := h.oneShotDrive("m", "match_func", chunks); err != nil || fmt.Sprint(got) != fmt.Sprint(end) {
						fail("component match_func", fmt.Sprint(got, err), end)
					}
					if got, err := h.prefixDrive("mp", chunks, rr); err != nil || got != pend {
						fail("component match_func (match_prefix)", fmt.Sprint(got, err), pend)
					}
				}
				continue
			}
			var want [][3]uint32
			var scan, anchored []uint32
			if c.overlap {
				// Every start, every member: the anchored match there, with its
				// left context.
				pats := make([]string, len(oracle))
				for i, re := range oracle {
					pats[i] = re.String()
				}
				for _, m := range overlapOracleCtx(t, pats, text) {
					want = append(want, [3]uint32{ids[m[0]], in.pos(m[1]), in.pos(m[2])})
				}
			}
			for i, id := range ids {
				if !c.overlap {
					for _, m := range oracle[i].FindAllStringIndex(text, -1) {
						want = append(want, [3]uint32{id, in.pos(m[0]), in.pos(m[1])})
					}
				}
				if oracle[i].MatchString(text) {
					scan = append(scan, id)
				}
				if whole[i].MatchString(text) {
					anchored = append(anchored, id)
				}
			}
			slices.Sort(scan)
			slices.Sort(anchored)
			agrees := streamFindAgrees
			if c.overlap {
				agrees = streamOverlapAgrees
			}
			got, capped := d.find("sf", chunks)
			if !agrees(sortTriples(got), sortTriples(want), capped) {
				fail("set find", sortTriples(got), sortTriples(want))
			}
			h := compH(ci)
			if h != nil {
				if got, capped, taken, err := h.findDriveRebase("sf", true, chunks, rebase); err != nil && !compCapped("sf", capped, taken) {
					fail("component set find", err, sortTriples(want))
				} else if !agrees(sortTriples(got), sortTriples(want), capped) {
					fail("component set find", sortTriples(got), sortTriples(want))
				}
			}
			for _, cc := range []struct {
				fn, field string
				want      []uint32
				any       bool
			}{{"ssa", "scan_any", scan, true}, {"ssl", "scan_all", scan, false}, {"sma", "match_any", anchored, true}, {"sml", "match_all", anchored, false}} {
				check := func(what string, got []uint32) {
					slices.Sort(got)
					switch {
					case cc.any && (len(got) > 1 || (len(got) == 1) != (len(cc.want) > 0) || len(got) == 1 && !slices.Contains(cc.want, got[0])):
						fail(what, got, fmt.Sprint("one of ", cc.want))
					case !cc.any && fmt.Sprint(got) != fmt.Sprint(cc.want):
						fail(what, got, cc.want)
					}
				}
				check(cc.fn, d.oneShot(cc.fn, chunks))
				if h != nil {
					got, err := h.oneShotDrive(cc.fn, cc.field, chunks)
					if err != nil {
						fail("component "+cc.fn, err, cc.want)
					} else {
						check("component "+cc.fn, got)
					}
				}
			}
		}
	}
}

// streamFuzzOptions is a random choice of the memory switches a stub's
// caller may cause, of notes armed from the first byte, and of a stream that
// starts with no re-reading allowance (a `find` stream's; a one-shot stream takes MoveState and Overwrite only).
func streamFuzzOptions(r *rand.Rand) streamstub.FindOptions {
	bits := r.Intn(256)
	return streamstub.FindOptions{
		Options:   streamstub.Options{MoveState: bits&1 != 0, Overwrite: bits&2 != 0},
		MoveInput: bits&4 != 0,
		MoveNotes: bits&8 != 0,
		Armed:     bits&16 != 0,
		Fixed:     bits&32 != 0,
		NoCredit:  bits&64 != 0,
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
// want — or, when the stream stopped at its max_input_buffer cap (capped),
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

// streamOverlapAgrees is streamFindAgrees for an overlapping set's find, whose
// results come in no order: capped, they are any part of want.
func streamOverlapAgrees(got, want [][3]uint32, capped bool) bool {
	if !capped {
		return fmt.Sprint(got) == fmt.Sprint(want)
	}
	for _, g := range got {
		k := slices.Index(want, g)
		if k < 0 {
			return false
		}
		want = want[k+1:] // both sorted: a result given twice is not found again
	}
	return true
}

// streamFuzzConfig is the YAML of one FuzzStreamCuts compile.
// A pattern stands in a capture group, so it has a groups_func stream (gr)
// beside its find_func one (f): the two match by different code.
func streamFuzzConfig(pats []string, uni, set bool, setting string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	var b strings.Builder
	b.WriteString("import_module: t\npatterns:\n")
	for i, p := range pats {
		if !set {
			fmt.Fprintf(&b, "  - name: p%d\n    regexp: %s\n    unicode: %v\n", i, q("("+p+")"), uni)
			fmt.Fprintf(&b, "    find_func: f\n    groups_func: gr\n    match_func: m\n    streaming: %s\n", setting)
			fmt.Fprintf(&b, "  - regexp: %s\n    unicode: %v\n    match_func: mp\n    match_prefix: true\n    streaming: true\n", q(p), uni)
			continue
		}
		fmt.Fprintf(&b, "  - name: p%d\n    regexp: %s\n    unicode: %v\n", i, q(p), uni)
	}
	if set {
		fmt.Fprintf(&b, "sets:\n  - name: s\n    find: sf\n    scan_any: ssa\n    scan_all: ssl\n    match_any: sma\n    match_all: sml\n    patterns: all\n    unicode: %v\n    streaming: %s\n", uni, setting)
	}
	return b.String()
}

// streamCompile compiles yml in the compile child when the input is under
// the budget, here otherwise; window is the job's (0: the compiler's own).
func streamCompile(yml string, window uint32) (compileResult, error) {
	j := compileJob{Kind: jobStream, YAML: yml, Window: window}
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
// max_input_buffer (0: none). embedded: the module imports the host's memory,
// which the drive makes and holds the streams' memory in. high: a find
// stream starts at position 0xFFFFFFF0, and is rebased to its keep count
// when a push would take a position past 4 GiB.
type streamFuzzDrive struct {
	t        *testing.T
	engine   *wasmtime.Engine
	mod      *wasmtime.Module
	res      compileResult
	opts     streamstub.FindOptions
	ubuf     int
	overlap  int // the members of an overlapping set, whose starts ubuf caps
	rebase   bool
	embedded bool
	high     bool
}

func (d *streamFuzzDrive) instance() (*streamFuelModule, func()) {
	st := wasmtime.NewStore(d.engine)
	st.SetEpochDeadline(1 << 40)
	if d.embedded {
		mt, err := wasmtime.NewMemoryType(1, false, 0, false)
		if err != nil {
			d.t.Fatalf("memory type: %v", err)
		}
		mem, err := wasmtime.NewMemory(st, mt)
		if err != nil {
			d.t.Fatalf("host memory: %v", err)
		}
		inst, err := wasmtime.NewInstance(st, d.mod, []wasmtime.AsExtern{mem})
		if err != nil {
			d.t.Fatalf("instantiate: %v", err)
		}
		return &streamFuelModule{st: st, inst: inst, mem: mem, cur: 64}, st.Close
	}
	inst, err := wasmtime.NewInstance(st, d.mod, nil)
	if err != nil {
		d.t.Fatalf("instantiate: %v", err)
	}
	return &streamFuelModule{st: st, inst: inst, mem: inst.GetExport(st, "memory").Memory(), cur: int32((d.res.Top + 65535) &^ 65535)}, st.Close //nolint:gosec // a table top
}

// find is every result of the find stream fn over chunks, in stream
// positions from the input's start; capped: the stream stopped at its
// max_input_buffer cap (−15), which only a stream with notes may answer,
// and only after more bytes than the cap. An armed stream with notes that
// never asks for them fails the test.
func (d *streamFuzzDrive) find(fn string, chunks [][]byte) (got [][3]uint32, capped bool) {
	rs, capped := d.results(fn, chunks)
	for _, r := range rs {
		got = append(got, [3]uint32{r.ID, r.Start, r.End})
	}
	return got, capped
}

// groups is every result of the groups stream fn over chunks: each group's
// start and end, in stream positions from the input's start
// (abi.StreamGroupNone: the group took no part); capped as find's.
func (d *streamFuzzDrive) groups(fn string, chunks [][]byte) (got [][]uint32, capped bool) {
	rs, capped := d.results(fn, chunks)
	for _, r := range rs {
		got = append(got, append([]uint32{r.Start, r.End}, r.Groups...))
	}
	return got, capped
}

// streamGroupsAgree is streamFindAgrees for groups results.
func streamGroupsAgree(got, want [][]uint32, capped bool) bool {
	if capped {
		if len(got) > len(want) {
			return false
		}
		want = want[:len(got)]
	}
	return fmt.Sprint(got) == fmt.Sprint(want)
}

// results is every result of the find or groups stream fn over chunks, its
// positions — a groups stream's slots too, but StreamGroupNone — from the
// input's start; capped as find's.
func (d *streamFuzzDrive) results(fn string, chunks [][]byte) (got []streamstub.Result, capped bool) {
	m, done := d.instance()
	defer done()
	size := d.res.Streams[fn]
	s, err := streamstub.OpenFind(m, fn, size, m.alloc, d.opts)
	if err != nil {
		d.t.Fatalf("%s open: %v", fn, err)
	}
	base, pushed := uint32(0), uint32(0)
	// pos is the stream position of the next byte pushed, keep the keep
	// count of the last NEED INPUT (where a rebase is allowed).
	pos, keep := uint64(0), uint32(0)
	// The last position a push may take: a groups stream's stops below
	// StreamGroupNone.
	last := uint64(0xFFFFFFFF)
	if size.Groups > 0 {
		last = abi.StreamGroupNone - 1
	}
	if d.high {
		y := uint32(0xFFFFFFF0)
		if err := s.Rebase(y); err != nil {
			d.t.Fatalf("%s rebase a new stream to %d: %v", fn, y, err)
		}
		base, pos = -y, uint64(y)
	}
	stepped := false
	// stop reports whether err is the max_input_buffer cap, failing the
	// test when it is anything else or comes where it cannot.
	stop := func(what string, err error) bool {
		var se *streamstub.Error
		if errors.As(err, &se) && se.Code == abi.StreamPendingStartsCap && d.overlap > 0 {
			// Each byte begins at most one start a member, of 16 bytes.
			if d.ubuf == 0 || 16*d.overlap*(int(pushed)+1) <= d.ubuf {
				d.t.Fatalf("%s %s: the pending-starts cap after %d bytes (max_input_buffer %d, %d members)", fn, what, pushed, d.ubuf, d.overlap)
			}
			return true
		}
		if !errors.As(err, &se) || se.Code != abi.StreamInputBufferCap {
			d.t.Fatalf("%s %s: %v", fn, what, err)
		}
		if size.NotesMax == 0 || d.ubuf == 0 || int(pushed) <= d.ubuf {
			d.t.Fatalf("%s %s: the max_input_buffer cap after %d bytes (max_input_buffer %d, notes %d)", fn, what, pushed, d.ubuf, size.NotesMax)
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
				got = append(got, rebased(r, base))
				continue
			case streamstub.NeedInput:
				keep = o.Value
				if d.rebase {
					if err := s.Rebase(o.Value); err != nil {
						d.t.Fatalf("%s rebase %d: %v", fn, o.Value, err)
					}
					base, pos = pushed-o.Value, uint64(o.Value)
				}
			}
			return false
		}
	}
	for _, ch := range chunks {
		for stalls := 0; ; {
			// A copy: an Overwrite drive changes the chunk push was given.
			n, complete, err := s.Push(slices.Clone(ch))
			var se *streamstub.Error
			if d.high && errors.As(err, &se) && se.Code == abi.StreamPositionOverflow {
				if pos+uint64(len(ch)) <= last {
					d.t.Fatalf("%s: a push of %d bytes at position %d refused as past 4 GiB", fn, len(ch), pos)
				}
				if err := s.Rebase(keep); err != nil {
					d.t.Fatalf("%s rebase %d after the 4 GiB refusal: %v", fn, keep, err)
				}
				base, pos = pushed-keep, uint64(keep)
				if stalls++; stalls > 2 {
					d.t.Fatalf("%s: push refused as past 4 GiB after a rebase to %d", fn, keep)
				}
				continue
			}
			if err != nil {
				d.t.Fatalf("%s push: %v", fn, err)
			}
			if complete {
				break
			}
			if pos+uint64(n) > last {
				d.t.Fatalf("%s: a push took %d bytes at position %d, past 4 GiB", fn, n, pos)
			}
			pos += uint64(n)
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
		got = append(got, rebased(r, base))
	}
	// An overlapping set find's notes hold its pending starts and are not
	// armed (no ArmFlags); a find_func stream's are the find's own (CreditOff).
	if d.opts.Armed && size.NotesMax > 0 && (size.Answer != compile.StreamAnswerSetFind || len(size.ArmFlags) > 0) && size.CreditOff == 0 && !d.opts.Fixed && stepped && s.NotesAsked == 0 {
		d.t.Errorf("%s: an armed stream with notes never asked for them", fn)
	}
	return got, false
}

// rebased is r with base added to every position, a groups slot's but
// StreamGroupNone.
func rebased(r streamstub.Result, base uint32) streamstub.Result {
	r.Start += base
	r.End += base
	r.Groups = slices.Clone(r.Groups)
	for k, v := range r.Groups {
		if v != abi.StreamGroupNone {
			r.Groups[k] = v + base
		}
	}
	return r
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
// member's fatal answer (here the unbounded member past its max_input_buffer)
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
    batch: true
    streaming: {max_input_buffer: 32}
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
	s, err := streamstub.OpenFind(m, "sf", res.Streams["sf"], m.alloc, streamstub.FindOptions{Cap: 8})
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
			if !errors.As(err, &se) || se.Code != abi.StreamInputBufferCap {
				t.Fatalf("step: %v, want the max_input_buffer cap", err)
			}
			break
		}
		if o.Kind != streamstub.Match {
			t.Fatalf("step: %+v before the max_input_buffer cap", o)
		}
		got = append(got, r)
	}
	want := []streamstub.Result{{ID: 0, Start: 0, End: 1}, {ID: 0, Start: 2, End: 3}, {ID: 0, Start: 4, End: 5}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("results before the error: %v, want %v", got, want)
	}
}

// An OVERLAPPING set find stream keeps each undecided start (16 bytes) in
// its notes buffer, up to max_input_buffer: past it, the results decided
// before come first, then abi.StreamPendingStartsCap; under it, every start
// is answered. The notes are asked for as they are needed.
func TestStreamOverlapPendingStartsCap(t *testing.T) {
	const yml = `import_module: t
sets:
  - name: s
    find: sf
    overlapping: true
    regexps: ['b', 'a+z']
    batch: true
    streaming: {max_input_buffer: 256}
`
	res, err := compileJob{Kind: jobStream, YAML: yml}.run()
	if err != nil {
		t.Fatal(err)
	}
	if n := res.Streams["sf"].NotesMax; n != 256 {
		t.Fatalf("NotesMax %d, want 256", n)
	}
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, res.Wasm)
	if err != nil {
		t.Fatalf("module: %v", err)
	}
	defer mod.Close()
	for _, c := range []struct {
		in   string
		want []streamstub.Result
		cap  bool
	}{
		{"b b b " + strings.Repeat("a", 100), []streamstub.Result{{ID: 0, Start: 0, End: 1}, {ID: 0, Start: 2, End: 3}, {ID: 0, Start: 4, End: 5}}, true},
		{"b " + strings.Repeat("a", 12) + "z", nil, false},
	} {
		d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
		m, done := d.instance()
		s, err := streamstub.OpenFind(m, "sf", res.Streams["sf"], m.alloc, streamstub.FindOptions{Cap: 2})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Push([]byte(c.in)); err != nil {
			t.Fatal(err)
		}
		if !c.cap {
			if err := s.Finish(); err != nil {
				t.Fatal(err)
			}
		}
		var got []streamstub.Result
		var se *streamstub.Error
		capped := false
		for {
			o, r, err := s.Step()
			if err != nil {
				if !errors.As(err, &se) || se.Code != abi.StreamPendingStartsCap {
					t.Fatalf("%q: step: %v, want the pending-starts cap", c.in, err)
				}
				capped = true
				break
			}
			if o.Kind != streamstub.Match {
				break
			}
			got = append(got, r)
		}
		if capped != c.cap {
			t.Errorf("%q: capped %v, want %v", c.in, capped, c.cap)
		}
		if c.cap {
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("%q: results before the error: %v, want %v", c.in, got, c.want)
			}
		} else {
			// b at 0, and a+z from each of the 12 a's.
			if len(got) != 13 || s.NotesBytes() == 0 {
				t.Errorf("%q: %d results, notes %d bytes: %v", c.in, len(got), s.NotesBytes(), got)
			}
		}
		done()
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
	batch := 0 // the results a next call may answer in the runs that follow (0: 1)
	run := func(name string, pats []string, fn string, set bool, limit int, inputs [][]byte) {
		var res compileResult
		var err error
		settings := []string{"true", "{max_input_buffer: 64KiB}"}
		if limit > 0 {
			settings = []string{fmt.Sprintf("{max_input_buffer: %d}", limit)}
		}
		for _, setting := range settings {
			if res, err = streamCompile(streamFuzzConfig(pats, false, set, setting), 0); err == nil {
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
					d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: streamstub.FindOptions{Cap: batch}, rebase: rebase}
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
	// A groups stream reads the text once only where its groups are not simply
	// read off the match: hence the second, empty group.
	const second = "()"
	for _, c := range cases {
		run(c.pat, []string{c.pat + second}, "gr", false, 0, mutated(c))
		run(c.pat, []string{c.pat}, "f", false, 0, mutated(c))
	}
	// As set members, side by side and in a product.
	run("a set", []string{cases[0].pat, cases[1].pat, cases[5].pat}, "sf", true, 0,
		append(mutated(tc{good: logText + csvText, bad: []byte{'\n', ' '}}), mutated(tc{good: cases[5].good, bad: []byte{'-'}})...))
	// Lockstep products whose loops take skips: whole-line patterns, and
	// column patterns; with one result a call, so the results buffer is full
	// at the very step that enters a loop, and with several.
	lines := []string{`(?m)^[^\n]* ERROR [^\n]*`, `(?m)^[^\n]* DEBUG [^\n]*`, `(?m)^[^\n]*refused[^\n]*`}
	columns := []string{`(?m)^[^,\n]*,`, `(?m)^[^,\n]*,[^,\n]*,[^,\n]*,`}
	for _, batch = range []int{1, 64} {
		run("a product of line patterns", lines, "sf", true, 0, mutated(tc{good: logText, bad: []byte{'\n', ' ', 'E', 'r'}}))
		run("a product of column patterns", columns, "sf", true, 0, mutated(tc{good: csvText, bad: []byte{'\n', ','}}))
	}
	batch = 0
	// A recording run far longer than max_input_buffer: the module needs the
	// input only from the recorded match's end, which a recording skip has
	// to leave where the walk would — at the run's last byte — or the buffer
	// fills with bytes the module still asks for and the stream stops.
	long := []byte("select 1 -- " + strings.Repeat("a comment that goes on and on ", 100) + "\nselect 2 --" + strings.Repeat("x", 700))
	run("a long recording run", []string{`--[^\n]*` + second}, "gr", false, 256, [][]byte{long})
	run("a long line", []string{`(?m)^[^\n]* ERROR [^\n]*` + second}, "gr", false, 256,
		[][]byte{[]byte("a ERROR " + strings.Repeat("the rest of a long line ", 100) + "\nb\n")})
}

// The INNER LITERAL skip (compile/stream_innerlit.go): a find stream and a
// set's scan pair scan for a literal behind a bounded prefix and resume lead
// bytes before a hit, or lead + len − 1 bytes before the chunk's end. Every
// chunk size around those edges, notes armed or not, the buffer moved, inputs
// with the literal at every position, cut, doubled, near a start and a
// previous match, in both modes: each answer is Go's.
func TestStreamInnerLiteralChunks(t *testing.T) {
	type tc struct {
		pat  string
		good string
		bad  []byte // put at each position in turn
	}
	cases := []tc{
		{`[a-zA-Z]{2,8}://[^\s]+`, "see http://a.b and ftp://x, abcdefghij://k, ://, x://y z://", []byte{':', '/', 'h', ' '}},
		{`(?i)(?:\.)?class\.[a-z]*`, "x.Class.forName y class.z .CLASS. clas.s classclass.", []byte{'.', 'c', 'S'}},
		{`(a|bc)xyz(d|ef)`, "axyzd bcxyzef xyzd axyz bcxyzd abcxyzefxyzd", []byte{'x', 'a', 'd'}},
		{`x(?:ab|cd)yz`, "xabyz xcdyz xabyzxcdyz yz xyz", []byte{'x', 'y'}},
		{`\bfo\b.?bar`, "fo bar fo-bar fobar xfo bar fo  bar", []byte{' ', 'f', 'b'}},
		{`[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:80`, "10.0.0.1:80 1.2.3.4:8 255.255.255.255:80", []byte{'.', ':', '8'}},
	}
	engine, _ := sharedEngine()
	sizes := []int{1, 2, 3, 5, 7, 15, 16, 17, 33, 64, 256, 1 << 20}
	fixed := func(b []byte, size int) [][]byte {
		var out [][]byte
		for p := 0; p < len(b); p += size {
			out = append(out, b[p:min(p+size, len(b))])
		}
		return out
	}
	run := func(name string, pats []string, uni, set bool, inputs [][]byte) {
		res, err := streamCompile(streamFuzzConfig(pats, uni, set, "{max_input_buffer: 64KB}"), 0)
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
			if uni {
				p = noReplacement(t, p) // an invalid byte matches nothing in Unicode mode
			}
			oracle[i] = regexp.MustCompile(p)
		}
		for _, in := range inputs {
			var want [][3]uint32
			var ids []uint32
			for id, re := range oracle {
				ms := re.FindAllIndex(in, -1)
				for _, m := range ms {
					want = append(want, [3]uint32{uint32(id), uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
				}
				if len(ms) > 0 {
					ids = append(ids, uint32(id)) //nolint:gosec // an id
				}
			}
			want = sortTriples(want)
			for _, size := range sizes {
				for k, opts := range []streamstub.FindOptions{{}, {Armed: true, MoveInput: true}} {
					d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: opts, rebase: k == 1}
					if !set {
						for _, fn := range []string{"gr", "f"} {
							if found, _ := d.find(fn, fixed(in, size)); fmt.Sprint(sortTriples(found)) != fmt.Sprint(want) {
								t.Fatalf("%s %s over %q, chunks of %d, options %+v:\n  got  %v\n  want %v", fn, name, in, size, opts, sortTriples(found), want)
							}
						}
						continue
					}
					got := d.oneShot("ssl", fixed(in, size))
					slices.Sort(got) // the order of scan_all's ids is not part of the contract
					if fmt.Sprint(got) != fmt.Sprint(ids) {
						t.Fatalf("%s scan_all over %q, chunks of %d: %v, want %v", name, in, size, got, ids)
					}
					got = d.oneShot("ssa", fixed(in, size))
					if len(got) > 1 || (len(got) == 1) != (len(ids) > 0) || len(got) == 1 && !slices.Contains(ids, got[0]) {
						t.Fatalf("%s scan_any over %q, chunks of %d: %v, want one of %v", name, in, size, got, ids)
					}
				}
			}
		}
	}
	mutated := func(c tc) [][]byte {
		inputs := [][]byte{[]byte(c.good), []byte(c.good + c.good), []byte(strings.Repeat("-", 40) + c.good)}
		for i := range len(c.good) {
			for _, b := range c.bad {
				in := []byte(c.good)
				in[i] = b
				inputs = append(inputs, in)
			}
		}
		return inputs
	}
	var pats []string
	var all [][]byte
	for _, c := range cases {
		run(c.pat, []string{c.pat}, false, false, mutated(c))
		pats = append(pats, c.pat)
		all = append(all, mutated(c)...)
	}
	// A set's scan pair: each such member in a product of its own, beside
	// one with no inner literal.
	run("a set", append(pats, `q[0-9]+`), false, true, append(all, []byte("q1 http://x"), []byte("q"+strings.Repeat("9", 300))))
	// A start-anchored member is dead after its first bytes: its product's
	// inner-literal scan resumed in the start state and found `^a?ey` in
	// "aaey".
	run("a start-anchored member", []string{`^a?ey`, `\Axy?zw`}, false, true,
		[][]byte{[]byte("aaey"), []byte("ey"), []byte("aey"), []byte("-aey"), []byte("xxzw"), []byte("xzw"), []byte("aaeyxzw")})
	// Unicode mode: a lead counted in bytes, a hit after a multi-byte
	// character, a resume inside one.
	uni := []string{`.é:[a-z]+`, `\pL{1,3}://\S+`}
	uin := [][]byte{[]byte("aé:x ééé:yy €é:z é:q"), []byte("ж://x αβγ://y ab://z \xff://w"), []byte("€://é:a")}
	for i := range len(uin[2]) {
		uin = append(uin, append(append([]byte{}, uin[2][:i]...), append([]byte{0xe2}, uin[2][i:]...)...))
	}
	run("Unicode mode", uni[:1], true, false, uin)
	run("Unicode mode", uni[1:], true, false, uin)
	run("a Unicode set", uni, true, true, uin)
}

// A RECORDING loop skip leaves the recorded match's end where the walk would:
// at the run's last byte. The module needs its input only from there
// (`_discardable`), so inside a long recording run it needs one byte of what
// was pushed, whatever the chunk size — not the whole chunk, which is what a
// skip that crossed the run's records without redoing the last would ask the
// caller to keep. (A second group, or the stream reads its one group off the
// match find_func's search gives, and keeps the open match.)
func TestStreamFindRecordSkipKeepsEnd(t *testing.T) {
	res, err := streamCompile(streamFuzzConfig([]string{`--[^\n]*()`}, false, false, "{max_input_buffer: 64KB}"), 0)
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
		s, err := streamstub.OpenFind(m, "gr", res.Streams["gr"], m.alloc, streamstub.FindOptions{})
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

// A streaming set's members that read SEVERAL bytes past a match before it is
// decided, stepped in one product (compile/stream_lock.go): a longer match
// that drops the bytes' own matches, matches inside those bytes, a class of
// multi-byte characters (Unicode mode decides at the next whole character),
// chunks that end at every byte of them, the results buffer full in between:
// every result is Go's.
func TestStreamSetReadPastProducts(t *testing.T) {
	engine, _ := sharedEngine()
	for _, c := range []struct {
		pats     []string
		uni      bool
		alphabet string
	}{
		{[]string{`abcd|ab`, `bc|c`, `abababab|a|b`, `[a-d]{3}|d`}, false, "abcd"},
		{[]string{`a(?:bcde)?`, `b(?:cdef|cd)?`, `cde\b|c`}, false, "abcdef "},
		{[]string{`\p{Cyrillic}+`, `я|яз`, `[а-я]{2}ok|[а-я]`, `[^a-z]я|.`, `(?i)при(?:вет)?`}, true, "яжПривет ok中😀"},
		{[]string{`\pL{3}|\pL`, `😀ж|😀|ж`, `\p{Han}+`}, true, "aж中文😀 "},
	} {
		for _, batch := range []int{1, 7} {
			res, err := streamCompile(streamFuzzConfig(c.pats, c.uni, true, "true"), 0)
			if err != nil {
				t.Fatalf("%q: %v", c.pats, err)
			}
			if n := res.Streams["sf"].InputMin; n != 5 {
				t.Fatalf("%q: an input buffer of at least %d bytes, 5 where every member is in a product", c.pats, n)
			}
			mod, err := wasmtime.NewModule(engine, res.Wasm)
			if err != nil {
				t.Fatalf("%q: %v", c.pats, err)
			}
			oracle := make([]*regexp.Regexp, len(c.pats))
			for i, p := range c.pats {
				if c.uni {
					p = noReplacement(t, p)
				}
				oracle[i] = regexp.MustCompile(p)
			}
			r := rand.New(rand.NewSource(1))
			letters := []rune(c.alphabet)
			for trial := 0; trial < 150; trial++ {
				var in []byte
				for n := r.Intn(24); n > 0; n-- {
					in = utf8.AppendRune(in, letters[r.Intn(len(letters))])
				}
				var want [][3]uint32
				for id, re := range oracle {
					for _, m := range re.FindAllIndex(in, -1) {
						want = append(want, [3]uint32{uint32(id), uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
					}
				}
				want = sortTriples(want)
				for k, chunks := range [][][]byte{{in}, streamOnes(in), streamCuts(r, in, 5), streamCuts(r, in, 3)} {
					d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, opts: streamstub.FindOptions{MoveInput: k == 2, Cap: batch}, rebase: k%2 == 1}
					if found, _ := d.find("sf", chunks); fmt.Sprint(sortTriples(found)) != fmt.Sprint(want) {
						t.Fatalf("%q, batches of %d, over %q, chunks %d:\n  got  %v\n  want %v", c.pats, batch, in, k, sortTriples(found), want)
					}
				}
			}
			mod.Close()
		}
	}
}

// A groups stream's positions stop at 2^32 − 2: rebase(2^32 − 1) is the
// position-overflow error and changes nothing, and 2^32 − 2 is a position
// like any other. A find stream may stand at 2^32 − 1.
func TestStreamGroupsRebaseTop(t *testing.T) {
	const yml = "import_module: t\npatterns:\n  - regexp: '(a*)'\n    groups_func: g\n    find_func: f\n    streaming: {max_input_buffer: 64KB}\n"
	res, err := compileJob{Kind: jobStream, YAML: yml}.run()
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, res.Wasm)
	if err != nil {
		t.Fatal(err)
	}
	defer mod.Close()
	open := func(fn string) (*streamstub.Find, func()) {
		d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res}
		m, done := d.instance()
		s, err := streamstub.OpenFind(m, fn, res.Streams[fn], m.alloc, streamstub.FindOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return s, done
	}
	finish := func(s *streamstub.Find) []streamstub.Result {
		if err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		var out []streamstub.Result
		for {
			o, r, err := s.Step()
			if err != nil {
				t.Fatal(err)
			}
			if o.Kind != streamstub.Match {
				return out
			}
			out = append(out, r)
		}
	}

	// Groups: 2^32 − 1 is refused, and the stream is as it was.
	s, done := open("g")
	var se *streamstub.Error
	if err := s.Rebase(0xFFFFFFFF); !errors.As(err, &se) || se.Code != abi.StreamPositionOverflow {
		t.Fatalf("groups rebase(2^32-1): %v, want status %d", err, abi.StreamPositionOverflow)
	}
	if err := s.Rebase(0xFFFFFFFE); err != nil {
		t.Fatalf("groups rebase(2^32-2) after the refusal: %v", err)
	}
	const top = 0xFFFFFFFE
	if got := finish(s); len(got) != 1 || got[0].Start != top || got[0].End != top ||
		fmt.Sprint(got[0].Groups) != fmt.Sprint([]uint32{top, top}) {
		t.Fatalf("groups at 2^32-2: %+v, want one empty match there with group 1 empty there", got)
	}
	done()

	// Find: 2^32 − 1 stays a position.
	s, done = open("f")
	if err := s.Rebase(0xFFFFFFFF); err != nil {
		t.Fatalf("find rebase(2^32-1): %v", err)
	}
	if got := finish(s); len(got) != 1 || got[0].Start != 0xFFFFFFFF || got[0].End != 0xFFFFFFFF {
		t.Fatalf("find at 2^32-1: %+v", got)
	}
	done()
}

// Texts that keep many starts open and settle them one at a time, on the
// smallest input buffer a stream may be given and with no re-reading allowance
// to begin with: the drive waits for allowance again and again, its buffer
// full, and must still end with Go's matches — or, where an open start is
// older than max_input_buffer, with the matches before it and the cap's error.
func TestStreamFindHostileSmallBuffers(t *testing.T) {
	rep := strings.Repeat
	late := func(k int) string { return rep("a,", k) + rep("z", 3000) + rep(","+rep("y", 40), 2*k) + ",b" }
	engine, _ := sharedEngine()
	r := rand.New(rand.NewSource(5))
	for _, c := range []struct {
		pat, limit string
		in         []string
		capped     bool // some drive stops at the cap
	}{
		{pat: `a(?:[^,]*,){8}b`, limit: "4KB", in: []string{late(8), rep("a,", 2000) + "b", rep("a,a,,,,,,,b", 300)}},
		{pat: `a(?:[^,]*,){8}b`, limit: "1KB", in: []string{late(8)}, capped: true},
		{pat: `a[ab]{20}c`, limit: "64", in: []string{rep("ab", 1500) + "c", rep(rep("a", 22)+"c", 80)}},
		{pat: `[a-z]+@[a-z]+\.com`, limit: "64", in: []string{rep("ab@cd.com ab@cd.con ", 150)}},
		{pat: `a\w*z|a`, limit: "2KB", in: []string{rep(rep("a", 700)+" ", 5) + rep("a", 300) + "z"}},
		// The backward check is loosened, the forward check exact.
		{pat: `a.{0,60}b.{0,60}c`, limit: "1KB", in: []string{rep("axxb"+rep("x", 61)+"c"+rep("ab", 40)+rep("y", 50)+"c", 12), rep("ab", 400) + rep("z", 70) + rep("bca", 90)}},
		// Its find keeps notes and a Backtracking memo, side by side in N.
		{pat: `a[ab]{40}(?:(?:a|aa)*c)?`, limit: "4KB", in: []string{rep(rep("a", 40)+" ", 30) + rep(rep("a", 700)+" ", 4) + rep("a", 100) + "c",
			rep(rep("a", 60)+" ", 30) + rep(rep("a", 40)+"  ", 60) + rep("a", 1500)}},
	} {
		re := regexp.MustCompile(c.pat)
		res, err := streamCompile("import_module: t\npatterns:\n  - regexp: '"+c.pat+"'\n    find_func: f\n    streaming: {max_input_buffer: "+c.limit+"}\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		limit, err := config.ParseMemorySize(c.limit)
		if err != nil {
			t.Fatal(err)
		}
		mod, err := wasmtime.NewModule(engine, res.Wasm)
		if err != nil {
			t.Fatal(err)
		}
		stopped := false
		for _, in := range c.in {
			var want [][3]uint32
			for _, m := range re.FindAllStringIndex(in, -1) {
				want = append(want, [3]uint32{0, uint32(m[0]), uint32(m[1])}) //nolint:gosec // small
			}
			for _, chunks := range [][][]byte{{[]byte(in)}, streamOnes([]byte(in)), streamCuts(r, []byte(in), 100)} {
				d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, ubuf: int(limit.Bytes()), //nolint:gosec // small
					opts: streamstub.FindOptions{Fixed: true, NoCredit: true}}
				got, capped := d.find("f", chunks)
				if !streamFindAgrees(got, want, capped) || capped && !c.capped {
					t.Errorf("%s under %s over %.40q…, %d chunks (capped %v):\n  got  %v\n  want %v", c.pat, c.limit, in, len(chunks), capped, got, want)
				}
				stopped = stopped || capped
			}
		}
		if stopped != c.capped {
			t.Errorf("%s under %s: a drive stopped at the cap: %v, want %v", c.pat, c.limit, stopped, c.capped)
		}
		mod.Close()
	}
}

// TestStreamGroupsWaysMatchGo: a groups_func stream reports Go's matches with
// Go's groups by every way it can fill them — one read, or the find and then
// the group read off the match, one pass, Backtracking, the TDFA, or the
// pattern's own whole-input search — alone and beside a find_func stream that
// shares the find, whole, a byte at a time and cut at random, rebased or not,
// across 4 GiB, with notes armed, as a standalone module and an embedded one.
func TestStreamGroupsWaysMatchGo(t *testing.T) {
	const (
		one    = "capture registers"
		affix  = "the group read off the match"
		pass   = "one pass over the match"
		window = "Backtracking over the match"
		match  = "the capture engine over the match"
		native = "the whole-input groups search"
	)
	rep := strings.Repeat
	engine, _ := sharedEngine()
	r := rand.New(rand.NewSource(11))
	engines, jump := compile.GroupsWayEngines, compile.GroupsWayJump
	for _, c := range []struct {
		pat    string
		way    compile.GroupsWay
		how    string // in the report
		uni    bool
		like   compile.LikelyMode
		states config.Count
		pieces []string
	}{
		{pat: `(\d+)-(\d+)`, how: one, pieces: []string{"10-11", "-", "7"}},
		{pat: `(\w+)=(\w+)`, how: pass, pieces: []string{"key=value", "=", "a_long_name=1"}},
		{pat: `(\w+)=(\w+)\b;?`, way: jump, how: pass, pieces: []string{"key=value", "=", "k=v;"}},
		{pat: `\[([^\]\n]*)\]`, how: affix, pieces: []string{"[a b]", "[", "]", "[]"}},
		{pat: `([a-z]+)`, how: affix, pieces: []string{"word", "a"}},
		{pat: `(a*b)|(a)`, how: pass, pieces: []string{"aaaaaaaaaaaaaaaaaaaaaaaa", "b", "aab"}},
		{pat: `(a|b)*a(?:a|b){10}`, how: match, states: 8, pieces: []string{"abababababbaab", "a", "b"}},
		{pat: `(\d+)-(\d+)`, way: jump, how: pass, pieces: []string{"10-11", "-", "7"}},
		{pat: `(\d)(\w*?)\B(\w)$|(x)`, way: jump, how: pass, pieces: []string{"1ab", "x", "1a\n"}},
		{pat: `(\w+)=(\w+)`, way: engines, how: match, pieces: []string{"key=value", "=", "a_long_name=1"}},
		{pat: `(\pL+)=(\pL+)`, way: engines, how: match, uni: true, like: compile.LikelyMatch, pieces: []string{"ключ=значение", "=", "я=ю"}},
		{pat: `(\w+?)=(\w*?)(;|$)`, way: engines, how: window, pieces: []string{"key=value;", "=", "a=1"}},
		{pat: `(?:(x){0})(a+?)(b|$)`, way: engines, how: window, pieces: []string{"aab", "a", "b"}},
		{pat: `(?:(x){0})(a+)-(b)`, how: "", pieces: []string{"aa-b", "a", "-"}},
		{pat: `\A(\w+)[ =](\w+)`, way: engines, how: native, pieces: []string{"a=b", "word", " "}},
		{pat: `(\pL+)\s(\pN+)?`, uni: true, how: "", pieces: []string{"год 12", "é ", "\xd0", "€"}},
		{pat: `(\B|b)x?`, uni: true, how: "", pieces: []string{"я", "€", "😀b", "bx"}},
	} {
		re := regexp.MustCompile(c.pat)
		filler := []string{" ", "a", "word ", "1", "\n", "some text no pattern looks for ", ","}
		if c.uni {
			filler = append(filler, "é", "я")
		}
		var texts []string
		for _, n := range []int{0, 1, 9, 40, 300, 1500} {
			var b strings.Builder
			for b.Len() < n {
				if r.Intn(3) == 0 {
					b.WriteString(filler[r.Intn(len(filler))])
				} else {
					b.WriteString(c.pieces[r.Intn(len(c.pieces))])
				}
			}
			texts = append(texts, b.String())
		}
		texts = append(texts, c.pieces[0], rep(c.pieces[0], 40), rep(" ", 100)+c.pieces[0])
		size, err := config.ParseMemorySize("8KB")
		if err != nil {
			t.Fatal(err)
		}
		for _, beside := range []bool{false, true} {
			entry := config.PatternEntry{Regexp: c.pat, GroupsFunc: "g",
				Streaming: config.StreamingConfig{On: true, MaxInputBuffer: size, MaxStates: c.states}}
			if beside {
				entry.FindFunc = "f"
			}
			for _, standalone := range []bool{true, false} {
				report := &compile.Reporter{}
				base := int64(0)
				w, top, sizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{entry}, base, standalone, 0,
					compile.CompileOptions{Unicode: c.uni, ForceByteMode: !c.uni, GroupsWay: c.way, LikelyMode: c.like, Report: report})
				if err != nil {
					t.Fatalf("%s: %v", c.pat, err)
				}
				res := compileResult{Wasm: w, Top: top, Streams: map[string]compile.StreamSize{}}
				for name, sz := range sizes {
					if sz.Stream != nil {
						res.Streams[name] = *sz.Stream
					}
				}
				how := ""
				for _, s := range report.Patterns[0].Streams {
					if s.Export == "g" {
						how = s.Automaton
					}
				}
				if !strings.Contains(how, c.how) {
					t.Errorf("%s: %q, want %q", c.pat, how, c.how)
				}
				mod, err := wasmtime.NewModule(engine, w)
				if err != nil {
					t.Fatalf("%s: %v", c.pat, err)
				}
				for _, in := range texts {
					var want [][]uint32
					var spans [][3]uint32
					for _, m := range re.FindAllStringSubmatchIndex(in, -1) {
						row := make([]uint32, len(m))
						for k, v := range m {
							row[k] = uint32(v) //nolint:gosec // a position; −1 is StreamGroupNone
						}
						want = append(want, row)
						spans = append(spans, [3]uint32{0, row[0], row[1]})
					}
					for k, chunks := range [][][]byte{{[]byte(in)}, streamOnes([]byte(in)), streamCuts(r, []byte(in), 60)} {
						d := &streamFuzzDrive{t: t, engine: engine, mod: mod, res: res, ubuf: int(size.Bytes()), //nolint:gosec // small
							embedded: !standalone, rebase: r.Intn(2) == 0, high: r.Intn(4) == 0}
						if k > 0 {
							d.opts = streamFuzzOptions(r)
							// Every move takes fresh memory.
							d.opts.MoveNotes = d.opts.MoveNotes && len(in) < 100
						}
						what := fmt.Sprintf("%s by way %v (%s), beside a find %v, standalone %v, over %.80q, %d chunks", c.pat, c.way, how, beside, standalone, in, len(chunks))
						if got, capped := d.groups("g", chunks); capped || !streamGroupsAgree(got, want, false) {
							t.Fatalf("%s:\n  got  %v (capped %v)\n  want %v", what, got, capped, want)
						}
						if !beside {
							continue
						}
						if got, capped := d.find("f", chunks); capped || !streamFindAgrees(got, spans, false) {
							t.Fatalf("%s: the find\n  got  %v (capped %v)\n  want %v", what, got, capped, spans)
						}
					}
				}
				mod.Close()
			}
		}
	}
}
