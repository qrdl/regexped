package compile

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/qrdl/regexped/config"
)

func streamOn(settings ...string) config.StreamingConfig {
	st := config.StreamingConfig{On: true}
	for i := 0; i+1 < len(settings); i += 2 {
		switch settings[i] {
		case "unbounded_buffer":
			st.UnboundedBuffer, _ = config.ParseMemorySize(settings[i+1])
		case "max_input_buffer":
			st.MaxInputBuffer, _ = config.ParseMemorySize(settings[i+1])
		case "max_states":
			n := 0
			for _, c := range settings[i+1] {
				n = n*10 + int(c-'0')
			}
			st.MaxStates = config.Count(n)
		}
	}
	return st
}

// TestStreamCompileErrors: the compile errors streaming adds, each naming
// streaming and both remedies.
func TestStreamCompileErrors(t *testing.T) {
	tru := true
	cases := []struct {
		name string
		re   config.PatternEntry
		want []string
	}{
		{"find over max_states", config.PatternEntry{Regexp: `AKIA[0-9A-Z]{16}`, FindFunc: "f", Streaming: streamOn("max_states", "10")},
			[]string{"its streaming find automaton is over max_states (10 states)", "STREAMING", "streaming: {max_states: N}", "turn streaming off"}},
		{"match_func over max_states", config.PatternEntry{Regexp: `AKIA[0-9A-Z]{16}`, MatchFunc: "m", Streaming: streamOn("max_states", "3")},
			[]string{"its streaming match_func automaton is over max_states (3 states)"}},
		{"unbounded read-past", config.PatternEntry{Regexp: `a\w*z|a`, FindFunc: "f", Streaming: streamOn()},
			[]string{"unbounded number of bytes past a match's end", "streaming: {unbounded_buffer: 64KB}", "this entry", "turn streaming off"}},
		{"mode contradiction", config.PatternEntry{Regexp: `a`, FindFunc: "f", ByteMode: true, Unicode: &tru, Streaming: streamOn()},
			[]string{"contradict"}},
		{"syntax", config.PatternEntry{Regexp: `a(`, FindFunc: "f", Streaming: streamOn()}, []string{"missing closing )"}},
	}
	for _, c := range cases {
		_, err := buildStreamPattern(c.re)
		if err == nil {
			t.Errorf("%s: built", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q lacks %q", c.name, err, w)
			}
		}
	}
	// max_states over 65,536 in a config built in code (the load refuses it
	// in a file): a table entry keeps a state's number in 16 bits.
	over := streamOn("max_states", "65537")
	want := "streaming max_states is 65537, over 65536"
	for _, c := range []struct {
		name string
		re   config.PatternEntry
	}{
		{"match_func", config.PatternEntry{Regexp: `a[ab]{15}c`, MatchFunc: "m", Streaming: over}},
		{"find_func", config.PatternEntry{Regexp: `a[ab]{15}c`, FindFunc: "f", Streaming: over}},
	} {
		if _, _, err := Compile([]config.PatternEntry{c.re}, 0, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s over 65,536: %v", c.name, err)
		}
		if _, err := buildStreamPattern(c.re); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s over 65,536, buildStreamPattern: %v", c.name, err)
		}
	}
	sc := config.SetConfig{Name: "s", Find: "f", Regexps: []string{`a`}, Streaming: over}
	if _, err := buildStreamSet(config.BuildConfig{Sets: []config.SetConfig{sc}}, sc); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("set over 65,536: %v", err)
	}
	// 65,536 itself is admitted.
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `a[ab]{3}c`, MatchFunc: "m", FindFunc: "f",
		Streaming: streamOn("max_states", "65536")}}, 0, true); err != nil {
		t.Errorf("max_states 65,536: %v", err)
	}
	// A groups automaton over max_states: why, and every way out. Its find
	// automaton has 14 states.
	five := config.PatternEntry{Regexp: `(?:(a)|(b)|(c)|(d)|(e))*z`, GroupsFunc: "g", Streaming: streamOn()}
	_, _, err := Compile([]config.PatternEntry{five}, 0, true)
	for _, w := range []string{"its streaming groups automaton is over max_states (4096 states)", "multiply its states",
		"streaming: {max_states: N} (at most 65536)", "use fewer capture groups", "turn streaming off",
		"run a whole-input groups_func (on an entry without streaming:)"} {
		if err == nil || !strings.Contains(err.Error(), w) {
			t.Errorf("groups over max_states: %v lacks %q", err, w)
		}
	}
	five.GroupsFunc, five.FindFunc = "", "f"
	if _, _, err := Compile([]config.PatternEntry{five}, 0, true); err != nil {
		t.Errorf("its find stream: %v", err)
	}
	// At the hard cap the limit cannot be raised, and the error does not say
	// to — it named max_states as the way out, which the load then refused.
	for _, err := range []error{streamLimitError("p", "its streaming find automaton", config.MaxStreamStates),
		streamGroupsLimitError("p", config.MaxStreamStates)} {
		if msg := err.Error(); !strings.Contains(msg, "over 65536 states, the most max_states can be") ||
			strings.Contains(msg, "aise it") || !strings.Contains(msg, "turn streaming off") {
			t.Errorf("at the cap: %v", err)
		}
	}
	if err := streamGroupsLimitError("p", config.MaxStreamStates); !strings.Contains(err.Error(), "use fewer capture groups") {
		t.Errorf("groups at the cap: %v", err)
	}
	// The read-past errors name a groups stream's search as such.
	for _, c := range []struct {
		re   config.PatternEntry
		want string
	}{
		{config.PatternEntry{Regexp: `(\w+)=(\w+)(?:,(\w+)=(\w+))*`, GroupsFunc: "g", Streaming: streamOn()},
			"a STREAMING groups search of it can read an unbounded number of bytes"},
		{config.PatternEntry{Regexp: `(a)b{0,8}`, GroupsFunc: "g", Streaming: streamOn("max_input_buffer", "4")},
			"below the 5 bytes a STREAMING groups search of it needs"},
	} {
		if _, _, err := Compile([]config.PatternEntry{c.re}, 0, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.re.Regexp, err, c.want)
		}
	}
	// A find stream's memory over 2 GiB - 1: results_per_call at the most
	// the load admits, plus the state block. In a component the results
	// area's offset wrapped, and next wrote over the resource.
	maxRes := func(n int) config.StreamingConfig {
		st := streamOn()
		st.ResultsPerCall = config.Count(n)
		return st
	}
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `a+`, MatchFunc: "m", FindFunc: "f",
		Streaming: maxRes(config.MaxStreamLayoutBytes / 8)}}, 0, true); err == nil ||
		!strings.Contains(err.Error(), "find_func: the stream's memory") ||
		!strings.Contains(err.Error(), "results_per_call: 268435455 × 8 bytes") || !strings.Contains(err.Error(), "lower results_per_call") {
		t.Errorf("pattern results area: %v", err)
	}
	setCfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", Find: "f", MatchAny: "m", Regexps: []string{`a+`},
		Streaming: maxRes(config.MaxStreamLayoutBytes / 12)}}}
	if _, _, err := CompileFile(setCfg, ""); err == nil || !strings.Contains(err.Error(), `set "s": find: the stream's memory`) ||
		!strings.Contains(err.Error(), "results_per_call: 178956970 × 12 bytes") {
		t.Errorf("set results area: %v", err)
	}
	// A large results area that fits is built.
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `a+`, FindFunc: "f", Streaming: maxRes(1 << 20)}}, 0, true); err != nil {
		t.Errorf("results_per_call 1 Mi: %v", err)
	}
	// The check counts a wasi 0.3.0 representation whole: its reading end
	// and closed flag after the 0.2 fields.
	for _, sz := range []StreamSize{{StateBytes: 13, OutBytes: 8 * 3, ResultsPerCall: 3}, {StateBytes: 1 << 20, OutBytes: 12 * 1001, ResultsPerCall: 1001, IDSpace: 70}} {
		e := streamExport{size: sz, in: &streamIn{}}
		if got, max := int64(e.allocBytes()), streamLayoutBytes(sz); got > max {
			t.Errorf("%+v: a 0.3.0 representation takes %d bytes, the check counts %d", sz, got, max)
		}
	}
	// An automaton needing more registers than a table entry's 12 bits hold.
	{
		rp, err := resolvePattern(`a+`, nil, &CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tree, err := rp.parse()
		if err != nil {
			t.Fatal(err)
		}
		pg, _ := compileProg(tree)
		d, err := buildStreamFind(pg, config.DefaultStreamMaxStates, false)
		if err != nil {
			t.Fatal(err)
		}
		d.maxRegs = sfiRegsMask + 1
		if _, _, _, err := newStreamFindEmit(d, `pattern "p"`, "f", streamOn(), 0, nil); err == nil || !strings.Contains(err.Error(), "registers, over") {
			t.Errorf("registers: %v", err)
		}
		d.nslots = 2
		if _, _, _, err := newStreamFindEmit(d, `pattern "p"`, "f", streamOn(), 0, nil); err == nil || !strings.Contains(err.Error(), "streaming groups automaton needs") {
			t.Errorf("groups registers: %v", err)
		}
	}
	// More distinct member lists than a one-shot table's 15 bits number.
	lt := newSSTables()
	lt.list = make([][2]uint32, ssListMax+1)
	if _, err := lt.add([]uint32{1}); err == nil || !strings.Contains(err.Error(), "distinct lists of members") {
		t.Errorf("member lists: %v", err)
	}
	// The opt-in builds it, notes and all; match_func alongside.
	sp, err := buildStreamPattern(config.PatternEntry{Regexp: `a\w*z|a`, FindFunc: "f", MatchFunc: "m", Streaming: streamOn("unbounded_buffer", "64KB")})
	if err != nil || sp.readPast != streamReadPastUnbounded || sp.match == nil || len(sp.find.rows) == 0 {
		t.Fatalf("opted in: %+v %v", sp, err)
	}
	// A notes record over 255 bytes.
	d := sp.find
	d.rows = make([]int32, 8*maxNotesBytesPerPos+1)
	if _, err := checkReadPast(d, `pattern "p"`, "", streamOn("unbounded_buffer", "64KB")); err == nil ||
		!strings.Contains(err.Error(), "256 bytes of notes per kept byte") || !strings.Contains(err.Error(), "simplify the pattern") {
		t.Errorf("notes record: %v", err)
	}
	if _, err := checkReadPast(d, `set "s"`, `"m"`, streamOn()); err == nil || !strings.Contains(err.Error(), `set "s": member "m"`) ||
		!strings.Contains(err.Error(), "to this set") {
		t.Errorf("set member read-past: %v", err)
	}
}

// TestStreamSetErrors: a set's members over max_states, per capability, and
// an unbounded member, each naming the set and the member.
func TestStreamSetErrors(t *testing.T) {
	pats := []config.PatternEntry{{Regexp: `AKIA[0-9A-Z]{16}`, Name: "aws"}, {Regexp: `a\w*z|a`}}
	mk := func(sc config.SetConfig) (config.BuildConfig, config.SetConfig) {
		sc.Name, sc.Patterns = "s", config.PatternSelector{All: true}
		sc.Regexps = []string{`x+`}
		return config.BuildConfig{Patterns: pats, Sets: []config.SetConfig{sc}}, sc
	}
	for _, c := range []struct {
		name string
		sc   config.SetConfig
		want string
	}{
		{"find", config.SetConfig{Find: "f", Streaming: streamOn("max_states", "10")}, `set "s": member "aws": its streaming find automaton is over max_states (10 states)`},
		{"scan", config.SetConfig{ScanAll: "f", Streaming: streamOn("max_states", "5")}, `member "aws": its streaming scan automaton`},
		{"anchored", config.SetConfig{MatchAny: "f", Streaming: streamOn("max_states", "5")}, `member "aws": its streaming match_any / match_all automaton`},
		{"unbounded", config.SetConfig{Find: "f", Streaming: streamOn()}, `set "s": member "a\\w*z|a": a STREAMING find`},
	} {
		cfg, sc := mk(c.sc)
		if _, err := buildStreamSet(cfg, sc); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// Every capability, every member, under a limit that splits the products.
	cfg, sc := mk(config.SetConfig{Find: "f", ScanAny: "a", MatchAll: "m", Streaming: streamOn("unbounded_buffer", "1KB", "max_states", "40")})
	ss, err := buildStreamSet(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss.findSide) != 1 || ss.sideIdx[0] != 1 || len(ss.findProducts) != 1 || len(ss.scan) < 2 || len(ss.anchored) < 1 {
		t.Errorf("partition: side %v products %d scan %d anchored %d", ss.sideIdx, len(ss.findProducts), len(ss.scan), len(ss.anchored))
	}
	// A member that does not parse, and a set whose members disagree on the mode.
	bad := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: `a(`}}}
	bsc := config.SetConfig{Name: "b", Find: "f", Patterns: config.PatternSelector{All: true}, Streaming: streamOn()}
	if _, err := buildStreamSet(bad, bsc); err == nil || !strings.Contains(err.Error(), `set "b": member "a("`) {
		t.Errorf("syntax: %v", err)
	}
	mixed := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: `é`}, {Regexp: `a`, ByteMode: true}}}
	if _, err := buildStreamSet(mixed, bsc); err == nil || !strings.Contains(err.Error(), "one mode") {
		t.Errorf("mixed modes: %v", err)
	}
}

// TestStreamProductLimits: products refuse past their limit, and the greedy
// partition starts a new group when one does not fit.
func TestStreamProductLimits(t *testing.T) {
	d := sfBuildTest(t, `abcd|ab`, false, 4096, false)
	a := sfBuildTest(t, `foo`, false, 4096, false).lockstep(4096)
	b := d.lockstep(4096)
	if buildStreamProduct([]*lockAuto{a, b}, []int{0, 1}, 0) != nil || buildStreamProduct([]*lockAuto{a, b}, []int{0, 1}, 3) != nil {
		t.Error("product built past its limit")
	}
	if n := len(b.nregs); d.lockstep(0) != nil || d.lockstep(n-1) != nil || d.lockstep(n) == nil {
		t.Errorf("a lockstep automaton of %d states: built past its limit, or refused at it", n)
	}
	n := 0
	for _, act := range buildStreamProduct([]*lockAuto{a, b}, []int{0, 1}, 4096).actions {
		n += act.ops()
	}
	func() {
		defer func(v int) { streamProductMaxOps = v }(streamProductMaxOps)
		streamProductMaxOps = n
		if buildStreamProduct([]*lockAuto{a, b}, []int{0, 1}, 4096) == nil {
			t.Errorf("a product of %d operations refused at its limit", n)
		}
		streamProductMaxOps = n - 1
		if buildStreamProduct([]*lockAuto{a, b}, []int{0, 1}, 4096) != nil {
			t.Errorf("a product of %d operations built past its limit", n)
		}
	}()
	ea, _ := buildExistAutoTest(t, `foo`)
	if buildExistProduct([]*existAuto{ea}, []int{0}, 0) != nil || buildExistProduct([]*existAuto{ea, ea}, []int{0, 1}, 2) != nil {
		t.Error("existence product built past its limit")
	}
	aa := buildAnchoredAutoTest(t, `foo`)
	if buildAnchoredProduct([]*anchoredAuto{aa}, []int{0}, 0) != nil || buildAnchoredProduct([]*anchoredAuto{aa, aa}, []int{0, 1}, 2) != nil {
		t.Error("anchored product built past its limit")
	}
	defer func() {
		if recover() == nil {
			t.Error("partitionGreedy accepted an item that does not build alone")
		}
	}()
	partitionGreedy([]int{0}, func([]int) (int, bool) { return 0, false })
}

// TestStreamSetProductOps: the operations limit splits a set whose one product
// was over WebAssembly's function size cap, and a member over the limit alone
// runs side by side.
func TestStreamSetProductOps(t *testing.T) {
	yml := "import_module: t\npatterns: []\nsets:\n  - name: s\n    find: sf\n    unicode: false\n" +
		"    streaming: {unbounded_buffer: 64KiB}\n    regexps:\n"
	for _, p := range []string{`\w+@\w|\w`, `\d[^\n]\w`, `[^@][^\n]\d.`, `0x[0-9a-f]{1,4}h|0`,
		`-?\d{1,3}(?:\.\d{1,3})?`, `(?:\w\W){1,2}\d|\w`, `[^;]=\w{1,3};|[^;]`, `[^x]\w\d`,
		`[^\n]\s\d\d`, `[a-f]{2,4}x|[a-f]`, `[A-Z][a-z]\d|[A-Z]`} {
		yml += "      - '" + p + "'\n"
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	build := func() *streamSet {
		t.Helper()
		ss, err := buildStreamSet(cfg, cfg.Sets[0])
		if err != nil {
			t.Fatal(err)
		}
		n := len(ss.findSide)
		for _, p := range ss.findProducts {
			n += len(p.members)
			if ops := productOps(p); ops > streamProductMaxOps {
				t.Errorf("a product of %d operations, over %d", ops, streamProductMaxOps)
			}
		}
		if n != 11 {
			t.Errorf("%d members placed, want 11", n)
		}
		return ss
	}
	side := len(build().findSide)
	if n := len(build().findProducts); n < 2 {
		t.Errorf("%d products, want the set split", n)
	}
	if _, _, err := CompileFile(cfg, ""); err != nil {
		t.Errorf("the split set does not compile: %v", err)
	}
	defer func(v int) { streamProductMaxOps = v }(streamProductMaxOps)
	streamProductMaxOps = 20
	if n := len(build().findSide); n <= side {
		t.Errorf("%d members side by side under a limit of 20 operations, %d under the default", n, side)
	}
}

// productOps is p's operations as the budget counts them: every distinct
// action, its transitions' and its states' end-of-input emits.
func productOps(p *streamProduct) int {
	seen := map[string]bool{}
	ops := 0
	add := func(a spAction) {
		if k := a.key(); !a.empty() && !seen[k] {
			seen[k] = true
			ops += a.ops()
		}
	}
	for _, a := range p.actions {
		add(a)
	}
	for _, e := range p.eof {
		add(spAction{emit: e})
	}
	return ops
}

// TestStreamSetProductOpsEOF: a product's end-of-input emits count against
// the operations limit. Fourteen members that each match at the end of the
// input, under max_states 65,536, built ONE product whose next function was
// 15,529,780 bytes — twice WebAssembly's cap — because only the transitions'
// actions were counted; counted, the set splits and compiles. Past the limit
// (raised here), the compile is refused naming the set's stream function and
// the streaming setting, not a Backtracking body.
func TestStreamSetProductOpsEOF(t *testing.T) {
	yml := "import_module: t\npatterns: []\nsets:\n  - name: s\n    find: sf\n" +
		"    streaming: {max_states: 65536}\n    regexps:\n"
	for x := 'a'; x <= 'n'; x++ {
		yml += "      - '[a-n]*" + string(x) + "[a-n]*\\z'\n"
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := buildStreamSet(cfg, cfg.Sets[0])
	if err != nil {
		t.Fatal(err)
	}
	n := len(ss.findSide)
	for _, p := range ss.findProducts {
		n += len(p.members)
		if ops := productOps(p); ops > streamProductMaxOps {
			t.Errorf("a product of %d operations, over %d", ops, streamProductMaxOps)
		}
	}
	if n != 14 || len(ss.findProducts) < 2 {
		t.Errorf("%d members placed in %d products, want 14 split over 2 or more", n, len(ss.findProducts))
	}
	if _, _, err := CompileFile(cfg, ""); err != nil {
		t.Fatalf("the split set does not compile: %v", err)
	}
	defer func(v int) { streamProductMaxOps = v }(streamProductMaxOps)
	streamProductMaxOps = 1 << 30
	_, _, err = CompileFile(cfg, "")
	if !errors.Is(err, ErrFunctionTooLarge) {
		t.Fatalf("one product past the cap: err = %v, want ErrFunctionTooLarge", err)
	}
	for _, w := range []string{`stream function generated for set "s"`, "streaming: {max_states: N}"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error lacks %q: %v", w, err)
		}
	}
	if strings.Contains(err.Error(), "max_bt_instructions") {
		t.Errorf("error blames a Backtracking body: %v", err)
	}
}

// TestStreamProductSkipDeadPair: a product of `\Aab` and `\Acd` dies on
// the byte after an exit byte that is not the member's second, so the pair
// set is refused and the skip probes the exit set alone.
func TestStreamProductSkipDeadPair(t *testing.T) {
	cfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", Find: "sf", Regexps: []string{`\Aab`, `\Acd`},
		Streaming: config.StreamingConfig{On: true}}}}
	ss, err := buildStreamSet(cfg, cfg.Sets[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ss.findProducts) == 0 {
		t.Fatal("no product")
	}
	for _, p := range ss.findProducts {
		if _, sk := planProductSkip(p); sk != nil && sk.pair {
			t.Error("a pair probe over a product that dies")
		}
	}
	if _, _, err := CompileFile(cfg, ""); err != nil {
		t.Fatal(err)
	}
}

func buildExistAutoTest(t *testing.T, p string) (*existAuto, resolvedProg) {
	t.Helper()
	pg, ok := streamProgFor(p, false)
	if !ok {
		t.Fatal(p)
	}
	e, err := buildExistAuto(pg, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return e, pg
}

func buildAnchoredAutoTest(t *testing.T, p string) *anchoredAuto {
	t.Helper()
	pg, ok := streamProgFor(p, false)
	if !ok {
		t.Fatal(p)
	}
	a, err := buildAnchoredAuto(pg, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestStreamLockstep: which find automata a product can step, and how many
// searches a state of one carries.
func TestStreamLockstep(t *testing.T) {
	for _, c := range []struct {
		p       string
		uni, an bool
		layers  int // 0: no lockstep automaton
	}{
		{`foo`, false, false, 1},
		{`x*`, false, false, 1},      // records on every byte
		{`abcd|ab`, false, false, 2}, // read-past 2
		{`abababab|a|b`, false, false, 7},
		{`\p{Cyrillic}+`, true, false, 2}, // read-past 2: the next character's bytes
		{`a\w*z|a`, false, false, 0},      // unbounded
		{`foo`, false, true, 0},           // anchored
		{`x*`, true, false, 0},            // pending starts
	} {
		l := sfBuildTest(t, c.p, c.uni, 16384, c.an).lockstep(16384)
		got := 0
		if l != nil {
			got = l.layers
		}
		if got != c.layers {
			t.Errorf("%q (unicode %v, anchored %v): %d layers, want %d", c.p, c.uni, c.an, got, c.layers)
		}
	}
}

// TestStreamLockstepMatchesGo: products of members that read several bytes
// past a match before it is decided — matches inside the bytes read past one,
// longer matches that drop them, assertions there, the input's end at every
// point — report what Go reports.
func TestStreamLockstepMatchesGo(t *testing.T) {
	for _, c := range []struct {
		patterns []string
		alphabet string
		uni      bool
	}{
		{[]string{`abcd|ab`, `bc|c`, `abababab|a|b`}, "abcd", false},
		{[]string{`a(?:bcde)?`, `b(?:cdef|cd)?`, `[a-f]{3}|[a-f]`}, "abcdef", false},
		{[]string{`(?:ab){1,3}c|ab|b`, `(?:aba|b){1,2}b|a`}, "abc", false},
		{[]string{`ab \bcd|ab\b|a`, `(?:a\B|b)b|b`}, "ab cd", false},
		{[]string{`(?m)a\nb$|a$|\n`, `(?m)^ab\n^a|^a`}, "ab\n", false},
		{[]string{`(?:abc|)`, `(?:a|b)?(?:ab)?`, `(?:aab|a*?)b?`}, "abc", false},
		{[]string{`\p{Cyrillic}+`, `я|яз`, `[а-я]{2}ok|[а-я]`, `[^a-z]я|.`}, "яжokz中", true},
		{[]string{`\pL{3}|\pL`, `😀ж|😀|ж`}, "aж中😀 ", true},
	} {
		locks, members := make([]*lockAuto, len(c.patterns)), make([]int, len(c.patterns))
		res := make([]*regexp.Regexp, len(c.patterns))
		past := 0
		for i, p := range c.patterns {
			d := sfBuildTest(t, p, c.uni, 16384, false)
			past = max(past, d.readPast())
			if locks[i] = d.lockstep(16384); locks[i] == nil {
				t.Fatalf("%q: no lockstep automaton", p)
			}
			members[i], res[i] = i, regexp.MustCompile(p)
		}
		if past < 2 {
			t.Errorf("%q: no member reads past a match", c.patterns)
		}
		p := buildStreamProduct(locks, members, 1<<20)
		ss := &streamSet{findProducts: []*streamProduct{minimizeStreamProduct(p)}}
		r := rand.New(rand.NewSource(1))
		letters := []rune(c.alphabet)
		for trial := 0; trial < 4000; trial++ {
			var in []byte
			for n := r.Intn(14); n > 0; n-- {
				in = utf8.AppendRune(in, letters[r.Intn(len(letters))])
			}
			got := setFindAll(ss, len(c.patterns), in, []int{r.Intn(len(in) + 1)}, false)
			for i, re := range res {
				var want [][2]int
				for _, m := range re.FindAllIndex(in, -1) {
					want = append(want, [2]int{m[0], m[1]})
				}
				if fmt.Sprint(got[i]) != fmt.Sprint(want) {
					t.Fatalf("%q of %q over %q: %v, Go %v", c.patterns[i], c.patterns, in, got[i], want)
				}
			}
		}
	}
}

// TestStreamDecoder: the UTF-8 decoder's every state and byte category.
func TestStreamDecoder(t *testing.T) {
	type tc struct {
		u         u8State
		c         int
		next      u8State
		brk, done bool
	}
	for _, x := range []tc{
		{u8None, 'a', u8None, false, false}, {u8None, 0xC3, u8Need1, false, false}, {u8None, 0xE0, u8Need2E0, false, false},
		{u8None, 0xED, u8Need2ED, false, false}, {u8None, 0xE1, u8Need2, false, false}, {u8None, 0xF0, u8Need3F0, false, false},
		{u8None, 0xF4, u8Need3F4, false, false}, {u8None, 0xF2, u8Need3, false, false}, {u8None, 0xF5, u8None, false, false},
		{u8Need1, 0x80, u8None, false, true}, {u8Need1, 'a', u8None, true, false}, {u8Need1, -1, u8None, true, false},
		{u8Need2, 0xBF, u8Need1, false, false}, {u8Need2E0, 0x9F, u8None, true, false}, {u8Need2E0, 0xA0, u8Need1, false, false},
		{u8Need2ED, 0xA0, u8None, true, false}, {u8Need2ED, 0x9F, u8Need1, false, false},
		{u8Need3, 0x80, u8Need2, false, false}, {u8Need3F0, 0x8F, u8None, true, false}, {u8Need3F0, 0x90, u8Need2, false, false},
		{u8Need3F4, 0x90, u8None, true, false}, {u8Need3F4, 0x8F, u8Need2, false, false}, {u8Need1, 0xC3, u8Need1, true, false},
	} {
		n, b, d := u8Step(x.u, x.c)
		if n != x.next || b != x.brk || d != x.done {
			t.Errorf("u8Step(%d, %#x) = %d %v %v, want %d %v %v", x.u, x.c, n, b, d, x.next, x.brk, x.done)
		}
	}
	cats := map[byte]bool{}
	for c := 0; c < 256; c++ {
		cats[u8Category(c)] = true
	}
	if len(cats) != 13 {
		t.Errorf("%d byte categories, want 13", len(cats))
	}

	// The decoder, utf8LeadLen and utf8Sequences say the same thing about
	// every lead byte and every byte after it.
	for lead := 0; lead < 256; lead++ {
		var seq [][2]byte
		for _, s := range utf8Sequences {
			if lead >= int(s[0][0]) && lead <= int(s[0][1]) {
				seq = s
			}
		}
		if n := utf8LeadLen(byte(lead)); n != max(len(seq), 1) {
			t.Errorf("utf8LeadLen(%#x) = %d, want %d", lead, n, max(len(seq), 1))
		}
		u := u8Lead(lead)
		if seq == nil {
			if u != u8None {
				t.Errorf("u8Lead(%#x) = %d, want none", lead, u)
			}
			continue
		}
		for i, r := range seq[1:] {
			after := u
			for c := 0; c < 256; c++ {
				n, brk, done := u8Step(u, c)
				in, last := c >= int(r[0]) && c <= int(r[1]), i == len(seq)-2
				if brk == in || done != (in && last) {
					t.Errorf("after %#x, byte %d = %#x: brk %v done %v, the sequence's range %v", lead, i+1, c, brk, done, r)
				}
				if in {
					after = n
				}
			}
			u = after
		}
	}
	// Bytes of one category are alike in every state.
	first := map[byte]int{}
	for c := 0; c < 256; c++ {
		f, ok := first[u8Category(c)]
		if !ok {
			first[u8Category(c)] = c
			continue
		}
		for u := u8None; u < u8States; u++ {
			n, b, d := u8Step(u, c)
			fn, fb, fd := u8Step(u, f)
			if n != fn || b != fb || d != fd {
				t.Errorf("bytes %#x and %#x share a category and differ in state %d", f, c, u)
			}
		}
	}
	for k, want := range map[int8]rune{skBound: -1, skWord: 'a', skNL: '\n', skOther: ' '} {
		if streamKindRune(k) != want || k != skBound && streamKind(int(want)) != k {
			t.Errorf("kind %d", k)
		}
	}
	if (&errStreamStates{limit: 7}).Error() != "its streaming automaton has more than 7 states" {
		t.Error("errStreamStates")
	}
}

// TestStreamDeadAndComplete: a find that can only match at 0 goes dead, the
// anchored pair completes once every member has died, and scan_all once every
// member is found.
func TestStreamDeadAndComplete(t *testing.T) {
	d := sfBuildTest(t, `\Aab`, false, 4096, false)
	r := newSFRun(d, false)
	r.push([]byte("abxxxx"))
	if !r.done || len(r.out) != 1 {
		t.Errorf(`\Aab: done %v out %v`, r.done, r.out)
	}
	m := sfBuildTest(t, `ab`, false, 4096, true)
	r = newSFRun(m, false)
	r.push([]byte("x"))
	if !r.done || len(r.out) != 0 {
		t.Errorf("match_func dead: done %v out %v", r.done, r.out)
	}
	r = newSFRun(m, false)
	r.push([]byte("abc"))
	if !r.done || len(r.out) != 1 || r.out[0] != [2]int{0, 2} {
		t.Errorf("match_func decided early: done %v out %v", r.done, r.out)
	}
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: `ab`}, {Regexp: `cd`}}}
	sc := config.SetConfig{Name: "s", ScanAll: "s", MatchAny: "m", Patterns: config.PatternSelector{All: true}, Streaming: streamOn()}
	cfg.Sets = []config.SetConfig{sc}
	ss, err := buildStreamSet(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	p := ss.scan[0]
	st := int(p.start)
	for _, c := range []byte("abcd.") {
		st = int(p.trans[p.at(st, int(c))])
	}
	if !p.done[st] {
		t.Error("scan_all: every member found, not done")
	}
	a := ss.anchored[0]
	st = int(a.start)
	for _, c := range []byte("x") {
		st = int(a.trans[a.at(st, int(c))])
	}
	if !a.done[st] {
		t.Error("match_any: every member dead, not done")
	}
}
