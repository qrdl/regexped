package compile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// A streaming match_func compiles to its four stream exports and no
// whole-input match export, in a standalone and an embedded module, beside
// the entry's other exports and in a config with sets; every module
// validates. What the exports ANSWER is checked by running them
// (tools/re2test -stream, tools/fuzz's stream tests): the module has no WASM
// runtime.
func TestStreamMatchModule(t *testing.T) {
	on := config.StreamingConfig{On: true}
	entries := []config.PatternEntry{
		{Regexp: `a(?:b*c)?`, Name: "p", MatchFunc: "pm", Streaming: on},
		{Regexp: `(x)y+`, Name: "q", MatchFunc: "qm", GroupsFunc: "qg", Streaming: on},
		{Regexp: `[^\x00-\x{10FFFF}]`, MatchFunc: "never", Streaming: on}, // dead after any byte
		{Regexp: `z+`, MatchFunc: "plain"},
	}
	for _, standalone := range []bool{true, false} {
		w, _, err := Compile(entries, 0, standalone)
		if err != nil {
			t.Fatalf("standalone=%v: %v", standalone, err)
		}
		validateWASM(t, w)
		for _, name := range []string{"pm_open", "pm_push", "pm_finish", "pm_rebase", "qm_push", "qg_next", "never_open", "plain"} {
			if !moduleExports(w, name) {
				t.Errorf("standalone=%v: no export %q", standalone, name)
			}
		}
		for _, name := range []string{"pm", "qm", "qg", "pm_next", "pm_discardable"} {
			if moduleExports(w, name) {
				t.Errorf("standalone=%v: export %q", standalone, name)
			}
		}
	}
	// In a config with sets (the set assembler).
	cfg := config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{
		{Name: "s", MatchAny: "s_any", Patterns: config.PatternSelector{All: true}},
	}}
	for _, out := range []string{"", "merged.wasm"} {
		cfg.Output = out
		w, _, err := CompileFile(cfg, "")
		if err != nil {
			t.Fatalf("with a set, output %q: %v", out, err)
		}
		validateWASM(t, w)
		for _, name := range []string{"pm_open", "pm_push", "pm_finish", "pm_rebase", "s_any"} {
			if !moduleExports(w, name) {
				t.Errorf("with a set, output %q: no export %q", out, name)
			}
		}
		if moduleExports(w, "pm") {
			t.Errorf("with a set, output %q: whole-input export pm", out)
		}
	}
}

// The stream's StreamSize reaches the stubs through SearchSizes, under the
// match_func's name.
func TestStreamMatchSize(t *testing.T) {
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{
		{Regexp: `ab+`, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}},
		{Regexp: `ab+`, MatchFunc: "w"},
	}}
	m, err := SearchSizes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := m["m"].Stream
	if s == nil || !s.OneShot || s.StateBytes != smBlockBytes || s.OutBytes != abi.StreamOutMinBytes {
		t.Fatalf("m: %+v", s)
	}
	if m["w"].Stream != nil {
		t.Errorf("w: a whole-input match has a StreamSize")
	}
}

// Over max_states, the streaming match_func is a compile error naming
// streaming and both remedies.
func TestStreamMatchOverLimit(t *testing.T) {
	re := config.PatternEntry{Regexp: `(?:a|b)*a(?:a|b){10}`, Name: "big", MatchFunc: "m",
		Streaming: config.StreamingConfig{On: true, MaxStates: 64}}
	_, _, err := Compile([]config.PatternEntry{re}, 0, true)
	if err == nil {
		t.Fatal("compiled")
	}
	for _, w := range []string{"STREAMING", "max_states", "turn streaming off"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q lacks %q", err, w)
		}
	}
}

// The tables are the automaton's: a Go walk over the emitted bytes, as push
// and finish walk them, answers as the whole-input match does (the reference
// full match), including the end of the input when it matches.
func TestStreamMatchTables(t *testing.T) {
	for _, c := range []struct {
		pat string
		in  string
	}{
		{`a(?:b*c)?`, "abbbx"}, {`a(?:b*c)?`, "abbc"}, {`a(?:b*c)?`, "a"}, {`a+`, "aab"}, {`a|ab`, "ab"},
		{`a|ab`, "abc"}, {`(?:ab|a)$`, "ab"}, {`x*`, ""}, {`x*`, "y"}, {`\bfoo\b`, "foo"}, {`\bfoo\b`, "foox"},
		{`[^\x00-\xff]`, "a"}, {`(?:[^,\n]*\n)*`, "ab,c\nde\n"}, {`(?:[^,\n]*\n)*`, "abc\nde"},
		{`"(?:[^"\\]|\\.)*"`, `"a\"b\\"`}, {`"(?:[^"\\]|\\.)*"`, `"a"b"`},
		{`(?:(?:a{1}){0,2})`, "aa"}, {`(?:(?:a{1}){0,2})`, "aaa"}, {`(?:a{0,1}){3,4}`, "aaa"},
	} {
		re := config.PatternEntry{Regexp: c.pat, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}}
		rp := sfProgTest(t, c.pat, false)
		m, seg, _, err := buildStreamMatchEmit(re, rp, 64)
		if err != nil {
			t.Fatal(err)
		}
		got := walkMatchTables(m, parseDataSegments(seg)[0].data, []byte(c.in))
		want := -1
		if refFullMatch(rp.prog, []byte(c.in)) {
			want = len(c.in)
		}
		if got != want {
			t.Errorf("%s over %q: tables %d, reference %d", c.pat, c.in, got, want)
		}
	}
}

// The match_func stream's automaton is minimized — the previous byte's kind
// split `[^,\n]*` into states that alternate and none looped — and a state
// every byte but a sparse set keeps is a SKIP state, numbered first and named
// by --verbose; a pattern with none gets no skip.
func TestStreamMatchLoopSkip(t *testing.T) {
	for _, c := range []struct {
		pat   string
		skips int
	}{
		{`(?:[^,\n]*(?:,[^,\n]*)*\n)*`, 1}, {`"(?:[^"\\]|\\.)*"`, 1}, {`[^\x00-\x08\x0e-\x1f]*`, 1},
		{`(?:\w+\s+)*\w*`, 0}, {`[A-Za-z0-9+/]*={0,2}`, 0}, {`(?:[0-9a-f]{2})*`, 0},
	} {
		rp := sfProgTest(t, c.pat, false)
		a, err := buildAnchoredAuto(rp, 4096)
		if err != nil {
			t.Fatal(err)
		}
		re := config.PatternEntry{Regexp: c.pat, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}}
		m, _, _, err := buildStreamMatchEmit(re, rp, 64)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.auto.states) > len(a.states) {
			t.Errorf("%s: %d states minimized, %d built", c.pat, len(m.auto.states), len(a.states))
		}
		if len(m.skips) != c.skips || m.skipLimit != int32(c.skips)*m.rowBytes {
			t.Errorf("%s: %d skip states (limit %d), want %d", c.pat, len(m.skips), m.skipLimit, c.skips)
		}
		for k, exit := range m.skips {
			for b := range 256 {
				stays := m.auto.trans[k*len(m.auto.reps)+int(m.auto.classOf[b])] == int32(k)
				if stays == slices.Contains(exit, byte(b)) {
					t.Errorf("%s: skip state %d, byte %#x: stays %v, in the exit set %v", c.pat, k, b, stays, !stays)
				}
			}
		}
		cfg := config.BuildConfig{Patterns: []config.PatternEntry{re}}
		if got := reportOf(t, cfg).Patterns[0].Streams[0].LoopSkip; (got != "") != (c.skips > 0) {
			t.Errorf("%s: report %q", c.pat, got)
		}
		r := &Reporter{}
		if _, err := CompileModule(cfg, r); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		if err := r.Write(&b, VerboseFull, VerbosePlain); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(b.String(), "in a looping state: "); got != (c.skips > 0) {
			t.Errorf("%s: full text report names the loop skip: %v\n%s", c.pat, got, b.String())
		}
	}
	// `[^,\n]*` alone: one state, looping, after the merge (3 before: the kinds).
	a, _ := buildAnchoredAuto(sfProgTest(t, `[^,\n]*`, false), 4096)
	if b := minimizeAnchored(a); len(b.states) >= len(a.states) {
		t.Errorf("[^,\\n]*: %d states minimized, %d built", len(b.states), len(a.states))
	}
}

// chainAnchored is a hand-built automaton over one byte class: states 0 … n-2
// a chain, n-2 accepting, n-1 dead and looping. No two states behave alike,
// and refinement tells them apart one per pass, from the accepting end.
func chainAnchored(n int) *anchoredAuto {
	a := &anchoredAuto{reps: []int{0}, states: make([]*anState, n), trans: make([]int32, n),
		accept: make([]bool, n), dead: make([]bool, n)}
	for s := range n {
		a.trans[s] = int32(min(s+1, n-1)) //nolint:gosec // below n
	}
	a.accept[n-2], a.dead[n-1] = true, true
	return a
}

// minimizeAnchored returns its automaton unchanged when nothing merges — at
// every length (a chain is told apart one state per Moore pass; Hopcroft has
// no pass limit) — and merges what behaves alike.
func TestMinimizeAnchoredUnchanged(t *testing.T) {
	for _, n := range []int{3, 4, 300, 5000} {
		a := chainAnchored(n)
		if b := minimizeAnchored(a); b != a {
			t.Errorf("chain of %d: %d states, want the automaton unchanged", n, len(b.states))
		}
	}
	// The same chain with two dead states: they merge (control).
	a := chainAnchored(4)
	a.trans[2], a.dead[2], a.accept[2], a.accept[1] = 3, true, false, true
	if b := minimizeAnchored(a); len(b.states) != 3 {
		t.Errorf("two dead states: %d states, want 3", len(b.states))
	}
}

// mooreAnchored is the round-by-round (Moore) refinement minimizeAnchored
// replaced, run to its fixpoint with no pass limit: the reference partition,
// classes numbered by first state.
func mooreAnchored(a *anchoredAuto) *anchoredAuto {
	n, nc := len(a.states), len(a.reps)
	cls := make([]int32, n)
	for s := range n {
		switch {
		case a.dead[s]:
			cls[s] = 0
		case a.accept[s]:
			cls[s] = 1
		default:
			cls[s] = 2
		}
	}
	num := 0
	for _, k := range []int32{0, 1, 2} {
		if slices.Contains(cls, k) {
			num++
		}
	}
	key := make([]byte, 4*(nc+1))
	for {
		ids := map[string]int32{}
		next := make([]int32, n)
		for s := range n {
			binary.LittleEndian.PutUint32(key, uint32(cls[s])) //nolint:gosec // a class
			for c := range nc {
				binary.LittleEndian.PutUint32(key[4+4*c:], uint32(cls[a.trans[s*nc+c]])) //nolint:gosec // a class
			}
			id, ok := ids[string(key)]
			if !ok {
				id = int32(len(ids)) //nolint:gosec // below n
				ids[string(key)] = id
			}
			next[s] = id
		}
		cls = next
		if len(ids) == num {
			break
		}
		num = len(ids)
	}
	if num == n {
		return a
	}
	return mergeAnchored(a, cls, num)
}

func sameAnchored(x, y *anchoredAuto) bool {
	return len(x.states) == len(y.states) && x.start == y.start && slices.Equal(x.trans, y.trans) &&
		slices.Equal(x.accept, y.accept) && slices.Equal(x.dead, y.dead)
}

// Hopcroft's partition is Moore's at its fixpoint, numbered the same: on
// pattern automata in both modes (long chains past the old 256-pass limit
// among them) and on random automata of up to 5 classes.
func TestMinimizeAnchoredIsMoore(t *testing.T) {
	pats := []string{`[^,\n]*`, `a{300}`, `(?:[^,\n]*(?:,[^,\n]*)*\n)*`, `(?:\d{4}-\d\d-\d\d [^\n]*\n)*`,
		`[^\x00-\x08\x0e-\x1f]*`, `"(?:[^"\\]|\\.)*"`, `\bfoo\b.*`, `(?m)^a$\n^b$`, `a{0,2}`, `x*`,
		`(a|ab)(c|bcd)(d*)`, `[a-z]+@[a-z]+\.com`, `(?:ab){200}`, `[a-c]{260}x`, `[^,\n]*,[0-9a-f]{300}`,
		`\B\w+\b`, `$`, `^`, `(?:\w+\s)+\W*`, `(?:(?:a{1}){0,2})`, `(?:a{0,1}){3,4}`}
	for _, uni := range []bool{false, true} {
		for _, p := range pats {
			a, err := buildAnchoredAuto(sfProgTest(t, p, uni), 65536)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if m, h := mooreAnchored(a), minimizeAnchored(a); !sameAnchored(m, h) {
				t.Errorf("%q (unicode %v): Moore %d states, Hopcroft %d", p, uni, len(m.states), len(h.states))
			}
		}
	}
	rng := rand.New(rand.NewPCG(7, 7)) //nolint:gosec // a test's random automata
	for it := range 20000 {
		ns, nc := 1+rng.IntN(40), 1+rng.IntN(5)
		a := &anchoredAuto{reps: make([]int, nc), states: make([]*anState, ns), trans: make([]int32, ns*nc),
			accept: make([]bool, ns), dead: make([]bool, ns), start: int32(rng.IntN(ns))} //nolint:gosec // below ns
		k := 1 + rng.IntN(ns)
		for s := range ns {
			for c := range nc {
				a.trans[s*nc+c] = int32(rng.IntN(k + rng.IntN(ns-k+1))) //nolint:gosec // below ns
			}
			switch rng.IntN(4) {
			case 0:
				a.dead[s] = true
			case 1:
				a.accept[s] = true
			}
		}
		if m, h := mooreAnchored(a), minimizeAnchored(a); !sameAnchored(m, h) {
			t.Fatalf("random automaton %d (%d states, %d classes): Moore %d, Hopcroft %d", it, ns, nc, len(m.states), len(h.states))
		}
	}
}

// Past 256 refinement passes (Review 2, item 3.1): a long chain still has ONE
// dead state, looping, so a stream that died on a byte of any kind answers
// COMPLETE; and a looping state inside such a pattern still gets the skip.
func TestStreamMatchLongChain(t *testing.T) {
	for _, pat := range []string{`a{300}`, `(?:ab){200}`, `[a-c]{260}x`, `[0-9a-f]{300}`, strings.Repeat("q", 400)} {
		rp := sfProgTest(t, pat, false)
		re := config.PatternEntry{Regexp: pat, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}}
		m, seg, _, err := buildStreamMatchEmit(re, rp, 64)
		if err != nil {
			t.Fatal(err)
		}
		dead := 0
		for _, d := range m.auto.dead {
			if d {
				dead++
			}
		}
		if dead != 1 || m.deadRow < 0 {
			t.Fatalf("%.20s: %d dead states (row %d), want one", pat, dead, m.deadRow)
		}
		data := parseDataSegments(seg)[0].data
		for _, in := range []string{"z", "\n", " ", "#", "\xff"} {
			// One byte that no match starts with: the next row is the dead
			// row, which push tests for COMPLETE.
			st := int32(binary.LittleEndian.Uint32(data[m.transOff-m.cmapOff+m.start+m.classOff(data, in[0]):])) //nolint:gosec // a row
			if st != m.deadRow {
				t.Errorf("%.20s over %q: row %d, want the dead row %d", pat, in, st, m.deadRow)
			}
		}
	}
	rp := sfProgTest(t, `[^,\n]*,[0-9a-f]{300}`, false)
	re := config.PatternEntry{Regexp: `[^,\n]*,[0-9a-f]{300}`, MatchFunc: "m", Streaming: config.StreamingConfig{On: true}}
	m, _, _, err := buildStreamMatchEmit(re, rp, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.skips) != 1 {
		t.Errorf("[^,\\n]*,[0-9a-f]{300}: %d skip states, want 1", len(m.skips))
	}
}

// classOff is byte c's offset into a row, read from the class map in data as
// the step reads it.
func (m *streamMatchEmit) classOff(data []byte, c byte) int32 {
	if m.cm4 {
		return int32(data[c])
	}
	return 4 * int32(data[c])
}

// walkMatchTables runs the emitted tables over in, as push and finish do: the
// end of the input when it matches, -1 otherwise.
func walkMatchTables(m *streamMatchEmit, data []byte, in []byte) int {
	base := m.cmapOff
	st := m.start // a row
	for _, c := range in {
		st = int32(binary.LittleEndian.Uint32(data[m.transOff-base+st+m.classOff(data, c):]))
		if st == m.deadRow {
			return -1
		}
	}
	if data[m.acceptOff-base+st/m.rowBytes] == 0 {
		return -1
	}
	return len(in)
}

// --verbose names the stream (A7): its shape, automaton and fixed memory, at
// both levels; the entry's whole-input export is gone from its exports.
func TestStreamMatchReport(t *testing.T) {
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{
		{Regexp: `ab+c`, Name: "p", MatchFunc: "pm", Streaming: config.StreamingConfig{On: true}},
	}}
	rep := reportOf(t, cfg)
	if len(rep.Patterns) != 1 || len(rep.Patterns[0].Streams) != 1 {
		t.Fatalf("%+v", rep.Patterns)
	}
	p := rep.Patterns[0]
	st := p.Streams[0]
	if st.Export != "pm" || st.Of != "match_func" || st.Shape != "one-shot" || st.States == 0 ||
		st.StateBytes != smBlockBytes || st.OutBytes != abi.StreamOutMinBytes {
		t.Errorf("%+v", st)
	}
	if len(p.Exports) != 0 || !strings.Contains(p.EngineReason, "streaming only") {
		t.Errorf("exports %v, reason %q", p.Exports, p.EngineReason)
	}
	for _, level := range []VerboseLevel{VerboseBrief, VerboseFull} {
		r := &Reporter{}
		if _, err := CompileModule(cfg, r); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		if err := r.Write(&b, level, VerbosePlain); err != nil {
			t.Fatal(err)
		}
		want := "match(stream)"
		if level == VerboseFull {
			want = "stream: match_func pm — one-shot, anchored, whole input"
		}
		if !strings.Contains(b.String(), want) {
			t.Errorf("%s: %q lacks %q", level, b.String(), want)
		}
	}
}

func streamMIB(t *testing.T, size string) config.StreamingConfig {
	t.Helper()
	m, err := config.ParseMemorySize(size)
	if err != nil {
		t.Fatal(err)
	}
	return config.StreamingConfig{On: true, MaxInputBuffer: m}
}

// A streaming find_func compiles to its six stream exports and no
// whole-input find, standalone and embedded, beside other exports and in a
// config with sets; every module validates.
func TestStreamFindModule(t *testing.T) {
	on := config.StreamingConfig{On: true}
	kept := streamMIB(t, "64KiB")
	tru := true
	entries := []config.PatternEntry{
		{Regexp: `AKIA[0-9A-Z]{16}\b`, Name: "aws", FindFunc: "af", Streaming: on},
		{Regexp: `(x)y+`, Name: "q", FindFunc: "qf", GroupsFunc: "qg", MatchFunc: "qm", Streaming: kept},
		{Regexp: `^abc`, FindFunc: "anchored", Streaming: on},
		{Regexp: `[^\x00-\x{10FFFF}]`, FindFunc: "never", Streaming: on},
		{Regexp: `x*`, FindFunc: "empty", Streaming: kept},
		{Regexp: `\pL+`, FindFunc: "uni", Streaming: kept},
		{Regexp: `é*`, FindFunc: "uempty", Streaming: kept},                                                                                           // an empty match pending inside a character
		{Regexp: `(?:a\w*z)?`, FindFunc: "unbrej", Streaming: config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "64KiB").MaxInputBuffer}}, // a row a guard rejects
		{Regexp: `a\w*z|a`, FindFunc: "unb", Streaming: config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "64KiB").MaxInputBuffer}},
		{Regexp: `"[^"]*"x|"`, FindFunc: "unbu", Unicode: &tru, Streaming: config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "1GiB").MaxInputBuffer}},
		{Regexp: `z+`, FindFunc: "plain"},
	}
	for _, standalone := range []bool{true, false} {
		w, _, err := Compile(entries, 0, standalone)
		if err != nil {
			t.Fatalf("standalone=%v: %v", standalone, err)
		}
		validateWASM(t, w)
		for _, name := range append(config.StreamExportNames("find_func", "af"), "qf_next", "qm_push", "qg_next", "plain", "never_open", "uni_next") {
			if !moduleExports(w, name) {
				t.Errorf("standalone=%v: no export %q", standalone, name)
			}
		}
		for _, name := range []string{"af", "qf", "qm", "qg"} {
			if moduleExports(w, name) {
				t.Errorf("standalone=%v: export %q", standalone, name)
			}
		}
	}
	cfg := config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{
		{Name: "s", Find: "s_find", Patterns: config.PatternSelector{All: true}},
	}}
	for _, out := range []string{"", "merged.wasm"} {
		cfg.Output = out
		w, _, err := CompileFile(cfg, "")
		if err != nil {
			t.Fatalf("with a set, output %q: %v", out, err)
		}
		validateWASM(t, w)
		if !moduleExports(w, "af_next") || !moduleExports(w, "s_find") {
			t.Errorf("with a set, output %q: exports", out)
		}
	}
	m, err := SearchSizes(config.BuildConfig{Patterns: entries[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if s := m["af"].Stream; s == nil || s.OneShot || s.Batch || s.OutBytes != 8 || s.InputMin < 5 || s.StateBytes <= sfbRegs {
		t.Errorf("af: %+v", s)
	}
	// The one-read stream's notes: a groups_func's, asked to read once.
	_, _, m, err = CompileWithSearchSizes([]config.PatternEntry{
		{Regexp: `(a)\w*z|a`, GroupsFunc: "unb", Streaming: streamMIB(t, "64KiB")},
		{Regexp: `(")[^"]*"x|"`, GroupsFunc: "unbu", Unicode: &tru, Streaming: streamMIB(t, "1GiB")},
		{Regexp: `(\pL*)`, GroupsFunc: "pend", Unicode: &tru, Streaming: config.StreamingConfig{On: true}}, // an empty match decided inside a character
		{Regexp: `()`, GroupsFunc: "empty", Streaming: config.StreamingConfig{On: true}},                   // no start register
	}, 0, true, EngineType(0), CompileOptions{GroupsWay: GroupsWayOneRead})
	if err != nil {
		t.Fatal(err)
	}
	// (a)\w*z|a: one row; a 64 KiB cap is 65,536 records of 1 byte.
	if s := m["unb"].Stream; s == nil || s.NotesMax != 65536 || s.InputMin != 65540 || s.StateBytes%8 != 0 {
		t.Errorf("unb: %+v", s)
	}
	// A 1 GiB cap passes 2^30 bytes of notes: capped there.
	if s := m["unbu"].Stream; s == nil || s.NotesMax <= 1<<29 || s.NotesMax > 1<<30 {
		t.Errorf("unbu: %+v", s)
	}
}

// The streaming find's compile errors: a match of any length with no
// max_input_buffer, a groups stream's unbounded read-past with none, and
// max_input_buffer below what a stream needs.
func TestStreamFindErrors(t *testing.T) {
	for _, c := range []struct {
		re   config.PatternEntry
		want []string
	}{
		{config.PatternEntry{Regexp: `a\w*z|a`, FindFunc: "f", Streaming: config.StreamingConfig{On: true}},
			[]string{"a match of it can have any length", "max_input_buffer: 64KB", "turn streaming off"}},
		{config.PatternEntry{Regexp: `(a)\w*z|a`, GroupsFunc: "f", Streaming: config.StreamingConfig{On: true}},
			[]string{"a match of it can have any length", "max_input_buffer"}},
		{config.PatternEntry{Regexp: `(a)bcd|ab`, GroupsFunc: "f", Streaming: streamMIB(t, "5")},
			[]string{"max_input_buffer: 5", "below the 6 bytes", "at least 6"}},
	} {
		_, _, err := Compile([]config.PatternEntry{c.re}, 0, true)
		if err == nil {
			t.Errorf("%s: compiled", c.re.Regexp)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q lacks %q", c.re.Regexp, err, w)
			}
		}
	}
	if _, _, err := Compile([]config.PatternEntry{{Regexp: `(a)bcd|ab`, GroupsFunc: "f", Streaming: streamMIB(t, "6")}}, 0, true); err != nil {
		t.Errorf("max_input_buffer at K + 4: %v", err)
	}
	_, _, err := Compile([]config.PatternEntry{{Regexp: `(a)\w*z|a`, GroupsFunc: "f", Streaming: config.StreamingConfig{On: true}}}, 0, true,
		CompileOptions{GroupsWay: GroupsWayOneRead})
	if err == nil || !strings.Contains(err.Error(), "unbounded number of bytes") {
		t.Errorf("one read, no max_input_buffer: %v", err)
	}
}

// Every shape of a find_func stream's checks and of what its find keeps for a
// text: whether the checks are exact, how late a match may then come, and
// what the caller must have room for.
func TestStreamFindShapes(t *testing.T) {
	stream := func(maxStates int, limit string) config.StreamingConfig {
		sc := config.StreamingConfig{On: true, MaxStates: config.Count(maxStates)}
		if limit != "" {
			sc.MaxInputBuffer = streamMIB(t, limit).MaxInputBuffer
		}
		return sc
	}
	bt := CompileOptions{MaxDFAStates: -1}
	for _, c := range []struct {
		name    string
		re      config.PatternEntry
		opts    CompileOptions
		loosen  int  // the counted repeats loosened in the backward check, 0 none
		noFwd   bool // no forward check
		lateBy  int
		decides string
	}{
		{name: "assertions", re: config.PatternEntry{Regexp: `(?m)\bfoo\b|^x\B|0*^0`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "a loop state left on 1 byte", re: config.PatternEntry{Regexp: `"[^"]*"`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "a loop state left on a newline", re: config.PatternEntry{Regexp: `(?m)^[^\n]*ERROR`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "begins the text", re: config.PatternEntry{Regexp: `\Afoo[0-9]*`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "Unicode mode", re: config.PatternEntry{Regexp: `\pL{1,3}é`, Streaming: stream(0, "")}, decides: "as soon as it is certain"},
		{name: "more than 64 classes", re: config.PatternEntry{Regexp: `aXbYcZdWeVfUgThSiRjQkPlOmNn0o1p2q3r4s5t6u7v8w9x-y_z=A,B;C:D.E/F!G@H#I%J&K~L<M>|z`, Streaming: stream(0, "")},
			decides: "as soon as it is certain"},
		{name: "a loosened check", re: config.PatternEntry{Regexp: `a[ab]{100}c`, Streaming: stream(96, "")}, loosen: 64, noFwd: true, lateBy: 103,
			decides: "once its start is more than 103 B old, or the input ends"},
		{name: "a loosened check, Unicode mode", re: config.PatternEntry{Regexp: `é[ab]{100}c`, Streaming: stream(96, "")}, loosen: 64, noFwd: true, lateBy: 104,
			decides: "once its start is more than 104 B old, or the input ends"},
		{name: "a loosened check, any length", re: config.PatternEntry{Regexp: `a[ab]{100}c.*d`, Streaming: stream(96, "1KiB")}, loosen: 64, noFwd: true, lateBy: -1,
			decides: "possibly late: when max_input_buffer is reached or the input ends, at worst"},
		{name: "a Backtracking find", re: config.PatternEntry{Regexp: `(?:a|b)*a(?:a|b){3}c|a`, Streaming: stream(0, "1KiB")}, opts: bt, decides: "as soon as it is certain"},
		{name: "a find with notes", re: config.PatternEntry{Regexp: `a\w*z|a`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "a find with notes and a Backtracking memo", re: config.PatternEntry{Regexp: `a[ab]{12}(?:c\w*z)?`, Streaming: stream(0, "1KiB")}, decides: "as soon as it is certain"},
		{name: "a loosened check beside an exact forward check", re: config.PatternEntry{Regexp: `a.{0,60}b.{0,60}c`, Streaming: stream(0, "")}, loosen: 8, lateBy: 124,
			decides: "once its start is more than 124 B old, or the input ends"},
		{name: "no forward check, any length", re: config.PatternEntry{Regexp: `[ab]*a[ab]{10}c`, Streaming: stream(64, "1KiB")}, noFwd: true, lateBy: -1,
			decides: "possibly late: when max_input_buffer is reached or the input ends, at worst"},
		{name: "no forward check", re: config.PatternEntry{Regexp: `[ab]{0,9}a[ab]{10}c`, Streaming: stream(256, "")}, noFwd: true, lateBy: 22,
			decides: "once its start is more than 22 B old, or the input ends"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.re.FindFunc = "f"
			w, err := CompileModule(config.BuildConfig{Patterns: []config.PatternEntry{c.re}, MaxDFAStates: config.Limit(c.opts.MaxDFAStates)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			validateWASM(t, w)
			c.opts.globals = &moduleGlobals{}
			p, err := compilePattern(c.re, 0, 0, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			j := p.stream.jump
			sz := j.size()
			if j.open.loosened != c.loosen || (j.settle == nil) != c.noFwd || sz.LateBy != c.lateBy {
				t.Errorf("loosened %d, no forward check %v, late by %d; want %d, %v, %d", j.open.loosened, j.settle == nil, sz.LateBy, c.loosen, c.noFwd, c.lateBy)
			}
			if got := j.reported().Decides; got != c.decides {
				t.Errorf("decides %q, want %q", got, c.decides)
			}
			// What the caller must have room for at the smallest input buffer:
			// the list of open starts, and what the find keeps per position.
			per := int64(p.notes.bytesPerPos()) + int64(p.btMemoBytes)
			if sz.NotesMin < 8*int64(sjListMin)+int64(sz.InputMin+1)*per || sz.InputMin < 2*sjContext {
				t.Errorf("notes for %d bytes of %d bytes a position: %d", sz.InputMin, per, sz.NotesMin)
			}
			if sz.NotesFixed() != sz.NotesMin || (StreamSize{NotesMax: 7}).NotesFixed() != 7 {
				t.Errorf("a fixed input buffer's notes: %d of %d", sz.NotesFixed(), sz.NotesMin)
			}
		})
	}
	for _, c := range []struct {
		re   config.PatternEntry
		want string
	}{
		{config.PatternEntry{Regexp: `[ab][cd][ef][gh][ij]`, Streaming: stream(3, "")}, "over max_states (3 states)"},
		{config.PatternEntry{Regexp: `ab`, Streaming: stream(config.MaxStreamStates+1, "")}, "max_states"},
	} {
		c.re.FindFunc = "f"
		if _, _, err := Compile([]config.PatternEntry{c.re}, 0, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v lacks %q", c.re.Regexp, err, c.want)
		}
	}
}

// The streaming find's report: its shape, automaton, K and the input
// buffer's bounds, at both levels.
func TestStreamFindReport(t *testing.T) {
	cfg := config.BuildConfig{Patterns: []config.PatternEntry{
		{Regexp: `abcd|ab`, Name: "p", FindFunc: "pf", Streaming: streamMIB(t, "1KiB")},
	}}
	rep := reportOf(t, cfg)
	if len(rep.Patterns) != 1 || len(rep.Patterns[0].Streams) != 1 {
		t.Fatalf("%+v", rep.Patterns)
	}
	st := rep.Patterns[0].Streams[0]
	if st.Export != "pf" || st.Of != "find_func" || st.Shape != "find" || st.States == 0 ||
		st.Decides != "as soon as it is certain" || st.Unbounded || st.InputMin != 2*4+2*sjContext || st.MaxInputBuffer != 1024 || st.OutBytes != abi.StreamFindEntryBytes {
		t.Errorf("%+v", st)
	}
	r := &Reporter{}
	if _, err := CompileModule(cfg, r); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := r.Write(&b, VerboseFull, VerbosePlain); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "exports:") {
		t.Errorf("%q names a whole-input export", b.String())
	}
	for _, want := range []string{"stream: find_func pf — find", "engine: Compiled DFA", "memory: constant",
		"reports a match as soon as it is certain; keeps at most 1.0 KiB for a match not decided yet (max_input_buffer); input buffer at least 16 B"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q lacks %q", b.String(), want)
		}
	}
	cfg = config.BuildConfig{Patterns: []config.PatternEntry{
		{Regexp: `(a)\w*z|a`, Name: "u", GroupsFunc: "ug", Streaming: streamMIB(t, "64KiB")},
	}}
	oneRead := func(r *Reporter) {
		t.Helper()
		if _, _, err := Compile(cfg.Patterns, 0, true, CompileOptions{GroupsWay: GroupsWayOneRead, Report: r}); err != nil {
			t.Fatal(err)
		}
	}
	r = &Reporter{}
	oneRead(r)
	st = r.Report(VerboseFull).Patterns[0].Streams[0]
	if !st.Unbounded || st.ReadPast != 65536 || st.NotesRecordBytes != 1 || st.NotesMaxBytes != 65536 {
		t.Errorf("%+v", st)
	}
	b.Reset()
	if err := r.Write(&b, VerboseFull, VerbosePlain); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reads past a match without bound; input buffer at least", "notes: 1 B per kept byte, up to 64.0 KiB per open stream"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q lacks %q", b.String(), want)
		}
	}

	// The idle skip each kind of pattern gets, and its line.
	on := config.StreamingConfig{On: true}
	for _, c := range []struct{ re, want string }{
		{`(secret)[0-9]+`, `prefix literal "secret", SIMD scan`},
		{`([A-Z]{8,})`, "SIMD probe for 26 bytes that leave idleness"},
		{`(x|y)z`, "SIMD probe for 2 bytes that leave idleness, then 1 that keep the attempt"}, // z: x / y after x only start a new one
		{`([a-zA-Z]{2,8})[0-9]`, ""},                                                           // letters: too dense in text
		{`([a-zA-Z]{2,8})://x`, `inner literal "://x", at most 8 B into a match, SIMD scan`},
		{`(?i)(\.)?class\.`, `case-insensitive inner literal "class.", at most 1 B into a match, SIMD scan`},
	} {
		cfg = config.BuildConfig{Patterns: []config.PatternEntry{{Regexp: c.re, Name: "s", GroupsFunc: "sf", Streaming: on}}}
		r = &Reporter{}
		oneRead(r)
		if got := r.Report(VerboseFull).Patterns[0].Streams[0].IdleSkip; !strings.HasPrefix(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%s: idle skip %q, want %q", c.re, got, c.want)
		}
		if c.want == "" {
			continue
		}
		b.Reset()
		if err := r.Write(&b, VerboseFull, VerbosePlain); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "while idle: "+c.want) {
			t.Errorf("%s: %q lacks the idle skip", c.re, b.String())
		}
	}
}

// A streaming groups_func: its find stream's exports and no whole-input one,
// its sizes (the declared groups, an entry of 8 bytes a group), its report,
// a groups_func beside it that does not stream, and the refusal of a pattern
// with no capture group that can take part in a match.
func TestStreamGroupsModule(t *testing.T) {
	on := streamMIB(t, "64KiB")
	entries := []config.PatternEntry{
		{Regexp: `(?P<user>[a-z]+)@([a-z]+)(\.com)?`, Name: "g", GroupsFunc: "gg", FindFunc: "gf", Streaming: on},
		{Regexp: `(a)(b)?`, GroupsFunc: "plain_groups"},
	}
	for _, standalone := range []bool{true, false} {
		w, _, err := Compile(entries, 0, standalone)
		if err != nil {
			t.Fatalf("standalone=%v: %v", standalone, err)
		}
		validateWASM(t, w)
		for _, name := range append(config.StreamExportNames("groups_func", "gg"), "gf_next", "plain_groups") {
			if !moduleExports(w, name) {
				t.Errorf("standalone=%v: no export %q", standalone, name)
			}
		}
		if moduleExports(w, "gg") || moduleExports(w, "gf") {
			t.Errorf("standalone=%v: a whole-input export beside the streams", standalone)
		}
	}
	m, err := SearchSizes(config.BuildConfig{Patterns: entries})
	if err != nil {
		t.Fatal(err)
	}
	s := m["gg"].Stream
	if s == nil || s.OneShot || s.Groups != 4 || s.Answer != StreamAnswerGroups || s.Batch ||
		s.OutBytes != abi.StreamGroupsEntryBytes(4) || s.StateBytes%8 != 0 {
		t.Errorf("gg: %+v", s)
	}
	if f := m["gf"].Stream; f == nil || f.Groups != 0 || f.Answer != StreamAnswerPattern {
		t.Errorf("gf beside gg: %+v (gg %+v)", f, s)
	}
	cfg := config.BuildConfig{Patterns: entries[:1]}
	var gs *ReportStream
	for i, st := range reportOf(t, cfg).Patterns[0].Streams {
		if st.Export == "gg" {
			gs = &reportOf(t, cfg).Patterns[0].Streams[i]
		}
	}
	if gs == nil || gs.Of != "groups_func" || gs.Shape != "find" || !strings.Contains(gs.Automaton, "one pass over the match") ||
		gs.OutBytes != abi.StreamGroupsEntryBytes(4) {
		t.Errorf("report: %+v", gs)
	}
	for _, re := range []string{`a*`, `(?:(a){0})b`} {
		_, _, err := Compile([]config.PatternEntry{{Regexp: re, GroupsFunc: "g", Streaming: config.StreamingConfig{On: true}}}, 0, true)
		if !errors.Is(err, ErrNoCaptureGroup) {
			t.Errorf("%s: %v, want ErrNoCaptureGroup", re, err)
		}
	}
	// The report names the refusal as the failure.
	rep := &Reporter{}
	_, _, err = Compile([]config.PatternEntry{{Name: "p", Regexp: `a*`, GroupsFunc: "g", Streaming: config.StreamingConfig{On: true}}}, 0, true,
		CompileOptions{Report: rep})
	var b bytes.Buffer
	rep.Render(&b)
	if !errors.Is(err, ErrNoCaptureGroup) || !strings.Contains(b.String(), "engine: failed — groups_func \"g\"") {
		t.Errorf("a refused groups stream's report: %v\n%s", err, b.String())
	}
}

// The harnesses' oracle: the interpreter of the automaton compile builds —
// its matches, its keep count, a fresh stream — and its errors.
func TestStreamFindOracle(t *testing.T) {
	on := config.StreamingConfig{On: true}
	tru := true
	byteMode := CompileOptions{ForceByteMode: true}
	o, err := NewStreamFindOracle(config.PatternEntry{Regexp: `ab+c|b`, FindFunc: "f", Streaming: on}, byteMode)
	if err != nil {
		t.Fatal(err)
	}
	o.Push([]byte("xab"))
	if k := o.Keep(); k != 2 {
		t.Errorf("keep after \"xab\": %d", k)
	}
	o.Push([]byte("bc b"))
	o.Finish()
	if m := o.Matches(); !slices.Equal(m, [][2]int{{1, 5}, {6, 7}}) || o.Keep() != 0 {
		t.Errorf("matches %v, keep %d", m, o.Keep())
	}
	f := o.Fresh()
	if len(f.Matches()) != 0 || f.Keep() != 0 {
		t.Errorf("fresh: %v %d", f.Matches(), f.Keep())
	}
	a, err := NewStreamFindOracle(config.PatternEntry{Regexp: `a+`, FindFunc: "f", Streaming: on}, byteMode)
	if err != nil {
		t.Fatal(err)
	}
	a.Push([]byte("baa"))
	if k := a.Keep(); k != 2 {
		t.Errorf("a+ keep after \"baa\": %d", k)
	}
	// [1,2) is recorded by the transition that reads byte 2: one byte past it.
	if a.Kept() != 1 || a.NotesRows() != 0 {
		t.Errorf("a+ kept %d, rows %d", a.Kept(), a.NotesRows())
	}
	// a\w*z|a over "a" + "b"×3: [0,1) recorded, 3 bytes read past it; armed,
	// the decision at the end notes the row it walked (positions 1-3).
	u, err := NewStreamFindOracle(config.PatternEntry{Regexp: `a\w*z|a`, FindFunc: "f", Streaming: on}, byteMode)
	if err != nil {
		t.Fatal(err)
	}
	ua := u.FreshArmed()
	ua.Push([]byte("abbb"))
	if ua.Kept() != 3 || ua.NotesRows() == 0 {
		t.Errorf("kept %d, rows %d", ua.Kept(), ua.NotesRows())
	}
	ua.Finish()
	if ua.Kept() != 0 || !ua.Noted(0, 2) || ua.Noted(0, 0) {
		t.Errorf("after finish: kept %d, noted (0,2) %v, (0,0) %v", ua.Kept(), ua.Noted(0, 2), ua.Noted(0, 0))
	}
	for _, re := range []config.PatternEntry{
		{Regexp: `(`, FindFunc: "f", Streaming: on},
		{Regexp: `(?:a|b)*a(?:a|b){10}`, FindFunc: "f", Streaming: config.StreamingConfig{On: true, MaxStates: 64}},
	} {
		if _, err := NewStreamFindOracle(re, byteMode); err == nil {
			t.Errorf("%s: an oracle", re.Regexp)
		}
	}
	// The entry's own mode keys contradicting each other (the harness forces
	// no mode).
	if _, err := NewStreamFindOracle(config.PatternEntry{Regexp: `a`, FindFunc: "f", Streaming: on, Unicode: &tru, ByteMode: true}, CompileOptions{}); err == nil {
		t.Error("unicode: true with byte_mode: true: an oracle")
	}
	// Needed: what `_discardable` keeps — from the read position, from a
	// recorded match's end, from a pending start, and nothing once done.
	n := o.Fresh()
	n.Push([]byte("xab"))
	if got := n.Needed(); got != 0 {
		t.Errorf("needed after \"xab\": %d", got)
	}
	nu := u.Fresh()
	nu.Push([]byte("abbb"))
	if got := nu.Needed(); got != 3 {
		t.Errorf("a\\w*z|a needed after \"abbb\": %d", got)
	}
	nu.Finish()
	if got := nu.Needed(); got != 0 {
		t.Errorf("needed after finish: %d", got)
	}
	// Unicode mode: \B at 2, after "a\xe2", waits on the next byte — inside a
	// character or after an invalid one — so the last byte is needed.
	p, err := NewStreamFindOracle(config.PatternEntry{Regexp: `\B`, FindFunc: "f", Streaming: on}, CompileOptions{Unicode: true})
	if err != nil {
		t.Fatal(err)
	}
	p.Push([]byte("a\xe2\x82"))
	if got := p.Needed(); got != 1 {
		t.Errorf("\\B needed after \"a\\xe2\\x82\": %d", got)
	}
	// A groups oracle: every group of each match, -1 for one that took no
	// part; a find oracle's Groups are group 0's.
	g, err := NewStreamGroupsOracle(config.PatternEntry{Regexp: `(a)(x)?b`, GroupsFunc: "g", Streaming: on}, byteMode)
	if err != nil {
		t.Fatal(err)
	}
	g.Push([]byte("zab"))
	g.Push([]byte("axb"))
	g.Finish()
	if got := fmt.Sprint(g.Groups()); got != "[[1 3 1 2 -1 -1] [3 6 3 4 4 5]]" {
		t.Errorf("groups oracle: %s", got)
	}
	if got := fmt.Sprint(nu.Groups()); got != "[[0 1]]" {
		t.Errorf("a find oracle's groups: %s", got)
	}
	if _, err := NewStreamGroupsOracle(config.PatternEntry{Regexp: `(a`, GroupsFunc: "g", Streaming: on}, byteMode); err == nil {
		t.Error("a syntax error: a groups oracle")
	}
}

// The prefix literal the idle skip scans for: one-byte unfolded instructions
// from the start, at most 16; a folded one ends it.
func TestStreamPrefix(t *testing.T) {
	for _, c := range []struct{ re, want string }{
		{`secret[0-9]+`, "secret"},
		{`(ab)c`, "abc"},
		{`(?i)ab`, ""},
		{`ab(?i)cd`, "ab"},
		{`abcdefghijklmnopqrstuvwxyz`, "abcdefghijklmnop"},
		{`[ab]c`, ""},
	} {
		prog := compileBTTestProg(t, c.re)
		if got := string(streamPrefix(prog)); got != c.want {
			t.Errorf("%s: %q, want %q", c.re, got, c.want)
		}
	}
}

// The inner literal the idle skip scans for (stream_innerlit.go): a chain
// every match passes, the most bytes before it bounded; the longest, then the
// nearest; none of one byte, none at the start, none a match can avoid or
// reach after a loop.
func TestStreamInnerLiteral(t *testing.T) {
	// literalByte on instructions no corpus pattern hands it in this shape.
	fold := uint32(syntax.FoldCase)
	for _, c := range []struct {
		in       syntax.Inst
		b        byte
		fold, ok bool
	}{
		{syntax.Inst{Op: syntax.InstRune, Rune: []rune{'a', 'b'}, Arg: fold}, 0, false, false},     // folded, a range
		{syntax.Inst{Op: syntax.InstRune, Rune: []rune{'s', 's', 0x17F, 0x17F}}, 's', false, true}, // U+017F is no byte
		{syntax.Inst{Op: syntax.InstRune1, Rune: []rune{0x100}}, 0, false, false},                  // above 0xFF
		{syntax.Inst{Op: syntax.InstRune, Rune: []rune{0xE9}, Arg: fold}, 0, false, false},         // a fold the scan does not know
	} {
		if b, f, ok := literalByte(&c.in); b != c.b || f != c.fold || ok != c.ok {
			t.Errorf("literalByte(%v %q): %q %v %v, want %q %v %v", c.in.Op, c.in.Rune, b, f, ok, c.b, c.fold, c.ok)
		}
	}
	for _, c := range []struct {
		re, lit, fold string // fold: "x" per folded byte, "." per exact one
		lead          int32
		unicode       bool
	}{
		{re: `[a-zA-Z]{2,8}://[^\s]+`, lit: "://", fold: "...", lead: 8},
		{re: `(?i)(?:\.)?class\..*`, lit: "class.", fold: "xxxxx.", lead: 1},
		{re: `(?i)x?[s]Q`, lit: "sq", fold: "xx", lead: 1},        // byte mode: (?i)[s]'s U+017F is no byte
		{re: `(a|bc)xyz(d|ef)`, lit: "xyz", fold: "...", lead: 2}, // the longest path before it
		{re: `ab?cde`, lit: "cde", fold: "...", lead: 2},          // longer than "ab" at the start
		{re: `x(?:ab|cd)yz`, lit: "yz", fold: "..", lead: 3},
		{re: `\bfo\b.?bar`, lit: "bar", fold: "...", lead: 3},
		{re: `\bfoo\b.?bar`}, // a tie: the nearest, foo, at the start
		{re: `.é`, lit: "\xc3\xa9", fold: "..", lead: 4, unicode: true}, // `.` is 1-4 bytes
		{re: `.(?:é|è)x`},    // a continuation byte first: none in Unicode mode
		{re: `abc`},          // a prefix
		{re: `[a-z]+://`},    // a loop before it
		{re: `x?(?:ab|cd)`},  // no chain every match passes
		{re: `xa?b`},         // the chains are one byte
		{re: `(?:ab)?cd|ef`}, // a match avoids it
		{re: `(?i)xyz`},      // a folded prefix: none
	} {
		opts := CompileOptions{ForceByteMode: !c.unicode, Unicode: c.unicode}
		rp, err := resolvePattern(c.re, nil, &opts)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := rp.parse()
		if err != nil {
			t.Fatal(err)
		}
		pg, _ := compileProg(tr)
		l := streamInnerLiteral(pg.prog, c.unicode)
		if l == nil {
			if c.lit != "" {
				t.Errorf("%s: none, want %q", c.re, c.lit)
			}
			continue
		}
		fold := ""
		for _, f := range l.fold {
			fold += map[bool]string{true: "x", false: "."}[f]
		}
		if string(l.lit) != c.lit || fold != c.fold || l.lead != c.lead {
			t.Errorf("%s: %q %s lead %d, want %q %s lead %d", c.re, l.lit, fold, l.lead, c.lit, c.fold, c.lead)
		}
	}
}

// A set's scan stream scans for a member's inner literal — not for a member
// dead after its first bytes (`^a?ey`): a resume past them reported it found.
func TestStreamSetInnerLiteralResume(t *testing.T) {
	for _, c := range []struct {
		re   string
		want bool
	}{{`[a-z]{1,4}:ey`, true}, {`^a?ey`, false}, {`\Axy?zw`, false}} {
		cfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", ScanAny: "sa", Regexps: []string{c.re},
			Streaming: config.StreamingConfig{On: true}}}}
		got := reportOf(t, cfg).Sets[0].Streams[0].IdleSkip
		if strings.Contains(got, "inner literal") != c.want {
			t.Errorf("%s: idle skip %q, want an inner literal %v", c.re, got, c.want)
		}
	}
}

// The search for an inner literal stays cheap over a long one, where nearly
// every instruction is a candidate: 3,200 bytes took 28 s when each candidate
// rescanned the program until nothing changed, 0.1 s now.
func TestStreamInnerLiteralLong(t *testing.T) {
	re, err := syntax.Parse(`[a-z]`+strings.Repeat("abcdefghij", 320), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	p, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	l := streamInnerLiteral(p, false)
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	if l == nil || string(l.lit) != "abcdefghijabcdef" || l.lead != 1 {
		t.Errorf("%+v, want abcdefghijabcdef, lead 1", l)
	}
}

// A branch to a label that is not open is an emitter bug, caught at once.
func TestWbufBranchToClosedLabel(t *testing.T) {
	var w wbuf
	id := w.block()
	w.end()
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	w.br(id)
}

// A body that ends with a block still open is an emitter bug too; one that
// closes everything gets its locals declared before its code.
func TestWbufEndBody(t *testing.T) {
	w := newWbuf(1)
	l := w.i32L()
	w.ifResult(0x7F)
	w.get(l)
	w.els()
	w.i32(0)
	w.end()
	if got, want := w.endBody(), []byte{0x01, 0x01, 0x7F, 0x04, 0x7F, 0x20, 0x01, 0x05, 0x41, 0x00, 0x0B, 0x0B}; !bytes.Equal(got, want) {
		t.Errorf("body % x, want % x", got, want)
	}
	// A large set's stream body branches past 255 levels: the operand is ULEB128.
	w = newWbuf(0)
	out := w.block()
	for range 300 {
		w.block()
	}
	w.br(out)
	if got, want := w.b[len(w.b)-3:], []byte{0x0C, 0xAC, 0x02}; !bytes.Equal(got, want) {
		t.Errorf("br over 300 levels % x, want % x", got, want)
	}
	w = newWbuf(0)
	w.block()
	defer func() {
		if recover() == nil {
			t.Error("no panic with a block open")
		}
	}()
	w.endBody()
}

// The keep count reads the first register alone (keepLocals): every state
// with a match recorded has a register, in both modes.
func TestStreamFindMatchedStatesHaveRegisters(t *testing.T) {
	for _, u := range []bool{false, true} {
		for _, p := range []string{`a+`, `ab|abcd`, `abcd|ab`, `a*`, `a\b`, `(?m)a$`, `a+?`, `ab??`, `x|xa+b`, `é*`, `\pL+\b`, `(?:ab)*c|a`} {
			opts := CompileOptions{ForceByteMode: !u, Unicode: u}
			rp, err := resolvePattern(p, nil, &opts)
			if err != nil {
				t.Fatal(err)
			}
			tr, err := rp.parse()
			if err != nil {
				t.Fatal(err)
			}
			pg, _ := compileProg(tr)
			d, err := buildStreamFind(pg, 4096, false)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			for i, s := range d.states {
				if s.matched && s.nregs == 0 {
					t.Errorf("%s (unicode %v): state %d matched with no register", p, u, i)
				}
			}
		}
	}
}

// A streaming set compiles to the stream exports of each capability and no
// whole-input set export, beside non-streaming sets and patterns, standalone
// and embedded; every module validates, and SearchSizes gives each stream's
// size under its export name.
func TestStreamSetModule(t *testing.T) {
	on := config.StreamingConfig{On: true}
	unb := config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "4096").MaxInputBuffer}
	pats := []config.PatternEntry{
		{Regexp: `foo[0-9]+`, Name: "a"},
		{Regexp: `bar`, Name: "b"},
		{Regexp: `a\w*z|a`, Name: "c"}, // unbounded read-past: side by side, notes
		{Regexp: `x+y`, Name: "d", FindFunc: "dfind"},
	}
	sets := []config.SetConfig{
		{Name: "s1", Find: "s1f", ScanAny: "s1sa", ScanAll: "s1sl", MatchAny: "s1ma", MatchAll: "s1ml",
			Patterns: config.PatternSelector{Names: []string{"a", "b"}}, Regexps: []string{`[0-9]{3}-[0-9]{4}`}, Streaming: on},
		{Name: "s2", Find: "s2f", Patterns: config.PatternSelector{All: true}, Streaming: unb},
		{Name: "s3", ScanAll: "s3sl", Patterns: config.PatternSelector{All: true}},
	}
	for _, out := range []string{"", "merged.wasm"} {
		cfg := config.BuildConfig{Output: out, Patterns: pats, Sets: sets}
		w, _, err := CompileFile(cfg, "")
		if err != nil {
			t.Fatalf("output %q: %v", out, err)
		}
		validateWASM(t, w)
		want := []string{"dfind", "s3sl"}
		for _, n := range []string{"s1f", "s2f"} {
			want = append(want, config.StreamExportNames("find", n)...)
		}
		for _, x := range [][2]string{{"scan_any", "s1sa"}, {"scan_all", "s1sl"}, {"match_any", "s1ma"}, {"match_all", "s1ml"}} {
			want = append(want, config.StreamExportNames(x[0], x[1])...)
		}
		for _, n := range want {
			if !moduleExports(w, n) {
				t.Errorf("output %q: no export %q", out, n)
			}
		}
		for _, n := range []string{"s1f", "s1sa", "s1sl", "s1ma", "s1ml", "s2f"} {
			if moduleExports(w, n) {
				t.Errorf("output %q: whole-input export %q", out, n)
			}
		}
	}
	m, err := SearchSizes(config.BuildConfig{Patterns: pats, Sets: sets})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		answer  StreamAnswer
		oneShot bool
		out     int
	}{
		{"s1sa", StreamAnswerID, true, abi.StreamOutMinBytes},
		{"s1sl", StreamAnswerIDs, true, abi.StreamOutMinBytes},
		{"s1ma", StreamAnswerID, true, abi.StreamOutMinBytes},
		{"s1ml", StreamAnswerIDs, true, abi.StreamOutMinBytes},
		{"s1f", StreamAnswerSetFind, false, abi.StreamSetFindEntryBytes},
		{"s2f", StreamAnswerSetFind, false, abi.StreamSetFindEntryBytes},
	} {
		s := m[c.name].Stream
		if s == nil || s.Answer != c.answer || s.OneShot != c.oneShot || s.OutBytes != c.out {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
	if s := m["s2f"].Stream; s.NotesMax == 0 || len(s.ArmFlags) != 1 || s.IDSpace != 4 {
		t.Errorf("s2f: notes %d, arm %v, id space %d", s.NotesMax, s.ArmFlags, s.IDSpace)
	}
}

// Streaming sets of every shape the emitters branch on compile to modules
// that validate, and the full report lists their streams: two members with
// notes (a column past the first, one with a prefix literal), lockstep
// products with a member that dies, one that matches empty, a dense exit set
// (no idle skip), a set of 70 members (the `_all` bitmap), a set whose
// members all die at once, a set find of one automaton.
func TestStreamSetShapes(t *testing.T) {
	unb := streamMIB(t, "64KiB")
	on := config.StreamingConfig{On: true}
	var wide []string
	for i := range 70 {
		wide = append(wide, fmt.Sprintf("w%02d[0-9]+", i))
	}
	sets := []config.SetConfig{
		{Name: "notes", Find: "nf", Regexps: []string{`a\w*z|a`, `ab\w*q|ab`, `\Aab`, `x*`, `foo`}, Streaming: unb},
		{Name: "dense", Find: "df", ScanAll: "dsl", Regexps: []string{`[a-z]+[0-9]`, `[a-z]+!`}, Streaming: on},
		{Name: "wide", ScanAll: "wsl", MatchAll: "wml", Regexps: wide, Streaming: on},
		{Name: "dead", Find: "xf", MatchAny: "xma", ScanAny: "xsa", Regexps: []string{`[^\x00-\x{10FFFF}]`, `\z\A[^\x00-\x{10FFFF}]`}, Streaming: on},
		{Name: "one", Find: "of", Regexps: []string{`abc`}, Streaming: on},
		// Overlapping: bounded members; unbounded ones beside an empty match
		// (a late member) and a word boundary.
		{Name: "ovb", Find: "obf", Overlapping: true, Regexps: []string{`abc`, `b[0-9]`}, Streaming: on},
		{Name: "ovu", Find: "ouf", Overlapping: true, Regexps: []string{`b+`, `x*`, `\bq[a-z]@`}, Streaming: unb},
	}
	yes := true
	sets = append(sets, config.SetConfig{Name: "ovw", Find: "owf", Overlapping: true, Unicode: &yes,
		Regexps: []string{`x*`, `é+`, `\pL+!`}, Streaming: unb})
	// The idle skip's probe: with the byte after a stop byte where few bytes
	// follow a start (xyz, qrs), alone where nearly any byte does (e[^q]x).
	sets = append(sets, config.SetConfig{Name: "ovp", Find: "opf", Overlapping: true, Regexps: []string{`xyz`, `qrs`}, Streaming: on},
		config.SetConfig{Name: "ovs", Find: "osf", Overlapping: true, Regexps: []string{`e[^q]x`, `t[^q]y`}, Streaming: on})
	cfg := config.BuildConfig{Sets: sets}
	rep := &Reporter{}
	w, err := CompileModule(cfg, rep)
	if err != nil {
		t.Fatal(err)
	}
	validateWASM(t, w)
	m, err := SearchSizes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s := m["wsl"].Stream; s.OutBytes != 16 || s.IDSpace != 70 {
		t.Errorf("wsl: %+v", s)
	}
	if s := m["nf"].Stream; len(s.ArmFlags) != 2 {
		t.Errorf("nf: arm flags %v", s.ArmFlags)
	}
	// A bounded overlapping find sizes its notes itself; an unbounded one
	// takes max_input_buffer.
	if s := m["obf"].Stream; s.NotesMax == 0 || s.NotesMax >= 64<<10 {
		t.Errorf("obf: notes %d", s.NotesMax)
	}
	if s := m["ouf"].Stream; s.NotesMax != 64<<10 {
		t.Errorf("ouf: notes %d", s.NotesMax)
	}
	var out strings.Builder
	if err := rep.Write(&out, VerboseFull, VerbosePlain); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Set "notes"`, "capabilities: find (streams)", "members side by side", "notes:", "one automaton reads at most 4.0 KiB ahead of the others", "existence products", "anchored products, whole input",
		"overlapping: 2 anchored member automata, pending starts 16 bytes each", "overlapping: 3 anchored member automata",
		"to the 2 bytes a member can start on followed by one of", "to the 2 bytes a member can start on (SIMD probe)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
}

// The compile errors of a streaming set: a member that reads past a match
// without bound and no max_input_buffer; a max_input_buffer below what the
// set's find needs.
func TestStreamSetEmitErrors(t *testing.T) {
	for _, c := range []struct {
		st   config.StreamingConfig
		want string
	}{
		{config.StreamingConfig{On: true}, "max_input_buffer"},
		{streamMIB(t, "4"), "is below the"},
	} {
		cfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", Find: "f", Regexps: []string{`a\w*z|a`, `b+`}, Streaming: c.st}}}
		if _, err := CompileModule(cfg, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
	}
	// Overlapping: a member that can keep starts pending for ever and no
	// max_input_buffer; a max_input_buffer below the stream's own floor.
	for _, c := range []struct {
		st   config.StreamingConfig
		want string
	}{
		{config.StreamingConfig{On: true}, "can keep an unbounded number of them"},
		{config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "32").MaxInputBuffer}, "is below the"},
	} {
		cfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", Find: "f", Overlapping: true, Regexps: []string{`abc`, `b+`}, Streaming: c.st}}}
		if _, err := CompileModule(cfg, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("overlapping %s: %v", c.want, err)
		}
	}
	// Two such members are named together; a member over max_states is named
	// with the automaton it could not build.
	for _, c := range []struct {
		regexps []string
		st      config.StreamingConfig
		want    string
	}{
		{[]string{`a[a-z]*`, `b[0-9]*`}, config.StreamingConfig{On: true}, "members regexps[0]"},
		{[]string{`[a-z]{3}x`, `q`}, config.StreamingConfig{On: true, MaxStates: 2}, "its streaming overlapping find automaton"},
	} {
		cfg := config.BuildConfig{Sets: []config.SetConfig{{Name: "s", Find: "f", Overlapping: true, Regexps: c.regexps, Streaming: c.st}}}
		if _, err := CompileModule(cfg, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("overlapping %v: %v, want %q", c.regexps, err, c.want)
		}
	}
}

// A stream-only entry's regexp is parsed by the stream builder itself, so a
// syntax error is its error (a config built in code; LoadConfig refuses it
// first).
func TestStreamOnlyEntrySyntaxError(t *testing.T) {
	on := config.StreamingConfig{On: true}
	for _, re := range []config.PatternEntry{{Regexp: `(`, FindFunc: "f", Streaming: on}, {Regexp: `(`, MatchFunc: "m", Streaming: on}, {Regexp: `(`, GroupsFunc: "g", Streaming: on}} {
		if _, _, err := Compile([]config.PatternEntry{re}, 0, true); err == nil || !strings.Contains(err.Error(), "missing closing )") {
			t.Errorf("%+v: %v", re, err)
		}
	}
}

// The lazy pair's rule (lazyPair): the pair probe is lazy while the exit set's
// bytes are together under lazyPairMaxFreq per mille of text. The cases are
// the measured ones: `Ags` (secrets-combined-range, −8% lazy) against `Aeg`
// (secrets-combined, +6% to +7% lazy), which hold one "top" byte each, so only
// a per-byte frequency tells them apart.
func TestLazyPairRule(t *testing.T) {
	ctrl := make([]byte, 32)
	for i := range ctrl {
		ctrl[i] = byte(i) //nolint:gosec // below 32
	}
	for _, c := range []struct {
		exit []byte
		lazy bool
	}{
		{[]byte("Ags"), true},
		{[]byte("Aeg"), false},
		{[]byte("s"), true},
		{[]byte("h"), true},
		{[]byte("e"), false},
		{[]byte("/"), true},
		{[]byte("0123456789abcdef"), false},
		{[]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), true},
		{ctrl, true},
		{[]byte(" "), false},
	} {
		if got := lazyPair(c.exit); got != c.lazy {
			t.Errorf("lazyPair(%q) = %v, want %v", c.exit, got, c.lazy)
		}
	}
}

// Streams whose emitters branch on shapes the other module tests miss: loop
// skips (quiet, recording, paired) in a pattern's groups, a side-by-side set
// member's and a set's products; an idle pair probed at once rather than
// lazily; class maps of over 64 classes (no × 4 in the map) in a match
// stream, a find stream, a set's one-shot streams and a product. Every module
// validates, standalone and embedded, the full report lists the loops, and a
// component config with a streaming pattern beside a set that does not stream
// assembles too.
func TestStreamEmitterShapes(t *testing.T) {
	on := config.StreamingConfig{On: true}
	unb := config.StreamingConfig{On: true, MaxInputBuffer: streamMIB(t, "64KiB").MaxInputBuffer}
	oneRead := CompileSetOptions{GroupsWay: GroupsWayOneRead}                     // some of the groups would go to the find
	many := `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&'` // over 64 byte classes
	pats := []config.PatternEntry{
		{Regexp: `((?m)^[^\n]* ERROR [^\n]*)`, GroupsFunc: "lerr", Streaming: on},
		{Regexp: `(--[^\n]*)`, GroupsFunc: "lrec", Streaming: on},
		{Regexp: `(eq[0-9]+)`, GroupsFunc: "epair", Streaming: on},
		{Regexp: `(` + many + `)`, MatchFunc: "mmany", GroupsFunc: "gmany", Streaming: on},
		{Regexp: many, FindFunc: "fmany", Streaming: on},
		{Regexp: `(<[^>]* e=[^>]*>)`, GroupsFunc: "lpair", Streaming: on},                            // a loop pair probed at once: ' ' and 'e' are common
		{Regexp: `((?m)^` + strings.Repeat(`[^,\n]*,`, 40) + `)`, GroupsFunc: "cols", Streaming: on}, // more loops than maxLoopSkips
		{Regexp: `(` + many + `(?:[^\n]*!)?)`, GroupsFunc: "gmanyu", Streaming: unb},                 // notes over separate tables
	}
	sets := []config.SetConfig{
		{Name: "lines", Find: "slf", Regexps: []string{`(?m)^[^\n]* ERROR [^\n]*`, `(?m)^[^\n]* WARN [^\n]*`, `(?m)^[^\n]*timeout[^\n]*`}, Streaming: on},
		{Name: "csv", Find: "scf", Regexps: []string{`(?m)^[^,\n]*,`, `(?m)^[^,\n]*,[^,\n]*,[^,\n]*,`}, Streaming: on},
		{Name: "side", Find: "ssf", Regexps: []string{`--[^\n]*!|--`, `b+`}, Streaming: unb},
		{Name: "first", Find: "sxf", ScanAny: "sxa", Regexps: []string{`x`, `ab+`, `foo$`}, Streaming: on}, // `foo$`: an action at the end of input only
		{Name: "many", Find: "smf", ScanAny: "sma", MatchAll: "smm", Regexps: []string{many, many[1:] + "~"}, Streaming: on},
		// Three existence products under max_states 32: scan_any walks strides.
		{Name: "prods", ScanAny: "spa", Regexps: []string{`ab{0,9}c`, `xy{0,9}z`, `pq{0,9}r`}, Streaming: config.StreamingConfig{On: true, MaxStates: 32}},
	}
	cfg := config.BuildConfig{Patterns: pats, Sets: sets}
	rep := &Reporter{}
	for _, out := range []string{"", "merged.wasm"} {
		cfg.Output = out
		r := rep
		if out != "" {
			r = &Reporter{}
		}
		w, _, diags, err := compileFileDiagReport(cfg, out, oneRead, r)
		if err != nil {
			t.Fatalf("output %q: %v", out, err)
		}
		r.Sets = diags
		validateWASM(t, w)
	}
	var report strings.Builder
	if err := rep.Write(&report, VerboseFull, VerbosePlain); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"recording states", "only before one of", "product 1: ", "member ", "existence products (3)"} {
		if !strings.Contains(report.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, report.String())
		}
	}
	cfg.Output = ""
	m := map[string]SearchSize{}
	oneRead.searchSizes = m
	if _, _, _, err := compileFileComponentReport(cfg, "", oneRead, nil, asmOpts{}); err != nil || m["slf"].Stream == nil || m["mmany"].Stream == nil {
		t.Errorf("CompileFileWithSearchSizes: %v %v", err, m)
	}

	// A component: a streaming pattern beside a set that does not stream.
	const pat = "regexped:t/matcher"
	ccfg := config.BuildConfig{WasmFormat: "component", ImportModule: "t", WitPackage: "t",
		Patterns: []config.PatternEntry{{Name: "a", Regexp: `--[^\n]*`, FindFunc: "lrec", MatchFunc: "lm", Streaming: unb}, {Name: "b", Regexp: `foo[0-9]+`}},
		Sets:     []config.SetConfig{{Name: "s", Find: "s_find", Patterns: config.PatternSelector{Names: []string{"b"}}}},
	}
	resources := map[string]ComponentPatternResource{
		"lrec": streamResourceNamesForTest(pat, "lrec", "find_func"),
		"lm":   streamResourceNamesForTest(pat, "lm", "match_func"),
	}
	core, _, err := CompileFileComponent(ccfg, pat, nil, resources, setComponentNames("s"), nil)
	if err != nil {
		t.Fatalf("component: %v", err)
	}
	validateWASM(t, core)
}

// walkPrefixTables walks a streaming match_prefix match_func's tables as push
// and finish do: the end of the match from the input's first byte, or -1.
func walkPrefixTables(m *streamPrefixEmit, data []byte, in []byte) int {
	if m.startDead {
		return -1
	}
	row, end, recorded := uint32(m.start), 0, false //nolint:gosec // a row offset
	for i, c := range in {
		cls := uint32(data[c])
		if !m.cm4 {
			cls *= 4
		}
		e := binary.LittleEndian.Uint32(data[uint32(m.transOff-m.cmapOff)+row+cls:]) //nolint:gosec // a table offset
		if e >= pfNoMatch {
			if e&pfRec != 0 {
				end, recorded = i, true
			}
			if e&pfReport != 0 {
				return end
			}
			if e&pfNoMatch != 0 {
				return -1
			}
		}
		row = e & pfRowMask
	}
	switch data[256+row/uint32(m.rowBytes)] { //nolint:gosec // a row size
	case pfEOFHit:
		return len(in)
	case pfEOFRecorded:
		if !recorded {
			return -2 // the table records no end it answers
		}
		return end
	}
	return -1
}

// A streaming match_prefix match_func's tables answer as Go's FindIndex of
// `\A(?:p)`: decided mid-stream (a report), at the end of the input, or no
// match — in byte and Unicode mode, over 64 classes (no × 4 in the class
// map) and for a pattern that cannot match at all.
func TestStreamPrefixTables(t *testing.T) {
	many := `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&'` // over 64 byte classes
	cases := []struct {
		pat     string
		unicode bool
		ins     []string
	}{
		{`a(?:b*c)?`, false, []string{"", "a", "abbb", "abbc", "abbcx", "abx", "x"}},
		{`a+`, false, []string{"aab", "aaa", "b"}},
		{`a|ab`, false, []string{"ab", "abc", "b"}},
		{`(?:a|aa)*b|a`, false, []string{"aaab", "aaa", "aax", "b"}},
		{`ab$`, false, []string{"ab", "abc", "a"}},
		{`x*`, false, []string{"", "y", "xxy"}},
		{`\bfoo\b`, false, []string{"foo", "foox", "foo bar"}},
		{`[^\x00-\x{10FFFF}]`, false, []string{"", "a"}},
		{many, false, []string{many, many + "x", many[:10]}},
		{`\pL+`, true, []string{"пример x", "x", "1", "ab\xff"}},
		{`(?:é|e)\w*`, true, []string{"école", "ex", "é!"}},
	}
	for _, c := range cases {
		re := config.PatternEntry{Regexp: c.pat, MatchFunc: "m", MatchPrefix: true, Streaming: config.StreamingConfig{On: true}}
		m, seg, _, err := buildStreamPrefixEmit(re, sfProgTest(t, c.pat, c.unicode), 64)
		if err != nil {
			t.Fatalf("%s: %v", c.pat, err)
		}
		if c.pat == many && m.cm4 {
			t.Errorf("%s: a class map × 4 over %d classes", c.pat, m.auto.nclass())
		}
		data := parseDataSegments(seg)[0].data
		goRe := regexp.MustCompile(`\A(?:` + c.pat + `)`)
		for _, in := range c.ins {
			want := -1
			if loc := goRe.FindStringIndex(in); loc != nil {
				want = loc[1]
			}
			if got := walkPrefixTables(m, data, []byte(in)); got != want {
				t.Errorf("%s over %q: tables %d, Go %d", c.pat, in, got, want)
			}
		}
	}
}

// A streaming match_prefix match_func compiles to match_func's four stream
// exports — standalone, embedded, beside a set and in a component — its
// StreamSize says Prefix, the report names its automaton, and over
// max_states it is a compile error naming match_prefix.
func TestStreamPrefixModule(t *testing.T) {
	on := config.StreamingConfig{On: true}
	pats := []config.PatternEntry{
		{Name: "p", Regexp: `a(?:b*c)?`, MatchFunc: "pm", MatchPrefix: true, Streaming: on},
		{Name: "q", Regexp: `[^\x00-\x{10FFFF}]`, MatchFunc: "qm", MatchPrefix: true, Streaming: on},
		{Name: "r", Regexp: `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&'`, MatchFunc: "rm", MatchPrefix: true, Streaming: on}, // over 64 classes
	}
	for _, sets := range [][]config.SetConfig{nil, {{Name: "s", MatchAny: "s_any", Patterns: config.PatternSelector{All: true}}}} {
		for _, out := range []string{"", "merged.wasm"} {
			cfg := config.BuildConfig{Output: out, Patterns: pats, Sets: sets}
			rep := &Reporter{}
			w, err := CompileModule(cfg, rep)
			if err != nil {
				t.Fatalf("sets %d, output %q: %v", len(sets), out, err)
			}
			validateWASM(t, w)
			for _, name := range []string{"pm_open", "pm_push", "pm_finish", "pm_rebase", "qm_push"} {
				if !moduleExports(w, name) {
					t.Errorf("sets %d, output %q: no export %q", len(sets), out, name)
				}
			}
			var b strings.Builder
			if err := rep.Write(&b, VerboseFull, VerbosePlain); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(b.String(), "anchored, prefix (match_prefix)") {
				t.Errorf("the report lacks the prefix automaton:\n%s", b.String())
			}
		}
	}
	m, err := SearchSizes(config.BuildConfig{Patterns: pats})
	if err != nil {
		t.Fatal(err)
	}
	if s := m["pm"].Stream; s == nil || !s.Prefix || !s.OneShot || s.StateBytes != spBlockBytes {
		t.Errorf("pm: %+v", s)
	}

	const pat = "regexped:t/matcher"
	ccfg := config.BuildConfig{WasmFormat: "component", ImportModule: "t", WitPackage: "t", Patterns: pats[:1]}
	core, _, err := CompileFileComponent(ccfg, pat, nil,
		map[string]ComponentPatternResource{"pm": streamResourceNamesForTest(pat, "pm", "match_func")}, nil, nil)
	if err != nil {
		t.Fatalf("component: %v", err)
	}
	validateWASM(t, core)

	big := config.PatternEntry{Regexp: `(?:a|b)*a(?:a|b){10}`, Name: "big", MatchFunc: "m", MatchPrefix: true,
		Streaming: config.StreamingConfig{On: true, MaxStates: 64}}
	if _, _, err := Compile([]config.PatternEntry{big}, 0, true); err == nil || !strings.Contains(err.Error(), "match_prefix") {
		t.Errorf("over max_states: %v", err)
	}
	big.Streaming.MaxStates = config.Count(config.MaxStreamStates + 1)
	if _, _, err := Compile([]config.PatternEntry{big}, 0, true); err == nil || !strings.Contains(err.Error(), "the most a streaming table can number") {
		t.Errorf("max_states over the table's: %v", err)
	}
}
