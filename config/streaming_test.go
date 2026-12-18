package config

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// lineNumbered matches the position goccy puts at the start of a load error's
// message: every streaming load error points at its line.
var lineNumbered = regexp.MustCompile(`\[\d+:\d+\]`)

// TestStreamingAcceptedForms loads every form the key takes and reads the
// settings back, defaults included.
func TestStreamingAcceptedForms(t *testing.T) {
	head := "patterns:\n  - regexp: 'a+'\n    find_func: f\n"
	cases := []struct {
		name, src string
		want      StreamingConfig
	}{
		{"true", head + "    streaming: true\n", StreamingConfig{On: true}},
		{"false", head + "    streaming: false\n", StreamingConfig{}},
		{"null", head + "    streaming:\n", StreamingConfig{}},
		{"empty map", head + "    streaming: {}\n", StreamingConfig{On: true}},
	}
	for _, c := range cases {
		cfg, err := loadCfgSrc(t, c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := cfg.Patterns[0].Streaming; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}

	cfg, err := loadCfgSrc(t, head+`    streaming:
      unbounded_buffer: 64KB
      max_states: 8192
      max_input_buffer: 4
      results_per_call: 64
sets:
  - name: s
    find: sf
    patterns: all
    streaming:
      set_switch_window: 2KiB
`)
	if err != nil {
		t.Fatal(err)
	}
	st := cfg.Patterns[0].Streaming
	if !st.On || st.UnboundedBuffer.Bytes() != 64000 || st.MaxInputBuffer.Bytes() != 4 ||
		st.MaxStatesFor(false) != 8192 || st.MaxStatesFor(true) != 8192 || st.ResultsPerCallOrDefault() != 64 {
		t.Errorf("settings read back wrong: %+v", st)
	}
	if got := cfg.Sets[0].Streaming.SetSwitchWindowBytes(); got != 2048 {
		t.Errorf("set_switch_window = %d, want 2048", got)
	}

	var zero StreamingConfig
	if zero.MaxStatesFor(false) != DefaultStreamMaxStates || zero.MaxStatesFor(true) != DefaultStreamMaxStatesUnicode ||
		zero.ResultsPerCallOrDefault() != DefaultResultsPerCall || zero.SetSwitchWindowBytes() != DefaultSetSwitchWindow {
		t.Errorf("defaults wrong")
	}
}

// TestStreamingAbsentIsZero: a config without the key loads every entry's
// Streaming as the zero value, which is what it was before the key existed.
func TestStreamingAbsentIsZero(t *testing.T) {
	cfg, err := loadCfgSrc(t, `patterns:
  - regexp: 'a+'
    name: a
    find_func: f
    match_func: m
sets:
  - name: s
    find: sf
    scan_all: sa
    patterns: all
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AnyStreaming() || cfg.Patterns[0].Streaming != (StreamingConfig{}) || cfg.Sets[0].Streaming != (StreamingConfig{}) {
		t.Errorf("absent key decoded to %+v / %+v", cfg.Patterns[0].Streaming, cfg.Sets[0].Streaming)
	}
	if cfg.Patterns[0].StreamedExports() != nil || cfg.Sets[0].StreamedExports() != nil || cfg.Patterns[0].StreamsFind() {
		t.Error("an entry without streaming lists streamed exports")
	}
}

// TestStreamingStreamedExports: which exports stream, per entry.
func TestStreamingStreamedExports(t *testing.T) {
	on := StreamingConfig{On: true}
	p := PatternEntry{Regexp: "a", MatchFunc: "m", FindFunc: "f", GroupsFunc: "g", Streaming: on}
	want := []SetCapability{{"match_func", "m"}, {"find_func", "f"}, {"groups_func", "g"}}
	if got := p.StreamedExports(); !reflect.DeepEqual(got, want) {
		t.Errorf("pattern: got %v, want %v", got, want)
	}
	if !p.StreamsFind() {
		t.Error("StreamsFind false for a streaming find_func")
	}
	if (PatternEntry{MatchFunc: "m", Streaming: on}).StreamsFind() {
		t.Error("StreamsFind true with no find_func")
	}
	s := SetConfig{Name: "s", ScanAny: "a", Find: "f", Streaming: on}
	if got := s.StreamedExports(); !reflect.DeepEqual(got, s.Capabilities()) {
		t.Errorf("set: got %v", got)
	}
	cfgP := BuildConfig{Patterns: []PatternEntry{p}}
	cfgS := BuildConfig{Patterns: []PatternEntry{{Regexp: "a"}}, Sets: []SetConfig{s}}
	if !cfgP.AnyStreaming() || !cfgS.AnyStreaming() || (BuildConfig{Patterns: []PatternEntry{{Regexp: "a"}}}).AnyStreaming() {
		t.Error("AnyStreaming wrong")
	}
	// Only a streaming overlapping find answers pending-starts-cap.
	ov := SetConfig{Name: "o", Find: "f", Overlapping: true, Streaming: on}
	for _, c := range []struct {
		set  SetConfig
		want bool
	}{
		{ov, true},
		{SetConfig{Name: "o", Find: "f", Overlapping: true}, false},                   // not streaming
		{SetConfig{Name: "o", Find: "f", Streaming: on}, false},                       // not overlapping
		{SetConfig{Name: "o", ScanAny: "a", Overlapping: true, Streaming: on}, false}, // no find
	} {
		cfg := BuildConfig{Patterns: []PatternEntry{{Regexp: "a"}}, Sets: []SetConfig{s, c.set}}
		if got := cfg.AnyOverlappingStream(); got != c.want {
			t.Errorf("AnyOverlappingStream(%+v) = %v, want %v", c.set, got, c.want)
		}
	}
}

// TestStreamingLoadErrors: every refusal, each line-numbered and naming what
// is wrong.
func TestStreamingLoadErrors(t *testing.T) {
	pat := func(funcs, streaming string) string {
		return "patterns:\n  - regexp: '(a)+'\n" + funcs + "    streaming:" + streaming + "\n"
	}
	set := func(extra, streaming string) string {
		return "patterns:\n  - regexp: 'a+'\n    name: a\nsets:\n  - name: s\n    patterns: all\n" + extra +
			"    streaming:" + streaming + "\n"
	}
	cases := []struct {
		name, src, want string
	}{
		{"not a bool or map", pat("    find_func: f\n", " yes"), "want true, false, or a map"},
		{"a list", pat("    find_func: f\n", " [1]"), "want true, false, or a map"},
		{"unknown setting", pat("    find_func: f\n", "\n      max_pending: 4"), `unknown setting "max_pending"`},
		{"unbounded_buffer true", pat("    find_func: f\n", "\n      unbounded_buffer: true"), "takes a size"},
		{"unbounded_buffer 0", pat("    find_func: f\n", "\n      unbounded_buffer: 0"), "at least 1 byte"},
		{"unbounded_buffer not a size", pat("    find_func: f\n", "\n      unbounded_buffer: lots"), "is not a size"},
		{"max_states 0", pat("    find_func: f\n", "\n      max_states: 0"), "want a whole number from 1"},
		{"max_states over 65,536", pat("    match_func: m\n", "\n      max_states: 65537"), "max_states must be at most 65536"},
		{"max_input_buffer 3", pat("    find_func: f\n", "\n      max_input_buffer: 3"), "at least 4 bytes"},
		{"max_input_buffer 4GiB", pat("    find_func: f\n", "\n      max_input_buffer: 4GiB"), "at most 4294967295 bytes"},
		{"max_input_buffer not a size", pat("    find_func: f\n", "\n      max_input_buffer: x"), "is not a size"},
		{"results_per_call 0", pat("    find_func: f\n", "\n      results_per_call: 0"), "want a whole number from 1"},
		// 268,435,456 results of 8 bytes are 2 GiB: in a component the
		// results area's offset wrapped to 0, and next wrote over the resource.
		{"results_per_call over 2 GiB", pat("    find_func: f\n", "\n      results_per_call: 268435456"), "results_per_call must be at most 268435455"},
		{"set_switch_window 0", pat("    find_func: f\n", "\n      set_switch_window: 0"), "at least 1 byte"},
		{"set_switch_window not a size", pat("    find_func: f\n", "\n      set_switch_window: y"), "is not a size"},

		{"nothing to stream", pat("    name: n\n", " true"), "nothing to stream"},
		{"groups_func unbounded_buffer is fine, match_func's is not", pat("    groups_func: g\n  - regexp: b\n    match_func: m\n", "\n      unbounded_buffer: 1KB"), "unbounded_buffer acts only on a streaming find_func or groups_func"},
		{"groups_func prefer-match", pat("    groups_func: g\n    hints: [prefer-match]\n", " true"), `"prefer-match" cannot act`},
		{"anchor_literal on a streaming groups_func", pat("    groups_func: g\n    anchor_literal: a\n", " true"), "anchor_literal cannot act"},
		{"match_func unbounded_buffer", pat("    match_func: m\n", "\n      unbounded_buffer: 1KB"), "unbounded_buffer acts only on a streaming find_func"},
		{"match_func max_input_buffer", pat("    match_func: m\n", "\n      max_input_buffer: 1KB"), "max_input_buffer acts only on a streaming find_func"},
		{"match_func results_per_call", pat("    match_func: m\n", "\n      results_per_call: 2"), "results_per_call acts only on a streaming find_func"},
		{"pattern set_switch_window", pat("    find_func: f\n", "\n      set_switch_window: 1KB"), "set_switch_window acts only on a set's find"},
		{"pattern prefer-match", pat("    find_func: f\n    hints: [prefer-match]\n", " true"), `"prefer-match" cannot act`},
		{"pattern prefer-no-match", pat("    match_func: m\n    hints: [prefer-no-match]\n", " true"), `"prefer-no-match" cannot act`},
		{"pattern batch-find", pat("    find_func: f\n    hints: [batch-find]\n", " true"), `"batch-find" cannot act`},
		{"anchor_literal on a streaming find", pat("    find_func: f\n    anchor_literal: a\n", " true"), "anchor_literal cannot act"},
		{"anchor_literal, streaming set only", "patterns:\n  - regexp: 'xa+'\n    name: a\n    match_func: m\n    anchor_literal: x\nsets:\n  - name: s\n    find: sf\n    patterns: all\n    streaming: true\n",
			"anchor_literal cannot act"},

		{"set overlapping set_switch_window", set("    find: sf\n    overlapping: true\n", "\n      set_switch_window: 1KB"), "set_switch_window cannot act on an overlapping find"},
		{"set prefer-match", set("    find: sf\n    hints: [prefer-match]\n", " true"), `"prefer-match" cannot act`},
		{"set batch-find", set("    find: sf\n    hints: [batch-find]\n", " true"), `"batch-find" cannot act`},
		{"set no find unbounded_buffer", set("    scan_any: sa\n", "\n      unbounded_buffer: 1KB"), "unbounded_buffer acts only on a streaming find"},
		{"set no find max_input_buffer", set("    scan_any: sa\n", "\n      max_input_buffer: 1KB"), "max_input_buffer acts only on a streaming find"},
		{"set no find results_per_call", set("    match_all: ma\n", "\n      results_per_call: 3"), "results_per_call acts only on a streaming find"},
		{"set no find set_switch_window", set("    scan_all: sa\n", "\n      set_switch_window: 1KB"), "set_switch_window acts only on a streaming find"},
		{"set results_per_call over 2 GiB", set("    find: sf\n", "\n      results_per_call: 178956971"), "results_per_call must be at most 178956970"},
	}
	for _, c := range cases {
		_, err := loadCfgSrc(t, c.src)
		switch {
		case err == nil:
			t.Errorf("%s: loaded, want an error containing %q", c.name, c.want)
		case !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: error %q does not contain %q", c.name, err, c.want)
		case !lineNumbered.MatchString(err.Error()):
			t.Errorf("%s: error has no line: %q", c.name, err)
		}
	}
}

// TestStreamingSettingsThatCanAct: the settings that still act somewhere load.
func TestStreamingSettingsThatCanAct(t *testing.T) {
	for _, src := range []string{
		// A groups_func stream takes the find stream's settings.
		"patterns:\n  - regexp: 'x(a)+'\n    groups_func: g\n    streaming:\n      unbounded_buffer: 1KB\n      max_input_buffer: 4KB\n      results_per_call: 8\n      max_states: 100\n",
		// anchor_literal acts in a set that does not stream.
		"patterns:\n  - regexp: 'xa+'\n    name: a\n    find_func: f\n    anchor_literal: x\n    streaming: true\nsets:\n  - name: s\n    find: sf\n    patterns: all\n",
		// A pattern that does not stream keeps its anchor_literal beside a streaming set.
		"patterns:\n  - regexp: 'xa+'\n    name: a\n    find_func: f\n    anchor_literal: x\nsets:\n  - name: s\n    find: sf\n    patterns: all\n    streaming: true\n",
		// Every find setting on a set's find; a set's own regexps are no pattern's.
		"patterns:\n  - regexp: 'a+'\nsets:\n  - name: s\n    find: sf\n    scan_any: sa\n    regexps: ['b+']\n    streaming:\n      unbounded_buffer: 1KB\n      max_input_buffer: 4KB\n      results_per_call: 8\n      set_switch_window: 1KB\n      max_states: 100\n",
		// An overlapping find streams, its unbounded_buffer the cap on its
		// pending match starts.
		"patterns:\n  - regexp: 'a+'\nsets:\n  - name: s\n    find: sf\n    overlapping: true\n    patterns: all\n    streaming:\n      unbounded_buffer: 1KB\n      max_input_buffer: 4KB\n      results_per_call: 8\n      max_states: 100\n",
		// A match_func stream with max_states, the one setting it takes.
		"patterns:\n  - regexp: 'a+'\n    match_func: m\n    streaming:\n      max_states: 100\n",
		// max_states and max_input_buffer at their most.
		"patterns:\n  - regexp: 'a+'\n    find_func: f\n    streaming:\n      max_input_buffer: 4294967295\n",
		"patterns:\n  - regexp: 'a+'\n    find_func: f\n    streaming:\n      max_states: 65536\n",
		// results_per_call at its most: the results area alone at 2 GiB - 1
		// or under (compile then refuses it with its state block).
		"patterns:\n  - regexp: 'a+'\n    find_func: f\n    streaming:\n      results_per_call: 268435455\n",
		"patterns:\n  - regexp: 'a+'\nsets:\n  - name: s\n    find: sf\n    patterns: all\n    streaming:\n      results_per_call: 178956970\n",
	} {
		if _, err := loadCfgSrc(t, src); err != nil {
			t.Errorf("%v\n%s", err, src)
		}
	}
}

// TestValidateStreamingWithoutFile: with no file, or a file the path is not
// in, the errors are plain.
func TestValidateStreamingWithoutFile(t *testing.T) {
	cfg := &BuildConfig{Patterns: []PatternEntry{{Regexp: "(a)", Name: "n", Streaming: StreamingConfig{On: true}}}}
	for _, raw := range [][]byte{nil, []byte("a: ["), []byte("other: 1\n")} {
		err := validateStreaming(raw, cfg)
		if err == nil || lineNumbered.MatchString(err.Error()) || !strings.Contains(err.Error(), "nothing to stream") {
			t.Errorf("raw %q: got %v", raw, err)
		}
	}
	// A regexp that does not parse is refused elsewhere: the results area is
	// then sized for group 0 alone.
	bad := &BuildConfig{Patterns: []PatternEntry{{Regexp: "(a", GroupsFunc: "g", Streaming: StreamingConfig{On: true}}}}
	if err := validateStreaming(nil, bad); err != nil {
		t.Errorf("a regexp that does not parse: %v", err)
	}
}

// TestStreamExportNames: the module exports of each kind of stream.
func TestStreamExportNames(t *testing.T) {
	find := []string{"f_open", "f_discardable", "f_push", "f_next", "f_finish", "f_rebase"}
	for _, field := range []string{"find_func", "groups_func", "find"} {
		if !IsFindStreamField(field) {
			t.Errorf("%s is not a find stream", field)
		}
		if got := StreamExportNames(field, "f"); !reflect.DeepEqual(got, find) {
			t.Errorf("%s: got %v", field, got)
		}
	}
	if got := StreamExportNames("match_func", "m"); !reflect.DeepEqual(got, []string{"m_open", "m_push", "m_finish", "m_rebase"}) {
		t.Errorf("match_func: got %v", got)
	}
	for _, field := range []string{"match_any", "match_all", "scan_any", "scan_all"} {
		if IsFindStreamField(field) {
			t.Errorf("%s is a find stream", field)
		}
		if got := StreamExportNames(field, "s"); !reflect.DeepEqual(got, []string{"s_open", "s_push", "s_finish"}) {
			t.Errorf("%s: got %v", field, got)
		}
	}
}

// TestStreamNameCollisions: a name a streaming export derives — module
// exports, each language's stream type and functions, the shared step and push
// names — cannot be another export's name, whether or not the entry streams.
func TestStreamNameCollisions(t *testing.T) {
	cases := []struct {
		name, stub, src, want string
	}{
		{"module export of find_func", "", "patterns:\n  - regexp: a\n    find_func: url\n  - regexp: b\n    match_func: url_next\n",
			`match_func "url_next" collides with the export "url_next" the streaming form of pattern "a" find_func "url" has`},
		{"module export of a set capability", "", "patterns:\n  - regexp: a\n    match_func: s_open\nsets:\n  - name: s\n    scan_any: s\n    patterns: all\n",
			`the streaming form of set "s" scan_any "s" has`},
		{"module rebase of match_func", "", "patterns:\n  - regexp: a\n    match_func: m\n  - regexp: b\n    find_func: m_rebase\n",
			`"m_rebase" the streaming form of pattern "a" match_func "m"`},
		{"C stream type", "c", "patterns:\n  - regexp: a\n    match_func: m\n  - regexp: b\n    find_func: rx_m_stream_t\n",
			"collides with a symbol the c generator derives"},
		{"C step", "c", "patterns:\n  - regexp: a\n    match_func: m\n  - regexp: b\n    match_func: m_step\n",
			"collides with a symbol the c generator derives"},
		{"C set_input of a set find", "c", "patterns:\n  - regexp: a\n    match_func: f_set_input\nsets:\n  - name: s\n    find: f\n    patterns: all\n",
			"collides with a symbol the c generator derives"},
		{"Go stream type", "go", "patterns:\n  - regexp: a\n    find_func: url\n  - regexp: b\n    match_func: urlStream\n",
			"collides with the stream type the go generator declares"},
		{"TS stream type", "ts", "patterns:\n  - regexp: a\n    match_func: url\n  - regexp: b\n    match_func: urlStream\n",
			"collides with the stream type the ts generator declares"},
		{"AS stream type", "as", "patterns:\n  - regexp: a\n    find_func: url_x\n  - regexp: b\n    match_func: UrlXStream\n",
			"collides with the stream type the as generator declares"},
		{"Go Step", "go", "patterns:\n  - regexp: a\n    match_func: StepDone\n", "collides with a name the go stub generator emits itself"},
		{"Rust Pushed", "rust", "patterns:\n  - regexp: a\n    match_func: Pushed\n", "collides with a name the rust stub generator emits itself"},
		{"JS PUSH_COMPLETE", "js", "patterns:\n  - regexp: a\n    match_func: PUSH_COMPLETE\n", "collides with a name the js stub generator emits itself"},
		{"AS Step", "as", "patterns:\n  - regexp: a\n    match_func: Step\n", "collides with a name the as stub generator emits itself"},
		{"C RX_STEP_MATCH", "c", "patterns:\n  - regexp: a\n    match_func: RX_STEP_MATCH\n", "collides with a name the c stub generator emits itself"},
	}
	for _, c := range cases {
		src := c.src
		if c.stub != "" {
			src = "stub_type: " + c.stub + "\nimport_module: mod\n" + src
		}
		_, err := loadCfgSrc(t, src)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", c.name, err, c.want)
		}
	}
	// groups_func streams too: it derives the find stream's names.
	if _, err := loadCfgSrc(t, "stub_type: go\nimport_module: mod\npatterns:\n  - regexp: '(a)'\n    groups_func: g\n  - regexp: b\n    match_func: gStream\n"); err == nil ||
		!strings.Contains(err.Error(), "collides with the stream type the go generator declares") {
		t.Errorf("groups_func reserved no stream name: %v", err)
	}
}
