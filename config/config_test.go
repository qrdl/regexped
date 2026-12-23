package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func TestCaptureStubsRequested(t *testing.T) {
	cases := []struct {
		entry PatternEntry
		want  bool
	}{
		{PatternEntry{}, false},
		{PatternEntry{MatchFunc: "m"}, false},
		{PatternEntry{FindFunc: "f"}, false},
		{PatternEntry{GroupsFunc: "g"}, true},
	}
	for _, c := range cases {
		if got := c.entry.CaptureStubsRequested(); got != c.want {
			t.Errorf("CaptureStubsRequested(%+v) = %v, want %v", c.entry, got, c.want)
		}
	}
}

func TestGroupsExportName(t *testing.T) {
	cases := []struct {
		entry PatternEntry
		want  string
	}{
		{PatternEntry{GroupsFunc: "grp"}, "grp"},
		{PatternEntry{}, ""},
	}
	for _, c := range cases {
		if got := c.entry.GroupsExportName(); got != c.want {
			t.Errorf("GroupsExportName(%+v) = %q, want %q", c.entry, got, c.want)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	yaml := "patterns:\n  - regexp: 'foo'\n    match_func: foo_match\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Patterns) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(cfg.Patterns))
	}
	if cfg.Patterns[0].MatchFunc != "foo_match" {
		t.Errorf("MatchFunc = %q, want foo_match", cfg.Patterns[0].MatchFunc)
	}
}

func TestLoadConfigBadYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte(":\t{{invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for bad YAML, got nil")
	}
}

func TestLoadConfigNoRegexes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte("output: merged.wasm\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for config with no patterns, got nil")
	}
}
func TestLoadConfigPathResolution(t *testing.T) {
	dir := t.TempDir()
	yaml := "wasm_file: regexps.wasm\nstub_file: src/stub.rs\noutput: final.wasm\npatterns:\n  - regexp: 'foo'\n    match_func: foo_match\n"
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.WasmFile != filepath.Join(dir, "regexps.wasm") {
		t.Errorf("WasmFile = %q, want %q", cfg.WasmFile, filepath.Join(dir, "regexps.wasm"))
	}
	if cfg.StubFile != filepath.Join(dir, "src/stub.rs") {
		t.Errorf("StubFile = %q, want %q", cfg.StubFile, filepath.Join(dir, "src/stub.rs"))
	}
	if cfg.Output != filepath.Join(dir, "final.wasm") {
		t.Errorf("Output = %q, want %q", cfg.Output, filepath.Join(dir, "final.wasm"))
	}
}

func TestLoadConfigNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/path/regexped.yaml")
	if err == nil {
		t.Fatal("expected error for non-existent config file, got nil")
	}
}

// TestParseMemorySize pins max_memory's spelling: KB/MB/GB are powers of 1,000
// and KiB/MiB/GiB powers of 1,024, in any letter case, with or without a space;
// fractions are allowed and the product is rounded down to whole bytes, and
// then to whole 64 KiB pages.
func TestParseMemorySize(t *testing.T) {
	cases := []struct {
		in    string
		bytes uint64
		pages uint32
	}{
		{"0", 0, 0},
		{"65535", 65535, 0},
		{"65536", 65536, 1},
		{"1048576", 1 << 20, 16},
		{"100KB", 100_000, 1},
		{"100kb", 100_000, 1},
		{"100MB", 100_000_000, 1525},
		{"100 MB", 100_000_000, 1525},
		{"100mb", 100_000_000, 1525},
		{"1GB", 1_000_000_000, 15258},
		{"64KiB", 64 << 10, 1},
		{"100Mib", 100 << 20, 1600},
		{"100MIB", 100 << 20, 1600},
		{"2GiB", 2 << 30, 32768},
		{"1.5GB", 1_500_000_000, 22888},
		{"0.1GB", 100_000_000, 1525}, // exact: not one byte short
		{".5MiB", 1 << 19, 8},
		{"1.MiB", 1 << 20, 16},
		{"1.5", 1, 0}, // a bare number is bytes, rounded down
		{"  128KiB  ", 128 << 10, 2},
		{"4GiB", 4 << 30, 65536},
	}
	for _, c := range cases {
		m, err := ParseMemorySize(c.in)
		if err != nil {
			t.Errorf("ParseMemorySize(%q): %v", c.in, err)
			continue
		}
		if !m.IsSet() || m.Bytes() != c.bytes {
			t.Errorf("ParseMemorySize(%q) = %d bytes (set %v), want %d", c.in, m.Bytes(), m.IsSet(), c.bytes)
		}
		if p, clamped := m.Pages(); p != c.pages || clamped {
			t.Errorf("ParseMemorySize(%q).Pages() = %d (clamped %v), want %d", c.in, p, clamped, c.pages)
		}
		// String is what the compiler quotes back in a cap error: the value as
		// written, without the surrounding space.
		if got, want := m.String(), strings.TrimSpace(c.in); got != want {
			t.Errorf("ParseMemorySize(%q).String() = %q, want %q", c.in, got, want)
		}
	}
	for _, bad := range []string{"", "MB", "-1MB", "+1MB", "1e6", "0x10", "100B", "100TB", "100 M B", "1.5.5GB", "ten MB", "100MBs"} {
		if _, err := ParseMemorySize(bad); err == nil {
			t.Errorf("ParseMemorySize(%q) = nil error, want a refusal", bad)
		}
	}
}

// TestMemorySizeAbove4GiB: past what a 32-bit memory can hold the cap is 4 GiB,
// and Pages says so, so the compiler can warn.
func TestMemorySizeAbove4GiB(t *testing.T) {
	for _, in := range []string{"8GB", "4.5GiB", "4294967297", "99999999999999999999999GB"} {
		m, err := ParseMemorySize(in)
		if err != nil {
			t.Fatalf("ParseMemorySize(%q): %v", in, err)
		}
		if p, clamped := m.Pages(); p != MaxWasmMemoryPages || !clamped {
			t.Errorf("ParseMemorySize(%q).Pages() = %d (clamped %v), want %d, clamped", in, p, clamped, MaxWasmMemoryPages)
		}
	}
}

// TestLoadConfigMaxMemory drives max_memory through LoadConfig: unset is no cap,
// quoted and unquoted values parse, and a malformed one is a LINE-NUMBERED load
// error, like every other key's.
func TestLoadConfigMaxMemory(t *testing.T) {
	load := func(t *testing.T, line string) (BuildConfig, error) {
		t.Helper()
		body := "wasm_file: x.wasm\n" + line + "patterns:\n  - regexp: 'foo'\n    match_func: foo_match\n"
		path := filepath.Join(t.TempDir(), "regexped.yaml")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	t.Run("unset", func(t *testing.T) {
		cfg, err := load(t, "")
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.MaxMemory.IsSet() {
			t.Errorf("max_memory absent but set: %+v", cfg.MaxMemory)
		}
	})
	t.Run("null", func(t *testing.T) {
		cfg, err := load(t, "max_memory:\n")
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.MaxMemory.IsSet() {
			t.Errorf("max_memory null but set: %+v", cfg.MaxMemory)
		}
	})
	for _, c := range []struct {
		line  string
		bytes uint64
	}{
		{"max_memory: 100MB\n", 100_000_000},
		{"max_memory: \"100 MiB\"\n", 100 << 20},
		{"max_memory: 1.5gb\n", 1_500_000_000},
		{"max_memory: 1048576\n", 1 << 20},
		{"max_memory: 1.5\n", 1},
	} {
		t.Run(c.line, func(t *testing.T) {
			cfg, err := load(t, c.line)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if !cfg.MaxMemory.IsSet() || cfg.MaxMemory.Bytes() != c.bytes {
				t.Errorf("max_memory = %d bytes (set %v), want %d", cfg.MaxMemory.Bytes(), cfg.MaxMemory.IsSet(), c.bytes)
			}
		})
	}
	for _, line := range []string{"max_memory: 100XB\n", "max_memory: -5MB\n", "max_memory: [1]\n", "max_memory: true\n", "max_memory: 1e6\n"} {
		t.Run(line, func(t *testing.T) {
			_, err := load(t, line)
			if err == nil {
				t.Fatal("LoadConfig = nil error, want a refusal")
			}
			if !strings.Contains(err.Error(), "[2:") || !strings.Contains(err.Error(), "max_memory") {
				t.Errorf("error is not a line-numbered max_memory error: %v", err)
			}
		})
	}
}

// TestLoadConfigLimits pins max_dfa_states' and max_bt_instructions' three
// cases: absent is the default (0), a written 0 is OFF (LimitOff), a positive
// number is itself; a negative or non-integer value is a line-numbered refusal.
// max_fallback_states is retired: a load error, not an ignored key.
func TestLoadConfigLimits(t *testing.T) {
	load := func(t *testing.T, extra string) (BuildConfig, error) {
		t.Helper()
		return LoadConfig(writeConfig(t, "wasm_file: out.wasm\n"+extra+"patterns:\n  - regexp: 'a'\n    match_func: m\n"))
	}
	for _, c := range []struct {
		yaml    string
		dfa, bt Limit
	}{
		{"", 0, 0},
		{"max_dfa_states: 0\nmax_bt_instructions: 0\n", LimitOff, LimitOff},
		{"max_dfa_states: 4096\nmax_bt_instructions: 50000\n", 4096, 50000},
	} {
		cfg, err := load(t, c.yaml)
		if err != nil {
			t.Fatalf("%q: %v", c.yaml, err)
		}
		if cfg.MaxDFAStates != c.dfa || cfg.MaxBTInstructions != c.bt {
			t.Errorf("%q: max_dfa_states %d, max_bt_instructions %d; want %d, %d",
				c.yaml, cfg.MaxDFAStates, cfg.MaxBTInstructions, c.dfa, c.bt)
		}
	}
	for _, line := range []string{"max_dfa_states: -1\n", "max_bt_instructions: -5\n", "max_dfa_states: 1.5\n",
		"max_bt_instructions: lots\n", "max_dfa_states: [1]\n", "max_dfa_states: 9999999999\n"} {
		_, err := load(t, line)
		if err == nil {
			t.Errorf("%q: loaded, want a refusal", line)
			continue
		}
		if !strings.Contains(err.Error(), "[2:") {
			t.Errorf("%q: not a line-numbered error: %v", line, err)
		}
	}
	if _, err := load(t, "max_fallback_states: 512\n"); err == nil {
		t.Error("max_fallback_states (retired, now max_dfa_states) loaded, want a load error")
	}
	for _, line := range []string{"max_set_bucket_size: 2MB\n", "max_split_table_size: 0\n"} {
		if _, err := load(t, line); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	if _, err := load(t, "max_split_table_size: -1MB\n"); err == nil {
		t.Error("max_split_table_size: -1MB loaded, want a refusal")
	}
	// The two counts take a whole number of 1 or more, line-numbered
	// otherwise: `max_tdfa_regs: -5` used to turn TDFA off silently.
	for _, line := range []string{"max_tdfa_regs: -5\n", "max_tdfa_regs: 0\n", "max_tdfa_regs: 1.5\n", "max_tdfa_regs: \"1\"\n",
		"max_union_states: -5\n", "max_union_states: 0\n", "max_union_states: 9999999999\n", "max_union_states: [1]\n"} {
		_, err := load(t, line)
		if err == nil {
			t.Errorf("%q: loaded, want a refusal", line)
			continue
		}
		if !strings.Contains(err.Error(), "[2:") {
			t.Errorf("%q: not a line-numbered error: %v", line, err)
		}
	}
	cfg, err := load(t, "max_tdfa_regs: 48\nmax_union_states: 16384\n")
	if err != nil || cfg.MaxTDFARegs != 48 || cfg.MaxUnionStates != 16384 {
		t.Errorf("max_tdfa_regs: 48, max_union_states: 16384: %d, %d, %v", cfg.MaxTDFARegs, cfg.MaxUnionStates, err)
	}
}

func TestPatternSelector_UnmarshalYAML_All(t *testing.T) {
	var s struct {
		P PatternSelector `yaml:"patterns"`
	}
	if err := yaml.Unmarshal([]byte("patterns: \"all\"\n"), &s); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !s.P.All {
		t.Error("All=false, want true")
	}
	if len(s.P.Names) != 0 {
		t.Errorf("Names=%v, want empty", s.P.Names)
	}
}

func TestPatternSelector_UnmarshalYAML_List(t *testing.T) {
	var s struct {
		P PatternSelector `yaml:"patterns"`
	}
	if err := yaml.Unmarshal([]byte("patterns:\n  - rule_a\n  - rule_b\n"), &s); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if s.P.All {
		t.Error("All=true, want false")
	}
	if len(s.P.Names) != 2 || s.P.Names[0] != "rule_a" || s.P.Names[1] != "rule_b" {
		t.Errorf("Names=%v, want [rule_a rule_b]", s.P.Names)
	}
}

func TestPatternSelector_UnmarshalYAML_Invalid(t *testing.T) {
	var s struct {
		P PatternSelector `yaml:"patterns"`
	}
	if err := yaml.Unmarshal([]byte("patterns: 42\n"), &s); err == nil {
		t.Error("expected error for invalid patterns value, got nil")
	}
}

func TestValidateSets_Valid(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p1", Regexp: "foo"}, {Name: "p2", Regexp: "bar"}},
		Sets: []SetConfig{
			{Name: "s1", ScanAny: "s1_any", Patterns: PatternSelector{All: true}},
			{Name: "s2", ScanAll: "s2_all", Patterns: PatternSelector{Names: []string{"p1"}}},
		},
	}
	if err := ValidateSets(cfg); err != nil {
		t.Errorf("ValidateSets valid config: %v", err)
	}
}

func TestValidateSets_DuplicateRegexName(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "dup", Regexp: "foo"}, {Name: "dup", Regexp: "bar"}},
		Sets:     []SetConfig{{Name: "s", ScanAny: "ma", Patterns: PatternSelector{All: true}}},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected error for duplicate regexp name, got nil")
	}
}

func TestValidateSets_DuplicateSetName(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p", Regexp: "foo"}},
		Sets: []SetConfig{
			{Name: "same", ScanAny: "a", Patterns: PatternSelector{All: true}},
			{Name: "same", ScanAll: "b", Patterns: PatternSelector{All: true}},
		},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected error for duplicate set name, got nil")
	}
}

func TestValidateSets_UnknownPatternRef(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "known", Regexp: "foo"}},
		Sets:     []SetConfig{{Name: "s", ScanAny: "ma", Patterns: PatternSelector{Names: []string{"unknown"}}}},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected error for unknown pattern reference, got nil")
	}
}

func TestValidateSets_NoExportField(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p", Regexp: "foo"}},
		Sets:     []SetConfig{{Name: "s", Patterns: PatternSelector{All: true}}},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected error for set with no export field, got nil")
	}
}

func TestValidateSets_MissingSetName(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p", Regexp: "foo"}},
		Sets:     []SetConfig{{ScanAny: "ma", Patterns: PatternSelector{All: true}}},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected error for set with missing name, got nil")
	}
}

func TestValidateSets_EmptySets(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p", Regexp: "foo"}},
	}
	if err := ValidateSets(cfg); err != nil {
		t.Errorf("ValidateSets empty sets: %v", err)
	}
}

// homeJoin builds the expected result of expanding "~/<rel>". Skips nothing:
// os.UserHomeDir is always resolvable in the test environments this runs in,
// and ExpandHome's fallback (return unchanged) is covered by the "~alice" case.
func homeJoin(rel string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "~/" + rel
	}
	return filepath.Join(home, rel)
}

func TestExpandHome(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"~/x", homeJoin("x")},
		{"~", "~"},
		{"~alice/x", "~alice/x"},
		{"/abs/~/x", "/abs/~/x"},
		{"rel/path", "rel/path"},
	}
	for _, c := range cases {
		if got := ExpandHome(c.in); got != c.want {
			t.Errorf("ExpandHome(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestResolveFilePath(t *testing.T) {
	base := "/home/user/project"
	cases := []struct {
		path string
		want string
	}{
		{"", ""},
		{"/absolute/path", "/absolute/path"},
		{"~/bin/tool", homeJoin("bin/tool")},
		{"~alice/bin/tool", "/home/user/project/~alice/bin/tool"},
		{"relative/file", "/home/user/project/relative/file"},
		{"bare.wasm", "/home/user/project/bare.wasm"},
	}
	for _, c := range cases {
		got := resolveFilePath(base, c.path)
		if got != c.want {
			t.Errorf("resolveFilePath(%q, %q) = %q, want %q", base, c.path, got, c.want)
		}
	}
}

func TestPatternSelector_UnmarshalYAML_InvalidString(t *testing.T) {
	var s struct {
		P PatternSelector `yaml:"patterns"`
	}
	if err := yaml.Unmarshal([]byte("patterns: \"some\"\n"), &s); err == nil {
		t.Error("expected error for scalar value other than \"all\", got nil")
	}
}

func TestPatternSelector_UnmarshalYAML_NonStringListItem(t *testing.T) {
	var s struct {
		P PatternSelector `yaml:"patterns"`
	}
	if err := yaml.Unmarshal([]byte("patterns:\n  - 42\n"), &s); err == nil {
		t.Error("expected error for non-string list item, got nil")
	}
}

func TestValidateSets_DuplicateRegexExportName(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{
			{Name: "p1", Regexp: "foo", MatchFunc: "dup"},
			{Name: "p2", Regexp: "bar", FindFunc: "dup"},
		},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected duplicate WASM export name error among patterns, got nil")
	}
}

func TestValidateSets_RegexSetExportCollision(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p1", Regexp: "foo", MatchFunc: "shared"}},
		Sets: []SetConfig{
			{Name: "s1", ScanAll: "shared", Patterns: PatternSelector{All: true}},
		},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected duplicate WASM export name error between regexp and set, got nil")
	}
}

func TestValidateSets_MissingPatternsField(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p1", Regexp: "foo"}},
		Sets: []SetConfig{
			{Name: "s1", ScanAny: "s1_any"}, // patterns omitted entirely
		},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected missing-patterns error, got nil")
	}
}

func TestValidateSets_DuplicatePatternInSet(t *testing.T) {
	cfg := &BuildConfig{
		Patterns: []PatternEntry{{Name: "p1", Regexp: "foo"}},
		Sets: []SetConfig{
			{Name: "s1", ScanAny: "s1_any", Patterns: PatternSelector{Names: []string{"p1", "p1"}}},
		},
	}
	if err := ValidateSets(cfg); err == nil {
		t.Error("expected duplicate-pattern error, got nil")
	}
}

// TestSetMembersInlineRegexps pins how a set's own `regexps:` join its
// members: after the selected top-level patterns, with ids numbered PER SET
// right after every top-level pattern, so one set's inline regexps never
// renumber another set's. `all` selects every top-level entry, named or not,
// and never another set's regexps.
func TestSetMembersInlineRegexps(t *testing.T) {
	cfg := BuildConfig{
		Patterns: []PatternEntry{
			{Name: "a", Regexp: "aa"},
			{Regexp: "bb"}, // unnamed: reachable only through all
			{Name: "c", Regexp: "cc"},
		},
		Sets: []SetConfig{
			{Name: "everything", ScanAll: "e", Patterns: PatternSelector{All: true}},
			{Name: "mixed", Find: "m", Patterns: PatternSelector{Names: []string{"c"}}, Regexps: []string{"x+", "y+"}},
			{Name: "inline", MatchAny: "i", Regexps: []string{"z"}},
			{Name: "both", ScanAny: "b", Patterns: PatternSelector{All: true}, Regexps: []string{"w"}},
		},
	}
	type want struct {
		ids         []int
		count, idSp int
	}
	for i, w := range []want{
		{[]int{0, 1, 2}, 3, 3},
		{[]int{2, 3, 4}, 3, 5},
		{[]int{3}, 1, 4},
		{[]int{0, 1, 2, 3}, 4, 4},
	} {
		sc := cfg.Sets[i]
		var ids []int
		for _, m := range sc.Members(cfg) {
			ids = append(ids, m.ID)
			if m.Inline != (m.ID >= len(cfg.Patterns)) {
				t.Errorf("%s: member %d Inline = %v", sc.Name, m.ID, m.Inline)
			}
		}
		if !reflect.DeepEqual(ids, w.ids) {
			t.Errorf("%s: member ids %v, want %v", sc.Name, ids, w.ids)
		}
		if got := sc.PatternCount(cfg); got != w.count {
			t.Errorf("%s: PatternCount = %d, want %d", sc.Name, got, w.count)
		}
		if got := sc.IDSpaceSize(cfg); got != w.idSp {
			t.Errorf("%s: IDSpaceSize = %d, want %d", sc.Name, got, w.idSp)
		}
	}
	// An inline member carries only its regexp and its --verbose label: the
	// entry InlineEntry builds.
	wantInline := PatternEntry{Regexp: "x+", Label: "mixed: regexps[0]"}
	if m := cfg.Sets[1].Members(cfg)[1]; !reflect.DeepEqual(m.Entry, wantInline) || !reflect.DeepEqual(m.Entry, cfg.Sets[1].InlineEntry(0)) {
		t.Errorf("inline member entry = %+v, want %+v", m.Entry, wantInline)
	}
	if err := ValidateSets(&cfg); err != nil {
		t.Errorf("ValidateSets: %v", err)
	}
	// Members skips an undeclared name (ValidateSets reports it), and the
	// first of two equal names wins.
	dup := BuildConfig{Patterns: []PatternEntry{{Name: "p", Regexp: "a"}, {Name: "p", Regexp: "b"}}}
	got := SetConfig{Patterns: PatternSelector{Names: []string{"p", "nope"}}}.Members(dup)
	if len(got) != 1 || got[0].ID != 0 {
		t.Errorf("Members over a duplicate and an unknown name = %+v, want only id 0", got)
	}
}

// TestValidateSets_InlineRegexps covers the load errors inline regexps add: a
// set with no members, an empty regexp (ValidateSets), and two equivalent
// members of one set (validateSetMembers, at load only).
func TestValidateSets_InlineRegexps(t *testing.T) {
	top := []PatternEntry{
		{Name: "err_find", Regexp: "ERROR", FindFunc: "find_error"},
		{Name: "err_match", Regexp: "(?:ERROR)", MatchFunc: "match_error"},
		{Regexp: "(WARN)"},
	}
	for _, c := range []struct {
		name string
		pats []PatternEntry
		set  SetConfig
		want string // "" = valid
	}{
		{"inline only", nil, SetConfig{Regexps: []string{"a", "b"}}, ""},
		{"no members", nil, SetConfig{Patterns: PatternSelector{All: true}}, "has no members"},
		{"empty list", top, SetConfig{Patterns: PatternSelector{Names: []string{}}}, "has no members"},
		{"empty regexp", nil, SetConfig{Regexps: []string{"a", ""}}, "regexps item 1 is empty"},
		{"inline twins", nil, SetConfig{Regexps: []string{"ERROR", "WARN", "(?:ERROR)"}},
			`regexp 'ERROR' and regexp '(?:ERROR)' are equivalent`},
		{"captures do not count", nil, SetConfig{Regexps: []string{"(a)b", "ab"}},
			`regexp '(a)b' and regexp 'ab' are equivalent`},
		{"simplified twins", nil, SetConfig{Regexps: []string{"a{2}", "aa"}}, "are equivalent"},
		{"same language, different answers", nil, SetConfig{Regexps: []string{"a|ab", "ab|a"}}, ""},
		{"through all", top, SetConfig{Patterns: PatternSelector{All: true}},
			`pattern "err_find" and pattern "err_match" are equivalent`},
		{"named and inline", top, SetConfig{Patterns: PatternSelector{Names: []string{"err_find"}}, Regexps: []string{"(ERROR)"}},
			`pattern "err_find" and regexp '(ERROR)' are equivalent`},
		{"unnamed and inline", top[2:], SetConfig{Patterns: PatternSelector{All: true}, Regexps: []string{"WARN"}},
			`pattern '(WARN)' and regexp 'WARN' are equivalent`},
		{"one per set", top[:1], SetConfig{Patterns: PatternSelector{Names: []string{"err_find"}}}, ""},
		{"unparseable is compile's to report", nil, SetConfig{Regexps: []string{"(", "("}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.set.Name, c.set.Find = "s", "s_find"
			cfg := &BuildConfig{Patterns: c.pats, Sets: []SetConfig{c.set}}
			err := ValidateSets(cfg)
			if err == nil {
				err = validateSetMembers(cfg)
			}
			switch {
			case c.want == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
	// Top-level entries are not checked against each other outside a set.
	cfg := &BuildConfig{Patterns: top}
	if err := validateSetMembers(cfg); err != nil {
		t.Errorf("equivalent top-level entries outside any set: %v", err)
	}
	// A config built in code is not refused by ValidateSets — CompileFile's
	// check — so the corpus harnesses keep compiling equivalent members.
	cfg = &BuildConfig{Patterns: top, Sets: []SetConfig{{Name: "s", Find: "f", Patterns: PatternSelector{All: true}}}}
	if err := ValidateSets(cfg); err != nil {
		t.Errorf("ValidateSets refused equivalent members: %v", err)
	}
}

// TestLoadConfig_InlineRegexps loads the new keys from YAML: a config whose
// every regexp is inline needs no top-level patterns:, a config with no
// regexp anywhere is refused, and the retired keys are unknown fields.
func TestLoadConfig_InlineRegexps(t *testing.T) {
	cfg, err := LoadConfig(writeCfg(t, "sets:\n  - name: levels\n    match_any: level_of\n"+
		"    regexps: ['ERROR', 'WARN', 'INFO']\n"))
	if err != nil {
		t.Fatalf("inline-only config: %v", err)
	}
	if got := cfg.Sets[0].Regexps; !reflect.DeepEqual(got, []string{"ERROR", "WARN", "INFO"}) {
		t.Errorf("regexps = %q", got)
	}
	for _, c := range []struct{ name, yaml, want string }{
		{"nothing to build", "sets:\n  - name: s\n    find: f\n    patterns: all\n", "has no patterns"},
		{"empty file", "wasm_file: x.wasm\n", "has no patterns"},
		{"old top-level key", "regexps:\n  - regexp: 'a'\n    match_func: m\n", "regexps"},
		{"old entry key", "patterns:\n  - pattern: 'a'\n    match_func: m\n", "pattern"},
		{"equivalent members", "patterns:\n  - name: a\n    regexp: 'x'\nsets:\n  - name: s\n    find: f\n" +
			"    patterns: [a]\n    regexps: ['(?:x)']\n", `set "s": pattern "a" and regexp '(?:x)' are equivalent`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := loadYAML(t, c.yaml); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestValidHints(t *testing.T) {
	cases := []struct {
		hints []string
		want  bool
	}{
		{nil, true},
		{[]string{}, true},
		{[]string{"prefer-match"}, true},
		{[]string{"prefer-no-match"}, true},
		{[]string{"prefer-match", "prefer-no-match"}, false},
		{[]string{"bogus"}, false},
		// batch-find: valid alone and combined with either of the
		// other two, since it's orthogonal to the prefer-match/prefer-no-match
		// exclusion.
		{[]string{"batch-find"}, true},
		{[]string{"batch-find", "prefer-match"}, true},
		{[]string{"batch-find", "prefer-no-match"}, true},
		{[]string{"batch-find", "prefer-match", "prefer-no-match"}, false},
	}
	for _, c := range cases {
		if got := ValidHints(c.hints); got != c.want {
			t.Errorf("ValidHints(%v) = %v, want %v", c.hints, got, c.want)
		}
	}
}

// TestBatchFindOnSets covers the hint's history: "batch-find" USED TO
// BE a load-time error on a sets: entry and is now how a set asks for batching
// at all, replacing the retired `find_batch:` key. It still requires `find` on
// the same set — with nothing to batch, silently ignoring it would leave the
// caller believing they had asked for something.
func TestBatchFindOnSets(t *testing.T) {
	if err := validateHintList([]string{"batch-find"}); err != nil {
		t.Errorf("validateHintList(batch-find) = %v, want nil", err)
	}
	withFind := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n" +
		"  - name: s\n    find: sf\n    hints: [batch-find]\n    patterns: all\n"
	cfg, err := LoadConfig(writeCfg(t, withFind))
	if err != nil {
		t.Fatalf("batch-find with find: %v", err)
	}
	if !cfg.Sets[0].BatchFind() {
		t.Error("BatchFind() = false on a set with find: and hints: [batch-find]")
	}
	noFind := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n" +
		"  - name: s\n    scan_any: sa\n    hints: [batch-find]\n    patterns: all\n"
	if _, err := LoadConfig(writeCfg(t, noFind)); err == nil {
		t.Error("batch-find without find: expected an error")
	} else if !strings.Contains(err.Error(), "batch-find") {
		t.Errorf("error should name the hint, got: %v", err)
	}
}

func TestLoadConfig_HintsMutuallyExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - regexp: 'foo'\n" +
		"    match_func: foo_match\n" +
		"    hints: [prefer-match, prefer-no-match]\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected error for mutually exclusive hints, got nil")
	}
}

func TestLoadConfig_HintsUnknownValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - regexp: 'foo'\n" +
		"    match_func: foo_match\n" +
		"    hints: [bogus]\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected error for unknown hint value, got nil")
	}
}

func TestLoadConfig_SetHintsMutuallyExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - name: p1\n    regexp: 'foo'\n" +
		"sets:\n" +
		"  - name: s1\n" +
		"    find_any: any1\n" +
		"    patterns: \"all\"\n" +
		"    hints: [prefer-match, prefer-no-match]\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected error for mutually exclusive set hints, got nil")
	}
}

// TestLoadConfig_BatchFindInvalidForSets verifies "batch-find" is a
// load-time error on a sets: entry — sets have their own find_all batching
// (batch_size) and don't wire up the per-pattern _batch export mechanism.
func TestLoadConfig_BatchFindInvalidForSets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - name: p1\n    regexp: 'foo'\n" +
		"sets:\n" +
		"  - name: s1\n" +
		"    find_any: any1\n" +
		"    patterns: \"all\"\n" +
		"    hints: [batch-find]\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected error for batch-find on a sets: entry, got nil")
	}
}

// TestLoadConfig_BatchFindValidForRegexps verifies "batch-find" loads cleanly
// on a patterns: entry, alone or combined with prefer-match/prefer-no-match.
func TestLoadConfig_BatchFindValidForRegexps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - regexp: 'foo'\n" +
		"    find_func: foo_find\n" +
		"    hints: [batch-find, prefer-match]\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("expected batch-find + prefer-match to load cleanly, got %v", err)
	}
}

func TestLoadConfig_ValidateSetsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	yamlData := "patterns:\n" +
		"  - name: p1\n    regexp: 'foo'\n" +
		"sets:\n" +
		"  - name: s1\n" +
		"    find_any: any1\n" +
		"    patterns:\n      - unknown_name\n"
	if err := os.WriteFile(path, []byte(yamlData), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected ValidateSets error to surface through LoadConfig, got nil")
	}
}

// ---------------------------------------------------------------------------
// The seven-capability schema and strict parsing (
// the capability grid).

// writeCfg writes yaml to a temp regexped.yaml and returns its path.
func writeCfg(t *testing.T, yaml string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig_RetiredSetKeysAreUnknownFields(t *testing.T) {
	// The retired keys are caught loudly by strict parsing rather than by a
	// targeted "renamed to" message. The `match:` meaning change is
	// deliberately NOT catchable here — that lives in the migration notes.
	cases := []struct {
		name, key, yaml string
	}{
		{"find_all", "find_all", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    find_all: sf\n    patterns: all\n"},
		{"find_any", "find_any", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    find_any: sf\n    patterns: all\n"},
		{"batch_size", "batch_size", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    find: sf\n    batch_size: 128\n    patterns: all\n"},
		// Retired keys: `match:` and `scan:` and
		// `find_batch:` (decision (11)). Dropping the KEYS rather than
		// repurposing them is the point — a surviving `match:` with match_any
		// semantics would leave every existing config compiling while its
		// callers silently switched from reading 0/1 to reading an id.
		{"match", "match", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    match: sm\n    patterns: all\n"},
		{"scan", "scan", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    scan: ss\n    patterns: all\n"},
		{"find_batch", "find_batch", "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    find_batch: fb\n    patterns: all\n"},
		// Retired. It was never a separate capability — both
		// stubs called the SAME WASM export — so `groups_func` plus the
		// generated name→index constants replaces it, and C and AS gain named
		// access they never had.
		{"named_groups_func", "named_groups_func", "patterns:\n  - regexp: '(?<a>x)'\n    named_groups_func: ng\n"},
		{"typo", "mach_func", "patterns:\n  - regexp: 'foo'\n    mach_func: m\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadConfig(writeCfg(t, c.yaml))
			if err == nil {
				t.Fatalf("expected an unknown-field error naming %q", c.key)
			}
			if !strings.Contains(err.Error(), c.key) {
				t.Fatalf("error should name the offending key %q, got: %v", c.key, err)
			}
		})
	}
}

func TestLoadConfig_OverlappingRoundTrips(t *testing.T) {
	base := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    find: sf\n    patterns: all\n"
	cfg, err := LoadConfig(writeCfg(t, base))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Sets[0].Overlapping {
		t.Error("overlapping must default to false (the gated body is the default)")
	}
	if !cfg.Sets[0].Gated() {
		t.Error("a set without overlapping: true is gated")
	}

	cfg, err = LoadConfig(writeCfg(t, base+"    overlapping: true\n"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Sets[0].Overlapping {
		t.Error("overlapping: true did not round-trip")
	}
	if cfg.Sets[0].Gated() {
		t.Error("overlapping: true selects the ungated body")
	}
}

// TestLoadConfig_OverlappingWithoutFindIsIgnored: `overlapping` selects
// between two find bodies. On a set declaring neither `find` nor `find_batch`
// there is no body to select, so the key has no effect and is accepted rather
// than rejected — a harmless key should not be a build failure.
func TestLoadConfig_OverlappingWithoutFindIsIgnored(t *testing.T) {
	yaml := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    scan_any: sc\n    overlapping: true\n    patterns: all\n"
	cfg, err := LoadConfig(writeCfg(t, yaml))
	if err != nil {
		t.Fatalf("overlapping without find must be ignored, got error: %v", err)
	}
	if cfg.Sets[0].Gated() {
		t.Error("a set with no find capability gates nothing")
	}
	if cfg.Sets[0].HasFind() {
		t.Error("HasFind must be false for a scan-only set")
	}
}

// TestLoadConfig_BatchFindIsNotACapability: batching
// batching is a property of `find`, not a capability of its own. A batch-only
// set — legal until then — no longer exists, and asking for batching adds
// nothing to Capabilities().
func TestLoadConfig_BatchFindIsNotACapability(t *testing.T) {
	yaml := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n" +
		"  - name: s\n    find: fb\n    hints: [batch-find]\n    patterns: all\n"
	cfg, err := LoadConfig(writeCfg(t, yaml))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Sets[0].HasFind() || !cfg.Sets[0].Gated() {
		t.Error("a find set is gated by default")
	}
	caps := cfg.Sets[0].Capabilities()
	if len(caps) != 1 || caps[0].Field != "find" || caps[0].Name != "fb" {
		t.Errorf("batching must not appear as a capability: %+v", caps)
	}
}

// TestLoadConfig_BatchNameCollision: a set's `find` synthesizes <find>_batch
// under `hints: [batch-find]`, exactly as a pattern's find_func does, so no
// capability may be NAMED into that space and no two owners may claim the same
// synthesized name. Reserved whether or not the hint is present today —
// otherwise adding the hint to a working config would turn a valid export into
// a duplicate.
func TestLoadConfig_BatchNameCollision(t *testing.T) {
	ending := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n" +
		"  - name: s\n    find: my_batch\n    patterns: all\n"
	if _, err := LoadConfig(writeCfg(t, ending)); err == nil {
		t.Fatal("a set capability ending in _batch must be rejected")
	}
	collide := "patterns:\n  - name: p\n    regexp: 'foo'\n    find_func: ff\nsets:\n" +
		"  - name: s\n    scan_any: ff_batch\n    patterns: all\n"
	if _, err := LoadConfig(writeCfg(t, collide)); err == nil {
		t.Fatal("a set capability claiming a pattern's synthesized batch name must be rejected")
	}
	ok := "patterns:\n  - name: p\n    regexp: 'foo'\n    find_func: ff\nsets:\n" +
		"  - name: s\n    find: set_find\n    hints: [batch-find]\n    patterns: all\n"
	if _, err := LoadConfig(writeCfg(t, ok)); err != nil {
		t.Fatalf("a non-colliding batching set must be accepted, got: %v", err)
	}
}

func TestSetCapabilities(t *testing.T) {
	s := SetConfig{
		Name: "s", MatchAny: "ma", MatchAll: "mall",
		ScanAny: "sa", ScanAll: "sall", Find: "f",
	}
	got := s.Capabilities()
	want := []string{"match_any", "match_all", "scan_any", "scan_all", "find"}
	if len(got) != len(want) {
		t.Fatalf("Capabilities() returned %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Field != want[i] {
			t.Errorf("Capabilities()[%d].Field = %q, want %q", i, got[i].Field, want[i])
		}
	}
	if (SetConfig{}).HasExports() {
		t.Error("a set with no capability keys has no exports")
	}
}

func TestValidateSets_AllCapabilityNamesValidated(t *testing.T) {
	// Every capability value goes through the identifier/reserved-word check,
	// exactly like the per-pattern _func fields.
	for _, key := range []string{"match_any", "match_all", "scan_any", "scan_all", "find"} {
		t.Run(key, func(t *testing.T) {
			// A Go stub, so `struct` is reserved in the generated language.
			yaml := "stub_file: x.go\npatterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    " + key + ": struct\n    patterns: all\n"
			_, err := LoadConfig(writeCfg(t, yaml))
			if err == nil {
				t.Fatalf("%s: a reserved word must be rejected as an export name", key)
			}
		})
	}
}

func TestValidateSets_NoCapabilityIsError(t *testing.T) {
	yaml := "patterns:\n  - name: p\n    regexp: 'foo'\nsets:\n  - name: s\n    patterns: all\n"
	_, err := LoadConfig(writeCfg(t, yaml))
	if err == nil {
		t.Fatal("a set declaring no capability must be rejected")
	}
}

// TestLoadConfigRetiredToolKeys: `wasm_merge:`, `wasm_tools:` and `wac:` are
// retired. Strict YAML makes each a line-numbered unknown-field error naming it.
func TestLoadConfigRetiredToolKeys(t *testing.T) {
	for _, key := range []string{"wasm_merge", "wasm_tools", "wac"} {
		_, err := LoadConfig(writeCfg(t, key+": x\npatterns:\n  - regexp: 'foo'\n    match_func: foo_match\n"))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: err = %v, want an unknown-field error naming it", key, err)
		}
	}
}

// TestLoadConfigToolPathKeys pins how a tool path key resolves at load: an
// absolute value as is, `~` and `~/dir` against the home directory, and anything
// else against the CONFIG FILE's directory — not the working directory, which is
// why the load runs from somewhere else. `~user` is not expanded: it is taken
// literally, as a relative path. The value as written is kept for messages.
func TestLoadConfigToolPathKeys(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory:", err)
	}
	dir := t.TempDir()
	t.Chdir(t.TempDir())
	for _, key := range []string{"wasm_merge_path", "wasm_tools_path", "wac_path"} {
		for _, c := range []struct{ value, want string }{
			{"/usr/local/bin", "/usr/local/bin"},
			{"/usr/local/bin/wasm-merge-118", "/usr/local/bin/wasm-merge-118"},
			{"tools", filepath.Join(dir, "tools")},
			{"~", home},
			{"~/bin", filepath.Join(home, "bin")},
			{"~bob/bin", filepath.Join(dir, "~bob/bin")},
		} {
			path := filepath.Join(dir, "regexped.yaml")
			yaml := key + ": '" + c.value + "'\npatterns:\n  - regexp: 'foo'\n    match_func: foo_match\n"
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("%s %q: %v", key, c.value, err)
			}
			got := map[string]string{
				"wasm_merge_path": cfg.WasmMergePath,
				"wasm_tools_path": cfg.WasmToolsPath,
				"wac_path":        cfg.WacPath,
			}[key]
			if got != c.want {
				t.Errorf("%s %q resolved to %q, want %q", key, c.value, got, c.want)
			}
			if w := cfg.ToolPathAsWritten(key); w != c.value {
				t.Errorf("%s %q: value as written = %q", key, c.value, w)
			}
		}
	}
}

// LoadConfig's REFUSALS.
//
// This is the CLI's front door, and every one of these errors is the last
// chance to tell a user something useful. A config that loads and then
// produces a stub which will not compile — a reserved word as a function name,
// a hint the compiler does not know, a set naming a pattern that is not there
// — costs far more to diagnose downstream than at the point of reading the
// file.

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "regexped.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"unparseable YAML",
			"patterns: [oh dear\n",
			"",
		},
		{
			"a reserved word as a function name",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\n    match_func: match\n",
			"",
		},
		{
			"a function name that is not an identifier",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\n    match_func: 'my func'\n",
			"",
		},
		{
			"a set naming a pattern that does not exist",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\nsets:\n  - name: s\n    find: f\n    patterns: [nope]\n",
			"",
		},
		{
			"a set with no patterns key",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\nsets:\n  - name: s\n    find: f\n",
			"patterns",
		},
		{
			"an unknown hint",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\n    match_func: m\n    hints: [go-faster]\n",
			"",
		},
		{
			"two sets exporting the same name",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\nsets:\n" +
				"  - name: s1\n    find: dup\n    patterns: all\n" +
				"  - name: s2\n    find: dup\n    patterns: all\n",
			"",
		},
		{
			"a retired key: named_groups_func",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: '(a)'\n    named_groups_func: g\n",
			"",
		},
		{
			"a retired key: find_batch",
			"stub_file: s.rs\npatterns:\n  - name: p\n    regexp: 'a'\nsets:\n  - name: s\n    find_batch: fb\n    patterns: all\n",
			"",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := func() error {
				_, err := LoadConfig(writeConfig(t, c.body))
				return err
			}()
			if err == nil {
				t.Fatal("accepted a config that should have been refused")
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

// TestLoadConfigMissingFile: the path the CLI hands over may simply not exist.
func TestLoadConfigMissingFile(t *testing.T) {
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("accepted a config path that does not exist")
	}
}

// TestLoadConfigAccepts is the other half: a config exercising the keys the
// refusals above are about must load cleanly, or the checks are simply
// rejecting everything.
func TestLoadConfigAccepts(t *testing.T) {
	path := writeConfig(t, `
wasm_file: out.wasm
stub_file: stubs.rs
import_module: demo
max_dfa_states: 2048
max_tdfa_regs: 48
max_bt_instructions: 30000
max_set_bucket_size: 1MiB
max_split_table_size: 8MB
max_union_states: 16384
patterns:
  - name: url
    regexp: '(?<scheme>https?)://(?<host>[a-z.]+)'
    match_func: url_match
    find_func: url_find
    groups_func: url_groups
    hints: [prefer-match]
  - name: num
    regexp: '[0-9]+'
sets:
  - name: secrets
    match_any: which_secret
    match_all: all_kinds
    scan_any: first_secret
    scan_all: kinds
    find: scan_secrets
    overlapping: true
    hints: [batch-find]
    patterns: all
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	if len(cfg.Patterns) != 2 || len(cfg.Sets) != 1 {
		t.Fatalf("loaded %d patterns and %d sets, want 2 and 1", len(cfg.Patterns), len(cfg.Sets))
	}
	if cfg.MaxDFAStates != 2048 || cfg.MaxTDFARegs != 48 || cfg.MaxBTInstructions != 30000 || cfg.MaxUnionStates != 16384 ||
		cfg.MaxSetBucketSize.Bytes() != 1<<20 || cfg.MaxSplitTableSize.Bytes() != 8_000_000 {
		t.Errorf("the numeric limits did not survive loading: %+v", cfg)
	}
	if !cfg.Sets[0].Overlapping || !cfg.Sets[0].BatchFind() {
		t.Error("overlapping / batch-find did not survive loading")
	}
	if !cfg.Sets[0].Patterns.All {
		t.Error("`patterns: all` did not survive loading")
	}
}

// TestPatternSelectorForms covers the selector's two YAML shapes — the scalar
// "all" and a list of names — through the unmarshaller rather than by
// constructing the struct, since the unmarshaller is what a user's file meets.
func TestPatternSelectorForms(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, `
stub_file: s.rs
patterns:
  - name: a
    regexp: 'a'
  - name: b
    regexp: 'b'
sets:
  - name: s1
    find: f1
    patterns: all
  - name: s2
    find: f2
    patterns: [a]
`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Sets[0].Patterns.All {
		t.Error("`patterns: all` did not parse as the All form")
	}
	if cfg.Sets[1].Patterns.All || len(cfg.Sets[1].Patterns.Names) != 1 {
		t.Errorf("a name list parsed as %+v", cfg.Sets[1].Patterns)
	}
}

// Coverage for the package's config validation, including the branches that
// were the only untested ones left in it. Each case is a REFUSAL: the value under test is one a user can
// write in a config file, and the assertion is that loading it fails with a
// message naming the problem rather than reaching the generators.

// TestLoadConfigRejectsEmptyPattern covers the empty-`regexp:` guard
// . An empty pattern used to compile to something matching
// the empty string everywhere — almost always a YAML slip.
func TestLoadConfigRejectsEmptyPattern(t *testing.T) {
	for _, c := range []struct{ name, yaml, want string }{
		{
			name: "named entry",
			yaml: "patterns:\n  - name: broken\n    regexp: \"\"\n    match_func: m\n",
			want: `pattern broken has an empty regexp`,
		},
		{
			name: "unnamed entry falls back to its index",
			yaml: "patterns:\n  - regexp: \"\"\n    match_func: m\n",
			want: `pattern #0 has an empty regexp`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := loadYAML(t, c.yaml)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("want an error containing %q, got %v", c.want, err)
			}
		})
	}
}

// TestLoadConfigRejectsUnknownStubType covers surfacing ResolveStubType's error
// at load rather than only at `generate`.
func TestLoadConfigRejectsUnknownStubType(t *testing.T) {
	err := loadYAML(t, "stub_type: pascal\npatterns:\n  - regexp: 'a'\n    match_func: m\n")
	if err == nil || !strings.Contains(err.Error(), "pascal") {
		t.Errorf("want an error naming the unknown stub_type, got %v", err)
	}
}

// TestLoadConfigReadErrors covers the two failure paths before parsing.
func TestLoadConfigReadErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		if _, err := LoadConfig(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
			t.Error("want an error for a missing config file")
		}
	})
	t.Run("empty path defaults to regexped.yaml in cwd", func(t *testing.T) {
		// Run from a directory that has no regexped.yaml, so the default is
		// exercised and then fails to read.
		dir := t.TempDir()
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir(cwd) //nolint:errcheck
		if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "regexped.yaml") {
			t.Errorf("want the defaulted path in the error, got %v", err)
		}
	})
	t.Run("malformed YAML", func(t *testing.T) {
		if err := loadYAML(t, "patterns: [unclosed\n"); err == nil {
			t.Error("want a parse error for malformed YAML")
		}
	})
}

// TestValidateHintsRejectsPointlessBatchFind covers both arms of the
// "batch-find needs something to batch" rule: the per-regexp one is new,
// the per-set one already existed.
func TestValidateHintsRejectsPointlessBatchFind(t *testing.T) {
	t.Run("regexp with neither find_func nor groups_func", func(t *testing.T) {
		cfg := &BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "a", MatchFunc: "m", Hints: []string{"batch-find"}},
		}}
		err := validateHints(cfg)
		if err == nil || !strings.Contains(err.Error(), "batch-find") {
			t.Errorf("want a batch-find error, got %v", err)
		}
	})
	t.Run("regexp with groups_func is accepted", func(t *testing.T) {
		cfg := &BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "(a)", GroupsFunc: "g", Hints: []string{"batch-find"}},
		}}
		if err := validateHints(cfg); err != nil {
			t.Errorf("groups_func alone should accept batch-find: %v", err)
		}
	})
	t.Run("unknown hint on a regexp", func(t *testing.T) {
		cfg := &BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "a", MatchFunc: "m", Hints: []string{"prefer-nothing"}},
		}}
		if err := validateHints(cfg); err == nil {
			t.Error("want an error for an unknown hint")
		}
	})
	t.Run("unknown hint on a set", func(t *testing.T) {
		cfg := &BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "a"}},
			Sets: []SetConfig{{
				Name: "s", Find: "f", Patterns: PatternSelector{All: true},
				Hints: []string{"prefer-nothing"},
			}},
		}
		if err := validateHints(cfg); err == nil {
			t.Error("want an error for an unknown set hint")
		}
	})
}

// TestValidateHintsAnchorLiteral: anchor_literal chooses what a find scans
// for, so an entry nothing scans for refuses it, by name — a set declaring
// only the anchored pair included, since that pair scans for nothing; every
// entry that does scan — find_func, groups_func, a set with find, scan_any or
// scan_all selecting it by name or by `all` — accepts it, and it combines
// with `hints:`.
func TestValidateHintsAnchorLiteral(t *testing.T) {
	const want = `pattern "p": anchor_literal requires find_func or groups_func on the same entry, or a set with find, scan_any or scan_all that selects the pattern`
	byName := func(sc SetConfig) BuildConfig {
		sc.Name, sc.Patterns = "s", PatternSelector{Names: []string{"p"}}
		return BuildConfig{Patterns: []PatternEntry{{Name: "p", Regexp: "ab", AnchorLiteral: "ab"}}, Sets: []SetConfig{sc}}
	}
	for _, c := range []struct {
		name    string
		cfg     BuildConfig
		refused bool
	}{
		{"match_func only", BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "ab", MatchFunc: "m", AnchorLiteral: "ab"}}}, true},
		{"no function", BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "ab", AnchorLiteral: "ab"}}}, true},
		{"only a set's own regexp beside it", BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "ab", AnchorLiteral: "ab"}, {Name: "q", Regexp: "cd"}},
			Sets:     []SetConfig{{Name: "s", Find: "f", Patterns: PatternSelector{Names: []string{"q"}}, Regexps: []string{"ab"}}}}, true},
		{"find_func", BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "ab", FindFunc: "f", AnchorLiteral: "ab", Hints: []string{"prefer-no-match"}}}}, false},
		{"groups_func", BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "(a)b", GroupsFunc: "g", AnchorLiteral: "ab"}}}, false},
		{"set with match_any only", byName(SetConfig{MatchAny: "m"}), true},
		{"set with match_all only", byName(SetConfig{MatchAll: "m"}), true},
		{"set with both anchored", byName(SetConfig{MatchAny: "m", MatchAll: "n"}), true},
		{"anchored set beside a scanning set selecting another", BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "ab", AnchorLiteral: "ab"}, {Name: "q", Regexp: "cd"}},
			Sets: []SetConfig{{Name: "s", MatchAny: "m", Patterns: PatternSelector{Names: []string{"p"}}},
				{Name: "t", Find: "f", Patterns: PatternSelector{Names: []string{"q"}}}}}, true},
		{"set with find by name", byName(SetConfig{Find: "f"}), false},
		{"set with scan_any by name", byName(SetConfig{ScanAny: "a"}), false},
		{"set with scan_all by name", byName(SetConfig{ScanAll: "a"}), false},
		{"set with match_any and find", byName(SetConfig{MatchAny: "m", Find: "f"}), false},
		{"set by all", BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "ab", MatchFunc: "m", AnchorLiteral: "ab"}},
			Sets:     []SetConfig{{Name: "s", Find: "f", Patterns: PatternSelector{All: true}}}}, false},
		{"unset", BuildConfig{Patterns: []PatternEntry{
			{Name: "p", Regexp: "ab", MatchFunc: "m"}}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := validateHints(&c.cfg)
			switch {
			case c.refused && (err == nil || err.Error() != want):
				t.Errorf("got %v, want %q", err, want)
			case !c.refused && err != nil:
				t.Errorf("refused: %v", err)
			}
		})
	}
	// Through LoadConfig: the key decodes (strict YAML refuses an undeclared
	// one) and the refusal names the config.
	if err := loadYAML(t, "import_module: m\npatterns:\n  - regexp: 'a/b/c'\n    find_func: f\n    anchor_literal: '/b/'\n"); err != nil {
		t.Errorf("a find with anchor_literal: %v", err)
	}
	if err := loadYAML(t, "import_module: m\npatterns:\n  - name: p\n    regexp: 'a/b/c'\n    match_func: m\n    anchor_literal: '/b/'\n"); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Errorf("match_func only: got %v", err)
	}
}

// match_prefix changes what match_func answers: without one it is refused.
func TestValidateHintsMatchPrefix(t *testing.T) {
	const want = `pattern "p": match_prefix requires match_func on the same entry`
	for _, c := range []struct {
		name    string
		re      PatternEntry
		refused bool
	}{
		{"no function", PatternEntry{Name: "p", Regexp: "ab", MatchPrefix: true}, true},
		{"find_func only", PatternEntry{Name: "p", Regexp: "ab", FindFunc: "f", MatchPrefix: true}, true},
		{"match_func", PatternEntry{Name: "p", Regexp: "ab", MatchFunc: "m", MatchPrefix: true}, false},
	} {
		cfg := BuildConfig{Patterns: []PatternEntry{c.re}}
		err := validateHints(&cfg)
		switch {
		case c.refused && (err == nil || err.Error() != want):
			t.Errorf("%s: got %v, want %q", c.name, err, want)
		case !c.refused && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		}
	}
	if err := loadYAML(t, "import_module: m\npatterns:\n  - name: p\n    regexp: 'ab'\n    find_func: f\n    match_prefix: true\n"); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Errorf("through LoadConfig: got %v", err)
	}
}

// TestSetBatchPatternCount covers SetCursorMaxPatterns' bound without building
// a slice of 16,777,217 names — see setBatchPatternCount's doc comment.
func TestSetBatchPatternCount(t *testing.T) {
	batching := SetConfig{Name: "s", Find: "f", Hints: []string{"batch-find"}}
	t.Run("no batch hint is always ok", func(t *testing.T) {
		s := SetConfig{Name: "s", Find: "f", Patterns: PatternSelector{All: true}}
		cfg := &BuildConfig{Patterns: make([]PatternEntry, SetCursorMaxPatterns+1)}
		if _, ok := setBatchPatternCount(s, cfg); !ok {
			t.Error("a set with no batch-find hint has no cursor and no limit")
		}
	})
	t.Run("named subset within the limit", func(t *testing.T) {
		s := batching
		s.Patterns = PatternSelector{Names: []string{"a", "b"}}
		if n, ok := setBatchPatternCount(s, &BuildConfig{}); n != 2 || !ok {
			t.Errorf("got (%d, %v), want (2, true)", n, ok)
		}
	})
	t.Run("patterns: all counts the top-level patterns", func(t *testing.T) {
		s := batching
		s.Patterns = PatternSelector{All: true}
		cfg := &BuildConfig{Patterns: make([]PatternEntry, 3)}
		if n, ok := setBatchPatternCount(s, cfg); n != 3 || !ok {
			t.Errorf("got (%d, %v), want (3, true)", n, ok)
		}
	})
	t.Run("over the cursor limit", func(t *testing.T) {
		s := batching
		s.Patterns = PatternSelector{All: true}
		cfg := &BuildConfig{Patterns: make([]PatternEntry, SetCursorMaxPatterns+1)}
		if n, ok := setBatchPatternCount(s, cfg); ok {
			t.Errorf("got (%d, true), want ok=false past %d", n, SetCursorMaxPatterns)
		}
	})
	// The cap must be the one SetCursorKBits actually enforces, or the check
	// rejects configs the cursor could have carried (or admits ones it cannot).
	if got := SetCursorKBits(SetCursorMaxPatterns); got != 24 {
		t.Errorf("SetCursorKBits(%d) = %d, want the 24-bit cap", SetCursorMaxPatterns, got)
	}
}

// TestSetBatchExportName pins the synthesized batch export name. It lost its
// only in-package caller when the dead `_batch` reservation was removed.
func TestSetBatchExportName(t *testing.T) {
	if got := SetBatchExportName("scan_urls"); got != "scan_urls_batch" {
		t.Errorf("SetBatchExportName = %q, want %q", got, "scan_urls_batch")
	}
}

// TestValidateSetsRejectsBatchSuffixAndStemCollisions covers the two
// name-shape refusals in ValidateSets.
func TestValidateSetsRejectsBatchSuffixAndStemCollisions(t *testing.T) {
	t.Run("regexp export ending in _batch", func(t *testing.T) {
		cfg := &BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "a", FindFunc: "scan_batch"}},
			Sets:     []SetConfig{{Name: "s", Find: "f", Patterns: PatternSelector{All: true}}},
		}
		err := ValidateSets(cfg)
		if err == nil || !strings.Contains(err.Error(), "_batch") {
			t.Errorf("want a _batch-suffix error, got %v", err)
		}
	})
	t.Run("two set names collapsing to one stem", func(t *testing.T) {
		cfg := &BuildConfig{
			Patterns: []PatternEntry{{Name: "p", Regexp: "a"}},
			Sets: []SetConfig{
				{Name: "url-guard", Find: "f1", Patterns: PatternSelector{All: true}},
				{Name: "url_guard", Find: "f2", Patterns: PatternSelector{All: true}},
			},
		}
		err := ValidateSets(cfg)
		if err == nil || !strings.Contains(err.Error(), "rename one") {
			t.Errorf("want a stem-collision error, got %v", err)
		}
	})
}

// TestValidateIdentifierRejectsBlank covers the blank-identifier refusal
// : `_` passes the character-shape rule but `pub fn _` is
// invalid Rust and `func _()` invalid Go.
func TestValidateIdentifierRejectsBlank(t *testing.T) {
	if err := ValidateIdentifier("_"); err == nil {
		t.Error("want an error for the blank identifier")
	}
	if err := ValidateIdentifier("_x"); err != nil {
		t.Errorf("a leading underscore is otherwise fine: %v", err)
	}
}

// TestValidateConfigChecksPatternNamesForNameMap covers the emit_name_map
// charset rule: `name:` reaches generated source as a %q string literal,
// whose escapes are not valid in all six languages.
func TestValidateConfigChecksPatternNamesForNameMap(t *testing.T) {
	withNameMap := func(name string) *BuildConfig {
		return &BuildConfig{
			StubType: "c", ImportModule: "m",
			Patterns: []PatternEntry{{Name: name, Regexp: "a", MatchFunc: "m1"}},
			Sets: []SetConfig{{
				Name: "s", Find: "f", Patterns: PatternSelector{All: true},
				EmitNameMap: true,
			}},
		}
	}
	for _, bad := range []string{"a\x00b", "quote\"d", "back\\slash", "café"} {
		if err := ValidateConfig(withNameMap(bad)); err == nil {
			t.Errorf("name %q: want an error, got nil", bad)
		}
	}
	if err := ValidateConfig(withNameMap("plain name 1")); err != nil {
		t.Errorf("printable ASCII must be accepted: %v", err)
	}
	// Without emit_name_map the name never reaches generated source.
	cfg := withNameMap("café")
	cfg.Sets[0].EmitNameMap = false
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("without emit_name_map the name is unconstrained: %v", err)
	}
	// Only the members of a set that emits a lookup are checked, and a name
	// two such sets share is reported once.
	cfg = withNameMap("café")
	cfg.Patterns = append(cfg.Patterns, PatternEntry{Name: "fine", Regexp: "b"})
	cfg.Sets[0].Patterns = PatternSelector{Names: []string{"fine"}}
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("a non-member's name reached the check: %v", err)
	}
	cfg = withNameMap("café")
	cfg.Sets = append(cfg.Sets, SetConfig{Name: "t", ScanAny: "g", Patterns: PatternSelector{All: true}, EmitNameMap: true})
	if err := ValidateConfig(cfg); err == nil || strings.Count(err.Error(), "café") != 1 {
		t.Errorf("a name shared by two sets: err = %v, want it reported once", err)
	}
}

// TestSetPatternNameFunc pins the per-language name of a set's lookup; a stub
// type with no lookup gets none.
func TestSetPatternNameFunc(t *testing.T) {
	for lang, want := range map[string]string{
		"rust": "secret_scanner_pattern_name", "c": "rx_secret_scanner_pattern_name",
		"go": "SecretScannerPatternName", "js": "secretScannerPatternName",
		"ts": "secretScannerPatternName", "as": "secretScannerPatternName", "wit": "",
	} {
		if got := SetPatternNameFunc("secret_scanner", lang); got != want {
			t.Errorf("%s: %q, want %q", lang, got, want)
		}
	}
}

// TestASIteratorTypeCollision covers the AssemblyScript arm of the
// iterator-type check: AS Pascal-cases its iterator name, so the
// colliding spelling differs from Go's.
func TestASIteratorTypeCollision(t *testing.T) {
	cfg := &BuildConfig{
		StubType: "as", ImportModule: "m",
		Patterns: []PatternEntry{
			{Name: "a", Regexp: "a", FindFunc: "url_find"},
			{Name: "b", Regexp: "b", MatchFunc: "UrlFindIter"},
		},
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Error("want a collision with the AS iterator type UrlFindIter")
	}
}

// TestDerivedNameStyles covers derivedName's two casing arms and the
// empty-suffix identity, plus the exported pin the generate package uses.
func TestDerivedNameStyles(t *testing.T) {
	cases := map[[2]string]string{
		{"url_groups", "index"}: "url_groups_index",
		{"urlGroups", "index"}:  "urlGroupsIndex",
		{"find", "names"}:       "find_names",
		{"X", "count"}:          "X_count",
		{"url_groups", ""}:      "url_groups",
	}
	for in, want := range cases {
		if got := DerivedNameForValidation(in[0], in[1]); got != want {
			t.Errorf("derivedName(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

// TestDerivedExportSuffixes covers the per-language suffix table, including
// the AS arm (which adds `_iter` for both find and groups) and the fields that
// contribute nothing.
func TestDerivedExportSuffixes(t *testing.T) {
	has := func(list []string, want string) bool {
		for _, s := range list {
			if s == want {
				return true
			}
		}
		return false
	}
	if got := derivedExportSuffixes("groups_func", "go"); !has(got, "count") || has(got, "indices") {
		t.Errorf("go groups suffixes = %v", got)
	}
	if got := derivedExportSuffixes("groups_func", "ts"); !has(got, "indices") {
		t.Errorf("ts groups suffixes = %v, want indices", got)
	}
	if got := derivedExportSuffixes("groups_func", "as"); !has(got, "iter") {
		t.Errorf("as groups suffixes = %v, want iter", got)
	}
	if got := derivedExportSuffixes("find_func", "as"); !has(got, "iter") {
		t.Errorf("as find suffixes = %v, want iter", got)
	}
	if got := derivedExportSuffixes("find_func", "go"); len(got) != 0 {
		t.Errorf("go find derives no symbols, got %v", got)
	}
	if got := derivedExportSuffixes("match_func", "go"); len(got) != 0 {
		t.Errorf("match_func derives no symbols, got %v", got)
	}
}

// TestStubSharedSymbolsForValidation covers the mirror accessor the generate
// package pins against its own list.
func TestStubSharedSymbolsForValidation(t *testing.T) {
	if got := StubSharedSymbolsForValidation("go"); len(got) == 0 {
		t.Error("go declares shared symbols; the mirror returned none")
	}
	if got := StubSharedSymbolsForValidation("rust"); len(got) != 0 {
		t.Errorf("rust is isolated by `pub mod`, want no shared symbols, got %v", got)
	}
	// The accessor must COPY: a caller mutating the result must not be able to
	// change what validation denies.
	a := StubSharedSymbolsForValidation("go")
	a[0] = "mutated"
	if b := StubSharedSymbolsForValidation("go"); b[0] == "mutated" {
		t.Error("the accessor handed out its backing array")
	}
}

// TestSetNameStemTransforms covers the three stem transforms' edge cases: the
// lower-to-upper split, and the empty result a name of only separators gives.
func TestSetNameStemTransforms(t *testing.T) {
	if got := ScreamingSetName("sqlValidator"); got != "SQL_VALIDATOR" {
		t.Errorf("ScreamingSetName = %q, want SQL_VALIDATOR", got)
	}
	if got := ScreamingSetName("url9Guard"); got != "URL9_GUARD" {
		t.Errorf("ScreamingSetName digit-to-upper = %q, want URL9_GUARD", got)
	}
	if got := CamelSetName("-"); got != "" {
		t.Errorf("CamelSetName of a separator-only name = %q, want empty", got)
	}
	if got := PascalSetName("url-guard"); got != "UrlGuard" {
		t.Errorf("PascalSetName = %q, want UrlGuard", got)
	}
	// An unknown stub type derives no per-set constants.
	if got := setDerivedNames(SetConfig{Name: "s"}, "cobol"); got != nil {
		t.Errorf("setDerivedNames for an unknown stub type = %v, want nil", got)
	}
}

// TestValidateIdentShapeRejects covers validateIdentShape through the
// import_module check, which is its only caller.
func TestValidateIdentShapeRejects(t *testing.T) {
	// The empty case never reaches validateIdentShape through this caller —
	// validateImportModule returns early, because required-ness is main.go's
	// check — so it is exercised directly.
	if err := validateIdentShape(""); err == nil {
		t.Error("validateIdentShape(\"\"): want an error")
	}
	for _, c := range []struct{ name, mod string }{
		{"digit-leading", "9mod"},
		{"hyphenated", "my-mod"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &BuildConfig{
				StubType: "rust", ImportModule: c.mod,
				Patterns: []PatternEntry{{Name: "p", Regexp: "a", MatchFunc: "m"}},
			}
			if err := ValidateConfig(cfg); err == nil {
				t.Errorf("import_module %q: want an error", c.mod)
			}
		})
	}
}

// loadYAML writes body to a temp file and loads it, so LoadConfig's own path
// resolution and strict decoding are exercised rather than bypassed.
func loadYAML(t *testing.T, body string) error {
	t.Helper()
	p := filepath.Join(t.TempDir(), "regexped.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(p)
	return err
}

// TestValidateSetsRejectsOverCursorLimit drives the bound through ValidateSets
// itself, not just setBatchPatternCount. The named-subset form is what makes
// that affordable: 2^24+1 EMPTY strings are 268 MB of zeroed pages and no
// per-element allocation, and the check runs before the name-resolution loop,
// so nothing iterates the slice.
func TestValidateSetsRejectsOverCursorLimit(t *testing.T) {
	cfg := &BuildConfig{
		Sets: []SetConfig{{
			Name:     "s",
			Find:     "s_find",
			Hints:    []string{"batch-find"},
			Patterns: PatternSelector{Names: make([]string, SetCursorMaxPatterns+1)},
		}},
	}
	err := ValidateSets(cfg)
	if err == nil {
		t.Fatalf("%d patterns in a batching set: want an error", SetCursorMaxPatterns+1)
	}
	if !strings.Contains(err.Error(), "cursor") {
		t.Errorf("error %q does not name the cursor limit it tripped", err)
	}
}

// TestPatternSelectorDecodeError covers UnmarshalYAML's inner decode failure,
// which is a different path from its own "expected \"all\" or a list" verdict:
// the value never becomes a Go value at all, so the switch below never runs.
func TestPatternSelectorDecodeError(t *testing.T) {
	err := loadYAML(t, `
patterns:
  - regexp: 'a'
    name: a
sets:
  - name: s
    find: s_find
    patterns: !!binary [1]
`)
	if err == nil {
		t.Fatal("a patterns: value the YAML decoder cannot build: want an error")
	}
}

// TestToolPathAsWrittenUnknownKey covers ToolPathAsWritten's fallthrough: a key
// that is not one of the three tool-path keys has no path to report.
func TestToolPathAsWrittenUnknownKey(t *testing.T) {
	cfg := BuildConfig{WasmMergePath: "a", WasmToolsPath: "b", WacPath: "c"}
	for _, key := range []string{"wasm_merge_path", "wasm_tools_path", "wac_path"} {
		if cfg.ToolPathAsWritten(key) == "" {
			t.Errorf("ToolPathAsWritten(%q) = \"\", want the configured path", key)
		}
	}
	for _, key := range []string{"", "stub_file", "wasm_merge", "WAC_PATH"} {
		if got := cfg.ToolPathAsWritten(key); got != "" {
			t.Errorf("ToolPathAsWritten(%q) = %q, want \"\"", key, got)
		}
	}
}

// TestResolveToolPathTildeWithoutHome covers resolveToolPath's fallback for a
// bare `~` when the home directory cannot be determined: the value is left
// exactly as written rather than resolved to something wrong.
//
// os.UserHomeDir reports an error on Unix when $HOME is empty, which is what
// t.Setenv arranges here (and undoes when the test ends).
func TestResolveToolPathTildeWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	if got := resolveToolPath("/base", "~"); got != "~" {
		t.Errorf("resolveToolPath(\"~\") with no home = %q, want %q", got, "~")
	}
}

// TestWitWorldNameDefaultFailures covers the two arms WitWorldName takes when
// wit_world is UNSET and so defaults to the package name: the package name
// being invalid, and the package name colliding with an interface the package
// itself defines.
func TestWitWorldNameDefaultFailures(t *testing.T) {
	t.Run("invalid_package", func(t *testing.T) {
		cfg := BuildConfig{WitPackage: "Not A Package"}
		_, err := cfg.WitWorldName()
		if err == nil {
			t.Fatal("WitWorldName = nil error, want the package name's error")
		}
		if !strings.Contains(err.Error(), "wit_package") {
			t.Errorf("error does not come from the package name: %v", err)
		}
	})
	for _, name := range []string{"matcher", "sets"} {
		t.Run("defaults_to_"+name, func(t *testing.T) {
			cfg := BuildConfig{WitPackage: name}
			_, err := cfg.WitWorldName()
			if err == nil {
				t.Fatalf("WitWorldName with wit_package %q = nil error, want a collision error", name)
			}
			if !strings.Contains(err.Error(), "set wit_world") {
				t.Errorf("error does not tell the user to set wit_world: %v", err)
			}
		})
	}
}

// TestLoadConfig_UnicodeKey: `unicode:` loads unset, true or false on an
// entry and on a set; `unicode: false` is exactly `byte_mode: true`, so it
// sets ByteMode; and the two contradictions on one entry — `unicode: true`
// with `byte_mode: true`, `unicode: false` with an explicit
// `byte_mode: false` — are load errors. An implicit `byte_mode` (unset) with
// `unicode: false` is not a contradiction.
func TestLoadConfig_UnicodeKey(t *testing.T) {
	load := func(t *testing.T, entry string) (BuildConfig, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "regexped.yaml")
		y := "patterns:\n  - name: p\n    regexp: 'foo'\n    match_func: foo_match\n" + entry +
			"sets:\n  - name: s\n    match_any: s_any\n    patterns: all\n    unicode: false\n"
		if err := os.WriteFile(path, []byte(y), 0600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	for _, c := range []struct {
		entry        string
		wantErr      bool
		wantByteMode bool
		wantUnicode  *bool
	}{
		{"", false, false, nil},
		{"    unicode: true\n", false, false, new(true)},
		{"    unicode: false\n", false, true, new(false)},
		{"    unicode: false\n    byte_mode: true\n", false, true, new(false)},
		{"    unicode: true\n    byte_mode: false\n", false, false, new(true)},
		{"    unicode: true\n    byte_mode: true\n", true, false, nil},
		{"    unicode: false\n    byte_mode: false\n", true, false, nil},
	} {
		cfg, err := load(t, c.entry)
		if (err != nil) != c.wantErr {
			t.Errorf("%q: err = %v, want error %v", c.entry, err, c.wantErr)
			continue
		}
		if err != nil {
			if !strings.Contains(err.Error(), "contradict") {
				t.Errorf("%q: err = %v, want a contradiction", c.entry, err)
			}
			continue
		}
		re := cfg.Patterns[0]
		if re.ByteMode != c.wantByteMode || re.IsByteMode() != c.wantByteMode {
			t.Errorf("%q: ByteMode = %v, IsByteMode = %v, want %v", c.entry, re.ByteMode, re.IsByteMode(), c.wantByteMode)
		}
		if (re.Unicode == nil) != (c.wantUnicode == nil) || (re.Unicode != nil && *re.Unicode != *c.wantUnicode) {
			t.Errorf("%q: Unicode = %v, want %v", c.entry, re.Unicode, c.wantUnicode)
		}
		if s := cfg.Sets[0].Unicode; s == nil || *s {
			t.Errorf("%q: set unicode = %v, want false", c.entry, s)
		}
	}
	// An unnamed entry is named by its regexp.
	path := filepath.Join(t.TempDir(), "regexped.yaml")
	y := "patterns:\n  - regexp: 'foo'\n    match_func: foo_match\n    unicode: true\n    byte_mode: true\n"
	if err := os.WriteFile(path, []byte(y), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), `pattern "foo"`) {
		t.Errorf("unnamed entry: err = %v, want it named by its regexp", err)
	}
	// Built in code rather than loaded, `unicode: false` still reads as byte
	// mode through IsByteMode.
	if !(PatternEntry{Unicode: new(false)}).IsByteMode() {
		t.Error("IsByteMode ignores unicode: false on an entry built in code")
	}
}

// TestLoadChecksUTF8AndRegexpSyntax: a config that is not UTF-8, or a regexp
// that does not parse — top-level or a set's own — is a load error at its line.
func TestLoadChecksUTF8AndRegexpSyntax(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"patterns:\n  - regexp: 'ab\xff+'\n    find_func: f\n", `:2:16: byte 0xFF is not valid UTF-8`},
		{"# ok\npatterns:\n  - regexp: 'a('\n    find_func: f\n", "[3:13] pattern \"a(\": error parsing regexp: missing closing )"},
		{"patterns:\n  - {regexp: 'x', find_func: f}\nsets:\n  - {name: s, find: g, regexps: ['y', 'z[']}\n", `[4:39] set "s": regexps[1]: error parsing regexp`},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(c.src), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want %q", c.src, err, c.want)
		}
	}
	if err := checkUTF8([]byte("é\nok")); err != nil {
		t.Errorf("valid UTF-8 refused: %v", err)
	}
	// With no position to name (a config built in code, or text that is not
	// YAML), the error is the plain message.
	bad := BuildConfig{Patterns: []PatternEntry{{Regexp: "a("}}}
	for _, raw := range []string{"", "a: ["} {
		if err := checkRegexpSyntax([]byte(raw), &bad); err == nil || strings.Contains(err.Error(), "[") && strings.Contains(err.Error(), ":1]") {
			t.Errorf("raw %q: err = %v, want the plain message", raw, err)
		}
	}
}

// TestMemorySizeOf: a size built from a number reads back as that number.
func TestMemorySizeOf(t *testing.T) {
	m := MemorySizeOf(65536)
	if !m.IsSet() || m.Bytes() != 65536 || m.String() != "65536" {
		t.Errorf("MemorySizeOf(65536) = %+v (%q)", m, m)
	}
}
