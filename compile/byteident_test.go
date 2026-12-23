package compile

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/qrdl/regexped/config"
)

// The byte-identical regression net.
//
// Every fixture under testdata/byteident/ is one SINGLE-PATTERN code path,
// compiled and compared against a checked-in `expected.wasm` byte for byte.
// There is no tolerance: the claim these fixtures exist to defend is byte
// identity, so any difference at all is a failure.
//
// # Why byte identity rather than a behaviour test
//
// The set redesign shares emitters with the single-pattern path.
// Single-pattern behaviour is out of scope for set work and must not
// change, and the only evidence strong enough for "must not change" is that
// the emitted bytes are the same — a behavioural test proves the cases it
// tries, and a shared-emitter regression is exactly the kind that hides in the
// cases nobody tried.
//
// One fixture per path matters as much as the comparison: a change to a shared
// emitter cannot hide in a path no fixture exercises. Each fixture's YAML
// comment records which path it is for, and TestByteIdenticalPathsAreDistinct
// checks the set actually spreads across engines rather than all landing on
// the same one.
//
// # Regenerating
//
//	go test ./compile -run TestByteIdentical -update-byteident
//
// Regenerate ONLY when a change to the single-pattern path is intended, and
// review the resulting diff — that is the whole point of the fixtures.
var updateByteIdent = flag.Bool("update-byteident", false,
	"regenerate compile/testdata/byteident/*/expected.wasm")

func byteIdentFixtures(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "byteident"))
	if err != nil {
		t.Fatalf("read byteident dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no byteident fixtures found")
	}
	return names
}

func loadByteIdentConfig(t *testing.T, name string) config.BuildConfig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "byteident", name, "patterns.yaml"))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var cfg config.BuildConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("%s: parse: %v", name, err)
	}
	return cfg
}

// byteIdentEngines are the fixtures that pin a TDFA or Backtracking capture
// body. A groups_func takes one only where no groups automaton can serve it
// (whole_groups.go), so these are compiled with that way asked for.
var byteIdentEngines = map[string]bool{
	"bt_alt_dispatch": true, "bt_groups": true, "tdfa_groups": true,
	"unicode_bt": true, "unicode_tdfa": true, "unicode_tdfa_char_run": true,
}

// byteIdentOptions are the options fixture name is compiled with.
func byteIdentOptions(name string) CompileSetOptions {
	if byteIdentEngines[name] {
		return CompileSetOptions{GroupsWay: GroupsWayEngines}
	}
	return CompileSetOptions{}
}

// TestByteIdenticalGroupsWays: each fixture named for a way a groups_func over
// a whole text fills its groups takes that way, and the byteIdentEngines ones
// take none of the automata.
func TestByteIdenticalGroupsWays(t *testing.T) {
	want := map[string]GroupsWay{
		"groups_one_read": GroupsWayOneRead, "groups_pass": GroupsWayJump, "groups_words": GroupsWayOneRead,
		"unicode_groups_one_read": GroupsWayOneRead, "unicode_groups_pass": GroupsWayJump,
	}
	for name := range byteIdentEngines {
		want[name] = GroupsWayAuto
	}
	for name, way := range want {
		rep := &Reporter{}
		if _, _, _, err := compileFileDiagReport(loadByteIdentConfig(t, name), "", byteIdentOptions(name), rep); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, p := range rep.Patterns {
			if p.GroupsWay != way {
				t.Errorf("%s: %q fills its groups by way %d (%s), want %d", name, p.Pattern, p.GroupsWay, p.Groups, way)
			}
		}
	}
}

func TestByteIdentical(t *testing.T) {
	for _, name := range byteIdentFixtures(t) {
		t.Run(name, func(t *testing.T) {
			cfg := loadByteIdentConfig(t, name)
			// Standalone (cfg.Output empty) so the module is self-contained
			// and the comparison needs no merge step.
			got, _, _, err := CompileFileOpts(cfg, "", byteIdentOptions(name))
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			path := filepath.Join("testdata", "byteident", name, "expected.wasm")
			if *updateByteIdent {
				if err := os.WriteFile(path, got, 0644); err != nil {
					t.Fatalf("write %s: %v", path, err)
				}
				t.Logf("regenerated %s (%d bytes)", path, len(got))
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s (run with -update-byteident to create it): %v", path, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("emitted WASM differs from the checked-in fixture: got %d bytes, want %d.\n"+
					"Single-pattern output is supposed to be byte-identical. If the\n"+
					"change is intended, rerun with -update-byteident and review the diff.",
					len(got), len(want))
			}
			validateWASM(t, got)
		})
	}
}

// TestByteIdentFixturesResolveToByteMode: every fixture — each pattern by the
// single-pattern rule, each set by the set rule — resolves to byte mode, except
// the `unicode_` ones, which resolve to Unicode mode. The fixtures' bytes are
// what proves byte mode unchanged; this proves they are byte-mode fixtures, so
// a resolver that put one of them in Unicode mode could not pass for a
// byte-identical build.
func TestByteIdentFixturesResolveToByteMode(t *testing.T) {
	for _, name := range byteIdentFixtures(t) {
		cfg := loadByteIdentConfig(t, name)
		want := strings.HasPrefix(name, "unicode_")
		for _, re := range cfg.Patterns {
			rp, err := resolvePattern(re.Regexp, re.Unicode, &CompileOptions{ByteMode: re.IsByteMode()})
			// A Unicode set's ASCII members resolve to byte mode on their own.
			if err != nil || (rp.unicode() && !want) || (want && len(cfg.Sets) == 0 && !rp.unicode()) {
				t.Errorf("%s: pattern %q resolved to (%s, %v), want Unicode mode %v", name, re.Regexp, rp.modeName(), err, want)
			}
		}
		for _, sc := range cfg.Sets {
			m, err := resolveSetMode(sc, sc.Members(cfg))
			if err != nil || m.member("x").unicode() != want {
				t.Errorf("%s: set %q resolved to (%v, %v), want Unicode mode %v", name, sc.Name, m.pm, err, want)
			}
		}
	}
}

// TestByteIdenticalPathsAreDistinct confirms the fixtures actually spread
// across the engines they claim to. A fixture set that silently collapsed onto
// one engine would still pass TestByteIdentical while defending nothing.
func TestByteIdenticalPathsAreDistinct(t *testing.T) {
	seen, seenUnicode := map[EngineType]int{}, map[EngineType]int{}
	for _, name := range byteIdentFixtures(t) {
		cfg := loadByteIdentConfig(t, name)
		for _, re := range cfg.Patterns {
			// The entry's own mode has to be passed: a byte_mode fixture names
			// runes the default mode rejects, so asking the selector about it
			// neutrally is asking about a pattern that does not compile.
			eng, err := SelectEngine(re.Regexp, CompileOptions{ByteMode: re.ByteMode, Unicode: re.Unicode != nil && *re.Unicode})
			if err != nil {
				t.Fatalf("%s: SelectEngine: %v", name, err)
			}
			if strings.HasPrefix(name, "unicode_") {
				seenUnicode[eng]++
			} else {
				seen[eng]++
			}
			t.Logf("%-16s %-24s %v", name, re.Regexp, eng)
		}
	}
	for _, want := range []EngineType{EngineDFA, EngineCompiledDFA, EngineTDFA, EngineBacktrack} {
		if seen[want] == 0 {
			t.Errorf("no byteident fixture reaches engine %v", want)
		}
		if seenUnicode[want] == 0 {
			t.Errorf("no Unicode-mode byteident fixture reaches engine %v", want)
		}
	}
}

// TestByteIdenticalUnicodeSetFixtures: each Unicode-mode set fixture compiles in
// Unicode mode to the shape it is named for, so its regenerated bytes cannot
// pin some other body.
func TestByteIdenticalUnicodeSetFixtures(t *testing.T) {
	for _, c := range []struct {
		name                string
		union, split, cache bool
		literal             bool
		// acProbe: Aho-Corasick with the two-column root probe and the
		// per-candidate verify.
		acProbe bool
	}{
		{name: "unicode_set_walk"},
		{name: "unicode_set_literals", literal: true},
		{name: "unicode_set_ac_probe", literal: true, acProbe: true},
		{name: "unicode_set_anchored_bt"},
		{name: "unicode_set_union_scan", union: true},
		{name: "unicode_set_overlap_sweep", cache: true},
		{name: "unicode_set_overlap_preflight", cache: true},
		{name: "unicode_set_suffix_char_run", literal: true},
		{name: "unicode_set_anchored_char_run", literal: true},
		{name: "unicode_set_split_overlap", split: true, cache: true, literal: true},
	} {
		_, _, diags, err := CompileFileDiag(loadByteIdentConfig(t, c.name), "")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		d := diags[0]
		union := d.UnionScan != nil && d.UnionScan.Used
		if d.Mode != "unicode" || union != c.union || (len(d.SplitMembers) > 0) != c.split ||
			(d.CacheBytesPerByte > 0) != c.cache || (d.Frontend != "scalar" && d.Frontend != "none") != c.literal {
			t.Errorf("%s: mode %s, union scan %v, split %v, cache %d B/byte, frontend %s — not the shape it is named for",
				c.name, d.Mode, union, d.SplitMembers, d.CacheBytesPerByte, d.Frontend)
		}
		if probe := d.Frontend == "ac" && d.ACTable != nil && len(d.ACTable.ProbeColumns) == 2 && d.ACTable.VerifyColumn != nil; probe != c.acProbe {
			t.Errorf("%s: two-column AC probe %v, want %v (frontend %s, AC table %+v)", c.name, probe, c.acProbe, d.Frontend, d.ACTable)
		}
	}
}

// TestByteIdenticalSetShapesAreDistinct is the set-side twin of
// TestByteIdenticalPathsAreDistinct.
//
// Until these fixtures existed there was NO byte-identity pin on set output at
// all: all fifteen original fixtures were single-pattern, so every set change
// was made without the drift check the single-pattern path has had all along.
// That gap is a hard prerequisite for ever splitting CompileSet, whose
// failure mode it also describes — reorder two layout blocks and two table
// regions overlap, which is "not a compile error and not a WASM validation
// error, but a module that reads one table through another's bytes".
//
// The spread is checked rather than asserted in a comment: a fixture set that
// silently collapsed onto one frontend would still pass the byte comparison
// while defending nothing.
// TestByteIdenticalWordGuardFixture: set_word_guard's members, every one with
// a bare \b or \B before its literal but one, all sit in LITERAL buckets —
// the word guard, not a fallback walk. A guard that stopped qualifying would
// regenerate the fixture onto a fallback bucket while its name claimed this.
func TestByteIdenticalWordGuardFixture(t *testing.T) {
	_, _, diags, err := CompileFileDiag(loadByteIdentConfig(t, "set_word_guard"), "")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, b := range diags[0].Buckets {
		if b.Literal == "" {
			t.Errorf("set_word_guard: a fallback bucket holds %v", b.Patterns)
		}
		n += len(b.Patterns)
	}
	if n != 6 {
		t.Errorf("set_word_guard: %d members in buckets, want 6", n)
	}
}

func TestByteIdenticalSetShapesAreDistinct(t *testing.T) {
	frontends := map[string][]string{}
	acceptKinds := map[string]int{}
	capabilities := map[string]int{}
	for _, name := range byteIdentFixtures(t) {
		if !strings.HasPrefix(name, "set_") {
			continue
		}
		cfg := loadByteIdentConfig(t, name)
		_, _, diags, err := CompileFileDiag(cfg, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(diags) != 1 {
			t.Fatalf("%s: %d set diagnostics, want 1", name, len(diags))
		}
		d := diags[0]
		frontends[d.Frontend] = append(frontends[d.Frontend], name)
		for _, b := range d.Buckets {
			acceptKinds[b.AcceptKind]++
		}
		for _, c := range d.Capabilities {
			capabilities[c]++
		}
		t.Logf("%-18s frontend=%-12s buckets=%-3d caps=%v", name, d.Frontend, len(d.Buckets), d.Capabilities)
	}
	for _, want := range []string{"packed-pair", "teddy", "ac", "scalar"} {
		if len(frontends[want]) == 0 {
			t.Errorf("no set fixture reaches the %q frontend", want)
		}
	}
	// Shufti is deliberately absent: it is selected only when Aho-Corasick
	// declines on budget, which no YAML config can arrange. See
	// tools/fuzz/set_caps_test.go, which reaches it through CompileFileOpts.
	if acceptKinds["sparse"] == 0 {
		t.Error("no set fixture produces a SPARSE accept bucket — its " +
			"per-state pattern lists are unpinned")
	}
	if acceptKinds["bitmask"] == 0 {
		t.Error("no set fixture produces a bitmask accept bucket")
	}
	for _, want := range []string{"match_any", "match_all", "scan_any", "scan_all", "find"} {
		if capabilities[want] == 0 {
			t.Errorf("no set fixture declares the %q capability", want)
		}
	}
}

// TestByteIdenticalSplitFixtures: the fixtures named for the set split and the
// two work counters must compile to them, and set_scalar to none of them. A
// shape that stopped qualifying would have its regenerated bytes pin some
// other body while the fixture's name still claimed this one.
func TestByteIdenticalSplitFixtures(t *testing.T) {
	for _, c := range []struct {
		name                 string
		split, direct, count bool
		inCall               bool
	}{
		{name: "set_split", split: true},
		{name: "set_split_scan_union", split: true, direct: true},
		{name: "set_split_batch", split: true},
		{name: "set_scan_counter", count: true},
		{name: "set_overlap_counter", inCall: true},
		{name: "set_scalar"},
	} {
		_, _, diags, err := CompileFileDiag(loadByteIdentConfig(t, c.name), "")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		d := diags[0]
		direct := d.ScanUnion != nil && d.ScanUnion.Direct
		count := d.ScanUnion != nil && d.ScanUnion.Counter
		if (len(d.SplitMembers) > 0) != c.split || direct != c.direct || count != c.count || d.InCallCounter != c.inCall {
			t.Errorf("%s: split %v, scan union %+v, in-call counter %v — not the shape it is named for",
				c.name, d.SplitMembers, d.ScanUnion, d.InCallCounter)
		}
	}
}

// TestByteIdenticalSweepFixturesSweep: a fixture named for the overlapping sweep
// must compile to one. If its shape stopped qualifying, the regenerated bytes
// would pin the walk while the fixture's name still claimed the sweep.
func TestByteIdenticalSweepFixturesSweep(t *testing.T) {
	n := 0
	for _, name := range byteIdentFixtures(t) {
		if !strings.Contains(name, "sweep") {
			continue
		}
		n++
		cfg := loadByteIdentConfig(t, name)
		sh, err := SetOverlapCacheShape(cfg.Sets[0], cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !sh.Eligible {
			t.Errorf("%s: the set gets no sweep", name)
		}
	}
	if n == 0 {
		t.Fatal("no fixture is named for the sweep")
	}
}

// TestByteIdenticalFindStrategyFixtures: a fixture named for a find strategy
// must compile to it. If the classifier stopped choosing it for that shape, the
// regenerated bytes would pin today's find while the fixture's name still
// claimed the start-anywhere find or the switch.
func TestByteIdenticalFindStrategyFixtures(t *testing.T) {
	want := map[string][]string{
		"find_start_anywhere": {"find: start-anywhere"},
		"one_byte_lit_anchor": {"find: switch", "literal-anchored find"},
		"find_switch":         {"find: switch"},
		"lit_anchor_switch":   {"find: switch", "literal-anchored find"},
		"lit_anchor_hinted":   {"find: today", "literal-anchored find", `anchor literal "/api/v1/": taken`},
		"alt_lit_switch":      {"find: switch", "alternation literal-anchored find"},
		"case_folded":         {"find: switch"},
	}
	for name, notes := range want {
		cfg := loadByteIdentConfig(t, name)
		r := &Reporter{}
		if _, _, err := Compile(cfg.Patterns, 0, true, CompileOptions{Report: r}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r.End()
		for _, w := range notes {
			found := false
			for _, n := range r.Patterns[0].Notes {
				found = found || strings.HasPrefix(n, w)
			}
			if !found {
				t.Errorf("%s: no %q note (notes %v)", name, w, r.Patterns[0].Notes)
			}
		}
	}
}
