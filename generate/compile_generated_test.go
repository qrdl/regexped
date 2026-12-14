package generate

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
)

// TestGeneratedStubsCompile hands each generated stub to that language's own
// compiler.
//
// WHY THIS EXISTS. Every other test in this package checks the generated
// SOURCE TEXT — `strings.Contains(out, "pub fn url_match")` and the like. That
// cannot see a type error, and one lived here undetected: the Rust groups stub
// declared its FFI import with THREE parameters and called it with four (the
// a later-added `offset` — the call site was updated, the declaration was
// not). Generated Rust for any `groups_func` had not compiled since, and no
// test noticed, because none of them ever compiled anything.
//
// A source-text assertion can only check what someone thought to assert. A
// compiler checks everything at once, including the next mistake nobody
// predicted.
//
// TOOLCHAINS. Only Go is guaranteed — these tests are written in it. Every
// other language's COMPILE step is SKIPPED when its compiler is not on PATH,
// so this is a stronger check on a developer machine than in a bare CI
// container and never a false failure. The stub is GENERATED first either
// way: the generator runs, and is covered, without the toolchain — a stub
// shape only this test reaches (the AssemblyScript set iterator's sweep and
// memo arms) went uncovered wherever asc was missing. Skipped in -short.
func TestGeneratedStubsCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("compiling generated stubs is slow; skipped in -short")
	}

	// One config exercising every export shape: the three single-pattern
	// funcs, named groups (so the index constants are emitted), and all five
	// set capabilities.
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{
				Name:       "url",
				Regexp:     `(?<scheme>https?)://(?<host>[a-z.]+)/([a-z/]*)`,
				MatchFunc:  "url_match",
				FindFunc:   "url_find",
				GroupsFunc: "url_groups",
			},
			{Name: "aws", Regexp: `AKIA[A-Z0-9]{16}`},
			{Name: "gh", Regexp: `ghp_[0-9a-zA-Z]{36}`},
			// LITERAL-LESS, and that is the point: the overlapping answer
			// cache is emitted only for a set that reaches the fallback
			// bucket, so a set of literals — which is what this config held —
			// generates no cache code at all and compiles nothing of it.
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "alnum", Regexp: `[a-z0-9]+x?`},
			{Name: "word", Regexp: `\w+`},
			// Finds that keep PER-SEARCH NOTES (docs/wasm.md, "The search
			// block"): their iterators carry a block, hand it over before
			// every call and allocate notes once a search arms — code no other
			// entry here generates.
			{Name: "overrun", Regexp: `a*b|a`, FindFunc: "overrun_find"},
			{Name: "overrun_groups", Regexp: `(x)(?:[a-z]*y)?`, GroupsFunc: "overrun_groups"},
			// A set member split out of its set whose own search keeps notes:
			// the set iterator hands it a search block through the second
			// form of the scratch descriptor (abi.FindScratchMagicBlocks).
			{Name: "split_member", Regexp: `foo\w+bar|foo`},
			// Backtracking finds whose work budget lasts the search: the
			// iterator hands over a block and gives a tripped search its memo;
			// the set's member is split onto the Backtracking find (its
			// start-anywhere automaton is over the state limit), so the set
			// iterator gives a block a memo too.
			{Name: "bt", Regexp: `(?:a|b)*a(?:a|b){12}c|a`, FindFunc: "bt_find"},
			{Name: "bt_groups", Regexp: `((?:a|b)*a(?:a|b){12}c)|(a)`, GroupsFunc: "bt_groups"},
			{Name: "bt_member", Regexp: `a[ab]{11}c[a-z]*X`},
			// Non-greedy, so not provably linear in an overlapping set's
			// bodies: split out, with its answers from a PROGRAM SWEEP the
			// stubs size a second part of the cache region for.
			{Name: "ng_member", Regexp: `a[a-z]*?z`},
			{Name: "foo_word", Regexp: `foo\w+`},
			// A kept member no cache can serve: the sets below that pair it with
			// ng_member reserve the program sweep's part after a bare header.
			{Name: "lit_abc", Regexp: `abc`},
			// A find that keeps BOTH notes and a Backtracking memo (its switch
			// hands over to the Backtracking find): the C iterator slices one
			// caller buffer into the two.
			{Name: "notes_memo", Regexp: `(?:\ba|b\B)*c|a`, FindFunc: "notes_memo_find"},
			// A groups iterator with no search block: under max_memory it
			// still counts its slots.
			{Name: "plain_groups", Regexp: `(x)y`, GroupsFunc: "plain_groups"},
		},
		Sets: []config.SetConfig{{
			Name:     "split",
			Find:     "scan_split",
			Patterns: config.PatternSelector{Names: []string{"split_member", "aws"}},
		}, {
			// The same with its batching entry, which the blocks are spliced
			// into as well.
			Name:     "splitb",
			Find:     "scan_splitb",
			Patterns: config.PatternSelector{Names: []string{"split_member", "gh"}},
			Hints:    []string{"batch-find"},
		}, {
			Name:     "btsplit",
			Find:     "scan_btsplit",
			Patterns: config.PatternSelector{Names: []string{"bt_member", "gh"}},
		}, {
			// Every pattern, the Backtracking find among them, whose own
			// automaton a set cannot build: it goes to Backtracking. Its
			// failing the set's compile once left every stub here without a
			// search block (searchSizesFor), which the check below catches.
			// Plus an inline regexp of its own, so each language's name
			// lookup has an id past the top-level patterns to answer "" for.
			Name:        "sec",
			MatchAny:    "which_secret",
			MatchAll:    "all_kinds",
			ScanAny:     "first_secret",
			ScanAll:     "kinds",
			Find:        "scan_secrets",
			Patterns:    config.PatternSelector{All: true},
			Regexps:     []string{`xox[bp]-[0-9]+`},
			EmitNameMap: true,
		}, {
			// The OTHER `find` shape, and CACHE-ELIGIBLE: the stub reserves an
			// answer cache, sizes it from the sweep column's width and passes
			// it to the batch entry. With literal patterns here that whole
			// block was generated by nobody and compiled by nothing, which is
			// how an AssemblyScript stub that does not compile shipped.
			Name:        "overlap",
			Find:        "scan_overlapping",
			Patterns:    config.PatternSelector{Names: []string{"lower", "alnum", "word"}},
			Overlapping: true,
			Hints:       []string{"batch-find"},
		}, {
			// The same shape WITHOUT the batching hint: plain `find` reserves
			// a cache too, and in JS and TS it did not.
			Name:        "overlap_plain",
			Find:        "scan_overlapping_plain",
			Patterns:    config.PatternSelector{Names: []string{"lower", "alnum", "word"}},
			Overlapping: true,
		}, {
			// A program sweep beside the kept members' cache, both entries.
			Name:        "sweep",
			Find:        "scan_sweep",
			Patterns:    config.PatternSelector{Names: []string{"foo_word", "ng_member"}},
			Overlapping: true,
			Hints:       []string{"batch-find"},
		}, {
			Name:        "sweep_plain",
			Find:        "scan_sweep_plain",
			Patterns:    config.PatternSelector{Names: []string{"foo_word", "ng_member"}},
			Overlapping: true,
		}, {
			Name:        "sweep_only",
			Find:        "scan_sweep_only",
			Patterns:    config.PatternSelector{Names: []string{"lit_abc", "ng_member"}},
			Overlapping: true,
			Hints:       []string{"batch-find"},
		}, {
			Name:        "sweep_only_plain",
			Find:        "scan_sweep_only_plain",
			Patterns:    config.PatternSelector{Names: []string{"lit_abc", "ng_member"}},
			Overlapping: true,
		}},
	}
	if sz, err := compile.SearchSizes(cfg); err != nil || sz["notes_memo_find"].NotesBytes == 0 || sz["notes_memo_find"].BTMemoBytes == 0 {
		t.Fatalf("notes_memo_find keeps notes and a memo no longer (%+v, %v): its C buffer split goes unchecked", sz["notes_memo_find"], err)
	}
	for _, sc := range cfg.Sets[len(cfg.Sets)-4:] {
		sh, err := compile.SetOverlapCacheShape(sc, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if sh.SweepCells == 0 {
			t.Fatalf("set %s has no program sweep: the stubs' sweep sizing would go unchecked", sc.Name)
		}
		if strings.HasPrefix(sc.Name, "sweep_only") == sh.Eligible {
			t.Fatalf("set %s: cache-eligible = %v, the opposite of what its name promises", sc.Name, sh.Eligible)
		}
	}

	// The config must COMPILE, and must give the stubs search blocks: the
	// generators take their blocks from a compile of it and, by design, carry
	// none when it fails. A pattern added here once made it fail, and every
	// block, notes and memo path below then compiled nothing.
	sizes, err := compile.SearchSizes(cfg)
	if err != nil {
		t.Fatalf("the config does not compile, so no stub would carry a search block: %v", err)
	}
	for _, f := range []string{"overrun_find", "bt_find", "scan_split", "scan_splitb", "scan_btsplit"} {
		if s := sizes[f]; !s.Block() && len(s.Blocks) == 0 {
			t.Fatalf("%s has no search block: this test would check none of that code", f)
		}
	}
	// The merged build keeps a tripped Backtracking search's memo in the
	// host's memory (its second fallback body), so the stubs carry the memo
	// code here.
	if sizes["bt_find"].BTMemoBytes == 0 {
		t.Fatal("the merged build keeps no Backtracking memo: the stubs' memo code would go unchecked")
	}

	// SETS ONLY: a stub with no single-pattern part carries the block type and
	// the notes helper itself, which the single-pattern part otherwise brings.
	setsOnly := cfg
	setsOnly.Patterns = nil
	for _, re := range cfg.Patterns {
		re.MatchFunc, re.FindFunc, re.GroupsFunc = "", "", ""
		setsOnly.Patterns = append(setsOnly.Patterns, re)
	}
	setsOnly.Sets = cfg.Sets[:2]
	// Sets only, with no block that keeps notes: btsplit's Backtracking
	// member keeps a budget and a memo, so the stub names the block type and
	// calls no notes helper — the Rust preamble once went missing exactly
	// there.
	setsOnlyBT := setsOnly
	setsOnlyBT.Sets = cfg.Sets[2:3]
	// Sets only, and the only region a program sweep's: no set is
	// cache-eligible, so nothing else would pull in the C header's allocator
	// machinery and rx_sqrt_, or the Go stub's `math` — both once went missing
	// exactly there.
	sweepOnly := setsOnly
	sweepOnly.Sets = nil
	for _, sc := range cfg.Sets {
		if strings.HasPrefix(sc.Name, "sweep_only") {
			sweepOnly.Sets = append(sweepOnly.Sets, sc)
		}
	}

	// Each again under max_memory: the merged stubs then COUNT every buffer
	// (memcount.go), which is code no other variant generates.
	capped := func(c config.BuildConfig) config.BuildConfig {
		mm, err := config.ParseMemorySize("512MiB")
		if err != nil {
			t.Fatal(err)
		}
		c.MaxMemory = mm
		return c
	}
	for _, variant := range []struct {
		suffix string
		cfg    config.BuildConfig
	}{{"", cfg}, {"-sets-only", setsOnly}, {"-sets-only-bt", setsOnlyBT}, {"-sweep-only", sweepOnly},
		{"-max-memory", capped(cfg)}, {"-sets-only-max-memory", capped(setsOnly)},
		{"-sets-only-bt-max-memory", capped(setsOnlyBT)}, {"-sweep-only-max-memory", capped(sweepOnly)}} {
		for _, lang := range []struct {
			name     string
			file     string
			write    func(config.BuildConfig, string) error
			compiler string // "" means the language needs no external tool beyond Go
			compile  func(t *testing.T, dir, path string)
		}{
			{"rust", "stubs.rs", rustStub, "rustc", compileRust},
			{"go", "stubs.go", goStub, "", compileGo},
			{"c", "stubs.h", cStub, "cc", compileCModule},
			{"js", "stubs.js", jsStub, "node", checkJS},
			{"as", "stubs.ts", asStub, "asc", compileAS},
			{"ts", "stubs.ts", tsStub, "tsc", compileTS},
		} {
			t.Run(lang.name+variant.suffix, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, lang.file)
				cfg := variant.cfg
				cfg.StubFile = lang.file
				if err := lang.write(cfg, path); err != nil {
					t.Fatalf("generate %s stub: %v", lang.name, err)
				}
				if lang.compiler != "" {
					if _, err := exec.LookPath(lang.compiler); err != nil {
						t.Skipf("%s not on PATH: the stub was generated, not compiled", lang.compiler)
					}
				}
				lang.compile(t, dir, path)
			})
		}
	}

	// The COMPONENT C stub, compiled the same way. It is a different generator
	// with different bodies — lowered imports, result areas, a resource handle —
	// and nothing else compiles it. A mis-numbered format verb in one of those
	// bodies produced code that read `if (count > (unsigned)(const unsigned
	// char *)input, ...)`: valid C, entirely wrong, and invisible to a
	// source-text assertion.
	//
	// Rust has no counterpart arm here: its component stub needs the
	// `wit-bindgen` crate and therefore cargo and a network or a populated
	// cache, where compileRust needs only rustc. It is covered end to end by
	// examples/wasmtime/rust/secrets instead.
	t.Run("c-component", func(t *testing.T) {
		if _, err := exec.LookPath("cc"); err != nil {
			t.Skip("cc not on PATH; this check is a no-op here")
		}
		ccfg := cfg
		ccfg.WasmFormat = "component"
		ccfg.WitPackage = "demo"
		ccfg.WasmFile = "demo.wasm"
		ccfg.Output = "" // a component's merge target, not its memory mode
		// `hints: [batch-find]` has no component form and is refused at load,
		// so the overlapping set keeps its shape without it.
		ccfg.Sets = withoutBatchHint(cfg.Sets)
		dir := t.TempDir()
		path := filepath.Join(dir, "stubs.h")
		ccfg.StubFile = "stubs.h"
		if err := cComponentStub(ccfg, path); err != nil {
			t.Fatalf("generate C component stub: %v", err)
		}
		compileC(t, dir, path)
	})

	// The RUST component stub. It needs cargo and the wit-bindgen crate, where
	// every other arm needs one compiler, which is why it skips rather than
	// fails when either is missing — but when it can run it is the only thing
	// that compiles this generator's output at all.
	//
	// Nothing else would have caught it: the public-API comparison against the
	// module stub is a TEXT diff, and a non-exhaustive `match` on the WIT
	// error-code enum is a type error that no amount of text comparison sees.
	t.Run("rust-component", func(t *testing.T) {
		if _, err := exec.LookPath("cargo"); err != nil {
			t.Skip("cargo not on PATH; this check is a no-op here")
		}
		rcfg := cfg
		rcfg.WasmFormat = "component"
		rcfg.WitPackage = "demo"
		rcfg.WasmFile = "demo.wasm"
		rcfg.Output = ""
		rcfg.Sets = withoutBatchHint(cfg.Sets) // batching has no component form
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "src", "lib.rs")
		rcfg.StubFile = "src/lib.rs"
		if err := rustComponentStub(rcfg, path); err != nil {
			t.Fatalf("generate Rust component stub: %v", err)
		}
		manifest := "[package]\nname = \"stubcheck\"\nversion = \"0.1.0\"\nedition = \"2021\"\n" +
			"[lib]\ncrate-type = [\"rlib\"]\n[dependencies]\nwit-bindgen = \"0.61\"\n" +
			"[workspace]\n"
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		// --offline: the crate has to come from the local cache, so a machine
		// without it skips instead of reaching the network from a unit test.
		cmd := exec.Command("cargo", "build", "--offline", "--target", "wasm32-wasip2")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CARGO_TERM_COLOR=never")
		if out, err := cmd.CombinedOutput(); err != nil {
			if bytes.Contains(out, []byte("no matching package")) ||
				bytes.Contains(out, []byte("failed to download")) ||
				bytes.Contains(out, []byte("target may not be installed")) ||
				bytes.Contains(out, []byte("can't find crate for")) {
				t.Skipf("wit-bindgen or the wasm32-wasip2 target is unavailable offline:\n%s", out)
			}
			t.Fatalf("cargo build failed: %v\n%s", err, out)
		}
	})
}

// run executes a command and fails the test with its combined output. The
// output is the whole point: a compiler diagnostic names the line, which a
// bare exit code does not.
func run(t *testing.T, dir string, env []string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", name, err, out)
	}
}

// compileRust type-checks the stub for the HOST target rather than
// wasm32-wasip1, so the check does not depend on that target being installed.
// An FFI arity or type error — the class this test exists for — is caught
// either way.
//
// dead_code is NOT allowed. It used to be, and it masked a real defect: the
// groups iterator carried a prev_end field it never read, which is exactly
// what "declares Go's adjacent-empty rule and never implements it" looks like
// to the compiler. The next unused field should fail here.
func compileRust(t *testing.T, dir, path string) {
	t.Helper()
	run(t, dir, nil, "rustc",
		"--crate-type=lib", "--edition=2021",
		"-A", "non_upper_case_globals", "-D", "warnings",
		"--out-dir", dir, path)
}

// compileGo builds for wasip1, the only target the stub's build tag admits.
// It needs a module and a main function: the stub is `package main` and would
// otherwise fail to link rather than to compile.
func compileGo(t *testing.T, dir, path string) {
	t.Helper()
	// gofmt-clean, as Go code is expected to be: the stub sits in the user's
	// package, where `gofmt -l` in CI reports it. The templates are written
	// formatted; nothing formats them at generate time.
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if formatted, err := format.Source(src); err != nil {
		t.Errorf("the Go stub does not parse: %v", err)
	} else if !bytes.Equal(formatted, src) {
		t.Errorf("the Go stub is not gofmt-clean:\n%s", lineDiff(string(src), string(formatted)))
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("go.mod", "module generatedstub\n\ngo 1.23\n")
	write("main.go", "//go:build wasip1\n\npackage main\n\nfunc main() {}\n")
	run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=-mod=mod"}, "go", "build", "./...")
}

// withoutBatchHint copies sets with every set's hints cleared: `hints:
// [batch-find]` has no component form. Every set's, not one picked by index:
// an index went stale once a set was inserted before the batching one, and
// then cleared nothing.
func withoutBatchHint(sets []config.SetConfig) []config.SetConfig {
	out := append([]config.SetConfig(nil), sets...)
	for i := range out {
		out[i].Hints = nil
	}
	return out
}

// compileC syntax-checks the .c, which includes the .h the generator wrote
// beside it. The import_module/import_name attributes are wasm-only and draw
// an ignored-attribute warning on a host compiler; that is not an error and
// -fsyntax-only still type-checks every declaration and call.
func compileC(t *testing.T, dir, path string) {
	t.Helper()
	cPath := path[:len(path)-len(filepath.Ext(path))] + ".c"
	if _, err := os.Stat(cPath); err != nil {
		t.Fatalf("C generator wrote no .c beside %s: %v", path, err)
	}
	run(t, dir, nil, "cc", "-fsyntax-only", "-Wall", "-Werror", "-Wno-attributes", cPath)
}

// compileCModule is compileC plus the RX_SET_CACHE check, which applies to the
// MODULE format only: under `wasm_format: component` the cache lives inside the
// regexp component and the generated .c allocates nothing at all.
func compileCModule(t *testing.T, dir, path string) {
	t.Helper()
	compileC(t, dir, path)
	checkCFreestanding(t, dir, path[:len(path)-len(filepath.Ext(path))]+".c")
}

// checkCFreestanding pins the ONE decision the preprocessor makes about the
// answer cache: with RX_SET_CACHE off the object references neither malloc nor
// free, and with it on it references both.
//
// That matters because the documented build line is `-nostdlib`, which removes
// libc from the LINK and leaves <stdlib.h> on the include path — a wasi-sdk
// clang always finds it. So the header decided "cache on" for a build with no
// allocator to link against, and the documented command failed on undefined
// symbols. The fix is a define, and this is what checks the define does what it
// claims.
//
// Compile-only and unlinked, because the real link needs a wasm32-wasi clang
// and a sysroot; where one exists, TestGeneratedCLinksFreestanding below does
// the whole thing. A host `cc -nostdlib` link fails for reasons that have
// nothing to do with the cache (no crt, no _start) and would prove nothing.
func checkCFreestanding(t *testing.T, dir, cPath string) {
	t.Helper()
	if _, err := exec.LookPath("nm"); err != nil {
		t.Log("nm not on PATH; the RX_SET_CACHE arms are unchecked here")
		return
	}
	for _, tc := range []struct {
		flag string
		want bool // does the object reference the allocator?
	}{
		{"-DRX_SET_CACHE=0", false},
		{"-DRX_SET_CACHE=1", true},
	} {
		obj := filepath.Join(dir, "freestanding"+tc.flag+".o")
		run(t, dir, nil, "cc", "-c", "-Wno-attributes", tc.flag, "-o", obj, cPath)
		out, err := exec.Command("nm", "-u", obj).CombinedOutput()
		if err != nil {
			t.Fatalf("nm -u: %v\n%s", err, out)
		}
		got := bytes.Contains(out, []byte("malloc")) || bytes.Contains(out, []byte("free"))
		if got != tc.want {
			t.Errorf("with %s the object %s the allocator, want %s\n%s",
				tc.flag,
				map[bool]string{true: "references", false: "does not reference"}[got],
				map[bool]string{true: "references", false: "does not reference"}[tc.want],
				out)
		}
	}
}

// The DOCUMENTED freestanding build, end to end: a wasm32-wasi clang with
// -nostdlib and the define, linking a trivial main. Skipped where no such
// compiler exists — this machine has gcc and no wasi-sdk — and the skip is
// reported so a green run cannot be mistaken for a check that ran.
func TestGeneratedCLinksFreestanding(t *testing.T) {
	if testing.Short() {
		t.Skip("compiling generated stubs is slow; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi: the documented -nostdlib link is unchecked here")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "stubs.h")
	ccfg := freestandingCfg()
	ccfg.StubFile = "stubs.h"
	if err := cStub(ccfg, path); err != nil {
		t.Fatalf("generate C stub: %v", err)
	}
	main := "#include \"stubs.h\"\nint run(void) { return 0; }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-DRX_SET_CACHE=0",
		"-Wl,--no-entry", "-Wl,--export=run", "-o", filepath.Join(dir, "out.wasm"),
		filepath.Join(dir, "main.c"), filepath.Join(dir, "stubs.c"))
}

// TestGeneratedCLinksEveryFunctionNoLibc links EVERY function a C stub
// defines (--export-all keeps each one) with no libc and no bulk memory, at
// every optimisation level, for both output kinds, with and without
// max_memory. clang turns the stub's zeroing loops into memset calls from -O2
// (a find's <f>_init, <f>_set_notes) and -Os (a stream's <f>_open), which only
// the stub's weak memset can resolve here.
func TestGeneratedCLinksEveryFunctionNoLibc(t *testing.T) {
	if testing.Short() {
		t.Skip("compiling generated stubs is slow; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi: the no-libc link is unchecked here")
	}
	kb, err := config.ParseMemorySize("64KiB")
	if err != nil {
		t.Fatal(err)
	}
	mm, err := config.ParseMemorySize("64MiB")
	if err != nil {
		t.Fatal(err)
	}
	unb := config.StreamingConfig{On: true, UnboundedBuffer: kb}
	every := func(component, capped bool) config.BuildConfig {
		cfg := config.BuildConfig{
			ImportModule: "every",
			Patterns: []config.PatternEntry{
				{Name: "mail", Regexp: `(?<user>[a-z]+)@(?<host>[a-z.]+)`, MatchFunc: "mail_match",
					FindFunc: "mail_find", GroupsFunc: "mail_groups", Streaming: config.StreamingConfig{On: true}},
				{Name: "bt", Regexp: `^(aa|a)*b`, FindFunc: "bt_find", GroupsFunc: "bt_groups"},
				{Name: "notes", Regexp: `a*b|a`, FindFunc: "notes_find"},
				{Name: "unb", Regexp: `a\w*z|a`, FindFunc: "unb_find", Streaming: unb},
				{Name: "digits", Regexp: `[0-9]+`},
			},
			Sets: []config.SetConfig{
				{Name: "gated", Patterns: config.PatternSelector{Names: []string{"mail", "digits"}},
					MatchAny: "g_match_any", MatchAll: "g_match_all", ScanAny: "g_scan_any", ScanAll: "g_scan_all",
					Find: "g_find"},
				{Name: "ovl", Patterns: config.PatternSelector{Names: []string{"digits"}}, Regexps: []string{`[a-z]+`},
					Find: "o_find", Overlapping: true},
				{Name: "streamed", Regexps: []string{`[0-9]+`, `x\w*y|x`}, MatchAny: "s_match_any", MatchAll: "s_match_all",
					ScanAny: "s_scan_any", ScanAll: "s_scan_all", Find: "s_find", Streaming: unb},
			},
		}
		if component {
			cfg.WasmFormat = "component"
			cfg.WasmFile = "every.wasm"
		} else {
			cfg.Output = "merged.wasm"
			cfg.Sets[0].Hints = []string{"batch-find"}
		}
		if capped {
			cfg.MaxMemory = mm
		}
		return cfg
	}
	for _, component := range []bool{false, true} {
		for _, capped := range []bool{false, true} {
			t.Run(fmt.Sprintf("component=%v max_memory=%v", component, capped), func(t *testing.T) {
				dir := t.TempDir()
				cfg := every(component, capped)
				cfg.StubFile = "stubs.h"
				if err := cStub(cfg, filepath.Join(dir, "stubs.h")); err != nil {
					t.Fatalf("generate C stub: %v", err)
				}
				for _, o := range []string{"-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"} {
					run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-DRX_SET_CACHE=0", "-mno-bulk-memory",
						o, "-Wall", "-Werror", "-Wl,--no-entry", "-Wl,--export-all",
						"-o", filepath.Join(dir, "out"+o+".wasm"), filepath.Join(dir, "stubs.c"))
				}
			})
		}
	}
}

// freestandingCfg is a cache-eligible overlapping set and nothing else: the
// shape whose header references the allocator.
func freestandingCfg() config.BuildConfig {
	return config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "digits", Regexp: `[0-9]+`},
			{Name: "upper", Regexp: `[A-Z]+`},
		},
		Sets: []config.SetConfig{{
			Name: "runs", Find: "scan_runs",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
}

// TestGeneratedTSExportEndingInRegion: an export whose name ends in _region
// (my_region) once made the generator emit the _region helper into a
// match-only stub, which reads the undeclared _regs and is itself unused.
func TestGeneratedTSExportEndingInRegion(t *testing.T) {
	if testing.Short() {
		t.Skip("compiling generated stubs is slow; skipped in -short")
	}
	for _, lang := range []struct {
		file  string
		write func(config.BuildConfig, string) error
	}{{"stubs.js", jsStub}, {"stubs.ts", tsStub}} {
		t.Run(lang.file, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, lang.file)
			cfg := config.BuildConfig{
				ImportModule: "demo",
				StubFile:     lang.file,
				Patterns:     []config.PatternEntry{{Regexp: `a+b`, MatchFunc: "my_region"}},
			}
			if err := lang.write(cfg, path); err != nil {
				t.Fatalf("generate: %v", err)
			}
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(src), "function _region(") {
				t.Errorf("a match-only stub carries the _region helper:\n%s", src)
			}
			if lang.file != "stubs.ts" {
				return
			}
			if _, err := exec.LookPath("tsc"); err != nil {
				t.Skip("tsc not on PATH: the stub was generated, not compiled")
			}
			compileTS(t, dir, path)
		})
	}
}

// checkJS parses the module. Node has no type checker, so this catches syntax
// errors only — which is still more than a source-text assertion does.
func checkJS(t *testing.T, dir, path string) {
	t.Helper()
	writeESMPackageJSON(t, dir)
	run(t, dir, nil, "node", "--check", path)
}

// writeESMPackageJSON marks the directory as containing ES modules.
//
// Without it node decides how to parse a `.js` file from its own defaults, and
// those CHANGED: Node 20.10+ sniffs the source and detects ESM, while Node 18
// treats any `.js` outside an ESM package as CommonJS and rejects `export` as a
// syntax error. So the same generated stub passed on one machine and failed on
// another with `SyntaxError: Unexpected token 'export'` — a version difference
// wearing a generator bug's clothes.
//
// Stating the type removes node's guess from the test, and it is also what a
// real consumer has: docs/js-api.md documents the stub as an ES module.
func writeESMPackageJSON(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte(`{"type":"module"}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

// compileTS type-checks with the global `tsc` under the options the Node
// examples build with — strict, and no unused locals or parameters — so this arm
// and the examples check the same thing, plus noUncheckedIndexedAccess, a
// common strictness flag outside `strict` that a stub compiled under the
// user's tsconfig must survive (it gave 89 errors).
func compileTS(t *testing.T, dir, path string) {
	t.Helper()
	writeESMPackageJSON(t, dir)
	tsconfig := `{
  "compilerOptions": {
    "target": "es2022",
    "module": "nodenext",
    "moduleResolution": "nodenext",
    "strict": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noUncheckedIndexedAccess": true,
    "noEmit": true
  },
  "files": ["` + filepath.Base(path) + `"]
}
`
	if err := os.WriteFile(filepath.Join(dir, "tsconfig.json"), []byte(tsconfig), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, dir, nil, "tsc", "-p", ".")
}

// compileAS type-checks with the AssemblyScript compiler.
func compileAS(t *testing.T, dir, path string) {
	t.Helper()
	run(t, dir, nil, "asc", path, "--noEmit")
}

// wasiClang finds a clang that can target wasm32-wasi: `clang`, then the
// versioned binaries a distribution installs instead of it — this machine has
// only clang-19 — then $CLANG. Every candidate is probed rather than trusted,
// and the one used is logged, so a green run records which compiler it checked.
func wasiClang(t *testing.T) string {
	t.Helper()
	cands := []string{"clang"}
	for v := 19; v >= 17; v-- {
		cands = append(cands, fmt.Sprintf("clang-%d", v))
	}
	if env := os.Getenv("CLANG"); env != "" {
		cands = append(cands, env)
	}
	for _, c := range cands {
		p, err := exec.LookPath(c)
		if err != nil {
			continue
		}
		probe := exec.Command(p, "--target=wasm32-wasi", "-nostdlib", "-E", "-x", "c", "-")
		probe.Stdin = strings.NewReader("#include <stddef.h>\n")
		if out, err := probe.CombinedOutput(); err != nil {
			t.Logf("%s cannot target wasm32-wasi:\n%s", p, out)
			continue
		}
		t.Logf("wasm32-wasi C compiler: %s", p)
		return p
	}
	return ""
}

// TestGeneratedCComponentBuildsWithItsOwnRecipe compiles the COMPONENT C stub
// for a cache-eligible set with EXACTLY the flags its header's "Build:" line
// documents. That header shares the module preamble, so it carries the
// __has_include(<stdlib.h>) detection; on a clang with no wasi sysroot the
// probe finds the HOST's stdlib.h, and the documented line died on it.
func TestGeneratedCComponentBuildsWithItsOwnRecipe(t *testing.T) {
	if testing.Short() {
		t.Skip("compiling generated stubs is slow; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi: the component recipe is unchecked here")
	}
	dir := t.TempDir()
	cfg := freestandingCfg()
	cfg.WasmFormat = "component"
	cfg.StubFile = "stubs.h"
	cfg.WasmFile = "demo.wasm"
	if err := cComponentStub(cfg, filepath.Join(dir, "stubs.h")); err != nil {
		t.Fatalf("generate C component stub: %v", err)
	}
	h, err := os.ReadFile(filepath.Join(dir, "stubs.h"))
	if err != nil {
		t.Fatal(err)
	}
	var flags []string
	for _, line := range strings.Split(string(h), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "clang" || !strings.Contains(line, "wasm32-wasi") {
			continue
		}
		for _, f := range fields[1:] {
			if f == "-o" {
				break
			}
			flags = append(flags, f)
		}
		break
	}
	if len(flags) == 0 {
		t.Fatalf("the component header documents no clang build line:\n%s", h)
	}
	main := "#include \"stubs.h\"\nint run(void) { return 0; }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	args := append(append([]string{}, flags...), "-o", filepath.Join(dir, "core.wasm"),
		filepath.Join(dir, "main.c"), filepath.Join(dir, "stubs.c"))
	run(t, dir, nil, clang, args...)
}

// lineDiff lists the lines of a that b changes, as `-`/`+` pairs, for a
// failure message: enough to see which template a gofmt hunk comes from.
func lineDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	var out strings.Builder
	i, j := 0, 0
	for i < len(al) && j < len(bl) && out.Len() < 8000 {
		if al[i] == bl[j] {
			i, j = i+1, j+1
			continue
		}
		fmt.Fprintf(&out, "line %d:\n- %q\n+ %q\n", i+1, al[i], bl[j])
		// Resynchronise on the next equal line, either side.
		k := 1
		for ; k < 6; k++ {
			if i+k < len(al) && al[i+k] == bl[j] {
				i += k
				break
			}
			if j+k < len(bl) && al[i] == bl[j+k] {
				j += k
				break
			}
		}
		if k == 6 {
			i, j = i+1, j+1
		}
	}
	return out.String()
}
