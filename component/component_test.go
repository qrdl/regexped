package component

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/generate"
	"github.com/qrdl/regexped/internal/tools"
)

// needWasmTools skips a test when the tool is absent, the same convention the
// compile package uses for its validator: a suite that silently passes without
// the tool would be checking nothing.
func needWasmTools(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("wasm-tools")
	if err != nil {
		t.Skip("wasm-tools not in PATH")
	}
	return tool
}

// needWasmToolsP3 skips a wasi 0.3.0 test when wasm-tools is absent or older than
// 1.258.0, the first version tested to encode stream types (1.215.0 does
// not, and no cheap probe tells the versions apart: both exit 0).
func needWasmToolsP3(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("wasm-tools")
	if err != nil {
		t.Skip("wasm-tools not in PATH")
	}
	out, err := exec.Command(tool, "--version").CombinedOutput()
	m := regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if err != nil || m == nil {
		t.Skipf("wasm-tools --version: %v %q", err, out)
	}
	v := [3]int{}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	if v[0] < 1 || (v[0] == 1 && v[1] < 258) {
		t.Skipf("wasm-tools %s is older than 1.258.0, the first tested to encode wasi 0.3.0 stream types", m[0])
	}
	return tool
}

func TestResolveWasmTools(t *testing.T) {
	// wasm_tools_path as a DIRECTORY: the tool name is appended. $WASM_TOOLS is
	// ignored, set to garbage to prove it.
	dir := t.TempDir()
	fake := filepath.Join(dir, "wasm-tools")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WASM_TOOLS", "/garbage/wasm-tools")
	if got, err := resolveWasmTools(config.BuildConfig{WasmToolsPath: dir}); err != nil || got != fake {
		t.Errorf("resolveWasmTools(directory) = %q, %v; want %q", got, err, fake)
	}
	// Omitted: $PATH only.
	t.Setenv("WASM_TOOLS", fake)
	t.Setenv("PATH", t.TempDir())
	if _, err := resolveWasmTools(config.BuildConfig{}); err == nil || !strings.Contains(err.Error(), "$PATH") {
		t.Errorf("err = %v; with wasm_tools_path omitted only $PATH is consulted, never $WASM_TOOLS", err)
	}
}

func findCfg(name string) config.BuildConfig {
	return config.BuildConfig{
		WasmFormat:   "component",
		ImportModule: name,
		Patterns: []config.PatternEntry{
			{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "token_find"},
			{Regexp: `[a-z]+`, MatchFunc: "lower_match"},
			{Regexp: `(?<opt>x)?y`, GroupsFunc: "opt_groups"},
		},
	}
}

func TestWitPathFor(t *testing.T) {
	for in, want := range map[string]string{
		"out/secrets.wasm": "out/secrets.wit",
		"secrets.wasm":     "secrets.wit",
		"noext":            "noext.wit",
		"-":                "", // streaming to stdout has no sibling
		"":                 "",
	} {
		if got := WitPathFor(in); got != want {
			t.Errorf("WitPathFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunToolFailureSurfaces(t *testing.T) {
	if err := tools.Run("sh", []string{"-c", "exit 3"}, "", nil); err == nil {
		t.Error("a non-zero tool exit must be an error")
	}
	if err := tools.Run("sh", []string{"-c", "exit 0"}, "", nil); err != nil {
		t.Errorf("a zero tool exit must not be: %v", err)
	}
}

func TestWrapMissingTool(t *testing.T) {
	cfg := findCfg("secrets")
	cfg.WasmToolsPath = filepath.Join(t.TempDir(), "absent")
	err := Wrap(cfg, []byte{0, 'a', 's', 'm'}, "package regexped:x;\n", filepath.Join(t.TempDir(), "o.wasm"))
	if err == nil || !strings.Contains(err.Error(), "wasm_format: component") {
		t.Errorf("err = %v, want one naming the format that needs the tool", err)
	}
}

// An unrepresentable world name must fail BEFORE the tool is invoked, so the
// message names the config key rather than surfacing as a WIT complaint.
func TestWrapRejectsBadWorldName(t *testing.T) {
	cfg := findCfg("secrets")
	cfg.WitWorld = "Not Kebab"
	err := Wrap(cfg, []byte{0, 'a', 's', 'm'}, "package regexped:x;\n", filepath.Join(t.TempDir(), "o.wasm"))
	if err == nil || !strings.Contains(err.Error(), "wit_world") {
		t.Errorf("err = %v, want one naming wit_world", err)
	}
}

// A core module wasm-tools rejects must surface as an error from the step that
// rejected it, not as a silent empty output.
func TestWrapPropagatesToolFailure(t *testing.T) {
	needWasmTools(t)
	cfg := findCfg("secrets")
	err := Wrap(cfg, []byte("not a wasm module at all"), "package regexped:secrets;\n\nworld secrets {\n}\n",
		filepath.Join(t.TempDir(), "o.wasm"))
	if err == nil || !strings.Contains(err.Error(), "wasm-tools component embed") {
		t.Errorf("err = %v, want the embed step named", err)
	}
}

func TestCmdCompileRejectsWrongFormat(t *testing.T) {
	cfg := findCfg("secrets")
	cfg.WasmFormat = "module"
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "wasm_format") {
		t.Errorf("err = %v", err)
	}
}

// An output named *.wit is its own sibling interface path. It is refused before
// anything is compiled, so nothing lands on disk, and no wasm-tools is needed.
func TestCmdCompileRejectsOutputThatIsItsOwnWit(t *testing.T) {
	for _, name := range []string{"secrets.wit", "secrets.WIT"} {
		dir := t.TempDir()
		err := CmdCompile(findCfg("secrets"), filepath.Join(dir, name), nil)
		if err == nil || !strings.Contains(err.Error(), "same file") {
			t.Errorf("%s: err = %v, want the collision refused", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: the refusal left files behind: %v", name, entries)
		}
	}
}

func TestCmdCompileRejectsConfigWithNoExports(t *testing.T) {
	cfg := config.BuildConfig{
		WasmFormat:   "component",
		ImportModule: "secrets",
		// A pattern with no _func fields compiles to nothing, so there is no
		// interface to build a component around.
		Patterns: []config.PatternEntry{{Regexp: `abc`}},
	}
	err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil)
	if err == nil || !strings.Contains(err.Error(), "no exports") {
		t.Errorf("err = %v, want the no-exports refusal", err)
	}
}

func TestCmdCompileSurfacesNameErrors(t *testing.T) {
	// A func name that cannot be a WIT identifier: caught while building the
	// WIT, before anything is compiled.
	cfg := findCfg("secrets")
	cfg.Patterns = []config.PatternEntry{{Regexp: "a", FindFunc: "_bad"}}
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "find_func") {
		t.Errorf("bad func name: err = %v", err)
	}
	// An import_module that cannot be kebab-cased, with no wit_package to save it.
	cfg = findCfg("9x")
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "wit_package") {
		t.Errorf("bad package name: err = %v", err)
	}
	// A world name that is not a WIT identifier.
	cfg = findCfg("secrets")
	cfg.WitWorld = "Bad World"
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "wit_world") {
		t.Errorf("bad world name: err = %v", err)
	}
}

func TestCmdCompileRejectsUncompilablePattern(t *testing.T) {
	cfg := findCfg("secrets")
	// A rune above U+00FF under byte_mode: no byte holds it. (Without
	// byte_mode it would compile, in Unicode mode.)
	cfg.Patterns = []config.PatternEntry{{Regexp: "\u4e2d", FindFunc: "f", ByteMode: true}}
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "compile") {
		t.Errorf("err = %v, want a compile failure", err)
	}
	// Under --verbose, what was decided before the error is reported.
	var b bytes.Buffer
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), &b); err == nil || !strings.Contains(b.String(), "\u4e2d") {
		t.Errorf("err = %v, report %q", err, b.String())
	}
}

// The end-to-end path: a component on disk, its sibling .wit, and both of them
// acceptable to wasm-tools.
func TestCmdCompileWritesComponentAndWit(t *testing.T) {
	tool := needWasmTools(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "nested", "secrets.wasm")
	cfg := findCfg("secrets")

	var report strings.Builder
	if err := CmdCompile(cfg, out, &report); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("component not written: %v", err)
	}
	witPath := WitPathFor(out)
	witBytes, err := os.ReadFile(witPath)
	if err != nil {
		t.Fatalf("sibling .wit not written: %v", err)
	}
	if !strings.Contains(string(witBytes), "package regexped:secrets;") {
		t.Errorf("unexpected WIT:\n%s", witBytes)
	}
	if out, err := exec.Command(tool, "validate", out).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools rejected the component: %v\n%s", err, out)
	}
	// The component's own view of its interface must name every export.
	printed, err := exec.Command(tool, "component", "wit", out).CombinedOutput()
	if err != nil {
		t.Fatalf("component wit: %v\n%s", err, printed)
	}
	for _, want := range []string{"token-find", "lower-match", "opt-groups"} {
		if !strings.Contains(string(printed), want) {
			t.Errorf("component interface is missing %q:\n%s", want, printed)
		}
	}
}

// `-` streams the component and writes no sibling: there is no path to put one
// beside.
func TestCmdCompileToStdout(t *testing.T) {
	needWasmTools(t)
	cfg := findCfg("secrets")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1<<20)
		n, _ := r.Read(buf)
		done <- buf[:n]
	}()
	err = CmdCompile(cfg, "-", nil)
	w.Close()
	os.Stdout = saved
	if err != nil {
		t.Fatal(err)
	}
	got := <-done
	if len(got) < 8 || string(got[:4]) != "\x00asm" {
		t.Fatalf("stdout did not receive a WASM binary (%d bytes)", len(got))
	}
	// A component's preamble differs from a core module's in the version word.
	if got[4] != 0x0d {
		t.Errorf("expected a COMPONENT preamble, got version byte %#x", got[4])
	}
}

// os.MkdirTemp honours TMPDIR, so pointing it at a path that does not exist is
// the one way to reach the temp-dir failure.
func TestWrapTempDirFailure(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "no", "such", "dir"))
	cfg := findCfg("secrets")
	sh, lerr := exec.LookPath("sh")
	if lerr != nil {
		t.Skip("sh not on PATH")
	}
	cfg.WasmToolsPath = sh // a tool that exists, so the failure is the temp dir
	err := Wrap(cfg, []byte{0}, "x", filepath.Join(t.TempDir(), "o.wasm"))
	if err == nil || !strings.Contains(err.Error(), "temp dir") {
		t.Errorf("err = %v, want the temp-dir failure", err)
	}
}

// A parent that is a regular FILE cannot be created as a directory.
func TestWrapOutputDirFailure(t *testing.T) {
	needWasmTools(t)
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	core, witText := realCore(t, findCfg("secrets"))
	err := Wrap(findCfg("secrets"), core, witText, filepath.Join(blocker, "o.wasm"))
	if err == nil || !strings.Contains(err.Error(), "mkdir") {
		t.Errorf("err = %v, want the mkdir failure", err)
	}
}

// `embed` only attaches a custom section, so it accepts a core module with no
// canonical exports; `new` is the step that then has nothing to lift. This
// covers the second tool failure, which the embed-failure test cannot reach.
func TestWrapPropagatesComponentNewFailure(t *testing.T) {
	needWasmTools(t)
	cfg := findCfg("secrets")
	// A module-format build: valid WASM, but without a single canonical export.
	plain := plainCore(t, cfg)
	witText, _, _, err := artifacts(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{filepath.Join(t.TempDir(), "o.wasm"), "-"} {
		err := Wrap(cfg, plain, witText, out)
		if err == nil || !strings.Contains(err.Error(), "wasm-tools component new") {
			t.Errorf("out=%q: err = %v, want the `new` step named", out, err)
		}
	}
}

// The sibling .wit cannot land when something already occupies its path as a
// directory. Both artifacts are staged and the .wit is renamed FIRST, so a .wit
// that cannot land stops the build before a fresh .wasm appears beside a stale
// or missing interface file — the half-updated output `--diag-json` is already
// refused for.
func TestCmdCompileWitWriteFailure(t *testing.T) {
	needWasmTools(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "secrets.wasm")
	if err := os.MkdirAll(WitPathFor(out), 0o755); err != nil {
		t.Fatal(err)
	}
	err := CmdCompile(findCfg("secrets"), out, nil)
	if err == nil || !strings.Contains(err.Error(), "write") {
		t.Errorf("err = %v, want the .wit write failure", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a fresh .wasm was left beside a .wit that could not be written")
	}
}

// The sibling .wit's directory cannot be created when a regular file sits where
// one of its parents should be. That too stops the build before anything is
// wrapped, so no .wasm is left behind.
func TestCmdCompileWitDirFailure(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(blocker, "sub", "secrets.wasm")
	err := CmdCompile(findCfg("secrets"), out, nil)
	if err == nil || !strings.Contains(err.Error(), "mkdir "+filepath.Dir(WitPathFor(out))) {
		t.Errorf("err = %v, want the failure to create the .wit's directory", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a .wasm was written although the .wit's directory could not be created")
	}
}

// A failed wrap must leave BOTH artifacts exactly as they were, and no staging
// debris behind. The .wit used to be written before wrapping, so a missing
// `wasm-tools` — the everyday failure — replaced the interface beside a
// component that was never rebuilt, and a consumer then compiled against a
// contract that binary does not implement.
func TestCmdCompileKeepsBothArtifactsWhenWrapFails(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "secrets.wasm")
	staleCore := []byte("the component from the last successful build")
	staleWit := []byte("package regexped:stale;\n")
	if err := os.WriteFile(out, staleCore, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WitPathFor(out), staleWit, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := findCfg("secrets")
	cfg.WasmToolsPath = filepath.Join(t.TempDir(), "absent")
	if err := CmdCompile(cfg, out, nil); err == nil {
		t.Fatal("want the missing-tool failure")
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, staleCore) {
		t.Errorf("the component was replaced although wrapping failed: %q, %v", got, err)
	}
	if got, err := os.ReadFile(WitPathFor(out)); err != nil || !bytes.Equal(got, staleWit) {
		t.Errorf("the .wit was replaced although wrapping failed: %q, %v", got, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 {
		names := make([]string, len(ents))
		for i, e := range ents {
			names[i] = e.Name()
		}
		t.Errorf("staging debris left behind: %v", names)
	}
}

// The component's rename is the one commit that can still fail after both
// artifacts are safely written — a directory sitting where the .wasm belongs.
// `wasm-tools` could not have written that path either, so the build fails the
// way it always did; what must not happen is a silent success, or a `stat` of a
// component that was never installed.
func TestCmdCompileReportsAFailedComponentRename(t *testing.T) {
	needWasmTools(t)
	out := filepath.Join(t.TempDir(), "secrets.wasm")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	err := CmdCompile(findCfg("secrets"), out, nil)
	if err == nil || !strings.Contains(err.Error(), "write "+out) {
		t.Errorf("err = %v, want the failure to install the component", err)
	}
}

// Wrap's failure must propagate out of CmdCompile rather than being swallowed.
func TestCmdCompileSurfacesWrapFailure(t *testing.T) {
	cfg := findCfg("secrets")
	cfg.WasmToolsPath = filepath.Join(t.TempDir(), "absent")
	if err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil); err == nil ||
		!strings.Contains(err.Error(), "no such file or directory") {
		t.Errorf("err = %v, want the missing-tool failure", err)
	}
}

// A wasm-tools that fails on a wasi 0.3.0 streaming config's WIT — an old one
// panics on stream<u8> and exits 101 — gets the hint naming the version
// needed; a 0.2 config, or one that does not stream, does not.
func TestWrapFailureHintsStreamTypes(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "wasm-tools")
	script := "#!/bin/sh\necho \"not yet implemented: encoding for stream type\" >&2\nexit 101\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	const hint = "wasi: 0.3.0 needs a wasm-tools that encodes stream types (1.258.0 and later are tested"
	streaming := coreSetCfg()
	streaming.Sets[0].Streaming = config.StreamingConfig{On: true}
	for _, c := range []struct {
		name string
		cfg  config.BuildConfig
		wasi config.WasiVersion
		want bool
	}{
		{"0.3.0 streaming", streaming, config.WasiP3, true},
		{"0.2 streaming", streaming, "", false},
		{"0.3.0 without a stream", coreSetCfg(), config.WasiP3, false},
	} {
		cfg := c.cfg
		cfg.Wasi = c.wasi
		cfg.WasmToolsPath = fake
		err := Wrap(cfg, []byte("\x00asm"), "package regexped:t;\n", filepath.Join(t.TempDir(), "o.wasm"))
		if err == nil || !strings.Contains(err.Error(), "component embed") {
			t.Fatalf("%s: err = %v, want the embed failure", c.name, err)
		}
		if got := strings.Contains(err.Error(), hint); got != c.want {
			t.Errorf("%s: hint in %q is %v, want %v", c.name, err, got, c.want)
		}
	}
}

// The five I/O failures that act on a file in a directory the function itself
// just created. They are unreachable without the seams in component.go, and a
// handler that is never executed is a handler nobody has checked.
func TestUnreachableIOFailuresAreHandled(t *testing.T) {
	needWasmTools(t)
	cfg := findCfg("secrets")
	core, witText := realCore(t, cfg)

	saveWrite, saveRead, saveStat := writeFile, readFile, statFile
	t.Cleanup(func() { writeFile, readFile, statFile = saveWrite, saveRead, saveStat })

	boom := os.ErrPermission

	t.Run("core module write", func(t *testing.T) {
		writeFile = func(string, []byte, os.FileMode) error { return boom }
		defer func() { writeFile = saveWrite }()
		err := Wrap(cfg, core, witText, filepath.Join(t.TempDir(), "o.wasm"))
		if err == nil || !strings.Contains(err.Error(), "write core module") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("WIT write", func(t *testing.T) {
		n := 0
		writeFile = func(p string, b []byte, m os.FileMode) error {
			n++
			if n == 1 { // let the core module through, fail the WIT
				return saveWrite(p, b, m)
			}
			return boom
		}
		defer func() { writeFile = saveWrite }()
		err := Wrap(cfg, core, witText, filepath.Join(t.TempDir(), "o.wasm"))
		if err == nil || !strings.Contains(err.Error(), "write WIT") {
			t.Errorf("err = %v", err)
		}
	})

	// CmdCompile's own first write: the STAGED .wit, before anything is
	// wrapped. Reachable only through the seam now that the staged path is a
	// name nothing else can occupy — the destination being blocked shows up at
	// the rename instead (TestCmdCompileWitWriteFailure).
	t.Run("staged WIT write", func(t *testing.T) {
		writeFile = func(string, []byte, os.FileMode) error { return boom }
		defer func() { writeFile = saveWrite }()
		out := filepath.Join(t.TempDir(), "o.wasm")
		err := CmdCompile(cfg, out, nil)
		if err == nil || !strings.Contains(err.Error(), "write "+WitPathFor(out)) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("component read back for stdout", func(t *testing.T) {
		readFile = func(string) ([]byte, error) { return nil, boom }
		defer func() { readFile = saveRead }()
		err := Wrap(cfg, core, witText, "-")
		if err == nil || !strings.Contains(err.Error(), "read component") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("stat of the finished component", func(t *testing.T) {
		statFile = func(string) (os.FileInfo, error) { return nil, boom }
		defer func() { statFile = saveStat }()
		err := CmdCompile(cfg, filepath.Join(t.TempDir(), "o.wasm"), nil)
		if err == nil || !strings.Contains(err.Error(), "stat output") {
			t.Errorf("err = %v", err)
		}
	})
}

// A VERSIONED component must actually wrap, not merely produce plausible-looking
// export names. `wit_version` shipped broken because the only test was a string
// assertion that agreed with the bug: the version was emitted as
// `regexped:pkg@2.3.0/matcher` when wasm-tools wants
// `regexped:pkg/matcher@2.3.0`, and `component new` failed with "failed to find
// export of interface". Nothing caught it until a versioned component was built.
// So this test builds one.
func TestCmdCompileVersionedComponent(t *testing.T) {
	tool := needWasmTools(t)
	cfg := findCfg("secrets")
	cfg.WitVersion = "2.3.0"
	out := filepath.Join(t.TempDir(), "secrets.wasm")
	if err := CmdCompile(cfg, out, nil); err != nil {
		t.Fatalf("a versioned component must build: %v", err)
	}
	if out, err := exec.Command(tool, "validate", out).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools rejected the versioned component: %v\n%s", err, out)
	}
	printed, err := exec.Command(tool, "component", "wit", out).CombinedOutput()
	if err != nil {
		t.Fatalf("component wit: %v\n%s", err, printed)
	}
	// The version belongs on the exported interface AND on the package.
	for _, want := range []string{
		"export regexped:secrets/matcher@2.3.0;",
		"package regexped:secrets@2.3.0",
	} {
		if !strings.Contains(string(printed), want) {
			t.Errorf("missing %q in:\n%s", want, printed)
		}
	}
	// And the sibling .wit must be the versioned one.
	witBytes, err := os.ReadFile(WitPathFor(out))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(witBytes), "package regexped:secrets@2.3.0;") {
		t.Errorf("sibling .wit is not versioned:\n%s", witBytes)
	}
}

// TestCmdCompileWritesSetComponent runs `wasm-tools component new` on a
// SET-bearing core — the `[resource-new]` import, the `[dtor]` binding and the
// `sets` interface — in the ordinary suite, rather than only in a manual run.
func TestCmdCompileWritesSetComponent(t *testing.T) {
	tool := needWasmTools(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "runs.wasm")
	cfg := config.BuildConfig{
		WasmFormat: "component", ImportModule: "runs", WitPackage: "runs",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "digits", Regexp: `[0-9]+`},
		},
		Sets: []config.SetConfig{{
			Name: "runs", Patterns: config.PatternSelector{All: true},
			MatchAny: "runs_match_any", MatchAll: "runs_match_all",
			ScanAny: "runs_scan_any", ScanAll: "runs_scan_all",
			Find: "scan_runs", Overlapping: true,
		}},
	}
	if err := CmdCompile(cfg, out, nil); err != nil {
		t.Fatal(err)
	}
	if o, err := exec.Command(tool, "validate", out).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools rejected the set component: %v\n%s", err, o)
	}
	printed, err := exec.Command(tool, "component", "wit", out).CombinedOutput()
	if err != nil {
		t.Fatalf("component wit: %v\n%s", err, printed)
	}
	for _, want := range []string{"interface sets", "resource scan-runs", "runs-scan-all"} {
		if !strings.Contains(string(printed), want) {
			t.Errorf("the set component's interface is missing %q:\n%s", want, printed)
		}
	}
}

// TestCmdCompileVerboseReportsSets pins what `regexped compile --verbose`
// prints for a set-bearing COMPONENT.
//
// The set diagnostics reach the Reporter from the compile that produced them,
// and the component path used to drop them on the floor: `CompileFileComponent`
// discarded the `[]SetDiag` its own callee returned, so --verbose listed the
// patterns and then stopped, while the module path printed every set's
// frontend, capabilities and buckets. Asserting the SET section specifically,
// because the pattern rows were never the part that went missing.
func TestCmdCompileVerboseReportsSets(t *testing.T) {
	needWasmTools(t)
	dir := t.TempDir()
	var report bytes.Buffer
	cfg := config.BuildConfig{
		WasmFormat: "component", ImportModule: "runs", WitPackage: "runs",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "digits", Regexp: `[0-9]+`},
		},
		Sets: []config.SetConfig{{
			Name: "runs", Patterns: config.PatternSelector{All: true},
			ScanAny: "runs_scan_any", Find: "scan_runs",
		}},
	}
	if err := CmdCompile(cfg, filepath.Join(dir, "runs.wasm"), &report); err != nil {
		t.Fatal(err)
	}
	got := report.String()
	for _, want := range []string{`Set "runs"`, "frontend:", "capabilities:", "buckets:"} {
		if !strings.Contains(got, want) {
			t.Errorf("--verbose output is missing %q:\n%s", want, got)
		}
	}
	// A report that cannot be written fails the command before anything is
	// written beside it.
	err := CmdCompileReport(cfg, filepath.Join(dir, "other.wasm"), failingWriter{}, compile.VerboseBrief, compile.VerbosePlain)
	if err == nil || !strings.Contains(err.Error(), "write the report") {
		t.Errorf("err = %v, want the write failure", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "other.wasm")); err == nil {
		t.Error("a component was written although its report failed")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// Core is the seam between the WIT derivation and the compiler, and it is the one
// place a set-bearing config takes the second assembler. These tests cover both
// arms and the refusals, because a caller that rebuilt the join would be free to
// hand compile/ a name generate/ never derived — which is what this arrangement
// exists to prevent.

func coreSetCfg() config.BuildConfig {
	return config.BuildConfig{
		WasmFormat:   "component",
		ImportModule: "t",
		WitPackage:   "t",
		WasmFile:     "t.wasm",
		Patterns: []config.PatternEntry{
			{Regexp: `ghp_[A-Za-z0-9]{4}`},
			{Regexp: `AKIA[A-Z0-9]{6}`},
		},
		Sets: []config.SetConfig{{
			Name:     "s",
			Patterns: config.PatternSelector{All: true},
			ScanAny:  "any_hit",
			ScanAll:  "all_hits",
			Find:     "scan_it",
		}},
	}
}

// A streaming set builds as a component: its capabilities are stream
// resources (compile/component_stream.go), in the WIT and in the core.
func TestCoreBuildsStreamingSet(t *testing.T) {
	cfg := coreSetCfg()
	cfg.Sets[0].Streaming = config.StreamingConfig{On: true}
	core, witText, err := Core(cfg, nil)
	if err != nil {
		t.Fatalf("Core(streaming set): %v", err)
	}
	if len(core) == 0 || !strings.Contains(witText, "constructor();") || !strings.Contains(witText, "stream-finished") {
		t.Fatalf("the WIT has no stream resource:\n%s", witText)
	}
}

// wasi: 0.3.0 changes the stream resources alone: their constructors take a
// stream<u8> and their pushes a length, the core imports each one's read,
// cancel-read and drop-readable builtins, and every other line of the WIT is
// 0.2's. The component validates and prints with the stream types.
// A config built in code with a `wasi:` value regexped does not build for is
// refused by CmdCompileReport and Core before anything else, no tool needed.
func TestUnknownWasiRefusedFirst(t *testing.T) {
	cfg := coreSetCfg()
	cfg.Wasi = "0.3"
	const want = `wasi: "0.3" is not a WASI version`
	if _, _, err := Core(cfg, nil); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("Core: %v, want %q", err, want)
	}
	out := filepath.Join(t.TempDir(), "new", "o.wasm")
	if err := CmdCompileReport(cfg, out, nil, compile.VerboseBrief, compile.VerbosePlain); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("CmdCompileReport: %v, want %q", err, want)
	}
	if _, err := os.Stat(filepath.Dir(out)); !os.IsNotExist(err) {
		t.Errorf("CmdCompileReport made %s before refusing: %v", filepath.Dir(out), err)
	}
}

func TestCmdCompileWasiP3(t *testing.T) {
	tool := needWasmToolsP3(t)
	cfg := coreSetCfg()
	cfg.Sets[0].Streaming = config.StreamingConfig{On: true}
	limit, err := config.ParseMemorySize("64KB")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Patterns = append(cfg.Patterns,
		config.PatternEntry{Regexp: `foo[0-9]+`, FindFunc: "foo_find", MatchFunc: "foo_match", Streaming: config.StreamingConfig{On: true, MaxInputBuffer: limit}},
		config.PatternEntry{Regexp: `(\w+)=(\d+)`, GroupsFunc: "kv", Streaming: config.StreamingConfig{On: true, MaxInputBuffer: limit}},
		config.PatternEntry{Regexp: `bar`, FindFunc: "bar_find"})
	rep2, rep3 := &compile.Reporter{}, &compile.Reporter{}
	_, wit2, err := Core(cfg, rep2)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Wasi = config.WasiP3
	core, wit3, err := Core(cfg, rep3)
	if err != nil {
		t.Fatal(err)
	}
	// --verbose says how a 0.3.0 stream's input arrives, on every stream's line.
	for i, r := range []*compile.Reporter{rep2, rep3} {
		var b bytes.Buffer
		if err := r.Write(&b, compile.VerboseFull, compile.VerbosePlain); err != nil {
			t.Fatal(err)
		}
		lines := len(regexp.MustCompile(`(?m)^\s*stream: `).FindAllStringIndex(b.String(), -1))
		if n := strings.Count(b.String(), "(input: stream<u8>)"); lines != 6 || n != i*lines {
			t.Errorf("wasi %d: %d of %d stream lines say the input is a stream<u8>, want %d of 6:\n%s", 2+i, n, lines, i*6, b.String())
		}
	}
	streams := []string{"foo-find", "foo-match", "kv", "any-hit", "all-hits", "scan-it"}
	for _, r := range streams {
		for _, imp := range []string{"[async-lower][stream-read-0][constructor]", "[stream-cancel-read-0][constructor]", "[stream-drop-readable-0][constructor]"} {
			if !strings.Contains(string(core), imp+r) {
				t.Errorf("the 0.3.0 core does not import %s%s", imp, r)
			}
		}
	}
	if strings.Contains(string(core), "-0][constructor]bar-find") {
		t.Error("the 0.3.0 core imports a stream builtin for a find that does not stream")
	}
	// Line by line, doc lines aside: 0.2's constructor and push lines become
	// 0.3.0's (push a plain func still: it never waits), the error enum gains
	// input-closed; nothing else differs.
	code := func(wit string) []string {
		var out []string
		for _, l := range strings.Split(wit, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "///") {
				out = append(out, l)
			}
		}
		return out
	}
	l2, rest3 := code(wit2), code(wit3)
	if len(rest3) != len(l2) {
		t.Fatalf("0.3.0's WIT has %d lines past its doc lines, 0.2's %d:\n%s", len(rest3), len(l2), wit3)
	}
	for _, want := range []string{"input-closed —", "keep a chunk under 64 MiB", "/// data: the input.", "a stream the host writes"} {
		if !strings.Contains(wit3, want) {
			t.Errorf("0.3.0's WIT does not say %q", want)
		}
	}
	ctors, pushes, enums := 0, 0, 0
	for i := range l2 {
		switch {
		case l2[i] == rest3[i]:
		case strings.HasPrefix(strings.TrimSpace(l2[i]), "enum error-code {") &&
			rest3[i] == strings.Replace(l2[i], " }", ", input-closed }", 1):
			enums++
		case strings.TrimSpace(l2[i]) == "constructor();" && strings.TrimSpace(rest3[i]) == "constructor(data: stream<u8>);":
			ctors++
		case strings.HasPrefix(strings.TrimSpace(l2[i]), "push: func(chunk: list<u8>)") &&
			strings.TrimSpace(rest3[i]) == strings.Replace(strings.TrimSpace(l2[i]), "chunk: list<u8>", "len: u32", 1):
			pushes++
		default:
			t.Errorf("line %d: 0.2 %q, 0.3.0 %q", i+1, l2[i], rest3[i])
		}
	}
	if ctors != len(streams) || pushes != len(streams) || enums != 2 {
		t.Errorf("%d constructors, %d pushes and %d error enums changed, want %d, %d and 2 (matcher, sets)",
			ctors, pushes, enums, len(streams), len(streams))
	}
	out := filepath.Join(t.TempDir(), "p3.wasm")
	if err := CmdCompile(cfg, out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if o, err := exec.Command(tool, "validate", "--features", "all", out).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools rejected the 0.3.0 component: %v\n%s", err, o)
	}
	printed, err := exec.Command(tool, "component", "wit", out).CombinedOutput()
	if err != nil {
		t.Fatalf("component wit: %v\n%s", err, printed)
	}
	if n := strings.Count(string(printed), "constructor(data: stream<u8>);"); n != len(streams) {
		t.Errorf("the component's interface has %d stream constructors, want %d:\n%s", n, len(streams), printed)
	}
	if n := strings.Count(string(printed), "push: func(len: u32)"); n != len(streams) {
		t.Errorf("the component's interface has %d pushes of a length, want %d:\n%s", n, len(streams), printed)
	}
	if strings.Contains(string(printed), "async func") {
		t.Errorf("the component's interface has an async func:\n%s", printed)
	}
}

// A set-bearing config must reach the SET assembler and come out with the set's
// canonical exports in it — the arm the single-pattern fixture cannot exercise.
func TestCoreBuildsSetComponent(t *testing.T) {
	core, witText, err := Core(coreSetCfg(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(witText, "interface sets {") {
		t.Error("the WIT does not carry the sets interface")
	}
	for _, want := range []string{
		"regexped:t/sets#any-hit",
		"regexped:t/sets#[constructor]scan-it",
		"[resource-new]scan-it",
	} {
		if !strings.Contains(string(core), want) {
			t.Errorf("core module is missing %q", want)
		}
	}
	if tool := lookTool(t); tool != "" {
		if out, err := runCapture(tool, "validate", writeTemp(t, core)); err != nil {
			t.Fatalf("wasm-tools rejected the set core module: %v\n%s", err, out)
		}
	}
}

// A config with sets AND single-pattern funcs exports both interfaces, and the
// two must not interfere: the set functions sit past every pattern function, and
// the resource's import offsets them all.
func TestCoreBuildsMixedComponent(t *testing.T) {
	cfg := coreSetCfg()
	cfg.Patterns[0].MatchFunc = "token_match"
	core, witText, err := Core(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"interface matcher {", "interface sets {", "export matcher;", "export sets;"} {
		if !strings.Contains(witText, want) {
			t.Errorf("the WIT is missing %q", want)
		}
	}
	for _, want := range []string{"regexped:t/matcher#token-match", "regexped:t/sets#any-hit"} {
		if !strings.Contains(string(core), want) {
			t.Errorf("core module is missing %q", want)
		}
	}
	if tool := lookTool(t); tool != "" {
		if out, err := runCapture(tool, "validate", writeTemp(t, core)); err != nil {
			t.Fatalf("wasm-tools rejected the mixed core module: %v\n%s", err, out)
		}
	}
}

// Core refuses a MODULE config rather than quietly building a component from it:
// the caller has dispatched wrongly, and every export name below would carry a
// package the config never asked for.
func TestCoreRefusesModuleConfig(t *testing.T) {
	cfg := coreSetCfg()
	cfg.WasmFormat = ""
	_, _, err := Core(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "wasm_format") {
		t.Fatalf("err = %v, want a refusal naming wasm_format", err)
	}
}

// A config with no exports at all — no `_func` anywhere and no set capability —
// has nothing to build an interface from, and the message says what to add.
func TestCoreRefusesConfigWithNoExports(t *testing.T) {
	cfg := coreSetCfg()
	cfg.Sets = nil
	_, _, err := Core(cfg, nil)
	if err == nil {
		t.Fatal("a config with no exports produced a component")
	}
	for _, want := range []string{"match_func", "sets:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// A name the WIT cannot represent must fail HERE, by the key the user edits,
// rather than as a wasm-tools complaint about the interface.
func TestCoreSurfacesNamingErrors(t *testing.T) {
	cfg := coreSetCfg()
	cfg.Sets[0].ScanAny = "_bad"
	if _, _, err := Core(cfg, nil); err == nil {
		t.Error("an unrepresentable set capability name was accepted")
	}

	cfg = coreSetCfg()
	cfg.WitPackage = "_bad"
	if _, _, err := Core(cfg, nil); err == nil {
		t.Error("an unrepresentable WIT package name was accepted")
	}
}

// A pattern the compiler cannot build must surface as a compile error, not as an
// empty component. The set path and the single-pattern path have separate error
// returns, so both are exercised.
func TestCoreSurfacesCompileErrors(t *testing.T) {
	// A rune above 0xFF has no byte to be, so under byte_mode this is refused
	// inside the compiler rather than at config load, on the pattern path and
	// on the set path; without byte_mode the set resolves to Unicode mode and
	// compiles.
	const unsupported = `a€b`

	cfg := coreSetCfg()
	cfg.Patterns = []config.PatternEntry{{Regexp: unsupported, MatchFunc: "m", ByteMode: true}}
	cfg.Sets = nil
	if _, _, err := Core(cfg, nil); err == nil {
		t.Error("an unsupported rune compiled")
	}

	cfg = coreSetCfg()
	cfg.Patterns = []config.PatternEntry{{Regexp: unsupported, ByteMode: true}}
	if _, _, err := Core(cfg, nil); err == nil {
		t.Error("an unsupported rune compiled through the set path")
	}
	cfg.Patterns = []config.PatternEntry{{Regexp: unsupported}}
	if _, _, err := Core(cfg, nil); err != nil {
		t.Errorf("a Unicode-mode set did not compile: %v", err)
	}
}

// toCompileSetNames is the seam between two deliberately separate structs — the
// packages cannot import each other — so it is the one place their shapes have
// to agree. A field dropped here would silently un-name an export.
func TestToCompileSetNames(t *testing.T) {
	if got := toCompileSetNames(nil); got != nil {
		t.Errorf("toCompileSetNames(nil) = %v, want nil", got)
	}
	in := map[string]generate.SetExportNames{"s": {
		Caps:           map[string]string{"any_hit": "regexped:t/sets#any-hit"},
		Constructor:    "regexped:t/sets#[constructor]scan-it",
		Next:           "regexped:t/sets#[method]scan-it.next",
		Dtor:           "regexped:t/sets#[dtor]scan-it",
		ResourceImport: "[export]regexped:t/sets",
		ResourceNew:    "[resource-new]scan-it",
	}}
	got := toCompileSetNames(in)
	n, ok := got["s"]
	if !ok {
		t.Fatal("the set is missing from the converted table")
	}
	for _, c := range []struct{ got, want string }{
		{n.Caps["any_hit"], in["s"].Caps["any_hit"]},
		{n.Constructor, in["s"].Constructor},
		{n.Next, in["s"].Next},
		{n.Dtor, in["s"].Dtor},
		{n.ResourceImport, in["s"].ResourceImport},
		{n.ResourceNew, in["s"].ResourceNew},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

// lookTool returns the wasm-tools path, or "" when it is not installed. Pinning
// bytes nothing can load would be worse than not checking, so the checks above
// validate when they can and say nothing when they cannot.
func lookTool(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("wasm-tools")
	if err != nil {
		t.Log("wasm-tools not in PATH; skipping validation")
		return ""
	}
	return tool
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "m.wasm")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCapture(tool string, args ...string) ([]byte, error) {
	return exec.Command(tool, args...).CombinedOutput()
}

var exportLine = regexp.MustCompile(`\(export "([^"]*)" \(func (\d+)\)\)`)

// exportMap reads `wasm-tools print` and returns export name -> function index.
func exportMap(t *testing.T, tool string, wasm []byte) map[string]string {
	t.Helper()
	out, err := runCapture(tool, "print", writeTemp(t, wasm))
	if err != nil {
		t.Fatalf("wasm-tools print: %v\n%s", err, out)
	}
	m := map[string]string{}
	for _, match := range exportLine.FindAllStringSubmatch(string(out), -1) {
		m[match[1]] = match[2]
	}
	return m
}

// artifacts is generate.ComponentArtifacts, wrapped for tests.
func artifacts(t *testing.T, cfg config.BuildConfig) (string, map[string]string, string, error) {
	t.Helper()
	text, names, _, _, prefix, err := generate.ComponentArtifactsWithSets(cfg)
	return text, names, prefix, err
}

// realCore builds a core module WITH the component adapters.
func realCore(t *testing.T, cfg config.BuildConfig) ([]byte, string) {
	t.Helper()
	witText, names, resources, _, prefix, err := generate.ComponentArtifactsWithSets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The RESOURCES matter as much as the plain names: find and groups are
	// resources, so a core built without them exports no constructor and
	// `component new` refuses the WIT beside it.
	core, _, err := compile.Compile(cfg.Patterns, 0, true, compile.CompileOptions{
		Component:                 true,
		ComponentPackage:          prefix,
		ComponentExportNames:      names,
		ComponentPatternResources: toCompilePatternResources(resources),
	})
	if err != nil {
		t.Fatal(err)
	}
	return core, witText
}

// plainCore builds the same patterns WITHOUT adapters: valid WASM that
// `component new` has nothing to lift from.
func plainCore(t *testing.T, cfg config.BuildConfig) []byte {
	t.Helper()
	core, _, err := compile.Compile(cfg.Patterns, 0, true, compile.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return core
}
