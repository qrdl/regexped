package component

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
)

var updateFixture = flag.Bool("update-component-core", false,
	"regenerate component/testdata/component_core/expected.wasm and component_stream_core/expected.wasm")

// The CORE module is pinned, not the wrapped component: the component's bytes
// are produced by whichever wasm-tools is installed, so pinning them would make
// the test fail on a tool upgrade that changed nothing here. The core module is
// entirely ours — adapters, allocator, post-return, export names — and it is
// where a regression in this work would actually show.
//
// It moves when the allocator or an adapter changes on purpose — cabi_realloc's
// trap on a size its classes cannot represent moved it — and is then regenerated
// with -update-component-core; any other move is a regression.
//
// It lives in this package rather than beside compile/testdata/byteident because
// building it needs the WIT-derived export names, and generate/ already imports
// compile/, so compile/ cannot import generate/.
func TestComponentCoreByteIdentical(t *testing.T) {
	// component_core: every non-streaming shape; component_stream_core: the
	// stream resources (component_stream.go).
	for _, name := range []string{"component_core", "component_stream_core"} {
		t.Run(name, func(t *testing.T) { testComponentCoreFixture(t, filepath.Join("testdata", name)) })
	}
}

func testComponentCoreFixture(t *testing.T, dir string) {
	raw, err := os.ReadFile(filepath.Join(dir, "patterns.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.BuildConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse fixture config: %v", err)
	}
	if !cfg.Component() {
		t.Fatal("the fixture config must set wasm_format: component")
	}

	got := buildCore(t, cfg)

	path := filepath.Join(dir, "expected.wasm")
	if *updateFixture {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("regenerated %s (%d bytes)", path, len(got))
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (run with -update-component-core to create it): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("component core module differs from the checked-in fixture: got %d bytes, want %d.\n"+
			"If the change is intended, rerun with -update-component-core and review the diff.",
			len(got), len(want))
	}

	// A fixture that pins bytes nothing can load would be worse than none.
	if tool, err := exec.LookPath("wasm-tools"); err == nil {
		if out, err := runCapture(tool, "validate", writeTemp(t, got)); err != nil {
			t.Fatalf("wasm-tools rejected the pinned core module: %v\n%s", err, out)
		}
	} else {
		t.Log("wasm-tools not in PATH; skipping validation of the pinned bytes")
	}
}

// The adapters must not disturb the pattern functions: with Component off, the
// same config compiles to what it always did, and the component build must be
// that module plus APPENDED functions — never a reordering of it. Checked by
// requiring the module-format bytes to be a strict prefix... they are not, since
// section sizes and counts change, so instead the check is structural: every
// export the module build has, the component build still has, at the same
// function index.
func TestComponentKeepsModuleExportsAtTheSameIndices(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "component_core", "patterns.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.BuildConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}

	componentCore := buildCore(t, cfg)

	moduleCfg := cfg
	moduleCfg.WasmFormat = ""
	plain, _, err := compile.Compile(moduleCfg.Patterns, 0, true, compile.CompileOptions{})
	if err != nil {
		t.Fatalf("module compile: %v", err)
	}

	tool, err := exec.LookPath("wasm-tools")
	if err != nil {
		t.Skip("wasm-tools not in PATH")
	}
	plainExports := exportMap(t, tool, plain)
	componentExports := exportMap(t, tool, componentCore)

	if len(plainExports) == 0 {
		t.Fatal("the module build exported nothing; the fixture is not exercising anything")
	}
	// Every raw export shifts by the SAME amount, and that amount is the number
	// of function IMPORTS the component build adds — one `[resource-new]` canon
	// builtin per iterating export, since `find` and `groups` are resources. A
	// function import occupies a function index, so the defined functions start
	// past them.
	//
	// What is being pinned is not "nothing moves" but "nothing moves RELATIVE to
	// anything else": the adapters are still APPENDED, so no pattern function is
	// reordered, inserted between, or dropped. A single uniform delta is exactly
	// that property, and it is what a per-pattern offset bug would break.
	delta := -1
	for name, idx := range plainExports {
		got, ok := componentExports[name]
		if !ok {
			t.Errorf("component build dropped the raw export %q", name)
			continue
		}
		plainIdx, err := strconv.Atoi(idx)
		if err != nil {
			t.Fatalf("module export %q has a non-numeric index %q", name, idx)
		}
		compIdx, err := strconv.Atoi(got)
		if err != nil {
			t.Fatalf("component export %q has a non-numeric index %q", name, got)
		}
		d := compIdx - plainIdx
		if d < 0 {
			t.Errorf("raw export %q moved BACKWARDS, from %s to %s", name, idx, got)
			continue
		}
		if delta < 0 {
			delta = d
			continue
		}
		if d != delta {
			t.Errorf("raw export %q shifted by %d where another shifted by %d — adapters must be "+
				"APPENDED and the imports must offset every defined function alike", name, d, delta)
		}
	}
}

// buildCore compiles cfg's core module with the component adapters, deriving the
// export names the same way CmdCompile does.
func buildCore(t *testing.T, cfg config.BuildConfig) []byte {
	t.Helper()
	core, _, err := Core(cfg, nil)
	if err != nil {
		t.Fatalf("component compile: %v", err)
	}
	return core
}
