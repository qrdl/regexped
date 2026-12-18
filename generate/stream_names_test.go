package generate

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/qrdl/regexped/config"
)

// streamNamesConfig is a config whose stub declares everything a streaming
// stub can: both pattern streams, a groups iterator, a set with its five
// streams, and (max_memory, in a merged build) the memory count.
const streamNamesConfig = `import_module: rx
wasm_file: rx.wasm
%smax_memory: 64MiB
patterns:
  - regexp: 'a\w*z|a'
    name: p1
    match_func: pm
    find_func: pf
    streaming: {unbounded_buffer: 64KiB}
  - regexp: '(?<k>a)(b)?'
    groups_func: pg
sets:
  - name: s1
    find: sfind
    match_any: sma
    match_all: small
    scan_any: ssa
    scan_all: ssall
    patterns: all
    regexps: ['foo[0-9]+']
    streaming: {unbounded_buffer: 64KiB}
`

// declaredNames is every name the stub in src declares at the scope a user
// export is declared in, as far as a pattern over the text can tell.
func declaredNames(t *testing.T, stubType string, src map[string]string) []string {
	t.Helper()
	seen := map[string]bool{}
	add := func(re string, text string) {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(text, -1) {
			seen[m[1]] = true
		}
	}
	for name, text := range src {
		switch stubType {
		case "js", "ts":
			add(`(?m)^(?:export )?(?:async )?(?:function\*?|const|let|var|class|interface|type|enum) +([A-Za-z_$][\w$]*)`, text)
		case "as":
			add(`(?m)^(?:export )?(?:@\w+ )?(?:declare )?(?:function|const|let|var|class|type|enum) +([A-Za-z_]\w*)`, text)
		case "rust":
			// Items of the stub's module, one indent in, that share a
			// function's namespace: a struct with named fields, an enum
			// and a type alias do not (`fn PfStream` beside `struct
			// PfStream { … }` builds).
			add(`(?m)^    (?:pub(?:\([a-z]+\))? )?(?:unsafe )?(?:fn|const|static) +(?:mut +)?([A-Za-z_]\w*)`, text)
		case "c":
			add(`(?m)^#\s*define +([A-Za-z_]\w*)`, text)
			add(`\b((?:rx_|RX_|_ffi_|ffi_)\w+)\b`, text)
		case "go":
			f, err := parser.ParseFile(token.NewFileSet(), name, text, 0)
			if err != nil {
				t.Fatalf("the Go stub does not parse: %v", err)
			}
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil {
						seen[d.Name.Name] = true
					}
				case *ast.GenDecl:
					for _, sp := range d.Specs {
						switch sp := sp.(type) {
						case *ast.TypeSpec:
							seen[sp.Name.Name] = true
						case *ast.ValueSpec:
							for _, n := range sp.Names {
								seen[n.Name] = true
							}
						}
					}
				}
			}
		}
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// TestStreamStubNamesAreReserved: every name a streaming stub declares for
// itself is refused as an export name by the config validation. A name that
// is not gives a stub with two declarations of it: `find_func: _resize` in
// JS, `match_func: ErrStreamFinished` in Go, `find_func:
// RX_ERR_STREAM_FINISHED` in AssemblyScript all passed validation and then
// did not build (PR #45 review). The names are read from the generated text,
// so a helper added to a generator and to no list fails here.
func TestStreamStubNamesAreReserved(t *testing.T) {
	own := map[string]bool{"pm": true, "pf": true, "pg": true, "sfind": true, "sma": true, "small": true, "ssa": true, "ssall": true}
	// What a build defines or a user passes, not a declaration of the stub:
	// the C header only tests them.
	notDeclared := map[string]map[string]bool{
		"c": {"RX_SET_CACHE": true},
	}
	for _, w := range []struct{ kind, ext string }{
		{"rust", ".rs"}, {"go", ".go"}, {"js", ".js"}, {"ts", ".ts"}, {"c", ".h"}, {"as", ".ts"},
	} {
		t.Run(w.kind, func(t *testing.T) {
			dir := t.TempDir()
			output := "output: merged.wasm\n"
			if w.kind == "js" || w.kind == "ts" {
				output = ""
			}
			yml := fmt.Sprintf(streamNamesConfig, output) + "stub_type: " + w.kind + "\nstub_file: stubs" + w.ext + "\n"
			path := filepath.Join(dir, "regexped.yaml")
			if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "stubs"+w.ext)
			if err := generateStub(cfg, w.kind, out); err != nil {
				t.Fatal(err)
			}
			src := map[string]string{out: readIfPresent(t, out)}
			if w.kind == "c" {
				cfile := strings.TrimSuffix(out, ".h") + ".c"
				src[cfile] = readIfPresent(t, cfile)
			}
			names := declaredNames(t, w.kind, src)
			if len(names) < 10 {
				t.Fatalf("only %d declared names read from the stub: %v", len(names), names)
			}
			for _, n := range names {
				if own[n] || notDeclared[w.kind][n] {
					continue
				}
				try := cfg
				try.Patterns = append(append([]config.PatternEntry{}, cfg.Patterns...),
					config.PatternEntry{Name: "clash", Regexp: "q", MatchFunc: n})
				if err := config.ValidateConfig(&try); err == nil {
					t.Errorf("the %s stub declares %q, and match_func %q passes validation", w.kind, n, n)
				}
			}
		})
	}
}

// TestASStreamConstantsTakeTheNamespace: under `namespace:` an AssemblyScript
// stub's stream constants carry the prefix, as its three older error codes
// do. They did not: `acme_RX_ERR_OUT_OF_MEMORY` stood beside a bare
// RX_ERR_STREAM_FINISHED (PR #45 review). The prefixed stub must still build.
func TestASStreamConstantsTakeTheNamespace(t *testing.T) {
	dir := t.TempDir()
	yml := fmt.Sprintf(streamNamesConfig, "output: merged.wasm\n") +
		"stub_type: as\nstub_file: stubs.ts\nnamespace: acme\n"
	path := filepath.Join(dir, "regexped.yaml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "stubs.ts")
	if err := generateStub(cfg, "as", out); err != nil {
		t.Fatal(err)
	}
	src := readIfPresent(t, out)
	names := []string{
		"STEP_DONE", "STEP_MATCH", "STEP_NEED_INPUT", "PUSH_COMPLETE",
		"RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR", "RX_ERR_POSITION_OVERFLOW",
		"RX_ERR_UNBOUNDED_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD",
		"RX_ERR_OUT_OF_MEMORY",
	}
	for _, n := range names {
		if !strings.Contains(src, "export const acme_"+n+":") {
			t.Errorf("the stub does not declare acme_%s", n)
		}
		if regexp.MustCompile(`\b` + n + `\b`).MatchString(src) {
			t.Errorf("the stub still holds %s without the prefix", n)
		}
	}
	// A user's export keeps its name.
	if !strings.Contains(src, "export function pf(") {
		t.Errorf("the stream export pf is not declared under its own name")
	}

	asc, err := exec.LookPath("asc")
	if err != nil {
		t.Skip("asc not on PATH: the prefixed stub was not built")
	}
	main := `import { pf, acme_STEP_MATCH, acme_STEP_DONE, acme_STEP_NEED_INPUT, acme_PUSH_COMPLETE,
  acme_RX_ERR_STREAM_FINISHED, acme_RX_ERR_OUT_OF_MEMORY } from "./stubs";

export function drive(): i32 {
  const s = pf();
  if (s == null) return acme_RX_ERR_OUT_OF_MEMORY;
  let n = 0;
  while (true) {
    const k = s.step();
    if (k == acme_STEP_MATCH) { n++; continue; }
    if (k == acme_STEP_NEED_INPUT) { s.finish(); continue; }
    if (k != acme_STEP_DONE) n = k;
    break;
  }
  s.close();
  return n + acme_PUSH_COMPLETE - acme_RX_ERR_STREAM_FINISHED;
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.ts"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, dir, nil, asc, "main.ts", "--runtime", "stub", "--use", "abort=", "-O2", "-o", "main.wasm")
}

// TestCStreamGroupTypeTakesTheNamespace: a groups stream's result type and
// unset sentinel carry `namespace:`, as the rest of the stream preamble does.
// They did not, so two namespaced headers in one translation unit each
// declared `typedef struct {…} rx_stream_group_t` and the second was a
// conflicting type (PR #47 review). Both headers must build in one file.
func TestCStreamGroupTypeTakesTheNamespace(t *testing.T) {
	dir := t.TempDir()
	for _, ns := range []string{"a", "b"} {
		cfg := config.BuildConfig{ImportModule: "m" + ns, Namespace: ns, Output: "merged.wasm", StubFile: ns + ".h",
			Patterns: []config.PatternEntry{{Regexp: `(x)`, GroupsFunc: "g" + ns, Streaming: config.StreamingConfig{On: true}}}}
		path := filepath.Join(dir, ns+".h")
		if err := generateStub(cfg, "c", path); err != nil {
			t.Fatal(err)
		}
		src := readIfPresent(t, path) + readIfPresent(t, filepath.Join(dir, ns+".c"))
		for _, n := range []string{"rx_stream_group_t", "RX_GROUP_UNSET"} {
			if !strings.Contains(src, ns+"_"+n) {
				t.Errorf("namespace %s: the stub does not declare %s_%s", ns, ns, n)
			}
			if regexp.MustCompile(`(^|[^\w])` + n + `\b`).MatchString(src) {
				t.Errorf("namespace %s: the stub still holds %s without the prefix", ns, n)
			}
		}
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("cc not on PATH: the two headers were not compiled together")
	}
	if err := os.WriteFile(filepath.Join(dir, "both.c"), []byte("#include \"a.h\"\n#include \"b.h\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, dir, nil, "cc", "-fsyntax-only", "-Wall", "-Werror", "-Wno-attributes", "both.c")
}
