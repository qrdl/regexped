// Command skilltest builds and runs the code examples of the agent skill,
// skills/regexped/SKILL.md, with the regexped on PATH, and compares what they
// print. The examples are taken out of the file itself, so the text an agent
// reads is the text that was run.
//
// Checked: the config, the JavaScript, Rust and Go examples over it, and the
// JavaScript stream loop. Not checked: the Makefile, Dockerfile and GitHub
// workflow examples, and the prose.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// commandLimit bounds one external command, a cargo or go build included.
const commandLimit = 5 * time.Minute

// tools are the programs the examples need. A missing one is a failure, not a
// skip: a run that checked less must not look like one that passed.
var tools = []string{"regexped", "wasm-merge", "wasmtime", "node", "cargo", "go"}

func main() {
	skill := flag.String("skill", "../../skills/regexped/SKILL.md", "the skill file to check")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "skilltest: unexpected argument %q\n", flag.Arg(0))
		os.Exit(1)
	}
	if err := run(*skill); err != nil {
		fmt.Fprintln(os.Stderr, "skilltest:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	var missing []string
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("not on PATH: %s", strings.Join(missing, ", "))
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text := string(src)

	checks := []struct {
		name  string
		check func(skill, dir string) error
	}{
		{"JavaScript", checkJS},
		{"Rust", checkRust},
		{"Go", checkGo},
		{"stream", checkStream},
	}
	failed := 0
	for _, c := range checks {
		if err := inTempDir(func(dir string) error { return c.check(text, dir) }); err != nil {
			failed++
			fmt.Printf("FAIL  %s: %v\n", c.name, err)
			continue
		}
		fmt.Printf("ok    %s\n", c.name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d examples in %s failed", failed, len(checks), path)
	}
	return nil
}

func inTempDir(f func(dir string) error) error {
	dir, err := os.MkdirTemp("", "skilltest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	return f(dir)
}

// What the examples print. JavaScript and Rust also ask the set's scan_any;
// the Go example does not. Output is compared word by word: an example may
// put a name and its text on one line or on two.
const (
	wantWithScan = "valid ann@example.com 2026 has a secret aws_key AKIAABCDEFGHIJKLMNOP"
	wantNoScan   = "valid ann@example.com 2026 aws_key AKIAABCDEFGHIJKLMNOP"
)

func checkJS(skill, dir string) error {
	cfg, err := example(skill, "### The config", "yaml")
	if err != nil {
		return err
	}
	code, err := example(skill, "### JavaScript and TypeScript", "js")
	if err != nil {
		return err
	}
	if err := write(dir, map[string]string{"regexped.yaml": cfg, "main.mjs": code}); err != nil {
		return err
	}
	if err := matchers(dir); err != nil {
		return err
	}
	return prints(dir, wantWithScan, "node", "main.mjs")
}

func checkRust(skill, dir string) error {
	cfg, err := linkedConfig(skill, "src/patterns.rs")
	if err != nil {
		return err
	}
	code, err := example(skill, "### Rust", "rust")
	if err != nil {
		return err
	}
	err = write(dir, map[string]string{
		"regexped.yaml": cfg,
		"src/main.rs":   code,
		"Cargo.toml":    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
	})
	if err != nil {
		return err
	}
	if err := matchers(dir); err != nil {
		return err
	}
	// --target-dir: a CARGO_TARGET_DIR of the user's would move the output.
	if _, err := command(dir, nil, "cargo", "build", "--quiet", "--offline", "--release",
		"--target", "wasm32-wasip1", "--target-dir", "target"); err != nil {
		return err
	}
	return linked(dir, "target/wasm32-wasip1/release/app.wasm", wantWithScan)
}

func checkGo(skill, dir string) error {
	cfg, err := linkedConfig(skill, "patterns.go", "go_package: main")
	if err != nil {
		return err
	}
	code, err := example(skill, "### Go", "go")
	if err != nil {
		return err
	}
	err = write(dir, map[string]string{
		"regexped.yaml": cfg,
		"main.go":       code,
		"go.mod":        "module app\n\ngo 1.23\n",
	})
	if err != nil {
		return err
	}
	if err := matchers(dir); err != nil {
		return err
	}
	if _, err := command(dir, []string{"GOOS=wasip1", "GOARCH=wasm", "GOWORK=off"},
		"go", "build", "-o", "main.wasm", "."); err != nil {
		return err
	}
	return linked(dir, "main.wasm", wantNoScan)
}

var (
	// The stream example names its regexp in a comment on its first line, and
	// the text above it gives the setting to add.
	streamRegexp  = regexp.MustCompile(`// regexp ('[^\n]*')\n`)
	streamSetting = regexp.MustCompile("`(streaming: \\{[^`\n]*\\})`")
)

func checkStream(skill, dir string) error {
	loop, err := example(skill, "## Streams", "js")
	if err != nil {
		return err
	}
	re := streamRegexp.FindStringSubmatch(loop)
	if re == nil {
		return errors.New("the stream example names no regexp in a `// regexp '…'` comment")
	}
	text, err := section(skill, "## Streams")
	if err != nil {
		return err
	}
	setting := streamSetting.FindStringSubmatch(text)
	if setting == nil {
		return errors.New("the Streams section gives no `streaming: {…}` setting")
	}

	// A log longer than the input buffer, an error on every 1,000th line.
	var log, want strings.Builder
	for i := range 6000 {
		line := fmt.Sprintf("line %d INFO all is well", i)
		if i%1000 == 7 {
			line = fmt.Sprintf("line %d ERROR it broke", i)
			fmt.Fprintf(&want, "%d %d ", log.Len(), log.Len()+len(line))
		}
		log.WriteString(line + "\n")
	}
	err = write(dir, map[string]string{
		"regexped.yaml": "import_module: patterns\nwasm_file: patterns.wasm\nstub_file: patterns.js\n" +
			"patterns:\n  - regexp: " + re[1] + "\n    find_func: error_lines\n    " + setting[1] + "\n",
		"app.log": log.String(),
		"main.mjs": `import { readFile } from 'node:fs/promises';
import * as rx from './patterns.js';
await rx.init(await readFile('patterns.wasm'));
const log = await readFile('app.log');
const size = Number(process.argv[2]);
let at = 0;
async function readChunk() {
    if (at >= log.length) return null;
    const chunk = log.subarray(at, at + size);
    at += size;
    return chunk;
}
` + loop,
	})
	if err != nil {
		return err
	}
	if err := matchers(dir); err != nil {
		return err
	}
	// Small chunks, ordinary ones, and the whole log at once, more than one
	// push takes.
	for _, size := range []string{"100", "4096", "1000000"} {
		if err := prints(dir, want.String(), "node", "main.mjs", size); err != nil {
			return fmt.Errorf("chunks of %s bytes: %w", size, err)
		}
	}
	return nil
}

// linkedConfig is the skill's config for a language that is linked with the
// matchers: another stub_file, an output, and any extra lines.
func linkedConfig(skill, stub string, extra ...string) (string, error) {
	cfg, err := example(skill, "### The config", "yaml")
	if err != nil {
		return "", err
	}
	lines := strings.Split(cfg, "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "stub_file:") })
	if i < 0 {
		return "", errors.New("the config example has no stub_file:")
	}
	lines[i] = strings.Join(append([]string{"stub_file: " + stub, "output: app.wasm"}, extra...), "\n")
	return strings.Join(lines, "\n"), nil
}

// section is the text from a heading line to the next heading of the same
// level or higher, code blocks skipped: a `#` comment in one is no heading.
func section(skill, heading string) (string, error) {
	level := len(heading) - len(strings.TrimLeft(heading, "#"))
	var out []string
	found, fenced := false, false
	for line := range strings.Lines(skill) {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		if !fenced && strings.HasPrefix(line, "#") {
			n := len(line) - len(strings.TrimLeft(line, "#"))
			if found && n <= level {
				break
			}
			found = found || strings.TrimSpace(line) == heading
		}
		if found {
			out = append(out, line)
		}
	}
	if !found {
		return "", fmt.Errorf("no heading %q", heading)
	}
	return strings.Join(out, ""), nil
}

// example is the first code block of a language under a heading.
func example(skill, heading, lang string) (string, error) {
	text, err := section(skill, heading)
	if err != nil {
		return "", err
	}
	_, rest, ok := strings.Cut(text, "\n```"+lang+"\n")
	if !ok {
		return "", fmt.Errorf("no %s example under %q", lang, heading)
	}
	code, _, ok := strings.Cut(rest, "\n```\n")
	if !ok {
		return "", fmt.Errorf("the %s example under %q does not end", lang, heading)
	}
	return code + "\n", nil
}

func write(dir string, files map[string]string) error {
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// matchers runs regexped's own steps, in the order the skill gives.
func matchers(dir string) error {
	for _, step := range []string{"check", "generate", "compile"} {
		if _, err := command(dir, nil, "regexped", step); err != nil {
			return err
		}
	}
	return nil
}

func linked(dir, program, want string) error {
	if _, err := command(dir, nil, "regexped", "merge", "--main="+program, "patterns.wasm"); err != nil {
		return err
	}
	return prints(dir, want, "wasmtime", "run", "app.wasm")
}

func prints(dir, want, name string, args ...string) error {
	out, err := command(dir, nil, name, args...)
	if err != nil {
		return err
	}
	if got := strings.Fields(out); !slices.Equal(got, strings.Fields(want)) {
		return fmt.Errorf("it printed\n  %s\nand should have printed\n  %s", strings.Join(got, " "), want)
	}
	return nil
}

// command runs a program in dir and returns its standard output.
func command(dir string, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("stopped after %v", commandLimit)
		}
		return "", fmt.Errorf("%s %s: %w\n%s%s", name, strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return stdout.String(), nil
}
