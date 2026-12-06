package generate

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// EVERY generated stub reserves an answer cache for a cache-eligible
// overlapping set, and it does NOT depend on the batching hint.
//
// The cache is read by the plain `find` exactly as it is by the batch entry —
// an overlapping set whose shape qualifies emits the sweep whether or not it
// batches, and `find` becomes a wrapper so the cache can be read before the
// walk. The JS and TS generators built the cache only under `hints:
// [batch-find]` and wrote a descriptor saying "no cache" otherwise, so a
// caller iterating an overlapping set in either language got the quadratic
// walk — against a documented promise that every stub reserves one.
//
// Checked on the GENERATED TEXT rather than by running it, because what went
// wrong was a whole block not being emitted; the runtime behaviour of the
// block that is emitted is covered by the wasm drives in tools/fuzz.
func TestPlainFindReservesTheAnswerCache(t *testing.T) {
	// Literal-less, so the set reaches the fallback bucket and the sweep is
	// emitted. A set of literals compiles no cache code at all.
	eligible := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "alnum", Regexp: `[a-z0-9]+x?`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
	// The same set with literals: not eligible, so no cache anywhere.
	ineligible := eligible
	ineligible.Patterns = []config.PatternEntry{
		{Name: "aws", Regexp: `AKIA[A-Z0-9]{16}`},
		{Name: "gh", Regexp: `ghp_[0-9a-zA-Z]{36}`},
	}

	for _, lang := range []struct {
		name string
		gen  func(config.BuildConfig) (string, error)
		// The sizing prelude, and the descriptor field that carries the cache.
		prelude, pointer string
	}{
		{"js", genJSStubFile, "const cacheBytes =", "cacheBase, cacheBytes"},
		{"ts", genTSStubFile, "const cacheBytes =", "cacheBase, cacheBytes"},
	} {
		t.Run(lang.name, func(t *testing.T) {
			src, err := lang.gen(eligible)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if !strings.Contains(src, lang.prelude) {
				t.Errorf("a cache-eligible overlapping set with NO batch hint generated no "+
					"cache sizing (%q absent): its find is quadratic", lang.prelude)
			}
			if !strings.Contains(src, lang.pointer) {
				t.Errorf("the descriptor does not carry the cache (%q absent)", lang.pointer)
			}

			src, err = lang.gen(ineligible)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if strings.Contains(src, lang.prelude) {
				t.Error("a set the sweep cannot serve reserved a cache anyway")
			}
		})
	}
}

// The batching shape keeps its cache too: hoisting the block out of that
// branch must not have emptied it.
func TestBatchFindKeepsTheAnswerCache(t *testing.T) {
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
			Hints: []string{"batch-find"},
		}},
	}
	for _, gen := range []func(config.BuildConfig) (string, error){genJSStubFile, genTSStubFile} {
		src, err := gen(cfg)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if !strings.Contains(src, "const cacheBytes =") || !strings.Contains(src, "cacheBase, cacheBytes") {
			t.Error("the batching find lost its answer cache")
		}
	}
}

// The GENERATED sizing arithmetic, evaluated by node and compared with config's
// across the interesting lengths.
//
// Six languages spell this formula, and the sweep validates what they computed:
// a stride that does not match the region is reported as a malformed header, so
// a language that rounds differently does not merely allocate oddly — its
// overlapping find stops working. The crossover is where that is most likely,
// because on one side the stride is the whole span and on the other it is a
// square root, and `Math.floor(Math.sqrt(x))` and Go's `int(math.Sqrt(x))` have
// to agree on the boundary.
//
// The generated TEXT is what runs, not a transcription of it: the prelude is
// lifted out of the stub's _cacheFor and evaluated as written, with the length
// under test as its argument.
func TestGeneratedJSSizingMatchesConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not on PATH; this check is a no-op here")
	}
	const cells, pats = 7, 3
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "alnum", Regexp: `[a-z0-9]+x?`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
	sh := overlapCacheShapeFor(cfg.Sets[0], cfg)
	if !sh.Eligible || sh.Cells != cells || sh.Patterns != pats {
		t.Fatalf("the fixture shape moved: %+v", sh)
	}
	src, err := genJSStubFile(cfg)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	const first = "        const _m = _len + 1;\n"
	const last = " ? cacheNeeded : 0;\n"
	i := strings.Index(src, first)
	j := strings.Index(src[i:], last)
	if i < 0 || j < 0 {
		t.Fatal("the generated stub has no cache sizing prelude to check")
	}
	prelude := src[i+len(first) : i+j+len(last)]

	// The lengths that matter: the small end, the crossover in both
	// directions, two large inputs, and 200 random ones.
	lens := []int{}
	for n := 0; n <= 64; n++ {
		lens = append(lens, n)
	}
	row := config.SetOverlapBlockRowBytes(pats)
	cross := 0
	for m := 1; ; m++ {
		if config.SetOverlapCheckpointHeaderBytes+(cells*4+4)+4+m*row > config.SetOverlapCacheMaxBytes {
			cross = m - 1
			break
		}
	}
	for d := -10; d <= 10; d++ {
		lens = append(lens, cross+d)
	}
	lens = append(lens, 1e6, 1e7)
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 200; i++ {
		lens = append(lens, rng.Intn(20_000_000))
	}

	var js strings.Builder
	js.WriteString("function size(_len) {\n    const _m = _len + 1;\n")
	js.WriteString(prelude)
	js.WriteString("    return _k + ',' + cacheBytes;\n}\nconst out = [];\n")
	for _, n := range lens {
		fmt.Fprintf(&js, "out.push(size(%d));\n", n)
	}
	js.WriteString("console.log(out.join('\\n'));\n")

	dir := t.TempDir()
	path := filepath.Join(dir, "size.js")
	if err := os.WriteFile(path, []byte(js.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", path).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(got) != len(lens) {
		t.Fatalf("node produced %d lines for %d lengths", len(got), len(lens))
	}
	for i, n := range lens {
		k := config.SetOverlapCheckpointStride(n, cells, pats)
		bytes := config.SetOverlapCheckpointBytes(n, cells, pats)
		if bytes > config.SetOverlapCacheMaxBytes {
			bytes = 0 // over budget: the stub declines and reserves nothing
		}
		if want := fmt.Sprintf("%d,%d", k, bytes); got[i] != want {
			t.Fatalf("len=%d: the generated JS computes %s, config computes %s",
				n, got[i], want)
		}
	}
}

// -4 reaches the CALLER, in each language's own way.
//
// Every stub folded it into "n <= 0 means the scan is over": the drive stopped
// and said it had finished, when what it had was no idea. That is the silent
// degradation internal/abi forbids, and the only reason it went unnoticed is
// that no generated stub can provoke it — the descriptor comes from the same
// arithmetic that sized the region. A hand-written caller, or one region shared
// between two scanners, can.
//
// The JS arm RUNS it: a stand-in module whose find export returns -4, handed to
// the generated init, so the generator's own control flow decides what happens.
// The Go arm is a compile check — the sentinel error has to exist and be
// distinct from the backtracking one — since driving it would need the same
// stand-in through a different toolchain.
func TestMalformedCacheReachesTheCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	for _, tool := range []string{"node", "wasm-tools"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH; this check is a no-op here", tool)
		}
	}
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "stubs.js")
	if err := jsStub(cfg, stub); err != nil {
		t.Fatalf("generate: %v", err)
	}

	// The stand-in: one memory, and a find that answers -4 whatever it is
	// asked. The signature is the raw ABI's — (ptr, len, from, scratch, out,
	// cap) -> i32 — so a change to it fails here rather than silently passing.
	wat := `(module
  (memory (export "memory") 2)
  (func (export "scan_ov") (param i32 i32 i32 i32 i32 i32) (result i32)
    i32.const -4))
`
	watPath := filepath.Join(dir, "fake.wat")
	if err := os.WriteFile(watPath, []byte(wat), 0o644); err != nil {
		t.Fatal(err)
	}
	wasmPath := filepath.Join(dir, "fake.wasm")
	if out, err := exec.Command("wasm-tools", "parse", watPath, "-o", wasmPath).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools parse: %v\n%s", err, out)
	}

	driver := `import { readFileSync } from 'node:fs';
import { init, scan_ov } from './stubs.js';
await init(readFileSync('./fake.wasm'));
try {
    for (const m of scan_ov("abc")) { }
    console.log("NO-THROW");
} catch (e) {
    console.log("THREW: " + e.message);
}
`
	if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "drive.mjs")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "THREW: ") {
		t.Fatalf("the generated JS reported -4 as a finished scan: %q", got)
	}
	if !strings.Contains(got, "malformed") {
		t.Fatalf("it threw, but not about the cache: %q", got)
	}
	// And NOT the backtracking message, which is the confusion the two
	// sentinels exist to avoid.
	if strings.Contains(got, "backtracking") {
		t.Fatalf("-4 was reported as a backtracking overflow: %q", got)
	}
}

// The Go stub declares a DISTINCT sentinel for it, beside the backtracking one.
func TestGoStubDeclaresMalformedCacheError(t *testing.T) {
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "stubs.go")
	if err := goStub(cfg, path); err != nil {
		t.Fatalf("generate: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		"var ErrMalformedCache = errors.New(",
		"iter.err = ErrMalformedCache",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the generated Go stub is missing %q", want)
		}
	}
}

// TestOutOfOrderReachesTheCaller is TestMalformedCacheReachesTheCaller for the
// third sentinel. A stand-in module whose find returns -6, and one whose batch
// entry returns the 0xFFFFFFFC position word, are handed to the generated JS,
// and each must THROW the out-of-order message — not the malformed-cache one,
// not the backtracking one — rather than end the scan as though it finished.
func TestOutOfOrderReachesTheCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	for _, tool := range []string{"node", "wasm-tools"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH; this check is a no-op here", tool)
		}
	}
	for _, tc := range []struct {
		name  string
		batch bool
		wat   string
	}{
		{"find", false, `(module
  (memory (export "memory") 2)
  (func (export "scan_ov") (param i32 i32 i32 i32 i32 i32) (result i32)
    i32.const -6))
`},
		{"batch", true, fmt.Sprintf(`(module
  (memory (export "memory") 2)
  (func (export %q) (param i32 i32 i64 i32 i32 i32) (result i64)
    i64.const 0x%X00000000))
`, config.SetBatchExportName("scan_ov"), uint32(config.SetCursorOutOfOrderPos))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := config.SetConfig{
				Name: "ov", Find: "scan_ov",
				Patterns: config.PatternSelector{All: true}, Overlapping: true,
			}
			if tc.batch {
				set.Hints = []string{"batch-find"}
			}
			cfg := config.BuildConfig{
				Output:       "merged.wasm",
				ImportModule: "demo",
				Patterns: []config.PatternEntry{
					{Name: "lower", Regexp: `[a-z]+`},
					{Name: "word", Regexp: `\w+`},
				},
				Sets: []config.SetConfig{set},
			}
			dir := t.TempDir()
			if err := jsStub(cfg, filepath.Join(dir, "stubs.js")); err != nil {
				t.Fatalf("generate: %v", err)
			}
			watPath := filepath.Join(dir, "fake.wat")
			if err := os.WriteFile(watPath, []byte(tc.wat), 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("wasm-tools", "parse", watPath, "-o",
				filepath.Join(dir, "fake.wasm")).CombinedOutput(); err != nil {
				t.Fatalf("wasm-tools parse: %v\n%s", err, out)
			}
			driver := `import { readFileSync } from 'node:fs';
import { init, scan_ov } from './stubs.js';
await init(readFileSync('./fake.wasm'));
try {
    for (const m of scan_ov("abc")) { }
    console.log("NO-THROW");
} catch (e) {
    console.log("THREW: " + e.message);
}
`
			if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("node", "drive.mjs")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("node: %v\n%s", err, out)
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "THREW: ") {
				t.Fatalf("the generated JS reported out-of-order as a finished scan: %q", got)
			}
			if !strings.Contains(got, "backwards") {
				t.Fatalf("it threw, but not about the offset going backwards: %q", got)
			}
			if strings.Contains(got, "malformed") || strings.Contains(got, "backtracking") {
				t.Fatalf("out-of-order was reported as a different error: %q", got)
			}
		})
	}
}

// TestOutOfOrderIsDeclaredInEveryStub requires every generated language to name
// the third sentinel and act on it where it reads the other two. -6 in C and AS
// is the ENGINE value unchanged: every error code means the same thing in every
// language, and C already owns -3 and -5 for its argument errors.
func TestOutOfOrderIsDeclaredInEveryStub(t *testing.T) {
	mk := func(batch bool) config.BuildConfig {
		set := config.SetConfig{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}
		if batch {
			set.Hints = []string{"batch-find"}
		}
		return config.BuildConfig{
			Output: "merged.wasm", ImportModule: "demo",
			Patterns: []config.PatternEntry{
				{Name: "lower", Regexp: `[a-z]+`},
				{Name: "word", Regexp: `\w+`},
			},
			Sets: []config.SetConfig{set},
		}
	}
	word := fmt.Sprintf("0x%Xn", uint32(config.SetCursorOutOfOrderPos))
	for _, tc := range []struct {
		name  string
		gen   func(config.BuildConfig, string) error
		file  string
		batch bool
		want  []string
	}{
		{"go", goStub, "stubs.go", false, []string{"var ErrOutOfOrder = errors.New(", "iter.err = ErrOutOfOrder"}},
		{"rust", rustStub, "stubs.rs", false, []string{"    OutOfOrder,", "Some(Err(Error::OutOfOrder))"}},
		{"as", asStub, "stubs.ts", false, []string{"export const RX_ERR_OUT_OF_ORDER: i32 = -6;", "this.overflowed = RX_ERR_OUT_OF_ORDER"}},
		{"c", cStub, "stubs.h", false, []string{"#define RX_ERR_OUT_OF_ORDER (-6)"}},
		{"js", jsStub, "stubs.js", false, []string{"if (n === -6) throw new Error("}},
		{"ts", tsStub, "stubs.ts", false, []string{"if (n === -6) throw new Error("}},
		{"js-batch", jsStub, "stubs.js", true, []string{word}},
		{"ts-batch", tsStub, "stubs.ts", true, []string{word}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.file)
			if err := tc.gen(mk(tc.batch), path); err != nil {
				t.Fatalf("generate: %v", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(raw), w) {
					t.Errorf("the generated %s stub is missing %q", tc.name, w)
				}
			}
		})
	}
}

// The overlapping answer cache as the GENERATED stubs size and drive it.
//
// Every stub spells the sizing arithmetic in its own language, and the sweep
// validates what it is handed: a stride one apart from config's is a malformed
// header, so a language that rounds differently does not merely allocate oddly,
// its overlapping find stops working. TestGeneratedJSSizingMatchesConfig pins the
// JS spelling; the tests below pin the other four, and then RUN the cache path
// of the JS and C stubs against a real compiled module, which nothing else does.

// ovSizingCfg is literal-less and overlapping, so the set reaches the fallback
// bucket and the cache is emitted.
func ovSizingCfg() config.BuildConfig {
	return config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "lower", Regexp: `[a-z]+`},
			{Name: "alnum", Regexp: `[a-z0-9]+x?`},
			{Name: "word", Regexp: `\w+`},
		},
		Sets: []config.SetConfig{{
			Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
}

// sizingLengths are the input lengths worth checking: the small end, the
// single-block crossover in both directions, large inputs including the largest
// an i32 length can carry, and 300 random ones.
func sizingLengths(cells, pats int) []int {
	var lens []int
	for n := 0; n <= 64; n++ {
		lens = append(lens, n)
	}
	row := config.SetOverlapBlockRowBytes(pats)
	for m := 1; ; m++ {
		if config.SetOverlapCheckpointHeaderBytes+(cells*4+4)+4+m*row > config.SetOverlapCacheMaxBytes {
			for d := -10; d <= 10; d++ {
				lens = append(lens, m-1+d)
			}
			break
		}
	}
	lens = append(lens, 1e6, 1e7, 1<<31-1)
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 300; i++ {
		lens = append(lens, rng.Intn(20_000_000))
	}
	return lens
}

// sizingSnippet lifts the generated sizing lines out of a stub: from the line
// holding `from` through the first later line that starts with `to`.
func sizingSnippet(t *testing.T, src, from, to string) string {
	t.Helper()
	i := strings.Index(src, from)
	if i < 0 {
		t.Fatalf("the generated stub has no sizing line %q", from)
	}
	start := strings.LastIndex(src[:i], "\n") + 1
	rest := src[i:]
	k := -1
	for off := 0; off < len(rest); {
		nl := strings.IndexByte(rest[off:], '\n')
		if nl < 0 {
			break
		}
		line := strings.TrimSpace(rest[off : off+nl])
		if off > 0 && strings.HasPrefix(line, to) {
			k = off + nl + 1
			break
		}
		off += nl + 1
	}
	if k < 0 {
		t.Fatalf("the generated sizing starting at %q has no %q line", from, to)
	}
	return src[start : i+k]
}

// checkSizingOutput compares one line of "stride,bytes" per length with config.
func checkSizingOutput(t *testing.T, out []byte, lens []int, cells, pats int) {
	t.Helper()
	got := strings.Fields(string(out))
	if len(got) != len(lens) {
		t.Fatalf("the probe printed %d lines for %d lengths:\n%s", len(got), len(lens), out)
	}
	for i, n := range lens {
		want := fmt.Sprintf("%d,%d", config.SetOverlapCheckpointStride(n, cells, pats),
			config.SetOverlapCheckpointBytes(n, cells, pats))
		if got[i] != want {
			t.Fatalf("len=%d: the generated arithmetic computes %s, config computes %s", n, got[i], want)
		}
	}
}

func joinInts(lens []int) string {
	s := make([]string, len(lens))
	for i, n := range lens {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

// TestGeneratedSizingMatchesConfig runs the Rust, Go, AssemblyScript and C
// spellings of the sizing arithmetic, each lifted verbatim out of its generated
// stub, with only the input length substituted.
func TestGeneratedSizingMatchesConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs four probes; skipped in -short")
	}
	cfg := ovSizingCfg()
	sh := overlapCacheShapeFor(cfg.Sets[0], cfg)
	if !sh.Eligible {
		t.Fatalf("the fixture set is not cache-eligible: %+v", sh)
	}
	cells, pats := sh.Cells, sh.Patterns
	lens := sizingLengths(cells, pats)
	gen := func(t *testing.T, write func(config.BuildConfig, string) error, file string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, file)
		c := cfg
		c.StubFile = file
		if err := write(c, path); err != nil {
			t.Fatalf("generate: %v", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return dir, string(raw)
	}
	need := func(t *testing.T, tools ...string) {
		t.Helper()
		for _, tool := range tools {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skipf("%s not on PATH; this spelling is unchecked here", tool)
			}
		}
	}

	t.Run("rust", func(t *testing.T) {
		need(t, "rustc")
		dir, src := gen(t, rustStub, "stubs.rs")
		snip := sizingSnippet(t, src, "let m = (input.len() + 1) as u64;", "let bytes = ")
		snip = strings.ReplaceAll(snip, "input.len()", "len")
		prog := "fn size(len: usize) -> (u64, u64) {\n" + snip + "    (k, bytes)\n}\n" +
			"fn main() {\n    for &len in [" + joinInts(lens) + "usize].iter() {\n" +
			"        let (k, b) = size(len);\n        println!(\"{},{}\", k, b);\n    }\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.rs"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "rustc", "--edition=2021", "-O", "-o", "size", "size.rs")
		out, err := exec.Command(filepath.Join(dir, "size")).Output()
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		checkSizingOutput(t, out, lens, cells, pats)
	})

	// Go runs as the stub does, on wasip1 under wasmtime.
	t.Run("go", func(t *testing.T) {
		need(t, "go", "wasmtime")
		dir, src := gen(t, goStub, "stubs.go")
		snip := sizingSnippet(t, src, "m := uint64(len(iter.input)) + 1", "nb := (m + k - 1) / k")
		snip = strings.ReplaceAll(snip, "len(iter.input)", "L")
		mm := regexp.MustCompile(`if n := (.+); n <= \d+ \{`).FindStringSubmatch(src)
		if mm == nil {
			t.Fatal("the generated Go stub has no region-size expression")
		}
		prog := "//go:build wasip1\n\npackage main\n\nimport (\n\t\"fmt\"\n\t\"math\"\n)\n\n" +
			"func size(L int) (uint64, uint64) {\n" + snip + "\treturn k, " + mm[1] + "\n}\n\n" +
			"func main() {\n\tfor _, L := range []int{" + joinInts(lens) + "} {\n" +
			"\t\tk, b := size(L)\n\t\tfmt.Printf(\"%d,%d\\n\", k, b)\n\t}\n}\n"
		for name, body := range map[string]string{"main.go": prog, "go.mod": "module sizeprobe\n\ngo 1.23\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(dir, "stubs.go")); err != nil {
			t.Fatal(err)
		}
		run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=-mod=mod"}, "go", "build", "-o", "size.wasm", ".")
		cmd := exec.Command("wasmtime", "size.wasm")
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wasmtime: %v", err)
		}
		checkSizingOutput(t, out, lens, cells, pats)
	})

	t.Run("as", func(t *testing.T) {
		need(t, "asc", "node")
		dir, src := gen(t, asStub, "stubs.ts")
		snip := sizingSnippet(t, src, "const m: u64 = <u64>input.byteLength + 1;", "let bytes: u64 = ")
		snip = strings.ReplaceAll(snip, "input.byteLength", "len")
		prog := "export function sizeK(len: i32): u64 {\n" + snip + "    return k;\n}\n" +
			"export function sizeBytes(len: i32): u64 {\n" + snip + "    return bytes;\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.ts"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "stubs.ts")); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "asc", "size.ts", "--outFile", "size.wasm", "--runtime", "stub")
		driver := "import { readFileSync } from 'node:fs';\n" +
			"const { instance } = await WebAssembly.instantiate(readFileSync('./size.wasm'), { env: { abort() { throw new Error('abort'); } } });\n" +
			"const out = [];\nfor (const n of [" + joinInts(lens) + "]) out.push(`${instance.exports.sizeK(n)},${instance.exports.sizeBytes(n)}`);\n" +
			"console.log(out.join('\\n'));\n"
		if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("node", "drive.mjs")
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("node: %v", err)
		}
		checkSizingOutput(t, out, lens, cells, pats)
	})

	t.Run("c", func(t *testing.T) {
		need(t, "cc")
		dir, hdr := gen(t, cStub, "stubs.h")
		body, err := os.ReadFile(filepath.Join(dir, "stubs.c"))
		if err != nil {
			t.Fatal(err)
		}
		src := hdr + string(body)
		snip := sizingSnippet(t, src, "unsigned long long m = (unsigned long long)len + 1;", "unsigned long long bytes = ")
		def := regexp.MustCompile(`(?m)^#define rx_sqrt_\(x\).*$`).FindString(src)
		if def == "" {
			t.Fatal("the generated C stub has no rx_sqrt_ definition")
		}
		prog := "#include <stdio.h>\n#include <stddef.h>\n" + def + "\n" +
			"static void size(size_t len, unsigned long long *ko, unsigned long long *bo) {\n" + snip +
			"    *ko = k; *bo = bytes;\n}\n" +
			"static const size_t LENS[] = {" + joinInts(lens) + "};\n" +
			"int main(void) {\n    for (size_t i = 0; i < sizeof LENS / sizeof LENS[0]; i++) {\n" +
			"        unsigned long long k, b;\n        size(LENS[i], &k, &b);\n" +
			"        printf(\"%llu,%llu\\n\", k, b);\n    }\n    return 0;\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.c"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "cc", "-O2", "-o", "size", "size.c", "-lm")
		out, err := exec.Command(filepath.Join(dir, "size")).Output()
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		checkSizingOutput(t, out, lens, cells, pats)
	})
}

// TestGeneratedSweepSizingMatchesConfig is TestGeneratedSizingMatchesConfig for
// a set with a PROGRAM SWEEP: the region is the kept members' cache and, past
// it 8-aligned, the sweep's own checkpointed part, which every stub spells for
// itself. A stub that reserved too little would not be unsafe — the module
// checks the region's length — but its drive would never sweep, and the split
// member would walk quadratically with nothing to say so.
func TestGeneratedSweepSizingMatchesConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs five probes per set; skipped in -short")
	}
	// A kept member the cache serves, and one it does not: the region is then
	// the bare header before the sweep's part.
	for _, kept := range []struct {
		pat      string
		eligible bool
	}{{`foo\w+`, true}, {`abc`, false}} {
		t.Run(kept.pat, func(t *testing.T) { sweepSizingMatchesConfig(t, kept.pat, kept.eligible) })
	}
}

func sweepSizingMatchesConfig(t *testing.T, keptPat string, eligible bool) {
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns: []config.PatternEntry{
			{Name: "kept", Regexp: keptPat},
			{Name: "ng", Regexp: `a[a-z]*?z`},
		},
		Sets: []config.SetConfig{{
			Name: "sw", Find: "scan_sw",
			Patterns: config.PatternSelector{All: true}, Overlapping: true,
		}},
	}
	sh := overlapCacheShapeFor(cfg.Sets[0], cfg)
	if sh.Eligible != eligible || sh.SweepCells == 0 {
		t.Fatalf("the fixture set's shape moved (want eligible=%v and a program sweep): %+v", eligible, sh)
	}
	lens := sizingLengths(sh.Cells, sh.Patterns)
	for m := 1; ; m++ { // the sweep part's own single-block crossover
		if config.SetOverlapCheckpointHeaderBytes+(sh.SweepCells*4+4)+4+m*sh.SweepRow > config.SetOverlapCacheMaxBytes {
			for d := -10; d <= 10; d++ {
				lens = append(lens, m-1+d)
			}
			break
		}
	}
	check := func(t *testing.T, out []byte) {
		t.Helper()
		got := strings.Fields(string(out))
		if len(got) != len(lens) {
			t.Fatalf("the probe printed %d lines for %d lengths:\n%s", len(got), len(lens), out)
		}
		for i, n := range lens {
			bytes, k := sh.Sizing(n)
			if want := fmt.Sprintf("%d,%d", k, bytes); got[i] != want {
				t.Fatalf("len=%d: the generated arithmetic computes %s, Sizing computes %s", n, got[i], want)
			}
		}
	}
	gen := func(t *testing.T, write func(config.BuildConfig, string) error, file string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, file)
		c := cfg
		c.StubFile = file
		if err := write(c, path); err != nil {
			t.Fatalf("generate: %v", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return dir, string(raw)
	}
	need := func(t *testing.T, tools ...string) {
		t.Helper()
		for _, tool := range tools {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skipf("%s not on PATH; this spelling is unchecked here", tool)
			}
		}
	}
	runOut := func(t *testing.T, dir, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return out
	}

	t.Run("rust", func(t *testing.T) {
		need(t, "rustc")
		dir, src := gen(t, rustStub, "stubs.rs")
		snip := sizingSnippet(t, src, "let m = (input.len() + 1) as u64;", "if sb <= 67108864")
		snip = strings.ReplaceAll(snip, "input.len()", "len")
		prog := "fn size(len: usize) -> (u64, u64) {\n" + snip + "    };\n    let _ = fits;\n    (k, bytes)\n}\n" +
			"fn main() {\n    for &len in [" + joinInts(lens) + "usize].iter() {\n" +
			"        let (k, b) = size(len);\n        println!(\"{},{}\", k, b);\n    }\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.rs"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "rustc", "--edition=2021", "-O", "-o", "size", "size.rs")
		check(t, runOut(t, dir, filepath.Join(dir, "size")))
	})

	t.Run("go", func(t *testing.T) {
		need(t, "go", "wasmtime")
		dir, src := gen(t, goStub, "stubs.go")
		snip := sizingSnippet(t, src, "m := uint64(len(iter.input)) + 1", "n = (n+7)&^7 + sb")
		snip = strings.ReplaceAll(snip, "len(iter.input)", "L")
		prog := "//go:build wasip1\n\npackage main\n\nimport (\n\t\"fmt\"\n\t\"math\"\n)\n\n" +
			"func size(L int) (uint64, uint64) {\n" + snip + "\t}\n\treturn k, n\n\t}\n\treturn k, 0\n}\n\n" +
			"func main() {\n\tfor _, L := range []int{" + joinInts(lens) + "} {\n" +
			"\t\tk, b := size(L)\n\t\tfmt.Printf(\"%d,%d\\n\", k, b)\n\t}\n}\n"
		for name, body := range map[string]string{"main.go": prog, "go.mod": "module sizeprobe\n\ngo 1.23\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(dir, "stubs.go")); err != nil {
			t.Fatal(err)
		}
		run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=-mod=mod"}, "go", "build", "-o", "size.wasm", ".")
		check(t, runOut(t, dir, "wasmtime", "size.wasm"))
	})

	t.Run("as", func(t *testing.T) {
		need(t, "asc", "node")
		dir, src := gen(t, asStub, "stubs.ts")
		snip := sizingSnippet(t, src, "const m: u64 = <u64>input.byteLength + 1;", "if (sb <= 67108864)")
		snip = strings.ReplaceAll(snip, "input.byteLength", "len") + "    }\n"
		prog := "export function sizeK(len: i32): u64 {\n" + snip + "    return k;\n}\n" +
			"export function sizeBytes(len: i32): u64 {\n" + snip + "    return bytes;\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.ts"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "stubs.ts")); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "asc", "size.ts", "--outFile", "size.wasm", "--runtime", "stub")
		driver := "import { readFileSync } from 'node:fs';\n" +
			"const { instance } = await WebAssembly.instantiate(readFileSync('./size.wasm'), { env: { abort() { throw new Error('abort'); } } });\n" +
			"const out = [];\nfor (const n of [" + joinInts(lens) + "]) out.push(`${instance.exports.sizeK(n)},${instance.exports.sizeBytes(n)}`);\n" +
			"console.log(out.join('\\n'));\n"
		if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
			t.Fatal(err)
		}
		check(t, runOut(t, dir, "node", "drive.mjs"))
	})

	t.Run("c", func(t *testing.T) {
		need(t, "cc")
		dir, hdr := gen(t, cStub, "stubs.h")
		body, err := os.ReadFile(filepath.Join(dir, "stubs.c"))
		if err != nil {
			t.Fatal(err)
		}
		src := hdr + string(body)
		snip := sizingSnippet(t, src, "unsigned long long m = (unsigned long long)len + 1;", "if (sb <= 67108864ULL)")
		def := regexp.MustCompile(`(?m)^#define rx_sqrt_\(x\).*$`).FindString(src)
		if def == "" {
			t.Fatal("the generated C stub has no rx_sqrt_ definition")
		}
		prog := "#include <stdio.h>\n#include <stddef.h>\n" + def + "\n" +
			"static int size(size_t len, unsigned long long *ko, unsigned long long *bo) {\n" + snip +
			"    }\n    *ko = k; *bo = bytes;\n    return 1;\n}\n" +
			"static const size_t LENS[] = {" + joinInts(lens) + "};\n" +
			"int main(void) {\n    for (size_t i = 0; i < sizeof LENS / sizeof LENS[0]; i++) {\n" +
			"        unsigned long long k = 0, b = 0;\n        size(LENS[i], &k, &b);\n" +
			"        printf(\"%llu,%llu\\n\", k, b);\n    }\n    return 0;\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "size.c"), []byte(prog), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, "cc", "-O2", "-o", "size", "size.c", "-lm")
		check(t, runOut(t, dir, filepath.Join(dir, "size")))
	})

	t.Run("js", func(t *testing.T) {
		need(t, "node")
		src, err := genJSStubFile(cfg)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		snip := sizingSnippet(t, src, "const _cacheFor = (_len) => {", "return [_k, Math.ceil(cacheNeeded / 8) * 8 + _sb];")
		dir := t.TempDir()
		// _cacheOnly, which the sizing records for _lazy, is declared above it.
		js := "let _cacheOnly = 0;\n" + snip + "    };\nconst out = [];\nfor (const n of [" + joinInts(lens) + "]) { const [k, b] = _cacheFor(n); out.push(k + ',' + b); }\n" +
			"console.log(out.join('\\n'));\n"
		if err := os.WriteFile(filepath.Join(dir, "size.js"), []byte(js), 0o644); err != nil {
			t.Fatal(err)
		}
		check(t, runOut(t, dir, "node", "size.js"))
	})
}

// overlapOracle counts the tuples an overlapping drive reports: at every start
// position, one per pattern with a match starting exactly there. The fixture
// patterns have no left-context assertion, so an anchored match on the suffix
// is the whole answer.
func overlapOracle(t *testing.T, cfg config.BuildConfig, input string) int {
	t.Helper()
	var res []*regexp.Regexp
	for _, r := range cfg.Patterns {
		res = append(res, regexp.MustCompile(`^(?:`+r.Regexp+`)`))
	}
	n := 0
	for s := 0; s <= len(input); s++ {
		for _, re := range res {
			if loc := re.FindStringIndex(input[s:]); loc != nil && loc[1] > 0 {
				n++
			}
		}
	}
	return n
}

// cacheDriveInput is long enough that the drive's work engages the sweep, with
// runs short enough that the Go oracle stays linear.
func cacheDriveInput() string { return strings.Repeat(strings.Repeat("a", 50)+" ", 2000) }

// TestJSStubDrivesTheAnswerCache RUNS the JS stub's plain overlapping find over a
// real compiled module and requires both the right answer and a cache that the
// engine actually built — the header's `ready` word is read back through the
// scratch descriptor the stub handed the export.
func TestJSStubDrivesTheAnswerCache(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not on PATH; the JS cache path is not driven here")
	}
	for _, batch := range []bool{false, true} {
		t.Run(map[bool]string{false: "find", true: "batch"}[batch], func(t *testing.T) { jsStubDrivesTheAnswerCache(t, batch) })
	}
}

// jsStubDrivesTheAnswerCache is TestJSStubDrivesTheAnswerCache for one find
// shape: the plain generator, or the batching one (`hints: [batch-find]`). The
// region is handed over lazily, when the module asks, in both.
func jsStubDrivesTheAnswerCache(t *testing.T, batch bool) {
	cfg := ovSizingCfg()
	cfg.Output = ""
	export := "scan_ov"
	if batch {
		cfg.Sets[0].Hints = []string{"batch-find"}
		export = config.SetBatchExportName("scan_ov")
	}
	wasm, _, err := compile.CompileFile(cfg, "")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "re.wasm"), wasm, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := jsStub(cfg, filepath.Join(dir, "stubs.js")); err != nil {
		t.Fatalf("generate: %v", err)
	}
	writeESMPackageJSON(t, dir)
	input := cacheDriveInput()
	driver := `import { readFileSync } from 'node:fs';
const instantiate = WebAssembly.instantiate;
let scratch = -1, mem = null;
WebAssembly.instantiate = async (w, imp) => {
    const r = await instantiate(w, imp);
    const ex = r.instance.exports;
    mem = ex.memory;
    const wrapped = { ...ex, ` + export + `: (...a) => { scratch = a[3]; return ex.` + export + `(...a); } };
    return { instance: { exports: wrapped } };
};
const { init, scan_ov } = await import('./stubs.js');
await init(readFileSync('./re.wasm'));
let n = 0;
for (const m of scan_ov(('a'.repeat(50) + ' ').repeat(2000))) n++;
const d = new Uint32Array(mem.buffer, scratch, 4);
const ready = d[2] ? new Int32Array(mem.buffer, d[2] + 8, 1)[0] : 'none';
console.log(n + ',' + d[2] + ',' + ready);
`
	if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "drive.mjs")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	f := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(f) != 3 {
		t.Fatalf("unexpected driver output %q", out)
	}
	if want := strconv.Itoa(overlapOracle(t, cfg, input)); f[0] != want {
		t.Errorf("the JS stub reported %s tuples, Go reports %s", f[0], want)
	}
	if f[1] == "0" {
		t.Error("the stub handed the export no cache")
	}
	if f[2] != "1" {
		t.Errorf("the cache header's ready word is %s after the drive, want 1: the sweep never served it", f[2])
	}
}

// TestJSStubSurvivesAFailedGrow: a region whose cache does not fit under the
// module's memory maximum must not take the instance down with it. The bump
// pointer used to advance BEFORE the grow, so a grow that threw left it past the
// end of memory with no live iterator to reset it, and every later call threw —
// here, a ten-byte match on a module that had room to spare for it.
func TestJSStubSurvivesAFailedGrow(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	for _, tool := range []string{"node", "wasm-tools"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH; this check is a no-op here", tool)
		}
	}
	cfg := ovSizingCfg()
	cfg.Sets[0].MatchAny = "which_secret"
	dir := t.TempDir()
	if err := jsStub(cfg, filepath.Join(dir, "stubs.js")); err != nil {
		t.Fatalf("generate: %v", err)
	}
	writeESMPackageJSON(t, dir)
	// A stand-in with a 20-page ceiling: 100 KB of input fits, its answer cache
	// does not. Its first call asks for the region, as the module does when
	// it would start using it; the second requires the region declined — the
	// descriptor still the header alone, its lazy word cleared — and answers
	// "finished", or -2 (which the stub throws on) when it was not.
	wat := `(module
  (memory (export "memory") 2 20)
  (global $calls (mut i32) (i32.const 0))
  (func (export "scan_ov") (param i32 i32 i32 i32 i32 i32) (result i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (if (i32.eq (global.get $calls) (i32.const 1)) (then (return (i32.const -7))))
    (if (i32.and
          (i32.eq (i32.load offset=12 (local.get 3)) (i32.const 48))
          (i32.eqz (i32.load offset=44 (i32.load offset=8 (local.get 3)))))
      (then (return (i32.const -1))))
    i32.const -2)
  (func (export "which_secret") (param i32 i32) (result i32)
    i32.const -1))
`
	if err := os.WriteFile(filepath.Join(dir, "fake.wat"), []byte(wat), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("wasm-tools", "parse", filepath.Join(dir, "fake.wat"), "-o",
		filepath.Join(dir, "fake.wasm")).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools parse: %v\n%s", err, out)
	}
	driver := `import { readFileSync } from 'node:fs';
import { init, scan_ov, which_secret } from './stubs.js';
await init(readFileSync('./fake.wasm'));
try {
    let n = 0;
    for (const m of scan_ov('a'.repeat(100000))) n++;
    console.log('scan: walked, ' + n);
} catch (e) {
    console.log('scan: threw ' + e.name);
}
try {
    which_secret('0123456789');
    console.log('ONESHOT-OK');
} catch (e) {
    console.log('ONESHOT-THREW ' + e.name + ': ' + e.message);
}
`
	if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "drive.mjs")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	if !strings.Contains(string(out), "scan: walked, 0") {
		t.Errorf("a refused region was not declined in the header:\n%s", out)
	}
	if !strings.Contains(string(out), "ONESHOT-OK") {
		t.Fatalf("a failed grow for one iterator's cache bricked the instance:\n%s", out)
	}
}

// TestJSStubFallsBackToTheCachePart: when the whole region — the answer
// cache's part and a program sweep's after it — cannot be had under the
// module's memory maximum, _lazy hands over the cache's part alone rather than
// declining the cache. The stand-in asks for the region on its first call and
// answers "finished" on its second only when the descriptor names a region of
// exactly the cache part's size; anything else answers -2, which the stub
// throws on.
func TestJSStubFallsBackToTheCachePart(t *testing.T) {
	if testing.Short() {
		t.Skip("runs node; skipped in -short")
	}
	for _, tool := range []string{"node", "wasm-tools"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH; this check is a no-op here", tool)
		}
	}
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns:     []config.PatternEntry{{Name: "a", Regexp: `foo\w+`}, {Name: "b", Regexp: `a[a-z]*?z`}},
		Sets: []config.SetConfig{{Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true}},
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil || sh.SweepCells == 0 {
		t.Fatalf("shape %+v, %v: the set needs a program sweep", sh, err)
	}
	const n = 100_000
	whole, _ := sh.Sizing(n)
	only := config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns)
	// Two pages to start, the input's own two, the cache part's, one spare:
	// the whole region is several pages more.
	maxPages := 2 + 2 + (only+65535)/65536 + 1
	if (whole-only)/65536 < 3 {
		t.Fatalf("whole %d, cache part %d: too close to tell apart", whole, only)
	}
	dir := t.TempDir()
	if err := jsStub(cfg, filepath.Join(dir, "stubs.js")); err != nil {
		t.Fatalf("generate: %v", err)
	}
	writeESMPackageJSON(t, dir)
	wat := fmt.Sprintf(`(module
  (memory (export "memory") 2 %d)
  (global $calls (mut i32) (i32.const 0))
  (func (export "scan_ov") (param i32 i32 i32 i32 i32 i32) (result i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (if (i32.eq (global.get $calls) (i32.const 1)) (then (return (i32.const -7))))
    (if (i32.eq (i32.load offset=12 (local.get 3)) (i32.const %d))
      (then (return (i32.const -1))))
    i32.const -2))
`, maxPages, only)
	if err := os.WriteFile(filepath.Join(dir, "fake.wat"), []byte(wat), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("wasm-tools", "parse", filepath.Join(dir, "fake.wat"), "-o",
		filepath.Join(dir, "fake.wasm")).CombinedOutput(); err != nil {
		t.Fatalf("wasm-tools parse: %v\n%s", err, out)
	}
	driver := fmt.Sprintf(`import { readFileSync } from 'node:fs';
import { init, scan_ov } from './stubs.js';
await init(readFileSync('./fake.wasm'));
try {
    let k = 0;
    for (const m of scan_ov('a'.repeat(%d))) k++;
    console.log('scan: cache part, ' + k);
} catch (e) {
    console.log('scan: threw ' + e.name + ': ' + e.message);
}
`, n)
	if err := os.WriteFile(filepath.Join(dir, "drive.mjs"), []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "drive.mjs")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	if !strings.Contains(string(out), "scan: cache part, 0") {
		t.Errorf("the cache part (%d bytes; whole %d) was not handed over under %d pages:\n%s", only, whole, maxPages, out)
	}
}

// wasmMergeForTest finds wasm-merge on PATH, else the copy get_wasm_merge.sh
// leaves in the repository root.
func wasmMergeForTest(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("wasm-merge"); err == nil {
		return p
	}
	p, err := filepath.Abs(filepath.Join("..", "wasm-merge"))
	if err != nil {
		return ""
	}
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		return ""
	}
	t.Logf("wasm-merge: %s (the repository root's copy; not on PATH)", p)
	return p
}

// TestCStubDrivesTheAnswerCache RUNS the MODULE-format C stub's cache path: the
// stub compiled for wasm32 with the cache forced on over a four-line <stdlib.h>
// shim, a guest supplying malloc/free over a static arena, merged with the
// compiled regexp module by `regexped merge`, and driven under wasmtime. The
// answer must match Go's and the header's `ready` word must be 1.
func TestCStubDrivesTheAnswerCache(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi: the C cache path is not driven here")
	}
	for _, tool := range []string{"go", "wasmtime"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH: the C cache path is not driven here", tool)
		}
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found: the C cache path is not driven here")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("regexped.yaml", `import_module: demo
wasm_file: re.wasm
output: merged.wasm
stub_file: stubs.h
wasm_merge_path: '`+merge+`'
patterns:
  - name: lower
    regexp: '[a-z]+'
  - name: alnum
    regexp: '[a-z0-9]+x?'
  - name: word
    regexp: '\w+'
sets:
  - name: ov
    patterns: all
    find: scan_ov
    overlapping: true
`)
	write("inc/stdlib.h", "#pragma once\n#include <stddef.h>\nvoid *malloc(size_t);\nvoid free(void *);\n")
	write("guest.c", cCacheGuest)
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	want := strconv.Itoa(overlapOracle(t, ovSizingCfg(), cacheDriveInput()))

	invoke := func(export string) string {
		t.Helper()
		// stdout only: wasmtime warns on stderr that --invoke with a result is
		// experimental.
		cmd := exec.Command("wasmtime", "run", "--invoke", export, "merged.wasm")
		cmd.Dir = dir
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wasmtime %s: %v\n%s%s", export, err, out, stderr.String())
		}
		return strings.TrimSpace(string(out))
	}
	// Twice: with the stub's own allocation, and with RX_SET_CACHE off — the
	// -nostdlib build, whose only cache is a buffer the caller hands over with
	// <find>_set_cache. The caller's buffer must serve in BOTH builds.
	for _, tc := range []struct {
		flag, ready string
	}{
		{"-DRX_SET_CACHE=1", "1"},
		{"-DRX_SET_CACHE=0", "-2"}, // no cache of the stub's own (0xFFFFFFFE, printed signed)
	} {
		run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
			tc.flag, "-isystem", "inc", "-o", "guest.wasm", "guest.c", "stubs.c")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
		if got := invoke("run"); got != want {
			t.Errorf("%s: the C stub reported %s tuples, Go reports %s", tc.flag, got, want)
		}
		if got := invoke("ready"); got != tc.ready {
			t.Errorf("%s: the cache header's ready word is %s after the drive, want %s (-2 = no cache allocated)", tc.flag, got, tc.ready)
		}
		if got := invoke("caller"); got != want {
			t.Errorf("%s: with the caller's buffer the C stub reported %s tuples, Go reports %s", tc.flag, got, want)
		}
		if got := invoke("caller_ready"); got != "1" {
			t.Errorf("%s: the caller's buffer's ready word is %s after the drive, want 1", tc.flag, got)
		}
		if got := invoke("refusals"); got != "0" {
			t.Errorf("%s: set_cache's refusals check reported %s, want 0", tc.flag, got)
		}
		// The region is allocated only when the module asks for it, and a
		// malloc that refuses it leaves the header alone: the drive walks,
		// with the same answer.
		if got := invoke("declined"); got != want {
			t.Errorf("%s: with the region refused the C stub reported %s tuples, Go reports %s", tc.flag, got, want)
		}
		if got := invoke("declined_ready"); got != map[string]string{"-DRX_SET_CACHE=1": "-1", "-DRX_SET_CACHE=0": "-2"}[tc.flag] {
			t.Errorf("%s: with the region refused the ready word is %s", tc.flag, got)
		}
	}
}

// TestCStubFallsBackToTheCachePart RUNS the C stub's cache path for a set
// whose split member gets a program sweep, with a malloc that refuses anything
// larger than the answer cache's own part: the stub must hand that part over
// rather than decline the cache, and the drive must still give Go's answer.
func TestCStubFallsBackToTheCachePart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi: the C cache path is not driven here")
	}
	for _, tool := range []string{"go", "wasmtime"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH: the C cache path is not driven here", tool)
		}
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found: the C cache path is not driven here")
	}
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns:     []config.PatternEntry{{Name: "a", Regexp: `foo\w+`}, {Name: "b", Regexp: `a[a-z]*?z`}},
		Sets: []config.SetConfig{{Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true}},
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil || sh.SweepCells == 0 {
		t.Fatalf("shape %+v, %v: the set needs a program sweep", sh, err)
	}
	const n = 20000
	whole, _ := sh.Sizing(n)
	only := config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns)
	if whole <= only {
		t.Fatalf("whole %d, cache part %d: no sweep part to drop", whole, only)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("regexped.yaml", `import_module: demo
wasm_file: re.wasm
output: merged.wasm
stub_file: stubs.h
wasm_merge_path: '`+merge+`'
patterns:
  - name: a
    regexp: 'foo\w+'
  - name: b
    regexp: 'a[a-z]*?z'
sets:
  - name: ov
    patterns: all
    find: scan_ov
    overlapping: true
`)
	write("inc/stdlib.h", "#pragma once\n#include <stddef.h>\nvoid *malloc(size_t);\nvoid *calloc(size_t, size_t);\nvoid free(void *);\n")
	write("guest.c", fmt.Sprintf(`#include "stubs.h"

static unsigned char arena[8 << 20];
static size_t used;
void *malloc(size_t n) {
    size_t at = (used + 7) & ~(size_t)7;
    if (n > %[1]dU || at + n > sizeof arena) return 0;
    used = at + n;
    return arena + at;
}
void *calloc(size_t k, size_t m) {
    unsigned char *p = malloc(k * m);
    if (p) for (size_t i = 0; i < k * m; i++) p[i] = 0;
    return p;
}
void free(void *p) { (void)p; }

static char input[%[2]d];
static rx_ov_scanner_t sc;
static unsigned granted;

static int drive(void) {
    for (size_t i = 0; i < sizeof input; i++) input[i] = i + 1 == sizeof input ? 'z' : 'a';
    used = 0;
    if (scan_ov_init(&sc, input, sizeof input, 0) != 0) return -100;
    rx_set_match_t buf[OV_PATTERN_COUNT];
    int total = 0, got;
    while ((got = scan_ov(&sc, buf, OV_PATTERN_COUNT)) > 0) total += got;
    granted = sc.cache ? sc.cache_words * 4 : 0;
    scan_ov_free(&sc);
    return got < 0 ? got : total;
}

__attribute__((export_name("run")))
int run(void) { return drive(); }

__attribute__((export_name("granted")))
unsigned granted_bytes(void) { drive(); return granted; }
`, only, n))
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
		"-DRX_SET_CACHE=1", "-isystem", "inc", "-o", "guest.wasm", "guest.c", "stubs.c")
	run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
	invoke := func(export string) string {
		t.Helper()
		cmd := exec.Command("wasmtime", "run", "--invoke", export, "merged.wasm")
		cmd.Dir = dir
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wasmtime %s: %v\n%s%s", export, err, out, stderr.String())
		}
		return strings.TrimSpace(string(out))
	}
	if got, want := invoke("run"), strconv.Itoa(n-1); got != want {
		t.Errorf("the C stub reported %s tuples, want %s (one per a, each ending at the z)", got, want)
	}
	if got := invoke("granted"); got != strconv.Itoa(only) {
		t.Errorf("a %s-byte region was handed over, want the cache part's %d (whole %d)", got, only, whole)
	}
}

// TestRustStubFallsBackToTheCachePart RUNS the Rust stub's cache path for a
// set whose split member gets a program sweep, with the whole region's
// reservation forced to fail in the generated source: the stub must hand the
// answer cache's own part over rather than decline the cache, and the drive
// must still give Go's answer.
func TestRustStubFallsBackToTheCachePart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	for _, tool := range []string{"wasmtime", "rustc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH", tool)
		}
	}
	if out, err := exec.Command("rustc", "--print", "target-libdir", "--target", "wasm32-wasip1").Output(); err != nil {
		t.Skip("no wasm32-wasip1 target for rustc")
	} else if _, err := os.Stat(strings.TrimSpace(string(out))); err != nil {
		t.Skip("the wasm32-wasip1 target is not installed")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	cfg := config.BuildConfig{
		Output:       "merged.wasm",
		ImportModule: "demo",
		Patterns:     []config.PatternEntry{{Name: "a", Regexp: `foo\w+`}, {Name: "b", Regexp: `a[a-z]*?z`}},
		Sets: []config.SetConfig{{Name: "ov", Find: "scan_ov",
			Patterns: config.PatternSelector{All: true}, Overlapping: true}},
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil || sh.SweepCells == 0 {
		t.Fatalf("shape %+v, %v: the set needs a program sweep", sh, err)
	}
	const n = 20000
	whole, _ := sh.Sizing(n)
	only := config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns)
	if whole <= only {
		t.Fatalf("whole %d, cache part %d: no sweep part to drop", whole, only)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("regexped.yaml", `import_module: demo
wasm_file: re.wasm
output: merged.wasm
stub_file: stubs.rs
wasm_merge_path: '`+merge+`'
patterns:
  - name: a
    regexp: 'foo\w+'
  - name: b
    regexp: 'a[a-z]*?z'
sets:
  - name: ov
    patterns: all
    find: scan_ov
    overlapping: true
`)
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	raw, err := os.ReadFile(filepath.Join(dir, "stubs.rs"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, p := range [][2]string{
		{"    cache: Vec<u32>,\n", "    pub cache: Vec<u32>,\n"},
		// The whole region refused, as an exhausted allocator refuses it.
		{"let mut had = v.try_reserve_exact(words).is_ok();", "let mut had = false;"},
	} {
		if strings.Count(src, p[0]) != 1 {
			t.Fatalf("the generated stub does not hold %q exactly once", p[0])
		}
		src = strings.Replace(src, p[0], p[1], 1)
	}
	write("stubs.rs", src)
	write("main.rs", fmt.Sprintf(`include!("stubs.rs");
fn main() {
    let mut s = "a".repeat(%d);
    s.push('z');
    let mut it = demo::scan_ov(s.as_bytes(), 0);
    let mut n = 0;
    let mut granted = 0;
    while let Some(m) = it.next() {
        m.unwrap();
        n += 1;
        if it.cache.len() > %d { granted = it.cache.len() * 4; }
    }
    println!("{} {}", n, granted);
}
`, n-1, config.SetOverlapCheckpointHeaderBytes/4))
	run(t, dir, nil, "rustc", "--edition=2021", "--target", "wasm32-wasip1", "-O", "-A", "warnings", "-o", "guest.wasm", "main.rs")
	run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
	cmd := exec.Command("wasmtime", "run", "merged.wasm")
	cmd.Dir = dir
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("wasmtime: %v\n%s%s", err, out, stderr.String())
	}
	if got, want := strings.TrimSpace(string(out)), fmt.Sprintf("%d %d", n-1, only); got != want {
		t.Errorf("tuples and region bytes = %q, want %q (the cache part; whole %d)", got, want, whole)
	}
}

// TestStubsAllocateTheAnswerCacheLazily RUNS the Rust, Go and AssemblyScript
// stubs' overlapping find over a drive that engages the answer cache. Each
// starts with the header alone, its lazy word set, and allocates the region
// only when the module asks for it: the answer must be Go's, and the header's
// `ready` word 1 — a header alone cannot be swept, so 1 says the region was
// handed over. Rust allocates fallibly, and a refused allocation is checked
// too, by forcing the refusal in the generated source: the drive must still
// be Go's answer, walked, with `ready` -1.
func TestStubsAllocateTheAnswerCacheLazily(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs merged modules; skipped in -short")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	bin := filepath.Join(t.TempDir(), "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	want := strconv.Itoa(overlapOracle(t, ovSizingCfg(), cacheDriveInput()))
	// setup writes the config for stub, compiles and generates, and returns
	// the directory and the generated stub's text.
	setup := func(t *testing.T, stub string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		stubType := ""
		if strings.HasSuffix(stub, ".ts") {
			stubType = "stub_type: as\n"
		}
		cfg := `import_module: demo
wasm_file: re.wasm
output: merged.wasm
` + stubType + `stub_file: ` + stub + `
wasm_merge_path: '` + merge + `'
patterns:
  - name: lower
    regexp: '[a-z]+'
  - name: alnum
    regexp: '[a-z0-9]+x?'
  - name: word
    regexp: '\w+'
sets:
  - name: ov
    patterns: all
    find: scan_ov
    overlapping: true
`
		if err := os.WriteFile(filepath.Join(dir, "regexped.yaml"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
		run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
		src, err := os.ReadFile(filepath.Join(dir, stub))
		if err != nil {
			t.Fatal(err)
		}
		return dir, string(src)
	}
	patch := func(t *testing.T, src, old, new string) string {
		t.Helper()
		if strings.Count(src, old) != 1 {
			t.Fatalf("the generated stub does not hold %q exactly once", old)
		}
		return strings.Replace(src, old, new, 1)
	}
	write := func(t *testing.T, dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// runMerged merges guest.wasm with the regexp module and runs it, with
	// args (an --invoke, or nothing for a command), returning stdout.
	runMerged := func(t *testing.T, dir string, args ...string) string {
		t.Helper()
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
		cmd := exec.Command("wasmtime", append(append([]string{"run"}, args...), "merged.wasm")...)
		cmd.Dir = dir
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s%s", err, out, stderr.String())
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("rust", func(t *testing.T) {
		if _, err := exec.LookPath("rustc"); err != nil {
			t.Skip("rustc not on PATH")
		}
		if out, err := exec.Command("rustc", "--print", "target-libdir", "--target", "wasm32-wasip1").Output(); err != nil {
			t.Skip("no wasm32-wasip1 target for rustc")
		} else if _, err := os.Stat(strings.TrimSpace(string(out))); err != nil {
			t.Skip("the wasm32-wasip1 target is not installed")
		}
		for _, tc := range []struct {
			name, ready string
			refuse      bool
		}{{"granted", "1", false}, {"refused", "-1", true}} {
			t.Run(tc.name, func(t *testing.T) {
				dir, src := setup(t, "stubs.rs")
				src = patch(t, src, "    cache: Vec<u32>,\n", "    pub cache: Vec<u32>,\n")
				if tc.refuse {
					src = patch(t, src, "if v.try_reserve_exact(words).is_ok() {", "if false && v.try_reserve_exact(words).is_ok() {")
				}
				write(t, dir, "stubs.rs", src)
				write(t, dir, "main.rs", `include!("stubs.rs");
fn main() {
    let mut s = String::new();
    for _ in 0..2000 { s.push_str(&"a".repeat(50)); s.push(' '); }
    let mut it = demo::scan_ov(s.as_bytes(), 0);
    let mut n = 0;
    while let Some(m) = it.next() { m.unwrap(); n += 1; }
    println!("{} {}", n, it.cache.get(2).map(|w| *w as i32).unwrap_or(-100));
}
`)
				run(t, dir, nil, "rustc", "--edition=2021", "--target", "wasm32-wasip1", "-O", "-A", "warnings", "-o", "guest.wasm", "main.rs")
				if got := runMerged(t, dir); got != want+" "+tc.ready {
					t.Errorf("tuples and ready word = %q, want %q", got, want+" "+tc.ready)
				}
			})
		}
	})

	t.Run("go", func(t *testing.T) {
		dir, _ := setup(t, "stubs.go")
		write(t, dir, "go.mod", "module guest\n\ngo 1.23\n")
		write(t, dir, "main.go", `//go:build wasip1

package main

import (
	"fmt"
	"strings"
)

func main() {
	in := []byte(strings.Repeat(strings.Repeat("a", 50)+" ", 2000))
	it := scan_ov(in, 0)
	n := 0
	for range it.Matches() {
		n++
	}
	if it.Err() != nil {
		fmt.Println("error", it.Err())
		return
	}
	fmt.Println(n, int32(it.cache[2]))
}
`)
		run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm", "GOFLAGS=-mod=mod"}, "go", "build", "-o", "guest.wasm", ".")
		if got := runMerged(t, dir); got != want+" 1" {
			t.Errorf("tuples and ready word = %q, want %q", got, want+" 1")
		}
	})

	t.Run("as", func(t *testing.T) {
		if _, err := exec.LookPath("asc"); err != nil {
			t.Skip("asc not on PATH")
		}
		dir, _ := setup(t, "stubs.ts")
		write(t, dir, "guest.ts", `import { scan_ov } from "./stubs";

export function tuples(): i32 {
    let s = "";
    for (let i = 0; i < 2000; i++) s += "a".repeat(50) + " ";
    const it = scan_ov(String.UTF8.encode(s), 0);
    let n = 0;
    while (it.next() != null) n++;
    if (it.err() != 0) return it.err();
    // The tuple count, or -1000 less a ready word other than 1.
    const ready = load<i32>(it.cache, 8);
    return ready == 1 ? n : -1000 - ready;
}
`)
		run(t, dir, nil, "asc", "guest.ts", "--outFile", "guest.wasm", "--runtime", "stub", "--use", "abort=", "--exportStart", "_initialize")
		if got := runMerged(t, dir, "--invoke", "tuples"); got != want {
			t.Errorf("the AssemblyScript stub reported %s tuples, Go reports %s", got, want)
		}
	})
}

// TestCStubsMergeTwoModulesWithNotes RUNS a merged program of TWO regexp
// modules, each with a pattern that keeps per-search notes, through their
// generated C stubs: each module is named by the import_module its config
// gives it, and each search gets its own block — before, the two shared one
// module name, every stub's setter call bound to one module, and the other
// scanned without notes, quadratic on input like `aaaa…`. Also the one
// runtime test of notes in a MERGED (two-memory) build. A shared name is
// refused by `regexped merge`.
func TestCStubsMergeTwoModulesWithNotes(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := func(name, mod, pattern, fn string) string {
		return "import_module: " + mod + "\nwasm_file: " + name + ".wasm\noutput: merged.wasm\nstub_file: " + name + ".h\n" +
			"wasm_merge_path: '" + merge + "'\npatterns:\n  - name: p\n    regexp: '" + pattern + "'\n    find_func: " + fn + "\n"
	}
	write("a.yaml", cfg("a", "ma", "a*b|a", "ova_find"))
	write("b.yaml", cfg("b", "mb", "x*y|x", "ovb_find"))
	write("inc/stdlib.h", "#pragma once\n#include <stddef.h>\nvoid *malloc(size_t);\nvoid *calloc(size_t, size_t);\nvoid free(void *);\n")
	write("guest.c", cTwoModuleGuest)
	for _, c := range []string{"a.yaml", "b.yaml"} {
		run(t, dir, nil, bin, "compile", "--config="+c)
		run(t, dir, nil, bin, "generate", "--config="+c)
	}
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
		"-DRX_SET_CACHE=1", "-isystem", "inc", "-o", "guest.wasm", "guest.c", "a.c", "b.c")
	run(t, dir, nil, bin, "merge", "--config=a.yaml", "--main=guest.wasm", "a.wasm", "b.wasm")
	for _, export := range []string{"a_notes", "b_notes"} {
		cmd := exec.Command("wasmtime", "run", "--invoke", export, "merged.wasm")
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wasmtime %s: %v\n%s", export, err, out)
		}
		// 100000: the search got its notes; 1: all 8,192 matches came back.
		if got := strings.TrimSpace(string(out)); got != "100001" {
			t.Errorf("%s = %s, want 100001 (notes given, every match found)", export, got)
		}
	}

	// The same two modules under ONE name: refused.
	write("b.yaml", cfg("b", "ma", "x*y|x", "ovb_find"))
	run(t, dir, nil, bin, "compile", "--config=b.yaml")
	cmd := exec.Command(bin, "merge", "--config=a.yaml", "--main=guest.wasm", "a.wasm", "b.wasm")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "both named") {
		t.Errorf("merging two modules named \"ma\": err = %v\n%s", err, out)
	}
}

// TestCStubMergedBacktrackingKeepsMemo: a MERGED build's Backtracking find
// whose every call would burn its whole work budget —
// `(?:a|b)*a(?:a|b){12}c|a` over a run of `a` — trips once, and from then on
// its fallback keeps the memo the C stub allocated in the host's memory, so a
// (state, position) one call ruled out stays ruled out in the next. Without
// it each call re-walks the rest of the input: 64 KB takes over a minute, and
// the timeout is the verdict. Also asserts the stub did allocate the memo.
func TestCStubMergedBacktrackingKeepsMemo(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("bt.yaml", "import_module: mbt\nwasm_file: bt.wasm\noutput: merged.wasm\nstub_file: bt.h\n"+
		"wasm_merge_path: '"+merge+"'\npatterns:\n  - name: p\n    regexp: '(?:a|b)*a(?:a|b){12}c|a'\n    find_func: bt_find\n")
	write("inc/stdlib.h", "#pragma once\n#include <stddef.h>\nvoid *malloc(size_t);\nvoid *calloc(size_t, size_t);\nvoid free(void *);\n")
	write("guest.c", cBTMemoGuest)
	run(t, dir, nil, bin, "compile", "--config=bt.yaml")
	run(t, dir, nil, bin, "generate", "--config=bt.yaml")
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
		"-DRX_SET_CACHE=1", "-isystem", "inc", "-o", "guest.wasm", "guest.c", "bt.c")
	run(t, dir, nil, bin, "merge", "--config=bt.yaml", "--main=guest.wasm", "bt.wasm")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wasmtime", "run", "--invoke", "bt_memo", "merged.wasm")
	cmd.Dir = dir
	out, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatal("the drive did not finish in 60 s: quadratic, the tripped search kept no memo")
	}
	if err != nil {
		t.Fatalf("wasmtime: %v\n%s", err, out)
	}
	// 100000: the stub gave the tripped search its memo; 1: every match came back.
	if got := strings.TrimSpace(string(out)); got != "100001" {
		t.Errorf("bt_memo = %s, want 100001 (memo given, every match found)", got)
	}
}

// TestCStubNotesInCallersBuffer: the documented allocator-free C build
// (-nostdlib -DRX_SET_CACHE=0, so RX_SEARCH_NOTES 0) hands its iterators and
// scanners their notes and Backtracking memo through `<func>_set_notes`, a
// static buffer sized by `<func>_notes_bytes`. Three drives that are quadratic
// without them, 64 KB each: a find whose every call reads to the end (notes),
// a Backtracking find whose every call burns its budget (memo), and a set
// whose split member keeps notes in its own block. Each must finish within the
// timeout, find every match, and have its block pointing INTO the caller's
// buffer.
// TestCSetNotesSliceOrder pins where each block's notes and memo sit among a
// set scanner's caller-buffer slices: in block order, a block's notes before
// its memo, a block with neither taking no slice. No compiled set has a block
// with both today (a split member keeps notes OR a memo), which is why this is
// checked on the helper and not through a generated stub.
func TestCSetNotesSliceOrder(t *testing.T) {
	blocks := []compile.SearchSize{
		{NotesBytes: 1},
		{},
		{NotesBytes: 2, BTMemoBytes: 3},
		{BTMemoBytes: 4},
	}
	if got, want := cSetNotesSlices(blocks), []int{1, 2, 3, 4}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("slices %v, want %v", got, want)
	}
	for _, c := range []struct {
		k    int
		memo bool
		want int
	}{{0, false, 0}, {2, false, 1}, {2, true, 2}, {3, true, 3}} {
		if got := cSetNotesSlice(blocks, c.k, c.memo); got != c.want {
			t.Errorf("block %d memo=%v: slice %d, want %d", c.k, c.memo, got, c.want)
		}
	}
}

func TestCStubNotesInCallersBuffer(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("regexped.yaml", `import_module: given
wasm_file: re.wasm
output: merged.wasm
stub_file: stubs.h
wasm_merge_path: '`+merge+`'
patterns:
  - name: overrun
    regexp: 'a*b|a'
    find_func: ov_find
  - name: bt
    regexp: '(?:a|b)*a(?:a|b){12}c|a'
    find_func: bt_find
  - name: member
    regexp: 'foo\w+bar|foo'
  - name: aws
    regexp: 'AKIA[A-Z0-9]{16}'
sets:
  - name: s
    patterns: [member, aws]
    find: scan_s
`)
	write("guest.c", strings.NewReplacer("NOTES_W", strconv.Itoa(abi.SearchNotesOff/4),
		"MEMO_W", strconv.Itoa(abi.SearchBTMemoOff/4)).Replace(cGivenNotesGuest))
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
		"-DRX_SET_CACHE=0", "-o", "guest.wasm", "guest.c", "stubs.c")
	run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
	for _, export := range []string{"given_notes", "given_memo", "given_set"} {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		cmd := exec.CommandContext(ctx, "wasmtime", "run", "--invoke", export, "merged.wasm")
		cmd.Dir = dir
		out, err := cmd.Output()
		timedOut := ctx.Err() != nil
		cancel()
		if timedOut {
			t.Fatalf("%s did not finish in 60 s: quadratic, the caller's buffer was not used", export)
		}
		if err != nil {
			t.Fatalf("wasmtime %s: %v\n%s", export, err, out)
		}
		// 100000: the block points into the caller's buffer; 1: every match.
		if got := strings.TrimSpace(string(out)); got != "100001" {
			t.Errorf("%s = %s, want 100001 (the caller's buffer used, every match found)", export, got)
		}
	}
}

// cGivenNotesGuest drives the three scans of TestCStubNotesInCallersBuffer
// with no allocator at all, each with a static buffer handed over.
const cGivenNotesGuest = `#include "stubs.h"

#define N 65536
static char in[N];
static unsigned char buf[1 << 20];
static rx_ov_find_iter_t fi;
static rx_bt_find_iter_t bi;
static rx_s_scanner_t sc;

static unsigned word(const unsigned long long *blk, int w) { return ((const unsigned *)blk)[w]; }

__attribute__((export_name("given_notes")))
int given_notes(void) {
    for (int i = 0; i < N; i++) in[i] = 'a';
    if (ov_find_notes_bytes(N) == 0 || ov_find_notes_bytes(N) > sizeof buf) return -10;
    ov_find_init(&fi, in, N, 0);
    if (ov_find_set_notes(&fi, buf, 1) != RX_ERR_RANGE) return -11;
    if (ov_find_set_notes(&fi, buf, sizeof buf) != 0) return -12;
    rx_match_t m;
    int n = 0, r;
    while ((r = ov_find_next(&fi, &m)) == 1) n++;
    if (r != 0) return r;
    int used = word(fi.search, NOTES_W) == (unsigned)(size_t)buf && fi.notes == 0;
    ov_find_free(&fi);
    return used * 100000 + (n == N ? 1 : 0);
}

__attribute__((export_name("given_memo")))
int given_memo(void) {
    for (int i = 0; i < N; i++) in[i] = 'a';
    if (bt_find_notes_bytes(N) == 0 || bt_find_notes_bytes(N) > sizeof buf) return -10;
    bt_find_init(&bi, in, N, 0);
    if (bt_find_set_notes(&bi, buf, sizeof buf) != 0) return -12;
    rx_match_t m;
    int n = 0, r;
    while ((r = bt_find_next(&bi, &m)) == 1) n++;
    if (r != 0) return r;
    int used = word(bi.search, MEMO_W) == (unsigned)(size_t)buf && bi.btmemo == 0;
    bt_find_free(&bi);
    return used * 100000 + (n == N ? 1 : 0);
}

__attribute__((export_name("given_set")))
int given_set(void) {
    int len = N / 3 * 3;
    for (int i = 0; i < len; i++) in[i] = "foo"[i % 3];
    if (scan_s_notes_bytes(len) == 0 || scan_s_notes_bytes(len) > sizeof buf) return -10;
    scan_s_init(&sc, in, len, 0);
    if (scan_s_set_notes(&sc, buf, sizeof buf) != 0) return -12;
    rx_set_match_t out[S_PATTERN_COUNT];
    int n = 0, got;
    while ((got = scan_s(&sc, out, S_PATTERN_COUNT)) > 0) n += got;
    if (got < 0) return got;
    int used = 0;
    for (int k = 0; k < (int)(sizeof sc.blocks / sizeof sc.blocks[0]); k++)
        if (word(sc.blocks[k], NOTES_W) == (unsigned)(size_t)buf && sc.notes[k] == 0) used = 1;
    scan_s_free(&sc);
    return used * 100000 + (n == len / 3 ? 1 : 0);
}
`

// cBTMemoGuest drives the Backtracking find over 64 KB of `a`, one match per
// byte, and reports whether the search got a memo. Measured at 32 KB: 0.5 s
// with the memo, 24 s without.
const cBTMemoGuest = `#include "bt.h"

static unsigned char arena[64 << 20];
static size_t used;
void *malloc(size_t n) { size_t at = (used + 7) & ~(size_t)7; if (at + n > sizeof arena) return 0; used = at + n; return arena + at; }
void *calloc(size_t n, size_t m) { unsigned char *p = malloc(n * m); if (p) for (size_t i = 0; i < n * m; i++) p[i] = 0; return p; }
void free(void *p) { (void)p; }

#define N 65536
static char in[N];
static rx_bt_find_iter_t it;

__attribute__((export_name("bt_memo")))
int bt_memo(void) {
    for (int i = 0; i < N; i++) in[i] = 'a';
    rx_match_t m;
    bt_find_init(&it, in, N, 0);
    int n = 0, r;
    while ((r = bt_find_next(&it, &m)) == 1) {
        if (m.start != n || m.end != n + 1) return -1;
        n++;
    }
    if (r != 0) return r;
    int got = it.btmemo != 0;
    bt_find_free(&it);
    return got * 100000 + (n == N ? 1 : 0);
}
`

// cTwoModuleGuest drives one notes-keeping find of each module over 8 KB that
// makes every call read to the end, and reports whether the search got notes.
const cTwoModuleGuest = `#include "a.h"
#include "b.h"

static unsigned char arena[16 << 20];
static size_t used;
void *malloc(size_t n) { size_t at = (used + 7) & ~(size_t)7; if (at + n > sizeof arena) return 0; used = at + n; return arena + at; }
void *calloc(size_t n, size_t m) { unsigned char *p = malloc(n * m); if (p) for (size_t i = 0; i < n * m; i++) p[i] = 0; return p; }
void free(void *p) { (void)p; }

#define N 8192
static char in[N];
static rx_ova_find_iter_t ia;
static rx_ovb_find_iter_t ib;

__attribute__((export_name("a_notes")))
int a_notes(void) {
    for (int i = 0; i < N; i++) in[i] = 'a';
    rx_match_t m;
    ova_find_init(&ia, in, N, 0);
    int n = 0; while (ova_find_next(&ia, &m) == 1) n++;
    int got = ia.notes != 0;
    ova_find_free(&ia);
    return got * 100000 + (n == N ? 1 : 0);
}

__attribute__((export_name("b_notes")))
int b_notes(void) {
    for (int i = 0; i < N; i++) in[i] = 'x';
    rx_match_t m;
    ovb_find_init(&ib, in, N, 0);
    int n = 0; while (ovb_find_next(&ib, &m) == 1) n++;
    int got = ib.notes != 0;
    ovb_find_free(&ib);
    return got * 100000 + (n == N ? 1 : 0);
}
`

// cCacheGuest drives the overlapping set over the same input cacheDriveInput
// builds, and reports the tuple count or the header's ready word.
const cCacheGuest = `#include "stubs.h"

static unsigned char arena[8 << 20];
static size_t used;
/* Above it malloc refuses, as an exhausted heap does. */
static size_t refuse_over = (size_t)-1;
void *malloc(size_t n) {
    size_t at = (used + 7) & ~(size_t)7;
    if (n > refuse_over || at + n > sizeof arena) return 0;
    used = at + n;
    return arena + at;
}
void free(void *p) { (void)p; }

#define RUN 50
#define UNITS 2000
static char input[(RUN + 1) * UNITS];
/* static: zeroed without a memset call, which a -nostdlib guest cannot link. */
static rx_ov_scanner_t sc;
static unsigned ready_word = 0xFFFFFFFFu;

static int drive(void) {
    for (size_t i = 0; i < sizeof input; i++) input[i] = (i % (RUN + 1)) == RUN ? ' ' : 'a';
    used = 0;
    if (scan_ov_init(&sc, input, sizeof input, 0) != 0) return -100;
    rx_set_match_t buf[OV_PATTERN_COUNT];
    int total = 0, got;
    while ((got = scan_ov(&sc, buf, OV_PATTERN_COUNT)) > 0) total += got;
    /* The region the module asked for, else the header handed over alone. */
    ready_word = sc.cache ? sc.cache[2] : sc.cache_words ? sc.cache_hdr[2] : 0xFFFFFFFEu;
    scan_ov_free(&sc);
    return got < 0 ? got : total;
}

__attribute__((export_name("run")))
int run(void) { return drive(); }

__attribute__((export_name("ready")))
unsigned ready(void) { drive(); return ready_word; }

/* The same drive with the region refused: the module walks. */
__attribute__((export_name("declined")))
int declined(void) { refuse_over = 4096; int r = drive(); refuse_over = (size_t)-1; return r; }

__attribute__((export_name("declined_ready")))
unsigned declined_ready(void) { declined(); return ready_word; }

/* The caller's own buffer, handed over with _set_cache: the -nostdlib route. */
static unsigned char cmem[4 << 20];

static int drive_caller(void) {
    for (size_t i = 0; i < sizeof input; i++) input[i] = (i % (RUN + 1)) == RUN ? ' ' : 'a';
    used = 0;
    size_t need = scan_ov_cache_bytes(sizeof input);
    if (need == 0 || need > sizeof cmem) return -200;
    if (scan_ov_init(&sc, input, sizeof input, 0) != 0) return -100;
    if (scan_ov_set_cache(&sc, cmem, sizeof cmem) != 0) return -300;
    rx_set_match_t buf[OV_PATTERN_COUNT];
    int total = 0, got;
    while ((got = scan_ov(&sc, buf, OV_PATTERN_COUNT)) > 0) total += got;
    scan_ov_free(&sc);
    return got < 0 ? got : total;
}

__attribute__((export_name("caller")))
int caller(void) { return drive_caller(); }

__attribute__((export_name("caller_ready")))
unsigned caller_ready(void) {
    drive_caller();
    return (unsigned)cmem[8] | (unsigned)cmem[9] << 8 | (unsigned)cmem[10] << 16 | (unsigned)cmem[11] << 24;
}

/* The refusals: a short buffer and a null one change nothing, and an input
   past the i32 range needs no buffer. 0 when every one held. */
__attribute__((export_name("refusals")))
int refusals(void) {
    size_t need = scan_ov_cache_bytes(sizeof input);
    if (scan_ov_set_cache(0, cmem, sizeof cmem) != RX_ERR_NULL_ARG) return 1;
    if (scan_ov_init(&sc, input, sizeof input, 0) != 0) return 2;
    unsigned *own = sc.cache;
    if (scan_ov_set_cache(&sc, cmem, need - 1) != RX_ERR_RANGE) return 3;
    if (scan_ov_set_cache(&sc, 0, need) != RX_ERR_NULL_ARG) return 4;
    if (sc.cache != own) return 5;
    scan_ov_free(&sc);
    if (scan_ov_cache_bytes((size_t)0x80000000u) != 0) return 6;
    if (scan_ov_init(&sc, input, 0, 0) != 0) return 7;
    if (scan_ov_cache_bytes(0) == 0) return 8;
    scan_ov_free(&sc);
    return 0;
}
`

// TestCInitAcceptsNullEmptyInput: (NULL, 0) is C's usual spelling of an empty
// buffer, and every _init takes it as the empty input — a find, a find with
// search notes, a groups scan and a set scanner — while NULL with a length is
// still RX_ERR_NULL_ARG.
func TestCInitAcceptsNullEmptyInput(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a merged module; skipped in -short")
	}
	clang := wasiClang(t)
	if clang == "" {
		t.Skip("no clang that targets wasm32-wasi")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("regexped.yaml", `import_module: nulls
wasm_file: re.wasm
output: merged.wasm
stub_file: stubs.h
wasm_merge_path: '`+merge+`'
patterns:
  - {name: star, regexp: 'a*', find_func: star_find}
  - {name: overrun, regexp: 'a*b|a', find_func: ov_find}
  - {name: grp, regexp: '(a*)', groups_func: grp}
sets:
  - {name: s, patterns: [star], find: scan_s}
`)
	write("guest.c", `#include "stubs.h"
__attribute__((export_name("nulls")))
int nulls(void) {
    rx_star_find_iter_t a; rx_ov_find_iter_t b; rx_grp_iter_t g; rx_s_scanner_t s;
    rx_match_t m; rx_group_t gs[GRP_GROUPS]; rx_set_match_t sm[4];
    if (star_find_init(&a, 0, 0, 0) != 0) return 1;
    if (star_find_next(&a, &m) != 1 || m.start != 0 || m.end != 0) return 2;
    if (ov_find_init(&b, 0, 0, 0) != 0) return 3;
    if (ov_find_next(&b, &m) != 0) return 4;
    ov_find_free(&b);
    if (grp_init(&g, 0, 0, 0) != 0) return 5;
    if (grp_next(&g, gs) != 1 || gs[1].start != 0) return 6;
    if (scan_s_init(&s, 0, 0, 0) != 0) return 7;
    if (scan_s(&s, sm, 4) != 1) return 8;
    scan_s_free(&s);
    if (star_find_init(&a, 0, 3, 0) != RX_ERR_NULL_ARG) return 9;
    if (scan_s_init(&s, 0, 3, 0) != RX_ERR_NULL_ARG) return 10;
    return 0;
}
`)
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry",
		"-DRX_SET_CACHE=0", "-o", "guest.wasm", "guest.c", "stubs.c")
	run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "re.wasm")
	cmd := exec.Command("wasmtime", "run", "--invoke", "nulls", "merged.wasm")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("wasmtime: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "0" {
		t.Errorf("nulls = %s, want 0 (the failing step's number otherwise)", got)
	}
}
