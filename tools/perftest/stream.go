package main

// -stream-fuel: every `find` case's whole drive (all matches) through its
// STREAMING find_func, the input pushed in chunks of 64 B … 64 KB, against
// the whole-input drive of the ordinary find export (one call per match, as a
// stub iterates). Fuel counts the module's instructions only: what the stub
// does in the host (copying a chunk into the input buffer, moving kept
// bytes) is not counted, nor is the search block's upkeep on the whole-input
// side. Each drive's matches are compared with the whole-input drive's; a
// difference fails the run.

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/searchblock"
	"github.com/qrdl/regexped/internal/streamstub"
)

var streamFuelFlag = flag.Bool("stream-fuel", false, "measure the fuel of every find case's whole drive through its STREAMING find_func at chunks of 64 B … 64 KB, against the whole-input find drive")

var streamChunks = []int{64, 256, 1024, 4096, 16384, 65536}

// fuelInstance is a standalone module in a fuel-counting store.
type fuelInstance struct {
	store *wasmtime.Store
	inst  *wasmtime.Instance
	mem   *wasmtime.Memory
	fns   map[string]*wasmtime.Func
	cur   int32
}

func newFuelInstance(engine *wasmtime.Engine, w []byte, top int64) (*fuelInstance, error) {
	mod, err := wasmtime.NewModule(engine, w)
	if err != nil {
		return nil, err
	}
	fi := &fuelInstance{store: wasmtime.NewStore(engine), fns: map[string]*wasmtime.Func{}}
	if err := fi.store.SetFuel(fuelBudget); err != nil {
		return nil, err
	}
	if fi.inst, err = wasmtime.NewInstance(fi.store, mod, nil); err != nil {
		return nil, err
	}
	fi.mem = fi.inst.GetExport(fi.store, "memory").Memory()
	fi.cur = int32((top + 65535) &^ 65535) //nolint:gosec // a small table top
	return fi, nil
}

func (fi *fuelInstance) fuel() uint64 {
	f, _ := fi.store.GetFuel()
	return f
}

// streamstub.Module.
func (fi *fuelInstance) Mem() []byte { return fi.mem.UnsafeData(fi.store) }

func (fi *fuelInstance) Call(fn string, args ...int32) (int64, error) {
	f := fi.fns[fn]
	if f == nil {
		if f = fi.inst.GetFunc(fi.store, fn); f == nil {
			return 0, fmt.Errorf("no export %s", fn)
		}
		fi.fns[fn] = f
	}
	in := make([]interface{}, len(args))
	for i, a := range args {
		in[i] = a
	}
	r, err := wcall(f, fi.store, in...)
	if err != nil {
		return 0, err
	}
	switch v := r.(type) {
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	}
	return 0, fmt.Errorf("%s: result %T", fn, r)
}

func (fi *fuelInstance) alloc(n int) (int32, error) {
	at := (fi.cur + 7) &^ 7
	end := int64(at) + int64(n)
	if have := int64(fi.mem.DataSize(fi.store)); end > have {
		if _, err := fi.mem.Grow(fi.store, uint64((end-have+65535)/65536)); err != nil {
			return 0, err
		}
	}
	fi.cur = int32(end) //nolint:gosec // a drive's region
	return at, nil
}

// wholeDrive is the ordinary find export's drive over input: its fuel and
// matches (Go's FindAll rule: an empty match right after the previous one is
// skipped).
func wholeDrive(engine *wasmtime.Engine, pattern, input string) (uint64, [][2]int, error) {
	re := config.PatternEntry{Regexp: pattern, FindFunc: "find"}
	w, _, sizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{re}, tableBase, true, 0, withMode(compile.CompileOptions{}))
	if err != nil {
		return 0, nil, err
	}
	fi, err := newFuelInstance(engine, w, tableBase)
	if err != nil {
		return 0, nil, err
	}
	copy(fi.Mem()[inputBase:], input)
	sb, err := newSearchBlock(fi.store, fi.inst, fi.mem, len(input), searchblock.Of(sizes["find"]))
	if err != nil {
		return 0, nil, err
	}
	fn := fi.inst.GetFunc(fi.store, "find")
	sb.begin(fi.store)
	var got [][2]int
	prevEnd := -1
	used := uint64(0)
	for from := 0; from <= len(input); {
		sb.before(fi.store)
		before := fi.fuel()
		r, err := wcall(fn, fi.store, inputBase, int32(len(input)), int32(from)) //nolint:gosec // a test input
		used += before - fi.fuel()
		if err != nil {
			return 0, nil, err
		}
		if sb != nil {
			if err := sb.blocks.After(sb.data(fi.store)); err != nil {
				return 0, nil, err
			}
		}
		v := r.(int64)
		if v < 0 {
			if v != -1 {
				return 0, nil, fmt.Errorf("find answered %d", v)
			}
			break
		}
		s, e := int(v>>32), int(uint32(v))
		if s == e {
			if s != prevEnd {
				got = append(got, [2]int{s, e})
			}
			from = e + stepOver(input, e)
			prevEnd = e
			continue
		}
		got = append(got, [2]int{s, e})
		from, prevEnd = e, e
	}
	return used, got, nil
}

// stepOver is the bytes Go's FindAll steps over after an empty match at at.
func stepOver(input string, at int) int {
	if !*unicodeFlag || at >= len(input) {
		return 1
	}
	_, w := utf8.DecodeRuneInString(input[at:])
	return w
}

// streamCompiled is a pattern's streaming find_func.
type streamCompiled struct {
	w    []byte
	top  int64
	size compile.StreamSize
}

func compileStreamFind(pattern string) (*streamCompiled, string, error) {
	u, err := config.ParseMemorySize("1GiB")
	if err != nil {
		return nil, "", err
	}
	re := config.PatternEntry{Regexp: pattern, FindFunc: "sfind",
		Streaming: config.StreamingConfig{On: true, UnboundedBuffer: u}}
	w, top, sizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{re}, tableBase, true, 0, withMode(compile.CompileOptions{}))
	if err != nil {
		for _, why := range []string{"not built yet", "max_states"} {
			if strings.Contains(err.Error(), why) {
				return nil, why, nil
			}
		}
		return nil, "", err
	}
	if sizes["sfind"].Stream == nil {
		return nil, "", errors.New("no StreamSize")
	}
	return &streamCompiled{w: w, top: top, size: *sizes["sfind"].Stream}, "", nil
}

// streamDrive pushes input in chunks of c bytes and drains after each push:
// the fuel and the matches.
func streamDrive(engine *wasmtime.Engine, sc *streamCompiled, input string, c int) (uint64, [][2]int, error) {
	fi, err := newFuelInstance(engine, sc.w, sc.top)
	if err != nil {
		return 0, nil, err
	}
	start := fi.fuel()
	s, err := streamstub.OpenFind(fi, "sfind", sc.size, fi.alloc, streamstub.FindOptions{})
	if err != nil {
		return 0, nil, err
	}
	var got [][2]int
	drain := func() (bool, error) {
		for {
			o, r, err := s.Step()
			if err != nil {
				return false, err
			}
			switch o.Kind {
			case streamstub.Match:
				got = append(got, [2]int{int(r.Start), int(r.End)})
			case streamstub.Done:
				return true, nil
			default:
				return false, nil
			}
		}
	}
	in := []byte(input)
	for off := 0; off < len(in); off += c {
		rest := in[off:min(off+c, len(in))]
		for len(rest) > 0 {
			n, complete, err := s.Push(rest)
			if err != nil {
				return 0, nil, err
			}
			if complete {
				break
			}
			rest = rest[n:]
			if _, err := drain(); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := s.Finish(); err != nil {
		return 0, nil, err
	}
	if done, err := drain(); err != nil || !done {
		return 0, nil, fmt.Errorf("after finish: done=%v err=%v", done, err)
	}
	return start - fi.fuel(), got, nil
}

// runStreamFuel prints the table and the summary; false on a failure.
func runStreamFuel(engine *wasmtime.Engine) bool {
	ok := true
	extra := make([][]float64, len(streamChunks))
	fmt.Printf("%-34s %-22s %8s %7s %9s", "case", "input", "bytes", "matches", "whole f/B")
	for _, c := range streamChunks {
		fmt.Printf(" %9s", fmtChunk(c))
	}
	fmt.Println()
	for _, tc := range tests {
		if tc.mode != find {
			continue
		}
		wcallCase = tc.name
		sc, why, err := compileStreamFind(tc.pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: stream compile: %v\n", tc.name, err)
			ok = false
			continue
		}
		for _, in := range tc.inputs {
			fmt.Printf("%-34s %-22s %8d", tc.name, in.label, len(in.value))
			wf, want, err := wholeDrive(engine, tc.pattern, in.value)
			if err != nil {
				fmt.Printf("  whole drive: %v\n", err)
				ok = false
				continue
			}
			fmt.Printf(" %7d %9.2f", len(want), float64(wf)/float64(max(len(in.value), 1)))
			if sc == nil {
				fmt.Printf("  skipped: %s\n", why)
				continue
			}
			for k, c := range streamChunks {
				sf, got, err := streamDrive(engine, sc, in.value, c)
				switch {
				case err != nil:
					fmt.Printf("  %s: %v", fmtChunk(c), err)
					ok = false
				case !slices.Equal(got, want):
					fmt.Printf("  %s: %d matches, whole %d (first diff %v)", fmtChunk(c), len(got), len(want), firstDiff(got, want))
					ok = false
				default:
					d := 100 * (float64(sf) - float64(wf)) / float64(wf)
					extra[k] = append(extra[k], d)
					fmt.Printf(" %+8.1f%%", d)
				}
			}
			fmt.Println()
		}
	}
	fmt.Printf("\nStream drive's extra fuel against the whole-input find drive, over %d rows:\n", len(extra[0]))
	fmt.Printf("| chunk | p50 | min | max |\n|---|---|---|---|\n")
	for k, c := range streamChunks {
		xs := slices.Clone(extra[k])
		if len(xs) == 0 {
			continue
		}
		slices.Sort(xs)
		fmt.Printf("| %s | %+.1f%% | %+.1f%% | %+.1f%% |\n", fmtChunk(c), xs[len(xs)/2], xs[0], xs[len(xs)-1])
	}
	return ok
}

func fmtChunk(c int) string {
	if c >= 1024 {
		return fmt.Sprintf("%d KB", c/1024)
	}
	return fmt.Sprintf("%d B", c)
}

func firstDiff(a, b [][2]int) string {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return fmt.Sprintf("#%d %v vs %v", i, a[i], b[i])
		}
	}
	return "length"
}

var (
	streamColFlag    = flag.Bool("stream", false, "the stream column: every find case's whole drive through its streaming find_func at 4 KB chunks beside the whole-input find drive, fuel; one line per input, the form baseline_stream.txt keeps")
	compareStreamCol = flag.String("compare-stream", "", "compare the stream column against a baseline file (-stream's output); exit 1 on any fuel difference")
)

// streamColumn is -stream's table: case, input, bytes, the whole-input
// drive's fuel and the 4 KB stream drive's, tab-separated. false on a
// failure (a compile error, matches that differ).
func streamColumn(engine *wasmtime.Engine) ([]string, bool) {
	ok := true
	var lines []string
	for _, tc := range tests {
		if tc.mode != find {
			continue
		}
		wcallCase = tc.name
		sc, why, err := compileStreamFind(tc.pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: stream compile: %v\n", tc.name, err)
			ok = false
			continue
		}
		for _, in := range tc.inputs {
			wf, want, err := wholeDrive(engine, tc.pattern, in.value)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s %s: whole drive: %v\n", tc.name, in.label, err)
				ok = false
				continue
			}
			sf := "skipped: " + why
			if sc != nil {
				f, got, err := streamDrive(engine, sc, in.value, 4096)
				switch {
				case err != nil:
					fmt.Fprintf(os.Stderr, "%s %s: stream drive: %v\n", tc.name, in.label, err)
					ok = false
					continue
				case !slices.Equal(got, want):
					fmt.Fprintf(os.Stderr, "%s %s: %d matches, whole %d (first diff %v)\n", tc.name, in.label, len(got), len(want), firstDiff(got, want))
					ok = false
					continue
				}
				sf = fmt.Sprintf("%d\t%+.1f%%", f, 100*(float64(f)-float64(wf))/float64(wf))
			}
			lines = append(lines, fmt.Sprintf("%s\t%s\t%d\t%d\t%s", tc.name, in.label, len(in.value), wf, sf))
		}
	}
	return lines, ok
}

// runStreamColumn prints -stream's table, or compares it with a baseline.
func runStreamColumn(engine *wasmtime.Engine, baseline string) bool {
	lines, ok := streamColumn(engine)
	if baseline == "" {
		fmt.Println("case\tinput\tbytes\twhole fuel\tstream 4K fuel\tstream vs whole")
		for _, l := range lines {
			fmt.Println(l)
		}
		return ok
	}
	data, err := os.ReadFile(baseline)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	want := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n")[1:] {
		f := strings.SplitN(l, "\t", 3)
		if len(f) == 3 {
			want[f[0]+"\t"+f[1]] = f[2]
		}
	}
	// An exact match is claimed only for a comparison that happened: a run or
	// a baseline with no rows is a failure, and so is a baseline row the run
	// did not measure (a case removed, or left out by PERFTEST_FILTER).
	if len(lines) == 0 {
		fmt.Println("NO ROWS: the run measured no stream row (PERFTEST_FILTER selects no find case?)")
		return false
	}
	if len(want) == 0 {
		fmt.Printf("NO ROWS: %s holds no baseline row\n", baseline)
		return false
	}
	diffs := 0
	ran := map[string]bool{}
	for _, l := range lines {
		f := strings.SplitN(l, "\t", 3)
		key := f[0] + "\t" + f[1]
		ran[key] = true
		if w, has := want[key]; !has || w != f[2] {
			fmt.Printf("DIFF %s %s: %s, baseline %s\n", f[0], f[1], f[2], w)
			diffs++
		}
	}
	var missing []string
	for key := range want {
		if !ran[key] {
			missing = append(missing, key)
		}
	}
	slices.Sort(missing)
	for _, key := range missing {
		fmt.Printf("MISSING %s: in the baseline, not measured by this run\n", strings.ReplaceAll(key, "\t", " "))
		diffs++
	}
	if diffs == 0 && ok {
		fmt.Println("STREAM FUEL IDENTICAL")
	}
	return ok && diffs == 0
}
