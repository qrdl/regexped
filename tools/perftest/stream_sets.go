package main

// -stream-fuel-sets: every set case's whole `find` drive (all matches),
// `scan_any` and `scan_all` through its STREAMING set exports, the input
// pushed in chunks of 4 KB and 64 KB, against the whole-input set exports (the
// `find` drive host-driven, one call per position, as perftest's set rows
// drive it; the scan pair one call). Fuel counts the module's instructions
// only. The streaming find's matches are compared with each member's Go
// FindAll; a difference fails the run. The module sizes of both are printed.

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/streamstub"
	"github.com/qrdl/regexped/internal/utils"
)

var streamFuelSetsFlag = flag.Bool("stream-fuel-sets", false, "measure the fuel of every set case's STREAMING find, scan_any and scan_all at chunks of 4 KB and 64 KB, against the whole-input set exports")

var setStreamChunks = []int{4096, 65536}

// setScanFuel is the whole-input scan export's fuel over input: one call.
func setScanFuel(engine *wasmtime.Engine, sc setTestCase, input string, any bool) (uint64, int, error) {
	entries := make([]config.PatternEntry, len(sc.patterns))
	for i, p := range sc.patterns {
		entries[i] = config.PatternEntry{Regexp: p}
	}
	set := config.SetConfig{Name: "s", Patterns: config.PatternSelector{All: true}}
	name := "s_scan_all"
	if any {
		set.ScanAny, name = "s_scan_any", "s_scan_any"
	} else {
		set.ScanAll = name
	}
	w, top, err := compile.CompileFile(config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{set}}, "")
	if err != nil {
		return 0, 0, err
	}
	if t, err := utils.ParseDataSectionBytes(w); err == nil && t > top {
		top = t
	}
	fi, err := newFuelInstance(engine, w, top)
	if err != nil {
		return 0, 0, err
	}
	in, err := fi.alloc(len(input) + 16)
	if err != nil {
		return 0, 0, err
	}
	copy(fi.Mem()[in:], input)
	f := fi.inst.GetFunc(fi.store, name)
	start := fi.fuel()
	args := []interface{}{in, int32(len(input)), int32(0)} //nolint:gosec // a bench input
	if !any && len(f.Type(fi.store).Params()) == 4 {
		out, err := fi.alloc((len(sc.patterns) + 63) / 64 * 8)
		if err != nil {
			return 0, 0, err
		}
		args = append(args, out)
	}
	if _, err := wcall(f, fi.store, args...); err != nil {
		return 0, 0, err
	}
	return start - fi.fuel(), len(w), nil
}

// setStreamCompiled is a set case's streaming module.
type setStreamCompiled struct {
	w     []byte
	top   int64
	sizes map[string]compile.SearchSize
}

func compileSetStream(sc setTestCase) (*setStreamCompiled, error) {
	entries := make([]config.PatternEntry, len(sc.patterns))
	for i, p := range sc.patterns {
		entries[i] = config.PatternEntry{Regexp: p}
	}
	u, err := config.ParseMemorySize("1GiB")
	if err != nil {
		return nil, err
	}
	set := config.SetConfig{Name: "s", Patterns: config.PatternSelector{All: true}, Find: "s_find", ScanAny: "s_scan_any", ScanAll: "s_scan_all",
		Streaming: config.StreamingConfig{On: true, UnboundedBuffer: u}}
	w, top, sizes, err := compile.CompileFileWithSearchSizes(config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{set}})
	if err != nil {
		return nil, err
	}
	return &setStreamCompiled{w: w, top: top, sizes: sizes}, nil
}

// findDrive pushes input in chunks of c and drains after each push: the
// fuel, and each member's matches.
func (ssc *setStreamCompiled) findDrive(engine *wasmtime.Engine, input string, c int) (uint64, map[int][][2]int, error) {
	fi, err := newFuelInstance(engine, ssc.w, ssc.top)
	if err != nil {
		return 0, nil, err
	}
	start := fi.fuel()
	s, err := streamstub.OpenFind(fi, "s_find", *ssc.sizes["s_find"].Stream, fi.alloc, streamstub.FindOptions{})
	if err != nil {
		return 0, nil, err
	}
	got := map[int][][2]int{}
	drain := func() (bool, error) {
		for {
			o, r, err := s.Step()
			if err != nil {
				return false, err
			}
			switch o.Kind {
			case streamstub.Match:
				got[int(r.ID)] = append(got[int(r.ID)], [2]int{int(r.Start), int(r.End)})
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

// oneShotDrive pushes input in chunks of c into the one-shot export name:
// the fuel and the ids answered.
func (ssc *setStreamCompiled) oneShotDrive(engine *wasmtime.Engine, name, input string, c int) (uint64, []int, error) {
	fi, err := newFuelInstance(engine, ssc.w, ssc.top)
	if err != nil {
		return 0, nil, err
	}
	start := fi.fuel()
	s, err := streamstub.Open(fi, name, *ssc.sizes[name].Stream, fi.alloc, streamstub.Options{})
	if err != nil {
		return 0, nil, err
	}
	in := []byte(input)
	for off := 0; off < len(in); off += c {
		complete, err := s.Push(in[off:min(off+c, len(in))])
		if err != nil {
			return 0, nil, err
		}
		if complete {
			break
		}
	}
	if err := s.Finish(); err != nil {
		return 0, nil, err
	}
	var ids []int
	for o := s.Step(); o.Kind == streamstub.Match; o = s.Step() {
		ids = append(ids, int(o.Value))
	}
	sort.Ints(ids)
	return start - fi.fuel(), ids, nil
}

// runStreamFuelSets prints the table; false on a failure.
func runStreamFuelSets(engine *wasmtime.Engine) bool {
	ok := true
	fmt.Printf("%-18s %-20s %-9s %11s", "set", "input", "export", "whole f/B")
	for _, c := range setStreamChunks {
		fmt.Printf(" %9s", fmtChunk(c))
	}
	fmt.Println()
	for _, sc := range setTests {
		wcallCase = sc.name
		ssc, err := compileSetStream(sc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: stream compile: %v\n", sc.name, err)
			ok = false
			continue
		}
		res := make([]*regexp.Regexp, len(sc.patterns))
		for i, p := range sc.patterns {
			res[i] = regexp.MustCompile(p)
		}
		sizeLine := ""
		{
			entries := make([]config.PatternEntry, len(sc.patterns))
			for i, p := range sc.patterns {
				entries[i] = config.PatternEntry{Regexp: p}
			}
			set := config.SetConfig{Name: "s", Patterns: config.PatternSelector{All: true}, Find: "s_find", ScanAny: "s_scan_any", ScanAll: "s_scan_all"}
			if w, _, err := compile.CompileFile(config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{set}}, ""); err == nil {
				sizeLine = fmt.Sprintf("%-18s module bytes (find + scan_any + scan_all): whole-input %d, streaming %d (%.2fx)", sc.name, len(w), len(ssc.w), float64(len(ssc.w))/float64(len(w)))
			}
		}
		for _, in := range sc.inputs {
			n := float64(max(len(in.value), 1))
			want := map[int][][2]int{}
			var scan []int
			for i, re := range res {
				for _, m := range re.FindAllStringIndex(in.value, -1) {
					want[i] = append(want[i], [2]int{m[0], m[1]})
				}
				if len(want[i]) > 0 {
					scan = append(scan, i)
				}
			}
			wf := benchRegexpedSetFuel(sc, in.value, engine)
			fmt.Printf("%-18s %-20s %-9s %11.2f", sc.name, in.label, "find", float64(wf)/n)
			for _, c := range setStreamChunks {
				f, got, err := ssc.findDrive(engine, in.value, c)
				switch {
				case err != nil:
					fmt.Printf("  %s: %v", fmtChunk(c), err)
					ok = false
				case !sameMatches(got, want):
					fmt.Printf("  %s: matches differ", fmtChunk(c))
					ok = false
				default:
					fmt.Printf(" %8.2fx", float64(f)/float64(wf))
				}
			}
			fmt.Println()
			for _, any := range []bool{true, false} {
				name := "s_scan_all"
				if any {
					name = "s_scan_any"
				}
				sf, size, err := setScanFuel(engine, sc, in.value, any)
				if err != nil {
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", sc.name, name, err)
					ok = false
					continue
				}
				fmt.Printf("%-18s %-20s %-9s %11.2f", sc.name, in.label, name[2:], float64(sf)/n)
				for _, c := range setStreamChunks {
					f, ids, err := ssc.oneShotDrive(engine, name, in.value, c)
					switch {
					case err != nil:
						fmt.Printf("  %s: %v", fmtChunk(c), err)
						ok = false
					case any && (len(scan) == 0) != (len(ids) == 0), any && len(ids) == 1 && !slices.Contains(scan, ids[0]):
						fmt.Printf("  %s: id %v, want one of %v", fmtChunk(c), ids, scan)
						ok = false
					case !any && !slices.Equal(ids, scan):
						fmt.Printf("  %s: ids %v, want %v", fmtChunk(c), ids, scan)
						ok = false
					default:
						fmt.Printf(" %8.2fx", float64(f)/float64(max(sf, 1)))
					}
				}
				fmt.Println()
				_ = size
			}
		}
		fmt.Println(sizeLine)
	}
	return ok
}

func sameMatches(a, b map[int][][2]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}
