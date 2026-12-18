package main

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// The SET stream leg (-stream with --sets): every set chunk compiled again as
// ONE streaming set declaring all five capabilities, and driven through its
// stream exports (internal/streamstub, what a stub does) — the whole input,
// every cut into two chunks, 1-byte chunks, every chunk pushed before the
// first step, the state block, the input buffer and the notes moved, the
// caller's buffer overwritten, an empty chunk, a results buffer of one,
// partial takes under max_input_buffer = K + 4, rebase at every NEED INPUT and
// near the 4 GiB limit, notes armed from the first byte, the misuse answers —
// against the live Go oracle setcaps compares the whole-input exports with:
// `match_all` / `scan_all` the same ids, `match_any` / `scan_any` one of
// them (D12), `find` each member's FindAll matches in order (the order
// BETWEEN members is unspecified, A1). The keep count at every NEED INPUT is
// the largest of the members' own (compile.StreamFindOracle, the interpreter
// of each member's automaton). Standalone and embedded modules alternate,
// chunk by chunk, and so do set_switch_window 1 byte (every automaton steps
// its neighbours' bytes one at a time) and the default. Every chunk is also
// compiled as an OVERLAPPING streaming set with find alone, driven the same
// way against each member's match at every start (in no order), its keep
// count checked to be a floor rebase holds to.

// setStreamStats counts the set stream leg.
type setStreamStats struct {
	chunks, rows, drives, pass, fail int
	windowed, notesChunks, embedded  int
	overlapChunks                    int // chunks whose overlapping set compiled
	skippedRows                      int // inputs the live oracle cannot judge
	compiled                         int // chunks compiled (alternates the module kinds)
	skipped                          map[string]int
}

var setStreamSt = &setStreamStats{skipped: map[string]int{}}

func (s *setStreamStats) print() {
	if s.chunks == 0 && len(s.skipped) == 0 && s.skippedRows == 0 {
		return
	}
	fmt.Printf("\nStream leg (sets): %d chunks (%d embedded, %d with set_switch_window 1, %d with notes, %d overlapping too), %d rows, %d drives: %d pass, %d fail\n",
		s.chunks, s.embedded, s.windowed, s.notesChunks, s.overlapChunks, s.rows, s.drives, s.pass, s.fail)
	keys := make([]string, 0, len(s.skipped))
	for k := range s.skipped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  set stream skipped: %-40s %d chunks\n", k, s.skipped[k])
	}
	if s.skippedRows > 0 {
		fmt.Printf("  set stream skipped: %-40s %d rows\n", "no live oracle for the input", s.skippedRows)
	}
}

// setStream is one chunk's streaming set module.
type setStream struct {
	*streamMatch // the module; fns holds every capability's exports
	sizes        map[string]compile.SearchSize
	ids          []int // the members' ids, ascending
	members      []*compile.StreamFindOracle
	overlap      bool // overlapping: find alone, no member interpreters
}

const (
	ssFind     = "s_find"
	ssScanAny  = "s_scan_any"
	ssScanAll  = "s_scan_all"
	ssMatchAny = "s_match_any"
	ssMatchAll = "s_match_all"
)

// compileSetStream compiles the chunk's streaming set; nil with a skip reason
// when it does not compile.
func compileSetStream(engine *wasmtime.Engine, pats []string, selected []int, embedded, windowed, overlap bool) (*setStream, string, error) {
	entries := make([]config.PatternEntry, len(pats))
	for i, p := range pats {
		entries[i] = config.PatternEntry{Name: fmt.Sprintf("p%d", i), Regexp: p}
	}
	sel := config.PatternSelector{All: true}
	ids := make([]int, 0, len(pats))
	if selected != nil {
		names := make([]string, len(selected))
		for i, id := range selected {
			names[i] = fmt.Sprintf("p%d", id)
		}
		sel = config.PatternSelector{Names: names}
		ids = append(ids, selected...)
	} else {
		for i := range pats {
			ids = append(ids, i)
		}
	}
	st := config.StreamingConfig{On: true, UnboundedBuffer: streamUnbounded}
	if windowed {
		w, err := config.ParseMemorySize("1")
		if err != nil {
			return nil, "", err
		}
		st.SetSwitchWindow = w
	}
	sc := config.SetConfig{Name: "s", Patterns: sel, Unicode: setModeKey(), Streaming: st,
		Find: ssFind, ScanAny: ssScanAny, ScanAll: ssScanAll, MatchAny: ssMatchAny, MatchAll: ssMatchAll}
	if overlap {
		sc = config.SetConfig{Name: "s", Patterns: sel, Unicode: setModeKey(), Streaming: st, Find: ssFind, Overlapping: true}
	}
	cfg := config.BuildConfig{Patterns: entries, Sets: []config.SetConfig{sc}}
	if embedded {
		cfg.Output = "merged.wasm"
	}
	w, top, sizes, err := compile.CompileFileWithSearchSizes(cfg)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "max_states"):
			return nil, "over max_states", nil
		case strings.Contains(err.Error(), "bytes of notes per kept byte"):
			return nil, "notes record over its limit", nil
		}
		return nil, "compile: " + err.Error(), nil
	}
	sm := &streamMatch{store: wasmtime.NewStore(engine), embedded: embedded, fns: map[string]*wasmtime.Func{}}
	sm.store.SetEpochDeadline(1)
	mod, err := wasmtime.NewModule(engine, w)
	if err != nil {
		return nil, "", err
	}
	var imports []wasmtime.AsExtern
	if embedded {
		mt, err := wasmtime.NewMemoryType(1, false, 0, false)
		if err != nil {
			return nil, "", err
		}
		if sm.mem, err = wasmtime.NewMemory(sm.store, mt); err != nil {
			return nil, "", err
		}
		imports = append(imports, sm.mem)
		sm.base = 64
	}
	if sm.inst, err = wasmtime.NewInstance(sm.store, mod, imports); err != nil {
		return nil, "", err
	}
	if !embedded {
		sm.mem = sm.inst.GetExport(sm.store, "memory").Memory()
		sm.base = int32((top + 65535) &^ 65535) //nolint:gosec // a small table top
	}
	caps := [][2]string{{"find", ssFind}, {"scan_any", ssScanAny}, {"scan_all", ssScanAll},
		{"match_any", ssMatchAny}, {"match_all", ssMatchAll}}
	if overlap {
		caps = caps[:1]
	}
	for _, x := range caps {
		for _, n := range config.StreamExportNames(x[0], x[1]) {
			f := sm.inst.GetFunc(sm.store, n)
			if f == nil {
				return nil, "", fmt.Errorf("no export %s", n)
			}
			sm.fns[n] = f
		}
	}
	ss := &setStream{streamMatch: sm, sizes: sizes, ids: ids, overlap: overlap}
	if overlap {
		return ss, "", nil
	}
	opts := compile.CompileOptions{Unicode: *unicodeFlag, ForceByteMode: !*unicodeFlag}
	for _, id := range ids {
		re := config.PatternEntry{Regexp: pats[id], FindFunc: "m", Streaming: st}
		o, err := compile.NewStreamFindOracle(re, opts)
		if err != nil {
			return nil, "", fmt.Errorf("member %d's interpreter: %w", id, err)
		}
		ss.members = append(ss.members, o)
	}
	return ss, "", nil
}

// size is the export's StreamSize.
func (ss *setStream) size(name string) compile.StreamSize { return *ss.sizes[name].Stream }

// oneShot drives one one-shot capability over chunks; the ids it answered,
// sorted, or a failure. stepEach: a step after every push, as a caller that
// reads answers as they come (the answers a push returned are kept until a
// step takes them, A4 2026-12-02 (a)); otherwise every chunk is pushed
// before the first step.
func (ss *setStream) oneShot(name string, chunks [][]byte, opts streamstub.Options, misuse, stepEach bool) ([]int, error) {
	ss.cur = ss.base
	s, err := streamstub.Open(ss, name, ss.size(name), ss.alloc, opts)
	if err != nil {
		return nil, err
	}
	complete := false
	var got []int
	for _, ch := range chunks {
		if complete {
			break
		}
		if complete, err = s.Push(ch); err != nil {
			return nil, err
		}
		for stepEach {
			o := s.Step()
			if o.Kind != streamstub.Match {
				if complete != (o.Kind == streamstub.Done) {
					return nil, fmt.Errorf("a step after a push: %v, complete %v", o.Kind, complete)
				}
				break
			}
			got = append(got, int(o.Value))
		}
	}
	if misuse && complete {
		if c, err := s.Push([]byte("x")); err != nil || !c {
			return nil, fmt.Errorf("push after COMPLETE: complete=%v err=%v", c, err)
		}
	}
	if err := s.Finish(); err != nil {
		return nil, err
	}
	for {
		o := s.Step()
		if o.Kind == streamstub.Done {
			break
		}
		if o.Kind != streamstub.Match {
			return nil, fmt.Errorf("after finish: %v", o.Kind)
		}
		got = append(got, int(o.Value))
	}
	if misuse {
		var se *streamstub.Error
		if _, err := s.Push([]byte("x")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("push after finish: %v", err)
		}
		if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("finish after finish: %v", err)
		}
	}
	sort.Ints(got)
	return got, nil
}

// setStreamOneShotDrives is every chunking of a one-shot drive.
func setStreamOneShotDrives(in []byte) []streamDrive {
	// rebaseEach marks the drives that step after every push (one-shot set
	// streams have no rebase).
	ds := []streamDrive{
		{name: "whole", chunks: [][]byte{in}, misuse: true},
		{name: "1-byte", chunks: oneByteChunks(in), opts: streamstub.Options{Overwrite: true, MoveState: true}},
		{name: "1-byte step each", chunks: oneByteChunks(in), rebaseEach: true},
	}
	for _, c := range cutPositions(len(in)) {
		d := streamDrive{name: fmt.Sprintf("cut %d", c), chunks: [][]byte{in[:c], in[c:]},
			opts: streamstub.Options{MoveState: c%2 == 0, Overwrite: c%3 == 0}, rebaseEach: c%2 == 1}
		if c%4 == 1 {
			d.name += " +empty"
			d.chunks = [][]byte{in[:c], nil, in[c:]}
		}
		ds = append(ds, d)
	}
	return ds
}

// checkOneShots checks the four one-shot capabilities over every drive.
func (ss *setStream) checkOneShots(in []byte, anchored, scan []int) []string {
	var fails []string
	for _, d := range setStreamOneShotDrives(in) {
		for _, c := range []struct {
			name string
			want []int
			any  bool
		}{{ssMatchAll, anchored, false}, {ssMatchAny, anchored, true}, {ssScanAll, scan, false}, {ssScanAny, scan, true}} {
			setStreamSt.drives++
			got, err := ss.oneShot(c.name, d.chunks, d.opts, d.misuse, d.rebaseEach)
			switch {
			case err != nil:
				fails = append(fails, fmt.Sprintf("%s %s: %v", c.name, d.name, err))
			case c.any && len(c.want) == 0 && len(got) != 0:
				fails = append(fails, fmt.Sprintf("%s %s: got %v, want none", c.name, d.name, got))
			case c.any && len(c.want) > 0 && (len(got) != 1 || !slices.Contains(c.want, got[0])):
				fails = append(fails, fmt.Sprintf("%s %s: got %v, want one of %v", c.name, d.name, got, c.want))
			case !c.any && !slices.Equal(got, c.want):
				fails = append(fails, fmt.Sprintf("%s %s: got %v, want %v", c.name, d.name, got, c.want))
			}
		}
	}
	return fails
}

// runFind drives the set's find; each member's matches (by id) in
// whole-input positions, or a failure.
func (ss *setStream) runFind(d findDrive) (map[int][][2]int, error) {
	ss.cur = ss.base
	sz := ss.size(ssFind)
	opts := d.opts
	if d.limited {
		opts.Limit = sz.InputMin
	}
	s, err := streamstub.OpenFind(ss, ssFind, sz, ss.alloc, opts)
	if err != nil {
		return nil, err
	}
	os := make([]*compile.StreamFindOracle, len(ss.members))
	for i, o := range ss.members {
		os[i] = o.Fresh()
	}
	got := map[int][][2]int{}
	total, n := 0, 0
	for _, ch := range d.chunks {
		total += len(ch)
	}
	base := int64(0)
	pushed := int64(0)
	floor := int64(0) // overlapping: no result may start below it
	if d.high {
		const y = 0xFFFFFFF0
		if err := s.Rebase(y); err != nil {
			return nil, fmt.Errorf("rebase a new stream: %w", err)
		}
		base = -y
	}
	keep := func() uint32 {
		k := 0
		for _, o := range os {
			k = max(k, o.Keep())
		}
		return uint32(k) //nolint:gosec // a small count
	}
	drain := func(finished bool) (bool, error) {
		for {
			out, r, err := s.Step()
			if err != nil {
				return false, err
			}
			switch out.Kind {
			case streamstub.Match:
				if int64(r.Start)+base < floor {
					return false, fmt.Errorf("a result starts at %d, below the keep floor %d", int64(r.Start)+base, floor)
				}
				got[int(r.ID)] = append(got[int(r.ID)], [2]int{int(int64(r.Start) + base), int(int64(r.End) + base)})
				if n++; n > len(ss.ids)*(total+1) {
					return false, fmt.Errorf("more than %d matches over %d bytes", len(ss.ids)*(total+1), total)
				}
			case streamstub.Done:
				return true, nil
			default:
				if finished {
					return false, errors.New("NEED INPUT after finish")
				}
				if ss.overlap {
					// The keep is a floor no later result starts below.
					if int64(out.Value) > pushed {
						return false, fmt.Errorf("keep %d past the %d bytes pushed", out.Value, pushed)
					}
					floor = pushed - int64(out.Value)
				} else if want := keep(); out.Value != want {
					return false, fmt.Errorf("keep %d at %d, the members' largest %d", out.Value, pushed, want)
				}
				if d.rebase {
					var se *streamstub.Error
					if out.Value > 0 {
						if err := s.Rebase(out.Value - 1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
							return false, fmt.Errorf("rebase below the floor: %v", err)
						}
					}
					y := out.Value
					if d.rebaseAbove {
						y += uint32(pushed%7)*3 + 1 //nolint:gosec // a small amount
					}
					if err := s.Rebase(y); err != nil {
						return false, fmt.Errorf("rebase(%d): %w", y, err)
					}
					base = pushed - int64(y)
				}
				return false, nil
			}
		}
	}
	for ci, ch := range d.chunks {
		rest := slices.Clone(ch)
		stuck := 0
		for {
			k, complete, err := s.Push(rest)
			var se *streamstub.Error
			if d.high && errors.As(err, &se) && se.Code == abi.StreamPositionOverflow {
				if err := s.Rebase(0); err != nil {
					return nil, fmt.Errorf("rebase after the 4 GiB refusal: %w", err)
				}
				base = pushed
				k, complete, err = s.Push(rest)
			}
			if err != nil {
				return nil, err
			}
			if k == 0 && len(rest) > 0 {
				if stuck++; stuck > 2 {
					return nil, fmt.Errorf("chunk %d: no byte taken with %d left (input buffer limit %d)", ci, len(rest), opts.Limit)
				}
			} else {
				stuck = 0
			}
			for _, o := range os {
				o.Push(ch[len(ch)-len(rest) : len(ch)-len(rest)+k])
			}
			pushed += int64(k)
			rest = rest[k:]
			if complete {
				break
			}
			if d.rebase && k > 0 {
				var se2 *streamstub.Error
				if err := s.Rebase(0); !errors.As(err, &se2) || se2.Code != abi.StreamRebaseNotNow {
					return nil, fmt.Errorf("rebase after a push took bytes: %v", err)
				}
			}
			if d.pushAll && len(rest) == 0 {
				break
			}
			done, err := drain(false)
			if err != nil {
				return nil, fmt.Errorf("chunk %d: %w", ci, err)
			}
			if done || len(rest) == 0 {
				break
			}
		}
	}
	if err := s.Finish(); err != nil {
		return nil, err
	}
	if d.refuseAfterFinish {
		var se *streamstub.Error
		if _, _, err := s.Push([]byte("xyz")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("push after finish: %v", err)
		}
		if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("finish after finish: %v", err)
		}
	}
	if _, err := drain(true); err != nil {
		return nil, err
	}
	if !ss.overlap && sz.NotesMax > 0 && d.opts.Armed && s.NotesAsked == 0 {
		return got, errors.New("an armed stream with notes never asked for them")
	}
	return got, nil
}

// checkFind runs every find drive of in against want (each member's matches).
func (ss *setStream) checkFind(in []byte, want map[int][][2]int) []string {
	var fails []string
	ds := findDrives(string(in))
	ds = append(ds, findDrive{name: "cap 1", chunks: oneByteChunks(in), opts: streamstub.FindOptions{Cap: 1}})
	for _, d := range ds {
		setStreamSt.drives++
		got, err := ss.runFind(d)
		if err != nil {
			fails = append(fails, fmt.Sprintf("find %s: %v", d.name, err))
			continue
		}
		for _, id := range ss.ids {
			if ss.overlap {
				// An overlapping stream's results come in no order.
				slices.SortFunc(got[id], func(a, b [2]int) int { return a[0] - b[0] })
			}
			if !slices.Equal(got[id], want[id]) {
				fails = append(fails, fmt.Sprintf("find %s: member %d %v, want %v", d.name, id, got[id], want[id]))
			}
		}
		for id := range got {
			if !slices.Contains(ss.ids, id) {
				fails = append(fails, fmt.Sprintf("find %s: id %d is not a member", d.name, id))
			}
		}
	}
	return fails
}

// runSetStreamChunk runs the set stream leg over one chunk.
func runSetStreamChunk(engine *wasmtime.Engine, chunk setChunk, strs []string, orc *setOracle) {
	selected := setSelection(len(chunk.pats))
	n := setStreamSt.compiled
	setStreamSt.compiled++
	embedded, windowed := n%2 == 1, n%4 >= 2
	ss, why, err := compileSetStream(engine, chunk.pats, selected, embedded, windowed, false)
	if err != nil {
		setStreamSt.fail++
		setFailf("FAIL  set stream compile (%d patterns): %v\n      first pattern: %q\n", len(chunk.pats), err, chunk.pats[0])
		return
	}
	if ss == nil {
		setStreamSt.skipped[why]++
		return
	}
	setStreamSt.chunks++
	if embedded {
		setStreamSt.embedded++
	}
	if windowed {
		setStreamSt.windowed++
	}
	if ss.size(ssFind).NotesMax > 0 {
		setStreamSt.notesChunks++
	}
	ov, why, err := compileSetStream(engine, chunk.pats, selected, embedded, false, true)
	switch {
	case err != nil:
		setStreamSt.fail++
		setFailf("FAIL  overlapping set stream compile (%d patterns): %v\n      first pattern: %q\n", len(chunk.pats), err, chunk.pats[0])
	case ov == nil:
		setStreamSt.skipped["overlapping: "+why]++
	default:
		setStreamSt.overlapChunks++
	}
	inSet := map[int]bool{}
	for _, id := range ss.ids {
		inSet[id] = true
	}
	eligible := func(pi int) bool { return inSet[pi] }
	for si, text := range strs {
		if si < len(orc.live) && !orc.live[si] {
			setStreamSt.skippedRows++
			continue
		}
		setStreamSt.rows++
		in := []byte(text)
		anchored := keepIDs(orc.anchoredIDs(si), eligible)
		scan := orc.scanAllIDs(si, 0, eligible)
		want := map[int][][2]int{}
		for _, id := range ss.ids {
			if spans := orc.findAllByStr[id][si]; len(spans) > 0 {
				want[id] = spans
			}
		}
		fails := ss.checkOneShots(in, anchored, scan)
		fails = append(fails, ss.checkFind(in, want)...)
		if ov != nil {
			want := map[int][][2]int{}
			for _, id := range ov.ids {
				if spans := orc.overlappingSpans(id, si); len(spans) > 0 {
					want[id] = spans
				}
			}
			for _, f := range ov.checkFind(in, want) {
				fails = append(fails, "overlapping "+f)
			}
		}
		if len(fails) == 0 {
			setStreamSt.pass++
			continue
		}
		setStreamSt.fail++
		setFailf("FAIL  set stream %s over %q:\n      %s\n", fmtSetPatterns(chunk.pats), text, strings.Join(fails[:min(len(fails), 6)], "\n      "))
	}
}
