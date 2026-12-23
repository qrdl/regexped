package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// The STREAM leg (-stream): every pattern's match_func compiled again as a
// streaming entry and driven through its stream exports (internal/streamstub,
// what a stub does) — the whole input in one push, every cut into two chunks,
// 1-byte chunks, an empty chunk among the cuts, the state block moved and the
// caller's buffer overwritten between calls, rebase at every push and near
// the 4 GiB position limit, and the misuse answers — each mapped back to
// whole-input positions and compared with the whole-input match export's
// answer, which the ordinary leg checks against the corpus. Standalone and
// embedded modules alternate, pattern by pattern. A pattern whose streaming
// automaton is over max_states is counted and skipped, as A8 asks.

var streamFlag = flag.Bool("stream", false, "also drive every pattern's match_func as a STREAM (its streaming exports), every cut and 1-byte chunks, against the whole-input match export")

var streamLateMax = flag.Int("stream-late-max", -1, "with -stream: fail when more find_func streams than this may give a match later than it is certain (-1: any number)")

// streamUnbounded is the max_input_buffer every stream leg gives its entries:
// larger than any corpus input, so a pattern that needs it compiles and the
// cap is never reached here (A8 "Test setup" 1).
var streamUnbounded = func() config.MemorySize {
	m, err := config.ParseMemorySize("1GiB")
	if err != nil {
		panic(err)
	}
	return m
}()

// streamMatch is one pattern's streaming match_func module.
type streamMatch struct {
	store    *wasmtime.Store
	inst     *wasmtime.Instance
	mem      *wasmtime.Memory
	fns      map[string]*wasmtime.Func
	size     compile.StreamSize
	embedded bool
	scratch  *wasmtime.Global // a standalone module's regexped:scratch_base, nil without one
	base     int32            // the first byte of memory 0 the drives may use
	cur      int32
}

// streamStats counts the leg's work.
type streamStats struct {
	patterns, standalone, embedded int
	drives, rows, pass, fail       int
	skipped                        map[string]int
	// The find half (find_func) and the groups half (groups_func, patterns
	// with a capture group).
	find, groups findStats
	// capturing: patterns with a capture group that can take part in a match,
	// the ones a groups stream is built for. A corpus without one drives no
	// groups stream, and that is not a failure.
	capturing int
}

// findStats counts one find-shaped leg's work.
type findStats struct {
	patterns, rows, drives, pass, fail int
	skipped                            map[string]int
	// unboundedRows: rows of patterns with notes; armedByJudge: drives the
	// module armed by itself.
	unboundedRows, armedByJudge, notesGrew int
	// allRows: rows whose drives were also compared with the row's every
	// match by an oracle that is not the stream's automaton; extentRows: a
	// groups stream's rows of them judged on each match's extent alone.
	allRows, extentRows int
	// jump: the patterns whose stream runs the whole-input find.
	jump int
	// late: streams that do, whose matches may come later than they are
	// certain (StreamSize.LateBy): a check that is loosened or missing.
	late []string
}

func newStreamStats() *streamStats {
	return &streamStats{skipped: map[string]int{}, find: findStats{skipped: map[string]int{}}, groups: findStats{skipped: map[string]int{}}}
}

func (s *streamStats) print() {
	fmt.Printf("\nStream leg (match_func): %d patterns (%d standalone, %d embedded), %d rows, %d drives: %d pass, %d fail\n",
		s.patterns, s.standalone, s.embedded, s.rows, s.drives, s.pass, s.fail)
	for k, v := range s.skipped {
		fmt.Printf("  stream skipped: %-40s %d\n", k, v)
	}
	s.find.print("find_func")
	s.groups.print("groups_func")
}

// took counts sf, pattern's stream.
func (s *findStats) took(sf *streamFind, pattern string) {
	if sf.jump {
		s.jump++
	}
	if sf.size.LateBy != 0 {
		s.late = append(s.late, pattern)
	}
}

func (s *findStats) print(field string) {
	fmt.Printf("Stream leg (%s): %d patterns, %d rows, %d drives: %d pass, %d fail\n",
		field, s.patterns, s.rows, s.drives, s.pass, s.fail)
	fmt.Printf("  also against the row's every match by Go (or the corpus, or the high-byte twin): %d rows; the interpreter alone: %d rows\n",
		s.allRows, s.rows-s.allRows)
	if s.extentRows > 0 {
		fmt.Printf("  of those, on the extents alone (the row's find column; Go cannot state the groups): %d rows\n", s.extentRows)
	}
	fmt.Printf("  unbounded read-past (notes): %d rows; drives armed by the module's judge: %d; drives whose notes grew: %d\n",
		s.unboundedRows, s.armedByJudge, s.notesGrew)
	fmt.Printf("  patterns whose stream runs the whole-input find: %d\n", s.jump)
	if s.jump > 0 {
		fmt.Printf("  patterns whose matches may come late (a loosened or missing check): %d %q\n", len(s.late), s.late[:min(len(s.late), 5)])
	}
	for k, v := range s.skipped {
		fmt.Printf("  stream skipped: %-40s %d rows\n", k, v)
	}
}

// compileStreamMatch compiles pattern's streaming match_func, a standalone or
// an embedded module; nil with a skip reason when it does not compile.
func compileStreamMatch(engine *wasmtime.Engine, pattern string, opts compile.CompileOptions, embedded bool) (*streamMatch, string, error) {
	re := config.PatternEntry{Regexp: pattern, MatchFunc: "smatch",
		Streaming: config.StreamingConfig{On: true, MaxInputBuffer: streamUnbounded}}
	return compileStream(engine, re, "match_func", "smatch", opts, embedded)
}

// compileStream compiles re's streaming export name (of field), a standalone
// or an embedded module; nil with a skip reason when it does not compile.
func compileStream(engine *wasmtime.Engine, re config.PatternEntry, field, name string, opts compile.CompileOptions, embedded bool) (*streamMatch, string, error) {
	w, top, sizes, err := compile.CompileWithSearchSizes([]config.PatternEntry{re}, 0, !embedded, compile.EngineType(0), opts)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "max_states"):
			return nil, "over max_states", nil
		}
		return nil, "compile: " + err.Error(), nil
	}
	sz := sizes[name].Stream
	if sz == nil {
		return nil, "", fmt.Errorf("no StreamSize for %s", name)
	}
	sm := &streamMatch{store: wasmtime.NewStore(engine), size: *sz, embedded: embedded, fns: map[string]*wasmtime.Func{}}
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
		if g := sm.inst.GetExport(sm.store, abi.ScratchBaseExport); g != nil {
			sm.scratch = g.Global()
		}
	}
	for _, n := range config.StreamExportNames(field, name) {
		f := sm.inst.GetFunc(sm.store, n)
		if f == nil {
			return nil, "", fmt.Errorf("no export %s", n)
		}
		sm.fns[n] = f
	}
	return sm, "", nil
}

// streamstub.Module.
func (sm *streamMatch) Mem() []byte { return sm.mem.UnsafeData(sm.store) }

func (sm *streamMatch) Call(fn string, args ...int32) (int64, error) {
	in := make([]interface{}, len(args))
	for i, a := range args {
		in[i] = a
	}
	if sm.scratch != nil {
		if err := sm.scratch.Set(sm.store, wasmtime.ValI32((sm.cur+7)&^7)); err != nil {
			return 0, err
		}
	}
	r, err := sm.fns[fn].Call(sm.store, in...)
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

// alloc is the drives' bump allocator over memory 0, reset per drive.
func (sm *streamMatch) alloc(n int) (int32, error) {
	at := (sm.cur + 7) &^ 7
	end := int64(at) + int64(n)
	if have := int64(sm.mem.DataSize(sm.store)); end > have {
		if _, err := sm.mem.Grow(sm.store, uint64((end-have+65535)/65536)); err != nil {
			return 0, err
		}
	}
	sm.cur = int32(end) //nolint:gosec // a drive's region
	return at, nil
}

// streamDrive is one way of feeding a row's input.
type streamDrive struct {
	name   string
	chunks [][]byte
	opts   streamstub.Options
	// rebaseEach: rebase(0) before every push, the base kept by the drive.
	rebaseEach bool
	// rebaseHigh: rebase just below the 4 GiB limit first; a push past it is
	// refused, and the drive rebases to 0 and pushes again.
	rebaseHigh bool
	// misuse: push again after COMPLETE, push and finish again after finish.
	misuse bool
}

// streamDrives is every drive of text.
func streamDrives(text string) []streamDrive {
	in := []byte(text)
	ds := []streamDrive{
		{name: "whole", chunks: [][]byte{in}, misuse: true},
		{name: "1-byte", chunks: oneByteChunks(in), opts: streamstub.Options{Overwrite: true}},
		{name: "1-byte rebase", chunks: oneByteChunks(in), rebaseEach: true, opts: streamstub.Options{MoveState: true}},
		{name: "rebase near 4 GiB", chunks: [][]byte{in}, rebaseHigh: true},
	}
	if len(in) == 0 {
		ds = append(ds, streamDrive{name: "finish only"})
	}
	for c := 0; c <= len(in); c++ {
		d := streamDrive{name: fmt.Sprintf("cut %d", c), chunks: [][]byte{in[:c], in[c:]},
			opts: streamstub.Options{MoveState: c%2 == 0, Overwrite: c%3 == 0}}
		if c%4 == 1 {
			d.name += " +empty"
			d.chunks = [][]byte{in[:c], nil, in[c:]}
		}
		ds = append(ds, d)
	}
	return ds
}

func oneByteChunks(in []byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = in[i : i+1]
	}
	return out
}

// highRebase is where the 4 GiB drive puts the next byte: 15 bytes below the
// limit, so an input of 16 bytes or more is refused.
const highRebase = 0xFFFFFFF0

// run drives d and returns the answer mapped to whole-input positions (-1 no
// match), or a failure.
func (sm *streamMatch) run(d streamDrive) (int64, error) {
	sm.cur = sm.base
	s, err := streamstub.Open(sm, "smatch", sm.size, sm.alloc, d.opts)
	if err != nil {
		return 0, err
	}
	base := int64(0) // whole-input position = stream position + base
	pushed := int64(0)
	if d.rebaseHigh {
		if err := s.Rebase(highRebase); err != nil {
			return 0, err
		}
		base = -highRebase
	}
	complete := false
	for _, ch := range d.chunks {
		if complete {
			break
		}
		if d.rebaseEach {
			if err := s.Rebase(0); err != nil {
				return 0, err
			}
			base = pushed
		}
		c, err := s.Push(ch)
		if d.rebaseHigh && base == -highRebase && int64(highRebase)+int64(len(ch)) > 0xFFFFFFFF {
			// Past the limit: refused with nothing taken; rebase and push
			// the same chunk again.
			var se *streamstub.Error
			if !errors.As(err, &se) || se.Code != abi.StreamPositionOverflow {
				return 0, fmt.Errorf("a push past 4 GiB: complete=%v err=%v", c, err)
			}
			if err := s.Rebase(0); err != nil {
				return 0, err
			}
			base = pushed
			c, err = s.Push(ch)
		}
		if err != nil {
			return 0, err
		}
		pushed += int64(len(ch))
		complete = c
	}
	if d.misuse && complete {
		if c, err := s.Push([]byte("x")); err != nil || !c {
			return 0, fmt.Errorf("push after COMPLETE: complete=%v err=%v", c, err)
		}
	}
	if err := s.Finish(); err != nil {
		return 0, err
	}
	o := s.Step()
	ans := int64(-1)
	if o.Kind == streamstub.Match {
		ans = int64(o.Value) + base
		if o = s.Step(); o.Kind != streamstub.Done {
			return 0, fmt.Errorf("after the answer: %v", o.Kind)
		}
	} else if o.Kind != streamstub.Done {
		return 0, fmt.Errorf("after finish: %v", o.Kind)
	}
	if d.misuse {
		var se *streamstub.Error
		if _, err := s.Push([]byte("x")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return 0, fmt.Errorf("push after finish: %v", err)
		}
		if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return 0, fmt.Errorf("finish after finish: %v", err)
		}
	}
	return ans, nil
}

// checkStreamRow runs every drive of text against want (the whole-input
// match: the end, or -1) and returns the failures.
func (sm *streamMatch) checkRow(st *streamStats, text string, want int32) []string {
	var fails []string
	st.rows++
	for _, d := range streamDrives(text) {
		st.drives++
		got, err := sm.run(d)
		switch {
		case err != nil:
			fails = append(fails, fmt.Sprintf("%s: %v", d.name, err))
		case got != int64(want):
			fails = append(fails, fmt.Sprintf("%s: got %d, want %d", d.name, got, want))
		}
	}
	if len(fails) == 0 {
		st.pass++
	} else {
		st.fail++
	}
	return fails
}
