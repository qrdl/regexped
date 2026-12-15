package main

// The drives. A WHOLE-INPUT drive is what a generated stub does with the
// plain export: one call for a match, a scan or an anchored set capability;
// one call per match (per matching position, for a set) for a find. A STREAM
// drive pushes the same input in chunks of one size and steps after every
// push, through internal/streamstub — the harnesses' one copy of what a stub
// does with a stream.
//
// All matching is the module's. This file calls exports, counts the fuel the
// calls burn, and reads the answers.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/searchblock"
	"github.com/qrdl/regexped/internal/streamstub"
	"github.com/qrdl/regexped/internal/utils"
)

// capKind is a streamable export's kind.
type capKind int

const (
	patMatch capKind = iota
	patFind
	patGroups
	setMatchAny
	setMatchAll
	setScanAny
	setScanAll
	setFind
)

// kindOf maps a config key to its kind.
var kindOf = map[string]capKind{
	"match_func": patMatch, "find_func": patFind, "groups_func": patGroups,
	"match_any": setMatchAny, "match_all": setMatchAll,
	"scan_any": setScanAny, "scan_all": setScanAll, "find": setFind,
}

func (k capKind) find() bool { return k == patFind || k == patGroups || k == setFind }

// span is one find result; id is 0 for a pattern's.
type span struct{ id, start, end uint32 }

// slotsOf is a groups_func result's slots of groups 1…, two per group, as one
// string so that a result compares with ==; an unset slot is
// abi.StreamGroupNone (the whole-input export's -1 read as unsigned).
func slotsOf(s []uint32) string { return fmt.Sprint(s) }

// answer is what a drive reported.
type answer struct {
	hit   bool   // match_func, match_any, scan_any: it matched
	end   uint32 // match_func: the match's end
	id    uint32 // match_any, scan_any: the id answered
	ids   []uint32
	spans []span
	// groups is a groups_func drive's slots, one entry per span (slotsOf).
	groups []string
}

// same reports whether two drives of an export of kind k answered the same.
// The id of match_any / scan_any is not compared: a set with several matching
// members may answer any of them.
func (a answer) same(b answer, k capKind) bool {
	switch k {
	case patMatch:
		return a.hit == b.hit && (!a.hit || a.end == b.end)
	case setMatchAny, setScanAny:
		return a.hit == b.hit
	case setMatchAll, setScanAll:
		return slices.Equal(a.ids, b.ids)
	}
	return slices.Equal(a.spans, b.spans) && slices.Equal(a.groups, b.groups)
}

// describe is the answer in a few words, for the table.
func (a answer) describe(k capKind) string {
	switch k {
	case patMatch:
		if a.hit {
			return fmt.Sprintf("match, end %s", commas(uint64(a.end)))
		}
		return "no match"
	case setMatchAny, setScanAny:
		if a.hit {
			return fmt.Sprintf("id %d", a.id)
		}
		return "none"
	case setMatchAll, setScanAll:
		return fmt.Sprintf("%d ids", len(a.ids))
	}
	return commas(uint64(len(a.spans))) + " matches"
}

// sortSpans puts a set find's results in one order: a set's stream reports
// its members' matches in an unspecified order between members.
func sortSpans(s []span) {
	slices.SortFunc(s, func(a, b span) int {
		switch {
		case a.start != b.start:
			return int(int64(a.start) - int64(b.start))
		case a.id != b.id:
			return int(int64(a.id) - int64(b.id))
		}
		return int(int64(a.end) - int64(b.end))
	})
}

// fuelBudget is the fuel a store starts with; a drive's cost is what is gone.
const fuelBudget = uint64(1) << 62

const pageSize = 65536

// module is a compiled module, kept so that every drive instantiates it
// without compiling it again.
type module struct {
	engine *wasmtime.Engine
	mod    *wasmtime.Module
	top    int64 // one past the module's own data
	sizes  map[string]compile.SearchSize
	bytes  int
}

func newModule(engine *wasmtime.Engine, w []byte, top int64, sizes map[string]compile.SearchSize) (*module, error) {
	mod, err := wasmtime.NewModule(engine, w)
	if err != nil {
		return nil, err
	}
	if t, err := utils.ParseDataSectionBytes(w); err == nil && t > top {
		top = t
	}
	return &module{engine: engine, mod: mod, top: top, sizes: sizes, bytes: len(w)}, nil
}

// instance is one instantiation in a fuel-counting store, with a bump
// allocator over the memory above the module's data.
type instance struct {
	store *wasmtime.Store
	inst  *wasmtime.Instance
	mem   *wasmtime.Memory
	fns   map[string]*wasmtime.Func
	cur   int64
}

func (m *module) instantiate() (*instance, error) {
	in := &instance{store: wasmtime.NewStore(m.engine), fns: map[string]*wasmtime.Func{}}
	// The store holds the drive's native memory: closed here on an error, by
	// the drive otherwise.
	ok := false
	defer func() {
		if !ok {
			in.store.Close()
		}
	}()
	if err := in.store.SetFuel(fuelBudget); err != nil {
		return nil, err
	}
	var err error
	if in.inst, err = wasmtime.NewInstance(in.store, m.mod, nil); err != nil {
		return nil, err
	}
	exp := in.inst.GetExport(in.store, "memory")
	if exp == nil || exp.Memory() == nil {
		return nil, errors.New("the module exports no memory")
	}
	in.mem = exp.Memory()
	in.cur = (m.top + pageSize - 1) &^ (pageSize - 1)
	ok = true
	return in, nil
}

func (in *instance) fuel() uint64 {
	f, _ := in.store.GetFuel()
	return f
}

// Mem and Call make an instance a streamstub.Module.
func (in *instance) Mem() []byte { return in.mem.UnsafeData(in.store) }

func (in *instance) fn(name string) (*wasmtime.Func, error) {
	f := in.fns[name]
	if f == nil {
		if f = in.inst.GetFunc(in.store, name); f == nil {
			return nil, fmt.Errorf("the module has no export %q", name)
		}
		in.fns[name] = f
	}
	return f, nil
}

func (in *instance) Call(name string, args ...int32) (int64, error) {
	f, err := in.fn(name)
	if err != nil {
		return 0, err
	}
	vals := make([]interface{}, len(args))
	for i, a := range args {
		vals[i] = a
	}
	r, err := f.Call(in.store, vals...)
	if err != nil {
		return 0, err
	}
	switch v := r.(type) {
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	case nil:
		return 0, nil
	}
	return 0, fmt.Errorf("%s: result of type %T", name, r)
}

// alloc is n bytes of memory, 8-aligned; memory grows when they do not fit.
func (in *instance) alloc(n int) (int32, error) {
	at := (in.cur + 7) &^ 7
	if err := in.growTo(at + int64(n)); err != nil {
		return 0, err
	}
	in.cur = at + int64(n)
	return int32(at), nil //nolint:gosec // an address in a wasm32 memory
}

func (in *instance) growTo(end int64) error {
	if end > 1<<32 {
		return errors.New("the drive needs more than 4 GiB of memory")
	}
	if have := int64(in.mem.DataSize(in.store)); end > have {
		if _, err := in.mem.Grow(in.store, uint64((end-have+pageSize-1)/pageSize)); err != nil {
			return fmt.Errorf("memory cannot grow to %d bytes (max_memory?): %w", end, err)
		}
	}
	return nil
}

// setScratchBase tells a standalone module where its own working memory may
// start: above everything this harness placed. Left at 0 the module would
// take fresh pages on every call that needs working memory.
func (in *instance) setScratchBase() error {
	exp := in.inst.GetExport(in.store, abi.ScratchBaseExport)
	if exp == nil || exp.Global() == nil {
		return nil
	}
	top := (in.cur + pageSize - 1) &^ (pageSize - 1)
	if err := in.growTo(top); err != nil {
		return err
	}
	return exp.Global().Set(in.store, wasmtime.ValI32(int32(top))) //nolint:gosec // an address in a wasm32 memory
}

// blocks places the per-search blocks an export takes (nil: none). Notes and
// memos are allocated when a search asks for them, as a stub allocates them,
// so a search that never arms or trips needs no memory for them: under
// max_memory, room for every one of them up front refused drives a stub
// runs. Each allocation raises the scratch base above it.
func (in *instance) blocks(size compile.SearchSize, textLen int) (*searchblock.Blocks, error) {
	b := searchblock.Layout(in.cur, searchblock.Of(size), textLen, searchblock.Fresh)
	if b == nil {
		return nil, nil
	}
	end := int64(b.At) + int64(b.Len())*abi.SearchBlockBytes
	if err := in.growTo(end); err != nil {
		return nil, err
	}
	in.cur = end
	b.Reset = nil
	b.Alloc = func(n int64) (int32, error) {
		if n > 1<<32 {
			return 0, fmt.Errorf("a search asks for %d bytes", n)
		}
		p, err := in.alloc(int(n))
		if err != nil {
			return 0, err
		}
		return p, in.setScratchBase()
	}
	return b, nil
}

// export is one streamable export under test.
type export struct {
	kind capKind
	name string
	// members and idSpace describe a set: how many tuples one position can
	// give, and one past its largest id.
	members, idSpace int
	// groups is a groups_func's slot pairs per match, group 0 included.
	groups int
}

// wholeDrive drives the plain export over input: the fuel its calls burned
// and what it answered.
func (m *module) wholeDrive(e export, input []byte) (uint64, answer, error) {
	// The exports take an i32 length and answer i32 positions, and a drive
	// compares them as signed: an input of 2 GiB or more would read as
	// negative.
	if len(input) >= 1<<31 {
		return 0, answer{}, fmt.Errorf("the input is %d bytes: the whole-input drive takes under 2 GiB", len(input))
	}
	in, err := m.instantiate()
	if err != nil {
		return 0, answer{}, err
	}
	defer in.store.Close()
	ptr, err := in.alloc(len(input) + 16)
	if err != nil {
		return 0, answer{}, err
	}
	copy(in.Mem()[ptr:], input)
	n := int32(len(input)) //nolint:gosec // under 2 GiB: checked by wholeDrive
	switch e.kind {
	case patFind:
		return in.wholePatternFind(m, e, ptr, n)
	case patGroups:
		return in.wholePatternGroups(m, e, ptr, n)
	case setFind:
		return in.wholeSetFind(m, e, ptr, n)
	}

	// One call. The `_all` pair answers an i64 mask, or — a wide set — fills
	// a bitmap the caller hands over and answers the count.
	f, err := in.fn(e.name)
	if err != nil {
		return 0, answer{}, err
	}
	args := []int32{ptr, n}
	if e.kind == setScanAny || e.kind == setScanAll {
		args = append(args, 0)
	}
	wide, bitmap := false, int32(0)
	if e.kind == setMatchAll || e.kind == setScanAll {
		res := f.Type(in.store).Results()
		if wide = len(res) == 0 || res[0].Kind() != wasmtime.KindI64; wide {
			if bitmap, err = in.alloc((e.idSpace + 7) / 8); err != nil {
				return 0, answer{}, err
			}
			clear(in.Mem()[bitmap : int(bitmap)+(e.idSpace+7)/8])
			args = append(args, bitmap)
		}
	}
	if err := in.setScratchBase(); err != nil {
		return 0, answer{}, err
	}
	before := in.fuel()
	r, err := in.Call(e.name, args...)
	used := before - in.fuel()
	if err != nil {
		return 0, answer{}, err
	}
	var a answer
	switch e.kind {
	case patMatch:
		if r < -1 {
			return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
		}
		a.hit, a.end = r >= 0, uint32(max(r, 0)) //nolint:gosec // a position
	case setMatchAny, setScanAny:
		if r < -1 {
			return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
		}
		a.hit, a.id = r >= 0, uint32(max(r, 0)) //nolint:gosec // an id
	default:
		if !wide {
			for id := uint32(0); id < 64; id++ {
				if uint64(r)>>id&1 != 0 { //nolint:gosec // a mask's bits
					a.ids = append(a.ids, id)
				}
			}
			break
		}
		if r < 0 {
			return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
		}
		mem := in.Mem()
		for id := 0; id < e.idSpace; id++ {
			if mem[int(bitmap)+id/8]>>(id%8)&1 != 0 {
				a.ids = append(a.ids, uint32(id)) //nolint:gosec // an id
			}
		}
	}
	return used, a, nil
}

// wholePatternFind is a stub's find iterator: find(ptr, len, from) until it
// answers -1, the per-search block handed over before every call. An empty
// match where the previous match ended is not reported (Go's FindAll rule),
// and the search steps one byte past an empty match.
func (in *instance) wholePatternFind(m *module, e export, ptr, n int32) (uint64, answer, error) {
	blocks, err := in.blocks(m.sizes[e.name], int(n))
	if err != nil {
		return 0, answer{}, err
	}
	if err := in.setScratchBase(); err != nil {
		return 0, answer{}, err
	}
	var search *wasmtime.Global
	if exp := in.inst.GetExport(in.store, abi.SearchExport); exp != nil {
		search = exp.Global()
	}
	if err := blocks.Begin(in.Mem, int(n)); err != nil {
		return 0, answer{}, err
	}
	var a answer
	used := uint64(0)
	prevEnd := int64(-1)
	for pos := int32(0); pos <= n; {
		if blocks != nil && search != nil {
			if err := search.Set(in.store, wasmtime.ValI32(blocks.At)); err != nil {
				return 0, answer{}, err
			}
		}
		before := in.fuel()
		r, err := in.Call(e.name, ptr, n, pos)
		used += before - in.fuel()
		if err != nil {
			return 0, answer{}, err
		}
		if r < 0 {
			if r != -1 {
				return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
			}
			break
		}
		if err := blocks.After(in.Mem); err != nil {
			return 0, answer{}, err
		}
		start, end := int32(r>>32), int32(uint32(r)) //nolint:gosec // the two halves
		if end > start {
			pos = end
		} else {
			pos = start + 1
		}
		if start == end && int64(start) == prevEnd {
			continue
		}
		prevEnd = int64(end)
		a.spans = append(a.spans, span{0, uint32(start), uint32(end)}) //nolint:gosec // positions
	}
	return used, a, nil
}

// wholePatternGroups is a stub's groups iterator: groups(ptr, len, out,
// from) until it answers -1, each match's slots read from out, with the find
// iterator's rules for the next position and an empty match.
func (in *instance) wholePatternGroups(m *module, e export, ptr, n int32) (uint64, answer, error) {
	out, err := in.alloc(8 * e.groups)
	if err != nil {
		return 0, answer{}, err
	}
	blocks, err := in.blocks(m.sizes[e.name], int(n))
	if err != nil {
		return 0, answer{}, err
	}
	if err := in.setScratchBase(); err != nil {
		return 0, answer{}, err
	}
	var search *wasmtime.Global
	if exp := in.inst.GetExport(in.store, abi.SearchExport); exp != nil {
		search = exp.Global()
	}
	if err := blocks.Begin(in.Mem, int(n)); err != nil {
		return 0, answer{}, err
	}
	var a answer
	used := uint64(0)
	prevEnd := int64(-1)
	for pos := int32(0); pos <= n; {
		if blocks != nil && search != nil {
			if err := search.Set(in.store, wasmtime.ValI32(blocks.At)); err != nil {
				return 0, answer{}, err
			}
		}
		before := in.fuel()
		r, err := in.Call(e.name, ptr, n, out, pos)
		used += before - in.fuel()
		if err != nil {
			return 0, answer{}, err
		}
		if r < 0 {
			if r != -1 {
				return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
			}
			break
		}
		if err := blocks.After(in.Mem); err != nil {
			return 0, answer{}, err
		}
		mem := in.Mem()
		slots := make([]uint32, 2*e.groups)
		for k := range slots {
			slots[k] = binary.LittleEndian.Uint32(mem[int(out)+4*k:])
		}
		start, end := int32(slots[0]), int32(slots[1]) //nolint:gosec // positions
		if end > start {
			pos = end
		} else {
			pos = start + 1
		}
		if start == end && int64(start) == prevEnd {
			continue
		}
		prevEnd = int64(end)
		a.spans = append(a.spans, span{0, slots[0], slots[1]})
		a.groups = append(a.groups, slotsOf(slots[2:]))
	}
	return used, a, nil
}

// wholeSetFind is a stub's set find iterator: a zeroed gate array, the
// scratch descriptor naming it and the set's search blocks, then
// find(ptr, len, from, scratch, out, cap) — every match starting at the next
// matching position — resumed one byte past that position until it answers 0.
func (in *instance) wholeSetFind(m *module, e export, ptr, n int32) (uint64, answer, error) {
	out, err := in.alloc(e.members * abi.SetMatchTupleBytes)
	if err != nil {
		return 0, answer{}, err
	}
	gate, err := in.alloc(e.idSpace * 4)
	if err != nil {
		return 0, answer{}, err
	}
	scratch, err := in.alloc(64)
	if err != nil {
		return 0, answer{}, err
	}
	blocks, err := in.blocks(m.sizes[e.name], int(n))
	if err != nil {
		return 0, answer{}, err
	}
	if err := in.setScratchBase(); err != nil {
		return 0, answer{}, err
	}
	clear(in.Mem()[gate : int(gate)+e.idSpace*4])
	abi.WriteFindScratch(in.Mem(), scratch, gate, 0, 0)
	if err := blocks.Begin(in.Mem, int(n)); err != nil {
		return 0, answer{}, err
	}
	blocks.Describe(in.Mem(), scratch)
	var a answer
	used := uint64(0)
	for from := int32(0); ; {
		before := in.fuel()
		r, err := in.Call(e.name, ptr, n, from, scratch, out, int32(e.members)) //nolint:gosec // a member count
		used += before - in.fuel()
		if err != nil {
			return 0, answer{}, err
		}
		if r < 0 || r > int64(e.members) {
			return 0, answer{}, fmt.Errorf("%s answered %d", e.name, r)
		}
		if r == 0 {
			break
		}
		if err := blocks.After(in.Mem); err != nil {
			return 0, answer{}, err
		}
		mem := in.Mem()
		for k := 0; k < int(r); k++ {
			at := int(out) + k*abi.SetMatchTupleBytes
			a.spans = append(a.spans, span{binary.LittleEndian.Uint32(mem[at:]), binary.LittleEndian.Uint32(mem[at+4:]), binary.LittleEndian.Uint32(mem[at+8:])})
		}
		from = int32(binary.LittleEndian.Uint32(mem[int(out)+4:])) + 1 //nolint:gosec // a position
	}
	sortSpans(a.spans)
	return used, a, nil
}

// streamRun is one stream drive's result.
type streamRun struct {
	fuel   uint64
	answer answer
	// notes is the size of the notes buffer the stream held at its end; 0
	// for a stream that never asked for one (it did not arm, or keeps none).
	notes int
}

// streamDrive drives the export's stream over input in chunks of chunk bytes,
// stepping after every push as a stub's caller does. The fuel is every module
// call's, from open to the last step.
func (m *module) streamDrive(e export, input []byte, chunk int) (streamRun, error) {
	size := m.sizes[e.name].Stream
	if size == nil {
		return streamRun{}, fmt.Errorf("the compile gave no stream sizes for %q", e.name)
	}
	in, err := m.instantiate()
	if err != nil {
		return streamRun{}, err
	}
	defer in.store.Close()
	start := in.fuel()
	var run streamRun
	if !e.kind.find() {
		s, err := streamstub.Open(in, e.name, *size, in.alloc, streamstub.Options{})
		if err != nil {
			return streamRun{}, err
		}
		for off := 0; off < len(input); off += chunk {
			complete, err := s.Push(input[off:min(off+chunk, len(input))])
			if err != nil {
				return streamRun{}, err
			}
			if complete {
				break
			}
		}
		if err := s.Finish(); err != nil {
			return streamRun{}, err
		}
		var got []uint32
		for o := s.Step(); o.Kind == streamstub.Match; o = s.Step() {
			got = append(got, o.Value)
		}
		run.fuel = start - in.fuel()
		switch e.kind {
		case patMatch:
			if len(got) > 0 {
				run.answer.hit, run.answer.end = true, got[0]
			}
		case setMatchAny, setScanAny:
			if len(got) > 0 {
				run.answer.hit, run.answer.id = true, got[0]
			}
		default:
			slices.Sort(got)
			run.answer.ids = got
		}
		return run, nil
	}

	s, err := streamstub.OpenFind(in, e.name, *size, in.alloc, streamstub.FindOptions{})
	if err != nil {
		return streamRun{}, err
	}
	// drain steps until the stream wants input (false) or is done (true).
	drain := func() (bool, error) {
		for {
			o, r, err := s.Step()
			if err != nil {
				return false, err
			}
			switch o.Kind {
			case streamstub.Match:
				run.answer.spans = append(run.answer.spans, span{r.ID, r.Start, r.End})
				if e.kind == patGroups {
					run.answer.groups = append(run.answer.groups, slotsOf(r.Groups))
				}
			case streamstub.Done:
				return true, nil
			default:
				return false, nil
			}
		}
	}
	done := false
push:
	for off := 0; off < len(input) && !done; off += chunk {
		rest := input[off:min(off+chunk, len(input))]
		for len(rest) > 0 {
			n, complete, err := s.Push(rest)
			if err != nil {
				return streamRun{}, err
			}
			if complete {
				break push
			}
			rest = rest[n:]
			if done, err = drain(); err != nil {
				return streamRun{}, err
			}
			if done {
				break
			}
		}
	}
	if !done {
		if err := s.Finish(); err != nil {
			return streamRun{}, err
		}
		if done, err = drain(); err != nil {
			return streamRun{}, err
		}
		if !done {
			return streamRun{}, errors.New("the stream was not done after finish")
		}
	}
	run.fuel = start - in.fuel()
	run.notes = s.NotesBytes()
	if e.kind == setFind {
		sortSpans(run.answer.spans)
	}
	return run, nil
}

// streamErrText explains a stream's error status in plain words.
func streamErrText(err error) string {
	var se *streamstub.Error
	if errors.As(err, &se) {
		switch se.Code {
		case abi.StreamUnboundedBufferCap:
			return fmt.Sprintf("%s: the stream had to keep more bytes than unbounded_buffer allows (status %d)", se.Call, se.Code)
		case abi.StreamPositionOverflow:
			return fmt.Sprintf("%s: the stream's position passed 4 GiB (status %d); a caller rebases before that", se.Call, se.Code)
		}
	}
	return err.Error()
}

// commas is n with thousands separators.
func commas(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
