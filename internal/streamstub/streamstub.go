// Package streamstub is the harnesses' copy of what a generated stub does with
// a stream (compile/stream_emit.go, internal/abi "Streams"): where the state
// block and the answer area are, the module calls of open, push, finish and
// rebase, and what step yields from them. Every harness that drives a stream
// takes it from here, so none of them can drift from the stubs on its own.
//
// It works over a []byte view of memory 0 and an allocator the harness
// supplies, so the root module stays free of a WASM runtime.
package streamstub

import (
	"encoding/binary"
	"fmt"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/internal/abi"
)

// Module is what a stream needs of the harness's instance.
type Module interface {
	// Mem is memory 0: the module's own in a standalone build, the host's in
	// an embedded one. Every stream region is there.
	Mem() []byte
	// Call calls the export fn with i32 arguments; an i32 result comes back
	// sign-extended.
	Call(fn string, args ...int32) (int64, error)
}

// Alloc returns the address of n bytes of memory 0 a stream may use. It may
// grow memory.
type Alloc func(n int) (int32, error)

// Kind is what one step yields.
type Kind int

const (
	// Match: an answer — for match_func, the end of the input, which matched.
	Match Kind = iota
	// NeedInput: every byte pushed has been read and nothing is decided;
	// Value is the keep count (`find` streams and a match_prefix stream; 0 on
	// another one-shot stream).
	NeedInput
	// Done: nothing more will come.
	Done
)

func (k Kind) String() string {
	switch k {
	case Match:
		return "match"
	case NeedInput:
		return "need-input"
	}
	return "done"
}

// Outcome is one step.
type Outcome struct {
	Kind  Kind
	Value uint32
}

// Error is a negative status a module call answered.
type Error struct {
	Call string
	Code int32
}

func (e *Error) Error() string { return fmt.Sprintf("%s: status %d", e.Call, e.Code) }

// Options are a drive's switches, for the memory drives a stub may do.
type Options struct {
	// MoveState copies the state block to a new address before every call:
	// a stub's stream value may move between calls (a Rust move), and the
	// module must hold no address.
	MoveState bool
	// Overwrite changes the chunk's bytes right after push returns: the
	// caller may reuse its buffer then. (One-shot: the copy in memory 0 the
	// module read; `find`: the slice passed, so pass a copy.)
	Overwrite bool
}

// OneShot is a one-shot stream (match_func): push scans the chunk in place.
type OneShot struct {
	m     Module
	name  string
	size  compile.StreamSize
	alloc Alloc
	opts  Options

	a, out   int32
	chunk    int32
	chunkCap int
	queue    []uint32
	keep     uint32 // a match_prefix stream's keep count, from its last push
	complete bool
	finished bool
	Calls    int // module calls made
}

// Open opens a one-shot stream of export name (its config name).
func Open(m Module, name string, size compile.StreamSize, alloc Alloc, opts Options) (*OneShot, error) {
	if !size.OneShot {
		return nil, fmt.Errorf("streamstub: %s is not a one-shot stream", name)
	}
	s := &OneShot{m: m, name: name, size: size, alloc: alloc, opts: opts}
	var err error
	if s.a, err = alloc(size.StateBytes); err != nil {
		return nil, err
	}
	if s.out, err = alloc(size.OutBytes); err != nil {
		return nil, err
	}
	r, err := s.call("_open", s.a, int32(size.StateBytes)) //nolint:gosec // a small size
	if err != nil {
		return nil, err
	}
	if r != 0 {
		return nil, &Error{name + "_open", int32(r)} //nolint:gosec // an i32 result
	}
	return s, nil
}

// call calls <name><suffix>, moving the state block first when asked to.
func (s *OneShot) call(suffix string, args ...int32) (int64, error) {
	if s.opts.MoveState && s.Calls > 0 {
		na, err := s.alloc(s.size.StateBytes)
		if err != nil {
			return 0, err
		}
		mem := s.m.Mem()
		copy(mem[na:int(na)+s.size.StateBytes], mem[s.a:int(s.a)+s.size.StateBytes])
		for i := range s.size.StateBytes {
			mem[int(s.a)+i] = 0xA5
		}
		s.a = na
		args[0] = na
	}
	s.Calls++
	return s.m.Call(s.name+suffix, args...)
}

// split is a one-shot push/finish result: status, answers.
func split(r int64) (int32, uint32) { return int32(r >> 32), uint32(r) } //nolint:gosec // the two halves

// Push pushes chunk, scanned in place from a region of memory 0 it is copied
// to (the caller's buffer). complete: the stream is finished, nothing more
// can change its answer. A negative status other than COMPLETE is an *Error.
func (s *OneShot) Push(chunk []byte) (complete bool, err error) {
	if len(chunk) > s.chunkCap {
		if s.chunk, err = s.alloc(len(chunk)); err != nil {
			return false, err
		}
		s.chunkCap = len(chunk)
	}
	copy(s.m.Mem()[s.chunk:], chunk)
	r, err := s.call("_push", s.a, s.chunk, int32(len(chunk)), s.out) //nolint:gosec // a chunk length
	if err != nil {
		return false, err
	}
	if s.opts.Overwrite {
		mem := s.m.Mem()
		for i := range chunk {
			mem[int(s.chunk)+i] ^= 0xFF
		}
	}
	st, n := split(r)
	switch {
	case st == abi.StreamComplete:
		s.complete = true
	case st < 0:
		return false, &Error{s.name + "_push", st}
	}
	s.take(n)
	if s.size.Prefix && st == 0 && n == 0 {
		s.keep = binary.LittleEndian.Uint32(s.m.Mem()[s.out:])
	}
	return s.complete, nil
}

// take queues the n answers push or finish wrote: match_func's end, a set's
// one id (scan_any, match_any), or the n ids of a set's `_all` form —
// ascending.
func (s *OneShot) take(n uint32) {
	if n == 0 {
		return
	}
	mem := s.m.Mem()
	if s.size.Answer != compile.StreamAnswerIDs {
		s.queue = append(s.queue, binary.LittleEndian.Uint32(mem[s.out:]))
		return
	}
	got := uint32(0)
	for id := range s.size.IDSpace {
		if mem[int(s.out)+id>>3]>>(id&7)&1 != 0 {
			s.queue = append(s.queue, uint32(id)) //nolint:gosec // an id
			got++
		}
	}
	if got != n {
		// The count and the bits disagree: queue a marker the caller's check
		// cannot take for an id.
		s.queue = append(s.queue, 0xFFFFFFFF)
	}
}

// Needed is the bytes at I's end the module still needs: those it does not
// call discardable.
func (s *Find) Needed() (int, error) {
	r, err := s.call("_discardable", s.a)
	if err != nil {
		return 0, err
	}
	return s.iLen - int(r), nil
}

// Finish marks the end of the input.
func (s *OneShot) Finish() error {
	r, err := s.call("_finish", s.a, s.out)
	if err != nil {
		return err
	}
	st, n := split(r)
	if st < 0 {
		return &Error{s.name + "_finish", st}
	}
	s.finished = true
	s.take(n)
	return nil
}

// Rebase makes the next byte pushed position y.
func (s *OneShot) Rebase(y uint32) error {
	r, err := s.call("_rebase", s.a, int32(y)) //nolint:gosec // the u32's bits
	if err != nil {
		return err
	}
	if r != 0 {
		return &Error{s.name + "_rebase", int32(r)} //nolint:gosec // an i32 result
	}
	return nil
}

// Step is what a stub's step yields: the answers push and finish returned,
// one at a time; then DONE once the stream is complete or finished, NEED
// INPUT before.
func (s *OneShot) Step() Outcome {
	if len(s.queue) > 0 {
		v := s.queue[0]
		s.queue = s.queue[1:]
		return Outcome{Match, v}
	}
	if s.complete || s.finished {
		return Outcome{Kind: Done}
	}
	return Outcome{Kind: NeedInput, Value: s.keep}
}

// FindOptions are a `find` stream drive's switches.
type FindOptions struct {
	Options
	// MoveInput hands the input buffer over at a NEW address after every
	// push (the module must hold no address).
	MoveInput bool
	// Limit caps the input buffer (max_input_buffer; 0: the entry's own, or
	// none), so a push may take only part of its chunk.
	Limit int
	// Fixed: a caller that hands over buffers which never grow — an input buffer
	// of size.InputMin bytes, notes of size.NotesFixed().
	Fixed bool
	// Cap is the results buffer's entries next is handed: a batch size (0: 1,
	// what a stream opened without one takes).
	Cap int
	// Armed arms the stream's notes from its first byte (a harness's switch,
	// abi.StreamFindArmed; a stub never sets it): an unbounded find then asks
	// for N at its first next and walks with notes throughout.
	Armed bool
	// NoAllowance: a find_func stream never waits for its re-reading credit
	// (abi.StreamFindNoAllowance), so every match comes as soon as it is
	// decided. NoCredit: it starts with none, so it waits often.
	NoAllowance, NoCredit bool
	// MoveNotes hands N over at a NEW address before every next, the old
	// one scribbled over (the module must hold no address of N either).
	MoveNotes bool
}

// Result is one `find` result, in stream positions; ID is a set find's
// pattern id (0 for a pattern's). Groups is a groups_func stream's slots of
// groups 1…, two per group (abi.StreamGroupNone: the group took no part).
type Result struct {
	ID, Start, End uint32
	Groups         []uint32
}

// Find is a `find` stream (find_func): push copies the chunk into the input
// buffer I the stub owns, next reads it.
type Find struct {
	m     Module
	name  string
	size  compile.StreamSize
	alloc Alloc
	opts  FindOptions

	a, out     int32
	i          int32
	iCap, iLen int
	started    bool
	limit      int
	cap        int
	batch      []Result
	keep       uint32
	done       bool
	n          int32 // the notes buffer N, nCap bytes (0, 0: none yet)
	nCap       int
	Calls      int // module calls made
	// NotesAsked counts the WANT NOTES answers.
	NotesAsked int
}

// OpenFind opens a `find` stream of export name.
func OpenFind(m Module, name string, size compile.StreamSize, alloc Alloc, opts FindOptions) (*Find, error) {
	if size.OneShot {
		return nil, fmt.Errorf("streamstub: %s is a one-shot stream", name)
	}
	s := &Find{m: m, name: name, size: size, alloc: alloc, opts: opts, cap: 1}
	if opts.Cap > 0 {
		s.cap = opts.Cap
	}
	if s.limit = opts.Limit; opts.Fixed {
		s.limit = size.InputMin
	} else if s.limit == 0 && size.MaxInputBuffer.IsSet() {
		s.limit = int(size.MaxInputBuffer.Bytes()) //nolint:gosec // a configured size
	}
	var err error
	if s.a, err = alloc(size.StateBytes); err != nil {
		return nil, err
	}
	if s.out, err = alloc(s.cap * s.entryBytes()); err != nil {
		return nil, err
	}
	r, err := s.call("_open", s.a, int32(size.StateBytes)) //nolint:gosec // a small size
	if err != nil {
		return nil, err
	}
	if r != 0 {
		return nil, &Error{name + "_open", int32(r)} //nolint:gosec // an i32 result
	}
	if opts.Armed {
		offs := size.ArmFlags
		if size.Answer != compile.StreamAnswerSetFind {
			offs = []int{abi.StreamFindFlagsOff}
		}
		mem := m.Mem()
		for _, off := range offs {
			at := int(s.a) + off
			binary.LittleEndian.PutUint32(mem[at:], binary.LittleEndian.Uint32(mem[at:])|abi.StreamFindArmed)
		}
	}
	if at := int(s.a) + size.CreditOff; size.CreditOff > 0 {
		mem := m.Mem()
		if opts.NoCredit {
			binary.LittleEndian.PutUint32(mem[at:], 0)
		}
		if opts.NoAllowance {
			at = int(s.a) + abi.StreamFindFlagsOff
			binary.LittleEndian.PutUint32(mem[at:], binary.LittleEndian.Uint32(mem[at:])|abi.StreamFindNoAllowance)
		}
	}
	if n := size.NotesFixed(); opts.Fixed && n > 0 {
		return s, s.placeNotes(int(n))
	}
	return s, nil
}

// entryBytes is one result's bytes in out.
func (s *Find) entryBytes() int {
	switch s.size.Answer {
	case compile.StreamAnswerSetFind:
		return abi.StreamSetFindEntryBytes
	case compile.StreamAnswerGroups:
		return abi.StreamGroupsEntryBytes(s.size.Groups)
	}
	return abi.StreamFindEntryBytes
}

// NotesBytes is the size of the notes buffer the stream holds.
func (s *Find) NotesBytes() int { return s.nCap }

// Notes is the notes buffer, in memory 0 (nil before the module asked).
func (s *Find) Notes() []byte { return s.m.Mem()[s.n : int(s.n)+s.nCap] }

// notes gives N the size next asked for: a new region, the old records at its
// start and the rest left as realloc leaves it — here scribbled over, since
// the module clears what it uses.
func (s *Find) notes(size int) error {
	if size <= s.nCap || int64(size) > s.size.NotesMax || s.opts.Fixed {
		return fmt.Errorf("%s_next: WANT NOTES of %d bytes, holding %d, the most %d", s.name, size, s.nCap, s.size.NotesMax)
	}
	return s.placeNotes(size)
}

// placeNotes moves N to a new region of size bytes, its records at the start,
// the rest and the old region scribbled over.
func (s *Find) placeNotes(size int) error {
	nn, err := s.alloc(size)
	if err != nil {
		return err
	}
	mem := s.m.Mem()
	copy(mem[nn:int(nn)+s.nCap], mem[s.n:int(s.n)+s.nCap])
	fillBytes(mem[int(nn)+s.nCap:int(nn)+size], 0xC3)
	fillBytes(mem[s.n:int(s.n)+s.nCap], 0x5A)
	s.n, s.nCap = nn, size
	return nil
}

func (s *Find) call(suffix string, args ...int32) (int64, error) {
	if s.opts.MoveState && s.Calls > 0 {
		na, err := s.alloc(s.size.StateBytes)
		if err != nil {
			return 0, err
		}
		mem := s.m.Mem()
		copy(mem[na:int(na)+s.size.StateBytes], mem[s.a:int(s.a)+s.size.StateBytes])
		for k := range s.size.StateBytes {
			mem[int(s.a)+k] = 0xA5
		}
		s.a = na
		args[0] = na
	}
	s.Calls++
	return s.m.Call(s.name+suffix, args...)
}

// capped is n bounded by the input buffer's limit.
func (s *Find) capped(n int) int {
	if s.limit > 0 && n > s.limit {
		return s.limit
	}
	return n
}

// regrow moves I to a new region of n bytes, its live bytes from from.
func (s *Find) regrow(n, from int) error {
	ni, err := s.alloc(max(n, 1))
	if err != nil {
		return err
	}
	mem := s.m.Mem()
	copy(mem[ni:], mem[int(s.i)+from:int(s.i)+s.iLen])
	s.i, s.iCap, s.iLen = ni, max(n, 1), s.iLen-from
	return nil
}

// Push pushes chunk as a stub does (A4 "What a push does"): the first push
// allocates I; a later one asks discardable, appends when the chunk fits,
// else moves the bytes that stay to I's start and grows I up to the limit;
// then the module records what was dropped and written. It returns the
// bytes taken — fewer than the chunk when the limit is reached — and
// complete when the stream answers COMPLETE. A negative status other than
// COMPLETE is an *Error.
func (s *Find) Push(chunk []byte) (taken int, complete bool, err error) {
	dropped := 0
	if !s.started {
		if err := s.regrow(s.capped(len(chunk)), 0); err != nil {
			return 0, false, err
		}
		s.started = true
	} else {
		r, err := s.call("_discardable", s.a)
		if err != nil {
			return 0, false, err
		}
		d := int(r)
		if d < 0 || d > s.iLen {
			return 0, false, fmt.Errorf("%s_discardable: %d of %d bytes", s.name, d, s.iLen)
		}
		switch {
		case s.opts.MoveInput:
			// A new address: the bytes that stay move with it.
			if err := s.regrow(s.capped(max(s.iLen-d+len(chunk), s.iCap)), d); err != nil {
				return 0, false, err
			}
			dropped = d
		case s.iLen+len(chunk) <= s.iCap:
		default:
			mem := s.m.Mem()
			copy(mem[s.i:], mem[int(s.i)+d:int(s.i)+s.iLen])
			s.iLen -= d
			dropped = d
			if s.iLen+len(chunk) > s.iCap {
				if err := s.regrow(s.capped(max(s.iLen+len(chunk), 2*s.iCap)), 0); err != nil {
					return 0, false, err
				}
			}
		}
	}
	n := min(len(chunk), s.iCap-s.iLen)
	copy(s.m.Mem()[int(s.i)+s.iLen:], chunk[:n])
	r, err := s.call("_push", s.a, int32(dropped), int32(n)) //nolint:gosec // sizes under 2^31
	if err != nil {
		return 0, false, err
	}
	switch {
	case r == abi.StreamComplete:
		return 0, true, nil
	case r < 0:
		return 0, false, &Error{s.name + "_push", int32(r)} //nolint:gosec // an i32 result
	}
	s.iLen += n
	if s.opts.Overwrite {
		for k := range chunk {
			chunk[k] ^= 0xFF
		}
	}
	return n, false, nil
}

// Finish marks the end of the input.
func (s *Find) Finish() error {
	r, err := s.call("_finish", s.a)
	if err != nil {
		return err
	}
	if r != 0 {
		return &Error{s.name + "_finish", int32(r)} //nolint:gosec // an i32 result
	}
	return nil
}

// Rebase makes the next byte pushed position y.
func (s *Find) Rebase(y uint32) error {
	r, err := s.call("_rebase", s.a, int32(y)) //nolint:gosec // the u32's bits
	if err != nil {
		return err
	}
	if r != 0 {
		return &Error{s.name + "_rebase", int32(r)} //nolint:gosec // an i32 result
	}
	return nil
}

// Step is what a stub's step yields: the results of the last next, one at a
// time, then another next — a result, NEED INPUT with the keep count, or
// DONE. A negative answer of next is an *Error (the stream is dead).
func (s *Find) Step() (Outcome, Result, error) {
	if len(s.batch) == 0 && !s.done {
		if err := s.next(); err != nil {
			return Outcome{}, Result{}, err
		}
		if len(s.batch) == 0 && !s.done {
			return Outcome{NeedInput, s.keep}, Result{}, nil
		}
	}
	if len(s.batch) > 0 {
		r := s.batch[0]
		s.batch = s.batch[1:]
		return Outcome{Kind: Match}, r, nil
	}
	return Outcome{Kind: Done}, Result{}, nil
}

func (s *Find) next() error {
	if !s.started {
		// Nothing pushed yet: I is a 1-byte region of no bytes.
		if err := s.regrow(1, 0); err != nil {
			return err
		}
		s.started = true
	}
	if s.opts.MoveNotes && s.nCap > 0 {
		if err := s.placeNotes(s.nCap); err != nil {
			return err
		}
	}
	r, err := s.call("_next", s.a, s.i, s.n, int32(s.nCap), s.out, int32(s.cap)) //nolint:gosec // sizes under 2^31
	if err != nil {
		return err
	}
	mem := s.m.Mem()
	switch {
	case r == abi.StreamNextWantNotes:
		s.NotesAsked++
		if err := s.notes(int(binary.LittleEndian.Uint32(mem[s.out:]))); err != nil {
			return err
		}
		return s.next()
	case r == abi.StreamNextDone:
		s.done = true
	case r == 0:
		s.keep = binary.LittleEndian.Uint32(mem[s.out:])
	case r < 0 || r > int64(s.cap):
		return &Error{s.name + "_next", int32(r)} //nolint:gosec // an i32 result
	default:
		for k := range int(r) {
			at := int(s.out) + k*s.entryBytes()
			if s.size.Answer == compile.StreamAnswerSetFind {
				s.batch = append(s.batch, Result{ID: binary.LittleEndian.Uint32(mem[at:]), Start: binary.LittleEndian.Uint32(mem[at+4:]), End: binary.LittleEndian.Uint32(mem[at+8:])})
				continue
			}
			res := Result{Start: binary.LittleEndian.Uint32(mem[at:]), End: binary.LittleEndian.Uint32(mem[at+4:])}
			if s.size.Answer == compile.StreamAnswerGroups {
				for j := 2; j < 2*s.size.Groups; j++ {
					res.Groups = append(res.Groups, binary.LittleEndian.Uint32(mem[at+4*j:]))
				}
			}
			s.batch = append(s.batch, res)
		}
	}
	return nil
}

// fillBytes sets every byte of b to v by doubling copies (memmove), not a loop
// per byte.
func fillBytes(b []byte, v byte) {
	if len(b) == 0 {
		return
	}
	b[0] = v
	for k := 1; k < len(b); k *= 2 {
		copy(b[k:], b[:k])
	}
}
