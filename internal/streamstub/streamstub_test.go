package streamstub

import (
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// fake is a module whose exports a test scripts: each call records its
// arguments and answers what the script says.
type fake struct {
	mem   []byte
	calls []string
	args  [][]int32
	ans   map[string]func(args []int32) (int64, error)
}

func (f *fake) Mem() []byte { return f.mem }

func (f *fake) Call(fn string, args ...int32) (int64, error) {
	f.calls = append(f.calls, fn)
	f.args = append(f.args, append([]int32(nil), args...))
	if h, ok := f.ans[fn]; ok {
		return h(args)
	}
	return 0, nil
}

// bump is an allocator over f.mem from 16; fail makes the n-th call (1-based)
// fail.
func bump(f *fake, fail int) Alloc {
	cur, k := int32(16), 0
	return func(n int) (int32, error) {
		k++
		if k == fail {
			return 0, errors.New("no memory")
		}
		at := (cur + 7) &^ 7
		cur = at + int32(n) //nolint:gosec // a test size
		return at, nil
	}
}

var oneShot = compile.StreamSize{OneShot: true, StateBytes: 12, OutBytes: 8}

func status(st int32, n uint32) int64 { return int64(st)<<32 | int64(n) }

func TestKindAndError(t *testing.T) {
	for k, w := range map[Kind]string{Match: "match", NeedInput: "need-input", Done: "done"} {
		if k.String() != w {
			t.Errorf("%d: %q", k, k.String())
		}
	}
	if e := (&Error{"f_push", -12}); e.Error() != "f_push: status -12" {
		t.Errorf("%q", e.Error())
	}
}

func TestOpen(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	if _, err := Open(f, "m", compile.StreamSize{}, bump(f, 0), Options{}); err == nil {
		t.Error("a find stream opened as one-shot")
	}
	for _, fail := range []int{1, 2} {
		if _, err := Open(f, "m", oneShot, bump(f, fail), Options{}); err == nil {
			t.Errorf("alloc %d failing: opened", fail)
		}
	}
	f.ans = map[string]func([]int32) (int64, error){"m_open": func([]int32) (int64, error) { return 0, errors.New("trap") }}
	if _, err := Open(f, "m", oneShot, bump(f, 0), Options{}); err == nil {
		t.Error("open trapped: opened")
	}
	f.ans["m_open"] = func([]int32) (int64, error) { return abi.StreamBlockTooSmall, nil }
	var se *Error
	if _, err := Open(f, "m", oneShot, bump(f, 0), Options{}); !errors.As(err, &se) || se.Code != abi.StreamBlockTooSmall {
		t.Errorf("block too small: %v", err)
	}
	f.ans["m_open"] = func(args []int32) (int64, error) {
		if args[1] != 12 {
			t.Errorf("open size %d", args[1])
		}
		return 0, nil
	}
	if _, err := Open(f, "m", oneShot, bump(f, 0), Options{}); err != nil {
		t.Fatal(err)
	}
}

// A drive: pushes copied into memory 0, the answer from finish, the steps.
func TestDrive(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	var pushed []byte
	f.ans = map[string]func([]int32) (int64, error){
		"m_push": func(a []int32) (int64, error) {
			pushed = append(pushed, f.mem[a[1]:a[1]+a[2]]...)
			return 0, nil
		},
		"m_finish": func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(f.mem[a[1]:], uint32(len(pushed))) //nolint:gosec // a test length
			return status(0, 1), nil
		},
	}
	s, err := Open(f, "m", oneShot, bump(f, 0), Options{Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range []string{"ab", "", "cdef", "g"} {
		if c, err := s.Push([]byte(ch)); err != nil || c {
			t.Fatalf("push %q: %v %v", ch, c, err)
		}
		if o := s.Step(); o.Kind != NeedInput {
			t.Fatalf("after push: %v", o)
		}
	}
	if string(pushed) != "abcdefg" {
		t.Errorf("pushed %q", pushed)
	}
	if err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	if o := s.Step(); o != (Outcome{Match, 7}) {
		t.Errorf("answer %v", o)
	}
	if o := s.Step(); o.Kind != Done {
		t.Errorf("then %v", o)
	}
	if s.Calls != 6 {
		t.Errorf("%d calls", s.Calls)
	}
}

// A match_prefix stream's undecided push (status 0, no answer) writes its
// keep count to the answer area; NEED INPUT carries it until the next push.
func TestPrefixKeep(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	keep := []uint32{3, 0}
	f.ans = map[string]func([]int32) (int64, error){
		"m_push": func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(f.mem[a[3]:], keep[0])
			keep = keep[1:]
			return 0, nil
		},
	}
	size := oneShot
	size.Prefix = true
	s, err := Open(f, "m", size, bump(f, 0), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint32{3, 0} {
		if _, err := s.Push([]byte("ab")); err != nil {
			t.Fatal(err)
		}
		if o := s.Step(); o != (Outcome{NeedInput, want}) {
			t.Errorf("keep %d: %v", want, o)
		}
	}
	// A stream without match_prefix leaves the answer area unread.
	keep = []uint32{5}
	if s, err = Open(f, "m", oneShot, bump(f, 0), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Push([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	if o := s.Step(); o != (Outcome{Kind: NeedInput}) {
		t.Errorf("no match_prefix: %v", o)
	}
}

// COMPLETE from push: no error, the stream is done.
func TestComplete(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	f.ans = map[string]func([]int32) (int64, error){"m_push": func([]int32) (int64, error) { return status(abi.StreamComplete, 0), nil }}
	s, _ := Open(f, "m", oneShot, bump(f, 0), Options{})
	if c, err := s.Push([]byte("x")); err != nil || !c {
		t.Fatalf("%v %v", c, err)
	}
	if o := s.Step(); o.Kind != Done {
		t.Errorf("%v", o)
	}
}

// Error statuses and failed calls of push, finish and rebase.
func TestErrors(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	trap := func([]int32) (int64, error) { return 0, errors.New("trap") }
	s, _ := Open(f, "m", oneShot, bump(f, 0), Options{})
	f.ans = map[string]func([]int32) (int64, error){"m_push": trap, "m_finish": trap, "m_rebase": trap}
	if _, err := s.Push([]byte("x")); err == nil {
		t.Error("push trapped")
	}
	if err := s.Finish(); err == nil {
		t.Error("finish trapped")
	}
	if err := s.Rebase(3); err == nil {
		t.Error("rebase trapped")
	}
	code := func(c int64) func([]int32) (int64, error) { return func([]int32) (int64, error) { return c, nil } }
	f.ans = map[string]func([]int32) (int64, error){
		"m_push": code(status(abi.StreamFinished, 0)), "m_finish": code(status(abi.StreamFinished, 0)),
		"m_rebase": code(abi.StreamBelowFloor),
	}
	var se *Error
	if _, err := s.Push([]byte("x")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
		t.Errorf("push: %v", err)
	}
	if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
		t.Errorf("finish: %v", err)
	}
	if err := s.Rebase(1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
		t.Errorf("rebase: %v", err)
	}
	f.ans["m_rebase"] = func(a []int32) (int64, error) {
		if uint32(a[1]) != 0xFFFFFFF0 { //nolint:gosec // the u32's bits
			t.Errorf("rebase y %#x", a[1])
		}
		return 0, nil
	}
	if err := s.Rebase(0xFFFFFFF0); err != nil {
		t.Error(err)
	}
	// A chunk whose region cannot be had.
	s, _ = Open(f, "m", oneShot, bump(f, 3), Options{})
	if _, err := s.Push([]byte("x")); err == nil {
		t.Error("chunk alloc failed: pushed")
	}
}

// MoveState: the block is copied to a new address before every call after
// open, the old one scribbled over, and each call names the new one.
func TestMoveState(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	s, err := Open(f, "m", oneShot, bump(f, 0), Options{MoveState: true})
	if err != nil {
		t.Fatal(err)
	}
	a0 := f.args[0][0]
	copy(f.mem[a0:], "STATEBLOCK12")
	if _, err := s.Push([]byte("q")); err != nil {
		t.Fatal(err)
	}
	a1 := f.args[1][0]
	if a1 == a0 || string(f.mem[a1:a1+12]) != "STATEBLOCK12" || f.mem[a0] != 0xA5 {
		t.Errorf("not moved: %d → %d, %q", a0, a1, f.mem[a1:a1+12])
	}
	// A move that cannot get its new block.
	s, _ = Open(f, "m", oneShot, bump(f, 3), Options{MoveState: true})
	if err := s.Finish(); err == nil {
		t.Error("move alloc failed: finished")
	}
}

var findSize = compile.StreamSize{StateBytes: 64, OutBytes: 8, InputMin: 5}

// findFake is a `find` module modelled by the bytes it believes are in I:
// push drops `dropped` from the front and appends `written`, and every next
// checks that I, where the stub says it is, holds exactly those bytes.
type findFake struct {
	*fake
	t     *testing.T
	model []byte
	disc  int32
	next  func(args []int32) (int64, error)
}

func newFindFake(t *testing.T) *findFake {
	ff := &findFake{fake: &fake{mem: make([]byte, 1<<16)}, t: t}
	ff.ans = map[string]func([]int32) (int64, error){
		"f_discardable": func([]int32) (int64, error) { return int64(ff.disc), nil },
		"f_next": func(a []int32) (int64, error) {
			if got := ff.mem[a[1] : int(a[1])+len(ff.model)]; string(got) != string(ff.model) {
				t.Errorf("I holds %q, the module %q", got, ff.model)
			}
			if ff.next != nil {
				return ff.next(a)
			}
			return 0, nil
		},
	}
	return ff
}

// pushTo is f_push answering r after recording what was pushed.
func (ff *findFake) pushTo(i *int32, r int64) {
	ff.ans["f_push"] = func(a []int32) (int64, error) {
		ff.model = append(ff.model[a[1]:], ff.mem[int(*i)+len(ff.model)-int(a[1]):][:a[2]]...)
		return r, nil
	}
}

func TestOpenFind(t *testing.T) {
	f := &fake{mem: make([]byte, 4096)}
	if _, err := OpenFind(f, "f", oneShot, bump(f, 0), FindOptions{}); err == nil {
		t.Error("a one-shot stream opened as find")
	}
	for _, fail := range []int{1, 2} {
		if _, err := OpenFind(f, "f", findSize, bump(f, fail), FindOptions{}); err == nil {
			t.Errorf("alloc %d failing: opened", fail)
		}
	}
	f.ans = map[string]func([]int32) (int64, error){"f_open": func([]int32) (int64, error) { return 0, errors.New("trap") }}
	if _, err := OpenFind(f, "f", findSize, bump(f, 0), FindOptions{}); err == nil {
		t.Error("open trapped: opened")
	}
	f.ans["f_open"] = func([]int32) (int64, error) { return abi.StreamBlockTooSmall, nil }
	var se *Error
	if _, err := OpenFind(f, "f", findSize, bump(f, 0), FindOptions{}); !errors.As(err, &se) || se.Code != abi.StreamBlockTooSmall {
		t.Errorf("block too small: %v", err)
	}
	delete(f.ans, "f_open")
	sz := findSize
	var err error
	if sz.MaxInputBuffer, err = config.ParseMemorySize("6"); err != nil {
		t.Fatal(err)
	}
	s, err := OpenFind(f, "f", sz, bump(f, 0), FindOptions{Cap: 2})
	if err != nil {
		t.Fatal(err)
	}
	if s.cap != 2 || s.limit != 6 {
		t.Errorf("cap %d limit %d", s.cap, s.limit)
	}
	if s, _ = OpenFind(f, "f", sz, bump(f, 0), FindOptions{Limit: 9}); s.limit != 9 || s.cap != 1 {
		t.Errorf("cap %d limit %d", s.cap, s.limit)
	}
}

// Every way a push places its bytes — the first push, an append that fits,
// a move to I's start that then fits, a move and a grow, a new address each
// time — then the results, NEED INPUT with the keep count, and DONE.
func TestFindDrive(t *testing.T) {
	for _, opts := range []FindOptions{{Cap: 4}, {Cap: 4, MoveInput: true}, {Cap: 4, Options: Options{MoveState: true, Overwrite: true}}} {
		ff := newFindFake(t)
		s, err := OpenFind(ff, "f", findSize, bump(ff.fake, 0), opts)
		if err != nil {
			t.Fatal(err)
		}
		ff.pushTo(&s.i, 0)
		for _, p := range []struct {
			chunk string
			disc  int32
		}{{"abcd", 0}, {"", 0}, {"xy", 3}, {"0123456789", 1}, {"z", 0}} {
			ff.disc = p.disc
			ch := []byte(p.chunk)
			n, c, err := s.Push(ch)
			if err != nil || c || n != len(p.chunk) {
				t.Fatalf("%+v push %q: %d %v %v", opts, p.chunk, n, c, err)
			}
			if opts.Overwrite && len(ch) > 0 && ch[0] == p.chunk[0] {
				t.Errorf("chunk not overwritten: %q", ch)
			}
			// Every push is checked by a next.
			ff.next = func(a []int32) (int64, error) {
				binary.LittleEndian.PutUint32(ff.mem[a[4]:], 7)
				return 0, nil
			}
			if o, _, err := s.Step(); err != nil || o != (Outcome{NeedInput, 7}) {
				t.Fatalf("after push %q: %v %v", p.chunk, o, err)
			}
		}
		if string(ff.model) != "xy0123456789z" {
			t.Errorf("%+v: the module's bytes %q", opts, ff.model)
		}
		ff.disc = 10
		if n, err := s.Needed(); err != nil || n != 3 {
			t.Errorf("%+v: needed %d %v", opts, n, err)
		}
		ff.ans["f_discardable"] = func([]int32) (int64, error) { return 0, errors.New("trap") }
		if _, err := s.Needed(); err == nil {
			t.Error("discardable trapped: no error")
		}
		ff.ans["f_discardable"] = func([]int32) (int64, error) { return int64(ff.disc), nil }
		ff.next = func(a []int32) (int64, error) {
			if a[5] != 4 {
				t.Errorf("cap %d", a[5])
			}
			for k, v := range []uint32{1, 3, 4, 4} {
				binary.LittleEndian.PutUint32(ff.mem[int(a[4])+4*k:], v)
			}
			ff.next = func([]int32) (int64, error) { return abi.StreamNextDone, nil }
			return 2, nil
		}
		if err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		for _, w := range []Result{{Start: 1, End: 3}, {Start: 4, End: 4}} {
			if o, r, err := s.Step(); err != nil || o.Kind != Match || !reflect.DeepEqual(r, w) {
				t.Errorf("%v %v %v, want %v", o, r, err, w)
			}
		}
		for range 2 {
			if o, _, err := s.Step(); err != nil || o.Kind != Done {
				t.Errorf("then %v %v", o, err)
			}
		}
	}
}

// Under a limit a push takes what fits; next before any push hands a
// 1-byte region; COMPLETE from push.
func TestFindLimitAndComplete(t *testing.T) {
	ff := newFindFake(t)
	s, err := OpenFind(ff, "f", findSize, bump(ff.fake, 0), FindOptions{Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if o, _, err := s.Step(); err != nil || o.Kind != NeedInput || s.iCap != 1 {
		t.Fatalf("next before a push: %v %v cap %d", o, err, s.iCap)
	}
	ff.pushTo(&s.i, 0)
	if n, _, err := s.Push([]byte("abcdefgh")); err != nil || n != 5 {
		t.Fatalf("limited push: %d %v", n, err)
	}
	ff.disc = 2
	if n, _, err := s.Push([]byte("fgh")); err != nil || n != 2 || string(ff.model) != "cdefg" {
		t.Fatalf("limited push: %d %v %q", n, err, ff.model)
	}
	ff.ans["f_push"] = func([]int32) (int64, error) { return abi.StreamComplete, nil }
	ff.disc = 0
	if n, c, err := s.Push([]byte("h")); err != nil || !c || n != 0 {
		t.Errorf("complete: %d %v %v", n, c, err)
	}
}

// Failed calls, failed allocations and error answers of every call.
func TestFindErrors(t *testing.T) {
	var se *Error
	trap := func([]int32) (int64, error) { return 0, errors.New("trap") }
	code := func(c int64) func([]int32) (int64, error) { return func([]int32) (int64, error) { return c, nil } }
	open := func(fail int, opts FindOptions) (*findFake, *Find) {
		ff := newFindFake(t)
		s, err := OpenFind(ff, "f", findSize, bump(ff.fake, fail), opts)
		if err != nil {
			t.Fatal(err)
		}
		ff.pushTo(&s.i, 0)
		return ff, s
	}
	// Allocations: 1 block, 2 out, 3 I, 4 the next I.
	if _, s := open(3, FindOptions{}); true {
		if _, _, err := s.Push([]byte("a")); err == nil {
			t.Error("first push: I not allocated, pushed")
		}
	}
	if _, s := open(3, FindOptions{}); true {
		if _, _, err := s.Step(); err == nil {
			t.Error("next before a push: I not allocated, stepped")
		}
	}
	for _, opts := range []FindOptions{{}, {MoveInput: true}} {
		ff, s := open(4, opts)
		if _, _, err := s.Push([]byte("ab")); err != nil {
			t.Fatal(err)
		}
		ff.disc = 0
		if _, _, err := s.Push([]byte("cd")); err == nil {
			t.Errorf("%+v: grow not allocated, pushed", opts)
		}
	}
	if _, s := open(3, FindOptions{Options: Options{MoveState: true}}); true {
		if err := s.Finish(); err == nil {
			t.Error("move alloc failed: finished")
		}
	}
	// discardable.
	ff, s := open(0, FindOptions{})
	if _, _, err := s.Push([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []int32{-1, 3} {
		ff.disc = d
		if _, _, err := s.Push([]byte("c")); err == nil {
			t.Errorf("discardable %d: pushed", d)
		}
	}
	ff.ans["f_discardable"] = trap
	if _, _, err := s.Push([]byte("c")); err == nil {
		t.Error("discardable trapped: pushed")
	}
	// push, finish, rebase, next.
	ff, s = open(0, FindOptions{})
	ff.ans["f_push"], ff.ans["f_finish"], ff.ans["f_rebase"] = trap, trap, trap
	if _, _, err := s.Push([]byte("c")); err == nil {
		t.Error("push trapped")
	}
	if err := s.Finish(); err == nil {
		t.Error("finish trapped")
	}
	if err := s.Rebase(1); err == nil {
		t.Error("rebase trapped")
	}
	ff.ans["f_push"], ff.ans["f_finish"], ff.ans["f_rebase"] = code(abi.StreamPositionOverflow), code(abi.StreamFinished), code(abi.StreamBelowFloor)
	if _, _, err := s.Push([]byte("c")); !errors.As(err, &se) || se.Code != abi.StreamPositionOverflow {
		t.Errorf("push: %v", err)
	}
	if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
		t.Errorf("finish: %v", err)
	}
	if err := s.Rebase(1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
		t.Errorf("rebase: %v", err)
	}
	ff.ans["f_rebase"] = code(0)
	if err := s.Rebase(1); err != nil {
		t.Error(err)
	}
	ff.next = trap
	if _, _, err := s.Step(); err == nil {
		t.Error("next trapped: stepped")
	}
	for _, c := range []int64{abi.StreamAttemptTooOld, 5} {
		ff.next = code(c)
		if _, _, err := s.Step(); !errors.As(err, &se) || int64(se.Code) != c {
			t.Errorf("next %d: %v", c, err)
		}
	}
}

// WANT NOTES: N given at the size asked, the old records first and the rest
// scribbled over (the module clears what it uses), moved before every next under MoveNotes; Armed sets the flag after
// open; a size not larger than N or over NotesMax is an error.
func TestFindNotes(t *testing.T) {
	sz := findSize
	sz.NotesMax = 64
	ff := newFindFake(t)
	s, err := OpenFind(ff, "f", sz, bump(ff.fake, 0), FindOptions{Armed: true, MoveNotes: true})
	if err != nil {
		t.Fatal(err)
	}
	if fl := binary.LittleEndian.Uint32(ff.mem[s.a+abi.StreamFindFlagsOff:]); fl&abi.StreamFindArmed == 0 {
		t.Errorf("flags %#x", fl)
	}
	var ns []int32
	asks := []uint32{16, 32}
	wrote := false // the module wrote a record into N
	ff.next = func(a []int32) (int64, error) {
		ns = append(ns, a[2])
		if wrote && ff.mem[a[2]] != 0xEE {
			t.Errorf("N at %d lost its record: %#x", a[2], ff.mem[a[2]])
		}
		for k := 1; k < int(a[3]); k++ {
			if ff.mem[int(a[2])+k] != 0xC3 {
				t.Fatalf("N byte %d of %d not scribbled: %#x", k, a[3], ff.mem[int(a[2])+k])
			}
		}
		if len(asks) > 0 {
			if a[3] > 0 {
				ff.mem[a[2]] = 0xEE
				wrote = true
			}
			binary.LittleEndian.PutUint32(ff.mem[a[4]:], asks[0])
			asks = asks[1:]
			return abi.StreamNextWantNotes, nil
		}
		return 0, nil
	}
	if o, _, err := s.Step(); err != nil || o.Kind != NeedInput {
		t.Fatalf("%v %v", o, err)
	}
	if s.NotesAsked != 2 || s.NotesBytes() != 32 || len(s.Notes()) != 32 || len(ns) != 3 {
		t.Errorf("asked %d, %d bytes, calls %v", s.NotesAsked, s.NotesBytes(), ns)
	}
	if _, _, err := s.Step(); err != nil || ns[3] == ns[2] {
		t.Errorf("N not moved: %v %v", ns, err)
	}
	for _, ask := range []uint32{32, 128} {
		ff.next = func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(ff.mem[a[4]:], ask)
			return abi.StreamNextWantNotes, nil
		}
		if _, _, err := s.Step(); err == nil {
			t.Errorf("WANT NOTES of %d: stepped", ask)
		}
	}
	// N that cannot be had, asked for or moved.
	for _, opts := range []FindOptions{{}, {MoveNotes: true}} {
		ff = newFindFake(t)
		s, _ = OpenFind(ff, "f", sz, bump(ff.fake, 4), opts)
		s.n, s.nCap = 8, 8 // as if given already
		ff.next = func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(ff.mem[a[4]:], 16)
			return abi.StreamNextWantNotes, nil
		}
		if _, _, err := s.Step(); err == nil {
			t.Errorf("%+v: N not allocated, stepped", opts)
		}
	}
}

// A set's one-shot answers: one id; the `_all` form's ids, ascending (an
// i64 mask, a bitmap past 64 ids), and a marker the caller cannot take for
// an id when the count and the bits disagree.
func TestSetAnswers(t *testing.T) {
	for _, c := range []struct {
		size compile.StreamSize
		bits []int
		n    uint32
		want []uint32
	}{
		{compile.StreamSize{OneShot: true, StateBytes: 8, OutBytes: 8, Answer: compile.StreamAnswerID, IDSpace: 5}, nil, 1, []uint32{3}},
		{compile.StreamSize{OneShot: true, StateBytes: 8, OutBytes: 8, Answer: compile.StreamAnswerIDs, IDSpace: 10}, []int{1, 9}, 2, []uint32{1, 9}},
		{compile.StreamSize{OneShot: true, StateBytes: 8, OutBytes: 16, Answer: compile.StreamAnswerIDs, IDSpace: 70}, []int{0, 64, 69}, 3, []uint32{0, 64, 69}},
		{compile.StreamSize{OneShot: true, StateBytes: 8, OutBytes: 8, Answer: compile.StreamAnswerIDs, IDSpace: 10}, []int{2}, 2, []uint32{2, 0xFFFFFFFF}},
	} {
		f := &fake{mem: make([]byte, 4096)}
		f.ans = map[string]func([]int32) (int64, error){"m_finish": func(a []int32) (int64, error) {
			if c.size.Answer == compile.StreamAnswerID {
				binary.LittleEndian.PutUint32(f.mem[a[1]:], 3)
			}
			for _, b := range c.bits {
				f.mem[int(a[1])+b/8] |= 1 << (b % 8)
			}
			return status(0, c.n), nil
		}}
		s, err := Open(f, "m", c.size, bump(f, 0), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		var got []uint32
		for o := s.Step(); o.Kind == Match; o = s.Step() {
			got = append(got, o.Value)
		}
		if len(got) != len(c.want) {
			t.Fatalf("%+v: %v", c.size, got)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%+v: %v, want %v", c.size, got, c.want)
			}
		}
	}
}

// A set's find: {id, start, end} entries, and Armed sets the flag at every
// offset the size names.
func TestSetFind(t *testing.T) {
	sz := findSize
	sz.Answer = compile.StreamAnswerSetFind
	sz.ArmFlags = []int{40, 72}
	sz.StateBytes = 128
	ff := newFindFake(t)
	s, err := OpenFind(ff, "f", sz, bump(ff.fake, 0), FindOptions{Armed: true, Cap: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range sz.ArmFlags {
		if fl := binary.LittleEndian.Uint32(ff.mem[int(s.a)+off:]); fl&abi.StreamFindArmed == 0 {
			t.Errorf("flags at %d: %#x", off, fl)
		}
	}
	if fl := binary.LittleEndian.Uint32(ff.mem[int(s.a)+abi.StreamFindFlagsOff:]); fl != 0 {
		t.Errorf("a pattern's flags word set in a set's block: %#x", fl)
	}
	ff.next = func(a []int32) (int64, error) {
		for k, v := range []uint32{7, 1, 3, 2, 4, 4} {
			binary.LittleEndian.PutUint32(ff.mem[int(a[4])+4*k:], v)
		}
		ff.next = func([]int32) (int64, error) { return abi.StreamNextDone, nil }
		return 2, nil
	}
	for _, w := range []Result{{ID: 7, Start: 1, End: 3}, {ID: 2, Start: 4, End: 4}} {
		if o, r, err := s.Step(); err != nil || o.Kind != Match || !reflect.DeepEqual(r, w) {
			t.Errorf("%v %v %v, want %v", o, r, err, w)
		}
	}
}

// A find_func stream's re-reading allowance, switched off or emptied: a flag
// and a word of its state block.
func TestFindAllowance(t *testing.T) {
	sz := findSize
	sz.CreditOff = 24
	for _, c := range []struct {
		opts   FindOptions
		flags  uint32
		credit uint32
	}{{FindOptions{}, 0, 4096}, {FindOptions{NoCredit: true}, 0, 0}, {FindOptions{NoAllowance: true}, abi.StreamFindNoAllowance, 4096}} {
		ff := newFindFake(t)
		ff.ans["f_open"] = func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(ff.mem[int(a[0])+sz.CreditOff:], 4096)
			return 0, nil
		}
		s, err := OpenFind(ff, "f", sz, bump(ff.fake, 0), c.opts)
		if err != nil {
			t.Fatal(err)
		}
		fl := binary.LittleEndian.Uint32(ff.mem[int(s.a)+abi.StreamFindFlagsOff:])
		cr := binary.LittleEndian.Uint32(ff.mem[int(s.a)+sz.CreditOff:])
		if fl != c.flags || cr != c.credit {
			t.Errorf("%+v: flags %#x, credit %d; want %#x, %d", c.opts, fl, cr, c.flags, c.credit)
		}
	}
}

// Buffers that never grow: an input buffer of InputMin bytes, the notes that
// go with it given at once, and WANT NOTES an error.
func TestFindFixed(t *testing.T) {
	for _, c := range []struct{ most, least, want int }{{0, 0, 0}, {64, 0, 64}, {64, 24, 24}} {
		sz := findSize
		sz.NotesMax, sz.NotesMin = int64(c.most), int64(c.least)
		ff := newFindFake(t)
		s, err := OpenFind(ff, "f", sz, bump(ff.fake, 0), FindOptions{Fixed: true})
		if err != nil || s.NotesBytes() != c.want || s.limit != sz.InputMin {
			t.Fatalf("%+v: %v, notes %d, limit %d", c, err, s.NotesBytes(), s.limit)
		}
		ff.next = func(a []int32) (int64, error) {
			binary.LittleEndian.PutUint32(ff.mem[a[4]:], 64)
			return abi.StreamNextWantNotes, nil
		}
		if _, _, err := s.Step(); err == nil {
			t.Errorf("%+v: WANT NOTES granted", c)
		}
	}
}

// A groups_func stream's results: each group's start and end after group 0,
// abi.StreamGroupNone for a group that took no part.
func TestGroupsFind(t *testing.T) {
	sz := findSize
	sz.Answer = compile.StreamAnswerGroups
	sz.Groups = 3
	sz.OutBytes = abi.StreamGroupsEntryBytes(3)
	ff := newFindFake(t)
	s, err := OpenFind(ff, "f", sz, bump(ff.fake, 0), FindOptions{Cap: 2})
	if err != nil {
		t.Fatal(err)
	}
	none := uint32(abi.StreamGroupNone)
	ff.next = func(a []int32) (int64, error) {
		for k, v := range []uint32{1, 5, 1, 2, none, none, 6, 9, 6, 7, 8, 9} {
			binary.LittleEndian.PutUint32(ff.mem[int(a[4])+4*k:], v)
		}
		ff.next = func([]int32) (int64, error) { return abi.StreamNextDone, nil }
		return 2, nil
	}
	for _, w := range []Result{{Start: 1, End: 5, Groups: []uint32{1, 2, none, none}}, {Start: 6, End: 9, Groups: []uint32{6, 7, 8, 9}}} {
		if o, r, err := s.Step(); err != nil || o.Kind != Match || !reflect.DeepEqual(r, w) {
			t.Errorf("%v %v %v, want %v", o, r, err, w)
		}
	}
}
