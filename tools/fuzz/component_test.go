package fuzz

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/goccy/go-yaml"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/component"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/generate"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// The SET adapters of `wasm_format: component`, driven directly.
//
// Every canonical export is also a RAW core export (the core module keeps them
// so `wasm-tools component unbundle` yields something the module-path harnesses
// can drive), so these tests instantiate the CORE module and call the adapters
// by their canonical names. No component runtime is involved, which is why this
// can live in Go: wasmtime-go has no component API.
//
// The one thing a bare core module cannot supply is the `[resource-new]` canon
// builtin the scanner's constructor calls. It is stubbed with a host function
// that returns its argument, which is exactly what the real builtin does as far
// as the guest can observe: hand back a handle the guest then passes to `next`.
// The REAL builtin returns an opaque handle index, and the component runtime
// translates it back to the representation before calling a method — so passing
// the representation straight through models the round trip faithfully.
//
// What this covers that nothing else does: the id-list conversion in both `_all`
// widths, the resource's drive and its advance rule, two scanners in flight, and
// that a dropped scanner's state is actually reclaimed.

type setHarness struct {
	t     *testing.T
	store *wasmtime.Store
	inst  *wasmtime.Instance
	mem   *wasmtime.Memory
	pkg   string
}

// newSetHarness compiles cfgYAML as a component core module and instantiates it.
func newSetHarness(t *testing.T, cfgYAML string) *setHarness {
	t.Helper()
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(cfgYAML), &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	core, _, err := component.Core(cfg, nil)
	if err != nil {
		t.Fatalf("component core: %v", err)
	}
	store, inst, mem := instantiateCore(t, core)
	return &setHarness{t: t, store: store, inst: inst, mem: mem, pkg: "regexped:t/sets"}
}

// instantiateCore instantiates a component CORE module in the shared engine and
// returns its store, instance and exported memory. Each function import is
// supplied as a [resource-new] stand-in that hands back its argument, which is
// what the real builtin does as far as the guest can observe (see above); a
// core with no imports gets none. The epoch deadline is set far out: the shared
// engine interrupts a store with no deadline immediately, and these are adapter
// and allocator calls, not pattern drives, so there is nothing to time out.
func instantiateCore(t *testing.T, core []byte) (*wasmtime.Store, *wasmtime.Instance, *wasmtime.Memory) {
	t.Helper()
	return instantiateCoreModule(t, compileCore(t, core))
}

// compileCore compiles a component's core module, for instantiateCoreModule
// to instantiate as often as a test needs.
func compileCore(t *testing.T, core []byte) *wasmtime.Module {
	t.Helper()
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, core)
	if err != nil {
		t.Fatalf("module: %v", err)
	}
	return mod
}

// instantiateCoreModule is instantiateCore over a compiled module.
func instantiateCoreModule(t *testing.T, mod *wasmtime.Module) (*wasmtime.Store, *wasmtime.Instance, *wasmtime.Memory) {
	t.Helper()
	store, inst, mem, _ := instantiateCoreModulePipes(t, mod)
	return store, inst, mem
}

// streamPipes stands in the stream builtins a wasi 0.3.0 component's stream
// resources import: each reading end is a pipe whose WRITE the test starts
// before a push (write) and withdraws after it (cancelWrite), as a stub does;
// the component's read copies from the waiting write into its memory. It is
// as strict as a real host (wasmtime): a read of more than
// abi.StreamPieceBytes, past the end of memory, or after it reported the
// writer gone fails the test.
type streamPipes struct {
	t       *testing.T
	next    int32
	pending map[int32][]byte // the bytes of the waiting write, per reading end
	taken   map[int32]int    // what reads took of the current write
	dropped map[int32]bool
	closed  map[int32]bool // the writing end dropped (closeWrite)
	told    map[int32]bool // a read answered DROPPED: no read may follow
}

// open is a new pipe's reading end.
func (p *streamPipes) open() int32 {
	p.next++
	h := 1<<20 + p.next
	p.pending[h], p.taken[h] = nil, 0
	return h
}

// write starts a write of chunk on the pipe h.
func (p *streamPipes) write(h int32, chunk []byte) {
	p.pending[h], p.taken[h] = chunk, 0
}

// cancelWrite withdraws the write and answers the bytes the reads took.
func (p *streamPipes) cancelWrite(h int32) int {
	n := p.taken[h]
	p.pending[h], p.taken[h] = nil, 0
	return n
}

// closeWrite drops the writing end of pipe h: the next read answers DROPPED,
// and a read after that fails the test, as a host traps on it.
func (p *streamPipes) closeWrite(h int32) {
	p.pending[h], p.taken[h] = nil, 0
	p.closed[h] = true
}

// read is the async-lowered stream.read: what the waiting write holds, up to
// n, copied to ptr and COMPLETED (count << 4); BLOCKED (−1) with no write
// waiting; DROPPED (1) once the writer is gone. A zero-length read is
// refused: the adapters never make one.
func (p *streamPipes) read(c *wasmtime.Caller, h, ptr, n int32) int32 {
	if _, ok := p.pending[h]; !ok || p.dropped[h] {
		p.t.Errorf("stream.read on %d: not an open reading end", h)
		return 1 // DROPPED, count 0
	}
	if p.told[h] {
		p.t.Errorf("stream.read on %d after it answered DROPPED: a host traps", h)
		return 1
	}
	if n <= 0 {
		p.t.Errorf("stream.read on %d of %d bytes", h, n)
		return 0
	}
	if n > abi.StreamPieceBytes {
		p.t.Errorf("stream.read on %d of %d bytes: more than %d traps a host", h, n, abi.StreamPieceBytes)
		return 0
	}
	if p.closed[h] {
		p.told[h] = true
		return 1
	}
	w := p.pending[h]
	if len(w) == 0 {
		return -1
	}
	k := min(int(n), len(w))
	mem := c.GetExport("memory").Memory().UnsafeData(c)
	if int(uint32(ptr))+k > len(mem) { //nolint:gosec // an address
		p.t.Errorf("stream.read on %d into [%d, %d): past the end of memory (%d), a host traps", h, uint32(ptr), int(uint32(ptr))+k, len(mem)) //nolint:gosec // an address
		return 0
	}
	copy(mem[uint32(ptr):], w[:k]) //nolint:gosec // an address
	p.pending[h] = w[k:]
	p.taken[h] += k
	return int32(k) << 4 //nolint:gosec // short chunks
}

// instantiateCoreModulePipes is instantiateCoreModule that also answers the
// stream builtins a wasi 0.3.0 component imports, through the pipes it
// returns; every other import is `[resource-new]`, the identity.
func instantiateCoreModulePipes(t *testing.T, mod *wasmtime.Module) (*wasmtime.Store, *wasmtime.Instance, *wasmtime.Memory, *streamPipes) {
	t.Helper()
	engine, _ := sharedEngine()
	store := wasmtime.NewStore(engine)
	store.SetEpochDeadline(1 << 40)
	pipes := &streamPipes{t: t, pending: map[int32][]byte{}, taken: map[int32]int{}, dropped: map[int32]bool{},
		closed: map[int32]bool{}, told: map[int32]bool{}}
	var externs []wasmtime.AsExtern
	for _, imp := range mod.Imports() {
		if imp.Type().FuncType() == nil {
			t.Fatalf("unexpected non-function import %v", imp.Name())
		}
		name := ""
		if imp.Name() != nil {
			name = *imp.Name()
		}
		switch {
		case strings.HasPrefix(name, "[async-lower][stream-read-"):
			externs = append(externs, wasmtime.WrapFunc(store, pipes.read))
		case strings.HasPrefix(name, "[stream-cancel-read-"):
			// Reached only after a BLOCKED read: nothing was read, CANCELLED.
			externs = append(externs, wasmtime.WrapFunc(store, func(int32) int32 { return 2 }))
		case strings.HasPrefix(name, "[stream-drop-readable-"):
			externs = append(externs, wasmtime.WrapFunc(store, func(h int32) {
				if pipes.dropped[h] {
					t.Errorf("stream %d's reading end dropped twice", h)
				}
				pipes.dropped[h] = true
			}))
		case strings.HasPrefix(name, "[stream-"), strings.HasPrefix(name, "[async-lower]"):
			t.Fatalf("a stream builtin the harness does not stand in: %s", name)
		default:
			externs = append(externs, wasmtime.WrapFunc(store, func(rep int32) int32 { return rep }))
		}
	}
	inst, err := wasmtime.NewInstance(store, mod, externs)
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	memExp := inst.GetExport(store, "memory")
	if memExp == nil || memExp.Memory() == nil {
		t.Fatal("component core module does not export its memory")
	}
	return store, inst, memExp.Memory(), pipes
}

func (h *setHarness) fn(name string) *wasmtime.Func {
	h.t.Helper()
	f := h.inst.GetFunc(h.store, name)
	if f == nil {
		h.t.Fatalf("core module has no export %q", name)
	}
	return f
}

// writeInput lowers an input the way the canonical ABI would: allocate through
// cabi_realloc, then copy the bytes in.
func (h *setHarness) writeInput(s string) (ptr, length int32) {
	h.t.Helper()
	r, err := h.fn("cabi_realloc").Call(h.store, int32(0), int32(0), int32(1), int32(len(s)))
	if err != nil {
		h.t.Fatalf("lower input: %v", err)
	}
	ptr = r.(int32)
	copy(h.mem.UnsafeData(h.store)[ptr:], s)
	return ptr, int32(len(s))
}

func (h *setHarness) u32(addr int32) uint32 {
	return binary.LittleEndian.Uint32(h.mem.UnsafeData(h.store)[addr:])
}

// option reads a result<option<u32>, error-code> area.
func (h *setHarness) option(ret int32) (val uint32, some, errored bool) {
	data := h.mem.UnsafeData(h.store)
	if data[ret] == 1 {
		return 0, false, true
	}
	if data[ret+4] == 0 {
		return 0, false, false
	}
	return h.u32(ret + 8), true, false
}

// list reads a result<list<u32>, error-code> area into a slice of ids.
func (h *setHarness) list(ret int32) ([]uint32, bool) {
	data := h.mem.UnsafeData(h.store)
	if data[ret] == 1 {
		return nil, true
	}
	ptr := int32(h.u32(ret + 4))
	n := int32(h.u32(ret + 8))
	out := make([]uint32, 0, n)
	for i := int32(0); i < n; i++ {
		out = append(out, h.u32(ptr+i*4))
	}
	return out, false
}

// matches reads a result<list<set-match>, error-code> area. The raw find tuple
// layout IS the record layout, which is the point of the adapter not converting.
func (h *setHarness) matches(ret int32) ([][3]uint32, bool) {
	data := h.mem.UnsafeData(h.store)
	if data[ret] == 1 {
		return nil, true
	}
	ptr := int32(h.u32(ret + 4))
	n := int32(h.u32(ret + 8))
	var out [][3]uint32
	for i := int32(0); i < n; i++ {
		base := ptr + i*12
		out = append(out, [3]uint32{h.u32(base), h.u32(base + 4), h.u32(base + 8)})
	}
	return out, false
}

func (h *setHarness) call(name string, args ...any) int32 {
	h.t.Helper()
	r, err := h.fn(name).Call(h.store, args...)
	if err != nil {
		h.t.Fatalf("%s: %v", name, err)
	}
	if r == nil {
		return 0
	}
	return r.(int32)
}

// drain runs a scanner to exhaustion through the resource's own methods.
func (h *setHarness) drain(res string, input string, start int32) [][3]uint32 {
	h.t.Helper()
	ptr, n := h.writeInput(input)
	handle := h.call(h.pkg+"#[constructor]"+res, ptr, n, start)
	var all [][3]uint32
	for {
		ret := h.call(h.pkg+"#[method]"+res+".next", handle)
		got, errored := h.matches(ret)
		if errored {
			h.t.Fatalf("next reported an error")
		}
		if len(got) == 0 {
			break
		}
		all = append(all, got...)
		// The post-return takes the retptr, and running it is not optional: it
		// is what frees the call's blocks.
		h.call("cabi_post_"+h.pkg+"#[method]"+res+".next", ret)
	}
	h.call(h.pkg+"#[dtor]"+res, handle)
	return all
}

const narrowSetCfg = `
wasm_format: component
wit_package: t
import_module: t
patterns:
  - regexp: 'ghp_[A-Za-z0-9]{4}'
  - regexp: 'AKIA[A-Z0-9]{6}'
  - regexp: '[0-9]{3}-[0-9]{2}'
sets:
  - name: s
    patterns: all
    match_any: which_matches
    match_all: all_matches
    scan_any: any_hit
    scan_all: all_hits
    find: scan_it
`

// TestComponentSetCapabilities drives all five capabilities of a narrow set —
// three patterns, so `_all` compiles to the i64 bitmask form.
func TestComponentSetCapabilities(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	const text = "ghp_ab12 AKIAZZZZZZ 123-45"

	// Anchored: the whole input is not any single pattern.
	ptr, n := h.writeInput(text)
	_, some, errored := h.option(h.call(h.pkg+"#which-matches", ptr, n))
	if some || errored {
		t.Errorf("match_any on a non-matching whole input: some=%v err=%v", some, errored)
	}
	if ids, _ := h.list(h.call(h.pkg+"#all-matches", ptr, n)); len(ids) != 0 {
		t.Errorf("match_all = %v, want none", ids)
	}

	// Anchored against exactly one pattern's own text.
	p1, n1 := h.writeInput("ghp_ab12")
	id, some, _ := h.option(h.call(h.pkg+"#which-matches", p1, n1))
	if !some || id != 0 {
		t.Errorf("match_any = (%d, some=%v), want some(0)", id, some)
	}
	if ids, _ := h.list(h.call(h.pkg+"#all-matches", p1, n1)); len(ids) != 1 || ids[0] != 0 {
		t.Errorf("match_all = %v, want [0]", ids)
	}

	// Non-anchored, with `start` bounding the search.
	for _, c := range []struct {
		from int32
		want []uint32
	}{
		{0, []uint32{0, 1, 2}},
		{9, []uint32{1, 2}},
		{20, []uint32{2}},
		{25, nil},
		{999, nil}, // start > len is "nothing found", not an error
	} {
		got, errored := h.list(h.call(h.pkg+"#all-hits", ptr, n, c.from))
		if errored {
			t.Fatalf("scan_all(from=%d) reported an error", c.from)
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("scan_all(from=%d) = %v, want %v", c.from, got, c.want)
		}
	}
	if _, some, _ := h.option(h.call(h.pkg+"#any-hit", ptr, n, int32(0))); !some {
		t.Error("scan_any found nothing in an input with three matches")
	}

	// find, through the resource.
	got := h.drain("scan-it", text, 0)
	want := [][3]uint32{{0, 0, 8}, {1, 9, 19}, {2, 20, 26}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("find drive = %v, want %v", got, want)
	}
	// Resuming mid-input skips what is behind it.
	if got := h.drain("scan-it", text, 9); fmt.Sprint(got) != fmt.Sprint(want[1:]) {
		t.Errorf("find drive from 9 = %v, want %v", got, want[1:])
	}
	// An empty input is legitimate and finishes immediately.
	if got := h.drain("scan-it", "", 0); len(got) != 0 {
		t.Errorf("find over an empty input = %v, want nothing", got)
	}
}

// TestComponentSetScannersAreIndependent: two live handles must not share state.
// The module-format C scanner is caller-owned and has that property; a component
// resource has to earn it, since its state lives in OUR memory.
func TestComponentSetScannersAreIndependent(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	const text = "ghp_ab12 AKIAZZZZZZ 123-45"
	pa, na := h.writeInput(text)
	pb, nb := h.writeInput(text)
	a := h.call(h.pkg+"#[constructor]scan-it", pa, na, int32(0))
	b := h.call(h.pkg+"#[constructor]scan-it", pb, nb, int32(9))
	if a == b {
		t.Fatal("two constructors returned the same handle")
	}
	fa, _ := h.matches(h.call(h.pkg+"#[method]scan-it.next", a))
	fb, _ := h.matches(h.call(h.pkg+"#[method]scan-it.next", b))
	if len(fa) == 0 || len(fb) == 0 {
		t.Fatalf("a scanner reported nothing: a=%v b=%v", fa, fb)
	}
	if fa[0][1] != 0 || fb[0][1] != 9 {
		t.Errorf("interleaved scanners: a started at %d, b at %d; want 0 and 9", fa[0][1], fb[0][1])
	}
	h.call(h.pkg+"#[dtor]scan-it", a)
	h.call(h.pkg+"#[dtor]scan-it", b)
}

// TestComponentSetScannerReclaimsItsState is the allocator property at the
// RESOURCE level. The constructor detaches its blocks from the call chain — they
// outlive the call — so the destructor is the only thing that can give them
// back. A missing or wrong dtor leaks per scan, which is exactly what a bump
// allocator could not avoid and why the free lists exist.
func TestComponentSetScannerReclaimsItsState(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	const text = "ghp_ab12 AKIAZZZZZZ 123-45"
	cycle := func() {
		ptr, n := h.writeInput(text)
		handle := h.call(h.pkg+"#[constructor]scan-it", ptr, n, int32(0))
		ret := h.call(h.pkg+"#[method]scan-it.next", handle)
		h.call("cabi_post_"+h.pkg+"#[method]scan-it.next", ret)
		h.call(h.pkg+"#[dtor]scan-it", handle)
	}
	for i := 0; i < 50; i++ { // let the classes fill
		cycle()
	}
	before := len(h.mem.UnsafeData(h.store))
	for i := 0; i < 5000; i++ {
		cycle()
	}
	if after := len(h.mem.UnsafeData(h.store)); after != before {
		t.Errorf("memory grew over 5000 scanner lifecycles: %d → %d bytes (+%d)",
			before, after, after-before)
	}
}

// TestComponentSetScannerReleasesItsStateWhenFinished: a scanner whose drive has
// ended gives back its input, gate array and answer cache AT ONCE, without
// waiting for the destructor. A JS guest under FastEdge never runs the finalizer
// its bindings register to drop a forgotten handle, so a drive that ended without
// an explicit dispose used to hold its whole input until the request ended.
//
// 300 undisposed drives over 64 KB inputs would hold about 19 MB; released, what
// stays is each scanner's representation. The released pointers must be zeroed,
// or the destructor would free them a second time — so the handles are dropped
// at the end, which must not trap. The overlapping set has an answer cache to
// release as well.
func TestComponentSetScannerReleasesItsStateWhenFinished(t *testing.T) {
	for _, c := range []struct {
		name, cfg, text string
		want            int
	}{
		{"narrow", narrowSetCfg, strings.Repeat("x", 64<<10) + " ghp_ab12", 1},
		{"overlapping", overlapSetCfg, strings.Repeat("-", 64<<10), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newSetHarness(t, c.cfg)
			scan := func() int32 {
				ptr, n := h.writeInput(c.text)
				handle := h.call(h.pkg+"#[constructor]scan-it", ptr, n, int32(0))
				if c.name == "overlapping" && h.u32(handle+20) == 0 {
					t.Fatal("the constructor reserved no answer cache, so there is none to release")
				}
				if got := h.driveHandle(handle); len(got) != c.want {
					t.Fatalf("drive reported %v, want %d matches", got, c.want)
				}
				// repInput, repGate and repCache (compile/component_sets.go).
				for _, off := range []int32{0, 12, 20} {
					if p := h.u32(handle + off); p != 0 {
						t.Fatalf("a finished scanner still holds the block at representation offset %d (%#x)", off, p)
					}
				}
				return handle
			}
			for i := 0; i < 5; i++ { // let the classes fill
				h.call(h.pkg+"#[dtor]scan-it", scan())
			}
			before := len(h.mem.UnsafeData(h.store))
			handles := make([]int32, 0, 300)
			for i := 0; i < 300; i++ {
				handles = append(handles, scan())
			}
			if grew := len(h.mem.UnsafeData(h.store)) - before; grew > 1<<20 {
				t.Errorf("300 finished, undisposed scanners over %d-byte inputs grew memory by %d bytes: "+
					"their inputs were not released", len(c.text), grew)
			}
			for _, handle := range handles {
				h.call(h.pkg+"#[dtor]scan-it", handle)
			}
		})
	}
}

// TestComponentSetWideAll covers the OTHER `_all` ABI: above 64 patterns the
// body ORs bits into a caller-owned bitmap and returns a count, so the adapter
// has to allocate that bitmap, ZERO it, and convert the bits to ids.
//
// The zeroing is the part worth a test of its own: the allocator hands back
// reused memory and the body only ORs, so a stale bitmap reports ids from an
// earlier call. The loop below alternates answers for exactly that reason.
func TestComponentSetWideAll(t *testing.T) {
	cfg := "\nwasm_format: component\nwit_package: t\nimport_module: t\npatterns:\n"
	for i := 0; i < 70; i++ {
		cfg += fmt.Sprintf("  - regexp: 'kw%03d[a-z]{2}'\n", i)
	}
	cfg += "sets:\n  - name: s\n    patterns: all\n    match_all: all_matches\n    scan_all: all_hits\n    find: scan_it\n"
	h := newSetHarness(t, cfg)

	// Every call lowers its input anew, as a host does: the post-return frees
	// the lowered block with the rest of the call's chain, so reusing it in a
	// later call reads freed memory — which a block given back to the heap top
	// (cm_free) is handed out again.
	const text = "kw003xy and kw041pq and kw069zz"
	ptr, n := h.writeInput(text)
	if got, _ := h.list(h.call(h.pkg+"#all-hits", ptr, n, int32(0))); fmt.Sprint(got) != "[3 41 69]" {
		t.Errorf("wide scan_all = %v, want [3 41 69]", got)
	}
	ptr, n = h.writeInput(text)
	if got, _ := h.list(h.call(h.pkg+"#all-hits", ptr, n, int32(12))); fmt.Sprint(got) != "[41 69]" {
		t.Errorf("wide scan_all(from=12) = %v, want [41 69]", got)
	}

	one, oneN := h.writeInput("kw069zz")
	if got, _ := h.list(h.call(h.pkg+"#all-matches", one, oneN)); fmt.Sprint(got) != "[69]" {
		t.Errorf("wide match_all = %v, want [69]", got)
	}

	// Alternate the answers: a bitmap not zeroed per call would accumulate.
	for i := 0; i < 300; i++ {
		one, oneN = h.writeInput("kw069zz")
		r1 := h.call(h.pkg+"#all-hits", one, oneN, int32(0))
		if got, _ := h.list(r1); fmt.Sprint(got) != "[69]" {
			t.Fatalf("iteration %d: %v, want [69] — a stale bitmap?", i, got)
		}
		h.call("cabi_post_"+h.pkg+"#all-hits", r1)
		ptr, n = h.writeInput(text)
		r2 := h.call(h.pkg+"#all-hits", ptr, n, int32(0))
		if got, _ := h.list(r2); fmt.Sprint(got) != "[3 41 69]" {
			t.Fatalf("iteration %d: %v, want [3 41 69]", i, got)
		}
		h.call("cabi_post_"+h.pkg+"#all-hits", r2)
	}

	got := h.drain("scan-it", text, 0)
	want := [][3]uint32{{3, 0, 7}, {41, 12, 19}, {69, 24, 31}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("wide find drive = %v, want %v", got, want)
	}
}

// TestComponentNarrowAllReportsBit63: a narrow `_all` answer whose mask equals
// the Backtracking sentinel's bit pattern — ids 1..63 matched, id 0 did not, so
// the i64 is -2 — is a LEGAL answer. The narrow form is emitted only for a set
// with no Backtracking member (one selects the wide form), so its export cannot
// return the sentinel at all, and the adapter used to turn this mask into
// err(out-of-memory).
func TestComponentNarrowAllReportsBit63(t *testing.T) {
	cfg := "\nwasm_format: component\nwit_package: t\nimport_module: t\npatterns:\n  - regexp: 'zzz'\n"
	for i := 1; i < 64; i++ {
		cfg += fmt.Sprintf("  - regexp: 'a{1,%d}'\n", i)
	}
	cfg += "sets:\n  - name: s\n    patterns: all\n    match_all: all_matches\n    scan_all: all_hits\n"
	h := newSetHarness(t, cfg)
	want := make([]uint32, 0, 63)
	for i := uint32(1); i < 64; i++ {
		want = append(want, i)
	}
	ptr, n := h.writeInput("a")
	matchRet := h.call(h.pkg+"#all-matches", ptr, n)
	scanRet := h.call(h.pkg+"#all-hits", ptr, n, int32(0))
	for _, c := range []struct {
		name string
		ret  int32
	}{{"match_all", matchRet}, {"scan_all", scanRet}} {
		got, errored := h.list(c.ret)
		if errored {
			t.Errorf("%s over \"a\" reported an error; the mask of ids 1..63 is -2 and is a legal answer", c.name)
			continue
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s = %v, want ids 1..63", c.name, got)
		}
	}

	// And the ordinary case beside it: one pattern of two matching, mask 2.
	h2 := newSetHarness(t, "\nwasm_format: component\nwit_package: t\nimport_module: t\npatterns:\n"+
		"  - regexp: 'zzz'\n  - regexp: 'a'\nsets:\n  - name: s\n    patterns: all\n"+
		"    match_all: all_matches\n    scan_all: all_hits\n")
	p2, n2 := h2.writeInput("a")
	if got, errored := h2.list(h2.call(h2.pkg+"#all-matches", p2, n2)); errored || fmt.Sprint(got) != "[1]" {
		t.Errorf("match_all over a two-pattern set = %v (errored=%v), want [1]", got, errored)
	}
	if got, errored := h2.list(h2.call(h2.pkg+"#all-hits", p2, n2, int32(0))); errored || fmt.Sprint(got) != "[1]" {
		t.Errorf("scan_all over a two-pattern set = %v (errored=%v), want [1]", got, errored)
	}
}

// The component allocator's properties.
//
// `wasm_format: component` allocates through an emitted `cabi_realloc` backed by
// segregated free lists, and frees through the shared post-return, which walks
// the chain every allocation joins (compile/component.go). A behaviour table
// cannot see a defect in that: a component answers correctly right up to the
// point it exhausts memory, and the exhaustion is what a user hits in
// production rather than in a test.
//
// So these tests drive the allocator DIRECTLY, on the emitted core module rather
// than the wrapped component: `cabi_realloc` and the post-return are both raw
// core exports (the post-return under `cabi_post_<export>`), so wasmtime-go can
// call them without any component-model support.
//
// They exist because a proof of concept measured, in a hand-written equivalent,
// two leaks a bump allocator could not avoid: 82 MB over 20,000 dropped handles,
// and 82 MB over 20,000 stateless calls whose lowered input a mark taken at
// function entry came too late to cover. The high-water-mark test below is the
// standing gate on both.

// allocHarness instantiates the core module of a one-pattern component and
// exposes its allocator.
type allocHarness struct {
	t     *testing.T
	store *wasmtime.Store
	mem   *wasmtime.Memory
	alloc *wasmtime.Func
	post  *wasmtime.Func
}

func newAllocHarness(t *testing.T) *allocHarness {
	t.Helper()
	entries := []config.PatternEntry{{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "token_find"}}
	core, _, err := compile.Compile(entries, 0, true, compile.CompileOptions{
		Component:            true,
		ComponentPackage:     "regexped:t/matcher",
		ComponentExportNames: map[string]string{"token_find": "token-find"},
	})
	if err != nil {
		t.Fatalf("compile component core: %v", err)
	}
	store, inst, mem := instantiateCore(t, core)
	h := &allocHarness{t: t, store: store, mem: mem}
	h.alloc = inst.GetFunc(store, "cabi_realloc")
	h.post = inst.GetFunc(store, "cabi_post_token-find")
	if h.alloc == nil || h.post == nil {
		t.Fatalf("core module is missing cabi_realloc or the post-return")
	}
	return h
}

func (h *allocHarness) call(size, align int32) int32 {
	h.t.Helper()
	r, err := h.alloc.Call(h.store, int32(0), int32(0), align, size)
	if err != nil {
		h.t.Fatalf("cabi_realloc(size=%d, align=%d): %v", size, align, err)
	}
	return r.(int32)
}

// freeAll runs the post-return, which is what a component call's cleanup is.
func (h *allocHarness) freeAll() {
	h.t.Helper()
	if _, err := h.post.Call(h.store, int32(0)); err != nil {
		h.t.Fatalf("post-return: %v", err)
	}
}

func (h *allocHarness) memBytes() int { return len(h.mem.UnsafeData(h.store)) }

// TestComponentAllocReturnsUsableMemory: every pointer handed out must be
// 8-aligned and wholly inside memory. A misaligned or out-of-bounds result area
// is not a wrong answer — the HOST reads through that pointer.
func TestComponentAllocReturnsUsableMemory(t *testing.T) {
	h := newAllocHarness(t)
	for _, size := range []int32{0, 1, 4, 8, 12, 13, 16, 17, 64, 1000, 4096, 65536, 200000} {
		for _, align := range []int32{1, 2, 4, 8} {
			p := h.call(size, align)
			if p <= 0 {
				t.Fatalf("size=%d align=%d: got pointer %d", size, align, p)
			}
			if p%8 != 0 {
				t.Errorf("size=%d align=%d: pointer %d is not 8-aligned", size, align, p)
			}
			if int(p)+int(size) > h.memBytes() {
				t.Errorf("size=%d: block [%d,%d) is outside memory of %d bytes",
					size, p, int(p)+int(size), h.memBytes())
			}
			// The two header words must be inside memory too: the allocator
			// writes the class and the chain link there.
			if p < 8 {
				t.Errorf("pointer %d leaves no room for the block header", p)
			}
		}
	}
}

// TestComponentAllocBlocksNeverOverlap: two LIVE allocations must be disjoint,
// including their headers. This is the property that a class computed one bit
// wrong would break — and it would break silently, as one call's result area
// quietly overwriting another's.
func TestComponentAllocBlocksNeverOverlap(t *testing.T) {
	h := newAllocHarness(t)
	type span struct{ lo, hi int }
	var live []span
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 400; i++ {
		size := int32(rng.Intn(3000) + 1)
		p := h.call(size, 4)
		// The header occupies the 8 bytes below the payload.
		live = append(live, span{int(p) - 8, int(p) + int(size)})
	}
	sort.Slice(live, func(i, j int) bool { return live[i].lo < live[j].lo })
	for i := 1; i < len(live); i++ {
		if live[i].lo < live[i-1].hi {
			t.Fatalf("live blocks overlap: [%d,%d) and [%d,%d)",
				live[i-1].lo, live[i-1].hi, live[i].lo, live[i].hi)
		}
	}
}

// TestComponentAllocHighWaterMarkIsFlat is THE test. A repeated identical call
// must not grow memory: the post-return returns its blocks to their classes and
// the next call reuses them. A bump allocator passes the first iteration and
// fails this one, which is precisely the defect that made the free lists
// necessary.
func TestComponentAllocHighWaterMarkIsFlat(t *testing.T) {
	h := newAllocHarness(t)
	cycle := func() {
		// The shape of a real call: the host lowers a 4 KB input, the adapter
		// allocates a result area, then the post-return frees both.
		h.call(4096, 1)
		h.call(16, 4)
		h.freeAll()
	}
	for i := 0; i < 50; i++ { // warm up: let the classes fill
		cycle()
	}
	before := h.memBytes()
	for i := 0; i < 20000; i++ {
		cycle()
	}
	if after := h.memBytes(); after != before {
		t.Errorf("memory grew over 20000 identical cycles: %d → %d bytes (+%d)",
			before, after, after-before)
	}
}

// TestComponentAllocReusesFreedBlocks pins reuse directly rather than through
// the memory size: the same request after a free must come back at the same
// address. Without it "flat" could be satisfied by an allocator that grows
// memory in huge steps and merely has not needed a second step yet.
func TestComponentAllocReusesFreedBlocks(t *testing.T) {
	h := newAllocHarness(t)
	first := h.call(100, 4)
	h.freeAll()
	again := h.call(100, 4)
	if again != first {
		t.Errorf("a freed block was not reused: %d then %d", first, again)
	}
	// Same class, different size: 100 and 120 both land in the 128-byte class,
	// so the block is still the right one to hand back.
	h.freeAll()
	sameClass := h.call(120, 4)
	if sameClass != first {
		t.Errorf("a block of the same class was not reused: %d then %d", first, sameClass)
	}
}

// TestComponentAllocSurvivesMixedSizes: varying sizes must not corrupt the
// class lists. A block freed into the wrong class would be handed out later for
// a request too large for it, and the overflow would land in the next block.
func TestComponentAllocSurvivesMixedSizes(t *testing.T) {
	h := newAllocHarness(t)
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 2000; i++ {
		n := rng.Intn(4) + 1
		var ptrs []int32
		var sizes []int32
		for j := 0; j < n; j++ {
			size := int32(rng.Intn(5000) + 1)
			p := h.call(size, 4)
			ptrs = append(ptrs, p)
			sizes = append(sizes, size)
		}
		// Write a byte pattern into every payload, then verify it: a block
		// handed out twice, or sized too small for its class, shows up here.
		data := h.mem.UnsafeData(h.store)
		for j, p := range ptrs {
			for k := int32(0); k < sizes[j]; k++ {
				data[int(p)+int(k)] = byte(j + 1)
			}
		}
		for j, p := range ptrs {
			for k := int32(0); k < sizes[j]; k++ {
				if data[int(p)+int(k)] != byte(j+1) {
					t.Fatalf("block %d (size %d) was overwritten at offset %d", j, sizes[j], k)
				}
			}
		}
		h.freeAll()
	}
}

// TestComponentAllocTrimsAFinishedDrive: under max_memory, one instance that
// served a smaller drive serves a bigger one as a fresh instance does. Freed
// blocks only ever went onto their own class's list, so after a 40,000-byte
// Backtracking drive the 64 KB-class blocks stayed below the heap top, and the
// 80,000-byte drive — 128 KB-class blocks and the Backtracking scratch above
// the top — ran out of room after 21 matches and answered out-of-memory.
// A block that ends at the heap top now goes back to the bump when freed.
//
// The cap is ONE PAGE above the least at which a fresh instance answers the
// big drive, and before the trim the history needed three. The page left is
// the input a finished scan releases at once (emitPatReleaseFinished): its
// representation, allocated after it, is still alive above it then, so the
// input goes onto its class's list and stays below the heap top — the trim
// does not cascade into blocks already on a list.
func TestComponentAllocTrimsAFinishedDrive(t *testing.T) {
	const pat = `((?:a|b)*a(?:a|b){12}c|a)`
	drive := func(w []byte, res map[string]generate.PatternResourceNames, sizes ...int) []string {
		t.Helper()
		f := res["fb"]
		store, inst, mem := instantiateCore(t, w)
		realloc := inst.GetFunc(store, "cabi_realloc")
		post := inst.GetFunc(store, "cabi_post_"+f.Next)
		var out []string
		for _, n := range sizes {
			r, err := realloc.Call(store, int32(0), int32(0), int32(1), int32(n))
			if err != nil {
				t.Fatal(err)
			}
			p := r.(int32)
			copy(mem.UnsafeData(store)[p:], strings.Repeat("a", n))
			h, err := inst.GetFunc(store, f.Constructor).Call(store, p, int32(n), int32(0))
			if err != nil {
				t.Fatal(err)
			}
			matches, status := 0, "ok"
			for {
				rr, err := inst.GetFunc(store, f.Next).Call(store, h)
				if err != nil {
					t.Fatal(err)
				}
				ret := uint32(rr.(int32))
				b := mem.UnsafeData(store)
				isErr, some := b[ret] == 1, b[ret+4] == 1
				if _, err := post.Call(store, int32(ret)); err != nil {
					t.Fatal(err)
				}
				if isErr {
					status = "err"
					break
				}
				if !some {
					break
				}
				matches++
			}
			if _, err := inst.GetFunc(store, f.Dtor).Call(store, h); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%d: %d %s", n, matches, status))
		}
		return out
	}
	build := func(pages int) ([]byte, map[string]generate.PatternResourceNames) {
		memCap, err := config.ParseMemorySize(strconv.Itoa(pages * 65536))
		if err != nil {
			t.Fatal(err)
		}
		w, _, res := componentWasm(t, []config.PatternEntry{{Regexp: pat, FindFunc: "fb"}}, compile.CompileOptions{MaxMemory: memCap})
		return w, res
	}
	for pages := 16; pages <= 40; pages++ {
		w, res := build(pages)
		if got := drive(w, res, 80000); got[0] != "80000: 80000 ok" {
			continue // a fresh instance does not answer it at this cap
		}
		w, res = build(pages + 1)
		for _, first := range []int{20000, 40000, 60000} {
			got := drive(w, res, first, 80000)
			if want := fmt.Sprintf("%d: %d ok", first, first); got[0] != want || got[1] != "80000: 80000 ok" {
				t.Errorf("cap %d pages, %d then 80000: %v, want every drive answered", pages+1, first, got)
			}
		}
		return
	}
	t.Fatal("no cap up to 40 pages lets a fresh instance answer the 80,000-byte drive")
}

// TestCabiReallocTrapsOnHugeSizes: a size the size classes cannot represent
// must TRAP. The class was 32 - clz(new_size + 7) with no upper bound, so near
// 2 GiB it named a class whose carve wrapped, and 0xFFFFFFF0 / 0xFFFFFFFF
// wrapped the + 7 itself: each returned a pointer — one of them inside the DFA
// table — and the next carve overlapped live data. Only a host lowering a list
// of 2 GiB or more reaches it, and that copy traps anyway, but the allocator's
// state was corrupted before it did.
func TestCabiReallocTrapsOnHugeSizes(t *testing.T) {
	for _, size := range []uint32{0x7FFFFFF9, 0x7FFFFFFF, 0xFFFFFFF0, 0xFFFFFFFF} {
		// A fresh instance each time: a trap may leave the last one unusable.
		h := newAllocHarness(t)
		if r, err := h.alloc.Call(h.store, int32(0), int32(0), int32(8), int32(size)); err == nil {
			t.Errorf("cabi_realloc(size=0x%X) returned %v; want a trap", size, r)
		}
	}
	// The boundary itself still allocates: the largest request whose block fits
	// the top class.
	h := newAllocHarness(t)
	if _, err := h.alloc.Call(h.store, int32(0), int32(0), int32(8), int32(0x7FFFFFF0-8)); err != nil {
		t.Errorf("cabi_realloc(size=0x%X), the largest size the classes hold, trapped: %v", 0x7FFFFFF0-8, err)
	}
}

// TestCabiReallocTrapsWhenTheCarveWrapsTheAddressSpace: the size guard bounds a
// SINGLE carve at 2 GiB, so no one request can wrap `heap + (1 << class)` — two
// of them can. The second block of the top class computes an end past 4 GiB,
// which comes back as a LOW address: it passes the unsigned fit check, skips the
// grow, and resets the bump pointer to near zero, where the next carve overlaps
// the DFA table. Silent corruption rather than the exhaustion trap it must be.
func TestCabiReallocTrapsWhenTheCarveWrapsTheAddressSpace(t *testing.T) {
	const top = int32(0x7FFFFFF0 - 8) // the largest size the classes hold
	h := newAllocHarness(t)
	if _, err := h.alloc.Call(h.store, int32(0), int32(0), int32(8), top); err != nil {
		t.Skipf("the first 2 GiB block could not be allocated here: %v", err)
	}
	if r, err := h.alloc.Call(h.store, int32(0), int32(0), int32(8), top); err == nil {
		t.Errorf("the second 2 GiB carve returned %v; want a trap on the wrap", r)
	}
}

// The canonical-ABI adapters are ordinary core functions — `(ptr,len[,start])
// → retptr` — so they can be driven directly, without a Component Model
// runtime. That matters for two things the `wasmtime run --invoke` path cannot
// reach:
//
//   - the -2 (BTStackOverflow) arm, which needs a squeezed compile and a 60 KB
//     input, impossible to express as a WAVE list on a command line;
//   - the post-return reset, since --invoke gives every call a fresh instance
//     and so can never show a leak.
//
// Result-area layouts follow the canonical ABI and are asserted here by
// reading the bytes back.

// componentWasm compiles entries as a component core module and returns the
// bytes plus the canonical export name for each configured func name.
func componentWasm(t *testing.T, entries []config.PatternEntry, opts compile.CompileOptions) ([]byte, map[string]string, map[string]generate.PatternResourceNames) {
	t.Helper()
	cfg := config.BuildConfig{WasmFormat: "component", ImportModule: "regexps", Patterns: entries}
	_, names, resources, _, prefix, err := generate.ComponentArtifactsWithSets(cfg)
	if err != nil {
		t.Fatalf("component artifacts: %v", err)
	}
	opts.Component = true
	opts.ComponentPackage = prefix
	opts.ComponentExportNames = names
	// find and groups are RESOURCES, so their names travel in this second table.
	// A build without it emits no constructor and no `next` for them.
	compiled := map[string]compile.ComponentPatternResource{}
	for k, v := range resources {
		compiled[k] = compile.ComponentPatternResource{
			Groups: v.Groups, Constructor: v.Constructor, Next: v.Next, Dtor: v.Dtor,
			ResourceImport: v.ResourceImport, ResourceNew: v.ResourceNew,
		}
	}
	opts.ComponentPatternResources = compiled
	w, _, err := compile.Compile(entries, pathsTableBase, true, opts)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return w, names, resources
}

// adapterResult is one decoded result area.
type adapterResult struct {
	err      bool // result discriminant: true = err(out-of-memory)
	some     bool // option discriminant
	a, b     uint32
	retptr   uint32
	memPages uint32
}

func TestComponentAdaptersOverTheRealABI(t *testing.T) {
	entries := []config.PatternEntry{
		{Regexp: `[a-z]+`, MatchFunc: "m"},
		{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "f"},
		{Regexp: `(?<opt>x)?y`, GroupsFunc: "g"},
	}
	w, names, res := componentWasm(t, entries, compile.CompileOptions{})
	// instantiateCore, not instantiate: every find and groups resource imports a
	// `[resource-new]` builtin, which instantiateCore supplies as the identity
	// function — what the real builtin does as far as the guest can observe.
	store, inst, mem := instantiateCore(t, w)

	fn := func(export string) *wasmtime.Func {
		t.Helper()
		f := inst.GetFunc(store, export)
		if f == nil {
			t.Fatalf("no %q export", export)
		}
		return f
	}
	i32 := func(r any, err error) int32 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return r.(int32)
	}
	u32 := func(addr uint32) uint32 { return binary.LittleEndian.Uint32(mem.UnsafeData(store)[addr:]) }

	call := func(export, input string, extra ...int32) adapterResult {
		t.Helper()
		buf := mem.UnsafeData(store)
		copy(buf[pathsInputBase:], input)
		args := []any{any(int32(pathsInputBase)), any(int32(len(input)))}
		for _, e := range extra {
			args = append(args, any(e))
		}
		ret := uint32(i32(fn(export).Call(store, args...)))
		buf = mem.UnsafeData(store)
		r := adapterResult{
			retptr:   ret,
			err:      buf[ret] == 1,
			some:     buf[ret+4] == 1,
			memPages: uint32(mem.Size(store) / 65536),
		}
		r.a = u32(ret + 8)
		r.b = u32(ret + 12)
		return r
	}
	// construct lowers the input to the static input window and builds a
	// scanner. The constructor does not find that block at the head of the
	// per-call chain, so it takes its COPY path; the take-over path is pinned by
	// the constructor tests further down.
	construct := func(r generate.PatternResourceNames, input string, start int32) int32 {
		t.Helper()
		copy(mem.UnsafeData(store)[pathsInputBase:], input)
		return i32(fn(r.Constructor).Call(store, int32(pathsInputBase), int32(len(input)), start))
	}
	next := func(r generate.PatternResourceNames, handle int32) uint32 {
		t.Helper()
		return uint32(i32(fn(r.Next).Call(store, handle)))
	}
	// drop runs the destructor, which returns NOTHING — so its result is not an
	// int32 and must not go through i32.
	drop := func(r generate.PatternResourceNames, handle int32) {
		t.Helper()
		if _, err := fn(r.Dtor).Call(store, handle); err != nil {
			t.Fatalf("%s: %v", r.Dtor, err)
		}
	}
	// find's next: result<option<tuple<u32,u32>>, error-code>, 16 bytes.
	readFind := func(ret uint32) adapterResult {
		b := mem.UnsafeData(store)
		return adapterResult{retptr: ret, err: b[ret] == 1, some: b[ret+4] == 1,
			a: u32(ret + 8), b: u32(ret + 12), memPages: uint32(mem.Size(store) / 65536)}
	}

	t.Run("match", func(t *testing.T) {
		got := call(names["m"], "abc")
		if got.err || !got.some || got.a != 3 {
			t.Errorf("m(abc) = %+v, want ok(some(3))", got)
		}
		if got := call(names["m"], "ABC"); got.err || got.some {
			t.Errorf("m(ABC) = %+v, want ok(none)", got)
		}
	})

	t.Run("find", func(t *testing.T) {
		const in = "xxghp_ab12yy"
		f := res["f"]
		h := construct(f, in, 0)
		if got := readFind(next(f, h)); got.err || !got.some || got.a != 2 || got.b != 10 {
			t.Errorf("next over %q from 0 = %+v, want ok(some((2,10)))", in, got)
		}
		if got := readFind(next(f, h)); got.err || got.some {
			t.Errorf("second next = %+v, want ok(none): the scan has one match", got)
		}
		drop(f, h)
		// Started beyond any match, at len, and past len: all ok(none), no trap.
		for _, start := range []int32{3, int32(len(in)), int32(len(in)) + 1} {
			h := construct(f, in, start)
			if got := readFind(next(f, h)); got.err || got.some {
				t.Errorf("next over %q from %d = %+v, want ok(none)", in, start, got)
			}
			drop(f, h)
		}
	})

	t.Run("groups with an unset group", func(t *testing.T) {
		g := res["g"]
		// groups' next: result<list<option<tuple<u32,u32>>>, error-code> —
		// @0 disc, @4 list ptr, @8 list len — and an EMPTY list is "finished".
		readList := func(ret uint32) (ptr, n uint32, errored bool) {
			return u32(ret + 4), u32(ret + 8), mem.UnsafeData(store)[ret] == 1
		}
		// "xy": both groups participate.
		h := construct(g, "xy", 0)
		ptr, n, errored := readList(next(g, h))
		if errored || n != 2 {
			t.Fatalf("next over %q = (%d elements, errored %v), want a list of 2", "xy", n, errored)
		}
		b := mem.UnsafeData(store)
		if b[ptr] != 1 || u32(ptr+4) != 0 || u32(ptr+8) != 2 {
			t.Errorf("group 0 over %q = %v, want some((0,2))", "xy", b[ptr:ptr+12])
		}
		if b[ptr+12] != 1 {
			t.Errorf("group 1 over %q must be some", "xy")
		}
		if _, n, errored := readList(next(g, h)); errored || n != 0 {
			t.Errorf("second next over %q = (%d elements, errored %v), want an empty list", "xy", n, errored)
		}
		drop(g, h)

		// "y": the optional group is UNSET, and must be `none` — the element
		// path a happy-path test never reaches.
		h = construct(g, "y", 0)
		ptr, n, errored = readList(next(g, h))
		if errored || n != 2 {
			t.Fatalf("next over %q = (%d elements, errored %v)", "y", n, errored)
		}
		b = mem.UnsafeData(store)
		if b[ptr] != 1 {
			t.Errorf("group 0 over %q must be some", "y")
		}
		if b[ptr+12] != 0 {
			t.Errorf("group 1 disc over %q = %d, want 0 (none)", "y", b[ptr+12])
		}
		drop(g, h)
	})

	// A full scanner lifecycle — construct, next, post-return, destroy — repeated
	// a thousand times must be FLAT: the same result area every time and no
	// memory growth. The post-return returns next's result area to its class's
	// free list and the destructor returns the scanner's state and input copy, so
	// every iteration pops exactly the blocks the previous one pushed. Drop either
	// and a block is carved fresh each time, which moves the retptr.
	t.Run("post-return reset", func(t *testing.T) {
		f := res["f"]
		post := fn("cabi_post_" + f.Next)
		// Prime one reset first. The subtests above ran on this same store
		// without ever calling the post-return, so blocks are still on the
		// per-call chain; a baseline taken before freeing them would differ from
		// every later iteration for that reason alone. The post-return ignores
		// its argument — it frees whatever is on the chain — so 0 is a fine
		// retptr here.
		if _, err := post.Call(store, any(int32(0))); err != nil {
			t.Fatalf("priming post: %v", err)
		}
		var baseRetptr, basePages uint32
		for i := 0; i < 1000; i++ {
			h := construct(f, "xxghp_ab12yy", 0)
			got := readFind(next(f, h))
			if !got.some || got.a != 2 || got.b != 10 {
				t.Fatalf("iteration %d answered %+v, want ok(some((2,10)))", i, got)
			}
			if i == 0 {
				baseRetptr, basePages = got.retptr, got.memPages
			} else {
				if got.retptr != baseRetptr {
					t.Fatalf("iteration %d landed at %d, the first at %d — a block is not being returned",
						i, got.retptr, baseRetptr)
				}
				if got.memPages != basePages {
					t.Fatalf("iteration %d grew memory from %d to %d pages", i, basePages, got.memPages)
				}
			}
			if _, err := post.Call(store, any(int32(got.retptr))); err != nil {
				t.Fatalf("post %d: %v", i, err)
			}
			if _, err := fn(f.Dtor).Call(store, h); err != nil {
				t.Fatalf("dtor %d: %v", i, err)
			}
		}
	})
}

// TestUnicodeModeOutputKinds drives one Unicode-mode config through each
// output kind — a standalone module, an EMBEDDED one reading its input from a
// host's memory, and a component's core module through its find and groups
// RESOURCES — over input mixing 1- to 4-byte characters and invalid UTF-8
// (characterRunInputs). The three must answer alike, and the finds and groups
// as Go does over the patterns without U+FFFD (noReplacement), which makes an
// invalid byte match nothing, as Unicode mode does. The patterns reach the
// Unicode-mode paths a kind could treat differently: the character-run skip in
// a find and in a TDFA capture body, Backtracking over a lowered class, and a
// one-byte literal behind a class common only for its characters above 0x7F.
func TestUnicodeModeOutputKinds(t *testing.T) {
	entries := []config.PatternEntry{
		{Regexp: `[^,]+,`, FindFunc: "f1"},
		{Regexp: `\p{Cyrillic}+@\pL+`, FindFunc: "f2"},
		{Regexp: `<([^>]+)>(x)`, GroupsFunc: "g1"},
		{Regexp: `(\pL+?)(\pL*)`, GroupsFunc: "g2"},
		{Regexp: `(.+)=(.+)`, GroupsFunc: "g3"},
		{Regexp: `\pL+`, MatchFunc: "m"},
	}
	opts := compile.CompileOptions{Unicode: true}
	inputs := characterRunInputs()
	inputs = append(inputs, "<ключ>x <東京>x <a\xffb>x", "имя@домен, ж@ю\xff@я", "Straße 42, 日本語,\xe2\x82,")

	// The kinds' answers, per input: every find match and every groups record
	// of each export, and the match export's answer.
	type answers struct {
		finds  map[string][][2]int
		groups map[string][][]int
		match  int64
	}
	newAnswers := func() answers {
		return answers{finds: map[string][][2]int{}, groups: map[string][][]int{}}
	}

	// rawDrive answers through the raw exports, as a module stub drives them:
	// the input at in, the slots at out, both in mem.
	rawDrive := func(t *testing.T, store *wasmtime.Store, inst *wasmtime.Instance, mem *wasmtime.Memory, in, out int32, input string) answers {
		t.Helper()
		a := newAnswers()
		copy(mem.UnsafeData(store)[in:], input)
		call := func(name string, args ...any) any {
			t.Helper()
			r, err := inst.GetFunc(store, name).Call(store, args...)
			if err != nil {
				t.Fatalf("%s over %q: %v", name, input, err)
			}
			return r
		}
		for _, f := range []string{"f1", "f2"} {
			var got [][2]int
			pos, prevEnd := 0, -1
			for pos <= len(input) {
				r := call(f, in, int32(len(input)), int32(pos)).(int64)
				if r < 0 {
					if r != -1 {
						t.Fatalf("%s over %q from %d: %d", f, input, pos, r)
					}
					break
				}
				start, end := int(r>>32), int(uint32(r))
				if start != end || start != prevEnd {
					got = append(got, [2]int{start, end})
				}
				prevEnd = end
				pos = max(end, pos+1)
				if end > start {
					pos = end
				}
			}
			a.finds[f] = got
		}
		for g, n := range map[string]int{"g1": 3, "g2": 3, "g3": 3} {
			var got [][]int
			pos, prevEnd := 0, -1
			for pos <= len(input) {
				r := call(g, in, int32(len(input)), out, int32(pos)).(int32)
				if r < 0 {
					if r != -1 {
						t.Fatalf("%s over %q from %d: %d", g, input, pos, r)
					}
					break
				}
				buf := mem.UnsafeData(store)
				m := make([]int, 2*n)
				for i := range m {
					m[i] = int(int32(binary.LittleEndian.Uint32(buf[int(out)+4*i:])))
				}
				if m[0] != m[1] || m[0] != prevEnd {
					got = append(got, m)
				}
				prevEnd = m[1]
				if m[1] > m[0] {
					pos = m[1]
				} else {
					pos = m[0] + 1
				}
			}
			a.groups[g] = got
		}
		a.match = int64(call("m", in, int32(len(input))).(int32))
		return a
	}

	// The standalone module.
	standalone, _, err := compile.Compile(entries, pathsTableBase, true, opts)
	if err != nil {
		t.Fatalf("compile standalone: %v", err)
	}
	// The embedded one: its tables in its own memory, its input in the host's.
	embedded, _, err := compile.Compile(entries, 0, false, opts)
	if err != nil {
		t.Fatalf("compile embedded: %v", err)
	}
	engine, _ := sharedEngine()
	embMod, err := wasmtime.NewModule(engine, embedded)
	if err != nil {
		t.Fatalf("embedded module: %v", err)
	}
	defer embMod.Close()
	// The component's core module, driven through its resources.
	core, names, res := componentWasm(t, entries, opts)
	cStore, cInst, cMem := instantiateCore(t, core)
	cCall := func(name string, args ...any) uint32 {
		t.Helper()
		r, err := cInst.GetFunc(cStore, name).Call(cStore, args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return uint32(r.(int32))
	}
	drop := func(name string, h int32) { // a destructor returns nothing
		t.Helper()
		if _, err := cInst.GetFunc(cStore, name).Call(cStore, h); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	u32 := func(addr uint32) uint32 { return binary.LittleEndian.Uint32(cMem.UnsafeData(cStore)[addr:]) }
	componentDrive := func(t *testing.T, input string) answers {
		t.Helper()
		a := newAnswers()
		load := func() { copy(cMem.UnsafeData(cStore)[pathsInputBase:], input) }
		for _, f := range []string{"f1", "f2"} {
			load()
			h := int32(cCall(res[f].Constructor, int32(pathsInputBase), int32(len(input)), int32(0)))
			var got [][2]int
			prevEnd := -1
			for {
				ret := cCall(res[f].Next, h)
				b := cMem.UnsafeData(cStore)
				if b[ret] == 1 {
					t.Fatalf("%s over %q: next answered an error", f, input)
				}
				if b[ret+4] != 1 {
					break
				}
				start, end := int(u32(ret+8)), int(u32(ret+12))
				if start != end || start != prevEnd {
					got = append(got, [2]int{start, end})
				}
				prevEnd = end
			}
			drop(res[f].Dtor, h)
			a.finds[f] = got
		}
		for _, g := range []string{"g1", "g2", "g3"} {
			load()
			h := int32(cCall(res[g].Constructor, int32(pathsInputBase), int32(len(input)), int32(0)))
			var got [][]int
			prevEnd := -1
			for {
				ret := cCall(res[g].Next, h)
				b := cMem.UnsafeData(cStore)
				if b[ret] == 1 {
					t.Fatalf("%s over %q: next answered an error", g, input)
				}
				ptr, n := u32(ret+4), u32(ret+8)
				if n == 0 {
					break
				}
				m := make([]int, 2*n)
				for i := uint32(0); i < n; i++ {
					e := ptr + 12*i
					if b[e] == 1 {
						m[2*i], m[2*i+1] = int(u32(e+4)), int(u32(e+8))
					} else {
						m[2*i], m[2*i+1] = -1, -1
					}
				}
				if m[0] != m[1] || m[0] != prevEnd {
					got = append(got, m)
				}
				prevEnd = m[1]
			}
			drop(res[g].Dtor, h)
			a.groups[g] = got
		}
		load()
		ret := cCall(names["m"], int32(pathsInputBase), int32(len(input)))
		b := cMem.UnsafeData(cStore)
		a.match = -1
		if b[ret+4] == 1 {
			a.match = int64(u32(ret + 8))
		}
		return a
	}

	oracle := map[string]*regexp.Regexp{}
	for _, e := range entries {
		oracle[e.FindFunc+e.GroupsFunc] = regexp.MustCompile(noReplacement(t, e.Regexp))
	}
	for _, input := range inputs {
		store, inst, mem, release, err := instantiate(standalone)
		if err != nil {
			t.Fatalf("instantiate standalone: %v", err)
		}
		if err := setScratchBase(store, inst, int32(pathsTableBase)); err != nil {
			t.Fatal(err)
		}
		want := rawDrive(t, store, inst, mem, pathsInputBase, pathsOutBase, input)
		release()

		eStore := wasmtime.NewStore(engine)
		eStore.SetEpochDeadline(1 << 40)
		mt, err := wasmtime.NewMemoryType(4, false, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		host, err := wasmtime.NewMemory(eStore, mt)
		if err != nil {
			t.Fatal(err)
		}
		eInst, err := wasmtime.NewInstance(eStore, embMod, []wasmtime.AsExtern{host})
		if err != nil {
			t.Fatalf("instantiate embedded: %v", err)
		}
		emb := rawDrive(t, eStore, eInst, host, 0, 128*1024, input)
		eStore.Close()
		comp := componentDrive(t, input)

		for kind, got := range map[string]answers{"embedded": emb, "component": comp} {
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%s over %q answers %v, the standalone module %v", kind, input, got, want)
			}
		}
		for _, f := range []string{"f1", "f2"} {
			var goAll [][2]int
			for _, m := range oracle[f].FindAllStringIndex(input, -1) {
				goAll = append(goAll, [2]int{m[0], m[1]})
			}
			if fmt.Sprint(want.finds[f]) != fmt.Sprint(goAll) {
				t.Errorf("%s over %q: %v, Go without U+FFFD %v", f, input, want.finds[f], goAll)
			}
		}
		for _, g := range []string{"g1", "g2", "g3"} {
			if fmt.Sprint(want.groups[g]) != fmt.Sprint(oracle[g].FindAllStringSubmatchIndex(input, -1)) {
				t.Errorf("%s over %q: %v, Go without U+FFFD %v", g, input, want.groups[g], oracle[g].FindAllStringSubmatchIndex(input, -1))
			}
		}
	}
}

// TestComponentGroupsListsRemovedGroups: the groups resource's `next` returns
// one element per group the pattern declares, a group Simplify removed
// (`(b){0}`) included as none. It returned the simplified program's count, two
// here, and the Rust component stub's Vec — documented to hold every group —
// was then one short, so indexing group 2 with its generated constant
// panicked.
func TestComponentGroupsListsRemovedGroups(t *testing.T) {
	w, _, res := componentWasm(t, []config.PatternEntry{{Regexp: `(a)(b){0}c`, GroupsFunc: "g"}}, compile.CompileOptions{})
	store, inst, mem := instantiateCore(t, w)
	g := res["g"]
	u32 := func(addr uint32) uint32 { return binary.LittleEndian.Uint32(mem.UnsafeData(store)[addr:]) }
	copy(mem.UnsafeData(store)[pathsInputBase:], "xac")
	h, err := inst.GetFunc(store, g.Constructor).Call(store, int32(pathsInputBase), int32(3), int32(0))
	if err != nil {
		t.Fatal(err)
	}
	r, err := inst.GetFunc(store, g.Next).Call(store, h)
	if err != nil {
		t.Fatal(err)
	}
	ret := uint32(r.(int32))
	if mem.UnsafeData(store)[ret] == 1 {
		t.Fatal("next errored")
	}
	ptr, n := u32(ret+4), u32(ret+8)
	if n != 3 {
		t.Fatalf("next returned %d groups, want 3: `(a)(b){0}c` declares three", n)
	}
	b := mem.UnsafeData(store)
	if b[ptr] != 1 || u32(ptr+4) != 1 || u32(ptr+8) != 3 || b[ptr+12] != 1 || u32(ptr+16) != 1 || u32(ptr+20) != 2 {
		t.Errorf("groups 0 and 1 = %v, want some((1,3)), some((1,2))", b[ptr:ptr+24])
	}
	if b[ptr+24] != 0 {
		t.Errorf("group 2's discriminant = %d, want 0 (none)", b[ptr+24])
	}
}

// The -2 sentinel means the answer is UNKNOWN, and must lift to
// err(out-of-memory) rather than to a definite ok(none). Reaching it needs
// the same squeeze tools/fuzz uses elsewhere: Backtracking forced by a tiny
// MaxDFAStates, an input long enough to fill the frame stack, and memory that
// cannot grow. The pattern must have no zero-width cycle — such a program has no
// ordinary body in any build.
func TestComponentAdapterLiftsOutOfMemory(t *testing.T) {
	entries := []config.PatternEntry{{Regexp: btNoCapturePattern, FindFunc: "f"}}
	// BTWorkBudgetOff keeps the call in the ordinary body, whose frame stack
	// grows at call time; capping the memory at the least size the module
	// compiles under — one page above what the uncapped build instantiates
	// to, for the stack's first allocation — and growing it to that cap before
	// the call stops that growth, and the body answers -2.
	opts := compile.CompileOptions{MaxDFAStates: 2, BTWorkBudget: compile.BTWorkBudgetOff}
	plain, _, _ := componentWasm(t, entries, opts)
	plainStore, _, plainMem := instantiateCore(t, plain)
	memCap, err := config.ParseMemorySize(strconv.FormatUint((plainMem.Size(plainStore)+1)*65536, 10))
	if err != nil {
		t.Fatal(err)
	}
	opts.MaxMemory = memCap
	w, _, res := componentWasm(t, entries, opts)

	store, inst, mem := instantiateCore(t, w)
	if ok, max := mem.Type(store).Maximum(); ok && max > mem.Size(store) {
		if _, err := mem.Grow(store, max-mem.Size(store)); err != nil {
			t.Fatalf("grow to the cap: %v", err)
		}
	}
	f := res["f"]
	ctor := inst.GetFunc(store, f.Constructor)
	next := inst.GetFunc(store, f.Next)
	if ctor == nil || next == nil {
		t.Fatalf("missing resource exports: constructor %v, next %v", ctor != nil, next != nil)
	}
	raw := inst.GetFunc(store, "f")
	if raw == nil {
		t.Fatalf("the raw export is kept under component, and this test needs it")
	}

	busy := strings.Repeat("ab", 8192) + "xyzuvw" // past numAlts*4096 frames
	length := len(busy)
	buf := mem.UnsafeData(store)
	if length > int(pathsOutBase-pathsInputBase) {
		t.Fatalf("input runs into the output window")
	}
	copy(buf[pathsInputBase:], busy)

	// First establish that the underlying body really does answer -2 here; a
	// test that silently stopped overflowing would otherwise pass while
	// checking nothing.
	_, wd := sharedEngine()
	wd.Arm(store)
	rawRes, err := raw.Call(store, any(int32(pathsInputBase)), any(int32(length)), any(int32(0)))
	wd.Disarm()
	if err != nil {
		t.Fatalf("raw find: %v", err)
	}
	if got := rawRes.(int64); got != abi.BTStackOverflow {
		t.Skipf("this shape no longer overflows (raw find returned %d); the -2 arm needs a new one", got)
	}

	h, err := ctor.Call(store, any(int32(pathsInputBase)), any(int32(length)), any(int32(0)))
	if err != nil {
		t.Fatalf("constructor: %v", err)
	}
	handle := h.(int32)

	// The resource's `next` has its OWN copy of the -2 arm — the function-shaped
	// adapter it replaced is gone — so this is the only place that proves an
	// unknown answer is lifted to err(out-of-memory) rather than to
	// ok(none), a definite "no more matches" the engine never established.
	// Called twice: a scanner that reported an error must KEEP reporting it,
	// not settle into "finished" on the next pull.
	for call := 0; call < 2; call++ {
		wd.Arm(store)
		r, err := next.Call(store, any(handle))
		wd.Disarm()
		if err != nil {
			t.Fatalf("next %d: %v", call, err)
		}
		ret := uint32(r.(int32))
		buf = mem.UnsafeData(store)
		if buf[ret] != 1 {
			t.Errorf("next %d: result discriminant = %d, want 1 (err) — an UNKNOWN answer must not lift to ok(none)",
				call, buf[ret])
		}
		if buf[ret+4] != 0 {
			t.Errorf("next %d: error enum index = %d, want 0 (out-of-memory)", call, buf[ret+4])
		}
	}

	// An errored scanner never calls the body again, so it releases its input at
	// once (patRepInput, offset 0 — the handle is the representation here), and
	// the destructor must then free only what is left.
	if p := binary.LittleEndian.Uint32(mem.UnsafeData(store)[handle:]); p != 0 {
		t.Errorf("an errored scanner still holds its input block (%#x)", p)
	}
	dtor := inst.GetFunc(store, f.Dtor)
	if dtor == nil {
		t.Fatal("missing resource export: dtor")
	}
	if _, err := dtor.Call(store, any(handle)); err != nil {
		t.Fatalf("dtor after an error: %v", err)
	}
}

// The scanner constructor TAKES OVER the block the canonical ABI lowered its
// input into, instead of copying it.
//
// The host copies a `list<u8>` into this component's memory through
// cabi_realloc before the constructor runs, and that block is linked on the
// per-call chain. The constructor used to copy it a SECOND time into a block of
// its own and leave the lowered one on the chain, where only some later call's
// post-return freed it: a host that built many scanners before driving any held
// every lowered input at once, and grown memory never shrinks. Unlinking the
// lowered block and keeping it as the scanner's input removes both the copy and
// the deferral. When that block is not the newest one on the chain the
// constructor falls back to the copy.

// ctorText and ctorOther are the same length and match at different places, and
// are long enough that their blocks sit in a size class of their own — no result
// area, gate array or representation competes for it, so free-list reuse is
// predictable.
var (
	ctorText  = pad300("ghp_ab12 AKIAZZZZZZ 123-45")
	ctorOther = pad300("AKIAZZZZZZ ghp_ab12 123-45")
	ctorWant  = [][3]uint32{{0, 0, 8}, {1, 9, 19}, {2, 20, 26}}
	otherWant = [][3]uint32{{1, 0, 10}, {0, 11, 19}, {2, 20, 26}}
)

func pad300(s string) string { return s + strings.Repeat(" ", 300-len(s)) }

// driveHandle runs `next` to exhaustion on a live handle, running each call's
// post-return as a host would, and leaves the handle for the caller to drop.
func (h *setHarness) driveHandle(handle int32) [][3]uint32 {
	h.t.Helper()
	var all [][3]uint32
	for {
		ret := h.call(h.pkg+"#[method]scan-it.next", handle)
		got, errored := h.matches(ret)
		if errored {
			h.t.Fatal("next reported an error")
		}
		h.call("cabi_post_"+h.pkg+"#[method]scan-it.next", ret)
		if len(got) == 0 {
			return all
		}
		all = append(all, got...)
	}
}

// Construct-and-drop with NO other call in between must not grow memory.
func TestComponentConstructorLeavesNoLoweredInputBehind(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	text := strings.Repeat("x", 4096)
	cycle := func() {
		ptr, n := h.writeInput(text)
		handle := h.call(h.pkg+"#[constructor]scan-it", ptr, n, int32(0))
		h.call(h.pkg+"#[dtor]scan-it", handle)
	}
	for i := 0; i < 50; i++ { // let the classes fill
		cycle()
	}
	before := len(h.mem.UnsafeData(h.store))
	for i := 0; i < 1000; i++ {
		cycle()
	}
	if after := len(h.mem.UnsafeData(h.store)); after != before {
		t.Errorf("memory grew over 1000 construct/drop pairs with no call between: %d → %d bytes (+%d)",
			before, after, after-before)
	}
}

// The scanner's input IS the lowered block, and it answers correctly from it.
func TestComponentConstructorAdoptsTheLoweredInput(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	ptr, n := h.writeInput(ctorText)
	handle := h.call(h.pkg+"#[constructor]scan-it", ptr, n, int32(0))
	// The handle is the representation here (see newSetHarness), and its first
	// word is the scanner's input pointer.
	if got := int32(h.u32(handle)); got != ptr {
		t.Errorf("the scanner reads its input at %d but the host lowered it at %d: it was copied", got, ptr)
	}
	if got := h.driveHandle(handle); fmt.Sprint(got) != fmt.Sprint(ctorWant) {
		t.Errorf("drive over the adopted input = %v, want %v", got, ctorWant)
	}
	h.call(h.pkg+"#[dtor]scan-it", handle)
}

// A block freed by one scanner's dtor and adopted by the next carries no state
// from the first.
func TestComponentAdoptedInputCarriesNoStaleState(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	pa, na := h.writeInput(ctorText)
	a := h.call(h.pkg+"#[constructor]scan-it", pa, na, int32(0))
	gotA := h.driveHandle(a)
	h.call(h.pkg+"#[dtor]scan-it", a)

	pb, nb := h.writeInput(ctorOther)
	if pb != pa {
		t.Fatalf("the second input was lowered at %d, not into the block the first scanner freed "+
			"(%d): the first scanner did not own the lowered block, so this proves nothing", pb, pa)
	}
	b := h.call(h.pkg+"#[constructor]scan-it", pb, nb, int32(0))
	gotB := h.driveHandle(b)
	h.call(h.pkg+"#[dtor]scan-it", b)

	if fmt.Sprint(gotA) != fmt.Sprint(ctorWant) {
		t.Errorf("first drive = %v, want %v", gotA, ctorWant)
	}
	if fmt.Sprint(gotB) != fmt.Sprint(otherWant) {
		t.Errorf("second drive, over the reused block = %v, want %v", gotB, otherWant)
	}
}

// GUARD — it passes before the change as well as after it. When the lowered
// input is NOT the newest block on the per-call chain the constructor copies, as
// it always did. Two ways in: another allocation after the lowering, and a
// zero-length input the host never allocated (pointer 0).
func TestComponentConstructorFallsBackToACopy(t *testing.T) {
	h := newSetHarness(t, narrowSetCfg)
	ptr, n := h.writeInput(ctorText)
	h.call("cabi_realloc", int32(0), int32(0), int32(4), int32(16)) // a newer block
	handle := h.call(h.pkg+"#[constructor]scan-it", ptr, n, int32(0))
	if got := int32(h.u32(handle)); got == ptr {
		t.Error("the constructor took over a lowered block that was not the newest on the chain")
	}
	if got := h.driveHandle(handle); fmt.Sprint(got) != fmt.Sprint(ctorWant) {
		t.Errorf("drive over the copied input = %v, want %v", got, ctorWant)
	}
	h.call(h.pkg+"#[dtor]scan-it", handle)

	empty := h.call(h.pkg+"#[constructor]scan-it", int32(0), int32(0), int32(0))
	if got := h.driveHandle(empty); len(got) != 0 {
		t.Errorf("a zero-length input reported %v, want nothing", got)
	}
	h.call(h.pkg+"#[dtor]scan-it", empty)
}

// An OVERLAPPING component set, which until now was the only output kind left
// quadratic.
//
// A component consumer has no pointer to hand in and nothing to free, so the
// answer cache can only come from the resource's own constructor. That was
// deferred while the region was over a hundred megabytes; checkpointed it is a
// small fraction of that, and the constructor now reserves it.
const overlapSetCfg = `
wasm_format: component
wit_package: t
import_module: t
patterns:
  - regexp: '[a-z]+'
  - regexp: '[0-9]+'
  - regexp: '[A-Z]+'
sets:
  - name: s
    patterns: all
    overlapping: true
    find: scan_it
`

// checkLazyHeader requires what a set scanner's constructor hands over for an
// overlapping drive: the answer cache's HEADER alone (representation +20, its
// length at +24), zeroed but for the stride and the lazy word, and the whole
// region's size at +28 for `next` to reserve when the module asks.
func checkLazyHeader(t *testing.T, h *setHarness, sc int32) {
	t.Helper()
	hdr := int32(h.u32(sc + 20))
	if hdr == 0 {
		t.Fatal("the constructor handed over no answer cache header")
	}
	if n := h.u32(sc + 24); n != config.SetOverlapCheckpointHeaderBytes {
		t.Fatalf("the constructor handed over %d bytes, want the %d-byte header alone", n, config.SetOverlapCheckpointHeaderBytes)
	}
	if w := h.u32(hdr + config.SetOverlapHdrLazyOff); w != abi.OverlapCacheLazy {
		t.Fatalf("the header's lazy word is %#x, want %#x", w, abi.OverlapCacheLazy)
	}
	if full := h.u32(sc + 28); full <= config.SetOverlapCheckpointHeaderBytes {
		t.Fatalf("the region's size is %d", full)
	}
}

// TestComponentOverlapCacheAnswersCorrectly drives the resource to exhaustion
// over an input long enough for the cache to engage, and checks the answer
// against the enumeration the contract promises: every start position, in
// order, with every pattern that matches there.
//
// The cache engaging is the point. Below the work threshold the drive walks and
// this test would pass without the constructor reserving anything at all, which
// is why the input is long and dense rather than a handful of bytes.
func TestComponentOverlapCacheAnswersCorrectly(t *testing.T) {
	h := newSetHarness(t, overlapSetCfg)
	text := strings.Repeat("abcdefgh", 512) // 4096 bytes, every position matches
	p, n := h.writeInput(text)
	sc := h.call(h.pkg+"#[constructor]scan-it", p, n, int32(0))
	defer h.call(h.pkg+"#[dtor]scan-it", sc)

	// A correct answer is no evidence that the cache produced it — the walk
	// answers identically. `ready` says which engine did. It is read DURING the
	// drive: a scanner that has finished releases its cache at once.
	//
	// The constructor hands the header over alone, its lazy word set; `next`
	// reserves the region when the module asks for it, and the representation
	// then points at the region instead.
	checkLazyHeader(t, h, sc)
	var starts []uint32
	ready := int32(0)
	granted := false
	for i := 0; i < len(text)+8; i++ {
		got, _ := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc))
		if len(got) == 0 {
			break
		}
		starts = append(starts, got[0][1])
		cachePtr := int32(h.u32(sc + 20))
		ready = int32(h.u32(cachePtr + config.SetOverlapHdrReadyOff))
		granted = granted || h.u32(sc+24) == h.u32(sc+28)
	}
	if !granted {
		t.Fatal("the region was never handed over")
	}
	if len(starts) != len(text) {
		t.Fatalf("reported %d positions over %d bytes; an overlapping drive reports every start",
			len(starts), len(text))
	}
	for i, s := range starts {
		if s != uint32(i) {
			t.Fatalf("position %d reported start %d: the enumeration is not in order", i, s)
		}
	}
	if ready != 1 {
		t.Fatalf("the cache header's ready is %d at the last position: it walked", ready)
	}
	if p := h.u32(sc + 20); p != 0 {
		t.Fatalf("the finished scanner still holds its answer cache (%#x)", p)
	}
}

// The gate, from the other side of it. The test above uses 4 KB, where the
// region is a SINGLE BLOCK — the stride is the whole span, nothing is ever
// re-swept, and the square-root arm, the 16 floor and the over-budget decline
// have never run at all.
//
// This input crosses into the checkpointed regime, which for a 3-pattern set
// (16 bytes a row) is a little over 4 MB. What is checked is the arithmetic the
// constructor does and the engagement that follows it, not the enumeration: a
// drive of four and a half million positions through one component call each is
// not a unit test, so the first hundred positions are checked against the
// contract and the rest is left to the corpus.
func TestComponentOverlapCacheCrossesTheGate(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a 4.5 MB input; skipped in -short")
	}
	h := newSetHarness(t, overlapSetCfg)
	// One long lowercase run: `[a-z]+` then matches at every position with an
	// extent running to the end, so the work counter — which charges MATCHED
	// BYTES — crosses the sweep's threshold within the first handful of calls
	// rather than needing the whole drive.
	const n = 4_500_000
	text := strings.Repeat("a", n)
	p, ln := h.writeInput(text)
	sc := h.call(h.pkg+"#[constructor]scan-it", p, ln, int32(0))
	defer h.call(h.pkg+"#[dtor]scan-it", sc)

	// The handle IS the representation here (see newSetHarness), so the
	// descriptor is readable: cache pointer at +20, its length at +24, and the
	// region's size, reserved when the module asks for it, at +28.
	checkLazyHeader(t, h, sc)
	cacheLen := h.u32(sc + 28)
	sh, err := compile.SetOverlapCacheShape(overlapSetCfgSet(t), overlapSetCfgBuild(t))
	if err != nil || !sh.Eligible {
		t.Fatalf("shape: %v %+v", err, sh)
	}
	want := uint32(config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns))
	if cacheLen != want {
		t.Fatalf("cache_len = %d, config says %d: the constructor's arithmetic and "+
			"config's have diverged, and the sweep validates against config's", cacheLen, want)
	}
	// Past the gate the stride is NOT the whole span any more, which is the
	// arm this test exists for.
	if k := config.SetOverlapCheckpointStride(n, sh.Cells, sh.Patterns); k >= n+1 {
		t.Fatalf("stride %d is still the whole span: this input no longer crosses the gate", k)
	}

	for i := 0; i < 100; i++ {
		got, errored := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc))
		if errored {
			t.Fatalf("position %d: the scanner reported an error", i)
		}
		if len(got) != 1 || got[0][1] != uint32(i) || got[0][2] != uint32(n) {
			t.Fatalf("position %d: got %v, want one match [0 %d %d]", i, got, i, n)
		}
	}
	// And it engaged: `ready` is the one header field a caller may read, and
	// without this the test passes on a drive that quietly walked.
	if got := h.u32(sc + 24); got != want {
		t.Fatalf("the region handed over is %d bytes, want %d", got, want)
	}
	if ready := int32(h.u32(int32(h.u32(sc+20)) + 8)); ready != 1 {
		t.Fatalf("ready = %d after 100 positions of a quadratic drive, want 1", ready)
	}
}

// A scanner that reported an ERROR keeps reporting it.
//
// `next` set a done flag on the error and then answered "ok, no more matches"
// for ever after — the silent degradation the sentinels exist to prevent,
// reachable by any raw WIT consumer. The Rust and C stubs latch a `done` of
// their own and never observe it, which is why nothing caught it.
//
// The error is provoked through the CACHE HEADER rather than a Backtracking
// overflow, because the constructor owns that header and the harness can reach
// it: the handle is the representation here, so zeroing the stride between two
// calls is exactly the "one region, two scanners" mistake the -4 sentinel
// exists for. It also checks the other half — that the component adapter maps
// -4 to `malformed-cache` and not to `out-of-memory`, which the C
// consumer got wrong by reading only the result discriminant.
func TestComponentScannerRepeatsItsError(t *testing.T) {
	h := newSetHarness(t, overlapSetCfg)
	// Quadratic enough for the sweep to engage within a few calls, so there is
	// a live cache to corrupt.
	text := strings.Repeat("a", 200000)
	p, ln := h.writeInput(text)
	sc := h.call(h.pkg+"#[constructor]scan-it", p, ln, int32(0))

	checkLazyHeader(t, h, sc)
	var cachePtr int32
	for i := 0; i < 200; i++ {
		if _, errored := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc)); errored {
			t.Fatalf("position %d errored before the header was touched", i)
		}
		// The region, once the module asked for it.
		cachePtr = int32(h.u32(sc + 20))
		if int32(h.u32(cachePtr+config.SetOverlapHdrReadyOff)) == 1 {
			break
		}
	}
	if int32(h.u32(cachePtr+config.SetOverlapHdrReadyOff)) != 1 {
		t.Fatal("the sweep never engaged, so the header being corrupted proves nothing")
	}

	// A stride of zero: the likeliest form of the mistake, and the one that
	// would divide by zero rather than answer.
	binary.LittleEndian.PutUint32(h.mem.UnsafeData(h.store)[cachePtr+16:], 0)

	code, errored := h.nextErr(sc)
	if !errored {
		t.Fatal("a malformed header was accepted: the call answered normally")
	}
	// error-code { out-of-memory = 0, malformed-cache = 1 }
	if code != 1 {
		t.Fatalf("error-code %d, want 1 (malformed-cache); 0 would be reporting a "+
			"cache mistake as a backtracking overflow", code)
	}
	for i := 0; i < 3; i++ {
		again, stillErrored := h.nextErr(sc)
		if !stillErrored {
			t.Fatalf("call %d after the error answered OK: a scanner that could not "+
				"finish must not become 'no more matches'", i+2)
		}
		if again != code {
			t.Fatalf("call %d reported error-code %d, the first reported %d", i+2, again, code)
		}
	}
	// An errored scanner never calls the body again, so it has already released
	// its input, gate array and cache (repInput, repGate, repCache)...
	for _, off := range []int32{0, 12, 20} {
		if p := h.u32(sc + off); p != 0 {
			t.Errorf("an errored scanner still holds the block at representation offset %d (%#x)", off, p)
		}
	}
	// ...and the dtor still works on it, freeing only what is left.
	h.call(h.pkg+"#[dtor]scan-it", sc)
}

// nextErr calls next and reports the error-code discriminant beside the result
// discriminant, which `matches` folds into a bool.
func (h *setHarness) nextErr(sc int32) (code byte, errored bool) {
	h.t.Helper()
	ret := h.call(h.pkg+"#[method]scan-it.next", sc)
	data := h.mem.UnsafeData(h.store)
	if data[ret] != 1 {
		return 0, false
	}
	return data[ret+4], true
}

// overlapSetCfgBuild and overlapSetCfgSet parse overlapSetCfg the way the
// generator would, so the region the test expects comes from the same shape the
// constructor was emitted from rather than a constant repeated here.
func overlapSetCfgBuild(t *testing.T) config.BuildConfig {
	t.Helper()
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(overlapSetCfg), &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return cfg
}

func overlapSetCfgSet(t *testing.T) config.SetConfig {
	t.Helper()
	return overlapSetCfgBuild(t).Sets[0]
}

// A scanner whose position went BACKWARDS below the floor of its engaged cache
// reports out-of-order — the error-code's third case, discriminant 2 — and
// keeps reporting it, as every other error does.
//
// A consumer cannot provoke this through the resource, which only moves
// forward. The harness rewinds the representation's position field directly,
// which is what a corrupted or shared scanner amounts to, and which checks the
// half that matters here: the adapter lifts -6 into its own case, not into
// malformed-cache or out-of-memory.
func TestComponentScannerReportsOutOfOrder(t *testing.T) {
	h := newSetHarness(t, overlapSetCfg)
	text := strings.Repeat("a", 200000)
	p, ln := h.writeInput(text)
	sc := h.call(h.pkg+"#[constructor]scan-it", p, ln, int32(0))

	checkLazyHeader(t, h, sc)
	var cachePtr int32
	for i := 0; i < 200; i++ {
		if _, errored := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc)); errored {
			t.Fatalf("position %d errored before the position was touched", i)
		}
		// The region, once the module asked for it.
		cachePtr = int32(h.u32(sc + 20))
		if int32(h.u32(cachePtr+config.SetOverlapHdrReadyOff)) == 1 {
			break
		}
	}
	if int32(h.u32(cachePtr+config.SetOverlapHdrReadyOff)) != 1 {
		t.Fatal("the sweep never engaged, so nothing has a floor to fall below")
	}
	if floor := int32(h.u32(cachePtr + 20)); floor <= 0 {
		t.Fatalf("the sweep engaged at floor %d, so no position lies below it", floor)
	}

	// repPos, the representation's next-position field.
	binary.LittleEndian.PutUint32(h.mem.UnsafeData(h.store)[sc+8:], 0)

	code, errored := h.nextErr(sc)
	if !errored {
		t.Fatal("a position below the floor was served: the call answered normally")
	}
	// error-code { out-of-memory = 0, malformed-cache = 1, out-of-order = 2 }
	if code != 2 {
		t.Fatalf("error-code %d, want 2 (out-of-order)", code)
	}
	for i := 0; i < 3; i++ {
		again, stillErrored := h.nextErr(sc)
		if !stillErrored || again != code {
			t.Fatalf("call %d after the error answered errored=%v code=%d; the first reported %d",
				i+2, stillErrored, again, code)
		}
	}
	h.call(h.pkg+"#[dtor]scan-it", sc)
}

const geometrySetCfg = `wasm_format: component
import_module: t
wit_package: t
patterns:
  - name: p0
    regexp: '[^\n]*[0-2]'
  - name: p1
    regexp: '[^\n]*[3-5]'
sets:
  - name: s
    patterns: all
    overlapping: true
    find: scan_it
`

// TestComponentCacheGeometryMatchesConfig DRIVES the constructor and compares
// the region it reserved — its length, and the stride it wrote into the header —
// with what config computes from the compiler's shape. The same numbers are
// stamped into the adapter at compile time, and a test that only checks the
// exports exist cannot tell a constructor sizing for the wrong column from one
// sizing for the right one.
func TestComponentCacheGeometryMatchesConfig(t *testing.T) {
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(geometrySetCfg), &cfg); err != nil {
		t.Fatal(err)
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil || !sh.Eligible {
		t.Fatalf("shape = %+v, %v: this set must get a sweep", sh, err)
	}
	h := newSetHarness(t, geometrySetCfg)
	for _, n := range []int{100, 1000, 4096} {
		p, l := h.writeInput(strings.Repeat("x1y4", n/4))
		sc := h.call(h.pkg+"#[constructor]scan-it", p, l, int32(0))
		cachePtr, cacheLen := int32(h.u32(sc+20)), int(h.u32(sc+28))
		if cachePtr == 0 {
			t.Errorf("len %d: the constructor reserved no cache", l)
		} else {
			if want := config.SetOverlapCheckpointBytes(int(l), sh.Cells, sh.Patterns); cacheLen != want {
				t.Errorf("len %d: region is %d bytes, config computes %d", l, cacheLen, want)
			}
			if got, want := int(h.u32(cachePtr+config.SetOverlapHdrStrideOff)), config.SetOverlapCheckpointStride(int(l), sh.Cells, sh.Patterns); got != want {
				t.Errorf("len %d: stride is %d, config computes %d", l, got, want)
			}
		}
		h.call(h.pkg+"#[dtor]scan-it", sc)
	}
}

// TestComponentKeepsTheSweepPartUnderEachBudget: a set whose split member
// gets a program sweep reserves the cache's part and the sweep's when EACH is
// within the budget, as every stub does — not only when their sum is. At 6 MB
// of input the two are each under 64 MiB and together over it, and without the
// sweep's part the member's drive was quadratic.
func TestComponentKeepsTheSweepPartUnderEachBudget(t *testing.T) {
	const src = `wasm_format: component
import_module: t
wit_package: t
patterns:
  - regexp: 'foo\w+'
  - regexp: 'a[a-z]*?z'
sets:
  - name: s
    patterns: all
    overlapping: true
    find: scan_it
`
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(src), &cfg); err != nil {
		t.Fatal(err)
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil || !sh.Eligible || sh.SweepCells == 0 {
		t.Fatalf("shape = %+v, %v: this set must get a cache and a program sweep", sh, err)
	}
	h := newSetHarness(t, src)
	for _, n := range []int{1000, 6_000_000} {
		cache := config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns)
		sweep, _ := config.SetOverlapCheckpointSizingRow(n, sh.SweepCells, sh.SweepRow)
		if n > 1000 && (cache > config.SetOverlapCacheMaxBytes || sweep > config.SetOverlapCacheMaxBytes ||
			(cache+7)&^7+sweep <= config.SetOverlapCacheMaxBytes) {
			t.Fatalf("len %d: cache %d, sweep %d: not each under the budget and together over it", n, cache, sweep)
		}
		p, l := h.writeInput(strings.Repeat("a", n-1) + "z")
		sc := h.call(h.pkg+"#[constructor]scan-it", p, l, int32(0))
		if want, _ := sh.Sizing(int(l)); int(h.u32(sc+28)) != want {
			t.Errorf("len %d: region is %d bytes, Sizing computes %d (cache part %d)", l, h.u32(sc+28), want, cache)
		}
		h.call(h.pkg+"#[dtor]scan-it", sc)
	}
}

// TestComponentCacheOnlyWhenTheWholeRegionIsRefused: under a cap the whole
// region cannot fit beside the input, `next` reserves the cache's own part
// instead of declining the cache — 72,000,160 bytes take a 128 MiB block, the
// 48,000,088-byte cache part a 64 MiB one — and the drive answers as before.
func TestComponentCacheOnlyWhenTheWholeRegionIsRefused(t *testing.T) {
	const src = `wasm_format: component
import_module: t
wit_package: t
max_memory: 128MiB
patterns:
  - regexp: 'foo\w+'
  - regexp: 'a[a-z]*?z'
sets:
  - name: s
    patterns: all
    overlapping: true
    find: scan_it
`
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(src), &cfg); err != nil {
		t.Fatal(err)
	}
	sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
	if err != nil {
		t.Fatal(err)
	}
	const n = 6_000_000
	whole, _ := sh.Sizing(n)
	only := config.SetOverlapCheckpointBytes(n, sh.Cells, sh.Patterns)
	if whole == only {
		t.Fatalf("shape %+v: no program sweep part at %d bytes", sh, n)
	}
	h := newSetHarness(t, src)
	p, l := h.writeInput(strings.Repeat("a", n-1) + "z")
	sc := h.call(h.pkg+"#[constructor]scan-it", p, l, int32(0))
	defer h.call(h.pkg+"#[dtor]scan-it", sc)
	if int(h.u32(sc+28)) != whole || int(h.u32(sc+32)) != only {
		t.Fatalf("region %d (want %d), cache part %d (want %d)", h.u32(sc+28), whole, h.u32(sc+32), only)
	}
	granted := false
	for i := 0; i < 64 && !granted; i++ {
		got, _ := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc))
		if len(got) != 1 || got[0][1] != uint32(i) || got[0][2] != n {
			t.Fatalf("call %d: %v, want one match [%d, %d)", i, got, i, n)
		}
		if cacheLen := int(h.u32(sc + 24)); cacheLen != config.SetOverlapCheckpointHeaderBytes {
			if cacheLen != only {
				t.Fatalf("call %d: a %d-byte region handed over, want the cache part's %d", i, cacheLen, only)
			}
			granted = true
		}
	}
	if !granted {
		t.Fatal("no region was handed over: the cache was declined")
	}
}

// TestComponentWideOverlapCache is the constructor past 32 members, where a
// cache row's mask widens (an i64 to 64 members, a bitmap above): the region
// it reserves must be the one config computes, and a drive over it must give
// Go's answer with the cache engaged.
func TestComponentWideOverlapCache(t *testing.T) {
	for _, n := range []int{40, 70} {
		pats := letterRuns(n)
		var b strings.Builder
		b.WriteString("wasm_format: component\nimport_module: t\nwit_package: t\npatterns:\n")
		for i, p := range pats {
			fmt.Fprintf(&b, "  - name: p%d\n    regexp: '%s'\n", i, p)
		}
		b.WriteString("sets:\n  - name: s\n    patterns: all\n    overlapping: true\n    find: scan_it\n")
		var cfg config.BuildConfig
		if err := yaml.Unmarshal([]byte(b.String()), &cfg); err != nil {
			t.Fatal(err)
		}
		sh, err := compile.SetOverlapCacheShape(cfg.Sets[0], cfg)
		if err != nil || !sh.Eligible {
			t.Fatalf("%d members: shape = %+v, %v: this set must get a sweep", n, sh, err)
		}
		h := newSetHarness(t, b.String())
		text := strings.Repeat(strings.Repeat("abcdefghij", 8)+"0 ", 8)
		p, l := h.writeInput(text)
		sc := h.call(h.pkg+"#[constructor]scan-it", p, l, int32(0))
		cachePtr, cacheLen := int32(h.u32(sc+20)), int(h.u32(sc+28))
		if cachePtr == 0 {
			t.Fatalf("%d members: the constructor reserved no cache", n)
		}
		if want := config.SetOverlapCheckpointBytes(int(l), sh.Cells, sh.Patterns); cacheLen != want {
			t.Errorf("%d members: region is %d bytes, config computes %d", n, cacheLen, want)
		}
		var got [][3]int
		for i := 0; i <= len(text); i++ {
			ms, errored := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc))
			if errored {
				t.Fatalf("%d members: next reported an error", n)
			}
			if len(ms) == 0 {
				break
			}
			for _, m := range ms {
				got = append(got, [3]int{int(m[0]), int(m[1]), int(m[2])})
			}
		}
		if g, w := fmt.Sprint(canonCache(got)), fmt.Sprint(overlapCacheOracle(pats, text)); g != w {
			t.Errorf("%d members: the drive disagrees with Go", n)
		}
		h.call(h.pkg+"#[dtor]scan-it", sc)

		// Engagement, over ONE long run, where every start's walk goes to its
		// end and walking is quadratic. Runs of 80 letters bound every walk, so
		// there a wide column's sweep rightly loses to the walk.
		long := strings.Repeat("a", 8000) + "0"
		p, l = h.writeInput(long)
		sc = h.call(h.pkg+"#[constructor]scan-it", p, l, int32(0))
		ready := int32(0)
		for i := 0; i <= len(long); i++ {
			ms, errored := h.matches(h.call(h.pkg+"#[method]scan-it.next", sc))
			if errored {
				t.Fatalf("%d members: next reported an error over the long drive", n)
			}
			if len(ms) == 0 {
				break
			}
			// Read during the drive: a finished scanner releases the region.
			ready = int32(h.u32(int32(h.u32(sc+20)) + config.SetOverlapHdrReadyOff))
		}
		if ready != 1 {
			t.Errorf("%d members: the cache header's ready is %d after the long drive: it walked", n, ready)
		}
		h.call(h.pkg+"#[dtor]scan-it", sc)
	}
}

// --- the single-pattern find/groups RESOURCES -------------------------------
//
// `find` and `groups` are resources rather than functions, for the reason a
// set's `find` is: an iterating function is handed the input again on every
// step and the canonical ABI copies it, so a scan of n bytes reporting m
// matches copied n*(m+1) bytes. The constructor takes it once.
//
// Driven here over the RAW core ABI, exactly as the set resources are, with the
// `[resource-new]` builtin stubbed by instantiateCore's identity function.

// patternResourceHarness is setHarness pointed at the `matcher` interface.
func newPatternResourceHarness(t *testing.T, entries []config.PatternEntry, edit ...func(*config.BuildConfig)) (*setHarness, map[string]generate.PatternResourceNames) {
	t.Helper()
	cfg := config.BuildConfig{
		WasmFormat: "component", ImportModule: "t", WitPackage: "t", Patterns: entries,
	}
	for _, f := range edit {
		f(&cfg)
	}
	_, _, resources, _, _, err := generate.ComponentArtifactsWithSets(cfg)
	if err != nil {
		t.Fatalf("component artifacts: %v", err)
	}
	core, _, err := component.Core(cfg, nil)
	if err != nil {
		t.Fatalf("component core: %v", err)
	}
	store, inst, mem := instantiateCore(t, core)
	return &setHarness{t: t, store: store, inst: inst, mem: mem, pkg: "regexped:t/matcher"}, resources
}

// spans reads a result<option<tuple<u32,u32>>, error-code> area.
func (h *setHarness) spans(ret int32) (start, end uint32, some, errored bool) {
	data := h.mem.UnsafeData(h.store)
	if data[ret] == 1 {
		return 0, 0, false, true
	}
	if data[ret+4] == 0 {
		return 0, 0, false, false
	}
	return h.u32(ret + 8), h.u32(ret + 12), true, false
}

// TestComponentPatternFindResource drives a find resource to exhaustion and
// checks the positions AND the advance rule: every match is reported once, in
// order, and a scan over an empty-matchable pattern terminates.
func TestComponentPatternFindResource(t *testing.T) {
	h, res := newPatternResourceHarness(t, []config.PatternEntry{
		{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "f"},
		{Regexp: `a*`, FindFunc: "empties"},
	})

	drive := func(funcName, input string) [][2]uint32 {
		n := res[funcName]
		if n.Constructor == "" {
			t.Fatalf("%s has no resource names", funcName)
		}
		ptr, length := h.writeInput(input)
		handle := h.call(n.Constructor, ptr, length, int32(0))
		var out [][2]uint32
		for i := 0; i < 4*len(input)+8; i++ {
			ret := h.call(n.Next, handle)
			start, end, some, errored := h.spans(ret)
			if errored {
				t.Fatalf("%s.next reported an error", funcName)
			}
			if !some {
				h.call("cabi_post_"+n.Next, ret)
				h.call(n.Dtor, handle)
				return out
			}
			out = append(out, [2]uint32{start, end})
			h.call("cabi_post_"+n.Next, ret)
		}
		t.Fatalf("%s did not terminate: the advance rule does not step past a zero-length match", funcName)
		return nil
	}

	got := drive("f", "xxghp_ab12 and ghp_cd34yy")
	want := [][2]uint32{{2, 10}, {15, 23}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("find over two tokens = %v, want %v", got, want)
	}

	// `a*` matches empty everywhere, so this is the shape that hangs if the
	// advance does not step past a zero-length match.
	if got := drive("empties", "ab"); len(got) != 3 {
		t.Errorf("a* over %q reported %v; want one match at each of 0, 1, 2", "ab", got)
	}

	// A finished scanner keeps answering `none` rather than restarting.
	n := res["f"]
	ptr, length := h.writeInput("nothing")
	handle := h.call(n.Constructor, ptr, length, int32(0))
	for i := 0; i < 3; i++ {
		if _, _, some, errored := h.spans(h.call(n.Next, handle)); some || errored {
			t.Fatalf("call %d on a non-matching input: some=%v errored=%v", i, some, errored)
		}
	}
	h.call(n.Dtor, handle)
}

// TestComponentPatternGroupsResource drives a groups resource, including the
// UNSET group — the element path a happy-path test never reaches — and the
// empty list that means the scan is finished.
func TestComponentPatternGroupsResource(t *testing.T) {
	h, res := newPatternResourceHarness(t, []config.PatternEntry{
		{Regexp: `(?<opt>x)?y`, GroupsFunc: "g"},
	})
	n := res["g"]
	if !n.Groups {
		t.Fatal("a groups_func must be marked as the groups shape")
	}

	// groups' next answers result<list<option<tuple<u32,u32>>>, error-code>:
	// @0 disc, @4 list ptr, @8 list len. An empty list is "finished".
	readGroups := func(ret int32) [][3]int64 {
		data := h.mem.UnsafeData(h.store)
		if data[ret] == 1 {
			t.Fatalf("next reported an error")
		}
		ptr := int32(h.u32(ret + 4))
		count := int32(h.u32(ret + 8))
		var out [][3]int64
		for i := int32(0); i < count; i++ {
			el := ptr + i*12
			out = append(out, [3]int64{
				int64(h.mem.UnsafeData(h.store)[el]),
				int64(h.u32(el + 4)), int64(h.u32(el + 8)),
			})
		}
		return out
	}

	ptr, length := h.writeInput("xy y")
	handle := h.call(n.Constructor, ptr, length, int32(0))

	// "xy" at 0: both groups participate.
	first := readGroups(h.call(n.Next, handle))
	if len(first) != 2 || first[0][0] != 1 || first[0][1] != 0 || first[0][2] != 2 {
		t.Fatalf("first match groups = %v, want group 0 some(0,2) and two entries", first)
	}
	if first[1][0] != 1 {
		t.Errorf("group 1 must be some for %q", "xy")
	}

	// "y" at 3: the optional group is UNSET and must come back as none.
	second := readGroups(h.call(n.Next, handle))
	if len(second) != 2 || second[0][0] != 1 || second[0][1] != 3 || second[0][2] != 4 {
		t.Fatalf("second match groups = %v, want group 0 some(3,4)", second)
	}
	if second[1][0] != 0 {
		t.Errorf("group 1 disc = %d for %q, want 0 (none)", second[1][0], "y")
	}

	// Finished: an EMPTY list, and it stays empty.
	for i := 0; i < 2; i++ {
		if got := readGroups(h.call(n.Next, handle)); len(got) != 0 {
			t.Errorf("call %d after the last match returned %v, want an empty list", i, got)
		}
	}
	h.call(n.Dtor, handle)
}

// TestComponentPatternScannersAreIndependent: two scanners over the same
// pattern, interleaved, must not share a position — the property the resource
// exists to provide and the one a module-level global would break.
func TestComponentPatternScannersAreIndependent(t *testing.T) {
	h, res := newPatternResourceHarness(t, []config.PatternEntry{
		{Regexp: `[0-9]+`, FindFunc: "nums"},
	})
	n := res["nums"]
	pa, la := h.writeInput("1 22 333")
	pb, lb := h.writeInput("44 5")
	a := h.call(n.Constructor, pa, la, int32(0))
	b := h.call(n.Constructor, pb, lb, int32(0))

	next := func(handle int32) (uint32, uint32, bool) {
		start, end, some, errored := h.spans(h.call(n.Next, handle))
		if errored {
			t.Fatal("next reported an error")
		}
		return start, end, some
	}
	if s, e, _ := next(a); s != 0 || e != 1 {
		t.Errorf("scanner A first = (%d,%d), want (0,1)", s, e)
	}
	if s, e, _ := next(b); s != 0 || e != 2 {
		t.Errorf("scanner B first = (%d,%d), want (0,2)", s, e)
	}
	if s, e, _ := next(a); s != 2 || e != 4 {
		t.Errorf("scanner A second = (%d,%d), want (2,4) — B moved A's position", s, e)
	}
	if s, e, _ := next(b); s != 3 || e != 4 {
		t.Errorf("scanner B second = (%d,%d), want (3,4)", s, e)
	}
	h.call(n.Dtor, a)
	h.call(n.Dtor, b)
}

// TestComponentPatternScannersReleaseTheirStateWhenFinished is
// TestComponentSetScannerReleasesItsStateWhenFinished for the single-pattern
// resources: a find or groups scanner that has reported the end of its scan
// gives back its input — and the notes its search was given, when it armed —
// without waiting for the destructor, and zeroes the pointers so the destructor
// does not free them again.
func TestComponentPatternScannersReleaseTheirStateWhenFinished(t *testing.T) {
	h, res := newPatternResourceHarness(t, []config.PatternEntry{
		{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "f"},
		{Regexp: `(?<key>[a-z]+)=(?<value>[0-9]*)`, GroupsFunc: "g"},
		// Every call reads to the end before settling for the short branch, so a
		// drive over a run of `a` arms the search and is given notes.
		{Regexp: `a*b|a`, FindFunc: "rr"},
	})
	// The representation's search block follows its 16 header bytes, 8-aligned
	// (compile.patRepBlockOff), for a find resource. Only a pattern that keeps
	// per-search notes has one — here "rr" — so only its block is read.
	const findBlockOff = 16

	// drive runs a scanner to its end without dropping it, and reports whether
	// its search was ever given notes.
	drive := func(n generate.PatternResourceNames, text string, wantMatches int, hasBlock bool) (handle int32, hadNotes bool) {
		ptr, length := h.writeInput(text)
		handle = h.call(n.Constructor, ptr, length, int32(0))
		matches := 0
		for {
			ret := h.call(n.Next, handle)
			data := h.mem.UnsafeData(h.store)
			if data[ret] == 1 {
				t.Fatalf("%s.next reported an error", n.Next)
			}
			finished := data[ret+4] == 0 // find: none
			if n.Groups {
				finished = h.u32(ret+8) == 0 // groups: an empty list
			}
			h.call("cabi_post_"+n.Next, ret)
			if hasBlock && h.u32(handle+findBlockOff+abi.SearchNotesOff) != 0 {
				hadNotes = true
			}
			if finished {
				break
			}
			matches++
		}
		if matches != wantMatches {
			t.Fatalf("%s found %d matches, want %d", n.Next, matches, wantMatches)
		}
		if p := h.u32(handle); p != 0 { // patRepInput
			t.Fatalf("%s: a finished scanner still holds its input block (%#x)", n.Next, p)
		}
		if hasBlock {
			for _, off := range []int32{abi.SearchNotesOff, abi.SearchBTMemoOff} {
				if p := h.u32(handle + findBlockOff + off); p != 0 {
					t.Fatalf("%s: a finished scanner still holds search memory at block offset %d (%#x)", n.Next, off, p)
				}
			}
		}
		return handle, hadNotes
	}

	for _, c := range []struct {
		fn, text string
		want     int
	}{
		{"f", strings.Repeat("x", 64<<10) + " ghp_ab12", 1},
		{"g", strings.Repeat(" ", 64<<10) + " key=42", 1},
	} {
		n := res[c.fn]
		for i := 0; i < 5; i++ { // let the classes fill
			handle, _ := drive(n, c.text, c.want, false)
			h.call(n.Dtor, handle)
		}
		before := len(h.mem.UnsafeData(h.store))
		handles := make([]int32, 0, 300)
		for i := 0; i < 300; i++ {
			handle, _ := drive(n, c.text, c.want, false)
			handles = append(handles, handle)
		}
		if grew := len(h.mem.UnsafeData(h.store)) - before; grew > 1<<20 {
			t.Errorf("%s: 300 finished, undisposed scanners over %d-byte inputs grew memory by %d bytes: "+
				"their inputs were not released", c.fn, len(c.text), grew)
		}
		for _, handle := range handles {
			h.call(n.Dtor, handle)
		}
	}

	// The notes: released with the input, and the destructor still works after.
	handle, hadNotes := drive(res["rr"], strings.Repeat("a", 4096), 4096, true)
	if !hadNotes {
		t.Fatal("the a*b|a drive never armed, so this proves nothing about releasing notes")
	}
	h.call(res["rr"].Dtor, handle)
}

// TestComponentSplitSet drives a set whose members are split out of the
// buckets (compile/set_split.go) through the component interface: the find
// resource calls the merge wrapper, and `\bbar` refuses a union automaton, so
// the scan pair is merged too. Answers against Go.
func TestComponentSplitSet(t *testing.T) {
	const cfgYAML = `
wasm_format: component
wit_package: t
import_module: t
patterns:
  - regexp: '[a-z]+X'
  - regexp: 'foo'
  - regexp: '\bbar'
sets:
  - name: s
    patterns: all
    scan_any: any_hit
    scan_all: all_hits
    find: scan_it
`
	pats := []string{`[a-z]+X`, `foo`, `\bbar`}
	h := newSetHarness(t, cfgYAML)
	for _, text := range []string{"", "abX", "foo bar fooX", "aaaaaaaa", "barfoo abXcdX", "xfoo xbar"} {
		var want [][3]uint32
		for _, m := range gatedOracle(pats, text) {
			want = append(want, [3]uint32{uint32(m.PatternID), uint32(m.Start), uint32(m.End)})
		}
		sort.Slice(want, func(i, j int) bool {
			if want[i][1] != want[j][1] {
				return want[i][1] < want[j][1]
			}
			return want[i][0] < want[j][0]
		})
		got := h.drain("scan-it", text, 0)
		sort.SliceStable(got, func(i, j int) bool { return got[i][1] < got[j][1] || (got[i][1] == got[j][1] && got[i][0] < got[j][0]) })
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%q: find drive = %v, want %v", text, got, want)
		}
		ptr, n := h.writeInput(text)
		for from := 0; from <= len(text); from++ {
			var wantAll []uint32
			for _, id := range oracleScanAll(pats, text, from, nil) {
				wantAll = append(wantAll, uint32(id))
			}
			gotAll, errored := h.list(h.call(h.pkg+"#all-hits", ptr, n, int32(from)))
			if errored || fmt.Sprint(gotAll) != fmt.Sprint(wantAll) {
				t.Errorf("%q: scan_all(from=%d) = %v (err %v), want %v", text, from, gotAll, errored, wantAll)
			}
		}
	}
}

// TestComponentDeclinesOptionalMemoryUnderMaxMemory: under a `max_memory` that
// leaves room for the input but not for a set's answer cache, or for a
// pattern's per-search notes, the component DECLINES them — the constructor
// and `next` go on without, as a module build's stub does — where calling the
// allocator straight trapped the call. The answers are the same either way.
func TestComponentDeclinesOptionalMemoryUnderMaxMemory(t *testing.T) {
	// Two pages past the static data: room for the input and the scanner, not
	// for a cache of 16 bytes per position of an 8 KB input, nor for 2 bytes of
	// notes per position of a 32 KB one once the request's power-of-two class
	// is counted.
	tight := func(yml string, pages int64) string {
		t.Helper()
		var cfg config.BuildConfig
		if err := yaml.Unmarshal([]byte(yml), &cfg); err != nil {
			t.Fatal(err)
		}
		core, _, err := component.Core(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		top, err := utils.ParseDataSectionBytes(core)
		if err != nil {
			t.Fatal(err)
		}
		return yml + fmt.Sprintf("max_memory: %d\n", utils.PageAlign(top)+pages*65536)
	}

	t.Run("set answer cache", func(t *testing.T) {
		h := newSetHarness(t, tight(overlapSetCfg, 2))
		text := strings.Repeat("abcdefgh", 1024)
		p, n := h.writeInput(text)
		sc := h.call(h.pkg+"#[constructor]scan-it", p, n, int32(0))
		// The header alone, until the module asks for the region; `next` then
		// finds the allocator cannot serve it and clears the lazy word instead.
		checkLazyHeader(t, h, sc)
		asked := false
		starts := 0
		for i := 0; i <= len(text); i++ {
			ret := h.call(h.pkg+"#[method]scan-it.next", sc)
			ms, errored := h.matches(ret)
			if errored {
				t.Fatal("next reported an error")
			}
			if len(ms) == 0 {
				break
			}
			if got := h.u32(sc + 24); got != config.SetOverlapCheckpointHeaderBytes {
				t.Fatalf("a region of %d bytes was reserved under a max_memory it cannot fit", got)
			}
			asked = asked || h.u32(int32(h.u32(sc+20))+config.SetOverlapHdrLazyOff) == 0
			if int(ms[0][1]) != starts {
				t.Fatalf("position %d reported start %d", starts, ms[0][1])
			}
			starts++
			// The result area is freed by the post-return, as a host's
			// lifting does; without it the calls would fill the tight memory.
			h.call("cabi_post_"+h.pkg+"#[method]scan-it.next", ret)
		}
		if starts != len(text) {
			t.Errorf("reported %d positions over %d bytes: an overlapping drive reports every start", starts, len(text))
		}
		if !asked {
			t.Error("the module never asked for the region, so nothing was declined")
		}
		h.call(h.pkg+"#[dtor]scan-it", sc)
	})

	t.Run("pattern notes", func(t *testing.T) {
		yml := tight("wasm_format: component\nimport_module: t\nwit_package: t\npatterns:\n  - name: ov\n    regexp: 'a*b|a'\n    find_func: ov_find\n", 2)
		var cfg config.BuildConfig
		if err := yaml.Unmarshal([]byte(yml), &cfg); err != nil {
			t.Fatal(err)
		}
		_, _, resources, _, _, err := generate.ComponentArtifactsWithSets(cfg)
		if err != nil {
			t.Fatal(err)
		}
		core, _, err := component.Core(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		store, inst, mem := instantiateCore(t, core)
		h := &setHarness{t: t, store: store, inst: inst, mem: mem, pkg: "regexped:t/matcher"}
		names := resources["ov_find"]
		// 32 KB: its notes, 64 KB, need a 128 KB class — past the room the
		// input's own 64 KB class leaves.
		text := strings.Repeat("a", 32000)
		ptr, length := h.writeInput(text)
		handle := h.call(names.Constructor, ptr, length, int32(0))
		got := 0
		for i := 0; i <= len(text); i++ {
			ret := h.call(names.Next, handle)
			start, end, some, errored := h.spans(ret)
			if errored {
				t.Fatal("next reported an error")
			}
			if !some {
				break
			}
			if int(start) != got || int(end) != got+1 {
				t.Fatalf("match %d = [%d, %d)", got, start, end)
			}
			got++
			h.call("cabi_post_"+names.Next, ret)
		}
		if got != len(text) {
			t.Errorf("found %d matches over %d bytes", got, len(text))
		}
		h.call(names.Dtor, handle)
	})

	// A freed block of the right size serves the reserve check. Three pages
	// hold two 32 KB inputs (32 KB class each) and ONE scanner's notes (2
	// bytes per position, a 64 KB class), not two. Scanner A gets notes; B opens above them; A finishes, and its
	// notes go onto their class's list (B is above, so they cannot go back to
	// the bump); B then arms, and its notes can only come from that list. The
	// check used to ignore the lists and ask for room above the heap top,
	// declining memory a freed block stood ready to give.
	t.Run("a freed block serves the reserve", func(t *testing.T) {
		yml := tight("wasm_format: component\nimport_module: t\nwit_package: t\npatterns:\n  - name: ov\n    regexp: 'a*b|a'\n    find_func: ov_find\n", 3)
		var cfg config.BuildConfig
		if err := yaml.Unmarshal([]byte(yml), &cfg); err != nil {
			t.Fatal(err)
		}
		_, _, resources, _, _, err := generate.ComponentArtifactsWithSets(cfg)
		if err != nil {
			t.Fatal(err)
		}
		core, _, err := component.Core(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		store, inst, mem := instantiateCore(t, core)
		h := &setHarness{t: t, store: store, inst: inst, mem: mem, pkg: "regexped:t/matcher"}
		names := resources["ov_find"]
		text := strings.Repeat("a", 32000)
		// The find resource's search block is at offset 16 of its handle's
		// representation; its notes pointer at the block's SearchNotesOff.
		notes := func(handle int32) uint32 { return h.u32(handle + 16 + abi.SearchNotesOff) }
		step := func(handle int32) bool {
			ret := h.call(names.Next, handle)
			_, _, some, errored := h.spans(ret)
			if errored {
				t.Fatal("next reported an error")
			}
			h.call("cabi_post_"+names.Next, ret)
			return some
		}
		open := func() int32 {
			p, n := h.writeInput(text)
			return h.call(names.Constructor, p, n, int32(0))
		}
		a := open()
		for i := 0; notes(a) == 0 && i < 2000; i++ {
			step(a)
		}
		if notes(a) == 0 {
			t.Fatal("scanner A was never given notes under three pages: the setup no longer holds")
		}
		b := open()
		for step(a) {
		}
		h.call(names.Dtor, a)
		for i := 0; notes(b) == 0 && i < 2000; i++ {
			if !step(b) {
				break
			}
		}
		if notes(b) == 0 {
			t.Error("scanner B was declined notes that A's freed block could give")
		}
		h.call(names.Dtor, b)
	})
}

// TestComponentMaxInputLowersUnderTheCap: the --verbose report's max_input for
// a component under max_memory is an input that can be lowered and searched.
// The input is a cabi_realloc block — the power of two at least its size plus
// an 8-byte header — so under 2 MiB an input the pages alone would admit
// (about 1.6 MiB) needs a 2 MiB block and traps while being lowered.
func TestComponentMaxInputLowersUnderTheCap(t *testing.T) {
	memCap, err := config.ParseMemorySize("2MiB")
	if err != nil {
		t.Fatal(err)
	}
	entries := []config.PatternEntry{{Regexp: `ghp_[A-Za-z0-9]{4}`, FindFunc: "f"}}
	rep := &compile.Reporter{}
	w, _, res := componentWasm(t, entries, compile.CompileOptions{MaxMemory: memCap, Report: rep})
	rep.NoteCompile(config.BuildConfig{MaxMemory: memCap, Patterns: entries}, w, true)
	n := rep.Report(compile.VerboseFull).Patterns[0].MaxInput["find"]
	if n <= 0 || n >= 1<<20 {
		t.Fatalf("max_input %d under 2 MiB: an input of 1 MiB or more is a 2 MiB block", n)
	}
	store, inst, mem := instantiateCore(t, w)
	call := func(name string, args ...any) int32 {
		t.Helper()
		r, err := inst.GetFunc(store, name).Call(store, args...)
		if err != nil {
			t.Fatalf("%s at max_input %d: %v", name, n, err)
		}
		if r == nil {
			return 0
		}
		return r.(int32)
	}
	// Lowered as the canonical ABI lowers a list<u8>: one cabi_realloc.
	in := strings.Repeat("a", int(n)-8) + "ghp_ab12"
	ptr := call("cabi_realloc", int32(0), int32(0), int32(1), int32(len(in)))
	copy(mem.UnsafeData(store)[ptr:], in)
	f := res["f"]
	h := call(f.Constructor, ptr, int32(len(in)), int32(0))
	ret := uint32(call(f.Next, h))
	b := mem.UnsafeData(store)
	if b[ret] != 0 || b[ret+4] != 1 || binary.LittleEndian.Uint32(b[ret+8:]) != uint32(n)-8 {
		t.Errorf("next at max_input %d = %v, want ok(some((%d, %d)))", n, b[ret:ret+16], n-8, n)
	}
	call(f.Dtor, h)
}
