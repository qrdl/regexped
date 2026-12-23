package compile

import (
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// STREAMS under `wasm_format: component` (A6): every streaming export is a
// RESOURCE, over the SAME core exports a module build has. The component
// holds the stream's memory itself, on cabi_realloc's heap, and its adapters
// do there what a stub does in a module build:
//
//	[constructor]  ()                → handle    the state block A and the
//	                                             answer area B, then the core open
//	[method].push  (rep, ptr, len)   → retptr    a `find` stream: the four steps
//	                                             of A4 (discardable, move only when
//	                                             the chunk does not fit at I's end,
//	                                             grow I under max_input_buffer, copy)
//	                                             and the core push; a one-shot
//	                                             stream: the core push over the
//	                                             lowered block, in place
//	[method].next  (rep)             → retptr    `find` only: the core next, WANT
//	                                             NOTES answered inside (N grown)
//	[method].finish (rep)            → retptr
//	[method].rebase (rep, origin)    → retptr    `find` and match_func
//	[dtor]         (rep)             → ()        frees N, I and the representation
//
// The representation, allocated once and DETACHED from the per-call chain:
//
//	@0  I's address   @4  I's capacity   @8  the bytes I holds
//	@12 N's address   @16 N's capacity   @20 dead: the error-code + 1, 0 alive
//	@24 A; then a one-shot stream's B, 8-aligned; a find stream's next
//	    result area (16 bytes), with `batch: true` the batch size, and last
//	    B, room for that many results (one without)
//
// With `batch: true` the constructor takes the batch size too, last. A
// constructor cannot fail: one it cannot take makes a stream that is dead of
// bad-batch-size, or of out-of-memory where the results do not fit.
//
// Under `wasi: 0.3.0` (streamIn) the input is a `stream<u8>`: the
// constructor takes its reading end (kept at inOff), and push takes (rep, len) — the stub has started writing the
// chunk — and READS it where today's adapter copies the lowered block: a
// `find` stream into I's free tail, a one-shot stream into a block of len
// bytes on the per-call chain (freed by the post-return, as the lowered block
// is). One copy, the host's. The dtor drops the reading end.
//
// A stream that could not get memory for its notes is DEAD (E11 (b)): every
// later call answers out-of-memory. A push that cannot grow I answers
// out-of-memory with nothing taken, and may be tried again (D10 (b)). I and N
// are freed once next answers DONE or an error, as a finished find resource
// releases its input (emitPatReleaseFinished).

const (
	srI     = 0
	srICap  = 4
	srILen  = 8
	srN     = 12
	srNCap  = 16
	srDead  = 20
	srA     = 24
	srBytes = 24
)

// The stream cases of the WIT error-code, after the three every interface
// has (generate/wit.go): out-of-memory 0, malformed-cache 1, out-of-order 2,
// then stream-finished 3 … pending-starts-cap 9 — abi.StreamFinished (−12) …
// abi.StreamPendingStartsCap (−18) in order.
const (
	errCodeOutOfMemory  = 0
	errCodeStreamFirst  = 3
	streamCodeFirst     = abi.StreamFinished
	streamCodeLast      = abi.StreamPendingStartsCap
	streamFindStepAreaB = 16
)

// streamGroupBytes is one group of a lowered match: option<tuple<u32, u32>>
// (@0 the option, @4 start, @8 end).
const streamGroupBytes = 12

// streamIn is a wasi 0.3.0 stream resource's input builtins, by import index:
// read is the async-lowered stream.read (handle, ptr, n) → result, cancel
// the stream.cancel-read (handle) → result, drop the stream.drop-readable
// (handle) → (). A result is BLOCKED (−1), or the count << 4 | the status.
// closed is the WIT error-code's input-closed case.
type streamIn struct{ read, cancel, drop, closed uint32 }

// streamStatusDropped is a read's status once the writing end is gone: the
// host traps on any later read of that end.
const streamStatusDropped = 1

// streamInImports is the imports one such resource adds.
const streamInImports = 3

// streamInputImports counts the wasi 0.3.0 stream builtins resources import.
func streamInputImports(resources []patternResource) int {
	n := 0
	for _, r := range resources {
		if r.stream != nil && r.res.InputStream {
			n += streamInImports
		}
	}
	return n
}

// appendStreamInputImports appends them, in resource order — the order
// componentAdapters numbers them in — with their types: read (i32, i32, i32)
// → i32, cancel (i32) → i32, drop (i32) → ().
func appendStreamInputImports(sec []byte, resources []patternResource, readType, cancelType, dropType int) []byte {
	for _, r := range resources {
		if r.stream == nil || !r.res.InputStream {
			continue
		}
		for _, imp := range []struct {
			name string
			typ  int
		}{{r.res.StreamRead, readType}, {r.res.StreamCancelRead, cancelType}, {r.res.StreamDropReadable, dropType}} {
			sec = appendString(sec, r.res.ResourceImport)
			sec = appendString(sec, imp.name)
			sec = append(sec, 0x00)                         // kind: function
			sec = utils.AppendULEB128(sec, uint32(imp.typ)) //nolint:gosec // a type index
		}
	}
	return sec
}

// inOff is where a wasi 0.3.0 stream keeps its input's reading end: after
// the other fields — a find stream's B comes behind it.
func (e *streamExport) inOff() int32 {
	if e.oneShot {
		return (e.bOff() + int32(e.size.OutBytes) + 3) &^ 3 //nolint:gosec // a stream's fixed memory is far under 2 GiB
	}
	if e.size.Batch {
		return e.batchOff() + 4
	}
	return e.nextAreaOff() + streamFindStepAreaB
}

// closedOff is where a wasi 0.3.0 stream notes, non-zero, that a read found
// its input's writer gone: it never reads that end again (the host traps on
// a read after it reported the drop), and a push with bytes to read answers
// input-closed.
func (e *streamExport) closedOff() int32 { return e.inOff() + 4 }

// allocBytes is the representation's size, with room for one result.
func (e *streamExport) allocBytes() int32 {
	switch {
	case !e.oneShot:
		return e.bOff() + e.resultBytes()
	case e.in != nil:
		return e.inOff() + 8
	}
	return e.bOff() + int32(e.size.OutBytes) //nolint:gosec // a stream's fixed memory is far under 2 GiB
}

// aEnd is where the state block ends, 8-aligned.
func (e *streamExport) aEnd() int32 { return srA + (int32(e.size.StateBytes)+7)&^7 } //nolint:gosec // a stream's fixed memory is far under 2 GiB

// bOff is where the answer area is.
func (e *streamExport) bOff() int32 {
	if e.oneShot {
		return e.aEnd()
	}
	end := e.inOff()
	if e.in != nil {
		end += 8
	}
	return (end + 7) &^ 7
}

// resultBytes is what one result takes in a find stream's B: a groups
// stream's is lowered where it is (lowerGroups), 12 bytes a group against the
// 8 the module writes.
func (e *streamExport) resultBytes() int32 {
	if e.size.Groups > 0 {
		return int32(streamGroupBytes * e.size.Groups) //nolint:gosec // a stream's fixed memory is far under 2 GiB
	}
	return int32(e.size.OutBytes) //nolint:gosec // a stream's fixed memory is far under 2 GiB
}

// nextAreaOff is where a find stream's next writes its result: in the
// representation, so next allocates nothing per call (the area is reused,
// and its ok discriminant always written).
func (e *streamExport) nextAreaOff() int32 { return e.aEnd() }

// batchOff is where a find stream with `batch: true` keeps its batch size.
func (e *streamExport) batchOff() int32 { return e.nextAreaOff() + streamFindStepAreaB }

// coreFn is the absolute index of the export's k-th core function.
func (e *streamExport) coreFn(k int) uint32 { return uint32(e.at + k) } //nolint:gosec // a function index

// Core function positions: one-shot open 0, push 1, finish 2, rebase 3;
// find open 0, discardable 1, push 2, next 3, finish 4, rebase 5.
func (e *streamExport) fnPush() uint32 {
	if e.oneShot {
		return e.coreFn(1)
	}
	return e.coreFn(2)
}

func (e *streamExport) fnFinish() uint32 {
	if e.oneShot {
		return e.coreFn(2)
	}
	return e.coreFn(4)
}

func (e *streamExport) fnRebase() uint32 {
	if e.oneShot {
		return e.coreFn(3)
	}
	return e.coreFn(5)
}

// hasRebase: a `find` stream and match_func.
func (e *streamExport) hasRebase() bool { return !e.oneShot || e.field == "match_func" }

// streamAdapters is one stream resource's adapters, in the order its
// functions are appended.
func streamAdapters(r patternResource, resNew int) []componentAdapter {
	e := r.stream
	out := []componentAdapter{
		{kind: adapterStreamCtor, export: r.res.Constructor, resNewImport: resNew, stream: e},
		{kind: adapterStreamPush, export: r.res.Push, stream: e},
	}
	if !e.oneShot {
		out = append(out, componentAdapter{kind: adapterStreamNext, export: r.res.Next, stream: e})
	}
	out = append(out, componentAdapter{kind: adapterStreamFinish, export: r.res.Finish, stream: e})
	if e.hasRebase() {
		out = append(out, componentAdapter{kind: adapterStreamRebase, export: r.res.Rebase, stream: e})
	}
	return append(out, componentAdapter{kind: adapterStreamDtor, export: r.res.Dtor, stream: e})
}

// streamAdapterType names which core type an adapter kind has.
type streamAdapterType int

const (
	satCtor  streamAdapterType = iota // () → i32
	satI32x3                          // (i32, i32, i32) → i32
	satI32                            // (i32) → i32
	satI32x2                          // (i32, i32) → i32
	satVoid                           // (i32) → ()
)

// streamType is the adapter's core type: under wasi 0.3.0 the constructor
// takes the stream handle too, and push (rep, len) → retptr; with
// `batch: true` the constructor takes the batch size, last.
func (a componentAdapter) streamType() streamAdapterType {
	if a.stream != nil {
		in := a.stream.in != nil
		switch {
		case a.kind == adapterStreamCtor && in && a.stream.size.Batch:
			return satI32x2
		case a.kind == adapterStreamCtor && (in || a.stream.size.Batch):
			return satI32
		case a.kind == adapterStreamPush && in:
			return satI32x2
		}
	}
	return a.kind.streamType()
}

func (k adapterKind) streamType() streamAdapterType {
	switch k {
	case adapterStreamCtor:
		return satCtor
	case adapterStreamPush:
		return satI32x3
	case adapterStreamRebase:
		return satI32x2
	case adapterStreamDtor:
		return satVoid
	}
	return satI32 // next, finish
}

// anyStreamAdapter reports whether adapters hold a stream resource's: the
// constructor's () → i32 type is declared only then.
func anyStreamAdapter(adapters []componentAdapter) bool {
	for _, a := range adapters {
		if a.stream != nil {
			return true
		}
	}
	return false
}

// buildStreamAdapterBody dispatches to the body of one stream adapter.
func buildStreamAdapterBody(a componentAdapter, reallocIdx, freeIdx int, callListGlobal, heapGlobal uint32, classHeadsBase int32) []byte {
	c := &streamComp{e: a.stream, realloc: uint32(reallocIdx), free: uint32(freeIdx), chain: callListGlobal, //nolint:gosec // function indices
		heap: heapGlobal, heads: classHeadsBase}
	switch a.kind {
	case adapterStreamCtor:
		return c.ctor(uint32(a.resNewImport)) //nolint:gosec // an import index
	case adapterStreamPush:
		if c.e.oneShot {
			return c.oneShotPush()
		}
		return c.findPush()
	case adapterStreamNext:
		return c.next()
	case adapterStreamFinish:
		if c.e.oneShot {
			return c.oneShotFinish()
		}
		return c.voidResult(1, func(w *wbuf) {
			c.a(w)
			w.call(c.e.fnFinish())
		})
	case adapterStreamRebase:
		return c.voidResult(2, func(w *wbuf) {
			c.a(w)
			w.get(1)
			w.call(c.e.fnRebase())
		})
	}
	return c.dtor()
}

// streamComp emits one stream adapter.
type streamComp struct {
	e                    *streamExport
	realloc, free, chain uint32
	heap                 uint32
	heads                int32
}

// a pushes the state block's address (rep in local 0).
func (c *streamComp) a(w *wbuf) {
	w.get(0)
	w.i32(srA)
	w.op(0x6A)
}

// area allocates a result area of size bytes (on the per-call chain, freed
// by the post-return) into local l.
func (c *streamComp) area(w *wbuf, align, size int32, l uint32) {
	w.b = callRealloc(w.b, int(c.realloc), align, size)
	w.set(l)
}

// errCode leaves the WIT error-code of the module code in local code: a
// stream code maps in order, a search that ran out of memory
// (abi.BTStackOverflow) to out-of-memory; anything else is not an answer a
// module gives, and traps.
func (c *streamComp) errCode(w *wbuf, code uint32) {
	w.get(code)
	w.i32(abi.BTStackOverflow)
	w.op(opEQ)
	w.ifResult(0x7F)
	w.i32(errCodeOutOfMemory)
	w.els()
	w.get(code)
	w.i32(streamCodeFirst + 1)
	w.op(0x48) // lt_s: below −12
	w.get(code)
	w.i32(streamCodeLast)
	w.op(0x4E) // ge_s: at least −17
	w.op(0x71)
	w.op(0x45)
	w.ifThen()
	w.op(0x00) // unreachable
	w.end()
	w.i32(errCodeStreamFirst + streamCodeFirst)
	w.get(code)
	w.op(0x6B) // 3 + (−12 − code)
	w.end()
}

// errOut writes err(the error-code on the stack) into the area in local
// area, the payload at off, and returns the area.
func errOut(w *wbuf, area uint32, off uint32, codeTmp uint32) {
	w.set(codeTmp)
	w.b = storeDisc(w.b, byte(area), 0, 1) //nolint:gosec // < 128
	w.get(area)
	w.get(codeTmp)
	w.op(0x3A, 0x00)
	w.b = utils.AppendULEB128(w.b, off)
	w.get(area)
	w.op(0x0F)
}

// okDisc writes the result's ok discriminant: a reused area holds what it
// held, and a success writes only its payload.
func okDisc(w *wbuf, area uint32) {
	w.b = storeDisc(w.b, byte(area), 0, 0) //nolint:gosec // < 128
}

// deadCheck answers a dead stream's error.
func (c *streamComp) deadCheck(w *wbuf, area, off, tmp uint32) {
	w.get(0)
	w.b = ld32(w.b, srDead)
	w.tee(tmp)
	w.ifThen()
	w.get(tmp)
	w.i32(1)
	w.op(0x6B)
	errOut(w, area, off, tmp)
	w.end()
}

// alloc leaves a block of size bytes (local, i32) DETACHED from the per-call
// chain in local p, or — when emitTryReserve refuses (max_memory) — branches
// with the stack empty to the failure the caller placed: fail is run with
// nothing on the stack. lChain is an i32 scratch, lSz64 / lNeed i64.
func (c *streamComp) alloc(w *wbuf, size, p, lChain, lSz64, lNeed uint32, fail func()) {
	w.get(size)
	w.op(0xAD) // i64.extend_i32_u
	w.set(lSz64)
	w.b = emitTryReserve(w.b, c.heap, c.heads, byte(lSz64), byte(lNeed)) //nolint:gosec // < 128
	w.op(0x45)
	w.ifThen()
	fail()
	w.end()
	w.b = emitDetachedAlloc(w.b, int(c.realloc), 8, c.chain, size, p, lChain)
}

// freeAt frees the block whose address is at rep+off (if any) and zeroes it.
func (c *streamComp) freeAt(w *wbuf, off int32, tmp uint32) {
	w.b = emitReleaseHeld(w.b, func(b []byte) []byte { return lget(b, 0) }, off, int(c.free), tmp)
}

// ctor: () → handle; under wasi 0.3.0 (data) → handle, data the input's
// reading end, kept at inOff. With `batch: true` its last parameter is the
// batch size.
func (c *streamComp) ctor(resNew uint32) []byte {
	nParams := uint32(0)
	if c.e.in != nil {
		nParams = 1
	}
	pBatch := nParams
	if c.e.size.Batch {
		nParams++
	}
	w := newWbuf(nParams)
	var lRep, lChain uint32
	w.i32s(&lRep, &lChain)
	header := func() {
		w.i32(0)
		w.i32(srBytes)
		w.op(0xFC, 0x0B, 0x00) // memory.fill: the header
	}
	if c.e.size.Batch {
		var lDead, lSize uint32
		w.i32s(&lDead, &lSize)
		lSz64, lNeed := w.i64L(), w.i64L()
		sizeOf := func() {
			w.get(pBatch)
			w.i32(c.e.resultBytes())
			w.op(0x6C)
			w.i32(c.e.bOff())
			w.op(0x6A)
			w.set(lSize)
		}
		one := func(code uint32) {
			w.i32(int32(code) + 1) //nolint:gosec // an enum case
			w.set(lDead)
			w.i32(1)
			w.set(pBatch)
		}
		w.getAdd(pBatch, -1)
		w.i32(int32(abi.MaxBatch(c.e.size.OutBytes))) //nolint:gosec // under 2^31
		w.op(opGEU)
		w.ifThen()
		one(c.e.badBatch)
		w.end()
		sizeOf()
		c.alloc(w, lSize, lRep, lChain, lSz64, lNeed, func() {
			one(errCodeOutOfMemory)
			sizeOf()
		})
		w.get(lRep)
		header()
		w.get(lRep)
		w.get(lDead)
		w.b = st32(w.b, srDead)
		w.get(lRep)
		w.get(pBatch)
		w.b = st32(w.b, c.e.batchOff())
	} else {
		w.b = lset(gget(w.b, c.chain), lChain)
		w.b = callRealloc(w.b, int(c.realloc), 8, c.e.allocBytes())
		w.tee(lRep)
		header()
		w.b = gset(lget(w.b, lChain), c.chain)
	}
	if c.e.in != nil {
		w.get(lRep)
		w.get(0)
		w.b = st32(w.b, c.e.inOff())
		w.get(lRep)
		w.i32(0)
		w.b = st32(w.b, c.e.closedOff()) // a reused block holds anything
	}
	w.get(lRep)
	w.i32(srA)
	w.op(0x6A)
	w.i32(int32(c.e.size.StateBytes)) //nolint:gosec // a stream's fixed memory is far under 2 GiB
	w.call(c.e.coreFn(0))
	w.ifThen()
	w.op(0x00) // the block is the module's own size: never refused
	w.end()
	w.get(lRep)
	w.call(resNew)
	return w.endBody()
}

// dtor: (rep) → (); under wasi 0.3.0 it drops the input's reading end.
func (c *streamComp) dtor() []byte {
	w := newWbuf(1)
	lt := w.i32L()
	if c.e.in != nil {
		w.get(0)
		w.b = ld32(w.b, c.e.inOff())
		w.call(c.e.in.drop)
	}
	c.freeAt(w, srN, lt)
	c.freeAt(w, srI, lt)
	w.get(0)
	w.call(c.free)
	return w.endBody()
}

// readInput reads at most the n (local) bytes of the chunk the stub is
// writing to the input stream into the address in local dst, and leaves the
// count read in local n: an async-lowered read the waiting write meets at
// once, or — BLOCKED, nothing written — cancelled, answering what it got. No
// read for n = 0: a zero-length read is a readiness probe that would wait.
// A DROPPED status is noted at closedOff. The caller has checked closedOff:
// a read of an end already reported dropped traps.
func (c *streamComp) readInput(w *wbuf, dst, n uint32) {
	w.get(n)
	w.ifThen()
	w.get(0)
	w.b = ld32(w.b, c.e.inOff())
	w.get(dst)
	w.get(n)
	w.call(c.e.in.read)
	w.tee(n)
	w.i32(-1)
	w.op(0x46) // eq: BLOCKED
	w.ifThen()
	w.get(0)
	w.b = ld32(w.b, c.e.inOff())
	w.call(c.e.in.cancel)
	w.set(n)
	w.end()
	w.get(n)
	w.i32(15)
	w.op(0x71) // and: the status
	w.i32(streamStatusDropped)
	w.op(0x46)
	w.ifThen()
	w.get(0)
	w.i32(1)
	w.b = st32(w.b, c.e.closedOff())
	w.end()
	w.get(n)
	w.i32(4)
	w.op(0x76) // shr_u: the count
	w.set(n)
	w.end()
}

// closedNow pushes whether the input's writer is known to be gone.
func (c *streamComp) closedNow(w *wbuf) {
	w.get(0)
	w.b = ld32(w.b, c.e.closedOff())
}

// oneShotRefuses pushes whether the module's one-shot push will refuse a
// push of n (local) bytes without scanning one — the tests at the head of
// its push body (stream_emit.go, stream_prefix.go, stream_set_emit.go):
// finished or complete, or, for a match_func stream, a position past
// 2^32 − 1. The adapter then reads nothing, so the stream's write keeps
// every byte, and calls the module's push for its own answer.
func (c *streamComp) oneShotRefuses(w *wbuf, n uint32) {
	flags, pos := uint32(ssFlags), uint32(0)
	hasPos := false
	switch {
	case c.e.size.Prefix:
		flags, pos, hasPos = spFlags, spPos, true
	case c.e.field == "match_func":
		flags, pos, hasPos = smFlags, smPos, true
	}
	w.get(0)
	w.b = ld32(w.b, srA+flags)
	if c.e.size.Prefix {
		w.i32(smComplete | smFinished)
		w.op(0x71)
	}
	w.i32(0)
	w.op(0x47) // ne
	if hasPos {
		w.get(0)
		w.op(0x35, 0x02) // i64.load32_u
		w.b = utils.AppendULEB128(w.b, srA+pos)
		w.get(n)
		w.op(0xAD, 0x7C) // i64.extend_i32_u; i64.add
		w.b = i64c(w.b, 0xFFFFFFFF)
		w.op(0x56) // gt_u
		w.op(0x72) // or
	}
}

// findRefusal leaves in local r the answer the module's find push will give
// a push of take (local) bytes without taking one, 0 when it takes them: its
// own push with nothing dropped and nothing written (every test but the
// position's; it changes nothing), then the position test (stream_find_emit.go
// and stream_set_find.go: the end, plus take, past 2^32 − 1, 2^32 − 2 on a
// groups stream).
func (c *streamComp) findRefusal(w *wbuf, take, r uint32) {
	c.a(w)
	w.i32(0)
	w.i32(0)
	w.call(c.e.fnPush())
	w.tee(r)
	w.op(0x45) // eqz
	w.ifThen()
	end, limit := int64(sfbEnd), int64(0xFFFFFFFF)
	if c.e.field == "find" {
		end = sshEnd
	} else if c.e.size.Groups > 0 {
		limit = streamGroupsMaxPos
	}
	w.get(0)
	w.op(0x35, 0x02) // i64.load32_u
	w.b = utils.AppendULEB128(w.b, uint32(srA+end))
	w.get(take)
	w.op(0xAD, 0x7C) // i64.extend_i32_u; i64.add
	w.b = i64c(w.b, limit)
	w.op(0x56) // gt_u
	w.ifThen()
	w.i32(abi.StreamPositionOverflow)
	w.set(r)
	w.end()
	w.end()
}

// voidResult: a call answering 0 or a module code, lifted to
// result<_, error-code> (2 bytes: @0 the discriminant, @1 the error).
// nParams: finish has (rep), rebase (rep, origin).
func (c *streamComp) voidResult(nParams uint32, call func(w *wbuf)) []byte {
	w := newWbuf(nParams)
	var lArea, lR, lT uint32
	w.i32s(&lArea, &lR, &lT)
	c.area(w, 1, 2, lArea)
	c.deadCheck(w, lArea, 1, lT)
	call(w)
	w.tee(lR)
	w.op(0x45)
	w.ifThen()
	okDisc(w, lArea)
	w.get(lArea)
	w.op(0x0F)
	w.end()
	c.errCode(w, lR)
	errOut(w, lArea, 1, lT)
	return w.endBody()
}

// split leaves a one-shot push/finish result's status (high half) in local
// st and its count (low half) in local n; the i64 is on the stack.
func split(w *wbuf, st, n, tmp64 uint32) {
	w.tee(tmp64)
	w.op(0xA7) // i32.wrap_i64
	w.set(n)
	w.get(tmp64)
	w.b = i64c(w.b, 32)
	w.op(0x87) // i64.shr_s
	w.op(0xA7)
	w.set(st)
}

// idsList leaves in local list a list of the n ids whose bits the `_all`
// answer area B holds, ascending (ctz per word); lw, lId i32 and lv i64
// scratch. n = 0 reads no bit: a push or finish on a stream already complete
// answers 0 and leaves B as the push that completed it wrote it.
func (c *streamComp) idsList(w *wbuf, n, list, lw, lId, lv uint32) {
	words := int32(c.e.size.OutBytes / 8) //nolint:gosec // a stream's fixed memory is far under 2 GiB
	w.b = emitBitmapIDs(w.b, int(c.realloc), n, list, lId, lw, lv, words,
		func(b []byte) []byte { return lget(b, 0) }, c.e.bOff())
}

// oneShotPush: (rep, ptr, len) → retptr, the core push over the lowered
// block. match_func and match_any: result<bool, error-code> (@0, @1: complete
// or the error); scan_any: result<scan-push, error-code> (@4 the option's
// discriminant, @8 the id, @12 complete); scan_all and match_all:
// result<ids-push, error-code> (@4 the list, @8 its length, @12 complete).
// A match_prefix match_func: result<prefix-push, error-code> (@4 the
// variant's discriminant — need-input 0, matched 1, complete 2 — @8 the keep
// count or the end).
//
// Under wasi 0.3.0 it is (rep, len): the chunk is read from the input stream
// into a block of len bytes on the per-call chain, which the post-return
// frees as it frees the lowered block (D11).
func (c *streamComp) oneShotPush() []byte {
	e := c.e
	nParams, pPtr, pLen := uint32(3), uint32(1), uint32(2)
	if e.in != nil {
		nParams = 2
	}
	w := newWbuf(nParams)
	var lArea, lSt, lN, lT, lList, lw, lId uint32
	w.i32s(&lArea, &lSt, &lN, &lT, &lList, &lw, &lId)
	l64, lv := w.i64L(), w.i64L()
	var lClosed uint32
	if e.in != nil {
		var lBuf, lGot uint32
		w.i32s(&lBuf, &lGot, &lClosed)
		pPtr, pLen = lBuf, lGot
		w.get(1)
		w.set(lGot)
		w.i32(0)
		w.set(lBuf)
		// A push the module will refuse reads nothing: the stream's write
		// keeps every byte, and the module's push (len, no bytes) answers.
		c.oneShotRefuses(w, lGot)
		w.op(0x45) // eqz
		w.ifThen()
		{
			// Bytes to read, the writer gone: input-closed, nothing read.
			w.get(lGot)
			w.i32(0)
			w.op(0x47) // ne
			c.closedNow(w)
			w.op(0x71)
			w.tee(lClosed)
			w.op(0x45)
			w.ifThen()
			w.get(lGot)
			w.ifThen()
			w.b = lset(callReallocDyn(w.b, int(c.realloc), 1, byte(lGot)), lBuf) //nolint:gosec // < 128
			w.end()
			c.readInput(w, lBuf, lGot)
			// Nothing read where bytes were asked for, the writer gone.
			w.get(lGot)
			w.op(0x45)
			w.get(1)
			w.i32(0)
			w.op(0x47)
			w.op(0x71)
			c.closedNow(w)
			w.op(0x71)
			w.set(lClosed)
			w.end()
		}
		w.end()
	}
	small := (e.size.Answer == StreamAnswerPattern && !e.size.Prefix) || e.field == "match_any"
	off := uint32(4)
	if small {
		c.area(w, 1, 2, lArea)
		off = 1
	} else {
		c.area(w, 4, 16, lArea)
	}
	if e.in != nil {
		w.get(lClosed)
		w.ifThen()
		w.i32(int32(e.in.closed)) //nolint:gosec // an enum case
		errOut(w, lArea, off, lT)
		w.end()
	}
	c.a(w)
	w.get(pPtr)
	w.get(pLen)
	w.get(0)
	w.i32(e.bOff())
	w.op(0x6A)
	w.call(e.fnPush())
	split(w, lSt, lN, l64)
	w.get(lSt)
	w.i32(0)
	w.op(0x47) // ne: a boolean, or `and` tests st's low bit and lets an even code pass
	w.get(lSt)
	w.i32(abi.StreamComplete)
	w.op(0x47)
	w.op(0x71) // st ≠ 0 and st ≠ COMPLETE: an error
	w.ifThen()
	c.errCode(w, lSt)
	errOut(w, lArea, off, lT)
	w.end()
	okDisc(w, lArea)
	completeAt := uint32(12)
	if small {
		completeAt = 1
	}
	switch {
	case e.size.Prefix:
		// COMPLETE with an answer: matched; without: complete; else need-input.
		w.get(lArea)
		w.i32(1)
		w.i32(2)
		w.get(lN)
		w.op(0x1B) // select: n ≠ 0 ? 1 : 2
		w.i32(0)
		w.get(lSt)
		w.i32(abi.StreamComplete)
		w.op(0x46)
		w.op(0x1B) // select: COMPLETE ? that : 0
		w.op(0x3A, 0x00, 0x04)
		w.get(lArea)
		w.get(0)
		w.b = ld32(w.b, uint32(e.bOff()))
		w.b = st32(w.b, 8)
		w.get(lArea)
		return w.endBody()
	case small:
	case e.size.Answer == StreamAnswerID: // scan_any
		w.get(lArea)
		w.get(lN)
		w.i32(0)
		w.op(0x47)
		w.op(0x3A, 0x00, 0x04)
		w.get(lArea)
		w.get(0)
		w.b = ld32(w.b, uint32(e.bOff()))
		w.b = st32(w.b, 8)
	default: // the `_all` form
		c.idsList(w, lN, lList, lw, lId, lv)
		w.get(lArea)
		w.get(lList)
		w.b = st32(w.b, 4)
		w.get(lArea)
		w.get(lN)
		w.b = st32(w.b, 8)
	}
	w.get(lArea)
	w.get(lSt)
	w.i32(abi.StreamComplete)
	w.op(0x46)
	w.op(0x3A, 0x00)
	w.b = utils.AppendULEB128(w.b, completeAt)
	w.get(lArea)
	return w.endBody()
}

// oneShotFinish: (rep) → retptr. match_func, scan_any, match_any:
// result<option<u32>, error-code> (@4 the option's discriminant, @8 the
// answer); scan_all and match_all: result<list<u32>, error-code> (@4 the
// list, @8 its length).
func (c *streamComp) oneShotFinish() []byte {
	e := c.e
	w := newWbuf(1)
	var lArea, lSt, lN, lT, lList, lw, lId uint32
	w.i32s(&lArea, &lSt, &lN, &lT, &lList, &lw, &lId)
	l64, lv := w.i64L(), w.i64L()
	c.area(w, 4, 12, lArea)
	c.a(w)
	w.get(0)
	w.i32(e.bOff())
	w.op(0x6A)
	w.call(e.fnFinish())
	split(w, lSt, lN, l64)
	w.get(lSt)
	w.ifThen()
	c.errCode(w, lSt)
	errOut(w, lArea, 4, lT)
	w.end()
	okDisc(w, lArea)
	if e.size.Answer == StreamAnswerIDs {
		c.idsList(w, lN, lList, lw, lId, lv)
		w.get(lArea)
		w.get(lList)
		w.b = st32(w.b, 4)
		w.get(lArea)
		w.get(lN)
		w.b = st32(w.b, 8)
	} else {
		w.get(lArea)
		w.get(lN)
		w.i32(0)
		w.op(0x47)
		w.op(0x3A, 0x00, 0x04)
		w.get(lArea)
		w.get(0)
		w.b = ld32(w.b, uint32(e.bOff()))
		w.b = st32(w.b, 8)
	}
	w.get(lArea)
	return w.endBody()
}

// findPush: (rep, ptr, len) → retptr, result<push-result, error-code>:
// @0 the discriminant, @4 push-result's (taken 0, complete 1), @8 the count.
//
// Under wasi 0.3.0 it is (rep, len), and the chunk is READ from the input
// stream where the lowered block is copied: into I, after what stays.
func (c *streamComp) findPush() []byte {
	const pRep = 0
	nParams, pPtr, pLen := uint32(3), uint32(1), uint32(2)
	if c.e.in != nil {
		nParams, pLen = 2, 1
	}
	w := newWbuf(nParams)
	var lArea, lD, lKeep, lTake, lNeed, lNew, lDrop, lR, lCap, lChain, lT uint32
	w.i32s(&lArea, &lD, &lKeep, &lTake, &lNeed, &lNew, &lDrop, &lR, &lCap, &lChain, &lT)
	lSz64, lNeed64 := w.i64L(), w.i64L()
	c.area(w, 4, 12, lArea)
	okDisc(w, lArea)
	c.deadCheck(w, lArea, 4, lT)
	// D, the bytes kept, what fits.
	c.a(w)
	w.call(c.e.coreFn(1))
	w.set(lD)
	w.get(pRep)
	w.b = ld32(w.b, srILen)
	w.get(lD)
	w.op(0x6B)
	w.set(lKeep)
	w.get(pLen)
	w.set(lTake)
	if c.e.size.MaxInputBuffer.IsSet() {
		limit := int32(min(c.e.size.MaxInputBuffer.Bytes(), 0x7FFFFFFF)) //nolint:gosec // capped
		// take = keep ≥ limit ? 0 : min(len, limit − keep)
		w.i32(0)
		w.i32(limit)
		w.get(lKeep)
		w.op(0x6B)
		w.tee(lT)
		w.get(pLen)
		w.get(lT)
		w.get(pLen)
		w.op(0x49) // lt_u
		w.op(0x1B) // min
		w.get(lKeep)
		w.i32(limit)
		w.op(0x4F) // ge_u
		w.op(0x1B) // select: keep ≥ limit ? 0 : min
		w.set(lTake)
	}
	var lAsk uint32
	if c.e.in != nil {
		// At most abi.StreamPieceBytes in one read: more traps the host.
		w.get(lTake)
		w.i32(abi.StreamPieceBytes)
		w.get(lTake)
		w.i32(abi.StreamPieceBytes)
		w.op(0x49) // lt_u
		w.op(0x1B) // min
		w.tee(lTake)
		lAsk = w.i32L()
		w.set(lAsk)
		// Every refusal before anything is read or moved: the stream's
		// write then keeps every byte.
		c.findRefusal(w, lTake, lR)
		w.get(lR)
		w.ifThen()
		c.findAnswerRefusal(w, lR, lArea, lT)
		w.end()
		w.get(lTake)
		w.i32(0)
		w.op(0x47) // ne
		c.closedNow(w)
		w.op(0x71) // and: bytes to read, and the writer gone
		w.ifThen()
		w.i32(int32(c.e.in.closed)) //nolint:gosec // an enum case
		errOut(w, lArea, 4, lT)
		w.end()
	}
	w.get(lKeep)
	w.get(lTake)
	w.op(0x6A)
	w.tee(lNeed)
	w.get(pRep)
	w.b = ld32(w.b, srICap)
	w.op(0x4B) // gt_u: I must grow
	w.ifThen()
	{
		// max(need, 2 × cap), within the limit.
		w.get(pRep)
		w.b = ld32(w.b, srICap)
		w.i32(1)
		w.op(0x74)
		w.tee(lCap)
		w.get(lNeed)
		w.get(lCap)
		w.get(lNeed)
		w.op(0x4B) // gt_u
		w.op(0x1B)
		w.set(lCap)
		if c.e.size.MaxInputBuffer.IsSet() {
			limit := int32(min(c.e.size.MaxInputBuffer.Bytes(), 0x7FFFFFFF)) //nolint:gosec // capped
			w.get(lCap)
			w.i32(limit)
			w.get(lCap)
			w.i32(limit)
			w.op(0x49)
			w.op(0x1B)
			w.set(lCap)
		}
		c.alloc(w, lCap, lNew, lChain, lSz64, lNeed64, func() {
			w.i32(errCodeOutOfMemory)
			errOut(w, lArea, 4, lT)
		})
		// The bytes kept, to the new I's start.
		w.get(lNew)
		w.get(pRep)
		w.b = ld32(w.b, srI)
		w.get(lD)
		w.op(0x6A)
		w.get(lKeep)
		w.op(0xFC, 0x0A, 0x00, 0x00) // memory.copy
		c.freeAt(w, srI, lT)
		w.get(pRep)
		w.get(lNew)
		w.b = st32(w.b, srI)
		w.get(pRep)
		w.get(lCap)
		w.b = st32(w.b, srICap)
		w.get(lD)
		w.set(lDrop)
	}
	w.els()
	{
		w.get(pRep)
		w.b = ld32(w.b, srILen)
		w.get(lTake)
		w.op(0x6A)
		w.get(pRep)
		w.b = ld32(w.b, srICap)
		w.op(0x4B) // gt_u: it does not fit at the end
		w.ifThen()
		w.get(pRep)
		w.b = ld32(w.b, srI)
		w.get(pRep)
		w.b = ld32(w.b, srI)
		w.get(lD)
		w.op(0x6A)
		w.get(lKeep)
		w.op(0xFC, 0x0A, 0x00, 0x00) // memory.copy: the kept bytes to I's start
		w.get(lD)
		w.set(lDrop)
		w.end()
	}
	w.end()
	// The chunk after what stays: I + ilen − dropped.
	w.get(pRep)
	w.b = ld32(w.b, srI)
	w.get(pRep)
	w.b = ld32(w.b, srILen)
	w.op(0x6A)
	w.get(lDrop)
	w.op(0x6B)
	if c.e.in != nil {
		w.set(lNew)
		c.readInput(w, lNew, lTake)
	} else {
		w.get(pPtr)
		w.get(lTake)
		w.op(0xFC, 0x0A, 0x00, 0x00)
	}
	c.a(w)
	w.get(lDrop)
	w.get(lTake)
	w.call(c.e.fnPush())
	w.set(lR)
	// The dropped bytes are recorded whatever the answer.
	w.get(pRep)
	w.get(pRep)
	w.b = ld32(w.b, srILen)
	w.get(lDrop)
	w.op(0x6B)
	w.b = st32(w.b, srILen)
	w.get(lR)
	w.op(0x45)
	w.ifThen()
	w.get(pRep)
	w.get(pRep)
	w.b = ld32(w.b, srILen)
	w.get(lTake)
	w.op(0x6A)
	w.b = st32(w.b, srILen)
	if c.e.in != nil {
		// Nothing read where bytes were asked for, the writer gone.
		w.get(lTake)
		w.op(0x45)
		w.get(lAsk)
		w.i32(0)
		w.op(0x47)
		w.op(0x71)
		c.closedNow(w)
		w.op(0x71)
		w.ifThen()
		w.i32(int32(c.e.in.closed)) //nolint:gosec // an enum case
		errOut(w, lArea, 4, lT)
		w.end()
	}
	w.get(lArea)
	w.i32(0)
	w.op(0x3A, 0x00, 0x04) // store8 @4: taken
	w.get(lArea)
	w.get(lTake)
	w.b = st32(w.b, 8)
	w.get(lArea)
	w.op(0x0F)
	w.end()
	c.findAnswerRefusal(w, lR, lArea, lT)
	return w.endBody()
}

// findAnswerRefusal answers a find push the module did not take (local r,
// non-zero): complete, or the error. It returns.
func (c *streamComp) findAnswerRefusal(w *wbuf, r, area, tmp uint32) {
	w.get(r)
	w.i32(abi.StreamComplete)
	w.op(0x46)
	w.ifThen()
	w.get(area)
	w.i32(1)
	w.op(0x3A, 0x00, 0x04) // store8 @4: complete
	w.get(area)
	w.op(0x0F)
	w.end()
	c.errCode(w, r)
	errOut(w, area, 4, tmp)
}

// next: (rep) → retptr, result<step, error-code>: @0 the discriminant, @4
// the step's (results 0, need-input 1, done 2), @8 the list's address or the
// keep count, @12 the list's length. The result area is the representation's
// own and the list is B itself (the same layout), valid until the next call
// on the resource: next allocates nothing unless the notes grow.
func (c *streamComp) next() []byte {
	const pRep = 0
	e := c.e
	w := newWbuf(1)
	var lArea, lR, lT, lNew, lChain, lSz uint32
	w.i32s(&lArea, &lR, &lT, &lNew, &lChain, &lSz)
	lSz64, lNeed64 := w.i64L(), w.i64L()
	w.get(pRep)
	w.i32(e.nextAreaOff())
	w.op(0x6A)
	w.set(lArea)
	okDisc(w, lArea)
	c.deadCheck(w, lArea, 4, lT)
	release := func() {
		c.freeAt(w, srN, lT)
		w.get(pRep)
		w.i32(0)
		w.b = st32(w.b, srNCap)
		c.freeAt(w, srI, lT)
		w.get(pRep)
		w.i32(0)
		w.b = st32(w.b, srICap)
	}
	b := func() {
		w.get(pRep)
		w.i32(e.bOff())
		w.op(0x6A)
	}
	l := w.loop()
	c.a(w)
	w.get(pRep)
	w.b = ld32(w.b, srI)
	w.get(pRep)
	w.b = ld32(w.b, srN)
	w.get(pRep)
	w.b = ld32(w.b, srNCap)
	b()
	if e.size.Batch {
		w.get(pRep)
		w.b = ld32(w.b, e.batchOff())
	} else {
		w.i32(1)
	}
	w.call(e.coreFn(3))
	w.tee(lR)
	w.i32(abi.StreamNextWantNotes)
	w.op(0x46)
	w.ifThen()
	{
		// N at the size asked, the old records first (the module clears the rest).
		b()
		w.b = ld32(w.b, 0)
		w.set(lSz)
		c.alloc(w, lSz, lNew, lChain, lSz64, lNeed64, func() {
			w.get(pRep)
			w.i32(errCodeOutOfMemory + 1)
			w.b = st32(w.b, srDead)
			release()
			w.i32(errCodeOutOfMemory)
			errOut(w, lArea, 4, lT)
		})
		w.get(lNew)
		w.get(pRep)
		w.b = ld32(w.b, srN)
		w.get(pRep)
		w.b = ld32(w.b, srNCap)
		w.op(0xFC, 0x0A, 0x00, 0x00)
		c.freeAt(w, srN, lT)
		w.get(pRep)
		w.get(lNew)
		w.b = st32(w.b, srN)
		w.get(pRep)
		w.get(lSz)
		w.b = st32(w.b, srNCap)
		w.br(l)
	}
	w.end()
	w.end() // loop
	w.get(lR)
	w.i32(abi.StreamNextDone)
	w.op(0x46)
	w.ifThen()
	release()
	w.get(lArea)
	w.i32(2)
	w.op(0x3A, 0x00, 0x04)
	w.get(lArea)
	w.op(0x0F)
	w.end()
	w.get(lR)
	w.op(0x45)
	w.ifThen()
	w.get(lArea)
	w.i32(1)
	w.op(0x3A, 0x00, 0x04)
	w.get(lArea)
	b()
	w.b = ld32(w.b, 0)
	w.b = st32(w.b, 8)
	w.get(lArea)
	w.op(0x0F)
	w.end()
	w.get(lR)
	w.i32(0)
	w.op(0x48) // lt_s: an error, fatal
	w.ifThen()
	c.errCode(w, lR)
	w.set(lSz)
	w.get(pRep)
	w.get(lSz)
	w.i32(1)
	w.op(0x6A)
	w.b = st32(w.b, srDead)
	release()
	w.get(lSz)
	errOut(w, lArea, 4, lT)
	w.end()
	// Results: a find stream's list is B's entries where they are (the same
	// layout); a groups stream's groups, match after match, are lowered there.
	w.get(lArea)
	w.i32(0)
	w.op(0x3A, 0x00, 0x04)
	w.get(lArea)
	if e.size.Groups > 0 {
		c.lowerGroups(w, lR)
	}
	b()
	w.b = st32(w.b, 8)
	w.get(lArea)
	w.get(lR)
	w.b = st32(w.b, 12)
	w.get(lArea)
	return w.endBody()
}

// lowerGroups lowers the lr results in B where they are, and makes lr the
// number of their groups: each group an option, none where its start is
// abi.StreamGroupNone. A lowered group is longer than the module's, so the
// last goes first.
func (c *streamComp) lowerGroups(w *wbuf, lr uint32) {
	const pRep = 0
	var lG, lSrc, lDst, lV, lE uint32
	w.i32s(&lG, &lSrc, &lDst, &lV, &lE)
	w.get(lr)
	w.i32(int32(c.e.size.Groups)) //nolint:gosec // a small count
	w.op(0x6C)
	w.tee(lr)
	w.set(lG)
	at := func(dst uint32, bytes int32) {
		w.get(pRep)
		w.i32(c.e.bOff())
		w.op(0x6A)
		w.get(lG)
		w.i32(bytes)
		w.op(0x6C, 0x6A)
		w.set(dst)
	}
	l := w.loop() // at least one result, so at least one group
	w.inc(lG, -1)
	at(lSrc, 8)
	at(lDst, streamGroupBytes)
	w.get(lSrc)
	w.b = ld32(w.b, 0)
	w.set(lV)
	w.get(lSrc)
	w.b = ld32(w.b, 4)
	w.set(lE)
	w.get(lDst)
	w.get(lV)
	w.i32(-1)
	w.op(opNE)             // the group took part
	w.op(0x3A, 0x00, 0x00) // i32.store8
	w.get(lDst)
	w.get(lV)
	w.b = st32(w.b, 4)
	w.get(lDst)
	w.get(lE)
	w.b = st32(w.b, 8)
	w.get(lG)
	w.brIf(l)
	w.end()
}
