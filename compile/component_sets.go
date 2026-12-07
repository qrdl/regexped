package compile

import (
	"math"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// Canonical-ABI adapters for SET capabilities under `wasm_format: component`.
//
// The raw set ABI is the one documented in docs/wasm.md, and none of it crosses
// the component boundary:
//
//	match_any / scan_any   a pattern id or -1          → option<u32>
//	match_all / scan_all   an i64 bitmask, or a count
//	                       plus a CALLER-OWNED bitmap  → list<u32> of ids
//	find                   one position per call, with
//	                       a caller-owned gate array   → a resource that owns the drive
//
// Two of those hand the caller a pointer into its own memory, which a component
// consumer cannot provide — the same reason the single-pattern adapters' result areas are allocated
// here. So the adapters allocate both, and the `_all` pair converts.
//
// The id list is measured, not assumed: it beat handing the bitmap over in all
// twelve shapes tried. The scan is what costs, and a bitmap does not
// avoid it — it moves it to the consumer and adds the transfer on top. Which is
// also why every scan below uses ctz plus `v &= v-1` and visits only SET bits: a
// bit-by-bit scan measured up to eleven times the whole call.

// Result-area sizes. All three set result types are 12 bytes, 4-aligned:
// a one-byte discriminant padded to 4, then either an option's own
// discriminant and value, or a list's (ptr, len).
const (
	areaSetAny = 12 // result<option<u32>, error-code>
	areaSetAll = 12 // result<list<u32>, error-code> and result<list<set-match>, ...>
)

// Scanner representation, the state one `find` drive needs. Allocated by the
// constructor, freed by the destructor.
//
// The input is COPIED here rather than borrowed from the argument the canonical
// ABI lowered. The lowered block belongs to the call, and the call's post-return
// frees it; a resource outlives its constructor's call, so borrowing it would
// leave the scanner reading freed memory from its second `next` onwards.
const (
	repInput = 0  // the input block: the lowered one taken over, or its copy
	repLen   = 4  // its length
	repPos   = 8  // the next position to search from
	repGate  = 12 // the gate array, id_space u32s
	// repDone is a STATE, not a flag: 0 live, 1 finished, 2 backtracking
	// overflow, 3 malformed cache, 4 out of order. A scanner that reported an error and was
	// then called again answered "ok, no more matches" — the silent
	// degradation the sentinels exist to prevent, reachable by any raw WIT
	// consumer (the Rust and C stubs latch a `done` of their own and never see
	// it).
	repDone = 16
	// The overlapping answer cache the constructor reserves, held so the dtor
	// can free it. It is NOT enough to keep only the descriptor's copy: the
	// descriptor is caller-facing state and the dtor must not have to parse it.
	// Both are 0 for a set with no sweep, and for one whose region would be
	// over budget.
	repCache    = 20
	repCacheLen = 24
	// repCacheFull is the whole region's size. The constructor reserves the
	// header alone, its lazy word set, and `next` reserves this much when the
	// module asks for it (abi.OverlapCacheWanted).
	repCacheFull = 28
	// repCacheOnly is the cache's own part of that region, below repCacheFull
	// when a program sweep's part follows it: `next` reserves this much when
	// the whole region cannot be served (max_memory), keeping the cache — the
	// module then finds no room for the sweep and runs without it. Every stub
	// retries the same way.
	repCacheOnly = 32

	// The SCRATCH DESCRIPTOR the `find` export takes in place of a bare gate
	// pointer (internal/abi), carried INLINE here rather than allocated
	// separately: the representation never moves — it is ours, and the handle
	// holds it — so the gate pointer it contains cannot go stale, and the
	// constructor can fill it once.
	repScratch = 40
	repBytes   = repScratch + abi.FindScratchBytes
	// A set whose split members keep search blocks carries the descriptor's
	// fifth field — the blocks, allocated by the constructor — and is that
	// much longer. The members' notes are found through their blocks.
	repBlocks      = repScratch + abi.FindScratchBlocksOff
	repBytesBlocks = repScratch + abi.FindScratchBlocksBytes
)

// buildSetAnyAdapterBody emits the adapter for `match_any` or `scan_any`:
//
//	(ptr, len[, start]) → retptr
//
// Inner: the same parameters → i32, a pattern id, -1 for no match, or -2 when a
// Backtracking search's memory could not grow. nParams is 2 for match_any and 3 for
// scan_any, whose `start` is a real parameter of the raw export.
//
// The shape is the single-pattern match adapter's, and the two are NOT shared
// because the sentinel MEANINGS differ: there the payload is an end position,
// here it is a pattern id, and 0 is a legitimate id where it would be a
// degenerate end. Keeping them apart means neither grows a flag.
func buildSetAnyAdapterBody(reallocIdx, innerIdx, nParams int) []byte {
	alloc := newLocalAlloc(uint32(nParams)) //nolint:gosec // 2 or 3
	lR := alloc.I32()
	lRet := alloc.I32()

	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaSetAny)
	b = append(b, 0x21, lRet)

	for i := 0; i < nParams; i++ {
		b = append(b, 0x20, byte(i))
	}
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	// -2 before -1: an UNKNOWN answer is not "no match", and folding them
	// together would report a definite negative the engine never established.
	b = append(b, 0x20, lR, 0x41, 0x7E, 0x46) // r == -2
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0) // ok

	b = append(b, 0x20, lR, 0x41, 0x7F, 0x46) // r == -1
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 4, 0) // none
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 4, 1) // some(id)
	b = append(b, 0x20, lRet, 0x20, lR)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// buildSetAllNarrowAdapterBody emits the adapter for the NARROW `_all` form —
// at most 64 patterns, where the answer IS the returned i64 bitmask:
//
//	(ptr, len[, start]) → retptr        inner: same params → i64
//
// The narrow form has NO error path. It is emitted only for a set with no
// Backtracking member — one selects the wide form — so every i64 its export
// returns is an answer: 0 means none, and -2 is ids 1..63 without id 0, not the
// Backtracking sentinel it shares a bit pattern with.
// The list is sized by popcount and filled by ctz, so the loop runs once per HIT
// rather than once per id.
func buildSetAllNarrowAdapterBody(reallocIdx, innerIdx, nParams int) []byte {
	alloc := newLocalAlloc(uint32(nParams)) //nolint:gosec // 2 or 3
	lM := alloc.I64()                       // the bitmask, consumed as it is scanned
	lRet := alloc.I32()
	lOut := alloc.I32() // the id array
	lN := alloc.I32()   // how many ids
	lI := alloc.I32()   // write cursor

	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaSetAll)
	b = append(b, 0x21, lRet)

	for i := 0; i < nParams; i++ {
		b = append(b, 0x20, byte(i))
	}
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lM)

	b = storeDisc(b, lRet, 0, 0) // ok, always

	// n = popcount(m)
	b = append(b, 0x20, lM)
	b = append(b, 0x7B) // i64.popcnt
	b = append(b, 0xA7) // i32.wrap_i64
	b = append(b, 0x21, lN)

	// out = realloc(4, n*4). A zero-length list still gets a pointer: the
	// allocator's minimum block is a block, and a null data pointer for an
	// empty list is not worth a special case.
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x04)
	b = append(b, 0x20, lN)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74) // i32.shl — n*4
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(reallocIdx))
	b = append(b, 0x21, lOut)

	b = appendIDScanFromMask(b, lM, lOut, lI)

	b = append(b, 0x20, lRet, 0x20, lOut)
	b = storeI32(b, 4)
	b = append(b, 0x20, lRet, 0x20, lN)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// appendIDScanFromMask writes the set bit indices of the i64 in lMask to
// lOut as i32s, ascending, using lI as the write cursor. It CONSUMES lMask.
//
//	while m != 0 { out[i++] = ctz(m); m &= m - 1 }
func appendIDScanFromMask(b []byte, lMask, lOut, lI byte) []byte {
	b = append(b, 0x41, 0x00, 0x21, lI) // i = 0
	b = append(b, 0x02, 0x40)           // block
	b = append(b, 0x03, 0x40)           // loop
	b = append(b, 0x20, lMask)
	b = append(b, 0x50)       // i64.eqz
	b = append(b, 0x0D, 0x01) // br_if 1 — no bits left
	// out[i] = ctz(m)
	b = append(b, 0x20, lOut)
	b = append(b, 0x20, lI)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74) // i32.shl
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x20, lMask)
	b = append(b, 0x7A) // i64.ctz
	b = append(b, 0xA7) // i32.wrap_i64
	b = storeI32(b, 0)
	// m &= m - 1 — clears the lowest set bit, so the loop runs once per HIT
	b = append(b, 0x20, lMask)
	b = append(b, 0x20, lMask)
	b = append(b, 0x42, 0x01) // i64.const 1
	b = append(b, 0x7D)       // i64.sub
	b = append(b, 0x83)       // i64.and
	b = append(b, 0x21, lMask)
	b = append(b, 0x20, lI)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x21, lI)
	b = append(b, 0x0C, 0x00) // br 0
	b = append(b, 0x0B)       // end loop
	b = append(b, 0x0B)       // end block
	return b
}

// buildSetAllWideAdapterBody emits the adapter for the WIDE `_all` form — more
// than 64 patterns, where the body ORs hit bits into a caller-owned bitmap and
// returns a count:
//
//	(ptr, len[, start]) → retptr
//	inner: (same params, bitmap_ptr) → i32 count
//
// The bitmap is ours to allocate AND TO ZERO: the body only ORs bits in, and the
// allocator hands back reused memory, so a stale bitmap would report ids from an
// earlier call. idSpace is one past the largest id the set can report — NOT the
// pattern count, which differs whenever the set selects a named subset.
func buildSetAllWideAdapterBody(reallocIdx, innerIdx, nParams, idSpace int) []byte {
	words := (idSpace + 31) / 32
	bmBytes := words * 4

	alloc := newLocalAlloc(uint32(nParams)) //nolint:gosec // 2 or 3
	lRet := alloc.I32()
	lBM := alloc.I32()
	lN := alloc.I32()
	lOut := alloc.I32()
	lI := alloc.I32() // write cursor into out
	lW := alloc.I32() // word index
	lV := alloc.I32() // the word being scanned

	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaSetAll)
	b = append(b, 0x21, lRet)

	b = callRealloc(b, reallocIdx, 4, int32(bmBytes))
	b = append(b, 0x21, lBM)
	// memory.fill(bm, 0, bmBytes) — memory 0, which a component always owns.
	b = append(b, 0x20, lBM)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(bmBytes))
	b = append(b, 0xFC, 0x0B, 0x00)

	for i := 0; i < nParams; i++ {
		b = append(b, 0x20, byte(i))
	}
	b = append(b, 0x20, lBM)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lN)

	// A negative count is the Backtracking sentinel; a zero count is "none".
	b = append(b, 0x20, lN)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x48) // i32.lt_s
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0) // ok

	// out = realloc(4, n*4)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x04)
	b = append(b, 0x20, lN)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(reallocIdx))
	b = append(b, 0x21, lOut)

	// Walk the bitmap word by word, ctz within each word.
	b = append(b, 0x41, 0x00, 0x21, lI)
	b = append(b, 0x41, 0x00, 0x21, lW)
	b = append(b, 0x02, 0x40) // block: words
	b = append(b, 0x03, 0x40) // loop: words
	b = append(b, 0x20, lW)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(words))
	b = append(b, 0x4F)       // i32.ge_u
	b = append(b, 0x0D, 0x01) // br_if 1 — done
	// v = bm[w]
	b = append(b, 0x20, lBM)
	b = append(b, 0x20, lW)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74)
	b = append(b, 0x6A)
	b = loadI32(b, 0)
	b = append(b, 0x21, lV)
	b = append(b, 0x02, 0x40) // block: bits
	b = append(b, 0x03, 0x40) // loop: bits
	b = append(b, 0x20, lV)
	b = append(b, 0x45)       // i32.eqz
	b = append(b, 0x0D, 0x01) // br_if 1 — word exhausted
	// out[i] = w*32 + ctz(v)
	b = append(b, 0x20, lOut)
	b = append(b, 0x20, lI)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74)
	b = append(b, 0x6A)
	b = append(b, 0x20, lW)
	b = append(b, 0x41, 0x05)
	b = append(b, 0x74) // w << 5
	b = append(b, 0x20, lV)
	b = append(b, 0x68) // i32.ctz
	b = append(b, 0x6A) // i32.add
	b = storeI32(b, 0)
	// v &= v - 1 ; i++
	b = append(b, 0x20, lV)
	b = append(b, 0x20, lV)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6B) // i32.sub
	b = append(b, 0x71) // i32.and
	b = append(b, 0x21, lV)
	b = append(b, 0x20, lI)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6A)
	b = append(b, 0x21, lI)
	b = append(b, 0x0C, 0x00) // br 0 — next bit
	b = append(b, 0x0B)       // end loop: bits
	b = append(b, 0x0B)       // end block: bits
	b = append(b, 0x20, lW)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6A)
	b = append(b, 0x21, lW)
	b = append(b, 0x0C, 0x00) // br 0 — next word
	b = append(b, 0x0B)       // end loop: words
	b = append(b, 0x0B)       // end block: words

	b = append(b, 0x20, lRet, 0x20, lOut)
	b = storeI32(b, 4)
	b = append(b, 0x20, lRet, 0x20, lN)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// buildSetScannerCtorBody emits `[constructor]<res>`:
//
//	(ptr, len, start) → handle
//
// FIVE things here are not obvious and each of them was a defect first:
//
//   - It must return a HANDLE, obtained from the imported `[resource-new]`
//     builtin. Returning the representation instead type-checks, builds, and
//     traps at the first use with "unknown handle index <pointer>".
//   - The input block is TAKEN OVER, not borrowed. The block the canonical ABI
//     lowered is linked on the constructor's call chain, and a later call's
//     post-return would free it under a scanner still reading it — so the
//     constructor unlinks it and the destructor frees it. When that block is not
//     the newest on the chain the constructor copies the input instead.
//   - The call chain is RESTORED to what it was on entry, which detaches the
//     scanner's own blocks from it. Everything this function allocates outlives
//     the call and is freed by the destructor instead. Without that, the next
//     post-return frees a live scanner's state.
//   - The cache fields are seeded to zero UNCONDITIONALLY, before anything
//     else. The allocator hands back reused memory, so a set with no sweep — or
//     one whose region was over budget — otherwise carried the last scanner's
//     cache pointer into its descriptor and read out of bounds on the first
//     `next`.
//   - `len` is extended UNSIGNED into the region arithmetic. It is a u32 byte
//     count; sign-extending it made every input above 2 GiB compute a negative
//     span.
//
// setScannerCtor is what the constructor needs to know: three function/global
// indices and the set's shape. A struct rather than six positional arguments,
// two of which are int and two int32 and all six of which are numbers — the
// call site read as a row of magic values and gave no protection against
// transposing cells and patterns, which would size every region wrong.
type setScannerCtor struct {
	reallocIdx     int
	resNewIdx      int
	callListGlobal uint32
	idSpace        int
	// cells is the sweep column's width and pats the BUCKET's pattern count,
	// zero when the set gets no sweep.
	cells int32
	pats  int32
	// blocks is how many split member search blocks the scanner owns.
	blocks int
	// sweepCells / sweepRow: the program sweep's geometry, 0 for none; its
	// part of the region follows the cache's.
	sweepCells, sweepRow int32
}

func buildSetScannerCtorBody(c setScannerCtor) []byte {
	reallocIdx, resNewIdx := c.reallocIdx, c.resNewIdx
	callListGlobal, idSpace := c.callListGlobal, c.idSpace
	cells, pats := c.cells, c.pats
	const (
		pPtr   = 0x00
		pLen   = 0x01
		pStart = 0x02
	)
	alloc := newLocalAlloc(3)
	var (
		lRep   = alloc.I32()
		lGate  = alloc.I32()
		lCopy  = alloc.I32()
		lChain = alloc.I32()
		lCache = alloc.I32()
		// i64 working values for the cache sizing.
		lM     = alloc.I64()
		lK     = alloc.I64()
		lBytes = alloc.I64()
	)
	var lSweepB byte // the program sweep's bytes, only when it has one
	if c.sweepCells > 0 {
		lSweepB = alloc.I64()
	}
	var b []byte
	b = alloc.EmitDecls(b)

	// TAKE OVER THE LOWERED INPUT. The canonical ABI lowers `input` through this
	// component's own cabi_realloc immediately before the call, so on this
	// signature the newest block on the per-call chain IS the input. Unlink it
	// and keep it as the scanner's input, instead of copying it and leaving the
	// lowered block for some later call's post-return to free — which held every
	// lowered input at once for a host that built many scanners before driving
	// any. Anything else (a zero-length list the host did not allocate, a
	// signature whose input is not the newest allocation) falls back to the copy
	// below, with the lowered block left on the chain as before.
	//
	// lChain ends up as the chain the blocks allocated below detach back to:
	// the chain as found, or its next link once the input is unlinked.
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x22, lChain)                 // local.tee: the chain as found
	b = append(b, 0x20, pPtr, 0x46)             // head == input
	b = append(b, 0x20, pPtr, 0x41, 0x00, 0x47) // input != 0
	b = append(b, 0x71)                         // i32.and
	b = append(b, 0x04, 0x40)                   // if
	b = appendLoadMinus(b, pPtr, 4)             // the input block's chain link
	b = append(b, 0x22, lChain)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x20, pPtr, 0x21, lCopy) // the input is the scanner's own block
	b = append(b, 0x0B)

	if c.blocks > 0 {
		b = callRealloc(b, reallocIdx, 4, repBytesBlocks)
	} else {
		b = callRealloc(b, reallocIdx, 4, repBytes)
	}
	b = append(b, 0x21, lRep)

	b = callRealloc(b, reallocIdx, 4, int32(idSpace*4))
	b = append(b, 0x21, lGate)
	// All zeros means a clean scan: the only operation a caller ever performs
	// on the gate array, and the allocator hands back reused memory.
	b = append(b, 0x20, lGate)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(idSpace*4))
	b = append(b, 0xFC, 0x0B, 0x00) // memory.fill

	// The FALLBACK: copy = realloc(1, len) ; copy <- input — only when the input
	// was not taken over above (locals start at zero).
	b = append(b, 0x20, lCopy, 0x45) // i32.eqz
	b = append(b, 0x04, 0x40)        // if
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x20, pLen)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(reallocIdx))
	b = append(b, 0x21, lCopy)
	// memory.copy(copy, ptr, len). A zero length is legitimate — `a*`, `(?:)`
	// and `\A\z` all match the empty input — and memory.copy of 0 bytes is
	// defined, so it needs no guard.
	b = append(b, 0x20, lCopy)
	b = append(b, 0x20, pPtr)
	b = append(b, 0x20, pLen)
	b = append(b, 0xFC, 0x0A, 0x00, 0x00)
	b = append(b, 0x0B)

	b = append(b, 0x20, lRep, 0x20, lCopy)
	b = storeI32(b, repInput)
	b = append(b, 0x20, lRep, 0x20, pLen)
	b = storeI32(b, repLen)
	b = append(b, 0x20, lRep, 0x20, pStart)
	b = storeI32(b, repPos)
	b = append(b, 0x20, lRep, 0x20, lGate)
	b = storeI32(b, repGate)
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = storeI32(b, repDone)

	// THE ANSWER CACHE, reserved here and freed by the dtor.
	//
	// A component consumer has no pointer to hand in and nothing to free, so
	// this is the only place it can come from — which is why it was deferred
	// when the region was 117 MB and reserving it invisibly was unreasonable.
	// Checkpointed it is a small fraction of that, and without it an
	// overlapping component set is the only output kind left quadratic.
	//
	// The arithmetic is the one every stub spells in its own language, and it
	// MUST agree with config.SetOverlapCheckpoint*: the sweep validates the
	// stride it is handed. i64 throughout, because m*row passes 2^32 on a large
	// input, and f64 for the square root.
	//
	// A region OVER BUDGET leaves a declined cache and a walking drive — the
	// same answer, slower. An allocation the allocator cannot satisfy does NOT:
	// cabi_realloc traps on a failed memory.grow, as every canonical-ABI
	// allocation in this module does, and there is no non-trapping path to fall
	// back to.
	//
	// The budget is checked against the block the allocator will actually
	// CARVE, not the bytes requested: it is power-of-two size-classed, so a
	// request of n takes 2^ceil(log2(n+8)) — a 40 MiB region carves 64 MiB, and
	// one eight bytes under the budget would carve twice it. memory.grow is
	// one-way, so that is a reservation the process keeps. It applies to each
	// PART: with a program sweep's part the region may reach twice the budget,
	// and carve up to four times it.
	// Seeded UNCONDITIONALLY and before anything else touches them: the
	// allocation below is conditional twice over (a set with no sweep, or a
	// region over budget), and every path has to leave these defined. The
	// representation came from the allocator, which hands back REUSED memory,
	// so leaving them is a descriptor pointing at whatever the last scanner
	// had — which faulted on the first `next`, an out-of-bounds read through a
	// cache pointer nothing had written.
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = storeI32(b, repCache)
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = storeI32(b, repCacheLen)
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = storeI32(b, repCacheFull)
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = storeI32(b, repCacheOnly)

	if cells > 0 || c.sweepCells > 0 {
		if c.sweepCells > 0 {
			// The program sweep's part first, so lK ends as the cache's stride.
			b = emitCkptSizing(b, uint32(pLen), uint32(lM), uint32(lK), uint32(lSweepB), int(c.sweepCells), int64(c.sweepRow))
		}
		if cells > 0 {
			// The row's width from the one definition every stub sizes by: the
			// mask grows past four bytes above 32 patterns.
			row := int64(config.SetOverlapBlockRowBytes(int(pats)))
			b = emitCkptSizing(b, uint32(pLen), uint32(lM), uint32(lK), uint32(lBytes), int(cells), row)
		} else {
			// No cache, only the sweep's part: the cache's is the bare header.
			b = append(b, 0x42)
			b = utils.AppendSLEB128_64(b, int64(ckptHdrBytes))
			b = append(b, 0x21, lBytes, 0x42, 0x01, 0x21, lK)
		}

		// The CACHE's part + 8 for the allocator's header: alone, its carved
		// block is then at most the budget rather than up to twice it.
		b = append(b, 0x20, lBytes, 0x42, 0x08, 0x7C, 0x42)
		b = utils.AppendSLEB128_64(b, overlapCacheMaxBytes)
		b = append(b, 0x58)       // i64.le_u -> within budget
		b = append(b, 0x04, 0x40) // if
		b = append(b, 0x20, lRep, 0x20, lBytes, 0xA7)
		b = storeI32(b, repCacheOnly)
		if c.sweepCells > 0 {
			// The region: the cache's part 8-aligned, then the sweep's when it
			// is within the budget too — each part on its own, the rule every
			// stub and the module's default state apply, so the region may be
			// up to twice the budget. Dropping the sweep's part where only the
			// SUM was over left a split member's drive without its program
			// sweep, quadratic, on inputs every other output kind serves
			// linearly (5.6 MB - 16.8 MB for `a[a-z]*?z` beside `foo\w+`).
			b = append(b, 0x20, lSweepB, 0x42)
			b = utils.AppendSLEB128_64(b, overlapCacheMaxBytes)
			b = append(b, 0x58, 0x04, 0x40) // within: if
			b = append(b, 0x20, lBytes, 0x42, 0x07, 0x7C, 0x42, 0x78, 0x83)
			b = append(b, 0x20, lSweepB, 0x7C, 0x21, lBytes)
			b = append(b, 0x0B)
		}
		// The HEADER alone, its lazy word set: `next` reserves the region —
		// checking first that the allocator can serve it, so a refused grow
		// (max_memory) declines the cache rather than trapping — when the
		// module asks for it, and most drives never do.
		b = append(b, 0x20, lRep, 0x20, lBytes, 0xA7)
		b = storeI32(b, repCacheFull)
		b = callRealloc(b, reallocIdx, 4, int32(ckptHdrBytes))
		b = append(b, 0x21, lCache)
		b = append(b, 0x20, lRep, 0x20, lCache)
		b = storeI32(b, repCache)
		b = append(b, 0x20, lRep, 0x41)
		b = utils.AppendSLEB128(b, int32(ckptHdrBytes))
		b = storeI32(b, repCacheLen)
		// Zero the header and stamp the stride. The allocator hands back reused
		// memory, so a drive inheriting a stale `ready` would serve another
		// scan's blocks.
		b = append(b, 0x20, lCache, 0x41, 0x00, 0x41)
		b = utils.AppendSLEB128(b, int32(ckptHdrBytes))
		b = append(b, 0xFC, 0x0B, 0x00) // memory.fill
		b = append(b, 0x20, lCache, 0x20, lK, 0xA7)
		b = storeI32(b, ckptHdrStride)
		b = append(b, 0x20, lCache, 0x41)
		b = utils.AppendSLEB128(b, int32(abi.OverlapCacheLazy))
		b = storeI32(b, ckptHdrLazy)
		b = append(b, 0x0B)
	}

	// The descriptor, filled once: magic, the gate array, and the cache above
	// — and the split members' search blocks, zeroed, when the set has them.
	magic := int32(abi.FindScratchMagic)
	if c.blocks > 0 {
		magic = abi.FindScratchMagicBlocks
		n := int32(c.blocks * abi.SearchBlockBytes) //nolint:gosec // a small size
		b = callRealloc(b, reallocIdx, abi.SearchBlockAlign, n)
		b = append(b, 0x22, lCopy) // the input block is stored; lCopy is free
		b = append(b, 0x41, 0x00, 0x41)
		b = utils.AppendSLEB128(b, n)
		b = append(b, 0xFC, 0x0B, 0x00) // memory.fill
		b = append(b, 0x20, lRep, 0x20, lCopy)
		b = storeI32(b, repBlocks)
		b = append(b, 0x20, lRep, 0x41)
		b = utils.AppendSLEB128(b, int32(c.blocks)) //nolint:gosec // a small count
		b = storeI32(b, repScratch+abi.FindScratchBlocksCountOff)
	}
	b = append(b, 0x20, lRep, 0x41)
	b = utils.AppendSLEB128(b, magic)
	b = storeI32(b, repScratch+abi.FindScratchMagicOff)
	b = append(b, 0x20, lRep, 0x20, lGate)
	b = storeI32(b, repScratch+abi.FindScratchGateOff)
	b = append(b, 0x20, lRep, 0x20, lRep)
	b = loadI32(b, repCache)
	b = storeI32(b, repScratch+abi.FindScratchCacheOff)
	b = append(b, 0x20, lRep, 0x20, lRep)
	b = loadI32(b, repCacheLen)
	b = storeI32(b, repScratch+abi.FindScratchCacheLenOff)

	// Detach: the chain goes back to what it held on entry, so the blocks above
	// belong to the handle and not to this call.
	b = append(b, 0x20, lChain)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)

	b = append(b, 0x20, lRep)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(resNewIdx))
	b = append(b, 0x0B)
	return b
}

// buildSetScannerNextBodyBlocks emits `[method]<res>.next`:
//
//	(rep) → retptr, carrying result<list<set-match>, error-code>
//
// One position per call, the same contract the raw export has and the module
// stubs present. The buffer is PATTERN_COUNT tuples, which is the exact worst
// case for a single start — one match per pattern — so the raw ABI's
// transactional overflow rule cannot fire and there is no retry path to get
// wrong.
//
// The advance is the module stubs' rule: every tuple in one call shares a start,
// so the next search begins one past it.
//
// For a set that takes search blocks (blocks non-nil), it gives an armed block
// its notes and a tripped Backtracking block its memo after a call that matched
// — allocated from cabi_realloc and detached from the call, as the pattern
// resources do (emitResourceNotes, emitResourceBTMemo).
// emitSetReleaseFinished frees what a FINISHED set scanner will never read
// again — the input, the gate array, the answer cache, and the notes and memos
// its search blocks were given — and zeroes each pointer, so the destructor
// frees only what is left. The search-block array itself stays until the
// destructor. Emitted where `next` records the end of the drive or an error;
// see emitPatReleaseFinished for why.
func emitSetReleaseFinished(b []byte, pRep byte, freeIdx int, blocks []SearchSize, lTmp byte) []byte {
	release := func(b []byte, base func([]byte) []byte, at int) []byte {
		b = base(b)
		b = loadI32(b, at)
		b = append(b, 0x22, lTmp, 0x04, 0x40) // if it is still held
		b = append(b, 0x20, lTmp, 0x10)
		b = utils.AppendULEB128(b, uint32(freeIdx))
		b = base(b)
		b = append(b, 0x41, 0x00)
		b = storeI32(b, at)
		return append(b, 0x0B)
	}
	rep := func(b []byte) []byte { return append(b, 0x20, pRep) }
	for _, off := range []int{repInput, repGate, repCache} {
		b = release(b, rep, off)
	}
	blockArray := func(b []byte) []byte {
		b = append(b, 0x20, pRep)
		return loadI32(b, repBlocks)
	}
	for k, sz := range blocks {
		if sz.NotesBytes > 0 {
			b = release(b, blockArray, k*abi.SearchBlockBytes+abi.SearchNotesOff)
		}
		if sz.BTMemoBytes > 0 {
			b = release(b, blockArray, k*abi.SearchBlockBytes+abi.SearchBTMemoOff)
		}
	}
	return b
}

func buildSetScannerNextBodyBlocks(reallocIdx, freeIdx, findIdx, patternCount int, blocks []SearchSize, lazyCache bool, callListGlobal, heapGlobal uint32, classHeadsBase int32) []byte {
	const pRep = 0x00
	alloc := newLocalAlloc(1)
	lRet, lOut, lN := alloc.I32(), alloc.I32(), alloc.I32()
	lTmp := alloc.I32()
	var lBlk, lSz, lP, lChain, lSz64, lNeed byte
	if len(blocks) > 0 || lazyCache {
		lBlk, lSz, lP, lChain = alloc.I32(), alloc.I32(), alloc.I32(), alloc.I32()
		lSz64, lNeed = alloc.I64(), alloc.I64()
	}
	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaSetAll)
	b = append(b, 0x21, lRet)
	b = storeDisc(b, lRet, 0, 0) // ok unless proven otherwise

	// Already finished: an empty list, and no call into the body. A finished
	// scanner that kept calling would keep answering 0 — correct but wasteful.
	//
	// A scanner that reported an ERROR re-reports THAT error instead, for as
	// long as it is called: the state says which (2 backtracking overflow, 3
	// malformed cache, 4 out of order), and the error-code discriminants are 0,
	// 1 and 2, so the byte to write back is state - 2.
	b = append(b, 0x20, pRep)
	b = loadI32(b, repDone)
	b = append(b, 0x22, lN)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, lN, 0x41, 0x02, 0x4E) // state >= 2 -> an error to repeat
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lN, 0x41, 0x02, 0x6B)
	b = append(b, 0x3A, 0x00, 0x04)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = storeI32(b, 4)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = callRealloc(b, reallocIdx, 4, int32(patternCount*abi.SetMatchTupleBytes))
	b = append(b, 0x21, lOut)

	if lazyCache {
		b = append(b, 0x03, 0x40) // loop: called again once the region is settled
	}
	// find(input, len, pos, gate, out, PATTERN_COUNT)
	b = append(b, 0x20, pRep)
	b = loadI32(b, repInput)
	b = append(b, 0x20, pRep)
	b = loadI32(b, repLen)
	b = append(b, 0x20, pRep)
	b = loadI32(b, repPos)
	// The descriptor's ADDRESS, not the gate pointer: the export dereferences.
	b = append(b, 0x20, pRep)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, repScratch)
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x20, lOut)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(patternCount))
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(findIdx))
	b = append(b, 0x21, lN)
	if lazyCache {
		b = emitSetScannerGrantCache(b, pRep, lN, reallocIdx, freeIdx, callListGlobal, heapGlobal, classHeadsBase,
			lSz, lP, lChain, lSz64, lNeed)
		b = append(b, 0x0B) // end loop
	}

	// Negative is a SENTINEL, not a count: what remains is UNKNOWN, so the scan
	// ends AND reports an error.
	//
	// THREE of them now, and they must not be conflated. -2 is the Backtracking
	// engine out of frames; -4 is an answer cache whose header contradicts
	// itself; -6 is a position below the floor of the engaged cache. A consumer cannot provoke the second — the constructor builds the
	// header — so reaching it means the engine did, and reporting it as a
	// Backtracking overflow would point at the wrong thing entirely.
	b = append(b, 0x20, lN)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x48) // i32.lt_s
	b = append(b, 0x04, 0x40)
	// The error-code discriminant: 0 out-of-memory, 1 malformed-cache,
	// 2 out-of-order. Computed once and used twice — written into the result
	// area now, and stored as repDone state 2, 3 or 4 so a later call can
	// re-report it.
	b = append(b, 0x20, lN, 0x41)
	b = utils.AppendSLEB128(b, int32(abi.OverlapCacheMalformed))
	b = append(b, 0x46) // n == -4 -> 1
	b = append(b, 0x20, lN, 0x41)
	b = utils.AppendSLEB128(b, int32(abi.OverlapCacheOutOfOrder))
	b = append(b, 0x46)             // n == -6 -> 1
	b = append(b, 0x41, 0x01, 0x74) // << 1 -> 2
	b = append(b, 0x6A)             // i32.add: 0, 1 or 2
	b = append(b, 0x21, lN)
	b = append(b, 0x20, pRep, 0x20, lN, 0x41, 0x02, 0x6A)
	b = storeI32(b, repDone)
	b = emitSetReleaseFinished(b, pRep, freeIdx, blocks, lTmp)
	b = storeDisc(b, lRet, 0, 1)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lN)
	b = append(b, 0x3A, 0x00, 0x04)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	// Zero means the drive is finished.
	b = append(b, 0x20, lN)
	b = append(b, 0x45) // i32.eqz
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, pRep, 0x41, 0x01)
	b = storeI32(b, repDone)
	b = emitSetReleaseFinished(b, pRep, freeIdx, blocks, lTmp)
	b = append(b, 0x20, lRet, 0x20, lOut)
	b = storeI32(b, 4)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	// pos = out[0].start + 1
	b = append(b, 0x20, pRep)
	b = append(b, 0x20, lOut)
	b = loadI32(b, 4)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6A)
	b = storeI32(b, repPos)
	// give allocates (len + 1) × nb zeroed bytes for block k's field at
	// ptrOff (size at capOff) when cond — which reads the block from lBlk —
	// holds and the field is still empty.
	give := func(b []byte, k int, cond func([]byte) []byte, ptrOff, capOff, nb int) []byte {
		b = append(b, 0x20, pRep)
		b = loadI32(b, repBlocks)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(k*abi.SearchBlockBytes)) //nolint:gosec // a small offset
		b = append(b, 0x6A, 0x21, lBlk)
		b = cond(b)
		b = append(b, 0x04, 0x40) // if it needs one
		b = append(b, 0x20, lBlk)
		b = loadI32(b, ptrOff)
		b = append(b, 0x45, 0x04, 0x40) // if none yet
		b = emitGiveSearchMemory(b, func(b []byte) []byte {
			b = append(b, 0x20, pRep)
			return loadI32(b, repLen)
		}, int32(nb), ptrOff, capOff, reallocIdx, heapGlobal, classHeadsBase, callListGlobal, //nolint:gosec // a small size
			lBlk, lSz, lP, lChain, lSz64, lNeed)
		return append(b, 0x0B, 0x0B)
	}
	for k, sz := range blocks {
		if sz.NotesBytes > 0 {
			b = give(b, k, func(b []byte) []byte {
				b = append(b, 0x20, lBlk)
				return loadI32(b, abi.SearchArmedOff)
			}, abi.SearchNotesOff, abi.SearchNotesCapOff, sz.NotesBytes)
		}
		if sz.BTMemoBytes > 0 {
			b = give(b, k, func(b []byte) []byte {
				b = append(b, 0x20, lBlk)
				b = loadI32(b, abi.SearchBTStateOff)
				return append(b, 0x41, abi.SearchBTTripped, 0x46)
			}, abi.SearchBTMemoOff, abi.SearchBTMemoCapOff, sz.BTMemoBytes)
		}
	}

	b = append(b, 0x20, lRet, 0x20, lOut)
	b = storeI32(b, 4)
	b = append(b, 0x20, lRet, 0x20, lN)
	b = storeI32(b, 8)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// emitSetScannerGrantCache answers abi.OverlapCacheWanted in `next`, inside
// the loop around the find call: the module would start using the answer
// cache now and delivered nothing. The region the constructor sized is
// reserved — when the allocator can serve it, else the cache's own part alone
// (repCacheOnly) when a program sweep's part made the whole too large — and
// detached from the call, the header is copied over with its lazy word
// cleared, the header block is freed, and the descriptor points at the region;
// when neither can be served, the lazy word is cleared in place and the module
// walks. Either way the loop calls again, and the module never asks twice.
func emitSetScannerGrantCache(b []byte, pRep, lN byte, reallocIdx, freeIdx int, callListGlobal, heapGlobal uint32,
	classHeadsBase int32, lSz, lP, lChain, lSz64, lNeed byte) []byte {
	b = append(b, 0x20, lN, 0x41)
	b = utils.AppendSLEB128(b, int32(abi.OverlapCacheWanted))
	b = append(b, 0x46, 0x04, 0x40) // i32.eq; if
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCacheFull)
	b = append(b, 0x22, lSz, 0xAD, 0x21, lSz64) // tee; i64.extend_i32_u
	b = emitTryReserve(b, heapGlobal, classHeadsBase, lSz64, lNeed)
	b = append(b, 0x45, 0x04, 0x40) // i32.eqz; if the whole cannot be served
	// The cache's part alone, when it is smaller: a program sweep's part
	// follows it.
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCacheOnly)
	b = append(b, 0x22, lP, 0x20, lSz, 0x49, 0x04, 0x40) // tee; i32.lt_u; if
	b = append(b, 0x20, lP, 0x22, lSz, 0xAD, 0x21, lSz64)
	b = emitTryReserve(b, heapGlobal, classHeadsBase, lSz64, lNeed)
	b = append(b, 0x45, 0x04, 0x40, 0x41, 0x00, 0x21, lSz, 0x0B) // eqz; if: none
	b = append(b, 0x05, 0x41, 0x00, 0x21, lSz, 0x0B)             // else: none
	b = append(b, 0x0B)
	b = append(b, 0x20, lSz, 0x04, 0x40) // if a region can be served
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x21, lChain)
	b = callReallocDyn(b, reallocIdx, 4, lSz)
	b = append(b, 0x21, lP)
	b = append(b, 0x20, lChain, 0x24) // detach: the scanner owns it
	b = utils.AppendULEB128(b, callListGlobal)
	// memory.copy(region, header, 48), then the copy's lazy word cleared.
	b = append(b, 0x20, lP, 0x20, pRep)
	b = loadI32(b, repCache)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(ckptHdrBytes))
	b = append(b, 0xFC, 0x0A, 0x00, 0x00)
	b = append(b, 0x20, lP, 0x41, 0x00)
	b = storeI32(b, ckptHdrLazy)
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCache)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(freeIdx))
	for _, off := range []int{repCache, repScratch + abi.FindScratchCacheOff} {
		b = append(b, 0x20, pRep, 0x20, lP)
		b = storeI32(b, off)
	}
	for _, off := range []int{repCacheLen, repScratch + abi.FindScratchCacheLenOff} {
		b = append(b, 0x20, pRep, 0x20, lSz)
		b = storeI32(b, off)
	}
	b = append(b, 0x05) // else: none — the lazy word cleared in place
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCache)
	b = append(b, 0x41, 0x00)
	b = storeI32(b, ckptHdrLazy)
	b = append(b, 0x0B)
	b = append(b, 0x0C, 0x01) // br to the loop
	return append(b, 0x0B)
}

// buildSetScannerDtorBodyBlocks emits `[dtor]<res>`: (rep) → ().
//
// It frees exactly what the constructor detached from the call chain and a
// finished `next` has not already released (emitSetReleaseFinished zeroes what
// it frees) — the input copy, the gate array, the answer cache and the
// representation itself. Everything a `next` call allocated was freed by that
// call's post-return.
//
// An absent dtor is not a compile error: dropping the handle traps instead.
// It also frees a scanner's search blocks (blocks non-nil) and whatever notes
// and memos they were given.
func buildSetScannerDtorBodyBlocks(freeIdx int, blocks []SearchSize) []byte {
	const pRep = 0x00
	var b []byte
	b = newLocalAlloc(1).EmitDecls(b) // no locals
	free := func(b []byte, at int) []byte {
		b = append(b, 0x20, pRep)
		b = loadI32(b, repBlocks)
		b = loadI32(b, at)
		b = append(b, 0x04, 0x40) // if the block was given one
		b = append(b, 0x20, pRep)
		b = loadI32(b, repBlocks)
		b = loadI32(b, at)
		b = append(b, 0x10)
		b = utils.AppendULEB128(b, uint32(freeIdx))
		return append(b, 0x0B)
	}
	for k, sz := range blocks {
		if sz.NotesBytes > 0 {
			b = free(b, k*abi.SearchBlockBytes+abi.SearchNotesOff)
		}
		if sz.BTMemoBytes > 0 {
			b = free(b, k*abi.SearchBlockBytes+abi.SearchBTMemoOff)
		}
	}
	if len(blocks) > 0 {
		b = append(b, 0x20, pRep)
		b = loadI32(b, repBlocks)
		b = append(b, 0x10)
		b = utils.AppendULEB128(b, uint32(freeIdx))
	}

	// The input block, the gate array and the answer cache can each be null: a
	// finished scanner released all three (emitSetReleaseFinished), and the cache
	// is null from the start for a set with no sweep or a region over budget. So
	// every one of them needs a guard.
	//
	// cm_free reads the block's class out of the word BELOW the pointer, so
	// handing it null reads address -8 and traps. It faulted on the first drive
	// of every non-overlapping component set.
	for _, off := range []int{repInput, repGate} {
		b = append(b, 0x20, pRep)
		b = loadI32(b, off)
		b = append(b, 0x04, 0x40)
		b = append(b, 0x20, pRep)
		b = loadI32(b, off)
		b = append(b, 0x10)
		b = utils.AppendULEB128(b, uint32(freeIdx))
		b = append(b, 0x0B)
	}
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCache)
	b = append(b, 0x04, 0x40) // if the cache pointer is non-null
	b = append(b, 0x20, pRep)
	b = loadI32(b, repCache)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(freeIdx))
	b = append(b, 0x0B)
	b = append(b, 0x20, pRep)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(freeIdx))
	b = append(b, 0x0B)
	return b
}

// --- wiring the set adapters into a component build -------------------------

// ComponentSetNames is the canonical export name of every function ONE set
// contributes, plus what the find resource needs to reach the canon builtins.
//
// It is populated by the component/ package from generate/'s WIT derivation —
// compile/ cannot derive it, because generate/ imports compile/ and not the
// other way round — and it exists so the .wit and the core module cannot
// disagree about a single name.
type ComponentSetNames struct {
	// Caps maps a configured capability name (`match_any: hits` → "hits") to
	// its canonical export name.
	Caps map[string]string

	// Constructor, Next and Dtor are empty unless the set declares `find:`.
	//
	// Dtor is not reachable from the WIT and has no counterpart in the
	// interface: `wasm-tools component new` binds it to the resource's
	// destructor BY NAME, and a component that omits it traps when a handle is
	// dropped rather than failing to build.
	Constructor string
	Next        string
	Dtor        string

	// ResourceImport / ResourceNew name the `[resource-new]` canon builtin the
	// constructor calls. It is a FUNCTION IMPORT, which is why a set-bearing
	// component offsets every function index by the number of imports: a
	// constructor that returned its representation instead would build and then
	// trap with "unknown handle index".
	ResourceImport string
	ResourceNew    string
}

// setAdapterKind selects which body an entry of the adapter list carries.
type setAdapterKind int

const (
	setAdapterAny setAdapterKind = iota
	setAdapterAllNarrow
	setAdapterAllWide
	setAdapterCtor
	setAdapterNext
	setAdapterDtor
)

// setAdapter is one emitted component function for a set capability.
type setAdapter struct {
	kind setAdapterKind
	// innerFunc is the DEFINED function index of the raw set function an any,
	// _all or next adapter wraps.
	innerFunc int
	// resNewImport is the IMPORT index of the `[resource-new]` builtin the
	// constructor calls. One `inner` field used to hold both, meaning a
	// different kind of index per adapter kind, and was documented as unused
	// by the one kind that read it.
	resNewImport int
	export       string // canonical export name
	nParams      int    // raw parameter count, for the `any` and `_all` shapes
	idSpace      int    // one past the largest reportable id, for the bitmap and gates
	count        int    // PATTERN_COUNT, the worst case at one position
	typeIdx      byte   // WASM type index of the ADAPTER's own signature
	// post reports whether this export needs a post-return. Everything that
	// returns a result area does; the constructor, which returns a bare handle,
	// does not — and giving it one would free the scanner's state.
	post bool

	// The overlapping answer cache's GEOMETRY. The region's size depends on the
	// input length, which the constructor only learns at run time, so what is
	// fixed at compile time is the sweep column's width and the bucket's
	// pattern count; the constructor computes the rest. Zero cells means the
	// set gets no sweep and the drive walks.
	cacheCells    int32
	cachePatterns int32
	// sweepCells / sweepRow are the program sweep's geometry, 0 for none
	// (program_sweep.go): its part follows the cache's in the same region.
	sweepCells, sweepRow int32
	// blocks is the search blocks the set's `find` takes (SearchSize.Blocks):
	// the constructor allocates them, `next` gives them notes and memos.
	blocks []SearchSize
}

// componentSetAdapters lists the adapters a set-bearing component needs, in
// emission order. setBase[si] is the first function index of set si, and
// resNewIdx[si] the index of its imported resource.new builtin (-1 when the set
// declares no `find`).
//
// The order here IS the function-index order, so the function, export and code
// sections all walk this one list.
func componentSetAdapters(sets []*compiledSet, setBase, resNewIdx []int,
	names map[string]ComponentSetNames, anyTypeIdx2, anyTypeIdx3, nextTypeIdx, dtorTypeIdx byte,
) []setAdapter {
	var out []setAdapter
	for si, cs := range sets {
		n, ok := names[cs.name]
		if !ok || cs.internal {
			continue
		}
		// The sweep column, if this set has one. It fixes the cache geometry the
		// constructor needs; everything else about the region depends on the
		// input length, which only exists at call time.
		cacheCells, cachePats := int32(0), int32(0)
		cacheSet := cs
		if cs.keptCache != nil {
			cacheSet = cs.keptCache // its kept members' set reads the cache
		}
		if sw := cacheSet.sweepSrc(); sw != nil {
			cachePats = int32(len(sw.ids)) //nolint:gosec // at most maxPatternsPerBucket
			cacheCells = int32(cacheSet.overlapCells())
		}
		sweepCells, sweepRow := int32(0), int32(0)
		if ps := cs.progSweep; ps != nil {
			sweepCells, sweepRow = int32(ps.cells()), int32(ps.rowBytes()) //nolint:gosec // bounded by sweepMaxRoots
		}
		for i, c := range cs.capFns() {
			inner := setBase[si] + i
			// A capability with no canonical name is SKIPPED, as the pattern
			// path skips a pattern with none. An export named "" builds, and
			// fails only inside `wasm-tools component new`.
			capName, named := n.Caps[c.name]
			if !named && (c.kind == capMatchAny || c.kind == capScanAny ||
				c.kind == capMatchAll || c.kind == capScanAll) {
				continue
			}
			switch c.kind {
			case capFind:
				if resNewIdx[si] < 0 {
					// No builtin was imported for this set, so there is nothing
					// for the constructor to call. Emitting the trio anyway
					// would put -1 in a call instruction.
					continue
				}
				out = append(out,
					setAdapter{kind: setAdapterCtor, export: n.Constructor, idSpace: cs.idSpaceSize(),
						resNewImport: resNewIdx[si], typeIdx: anyTypeIdx3,
						cacheCells: cacheCells, cachePatterns: cachePats, sweepCells: sweepCells, sweepRow: sweepRow,
						blocks: cs.searchBlocks()},
					setAdapter{kind: setAdapterNext, export: n.Next, innerFunc: inner,
						count: cs.patternCount, typeIdx: nextTypeIdx, post: true, blocks: cs.searchBlocks(),
						cacheCells: cacheCells, sweepCells: sweepCells},
					setAdapter{kind: setAdapterDtor, export: n.Dtor, typeIdx: dtorTypeIdx, blocks: cs.searchBlocks()},
				)
			case capMatchAny:
				out = append(out, setAdapter{kind: setAdapterAny, innerFunc: inner,
					export: capName, nParams: 2, typeIdx: anyTypeIdx2, post: true})
			case capScanAny:
				out = append(out, setAdapter{kind: setAdapterAny, innerFunc: inner,
					export: capName, nParams: 3, typeIdx: anyTypeIdx3, post: true})
			case capMatchAll, capScanAll:
				nParams := 2
				typeIdx := anyTypeIdx2
				if c.kind == capScanAll {
					nParams, typeIdx = 3, anyTypeIdx3
				}
				kind := setAdapterAllNarrow
				if cs.wideAll() {
					// The wide body takes the bitmap as one more parameter, but
					// the ADAPTER's own signature is unchanged: it allocates
					// that bitmap itself.
					kind = setAdapterAllWide
				}
				out = append(out, setAdapter{kind: kind, innerFunc: inner, export: capName,
					nParams: nParams, idSpace: cs.idSpaceSize(), typeIdx: typeIdx, post: true})
			case capFindBatch:
				// Refused at config load for components: the interface exposes
				// one position per call through the resource, so there is
				// nothing for a batch entry to be reached through.
			}
		}
	}
	return out
}

// buildSetAdapterBody dispatches to the body emitter for one adapter.
func buildSetAdapterBody(a setAdapter, reallocIdx, freeIdx int, callListGlobal, heapGlobal uint32, classHeadsBase int32) []byte {
	switch a.kind {
	case setAdapterAny:
		return buildSetAnyAdapterBody(reallocIdx, a.innerFunc, a.nParams)
	case setAdapterAllNarrow:
		return buildSetAllNarrowAdapterBody(reallocIdx, a.innerFunc, a.nParams)
	case setAdapterAllWide:
		return buildSetAllWideAdapterBody(reallocIdx, a.innerFunc, a.nParams, a.idSpace)
	case setAdapterCtor:
		return buildSetScannerCtorBody(setScannerCtor{
			reallocIdx: reallocIdx, resNewIdx: a.resNewImport, callListGlobal: callListGlobal,
			idSpace: a.idSpace, cells: a.cacheCells, pats: a.cachePatterns, blocks: len(a.blocks),
			sweepCells: a.sweepCells, sweepRow: a.sweepRow,
		})
	case setAdapterNext:
		return buildSetScannerNextBodyBlocks(reallocIdx, freeIdx, a.innerFunc, a.count, a.blocks,
			a.cacheCells > 0 || a.sweepCells > 0, callListGlobal, heapGlobal, classHeadsBase)
	case setAdapterDtor:
		return buildSetScannerDtorBodyBlocks(freeIdx, a.blocks)
	}
	panic("compile: unknown set adapter kind")
}

// overlapCacheMaxBytes is config.SetOverlapCacheMaxBytes as an i64, for the
// constructor's 64-bit region arithmetic. It lives here because the
// constructor is the only emitter that reserves a region rather than
// validating one it was handed.
const overlapCacheMaxBytes = int64(config.SetOverlapCacheMaxBytes)

// appendF64 emits an f64.const with its IEEE-754 bits, little-endian.
func appendF64(b []byte, v float64) []byte {
	bits := math.Float64bits(v)
	for i := 0; i < 8; i++ {
		b = append(b, byte(bits>>uint(i*8)))
	}
	return b
}
