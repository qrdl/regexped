package compile

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/internal/utils"
)

// emitShuftiPrefixCheck emits a SIMD byte-set-membership test (Shufti)
// against the 16-byte chunk currently in `chunkLocal`. Leaves an i32
// bitmask on the stack: bit `k` set ⇔ lane k of the chunk is a byte in
// `firstByteSet`.
//
// Used by `EmitPrefixScan` as the SIMD strategy for
// first-byte sets of 9..64 bytes, replacing the older multi-eq emission
// that did 4×N ops/chunk.
//
// Encoding: see buildShuftiPairs. Bytes are grouped by HIGH NIBBLE and one
// bit is spent per distinct low-nibble row, not per set member, so the
// emission is at most TWO (T_lo, T_hi) pairs — 13 SIMD ops each — for any
// set whatsoever. The older one-bit-per-member scheme needed ceil(N/8)
// pairs: 7 for `[a-zA-Z]`, 12 for `[!-~]`, and every wasted probe or
// skip attempt paid all of them.
//
// For each lane: `T_lo[chunk_lo] & T_hi[chunk_hi]` is non-zero iff the
// chunk byte is a member. Across multiple pairs we OR the per-pair results.
//
// Final reduction:
//
//	merged   = (half_0 | half_1 | … | half_{n-1})
//	non_zero = i8x16.ne(merged, splat(0))      ; lane = 0xFF where set, else 0
//	mask     = i8x16.bitmask(non_zero)          ; i32 bitmask
//
// Tables are inlined as `v128.const` (18 bytes each); Cranelift JIT
// hoists them out of the scan loop, so per-iter work is just the SIMD
// ops, not the constant decode.
//
// Pre-conditions:
//   - `chunkLocal` is a v128 local holding the input bytes for the chunk.
//   - `firstByteSet` has 1..256 distinct bytes. EmitPrefixScan's `useSIMD`
//     gate stops at 64 (128 under LikelyNoMatch) for reasons of its own;
//     the emission itself has no upper bound, since 16 high nibbles cannot
//     produce more than 16 distinct rows and therefore never more than two
//     pairs.
//
// Post-conditions:
//   - i32 bitmask on top of stack.
//   - `chunkLocal` unchanged.
//   - No other locals written.
//
// Shufti first-byte band. Below the first bound the static rarity model
// decides; between the two, only a LikelyNoMatch caller that can also supply
// the dense switch gets it.
const (
	maxShuftiFirstBytes    = 64
	maxShuftiFirstBytesLNM = 128
)

// shuftiPrefixPlan is the SINGLE authority on whether the prefix scan emits a
// Shufti membership check for a first-byte set, and whether that emission
// needs the adaptive dense switch.
//
// It exists because this decision used to be stated in four places — the
// emission site below, plus three independent local-reservation sites
// (`numV128ForScan` and `needsDenseSwitch` in engine_dfa.go, `numV128Locals`
// in engine_backtrack.go). When they disagree the module does not merely
// answer wrongly, it FAILS WASM VALIDATION with "expected i32, found v128",
// because the emitter uses a v128 local the caller never declared. That has
// already happened once: engine_backtrack.go's copy sat at 16 after this band
// was widened to 64, and its comment still records the symptom.
//
// Callers pass canAdapt = "I have reserved the two i32 locals the dense
// switch needs". It is a REQUIREMENT above maxShuftiFirstBytes, not a
// preference: past 64 the static rarity model is not consulted at all — it
// was calibrated inside the narrow band and asking it about a 94-byte set is
// asking a question it was never fitted for — so the wide band is
// force-plus-adapt, exactly as the set frontend's equivalent widening is, and
// the runtime counter is the only thing bounding a wrong assertion. A caller
// that cannot adapt therefore stays at 64 rather than being forced blind.
//
// Only meaningful for n > 16; smaller sets take the multi-eq SIMD strategy,
// which is a different shape and is decided by its own bound.
func shuftiPrefixPlan(firstByteSet []byte, likelyNoMatch, canAdapt bool) (useShufti, wantDenseSwitch bool) {
	n := len(firstByteSet)
	switch {
	case n <= 16:
		return false, false
	case n <= maxShuftiFirstBytes:
		rare := shuftiBeatsScalar(firstByteSet)
		if likelyNoMatch {
			return true, !rare && canAdapt
		}
		return rare, false
	case likelyNoMatch && canAdapt && n <= maxShuftiFirstBytesLNM:
		return true, true
	}
	return false, false
}

func emitShuftiPrefixCheck(b []byte, firstByteSet []byte, chunkLocal byte) []byte {
	return emitShuftiMask(b, firstByteSet, chunkLocal, false)
}

// emitShuftiStopMask is emitShuftiPrefixCheck with the opposite polarity: bit k
// is set when lane k is NOT a member of the set.
//
// The bulk skips want exactly this — they advance to the first byte that leaves
// the self-loop class — and used to get it by taking the member mask and
// following it with `i32.const 0xFFFF; i32.xor`. Comparing the merged lanes
// against zero with i8x16.eq instead of i8x16.ne produces it directly, and
// i8x16.bitmask zero-extends the upper 16 bits, so the xor was never doing
// anything the compare could not. Two instructions per attempt and per
// productive 16-byte lap, in every bulk skip in the compiler.
func emitShuftiStopMask(b []byte, set []byte, chunkLocal byte) []byte {
	return emitShuftiMask(b, set, chunkLocal, true)
}

// contiguousRanges returns set as one or two contiguous byte ranges [lo, hi],
// in ascending order, or ok=false when it is empty or needs three or more.
// emitShuftiMask's range form serves exactly these.
func contiguousRanges(set []byte) (rs [][2]int, ok bool) {
	var in [256]bool
	for _, c := range set {
		in[c] = true
	}
	for c := 0; c < 256; {
		if !in[c] {
			c++
			continue
		}
		lo := c
		for c < 256 && in[c] {
			c++
		}
		rs = append(rs, [2]int{lo, c - 1})
	}
	return rs, len(rs) >= 1 && len(rs) <= 2
}

// emitShuftiMask is the shared body. stop=false leaves a member mask (bit k set
// ⇔ lane k IS in the set); stop=true leaves its complement over the 16 relevant
// lanes. The nibble-table emission is identical either way — only the final
// comparison against zero differs — so the two polarities cannot drift apart in
// the table construction, which is the part that has to be exact.
//
// Every splatted constant is ONE v128.const (not i32.const + i8x16.splat), a
// one-byte set is one i8x16.eq / ne against its byte, and a range from 0
// subtracts nothing: up to −15% fuel where a probe is the hot path, for at
// most a few dozen bytes of code per probe.
func emitShuftiMask(b []byte, firstByteSet []byte, chunkLocal byte, stop bool) []byte {
	if len(firstByteSet) == 0 {
		// No candidates — push a trivial bitmask. With stop polarity every lane
		// is a non-member, so the honest constant is 0xFFFF rather than 0.
		// (Caller's useSIMD gate makes this unreachable in practice.)
		if stop {
			b = append(b, 0x41)
			return utils.AppendSLEB128(b, int32(0xFFFF))
		}
		return append(b, 0x41, 0x00)
	}
	splat := func(v byte) {
		b = append(b, 0xFD, 0x0C) // v128.const
		for range 16 {
			b = append(b, v)
		}
	}
	if len(firstByteSet) == 1 {
		b = append(b, 0x20, chunkLocal)
		splat(firstByteSet[0])
		if stop {
			b = append(b, 0xFD, 0x24) // i8x16.ne: NOT the byte
		} else {
			b = append(b, 0xFD, 0x23) // i8x16.eq: the byte
		}
		return append(b, 0xFD, 0x64) // i8x16.bitmask
	}

	if rs, ok := contiguousRanges(firstByteSet); ok {
		// One or two contiguous ranges: compare instead of nibble tables
		// (see buildShuftiPairs). lane - lo wraps mod 256, so `<= hi - lo`
		// unsigned is exactly membership of [lo, hi].
		for i, r := range rs {
			b = append(b, 0x20, chunkLocal)
			if r[0] != 0 {
				splat(byte(r[0]))
				b = append(b, 0xFD, 0x71) // i8x16.sub
			}
			splat(byte(r[1] - r[0]))
			if stop {
				b = append(b, 0xFD, 0x28) // i8x16.gt_u: NOT in range
			} else {
				b = append(b, 0xFD, 0x2A) // i8x16.le_u: in range
			}
			if i > 0 {
				if stop {
					b = append(b, 0xFD, 0x4E) // and: in neither
				} else {
					b = append(b, 0xFD, 0x50) // or: in either
				}
			}
		}
		return append(b, 0xFD, 0x64) // i8x16.bitmask
	}
	for i, pair := range buildShuftiPairs(firstByteSet) {
		tLo, tHi := pair[0], pair[1]

		// swizzle(T_lo, chunk & 0x0F)
		b = append(b, 0xFD, 0x0C) // v128.const
		b = append(b, tLo[:]...)
		b = append(b, 0x20, chunkLocal)
		splat(0x0F)
		b = append(b, 0xFD, 0x4E) // v128.and  → chunk & 0x0F
		b = append(b, 0xFD, 0x0E) // i8x16.swizzle → T_lo[chunk & 0x0F]

		// swizzle(T_hi, chunk >> 4)
		b = append(b, 0xFD, 0x0C) // v128.const
		b = append(b, tHi[:]...)
		b = append(b, 0x20, chunkLocal)
		b = append(b, 0x41, 0x04)
		b = append(b, 0xFD, 0x6D) // i8x16.shr_u → chunk >> 4
		b = append(b, 0xFD, 0x0E) // i8x16.swizzle → T_hi[chunk >> 4]

		// pair_result = lo_bits & hi_bits
		b = append(b, 0xFD, 0x4E) // v128.and

		if i > 0 {
			// merged = merged | pair_result
			b = append(b, 0xFD, 0x50) // v128.or
		}
	}

	// Reduce to an i32 bitmask: lanes that matched (member polarity) or lanes
	// that did not (stop polarity).
	splat(0)
	if stop {
		b = append(b, 0xFD, 0x23) // i8x16.eq → lane == 0, i.e. NOT a member
	} else {
		b = append(b, 0xFD, 0x24) // i8x16.ne → lane != 0, i.e. a member
	}
	b = append(b, 0xFD, 0x64) // i8x16.bitmask → i32
	return b
}

// buildShuftiPairs returns the (T_lo, T_hi) nibble-table pairs that test
// membership in `set` EXACTLY — no false positives, no false negatives —
// using at most two pairs for any set of bytes whatsoever.
//
// The construction is a rectangle cover of the 16×16 nibble grid. Group the
// set's bytes by high nibble; row h then holds a 16-bit low-nibble mask
// rows[h]. Give every DISTINCT non-empty row mask one bit, eight bits to a
// pair:
//
//	T_hi[h] = bit(group of rows[h])                  — one bit per non-empty row
//	T_lo[l] = OR of bit(g) over groups g whose mask contains l
//
// A byte (h, l) survives `T_lo[l] & T_hi[h]` iff bit(group of rows[h]) is set
// in T_lo[l], i.e. iff l ∈ rows[h], i.e. iff the byte is in the set. There
// are only 16 rows, so there are at most 16 distinct masks and therefore at
// most ceil(16/8) = 2 pairs — regardless of how many bytes the set holds.
//
// The scheme it replaced spent one bit per MEMBER, so it needed ceil(N/8)
// pairs and 13 SIMD ops each: 7 pairs for `[a-zA-Z]`, 8 for `[a-zA-Z0-9_]`,
// 12 for `[!-~]`. Every one of the classes this compiler meets in practice
// is a handful of contiguous ranges, which is a handful of distinct rows, so
// they all collapse to ONE pair here. That cost was paid per chunk by every
// probe and every skip attempt, including the ones that bought nothing,
// which is what made a wrong hint expensive rather than merely useless.
//
// That is the GENERAL form. emitShuftiMask takes a cheaper one first for the
// common special case, a set that is one or two contiguous byte ranges
// (contiguousRanges: `[a-z]`, `[A-Z]`, `[a-zA-Z]`, `[!-~]`): per range
// `lane - lo` against `hi - lo`, unsigned, which is exact because the
// subtraction wraps mod 256 — 8 instructions per range against 16 per pair,
// same answer. Measured where such a mask sits on a hot path: up to −28.6% fuel
// (the union stride over an exit-sparse corpus), −23% on 100 KB Shufti finds,
// nothing up.
//
// Returns nil for an empty set; callers gate on that themselves.
func buildShuftiPairs(set []byte) [][2][16]byte {
	var rows [16]uint16
	for _, c := range set {
		rows[c>>4] |= 1 << (c & 0x0F)
	}
	// group identifies which pair a row mask was assigned to and which bit
	// within it. Rows that share a mask share a bit — that is the whole point
	// of the cover: `[a-z]`'s rows 6 and 7 differ, but `[ -~]`'s rows 2..6 are
	// all "every low nibble" and cost one bit between them.
	type group struct{ pair, bit int }
	groups := make(map[uint16]group, 16)
	var pairs [][2][16]byte
	next := 0
	for h := 0; h < 16; h++ {
		mask := rows[h]
		if mask == 0 {
			continue
		}
		g, seen := groups[mask]
		if !seen {
			g = group{pair: next / 8, bit: next % 8}
			groups[mask] = g
			next++
			for g.pair >= len(pairs) {
				pairs = append(pairs, [2][16]byte{})
			}
			for l := 0; l < 16; l++ {
				if mask&(1<<uint(l)) != 0 {
					pairs[g.pair][0][l] |= 1 << uint(g.bit)
				}
			}
		}
		pairs[g.pair][1][h] |= 1 << uint(g.bit)
	}
	return pairs
}

// prefixScanLocals holds the WASM local variable indices used by emitPrefixScan.
// These indices differ per engine because each engine declares its own local layout.
type prefixScanLocals struct {
	Ptr          byte // i32 param: input buffer base address
	Len          byte // i32 param: input length
	AttemptStart byte // i32 local: current scan position (read/write)
	SimdMask     byte // i32 local: SIMD bitmask accumulator
	Chunk        byte // v128 local: 16-byte chunk at attempt_start
	TLo, THi     byte // v128 locals: T0_lo, T0_hi (1-byte Teddy, pre-loaded)
	Chunk1       byte // v128 local: 16-byte chunk at attempt_start+1 (2-byte Teddy)
	T1Lo, T1Hi   byte // v128 locals: T1_lo, T1_hi (2-byte Teddy, pre-loaded)
	Chunk2       byte // v128 local: 16-byte chunk at attempt_start+2 (3-byte Teddy)
	T2Lo, T2Hi   byte // v128 locals: T2_lo, T2_hi (3-byte Teddy, pre-loaded)
	Chunk3       byte // v128 local: 16-byte chunk at attempt_start+3 (4-byte Teddy)
	T3Lo, T3Hi   byte // v128 locals: T3_lo, T3_hi (4-byte Teddy, pre-loaded)

	// DenseCounter / DenseSkipFlag (an earlier task v1 — adaptive dense-data
	// switch, combined with the v128 dead-local trim): only read/written
	// when emitPrefixScan's `adaptive` gate is active (LikelyNoMatch forcing
	// Shufti past what shuftiBeatsScalar would otherwise pick for a
	// 17..64-byte first-byte set). Callers that never hit that combination
	// may leave these at their zero value.
	//
	// DenseCounter persists across attempts (outer-loop re-entries): it is
	// seeded to denseSwitchThreshold and counts DOWN once per attempt where
	// Shufti found a candidate in the very first chunk it loaded, i.e. gained
	// no 16-byte skip. At zero the scan stops probing SIMD for the rest of
	// this call and falls straight through to the scalar tail.
	//
	// It counts down rather than up so that the per-attempt gate is
	// `local.get n; if` — two instructions — instead of the four a
	// `n < threshold` compare costs. That gate is executed on EVERY attempt
	// for the whole remainder of a call once the switch has tripped, which on
	// a 50 KB no-match prose buffer is ~40,000 attempts: the two instructions
	// saved are the entire +3.0% that `prefer-no-match` cost against neutral
	// on `[a-zA-Z]{20,}`. The seed is emitted with the locals (see
	// buildFindBody's seedFindFrom), because a WASM local starts at zero and
	// zero now means "stop".
	// DenseSkipFlag is transient scratch reset at the top of each attempt's
	// gated SIMD section, set when a "no candidate, advance 16" iteration
	// runs, and read once a candidate is found to decide whether to bump or
	// reset DenseCounter.
	DenseCounter, DenseSkipFlag byte
}

// twinCallImmWidth is the reserved width of the handoff call's function-index
// immediate. Five bytes is the maximum a u32 LEB128 can take, so the patch can
// write any index without moving the bytes after it.
const twinCallImmWidth = 5

// denseSwitchThreshold is the number of consecutive no-skip Shufti attempts
// that trip the adaptive switch to scalar, and therefore the value
// DenseCounter is seeded to and counts down from. Chosen by
// initial measurement; see likelytest's alpha-run/word-run/deadskip-near-miss
// cases for the workloads this tunes against.
const denseSwitchThreshold int32 = 8

// prefixScanParams configures emitPrefixScan.
// emitPrefixChunkLoads loads the 1..4 v128 chunks the FirstByteSet strategy
// probes, at consecutive offsets from a base address the caller pushes.
//
// emitBase must leave ONE i32 on the stack — the byte offset the first chunk
// starts at. It is called once per chunk, so it must be side-effect free.
//
// Factored out so the main scan loop and the overlapping TAIL probe load the
// same chunks the same way: the tail's base is len-(window) rather than
// attempt_start, and a second hand-written copy of four offset loads is exactly
// the drift a shared emitter exists to prevent.
func emitPrefixChunkLoads(b []byte, p prefixScanParams, l prefixScanLocals, emitBase func([]byte) []byte) []byte {
	b = emitBase(b)
	b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
	b = append(b, 0x21, l.Chunk)
	if p.TeddyTwoByte && len(p.FirstByteSet) <= 8 {
		b = emitBase(b)
		b = append(b, 0x41, 0x01)
		b = append(b, 0x6A)
		b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
		b = append(b, 0x21, l.Chunk1)
		if p.TeddyThreeByte {
			b = emitBase(b)
			b = append(b, 0x41, 0x02)
			b = append(b, 0x6A)
			b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
			b = append(b, 0x21, l.Chunk2)
			if p.TeddyFourByte {
				b = emitBase(b)
				b = append(b, 0x41, 0x03)
				b = append(b, 0x6A)
				b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
				b = append(b, 0x21, l.Chunk3)
			}
		}
	}
	return b
}

// emitPrefixCandidateMask reduces the loaded chunks to a 16-bit lane bitmask,
// left on the stack: bit i is set when the byte at base+i can begin a match.
//
// Shared by the main scan loop and the tail probe for the same reason as
// emitPrefixChunkLoads.
func emitPrefixCandidateMask(b []byte, p prefixScanParams, l prefixScanLocals) []byte {
	// Compute candidate mask.
	if len(p.FirstByteSet) <= 8 {
		// 1-byte Teddy: candidates0 = swizzle(T0_lo, chunk&0xF) & swizzle(T0_hi, chunk>>4)
		b = append(b, 0x20, l.TLo) // local.get T0_lo
		b = append(b, 0x20, l.Chunk)
		b = append(b, 0x41, 0x0F)
		b = append(b, 0xFD, 0x0F)  // i8x16.splat(0x0F)
		b = append(b, 0xFD, 0x4E)  // v128.and → lo_nibbles
		b = append(b, 0xFD, 0x0E)  // i8x16.swizzle → lo_result
		b = append(b, 0x20, l.THi) // local.get T0_hi
		b = append(b, 0x20, l.Chunk)
		b = append(b, 0x41, 0x04) // i32.const 4
		b = append(b, 0xFD, 0x6D) // i8x16.shr_u
		b = append(b, 0xFD, 0x0E) // i8x16.swizzle → hi_result
		b = append(b, 0xFD, 0x4E) // v128.and → candidates0

		if p.TeddyTwoByte {
			// 2-byte: AND with candidates1 from chunk1.
			b = append(b, 0x20, l.T1Lo)
			b = append(b, 0x20, l.Chunk1)
			b = append(b, 0x41, 0x0F)
			b = append(b, 0xFD, 0x0F) // i8x16.splat(0x0F)
			b = append(b, 0xFD, 0x4E) // v128.and
			b = append(b, 0xFD, 0x0E) // i8x16.swizzle → lo1
			b = append(b, 0x20, l.T1Hi)
			b = append(b, 0x20, l.Chunk1)
			b = append(b, 0x41, 0x04)
			b = append(b, 0xFD, 0x6D) // i8x16.shr_u
			b = append(b, 0xFD, 0x0E) // i8x16.swizzle → hi1
			b = append(b, 0xFD, 0x4E) // v128.and → candidates1
			b = append(b, 0xFD, 0x4E) // v128.and c0&c1 → combined
			if p.TeddyThreeByte {
				// 3-byte: AND with candidates2 from chunk2.
				b = append(b, 0x20, l.T2Lo)
				b = append(b, 0x20, l.Chunk2)
				b = append(b, 0x41, 0x0F)
				b = append(b, 0xFD, 0x0F) // i8x16.splat(0x0F)
				b = append(b, 0xFD, 0x4E) // v128.and
				b = append(b, 0xFD, 0x0E) // i8x16.swizzle → lo2
				b = append(b, 0x20, l.T2Hi)
				b = append(b, 0x20, l.Chunk2)
				b = append(b, 0x41, 0x04)
				b = append(b, 0xFD, 0x6D) // i8x16.shr_u
				b = append(b, 0xFD, 0x0E) // i8x16.swizzle → hi2
				b = append(b, 0xFD, 0x4E) // v128.and → candidates2
				b = append(b, 0xFD, 0x4E) // v128.and combined&c2
				if p.TeddyFourByte {
					// 4-byte: AND with candidates3 from chunk3.
					b = append(b, 0x20, l.T3Lo)
					b = append(b, 0x20, l.Chunk3)
					b = append(b, 0x41, 0x0F)
					b = append(b, 0xFD, 0x0F) // i8x16.splat(0x0F)
					b = append(b, 0xFD, 0x4E) // v128.and
					b = append(b, 0xFD, 0x0E) // i8x16.swizzle → lo3
					b = append(b, 0x20, l.T3Hi)
					b = append(b, 0x20, l.Chunk3)
					b = append(b, 0x41, 0x04)
					b = append(b, 0xFD, 0x6D) // i8x16.shr_u
					b = append(b, 0xFD, 0x0E) // i8x16.swizzle → hi3
					b = append(b, 0xFD, 0x4E) // v128.and → candidates3
					b = append(b, 0xFD, 0x4E) // v128.and combined&c3
				}
			}
		}

		// bitmask of nonzero lanes.
		b = append(b, 0x41, 0x00)
		b = append(b, 0xFD, 0x0F) // i8x16.splat(0)
		b = append(b, 0xFD, 0x24) // i8x16.ne
		b = append(b, 0xFD, 0x64) // i8x16.bitmask → i32
	} else {
		// Shufti: multi-half nibble lookup for FirstByteSet of 9..64 bytes.
		// Each half of ≤ 8 bytes gets its own (T_lo, T_hi) 16-byte
		// bitmap pair; the SIMD test ORs all halves and reduces to a
		// per-lane non-zero check. See the LikelyMode work
		// for the broader history of Shufti adoption in regexped.
		b = emitShuftiPrefixCheck(b, p.FirstByteSet, l.Chunk)
	}

	return b
}

// prefixScanUsesTeddyTables reports whether the strategy emitPrefixScan selects
// for these params reads the nibble tables. Mirrors its own gate: for a
// first-byte set of 1..8 the Teddy strategy is unconditional (useSIMD is always
// true there — see the strategy table on prefixScanParams), so no part of
// shuftiPrefixPlan's 17..64 decision is duplicated here.
func prefixScanUsesTeddyTables(p prefixScanParams) bool {
	n := len(p.FirstByteSet)
	return n > 0 && n <= 8
}

// emitPrefixScanPreload emits the Teddy nibble-table loads that emitPrefixScan's
// <=8-first-byte strategies read on every 16-byte chunk.
//
// Split out of emitPrefixScan because the loads are loop-invariant while the
// scan is emitted INSIDE the caller's per-attempt retry loop. Left there they
// re-run on every attempt, and on an input too short for one 16-byte chunk they
// run for a SIMD loop that then executes zero iterations — the bounds test that
// abandons SIMD is the first instruction after them.
//
// Measured on `(?:ab|cd)[a-z]{200}` over 5-byte no-match inputs: 354 fuel with
// the loads inside the loop against 288 with them hoisted, 18.6% of the call.
//
// A no-op for params whose strategy does not read the tables, so a caller may
// emit it unconditionally. The locals it writes (TLo..T3Hi) are written NOWHERE
// else in the tree, which is what makes hoisting safe: nothing between the loads
// and their uses can clobber them.
func emitPrefixScanPreload(b []byte, p prefixScanParams) []byte {
	if !prefixScanUsesTeddyTables(p) {
		return b
	}
	l := p.Locals
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, p.TeddyLoOff)
	b = appendTableVLoad(b, p.TableMemIdx) // v128.load T0_lo
	b = append(b, 0x21, l.TLo)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, p.TeddyHiOff)
	b = appendTableVLoad(b, p.TableMemIdx) // v128.load T0_hi
	b = append(b, 0x21, l.THi)
	if p.TeddyTwoByte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, p.TeddyT1LoOff)
		b = appendTableVLoad(b, p.TableMemIdx) // v128.load T1_lo
		b = append(b, 0x21, l.T1Lo)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, p.TeddyT1HiOff)
		b = appendTableVLoad(b, p.TableMemIdx) // v128.load T1_hi
		b = append(b, 0x21, l.T1Hi)
		if p.TeddyThreeByte {
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, p.TeddyT2LoOff)
			b = appendTableVLoad(b, p.TableMemIdx) // v128.load T2_lo
			b = append(b, 0x21, l.T2Lo)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, p.TeddyT2HiOff)
			b = appendTableVLoad(b, p.TableMemIdx) // v128.load T2_hi
			b = append(b, 0x21, l.T2Hi)
			if p.TeddyFourByte {
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, p.TeddyT3LoOff)
				b = appendTableVLoad(b, p.TableMemIdx) // v128.load T3_lo
				b = append(b, 0x21, l.T3Lo)
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, p.TeddyT3HiOff)
				b = appendTableVLoad(b, p.TableMemIdx) // v128.load T3_hi
				b = append(b, 0x21, l.T3Hi)
			}
		}
	}
	return b
}

type prefixScanParams struct {
	// What to scan for. Exactly one scan strategy is chosen at emit time:
	//   len(Prefix) >= 1            → SIMD hybrid prefix scan
	//   len(FirstByteSet) 1..8      → 2-byte Teddy (when TeddyTwoByte) or 1-byte Teddy
	//   len(FirstByteSet) 9..16     → multi-eq SIMD
	//   len(FirstByteSet) == 0 or
	//   len(FirstByteSet) > 16      → scalar firstByteFlags table lookup
	Prefix []byte
	// FoldPrefix / FoldLetter: with no Prefix, a case-insensitive literal
	// every match begins with (computeFoldPrefix) — the scan probes it for
	// candidates and the engine reads it again from attempt_start.
	FoldPrefix []byte
	FoldLetter []bool
	// LineStart: every match begins at a line start (isLineStartFind) and
	// there is no Prefix — the scan moves attempt_start to the next position
	// that is 0 or follows a '\n', 16 bytes at a time, instead of testing the
	// first-byte set at every byte.
	LineStart bool
	// UTF8Text: Prefix is a Unicode-mode pattern's literal text. When it
	// begins with a whole UTF-8 character (a lead byte and a continuation
	// byte), the hybrid scan checks that character's second byte on a
	// first-byte hit before checking the rest (charProbe). Unset, the scan is
	// byte for byte what it was.
	UTF8Text       bool
	FirstByteSet   []byte    // distinct bytes with firstByteFlags[b]==1, pre-computed
	FirstByteFlags [256]byte // full 256-byte flag table (used for scalar tail)
	FirstByteOff   int32     // memory offset of FirstByteFlags data segment

	// Teddy nibble table offsets (used when len(FirstByteSet) <= 8):
	TeddyLoOff, TeddyHiOff     int32 // T0_lo, T0_hi (1-byte Teddy)
	TeddyT1LoOff, TeddyT1HiOff int32 // T1_lo, T1_hi (2-byte Teddy)
	TeddyTwoByte               bool  // whether 2-byte Teddy tables are available
	TeddyT2LoOff, TeddyT2HiOff int32 // T2_lo, T2_hi (3-byte Teddy)
	TeddyThreeByte             bool  // whether 3-byte Teddy tables are available
	TeddyT3LoOff, TeddyT3HiOff int32 // T3_lo, T3_hi (4-byte Teddy)
	TeddyFourByte              bool  // whether 4-byte Teddy tables are available

	// EngineDepth: number of engine-level blocks/loops that surround the scan.
	// For DFA find body: 2  (loop $outer + block $no_match).
	// Used to compute br depths to $no_match from within the scan.
	EngineDepth byte

	// TableMemIdx: memory index for DFA/SIMD table loads.
	// 0 = standalone (own memory[0]), 1 = embedded (memory[1] for tables).
	TableMemIdx int

	// LikelyNoMatch (impossible-byte SIMD skip):
	// when true, the 17..64-byte first-byte set gate ignores the density
	// heuristic and forces Shufti. Set from buildOpts.LikelyMode ==
	// LikelyNoMatch.
	LikelyNoMatch bool

	// AllowDenseSwitch: opts into the adaptive
	// dense-data switch for the LikelyNoMatch-forced-Shufti case (17..64
	// byte first-byte set, static heuristic says scalar would win).
	// Requires the caller to have allocated real, non-colliding WASM
	// local indices for Locals.DenseCounter and Locals.DenseSkipFlag —
	// their zero value aliases Locals.Ptr (index 0), so leaving this
	// false (the default) for callers that haven't reserved those locals
	// is required for correctness, not just an optimisation choice.
	AllowDenseSwitch bool

	// HasTwin says a NEUTRAL twin body exists for this pattern, so the adaptive
	// dense switch can hand off to it the moment its probe budget runs out
	// instead of paying its own gate for the rest of the call.
	HasTwin bool

	// PreloadHoisted says the caller has already emitted the Teddy nibble-table
	// loads (emitPrefixScanPreload) above its per-attempt retry loop, so this
	// emission must not repeat them.
	PreloadHoisted bool

	Locals prefixScanLocals

	// OnMatch is called after the scan finds a candidate and all scan blocks
	// have closed. attempt_start holds the candidate position.
	// Emits engine-specific setup code (e.g. DFA state/pos initialisation).
	OnMatch func(b []byte) []byte

	// Report, when non-nil, receives the strategy this scan actually chose,
	// for `regexped compile --verbose`. Nil on every path but that flag.
	Report *Reporter
	// ReportPattern names the pattern the scan is reported for when the
	// emitter runs after the pattern's scope closed (at assembly): its index
	// in Report.Patterns plus one. 0 is the open scope.
	ReportPattern int
	// ReportMandatory: the scan looks for a mandatory literal inside the
	// pattern rather than its prefix, which the report says.
	ReportMandatory bool
}

// emitPrefixScan emits the WASM bytes for the prefix/firstByteFlags scan phase.
//
// On success: advances attempt_start to the candidate, calls p.OnMatch, returns.
// On exhaustion: branches to $no_match (depth = p.EngineDepth-1 from the outer
// engine loop after the scan blocks close, or 1+p.EngineDepth from $scalar inside
// the prefix path).
//
// The caller is responsible for the surrounding $no_match/$outer blocks.
// emitPrefixScan emits the scan and returns the body bytes plus the offset of
// a twin-call immediate that still needs patching, or -1 when there is none.
// See the handoff in the adaptive block for what that call is.
func emitPrefixScan(b []byte, p prefixScanParams) ([]byte, int) {
	b, patch := emitPrefixScanInner(b, p)
	return b, patch
}

func emitPrefixScanInner(b []byte, p prefixScanParams) ([]byte, int) {
	twinCallPatch := -1
	// The strategy is reported HERE, by the code that chooses it. Deriving it
	// again at the call site would be a second implementation of this
	// if/else — the mistake --verbose already made once with SelectEngine.
	defer func() {
		kind, note := p.strategyNote()
		if p.ReportMandatory {
			kind, note = kind+", mandatory literal", strings.Replace(note, "prefix scan:", "mandatory literal scan:", 1)
		}
		p.Report.scanFor(p.ReportPattern, kind, note)
	}()
	l := p.Locals
	ed := p.EngineDepth

	if len(p.Prefix) == 0 && len(p.FoldPrefix) >= 2 {
		b = emitFoldPrefixScan(b, p.FoldPrefix, p.FoldLetter, l, ed)
		if p.OnMatch != nil {
			b = p.OnMatch(b)
		}
		return b, twinCallPatch
	}
	if p.LineStart && len(p.Prefix) == 0 {
		b = emitLineStartScan(b, l, ed)
		if p.OnMatch != nil {
			b = p.OnMatch(b)
		}
		return b, twinCallPatch
	}

	if len(p.Prefix) >= 1 {
		// ── Hybrid SIMD prefix scan ───────────────────────────────────────────
		// Phase A: find prefix[0] in 16-byte chunks.
		// Phase B: verify prefix[1..N-1] from the same v128 register.
		// Step = 17-N ensures boundary positions are covered.
		//
		// Block nesting (depths from inside inner-if):
		//   0=innerif  1=outerif  2=$simd_outer  3=$simd_exhausted
		//   4=$prefix_matched  [engine blocks]
		//
		// From $scalar (depths):
		//   0=$scalar  1=$prefix_matched  [engine blocks]
		//   → br_if (1+ed) = $no_match
		//
		// Phase B verifies prefix[1..N-1] entirely from the single v128 chunk
		// loaded for Phase A (16 bytes). For len(prefix) > 16 this can't work:
		// `i32.shr_u k` for k >= 16 zero-shifts the bitmask, silently
		// collapsing the accumulator to 0 and reporting "no candidate" even
		// where one exists. Gate Phase A/B to prefixes that
		// fit in one chunk; longer prefixes fall straight through to the
		// scalar tail below, which verifies the full prefix byte-by-byte and
		// has no such length limit.

		prefix := p.Prefix

		b = append(b, 0x02, 0x40) // block $prefix_matched (void)

		pi, pj, pair := prefixProbePair(prefix, p.charProbe())
		if pair {
			// The pair loop runs while 64 bytes remain; the rest goes to the
			// single-column scan below (or, past 16 bytes of literal, the
			// scalar tail). Its fixed cost does not pay on less: `secret`
			// over 64 bytes cost 231 fuel through it and 132 without (the
			// offset form; the pointer form's setup costs 157 there).
			b = append(b, 0x20, l.Len, 0x20, l.AttemptStart, 0x6B, 0x41, 0xC0, 0x00, 0x4E) // len - as >= 64
			b = append(b, 0x04, 0x40)
			b = emitPrefixPairScan(b, prefix, pi, pj, l, 1)
			b = append(b, 0x0B)
		}
		if len(prefix) <= 16 {
			step := 17 - len(prefix)
			if step < 1 {
				step = 1
			}
			charProbe := p.charProbe()

			b = append(b, 0x02, 0x40) // block $simd_exhausted (void)
			b = append(b, 0x03, 0x40) // loop $simd_outer (void)

			// if attempt_start + 15 >= len: br 1 → $simd_exhausted
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x41, 0x0F) // i32.const 15
			b = append(b, 0x6A)       // i32.add
			b = append(b, 0x20, l.Len)
			b = append(b, 0x4F)       // i32.ge_u
			b = append(b, 0x0D, 0x01) // br_if 1 → $simd_exhausted

			// Load 16 bytes once into v128 local.
			b = append(b, 0x20, l.Ptr)
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x6A)                   // i32.add
			b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load align=0 offset=0
			b = append(b, 0x21, l.Chunk)          // local.set chunk

			// Phase A: bitmask for prefix[0].
			b = append(b, 0x20, l.Chunk)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, int32(prefix[0]))
			b = append(b, 0xFD, 0x0F)       // i8x16.splat
			b = append(b, 0xFD, 0x23)       // i8x16.eq
			b = append(b, 0xFD, 0x64)       // i8x16.bitmask → i32
			b = append(b, 0x22, l.SimdMask) // local.tee simdMask

			// if mask != 0: prefix[0] found → Phase B
			b = append(b, 0x04, 0x40) // if (void): outer if

			// The first character's second byte, checked on a hit only. A
			// script's lead byte begins much of its alphabet — 0xD0 half of
			// Cyrillic — so in that script nearly every chunk hits prefix[0],
			// and the check below of every literal byte then advanced only
			// 17 − N. With no whole first character in the chunk the scan
			// advances 15 instead: a start in lanes 0..14 would have shown its
			// pair here, and lane 15's second byte is the next chunk's lane 0.
			// A chunk without prefix[0] never reaches this, so text in another
			// script pays nothing. Measured (fuel/byte, `привет\s+\pL+`, no
			// match, 10 KB): Russian prose 27.0 → 6.0, mixed scripts 15.7 →
			// 3.2, Greek prose 1.5 → 1.5.
			if charProbe {
				b = append(b, 0x20, l.Chunk)
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(prefix[1]))
				b = append(b, 0xFD, 0x0F)       // i8x16.splat
				b = append(b, 0xFD, 0x23)       // i8x16.eq
				b = append(b, 0xFD, 0x64)       // i8x16.bitmask
				b = append(b, 0x41, 0x01, 0x76) // >> 1: align with prefix[0] lanes
				b = append(b, 0x20, l.SimdMask)
				b = append(b, 0x71)             // i32.and
				b = append(b, 0x22, l.SimdMask) // local.tee simdMask
				b = append(b, 0x45)             // i32.eqz
				b = append(b, 0x04, 0x40)       // if: no whole first character
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x41, 0x0F) // i32.const 15
				b = append(b, 0x6A)
				b = append(b, 0x21, l.AttemptStart)
				// 0=this if, 1=outer if, 2=$simd_outer
				b = append(b, 0x0C, 0x02) // br 2 → restart $simd_outer
				b = append(b, 0x0B)
			}

			// Phase B: refine with prefix[1..] from same v128 local.
			for k := 1; k < len(prefix); k++ {
				if charProbe && k == 1 {
					continue // already in the mask
				}
				b = append(b, 0x20, l.Chunk)
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(prefix[k]))
				b = append(b, 0xFD, 0x0F) // i8x16.splat
				b = append(b, 0xFD, 0x23) // i8x16.eq
				b = append(b, 0xFD, 0x64) // i8x16.bitmask → i32
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(k))
				b = append(b, 0x76) // i32.shr_u (align with prefix[0] positions)
				b = append(b, 0x20, l.SimdMask)
				b = append(b, 0x71) // i32.and
				b = append(b, 0x21, l.SimdMask)
			}

			// if combined != 0: exact match at ctz position — inner if
			b = append(b, 0x20, l.SimdMask)
			b = append(b, 0x04, 0x40) // if (void): inner if
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x20, l.SimdMask)
			b = append(b, 0x68) // i32.ctz
			b = append(b, 0x6A) // i32.add
			b = append(b, 0x21, l.AttemptStart)
			// br 4 exits $prefix_matched (self-contained depth: 0=innerif 1=outerif
			// 2=$simd_outer 3=$simd_exhausted 4=$prefix_matched)
			b = append(b, 0x0C, 0x04) // br 4 → exit $prefix_matched
			b = append(b, 0x0B)       // end inner if

			// combined == 0: advance by step (overlap) and restart.
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, int32(step))
			b = append(b, 0x6A) // i32.add
			b = append(b, 0x21, l.AttemptStart)
			b = append(b, 0x0C, 0x01) // br 1 → restart $simd_outer
			b = append(b, 0x0B)       // end outer if

			// Phase A fast path: no prefix[0] in chunk → advance 16.
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x41, 0x10) // i32.const 16
			b = append(b, 0x6A)
			b = append(b, 0x21, l.AttemptStart)
			b = append(b, 0x0C, 0x00) // br 0 → restart $simd_outer

			b = append(b, 0x0B) // end loop $simd_outer
			b = append(b, 0x0B) // end block $simd_exhausted

			// ── Overlapping tail probe ─────────────────────────────────────
			//
			// The same recovery the FirstByteSet path below gets, for the same
			// reason: the loop above abandons SIMD with up to 15 bytes left and
			// the scalar tail then walks them one at a time. See that site for
			// the measurement and the correctness argument; this path differs
			// only in that its window is a fixed 16 bytes and its probe is the
			// literal-prefix compare rather than a nibble table.
			//
			// Coverage is exact here for the same reason it is there. The chunk
			// spans positions len-16..len-1, and Phase B's `>> k` already drops
			// the lanes where prefix[k] would fall outside it — which are
			// exactly the positions where fewer than len(prefix) bytes remain
			// before the end of the input, so no match can begin at them.
			// A zero mask therefore proves the whole remainder dead.
			{
				emitTailBase := func(bb []byte) []byte {
					bb = append(bb, 0x20, l.Ptr)
					bb = append(bb, 0x20, l.Len)
					bb = append(bb, 0x41, 0x10) // i32.const 16
					bb = append(bb, 0x6B)       // i32.sub
					return append(bb, 0x6A)
				}

				b = append(b, 0x20, l.Len)
				b = append(b, 0x41, 0x10)
				b = append(b, 0x4F)       // i32.ge_u — a full window exists
				b = append(b, 0x04, 0x40) // if $tail_window

				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.Len)
				b = append(b, 0x49)       // i32.lt_u — something left to scan
				b = append(b, 0x04, 0x40) // if $tail_live

				b = emitTailBase(b)
				b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load
				b = append(b, 0x21, l.Chunk)

				// Phase A and Phase B, without the loop's early-out `if`: this
				// runs once per call, so the branch it would save is not worth
				// the extra nesting.
				b = append(b, 0x20, l.Chunk)
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, int32(prefix[0]))
				b = append(b, 0xFD, 0x0F) // i8x16.splat
				b = append(b, 0xFD, 0x23) // i8x16.eq
				b = append(b, 0xFD, 0x64) // i8x16.bitmask
				b = append(b, 0x21, l.SimdMask)
				for k := 1; k < len(prefix); k++ {
					b = append(b, 0x20, l.Chunk)
					b = append(b, 0x41)
					b = utils.AppendSLEB128(b, int32(prefix[k]))
					b = append(b, 0xFD, 0x0F) // i8x16.splat
					b = append(b, 0xFD, 0x23) // i8x16.eq
					b = append(b, 0xFD, 0x64) // i8x16.bitmask
					b = append(b, 0x41)
					b = utils.AppendSLEB128(b, int32(k))
					b = append(b, 0x76) // i32.shr_u
					b = append(b, 0x20, l.SimdMask)
					b = append(b, 0x71) // i32.and
					b = append(b, 0x21, l.SimdMask)
				}

				// Drop the lanes below attempt_start.
				b = append(b, 0x20, l.SimdMask)
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.Len)
				b = append(b, 0x6B)       // i32.sub
				b = append(b, 0x41, 0x10) // i32.const 16
				b = append(b, 0x6A)       // i32.add → shift
				b = append(b, 0x76)       // i32.shr_u
				b = append(b, 0x22, l.SimdMask)
				b = append(b, 0x04, 0x40) // if (a candidate survives)
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.SimdMask)
				b = append(b, 0x68) // i32.ctz
				b = append(b, 0x6A) // i32.add
				b = append(b, 0x21, l.AttemptStart)
				// 0=this if, 1=$tail_live, 2=$tail_window, 3=$prefix_matched
				b = append(b, 0x0C, 0x03)
				b = append(b, 0x0B) // end if

				// Nothing left can begin a match.
				b = append(b, 0x20, l.Len)
				b = append(b, 0x21, l.AttemptStart)

				b = append(b, 0x0B) // end if $tail_live
				b = append(b, 0x05) // else: len < 16
				b = emitShortInputProbe(b, prefix, l)
				b = append(b, 0x0B) // end if $tail_window
			}
		}

		// ── Scalar tail (< 16 bytes remaining, or prefix > 16 bytes) ─────────
		// Depths from $scalar: 0=$scalar 1=$prefix_matched [engine blocks]
		// → br_if (1+ed) goes to $no_match.
		b = append(b, 0x03, 0x40) // loop $scalar (void)

		// Bail unless the *entire* prefix fits before len — not just its
		// start. attempt_start alone being < len isn't enough: the k-loop
		// below reads len(prefix) bytes starting there, and without this
		// check it would read past len whenever fewer than len(prefix)
		// bytes remain, silently comparing against whatever garbage sits
		// in WASM memory past the real input (regression test: custom-tests.txt
		// NulByteLiteralOOBRead / x{16}/x{17} cases).
		b = append(b, 0x20, l.AttemptStart)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(len(prefix)))
		b = append(b, 0x6A) // i32.add: attempt_start + len(prefix)
		b = append(b, 0x20, l.Len)
		b = append(b, 0x4B)       // i32.gt_u
		b = append(b, 0x0D, 1+ed) // br_if (1+ed) → $no_match

		for k := 0; k < len(prefix); k++ {
			b = append(b, 0x20, l.Ptr)
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x6A)       // i32.add
			b = append(b, 0x2D, 0x00) // i32.load8_u align=0
			b = utils.AppendULEB128(b, uint32(k))
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, int32(prefix[k]))
			b = append(b, 0x47)       // i32.ne
			b = append(b, 0x04, 0x40) // if (void): mismatch
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x41, 0x01)
			b = append(b, 0x6A)
			b = append(b, 0x21, l.AttemptStart)
			b = append(b, 0x0C, 0x01) // br 1 → restart $scalar
			b = append(b, 0x0B)       // end if
		}
		b = append(b, 0x0B) // end loop $scalar (fall-through = full match)
		b = append(b, 0x0B) // end block $prefix_matched

	} else {
		// ── firstByteFlags / SIMD fast-skip ──────────────────────────────────
		// Strategy based on len(p.FirstByteSet):
		//   <= 8:    2-byte Teddy (when TeddyTwoByte) or 1-byte Teddy
		// 9..16: Shufti — 2-half nibble lookup
		//   17..64:  Shufti when `shuftiBeatsScalar(set)`, else scalar
		// (density heuristic)
		//   > 64:    scalar 256-byte flag table
		//
		// Shufti for 9..16 strictly beats the prior multi-eq emission
		// (4N ops vs ~17 ops per chunk). For 17..64 we use a byte-rarity
		// classifier (`shuftiBeatsScalar`, [byte_rarity.go]) to predict
		// whether scalar's per-chunk early-exit beats Shufti's fixed cost.
		// Sets whose bytes are individually rare in typical input (sum of
		// per-byte rarities below a threshold) ⇒ Shufti — scalar would
		// scan ~all bytes per chunk before exiting. Sets whose bytes are
		// dense ⇒ scalar — early-exit wins.
		//
		// an earlier task: `p.LikelyNoMatch` can override the static
		// heuristic and force Shufti even when it predicts scalar wins —
		// by design, since the caller's runtime-only knowledge is exactly
		// what the hint is for. But the static heuristic can't distinguish
		// "same byte class, sparse runtime data" (override genuinely wins)
		// from "same byte class, dense runtime data" (override regresses).
		// `adaptive` marks that override case; the emission below adds a
		// runtime counter that detects density directly and falls back to
		// scalar once it's confirmed, instead of trusting the static guess
		// for the whole scan.
		//
		// SIMD block nesting (depths from $simd_outer):
		//   0=$simd_outer 1=$simd_exhausted 2=$found_candidate [engine]
		//   (adaptive: 2=$dense_gate 3=$found_candidate [engine])
		//
		// Scalar tail depths from $skip (SIMD path):
		//   0=$skip 1=$skipdone 2=$found_candidate [engine]
		// Scalar tail depths from $skip (scalar-only path):
		//   0=$skip 1=$skipdone [engine]

		useSIMD := false
		adaptive := false
		if n := len(p.FirstByteSet); n > 0 {
			if n <= 16 {
				useSIMD = true
			} else {
				// One authority, shared with every site that reserves the
				// locals this emission then uses — see shuftiPrefixPlan.
				useSIMD, adaptive = shuftiPrefixPlan(p.FirstByteSet, p.LikelyNoMatch, p.AllowDenseSwitch)
			}
		}

		if useSIMD {
			// Teddy nibble tables. Loop-invariant, so a caller that emits this
			// scan inside a per-attempt retry loop hoists them above it and
			// sets PreloadHoisted — see that field.
			if !p.PreloadHoisted {
				b = emitPrefixScanPreload(b, p)
			}

			b = append(b, 0x02, 0x40) // block $found_candidate (void)

			if adaptive {
				// Still probing? A non-zero DenseCounter says yes. Zero means
				// the switch has tripped: skip SIMD entirely for this attempt
				// and fall straight through to the scalar tail below.
				b = append(b, 0x20, l.DenseCounter)
				b = append(b, 0x04, 0x40) // if $dense_gate (void)
				b = append(b, 0x41, 0x00)
				b = append(b, 0x21, l.DenseSkipFlag) // reset per-attempt skip flag

				// CHEAP PRE-CHECK, once per attempt: can the byte AT
				// attempt_start begin a match? Then the probe below would
				// report offset 0 and buy nothing. Take that answer from the
				// first-byte flag table for one load instead of a SIMD probe,
				// and charge the density budget exactly as such a probe would
				// (no skip yet this attempt, so it spends one). On dense text —
				// every attempt after a failed walk starts on a letter — this is
				// the whole cost of learning the input is dense.
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.Len)
				b = append(b, 0x49)       // i32.lt_u — a byte to read
				b = append(b, 0x04, 0x40) // if
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, p.FirstByteOff)
				b = append(b, 0x20, l.Ptr)
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x6A)
				b = append(b, 0x2D, 0x00, 0x00) // i32.load8_u — input byte
				b = append(b, 0x6A)
				b = appendTableLoad8u(b, p.TableMemIdx) // flag
				b = append(b, 0x04, 0x40)               // if — a candidate at offset 0
				b = append(b, 0x41, 0x00)               // P2: the first such byte spends the whole budget
				b = append(b, 0x21, l.DenseCounter)
				// 0=if 1=if 2=$dense_gate 3=$found_candidate
				b = append(b, 0x0C, 0x03)
				b = append(b, 0x0B) // end if
				b = append(b, 0x0B) // end if
			}

			b = append(b, 0x02, 0x40) // block $simd_exhausted (void)
			b = append(b, 0x03, 0x40) // loop $simd_outer (void)

			// Bounds check: need 16 bytes (17 for 2-byte Teddy, 18 for 3-byte Teddy, 19 for 4-byte Teddy).
			b = append(b, 0x20, l.AttemptStart)
			if p.TeddyFourByte && len(p.FirstByteSet) <= 8 {
				b = append(b, 0x41, 0x12) // i32.const 18
			} else if p.TeddyThreeByte && len(p.FirstByteSet) <= 8 {
				b = append(b, 0x41, 0x11) // i32.const 17
			} else if p.TeddyTwoByte && len(p.FirstByteSet) <= 8 {
				b = append(b, 0x41, 0x10) // i32.const 16
			} else {
				b = append(b, 0x41, 0x0F) // i32.const 15
			}
			b = append(b, 0x6A)
			b = append(b, 0x20, l.Len)
			b = append(b, 0x4F)       // i32.ge_u
			b = append(b, 0x0D, 0x01) // br_if 1 → $simd_exhausted

			// Load the chunks and reduce them to a candidate bitmask. Both are
			// shared with the overlapping tail probe below.
			b = emitPrefixChunkLoads(b, p, l, func(bb []byte) []byte {
				bb = append(bb, 0x20, l.Ptr)
				bb = append(bb, 0x20, l.AttemptStart)
				return append(bb, 0x6A)
			})
			b = emitPrefixCandidateMask(b, p, l)

			// mask on stack → tee + if mask != 0.
			b = append(b, 0x22, l.SimdMask) // local.tee simdMask
			b = append(b, 0x04, 0x40)       // if (void)
			if adaptive {
				// No skip yet this attempt (DenseSkipFlag==0) → this probe
				// bought nothing, bump the streak. Otherwise a skip already
				// happened this attempt → SIMD paid off, reset the streak.
				b = append(b, 0x20, l.DenseSkipFlag)
				b = append(b, 0x45)       // i32.eqz
				b = append(b, 0x04, 0x40) // if (void)
				b = append(b, 0x20, l.DenseCounter)
				b = append(b, 0x41, 0x01)
				b = append(b, 0x6B) // i32.sub — one probe of the budget spent
				b = append(b, 0x21, l.DenseCounter)
				b = append(b, 0x05) // else — SIMD paid off: refill the budget
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, denseSwitchThreshold)
				b = append(b, 0x21, l.DenseCounter)
				b = append(b, 0x0B) // end if
			}
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x20, l.SimdMask)
			b = append(b, 0x68) // i32.ctz
			b = append(b, 0x6A) // i32.add
			b = append(b, 0x21, l.AttemptStart)
			// br exits $found_candidate: 0=if 1=$simd_outer 2=$simd_exhausted
			// 3=$found_candidate (non-adaptive), or 3=$dense_gate
			// 4=$found_candidate (adaptive, one extra wrapping block).
			if adaptive {
				b = append(b, 0x0C, 0x04) // br 4 → $found_candidate
			} else {
				b = append(b, 0x0C, 0x03) // br 3 → $found_candidate
			}
			b = append(b, 0x0B) // end if

			// No candidate: advance 16.
			if adaptive {
				b = append(b, 0x41, 0x01)
				b = append(b, 0x21, l.DenseSkipFlag) // this attempt did skip ≥16 bytes
			}
			b = append(b, 0x20, l.AttemptStart)
			b = append(b, 0x41, 0x10) // i32.const 16
			b = append(b, 0x6A)
			b = append(b, 0x21, l.AttemptStart)
			b = append(b, 0x0C, 0x00) // br 0 → restart $simd_outer

			b = append(b, 0x0B) // end loop $simd_outer
			b = append(b, 0x0B) // end block $simd_exhausted

			// ── Overlapping tail probe ─────────────────────────────────────
			//
			// The loop above abandons SIMD as soon as fewer than one probe
			// window remains, and the scalar tail then walks the last 1..15
			// bytes one at a time. Those bytes cost about 18 fuel each against
			// about 0.2 for a byte a chunk covers, so EVERY call carries up to
			// ~270 fuel of remainder regardless of its length — 0.2% of a
			// 100 KB scan and most of a 32-byte one. Measured on a
			// short-input length sweep: `x[^\n]+` no-match goes 12 B → 242
			// fuel, 16 B → 49, 24 B → 193, 32 B → 72, the sawtooth being
			// entirely this tail.
			//
			// One more chunk recovers it, loaded BACKWARDS from the end so it
			// still fits: the window is the last `windowBytes` of the input, it
			// overlaps positions already scanned, and the lanes below
			// attempt_start are shifted out of the mask. Every byte it reads is
			// inside the input, so there is no over-read to arrange with the
			// caller.
			//
			// The probe covers every position that can still BEGIN a match:
			// its last lane is len-1 for a one-byte window, and for a k-byte
			// Teddy the k-1 positions it leaves uncovered are ones where fewer
			// than k bytes remain, so no match can start there anyway. That is
			// what lets a zero mask conclude the whole remainder is dead and
			// set attempt_start = len, retiring the scalar walk entirely rather
			// than merely shortening it.
			//
			// Inputs shorter than one window get nothing — there is no full
			// chunk anywhere in them — which is the residual only a
			// compile-time length hint can address.
			//
			// Not emitted under `adaptive`: that path carries per-attempt probe
			// bookkeeping and a handoff to a neutral twin, and a second probe
			// outside the loop would have to decide what it means for the
			// density budget. Unmeasured, so not guessed at.
			if !adaptive {
				windowBytes := int32(16)
				if len(p.FirstByteSet) <= 8 {
					switch {
					case p.TeddyFourByte:
						windowBytes = 19
					case p.TeddyThreeByte:
						windowBytes = 18
					case p.TeddyTwoByte:
						windowBytes = 17
					}
				}

				// tailBase = len - windowBytes, as a byte offset in the input.
				emitTailBase := func(bb []byte) []byte {
					bb = append(bb, 0x20, l.Ptr)
					bb = append(bb, 0x20, l.Len)
					bb = append(bb, 0x41)
					bb = utils.AppendSLEB128(bb, windowBytes)
					bb = append(bb, 0x6B) // i32.sub
					return append(bb, 0x6A)
				}

				// A full window has to exist in the input at all.
				b = append(b, 0x20, l.Len)
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, windowBytes)
				b = append(b, 0x4F)       // i32.ge_u
				b = append(b, 0x04, 0x40) // if $tail_window

				// ...and there has to be something left to scan. The engine can
				// resume with attempt_start at or past len.
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.Len)
				b = append(b, 0x49)       // i32.lt_u
				b = append(b, 0x04, 0x40) // if $tail_live

				b = emitPrefixChunkLoads(b, p, l, emitTailBase)
				b = emitPrefixCandidateMask(b, p, l)

				// Drop the lanes below attempt_start: they are positions the
				// loop above already probed. shift = attempt_start - (len -
				// windowBytes), which the bounds exit guarantees is in
				// [1, windowBytes-1].
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.Len)
				b = append(b, 0x6B) // i32.sub
				b = append(b, 0x41)
				b = utils.AppendSLEB128(b, windowBytes)
				b = append(b, 0x6A) // i32.add
				b = append(b, 0x76) // i32.shr_u
				b = append(b, 0x22, l.SimdMask)
				b = append(b, 0x04, 0x40) // if (a candidate survives)
				b = append(b, 0x20, l.AttemptStart)
				b = append(b, 0x20, l.SimdMask)
				b = append(b, 0x68) // i32.ctz
				b = append(b, 0x6A) // i32.add
				b = append(b, 0x21, l.AttemptStart)
				// 0=this if, 1=$tail_live, 2=$tail_window, 3=$found_candidate
				b = append(b, 0x0C, 0x03)
				b = append(b, 0x0B) // end if

				// Nothing in the remainder can begin a match: skip the scalar
				// walk over it entirely.
				b = append(b, 0x20, l.Len)
				b = append(b, 0x21, l.AttemptStart)

				b = append(b, 0x0B) // end if $tail_live
				b = append(b, 0x0B) // end if $tail_window
			}

			if adaptive {
				if p.HasTwin {
					// The probe budget is spent: this body's prefilter has
					// proved itself useless on THIS input, and every remaining
					// attempt would pay `local.get DenseCounter; if` for the
					// rest of the call — ~40,000 of them on a 50 KB buffer,
					// which is the whole margin by which prefer-no-match cost
					// more than neutral.
					//
					// Hand the rest of the search to the neutral twin instead.
					// The else arm is entered at most ONCE per call (the very
					// first attempt after the trip) and costs nothing on any
					// path that never trips, because the `if` is already here.
					//
					// Exactness: attempt_start has only ever advanced past
					// positions this body proved cannot begin a match — including
					// the skip-safe-on-dead jumps, which are proofs over a
					// range — so a leftmost-first search from it returns the same
					// answer as one from 0. The twin is ffNative and reads the
					// WHOLE buffer, so \b and (?m:^) at that position are judged
					// against the real preceding byte; the two bodies' modes are
					// asserted equal where the twin is built.
					b = append(b, 0x05) // else — DenseCounter == 0
					b = append(b, 0x20, l.AttemptStart)
					b = append(b, 0x24) // global.set $find_from
					b = utils.AppendULEB128(b, findFromGlobalIdx)
					b = append(b, 0x20, l.Ptr)
					b = append(b, 0x20, l.Len)
					// The twin's function index is not known until the module is
					// assembled, so the immediate is five zero-padded LEB128
					// bytes and its offset is reported to the caller to patch.
					b = append(b, 0x10)
					twinCallPatch = len(b)
					b = utils.AppendPaddedULEB128(b, 0, twinCallImmWidth)
					b = append(b, 0x0F) // return
				}
				b = append(b, 0x0B) // end if $dense_gate
			}
		}

		// ── Scalar tail / full scalar ──────────────────────────────────────────
		// SIMD path: depths from $skip: 0=$skip 1=$skipdone 2=$found_candidate [engine]
		// Scalar-only: depths from $skip: 0=$skip 1=$skipdone [engine]
		skipdoneDepth := byte(0x01)
		foundCandidateDepth := byte(0x01)
		if useSIMD {
			foundCandidateDepth = 0x02
		}

		b = append(b, 0x02, 0x40) // block $skipdone (void)
		b = append(b, 0x03, 0x40) // loop $skip (void)

		b = append(b, 0x20, l.AttemptStart)
		b = append(b, 0x20, l.Len)
		b = append(b, 0x4F)                // i32.ge_u
		b = append(b, 0x0D, skipdoneDepth) // br_if → $skipdone

		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, p.FirstByteOff)
		b = append(b, 0x20, l.Ptr)
		b = append(b, 0x20, l.AttemptStart)
		b = append(b, 0x6A)                      // i32.add
		b = append(b, 0x2D, 0x00, 0x00)          // i32.load8_u (byte) - input load
		b = append(b, 0x6A)                      // firstByteOff + byte
		b = appendTableLoad8u(b, p.TableMemIdx)  // i32.load8_u (flag)
		b = append(b, 0x0D, foundCandidateDepth) // br_if → $found_candidate

		b = append(b, 0x20, l.AttemptStart)
		b = append(b, 0x41, 0x01)
		b = append(b, 0x6A)
		b = append(b, 0x21, l.AttemptStart)
		b = append(b, 0x0C, 0x00) // br 0 → $skip
		b = append(b, 0x0B)       // end loop $skip
		b = append(b, 0x0B)       // end block $skipdone

		if useSIMD {
			b = append(b, 0x0B) // end block $found_candidate
		}

		// After scan: if attempt_start > len, branch to $no_match.
		// Depth from $outer: (ed-1) to $no_match.
		b = append(b, 0x20, l.AttemptStart)
		b = append(b, 0x20, l.Len)
		b = append(b, 0x4B)       // i32.gt_u
		b = append(b, 0x0D, ed-1) // br_if (ed-1) → $no_match
	}

	// Scan complete: candidate at attempt_start. Call engine-specific setup.
	if p.OnMatch != nil {
		b = p.OnMatch(b)
	}
	return b, twinCallPatch
}

// strategyNote names the scan strategy these params select, in the words the
// verbose report uses. It repeats the conditions immediately above rather than
// observing them, which is a duplication worth flagging: if that if/else moves,
// this must move with it. The alternative — threading a result out of the
// emitter — costs a return value on a function called from fifteen sites for
// output that is off by default.
// charProbe reports whether the hybrid scan checks the first character's
// second byte on a hit: a Unicode-mode literal that begins with a UTF-8 lead
// byte followed by a continuation byte.
func (p prefixScanParams) charProbe() bool {
	return p.UTF8Text && len(p.Prefix) >= 2 && p.Prefix[0] >= 0xC2 && p.Prefix[0] <= 0xF4 &&
		p.Prefix[1] >= 0x80 && p.Prefix[1] <= 0xBF
}

func (p prefixScanParams) strategyNote() (kind, note string) {
	if pi, pj, ok := prefixProbePair(p.Prefix, p.charProbe()); ok {
		return "SIMD pair probe", fmt.Sprintf("prefix scan: SIMD pair probe of bytes %d and %d, %d-byte prefix", pi, pj, len(p.Prefix))
	}
	if len(p.Prefix) == 0 && len(p.FoldPrefix) >= 2 {
		return "SIMD pair probe, case-folded", fmt.Sprintf("prefix scan: SIMD pair probe of a %d-byte case-insensitive literal", len(p.FoldPrefix))
	}
	if p.LineStart && len(p.Prefix) == 0 {
		return "line starts", "prefix scan: line starts (SIMD '\\n' scan)"
	}
	if len(p.Prefix) >= 1 {
		if len(p.Prefix) <= 16 {
			if p.charProbe() {
				return "SIMD literal", fmt.Sprintf("prefix scan: hybrid SIMD, %d-byte prefix, first character checked on a hit", len(p.Prefix))
			}
			return "SIMD literal", fmt.Sprintf("prefix scan: hybrid SIMD, %d-byte prefix", len(p.Prefix))
		}
		return "scalar literal", fmt.Sprintf("prefix scan: scalar (prefix %d bytes, over one chunk)", len(p.Prefix))
	}
	n := len(p.FirstByteSet)
	switch {
	case n == 0:
		return "none", "prefix scan: none"
	case n <= 8 && p.TeddyTwoByte:
		return "Teddy", "prefix scan: 2-byte Teddy"
	case n <= 8:
		return "Teddy", "prefix scan: 1-byte Teddy"
	case n <= 16:
		return "SIMD first bytes", "prefix scan: multi-eq SIMD"
	case n <= 64:
		return "Shufti or scalar first bytes", fmt.Sprintf("prefix scan: Shufti or scalar (%d first bytes)", n)
	}
	return "first-byte table", fmt.Sprintf("prefix scan: scalar flag table (%d first bytes)", n)
}

// emitLineStartScan moves attempt_start to the first position at or after it
// that is 0 or follows a '\n' — the only places a line-start find can match —
// and branches to $no_match (ed-1 from $outer) when none is left. 16 bytes at
// a time while a whole chunk fits, then byte by byte.
func emitLineStartScan(b []byte, l prefixScanLocals, ed byte) []byte {
	as := l.AttemptStart
	b = append(b, 0x02, 0x40)                 // block $found
	b = append(b, 0x20, as, 0x45, 0x0D, 0x00) // attempt_start == 0: br_if $found
	b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0x41, 0x01, 0x6B)
	b = append(b, 0x2D, 0x00, 0x00, 0x41, 0x0A, 0x46, 0x0D, 0x00)                     // input[as-1] == '\n': br_if $found
	b = append(b, 0x02, 0x40)                                                         // block $tail
	b = append(b, 0x03, 0x40)                                                         // loop $simd
	b = append(b, 0x20, as, 0x41, 0x10, 0x6A, 0x20, l.Len, 0x4B, 0x0D, 0x01)          // as + 16 > len: br_if $tail
	b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0xFD, 0x00, 0x00, 0x00)                // v128.load (input)
	b = append(b, 0x41, 0x0A, 0xFD, 0x0F, 0xFD, 0x23, 0xFD, 0x64)                     // eq splat('\n'); bitmask
	b = append(b, 0x22, l.SimdMask, 0x04, 0x40)                                       // tee; if
	b = append(b, 0x20, as, 0x20, l.SimdMask, 0x68, 0x6A, 0x41, 0x01, 0x6A, 0x21, as) // as += ctz + 1
	b = append(b, 0x0C, 0x03)                                                         // br $found
	b = append(b, 0x0B)                                                               // end if
	b = append(b, 0x20, as, 0x41, 0x10, 0x6A, 0x21, as)                               // as += 16
	b = append(b, 0x0C, 0x00)                                                         // br $simd
	b = append(b, 0x0B, 0x0B)                                                         // end loop, end block $tail
	b = append(b, 0x03, 0x40)                                                         // loop $scalar
	b = append(b, 0x20, as, 0x20, l.Len, 0x4F, 0x04, 0x40)                            // as >= len: if
	b = append(b, 0x20, l.Len, 0x41, 0x01, 0x6A, 0x21, as)                            // as = len + 1 (no line start left)
	b = append(b, 0x0C, 0x02)                                                         // br $found
	b = append(b, 0x0B)                                                               // end if
	b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0x2D, 0x00, 0x00)                      // input[as]
	b = append(b, 0x20, as, 0x41, 0x01, 0x6A, 0x21, as)                               // as++
	b = append(b, 0x41, 0x0A, 0x46, 0x0D, 0x01)                                       // was '\n': br_if $found
	b = append(b, 0x0C, 0x00)                                                         // br $scalar
	b = append(b, 0x0B)                                                               // end loop
	b = append(b, 0x0B)                                                               // end block $found
	// attempt_start > len: no line start left — $no_match (ed-1 from $outer).
	return append(b, 0x20, as, 0x20, l.Len, 0x4B, 0x0D, ed-1)
}

// prefixProbePairMinRank is the byteRank from which a literal's first byte is
// too common for the one-column scan: the commonest lowercase letters and the
// space (`etaoinshrdlu `). Rarer first bytes stay on it: `ERROR` scans at 1.44
// fuel/byte with one column and 1.81 with two, and at rank 200 (every
// lowercase letter) perftest's `ghp_[A-Za-z0-9]{36}` cost 3.7-4.0% more.
const prefixProbePairMinRank = 240

// prefixProbePair picks the two columns of a literal prefix the scan probes
// together, or false when the first-byte scan stays: a prefix of 2+ bytes
// whose first byte is common (prefixProbePairMinRank), or one longer than a
// chunk, which had no SIMD scan at all.
// The pair is the two RAREST columns (byteRank, ties to the earlier), so a
// candidate needs two rare bytes at their offsets rather than one common one:
// `http://` probed `h` and found it in most chunks of prose. A Unicode
// literal whose first character the scan checks whole (charProbe) keeps
// that scan.
func prefixProbePair(prefix []byte, charProbe bool) (i, j int, ok bool) {
	if len(prefix) < 2 || charProbe || (len(prefix) <= 16 && byteRank[prefix[0]] < prefixProbePairMinRank) {
		return 0, 0, false
	}
	i, j = -1, -1
	for k, c := range prefix {
		switch {
		case i < 0 || byteRank[c] < byteRank[prefix[i]]:
			i, j = k, i
		case j < 0 || byteRank[c] < byteRank[prefix[j]]:
			j = k
		}
	}
	if i > j {
		i, j = j, i
	}
	return i, j, true
}

// emitPrefixPairScan is the literal-prefix scan over a probe pair: per 16
// start positions, one load at each probed column, one compare each, their
// AND as the candidate mask; a candidate is verified against the whole
// literal before the scan reports it. Positions whose second column would
// read past len fall to the scalar tail that follows, which the caller emits.
//
// The loop runs over POINTERS, with no locals of its own: on entry
// attempt_start becomes ptr + attempt_start and len becomes the end pointer
// ptr + len − (pj + 16), and every way out puts both back. The probe bytes are
// v128.const operands rather than splats. A 16-byte step is then 21
// instructions where the offset form took 29 and the one-column scan 23: two
// probes cost as much as one did, so text that never holds the literal's
// first byte (`secret` over Russian prose, hex, numbers) is no longer the
// pair's loss — 147,240 → 134,473 fuel at 100 KB against the one-column scan,
// where the offset form took 185,646 — and English prose 590,383 → 134,473.
//
// Depths, from inside the verify block: 0=$next 1=$cands 2=if 3=$simd_outer
// 4=$simd_exhausted, then extra constructs, then $prefix_matched.
func emitPrefixPairScan(b []byte, prefix []byte, pi, pj int, l prefixScanLocals, extra byte) []byte {
	as, mask, ln, ptr := l.AttemptStart, l.SimdMask, l.Len, l.Ptr
	reach := int32(pj + 16)         //nolint:gosec // a prefix offset; the second column reads [as+pj, as+pj+16)
	cand := func(b []byte) []byte { // attempt_start + ctz(mask), a pointer
		return append(b, 0x20, as, 0x20, mask, 0x68, 0x6A)
	}
	// restore: len = len' + reach − ptr; attempt_start = attempt_start − ptr.
	restore := func(b []byte) []byte {
		b = utils.AppendSLEB128(append(b, 0x20, ln, 0x41), reach)
		b = append(b, 0x6A, 0x20, ptr, 0x6B, 0x21, ln)
		return append(b, 0x20, as, 0x20, ptr, 0x6B, 0x21, as)
	}
	column := func(b []byte, off int, c byte) []byte {
		b = append(b, 0x20, as, 0xFD, 0x00, 0x00)
		b = utils.AppendULEB128(b, uint32(off)) //nolint:gosec // a prefix offset
		b = append(b, 0xFD, 0x0C)               // v128.const c × 16
		for range 16 {
			b = append(b, c)
		}
		return append(b, 0xFD, 0x23) // eq
	}
	// The caller enters with len − attempt_start >= 64 > reach, so the end
	// pointer cannot fall below attempt_start's.
	b = append(b, 0x20, ptr, 0x20, as, 0x6A, 0x21, as) // attempt_start = ptr + attempt_start
	b = utils.AppendSLEB128(append(b, 0x20, ptr, 0x20, ln, 0x6A, 0x41), reach)
	b = append(b, 0x6B, 0x21, ln) // len = ptr + len − reach
	b = append(b, 0x02, 0x40)     // block $simd_exhausted
	b = append(b, 0x03, 0x40)     // loop $simd_outer
	// attempt_start > len': the second column would read past the input.
	b = append(b, 0x20, as, 0x20, ln, 0x4B, 0x04, 0x40) // gt_u: if
	b = restore(b)
	b = append(b, 0x0C, 0x02, 0x0B) // br $simd_exhausted; end if
	b = column(b, pi, prefix[pi])
	b = column(b, pj, prefix[pj])
	b = append(b, 0xFD, 0x4E, 0xFD, 0x64) // and; bitmask
	b = append(b, 0x22, mask, 0x04, 0x40) // tee; if
	b = append(b, 0x03, 0x40)             // loop $cands
	b = append(b, 0x02, 0x40)             // block $next
	// The literal must fit before the input's end (len' + reach); when it
	// does not, neither does any later start: hand the rest to the scalar tail.
	b = utils.AppendSLEB128(append(cand(b), 0x41), int32(len(prefix)))
	b = utils.AppendSLEB128(append(b, 0x6A, 0x20, ln, 0x41), reach)
	b = append(b, 0x6A, 0x4B, 0x04, 0x40) // gt_u: if
	b = append(cand(b), 0x21, as)
	b = restore(b)
	b = append(b, 0x0C, 0x05, 0x0B) // br $simd_exhausted; end if
	for k := range prefix {
		if k == pi || k == pj {
			continue // the probe compared these
		}
		b = append(cand(b), 0x2D, 0x00)
		b = utils.AppendULEB128(b, uint32(k)) //nolint:gosec // a prefix offset
		b = utils.AppendSLEB128(append(b, 0x41), int32(prefix[k]))
		b = append(b, 0x47, 0x0D, 0x00) // ne: br_if $next
	}
	b = append(cand(b), 0x21, as)
	b = restore(b)
	b = append(b, 0x0C, 5+extra) // br $prefix_matched
	b = append(b, 0x0B)          // end block $next
	// Clear the candidate's bit; another left: verify it.
	b = append(b, 0x20, mask, 0x20, mask, 0x41, 0x01, 0x6B, 0x71, 0x22, mask, 0x0D, 0x00)
	b = append(b, 0x0B, 0x0B)                           // end loop $cands, end if
	b = append(b, 0x20, as, 0x41, 0x10, 0x6A, 0x21, as) // attempt_start += 16
	b = append(b, 0x0C, 0x00)                           // br $simd_outer
	return append(b, 0x0B, 0x0B)                        // end loop, end block $simd_exhausted
}

// foldPairColumns picks a folded literal's two rarest columns: a folded
// column ranks as its x|0x20 byte (for a letter, the lowercase, commoner one).
func foldPairColumns(lit []byte) (i, j int) {
	i, j = -1, -1
	for k, c := range lit {
		switch {
		case i < 0 || byteRank[c] < byteRank[lit[i]]:
			i, j = k, i
		case j < 0 || byteRank[c] < byteRank[lit[j]]:
			j = k
		}
	}
	if i > j {
		i, j = j, i
	}
	return i, j
}

// emitFoldPrefixScan moves attempt_start to the next position where a
// case-insensitive literal (lowercase letters marked in letter) occurs, or
// branches to $no_match (ed-1 from $outer) when none can: a SIMD pair probe of
// its two rarest columns, each folded column OR-ed with 0x20 — exact for a
// pair {x, x|0x20}: c | 0x20 == 's' holds for 's' and 'S' only — then the whole
// literal checked the same way, byte by byte. The engine reads the literal
// again from attempt_start, so a candidate needs no resume state.
func emitFoldPrefixScan(b []byte, lit []byte, letter []bool, l prefixScanLocals, ed byte) []byte {
	as, mask := l.AttemptStart, l.SimdMask
	pi, pj := foldPairColumns(lit)
	cand := func(b []byte) []byte { return append(b, 0x20, as, 0x20, mask, 0x68, 0x6A) }
	column := func(b []byte, off int) []byte {
		b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0xFD, 0x00, 0x00)
		b = utils.AppendULEB128(b, uint32(off)) //nolint:gosec // a literal offset
		if letter[off] {
			b = append(b, 0x41, 0x20, 0xFD, 0x0F, 0xFD, 0x50) // | splat(0x20)
		}
		b = utils.AppendSLEB128(append(b, 0x41), int32(lit[off]))
		return append(b, 0xFD, 0x0F, 0xFD, 0x23) // splat; eq
	}
	// verify pushes nothing and branches out by br (depth) on a mismatch of
	// the literal at addr(), which pushes the literal's first byte's address.
	verify := func(b []byte, addr func([]byte) []byte, depth byte, skip ...int) []byte {
		for k := range lit {
			if len(skip) == 2 && (k == skip[0] || k == skip[1]) {
				continue
			}
			b = append(addr(b), 0x2D, 0x00)
			b = utils.AppendULEB128(b, uint32(k)) //nolint:gosec // a literal offset
			if letter[k] {
				b = append(b, 0x41, 0x20, 0x72) // | 0x20
			}
			b = utils.AppendSLEB128(append(b, 0x41), int32(lit[k]))
			b = append(b, 0x47, 0x0D, depth) // ne: br_if
		}
		return b
	}
	n := int32(len(lit))      //nolint:gosec // a literal length
	b = append(b, 0x02, 0x40) // block $found
	b = append(b, 0x02, 0x40) // block $simd_exhausted
	b = append(b, 0x03, 0x40) // loop $simd_outer
	b = append(b, 0x20, as, 0x41)
	b = utils.AppendSLEB128(b, int32(pj+16))           //nolint:gosec // a literal offset
	b = append(b, 0x6A, 0x20, l.Len, 0x4B, 0x0D, 0x01) // as + pj + 16 > len: br_if $simd_exhausted
	b = column(b, pi)
	b = column(b, pj)
	b = append(b, 0xFD, 0x4E, 0xFD, 0x64) // and; bitmask
	b = append(b, 0x22, mask, 0x04, 0x40) // tee; if
	b = append(b, 0x03, 0x40)             // loop $cands
	b = append(b, 0x02, 0x40)             // block $next
	// Depths inside $next: 0=$next 1=$cands 2=if 3=$simd_outer 4=$simd_exhausted 5=$found.
	b = append(cand(b), 0x41)
	b = utils.AppendSLEB128(b, n)
	b = append(b, 0x6A, 0x20, l.Len, 0x4B, 0x04, 0x40) // the literal runs past len: if
	b = append(cand(b), 0x21, as)
	b = append(b, 0x0C, 0x05, 0x0B)                                                                          // br $simd_exhausted (the scalar tail decides); end if
	b = verify(b, func(b []byte) []byte { return append(cand(append(b, 0x20, l.Ptr)), 0x6A) }, 0x00, pi, pj) // ptr + as + ctz
	b = append(cand(b), 0x21, as)
	b = append(b, 0x0C, 0x05) // br $found
	b = append(b, 0x0B)       // end block $next
	b = append(b, 0x20, mask, 0x20, mask, 0x41, 0x01, 0x6B, 0x71, 0x22, mask, 0x0D, 0x00)
	b = append(b, 0x0B, 0x0B)                           // end loop $cands, end if
	b = append(b, 0x20, as, 0x41, 0x10, 0x6A, 0x21, as) // as += 16
	b = append(b, 0x0C, 0x00)                           // br $simd_outer
	b = append(b, 0x0B, 0x0B)                           // end loop, end block $simd_exhausted
	// Scalar tail: every remaining start that leaves room for the literal.
	b = append(b, 0x03, 0x40) // loop $scalar
	b = append(b, 0x02, 0x40) // block $miss
	// Depths inside $miss: 0=$miss 1=$scalar 2=$found.
	b = append(b, 0x20, as, 0x41)
	b = utils.AppendSLEB128(b, n)
	b = append(b, 0x6A, 0x20, l.Len, 0x4B, 0x04, 0x40) // as + n > len: if
	b = append(b, 0x20, l.Len, 0x41, 0x01, 0x6A, 0x21, as)
	b = append(b, 0x0C, 0x03, 0x0B) // br $found (no start left); end if
	b = verify(b, func(b []byte) []byte { return append(b, 0x20, l.Ptr, 0x20, as, 0x6A) }, 0x00)
	b = append(b, 0x0C, 0x02) // all matched: br $found
	b = append(b, 0x0B)       // end block $miss
	b = append(b, 0x20, as, 0x41, 0x01, 0x6A, 0x21, as)
	b = append(b, 0x0C, 0x00)                                 // br $scalar
	b = append(b, 0x0B)                                       // end loop $scalar
	b = append(b, 0x0B)                                       // end block $found
	return append(b, 0x20, as, 0x20, l.Len, 0x4B, 0x0D, ed-1) // as > len: $no_match
}

// emitShortInputProbe is the tail probe for starts a 16-byte window cannot
// reach — an input under 16 bytes, or what a pair probe's loop leaves: one
// chunk loaded from attempt_start when the memory holds 16 bytes there, its
// lanes past the last start that leaves room for the literal masked off — the
// bytes past len are whatever memory holds, so a lane is valid only by its
// position. A candidate jumps to $prefix_matched; none advances 16, leaving
// any later start to the scalar tail. A chunk the memory does not hold leaves
// it all to the scalar tail. Emitted inside
// the else of $tail_window: depths from the inner if 0=if 1=$short 2=the starts
// check 3=$tail_window 4=$prefix_matched.
//
// An input under 16 bytes walked the scalar tail a byte at a time: `ERROR`
// over 15 bytes cost 234 fuel, over 16 bytes 63.
func emitShortInputProbe(b []byte, prefix []byte, l prefixScanLocals) []byte {
	as, mask := l.AttemptStart, l.SimdMask
	// At least 8 starts (a byte-wise walk of fewer is cheaper: `ERROR` over 5
	// bytes 54 fuel, 136 through the probe) and ptr + attempt_start + 16 <=
	// memory bytes: if $short
	b = append(b, 0x20, l.Len, 0x20, as, 0x6B, 0x41)
	b = utils.AppendSLEB128(b, int32(len(prefix)-1+8)) //nolint:gosec // a prefix length
	b = append(b, 0x4E, 0x04, 0x40)                    // len - as >= len(prefix) - 1 + 8: if
	b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0x41, 0x10, 0x6A)
	b = append(b, 0x3F, 0x00, 0x41, 0x10, 0x74, 0x4D) // memory.size << 16; le_u
	b = append(b, 0x04, 0x40)                         // if $short
	b = append(b, 0x20, l.Ptr, 0x20, as, 0x6A, 0xFD, 0x00, 0x00, 0x00, 0x21, l.Chunk)
	for k, c := range prefix {
		b = append(b, 0x20, l.Chunk)
		b = utils.AppendSLEB128(append(b, 0x41), int32(c))
		b = append(b, 0xFD, 0x0F, 0xFD, 0x23, 0xFD, 0x64) // splat; eq; bitmask
		if k > 0 {
			b = utils.AppendSLEB128(append(b, 0x41), int32(k)) //nolint:gosec // a prefix offset
			b = append(b, 0x76, 0x20, mask, 0x71)              // shr_u; and
		}
		b = append(b, 0x21, mask)
	}
	// Keep the first `valid` lanes, valid = len - attempt_start - len(prefix) + 1:
	// mask &= valid >= 16 ? 0xFFFF : valid > 0 ? (1 << valid) - 1 : 0.
	valid := func(b []byte) []byte {
		b = append(b, 0x20, l.Len, 0x20, as, 0x6B, 0x41)
		b = utils.AppendSLEB128(b, int32(len(prefix)-1)) //nolint:gosec // a prefix length
		return append(b, 0x6B)
	}
	b = append(b, 0x20, mask)
	b = append(b, 0x41, 0xFF, 0xFF, 0x03) // 0xFFFF: valid >= 16 keeps every lane
	b = append(b, 0x41, 0x01)
	b = append(valid(b), 0x74, 0x41, 0x01, 0x6B) // (1 << valid) - 1
	b = append(b, 0x41, 0x00)
	b = append(valid(b), 0x41, 0x00, 0x4A) // valid > 0
	b = append(b, 0x1B)                    // select
	b = append(valid(b), 0x41, 0x10, 0x4E) // valid >= 16
	b = append(b, 0x1B, 0x71, 0x22, mask)  // select; and; tee
	b = append(b, 0x04, 0x40)              // if a candidate survives
	b = append(b, 0x20, as, 0x20, mask, 0x68, 0x6A, 0x21, as)
	b = append(b, 0x0C, 0x04, 0x0B) // br $prefix_matched; end if
	// None of these 16 starts: the scalar tail takes any that remain.
	b = append(b, 0x20, as, 0x41, 0x10, 0x6A, 0x21, as)
	return append(b, 0x0B, 0x0B) // end if $short, end if enough starts
}
