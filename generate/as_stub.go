package generate

import (
	"fmt"
	"github.com/qrdl/regexped/compile"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// asStub generates an AssemblyScript stub file for all regexp entries in cfg.
// out is the full output path or "-" for stdout.
func asStub(cfg config.BuildConfig, out string) error {
	content, err := genASStubFile(cfg)
	if err != nil {
		return fmt.Errorf("generate AS stub: %w", err)
	}
	if content == "" {
		return nil
	}
	// See jsStub: the namespace applies on the stdout path too.
	content = applyNamespace(cfg, "as", content)
	if out == "-" {
		_, err := fmt.Print(content)
		return err
	}
	return writeStub(out, []byte(content))
}

// genASStubFile generates the content of an AssemblyScript stub file.
func genASStubFile(cfg config.BuildConfig) (string, error) {
	var parts []string
	sizes := searchSizesFor(cfg)
	mc := memCountFor(cfg)
	for _, re := range cfg.Patterns {
		part, err := genASStubsForEntrySized(re, cfg.ImportModule, sizes, mc)
		if err != nil {
			return "", err
		}
		if part != "" {
			parts = append(parts, part)
		}
	}
	setSection := genASSetSectionCounted(cfg, sizes, mc)
	streams, err := asStreams(cfg, sizes, mc)
	if err != nil {
		return "", err
	}
	setSection += streams
	if len(parts) == 0 && setSection == "" {
		return "", nil
	}

	var sb strings.Builder
	sb.WriteString(lineCommentHeader + "\n")
	sb.WriteString(asSentinelPreamble())
	sb.WriteString(asMemoryPreamble(mc))
	if anySearchBlock(sizes) {
		sb.WriteString(asSearchPreamble(cfg.ImportModule, mc))
	}
	sb.WriteString(strings.Join(parts, ""))
	sb.WriteString(setSection)
	return sb.String(), nil
}

// asSentinelPreamble emits the two sentinels every AssemblyScript export
// reports failure with.
//
// AS uses SENTINELS, not exceptions, and this is measured rather than assumed.
// asc 0.28.13 rejects `try { } catch { }` outright — "ERROR AS100: Not
// implemented: Exceptions" — and a `throw` compiles to a call to the imported
// `abort`, a one-way trap the AS caller cannot handle. So a throw here would be
// strictly worse than a sentinel: uncatchable rather than merely awkward.
func asSentinelPreamble() string {
	return fmt.Sprintf(`/** Out of memory: the search could not get the memory it needed, so the result
 *  is UNKNOWN, NOT "no match". Returned by the scalar and i64-returning exports. */
export const RX_ERR_OUT_OF_MEMORY: i32 = %d;

/** The overlapping answer cache's header is malformed — a stride below 1, or
 *  a layout that does not describe what the sweep would have written. The scan
 *  is UNKNOWN, not finished. A generated scanner cannot produce this: it sizes
 *  the region and writes the stride from one formula. */
export const RX_ERR_MALFORMED_CACHE: i32 = %d;

/** An overlapping set's find was asked for an offset BELOW where its answer
 *  cache was built: the scan went backwards, and its result is UNKNOWN.
 *  Offsets must never go backwards within one scan. Detection is best effort,
 *  so its absence is not a guarantee. -6, not -5: every error code means the
 *  same thing in every language, and C owns -5. */
export const RX_ERR_OUT_OF_ORDER: i32 = %d;

/** The same condition from an export whose return is a POINTER, where 0
 *  already means "finished" and there is no negative value to spend. */
export const RX_ITER_ERROR: u32 = 0xFFFFFFFF;

`, outOfMemory, malformedCache, outOfOrder)
}

// genASSetSection generates AssemblyScript set wrappers.
func genASSetSection(cfg config.BuildConfig) string {
	return genASSetSectionSized(cfg, nil)
}

// genASSetSectionSized is genASSetSection with each set's split member search
// blocks (search_stub.go); nil sizes means none.
func genASSetSectionSized(cfg config.BuildConfig, sizes map[string]compile.SearchSize) string {
	return genASSetSectionCounted(cfg, sizes, nil)
}

// genASSetSectionCounted is genASSetSectionSized with the max_memory count.
// Every buffer a set export hands the module is explicit memory: a wide
// `_all` bitmap for the call, a `find` iterator's for its life, given back by
// its free().
func genASSetSectionCounted(cfg config.BuildConfig, sizes map[string]compile.SearchSize, mc *memCount) string {
	if !hasSetExports(cfg) {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n// ---- set composition wrappers ----\n\n")
	// EXPORTED. A caller iterating a set's find gets SetMatch values back, so a
	// module-private class left them with no way to name the type
	//. It is also in the namespace-rewritten shared-symbol
	// list, which only makes sense for a symbol the caller can see.
	out.WriteString("export class SetMatch { constructor(public patternId: i32, public start: u32, public end: u32) {} }\n")
	shapes := newSetShapes(cfg)
	for setIdx, s := range cfg.Sets {
		n := patternsInSet(s, cfg)
		konst := screamingCase(s.Name) + "_PATTERN_COUNT"
		idN := idSpaceSize(s, cfg)
		idKonst := screamingCase(s.Name) + "_ID_SPACE"
		wide := shapes.wideAll(setIdx)
		takeBits, giveBits := "", ""
		if mc != nil {
			takeBits = fmt.Sprintf("    if (!_rxMemTake(%d)) return null;\n", (idN+7)/8)
			giveBits = fmt.Sprintf("    _rxMemGive(%d);\n", (idN+7)/8)
		}

		fmt.Fprintf(&out, "// Number of patterns in set %q. Sizes the match buffer: the iterator can\n// receive at most this many matches at one position.\nexport const %s: i32 = %d;\n\n", s.Name, konst, n)
		fmt.Fprintf(&out, "// One past the largest pattern id set %q can report. Pattern ids index\n// patterns: (then the set's own regexps:), so a set holding a few late-declared patterns has a\n// small count and a large id space. Everything indexed BY an id \u2014 the gate\n// array, the _all bitmask \u2014 is sized from this.\nexport const %s: i32 = %d;\n\n", s.Name, idKonst, idN)
		if s.Streaming.On {
			// Its capabilities are streams (as_stream.go).
			continue
		}

		decl := func(name, sig string) {
			fmt.Fprintf(&out, "@external(%q, %q)\ndeclare function ffi_%s%s;\n\n", cfg.ImportModule, name, name, sig)
		}
		// Parameter lists come from the ONE descriptor in set_stub.go; only
		// the AssemblyScript spelling of each is decided here.
		setCaps := setCapabilities(s, cfg, wide)
		sig := func(kind string) string {
			capability := mustCapByKind(setCaps, kind, "AS")
			return "(" + capability.render(asABIParam, ", ") + "): " + asABIRet(capability.Ret)
		}
		if s.MatchAny != "" {
			decl(s.MatchAny, sig("match_any"))
			fmt.Fprintf(&out, `/** Id of SOME pattern matching the whole input, or -1.
 *  Which id you get is unspecified when several patterns match.
 *
 *  May also return RX_ERR_OUT_OF_MEMORY (-2): the search could not get the
 *  memory it needed, so the answer is UNKNOWN rather than -1. Test
 *  for it before reading a negative result as "no match" — the doc here used
 *  to promise only -1 while the sentinel came straight through
 */
export function %s(input: ArrayBuffer): i32 {
    return ffi_%s(changetype<usize>(input), input.byteLength);
}
`, s.MatchAny, s.MatchAny)
		}
		if s.MatchAll != "" {
			if wide {
				decl(s.MatchAll, sig("match_all"))
				fmt.Fprintf(&out, `/** Ids of every pattern matching the whole input. */
export function %s(input: ArrayBuffer): Array<i32> | null {
%s    const bits = _rxZeroed((%s + 7) >> 3);
    const n = ffi_%s(changetype<usize>(input), input.byteLength, bits);
    // The wide form returns a count, so the sentinel is distinguishable:
    // overflow means the bitmap was never answered, not that it is empty.
    // NULL rather than a throw: asc cannot CATCH, so a throw here would be an
    // uncatchable abort. Array is a reference type, so null is legal.
    let out: Array<i32> | null = null;
    if (n != %d) {
        const ids = new Array<i32>();
        for (let k = 0; k < %s; k++) if ((<i32>load<u8>(bits + (k >> 3))) & (1 << (k & 7))) ids.push(k);
        out = ids;
    }
    heap.free(bits);
%s    return out;
}
`, s.MatchAll, takeBits, idKonst, s.MatchAll, outOfMemory, idKonst, giveBits)
			} else {
				decl(s.MatchAll, sig("match_all"))
				fmt.Fprintf(&out, `/** Ids of every pattern matching the whole input. */
export function %s(input: ArrayBuffer): Array<i32> | null {
    const raw = ffi_%s(changetype<usize>(input), input.byteLength);
    // NO overflow sentinel here: the narrow form's return IS the bitmask, so
    // every 64-bit value is a legal answer. -2 means ids 1..63 matched and id
    // 0 did not, which a sentinel test would report as an engine failure. The
    // real sentinel cannot reach this form — a Backtracking member forces the
    // wide one.
    const out = new Array<i32>();
    for (let k = 0; k < %s; k++) if ((raw >> i64(k)) & 1) out.push(k);
    return out;
}
`, s.MatchAll, s.MatchAll, idKonst)
			}
		}
		if s.ScanAny != "" {
			decl(s.ScanAny, sig("scan_any"))
			fmt.Fprintf(&out, `/** One pattern id matching somewhere at or after `+"`offset`"+`, or -1.
 *  Which id you get is unspecified when several patterns match; no position
 *  is reported. */
export function %s(input: ArrayBuffer, offset: u32): i32 {
    const r = ffi_%s(changetype<usize>(input), input.byteLength, i32(offset));
    // Returned, not thrown: asc cannot CATCH (try/catch is
    // "ERROR AS100: Not implemented: Exceptions") and a throw calls the
    // imported abort — a trap the caller has no recourse against. Test the
    // sentinel EXACTLY: -1 is a real answer and folding the two reports
    // "unknown" as a confident "no".
    return r;
}
`, s.ScanAny, s.ScanAny)
		}
		if s.ScanAll != "" {
			if wide {
				decl(s.ScanAll, sig("scan_all"))
				fmt.Fprintf(&out, `/** Ids of every pattern matching somewhere at or after `+"`offset`"+`. */
export function %s(input: ArrayBuffer, offset: u32): Array<i32> | null {
%s    const bits = _rxZeroed((%s + 7) >> 3);
    const n = ffi_%s(changetype<usize>(input), input.byteLength, i32(offset), bits);
    // The wide form returns a count, so the sentinel is distinguishable:
    // overflow means the bitmap was never answered, not that it is empty.
    // NULL rather than a throw: asc cannot CATCH, so a throw here would be an
    // uncatchable abort. Array is a reference type, so null is legal.
    let out: Array<i32> | null = null;
    if (n != %d) {
        const ids = new Array<i32>();
        for (let k = 0; k < %s; k++) if ((<i32>load<u8>(bits + (k >> 3))) & (1 << (k & 7))) ids.push(k);
        out = ids;
    }
    heap.free(bits);
%s    return out;
}
`, s.ScanAll, takeBits, idKonst, s.ScanAll, outOfMemory, idKonst, giveBits)
			} else {
				decl(s.ScanAll, sig("scan_all"))
				fmt.Fprintf(&out, `/** Ids of every pattern matching somewhere at or after `+"`offset`"+`. */
export function %s(input: ArrayBuffer, offset: u32): Array<i32> | null {
    const raw = ffi_%s(changetype<usize>(input), input.byteLength, i32(offset));
    // NO overflow sentinel here: the narrow form's return IS the bitmask, so
    // every 64-bit value is a legal answer. -2 means ids 1..63 matched and id
    // 0 did not, which a sentinel test would report as an engine failure. The
    // real sentinel cannot reach this form — a Backtracking member forces the
    // wide one.
    const out = new Array<i32>();
    for (let k = 0; k < %s; k++) if ((raw >> i64(k)) & 1) out.push(k);
    return out;
}
`, s.ScanAll, s.ScanAll, idKonst)
			}
		}
		if s.Find != "" {
			iterName := config.PascalCaseForValidation(s.Find) + "Iter"
			// EVERY set with `find` takes the gate array, overlapping included.
			decl(s.Find, sig("find"))
			blocks := sizes[s.Find].Blocks
			scratchBytes := 16
			if len(blocks) > 0 {
				scratchBytes = 24
			}
			// Every buffer is EXPLICIT memory (heap.alloc), taken at the first
			// next() — the constructor cannot fail — and given back by free().
			fixed := 4*idN + 12*n + scratchBytes + len(blocks)*abi.SearchBlockBytes
			fields := "    // The tuple buffer, the gate array and the scratch descriptor:\n" +
				"    // explicit memory, given back by free().\n" +
				"    private buf: usize = 0;\n    private gates: usize = 0;\n    private scratch: usize = 0;\n"
			setup := ""
			if mc != nil {
				fields += "    // What this iterator holds on the max_memory count.\n    private held: u64 = 0;\n"
				setup += fmt.Sprintf("        if (!_rxMemTake(%[1]d)) return false;\n        this.held = %[1]d;\n", fixed)
			}
			setup += fmt.Sprintf("        this.buf = heap.alloc(%d);\n        this.gates = _rxZeroed(%d);\n        this.scratch = heap.alloc(%d);\n",
				12*n, 4*idN, scratchBytes)
			free := "        if (this.buf != 0) { heap.free(this.buf); this.buf = 0; }\n" +
				"        if (this.gates != 0) { heap.free(this.gates); this.gates = 0; }\n" +
				"        if (this.scratch != 0) { heap.free(this.scratch); this.scratch = 0; }\n"
			blockNotes, pendingCheck := "", ""
			if len(blocks) > 0 {
				// The split members' search blocks, contiguous as the module reads
				// them, named by the descriptor's fifth field. Each block keeps the
				// address of its notes and memo itself, so free() finds them there.
				fields += "    // The set's search blocks (docs/wasm.md, \"The search block\").\n" +
					"    private blocks: usize = 0;\n" +
					"    // Notes or a memo that could not be had, returned by the next call.\n" +
					"    private pending: bool = false;\n"
				setup += fmt.Sprintf("        this.blocks = _rxZeroed(%d);\n", len(blocks)*abi.SearchBlockBytes)
				free += fmt.Sprintf("        if (this.blocks != 0) {\n            for (let k = 0; k < %d; k++) {\n"+
					"                const b = this.blocks + <usize>k * %d;\n"+
					"                const notes = <usize>load<u32>(b + %d);\n                if (notes != 0) heap.free(notes);\n"+
					"                const memo = <usize>load<u32>(b + %d);\n                if (memo != 0) heap.free(memo);\n"+
					"            }\n            heap.free(this.blocks);\n            this.blocks = 0;\n        }\n",
					len(blocks), abi.SearchBlockBytes, abi.SearchNotesOff, abi.SearchBTMemoOff)
				pendingCheck = "            if (this.pending) { this.pending = false; this.done = true; this.overflowed = RX_ERR_OUT_OF_MEMORY; return null; }\n"
				for k, sz := range blocks {
					for _, h := range []struct {
						fn string
						nb int
					}{{"_searchNotes", sz.NotesBytes}, {"_searchBTMemo", sz.BTMemoBytes}} {
						if h.nb == 0 {
							continue
						}
						if mc == nil {
							blockNotes += fmt.Sprintf("            %s(this.blocks + %d, this.input.byteLength, %d);\n", h.fn, k*abi.SearchBlockBytes, h.nb)
							continue
						}
						blockNotes += fmt.Sprintf("            {\n                const a = %[1]s(this.blocks + %[2]d, this.input.byteLength, %[3]d);\n"+
							"                if (a == _RX_REFUSED) this.pending = true;\n"+
							"                else if (a != 0) this.held += <u64>(this.input.byteLength + 1) * %[3]d;\n            }\n",
							h.fn, k*abi.SearchBlockBytes, h.nb)
					}
				}
			}
			// The SCRATCH DESCRIPTOR the export takes in place of a bare gate
			// pointer: magic, gate pointer, and the answer cache — the region
			// handed over below for a cache-eligible overlapping set, zero
			// otherwise. Written before EACH call.
			desc := fmt.Sprintf("        store<u32>(this.scratch, %d);\n        store<u32>(this.scratch, u32(this.gates), 4);\n", abi.FindScratchMagic)
			if len(blocks) > 0 {
				desc = fmt.Sprintf("        store<u32>(this.scratch, %d);\n        store<u32>(this.scratch, u32(this.gates), 4);\n", abi.FindScratchMagicBlocks) +
					fmt.Sprintf("        store<u32>(this.scratch, u32(this.blocks), 16);\n        store<u32>(this.scratch, %d, 20);\n", len(blocks))
			}
			cacheDesc := "        store<u32>(this.scratch, 0, 8);\n        store<u32>(this.scratch, 0, 12);\n"
			cacheWanted := ""
			if sh := shapes.cacheShape(setIdx); sh.Offered() {
				consts := overlapCacheConstsFor(sh)
				// The CHECKPOINTED answer cache. Without one an overlapping drive
				// is quadratic, and `find` reads a cache exactly as the batching
				// entry does. The stride is the one field the caller owns,
				// because the caller is what sized the allocation from it; this
				// arithmetic MUST match config.SetOverlapCheckpoint*.
				fields += "    // The overlapping answer cache: the header alone, its lazy word set,\n" +
					"    // until the module asks for the region of cacheBytes bytes.\n" +
					"    cache: usize = 0;\n    private cacheWords: u32 = 0;\n    private cacheBytes: u64 = 0;\n"
				free += "        if (this.cache != 0) { heap.free(this.cache); this.cache = 0; }\n"
				setup += "        {\n            const input = this.input;\n            const m: u64 = <u64>input.byteLength + 1;\n"
				if sh.Eligible {
					setup += fmt.Sprintf(`            const row: u64 = %[5]d;
            const cell: u64 = %[6]d;
            let k: u64 = m;
            if (%[3]d + cell + 4 + m * row > %[4]d) {
                k = <u64>Math.sqrt(<f64>m * %[1]d * 4 / <f64>row);
                if (k < 16) k = 16;
                if (k > m) k = m;
            }
            const nb: u64 = (m + k - 1) / k;
            let bytes: u64 = %[3]d + nb * cell + 4 + k * row;
`, consts.Cells, sh.Patterns, consts.Hdr, consts.Max, consts.Row, consts.Cell)
				} else {
					// No answer cache, only the program sweep's part.
					setup += fmt.Sprintf("            const k: u64 = 1;\n            let bytes: u64 = %d;\n", consts.Hdr)
				}
				hdrTake := ""
				if mc != nil {
					hdrTake = fmt.Sprintf(" && _rxMemTake(%d)", config.SetOverlapCheckpointHeaderBytes)
				}
				setup += fmt.Sprintf("            if (bytes <= %d%s) {\n", consts.Max, hdrTake)
				if sh.SweepCells > 0 {
					// The program sweep's part, after the cache's, checkpointed
					// by the same formula over its own geometry.
					setup += fmt.Sprintf(`                const srow: u64 = %[3]d;
                const scell: u64 = %[4]d;
                let sk: u64 = m;
                if (%[1]d + scell + 4 + m * srow > %[2]d) {
                    sk = <u64>Math.sqrt(<f64>m * %[5]d * 4 / <f64>srow);
                    if (sk < 16) sk = 16;
                    if (sk > m) sk = m;
                }
                const sb: u64 = %[1]d + (m + sk - 1) / sk * scell + 4 + sk * srow;
                if (sb <= %[2]d) bytes = ((bytes + 7) & ~(<u64>7)) + sb;
`, consts.Hdr, consts.Max, sh.SweepRow, sh.SweepCells*4+4, sh.SweepCells)
				}
				if mc != nil {
					setup += fmt.Sprintf("                this.held += %d;\n", config.SetOverlapCheckpointHeaderBytes)
				}
				// LAZY: the header alone, its lazy word set. The module answers
				// abi.OverlapCacheWanted, delivering nothing, at the call where
				// it would start using the region.
				setup += fmt.Sprintf(`                this.cacheBytes = bytes;
                this.cache = _rxZeroed(%[2]d);
                this.cacheWords = %[5]d;
                store<u32>(this.cache + %[1]d, <u32>k);
                store<u32>(this.cache + %[3]d, %[4]d);
            }
        }
`, config.SetOverlapHdrStrideOff, config.SetOverlapCheckpointHeaderBytes,
					config.SetOverlapHdrLazyOff, uint32(abi.OverlapCacheLazy), config.SetOverlapCheckpointHeaderBytes/4)
				cacheDesc = "        store<u32>(this.scratch, u32(this.cache), 8);\n        store<u32>(this.scratch, this.cacheWords * 4, 12);\n"
				regionTake, regionHeld := "", ""
				if mc != nil {
					regionTake = fmt.Sprintf("                if (!_rxMemTake(<u64>words * 4)) {\n"+
						"                    // Refused by the count: the module walks, as without a region.\n"+
						"                    store<u32>(this.cache + %d, 0);\n                    continue;\n                }\n", config.SetOverlapHdrLazyOff)
					regionHeld = fmt.Sprintf("                _rxMemGive(%[1]d);\n                this.held += <u64>words * 4 - %[1]d;\n", config.SetOverlapCheckpointHeaderBytes)
				}
				// The region is not zeroed past the header: the module reads
				// nothing there before its pass writes it (the C stub's rule).
				cacheWanted = fmt.Sprintf(`            // %[1]d: the module would start using the answer cache now and
            // delivered nothing. Hand the whole region over, header first, and
            // call again; it never asks twice.
            if (got == %[1]d) {
                const words = <u32>((this.cacheBytes + 3) / 4);
%[4]s                const c = heap.alloc(<usize>words * 4);
                memory.copy(c, this.cache, %[2]d);
                store<u32>(c + %[3]d, 0);
                heap.free(this.cache);
%[5]s                this.cache = c;
                this.cacheWords = words;
                continue;
            }
`, abi.OverlapCacheWanted, config.SetOverlapCheckpointHeaderBytes, config.SetOverlapHdrLazyOff, regionTake, regionHeld)
			}
			give := ""
			if mc != nil {
				give = "        _rxMemGive(this.held);\n        this.held = 0;\n"
			}
			// AssemblyScript has no generators, so `find` is an explicit
			// iterator object — caller-owned, so two scans can be in flight
			// and re-creating it restarts the scan.
			fmt.Fprintf(&out, `/** Iterator over the set's matches. next() returns null when exhausted
 *  OR when the engine gave up; err() after the loop tells them apart. asc
 *  cannot catch an exception, so the failure is recorded, not thrown.
 *  free() is MANDATORY once you are done with it. */
export class %[1]s {
    private input: ArrayBuffer;
    private from: i32;
    private done: bool = false;
    private overflowed: i32 = 0;
    private n: i32 = 0;
    private i: i32 = 0;
%[2]s    constructor(input: ArrayBuffer, offset: u32) {
        this.input = input;
        this.from = i32(offset);
    }
    /** Takes the iterator's buffers at its first next(); false when max_memory
     *  leaves no room for them. */
    private setup(): bool {
%[3]s        return true;
    }
    /** The scratch descriptor, written before each call. */
    private desc(): usize {
%[4]s%[5]s        return this.scratch;
    }
    next(): SetMatch | null {
        if (this.buf == 0) {
            if (this.done) return null;
            if (!this.setup()) { this.done = true; this.overflowed = RX_ERR_OUT_OF_MEMORY; return null; }
        }
        while (true) {
            if (this.i < this.n) {
                const o = <usize>this.i * 12;
                this.i++;
                return new SetMatch(load<i32>(this.buf + o), load<u32>(this.buf + o, 4), load<u32>(this.buf + o, 8));
            }
            if (this.done) return null;
%[6]s            const got = ffi_%[7]s(changetype<usize>(this.input), this.input.byteLength, this.from,
                this.desc(), this.buf, %[8]s);
%[9]s            // Before the "no more matches" test: the sentinel means the engine
            // gave up, so ending the iteration here would report a finished
            // scan when the rest of the input was never answered. It is
            // RECORDED rather than thrown — asc cannot catch — and read back
            // with err() after the loop.
            if (got == %[10]d) { this.done = true; this.overflowed = RX_ERR_OUT_OF_MEMORY; return null; }
            // And -4: the answer cache's header is malformed, so the drive is
            // not finished and cannot say what is left.
            if (got == %[11]d) { this.done = true; this.overflowed = RX_ERR_MALFORMED_CACHE; return null; }
            // And -6: the offset went below where the answer cache was built.
            if (got == %[12]d) { this.done = true; this.overflowed = RX_ERR_OUT_OF_ORDER; return null; }
            if (got <= 0) { this.done = true; return null; }
%[13]s            this.n = got;
            this.i = 0;
            // Every tuple in one call shares a start; resume one past it.
            this.from = load<i32>(this.buf, 4) + 1;
        }
    }
    /** RX_ERR_OUT_OF_MEMORY, RX_ERR_MALFORMED_CACHE or RX_ERR_OUT_OF_ORDER if the scan stopped
     *  because the engine could not answer and what remained was UNKNOWN, 0 if
     *  it ran to completion. Check it after the loop: an unchecked err() means
     *  a silently truncated match list. */
    err(): i32 {
        return this.overflowed;
    }
    /** Gives back what this iterator holds. MANDATORY: call it when you are
     *  done with the iterator, also after a loop you leave early. Its memory is
     *  explicit (heap.alloc), so an iterator never given back keeps it for
     *  good, and with max_memory set its bytes stay counted, which may lead to
     *  false out-of-memory answers. A second free() does nothing; next() after
     *  it answers null. */
    free(): void {
        this.done = true;
        this.n = 0;
%[14]s%[15]s    }
}

/** Starts a scan at `+"`offset`"+`. Each next() call returns one match. */
export function %[7]s(input: ArrayBuffer, offset: u32): %[1]s {
    return new %[1]s(input, offset);
}
`, iterName, fields, setup, desc, cacheDesc, pendingCheck, s.Find, konst, cacheWanted,
				outOfMemory, malformedCache, outOfOrder, blockNotes, free, give)
		}
		out.WriteString("\n")
	}
	out.WriteString(jsPatternNameFns(cfg, "as", "id: i32", ": string"))
	return out.String()
}

// genASStubsForEntrySized generates the AS stub content for a single regexp
// entry, with each export's search block (search_stub.go); nil sizes means
// none.
func genASStubsForEntrySized(re config.PatternEntry, importModule string, sizes map[string]compile.SearchSize, mc *memCount) (string, error) {
	var out string
	written := false
	if re.Streaming.On {
		// Its match_func, find_func and groups_func are streams (as_stream.go).
		re.MatchFunc, re.FindFunc, re.GroupsFunc = "", "", ""
	}

	if re.MatchFunc != "" {
		out += genASMatchStub(importModule, re.MatchFunc)
		written = true
	}
	if re.FindFunc != "" {
		out += asStripAnchors(asWithSearchCounted(genASFindStubCounted(importModule, re.FindFunc, mc), re.FindFunc, "_ffi_"+re.FindFunc,
			sizes[re.FindFunc], false, mc))
		written = true
	}
	if re.GroupsFunc != "" {
		numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
		if err != nil {
			return "", err
		}
		exportName := re.GroupsExportName()
		out += asStripAnchors(asWithSearchCounted(genASGroupsStubCounted(importModule, re.GroupsFunc, exportName, numGroups, mc), re.GroupsFunc,
			"_ffi_"+exportName, sizes[re.GroupsFunc], true, mc))
		out += genASGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
		written = true
	}

	if !written {
		return "", nil
	}
	return out, nil
}

// genASMatchStub generates an anchored-match AS stub.
// Returns end position (≥0) or -1 if no match — mirrors Go and C API.
func genASMatchStub(importModule, funcName string) string {
	ffi := "_ffi_" + funcName
	var sb strings.Builder
	fmt.Fprintf(&sb, "@external(\"%s\", \"%s\")\n", importModule, funcName)
	fmt.Fprintf(&sb, "declare function %s(ptr: usize, len: usize): i32;\n\n", ffi)
	fmt.Fprintf(&sb, "/** Returns end position (>=0), -1 if no match, or RX_ERR_OUT_OF_MEMORY\n")
	fmt.Fprintf(&sb, " *  if the search could not get the memory it needed and the answer\n")
	fmt.Fprintf(&sb, " *  is UNKNOWN. Test that sentinel EXACTLY: -1 is a real answer, and\n")
	fmt.Fprintf(&sb, " *  folding the two reports \"unknown\" as a confident \"no\". */\n")
	fmt.Fprintf(&sb, "export function %s(input: ArrayBuffer): i32 {\n", funcName)
	fmt.Fprintf(&sb, "  return %s(changetype<usize>(input), <usize>input.byteLength);\n", ffi)
	sb.WriteString("}\n\n")
	return sb.String()
}

// genASFindStub generates a stateless find AS stub.
// The caller passes an offset and receives packed (absStart<<32|absEnd) or -1.
func genASFindStub(importModule, funcName string) string {
	return genASFindStubCounted(importModule, funcName, nil)
}

// genASFindStubCounted is genASFindStub with the max_memory count: the
// iterator's held field, given back by free(). /*ALLOC*/ and /*FREE*/ mark
// where asWithSearchCounted adds the search block; asStripAnchors removes them.
func genASFindStubCounted(importModule, funcName string, mc *memCount) string {
	ffi := "_ffi_" + funcName
	var sb strings.Builder
	fmt.Fprintf(&sb, "@external(\"%s\", \"%s\")\n", importModule, funcName)
	fmt.Fprintf(&sb, "declare function %s(ptr: usize, len: usize, from: usize): i64;\n\n", ffi)
	// An ITERATOR, not a single shot. It was the latter, which left the caller
	// hand-rolling the advance and the empty-match rule out of this comment.
	// Sentinel-based, so nothing is allocated per match: AS nullability is
	// reference-types only, so an object-returning next() would allocate.
	fmt.Fprintf(&sb, `/** Iterator over %[1]s's non-overlapping matches. next() returns the
 *  packed (absStart << 32 | absEnd), -1 when the scan is finished, or
 *  RX_ERR_OUT_OF_MEMORY when the engine gave up and what remains is UNKNOWN.
 *  Unpack with: const start = i32(<u64>packed >> 32), end = i32(<u32>packed); */
export class %[2]s {
  private input: ArrayBuffer;
  private offset: u32;
  private prevEnd: i64 = -1;
  private done: bool = false;
%[5]s  constructor(input: ArrayBuffer, offset: u32) {
    this.input = input;
    this.offset = offset;
  }
  next(): i64 {
    const len = this.input.byteLength;
    /*ALLOC*/
    while (!this.done && this.offset <= u32(len)) {
      // Whole buffer plus a start position: offset bounds where the search
      // begins, it does not truncate what the engine sees behind it, so the
      // returned positions are already absolute.
      const packed = %[3]s(changetype<usize>(this.input), <usize>len, <usize>this.offset);
      if (packed == %[4]d) { this.done = true; return %[4]d; }
      if (packed < 0) { this.done = true; return -1; }
      const start = i64(<u64>packed >> 32);
      const end = i64(<u32>packed);
      // Advance first, so an empty match cannot spin the scan.
      this.offset = u32(end > start ? end : start + 1);
      // Go's FindAllIndex rule: an EMPTY match beginning exactly where the
      // previous REPORTED match ended is suppressed.
      if (start == end && this.prevEnd == start) continue;
      this.prevEnd = end;
      return packed;
    }
    this.done = true;
    return -1;
  }
%[6]s}

/** Starts a scan at offset. */
export function %[1]s(input: ArrayBuffer, offset: u32): %[2]s {
  return new %[2]s(input, offset);
}

`, funcName, asIterTypeName(funcName), ffi, outOfMemory, asHeldField(mc), asFreeMethod(mc))
	return sb.String()
}

// genASGroupsStub generates a stateless capture-groups AS stub.
// Returns the dataStart pointer of a static Int32Array slots buffer, or 0 on no match.
// Slot layout: [g0_start, g0_end, g1_start, g1_end, ...] as i32 values (absolute offsets).
func genASGroupsStub(importModule, funcName, exportName string, numGroups int) string {
	return genASGroupsStubCounted(importModule, funcName, exportName, numGroups, nil)
}

// genASGroupsStubCounted is genASGroupsStub with the max_memory count. Its
// slot buffer is explicit memory, taken at the first next() and given back by
// free().
func genASGroupsStubCounted(importModule, funcName, exportName string, numGroups int, mc *memCount) string {
	ffi := "_ffi_" + exportName
	slotCount := numGroups * 2
	slotsTake := ""
	if mc != nil {
		slotsTake = fmt.Sprintf("      if (!_rxMemTake(%[1]d)) { this.done = true; return RX_ITER_ERROR; }\n      this.held += %[1]d;\n", slotCount*4)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "@external(\"%s\", \"%s\")\n", importModule, exportName)
	fmt.Fprintf(&sb, "declare function %s(ptr: usize, len: usize, out_ptr: usize, from: usize): i32;\n\n", ffi)
	// An ITERATOR, not a single shot, and the slot buffer moved INTO it. The
	// module-level buffer this replaces was not re-entrant: two interleaved
	// scans clobbered each other, and the returned pointer was silently
	// invalidated by the next call.
	//
	// Sentinel-based, so nothing is allocated per match: AS nullability is
	// reference-types only, so an object-returning next() would allocate.
	fmt.Fprintf(&sb, `/** Iterator over %[1]s's non-overlapping capture matches. next() returns a
 *  pointer to THIS iterator's slot buffer, 0 when the scan is finished, or
 *  RX_ITER_ERROR when the engine gave up and what remains is UNKNOWN.
 *
 *  The pointer is valid only until the next next() call — the buffer is
 *  reused — and until free(). Slot layout: [g0_start, g0_end, g1_start, g1_end, ...] as i32,
 *  absolute offsets; group 0 is the whole match, and a group that did not
 *  participate has start = -1. Address a named group with its index constant
 *  and %[1]s_capture. */
export class %[2]s {
  private input: ArrayBuffer;
  private offset: u32;
  private prevEnd: i32 = -1;
  private done: bool = false;
  // The slot buffer: explicit memory (heap.alloc), given back by free().
  private slots: usize = 0;
%[6]s  constructor(input: ArrayBuffer, offset: u32) {
    this.input = input;
    this.offset = offset;
  }
  next(): u32 {
    const len = this.input.byteLength;
    if (this.slots == 0) {
      if (this.done) return 0;
%[7]s      this.slots = heap.alloc(%[8]d);
    }
    /*ALLOC*/
    while (!this.done && this.offset <= u32(len)) {
      memory.fill(this.slots, 0xFF, %[8]d);
      // Whole buffer plus a start position; slots come back absolute.
      const status = %[3]s(
        changetype<usize>(this.input),
        <usize>len,
        this.slots,
        <usize>this.offset,
      );
      if (status == %[5]d) { this.done = true; return RX_ITER_ERROR; }
      if (status < 0) {
        // Terminal, not "try the next position": the groups
        // export has SCAN-FROM semantics in both wrapper arms, so a negative
        // result means there is no match at or after offset. The
        // advance-by-one retry this replaced re-scanned the tail once per
        // remaining byte.
        this.done = true;
        return 0;
      }
      const start = load<i32>(this.slots);
      const end = load<i32>(this.slots, 4) >= 0 ? load<i32>(this.slots, 4) : start;
      this.offset = u32(end > start ? end : start + 1);
      // Go's FindAllSubmatchIndex rule: suppress an EMPTY match beginning
      // exactly where the previous reported match ended.
      if (start == end && this.prevEnd == start) continue;
      this.prevEnd = end;
      return u32(this.slots);
    }
    this.done = true;
    return 0;
  }
%[9]s}

/** Starts a scan at offset. */
export function %[1]s(input: ArrayBuffer, offset: u32): %[2]s {
  return new %[2]s(input, offset);
}

`, funcName, asIterTypeName(funcName), ffi, slotCount, outOfMemory, asHeldField(mc), slotsTake, slotCount*4,
		strings.Replace(asFreeMethod(mc), "    /*FREE*/\n", "    if (this.slots != 0) { heap.free(this.slots); this.slots = 0; }\n    /*FREE*/\n", 1))

	// <FUNC>_GROUPS and <func>_capture: captures are addressed by arithmetic —
	// load<i32>(slots + 8*g) twice and hand-roll a UTF-8 decode. These make
	// bounds-checking and looping over all groups possible at all. Named
	// groups reach the same slots through the index constants
	// genASGroupIndexConsts emits; AS used to have no named
	// access at all, because `named_groups_func` was rejected here.
	//
	// _capture takes `input` again ON PURPOSE: the slots are offsets, so
	// decoding needs the buffer. A stub that remembered the last input would
	// be exactly the mutable-static pattern the C stub's caller-owned scanner removed, and would
	// break the moment two scans interleave. The raw offsets stay reachable,
	// so this is additive.
	fmt.Fprintf(&sb, "export const %s_GROUPS: i32 = %d;\n\n", toUpperIdent(funcName), numGroups)
	fmt.Fprintf(&sb, "/** Decoded text of capture group g (0 = whole match) from a slots pointer\n"+
		" *  returned by %s, or null when the group did not participate OR g is out\n"+
		" *  of range. Those are different errors and this return does not\n"+
		" *  distinguish them: an empty capture is legal, so the empty string cannot\n"+
		" *  separate them either, and %s_GROUPS lets a caller bound-check without\n"+
		" *  calling. */\n", funcName, toUpperIdent(funcName))
	fmt.Fprintf(&sb, "export function %s_capture(input: ArrayBuffer, slots: u32, g: i32): string | null {\n", funcName)
	fmt.Fprintf(&sb, "  if (slots == 0 || g < 0 || g >= %s_GROUPS) return null;\n", toUpperIdent(funcName))
	sb.WriteString("  const s = load<i32>(usize(slots) + usize(8 * g));\n")
	sb.WriteString("  const e = load<i32>(usize(slots) + usize(8 * g + 4));\n")
	sb.WriteString("  if (s < 0 || e < s) return null;\n")
	sb.WriteString("  return String.UTF8.decode(input.slice(s, e));\n")
	sb.WriteString("}\n\n")
	return sb.String()
}

// asABIParam spells one set-ABI parameter in AssemblyScript. set_stub.go's
// descriptor decides WHICH parameters a capability takes and in what order;
// this decides only how each is written.
func asABIParam(p abiParam) string {
	switch p {
	case abiInputPtr:
		return "ptr: usize"
	case abiInputLen:
		return "len: i32"
	case abiFrom:
		return "from: i32"
	case abiScratchPtr:
		return "scratch: usize"
	case abiBitmapPtr, abiTuplePtr:
		return "out: usize"
	case abiOutCap:
		return "cap: i32"
	case abiCursor:
		return "cursor: i64"
	}
	panic("generate: unknown abiParam")
}

func asABIRet(r abiRet) string {
	if r == abiRetI64 {
		return "i64"
	}
	return "i32"
}

// genASGroupIndexConsts emits name→index addressing for a groups function.
// Replaces the retired `named_groups_func`, which AS rejected
// outright — so this is named access AssemblyScript never had.
//
// Flat constants rather than JS/TS's single frozen object: AS has no
// `as const`, and its object support is heavier than a handful of i32s. Names
// follow the config's casing, not AS's.
func genASGroupIndexConsts(funcName string, numGroups int, namedGroups map[string]int) string {
	if len(namedGroups) == 0 {
		return ""
	}
	names := groupNameSlots(numGroups, namedGroups)

	var sb strings.Builder
	fmt.Fprintf(&sb, "/** Index of each NAMED capture group of %s, for use with %s_capture\n"+
		" *  and with the slot arithmetic. Index 0 is the whole match; unnamed groups\n"+
		" *  have no constant and are addressed by number. */\n", funcName, funcName)
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&sb, "export const %s: i32 = %d;\n", derivedConstName(funcName, name), idx)
	}
	sb.WriteString("\n")

	indexFn := derivedFuncName(funcName, "index")
	fmt.Fprintf(&sb, "/** Index of the capture group called `name`, or -1 if this pattern has no\n"+
		" *  group of that name. The constants above cover a name known at compile\n"+
		" *  time; this is for one chosen at runtime. An EMPTY name is never found:\n"+
		" *  a pattern may hold several unnamed groups, so \"\" identifies nothing. */\n"+
		"export function %s(name: string): i32 {\n", indexFn)
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&sb, "  if (name == %q) return %d;\n", name, idx)
	}
	sb.WriteString("  return -1;\n}\n\n")

	namesFn := derivedFuncName(funcName, "names")
	fmt.Fprintf(&sb, "/** Capture-group names ALIGNED WITH INDICES: entry i names the group at\n"+
		" *  index i and is \"\" where it has no name, index 0 included. */\n"+
		"export function %s(): string[] {\n  return [", namesFn)
	for i, name := range names {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%q", name)
	}
	sb.WriteString("];\n}\n\n")
	return sb.String()
}

// asIterTypeName is the class an AS iterator uses. It follows the config's
// casing like every other derived symbol; the Iter suffix is the only part
// this generator chooses.
func asIterTypeName(funcName string) string {
	return derivedFuncName(funcName, "iter")
}
