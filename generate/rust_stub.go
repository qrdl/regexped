package generate

import (
	"fmt"
	"github.com/qrdl/regexped/compile"
	"os"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// rustStub generates a Rust stub file for all regexp entries and sets in cfg.
// out is the full output path or "-" for stdout.
func rustStub(cfg config.BuildConfig, out string) error {
	sizes := searchSizesFor(cfg)
	mc := memCountFor(cfg)
	singleInner, err := genRustStubsInnerCounted(cfg.Patterns, cfg.ImportModule, sizes, mc)
	if err != nil {
		return fmt.Errorf("generate Rust stub: %w", err)
	}
	setInner := genRustSetInnerCounted(cfg, sizes, mc)
	if singleInner == "" && strings.Contains(setInner, "SearchBlock") {
		// The block type and the notes helper ride with the single-pattern
		// part, which a sets-only config does not have. Keyed on the TYPE, not
		// on a call to the notes helper: a set whose blocks keep only a
		// Backtracking budget (a merged build gives them no memo) names the
		// type and calls nothing.
		setInner = rustSearchPreamble(cfg.ImportModule, mc) + setInner
	}
	allInner := singleInner + setInner
	if allInner == "" {
		return nil
	}
	allInner = rustCountPreamble(mc) + allInner
	// `pub mod` is a Rust IDENTIFIER, so it takes rust_module; the
	// #[link(wasm_import_module = …)] inside keeps the WIRE name. Both default
	// to import_module, so a config setting neither is unchanged.
	errs := rustErrorPreamble()
	if cfg.AnyStreaming() {
		errs = rustStreamErrorPreamble(true, cfg)
	}
	combined := lineCommentHeader + "\n" + wrapRustModule(errs+allInner, cfg.RustModuleName())
	if out == "-" {
		_, err := os.Stdout.WriteString(combined)
		return err
	}
	return writeStub(out, []byte(combined))
}

// genRustSetInner generates Rust wrappers for all sets in cfg.
// Returns unindented content for placement INSIDE
// pub mod <importModule>.
//
// `find` is iterator-only and yields individual SetMatch values; the
// iterator owns the reusable tuple buffer and, for a gated set, the gate
// array, so gates never appear in the public surface. Every buffer is
// declared in terms of the emitted <SET>_PATTERN_COUNT constant.
func genRustSetInner(cfg config.BuildConfig) string {
	return genRustSetInnerSized(cfg, nil)
}

// genRustSetInnerSized is genRustSetInner with each set's split member
// search blocks (search_stub.go); nil sizes means none.
func genRustSetInnerSized(cfg config.BuildConfig, sizes map[string]compile.SearchSize) string {
	return genRustSetInnerCounted(cfg, sizes, nil)
}

// genRustSetInnerCounted is genRustSetInnerSized with the max_memory count
// (memcount.go); nil mc means none.
func genRustSetInnerCounted(cfg config.BuildConfig, sizes map[string]compile.SearchSize, mc *memCount) string {
	if !hasSetExports(cfg) {
		return ""
	}
	var out strings.Builder
	out.WriteString(rustSetMatchType())
	shapes := newSetShapes(cfg)
	for setIdx, s := range cfg.Sets {
		n := patternsInSet(s, cfg)
		konst := screamingCase(s.Name) + "_PATTERN_COUNT"
		idN := idSpaceSize(s, cfg)
		idKonst := screamingCase(s.Name) + "_ID_SPACE"
		wide := shapes.wideAll(setIdx)

		fmt.Fprintf(&out, "/// Number of patterns in set %q. Sizes the match buffer: `find` can\n/// report at most this many matches at one position.\npub const %s: usize = %d;\n\n", s.Name, konst, n)
		fmt.Fprintf(&out, "/// One past the largest pattern id set %q can report. Pattern ids index\n/// `patterns:` (then the set's own `regexps:`), so a set holding a few late-declared\n/// patterns has a small count and a large id space. Everything indexed BY an\n/// id — the gate array, the `_all` bitmask — is sized from this.\npub const %s: usize = %d;\n\n", s.Name, idKonst, idN)

		if s.Streaming.On {
			// A streaming set's capabilities are all streams (rust_stream.go).
			for _, c := range s.Capabilities() {
				src, err := genRustSetStream(cfg.ImportModule, c.Field, c.Name, sizes[c.Name].Stream, mc)
				if err != nil {
					src = "compile_error!(\"" + err.Error() + "\");\n"
				}
				out.WriteString(src)
			}
			continue
		}
		fmt.Fprintf(&out, "#[link(wasm_import_module = %q)]\nunsafe extern \"C\" {\n", cfg.ImportModule)
		// Parameter lists come from the ONE descriptor in set_stub.go; only
		// the Rust spelling of each is decided here.
		for _, capability := range setCapabilities(s, cfg, wide) {
			fmt.Fprintf(&out, "    #[link_name = %q]\n    fn ffi_%s(%s) -> %s;\n",
				capability.Export, capability.Export,
				capability.render(rustABIParam, ", "), rustABIRet(capability.Ret))
		}
		out.WriteString("}\n\n")

		if s.MatchAny != "" {
			fmt.Fprintf(&out, `/// Returns the id of SOME pattern matching the whole input, or None.
/// A set is unordered, so which id you get is unspecified when several match.
///
/// # Errors
/// Err(Error::OutOfMemory) if the search could not get the memory it needed: the engine
/// cannot tell whether the input matches, so Ok(None) — a definite "no" —
/// would be a lie.
pub fn %s(input: &[u8]) -> Result<Option<i32>> {
    let r = unsafe { ffi_%s(input.as_ptr(), input.len() as i32) };
    // Tested EXACTLY, not as "negative": -1 is a real answer (nothing matched)
    // and the sentinel means the engine gave up. Folding the two — which this
    // did — turns "unknown" into a confident "no".
    if r == %d { return Err(Error::OutOfMemory); }
    if r < 0 { Ok(None) } else { Ok(Some(r)) }
}

`, s.MatchAny, s.MatchAny, outOfMemory)
		}
		if s.MatchAll != "" {
			fmt.Fprintf(&out, "/// Yields the id of every pattern matching the whole input.\n"+
				"///\n"+
				"/// An iterator rather than a `Vec`: the ABI hands back a bitmap whose set\n"+
				"/// bits can be yielded lazily with nothing materialised, so a caller who\n"+
				"/// stops early allocates nothing. `.collect()` gives you a Vec.\n"+
				"pub fn %s(input: &[u8]) -> Result<impl Iterator<Item = i32> + '_> {\n", s.MatchAll)
			if wide {
				fmt.Fprintf(&out, `    let mut bits = [0u8; (%s + 7) / 8];
%s    let n = unsafe { ffi_%s(input.as_ptr(), input.len() as i32, bits.as_mut_ptr()) };
%s    // The wide form returns a COUNT, so -2 can only be the sentinel: a
    // member's Backtracking probe gave up, and the bitmap is unknown, not empty.
    if n == %d { return Err(Error::OutOfMemory); }
    Ok((0..%s as i32).filter(move |k| bits[(*k / 8) as usize] & (1u8 << (*k %% 8)) != 0))
}

`, idKonst, rustCallTake(mc, (idN+7)/8), s.MatchAll, rustCallGive(mc, (idN+7)/8), outOfMemory, idKonst)
			} else {
				fmt.Fprintf(&out, `    let raw = unsafe { ffi_%s(input.as_ptr(), input.len() as i32) };
    // NO overflow sentinel here: the narrow form's return IS the bitmask, so
    // every 64-bit value is a legal answer. -2 is 0xFFFF_FFFF_FFFF_FFFE — ids
    // 1..63 matched and id 0 did not — which a sentinel test would report as
    // an engine failure. The real sentinel cannot reach this form at all:
    // wideAllForm picks the wide form for any set with a Backtracking member.
    let mask = raw as u64;
    Ok((0..%s as i32).filter(move |k| mask & (1u64 << k) != 0))
}

`, s.MatchAll, idKonst)
			}
		}
		if s.ScanAny != "" {
			fmt.Fprintf(&out, "/// Returns one pattern id that matches somewhere at or after `from`, or\n"+
				"/// None. Which id you get is unspecified when several patterns match; it\n"+
				"/// names a genuinely matching pattern, and no position is reported.\n"+
				"///\n"+
				"/// # Errors\n"+
				"/// Err(Error::OutOfMemory) if the search could not get the memory it\n"+
				"/// needed: the\n"+
				"/// engine cannot tell whether the input matches, so Ok(None) — a definite\n"+
				"/// \"no\" — would be a lie.\n"+
				`pub fn %s(input: &[u8], offset: usize) -> Result<Option<i32>> {
    let r = unsafe { ffi_%s(input.as_ptr(), input.len() as i32, offset as i32) };
    // -1 is a legitimate "no match", so the sentinel has to be tested for
    // exactly rather than folded into the r < 0 test below.
    if r == %d { return Err(Error::OutOfMemory); }
    if r < 0 { return Ok(None); }
    Ok(Some(r))
}

`, s.ScanAny, s.ScanAny, outOfMemory)
		}
		if s.ScanAll != "" {
			fmt.Fprintf(&out, "/// Yields the id of every pattern matching somewhere at or after `offset`.\n"+
				"/// See match_all for why this is an iterator.\n"+
				"pub fn %s(input: &[u8], offset: usize) -> Result<impl Iterator<Item = i32> + '_> {\n", s.ScanAll)
			if wide {
				fmt.Fprintf(&out, `    let mut bits = [0u8; (%s + 7) / 8];
%s    let n = unsafe { ffi_%s(input.as_ptr(), input.len() as i32, offset as i32, bits.as_mut_ptr()) };
%s    // The wide form returns a COUNT, so -2 can only be the sentinel: the
    // bitmap is then unknown, not empty.
    if n == %d { return Err(Error::OutOfMemory); }
    Ok((0..%s as i32).filter(move |k| bits[(*k / 8) as usize] & (1u8 << (*k %% 8)) != 0))
}

`, idKonst, rustCallTake(mc, (idN+7)/8), s.ScanAll, rustCallGive(mc, (idN+7)/8), outOfMemory, idKonst)
			} else {
				fmt.Fprintf(&out, `    let raw = unsafe { ffi_%s(input.as_ptr(), input.len() as i32, offset as i32) };
    // NO overflow sentinel here: the narrow form's return IS the bitmask, so
    // every 64-bit value is a legal answer. -2 is 0xFFFF_FFFF_FFFF_FFFE — ids
    // 1..63 matched and id 0 did not — which a sentinel test would report as
    // an engine failure. The real sentinel cannot reach this form at all:
    // wideAllForm picks the wide form for any set with a Backtracking member.
    let mask = raw as u64;
    Ok((0..%s as i32).filter(move |k| mask & (1u64 << k) != 0))
}

`, s.ScanAll, idKonst)
			}
		}
		if s.Find != "" {
			iterName := iterTypeName(s.Find)
			// Every set with `find` owns a gate array, overlapping included
			//, so this is unconditional.
			gateSlots := idN
			// A set big enough to make the iterator a heavy VALUE holds its
			// arrays behind a Box instead; small sets keep the inline arrays
			// and the zero-allocation scan. Both shapes deref to a slice, so
			// only the declarations and the initialisers differ.
			boxed := boxSetBuffers(n, gateSlots)
			bufField := "    buf: [[i32; 3]; " + konst + "],\n"
			bufInit := " buf: [[0; 3]; " + konst + "],"
			allocDoc := ""
			if boxed {
				bufField = "    buf: Box<[[i32; 3]]>,\n"
				bufInit = " buf: vec![[0; 3]; " + konst + "].into_boxed_slice(),"
				allocDoc = "///\n/// This set is large enough that the buffer would be a heavy value to\n/// move, so it is heap-allocated once when the iterator is created. Small\n/// sets keep it inline and allocate nothing.\n"
			}
			gateField := "    gates: [u32; " + idKonst + "],\n"
			gateInit := " gates: [0u32; " + idKonst + "],"
			if boxed {
				gateField = "    gates: Box<[u32]>,\n"
				gateInit = " gates: vec![0u32; " + idKonst + "].into_boxed_slice(),"
			}
			// The SCRATCH DESCRIPTOR the export takes in place of a bare gate
			// pointer: magic, gate pointer, and the answer cache — the region
			// reserved below for a cache-eligible overlapping set, zero
			// otherwise.
			//
			// Filled immediately before EACH call rather than once at
			// construction, because field 1 is a pointer into `self`: an
			// iterator that was moved after construction would otherwise carry
			// a stale address. Four stores against a call that walks the input.
			blocks := sizes[s.Find].Blocks
			if len(blocks) == 0 {
				gateField += "    scratch: [u32; 4],\n"
				gateInit += " scratch: [0u32; 4],"
			} else {
				// The split members' search blocks, one per member, and their
				// notes once a member's search arms: named by the descriptor's
				// fifth field (abi.FindScratchMagicBlocks). Boxed in a Vec, so
				// moving the iterator does not move them under the module.
				gateField += "    scratch: [u32; 6],\n" +
					"    /// The set's search blocks and, once one arms, its notes.\n" +
					"    blocks: Vec<SearchBlock>,\n" +
					"    // Holds the allocations the blocks point at; a set whose blocks\n" +
					"    // keep no notes never touches it.\n" +
					"    #[allow(dead_code)]\n    notes: Vec<Vec<u8>>,\n"
				gateInit += fmt.Sprintf(" scratch: [0u32; 6], blocks: (0..%[1]d).map(|_| SearchBlock([0; %[2]d])).collect(), notes: vec![Vec::new(); %[1]d],",
					len(blocks), abi.SearchBlockBytes)
				if blocksBTMemo(blocks) {
					gateField += "    /// A tripped Backtracking block's memo.\n    #[allow(dead_code)]\n    btmemos: Vec<Vec<u8>>,\n"
					gateInit += fmt.Sprintf(" btmemos: vec![Vec::new(); %d],", len(blocks))
				}
			}
			cacheField, cacheInit, cachePlan, cacheWanted := "", "", "", ""
			cacheArgs := "0, 0"
			if sh := shapes.cacheShape(setIdx); sh.Offered() {
				consts := overlapCacheConstsFor(sh)
				// The CHECKPOINTED answer cache. Without one an overlapping
				// drive is quadratic — every start position walks to its own
				// extent — and `find` reads a cache exactly as the batching
				// entry does, so there is no reason for this iterator to
				// decline it.
				//
				// Owned by the iterator and dropped with it, which is what
				// `init`/`free` are in a language that has both. It is sized
				// ONCE at construction because the input length is fixed for
				// the life of a scan; the stride is written into the header
				// here, and it is the one field the caller owns, because the
				// caller is what sized the allocation from it.
				//
				// This arithmetic MUST match config.SetOverlapCheckpoint*: the
				// sweep validates the stride it is handed and reports a header
				// it cannot make sense of.
				cacheField = "    cache: Vec<u32>,\n"
				planFn := fmt.Sprintf("rx_%s_cache_plan_", s.Find)
				cacheInit = fmt.Sprintf("#[allow(non_snake_case)]\nfn %s(input: &[u8]) -> (u64, u64) {\n            let m = (input.len() + 1) as u64;\n", planFn)
				if sh.Eligible {
					cacheInit += fmt.Sprintf(`            let row = %[5]d as u64;
            let cell = %[6]d as u64;
            let single = %[3]d + cell + 4 + m * row;
            let k = if single <= %[4]d {
                m
            } else {
                let mut k = ((m as f64) * (%[1]d as f64) * 4.0 / (row as f64)).sqrt() as u64;
                if k < 16 { k = 16; }
                if k > m { k = m; }
                k
            };
            let nb = m.div_ceil(k);
            let bytes = %[3]d + nb * cell + 4 + k * row;
`, consts.Cells, sh.Patterns, consts.Hdr, consts.Max,
						consts.Row, consts.Cell)
				} else {
					// No answer cache, only the program sweep's part: the
					// cache's is its bare header.
					cacheInit += fmt.Sprintf("            let k: u64 = 1;\n            let bytes: u64 = %d;\n", consts.Hdr)
				}
				// The cache's own part, spelled by the text above: what the
				// grant falls back to when the whole region, with a program
				// sweep's part, cannot be had.
				onlyFn := fmt.Sprintf("rx_%s_cache_only_", s.Find)
				cacheOnly := ""
				if sh.SweepCells > 0 {
					cacheOnly = strings.Replace(cacheInit,
						"fn "+planFn+"(input: &[u8]) -> (u64, u64) {", "fn "+onlyFn+"(input: &[u8]) -> u64 {", 1) +
						"            let _ = (k, m);\n            bytes\n}\n\n"
				}
				fits := fmt.Sprintf("bytes > %d", consts.Max)
				if sh.SweepCells > 0 {
					cacheInit += fmt.Sprintf("            let fits = bytes <= %d;\n", consts.Max)
					fits = "!fits"
					// The program sweep's part, after the cache's, checkpointed
					// by the same formula over its own geometry.
					cacheInit += fmt.Sprintf(`            let bytes = {
                let srow = %[3]d as u64;
                let scell = %[4]d as u64;
                let mut sk = m;
                if %[1]d + scell + 4 + m * srow > %[2]d {
                    sk = ((m as f64) * (%[5]d as f64) * 4.0 / (srow as f64)).sqrt() as u64;
                    if sk < 16 { sk = 16; }
                    if sk > m { sk = m; }
                }
                let sb = %[1]d + m.div_ceil(sk) * scell + 4 + sk * srow;
                if sb <= %[2]d { ((bytes + 7) & !7) + sb } else { bytes }
            };
`, consts.Hdr, consts.Max, sh.SweepRow, sh.SweepCells*4+4, sh.SweepCells)
				}
				cacheInit += fmt.Sprintf("            if %s { (0, 0) } else { (bytes, k) }\n}\n\n", fits)
				// The plan is a function of its own because it is spelled twice
				// over: the iterator's construction, and the moment the module
				// asks for the region.
				// Its lines were spelled for the iterator's initialiser, eight
				// columns deeper than a function body.
				cachePlan = strings.ReplaceAll(cacheInit+cacheOnly, "\n            ", "\n    ")
				// LAZY: the iterator starts with the header alone, its lazy
				// word set, and the module answers abi.OverlapCacheWanted, with
				// nothing delivered, at the call where it would start using the
				// region. Most drives never get there, and an eager region was
				// 12 bytes per input byte allocated — infallibly — for every
				// overlapping scan.
				cacheInit = fmt.Sprintf(` cache: {
            let (bytes, k) = %[1]s(input);
            if bytes == 0 {
                Vec::new()
            } else {
                let mut v = vec![0u32; %[2]d];
                v[%[3]d] = k as u32;
                v[%[4]d] = %[5]d;
                v
            }
        },`, planFn, config.SetOverlapCheckpointHeaderBytes/4, config.SetOverlapHdrStrideOff/4,
					config.SetOverlapHdrLazyOff/4, uint32(abi.OverlapCacheLazy))
				// The region, allocated FALLIBLY: one that cannot be had leaves
				// the header alone with its lazy word cleared, and the module
				// then walks — the same answers, slower — where an infallible
				// allocation aborted the program. Either way the call is made
				// again, and the module never asks twice.
				reserve := `                let words = (%[2]s(self.input).0 as usize).div_ceil(4);
                let mut v: Vec<u32> = Vec::new();
                if v.try_reserve_exact(words).is_ok() {`
				if sh.SweepCells > 0 {
					reserve = `                let mut words = (%[2]s(self.input).0 as usize).div_ceil(4);
                let mut v: Vec<u32> = Vec::new();
                let mut had = v.try_reserve_exact(words).is_ok();
                if !had {
                    // The whole cannot be had: the cache's own part alone, and
                    // the module runs without the program sweep.
                    let only = (%%[4]s(self.input) as usize).div_ceil(4);
                    if only < words && v.try_reserve_exact(only).is_ok() {
                        words = only;
                        had = true;
                    }
                }
                if had {`
				}
				cacheWanted = fmt.Sprintf(`            // %[1]d: the module would start using the answer cache now and
            // delivered nothing; hand the whole region over, the cache's own
            // part when the whole cannot be had, or none.
            if n == %[1]d {
`+reserve+`
                    v.extend_from_slice(&self.cache);
                    v.resize(words, 0);
                    v[%[3]d] = 0;
                    self.cache = v;
                } else {
                    self.cache[%[3]d] = 0;
                }
                continue;
            }
`, abi.OverlapCacheWanted, planFn, config.SetOverlapHdrLazyOff/4)
				cacheWanted = strings.ReplaceAll(cacheWanted, "%[4]s", onlyFn)
				if mc != nil {
					cacheWanted = rustCountCache(cacheWanted)
				}
				cacheArgs = "if self.cache.is_empty() { 0 } else { self.cache.as_mut_ptr() as u32 }, " +
					"(self.cache.len() * 4) as u32"
			}
			gateField += cacheField
			gateInit += cacheInit
			takeFixed := ""
			if mc != nil {
				gateField += "    /// Bytes this iterator holds on the max_memory count; 0 before its first call.\n    held: u64,\n"
				gateInit += " held: 0,"
				fixed := 4*gateSlots + 12*n + 16
				if len(blocks) > 0 {
					fixed = 4*gateSlots + 12*n + 24 + len(blocks)*abi.SearchBlockBytes
				}
				// The cache's header, when the plan gave one, is held from
				// construction; counted with the rest at the first call.
				takeFixed = fmt.Sprintf("            if self.held == 0 {\n"+
					"                let fixed = %d + %s;\n"+
					"                if !rx_take(fixed) { self.done = true; return Some(Err(Error::OutOfMemory)); }\n"+
					"                self.held = fixed;\n            }\n", fixed, rustCacheHeldExpr(cacheField != ""))
			}
			gateArg := "{ self.scratch = [" + fmt.Sprint(abi.FindScratchMagic) +
				"u32, self.gates.as_mut_ptr() as u32, " + cacheArgs + "]; self.scratch.as_mut_ptr() }, "
			afterCall, failCheck := "", ""
			if len(blocks) > 0 {
				gateArg = "{ self.scratch = [" + fmt.Sprint(abi.FindScratchMagicBlocks) +
					"u32, self.gates.as_mut_ptr() as u32, " + cacheArgs + ", self.blocks.as_mut_ptr() as u32, " +
					fmt.Sprint(len(blocks)) + "]; self.scratch.as_mut_ptr() }, "
				heldArg := ""
				if mc != nil {
					heldArg = ", &mut self.held"
				}
				for k, sz := range blocks {
					if sz.NotesBytes > 0 {
						afterCall += fmt.Sprintf("            if let Err(e) = search_notes(&mut self.blocks[%d], &mut self.notes[%d], self.input.len(), %d%s) {\n"+
							"                self.failed.get_or_insert(e);\n            }\n", k, k, sz.NotesBytes, heldArg)
					}
					if sz.BTMemoBytes > 0 {
						afterCall += fmt.Sprintf("            if let Err(e) = search_btmemo(&mut self.blocks[%d], &mut self.btmemos[%d], self.input.len(), %d%s) {\n"+
							"                self.failed.get_or_insert(e);\n            }\n", k, k, sz.BTMemoBytes, heldArg)
					}
				}
				if afterCall != "" {
					// Notes or a memo that could not be had: returned before the
					// NEXT call, so the matches of the call that asked are delivered.
					gateField += "    failed: Option<Error>,\n"
					gateInit += " failed: None,"
					failCheck = "            if let Some(e) = self.failed.take() { self.done = true; return Some(Err(e)); }\n"
				}
			}
			gateDoc := " and a zeroed gate array"
			out.WriteString(cachePlan)
			fmt.Fprintf(&out, `/// Iterator over the set's matches. It owns a reusable tuple buffer%s,
/// refills at each matching position and yields that position's matches one
/// at a time before advancing. Dropping and re-creating it restarts the scan.
%spub struct %s<'a> {
    input: &'a [u8],
    from: i32,
    done: bool,
%s%s    count: i32,
    idx: i32,
}

impl<'a> Iterator for %s<'a> {
    type Item = Result<SetMatch>;
    fn next(&mut self) -> Option<Result<SetMatch>> {
        loop {
            if self.idx < self.count {
                let tuple = self.buf[self.idx as usize];
                self.idx += 1;
                return Some(Ok(SetMatch {
                    pattern_id: tuple[0],
                    start: tuple[1] as usize,
                    end: tuple[2] as usize,
                }));
            }
%s            if self.done { return None; }
%s            let n = unsafe {
                ffi_%s(self.input.as_ptr(), self.input.len() as i32, self.from,
                    %sself.buf.as_mut_ptr() as *mut i32, %s as i32)
            };
%s            // Before the scan-finished test: -2 means the engine gave up and
            // does not know, so ending iteration here would report success.
            if n == %d { self.done = true; return Some(Err(Error::OutOfMemory)); }
            // And -4 the same way: the answer cache's header is malformed, so
            // the drive is not finished and cannot say what is left.
            if n == %d { self.done = true; return Some(Err(Error::MalformedCache)); }
            // And -6: the offset went below where the answer cache was built.
            if n == %d { self.done = true; return Some(Err(Error::OutOfOrder)); }
            if n <= 0 { self.done = true; return None; }
%s            // The buffer is sized at the set's pattern count, the exact worst
            // case for a single position, so n can never exceed it.
            self.count = n;
            self.idx = 0;
            // Every tuple in one call shares a start; resume one past it.
            self.from = self.buf[0][1] + 1;
        }
    }
}

`, gateDoc, allocDoc, iterName, gateField, bufField, iterName, failCheck, takeFixed, s.Find, gateArg, konst,
				cacheWanted, outOfMemory, malformedCache, outOfOrder, afterCall)
			fmt.Fprintf(&out, "impl std::iter::FusedIterator for %s<'_> {}\n\n", iterName)
			if mc != nil {
				fmt.Fprintf(&out, "impl Drop for %s<'_> {\n    fn drop(&mut self) {\n        rx_give(self.held);\n    }\n}\n\n", iterName)
			}
			fmt.Fprintf(&out, "/// Starts a scan at `offset`. Each step yields one match.\n"+
				"///\n"+
				"/// # Errors\n"+
				"/// An item is Err(Error::OutOfMemory) if the search could not get the\n"+
				"/// memory it needed: the\n"+
				"/// engine cannot tell whether more matches exist, so simply ending\n"+
				"/// iteration would be a lie. The iterator is fused, so it yields nothing\n"+
				"/// after that.\n"+
				`pub fn %s(input: &[u8], offset: usize) -> %s<'_> {
    %s { input, from: offset as i32, done: false,%s%s count: 0, idx: 0 }
}

`, s.Find, iterName, iterName, gateInit, bufInit)
		}
	}
	out.WriteString(rustPatternNameFns(cfg))
	return out.String()
}

// rustPatternNameFns is every `emit_name_map: true` lookup, one per set,
// shared verbatim with the component stub: it maps pattern ids to names and
// has nothing to do with the output kind.
func rustPatternNameFns(cfg config.BuildConfig) string {
	var out strings.Builder
	for _, s := range nameMapSets(cfg) {
		fmt.Fprintf(&out, "/// `%s` %s\n", config.SetPatternNameFunc(s.Name, "rust"), nameMapDoc(s))
		fmt.Fprintf(&out, "pub fn %s(id: i32) -> &'static str {\n    match id {\n", config.SetPatternNameFunc(s.Name, "rust"))
		for _, m := range namedMembers(s, cfg) {
			fmt.Fprintf(&out, "        %d => %q,\n", m.ID, m.Entry.Name)
		}
		out.WriteString("        _ => \"\",\n    }\n}\n\n")
	}
	return out.String()
}

// genRustStubsInner generates the unindented inner content for single-pattern stubs
// (without the pub mod wrapper). Returns "" when there is nothing to emit.
func genRustStubsInner(entries []config.PatternEntry, importModule string) (string, error) {
	return genRustStubsInnerSized(entries, importModule, nil)
}

// genRustStubsInnerSized is genRustStubsInner with each export's search block
// (search_stub.go); nil sizes means none.
func genRustStubsInnerSized(entries []config.PatternEntry, importModule string, sizes map[string]compile.SearchSize) (string, error) {
	return genRustStubsInnerCounted(entries, importModule, sizes, nil)
}

// genRustStubsInnerCounted is genRustStubsInnerSized with the max_memory count
// (memcount.go); nil mc means none.
func genRustStubsInnerCounted(entries []config.PatternEntry, importModule string, sizes map[string]compile.SearchSize, mc *memCount) (string, error) {
	var bodyParts []string
	if anySearchBlock(sizes) {
		bodyParts = append(bodyParts, rustSearchPreamble(importModule, mc))
	}
	for _, re := range entries {
		body, err := genRustStubsForEntrySized(re, importModule, sizes, mc)
		if err != nil {
			return "", err
		}
		if body != "" {
			bodyParts = append(bodyParts, body)
		}
	}
	if len(bodyParts) == 0 || (len(bodyParts) == 1 && anySearchBlock(sizes)) {
		return "", nil
	}
	return strings.TrimRight(strings.Join(bodyParts, ""), "\n") + "\n", nil
}

// wrapRustModule wraps inner (unindented) content in pub mod <moduleName> { }.
// Each non-empty line is indented by 4 spaces.
func wrapRustModule(inner, moduleName string) string {
	var out strings.Builder
	fmt.Fprintf(&out, "pub mod %s {\n", moduleName)
	for _, line := range strings.Split(strings.TrimRight(inner, "\n"), "\n") {
		if line == "" {
			out.WriteString("\n")
		} else {
			fmt.Fprintf(&out, "    %s\n", line)
		}
	}
	out.WriteString("}\n")
	return out.String()
}

// genRustStubFile is kept for backward compatibility with tests.
func genRustStubFile(entries []config.PatternEntry, importModule string) (string, error) {
	inner, err := genRustStubsInner(entries, importModule)
	if err != nil || inner == "" {
		return "", err
	}
	return lineCommentHeader + "\n" + wrapRustModule(inner, importModule), nil
}

// genRustStubsForEntrySized generates the Rust stub content for a single
// entry, with each export's search block; nil sizes means none.
func genRustStubsForEntrySized(re config.PatternEntry, importModule string, sizes map[string]compile.SearchSize, mc *memCount) (string, error) {
	var out string
	written := false

	if re.Streaming.On {
		consts := ""
		if re.GroupsFunc != "" {
			numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
			if err != nil {
				return "", err
			}
			consts = genRustGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
		}
		for _, f := range []string{re.MatchFunc, re.FindFunc, re.GroupsFunc} {
			if f == "" {
				continue
			}
			src, err := genRustStream(re, f, importModule, sizes[f].Stream, mc)
			if err != nil {
				return "", err
			}
			out += src
			written = true
		}
		out += consts
		re.MatchFunc, re.FindFunc, re.GroupsFunc = "", "", ""
	}
	if re.MatchFunc != "" {
		out += genRustMatchStub(importModule, re.MatchFunc)
		written = true
	}
	if re.FindFunc != "" {
		sz := sizes[re.FindFunc]
		src := rustWithSearch(genRustFindIterStub(importModule, re.FindFunc), re.FindFunc,
			iterTypeName(re.FindFunc), sz, false)
		out += rustWithCount(src, re.FindFunc, iterTypeName(re.FindFunc), searchFixedBytes(sz), sz, mc, false)
		written = true
	}
	if re.GroupsFunc != "" {
		numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
		if err != nil {
			return "", err
		}
		sz := sizes[re.GroupsFunc]
		src := rustWithSearch(genRustGroupsIterStub(importModule, re.GroupsFunc, re.GroupsExportName(), true, numGroups),
			re.GroupsExportName(), iterTypeName(re.GroupsFunc), sz, true)
		out += rustWithCount(src, re.GroupsExportName(), iterTypeName(re.GroupsFunc), searchFixedBytes(sz)+numGroups*2*4, sz, mc, true)
		out += genRustGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
		written = true
	}

	if !written {
		return "", nil
	}
	return out, nil
}

// iterTypeName derives a unique Rust type name for an iterator from the function name.
// "find_github_token" → "FindGithubTokenIter"
func iterTypeName(funcName string) string {
	var b strings.Builder
	upper := true
	for _, c := range funcName {
		if c == '_' {
			upper = true
			continue
		}
		if upper {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			upper = false
		}
		b.WriteRune(c)
	}
	b.WriteString("Iter")
	return b.String()
}

// genRustMatchStub generates an anchored-match stub.
// The WASM export is named funcName; the internal FFI binding uses the ffi_ prefix
// to avoid a name collision with the public Rust wrapper.
func genRustMatchStub(importModule, funcName string) string {
	ffiName := "ffi_" + funcName
	return fmt.Sprintf(`#[link(wasm_import_module = "%s")]
unsafe extern "C" {
    #[link_name = "%s"]
    fn %s(ptr: *const u8, len: usize) -> i32;
}

/// Returns the end position of the match (exclusive), or Ok(None) if the input
/// does not match. The match is anchored: it starts at the beginning of input.
///
/// # Errors
/// Err(Error::OutOfMemory) if the search could not get the memory it needed: the engine cannot tell
/// whether the input matches, so Ok(None) — a definite "no" — would be a lie.
pub fn %s(input: &[u8]) -> Result<Option<usize>> {
    match unsafe { %s(input.as_ptr(), input.len()) } {
        n if n >= 0 => Ok(Some(n as usize)),
        %d => Err(Error::OutOfMemory),
        _ => Ok(None),
    }
}

`, importModule, funcName, ffiName, funcName, ffiName, outOfMemory)
}

// genRustFindIterStub generates a find iterator.
// The WASM export is named funcName; ffi_ prefix avoids collision with the
// public constructor of the same name.
func genRustFindIterStub(importModule, funcName string) string {
	ffiName := "ffi_" + funcName
	iterName := iterTypeName(funcName)
	return fmt.Sprintf(`#[link(wasm_import_module = "%s")]
unsafe extern "C" {
    #[link_name = "%s"]
    fn %s(ptr: *const u8, len: usize, from: usize) -> i64;
}

pub struct %s<'a> {
    input: &'a [u8],
    offset: usize,
    /// End of the last REPORTED match, for Go's adjacent-empty rule.
    prev_end: Option<usize>,
    /// Set once the iterator has finished, whether by exhausting the input or
    /// by reporting an error. It cannot be inferred from the offset: the failed
    /// state is indistinguishable from the state before the call. Without it a
    /// caller who logs the Err and keeps pulling re-runs the identical FFI
    /// call forever, because the overflow is deterministic and the offset
    /// never advanced — an infinite loop, which is worse than the panic this
    /// replaced.
    done: bool,
}

impl<'a> Iterator for %s<'a> {
    type Item = Result<(usize, usize)>;

    fn next(&mut self) -> Option<Result<(usize, usize)>> {
        if self.done || self.offset > self.input.len() {
            return None;
        }
        // The WHOLE input plus a start position: offset bounds where the
        // search begins, it does not truncate what the engine can see behind
        // it. Positions come back absolute.
        match unsafe { %s(self.input.as_ptr(), self.input.len(), self.offset) } {
            %d => { self.done = true; Some(Err(Error::OutOfMemory)) }
            -1 => { self.done = true; None }
            n  => {
                let abs_start = (n as u64 >> 32) as usize;
                let abs_end   = (n as u32) as usize;
                let (start, end) = (abs_start - self.offset, abs_end - self.offset);
                self.offset += if end > start { end } else { start + 1 };
                // Go's FindAllIndex rule: an EMPTY match beginning exactly
                // where the previous match ended is suppressed. The advance
                // above is unchanged — it still steps past a zero-length
                // match, which is what stops the loop spinning; only whether
                // the match is REPORTED changes.
                if abs_start == abs_end && self.prev_end == Some(abs_start) {
                    return self.next();
                }
                self.prev_end = Some(abs_end);
                Some(Ok((abs_start, abs_end)))
            }
        }
    }
}

impl std::iter::FusedIterator for %s<'_> {}

/// Returns an iterator over all non-overlapping matches at or after offset.
/// Each item is an absolute (start, end) byte range.
/// Use .next() to get only the first match.
///
/// The whole input is passed on every call and offset only bounds where the
/// search STARTS, so a leading \b, \B, ^ or (?m:^) is judged against the
/// real preceding byte rather than a slice edge.
///
/// # Errors
/// An item is Err(Error::OutOfMemory) if the search could not get the memory it needed: the engine
/// cannot tell whether more matches exist, so simply ending iteration would be
/// a lie. The iterator is fused, so it yields nothing after that.
///
/// Collect them all with .collect::<Result<Vec<_>>>() and the ? operator,
/// which cannot be skipped by accident.
pub fn %s(input: &[u8], offset: usize) -> %s<'_> {
    %s { input, offset, prev_end: None, done: false }
}

`, importModule, funcName, ffiName, iterName, iterName, ffiName, outOfMemory, iterName, funcName, iterName, iterName)
}

// genRustGroupsIterStub generates a capture-groups iterator.
// exportName is the actual WASM export (= funcName unless named_groups_func
// shares the same WASM export, in which case exportName = groups_func value).
// declareFFI controls whether the extern "C" block is emitted; pass false when
// a sibling named-groups stub in the same file already declared it.
func genRustGroupsIterStub(importModule, funcName, exportName string, declareFFI bool, numGroups int) string {
	ffiName := "ffi_" + exportName
	slotCount := numGroups * 2

	var ffiDecl string
	if declareFFI {
		ffiDecl = fmt.Sprintf(`#[link(wasm_import_module = "%s")]
unsafe extern "C" {
    #[link_name = "%s"]
    fn %s(ptr: *const u8, len: usize, out: *mut i32, from: usize) -> i32;
}

`, importModule, exportName, ffiName)
	}

	iterName := iterTypeName(funcName)
	return ffiDecl + fmt.Sprintf(`pub struct %s<'a> {
    input: &'a [u8],
    offset: usize,
    /// End of the last REPORTED match, for Go's adjacent-empty rule.
    prev_end: Option<usize>,
    /// Terminal flag. See the find iterator for why it cannot be inferred from
    /// the offset: without it, a caller who logs the Err and keeps pulling
    /// re-runs the identical failing call forever.
    done: bool,
}

impl<'a> Iterator for %s<'a> {
    type Item = Result<Vec<Option<Span>>>;

    fn next(&mut self) -> Option<Result<Vec<Option<Span>>>> {
        loop {
            if self.done || self.offset > self.input.len() {
                return None;
            }
            let mut slots = [-1i32; %d];
            let r = unsafe { %s(self.input.as_ptr(), self.input.len(), slots.as_mut_ptr(), self.offset) };
            if r == %d {
                self.done = true;
                return Some(Err(Error::OutOfMemory));
            }
            if r < 0 {
                // Terminal, not "try the next position". the
                // groups export has SCAN-FROM semantics in both wrapper arms:
                // a negative result means there is no match at or after the
                // offset. The advance-by-one retry this replaced re-scanned
                // the tail once per remaining byte — O(n^2) work where the
                // find iterator does O(n).
                self.done = true;
                return None;
            }
            // Slots are ABSOLUTE: the whole input is passed on every call.
            let abs_start = slots[0] as usize;
            let abs_end = if slots[1] >= 0 { slots[1] as usize } else { abs_start };
            self.offset = if abs_end > abs_start { abs_end } else { abs_start + 1 };
            // Go's FindAllSubmatchIndex rule: suppress an EMPTY match
            // beginning exactly where the previous REPORTED match ended. The
            // advance above is unchanged. Without this, a pattern like
            // (a?) over "ab" yields (0,1),(1,1),(2,2) here and (0,1),(2,2)
            // in the other five languages.
            if abs_start == abs_end && self.prev_end == Some(abs_start) {
                continue;
            }
            self.prev_end = Some(abs_end);
            let mut groups = Vec::with_capacity(%d);
            for group_num in 0..%d {
                let start = slots[group_num * 2];
                let end   = slots[group_num * 2 + 1];
                groups.push(if start < 0 {
                    None
                } else {
                    Some(Span { start: start as usize, end: end as usize })
                });
            }
            return Some(Ok(groups));
        }
    }
}

impl std::iter::FusedIterator for %s<'_> {}

/// Iterates the non-overlapping matches at or after offset: each item is one
/// MATCH, represented by its capture groups.
///
/// The Vec always holds one entry per group, index 0 being the whole match, so
/// its length does not depend on which groups participated — a group that did
/// not is None. Address a named group with the generated index constant.
/// Positions are absolute byte offsets.
///
/// # Errors
/// An item is Err(Error::OutOfMemory) if the search could not get the memory it needed. The iterator
/// is fused, so it yields nothing after that.
pub fn %s(input: &[u8], offset: usize) -> %s<'_> {
    %s { input, offset, prev_end: None, done: false }
}

`, iterName, iterName, slotCount, ffiName, outOfMemory, numGroups, numGroups, iterName, funcName, iterName, iterName)
}

// rustABIParam spells one set-ABI parameter in Rust. The descriptor in
// set_stub.go decides WHICH parameters a capability takes and in what order;
// this decides only how each is written.
func rustABIParam(p abiParam) string {
	switch p {
	case abiInputPtr:
		return "ptr: *const u8"
	case abiInputLen:
		return "len: i32"
	case abiFrom:
		return "from: i32"
	case abiScratchPtr:
		return "scratch: *mut u32"
	case abiBitmapPtr:
		return "out: *mut u8"
	case abiTuplePtr:
		return "out: *mut i32"
	case abiOutCap:
		return "cap: i32"
	case abiCursor:
		return "cursor: i64"
	}
	panic("generate: unknown abiParam")
}

func rustABIRet(r abiRet) string {
	if r == abiRetI64 {
		return "i64"
	}
	return "i32"
}

// genRustGroupIndexConsts emits name→index addressing for a groups function:
// one constant per NAMED group, a runtime lookup, and the index-aligned name
// table. This replaces the retired `named_groups_func` — it was
// never a separate capability, only a second presentation of the same WASM
// export.
//
// Emitted only when the pattern actually has a named group; a stub full of
// helpers nothing can call is noise, and TypeScript under --noUnusedLocals
// rejects it outright, so the same rule holds everywhere.
func genRustGroupIndexConsts(funcName string, numGroups int, namedGroups map[string]int) string {
	if len(namedGroups) == 0 {
		return ""
	}
	names := groupNameSlots(numGroups, namedGroups)

	var out strings.Builder
	fmt.Fprintf(&out, `/// Number of capture-group slots %s reports, index 0 (the whole match)
/// included. Every slot is present in the yielded Vec whether or not the group
/// participated, so this is also that Vec's length.
#[allow(non_upper_case_globals)]
pub const %s: usize = %d;

`, funcName, derivedConstName(funcName, "count"), numGroups)

	out.WriteString("/// Index of each NAMED capture group. Index 0 is the whole match; unnamed\n" +
		"/// groups have no constant and are addressed by number.\n")
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&out, "#[allow(non_upper_case_globals)]\npub const %s: usize = %d;\n", derivedConstName(funcName, name), idx)
	}
	out.WriteString("\n")

	fmt.Fprintf(&out, `/// Index of the capture group called `+"`name`"+`, or None if this pattern has
/// no group of that name.
///
/// The constants above cover a name known at compile time at no cost; this is
/// for a name chosen at runtime. An EMPTY name is never found: a pattern may
/// hold several unnamed groups, so "" identifies nothing.
pub fn %s(name: &str) -> Option<usize> {
    match name {
`, derivedFuncName(funcName, "index"))
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&out, "        %q => Some(%d),\n", name, idx)
	}
	out.WriteString("        _ => None,\n    }\n}\n\n")

	fmt.Fprintf(&out, `/// Capture-group names, ALIGNED WITH INDICES: entry i names the group at
/// index i, and is "" where the group has no name — index 0, the whole match,
/// always included. Same shape as Go's regexp.SubexpNames.
pub fn %s() -> &'static [&'static str] {
    &[`, derivedFuncName(funcName, "names"))
	for i, name := range names {
		if i > 0 {
			out.WriteString(", ")
		}
		fmt.Fprintf(&out, "%q", name)
	}
	out.WriteString("]\n}\n\n")
	return out.String()
}

// rustErrorPreamble emits the error type, the Result alias and Span — the
// shared vocabulary every export in this module speaks.
//
// Rust reports "this call cannot be answered" with Result, so that is what the
// stubs do. This replaces panicking: a panic unwinding out of an FFI wrapper is
// a poor fit for the contexts this library targets — under panic = "abort" it
// is a hard process abort, and a server taking user input cannot have a
// data-dependent abort in its matcher.
//
// The enum carries #[non_exhaustive], but the stub is generated into the
// consumer's own crate, where the attribute does not force a wildcard arm. The
// docs therefore tell users to match with a `_` arm, so that a regenerated stub
// can gain a variant — internal/abi's new sentinels — without breaking them.
func rustErrorPreamble() string {
	return `/// Why a matcher could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The search could not get the memory it needed: the allocator failed, or
    /// max_memory would be passed. The result is UNKNOWN — NOT "no match".
    /// Reporting it as "no" would be a false negative that scales with input
    /// length and carries no diagnostic, which is the failure this type exists
    /// to prevent.
    OutOfMemory,
    /// The overlapping answer cache handed to an overlapping set's find had a
    /// malformed header — a stride below 1, or a layout that does not
    /// describe what the sweep would have written. The scan is
    /// UNKNOWN, not finished. The generated iterator cannot produce this: it
    /// sizes the region and writes the stride from one formula. A caller
    /// driving the raw ABI, or sharing one region between two scanners, can.
    MalformedCache,
    /// An overlapping set's find was asked for an offset BELOW where its
    /// answer cache was built: the scan went backwards, and its result is
    /// UNKNOWN. Offsets must never go backwards within one scan; the generated
    /// iterator never does. Detection is best effort, so its absence is not a
    /// guarantee.
    OutOfOrder,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::OutOfMemory => write!(
                f,
                "regexped: out of memory — the search could not get the memory it \
                 needed; the match result is unknown, not negative \
                 (see docs/engines.md)"
            ),
            Error::MalformedCache => write!(
                f,
                "regexped: the overlapping answer cache's header is malformed; the \
                 scan result is unknown, not finished — a generated iterator cannot \
                 produce this (see docs/sets.md)"
            ),
            Error::OutOfOrder => write!(
                f,
                "regexped: the scan offset went backwards within one scan; the scan \
                 result is unknown. Offsets must never go backwards within a scan, and \
                 this is detected only on a best-effort basis (see docs/sets.md)"
            ),
            #[allow(unreachable_patterns)]
            _ => write!(f, "regexped: unknown error"),
        }
    }
}

impl std::error::Error for Error {}

/// Result of any matcher in this module.
pub type Result<T> = std::result::Result<T, Error>;

/// One capture group's extent, in absolute byte offsets.
///
/// A named struct rather than a bare (usize, usize) so a caller writes
/// .start and .end instead of .0 and .1; regex_automata spells the same idea
/// the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    /// The matched byte range, ready to index a slice.
    pub fn range(self) -> std::ops::Range<usize> { self.start..self.end }
}

`
}

// rustSetMatchType is the `SetMatch` a set `find` iterator yields.
//
// Shared VERBATIM with the component stub (rust_component_sets.go), which is
// what makes the two output kinds' public set API identical by construction
// rather than by two generators agreeing. A caller switching `wasm_format` must
// not have to touch a field name or a cast.
func rustSetMatchType() string {
	return "/// A match reported by a set `find` iterator.\n" +
		`#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetMatch {
    /// Pattern ids are i32: the FFI import already returns one, so this
    /// removes a cast rather than adding one. start/end stay usize because
    /// they index a slice.
    pub pattern_id: i32,
    pub start: usize,
    pub end: usize,
}

impl SetMatch {
    /// Returns the matched byte range as a Rust Range.
    pub fn range(self) -> std::ops::Range<usize> { self.start..self.end }
}

`
}
