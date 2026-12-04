package generate

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// ---------------------------------------------------------------------------
// The per-search block (internal/abi, docs/wasm.md "The search block").
//
// A find or groups export whose compiled body keeps per-search notes reads the
// address of the CURRENT search's block before every call, and a generated
// iterator owns that block: one per iterator, zeroed when the iterator is
// created, handed over before every call, and — once the module has marked the
// search armed — given (len + 1) × notes-bytes of zeroed notes. That is what
// keeps a drive linear on input that makes each call read past its match, and
// why two iterators alive at once cannot disturb each other.
//
// An export whose pattern keeps no notes reads nothing, and its stub hands
// nothing over: the generated code for it is unchanged.

// searchSizesFor compiles cfg the way the module is compiled and returns each
// find/groups export's SearchSize. A config that does not compile yields an
// empty map: the stubs then carry no block, which is what an export with no
// notes gets anyway, and the compile error is reported by `compile`.
func searchSizesFor(cfg config.BuildConfig) map[string]compile.SearchSize {
	sizes, err := compile.SearchSizes(cfg)
	if err != nil {
		return map[string]compile.SearchSize{}
	}
	return sizes
}

// anySearchBlock reports whether some export in sizes uses a block — a
// pattern's own, or a set's split members'.
func anySearchBlock(sizes map[string]compile.SearchSize) bool {
	for _, s := range sizes {
		if s.Block() || len(s.Blocks) > 0 {
			return true
		}
	}
	return false
}

// setBlocksBytes is the scratch a set iterator with search blocks carves: the
// descriptor that names them (abi.FindScratchBlocksBytes, padded to 8), then
// the blocks.
func setBlocksBytes(blocks []compile.SearchSize) int {
	return setBlocksAt + len(blocks)*abi.SearchBlockBytes
}

// blocksBTMemo reports whether some block's search keeps a Backtracking memo.
func blocksBTMemo(blocks []compile.SearchSize) bool {
	for _, s := range blocks {
		if s.BTMemoBytes > 0 {
			return true
		}
	}
	return false
}

// setBlocksAt is the first block's offset from that descriptor.
const setBlocksAt = (abi.FindScratchBlocksBytes + abi.SearchBlockAlign - 1) &^ (abi.SearchBlockAlign - 1)

// searchKeeps reports whether some export in sizes, or some set block, keeps
// notes, and whether one keeps a Backtracking memo: a helper nothing calls is
// not emitted (TypeScript refuses an unused one).
func searchKeeps(sizes map[string]compile.SearchSize) (notes, btMemo bool) {
	for _, s := range sizes {
		notes = notes || s.NotesBytes > 0
		btMemo = btMemo || s.BTMemoBytes > 0
		for _, b := range s.Blocks {
			notes = notes || b.NotesBytes > 0
			btMemo = btMemo || b.BTMemoBytes > 0
		}
	}
	return notes, btMemo
}

// jsSearchHelpers is the JS/TS helpers that allocate a search's notes once
// the module has armed it and a Backtracking search's memo once it has
// tripped — each only when sizes has a caller for it. ts adds the
// annotations.
func jsSearchHelpers(ts bool, sizes map[string]compile.SearchSize) string {
	notes, btMemo := searchKeeps(sizes)
	out := ""
	if notes || btMemo {
		out += jsU32Helper(ts)
	}
	if notes {
		out += jsNotesHelper(ts)
	}
	if btMemo {
		out += jsBTMemoHelper(ts)
	}
	return out
}

// jsU32Helper is the JS/TS helper the notes and memo helpers read a block's
// words with. They run after every call that found a match, and a DataView
// made per call to read one word was an allocation per call per block; this
// reads through _mem, re-attached only when a grow inside the call detached it.
func jsU32Helper(ts bool) string {
	sig := "function _u32(at) {"
	mem := "_exp.memory.buffer"
	if ts {
		sig = "function _u32(at: number): number {"
		mem = "(_exp.memory as WebAssembly.Memory).buffer"
	}
	idx := func(k string) string {
		if ts {
			return "_mem[at" + k + "]!"
		}
		return "_mem[at" + k + "]"
	}
	return sig + "\n" +
		"    const b = " + mem + ";\n" +
		"    if (_mem.buffer !== b) _mem = new Uint8Array(b);\n" +
		"    return (" + idx("") + " | " + idx(" + 1") + " << 8 | " + idx(" + 2") + " << 16 | " + idx(" + 3") + " << 24) >>> 0;\n" +
		"}\n\n"
}

// jsNotesHelper is the JS/TS helper that allocates a search's notes once the
// module has armed it — or, with pre, at once: a BATCHING iterator's one call
// runs many finds, and notes handed over only between calls would leave a
// call as large as the input without any (one call, ×4 per doubling).
func jsNotesHelper(ts bool) string {
	sig := "function _notes(owner, blk, len, nb, name, pre) {"
	if ts {
		sig = "function _notes(owner: number, blk: number, len: number, nb: number, name: string, pre?: boolean): Error | null {"
	}
	mem := "_exp.memory.buffer"
	if ts {
		mem = "(_exp.memory as WebAssembly.Memory).buffer"
	}
	return fmt.Sprintf(`%[1]s
    // A search the module has marked armed — it read past its matches often
    // enough to go quadratic — gets its notes, which the module then reads and
    // writes on every later call of this search (docs/wasm.md, "The search
    // block"). A region of the iterator's own (owner), freed with it. No
    // memory is RETURNED, not thrown: the match the
    // caller just got is right, and the iterator delivers it first. A batching
    // iterator asks up front (pre): the module uses them from the call after
    // the one that arms, which may be the next find inside the same call.
    if ((!pre && _u32(blk + %[3]d) === 0) || _u32(blk + %[4]d) !== 0) return null;
    const n = (len + 1) * nb, at = _align(_bump);
    try {
        _grow(at + n);
    } catch (e) {
        if (e instanceof RangeError) return new Error("regexped: " + name + ": no memory for this search's notes — the match result is unknown, not negative (see docs/wasm.md)");
        throw e;
    }
    _bump = at + n;
    // A region of the iterator's own, freed with it (_close): left unrecorded,
    // another iterator finishing first set _bump back below it, and the next
    // one opened wrote its input over these.
    _regs.push({ at, top: _bump, free: false, owner });
    _mem.fill(0, at, at + n);
    const dw = new DataView(%[2]s);
    dw.setUint32(blk + %[4]d, at, true);
    dw.setUint32(blk + %[5]d, n, true);
    return null;
}

`, sig, mem, abi.SearchArmedOff, abi.SearchNotesOff, abi.SearchNotesCapOff)
}

// jsBTMemoHelper is the JS/TS helper that gives a Backtracking search that
// TRIPPED its memo (bt_search.go in compile/).
func jsBTMemoHelper(ts bool) string {
	sig := "function _btmemo(owner, blk, len, nb, name) {"
	mem := "_exp.memory.buffer"
	if ts {
		sig = "function _btmemo(owner: number, blk: number, len: number, nb: number, name: string): Error | null {"
		mem = "(_exp.memory as WebAssembly.Memory).buffer"
	}
	return fmt.Sprintf(`%[1]s
    // A Backtracking search whose work budget ran out gets the memo its
    // fallback then keeps for the rest of the search, so a (state, position)
    // one call ruled out stays ruled out in the next.
    if (_u32(blk + %[3]d) !== %[6]d || _u32(blk + %[4]d) !== 0) return null;
    const n = (len + 1) * nb, at = _align(_bump);
    try {
        _grow(at + n);
    } catch (e) {
        if (e instanceof RangeError) return new Error("regexped: " + name + ": no memory for this search's memo — the match result is unknown, not negative (see docs/wasm.md)");
        throw e;
    }
    _bump = at + n;
    // A region of the iterator's own, freed with it (_close): left unrecorded,
    // another iterator finishing first set _bump back below it, and the next
    // one opened wrote its input over these.
    _regs.push({ at, top: _bump, free: false, owner });
    _mem.fill(0, at, at + n);
    const dw = new DataView(%[2]s);
    dw.setUint32(blk + %[4]d, at, true);
    dw.setUint32(blk + %[5]d, n, true);
    return null;
}
`, sig, mem, abi.SearchBTStateOff, abi.SearchBTMemoOff, abi.SearchBTMemoCapOff, abi.SearchBTTripped)
}

// jsSearchParts are the lines a JS/TS find or groups generator adds when its
// export keeps notes, all empty when it does not.
type jsSearchParts struct {
	open   string // the extra bytes _open reserves, appended to its outBytes
	decl   string // after _open: the block, zeroed
	before string // before every export call: hand the block over
	after  string // after a call that reported a match: notes on arming
}

func jsSearch(funcName string, sz compile.SearchSize, outBytes string, ts bool) jsSearchParts {
	if !sz.Block() {
		return jsSearchParts{}
	}
	global := "_exp['" + abi.SearchExport + "'].value"
	if ts {
		global = "(_exp['" + abi.SearchExport + "'] as WebAssembly.Global).value"
	}
	failDecl := "let _fail = null;"
	if ts {
		failDecl = "let _fail: Error | null = null;"
	}
	return jsSearchParts{
		open: fmt.Sprintf(" + %d", abi.SearchBlockBytes),
		decl: fmt.Sprintf("    // This search's block (docs/wasm.md, \"The search block\"): one per\n"+
			"    // iterator, in its own region, so two scans in flight never share notes.\n"+
			"    const _blk = _outBase + (%s);\n"+
			"    _mem.fill(0, _blk, _blk + %d);\n"+
			"    // Notes or a memo that could not be had: thrown at the NEXT call, so\n"+
			"    // the match found by the call that asked for them is delivered.\n"+
			"    %s\n", outBytes, abi.SearchBlockBytes, failDecl),
		before: "if (_fail) throw _fail; " + global + " = _blk;",
		after:  jsAfterCall(funcName, sz),
	}
}

// jsAfterCall is what a JS/TS iterator runs after a call that reported a
// match: notes for a search that armed, the Backtracking memo for one that
// tripped. "" when the export keeps neither.
func jsAfterCall(funcName string, sz compile.SearchSize) string {
	var parts []string
	if sz.NotesBytes > 0 {
		parts = append(parts, fmt.Sprintf("_fail = _fail || _notes(_inBase, _blk, len, %d, '%s');", sz.NotesBytes, funcName))
	}
	if sz.BTMemoBytes > 0 {
		parts = append(parts, fmt.Sprintf("_fail = _fail || _btmemo(_inBase, _blk, len, %d, '%s');", sz.BTMemoBytes, funcName))
	}
	return strings.Join(parts, " ")
}

// jsWithSearch adds the search block to a generated JS or TS find/groups
// generator (genJSFindFunc and friends), or returns src unchanged when nb is 0.
// It edits the generated text at anchors it asserts are present, so a template
// change that moves one fails every stub test instead of shipping a generator
// that hands over no block.
//
// The block sits in the iterator's own region after whatever the region's out
// area holds: the batch buffer, or a groups call's slots.
func jsWithSearch(src, funcName string, sz compile.SearchSize, ts, groups bool, slotBytes int) string {
	if !sz.Block() {
		return src
	}
	lines := strings.Split(src, "\n")
	indentOf := func(s string) string { return s[:len(s)-len(strings.TrimLeft(s, " "))] }
	plainOut := " : 0);"
	if groups {
		plainOut = fmt.Sprintf(" : %d);", (slotBytes+7)&^7)
	}
	var out []string
	found := map[string]bool{}
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "const [_inBase, _outBase, len] = _open(input, _batched ? ") && strings.HasSuffix(t, plainOut):
			// The out area's size is already in the template: 0 for a find,
			// the slots for a groups call. The block goes after it.
			expr := strings.TrimSuffix(strings.TrimPrefix(t, "const [_inBase, _outBase, len] = _open(input, "), ");")
			p := jsSearch(funcName, sz, expr, ts)
			out = append(out, indentOf(ln)+"const [_inBase, _outBase, len] = _open(input, ("+expr+")"+p.open+");")
			out = append(out, strings.Split(strings.TrimSuffix(p.decl, "\n"), "\n")...)
			if sz.NotesBytes > 0 {
				// The batch export runs many finds per call: notes up front.
				out = append(out, indentOf(ln)+fmt.Sprintf("if (_batched) _fail = _notes(_inBase, _blk, len, %d, '%s', true);", sz.NotesBytes, funcName))
			}
			found["open"] = true
			continue
		case strings.HasPrefix(t, "const n = ") && strings.Contains(t, "'"+funcName+"_batch'"):
			out = append(out, indentOf(ln)+jsSearch(funcName, sz, "", ts).before)
			found["batch"] = true
		case strings.HasPrefix(t, "const r = ") && strings.Contains(t, "'"+funcName+"'"):
			out = append(out, indentOf(ln)+jsSearch(funcName, sz, "", ts).before)
			found["call"] = true
		}
		out = append(out, ln)
		switch {
		case t == "if (n <= 0) break;":
			if a := jsSearch(funcName, sz, "", ts).after; a != "" {
				out = append(out, indentOf(ln)+a)
			}
			found["batchAfter"] = true
		case !groups && t == "if (r < 0n) break;":
			if a := jsSearch(funcName, sz, "", ts).after; a != "" {
				out = append(out, indentOf(ln)+a)
			}
			found["callAfter"] = true
		case groups && strings.HasPrefix(t, "const matchEnd = ") && i > 0:
			// After the terminal check; the notes may grow memory, which
			// detaches the slots view read just below.
			last := out[len(out)-1]
			out = out[:len(out)-1]
			if a := jsSearch(funcName, sz, "", ts).after; a != "" {
				out = append(out, indentOf(ln)+a,
					indentOf(ln)+fmt.Sprintf("slots = _att(slots, Int32Array, _outBase, %d);", slotBytes/4))
			}
			out = append(out, last)
			found["callAfter"] = true
		}
	}
	for _, k := range []string{"open", "batch", "call", "batchAfter", "callAfter"} {
		if !found[k] {
			panic("generate: jsWithSearch found no " + k + " anchor in the " + funcName + " generator")
		}
	}
	return strings.Join(out, "\n")
}

// rustSearchPreamble is emitted once per Rust stub that has a notes-keeping
// export: the setter import, the block type and the notes helper.
func rustSearchPreamble(importModule string, mc *memCount) string {
	src := fmt.Sprintf(`#[link(wasm_import_module = %[1]q)]
unsafe extern "C" {
    #[link_name = %[2]q]
    #[allow(dead_code)] // a sets-only stub hands its blocks over in the descriptor
    fn ffi_regexped_search(blk: *mut u8);
}

/// One search's block (docs/wasm.md, "The search block"): opaque, zeroed when
/// its iterator is created and handed to the module before every call. It lives
/// INSIDE the iterator, so two iterators in flight never share notes; moving
/// the iterator between calls moves the block with it, which is fine — the
/// module reads it only during a call.
#[repr(C, align(8))]
struct SearchBlock([u8; %[3]d]);

/// Gives a search the module has marked ARMED — it read past its matches often
/// enough to go quadratic — its notes: (len + 1) × nb zeroed bytes, which the
/// module then reads and writes on every later call of the search.
///
/// # Errors
/// Err(Error::OutOfMemory) when the notes cannot be allocated: the
/// search cannot continue at its bound, and its answer is unknown.
#[allow(dead_code)]
fn search_notes(blk: &mut SearchBlock, notes: &mut Vec<u8>, len: usize, nb: usize) -> Result<()> {
    let field = |b: &SearchBlock, at: usize| u32::from_le_bytes([b.0[at], b.0[at + 1], b.0[at + 2], b.0[at + 3]]);
    if field(blk, %[4]d) == 0 || field(blk, %[5]d) != 0 {
        return Ok(());
    }
    let n = (len + 1) * nb;
    notes.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
    notes.resize(n, 0);
    blk.0[%[5]d..%[5]d + 4].copy_from_slice(&(notes.as_ptr() as usize as u32).to_le_bytes());
    blk.0[%[6]d..%[6]d + 4].copy_from_slice(&(n as u32).to_le_bytes());
    Ok(())
}

/// Gives a Backtracking search whose work budget TRIPPED its memo: (len + 1) ×
/// nb zeroed bytes its fallback keeps for the rest of the search.
///
/// # Errors
/// Err(Error::OutOfMemory) when the memo cannot be allocated.
#[allow(dead_code)]
fn search_btmemo(blk: &mut SearchBlock, memo: &mut Vec<u8>, len: usize, nb: usize) -> Result<()> {
    let field = |b: &SearchBlock, at: usize| u32::from_le_bytes([b.0[at], b.0[at + 1], b.0[at + 2], b.0[at + 3]]);
    if field(blk, %[7]d) != %[10]d || field(blk, %[8]d) != 0 {
        return Ok(());
    }
    let n = (len + 1) * nb;
    memo.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
    memo.resize(n, 0);
    blk.0[%[8]d..%[8]d + 4].copy_from_slice(&(memo.as_ptr() as usize as u32).to_le_bytes());
    blk.0[%[9]d..%[9]d + 4].copy_from_slice(&(n as u32).to_le_bytes());
    Ok(())
}

`, importModule, abi.SearchExport, abi.SearchBlockBytes, abi.SearchArmedOff, abi.SearchNotesOff, abi.SearchNotesCapOff,
		abi.SearchBTStateOff, abi.SearchBTMemoOff, abi.SearchBTMemoCapOff, abi.SearchBTTripped)
	if mc == nil {
		return src
	}
	// Counted (memcount.go): the helpers take the iterator's count, refuse what
	// would pass max_memory, and add what they allocated.
	for _, f := range []string{"notes", "memo"} {
		src = strings.Replace(src, "&mut Vec<u8>, len: usize, nb: usize) -> Result<()> {",
			"&mut Vec<u8>, len: usize, nb: usize, held: &mut u64) -> Result<()> {", 1)
		src = strings.Replace(src, "    "+f+".try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;\n",
			"    if !rx_take(n as u64) {\n        return Err(Error::OutOfMemory);\n    }\n"+
				"    if "+f+".try_reserve_exact(n).is_err() {\n        rx_give(n as u64);\n        return Err(Error::OutOfMemory);\n    }\n"+
				"    *held += n as u64;\n", 1)
	}
	return src
}

// rustWithSearch adds the block to a generated Rust find or groups iterator
// (genRustFindIterStub / genRustGroupsIterStub), or returns src unchanged when
// nb is 0. Anchors are asserted, as for jsWithSearch.
func rustWithSearch(src, funcName, iterName string, sz compile.SearchSize, groups bool) string {
	if !sz.Block() {
		return src
	}
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: rustWithSearch: anchor not found once in the " + funcName + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	// The struct: the block and the notes, after the terminal flag.
	rep("    done: bool,\n}\n", "    done: bool,\n"+
		"    /// This search's block and, once it arms, its notes; once its\n"+
		"    /// Backtracking budget trips, its memo (docs/wasm.md).\n"+
		"    search: SearchBlock,\n    #[allow(dead_code)]\n    notes: Vec<u8>,\n    #[allow(dead_code)]\n    btmemo: Vec<u8>,\n"+
		"    /// Notes or a memo that could not be had: returned by the NEXT call,\n"+
		"    /// so the match of the call that asked for them is delivered.\n"+
		"    failed: Option<Error>,\n}\n")
	// The constructor.
	rep(iterName+" { input, offset, prev_end: None, done: false }",
		fmt.Sprintf("%s { input, offset, prev_end: None, done: false, search: SearchBlock([0; %d]), notes: Vec::new(), btmemo: Vec::new(), failed: None }",
			iterName, abi.SearchBlockBytes))
	after := func(indent string) string {
		var out string
		if sz.NotesBytes > 0 {
			out += indent + fmt.Sprintf("if let Err(e) = search_notes(&mut self.search, &mut self.notes, self.input.len(), %d) {\n", sz.NotesBytes) +
				indent + "    self.failed.get_or_insert(e);\n" + indent + "}\n"
		}
		if sz.BTMemoBytes > 0 {
			out += indent + fmt.Sprintf("if let Err(e) = search_btmemo(&mut self.search, &mut self.btmemo, self.input.len(), %d) {\n", sz.BTMemoBytes) +
				indent + "    self.failed.get_or_insert(e);\n" + indent + "}\n"
		}
		return out
	}
	failed := func(indent string) string {
		return indent + "if let Some(e) = self.failed.take() {\n" + indent + "    self.done = true;\n" +
			indent + "    return Some(Err(e));\n" + indent + "}\n"
	}
	if !groups {
		rep("        if self.done || self.offset > self.input.len() {\n            return None;\n        }\n",
			failed("        ")+"        if self.done || self.offset > self.input.len() {\n            return None;\n        }\n")
		rep("        match unsafe { ffi_"+funcName+"(",
			"        unsafe { ffi_regexped_search(self.search.0.as_mut_ptr()) };\n        match unsafe { ffi_"+funcName+"(")
		rep("            n  => {\n", "            n  => {\n"+after("                "))
		return src
	}
	rep("            if self.done || self.offset > self.input.len() {\n                return None;\n            }\n",
		failed("            ")+"            if self.done || self.offset > self.input.len() {\n                return None;\n            }\n")
	rep("            let r = unsafe {",
		"            unsafe { ffi_regexped_search(self.search.0.as_mut_ptr()) };\n            let r = unsafe {")
	rep("            // Slots are ABSOLUTE: the whole input is passed on every call.\n",
		after("            ")+"            // Slots are ABSOLUTE: the whole input is passed on every call.\n")
	return src
}

// goSearchPreamble is emitted once per Go stub that has a notes-keeping
// export.
func goSearchPreamble(importModule string, mc *memCount) string {
	src := fmt.Sprintf(`// searchBlock is one search's block (docs/wasm.md, "The search block"):
// opaque, zeroed with its iterator and handed to the module before every call.
// It lives inside the iterator, so two iterators in flight never share notes;
// Go does not move heap objects, so its address holds for the iterator's life.
type searchBlock [%[3]d]uint64

//go:wasmimport %[1]s %[2]s
//go:noescape
func ffi_regexped_search(blk unsafe.Pointer)

// searchNotes gives a search the module has marked ARMED — it read past its
// matches often enough to go quadratic — its notes: (length + 1) × nb zeroed
// bytes the module reads and writes on every later call of the search. A
// failed allocation is fatal here, as every Go allocation is.
func searchNotes(blk *searchBlock, notes *[]byte, length, nb int) {
	w := (*[%[4]d]uint32)(unsafe.Pointer(blk))
	if w[%[5]d] == 0 || w[%[6]d] != 0 {
		return
	}
	*notes = make([]byte, (length+1)*nb)
	w[%[6]d] = uint32(uintptr(unsafe.Pointer(&(*notes)[0])))
	w[%[7]d] = uint32(len(*notes))
}

// searchBTMemo gives a Backtracking search whose work budget TRIPPED its memo:
// (length + 1) × nb zeroed bytes its fallback keeps for the rest of the search.
func searchBTMemo(blk *searchBlock, memo *[]byte, length, nb int) {
	w := (*[%[4]d]uint32)(unsafe.Pointer(blk))
	if w[%[8]d] != %[11]d || w[%[9]d] != 0 {
		return
	}
	*memo = make([]byte, (length+1)*nb)
	w[%[9]d] = uint32(uintptr(unsafe.Pointer(&(*memo)[0])))
	w[%[10]d] = uint32(len(*memo))
}

`, importModule, abi.SearchExport, abi.SearchBlockBytes/8, abi.SearchBlockBytes/4,
		abi.SearchArmedOff/4, abi.SearchNotesOff/4, abi.SearchNotesCapOff/4,
		abi.SearchBTStateOff/4, abi.SearchBTMemoOff/4, abi.SearchBTMemoCapOff/4, abi.SearchBTTripped)
	if mc == nil {
		return src
	}
	// Counted (memcount.go): the helpers take the iterator's count and answer
	// false, allocating nothing, when the bytes would pass max_memory.
	for _, f := range []string{"notes", "memo"} {
		src = strings.Replace(src, "*[]byte, length, nb int) {\n", "*[]byte, length, nb int, held *uint64) bool {\n", 1)
		src = strings.Replace(src, "] != 0 {\n\t\treturn\n\t}\n\t*"+f+" = make([]byte, (length+1)*nb)\n",
			"] != 0 {\n\t\treturn true\n\t}\n\tn := uint64((length + 1) * nb)\n\tif !rxMemTake(n) {\n\t\treturn false\n\t}\n\t*held += n\n\t*"+f+" = make([]byte, (length+1)*nb)\n", 1)
		src = strings.Replace(src, "] = uint32(len(*"+f+"))\n}\n", "] = uint32(len(*"+f+"))\n\treturn true\n}\n", 1)
	}
	return src
}

// goWithSearch adds the block to a generated Go find or groups iterator
// (genGoFindStub / genGoGroupsStub), or returns src unchanged when nb is 0.
func goWithSearch(src, funcName, ffi string, sz compile.SearchSize, groups bool) string {
	return goWithSearchCounted(src, funcName, ffi, sz, groups, nil)
}

// goWithSearchCounted is goWithSearch with the max_memory count (memcount.go):
// notes or a memo the count refuses are this call's ErrOutOfMemory, returned
// once the match the call found has been delivered.
func goWithSearchCounted(src, funcName, ffi string, sz compile.SearchSize, groups bool, mc *memCount) string {
	if !sz.Block() {
		return src
	}
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: goWithSearch: anchor not found once in the " + funcName + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	fields := "\t// This search's block and, once it arms, its notes; once its\n" +
		"\t// Backtracking budget trips, its memo (docs/wasm.md).\n" +
		"\tsearch searchBlock\n\tnotes  []byte\n\tbtmemo []byte\n"
	notes := ""
	if sz.NotesBytes > 0 {
		notes += goHelperCall(fmt.Sprintf("searchNotes(&iter.search, &iter.notes, len(input), %d", sz.NotesBytes), "\t\t\t", mc)
	}
	if sz.BTMemoBytes > 0 {
		notes += goHelperCall(fmt.Sprintf("searchBTMemo(&iter.search, &iter.btmemo, len(input), %d", sz.BTMemoBytes), "\t\t\t", mc)
	}
	set := "\t\t\tffi_regexped_search(unsafe.Pointer(&iter.search))\n"
	if !groups {
		rep("\tdone bool\n", "\tdone bool\n"+fields)
		rep("\t\t\tpacked := "+ffi+"(", set+"\t\t\tpacked := "+ffi+"(")
		rep("\t\t\tstart := int(uint64(packed) >> 32)\n", notes+"\t\t\tstart := int(uint64(packed) >> 32)\n")
		return src
	}
	rep("\tdone   bool\n", "\tdone   bool\n"+fields)
	rep("\t\t\tresult := "+ffi+"(", set+"\t\t\tresult := "+ffi+"(")
	rep("\t\t\tgroups := make([]Span, ", notes+"\t\t\tgroups := make([]Span, ")
	return src
}

// cSearchPreamble is the header part that decides whether the C stub may
// allocate a search's notes; emitted after the answer cache's block, so a
// -nostdlib build's -DRX_SET_CACHE=0 turns this off too.
const cSearchPreamble = `/* A search that re-reads its input gets per-search NOTES (docs/wasm.md, "The
   search block"), allocated with calloc and released by the iterator's _free.
   Detected, not demanded, exactly like RX_SET_CACHE, and switched off with it:
   a -nostdlib build that passes -DRX_SET_CACHE=0 gets RX_SEARCH_NOTES 0 too.

   ON  -> every find and groups scan is linear.
   OFF -> a scan over input that makes each call read past its match stays
          quadratic, with identical answers. */
#ifndef RX_SEARCH_NOTES
#  if defined(RX_SET_CACHE)
#    define RX_SEARCH_NOTES RX_SET_CACHE
#  elif defined(__has_include)
#    if __has_include(<stdlib.h>)
#      define RX_SEARCH_NOTES 1
#    else
#      define RX_SEARCH_NOTES 0
#    endif
#  else
#    define RX_SEARCH_NOTES 0
#  endif
#endif
#if RX_SEARCH_NOTES
#include <stdlib.h>
#endif

`

// cSearchCPreamble is the .c part: the setter import and the notes helper.
func cSearchCPreamble(importModule string) string {
	return fmt.Sprintf(`/* The setter's link symbol is the import module's: two stubs in one program,
   each importing from a module of its own, would otherwise declare one symbol
   from two modules, which wasm-ld refuses. */
#define rx_search_set_ rx_search_set_%[9]s
__attribute__((import_module(%[1]q), import_name(%[2]q)))
extern void rx_search_set_(unsigned long long *blk);

/* Gives a search the module has marked ARMED — it read past its matches often
   enough to go quadratic — its notes: (len + 1) × nb zeroed bytes the module
   reads and writes on every later call of the search. given is the caller's
   zeroed buffer for them (<func>_set_notes), used in preference to calloc and
   never freed; 0 for none. Returns 0, or RX_ERR_OUT_OF_MEMORY when they cannot
   be allocated: the answer is then unknown. With neither an allocator
   (RX_SEARCH_NOTES 0) nor a buffer it does nothing. */
__attribute__((unused)) static int rx_search_notes_(unsigned long long *blk, unsigned char **notes, size_t len, size_t nb, unsigned char *given) {
    unsigned *w = (unsigned *)blk;
    if (w[%[3]d] == 0 || w[%[4]d] != 0) return 0;
    size_t n = (len + 1) * nb;
    unsigned char *p = given;
#if RX_SEARCH_NOTES
    if (!p) {
        p = (unsigned char *)calloc(n, 1);
        if (!p) return RX_ERR_OUT_OF_MEMORY;
        *notes = p;
    }
#else
    (void)notes;
    if (!p) return 0;
#endif
    w[%[4]d] = (unsigned)(size_t)p;
    w[%[5]d] = (unsigned)n;
    return 0;
}

/* Gives a Backtracking search whose work budget TRIPPED its memo: (len + 1) ×
   nb zeroed bytes its fallback keeps for the rest of the search, from given
   when the caller handed a buffer over. Returns 0, or RX_ERR_OUT_OF_MEMORY when
   it cannot be allocated. */
__attribute__((unused)) static int rx_search_btmemo_(unsigned long long *blk, unsigned char **memo, size_t len, size_t nb, unsigned char *given) {
    unsigned *w = (unsigned *)blk;
    if (w[%[6]d] != %[10]d || w[%[7]d] != 0) return 0;
    size_t n = (len + 1) * nb;
    unsigned char *p = given;
#if RX_SEARCH_NOTES
    if (!p) {
        p = (unsigned char *)calloc(n, 1);
        if (!p) return RX_ERR_OUT_OF_MEMORY;
        *memo = p;
    }
#else
    (void)memo;
    if (!p) return 0;
#endif
    w[%[7]d] = (unsigned)(size_t)p;
    w[%[8]d] = (unsigned)n;
    return 0;
}

`, importModule, abi.SearchExport, abi.SearchArmedOff/4, abi.SearchNotesOff/4, abi.SearchNotesCapOff/4,
		abi.SearchBTStateOff/4, abi.SearchBTMemoOff/4, abi.SearchBTMemoCapOff/4, cIdentSafe(importModule), abi.SearchBTTripped)
}

// cIdentSafe is s with every byte a C identifier cannot hold replaced by `_`.
func cIdentSafe(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			b[i] = '_'
		}
	}
	return string(b)
}

// cWithSearch adds the block to a generated C find or groups iterator — its
// header part and its .c part — or returns both unchanged when nb is 0.
func cWithSearch(h, c, funcName, iterType, ffi string, sz compile.SearchSize, groups bool) (string, string) {
	if !sz.Block() {
		return h, c
	}
	rep := func(src *string, old, new string) {
		if strings.Count(*src, old) != 1 {
			panic("generate: cWithSearch: anchor not found once in the " + funcName + " iterator: " + old)
		}
		*src = strings.Replace(*src, old, new, 1)
	}
	rep(&h, "    unsigned scratch[2];\n} "+iterType+";",
		"    unsigned scratch[2];\n"+
			"    /* This search's block and, once it arms, its notes (docs/wasm.md, \"The\n"+
			"       search block\"). Opaque; _free releases the notes and memo. */\n"+
			fmt.Sprintf("    unsigned long long search[%d];\n", abi.SearchBlockBytes/8)+
			"    unsigned char *notes, *btmemo, *given;\n"+
			"    /* Notes or a memo that could not be had: returned by the NEXT call,\n"+
			"       so the match of the call that asked for them is delivered. */\n"+
			"    int pending;\n} "+iterType+";")
	// Zeroed FIRST, before any argument check can return: a later _free of an
	// iterator whose _init failed must find nothing to free.
	rep(&c, "    if (!iter || (!input && len > 0)) return RX_ERR_NULL_ARG; /* (NULL, 0) is the empty input */\n",
		fmt.Sprintf("    if (!iter) return RX_ERR_NULL_ARG;\n"+
			"    for (int w = 0; w < %d; w++) iter->search[w] = 0;\n"+
			"    iter->notes = 0;\n    iter->btmemo = 0;\n    iter->given = 0;\n    iter->pending = 0;\n"+
			"    if (!input && len > 0) return RX_ERR_NULL_ARG; /* (NULL, 0) is the empty input */\n", abi.SearchBlockBytes/8))
	pendingCheck := "    if (iter->pending) { int e = iter->pending; iter->pending = 0; iter->done = 1; return e; }\n"
	rep(&c, "    if (!iter) return;\n    iter->done = 1;\n}",
		"    if (!iter) return;\n    iter->done = 1;\n#if RX_SEARCH_NOTES\n"+
			"    /* The notes and memo a search that went bad was given: _free is REQUIRED\n"+
			"       for this iterator under wasm_format: module too. */\n"+
			"    if (iter->notes) { free(iter->notes); iter->notes = 0; }\n"+
			"    if (iter->btmemo) { free(iter->btmemo); iter->btmemo = 0; }\n#endif\n}")
	notes := ""
	if sz.NotesBytes > 0 {
		notes += fmt.Sprintf("        { int nerr = rx_search_notes_(iter->search, &iter->notes, iter->len, %d, iter->given);\n"+
			"          if (nerr && !iter->pending) iter->pending = nerr; }\n", sz.NotesBytes)
	}
	if sz.BTMemoBytes > 0 {
		// The memo follows the notes in a caller's buffer (cNotesPair).
		given := "iter->given"
		if sz.NotesBytes > 0 {
			given = fmt.Sprintf("(iter->given ? iter->given + ((((size_t)iter->len + 1) * %d + 7) & ~(size_t)7) : 0)", sz.NotesBytes)
		}
		notes += fmt.Sprintf("        { int nerr = rx_search_btmemo_(iter->search, &iter->btmemo, iter->len, %d, %s);\n"+
			"          if (nerr && !iter->pending) iter->pending = nerr; }\n", sz.BTMemoBytes, given)
	}
	if !groups {
		rep(&h, "   iterator strands the input copy and the scan state inside the regexp\n"+
			"   component for the life of the process. Under wasm_format: module it is a\n"+
			"   no-op — the iterator is caller-owned, by value, and holds a borrowed input\n"+
			"   pointer — and is emitted anyway so the SAME source compiles against either\n"+
			"   format.\n",
			"   iterator strands the input copy and the scan state inside the regexp\n"+
				"   component for the life of the process. Under wasm_format: module it is\n"+
				"   REQUIRED as well: it frees the notes or Backtracking memo a scan over\n"+
				"   input that makes each call re-read was given (docs/wasm.md). For the\n"+
				"   same reason the iterator is NOT COPYABLE once initialised: a copy and\n"+
				"   two _free calls free them twice.\n")
		rep(&c, "    if (!iter || !out_match) return RX_ERR_NULL_ARG;\n", "    if (!iter || !out_match) return RX_ERR_NULL_ARG;\n"+pendingCheck)
		rep(&c, "        long long packed = "+ffi+"(", "        rx_search_set_(iter->search);\n        long long packed = "+ffi+"(")
		rep(&c, "        if (packed < 0) { iter->done = 1; return 0; }\n",
			"        if (packed < 0) { iter->done = 1; return 0; }\n"+notes)
		return h, c
	}
	rep(&h, "   wasm_format: component it drops the resource handle and is REQUIRED,\n"+
		"   including before initialising the same iterator again. */",
		"   wasm_format: component it drops the resource handle and is REQUIRED,\n"+
			"   including before initialising the same iterator again; under\n"+
			"   wasm_format: module it frees the scan's notes or memo (docs/wasm.md)\n"+
			"   and is REQUIRED too, and the iterator is NOT COPYABLE once\n"+
			"   initialised: a copy and two _free calls free them twice. */")
	rep(&c, "    if (!iter || !out_groups) return RX_ERR_NULL_ARG;\n", "    if (!iter || !out_groups) return RX_ERR_NULL_ARG;\n"+pendingCheck)
	rep(&c, "        int status = "+ffi+"(", "        rx_search_set_(iter->search);\n        int status = "+ffi+"(")
	rep(&c, "        size_t start = (size_t)slots[0];\n", notes+"        size_t start = (size_t)slots[0];\n")
	return h, c
}

// asSearchPreamble is emitted once per AssemblyScript stub that has a
// notes-keeping export.
func asSearchPreamble(importModule string, mc *memCount) string {
	take := ""
	if mc != nil {
		take = "  if (!_rxMemTake(<u64>n)) return _RX_REFUSED;\n"
	}
	return fmt.Sprintf(`@external(%[1]q, %[2]q)
declare function _ffi_regexped_search(blk: usize): void;

/** Gives a search the module has marked ARMED — it read past its matches
 *  often enough to go quadratic — its notes: (len + 1) * nb zeroed bytes the
 *  module reads and writes on every later call of the search (docs/wasm.md,
 *  "The search block"), from heap.alloc and given back by the iterator's
 *  free(). 0 when it has not armed or already has them%[10]s. A failed
 *  allocation traps, as every AssemblyScript allocation does. */
function _searchNotes(b: usize, len: i32, nb: i32): usize {
  if (load<u32>(b + %[3]d) == 0 || load<u32>(b + %[4]d) != 0) return 0;
  const n = <usize>(len + 1) * <usize>nb;
%[11]s  const notes = _rxZeroed(n);
  store<u32>(b + %[4]d, u32(notes));
  store<u32>(b + %[5]d, u32(n));
  return notes;
}

/** Gives a Backtracking search whose work budget TRIPPED its memo: (len + 1)
 *  * nb zeroed bytes its fallback keeps for the rest of the search, given back
 *  like the notes. */
function _searchBTMemo(b: usize, len: i32, nb: i32): usize {
  if (load<u32>(b + %[6]d) != %[9]d || load<u32>(b + %[7]d) != 0) return 0;
  const n = <usize>(len + 1) * <usize>nb;
%[11]s  const memo = _rxZeroed(n);
  store<u32>(b + %[7]d, u32(memo));
  store<u32>(b + %[8]d, u32(n));
  return memo;
}

`, importModule, abi.SearchExport, abi.SearchArmedOff, abi.SearchNotesOff, abi.SearchNotesCapOff,
		abi.SearchBTStateOff, abi.SearchBTMemoOff, abi.SearchBTMemoCapOff, abi.SearchBTTripped,
		asRefusedDoc(mc), take)
}

// asRefusedDoc is the notes helpers' third answer, with a count.
func asRefusedDoc(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return ", and _RX_REFUSED when max_memory leaves no room for them"
}

// asWithSearch adds the block to a generated AssemblyScript find or groups
// iterator, or returns src unchanged when nb is 0.
func asWithSearch(src, funcName, ffi string, sz compile.SearchSize, groups bool) string {
	return asWithSearchCounted(src, funcName, ffi, sz, groups, nil)
}

// asWithSearchCounted is asWithSearch with the max_memory count. The block,
// the notes and the memo are explicit memory (heap.alloc), the block taken at
// the first next() and every one of them given back by free(). Notes or a memo
// the count refuses are returned by the NEXT call, so the match of the call
// that asked for them is delivered.
func asWithSearchCounted(src, funcName, ffi string, sz compile.SearchSize, groups bool, mc *memCount) string {
	if !sz.Block() {
		return src
	}
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: asWithSearch: anchor not found once in the " + funcName + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	fields := "  // This search's block and, once it arms, its notes; once its Backtracking\n" +
		"  // budget trips, its memo (docs/wasm.md). From heap.alloc, given back by\n" +
		"  // free(); pending is notes or a memo that could not be had.\n" +
		"  private search: usize = 0;\n  private notes: usize = 0;\n  private btmemo: usize = 0;\n  private pending: bool = false;\n"
	errRet := "RX_ERR_OUT_OF_MEMORY"
	if groups {
		errRet = "RX_ITER_ERROR"
	}
	alloc := "    if (this.pending) { this.pending = false; this.done = true; return " + errRet + "; }\n" +
		"    if (this.search == 0 && !this.done) {\n"
	if mc != nil {
		alloc += fmt.Sprintf("      if (!_rxMemTake(%[1]d)) { this.done = true; return %[2]s; }\n      this.held += %[1]d;\n", abi.SearchBlockBytes, errRet)
	}
	alloc += fmt.Sprintf("      this.search = _rxZeroed(%d);\n    }\n", abi.SearchBlockBytes)
	set := "      _ffi_regexped_search(this.search);\n"
	call := func(helper, field string, nb int) string {
		if mc == nil {
			return fmt.Sprintf("      { const a = %s(this.search, len, %d); if (a != 0) this.%s = a; }\n", helper, nb, field)
		}
		return fmt.Sprintf("      {\n        const a = %[1]s(this.search, len, %[2]d);\n"+
			"        if (a == _RX_REFUSED) this.pending = true;\n"+
			"        else if (a != 0) { this.%[3]s = a; this.held += <u64>(len + 1) * %[2]d; }\n      }\n", helper, nb, field)
	}
	notes := ""
	if sz.NotesBytes > 0 {
		notes += call("_searchNotes", "notes", sz.NotesBytes)
	}
	if sz.BTMemoBytes > 0 {
		notes += call("_searchBTMemo", "btmemo", sz.BTMemoBytes)
	}
	free := "    if (this.notes != 0) { heap.free(this.notes); this.notes = 0; }\n" +
		"    if (this.btmemo != 0) { heap.free(this.btmemo); this.btmemo = 0; }\n" +
		"    if (this.search != 0) { heap.free(this.search); this.search = 0; }\n"
	rep("    /*FREE*/\n", free)
	rep("  private done: bool = false;\n", "  private done: bool = false;\n"+fields)
	rep("    /*ALLOC*/\n", alloc)
	if !groups {
		rep("      const packed = "+ffi+"(", set+"      const packed = "+ffi+"(")
		rep("      if (packed < 0) { this.done = true; return -1; }\n", "      if (packed < 0) { this.done = true; return -1; }\n"+notes)
		return src
	}
	rep("      const status = "+ffi+"(", set+"      const status = "+ffi+"(")
	rep("      const start = load<i32>(this.slots);\n", notes+"      const start = load<i32>(this.slots);\n")
	return src
}

// ---------------------------------------------------------------------------
// A SET's split members (compile/set_split.go) keep a search block each: their
// searches span the set's calls exactly as a pattern's search spans its
// iterator's. The set takes them through a second form of its scratch
// descriptor (abi.FindScratchMagicBlocks), which a set iterator carves beside
// its own scratch: the descriptor first — the four ordinary fields copied, the
// blocks pointer fifth — then one zeroed block per member. After every call,
// an armed member block gets its notes exactly as a pattern's block does.

// jsSetWithBlocks adds the members' blocks to the set's `find` generator and,
// if there is one, its batching form in a generated JS/TS set section, or
// returns section unchanged when blocks is empty. Anchors are asserted.
func jsSetWithBlocks(section, find string, blocks []compile.SearchSize, ts bool) string {
	if len(blocks) == 0 {
		return section
	}
	mem := "_exp.memory.buffer"
	if ts {
		mem = "(_exp.memory as WebAssembly.Memory).buffer"
	}
	notes := func(indent string) string {
		var b strings.Builder
		for k, sz := range blocks {
			if sz.NotesBytes > 0 {
				fmt.Fprintf(&b, "%s_fail = _fail || _notes(_inBase, _sd + %d, len, %d, '%s');\n", indent, setBlocksAt+k*abi.SearchBlockBytes, sz.NotesBytes, find)
			}
			if sz.BTMemoBytes > 0 {
				fmt.Fprintf(&b, "%s_fail = _fail || _btmemo(_inBase, _sd + %d, len, %d, '%s');\n", indent, setBlocksAt+k*abi.SearchBlockBytes, sz.BTMemoBytes, find)
			}
		}
		return b.String()
	}
	failDecl := "let _fail = null;"
	if ts {
		failDecl = "let _fail: Error | null = null;"
	}
	setup := fmt.Sprintf(`    // The split members' search blocks (docs/wasm.md, "The search block"),
    // one per member and per iterator, named by a second descriptor that
    // carries them: the module reads the ordinary one's four fields from it.
    const _sd = _align(_bump), _sdEnd = _sd + %[1]d;
    try {
        _grow(_sdEnd);
    } catch (e) {
        if (e instanceof RangeError) throw new Error("regexped: %[2]s: no memory for this scan's search blocks");
        throw e;
    }
    _bump = _sdEnd;
    _regs.push({ at: _sd, top: _bump, free: false, owner: _inBase }); // freed with the iterator (_close)
    _mem.fill(0, _sd, _sdEnd);
    {
        // The ordinary descriptor's four fields, then this one's magic and
        // blocks over them: written by index, read by none.
        const _v = new Uint32Array(%[3]s, _sd, 6);
        _v.set(new Uint32Array(%[3]s, scratchBase, 4));
        _v[0] = %[4]d; _v[4] = _sd + %[5]d; _v[5] = %[6]d;
    }
    // A block's notes or memo that could not be had: thrown at the NEXT call,
    // so the matches of the call that asked for them are delivered.
    %[7]s
`, setBlocksBytes(blocks), find, mem, abi.FindScratchMagicBlocks, setBlocksAt, len(blocks), failDecl)
	edit := func(fn string, batch bool) {
		head := "export function* " + fn + "("
		i := strings.Index(section, head)
		if i < 0 {
			panic("generate: jsSetWithBlocks: no generator " + fn)
		}
		j := strings.Index(section[i:], "\n}\n")
		if j < 0 {
			panic("generate: jsSetWithBlocks: unterminated generator " + fn)
		}
		body := section[i : i+j]
		rep := func(old, new string) {
			if strings.Count(body, old) != 1 {
				panic("generate: jsSetWithBlocks: anchor not found once in " + fn + ": " + old)
			}
			body = strings.Replace(body, old, new, 1)
		}
		// throwBefore puts the pending-failure throw on its own line before
		// the statement holding marker: the export call, which the rep just
		// before it has put there exactly once.
		throwBefore := func(marker string) {
			at := strings.Index(body, marker)
			ls := strings.LastIndex(body[:at], "\n") + 1
			ind := body[ls : ls+len(body[ls:])-len(strings.TrimLeft(body[ls:], " "))]
			body = body[:ls] + ind + "if (_fail) throw _fail;\n" + body[ls:]
		}
		// After the ordinary descriptor is written.
		k := strings.Index(body, ", scratchBase, 4).set([")
		if k < 0 {
			panic("generate: jsSetWithBlocks: no descriptor in " + fn)
		}
		e := strings.Index(body[k:], "\n") + k + 1
		pre := ""
		if batch {
			// The batch entry runs many finds per call: every notes-keeping
			// block gets its notes up front, not when it arms.
			for k, sz := range blocks {
				if sz.NotesBytes > 0 {
					pre += fmt.Sprintf("    _fail = _fail || _notes(_inBase, _sd + %d, len, %d, '%s', true);\n", setBlocksAt+k*abi.SearchBlockBytes, sz.NotesBytes, find)
				}
			}
		}
		body = body[:e] + setup + pre + body[e:]
		// The answer cache's region goes into the descriptor the calls carry.
		// Not every find carries a cache, so the call may be absent — but one
		// left naming the ordinary descriptor hands the module a region it
		// never reads, so a spelling this no longer matches is a build failure.
		body = strings.Replace(body, "_lazy(cacheBase, cacheBytes, scratchBase, ", "_lazy(cacheBase, cacheBytes, _sd, ", 1)
		if strings.Contains(body, "_lazy(cacheBase, cacheBytes, scratchBase") {
			panic("generate: jsSetWithBlocks: the _lazy call in " + fn + " still names the ordinary descriptor")
		}
		if batch {
			// The arguments only: JS calls `_exp['…'](`, TypeScript
			// `(_exp['…'] as Function)(`.
			rep("(_inBase, len, cursor, scratchBase, ", "(_inBase, len, cursor, _sd, ")
			throwBefore("(_inBase, len, cursor, _sd, ")
			rep("        const done = (BigInt.asUintN(64, packed) >> 32n) === 0xFFFFFFFFn;\n",
				"        const done = (BigInt.asUintN(64, packed) >> 32n) === 0xFFFFFFFFn;\n        if (!done) {\n"+notes("            ")+"        }\n")
		} else {
			rep("scratchBase, _outBase, ", "_sd, _outBase, ")
			throwBefore("_sd, _outBase, ")
			rep("        if (n <= 0) break;\n", "        if (n <= 0) break;\n"+notes("        "))
		}
		section = section[:i] + body + section[i+j:]
	}
	edit(find, strings.Contains(section, "_exp['"+config.SetBatchExportName(find)+"']"))
	return section
}

// goSetWithBlocks adds the members' blocks to a generated Go set iterator
// (genGoSetBody), or returns body unchanged when blocks is empty.
func goSetWithBlocks(body, find string, blocks []compile.SearchSize) string {
	return goSetWithBlocksCounted(body, find, blocks, nil)
}

// goSetWithBlocksCounted is goSetWithBlocks with the max_memory count.
func goSetWithBlocksCounted(body, find string, blocks []compile.SearchSize, mc *memCount) string {
	if len(blocks) == 0 {
		return body
	}
	i := strings.Index(body, "type "+find+"Iter struct {")
	if i < 0 {
		panic("generate: goSetWithBlocks: no iterator for " + find)
	}
	j := strings.Index(body[i+1:], "\ntype ")
	if j < 0 {
		j = len(body)
	} else {
		j += i + 1
	}
	src := body[i:j]
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: goSetWithBlocks: anchor not found once in the " + find + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	rep("\tscratch [4]uint32\n", "\tscratch [6]uint32\n"+
		"\t// The set's search blocks (docs/wasm.md, \"The search block\"), named\n"+
		"\t// by the descriptor's fifth field, their notes once one arms and their\n"+
		"\t// Backtracking memos once one trips.\n"+
		"\tblocks  []searchBlock\n\tnotes   [][]byte\n\tbtmemos [][]byte\n")
	rep("\t\titer.scratch[0] = "+fmt.Sprint(abi.FindScratchMagic)+"\n",
		fmt.Sprintf("\t\tif iter.blocks == nil {\n\t\t\titer.blocks = make([]searchBlock, %[1]d)\n\t\t\titer.notes = make([][]byte, %[1]d)\n\t\t\titer.btmemos = make([][]byte, %[1]d)\n\t\t}\n", len(blocks))+
			"\t\titer.scratch[0] = "+fmt.Sprint(abi.FindScratchMagicBlocks)+"\n"+
			"\t\titer.scratch[4] = uint32(uintptr(unsafe.Pointer(&iter.blocks[0])))\n"+
			fmt.Sprintf("\t\titer.scratch[5] = %d\n", len(blocks)))
	var notes strings.Builder
	for k, sz := range blocks {
		if sz.NotesBytes > 0 {
			notes.WriteString(goHelperCall(fmt.Sprintf("searchNotes(&iter.blocks[%d], &iter.notes[%d], len(input), %d", k, k, sz.NotesBytes), "\t\t\t", mc))
		}
		if sz.BTMemoBytes > 0 {
			notes.WriteString(goHelperCall(fmt.Sprintf("searchBTMemo(&iter.blocks[%d], &iter.btmemos[%d], len(input), %d", k, k, sz.BTMemoBytes), "\t\t\t", mc))
		}
	}
	rep("\t\t\titer.pending, iter.consumed = tupleCount, 0\n", notes.String()+"\t\t\titer.pending, iter.consumed = tupleCount, 0\n")
	return body[:i] + src + body[j:]
}

// cNotesPairDecl is the header declaration of `<func>_notes_bytes` /
// `<func>_set_notes`: per-search notes and a Backtracking memo in the
// CALLER's memory, for a build with no allocator, as `<find>_cache_bytes` /
// `<find>_set_cache` are for a set's answer cache. Every find and groups
// iterator — and every set scanner — has the pair, so the same source compiles
// against any pattern and either output kind; it does nothing where nothing is
// needed. what names the object ("iterator" or "scanner") and next its call.
func cNotesPairDecl(funcName, objType, what, next string) string {
	return fmt.Sprintf(`/* Per-search NOTES and a Backtracking MEMO in YOUR memory: for a build with
   no allocator (-DRX_SET_CACHE=0), or one that wants to place them itself.

   %[1]s_notes_bytes says how many bytes a scan over an input of len may need
   for them. 0 means none: the scan keeps neither, or the build is
   wasm_format: component, whose regexp component keeps its own.
   %[1]s_set_notes hands a buffer of at least that many bytes to a %[3]s;
   call it after _init and before the first %[4]s. Without them (and without
   an allocator) a scan over input that makes each call read past its match,
   or that exhausts a Backtracking work budget, costs time quadratic in the
   input; the answers are the same either way.

       size_t need = %[1]s_notes_bytes(len);
       %[1]s_init(&it, input, len, 0);
       if (need && need <= sizeof mem) %[1]s_set_notes(&it, mem, sizeof mem);

   0 on success, and when no buffer is needed (buf is then not used).
   RX_ERR_RANGE when bytes is below what this input needs, RX_ERR_NULL_ARG for
   a null %[3]s or a null buf that is needed; on an error the %[3]s is
   unchanged. With an allocator the buffer is used in its place.

   It zeroes the buffer, which must outlive the scan and serve ONE %[3]s at a
   time; _free never frees it, and _init forgets it, so a restarted scan hands
   it over again. Any alignment works. */
size_t %[1]s_notes_bytes(size_t len);
int %[1]s_set_notes(%[2]s *it, void *buf, size_t bytes);

`, funcName, objType, what, next)
}

// cNotesPairNoop defines the pair where the scan needs nothing from its
// caller: an export that keeps neither notes nor a memo, and every export of a
// component build.
func cNotesPairNoop(funcName, objType string) string {
	return fmt.Sprintf(`size_t %[1]s_notes_bytes(size_t len) {
    (void)len;
    return 0;
}

int %[1]s_set_notes(%[2]s *it, void *buf, size_t bytes) {
    (void)buf; (void)bytes;
    return it ? 0 : RX_ERR_NULL_ARG;
}

`, funcName, objType)
}

// cNotesPairDefs defines the pair for a module build's find or groups
// iterator: its notes, then — 8-aligned after them — its memo, the layout
// cWithSearch's _next slices the buffer by.
func cNotesPairDefs(funcName, iterType string, sz compile.SearchSize) string {
	if sz.NotesBytes == 0 && sz.BTMemoBytes == 0 {
		return cNotesPairNoop(funcName, iterType)
	}
	return fmt.Sprintf(`size_t %[1]s_notes_bytes(size_t len) {
    if (len > 0x7FFFFFFF) return 0;
    unsigned long long m = (unsigned long long)len + 1;
    unsigned long long n = ((m * %[3]dULL + 7) & ~7ULL) + m * %[4]dULL;
    return n > (size_t)-1 ? 0 : (size_t)n;
}

int %[1]s_set_notes(%[2]s *it, void *buf, size_t bytes) {
    if (!it) return RX_ERR_NULL_ARG;
    size_t need = %[1]s_notes_bytes(it->len);
    if (need == 0) return 0;
    if (!buf) return RX_ERR_NULL_ARG;
    if (bytes < need) return RX_ERR_RANGE;
    unsigned char *p = (unsigned char *)buf;
    for (size_t i = 0; i < need; i++) p[i] = 0;
    it->given = p;
    return 0;
}

`, funcName, iterType, sz.NotesBytes, sz.BTMemoBytes)
}

// cSetNotesSlices is the sizes, per input position, of the slices a set
// scanner's caller buffer is cut into: each block's notes, then its memo, in
// block order, skipping what a block does not keep.
func cSetNotesSlices(blocks []compile.SearchSize) []int {
	var out []int
	for _, sz := range blocks {
		if sz.NotesBytes > 0 {
			out = append(out, sz.NotesBytes)
		}
		if sz.BTMemoBytes > 0 {
			out = append(out, sz.BTMemoBytes)
		}
	}
	return out
}

// cSetNotesSlice is the index among cSetNotesSlices of block k's notes (memo
// false) or memo (memo true).
func cSetNotesSlice(blocks []compile.SearchSize, k int, memo bool) int {
	n := 0
	for j := 0; j < k; j++ {
		if blocks[j].NotesBytes > 0 {
			n++
		}
		if blocks[j].BTMemoBytes > 0 {
			n++
		}
	}
	if memo && blocks[k].NotesBytes > 0 {
		n++
	}
	return n
}

// cSetNotesPairDefs defines the pair for a module build's set scanner, and the
// helper its call slices the caller's buffer with (cSetNotesAt): every slice
// 8-aligned, in cSetNotesSlices order.
func cSetNotesPairDefs(find, scannerType string, blocks []compile.SearchSize) string {
	slices := cSetNotesSlices(blocks)
	if len(slices) == 0 {
		return cNotesPairNoop(find, scannerType)
	}
	var sum, at strings.Builder
	for i, nb := range slices {
		if i > 0 {
			sum.WriteString(" + ")
		}
		fmt.Fprintf(&sum, "((m * %dULL + 7) & ~7ULL)", nb)
		fmt.Fprintf(&at, "    if (slice > %d) at += (m * %d + 7) & ~(size_t)7;\n", i, nb)
	}
	return fmt.Sprintf(`size_t %[1]s_notes_bytes(size_t len) {
    if (len > 0x7FFFFFFF) return 0;
    unsigned long long m = (unsigned long long)len + 1;
    unsigned long long n = %[3]s;
    return n > (size_t)-1 ? 0 : (size_t)n;
}

int %[1]s_set_notes(%[2]s *it, void *buf, size_t bytes) {
    if (!it) return RX_ERR_NULL_ARG;
    size_t need = %[1]s_notes_bytes(it->len);
    if (need == 0) return 0;
    if (!buf) return RX_ERR_NULL_ARG;
    if (bytes < need) return RX_ERR_RANGE;
    unsigned char *p = (unsigned char *)buf;
    for (size_t i = 0; i < need; i++) p[i] = 0;
    it->given = p;
    return 0;
}

/* Where slice (cSetNotesSlices order) starts in a caller's buffer. */
static size_t rx_%[1]s_given_at_(size_t len, int slice) {
    size_t m = len + 1, at = 0;
%[4]s    return at;
}

`, find, scannerType, sum.String(), at.String())
}

// cSetNotesAt is the expression a set scanner's call hands block k's notes
// (memo false) or memo (memo true) from: the caller's buffer at that slice, or
// 0 when the caller handed none.
func cSetNotesAt(find string, blocks []compile.SearchSize, k int, memo bool) string {
	return fmt.Sprintf("(s->given ? s->given + rx_%s_given_at_(s->len, %d) : 0)", find, cSetNotesSlice(blocks, k, memo))
}
