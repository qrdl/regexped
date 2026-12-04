package generate

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// ---------------------------------------------------------------------------
// The max_memory COUNT of a merged module's stubs.
//
// max_memory is ONE limit for the whole config file: the module's own memory
// plus everything its stubs hold for searches. A standalone module (JS/TS) and
// a component keep all of that in the one memory the engine limits, so the
// engine enforces it. A MERGED module's stubs (Rust, Go, C, AssemblyScript)
// keep their buffers in the PROGRAM's memory, which the module's maximum does
// not cover, so the stub counts them itself: one number per stub, added to
// when a buffer is taken and subtracted from when it is given back, checked
// before every take against
//
//	module memory + held + new bytes <= max_memory
//
// where "module memory" is a CONSTANT: the module's own memory at load, its
// tables. A module with Backtracking code grows its own memory at run time
// outside this check (the engine still limits it to max_memory), so there the
// total can reach up to twice max_memory; for a module with no Backtracking
// code the check is exact.
//
// What is counted: every buffer the stub hands to the module — the search
// block, a set's gate array, tuple buffer and scratch descriptor, the slots of
// a groups call, notes, a Backtracking memo, the answer cache, a wide `_all`
// bitmap — whether it is a field of an iterator or an allocation. Not counted:
// a buffer the CALLER hands over (C's `<func>_set_notes`), which is the
// caller's own memory, as the input is.
//
// A take that does not fit is the stub's OUT OF MEMORY error; for the answer
// cache, which is optional, it is a refused region and the drive walks.

// memCount is what a merged stub's count is generated from.
type memCount struct {
	// limit is max_memory in bytes, as the engine applies it (whole pages).
	limit uint64
	// module is the module's own memory at load, in bytes.
	module uint64
}

// memCountFor returns the count for cfg's merged stubs, or nil when there is
// none to keep: max_memory unset, or a component, whose memory the engine
// limits. A config that does not compile has no count; `compile` reports it.
func memCountFor(cfg config.BuildConfig) *memCount {
	if !cfg.MaxMemory.IsSet() || cfg.Component() {
		return nil
	}
	pages, _ := cfg.MaxMemory.Pages()
	wasm, err := compile.CompileModule(cfg, &compile.Reporter{})
	if err != nil {
		return nil
	}
	return &memCount{limit: uint64(pages) * utils.WasmPageSize, module: moduleMemoryBytes(wasm)}
}

// moduleMemoryBytes is the size at load of the memory wasm defines (its
// memory section's minimum), 0 when it defines none.
func moduleMemoryBytes(wasm []byte) uint64 {
	sec, ok := utils.Section(wasm, 5)
	if !ok {
		return 0
	}
	n, err := utils.ParseMemorySection(sec)
	if err != nil {
		return 0
	}
	return uint64(n)
}

// rustCountPreamble is the Rust count: one atomic number per stub, and the
// take / give pair every counted buffer goes through. u64, not usize: a
// wasm32 usize cannot hold max_memory's 4 GiB.
func rustCountPreamble(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return fmt.Sprintf(`/// The memory this stub holds for searches, counted against max_memory
/// together with the module's own memory (docs/rust-api.md, "Out of memory").
static RX_HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// max_memory, in bytes.
const RX_MAX_MEMORY: u64 = %d;
/// The module's own memory at load: its tables.
const RX_MODULE_MEMORY: u64 = %d;

/// Takes n bytes on the count; false when they would pass max_memory.
#[allow(dead_code)]
fn rx_take(n: u64) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let mut cur = RX_HELD.load(Relaxed);
    loop {
        if RX_MODULE_MEMORY.saturating_add(cur).saturating_add(n) > RX_MAX_MEMORY {
            return false;
        }
        match RX_HELD.compare_exchange_weak(cur, cur + n, Relaxed, Relaxed) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}

/// Gives n bytes back.
#[allow(dead_code)]
fn rx_give(n: u64) {
    RX_HELD.fetch_sub(n, std::sync::atomic::Ordering::Relaxed);
}

`, mc.limit, mc.module)
}

// rustWithCount counts a generated Rust find or groups iterator's buffers
// (memCount), or returns src unchanged when there is no count or the iterator
// holds nothing. fixed is what it holds from its first call to its drop: the
// search block, a groups call's slots. Taken at the FIRST call, not at
// construction, so the constructor keeps its infallible signature; a take that
// does not fit is that call's Err(Error::OutOfMemory).
func rustWithCount(src, funcName, iterName string, fixed int, sz compile.SearchSize, mc *memCount, groups bool) string {
	if mc == nil || fixed == 0 {
		return src
	}
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: rustWithCount: anchor not found once in the " + funcName + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	rep("    done: bool,\n", "    done: bool,\n    /// Bytes this iterator holds on the max_memory count; 0 before its first call.\n    held: u64,\n")
	rep("prev_end: None, done: false", "prev_end: None, done: false, held: 0")
	take := func(indent string) string {
		return indent + "if self.held == 0 {\n" +
			indent + fmt.Sprintf("    if !rx_take(%d) {\n", fixed) +
			indent + "        self.done = true;\n" +
			indent + "        return Some(Err(Error::OutOfMemory));\n" +
			indent + "    }\n" +
			indent + fmt.Sprintf("    self.held = %d;\n", fixed) +
			indent + "}\n"
	}
	if groups {
		rep("            if self.done || self.offset > self.input.len() {\n                return None;\n            }\n",
			"            if self.done || self.offset > self.input.len() {\n                return None;\n            }\n"+take("            "))
	} else {
		rep("        if self.done || self.offset > self.input.len() {\n            return None;\n        }\n",
			"        if self.done || self.offset > self.input.len() {\n            return None;\n        }\n"+take("        "))
	}
	if sz.NotesBytes > 0 {
		rep(fmt.Sprintf("&mut self.notes, self.input.len(), %d) {", sz.NotesBytes), fmt.Sprintf("&mut self.notes, self.input.len(), %d, &mut self.held) {", sz.NotesBytes))
	}
	if sz.BTMemoBytes > 0 {
		rep(fmt.Sprintf("&mut self.btmemo, self.input.len(), %d) {", sz.BTMemoBytes), fmt.Sprintf("&mut self.btmemo, self.input.len(), %d, &mut self.held) {", sz.BTMemoBytes))
	}
	return src + fmt.Sprintf("impl Drop for %s<'_> {\n    fn drop(&mut self) {\n        rx_give(self.held);\n    }\n}\n\n", iterName)
}

// searchFixedBytes is the search block an iterator with one holds.
func searchFixedBytes(sz compile.SearchSize) int {
	if sz.Block() {
		return abi.SearchBlockBytes
	}
	return 0
}

// rustCallTake / rustCallGive count a buffer one call hands the module (a
// wide `_all` bitmap): taken before the call, given back after it.
func rustCallTake(mc *memCount, n int) string {
	if mc == nil {
		return ""
	}
	return fmt.Sprintf("    if !rx_take(%d) { return Err(Error::OutOfMemory); }\n", n)
}

func rustCallGive(mc *memCount, n int) string {
	if mc == nil {
		return ""
	}
	return fmt.Sprintf("    rx_give(%d);\n", n)
}

// rustCacheHeldExpr is the answer cache's header bytes a set iterator holds
// from construction: its length, 0 when the plan gave none.
func rustCacheHeldExpr(offered bool) string {
	if !offered {
		return "0"
	}
	return "(self.cache.len() * 4) as u64"
}

// rustCountCache puts the answer cache's region on the count: a region that
// does not fit is refused as one that cannot be allocated is — the module then
// walks — and the header it replaces is given back.
func rustCountCache(src string) string {
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: rustCountCache: anchor not found once: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	grant := func(words string) string {
		return "rx_take((" + words + " * 4) as u64) && (v.try_reserve_exact(" + words + ").is_ok() || { rx_give((" + words + " * 4) as u64); false })"
	}
	if strings.Contains(src, "let mut had = v.try_reserve_exact(words).is_ok();") {
		rep("let mut had = v.try_reserve_exact(words).is_ok();", "let mut had = "+grant("words")+";")
		rep("if only < words && v.try_reserve_exact(only).is_ok() {", "if only < words && "+grant("only")+" {")
	} else {
		rep("if v.try_reserve_exact(words).is_ok() {", "if "+grant("words")+" {")
	}
	rep("                    self.cache = v;\n",
		"                    let old = (self.cache.len() * 4) as u64;\n"+
			"                    self.cache = v;\n"+
			"                    rx_give(old);\n"+
			"                    self.held = self.held - old + (words * 4) as u64;\n")
	return src
}

// goCountPreamble is the Go count: one number per stub and its take / give
// pair. Plain, not atomic: a wasip1 program runs one goroutine at a time.
func goCountPreamble(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return fmt.Sprintf(`// rxMemHeld is the memory this stub holds for searches, counted against
// max_memory together with the module's own memory (docs/go-api.md, "Out of
// memory"). Every iterator adds to it and its Close() gives it back.
var rxMemHeld uint64

const (
	// rxMaxMemory is max_memory, in bytes.
	rxMaxMemory = %d
	// rxModuleMemory is the module's own memory at load: its tables.
	rxModuleMemory = %d
)

// rxMemTake takes n bytes on the count; false when they would pass max_memory.
func rxMemTake(n uint64) bool {
	if rxModuleMemory+rxMemHeld+n > rxMaxMemory {
		return false
	}
	rxMemHeld += n
	return true
}

// rxMemGive gives n bytes back.
func rxMemGive(n uint64) {
	rxMemHeld -= n
}

`, mc.limit, mc.module)
}

// goHelperCall is one notes / memo helper call (call without its closing
// parenthesis): a plain statement with no count, and with one a test whose
// refusal is recorded in iter.err, which the loop returns before its next call.
func goHelperCall(call, indent string, mc *memCount) string {
	if mc == nil {
		return indent + call + ")\n"
	}
	return indent + "if !" + call + ", &iter.held) {\n" + indent + "\titer.err = ErrOutOfMemory\n" + indent + "}\n"
}

// goIterClose gives a generated Go find or groups iterator its MANDATORY
// Close() and, with a count, counts what it holds: fixed bytes (its search
// block, a groups call's slots) taken when ranging first starts, notes and a
// memo when they are allocated, all given back by Close().
func goIterClose(src, funcName string, fixed int, sz compile.SearchSize, mc *memCount) string {
	rep := func(old, new string) {
		if strings.Count(src, old) != 1 {
			panic("generate: goIterClose: anchor not found once in the " + funcName + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	release := "\titer.done = true\n"
	if sz.Block() {
		release += "\titer.notes, iter.btmemo = nil, nil\n"
	}
	counted := mc != nil && fixed > 0
	if counted {
		release += "\trxMemGive(iter.held)\n\titer.held = 0\n"
		rep("\tprevEnd int\n", "\tprevEnd int\n\t// held is what this iterator holds on the max_memory count; 0 before\n\t// its first range and after Close().\n\theld uint64\n")
		rep("\t\tif iter.done {\n\t\t\treturn\n\t\t}\n",
			"\t\tif iter.done {\n\t\t\treturn\n\t\t}\n"+fmt.Sprintf(
				"\t\tif iter.held == 0 {\n\t\t\tif !rxMemTake(%[1]d) {\n\t\t\t\titer.err = ErrOutOfMemory\n\t\t\t\titer.done = true\n\t\t\t\treturn\n\t\t\t}\n\t\t\titer.held = %[1]d\n\t\t}\n", fixed))
		if sz.NotesBytes > 0 || sz.BTMemoBytes > 0 {
			rep("\t\tfor pos <= len(input) {\n",
				"\t\tfor pos <= len(input) {\n\t\t\t// Notes or a memo the count refused: after the match of the\n\t\t\t// call that asked for them.\n\t\t\tif iter.err != nil {\n\t\t\t\titer.done = true\n\t\t\t\treturn\n\t\t\t}\n")
		}
	}
	return src + fmt.Sprintf(`// Close ends the iteration and gives back what the iterator holds. It is
// MANDATORY: call it when you are done with the iterator, typically with
// defer right after creating it. The garbage collector frees the memory
// either way, but with max_memory set the iterator's bytes stay counted until
// Close(), so an iterator left without Close() may lead to false
// ErrOutOfMemory errors. A second Close() does nothing.
func (iter *%sIter) Close() {
%s}

`, funcName, release)
}

// goSetClose gives a generated Go set iterator (genGoSetBody) its MANDATORY
// Close() and, with a count, counts what it holds: its fixed buffers (gate
// array, tuple buffer, scratch descriptor, search blocks) when ranging first
// starts, the answer cache's header and region, notes and memos when they are
// allocated — all given back by Close().
func goSetClose(body, find string, fixed int, blocks bool, mc *memCount) string {
	i := strings.Index(body, "type "+find+"Iter struct {")
	if i < 0 {
		panic("generate: goSetClose: no iterator for " + find)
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
			panic("generate: goSetClose: anchor not found once in the " + find + " iterator: " + old)
		}
		src = strings.Replace(src, old, new, 1)
	}
	release := "\titer.done = true\n\titer.gates, iter.buf = nil, nil\n"
	cache := strings.Contains(src, "\tcache      []uint32\n")
	if cache {
		release += "\titer.cache = nil\n"
	}
	if blocks {
		release += "\titer.blocks, iter.notes, iter.btmemos = nil, nil, nil\n"
	}
	if mc != nil {
		release += "\trxMemGive(iter.held)\n\titer.held = 0\n"
		rep("\tconsumed int32\n", "\tconsumed int32\n\t// held is what this iterator holds on the max_memory count; 0 before\n\t// its first range and after Close().\n\theld uint64\n")
		rep("\t\tif iter.done {\n\t\t\treturn\n\t\t}\n",
			"\t\tif iter.done {\n\t\t\treturn\n\t\t}\n"+fmt.Sprintf(
				"\t\tif iter.held == 0 {\n\t\t\tif !rxMemTake(%[1]d) {\n\t\t\t\titer.err = ErrOutOfMemory\n\t\t\t\titer.done = true\n\t\t\t\treturn\n\t\t\t}\n\t\t\titer.held = %[1]d\n\t\t}\n", fixed))
		if cache {
			hdr := fmt.Sprint(config.SetOverlapCheckpointHeaderBytes)
			// The header: taken with the plan, or no cache at all.
			k := strings.Index(src, "\t\t\tif n := ")
			if k < 0 {
				panic("generate: goSetClose: no cache plan in " + find)
			}
			e := strings.Index(src[k:], " {\n")
			src = src[:k+e] + " && rxMemTake(" + hdr + ")" + src[k+e:]
			rep("\t\t\t\titer.cacheBytes = n\n", "\t\t\t\titer.cacheBytes = n\n\t\t\t\titer.held += "+hdr+"\n")
			// The region: refused like one that cannot be had — the module
			// walks — and the header it replaces given back.
			rep("\t\t\t\tc := make([]uint32, (iter.cacheBytes+3)/4)\n",
				"\t\t\t\twords := (iter.cacheBytes + 3) / 4\n"+
					"\t\t\t\tif !rxMemTake(words * 4) {\n"+
					fmt.Sprintf("\t\t\t\t\titer.cache[%d] = 0\n", config.SetOverlapHdrLazyOff/4)+
					"\t\t\t\t\tcontinue\n\t\t\t\t}\n"+
					"\t\t\t\told := uint64(len(iter.cache) * 4)\n"+
					"\t\t\t\titer.held += words*4 - old\n"+
					"\t\t\t\trxMemGive(old)\n"+
					"\t\t\t\tc := make([]uint32, words)\n")
		}
		if blocks {
			rep("\t\t\ttupleCount := ffi_",
				"\t\t\t// Notes or a memo the count refused: after the matches of the\n\t\t\t// call that asked for them.\n\t\t\tif iter.err != nil {\n\t\t\t\titer.done = true\n\t\t\t\treturn\n\t\t\t}\n\t\t\ttupleCount := ffi_")
		}
	}
	rep("func (iter *"+find+"Iter) Err() error { return iter.err }\n",
		"func (iter *"+find+"Iter) Err() error { return iter.err }\n\n"+
			"// Close ends the iteration and gives back what the iterator holds. It is\n"+
			"// MANDATORY: call it when you are done with the iterator, typically with\n"+
			"// defer right after creating it. The garbage collector frees the memory\n"+
			"// either way, but with max_memory set the iterator's bytes stay counted until\n"+
			"// Close(), so an iterator left without Close() may lead to false\n"+
			"// ErrOutOfMemory errors. A second Close() does nothing.\n"+
			"func (iter *"+find+"Iter) Close() {\n"+release+"}\n")
	return body[:i] + src + body[j:]
}

// goCallCount counts a buffer one call hands the module (a wide `_all`
// bitmap): the take before the call, and the give after it.
func goCallCount(mc *memCount, n int) (take, give string) {
	if mc == nil {
		return "", ""
	}
	return fmt.Sprintf("\tif !rxMemTake(%d) {\n\t\treturn nil, ErrOutOfMemory\n\t}\n", n),
		fmt.Sprintf("\trxMemGive(%d)\n", n)
}

// goSetFixedBytes is what a Go set iterator holds from its first range to
// Close(): the gate array, the tuple buffer, the scratch descriptor and any
// search blocks.
func goSetFixedBytes(s config.SetConfig, cfg config.BuildConfig, blocks int) int {
	scratch := 16
	if blocks > 0 {
		scratch = 24
	}
	return 4*idSpaceSize(s, cfg) + 12*patternsInSet(s, cfg) + scratch + blocks*abi.SearchBlockBytes
}

// cCountPreamble is the C count, in the .c: one number per stub and its take
// / give pair. static, so two stubs in one program keep a count each.
func cCountPreamble(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return fmt.Sprintf(`/* The memory this stub holds for searches, counted against max_memory
   together with the module's own memory (docs/c-api.md, "Out of memory").
   Every iterator and scanner adds to it in _init and gives it back in _free,
   which is why _free is REQUIRED for every one of them. */
static unsigned long long rx_mem_held_ = 0;
/* max_memory, and the module's own memory at load: its tables. */
static const unsigned long long rx_max_memory_ = %dULL;
static const unsigned long long rx_module_memory_ = %dULL;

/* Takes n bytes on the count; 0 when they would pass max_memory. */
__attribute__((unused)) static int rx_mem_take_(unsigned long long n) {
    if (rx_module_memory_ + rx_mem_held_ + n > rx_max_memory_) return 0;
    rx_mem_held_ += n;
    return 1;
}

/* Gives n bytes back. */
__attribute__((unused)) static void rx_mem_give_(unsigned long long n) {
    rx_mem_held_ -= n;
}

`, mc.limit, mc.module)
}

// cCountHelpers counts the notes / memo helpers' own allocations: a calloc the
// count refuses is that search's RX_ERR_OUT_OF_MEMORY; a buffer the caller
// handed over is the caller's memory and is not counted.
func cCountHelpers(src string, mc *memCount) string {
	if mc == nil {
		return src
	}
	for _, f := range []string{"notes", "memo"} {
		src = strings.Replace(src, "unsigned char **"+f+", size_t len, size_t nb, unsigned char *given) {",
			"unsigned char **"+f+", size_t len, size_t nb, unsigned char *given, unsigned long long *held) {", 1)
		src = strings.Replace(src, "        p = (unsigned char *)calloc(n, 1);\n        if (!p) return RX_ERR_OUT_OF_MEMORY;\n        *"+f+" = p;\n",
			"        if (!rx_mem_take_(n)) return RX_ERR_OUT_OF_MEMORY;\n"+
				"        p = (unsigned char *)calloc(n, 1);\n"+
				"        if (!p) { rx_mem_give_(n); return RX_ERR_OUT_OF_MEMORY; }\n"+
				"        *held += n;\n        *"+f+" = p;\n", 1)
	}
	src = strings.Replace(src, "#else\n    (void)notes;\n", "#else\n    (void)notes; (void)held;\n", 1)
	src = strings.Replace(src, "#else\n    (void)memo;\n", "#else\n    (void)memo; (void)held;\n", 1)
	return src
}

// cWithCount counts a generated C find or groups iterator's buffers: fixed
// bytes (its search block, a groups call's slots) taken in _init — a take that
// does not fit is _init's RX_ERR_OUT_OF_MEMORY — notes and a memo when they
// are allocated, all given back by _free. Unchanged with no count or nothing
// to count.
func cWithCount(h, c, funcName, iterType string, fixed int, sz compile.SearchSize, mc *memCount) (string, string) {
	if mc == nil || fixed == 0 {
		return h, c
	}
	rep := func(src *string, old, new string) {
		if strings.Count(*src, old) != 1 {
			panic("generate: cWithCount: anchor not found once in the " + funcName + " iterator: " + old)
		}
		*src = strings.Replace(*src, old, new, 1)
	}
	rep(&h, "} "+iterType+";", "    /* Opaque: the bytes this iterator holds on the max_memory count. */\n    unsigned long long held;\n} "+iterType+";")
	if strings.Contains(c, "    if (!iter) return RX_ERR_NULL_ARG;\n") {
		rep(&c, "    if (!iter) return RX_ERR_NULL_ARG;\n", "    if (!iter) return RX_ERR_NULL_ARG;\n    iter->held = 0;\n")
	} else {
		rep(&c, "    if (!iter || (!input && len > 0)) return RX_ERR_NULL_ARG; /* (NULL, 0) is the empty input */\n",
			"    if (!iter) return RX_ERR_NULL_ARG;\n    iter->held = 0;\n    if (!input && len > 0) return RX_ERR_NULL_ARG; /* (NULL, 0) is the empty input */\n")
	}
	rep(&c, "    iter->scratch[1] = 0;\n    return 0;\n}\n",
		fmt.Sprintf("    iter->scratch[1] = 0;\n    if (!rx_mem_take_(%[1]d)) { iter->done = 1; return RX_ERR_OUT_OF_MEMORY; }\n    iter->held = %[1]d;\n    return 0;\n}\n", fixed))
	rep(&c, "    if (!iter) return;\n    iter->done = 1;\n", "    if (!iter) return;\n    iter->done = 1;\n    rx_mem_give_(iter->held);\n    iter->held = 0;\n")
	if sz.NotesBytes > 0 {
		rep(&c, fmt.Sprintf("&iter->notes, iter->len, %d, iter->given);", sz.NotesBytes),
			fmt.Sprintf("&iter->notes, iter->len, %d, iter->given, &iter->held);", sz.NotesBytes))
	}
	if sz.BTMemoBytes > 0 {
		k := strings.Index(c, fmt.Sprintf("&iter->btmemo, iter->len, %d, ", sz.BTMemoBytes))
		if k < 0 {
			panic("generate: cWithCount: no memo call in the " + funcName + " iterator")
		}
		e := strings.Index(c[k:], ");\n")
		c = c[:k+e] + ", &iter->held" + c[k+e:]
	}
	return h, c
}

// cCallCount counts a buffer one call hands the module (a wide `_all`
// bitmap): the take before the call, and the give after it.
func cCallCount(mc *memCount, n int) (take, give string) {
	if mc == nil {
		return "", ""
	}
	return fmt.Sprintf("    if (!rx_mem_take_(%d)) return RX_ERR_OUT_OF_MEMORY;\n", n), fmt.Sprintf("    rx_mem_give_(%d);\n", n)
}

// cSetFixedBytes is what a C set scanner holds from _init to _free: its gate
// array, its scratch descriptor, its search blocks and, for an answer cache,
// the header it hands over lazily. The tuple buffer is the caller's.
func cSetFixedBytes(idN, blocks int, cache bool) int {
	n := 4*idN + 16
	if blocks > 0 {
		n = 4*idN + 24 + blocks*abi.SearchBlockBytes
	}
	if cache {
		n += config.SetOverlapCheckpointHeaderBytes
	}
	return n
}

// cCountSetCache puts a C set scanner's answer-cache region on the count: a
// region the count refuses is one malloc could not give — the module walks —
// and one the scanner gives up for a caller's buffer is given back.
func cCountSetCache(api, wanted string) (string, string) {
	rep := func(src *string, old, new string) {
		if strings.Count(*src, old) != 1 {
			panic("generate: cCountSetCache: anchor not found once: " + old)
		}
		*src = strings.Replace(*src, old, new, 1)
	}
	rep(&api, "    if (s->cache_own) free(s->cache);\n",
		"    if (s->cache_own) {\n        free(s->cache);\n        rx_mem_give_(s->cache_words * 4);\n        s->held -= s->cache_words * 4;\n    }\n")
	rep(&wanted, "            unsigned *c = bytes ? (unsigned *)malloc(bytes) : 0;\n",
		"            unsigned *c = 0;\n            if (bytes && rx_mem_take_(bytes)) {\n                c = (unsigned *)malloc(bytes);\n                if (!c) rx_mem_give_(bytes);\n            }\n")
	if strings.Contains(wanted, "if (only < bytes && (c = (unsigned *)malloc(only)) != 0) bytes = only;") {
		rep(&wanted, "                if (only < bytes && (c = (unsigned *)malloc(only)) != 0) bytes = only;\n",
			"                if (only < bytes && rx_mem_take_(only)) {\n                    if ((c = (unsigned *)malloc(only)) != 0) bytes = only;\n                    else rx_mem_give_(only);\n                }\n")
	}
	rep(&wanted, "                s->cache = c; s->cache_words = bytes / 4; s->cache_own = 1;\n",
		"                s->cache = c; s->cache_words = bytes / 4; s->cache_own = 1;\n                s->held += bytes;\n")
	return api, wanted
}

// asMemoryPreamble is what every AssemblyScript stub's explicit memory goes
// through (F25: the stub holds no buffer the garbage collector frees; each one
// is heap.alloc'd and given back by its owner's free()), and, with a count,
// the count: one number per stub and its take / give pair.
func asMemoryPreamble(mc *memCount) string {
	out := `/** n zeroed bytes from heap.alloc. Every buffer this stub hands the module
 *  is explicit memory, given back by its owner's free() (docs/as-api.md). */
// @ts-ignore: decorator
@inline function _rxZeroed(n: usize): usize {
  const p = heap.alloc(n);
  memory.fill(p, 0, n);
  return p;
}

`
	if mc == nil {
		return out
	}
	return out + fmt.Sprintf(`/** The memory this stub holds for searches, counted against max_memory
 *  together with the module's own memory (docs/as-api.md, "Out of memory").
 *  Every iterator adds to it and its free() gives it back. */
let _rxMemHeld: u64 = 0;
/** max_memory, and the module's own memory at load: its tables. */
const _RX_MAX_MEMORY: u64 = %d;
const _RX_MODULE_MEMORY: u64 = %d;
/** A notes / memo helper's answer when max_memory leaves no room. */
const _RX_REFUSED: usize = <usize>-1;

/** Takes n bytes on the count; false when they would pass max_memory. */
function _rxMemTake(n: u64): bool {
  if (_RX_MODULE_MEMORY + _rxMemHeld + n > _RX_MAX_MEMORY) return false;
  _rxMemHeld += n;
  return true;
}

/** Gives n bytes back. */
function _rxMemGive(n: u64): void {
  _rxMemHeld -= n;
}

`, mc.limit, mc.module)
}

// asHeldField is an AssemblyScript iterator's count field, with a count.
func asHeldField(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return "  // What this iterator holds on the max_memory count.\n  private held: u64 = 0;\n"
}

// asFreeMethod is the MANDATORY free() of an AssemblyScript pattern iterator.
// /*FREE*/ marks where the buffers it holds are given back.
func asFreeMethod(mc *memCount) string {
	give := ""
	if mc != nil {
		give = "    _rxMemGive(this.held);\n    this.held = 0;\n"
	}
	return `  /** Gives back what this iterator holds. MANDATORY: call it when you are
   *  done with the iterator, also after a loop you leave early. Its memory is
   *  explicit (heap.alloc), so an iterator never given back keeps it for good,
   *  and with max_memory set its bytes stay counted, which may lead to false
   *  out-of-memory answers. A second free() does nothing; next() after it
   *  answers "finished". */
  free(): void {
    this.done = true;
    /*FREE*/
` + give + "  }\n"
}

// asStripAnchors removes the /*ALLOC*/ and /*FREE*/ markers an iterator with
// no search block kept.
func asStripAnchors(src string) string {
	return strings.ReplaceAll(strings.ReplaceAll(src, "    /*ALLOC*/\n", ""), "    /*FREE*/\n", "")
}
