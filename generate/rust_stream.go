package generate

// The Rust stub of a STREAMING pattern (A4; begun in Phase 3, extended in
// Phase 6): a stream value per streaming export — `<f>() -> Result<<F>Stream>`,
// then `push`, `step`, `finish`, `rebase`; `Drop` closes — over the two module
// ABI shapes (compile/stream_emit.go, compile/stream_find_emit.go).
//
// The stub holds all of a stream's memory (Part F): the state block A and the
// answer area B are fixed-size fields of the value, which may MOVE between
// calls (the module keeps no address); a `find` stream's input buffer I and
// notes buffer N are Vecs, allocated fallibly (`try_reserve`) and given back
// on drop. A `find` push is the four steps of A4: no module call before the
// first copy, `discardable`, the bytes that stay moved to I's start only when
// the chunk does not fit at its end, I grown to max(needed, 2 × its size)
// capped at max_input_buffer, then `push(a, dropped, written)`. `step` answers
// WANT NOTES by growing N (old records first; the module clears the rest) and calling
// `next` again.

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// streamTypeName is a stream's Rust type: "find_token" → "FindTokenStream".
func streamTypeName(funcName string) string {
	return strings.TrimSuffix(iterTypeName(funcName), "Iter") + "Stream"
}

// rustStreamErrorDocs document the error variants a streaming config's Error
// gains.
var rustStreamErrorDocs = map[string]string{
	"StreamFinished":   "push or finish after finish.",
	"BelowFloor":       "rebase(y) with y below the keep count; nothing changed.",
	"PositionOverflow": "a position would pass 2^32 - 1 (2^32 - 2 on a groups_func stream): a push, nothing taken (rebase first), or rebase(2^32 - 1) on a groups_func stream, nothing changed.",
	"InputBufferCap":   "the stream would keep more bytes than its max_input_buffer allows. The stream is dead.",
	"RebaseNotNow":     "rebase other than on a new stream or after NeedInput with no byte taken since; nothing changed.",
	"AttemptTooOld":    "an attempt has been alive for more than 2^31 bytes. The stream is dead.",
	"PendingStartsCap": "an overlapping set find stream would hold more pending match starts than its max_input_buffer allows. The stream is dead.",
	badBatchSize:       "a batch size of 0, or one whose results pass 2 GiB; nothing opened.",
}

// rustStreamErrorPreamble is rustErrorPreamble with the stream variants;
// statusMap adds rx_stream_error, the module stubs' map from a stream status
// (a component stub gets its errors from the WIT's error-code instead).
func rustStreamErrorPreamble(statusMap bool, cfg config.BuildConfig) string {
	p := rustErrorPreamble()
	var vars, arms, codes strings.Builder
	for _, e := range streamErrorsOf(cfg) {
		fmt.Fprintf(&codes, "        %d => Error::%s,\n", e.code, e.name)
		fmt.Fprintf(&vars, "    /// A stream: %s\n    %s,\n", rustStreamErrorDocs[e.name], e.name)
		fmt.Fprintf(&arms, "            Error::%s => write!(f, %q),\n", e.name, strings.Replace(e.msg, "need-input", "NeedInput", 1))
	}
	vars.WriteString("    /// A stream: a stream status this stub does not know: the module was built from another config.\n    Stream(i32),\n")
	arms.WriteString("            Error::Stream(code) => write!(f, \"" + streamStatusMsg + " {code}" + streamStatusMsgEnd + "\"),\n")
	p = strings.Replace(p, "    OutOfOrder,\n}\n", "    OutOfOrder,\n"+vars.String()+"}\n", 1)
	p = strings.Replace(p, "            #[allow(unreachable_patterns)]\n", arms.String()+"            #[allow(unreachable_patterns)]\n", 1)
	shared := strings.Replace(rustStreamShared(), "{CODEARMS}", codes.String(), 1)
	if !statusMap {
		shared = shared[:strings.Index(shared, "/// The Error of a stream status.")]
	}
	return p + shared
}

// rustStreamShared are the types every stream shares.
func rustStreamShared() string {
	return streamErrorText("{OOM}", fmt.Sprint(abi.BTStackOverflow)).Replace(`/// What a stream's step yields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<M> {
    /// A match: (start, end) for a find stream, the input's end for a match stream.
    Match(M),
    /// Every byte pushed has been read and nothing more is decided: push more,
    /// or finish. A find stream gives its KEEP COUNT: the last bytes pushed a
    /// match not reported yet can still start in (0 for a match stream).
    NeedInput(usize),
    /// Nothing more will come.
    Done,
}

/// What a push did.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// The bytes taken: on a find stream fewer than the chunk when
    /// max_input_buffer is full — step, then push the rest.
    Taken(usize),
    /// The stream is finished: nothing taken, nothing more can change.
    Complete,
}

/// The Error of a stream status.
fn rx_stream_error(code: i32) -> Error {
    match code {
        {OOM} => Error::OutOfMemory, // a search that could not get memory
{CODEARMS}        c => Error::Stream(c),
    }
}

`)
}

// rustStreamCount is the stream's take / give on the max_memory count, or
// no-ops without one.
func rustStreamCount(mc *memCount) string {
	if mc == nil {
		return `    #[inline]
    fn take(&mut self, _n: usize) -> bool { true }
    #[inline]
    fn give_all(&mut self) {}
`
	}
	return `    /// Takes n bytes on the max_memory count.
    fn take(&mut self, n: usize) -> bool {
        if !rx_take(n as u64) {
            return false;
        }
        self.held += n as u64;
        true
    }
    fn give_all(&mut self) {
        rx_give(self.held);
        self.held = 0;
    }
`
}

// genRustStream is the stream of a streaming entry's export f: match_func's
// one-shot stream, find_func's or groups_func's.
func genRustStream(re config.PatternEntry, f, importModule string, sz *compile.StreamSize, mc *memCount) (string, error) {
	if sz == nil {
		return "", fmt.Errorf("pattern %q: no stream sizes", re.DisplayName())
	}
	if sz.OneShot {
		return rustUnheld(genRustMatchStream(importModule, f, sz, mc), mc), nil
	}
	return rustUnheld(genRustFindStream(importModule, f, sz, mc, false), mc), nil
}

// rustUnheld drops a stream's `held` field — the bytes it took on the
// max_memory count — from a stub with no count, where nothing reads it.
func rustUnheld(src string, mc *memCount) string {
	if mc != nil {
		return src
	}
	return strings.NewReplacer("    held: u64,\n", "", ", held: 0", "").Replace(src)
}

// genRustSetStream is a streaming set's capability: its find stream, or a
// one-shot stream of ids.
func genRustSetStream(importModule, field, f string, sz *compile.StreamSize, mc *memCount) (string, error) {
	if sz == nil {
		return "", fmt.Errorf("set capability %q: no stream sizes", f)
	}
	if field == "find" {
		return rustUnheld(genRustFindStream(importModule, f, sz, mc, true), mc), nil
	}
	return rustUnheld(genRustIDStream(importModule, field, f, sz, mc), mc), nil
}

// genRustIDStream is a set's one-shot stream: its pushes and finish answer
// ids, which the stream keeps until step gives them (A4, 2026-12-02 (a)) —
// a bitmap of the id space, ORed in by every answer; scan_any keeps the first.
func genRustIDStream(im, field, f string, sz *compile.StreamSize, mc *memCount) string {
	t := streamTypeName(f)
	words := (sz.StateBytes + 7) / 8
	outw := sz.OutBytes / 8
	idw := max((sz.IDSpace+63)/64, 1)
	any := sz.Answer == compile.StreamAnswerID
	keep := `        if r as u32 > 0 {
            let n = self.out.len();
            for w in 0..n {
                self.pending[w] |= self.out[w];
            }
        }`
	if any {
		keep = `        if r as u32 > 0 && !self.found {
            self.found = true;
            self.pending[0] = self.out[0] & 0xFFFF_FFFF;
            self.any = true;
        }`
	}
	stepBody := `        for w in 0..self.pending.len() {
            let bits = self.pending[w];
            if bits != 0 {
                let b = bits.trailing_zeros() as usize;
                self.pending[w] &= !(1u64 << b);
                return Ok(Step::Match(w * 64 + b));
            }
        }`
	if any {
		stepBody = `        if self.any {
            self.any = false;
            return Ok(Step::Match(self.pending[0] as usize));
        }`
	}
	// found / any: the one answer of scan_any and match_any; the other two
	// keep a bitmap of every id and read neither.
	oneFields, oneInit := "    found: bool,\n    any: bool,\n", " found: false, any: false,"
	if !any {
		oneFields, oneInit = "", ""
	}
	what := map[string]string{"scan_any": "the id of a pattern that matches somewhere — the first found",
		"scan_all":  "the ids of every pattern that matches somewhere, each once, as found",
		"match_any": "the id of a pattern that matches the WHOLE input, after finish",
		"match_all": "the ids of every pattern that matches the whole input, after finish"}[field]
	r := strings.NewReplacer("{IM}", im, "{F}", f, "{T}", t, "{W}", fmt.Sprint(words),
		"{ASIZE}", fmt.Sprint(sz.StateBytes), "{OUTW}", fmt.Sprint(outw), "{IDW}", fmt.Sprint(idw),
		"{FIXED}", fmt.Sprint(words*8+sz.OutBytes+idw*8), "{COUNT}", rustStreamCount(mc),
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{KEEP}", keep, "{STEP}", stepBody, "{WHAT}", what,
		"{ONE}\n", oneFields, " {ONEINIT}", oneInit)
	return r.Replace(`#[link(wasm_import_module = "{IM}")]
unsafe extern "C" {
    #[link_name = "{F}_open"]
    fn ffi_{F}_open(a: *mut u8, a_size: i32) -> i32;
    #[link_name = "{F}_push"]
    fn ffi_{F}_push(a: *mut u8, ptr: *const u8, len: usize, out: *mut u8) -> i64;
    #[link_name = "{F}_finish"]
    fn ffi_{F}_finish(a: *mut u8, out: *mut u8) -> i64;
}

/// A stream of {F}: the whole input pushed in chunks; step gives {WHAT}.
pub struct {T} {
    a: [u64; {W}],
    out: [u64; {OUTW}],
    /// The ids answered and not yet given by step.
    pending: [u64; {IDW}],
{ONE}
    complete: bool,
    finished: bool,
    held: u64,
}

/// Opens a stream of {F}.
///
/// # Errors
/// Err(Error::OutOfMemory) when the stream's fixed memory would pass max_memory.
pub fn {F}() -> Result<{T}> {
    let mut s = {T} { a: [0; {W}], out: [0; {OUTW}], pending: [0; {IDW}], {ONEINIT}
        complete: false, finished: false, held: 0 };
    if !s.take({FIXED}) {
        return Err(Error::OutOfMemory);
    }
    let r = unsafe { ffi_{F}_open(s.a.as_mut_ptr() as *mut u8, {ASIZE}) };
    if r != 0 {
        return Err(rx_stream_error(r));
    }
    Ok(s)
}

impl {T} {
{COUNT}
    fn answers(&mut self, r: i64) -> i32 {
{KEEP}
        (r >> 32) as i32
    }

    /// Pushes the next bytes of the input, scanned in place: the slice is free
    /// when push returns.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) after finish.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        let r = unsafe { ffi_{F}_push(self.a.as_mut_ptr() as *mut u8, chunk.as_ptr(), chunk.len(), self.out.as_mut_ptr() as *mut u8) };
        match self.answers(r) {
            {COMPLETE} => {
                self.complete = true;
                Ok(Pushed::Complete)
            }
            st if st < 0 => Err(rx_stream_error(st)),
            _ => Ok(Pushed::Taken(chunk.len())),
        }
    }

    /// Marks the end of the input: what needed it comes from step.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) when called twice.
    pub fn finish(&mut self) -> Result<()> {
        let r = unsafe { ffi_{F}_finish(self.a.as_mut_ptr() as *mut u8, self.out.as_mut_ptr() as *mut u8) };
        let st = self.answers(r);
        if st < 0 {
            return Err(rx_stream_error(st));
        }
        self.finished = true;
        Ok(())
    }

    /// The next id answered, then Done once the stream is complete or
    /// finished; NeedInput(0) before.
    pub fn step(&mut self) -> Result<Step<usize>> {
{STEP}
        if self.complete || self.finished {
            return Ok(Step::Done);
        }
        Ok(Step::NeedInput(0))
    }
}

impl Drop for {T} {
    fn drop(&mut self) {
        self.give_all();
    }
}

`)
}

// rustPrefixEdits make the Rust match_func stream a match_prefix one.
var rustPrefixEdits = []string{
	"/// A stream of {F}: the whole input pushed in chunks, its answer — the end of\n/// the input, when the whole input matches — after finish.",
	"/// A stream of {F} (match_prefix): the input pushed in chunks, its answer —\n/// the end of the match that starts at the first byte — from the push that\n/// decides it, or from finish.",
	"    held: u64,\n}", "    held: u64,\n    keep: u32,\n}",
	"held: 0 };", "held: 0, keep: 0 };",
	"            _ => Ok(Pushed::Taken(chunk.len())),\n",
	"            _ => {\n                self.keep = self.out[0];\n                Ok(Pushed::Taken(chunk.len()))\n            }\n",
	"    /// Err(Error::PositionOverflow) when y does not fit 32 bits.",
	"    /// Err(Error::PositionOverflow) when y does not fit 32 bits;\n    /// Err(Error::BelowFloor) when y is under the keep count (nothing changed).",
	"    /// The answer once it is known, then Done; NeedInput(0) before.",
	"    /// The answer once it is known, then Done; NeedInput(keep) before: the\n    /// last bytes pushed the answer may end in, rebase's floor.",
	"        Ok(Step::NeedInput(0))", "        Ok(Step::NeedInput(self.keep as usize))",
}

// prefixEdit is a match_prefix stream's template (on): tpl with each old
// text of pairs, found exactly once, replaced by the text after it.
func prefixEdit(on bool, tpl string, pairs ...string) string {
	if !on {
		return tpl
	}
	for i := 0; i < len(pairs); i += 2 {
		if strings.Count(tpl, pairs[i]) != 1 {
			panic("prefixEdit: not found once: " + pairs[i])
		}
		tpl = strings.Replace(tpl, pairs[i], pairs[i+1], 1)
	}
	return tpl
}

func genRustMatchStream(im, f string, sz *compile.StreamSize, mc *memCount) string {
	t := streamTypeName(f)
	words := (sz.StateBytes + 7) / 8
	r := strings.NewReplacer("{IM}", im, "{F}", f, "{T}", t, "{W}", fmt.Sprint(words),
		"{ASIZE}", fmt.Sprint(sz.StateBytes), "{OUTW}", fmt.Sprint((sz.OutBytes+3)/4),
		"{FIXED}", fmt.Sprint(words*8+sz.OutBytes), "{COUNT}", rustStreamCount(mc),
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete))
	return r.Replace(prefixEdit(sz.Prefix, `#[link(wasm_import_module = "{IM}")]
unsafe extern "C" {
    #[link_name = "{F}_open"]
    fn ffi_{F}_open(a: *mut u8, a_size: i32) -> i32;
    #[link_name = "{F}_push"]
    fn ffi_{F}_push(a: *mut u8, ptr: *const u8, len: usize, out: *mut u8) -> i64;
    #[link_name = "{F}_finish"]
    fn ffi_{F}_finish(a: *mut u8, out: *mut u8) -> i64;
    #[link_name = "{F}_rebase"]
    fn ffi_{F}_rebase(a: *mut u8, y: i32) -> i32;
}

/// A stream of {F}: the whole input pushed in chunks, its answer — the end of
/// the input, when the whole input matches — after finish.
pub struct {T} {
    a: [u64; {W}],
    out: [u32; {OUTW}],
    answer: Option<usize>,
    complete: bool,
    finished: bool,
    held: u64,
}

/// Opens a stream of {F}.
///
/// # Errors
/// Err(Error::OutOfMemory) when the stream's fixed memory would pass max_memory.
pub fn {F}() -> Result<{T}> {
    let mut s = {T} { a: [0; {W}], out: [0; {OUTW}], answer: None, complete: false, finished: false, held: 0 };
    if !s.take({FIXED}) {
        return Err(Error::OutOfMemory);
    }
    let r = unsafe { ffi_{F}_open(s.a.as_mut_ptr() as *mut u8, {ASIZE}) };
    if r != 0 {
        return Err(rx_stream_error(r));
    }
    Ok(s)
}

impl {T} {
{COUNT}
    fn answers(&mut self, r: i64) -> i32 {
        if r as u32 > 0 {
            self.answer = Some(self.out[0] as usize);
        }
        (r >> 32) as i32
    }

    /// Pushes the next bytes of the input; the slice is free when push returns.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) after finish; Err(Error::PositionOverflow) past 4 GiB (rebase first).
    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        let r = unsafe { ffi_{F}_push(self.a.as_mut_ptr() as *mut u8, chunk.as_ptr(), chunk.len(), self.out.as_mut_ptr() as *mut u8) };
        match self.answers(r) {
            {COMPLETE} => {
                self.complete = true;
                Ok(Pushed::Complete)
            }
            st if st < 0 => Err(rx_stream_error(st)),
            _ => Ok(Pushed::Taken(chunk.len())),
        }
    }

    /// Marks the end of the input: the answer comes from the next step.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) when called twice.
    pub fn finish(&mut self) -> Result<()> {
        let r = unsafe { ffi_{F}_finish(self.a.as_mut_ptr() as *mut u8, self.out.as_mut_ptr() as *mut u8) };
        let st = self.answers(r);
        if st < 0 {
            return Err(rx_stream_error(st));
        }
        self.finished = true;
        Ok(())
    }

    /// Makes the next byte pushed position y: answers then count from there.
    ///
    /// # Errors
    /// Err(Error::PositionOverflow) when y does not fit 32 bits.
    pub fn rebase(&mut self, y: usize) -> Result<()> {
        if y > u32::MAX as usize {
            return Err(Error::PositionOverflow);
        }
        let r = unsafe { ffi_{F}_rebase(self.a.as_mut_ptr() as *mut u8, y as u32 as i32) };
        if r != 0 {
            return Err(rx_stream_error(r));
        }
        Ok(())
    }

    /// The answer once it is known, then Done; NeedInput(0) before.
    pub fn step(&mut self) -> Result<Step<usize>> {
        if let Some(end) = self.answer.take() {
            return Ok(Step::Match(end));
        }
        if self.complete || self.finished {
            return Ok(Step::Done);
        }
        Ok(Step::NeedInput(0))
    }
}

impl Drop for {T} {
    fn drop(&mut self) {
        self.give_all();
    }
}

`, rustPrefixEdits...))
}

func genRustFindStream(im, f string, sz *compile.StreamSize, mc *memCount, set bool) string {
	t := streamTypeName(f)
	entry, item, first, kth := 2, "(usize, usize)", "(self.b[0] as usize, self.b[1] as usize)", "(self.b[2 * k] as usize, self.b[2 * k + 1] as usize)"
	what := "every match of the whole\n/// input — Go's FindAll — one step at a time, as (start, end) stream positions."
	if set {
		entry, item = 3, "SetMatch"
		first = "SetMatch { pattern_id: self.b[0] as i32, start: self.b[1] as usize, end: self.b[2] as usize }"
		kth = "SetMatch { pattern_id: self.b[3 * k] as i32, start: self.b[3 * k + 1] as usize, end: self.b[3 * k + 2] as usize }"
		what = "every member's matches of the whole\n/// input — each member's in Go's FindAll order, the order between members\n/// unspecified — one step at a time, in stream positions."
	}
	groupsAt := ""
	if sz.Groups > 0 {
		// A groups_func stream: each match's groups, group 0 first, None for a
		// group that took no part — the whole-input groups iterator's item.
		entry, item, first, kth = 2*sz.Groups, "Vec<Option<Span>>", "self.groups_at(0)", "self.groups_at(k)"
		what = "every match of the whole\n/// input with its capture groups — Go's FindAllSubmatchIndex — one step at a\n/// time: group 0 first, None for a group that took no part, in stream positions."
		groupsAt = fmt.Sprintf(`    /// Match k of the batch in B as its groups.
    fn groups_at(&self, k: usize) -> Vec<Option<Span>> {
        let e = &self.b[{ENTRY} * k..{ENTRY} * (k + 1)];
        e.chunks_exact(2)
            .map(|g| if g[0] == 0x%X { None } else { Some(Span { start: g[0] as usize, end: g[1] as usize }) })
            .collect()
    }

`, abi.StreamGroupNone)
	}
	words := (sz.StateBytes + 7) / 8
	limit := "usize::MAX"
	if sz.MaxInputBuffer.IsSet() {
		limit = fmt.Sprint(sz.MaxInputBuffer.Bytes())
	}
	r := strings.NewReplacer("{IM}", im, "{F}", f, "{T}", t, "{W}", fmt.Sprint(words),
		"{ASIZE}", fmt.Sprint(sz.StateBytes),
		"{LIMIT}", limit, "{NOTESMAX}", fmt.Sprint(sz.NotesMax),
		"{FIXED}", fmt.Sprint(words*8+4*entry), "{ABYTES}", fmt.Sprint(words*8), "{EBYTES}", fmt.Sprint(4*entry),
		"{MAXBATCH}", fmt.Sprint(abi.MaxBatch(4*entry)), "{COUNT}", rustStreamCount(mc),
		"{ENTRY}", fmt.Sprint(entry), "{ITEM}", item, "{FIRST}", first, "{KTH}", kth, "{WHAT}", what,
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{DONE}", fmt.Sprint(abi.StreamNextDone),
		"{WANT}", fmt.Sprint(abi.StreamNextWantNotes))
	return r.Replace(prefixEdit(sz.Batch, strings.Replace(`#[link(wasm_import_module = "{IM}")]
unsafe extern "C" {
    #[link_name = "{F}_open"]
    fn ffi_{F}_open(a: *mut u8, a_size: i32) -> i32;
    #[link_name = "{F}_discardable"]
    fn ffi_{F}_discardable(a: *mut u8) -> i32;
    #[link_name = "{F}_push"]
    fn ffi_{F}_push(a: *mut u8, dropped: i32, written: i32) -> i32;
    #[link_name = "{F}_next"]
    fn ffi_{F}_next(a: *mut u8, i: *const u8, n: *mut u8, n_size: i32, out: *mut u8, cap: i32) -> i32;
    #[link_name = "{F}_finish"]
    fn ffi_{F}_finish(a: *mut u8) -> i32;
    #[link_name = "{F}_rebase"]
    fn ffi_{F}_rebase(a: *mut u8, y: i32) -> i32;
}

/// A stream of {F}: the input pushed in chunks, {WHAT}
pub struct {T} {
    a: [u64; {W}],
    b: [u32; {ENTRY}],
    /// I: the bytes the module may still read; its capacity is the region.
    i: Vec<u8>,
    /// N: the notes the module asked for.
    n: Vec<u8>,
    started: bool,
    batch: usize,
    at: usize,
    done: bool,
    dead: Option<Error>,
    held: u64,
}

/// The input buffer's limit (max_input_buffer).
#[allow(non_upper_case_globals)]
const {F}_INPUT_LIMIT: usize = {LIMIT};
/// The largest notes buffer the module asks for.
#[allow(non_upper_case_globals)]
const {F}_NOTES_MAX: usize = {NOTESMAX};

/// Opens a stream of {F}.
///
/// # Errors
/// Err(Error::OutOfMemory) when the stream's fixed memory would pass max_memory.
pub fn {F}() -> Result<{T}> {
    let mut s = {T} { a: [0; {W}], b: [0; {ENTRY}], i: Vec::new(), n: Vec::new(), started: false,
        batch: 0, at: 0, done: false, dead: None, held: 0 };
    if !s.take({FIXED}) {
        return Err(Error::OutOfMemory);
    }
    let r = unsafe { ffi_{F}_open(s.a.as_mut_ptr() as *mut u8, {ASIZE}) };
    if r != 0 {
        return Err(rx_stream_error(r));
    }
    Ok(s)
}

impl {T} {
{COUNT}
    fn ap(&mut self) -> *mut u8 {
        self.a.as_mut_ptr() as *mut u8
    }

{GROUPSAT}
    /// I grown to hold want bytes (capped at the limit), fallibly.
    fn grow_input(&mut self, want: usize) -> bool {
        let cap = self.i.capacity();
        if want <= cap {
            return true;
        }
        if !self.take(want - cap) {
            return false;
        }
        self.i.try_reserve_exact(want - self.i.len()).is_ok()
    }

    /// Pushes the next bytes of the input: copied into the stream, so the
    /// slice is free when push returns. Taken(n) with n below the chunk's
    /// length when max_input_buffer is full: step, then push the rest.
    ///
    /// # Errors
    /// Err(Error::OutOfMemory) when the input buffer cannot grow (nothing
    /// taken); Err(Error::StreamFinished) after finish; Err(Error::PositionOverflow)
    /// past 4 GiB (rebase first); a dead stream's error.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        if let Some(e) = &self.dead {
            return Err(e.clone());
        }
        let mut dropped = 0usize;
        if !self.started {
            self.started = true;
            if !self.grow_input(chunk.len().min({F}_INPUT_LIMIT).max(1)) {
                return Err(Error::OutOfMemory);
            }
        } else {
            let d = unsafe { ffi_{F}_discardable(self.ap()) } as usize;
            if self.i.len() + chunk.len() > self.i.capacity() {
                // Does not fit at the end: the bytes that stay move to the start.
                self.i.drain(..d.min(self.i.len()));
                dropped = d;
                let need = self.i.len() + chunk.len();
                if need > self.i.capacity() {
                    let want = need.max(2 * self.i.capacity()).min({F}_INPUT_LIMIT);
                    if !self.grow_input(want) {
                        unsafe { ffi_{F}_push(self.ap(), dropped as i32, 0) };
                        return Err(Error::OutOfMemory);
                    }
                }
            }
        }
        let room = self.i.capacity().min({F}_INPUT_LIMIT).saturating_sub(self.i.len());
        let n = chunk.len().min(room);
        let had = self.i.len();
        self.i.extend_from_slice(&chunk[..n]);
        let r = unsafe { ffi_{F}_push(self.ap(), dropped as i32, n as i32) };
        if r < 0 {
            self.i.truncate(had);
            if r == {COMPLETE} {
                return Ok(Pushed::Complete);
            }
            return Err(rx_stream_error(r));
        }
        Ok(Pushed::Taken(n))
    }

    /// Marks the end of the input: the matches that needed it come from step.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) when called twice; a dead stream's error.
    pub fn finish(&mut self) -> Result<()> {
        if let Some(e) = &self.dead {
            return Err(e.clone());
        }
        let r = unsafe { ffi_{F}_finish(self.ap()) };
        if r != 0 {
            return Err(rx_stream_error(r));
        }
        Ok(())
    }

    /// Makes the next byte pushed position y; allowed on a new stream and
    /// after NeedInput(keep) until a push takes a byte, with y >= keep.
    ///
    /// # Errors
    /// Err(Error::BelowFloor) for y below the keep count;
    /// Err(Error::RebaseNotNow) at any other time; Err(Error::PositionOverflow)
    /// when y does not fit 32 bits, or is 2^32 - 1 on a groups stream.
    pub fn rebase(&mut self, y: usize) -> Result<()> {
        if y > u32::MAX as usize {
            return Err(Error::PositionOverflow);
        }
        let r = unsafe { ffi_{F}_rebase(self.ap(), y as u32 as i32) };
        if r != 0 {
            return Err(rx_stream_error(r));
        }
        Ok(())
    }

    /// The next match, NeedInput(keep) once every byte pushed is read, or Done.
    ///
    /// # Errors
    /// Err(Error::OutOfMemory) when the notes cannot be had, Err(Error::InputBufferCap),
    /// Err(Error::AttemptTooOld): the stream is dead, every later call answers the same.
    pub fn step(&mut self) -> Result<Step<{ITEM}>> {
        if self.at < self.batch {
            let k = self.at;
            self.at += 1;
            return Ok(Step::Match({KTH}));
        }
        if let Some(e) = &self.dead {
            return Err(e.clone());
        }
        if self.done {
            return Ok(Step::Done);
        }
        loop {
            let r = unsafe {
                ffi_{F}_next(self.a.as_mut_ptr() as *mut u8, self.i.as_ptr(), self.n.as_mut_ptr(), self.n.len() as i32,
                    self.b.as_mut_ptr() as *mut u8, 1)
            };
            match r {
                0 => return Ok(Step::NeedInput(self.b[0] as usize)),
                {DONE} => {
                    self.done = true;
                    return Ok(Step::Done);
                }
                {WANT} => {
                    // N at the size asked, old records first (the zeros are Vec's
                    // own initialisation: the module clears what it uses).
                    let want = self.b[0] as usize;
                    let len = self.n.len();
                    if want <= len || want > {F}_NOTES_MAX || !self.take(want - len)
                        || self.n.try_reserve_exact(want - len).is_err()
                    {
                        self.dead = Some(Error::OutOfMemory);
                        return Err(Error::OutOfMemory);
                    }
                    self.n.resize(want, 0);
                }
                r if r > 0 => {
                    self.batch = r as usize;
                    self.at = 1;
                    return Ok(Step::Match({FIRST}));
                }
                code => {
                    let e = rx_stream_error(code);
                    self.dead = Some(e.clone());
                    return Err(e);
                }
            }
        }
    }
}

impl Drop for {T} {
    fn drop(&mut self) {
        self.give_all();
    }
}

`, "{GROUPSAT}", groupsAt, 1), rustBatchEdits...))
}

// rustBatchEdits make a find stream's template one of an entry with
// `batch: true`: B holds as many results as the opener says.
var rustBatchEdits = []string{
	"    b: [u32; {ENTRY}],\n", "    /// B: room for a batch of results.\n    b: Vec<u32>,\n",
	`pub fn {F}() -> Result<{T}> {
    let mut s = {T} { a: [0; {W}], b: [0; {ENTRY}], i:`, `pub fn {F}() -> Result<{T}> {
    {F}_batch(1)
}

/// Opens a stream of {F} that takes up to batch results from the module at a
/// time: fewer calls where there are many matches. Its step still gives them
/// one by one, and never waits for a batch to fill.
///
/// # Errors
/// Err(Error::BadBatchSize) for a batch of 0, or over {MAXBATCH};
/// Err(Error::OutOfMemory) when the stream's fixed memory cannot be had.
pub fn {F}_batch(batch: usize) -> Result<{T}> {
    if batch == 0 || batch > {MAXBATCH} {
        return Err(Error::BadBatchSize);
    }
    let mut s = {T} { a: [0; {W}], b: Vec::new(), i:`,
	`    if !s.take({FIXED}) {
        return Err(Error::OutOfMemory);
    }
`, `    if !s.take({ABYTES} + batch * {EBYTES}) || s.b.try_reserve_exact(batch * {ENTRY}).is_err() {
        return Err(Error::OutOfMemory);
    }
    s.b.resize(batch * {ENTRY}, 0);
`,
	"self.b.as_mut_ptr() as *mut u8, 1)", "self.b.as_mut_ptr() as *mut u8, (self.b.len() / {ENTRY}) as i32)",
}
