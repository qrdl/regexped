package generate

// The Rust COMPONENT stub's streams: the module stub's public API (rust_stream.go)
// — `<f>() -> Result<<F>Stream>`, push, step, finish, rebase — over the stream
// RESOURCES the component exports (compile/component_stream.go). The component
// holds the stream's memory; the stub keeps only what step has not given yet,
// and hands a find stream at most max_input_buffer bytes per push (A6, user
// 2026-11-29: a larger chunk is lowered, copied in full, and taken in part).

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// genRustComponentStream is one streaming export's wrapper; iface is the WIT
// interface's module (matcher or sets).
//
// p3 (wasi: 0.3.0): the type also holds the input stream's writer, the
// resource is built over its reading end, and push writes the chunk to it
// straight from the caller's bytes and calls the resource's push with the
// length (rx_stream_push) — no copy in the guest. The resource's push is an
// `async func` there, which the bindings make an `async fn`; the stub calls
// it through a plain import of the method instead (push_raw, imod the WIT
// interface's import name): driven by wit_bindgen::block_on it cost +36%
// wall time at 4 KiB chunks.
func genRustComponentStream(iface, imod, field, f, kebab string, sz *compile.StreamSize, p3 bool) string {
	src := genRustComponentStreamP2(iface, field, f, kebab, sz, p3)
	if !p3 {
		return src
	}
	if !config.IsFindStreamField(field) {
		src = rustOneShotPieces(src, field == "match_func")
	}
	prefix := field == "match_func" && sz != nil && sz.Prefix
	impl := "impl " + streamTypeName(f) + " {\n"
	src = replaceEachOnce(src, impl, impl+rustRawPush(iface, imod, kebab, field, prefix))
	return rustStreamP3(src, p3)
}

// rustRawPush is a wasi 0.3.0 stream's push_raw: the resource's push, an
// `async func` in the WIT, called through a plain (synchronous) import of the
// method, its result read from the return area as the canonical ABI lays it
// out (result discriminant at 0, the payload at 4 — at 1 for a bool).
func rustRawPush(iface, imod, kebab, field string, prefix bool) string {
	var rt, ok, errAt string
	switch {
	case config.IsFindStreamField(field):
		rt, errAt = iface+"::PushResult", "4"
		ok = `match a.0[4] {
            0 => ` + iface + `::PushResult::Taken(w(8)),
            _ => ` + iface + `::PushResult::Complete,
        }`
	case prefix:
		rt, errAt = iface+"::PrefixPush", "4"
		ok = `match a.0[4] {
            0 => ` + iface + `::PrefixPush::NeedInput(w(8)),
            1 => ` + iface + `::PrefixPush::Matched(w(8)),
            _ => ` + iface + `::PrefixPush::Complete,
        }`
	case field == "match_func" || field == "match_any":
		rt, errAt, ok = "bool", "1", "a.0[1] != 0"
	case field == "scan_any":
		rt, errAt = iface+"::ScanPush", "4"
		ok = iface + `::ScanPush {
            found: if a.0[4] != 0 { Some(w(8)) } else { None },
            complete: a.0[12] != 0,
        }`
	default: // scan_all, match_all
		rt, errAt = iface+"::IdsPush", "4"
		ok = `{
            let (ptr, len) = (w(4) as usize, w(8) as usize);
            // SAFETY: the list was allocated in this module's memory through
            // its cabi_realloc for the call, as the bindings' own lifts take it.
            let found = unsafe { Vec::from_raw_parts(ptr as *mut u32, len, len) };
            ` + iface + `::IdsPush { found, complete: a.0[12] != 0 }
        }`
	}
	return fmt.Sprintf(`    // The resource's push, an async func in the WIT, called synchronously:
    // the bindings' async fn would need an executor for each call.
    fn push_raw(&self, len: u32) -> std::result::Result<%[1]s, %[2]s::ErrorCode> {
        #[link(wasm_import_module = "%[3]s")]
        unsafe extern "C" {
            #[link_name = "[method]%[4]s.push"]
            fn import(h: i32, len: i32, ret: *mut u8);
        }
        #[repr(align(4))]
        struct Area([u8; 16]);
        let mut a = Area([0; 16]);
        // SAFETY: the import writes its result, at most 16 bytes, to a.
        unsafe { import(self.inner.handle() as i32, len as i32, a.0.as_mut_ptr()) };
        #[allow(unused)]
        let w = |o: usize| u32::from_le_bytes([a.0[o], a.0[o + 1], a.0[o + 2], a.0[o + 3]]);
        if a.0[0] != 0 {
            // SAFETY: a case of the error enum, written by the component.
            return Err(unsafe { %[2]s::ErrorCode::_lift(a.0[%[5]s]) });
        }
        Ok(%[6]s)
    }

`, rt, iface, imod, kebab, errAt, ok)
}

// rustOneShotPieces turns a one-shot stream's wasi 0.3.0 push into pieces:
// the component reads at most abi.StreamPieceBytes in one push (a larger read
// traps the host), so the public push writes a larger chunk as several
// pushes of one call. Every check is made before the first piece: a
// match_func stream (pos) keeps its position — the bytes taken since open or
// rebase — and answers PositionOverflow for the whole chunk, as the component
// does for one piece, before any byte is scanned.
func rustOneShotPieces(src string, pos bool) string {
	piece := fmt.Sprint(abi.StreamPieceBytes)
	check, count := "", ""
	if pos {
		check = `        // The position check of every piece, made for the whole chunk
        // before the first: no piece is scanned when the chunk cannot be taken.
        if chunk.len() > ` + piece + ` && !self.complete && !self.finished && self.pos + chunk.len() as u64 > u64::from(u32::MAX) {
            return Err(Error::PositionOverflow);
        }
`
		count = "            self.pos += piece.len() as u64;\n"
		src = replaceEachOnce(src,
			"    complete: bool,\n    finished: bool,\n", "    complete: bool,\n    finished: bool,\n    // The position: the bytes taken since open or rebase.\n    pos: u64,\n",
			"complete: false, finished: false", "complete: false, finished: false, pos: 0",
			"        self.inner.rebase(y as u32).map_err(Error::from)\n", "        self.inner.rebase(y as u32).map_err(Error::from)?;\n        self.pos = y as u64;\n        Ok(())\n")
	}
	return replaceEachOnce(src,
		"    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {\n", `    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        // At most `+piece+` bytes cross in one push: a larger chunk is
        // pushed in pieces, in this one call.
        if chunk.is_empty() {
            return self.push_piece(chunk);
        }
`+check+`        for piece in chunk.chunks(`+piece+`) {
            if let Pushed::Complete = self.push_piece(piece)? {
                return Ok(Pushed::Complete);
            }
`+count+`        }
        Ok(Pushed::Taken(chunk.len()))
    }

    fn push_piece(&mut self, chunk: &[u8]) -> Result<Pushed> {
`)
}

// rustStreamP3 turns a stream wrapper into its wasi 0.3.0 form: the edits are
// the same for every stream kind.
func rustStreamP3(src string, p3 bool) string {
	if !p3 {
		return src
	}
	// The resource's constructor: `{ inner: <iface>::<Res>::new(), `.
	ctor := rustStreamCtor.FindString(src)
	if ctor == "" || strings.Count(src, ctor) != 1 {
		panic("generate: no single resource constructor in a stream template")
	}
	return replaceEachOnce(src,
		"{\n    inner: ", "{\n    w: wit_bindgen::StreamWriter<u8>,\n    inner: ",
		"> {\n    Ok(", "> {\n    let (w, r) = super::wit_stream::new::<u8>();\n    Ok(",
		ctor, strings.Replace(strings.Replace(ctor, "{ inner: ", "{ w, inner: ", 1), "::new(), ", "::new(r), ", 1),
		"self.inner.push(chunk)", "rx_stream_push(&self.w, chunk, |n| self.push_raw(n))",
	)
}

// rustStreamCtor finds a stream wrapper's resource constructor.
var rustStreamCtor = regexp.MustCompile(`\{ inner: [A-Za-z0-9_:]+::new\(\), `)

// replaceEachOnce replaces each (old, new) pair of pairs in src, every old
// occurring exactly once: a template that changed under it panics at
// generation, in every test, rather than emitting a stub half edited.
func replaceEachOnce(src string, pairs ...string) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if n := strings.Count(src, pairs[i]); n != 1 {
			panic(fmt.Sprintf("generate: %q occurs %d times in a stream template, want 1", pairs[i], n))
		}
		src = strings.Replace(src, pairs[i], pairs[i+1], 1)
	}
	return src
}

// rustStreamPushHelper is the one function every wasi 0.3.0 stream's push
// calls: the chunk written straight from the caller's bytes by the raw
// stream.write builtin (wit-bindgen's write takes an owned Vec, which would
// copy it), the resource's push run while the write waits — the component
// reads what it takes — and what it did not take withdrawn.
const rustStreamPushHelper = `/// Writes chunk to the input stream w straight from its bytes, calls push with
/// its length — the component reads what it takes, in that call — and
/// withdraws the rest of the write.
fn rx_stream_push<T>(w: &wit_bindgen::StreamWriter<u8>, chunk: &[u8], push: impl FnOnce(u32) -> T) -> T {
    if chunk.is_empty() {
        return push(0);
    }
    let vt = <u8 as super::wit_stream::StreamPayload>::VTABLE;
    let h = w.handle();
    // SAFETY: the write reads chunk only until it completes or cancel_write
    // below ends it, both before chunk's borrow ends; chunk is u8, whose
    // canonical form is its own bytes.
    let r = unsafe { (vt.start_write)(h, chunk.as_ptr(), chunk.len()) };
    let out = push(chunk.len() as u32);
    if r == u32::MAX {
        // SAFETY: a write of this stream is pending (BLOCKED above).
        unsafe {
            (vt.cancel_write)(h);
        }
    }
    out
}

`

func genRustComponentStreamP2(iface, field, f, kebab string, sz *compile.StreamSize, p3 bool) string {
	t := streamTypeName(f)
	res := rustResourceType(kebab)
	r := strings.NewReplacer("{I}", iface, "{F}", f, "{T}", t, "{R}", res)
	if config.IsFindStreamField(field) {
		limit := "usize::MAX"
		if sz != nil && sz.MaxInputBuffer.IsSet() {
			limit = fmt.Sprint(sz.MaxInputBuffer.Bytes())
		}
		if p3 {
			// One push reads at most abi.StreamPieceBytes: the component
			// takes no more, and a larger write traps the host.
			lim := uint64(abi.StreamPieceBytes)
			if sz != nil && sz.MaxInputBuffer.IsSet() {
				lim = min(lim, sz.MaxInputBuffer.Bytes())
			}
			limit = fmt.Sprint(lim)
		}
		item, raw, step, conv := "(usize, usize)", "(u32, u32)", "FindStep", "(x.0 as usize, x.1 as usize)"
		switch field {
		case "find":
			item, raw, step, conv = "SetMatch", iface+"::SetMatch", "SetStep", "SetMatch { pattern_id: x.id as i32, start: x.start as usize, end: x.end as usize }"
		case "groups_func":
			// Each match's groups, the whole-input groups iterator's item.
			item, raw, step = "Vec<Option<Span>>", "Vec<Option<(u32, u32)>>", "GroupsStep"
			conv = "x.into_iter().map(|g| g.map(|(s, e)| Span { start: s as usize, end: e as usize })).collect()"
		}
		return strings.NewReplacer("{ITEM}", item, "{RAW}", raw, "{STEP}", step, "{CONV}", conv, "{LIMIT}", limit).Replace(r.Replace(`/// A stream of {F}: the input pushed in chunks, its matches one step at a
/// time, in stream positions. The stream lives in the regexp component.
pub struct {T} {
    inner: {I}::{R},
    // The last next's results, as the bindings returned them.
    batch: std::vec::IntoIter<{RAW}>,
}

/// Opens a stream of {F}.
///
/// # Errors
/// None here: the component traps when it cannot hold a new stream.
pub fn {F}() -> Result<{T}> {
    Ok({T} { inner: {I}::{R}::new(), batch: Vec::new().into_iter() })
}

impl {T} {
    /// Pushes the next bytes of the input (at most max_input_buffer of them
    /// cross into the component): Taken(n) with n below the slice's length
    /// when the input buffer is full — step, then push the rest.
    ///
    /// # Errors
    /// Err(Error::OutOfMemory) when the input buffer cannot grow (nothing
    /// taken); Err(Error::StreamFinished) after finish; Err(Error::PositionOverflow)
    /// past 4 GiB (rebase first); a dead stream's error.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        let chunk = &chunk[..chunk.len().min({LIMIT})];
        match self.inner.push(chunk) {
            Ok({I}::PushResult::Taken(n)) => Ok(Pushed::Taken(n as usize)),
            Ok({I}::PushResult::Complete) => Ok(Pushed::Complete),
            Err(e) => Err(Error::from(e)),
        }
    }

    /// Marks the end of the input: the matches that needed it come from step.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) when called twice; a dead stream's error.
    pub fn finish(&mut self) -> Result<()> {
        self.inner.finish().map_err(Error::from)
    }

    /// Makes the next byte pushed position y; allowed on a new stream and
    /// after NeedInput(keep) until a push takes a byte, with y >= keep.
    ///
    /// # Errors
    /// Err(Error::BelowFloor), Err(Error::RebaseNotNow), Err(Error::PositionOverflow).
    pub fn rebase(&mut self, y: usize) -> Result<()> {
        if y > u32::MAX as usize {
            return Err(Error::PositionOverflow);
        }
        self.inner.rebase(y as u32).map_err(Error::from)
    }

    /// The next match, NeedInput(keep) once every byte pushed is read, or Done.
    ///
    /// # Errors
    /// Err(Error::OutOfMemory), Err(Error::UnboundedBufferCap), Err(Error::AttemptTooOld):
    /// the stream is dead, every later call answers the same.
    pub fn step(&mut self) -> Result<Step<{ITEM}>> {
        if let Some(x) = self.batch.next() {
            return Ok(Step::Match({CONV}));
        }
        match self.inner.next().map_err(Error::from)? {
            {I}::{STEP}::Results(v) => {
                self.batch = v.into_iter();
                match self.batch.next() {
                    Some(x) => Ok(Step::Match({CONV})),
                    None => Ok(Step::NeedInput(0)),
                }
            }
            {I}::{STEP}::NeedInput(k) => Ok(Step::NeedInput(k as usize)),
            {I}::{STEP}::Done => Ok(Step::Done),
        }
    }
}

`))
	}
	push := map[string]string{
		"match_func": "Ok(c) => { self.complete |= c; c }",
		"match_any":  "Ok(c) => { self.complete |= c; c }",
		"scan_any": `Ok(p) => {
                if let Some(id) = p.found {
                    if !self.found {
                        self.found = true;
                        self.pending.push_back(id as usize);
                    }
                }
                self.complete |= p.complete;
                p.complete
            }`,
	}[field]
	if push == "" {
		push = `Ok(p) => {
                for id in p.found {
                    self.pending.push_back(id as usize);
                }
                self.complete |= p.complete;
                p.complete
            }`
	}
	finish := `if let Some(v) = self.inner.finish().map_err(Error::from)? {
            if !self.found {
                self.found = true;
                self.pending.push_back(v as usize);
            }
        }`
	if field == "scan_all" || field == "match_all" {
		finish = `for id in self.inner.finish().map_err(Error::from)? {
            self.pending.push_back(id as usize);
        }`
	}
	rebase := ""
	if field == "match_func" {
		rebase = `    /// Makes the next byte pushed position y: answers then count from there.
    ///
    /// # Errors
    /// Err(Error::PositionOverflow) when y does not fit 32 bits.
    pub fn rebase(&mut self, y: usize) -> Result<()> {
        if y > u32::MAX as usize {
            return Err(Error::PositionOverflow);
        }
        self.inner.rebase(y as u32).map_err(Error::from)
    }

`
	}
	// found: whether the one answer of a match_func, match_any or scan_any
	// stream was taken; scan_all and match_all answer every id they find.
	foundField, foundInit := "    found: bool,\n", " found: false,"
	if field == "scan_all" || field == "match_all" {
		foundField, foundInit = "", ""
	}
	prefix := field == "match_func" && sz != nil && sz.Prefix
	if prefix {
		push = fmt.Sprintf(`Ok(p) => match p {
                %[1]s::PrefixPush::NeedInput(k) => {
                    self.keep = k;
                    false
                }
                %[1]s::PrefixPush::Matched(e) => {
                    if !self.found {
                        self.found = true;
                        self.pending.push_back(e as usize);
                    }
                    self.complete = true;
                    true
                }
                %[1]s::PrefixPush::Complete => {
                    self.complete = true;
                    true
                }
            },`, iface)
		rebase = strings.Replace(rebase, "    /// Err(Error::PositionOverflow) when y does not fit 32 bits.",
			"    /// Err(Error::PositionOverflow) when y does not fit 32 bits;\n    /// Err(Error::BelowFloor) when y is under the keep count (nothing changed).", 1)
	}
	return strings.NewReplacer("{PUSH}", push, "{FINISH}", finish, "{REBASE}", rebase,
		"{FOUND}\n", foundField, " {FOUNDINIT}", foundInit).Replace(r.Replace(prefixEdit(prefix, `/// A stream of {F}: the whole input pushed in chunks, its answers one step
/// at a time. The stream lives in the regexp component.
pub struct {T} {
    inner: {I}::{R},
    pending: std::collections::VecDeque<usize>,
{FOUND}
    complete: bool,
    finished: bool,
}

/// Opens a stream of {F}.
///
/// # Errors
/// None here: the component traps when it cannot hold a new stream.
pub fn {F}() -> Result<{T}> {
    Ok({T} { inner: {I}::{R}::new(), pending: std::collections::VecDeque::new(), {FOUNDINIT} complete: false, finished: false })
}

impl {T} {
    /// Pushes the next bytes of the input, scanned in the component; the slice
    /// is free when push returns.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) after finish.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Pushed> {
        let complete = match self.inner.push(chunk) {
            {PUSH}
            Err(e) => return Err(Error::from(e)),
        };
        if complete {
            return Ok(Pushed::Complete);
        }
        Ok(Pushed::Taken(chunk.len()))
    }

    /// Marks the end of the input: what needed it comes from step.
    ///
    /// # Errors
    /// Err(Error::StreamFinished) when called twice.
    pub fn finish(&mut self) -> Result<()> {
        {FINISH}
        self.finished = true;
        Ok(())
    }

{REBASE}    /// The next answer, then Done once the stream is complete or finished;
    /// NeedInput(0) before.
    pub fn step(&mut self) -> Result<Step<usize>> {
        if let Some(v) = self.pending.pop_front() {
            return Ok(Step::Match(v));
        }
        if self.complete || self.finished {
            return Ok(Step::Done);
        }
        Ok(Step::NeedInput(0))
    }
}

`, rustComponentPrefixEdits...)))
}

// rustComponentPrefixEdits make the Rust component stub's match_func stream
// a match_prefix one.
var rustComponentPrefixEdits = []string{
	"/// A stream of {F}: the whole input pushed in chunks, its answers one step\n/// at a time.",
	"/// A stream of {F} (match_prefix): the input pushed in chunks, its answer —\n/// the end of the match that starts at the first byte — from the push that\n/// decides it, or from finish.",
	"    complete: bool,\n    finished: bool,\n}", "    complete: bool,\n    finished: bool,\n    keep: u32,\n}",
	"complete: false, finished: false })", "complete: false, finished: false, keep: 0 })",
	"    /// NeedInput(0) before.", "    /// NeedInput(keep) before: the last bytes pushed the answer may end in,\n    /// rebase's floor.",
	"        Ok(Step::NeedInput(0))\n    }\n}", "        Ok(Step::NeedInput(self.keep as usize))\n    }\n}",
}

// rustComponentStreamErrors are the From arms of the stream error cases, for
// a config that streams.
func rustComponentStreamErrors(iface string, cfg config.BuildConfig) string {
	if !cfg.AnyStreaming() {
		return ""
	}
	var b strings.Builder
	for _, e := range streamErrorsOf(cfg) {
		if e.name == inputClosed && !cfg.WasiP3() {
			continue // the stub declares it, a 0.2 WIT has no such case
		}
		fmt.Fprintf(&b, "            %s::ErrorCode::%s => Error::%s,\n", iface, e.name, e.name)
	}
	return b.String()
}
