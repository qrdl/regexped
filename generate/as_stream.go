package generate

// The AssemblyScript stub of STREAMING entries (A4): one stream object per
// streaming export — `<f>(): <f>Stream | null` (null when its fixed memory
// would pass max_memory), then push, step, finish, rebase (positions only) and
// close, MANDATORY — over the two module ABI shapes.
//
// The stub holds all of a stream's memory (Part F), EXPLICITLY: the state
// block A with the answer area B from heap.alloc at open, a `find` stream's
// input buffer I and notes N from heap.alloc / heap.realloc as needed; close
// gives them back. Errors are the module's codes and the stub's
// RX_ERR_OUT_OF_MEMORY: push returns them below PUSH_COMPLETE, step returns
// them as its kind. step returns the kind alone; the answer it gives (start,
// end, id, keep) is read from the stream through getters, so nothing is
// allocated per step (a Step object per call grew memory without bound under
// --runtime stub, which never frees).

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// asStreamShared is the constants every AS stream shares.
func asStreamShared(cfg config.BuildConfig) string {
	psc := ""
	if cfg.AnyOverlappingStream() {
		psc = fmt.Sprintf("export const RX_ERR_PENDING_STARTS_CAP: i32 = %d;\n", streamErrorNamed(pendingStartsCap).code)
	}
	return streamErrorText("{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{PSC}", psc).Replace(`/** A stream's step() kind: STEP_MATCH (the stream's start / end — a find
 *  stream's match — id — a set's — or end — a match_func's), STEP_NEED_INPUT
 *  (keep: a find stream's keep count), STEP_DONE, or a negative error code. */
export const STEP_DONE: i32 = 0;
export const STEP_MATCH: i32 = 1;
export const STEP_NEED_INPUT: i32 = 2;
/** A groups stream's groupStart / groupEnd for a group that took no part. */
export const GROUP_UNSET: u32 = 0xFFFFFFFF;
/** push: the stream is finished, nothing taken — NOT an error. */
export const PUSH_COMPLETE: i32 = {COMPLETE};
export const RX_ERR_STREAM_FINISHED: i32 = {CODE:StreamFinished};
export const RX_ERR_BELOW_FLOOR: i32 = {CODE:BelowFloor};
export const RX_ERR_POSITION_OVERFLOW: i32 = {CODE:PositionOverflow};
export const RX_ERR_INPUT_BUFFER_CAP: i32 = {CODE:InputBufferCap};
export const RX_ERR_REBASE_NOT_NOW: i32 = {CODE:RebaseNotNow};
export const RX_ERR_ATTEMPT_TOO_OLD: i32 = {CODE:AttemptTooOld};
{PSC}
`)
}

// asStreamCount is a stream's field for the bytes it holds on the max_memory
// count and its close()'s lines giving them back.
func asStreamCount(mc *memCount) (field, give string) {
	if mc == nil {
		return "", ""
	}
	return "  private held: u64 = 0;\n", "    _rxMemGive(this.held);\n    this.held = 0;\n"
}

// genASStream is a streaming export's stream.
func genASStream(im, field, f string, sz *compile.StreamSize, mc *memCount) (string, error) {
	if sz == nil {
		return "", fmt.Errorf("%s %q: no stream sizes", field, f)
	}
	if !sz.OneShot {
		return genASFindStream(im, f, sz, mc, field == "find"), nil
	}
	return genASOneShotStream(im, field, f, sz, mc), nil
}

func asTake(mc *memCount, n string) string {
	if mc == nil {
		return "true"
	}
	return fmt.Sprintf("this.takeMem(<u64>(%s))", n)
}

func asCountMethods(mc *memCount) string {
	if mc == nil {
		return ""
	}
	return `  private takeMem(n: u64): bool {
    if (!_rxMemTake(n)) return false;
    this.held += n;
    return true;
  }
`
}

func genASFindStream(im, f string, sz *compile.StreamSize, mc *memCount, set bool) string {
	entry := 2
	first := "this.sStart = load<u32>(this.b + k * 8); this.sEnd = load<u32>(this.b + k * 8 + 4);"
	idGet, idWord := "", ""
	if set {
		entry = 3
		first = "this.sId = <i32>load<u32>(this.b + k * 12); this.sStart = load<u32>(this.b + k * 12 + 4); this.sEnd = load<u32>(this.b + k * 12 + 8);"
		idGet = "  /** After STEP_MATCH: the member's id. */\n  get id(): i32 { return this.sId; }\n"
		idWord = ", id"
	}
	if sz.Groups > 0 {
		// A groups_func stream: start / end are group 0's; groupStart(g) /
		// groupEnd(g) read group g from B, nothing allocated per step.
		entry = 2 * sz.Groups
		first = fmt.Sprintf("this.sK = k; this.sStart = load<u32>(this.b + k * %[1]d); this.sEnd = load<u32>(this.b + k * %[1]d + 4);", entry*4)
		idGet = fmt.Sprintf(`  /** After STEP_MATCH: group g's first byte and the byte after it
   *  (0 = the whole match); GROUP_UNSET for a group that took no part, or g
   *  out of range. Valid until the next step(). */
  groupStart(g: i32): u32 {
    if (<u32>g >= %[1]d) return GROUP_UNSET;
    return load<u32>(this.b + this.sK * %[2]d + <usize>g * 8);
  }
  groupEnd(g: i32): u32 {
    if (<u32>g >= %[1]d) return GROUP_UNSET;
    return load<u32>(this.b + this.sK * %[2]d + <usize>g * 8 + 4);
  }
`, sz.Groups, entry*4)
		idWord = ", groupStart / groupEnd"
	}
	limit := "0x7FFFFFFF"
	if sz.MaxInputBuffer.IsSet() {
		limit = fmt.Sprint(min(sz.MaxInputBuffer.Bytes(), 0x7FFFFFFF))
	}
	field, give := asStreamCount(mc)
	sk := ""
	if sz.Groups > 0 {
		sk = "  private sK: usize = 0;\n"
	}
	a := (sz.StateBytes + 7) &^ 7
	batch := ""
	if sz.Batch {
		batch = `/** Opens a stream of {F} that takes up to batch results from the module at a
 *  time: fewer calls where there are many matches. Its step() still gives them
 *  one by one, and never waits for a batch to fill. null for a batch under 1,
 *  or over {MAXBATCH}, or when its memory would pass max_memory. */
export function {F}_batch(batch: i32): {T} | null {
  if (batch < 1 || batch > {MAXBATCH}) return null;
  const s = new {T}();
  return s.open(batch) == 0 ? s : null;
}

`
	}
	r := strings.NewReplacer("{IM}", im, "{F}", f, "{T}", f+"Stream", "{A}", fmt.Sprint(a), "{ASIZE}", fmt.Sprint(sz.StateBytes),
		"{BB}", fmt.Sprint(entry*4), "{MAXBATCH}", fmt.Sprint(abi.MaxBatch(4*entry)), "{LIMIT}", limit,
		"{NOTESMAX}", fmt.Sprint(sz.NotesMax), "{HELD}", field, "{GIVE}", give, "{COUNTM}", asCountMethods(mc),
		"{TAKEFIXED}", asTake(mc, fmt.Sprintf("%d + <usize>batch * %d", a, entry*4)),
		"{TAKEI}", asTake(mc, "want - this.icap"), "{TAKEN}", asTake(mc, "want - this.ncap"),
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{DONE}", fmt.Sprint(abi.StreamNextDone),
		"{WANT}", fmt.Sprint(abi.StreamNextWantNotes), "{FIRST}", first, "{IDGET}", idGet, "{IDWORD}", idWord, "{SK}", sk)
	return r.Replace(`@external("{IM}", "{F}_open")
declare function ffi_{F}_open(a: usize, aSize: i32): i32;
@external("{IM}", "{F}_discardable")
declare function ffi_{F}_discardable(a: usize): i32;
@external("{IM}", "{F}_push")
declare function ffi_{F}_push(a: usize, dropped: i32, written: i32): i32;
@external("{IM}", "{F}_next")
declare function ffi_{F}_next(a: usize, i: usize, n: usize, nSize: i32, out: usize, cap: i32): i32;
@external("{IM}", "{F}_finish")
declare function ffi_{F}_finish(a: usize): i32;
@external("{IM}", "{F}_rebase")
declare function ffi_{F}_rebase(a: usize, y: i32): i32;

/** A stream of {F}: push chunks, step until STEP_NEED_INPUT, finish, step
 *  until STEP_DONE. close() is MANDATORY: its memory is explicit. */
export class {T} {
  private a: usize = 0;
  private b: usize = 0;
  private i: usize = 0;
  private icap: usize = 0;
  private ilen: usize = 0;
  private n: usize = 0;
  private ncap: usize = 0;
  private batch: i32 = 0;
  private res: i32 = 1;
  private at: i32 = 0;
  private done: bool = false;
  private dead: i32 = 0;
  private sId: i32 = 0;
  private sStart: u32 = 0;
  private sEnd: u32 = 0;
  private sKeep: u32 = 0;
{SK}{HELD}
{COUNTM}  /** @internal */
  open(batch: i32): i32 {
    if (!({TAKEFIXED})) return RX_ERR_OUT_OF_MEMORY;
    this.res = batch;
    this.a = heap.alloc({A} + <usize>batch * {BB});
    this.b = this.a + {A};
    return ffi_{F}_open(this.a, {ASIZE});
  }

  /** I grown to want bytes, its bytes kept. */
  private grow(want: usize): bool {
    if (want <= this.icap) return true;
    if (!({TAKEI})) return false;
    this.i = this.i == 0 ? heap.alloc(want) : heap.realloc(this.i, want);
    this.icap = want;
    return true;
  }

  /** Pushes the next bytes of the input, copied into the stream: the bytes
   *  taken (fewer when max_input_buffer is full: step, then push the rest),
   *  PUSH_COMPLETE, or a negative error code. */
  push(chunk: ArrayBuffer): i32 {
    if (this.dead != 0) return this.dead;
    const len = <usize>chunk.byteLength;
    let dropped: usize = 0;
    if (this.i != 0) {
      const d = <usize>ffi_{F}_discardable(this.a);
      if (this.ilen + len > this.icap) {
        // Does not fit at the end: the bytes that stay move to the start.
        const k = d < this.ilen ? d : this.ilen;
        memory.copy(this.i, this.i + k, this.ilen - k);
        this.ilen -= k;
        dropped = k;
      }
    }
    const need = this.ilen + len;
    if (need > this.icap) {
      let want = need > 2 * this.icap ? need : 2 * this.icap;
      if (want < 1) want = 1;
      if (want > {LIMIT}) want = {LIMIT};
      if (!this.grow(want)) {
        ffi_{F}_push(this.a, <i32>dropped, 0);
        return RX_ERR_OUT_OF_MEMORY;
      }
    }
    const cap: usize = this.icap < {LIMIT} ? this.icap : {LIMIT};
    const room = cap > this.ilen ? cap - this.ilen : 0;
    const k = len < room ? len : room;
    memory.copy(this.i + this.ilen, changetype<usize>(chunk), k);
    const r = ffi_{F}_push(this.a, <i32>dropped, <i32>k);
    if (r < 0) return r == {COMPLETE} ? PUSH_COMPLETE : r;
    this.ilen += k;
    return <i32>k;
  }

  /** Marks the end of the input: 0, or a negative error code. */
  finish(): i32 {
    if (this.dead != 0) return this.dead;
    return ffi_{F}_finish(this.a);
  }

  /** Makes the next byte pushed position y: 0, or a negative error code. */
  rebase(y: u32): i32 {
    return ffi_{F}_rebase(this.a, <i32>y);
  }

  /** STEP_MATCH (start, end{IDWORD} set), STEP_NEED_INPUT (keep set),
   *  STEP_DONE, or an error (< 0): the stream is then dead. */
  step(): i32 {
    if (this.at < this.batch) {
      const k = <usize>this.at;
      this.at++;
      {FIRST}
      return STEP_MATCH;
    }
    if (this.dead != 0) return this.dead;
    if (this.done) return STEP_DONE;
    while (true) {
      const r = ffi_{F}_next(this.a, this.i, this.n, <i32>this.ncap, this.b, this.res);
      if (r == 0) {
        this.sKeep = load<u32>(this.b);
        return STEP_NEED_INPUT;
      }
      if (r == {DONE}) {
        this.done = true;
        return STEP_DONE;
      }
      if (r == {WANT}) {
        // N at the size asked, its records first (the module clears the rest).
        const want = <usize>load<u32>(this.b);
        if (want <= this.ncap || want > {NOTESMAX} || !({TAKEN})) {
          this.dead = RX_ERR_OUT_OF_MEMORY;
          return this.dead;
        }
        this.n = this.n == 0 ? heap.alloc(want) : heap.realloc(this.n, want);
        this.ncap = want;
        continue;
      }
      if (r > 0) {
        this.batch = r;
        this.at = 1;
        const k: usize = 0;
        {FIRST}
        return STEP_MATCH;
      }
      this.dead = r;
      return r;
    }
    return this.dead;
  }

  /** After STEP_MATCH: the match's first byte and the byte after it. Valid
   *  until the next step(). */
  get start(): u32 { return this.sStart; }
  get end(): u32 { return this.sEnd; }
{IDGET}  /** After STEP_NEED_INPUT: the keep count (rebase to it). */
  get keep(): u32 { return this.sKeep; }

  /** Gives the stream's memory back. MANDATORY. */
  close(): void {
    if (this.n != 0) { heap.free(this.n); this.n = 0; }
    if (this.i != 0) { heap.free(this.i); this.i = 0; }
    if (this.a != 0) { heap.free(this.a); this.a = 0; }
{GIVE}  }
}

/** Opens a stream of {F}; null when its memory would pass max_memory. */
export function {F}(): {T} | null {
  const s = new {T}();
  return s.open(1) == 0 ? s : null;
}

` + batch)
}

func genASOneShotStream(im, field, f string, sz *compile.StreamSize, mc *memCount) string {
	heldField, give := asStreamCount(mc)
	a := (sz.StateBytes + 7) &^ 7
	keep := `    if (n > 0) {
      const words = <usize>{OUT} / 4;
      for (let w: usize = 0; w < words; w++) {
        let v = load<u32>(this.out + w * 4);
        while (v != 0) {
          const b = <u32>ctz(v);
          this.pending.push(<i32>(<u32>w * 32 + b));
          v &= v - 1;
        }
      }
    }`
	switch field {
	case "match_func", "scan_any", "match_any":
		keep = `    if (n > 0 && !this.found) {
      this.found = true;
      this.pending.push(<i32>load<u32>(this.out));
    }`
	}
	rebase := ""
	if field == "match_func" {
		rebase = fmt.Sprintf(`  /** Makes the next byte pushed position y: 0, or a negative error code. */
  rebase(y: u32): i32 {
    return ffi_%s_rebase(this.a, <i32>y);
  }

`, f)
	}
	ext := ""
	if field == "match_func" {
		ext = fmt.Sprintf("@external(%q, %q)\ndeclare function ffi_%s_rebase(a: usize, y: i32): i32;\n", im, f+"_rebase", f)
	}
	get := "  /** After STEP_MATCH: the member's id. Valid until the next step(). */\n  get id(): i32 { return this.sV; }\n"
	what := "id"
	if field == "match_func" {
		get = "  /** After STEP_MATCH: the match's end. Valid until the next step(). */\n  get end(): u32 { return <u32>this.sV; }\n"
		what = "end"
	}
	tpl := strings.Replace(asOneShotTemplate, "{KEEP}", keep, 1)
	if sz.Prefix {
		tpl = prefixEdit(true, tpl,
			"/** A stream of {F} ({FIELD}): push chunks, finish, step until STEP_DONE.",
			"/** A stream of {F} ({FIELD}, match_prefix): push chunks, finish, step until\n *  STEP_DONE; the answer from the push that decides it, or from finish.",
			"  private sV: i32 = 0;\n", "  private sV: i32 = 0;\n  private keepV: u32 = 0;\n",
			"    if (st < 0) return st;\n    return chunk.byteLength;", "    if (st < 0) return st;\n    this.keepV = load<u32>(this.out);\n    return chunk.byteLength;",
			"{GET}\n", "{GET}  /** After STEP_NEED_INPUT: the keep count, the last bytes pushed the answer\n   *  may end in — rebase's floor (rebase under it fails, changing nothing). */\n  get keep(): u32 { return this.keepV; }\n")
	}
	r := strings.NewReplacer("{IM}", im, "{F}", f, "{T}", f+"Stream", "{A}", fmt.Sprint(a), "{ASIZE}", fmt.Sprint(sz.StateBytes),
		"{OUT}", fmt.Sprint(sz.OutBytes), "{HELD}", heldField, "{GIVE}", give, "{COUNTM}", asCountMethods(mc),
		"{TAKEFIXED}", asTake(mc, fmt.Sprint(a+sz.OutBytes)), "{COMPLETE}", fmt.Sprint(abi.StreamComplete),
		"{REBASE}", rebase, "{EXT}", ext, "{GET}", get, "{WHAT}", what, "{FIELD}", field)
	return r.Replace(tpl)
}

// asOneShotTemplate is genASOneShotStream's source; {KEEP} is how answers
// are kept.
const asOneShotTemplate = `@external("{IM}", "{F}_open")
declare function ffi_{F}_open(a: usize, aSize: i32): i32;
@external("{IM}", "{F}_push")
declare function ffi_{F}_push(a: usize, p: usize, len: usize, out: usize): i64;
@external("{IM}", "{F}_finish")
declare function ffi_{F}_finish(a: usize, out: usize): i64;
{EXT}
/** A stream of {F} ({FIELD}): push chunks, finish, step until STEP_DONE.
 *  close() is MANDATORY: its memory is explicit. */
export class {T} {
  private a: usize = 0;
  private out: usize = 0;
  private pending: Array<i32> = new Array<i32>();
  private found: bool = false;
  private complete: bool = false;
  private finished: bool = false;
  private sV: i32 = 0;
{HELD}
{COUNTM}  /** @internal */
  open(): i32 {
    if (!({TAKEFIXED})) return RX_ERR_OUT_OF_MEMORY;
    this.a = heap.alloc({A} + {OUT});
    this.out = this.a + {A};
    return ffi_{F}_open(this.a, {ASIZE});
  }

  private answers(r: i64): i32 {
    const n = <u32>r;
{KEEP}
    return <i32>(r >> 32);
  }

  /** Pushes the next bytes of the input, scanned in place: the bytes taken,
   *  PUSH_COMPLETE, or a negative error code. */
  push(chunk: ArrayBuffer): i32 {
    const st = this.answers(ffi_{F}_push(this.a, changetype<usize>(chunk), <usize>chunk.byteLength, this.out));
    if (st == {COMPLETE}) {
      this.complete = true;
      return PUSH_COMPLETE;
    }
    if (st < 0) return st;
    return chunk.byteLength;
  }

  /** Marks the end of the input: 0, or a negative error code. */
  finish(): i32 {
    const st = this.answers(ffi_{F}_finish(this.a, this.out));
    if (st < 0) return st;
    this.finished = true;
    return 0;
  }

{REBASE}  /** STEP_MATCH ({WHAT} set) for each answer, then STEP_DONE once the stream
   *  is complete or finished; STEP_NEED_INPUT before. */
  step(): i32 {
    if (this.pending.length > 0) {
      this.sV = this.pending.shift();
      return STEP_MATCH;
    }
    return this.complete || this.finished ? STEP_DONE : STEP_NEED_INPUT;
  }

{GET}
  /** Gives the stream's memory back. MANDATORY. */
  close(): void {
    if (this.a != 0) { heap.free(this.a); this.a = 0; }
{GIVE}  }
}

/** Opens a stream of {F}; null when its memory would pass max_memory. */
export function {F}(): {T} | null {
  const s = new {T}();
  return s.open() == 0 ? s : null;
}

`

// asStreams is every streaming export of cfg, the shared part first; "" for
// a config that does not stream.
func asStreams(cfg config.BuildConfig, sizes map[string]compile.SearchSize, mc *memCount) (string, error) {
	if !cfg.AnyStreaming() {
		return "", nil
	}
	var b strings.Builder
	b.WriteString(asStreamShared(cfg))
	for _, re := range cfg.Patterns {
		if !re.Streaming.On {
			continue
		}
		consts := ""
		if re.GroupsFunc != "" {
			numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
			if err != nil {
				return "", err
			}
			consts = fmt.Sprintf("export const %s_GROUPS: i32 = %d;\n\n", toUpperIdent(re.GroupsFunc), numGroups) +
				genASGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
		}
		for _, x := range [][2]string{{"match_func", re.MatchFunc}, {"find_func", re.FindFunc}, {"groups_func", re.GroupsFunc}} {
			if x[1] == "" {
				continue
			}
			src, err := genASStream(cfg.ImportModule, x[0], x[1], sizes[x[1]].Stream, mc)
			if err != nil {
				return "", err
			}
			b.WriteString(src)
		}
		b.WriteString(consts)
	}
	for _, s := range cfg.Sets {
		if !s.Streaming.On {
			continue
		}
		for _, c := range s.Capabilities() {
			src, err := genASStream(cfg.ImportModule, c.Field, c.Name, sizes[c.Name].Stream, mc)
			if err != nil {
				return "", err
			}
			b.WriteString(src)
		}
	}
	return b.String(), nil
}
