package generate

// The JS and TS stubs of STREAMING entries (A4): one stream object per
// streaming export — `<f>()`, then push, step, finish, rebase (positions
// only), close (also [Symbol.dispose]); close is mandatory — over the two
// module ABI shapes.
//
// A standalone module cannot read a JavaScript object, so a stream's memory is
// REGIONS of the module's own memory on the stub's stack allocator (_regs, F19,
// F20): the state block A with the answer area B from open; a `find` stream's
// input buffer I and notes N as they are needed. A region grows in place when
// it is the top one, else a new region is taken at the top and the bytes
// copied there; close frees them all. A `find` push writes the chunk ONCE,
// straight into I (a string with encodeInto: its UTF-16 length first, three
// bytes per unit left only for what did not fit); a one-shot push writes it to
// the free space above the regions, which nothing else can take before the
// call returns. push returns the count in the CALLER's units — UTF-16 units of
// a string, bytes of a Uint8Array — and never takes a string's last unit when
// it is the first half of a surrogate pair: the caller keeps it and pushes it
// with what follows (A4, 2026-11-29). Match positions and the keep count are
// UTF-8 byte offsets.
//
// The shared classes are emitted once; each export is an opener that hands
// its sizes to one of them. TS gets the same source with its annotations,
// written here as /*: type */ comments, which the JS stub drops.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

var tsAnnot = regexp.MustCompile(`/\*:\s*([^*]*?)\s*\*/`)

// jsTyped turns the annotations into TS — /*: T */ is ": T", /*!*/ a
// non-null assertion, /*private*/ the modifier, /*as any*/ a cast — or drops
// them (JS).
func jsTyped(src string, ts bool) string {
	if ts {
		src = strings.NewReplacer("/*!*/", "!", "/*private*/ ", "private ", "/*protected*/ ", "protected ", "/*as any*/", " as any").Replace(src)
		return tsAnnot.ReplaceAllString(src, ": $1")
	}
	src = strings.NewReplacer("/*!*/", "", "/*private*/ ", "", "/*protected*/ ", "", "/*as any*/", "").Replace(src)
	return tsAnnot.ReplaceAllString(src, "")
}

// jsStreamShared is the constants, the streams' region helpers and the stream
// classes the config uses (TypeScript refuses an unused one): find streams'
// (find), one-shot streams' (oneShot), and match_func's, which adds rebase to
// the one-shot class (match; implies oneShot).
// jsPrefixEdits give the one-shot stream class a match_prefix stream's keep
// count (rebase's floor), from a push that answers nothing.
var jsPrefixEdits = []string{
	"    /*private*/ finished = false;\n    /*private*/ xPush", "    /*private*/ finished = false;\n    /*private*/ keep = 0;\n    /*private*/ xPush",
	"        if (st < 0) throw _streamError(st);\n        return units;",
	"        if (st < 0) throw _streamError(st);\n        if (this.o.prefix) this.keep = new Uint32Array(_ex().memory.buffer, this.ab/*!*/.at + this.o.a, 1)[0]/*!*/;\n        return units;",
	"STEP_NEED_INPUT, keep: 0 };", "STEP_NEED_INPUT, keep: this.keep };",
	"// A match_func stream: the one one-shot stream with positions, so the one\n// that rebases (a set's one-shot streams report none).",
	"// A match_func stream: the one one-shot stream with positions, so the one\n// that rebases (a set's one-shot streams report none). A match_prefix one's\n// rebase fails under the keep count.",
}

// jsGroupsEdits give the find stream class a groups_func stream's results:
// { kind, groups }, groups the whole-input generator's item.
var jsGroupsEdits = []string{
	"                if (r === 1) {\n                    return o.entry === 3",
	"                if (r === 1) {\n                    if (o.groups) return this.gres(u, e0);\n                    return o.entry === 3",
	"                    q[k] = o.entry === 3",
	"                    q[k] = o.groups ? this.gres(u, e) : o.entry === 3",
	"    close()/*: void */ {\n        _drop(this.nr);",
	`    // A groups stream's match at u[e]: each group's [start, end], null for
    // a group that took no part.
    /*private*/ gres(u/*: Uint32Array */, e/*: number */)/*: any */ {
        const g/*: Array<[number, number] | null> */ = [];
        for (let j = 0; j < this.o.groups; j++) {
            const st = u[e + 2 * j]/*!*/;
            g.push(st === ` + fmt.Sprintf("0x%X", abi.StreamGroupNone) + ` ? null : [st, u[e + 2 * j + 1]/*!*/]);
        }
        return { kind: STEP_MATCH, groups: g };
    }
    close()/*: void */ {
        _drop(this.nr);`,
}

// jsStreamShared is the streams' shared part; prefix: a match_prefix stream
// is among them; groups: a groups_func stream.
func jsStreamShared(ts, find, oneShot, match, prefix, groups, ovl bool) string {
	psc := ""
	if ovl {
		e := streamErrorNamed(pendingStartsCap)
		psc = fmt.Sprintf("\n    [%d, '%s'],", e.code, e.msg)
	}
	src := streamErrorText("{PSC}", psc, "{STATUS}", streamStatusMsg, "{STATUSEND}", streamStatusMsgEnd, "{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{DONE}", fmt.Sprint(abi.StreamNextDone),
		"{WANT}", fmt.Sprint(abi.StreamNextWantNotes), "{OOM}", outOfMemoryMsg("the stream"), "{NOMEM}", fmt.Sprint(abi.BTStackOverflow)).Replace(`// ── Streams ──────────────────────────────────────────────────────────────
// step's kinds and push's COMPLETE: numbers, so a step's kind narrows in TS.
export const STEP_DONE = 0;
export const STEP_MATCH = 1;
export const STEP_NEED_INPUT = 2;
export const PUSH_COMPLETE = -1;

const _streamErrors = new Map([
    [{CODE:StreamFinished}, '{MSG:StreamFinished}'],
    [{CODE:BelowFloor}, "{MSG:BelowFloor}"],
    [{CODE:PositionOverflow}, '{MSG:PositionOverflow}'],
    [{CODE:InputBufferCap}, '{MSG:InputBufferCap}'],
    [{CODE:RebaseNotNow}, '{MSG:RebaseNotNow}'],
    [{CODE:AttemptTooOld}, '{MSG:AttemptTooOld}'],{PSC}
]);
// The exports, untyped: TS's WebAssembly.Exports is not callable.
function _ex()/*: any */ { return _exp; }
function _streamError(code/*: number */)/*: Error */ {
    return new Error((code === {NOMEM} ? "{OOM}" : _streamErrors.get(code)) ?? '{STATUS} ' + code + '{STATUSEND}');
}

// A region, kept until _drop: the top one grows in place, any other moves to
// the top with its bytes.
function _resize(r/*: { at: number; top: number; free: boolean } */, bytes/*: number */)/*: { at: number; top: number; free: boolean } */ {
    if (_regs.length > 0 && _regs[_regs.length - 1] === r) {
        _grow(r.at + bytes);
        r.top = r.at + bytes;
        _bump = r.top;
        return r;
    }
    const n = _region(bytes);
    _mem.copyWithin(n.at, r.at, r.top);
    _drop(r);
    return n;
}
function _drop(r/*: { at: number; top: number; free: boolean } | null */)/*: void */ {
    if (!r) return;
    r.free = true;
    _giveTop();
}
// The units of a string push may take: not a last unit that opens a pair.
function _units(s/*: string */)/*: number */ {
    const n = s.length;
    if (n === 0) return 0;
    const c = s.charCodeAt(n - 1);
    return c >= 0xD800 && c <= 0xDBFF ? n - 1 : n;
}

// A find stream: I and N are regions it grows. Its exports are looked up
// once, and u is a view of the module's memory, renewed when a grow replaced
// the buffer.
class _RxFindStream {
    /*private*/ o/*: any */;
    /*private*/ ab/*: { at: number; top: number; free: boolean } | null */;
    /*private*/ ir/*: { at: number; top: number; free: boolean } | null */ = null;
    /*private*/ nr/*: { at: number; top: number; free: boolean } | null */ = null;
    /*private*/ ilen = 0;
    /*private*/ batch/*: any[] */ = [];
    /*private*/ bi = 0;
    /*private*/ pu = 0;
    /*private*/ done = false;
    /*private*/ dead/*: Error | null */ = null;
    /*private*/ m/*: any */;
    /*private*/ u/*: Uint32Array */;
    /*private*/ xPush/*: any */;
    /*private*/ xNext/*: any */;
    /*private*/ xDisc/*: any */;
    /*private*/ xFinish/*: any */;
    /*private*/ xRebase/*: any */;
    constructor(o/*: any */) {
        const x = _ex();
        this.o = o;
        this.m = x.memory;
        this.xPush = x[o.f + '_push'];
        this.xNext = x[o.f + '_next'];
        this.xDisc = x[o.f + '_discardable'];
        this.xFinish = x[o.f + '_finish'];
        this.xRebase = x[o.f + '_rebase'];
        this.ab = _region(o.a + o.res * o.entry * 4);
        this.u = new Uint32Array(this.m.buffer);
        const r = x[o.f + '_open'](this.ab.at, o.asize);
        if (r !== 0) {
            _drop(this.ab);
            throw _streamError(r);
        }
    }
    /*private*/ get a()/*: number */ { return this.ab/*!*/.at; }
    // Writes what of chunk fits in room bytes at at: answers the bytes, and
    // leaves the units (UTF-16 units of a string, bytes of a Uint8Array) in pu.
    /*private*/ put(chunk/*: string | Uint8Array */, at/*: number */, room/*: number */)/*: number */ {
        if (typeof chunk !== 'string') {
            const k = Math.min(chunk.length, room);
            _mem.set(k === chunk.length ? chunk : chunk.subarray(0, k), at);
            this.pu = k;
            return k;
        }
        const r = _enc.encodeInto(chunk, _mem.subarray(at, at + room));
        this.pu = r.read/*!*/;
        return r.written/*!*/;
    }
    push(chunk/*: string | Uint8Array */)/*: number */ {
        if (this.dead) throw this.dead;
        if (typeof chunk === 'string') {
            const n = _units(chunk);
            if (n < chunk.length) chunk = chunk.slice(0, n);
        }
        // A call into the module (a Backtracking search, the default search
        // state) may have grown memory since: that detaches the old view.
        if (_mem.buffer !== this.m.buffer) _mem = new Uint8Array(this.m.buffer);
        const o = this.o;
        let dropped = 0;
        if (this.ir) {
            const d = this.xDisc(this.a);
            const cap = this.ir.top - this.ir.at;
            if (this.ilen + chunk.length > cap) {
                // Does not fit at the end: the bytes that stay move to the start.
                const k = Math.min(d, this.ilen);
                _mem.copyWithin(this.ir.at, this.ir.at + k, this.ir.at + this.ilen);
                this.ilen -= k;
                dropped = k;
            }
        }
        let bytes = 0, units = 0;
        try {
            const need = this.ilen + chunk.length;
            const cap = this.ir ? this.ir.top - this.ir.at : 0;
            if (need > cap) {
                const want = Math.min(Math.max(need, 2 * cap, 1), o.limit);
                this.ir = this.ir ? _resize(this.ir, want) : _region(want);
            }
            let room = Math.min(this.ir/*!*/.top - this.ir/*!*/.at, o.limit) - this.ilen;
            bytes = this.put(chunk, this.ir/*!*/.at + this.ilen, Math.max(room, 0));
            units = this.pu;
            // A string with characters over one byte: grow for three a unit left.
            while (typeof chunk === 'string' && units < chunk.length && this.ilen + bytes < o.limit) {
                const want = Math.min(this.ilen + bytes + 3 * (chunk.length - units), o.limit);
                if (want <= this.ir/*!*/.top - this.ir/*!*/.at) break;
                this.ir = _resize(this.ir/*!*/, want);
                room = want - this.ilen - bytes;
                const b2 = this.put(chunk.slice(units), this.ir/*!*/.at + this.ilen + bytes, room), u2 = this.pu;
                if (u2 === 0) break;
                bytes += b2;
                units += u2;
            }
        } catch (e) {
            // A refused growth: the module still learns of the bytes moved out.
            this.xPush(this.a, dropped, 0);
            throw e;
        }
        const r = this.xPush(this.a, dropped, bytes);
        if (r < 0) {
            if (r === {COMPLETE}) return PUSH_COMPLETE;
            throw _streamError(r);
        }
        this.ilen += bytes;
        return units;
    }
    finish()/*: void */ {
        if (this.dead) throw this.dead;
        const r = this.xFinish(this.a);
        if (r !== 0) throw _streamError(r);
    }
    rebase(y/*: number */)/*: void */ {
        if (y > 0xFFFFFFFF) throw _streamError({CODE:PositionOverflow});
        const r = this.xRebase(this.a, y | 0);
        if (r !== 0) throw _streamError(r);
    }
    step()/*: any */ {
        if (this.bi < this.batch.length) return this.batch[this.bi++];
        if (this.dead) throw this.dead;
        if (this.done) return { kind: STEP_DONE };
        const o = this.o, b = this.a + o.a, e0 = b >>> 2;
        for (;;) {
            const n = this.nr ? this.nr.top - this.nr.at : 0;
            const r = this.xNext(this.a, this.ir ? this.ir.at : 0, this.nr ? this.nr.at : 0, n, b, o.res);
            let u = this.u;
            if (u.buffer !== this.m.buffer) u = this.u = new Uint32Array(this.m.buffer);
            if (r === 0) return { kind: STEP_NEED_INPUT, keep: u[e0] };
            if (r === {DONE}) {
                this.done = true;
                return { kind: STEP_DONE };
            }
            if (r === {WANT}) {
                // N at the size asked, its records first (the module clears the rest).
                const want = u[e0]/*!*/;
                try {
                    if (want <= n || want > o.notesMax) throw new RangeError('notes');
                    this.nr = this.nr ? _resize(this.nr, want) : _region(want);
                } catch (e) {
                    if (!(e instanceof RangeError)) throw e;
                    this.dead = new Error("{OOM}");
                    throw this.dead;
                }
                continue;
            }
            if (r > 0) {
                // One result is returned as it is; more are read by index.
                if (r === 1) {
                    return o.entry === 3 ? { kind: STEP_MATCH, id: u[e0], start: u[e0 + 1], end: u[e0 + 2] }
                        : { kind: STEP_MATCH, start: u[e0], end: u[e0 + 1] };
                }
                const q = this.batch;
                q.length = r;
                for (let k = 0; k < r; k++) {
                    const e = e0 + k * o.entry;
                    q[k] = o.entry === 3 ? { kind: STEP_MATCH, id: u[e], start: u[e + 1], end: u[e + 2] }
                        : { kind: STEP_MATCH, start: u[e], end: u[e + 1] };
                }
                this.bi = 1;
                return q[0];
            }
            this.dead = _streamError(r);
            throw this.dead;
        }
    }
    close()/*: void */ {
        _drop(this.nr);
        _drop(this.ir);
        _drop(this.ab);
        this.nr = this.ir = this.ab = null;
    }
    [(Symbol/*as any*/).dispose]()/*: void */ { this.close(); }
}

// A one-shot stream: push scans the chunk where it is written; the answers
// are kept until step gives them.
class _RxOneShotStream {
    /*protected*/ o/*: any */;
    /*protected*/ ab/*: { at: number; top: number; free: boolean } | null */;
    /*private*/ pending/*: number[] */ = [];
    /*private*/ found = false;
    /*private*/ complete = false;
    /*private*/ finished = false;
    /*private*/ xPush/*: any */;
    /*private*/ xFinish/*: any */;
    constructor(o/*: any */) {
        const x = _ex();
        this.o = o;
        this.xPush = x[o.f + '_push'];
        this.xFinish = x[o.f + '_finish'];
        this.ab = _region(o.a + o.out);
        const r = x[o.f + '_open'](this.ab.at, o.asize);
        if (r !== 0) {
            _drop(this.ab);
            throw _streamError(r);
        }
    }
    // r is the status in its high word, the answers' count in its low one:
    // read as one Number (exact, the status is small), with no BigInt arithmetic.
    /*private*/ answers(r/*: bigint */)/*: number */ {
        const x = Number(r), st = Math.floor(x / 4294967296), n = x - st * 4294967296;
        const o = this.o, out = this.ab/*!*/.at + o.a;
        if (n > 0) {
            const u = new Uint32Array(_ex().memory.buffer, out, o.out / 4);
            if (o.kind === 'ids') {
                for (let w = 0; w < u.length; w++) {
                    for (let v = u[w]/*!*/, b = 0; v !== 0; b++, v >>>= 1) {
                        if (v & 1) this.pending.push(w * 32 + b);
                    }
                }
            } else if (o.kind !== 'any' || !this.found) {
                this.found = true;
                this.pending.push(u[0]/*!*/);
            }
        }
        return st;
    }
    push(chunk/*: string | Uint8Array */)/*: number */ {
        const units = typeof chunk === 'string' ? _units(chunk) : chunk.length;
        if (typeof chunk === 'string' && units < chunk.length) chunk = chunk.slice(0, units);
        // The free space above the regions: nothing can take it before this returns.
        const at = _align(_bump), len = _write(chunk, at);
        const st = this.answers(this.xPush(this.ab/*!*/.at, at, len, this.ab/*!*/.at + this.o.a));
        if (st === {COMPLETE}) {
            this.complete = true;
            return PUSH_COMPLETE;
        }
        if (st < 0) throw _streamError(st);
        return units;
    }
    finish()/*: void */ {
        const st = this.answers(this.xFinish(this.ab/*!*/.at, this.ab/*!*/.at + this.o.a));
        if (st < 0) throw _streamError(st);
        this.finished = true;
    }
    step()/*: any */ {
        if (this.pending.length > 0) {
            const v = this.pending.shift();
            return this.o.kind === 'end' ? { kind: STEP_MATCH, end: v } : { kind: STEP_MATCH, id: v };
        }
        return { kind: this.complete || this.finished ? STEP_DONE : STEP_NEED_INPUT, keep: 0 };
    }
    close()/*: void */ {
        _drop(this.ab);
        this.ab = null;
    }
    [(Symbol/*as any*/).dispose]()/*: void */ { this.close(); }
}

// A match_func stream: the one one-shot stream with positions, so the one
// that rebases (a set's one-shot streams report none).
class _RxMatchStream extends _RxOneShotStream {
    rebase(y/*: number */)/*: void */ {
        if (y > 0xFFFFFFFF) throw _streamError({CODE:PositionOverflow});
        const r = _ex()[this.o.f + '_rebase'](this.ab/*!*/.at, y | 0);
        if (r !== 0) throw _streamError(r);
    }
}

`)
	const findAt, oneAt, matchAt = "// A find stream: I and N are regions it grows.", "// A one-shot stream:", "// A match_func stream:"
	if !match {
		src = src[:strings.Index(src, matchAt)]
	}
	f, o := strings.Index(src, findAt), strings.Index(src, oneAt)
	if !oneShot {
		src = src[:o]
	}
	if !find {
		src = src[:f] + src[o:]
		// Only a find stream's buffers grow.
		r, d := strings.Index(src, "function _resize("), strings.Index(src, "function _drop(")
		src = src[:r] + src[d:]
	}
	src = prefixEdit(groups, src, jsGroupsEdits...)
	return jsTyped(prefixEdit(prefix, src, jsPrefixEdits...), ts)
}

// jsStreamOpener is one streaming export's opener; batchCap is the batch size
// a `batch: true` find stream takes when its caller gives none.
func jsStreamOpener(field, f string, sz *compile.StreamSize, batchCap int, ts bool) (string, error) {
	if sz == nil {
		return "", fmt.Errorf("%s %q: no stream sizes", field, f)
	}
	a := (sz.StateBytes + 7) &^ 7
	if !sz.OneShot {
		entry, groups := 2, ""
		if field == "find" {
			entry = 3
		}
		limit := "0xFFFFFFFF"
		if sz.MaxInputBuffer.IsSet() {
			limit = fmt.Sprint(min(sz.MaxInputBuffer.Bytes(), 0xFFFFFFFF))
		}
		what := "every match of the whole input (Go's FindAll), as { kind, start, end }"
		if entry == 3 {
			what = "every member's matches, as { kind, id, start, end } (each member's in FindAll order)"
		}
		if sz.Groups > 0 {
			entry, groups = 2*sz.Groups, fmt.Sprintf(", groups: %d", sz.Groups)
			what = "every match of the whole input with its capture groups (Go's\n// FindAllSubmatchIndex), as { kind, groups }: groups[i] is [start, end], null\n// for a group that took no part"
		}
		res, doc, param, clamp := "1", "", "", ""
		if sz.Batch {
			res, param = "batchSize", fmt.Sprintf("batchSize/*: number */ = %d", batchCap)
			doc = fmt.Sprintf("// batchSize is how many results one call into the module may take, 1 to\n// %d (adjusted to that): more, fewer calls; step gives them one by one, and\n// never waits for a batch to fill.\n", abi.MaxBatch(4*entry))
			clamp = fmt.Sprintf("    batchSize = Math.min(Math.max(Math.trunc(batchSize) || 1, 1), %d);\n", abi.MaxBatch(4*entry))
		}
		return jsTyped(fmt.Sprintf(`// %[1]s() — a STREAM of the input: push chunks, step until STEP_NEED_INPUT,
// finish, step until STEP_DONE; %[7]s. close() is mandatory.
%[10]sexport function %[1]s(%[11]s)/*: _RxFindStream */ {
%[12]s    return new _RxFindStream({ f: '%[1]s', a: %[2]d, asize: %[3]d, res: %[4]s, entry: %[5]d, limit: %[6]s, notesMax: %[8]d%[9]s });
}

`, f, a, sz.StateBytes, res, entry, limit, what, sz.NotesMax, groups, doc, param, clamp), ts), nil
	}
	kind := map[string]string{"match_func": "end", "scan_any": "any", "match_any": "any"}[field]
	if kind == "" {
		kind = "ids"
	}
	class := "_RxOneShotStream"
	if field == "match_func" {
		class = "_RxMatchStream"
	}
	what, prefix := field, ""
	if sz.Prefix {
		what, prefix = field+", match_prefix: its answer from the push that decides it, or from finish; at\n// STEP_NEED_INPUT, keep is rebase's floor", ", prefix: true"
	}
	return jsTyped(fmt.Sprintf(`// %[1]s() — a STREAM of the input (%[4]s): push chunks, finish, step until
// STEP_DONE. close() is mandatory.
export function %[1]s()/*: %[7]s */ {
    return new %[7]s({ f: '%[1]s', a: %[2]d, asize: %[3]d, out: %[5]d, kind: '%[6]s'%[8]s });
}

`, f, a, sz.StateBytes, what, sz.OutBytes, kind, class, prefix), ts), nil
}

// jsStreams is every streaming export's opener, with the shared part first;
// "" for a config that does not stream.
func jsStreams(cfg config.BuildConfig, sizes map[string]compile.SearchSize, ts bool) (string, error) {
	if !cfg.AnyStreaming() {
		return "", nil
	}
	var b strings.Builder
	find, oneShot, match, prefix, groups := false, false, false, false, false
	kind := func(field string) {
		switch field {
		case "find_func", "groups_func", "find":
			find = true
			groups = groups || field == "groups_func"
		case "match_func":
			oneShot, match = true, true
		default:
			oneShot = true
		}
	}
	for _, re := range cfg.Patterns {
		if !re.Streaming.On {
			continue
		}
		for _, x := range [][2]string{{"match_func", re.MatchFunc}, {"find_func", re.FindFunc}, {"groups_func", re.GroupsFunc}} {
			if x[1] == "" {
				continue
			}
			src, err := jsStreamOpener(x[0], x[1], sizes[x[1]].Stream, config.PatternBatchCap, ts)
			if err != nil {
				return "", err
			}
			kind(x[0])
			prefix = prefix || x[0] == "match_func" && re.MatchPrefix
			b.WriteString(src)
		}
	}
	for _, s := range cfg.Sets {
		if !s.Streaming.On {
			continue
		}
		for _, c := range s.Capabilities() {
			src, err := jsStreamOpener(c.Field, c.Name, sizes[c.Name].Stream, defaultBatchCap(s, cfg), ts)
			if err != nil {
				return "", err
			}
			kind(c.Field)
			b.WriteString(src)
		}
	}
	return jsStreamShared(ts, find, oneShot, match, prefix, groups, cfg.AnyOverlappingStream()) + b.String(), nil
}
