# Generated JavaScript API

Regexped generates a JavaScript ES module stub that loads a compiled WASM regexp module and exports wrapper functions. This document explains how to initialise the module and use the generated functions.

> **Component format:** this stub is for `wasm_format: module`, and there is no component equivalent — `stub_type: js` is refused permanently under `wasm_format: component`. No JavaScript runtime loads a component (`WebAssembly.instantiate` accepts core modules only), so consuming one from JS needs `jco transpile`, whose output is a core module plus glue — which is what this stub already gives you directly, without the extra tool. See [component.md](component.md).

## Including stubs in your project

The stub is a single `.js` ES module file. Import it directly from your application:

```js
import { init, url_match, find_token } from './regexp.js';
```

The stub loads the module `regexped compile` writes — a STANDALONE module (the config has no `output:` key), which owns its memory and needs no `regexped merge` — at startup via `init()`. The stub exports one `init` function plus one function per configured `_func` field.

---

## Initialisation

```js
export async function init(wasm): Promise<void>
```

Must be called once before any matcher function. Accepts a `BufferSource` (e.g. `ArrayBuffer`, `Buffer`, `Uint8Array`) or a pre-compiled `WebAssembly.Module`.

```js
// Browser
await init(await fetch('./patterns.wasm').then(r => r.arrayBuffer()));

// Node.js
import { readFileSync } from 'node:fs';
await init(readFileSync('./patterns.wasm'));

// Cloudflare Workers
import wasm from './patterns.wasm';
await init(wasm);
```

---

## Generated functions by config field

### `match_func` — anchored match

```js
export function <func>(input: string | Uint8Array): number | null
```

Matches the pattern against the **whole** input. Returns the end position — on a match, the input's length in bytes — or `null` when the input does not match. A pattern compiled to the Backtracking engine **throws** when it runs out of memory for its search, because the answer is then unknown rather than negative; see below.

```js
const end = url_match('https://example.com/path');
if (end !== null) {
    console.log('valid URL');
}
```

A pattern that should accept text around the match has to say so itself, e.g. `.*` on either side, or use `find_func`.

---

### `find_func` — non-anchored find generator

```js
export function* <func>(input: string | Uint8Array, offset = 0): Generator<[number, number]>
```

Generator that yields `[start, end]` absolute byte positions for each non-overlapping match. After a zero-length match the iterator advances by one byte to avoid infinite loops, and — following Go's `FindAllIndex` — an empty match beginning exactly where the previous reported match ended is not reported.

The whole input is passed on every call and `offset` only bounds where the search STARTS, so a leading `\b`, `\B`, `^` or `(?m:^)` is judged against the real preceding byte rather than a slice edge.

```js
// `text` is ASCII here: positions are UTF-8 byte offsets, so for non-ASCII
// input slice the encoded bytes instead (see Notes).
// All matches:
for (const [start, end] of find_token(text)) {
    console.log('match:', text.slice(start, end));
}

// First match only (destructuring closes the generator):
const [first] = find_token(text);
if (first) {
    const [start, end] = first;
    console.log('first match:', text.slice(start, end));
}
```

---

### `groups_func` — capture groups generator

```js
export function* <func>(input: string | Uint8Array, offset = 0): Generator<Array<[number, number] | null>>
```

Generator that yields one array per non-overlapping match. Each element is `[start, end]` (absolute byte positions) or `null` for a group that did not participate. Index 0 is the full match; subsequent indices are capture groups in order.

As with `find_func`, the whole input is passed on every call and `offset` only bounds where the search STARTS; the search is not anchored at it.

```js
// `text` is ASCII here (see the byte-offset note in Notes).
// All matches:
for (const groups of parse_groups(text)) {
    if (groups[1] !== null) {
        const [s, e] = groups[1];
        console.log('group 1:', text.slice(s, e));
    }
}

// First match only (destructuring closes the generator):
const [first] = parse_groups(text);
if (first && first[1] !== null) {
    const [s, e] = first[1];
    console.log('group 1:', text.slice(s, e));
}
```

---

### Named groups — one frozen index object

`named_groups_func` is **retired** (a config key using it is a load error). It was never a separate capability: both stubs called the *same* WASM export, and the two differed only in how the item was assembled — an object keyed by name instead of an array indexed by number, minus the whole match and minus the groups that did not participate.

When a pattern has at least one named group, `groups_func` additionally emits one object:

```js
export const <groups_func>_indices = Object.freeze({
    scheme: 1,   // one per NAMED group; index 0 is the whole match
    host:   2,
});
```

```js
// `text` is ASCII here (see the byte-offset note in Notes).
for (const match of parse_url(text)) {
    const host = match[parse_url_indices.host];
    if (host) console.log('host:', text.slice(host[0], host[1]));
}

Object.keys(parse_url_indices);   // the group names
```

The `_indices` suffix is required, not decorative: the object is the only derived symbol with no suffix of its own, so without one its name would be the generator function's and the two would collide.

The name follows **your** config's casing — `groups_func: parse_url` yields `parse_url_indices`, `groups_func: parseUrl` yields `parseUrlIndices`.

Duplicate or colliding group names are rejected at **config load**: `regexp/syntax` accepts `(?<a>x)(?<a>y)` and `(?<host>x)(?<Host>y)`, but both would collapse to one generated key.

---

## Set composition exports

When the config has a `sets:` block, the stub also exports one function per
declared capability (see [sets.md](sets.md) for the full config schema and
wire format):

```js
export const <set>PatternCount = 12;

// anchored: the pattern must match the WHOLE input
export function <match_any>(input)            // -> number | null   (a pattern id)
export function <match_all>(input)            // -> number[]        NOT a boolean

// non-anchored: each takes a start position bounding the search
export function <scan_any>(input, from = 0)   // -> number | null   (an id; NO position)
export function <scan_all>(input, from = 0)   // -> number[]        NOT a boolean

export function* <find>(input, offset = 0)    // yields {patternId, start, end}

// with hints: [batch-find] the find generator gains a third parameter, and the
// set exports its ceiling. Without the hint the parameter does not exist.
export const <set>BatchMaxSize
export function* <find>(input, offset = 0, batchSize = <default>) // <default> = max(256, <set>PatternCount), capped at <set>BatchMaxSize

export function <set>PatternName(id)        // per set, only if it sets emit_name_map: true
```

**`_all` and `_any` return data, not predicates.** JavaScript cannot catch the
misreading, and an empty array is truthy:

```js
if (scan_all(input)) { ... }   // ALWAYS true, even with zero matches
if (scan_all(input).length) { ... }   // what you meant
```

The `find` generator owns the gate array, whichever overlap policy the set
declares: dropping it and creating a new one restarts the scan with a clean
array. There is no stateless single-position probe — the generator is the only
find surface, matching every other language.

`scan_any` and the `_all` pair are backed by `i64` WASM returns, which surface
as BigInt. The stub decomposes them; a BigInt never reaches you.

**Calling other stub functions while a generator is suspended is safe.** So is
running two generators over two different inputs at once, or nesting one inside
the other:

```js
for (const m of findSecrets(document)) {
    if (matchAllUrls(someOtherString).length) { … }   // fine
}
```

Each live generator owns its input and scratch region for its whole lifetime,
which is the same guarantee the Rust and Go stubs get from passing a host
pointer. A generator that exits early — `break`, `return`, or a thrown error —
releases its region on the way out, so nothing leaks.

**A generator you step by hand must be finished or closed.** `for…of` and
destructuring (`const [first] = find_token(text)`) close the generator
themselves; `find_token(text).next()` on its own does not, and a generator that
is neither run to its end nor `return()`ed keeps its region — the input's
UTF-8 bytes plus what the generator writes — for as long as the instance lives. It keeps only its own: every
other generator still gives its region back when it finishes. Close one you
stepped by hand with `it.return()`.

*Until 2026-11-12* one such generator kept EVERY later generator's region too
(the stub counted live generators, and the count never returned to zero), so
under `max_memory` the instance soon failed every call with `RangeError`. The
docs' own first-match example was `find_token(text).next().value`, which did
exactly that.

*This was not always true.* Until 2026-08-25 every call staged its input at one
shared address, so an interleaved call left a suspended generator scanning
another string's bytes and reporting offsets against it — silently, with no
exception and plausible-looking output. If you are on an older
generated stub, that hazard is real and the old rule ("do not call other stub
functions while a generator is suspended") still applies to it.

`<set>PatternName(id)` — `secretsPatternName` for a set named `secrets` — is
emitted for each set that sets `emit_name_map: true`.
It returns the member's `name:`, or `""` for an unnamed pattern, one of the set's own
`regexps:`, or an id the set does not hold. It is per set because a set's own
regexps are numbered per set ([sets.md](sets.md#pattern-ids-and-the-two-emitted-constants)).

---

## Summary table

| Config field | Generated export | Returns |
|---|---|---|
| `match_func` | `function <func>(input)` | `number \| null` — the end position, or null |
| `find_func` | `function* <func>(input, offset = 0)` | generator of `[start, end]` |
| `groups_func` | `function* <func>(input, offset = 0)` | generator of `Array<[start,end]\|null>` |
| `<groups_func>_indices` | frozen object | name → group index, emitted when the pattern has named groups |

Generated export names match the config field values exactly (no case conversion). All positions are byte offsets in the UTF-8 encoded form of the input. Input can be a `string` (UTF-8 encoded automatically) or a `Uint8Array`.

---

### `batchSize` — the same matches, a bufferful per call

`find` crosses the host boundary once per matching position. With
`hints: [batch-find]` on the set, `find` gains an optional `batchSize` and
fills a buffer with as many consecutive positions as fit, so a caller who will
consume the whole scan crosses once per bufferful instead. Leave it out when
you may stop early — a batched call does the work for matches you never look
at, which is exactly why batching is opt-in rather than the default.

It is the SAME function either way: same matches, same order, same overlap
policy. Only how much work one crossing does changes. `batchSize` is clamped
into `[1, <set>BatchMaxSize]`; any value of 1 or more makes progress, since a
position whose matches do not all fit is delivered in part and resumed inside.
Group by the match's `start` field rather than by call boundary if you need
per-position grouping.

**JS and TS are the only languages with this parameter.** Batching amortises
host-boundary crossings, and C, Go, Rust and AssemblyScript are compiled to
wasm and merged — their call into the module is a direct call inside one module
with no boundary to amortise. The hint is a no-op there.

## Strings, bytes and byte mode

A `string` input is matched as its UTF-8 BYTES: a non-ASCII character is two to
four of them (`é` is `C3 A9`). Positions are byte offsets into that encoding,
and in BYTE mode — the default for a pattern that names no character above
U+007F — the pattern matches those bytes one at a time: `.` and a negated class
can match PART of a character, and `\w`, `\b` and `(?i)` are ASCII only.

```js
[...byte_dot('é')]   // `.`, byte mode:  [[0, 1], [1, 2]] — one byte each
[...char_dot('é')]   // `.`, unicode: true: [[0, 2]] — the whole character
```

When the text may hold multi-byte characters and the pattern must treat them as
characters, compile it in Unicode mode (`unicode: true`, or a pattern that names
such a character). See [cli.md](cli.md) for `byte_mode:` and `unicode:`.

## Streams

An entry with [`streaming:`](streaming.md) gets a STREAM opener per
streamable export instead of the whole-input function:

```js
const s = error_lines();      // find_func; also groups_func, a set's find, match_func, scan_*/match_*
s.push(chunk)                 // string | Uint8Array → units or bytes taken, or PUSH_COMPLETE
s.step()                      // { kind: STEP_MATCH, start, end } | { kind: STEP_NEED_INPUT, keep } | { kind: STEP_DONE }
s.finish()
s.rebase(y)                   // find streams (find_func, groups_func, a set's find) and match_func only
s.close()                     // MANDATORY — or `using s = error_lines()`
```

A set's `find` step adds `id`; a `groups_func`'s gives `groups` in place of
`start` and `end` — the whole-input generator's item: `groups[i]` is
`[start, end]`, `null` for a group that took no part, group 0 the match, and
`<func>_indices` names them; `match_func`'s gives `end`; `scan_*` and
`match_*` give `id`. A `match_func` with [`match_prefix: true`](cli.md#match_prefix--a-match-from-the-first-byte) streams the same way, but its answer — the match's end — comes from the push that decides it, and its NEED INPUT carries a keep count too: rebase's floor ([streaming.md](streaming.md#match_prefix-a-match-from-the-first-byte)). `push` returns how much it took — fewer than the chunk
when the input buffer is at `max_input_buffer`: step, then push the rest — or
`PUSH_COMPLETE` once nothing more can be reported. Errors are THROWN, with a
message naming the cause (see [streaming.md](streaming.md), "Errors"); after a
fatal one every call throws it again.

With `batch: true` on the entry a find stream's opener takes a batch size,
`error_lines(16)`: the stub takes up to that many results from the module in
one call, and `step` still gives them one by one. The size is brought into
range, as the whole-input `batchSize` is
([streaming.md](streaming.md#several-results-per-call-batch-true)).

**Push bytes when you use positions.** For a `string`, `push` counts what it
took in UTF-16 UNITS, while a match's `start`/`end` and the keep count are
UTF-8 BYTES:

```js
const s = cafe();             // `caf.`, byte mode
s.push('café')                // 4 — four UTF-16 units
s.finish();
s.step()                      // { kind: 1, start: 0, end: 4 } — 4 BYTES: `caf` + the first byte of é
```

A `string` push never takes the first half of a surrogate pair at its end
(`push('ab\uD83D')` takes 2): push it again with the rest of the character.
A caller that keeps bytes for its matches, or uses the keep count, should push
`Uint8Array`s — as [log-accounts](../examples/node/log-accounts) does.

The stream's input buffer and notes are regions of the module's memory, under
its `max_memory`; `close()` frees them.

## Notes

[memory.md](memory.md) explains why the stub copies every input into the
module's memory, and how that compares with a merged module and a component.

- All positions are byte offsets into the UTF-8 encoding of the input, not indices into a JavaScript (UTF-16) string. A `string` input is UTF-8 encoded before matching, so for non-ASCII input `input.slice(start, end)` does NOT return the match; slice the encoded bytes instead, e.g. `new TextEncoder().encode(input).subarray(start, end)`. For ASCII input the two coincide.
- `init()` must be awaited before calling any matcher. Calling a matcher before `init()` will throw.
- The stub uses top-level `await` internally — it is designed for ES module environments (browser, Node.js with `"type": "module"`, Cloudflare Workers).
- `init()` grows WASM memory by two pages beyond the DFA table area: one for input, one for capture group output and set result buffers. Calling other stub functions while an iterator is suspended is safe: each live iterator owns its own region of the module's memory. An overlapping set's iterator reserves its answer cache as a region of its own when the drive asks for it — the call where it would sweep, which most drives never reach — up to 64 MiB for one live iterator over a large input — twice that when a split member's program sweep part follows the cache — and WebAssembly memory only grows, so the high-water mark stays allocated. A grow refused under `max_memory` retries with the cache's part alone when a program sweep part made the region larger (the split member then searches on its own), and declines the cache when that is refused too: the drive walks, with the same answers.
- A pattern compiled to the Backtracking engine may also grow memory *inside* a call. A `groups_func` search keeps its frame stack there on every call — given a small starting size when the call starts, taken only if memory does not already have it, and doubled as it fills — and a search that outgrows its stack continues in a fallback whose frame stack and memo are sized from the input — on the order of the input length times the capture frame size. Both are placed above everything the stub has handed out and reused by later calls. The stub tells the module where its own data ends through the module's `regexped:scratch_base` global and re-reads the memory buffer after every call, so this needs nothing from you; see [wasm.md](wasm.md) "The Backtracking scratch base". Under a config's [`max_memory`](cli.md#max_memory--a-cap-on-the-modules-memory), a search that would grow past the cap throws the Backtracking error, and an input whose bytes do not fit under it by themselves throws a `RangeError` before any search. A string takes its UTF-8 size: memory is reserved for its length first, and grown further only for a non-ASCII string that needs more — so 1.5 MB of ASCII fits where 1.5 MB of bytes does. (Until 2026-11-13 a string reserved 3 bytes per UTF-16 unit before encoding, and that ASCII string threw under `max_memory: 4MiB`.)
- `find_func` and `groups_func` generators automatically detect and use an internal `<func>_batch` WASM export when present, draining several matches per host↔WASM call instead of one. This export only exists when the pattern was compiled with `hints: [batch-find]` (see [`hints:`](cli.md#hints--likelymode-and-batch-find-compile-hints)); it's purely an internal performance path and doesn't change the generator's external `[start,end]` / capture-array output. Covers every `groups_func` shape, including the native lit-chain ("Path B") groups bodies.

  The rule about `groups_func` and `named_groups_func` *sharing* a batch export is gone with the key: one capability, one export, one name.

---

### Linear scans on any input

A pattern such as `a*b|a` makes each `find` call read to the end of the input
before settling for a short match, so a whole scan over `aaaa…` is quadratic.
The generator prevents that with a 128-byte **search block** in its own region:
it hands the block to the module before every call, and when the module reports
that the scan has started re-reading (it "arms"), it adds `(len + 1) × ⌈R / 8⌉` notes
bytes — one bit per position for each of the R states the pattern notes — from
the same arena, which the module uses to stop at ground it
has already covered (see [wasm.md](wasm.md), "The search block"). A scan that
never re-reads never allocates notes — except a BATCHED drive (a pattern or
set compiled with `hints: [batch-find]`): one batch call runs many finds, so a
search that arms inside it would re-read for the rest of that call before the
generator could hand notes over, and the generator allocates them before the
first call instead. Two generators alive at once each keep their own. A pattern that cannot re-read gets neither, and its generator is
unchanged. If memory cannot grow for the notes, the generator throws an `Error`
saying so: the rest of the scan is unknown, as with `-2`.
A Backtracking pattern's generator uses the same block for its work budget,
which then lasts the whole scan rather than one call; once it runs out, the
generator allocates the fallback's memo — `(len + 1) × ⌈instructions / 8⌉`
bytes — so a scan whose every call would exhaust the budget pays for it once. It comes from the same arena and
fails the same way.

## Out of memory

A search sometimes needs memory that grows with the input: a Backtracking pattern's frame stack and memo, a search's notes, a set's answer cache. When that memory cannot be had — the allocator fails, or linear memory cannot grow any further (WASM32's 4 GiB, the config's `max_memory`, or a lower limit the host set) — the search stops unfinished. It then cannot say whether the input matches, so it answers a distinct `-2` sentinel rather than "no match". The error is named after what happened, out of memory, and not after the engine that was running.

The generated function **throws** an `Error` whose message names the function. Since the find/groups functions are generators, the throw surfaces from the `next()` call (i.e. from the `for...of` loop), not from the call that creates the generator.

**`match_any` used to swallow it.** It folded `-2` into `null`; it now throws.

The NARROW `match_all` / `scan_all` do **not** test for it, and must not: their
`i64` return IS the bitmask, so every 64-bit value is a legal answer. `-2` is
`0xFFFF_FFFF_FFFF_FFFE` — ids 1..63 matched and id 0 did not — which a
sentinel test would report as an engine failure on a perfectly good result.
The real sentinel cannot reach that form at all: a set with a Backtracking
member is compiled to the WIDE `_all` ABI, where the return is a COUNT and
`-2` is unambiguous.

This is rare: it needs a pattern that keeps an untried alternation branch live as input is consumed (for example `(?:ab|cd)*?x`), and an input long enough that the memory it needs cannot be had. But when it happens the honest answer is "unknown", and treating it as "no match" would be an input-length-dependent false negative. See [engines.md](engines.md) for the budget formula and which pattern shapes can reach it.

### The overlapping answer cache's header

An `overlapping: true` set's `find` reads a caller-owned region — the answer
cache — and returns a distinct **`-4`** when its header contradicts itself: a
stride below 1, or a layout that is not one a sweep would have written. Like the
out-of-memory sentinel it means UNKNOWN, not finished: the drive stopped without
knowing what remained.

The generated generator cannot produce it: it sizes the region and writes the stride
from one formula when it is created, so seeing it means something outside the
stub wrote into the region.

The generator **throws**, before the loop can read it as a finished scan.

### A scan that goes backwards

Within one scan the offset must never go backwards. The generated iterators only
move forward, so they never do; the rule matters to a caller driving the raw ABI,
on every set. A backwards offset is unsupported and may lose matches. Detection
is best effort, with no guarantee: the engine notices only once an overlapping
set's answer cache has engaged and a position falls below where it was built,
and then the generator **throws** an error saying the offset went backwards. Anywhere else it goes undetected.
