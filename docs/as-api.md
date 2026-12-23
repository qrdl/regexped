# Generated AssemblyScript API

Regexped generates an AssemblyScript stub file that imports compiled WASM regexp
functions and re-exports them with a higher-level interface. Because AssemblyScript
compiles to WASM itself, the stubs are merged with the regexp modules via
`wasm-merge` into a single final `.wasm` binary.

> **Component format:** AssemblyScript is **not** a component target. `stub_type: as` under `wasm_format: component` is refused permanently, not "yet" — there is no planned route. These stubs are for `wasm_format: module`. See [component.md](component.md).

## Requirements

- [AssemblyScript](https://www.assemblyscript.org/) 0.27 or later
- [`wasm-merge`](https://github.com/WebAssembly/binaryen) (Binaryen) in `$PATH` or located by `wasm_merge_path` in config
- The config must have an `output` field so that `regexped merge` knows where to write the merged module

## Project setup

```sh
regexped compile  --config regexped.yaml   # compile regexp WASM files
regexped generate --config regexped.yaml   # write stub.ts (or the path from stub_file)
asc index.ts --target release              # compile AS → main.wasm
regexped merge    --config regexped.yaml   # merge main.wasm + regexp WASMs → output.wasm
```

Specify `stub_type: "as"` in your config to opt into AssemblyScript stubs. Without
this, `.ts` extension defaults to the TypeScript (host-JS) stub type.

```yaml
stub_type: as
stub_file: src/stub.ts
```

Include the generated stub in your AssemblyScript source:

```ts
import { my_match } from "./stub";
```

---

## Encoding strings

AssemblyScript strings are UTF-16 internally. Convert to a UTF-8 `ArrayBuffer`
before passing to any stub function:

```ts
const buf = String.UTF8.encode(text);
```

---

## Generated functions by config field

### `match_func` — anchored match

```ts
export function <func>(input: ArrayBuffer): i32
```

Tries to match the pattern at position 0 of `input`. Returns the **end position**
(`>= 0`) if the full input matches from the start, `-1` if no match, or
`RX_ERR_OUT_OF_MEMORY` (`-2`) when a Backtracking pattern ran out of memory and
the answer is unknown.

```ts
import { url_match } from "./stub";

const buf = String.UTF8.encode("https://example.com");
const end = url_match(buf);
if (end >= 0) {
  console.log("matched " + end.toString() + " bytes");
} else {
  console.log("no match");
}
```

---

### `find_func` — non-anchored find iterator

```ts
export class <func>_iter {
  next(): i64;   // packed (start << 32 | end); -1 finished; RX_ERR_OUT_OF_MEMORY unknown
  free(): void;  // MANDATORY once you are done with the iterator
}
export function <func>(input: ArrayBuffer, offset: u32): <func>_iter
```

Scans for non-overlapping matches at or after `offset`. The whole input stays visible to the engine — `offset` bounds where the search starts, it does not truncate the left context a leading `\b`, `\B` or `(?m:^)` is judged against. Positions are absolute.

```ts
const iter = find_token(input, 0);
let packed = iter.next();
while (packed >= 0) {
  const start = i32(<u64>packed >> 32);
  const end   = i32(<u32>packed);
  // use input[start .. end]
  packed = iter.next();
}
iter.free();   // mandatory, on every exit path
if (packed == i64(RX_ERR_OUT_OF_MEMORY)) {
  // the result is unknown, not "no more matches"
}
```

**`free()` is MANDATORY for every iterator** — `find_func`, `groups_func` and a
set's `find` — on every exit path, a loop left early included. Every buffer an
iterator hands the module (its search block, its slots, its notes, a memo, a
set's gate array, tuple buffer and answer cache) is EXPLICIT memory, taken with
`heap.alloc` at its first `next()` and given back only by `free()`: the garbage
collector does not free it. An iterator never freed keeps its memory for good
and, when the config sets
[`max_memory`](cli.md#max_memory--a-cap-on-the-modules-memory), keeps its bytes
on the count the stub keeps, so later searches answer out of memory although
the memory is free. A second `free()` does nothing, and `next()` after it
answers "finished". Under `--runtime stub` the runtime's `heap.free` gives back
only the most recently allocated block, so there the memory of an iterator
freed out of order comes back only when the blocks above it are freed; the
count is given back either way.

The iterator owns the advance past a zero-length match and Go's `FindAllIndex` rule — an empty match beginning exactly where the previous reported match ended is not reported. Both used to be your job, copied from this document.

Nothing is allocated per match: `next()` returns a number, not an object. AssemblyScript nullability is reference-types only, so an object-returning `next()` would allocate on every step.

---

### `groups_func` — capture-match iterator

```ts
export class <func>_iter {
  next(): u32;   // slot pointer; 0 finished; RX_ITER_ERROR unknown
  free(): void;  // MANDATORY once you are done with the iterator
}
export function <func>(input: ArrayBuffer, offset: u32): <func>_iter
export function <func>_capture(input: ArrayBuffer, slots: u32, groupNum: i32): string | null
export const <FUNC_UPPER>_GROUPS: i32
```

`next()` returns a pointer to **this iterator's** slot buffer. Slot layout is `[g0_start, g0_end, g1_start, g1_end, …]` as `i32`, absolute offsets; group 0 is the whole match, and a group that did not participate has `start == -1`.

The pointer is valid only until the next `next()` call — the buffer is reused — and until `free()`.

```ts
const iter = parse_url(input, 0);
let slots = iter.next();
while (slots != 0 && slots != RX_ITER_ERROR) {
  const host = parse_url_capture(input, slots, parse_url_host);
  if (host != null) { /* decoded text */ }
  slots = iter.next();
}
iter.free();   // mandatory, as for every iterator
if (slots == RX_ITER_ERROR) {
  // the result is unknown, not "no more matches"
}
```

The buffer belongs to **the iterator**: explicit memory it takes at its first
`next()` and gives back in `free()`. It used to be module-level, which was not re-entrant: two interleaved scans clobbered each other, and the returned pointer was silently invalidated by the next call.

---

### Named groups — index constants

`named_groups_func` used to be **rejected** for AssemblyScript. It is now retired for every language, and AS gains the named access it never had: when a pattern has at least one named group, `groups_func` additionally emits

```ts
export const <func>_scheme: i32 = 1;   // one per NAMED group; index 0 is the whole match
export const <func>_host:   i32 = 2;

export function <func>_index(name: string): i32;   // -1 if unknown
export function <func>_names(): string[];          // aligned with indices
```

Flat constants rather than JS/TS's single object: AS has no `as const`, and its object support is heavier than a handful of `i32`s.

The constants cover a name known at compile time; `_index` is for one chosen at runtime. An **empty** name is never found — a pattern may hold several unnamed groups, so `""` identifies nothing.

These names follow **your** config's casing, not AssemblyScript's.

---

## Sets

When the config has a `sets:` block, the generator also emits, per set (see
[sets.md](sets.md) for the full config schema and wire format):

```ts
export const <SET>_PATTERN_COUNT: i32 = 12;
export const <SET>_ID_SPACE: i32 = 12;

class SetMatch { constructor(public patternId: i32, public start: u32, public end: u32) {} }

// anchored: the pattern must match the WHOLE input
export function <match_any>(input: ArrayBuffer): i32              // id, -1, or RX_ERR_OUT_OF_MEMORY
export function <match_all>(input: ArrayBuffer): Array<i32> | null   // null = unknown

// non-anchored: each takes an offset bounding the search
export function <scan_any>(input: ArrayBuffer, offset: u32): i32  // id, -1, or RX_ERR_OUT_OF_MEMORY; NO position
export function <scan_all>(input: ArrayBuffer, offset: u32): Array<i32> | null

// AssemblyScript has no generators, so `find` is an explicit iterator object.
export function <find>(input: ArrayBuffer, offset: u32): <Find>Iter
class <Find>Iter { next(): SetMatch | null; err(): i32; free(): void }  // free() MANDATORY

// per set, only if it sets emit_name_map: true
export function <set>PatternName(id: i32): string
```

The iterator is caller-owned: two scans can be in flight at once, and creating
a new one restarts the scan. It owns its tuple buffer and its gate array —
both overlap policies take one — so neither ever appears here. Both are
explicit memory, given back by its MANDATORY `free()`, as for every iterator
(see `find_func` above). A wide `<match_all>` / `<scan_all>` takes its bitmap
for the call alone.

`<match_all>`/`<scan_all>` return an `Array<i32>` of pattern ids, **not** a
boolean. `<scan_any>` decomposes the engine's packed `i64` for you.

`<set>PatternName` — `secretsPatternName` for a set named `secrets` — is
emitted for each set that sets `emit_name_map: true`.
It returns the member's `name:`, or `""` for an unnamed pattern, one of the set's own
`regexps:`, or an id the set does not hold. It is per set because a set's own
regexps are numbered per set ([sets.md](sets.md#pattern-ids-and-the-two-emitted-constants)).

---

## Summary

| Config field | Generated function | Returns |
|---|---|---|
| `match_func` | `<func>(input: ArrayBuffer): i32` | end position `≥ 0`, `-1`, or `RX_ERR_OUT_OF_MEMORY` |
| `find_func` | `<func>(input: ArrayBuffer, offset: u32): <func>_iter` | an iterator whose `next(): i64` returns packed `(absStart << 32 \| absEnd)`, `-1` when finished, or `RX_ERR_OUT_OF_MEMORY`; `free()` mandatory |
| `groups_func` | `<func>(input: ArrayBuffer, offset: u32): <func>_iter` | an iterator whose `next(): u32` returns the pointer to its slot buffer, `0` when finished, or `RX_ITER_ERROR`; `free()` mandatory |
| `groups_func` | `<FUNC>_GROUPS: i32` | how many groups the slot buffer holds, group 0 included |
| `groups_func` | `<func>_capture(input, slots: u32, g: i32): string \| null` | the decoded text of group `g` |

**Offsets are `u32`.** An offset into an input cannot be negative, and the type
says so. This CHANGES an existing parameter rather than adding one, so an AS
caller passing a signed expression needs a cast.

`<func>_capture` exists because AssemblyScript is the one language where
captures are addressed purely by arithmetic: without it, reading capture
`groupNum` means computing `load<i32>(slots + 8*groupNum)` twice and
hand-rolling a UTF-8 decode. `<FUNC>_GROUPS` is what makes bounds-checking and
looping over all groups possible at all, and the generated index constants give
the named ones a name.

It takes `input` again ON PURPOSE: the slots are offsets, so decoding needs the
buffer, and a stub that remembered the last input would break the moment two
scans interleave. It returns `null` both when the group did not participate and
when `g` is out of range — those are different errors and this return does not
separate them; an empty capture is legal, so `""` could not separate them
either. The raw offsets stay reachable, so this is additive.
| `<func>_index` / `<func>_names` | name → index, and the index-aligned name table | emitted when the pattern has named groups |

### Batching is a JS/TS-only hint

`hints: [batch-find]` is a **no-op for AssemblyScript**, as it is for C, Go and
Rust. Batching amortises host-boundary crossings and nothing else, and an AS
stub is compiled to wasm and merged, so its call into the module is a direct
call inside one module with no boundary to amortise. There is no `find_batch`
function; `find` is the whole positional surface.

## Streams

An entry with [`streaming:`](streaming.md) gets a stream class per streamable
export instead of the whole-input function:

```ts
export function error_lines(): error_linesStream | null   // null: out of memory under max_memory

class error_linesStream {
  push(chunk: ArrayBuffer): i32     // bytes taken, PUSH_COMPLETE, or a negative error
  step(): i32                       // STEP_MATCH | STEP_NEED_INPUT | STEP_DONE | an error
  get start(): u32                  // the answer of the last step(), read from the stream
  get end(): u32
  get keep(): u32
  finish(): i32
  rebase(y: u32): i32
  close(): void                     // MANDATORY
}
```

`step()` returns `STEP_MATCH`, `STEP_NEED_INPUT`, `STEP_DONE`, or a negative
error, and allocates nothing: what it found is read from the stream until the
next `step()` — after `STEP_MATCH`, `start` / `end` for a find stream (plus
`id` for a set's), `end` for `match_func`, `id` for `scan_*` / `match_*`;
after `STEP_NEED_INPUT`, `keep`, a find stream's keep count (also a
`match_func` stream's with [`match_prefix: true`](cli.md#match_prefix--a-match-from-the-first-byte),
whose answer comes from the push that decides it; there the keep count is
rebase's floor):

```ts
for (let k = s.step(); k == STEP_MATCH; k = s.step()) {
  record(s.start, s.end);
}
```

A `groups_func` stream's `start` / `end` are the match's; `groupStart(g)` /
`groupEnd(g)` read group `g` (0 the match), `GROUP_UNSET` for a group that
took no part or a `g` past the last, and `<FUNC>_GROUPS` and the
`<func>_<name>` constants count and name them, as for the whole-input
iterator. They too are read from the stream until the next `step()`.

`push` returns the bytes taken — fewer than the chunk when the
input buffer is at `max_input_buffer`: step, then push the rest — or
`PUSH_COMPLETE` (negative and NOT an error: test it first). The errors are
`RX_ERR_OUT_OF_MEMORY`, `RX_ERR_STREAM_FINISHED`, `RX_ERR_BELOW_FLOOR`,
`RX_ERR_POSITION_OVERFLOW`, `RX_ERR_INPUT_BUFFER_CAP`,
`RX_ERR_REBASE_NOT_NOW`, `RX_ERR_ATTEMPT_TOO_OLD`, and — only in a config with an overlapping streaming set —
`RX_ERR_PENDING_STARTS_CAP`. The stream's buffers come
from `heap.alloc`; `close()` frees them.

With `batch: true` on the entry a find stream has a second opener,
`error_lines_batch(batch: i32): error_linesStream | null`: the stub takes up to
`batch` results from the module in one call, and `step()` still gives them one
by one. It returns null for a size of 0 or out of range, as for memory it
cannot get ([streaming.md](streaming.md#several-results-per-call-batch-true)).

## Notes

- The `batch-find` hint ([`hints:`](cli.md#hints--likelymode-and-batch-find-compile-hints)) is a no-op for AssemblyScript: it's effective for the JS and TS generators only. Setting it does not change the generated stub or its performance.

---

### Linear scans on any input

A pattern such as `a*b|a` makes each `find` call read to the end of the input
before settling for a short match, so a whole scan over `aaaa…` is quadratic.
Each iterator for a pattern that can do this carries a 128-byte **search block**
(explicit memory, like every buffer the stub holds) and hands it to the module before every call; when
the module reports that the scan has started re-reading, the iterator allocates
its notes — `(len + 1) × ⌈R / 8⌉` bytes, one bit per position for each of the R states the pattern notes — which the module uses to stop at
ground it has already covered (see [wasm.md](wasm.md), "The search block"). A
scan that never re-reads never allocates. A failed allocation traps, as every
AssemblyScript allocation does; notes that would pass `max_memory` make `next()`
answer out of memory, after the match of the call that asked for them.
A Backtracking pattern's iterator uses the same block for its work budget,
which then lasts the whole scan rather than one call; once it runs out, every
later call goes straight to the fallback body, with a memo —
`(len + 1) × ⌈instructions / 8⌉` bytes — the iterator allocates once and keeps
for the rest of the scan, so a (state, position) one call ruled out stays ruled
out. The module carries a second copy of its fallback body that reads the memo
from this merged build's own memory, which is what lets it keep one.

## Out of memory

A search sometimes needs memory that grows with the input: a Backtracking pattern's frame stack and memo, a search's notes, a set's answer cache. When that memory cannot be had — the allocator fails, or linear memory cannot grow any further (WASM32's 4 GiB, the config's `max_memory`, or a lower limit the host set) — the search stops unfinished. It then cannot say whether the input matches, so it answers a distinct `-2` sentinel rather than "no match". The error is named after what happened, out of memory, and not after the engine that was running. In a merged build the stub answers it too when a buffer it would allocate for a search — notes, a memo, a search block — would pass `max_memory`: it counts what its iterators hold (see [cli.md](cli.md#max_memory--a-cap-on-the-modules-memory), "What it counts"); an iterator whose own buffers do not fit answers it at its first step.

The generated function **returns a sentinel**. It used to throw, and that was wrong: verified against this repo's own `asc` (0.28.13), `try { } catch { }` is rejected outright —

```
ERROR AS100: Not implemented: Exceptions
```

— and a `throw` compiles to a call to the imported `abort`, a one-way trap the AS caller cannot handle. A throw here was strictly *worse* than a sentinel, not equivalent to one. So AssemblyScript follows C:

```ts
export const RX_ERR_OUT_OF_MEMORY: i32 = -2;      // scalar and i64 returns
export const RX_ITER_ERROR: u32 = 0xFFFFFFFF;   // pointer returns, where 0 already means "finished"
```

| Function shape | Value on out of memory |
|---|---|
| `match_func`, `match_any`, `scan_any` (`i32`) | `RX_ERR_OUT_OF_MEMORY` |
| `find_func` iterator (`i64`) | `RX_ERR_OUT_OF_MEMORY` |
| `groups_func` iterator (`u32`) | `RX_ITER_ERROR` |
| `match_all`, `scan_all` | `null` — `Array` is a reference type, so it can be nullable |
| set `find` iterator | `next()` returns `null`; `err()` after the loop distinguishes it from exhaustion |

**`match_any` used to swallow it**, returning the raw `-2` under a doc comment promising only `-1`. It reports it now.

The NARROW `match_all` / `scan_all` do **not** test for it, and must not: their
`i64` return IS the bitmask, so every 64-bit value is a legal answer. `-2` is
`0xFFFF_FFFF_FFFF_FFFE` — ids 1..63 matched and id 0 did not — which a
sentinel test would report as an engine failure on a perfectly good result.
The real sentinel cannot reach that form at all: a set with a Backtracking
member is compiled to the WIDE `_all` ABI, where the return is a COUNT and
`-2` is unambiguous.

This is rare: it needs a pattern that keeps an untried alternation branch live as input is consumed (for example `(?:ab|cd)*?x`), and an input long enough that the memory it needs cannot be had. But when it happens the honest answer is "unknown", and treating it as "no match" would be an input-length-dependent false negative. See [engines.md](engines.md) for the budget formula and which pattern shapes can reach it.

### When the answer cache is allocated

The iterator holds the cache's 48-byte header alone until the drive asks for
the region — at the call where it would sweep, which most drives never reach —
and allocates it then.

The allocation is infallible here: a region memory cannot grow for is a fatal
out-of-memory error, not a result the stub sees. A region that would pass
`max_memory` is refused by the stub's count instead, and the drive walks — the
same answers, slower. So the stub cannot fall back,
as the C, Rust, JS/TS stubs and the component do, to the cache's part alone
when a program sweep's part makes the whole region too large for the memory
left (see [wasm.md](wasm.md)) — this is a LIMITATION of this stub. Set
`max_memory` with room for the whole region if your sets split a member.

### The overlapping answer cache's header

An `overlapping: true` set's `find` reads a caller-owned region — the answer
cache — and returns a distinct **`-4`** when its header contradicts itself: a
stride below 1, or a layout that is not one a sweep would have written. Like the
out-of-memory sentinel it means UNKNOWN, not finished: the drive stopped without
knowing what remained.

The generated iterator cannot produce it: it sizes the region and writes the stride
from one formula when it is created, so seeing it means something outside the
stub wrote into the region.

`err()` returns **`RX_ERR_MALFORMED_CACHE`** (`-4`) beside
`RX_ERR_OUT_OF_MEMORY`; AssemblyScript cannot throw, so check it after the loop.

### A scan that goes backwards

Within one scan the offset must never go backwards. The generated iterators only
move forward, so they never do; the rule matters to a caller driving the raw ABI,
on every set. A backwards offset is unsupported and may lose matches. Detection
is best effort, with no guarantee: the engine notices only once an overlapping
set's answer cache has engaged and a position falls below where it was built,
and then `err()` returns **`RX_ERR_OUT_OF_ORDER`** (`-6`) after the loop ends. Anywhere else it goes undetected.
