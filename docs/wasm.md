# WASM Interface and Memory Layout

## Generated WASM exports

Each regexp WASM module exports one or more functions depending on which `_func` fields were set in the config:

```wasm
;; Anchored match: returns end position [0, len] on match, or -1 on no match.
(func $match (param $ptr i32) (param $len i32) (result i32))

;; Non-anchored find: returns packed (start << 32 | end) on match, or -1 on no match.
;; $from is where the SEARCH starts; $ptr/$len always describe the WHOLE input,
;; so zero-width assertions at the search start see their real neighbouring
;; bytes. Positions in the result are absolute. from > len returns -1.
(func $find (param $ptr i32) (param $len i32) (param $from i32) (result i64))

;; Anchored groups: writes numGroups*2 i32 slots to out_ptr, returns end position or -1.
;; numGroups is the pattern's group count as written (MaxCap + 1): a group Go's
;; Simplify removes, such as `(b){0}`, can never take part and is written -1.
;; Slots layout: [start0, end0, start1, end1, ...]  (group 0 = full match)
(func $groups (param $ptr i32) (param $len i32) (param $out_ptr i32) (param $from i32) (result i32))

;; Named groups: same ABI and slot layout as $groups above.
;; The name→slot-index mapping is resolved in the generated host stub, not in WASM.
(func $named_groups (param $ptr i32) (param $len i32) (param $out_ptr i32) (param $from i32) (result i32))
```

### Negative return values

Every export signals failure with a negative value, and the values are disjoint so a host can tell "does not match" from "could not decide":

| value | name | meaning |
|---|---|---|
| `-1` | `NoMatch` | the input does not match — an ordinary, reliable answer |
| `-2` | `BTStackOverflow` | the search could not get the memory it needed — every stub reports it as its OUT OF MEMORY error; whether the input matches is **unknown** |

The same two values apply to the `i64` find exports, sign-extended (`i64.const -1` / `-2`). No legitimate packed `(start << 32 | end)` result can be confused with either, because `start` is a non-negative `i32` so bit 63 is always clear.

For the `_batch` exports, which return a match **count**, `-2` appears as a negative count; a successful call always returns a count ≥ 0. Returning the count collected so far would be a silent truncation the host could not distinguish from a completed scan.

`-2` originates only in Backtracking bodies (the DFA, Compiled DFA and TDFA engines have no such ceiling). A Backtracking capture body claims its frame stack when a call starts and grows it with the search, and any Backtracking call that outgrows its stack hands itself to a fallback body that sizes its memory from the input, so `-2` means linear memory could not grow far enough — WASM32's 4 GiB, the config's `max_memory` (declared as the memory's maximum), or a lower limit the host set — see [engines.md](engines.md) "Out of memory: the `-2` sentinel" for when it is reachable and how each generated stub surfaces it. The constants are defined once, in `internal/abi`, and shared by the compiler and the stub generators.

`$from` on the capture exports means what it means on `$find`: where the
SEARCH starts, with `$ptr`/`$len` still describing the whole input. Slot
positions come back absolute. For a pattern anchored at 0 the export answers
"no match" for any `$from != 0` — such a pattern has nothing to find later in
the input.

### The find-from channel

A module that exports any `find` also declares one **mutable `i32` global**,
index 0 within the module, holding the position an in-progress find should
start from. The exported `find` is a thin wrapper that sets it and calls the
two-argument body; the body's own signature is unchanged, which is why its
several hundred hardcoded local indices did not have to move.

The capture exports use the same channel: their wrapper sets it and the find
body inside the composed groups path reads it. An anchored capture body reads
nothing — it cannot match past 0, so its wrapper answers -1 instead of calling
it.

Hosts never touch this global — it is not exported, and `wasm-merge` renumbers
it (and every reference to it) when merging into a host that has globals of its
own. Several regexp modules merged into one host each keep their own.

### The Backtracking scratch base (standalone modules)

**Who needs this.** Only a host that loads a **standalone** module directly — a
wasmtime/wasmer program in Rust, Go or Python, or JavaScript that does not use
the generated stub — and only when the module contains a Backtracking program
(a pattern or set member compiled to Backtracking). The generated JS and TS
stubs already do everything below. Merged (embedded) modules and components do
not have the global and need nothing.

**Why it exists.** A standalone module has one memory, and the host has no
other way to pass data: it writes its input, and the buffers it reads answers
from, into the module's exported `memory`. A Backtracking call also works in
that same memory — every Backtracking search (`match_func`, `find_func`,
`groups_func` and a set's Backtracking members) keeps its frame stack there on
EVERY call, and any search that outgrows its stack continues in a fallback whose
memory is sized from the input (see [engines.md](engines.md) "Work budget and
the fallback body") — and it cannot tell which parts of it the host is using. The exported mutable `i32` global
**`regexped:scratch_base`** is how the host tells it: "everything from this
address up is free while a call runs".

**What a host does:**

1. **Find where free memory starts.** Right after instantiating, before the
   first call, the memory's size is the end of the module's own data. Everything
   from there up is the host's.
2. **Place your buffers there** (input, output, anything else you write), growing
   memory first if they do not fit. Addresses are offsets into the module's
   memory, 0 being its first byte.
3. **Set `regexped:scratch_base` to the first byte past your last buffer.** It is
   a variable inside the module, not a call argument: it keeps its value between
   calls, so setting it once is enough.
4. **Raise it if your buffers ever need more room** — a bigger input than before —
   before the next call. Do not write at or above it while a call runs.
5. **After every call, fetch the memory's data again** (a new slice in wasmtime,
   `memory.buffer` in JS): the call may have grown memory, which can move it.

The module then puts its working memory at that address and reuses the same
spot on every call, growing memory only when a larger input needs more than the
last one did.

**If you leave it at 0** (its initial value), answers stay correct, but every
call that needs this working memory takes new pages at the end of memory, and
WebAssembly memory never shrinks. Every Backtracking call needs it — `groups`,
`match`, `find` and a set's Backtracking members alike: each one takes at least
its frame stack's starting size, so such a host's memory grows on every call
until it reaches 4 GiB or `max_memory`. Measured with perftest's html-tags pattern
(a `groups_func` on Backtracking) looping over the tags of a 10 KB HTML page, one call per tag:

| documents processed | memory, global at 0 | memory, global set |
|---|---|---|
| 1 (457 calls) | 31 MB | 1.2 MB |
| 10 (4,570 calls) | 300 MB | 1.2 MB |
| 100 (45,700 calls) | 3.0 GB | 1.2 MB |

At 4 GB memory cannot grow any further, and from then on such calls answer
`-2` until the instance is recreated.

A module without a Backtracking program does not export the global; check for
the export and skip this when it is absent. The module never uses memory below
the end of its own tables, whatever the global says, and the name carries a
colon so that no configured export can collide with it. The generated JS and TS
stubs keep the global at the highest byte they have ever handed out.

**Growing memory detaches JavaScript views.** A module that grows memory inside
a call replaces the `ArrayBuffer` behind `memory.buffer`, and every typed array
over the old one reads as length 0 without throwing. A JS host must read
`memory.buffer` afresh after every call rather than keep a view across one; the
generated stubs do.

### The search block

**Who needs this.** Only a host that drives `find` or `groups` exports WITHOUT
a generated stub. Every generated stub (Rust, Go, C, AssemblyScript, JS, TS, and
the component resources) does everything below.

**Why it exists.** A *search* is what an iterator does: call `find` (or
`groups`) from an offset, advance past the match, call again, until the input
is exhausted. Each call is linear, but a pattern such as `a*b|a` over `aaaa…`
reads to the end of the input on every call before settling for the one-byte
match, so the search as a whole is quadratic — the same bytes are read again by
the next call. The module fixes that with **notes kept across the calls of one
search**: when a walk reads past its match without finding an accept, every
(state, position) it passed is recorded as "nothing matches from here", and a
later call that reaches a recorded point stops there. Each point is recorded
once and read once, so the search is linear.

Notes belong to one search, not to the module: two iterators alive over one
instance must not disturb each other. So they live in a **block** the host owns,
one per iterator, and the host tells the module which block the next call
belongs to.

Most searches never pay for notes. The module counts the bytes a search wastes
(read past its matches, plus the part of a failed read over 32 bytes that an
earlier failed read of the same search already covered — block field `far`) and
only when that passes `4 × progress + 64` does the search **arm**; the host then
gives it its notes. A pattern whose automaton cannot re-read bytes has no notes
at all, and unless it is Backtracking (below) its export ignores the block and a
stub hands nothing over for it.

A **Backtracking** export uses the same block for a different purpose. Its work
budget — the bound past which it hands a call to its memoised fallback body —
lasts the SEARCH rather than one call, so a search whose every call would burn
the budget burns it once. Once the budget runs out the search is **tripped**:
every later call goes straight to the fallback, and the host gives that body a
memo to keep for the rest of the search, so a (state, position) one call ruled
out stays ruled out in the next. A `groups` export keeps only the tripped flag.

**The block**: 128 bytes, 8-byte aligned, in the memory the input lives in (the
host's own memory in an embedded build, the module's exported `memory`
otherwise), zeroed when the search starts. Its layout is in `internal/abi`; the
host touches these fields:

| offset | field | host's part |
|---|---|---|
| 12 | `armed` (u32) | read after each call: non-zero means the search has armed |
| 28 | `notes_ptr` (u32) | write the address of the notes, once, after the search arms |
| 40 | `bt_state` (u32) | Backtracking only: read after each call; 2 means tripped |
| 44 | `notes_cap` (u32) | write the notes' size in bytes |
| 56 | `bt_memo_ptr` (u32) | Backtracking only: write the memo's address, once, after it trips |
| 72 | `bt_memo_cap` (u32) | write the memo's size in bytes |

**The notes**: `(len + 1) × notes_bytes` zeroed bytes, where `len` is the
input's length and `notes_bytes` is a per-export constant (usually 1; the
generators get it from `compile.SearchSizes`). The module checks `notes_cap`
before it uses them and treats a short region as no notes, so a wrong constant
costs speed, never memory safety. They live until the search ends.

**The Backtracking memo**: `(len + 1) × bt_memo_bytes` zeroed bytes, where
`bt_memo_bytes` is ⌈instructions / 8⌉ of the pattern's program (the generators
get it from `compile.SearchSizes` too). It is checked against `bt_memo_cap` the
same way; a call it does not cover uses a memo of its own. An EMBEDDED build
carries a second copy of the fallback body that reads its memo from the host's
memory, and a call whose block names a memo runs that copy — so a merged build
keeps the memo across a search exactly as a standalone one does, and
`compile.SearchSizes` reports `bt_memo_bytes` for both.

**Handing the block over**, before EVERY call of a `find`, `groups` or batch
export whose pattern uses a block — it keeps notes, or a Backtracking work
budget — through the export `regexped:search`:

- standalone module: a mutable `i32` **global**; write the block's address;
- embedded module (merged): a **function** `(blk i32) → ()`; call it;
- component: not exported — the `find` and `groups` resources do it themselves.

The value is read by the call that follows. A module in which no export uses
a block has no `regexped:search`. `0` means "no block", and what the call does
then depends on the output kind:

- **standalone module**: the module uses a **default state** of its own — a
  block, and the notes, memo and (for a set) answer cache it needs — in memory
  it grows itself, and puts the global back to 0 after the call. The state
  carries over to the next call only when that call CONTINUES the previous one:
  the same text (address and length) and, for a pattern's export, a `from`
  inside the previous answer's window (`[start, end + 1]` for `find` and
  `groups`, the next position for a batch call); for a set, the same gate array
  and a `from` (or batch cursor) that has advanced. Anything else starts a new
  drive. So a raw caller that drives an export the way a stub does — the same
  text, `from` moving forward — is linear without handing anything over. One
  default serves one drive at a time: two drives interleaved over one instance
  keep resetting each other (correct, but each call starts fresh), and a caller
  that rewrites its text in place and resumes inside the window reads the old
  text's state. **A set's new drive over the same buffer** must therefore not
  look like a continuation: zeroing the gate array is not enough here, since
  the module does not see it. Start the new drive at an offset no greater than
  the previous drive's last `from` (0 always works), or use a different gate
  array or text address, or hand your own state over as the stubs do —
  otherwise every answer of the new drive can come from the old text. Regions are grown on first use and reused, grown again to at
  least twice the size only when a drive needs more, so an instance holds at
  most about twice its largest drive's state. A caller that hands its own state
  over pays ~1-9 fuel per call for the check;
- **embedded module** (merged): no default. The call runs exactly as it would
  without this mechanism — correct, and quadratic on the inputs above. A merged
  host that drives the raw exports must hand blocks over itself;
- **component**: not applicable — the resources keep their own state.

[complexity.md](complexity.md) lists every mechanism of this kind, what each
costs, and what is still not linear.

**What a host does:**

1. When a search starts, zero a 128-byte block for it.
2. Before each call of that search, hand the block over (and for a raw export
   that uses no block, hand over 0 or nothing). A Backtracking export with no
   notes still reads it: without one its work budget lasts one call, and a
   search whose every call exhausts it is quadratic.
3. After a call that returned a match, if `armed` is set and `notes_ptr` is 0,
   allocate the notes, zeroed, and write `notes_ptr` and `notes_cap`. Likewise,
   for a Backtracking export, if `bt_state` is 2 and `bt_memo_ptr` is 0, allocate
   the memo and write `bt_memo_ptr` and `bt_memo_cap`. A search that cannot get
   the memory has an UNKNOWN answer: the generated stubs report it the way they
   report `-2`.
4. When the search ends, free the notes and the memo.

**A block belongs to one text.** Reusing a block for a DIFFERENT text is the
caller's mistake: notes and a Backtracking memo describe the text they were
written for. The module detects a changed `ptr`, `len` or resume position on an
armed search and starts over, and a changed `ptr` or `len` on a call that uses
the memo, whose marks it then clears for the new text. But a new text written at
the same address, of the same length (and, for notes, resumed at exactly the old
resume point) would read stale notes or memo marks and can report wrong matches.
Starting every search with a fresh (zeroed) block makes this impossible; a block
reused on the SAME text at a later position is fine.

**Embedded mode** (produced when `output` is set in config, for use with `regexped merge`): the regexp WASM **imports** the host's `"main"` memory as `memory[0]` (used for reading input) and declares its own memory for DFA tables. After `wasm-merge`, the host retains `memory[0]` and the regexp module's own memory becomes `memory[1]` (or higher). The multi-memory layout is established at compile time, not by wasm-merge.

**Standalone mode** (produced when `output` is absent, for JS/TS/browser direct load): the regexp WASM declares and exports its own single memory as `"memory"` (`memory[0]`). No import.

For standalone use (JS/TS/browser), the compiled WASM is used directly with no merging. Memory index 0 is exported as `"memory"` so the JS host can read input/output.

---

## Streams

> **STABILITY: the raw ABI may change without notice.** Everything in this
> document below the generated stubs — export signatures, descriptors, state
> blocks, sentinels — is regexped's internal ABI. A caller may use it, but
> nothing guarantees it will not break in a following version: the generated
> stubs and the Component Model interface are the stable APIs.

A [streaming](streaming.md) entry exports, per streamable export `<f>`, a set of
STREAM functions instead of the whole-input one. Every call takes `a`, the
address of the stream's STATE BLOCK, which the CALLER holds — in memory 0 in
every build (the host's in an embedded one). The module stores positions and
offsets in it, never an address, so the block may move between calls; and the
module allocates nothing for a stream. Its address is not checked: a block
handed over must be the one `open` initialised. Sizes come from the compile
(`compile.StreamSize`, which the stub generators read): the state block, the
answer area, a find stream's smallest input buffer and its notes buffer.

**One-shot** — `match_func`, and a set's `scan_any`, `scan_all`, `match_any`,
`match_all` — scans each chunk where it is:

| Export | Signature | |
|---|---|---|
| `<f>_open` | `(a, a_size) -> i32` | 0, or −8 for a block smaller than the module needs |
| `<f>_push` | `(a, ptr, len, out) -> i64` | scans `len` bytes at `ptr` in place; HIGH 32 bits the status — 0, −1 COMPLETE (not an error), < 0 an error — LOW 32 bits the answers written to `out` |
| `<f>_finish` | `(a, out) -> i64` | the same i64: the answers that needed the end |
| `<f>_rebase` | `(a, y) -> i32` | `match_func` only: the next byte pushed is position y |

`out` holds one answer: the input's end (u32), an id, or for `scan_all` /
`match_all` the ids newly found in the `_all` form (a bitmask up to 64 ids,
else a bitmap of `ID_SPACE` bits), cleared by every call that writes it.

**Find** — `find_func`, `groups_func`, a set's `find` — reads an input buffer I the CALLER
owns, and tells the module what it did to it:

| Export | Signature | |
|---|---|---|
| `<f>_open` | `(a, a_size) -> i32` | 0, or −8 |
| `<f>_discardable` | `(a) -> i32` | the bytes at I's start the module does not need any more |
| `<f>_push` | `(a, dropped, written) -> i32` | the caller dropped `dropped` bytes from I's start (moving the rest to the front) and appended `written`; 0, −1 COMPLETE, or an error |
| `<f>_next` | `(a, i, n, n_size, out, cap) -> i32` | reads I at `i`: n ≥ 1 results written to `out` (8 bytes each, start and end; 12 for a set, id first; for `groups_func` 8 per group, group 0 first, each u32 start then end, `0xFFFFFFFF` for both of a group that took no part), 0 NEED INPUT with the keep count (u32) in `out`, `0x40000000` DONE, `0x40000001` WANT NOTES with the size wanted (u32) in `out`, < 0 an error |
| `<f>_finish` | `(a) -> i32` | the end of the input |
| `<f>_rebase` | `(a, y) -> i32` | the next byte pushed is position y |

The caller's push is four steps: ask `_discardable`; when the chunk does not
fit at I's end, drop those bytes and move the rest to the front; grow I when it
still does not fit, up to the stream's limit; copy, then call `_push`. On WANT
NOTES it allocates (or grows, keeping the old records at their offsets) a notes
buffer N of the size asked, any contents — the module clears what it uses — and
calls `_next` again with it; N is never freed while the stream lives. Errors:
−12 stream finished, −13 below floor, −14 position overflow, −15
input-buffer cap (fatal), −16 rebase not now, −17 attempt too old (fatal),
−18 pending-starts cap (fatal; an overlapping set's `find` only, whose notes
hold its pending match starts, 16 bytes each);
out of memory is mostly the caller's, when it cannot grow I or N; `_next` itself
answers −2 only where the find or the groups of a match run Backtracking and it
cannot have its working memory (fatal). A `groups_func` stream's positions stop at
2³² − 2, one below the other streams', so that `0xFFFFFFFF` is never a
position: the position-overflow error comes first, from the push that would
pass it and from `_rebase(a, 0xFFFFFFFF)`. `internal/streamstub` is the harnesses'
copy of exactly what a stub does.

## Component Model exports

Everything above describes `wasm_format: module`, and is unchanged by the
component work — a module build is byte-for-byte what it always was.

Under `wasm_format: component` the compiler emits that same core module and
**appends** the canonical-ABI machinery. No pattern function is reordered or
interleaved; a component with an iterating export also IMPORTS one canon builtin
per resource, which shifts every defined function index by the same amount (see
below):

| Export | Signature | Role |
|---|---|---|
| `cabi_realloc` | `(i32, i32, i32, i32) → i32` | `(old_ptr, old_size, align, new_size)`; segregated free lists by power-of-two size class, growing memory when a class is empty and no space is left, and trapping if growth fails or the alignment exceeds 8. A block freed at the heap top goes back to the top, not to its list |
| `cabi_post_<canonical>` | `(i32) → ()` | post-return; returns every block THIS call allocated to its class's free list. One shared function, exported under one name per adapter that returns a result area — a set's constructor and destructor have none |
| `…/matcher#<kebab>` | `(ptr, len) → retptr` | `match_func` only: the end position, -1 or -2 lifted to `result<option<u32>, error-code>` |
| `…/matcher#[constructor]` / `[method]….next` / `[dtor]` | see below | the resource trio for each `find_func` and `groups_func` |
| the raw exports | unchanged | kept alongside, so `wasm-tools component unbundle` yields a core module the module-format tooling can drive |

A canonical export name is `regexped:<wit_package>[@<wit_version>]/matcher#<name>`,
where `<name>` is the kebab func name for `match` and one of the three resource
forms below for `find` and `groups`.

**`find_func` and `groups_func` are resources.** An iterating function would be
handed the input on every step, and the canonical ABI copies it each time — a
scan reporting m matches would copy the input m+1 times. A resource takes it once:

| Export | Role |
|---|---|
| `…/matcher#[constructor]<res>` | `(ptr, len, start) → handle`: allocates `{input, len, pos, done}` — plus the capture slots for groups — TAKES OVER the lowered input block (copying only when that block is not the newest on the per-call chain), and returns a handle from the imported `[resource-new]` builtin. No post-return |
| `…/matcher#[method]<res>.next` | `(rep) → retptr`: calls the raw `(ptr, len, from)` wrapper at the stored position and advances by the stub rule — past the end of a non-empty match, one past the start of an empty one. find lifts to `result<option<tuple<u32,u32>>, error-code>`; groups to `result<list<option<tuple<u32,u32>>>, error-code>`, where an EMPTY list means finished. An error is re-reported on every later call rather than turning into "finished" |
| `…/matcher#[dtor]<res>` | frees the input block and the state. Bound by name; not in the WIT |

Go's adjacent-empty suppression is NOT applied inside `next`: it decides what a
caller reports rather than where the scan goes, so the resource answers exactly
the matches the raw export does and each stub filters.

Each `[resource-new]<res>` is imported from `[export]regexped:<pkg>/matcher[@<ver>]`.
In a config that also has sets, the pattern resources' imports come first, so
their indices are `0..n-1` and only the set imports shift.

**Sets add a second interface**, `sets`, and its own adapters:

| Export | Role |
|---|---|
| `…/sets#<kebab>` | `match_any` / `scan_any`: the raw id or -1 becomes `option<u32>` |
| `…/sets#<kebab>` | `match_all` / `scan_all`: the i64 bitmask, or the count plus a bitmap the adapter allocates AND ZEROES, becomes `list<u32>` of ids. The scan uses `i64.ctz` + `v &= v-1`, so it runs once per HIT — a bit-by-bit scan measured up to 11x the whole call at 4096 patterns |
| `…/sets#[constructor]<res>` | the `find` resource: allocates the scanner state, TAKES OVER the block the input was lowered into (copying it only when that block is not the newest on the per-call chain), zeroes the gate array, hands over the answer cache's 48-byte header when the set has a cache — lazily, the region's size kept beside it — and returns a handle from the imported `[resource-new]` builtin |
| `…/sets#[method]<res>.next` | one position per call, into a `PATTERN_COUNT`-tuple buffer — the exact worst case for one start, so the raw ABI's transactional overflow cannot fire. When the module asks for the answer cache's region (`-7`) it reserves it — where the allocator can serve it, else declines — and calls again |
| `…/sets#[dtor]<res>` | frees the input block, the gate array, the answer cache and the state. Not in the WIT: `component new` binds it by name, and a component without it TRAPS when a handle is dropped |

A set-bearing component therefore has a function IMPORT — `[resource-new]<res>`
from the synthetic module `[export]regexped:<pkg>/sets` — which shifts every
defined function index past it. The raw find tuple layout `{id, start, end}` IS
the canonical layout of `record set-match`, so `next` hands the buffer over
without converting anything.

**Streaming exports are resources too**, one per streaming export, over the
same core stream exports a module build has ([Streams](#streams)). The
component holds the stream's memory: its adapters do what a stub does in a
module build.

| Export | Signature | Role |
|---|---|---|
| `…#[constructor]<res>` | `() → handle` | allocates the representation, the state block A and the answer area B, then calls the core `_open` |
| `…#[method]<res>.push` | `(rep, ptr, len) → retptr` | a `find` stream: makes room in its input buffer I and copies the chunk in, then the core `_push`; a one-shot stream: the core `_push` over the lowered chunk, in place |
| `…#[method]<res>.next` | `(rep) → retptr` | `find` streams only: the core `_next`, a notes request answered inside |
| `…#[method]<res>.finish` | `(rep) → retptr` | the core `_finish` |
| `…#[method]<res>.rebase` | `(rep, origin) → retptr` | `find` streams and `match_func` |
| `…#[dtor]<res>` | `(rep) → ()` | frees the notes N, I and the representation |

The representation: `@0` I's address, `@4` I's capacity, `@8` the bytes I
holds, `@12` N's address, `@16` N's capacity, `@20` dead (the error code + 1, 0
while alive), `@24` A, then B 8-aligned after it, then a `find` stream's
16-byte `next` result area and a `groups` stream's lowered results.

**Under `wasi: 0.3.0`** the input is a `stream<u8>`:

- The constructor is `(i32 stream) → handle`: it takes the stream's reading
  end and keeps it in the representation after its last 0.2 field (`inOff`:
  the representation's size rounded up to 4), followed by a closed flag.
- `push` is `(rep, len) → retptr`. The caller has started a write of `len`
  bytes to the stream; `push` reads what it takes straight into I's free tail
  (a `find` stream, at most 64 MiB) or into a block of `len` bytes on the
  per-call chain (a one-shot stream). Every refusal is tested before the read,
  so a refused push reads nothing. A read that answers DROPPED sets the closed
  flag: the end is never read again, and a later push with bytes to read
  answers `input-closed`. `push` is a plain `func`: it reads what is already
  written and never waits, so the stream must be one the caller writes, not
  the host (see [component.md](component.md#wasi-030-the-input-through-a-streamu8)).
- Each such resource imports three built-ins from
  `[export]regexped:<pkg>/<interface>[@<ver>]`, AFTER every `[resource-new]`,
  so a 0.2 component's indices do not move:

  | Import | Signature |
  |---|---|
  | `[async-lower][stream-read-0][constructor]<res>` | `(i32 handle, i32 ptr, i32 n) → i32` |
  | `[stream-cancel-read-0][constructor]<res>` | `(i32 handle) → i32` |
  | `[stream-drop-readable-0][constructor]<res>` | `(i32 handle) → ()` |

  A read answers BLOCKED (−1) or `count << 4 | status`; status 1 is DROPPED.
  A BLOCKED read is cancelled before `push` returns. The dtor drops the
  reading end.

Adapters are retptr-shaped: every return type has more than one flat value, so
the adapter allocates a result area through `cabi_realloc`, calls the existing
body, and answers the area's address.

| WIT function | adapter signature | inner function it calls |
|---|---|---|
| `match` | `(ptr, len) → i32` | the match body, `(ptr, len) → i32` |
| `find` | `(ptr, len, start) → i32` | the exported `(ptr, len, from) → i64` wrapper |
| `groups` | `(ptr, len, start) → i32` | the exported `(ptr, len, out_ptr, from) → i32` wrapper |

### Result-area layouts

Byte offsets; discriminants are `u8`; areas are 4-aligned.

```
result<option<u32>, error-code>                          size 12
  @0   u8   result disc   0 = ok, 1 = err
  @4   u8   option disc   0 = none, 1 = some   (err case: @4 = enum index 0)
  @8   u32  end

result<option<tuple<u32,u32>>, error-code>               size 16
  @0   u8   result disc
  @4   u8   option disc
  @8   u32  start
  @12  u32  end

result<option<list<option<tuple<u32,u32>>>>, error-code> size 16
  @0   u8   result disc
  @4   u8   option disc
  @8   i32  list ptr      (a separately allocated element buffer)
  @12  i32  list len      (= numGroups, group 0 included)

element option<tuple<u32,u32>>                           size 12, align 4
  @0   u8   option disc   0 when the group did not participate
  @4   u32  start
  @8   u32  end
```

The `-1`, `-2`, `-4` and `-6` sentinels are translated here: `-1` becomes
`ok(none)`, `-2` becomes `err(out-of-memory)`, and `-4` and `-6` — which
only a set `find` returns — become `err(malformed-cache)` and `err(out-of-order)`; `-7`, the set `find` asking
for its answer cache's region, never reaches the consumer: `next` answers it and calls again. A group is unset iff its
START slot is negative, which is the same test the generated stubs apply, so all
six languages and the component agree on which groups participated.

### Call sequence, and where the allocator resets

The host lowers the input list through `cabi_realloc` and copies it in, calls the
adapter, reads the result area, then calls the post-return. Freeing therefore
belongs in the post-return and **nowhere else**: freeing at adapter entry would
release the input the host had just lowered.

That ordering is also why the allocator tracks a per-call CHAIN rather than a
saved mark. The lowering happens before the exported function runs, so a mark
taken at entry could never cover the input; an allocation instead joins the
chain wherever it is made, and the post-return walks it.

Block layout, two header words below the payload:

```
[ptr-8] size class   [ptr-4] call-chain next, or free-list next once freed   [ptr] payload…
```

The word at `ptr-4` is reused for both links because a block is never live and
free at once. Payloads are 8-aligned, wider than anything these interfaces
allocate (lists of `u8` and `u32`, and 4-aligned records such as `set-match`); a
wider request traps rather than returning a pointer the host would read through
misaligned.

Memory grows to fit a large input and is never returned to the OS —
`memory.grow` is one-way — but it IS reused: a repeated identical call is flat,
because its blocks come back from the free lists.

See [component.md](component.md) for the user-facing contract.

## Memory layout

[memory.md](memory.md) compares the three output kinds — what each holds,
allocates and copies — for the whole-input API and for streams.

### Embedded (Rust/Go via wasm-merge)

```
Regexp module's own memory (index 1 after merge):
┌─────────────────┬─────────────────┬─────┐
│  DFA Table 1    │  DFA Table 2    │ ... │
└─────────────────┴─────────────────┴─────┘
0              tableEnd1         tableEnd2

Host module's memory (index 0):
┌─────────────────┬─────────────────┐
│   Stack         │   Heap          │
│   & Globals     │                 │
└─────────────────┴─────────────────┘
0               memTop
```

Tables start at address 0 of the regexp module's own memory. Each subsequent table starts at `PageAlign(prevTableEnd)`. The host memory is completely separate — no coordination needed.

### Standalone (JS/TS/browser)

```
Single memory (index 0, exported as "memory"):
┌──────────────────┬─────────────────┬─────┐
│  (caller input)  │  DFA Table 1    │ ... │
└──────────────────┴─────────────────┴─────┘
0              tableBase         tableEnd
```

The caller writes input into low pages and passes the pointer. Tables start at `tableBase` (caller-chosen, e.g. page 1 for re2test). Every table must lie below 2 GiB: a negative base, a base past 2 GiB, or tables that reach past it make `Compile` return `ErrTablesOutOfRange` rather than a module whose tables are not where its code reads them. A module with a Backtracking program may also use memory above the host's data as run-time scratch — see "The Backtracking scratch base" above.

---

## DFA table formats

State IDs are partitioned by `reorderAcceptFirst`: WASM states `1..acceptLimit` are
accepting and `(acceptLimit+1)..n` are not. The EOF accept check is
`(state-1) u< acceptLimit` — no separate accept array is emitted for DFA paths.
TDFA paths (`useAcceptSideTable=true`) cannot use this partition and instead emit a
per-state `acceptBytes` side table at `acceptOff`.

### u8, no compression (≤ 256 states, table ≤ 32 KB)

```
[transitions: u8[numStates * 256]]   // state × byte → next_state  (0 = dead)
```

### u8, byte-class compressed (≤ 256 states, table > 32 KB)

Many bytes share identical transition rows. Byte-class compression maps 256 byte values to a smaller set of equivalence classes, shrinking the table:

```
[class_map:   u8[256]]                       // byte → equivalence class index
[transitions: u8[numStates * numClasses]]
```

### u16 (> 256 states)

```
[transitions: u16[numStates * 256]]
```

### u16 with row deduplication

When a u16 DFA has ≤ 255 unique transition rows, a u8 rowMap is prepended. The
table stores only the unique rows, reducing size from `numStates × 512` bytes to
`numStates + numUniqueRows × 512` bytes (e.g. 512 KB → 52 KB for 1000 states /
100 unique rows).

```
[rowMap:      u8[numStates]]                 // state → row index (0-254)
[transitions: u16[numUniqueRows * 256]]
```

Runtime lookup: `row = rowMap[state]; state = transitions[row * 256 + byte]`.

### Find-mode extras

Find mode appends additional arrays after the base table:

| Array | Size | Purpose |
|---|---|---|
| `midAccept` | `u8[numStates]` | 1 if state is accepting mid-scan |
| `firstByteFlags` or Teddy/Shufti tables | varies | fast prefix skip (see below) |
| `wordCharTable` | `u8[256]` | `\w` lookup (word-boundary patterns only) |
| `midAcceptNW`, `midAcceptW` | `u8[numStates]` each | word-boundary variants of midAccept |
| `midAcceptNL` | `u8[numStates]` | 1 if state accepts immediately before a `\n` byte — multiline `(?m:$)` patterns only |

A module carries `firstByteFlags` and `wordCharTable` only where its code
reads them: the space stays reserved, but a table no body addresses — the
first-byte flags of a find another body serves (a literal-anchored find, one
that tries position 0 only), a lenient alternation's match-mode word table —
gets no data segment, the one place every module's code and data meet
deciding it. A pattern's layouts share ONE word table, placed below them all.

For TDFA paths (`useAcceptSideTable=true`) only:

| Array | Size | Purpose |
|---|---|---|
| `acceptBytes` | `u8[numStates]` | 1 if state is EOF-accepting |
| `immediateAccept` | `u8[numStates]` | 1 if state is an immediate (leftmost-first) accept — the engine must stop here rather than continue scanning, whether from a non-greedy quantifier or a higher-priority alternation branch completing before a lower-priority one consumes a byte |

DFA paths use `immAcceptLimit` (state-ID partition, `state u<= immAcceptLimit`) instead of a separate `immediateAccept` array.

### Set bucket accept: bitmask, and the sparse form above 32 patterns

A set's merged suffix DFA answers "which patterns accept in this state", so its
accept arrays are wider than a single pattern's flags. Two encodings exist.

**Bitmask** — the default. Three tables of 8 bytes per state, one bit per
pattern within the bucket:

```
[midBitmask: u64[numStates]]   // accepts at any position
[eofBitmask: u64[numStates]]   // accepts at end of input
[immBitmask: u64[numStates]]   // leftmost-first immediate accept
```

Cheap, but it caps a bucket at 32 patterns in practice — not 64. Every mask on
the per-candidate path (`validMask`, the gate pre-mask, the first-byte
eligibility mask) is an **i32**, so the bucket width follows the narrower of the
two.

**Sparse set** — emitted when a bucket holds more patterns than that. All three
packers can produce one: patterns sharing a mandatory literal, literal-less
patterns in a fallback bucket, and the anchored automata behind `match_any` /
`match_all`. Instead of a bitmask per state, each state names a *list* of
bucket-local pattern indices:

```
[midOff:  {u32 offset, u32 count}[numStates]]   // into midList
[midList: u16[]]                                // pattern indices, sorted
[eofOff:  {u32 offset, u32 count}[numStates]]
[eofList: u16[]]
[immOff:  {u32 offset, u32 count}[numStates]]
[immList: u16[]]
[idMap:   u32[numPatterns]]                     // bucket-local index → global pattern id
[scratch: u32[numPatterns] endPos, u8[numPatterns] seen, u16[numPatterns] fired]
```

Offset-plus-count rather than a list inline after each transition row, because
the row stride has to stay constant for the transition arithmetic; a variable
tail would cost a multiply per input byte to save one load here.

The scratch is working memory, not a table: `endPos` records where each pattern
last accepted, `seen`/`fired` make the per-position pattern set a list rather
than a scan over all patterns. It is never cleared wholesale — the body clears
exactly the entries it set, walking `fired`, so the cost is proportional to
matches rather than to bucket size. Untouched WASM memory starts zeroed, so the
first call sees a clean slate.

Why it matters: a group otherwise splits into `ceil(N/32)` buckets, each costing
its own DFA walk. What that walk costs depends on the packer:

| Packer | A split costs one extra walk... | Measured at 128 patterns |
|---|---|---|
| shared literal | at every position the literal hits | 7.3x `find`, −59% module |
| fallback (no literal) | at **every input position** | 25.3x `find`, 6.3x `scan_all` |
| anchored | per `match_any` / `match_all` call, over the whole input | 6.0x |

The fallback figure is the largest because nothing gates those buckets: with no
literal to skip to, every one of the `ceil(N/32)` walks runs at every position.

A sparse bucket's probe returns a **count**, with the matching global ids left in
`endPos`, rather than the bitmask a normal probe returns — a bitmask would
reimpose the same 32-pattern ceiling on the scan capabilities.

The same ceiling is why nothing on the candidate path may read a mask as
authoritative for a sparse bucket. `validMask` is ignored by the sparse bodies,
which apply the per-pattern gate rule themselves; the gate pre-mask and the
empty-mask group skip are not emitted for such a bucket at all, because an
"empty" i32 mask means only that its first 32 patterns are spent.

Promotion is refused when the merged DFA misses the state or byte budget, in
which case the packer would have split it again anyway. In practice the byte
budget binds first: past 256 states a table switches to u16 cells, 512 bytes a
state before byte-class compression, so at the default budget —
`max_set_bucket_size`, 128 bytes per `max_dfa_states` state: 128 KB in byte
mode, 2 MB in Unicode mode — a merge past about 256 states (byte mode) or
4,096 (Unicode mode) is declined and the group keeps its split packing.

Three further refusals are about what a sparse body CANNOT see, and each exists
because ignoring it produced wrong answers rather than slow ones:

- any pattern with a **non-trivial prefix** — the body carries one prefix length
  for the whole bucket and subtracts it from every tuple's start, so a bucket
  holding several lengths reports most of its matches at the wrong start
  (negative, near position 0); and the prefix DFAs that confirm such a prefix
  are driven by a 32-bit mask, so patterns past the 32nd would never be checked;
- any pattern anchored with **`\A` or `(?m:^)`** — that eligibility is enforced
  by OR-ing the pattern's bit into `validMask` only where the position allows,
  so the rule lives in the mask rather than the DFA and the body cannot see it;
- any pattern already in a **Backtracking bucket**, which has no table to merge.

The general rule behind all three: for a sparse bucket, any constraint carried
by the driver's i32 mask is invisible to the body. Either refuse the bucket or
move the constraint into the body — never assume the mask still speaks for it.

---

## Find-mode fast-skip

Two compile-time mechanisms skip over input positions that cannot start a match.

### Prefix / Teddy scan

Applied when the match starts at the scanned position:

| Strategy | Condition | Description |
|---|---|---|
| **Hybrid prefix** | literal prefix ≥ 1 byte | SIMD check for full prefix within a 16-byte window |
| **4-byte Teddy** | ≤ 8 first bytes, selective 3rd and 4th bytes | nibble tables check bytes 0–3 simultaneously |
| **3-byte Teddy** | ≤ 8 first bytes, selective 3rd byte | nibble tables check bytes 0, 1, 2 simultaneously |
| **2-byte Teddy** | ≤ 8 first bytes | nibble tables check bytes 0 and 1 simultaneously |
| **1-byte Teddy** | 1-byte prefix, multiple candidates | T_lo/T_hi nibble tables |
| **Shufti** | 9–16 first bytes (unconditional), or 17–64 (rarity heuristic predicts a win, or `hints: [prefer-no-match]` forces it) | nibble-table SIMD set-membership test over the whole candidate set (supersedes an older per-candidate `i8x16.eq`+bitmask emission); a set of one or two contiguous byte ranges takes `i8x16.sub` + an unsigned compare per range instead — same answer, half the instructions |
| **Scalar** | 0 first bytes, > 64, or a 17–64 set the rarity heuristic predicts scalar wins for | byte-by-byte scan; the 17–64 Shufti path also self-disables back to scalar at runtime if the heuristic guessed wrong and match data turns out denser than expected |

Each Teddy tier promotion (1-byte → 2-byte → 3-byte → 4-byte) additionally
requires every first-byte candidate's next byte to lead to a state with at
least one live transition — a candidate that dead-ends right after its
first byte disqualifies the whole tier (fixed 2026-07-26).

### Mandatory literal extraction

Applied when the prefix is low-entropy but a selective fixed byte sequence (mandatory literal) exists deeper in the pattern. `FindMandatoryLit` extracts the literal and its min/max offset from match start at compile time. The WASM find function scans for the literal using the same SIMD strategies above, then derives candidate start positions from each hit. This is implemented as a two-level outer loop (`$lit_outer` / `$outer`) in the find function body.

Example: `[a-zA-Z]{2,8}://[^\s]+` — prefix `[a-zA-Z]` matches 52/256 bytes, but `://` is rare; scanning for `://` skips far more of the input.

Uses WASM SIMD (simd128): `v128.load`, `i8x16.splat`, `i8x16.swizzle`, `i8x16.eq`, `i8x16.bitmask`, `v128.and`.

---

## TDFA table format

TDFA uses the same DFA table format described above (u8 or u16 state IDs,
with optional byte-class compression). Capture register operations are emitted
as inline WASM locals and `br_table` dispatch in the function body — they are
not stored in the table.

---

## Set composition exports

When the config contains a `sets:` block, `regexped compile` emits additional
WASM functions for multi-pattern matching.

### The capability exports

```wasm
;; Anchored — the match must span the WHOLE input (0..len).
(func $match_any (param $in_ptr i32) (param $in_len i32) (result i32))            ;; id, or -1
(func $match_all (param $in_ptr i32) (param $in_len i32) (result i64))            ;; bitmask  (<= 64 patterns)
(func $match_all (param $in_ptr i32) (param $in_len i32) (param $out_ptr i32) (result i32))  ;; count + bitmap (> 64)

;; Non-anchored — all take a `from` position bounding the search.
(func $scan_any (param $in_ptr i32) (param $in_len i32) (param $from i32) (result i32))  ;; id, or -1
(func $scan_all (param $in_ptr i32) (param $in_len i32) (param $from i32) (result i64))  ;; bitmask (<= 64)
(func $scan_all (param $in_ptr i32) (param $in_len i32) (param $from i32) (param $out_ptr i32) (result i32))

;; find — ONE signature for both overlap policies. The default body records
;; per-pattern non-overlapping gates in the descriptor's gate array; the overlapping body
;; records none and uses the array to carry its once-per-drive "matches
;; nowhere" verdict instead. See "The gate array" below.
;;
;; An overlapping `find` also reads the descriptor's answer cache, on the same
;; adaptive rule the batch entry uses. See "The overlapping answer cache" below.
(func $find
    (param $in_ptr i32) (param $in_len i32) (param $from i32)
    (param $scratch_ptr i32) (param $out_ptr i32) (param $out_cap i32)
    (result i32))   ;; TOTAL matches at the reported position

;; <find>_batch — emitted ONLY under `hints: [batch-find]` on the set, alongside
;; $find rather than instead of it. The same matches, several consecutive
;; positions per call. The cursor is an i64 in and an i64 out: pass the previous
;; return value back unchanged. A first call passes `from << 32`.
;;
;; Both entries are driven by ONE shared per-position worker, so a batching set
;; carries one set of bucket code rather than two.
;;
;; The answer cache travels in $scratch_ptr, as it does for $find. See "The
;; overlapping answer cache" below.
(func $<find>_batch                                  ;; both overlap policies
    (param $in_ptr i32) (param $in_len i32) (param $cursor i64)
    (param $scratch_ptr i32) (param $out_ptr i32) (param $out_cap i32)
    (result i64))
```

### The scratch descriptor

`scratch_ptr` points at four u32s in CALLER-owned memory. It replaced a bare
gate-array pointer in the same position, and both find entries take it:

| Offset | Field | Notes |
|---|---|---|
| +0 | `magic` | `0x52584653` ("RXFS"). The module compares it and executes `unreachable` otherwise |
| +4 | `gate_ptr` | the gate array, `ID_SPACE` u32s, zeroed to start a drive — exactly as before |
| +8 | `cache_ptr` | the overlapping answer cache, or 0 to decline |
| +12 | `cache_len` | its length in bytes: 0 with no cache, otherwise at least 48 (the header); a non-zero `cache_ptr` with less returns −4 |

**Why a descriptor.** The answer cache is what makes an overlapping drive linear
instead of quadratic, and it has to live in caller-owned memory for the same
reason the gate array does — a region held inside the module would carry one
scan's answers into the next. A descriptor gives it somewhere to travel that the
next piece of scratch can reuse without changing a signature again, and it
collapsed `find_batch` from eight parameters to six: the cache is described in
one place rather than two.

**Why the magic word.** The parameter has the same type it had before, so a
caller still passing a bare gate array would have `gate[0]` — zero on a clean
scan — read as a pointer, and corrupt memory quietly. The compare turns that into
a trap on the first call. One compare per call buys a loud failure instead of a
silent one.

The generated stubs build and pass the descriptor for you; it never appears in
their public surface. Only a direct WASM caller sees it.

**The magic guards one direction, not both.** A stale CALLER against a current
module traps, which is the case it was added for. A current caller against a
stale MODULE does not — the old module has no magic to compare, reads the
descriptor's first word as a gate, and answers wrongly rather than failing.
Rebuild the module from the same tree as the caller; `regexped` is a prerequisite
of every example's compile rule for exactly this reason.

**The descriptor's second form: search blocks.** A set member the compiler
cannot prove linear inside the set's buckets is searched on its own (see
[sets.md](sets.md)), and that search spans the set's calls exactly as a single
pattern's spans its iterator's — so it needs a search block of its own (see
"The search block" above: same size, layout and host protocol, one per member).
So does a member on a Backtracking bucket, whose work budget lasts the drive,
and the drive state of a shared-literal bucket's work counter. A set that takes
blocks accepts two more fields, named by a second magic word (24 bytes in all):

| Offset | Field | Notes |
|---|---|---|
| +0 | `magic` | `0x52584642` ("RXFB") |
| +4 … +15 | as above | |
| +16 | `blocks_ptr` | `n` blocks of 128 bytes, 8-byte aligned, zeroed when the scan starts |
| +20 | `blocks_n` | `n` |

`n`, and each block's notes size and Backtracking memo size, come from the set's
generated block list (`compile.SearchSizes`, field `Blocks`); after each call a
block that armed gets its notes and one that tripped its memo, exactly as a
pattern's block does. A block that keeps neither must still be there. The same
descriptor goes to `find` and to its batch entry. The module uses the blocks
only when `blocks_n` is the count its set expects; otherwise — and with the
first magic — it runs every such search with no block: correct, and quadratic
on the inputs that make a member re-read, but never an access past the
caller's array. A set that takes no blocks traps on the second magic, as on
any wrong word: a caller that writes four fields leaves whatever follows them
to be read as a pointer, so the extra fields are opt-in rather than always
there.

`in_ptr`/`in_len` always describe the **entire** input; `from` bounds only the
search. Zero-width assertions (`\b`, `\B`, `(?m:^)`, `(?m:$)`) therefore see
real context at any resume index — the same shape as `Input::span` in Rust's
`regex-automata` and Go's internal `doExecute(s, pos)`.

### find tuple layout

Each tuple written to `out_ptr` is 12 bytes (3 × i32), 4-byte aligned:

| Offset | Field | Notes |
|---|---|---|
| +0 | `pattern_id` i32 | Global YAML order index of the matching pattern |
| +4 | `start` i32 | Absolute byte offset — **the same for every tuple in one call** |
| +8 | `end` i32 | Absolute byte offset of the match end (an END, not a length) |

The order of tuples *within* one call is unspecified: not by pattern id, not by
extent, not stable across compiler versions.

### batch cursor layout

The returned `i64` is both the answer and the resume token:

| Bits | Field | Public? |
|---|---|---|
| 63..32 | resume position, or one of the reserved words below | only the sentinels |
| 31..`countBits` | `k`, the intra-position resume index | no — opaque |
| `countBits`-1..0 | `count` — valid tuples in the buffer | yes |

FOUR values of the position word are reserved besides the done word, and all
of them have the high bit set — so a decoder must test them BEFORE it decides
the scan finished:

| word | meaning | `count` |
|---|---|---|
| `0xFFFFFFFF` | the scan is finished | the final matches, if any |
| `0xFFFFFFFE` | UNKNOWN: a Backtracking member ran out of frames | 0, nothing written |
| `0xFFFFFFFD` | UNKNOWN: the answer cache's header is malformed | 0; tuples for earlier positions may already be in the buffer, and the call's whole output is unknown |
| `0xFFFFFFFC` | UNKNOWN: the resume position is below where the answer cache was built — the scan went backwards (best-effort detection; see "The rules" below) | 0, nothing written |
| `0xFFFFFFFB` | not an answer: the module asks for the answer cache's region, handed over lazily (see "Handing the region over lazily" below); call again with the SAME cursor | 0, nothing written |

The error words live in the POSITION field rather than in the return value
as a whole because there is nowhere else: every done return already has bit 63
set, so "negative means unknown" cannot work, and `count` is `countBits` wide
and MASKED by every decoder — a negative packed into it reads back as a large
positive number of tuples nobody wrote.

`countBits` is `32 - kBits`, where `kBits` is the smallest width holding
`[0, patterns_in_set]`. Treat everything but the sentinel and `count` as opaque
and hand the value straight back.

**These widths are ABI facts, not emitted constants.** No generator exports
them: the stubs decode the cursor for you, and only a direct WASM caller ever
sees it. The one constant that IS emitted is `<set>BatchMaxSize`, the largest
`out_cap` one call can report — JS/TS only, since they are the only stubs with
a batch parameter to bound.

The sentinel is `0xFFFFFFFF` rather than 0 because **0 is a legal resume
position** — a first call whose buffer fills on the matches at position 0
resumes at 0. The done flag arrives on the same call that delivers the final
matches, so a finished scan costs no extra call.

`count` is needed alongside the sentinel because the last call is normally a
partial fill and the buffer is reused: slots past `count` still hold tuples from
the previous call, and `(id=0, start=0, end=0)` is a legal tuple, so no
in-buffer terminator could be unambiguous.

Unlike `find`, the batch entry is **not transactional**: a position whose tuples do
not all fit is delivered in part and resumed inside, so any `out_cap >= 1` makes
progress and tuples of one position may span two calls. `out_cap` is clamped to the count field's
maximum (`<set>BatchMaxSize` in the JS/TS stubs); `out_cap = 0` delivers nothing and returns the **done
sentinel** with count 0, so the ordinary loop terminates rather than spinning on
a cursor that can never advance. This is a deliberate asymmetry with `find`,
where the same input is a legal size probe: `find` returns a count, which a probe
can use, while the batch entry returns a resumable cursor, which a probe cannot.

### The overlapping answer cache

`overlapping: true` reports every start position, so a pattern whose automaton
never dies — `[^\n]*ERROR` on newline-free input — walks to the end of the
input from every one of them, and the drive is quadratic in the input length.

The descriptor's `cache_ptr` / `cache_len` let the caller break that. Given a
region it can fill, the engine sweeps the input right to left, computing every
`(start, pattern, extent)` answer in one pass, and serves the rest of the drive
out of what it recorded. The sweep reads the same forward transition and accept
tables the ordinary body reads and emits no tables of its own.

**BOTH find entries read it**, on the same rule and out of the same header, so
an overlapping drive is linear through `find` as well as through the batch
entry — `hints: [batch-find]` is not required to get the cache, and never was
required to get a correct answer. Only what each entry does with a served
position differs, which is their protocols and not the cache's:

| entry | serves |
|---|---|
| `find` | every match at the first cached position at or after `from`, returning the total — its ordinary transactional rule, so `out_cap = 0` is still a size probe and a position that does not fit still writes nothing |
| `<find>_batch` | matches from its cursor onward, up to `out_cap`, splitting a position where it must |

**Engagement is adaptive, and that is the point.** The sweep costs a flat
per-byte amount while the walk's cost depends on the data — on most inputs the
walk is far cheaper, and sweeping regardless loses badly. Nor can the choice be
made at compile time: `a+` never dies on 50,000 `a`s and dies on the first byte
of ordinary text, so one set wants opposite answers on different inputs. So the
drive walks, counting the bytes it has matched, and switches only once that
count exceeds what the sweep would have cost. The switch happens at a position
boundary and the sweep covers only the positions not yet delivered, so the
handover is invisible: matches keep arriving in order with none repeated or
dropped.

#### What the region holds, and how big it is

The cache does not store the sweep's output. It stores a COLUMN SNAPSHOT every
`stride` positions, and rebuilds one block of `stride` positions at a time when
a position in it is first asked for. Every position is therefore swept at most
twice per drive — once by the pass, once when its block is rebuilt — so the
drive stays linear, while the region falls from linear in the input to its
SQUARE ROOT.

| Descriptor field | Meaning |
|---|---|
| `cache_ptr` | Caller-owned region, or **0 to decline** |
| `cache_len` | Its size in bytes: **at least 48**, the header (the header alone when handing it over lazily); 0 when `cache_ptr` is 0 |

**Header: 48 bytes at `cache_ptr`, so `cache_len` is at least 48.** A non-zero
`cache_ptr` with a `cache_len` below 48 is a malformed cache: every call
answers **−4** (the reserved position word for −4 from the batch entry), as for
a header that contradicts itself. Zero the header to start a drive, then write the
STRIDE into the word at offset 16. Everything else is the engine's but the lazy
word at offset 44 (below). The stride is the one field you own because it is
what you sized the allocation from, and the engine validates rather than
trusts it.

**Handing the region over lazily.** Most drives never sweep, so a caller need
not allocate the region until the drive asks for it — and no generated stub
does. Hand over the 48-byte header alone (`cache_len = 48`), with the stride
written and `0x5A4C5852` ("RXLZ") in the word at offset 44. When the drive
reaches the point where it would use the region, the call returns, with
nothing delivered, **`-7`** from `find` or the reserved position word
`0xFFFFFFFB` from the batch entry (count 0). Then either

- hand the region over: copy the 48-byte header to its start, set the word at
  offset 44 to 0 there, and point `cache_ptr` / `cache_len` at it; or
- decline (the allocation failed): set the word at offset 44 to 0 in place and
  leave the descriptor alone — the drive walks, with the same answers, slower,

and make the same call again — same `from`, or the same cursor. The engine asks
at most once per drive. The word at offset 44 must be 0 in a region handed over
whole; a caller that never writes it is unaffected.

**Sizing.** The arithmetic below, which every generated `init` embeds. There is
no exported sizing function to call — the column width is a compile-time
property of the set, so `generate` recompiles the set to learn it and bakes
`CELLS` in:

    mask   = 4 if PATTERNS <= 32, 8 if PATTERNS <= 64,
             else 8 * ceil(PATTERNS / 64)
    row    = mask + 4 * PATTERNS       one position's row
    cell   = CELLS * 4 + 4             one column snapshot, plus its count
    m      = input_len + 1
    single = 48 + cell + 4 + m * row
    if single <= 64 MiB:  stride = m                      one block
    else:                 stride = clamp(sqrt(m*CELLS*4/row), 16, m)
    blocks = ceil(m / stride)
    bytes  = 48 + blocks * cell + 4 + stride * row

`CELLS` is the sweep column's width and comes from the COMPILER — it falls out
of the DFA construction and nothing in your config implies it. Every stub is
generated with it baked in. `PATTERNS` is the set's member count: a row holds a
bit per member (an i32 to 32, an i64 to 64, then one i64 word per 64 members,
little-endian, member k at bit k%64 of word k/64) and then each member's end.

**A set that splits a member** (see [sets.md](sets.md), "Overlap policy")
sizes its cache from the members it KEEPS — `CELLS` and `PATTERNS` are theirs —
and, when a split member gets a **program sweep**, adds the sweep's own part
after it, at the next multiple of 8, by the same formula over the sweep's
geometry:

    srow   = 4 * SWEPT                 one end per swept member
    scell  = SWEEP_CELLS * 4 + 4
    single = 48 + scell + 4 + m * srow
    if single <= 64 MiB:  sstride = m
    else:                 sstride = clamp(sqrt(m*SWEEP_CELLS*4/srow), 16, m)
    sbytes = 48 + ceil(m / sstride) * scell + 4 + sstride * srow
    if sbytes <= 64 MiB:  bytes = ceil8(bytes) + sbytes

`SWEEP_CELLS` (the swept members' program roots together) and `SWEPT` come from
the compiler too, and the stubs bake them in. A set with no cache-eligible kept
members passes the bare 48-byte header as the cache part. The sweep keeps its
state in the header's words at offsets 0, 4 and 32, which the zeroing already
covers; its stride is its own business, not a header field.

The sweep's part is the region's LAST `sbytes`, its start rounded down to a
multiple of 8 — for a region sized as above, right after the cache. A caller
that writes a stride of its own sizes the cache part for that stride instead
(`48 + blocks * cell + 4 + stride * row`), rounds it up to a multiple of 8 and
adds `sbytes`. The sweep runs only where its part clears the cache's layout for
the stride in the header; otherwise the split member searches on its own,
which gives the same answer more slowly.

That is also the FALLBACK when the whole region cannot be had: a caller whose
allocation of cache part + `sbytes` fails hands over the cache's part alone
(`bytes` before `sbytes` is added), with the same stride, and only declines
when even that fails. The kept members keep the cache and the split member
searches on its own. The component and the JS/TS, C and Rust stubs do this;
the Go and AssemblyScript stubs cannot, since a failed allocation there is a
fatal out-of-memory error, not a result to retry on.

**The single-block case is the whole-drive cache.** A stride equal to the span
is one block: the pass records every match on its way through, nothing is ever
rebuilt, and the drive costs what it did before any of this. Below the 64 MiB
budget that is what you get. Above it the stride drops and the region becomes
square-root sized, at the price of a second sweep.

Measured region sizes, for shapes the sweep accepts:

| shape | 100 KB input | 10 MB input |
|---|---|---|
| 3 patterns, 7 cells | 1.6 MiB | 143 KiB |
| 3 patterns, 12 cells | 1.6 MiB | 183 KiB |
| 32 patterns, 353 cells | 12.9 MiB | 2.7 MiB |

The rules:

- **It is optional.** `cache_len = 0` is legal, and so is a header handed over
  lazily that the caller then declines. In an embedded module the
  drive then walks position by position. A standalone module instead uses a
  region of its own, grown in its memory on first need and reused by later
  drives (see "Handing the block over" above): a raw caller gets the linear
  drive without sizing anything. The module reserves that region when a drive
  starts, as a generated stub does, so a standalone caller cannot decline the
  memory by passing no cache.
- **Zero the 48-byte header** before the first call of a drive, exactly as you
  zero the gate array, then write the stride. The rest of the region needs no
  zeroing: it is written before it is read.
- **Too small is not an error — but it is QUADRATIC.** The sweep refuses a
  region it cannot fill and the drive falls back to walking: the answers are
  identical, the same rule `out_cap` underflow has, but the walk is the very
  drive the cache exists to avoid — measured ×3.98 per input doubling on an
  overlapping set over 4 KB (45,339 fuel/byte against 621 with a region of the
  right size, and 649 for a standalone module handed no region at all, which
  then uses its own). Size the region from the formula with the compiler's
  inputs — `CELLS` and `PATTERNS`, and a program sweep's `SWEEP_CELLS` and
  `SWEPT`, as a generated stub carries them (C exports the result as
  `<find>_cache_bytes`), or `compile.SetOverlapCacheSizing` from Go — never
  from a guess. The full report's `cache_bytes_per_byte` is NOT enough: it is
  the per-byte rate of the single-block region only, without the fixed header
  and column and without the stride the header must carry, and past 64 MiB the
  region follows the square-root formula, which needs `CELLS`.
- **A header that contradicts itself IS an error.** A `cache_len` below the
  48-byte header, a stride below 1 — or, on a
  later call, a header no sweep could have written (a floor past the input, a
  block count other than the one the input length, floor and stride imply, a
  block buffer the declared `cache_len` cannot hold) — returns **`-4`** rather than degrading
  quietly. A mistake in caller-owned memory is otherwise indistinguishable from
  the engine legitimately declining the shape, on precisely the inputs the cache
  exists for. The header is re-checked on EVERY call, not only the one that
  sweeps: it is your memory, and the engine reads it again each time.
- **A stride wider than the span is not an error.** `init` sizes the stride for
  the whole input; a drive that engages late has fewer positions left than that,
  and the engine clamps.
- **`ready` at offset 8 is yours to READ.** It is `0` before the sweep is asked,
  `1` once it has run, and `-1` when it was asked and refused the region. It is
  the only way to tell a cached drive from one that quietly fell back to the
  walk — both answer correctly — and both the fuzz drivers and the corpus
  harnesses assert on it for exactly that reason.
- **The cache belongs to one drive.** It holds the answer for one `(input,
  pattern set)` pair; re-zero the header to start a new drive.
- **Same region on every call of a drive, or none.** Later calls address the
  blocks the sweep laid out, so changing `cache_ptr` mid-drive addresses a
  region that no longer holds what it names.
- **One entry per drive.** A drive is served by `find` or by the batch entry,
  never both: the two read the same header and resume differently.
- **`from` must never go backwards within a drive.** Within one scan — one
  zeroed descriptor over one unchanging input — each call's `from`, and each
  resume cursor, must be at or after the one before. This is a LIMITATION, on
  every set and with or without a cache: a backwards `from` is unsupported and may
  give an answer that is missing matches. Detection is best effort, with NO
  guarantee: the engine notices only once an overlapping set's cache has engaged
  (`ready == 1`) and the position falls below the floor the sweep started from,
  and then `find` returns **`-6`** and the batch entry returns the reserved
  position word `0xFFFFFFFC` with nothing written. Anywhere else a backwards
  `from` goes undetected.

The engine may decline even when offered a large enough region: the sweep is
emitted only where it reproduces the per-position semantics exactly — an
automaton within `max_dfa_states`, no member whose answers the automaton
cannot give (a Backtracking or non-greedy member is SPLIT out instead, and gets
the program sweep) — and only where a drive can have arbitrarily many walks
alive at once (see [sets.md](sets.md), "Overlap policy"). The member count is no
limit. Declining is invisible from the caller's side and costs nothing but
speed.

### find return value and overflow

The return value is the **total** number of matches at the position found — not
the number written. `0` means nothing matches at or after `from`. The buffer
receives `min(total, out_cap)` tuples.

```
n = find(input, len, from, gates, buf, cap)
if n == 0   -> done
if n > cap  -> grow buf to n, call again with the same `from`
use buf[0 .. min(n, cap)]
```

`total > out_cap` is the "there is more" signal, so no flag bit or `-1`
sentinel is needed and the caller learns exactly how much to allocate. The
retry is deterministic: same input, same `from`, same tuples. `out_cap = 0` is
a legal size probe — it returns the total and writes nothing.

`out_cap ≥ patterns_in_set` makes overflow impossible: each pattern can report
at most one match per start, so that is the exact worst case for one position.
Every generated stub sizes its buffer that way.

### Resume rule

```
from = start + 1
```

Every tuple in one call shares a start, so reading the first tuple is enough.
There is no continuation token and none is needed: a call returns one complete
position, never a truncated one.

### The gate array

Every `find` body reaches a gate array through the scratch descriptor's
`gate_ptr`, pointing at `id_space_size` u32s in
the **caller's** memory (`memory[0]` — the same memory the input lives in).
The parameter does not depend on `overlapping:` — see "Under `overlapping:
true`" below for what changes, which is what the array holds and nothing a
caller does.

It is indexed by **global pattern id**, not by position within the set, so it is
sized from `id_space_size` and not from `patterns_in_set`. Those two differ for
a named subset: a set holding two late-declared patterns has a count of 2 and an
id space large enough to hold their ids. Sizing the array by the count makes the
module write past its end.

- **All zeros = a clean scan.** That is the only operation a caller performs on
  it; the encoding is opaque and will change.
- WASM reads it to decide which patterns are still eligible at each position,
  and writes it after a fully delivered position.
- **An overflowing call writes nothing.** Write-back is gated on
  `total ≤ out_cap`, so a call that overflowed leaves the array byte-for-byte
  as it found it and the grown retry sees the identical world. The same rule
  covers the `out_cap = 0` probe.

Keeping this state in caller memory rather than inside the module is what makes
`find` resumable at any index: nothing is hidden, and zeroing the array
restores a clean scan from anywhere.

#### Under `overlapping: true`

Nothing in the array is a gate: that body reports every match at every start
position and retires nothing on the strength of an earlier one. It uses the
array for the only other thing a caller-owned per-drive allocation is good
for — carrying, across the calls of one drive, the set of patterns proven to
match NOWHERE at or after the drive's first `from`.

That verdict costs one pass over the input and is what retires a pattern whose
automaton never dies (`[^\n]*ERROR` on newline-free text, say) from every
position at once; without somewhere to keep it, the pass would have to run on
every call and would cost more than it saves. The caller's obligations are
identical either way: allocate, zero to begin a drive, pass the pointer, never
read it.

One consequence worth stating, because it is the same one the default body
has: the verdict is written at CALL ENTRY, before any position is evaluated,
so an overflowing call or an `out_cap = 0` probe on a fresh array may still
leave bytes in it. Nothing an eliminated pattern could have matched is lost,
so no answer changes — but the array is not byte-for-byte untouched.

### Edge contracts

- `0 ≤ from ≤ len` (unsigned). `from == len` is a real position and IS
  evaluated — end-anchored and empty-matchable patterns can match there.
- `from > len` yields the capability's "nothing": `scan_any` −1,
  `scan_all` 0, `find` 0.
- **`len` and `from` are below 2³¹.** They are u32 in the ABI and are compared
  unsigned, but a wasm32 memory holding both the input and a set's tables leaves
  no room for a 2 GiB input, and nothing above that bound is tested. The
  generated C stubs refuse it outright with `RX_ERR_RANGE`; every other language
  cannot express an input that large. Above the bound the answer is unspecified.
- `len == 0`: position 0 is evaluated.
- Zero-length matches are ordinary matches; `find` reports them as `(id, p, p)`.
- `out_ptr`, `scratch_ptr` and the `gate_ptr` inside it must be 4-byte aligned.
- The `>64` bitmap at `out_ptr` is `ceil(P/8)` bytes, little-endian bit order
  (bit k = byte `k/8`, bit `k%8`), where **P is the set's id space**, not its
  pattern count — a set that selects patterns 68 and 69 of seventy needs a
  9-byte bitmap, because a bit position IS a pattern id.
- **The bitmap must be all-zero on entry.** The module only ORs hit bits in and
  counts 0→1 transitions; it never writes a zero, and bytes past the last
  pattern are not written at all. Reusing a dirty buffer therefore reports
  stale patterns and returns a count that disagrees with the bits. Generated
  stubs zero it for you; direct callers must.

### Suffix DFA functions (internal)

Each literal bucket gets one suffix DFA function. It writes match tuples
directly into the caller's output buffer and returns the count written:

```wasm
;; Runs the merged suffix DFA starting at lPos.
;; Writes (pattern_id i32, start i32, length i32) tuples to out_ptr.
;; May write multiple tuples per call: a bucket can hold several patterns,
;; and every pattern in the bucket whose suffix matches at lPos emits one
;; tuple (up to out_cap and subject to valid_mask). Returns the count.
(func $suffix_dfa_N
    (param $ptr i32) (param $start i32) (param $len i32)
    (param $lPos i32) (param $out_ptr i32) (param $out_cap i32)
    (param $valid_mask i32)
    (result i32))
```

These are called via direct `call` (not `call_indirect`) from the set match
body using statically known function indices, and are not exported.
