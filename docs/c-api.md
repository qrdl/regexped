# Generated C API

Regexped generates a pair of C stub files (`.h` and `.c`) that declare and implement
wrapper functions for compiled WASM regexp modules. No libc or sysroot is required;
the stubs compile and link with `--target=wasm32-wasi -nostdlib -DRX_SET_CACHE=0`
at every optimisation level. clang turns the stubs' zeroing loops into `memset`
calls (from `-O2`; a stream's `_open` from `-Os`): with `-mbulk-memory` (recommended)
they become `memory.fill`; without it, and without libc, the `.c` defines a weak
`memset` of its own (a byte loop), which a `memset` of yours replaces.
A build that links libc must not pass `-DRX_SET_CACHE=0` (or `-DRX_STREAM_ALLOC=0`)
without `-mbulk-memory`: the `.c` then defines that weak `memset`, the linker has
no reason to take libc's from its archive, and the whole program can end up with
the byte loop.
Two optional features use an allocator when one is present — an overlapping
set's answer cache ([The overlapping answer cache](#the-overlapping-answer-cache))
and the per-search notes and memo ([Linear scans on any input](#linear-scans-on-any-input))
— and that define is how a freestanding build declines them; it can still hand
each a buffer of its own.

> **Component format:** `stub_type: c` works under `wasm_format: component` too, and the **API is identical** — the same `rx_match_t`, `rx_group_t`, caller-owned iterators and group-index constants — because the header is produced by the same generator. What differs is the `.c`: canonical-ABI imports with a caller-supplied return area instead of a packed `long long`, plus a `cabi_realloc` when a pattern exports groups (a returned list is allocated in *your* memory). A `wit/` directory is generated beside the stub for `wasm-tools component embed`. See [component.md](component.md).

## Including stubs in your project

The generator produces two files derived from `stub_file` in the config:

| File | Contents |
|---|---|
| `stub.h` | Type definitions, group name constants (`extern`), function prototypes |
| `stub.c` | WASM FFI declarations, group name constant definitions, wrapper function bodies |

Compile both alongside your application:

```sh
clang --target=wasm32-wasi -nostdlib -DRX_SET_CACHE=0 -Wl,--no-entry -o main.wasm main.c stub.c
```

Include only the header in your application code:

```c
#include "stub.h"
```

---

## Building for the component format

Under `wasm_format: component` the API below is unchanged — same `rx_match_t`,
`rx_group_t`, caller-owned `_init`/`_next` iterators and group-index constants,
because the header is produced by the same generator. `main.c` compiles unchanged.

`regexped generate` emits **three** things under this format:

```
stub.h  stub.c  wit/          <- wit/consumer.wit + wit/deps/regexped-<pkg>/<pkg>.wit
```

There are **two routes** to a component, differing only in when the wrapping
happens and therefore in which tools you need. Both produce the same artefact.

### Route 1 — wasip1, wrap after linking

```sh
regexped compile
regexped generate
clang --target=wasm32-wasi -nostdlib -DRX_SET_CACHE=0 -Wl,--no-entry -o core.wasm main.c stub.c
wasm-tools component embed wit core.wasm --world <name>-consumer -o embedded.wasm
wasm-tools component new embedded.wasm -o guest.wasm
regexped merge --config=regexped.yaml --main=guest.wasm regexps.wasm
```

The two `wasm-tools` lines wrap YOUR code and are yours to run — regexped never
sees it, and only this route needs them (route 2 below emits a component
directly). The last line is the same `regexped merge` a module build runs: it
dispatches on `wasm_format` and shells out to `wac` here, so `wac` never has to
be typed. See [component.md](component.md#why-the-wasip1-target-needs-two-extra-commands).

Needs `wasm-tools` and `wac`. `regexped merge` finds them through
`wasm_tools_path:` and `wac_path:` in the config, else in `$PATH`. Add
`--adapt wasi_snapshot_preview1=wasi_snapshot_preview1.command.wasm` to
`component new` **if your program uses preview1 WASI imports directly** (`_start`,
`fd_write`, `args_get`); a component that exports a plain function instead needs no
adapter. The adapter ships in the `wasi-preview1-component-adapter-provider` crate.

Note `component embed` takes the `wit` **directory**, not one file — that is how it
resolves `deps/`.

### Route 2 — wasip2, wrap at link time

```sh
wit-bindgen c wit --out-dir wb          # for ONE file: the component-type object
clang --target=wasm32-wasip2 -nostdlib -DRX_SET_CACHE=0 -Wl,--no-entry \
      -o guest.wasm main.c stub.c wb/*_component_type.o
regexped merge --config=regexped.yaml --main=guest.wasm regexps.wasm
```

Fewer steps: clang wraps into a component itself, so there is no `embed`, no
`component new` and no adapter flag — `wasm-component-ld` bundles the adapter.
Needs `wit-bindgen` and `wasm-component-ld` (rustup ships the latter inside the
toolchain rather than on PATH).

Discard wit-bindgen's `.c` and `.h`: only the object is linked, and the bindings
come from regexped's stub. The object exists because this route needs the
component-type metadata *in the objects before the linker runs*, which regexped
cannot emit — that is the whole reason route 1 exists.

The generated stub is byte-identical between the two routes. Nothing in regexped's
output chooses one; your build does.

`examples/wasmtime/c/url-parts` implements all three builds — module, route 1 and
route 2 — from one unchanged `main.c`.

Under `wasi: 0.3.0` the header is the same and so is your code: a stream's
`<f>_push` writes the chunk to the stream's `stream<u8>` from your bytes, and
`<f>_close` drops the stream's writing end too. The `.c` declares the stream
built-ins it calls as plain imports, so clang needs no WASI 0.3 support; route 1
is the build tested this way. The composed component runs under
`wasmtime run -S p3 -W component-model-async`. See
[component.md](component.md#wasi-030-the-input-through-a-streamu8).

### `cabi_realloc` and its heap

When a pattern exports groups, the stub also defines `cabi_realloc`. The canonical
ABI allocates a returned `list` in *your* component's memory, so something must
provide it.

Three things to know about the one you get:

- it is the **whole component's** allocator, not the stub's private scratch — the
  wasip1 adapter calls it too. The generated wrappers therefore save and restore a
  bump mark around their own call instead of resetting it;
- its size is `REGEXPED_CABI_HEAP_BYTES`, **256 KB** by default, chosen by
  measurement because the adapter's stack takes the bulk of it. Define it smaller
  for a component that pulls in no adapter;
- it and the two hooks the wrappers call to reclaim each returned list,
  `regexped_cabi_mark()` and `regexped_cabi_release(mark)`, are **one unit**.

It traps rather than overruns, so too small a heap fails loudly.

**Bringing your own allocator.** A `cabi_realloc` from elsewhere allocates lists
the stub's hooks cannot reclaim, so replacing only the allocator would leak one
list per call. Define `REGEXPED_CABI_EXTERNAL_ALLOCATOR` when compiling the stub
and define all three yourself:

```c
/* exported as "cabi_realloc", the canonical-ABI signature */
void *cabi_realloc(void *old_ptr, unsigned old_size, unsigned align, unsigned new_size);
unsigned regexped_cabi_mark(void);           /* a token, taken before a call  */
void regexped_cabi_release(unsigned mark);   /* reclaim everything since then */
```

The stub then emits none of the three, and the link fails if either hook is
missing. **Without the define**, a `cabi_realloc` other than the stub's is
detected on the first non-empty returned list — the stub's heap did not move —
and the guest traps in `regexped_cabi_foreign_allocator` instead of leaking.

### The consumer world needs your exports

`wit/consumer.wit` arrives with the import declared and nothing exported:

```wit
world <name>-consumer {
    import regexped:<pkg>/matcher;
}
```

Add your own exports to it. A component with no exports can be composed but not
run.

## Shared types

Defined once (guarded by `REGEXPED_TYPES_DEFINED`) so multiple stub headers can be
included without conflicts:

```c
#include <stddef.h>   /* size_t, ptrdiff_t -- freestanding-required, no libc */

typedef struct { size_t start, end; } rx_match_t;
typedef struct { ptrdiff_t start, end; } rx_group_t;
typedef struct { int pattern_id; size_t start, end; } rx_set_match_t;
```

`rx_set_match_t` is always emitted alongside the other two, even when the
config has no `sets:` block — see [Sets](#sets) below.

**The type choices.** `size_t` for lengths, offsets, capacities and a match's
positions: it means "can hold the size of any object", which a pattern id is
not, and a position is unsigned 32-bit in the module — a signed type on wasm32
would read one at 2 GiB or past it, which a stream reaches, as negative.
`ptrdiff_t` for a group's positions, because `-1` is the sentinel for "group
absent" and an unsigned type has no room for it, and for `match_func`'s answer
(`-1` or an error code) — the same pairing `read()` uses. `int` for pattern ids and counts, which keeps a negative
slot free for a future failure and avoids the signed/unsigned warning in
`for (int i = 0; i < n; i++)`. And `const char *` for input, not
`const unsigned char *`: callers hold `char *` (argv, literals, read buffers),
and the old signatures forced a cast at every call site.

---

## Generated functions by config field

### `match_func` — anchored match

```c
ptrdiff_t <func>(const char *input, size_t len);
```

Returns the end position of the match (`>= 0`) if the pattern matches at the start
of `input`, or `-1` if no match. The match is anchored at position 0; `len` is the
byte length of the input.

```c
int end = url_match(input, len);
if (end >= 0) {
    /* matched bytes [0, end) */
}
```

---

### `find_func` — non-anchored find iterator

```c
typedef struct {
    const char *input;
    size_t len, offset, prev_end;
    int done;
    unsigned scratch[2];   /* opaque: the component build's resource handle */
    /* A pattern whose search keeps notes or a Backtracking memo adds members
       of its own (its search block, the regions handed over): all opaque. */
} rx_<func>_iter_t;

int <func>_init(rx_<func>_iter_t *iter, const char *input, size_t len, size_t offset);
int <func>_next(rx_<func>_iter_t *iter, rx_match_t *out_match);
void <func>_free(rx_<func>_iter_t *iter);
```

`_init` returns `RX_ERR_NULL_ARG` for a NULL `iter`, or a NULL `input` with
`len > 0`; `(NULL, 0)` is the empty input, as everywhere in C.

Scans for non-overlapping matches at or after `offset`. The whole input stays visible to the engine — `offset` bounds where the search starts, it does not truncate the left context a leading `\b`, `\B` or `(?m:^)` is judged against. Positions are absolute.

`_next` returns `1` when it wrote a match, `0` when the scan is finished, and `RX_ERR_OUT_OF_MEMORY` when the engine gave up and what remains is unknown.

```c
rx_find_token_iter_t iter;
find_token_init(&iter, input, len, 0);

rx_match_t match;
int status;
while ((status = find_token_next(&iter, &match)) == 1) {
    /* use match.start, match.end */
}
if (status == RX_ERR_OUT_OF_MEMORY) {
    /* the result is unknown, not "no more matches" */
}
find_token_free(&iter);
```

The iterator owns the advance past a zero-length match and Go's `FindAllIndex` rule — an empty match beginning exactly where the previous reported match ended is not reported. Both used to be your job, copied from this document.

**`_free` is MANDATORY for every iterator**, in both formats. Under `wasm_format: module` it frees the search notes or Backtracking memo an iterator was given (see "Notes" below) and, when the config sets [`max_memory`](cli.md#max_memory--a-cap-on-the-modules-memory), gives the iterator's bytes back to the count the stub keeps — an iterator never freed keeps them counted, and later searches answer `RX_ERR_OUT_OF_MEMORY` although the memory is free. For a pattern with nothing to give back it does nothing, and is called all the same. Under `component` the scan lives inside the regexp component behind a resource handle, and abandoning an iterator strands the input copy and the scan state for the life of the process; under `module` the notes and the memo are `calloc`ed by `_next` and only `_free` releases them. Call it on every exit path — each `break`, `return` and `goto` out of the loop, not only the last one. Writing it unconditionally is what lets the same source compile against either format.

**`_init` only writes the struct, and `_free` needs a struct `_init` has written.** So the contract is the usual one for a C resource: `_init` before `_next` or `_free`, and `_free` before initialising the same iterator again — `_init` does not look at what the struct held, so an iterator initialised again without `_free` leaks under `component`, and under `module` too for a pattern that keeps notes or a memo. A second `_free` does nothing; a `_free` on a struct that never went through `_init` is not allowed. The iterator may be an uninitialised local: nothing reads it before `_init` writes it.

---

### `groups_func` — capture-match iterator

```c
typedef struct {
    const char *input;
    size_t len, offset, prev_end;
    int done;
    unsigned scratch[2];   /* opaque: the component build's resource handle */
    /* A pattern whose search keeps notes or a Backtracking memo adds members
       of its own (its search block, the regions handed over): all opaque. */
} rx_<func>_iter_t;

int <func>_init(rx_<func>_iter_t *iter, const char *input, size_t len, size_t offset);
int <func>_next(rx_<func>_iter_t *iter, rx_group_t out_groups[static <FUNC_UPPER>_GROUPS]);
void <func>_free(rx_<func>_iter_t *iter);
```

`_next` writes this match's groups into **your** array and returns:

| return | meaning |
|---|---|
| `1` | a match was written |
| `0` | the scan is finished |
| `RX_ERR_OUT_OF_MEMORY` | the engine gave up; what remains is **unknown** |

The status is the return value rather than something written into `out_groups`, so `0` stays unambiguously "finished".

`out_groups[0]` is the whole match; subsequent entries are capture groups in source order. A group that did not participate is `{-1, -1}`, so the array length never depends on which groups matched.

The iterator is **caller-owned**, so two scans can be in flight, and `_free` followed by `_init` restarts one. It owns the advance and the empty-match rule — the logic this document used to ask you to copy into your own loop, which is the part that got subtly and silently wrong.

```c
rx_parse_url_iter_t iter;
parse_url_init(&iter, input, len, 0);

rx_group_t groups[PARSE_URL_GROUPS];
int status;
while ((status = parse_url_next(&iter, groups)) == 1) {
    rx_group_t host = groups[parse_url_host];
    if (host.start >= 0) {
        /* host matched: input[host.start .. host.end] */
    }
}
if (status == RX_ERR_OUT_OF_MEMORY) {
    /* the result is unknown, not "no more matches" */
}
parse_url_free(&iter);
```

`_free` carries the same obligations it does for `find`: mandatory for every iterator, and called before initialising the same iterator again.

---

### Named groups — index constants

`named_groups_func` used to be **rejected** for C. It is now retired for every language, and C gains the named access it never had: when a pattern has at least one named group, `groups_func` additionally emits

```c
#define <func>_scheme 1     /* one per NAMED group; index 0 is the whole match */
#define <func>_host   2

int <func>_index(const char *name);          /* -1 if unknown */
const char *const *<func>_names(void);       /* <FUNC_UPPER>_GROUPS entries */
```

The constants cover a name known at compile time; `_index` is for one chosen at runtime. An **empty** name is never found — a pattern may hold several unnamed groups, so `""` identifies nothing. `_names` is aligned with indices: entry *i* names the group at index *i* and is `""` where it has none, index 0 included.

`rx_group_t` no longer carries a `name` pointer. Identity is the index now, so the pointer duplicated the name table and cost a pointer per group.

These names follow **your** config's casing, not C's SCREAMING convention, because they derive from a name you chose.

---

## Summary table

| Config field | Generated function | Returns |
|---|---|---|
| `match_func` | `ptrdiff_t <func>(input, len)` | end position `>=0`, `-1`, or `RX_ERR_OUT_OF_MEMORY` |
| `find_func` | `<func>_init` + `<func>_next(iter, &match)` | `1` wrote a match, `0` finished, `RX_ERR_OUT_OF_MEMORY` unknown |
| `groups_func` | `<func>_init` + `<func>_next(iter, groups)` | same three-way status |

`named_groups_func` is **retired** for every language; C reaches named groups through the index constants above.

C is the one target that never panicked or threw — it has no unwinding, and its return types were already integer error codes with a documented negative case.

---

## Sets

When the config has a `sets:` block, the generator also emits, per set (see
[sets.md](sets.md) for the full config schema and wire format):

```c
#define <SET>_PATTERN_COUNT 12   /* patterns in the set */
#define <SET>_ID_SPACE      12   /* largest reportable pattern id + 1 */

/* anchored: the pattern must match the WHOLE input */
int <match_any>(const char *in, size_t len);                /* id, -1, or RX_ERR_OUT_OF_MEMORY */
int <match_all>(const char *in, size_t len,
                int patterns[static <SET>_PATTERN_COUNT]);  /* count, or RX_ERR_OUT_OF_MEMORY  */

/* non-anchored: each takes an offset bounding the search */
int <scan_any>(const char *in, size_t len, size_t offset);  /* id, -1, or RX_ERR_OUT_OF_MEMORY */
int <scan_all>(const char *in, size_t len, size_t offset,
               int patterns[static <SET>_PATTERN_COUNT]);   /* count, or RX_ERR_OUT_OF_MEMORY  */

/* find: a caller-owned scanner struct — reentrant, header-only. It holds the
   INPUT as well as the position; you pass the buffer per call. */
typedef struct {
    const char *input;
    size_t len, offset;
    int done;
    unsigned gates[<SET>_ID_SPACE];        /* every set with find, either policy */
    unsigned scratch[4];                   /* the descriptor the export takes    */
    unsigned *cache;                       /* a cache-eligible overlapping set:  */
    size_t cache_words;                    /*   its answer cache, whether the    */
    int cache_own;                         /*   scanner allocated it, and the    */
    unsigned cache_hdr[12];                /*   header it holds until then       */
} rx_<set>_scanner_t;

int <find>_init(rx_<set>_scanner_t *s, const char *input, size_t len, size_t offset);
int <find>(rx_<set>_scanner_t *s, rx_set_match_t *buf, size_t cap);
void <find>_free(rx_<set>_scanner_t *s);   /* frees the answer cache the scanner allocated */

/* the answer cache in your own memory: bytes needed (0 = none), and the handover */
size_t <find>_cache_bytes(size_t len);
int <find>_set_cache(rx_<set>_scanner_t *s, void *buf, size_t bytes);

/* per set, only if it sets emit_name_map: true */
const char *rx_<set>_pattern_name(int id);
```

```c
rx_set_match_t buf[<SET>_PATTERN_COUNT];
rx_<set>_scanner_t s;
if (<find>_init(&s, input, len, 0) != 0) { /* RX_ERR_* */ }
for (int n; (n = <find>(&s, buf, <SET>_PATTERN_COUNT)) > 0; )
    for (int i = 0; i < n; i++)
        printf("%d %zu..%zu\n", buf[i].pattern_id, buf[i].start, buf[i].end);
<find>_free(&s);
```

**The scanner is not copyable once initialised.** An overlapping set's scanner
owns a heap region, so a copy freed twice frees it twice, and the descriptor it
builds points into the struct itself. Declare it where it lives, pass its
address, and end it with `<find>_free`.

Under `wasm_format: component` every one of these declarations is the same — the
header comes from the same generator — and the bodies change: the `_all` pair
receives a ready-made list of ids rather than scanning a bitmask, and the scanner
holds a handle to a scan living inside the regexp component. See
[component.md](component.md#sets).

**`<find>_free` is mandatory**, in both formats. On an `overlapping: true` set
built with a sysroot the scanner OWNS a heap region and abandoning one leaks it,
and with `max_memory` set every scanner's bytes stay on the stub's count until
`_free` gives them back; otherwise this scanner is caller-owned, by value, and
holds only a borrowed input pointer and the gate array inline. Call it either
way. Under `wasm_format:
component` the scan's state lives inside the regexp component behind a handle,
and dropping that handle is what releases it — so the call is required there.
It is emitted in both formats, and calling it costs nothing here, so the same
source compiles and behaves correctly against either. Safe to call twice, and on
a scanner that already finished — but only on one `<find>_init` has written, and
before initialising the same scanner again: `<find>_init` does not look at what
the struct held.

**`find` is fill-and-count, not an iterator.** C has no iterator protocol, and
the raw ABI already fills a buffer and returns a count — which is also the C
idiom (`read`, `getdents`, `recv`). One call reports every match at the FIRST
position at or after the scanner's offset (they all share that start) and
returns how many. `0` means the scan is finished.

`cap` must be at least `<SET>_PATTERN_COUNT` — one position's worst case, since
every pattern can report once at a single start — so every call fits whatever it
finds. A smaller `cap` is refused with `RX_ERR_RANGE`: nothing is written and the
scan does not advance.

**The scanner holds the input** (not just the position). The input never
changes during a scan while the position changes every step, so the old split
was backwards, and it let a caller pass a DIFFERENT buffer on a later step with
the stored position silently indexing into it.

**`_init` returns `int`**: `0` on success, a negative `RX_ERR_*` otherwise —
the dominant C convention for operation status (`pthread_*`, `close`,
`fclose`). It validates the pointers and that `len`, `offset` and `cap` fit
INT32_MAX, since the FFI imports are i32. It does NOT reject `len == 0` (an
empty input is a legitimate scan — `a*`, `(?:)`, `x?`, `\A\z` all match it) and
it does NOT reject `offset > len`, which the ABI defines as "nothing found".

Scanner state is **caller-owned**, so two scans can be in flight at once, and
`<find>_free` followed by `<find>_init` restarts one. The `gates` array stays inside the
struct: its length is a size the compiler knows, not one you pick.

**The `_all` arrays carry their size in the type.** `int patterns[static
<SET>_PATTERN_COUNT]` is C99 for "the caller must pass at least this many
elements": GCC and Clang diagnose a smaller array at the call site, it rules
out `NULL`, and it self-documents. The size is `<SET>_PATTERN_COUNT` and not
`<SET>_ID_SPACE` because the body appends one entry per set bit and only
patterns IN the set have bits — `ID_SPACE` remains correct for everything
indexed BY an id, and this is a list of ids rather than an id-indexed array.

**Re-entrancy is not thread-safety.** Removing the last mutable static makes
these calls re-entrant, but the Backtracking engine keeps its stack at a fixed
address inside the module, and its fallback body's memo and stack in scratch
found through module globals, so BT-compiled patterns stay non-reentrant at the
WASM level.

The two constants differ for a named subset and for a set with regexps of its
own: `<SET>_PATTERN_COUNT` counts the set's patterns and sizes the tuple buffer, while `<SET>_ID_SPACE` is one past
the largest id the set can report and sizes everything indexed *by* an id — the
`gates` array and the `_all` bitmap. A set holding two late-declared
patterns has a count of 2 and a much larger id space.

`rx_<set>_pattern_name` — `rx_secrets_pattern_name` for a set named `secrets` —
is emitted for each set that sets `emit_name_map: true`.
It returns the member's `name:`, or `""` for an unnamed pattern, one of the set's own
`regexps:`, or an id the set does not hold. It is per set because a set's own
regexps are numbered per set ([sets.md](sets.md#pattern-ids-and-the-two-emitted-constants)).

---

### Batching is a JS/TS-only hint

`hints: [batch-find]` is a **no-op for C**, as it is for Go, Rust and
AssemblyScript. Batching amortises host-boundary crossings and nothing else,
and a C stub is compiled to wasm and merged, so its call into the module is a
direct call inside one module with no boundary to amortise. There is no
`find_batch` function and no batch scanner type; `find` is the whole positional
surface.

## Streams

An entry with [`streaming:`](streaming.md) gets a caller-owned stream struct
per streamable export instead of the whole-input functions — the same header in
a module build and a component build:

```c
typedef struct { /* private */ } rx_error_lines_stream_t;   /* find_func; also groups_func, a set's find */
int  error_lines_open(rx_error_lines_stream_t *s);
int  error_lines_push(rx_error_lines_stream_t *s, const unsigned char *buf, size_t len);
int  error_lines_step(rx_error_lines_stream_t *s, rx_match_t *m);
int  error_lines_finish(rx_error_lines_stream_t *s);
int  error_lines_rebase(rx_error_lines_stream_t *s, size_t y);
void error_lines_close(rx_error_lines_stream_t *s);           /* MANDATORY */
size_t error_lines_input_min(void);
size_t error_lines_notes_max(void);
int  error_lines_set_input(rx_error_lines_stream_t *s, unsigned char *buf, size_t bytes);
int  error_lines_set_notes(rx_error_lines_stream_t *s, unsigned char *buf, size_t bytes);
```

`_step` returns `RX_STEP_MATCH` (the match in `*m`; a set's `find` fills an
`rx_set_match_t`, and `scan_*` / `match_*` streams an `int *id`),
`RX_STEP_NEED_INPUT` (a find stream's keep count in `m->start`, and a
`match_prefix` stream's — rebase's floor, its answer coming from the push that
decides it: [streaming.md](streaming.md#match_prefix-a-match-from-the-first-byte)), `RX_STEP_DONE`,
or a negative error. A `groups_func` stream's `_step` takes an array of
`<FUNC>_GROUPS` groups instead of `*m`:

```c
typedef struct { size_t start, end; } rx_stream_group_t;   /* RX_GROUP_UNSET: took no part */
int  parse_lines_step(rx_parse_lines_stream_t *s, rx_stream_group_t m[static PARSE_LINES_GROUPS]);
```

`m[0]` is the match and `m[g]` group `g` (the `<func>_<name>` index
constants name them, as for the whole-input iterator), both of a group that
took no part `RX_GROUP_UNSET`; at `RX_STEP_NEED_INPUT` the keep count is in
`m[0].start`. The positions are `size_t`, not the whole-input `rx_group_t`'s
`ptrdiff_t`: a stream's positions go up to 4 GiB, past what a wasm32
`ptrdiff_t` holds. `_push` returns the bytes taken — fewer than `len` when
the input buffer is at `max_input_buffer`: step, then push the rest —
`RX_PUSH_COMPLETE` (test it BEFORE the error test: it is negative and not an
error), or an error. The stream errors are `RX_ERR_OUT_OF_MEMORY`,
`RX_ERR_STREAM_FINISHED`, `RX_ERR_BELOW_FLOOR`, `RX_ERR_POSITION_OVERFLOW`,
`RX_ERR_INPUT_BUFFER_CAP`, `RX_ERR_REBASE_NOT_NOW`, `RX_ERR_ATTEMPT_TOO_OLD`,
only in a config with an overlapping streaming set
`RX_ERR_PENDING_STARTS_CAP`, and only with `batch: true` on a streaming entry
`RX_ERR_BAD_BATCH_SIZE`.

With `batch: true` on the entry a find stream has a second opener:

```c
int  error_lines_batch_open(rx_error_lines_stream_t *s, rx_match_t *results, size_t batch);
```

The stub takes up to `batch` results from the module in one call, into
`results` — the caller's array, room for `batch` of them, the stream's until
`_close` — and `_step` still gives them one by one. A set's array is
`rx_set_match_t`; a `groups_func`'s is `rx_stream_group_t`, `<FUNC>_GROUPS` per
result. `RX_ERR_BAD_BATCH_SIZE` for 0 or a size out of range
([streaming.md](streaming.md#several-results-per-call-batch-true)).

A find stream's input buffer and notes come from `malloc` / `realloc` /
`free` where libc is there (`RX_STREAM_ALLOC`, detected like `RX_SET_CACHE`
and switched off with it). Without it, hand the stream the caller's buffers
before the first push: `_set_input` with at least `_input_min()` bytes — it
never grows, so it is also the stream's limit; a smaller one is refused with
`RX_ERR_RANGE` — and `_set_notes` with `_notes_max()` bytes, any contents (0
for a pattern with no notes; a `find_func` stream nearly always has them).
`_notes_max()` is enough for an input buffer of `_input_min()` bytes; a larger
input buffer needs a notes buffer larger in proportion. In a component build both are accepted and
unused: the component holds the stream's memory.

A find stream's `_push` copies the chunk into the input buffer, and from time
to time moves the bytes it keeps to the buffer's start. With libc it does so
with libc's `memcpy` / `memmove` (no `<string.h>` is needed). Without libc, build with `-mbulk-memory`: the copies
are then `memory.copy`, 15-20% faster per push than the byte loop a build
without it gets (a find stream's whole drive, 64 B to 64 KB chunks).

## Notes

- Every iterator and every output array is **caller-owned**, so two scans can be
  in flight and nothing is overwritten behind your back. That is re-entrancy,
  not thread-safety: the Backtracking engine keeps its stack at a fixed address
  in the module's memory, and its fallback body's memo in scratch found through
  module globals, so a BT-compiled pattern is not safe to drive from two threads
  sharing one instance.
- Groups are addressed by **index**, with a constant per named group. The
  `name` pointer `rx_group_t` used to carry is gone — the index carries identity
  now, and the pointer duplicated the name table at a pointer per group.
- The `#define <FUNC_UPPER>_GROUPS` constant gives the total number of groups
  including group 0 (full match). Use it to size loops or slot arrays.
- No heap allocation or libc is required. The stubs are self-contained and suitable
  for embedded WASM environments. Where `<stdlib.h>` is available they use it
  for an `overlapping: true` set's answer cache and for search notes and
  Backtracking memos; without it, `<find>_set_cache` and `<func>_set_notes` take
  a buffer of yours instead (see "Linear scans on any input").
- The `batch-find` hint ([`hints:`](cli.md#hints--likelymode-and-batch-find-compile-hints)) is a no-op for C: it's effective for the JS and TS generators only. Setting it does not change the generated header or its performance.

---

### Linear scans on any input

A pattern such as `a*b|a` makes each `find` call read to the end of the input
before settling for a short match, so a whole scan over `aaaa…` is quadratic.
The iterator of a pattern that can do this gains two opaque members — a 128-byte
`search` block and a `notes` pointer — hands the block to the module before
every call, and, when the module reports that the scan has started re-reading,
`calloc`s its notes (`(len + 1) × ⌈R / 8⌉` bytes, one bit per position for each of the R states the pattern notes), which the module uses to
stop at ground it has already covered (see [wasm.md](wasm.md), "The search
block"). `<func>_free` frees the notes. A failed `calloc`, or notes that would
pass `max_memory`, makes `_next` return `RX_ERR_OUT_OF_MEMORY`.
A Backtracking pattern's iterator carries the same block and a `btmemo`
pointer: its work budget then lasts the whole scan rather than one call, and once
it runs out every later call goes straight to the fallback body, with a memo —
`(len + 1) × ⌈instructions / 8⌉` bytes — the iterator allocates once and keeps
for the rest of the scan, so a (state, position) one call ruled out stays ruled
out. That holds in a merged build too: the module carries a second copy of its
fallback body that reads the memo from your memory. Under
`wasm_format: component` the component keeps the memo inside itself, and goes
without it when it does not fit. Set scanners do the same for every member that
keeps notes or a memo.

The allocator is detected like the answer cache's: `RX_SEARCH_NOTES` follows
`RX_SET_CACHE` when that is defined, and `__has_include(<stdlib.h>)` otherwise.
A freestanding build that keeps them links `calloc` and `free`, and — like any
freestanding C at `-O1` and above — may need a `memset`, which the compiler
emits for the zeroing loops.

**With no allocator, hand the memory over.** A `-nostdlib` build that passes
`-DRX_SET_CACHE=0` (or `-DRX_SEARCH_NOTES=0`) cannot `calloc`; every find and
groups iterator and every set scanner therefore has a pair, the same shape as a
set's `<find>_cache_bytes` / `<find>_set_cache`:

```c
size_t <func>_notes_bytes(size_t len);                      /* 0: nothing to hand over */
int    <func>_set_notes(<iter> *it, void *buf, size_t bytes);
```

```c
static unsigned char mem[1 << 16];
size_t need = url_find_notes_bytes(len);
url_find_init(&it, input, len, 0);
if (need && need <= sizeof mem) url_find_set_notes(&it, mem, sizeof mem);
```

Call `_set_notes` after `_init` and before the first `_next`. It zeroes the
buffer, which must outlive the scan and serve one iterator at a time; `_free`
never frees it and `_init` forgets it, so a restarted scan hands it over again.
It returns 0 (also when nothing is needed), `RX_ERR_RANGE` when the buffer is
too small for this input, and `RX_ERR_NULL_ARG` for a null iterator or a needed
null buffer; on an error the iterator is unchanged. With an allocator the
buffer is used in its place. A `-nostdlib` scan that hands nothing over still
answers correctly, at quadratic cost on the inputs above. The pair exists in
every build — a no-op returning 0 where nothing is needed, including every
`wasm_format: component` build — so the same source compiles against any
pattern and either format.

## Out of memory

A search sometimes needs memory that grows with the input: a Backtracking pattern's frame stack and memo, a search's notes, a set's answer cache. When that memory cannot be had — the allocator fails, or linear memory cannot grow any further (WASM32's 4 GiB, the config's `max_memory`, or a lower limit the host set) — the search stops unfinished. It then cannot say whether the input matches, so it answers a distinct `-2` sentinel rather than "no match". The error is named after what happened, out of memory, and not after the engine that was running. In a merged build the stub answers it too when a buffer it would allocate for a search — notes, a memo, a search block — would pass `max_memory`: it counts what its iterators hold (see [cli.md](cli.md#max_memory--a-cap-on-the-modules-memory), "What it counts"); an iterator whose own buffers do not fit answers it at its first step.

C has no unwinding, so the sentinel is returned to the caller instead. The header defines it:

```c
#define RX_ERR_OUT_OF_MEMORY (-2)
```

| Function shape | Value on out of memory |
|---|---|
| anchored match (`ptrdiff_t`) | `RX_ERR_OUT_OF_MEMORY` |
| `<func>_next` (find and groups) | `RX_ERR_OUT_OF_MEMORY` as the return status |
| set `_any` / `_all` (`int`) | `RX_ERR_OUT_OF_MEMORY` |

Check for it wherever you currently check for `-1`: a plain `< 0` test silently treats out of memory as "no match", which is the exact failure the sentinel exists to prevent. The iterators make that harder to get wrong — a `while (… == 1)` loop leaves the failing status in the variable for you to test afterwards.

This is rare: it needs a pattern that keeps an untried alternation branch live as input is consumed (for example `(?:ab|cd)*?x`), and an input long enough that the memory it needs cannot be had. But when it happens the honest answer is "unknown", and treating it as "no match" would be an input-length-dependent false negative. See [engines.md](engines.md) for the budget formula and which pattern shapes can reach it.

## The overlapping answer cache

An `overlapping: true` set reports every start position, so a pattern whose
automaton never dies walks to the end of the input from each one and the drive
is quadratic. The engine can avoid that given a scratch region, and on every
other language's stub it simply takes one.

C is different, because it is the only target whose allocator lives outside the
toolchain's own output: Rust, Go and AssemblyScript ship runtimes that allocate
and JavaScript has an engine, while a freestanding `wasm32` build of this header
has nothing. So the feature is DETECTED rather than demanded:

```c
#if __has_include(<stdlib.h>)   /* what the generated header tests */
```

| your build | behaviour |
|---|---|
| with a sysroot (`wasi-sdk`, a host compiler) | `<find>` allocates the cache when the drive asks for it, an overlapping drive is **linear**, and `<find>_free` releases it |
| freestanding (`-nostdlib`, no sysroot) | no cache of the stub's own: the drive **walks** — same answers, quadratic — unless you hand one over (below) |

Define `RX_SET_CACHE` yourself to force it either way.

**A cache in your own memory.** A build with no allocator can still have a
linear drive: the stub tells you the size and you hand a buffer over.

```c
static unsigned char mem[1 << 20];          /* any memory that outlives the scan */
rx_<set>_scanner_t sc;
size_t need = <find>_cache_bytes(len);      /* 0: this scan needs none */
<find>_init(&sc, input, len, 0);
if (need && need <= sizeof mem)
    <find>_set_cache(&sc, mem, sizeof mem);
/* ... drive <find> as usual, then <find>_free(&sc) ... */
```

- `<find>_cache_bytes(len)` is the size the stub would allocate itself, for an
  input of `len` bytes. It is 0 when the scan needs no buffer: the set has no
  answer cache, the input is too long for one, or the build is
  `wasm_format: component`, whose regexp component keeps its own. The pair
  exists for every set with `find`, so the same source compiles against any
  set and either output kind.
- `<find>_set_cache` goes after `<find>_init` and before the first `<find>`. It
  returns 0 (also when no buffer is needed, and then `buf` is not used),
  `RX_ERR_RANGE` when `bytes` is below what the input needs, or
  `RX_ERR_NULL_ARG`; on an error the scanner is unchanged. A cache the
  scanner allocated itself is freed and replaced by yours.
- The buffer is yours: `<find>_free` never frees it, and `<find>_init` forgets
  it, so a restarted scan hands it over again. One buffer serves ONE scanner at
  a time. Any alignment works.

Memory: about 4 bytes per set member per input byte, up to the 64 MiB point
where the cache switches to checkpoints and grows with the square root of the
input instead.

**A `-nostdlib` build must pass `-DRX_SET_CACHE=0`.** The preprocessor cannot see
link flags. `-nostdlib` removes libc from the *link*, not `<stdlib.h>` from the
include path, and a wasi-sdk clang — the only one carrying a `wasm32-wasi`
sysroot — always finds that header. So `__has_include` says yes, the stub
references `malloc` and `free`, and the link fails on undefined symbols. The
define is what tells it what the link flags already decided; every `-nostdlib`
command line in this document carries it.

**Your build decides this, not your source.** The same file, compiled two ways,
gives identical answers at different speeds. If an overlapping scan is slower
than you expect, check which of the two you got.

`<find>_init` only writes the struct, so a scanner that owns a cache and is
initialised again without `<find>_free` leaks it: call `<find>_free` first,
whether or not a cache is in play. A second `<find>_free` is a no-op.

### When the answer cache is allocated

With the allocator, the scanner holds the cache's 48-byte header alone — inside
the struct, `cache_hdr` — until the drive asks for the region, at the call
where it would sweep, which most drives never reach. `<find>` then `malloc`s it;
when a split member's program sweep part makes the region too large and that
`malloc` returns `NULL`, it retries with the cache's part alone (the split
member then searches on its own), and a `malloc` that returns `NULL` for that
too leaves the scan walking, with the same answers, slower. A buffer handed
over with `<find>_set_cache` is whole from the start.

### The overlapping answer cache's header

An `overlapping: true` set's `find` reads a caller-owned region — the answer
cache — and returns a distinct **`-4`** when its header contradicts itself: a
stride below 1, or a layout that is not one a sweep would have written. Like the
out-of-memory sentinel it means UNKNOWN, not finished: the drive stopped without
knowing what remained.

The generated code cannot produce it. `init` sizes the region and writes the
stride from one formula, so seeing this means the descriptor was built by hand,
or one region was shared between two scanners.

`<find>` returns **`RX_ERR_MALFORMED_CACHE`** (`-4`). Test the status EXACTLY:
a plain `< 0` check reports "unknown" as a confident "no".

### A scan that goes backwards

Within one scan the offset must never go backwards. The scanner only moves
forward, so it never does; a caller driving the raw ABI must hold to the same
rule, on every set. A backwards offset is unsupported and may lose matches.
Detection is best effort, with no guarantee: the engine notices only once an
overlapping set's answer cache has engaged and a position falls below where it
was built, and then `<find>` returns **`RX_ERR_OUT_OF_ORDER`** (`-6`). Anywhere
else it goes undetected.
