# Set Composition

Set composition lets you compile multiple regexp patterns into a single
multi-pattern matcher that scans the input once and reports all matches with
their positions and pattern IDs.

## When to use set composition

| Situation | Recommendation |
|---|---|
| Scanning text for any of N patterns, with positions (WAF, secret scanning, log analysis) | Declare `find` |
| "Is anything in here at all?" | Declare `scan_any` — it returns a matching pattern id, or `-1`; test the sign |
| "Which patterns appear somewhere?" | Declare `scan_all` |
| Classifying whole inputs by which pattern they match (URL validation, SQL type detection) | Declare `match_any` or `match_all` |
| 1–3 patterns, simple scan | Individual `find_func` exports are sufficient |
| N > 4 patterns, same corpus scanned repeatedly | Set composition pays off |

## Pipeline overview

```
patterns: [p1, p2, ..., pN]
            │
            ▼
    analyzePattern()       ← split each pattern at its mandatory literal
            │
            ▼
    bucketByLiteral()      ← group patterns sharing the same mandatory literal
            │
            ▼
    binPack()              ← merge compatible suffix DFAs within each bucket
            │
            ▼
    chooseLiteralFrontend() ← Teddy (≤16), AC (17+, downgrades to scalar
                               past a node-count cap), or Shufti (density/
                               hint-selected prefilter over the scalar path)
            │
            ▼
    assembleModuleWithSets() ← emit WASM: DFA tables, per-capability bodies,
                               plus a second anchored packing when a match_*
                               capability is declared
```

Everything above is the NON-anchored pipeline. The anchored capabilities get
their own packing over the full patterns — see
[below](#the-anchored-capabilities-use-their-own-automata) for why they have
to.

## The five capabilities

A set declares which questions it needs answered, and the compiler emits only
the machinery those questions require. The **key** names the capability; the
**value** is the WASM export / generated-function name you choose.

```yaml
patterns:
  - name: aws_key          # name: required to select it by name from a set
    regexp: 'AKIA[0-9A-Z]{16}'
  - name: github_pat
    regexp: 'ghp_[0-9a-zA-Z]{36}'

sets:
  - name: secret_scanner
    # ---- anchored: the match must span the WHOLE input (0..len) ----
    match_any:  which_secret     # -> one pattern id, or none
    match_all:  all_secret_kinds # -> every matching pattern id
    # ---- non-anchored: each takes an `offset` ----
    scan_any:   first_secret     # -> one pattern id, or none
    scan_all:   secret_kinds     # -> every pattern matching somewhere
    find:       scan_secrets     # -> the matches at the next matching position
    overlapping: false           # optional; see "Overlap policy" below
    hints:      [batch-find]     # optional; work several positions ahead per call
    patterns:   all
    emit_name_map: true
```

The grid: `match_*` is anchored, `scan_*` is not; `_any` is one arbitrary
matching pattern, `_all` is every matching pattern. `find` is the only
capability that reports positions and extents.

### Members: top-level patterns and the set's own regexps

A set's members come from two keys, and it needs at least one member from the
two together:

- **`patterns:`** selects entries of the top-level `patterns:` list: `all`
  (every top-level pattern, named or not), or a list of their `name:` values.
  An entry there is a PATTERN — a regexp plus optional metadata (a name, its
  own exports, mode keys, hints).
- **`regexps:`** lists bare regexps that belong to this set alone. Nothing
  outside the set sees them: `patterns: all` in another set never includes
  them. They take the set's own `unicode:` and `hints:`.

Any regexp, a set's own included, can use a named top-level pattern through a
[reference](references.md), `(?&name)`. A pattern that exists only to be
referenced is still a top-level pattern, so `patterns: all` holds it as a
member: list the names instead when the config has such pieces.

```yaml
patterns:
  - name: aws_key
    regexp: 'AKIA[0-9A-Z]{16}'

sets:
  - name: secrets
    find: scan_secrets
    patterns: [aws_key]
    regexps: ['xox[baprs]-[0-9A-Za-z-]{10,48}']
  - name: log_levels             # no top-level patterns needed at all
    match_any: level_of
    regexps: ['ERROR', 'WARN', 'INFO']
```

A config whose every regexp is inline needs no top-level `patterns:`; a config
with no regexp anywhere is a load error.

**Equivalent members are a load error.** Two members of one set that compile
to the same program — selected by name, through `all`, or inline — are refused
with a message naming both: `set "levels": regexp 'ERROR' and regexp
'(?:ERROR)' are equivalent`. Capture groups do not count, since a set reports
group 0 only. Identical programs give identical answers on every input, so the
check never refuses two regexps a set could tell apart; it does not catch every
pair that matches alike (`a+` and `aa*` compile differently). Top-level
patterns are not checked against each other outside a set.

At least one capability must be declared. Every capability value must be a
valid identifier in all six stub languages (see
[cli.md](cli.md#export-name-rules)).

> **Retired keys — all load errors, none silent.** Config parsing is strict, so
> a retired key fails as a line-numbered unknown-field error.
>
> - **`match:` and `scan:`** are gone. `match_any(...) >= 0` is exactly what
>   `match` returned and `scan_any(...) >= 0` what `scan` returned, and the
>   redundancy measured at 1-3% of module size. Dropping the KEYS was the
>   point: keeping `match:` with `match_any` semantics would leave every
>   existing config compiling while its callers silently switched from reading
>   0/1 to reading an id — and id 0 would read as "no match". A removed key
>   fails at build; a redefined one fails in production.
> - **`find_batch:`** is gone. Batching is a property of `find` now, requested
>   with `hints: [batch-find]`. The two were never distinguishable at the API
>   level — same matches, same order, cursor and gate array stub-owned — and
>   the only caller-visible difference is how much work one host crossing does.
>   That is a parameter, not a name.
> - **`find_any`, `find_all`, `batch_size`** were retired earlier and stay so.

### Sets under `wasm_format: component`

Everything below describes the module format's ABI and stubs. A component build
supports every capability, with the same generated API in Rust and C — the
differences are in the interface, not in what you call:

| | module | component |
|---|---|---|
| `match_all` / `scan_all` | an i64 bitmask, or a count plus a caller-owned bitmap | `list<u32>` of pattern ids, ascending |
| `find` | a caller-owned scanner plus the gate array below | a `resource`: the state lives inside the regexp component behind a handle |
| `<find>_free` in C | frees the scanner's answer cache, if it owns one | MANDATORY — it drops the handle |
| `hints: [batch-find]` | a second entry point | refused at load |
| `overlapping: true` answer cache | read by both find entries; every generated stub hands one over, allocating the region only when the drive asks for it | its header handed over by the `find` resource's constructor, the region reserved by `next` when the drive asks for it, and freed with the handle |

See [component.md](component.md#sets).

### Set names

A set's `name:` is yours, and so are the symbols derived from it —
`<SET>_PATTERN_COUNT`, `<SET>_ID_SPACE`, `rx_<set>_scanner_t`,
`<Set>PatternCount`, and the `emit_name_map` lookup `<set>_pattern_name` —
which `namespace:` does not prefix. Two stubs generated
into one package, or included in one C translation unit, therefore need distinct
set names. Choosing them is up to you, as it is for func and capability names.

### What "anchored" means here

`match_any` and `match_all` require **full consumption**: the pattern
must match from position 0 to `len`, i.e. `\A(?:p)\z`. A pattern matching a
proper prefix does not count. This is the same rule the single-pattern
`match_func` has always used.

### The range of `offset`

Valid values are `0 <= offset <= len`. `offset == len` is a **real position and
is evaluated**: end-anchored patterns (`…$`, `…\z`) and empty-matchable ones can
match there. `offset > len` yields the capability's "nothing" result —
`scan_any` −1, `scan_all` no ids, `find` 0, a batching `find` a finished cursor
with count 0 — rather than being an error or wrapping around.

`ptr`/`len` always describe the **whole** input; `offset` bounds only the
search.
That is what lets `^`, `\A`, `\b` and `(?m:^)` judge their real neighbours when
you resume a scan mid-input, instead of treating `from` as a new start of text.

**Within one scan the offset must never go backwards.** Every generated iterator
only moves forward; a caller driving the raw ABI must too, on every set, cache or
no cache. A backwards offset is unsupported and may lose matches. Detection is
best effort, with no guarantee: only an overlapping set whose answer cache has
engaged notices, and then `find` reports `out-of-order` (`-6`) — see
[wasm.md](wasm.md#the-overlapping-answer-cache). Anywhere else it goes
undetected.

### `find` — the positional capability

```
find(input, from) -> the matches at the FIRST position at or after `from`
                     where anything in the set matches
```

Two invariants make this easy to consume:

- **every match returned by one call shares the same start** — that position is
  the answer to "where", so there is no separate locate step;
- the return value is the **total** number of matches at that position, which
  can exceed the buffer capacity; the buffer takes what fits.

Iterating is therefore "call, use, resume at `start + 1`". The generated stubs
do exactly that and hand you one match at a time.

The buffer that holds one position's matches is `<SET>_PATTERN_COUNT` tuples,
the exact worst case for a single start, and every stub sizes it that way.

**C is fill-and-count rather than an iterator**, because C has no iterator
protocol and the raw ABI already fills a buffer and returns a count — which is
also the C idiom (`read`, `getdents`, `recv`):

```c
rx_set_match_t buf[SECRET_SCANNER_PATTERN_COUNT];
rx_secret_scanner_scanner_t sc;
if (scan_secrets_init(&sc, input, len, 0) != 0) { /* RX_ERR_* */ }
for (int n; (n = scan_secrets(&sc, buf, SECRET_SCANNER_PATTERN_COUNT)) > 0; )
    for (int i = 0; i < n; i++) { /* buf[i] */ }
scan_secrets_free(&sc);
```

`cap` must be at least `<SET>_PATTERN_COUNT` — every pattern can report once at
one position — and a smaller `cap` is `RX_ERR_RANGE`, with nothing written and
the scan not advanced.

That last call frees an overlapping scanner's answer cache under `wasm_format:
module` — on any other set the scanner holds nothing that needs releasing — and
it is MANDATORY for `wasm_format: component`, where the scan's state lives inside the regexp
component behind a handle. It is emitted in both, so one source compiles against
either.

The scanner holds the INPUT as well as the position: the input never changes
during a scan while the position changes every step, so remembering the
position and taking the input on every step was backwards — and it let a caller
pass a DIFFERENT buffer on a later step with the stored position silently
indexing into it.

The return is the position's TOTAL, which may exceed `cap`: the call is
transactional, so it writes `min(total, cap)`, records no gate and does not
advance, and `n > cap` means "grow and call again, same position". Sizing `cap`
at `<SET>_PATTERN_COUNT` makes overflow impossible. Everywhere else the buffer
stays stub-owned and invisible.

The order of the matches *within* one call is unspecified — not by pattern id,
not by extent, not stable across compiler versions. Sort what you collect if
you need a specific order.

### Batching — the same matches, several positions per call

```yaml
sets:
  - name: secret_scanner
    find:  scan_secrets
    hints: [batch-find]
```

`find` returns one position per call, which is the right shape for a caller who
may stop early: nothing is computed for matches you never ask for. That costs
one host-boundary crossing per position, and on a dense input the crossings
dominate.

`batch-find` makes the opposite trade. One call fills a buffer with the matches
of as many CONSECUTIVE positions as fit, so a caller who intends to consume
everything crosses the boundary once per bufferful. It reports exactly the same
matches, in the same order, under the same overlap policy.

**It is a hint, not a capability, and that is the point.** The two shapes were
never distinguishable at the API level — same matches, same order, and the
cursor and gate array are stub-owned and invisible. The only caller-visible
difference is how much work one host crossing does, and therefore what you have
paid for if you stop early. That is a parameter, not a name: a second function
called `find_batch` reads as "same thing, fewer calls", which invites it as the
default, and it is the wrong default for any scan that stops early.

**It costs module size, which is why it is opt-in.** A batching set emits a
second entry point alongside `find`, plus the cursor and resume loop. Both are
driven by ONE shared per-position worker, so the bucket code is not duplicated.

**Only JavaScript and TypeScript expose it.** Batching amortises host-boundary
crossings and nothing else — measurement compares `find` and a batched find
within 12.3% of each other in fuel, with `find` the CHEAPER one in-wasm, while
they differ 45x-76x in wall clock. C, Go, Rust and AssemblyScript are compiled
to wasm and merged, so their call into the module is a direct call inside one
module and there is no boundary to amortise. In those four the hint changes
nothing about the generated API; in JS/TS it adds an optional `batchSize`
parameter to `find` and a `<set>BatchMaxSize` constant:

```ts
// without the hint — no batchSize parameter at all, so TypeScript rejects
// find(input, 0, 64) at build time and no runtime check is needed
export function* scan_secrets(input, offset?): Generator<SetMatch>

// with hints: [batch-find]
export const secretScannerBatchMaxSize: number;
export function* scan_secrets(input, offset?, batchSize?): Generator<SetMatch>
```

`batchSize` sizes a batch of POSITIONS to work ahead, clamped into
`[1, <set>BatchMaxSize]`. The limit is the cursor layout rather than a policy,
and never binds in practice — 524,287 tuples is a 6 MB buffer.

**On an `overlapping: true` set every generated stub also reserves an answer
cache** for the duration of one scan:

| patterns | input | region |
|---|---|---|
| 3 patterns | 100 KB | 1.6 MiB |
| 3 patterns | 10 MB | 143 KiB |
| 32 patterns | 100 KB | 12.9 MiB |
| 32 patterns | 10 MB | 2.7 MiB |

Up to a 64 MiB budget the region is linear in the input — one block holding
every answer — and above it the region is the SQUARE ROOT of the input length,
because the cache then stores periodic column snapshots rather than every match
and rebuilds one block at a time. Every position is swept at most twice, so the
drive stays linear. Below a 64 MiB budget the stride covers the whole input,
which is one block and behaves exactly as storing everything did; above it the
stride drops and the region shrinks to its square root.

**Your stub does this for you.** It is generated with the sweep column's width
baked in — that number comes from the compiler, not from your config — and sizes
and seeds the region at construction. A C consumer is the one exception: the
header needs no libc, so it allocates the cache only where `<stdlib.h>` can be
included, and a build without it walks unless the caller hands a buffer over
with `<find>_set_cache` (sized by `<find>_cache_bytes`; see
[c-api.md](c-api.md#the-overlapping-answer-cache)). A `-nostdlib` build that
still has a sysroot on its include path must pass `-DRX_SET_CACHE=0`, or supply
`malloc` and `free`: the header then finds `<stdlib.h>`, but nothing links
against it. See
[wasm.md](wasm.md#the-overlapping-answer-cache) for the arithmetic and the
header layout if you are driving the raw ABI.

It is a reservation, not a cost: the sweep described under "Overlap policy" runs
only when the drive proves expensive, and on the scans where the walk is already
fast the memory is never touched. What it buys, when it does run, is the
difference between a linear drive and a quadratic one on unbounded-tail
patterns. Sets without `overlapping: true` reserve none of this.

#### The cursor

The cursor is one `i64`, and it is **opaque**: the stub passes back the value
the previous call returned, unchanged. A first call passes `offset << 32`. Only
two things about it are public, and only a direct WASM caller ever sees them:

| field | meaning |
|---|---|
| bits 63..32 | `0xFFFFFFFF` means the scan is finished — otherwise this is internal |
| low count bits | `count` — how many tuples of the buffer are valid |

The done flag arrives on the **same call that delivers the final matches**, so
a finished scan costs no extra call. `count` is needed alongside it because the
last call is normally a partial fill and the buffer is reused: the slots past
`count` still hold tuples from the previous call.

`0xFFFFFFFF` rather than `0` is the sentinel because **0 is a legal resume
position** — a first call whose buffer fills on the matches at position 0 must
resume at 0.

### Overlap policy

By default a set's `find` is **per-pattern non-overlapping**: each pattern
reports its matches the way Go's `FindAllIndex` does, independently of the
others. `[a-z]+X` on `"abcX foo"` reports `0-4` once, not `0-4 1-4 2-4`.

```yaml
sets:
  - name: s
    find: scan_all_positions
    overlapping: true      # every start position, no filtering
```

`overlapping: true` opts into the full enumeration: for every start position,
every pattern matching exactly there. It is the right choice when you genuinely
want to see every possible match rather than a non-overlapping selection, and
it is measurably faster to *emit* (no gating code at all) — but on greedy or
unbounded-tail patterns it is quadratic in the input, because every start runs
a DFA to its own extent. The default exists to avoid that.

The answer cache removes most of that quadratic cost, with or without
`hints: [batch-find]`. Either find entry can be handed a scratch region, and it will
use it if — and only if — the drive turns out to be expensive: it walks,
counting the bytes it has covered — the extent it matched, plus how far each
call's walk actually ran — and once that exceeds a sixteenth of what a backward
sweep would cost, plus a fixed allowance for starting one, it sweeps the rest of
the input in one pass and answers the remaining calls out of the result. A
sixteenth, not all: at the full cost a wide set walked up to two sweeps' worth
first, quadratically up to that point (96 members over `a`×N switched only at
16 KB, 281,595 instructions per byte; now 108,705 from 2 KB), while
match-heavy drives moved −36% to +2.3%. Ordinary text does NOT always stay
under the line: a SMALL set (under 32 cells) whose members walk word classes —
`{[a-z]+ing\b, [a-z]+ed\b, \w+@\w+\.com}` — crosses it on word-heavy text, and
there the sweep measured 5% to 49% dearer than walking (English prose 734 vs
616 instructions per byte, random words 834-1110 vs 746-803). Raising the line
fixes that and makes match-dense and hostile drives dearer instead (+12% to
+83% measured), so it stays. A drive whose walk would have ended just past the
line pays a sweep it did not need. The allowance —
eight bytes of sweeping at the FULL rate — is what keeps an input of a few
bytes on the walk, where starting a sweep costs more than the whole walk does;
on inputs of 13-19 bytes with many matches the line can be crossed, and there
the sweep measured between 8% cheaper and 12% dearer than walking. A scan the walk handles cheaply never sweeps and
costs exactly what it did before.

The sweep needs an automaton over the set's members. A set that packs into
one fallback bucket is swept over that bucket's own tables. Any other set —
literal buckets, several buckets — is swept over a **whole-set automaton**:
every member's full pattern merged, compiled beside the buckets the walk
keeps, and read by the sweep alone. The whole-set automaton is built only when
a drive can have arbitrarily many walks alive at once — some input of the form
`W`×N starts a walk every few bytes that is still going at the end, as `foo\w+`
over `foo`×N does, where `union[ \t]+[a-z]{3}` can match unboundedly long but
no match holds the start of another — since otherwise every drive is linear
already, and within these limits: at most `max_dfa_states` states and a
projected column of at most 16,383 cells. A member the automaton cannot answer
for exactly — a Backtracking or non-greedy member — is not a limit on the set:
it is split out (see "Members that are not provably linear" below), the members
kept keep the cache, and
the split member gets a **program sweep** of its own. The member count is no limit: a cache row holds one bit per
member, an i32 to 32 members, an i64 to 64 and a bitmap of 64-bit words above,
so a set past 32 members pays a wider row — about 4 bytes per member per input
byte, up to the 64 MiB point where the cache switches to checkpoints — and a
larger module (+31-40% measured on 40-128 members). A set of up to 32 members
compiles exactly as before. `\b`, `\B`, `(?m:^)` and
`(?m:$)` are supported, with one exception: in a set of several members, a
member whose word-boundary accept must win over a later match of the same
member gets no whole-set automaton. The sweep answers such a set exactly as
the walk does, only slower. In the example configs, the SQL validator's
four members give a 139-state automaton, the secret scanner's ten give 358,
and the URL guard's twenty-two, four of them with `\b`, give 620.

Both halves of that count are needed. Matched extent alone cannot see a pattern
whose walk is long and whose match is short or empty — `(?:a*b)?` over a run of
`a`s runs to the end of the input from every start and reports a zero-length
match at each, so a counter watching only what it delivered stays at zero while
the drive is quadratic.

**The program sweep** answers for a split member the way the cache answers for
the rest: one backward pass over the member's own compiled program, one column
per position, holding for every start the end of the member's leftmost-first
match there — the per-position answer the overlapping `find` needs, which the
member's own search can only give by walking from each start. It runs only once
the member's searches have walked more than `4 × len + 64` bytes in the drive
(in Unicode mode `k × len + 64`, where k is the sweep's estimated cost per
input byte counted in walked bytes: a lowered class makes the sweep thousands of
times dearer per byte, and it must not be bought before the walks have spent
as much), so ordinary text pays for the counter alone; its answers live at the end of
the same caller's region, after the cache, checkpointed exactly as the cache is. It
supports every assertion (`\b`, `\B`, `^`, `$`, `(?m)`) and zero-width cycles.
Measured over `{foo\w+, a[a-z]*?z}` and `a`×N + `z`: 131,456 → 795
instructions per byte; with `(?:a|b)*a(?:a|b){12}c`, a Backtracking member,
124,939 → 1,052. A member whose program has more than 4,096 roots (consuming
instructions, together with the set's other swept members) or whose closures
exceed 65,536 items keeps its ordinary search.

EVERY generated stub reserves that region for you and sizes it from the input,
whether or not the set carries the batching hint; a caller driving the raw ABI
opts in by passing a region in the scratch descriptor (see "The overlapping
answer cache" in [wasm.md](wasm.md)). A STANDALONE module whose caller passes
none uses a region of its own, so a raw caller of a module loaded directly gets
the linear drive too. It is optional everywhere, and declining it — or offering
too little — changes the speed and never the answer.

The one exception is C, which is the only target whose allocator lives outside
the toolchain's output: the header enables the cache where `<stdlib.h>` exists
and declines it in a freestanding build. See [c-api.md](c-api.md).

`overlapping` affects `find` and nothing else. On a set without it the key is
silently ignored — there is no find body for it to select, so it has no
effect.

The empty-match rule follows Go's: after a match ending at `e` the next match
may start at `e`, except an empty match exactly at `e` is skipped; after an
empty match at `e` the search resumes past it. In byte mode we advance by one
**byte** where Go advances by one rune — the same byte-orientation the
single-pattern stub iterators document. In Unicode mode the answers are Go's:
see below.

### Sets in Unicode mode

A set runs in one mode, byte or Unicode, decided by its members and its own
`unicode:` key — the rule is in [cli.md](cli.md#unicode--codepoint-mode). In
Unicode mode every capability answers as Go does over valid UTF-8: no match
starts, and no empty match is reported, inside a character, so `x*` over
`"é"` reports `[0,0)` and `[2,2)` and never `[1,1)`, and `\B` — the one
assertion that holds between two bytes of a character — counts only where a
character starts. An `offset` inside a character is read as the start of the
next one. This holds for every capability, both `find` policies, the batch
entry and the answer cache. An invalid byte matches nothing (see
[engines.md](engines.md#unicode-mode)).

The rule costs nothing for a set whose members cannot match empty, which is
nearly every set: a match that consumes a byte begins with an ASCII or a lead
byte, never inside a character. A set with a member that can match empty
checks, at each candidate position of that member's bucket, whether the
position is inside a character — one byte load and compare where it is not.

`max_dfa_states`, the state limit of every automaton — a set member's and a
bucket's included — is 16,384 by default in Unicode mode (1,024 in byte
mode): a lowered Unicode class costs hundreds of states, and a member over the
limit runs on Backtracking, which measured up to 57 times dearer on
mixed-script text — see [cli.md](cli.md#unicode--codepoint-mode). A member's
automaton is BUILT up to the same limit, so a member that fits it gets its DFA:
`.{0,870}` (6,961 states) used to stop at a fixed 2,048, and with its
Backtracking program over 20,000 instructions the set compiled without it.

### Streaming sets

`streaming:` on a set turns EVERY capability it declares into a stream
([streaming.md](streaming.md)): the input is pushed in chunks, and the set
answers as it reads them.

- `scan_any` / `scan_all` answer each member as it is FOUND — from the push
  that found it — and the stream is COMPLETE once every member was found
  (`scan_all`) or one was (`scan_any`). `scan_any`'s id is the first member
  found, which can depend on where the input was cut.
- `match_any` / `match_all` answer after `finish`, and are COMPLETE as soon as
  no member can match the whole input any more.
- `find` gives every member's matches, each member's in input order (Go's
  `FindAll`), and the ORDER BETWEEN MEMBERS UNSPECIFIED: a member's match at
  offset 900 may come before another member's at offset 100. There is no gate
  array; with `batch: true` on the set the stream can be opened with a batch
  size, how many matches the stub takes from the module in one call
  ([streaming.md](streaming.md#several-results-per-call-batch-true)).
- `find` with `overlapping: true` gives what the whole-input overlapping
  `find` gives — every member's match at every start — in NO order, not even
  per member: each result comes once it is decided, so a long match from an
  early start comes after the short ones that began behind it. A member whose
  match can grow without bound (`b+`, `[a-z]+`) keeps every start it may still
  match from PENDING, 16 bytes each, and needs `max_input_buffer:`, the cap on
  them; past it the stream dies with the pending-starts-cap error
  ([streaming.md](streaming.md#overlapping-sets-pending-starts) says how to
  size it).

Internally a streaming set's `find` steps its members together, in as few
combined automata (PRODUCTS) as fit two limits: `max_states`, and 65,536
operations, a fixed limit on one product's code (below). A member runs on its
own, side by side with them, when its read-past is unbounded (it needs
`max_input_buffer`), when it can match the empty string in Unicode mode, or
when its own combined form is over either limit. Each automaton reads at most
4 KiB ahead of the one furthest behind; the full `--verbose` report shows the
split. An overlapping set's `find` is instead ONE
automaton per member, each started at every byte a member can begin on and
all stepped together.
`hints: [batch-find]` and the `prefer-*` hints are load errors on a streaming
set.

The OPERATIONS limit has no setting. It counts the code of a product's distinct
transitions: 1 for each register set, 4 for each match written.
Members that can begin a match at almost any byte and need a few more to
decide it (`\w+@\w|\w`, `[^@][^\n]\d.`, `0x[0-9a-f]{1,4}h|0`) multiply each
other's transitions: eleven such patterns in one product made a function of
8.2 MB, over WebAssembly's limit of 7,654,321 bytes, and a module of 5 MB took
wasmtime more than 8 GB of memory to compile. Such a set is split into several
products instead. No answer changes; every byte is then read once per product,
so the set's `find` costs more fuel than one product would, and is still
cheaper than its members side by side. Ordinary sets stay far under the limit:
of some 300 WAF rule sets the largest takes 6,997 operations, and 22 Latin
alphabets in one Unicode-mode set 17,942. A set near the limit is still a large
module to load: the eleven patterns above compile to 1.6 MB, which wasmtime 49
compiles in 20 s with 3.5 GB of memory, and Node loads a 5 MB one in 21 ms.
Where that is too much, put such patterns in separate sets.

## The gate array

The default (non-overlapping) `find` needs to remember, per pattern, where that
pattern may match again. That state lives in a **caller-owned array**, not
inside the module:

```
find(ptr, len, from, scratch_ptr, out_ptr, out_cap) -> i32
```

`scratch_ptr` points at a four-word DESCRIPTOR holding a magic word, the gate
array's address and the overlapping answer cache (or 0). The gate array is
still the caller's and still zeroed to start a drive; what changed is that its
address travels inside a descriptor, so the cache has somewhere to travel with
it. See [wasm.md](wasm.md#the-scratch-descriptor) — and note that a caller
passing a bare gate pointer now traps immediately rather than reading `gate[0]`
as an address.

The parameter is present for **every** `find`, `overlapping: true` included —
see the end of this section for what the overlapping body keeps there instead
of gates. One signature, whatever the patterns turn out to compile to.

- the descriptor's `gate_ptr` points at `id_space_size` u32s in the caller's memory — the array
  is indexed by global pattern id, so it is sized from the id space and not
  from the pattern count (see the constants table below).
- **All zeros means a clean scan.** That is the only operation a caller ever
  performs on it: the encoding is opaque and will change.
- WASM reads and writes it. Zeroing it restarts a scan; keeping it across calls
  continues one. One exception: a raw caller of a **standalone** module that
  hands no search state over (a stub always does) is served from the module's
  own state, which takes the same text address, length and gate array with a
  larger `from` as a continuation whatever the array holds. A new text written
  into the same buffer must then start at an offset no greater than the
  previous drive's last `from` (0 always works), or use another gate array or
  text address; see [wasm.md](wasm.md) "Handing the block over".
- An **overflowing call reports no match as delivered** — if the return value
  exceeds `out_cap`, no gate is recorded for the position, so growing the
  buffer and calling again with the same `from` returns the same total and the
  same matches. The guarantee is on the **answer**, not on the bytes: a call on
  a fresh array may still write *eliminations* into it first (a pattern that
  matches nowhere at or after `from` is gated out once, up front, instead of
  being re-tested at every position). An eliminated pattern cannot match, so no
  answer changes — but do not compare the array byte-for-byte and expect it to
  be untouched. The same applies to an `out_cap = 0` size probe.

The generated stubs own the gate array on your behalf; it never appears in
their public surface. Only a direct WASM caller sees it.

Keeping the state visible is what makes `find` resumable at *any* index: an
array held inside the module would silently carry gates from an earlier scan
into a caller that meant to start fresh.

With `overlapping: true` the array is still there and still zeroed the same
way, but nothing in it is a gate. That body reports every match at every start
position, so it retires nothing. It uses the array for the one other thing a
caller-owned, per-drive allocation is good for: remembering, across the calls
of one drive, which patterns were shown to match **nowhere** at or after the
drive's first `from`. Computing that once retires a pattern whose automaton
never dies — the shape that otherwise makes a single overlapping call
quadratic in the input — from every position at once.

So the rule is the same in both modes and needs no `overlapping`-dependent
code: allocate `id_space_size` u32s, zero them to begin a drive, pass the
pointer, never read them.

A batching `find` carries the same gate array in both modes. It
differs in one respect, and only internally: it records gates for the matches
it DELIVERED rather than only for a position that fitted whole.
That is what lets it resume inside a split position — the patterns already
handed to you are gated out, so re-entering the position yields exactly the
remainder. Callers see no difference; `find`'s transactional rule above is
unchanged.

## What each capability costs

Only `find` reports extents, and only it needs the machinery to resolve them.
Declaring less emits less:

| capability | literal frontend | backward prefix DFA | per-pattern extents | output |
|---|---|---|---|---|
| `match_any`, `match_all` | ✗ | ✗ | ✗ | id / bitmask |
| `scan_any`, `scan_all` | ✓ | ✓ | ✗ | id / bitmask |
| `find` | ✓ | ✓ | ✓ | tuples (+ gates by default) |

A set that does not declare `find` emits no tuple-writing suffix functions at
all — just the DFA tables, which the cheap bitmask probes share. An
anchored-only set additionally emits no literal frontend and no scan buckets:
the anchored pair has a packing of its own, so the packed-pair/Teddy/AC/Shufti
tables, the skip loop and the buckets' DFA tables could never be read, and
the full report gives `"frontend": "none"` and no buckets for it. The
`match_any`-only SQL validator example is 6,204 bytes (40,775 when it still
carried them).

Measured on a 100KB no-match corpus with eight literal-prefixed patterns:
`match_any`/`match_all` 84 fuel, `scan_all` 219K, `find` 219K. The anchored trio dies within a byte or two of position 0;
the scan trio is frontend-bound, like `find`, because it shares `find`'s
frontend. (An earlier draft gave the scan trio a scalar position-by-position
scan instead, and measured 17x worse — the literal frontend is what makes
these cheap, not the absence of extent tracking.)

A record that DOES keep the anchored pair walking — an input that is one long
match — is walked four bytes per loop trip while four are left, the bounds
test and the advance paid once per four transitions: `match_any` over 8 KB of
an `overlap-shape-3` match 196,630 → 145,434 fuel (−26%), no set slower.

Do not use `scan_any` as a locate step for `find` — calling both at the same
position duplicates one position's work. Pick one.

## Members that are not provably linear

A set's non-anchored bodies try candidate positions one at a time, and some
member shapes make that **quadratic** on a long run of bytes that keeps an
attempt alive without matching — `[a-z]+@example\.com` over one long word,
`a+b` over `a`×N, `foo[a-z]+bar` over `foo`×N. At 64 KB that is tens of
billions of instructions for one drive. The single-pattern find solves the
same problem with a second, linear find (see
[engines.md](engines.md#which-find-a-pattern-gets-linear-on-every-input)); a
set applies the same machinery per member.

A member is **provably linear** in a set when a failed attempt walks a bounded
number of bytes (no reachable cycle on which a walk keeps going without
accepting — `ERROR`, `AKIA[A-Z0-9]{16}`, `[a-z]{4}[0-9]{3}`), or when it sits in
a literal bucket and the part after its literal cannot read that literal
without accepting (`KEY="[a-z0-9]+"`, `union[ \t]+k00\w+`): a walk then never
runs past the next occurrence without having matched. An accept that an
empty-width assertion conditions counts only where its condition can hold — a
loop that can only end where the assertion holds is linear (`\bfoo\w*\b`), one
that can fail at a byte it does not like is not (`[a-z]+X\b`) — and the
literal clause does not speak for a member with an assertion.

Members linear on their own can still walk too far TOGETHER: members that share
a literal bucket walk one merged automaton, so `foo\w+` keeps the walk going
over `foo`×N long after `foo[0-9]` is dead. Such a bucket stops a walk as soon
as no member still wanted — not gated out, not already recorded — can accept.
A bucket of more than 32 members (a sparse bucket, see "Bin-packing and merge
constraints") cannot tell that,
so where one of its members can keep a walk going across unboundedly many
candidates, gated `find` counts instead: per candidate whose walk ran past 32
bytes, the bytes it walked past the farthest end it delivered (so a member that
matches at every candidate, `foo` beside `foo\w+`, cannot hide the walk). Past
`4 × progress + 64` the call — and the rest of the drive — goes to a copy of the
set compiled beside it with those members split out. The count lasts the drive
when the caller passes the set's search blocks (every generated stub does), and
it works beside other split members and in batching sets.
A set whose members are all provably linear otherwise compiles exactly as
before. When one is not:

| Capability | What the set does |
|---|---|
| `find`, default (gated) | the members that are not provably linear are **split out**: each is served by its own linear search, and `find` merges their answers with the buckets' |
| `find`, `overlapping: true`, answer cache available | an **in-call counter**: once the call's walks have cost what the answer cache's sweep would, the call sweeps and answers from the cache — the between-calls trigger alone cannot fire inside the ONE call a no-match input makes. And a **no-cache companion**: the same set with those members split out, compiled beside it and never exported, to which `find` and its batch entry hand a drive with no usable cache — none offered (a raw caller of a merged build, a C build with `-DRX_SET_CACHE=0`, a component whose region was declined) or one the sweep refuses. A batch drive whose cache is refused part-way changes over at the next position boundary. The companion carries no second copy of a table the set already emitted: a bucket table, or a split member's passes, whose bytes at the first copy's address would be the same is named at that address (url-guard as an overlapping set 1,753,575 → 1,021,772 bytes) |
| `find`, `overlapping: true`, no answer cache for this set | split out, as for gated `find`. The members kept become an internal set of their own, never exported, that the merge reads for the buckets' part — so when THEY qualify for the answer cache, the drive keeps it (`{foo\w+, a[a-z]*?z}` over `foo`×N: 90,354 → 542 instructions per byte), and the split members get the program sweep (see "Overlap policy") |
| `scan_any`, `scan_all`, literal frontend | a **work counter** over the probes' walks — the single-pattern rule: only a walk that recorded nothing new and walked more than 32 bytes is charged, the budget `4 × bytes advanced + 64` is checked before the walk is added, and the probe's hits are recorded first — that hands the call to a start-anywhere union automaton over the set |
| `scan_any`, `scan_all`, where no union automaton can be built | split out. When the set's `find` is `overlapping: true` and served by the answer cache, only the scan pair is split: it lives in a split copy of the set compiled beside it, never exported, to which the set's two scan exports forward — so `find` keeps its cache. (Splitting the whole set for its scan pair's sake made that `find` quadratic again on long overlapping matches: 90,441 fuel/byte at 8 KB against 1,342.) |

A split member's search is its **start-anywhere find** — for a member with an
assertion, the context passes that judge every assertion against the real
neighbouring bytes — or, where that cannot be built (an automaton over
`max_dfa_states` or the memory bound, or one that cannot represent an
assertion exactly), the **Backtracking find**, which memoises every
(instruction, position) it tries and is linear per call too. A member whose
every match ends at the input's end and is not empty (`…$` or `…\z` with
nothing after it) runs only the start-anywhere find's backward pass, from the
end, as a single pattern's `find` does; the full report lists it under
`split_suffix`. A member the set had put on a Backtracking bucket is split
out the same way: its bucket's memory of failed walks lasts one host call, so
a drive whose other members match often would re-walk them on every call.
Start-anywhere members are chosen
smallest tables first while their tables total at most `max_split_table_size`
(4 MB, 64 MB for a Unicode-mode set, whose tables are larger: 12 members like
`\pL*\p{Greek}\pN{3}` put 5 on Backtracking at 4 MB, and their `find` cost
872/904/132 instructions per byte over mixed-script, English and digit text,
against 310/90/90 with all 12 on the start-anywhere find); the rest take the
Backtracking find, whose own tables are a few scan bytes and which all share
one frame stack. There is no limit on how many members are split.

When members are split out, every non-anchored capability serves them the
same way: `find` merges, and the scan pair uses one union automaton over EVERY
member when one can be built (one pass, however many members were split),
otherwise the buckets' answer plus one search per split member.
`match_any` and `match_all` are anchored and never change.

A split member whose every match begins with an ASCII literal of two bytes or
more (`eyJ` of a JWT pattern) is **triggered**, when another member of the set
keeps a literal of its own: the literal stays in the buckets beside the kept
members' literals, and the member's own search runs only from where the
buckets find it. A gated `find` (and its batch entry) takes the literal's
position as the member's lower bound and, where the literal does not occur,
does not run the member at all; `scan_any` runs the member's search once, at
the literal's first occurrence; `scan_all` runs it only when the literal
occurs. The literal is never an answer. On a ten-member secrets set over
100 KB of text with no secret this is 13.8% less work for every capability,
and `scan_any` with a JWT near the start reads 0.7% of what it read before;
input dense in the literal without a match costs more — `eyJ ` repeated,
+35% for `find` and +51% for the scan pair, one more bucket call per
occurrence. The full report lists such members under `trigger_members`.
An overlapping `find` takes no trigger.

The merge keeps `find`'s contract exactly — the matches at the smallest start
at or after `from`, all of them, with the transactional overflow rule — and it
stays linear over a drive: it keeps, in the caller's gate array, a lower bound
on each split member's next start and on the buckets' next answer, so neither
is searched again before the drive reaches it. The gate array's size and its
"zero it to start a drive" rule are unchanged. As before, a drive's `from`
must never go backwards.

Costs, measured at 64 KB on single-shape and mixed sets: a split member costs
its start-anywhere find — 2-4 instructions per byte on text its forward pass
crosses with the SIMD bulk skip (`a*b`, `foo[a-z]+bar` away from their bytes),
about 29 where it cannot (`\w+@\w+` over prose), up to 52 on runs that defeat
the skip, 34-45 for a member with an assertion — where the bucket body often
cost 2-3 on text it could skip. So on
text without a worst-case run, with or without matches, a split member's gated
`find` ranges from 17× faster to 14× slower; on the worst-case runs that were
quadratic it is 19,000-66,000× faster, and mixed sets that were quadratic are
330-20,000× faster. Each split start-anywhere member adds its two automata's
tables to the module. The cost grows with the number of split members: each
walks its own search, so on ordinary text 100 split members of the
`foo[a-z]+bar<i>` or `k<i>[a-z0-9]+z` families cost 332-407 instructions per
byte against 2.8-4.1 for the buckets alone (and 825-4,503 on their worst-case
runs, which the buckets could not finish). A Backtracking member costs a pass
of the Backtracking find over the input: in perftest's 10-pattern secrets set,
`eyJ[0-9a-zA-Z_\-]{20,}\.[0-9a-zA-Z_\-]{20,}\.` — its start-anywhere automaton
is over the state limit — adds 2.8 instructions per byte on 100 KB (+34% for
the set), and on a single pattern's worst-case run the Backtracking find costs
up to 236 per byte.

What stays quadratic: `overlapping: true` over members whose matches are long
and overlap — every start's match is walked in full — when nothing serves the
drive's answers:

- no region: a MERGED build whose caller offers none — a raw caller, or a C
  build with `-DRX_SET_CACHE=0` that hands no buffer over with
  `<find>_set_cache` (a standalone module uses a region of its own);
- the kept members outside the cache's limits (see "Overlap policy");
- a split member outside the program sweep's limits.

A `find` over input that matches at every byte while each attempt keeps walking
for a longer match (`a*b|a` over `a`×N) is linear when the caller passes the
search blocks every generated stub passes, or — in a standalone module — passes
none (see [wasm.md](wasm.md), "The search block"). See
[complexity.md](complexity.md) for every mechanism and what each leaves.

**Batching sets** (`hints: [batch-find]`) are split the same way: the merge sits
in the per-position worker both entries share, and keeps the batch entry's
resume rules — a position larger than the buffer continues on the next call
with exactly the matches not yet delivered. An overlapping batching set that
splits reads the kept members' cache through the same worker — a position that
does not fit what is left of the buffer ends the call, and is split across
calls only when it does not fit an empty one — and gives its split members the
program sweep.

The full report shows all of it: `split_members` (the ids served outside the
buckets), `split_backtracking` (those of them on the Backtracking find),
`no_cache_split_members` (the members the no-cache companion splits out),
`scan_union` (`direct` when it is the scan pair's whole body, `counter` when it
is the counter's switch target) and `in_call_counter`.

## Output formats

`find` writes 12-byte tuples, 4-byte aligned:

| offset | field | type |
|---|---|---|
| 0 | `pattern_id` | i32 — the member's pattern id (see [Pattern ids](#pattern-ids-and-the-two-emitted-constants)) |
| 4 | `start` | i32 — absolute, same for every tuple in one call |
| 8 | `end` | i32 — absolute (an END, not a length) |

`out_cap` is a tuple count. Sizing it at `patterns_in_set` makes overflow
impossible: that is the exact worst case for a single position, since each
pattern can report at most one match per start. Every generated stub sizes its
buffer from the emitted `<SET>_PATTERN_COUNT` constant for that reason, and the
overflow path is reachable only by a direct WASM caller who deliberately
undersizes.

`match_all` and `scan_all` return a **bitmask** — bit *k* set means pattern *k*
matched — as an `i64` return value when the set's id space is 64 or fewer.
Otherwise they take an `out_ptr` and write a `ceil(P/8)`-byte little-endian
bitmap, returning the count instead. The generated stubs expand either form
into the language's natural list of ids; the bitmask never reaches a stub user.
A direct caller must pass an **all-zero** bitmap: the module only ORs bits in
and counts 0→1 transitions, so a reused dirty buffer reports stale patterns.

Two things select the `out_ptr` form, not one. The second is a set containing a
pattern that fell back to the **Backtracking engine** — see "When a set member
falls back to Backtracking" below — and it applies at any id space, including a
two-pattern set. A direct WASM caller cannot assume the form from the pattern
count alone; the generated stubs work it out for you, and the full report names
the responsible buckets as `"bt-fallback"`.

### Pattern ids and the two emitted constants

A top-level pattern's `pattern_id` is its index into the top-level `patterns:`
list, in YAML order, so a set that selects a subset does not renumber: a set
holding the last two of seventy patterns reports ids 68 and 69. A set's own
`regexps:` come after every top-level pattern and are numbered **per set**: with
seventy top-level patterns, each set's first inline regexp is id 70, whatever
the set selects, and editing one set's `regexps:` never renumbers another set.
An id therefore means one pattern within its set, and the same inline id can
mean different regexps in different sets. Two constants accompany every set,
and they are not interchangeable:

| constant | value | sizes |
|---|---|---|
| `<SET>_PATTERN_COUNT` | patterns in the set | the `find` tuple buffer (`out_cap`), and the width of the batch cursor's `k` field |
| `<SET>_ID_SPACE` | largest reportable id + 1 | the gate array and the `_all` bitmask/bitmap. Which `_all` ABI is exported depends on it AND on whether the set has a Backtracking member — see above |

For `patterns: all` with no inline regexps — the common case — the two are
equal. They diverge for a named subset and for a set with inline regexps that
does not select every top-level pattern, and using the wrong one there is a
memory-safety bug: the
gate array is indexed by pattern id, so sizing it at the pattern count lets the
module write past the caller's array. Both constants are emitted in all six
stub languages, and every generated declaration is written in terms of the
right one.

`scan_any` returns a bare pattern id as an `i32`, or `-1`. It reports **no
position**, and that is deliberate rather than an omission: a non-anchored DFA
knows where a match ENDS, not where it began, so reporting the leftmost start
forced an anchored probe at every position — 78 fuel/byte against 27 for the
single union-automaton pass it compiles to now. Do not use `scan_any` to locate
something for `find`; use `find`.

That one-pass form serves the scan pair on any literal-less set of up to **256
ids**. Up to 64 it accumulates an `i64` id bitmask; above that the automaton
carries a per-state representative id and a bitmap row instead, which is a
different body but the same exports, the same signatures and the same answers.
The limit counts ids, not members: a set of at most 64 members whose ids run
past 256 (a set selecting a few of many top-level patterns, or its own
`regexps:` behind them) numbers its members 0-63 inside the automaton and maps
each answer back to its id, and gets the one-pass form too, behind the same
`out_ptr` form of `scan_all` that any id space over 64 has. Past 256 ids and
64 members the set keeps the per-position bucket walk, which costs roughly
seven times as much per byte — so a very wide literal-less set is worth
splitting into several sets if its scan capabilities are hot. The full report
says which body a set got under `union_scan`; there is no other way to see
it.

`emit_name_map: true` additionally emits the SET's own name lookup, named from
the set like its constants — for a set `secrets`, `secrets_pattern_name` in
Rust, `rx_secrets_pattern_name` in C, `SecretsPatternName` in Go and
`secretsPatternName` in JS, TypeScript and AssemblyScript. It maps one of the
set's pattern ids to that member's `name:`, and answers `""` for an unnamed
pattern, an inline regexp, or an id the set does not hold. Each set gets its own
because inline ids are numbered per set.

### The report shows what the compiler chose

Several of a set's decisions are invisible in the output and change its cost by
large factors: which literal frontend shipped, whether the scan pair got the
one-pass union automaton or the per-position walk, whether a sparse
bucket's states carry the member self-loop skip (`member_skip_states`), and
which members are served outside the buckets and which work counters the set
carries (`split_members`, `scan_union`, `in_call_counter` — see
[Members that are not provably linear](#members-that-are-not-provably-linear)). If a
set is slower than you expect, the full report (`--verbose=full`) is where to
look first — there is no other window onto any of it. It is filled by the
compile that builds the module, so it describes the compilation your `hints:`
actually ask for.

## Bin-packing and merge constraints

The bin-packer groups patterns by their mandatory literal and merges compatible
suffix DFAs within each group:

| Constraint | Default | Config field |
|---|---|---|
| Max patterns per bitmask bucket | 32 | `bitmask_width` (internal) |
| Max patterns per sparse-set bucket | 4096 | `max_patterns_per_bucket` (internal) |
| Max merged DFA states | 1,024 (16,384 in Unicode mode) | `max_dfa_states` |
| Max merged DFA table bytes | 128 bytes per state of that limit: 128 KB (2 MB in Unicode mode) | `max_set_bucket_size` |
| Pre-filter (states × combined classes) | the table bytes' number | follows `max_set_bucket_size` (internal) |
| Max fallback-bucket DFA states | 1,024 (16,384 in Unicode mode) | `max_dfa_states` |
| Split members' start-anywhere tables, total | 4 MB (64 MB in Unicode mode) | `max_split_table_size` |

Fewer, bigger buckets cost less per input byte, since each bucket is a walk of
its own: on Unicode-mode sets, raising these limits from a fixed 512 states /
64 KB to `max_dfa_states` took a 3-member set's `find` from 494 to 308
instructions per byte (3 buckets → 2) and a 6-member set's from 836 to 444
(6 → 3), with smaller modules and faster compiles. `max_set_bucket_size` and
`max_split_table_size` are sizes, written like `max_memory` (`2MB`, `64MiB`);
a written 0 is a real 0 — no merges, or no member on the start-anywhere find.

A bucket holding more than 32 patterns switches its accept representation from
a bitmask to a per-state LIST of pattern indices, which is what lets a group of
patterns stay in ONE bucket instead of splitting into `ceil(N/32)` of them —
each split otherwise costs its own DFA walk. This applies to all three
packings: patterns sharing a mandatory literal, literal-less patterns in a
fallback bucket, and the anchored automata behind `match_any` / `match_all`.
The promotion is conservative and is declined when the merged DFA misses the
state or byte budget above, when any pattern carries a non-trivial prefix, or
when any pattern is `\A`- or `(?m:^)`-anchored or carries a word guard (below). The full report shows such a
bucket with `"type": "sparse-set"`, so whether it happened is never a guess.

Patterns that cannot be merged route to fallback buckets that scan every input
position. The causes are: no mandatory literal; the literal sitting inside a
quantifier; a merge that exceeds the budgets above; and a **variable-length
prefix** — where the bytes before the mandatory literal can have more than one
length, as in `a{0,2}XYZ` or `a?a`. That last one is a correctness requirement
rather than a budget: the split representation recovers a match start from a
literal occurrence by subtracting one fixed prefix length, so a prefix with
several possible lengths would silently lose the matches that use any length
but the longest.

**A bare `\b` or `\B` before the literal keeps the literal bucket.** In
`\bselect\b` the part before `select` is only a word boundary, which no
prefix walk can judge (it never sees the byte before the match), so such a
member used to go to a fallback bucket — a keyword list wrapped in `\b…\b`
cost 12x-42x the fuel of the same words without it. It now keeps its literal
bucket with a word GUARD: at each literal hit the bucket tests the boundary
between the byte before the hit (none at position 0) and the literal's first
byte, so `\b-x` holds after a word byte and `\bselect` after a non-word one.
Over 3 × 10 KB of prose, sets of 5, 50 and 500 `\bkeyword\b` members cost
0%, +0.7% and +0.2% fuel against the same words without `\b`. Anything more
before the literal than a single `\b` or `\B` (`^\bfoo`, `\b.foo`) still
routes to fallback. A guarded member is never promoted into a sparse bucket.

**A member's `anchor_literal:` chooses its bucket literal.** A member is keyed
on the first mandatory literal the extraction finds; a top-level pattern's
[`anchor_literal:`](cli.md#anchor_literal--which-literal-the-find-scans-for)
names a later one. The set takes it only where a bucket can use the split it
gives — the part before the literal has ONE length (the rule above) and carries
no `\b`, `\B` or end assertion. Otherwise the member is analysed again without
the hint and keys on the literal it has without it: a hint never sends a member
to a fallback bucket. With `user=[0-9]{1,8};role=guest` beside it,
`user=[a-z]{8};role=admin` hinted `;role=admin` gets a bucket of its own keyed
on `;role=admin` (both share `user=` without the hint), while
`user=[a-z]{1,8};role=admin` keeps `user=`, since the part before `;role=admin`
varies in length. the full report's bucket `literal` shows which literal each
bucket keys on. The hint counts only for a set declaring `find`, `scan_any` or
`scan_all`: `match_any` and `match_all` walk the whole input from its first
byte and scan for no literal, so a hinted pattern that only such sets select
is a load error.

Under the set's own `hints: [prefer-match]`, two patterns that are each
individually eligible for the single-pattern counted-class-chain
optimisation (e.g. `[0-9]{8}`-style bounded class runs) are never merged
into the same bucket, even if they'd otherwise fit — recorded as conflict
reason `lm_counted_chain_split` in diagnostics.

**Over `max_dfa_states`, a pattern changes engine.** A fallback bucket's own
merged DFA is still subject to `max_dfa_states`; a pattern that would push it
over that limit is not merged but moved onto the Backtracking engine, in a
bucket of its own — see [When a set member falls back to
Backtracking](#when-a-set-member-falls-back-to-backtracking). It still matches,
at Backtracking's cost, and it switches the set's `match_all` and `scan_all` to
the `out_ptr` form. Check the full report for `"bt-fallback"` buckets, and raise
`max_dfa_states` to keep such a pattern on a DFA.

**A set never compiles without a member it selected.** A member no engine
takes — its DFA over `max_dfa_states` and its Backtracking program over
`max_bt_instructions` — fails the compile, and the error names the member and
both limits, with the value that would let it compile. It used to be left out
of `find` and the scan pair with a warning, and the build succeeded: `.{0,870}`
in a Unicode-mode set (6,961 states, 21,752 Backtracking instructions) was
dropped that way while the same pattern compiled on its own, and listed in
the full report's `state_limit_dropped`, which is gone with the drops.

**The anchored pair follows the same rule.** `match_any` and `match_all` are
packed separately (see "The anchored capabilities use their own automata"),
and a member whose anchored DFA is over `max_dfa_states` answers there through
a Backtracking probe over the whole input, run after the DFA part — with a
warning, and listed in the full report's `anchored_backtracking`. One that
Backtracking cannot take either fails the compile, naming the limits. Until
2026-10-12 such a member was left out of `match_any` and `match_all` with a
warning, and the build succeeded.

## Diagnostics

The full report — `regexped compile` or `regexped check` with `--verbose=full`,
as JSON with `--verbose-format=json` (see [cli.md](cli.md#the-report---verbose-and---verbose-format))
— describes how patterns were placed:

```bash
regexped check --config=regexped.yaml --verbose=full --verbose-format=json > report.json
```

Its `module` object carries `patterns_total`, `in_set` (patterns actually placed into a
set) and `prefix_dedup_pool_size`, and each entry of `sets` its `frontend`
(`"packed-pair"`/`"teddy"`/`"ac"`/`"scalar"`/`"shufti"`), `buckets`,
`conflicts` and `anchored_backtracking` arrays.

`anchored_backtracking` lists the members whose anchored DFA could not be
built, so `match_any` and `match_all` answer for them through Backtracking.
Nothing leaves a set or a capability any more — a member no engine takes
fails the compile — so the arrays that listed dropped members
(`state_limit_dropped`, `anchored_state_limit_dropped`, `unparseable_dropped`)
are gone.

An entry with `groups_func` is a set member like any other: a set reports the
whole match only, so its capture groups are stripped for the set, and its own
`groups_func` export is unchanged. (Such entries used to be left out of every
set that selected them, silently, and the old diagnostics file listed them as
`capture_bearing_dropped`.)

If a set's frontend was **downgraded** from the one its literals selected, the
per-set `frontend_demotion` object says so, with `from`, `to`, a machine-
readable `reason`, and a `detail` object carrying the numbers behind the
decision. This is worth checking whenever a set is slower than expected: the
frontend is the difference between per-byte cost that is flat in set size and
cost that grows with it, and a downgrade is otherwise invisible at runtime.

```json
"frontend_demotion": {
  "from": "ac", "to": "scalar", "reason": "ac_table_over_budget",
  "detail": {"literals": 400, "ac_nodes": 1600,
             "table_bytes": 823296, "budget_bytes": 524288}
}
```

A set declaring `scan_any` or `scan_all` also carries `union_scan`, which says
whether the scan pair got the one-pass start-anywhere automaton or the
per-position bucket walk — a difference of roughly seven times in per-byte cost
that is invisible at runtime, since both produce the same answers through the
same exports. `used: false` names the reason in `refused`: `id_space` (over 256
ids and over 64 members), `frontend` (the set has literals, so the two-phase split applies instead)
or `construction` (a word boundary, a `(?m)` line anchor, or a determinisation
over the state budget — none of which a single forward pass can answer).
`wide` is the >64-id accept form, `local_ids` the member-numbered one, and
`phase2` marks an automaton serving only the fallback half of a mixed set.

```json
"union_scan": {"used": true, "wide": true, "states": 74, "mask_words": 2}
```

Under `hints: [prefer-no-match]` the one-pass automaton additionally **strides
over stretches of input where no pattern could be starting**, in 32-byte SIMD
laps (falling back to 16 for the last stretch), instead of stepping a byte at a
time. It applies to both accept forms
— narrow (≤64 ids) and wide alike — and it is exact rather than approximate:
the states it strides through are ones where no pattern can accept, and these
bodies report no position, so a skipped run has no effect at all beyond
advancing. Like every other SIMD skip here it turns itself off for the rest of a call once several
attempts in a row have failed to clear a full chunk, so input that is dense in
the patterns' opening byte classes pays a bounded cost rather than a
compounding one.

### The last bytes of a call

Every SIMD scan in the compiler works in 16-byte chunks and so has to stop
short: once fewer than one chunk remains, the scan cannot load another without
reading past the input. What used to happen then was a byte-at-a-time walk over
the last few positions, and that walk is flat per-call cost — it does not
shrink with the input, so it is a rounding error on a 100 KB scan and most of
the work in a 32-byte one.

The literal frontends and the union scan now finish those bytes with one more
SIMD probe instead, loaded **backwards from the end of the input** so that it
still fits, with the lanes for positions already scanned masked off. Every byte
it reads is inside the input, so no over-read is introduced and hosts need
arrange nothing. The probe is exact in the same sense the stride above is: a
probe that finds no candidate proves the whole remainder dead, because the
positions it does not cover are ones with too few bytes left for any pattern to
start at.

An input shorter than one probe window gets no probe — there is no full chunk
anywhere in it — and takes the per-byte walk as before.

## Literal scan frontend

| Condition | Frontend |
|---|---|
| ≤16 distinct literals, with a selective two-byte probe window | **Packed-pair** — two `v128` loads and an `i8x16.eq` chain per 32-byte block, against two columns chosen by byte rarity |
| ≤64 distinct literals (≤16 when the shortest literal is 1 byte) | **Teddy** — SIMD nibble fingerprint; literals >4 bytes use their first 4 bytes as the probe and verify remaining bytes in dispatch. For 9+ literals it uses two groups of 8 (`TwoGroups=true`), ORing two independent nibble probes per 16-byte chunk |
| >16 distinct literals with low first-byte diversity | **Aho-Corasick** — byte-at-a-time, O(n) regardless of literal count, with a SIMD first-byte prefilter at the root state |
| (AC tables exceed 512 KB) | **Scalar** — AC is capped by *table bytes*, not literal count. The budget holds ~1,000 trie nodes uncompressed, and no set of 128 literals tested so far comes close to it; literals sharing no common prefix consume nodes fastest, since each distinct first byte forks the trie at the root. A demotion is always reported in the full report as `frontend_demotion` |
| High first-byte diversity, or the `prefer-no-match` hint | **Shufti** — a SIMD first-byte prefilter over the scalar body, answering set membership from nibble tables instead of a per-byte compare chain (or, for a union of one or two contiguous byte ranges, two SIMD range compares per range: same answer, half the instructions). First-byte union 17–64, or 17–128 with the hint |
| No mandatory literal at all | **Scalar** |

Aho-Corasick's root-state prefilter skips ahead to the next position whose byte
could begin some literal. With **1–3 distinct first bytes** it compares against
each in turn; with **4 or more** it uses the same nibble-table membership test
as Shufti below, whose cost depends on the size of the first-byte *set* rather
than growing with every literal added.

In Unicode mode, when every literal begins with a non-ASCII character, the
first byte is a UTF-8 lead byte that begins a large share of its script's
characters (D0/D1 begin half of all Russian letters), so a first-byte probe
would stop every byte or two. Such a set's root prefilter tests **two byte
columns** instead — the pair with the fewest distinct bytes among the
literals' first four, at least one not a lead byte; for a two-byte script,
the whole first character — and each hit is **verified** before the trie
walk: one `br_table` on the literals' most varied byte selects the literals
that can start there, a compare chain tests them, and a match jumps straight
to the literal's trie node unless another literal ends inside it first. No
match skips the position. Over 40 KB of text with no match this is 3.5 fuel
per byte against 28 for the first-byte probe when the text is in the
keywords' script, and 7% less than the first-byte probe when it is not.
the full report's `ac_table` reports the two columns as `probe_columns` and the
verify's as `verify_column`. In byte mode the same holds for `byte_mode`
literals whose first byte is 0xC2–0xF4 — UTF-8 keywords written as bytes; an
ASCII keyword set keeps the first-byte probe.

### Shufti — SIMD first-byte prefilter for the scalar case

When the frontend would otherwise be scalar (no mandatory literal, or AC
downgraded per the table above), a fourth frontend — **Shufti** — is
considered instead of going straight to scalar. Note that since the AC budget
became large enough to hold real automata, sets with literals reach AC rather
than being downgraded into this path, so in practice Shufti now serves sets
with **no mandatory literal**. It requires:

- **zero fallback buckets** in the set (Shufti can't skip positions that a
  fallback bucket's full-pattern DFA still has to visit for correctness);
- the **union of first bytes** across all bucket literals falls in the
  17–64 range without a hint, or 17–128 with `hints: [prefer-no-match]`
  (below 17 it's not worth a dedicated table; the upper bound is where the
  scalar tail's per-first-byte compare chain starts to cost more than the
  SIMD probe saves);
- and then either a **byte-rarity heuristic** predicts Shufti beats scalar
  for this specific byte set (sum of per-byte rarity scores below a
  threshold — rare bytes mean scalar can't exit early enough to win), **or**
  the set's own `hints: [prefer-no-match]` forces Shufti on regardless of
  what the heuristic predicts.

Above a 64-byte union the rarity heuristic is **not consulted at all** — it
was calibrated inside the narrow band and has nothing to say about a 90-byte
set — so that range is hint-only and always pairs the probe with the runtime
density switch. A wide union has little selectivity on ordinary text, and is
worth it only when your input really is mostly outside those bytes: ASCII
literals over binary or non-ASCII-heavy data is the shape it exists for.

Shufti tests set membership against the whole first-byte union in one SIMD
nibble-table lookup, rather than a per-candidate comparison. See
[prefer-hints.md](prefer-hints.md) for the `hints:` mechanism and which
shapes it affects.

## The anchored capabilities use their own automata

`match_any` and `match_all` do NOT read their answer off the
scan-path DFAs. Those are built leftmost-first, which prunes the search the
moment the highest-priority alternative accepts — so the automaton for `a|ab`
has no transition out of the state reached by `"a"`, and `a+?` stops after one
byte. Both patterns match their inputs end to end, and both would be reported
as non-matching.

The anchored capabilities therefore get a second packing over the full
patterns, merged *without* leftmost-first pruning, and answer "did the run from
0 reach `len` in an accepting state". The cost is compile time and table space,
which is the trade this project makes everywhere (see CLAUDE.md's "Runtime over
compile time").

A consequence worth knowing: a `match`-only set emits no literal frontend at
all — the packed-pair/Teddy/AC/Shufti tables and skip loop can never execute
for it.

## Variable-length prefixes route to fallback

A pattern whose mandatory literal sits a *variable* distance from the match
start (`a?foo`, `[a-z]*KEY`, `.*end`) does not use the literal frontend. It is
not a tuning choice: the split representation `prefix·literal·suffix` recovers
the match start by walking a backward DFA from a literal occurrence, and that
is exact only while each start maps to exactly one literal position. With a
variable prefix one start has several candidate literal positions with
different extents, and which one RE2 picks depends on the prefix's greedy
structure — which a backward DFA cannot express. `a?a` over `"aa"` is the
smallest case: the backward walk finds only the leftmost start, so the match at
1 is never generated, and start 0 gets reported twice with different extents.

Such patterns are compiled as whole-pattern DFAs evaluated at every position,
which is both correct and what a set containing them would have to do anyway —
a literal arbitrarily far to the right can serve a match starting here, so
nothing can be skipped.

## Zero-width assertions in a prefix route to fallback

The same backward DFA is a plain *byte* automaton, so any zero-width assertion
sitting between the match start and the mandatory literal has no representation
in it. Rather than drop the assertion, such a pattern gives up the split and is
compiled as a whole-pattern DFA evaluated at every position.

Two flavours are disqualified:

| in the prefix | example | why the backward walk cannot see it |
|---|---|---|
| `\b`, `\B` | `\B.KEY` | The walk carries no `prevWasWord` bit and never reads the wordChar table — a boundary at the prefix's left edge depends on the byte *before* the start, which a backward scan has not reached. |
| `$`, `\z`, `(?m:$)` | `.$KEY` | End-of-text is not a byte, so the assertion simply has no encoding in a byte DFA. |

The two fail in opposite directions, which is why both matter: dropping a `\b`
*loses* matches, while dropping a `$` *invents* them — `.$0` cannot match any
input at all, since nothing can follow end-of-text.

Begin-anchors are **not** in this list and cost you nothing: `^`, `\A` and
`(?m:^)` are modelled positively as per-pattern eligibility masks, so `^KEY`
and `(?m:^)KEY` keep both their split and their literal frontend. An
end-assertion *after* the literal is equally fine — `KEY$` is expressed by the
forward suffix DFA's end-of-text channel — so only a prefix assertion
disqualifies.

## When a set member falls back to Backtracking

A set member whose fallback-bucket DFA exceeds `max_dfa_states` is not
dropped: it is compiled on the **Backtracking engine** instead, so the member
behaves like the same pattern compiled on its own. Backtracking is the only
engine here not bound by a compiled table size — it walks the NFA with an
explicit stack — which is what lets it take a pattern no table budget will fit.

A member also goes to Backtracking, whatever its size, when a DFA cannot keep
the priority of one of its `\b`, `\B` or `(?m:$)` branches — the same rule that
puts the pattern on Backtracking when it is compiled on its own. The shape is a
boundary branch followed by one that consumes the same byte and a
lower-priority branch reaching the same next step: over `aaa`, `(?:\B|a|)a`
must match `[1,2)` from position 1, and a DFA answers `[1,3)`. Like the other
route, this switches the set's `match_all` and `scan_all` to the `out_ptr` form.
Unlike it, the member stays in `match_any` and `match_all`, whose whole-input
answer does not depend on which branch wins.

A member whose own DFA cannot be built within the limit goes to Backtracking
too, as the same pattern does compiled on its own: `(?:a|b)*a(?:a|b){12}c|a`
needs 2^13 states. A member's automaton is built up to the larger of
`max_dfa_states` and a construction cap (2,048 states in byte mode, 16,384 in
Unicode mode), so raising `max_dfa_states` lets it finish. Like the other
route, it switches `match_all` and `scan_all` to the `out_ptr` form.

A member's ANCHORED automaton can be over the limit too — it is the whole
pattern, without leftmost-first pruning, so it is often larger than the find
path's — and then `match_any` and `match_all` answer for it through a
Backtracking probe over the whole input: whole-input acceptance, so a
derivation that stops short of the end backtracks into the next (`(?:x|xy)…`
over `xy…` answers through its second branch). The probe runs after the
anchored DFA part, so `match_any` returns a DFA member's hit without it; it
costs what the same pattern costs as a Backtracking `match` on its own
(`(?:a|b)*a(?:a|b){12}c` over `ab`×N + `x`: 279 fuel per byte alone, 282 in a
set), linear in the input. Such a member, too, switches `match_all` and
`scan_all` to the `out_ptr` form, whether or not `find` needs Backtracking.
The full report lists it in `anchored_backtracking`, and the compile warns "Set
member runs on Backtracking: its anchored DFA is over the state limit".

A member Backtracking cannot take either — its program over
`max_bt_instructions`, or Backtracking turned off with `max_bt_instructions: 0`
— fits no engine, for either reason above (a DFA bucket would give the second
kind wrong extents), and the set does not compile: the error names the member,
why no DFA takes it, its program's size, and the limit to raise. With
`max_dfa_states: 0` every member is put on Backtracking. Buckets that were
admitted appear in the full report as `"bt-fallback"`, with
`suffix_states` and `table_bytes` of 0 — they have no table — and `compile
--verbose=full` prints their engine as `Backtracking`. Every compile also WARNS,
once per such member and for every route onto Backtracking: "Set member runs
on Backtracking: <reason>", with a hint for keeping it on a DFA — except under
`max_dfa_states: 0`, which asked for it. It is a warning, not a drop — the
member still matches.

**What one costs.** Measured on a set of 15 ordinary patterns (credentials,
log fields) plus ONE member routed here for word-boundary ambiguity,
`(?:\B|a|)a`, against the same set with its twin `(?:\B|a)a`, which stays on a
DFA, over 80-byte to 10 KB inputs. The routed member made `scan_any` and `find`
cost 1.7x-2.2x the fuel on matching and non-matching text alike, and `scan_all`
2.2x on non-matching text but only 1.0x-1.3x on matching text. `match_any` and
`match_all` were unaffected — the member stays in their anchored DFA. On its
own, as a one-pattern set, the same member cost about what its twin does.

**One consequence reaches the ABI.** Every other set engine is table-driven and
always finishes with a definite answer: pattern *k* matched, or it did not.
Backtracking has a third outcome — running out of memory for its search means it
abandoned part of the search space and does **not know**. Reporting that as "no match"
would turn giving up into a confident wrong answer, so it gets its own channel:

| capability | how "unknown" arrives |
|---|---|
| `scan_any`, `match_any` | the return is `-2`, distinct from `-1` for "no match" |
| `match_all`, `scan_all` | these use the `out_ptr` form for this set at any id space, so the return is a count — and `-2` there is the sentinel |
| `find` | the return is `-2` instead of a match count |
| `find`'s batch entry | the cursor's resume-position word is `0xFFFFFFFE`, beside `0xFFFFFFFF` for "done", with a zero count |

The generated stubs surface it the way that language reports an unanswerable
call — Rust returns `Err(Error::OutOfMemory)`, Go returns
`ErrOutOfMemory`, JS and TS **throw**, AssemblyScript returns `null` /
`RX_ITER_ERROR`, and C returns `RX_ERR_OUT_OF_MEMORY`. What none of them do is
quietly report "nothing matched".

**When it can happen.** A member's ordinary Backtracking body works within a
compile-time frame stack sized from its alternation count, and memoises
nothing. A call that outgrows the stack, or backtracks past its work budget, is
handed to the member's fallback body, which sizes its stack and its memo from
the input at call time — as is every call to a member whose program has a
zero-width cycle, which has no ordinary body — see
*Work budget and the fallback body* in [engines.md](engines.md). "Unknown" is
left for the case where that memory cannot be had: linear memory cannot grow any
further.

A set's Backtracking bucket is a suffix function called once per candidate
position, each call searching from that candidate to the end of the input. What
bounds a whole call to a set capability — a `find`, `scan_any` or `scan_all` call
from the host — is that its candidates share three things per member rather than
paying for each separately:

- **one work budget**, sized from the span at the member's first candidate and
  drawn down across all of them. Once it runs out, every later candidate of that
  member goes straight to the fallback body without running the ordinary body
  first.
- **one scratch region**, placed at the member's first fallback call and sized
  for the rest of the input, which every later candidate reuses.
- **the visited set in it**: a position the fallback has already explored and
  failed from is not explored again for a later candidate. It is reset whenever
  that member matches, because an attempt that matched leaves marks that are not
  failures.

So a call over an input with no match is linear in the input, not quadratic in
it. In a standalone module the host decides where the scratch goes through the
exported `regexped:scratch_base` global ([wasm.md](wasm.md)); the generated JS
and TS stubs keep it current. A host that leaves it at 0 gets fresh pages on
each call that reaches a fallback — once per call to the capability, not once
per candidate.

A set with no Backtracking member is completely unaffected: it keeps the `i64`
bitmask form and none of these checks are emitted.

## Examples

- [examples/node/sql-validator/](../examples/node/sql-validator/) — anchored `match_any`, SQL statement validation (Node.js / TypeScript)
- [examples/wasmtime/go/secret-scanner/](../examples/wasmtime/go/secret-scanner/) — `find`, secret detection (Go wasip1)
- [examples/wasmtime/rust/secret-scanner/](../examples/wasmtime/rust/secret-scanner/) — `find` called directly from a native Rust host, gate array and all
- [examples/fastedge/url-guard/](../examples/fastedge/url-guard/) — `scan_any`, URL rule matching (FastEdge)
- [examples/fastedge/script-detect/](../examples/fastedge/script-detect/) — `find` and `match_all` over Unicode-mode patterns, script detection by letters (FastEdge HTTP app, component)
- [examples/browser/homoglyph/](../examples/browser/homoglyph/) — `find` over Unicode-mode patterns, lookalike and hidden characters, with byte offsets turned into JS string positions (browser)
