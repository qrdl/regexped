# Streaming

A STREAM reads its input in chunks, pushed one after another, instead of as
one whole input. Each match is reported as soon as it is decided, and the
whole input is never in memory: a request body, a log file, a socket can be
scanned as it arrives, in constant memory for most patterns.

```yaml
patterns:
  - regexp: '(?m)^[^\n]* ERROR [^\n]*'
    find_func: error_lines
    streaming: {max_input_buffer: 64KiB}
```

```rust
let mut s = error_lines()?;
let mut chunk: Vec<u8> = Vec::new(); // read from the source, not taken yet
loop {
    match s.step()? {
        Step::Match((start, end)) => println!("{start}-{end}"),
        Step::NeedInput(_keep) => {
            if chunk.is_empty() {
                chunk = read_chunk()?; // empty at the end of the source
                if chunk.is_empty() {
                    s.finish()?;
                    continue;
                }
            }
            match s.push(&chunk)? {
                // A push may take part of the chunk: the rest goes at the
                // next NeedInput (see "Flow control").
                Pushed::Taken(n) => drop(chunk.drain(..n)),
                Pushed::Complete => s.finish()?,
            }
        }
        Step::Done => break,
    }
}
```

The runnable versions are the five stream examples. Four stream a find:
[stream-errors](../examples/wasmtime/rust/stream-errors) (Rust, one
synchronous loop, a `wasi: 0.3.0` component), [csv-stream](../examples/wasmtime/go/csv-stream) (Go,
goroutines and channels), [log-accounts](../examples/node/log-accounts)
(JavaScript, an async generator) and
[secrets-stream](../examples/node/secrets-stream) (async Rust on Node.js,
through components). [secrets-gate](../examples/wasmtime/go/secrets-gate)
(Go, goroutines and a cancel) streams a set's `scan_any`, one-shot, and stops
reading its input at the first secret.

## What streams

`streaming:` goes on a `patterns:` entry or a `sets:` entry, and acts only
there. It turns the entry's streamable exports into streams INSTEAD of
whole-input exports:

| Entry | Streams | Shape |
|---|---|---|
| pattern | `match_func` — does the WHOLE input match, and where does it end | one-shot |
| pattern | `match_func` with `match_prefix: true` — the match from the first byte, and where it ends | one-shot |
| pattern | `find_func` — every match of the whole input, Go's `FindAll` | find |
| pattern | `groups_func` — every match with every group's start and end, Go's `FindAllSubmatchIndex` | find |
| set | `match_any`, `match_all` — which members match the whole input | one-shot |
| set | `scan_any`, `scan_all` — which members match somewhere | one-shot |
| set | `find` — every member's matches; with `overlapping: true`, every member's match at every start | find |

A `groups_func` on a streaming entry streams like the entry's other exports.
For a whole-input groups search beside a stream — to parse a line the stream
reported, as the [csv-stream](../examples/wasmtime/go/csv-stream) and
[log-accounts](../examples/node/log-accounts) examples do — put the
`groups_func` on an entry of its own without `streaming:`. In v0.9 a
`groups_func` on a streaming entry kept its whole-input export.

A groups stream's automaton is larger than the find stream's of the same
regexp: each state also keeps which groups are set and which hold the same
position. Columns, a URL, a timestamp cost one to three times the states.
Optional groups and groups in an alternation inside a loop multiply them:
`(a)?(b)?…(j)?!` with 10 optional groups has 2,055 states against 19, and
`(?:(a)|(b)|(c)|(d)|(e))*z` has 14,445 against 14 — over the default
`max_states`, so it is a compile error until the entry raises the limit, and
with six such groups no limit is enough (65,536 states is the most). The error
says so. `regexped compile --verbose` prints the state count. Where it is too
large, use fewer capture groups, or stream the `find_func` and run a
whole-input `groups_func` (an entry without `streaming:`) on each match.

What does not stream, and is refused at config load with a message naming the
entry:

- `hints: [batch-find]` (a stream's `results_per_call` is its batching), and a
  set's `prefer-match` / `prefer-no-match` (a stream's automaton takes no
  hint);
- `anchor_literal:` where no export would scan for it;
- a setting where it cannot act: `max_input_buffer`, `unbounded_buffer` and
  `results_per_call` act only on a find stream, `set_switch_window` only on a
  set's `find` that is not `overlapping: true` (an overlapping set's `find` is
  one automaton, with no window to switch).

## The settings

```yaml
streaming: true                # on, every setting at its default
streaming: {}                  # the same
streaming:
  unbounded_buffer: 64KiB      # allows an unbounded read-past (below); no default
  max_input_buffer: 1MiB       # a find stream's input buffer; default: no limit of its own; at most 4 GiB − 1
  results_per_call: 16         # results one step collects from the module; default 1 (see below)
  max_states: 8192             # every automaton of the entry; default 4,096 (16,384 Unicode), at most 65,536
  set_switch_window: 4KiB      # a set's find; default 4 KiB
```

Sizes take the units `max_memory` takes (`KB`/`MB` = 1,000, `KiB`/`MiB` =
1,024). `max_dfa_states` has no effect on a stream: its automata are bounded by
`max_states`, and an automaton over it is a compile error naming the entry.
`max_states` is at most 65,536 (a load error above it): a streaming table
numbers its states in 16 bits. A set's `find` has a second, fixed limit on the
code of one combined automaton; a set over it is split, never refused
([sets.md](sets.md#streaming-sets)).
`results_per_call` is at most 268,435,455 on a pattern and 178,956,970 on a set
(a load error above it): a result takes 8 bytes (12 in a set, 8 per group
with group 0 for a `groups_func`), and a stream's
memory — its state block and results area — must fit in 2 GiB − 1, every
offset into it being a 32-bit number; a find stream whose state block takes
it over is a compile error.

## The model

Every stream has the same calls in every language:

| Call | What it does |
|---|---|
| open (`<f>()` / `<f>_open`) | a new stream |
| `push(chunk)` | hands over the next bytes of the input |
| `step()` | the next result: a MATCH, NEED INPUT, or DONE |
| `finish()` | marks the end of the input |
| `rebase(y)` | renumbers positions (find streams and `match_func`) |
| close (`close()` / `Close()` / `_close` / `Drop`) | gives the stream's memory back — MANDATORY |

`step` answers:

- **MATCH** — a match (a find stream: start and end; a set's: also the member's
  id; a `groups_func` stream: every group's start and end, group 0 the match,
  a group that took no part in it unset), an id (`scan_*`, `match_any`/`_all`), or the input's end (`match_func`;
  with `match_prefix`, the match's end).
- **NEED INPUT** — every byte pushed has been read and nothing more is decided
  yet: push more, or `finish`. A find stream and a `match_prefix` stream give
  their KEEP COUNT with it (see "Positions").
- **DONE** — nothing more will come: after `finish`, once every result was
  given, or earlier once the stream is COMPLETE.

`push` answers the bytes it TOOK, or COMPLETE: the stream is finished, nothing
more can be reported (no continuation can match a `match_func`, every member of
a `scan_all` was found, …) — not an error, and the caller may stop reading its
source. A push after `finish` is an error.

### Two shapes

The two shapes do their work in different calls:

- **One-shot** (`match_func`, `scan_*`, `match_*`): `push` scans the chunk
  WHERE IT IS and keeps no input. The scan happens inside `push`; what it
  found is kept by the stub until `step` gives it. A one-shot stream's
  memory is a few bytes, whatever the input.
- **Find** (`find_func`, `groups_func`, a set's `find`): `push` COPIES the chunk into the
  stream's input buffer and returns; `step` reads it. A caller may push
  several chunks before stepping, up to `max_input_buffer` — read-ahead.

### Flow control

On a find stream `push` may take FEWER bytes than the chunk: the input buffer
is at `max_input_buffer`. That is not an error. The caller steps — the stream
reads what it holds and frees room — and pushes the rest. Every example does
this: the chunk is kept until a push has taken all of it, and the next read
from the source waits.

`max_input_buffer` must be at least K + 4 bytes, K the most bytes the pattern
reads past a match before it is decided (`compile --verbose` reports K as
"reads up to K B past a match"); under it the config is a compile error. Keep
it WELL above K: at K + 4 a push takes 4 bytes at a time. And a caller that
pushes ahead of reading — push, push, push without stepping — with the buffer
at its limit is slow: each push moves the kept bytes to the front for a few
bytes of room. It stays linear in the input, but steps between pushes are
cheaper.

### Order

A pattern's find stream gives its matches in input order, as Go's
`FindAllIndex` does. A set's `find` stream gives EACH MEMBER's matches in that
order, but the order BETWEEN members is unspecified: a member's match at
offset 900 may come before another member's at offset 100. Sort, or key by
member, if order matters.

An OVERLAPPING set's `find` stream (`overlapping: true`) gives its results in
NO order at all, not even per member: each result comes as soon as it is
decided, so a member's match from offset 100 that ends at offset 5,000 comes
after its match from offset 200 that ends at offset 300. What it gives is the
whole-input overlapping `find`'s set of results — every member's match at
every start — and nothing else. Sort by start, or by member and start, if
order matters.

`scan_any`'s id is the first member found, which can depend on where the
input was cut: over the same bytes, two cuttings can name two different
members that both match.

## `match_prefix`: a match from the first byte

A `match_func` with `match_prefix: true` ([cli.md](cli.md#match_prefix--a-match-from-the-first-byte))
answers the match that starts at the first byte and may end before the input's
end — Go's `FindIndex` of `\A(?:regexp)`, the same answer as its whole-input
export. As a stream it is one-shot, and differs from a plain `match_func`
stream in WHEN it answers: the push that DECIDES the match — a match recorded
and nothing of higher priority still alive — answers COMPLETE, and `step` then
gives the end and DONE. `[A-Z]+ /\S* HTTP/1\.[01]\r\n` answers at the byte
after the request line's `\n`, however much follows; `a(?:b*c)?` over `abbb…`
waits for a `c` or a byte that is neither, and answers 1 if it is the latter.
A push that kills every attempt answers COMPLETE with no match.

A push that decides nothing gives a KEEP COUNT at NEED INPUT: the bytes pushed
after a recorded end that waits for its decision (0 when none waits). It is
rebase's floor — `rebase(y)` with y under it is the below-floor error — since a
waiting end must not move below position 0 (`a(?:b*c)?` over `abbb`, then
`rebase(0)`, would put the end at −3). The stream keeps no input: a caller that
wants the matched BYTES keeps them, as it would for any one-shot stream.

## Positions, the keep count and `rebase`

Positions are STREAM positions: 0 is the first byte pushed, and they count on
across chunks. They are 32-bit: a stream that reaches 4 GiB answers the
position-overflow error at the push that would pass it. `rebase` renumbers:

- `rebase(y)` makes the next byte pushed position y.
- On a find stream, it is allowed on a new stream, and after NEED INPUT until
  a push takes a byte, with `y >= keep`. Below the keep count it is the
  below-floor error and nothing changes; at another time, the rebase-not-now
  error.
- On a `match_func` stream it is allowed at any time, with any y: the next
  byte pushed is position y, and the answer — the input's end — counts from
  there. A `match_prefix` stream has a floor: y >= its keep count (below,
  the below-floor error and nothing changes).

**The keep count.** NEED INPUT on a find stream carries a count `keep`: only
the last `keep` bytes pushed can still be part of a match not reported yet.
A caller that needs a match's BYTES — to print the matched line, to parse it
with a `groups_func` — keeps the bytes pushed, and at each NEED INPUT drops all
but the last `keep` of them. Rebasing there with `rebase(keep)` makes position
0 the first kept byte, so a match's start and end index the kept bytes
directly and positions never grow. Every example that prints matches does
exactly this.

> **WARNING: the keep count is the CALLER's memory.** The stream stores none
> of those bytes, and `max_memory` does not cover them. On ordinary input the
> count is small — the start of the line or row being matched. On
> adversarial input it is not: a line that never ends, a quote never closed,
> keeps every byte, up to 2 GiB. A caller that keeps those bytes must set its
> own limit, as every example does (1 MiB, an error naming the offset past
> it).

An attempt alive for more than 2 GiB is the attempt-too-old error: the stream
is dead.

## Read-past and `unbounded_buffer`

To decide a match's END, a stream may have to read PAST it: `[a-z]+` has
ended only when the next byte is not a letter; `a\w*z|a` over `aaaa…` has
matched `a` only once it is clear no `z` follows, which may be the end of the
input. The bytes read past an undecided end are the stream's own, kept in its
input buffer, because the search restarts there.

- Most patterns read a BOUNDED number of bytes past a match (K, reported by
  `compile --verbose`): one byte for `[a-z]+`, none for a literal.
- Some read an UNBOUNDED number: a greedy loop whose class contains what
  follows it — `[^']*'`, `[\w.]+\.[a-z]{2,}`, `a\w*z|a`. Such a pattern is a
  compile error unless the entry says `unbounded_buffer: SIZE`.

`unbounded_buffer` is the per-stream CAP on those kept bytes — a cap on KEPT
BYTES, not on memory. Past it the stream answers its own error,
unbounded-buffer-cap, and is dead: raise the setting, or the input is
adversarial. Over the kept bytes the stream keeps NOTES, which keep its work
linear (without them, `a\w*z|a` over `a`×n re-reads the tail at every match:
quadratic). The notes add about ⌈rows / 8⌉ bytes per kept byte, `rows` a
property of the pattern; `compile --verbose=full` reports it per export as
the notes record and the largest notes buffer a stream asks for. Measured on
the unbounded patterns of perftest and the examples: 1-5 bytes per kept byte;
on a 96-pattern WAF set, p50 2, p90 8, max 50.

**64 KiB is the recommended starting value.** Measured over 39 MB of ordinary
files — HTML, JSON, JavaScript, CSS, logs, prose, Go source, base64 data-URI
pages — each as one stream:

| Unbounded patterns | over 16 KiB | over 64 KiB | over 256 KiB | over 1 MiB | most kept |
|---|---|---|---|---|---|
| the examples (18) | 1 | 0 | 0 | 0 | 27,875 B |
| perftest (9) | 2 | 2 | 1 | 0 | 325,571 B |
| a WAF rule set (96) | 10 | 5 | 2 | 1 | 1,962,603 B |

The patterns that pass 64 KiB are those whose class runs across whole
documents: `` `[^`]+` `` over minified JavaScript, and a WAF rule's
`[^']*'…;` over a 2 MB CSS file kept the WHOLE file. For such a pattern
the kept bytes are bounded by the input, not by the pattern; set the cap from
the largest input you accept, or rewrite the class to stop at a line end.

### Overlapping sets: pending starts

An overlapping set's `find` stream reads every byte once and keeps no input
bytes: each push's bytes are given back as soon as they are read. What it
keeps instead is every START whose match is not decided yet: a member that
may still match from there. Each such start takes 16 bytes per member still
alive from it, in the stream's notes.

- When every member's match has a bounded length — `abc`, `[a-z]{2,8}@`,
  `\d{3}-\d{4}` — the starts pending at once are bounded too, the stream sizes
  its notes itself, and `unbounded_buffer` is not needed.
- A member whose match can grow without bound — `b+`, `[a-z]+`, `a\w*z` —
  keeps a start pending for as long as its match may still grow: `b+` over a
  run of `b`s keeps EVERY start of the run pending until the run ends, because
  the match from each one ends there. Unlike a find that is not overlapping,
  this holds for a plain `[a-z]+` too, which reads only one byte past its
  match. Such a set is a compile error unless the entry says
  `unbounded_buffer: SIZE`.

For an overlapping set `unbounded_buffer` is the CAP on the notes that hold
the pending starts. The notes are asked for as they are needed, up to it; past
it the stream answers its own error, pending-starts-cap, and is dead. With
`unbounded_buffer: 64KiB`, the set {`fo+[0-9]`, `b+`, `q?[a-z]@`} holds 4,093
to 4,095 pending starts: a run of 4,096 `b`s, every one a start `b+` still
matches from, ends the stream with that error, and a run of 4,094 does when
it is pushed a byte at a time (on the last byte of a push the next byte is not
known yet, so every member that can begin there is started). An input built to do so — a long run of bytes from which a member
keeps matching — kills it at any setting; the setting decides how long such
a run may be, and it costs memory only while starts are pending. Raise it to
the longest run of one member's match you accept (16 bytes a byte, per such
member), and treat the error as a rejected input.

The keep count of an overlapping stream is the distance back to the earliest
pending start, which can be far larger than what the stream itself keeps: it
is the floor of `rebase`, and the bytes a caller keeps to read a result's text
are its own.

## Errors

| Error | When | After it |
|---|---|---|
| out of memory | `push`: the input buffer cannot grow; open: the stream's fixed memory | `push`: retryable — nothing taken; free memory (close another stream) and push again |
| out of memory | `step`: the notes cannot be had | FATAL: the stream is dead, every later call answers it; only close |
| stream finished | `push` or `finish` after `finish` | nothing changed |
| below floor | `rebase(y)` with y under the keep count | nothing changed |
| rebase not now | `rebase` at any time but those above | nothing changed |
| position overflow | a position would pass 2³² − 1 (2³² − 2 on a `groups_func` stream): a push, or `rebase(2³² − 1)` on a `groups_func` stream | nothing changed; a push: rebase first, a rebase: use a lower y |
| unbounded-buffer cap | more kept bytes than `unbounded_buffer` | FATAL |
| attempt too old | a match attempt alive for more than 2 GiB | FATAL |
| pending-starts cap | an overlapping set's `find`: more pending match starts than `unbounded_buffer` holds | FATAL |
| input closed | a `wasi: 0.3.0` component's `push` after the writer of the stream's input was dropped | nothing taken; the stream answers it to every later push of bytes |

Their names per language:

| Error | Rust (`Error::`) | Go | C / AssemblyScript | JS / TS (thrown `Error`) | WIT (`error-code`) |
|---|---|---|---|---|---|
| out of memory | `OutOfMemory` | `ErrOutOfMemory` | `RX_ERR_OUT_OF_MEMORY` | `… out of memory …` | `out-of-memory` |
| stream finished | `StreamFinished` | `ErrStreamFinished` | `RX_ERR_STREAM_FINISHED` | `… the stream is finished …` | `stream-finished` |
| below floor | `BelowFloor` | `ErrBelowFloor` | `RX_ERR_BELOW_FLOOR` | `rebase below the stream's floor …` | `below-floor` |
| position overflow | `PositionOverflow` | `ErrPositionOverflow` | `RX_ERR_POSITION_OVERFLOW` | `… would pass 2^32 - 1 …` | `position-overflow` |
| unbounded-buffer cap | `UnboundedBufferCap` | `ErrUnboundedBufferCap` | `RX_ERR_UNBOUNDED_BUFFER_CAP` | `… more bytes than its unbounded_buffer …` | `unbounded-buffer-cap` |
| rebase not now | `RebaseNotNow` | `ErrRebaseNotNow` | `RX_ERR_REBASE_NOT_NOW` | `rebase is allowed only …` | `rebase-not-now` |
| attempt too old | `AttemptTooOld` | `ErrAttemptTooOld` | `RX_ERR_ATTEMPT_TOO_OLD` | `… alive for more than 2 GiB …` | `attempt-too-old` |
| pending-starts cap | `PendingStartsCap` | `ErrPendingStartsCap` | `RX_ERR_PENDING_STARTS_CAP` | `… more pending match starts than its unbounded_buffer …` | `pending-starts-cap` |
| input closed | `InputClosed` | `ErrInputClosed` | `RX_ERR_INPUT_CLOSED` | `push after the writer of the stream's input was dropped …` | `input-closed` |

The pending-starts cap is named only by the stubs and WIT of a config with an
overlapping streaming set, the only stream that can answer it. Input closed is
in the WIT of a `wasi: 0.3.0` component only, the only one that can answer it,
but EVERY stream stub declares it: a stub's API does not change with the output
kind or the WASI version, so code written against one builds against the
others.

## Memory

WHO holds a stream's memory depends on the output kind (see
[memory.md](memory.md) for the whole picture):

- **A module build** — merged (Rust, Go, C, AssemblyScript) or standalone
  (JavaScript, TypeScript): the generated STUB holds all of it — the state
  block, the results buffer, a find stream's input buffer and notes. The
  module holds none and never grows memory for a stream. In a merged build
  that memory is the program's; with `max_memory` set, the stub counts every
  open stream's against it and answers out of memory past it. In a standalone
  build it is regions of the module's memory, under its `max_memory` maximum.
- **A component**: the COMPONENT holds it, on its own heap; `max_memory` caps
  the component's memory.

Per open stream: a one-shot stream a few dozen bytes; a find stream also its
input buffer — up to `max_input_buffer` (with no limit set, it grows to the
largest chunk pushed plus the bytes kept) — and, with `unbounded_buffer`, its
notes. An overlapping set's `find` keeps no bytes in its input buffer, only
the chunk being read; its notes hold its pending starts (see "Overlapping
sets: pending starts"). `max_memory` counts EVERY open stream: a service that opens one stream
per request shares one budget among them, and an adversarial input can make
ONE stream's notes ask for memory, so out of memory from `step` is to be
expected there. `regexped compile` WARNS for each streaming find with
`unbounded_buffer` when `max_memory` is not set: each stream is capped, but
nothing caps all of an instance's open streams together.

WebAssembly memory NEVER SHRINKS: memory grown for streams — a burst of open
streams, one stream's large input buffer or notes — stays the instance's after
they close. Closed streams' memory is reused by the next ones; the instance
gives it back only when it ends.

A caller of the module's exports directly (not through a generated stub) hands
over each stream's state block by address; the address is NOT CHECKED, so a
block handed over must be the one `open` initialised (see
[wasm.md](wasm.md)).

`compile --verbose` reports each stream's state block, answer area, K and
input-buffer minimum; `--verbose=full` its automaton and notes.

Close is MANDATORY in every language — Rust's `Drop` does it, the others are
explicit:

| Language | Close | Frees |
|---|---|---|
| Rust | `Drop` | the stream's buffers; its bytes on `max_memory`'s count |
| Go | `Close()` | the same; Go has no finalizer for it |
| C | `<f>_close(&s)` | the input and notes buffers it allocated (`malloc`), or nothing for the caller's |
| AssemblyScript | `close()` | its `heap.alloc` blocks |
| JS / TS | `close()` or `using` (`Symbol.dispose`) | its regions of the module's memory |
| component | dropping the resource | everything, inside the component |

## Costs

**Streams are built for chunks of hundreds to thousands of bytes**, which is
what a file, socket or HTTP body reader hands over. Every stream's code is
optimised for that size: wherever a faster walk over 100 bytes and more costs
something on a tiny chunk, the tiny chunk pays. A push of a few bytes costs
more per byte than a push of a few hundred, so a caller whose source delivers
small pieces (a byte or a short token at a time) should collect them into a
larger chunk before pushing.

**What a stream costs against the whole-input export of the same regexp is
measured in [streaming_perf.md](streaming_perf.md)**: in fuel (WASM
instructions, exact), for single patterns and sets, every capability, over
1 MiB inputs pushed in chunks of 256 B to 64 KiB — with the tool that measures
your own config and input the same way.

The streams that cost most are finds whose whole-input body jumps to a literal
in the MIDDLE of the pattern with a SIMD scan: a stream has to follow every
attempt with its automaton instead. A pattern with a prefix literal keeps its
SIMD scan while idle in a stream too, and so does one whose literal of 2+
bytes sits behind a prefix of BOUNDED length (`[a-zA-Z]{2,8}://\S+` scans for
`://` and starts the automaton up to 8 bytes before it; case-insensitive
letters included) — a find stream, and a set's `scan_any` / `scan_all`, where
such a member gets an automaton of its own. An attempt inside a loop that few
bytes leave (`[^\n]*`, `[^,\n]*`) is crossed 16 bytes at a time; `compile
--verbose` lists these under the stream ("while idle", "in a looping state").

A streaming set's `scan_any` over several automata (`--verbose` lists them)
runs each over 4 KB of a chunk before the next takes the same 4 KB, so a match
the last one finds early in a large chunk does not wait for the others to read
all of it.

A streaming set's module is 12× to 40× the size of the whole-input one (its
product automata).

A component's every push copies the chunk into the component (about 0.6-0.9
ns per byte), and a find stream's push copies what it takes once more, into
its input buffer. Under `wasi: 0.3.0` the input comes through a `stream<u8>`:
ONE copy, by the host, from the caller's chunk into the stream — 2.4× to 2.8×
faster than 0.2 at 64 KiB chunks, slower below about 768 bytes (see
[component.md](component.md#wasi-030-the-input-through-a-streamu8)). A find
stream's step at the default `results_per_call: 1`
crosses the component boundary once per result: raise it for match-dense
input.
