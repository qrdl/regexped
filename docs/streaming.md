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

A `groups_func` stream works in one of two ways, the choice a whole-input
`groups_func` gets ([engines.md](engines.md)):

- **one read** — an automaton that reads each byte once, finds the matches and
  fills their groups: `([a-z]+)-([0-9]+)`;
- **the find first** — the `find_func` stream of the same regexp, which goes
  straight to a literal where it has one, then a second look at each match for
  its groups: `(\w+)=(\w+)`, `"([^"]*)"`, a regexp that may read any distance
  past a match, or one whose groups automaton is over `max_states`.

The two give the same results. They differ in what the stream keeps, and so in
when `max_input_buffer` is required (below). `regexped compile --verbose=full`
names the way under the stream.

What does not stream, and is refused at config load with a message naming the
entry:

- `hints: [batch-find]` (a stream takes several results per call with
  `batch: true`, below), and a set's `prefer-match` / `prefer-no-match` (a
  set's stream takes no hint; a pattern's `find_func` and `groups_func`
  streams do);
- `anchor_literal:` where no export would scan for it;
- a setting where it cannot act: `max_input_buffer` and `batch: true` act only
  on a find stream.

## The settings

```yaml
streaming: true                # on, every setting at its default
streaming: {}                  # the same
streaming:
  max_input_buffer: 64KiB      # the most bytes one find stream keeps for a match not decided yet (below);
                               #   no default, 4 bytes to 4 GiB − 1
  max_states: 8192             # every automaton of the entry; default 4,096 (16,384 Unicode), at most 65,536
```

Sizes take the units `max_memory` takes (`KB`/`MB` = 1,000, `KiB`/`MiB` =
1,024). `max_states` bounds the automata a stream adds, and one over it is a
compile error naming the entry (a `groups_func` whose automaton is over it takes
the find first instead). A `find_func` stream, and a `groups_func` stream that
takes the find first, also use the pattern's whole-input find and capture code,
which `max_dfa_states` bounds as it always does; on the other streams
`max_dfa_states` has no effect.
`max_states` is at most 65,536 (a load error above it): a streaming table
numbers its states in 16 bits. A set's `find` has a second, fixed limit on the
code of one combined automaton; a set over it is split, never refused
([sets.md](sets.md#streaming-sets)).

### Several results per call: `batch: true`

`batch: true` on the ENTRY — beside `streaming:`, not inside it — lets the
caller open its find streams with a BATCH SIZE: how many results the stub
takes from the module in one call. `step` still gives them one at a time, and
never waits for a batch to fill. It saves calls into the module where matches
are many; in JavaScript, TypeScript and a component each call crosses a
boundary, in a merged module it is an ordinary call.

```yaml
patterns:
  - regexp: '[a-z]+@[a-z]+\.com'
    find_func: mail
    batch: true
    streaming: {max_input_buffer: 64KiB}
```

| Language | One result per call | A batch of 16 |
|---|---|---|
| JS, TS | `mail()` | `mail(16)` |
| Rust | `mail()?` | `mail_batch(16)?` |
| Go | `mail()` | `mail_batch(16)` |
| C | `mail_open(&s)` | `mail_batch_open(&s, results, 16)`, `results` the caller's array of 16 |
| AssemblyScript | `mail()` | `mail_batch(16)`, null for a size out of range |

A size of 0 is the bad-batch-size error, and so is one whose results pass
2 GiB − 1: more than 268,435,455 for a `find_func` (8 bytes each), 178,956,970
for a set (12), or (2³¹ − 1) / (8 × groups) for a `groups_func`, group 0
counted. JavaScript and TypeScript bring the size into that range instead.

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
  several chunks before stepping, as far as the buffer goes — read-ahead.

### Flow control

On a find stream with `max_input_buffer`, `push` may take FEWER bytes than the
chunk: the input buffer is full. That is not an error. The caller steps — the stream
reads what it holds and frees room — and pushes the rest. Every example does
this: the chunk is kept until a push has taken all of it, and the next read
from the source waits.

On a `groups_func` of one read and a set's `find`, `max_input_buffer` must be at
least K + 4 bytes, K the most bytes the pattern reads past a match before it is
decided (`compile --verbose` reports K as "reads up to K B past a match");
under it the config is a compile error. Keep it WELL above K: at K + 4 a push
takes 4 bytes at a time. And a caller that pushes ahead of reading — push,
push, push without stepping — with the buffer at its limit is slow: each push
moves the kept bytes to the front for a few bytes of room. It stays linear in
the input, but steps between pushes are cheaper.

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

> **WARNING: the keep count is the CALLER's memory.** `max_memory` does not
> cover those bytes. On ordinary input the count is small — the start of the
> line or row being matched. On adversarial input it is not: a line that never
> ends, a quote never closed, keeps every byte.
>
> - On a `find_func` stream, and a `groups_func` stream that takes the find
>   first, `max_input_buffer` limits it: the stream keeps the same bytes itself
>   and stops with the input-buffer cap error, so the count never passes twice
>   the setting (below).
> - On a `groups_func` of one read and a set's `find` nothing does, up to 2 GiB: the stream
>   stores none of a match still open. A caller that keeps those bytes must set
>   its own limit.

An attempt alive for more than 2 GiB is the attempt-too-old error: the stream
is dead.

## What a find stream keeps: `max_input_buffer`

A find stream keeps the end of its input for as long as a match there is not
decided. Whether that can grow without end decides whether the entry must say
`max_input_buffer`, the most bytes ONE stream may keep; without it, such an
entry is a compile error. **64 KiB is a good starting value.**

| Stream | It keeps | `max_input_buffer` is required when |
|---|---|---|
| `find_func` | the text from the earliest place a match may still start | a match can have any length: `[a-z]+`, `"[^"]*"` |
| `groups_func`, the find first | the same | the same: `(\w+)=(\w+)`, `"([^"]*)"` |
| `groups_func`, one read | the bytes read past a match's end before that end is certain | never: `([a-z]+)-([0-9]+)` |
| a set's `find` | the same | that number has no bound: `[\w.]+\.[a-z]{2,}`, `a\w*z\|a` |
| a set's `find` with `overlapping: true` | no text; 16 bytes per start not decided yet | a member's match can have any length ("Overlapping sets", below) |

Past the limit the stream answers its own error, input-buffer cap, and is dead:
raise the setting, or the input is adversarial. Every match certain before that
has been given.

**On a `find_func` stream, and a `groups_func` stream that takes the find first,
the limit is the longest match you accept.** With
`max_input_buffer: 64KiB` a line of 70,000 bytes ends a stream of
`(?m)^[^\n]* ERROR [^\n]*` with the error, and so does a run of 70,000 letters
under `[a-z]+@[a-z]+\.com`, though it holds no match: until it ends, an
address may still begin there. Text no match can start in is dropped at once,
however long.

**Such a stream may keep up to twice the limit for a while.** Some texts decide
their open starts one at a time, and the kept text is searched again after
each: `a(?:[^,]*,){8}b` over `a,a,a,a,a,a,a,a,` and a long text, where every
later comma decides one start. To keep the total work proportional to the
input, a stream may search again 2 bytes for every byte pushed, plus 4,096;
once that is used up it waits for more input, or for `finish`. While it waits
the limit is not judged and the buffer may grow to twice `max_input_buffer`,
and a match may be given later than it was certain. It is never lost and never
wrong. Ordinary text does not get there.

**A match is given as soon as it is certain**, with one exception: where the
automaton that decides it is over `max_states`, long counted repeats
(`x{1,500}`) are treated in it as endless ones, and a match may then wait until
its start is further back than the longest match, or until the input ends.
`compile --verbose=full` says which: "reports a match as soon as it is
certain", or "once its start is more than N B old". And a `groups_func` stream
that takes the find first, of a regexp with `\b`, `\B` or `$`, gives a match that
ends exactly where the bytes pushed end once the next byte, or `finish`, is
there: a group may depend on it.

A set's `find` that reads past a match without bound keeps
NOTES over the kept bytes, so that its work stays linear (without them,
`a\w*z|a` over `a`×n re-reads the tail at every match: quadratic). They add
about ⌈rows / 8⌉ bytes per kept byte, `rows` a property of the pattern;
`compile --verbose=full` reports it as the notes record and the largest notes
buffer a stream asks for. Measured on the unbounded patterns of perftest and
the examples: 1-5 bytes per kept byte; on a 96-pattern WAF set, p50 2, p90 8,
max 50. How many bytes such patterns keep past a match, over 39 MB of ordinary
files — HTML, JSON, JavaScript, CSS, logs, prose, Go source, base64 data-URI
pages — each as one stream:

| Patterns with an unbounded read-past | over 16 KiB | over 64 KiB | over 256 KiB | over 1 MiB | most kept |
|---|---|---|---|---|---|
| the examples (18) | 1 | 0 | 0 | 0 | 27,875 B |
| perftest (9) | 2 | 2 | 1 | 0 | 325,571 B |
| a WAF rule set (96) | 10 | 5 | 2 | 1 | 1,962,603 B |

The patterns that pass 64 KiB are those whose class runs across whole
documents: `` `[^`]+` `` over minified JavaScript, and a WAF rule's
`[^']*'…;` over a 2 MB CSS file kept the WHOLE file. For such a pattern
the kept bytes are bounded by the input, not by the pattern; set the limit from
the largest input you accept, or rewrite the class to stop at a line end.

### Overlapping sets: pending starts

An overlapping set's `find` stream reads every byte once and keeps no input
bytes: each push's bytes are given back as soon as they are read. What it
keeps instead is every START whose match is not decided yet: a member that
may still match from there. Each such start takes 16 bytes per member still
alive from it, in the stream's notes.

- When every member's match has a bounded length — `abc`, `[a-z]{2,8}@`,
  `\d{3}-\d{4}` — the starts pending at once are bounded too, the stream sizes
  its notes itself, and `max_input_buffer` is not needed.
- A member whose match can grow without bound — `b+`, `[a-z]+`, `a\w*z` —
  keeps a start pending for as long as its match may still grow: `b+` over a
  run of `b`s keeps EVERY start of the run pending until the run ends, because
  the match from each one ends there. Unlike a find that is not overlapping,
  this holds for a plain `[a-z]+` too, which reads only one byte past its
  match. Such a set is a compile error unless the entry says
  `max_input_buffer: SIZE`.

For an overlapping set `max_input_buffer` is the CAP on the notes that hold
the pending starts. The notes are asked for as they are needed, up to it; past
it the stream answers its own error, pending-starts-cap, and is dead. With
`max_input_buffer: 64KiB`, the set {`fo+[0-9]`, `b+`, `q?[a-z]@`} holds 4,093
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
| input-buffer cap | more kept bytes than `max_input_buffer` | FATAL |
| attempt too old | a match attempt alive for more than 2 GiB | FATAL |
| pending-starts cap | an overlapping set's `find`: more pending match starts than `max_input_buffer` holds | FATAL |
| bad batch size | opening with a batch size of 0, or over the most ("Several results per call") | no stream was opened; a component's stream answers it to the first `next` and is dead |
| input closed | a `wasi: 0.3.0` component's `push` after the writer of the stream's input was dropped — only to a caller that drives the WIT itself: a stub keeps the writer | nothing taken; the stream answers it to every later push of bytes |

Their names per language:

| Error | Rust (`Error::`) | Go | C / AssemblyScript | JS / TS (thrown `Error`) | WIT (`error-code`) |
|---|---|---|---|---|---|
| out of memory | `OutOfMemory` | `ErrOutOfMemory` | `RX_ERR_OUT_OF_MEMORY` | `… out of memory …` | `out-of-memory` |
| stream finished | `StreamFinished` | `ErrStreamFinished` | `RX_ERR_STREAM_FINISHED` | `… the stream is finished …` | `stream-finished` |
| below floor | `BelowFloor` | `ErrBelowFloor` | `RX_ERR_BELOW_FLOOR` | `rebase below the stream's floor …` | `below-floor` |
| position overflow | `PositionOverflow` | `ErrPositionOverflow` | `RX_ERR_POSITION_OVERFLOW` | `… would pass 2^32 - 1 …` | `position-overflow` |
| input-buffer cap | `InputBufferCap` | `ErrInputBufferCap` | `RX_ERR_INPUT_BUFFER_CAP` | `… more bytes than its max_input_buffer …` | `input-buffer-cap` |
| rebase not now | `RebaseNotNow` | `ErrRebaseNotNow` | `RX_ERR_REBASE_NOT_NOW` | `rebase is allowed only …` | `rebase-not-now` |
| attempt too old | `AttemptTooOld` | `ErrAttemptTooOld` | `RX_ERR_ATTEMPT_TOO_OLD` | `… alive for more than 2 GiB …` | `attempt-too-old` |
| pending-starts cap | `PendingStartsCap` | `ErrPendingStartsCap` | `RX_ERR_PENDING_STARTS_CAP` | `… more pending match starts than its max_input_buffer …` | `pending-starts-cap` |
| bad batch size | `BadBatchSize` | `ErrBadBatchSize` | `RX_ERR_BAD_BATCH_SIZE` (AssemblyScript: null) | — | `bad-batch-size` |
| input closed | — | — | — | — | `input-closed` |

The pending-starts cap is named only by the stubs and WIT of a config with an
overlapping streaming set, the only stream that can answer it, and bad batch
size only by those of a config with `batch: true` on a streaming entry. Input
closed is
in the WIT of a `wasi: 0.3.0` component only, and no stub names it: a stub
keeps the writer of its stream's input for as long as the stream lives, so only
a caller that drives the WIT itself can receive it.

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
input buffer — with no `max_input_buffer` it grows to the largest chunk pushed
plus the bytes kept; with it, to at most that size on a `groups_func` of one
read and a set, and to twice that and 8 bytes on a `find_func` and a
`groups_func` that takes the find first — and its notes. These two's notes hold the starts it keeps text for and what its find
notes down per byte (`compile --verbose=full`: "per open stream, grows with its
input buffer"). An overlapping set's `find` keeps no bytes in its input buffer, only
the chunk being read; its notes hold its pending starts (see "Overlapping
sets: pending starts"). `max_memory` counts EVERY open stream: a service that opens one stream
per request shares one budget among them, and an adversarial input can make
ONE stream's notes ask for memory, so out of memory from `step` is to be
expected there. `regexped compile` WARNS for each streaming find with
`max_input_buffer` when `max_memory` is not set: each stream is capped, but
nothing caps all of an instance's open streams together.

WebAssembly memory NEVER SHRINKS: memory grown for streams — a burst of open
streams, one stream's large input buffer or notes — stays the instance's after
they close. Closed streams' memory is reused by the next ones; the instance
gives it back only when it ends.

A caller of the module's exports directly (not through a generated stub) hands
over each stream's state block by address; the address is NOT CHECKED, so a
block handed over must be the one `open` initialised (see
[wasm.md](wasm.md)).

`compile --verbose=full` reports each stream's state block, answer area,
input-buffer minimum, its automaton and its notes.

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

A `find_func` stream, and a `groups_func` stream that takes the find first, run
the pattern's whole-input find over the bytes they keep, so whatever makes that find fast — a SIMD scan for a literal, a
`prefer-match` or `prefer-no-match` hint, `anchor_literal:` — makes the stream
fast too. They cost most where matches are long and chunks are small: each push
into the middle of a match has to be followed to know whether the match goes
on.

The other streams follow every byte with an automaton of their own. A pattern
with a prefix literal keeps a SIMD scan while idle, and so does one whose
literal of 2+ bytes sits behind a prefix of BOUNDED length
(`[a-zA-Z]{2,8}://\S+` scans for `://` and starts the automaton up to 8 bytes
before it; case-insensitive letters included) — a `groups_func` stream of one
read, and a set's `scan_any` / `scan_all`, where such a member gets an automaton of its
own. An attempt inside a loop that few bytes leave (`[^\n]*`, `[^,\n]*`) is
crossed 16 bytes at a time; `compile --verbose=full` lists these under the
stream ("while idle", "in a looping state").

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
stream's step crosses the component boundary once per result: open it with a
batch size ("Several results per call") for match-dense input.
