# streamtest

Compares a config's **streams** with its whole-input exports, in fuel (WASM
instructions executed, exact and the same on any machine).

```bash
make run ARGS="-config ../../regexped.yaml -input access.log"
```

`-config` takes the YAML `regexped compile` reads; `-input` is any file, and
may be repeated. Every export that can stream — a pattern's `match_func` and
`find_func`, every capability of a set — is compiled twice, as the whole-input
export and as a stream, and both are driven over the same input:

- the **whole-input export** as a generated stub drives it: one call for
  `match_func`, `match_any`, `match_all`, `scan_any`, `scan_all`; one call per
  match for a pattern's find, one per matching position for a set's;
- the **stream** with the input pushed in chunks of each `-chunks` size
  (default `256,1KiB,4KiB,16KiB,64KiB`), a step after every push.

An entry is measured whether or not it says `streaming:`. One that does keeps
its settings; one that does not is measured with `streaming: true`. An entry
that cannot be compiled as a stream is reported with the reason — a find that
needs `unbounded_buffer`, a hint that cannot act on a stream, an
`overlapping: true` set — and the run goes on.

```
cases/secrets.yaml over inputs/secrets.txt (1,048,589 bytes); chunk columns: the stream's fuel ÷ the whole-input drive's
entry            export                    answer      whole-input fuel/byte  256 B  1 KiB  4 KiB  16 KiB  64 KiB  notes
pattern aws_key  aws_keys (find_func)      14 matches                   1.50  1.97×  1.26×  1.07×   1.02×   1.01×   none
set secrets      secrets_find (find)       96 matches                   9.82  2.39×  1.50×  1.28×   1.22×   1.21×   none
```

- **answer** is what the whole-input export reported. Every stream's answer
  is compared with it, and a difference fails the run (`DIFFERS`, exit code 1).
  For `match_any` and `scan_any` only "some member matched" is compared: a set
  with several matching members may answer any of them.
- **whole-input fuel/byte** is the whole-input drive's fuel over the input's
  length.
- A **chunk column** is the stream's fuel as a multiple of that; `-abs` prints
  its fuel per input byte instead.
- **notes** is the size of the notes buffer a find stream held at its end:
  `none` for a stream that never armed (see
  [streaming.md](../../docs/streaming.md), "Read-past").

`-md` prints Markdown tables.

## What the fuel covers

The module's instructions, and nothing else. A find stream's caller copies
every chunk into the stream's input buffer and moves the bytes the stream
keeps; that work is the caller's and is not in the count. Neither is the copy
of the whole input a standalone module's caller makes for a whole-input call.
See [streaming_perf.md](../../docs/streaming_perf.md).

## The inputs of docs/streaming_perf.md

```bash
make inputs    # inputs/*.txt, a little over 1 MiB each, from a fixed seed
make doc       # every table of the doc, as Markdown
```

`go run . -kinds` lists the generated kinds; `go run . -gen log -o my.log
-size 4194304` writes one of another size. The configs are in `cases/`.

Build with the Go toolchain the other tools use (`go 1.27`); the tool needs no
other program.
