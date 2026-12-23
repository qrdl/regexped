# csv-stream — a streaming find with goroutines, Go on wasmtime

The [csv](../csv) example, reading its input as a STREAM: a writer goroutine
reads stdin in 4 KiB chunks and sends them into a channel; `csvRows` owns a
`find_csv_row` stream in a goroutine of its own and sends every row it finds;
`main` ranges over the rows in a plain loop and parses each one with the
whole-input `parse_csv_row` groups search (an entry of its own without
`streaming:` — a `groups_func` on a streaming entry would stream too).

```
make run
```

```
=== testdata.csv ===
@0      id=1      name=John Doe                   email=john@example.com
@28     id=2      name=Jane "Jenny" Smith         email=jenny@test.org
@101    id=4      name=Alice Wonderland           email=alice@company.co.uk
@140    id="5"    name=Carol Brown                email=carol@somewhere.net
6 rows total, 4 valid, 2 with invalid email

=== 50,000 generated rows ===
50000 rows total, 42858 valid, 7142 with invalid email
```

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Go 1.23+ | [go.dev/dl](https://go.dev/dl/) |
| `wasm-merge` | from [Binaryen](https://github.com/WebAssembly/binaryen/releases): unpack a release and put its `bin/` on `PATH` |
| `wasmtime` | `curl https://wasmtime.dev/install.sh -sSf \| bash` — see [wasmtime.dev](https://wasmtime.dev) |

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `final.wasm`: the stub, the guest, the patterns, merged | `regexped`, Go, `wasm-merge` |
| `make run` | builds if needed, then runs `final.wasm` on `testdata.csv` and on 50,000 generated rows | all of the above, plus `wasmtime` |
| `make clean` | removes the build outputs | — |

## What it shows

- **The channel helper is the example's, not the stub's.** The generated stub
  gives the stream itself — `find_csv_row()`, `Push`, `Step`, `Finish`,
  `Rebase`, `Close`; `csvRows` is one way to put it behind channels.
- **Flow control.** `max_input_buffer: 64KiB` in the config: a `Push` takes
  only what fits, and `csvRows` pushes the rest of the chunk at the next
  `StepNeedInput`, after the stream has read what it holds. The writer
  goroutine waits on the channel meanwhile.
- **The keep count and `Rebase`.** At `StepNeedInput` only the last `Keep`
  bytes pushed can still be part of a row not reported yet. `csvRows` drops
  the bytes before them and calls `Rebase(Keep)`, so stream positions index
  its kept bytes directly.
- **A limit on the longest row.** Until a row ends, a match may still start at
  its first byte, so the stream keeps the row, and so does `csvRows`.
  `max_input_buffer` is also the limit on that: a longer row ends the stream
  with an error from `Step`.
- **`Close` is mandatory**, as for every Go stream and iterator: it gives the
  stream's memory back (to `max_memory`'s count when the config sets one).

See [docs/streaming.md](../../../../docs/streaming.md) and
[docs/go-api.md](../../../../docs/go-api.md).
