# stream-errors — a streaming find, synchronous Rust on wasmtime

Prints every log line that reports an error, reading the log from stdin in
4 KiB chunks. The whole log is never in memory: the stream reads each chunk as
it is pushed, and the program keeps only the bytes a match not reported yet
can still start in.

```
make run
```

builds the Rust guest for `wasm32-wasip1`, compiles the pattern, merges the
two with `regexped merge` and pipes a 1.2 MB log of 20,000 lines through it:

```
21848-21890: 2026-12-03 10:08:20 ERROR disk 500 is full
...
908809-908853: 2026-12-03 10:33:20 ERROR disk 20000 is full
```

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Rust with the `wasm32-wasip1` target | [rustup.rs](https://rustup.rs), then `rustup target add wasm32-wasip1` |
| `wasm-merge` | from [Binaryen](https://github.com/WebAssembly/binaryen/releases): unpack a release and put its `bin/` on `PATH` |
| `wasmtime` | `curl https://wasmtime.dev/install.sh -sSf \| bash` — see [wasmtime.dev](https://wasmtime.dev) |

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `final.wasm`: the stub, the guest, the pattern, merged | `regexped`, Rust, `wasm-merge` |
| `make run` | builds if needed, then pipes a generated 1.2 MB log through `final.wasm` | all of the above, plus `wasmtime` |
| `make clean` | removes the build outputs | — |

## What it shows

- **One synchronous loop** over `step()`: a match is printed; `NeedInput(keep)`
  reads the next chunk from stdin and pushes it; `Done` ends the loop. At the
  end of stdin the program calls `finish()`, and the matches that needed the
  end of the input come from the next steps.
- **Flow control.** The config sets `max_input_buffer: 64KiB`, so a push takes
  only what fits (`Pushed::Taken(n)` with `n` below the chunk's length). The
  rest of the chunk is pushed at the next `NeedInput`, after the stream has
  read what it holds.
- **The keep count and `rebase`.** At `NeedInput(keep)` only the last `keep`
  bytes pushed can still be part of a match not reported yet. The program
  drops everything before them and calls `rebase(keep)`: stream position 0 is
  then the first kept byte, so a match's `(start, end)` index the kept bytes
  directly and positions never grow past what is kept.
- **A limit on the kept bytes.** A line that never ends keeps every byte of
  it: the stream stores none of those bytes, the program does. Past 1 MiB the
  program stops with an error naming the offset:

  ```
  $ head -c 1100000 /dev/zero | tr '\0' x | wasmtime run final.wasm
  stream_errors: a line longer than 1048576 bytes at offset 0
  ```

See [docs/streaming.md](../../../../docs/streaming.md) for the stream API and
[docs/rust-api.md](../../../../docs/rust-api.md) for the generated Rust types.
