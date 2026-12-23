# stream-errors — a streaming find, synchronous Rust on wasmtime, WASI 0.3 🧩

Prints every log line that reports an error, reading the log from stdin in
4 KiB chunks. The whole log is never in memory: the stream reads each chunk as
it is pushed, and the program keeps only the bytes a match not reported yet
can still start in.

```
make run
```

compiles the pattern into a component under `wasi: 0.3.0`, builds the Rust
guest for `wasm32-wasip3`, composes the two with `regexped merge` (which calls
`wac`) and pipes a 1.2 MB log of 20,000 lines through it, under
`wasmtime run -S p3 -W component-model-async`:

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
| Rust 1.100 or later with the `wasm32-wasip3` target | [rustup.rs](https://rustup.rs), then `rustup target add wasm32-wasip3` |
| `wasm-tools` 1.258.0 or later (older ones cannot encode `stream<u8>`) | a [release](https://github.com/bytecodealliance/wasm-tools/releases) on `PATH`, or `cargo install --locked wasm-tools` |
| `wac` | a [release](https://github.com/bytecodealliance/wac/releases) (the `wac-cli-<platform>` binary, renamed to `wac`) on `PATH`, or `cargo install --locked wac-cli` |
| `wasmtime` 49 or later, with `-S p3` | `curl https://wasmtime.dev/install.sh -sSf \| bash` — see [wasmtime.dev](https://wasmtime.dev) |

Tested with Rust 1.100, `wasm-tools` 1.264.0, `wac` 0.12.1 and wasmtime 52.0.0.

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `composed.wasm`: the component, the stub, the guest, composed | `regexped`, Rust, `wasm-tools`, `wac` |
| `make run` | builds if needed, then pipes a generated 1.2 MB log through `composed.wasm` | all of the above, plus `wasmtime` |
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
- **A limit on the longest line.** Until a line ends, a match may still start
  at its first byte, so the stream keeps the line, and so does the program.
  `max_input_buffer` is also the limit on that: a longer line ends the stream
  with an error from `step`:

  ```
  $ head -c 1100000 /dev/zero | tr '\0' x | wasmtime run -S p3 -W component-model-async composed.wasm
  stream_errors: regexped: the stream would keep more bytes than its max_input_buffer allows; the stream is dead
  ```

- **One copy per push.** Under `wasi: 0.3.0` the stub hands each chunk over as
  a `stream<u8>`: the component reads what it takes straight from the
  program's bytes into its input buffer. Under `wasi: 0.2` the chunk is copied
  into the component first and then again into that buffer. The program's
  code is the same either way. See
  [docs/component.md](../../../../docs/component.md#wasi-030-the-input-through-a-streamu8).

See [docs/streaming.md](../../../../docs/streaming.md) for the stream API and
[docs/rust-api.md](../../../../docs/rust-api.md) for the generated Rust types.
