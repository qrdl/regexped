# secrets-stream — a streaming set find, async Rust on Node.js (components)

Reports every AWS access key id, GitHub token and Slack token in stdin,
reading it as a STREAM through a set's `find`. The guest is Rust built for
`wasm32-wasip2`; the regexp side is a component (`wasm_format: component`);
`regexped merge` composes the two with wac, and jco runs the result on
Node.js.

```
make run
```

```
94851-94891: GitHub token
190850-190890: Slack token
286847-286867: AWS access key id
...
```

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Rust with the `wasm32-wasip2` target | [rustup.rs](https://rustup.rs), then `rustup target add wasm32-wasip2` |
| `wasm-tools` | `cargo install wasm-tools` |
| `wac` | `cargo install wac-cli` |
| jco | `npm install -g @bytecodealliance/jco` |
| Node.js 18+ | [nodejs.org](https://nodejs.org) |

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `composed.wasm`: the regexp component, the stub, the guest, composed with `regexped merge` | `regexped`, Rust, `wasm-tools`, `wac` |
| `make run` | builds if needed, then pipes 2 MB of generated text into `jco run composed.wasm` | all of the above, plus jco and Node.js |
| `make clean` | removes the build outputs | — |

## What it shows

- **The stream API asynchronously, with `futures`.** A WRITER task reads stdin
  in 4 KiB chunks and sends them into a bounded channel (`futures::channel::
  mpsc`, two chunks deep); a MATCHER task owns the stream and, at each
  `NeedInput`, awaits the channel for the next chunk. `block_on` + `join!`
  run both on one thread: the writer's read of stdin blocks that thread, so
  the writer yields after every chunk and the matcher reports that chunk's
  matches before the next read; while the channel is empty the matcher
  waits. The stub's API is the one the synchronous
  [stream-errors](../../wasmtime/rust/stream-errors) example uses — the same
  generated types in a module build and in a component build, under
  `wasi: 0.2` or `0.3.0`.
- **Flow control.** `max_input_buffer: 64KiB` in the config: a push takes
  only what fits, and the matcher pushes the rest of the chunk at the next
  `NeedInput`. In a component every push copies its chunk into the
  component, so the stub never hands over more than `max_input_buffer` bytes
  in one push.
- **Positions and `rebase`.** The matcher rebases at every `NeedInput` to the
  keep count and keeps `origin`, the input offset of stream position 0, to
  print offsets in the whole input. It keeps no input bytes: it prints
  positions only.
- **Order.** A set's stream gives each member's matches in order, but the
  order BETWEEN members is unspecified: the GitHub token at 94,851 can come
  before the AWS key id at an earlier offset.

See [docs/streaming.md](../../../docs/streaming.md),
[docs/component.md](../../../docs/component.md) and
[docs/rust-api.md](../../../docs/rust-api.md).
