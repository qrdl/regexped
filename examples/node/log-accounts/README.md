# log-accounts — a streaming find with an async generator, Node.js

Prints `<time>:<account>` for every `INFO Account … activated` line of a log
file, reading the file as a STREAM: `createReadStream` delivers it in 4 KiB
chunks, the stream reports each line as soon as it is decided, and the
whole-input groups search `parse_activation` parses that line.

```
make run
```

```
2026-11-28 10:16:40:4701
2026-11-28 10:33:20:4702
...
```

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Node.js 18+ | [nodejs.org](https://nodejs.org) |

| Target | What it does | Needs |
|---|---|---|
| `make` | compiles the patterns to `accounts.wasm` and generates the stub `accounts.js` | `regexped` |
| `make run` | builds if needed, writes a 1.5 MB `app.log`, runs `node main.mjs app.log` | all of the above, plus Node.js |
| `make clean` | removes the build outputs | — |

## What it shows

- **An async generator over the stream**, `lines(source, open)` in
  `main.mjs` — the example's, not the stub's. The program is one
  `for await (const line of lines(…))` loop.
- **Bytes, not strings.** The chunks are `Uint8Array`s, so the stream's
  positions and its keep count — both in BYTES — index the kept bytes
  directly. A `string` pushed to a stream is taken in UTF-16 units while its
  positions are UTF-8 byte offsets (see docs/js-api.md).
- **Flow control.** `max_input_buffer: 64KiB` in the config: a `push` takes
  only what fits, and the generator pushes the rest at the next
  `STEP_NEED_INPUT`, before it reads the next chunk.
- **The keep count and `rebase`.** At `STEP_NEED_INPUT` only the last
  `st.keep` bytes pushed can still be part of a line not reported yet; the
  generator drops the rest and calls `rebase(st.keep)`.
- **A limit on the longest line.** Until a line ends, a match may still start
  at its first byte, so the stream keeps the line, and so does the generator.
  `max_input_buffer` is also the limit on that: a longer line ends the stream
  with an error from `step`:

  ```
  $ head -c 2000000 /dev/zero | tr '\0' x > long.log && node main.mjs long.log
  log-accounts: regexped: the stream would keep more bytes than its max_input_buffer allows; the stream is dead
  ```
- **`PUSH_COMPLETE`** ends the reading early: nothing more can be reported.
- **`close()` is mandatory** (in a `finally` here): it frees the stream's
  regions of the module's memory.

See [docs/streaming.md](../../../docs/streaming.md) and
[docs/js-api.md](../../../docs/js-api.md).
