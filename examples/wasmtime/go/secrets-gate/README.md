# secrets-gate — a scan_any stream that stops at the first secret, Go on wasmtime

Does stdin hold any secret (an AWS access key, a GitHub or Slack token, a
Stripe live key, a private key)? The set's `scan_any` answers as a STREAM, and
the program stops reading at the first secret instead of reading the rest of
the input:

- a **reader** goroutine reads stdin in 4 KiB chunks and sends them into a
  channel;
- a **scanner** goroutine owns the `secrets_gate` stream and pushes each chunk.
  When a push answers `complete` (a secret was found, and nothing more can
  change the answer), it stops taking chunks and sends `main` its one event;
- `main` waits for that event: a secret found, or the end of the input with
  none. On either, it cancels the reader, which would otherwise go on reading.

The exit status is the answer: 1 a secret was found, 0 none, 2 an error.

```
make run
```

```
=== 100,000 log lines, no secret ===
no secret in 5478586 bytes

=== the same log, an AWS key on line 200 ===
secret found: aws_access_key — stopped after reading 32768 bytes (12288 scanned)
```

The key is about 10 KB into a 5.5 MB log. The scanner pushed three chunks;
the reader had read five more by then, four waiting in the channel and one
waiting to be sent, and stopped at the cancel. The key is AWS's own
documentation example, `AKIAIOSFODNN7EXAMPLE`.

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
| `make run` | builds if needed, then runs `final.wasm` on a generated log of 100,000 lines, then on the same log with a key on line 200 | all of the above, plus `wasmtime` |
| `make clean` | removes the build outputs | — |

## What it shows

- **A one-shot stream.** `scan_any` is a one-shot stream: `Push` scans the
  chunk where it is and keeps no input, so the stream's memory is a few
  bytes whatever the input's size, and a chunk is free once `Push` returns.
  There is no `max_input_buffer`, keep count or `Rebase`: those belong to
  find streams (see [csv-stream](../csv-stream)).
- **The early answer.** `Push` returns `complete` at the first secret. `Step`
  then gives its id, and the program has no reason to read further. With no
  secret, `Finish` marks the end of the input and `Step` gives `StepDone`.
- **Cancelling the reader.** The scanner stops taking chunks, so the reader
  is left waiting on the channel; `main`'s cancel ends it there. A reader
  inside `os.Stdin.Read` sees the cancel only when that read returns. Go on
  wasip1 runs every goroutine on one thread, so a read that waits for input
  (a terminal, a slow pipe) holds up the whole program meanwhile.
- **Which secret.** `scan_any` gives an id and no position.
  `SecretsPatternName` (`emit_name_map: true`) turns it into the pattern's
  `name:`. With several secrets in the input, the id is the first one found,
  which can depend on where the input was cut into chunks.
- **`Close` is mandatory**, as for every Go stream and iterator.

See [docs/streaming.md](../../../../docs/streaming.md) and
[docs/go-api.md](../../../../docs/go-api.md).
