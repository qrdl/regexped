# Tools

Test, benchmark and measurement harnesses for regexped. Each one is its own Go
module with its own Makefile, and drives compiled WASM through wasmtime. The
root `Makefile` wraps the ones used as gates.

## Correctness

| Tool | What it checks | Run |
|---|---|---|
| [`re2test`](re2test/) | Every engine and every set capability against Go's RE2 exhaustive test corpus, plus the hand-written `custom-tests.txt` and `custom-sets.txt`. Extra runs cover high-byte input, Unicode mode (the corpus's non-ASCII rows, every block, Unicode variants of every string), forced Backtracking, the hints, per-search notes armed from the first call, and streams (`-stream`: each pattern's streaming `match_func`, `find_func` and `groups_func` driven chunk by chunk, every cut and 1-byte chunks, notes armed from the first byte, against the whole-input answer and the stream automaton's interpreter, a find stream's matches also against Go's every match of the row, a groups stream's every group against Go's `FindAllSubmatchIndex`; with `--sets`, every set chunk as one streaming set with all five capabilities) | `make re2test`, `make setcaps` (root); `make -C tools/re2test stream` / `setcaps-stream` |
| [`fuzz`](fuzz/) | Mutated `(pattern, input)` pairs against Go's `regexp`, in byte and Unicode mode, plus property tests: `find` from every offset, iteration, sets, components, memory limits. Two generator targets BUILD their cases instead: `FuzzLongInput` (a realistic pattern and long inputs that walk it, so the SIMD skips engage; find, match and groups under every hint) and `FuzzSetRoutes` (a set and a long input through every route `find` can answer by — walk, natural and forced sweep, strides 1/3/7, refused region, batch capacities, gated), and `FuzzStreamCuts` (a pattern or a set of 1-8 with every stream it can have, cut whole, into 1-byte chunks and at random, rebased or not, its memory moved and its notes armed at random; settings, standalone or embedded output and `byte_mode` at random; a third of the cases also as a component, through its adapters) with `FuzzStreamLong` (the same over 1-32 KB inputs under small `max_input_buffer` limits). The seed corpora run as ordinary tests. In a fuzzing run, Unicode-mode compiles and all of `FuzzSetRoutes`' run in a separate compile process that is killed past 4 s per compile or 5 s per input, so a slow compile costs no more than that | `go test .` in `tools/fuzz`; `make -C tools/fuzz fuzz` for a fuzzing run; `make -C tools/fuzz fuzz-long-input` / `fuzz-set-routes` / `fuzz-stream` / `fuzz-stream-long` (5 minutes, `FUZZTIME=` for longer); `FRESH=1` on any fuzzing goal skips the inputs earlier runs saved; `tools/fuzz/fuzz_streaming.sh` runs every stream target in turn |
| [`skilltest`](skilltest/) | The code examples of the agent skill, [`skills/regexped/SKILL.md`](../skills/regexped/SKILL.md): the config, the JavaScript, Rust and Go examples and the stream loop, taken out of the file, built with this regexped, run, and their output compared. Not checked: its Makefile, Dockerfile and GitHub workflow examples | `make skilltest` (root) |
| [`advbench`](advbench/) | Hostile input: drives each entry point at doubling input sizes and fails when the cost grows faster than linear (×2 per doubling is linear, ×4 quadratic); streams too (`-fn stream-find`, …), pushed in chunks | `make adversary` (root) |

## Performance

| Tool | What it measures | Run |
|---|---|---|
| [`perftest`](perftest/) | Single patterns and sets against the `regex` crate, both compiled to WASM: instructions executed, median time and module size, with a baseline check. `-stream-fuel`: each find case's drive through its streaming `find_func` at chunks of 64 B to 64 KB against the whole-input find drive, in instructions; `-stream`: the same at 4 KB, one line per input, with a baseline check (`-compare-stream`) | `make perftest`, `make perftest-check` (root); `make -C tools/perftest stream-fuel` / `stream-column` / `stream-check` |
| [`setperf`](setperf/) | Every set capability against `regex-automata`, the engine under `regex`, plus a cross-engine correctness check (`make -C tools/setperf verify`) | `make setperf`, `make setperf-check`, `make setperf-fuel-cross` (root) |
| [`streamtest`](streamtest/) | A config's streams against its whole-input exports, in instructions executed: every export that can stream, compiled both ways from the YAML `regexped compile` reads and driven over the same input file, the stream at chunks of 256 B to 64 KiB; the stream's answers are checked against the whole-input ones. Its `cases/` and generated inputs are what [docs/streaming_perf.md](../docs/streaming_perf.md) reports | `make -C tools/streamtest run ARGS="-config regexped.yaml -input access.log"`; `make -C tools/streamtest doc` |
| [`likelytest`](likelytest/) | The `prefer-match` / `prefer-no-match` hints against neutral, on a fixed list of patterns and sets | `make -C tools/likelytest run` |

## Ad-hoc

| Tool | Use it to | Run |
|---|---|---|
| [`pattest`](pattest/) | Try one pattern under each hint, on your own inputs; `-anchor-literal <lit>` sets its `anchor_literal:` for the run (`make -C tools/pattest example-anchor` runs without and with it) | `make -C tools/pattest run ARGS="-pattern '[a-z]+' -mode find -inputs inputs.txt"` |
| [`settest`](settest/) | The same for one set, taken from a YAML config | `make -C tools/settest run ARGS="-config set.yaml -cap find -inputs inputs.txt"` |
| [`advbench`](advbench/) | Check whether one pattern or set stays linear on an input shape you choose; `-anchor-literal <lit>` sets a single pattern's `anchor_literal:`, and `-gen file:<path>` drives it over your own input | `make -C tools/advbench run ARGS="-pattern 'a*b\|a' -fn find -gen rep:a"` |

## Notes

- **Instructions executed** ("fuel", counted by wasmtime) are exact and the same
  on any machine. **Wall-clock times** are noisy: compare ratios against the
  other engine, and never run two measurements at the same time.
- `perftest` and `setperf` share one Rust harness, `perftest/regex_bench`, built
  for `wasm32-wasip1` by their `harnesses` target.
- Tests that need `wasm-merge`, `wasm-tools`, `wac`, a Rust or C toolchain or
  Node.js skip without them, so a green run on a machine missing them checked less.
- **The stream stubs on a real host are a hand run.** CI has no wasmtime, so
  `generate`'s `TestStreamStubs` and `TestStreamStubMemory` skip there: every
  stub language built, run and compared with Go, and the component legs under
  `wasi: 0.2` and `0.3.0` (the 0.3.0 Rust guest from `main` and inside a plain
  exported function). Run them before a change
  to streams, components or `wasi:` is merged:

  ```
  go test -p 1 ./generate -run 'TestStreamStubs|TestStreamStubMemory' -v -timeout 30m
  ```

  They need wasmtime 49 or later (with `-S p3` for the 0.3.0 legs), `wasm-merge`,
  `wasm-tools` 1.258.0 or later, `wac`, cargo with the `wasm32-wasip1`,
  `wasm32-wasip2` and `wasm32-wasip3` targets and `wit-bindgen` 0.61 in its
  cache (the builds are `--offline`), a clang that targets `wasm32-wasi`, Node.js
  and `asc`. Each leg skips, saying why, when its tools are missing: read the
  `-v` output for `SKIP` before calling a run green.
