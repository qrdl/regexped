# Using Regexped with wasmtime

[wasmtime](https://wasmtime.dev) is the reference standalone runtime for
WebAssembly. It runs WASI modules from the command line and can also be
embedded as a library (`wasmtime-go`, `wasmtime-rs`, `wasmtime-py`, …) into a
host application. Regexped's compiled regexp modules run unmodified on
wasmtime — there is no runtime-specific shim — and wasmtime is the runtime
used by Regexped's own [`tools/re2test/`](../tools/re2test/) and
[`tools/perftest/`](../tools/perftest/) harnesses for validation and
benchmarking.

This page covers the **embedded** workflow: a Rust / Go / C / AssemblyScript
program that calls Regexped-generated stubs and is executed by `wasmtime run`.
For pure-WASM in-browser or Node.js usage, see [browser.md](browser.md) and
[node.md](node.md) — those flows use the standalone WASM output and do not
involve `wasm-merge`.

wasmtime also runs a **component** build (`wasm_format: component`): the guest is
itself a component, targeting `wasm32-wasip2`, and `regexped merge` composes it
with the regexp component using `wac` rather than merging with `wasm-merge`. The
pipeline below is the same shape; [component.md](component.md) covers the
differences. A component built with `wasi: 0.3.0` (WASIp3) runs with
`wasmtime run -S p3 -W component-model-async` (wasmtime 49 or later), and its
Rust guest targets `wasm32-wasip3`.

## Prerequisites

- `regexped` binary (`go install github.com/qrdl/regexped@latest` or build from source)
- [`wasm-merge`](https://github.com/WebAssembly/binaryen) (Binaryen toolkit) — combines the host module with the regexp module (module format)
- for a component build instead: [`wasm-tools`](https://github.com/bytecodealliance/wasm-tools), which `regexped compile` and `regexped merge` use, and [`wac`](https://github.com/bytecodealliance/wac), which `regexped merge` composes with
- [`wasmtime`](https://wasmtime.dev) CLI
- Toolchain for the host language:
  - **Rust** — `rustup target add wasm32-wasip1` (`wasm32-wasip2` for a component guest, `wasm32-wasip3` for a `wasi: 0.3.0` one)
  - **Go** — Go 1.23+ (compile with `GOOS=wasip1`); for a component guest, Go 1.27.1+ and [componentize-go](https://github.com/bytecodealliance/componentize-go) — see [Go components](#go-components-componentize-go)
  - **C** — `clang` with `wasm-ld` (`clang-19` works without a WASI sysroot)
  - **AssemblyScript** — Node.js 16+ with npm 7+; `npm install` in your project fetches `assemblyscript` and `@assemblyscript/wasi-shim`

## Configuration

A simplified illustrative config (see [`rust/url-validate/`](../examples/wasmtime/rust/url-validate/) below for the actual, more elaborate example this is based on):

```yaml
# regexped.yaml
output:        "final.wasm"      # merged output — triggers embedded mode
wasm_file:     "regexps.wasm"    # intermediate regexp WASM
import_module: "regexps"         # module name used by the generated stubs
stub_file:     "stubs.rs"        # .rs / .go / .h / .ts → language inferred from extension

patterns:
  - regexp:    '^https?://\[[0-9a-fA-F:]+\](?::\d+)?(?:/[^\s]*)?$'
    match_func: "url_ipv6_match"
```

The presence of `output` is what switches Regexped into **embedded mode**: the
regexp WASM imports memory from a `"main"` host module instead of owning it, and
`regexped merge` produces a single self-contained WASI module suitable for
`wasmtime run`.

## Build pipeline

```
regexped generate    →  language stub (Rust / Go / C / AS)
<host toolchain>     →  compile host code to WASM (wasm32-wasip1)
regexped compile     →  compile regexp patterns to WASM
regexped merge       →  merge host WASM + regexp WASM via wasm-merge
wasmtime run         →  execute the final module
```

Concrete commands (Rust example):

```bash
regexped generate --config=regexped.yaml          # → stubs.rs
cargo build --target wasm32-wasip1 --release      # → target/.../app.wasm
regexped compile  --config=regexped.yaml          # → regexps.wasm
regexped merge    --config=regexped.yaml \
    --main=target/wasm32-wasip1/release/app.wasm \
    regexps.wasm                                  # → final.wasm
wasmtime run final.wasm
```

`wasm-merge` is invoked with `--enable-multimemory --enable-simd`
`--enable-bulk-memory --enable-bulk-memory-opt --enable-nontrapping-float-to-int`
— the last one for the host: Go 1.26's wasip1 output uses saturating
float-to-int conversions, which Binaryen otherwise refuses to read. wasmtime enables SIMD and
multi-memory by default in recent releases — no extra flags are needed at run
time. See [wasm.md](wasm.md) for the underlying memory layout.

## Running

```bash
wasmtime run final.wasm                       # plain run
wasmtime run --dir=. final.wasm <args>        # grant access to the current directory
echo "input" | wasmtime run final.wasm        # pipe stdin
wasmtime run -S p3 -W component-model-async composed.wasm   # a wasi: 0.3.0 (WASIp3) component
```

Regexped does not require any custom imports beyond the host language's own
WASI surface — anything `wasmtime` supports for plain WASI modules works for a
merged regexp module.

## Go components: componentize-go

There is no Go stub for `wasm_format: component`, but a Go guest can still be a
component: [componentize-go](https://github.com/bytecodealliance/componentize-go)
builds a stock-Go program (Go 1.27.1 or later) and turns it into a component,
generating the Go bindings for its WIT world — which imports the regexped
component's interfaces, from the `.wit` regexped writes beside it.
[go-api.md](go-api.md#component-format-go-with-componentize-go) has the steps and
the generated API; `regexped merge` composes the guest with the regexp component
as for any component.

wasmtime runs the result by its world's export:

```bash
# A command: the world exports wasi:cli/run (package export_wasi_cli_run, func Run)
wasmtime run composed.wasm

# A wasi:http app: the world includes wasi:http/proxy (package
# export_wasi_http_incoming_handler, func Handle). -Scli grants the wasi:cli
# imports the Go runtime brings in.
wasmtime serve -Scli --addr 127.0.0.1:8080 composed.wasm
```

Whatever WASI version the app's own world names, the composed component also
imports WASI 0.2.12 interfaces (environment, stdio, terminal, clocks,
filesystem, random) for the Go runtime, through the adapter componentize-go
0.5.3 embeds. wasmtime 49.0.2 provides them.

[`examples/fastedge/ua-parser`](../examples/fastedge/ua-parser) is a `wasi:http`
one: `make run` serves it with `wasmtime serve` and POSTs five User-Agent
strings.

## Embedding wasmtime as a library

The merged module is a standard WASI module, so it can be loaded directly from
any wasmtime embedding (Rust, Go, Python, C API, …). Regexped's own test
harnesses use `wasmtime-go`:

- [`tools/re2test/main.go`](../tools/re2test/main.go) — exhaustive RE2 conformance via wasmtime-go
- [`tools/perftest/main.go`](../tools/perftest/main.go) — fuel-metered benchmarks via wasmtime-go

These are good references for callers that need to load a merged WASM module
into a wasmtime `Store`, write the input bytes into the WASM's linear memory,
and invoke an exported regexp function.

### Loading a standalone module directly: set `regexped:scratch_base`

Both harnesses load STANDALONE modules, and a host doing that — with no
generated stub in between — has one more duty when the module contains a
Backtracking program. The host passes its input by writing it into the module's
own memory, and a Backtracking call may need working memory in that same
memory. The module exports a mutable global, `regexped:scratch_base`, and the
host sets it to the first address past its own buffers, so the module works
above them. It is a variable inside the module, not a call argument: set it
once, and raise it only if your buffers ever need more room.

**Leaving it at 0 is not safe for a long-running host.** Answers stay correct,
but every call that needs the working memory takes new pages, and WebAssembly
memory never shrinks. Every `groups_func` call of a Backtracking pattern needs
it — its frame stack lives there, so at 0 each call takes at least the stack's starting size — and so does
any call that reaches the fallback: perftest's html-tags pattern looping over the tags of 10 KB
HTML pages reached 300 MB after 10 pages and 3.0 GB after 100 on one instance,
against a flat 1.2 MB with the global set. At 4 GB such calls start answering
`-2`.

In Rust (`wasmtime` 36):

```rust
let instance = Instance::new(&mut store, &module, &[])?;
let memory = instance.get_memory(&mut store, "memory").unwrap();

// 1. Before the first call, the memory's size is the end of the module's own
//    data; everything from there up is yours.
let in_base = memory.data_size(&store) as u32;
let out_base = in_base + MAX_INPUT;
let host_end = out_base + OUT_BYTES;

// 2. Make room for your buffers.
let have = memory.data_size(&store) as u32;
if host_end > have {
    memory.grow(&mut store, ((host_end - have + 65535) / 65536) as u64)?;
}

// 3. Tell a Backtracking module where its working memory may start. The value
//    stays set between calls. A module with no Backtracking program has no
//    such export.
if let Some(g) = instance.get_global(&mut store, "regexped:scratch_base") {
    g.set(&mut store, Val::I32(host_end as i32))?;
}

// 4. For each input: write it at in_base, call, then read the answer from a
//    FRESH `memory.data(&store)` — the call may have grown memory.
```

If a later input is larger than `MAX_INPUT`, grow memory for the bigger buffers
and set the global to their new end before the call. The full contract is in
[wasm.md](wasm.md) "The Backtracking scratch base". A merged module needs
nothing of the kind.

## Examples

Per-language wasmtime examples live under [`examples/wasmtime/`](../examples/wasmtime/):

| Language | Example | Engine | Demonstrates |
|---|---|---|---|
| Rust | [`rust/url-validate/`](../examples/wasmtime/rust/url-validate/) | DFA | Anchored match — validate HTTP(S) URLs with an IPv4, IPv6 or host-name host; the regexp built from references |
| Rust | [`rust/secrets/`](../examples/wasmtime/rust/secrets/) 🧩 | DFA find | Three-pattern credential scan (GitHub PAT, JWT, AWS) as a **component**: a wasip2 guest composed with `wac` |
| Rust | [`rust/secret-scanner/`](../examples/wasmtime/rust/secret-scanner/) 🧩 | Set `find` | Multi-pattern secret detection from a native host, loading the set as a module (the WASM export called directly, gate array and all) and as a component |
| Rust | [`rust/stream-errors/`](../examples/wasmtime/rust/stream-errors/) 🧩 | Stream find | Error lines of a log read from stdin as a **stream**, one synchronous loop; a WASIp3 component (`wasi: 0.3.0`) |
| Go | [`go/csv/`](../examples/wasmtime/go/csv/) | Named groups | CSV parse + email validation |
| Go | [`go/sql-injection/`](../examples/wasmtime/go/sql-injection/) | Backtracking | SQL injection capture groups |
| Go | [`go/secret-scanner/`](../examples/wasmtime/go/secret-scanner/) | Set `find` | Set composition from Go (wasip1), via the generated `iter.Seq` |
| Go | [`go/csv-stream/`](../examples/wasmtime/go/csv-stream/) | Stream find + groups | CSV rows found in a **stream** by a writer goroutine, each row parsed by a whole-input groups search |
| Go | [`go/secrets-gate/`](../examples/wasmtime/go/secrets-gate/) | Set `scan_any` stream | A set's `scan_any` as a **stream**: reader and scanner goroutines, the reader cancelled at the first secret |
| C | [`c/url-parts/`](../examples/wasmtime/c/url-parts/) 🧩 | Named groups | Parse URLs into `scheme`/`host`/`port`/…, as a module and as a component by two routes |
| AssemblyScript | [`as/find-email/`](../examples/wasmtime/as/find-email/) | Named groups | Email extraction with `user`/`domain` groups |
| AssemblyScript | [`as/inject-scanner/`](../examples/wasmtime/as/inject-scanner/) | Set | Injection pattern scanner |

Streams are described in [streaming.md](streaming.md).

Every example has a `Makefile`: `make` builds it and `make run` runs it. The
module-format examples follow the `generate → host build → compile → merge →
wasmtime run` pipeline shown above. `rust/secrets/` builds a component — its
guest targets `wasm32-wasip2` and `regexped merge` composes with `wac` — and
`c/url-parts/` builds a module by default plus a component by two more routes
(`make component-run`, `make wasip2-run`).

`rust/secret-scanner/` is the exception to merging: a native `cargo build` host
embeds wasmtime as a library and loads the regexp output directly — the module
with `make run`, the component with `make component-run` — the pattern described
in [Embedding wasmtime as a library](#embedding-wasmtime-as-a-library) above.
Each example's README lists the tools it needs.

A Go **component** example lives with the FastEdge ones:
[`fastedge/ua-parser/`](../examples/fastedge/ua-parser/), built with
componentize-go and served by `wasmtime serve` — see
[Go components](#go-components-componentize-go).

## Related

- [CLI reference](cli.md) — `compile`, `generate`, `merge` flags
- [WASM internals](wasm.md) — exported functions, memory layout, table formats
- [Pattern sets](sets.md) — multi-pattern composition pipeline
- [Engines](engines.md) — DFA, one-read captures, TDFA, Backtracking selection rules
