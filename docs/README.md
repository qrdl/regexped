# Regexped documentation

- [Quick start](quickstart.md) — one config, then its matchers called from JavaScript, Rust and Go
- [CLI reference](cli.md) — commands, flags, config schema, pattern support
- [Pattern references](references.md) — `(?&name)` / `(?<&name>)`: build a regexp from named patterns
- [Compile hints](prefer-hints.md) — `prefer-match` / `prefer-no-match` and `anchor_literal:`: which shapes each changes, and how to measure whether it helps your traffic

**Languages**
- [Rust API](rust-api.md) — generated Rust stubs
- [Go API](go-api.md) — generated Go stubs (wasip1), and Go consuming a component through componentize-go, with no stub
- [JavaScript API](js-api.md) — generated JS ES module and generator functions
- [TypeScript API](ts-api.md) — generated TS ES module with typed generator functions
- [AssemblyScript API](as-api.md) — generated AS module with typed iterator classes
- [C API](c-api.md) — generated C header with caller-owned iterators

**Environments**
- [Browser embedding](browser.md) — standalone WASM, JS/TS stub, no merge needed
- [Node.js](node.md) — standalone WASM, TypeScript stub, `readFileSync` + `init()`
- [wasmtime](wasmtime.md) — embedded WASM merged with a Rust/Go/C/AssemblyScript host, or a component composed with its guest, run via the `wasmtime` CLI or any wasmtime embedding
- [Cloudflare Workers](workers.md) — standalone WASM, JS module import, isolate-level init
- [Gcore FastEdge](fastedge.md) — CDN apps (embedded WASM, Rust stubs, merge workflow) and HTTP apps as components, in Rust, Go (componentize-go) and JavaScript (FastEdge JS SDK)

**Component Model**
- [Components](component.md) — `wasm_format: component`: the WIT interface, naming, versioning, WASI versions (WASIp2, WASIp3), stubs and costs

**Sets**
- [Pattern sets](sets.md) — multi-pattern composition, YAML schema, output format, frontend selection

**Streams**
- [Streaming](streaming.md) — `streaming:`: the input pushed in chunks, each match as it is decided; the model, flow control, positions and the keep count, `max_input_buffer`, batches, errors, memory, costs
- [What streaming costs](streaming_perf.md) — streams against the whole-input exports of the same regexps, in instructions executed: log, CSV and secret-scanning scenarios, every capability, chunks of 256 B to 64 KiB, and how to measure your own config
- [Memory model](memory.md) — where memory lives and what is copied in a merged module, a standalone module and a component, for the whole-input API and for streams

**Internals**
- [Performance](performance.md) — regexped against the `regex` crate and `regex-automata`: averages and per-scenario tables
- [Engines](engines.md) — DFA, one-read captures, TDFA, Backtracking, engine selection
- [Keeping time and memory linear](complexity.md) — every mechanism against quadratic scans and unbounded memory, what each costs, and what is still not linear
- [RE2 test coverage](re2.md) — pass/skip counts per engine and skip reasons
- [WASM internals](wasm.md) — WASM interface, memory layout, table formats
