# Regexped Examples

The **Format (target)** column is the `wasm_format:` each example builds —
`module` is the core WASM module, `component` is a WASM Component Model component
with a generated WIT interface — and, in brackets, the WASI target its WASM guest
is compiled for. Examples whose host is JavaScript or TypeScript have no WASI
target; in `fastedge/secret-redact` the JavaScript is the guest, which the
FastEdge JS SDK builds into a wasip2 component. Component examples are marked **🧩**. `url-parts` builds BOTH kinds from
one unchanged source — and the component kind by two different routes
(`make run`, `make component-run`, `make wasip2-run`).

FastEdge runs two kinds of application. A **CDN app** is a proxy-wasm filter on
traffic passing through the CDN, built as a core module: `fastedge/validate`
and `fastedge/url-guard`. An **HTTP app** answers requests itself and is a
`wasi:http` component built for wasip2: `fastedge/script-detect` in Rust,
`fastedge/ua-parser` in Go, built with componentize-go, and
`fastedge/secret-redact` in JavaScript, built with the FastEdge JS SDK.

**Capability** is the config key each example's exports come from: a
pattern's `match_func`, `find_func` or `groups_func`, or a **Set**'s
`match_any`, `match_all`, `scan_any`, `scan_all` or `find`. Without a
**Stream** mark, an example hands regexped its whole input in memory and one
call answers over all of it. With one, the input is pushed in chunks as it
arrives and never has to be in memory whole (`streaming:` in the config; see
[docs/streaming.md](../docs/streaming.md)). A stream is one of two kinds:

- **find stream** — reports each match, with its position, as soon as it is
  decided: `wasmtime/rust/stream-errors` (a synchronous loop, a WASI 0.3
  component),
  `wasmtime/go/csv-stream` (goroutines and channels), `node/log-accounts` (an
  async generator) and `node/secrets-stream` (async Rust on Node.js through
  components). Each sets `max_input_buffer` and pushes the rest of a chunk a
  push did not take; the three that print matched text keep only the bytes
  the stream's keep count names and rebase the stream there; a line longer than
  `max_input_buffer` ends the stream with an error.
- **one-shot stream** — `match_func`, a set's `scan_*` and `match_*`: each
  chunk is scanned where it is and nothing is kept, and the answer is an id
  or an end, with no position. `wasmtime/go/secrets-gate` streams a set's
  `scan_any` and stops reading its input at the first secret.

Two examples have patterns that compile in **Unicode mode** — script classes
such as `\p{Latin}` and letters such as `ä`, matched a whole character at a
time and case-folded across Unicode: `fastedge/script-detect` and
`browser/homoglyph`.

| Use case | Environment | Language | Capability | Set | Stream | Unicode | Format (target) | Directory |
|---|---|---|---|---|---|---|---|---|
| URL validation (IPv4, IPv6, host names), regexp built from references | wasmtime | Rust | `match_func` | | | | module (wasip1) | [wasmtime/rust/url-validate](wasmtime/rust/url-validate) |
| Credential detection | wasmtime | Rust | `find_func` | | | | **component 🧩** (wasip2) | [wasmtime/rust/secrets](wasmtime/rust/secrets) |
| Multi-pattern secret scanning (native host) 🧩 | native Rust + wasmtime crate | Rust | `find` | ✓ | | | **module AND component**[^native] | [wasmtime/rust/secret-scanner](wasmtime/rust/secret-scanner) |
| URL parsing into components | wasmtime | C | `groups_func` | | | | **module (wasip1) + component 🧩 (wasip1, wasip2)** | [wasmtime/c/url-parts](wasmtime/c/url-parts) |
| Error lines of a log, read as a stream (sync) | wasmtime | Rust | `find_func` | | ✓ | | **component 🧩** (wasip3, `wasi: 0.3.0`) | [wasmtime/rust/stream-errors](wasmtime/rust/stream-errors) |
| CSV parsing and validation | wasmtime | Go | `find_func`, `groups_func` | | | | module (wasip1) | [wasmtime/go/csv](wasmtime/go/csv) |
| CSV parsing, read as a stream (goroutines) | wasmtime | Go | `find_func` (streamed), `groups_func` | | ✓ | | module (wasip1) | [wasmtime/go/csv-stream](wasmtime/go/csv-stream) |
| Secret gate: stop reading at the first secret, read as a stream (goroutines, cancel) | wasmtime | Go | `scan_any` | ✓ | ✓ | | module (wasip1) | [wasmtime/go/secrets-gate](wasmtime/go/secrets-gate) |
| SQL injection detection | wasmtime | Go | `match_func`, `find_func`, `groups_func` | | | | module (wasip1) | [wasmtime/go/sql-injection](wasmtime/go/sql-injection) |
| Multi-pattern secret scanning | wasmtime | Go | `find` | ✓ | | | module (wasip1) | [wasmtime/go/secret-scanner](wasmtime/go/secret-scanner) |
| Email, URL, XSS validation | FastEdge CDN app (proxy-wasm) | Rust | `match_func`, `find_func` | | | | module (wasip1) | [fastedge/validate](fastedge/validate) |
| URL guard | FastEdge CDN app (proxy-wasm) | Rust | `scan_any` | ✓ | | | module (wasip1) | [fastedge/url-guard](fastedge/url-guard) |
| Script detection by letters, narrowed to the alphabets that fit | FastEdge HTTP app (wasi:http) | Rust | `match_all`, `find` | ✓ | | ✓ | **component 🧩** (wasip2) | [fastedge/script-detect](fastedge/script-detect) |
| User-Agent parsing: browser, OS, device, bot | FastEdge HTTP app (wasi:http, componentize-go) | Go | `scan_all`, `groups_func` | ✓ | | | **component 🧩** (wasip2) | [fastedge/ua-parser](fastedge/ua-parser) |
| Secret masking in origin responses | FastEdge HTTP app (wasi:http, FastEdge JS SDK) | JavaScript | `find` | ✓ | | | **component 🧩** (wasip2) | [fastedge/secret-redact](fastedge/secret-redact) |
| Email and URL validation | Browser | JavaScript | `match_func` | | | | module | [browser/validate](browser/validate) |
| Homoglyph and hidden-character detection | Browser | JavaScript | `find` | ✓ | | ✓ | module | [browser/homoglyph](browser/homoglyph) |
| Domain extraction from URLs | Node.js | TypeScript | `groups_func` | | | | module | [node/domain-extract](node/domain-extract) |
| SQL statement validation | Node.js | TypeScript | `match_any` | ✓ | | | module | [node/sql-validator](node/sql-validator) |
| Account activations in a log, read as a stream | Node.js | JavaScript | `find_func` (streamed), `groups_func` | | ✓ | | module | [node/log-accounts](node/log-accounts) |
| Secret scanning of stdin as a stream (async, `futures`) | Node.js (jco) | Rust | `find` | ✓ | ✓ | | **component 🧩** (wasip2) | [node/secrets-stream](node/secrets-stream) |
| Credential scanner edge API | Cloudflare Workers | JavaScript | `find_func` | | | | module | [workers](workers) |
| Email extraction with captures | wasmtime | AssemblyScript | `groups_func` | | | | module (wasip1) | [wasmtime/as/find-email](wasmtime/as/find-email) |
| Injection scanner | wasmtime | AssemblyScript | `scan_any` | ✓ | | | module (wasip1) | [wasmtime/as/inject-scanner](wasmtime/as/inject-scanner) |

In any example directory, `make` builds the example and `make run` builds it if
needed and runs it. An example with several build routes builds and runs its
default route that way, and gives the other routes their own targets. `workers`,
`fastedge/validate` and `fastedge/url-guard` have nothing to run locally, so
their `make run` only says why; `fastedge/script-detect` and
`fastedge/ua-parser` are `wasi:http` components, which `wasmtime serve` runs, so
their `make run` serves them on port 8080 for the length of a few requests; `fastedge/secret-redact` imports FastEdge
interfaces `wasmtime serve` does not provide, so its `make run` runs it under
FastEdge's own runtime, in front of a local origin, and needs `npm install` in
its directory first — as its `make` does, for the SDK.
`make`, `make run` and `make clean` in this directory run the same target in
every example. `browser` comes last, because its `make run` serves its two
pages until you press Ctrl-C.

No Makefile installs anything. Each example's README lists, under
**Prerequisites**, the tools it needs, how to install them, and what each `make`
target needs.

## Three ways to embed regexped

**1. Merged WASM** — most examples. The host application is itself compiled to
WASM (wasip1 or wasm32), the regexp module is compiled separately, and
`regexped merge` (or `wasm-merge`) links them into a single `.wasm` file. The
final binary runs entirely inside a WASM runtime (`wasmtime`, a browser, or a
CDN worker).

**2. Native host** — `wasmtime/rust/secret-scanner`. The host is a native Rust
binary that loads regexped's output at runtime using the `wasmtime` crate. No
merge step, no WASI, and no generated stub — a stub is for a guest compiled to
WASM. Use this when embedding regexped into a native server, CLI tool, or daemon,
and when you want patterns to be a file you can replace rather than something
linked into the binary.

That example builds BOTH output kinds from the same patterns: `make run` loads a
module and drives the raw ABI by hand — memory layout, the gate array, 12-byte
tuples — while `make component-run` loads a component and drives a `resource`
through `bindgen!`-generated bindings, with none of that. `make compare` diffs
the two. It is also the only example that uses a **set** through a component.

**3. Component Model 🧩** — `wasmtime/rust/secrets`, and the FastEdge HTTP app
`fastedge/script-detect`. `wasm_format: component`
produces a component plus a sibling `.wit`. The consumer is itself a component
that imports that interface, and `regexped merge` composes the two — the SAME
command the module format uses, which dispatches on `wasm_format` and shells out
to `wac` here where it shells out to `wasm-merge` there. No linear-memory
bookkeeping; each component owns its own.

Both use a **generated Rust stub**. `secrets`' `main.rs` differs from the
module-format version by the module name and one comment: switching
`wasm_format` does not change calling code. `stub_type: rust` and `wit` are the
component stub types; see [../docs/component.md](../docs/component.md) for what
each `stub_type` does under `component`.

`secrets` also builds the same app WITHOUT the copy of the input that composing
costs: `make merged-run` merges a regexp module into the app's core module and
turns the result into one component. See
[../docs/component.md](../docs/component.md#avoiding-the-copy).

`fastedge/ua-parser` 🧩 consumes a component from **Go**, with no regexped
stub: componentize-go generates Go bindings from the `.wit` regexped writes,
and the app calls them directly, with WIT's types — a `witTypes.Result` per
call, capture groups and set members by position. `regexped merge` composes
the two, as for Rust. See [../docs/go-api.md](../docs/go-api.md).

`fastedge/secret-redact` 🧩 consumes a component from **JavaScript**, with no
stub: the FastEdge JS SDK's `fastedge-build --component` reads the interface
from the component, generates the bindings and composes the component into the
app itself, so there is no `regexped merge` step either. See
[../docs/fastedge.md](../docs/fastedge.md).

[^native]: No target: the host is a native Rust binary that loads the regexp
    module or component at run time with the `wasmtime` crate, so nothing is
    compiled for a WASI target.
