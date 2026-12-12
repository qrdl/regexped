# secrets — credential detection via a WASM **component**

Searches text for three types of leaked credentials using three independent DFA
find-mode patterns, compiled into a single **Component Model component** and
consumed through a **regexped-generated Rust stub**.

This is the component-format example, with a second build of the same app that
merges the regexp code into it instead of composing two components
([below](#the-merged-build-no-copy-of-the-input)). Every other Rust example here uses the
default module format — `wasm-merge` instead of `wac` — and `../url-validate` is the
one to read for that.

| Pattern | Example match |
|---|---|
| GitHub PAT | `ghp_` + 36 alphanumeric chars |
| JWT | `eyJ...eyJ...` (three base64url parts) |
| AWS access key | `AKIA` + 16 uppercase alphanumeric |

## The point of this example: the API does not change

`main.rs` here differs from the module-format version that preceded it by the
module NAME and one comment. Nothing else:

```
< fn run() -> regexps::Result<()> {
> fn run() -> secrets::Result<()> {
```

Same iterators, same `?` on the overflow error, same call signatures. Switching
`wasm_format` does not touch calling code — that is what the generated component
stub exists to guarantee, and it is checkable with `diff`.

What the stub spares you is not just typing. It carries two rules a hand-written
loop gets wrong: the advance rule that stops a zero-length match spinning
forever, and **Go's adjacent-empty rule**, which suppresses an empty match
beginning exactly where the previous one ended. Without the second, `(a?)` over
`"ab"` yields three matches through a component and two through every other
regexped stub.

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Rust with the `wasm32-wasip2` target | [rustup](https://rustup.rs), then `rustup target add wasm32-wasip2` (no `cargo-component` needed — wasip2 emits a component directly) |
| `wasm-tools` | a [release](https://github.com/bytecodealliance/wasm-tools/releases) on `PATH`, or `cargo install --locked wasm-tools` |
| `wac` | a [release](https://github.com/bytecodealliance/wac/releases) (the `wac-cli-<platform>` binary, renamed to `wac`) on `PATH`, or `cargo install --locked wac-cli` |
| `wasmtime` | `curl https://wasmtime.dev/install.sh -sSf \| bash` — see [wasmtime.dev](https://wasmtime.dev) |
| `wasm-merge` (only for `make merged`) | from a [Binaryen release](https://github.com/WebAssembly/binaryen/releases), on `PATH` |

This example has TWO build routes, and both end as a component: composed (the
default) and merged. What each target needs:

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `composed.wasm` — the steps below | `regexped`, `wasm-tools`, Rust, `wac` |
| `make compile` | compiles the patterns into `secrets.wasm` (a component) and `secrets.wit`; `regexped compile` wraps the core module into a component with `wasm-tools` | `regexped`, `wasm-tools` |
| `make generate` | generates the Rust stub `stubs.rs` | `regexped` |
| `make build` | generates the stub if needed, then `cargo build --target wasm32-wasip2` — the consumer, itself a component. Cargo fetches the `wit-bindgen` crate | `regexped`, Rust |
| `make compose` | composes the consumer with the regexp component into `composed.wasm` — the same as `make`. `regexped merge` does it with `wac`, the way `wasm-merge` links a module build, and checks each component's exports with `wasm-tools` | `regexped`, `wasm-tools`, Rust, `wac` |
| `make run` | builds if needed, then runs `composed.wasm` under wasmtime on five inputs | all of the above, plus `wasmtime` |
| `make merged` | builds `merged/app.wasm`, the merged component | `regexped`, Rust, `wasm-merge`, `wasm-tools` |
| `make merged-run` | builds it if needed, then runs it on the same five inputs, with the same output | the same, plus `wasmtime` |
| `make clean` | removes the build outputs | — |

`wasm-tools` and `wac` are looked up on `PATH` (a config can name them with
`wasm_tools_path:` and `wac_path:` instead).

## Run

```sh
make       # build composed.wasm
make run   # run it
```

Expected output of `make run` (abbreviated):
```
=== clean text ===
No secrets found

=== GitHub personal access token ===
GitHub token at 22..62: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789

=== AWS access key ===
AWS key at 25..45: AKIAIOSFODNN7EXAMPLE
```

## Build pipeline

Four steps, against the module format's four — and the COMMANDS are the same
ones. `regexped merge` dispatches on `wasm_format`, so it shells out to `wac`
here where it shells out to `wasm-merge` for a module; what differs is that there
is no host/guest merge of memories, because the component owns its own:

```
regexped compile   →  secrets.wasm (a component) + secrets.wit (its interface)
regexped generate  →  stubs.rs
cargo build --target wasm32-wasip2  →  the consumer, itself a component
regexped merge     →  composed.wasm, with the import satisfied (via wac)
wasmtime run       →  execute
```

Until the merge step runs, the guest has an unsatisfied import and will not
instantiate.

## The merged build: no copy of the input

A composed app and its regexp component have separate memories, so every call
copies the input from one to the other. `make merged` avoids that: it merges the
regexp code into the app's core module while the app is still a core module, so
the regexp code reads the app's memory in place.

```
regexped compile   →  merged/secrets.wasm (a core module; regexped-merged.yaml)
regexped generate  →  merged/stubs.rs
cargo rustc … --skip-wit-component  →  the app, stopped at its core module
regexped merge     →  merged/core.wasm (via wasm-merge)
wasm-tools component new  →  merged/app.wasm, one component
```

`main.rs` is the same file for both; the `merged` Cargo feature only picks which
generated stub it includes. `merged/app.wasm` holds two memories in one module,
which some runtimes refuse by default — for that, and for what the route saves,
see [component.md](../../../../docs/component.md#avoiding-the-copy).

## What is worth reading in the source

**`regexped.yaml`** — `wasm_format: component`, and an `output:` naming what
`regexped merge` composes. The key means the same thing in both formats; what it
does NOT do here is pick the memory mode, since a component always owns its own.
`stub_file:` IS set, unlike a WIT-only consumer that binds against the `.wit`
itself.

**`Cargo.toml`** — one dependency, `wit-bindgen`. This is the one place build
parity does not hold: a component consumer cannot declare its imports by hand,
because `wasm32-wasip2` requires component-type metadata that only a binding
generator embeds. The generated stub carries that macro and hides it behind the
same API as the module stub.

**`stubs.rs`** — generated; read the top of it to see the inline WIT and the
`pub mod` wrapper. Regenerated by `regexped generate`, so it is gitignored.

See [../../../../docs/component.md](../../../../docs/component.md).
