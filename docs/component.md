# WASM Component Model

Regexped emits two kinds of output. The default is a core WASM module, documented
in [wasm.md](wasm.md) and consumed through the generated stubs. Setting
`wasm_format: component` instead produces a **Component Model component** with a
generated **WIT** interface, loadable by any component runtime — wasmtime,
`jco`-transpiled JavaScript, or a host using `wasmtime::component::bindgen!`.

```yaml
wasm_format:   component
import_module: "secrets"
wasm_file:     "secrets.wasm"

patterns:
  - regexp:   'ghp_[A-Za-z0-9]{36}'
    find_func: "find_github_token"
```

```
$ regexped compile
$ ls
secrets.wasm   secrets.wit
```

The `.wit` is written beside the binary because every consumer toolchain needs
the interface text, and a component does not hand it over in a form they take.

## Module or component: the input copy

[memory.md](memory.md) compares where the memory lives and what is copied in
all three output kinds.

A component shares nothing with its caller: it has its own memory, and every
call that passes input — `match`, constructing a `find` or `groups` scanner, a
set capability — copies that input from the caller's memory into the regexped
component's, where it stays until the scan ends. The copy happens between the two
COMPONENTS, not between a host and WASM, so an app pays it too: a FastEdge
`wasi:http` app that reads a request body and scans it holds the body twice and
copies it once more than the module build would.

| Who calls regexped | `wasm_format: module` | `wasm_format: component` |
|---|---|---|
| A WASM app (C, Rust, a FastEdge HTTP app), merged or composed with `regexped merge` | **No copy.** `wasm-merge` makes one module; the regexp code reads the app's buffer in place | **One copy per call** into the regexped component's memory, held for the scan |
| A native host (a wasmtime embedding, a JS runtime) | The host writes the input into WASM memory | The same write, through the canonical ABI — no extra copy |

For small inputs this is noise. For large ones it is a real cost, and it scales
with the input: the time to copy it, a second copy alive for the whole scan, and
the regexped component's memory growing to fit the largest input it has seen and
never shrinking (`memory.grow` is one-way). Under `max_memory` the copy counts
against the component's cap, and an input that does not fit traps the
allocator.

### Avoiding the copy

Merge the regexp code into the app's CORE module BEFORE the app becomes a
component. The result is still one component, but the regexp code reads the
app's memory directly and nothing is copied. The config is a MODULE one — no
`wasm_format:`, and an `output:` — and the app's source does not change: the
module stub has the same API.

Rust `wasm32-wasip2` links through `wasm-component-ld`, which wraps the app into
a component as its last step. `--skip-wit-component` makes it stop at the core
module:

```sh
regexped compile  --config=regexped.yaml          # a core module
regexped generate --config=regexped.yaml          # stubs.rs
cargo rustc --target wasm32-wasip2 --release -- -C link-arg=--skip-wit-component
regexped merge --config=regexped.yaml --main=target/wasm32-wasip2/release/app.wasm regexps.wasm
wasm-tools component new merged.wasm -o app.wasm  # merged.wasm: the `output:` from your config
```

`examples/wasmtime/rust/secrets` 🧩 builds the same `main.rs` both ways:
`make run` composes two components, `make merged-run` takes this route.

| Your toolchain | How to stop at the core module | `component new` needs |
|---|---|---|
| Rust `wasm32-wasip2` | `-C link-arg=--skip-wit-component` | nothing more |
| C `--target=wasm32-wasip2` | `-Wl,--skip-wit-component` | `--adapt` if your code calls `wasi_snapshot_preview1` itself |
| C `--target=wasm32-wasip1`, Rust `wasm32-wasip1` | it already does | `--adapt` |
| the FastEdge JS SDK | it has no option to | — the copy stays |
| componentize-go | not tried; `build` goes straight to a component | — |

`--adapt wasi_snapshot_preview1=<adapter>.wasm` is the adapter described under
[Why the wasip1 target needs two extra commands](#why-the-wasip1-target-needs-two-extra-commands).

What it saves, measured with wasmtime 49 on one machine:

| | Composed | Merged |
|---|---|---|
| `match_func`, 28-byte input | 125 ns per call | 43 ns per call |
| `find_func`, 64 KB, no match | 0.6 ns per byte | 0.04 ns per byte |
| `find_func`, 64 KB, a match every 10 bytes | 545-567 ns per match | 12 ns per match |
| Peak process memory, one 64 MB input | 152 MB | 85 MB |

**Two memories in one module.** The merged module has the app's memory and the
regexp module's own, which holds its tables; each further regexp module adds
one. `wasmtime run` accepts that, but wasmtime's pooling allocator, which
`wasmtime serve` uses, allows ONE memory per module by default and refuses to
load the component ("defined memories count of 2 exceeds the per-instance limit
of 1"). Where you control the runtime, raise the limit to the number of
memories:

```sh
wasmtime serve -Scli -O pooling-max-memories-per-module=2 app.wasm
```

An embedding sets the same limit with
`PoolingAllocationConfig::max_memories_per_module`. Where you do not control the
runtime — FastEdge's local runner, `fastedge-run`, keeps the default limit —
fold the memories into one before `component new`, with Binaryen's `wasm-opt`:

```sh
wasm-opt --all-features --multi-memory-lowering merged.wasm -o one.wasm
```

Folding has a price: calls and scans get somewhat slower (still several times
faster than composed), the regexp tables move whenever the app's memory grows,
and a `max_memory` in the config then caps the app's memory and the regexp
module's TOGETHER.

## What you get

```wit
package regexped:secrets;

interface matcher {
    /// Why a matcher could not answer. No member means "no match".
    enum error-code { out-of-memory, malformed-cache, out-of-order }

    /// A scan in progress: the input crosses once, `next` steps it.
    resource find-github-token {
        constructor(input: list<u8>, start: u32);
        next: func() -> result<option<tuple<u32, u32>>, error-code>;
    }
}

world secrets {
    export matcher;
}
```

One config is one WIT package is one component. Names come from your own `_func`
values, kebab-cased:

| Config field | WIT shape |
|---|---|
| `match_func` | `func(input: list<u8>) -> result<option<u32>, error-code>` |
| `find_func` | `resource { constructor(input: list<u8>, start: u32); next: func() -> result<option<tuple<u32, u32>>, error-code> }` |
| `groups_func` | `resource { constructor(input: list<u8>, start: u32); next: func() -> result<list<option<tuple<u32, u32>>>, error-code> }` |

`match` answers `some(end)`. `find`'s `next` answers `some((start, end))` and
`none` when the scan is finished; `groups`' `next` answers one entry per capture
group, index 0 being the whole match, with `none` for a group that did not
participate, and an EMPTY list when the scan is finished. `start` is named
`start` rather than `from` because `from` is a WIT keyword.

### Why the two iterating exports are resources

`match` is one call and one answer. `find` and `groups` ITERATE, and a function
that iterates has to be handed the input again on every step — which the
canonical ABI copies. Scanning n bytes for m matches would copy `n × (m+1)`
bytes where the module stub copies none: a 1 MB log with 500 matches means
500 MB of copying.

A resource takes the input ONCE, in its constructor, and `next` carries only the
handle. That is the same move a set's `find` makes, and the measurement that
justified it there applies unchanged: 2,800 ns per stateless call against
230-400 ns for a resource `next` over a 4 KB input.

The generated Rust stub hides the resource completely — its public API is the
module stub's, iterator for iterator — so a Rust caller sees no difference. The
generated C stub keeps the handle inside the iterator struct and adds one
obligation, `<func>_free`; see [c-api.md](c-api.md). A consumer binding the WIT
DIRECTLY, with `bindgen!` or `jco`, calls the constructor and `next` itself.

A resource of a pattern that can re-read input (such as `a*b|a`, whose every
call reads to the end before settling for a short match) also keeps a 128-byte
**search block** in its representation, hands it to the core module before each
`next`, and — once the module reports that the scan has started re-reading —
allocates the scan's notes through the component's own allocator, detached from
the call like the input block, so they are freed with it: when the scan ends, or
by `[dtor]` if the handle is dropped first. That keeps a scan over any
input linear (see [wasm.md](wasm.md), "The search block"); the consumer's API
does not change. A Backtracking pattern's resource uses the same block for its
work budget, which then lasts the scan, and allocates the fallback's memo the same
way once the budget runs out.

### The error case is not "no match"

`error-code` is the only thing that distinguishes "there is no match" from
"I could not tell":

```
ok(none)                  — there is definitely no match at or after `start`
err(out-of-memory)   — the Backtracking engine ran out of memory and
                            ABANDONED part of the search space
err(malformed-cache)      — an overlapping set's answer cache had a header the
                            engine could not parse, so the scan is UNFINISHED
err(out-of-order)         — an overlapping set's scan was asked for a position
                            below where its answer cache was built: it went
                            backwards, so the scan is UNFINISHED
```

The last two are reachable only through a set's `find` resource, and a consumer
cannot provoke either: the constructor builds that header itself, and the
resource only ever moves forward. They are in the enum because the engine can
still report them, and reporting either AS out of memory would point at
the wrong thing entirely. The rule behind `out-of-order` — within one scan the
position must never go backwards — is a limitation of the module ABI, and its
detection there is best effort with no guarantee; see
[wasm.md](wasm.md#the-overlapping-answer-cache).

Treating any error as `ok(none)` is the dangerous mistake this type exists to
prevent — a secret scanner that reports "clean" because the engine gave up is
worse than one that fails. Only patterns compiled to the Backtracking engine can
produce it (see [engines.md](engines.md)), but every function's return type
carries it, so the ABI is uniform.

## Naming

Five names come from your config, and they have incompatible rules, so each has
its own optional key. All default so that a config setting none of them behaves
exactly as it always has.

| Key | Role | Default |
|---|---|---|
| `import_module` | the WASM import-module name — a **wire string** | — |
| `rust_module` | the Rust `pub mod` identifier | `import_module` |
| `go_package` | the Go `package` identifier | `import_module` |
| `wit_package` | the WIT package name | `kebab(import_module)` |
| `wit_world` | the WIT world name | `wit_package` |

WIT identifiers are `[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*` — hyphens required,
underscores illegal — which Rust and Go forbid outright, so `import_module:
"url_ipv6"` becomes the WIT package `url-ipv6`. A name that cannot be represented
(`_x`, `x__y`, `9x`, `my.mod`) is an error telling you to set `wit_package`,
never a silent rename: renaming would change which export a caller reaches.

The **world** name is worth its own key because it is the only one here that no
ABI depends on. It is absent from every export name and merely names the
consumer's generated bindings — `wit-bindgen c` writes `<world>.c` / `<world>.h`,
and `bindgen!` produces a struct of that name — so you can change it freely,
whereas changing the package renames every export.

### Versioning

`wit_version` is optional, and **unset means no version at all**:

```
unset:            package regexped:secrets;          exports  regexped:secrets/matcher#match-x
wit_version: 2.3.0  package regexped:secrets@2.3.0;  exports  regexped:secrets/matcher@2.3.0#match-x
```

Because the version is part of every export name, adding, removing or changing it
**breaks every consumer** — their build fails on a missing import. That is
deliberate: it is opt-in, one-time, and loud. Set it if you want a compatibility
promise your users can check with `wasm-tools component semver-check`; leave it
unset and the interface simply has no versioning story.

## Consuming it

### Rust host (wasmtime)

```rust
wasmtime::component::bindgen!({ path: "secrets.wit", world: "secrets" });

let engine = Engine::default();
let component = Component::from_file(&engine, "secrets.wasm")?;
let mut store = Store::new(&engine, ());
let secrets = Secrets::instantiate(&mut store, &component, &Linker::new(&engine))?;
let matcher = secrets.regexped_secrets_matcher();

// `find` is a RESOURCE: construct once with the input, then step it.
let res = matcher.find_github_token();
let scan = res.call_constructor(&mut store, input, 0)?;
loop {
    match res.call_next(&mut store, scan)? {
        Ok(Some((start, end))) => println!("match at {start}..{end}"),
        Ok(None) => break,                       // the scan is finished
        Err(e) => { eprintln!("cannot decide: {e:?}"); break; }
    }
}
res.call_drop(&mut store, scan)?;                // ends the scan, frees its state
```

That is the **WIT-only** route: `stub_type` unset, no generated stub, the host
binding for itself. It stays supported, and it is the right route for a host.

### Rust guest, with a generated stub

The route to prefer when your own code is compiled to WASM. `stub_type: rust`
under `component` produces a stub whose **public API is identical** to the
module-format one, so calling code does not change:

```rust
include!("stubs.rs");

for m in secrets::find_github_token(input, 0) {
    let (start, end) = m?;          // Err is OutOfMemory, not "no match"
    println!("{start}..{end}");
}
```

The build differs, not the API:

```sh
regexped compile          # component + sibling .wit
regexped generate         # stubs.rs
cargo build --target wasm32-wasip2       # your code, itself a component
regexped merge --config=regexped.yaml --main=your.wasm regexps.wasm
wasmtime run composed.wasm               # the `output:` from your config
```

Your `Cargo.toml` needs `wit-bindgen`. That is the one place parity does not
hold, and it is not a choice: `wasm32-wasip2` refuses a hand-written import,
because a component consumer needs component-type metadata that only a binding
generator embeds. The generated stub carries that macro and hides it behind the
familiar API. Until the merge step runs, the guest has an unsatisfied import and
will not instantiate.

`examples/wasmtime/rust/secrets` 🧩 is this route end to end, and
`examples/fastedge/script-detect` 🧩 is the same route for a `wasi:http` app: the
guest is a FastEdge HTTP app built with `wstd`, and the composed component runs
under `wasmtime serve` and FastEdge's own runtime alike.

### C guest, with a generated stub

Same API as the module-format C stub — `rx_match_t`, `rx_group_t`, caller-owned
`_init`/`_next` iterators, group-index constants — because the header comes from
the same generator. And unlike Rust, **no third-party dependency**: C builds a
plain core module, so the component metadata is attached afterwards.

```sh
regexped compile          # component + sibling .wit
regexped generate         # stub.h, stub.c, and a wit/ directory
clang --target=wasm32-wasi -nostdlib -DRX_SET_CACHE=0 -Wl,--no-entry -o core.wasm your.c stub.c
wasm-tools component embed wit core.wasm --world <name>-consumer -o embedded.wasm
wasm-tools component new embedded.wasm -o guest.wasm
regexped merge --config=regexped.yaml --main=guest.wasm regexps.wasm
```

Four things to know:

- **The two `wasm-tools` lines are yours, not regexped's**, and only the wasip1
  target needs them — see [Why the wasip1 target needs two extra
  commands](#why-the-wasip1-target-needs-two-extra-commands) below.

- **Call `<func>_free(&iter)` on every exit from a find or groups loop** — each
  `break`, `return` and `goto`, not only the last — and before initialising the
  same iterator again. The scan lives inside the regexp component behind a
  resource handle, so an abandoned iterator strands its input copy and state for
  the life of the process, and `_init` only writes the struct, so it cannot
  release a handle it was never told about. The same call is a no-op under
  `wasm_format: module`, which is what lets one source build both ways.
- **Add your own exports** to the generated `wit/consumer.wit`. It arrives with
  the import declared and nothing exported, and a component with no exports can
  be composed but not run.
- **`component embed` needs the `wit` DIRECTORY**, not one file: that is how it
  finds `deps/`.

If a pattern exports groups, or a set returns a list, the stub also defines
`cabi_realloc`, because the canonical ABI allocates a returned list in *your*
memory. It is a bump allocator that the generated wrappers mark and restore
around their own calls, sized by `REGEXPED_CABI_HEAP_BYTES` (256 KB default) —
raise that if a pattern has a very large number of groups. The allocator and its
mark/restore hooks are one unit: to bring your own, define
`REGEXPED_CABI_EXTERNAL_ALLOCATOR` and supply all three; a foreign `cabi_realloc`
without it traps on the first returned list rather than leaking. See
[c-api.md](c-api.md#cabi_realloc-and-its-heap).

### Composing — `regexped merge`

The last step is the same command a module build runs. `merge` dispatches on
`wasm_format` and calls the right tool, so the command a user types does not
depend on the output kind:

```sh
regexped merge --config=regexped.yaml --main=guest.wasm regexps.wasm
```

| `wasm_format` | tool | `--main` is |
|---|---|---|
| `module` | `wasm-merge` | the host module |
| `component` | `wac plug` | the **socket** — the component with the unsatisfied import |

`wac` is found through `wac_path:` in the config, else in `$PATH` — the rule all
three tool keys share: a file is the tool itself (so it may carry any name), a
directory gets the tool name appended, a relative path is relative to the config
file, and `~` / `~/dir` expand to the home directory. No environment variable is
read. Before composing, `merge` runs `wasm-tools component wit` on every plug, so
a component merge needs `wasm-tools` too (`wasm_tools_path:`, else `$PATH`). `output:` in the config names the result; `--output` overrides it,
which is what a directory building the guest twice needs.

**Composing is not merging.** `wasm-merge` produces ONE module whose regexp code
reads the host's memory directly. `wac plug` produces a component holding two
instances with two memories, and every call crosses the canonical ABI and copies
its input. Same command, different cost model — see [Costs](#costs), and
[Avoiding the copy](#avoiding-the-copy) for a component without it.

**Several regexp components in one call** works, and needs a distinct name per
component, as the module format needs a distinct `import_module` per module.
Regexp *components* are matched by their interface name, `regexped:<wit_package>/matcher`, which the
socket genuinely imports, so two components built from configs sharing a
`wit_package` export the same interface and `wac` cannot tell which should
satisfy the import. **Composing several therefore requires distinct
`wit_package` values.** `merge` checks this before `wac` runs and names both
plugs and the interface ("plugs a.wasm and b.wasm both export
regexped:pkg/matcher"); `wac` alone reports it with the text a genuine name
mismatch gives.

### Why the wasip1 target needs two extra commands

The C recipe above runs `wasm-tools component embed` and `component new` on
*your* compiled code. That is not something regexped does for you, and it is not
needed on every route — it depends on what your compiler emits:

| how you build your own code | what comes out | wrap needed |
|---|---|---|
| Rust `wasm32-wasip2` | a component | no — rustc links it through `wasm-component-ld` |
| C `--target=wasm32-wasip2` | a component | no — clang links it through `wasm-component-ld` |
| **C `--target=wasm32-wasip1`** | a **core module** | **yes** |

Only the last row needs the wrap, and regexped does not do it: the input is your
own compiled code, which regexped never sees. Run it yourself:

```sh
wasm-tools component embed <wit-dir> <guest-core.wasm> --world <world>-consumer -o embedded.wasm
wasm-tools component new embedded.wasm --adapt wasi_snapshot_preview1=<adapter>.wasm -o guest.wasm
```

- `<wit-dir>` is the `wit/` directory generated beside the C stub. It must be the
  DIRECTORY, not one file — that is how `embed` resolves `deps/`.
- `<world>-consumer` is your `wit_world` (default: `wit_package`) with the
  `-consumer` suffix regexped appends.
- `<adapter>.wasm` is `wasi_snapshot_preview1.command.wasm`, from the
  [wasmtime releases](https://github.com/bytecodealliance/wasmtime/releases). It
  bridges the `wasi_snapshot_preview1` imports your code makes to `wasi:cli`.
  A `reactor` build of the adapter is the one to use for a library with no
  `main`.

`examples/wasmtime/c/url-parts` 🧩 builds the same `main.c` three ways — module,
wasip1 component, wasip2 component — with the two wrap commands appearing only in
the wasip1 target.

### Iteration, and the rule a hand-written loop gets wrong

`next` reports **one** match, so something has to drive it. The generated stubs
do, and one rule is worth knowing about if you ever write the loop yourself — as
a WIT-only host must:

- **Go's adjacent-empty rule** — an empty match beginning exactly where the
  previous REPORTED match ended is suppressed. Omit it and `(a?)` over `"ab"`
  gives you `(0,1),(1,1),(2,2)` where every regexped stub gives `(0,1),(2,2)`.
  Same pattern, same input, different answers.

The other rule a module-format caller has to write — the ADVANCE,
`start = if end > start { end } else { start + 1 }`, without whose second arm a
zero-length match spins for ever — is the resource's own now. It steps itself,
so there is no position to carry and no way to get that wrong.

The adjacent-empty rule stays OUTSIDE, in the consumer, and that placement is
deliberate: it decides what is REPORTED rather than where the scan goes, so the
raw resource answers exactly the matches the raw module export does, and a stub
subtracts from that.

Handing the constructor the **whole** input is not an inefficiency to optimise
away: `\b`, `\B` and `(?m:^)` are judged against the real preceding byte, so a
sliced input would silently change the answer at the seam. `start` bounds where
the first step searches from; it never truncates what the engine sees behind it.

Every position — `start`, and each match's start and end — is a **byte** offset
into the `list<u8>`, in Unicode mode too. The input crosses as bytes and is not
validated on the way: invalid UTF-8 reaches a Unicode-mode pattern untouched,
where an invalid byte matches nothing (see
[engines.md](engines.md#unicode-mode)), exactly as in a module build.

### Other languages

`wit-bindgen` generates **guest** bindings — code for a component that
*implements* an interface — so it is not what a host uses.

For a **JavaScript or TypeScript** consumer, prefer `wasm_format: module` and the
generated JS/TS stub. A component can be consumed from JS only through
`jco transpile`, which emits a core module plus canonical-ABI glue — the core
module being exactly what the `module` format produces directly, so the component
route costs an extra tool and build step to arrive at the same place. `stub_type:
js`/`ts` is therefore refused under `component`.

## Sets

A `sets:` block becomes a SECOND interface, `sets`, beside `matcher`. The world
exports only the interfaces that exist, so a config of only sets gets no empty
`matcher` and vice versa.

```wit
interface sets {
    enum error-code { out-of-memory, malformed-cache, out-of-order }
    record set-match { id: u32, start: u32, end: u32 }

    which-matches: func(input: list<u8>) -> result<option<u32>, error-code>;
    all-matches:   func(input: list<u8>) -> result<list<u32>, error-code>;
    any-hit:       func(input: list<u8>, start: u32) -> result<option<u32>, error-code>;
    all-hits:      func(input: list<u8>, start: u32) -> result<list<u32>, error-code>;

    resource scan-secrets {
        constructor(input: list<u8>, start: u32);
        next: func() -> result<list<set-match>, error-code>;
    }
}
```

The names are YOUR names — `match_any: which_matches` becomes `which-matches` —
kebab-cased, exactly as for single patterns. The `find:` name becomes a resource
rather than a function, for the reason below.

**`error-code` is declared again here rather than shared with `matcher`.** A
sets-only config would otherwise have to export an interface holding nothing but
that enum. Both generated stubs map the two enums onto one error type, so a
consumer never sees the duplication.

### `_all` returns ids, not a bitmask

The raw ABI has two forms — an i64 bitmask up to 64 patterns, and a count plus a
caller-owned bitmap above it — and neither crosses a component boundary: the
consumer cannot supply the bitmap. Both lift to `list<u32>` of global pattern
ids, ascending.

That is measured, not assumed. Handing the bitmap over instead was slower in all
twelve shapes tried (3 to 4096 patterns, 1 to 2048 matching), because the bit
scan is the cost and a bitmap does not avoid it — it moves it to the consumer and
adds the transfer. A shape that varied with pattern count was rejected outright:
adding a 65th pattern would silently change the interface every consumer compiled
against.

### `find` is a resource, and that is what the gate array costs

The module ABI makes `find` resumable by giving the CALLER the state: a gate
array of `ID_SPACE` u32s, plus the position. A component consumer has no way to
own memory the regexp component reads, so the state moves inside, behind a
handle:

```wit
resource <find-name> {
    constructor(input: list<u8>, start: u32);
    next: func() -> result<list<set-match>, error-code>;
}
```

`next` answers the matches at ONE position — they all share a start — and an
empty list means the scan is finished. The input crosses into the component
ONCE, through the canonical ABI's own lowering, and the constructor takes over the
block it was lowered into rather than copying it again. The input is held until
the scan is over: the `next` that reports the end — or an error — releases it,
with everything else the scan allocated, and `[dtor]` releases whatever is still
held when the handle is dropped first. That single crossing is the point —
a stateless per-position export would copy the whole input on every call, and
measurement put that at 2800 ns against 230-400 ns for a resource `next` on a
4 KB input.

Two scans can be in flight at once, each with its own handle and its own state —
the same property the module-format C scanner has.

**Dropping the handle frees the scanner.** A scan run to its end has already
given its input back, so what is left is the scanner's small representation; a
scan abandoned midway still holds its input until the handle is dropped. Rust
hides that entirely: the iterator owns the handle and drops it. C cannot, because
its scanner has no destructor to hang the drop on — which is why `<func>_free`
exists in BOTH formats: for a module it frees an overlapping scanner's answer
cache, if it owns one, and here it drops the handle, which is mandatory. See
[c-api.md](c-api.md#sets).

A JavaScript guest composed with a regexped component through FastEdge's
`fastedge-build --component` gets a class per resource that implements
`Disposable`, and must call `scanner[Symbol.dispose]()` on a scan it abandons:
the bindings register a `FinalizationRegistry` to drop forgotten handles, but
FastEdge's JavaScript engine never runs its callbacks (SDK 2.7.0), so an
abandoned scanner's input stays held until the request ends.

### What a set costs here

- `overlapping: true` sets get the ANSWER CACHE here as everywhere else, so an
  overlapping drive is linear rather than quadratic. A component consumer has no
  pointer to hand in and nothing to free, so the `find` resource's CONSTRUCTOR
  reserves the region, and the end of the drive (or `[dtor]`, if the handle is
  dropped first) releases it with the input block and the gates. You never see
  it.

  It is sized from the input length at construction: linear in it up to a 64 MiB
  budget, and the square root of it above that — a few hundred kilobytes for a
  ten-megabyte scan. A region over budget is simply declined and the drive
  walks, with identical answers. A set whose split member gets a program sweep
  adds the sweep's part, with a 64 MiB budget of its own, as every stub does
  ([wasm.md](wasm.md)): the region can then reach 128 MiB, which the
  allocator's power-of-two blocks round to 256 MiB, kept once grown. When that
  block cannot be had, `next` reserves the cache's part alone, and the split
  member searches on its own.
- Every `next` is a cross-component call, but NOT a copy of the input: the input
  crossed once, when the scanner was constructed.
- The `_all` pair allocates a list of ids per call, bounded by the number of
  matching patterns rather than by the input.

## Streams

A [streaming](streaming.md) export is a RESOURCE with a constructor and no
input: the input comes through `push`, a chunk at a time. Its WIT, for a
pattern's `find_func` (a set's `find` is the same with `set-step` and
`set-match` records, a `groups_func` with `groups-step`):

```wit
variant push-result { taken(u32), complete }
variant find-step { results(list<tuple<u32, u32>>), need-input(u32), done }
// a groups_func: every group of each result, none for one that took no part
variant groups-step { results(list<list<option<tuple<u32, u32>>>>), need-input(u32), done }

resource error-lines {
    constructor();
    push: func(chunk: list<u8>) -> result<push-result, error-code>;
    next: func() -> result<find-step, error-code>;
    finish: func() -> result<_, error-code>;
    rebase: func(origin: u32) -> result<_, error-code>;
}
```

| Config | `push` returns | `finish` returns | `next` | `rebase` |
|---|---|---|---|---|
| `find_func`, a set's `find` | `push-result` | `result<_>` | `find-step` / `set-step` | yes |
| `groups_func` | `push-result` | `result<_>` | `groups-step` | yes |
| `match_func` | `bool` (complete) | `option<u32>` — the input's end | — | yes |
| `match_func` with `match_prefix` | `variant prefix-push { need-input(u32), matched(u32), complete }` — the keep count, or the match's end once decided | `option<u32>` — the match's end | — | yes |
| `match_any` | `bool` (complete) | `option<u32>` — an id | — | — |
| `scan_any` | `record scan-push { found: option<u32>, complete: bool }` | `option<u32>` | — | — |
| `scan_all`, `match_all` | `record ids-push { found: list<u32>, complete: bool }` | `list<u32>` | — | — |

`error-code` gains the stream cases — `stream-finished`, `below-floor`,
`position-overflow`, `input-buffer-cap`, `rebase-not-now`,
`attempt-too-old`, `pending-starts-cap` where an overlapping set's `find`
streams, `bad-batch-size` where a streaming entry has `batch: true`, and `input-closed` under `wasi: 0.3.0` — ONLY in a config that streams: a non-streaming config's WIT
and component are unchanged. The component holds every stream's memory itself,
on its own heap, and frees it when the resource is dropped (a find stream's
input and notes as soon as `next` answers `done` or an error).

**For a WIT consumer with no regexped stub, under `wasi: 0.2`: push pieces no
larger than `max_input_buffer`.** The canonical ABI copies the WHOLE chunk into the
component before `push` runs, and `push` then takes only what fits under
`max_input_buffer` — so a larger chunk is copied in full, taken in part, and
its rest copied again at the next push. The Rust and C stubs cut the chunk
themselves. `push` then copies what it takes once more, into the stream's own
buffer: the canonical ABI tells the allocator only a size, not which stream
the bytes are for, so the lowered block cannot be the buffer.

A find stream's `next` returns a LIST of results, one crossing per call: one
per match, or up to the BATCH SIZE of a stream whose entry has `batch: true`.
That size is an argument of the stream's constructor, a `u32`; a constructor
cannot fail, so for a size of 0, or one whose results pass 2 GiB, the first
`next` answers `bad-batch-size` and the stream is dead. `next` allocates
nothing: its list is the stream's own results buffer, valid until the next call
on the stream (a WIT consumer's bindings copy it out on return). A
`groups_func` stream's list is FLAT — every group of the first match, then
every group of the second, and so on, each match the same number of groups,
group 0 first.

### `wasi: 0.3.0`: the input through a `stream<u8>`

`wasi:` names the WASI version the component's interface uses: `0.2` (the
default; `p2` is the same) or `0.3.0` (`p3`). It changes the STREAMING exports
alone — every other export and every other line of the WIT stays 0.2's — and
only the two calls that carry the input:

```wit
resource error-lines {
    /// data: the input. Its writer starts writing a chunk, then calls push.
    constructor(data: stream<u8>);
    /// Takes the chunk being written to data, at most len bytes: len is
    /// the length of that write. Memory for len bytes is reserved before
    /// they are read. A read too large for the host traps (wasmtime 52:
    /// above 128 MiB by default): keep a chunk under 64 MiB. The write
    /// must be started before the call: a stream the host writes
    /// (stdin's) is not supported — its read would have to wait, and
    /// push may not.
    push: func(len: u32) -> result<push-result, error-code>;
    next: func() -> result<find-step, error-code>;
    finish: func() -> result<_, error-code>;
    rebase: func(origin: u32) -> result<_, error-code>;
}
```

The generated Rust and C stubs keep their API; their `push` starts writing the
caller's chunk to the stream FROM THE CALLER'S BYTES, calls `push(len)`, and
the component reads what it takes straight into its own buffer. `push` never
waits: the stub's bytes are already written when it reads. What a push
copies:

| | `wasi: 0.2` | `wasi: 0.3.0` |
|---|---|---|
| A find stream (`find_func`, `groups_func`, a set's `find`) | two copies: the canonical ABI copies the whole chunk into a block of the component's memory, then `push` copies what it takes into the stream's input buffer | ONE: the host copies what the stream takes from the caller's chunk into the stream's input buffer; the rest stays with the caller, unread |
| A one-shot stream (`match_func`, `match_any`, `match_all`, `scan_any`, `scan_all`) | one: the canonical ABI's, into a block `push` scans in place | one: the host's, from the caller's chunk into a block `push` scans in place and frees |

The chunk no longer sits in the component beside a find stream's input buffer,
so the component's memory peaks lower: under a 1,500 KB `max_memory`, a
900 KB push answers out of memory under 0.2 and is taken whole under 0.3.0.
wasmtime also copies a stream's bytes about ten times faster than it lowers a
`list<u8>` (0.10 against 1.1 ns per byte at 64 KiB), which is why a one-shot
stream gains too.

It costs more per push: a stream write, a read and a cancel where 0.2 has one
call. **Choose `0.3.0` for chunks of 1 KiB and more; break-even is about
768 bytes.** Measured on wasmtime 49.0.2, a Rust guest with the generated stub
composed with the regexped component, a 1 MiB log pushed in chunks, a
streaming `find_func` (`ERROR [a-z]+`, 312 matches) and a streaming set's
`scan_any` (three members, no match), nanoseconds per byte, median of three
runs of nine:

| Chunk | find 0.2 | find 0.3.0 | | scan_any 0.2 | scan_any 0.3.0 | |
|---|---|---|---|---|---|---|
| 256 B | 5.35 | 6.38 | 1.19× | 2.96 | 3.88 | 1.31× |
| 512 B | 2.96 | 3.18 | 1.07× | 1.84 | 2.08 | 1.13× |
| 768 B | 2.24 | 2.24 | 1.00× | 1.47 | 1.46 | 0.99× |
| 1 KiB | 1.87 | 1.72 | 0.92× | 1.31 | 1.18 | 0.89× |
| 2 KiB | 1.36 | 1.03 | 0.76× | 1.04 | 0.71 | 0.68× |
| 4 KiB | 1.11 | 0.67 | 0.61× | 0.92 | 0.48 | 0.52× |
| 16 KiB | 0.88 | 0.39 | 0.45× | 0.82 | 0.32 | 0.39× |
| 64 KiB | 0.83 | 0.34 | 0.41× | 0.77 | 0.28 | 0.36× |

A 0.3.0 component loads only in a WASI 0.3 host with component-model async:
wasmtime 49 and later with `-S p3 -W component-model-async`
(`wasmtime run -S p3 -W component-model-async composed.wasm`; an embedding
enables the same in its `Config`). The guest is built for it too: Rust with
`--target wasm32-wasip3` (Rust 1.100 and later; the stub's `wit-bindgen`
needs its default `async` feature), C as before — `clang` with no WASI 0.3
support needed, the stream built-ins are plain imports the stub declares.
`compile` needs a `wasm-tools` that encodes stream types: 1.215.0 cannot, and
fails with a hint naming the version. Tested with wasmtime 52.0.0,
`wasm-tools` 1.264.0, `wac` 0.12.1 and Rust 1.100. In a
config with no streaming export `0.3.0` changes nothing, and `compile` warns.
`wasi:` in a `wasm_format: module` config is a load error: a module imports no
WASI and runs under every version.

**A WIT consumer with no regexped stub** writes to the stream itself: start a
write of the chunk to the writer whose reading end it gave the constructor,
call `push(len)` with the chunk's length, then cancel the write if it has not
completed — what the stream did not take is the rest of the chunk, to push
again. Under 0.3.0 a chunk larger than the stream takes costs nothing for the
bytes it leaves: they are never copied. What it must know:

- **`len` is the length of the write.** `push` reserves memory for `len` bytes
  BEFORE it reads (a find stream: no more than its input buffer can still
  take) and reads at most that many; fewer written is fine, the stream takes
  what was written. A `len` larger than the write only reserves memory for
  nothing.
- **Keep a chunk under 64 MiB.** The host traps a read that is too large, and
  where the limit is depends on the host: wasmtime 52 traps above 128 MiB by
  default (`-S hostcall-fuel=N` raises it), and the canonical ABI refuses
  256 MiB and more anywhere. A find
  stream's `push` reads at most 64 MiB whatever `len` says — a larger chunk is
  taken in part, the rest pushed again, as under `max_input_buffer`. A one-shot
  stream's `push` reads all `len` bytes in one read and checks nothing: a too
  large chunk traps. The Rust and C stubs cut every chunk into pieces of at
  most 64 MiB themselves.
- **`push` reads what is already written; with no write waiting it answers
  `taken(0)`.** Start the write first, then call `push`.
- **A push that answers an error or `complete` reads nothing** of the stream:
  the write is still whole, to cancel.
- **Keep the writer open until the resource is dropped.** The end of the
  input is `finish`, not dropping the writer: once it is dropped, a push of
  bytes answers `input-closed`.
- **After the writer is dropped**, a push of bytes answers `input-closed`,
  nothing taken — every later one too, without reading the stream again (a
  host traps on a read after the one that told it the writer was gone). A push
  of `len` 0 is not refused, and a stream already decided answers `complete`
  first. `finish` still works. The Rust and C stubs have no name for
  `input-closed`: a stub keeps the writer for as long as its stream lives, so
  it cannot receive it (were it to, it answers its stream-finished error).

**A stream the host writes is not supported.** Stdin's stream, from
`wasi:cli/stdin`'s `read-via-stream`, could be handed to the constructor, so
that the host's bytes reach the component with no copy in the guest. It was
considered, built and measured, and left out:

- **Its use is limited.** The bytes never reach the caller, so a `find` or
  `groups` stream reports positions in a text the program cannot read. It suits
  only the capabilities that answer match or no match, or which patterns
  matched (`match_func`, `match_any`, `match_all`, `scan_any`, `scan_all`).
- **It is only slightly faster with large chunks, and slower with small
  ones.** A 16 MiB log on stdin, wasmtime 52.0.0, against a guest that reads
  stdin itself (`std::io::stdin().read`) and pushes the bytes through the
  stub, the whole drive timed: 5% to 20% faster at reads of 16 KiB and
  64 KiB, 14% to 21% slower at 4 KiB, 2.9× slower at 1 KiB.
- **It would cost every push.** A read of a stream the host writes may find
  no bytes yet and must wait for the host, and only an `async func` may wait.
  wasmtime 52 runs every call of an `async func` through its task scheduler:
  about 1.3 µs more per push, for the stubs' pushes too, which never wait.

So `push` is a plain `func`, and it reads only what is already written. A
program that takes its input from stdin reads it into a buffer of its own and
pushes that, as [stream-errors](../examples/wasmtime/rust/stream-errors) does.
Nothing stops a caller from handing a host-written stream to the constructor,
but what `push` then does is not tested.

## Costs

- **Every call copies the input** into guest memory, as the canonical ABI
  requires — but an ITERATING export is a resource, so that is once per SCAN
  rather than once per match, for a set's `find` and for a single pattern's
  `find` and `groups` alike. `match` and the set's stateless capabilities are one
  call and so one copy. The same per-call copy is true of the JS/TS module stubs
  today; it is not true of the Rust/Go/C embedded path, which shares the host's
  memory — see [Module or component: the input copy](#module-or-component-the-input-copy).
- A few allocations per call, each freed by the post-return or the destructor:
  the result area alone for `match` and the `any` pair; two for a narrow `_all`
  and three for a wide one, whose bitmap is allocated too. A single pattern's
  `find` and `groups` are resources: the constructor allocates one (its state,
  the capture slots inside it), plus a copy of the input only when it cannot
  take over the lowered block; `find`'s `next` one (its result area), `groups`'
  `next` two (the area and the element list). A set's `find` constructor
  allocates two or three — its state and gate array, plus the cache's header
  when the set has a cache — with the same copy fallback; its `next` two, and
  one more — the answer cache's region — on the one call where the drive asks
  for it. Negligible against a scan of any real length.
- Memory grows to fit a large input and is never given back to the OS —
  `memory.grow` is one-way. It IS reused: the allocator keeps per-size-class free
  lists, and the post-return returns the call's blocks to them, so a repeated
  call does not grow the component at all. A block is reused only for a request
  of its own power-of-two class, which bounds the waste at 2x per allocation and
  is what makes repeated calls flat. A freed block that ends at the top of the
  heap goes back to the top instead, so a finished scan's memory also serves a
  BIGGER request: under `max_memory`, an instance that served a 40,000-byte scan
  answers an 80,000-byte one within one page of what a fresh instance needs
  (three pages more until 2026-11-13). The page left is the input a scan frees
  the moment it finishes, below its still-live scanner.
- The component carries two overheads over the module build of the same
  config: the adapters appended to the core module (allocator, post-return,
  one adapter or resource trio per export) and the component wrapping
  `wasm-tools` adds around it. Measured: 3 patterns, module 18,215 B → core
  20,126 (+1,911) → component 24,119 (+3,993 wrap, +5,904 in all); sets of 80
  members, 198,103 → 201,579 (+3,476) → 206,177 (+4,598, +8,074).

## Deliberately not offered

Neither of these is a gap waiting to be filled.

| | Status |
|---|---|
| Batch exports (`hints: [batch-find]`, on a set or a `patterns:` entry) | Refused at load, by design. Batching exists for one reason — to save host↔WASM crossings — and only the JS and TS stubs ever generate it, because every other stub is itself compiled to WASM and calls the body directly, with no crossing to save. JS and TS are not component targets, so under `component` there is no host batching could help. It is refused rather than ignored because the user asked for a second entry point. |
| `go` / `as` / `js` / `ts` stubs | Not component targets, permanently. Stock Go has no wasip2 target, so a Go component stub would have to be TinyGo — but a Go app can still consume a component with NO regexped stub: componentize-go builds it from stock Go and generates the bindings from the `.wit` (`stub_type: wit`), see [go-api.md](go-api.md#component-format-go-with-componentize-go); AssemblyScript has no planned route; and no JavaScript runtime loads a component — `WebAssembly.instantiate` accepts core modules only — so a JS consumer needs `jco transpile`, whose output is a core module plus glue, i.e. where `wasm_format: module` already starts. |

## How it is built

The compiler emits the core module exactly as it does for `wasm_format: module` —
same engines, same bodies, same signatures — and **appends** the canonical-ABI
machinery: a `cabi_realloc` with per-size-class free lists, one shared
post-return that returns the call's blocks to them,
and one adapter per exported function — a constructor, a `next` and a destructor
for each resource — that allocates a result area, calls the existing body, and
translates the `-1` / `-2` / `-4` / `-6` sentinels into the discriminated layouts.
Because they are appended, no pattern function is reordered; each resource adds one
imported `[resource-new]` builtin, which shifts every defined function index by the
same amount. A `wasm_format: module` build is byte-for-byte what it always was.

`wasm-tools` then does the wrapping:

```
wasm-tools component embed <wit> <core> --world <world> -o <tmp>
wasm-tools component new <tmp> -o <out>
```

It is found through `wasm_tools_path:` in the config, else in `$PATH`, and it is a
hard requirement of this format: a `module` build needs no external binary,
a `component` build cannot finish without this one. Composing later needs `wac`
the same way. Both ship in the Docker image — see [docker.md](docker.md).

The raw core exports (`find_github_token` and friends) are kept alongside the
canonical ones. They are unreachable from a component host, but they let
`wasm-tools component unbundle` produce a core module the module-format tooling
can still drive, which is useful when debugging.
