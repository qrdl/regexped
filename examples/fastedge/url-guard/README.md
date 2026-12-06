# fastedge/url-guard — OWASP URL attack detection

A FastEdge application that scans incoming request URLs for OWASP Top 10
attack patterns and blocks matching requests with a 403 response.

Uses **set composition**: 22 attack patterns are compiled into a single WASM set.
One `scan_url()` call checks all patterns simultaneously and returns the first
match (if any), stopping as soon as one is found, so blocked requests incur
minimal overhead.

## Attack patterns detected

| ID | Pattern |
|---|---|
| `sql_injection` | UNION SELECT, DROP TABLE, exec(), etc. |
| `path_traversal` | `../`, `%2e%2e`, URL-encoded traversal sequences |
| `xss` | `<script>`, `onerror=`, `javascript:`, `eval()` |
| `shell_injection` | `` ;wget ``, `$(...)`, backtick expressions |
| `log4shell` | `${jndi:`, `${lower:`, and related Log4Shell payloads |
| `dir_bruteforce` | Common sensitive paths: `.git`, `.env`, `wp-admin`, etc. |
| `open_redirect` | Redirect/return/goto params pointing to external URLs |
| `sensitive_file_exposure` | Backup, config, and archive file extensions in path |
| `ssrf` | URL params pointing to internal/loopback addresses |
| `xxe` | XML/DOCTYPE injection sequences in URL |
| `null_byte` | Null byte injection (`%00`) |
| `crlf_injection` | CRLF sequences for header injection (`%0D%0A`) |
| `cmd_execution` | PHP command execution functions in path (`/exec`, `/system`, etc.) |
| `template_injection` | Jinja2/Twig/Freemarker/ERB template syntax in URL |
| `prototype_pollution` | JavaScript prototype chain attacks (`__proto__`, `constructor[`) |
| `ssti_probe` | Expression evaluation probes used in SSTI scanning (`{{7*7}}`) |
| `host_header_injection` | `@evil.com/` embedded in URL to hijack routing |
| `request_smuggling` | HTTP header names (`transfer-encoding:`, `content-length:`) in path |
| `ldap_injection` | LDAP filter metacharacters (`)(`, `*)(`, `,uid=`) |
| `xpath_injection` | XPath injection probes (`' or '1'='1`, `contains(`, `substring(`) |
| `nosql_injection` | MongoDB/NoSQL operator injection (`$where`, `$gt`, `$regex`, etc.) |
| `unicode_normalization` | Overlong UTF-8 encodings of `/` and `.` used to bypass path filters |

## Prerequisites

The Makefile installs nothing. Install these first:

| Tool | How to install |
|---|---|
| `regexped` | run `make` in the repo root |
| Rust with the `wasm32-wasip1` target | [rustup](https://rustup.rs), then `rustup target add wasm32-wasip1` |
| `wasm-merge` | from [Binaryen](https://github.com/WebAssembly/binaryen/releases): unpack a release and put its `bin/` on `PATH` |

What each target needs:

| Target | What it does | Needs |
|---|---|---|
| `make` | builds `final.wasm` — the steps below | `regexped`, Rust, `wasm-merge` |
| `make generate` | generates the Rust stub `stubs.rs` | `regexped` |
| `make build` | generates the stub if needed, then `cargo build --target wasm32-wasip1` | `regexped`, Rust |
| `make compile` | compiles the patterns to `patterns.wasm` | `regexped` |
| `make merge` | merges the two into `final.wasm` — the same as `make` | `regexped`, Rust, `wasm-merge` |
| `make run` | nothing: `final.wasm` runs on FastEdge, not locally — see [docs/fastedge.md](../../../docs/fastedge.md) | — |
| `make clean` | removes the build outputs | — |

`wasm-merge` is looked up on `PATH` (a config can name it with `wasm_merge_path:` instead).

## Build

```sh
make
```

## Build pipeline

```
regexped generate   →  generate Rust FFI stubs (stubs.rs)
cargo build         →  compile Rust app to WASM
regexped compile    →  compile 22 attack patterns to WASM
regexped merge      →  merge app + patterns into final.wasm
```

## How it works

`lib.rs` intercepts every HTTP request at the `on_http_request_headers` phase,
extracts the `:path` header, and passes it to the generated `patterns::scan_url()`
function. `scan_url` is declared as `scan_any` in `regexped.yaml`, so the
generated Rust wrapper returns `Result<Option<i32>>` — the id of some pattern
matching somewhere in the URL, if anything matched. `scan_any` deliberately
reports neither a position nor an extent: that is what lets it compile to a
single pass over a union automaton rather than an anchored probe at every
position, measured at 27 fuel/byte against 78. If a match is found, the request is blocked immediately with a 403
and the matched attack category is logged. If no pattern matches, the request
continues to the origin.

**There are three outcomes, not two, and the third is why the return type is a
`Result`.** `Err` means the engine could not ANSWER — a Backtracking member of
the set needed more memory than the module could grow to (`max_memory`, or the
host's own limit) — which is neither "clean" nor "attack". Treating it as clean fails OPEN, letting an attack through on an
input crafted to need that memory, so a guard must fail closed. `lib.rs` matches all three
arms and answers 500 on the third.

The calling code is minimal — the generated `stubs.rs` hides all WASM FFI details:

```rust
match patterns::scan_url(url.as_bytes(), 0) {
    Ok(Some(pattern_id)) => {
        let attack = patterns::attacks_pattern_name(pattern_id);
        // block with 403
    }
    Ok(None) => {}          // nothing matched: continue to the origin
    Err(_) => {
        // the engine could not answer — fail CLOSED with a 500
    }
}
```
