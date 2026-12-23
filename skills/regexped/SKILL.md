---
name: regexped
description: Use regexped, the compiler that turns regular expressions into WebAssembly matchers with generated stubs for Rust, Go, C, JavaScript, TypeScript and AssemblyScript. Use when a project has a regexped.yaml or mentions regexped or the qrdl/regexped Docker image, or when the user wants to write or fix a regexped config, choose between match, find, groups, sets and streams, call the generated stubs, or build with regexped from a Makefile, GitHub Actions or other CI.
---

# Using regexped

regexped reads `regexped.yaml` and writes two things: a WASM file with the
compiled matchers, and a stub, a source file in the user's language with one
function per matcher. Go, Rust, C and AssemblyScript programs are themselves
compiled to WASM and then linked with the matchers (`merge`). JavaScript and
TypeScript load the WASM file directly.

## Workflow

1. Find out the language and where the code runs, and whether the input is in
   memory or arrives in chunks. Read this from the project; ask only for what
   it does not show.
2. Write `regexped.yaml`.
3. Run `regexped check --verbose` and fix the config until it exits 0. It writes
   nothing. Do this after every config change.
4. Run `generate`, then read the generated stub. Its signatures are the truth;
   call those, not remembered ones.
5. Write the calling code, handling errors and closing iterators as below.
6. Add the build steps, run the build, and try one input that matches and one
   that does not.

Never edit a generated stub: change the config and generate again.

## Running regexped

In CI always use the Docker image. It holds `regexped` and the three tools it
calls (`wasm-merge`, `wasm-tools`, `wac`), so nothing else has to be installed
for regexped's own steps. On a developer's machine use it too, unless regexped
is installed there:

```bash
docker run --rm -v "$PWD:/work" -w /work qrdl/regexped:latest check --verbose
```

- Use `latest`. `docker run` does not refresh an image it already has, so on a
  developer's machine run `docker pull qrdl/regexped:latest` to update.
- Everything the config names must be inside the mounted directory. If the
  config uses `../`, mount the parent and set `-w` to the config's directory.
- Do not pass `--user`: the files it writes already belong to the directory's
  owner.
- The image has no shell and its entrypoint is `regexped`. Do not use it as a
  GitHub Actions `container:` or a GitLab `image:`. Run it with `docker run`, or
  copy the tools out of it (see "Other CI").
- The image has no cargo, Go, clang or Node. The user's own code is built
  outside it.

Without Docker: `go install github.com/qrdl/regexped@latest`. Then `merge` needs
`wasm-merge` (Binaryen) on `PATH`, and components need `wasm-tools` and `wac`.

| Command | Writes | Needed for |
|---|---|---|
| `check [--verbose[=full]]` | nothing | every config change |
| `generate` | `stub_file` | every language |
| `compile` | `wasm_file` | every language |
| `merge --main=<program.wasm> <wasm_file>` | `output` | Rust, Go, C, AssemblyScript |

All take `--config=<file>`, by default `regexped.yaml`. Exit codes: 1 is a wrong
command line, 2 a config or build error, 3 a file that cannot be read or
written.

## Writing regexped.yaml

### Choose the function

| The question | Key |
|---|---|
| Does the WHOLE input match? | `match_func` |
| Does the input START with a match? | `match_func` with `match_prefix: true` |
| Where is every match? | `find_func` |
| Where is every match, with its capture groups? | `groups_func` |
| Which of many regexps match the whole input? | set: `match_any` (one id), `match_all` (every id) |
| Which of many regexps occur in the input? | set: `scan_any` (one id), `scan_all` (every id) |
| Where does each of many regexps match? | set: `find` |

- `match_func` is not a search. Someone who wants "does it occur anywhere" needs
  `find_func` and its first match, or a set's `scan_any`.
- Declare only what the program calls: every key adds code to the module.
- Use a set from about 4 regexps over the same input. For a yes/no answer
  `scan_any` is much cheaper than `find`.

### The config

For JavaScript or TypeScript:

```yaml
import_module: patterns
wasm_file:     patterns.wasm
stub_file:     patterns.js        # .ts for TypeScript
max_memory:    64MiB

patterns:
  - name: email
    regexp: '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}'
    match_func: is_email
    find_func:  find_emails

  - name: date
    regexp: '(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})'
    groups_func: dates

  - name: aws_key
    regexp: 'AKIA[0-9A-Z]{16}'
  - name: github_token
    regexp: 'ghp_[0-9A-Za-z]{36}'

sets:
  - name: secrets
    scan_any: has_secret
    find: find_secrets
    patterns: [aws_key, github_token]
    emit_name_map: true           # adds a function from pattern id to name
```

`output:` decides how the module is built, and getting it wrong breaks the
program:

| Language | `output:` | `stub_file:` | Also |
|---|---|---|---|
| JavaScript, TypeScript | must be ABSENT | `patterns.js`, `patterns.ts` | |
| Rust | required, e.g. `app.wasm` | `src/patterns.rs` | |
| Go | required | `patterns.go` | `go_package: main`, or the package's name |
| C | required | `patterns.h`, writes the `.c` too | |
| AssemblyScript | required | `patterns.ts` | `stub_type: as`, or it is taken for TypeScript |

Rules that cause most errors:

- Put regexps in SINGLE quotes. In double quotes YAML reads `\d` as an escape.
- The syntax is Go's `regexp` (RE2): no lookahead, lookbehind or
  backreferences. If a regexp needs one, tell the user and rewrite it, or move
  that check into the program. Do not drop it silently.
- Parsing is strict: an unknown key is an error. Do not invent keys; look them
  up in `cli.md`.
- Function names are used exactly as written and must be valid in the stub's
  language. `match` is refused for Rust. In Go a lower-case name is private to
  its package.
- A set takes `patterns: all`, or a list of names, and bare `regexps:` of its
  own. Give a regexp a named entry under `patterns:` when its name is needed.
- `(?&name)` inserts another pattern's regexp, `(?<&name>)` also captures it. A
  pattern used only as a piece still belongs to `patterns: all`, so list the
  names instead.
- A pattern is matched by BYTES unless it names a non-ASCII character or a
  `\p{..}` class. Set `unicode: true` when `.`, `[^x]` or `(?i)` must work on
  whole characters.
- Set `max_memory:` when the input is not trusted. `compile` warns when a
  pattern can use memory that grows with the input and there is no cap.
- Leave out the tuning keys (`hints:`, `anchor_literal:`, `max_dfa_states:` and
  the other limits) unless there is a measurement or an error that names one.

## Calling the stubs

True in every language:

- Positions are BYTE offsets, end exclusive. In JavaScript they are not string
  indices once the text has a non-ASCII character.
- An error means "the answer is unknown" (out of memory), never "no match". Do
  not turn it into `false`, above all in a security check.
- A pattern id of 0 is a match. Test for "none", not for a false value.
- An id is the pattern's place in the top-level `patterns:`, counted from 0. A
  set's own `regexps:` are numbered after all of them.
- A set's `find` gives matches by increasing start; the order of matches with
  the same start is not specified.
- Go, C and AssemblyScript iterators must be closed on every path.

### JavaScript and TypeScript

```js
import { readFile } from 'node:fs/promises';
import * as rx from './patterns.js';

await rx.init(await readFile(new URL('./patterns.wasm', import.meta.url))); // once, before any call

if (rx.is_email('ann@example.com') !== null) console.log('valid');

const bytes = new TextEncoder().encode('Café: ann@example.com, 2026-11-30, AKIAABCDEFGHIJKLMNOP');
const textAt = (start, end) => new TextDecoder().decode(bytes.subarray(start, end));

for (const [start, end] of rx.find_emails(bytes)) console.log(textAt(start, end));

for (const groups of rx.dates(bytes)) {
    const year = groups[rx.dates_indices.year];   // null if the group took no part
    if (year) console.log(textAt(...year));
}

if (rx.has_secret(bytes) !== null) console.log('has a secret');
for (const { patternId, start, end } of rx.find_secrets(bytes)) {
    console.log(rx.secretsPatternName(patternId), textAt(start, end));
}
```

Out of memory throws. `match_all` and `scan_all` return arrays, so test
`.length`: an empty array is truthy. For the first match only, write
`const [first] = rx.find_emails(bytes)`, not `.next()`, which leaves the
generator open. In a browser pass `init` the fetched `arrayBuffer()`; in a
Cloudflare Worker pass the imported `.wasm` module.

### Rust

Build for `wasm32-wasip1`. The module's name is `rust_module:`, by default
`import_module:`.

```rust
include!("patterns.rs"); // written by `regexped generate`

fn main() -> patterns::Result<()> {
    let text = b"ann@example.com, 2026-11-30, AKIAABCDEFGHIJKLMNOP";
    let show = |start: usize, end: usize| println!("{}", String::from_utf8_lossy(&text[start..end]));

    if patterns::is_email(b"ann@example.com")?.is_some() {
        println!("valid");
    }
    for found in patterns::find_emails(text, 0) {
        let (start, end) = found?;
        show(start, end);
    }
    for groups in patterns::dates(text, 0) {
        if let Some(year) = groups?[patterns::dates_year] {
            show(year.start, year.end);
        }
    }
    if patterns::has_secret(text, 0)?.is_some() {
        println!("has a secret");
    }
    for found in patterns::find_secrets(text, 0) {
        let found = found?;
        println!("{}", patterns::secrets_pattern_name(found.pattern_id));
        show(found.start, found.end);
    }
    Ok(())
}
```

### Go

Build with `GOOS=wasip1 GOARCH=wasm`, Go 1.23 or later. `defer Close()` and
check `Err()` after the loop: without the check a failed scan looks like a
short one.

```go
//go:build wasip1

package main

import "fmt"

func scan(text []byte) error {
	if _, ok, err := is_email([]byte("ann@example.com")); err != nil {
		return err
	} else if ok {
		fmt.Println("valid")
	}

	emails := find_emails(text, 0)
	defer emails.Close()
	for start, end := range emails.Matches() {
		fmt.Println(string(text[start:end]))
	}
	if err := emails.Err(); err != nil {
		return err
	}

	found := dates(text, 0)
	defer found.Close()
	for groups := range found.Matches() {
		if year := groups[dates_year]; year.Ok {
			fmt.Println(string(text[year.Start:year.End]))
		}
	}
	if err := found.Err(); err != nil {
		return err
	}

	secrets := find_secrets(text, 0)
	defer secrets.Close()
	for m := range secrets.Matches() {
		fmt.Println(SecretsPatternName(m.PatternID), string(text[m.Start:m.End]))
	}
	return secrets.Err()
}

func main() {
	if err := scan([]byte("ann@example.com, 2026-11-30, AKIAABCDEFGHIJKLMNOP")); err != nil {
		panic(err)
	}
}
```

### C and AssemblyScript

Read `c-api.md` or `as-api.md` first; both return codes instead of errors.

- C: `match_func` returns the end, `-1` for no match, or a negative `RX_ERR_*`.
  Iterators are `<f>_init`, `<f>_next` until it returns 0 (below 0 is an error)
  and `<f>_free`. A build with `-nostdlib` must also pass `-DRX_SET_CACHE=0`; a
  build with libc must not.
- AssemblyScript: encode input with `String.UTF8.encode`. Compare against
  `RX_ERR_OUT_OF_MEMORY` or `RX_ITER_ERROR` before treating a result as "no
  match", and call `free()` on every iterator.

## Building: Makefile

A Makefile is for the developer's machine and calls whatever regexped is there.
Keep the command in one variable. For a Rust program named `app`, with
`output: app.wasm` and `stub_file: src/patterns.rs` in the config:

```makefile
REGEXPED ?= regexped

PROGRAM := target/wasm32-wasip1/release/app.wasm

.PHONY: all clean
all: app.wasm

src/patterns.rs: regexped.yaml
	$(REGEXPED) generate

patterns.wasm: regexped.yaml
	$(REGEXPED) compile

$(PROGRAM): src/patterns.rs $(wildcard src/*.rs) Cargo.toml Cargo.lock
	cargo build --locked --release --target wasm32-wasip1

app.wasm: $(PROGRAM) patterns.wasm
	$(REGEXPED) merge --main=$(PROGRAM) patterns.wasm

clean:
	cargo clean
	rm -f src/patterns.rs patterns.wasm app.wasm
```

If the user prefers Docker locally too, only the variable changes:

```makefile
REGEXPED ?= docker run --rm -v "$(CURDIR):/work" -w /work qrdl/regexped:latest
```

The stub and the module depend on regexped's version too, so run `make clean`
after updating it.

For the other languages only the program's own step changes:

| Language | Program's step | Merge |
|---|---|---|
| Rust library (`cdylib`) | the same; cargo names the file after the library, hyphens turned into underscores: `my-app` gives `my_app.wasm` | `--main=target/wasm32-wasip1/release/my_app.wasm` |
| Go | `GOOS=wasip1 GOARCH=wasm go build -o main.wasm .` | `--main=main.wasm` |
| AssemblyScript | `npx asc index.ts --config asconfig.json -o main.wasm` | `--main=main.wasm` |
| C | `clang --target=wasm32-wasi …` with the generated `.c` | `--main=main.wasm` |
| JavaScript, TypeScript | none before the usual bundling or `tsc` | no merge |

Put the stub and the `.wasm` files in `.gitignore` and generate them in the
build. If the project commits them instead, regenerate both together: a stub and
a module from different configs or versions do not fit each other.

## Building: GitHub Actions

CI always runs regexped from the Docker image, which `ubuntu-latest` can do, so
nothing is installed for it. Write the steps out:

```yaml
name: Build
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

env:
  REGEXPED_IMAGE: qrdl/regexped:latest

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Add the WASM target
        run: rustup target add wasm32-wasip1

      - name: Generate the stub
        run: docker run --rm -v "$PWD:/work" -w /work "$REGEXPED_IMAGE" generate

      - name: Build the program
        run: cargo build --locked --release --target wasm32-wasip1

      - name: Compile the patterns
        run: docker run --rm -v "$PWD:/work" -w /work "$REGEXPED_IMAGE" compile

      - name: Merge
        run: >
          docker run --rm -v "$PWD:/work" -w /work "$REGEXPED_IMAGE"
          merge --main=target/wasm32-wasip1/release/app.wasm patterns.wasm

      - name: Test
        run: cargo test --locked

      - uses: actions/upload-artifact@v7
        with:
          name: app
          path: app.wasm
          if-no-files-found: error
```

- Call `make` from CI only if the project's Makefile itself runs regexped
  through Docker. Otherwise write the steps out as above.
- No `check` step is needed: `generate` and `compile` refuse the same errors.
- Use the newest major version of every action. The ones above may be out of
  date, so look up each action's latest release before writing the workflow.
- Prefer what the runner already has (`rustup`, Go, Node) to a third-party
  action.
- `cargo test` builds for the runner, not for WASM, so a test that calls a
  matcher fails to link (`undefined symbol`). Unit-test the rest of the code
  there, and test the matchers by running the merged `.wasm`.
- For JavaScript and TypeScript, leave out the target and merge steps and run
  `generate` and `compile` before the project's own build.
- macOS and Windows runners cannot run the image. Build the WASM in an
  `ubuntu-latest` job and pass it on as an artifact.

### Other CI

Where a job can run `docker run` with the checkout mounted, do the same. Where
it cannot (a job that itself runs in a container), copy the tools into the
project's build image:

```dockerfile
COPY --from=qrdl/regexped:latest \
     /usr/local/bin/regexped /usr/local/bin/wasm-merge /usr/local/bin/
```

Components need `/usr/local/bin/wasm-tools` and `/usr/local/bin/wac` as well;
`wasm-tools` needs glibc, so not an Alpine image.

## Streams

Use a stream when the input arrives in chunks or is too large to hold: add
`streaming: {max_input_buffer: 64KiB}` to the entry. ALL of that entry's
functions become streams; put a function that should take the whole input on an
entry of its own.

A stream has `push`, `step`, `finish` and `close`. Step until it asks for input,
push, and call `finish` at the end of the input:

```js
const stream = rx.error_lines();              // regexp '(?m)^[^\n]* ERROR [^\n]*'
try {
    let chunk = new Uint8Array(0);
    for (;;) {
        const step = stream.step();
        if (step.kind === rx.STEP_DONE) break;
        if (step.kind === rx.STEP_MATCH) { console.log(step.start, step.end); continue; }
        if (chunk.length === 0) chunk = await readChunk();   // your source; null at its end
        if (chunk === null) { stream.finish(); chunk = new Uint8Array(0); continue; }
        const taken = stream.push(chunk);     // may take only part of the chunk
        if (taken === rx.PUSH_COMPLETE) { stream.finish(); chunk = new Uint8Array(0); }
        else chunk = chunk.subarray(taken);
    }
} finally {
    stream.close();                           // mandatory
}
```

- `push` may take less than the chunk. Push the rest later; do not drop it.
- Positions count from the first byte pushed, and the stream does not keep the
  text. To print a match, keep the last `step.keep` bytes at each request for
  input, and put your own limit on them: hostile input can make it grow.
- `check` refuses a `find_func` regexp whose match can have any length, such as
  `[a-z]+` or the one above, until the entry sets `max_input_buffer:`. It is
  the longest match you accept: past it the stream ends with an error. Start
  with `64KiB`.
- Where matches are many, add `batch: true` to the entry and open the stream
  with a batch size, `error_lines(16)`: fewer calls into the module.

Read `streaming.md` before writing a stream, and start from the example in the
user's language.

## Components

Use the default, `wasm_format: module`, unless the program is itself a Component
Model component or the user asks for one. With `wasm_format: component`:

- Stubs exist for Rust and C, with the same functions as a module's. Other
  languages bind to the `.wit` file that `compile` writes.
- The commands are the same; `merge` composes with `wac`. A Rust program builds
  for `wasm32-wasip2` and needs the `wit-bindgen` crate.
- Every call copies its input into the component, which matters for large
  inputs. `component.md` shows how to avoid it.

Linking several regexped outputs into one program needs a different
`import_module:` (modules) or `wit_package:` (components) in each config. One
config with all the patterns is simpler.

## When something fails

| Symptom | Cause |
|---|---|
| `merge` refuses the module | it was compiled without `output:`. Add it and compile again |
| JavaScript `init` fails, asking for an imports argument | the config has `output:`. Remove it and compile again |
| An unresolved import when the program runs | the unmerged program was run. Run the file `output:` names |
| `match_func` finds nothing in a longer text | it matches the whole input. Use `find_func` |
| Wrong text cut out in JavaScript | byte offsets used on a string. Cut the bytes |
| Out of memory in Go, C or AssemblyScript with `max_memory:` set | iterators not closed, or the cap is too low |
| A name is refused | a reserved word, or a clash with a generated name. Rename it in the config |
| A pattern fits no engine | the message names the limit to raise. Simplify the regexp first |

## Documentation

Read the pages at
`https://raw.githubusercontent.com/qrdl/regexped/main/docs/<page>`. They can
describe a feature that is not released yet: if regexped refuses a documented
key as unknown, update it, and if that does not help, do without the key.

| Page | For |
|---|---|
| `cli.md` | every config key, command and limit |
| `rust-api.md`, `go-api.md`, `js-api.md`, `ts-api.md`, `c-api.md`, `as-api.md` | the generated functions |
| `sets.md`, `streaming.md`, `component.md`, `references.md` | that feature |
| `docker.md` | the image |
| `browser.md`, `node.md`, `workers.md`, `wasmtime.md`, `fastedge.md` | that environment |
| `prefer-hints.md` | tuning, with measurements |

Complete programs, each with its config and Makefile:
https://github.com/qrdl/regexped/tree/main/examples
