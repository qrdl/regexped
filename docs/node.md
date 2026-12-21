# Using Regexped in Node.js

Node.js supports WASM natively. The workflow is identical to the browser: compile a standalone WASM, generate a TypeScript (or JS) stub, load and use.

## Configuration

```yaml
# regexped.yaml
wasm_file:     "urls.wasm"
import_module: "urls"
stub_file:     "regexp.ts"    # .ts → TypeScript stub; use .js for plain JS

patterns:
  - regexp:           'https?://(?<host>[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})(?:/[^\s]*)?'
    groups_func:       "extract_domain"
```

No `output` field → standalone WASM, no merge step needed.

## Build

```bash
regexped compile --config=regexped.yaml   # → urls.wasm
regexped generate --config=regexped.yaml  # → regexp.ts
```

See [`examples/node/domain-extract/Makefile`](../examples/node/domain-extract/Makefile) for a complete Makefile (`examples/node/Makefile` itself just dispatches into each subdirectory's own Makefile).

## Usage

```ts
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { init, extract_domain, extract_domain_indices } from './regexp.ts';

const wasmPath = fileURLToPath(new URL('../urls.wasm', import.meta.url));
await init(readFileSync(wasmPath));

const text = readFileSync('/dev/stdin');
for (const match of extract_domain(text)) {
    const host = match[extract_domain_indices.host];
    if (host) console.log(text.subarray(host[0], host[1]).toString('utf8'));
}
```

Node `Buffer` is a subtype of `Uint8Array` — no re-encoding needed when reading files or request bodies.

Compile it with `tsc` and run the JavaScript it emits. Install TypeScript and
Node's type definitions globally:

```bash
npm install -g typescript @types/node
```

A `tsconfig.json` beside `main.ts`, with `{ "type": "module" }` in `package.json`:

```json
{
  "compilerOptions": {
    "target": "es2022",
    "module": "nodenext",
    "moduleResolution": "nodenext",
    "strict": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "rewriteRelativeImportExtensions": true,
    "outDir": "dist"
  },
  "files": ["main.ts"]
}
```

`tsc` does not look in the global `node_modules` for type definitions, so point it
there:

```bash
tsc -p . --typeRoots "$(npm root -g)/@types" --types node && node dist/main.js
```

`rewriteRelativeImportExtensions` turns `./regexp.ts` into `./regexp.js` in the
output. The compiled `main.js` runs from `dist/`, so a URL built from
`import.meta.url` is relative to `dist/` — which is why the example above loads
`../urls.wasm`. The generated stub compiles cleanly under these strict flags.

See [`examples/node/domain-extract/`](../examples/node/domain-extract/) for the complete example above (a single pattern with `groups_func` and a named group).

## Set composition example

[`examples/node/sql-validator/`](../examples/node/sql-validator/) demonstrates the `sets:` composition feature instead — classifying SQL statements by which of four patterns matches, via an anchored `match` set with `emit_name_map: true`:

```yaml
patterns:
  - name: "select"
    regexp: 'SELECT\s+.+\s+FROM\s+\w[\w.]*(\s+.*)?'
  # ... insert, update, delete

sets:
  - name: "sql"
    match_any: "validate_sql"
    emit_name_map: true
    patterns: ["select", "insert", "update", "delete"]
```

```ts
import { init, validate_sql, sqlPatternName } from './stubs.ts';

// match_any returns a pattern id or null — NOT a boolean: id 0 is a match.
const id = validate_sql(sql);
if (id !== null) {
    console.log(`${sqlPatternName(id)}: ${sql}`);
}
```

See [sets.md](sets.md) for the full `sets:` schema and output format.

## Streaming examples

Two examples read their input as a **stream**, in chunks, each match reported
as soon as it is decided ([streaming.md](streaming.md)):

- [`examples/node/log-accounts/`](../examples/node/log-accounts/): a streaming
  `find_func` through the JS stub. `createReadStream` delivers a log in 4 KiB
  chunks, an async generator pushes them, and a whole-input groups search
  parses each line found.
- [`examples/node/secrets-stream/`](../examples/node/secrets-stream/): a set's
  `find` as a stream, from async Rust built for `wasm32-wasip2`. The regexp
  side is a component composed with `wac`, and jco runs the result on Node.js.
