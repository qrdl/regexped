# Regexped CLI Reference

## Configuration File

Regexped is driven by a YAML config file (default: `regexped.yaml` in the current directory).
The file is UTF-8 text: a byte that is not valid UTF-8 is a load error naming its line and
column — the decoder used to turn it into U+FFFD silently, a different regexp in another mode.
Write a byte in a regexp as `\xff` (with `byte_mode: true` for `\x80`-`\xff` to mean bytes).

```yaml
wasm_format: "module"      # optional; "module" (default) or "component" — see "Output kinds" below
wasm_merge_path: "tools"   # optional; where wasm-merge is (merge, wasm_format: module). A FILE is the
                           #   tool itself, so it may be named anything; a DIRECTORY gets `wasm-merge`
                           #   appended. Relative to this config file; `~` and `~/dir` expand to $HOME.
                           #   Omitted → `wasm-merge` in $PATH. No environment variable is read.
wasm_tools_path: "tools"   # optional; the same rule for wasm-tools (wasm_format: component — compile,
                           #   and merge, which reads each plug's exports with it)
wac_path: "tools"          # optional; the same rule for wac (merge, wasm_format: component)
output:   "merged.wasm"    # output path for the merge command; overridable with --output. The merge
                           #   target in both formats; under wasm_format: component it does not select
                           #   the memory mode (a component owns its own memory)
wasm_file: "regexps.wasm"  # output path for the compile command; overridable with --output
import_module: "mymod"     # the WASM import-module name — a WIRE string, and the default for the
                           #   three source-identifier keys below
rust_module: "mymod"       # optional; the Rust `pub mod` name.   Defaults to import_module
go_package:  "mymod"       # optional; the Go `package` name, used as written. Unset: import_module
                           #   when the stub sits in a directory of that name, else main
wit_package: "my-mod"      # optional; the WIT package name.      Defaults to kebab(import_module)
wit_world:   "my-mod"      # optional; the WIT world name.        Defaults to wit_package
wit_version: "1.2.0"       # optional; component only. UNSET MEANS NO VERSION — see "Versioning" below
wasi: 0.2                  # optional; component only: the WASI version of its interface — 0.2 (the
                           #   default, also p2) or 0.3.0 (also p3: streaming exports take their input
                           #   through a stream<u8>, one copy; see component.md "wasi: 0.3.0")
stub_file: "src/stubs.rs"  # stub output file; extension determines type: .rs, .js, .ts, .go, .h, .wit
stub_type: "rust"          # optional; overrides extension-based type inference: rust, js, ts, go, c, as, wit
namespace:      "acme"     # optional; prefixes the fixed symbols a stub declares — Span, SetMatch,
                           #   the error type, C's rx_match_t, rx_group_t and rx_set_match_t, and in
                           #   Go, C and AssemblyScript a stream's step, push and error names and its
                           #   group type and unset sentinel — so
                           #   two stubs can share one package. It does NOT prefix names you choose:
                           #   func and capability names, or what a set's NAME derives
                           #   (<SET>_PATTERN_COUNT, <SET>_ID_SPACE, rx_<set>_scanner_t,
                           #   <Set>PatternCount, <set>_pattern_name). Two stubs in one package or C translation unit need
                           #   distinct set names, and choosing them is yours. No-op for Rust, whose
                           #   `pub mod <rust_module>` already isolates each stub.
max_dfa_states: 1024       # optional; max states of ANY DFA/TDFA — a single pattern's, a set member's,
                           #   a set bucket's — before falling back to Backtracking (default 1024;
                           #   16384 in Unicode mode, see `unicode:`). 0 = always Backtracking.
                           #   See "Limits" below
max_tdfa_regs:  32         # optional; max TDFA registers before falling back to Backtracking (default 32)
                           #   `compile --verbose=full` prints, per pattern, the engine chosen, why,
                           #   and the DFA/TDFA state and TDFA register counts against these limits
max_bt_instructions: 20000 # optional; max Backtracking program size, in instructions (default 20000).
                           #   0 = never Backtracking: a pattern or set member that needs it fails
max_set_bucket_size: 2MB   # optional; max table of one SET bucket (default 128 bytes per max_dfa_states
                           #   state: 128 KB; 2 MB in Unicode mode). A size, spelled like max_memory
max_split_table_size: 64MB # optional; max TOTAL tables of one SET's split members (default 4 MB;
                           #   64 MB for a Unicode-mode set). A size, spelled like max_memory
max_union_states: 4096     # optional; max states while building a SET's union automata (default 4096; 16384 for a Unicode-mode set)
                           #   — see "max_union_states:" below
max_memory: 100MB          # optional; the most memory the module may ever use (default: no cap).
                           #   KB/MB/GB = powers of 1,000, KiB/MiB/GiB = powers of 1,024, any case,
                           #   fractions allowed; a bare number is bytes. See "max_memory:" below
max_regexp_size: 4MiB      # optional; the most bytes any regexp may take once its pattern
                           #   references expand (default 1 MiB). A size, spelled like max_memory

# A REGEXP is a bare expression; a PATTERN is a regexp plus optional metadata.
patterns:                  # optional when every regexp lives inside sets (their regexps: key)
  - regexp: '(https?)://([a-z.]+)/api/v1/(\w+)' # required: the RE2 regexp itself
    name: "my_pattern"      # optional; required to select it by name from a set's patterns: list,
                            #   and to use it in another regexp as (?&my_pattern) — see references.md

    # One or more func fields — only those set are compiled and stubbed.
    # The func name becomes both the WASM export name and the generated function name.
    # An entry with only 'regexp' is valid; no code is generated for it.
    match_func:        "url_match"         # anchored match
    find_func:         "url_find"          # non-anchored find
    groups_func:       "url_groups"        # match iterator; each item is that match's capture groups
    match_prefix: true         # optional; match_func answers the match from the first byte, which may
                               #   end before the input's end — see "match_prefix:" below

    hints: [prefer-match, batch-find]   # optional; see "hints:" below
    anchor_literal: '/api/v1/' # optional; the literal the find scans for — see "anchor_literal:" below
    byte_mode: false           # optional; see "byte_mode:" below
    # unicode: true            # optional (one or the other of these two); see "unicode:" below
    streaming: true            # optional; match_func / find_func become STREAMS — see "streaming:" below

sets:
  - name: "my_set"             # unique set name
    # Five capabilities; declare the ones you need (at least one).
    match_any:  "which"        # anchored (whole input): one pattern id, or -1
    match_all:  "which_all"    # anchored: every matching pattern id
    scan_any:   "first_hit"    # non-anchored: one pattern id, or -1
    scan_all:   "all_kinds"    # non-anchored: every pattern matching somewhere
    find:       "locate"       # non-anchored: positions and extents
    overlapping: false         # optional; default false = per-pattern non-overlapping
    emit_name_map: true        # emit this set's own name lookup, <set>_pattern_name(id), in stubs
    patterns: all              # "all" (every top-level pattern) or a list of their name: values
    regexps: ['xox[bp]-\d+']   # optional; bare regexps private to this set (needs this or patterns:)
    hints: [batch-find]        # optional; see "hints:" below
    unicode: false             # optional; the set's mode — see "unicode:" below
    # streaming: {max_input_buffer: 64KiB}   # optional; every capability becomes a STREAM
```

> **Three set keys were retired and are now load errors.**
>
> - **`match:` and `scan:`** — `match_any(...) >= 0` is exactly what `match`
>   returned and `scan_any(...) >= 0` what `scan` returned, and the redundancy
>   measured at 1-3% of module size. They were DROPPED rather than repurposed:
>   a surviving `match:` with `match_any` semantics would leave every existing
>   config compiling while its callers silently switched from reading 0/1 to
>   reading an id — and id 0 would read as "no match".
> - **`find_batch:`** — batching is no longer a second capability but a
>   property of `find`, requested with `hints: [batch-find]` on the set. At the
>   API level the two were never distinguishable: both iterate the same matches
>   in the same order, and the cursor and gate array are stub-owned and
>   invisible. The only caller-visible difference is how much work one host
>   crossing does, which is a parameter, not a name.

> **Config parsing is strict.** Any unknown key anywhere in the file is a
> line-numbered load error. That catches typos (`mach_func:`) and the retired
> set keys `match`, `scan`, `find_batch`, `find_any`, `find_all` and
> `batch_size` — see [sets.md](sets.md#the-five-capabilities).

> **`max_fallback_states:` was retired and is a load error.** A set member's
> state limit is `max_dfa_states`, the one key for every automaton; give it
> there.

> **Three tool keys were retired and are now load errors:** `wasm_merge:`,
> `wasm_tools:` and `wac:`. Use `wasm_merge_path:`, `wasm_tools_path:` and
> `wac_path:`. The `$WASM_MERGE`, `$WASM_TOOLS` and `$WAC` environment variables
> are no longer read either: a tool is found through its key or in `$PATH`, and
> nothing else.

All paths in the config file are resolved relative to the config file's directory.
A leading `~/` in `output`, `wasm_file` or `stub_file` is expanded to the user's
home directory (a bare `~` and the `~user` form are not expanded — only a shell
can resolve another user's home).

The three tool keys follow one rule of their own. Omitted, the tool is looked up
by its fixed name in `$PATH`. Given, the value is a path: relative to the config
file's directory, with `~` alone and `~/dir` expanded to the home directory
(`~user` is taken literally, as a relative path, which is what Bash does for an
unknown user). What it points at decides how it is used: a file, or a symlink to
one, IS the tool, so a tool installed under another name (`wasm-merge-118`)
works; a directory, or a symlink to one, gets the tool name appended. A tool that
cannot be found is reported with the key, the value as written, and the exact
path tried.

### Export-name rules

Every `match_func`, `find_func` and `groups_func` value, and every
set capability value (`match_any`, `match_all`, `scan_any`, `scan_all`,
`find`), becomes both a WASM export name and a
function name in the generated stub. Because they are written verbatim into generated
source, they are validated when the config is loaded, before any compile or generate work
runs. A violation is a hard error: nothing is written and the exit status is non-zero.

- **Shape** — must match `^[A-Za-z_][A-Za-z0-9_]*$`. ASCII only, no leading digit. This is
  stricter than Rust, Go, JS and TS individually allow (all four accept some non-ASCII
  identifiers), so that one config is portable across every `stub_type`.
- **Reserved words** — the name must not be a reserved word in the language `stub_type`
  generates: Rust, Go, C, JavaScript, TypeScript or AssemblyScript. A `wasm_format:
  component` config, or `stub_type: wit`, is also checked against WIT's keywords, and for
  a Rust component stub the snake_case name wit-bindgen binds must not be a Rust keyword
  either. A compile-only config — no `stub_type` and no `stub_file` — generates no source,
  so only the shape rule applies to it. Notably `match` is refused for a Rust stub; `find`
  and `groups` are fine everywhere.
- Contextual keywords that are legal identifiers in their own language — TypeScript's
  `type`, `from`, `of`, `get`, `set`, `string`, `number`, or Go's predeclared `len`/`cap` —
  are **not** rejected.
- **Not** covered: `patterns[].name` and `sets[].name`. Those are selection keys only, and
  reach generated code as quoted string literals rather than identifiers, so reserved
  words and punctuation are fine there.

All offending names are reported in a single pass rather than one per run.

Suffix `_batch` is separately reserved for the compiler-synthesized batch export (see
`hints: [batch-find]` below), and export names must be unique across all `patterns:` and
`sets:` entries.

#### Rules that depend on `stub_type`

The rules above are deliberately language-agnostic, so that changing `stub_type` never
breaks a working config. A second, narrower set of checks is the opposite: they apply
only to the generator the config actually targets, because enforcing them everywhere
would reject configs that are perfectly valid. They are skipped entirely for a
compile-only config (no `stub_type` and no `stub_file`), which generates no source.

| Check | Applies to | Rationale |
|---|---|---|
| The **effective Rust module name** must be a valid identifier and not a Rust keyword | `rust` | Emitted as `pub mod <name>`. The name is `rust_module`, falling back to `import_module` — so a config setting neither gets exactly the check it always got, and setting `rust_module` is the escape hatch for a wire name like `match` that is a keyword, or `url_ipv6` that you would rather not see as a module name. |
| The **effective Go package name** must be a valid identifier and not a Go keyword | `go` | Emitted as `package <name>`. The name is `go_package`, falling back to `import_module`, with the same escape hatch. |
| `import_module` must not contain `"`, `\`, or control characters | `c`, `as` | Emitted only inside a quoted import attribute; a `"` closes the string early. This is the ONLY rule that applies to `import_module` itself: it is a wire string, so a keyword or a hyphen in it is fine. |
| `wit_package` / `wit_world` must be WIT identifiers — `[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*` | every `wasm_format: component` config, and `stub_type: wit` | Emitted as the WIT package and world. Unset, they derive from `import_module` by kebab-casing; a name that cannot be represented (`_x`, `x__y`, `9x`, `my.mod`) is an error telling you to set `wit_package`, never a silent rename. |
| Export names must not collide with a generator helper (`init`, `_exp`, `_mem`, `_staticTop`, `_bump`, `_regs`, `_enc`, `_align`, `_grow`, `_write`, `_stage`, `_open`, `_close`, `_att`, `_notes`, `_btmemo`, `_lazy`, `_offset`, `_u32`, plus `SetMatch` and `SetAnchor` for TS) | `js`, `ts` | These are declared by the generated module itself; a collision is a duplicate declaration. |
| Export names must not collide with a generator helper (`Span`, `ErrOutOfMemory`, `ErrMalformedCache`, `ErrOutOfOrder`, `SetMatch`, `init`) | `go` | Same reason. `init` is reserved by the LANGUAGE: `func init` takes no arguments and returns nothing, so a stub function named `init` does not compile. |
| Export names must not collide with a generator helper (`rx_match_t`, `rx_group_t`, `rx_set_match_t`, `RX_ERR_OUT_OF_MEMORY`, `RX_ERR_MALFORMED_CACHE`, `RX_ERR_OUT_OF_ORDER`, `RX_ERR_NULL_ARG`, `RX_ERR_RANGE`, `REGEXPED_TYPES_DEFINED`, and the component stub's `cabi_realloc`, `regexped_cabi_mark`, `regexped_cabi_release`, `regexped_cabi_foreign_allocator`, `rx_cabi_heap`, `rx_cabi_used`, `rx_cabi_copy`, `rx_cabi_u32`, `RX_CABI_EXPECT_OURS`, and the header's `rx_sqrt_` macro) | `c` | Same reason. The component stub's allocator helpers are deliberately NOT namespaced: every regexped stub in one guest shares them by name. |
| Export names must not collide with a generator helper (`SetMatch`, `RX_ERR_OUT_OF_MEMORY`, `RX_ERR_MALFORMED_CACHE`, `RX_ERR_OUT_OF_ORDER`, `RX_ITER_ERROR`, `Span`) | `as` | Same reason. |
| Export names must not collide with a package the stub imports (`errors`, `iter`, `unsafe`) | `go` | `func errors` beside `import "errors"` is a redeclaration, so the file does not build. |
| Export names must not collide with a name from `<stddef.h>` (`size_t`, `ptrdiff_t`, `wchar_t`, `max_align_t`, `NULL`, `offsetof`) or `<stdlib.h>` (`malloc`, `calloc`, `realloc`, `free`, `exit`, `abort`, `qsort`, … every function, type and macro it declares) | `c` | The header includes `<stddef.h>` always and `<stdlib.h>` when the answer cache is enabled; refused either way, so adding an overlapping set later does not break a config that builds today. |
| Export names must not collide with a symbol DERIVED from a set's name: its pattern-count, id-space and batch-size constants and its name lookup — for a set `scanner`, `SCANNER_PATTERN_COUNT` / `scanner_pattern_name` in Rust, `SCANNER_PATTERN_COUNT` / `rx_scanner_pattern_name` / `rx_scanner_scanner_t` in C, `ScannerPatternCount` / `ScannerPatternName` in Go, `scannerPatternCount` / `scannerPatternName` in JS and TS, `SCANNER_PATTERN_COUNT` / `scannerPatternName` in AssemblyScript | all | The generator declares them beside the set's exports. All are reserved whether or not the set asks for batching or `emit_name_map`, or (C's scanner type) declares `find`, so turning any of them on never breaks a working config. |
| Export names must not start with `ffi_` | `rust`, `go`, `c` | `ffi_<export>` is the generated private FFI binding, so `ffi_x` collides with the shim for an export named `x`. |
| Export names must not collide after the snake_case → PascalCase transform | `rust` | `url_match` and `urlMatch` are distinct WASM exports but generate the same Rust iterator TYPE. Go dropped out of this rule: its names are now emitted verbatim, so nothing there transforms. |
| An export must not be named `<X>Iter` for another find/groups export `X` | `go`, `as` | Every find or groups export declares an iterator type of that name. This is Go's real collision surface, where the PascalCase rule above is not. |
| An export must not collide with a symbol DERIVED from another export (`<func>_index`, `<func>_names`, `<func>_count`, `<func>_indices`, `<func>_iter`, in the base name's own casing style) | all | `groups_func: parse` emits `parse_index` and friends; a second export literally named `parse_index` duplicates the symbol. |
| An export must not collide with a group-index constant: `<groups_func>_<group>` for each named capture group, in the `groups_func` name's casing style (`kv` + `k` → `kv_k`, `kvParse` + `k` → `kvParseK`) | `c`, `rust`, `go`, `as` | Each named group gets an index constant beside the exports. JS and TS key the groups' names in one object instead, so they declare none. |
| An export must not collide with a helper named after another export: `_ffi_<func>` for every `match_func`, `find_func` and `groups_func`; `<func>_init`, `_next`, `_free`, `_notes_bytes`, `_set_notes` and `rx_<func>_iter_t` for every `find_func` and `groups_func`; `<FUNC>_GROUPS` for every `groups_func`; `<find>_init`, `_free`, `_notes_bytes`, `_set_notes`, `_cache_bytes`, `_set_cache`, `rx_<find>_cache_plan_`, `rx_<find>_cache_head_`, `rx_<find>_given_at_` for a set's `find` | `c` | The C stub declares them beside the exports, with these affixes whatever the name's casing. |
| An export must not be named `rx_<find>_cache_plan_` for a set's `find` | `rust` | The Rust stub's answer-cache sizing function. |
| An export must not collide with an import: `_ffi_<func>` for every `match_func`, `find_func` and `groups_func`, `ffi_<cap>` for every set capability; nor with `<FUNC>_GROUPS` and `<func>_capture` for a `groups_func` | `as` | The AssemblyScript stub declares each import under that name beside the export, and a `groups_func`'s group count and capture accessor. |
| Export names must not collide with a name a STREAMING stub declares for itself: the step and push names (`Step`, `Pushed` in Rust; `Step`, `StepKind`, `StepMatch`, `StepNeedInput`, `StepDone`, `StreamSpan` in Go; `STEP_MATCH`, `STEP_NEED_INPUT`, `STEP_DONE`, `PUSH_COMPLETE` in JS, TS and AssemblyScript, plus AssemblyScript's `GROUP_UNSET`; `RX_STEP_MATCH`, `RX_STEP_NEED_INPUT`, `RX_STEP_DONE`, `RX_PUSH_COMPLETE`, `rx_stream_group_t`, `RX_GROUP_UNSET` in C), the stream errors (Go's `ErrStreamFinished`, `ErrBelowFloor`, `ErrPositionOverflow`, `ErrInputBufferCap`, `ErrRebaseNotNow`, `ErrAttemptTooOld`, `ErrPendingStartsCap`, `ErrBadBatchSize`, `ErrStreamStatus`; `RX_ERR_STREAM_FINISHED`, `RX_ERR_BELOW_FLOOR`, `RX_ERR_POSITION_OVERFLOW`, `RX_ERR_INPUT_BUFFER_CAP`, `RX_ERR_REBASE_NOT_NOW`, `RX_ERR_ATTEMPT_TOO_OLD`, `RX_ERR_PENDING_STARTS_CAP`, `RX_ERR_BAD_BATCH_SIZE` in C and AssemblyScript, plus C's `RX_ERR_BLOCK_TOO_SMALL`), and the stub's private helpers (JS and TS: `_ex`, `_streamError`, `_streamErrors`, `_region`, `_resize`, `_drop`, `_units`, `_RxFindStream`, `_RxOneShotStream`, `_RxMatchStream`; C: `RX_STREAM_DEFINED`, `RX_STREAM_ALLOC`, `rx_stream_copy_`, `RX_STREAM_COPY_`, `RX_STREAM_MOVE_`; Rust: `rx_stream_error`; Go: `rxStreamError`) | all | Declared by a stub with a `streaming:` entry. Refused whether or not the config streams today, so turning streaming on never breaks a working config. |
| Export names must not collide with a name the `max_memory` count declares: `rx_take`, `rx_give`, `RX_HELD`, `RX_MAX_MEMORY`, `RX_MODULE_MEMORY` (Rust); `rxMemHeld`, `rxMemTake`, `rxMemGive`, `rxMaxMemory`, `rxModuleMemory` (Go); `rx_mem_held_`, `rx_mem_take_`, `rx_mem_give_`, `rx_max_memory_`, `rx_module_memory_` (C); `_rxMemHeld`, `_rxMemTake`, `_rxMemGive`, `_RX_MAX_MEMORY`, `_RX_MODULE_MEMORY`, `_rxZeroed`, `_RX_REFUSED` (AssemblyScript) | `rust`, `go`, `c`, `as` | A merged build with `max_memory:` counts what its iterators and streams hold under these names. Refused whether or not `max_memory` is set. |
| An export must not collide with a name a stream derives from another export that can stream (`match_func`, `find_func`, `groups_func`, every set capability): the module exports `<f>_open`, `_push`, `_finish`, `_rebase`, `_discardable`, `_next`; the stream type `<f>Stream` (Go, TS; PascalCase in AssemblyScript) or `rx_<f>_stream_t` (C); C's `<f>_step`, `<f>_close`, `<f>_set_input`, `<f>_set_notes`, `<f>_input_min`, `<f>_notes_max`, `<f>_batch_open`, the `.c` file's statics `<f>_take_`, `<f>_give_`, `<f>_answers_`, `<f>_grow_`, `<f>_one_`, and its imports `_ffi_<f>_open` …; AssemblyScript's imports `ffi_<f>_open` …; Rust's `<f>_INPUT_LIMIT` and `<f>_NOTES_MAX` for a find stream | all | Reserved for every export that CAN stream, for the same reason. |
| `namespace:` must be a valid identifier and not a reserved word | all | It is interpolated verbatim into generated identifiers in Go/JS/TS/AS/C. |
| An export must not be the blank identifier `_` | all | Shape-legal, but `pub fn _` is invalid Rust and `func _()` is invalid Go. |
| Capture group names must be usable as identifiers, unique, and not collide after sanitising | all, when `groups_func` is set | Group names become generated constants and a name→index lookup. `regexp/syntax` accepts `(?<a>x)(?<a>y)` and `(?<host>x)(?<Host>y)`; both would collapse to one generated symbol, so this check is ours. |
| Capture group names must not be `index`, `names`, `count`, `indices`, `iter`, `init`, `next`, `free`, `notes_bytes` or `set_notes` | all, when `groups_func` is set | Those are the suffixes the generators derive from the `groups_func` name (the last five the C stub's), so a group of that name produces the same symbol twice in one file. Refused in every language, so changing `stub_type` never changes which group names are valid. |
| A capture group's index constant (`<groups_func>_<group>`, or `<groupsFunc><Group>` for a camelCase func) must not be a name a generator declares for the same `groups_func`: its stream type (`<func>Stream`, `<Func>Stream`), its stream functions and the C `.c` file's statics (`<func>_open`, `_push`, `_step`, `_finish`, `_close`, `_rebase`, `_set_input`, `_input_min`, `_notes_max`, `_take_`, `_give_`, `_answers_`, `_grow_`, `_one_`), Rust's `<func>_INPUT_LIMIT` / `_NOTES_MAX`, AssemblyScript's `<func>_capture` | all, when `groups_func` is set | `groups_func: parse` over `(?<step>…)` gave C's `#define parse_step 1` beside `int parse_step(…)`. Compared against every language's names and whether or not the entry streams, so neither `stub_type` nor `streaming:` changes which group names are valid. |
| A `groups_func` pattern must have a capture group that can take part in a match | all | `a*`, or `(?:(a){0})b`, whose only group simplification removes, has no groups to report: it would compile to no groups export while every stub calls one. `compile` and `generate` refuse it too. Use `find_func` for the match's span. |

### Engine selection

Setting `groups_func` triggers capture-tracking compilation:
- **No capture pass** — a pattern whose one capture group is the whole match, or the match less a literal prefix and suffix, reads the group off the match the find reports: `(a+)$`, `<([^>]+)>`, `\b(\w+)\b`, `(a+?)b`. `--verbose` says "one capture … (no capture pass)"
- **One read** — most other patterns: the automaton a stream's `groups_func` runs reads the text once and fills the groups as it goes, with no find before it: `(\d+)-(\d+)`, `"([^"]*)": "([^"]*)"`, `(?m)^(\S+) (ERROR|WARN) (.*)`
- **The find, then one pass over the match** — where the find goes straight to a literal inside the match, or starts from the end of the text: `(\w+)=(\w+)`, `(\d{2}):(\d{2})`, `(\w+)\.(\w+)$`
- The two engines below, where that automaton is over 4,096 states (16,384 in Unicode mode; a written `max_dfa_states` replaces both), and Backtracking alone under `max_dfa_states: 0`:
  - **TDFA engine** — used when the pattern has no non-greedy quantifiers, no `(?m)` line anchors or end-of-text `$`/`\z`, no word boundaries, and no ambiguous alternations (Laurikari's tagged DFA, O(n))
  - **Backtracking engine** — used for patterns that are not TDFA-eligible; see [engines.md](engines.md#engine-selection)

Setting only `match_func` and/or `find_func` uses the **DFA engine**. Capture groups are stripped from the pattern before compilation.

See [engines.md](engines.md) for full details on engine selection and capabilities.

### Limits — what each key bounds, and what happens past it

Every limit says the same thing at its edge: a pattern or set member over a
DFA limit moves to Backtracking; one that no engine takes **does not compile**,
and the error names the pattern and the key that would let it compile. Nothing
is ever left out of `find` or the scan pair to make a build succeed.

| Key | Default | Bounds | Past it |
|---|---|---|---|
| `max_dfa_states` | 1,024 (16,384 in Unicode mode) | every DFA/TDFA: a single pattern's, a set member's, a set bucket's. Written, it also replaces the 4,096 (16,384) states of a `groups_func`'s automaton | Backtracking; a `groups_func`: the TDFA, else Backtracking |
| `max_bt_instructions` | 20,000 | a Backtracking program | compile error naming `max_bt_instructions` (and `max_dfa_states`, when raising it would keep the pattern on a DFA) |
| `max_tdfa_regs` | 32 | a TDFA's capture registers | Backtracking |
| `max_set_bucket_size` | 128 bytes per `max_dfa_states` state | one set bucket's table | the member goes to another bucket (more buckets, a dearer walk) |
| `max_split_table_size` | 4 MB (64 MB in Unicode mode) | the tables of one set's split members, in total | the rest of them take the Backtracking search |
| `max_union_states` | 4,096 (16,384 in Unicode mode) | a set's union automata, while being built | a slower scan / probe route |
| `max_memory` | none | the module's whole memory, plus what a merged build's stubs hold for searches | a search answers out of memory (`-2`); tables over it, or no page left for the Backtracking stack, is a compile error |
| `max_regexp_size` | 1 MiB | every regexp, once its [references](references.md) expand | a load error naming the regexp, its size and the size to raise the key to |

**`0` means off** for `max_dfa_states` and `max_bt_instructions`:
`max_dfa_states: 0` puts every pattern and set member on Backtracking, and
`max_bt_instructions: 0` forbids Backtracking, so a pattern or member that
needs it fails the compile. `max_tdfa_regs` and `max_union_states` have no
off: they take a whole number of 1 or more, and `0` is a load error. Leaving a
key out means its default; a negative value, a fraction or a quoted number is
a line-numbered load error for every count key. For the two sizes, `0` is a
real 0: no two members share a bucket, or no split member gets the
table-driven search.

**How far an automaton is built.** A DFA is built up to the larger of
`max_dfa_states` and a construction cap — 2,048 states in byte mode, 16,384 in
Unicode mode — so a configured limit above the cap always takes effect, and a
set member is built as far as the same pattern alone. A set member used to stop
at a fixed 2,048: `.{0,870}` in Unicode mode needs 6,961 states and 21,752
Backtracking instructions, and the set compiled without it.

**`max_bt_instructions` and WebAssembly's function size.** A Backtracking body
grows with its program — about 86 bytes per instruction in byte mode and 120
in Unicode mode — and WebAssembly loads no function over 7,654,321 bytes. Raised
far enough (past roughly 89,000 instructions in byte mode, 60,000 in Unicode
mode), the key lets a pattern through whose module no runtime would load; that
is a compile error saying one generated function is over WebAssembly's cap,
naming the pattern and the size. Of 894 real patterns measured (WAF rules, the
examples), none needs more than 20,000 instructions in its own mode.

### `max_memory:` — a cap on the module's memory

Every pattern and set in a config compiles into ONE module with one memory,
and WebAssembly memory never shrinks. `max_memory` caps it: the value is
declared as the memory's **maximum**, so the WebAssembly engine refuses every
grow past it, whoever asks. Unset — the default — there is no cap.

**When to set it.** The Backtracking engine's frame stacks and fallback memo
grow with the input when a search backtracks hard, so a module that carries
Backtracking code — a pattern on that engine, a `find` whose switch hands over
to it, or a set member on it — can be made to grow its memory by an
adversarial input until the host runs out. `regexped compile` therefore warns
when such a module has no cap:

```
WARN Backtracking engine selected and max_memory is not set: memory is not limited, possible out-of-memory on adversarial input
```

`compile --verbose` names the patterns on Backtracking, and `--verbose=full`
gives each one's memory ceilings and the longest input that fits under the cap
(see [The report](#the-report---verbose-and---verbose-format)). With a cap, a search
that would need more answers "unknown" (`-2`) instead, and every other search
is unaffected; `examples/wasmtime/go/sql-injection` sets one. See
[complexity.md](complexity.md) for every per-input-byte memory cost.

It warns too, once per entry, for a [streaming](streaming.md) find with
`max_input_buffer` when no cap is set: each stream keeps a bounded number of
bytes plus their notes, but nothing limits all the open streams together.

```yaml
max_memory: 100MB    # 100,000,000 bytes → 1,525 pages of 64 KiB
```

**Spelling.** A number, fractions allowed, optionally followed by a unit, with
or without a space: `100MB`, `100 MB`, `1.5GB`, `64KiB`, `100mib`. `KB`, `MB`
and `GB` are powers of 1,000; `KiB`, `MiB` and `GiB` powers of 1,024; letter
case does not matter. A bare number is bytes. The value is rounded **down** to
whole 64 KiB pages, the unit a memory is declared in. Anything else — a sign,
an exponent, another unit — is a line-numbered load error.

**What it counts:** ONE limit for everything the config defines. In a
standalone module (JS/TS) and in a component that is all of the module's own
memory — its tables, the buffers a stub copies each input into and reads
answers from, and a search's working memory (the Backtracking engine's frame
stacks and memo, notes, an overlapping set's answer cache, and the default
search state a standalone module keeps for a raw caller) — and the engine
enforces it.

In a MERGED build (Rust, Go, C, AssemblyScript) the stubs keep a search's
buffers in the program's own memory: the search block, a set's gate array and
tuple buffer, the slots of a groups call, a wide `_all` bitmap, notes, a
Backtracking memo, the answer cache. The module's maximum does not cover that
memory, so the generated stub COUNTS it: one number per stub, added to when an
iterator takes a buffer and given back when the iterator ends, and checked
before every take against

    the module's own memory at load (its tables) + what the stub holds + the new bytes ≤ max_memory

A take that does not fit is the stub's out-of-memory error (an answer cache,
which is optional, is refused instead, and the drive walks — the same answers,
slower). The input is the caller's memory and is not counted, nor is a buffer
the caller hands over itself (C's `<func>_set_notes`). Two consequences:

- **Every iterator must be ended**, or its bytes stay counted and later
  searches answer out of memory although the memory is free: Rust's `Drop`
  does it; Go needs `Close()`, C `<func>_free`, AssemblyScript `free()` — all
  three MANDATORY. See [go-api.md](go-api.md), [c-api.md](c-api.md),
  [as-api.md](as-api.md).
- **Not exact with Backtracking code.** A Backtracking search grows the
  module's own memory at run time (frame stack, fallback memo), outside the
  stub's count; the engine still limits the module's own memory to
  `max_memory`, so with Backtracking code the total can reach up to twice
  `max_memory`. With no Backtracking code the count is exact.

With `max_memory` unset there is nothing to count, and the stubs carry no
count.

**What happens at the cap:**

- A search that needs more memory than the cap leaves answers out of memory
  (`-2`), which every stub reports as an error rather than as "no match" —
  never a wrong answer.
- In JS/TS, an input that does not fit under the cap by itself makes the call
  **throw** a `RangeError` ("Maximum memory size exceeded") before any search
  runs — for every pattern, whatever its engine. `init()` grows memory by two
  pages, so a cap only just above the tables compiles but makes `init()` throw.
- In a component, the allocator traps when an input does not fit. The
  optional working memory — a set's overlapping answer cache, a search's
  notes and its kept Backtracking memo — is never a trap: when it does not
  fit under the cap the component goes without it, as a module's stubs do,
  and answers the same. So does the default state a standalone module keeps
  for a caller that hands it none (see [wasm.md](wasm.md), "Handing the block
  over").
- A module whose tables are already over the cap is a **compile error** naming
  the cap and the size. Backtracking reserves nothing there: its frame stacks
  are claimed when a search runs. A value below 64 KiB rounds
  down to 0 pages and always gets it.
- A module that carries Backtracking code needs one page more than its tables
  for the frame stack's first allocation, and a standalone module one more for
  the default search state. A cap below that is a **compile error** naming the
  size to raise it to: there, every Backtracking call that pushed a frame
  would answer `-2`, even on a 2-byte input. (Until 2026-11-13 it compiled.)
- A 32-bit WebAssembly memory holds at most 4 GiB. A larger value is treated as
  4 GiB, with a compile warning saying so.

### `max_union_states:` — the budget of a set's union automata

A set whose members have no literal to search for is scanned by ONE automaton
built over all of them: `scan_any` and `scan_all` read the input once, whatever
the member count. `match_any` and `match_all` use an anchored automaton of the
same kind. `max_union_states` caps their construction: by default 4,096 states
in byte mode and **16,384 for a set in Unicode mode**. A set past the cap still
answers correctly, by a slower route: members that are not provably linear are
split out to searches of their own, and the rest are walked position by
position (`match_any` / `match_all`: probed bucket by bucket).
The full report (`--verbose=full`, and in its JSON `union_scan.used` and
`anchored_union.used`, with `refused: "construction"` when the cap was the
reason) shows which route a set took.

The cap counts states WHILE the automaton is being built, before duplicate
states are merged, so a set can need far more than it finally keeps: the set
{`\pL{4}\pN`, `\pN{3}\pL{3}`, `\pL{5}x`} passes 8,192 while building and
keeps 2,740.

The default is larger in Unicode mode because a letter class such as `\pL`
costs hundreds of states, so a few literal-less members pass 4,096. Measured
on 4 KB inputs (fuel per byte), 4,096 against 16,384:

| Set | Capability, input | Fuel per byte | Compile time | Compiler memory | Module |
|---|---|---|---|---|---|
| the 3-member set above | `scan_any`, English text (no match) | 378 → 20.9 | 1.9 → 8.6 s | 157 → 491 MB | 2.06 → 2.64 MB |
| `examples/fastedge/script-detect`'s `latin` set, 23 members when measured | `match_all`, English text (no match) | 174 → 29 | 12.1 → 25.7 s | 136 → 449 MB | 1.08 → 2.60 MB |
| `examples/browser/homoglyph`, script-detect's `cyrillic` | `scan_*`, `match_all` | unchanged: their automata fit 4,096 | — | — | — |

No input measured slower at 16,384. Set `max_union_states: 4096` on a
Unicode-mode config to get the byte-mode budget back when compile time or
compiler memory matters more than scan speed.

An earlier measurement, on an 8-member Unicode-mode set scanning 64 KB of
mixed-script text that no member matches:

```yaml
max_union_states: 16384   # the Unicode-mode default
patterns:
  - { name: m0, regexp: '\pL+\p{Greek}' }
  - { name: m1, regexp: '\p{Greek}+\p{Cyrillic}' }
  - { name: m2, regexp: '\p{Cyrillic}+\p{Han}' }
  - { name: m3, regexp: '\p{Han}+\pN' }
  - { name: m4, regexp: '\pN+\p{Lu}' }
  - { name: m5, regexp: '\p{Lu}+\p{Ll}' }
  - { name: m6, regexp: '\p{Ll}+[^\x00-\x7f]' }
  - { name: m7, regexp: '[^\x00-\x7f]+\pL' }
sets:
  - name: s
    scan_any: s_any
    scan_all: s_all
    patterns: all
```

| `max_union_states` | union automaton | `scan_all` fuel per byte | module | compile time |
|---|---|---|---|---|
| 4096 (the byte-mode default) | refused: needs more states | 102 (members split out) | 1.39 MB | 55 s |
| 16384 (the Unicode-mode default) | 2,179 states | 23 | 0.94 MB | 173 s |

A larger cap costs compile time and compiler memory, never correctness; a
32-member set of the same kind did not fit in 16,384, and at 65,536 its
construction ran out of 4 GB of compiler memory. In byte mode the cap is
reached by shapes that must remember many positions at once, such as
`a.{13}b`.

### `byte_mode:` — matching raw bytes above 127

A pattern is matched byte by byte unless it asks for Unicode mode: `.` consumes
one byte, classes are byte classes, and `\b` is ASCII. A pattern naming a rune
above U+007F asks for Unicode mode (see `unicode:` below), where `é` means the
character, two bytes of UTF-8.

Setting `byte_mode: true` on a `patterns:` entry declares the pattern
byte-oriented instead: runes `0x80`-`0xFF` mean **exactly that byte**. A
literal carrying such bytes is a literal like any other: a set's literal
frontends, the literal-anchored find and the prefilters search for it —
UTF-8 keywords written as bytes (`\xd0\xbf\xd1\x80…`) included.

```yaml
patterns:
  - name: utf8_lead
    regexp: '[\xc0-\xdf]'        # a UTF-8 two-byte lead — needs byte_mode
    byte_mode: true
    find_func: find_lead
```

Runes above `U+00FF` are rejected under `byte_mode` — no byte holds one:

```
pattern contains the rune U+03B1, above U+00FF, which byte mode cannot match;
without byte mode the pattern compiles in Unicode mode
```

The flag is per pattern because it is a statement about that pattern's text,
and it applies to set members as well as to `_func` patterns. Rust's regex
crate spells the same distinction `(?-u)` / `regex::bytes`; an inline flag was
not chosen here because Go's parser rejects `(?-u)` outright.

**What does not ask for Unicode mode**, so a pattern with nothing else stays in
byte mode:

- **`.` and negated classes.** `[^,]` names every rune there is, and consumes
  one byte. This is documented byte semantics, not an oversight.
- **Case-fold artifacts of ASCII.** Go's parser expands `(?i)` over a class
  eagerly, so `(?i:[a-z])` arrives carrying U+017F (long s) and U+212A (Kelvin
  sign) — runes you did not write, manufactured from the `s` and `k` you did.
  `(?i)` therefore keeps working over letter classes, `\w` and ASCII literals,
  and over NEGATED classes too: `(?i)[^a-z]` and `(?i)\W` arrive with holes at
  exactly those runes, and match every byte that is not a letter (or word
  character), `0x80`-`0xFF` included. Under `byte_mode` `(?i)` over Latin-1
  adds U+212B (from `å`) the same way. A rune you DID write asks for Unicode
  mode, negated or not, and under `(?i)` too: `[^ſ]`, `[sſ]`, `[sSſ]`,
  `[^sSſ]` and `(?i)[sſ]` all write `ſ`, as a character, a `\x{17F}` escape or
  the octal `\577`; under `byte_mode` they are refused, since no byte is `ſ`.
  The same holds for a folded literal: `(?i)ſ` and `(?i)Kelvin` written with
  the Kelvin sign (U+212A) ask for Unicode mode and are refused under
  `byte_mode`, although Go stores such a literal as `S` / `K`.
  The consequence is that in byte mode `(?i)k` does not match a Kelvin sign
  and `(?i:[a-z]+)` does not match a long s: folding stays within the bytes.
  `unicode: true` folds across Unicode, as Go does.

### `unicode:` — codepoint mode

What Unicode mode
changes — `.` and classes reading whole UTF-8 characters, `(?i)` across
Unicode, no match starting inside a character, invalid bytes matching nothing
— is in [engines.md](engines.md#unicode-mode).

On a `patterns:` entry:

- **No key** — the pattern picks its own mode: Unicode when it names a
  character above U+007F or uses a `\p{..}` / `\P{..}` class, byte mode
  otherwise. `.` and negated classes never pick Unicode by themselves.
- **`unicode: true`** — Unicode mode even for an ASCII-only pattern, which is
  how to make `.` match a whole character.
- **`unicode: false`** — exactly `byte_mode: true`.
- `unicode: true` with `byte_mode: true`, and `unicode: false` with
  `byte_mode: false`, on the same entry are load errors.

```yaml
patterns:
  - name: word
    regexp: '\pL+'          # Unicode mode: names a Unicode class
    find_func: find_word
  - name: any3
    regexp: 'a.c'
    unicode: true            # Unicode mode on request: `.` is one character
    find_func: find_any3
  - name: raw
    regexp: '[\xc0-\xdf]'
    unicode: false           # the same as byte_mode: true — raw bytes
    find_func: find_raw
```

On a `sets:` entry the key sets the set's mode, and a set runs in one mode:

- A member that sets `byte_mode: true` or `unicode: false`, together with a
  member that asks for Unicode (by its key or by its pattern), is a compile
  error; so is a set-level `unicode: true` with such a byte member, or a
  set-level `unicode: false` with a member asking for Unicode.
- Otherwise one member asking for Unicode puts the whole set in Unicode mode,
  and members that say nothing follow it; failing that, the set-level key
  decides, and with neither the set runs in byte mode.
- A pattern's own `match_func` / `find_func` / `groups_func` follow the
  pattern's rule above, whichever mode a set it belongs to runs in.

`compile --verbose=full` reports the mode each pattern and set was compiled
in.

**`max_dfa_states` is 16,384 by default in Unicode mode** (1,024 in byte
mode), for a single pattern and a set alike. A Unicode class is decoded byte by
byte, so it costs DFA states per position — about 290 for `\pL` — and a
pattern over the limit falls back to Backtracking, whose program grows with
the class too: `\pL{5}x` needs 1,452 states and measured 39 fuel per byte as a
DFA against about 26,000 on Backtracking. A DFA table over 256 states takes 512
bytes per state, so the default allows about 8 MB per automaton. When a pattern
needs more and its Backtracking program is over `max_bt_instructions`, the
compile error says which, and `compile --verbose=full` prints the state count
and the working memory a search keeps (`memory:` lines). `tools/pattest` takes `-max-dfa-states N` to measure what a
different limit does to your pattern.

In a set the same limit decides whether a member keeps its DFA: on a 32-member
set over 64 KB of mixed-script text, the one member past 1,024 (`\pL{4}\pN`,
1,250 states) on Backtracking took `scan_all` to 152,500 fuel per byte; as a
DFA, 2,661, in a smaller module (3.7 MB against 5.5 MB). It also bounds a set
bucket (with `max_set_bucket_size`), so in Unicode mode several large members
can share one walk.

### `hints:` — LikelyMode and batch-find compile hints

Both `patterns:` entries and `sets:` entries accept an optional `hints:` list.
Three values are recognised; `batch-find` is independent of the other two and
may be combined with either (or neither) — the "mutually exclusive" rule only
ever applies between `prefer-match` and `prefer-no-match`:

- **`prefer-match`** — biases the compiler's code-shape choice for fast-accept.
- **`prefer-no-match`** — biases for fast-reject. Mutually exclusive with
  `prefer-match`.
- **`batch-find`** — requests batching. On a `patterns:` entry it emits a
  `<func>_batch` WASM export for that pattern's `find_func` and/or
  `groups_func` (see below). On a `sets:` entry it emits one alongside the
  set's `find` and gives the generated `find` an optional `batchSize`
  parameter; it requires `find` on the same set, since there is otherwise
  nothing to batch. Emission is keyed on the HINT and never on `stub_type` —
  keying a module's export surface on the stub language would break the rule
  below that changing `stub_type` never breaks a working config.

An absent or empty `hints:` list keeps the default (`LikelyNeutral`, no batch
export). The `prefer-match`/`prefer-no-match` choice never affects match
correctness — only which optimisation path is emitted.

`prefer-match`/`prefer-no-match` resolve **per entry, with no fallback chain
between the two levels**. A `patterns:` entry's hint governs only that
pattern's own exported bodies (`match_func`/`find_func`/`groups_func`); a
`sets:` entry's hint governs only that set's own frontend and bucket suffix
bodies. A set's hint is not inherited by a member's own exported bodies, and a
member's hint does not reach the set's bucket code — a bucket holds one merged
suffix DFA for several patterns, so there is no per-pattern choice for it to
honour. An entry with no `hints:` is neutral regardless of what encloses it.

`batch-find` has no fallback to resolve either: it is read on the entry (or
set) that carries it, and each one decides for itself. On a `patterns:` entry
it requires `find_func` or `groups_func`, and on a `sets:` entry it requires
`find` — there is otherwise nothing to batch, and accepting the hint anyway
would leave the caller believing they had asked for something.

See [prefer-hints.md](prefer-hints.md) for the full `prefer-match`/
`prefer-no-match` mechanism, which pattern shapes benefit, and how to
measure the effect on your own patterns with `tools/pattest`.

#### `batch-find` — batched multi-match export (JS/TS only)

Setting `hints: [batch-find]` on a `patterns:` entry adds a `<func>_batch` WASM
export — `(ptr, len, out_ptr, out_cap, start_pos) → count` — that drains
multiple matches per host call instead of one, for `find_func` and
`groups_func`. One capability means one batch export and one name; the rule
about two capture keys sharing an export went with `named_groups_func`.

**⚠ This hint is effective for the JS and TS generators only.** The generated
JS/TS `find_func`/`groups_func` consumer feature-detects
the `_batch` export at runtime and prefers it automatically — no stub-side
configuration needed, and the same generated stub works unmodified whether or
not `batch-find` was set. **Setting `batch-find` has no effect on stubs
generated for Rust, Go, C, or AssemblyScript** — those generators never look
for a `_batch` export, so the WASM module gains the extra export but nothing
in those stubs ever calls it. This is deliberate, not an oversight: for those
four, the host and the regexp module are fused into one module by
`wasm-merge`, so the `_batch` call would be an ordinary intra-module call, not
the JS↔WASM boundary crossing the batching amortises — there is no
projected win to justify the static-import decidability problems it would
introduce. Don't set `batch-find` expecting a Rust/Go/C/AS speedup.

What the batch export saves is host crossings — wall time — not instructions:
inside the module it does per match the bookkeeping a stub does per call, so
it executes somewhat MORE than one call per match. For `groups_func` the
margin is small where the pattern cannot match empty (no empty-match test, and
the position kept absolute): `(a)(b?)` 313,236 instructions against 278,133
for one `groups` call per match, `(\w+)=(\w+)` 359,824 against 348,838.

### `match_prefix:` — a match from the first byte

`match_func` answers whether the WHOLE input matches: `ab|a` over `"ab"` answers
2, `a+` over `"aab"` no match. `match_prefix: true` beside it drops the end
anchor: the function answers the match that starts at the input's first byte
and may end before its end — Go's `FindIndex` of `\A(?:regexp)`, leftmost-first,
so `a|ab` over `"ab"` answers 1, `a+` over `"aab"` 2. It suits a header, a magic
number or a request line read from the front of a longer input:

```yaml
patterns:
  - regexp: '[A-Z]+ /\S* HTTP/1\.[01]\r\n'
    match_func: request_line
    match_prefix: true
```

The function and every stub keep their shape; only the answer changes. With
`streaming:` the stream answers as soon as the match's end is decided — often
long before the end of the stream — and a push that decides nothing gives a
keep count, rebase's floor ([streaming.md](streaming.md#match_prefix-a-match-from-the-first-byte)).
`match_prefix:` acts only on its entry's `match_func`, not on set capabilities;
without `match_func` on the same entry it is a load error.

### `anchor_literal:` — which literal the find scans for

A find with a literal in it scans for that literal and only then walks the
pattern around it. It takes the FIRST literal in the pattern, and patterns are
usually written general-to-specific, so the first literal is often the common
one: `https?://[^/ ]+/api/v1/[a-z]+` scans for `http`, which every URL carries,
and pays a walk over the host at every URL before `/api/v1/` fails.
`anchor_literal:` names the literal to scan for instead:

```yaml
patterns:
  - regexp: 'https?://[^/ ]+/api/v1/[a-z]+'
    find_func: api_find
    anchor_literal: '/api/v1/'
```

Answers never change, only which literal the find stops at. Which literal is
rare depends on your traffic, which the compiler cannot see, so measure it (see
[prefer-hints.md](prefer-hints.md#choosing-the-anchor-literal)): a literal that
is in fact common makes every hit pay a walk backwards over the part before it.

- The value is the literal as written: in a Unicode-mode pattern its UTF-8
  bytes, in a byte-mode one each character up to U+00FF is that byte.
- It must be two bytes or more. A one-byte literal stops the scan at every
  occurrence of its byte, and bytes like `@`, `=` or `-` are common in most
  text. A find anchors on one byte by its own rule in one shape only — a
  pattern that begins with a repeat of a wide class and has no longer literal
  ([engines.md](engines.md#literal-anchored-find)) — and there a hint naming
  that byte is reported taken, since the find scans for it.
- It must be exactly one of the pattern's top-level literals — not part of a
  longer literal, not inside an alternation, an optional or repeated part, and
  not case-insensitive. `/api/v1/` qualifies in the pattern above; `v1` and
  `api` do not. That is the literal-anchored find's rule. A find with no
  literal prefix of its own scans for a mandatory literal instead, and that
  scan also takes the hint inside a part repeated at least once — `(?:xyz)+`
  or `(?:xyz){2}`, not `(?:xyz)*` — when it starts at most 256 bytes into a
  match, after bounded parts only.
- It applies to `find_func` and `groups_func` (the search a groups export
  makes), and to the pattern's membership in a set declaring `find`,
  `scan_any` or `scan_all`, where it is the literal the member's bucket keys
  on. An entry with none of them is a load error: nothing would scan. A set
  declaring only `match_any` / `match_all` does not count — the anchored pair
  walks the whole input from its first byte and scans for no literal.
- A literal the find cannot use is not taken, and the module is the one you
  would get without the key. `compile --verbose` says which: `anchor literal
  "/api/v1/": taken — the literal-anchored find scans for it`, or `anchor
  literal "v1" not taken — …` with the reason. One reason is specific to a
  hint: a literal the part before it can also hold, where scanning for it could
  answer a later match than the leftmost (`xx(?:a.{0,20}z|b)yy[0-9]` hinted
  `yy` over `xxaxxbyy1zyy2` would answer `[3,9)`, not `[0,13)`) — "the part
  before it can hold an earlier occurrence of it". In a set, the full report's bucket
  `literal` shows it; a set keys a bucket on it only when the part before it
  has a fixed length.

### `streaming:` — read the input in chunks

On a `patterns:` or `sets:` entry, `streaming:` turns the entry's streamable
exports — a pattern's `match_func`, `find_func` and `groups_func`, every
capability of a set — into STREAMS: the input is pushed in chunks and each match reported as soon as
it is decided ([streaming.md](streaming.md) is the contract). It acts only on
the entry it is written on.

```yaml
streaming: true                  # on, every setting at its default ({} is the same)
streaming:
  max_input_buffer: 64KiB        # the most bytes one find stream keeps for a match not decided yet, 4 bytes to
                                 #   4 GiB − 1 (an overlapping set's find: the cap on its pending match starts)
  max_states: 8192               # every streaming automaton (default 4,096; 16,384 in Unicode mode; at most 65,536)
```

`batch: true`, beside `streaming:` on the same entry, lets the caller open the
entry's find streams with a batch size: how many results the stub takes from
the module in one call ([streaming.md](streaming.md#several-results-per-call-batch-true)).

Load errors, each naming the entry and line: an unknown setting, and the
settings that no longer exist (`unbounded_buffer`, `results_per_call`,
`set_switch_window`), with what to write instead; `true` for
`max_input_buffer`, or a size under 4 bytes or over 4 GiB − 1; `max_states`
over 65,536; a setting where it cannot act (`max_input_buffer` and
`batch: true` without a find stream; `batch: true` without `streaming:`);
`streaming:` on a pattern with no `match_func`, `find_func` or `groups_func`;
`hints: [batch-find]` on a streaming entry; `prefer-match` / `prefer-no-match`
on a streaming set, or on a streaming pattern with neither `find_func` nor
`groups_func`;
`anchor_literal:` where no export would scan for it. Compile errors: an automaton over
`max_states`; no `max_input_buffer` where what a stream keeps can grow without
end — a `find_func` whose match can have any length, a `groups_func` that takes
the find first and whose match can ([streaming.md](streaming.md#what-streams)),
a set member that reads past a match without bound, an overlapping set's member
whose match can have any length; a `max_input_buffer` too small: on a
`groups_func` of one read or a set's `find`, under K + 4 (K is what `compile --verbose=full`
reports as "reads up to K B past a match"), on an overlapping set's `find`,
under what its members need at the least (16 bytes × (2 + 2 per member + 2 per
member that can match empty in Unicode mode)); a streaming
`groups_func` on a pattern with no capture group that can take part in a
match. A `groups_func` on a streaming pattern streams; for a whole-input
groups search beside a stream, put it on an entry of its own without
`streaming:`.

### Pattern support

Regexped uses RE2 syntax, and accepts every spelling Go's `regexp` package
accepts. Backreferences are not supported by design.

| Feature | Supported |
|---|---|
| Literal characters | Yes |
| Character classes `[a-z]`, `\d`, `\w` | Yes |
| Anchors `^`, `$` | Yes |
| Repetition `*`, `+`, `?`, `{n,m}` | Yes |
| Non-greedy quantifiers `*?`, `+?` | Yes |
| Alternation `\|` (LeftmostFirst / RE2 semantics) | Yes |
| Word boundaries `\b`, `\B` | Yes |
| Capture groups (TDFA engine — O(n)) | Yes |
| Capture groups (Backtracking engine) | Yes |
| Named groups `(?<name>…)`; Python's `(?P<name>…)` is accepted too, but not the preferred spelling | Yes |
| References to other patterns, `(?&name)` and `(?<&name>)` | Yes — [references.md](references.md) |
| Backreferences `\1` | No |
| Lookahead / lookbehind | No |
| Unicode: characters above U+007F, `\p{..}` classes, `(?i)` across Unicode | Yes — [Unicode mode](#unicode--codepoint-mode) |

---

## Global flags

These flags must appear before the subcommand name.

| Flag | Default | Description |
|---|---|---|
| `--debug` | off | Print every log record, structured (`time=… level=… msg=… key=value`). |
| `--version` | — | Print the version and exit: the module version Go stamped into the binary (`go install …@v1.2.3`, a release build), or `(devel)` and the commit for a local build. |

```bash
regexped --debug compile --config=regexped.yaml
regexped --version
```

Without `--debug`, errors and warnings are plain text on stderr — an error as
`regexped: <message>`, a warning as `regexped: warning: <message>` with each of
its details on an indented line below — and a message that spans lines (a
YAML excerpt with its caret, a list of names) arrives as written. A warning
printed once is not printed again in the same run. `--debug` adds the records
below warning level and prints every record in slog's structured form.

---

## Exit codes

| Code | Meaning | Examples |
|---|---|---|
| `0` | Success. Also returned by `-h` on any subcommand. | |
| `1` | Usage error — the command line is wrong. | No subcommand, unknown subcommand, unrecognised flag, missing `--main`/`--output`, `--output=-` with a report (both write to stdout), `--diag-json` (removed), `--verbose full` with a space |
| `2` | Config or build error — the command line was fine, the work was not. | Malformed YAML, invalid export name, duplicate capture-group name, missing `import_module`, an unknown `wasm_format`, a set with `hints: [batch-find]` under `wasm_format: component`, compile/generate/merge failure |
| `3` | I/O error — a file could not be read or written. | Config file does not exist, config file not readable, output path not writable |

Codes `2` and `3` are distinguished by inspecting the error: anything carrying a
filesystem failure reports `3`, everything else reports `2`. So a config file that is
missing is `3`, while a config file that is present but invalid is `2`.

---

## Commands

All commands validate their required options and config fields before doing any work.
A command takes no positional arguments (`merge` takes its regexp modules), so
`regexped compile other.yaml` is a usage error naming `other.yaml`, not a
compile of `regexped.yaml`; the config is `--config=other.yaml`.

`regexped help` prints the command list, and `regexped help <command>` a
command's flags — the same as `regexped <command> -h`, on stdout.

### `check` — Check a config, writing nothing

```
regexped [--debug] check [--config=<file>] [--verbose[=brief|full]] [--verbose-format=plain|json]
```

Runs every test `compile` and `generate` make — the config loaded, every
pattern and set compiled in memory (for `wasm_format: component`, the core
module and its WIT, so no `wasm-tools` is needed), the stub generated into a
temporary directory that is removed — and writes nothing. It answers by its
exit code alone: nothing on stdout, and errors and warnings on stderr. Exit
codes are `compile`'s and `generate`'s: 2 for anything either would refuse.

With `--verbose` or `--verbose-format` it prints exactly the report `compile`
prints with the same flags ([The report](#the-report---verbose-and---verbose-format)),
so a config can be inspected without writing a module, or `wasm-tools` for a
component.

### `generate` — Generate language stubs

```
regexped [--debug] generate [--config=<file>] [--output=<file>|-]
```

Generates a stub file (Rust, JS, TypeScript, Go, C, AssemblyScript, or WIT) from the config. The stub type is determined by:

1. `stub_type` field in YAML (`rust`, `js`, `ts`, `go`, `c`, `as`, `wit`), whenever it is set
2. Otherwise the extension of the file written (`.rs` → rust, `.js` → js, `.ts` → ts, `.go` → go, `.h` → c, `.wit` → wit): `--output` when it is given, else `stub_file`. `--output=-` names no file, so `stub_file`'s extension decides. The export names are checked for the language this resolves to
3. Error if neither resolves to a known type

**Which types are available depends on `wasm_format`**, which is why the output kind is a config key rather than a flag — `generate` has to make the same choice `compile` did:

| `wasm_format` | Accepted | Refused |
|---|---|---|
| `module` (default) | `rust`, `js`, `ts`, `go`, `c`, `as` | `wit` — "stub_type \"wit\" requires wasm_format: component" |
| `component` | `wit`, `rust`, `c` | `go`, `as`, `js`, `ts` — "… is not supported for wasm_format: component", with no "yet": none is a component target. Stock Go has no wasip2 target, so a Go component stub would have to be TinyGo (a Go app consumes a component through `stub_type: wit` and componentize-go instead — see [go-api.md](go-api.md#component-format-go-with-componentize-go)); AssemblyScript has no planned route; and no JavaScript runtime loads a component, so a JS/TS consumer needs `jco transpile`, which lands on the core module the `module` format already produces. |

Under `component`, `stub_type: rust` and `stub_type: c` generate stubs whose public API is identical to the module-format ones; `wit` emits the interface alone, for a consumer that binds against it directly (a host using `wasmtime::component::bindgen!`, for instance).

The C stub additionally writes a `wit/` directory beside itself — `wasm-tools component embed` resolves `deps/` only when given that directory.

> **Note:** AssemblyScript source files use the `.ts` extension (same as TypeScript). Set `stub_type: "as"` explicitly — extension-based inference always resolves `.ts` to the TypeScript ES module stub.

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--config` | `regexped.yaml` | YAML config file |
| `--output`, `-o` | config `stub_file` | Output file; `-` writes to stdout |

**Required config fields:**

| Field | Notes |
|---|---|
| `stub_file` | Required unless `--output` is given |
| `stub_type` or `stub_file` extension | Determines output language |
| `import_module` | Required for Rust, Go, C, and AS stubs; validated upfront. Also required (or `wit_package`) under `wasm_format: component`, where it names the WIT package, the world, and every export |

#### Rust stubs

Wraps every entry in one `pub mod <rust_module> { … }` block (`rust_module` defaults to `import_module`).

| Config field | Generated function | Return type |
|---|---|---|
| `match_func` | `<func>(input)` | `Result<Option<usize>>` |
| `find_func` | `<func>(input, offset)` | `<Func>Iter` — yields `Result<(usize, usize)>` |
| `groups_func` | `<func>(input, offset)` | `<Func>Iter` — yields `Result<Vec<Option<Span>>>` |

Every export reports out of memory as `Err(Error::OutOfMemory)`;
the iterators are fused. See [rust-api.md](rust-api.md).

#### Go stubs (`GOOS=wasip1`)

Generates a `//go:build wasip1` file using `//go:wasmimport` declarations.
Requires `import_module` in config (used as the Go package name) and Go 1.23+
(iterators use `iter.Seq2` / `iter.Seq`).

| Config field | Generated function | Return type |
|---|---|---|
| `match_func` | `<func>(input []byte)` | `(end uint, ok bool, err error)` |
| `find_func` | `<func>(input []byte, offset uint)` | `*<func>Iter` — `Matches() iter.Seq2[uint, uint]`, `Err() error` |
| `groups_func` | `<func>(input []byte, offset uint)` | `*<func>Iter` — `Matches() iter.Seq[[]Span]`, `Err() error` |

**Function names are your config names, verbatim** — `url_match` stays
`url_match`. The PascalCase transform is gone. In a library package that leaves
the symbol unexported; the generator warns once rather than renaming it. See
[go-api.md](go-api.md).

#### JS and TS stubs

A single ES module. `init(wasm)` must be awaited before any matcher is used.

| Config field | Generated export | Yields |
|---|---|---|
| `match_func` | `function <func>(input)` | `number \| null` |
| `find_func` | `function* <func>(input, offset)` | `[start, end]` per match |
| `groups_func` | `function* <func>(input, offset)` | `Array<[start, end] \| null>` per match |

Out of memory **throws**, which is JS's own error channel. TS is the same surface
with type annotations. See [js-api.md](js-api.md) and [ts-api.md](ts-api.md).

#### C stubs

A `#pragma once` header plus a `.c`. No libc or sysroot required.

| Config field | Generated functions | Notes |
|---|---|---|
| `match_func` | `ptrdiff_t <func>(input, len)` | end position, `-1`, or `RX_ERR_OUT_OF_MEMORY` |
| `find_func` | `<func>_init` + `<func>_next(iter, &match)` | caller-owned iterator; `1` / `0` / `RX_ERR_OUT_OF_MEMORY` |
| `groups_func` | `<func>_init` + `<func>_next(iter, groups)` | fills the caller's `rx_group_t[]` |

C returns sentinels — it has no unwinding, and its return types were already
error codes. See [c-api.md](c-api.md).

#### AS stubs (AssemblyScript)

An AssemblyScript `.ts` using `@external` declarations. Requires
`import_module`, and `stub_type: "as"` — a `.ts` extension alone infers
TypeScript. Input is `ArrayBuffer`.

| Config field | Generated function | Returns |
|---|---|---|
| `match_func` | `<func>(input): i32` | end position, `-1`, or `RX_ERR_OUT_OF_MEMORY` |
| `find_func` | `<func>(input, offset): <func>_iter` | `next(): i64` — packed pair, `-1`, or `RX_ERR_OUT_OF_MEMORY` |
| `groups_func` | `<func>(input, offset): <func>_iter` | `next(): u32` — slot pointer, `0`, or `RX_ITER_ERROR` |

AssemblyScript returns sentinels, not exceptions: `asc` cannot `catch`, and a
`throw` there compiles to an uncatchable `abort`. See [as-api.md](as-api.md).

#### Named capture groups

There is no `named_groups_func` — it was retired, because it was never a
separate capability: both stubs called the same WASM export. When a pattern has
at least one named group, `groups_func` additionally emits a constant per named
group plus `<func>_index` and `<func>_names` (an index object in JS/TS). This
also gives C and AssemblyScript named access, which they never had.

---

### `compile` — Compile patterns to WASM

```
regexped [--debug] compile [--config=<file>] [--output=<file>|-] [--verbose[=brief|full]] [--verbose-format=plain|json]
```

Compiles each regexp pattern to a single WASM module, or to a Component Model component. A
directory the output names that does not exist yet is created. A regexp that does not parse —
top-level or a set's own — is a load error at its line, for every command.

A compile can take minutes — a Unicode-mode set's union automaton, a large
TDFA — and that is the price of a faster module. Any automaton construction
that runs past 5 seconds prints a line on stderr, and another every 5 seconds
after it, so a long compile is visibly working:

```
regexped: compiling set "s": DFA construction, 12400 of 16384 states so far (38 s)
```

A compile under 5 seconds prints nothing, and the module is the same either way.

### Output kinds

`wasm_format` selects the kind. It is a **config key, not a CLI flag** — there is deliberately no `--wasm-format` and no `--component` — because `generate` must make the same choice, and a flag lets the two commands diverge.

**`wasm_format: module`** (the default) is today's core WASM module, with two memory modes selected automatically:

- **Standalone** (no `output` field in config) — the module owns its memory, DFA/TDFA tables start at address 0. Load directly in JS/TS without merging.
- **Embedded** (`output` field present) — the module imports memory from a `"main"` host module. Use `regexped merge` to combine with a Rust/Go/C host binary.

**`wasm_format: component`** produces a Component Model component plus a sibling `.wit` (the same path as `wasm_file` with the extension replaced), by wrapping the core module through `wasm-tools`. Standalone memory is **forced** — a component owns and exports its own memory — so the standalone-vs-embedded choice above is not made here, and `output:` does not drive it. `output:` still means what it means for a module: the `regexped merge` target. Requires `wasm-tools` (`wasm_tools_path:`, else `$PATH`) to build and to merge, and `wac` (`wac_path:`, else `$PATH`) to merge. A composed component copies every input it is passed into its own memory, where a merged module reads the app's memory in place — for large inputs, read [component.md](component.md#module-or-component-the-input-copy) before choosing.

The `.wit` is written BEFORE the component, so a `.wit` that cannot be written leaves no fresh `.wasm` behind. `--output -` streams the component to stdout and writes no `.wit`, since there is no path beside it; a line on stderr says so. Get the interface text with `regexped generate` and `stub_type: wit`.

Refused at load under `component`, rather than half-emitted. `batch-find` is a
design decision, not a missing feature: batching only ever saves host↔WASM
crossings, only the JS and TS stubs generate it, and neither is a component
target — so there is no host under `component` it could help.

| Config | Error |
|---|---|
| a set with `hints: [batch-find]` | "…is not supported for wasm_format: component — the component interface exposes one position per call through the find resource" |
| a `patterns:` entry with `hints: [batch-find]` | "…is not supported for wasm_format: component — the batch groups export it adds has no WIT form" |
| no `import_module` and no `wit_package` | "…is required for wasm_format: component: it names the WIT package, the world, and every export" |

`wasi:` (component only; a load error in a module config) is the WASI version of
the component's interface: `0.2` (the default, also `p2`) or `0.3.0` (also
`p3`), any other value a load error at its line. `0.3.0` changes the streaming
exports alone — each stream resource's constructor takes a `stream<u8>` and its
`push` the chunk's length — so a push's chunk is copied once, by the host,
straight into the stream; such a component loads only in a WASI 0.3 host
(wasmtime 49+: `-S p3 -W component-model-async`), and a Rust guest builds for
`wasm32-wasip3`. Worth it for chunks of 1 KiB and more; see
[component.md](component.md#wasi-030-the-input-through-a-streamu8). With no
streaming export it changes nothing and `compile` warns.

`sets:` IS supported. Their raw ABI does not cross the boundary: `match_all` and
`scan_all` return a list of pattern ids instead of a bitmask or a caller-owned
bitmap, and `find` becomes a `resource` that owns the drive — the gate array the
module ABI makes the caller own has nowhere to live in a component consumer. The
generated Rust and C stubs present the same API either way; see
[component.md](component.md#sets) and [sets.md](sets.md).

See [component.md](component.md) for the generated interface and how to consume it.

### Versioning the component interface

`wit_version` is optional and **unset means no version at all**: the package is `package regexped:<name>;` and exports are named `regexped:<name>/matcher#<func>`. Set it and `@x.y.z` is appended to the package — and therefore to every export name.

That makes adding, removing or changing it a **breaking change** for anyone who built against the component: every export is renamed, and their build fails with a missing import. It is opt-in and loud, by design. Under `wasm_format: module` the key is inert and warns.

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--config` | `regexped.yaml` | YAML config file |
| `--output`, `-o` | config `wasm_file` | Output WASM file; `-` writes to stdout |
| `--verbose[=brief\|full]` | off | Write the report to stdout: `brief` (a bare `--verbose`) or `full`. Note the `=`: `--verbose full` is a usage error |
| `--verbose-format=plain\|json` | `plain` | Write the report as text or JSON; given alone, it implies `--verbose=brief` |

`--output=-` cannot be combined with either report flag: both would write to
stdout. `--diag-json` was removed; its content is the full report's set
section (`--verbose=full --verbose-format=json`), and passing it is a usage
error that says so.

**Required config fields:**

| Field | Notes |
|---|---|
| `wasm_file` | Required unless `--output` is given |

### The report: `--verbose` and `--verbose-format`

`compile` and `check` report what the compiler decided — and what each export
will cost — when asked. Two independent settings choose what is written:

- `--verbose[=brief|full]` — how much. A bare `--verbose` is `brief`.
- `--verbose-format=plain|json` — how. Omitted is `plain`; given alone it
  implies `--verbose=brief`.

The report goes to **stdout**; warnings and errors stay on stderr. It is filled
by the compile that builds the module, so it describes exactly that module —
the hints a config sets included.

**`brief`** is one line per pattern and per set:

For this config:

```yaml
import_module: app
wasm_file: app.wasm
max_memory: 16MiB
patterns:
  - {name: email, regexp: '\w+@example\.com', find_func: email_find}
  - {name: word,  regexp: '[a-z]+ing\b',       find_func: word_find}
  - {name: kv,    regexp: '(\w+)=(a+|ab)c',    groups_func: kv_groups}
sets:
  - {name: s, find: s_find, patterns: [email, word]}
```

```
$ regexped check --verbose
email  find    Compiled DFA  linear                   scan: SIMD literal                  memory: grows with input: per-search notes
word   find    Compiled DFA  switch → start-anywhere  scan: Shufti or scalar first bytes  memory: grows with input: per-search notes
kv     groups  Compiled DFA  switch → start-anywhere  scan: SIMD literal                  memory: grows with input: per-search notes
set s  find    2 members     frontend scalar          0 buckets, 2 split out              memory: grows with input: per-search notes
```

| Column | Pattern | Set |
|---|---|---|
| 1 | name (or the regexp, unnamed) | `set` and its name |
| 2 | exports: `match`, `find`, `groups` | capabilities |
| 3 | engine, `one read` (a `groups` alone that needs no find), or `specialised body` / `none` | member count |
| 4 | the search behind `find` and `groups` (below) | literal frontend |
| 5 | how that search finds candidate starts (`scan:`) | buckets, and members split out to their own search |
| 6 | `memory: constant`, or what grows with the input | the same |

The search kinds: `linear` (the per-position find, proved linear), `switch`
(the per-position find with a work counter, handing over to `→ start-anywhere`
or `→ Backtracking` when it trips), `start-anywhere` (one forward and one
backward pass), `suffix` (one backward pass from the end), `unswitched` (the
per-position find with no counter — the switch could not be built),
`specialised` (a literal-chain body or an Aho-Corasick walk), `anchored`
(a `groups` with no `find` whose pattern can only match at 0: the capture body
runs there once), `Backtracking` (the DFA find was refused — over the limits,
an ambiguous word-boundary target, or more cycle states than per-search notes
cover; `full` says which). The scan kinds name the prefilter: `SIMD
literal`, `SIMD pair probe`, `Teddy`, `SIMD first bytes`, `Aho-Corasick`,
`one forward pass`, `anchored at 0`, … — and `none` when the search tries every
position.

**`full`** adds, per pattern: the regexp (and what its references expand to),
the mode, why the engine and the search were chosen, the counts against the
limits, the optimisations that fired, the bytes of its tables and code — and
its **memory ceilings**. Per set, everything about its composition: buckets,
frontend and any downgrade, the union automata, the members split out and the
search each runs, the answer cache and the work counters. The module itself
heads the report: its kind, size, the memory its tables take at load, and
`max_memory`.

The same config, abridged to one pattern and the set:

```
$ regexped check --verbose=full
Module: standalone module, 44227 bytes, 448.0 KiB of tables, max_memory 16.0 MiB

Patterns (3)
  …
  kv                   (\w+)=(a+|ab)c
    mode:   byte
    exports: groups
    engine: Compiled DFA — no captures; promoted to direct-index dispatch
    search: switch → start-anywhere — not provably linear
    groups: the find, then one pass over the match: the find goes straight to a literal, behind a loop one read would step through; 8 states, 7 byte classes
    scan:   SIMD literal — prefix scan: hybrid SIMD, 1-byte prefix
    limit:  DFA states 7 of 1024
    size:   tables 7771 B, code 3811 B
    memory: grows with input: per-search notes
      input copy [groups, caller memory] len B, every call — 1KiB 1.0 KiB, 64KiB 64.0 KiB, 1MiB 1.0 MiB, 16MiB 16.0 MiB
      per-search notes [groups, caller memory] (len + 1) × 2 B, once a search arms — 1KiB 2.0 KiB, 64KiB 128.0 KiB, 1MiB 2.0 MiB, 16MiB 32.0 MiB
      largest input under max_memory: groups 5.1 MiB
    opts:   find: switch — not provably linear, literal-anchored find (SIMD literal scan + backward DFA), u8 state ids

Set "s"
  members:    2
  mode:       byte
  frontend:   scalar
  capabilities: find
  buckets:    0
  id space:   2
  split out (not provably linear; own linear search): #0 (start-anywhere), #1 (start-anywhere)
  memory: grows with input: per-search notes
    input copy [find, caller memory] len B, every call — 1KiB 1.0 KiB, 64KiB 64.0 KiB, 1MiB 1.0 MiB, 16MiB 16.0 MiB
    per-search notes (block 0) [find, caller memory] (len + 1) × 2 B, once a search arms — 1KiB 2.0 KiB, 64KiB 128.0 KiB, 1MiB 2.0 MiB, 16MiB 32.0 MiB
    per-search notes (block 1) [find, caller memory] (len + 1) × 1 B, once a search arms — 1KiB 1.0 KiB, 64KiB 64.0 KiB, 1MiB 1.0 MiB, 16MiB 16.0 MiB
    largest input under max_memory: find 3.8 MiB
```

**Memory ceilings.** Every region whose size depends on the input is listed
with the exports that can need it, whose memory it is in (`module`: counts
against `max_memory`; `caller`: the stub's allocation — in the module's memory
for a standalone module or a component, in the host's own for an embedded
one), when it is taken, a formula in the input length, and its value at 1 KiB,
64 KiB, 1 MiB and 16 MiB of input. These are CEILINGS — the most that length
can need, not what a given input uses — computed at compile time from the same
sizing the stubs use; nothing is measured. A Backtracking frame stack's
ceiling is, per position, one frame for each alternation the longest path
through the program without consuming a byte passes, doubled for the way the
stack grows; real inputs usually stay well below it (`(?:(a)|(a?b))*?c` on
Backtracking, over 64 KiB of `a`: 2.3 MB taken, 12.8 MB the sum of its ceilings). A Backtracking
program with no alternation pushes no frame, so its stack keeps the bytes it
is given at entry: a fixed size, listed but not counted as growing. A set's
`set buffers` — the tuples, gate array, scratch descriptor and bitmap a
standalone stub or a component reserves beside the input, the batch buffer at
its default size, the split members' search blocks and a component `_all`'s id
list — are fixed too, and so are a pattern's `output buffers`: a groups call's
slots, a `batch-find` buffer of 256 matches, or a component resource and the
lists its calls return. In a component every `caller` region is a
`cabi_realloc` block, the power of two at least its size plus 8 bytes, and its
values are given as such.

When `max_memory` is set, each export also gets the **largest input that fits
under it**: the module's static memory, every ceiling that counts for that
export rounded up to whole pages, and one page for a search's block, summed. An input of that length can never
need more than the cap; `unlimited` (`-1` in JSON) means nothing that counts
grows with the input. The length is in BYTES as the module receives them: a
`Uint8Array` (or any input already UTF-8 encoded) of `max_input` bytes fits.
A JS/TS **string** is encoded while it is staged, and its memory is reserved
before its exact UTF-8 size is known — one byte per UTF-16 unit, then up to 3
bytes for each unit that did not fit — so a non-ASCII string whose bytes number
`max_input` can be refused with a `RangeError`. Encode it first
(`new TextEncoder().encode(s)`) to get the bound exactly.

The overlapping answer cache is NOT part of it: when memory cannot grow for the
cache the find walks instead, with the same answers, slower. A set with one,
in a standalone module or a component, gets `answer cache under max_memory` (`answer_cache.inputs` in JSON, ranges of
input lengths, `from` and `to` included) — where the cache fits beside
everything else. A set whose split members get a program sweep counts its
lengths where only the cache's own part fits, without the sweep's: the C,
Rust and JS/TS stubs and a component fall back to that part alone. It can be
more than one range, since the cache's region shrinks to the square root of
the input where it starts checkpointing: with a 6-cell column and 2 patterns it
is 66 MB at 5.5 MB of input and 87 KB at 5.6 MB. An embedded module has no
such line: its cache is allocated in the host's memory, which `max_memory`
does not cap.

**JSON.** `--verbose-format=json` writes the same information as one object:

```json
{
  "schema": 2,
  "level": "brief",
  "patterns": [ { "name": "…", "exports": ["find"], "engine": "…", "find": "…",
                  "switch_to": "…", "scan": "…", "memory": "…" } ],
  "sets": [ { "name": "…", "capabilities": ["find"], "members": 2, "frontend": "…",
              "bucket_count": 0, "split_out": 2, "memory": "…" } ]
}
```

At `full`, `module` is added and each pattern and set gains its remaining
fields — a set every field of its composition (`buckets`, `union_scan`,
`split_members`, …) — and `memory_ceilings` (`what`, `exports`, `memory`,
`when`, `formula`, and `bytes` keyed `1KiB`, `64KiB`, `1MiB`, `16MiB`),
`max_input` (bytes per export) and a set's `answer_cache`. A brief report is the full one with those
fields left out, so a script written against `brief` works on `full`.

A streaming export shows as `find(stream)` / `match(stream)` in the brief
report. The full report gives each stream a `stream:` line (`streams` in JSON):
its shape (one-shot or find), its automaton's states and byte classes, the
state block and answer area per open stream, and for a find stream when it
reports a match, the most bytes it keeps or reads past one (K), its smallest
input buffer, its `max_input_buffer`, and the notes it keeps per byte.

`schema` is the structure's version. It changes only on a BREAKING change — a
field renamed or removed, or a field's meaning or values changed — and a new
field does not change it, so a script can check `.schema == 2` and fail loudly
instead of reading a field that is no longer there. For example, a CI gate on
Backtracking anywhere in the module — a pattern on it, a find whose switch
hands over to it, or a set member on it. A pattern's `engine` alone misses the
last two: a set member's entry says `none`, and its Backtracking body is listed
under the set. Every Backtracking body has a `Backtracking …` memory ceiling,
which only the full report carries:

```sh
regexped check --verbose=full --verbose-format=json > report.json &&
  jq -e '.schema == 2 and ([.patterns[], .sets[] | .memory_ceilings[]?
         | select(.what | startswith("Backtracking"))] | length == 0)' report.json
```

`check` writes the report before it answers, and on a config that fails to
compile the report is partial, so its exit status is checked first — a plain
`check | jq` pipeline answers with `jq`'s status alone.
| `patterns` | One or more patterns to compile — unless every regexp lives in a set's `regexps:`, in which case it may be left out. A file with no regexp anywhere is a load error |

Entries with no `_func` fields produce no individual exports. If such an
entry is also not referenced by any `sets:` block, it is silently skipped;
otherwise it participates only as a member of the set(s) that select it.

#### `sets:` block — multi-pattern set composition

When the config contains a `sets:` block, `compile` also emits multi-pattern set-match functions. Each set entry produces one exported WASM function per declared capability, plus a batch entry when it asks for one.

```yaml
patterns:
  - name: aws_key      # name is required to select it from a set's patterns: list
    regexp: 'AKIA[0-9A-Z]{16}'
  - name: github_pat
    regexp: 'ghp_[0-9a-zA-Z]{36}'

sets:
  - name: secret_scanner
    find: scan_secrets       # non-anchored: matches at the next matching position
    scan_any: which_secret   # non-anchored: one pattern id, or -1 (optional)
    match_any: validate      # anchored (whole input): one pattern id (optional)
    hints: [batch-find]      # optional: work several positions ahead per call
    emit_name_map: true      # emit secret_scanner_pattern_name(id) in stubs
    patterns:
      - aws_key              # names of top-level patterns
      - github_pat
      # or: patterns: "all" to include every top-level pattern
    regexps:                 # optional: bare regexps of this set's own
      - 'xox[baprs]-[0-9A-Za-z-]{10,48}'

  - name: log_levels         # a set may hold ONLY regexps of its own
    match_any: level_of
    regexps: ['ERROR', 'WARN', 'INFO']
```

| `sets:` field | Required | Description |
|---|---|---|
| `name` | Yes | Unique set name |
| `match_any` | At least one | Anchored (whole input): one matching pattern id, or -1 |
| `match_all` | At least one | Anchored: every matching pattern id |
| `scan_any` | At least one | Non-anchored, takes `offset`: one pattern id, or -1. Reports NO position |
| `scan_all` | At least one | Non-anchored: every pattern matching somewhere |
| `find` | At least one | Non-anchored: every match at the next matching position — the only capability reporting positions and extents |
| `overlapping` | No | `false` (default) = per-pattern non-overlapping; `true` = every start position. Affects `find` only, and is silently ignored on a set without it |
| `patterns` | One of these two | Top-level patterns this set holds: `"all"` (every top-level pattern, named or not — pieces other regexps only [reference](references.md) included) or a list of their `name:` values |
| `regexps` | One of these two | Bare regexps of this set's own. Private to it: `patterns: all` in another set never includes them. They may use [references](references.md) to named top-level patterns |
| `emit_name_map` | No | Emit this set's own name lookup in generated stubs (`<set>_pattern_name(id)` in each language's spelling): a member's `name:`, or `""` for an unnamed pattern, an inline regexp or an id the set does not hold |
| `hints` | No | `[prefer-match]` or `[prefer-no-match]` (per-set LikelyMode default), and/or `[batch-find]`, which requires `find` — see [`hints:`](#hints--likelymode-and-batch-find-compile-hints) above |

`match:`, `scan:` and `find_batch:` are **retired keys** and are load errors;
see the note under the schema above.

The `name:` field on `patterns:` entries is required when using `patterns: [list]`; optional with `patterns: "all"`.

**Pattern ids.** A top-level pattern a set holds reports its index in the
top-level `patterns:` list. A set's own `regexps:` come after every top-level
pattern and are numbered per set: with 4 top-level patterns, each set's first
inline regexp is id 4, so editing one set's `regexps:` never renumbers
another set.

**Equivalent members are a load error.** Two members of one set — selected by
name, through `all`, or inline — that compile to the same program are
refused, with a message naming both, for example
`set "levels": regexp 'ERROR' and regexp '(?:ERROR)' are equivalent`. Capture
groups do not count (a set reports group 0 only), and the check compares Go's
compiled program, so it never refuses two regexps a set could tell apart; it
does not catch every pair that matches alike (`a+` and `aa*` compile
differently). Top-level patterns are not checked against each other outside a
set.

See [sets.md](sets.md) for full pipeline details and output tuple formats.

---

### `merge` — Link your binary with regexped's

```
regexped [--debug] merge [--config=<file>] --main=<file> [--output=<file>|-] <regex1.wasm> ...
```

Links the host main WASM with one or more regexp WASM artifacts into a single binary. **The command does not depend on the output kind** — it dispatches on `wasm_format` and runs the right tool:

| `wasm_format` | Tool | What it does |
|---|---|---|
| `module` (default) | `wasm-merge` | merges the core modules into one. Each regexp module keeps its own memory (multi-memory), renumbered by wasm-merge |
| `component` | `wac plug` | composes the components. `--main` is the **socket** (the component with the unsatisfied import); each positional is a **plug** |

A component config that ran `merge` before this dispatch existed invoked `wasm-merge` on a component binary, which Binaryen cannot parse.

**Only an embedded module can be merged.** A regexp module compiled from a config WITH `output:` imports the host's memory (`main`.`memory`) and reads its input from there; one compiled from a config WITHOUT `output:` is standalone and reads its own memory, so linked into a host it would read the wrong memory and answer wrong with no error. `merge` therefore refuses a module that does not import `main`.`memory`, naming it: add `output:` to the config it was compiled from and compile it again.

You may invoke either tool directly. For modules:

```
wasm-merge --enable-multimemory --enable-simd --enable-bulk-memory --enable-bulk-memory-opt \
  --enable-nontrapping-float-to-int \
  <main.wasm> main <regexp.wasm> <module_name> ... \
  --rename-export-conflicts -o output.wasm
```

For components:

```
wac plug --plug <regexp1.wasm> --plug <regexp2.wasm> -o output.wasm <main.wasm>
```

**Composition is not merging.** `wasm-merge` produces ONE module whose regexp code reads the host's memory directly; `wac plug` produces a component holding two instances with two memories, where each call crosses the canonical ABI and copies its `list<u8>` input. Same command, different cost model — see [component.md](component.md).

**Several regexp artifacts in one call** works for both kinds, and both need a distinct name per artifact. Regexp *modules* need **distinct `import_module` values**: `compile` records each module's `import_module` in the module, `merge` names every module by its own record (a module built before the record existed gets the config's `import_module`, else its file name), and two modules under one name are refused ("a.wasm and b.wasm are both named "m": give each config its own import_module") — each module exports the setter its stubs hand the search block to under one fixed name, and a shared module name would bind every stub's setter call to one module only. Regexp *components* are matched by their WIT interface name, `regexped:<wit_package>/matcher`, which the socket genuinely imports — so composing several requires **distinct `wit_package` values**, or `wac` cannot tell which component should satisfy which import. `wac` reports that case with the same text a genuine name mismatch gives, so `merge` checks first: it runs `wasm-tools component wit` on every plug and refuses a repeated interface by name ("plugs a.wasm and b.wasm both export regexped:pkg/matcher"). A component merge therefore needs `wasm-tools` as well as `wac`, which every component pipeline already has, since a component cannot be compiled without it.

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--config` | `regexped.yaml` | YAML config file |
| `--main` | — | Host main WASM file **(required)** |
| `--output`, `-o` | config `output` | Output WASM file; `-` writes it to stdout |

**Positional arguments:** one or more regexp WASM files (at least one required).

`--output=-` writes the merged artifact to stdout. Neither tool takes `-` for
stdout (wasm-merge would create a file named `-`), so `merge` has the tool
write a temporary file, copies it to stdout and removes it.

**Config fields:**

| Field | Notes |
|---|---|
| `output` | Required unless `--output` is given. The merge target in both formats |
| `wasm_format` | Selects the tool: `module` → wasm-merge, `component` → wac |
| `wasm_merge_path` | Optional, `module` only. A file is the tool; a directory gets `wasm-merge` appended; relative to the config file. Omitted → `wasm-merge` in $PATH |
| `wac_path` | Optional, `component` only; the same rule for `wac` |
| `wasm_tools_path` | Optional, `component` only; the same rule for `wasm-tools`, which `merge` runs on each plug before composing (see above) |
| `import_module` | Optional, `module` only; module name passed to wasm-merge; defaults to basename of the regexp WASM |
| `wit_package` | `component` only; must be DISTINCT per regexp component when composing several (see above) |

---

## Typical workflows

### Rust deployment

```bash
# 1. Generate Rust stubs
regexped generate --config=regexped.yaml

# 2. Build your Rust project to WASM
cargo build --target wasm32-wasip1 --release

# 3. Compile regexp patterns to WASM (no --main needed)
regexped compile --config=regexped.yaml

# 4. Merge into a single binary
regexped merge --config=regexped.yaml --main=target/wasm32-wasip1/release/app.wasm pattern.wasm
```

### Go deployment

```bash
# 1. Generate Go stubs
regexped generate --config=regexped.yaml

# 2. Compile regexp patterns to WASM (no --main needed)
regexped compile --config=regexped.yaml

# 3. Build your Go project to WASM
GOOS=wasip1 GOARCH=wasm go build -o app.wasm .

# 4. Merge into a single binary
regexped merge --config=regexped.yaml --main=app.wasm regexp.wasm
```

### JS / Browser / Cloudflare Worker deployment

```bash
# 1. Compile regexp patterns to WASM (standalone, no merge needed)
regexped compile --config=regexped.yaml

# 2. Generate JS/TS stub
regexped generate --config=regexped.yaml

# 3. Load the compiled WASM directly in your JS/TS code:
#    await init(await fetch('./regexps.wasm').then(r => r.arrayBuffer()));
```

See [`examples/`](../examples/) for complete self-contained projects with Makefiles.
