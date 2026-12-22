# Regexped WASM - Project Overview

## Purpose

**Regexped** is a Go-based compiler that transforms regular expression patterns into standalone WebAssembly (WASM) modules. It analyzes regexp patterns, compiles them to optimized DFA, TDFA, or Backtracking engine implementations, generates WASM bytecode, and produces language-specific stubs for integration with host applications.

The project enables embedding high-performance regexp matchers directly into WASM applications without shipping a full regexp engine, reducing binary size and improving performance predictability.

## Architecture

### High-Level Flow

```
YAML Config → Parse Patterns → Select Engine → Compile → Generate WASM → Generate Stubs → Merge Modules
     ↓              ↓               ↓              ↓           ↓              ↓              ↓
  config/      compile/        compile/       compile/    compile/       generate/       merge/
```

**Streams.** `streaming:` on a `patterns:` or `sets:` entry turns its streamable exports — a pattern's `match_func`, `find_func` and `groups_func`, every set capability — into STREAMS (`docs/streaming.md`): the input pushed in chunks, each match reported as soon as it is decided. Two ABI shapes: ONE-SHOT (`match_func`, `scan_*`, `match_*`: push scans the chunk in place, answers kept by the stub until step) and FIND (`find_func`, `groups_func`, a set's `find`: push copies into an input buffer the CALLER owns, next reads it). A streaming `groups_func` is the find automaton with capture slots carried per thread as registers (`buildStreamGroups`): a result is 8 bytes per group, `abi.StreamGroupNone` for one that took no part, positions stop at 2³² − 2; to keep a whole-input groups search beside a stream, a config puts it on an entry without `streaming:`. Automata in `compile/stream_auto.go` (a determinized Pike VM with start registers), emitters in `compile/stream_*emit*.go` and `stream_set_*.go`, component resources in `compile/component_stream.go`, stubs in `generate/*_stream.go`. In a module build the STUB holds a stream's memory and the module allocates nothing; a component holds its own. An unbounded read-past needs `unbounded_buffer:` (the per-stream cap) and keeps NOTES that keep it linear. An OVERLAPPING set's `find` streams too (`compile/stream_set_overlap.go`): one anchored automaton per member started at every byte it can begin on, starts in one state stepped as one group, each PENDING start a 16-byte node in the notes — `unbounded_buffer:` caps them when a member's match can grow without bound (a compile error without it), past it −18 `pending-starts-cap`; results come in NO order, not even per member; no `set_switch_window`.

When `cfg.Sets` is non-empty, `CompileFile` (in `compile/set_emit.go`) replaces the bare `Compile` path: per-pattern bodies are emitted as before, then one function per declared set capability is appended (bucket dispatch built from `compile/set.go`, `compile/set_emit.go`, `compile/aho_corasick.go`). A set declares any of five capabilities — `match_any`/`match_all` (anchored, whole input), `scan_any`/`scan_all` (non-anchored, take an `offset`), and `find` (the only one reporting positions and extents) — and the compiler emits only the machinery those need. A set's MEMBERS are the top-level `patterns:` it selects (`all`, or a list of names) plus bare `regexps:` of its own, private to it; `config.SetConfig.Members` is the ONE member list (compiler, stub generators and harnesses all read it), and a top-level member's id is its index in `patterns:` while a set's own regexps take ids after every top-level pattern, numbered PER SET. Two members of one set that compile to the same Go program (captures stripped, simplified) are a load error (`config.EquivalentMembers`) — at config LOAD only, like the identifier rules, so a config built in code (re2test's corpus chunks hold equivalent patterns side by side) still compiles them. `find`'s default body is per-pattern non-overlapping, matching Go `FindAllIndex`'s rule via a caller-owned gate array; `overlapping: true` selects the every-start-position enumeration instead. BOTH take a scratch descriptor — a magic word, the gate array's address, and the answer cache (`internal/abi`) — and have the SAME signature: the overlapping body records no gates and uses the array as the per-drive home of a "matches nowhere" preflight verdict, which is what retires a never-dying pattern from `validMask` and stops one overlapping call being quadratic. Batching (`compile/set_batch.go`) is requested with `hints: [batch-find]` on the set rather than declared: it adds a second entry point beside `find` that fills the caller's buffer with several consecutive positions per call, resumed through an opaque i64 cursor. BOTH entries are driven by ONE shared per-position worker, so a batching set carries one set of bucket code rather than two, and `find` forwards into it with the batch-only argument zeroed. The OVERLAPPING answer cache (`compile/set_overlap_ckpt.go`, shared half in `set_overlap_dp.go`) is read by both entries and needs no hint: an overlapping set whose shape qualifies emits the sweep whether or not it batches, and `find` becomes a wrapper so the cache can be read before the walk and the drive's work counter charged after it. It is CHECKPOINTED — linear in the input up to a 64 MiB budget and the square root of it above, where storing every answer would grow too large — and EVERY generated stub hands one over, sizing it from a sweep-column width `generate` learns by recompiling the set — LAZILY: the 48-byte header alone, its lazy word set, and the region allocated (fallibly where the language allows) only when the module asks for it with `-7` / the batch entry's reserved cursor `0xFFFFFFFB`, at the call where the drive would sweep; the component's `next` does the same. C is the one exception: its header needs no libc, so the cache is enabled only where `<stdlib.h>` can be included; a `-nostdlib` build with a sysroot on its include path passes `-DRX_SET_CACHE=0`, and a build without the cache walks unless the caller hands over a buffer of `<find>_cache_bytes(len)` bytes with `<find>_set_cache` — and likewise per-search notes and Backtracking memos, through `<func>_notes_bytes` / `<func>_set_notes` on every find, groups and set iterator. `match:`, `scan:` and `find_batch:` are RETIRED config keys and are load errors. A member that is not PROVABLY LINEAR in the set's bodies (`compile/set_split.go`) is split out to its own linear search — its start-anywhere find, or the Backtracking find where that cannot be built — behind merge wrappers, or covered by a work counter where the answer cache or a union automaton makes one enough (an overlapping set the cache serves also carries a no-cache companion, split, for drives with no usable cache; an overlapping set that splits keeps the cache for its KEPT members through an internal set, and gives each split member a PROGRAM SWEEP, `compile/program_sweep.go`); a set whose members are all provably linear compiles exactly as before. A standalone module keeps a DEFAULT search state of its own for callers that hand none over (`compile/default_search.go`). An overlapping set whose buckets the sweep cannot run over directly (literal or several buckets) is swept over a WHOLE-SET automaton of its own, when its walks can nest (arbitrarily many alive at once). See `docs/sets.md` for the user-facing contract. Set stubs are generated by `generate/set_stub.go`.

### Directory Structure

```
regexped/
├── README.md                  # Project page: features, capabilities, performance, install, usage
├── LICENSE                    # EUPL-1.2, the text verbatim (so GitHub and pkg.go.dev detect it)
├── LICENSE-EXCEPTION          # Copyright notice + the exception: regexped's OUTPUT is free of the EUPL
├── main.go                    # CLI entry point: generate, compile, merge, check, help, --version.
│                              #   Logs through internal/clilog (plain text) unless --debug.
│                              #   A command with a positional argument it does not take is a
│                              #   usage error (they were ignored: `compile other.yaml`)
├── check/
│   └── check.go               # `regexped check`: compile in memory (a component's CORE module,
│                              #   no wasm-tools), generate into a removed temp dir, nothing
│                              #   written; silent — the exit code answers — unless a report flag
│                              #   asks for the report `compile` prints (compile/report.go)
├── config/
│   ├── config.go              # YAML configuration parsing
│   ├── format.go              # wasm_format rules: what a component config may declare
│   ├── identifier.go          # Export-name shape and per-language reserved-word validation
│   ├── references.go          # Pattern references, (?&name) / (?<&name>): expanded at LOAD
│   ├── wasi.go                # The `wasi:` key (component only): 0.2 (default, p2) or 0.3.0 (p3) —
│   │                          #   under 0.3.0 every stream resource's constructor takes a stream<u8>
│   │                          #   and its push the chunk's length (one copy, the host's, straight into
│   │                          #   the stream); a load error in a module config, a warning with no stream
│   ├── streaming.go           # The `streaming:` key on a pattern or set entry (true / false / a map
│   │                          #   of settings) and its load errors: a setting that cannot act where it
│   │                          #   is written is refused, line-numbered. The derived stream export names
│   │                          #   (<f>_open/_discardable/_push/_next/_finish/_rebase) are in names.go
│   │                          #   and reserved by identifier.go for every export that CAN stream.
│   │                          #   Every stream is built: patterns and sets, every stub language,
│   │                          #   module and component (docs/streaming.md is the user contract)
│   └── names.go               # Derived names: kebab-casing, WIT package and world, module names
├── compile/
│   ├── compile.go             # Public API: Compile, CompileForced, SelectEngine, assembleModule, CmdCompile, CmdWriteDiagJSON
│   ├── selector.go            # Engine selection (TDFA vs Backtrack vs DFA vs CompiledDFA)
│   ├── engine_dfa.go          # DFA subset construction, table generation, WASM emission. The
│   │                          #   looping-state SIMD skips: byte (≤8 exits) and, in Unicode mode,
│   │                          #   whole UTF-8 characters (utf8SelfLoopExits / emitUTF8BulkSkip:
│   │                          #   Keiser-Lemire validity, stops before an invalid sequence)
│   │                          #   — a Unicode set's bucket bodies take them too (the set's mode is
│   │                          #   passed to genSuffixWASMWalkEndCtr), and a lenient alternation's
│   │                          #   anchored match walks a branch with them, tested once per 128-byte
│   │                          #   stretch (emitInlineAnchoredDFAVerifyGated; a shorter input takes
│   │                          #   the plain walk). Under prefer-match, also a loop over SOME
│   │                          #   characters — a letter class, `\p{Cyrillic}+`, per lead byte
│   │                          #   (charLoopAllowSet; emitUTF8CharLoopSkip): run only when the next
│   │                          #   byte starts a letter of the loop (charLoopGate), with a structural
│   │                          #   validity test (utf8StructOK) — a run costs about two walked
│   │                          #   letters, so ungated it cost one-letter words +84 fuel each
│   │                          #   A Unicode find over a u16 table gives an accepting run state that
│   │                          #   loops on 9-64 ASCII bytes and whose run crosses multi-byte letters
│   │                          #   (`#\pL+`) a TWIN entered after every multi-byte character, same row
│   │                          #   and accepts, no skip (splitASCIIRunStates): the ASCII skip stopped
│   │                          #   at once after every Cyrillic letter (#\pL+ 366,964 → 535,664 fuel;
│   │                          #   with the twin 383,053). Not under prefer-match
│   │                          #   MINIMIZATION is Hopcroft's (minimizeDFA → hopcroftClasses, the
│   │                          #   streams' one), no pass limit: the Moore refinement before it gave up
│   │                          #   after 256 passes, so `.{0,870}` kept 1,742 states (871 minimized),
│   │                          #   over max_dfa_states, and went to Backtracking. The byte skip's
│   │                          #   bounds exit probes the last 1-15 bytes with one masked probe
│   │                          #   (emitDominantTailExit over the streams' emitTailProbeMask):
│   │                          #   url-parse −12% to −25% fuel, an 11-byte `.+` input +3.8%
│   ├── engine_compiled_dfa.go # Compiled DFA: direct-index dispatch, literal-chain prefix
│   ├── engine_tdfa.go         # TDFA (Laurikari tagged DFA): subset construction, register ops, WASM emission
│   ├── engine_backtrack.go    # Backtracking engine: hybrid DFA+NFA, br_table dispatch, explicit stack, WASM emission.
│   │                          #   EVERY program is emitted as TWO functions: the ordinary body plus
│   │                          #   a pop-counted WORK BUDGET, and a FALLBACK body it tail-calls when
│   │                          #   the budget runs out or its frame stack overflows — same emitter,
│   │                          #   a (pc, pos) memo at EVERY Alt. Scoping the budget to empty-body
│   │                          #   loops (`^(\w*|)*c`) was tried and REFUTED by `^(aa|a)*b`, which
│   │                          #   hung with no empty-body loop at all. A stack overflow ARMS the
│   │                          #   budget to trip on the next pop — unless the stack is EMPTY (memory
│   │                          #   at max_memory at call start), when there is no pop and it tail-
│   │                          #   calls the fallback at once: it used to answer -1 there (btArmTrip).
│   │                          #   EXCEPTION: a program with a ZERO-WIDTH CYCLE (progHasZeroWidthCycle)
│   │                          #   gets no ordinary body under ANY budget, BTWorkBudgetOff included —
│   │                          #   its first function is the bare tail call. The ordinary body has NO
│   │                          #   loop guard and NO memo: without such a cycle every cycle consumes a
│   │                          #   byte, so no guard can fire. It used to carry per-loop zero-progress
│   │                          #   trackers, which only approximated Go's "drop a second arrival at
│   │                          #   (pc, pos)" and were wrong on a whole class (`(a*?)*?b` group 1 =
│   │                          #   1-2 over "aab"; 465 of 15,072 differential patterns, all with such
│   │                          #   a cycle); on every other program they were bookkeeping that could
│   │                          #   never change an answer, and were deleted (2026-09-22), with the
│   │                          #   two compile-time limits that only counted them (so a set member
│   │                          #   they made Backtracking refuse is now ADMITTED, not dropped).
│   │                          #   In a SET, a member's budget, fallback region and visited set last
│   │                          #   one HOST call (btDriveMember, bt_scratch.go), not one candidate.
│   │                          #   A program with NO Alt (progHasAlt) gets btPlan{}: no budget, no
│   │                          #   fallback, no search block — it pushes no frame, so it cannot trip
│   ├── bt_dispatch.go         # FIRST-BYTE DISPATCH at the head of an alternation chain (>= 3 arms,
│   │                          #   Go's Alt(Alt(a, b), c) flattened): one br_table on the byte to the
│   │                          #   arms it can start, frames pushed only for those, in order; inner
│   │                          #   Alts unreachable. Compact encoding (a mask, one shared push run)
│   │                          #   where per-case pushes would outnumber the arms. Fallback body too,
│   │                          #   behind the memo guard at the chain's head (inner Alts only reached
│   │                          #   through it): a zero-width-cycle program 404 → 230 fuel/byte.
│   │                          #   Charges the work budget one pop per SKIPPED arm: the budget is
│   │                          #   calibrated in plain-chain pops, and a single-arm case pushes
│   │                          #   nothing, so uncharged a loop through it went quadratic
│   │                          #   (advbench setbt5, ×3.97). WAF members 29-88% less fuel
│   ├── bt_search.go           # A Backtracking find's work budget per SEARCH, not per call: kept in
│   │                          #   the caller's per-search block (search_notes.go), so a drive whose
│   │                          #   every call burns the budget burns it ONCE. A tripped search goes
│   │                          #   straight to the fallback, whose (pc, pos) memo the STUB then
│   │                          #   allocates for the rest of the search ((len + 1) × ⌈N/8⌉, origin 0,
│   │                          #   zeroed, so all of it counts as cleared). Its marks are failures, so
│   │                          #   the rows of a REPORTED match's attempt are cleared before it returns
│   │                          #   — from the attempt's start, not the call's `from` (+22% to +45%
│   │                          #   dearer once tripped). Marks are failures on ONE text: the first call
│   │                          #   to use the memo records (ptr, len) in bt_text / bt_text_len, and a
│   │                          #   call over another (a block reused by a raw caller) clears the rows it
│   │                          #   reads first. `groups` keeps only the tripped flag. An
│   │                          #   EMBEDDED build carries a SECOND fallback body whose memo is in the
│   │                          #   host's memory (memory 0, btDyn.memoMemIdx; emitMemoTwinDispatch
│   │                          #   picks it when the block names a memo), so it keeps the memo too —
│   │                          #   a merged C drive over 32 KB 0.6 s against 24 s. In a SET: a split member's find keeps
│   │                          #   all of this in its own search block (set_split.go); a Backtracking
│   │                          #   BUCKET member keeps only its budget there (btDriveMember.blk) —
│   │                          #   its walks are bounded, so the per-host-call memo suffices.
│   │                          #   The budget is k × N per byte with k = 1 (defaultBTWorkK; was 8:
│   │                          #   normal text never came near 1, adversarial drives 41-85% cheaper).
│   │                          #   A fallback-only program (zero-width cycle) marks its search
│   │                          #   tripped itself, or it would never get the kept memo. A program
│   │                          #   that can only match at 0 (StartCond has \A) answers a search
│   │                          #   from any later position at once (btStartAnchored)
│   ├── bt_scratch.go          # The FALLBACK body's run-time memory: memo and frame stack sized from
│   │                          #   the input at call time, memory.grow when they do not fit, -2 only
│   │                          #   when memory cannot grow. Found through two globals whose meaning
│   │                          #   is settled per output kind by placeBTScratch: embedded = above the
│   │                          #   tables, component = cabi_realloc's heap top (the SAME global), and
│   │                          #   standalone = the exported `regexped:scratch_base` the HOST keeps
│   │                          #   current, 0 meaning fresh pages per call. Standalone needs a
│   │                          #   protocol because every byte above the tables is the JS/TS stubs';
│   │                          #   a second memory would have avoided it and was rejected because
│   │                          #   Safari has no multi-memory. Memo rows are whole bytes (bit = pc%8,
│   │                          #   a constant) and cleared LAZILY as the search reaches them.
│   │                          #   EVERY ordinary body's frame stack lives here too (btGrowth: 64 KB
│   │                          #   at call start, doubled when full) — nothing is reserved in the
│   │                          #   module any more; it was numAlts × 4,096 frames PER SET, 596 of a
│   │                          #   339-set WAF module's 643 MB before its first call. Inside a set the
│   │                          #   stack starts above the member memos placed in the current host call
│   │                          #   (btScratch.drive), split members' bodies included. A host call is
│   │                          #   an EPOCH every exported set entry bumps — a split set's `find`
│   │                          #   merge too, not only the kept body it may never call: a split member
│   │                          #   run without a bump took the previous call's base, over what the host
│   │                          #   had written since (4 instructions per call). A set member's
│   │                          #   body is SLOTLESS: it wrote group 0 to a table address through
│   │                          #   memory 0 — in an embedded build the HOST's (8 bytes per match)
│   ├── mandatory_lit.go       # Mandatory literal extraction (FindMandatoryLit)
│   ├── start_anywhere.go      # WHICH FIND a pattern gets. The START-ANYWHERE find (RE2's
│   │                          #   method: a forward pass over the leftmost-first DFA of
│   │                          #   `(?s:.)*?(?:pat)` finds the END, a backward pass over the
│   │                          #   reversed pattern finds the START) is linear on every input
│   │                          #   at ~29 fuel/byte (1.6-4 where the forward pass sits in a
│   │                          #   state looping on nearly every byte, which it crosses
│   │                          #   with emitDominantBulkSkip; up to 52 on input that
│   │                          #   enters and leaves that state every byte; the backward
│   │                          #   pass crosses an accepting state left on ≤ 4 bytes,
│   │                          #   `[^\n]*` reversed, 16 bytes a probe then a byte loop,
│   │                          #   emitBackRunLoops: greedy-3 late ERROR −30%); the
│   │                          #   per-position find is 1-8 on ordinary
│   │                          #   text but QUADRATIC on runs that keep an attempt alive
│   │                          #   (`a*b` over a×N). classifyFind decides at compile time:
│   │                          #   provably linear (failedWalkBound finite, both shape
│   │                          #   detectors, or litAnchorLinear) keeps today's find; a
│   │                          #   leading word-class repeat with no literal gets the new
│   │                          #   search alone; everything else gets the SWITCH — today's
│   │                          #   body plus a work counter over FAILED attempts' walks,
│   │                          #   tripping at 4 × advanced + 64 (checked BEFORE adding the
│   │                          #   current walk, so one long failed walk cannot trip it;
│   │                          #   a failed walk of <= 32 bytes is not charged at all, which
│   │                          #   took bt-find-prefix from +14.5% to +5.4% fuel; ONE such
│   │                          #   test serves the counter and the notes' waste charge,
│   │                          #   emitFailAndSwitch: −4.9%; a LEADING REPEAT CROSSING
│   │                          #   SPACES charges every failed walk, switchChargesEveryWalk:
│   │                          #   `[^\n]*ERROR` over 30 B lines 498 → 1.58 fuel/byte, JSON
│   │                          #   `[^"]*"` unchanged, 3 B lines 79 → 118) and
│   │                          #   handing over through a -3 sentinel the dispatcher consumes.
│   │                          #   A HINT never keeps today's find unswitched: a hinted body
│   │                          #   takes the counter too, and a prefer-no-match body's
│   │                          #   NEUTRAL TWIN carries its own, so the handoff between
│   │                          #   them keeps the find linear. ASSERTIONS: failedWalkBound
│   │                          #   counts an accept an assertion conditions only where the
│   │                          #   condition can hold (a walk FAILS only at a dead byte that
│   │                          #   misses it, or at EOF without an EOF accept), and the
│   │                          #   passes are CONTEXT ones — forward over the whole input
│   │                          #   from the find-from global, backward (ptr, len, end) with
│   │                          #   reverseRegexp's mirrored assertions judged against the real
│   │                          #   byte below each position, the floor included. Where the
│   │                          #   start-anywhere find cannot be built (over the limits, or
│   │                          #   an ambiguous boundary target) the switch hands over to
│   │                          #   the BACKTRACKING find (buildBTFindParts) instead. A pattern whose
│   │                          #   every match ends at the input's end (suffixOnlyFind) gets findSuffix:
│   │                          #   the backward pass alone, once, from the end
│   ├── find_from.go           # The find-from channel: a module-level mutable i32 GLOBAL
│   │                          #   carrying an exported find's `from` position to the body,
│   │                          #   the (ptr,len,from) wrapper that fronts every find, and
│   │                          #   findFromMode — whose zero value is invalid, so a find
│   │                          #   emitter that never claimed one is a BUILD failure.
│   │                          #   emitFindFromSeed takes a scanCursor, NOT a local index —
│   │                          #   see locals.go for why that distinction is load-bearing
│   ├── limits.go              # buildLimits: max_dfa_states and max_bt_instructions, carried with
│   │                          #   the pattern's MODE on resolvedPattern/Tree/Prog, so every
│   │                          #   automaton is built under them wherever it is built
│   │                          #   (dfaBuildCap = max(mode cap 2,048 / 16,384, the limit)). A
│   │                          #   flat 2,048 in the set path dropped `.{0,870}` (6,961 states)
│   ├── funcsize.go            # WebAssembly's 7,654,321-byte function cap: a module with a body
│   │                          #   over it is a compile error naming its pattern/set (codeOwners,
│   │                          #   filled by both assemblers). Only Backtracking bodies near it:
│   │                          #   86 B/instruction byte mode, 121-127 Unicode — ~89k / ~60k
│   ├── locals.go              # Binding for internal/wlocals: the WASM local allocator and
│   │                          #   the SEALED scan cursor. Emitters no longer write local
│   │                          #   indices by hand; the declaration vector is generated from
│   │                          #   the same allocation that hands out the indices, so the two
│   │                          #   cannot disagree. Allocation order is declaration order and
│   │                          #   same-type runs coalesce, which is what let the conversion
│   │                          #   be proved byte-identical
│   ├── search_notes.go        # PER-SEARCH NOTES: what keeps a DRIVE linear when each call reads
│   │                          #   past its match (`a*b|a` over a×n). A pattern whose find automaton
│   │                          #   has a CYCLE state (non-accepting, on a non-accepting cycle) gets
│   │                          #   TWO copies of its find: the ordinary one plus a waste counter in
│   │                          #   the caller's per-search BLOCK, and a MARKED copy that stops at a
│   │                          #   noted (state, position) and notes a wasted tail by re-walking it.
│   │                          #   A search ARMS at waste > 4 × progress + 64; the stub then gives it
│   │                          #   notes and the marked copy serves the rest of it. The block (layout
│   │                          #   in internal/abi) is handed over through `regexped:search`: a
│   │                          #   GLOBAL (standalone), a SETTER FUNCTION (embedded — a merged host
│   │                          #   can only call exports; measured within 1% of a 4th parameter) or
│   │                          #   the component resource itself. A pattern with no cycle state gets
│   │                          #   no notes code, byte for byte. SearchSizes gives stubs the notes
│   │                          #   size by recompiling the config, and the module checks notes_cap,
│   │                          #   so a wrong size costs speed, never memory safety.
│   │                          #   WALKER notes (start-anywhere forward pass, literal-anchored and
│   │                          #   alternation verifies) emit the marked and plain
│   │                          #   walk in ONE body, chosen at entry (emitWalkEntry). A literal body
│   │                          #   charges the bytes its walk read PAST the match end, not failed
│   │                          #   walks (emitFarCharge): charging failed walks there measured a
│   │                          #   regression on ordinary finds, and only re-read bytes are waste
│   ├── stream_emit.go         # STREAMING in WASM: a streaming match_func's ONE-SHOT exports
│   │                          #   <f>_open/_push/_finish/_rebase (whole-input match, as the plain export:
│   │                          #   the anchored automaton of stream_anchored.go, MINIMIZED (minimizeAnchored,
│   │                          #   Hopcroft to its fixpoint, no pass limit — a capped Moore left a long
│   │                          #   chain with several dead rows and no COMPLETE: a state carries the
│   │                          #   previous byte's kind even with no assertion, so `[^,\n]*` never looped
│   │                          #   on itself); 4-byte entries holding the next ROW's byte offset (no
│   │                          #   multiply per byte; the class map × 4 at ≤ 64 classes, no shift either,
│   │                          #   as in both set stream loops); push scans the chunk in place 8 bytes
│   │                          #   a turn with one dead test (the dead row loops to itself), and in a LOOP
│   │                          #   SKIP state — numbered first, `state < skipLimit` once per turn — probes 16
│   │                          #   bytes at a time to its exit set (of any size: in Unicode mode every
│   │                          #   byte ≥ 0x80 leaves `[^\n]*`; ASCII lines 8.89 → 2.66 fuel/byte,
│   │                          #   all-Cyrillic 8.89 → 10.67), a masked probe for the last 1-15 (address
│   │                          #   >= 16). Streams are optimised for chunks of 100 B and more (docs/streaming.md
│   │                          #   "Costs"). COMPLETE once dead, the end from finish). Every
│   │                          #   call takes the caller's STATE BLOCK in memory 0; the module stores no
│   │                          #   address and allocates nothing. StreamSize (SearchSize.Stream) tells a
│   │                          #   stub the block's and answer area's sizes. internal/streamstub is the
│   │                          #   harnesses' copy of what a stub does; re2test -stream drives it.
│   │                          #   stream_find_emit.go: a streaming find_func's exports <f>_open/
│   │                          #   _discardable/_push/_next/_finish/_rebase over the find automaton
│   │                          #   (actions by br_table). The state is a ROW OFFSET everywhere — walk,
│   │                          #   state block, every body (rowR): ONE table, a row = nc entries (next
│   │                          #   row's offset | action << 20; a step into an idle state roIdle), the
│   │                          #   state's info, its notes row; class map × 4; the plain walk takes 8
│   │                          #   steps a turn, leaving on an action. Separate tables and state numbers
│   │                          #   only past 1 MiB of rows, 64 classes or 4,095 actions (total fuel
│   │                          #   −6.3% on perftest finds, email-domain-find −50%, url-find +9.3%). The
│   │                          #   input buffer the STUB owns and hands to next, which answers results,
│   │                          #   NEED INPUT with the keep count, DONE, or WANT NOTES. An UNBOUNDED
│   │                          #   read-past (unbounded_buffer: the cap on kept bytes, −15 past it, checked
│   │                          #   at NEED INPUT) keeps NOTES in a ring N the stub allocates when next
│   │                          #   asks (record number = the stream's own byte count, so neither a move of
│   │                          #   I nor rebase touches N; grown in ONE request to what the re-read
│   │                          #   needs, a power of two — ×2 per request re-walked the stretch each
│   │                          #   time, n·log n — the module moving the records). A
│   │                          #   stream ARMS by the whole-input notes' judge (waste − 4 × progress > 64,
│   │                          #   waste = bytes a restart re-reads) and then walks a SECOND copy of the
│   │                          #   walk, with notes, so an unarmed one pays nothing per byte.
│   │                          #   max_input_buffer under K + 4 is a compile error (K: the bound, or the
│   │                          #   cap). `_discardable` keeps from the recorded end, a PENDING start
│   │                          #   (Unicode mode: an empty match decided up to 3 bytes later), else the
│   │                          #   read position. stream_skip.go: the IDLE SKIP — the four start states
│   │                          #   numbered first (`state < nIdle`), a SIMD probe for the EXIT set (bytes
│   │                          #   that leave idleness, ≤ 128) and the PAIR set beside it — probed only
│   │                          #   on an exit hit while the exit set's bytes are under 100 per mille of text
│   │                          #   (lazyPair, over byteFreq: `Ags` 86 lazy, `Aeg` 150 not) — a masked
│   │                          #   last probe; the walk without notes only; only where a set is sparse in
│   │                          #   text (shuftiBeatsScalar: over letters it cost url-find +2,369% →
│   │                          #   +3,525%). The walk tests `state < nIdle` ONCE around the skip
│   │                          #   (skipIfIdle). Set products get the pair too (productPairSet: only where
│   │                          #   the exit set holds a top byte or the pair set holds none).
│   │                          #   A prefix literal (2+ bytes): emitPrefixScan over I from 256 bytes pushed,
│   │                          #   stopping len − 1 before the end, the exit-set probe below 256 B (they
│   │                          #   cross there). stream_innerlit.go: an INNER literal (2-16 bytes, folded
│   │                          #   ASCII letters too) every match passes behind a BOUNDED prefix of at most
│   │                          #   `lead` bytes (`[a-zA-Z]{2,8}://` → `://`, lead 8): its first
│   │                          #   instruction dominates Match, no path to it loops. A find stream scans
│   │                          #   for it ALWAYS (no 256 B rule), resumes at max(p, hit − lead) in the
│   │                          #   idle state of the byte before, a guard local so a hit is scanned once,
│   │                          #   and with no hit walks the last lead + len − 1 bytes. Not a set find's
│   │                          #   members; a set's scan pair puts each such member in an existence
│   │                          #   product of its OWN, which scans the chunk in place. url-find on text
│   │                          #   34.79 → 2.92 fuel/byte; WAF scan_any −15% to −18% at 4-64 KiB, dense
│   │                          #   `://` +7%; a 4+ byte literal's 256 B chunks dearer (the tail walk).
│   │                          #   stream_oracle.go is the automaton's
│   │                          #   interpreter (StreamFindOracle), re2test's oracle
│   ├── match_prefix.go        # match_prefix: the whole-input prefix match_func (see the config schema)
│   ├── stream_prefix.go       # match_prefix: the STREAMING prefix match_func — the anchored find
│   │                          #   automaton's table, entries = next row | REC/REPORT/NOMATCH bits
│   ├── stream_loop_skip.go    # A find stream's LOOP SKIPS: the idle skip's method for states an
│   │                          #   ATTEMPT is alive in (`(?m)^[^\n]* ERROR [^\n]*` is never idle inside
│   │                          #   a line: 29.5 → 3.5 fuel/byte, 14.6× → 1.8× the whole-input find; a CSV
│   │                          #   row find 5.9× → 1.5×). A state has one when a set of bytes L and a
│   │                          #   table T (byte → state) exist such that from it, and from every state T
│   │                          #   names, a byte b of L leads to T[b] by a QUIET step (no action: the run
│   │                          #   moves only the position, the state then T of its last byte) or a
│   │                          #   RECORD step (only a record: crossed to the run's LAST byte, which the
│   │                          #   walk reads — its record is the run's, and `_discardable` stays exact).
│   │                          #   Read from the transition table and CHECKED against the emitted one
│   │                          #   (checkLoopSkips: a skip the table does not bear out is a build error),
│   │                          #   so no minimization is needed: states differing only by the previous
│   │                          #   byte's kind name each other in T. Where a named state disagrees, a
│   │                          #   class leaves the loop (loopOf: the space stays, `E` leaves): in byte
│   │                          #   mode the conflicts are settled TOGETHER (loopDropLight: the class
│   │                          #   whose conflicts weigh most against its own weight in text leaves
│   │                          #   first) — one at a time, the rarer class leaving, `[^ ]+;` got no skip
│   │                          #   (CSV 29.2 → 5.5 fuel/byte; 1,917 cells: 130 cheaper, 24 dearer, worst
│   │                          #   +16%, −7.9% in total); Unicode mode keeps one at a time (loopDropRarer:
│   │                          #   the weights are English text's, a multi-byte character's bytes weigh
│   │                          #   nothing and left first — `(?m)^[ -~]*провал` on Cyrillic 2.8 → 22.7).
│   │                          #   PAIR: an exit byte whose step is quiet and after which only
│   │                          #   a sparse SECOND set fails to lead back is crossed with its follower
│   │                          #   (`E` not before `R`). ENTERED from the step that arrives in such a
│   │                          #   state (sfCode.skip), not by a test of the state per byte (that cost
│   │                          #   url-find +14% with no URL in the text). Gate: exit set sparse
│   │                          #   (shuftiBeatsScalar), the state in its own loop, ≤ 32 skips (~850 B
│   │                          #   each; at 8 a CSV row of 16 columns cost 22.3 fuel/byte, at 32 11.6).
│   │                          #   NO limit on the exit set's SIZE: 128 refused loops over printable
│   │                          #   ASCII (`(?m)^[ -~]* ERROR [ -~]*` 29.5 → 3.5 fuel/byte; byte mode, 36
│   │                          #   of 1,917 cells cheaper, none dearer) and every Unicode-mode `[^\n]*`
│   │                          #   (129 exit bytes: each byte ≥ 0x80 leaves, so the skip stops at every
│   │                          #   multi-byte character — ASCII text 29 → 3.5, all-Cyrillic text 30 → 41;
│   │                          #   630 cells: half the fuel in total, 411 cheaper, 53 dearer).
│   │                          #   Plain walk only; set members run side by side take it, and a set's
│   │                          #   lockstep PRODUCT too (stream_set_find.go planLoops): the planner reads
│   │                          #   an automaton through a loopView, and a product's table gives it QUIET
│   │                          #   steps only — a product keeps no match end, so a member's record is no
│   │                          #   work of its own; a step that arrives in a loop state has an action of
│   │                          #   its own (the base action's work, then the skip — after the results
│   │                          #   buffer's test), and checkLoops checks the emitted table. Three
│   │                          #   whole-line patterns in one product 23.9 → 4.7 fuel/byte (side by side
│   │                          #   11.6); 459 set cells at 256 B / 4 KiB / 64 KiB: 249 cheaper, none
│   │                          #   dearer, −34% to −41% in total; such a set's module +2 to +33 KB.
│   │                          #   Report: "in a looping state" (a set: per product, equal loops counted,
│   │                          #   and per side member). Tests: stream_loop_skip_test.go (the emitted
│   │                          #   tables' walk with and without skips against Go, patterns and
│   │                          #   products), tools/fuzz TestStreamFindLoopSkipChunks (products with one
│   │                          #   result a call too) and TestStreamFindRecordSkipKeepsEnd
│   ├── stream_auto.go         # STREAMING automata: the find automaton — a determinized Pike VM,
│   │                          #   ordered threads, start registers, Go's FindAll restart built in, the
│   │                          #   previous byte's kind in the state; match_func is the same with one
│   │                          #   attempt (anchored). Unicode mode: a UTF-8 decoder and a PENDING start
│   │                          #   where the program's empty match could sit inside a character (uE).
│   │                          #   stream_prune.go: dominance pruning (AKIA[0-9A-Z]{16} 2,475 → 28 states);
│   │                          #   stream_readpast.go: bytes read past a match end, bounded or unbounded;
│   │                          #   stream_notes.go: the notes rows that keep an unbounded one linear;
│   │                          #   stream_lock.go: a set find member with a BOUNDED read-past as a
│   │                          #   lockstep automaton: while a recorded match waits for its decision the
│   │                          #   state also carries the search restarted at the recorded end (a list of
│   │                          #   LAYERS; a longer match drops the later ones), so nothing is re-read and
│   │                          #   an emit's end is the position less a constant. Not for an unbounded
│   │                          #   read-past or pending starts (uE). A search that records on every next
│   │                          #   byte gets no second layer (recordsAgain), so a read-past ≤ 1 member
│   │                          #   keeps one. In Unicode mode nearly every member ending in a multi-byte
│   │                          #   class reads 4 past: homoglyph −27% to −34% fuel, script-detect
│   │                          #   `scripts` −16% to −28%; 30 WAF sets −4% to −14% in total, 5 of them
│   │                          #   slower at 4 KiB chunks (worst +24% on one input: a folded member's own
│   │                          #   skips go), modules +9%;
│   │                          #   stream_product.go: those automata stepped together by one, within
│   │                          #   max_states AND streamProductMaxOps = 65,536 operations of code (4 per match
│   │                          #   written, 1 per register set): unlimited, 11 patterns passed the function
│   │                          #   size cap and 5 MB modules took wasmtime past 8 GB (real sets ≤ 17,942);
│   │                          #   stream_exist.go: the scan pair's existence automata; stream_anchored.go:
│   │                          #   match_any/match_all; stream_entry.go: an entry's automata and the
│   │                          #   streaming compile errors. stream_oracle.go is the interpreter,
│   │                          #   the oracle; REGEXPED_STREAM_CORPUS=all runs every re2test corpus
│   ├── stream_set_emit.go     # A SET's one-shot streams (scan_any/scan_all over the existence
│   │                          #   products, match_any/match_all over the anchored ones), riding a
│   │                          #   stream-only compiledPattern (patternStream.set): a 4-byte entry —
│   │                          #   next(16) | found-list index(15) << 16 | done bit 31; `_all`'s answer
│   │                          #   area cleared per call and filled bit by bit; tables SHARED between
│   │                          #   the scan pair and the anchored pair (module size was 42× without).
│   │                          #   Existence products skip idle GROUPS of states by sink mask
│   │                          #   (idleNextOff per idle state, kindOff byte → kind). scan_any over
│   │                          #   SEVERAL products walks the chunk in 4 KB STRIDES (ssStrideBytes), each
│   │                          #   product a stride before the next: a later product's match at byte
│   │                          #   100 of a 64 KB chunk no longer waits for every earlier product to
│   │                          #   read the whole chunk (−52% to −83% wall clock over 64 KB chunks; a
│   │                          #   FIRST-product match at byte 30,000 +16% to +17%); one product: the
│   │                          #   whole chunk. Every product walk takes an 8-BYTE TURN (productTurn,
│   │                          #   shared with stream_set_find.go) at its loop's top: one test a step
│   │                          #   — entry ≥u 0x10000, or (e − nIdle) ≥u 0x10000 − nIdle with an idle
│   │                          #   skip — leaving on a list/done entry (the plain step takes the byte)
│   │                          #   or a quiet step into an idle state (taken, then the skip). A naive
│   │                          #   turn, one test per 8 bytes, walked idle stretches: +9% to +72%.
│   │                          #   csv match_any/match_all 25.0 → 15.4 fuel/byte, log scans −16%
│   ├── stream_set_overlap.go  # An OVERLAPPING set's find stream: the set find's ONE sub (sfOverlapEmit;
│   │                          #   stream_set_find.go keeps the set header and exports). Per member the
│   │                          #   anchored automaton (buildStreamOverlap, start state per previous-byte
│   │                          #   kind), started where it can begin — and only where the NEXT byte keeps
│   │                          #   it alive or it records on the first: a row of start lists per (kind,
│   │                          #   byte) by the next byte, the end, or nothing pushed yet (a start that
│   │                          #   dies a byte later unseen was ~300 fuel; log set 16.1× → 4.2× the
│   │                          #   whole-input overlapping find, secrets 19.5× → 1.7×) — with a SIMD idle
│   │                          #   skip probing the stop byte AND the byte after it (pairProbe), its live
│   │                          #   starts GROUPED by state (merged by
│   │                          #   a stamp), a group's starts a circular list of 16-byte nodes in N {start,
│   │                          #   next, end, next bucket}; a free list, an emit queue drained into out.
│   │                          #   Nodes hold INTERNAL positions (reported = internal + delta), so rebase
│   │                          #   moves three words. Bounded members: N sized by the compiler; unbounded:
│   │                          #   unbounded_buffer is N's cap, −18 past it. Unicode mode: LATE members (an
│   │                          #   empty match before a continuation byte) and a UTF-8 decoder. Class maps
│   │                          #   u16 (over 64 classes a × 4 byte overflowed)
│   ├── stream_set_find.go     # A SET's find stream: lockstep PRODUCTS (bounded read-past) and
│   │                          #   SIDE-BY-SIDE members (the pattern find emitter in set mode,
│   │                          #   sfSetMode: 12-byte {id, start, end} results, its walk stopped at a
│   │                          #   window limit stored after its block, its notes one COLUMN of the
│   │                          #   set's one ring). Each automaton is six internal functions over its
│   │                          #   part of the state block; the set's next runs the one furthest behind
│   │                          #   up to the second-furthest + set_switch_window, then asks each in turn
│   │                          #   (results first; NEED INPUT with the LARGEST keep count). A product's
│   │                          #   emits resume by index when the results buffer fills mid-byte; its keep
│   │                          #   counts only LIVE members; idle tuples skip first, and its loops take
│   │                          #   LOOP SKIPS (stream_loop_skip.go). Order between members
│   │                          #   is unspecified (per member, FindAll order). A product's walk takes
│   │                          #   the 8-byte turn only after a QUIET plain step out of the idle states:
│   │                          #   at the loop's top the walk has often just left idle on a byte with an
│   │                          #   action, and log text leaves idle for 1-2 bytes (+11% to +18% fuel
│   │                          #   there; here +0.8%, a dense log-levels set −22.5%)
│   ├── component_stream.go    # Streams under wasm_format: component: a resource per streaming export
│   │                          #   (constructor, push, next for find, finish, rebase for find and
│   │                          #   match_func, dtor) over the SAME core exports; the component holds A, B,
│   │                          #   I and N (rep: @0 I, @4 I cap, @8 ilen, @12 N, @16 N cap, @20 dead,
│   │                          #   @24 A then B, then next's result area), WANT NOTES answered inside, I
│   │                          #   and N freed at DONE or an error. next allocates nothing: its area is the
│   │                          #   rep's and its list is B itself. Every result area's ok discriminant is
│   │                          #   WRITTEN (areas are reused)
│   ├── default_search.go      # The module's OWN search state, for a caller that hands none over:
│   │                          #   a STANDALONE module (not embedded, not component) keeps, per export
│   │                          #   that uses state, a default block, notes, memo and — for a set —
│   │                          #   blocks, answer cache and program-sweep part, in an AREA it grows
│   │                          #   itself (memory.grow; the scratch floor raised past it), used when the
│   │                          #   search global is 0 (the module puts it back to 0 after the call) or a
│   │                          #   set's descriptor has the plain magic / no cache. Reset unless the call
│   │                          #   CONTINUES the previous one: a pattern keeps the last answer's window
│   │                          #   [start, end + 1] (next position for batch) and (ptr, len); a set keeps
│   │                          #   the text and gate pointer and needs `from`/cursor to advance. Regions
│   │                          #   are reused and grown to max(n, 2 × cap). A set's per-block code is one
│   │                          #   LOOP per run of blocks with equal sizes (emitBlockRun): unrolled, a
│   │                          #   128-member no-cache companion's blocks cost ovl128 +33 KB. ~1-9 fuel per call for a
│   │                          #   caller that hands its own state over. Embedded builds get none: a
│   │                          #   second copy of every state-reading body measured +10% to +43% size.
│   │                          #   The notes/memo ensure runs only when the ARM EPOCH moved (or a new
│   │                          #   drive): a module-wide global (moduleGlobals.wantEpoch, standalone
│   │                          #   non-component only) every body bumps where a block arms (emitJudge)
│   │                          #   or trips (emitFindTripped, the fallback-only tail) — searchRef carries
│   │                          #   it to the notes contexts. Per block per call it was ~12 fuel: a
│   │                          #   96-member set's raw drive 718,735 → 412,766
│   ├── lit_anchor.go          # Literal-anchored find: SIMD lit scan + backward DFA to find match start.
│   │                          #   A ONE-byte inner literal only behind a leading repeat of a wide,
│   │                          #   space-free class — in Unicode mode also one holding a character above
│   │                          #   0x7F, then only on a literal byte not common in text (commonInText,
│   │                          #   oneByteInnerLiteral) — (wideLeadingRepeat: the shapes otherwise sent to
│   │                          #   start-anywhere for want of a literal), and such a find always takes
│   │                          #   the switch, charging EVERY failed candidate walk + 40
│   │                          #   (emitFindSwitchChargeEvery). u16 tables in Unicode mode only.
│   │                          #   anchorHint: a pattern's `anchor_literal:` — the split at the top-level
│   │                          #   child whose literal set IS the hint (findHintedLitAnchorPoint), the
│   │                          #   mandatory literal past earlier ones (findHintedMandatoryLit); a guard
│   │                          #   or a set packer that refuses it gets today's literal, and one verbose
│   │                          #   note says what the find's body scans for. −53% fuel, no-match URLs.
│   │                          #   litAnchorMissesLeftmost: EVERY split (hinted or not) is refused when a
│   │                          #   match's prefix can hold an earlier literal occurrence the backward walk
│   │                          #   cannot start from — the walk returns ONE start per hit, the earliest it
│   │                          #   reaches, so `x(?:a[a-z]*z|b)yy` over "xaxbyyzyy" answered [2,6) not
│   │                          #   [0,9). Exact by a search over (prefix-DFA state of x, states of x's
│   │                          #   proper suffixes); conservative (can the prefix hold the literal) with
│   │                          #   an assertion. Refuses none of the 2,898 corpus patterns with this find;
│   │                          #   the conservative check ALONE refused 87 (email-domain-find +5,132%)
│   ├── prefix_scan.go         # Shared SIMD prefix scan (EmitPrefixScan). A Unicode-mode literal that
│   │                          #   begins with a non-ASCII character is checked a whole character at a
│   │                          #   time on a first-byte hit (UTF8Text / charProbe). emitShuftiMask, the
│   │                          #   SIMD set test every prefilter and skip shares: nibble tables in
│   │                          #   general (buildShuftiPairs, at most two pairs for any set), a range
│   │                          #   compare (i8x16.sub + unsigned compare, 8 instructions per range
│   │                          #   against 16 per pair) for a set of 1-2 contiguous ranges
│   │                          #   (contiguousRanges) — up to −28.6% fuel where it sits on a hot path.
│   │                          #   Also: the PAIR probe (a prefix's two rarest bytes, byteRank ≥ 240,
│   │                          #   with ≥ 64 bytes left; a loop over POINTERS with v128.const probes, no
│   │                          #   locals: 21 instructions per 16 bytes against the hybrid's 23, so
│   │                          #   text without the first byte costs no more), the CASE-FOLDED prefix ({x, x|0x20}; UTF-8 case
│   │                          #   pairs per character), the LINE-START scan for `(?m)^…` finds
│   │                          #   (isLineStartFind), and one masked chunk for a SHORT remainder (≥ 8
│   │                          #   starts, emitShortInputProbe)
│   ├── aho_corasick.go        # Aho-Corasick automaton (set frontend, >16 literals, 512 KB table budget)
│   ├── byte_rank.go           # Packed-pair set frontend: byte-rarity ranks, two-column probe selection (<=16 literals)
│   ├── set.go                 # Set composition: analyzePattern, CompileSet, frontend selection, anchored buckets.
│   │                          #   Holds the THREE packers (binPack / compileFallback /
│   │                          #   compileAnchoredBuckets) and the ONE sparse-promotion policy they
│   │                          #   share, promoteSparseBuckets + sparsePromotion. Placement and
│   │                          #   ordering stay per-packer on purpose: the anchored one packs in
│   │                          #   DECLARATION order (a bucket's bit k must map to a stable global
│   │                          #   id) and merges with leftmost-first OFF, which is why the two
│   │                          #   packers were never merged. A member whose prefix is a bare \b or
│   │                          #   \B keeps its LITERAL bucket with a WORD GUARD (PatternInfo.wordGuard):
│   │                          #   the trivial-prefix group's mask tests the boundary between
│   │                          #   input[pos-1] and input[pos] through a 256-byte word table
│   │                          #   (set_find.go emitGroupMask). It went to a fallback bucket before:
│   │                          #   `\bkeyword\b` sets 12x-42x the fuel of plain words, now +0-0.7%
│   ├── set_emit.go            # Set WASM emission (CompileFile, the four frontend bodies: AC/Teddy/Shufti/scalar).
│   │                          #   These bodies serve `find` AND the scan pair — setFindCtx.mode picks what
│   │                          #   each records at a matching position. Scan work belongs HERE + set_find.go.
│   │                          #   Suffix tables are shared MODULE-wide (moduleGlobals.suffixShare; split
│   │                          #   members' passes, splitShare, in set_split.go): a later set — the no-cache
│   │                          #   companion, a scan copy — names an earlier identical table's address, taken
│   │                          #   only when the data emitted there is byte-identical (a trial on a globals
│   │                          #   clone, adopt()). url-guard overlapping −42%. An anchored-only set packs no
│   │                          #   scan buckets at all (diag frontend "none")
│   ├── set_find.go            # Shared per-candidate machinery for every non-anchored capability: setFindCtx,
│   │                          #   first-position drain, gate mask/jump/write-back,
│   │                          #   eligibility masks, probe recording
│   ├── startable.go           # First-byte eligibility tables: per-pattern bits of which bytes
│   │                          #   can BEGIN a match, so a fallback bucket's suffix call is skipped outright
│   ├── set_batch.go           # batching: the exported multi-position loop, the cursor layout,
│   │                          #   and the hidden per-position worker (a find body with the batch gate
│   │                          #   rule / skip parameter). Cursor field widths live in config/.
│   │                          #   ALSO the `find` WRAPPER, which both the worker and the
│   │                          #   overlapping answer cache put in front of the body: the
│   │                          #   cache has to be read before the walk and the drive's work
│   │                          #   counter charged after it, and an epilogue cannot be
│   │                          #   spliced into a body that returns from several places
│   ├── overlap_shape.go      # What a STUB GENERATOR may learn about a compiled set:
│   │                          #   the sweep column's WIDTH in cells and the bucket's pattern
│   │                          #   count, which together size the answer cache — the KEPT
│   │                          #   members' set's when the set splits a member — plus the
│   │                          #   program sweep's SweepCells / SweepRow, whose part follows
│   │                          #   the cache 8-aligned (Sizing; Offered = either). Cells and not
│   │                          #   states because the projection decides which the column holds, and
│   │                          #   a caller must not have to know. It RECOMPILES the set, so
│   │                          #   the options it builds must be the ones CompileFile builds —
│   │                          #   a shape looked up from a reduced config names a different
│   │                          #   automaton, and the region is then sized for the wrong sweep
│   ├── set_overlap_dp.go      # The overlapping answer cache's SHARED half: the trigger
│   │                          #   (at 1/16 of a sweep's per-byte cost, overlapSweepTriggerDiv:
│   │                          #   at the full cost 96 members walked two sweeps' worth first),
│   │                          #   the sweep call, its refusal-vs-ERROR split, and the
│   │                          #   block-ensure both find entries call. Only SERVING is
│   │                          #   per-entry, because `find` returns a position's TOTAL
│   │                          #   where the batch entry returns what it WROTE — which is
│   │                          #   why `find` does not forward into the batch entry.
│   │                          #   The trigger charges bytes WALKED as well as matched: the
│   │                          #   dense suffix body stamps its farthest position into a
│   │                          #   `walkEnd` global (allocated only for a sweep-capable
│   │                          #   bucket), because `(?:a*b)?` walks to EOF and matches
│   │                          #   empty, and a matched-bytes counter stayed at 0 while the
│   │                          #   drive ran quadratic. The batch entry's ENTRY sweep fires
│   │                          #   only at k == 0: walk and cache order one position's
│   │                          #   tuples differently, so an ordinal taken in one and spent
│   │                          #   in the other duplicated a tuple and dropped another.
│   │                          #   WHAT the sweep runs over (sweepSrc): a one-fallback-
│   │                          #   bucket set's own tables, or — literal or several
│   │                          #   buckets — a WHOLE-SET automaton (planWholeSetSweep):
│   │                          #   every member's full pattern merged beside the buckets
│   │                          #   the walk keeps, read by the sweep ALONE, so its answers
│   │                          #   match the walk's only where the two automata agree —
│   │                          #   hence the member refusals there (non-greedy, a deciding
│   │                          #   dominant `\b` accept) and re2test's forced-sweep leg.
│   │                          #   Past the original limits (16-bit ids, `\b`/newline
│   │                          #   channels, a column over 4,096) only where walks can
│   │                          #   NEST (dfaWalksNest: s·W = q = q·W, both walks alive —
│   │                          #   exact, by a pair search), always projected.
│   │                          #   ANY MEMBER COUNT: a row's mask is an i32 to 32 members, an
│   │                          #   i64 to 64, a bitmap of i64 words above (config.
│   │                          #   SetOverlapRowMaskBytes); past 64 the whole-set automaton is
│   │                          #   the SPARSE merge, whose accept LISTS — the \b/\B/(?m) ones
│   │                          #   included — every compile-time reader asks per pattern
│   │                          #   (overlapDPTables.midHas …). Up to 32 nothing changed. Not for a SPLIT compile: the merge wrapper
│   │                          #   calls the bucket body and never reads a cache
│   ├── set_overlap_ckpt.go    # The CHECKPOINTED cache itself: the pass that snapshots a
│   │                          #   column every `stride` positions, and the body that
│   │                          #   rebuilds one block on demand. The region is the SQUARE
│   │                          #   ROOT of the input, not linear in it, because the sweep's
│   │                          #   OUTPUT is thrown away and recomputed a block at a time;
│   │                          #   every position is swept at most TWICE, so the drive stays
│   │                          #   linear. Gated: below config.SetOverlapCacheMaxBytes the
│   │                          #   stride is the whole span, which is ONE block and is
│   │                          #   byte-for-byte the old whole-drive behaviour, so the
│   │                          #   second sweep is bought only when the region would
│   │                          #   otherwise be too large. A block holds one ROW per
│   │                          #   position (a mask plus one end per pattern) rather than
│   │                          #   tuples: `id` and `start` are the row's own coordinates.
│   │                          #   The caller writes exactly ONE header field, the stride,
│   │                          #   because the caller is what sized the allocation from it,
│   │                          #   and a header that contradicts itself is reported as -4
│   │                          #   rather than degraded to a silent walk. emitCkptSizing is
│   │                          #   the ONE in-module copy of the sizing formula (component
│   │                          #   constructor, default state, program sweep)
│   ├── program_sweep.go       # The PROGRAM SWEEP: a split member's own overlapping answers.
│   │                          #   A split member's linear search gives the LEFTMOST match from a
│   │                          #   position, so over `a`×n + `z` a non-greedy or Backtracking member
│   │                          #   re-read the tail from every start. One backward pass over the member's
│   │                          #   syntax.Prog, one column per position: res(root, p) = end of the
│   │                          #   highest-priority path, roots = start + every consuming instruction's
│   │                          #   Out. ONE column suffices because a root's value is the first item of
│   │                          #   its static CLOSURE (DFS over epsilon edges, each pc once — Go's
│   │                          #   drop-the-second-arrival rule, which also ends zero-width cycles) whose
│   │                          #   continuation succeeds; closures are precomputed per assertion context.
│   │                          #   Answers live at the END of the caller's cache region, past the cache
│   │                          #   (its last bytes, start 8-aligned down): a raw caller may write any
│   │                          #   stride, and placing it after the FORMULA's cache overwrote a larger
│   │                          #   layout's. It runs only when clear of the header stride's layout, and is
│   │                          #   checkpointed like the cache (emitCkptSizingBudget); state in the cache
│   │                          #   header's reserved words 0, 4, 32. Runs once the member's walks pass
│   │                          #   4 × len + 64 (Unicode mode: k × len + 64, k = the sweep's estimated
│   │                          #   fuel per byte in walk bytes, setWorkK). Limits: 4,096 roots per set,
│   │                          #   65,536 closure items; in Unicode mode 65,536 and 1,048,576.
│   │                          #   ONE function (emitSweepFnBody): the pass, or block j when its 4th
│   │                          #   argument is -1 - j — the column step is most of either. Not planned
│   │                          #   for the NO-CACHE companion, whose drives have no region to keep it in
│   │                          #   131,456 → 795 fuel/byte (non-greedy), 124,939 → 1,052 (Backtracking)
│   ├── set_overlap_proj.go    # The sweep COLUMN, narrowed. A cell depends on the state
│   │                          #   only through one pattern's own threads, so union states
│   │                          #   with identical per-pattern behaviour share a cell —
│   │                          #   which is what a Moore partition refinement computes from
│   │                          #   the transition table and the two accept masks the bucket
│   │                          #   already has. No NFA-SET RETENTION through the subset
│   │                          #   construction — the sketched route, and unnecessary;
│   │                          #   engine_dfa.go hands over the raw accept masks it already
│   │                          #   builds and nothing else changes there. 1.7x-3.3x fewer
│   │                          #   cells measured, and the ratio GROWS with the state count.
│   │                          #   The correctness argument is MOORE EQUIVALENCE: a cell is a
│   │                          #   function of the (mid, eof) output sequence, so equivalent
│   │                          #   states hold equal cells. It is NOT that a pattern's classes
│   │                          #   number its minimized single-pattern DFA's states — measured
│   │                          #   false, and must not be asserted.
│   │                          #   The projected STEP reads one table (overlapStepTabBytes, in
│   │                          #   set_overlap_dp.go): cell × byte class → the byte offset of the cell
│   │                          #   its representative's successor lands in, built at compile time, so
│   │                          #   no per-state loop runs per byte (−20% to −52% sweep fuel). The
│   │                          #   whole-set automaton's own tables are then unread and DROPPABLE
│   │                          #   (genSweepTables), and a 16-bit one gets a class map (sweepClasses)
│   │                          #   to narrow the step table. A column of 64+ cells keeps its update
│   │                          #   in ONE function the pass and block body call
│   │                          #   (overlapAdvanceFnMinCells): three unrolled copies were most of a
│   │                          #   wide module
│   ├── set_union_scan.go      # Start-anywhere union automaton: one pass over the whole input.
│   │                          #   Under set-level prefer-no-match, emitUnionSkip strides 32
│   │                          #   bytes at a time (16 for the last stretch, which is also what
│   │                          #   keeps the backward tail probe's window valid) through a
│   │                          #   state's self-loop run. Exact, not
│   │                          #   approximate: only NON-mid-accepting states qualify, so a run
│   │                          #   has no effect but the position, and these bodies report no
│   │                          #   position. It probes the EXIT set. The detector
│   │                          #   treats a move to an INDISTINGUISHABLE state as staying put
│   │                          #   (same rows AND same accepts): before the automaton was
│   │                          #   minimized (dfaTableFrom), without that the exit set was \w
│   │                          #   rather than [a-z] and the win halved.
│   │                          #   Serves scan_any/scan_all on literal-less sets, and PHASE 2 of the
│   │                          #   two-phase split on MIXED sets. Table layout is
│   │                          #   u8 state ids <=256 states, byte-class compressed over 32 KB.
│   │                          #   TWO accept representations, one body each: <=64 ids accumulate an
│   │                          #   i64 id bitmask; up to maxUnionScanIDs (256) each state instead
│   │                          #   carries a representative id (scan_any's whole answer) plus a
│   │                          #   bitmap row OR'd into the caller's `_all` bitmap. Past
│   │                          #   256 ids with <= 64 members: LOCAL ids (localIDs) — members
│   │                          #   numbered 0-63 inside, scan_any answers through an i32 global-id
│   │                          #   table, scan_all the out_ptr form (id space > 64), bits scattered into the
│   │                          #   caller's bitmap. Past 256 ids AND 64 members the set keeps the
│   │                          #   per-position walk, ~7x dearer.
│   │                          #   Its construction is bounded by max_union_states: 4,096 states,
│   │                          #   16,384 in Unicode mode, where 4,096 refused a 3-member `\pL`
│   │                          #   set and left scan_any 18x dearer (378 vs 20.9 fuel/byte).
│   │                          #   Both preflight predicates REQUIRE the narrow form — the preflight
│   │                          #   emitters read u64 accept tables a wide automaton does not emit.
│   │                          #   States are renumbered MID-ACCEPT-FIRST, so the per-byte "can a
│   │                          #   match end here" test is `state < midAcceptLimit` — a compare
│   │                          #   against a constant — and the accept entry is loaded only inside
│   │                          #   the branch. Shared by both scan bodies AND emitUnionAliveMask.
│   ├── set_probe.go           # Bitmask-only bucket probes (scan + anchored flavours), genAnchoredWASM.
│   │                          #   Both take the layout's RUN SKIPS (byte runs; whole characters in a
│   │                          #   Unicode-mode set, every character loop, not the layout's two): the
│   │                          #   anchored one tests its character skips once per 128-byte stretch
│   │                          #   (probeSkipStretch) at a point read on to a character boundary, and an
│   │                          #   input under a stretch takes the plain walk — tested every step, a run
│   │                          #   in a loop no skip covers paid +11.3%. The scan probe tests every byte
│   │                          #   (+2.2% on byte-mode two-letter values, accepted: a gate measured worse)
│   ├── set_caps.go            # ANCHORED bodies only (match_any/match_all) + the shared bit-recording
│   │                          #   emitters and id-space helpers. The scan pair is NOT here — see set_emit.go.
│   ├── set_split.go           # Set members that are NOT PROVABLY LINEAR in a set's bodies.
│   │                          #   A set has only two proofs, not the single pattern's four:
│   │                          #   failedWalkBound, and its own literal clause (the part after
│   │                          #   a literal bucket's literal cannot read the literal WITHOUT
│   │                          #   ACCEPTING — `union[ \t]+k00\w+` qualifies, `foo[a-z]+bar`
│   │                          #   does not). Gated `find` SPLITS the others out: each gets
│   │                          #   its own start-anywhere passes and `find` becomes a MERGE
│   │                          #   WRAPPER, kept linear by lower bounds cached in the caller's
│   │                          #   gate array (a split member's next start; the buckets' next
│   │                          #   answer, raised into every kept slot). Overlapping `find`
│   │                          #   gets the IN-CALL counter where the answer cache serves it,
│   │                          #   the split where it does not; the scan pair a counter that
│   │                          #   switches to a union automaton, the split where none can be
│   │                          #   built. A split set's scan pair is ONE union over every
│   │                          #   member when buildable. CompileSet compiles a TRIAL first
│   │                          #   (globals cloned, warnings once) to learn which is needed.
│   │                          #   A BATCHING set merges inside the shared worker (both
│   │                          #   entries reach it; gated batch_mode gates what it DELIVERED,
│   │                          #   overlapping skips the first k) and, once split, gets NO
│   │                          #   answer cache — the batch entry serves the cache without
│   │                          #   calling the worker. A split member's search is its
│   │                          #   start-anywhere find (CONTEXT passes for an assertion
│   │                          #   member) — only its BACKWARD pass, from the input's end, for a
│   │                          #   member whose every match ends there (splitMemberSuffix, the
│   │                          #   single pattern's findSuffix; full report `split_suffix`) — or,
│   │                          #   where that cannot be built, and for members
│   │                          #   past max_split_table_size (4 MB; 64 MB in Unicode mode; smallest
│   │                          #   tables first) or on a Backtracking bucket, the
│   │                          #   BACKTRACKING find — through the merge wrapper, NOT a
│   │                          #   per-candidate bucket: a bucket's visited set lasts one
│   │                          #   host call, so a drive whose other members match often
│   │                          #   re-walks it every call, while the merge's lower bound
│   │                          #   retires a member that cannot match. No count cap: the
│   │                          #   merge's per-member locals are full width (wlocals.I32W).
│   │                          #   An overlapping set the answer cache serves ALSO carries
│   │                          #   a NO-CACHE COMPANION — itself split, an internal set
│   │                          #   with `find` only — to which `find` routes a drive whose
│   │                          #   `ready` is negative (no cache, or a refused sweep; the
│   │                          #   batch entry, after a refusal, only at k == 0 — a position
│   │                          #   is finished on the path that began it), zeroing the gate array once
│   │                          #   (header ready = -2) when it switches mid-drive. A set
│   │                          #   whose members are all provably linear compiles as before.
│   │                          #   TRIGGERS: a split member whose every match begins with
│   │                          #   an ASCII literal of 2+ bytes (mandLit at offset 0), beside a
│   │                          #   kept literal member, keeps that literal in the buckets as a
│   │                          #   pseudo-member under its id (triggerPseudos; none overlapping,
│   │                          #   none where a trial packing puts it in a fallback/sparse bucket,
│   │                          #   brings a sparse counter or a scalar frontend — triggersFit).
│   │                          #   `find`: the kept answer's trigger tuple is taken out and is
│   │                          #   the member's lower bound; the first kept call is transactional
│   │                          #   and asked again with the trigger gates dead when it overflows.
│   │                          #   scan_any: the kept walk calls a hidden trigHit at the first hit
│   │                          #   (emitSetAnyIDTrig); scan_all: the bit runs the member. Unions
│   │                          #   are built without them (trigScan). Secrets set, 100 KB, no
│   │                          #   secret −13.8% fuel; scan_any, early JWT −99.3%; `eyJ ` repeated
│   │                          #   +35% / +51% (scan pair)
│   │                          #   A split member with notes keeps its OWN search block,
│   │                          #   named by the scratch descriptor's SECOND form (magic RXFB,
│   │                          #   fifth field blocks_ptr; abi.FindScratchMagicBlocks) —
│   │                          #   opt-in, because a fifth field every descriptor carried
│   │                          #   would be read from callers that write four. Only a set
│   │                          #   with such blocks accepts the magic; with the old one every
│   │                          #   member runs with no block. The merge saves and restores
│   │                          #   the search global around each member call.
│   │                          #   When ONLY the scan pair needs the split and `find` is
│   │                          #   overlapping and cache-served (scanAloneNeedsSplit), the set
│   │                          #   is compiled unsplit and its scan exports FORWARD to an
│   │                          #   internal split copy with the scan pair alone (scanComp):
│   │                          #   a split compile reads no cache, so a whole-set split made
│   │                          #   that `find` quadratic (90,441 vs 1,342 fuel/byte at 8 KB).
│   │                          #   Taken only when the two agree on the `_all` ABI.
│   │                          #   Past 64 members (splitMergeLocalMembers) the merge keeps its
│   │                          #   four per-member values in a table-memory region instead of
│   │                          #   locals: at 700 members (the RE2 corpus's whole-block sets)
│   │                          #   2,817 locals made a function Cranelift could not compile in
│   │                          #   4 GB; in memory it compiles in 282 MB.
│   │                          #   An OVERLAPPING set that splits a member compiles its KEPT members as
│   │                          #   an internal cache-served set (keptCacheSet) whose find the merge
│   │                          #   calls for the buckets' part, passing the caller's descriptor through:
│   │                          #   the drive keeps the answer cache (90,354 → 542 fuel/byte). Batching:
│   │                          #   the worker merge reads it too; a position that does not fit what is
│   │                          #   left of the buffer answers keptNoFitSentinel (-11) and the batch
│   │                          #   entry ends the call (splitting it only into an empty buffer).
│   │                          #   Split members of an overlapping set get a program sweep
│   │                          #   (program_sweep.go). scanSplitOnly retries with forceWideAll when the
│   │                          #   scan copy and the set disagree on the `_all` ABI
│   ├── set_sparse.go          # Sparse accept: per-state LISTS of pattern indices instead of a
│   │                          #   u64 mask, which is what lets ONE bucket hold more than 32
│   │                          #   patterns. Serves all three packers — shared-literal, fallback and
│   │                          #   anchored. NOTHING on the candidate path may read an i32 mask as
│   │                          #   authoritative for such a bucket (validMask, the gate pre-mask and
│   │                          #   the empty-mask group skip are all suppressed for it); the bodies
│   │                          #   apply the per-pattern gate rule themselves.
│   │                          #   Liveness cannot serve a sparse bucket, so a COUNTED one (a
│   │                          #   member whose walk can cross unboundedly many candidates —
│   │                          #   reads the literal for ever, or in a fallback bucket has a
│   │                          #   cycle and is not anchored at 0 — gated `find`, batching or
│   │                          #   not, beside split members or not) charges, per candidate
│   │                          #   whose walk ran over 32 bytes, the bytes past the farthest
│   │                          #   end it DELIVERED (`foo` beside `foo\w+` reports at every
│   │                          #   candidate and must not hide the walk); the sparse body
│   │                          #   stamps its walk end too. Past 4 × progress + 64 it answers an
│   │                          #   internal -10 and a wrapper hands the call — and the rest of
│   │                          #   the drive, the count kept in the set's search block 0 and
│   │                          #   loaded on the first CHARGE of a call — to a SPLIT COMPANION of
│   │                          #   the set compiled beside it, with those members AND the set's
│   │                          #   own split members split out. ONE wrapper per call: the
│   │                          #   sparse find wrapper, the merge wrapper, or the batch entry
│   │                          #   (sparseCounter.emitEnter / emitSparseSwitch). "Any reachable cycle" was tried first
│   │                          #   and cost a 128-member `union[ \t]+…` set 9 KB → 2.1 MB for a
│   │                          #   shape that cannot go quadratic
│   ├── component_sets.go      # The SET adapters for `wasm_format: component`: the `_all`
│   │                          #   pair's bitmask/bitmap → list-of-ids conversion (ctz-driven,
│   │                          #   so once per HIT), and the `find` RESOURCE — constructor,
│   │                          #   next, dtor. The constructor TAKES OVER the block the input
│   │                          #   was lowered into, copying it only when that block is not
│   │                          #   the per-call chain's head, and DETACHES its blocks from
│   │                          #   the allocator's per-call chain: a resource
│   │                          #   outlives the call that made it, so the dtor frees them
│   │                          #   instead — or `next`, the moment the drive ends or errors
│   │                          #   (emitSetReleaseFinished; component.go's emitPatRelease-
│   │                          #   Finished for find/groups): input, gate array, cache, notes
│   │                          #   and memos, each pointer zeroed so the dtor skips it. A JS
│   │                          #   guest never runs the finalizer that drops a forgotten
│   │                          #   handle, so a scan run to its end without a dispose held
│   │                          #   its input until the request ended (3,000 × 64 KB crashed
│   │                          #   FastEdge's 128 MiB). It also calls the IMPORTED [resource-new] builtin
│   │                          #   and returns a HANDLE — returning the representation builds
│   │                          #   fine and traps with "unknown handle index" — and that
│   │                          #   import is why a set-bearing component offsets every
│   │                          #   defined function index. The answer-cache region adds a
│   │                          #   program sweep's part whenever EACH part fits 64 MiB (the
│   │                          #   stubs' rule; the sum test left split members quadratic at
│   │                          #   5.6-16.8 MB), and `next` falls back to the cache's part alone
│   │                          #   (repCacheOnly) when the whole cannot be reserved — as the
│   │                          #   JS/TS, C and Rust stubs do; Go and AS cannot (fatal OOM)
│   ├── component.go           # Canonical-ABI adapters for `wasm_format: component`: the
│   │                          #   cabi_realloc (per-size-class FREE LISTS, not a bump
│   │                          #   pointer: a resource must outlive its call, and the
│   │                          #   canonical ABI lowers arguments BEFORE the callee runs,
│   │                          #   so a mark taken at entry cannot cover them — hence the
│   │                          #   per-call chain the post-return walks), ONE shared
│   │                          #   post-return that frees that chain, a retptr-shaped
│   │                          #   adapter for each `match`, and a constructor / `next` /
│   │                          #   dtor trio for each `find` and `groups` — those two are
│   │                          #   RESOURCES, because an iterating function would have the
│   │                          #   input copied on every step. All APPENDED after every
│   │                          #   pattern function; each resource IMPORTS one
│   │                          #   `[resource-new]` builtin, which shifts every defined index
│   │                          #   by the same amount (orderedPatternResources is the one
│   │                          #   authority for that order).
│   │                          #   Holds asmOpts, whose ZERO VALUE MEANS MODULE — which is why
│   │                          #   it is a struct and not two positional params next to the
│   │                          #   adjacent `standalone` bool. It VALIDATES: Component with no
│   │                          #   ComponentPackage is refused here rather than surfacing later
│   │                          #   as a wasm-tools complaint about the WIT
│   ├── diag.go                # Diagnostics structures (set composition diagnostics JSON)
│   ├── automata.go            # What every automaton builder shares: the walk over a program's empty
│   │                          #   instructions (progWalk — the stream automata and the program sweep;
│   │                          #   nfaEpsilonClosure has its own flags), bytes → classes by signature
│   │                          #   (byteClassesBy), strongly connected components (sccs, onCycles: the
│   │                          #   notes' cycle states, set_split's and the sweep's nesting tests)
│   ├── absence_lit.go         # Literal-existence absence prefilter for the set preflights
│   ├── alt_lit_anchor.go      # Literal-anchored find over an alternation's branches, one shared frontend
│   ├── lit_alt_ac.go          # A FIND over an alternation of plain literals (a keyword list, optionally
│   │                          #   `\b…\b`) with more than 8 distinct first bytes: an Aho-Corasick walk
│   │                          #   of the literals (the set frontend's buildAC) with a Teddy skip at the
│   │                          #   root (≤ 64 literals), keeping the earliest start and, there, the lowest
│   │                          #   alternative, stopping once no later-ending literal can start earlier.
│   │                          #   50 words 75-85 → 14-15 fuel/byte; 500 words left Backtracking: 110-125
│   │                          #   → 32. match_func/groups_func keep their engines (compilePatternBodies
│   │                          #   builds the match without the find)
│   ├── blockstack.go          # WASM branch-depth bookkeeping for hand-written emitters
│   │                          #   — the stream emitters' wbuf too: its blocks on blockStack, its
│   │                          #   locals on wlocals (newWbuf / i32L, declared by endBody, which also
│   │                          #   refuses a body ending with a block open)
│   ├── byte_rarity.go         # Byte-rarity classes: route a 17..64-byte first-byte set to Shufti or scalar;
│   │                          #   byteFreq, a byte's share of text per mille (a stream's lazy pair probe)
│   ├── class_chain_prefix.go  # Chain-start SIMD verify for `[class]{N,}` patterns — every hint
│                              #   mode (prefer-match only until 2026-11-12: neutral hex finds −40%)
│   ├── counted_chain.go       # Counted linear class-chain detection
│   ├── dominant_walk.go       # Dominant-walk-state detection for the anchored set probe, and
│   │                          #   hasNeverDyingState — a byte self-loop OR a loop over whole UTF-8
│   │                          #   characters (utf8LoopState): without the second, a Unicode overlapping
│   │                          #   set never got its "matches nowhere" preflight (1,509 vs 53 fuel/byte)
│   ├── liveness.go            # Per-state liveness for set probes: which patterns can still accept.
│   │                          #   Also the LITERAL bucket's exit (livenessCanFire): members
│   │                          #   sharing a literal walk one merged DFA, and `foo\w+` keeps it
│   │                          #   going over `foo`×N for a long-dead `foo[0-9]` — each member
│   │                          #   linear alone, the bucket not — so a bucket with a reachable
│   │                          #   cycle of states some member can no longer accept from stops
│   │                          #   once no still-wanted member can accept. Not sparse buckets.
│   │                          #   Every frontend and fallback buckets too (bucketLivenessExit),
│   │                          #   tested only when the walk ENTERS a new state, and only
│   │                          #   where no wanted member accepts (the else of the accept
│   │                          #   bits): on every byte it cost overlap-shape-3 +10.5%, on
│   │                          #   a state change +3.8%, now nothing on accepting bytes
│   ├── region.go              # Set table-region allocation: the sequential blocks CompileSet lays out
│   ├── set_anchored_union.go  # The ANCHORED union automaton serving match_any / match_all
│   ├── set_bt.go              # Backtracking as the set fallback engine for members over max_dfa_states
│   ├── tdfa_bulk_skip.go      # TDFA capture-body bulk-skip for dominant self-loop states, and
│   │                          #   (Unicode mode) for loops over whole UTF-8 characters — a GROUP of
│   │                          #   states with identical rows, the TDFA not being minimized — run from
│   │                          #   the tag-op dispatch's arms that enter the loop, so no byte outside
│   │                          #   it pays: tested on every byte it cost `(.+)=(.+)` 5%. The
│   │                          #   prefer-match letter-class loop too (emitTDFACharLoopSkip), whose
│   │                          #   arms are one per partial-letter state (262 for `\pL`): its skip
│   │                          #   is emitted ONCE after the dispatch and the arms branch to it
│   │                          #   (inline per arm it made `^(\pL+)=(\pL+)` 8.3 MB, over the
│   │                          #   function cap), and a match under 16 bytes runs a copy of the
│   │                          #   capture body without it (tdfaCaptureBodies, the capture slot's
│   │                          #   second function; the groups wrapper picks it by the match's
│   │                          #   length). A loop no ASCII byte stays in (`\p{Han}+`) learns the
│   │                          #   ops a run fires from its first character
│   ├── verbose.go             # The Reporter: the per-pattern recorders every emitter calls
│   ├── report.go              # THE --verbose REPORT: one Report struct filled by the compile that
│   │                          #   builds the module (never a re-run — the old --diag-json re-ran
│   │                          #   CompileSet and once described a NEUTRAL set for a hinted config),
│   │                          #   rendered as text or JSON, at `brief` (a line per pattern/set:
│   │                          #   exports, engine, find kind → switch target, scan kind, memory
│   │                          #   class) or `full` (everything, a set's SetDiag included). Scan
│   │                          #   kinds are recorded BY THE EMITTER that chose them
│   │                          #   (emitPrefixScan's strategyNote, the literal-chain bodies through
│   │                          #   their pattern's `report`, an assembly-time body through
│   │                          #   prefixScanParams.ReportPattern). MEMORY CEILINGS: every region
│   │                          #   that grows with the input — notes, Backtracking search memo,
│   │                          #   frame stack (one frame per Alt per position, doubled), fallback
│   │                          #   memo, answer cache (OverlapCacheShape.Sizing), input copy — as a
│   │                          #   formula and at 1 KiB/64 KiB/1 MiB/16 MiB, and with max_memory the
│   │                          #   largest input that fits per export (a binary search over the
│   │                          #   same sums). FIXED terms count but are not "growing": a no-Alt
│   │                          #   Backtracking body's stack (it pushes no frame), a set's buffers
│   │                          #   (setBufferTerms: tuples, gates, descriptor, bitmap, split members'
│   │                          #   search blocks, a component `_all` list — the JS/TS stub's or the
│   │                          #   component's), a pattern's (patternBufferTerms: groups slots, a
│   │                          #   batch-find buffer of config.PatternBatchCap, a component
│   │                          #   resource). In a component a caller region is a
│   │                          #   cabi_realloc block (componentBlock: pow2 ≥ size + 8). The answer
│   │                          #   cache is OPTIONAL — refused, the find walks — so it is not in
│   │                          #   max_input; cacheFit gives the input ranges it fits, by SEGMENT
│   │                          #   (sizingSegment: regime + checkpoint strides), since its size drops
│   │                          #   where it checkpoints and by a few bytes where a stride steps up.
│   │                          #   A set's code counts its \x00 companions. JSON `schema` is bumped
│   │                          #   only on a breaking change; TestReportSchemaFields pins the field set
│   ├── whole_capture.go       # Single-capture shortcuts: group 1 is group 0, or group 0
│   │                          #   less a plain literal prefix/suffix (`([^,]+),`, `<([^>]*)>`)
│   └── wasm.go                # WASM binary encoding primitives
├── generate/
│   ├── generate.go            # Stub generation orchestration (ResolveStubType, CmdGenerateStub)
│   ├── rust_stub.go           # Rust FFI stub generator (iterators)
│   ├── go_stub.go             # Go (wasip1) stub generator (//go:wasmimport, iter.Seq2)
│   ├── js_stub.go             # JS ES module stub generator. Each generator owns a REGION of
│                              #   memory for its lifetime (input, out area, search state), kept
│                              #   on a stack: a finished one is freed and free regions at the top
│                              #   are given back, so one never finished keeps only its own (a
│                              #   live-iterator COUNT made it keep every later one's too)
│   ├── ts_stub.go             # TypeScript ES module stub generator
│   ├── as_stub.go             # AssemblyScript stub generator
│   ├── c_stub.go              # C header stub generator (WASM imports, caller-owned scanners and arrays)
│   ├── rust_stream.go         # STREAM stubs (Rust): a `streaming:` entry's type — push / finish /
│   │                          #   step / rebase over the module's stream exports, the state block, I
│   │                          #   and N in Vecs (try_reserve; WANT NOTES resizes N), the stream errors.
│   │                          #   A field nothing reads is not emitted (held without max_memory, found /
│   │                          #   any on an `_all` stream): the stub tests build with -D warnings
│   ├── c_stream.go            # STREAM stubs (C): the same over a caller-owned struct; I and N from
│   │                          #   malloc/realloc where libc is there (RX_STREAM_ALLOC, from
│   │                          #   RX_SET_CACHE), else the caller's (<f>_set_input, <f>_set_notes —
│   │                          #   any contents: the module clears the notes it uses), which never grow.
│   │                          #   No <string.h>: __builtin_memcpy/memmove. Every C .c (c_stub.go
│   │                          #   cWeakMemset) defines a WEAK memset where neither libc nor bulk memory is
│   │                          #   there: clang turns zeroing loops into memset calls from -O2 / -Os
│   ├── go_stream.go           # STREAM stubs (Go), js_stream.go (JS and TS: regions on the stub's
│   │                          #   stack, a string push takes UTF-16 units and never half a surrogate
│   │                          #   pair, only the stream classes the config uses — tsc refuses an unused
│   │                          #   one; exports looked up once, `_mem` renewed at each find push — a call
│   │                          #   into the module may have grown memory), as_stream.go (AssemblyScript,
│   │                          #   heap.alloc; step() returns the kind, start/end/id/keep are getters:
│   │                          #   nothing allocated per step), and the COMPONENT
│   │                          #   stubs rust_component_stream.go / c_component_stream.go: the module
│   │                          #   stubs' API over the stream resources (the C header unchanged, the
│   │                          #   handle in a[0]; a find push hands over at most max_input_buffer).
│   │                          #   generate refuses a config whose compile gives no stream sizes
│   │                          #   (streamSizesProblem). generate/stream_stub_test.go builds and runs
│   │                          #   every language, both kinds, against Go, plus the memory cases
│   │                          #   (TestStreamStubMemory) and the API parity of the two kinds
│   ├── set_stub.go            # Shared set-stub helpers (patternsInSet, batchSize, hasSetExports)
│   ├── memcount.go            # max_memory in a MERGED build: the Rust/Go/C/AS stubs COUNT what
│   │                          #   their iterators hold (search block, gates, tuples, slots, a wide
│   │                          #   `_all` bitmap, notes, memo, answer cache) against max_memory, with
│   │                          #   the module's own memory at load as a constant; a take that does not
│   │                          #   fit is OUT OF MEMORY (the cache: refused, the drive walks). Emitted
│   │                          #   only when max_memory is set. Every iterator gives its bytes back
│   │                          #   when it ends — Rust Drop, Go Close(), C _free, AS free(), all
│   │                          #   mandatory — and every AS buffer is explicit (heap.alloc/heap.free)
│   ├── overflow.go            # The error sentinels' names and messages, shared by every generator,
│   │                          #   the stream errors' (streamErrors) included
│   ├── wit.go                 # WIT generator (stub_type: wit). ALSO the single source of the
│   │                          #   canonical export names compile/ stamps into its adapters, so
│   │                          #   the .wit and the core module cannot disagree about a name.
│   │                          #   The version goes after the INTERFACE name —
│   │                          #   regexped:pkg/matcher@2.3.0, NOT regexped:pkg@2.3.0/matcher;
│   │                          #   the other way round makes `component new` fail with
│   │                          #   "failed to find export of interface"
│   ├── rust_component_stub.go # Rust stub for wasm_format: component. Same PUBLIC API as the
│   │                          #   module stub (proved by diffing the two), over
│   │                          #   `wit_bindgen::generate!` with the WIT passed INLINE. The macro
│   │                          #   is unavoidable: wasm32-wasip2 refuses a hand-written
│   │                          #   #[link] import, because it needs component-type metadata only
│   │                          #   a binding generator embeds. Inline rather than a wit/ dir
│   │                          #   because the macro's `path:` resolves against the crate manifest,
│   │                          #   which regexped cannot locate from stub_file
│   ├── wit_sets.go            # The `sets` INTERFACE: a set's capabilities as WIT, the
│   │                          #   find resource, and the canonical export names for all
│   │                          #   of them. Its own error-code rather than `use
│   │                          #   matcher.{…}`, so a sets-only config exports no empty
│   │                          #   matcher interface
│   ├── rust_component_sets.go # Rust set wrappers over the WIT bindings. The find
│   │                          #   iterator keeps its `<'a>` even though the resource
│   │                          #   copied the input: the lifetime is part of the public
│   │                          #   type the module stub has
│   ├── c_component_sets.go    # C set bodies. The HEADER is the module one (shared
│   │                          #   emitters in c_stub.go), so the API is identical by
│   │                          #   construction; the scanner struct's scratch[0] carries the
│   │                          #   resource HANDLE, which is sound because the gate array
│   │                          #   is documented opaque and a component consumer has no
│   │                          #   gate array of its own
│   └── c_component_stub.go    # C stub for wasm_format: component. The HEADER is generated by
│                              #   c_stub.go unchanged, so the API is identical by construction.
│                              #   Needs NO third-party dependency — unlike Rust, C builds a plain
│                              #   core module, so `wasm-tools component embed` attaches the
│                              #   metadata afterwards. Emits a wit/ DIRECTORY (embed resolves
│                              #   deps/ only from a directory) and a cabi_realloc when a pattern
│                              #   exports groups or a set returns a list, since a returned list is allocated in the
│                              #   CONSUMER's memory
├── component/
│   ├── component.go           # Wrap: shells out to `wasm-tools component embed` then
│   │                          #   `component new`. Mirrors merge/ — same binary-resolution
│   │                          #   rule (config `wasm_tools_path:`, else $PATH)
│   └── compile.go             # CmdCompile for `wasm_format: component`. It lives HERE and not
│                              #   in compile/ because it needs generate/'s WIT, and generate/
│                              #   already imports compile/ — this package sits above both
├── merge/
│   └── merge.go               # Link: wasm-merge for modules (each must import main.memory — a
│                              #   STANDALONE module is refused, it would read its own memory),
│                              #   wac plug (after a duplicate-export pre-check) for components
├── internal/
│   ├── clilog/                # The CLI's slog handler without --debug: `regexped: <msg>` /
│   │                          #   `regexped: warning: <msg>`, each attribute on an indented line,
│   │                          #   a multi-line message as written, each record printed once (the
│   │                          #   old --diag-json and generate recompiles repeated every warning)
│   ├── abi/
│   │   └── abi.go             # The numeric return-value contract shared by compile/ and generate/
│   ├── benchshim/             # WASM shims the benchmark harnesses time exports from inside
│   ├── ownership/             # Hands a ROOT process's outputs to the owner of the directory
│   │                          #   they land in. For the Docker image: a bind-mounted project
│   │                          #   dir belongs to the host user and the kernel enforces that
│   │                          #   inside the container, so a non-root container cannot write
│   │                          #   into it AT ALL — which is why every docs/docker.md example
│   │                          #   used to carry `--user $(id -u):$(id -g)`. The image runs as
│   │                          #   root and this corrects what root produced. NO-OP unless
│   │                          #   uid 0, so an ordinary run and a `--user` run are unchanged.
│   │                          #   MkdirAll collects the missing levels BEFORE creating them:
│   │                          #   afterwards nothing distinguishes a level this call made from
│   │                          #   one already there, and a directory the USER made is not ours
│   │                          #   to re-own. They inherit the nearest PRE-EXISTING ancestor's
│   │                          #   owner, which is also the answer to the circularity in "the
│   │                          #   owner of the output directory" when that directory is one
│   │                          #   being created right now — it is root, which is the very
│   │                          #   answer the package exists to avoid. Fix() goes on the FINAL
│   │                          #   path, after any rename (a rename replaces the inode, so a
│   │                          #   staged file renamed over a user-owned one is root-owned
│   │                          #   again) and after the subprocess that wrote it: wasm-merge,
│   │                          #   wac and `wasm-tools component new` write their own output.
│   │                          #   Failure is a WARNING, never an error — Docker Desktop's
│   │                          #   macOS/Windows mounts synthesise ownership and refuse chown
│   ├── searchblock/           # The harnesses' ONE copy of what a stub does with the per-search
│   │                          #   block: layout, zero per drive, notes on arming, memo on a trip
│   ├── streamstub/            # The harnesses' ONE copy of what a stub does with a STREAM: the
│   │                          #   state block and answer area, open/push/finish/rebase, a find
│   │                          #   stream's input buffer (discardable, move, grow to the limit), its
│   │                          #   notes (WANT NOTES: a larger region, old records first) and next, what
│   │                          #   step yields; switches for the memory drives (block, input or notes
│   │                          #   moved, buffer overwritten between calls) and notes armed from the start
│   ├── tools/                 # Resolves and runs wasm-merge, wasm-tools and wac from their config keys
│   ├── wasmwatch/             # Bounds how long a single WASM call may run
│   ├── utils/
│   │   └── bytes.go           # LEB128, page alignment, WasmMemTop
│   └── wlocals/
│       └── wlocals.go         # WASM local allocation + Cursor, the scan-start local a find
│                              #   body seeds the find-from offset into. Byte-indexed locals
│                              #   stop at 127 — a raw byte above that is not a one-byte
│                              #   ULEB128 and swallows the next opcode; an emitter whose
│                              #   local count grows with its input takes I32W/I64W and
│                              #   writes every reference as ULEB128. Cursor's fields are
│                              #   unexported and the package exports no constructor, so
│                              #   `compile` can only obtain one by ALLOCATING it — naming
│                              #   some other local is not expressible. That defect (seed the
│                              #   wrong local, module validates, from == 0 answers correctly,
│                              #   `from` ignored for ever after) shipped twice before this
├── tools/
│   ├── README.md              # What each tool checks or measures, and how to run it
│   ├── advbench/              # Adversarial DRIVES: fuel per input doubling, ×2 linear / ×4
│   │                          #   quadratic; `make adversary` runs rows.go's table (see Testing);
│   │                          #   stream.go drives STREAMS (`-fn stream-<capability>`, -stream, -chunk,
│   │                          #   -ahead) through internal/streamstub — the `stream/` rows
│   ├── fuzz/                  # Correctness fuzzer and property tests: compiled WASM against Go regexp.
│   │                          #   Two GENERATOR targets build their cases from a seed (the fuzz engine
│   │                          #   supplies only the seed and the mode): FuzzLongInput — a pattern from a
│   │                          #   small realistic grammar and 17-250-byte inputs that WALK it, so runs
│   │                          #   reach the SIMD skips (byte-mutated inputs never did: four wrong-answer bugs shipped
│   │                          #   past every other target); FuzzSetRoutes — a set through every route
│   │                          #   `find` answers by, each against Go. `make fuzz-long-input` /
│   │                          #   `fuzz-set-routes`, 5 min, FUZZTIME= to extend, one worker.
│   │                          #   A fuzzing run's budgeted compiles (Unicode mode; FuzzSetRoutes in
│   │                          #   both modes) run in a COMPILE CHILD (compilechild.go) — the test
│   │                          #   binary again, one per worker, reused — KILLED past 4 s per compile
│   │                          #   or 5 s per input: a goroutine given up on kept compiling, a 36 s set
│   │                          #   compile costing 36 s of CPU. A job is the compile as data, run() the
│   │                          #   one place each kind's call is written; JSON, since gob turns a set's
│   │                          #   `Unicode: &false` into nil. A child that dies by itself is a failure.
│   │                          #   stream_test.go: FuzzStreamCuts — FuzzLongInput's generator, a pattern
│   │                          #   or a set of 1-8 (own regexps, a subset) with every stream, cut whole /
│   │                          #   1-byte / at random, rebased or not, under three settings plus
│   │                          #   results_per_call and set_switch_window at random, standalone
│   │                          #   or embedded, byte_mode: true (high bytes; Go over Latin-1) in a third
│   │                          #   of byte-mode cases, against Go (`make fuzz-stream`; jobStream carries
│   │                          #   the config as YAML — a MemorySize cannot cross JSON — and loads it
│   │                          #   with config.LoadConfig, so every load rule applies); a third of the
│   │                          #   cases also as a COMPONENT's core module (component.Core, no
│   │                          #   wasm-tools), its stream resources driven through the canonical-ABI
│   │                          #   adapters (component_stream_test.go's harness) over the random cuts,
│   │                          #   rebased or not, against the same Go answers; a setting the
│   │                          #   patterns cannot take is changed to one they can, not skipped (it was
│   │                          #   14-53% of short cases); every drive but the first with random memory
│   │                          #   switches (state block, input buffer, notes moved; the chunk
│   │                          #   overwritten) and notes armed at random, a quarter of find drives from
│   │                          #   position 0xFFFFFFF0 across 4 GiB. FuzzStreamLong: the same over 1-32 KB inputs under 32 B to
│   │                          #   8 KiB unbounded_buffer caps — the −15 past the cap checked to come only
│   │                          #   from a stream with notes, after more bytes than the cap, the results
│   │                          #   before it right (`make fuzz-stream-long`). fuzz_streaming.sh runs both
│   ├── setperf/
│   │   ├── main.go            # Cross-engine set comparison vs regex-automata (see Testing);
│   │   │                      #   drives find AND its batch entry, and cross-checks the two
│   │   └── Makefile           # run / verify / baseline / check
│   ├── re2test/
│   │   ├── main.go            # RE2 exhaustive test runner (wasmtime-based); stream.go /
│   │   │                      #   stream_find.go / stream_set.go: the -stream legs (patterns, and sets
│   │   │                      #   with --sets), every cut, 1-byte chunks, rebase, moved blocks, armed notes
│   │   ├── make_sets/         # Regenerates custom-sets.txt expectations from Go
│   │   └── Makefile           # Unpacks test data, runs tests
│   ├── perftest/
│   │   ├── main.go            # Performance benchmarks vs regex crate; stream.go: -stream-fuel (a find
│   │   │                      #   stream's drive at 64 B … 64 KB against the whole-input drive) and the
│   │   │                      #   STREAM COLUMN -stream / -compare-stream (4 KB, fuel; `make
│   │   │                      #   stream-column / baseline-stream / stream-check`, baseline on request);
│   │   │                      #   stream_sets.go: -stream-fuel-sets
│   │   └── Makefile           # Builds harnesses, runs benchmarks
│   ├── likelytest/
│   │   ├── main.go            # LikelyMode 3-way benchmark matrix (see Testing below)
│   │   └── Makefile           # Runs the matrix (`run`), the set cases only (`sets`), captures baseline
│   ├── pattest/
│   │   ├── main.go            # Single-pattern ad-hoc LikelyMode benchmarking CLI (see Testing below)
│   │   └── Makefile           # Runs against a pattern/mode/input file; example targets
│   ├── settest/
│   │   ├── main.go            # Single-SET ad-hoc hint benchmarking CLI (see Testing below);
│   │   │                      #   takes the set from a YAML config, drives any of the five
│   │   │                      #   capabilities, varies only the set-level `hints:`
│   │   └── Makefile           # Runs against a config/capability/input file; example targets
│   └── streamtest/
│       ├── main.go            # STREAMS against whole-input exports, in fuel: takes the user's YAML
│       │                      #   and an input file, measures EVERY export that can stream (an entry
│       │                      #   with `streaming:` keeps its settings, one without gets
│       │                      #   `streaming: true`), chunks 256 B to 64 KiB, the stream's answers
│       │                      #   checked against the whole-input ones. An entry that cannot stream
│       │                      #   is reported and skipped ("needs unbounded_buffer")
│       ├── variant.go         # The two configs of each entry: the YAML rewritten (streaming off
│       │                      #   everywhere / on for one entry) and read back through
│       │                      #   config.LoadConfig, so every load rule applies; then reduced to that
│       │                      #   entry (other patterns keep their place — member ids — without exports)
│       ├── drive.go           # The drives: whole-input as a stub (search block, gate array), streams
│       │                      #   through internal/streamstub
│       ├── gen.go             # -gen: the doc's inputs (log, csv, secrets, contacts, …), fixed seed
│       ├── cases/             # The configs docs/streaming_perf.md measures
│       └── Makefile           # run / inputs / doc (every table of the doc, as Markdown)
├── docker/
│   ├── Dockerfile             # The image. Runs as ROOT deliberately — see internal/ownership.
│   │                          #   The build context is THIS directory, not the repo root, so
│   │                          #   `make docker` assembles the four binaries it copies here
│   ├── .dockerignore          # …and excludes everything that is not one of those four
│   ├── arch.sh                # `[arch] [dest]`, shared by the three fetchers below:
│   ├── get_wasm_merge.sh      #   arch is amd64/arm64 (empty = this machine, or amd64
│   ├── get_wasm_tools.sh      #   when it is neither); dest is a DIRECTORY, which gets
│   └── get_wac.sh             #   the tool name appended, or the FILE to write. An
│                              #   explicit dest also skips the PATH short-circuit: a host
│                              #   binary may want a glibc the image does not carry.
│                              #   release.yml asks for `wasm-tools-arm64` and friends BY
│                              #   NAME because a multi-platform build shares ONE context
│                              #   between its per-architecture builds; ci.yml passes a
│                              #   directory, since it only wants one copy on PATH
├── docs/
│   ├── README.md              # Documentation index: every doc below, grouped
│   ├── quickstart.md          # One regexped.yaml, then its use from JS, Rust and Go (run as shown)
│   ├── cli.md                 # CLI reference: commands, flags, config schema
│   ├── rust-api.md            # Generated Rust API: function signatures, iterators
│   ├── go-api.md              # Generated Go API: wasip1 stubs, iter.Seq2, iter.Seq
│   ├── js-api.md              # Generated JavaScript API: ES module, generators
│   ├── ts-api.md              # Generated TypeScript API: typed ES module, generators
│   ├── as-api.md              # Generated AssemblyScript API
│   ├── c-api.md               # Generated C API
│   ├── component.md           # The Component Model output kind: WIT, naming, versioning, costs
│   ├── browser.md             # Browser embedding guide
│   ├── node.md                # Node.js embedding guide
│   ├── wasmtime.md            # Using regexped with wasmtime
│   ├── docker.md              # Docker usage
│   ├── engines.md             # Engine internals
│   ├── fastedge.md            # FastEdge integration
│   ├── workers.md             # Cloudflare Workers integration
│   ├── re2.md                 # RE2 test coverage
│   ├── wasm.md                # WASM interface, memory layout, table formats
│   ├── sets.md                # Set composition: five capabilities, YAML schema, gate array, output formats
│   ├── references.md          # Pattern references: (?&name), (?<&name>), what a reference ignores
│   ├── performance.md         # regexped vs the regex crate and regex-automata: averages + tables (README links)
│   ├── streaming.md           # The STREAM contract: what streams, settings, the model, the two shapes,
│   │                          #   flow control, order, positions / keep count / rebase (the caller's
│   │                          #   memory WARNING), read-past and unbounded_buffer (64 KiB advice,
│   │                          #   measured), errors per language, memory per output kind, costs
│   ├── streaming_perf.md      # What a STREAM costs against the whole-input export of the same regexp,
│   │                          #   in fuel: methodology (what is driven, what fuel leaves out — a find
│   │                          #   stream's chunk copies, the calls; results_per_call), then tables for
│   │                          #   log, CSV, secret-scanning and unbounded read-past cases over generated
│   │                          #   1 MiB inputs at chunks of 256 B to 64 KiB. Every number is
│   │                          #   `make -C tools/streamtest doc`; streaming.md "Costs" and
│   │                          #   performance.md point here instead of quoting numbers
│   ├── memory.md              # The MEMORY MODEL: merged module / standalone module / component side by
│   │                          #   side — who holds the memory, what is copied (and why a standalone
│   │                          #   module must copy: WASM cannot read a JS object), for streams too
│   ├── complexity.md          # Every mechanism against quadratic time and unbounded memory — engines,
│   │                          #   find switch, notes, Backtracking budget/memo, set split, sparse counter,
│   │                          #   answer cache, program sweep, default state, memory sizes — and what
│   │                          #   is still not linear
│   └── prefer-hints.md        # THE hints doc: the `hints:` values prefer-match /
│                              #   prefer-no-match, which pattern and SET shapes each one
│                              #   actually changes, and how to measure whether it helps
│                              #   YOUR traffic before shipping it; also "Choosing the
│                              #   anchor literal" (`anchor_literal:`, measured)
└── examples/
    ├── Makefile
    ├── browser/               # Two browser demos, served together by `make run`:
    │   ├── validate/          #   email + URL validation via JS + WASM
    │   └── homoglyph/         #   lookalike letters, invisible + bidi characters (Unicode set)
    ├── node/
    │   ├── domain-extract/    # Node.js: domain extraction via TS stub
    │   ├── sql-validator/     # Node.js: SQL validator via TS stub
    │   ├── log-accounts/      # Node.js STREAM: a log read with createReadStream, an async generator
    │   │                      #   that keeps the keep-count bytes, rebases, limits them (JS stub)
    │   └── secrets-stream/    # STREAM set find, async Rust (futures: writer and matcher tasks over a
    │                          #   bounded channel) in a wasip2 component composed with wac, run by jco
    ├── workers/               # Cloudflare Worker: credential scanner edge API
    ├── fastedge/
    │   ├── validate/          # FastEdge CDN app: email, URL, XSS validation via regexped WASM stubs
    │   ├── url-guard/         # FastEdge: OWASP URL attack detection
    │   ├── script-detect/     # FastEdge wasi:http component: scripts by letters, narrowed to the
    │   │                      #   European alphabets they fit (Unicode sets)
    │   ├── ua-parser/         # FastEdge wasi:http component in GO (componentize-go, Go 1.27.1+):
    │   │                      #   User-Agent → browser/OS/device/bot; NO regexped Go stub — the app
    │   │                      #   calls bindings componentize-go generates from the component's .wit
    │   └── secret-redact/     # FastEdge JS app (FastEdge JS SDK `--component`): masks secrets in
    │                          #   origin responses with one set `find`; tested under fastedge-run
    └── wasmtime/
        ├── rust/
        │   ├── url-validate/  # DFA anchored match: validate HTTP(S) URLs, regexp built from references (Rust)
        │   ├── secrets/       # DFA find: scan text for GitHub/JWT/AWS secrets (Rust)
        │   ├── secret-scanner/ # native Rust host embedding a set, as a module and as a component;
        │   │                  #   its raw-ABI route carries the STABILITY note (the raw ABI may change)
        │   └── stream-errors/ # STREAM find_func, one synchronous loop over stdin (Rust, wasip3, a
        │                      #   `wasi: 0.3.0` component composed with wac)
        ├── go/
        │   ├── csv/           # TDFA named_groups: parse and validate CSV (Go)
        │   ├── csv-stream/    # the same as a STREAM: a writer goroutine, an example-side channel
        │   │                  #   helper owning the stream, rebase and a kept-bytes limit
        │   ├── secrets-gate/  # a set's scan_any as a one-shot STREAM: reader and scanner
        │   │                  #   goroutines, main cancels the reader at the first secret
        │   ├── sql-injection/ # Backtracking: SQL injection detection (Go)
        │   └── secret-scanner/ # a set: multi-pattern secret detection (Go)
        ├── c/
        │   └── url-parts/     # TDFA named_groups: parse URLs into components (C)
        └── as/                # AssemblyScript wasmtime examples, among them find-email/
                               #   (named groups) and inject-scanner/ (two sets)
```

## Components

### 1. Configuration (`config/`)

**File:** `config.go`

Parses YAML configuration files. Schema:

```yaml
wasm_merge_path: "tools"            # optional; a FILE is the tool, a DIRECTORY gets `wasm-merge` appended;
                                     #   relative to the config file, `~`/`~/dir` expand. Omitted → $PATH.
                                     #   No env var is read (internal/tools.Resolve)
output:        "merged.wasm"         # output path for merge command; overridable with -o/--output
wasm_file:     "regexps.wasm"        # output path for compile command; overridable with -o/--output
import_module: "mymod"               # the WASM import-module name — a WIRE string, and the
                                     #   default for the four source-identifier keys below
rust_module:   "mymod"               # optional; Rust `pub mod` name.  Default import_module
go_package:    "mymod"               # optional; Go `package` name.    Default import_module
wit_package:   "my-mod"              # optional; WIT package name.     Default kebab(import_module)
wit_world:     "my-mod"              # optional; WIT world name.       Default wit_package
wasm_format:   module | component    # optional; default module. `component` emits a Component
                                     #   Model component + sibling .wit and forces standalone
                                     #   memory. `sets:` ARE supported: `_all` lifts to
                                     #   a list of ids and `find` to a WIT resource; only
                                     #   `hints: [batch-find]` on a set is refused. NO CLI flag —
                                     #   `generate` must make the same choice, and a flag lets the
                                     #   two diverge.
wit_version:   "2.3.0"               # optional, component only. UNSET MEANS NO VERSION; the value
                                     #   lands in every export name, so adding/removing/changing
                                     #   it renames every export and breaks consumers, once, loudly
wasi:          0.2                   # optional, component only: 0.2 (default, p2) or 0.3.0 (p3). 0.3.0
                                     #   changes the STREAMING resources alone: constructor(data:
                                     #   stream<u8>), push(len) — the stub starts a write from the caller's
                                     #   bytes, the component reads what it takes (stream-read built-ins
                                     #   imported after every [resource-new], compile/component_stream.go),
                                     #   then the stub cancels the rest. One copy where 0.2 makes two (find);
                                     #   faster from ~768 B chunks (docs/component.md). A push reads at most
                                     #   abi.StreamPieceBytes (64 MiB; a larger read traps a host — wasmtime 52
                                     #   above 128 MiB): a find push takes at most that, the stubs send a
                                     #   one-shot chunk in pieces of it (C/Rust position check on the WHOLE
                                     #   chunk first); a raw one-shot push reads len, unchecked (documented).
                                     #   Every refusal is tested BEFORE the read (a refused push reads nothing);
                                     #   a read answering DROPPED is kept in the rep (rep + 4 past the stream
                                     #   handle) and every later push of bytes answers input-closed (WIT
                                     #   case 9, 10 beside pending-starts-cap) without reading again —
                                     #   a host traps on that. NO stub names input-closed: a stub keeps the
                                     #   writer, so only a raw-WIT caller can get it (the 0.3.0 Rust and C
                                     #   stubs map the case to StreamFinished / RX_ERR_STREAM_FINISHED).
                                     #   push is a plain `func`: a stream the HOST writes (stdin's) is NOT
                                     #   supported — see "Output kinds" for why. A config built
                                     #   in code takes p3/p2 too (WasiP3 reads the alias); any other value is
                                     #   refused by compile, generate, check and component.Core before
                                     #   any work (BuildConfig.CheckWasi). A failed wasm-tools run on a 0.3.0
                                     #   streaming config adds a hint naming wasm-tools 1.258.0 (1.215.0
                                     #   cannot encode stream<u8>). --verbose full: "(input: stream<u8>)"
                                     #   on each stream line, JSON `input`. The layout check
                                     #   (streamLayoutBytes) counts the rep's 0.3.0 tail. Load error in a module
wasm_tools_path: "tools"            # optional; the same rule for wasm-tools
wac_path:      "tools"               # optional; the same rule for wac. The merge tool
                                     #   for wasm_format: component — `merge` dispatches on the format
stub_file:     "src/stubs.rs"        # stub output file; extension determines type: .rs, .js, .ts, .go, .h
stub_type:     "rust"                # optional; overrides extension inference: rust, js, ts, go, c, as
max_dfa_states: 1024                 # optional; max states of ANY DFA/TDFA — a single pattern's, a set
                                     #   member's, a set bucket's — before falling back to Backtracking
                                     #   (default 1024; 16384 in Unicode mode, where one `\pL` costs ~290
                                     #   states). A written 0 = always Backtracking (config.Limit decodes it
                                     #   to -1); unset = default; negative = load error. Every automaton is
                                     #   BUILT up to max(mode cap 2,048 / 16,384, it) — the limits travel with
                                     #   the pattern (compile/limits.go). `max_fallback_states:` is RETIRED
max_tdfa_regs:  32                   # optional; max TDFA registers before falling back (default 32).
                                     #   config.Count: a whole number >= 1; 0, negative, fraction, string
                                     #   are line-numbered load errors (as for max_union_states)
max_bt_instructions: 20000           # optional; max Backtracking program, in instructions. 0 = never
                                     #   Backtracking (a pattern or member that needs it fails to compile)
max_set_bucket_size: 2MB             # optional; one set bucket's table (default 128 B per max_dfa_states
                                     #   state); the bucket pre-filter follows it
max_split_table_size: 64MB           # optional; TOTAL start-anywhere tables of one set's split members
                                     #   (default 4 MB; 64 MB for a Unicode-mode set)
max_union_states: 4096               # optional; max states while BUILDING a set's union automata (scan pair
                                     #   and anchored pair), counted before minimization (default 4096;
                                     #   16384 for a Unicode-mode set, SetSpec.maxUnionStates). Past it the
                                     #   set takes a slower route, never a wrong answer
max_memory:     100MB                # optional; declared as the module memory's MAXIMUM, so the engine
                                     #   refuses every grow past it. Unset = no cap. KB/MB/GB = powers of
                                     #   1,000, KiB/MiB/GiB = 1,024, any case, fractions ok; bare = bytes;
                                     #   rounded DOWN to 64 KiB pages; >4 GiB → 4 GiB with a warning.
                                     #   Counts tables, JS/TS input buffers and search working memory; a
                                     #   search past it answers -2, a JS input that alone does not fit
                                     #   throws RangeError, static size over it is a compile error.
                                     #   `compile` WARNS when the module carries Backtracking code and
                                     #   none is set (WarnUnboundedMemory; Reporter.Backtracking is the
                                     #   fallback-scratch globals' existence, which every route sets),
                                     #   and once per streaming find with unbounded_buffer
                                     #   With Backtracking code, a cap below static + 1 page (+1 more
                                     #   standalone) is a compile error: every Backtracking call would -2
max_regexp_size: 4MiB                # optional; the most bytes any regexp may take once its references
                                     #   expand (default 1 MiB, config.DefaultMaxRegexpSize); sizes as
                                     #   max_memory, no page rounding. Checked BEFORE the text is built
                                     #   (references.go), so a doubling chain fails at once
# A REGEXP is a bare expression; a PATTERN is a regexp plus optional metadata.
# `regexps:` / `pattern:` were the old names of `patterns:` / `regexp:` and are
# load errors now (strict decoding).
patterns:                            # optional when every regexp lives in a set's regexps:
  - regexp: '(?<scheme>https?)://(?<host>[^/:?#]+)...'   # required
    name: url                        # optional; selects it from a set's patterns: list, and lets
                                     #   another regexp use it as (?&url) / (?<&url>) (references)

    # All func fields are optional; an entry with only 'regexp' is silently skipped.
    # Each func name becomes the WASM export name AND the generated function name.
    match_func:        "url_match"         # anchored match → Result<Option<usize>> / number|null (JS)
    find_func:         "url_find"          # non-anchored find → FindIter / generator (JS)
    groups_func:       "url_groups"        # captures, searched from an offset (not anchored) → GroupsIter / generator (JS)
    match_prefix:      true                # optional; match_func answers the match FROM THE FIRST BYTE that may end
                                           #   before the input's end (Go's FindIndex of \A(?:p)), same shape. Whole
                                           #   input: compile/match_prefix.go, the find of \A(?:p) from 0 behind an
                                           #   i32.wrap_i64 export that runs it with NO search block (the global
                                           #   saved, zeroed, restored; no default state): a match is one call per
                                           #   text, and a block kept across calls or left by a finished iterator
                                           #   gave wrong answers, hangs and traps. A `\Q` left open is closed
                                           #   before the wrap. Streaming: compile/stream_prefix.go, the anchored
                                           #   streamAuto — push answers once DECIDED, an undecided push writes the
                                           #   KEEP COUNT (rebase's floor; StreamSize.Prefix tells the stubs, whose
                                           #   NEED INPUT carries it; WIT push → variant prefix-push). Load error
                                           #   without match_func on the entry
    anchor_literal:    "/api/v1/"          # optional; the top-level literal the find scans for instead of
                                           #   the first one (compile/lit_anchor.go anchorHint): taken by the
                                           #   literal-anchored find and the mandatory literal (a set's bucket
                                           #   literal), or reported by --verbose and not taken — the module is
                                           #   then the unhinted one. Load error with no find/groups, and in
                                           #   no set with find/scan_any/scan_all (match_any/match_all scan nothing)
    byte_mode:         false               # optional; runes 0x80-0xFF mean those BYTES
 # `named_groups_func:` is RETIRED and is a load error. It was
    # never a separate capability — both stubs called the SAME WASM export — so
    # `groups_func` carries names too, through generated index constants plus
    # `<func>_index` / `<func>_names` (an `<func>_indices` object in JS/TS).

sets:
  - name: secrets
    find: scan_secrets                 # and/or match_any, match_all, scan_any, scan_all
    patterns: [url]                    # "all" (every top-level pattern) or names
    regexps: ['xox[bp]-[0-9]+']        # bare regexps private to this set
    emit_name_map: true                # this set's own lookup: secrets_pattern_name / SecretsPatternName /
                                       #   secretsPatternName / rx_secrets_pattern_name — "" for an unnamed
                                       #   pattern or an inline regexp
```

**`byte_mode:` and the unsupported-rune gate.** In BYTE mode — `.` consumes one byte, classes are byte classes, `\b` is ASCII — a rune above U+007F has no byte to be. A pattern naming one asks for UNICODE mode instead (`compile/utf8_lower.go`: `resolvePattern` decides a pattern's mode once and the program is lowered to UTF-8 byte ranges; a SET has one mode for all its members, `resolveSetMode`, and in Unicode mode keeps no match or empty match inside a character at four sites — the per-position walk's candidate skip, the answer cache's sweep, the program sweep's rows and the split merge's search position — all keyed off `setStartNeeds`, since only an EMPTY match can sit inside a character). In byte mode — `byte_mode: true`, `unicode: false`, or a harness's `CompileOptions.ForceByteMode` — `compile/compile.go`'s `unsupportedRune` rejects a rune past the limit, with a message that names it (and points at `byte_mode: true` for one up to U+00FF); a rune above U+00FF is rejected under `byte_mode` too, with a message that does not suggest a flag which cannot help. `byte_mode: true` moves the limit to 0xFF and declares those runes to mean exactly those bytes, which is a capability that did not exist before 2026-09-01 (`[\x80-\xff]+` was rejected outright). A literal carrying them is extracted like an ASCII one (`literalBytes`, `compile/mandatory_lit.go`); until 2026-10-12 every literal extractor refused a rune above 0x7F in byte mode, so such a set walked a fallback bucket and such a pattern lost its literal-anchored find. The gate sits at the TOP of `compilePattern`, before any fast path — `compile()` alone missed the lit-chain family, lit-anchor and the alternation shapes, so acceptability would have depended on which emitter a pattern qualified for — and it therefore covers SET members too, since `CompileFile` calls `compilePattern` for every entry.

TWO things stay byte-semantic by declaration, because no rule separates them from ordinary ASCII patterns: `.`/negated classes consume one byte, and case folding stays inside the byte range. The second one is not obvious: Go's parser expands `(?i)` over a class EAGERLY, so `(?i:[a-z])` arrives carrying U+017F and U+212A — runes manufactured from its own ASCII `s` and `k`. A rune above the limit is therefore tolerated when it is a SimpleFold partner of an ASCII rune the same instruction names — also when the parser merged two such runes into one range (U+212A..U+212B under byte_mode), and also as a HOLE: Go complements a class after expanding `(?i)`, so `(?i)[^a-z]` and `(?i)\W` arrive with their tail cut at exactly those runes, and a hole whose whole fold orbit is left out is an artifact too (`[^ſ]`, which keeps `s`, is not). A rune the pattern WRITES is never an artifact: `[sSſ]`, `[^sSſ]` and `(?i)[sſ]` compile to the same instructions as `(?i)s` / `(?i)[^s]`, so the gate also reads the SOURCE text (`writtenFoldRunes`: literal characters, `\x{…}` and octal escapes, `\Q…\E`) and withdraws the tolerance for those runes — and refuses a written rune even where the program does not name it, since Go stores a folded LITERAL as the lowest rune of its orbit (`(?i)ſ` is `S` with FoldCase, `(?i)` + Kelvin sign is `K`): until 2026-11-12 such a pattern compiled in byte mode and never matched the character written. Not the parse tree's `FoldCase` flag: Go merges `[0-9]|(?i)k` into one class carrying only one sub's flags, which would refuse a pattern that wrote nothing above ASCII. Until 2026-10-03 the holes were refused, and nothing saw it: the RE2 corpus has no `(?i)` pattern, re2test counted the refusal as a skip, and `tools/fuzz` skipped whatever the gate itself refused — both now judge a pattern by the runes it NAMES. Without that tolerance the gate rejects `(?i:[a-z]+)` and `(?i)^\s*SELECT\b`: measured over all four corpora, 8 rows of working, tested patterns. `CompileOptions.Unicode` and `CompileOptions.ForceByteMode` are how a caller (every harness, and `CompileForced`) states a pattern's mode instead of letting `resolvePattern` decide it.

**References (`config/references.go`).** A regexp — top-level or a set's own — may use a NAMED top-level pattern: `(?&name)` inserts its `regexp:` as `(?:…)`, `(?<&name>)` as `(?<name>…)`; Go's parser rejects both spellings, so no existing regexp changes meaning, and text Go reads otherwise (`[...]`, `\Q…\E`, after `\`) is never one. `config.ExpandReferences` rewrites them in `LoadConfig` BEFORE every other check, so compile, generate and merge see only expanded text, and a pattern written with references compiles to the module the hand-expanded one does (`TestReferencesCompileByteIdentical`); a config built in code calls it itself. The entry keeps what was written and the pieces used (`PatternEntry.Expanded`, `SetConfig.Expansions`; `Written()`, and `DisplayName()` / `Owner()` — the name, else the written text — name it in every message). Only the referenced `regexp:` is used — its mode keys, hints and `_func`s are ignored, the USING pattern's mode decides (its keys, or the guess over the expanded text). A reference takes no body; a name is `[A-Za-z0-9_]+`; a cycle is an error; each piece parses on its own first so its syntax error names it and its users; a piece's own groups come along, a duplicate name names the references (`captureNameProblems`); a byte-gate refusal caused by a piece's text names the piece (`pieceWithRune`, `patternError`). A piece is an ordinary top-level pattern, so `patterns: all` holds it. `compile --verbose` prints `expanded:` under such a pattern, and lists a set's own regexps with the patterns (`SetConfig.InlineEntry`, `<set>: regexps[<i>]`), through the per-pattern step a no-`_func` entry takes, which emits no code. Named groups are documented as `(?<name>…)`; Python's `(?P<name>…)` stays accepted — regexped accepts every spelling Go accepts. See `docs/references.md`.

Setting `groups_func` triggers capture-tracking compilation (TDFA or Backtracking engine).
A `groups_func` on a pattern with no capture group that can take part in a match (`a*`, `(?:(a){0})b`) is REFUSED — at config load (`config.PatternEntry.GroupsWithoutCaptures`), by `compile` (`compile.ErrNoCaptureGroup`) and by `generate` — because it used to compile to a module with no groups export while every stub called one.
Setting only `match_func` and/or `find_func` strips captures from the pattern before compilation.
An entry with no `_func` fields is valid — no WASM file is compiled and no stub is generated for it.

### 2. Compilation (`compile/`)

#### `compile.go` — Public API

- `Compile(patterns, tableBase, standalone)` — compile all patterns to a single WASM module
- `CompileForced(patterns, tableBase, standalone, forceEngine)` — like `Compile` but forces a specific engine for capture paths
- `SelectEngine(pattern, opts)` — returns engine type without compiling
- `stripCaptures(re)` — removes capture groups from parsed regexp tree
- `CmdCompile(cfg, output)` — CLI entry point; auto-selects standalone vs embedded based on `cfg.Output`: no `output` field → standalone (single memory, for JS/TS direct load); `output` field present → embedded (imports memory from `"main"`, for merge with Rust/Go/C host)

`compilePattern` dispatches based on which `_func` fields are set:
- `groups_func` → TDFA (with fallback to Backtracking if not TDFA-eligible)
- `find_func` only → DFA find mode
- `match_func` only → DFA anchored mode
- no `_func` fields → returns nil (skipped silently)

#### `selector.go` — Engine Selection

Two-phase decision in `selectBestEngine`:

**Phase 1 — capture groups present:**
- Try **TDFA** if: no non-greedy quantifiers + no `(?m:^)`/`(?m:$)` and no end-of-text `$`/`\z` (`hasLineAnchors`) + no word boundaries + no ambiguous alternations + TDFA state count ≤ MaxDFAStates (default 1024) + register count ≤ MaxTDFARegs (default 32)
- Fall back to **Backtracking** otherwise

**Phase 2 — no capture groups:**
- Always **DFA**; `LeftmostFirst` mode is enabled when the pattern has user alternations (`|`) or nested quantifiers (required for correct RE2/Perl semantics)
- Promoted to **CompiledDFA** via `maybeCompiledDFA` when estimated state count ≤ 256

TDFA eligibility checked by `selectBestEngine`: `hasNonGreedyQuantifiers`, `hasLineAnchors`, `hasWordBoundary`, `hasAmbiguousCaptures`.

#### `engine_dfa.go` — DFA Engine

**Subset construction (`newDFA`):**
- NFA bytecode (`syntax.Prog`) → DFA via epsilon closure + transition computation
- `epsilonClosure` with LeftmostFirst priority ordering (highest-priority NFA state wins)
- `immediateAccepting` states for correct non-greedy quantifier semantics
- Word boundary support via `prevWasWord` context bit — doubles state space, two mid-start states (`midStart`, `midStartWord`)

**Table generation (`dfaTableFrom`):**
- u8 state IDs when ≤ 256 states; u16 otherwise
- `computeByteClasses` — equivalence class compression (reduces table size when many bytes have identical transitions)
- `wordCharTable` — 256-byte lookup for `\w` characters, stored in data segment

**WASM emission (`genWASM`):**
- Embedded mode: imports `"main"` memory as `memory[0]` (input), declares own memory for DFA tables (`memory[1]` after merge); standalone mode: declares and exports own memory as `memory[0]`
- Exports the configured `match_func` name `(ptr i32, len i32) → i32` or `find_func` name `(ptr i32, len i32, from i32) → i64`. The find export is a
  thin WRAPPER (`compile/find_from.go`): the body keeps its `(ptr, len)` signature — hundreds of hardcoded local indices depend on it — and receives
  `from` through a module-level mutable global. `ptr`/`len` always describe the WHOLE input, so `\b`, `\B` and `(?m:^)` at the search start are judged
 against the real preceding byte instead of a slice edge
- DFA execution loop in WASM structured control flow (`block`/`loop`/`br_table`)
- Calls `EmitPrefixScan` for fast-skip prologue in find mode

**Find mode:**
- Non-anchored scan: tries each start position
- Returns packed `(start << 32 | end)` as i64, or -1

#### `prefix_scan.go` — Shared SIMD Prefix Scan

`EmitPrefixScan(b, params)` emits the fast-skip prologue for find mode. Used by `engine_dfa.go`.

Strategies (chosen at compile time based on pattern):
1. **2-byte Teddy** — if literal prefix has ≥ 2 bytes: T1_lo/T1_hi nibble tables check byte[k] and byte[k+1] simultaneously, near-zero false positives
2. **1-byte Teddy** — if prefix has 1 byte but multiple first-byte candidates: T_lo/T_hi nibble tables
3. **Multi-eq SIMD** — if first-byte set is small: i8x16.eq + bitmask for each candidate
4. **Scalar** — fallback for patterns with many possible first bytes

Uses WASM SIMD (simd128): `v128.load`, `i8x16.splat`, `i8x16.swizzle`, `i8x16.eq`, `i8x16.bitmask`, `v128.and`.

#### `engine_tdfa.go` — TDFA Engine

**Algorithm:** Laurikari's tagged DFA. Each DFA state carries a set of tag operations on transitions that update WASM locals (registers) recording capture slot positions.

**Key types:**
- `captureOp{open bool, group int}` — records an open or close event; used during NFA→DFA construction
- `tdfaState` — DFA state with tag operations per outgoing transition
- `tagOp / regOp` — compiled register operations (set-to-pos or copy)

**Construction (`newTDFA`):**
- `tdfaEpsCapOps(prog, fromPC, visited)` — follows epsilon transitions, collecting `captureOp` records
- `tdfaEpsCapOpsTo(prog, fromPC, targetPC, visited)` — targeted epsilon walk to a specific byte-consuming PC
- `getOrAddState` — shared sentinel optimization: reuses existing sentinel states per tagIdx
- `minimizeTDFARegisters` — liveness-based graph coloring to minimize WASM local count

**WASM emission (`appendTDFACodeEntry`):**
- Function signature: `(ptr i32, len i32, out_ptr i32) → i32`
- Tag operations emitted per state as `br_table` dispatch
- `emitTDFATagOps` — majority-group optimization: minority transitions explicit, majority ops unconditional
- `emitTDFAWriteCaptures` — writes final slot values to `out_ptr` at match acceptance

**State limit:** default 1024, configurable via `CompileOptions.MaxDFAStates` / `resolveMaxDFAStates(opts)`. **Register limit:** default 32, configurable via `CompileOptions.MaxTDFARegs` / `resolveMaxTDFARegs(opts)`.

#### `wasm.go` — WASM Encoding

- `appendSection(out, id, content)` — encodes a WASM section with LEB128 size
- `appendDataSegment(out, offset, data)` — active data segment at fixed memory offset

### 3. Code Generation (`generate/`)

**Every generated file opens with two comment lines** (`generate/generate.go`, `lineCommentHeader` / `blockCommentHeader` — every generator and the WIT writers use them): `Auto-generated by regexped. Do not edit.` and the licence notice that the file may be used under terms of the user's choice (`LICENSE-EXCEPTION`), so the permission travels with the file, as Bison's does in its skeletons.

**WASM export names = func names.** The value of `match_func`, `find_func` or `groups_func` is used directly as the WASM export name. This ensures unique export names in merged WASMs.

**Every generated symbol keeps the config's own casing**. Go's PascalCase transform is gone — `match_func: url_match` yields `func url_match`, and if that leaves it unexported in a library package the generator warns once rather than renaming it. Symbols DERIVED from a func name follow its style too (`url_groups` → `url_groups_index`, `urlGroups` → `urlGroupsIndex`); symbols with no user name to inherit — `Span`, `SetMatch`, the error type, C's `rx_match_t`, `rx_group_t` and `rx_set_match_t` — keep their language's convention and can be prefixed with the optional `namespace:` key so two stubs can share one package. A name the user chose is never prefixed, and neither are the symbols a set's NAME derives (`<SET>_PATTERN_COUNT`, `<SET>_ID_SPACE`, `rx_<set>_scanner_t`, the `emit_name_map` lookup `<set>_pattern_name` — `config.SetPatternNameFunc`), so two stubs sharing a package need distinct set names — the user's responsibility.

Because those values are also interpolated verbatim into generated source, `config.ValidateConfig` (`config/identifier.go`, called from `LoadConfig`) rejects any that is not `^[A-Za-z_][A-Za-z0-9_]*$` or is a reserved word in the language `stub_type` generates — `match` for Rust, since the Rust generator emits `pub fn <func>` for the public wrapper — plus WIT's keywords for a component config or `stub_type: wit`. The check runs on the config-file path only, not inside `Compile`/`CompileFile`, so the internal harnesses (`tools/re2test`, `perftest`, `likelytest`, `pattest`, `settest`, `tools/fuzz`) keep their bare `match`/`find`/`groups` names. See `docs/cli.md` "Export-name rules".

**Rust stubs** (`generate/rust_stub.go`):

| Field | WASM export | Generated function | Rust type |
|---|---|---|---|
| `match_func` | `<func>` | `<func>(input)` | `Result<Option<usize>>` |
| `find_func` | `<func>` | `<func>(input, offset)` | `<Func>Iter` — yields `Result<(usize, usize)>` |
| `groups_func` | `<func>` | `<func>(input, offset)` | `<Func>Iter` — yields `Result<Vec<Option<Span>>>` |


All FFI declarations use `ffi_<func>` internally with `#[link_name = "<func>"]` to avoid collision with the public Rust wrapper of the same name. Iterators advance past zero-length matches by one byte.

All entries are wrapped in a single `pub mod <rust_module> { }` block (`rust_module` defaults to `import_module`; they are separate keys because the wire name may be a Rust keyword or carry an underscore).

**Go stubs** (`generate/go_stub.go`):

Generated as a `//go:build wasip1` file using `//go:wasmimport` declarations. Requires Go 1.23+.
Function names are the config values VERBATIM; FFI shims use the `ffi_` prefix.

| Field | Generated function | Go type |
|---|---|---|
| `match_func` | `<func>(input []byte)` | `(end uint, ok bool, err error)` |
| `find_func` | `<func>(input []byte, offset uint)` | `*<func>Iter` — `Matches() iter.Seq2[uint, uint]`, `Err() error` |
| `groups_func` | `<func>(input []byte, offset uint)` | `*<func>Iter` — `Matches() iter.Seq[[]Span]`, `Err() error` |


**JS stubs** (`generate/js_stub.go`):

Generated as a single ES module. `init()` takes the WASM bytes (or a compiled `WebAssembly.Module`) and must be awaited first; it exports:

| Field | JS export | Returns |
|---|---|---|
| `match_func` | `function <func>(input)` | `number \| null` — the end position, or null; throws on Backtracking overflow |
| `find_func` | `function* <func>(input)` | generator of `[start, end]` |
| `groups_func` | `function* <func>(input)` | generator of `Array<[start,end]\|null>` |


Input `string` or `Uint8Array`. Each generator copies its input into a region of its own, held until it finishes (a `finally` frees it); the docs' first-match idiom is `const [first] = find(text)`, which closes the generator — `find(text).next().value` does not.

**C stubs** (`generate/c_stub.go`):

Generated as a single `#pragma once` header plus a `.c`. No libc or sysroot required; uses `__attribute__((import_module(...), import_name(...)))`. Iterators and output arrays are CALLER-owned — no static state — so two scans can be in flight.

| Field | Generated API |
|---|---|
| `match_func` | `<func>(input, len)` → `ptrdiff_t` (end pos, `-1`, or `RX_ERR_OUT_OF_MEMORY`) |
| `find_func` | `<func>_init(iter, …)` + `<func>_next(iter, &match)` — caller-owned iterator |
| `groups_func` | `<func>_init(iter, …)` + `<func>_next(iter, groups)` — fills the caller's `rx_group_t[]` |


### 4. WASM Merging (`merge/`)

**File:** `merge.go`

`CmdMerge` DISPATCHES ON `wasm_format` — the command a user runs does not depend
on the output kind — and each arm is a thin wrapper around one external tool,
resolved identically by `internal/tools.Resolve` (the config's `*_path` key, else
`$PATH`; no environment variable is read).

`module` → `mergeModules`, `wasm-merge`, after refusing any regexp module that does not import the host's memory as `main`.`memory` (`utils.ImportsMemory`): a STANDALONE module (config without `output:`) reads its own memory, and merged it answered -1 where the answer was 5:

```
wasm-merge --enable-multimemory --enable-simd --enable-bulk-memory --enable-bulk-memory-opt \
  --enable-nontrapping-float-to-int \
  <main.wasm> main <regex1.wasm> <module1> ... \
  --rename-export-conflicts -o output
```

Main module is listed first so it keeps `memory[0]` in the merged output; regexp modules follow and get renumbered to `memory[1]` and above by wasm-merge.

`component` → `composeComponents`, `wac`, after a `wasm-tools component wit`
pre-check of every plug that refuses two plugs exporting the same interface by
name (wac's own message for it is the one a genuine mismatch gives):

```
wac plug --plug <regex1.wasm> ... -o output <main.wasm>
```

`--main` is the SOCKET (the component with the unsatisfied import); every
positional is a PLUG, and `--plug` repeats, so several compose in one call. See
"Output kinds" below for the `wit_package`-uniqueness asymmetry this creates, and
`merge/merge_test.go` for its gate.

### 5. Utilities (`internal/utils/`)

**File:** `bytes.go`

- `AppendULEB128` / `DecodeULEB128` — unsigned LEB128
- `AppendSLEB128` / `DecodeSLEB128` — signed LEB128
- `PageAlign(n)` — rounds up to 64KB boundary
- `WasmMemTop(path)` — scans WASM data segments and globals to find the highest used address

## Testing

### RE2 exhaustive test (`tools/re2test/`)

```bash
make re2test     # from repo root
# or
make test        # from tools/re2test/
```

Test data is unpacked from `$GOROOT/src/regexp/testdata/re2-exhaustive.txt.bz2`.

**Current results (exhaustive, match+find):** ~4.94M passing, 0 failures, ~781K skipped
- DFA: ~334K, Compiled DFA: ~4.6M
- Skipped: rows needing Unicode mode (270K — the Unicode targets below check them), unsupported `\C` syntax (511K)

**Current results (adjusted, with --validate-groups):** ~1.88M passing, 0 failures
- DFA: ~360K, Compiled DFA: ~1.2M, TDFA: ~41K, Backtracking: ~267K

Each pattern is compiled and tested for:
- Col 0: anchored match (DFA/Compiled DFA for non-capture, TDFA/Backtracking for captures with --validate-groups)
- Col 1: non-anchored find (LeftmostFirst DFA)
- Col 5: non-anchored find with captures (with --validate-groups)

**All matches, not just the first (`--all-matches`, on by default in the
`exhaustive` target).** `re2-exhaustive.txt` carries four columns, so col4 —
every match — is absent for all ~9.5M of its rows and only the FIRST match of
each is checked. A pattern whose first match is right and whose later matches
are wrong passed. That is half of why `\b` could skip every boundary whose
preceding byte was a word character: a bare `\b` matches at position 0, which
was always found, and the defect lived entirely in the matches after it. The
flag synthesises col4 from a Go oracle for rows that lack one — 4.9M rows, for
about 40% more wall time. No twin is needed for ASCII input, where Go's rune
semantics already coincide with byte semantics. Under `-unicode` the flag
serves non-ASCII input too, where it is valid UTF-8 (`goAllMatchesCol`): the
engine reads characters as Go does. Until 2026-12-07 such a row got no column
in Unicode mode, so only its first match was checked.

**High-byte inputs (`make -C tools/re2test high-bytes`, in `make test`)**
un-skips the ~259K corpus rows whose INPUT carries a byte above 0x7F. Every
other target skips them, because the expectation columns are RE2's and RE2
decodes UTF-8 while this is a byte engine — for `.` and a negated class the two
legitimately disagree (`.` over the two bytes of U+0080: RE2 says [0,2), a byte
engine correctly says [0,1)). This target replaces the columns with a Go oracle
run on an ASCII TWIN of the input: each distinct high byte is swapped for an
ASCII byte falling inside exactly the same rune ranges of the pattern, so the
engine cannot tell the two inputs apart, and the swap is BYTE-for-byte so every
offset is preserved. `tools/re2test/highbytes.go` carries the argument; the
substitute pool is control characters because a high byte is outside every
positive ASCII class, and picking letters instead made `\w` match a twin of
`±` — the oracle lying rather than the engine failing.

Without this the corpus is blind to high bytes, which is how TWO real bugs
survived it: Backtracking truncating every rune range at 0x7F (so
`<([^>]+)>` lost any match over input carrying such a byte), and `\b` skipping
every boundary whose preceding byte was a word character.

**Set mode (`make setcaps` / `make sets`)** drives EVERY capability over
the corpus, not just gated `find`: the anchored
pair, the scan pair at many `offset` values, `find` and its batch entry in both the
gated and `overlapping: true` configurations at capacities 1 and P, `find`
through an under-sized buffer (`out_cap = 0` and the transactional-overflow
rule), and every capability at `offset > len`. Expectations are computed
LIVE from Go via a whole-input probe `\A(?s:.{p})(?:pat)` — which gives
the pattern its real left context, so `\b`/`(?m:^)` judge actual neighbours —
and are cross-checked against col4 wherever the corpus has one, so neither
oracle silently replaces the other.

Four knobs supply what the corpus cannot. The RE2 suite has only **27 blocks of
132..7020 patterns**, so `--set-chunk` splits a block into sets of a chosen
size (crossing packed-pair ≤16 / Teddy ≤64 / AC >16 / wide `_all` >64 from
below) and `--set-shuffle` permutes first, so a set holds unrelated patterns
rather than variations of one generator family. `--set-subset` makes the set
select a NAMED SUBSET instead of `patterns: all` — the only configuration in
which `PATTERN_COUNT` and `ID_SPACE` differ, which is a memory-safety hazard
rather than a wrong answer. `--set-profiles` compiles each chunk under
several capability configurations, because the compiler emits only the
machinery the declared capabilities need — an anchored-only set emits no
literal frontend at all.

Two scales: **`make setcaps`** samples (`--sample`), at **22,244,845 checks**
over its ten runs, and is in `make test`; **`make setcaps-exhaustive`** is the
same coverage over every chunk. **Current: 0 failures.**

**`make setcaps-likely`** is the same corpus under a non-neutral set-level
hint (`--likelymatch` / `--likelynomatch`, which reach the set path as
`hints:`), and it is in `make test` too. It exists because `setcaps` runs
entirely NEUTRAL: until it was added, every hint-gated set emitter — the
Shufti self-loop channels in bucket suffix bodies, the union scan's SIMD
stride, the widened Shufti band, the counted-chain packer split, the forced-Shufti
frontend — had **no correctness gate at all**. It compiles genuinely
different bodies from the ones `setcaps` checks, at 10,435,992 checks over
its six runs / 0 failures.

**`make setcaps-unicode`** (`tools/re2test`'s `sets-unicode`, in `make test`)
is the same sweep with every set in UNICODE mode: the oracle's probe counts
Go's tokens, so no match — empty ones included — may start inside a
character, over the corpus's non-ASCII blocks, `custom-sets.txt` and
`custom-sets-unicode.txt` (Go-regenerated blocks of the shapes whose empty
matches could land inside one, over 2- to 4-byte characters and invalid input):
40,329,659 checks over its ten runs, 0 failures (its `--set-bt=1` run counts 8 chunk compiles refused under the forced limit, a member fitting no engine).

**`make -C tools/re2test unicode-all` / `unicode-groups` / `custom-unicode`**
(outside `make test`) run Unicode mode over what `unicode` skips: with
`-unicode-all` every block is compiled in Unicode mode, the all-ASCII ones too —
their answers are byte mode's, their code (lowered classes, the engine chosen
for the lowered program) Unicode mode's. 12,453,639 rows; the capture-adjusted
corpus with `--validate-groups` 3,757,680 (TDFA 179,928, Backtracking 488,376);
`custom-tests.txt` 8,658 — 0 failures. A row on input that is not valid UTF-8,
for a pattern that can match U+FFFD, is skipped in Unicode mode (`skipGoFFFD`):
Go-derived columns are wrong there by design. `make -C tools/fuzz seed-unicode`
replays the Unicode-seeded fuzz targets' corpora with `-unicode` — the set
targets seeded with pairs of the same shapes (`unicodeSetSeeds`);
`fuzz-unicode` / `fuzz-unicode-groups` / `fuzz-unicode-set` fuzz them.
**`make -C tools/re2test custom-tests-unicode`** (outside `make test`, in
`unicode-ext`) is the single-pattern counterpart for what the ASCII corpora
cannot reach: `custom-tests-unicode.txt`, patterns written for Unicode mode
(`\p{..}`, non-ASCII literals and ranges, `(?i)` orbits, counted `.`, empty
matches and assertions beside multi-byte characters, captures, long runs for
the character skips, every kind of invalid sequence) whose rows are Go's
answers without U+FFFD, REWRITTEN by `go run ./make_adjusted -unicode-regen
custom-tests-unicode.txt` and judged with `-unicode-oracle` over thirteen
legs (every byte-mode mode): 1,290,387 checks, 0 failures. Each Unicode-only
runtime path was broken on purpose once and a leg of it or `sets-unicode`
failed every time. `make unicode` judges a `\B` row over non-ASCII input
wherever RE2's columns equal Go's (2,359 of 2,696) and skips only the 337
where RE2's `\B` holds between two bytes of one character.
`make -C tools/re2test unicode-ext` adds every byte-mode MODE in Unicode mode
(hints, forced Backtracking, fallback-only, armed notes, sets over the whole
corpus) and `unicode-variants`: the adjusted corpus over Unicode variants of
its strings (2- to 4-byte characters, a stray 0xFF, a cut sequence), every
column computed by Go without U+FFFD (`make_adjusted -unicode-variants`, read
with `-unicode-oracle`): 14,597,031 checks per leg; sets over the whole corpus
20,362,084, under the hints 11,883,952 — 0 failures throughout. `tools/fuzz`'s
`TestUnicodeModeOutputKinds` runs one Unicode config as a standalone module, an
embedded one and a component.

`custom-sets.txt` adds hand-picked blocks whose expectations are REGENERATED
from Go (`go run ./make_sets custom-sets.txt`) rather than hand-maintained,
which keeps them an independent oracle rather than a transcript of engine
output. Its blocks include permanent regressions alongside other hand-picked shapes.

**`make -C tools/re2test set-batch`** is the older single-set-per-block shape, kept because it is the only
configuration that compiles sets of several thousand patterns: ONE set per
corpus block, gated `find` and then its batch entry at a buffer capacity of ONE,
so every multi-match position splits and the corpus becomes a check of the
resume path (delivered-tuple gating when gated, the `skip` parameter when
overlapping).

A set NEVER compiles without a member it selected, in any capability: a member
no engine takes (DFA over `max_dfa_states` AND Backtracking program over
`max_bt_instructions`) is a compile error, `compile.ErrSetMemberFitsNoEngine`,
naming both limits — for the anchored pair too, whose packing gives a member
whose anchored DFA is over the limits a Backtracking probe over the whole
input (whole-input acceptance, run after the DFA part; the full report's
`anchored_backtracking`), which moves the set's `_all` pair to the out_ptr
form. Until 2026-10-12 that member was dropped from `match_any`/`match_all`
with a warning and re2test excluded it. Any drop warning now FAILS the chunk;
`custom-sets-unicode.txt`'s `UniMemberOverOldBuildCap` (`.{0,870}`: 6,961
states, 21,752 instructions, built under a fixed 2,048 and dropped) is the
regression. An entry with `groups_func` is a member too (captures stripped for
the set); the old diagnostics' `capture_bearing*` fields and
`state_limit_dropped` are gone (nothing writes them any more).

**Backtracking `-2` and the fallback body.** A Backtracking call answering
`-2` ("the engine gave up, answer unknown") is its own skip category,
`Backtracking overflow (-2, answer unknown)`, and each such row is printed —
the first 50 per run, all under `-v`. It used to be invisible on the groups
path, where every negative result was folded into "no match", so a `-2` on a
no-match row PASSED. `--bt-fallback-always` compiles every Backtracking program
with its memoised FALLBACK body answering every call alone
(`compile.BTWorkBudgetForceFallback`) and makes any `-2` a failure, sets
included. That body otherwise answers every call only for a program with a
zero-width cycle, which gets no ordinary body; for any other program it runs
only after a work budget trips or a fast body's stack cannot grow,
which the corpus reaches a handful of times. Its memory is sized at call time, so the corpus and benchmark harnesses
(re2test, perftest, likelytest, pattest, settest, setperf) and `tools/fuzz`'s run
helpers set a standalone module's exported `regexped:scratch_base` global to the
first byte above what they write; left at 0, as the fuzz package's
single-purpose tests leave it, every call that reaches the fallback takes fresh
pages — still the right answer, but a run under the flag would grow memory on
every Backtracking call. `RE2TEST_FLAGS` is appended to every re2test
invocation in the Makefile, so the whole suite runs that way with
`make re2test RE2TEST_FLAGS=--bt-fallback-always` — 0 failures and 0 `-2`s,
the same as the default run. `tools/fuzz`'s `FuzzGroupsBothBodies`
(`make -C tools/fuzz seed-bodies`) is the fuzzing counterpart: fast body alone,
fallback alone and the two together, each against Go.

**Both copies of a find with notes (`make -C tools/re2test notes-armed`, in
`make test`).** Every other target hands each drive a fresh per-search block,
the way a generated stub does, and no corpus row re-reads enough to ARM it — so
they check the ORDINARY copy only. `--search-block=armed` hands every drive a
block armed before its first call, so the MARKED copy answers every call and its
notes carry across the calls of each drive. A wrong note is a MISSED match,
silently; this is the gate that would see it. The run prints how many drives
carried a block and how many were given notes or a Backtracking memo, and FAILS
when an armed run gave none — notes normally, a memo under `--force-backtrack`,
whose legs trip every Backtracking find and capture body from the first call —
so a vacuous pass is an error. A `--likelymatch` leg covers the hinted bodies'
notes. `--search-block=off` leaves the
search global at 0 (no counter, no notes). `tools/fuzz`'s `TestFindFrom*` and
`FuzzFindIteration` run all three modes.

### Streams (`make -C tools/re2test stream …`, in `make test`)

`-stream` compiles every corpus pattern's match_func, find_func and (with
captures) groups_func again as
STREAMING entries and drives them through `internal/streamstub` — the whole
input, every cut into two chunks, 1-byte chunks, empty chunks, the state block
moved and the caller's buffer overwritten between calls, rebase at every push
and near the 4 GiB limit, notes ARMED from the first byte (the streaming
notes-armed leg), the misuse answers — against the interpreter oracle and Go.
A find stream's matches are judged TWICE: by the interpreter of its own
automaton, and by the row's every-match column (the corpus's, the high-byte
twin's, or Go's FindAll under `--all-matches`, which the stream targets pass)
— the interpreter shares the automaton's construction, so alone it cannot see
an error in it. The run prints how many rows had the column.
A groups stream's second judge is Go's FindAllSubmatchIndex (the row's
every-match column, extents only, where Go cannot state the groups: invalid
UTF-8 in Unicode mode). `stream`: 5,205,664 rows per leg (groups 334,152);
`stream-unicode`: 5,205,327 rows and the Unicode variants' 5,636,520 (groups
334,152 and 2,004,912); `stream-custom`; `setcaps-stream` /
`setcaps-unicode-stream` (`--sets -stream`, every set chunk as one streaming
set with all five capabilities): 9,287 and 9,133 rows — 0 failures. CI runs
each target as its own step, in four jobs after the build job and only on a
push to main: the whole-input targets and the stream targets, each in byte mode
and in Unicode mode (one job with all of them no longer fits the 6-hour limit). `tools/fuzz` `FuzzStreamCuts` (`make fuzz-stream`)
and `FuzzStreamLong` (`make fuzz-stream-long`; `fuzz_streaming.sh` runs both)
fuzz the same against Go; `generate/stream_stub_test.go` builds and runs
every language's stub, both output kinds; `tools/advbench`'s `stream/` rows
keep every drive linear.

### The find-from invariant (`tools/fuzz/single_pattern_test.go`)

```bash
go test ./tools/fuzz -run TestFindFrom
```

Drives `find` at EVERY start position over a shape corpus, against an oracle
built from whole-input anchored probes (`\A(?s:.{s})(?:pat)` — the same
technique re2test's set mode uses, so left-context assertions see the real
preceding byte). Three tests: the invariant itself (`find(I, f)` is the
leftmost match starting at or after `f`, never before it), the host-iteration
property (the stub advance rule `off += (end - off) or 1` must terminate — a
returned start before `from` sends it backwards, which is a hang rather than a
wrong answer), and a coverage check that the corpus still reaches at least ten
distinct find bodies, fingerprinted by their locals declarations.

The naive oracle is WRONG and wrongly failed two shapes when this was written:
`FindAllStringIndex` reports non-overlapping matches from a left-to-right scan,
so it never reports `[15,28)` for `[a-z]+@example\.com` over
`"...bb@example.com..."` — but a find starting at 15 must.

Two more `tools/fuzz` tests pin properties nothing else covers.
`TestByteModeLengthsAcrossEmitters` drives `byte_mode` finds at each shape's
SHORTEST matching input, which is the only length at which an over-estimated
minimum length shows; its oracle is an ISOMORPHISM, mapping the high byte to an
ASCII stand-in Go's `regexp` can run, since Go cannot express byte mode.
`TestBatchGroupsAbsoluteSlotsSurviveAGroupsCall` calls the batch groups export
before AND after an ordinary `groups()` call and requires the two to agree —
the two wrappers drive the same capture body, and a channel one of them sets
and the other does not is invisible on a fresh instance.

The multi-global merge check in the same package is HAND-RUN and skips without
its two flags:

```bash
go test ./tools/fuzz -run TestMergedTwoGlobals \
    -args -mergeglobals-std=<std.wasm> -mergeglobals-merged=<merged.wasm>
```

It compares ANSWERS rather than global indices, because a wrong renumbering by
`wasm-merge` still validates and simply reads the wrong variable.

### Byte-identical fixtures (`compile/testdata/byteident/`)

```bash
make byteident   # from repo root
```

Forty-six single-pattern configs, one per code path (the `unicode_` ones in
Unicode mode), plus thirty-two SET configs spanning four frontends, both
accept representations, all five capabilities and Unicode mode — each checked in with the exact bytes it compiles to and
compared byte for byte. This is the regression
net for any change that touches a shared emitter: single-pattern output is
supposed to be unaffected by set work, and byte identity is
the only evidence strong enough for "unaffected". See the README there before
adding a path.

### Performance benchmarks (`tools/perftest/`)

```bash
make perftest   # from repo root
# or
make run        # from tools/perftest/
```

Benchmarks regexped vs regex crate (via wasmtime), showing per-pattern ns/op and speedup factor.
Harnesses must be pre-built with `make harnesses` if changed.

**`--sets` rows are timed INSIDE wasm since 2026-09-26** (`benchshim.BuildSetFind`),
as the regex crate side and every single-pattern row always were. Before, the
regexped set drive was timed from Go, one wasmtime call per matching position at
~3.5 µs each, so a match-dense row measured the crossing: log-levels-dense read
0.16× and reads 11.3× now. Set timings from before that date are not comparable
with later ones, and `baseline_sets_time.txt` needs re-capturing.

### Cross-engine set benchmarks (`tools/setperf/`)

```bash
make setperf         # from repo root — the full matrix
make setperf-check   # exact fuel + module-size gate
# or, from tools/setperf/:
make verify          # cross-engine correctness against regex-automata
```

Compares every set capability against **`regex-automata`** — the layer
underneath the `regex` crate's facade, which maps onto the set API almost
one-to-one (`Input::span` IS the `from` parameter, `PatternSet` is our bitmask
plus ids, `MatchKind::LeftmostFirst` is its default). `perftest --sets`
compares against `RegexSet` plus a per-pattern rescan, which is a fair model of
what a `regex` user would write but an unfair model of the engine.

Separate from perftest because perftest's committed baselines are the standing
regression signal for everything else; the methodology is copied deliberately.
`--verify` runs both engines over the same inputs and is a third independent
implementation to check against.

**Fuel is exact within an engine and indicative ACROSS engines** — it counts
WASM instructions, and Rust→WASM codegen differs structurally from our
hand-emitted WASM. Track the ratio, never a single absolute number.

**A third classchain corpus was ADDED 2026-09-01: `no-match exit-sparse
100KB`** (`corpusExitSparse`, 100 KB with no lowercase byte). It exists because
the board could not see `prefer-no-match` at all: classchain is the only
literal-less family and so the only one reaching the union scan, but its two
existing corpora are both DENSE in the exit set `[a-z]`, so `emitUnionSkip`
probed and never skipped and every hinted row reported only the stride's guard
cost. The new row measures −75% to −77.5% on the scan pair, reproducing
likelytest's −74% independently; the guard-cost rows remain, so the board now
shows both sides of the trade. `assertExitSparse` hard-errors unless the corpus
matches no pattern in the family AND stays under 1% lowercase — the no-match
counterpart of `sampleNeedles`' default arm. **It adds 16 rows, so the
committed fuel/size baselines are short until `make baseline` is re-run.**

**Two corpus fixes have invalidated cross-date comparisons.**

The `sharedsuffix-32` and `diverse-32` "sparse" corpora matched NOTHING until
2026-08-30: sharedsuffix's needle was `kw000abc` against
`kw000(?:alpha|beta|gamma)`, and diverse had no `sampleNeedles` arm at all and
fell through to the literal `"xy"`. Both rows were second no-match corpora
under a "sparse" label, and sharedsuffix's suffix-TABLE path — the only one in
the matrix — was never measured. `sampleNeedles`' `default:` arm is now a hard
error, since three incidents have now shared that one cause.

**The classchain corpus fix of 2026-08-28 rebaselined this tool.**
`sampleNeedles` had no arm for `[a-z]{A}[0-9]{B}`, so classchain's "dense"
corpus planted needles with no digit and matched nothing — its dense rows were
a second no-match corpus. `baseline_fuel.txt` / `baseline_size.txt` were
recaptured against the fixed corpus, so **comparing a classchain row against
any figure recorded before that date compares two different corpora.**

The rows where we still LOSE are documented (board
re-measured 2026-08-28): **eight of 114, six of them dense
`find`** — keywords-2 0.14x, keywords-8 0.21x, keywords-32 0.47x, greedy-3
late-ERROR 0.19x and no-match 0.10x, plus its `find_batch` at 0.98x (a boundary
row, not a loss). `find` is the lazy API and pays one host crossing per matching
position; each of those rows is covered by its own batched find at 7x-11x.

The two that are NOT `find` are the honest residual: **classchain `scan_any` on
no-match input, 0.97x at 32 patterns and 0.80x at 128.** Our `scan_any` and
`scan_all` do identical per-byte work, while regex-automata's `scan_any` is much
cheaper than its `scan_all` — so the same engine work wins comfortably against
one of their capabilities and just misses the other.

Two further rows LOSE to their own previous selves rather than to
regex-automata, and were accepted deliberately when the union scan's bulk loop
went from a 4-byte to an 8-byte unroll: the exit tests move to once per block,
so a `scan_any` that would have left on byte 1 finishes its block first.
greedy-3 over 50K a's went 141 → 233 fuel and classchain-32 dense 362 → 447.
Both are bounded by `unionUnroll-1` extra byte-steps — a constant of at most
~92 fuel that does NOT grow with input — against wins of 140,000 to 243,000
fuel that do, on twenty-four rows across both hint modes. A knob whose loss
scaled with length would not survive the same numbers.

Everything else wins. The three literal-less rows — once the evidence for
"every win comes from the literal frontends" — were closed over 2026-08;
the first-byte eligibility mask took greedy-3's no-match `find` from 251 to 94
fuel/byte; and then removed a 64-id ELIGIBILITY ceiling that
had been dropping wide literal-less sets onto the per-position walk, taking
classchain-128's scan rows 17,171,467 → 2,227,464 fuel (7.7x) and making the
scan pair nearly flat in pattern count.

### LikelyMode benchmark matrix (`tools/likelytest/`)

```bash
make run        # from tools/likelytest/
make baseline   # captures current numbers to baseline_likely.txt
```

Compiles a hand-picked set of patterns under all three `LikelyMode` values (neutral,
likely-match, likely-nomatch) and prints a per-pattern matrix of wall-clock time, fuel,
and WASM size for each mode against both a matching and a non-matching input, with Δ%
vs. neutral. Time is the **p50** (median, not mean) of 10,000 in-WASM timing samples per
cell — see `computeStat` in `shims.go`.

When a mode's compiled WASM is byte-identical to neutral's, that row prints `identical
WASM — same as neutral, timing/fuel run skipped` instead of numbers: comparing wall-time
across identical code is pure measurement noise, not signal (confirmed empirically —
swings up to +137% between runs of literally the same bytes on sub-microsecond cases).
Debugging env vars: `LIKELYTEST_FILTER=<substring>` runs only matching test cases;
`DEBUG_STATS=1` prints p50/p90/p99/mean side by side per measurement.

Eight of the cases are SETS (`mode: modeSet`) rather than single patterns, compiled
through `CompileFile` with `cfg.Sets` and driven over `find`, `scan_any` or `scan_all`.
`make sets` (the `-sets` flag) runs those alone; it selects on the case's MODE, not on
its name, so a set case is free to be named for the shape it measures
(`dense-set-shared-prefix`) rather than carrying a prefix for a filter's benefit. It
composes with `LIKELYTEST_FILTER`.

### Single-pattern ad-hoc benchmarking (`tools/pattest/`)

```bash
make run ARGS="-pattern '[a-z]+' -mode find -inputs myinputs.txt"   # from tools/pattest/
```

CLI tool for benchmarking one user-supplied pattern under all three `LikelyMode` values
against a caller-provided list of candidate inputs (one per line), bucketed into
matching/non-matching via Go stdlib `regexp` as ground truth. Reports fuel (single
measurement) and average wall-clock time (100,000 iterations) per mode per bucket — use
this for quick, targeted investigation of a specific pattern shape rather than
`likelytest`'s fixed curated set. `make example-lm` / `make example-lnm` /
`make example-combined` run pre-built demonstration patterns.

`-anchor-literal <lit>` sets the pattern's `anchor_literal:` for every compile of the run and
prints whether it was taken; the effect is two runs, with and without it (`make example-anchor`).

### Single-set ad-hoc hint benchmarking (`tools/settest/`)

```bash
make run ARGS="-config myset.yaml -cap find -inputs myinputs.txt"   # from tools/settest/
```

`pattest` for SETS, and the tool to reach for when the set is the user's own rather than
a fixture. `-config` takes the same YAML `regexped compile` reads — patterns, selector,
declared capabilities, `overlapping:` and all — so the set under test is the set that
would ship; settest compiles it three times varying ONLY the set-level `hints:`, and
drives any one of the five capabilities (`-cap`, optional when the set declares one).

It answers "can this set benefit from a hint" in three layers, cheapest first: whether
the hint changed the module at all (a byte-identical build is a definitive no and is not
measured), what it changed (a per-mode `SetDiag` row — frontend, scan body, anchored
body, buckets — since a body selection is invisible everywhere else and is usually the
whole story), and whether it paid (fuel and p50 per bucket). Inputs are bucketed
matching/non-matching by a Go stdlib oracle built from the patterns the set
contains — every member, in every capability — and the driven
export is checked against that oracle before anything is measured, since a mis-driven
ABI measures the wrong work entirely.

The `_all` bitmask-vs-bitmap ABI is read off the function's TYPE, not predicted from the
pattern count, because a Backtracking member selects the wide form at any width.
`-force-frontend` mirrors `setperf`'s knob and additionally accepts `shufti`, which is
not a chooser verdict but a simulated Aho-Corasick decline (`ACBudgetBytes: 1`) — the
frontend column reports what actually shipped. `make example-lnm` / `make example-shufti`
run pre-built demonstrations of a real `prefer-no-match` win. See
`tools/settest/README.md`.

### Streams against whole-input exports (`tools/streamtest/`)

```bash
make run ARGS="-config my.yaml -input access.log"   # from tools/streamtest/
make doc                                            # every table of docs/streaming_perf.md
```

Takes the YAML `regexped compile` reads and an input file, compiles every export
that can stream both ways (whole-input and stream; an entry without `streaming:`
is measured with `streaming: true`), drives both over the same input — the
whole-input export as a stub drives it, the stream at chunks of 256 B to 64 KiB —
and prints the stream's fuel as a multiple of the whole-input drive's. Fuel only;
the module's instructions only (a find stream's chunk copies are the caller's).
The stream's answers are compared with the whole-input ones and a difference
fails the run. `-gen <kind>` writes the generated inputs of
`docs/streaming_perf.md` (fixed seed), whose configs are in `cases/`. Separate
from perftest's stream modes, which run perftest's own fixed cases.

### Adversarial drives (`tools/advbench/`)

```bash
make adversary                                                        # from repo root
make run ARGS="-pattern 'a*b|a' -fn find -gen rep:a -sizes 4096,8192"  # from tools/advbench/
```

A DRIVE is what a stub does with an iterating export: call `find`, `groups`, a set
`find` or its batch entry until the input is exhausted. A call can be linear while the
drive is quadratic — the per-call bounds (switch counter, detectors, Backtracking work
budget) say nothing about bytes the NEXT call reads again — so this tool measures the
drive: fuel at doubling input sizes, whose ratio is ×2 when the drive is linear and ×4
when it is quadratic. Fuel is exact, so the verdict does not depend on machine load.

`make adversary` runs the table twice, in byte mode and in Unicode mode
(`adversary-unicode`, every compile `-unicode`: 99 rows, 0 failed; the 16 stream rows — 14 `stream/`, 2 `report/stream` — drive streams).
`rows.go` is the table: rows expected LINEAR fail the run when the last ratio exceeds
2.5, or when a ratio RISES past 2.1 (a quadratic share climbs; fixed costs only fade),
and a row marked `Arms` fails when its drive never armed or tripped at the largest size;
rows expected QUADRATIC are known open drives, reported with their ratio (and a
note when one measures linear, which means the row should be flipped); REPORT rows print
memory and correctness evidence only. Every row also drives its first size with no block
and compares every reported position, slot and record. Every adversarial shape found so
far has a row, and so does every drive shape already measured linear, because those are
what a change to a shared emitter can silently make quadratic. Like every other harness
that drives find, groups or a set's find, it hands the per-search block over through
`internal/searchblock`, the one copy of what a generated stub does with it.

## Output kinds: module and component

`wasm_format` selects between two OUTPUT KINDS, and it is a CONFIG key rather
than a CLI flag on purpose: `generate` has to make the same choice `compile` did,
and a flag lets the two diverge.

`module` (the default) is everything else in this document. `component` wraps
that same core module into a Component Model component:

- `compile/component.go` appends `cabi_realloc`, one shared post-return and one
  adapter per export; `generate/wit.go` writes the `.wit` AND supplies the
  canonical export names the adapters are stamped with, so the two cannot
  disagree; `component/` shells out to `wasm-tools component embed` + `new`.
- Standalone memory is FORCED (a component owns and exports its own memory), so
  `output:` does NOT select the memory mode here as it does for a module — but it
  keeps its other job, naming the `regexped merge` target. `stub_type` accepts
  `wit`, `rust` and `c`; `go`, `as`, `js` and `ts` are refused PERMANENTLY (no
  wasip2 target in stock Go, no planned AssemblyScript route, and no JS runtime
  loads a component natively). Nothing is refused "yet" any more, which is why
  `ValidateStubTypeForFormat` has ONE message and not two.
- **`sets:` are supported**, in a SECOND interface `sets` beside `matcher`, and
  the raw set ABI does not cross the boundary. `match_all`/`scan_all` return a
  `list<u32>` of ids for BOTH widths — measured faster than handing the bitmap
  over in all twelve shapes tried, because the bit scan is the cost and a bitmap
  relocates it to the consumer rather than avoiding it; the emitter must scan with
  `i64.ctz` (bit-by-bit measured up to 11x the whole call). `find` becomes a WIT
  `resource`: the gate array the module ABI makes the CALLER own has nowhere to
  live in a component consumer, so the state moves inside behind a handle, the
  input crosses into the component ONCE and the constructor keeps that block (a stateless per-position export measured
  2800 ns against 230-400 ns for `next` at 4 KB), and `[dtor]` frees it. ONE set
  feature is refused: `hints: [batch-find]`, since the interface exposes one
  position per call.
- **A single pattern's `find_func` and `groups_func` are resources too**, for the
  same reason: as functions the input would cross — and be copied — once per
  match. The Rust stub's public API does not change (the iterator holds the
  resource and drops it); the C header gains `scratch[2]` in each iterator struct
  and a `<func>_free`, mandatory under `component`, and under `module` too for a
  pattern whose iterator keeps search notes or a Backtracking memo (a no-op for
  the rest).
  `next` advances itself; Go's adjacent-empty suppression stays in the stubs.
  `groups`' `next` returns a plain list, empty meaning finished.
- **`wasi: 0.3.0`** (default 0.2) changes the STREAM resources alone: the
  constructor takes a `stream<u8>` (its reading end stored in the rep after the
  header) and `push` the chunk's LENGTH. The stub starts a raw write from the
  caller's bytes (Rust `StreamPayload::VTABLE.start_write`, never wit-bindgen's
  `write(Vec)`, which copies; C the `[async-lower][stream-write-0]` import),
  calls `push(len)`, then cancels the write: the component reads what it takes —
  a find stream into its input buffer's free tail, a one-shot stream into a
  per-push `cabi_realloc` block on the per-call chain — so a find push copies
  ONCE where 0.2 copies twice. The three read built-ins per stream resource are
  imported AFTER every `[resource-new]` (a 0.2 core is byte-identical to
  before). One push reads at most 64 MiB (`abi.StreamPieceBytes`): the stubs
  cut a one-shot chunk into such pieces, a find push takes no more; a push
  the core would refuse reads nothing (the find core's `push(a, 0, 0)` probe
  plus the position test); after the writer is dropped a push answers
  `input-closed` — a WIT case only: no stub names it (a stub keeps the writer
  and cannot receive it; the 0.3.0 Rust and C stubs map it to StreamFinished /
  `RX_ERR_STREAM_FINISHED`), and `abi` has no number for it. Tests: tools/fuzz's harness plays the stream built-ins over pipes
  (`instantiateCoreModulePipes`) as strictly as a host — a read over 64 MiB,
  past memory or after DROPPED fails the test —, every component stream test runs both versions,
  FuzzStreamCuts builds half its component cases under 0.3.0, and TestStreamStubs
  runs Rust (`wasm32-wasip3`: from `main` and inside a plain exported func)
  and C guests under `wasmtime -S p3 -W
  component-model-async` — each also pushes ONE match_func chunk of 65 MiB + 1
  (taken whole, in two pieces) and the same chunk where its first piece fits
  below 2³² − 1 and the whole does not (position overflow, nothing scanned) —
  LOCALLY only: CI has no wasmtime, so those legs skip
  there (hand-run recipe in tools/README.md "Notes"; TODO 156); they also skip,
  saying why, on a wasmtime without `-S p3` or a `wasm-tools` below 1.258.0.
  `TestInputClosedCaseIsItsPlaceInTheWIT` (generate) pins `input-closed`'s and
  `pending-starts-cap`'s places in the WIT enum against `inputClosedCase`, the
  C stub's case numbers and the Rust stub's StreamFinished arm. The 0.3.0 C stub keeps a match_func stream's
  position in `a[1]`: `cOneShotPieces` panics at generation if the state block
  is 8 bytes or less.
  `push` is a plain `func` and reads only what is already written. A stream
  the HOST writes (stdin's, handed to the constructor) is NOT supported, and
  that was decided on measurements (2026-12-21; docs/component.md has the
  note): its read may find nothing and must wait, which only an `async func`
  may do, and wasmtime 52 runs every call of an async-TYPED func through its
  task scheduler — about 1.3 µs more per push, the stubs' pushes too (find at
  256 B chunks 3.3 → 7.8 ns/byte; sync lift, callback lift and the bindings'
  `async fn` all cost the same). The gain was small: a 16 MiB log on stdin,
  against a guest that reads stdin itself and pushes through the stub, 5-20%
  faster at 16-64 KiB reads, 14-21% slower at 4 KiB, 2.9× slower at 1 KiB; and
  the caller never sees the bytes, so it suits only match / no-match and
  matched-pattern answers. Leaving a read pending in a plain push (no cancel)
  reads correctly but cannot be shut down: a stream with a pending read cannot
  be dropped or cancelled from a plain func. `push` was an `async func`
  between two commits of the wasip3 branch, never released. Break-even against
  0.2 about 768 B chunks, 0.36-0.41× the time at 64 KiB (docs/component.md).
- **A `wasm_format: module` build is byte-identical to what it always was**, and
  that is the gate: `make byteident`, plus `component/byteident_test.go` pinning
  the component CORE module's bytes (not the wrapped component, whose bytes
  belong to whichever `wasm-tools` is installed) and asserting that every raw
  export shifts by the SAME amount — adapters are APPENDED, never interleaved, and
  the only shift is the one `[resource-new]` import each resource adds.

Component STUBS exist for `rust` and `c`, with the same public API as their
module-format counterparts — SETS included — so switching `wasm_format` changes
no calling code. That is enforced, not intended: the Rust stubs are compared by
extracted public surface (`TestRustComponentStubHasIdenticalPublicAPI`), the C
headers by text below the lead comment with only the internal `ffi_*` import
declarations excluded (they cannot match — the two formats import different things
from different modules), and one unmodified `main.c` was built both ways and gave
byte-identical output on five inputs.
They reach the component-type metadata a consumer needs by different routes,
because their builds differ — Rust links the component in one step and so carries
`wit_bindgen::generate!`; C builds a core module first, so the metadata is
embedded afterwards and no dependency is needed. `go`, `as`, `js` and `ts` are
NOT component targets: for JS/TS because no runtime loads a component natively,
which makes the module format strictly better for them.

Composition replaces merging, but NOT the command: `regexped merge` dispatches on
`wasm_format` and shells out to `wac plug` where a module build gets
`wasm-merge`, so a user never types either (`merge/merge.go`, `composeComponents`).
`wac` resolves as config `wac_path:`, else `$PATH`, the rule the other two tools
use, and rides in the Docker image beside them.

DISTINCT NAMES, for both kinds. COMPONENTS are matched by their interface name
`regexped:<wit_package>/matcher`, which the socket genuinely imports, so
composing several regexp components requires DISTINCT `wit_package` values.
MODULES require DISTINCT `import_module` values: `compile` records an embedded
module's `import_module` in a custom section (`abi.ImportModuleSection`),
`merge` names each module by its own record and refuses two under one name —
every module exports the search setter `regexped:search` under one fixed name,
and a shared module name bound every stub's setter call to one module only
(the other scanned without notes). The C stub's setter symbol is per import
module (a `#define` in its `.c`), since two stubs in one guest now import it
from two modules. `merge/merge_test.go` is the gate for components, and
`generate`'s TestCStubsMergeTwoModulesWithNotes for modules.

What a component does NOT get from merging is shared memory: `wac plug` leaves
two instances with two memories and every call crosses the canonical ABI,
copying its `list<u8>` input, where `wasm-merge` produces one module whose regexp
code reads the host's memory directly.

See `docs/component.md` and `docs/wasm.md` "Component Model exports".

## Memory Layout

### Embedded (Rust/Go/C via wasm-merge)

Each regexp WASM module has **two memories** after merging:

```
Host memory (memory[0]):                 Regexp module's own memory (memory[1]):
┌─────────────────┬──────────┐           ┌─────────────────┬─────────────────┬─────┐
│  Stack/Globals  │   Heap   │           │  DFA Table 1    │  DFA Table 2    │ ... │
└─────────────────┴──────────┘           └─────────────────┴─────────────────┴─────┘
0               memTop                   0              tableEnd1         tableEnd2
```

- Host memory is completely separate — no coordination needed.
- DFA tables start at address 0 of the regexp module's own memory. Each subsequent table starts at `PageAlign(prevTableEnd)`.
- The embedded WASM **imports** `"main"` memory as `memory[0]` for reading input; its own memory (for tables) becomes `memory[1]` after wasm-merge.

### Standalone (JS/TS/browser)

```
Single memory (memory[0], exported as "memory"):
┌──────────────────┬─────────────────┬─────┐
│  (caller input)  │  DFA Table 1    │ ... │
└──────────────────┴─────────────────┴─────┘
0              tableBase         tableEnd
```

The caller writes input into low pages and passes the pointer. Tables start at `tableBase` (caller-chosen, e.g. page 1 for re2test).

### DFA Table Format

State IDs are partitioned by `reorderAcceptFirst`: WASM states `1..acceptLimit` are accepting, `(acceptLimit+1)..n` are not. The EOF accept check is `(state-1) u< acceptLimit` — no separate accept array is emitted for DFA paths.

**u8, no compression** (≤ 256 states, small table):
```
[transitions: u8[numStates * 256]]   // state × byte → next_state (0 = dead)
```

**u8, compressed** (≤ 256 states, table > 32KB):
```
[class_map: u8[256]]                 // byte → equivalence class
[transitions: u8[numStates * numClasses]]
```

**u16** (> 256 states):
```
[transitions: u16[numStates * 256]]
```

Find mode appends additional arrays: `midAccept`, `firstByteFlags` (or Teddy tables), and (for word-boundary patterns) `wordCharTable`, `midAcceptNW`, `midAcceptW`. The immediate-accept check for DFA uses the `immAcceptLimit` partition (`state u<= immAcceptLimit`) — no `immediateAccept` side table is emitted for DFA.

`firstByteFlags` and `wordCharTable` are DROPPABLE: `dfaDataSegments` marks them (`appendDroppableDataSegment`) and `appendCodeAndData` — the one place a module's code and data meet — gives no segment to one whose offset the code never holds as an `i32.const` operand or a LEB (memarg offset) anywhere (`dropUnaddressedTables`; offsets do not move; a 1-byte marker keeps the old data top). In a corpus census 78% of byte-mode find modules carried an unread first-byte table (finds that try position 0 only, literal-anchored finds). THE RULE: a body addresses these tables only through their offset as a constant or a memarg offset; `TestDroppedTablesChangeNoAnswer` / `TestSetDroppedTablesChangeNoAnswer` compile with and without the drop (`KeepUnreadTables`, test-only) and require identical answers. A pattern with `\b`/`\B` and a find or groups export gets ONE word table (`patternWordTable`), reserved by `compilePattern` below all its layouts and emitted after its body, so a discarded trial layout can neither own it nor take its data along.

### TDFA Table Format

TDFA uses the same DFA table layout as the DFA engine (u8 or u16 state IDs, optional byte-class compression). Because TDFA state IDs are tied to tag-op indices and cannot be partitioned, a per-state `acceptBytes` side table is emitted at `acceptOff`, and a `immediateAccept` side table is emitted when needed. Capture register operations are stored as `tagOp`/`regOp` structs in Go memory during compilation and emitted as inline WASM locals and `br_table` dispatch — they are not present in the runtime table.

## Design Principles

- **RE2/Perl semantics only.** All engines implement leftmost-first (Perl/RE2) match semantics. POSIX leftmost-longest is not supported and must not be introduced.
- **Runtime over compile time.** Pattern compilation happens once and its cost is irrelevant. Every design and implementation decision should minimise the runtime cost of matching — prefer larger tables, more WASM locals, additional compile-time passes, or any other compile-time complexity if it makes the generated code faster.

## Engine selection by first sets — measure before moving patterns between engines

`hasAmbiguousCaptures` in [compile/selector.go](compile/selector.go) sends a
capture pattern to Backtracking when an alternation's branches can start
with the same character. Its first sets are codepoint RANGES
(`firstRuneRanges`) in both modes — a class of any width, `.` and a folded
literal's fold orbit included — clipped to 0x00-0xFF in byte mode
(`clipToByteRanges`), so only a genuinely overlapping alternation stays on
Backtracking. `TestSelectEngineUnicodeComputesWideFirstSets` pins both modes.

**The history is the lesson: engine class is not a substitute for
measurement.** Until 2026-11-15 byte mode kept an "inverted-class gate":
a class wider than 256 codepoints (`[^>]`, `[^,]`, `\S`) had no first set,
so every capture pattern looping over one went to Backtracking. It was
justified on 2026-06-24 by `<([^>]+)>`, `([^,]+),`, `KEY=([^&]+)&`: Backtracking
~40 fuel/byte there against ~77 for the TDFA of that day (`<([^>]+)>` neutral
+73%, prefer-match +466%, module +69%), because a deterministic greedy loop
never backtracks and Backtracking's NFA switch beat the TDFA's table walk plus
tag-op dispatch.

It was lifted when the premise stopped holding, in two steps:

- **Unicode mode, 2026-10-06.** A LOWERED wide class is an alternation of
  byte sequences Backtracking walks branch by branch (`\pL` was an 800-way
  chain; the lowering is now a 34-arm prefix trie and the TDFA still wins
  2.9×-5.6×). Measured (perftest `-unicode`, fuel; module bytes):
  `(\pL+)\s(\pN+)` over "Straße 42" 101,299 → 2,470, module 189,793 → 46,979;
  `(\pL+)@(\pL+)` 214,332 → 5,299; `(.+)=(.+)` 16,912 → 3,917. It became
  affordable after two TDFA-construction fixes that change no output: a
  memoised whole-walk `epsWalker` and a per-state transition memo
  (`^(\pL)(\pL{6})` 2 min 16 s → 1.5 s to compile).
- **Byte mode, 2026-11-15.** The patterns the gate was measured on now take the
  single-capture shortcut (`whole_capture.go`) and reach neither engine, and on
  the multi-capture and non-affix shapes that still did, the TDFA had become
  the cheaper engine: over 54 patterns and six 16 KB inputs (CSV, key=value,
  logs, prose, HTML), 30 patterns moved and every row cost 0% to −83% fuel per
  byte, none more — CSV `([^,\n]+),([^,\n]+)` 119.2 → 74.7, prose
  `(\S+)\s+(\S+)` 163.9 → 101.4, `([^=&]+)=([^&]*)&?` 122.1 → 75.7,
  `([^,]+),\s*` over long fields 70.3 → 12.2; no-match inputs equal; modules
  −5% to +27%. perftest moved only `bt-find-mand-lit` (−2.4% fuel, module
  33,178 → 55,056) and `bt-find-prefix` (fuel equal, +10% module); likelytest
  and the byteident fixtures were identical.

**Constraint.** Any change that moves capture patterns between engines — in
either direction, on performance or correctness grounds — is measured first:
per-byte fuel on representative inputs (the shapes above), perftest and
likelytest, and re2test `--validate-groups`.

## Technical Decisions

### Why DFA?

- O(n) worst-case, predictable timing (DoS-resistant)
- No runtime stack usage (WASM-friendly)
- SIMD prefix scan amortizes transition cost for patterns with rare first bytes

### LeftmostFirst DFA

Classical DFA produces leftmost-longest (greedy). To match RE2/Perl semantics:
- `epsilonClosure` sorts NFA states by priority (lower PC = higher priority)
- `immediateAccepting` states stop the DFA as soon as a match is found rather than seeking a longer one
- Handles `|` alternations and non-greedy quantifiers correctly without a separate LazyDFA engine

### Word Boundaries in DFA

`\b`/`\B` require knowing whether the previous byte was a word character. Implemented by:
- Doubling the DFA state space with a `prevWasWord` context bit
- Two mid-start states (`midStart`, `midStartWord`) for the find-mode scan loop
- `ecWordBoundary`/`ecNoWordBoundary` flags in epsilon closure
- `wordCharTable` data segment for O(1) lookup during find prologue

### TDFA Engine

Implements Laurikari's tagged DFA algorithm — a direct alternative to PikeVM or OnePass that achieves O(n) capture tracking without the constraints of one-pass determinism. Uses subset construction extended with tag operations on transitions; register minimization (liveness-based graph coloring) reduces WASM local count; a majority-group optimization keeps tag-op bytecode small.

## Dependencies

- **Go 1.27+** — Go's Unicode version is the compiler's: 1.27 carries Unicode 17 (1.26: 15),
  so `\pL` and the other classes, the fixtures and the state counts pinned in tests change
  with it; the root `go.mod` pins the toolchain (`go1.27.3`) and says why not a later one.
  1.26 is the CORRECTNESS floor underneath. Every engine takes its
  parse tree from `regexp/syntax`, and before 1.26 its `factor()` merged a folded
  and an unfolded leading literal as one prefix, so `B$|[Bb]` compiled as
  `B(?:$|)` and missed `"b"`. Go's own `regexp` gave the same wrong answer, so no
  Go-based oracle here could see it. `custom-tests.txt` Category 38 fails under
  go1.25.9. Every `tools/*` module declares `go 1.27` too, and must stay in
  step with the root: `go` refuses to build a module that declares an older version
  than a dependency requires
- **github.com/goccy/go-yaml** — YAML parsing, in STRICT mode (`yaml.Strict()`):
  an unknown key anywhere in the file is a line-numbered load error. That is what
  catches retired set keys and typos — and it also means ADDING a config key is
  the only way to make one loadable, so a key accepted by one spelling cannot be
  aliased from another without declaring it.
- **github.com/bytecodealliance/wasmtime-go** — wasmtime bindings (`tools/re2test`, `tools/likelytest`, `tools/pattest`, `tools/settest`, `tools/perftest`, `tools/setperf`, `tools/fuzz` only — not a dependency of the compiler itself)
- **regex-automata** (Rust, `tools/perftest/regex_bench`) — the cross-engine comparison and correctness target for `tools/setperf`
- **wasm-merge** (external, Binaryen) — `merge` under `wasm_format: module`, and `tools/perftest`
- **wasm-tools** (external, Bytecode Alliance; tested with 1.261.0 and 1.258.0) — REQUIRED by `wasm_format: component` (`component/` wraps the core module with it, and a component `merge` reads each plug's exports with it); also used by several tests to validate emitted modules, where it is optional and the tests skip without it
- **wac** (external, Bytecode Alliance) — `merge` under `wasm_format: component`

All three ship in the Docker image (`make docker`, fetched by
`docker/get_wasm_merge.sh` / `docker/get_wasm_tools.sh` / `docker/get_wac.sh`
into `docker/`, which is the build context). The image is MULTI-PLATFORM
(`linux/amd64` and `linux/arm64`), so every binary in that context carries its
architecture in its name and the Dockerfile picks a set with `TARGETARCH`: one
`docker buildx` build shares a single context between its two per-architecture
builds. `make docker` assembles only this machine's set (override with
`DOCKER_ARCH=`); the release workflow assembles both. Each is found through its
config key —
`wasm_merge_path:`, `wasm_tools_path:`, `wac_path:` — else in `$PATH`; no
environment variable is read. A `module` build needs NONE of them to
compile — only to merge; a `component` build cannot finish without wasm-tools.

---

**Last Updated:** 2026-12-20
**CLI commands:** `generate` (stubs, including `stub_type: wit`; the language is `stub_type`, else the extension of the path written — `-o`, else `stub_file`, generate.ForOutput), `compile` (a module, or a component + sibling `.wit` under `wasm_format: component`; makes the output directory), `merge` (`-o -` through a temp file), `check` (everything, nothing written, silent unless a report flag is given), `help [<command>]`, `--version` (debug.ReadBuildInfo). The config load also checks UTF-8 and every regexp's syntax at its line (config.checkUTF8 / checkRegexpSyntax). The report is `--verbose[=brief|full]` with `--verbose-format=plain|json` on `compile` and `check` (`compile/report.go`), to STDOUT — so `compile -o -` with either flag is a usage error. Set-composition diagnostics are its full level's set section. `--diag-json` was REMOVED (a usage error naming the replacement): its `CmdWriteDiagJSON` RE-RAN `CompileSet` rather than reading the real compile, and omitted the set's `LikelyMode` until 2026-09-02, reporting the NEUTRAL frontend whatever `hints:` said.
**Docs:** `docs/README.md` (the index), `docs/cli.md` (CLI reference), `docs/rust-api.md` (Rust API), `docs/go-api.md` (Go API), `docs/js-api.md` (JS API), `docs/ts-api.md` (TS API), `docs/as-api.md` (AssemblyScript API), `docs/c-api.md` (C API), `docs/browser.md` (browser embedding), `docs/engines.md` (engine details), `docs/re2.md` (RE2 test coverage), `docs/wasm.md` (WASM internals), `docs/sets.md` (set composition), `docs/prefer-hints.md` (the `prefer-match` / `prefer-no-match` compile hints and `anchor_literal:`), `docs/complexity.md` (every anti-quadratic and memory-bounding mechanism), `docs/performance.md` (the speed comparison against `regex` and `regex-automata`), `docs/component.md` (the Component Model output kind: WIT, naming, versioning, costs), `docs/references.md` (pattern references), `docs/streaming.md` (streams), `docs/streaming_perf.md` (streams against the whole-input exports, in fuel), `docs/memory.md` (the memory model of the three output kinds)
**Set capabilities:** `match_any` / `match_all` (anchored, whole input, over dedicated non-leftmost-first automata), `scan_any` / `scan_all` (non-anchored; `scan_any` returns a bare pattern id and NO position, which is what lets it compile to a single union-automaton pass — 27 fuel/byte against 78; that pass serves any literal-less set up to 256 ids, in a narrow i64-accumulator form to 64 and a wide per-state-row form above it), `find` (positions and extents; gated per-pattern non-overlapping by default, `overlapping: true` for every-start enumeration — one signature, both take the gate array). Batching is `hints: [batch-find]` on the set, not a capability.

**Set literal frontends:** packed-pair (<=16 literals with a narrow two-column probe window; two v128 loads + i8x16.eq per 32-byte block), Teddy (<=64 literals, nibble tables), Aho-Corasick (>16 literals, low first-byte diversity — in Unicode mode, first CHARACTERS; when every literal begins with a non-ASCII character — or, in byte mode, a `byte_mode` byte 0xC2-0xF4 — its root prefilter probes two byte columns, not the lead byte, and verifies a hit against the literals sharing its most varied byte before the trie walk, jumping straight to the literal's node), Shufti (SIMD first-byte prefilter over the scalar body; reachable ONLY from the scalar branch, i.e. after AC declines over its 512 KB budget — first-byte union 17..64, or up to 128 under set-level `prefer-no-match`), scalar. The crossovers between them were re-measured on a match-dense corpus in 2026-08-31 and did NOT move: the chooser picks the winning frontend in all 20 rows of both corpora, so none of them is hint-conditional. `CompileSetOptions.WithForcedFrontend` + `setperf -force-frontend` are the test-only knobs that ask the question again.

**Set hint-gated emission** (all set-level, `sets:` → `hints:`; gated by `make setcaps-likely`, since plain `make setcaps` runs entirely neutral): `prefer-match` gives bucket SUFFIX bodies the three Shufti self-loop channels via `genSuffixWASM`'s `LikelyMode` parameter (a suffix DFA has an empty `l.prefix` by construction, which used to make `detectShuftiSelfLoop` refuse every set body outright), keeps counted-chain patterns in singleton buckets, and turns on the **member self-loop skip** in SPARSE bucket bodies; `prefer-no-match` turns on the union scan's SIMD stride (`emitUnionSkip`) and the widened Shufti band.

**Member self-loop skip** (`compile/set_sparse.go`, sparse bucket bodies, `prefer-match` only). While the walk sits in a state its accept list cannot change, so a run of bytes that all self-loop moves nothing but the position — and `record` may fire ONCE at the end of the run instead of once per byte. Worth **−80%** of the bucket's fuel on a shared-literal family with long self-loop tails, and **+1.6%** on the same family with no runs to stride over, which is why it is hinted rather than default. That +1.6% was +26%, then +9%, and the two reductions attack DIFFERENT costs. The first is a per-state stale flag in the body's scratch, set when an attempt advances nothing and cleared when one advances; it bounds the WASTED ATTEMPT. It has to be per STATE and it has to live in SCRATCH — the body is called once per CANDIDATE, so a local resets before any streak accumulates (a local counter measured +33%, worse than none), and one flag shared across a bucket's dozens of eligible states lets one failing state silence the rest (win collapsed −80% → +5%). The second is that the walk is emitted TWICE, with the member dispatch and without, and chosen between at entry on a per-BUCKET verdict byte: what the stale flags cannot bound is the DISPATCH — a `memberTab[state]` load, a tee and a branch at every byte of every candidate — which on one-byte tails is the entire remaining cost, ~54 fuel per call with not one attempt executing. The no-dispatch copy is byte-for-byte the walk a neutral bucket emits, so a bucket whose skip is not paying costs exactly what not having the feature costs. BOTH escapes RE-PROBE rather than latch, because scratch survives calls and drives: a latch would let one run-free input disable the skip for every later run-heavy one. The per-state flag re-probes on `lPos & 63 == 0`; the per-bucket verdict re-probes on `lPos & 31 == 0`, the CANDIDATE POSITION rather than a call counter, because a counter must be loaded, incremented and stored on the very path the verdict exists to make cheap and measured as two thirds of what was left. The verdict counts states DISPATCHED to, not attempts made — attempts are already suppressed by the stale flags, so counting them reads as "nothing to judge" and clears the verdict every call. Per state, `memberTab[state]` gives a set id and `memberSets[id]` two nibble-table pairs, EXACT — one bit per distinct nibble ROW (see `buildShuftiPairs`), so two pairs cover a set of ANY width and the former 16-byte ceiling is gone; a `[^\n]+` tail is now served, and served exactly. The pair count is fixed because the set is chosen at RUNTIME and the emitted code shape cannot vary per state. The correctness argument rests on `record` stamping the position (last write wins) and its first-timer bookkeeping being idempotent behind `seen`; both are pinned by tests, because breaking either makes every skipped run report the wrong extent silently. In a UNICODE-mode set a state that every valid multi-byte character leads back to through states recording nothing (`memberCharLoop`, the find body's `utf8SelfLoopExits` rule) gets a CHARACTER set instead: `emitMemberCharSkip` strides whole valid characters with `emitUTF8BulkSkip`'s chunk logic, exits read from the loaded tables, the "every lane a member" test first so ASCII text pays nothing extra (`[^;]+` tails over Cyrillic +1.3% → −79.5% fuel; the full report's `member_skip_char_states`; tools/fuzz `TestSparseMemberCharSkipMatchesGo`). A bucket with no eligible state emits no dispatch at all, so it pays nothing. The full report gives `member_skip_states` / `member_skip_sets` — the skip is otherwise invisible, and an invisible mechanism is one that stops working quietly.

**Engines implemented:** DFA (anchored + find, LeftmostFirst, word boundaries, SIMD, Hopcroft minimization, anchor-aware find, mandatory literal extraction, u16 row dedup, per-search notes that keep a drive linear for a pattern with a cycle state), Compiled DFA (direct-index table + literal-chain prefix, ≤256 states), TDFA (Laurikari tagged DFA, register ops, tag-op br_table, majority-group optimization, register minimization), Backtracking (hybrid DFA+NFA: DFA determines match extent, NFA fills captures; RE2 leftmost-longest semantics, BitState memoization, first-byte dispatch over alternation chains, a pop-counted work budget of one step per instruction per byte that lasts a SEARCH when the caller passes a search block, with a memoised fallback body on every program whose frame stack and memo grow with the input and whose memo the stub keeps for the rest of a search once it trips, the fallback alone for a program with a zero-width cycle, all logic inside WASM). No Pike VM: measured against Backtracking with the per-search budget it never paid on a real config, and was not built
