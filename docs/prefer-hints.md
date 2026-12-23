# `prefer-match` / `prefer-no-match` hints

`prefer-match` and `prefer-no-match` are optional per-pattern (or per-set)
compile hints that tell regexped how you expect a pattern to be used, so the
compiler can bias its code-shape choice toward that expectation. They never
affect match correctness — only which emission strategy is chosen and how big
the resulting WASM is. `re2test` passes its full corpus under both hints and
under no hint at all.

For the third hint value, `batch-find` (a `<func>_batch` WASM export for
draining several matches per host call), see [`hints:`](cli.md#hints--likelymode-and-batch-find-compile-hints)
in the CLI reference — it's an unrelated, independent mechanism and is
JS/TS-only.

## What they do

| Hint | Intent | Trade-off |
|---|---|---|
| *(none)* | Balanced default | Gets every optimisation that's safe for any workload. Most patterns should start here. |
| `prefer-match` | "matches are the common case; a miss is the cold path" | Biases toward faster accept, willing to spend a little more on the reject path. |
| `prefer-no-match` | "misses are the common case; scan-and-exit is the hot path" | Biases toward faster reject/scan, willing to spend a little more when a match does occur. |

They're mutually exclusive — a pattern can't set both.

## Setting the hint

```yaml
patterns:
  - regexp: 'AKIA[A-Z0-9]{16}'
    match_func: aws_key_match
    hints: [prefer-match]

sets:
  - name: creds
    find: creds_find
    patterns: "all"
    hints: [prefer-no-match]
```

A `patterns:` entry's hint governs that pattern's own compiled body
(`match_func`/`find_func`/`groups_func`). A `sets:`
entry's hint governs that set's own frontend and suffix-body choices — it is
not inherited by member patterns' own directly-exported bodies. There's no
enclosing-set or global fallback: each entry that wants a hint sets its own.

## Which shapes actually benefit

A lot of what used to require a hint is now unconditional — every pattern
gets the dominant-self-loop bulk-skip, the counted-chain SIMD verifier and the
chain-start probe regardless of what you set. Setting a hint only matters for the narrower set
of shapes below; everything else compiles to byte-identical WASM whether you
set a hint or not.

**`prefer-match` targets:**
- A literal-plus-counted-class chain shorter than the unconditional
  threshold — e.g. `AKIA[A-Z0-9]{16}` (16 repeats; chains of 24+ already get
  this treatment unconditionally). Typical of short fixed-format secrets/IDs.
- A bare, no-literal-prefix character class run with a guaranteed minimum
  length of 8+ bytes — e.g. `[A-Z]{8,}`, `[a-zA-Z0-9]{10,}`. Typical of
  identifier/token scanners. A minimum length below 8 (e.g. `(\w+)`) doesn't
  qualify.
- On a **set**, a pattern whose body after its literal is a run over a
  character class — e.g. `KEY="[a-z0-9]+"`, `A:[^\n]+` — gets the same
  SIMD skip through that run a single pattern gets. Worth setting when your
  inputs are match-dense with long bodies; short bodies neither gain nor
  lose much, because the skip turns itself off once it stops paying.
- In **Unicode mode**, a run over a letter class — `\p{Cyrillic}+`, `\pL+`
  between delimiters, captures such as `(\pL+)=(\pL+)`, set members such as
  `key=\p{Cyrillic}+;` — strides over whole letters 16 bytes at a time
  instead of walking them. Long words gain most (−54% to −66% fuel against
  the unhinted build), ordinary Russian prose −32%. Words of one or two
  letters cost a little more than unhinted (+2% to +7%; a text made only of
  one-letter words up to +9%), because each word still pays for checking
  whether a stride could start; no-match text costs nothing more. Modules
  grow, by up to a fifth (`\p{Cyrillic}+`: 6.3 → 7.4 KB).

**`prefer-no-match` targets:**
- A first-byte set of roughly 17–64 distinct bytes in `find_func` mode — e.g.
  `[a-zA-Z]{8,}`, `[a-zA-Z0-9_]{n,}`. Forces a
  SIMD-driven scan that pays off when most of the input isn't in that byte
  class, with a runtime fallback if the input turns out to be dense in it
  anyway (so it doesn't cost much even when your intuition is wrong).
  It does not cost nothing, though: on no-match text dense in those bytes
  the hinted build still spends more fuel per `find` call than the unhinted
  one — 6 more when the text starts with one of those bytes, 37 more when
  it starts with another (`[a-zA-Z]{20,}` over lines beginning `; `). The
  cost is per call, not per byte: in the worse case 0.25% of a 64-byte
  line and 0.003% of a 5 KB one.
- A fixed-count single-class literal-anchor prefix, count ≤ 16 — e.g.
  `[0-9]{16}INFO:[^\n]+`. Gets a SIMD chunk-verify instead of a scalar
  reverse walk on the anchor.
- On a **set**, the same first-byte-set situation forces the Shufti frontend
  instead of falling back to scalar, for a union of roughly 17–128 distinct
  first bytes across the set's patterns. (Without the hint the ceiling is 64;
  the hint is what raises it, since above 64 a prefilter only pays off if
  your input really is mostly outside those bytes.)
- On a **set whose patterns have no literal to anchor on** — e.g.
  `[a-z]{4}[0-9]{3}`, which begins with a character class — driving
  `scan_any` or `scan_all`, the whole-input scan strides over stretches
  where no pattern could be starting. The win scales with how much of your
  input is outside the patterns' opening byte classes: large on binary,
  structured, or non-ASCII-heavy data, and self-disabling on input that is
  dense in them.

**A `groups_func`** takes these through its find, where it has one. Where it reads
the text once with no find
([engines.md](engines.md#groups_func-one-read-of-the-text)), `prefer-no-match`
makes it skip to a byte that can start a match even where such bytes are common
in text (`(\S+)=([0-9]+)`), and `prefer-match` changes nothing; where it is a
find and a pass over the match, `prefer-match` crosses runs of whole UTF-8
characters without first testing that the run is long.

**Both hints also choose a `find_func` pattern's find** when the pattern is not
provably linear — see
[engines.md](engines.md#which-find-a-pattern-gets-linear-on-every-input):

- `prefer-match` on a pattern that starts with an unbounded run of a word-like
  class and has no literal to scan for (`\w+@\w+`) keeps the ordinary find,
  which is faster on match-dense text, with the work counter that keeps it
  linear; without it the pattern gets the start-anywhere find, which is linear
  on every input and much faster when matches are rare.
- `prefer-no-match` on a pattern that starts with an unbounded run including
  the space byte (`[^,]*,`) gets the start-anywhere find alone; without it the
  pattern gets the ordinary find with a work counter.
- On any other pattern that is not provably linear, a hinted pattern gets
  what an unhinted one gets: the ordinary find — tuned by the hint — with the
  work counter, so a find is linear on every input whatever its hints. The
  counter costs up to ~5% on match-dense text and nothing measurable on
  no-match text.

If your pattern doesn't match one of these shapes, the hint is harmless but
won't change anything.

In Unicode mode the other shapes above mostly stop applying, because a class
with multi-byte members is a cycle of several states rather than one
self-loop. Measured over four more Unicode shapes (fuel against the unhinted
build): `key=[^;]+;` over Cyrillic compiles to the same module under either
hint; `привет\s+\pL+` and a `\pL{12,}` run cost the same under
`prefer-match`, and `\pL{12,}` costs **+7%** under `prefer-no-match` on
matching text; a set over four scripts driven through `scan_all` costs the
same under either hint on matching text and **−92%** under
`prefer-no-match` on text holding none of its scripts. Measure before
hinting a Unicode pattern.

## The optimisations, briefly

- **Counted-chain SIMD verifier** — verifies a fixed-count character class
  run (`{N}`/`{N,M}`) in SIMD chunks instead of a scalar loop.
- **Chain-start probe** — a find that opens with a run of one class
  (`[0-9a-f]{32,}`, `[A-Za-z0-9+/]{40,}`, `[A-Z]{8,}`) tests the next 16 bytes
  in one SIMD step instead of walking them, and a run that turns out too short
  rules out every start inside it at once. It was a `prefer-match` feature
  until 2026-11-12; in every hint mode it measured −40% fuel on hex finds and
  up to −97% on long-word scans over input without matches, for +6 fuel per
  call on input with no run at all and modules 1–5% larger.
- **Dominant-self-loop bulk-skip** — for patterns dominated by one
  "consume anything except a delimiter" state, skips through the run in SIMD
  chunks instead of one byte at a time. Under `prefer-match` it also serves a
  run that is NOT itself a match yet (`<([a-z]+)>`, whose `[a-z]+` needs the
  `>` after it), and that is a trade: measured on short tag-and-text lines,
  lines under 17 bytes cost +8..9% fuel against the unhinted build, 20–64
  byte lines −16..−21%, long runs −84%. A call that cannot use the skip pays
  ~13 fuel the first time it enters the state and 1 per byte walked after.
- **Shufti / SIMD prefix scan** — a nibble-table SIMD technique for
  detecting "any byte in this set" over a first-byte set too big for a
  handful of direct SIMD compares but too small to be worth a scalar
  byte-class table lookup. A set of one or two contiguous byte ranges
  (`[a-z]`, `[A-Z]`, `[a-zA-Z]`) is tested with two SIMD range compares per
  range instead: same answer, half the instructions.
- **Lit-anchor class-prefix SIMD verify** — same SIMD-chunk idea applied to
  the backward verification step of a literal-anchored find.
- **Union-scan run skip** — for a set with no literal to filter on, strides
  over stretches of input where none of the set's patterns could be
  starting, instead of stepping a byte at a time.
- **Member self-loop skip** *(prefer-match, sets)* — once a set's suffix walk
  is inside a state that a run of bytes keeps it in, strides over that run
  rather than stepping it. Worth about **80%** of a bucket's cost on patterns
  with long repeated tails (`kw001aaaa…`), and it **costs under 2%** on the
  same patterns when the tails are short. It notices when it is not paying and
  stops — first per state, so one unhelpful state does not stop the others,
  and then for the bucket as a whole, at which point the walk it runs is the
  one it would run without the feature at all. Both retry periodically in case
  the input changes character, so a wrong guess costs a bounded amount rather
  than a proportional one. Applies to any repeated run, however wide the
  character class, and only to sets large enough to pack into a sparse
  bucket.

  **In Unicode mode it strides over whole characters** where every
  multi-byte character keeps the walk in the run — a class holding every
  non-ASCII character, `[^;]+`, `.+`: 16 bytes at a time over valid UTF-8,
  stopping on a character boundary. Measured on 40 members of the shape
  `union[ \t]+kNN[^;]+` over 64 KB records, against the unhinted build:
  −80% fuel with 100–400-byte Cyrillic tails, −89% with ASCII ones, −28% /
  −35% with 2–12-byte tails. A class that keeps only SOME characters
  (`\pL+`, `\p{Cyrillic}+`) still strides over its ASCII bytes alone.

Each of the SIMD skips above turns itself off for the rest of a call once it
has failed to skip anything several times in a row, so a hint that turns out
wrong for a particular input costs a bounded amount rather than compounding
over the whole scan.

## Measure the actual effect on your pattern

The hint is a bet on your workload, not a guarantee — it can make things
*slower* than the default if your real traffic doesn't match the assumption
(e.g. `prefer-no-match` on a byte class that's actually dense in your typical
input). Don't set it on intuition alone; measure it with `tools/pattest`
against a representative sample of your own inputs:

```bash
cd tools/pattest
make run ARGS="-pattern '<your pattern>' -mode find -inputs your_inputs.txt"
```

`-inputs` is a text file, one candidate input per line. `pattest` compiles
your exact pattern under no hint, `prefer-match`, and `prefer-no-match`,
buckets your inputs into matching/non-matching using Go's standard `regexp`
package as ground truth, and reports fuel and average wall-clock time for
each mode against each bucket — so you can see directly whether a hint helps
*your* traffic before shipping it. `make example-lm` / `make example-lnm` /
`make example-combined` (from `tools/pattest`) run pre-built demonstrations
of each case above if you want to see the shape of a real win first.

### Measuring a SET

A set-level hint is a different question — several of the effects listed
above (the union-scan run skip, the widened Shufti band, the packer split)
exist only on the set path, and `pattest` cannot reach any of them. Use
`tools/settest`, which takes the set from a YAML config file — the same
schema `regexped compile` reads, so it tests the set you would actually
ship:

```bash
cd tools/settest
make run ARGS="-config your_config.yaml -cap find -inputs your_inputs.txt"
```

It compiles your set three times varying only its `hints:`, drives whichever
capability you name with `-cap` (any of the five; optional when the set
declares just one), and reports the same fuel-and-time-per-bucket table.

Two things it adds, because a set has more places for a hint to land. First,
when a hint compiles to a byte-identical module it says so and skips the
measurement: that is a definitive "this hint cannot help this set", and it is
worth knowing before reading any timing. Second, each mode prints what the
compiler chose — literal frontend, scan-pair body, anchored body, bucket
count — which is where a set-level hint's effect actually shows up, and is
otherwise invisible.

`make example-lnm` and `make example-shufti` (from `tools/settest`) run
pre-built demonstrations of a real `prefer-no-match` win — one with no
literal frontend at all, one where the hint changes which frontend ships.

## Choosing the anchor literal

`anchor_literal:` is a different kind of hint: it names the literal a find
scans for (see [`anchor_literal:`](cli.md#anchor_literal--which-literal-the-find-scans-for)
in the CLI reference). Like the two above it never changes an answer, and like
them it is a bet on your traffic: the compiler scans for the pattern's FIRST
literal, and only you know whether a later one is rarer in your input.

Measured on `https?://[^/ ]+/api/v1/[a-z]+` over two 3,695-byte lines of 120
space-separated URLs (`tools/pattest/examples/anchor_literal_inputs.txt`),
fuel:

| input | scans for `http` (no hint) | `anchor_literal: '/api/v1/'` | Δ |
|---|---|---|---|
| no URL under `/api/v1/`, one call | 83,534 | 38,995 | −53.3% |
| 28 of them under `/api/v1/`, the whole drive (29 calls) | 71,117 | 76,650 | +7.8% |

The first row is the win: without the hint every URL is a candidate that pays a
walk over its host before `/api/v1/` fails. The second is what the hint costs
when the literal does occur: each hit walks back over the scheme and host, which
the unhinted find walked forward. Both are bounded, and the hint also made this
find provably linear (`compile --verbose=full`: `find: today — linear`, against
`find: switch — not provably linear` without it).

Measure it on your own inputs with `tools/pattest`, once without the hint and
once with it:

```bash
cd tools/pattest
make run ARGS="-pattern '<your pattern>' -mode find -inputs your_inputs.txt"
make run ARGS="-pattern '<your pattern>' -mode find -inputs your_inputs.txt -anchor-literal '<literal>'"
```

The second run prints whether the compiler took the literal, or why not — a
literal it cannot use leaves the module exactly as it is without the hint, so
an unchanged number with "not taken" means the hint did nothing, not that it
does not pay. `make example-anchor` runs the measurement above. pattest times
one call per input, so on a matching line it shows the cost up to the first
match, not a whole drive.
