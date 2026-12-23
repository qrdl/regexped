# What streaming costs

A [stream](streaming.md) reads its input in chunks. The whole-input export
reads it in one piece. This page measures the difference: the same regexps,
the same input, once through the whole-input export and once through the
stream, at five chunk sizes.

In short:

- A pattern's `find_func` stream costs 1.05× to 1.5× the whole-input find at
  4 KiB chunks, on ordinary input. It runs the same find over the bytes it keeps, so it jumps to
  a literal where the whole-input find does.
- `match_func`, the anchored set capabilities, the scan pair and a set's
  `find` cost 0.44× to 1.54× the whole-input export at 4 KiB chunks.
- A pattern's `groups_func` costs 0.16× to 1.14× the whole-input groups export
  at 4 KiB chunks. The exception is a whole-input export that jumps to a
  literal the pattern does not start with, which a `groups_func` stream cannot
  do: 16× on an input where that literal never appears.
- From 16 KiB up the chunk size hardly matters (4% at most). At 256 B a stream
  that skips most of its input costs up to 4 times as much as at 64 KiB: it
  pays a fixed cost per chunk, and there is little else to pay for.

The measurements were made on 2026-12-22 with
[`tools/streamtest`](../tools/streamtest/), which is also the tool to measure
your own config with.

## What is compared

Every export that can stream is compiled twice from one config: as the
whole-input export, and as a stream.

| Export | Whole-input drive | Stream drive |
|---|---|---|
| a pattern's `match_func` | one call over the whole input | `push` per chunk, then `finish` |
| a pattern's `find_func` | one call per match, each resuming after the previous match — what a generated iterator does | `push` per chunk, a `step` after every push until the stream wants input, then `finish` and the last steps |
| a set's `match_any`, `match_all`, `scan_any`, `scan_all` | one call | `push` per chunk, then `finish` |
| a pattern's `groups_func` | as `find_func`: one call per match, each writing every group's slots | as a pattern's `find_func`; every result carries every group's slots |
| a set's `find` | one call per matching position | as a pattern's `find_func` |

Both drives are what a generated stub does. The whole-input find hands over
the per-search block a stub hands over. The stream is driven through
`internal/streamstub`, the test harnesses' copy of a stub's stream code.

Both modules are standalone modules. All matching happens inside the module;
the tool calls exports and reads answers.

**The answers are checked.** Every stream's answer is compared with the
whole-input export's: the match's end, every find result, every group of
every `groups_func` result, every id. A
difference fails the run. For `match_any` and `scan_any` only "some member
matched" is compared, since a set with several matching members may answer
any of them.

## What the numbers count

**Fuel**: the number of WASM instructions the module executes, counted by
wasmtime. It is exact and the same on every machine, so a second run prints
the same numbers. It is not time. Instructions do not all cost the same, so
read a ratio as "about this much more work", not as a wall-clock prediction.

**Only the module is counted. What the caller does is not.** Three things
fall outside the count:

1. **A find stream's copies.** A find stream keeps an input buffer. The
   caller (the stub) copies every pushed chunk into it, and from time to time
   moves the bytes the stream still needs to the buffer's start. So every
   input byte is copied once more than in a whole-input call of a merged
   build, where nothing is copied at all. A one-shot stream (`match_func`,
   the scan pair, the anchored pair) scans each chunk where it is and has no
   such copy. [memory.md](memory.md) says what each output kind copies.
2. **The calls themselves.** A whole-input find makes one call per match. A
   find stream makes one `push` per chunk and one `step` call into the module
   per result, unless it was opened with a batch size. In a
   merged build a call is cheap. From JavaScript, or across a component
   boundary, every call is a boundary crossing, and on match-dense input the
   crossings can cost more than the matching.
3. **Allocation**: the stream's state block, input buffer and notes.

**The batch size** (`batch: true`,
[streaming.md](streaming.md#several-results-per-call-batch-true)) is not varied
in the tables: every stream takes one result per call. A larger batch changes
the fuel by a few percent. What it changes is the number of calls, and so the
wall-clock time of a match-dense stream wherever a call crosses a boundary, in
exactly the place the fuel count does not see.

## The inputs

Eight generated files, each a little over 1 MiB (1,048,576 bytes). They are
generated from a fixed seed by the tool itself (`streamtest -gen <kind>`), so
they are the same bytes everywhere.

| Kind | Bytes | What it is |
|---|---:|---|
| `log` | 1,048,611 | a service log of 11,046 lines: 80% `INFO`, 10% `DEBUG`, 6% `WARN`, 4% `ERROR` |
| `log-quiet` | 1,048,658 | the same log with nothing wrong in it: `INFO` and `DEBUG` lines only |
| `csv` | 1,048,604 | 15,018 rows of `id,name,email,status,amount,date` |
| `csv-broken` | 1,048,593 | the same file with one row of five fields at half its length |
| `secrets` | 1,048,589 | prose with a few config and source lines, and 96 planted secrets of 7 kinds, one about every 11 KB |
| `text` | 1,048,580 | the same text with no secret in it |
| `contacts` | 1,048,622 | prose with an e-mail address, a URL or a phone number about every 300 bytes |
| `contacts-rules` | 1,048,740 | 480 e-mail addresses, each followed by a rule of 1,500 to 2,500 dashes, between lines of prose |

Each scenario has an input with matches and one without (or, for the
anchored capabilities, one that matches as a whole and one that does not).

## Chunk sizes and settings

Chunks of 256 B, 1 KiB, 4 KiB, 16 KiB and 64 KiB. Every chunk of a run has the
same size, except the last.

Every entry is measured in byte mode, with every setting at its default,
except that a pattern which cannot stream without `max_input_buffer` has
`max_input_buffer: 64KiB`.

## Measure your own config

The configs measured here are small. Yours is the one that matters, and the
tool takes it as it is:

```bash
make -C tools/streamtest run ARGS="-config $PWD/regexped.yaml -input $PWD/access.log"
```

`-config` is the YAML `regexped compile` reads. `-input` is any file; repeat
the flag for several. `-chunks 512,8KiB` sets other chunk sizes, `-abs` prints
each stream's fuel per input byte in place of the ratio, `-md` prints
Markdown.

Every export that can stream is measured, whether or not its entry says
`streaming:`. An entry that says it keeps its settings. An entry that does not
is measured with `streaming: true`. An entry that cannot be compiled as a
stream is reported with the reason, and the run goes on:

```
pattern email   (every export)  not measured: needs max_input_buffer
set ov          (every export)  not measured: cannot stream as written
```

`make -C tools/streamtest doc` regenerates the inputs and prints every table
below.

## How to read a table

- **answer**: what the whole-input export reported. Every stream of the row
  reported the same.
- **whole-input fuel/byte**: the whole-input drive's fuel divided by the
  input's length.
- **256 B … 64 KiB**: the stream's fuel at that chunk size, as a multiple of
  the whole-input drive's. `1.28×` is 28% more instructions; `0.44×` is fewer
  than half.
- **notes**: for a find stream, the size of the notes buffer it held at its
  end. A `find_func` stream's grows with its input buffer. The others take one
  only once they re-read much more than they advance ("arm", see
  [Unbounded read-past](#unbounded-read-past)); `none` means they never did.

## Log file

`tools/streamtest/cases/log.yaml`: four single patterns and a set of six.

| Entry | Regexp |
|---|---|
| `error_line` | `(?m)^[^\n]* ERROR [^\n]*` — whole lines that hold ` ERROR ` |
| `timestamp` | `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z` — one per line |
| `ipv4` | `\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b` |
| `slow` | `took [0-9]{4,}ms` — requests of a second or more |
| set `events` | ` ERROR `, ` WARN `, `status=5[0-9][0-9]`, `connection (?:refused\|reset)`, `timeout after [0-9]+ms`, `user=[a-z0-9_]+ login failed` |

Over `log` (1,048,611 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern error_line | error_lines (find_func) | 434 matches | 2.01 | 2.98× | 1.53× | 1.17× | 1.08× | 1.05× | 256 B |
| pattern timestamp | timestamps (find_func) | 11,046 matches | 10.09 | 1.43× | 1.25× | 1.21× | 1.20× | 1.20× | 256 B |
| pattern ipv4 | ip_addresses (find_func) | 9,306 matches | 7.60 | 1.53× | 1.30× | 1.24× | 1.23× | 1.22× | 256 B |
| pattern slow | slow_requests (find_func) | 430 matches | 2.82 | 1.95× | 1.26× | 1.09× | 1.04× | 1.03× | 256 B |
| set events | events_any (scan_any) | id 5 | <0.01 | 0.85× | 0.85× | 0.85× | 0.85× | 0.85× |  |
| set events | events_all (scan_all) | 6 ids | 0.22 | 1.11× | 1.04× | 1.02× | 1.02× | 1.02× |  |
| set events | events_find (find) | 1,849 matches | 10.76 | 1.61× | 1.37× | 1.31× | 1.30× | 1.29× | none |

Over `log-quiet` (1,048,658 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern error_line | error_lines (find_func) | 0 matches | 1.31 | 3.94× | 1.74× | 1.18× | 1.05× | 1.01× | 256 B |
| pattern timestamp | timestamps (find_func) | 10,792 matches | 9.89 | 1.43× | 1.26× | 1.21× | 1.20× | 1.20× | 256 B |
| pattern ipv4 | ip_addresses (find_func) | 9,564 matches | 7.76 | 1.53× | 1.30× | 1.24× | 1.22× | 1.22× | 256 B |
| pattern slow | slow_requests (find_func) | 0 matches | 2.82 | 1.92× | 1.23× | 1.06× | 1.01× | 1.00× | 256 B |
| set events | events_any (scan_any) | none | 8.96 | 1.06× | 0.99× | 0.98× | 0.97× | 0.97× |  |
| set events | events_all (scan_all) | 0 ids | 8.96 | 1.06× | 0.99× | 0.98× | 0.97× | 0.97× |  |
| set events | events_find (find) | 0 matches | 9.71 | 1.70× | 1.44× | 1.37× | 1.35× | 1.35× | none |

What the rows show:

- **The four finds cost 1.06× to 1.24× at 4 KiB**, and 1.00× to 1.22× at
  64 KiB. A stream runs the whole-input find over the bytes it keeps, so it
  too jumps from one ` ERROR ` to the next with a SIMD scan (`error_line`), or
  looks for the literal inside `timestamp` and `ipv4`.
- **What a stream adds is the check at the end of each chunk**: which of the
  last bytes may still begin a match. For `error_line` that is the line the
  chunk ends in, so 256 B chunks, two or three lines each, cost 3× to 4×.
- **The set's scans cost 0.85× to 1.04×** from 1 KiB up, its find 1.29× to 1.44×.
- **`events_any` and `events_all` over `log` end early.** `scan_any` is done
  at the first event, and `scan_all` once all six members have been seen,
  early in the file; both drives then stop reading. Their rows over
  `log-quiet`, where nothing is found and everything is read, are the ones
  that say what a scan costs.

## CSV file

`tools/streamtest/cases/csv.yaml`: validation of the whole file with the
anchored capabilities, and two row finds.

| Entry | Regexp |
|---|---|
| `csv_file` | `(?:[0-9]+,[^,\n]+,[^,\n]+,[a-z]+,[0-9]+\.[0-9]{2},[0-9-]+\n)+` — the whole file is rows of six typed fields |
| `row` | `"?[0-9]+"?,[^,\n]+,[^\n]+` — every row |
| `failed_row` | `(?m)^[0-9]+,[^,\n]*,[^,\n]*,failed,[^\n]*` — rows whose status is `failed` |
| set `shape` | `(?:[^\n]*\n)+` (ends with a newline), `(?:[^,\n]*(?:,[^,\n]*){5}\n)+` (six fields in every row), `(?:[0-9]+,[^\n]*\n)+` (every row starts with a number), `[\x00-\x7f]+` (ASCII only) |

Over `csv` (1,048,604 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern csv_file | csv_valid (match_func) | match, end 1,048,604 | 17.34 | 0.46× | 0.44× | 0.44× | 0.44× | 0.44× |  |
| pattern row | csv_rows (find_func) | 15,018 matches | 7.64 | 2.51× | 1.69× | 1.49× | 1.44× | 1.42× | 256 B |
| pattern failed_row | failed_rows (find_func) | 748 matches | 10.18 | 1.52× | 1.14× | 1.05× | 1.02× | 1.02× | 256 B |
| set shape | csv_any_shape (match_any) | id 3 | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |
| set shape | csv_all_shapes (match_all) | 4 ids | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |

Over `csv-broken` (1,048,593 bytes), the rows that change; `match_any` is as
above and the two finds are within 0.01× of it:

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern csv_file | csv_valid (match_func) | no match | 8.64 | 0.46× | 0.45× | 0.44× | 0.44× | 0.44× |  |
| set shape | csv_all_shapes (match_all) | 3 ids | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |

What the rows show:

- **Validating the file with a `match_func` stream costs less than half the
  whole-input match**: 7.6 fuel per byte against 17.5. On the broken file both
  stop at the bad row, at half the input, and the ratio is the same.
- **The anchored set capabilities cost 0.71×**, at every chunk size.
- **The two finds cost 1.5× and 1.05× at 4 KiB.** `row` matches at every line
  and its last field, `[^\n]+`, runs to the line's end, so every chunk ends
  inside a match that has to be followed further: 11 fuel per byte against 7.6.
  At 256 B it costs 2.5×. `failed_row` looks for `,failed,` as the
  whole-input find does.

## Secret scanning

`tools/streamtest/cases/secrets.yaml`: the ten patterns of
`examples/wasmtime/rust/secret-scanner` as one set with `find`, `scan_any` and
`scan_all`, and two of them alone.

| Entry | Regexp |
|---|---|
| `aws_key` | `AKIA[0-9A-Z]{16}` |
| `jwt` | `eyJ[0-9a-zA-Z_\-]{20,}\.[0-9a-zA-Z_\-]{20,}\.` |
| set `secrets` | those two and `aws_secret_access_key\s*=\s*[0-9a-zA-Z/+]{40}`, `ghp_[0-9a-zA-Z]{36}`, `gho_[0-9a-zA-Z]{36}`, `ghu_[0-9a-zA-Z]{36}`, `xox[baprs]-[0-9a-zA-Z\-]{10,}`, `sk_live_[0-9a-zA-Z]{24,}`, `sk_test_[0-9a-zA-Z]{24,}`, `AIza[0-9A-Za-z\-_]{35}` |

Over `secrets` (1,048,589 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern aws_key | aws_keys (find_func) | 14 matches | 1.50 | 2.22× | 1.32× | 1.08× | 1.02× | 1.01× | 256 B |
| pattern jwt | jwts (find_func) | 14 matches | 1.35 | 2.94× | 1.49× | 1.12× | 1.03× | 1.01× | 256 B |
| set secrets | any_secret (scan_any) | id 0 | 0.04 | 1.81× | 1.55× | 1.26× | 1.26× | 1.26× |  |
| set secrets | which_secrets (scan_all) | 7 ids | 8.30 | 0.70× | 0.60× | 0.58× | 0.57× | 0.57× |  |
| set secrets | secrets_find (find) | 96 matches | 8.41 | 2.80× | 1.75× | 1.49× | 1.43× | 1.41× | none |

Over `text` (1,048,580 bytes), which holds no secret:

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern aws_key | aws_keys (find_func) | 0 matches | 1.48 | 2.23× | 1.32× | 1.08× | 1.02× | 1.01× | 256 B |
| pattern jwt | jwts (find_func) | 0 matches | 1.31 | 2.99× | 1.50× | 1.13× | 1.03× | 1.01× | 256 B |
| set secrets | any_secret (scan_any) | none | 8.19 | 1.83× | 1.59× | 1.54× | 1.54× | 1.54× |  |
| set secrets | which_secrets (scan_all) | 0 ids | 8.19 | 1.82× | 1.59× | 1.54× | 1.52× | 1.52× |  |
| set secrets | secrets_find (find) | 0 matches | 8.19 | 2.86× | 1.79× | 1.52× | 1.45× | 1.44× | none |

What the rows show:

- **A find for a secret with a fixed prefix streams almost for free from
  4 KiB up**: 1.08× to 1.13× at 4 KiB, 1.01× at 64 KiB. Both the whole-input
  find and the stream scan for the prefix (`AKIA`, `eyJ`) with SIMD and read
  almost nothing else, at about 1.5 fuel per byte.
- **This is where the chunk size matters most**: the same streams cost 1.3×
  to 1.5× at 1 KiB and 2.2× to 3× at 256 B. A stream that skips through its
  input pays a fixed cost per chunk to start and stop its scan. At 1.5 fuel
  per byte that fixed cost shows; at 30 fuel per byte it does not.
- **The set's streams cost 1.4× to 1.55×** at 4 KiB and more where everything
  is read. `scan_all` over `secrets` costs 0.58×.
- **`any_secret` over `secrets` ends at the first secret**, a few kilobytes
  in. Both drives read almost nothing, and the ratio of two such small numbers
  says little. The `text` row is the cost of a scan that finds nothing.

## Capture groups

`tools/streamtest/cases/groups.yaml`: four `groups_func` patterns, three for
the log and one for the CSV file, each measured over both inputs: over the
other input it finds nothing.

| Entry | Regexp |
|---|---|
| `level_line` | `(?m)^([0-9-]+)T[0-9:]+Z [a-z0-9-]+ (ERROR\|WARN) \[([a-z]+)\]` — the date, level and component of every WARN or ERROR line |
| `login` | `user=([a-z]+)_([0-9]+) login (ok\|failed)` — every login |
| `request` | `(GET\|POST\|PUT\|DELETE) (/[^ ]*) status=([0-9]{3}) took ([0-9]+)ms` — every request |
| `row` | `(?m)^([0-9]+),([^,\n]+),([^,\n@]+)@([^,\n]+),([a-z]+),([0-9]+)\.([0-9]{2}),([0-9-]+)$` — every CSV row, field by field |

Over `log` (1,048,611 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern level_line | level_lines (groups_func) | 1,089 matches | 25.04 | 0.81× | 0.76× | 0.75× | 0.74× | 0.74× | none |
| pattern login | logins (groups_func) | 2,429 matches | 5.15 | 0.99× | 0.73× | 0.67× | 0.65× | 0.65× | none |
| pattern request | requests (groups_func) | 6,668 matches | 26.23 | 0.43× | 0.36× | 0.35× | 0.34× | 0.34× | none |
| pattern row | rows (groups_func) | 0 matches | 33.40 | 0.66× | 0.61× | 0.60× | 0.60× | 0.59× | none |

Over `csv` (1,048,604 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern level_line | level_lines (groups_func) | 0 matches | 1.44 | 17.22× | 16.48× | 16.30× | 16.25× | 16.24× | none |
| pattern login | logins (groups_func) | 0 matches | 1.31 | 2.41× | 1.35× | 1.09× | 1.02× | 1.01× | none |
| pattern request | requests (groups_func) | 0 matches | 1.31 | 3.17× | 1.54× | 1.14× | 1.03× | 1.01× | none |
| pattern row | rows (groups_func) | 15,018 matches | 145.68 | 0.17× | 0.16× | 0.16× | 0.16× | 0.16× | none |

What the rows show:

- **A `groups_func` stream follows every byte with an automaton of its own**,
  which tracks the groups in the walk that finds the match, with no second
  pass over it: 18.8, 3.5, 9.2 and 19.8 fuel per byte over `log` at 4 KiB.
- **The whole-input groups export costs more than the whole-input find**,
  so the ratios are lower than a find's: it finds the match and then walks it
  again with the capture engine. `row` and `level_line` take Backtracking
  (`(?m)^` and `$` keep a pattern off the TDFA), and `row` costs 145.7 fuel
  per byte there against 23.3 for the stream.
- **`level_line` over `csv` costs 16×.** The whole-input export scans for a
  two-byte literal inside the pattern and finds none, at 1.4 fuel per byte. The
  stream reads forward only and walks the input byte by byte, at 23.4 fuel
  per byte. A `find_func` stream of the same pattern scans for the literal.

## Unbounded read-past

How many bytes a stream has to keep is a fixed number for some patterns. For
others it has no limit, and such a pattern streams only with
`max_input_buffer: SIZE`, the most bytes one stream may keep (see
[streaming.md](streaming.md#what-a-find-stream-keeps-max_input_buffer)).

`tools/streamtest/cases/unbounded-64k.yaml` and `unbounded-1m.yaml` hold the
same two entries, with `max_input_buffer: 64KiB` and `max_input_buffer: 1MiB`.

| Entry | Regexp |
|---|---|
| `email` | `[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}` |
| set `contacts` | that one, `https?://[a-z0-9./-]+` and `\+[0-9]{1,3} [0-9]{3} [0-9]{4}` |

The e-mail pattern is the unbounded one. After `frank.moore@example.com` a
run of dashes is still made of domain characters, so the match could still
grow if another `.xx` followed. The stream reads to the end of the run before
it knows the match ended at `.com`, and then has to resume right after the
match and read the run again.

Two inputs:

- `contacts`: ordinary prose with addresses. Nothing follows an address but a
  space, so a stream reads one byte past each match.
- `contacts-rules`: every address is followed by 1,500 to 2,500 dashes, which
  every search has to read again. The set's stream sees that it is re-reading
  far more than it advances, and **arms**: it asks for a notes buffer and
  switches to a second copy of its automaton that keeps notes, which is what
  keeps a hostile input linear.

With `max_input_buffer: 64KiB`, over `contacts` (1,048,622 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern email | emails (find_func) | 1,378 matches | 3.11 | 2.02× | 1.33× | 1.15× | 1.11× | 1.10× | 256 B |
| set contacts | contacts_find (find) | 5,553 matches | 48.73 | 0.60× | 0.51× | 0.48× | 0.48× | 0.48× | none |

With `max_input_buffer: 64KiB`, over `contacts-rules` (1,048,740 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern email | emails (find_func) | 480 matches | 83.42 | 0.23× | 0.41× | 0.65× | 0.94× | 1.01× | 393,782 B |
| set contacts | contacts_find (find) | 607 matches | 151.42 | 1.00× | 0.97× | 0.96× | 0.96× | 0.96× | 4 KiB |

With `max_input_buffer: 1MiB` every cell of both tables is the same.

What the rows show:

- **The value of `max_input_buffer` does not change the cost.** It is a limit
  on memory, not a tuning knob: 64 KiB and 1 MiB gave the same fuel on both
  inputs. The value decides one thing: a stream that would have to keep more
  bytes than it allows fails with the input-buffer-cap error. Had a rule of
  dashes here been longer than the limit, that row would be an error and not a
  number.
- **`email` as a stream costs 1.15×** over ordinary text: it jumps from `@` to
  `@` with a SIMD scan, as the whole-input find does. Over the hostile input
  it costs LESS than the whole-input find in small chunks (0.23× at 256 B),
  because at each search it holds only the bytes that arrived so far, not
  the whole run of dashes.
- **The set's stream costs less than its whole-input `find`**: half as much on
  ordinary text (0.48×), and a little less on the hostile one (0.96×).

## What decides a stream's cost

1. **Which export it is.** A `find_func` stream runs the whole-input find over
   the bytes it keeps. Every other stream walks its input once, forward, with
   an automaton of its own.
2. **How much of the input ends in an undecided match.** After every push a
   `find_func` stream checks which of the last bytes may still begin a match,
   and a match that a chunk cuts is followed again when more of it arrives.
   Patterns whose matches fill the input (`row`) pay most, a pattern whose
   first bytes are rare (`aws_key`) almost nothing.
3. **On the other streams, whether the pattern starts with a literal or loops
   over most bytes.** A `groups_func` stream or a set's scan jumps to a
   literal the pattern starts with (`login`, `request`), and crosses a loop
   few bytes leave (`[^\n]*`, `[^,\n]*`) 16 bytes at a time. `regexped compile
   --verbose=full` lists both under the stream, "while idle" and "in a looping
   state". Otherwise it walks byte by byte, at 17 to 26 fuel per byte. In
   Unicode mode a loop such as `[^\n]*` is left by every byte of a non-ASCII
   character, so the probe stops at each one: ASCII text is crossed as in byte
   mode, text with few ASCII characters costs up to a third more than a
   byte-by-byte walk. A `match_func` stream crosses such loops the same way: a
   check that a 1 MiB log is whole lines (`(?:[^\n]*\n)+`) costs 2.7 fuel per
   byte over ASCII text, 3.8 with one line in ten in Cyrillic, and 10.7 over
   all-Cyrillic text, against 8.9 walked byte by byte.
4. **The chunk size, below about 4 KiB.** Between 16 KiB and 64 KiB no row
   differs by more than 4%, except on the hostile input. At 256 B a stream that
   skips through its input can cost 4 times as much as at 64 KiB.
5. **Not the `max_input_buffer` value**, and the batch size only by a few
   percent in fuel (it is the call count it changes).

Sets come out better than single patterns in these measurements. A set's
whole-input capabilities cost 9 to 50 fuel per byte here on ordinary input
where everything is read, so there is less of a jump for a stream to lose.
