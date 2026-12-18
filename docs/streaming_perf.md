# What streaming costs

A [stream](streaming.md) reads its input in chunks. The whole-input export
reads it in one piece. This page measures the difference: the same regexps,
the same input, once through the whole-input export and once through the
stream, at five chunk sizes.

In short:

- A stream's cost barely depends on the chunk size from 16 KiB up (2% at
  most), and little from 4 KiB up (8% at most). At 256 B a stream costs from
  under 1% more than at 64 KiB (one that walks every byte) to 2.5 times as
  much (one that skips most of its input).
- `match_func`, the anchored set capabilities, the scan pair and a set's
  `find` cost 0.44× to 1.37× the whole-input export at 4 KiB chunks.
- A pattern's `find_func` costs 1.07× to 1.15× the whole-input find at 4 KiB
  chunks when the pattern starts with a literal. It costs 1.3× to 5.5× when
  the whole-input find jumps through the input looking for a literal that is
  not at the pattern's start, which a stream cannot do. The low end is
  patterns that spend their time in a loop over most bytes, such as
  `[^\n]*`: a stream crosses such a loop 16 bytes at a time. The high end is
  patterns with no such loop: the stream walks every byte.
- A pattern's `groups_func` costs about what its `find_func` stream costs,
  0.16× to 1.14× the whole-input groups export at 4 KiB chunks. The
  exception is again a whole-input export that jumps to a literal the
  pattern does not start with: 16× on an input where that literal never
  appears.

The measurements were made on 2026-12-09 (capture groups: 2026-12-14) with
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
   find stream makes one `push` per chunk and, at the default
   `results_per_call: 1`, one `step` call into the module per result. In a
   merged build a call is cheap. From JavaScript, or across a component
   boundary, every call is a boundary crossing, and on match-dense input the
   crossings can cost more than the matching.
3. **Allocation**: the stream's state block, input buffer and notes.

**`results_per_call`** is not varied in the tables, because it changes the
fuel little: with `results_per_call: 16` the two match-dense finds of the log
below (`timestamps`, `events_find`) burn 3.7% and 2.4% less fuel at 4 KiB
chunks, and 64 only 0.2% more. What it changes is the number of calls: one
`step` call then brings up to 16 results out of the module. Raising it can
cut the boundary crossings of a match-dense stream many times over, and so
its wall-clock time, in exactly the place the fuel count does not see.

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

Every entry is measured with `streaming: true` and every setting at its
default, in byte mode. The one exception is the last section, whose patterns
cannot stream without `unbounded_buffer`.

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
pattern email   (every export)  not measured: needs unbounded_buffer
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
  end. `none` means the stream never armed (see
  [Unbounded read-past](#unbounded-read-past)).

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
| pattern error_line | error_lines (find_func) | 434 matches | 2.02 | 2.23× | 1.84× | 1.74× | 1.71× | 1.71× | none |
| pattern timestamp | timestamps (find_func) | 11,046 matches | 10.09 | 2.60× | 2.52× | 2.50× | 2.50× | 2.49× | none |
| pattern ipv4 | ip_addresses (find_func) | 9,306 matches | 7.60 | 2.60× | 2.49× | 2.46× | 2.46× | 2.45× | none |
| pattern slow | slow_requests (find_func) | 430 matches | 2.86 | 1.83× | 1.28× | 1.15× | 1.12× | 1.11× | none |
| set events | events_any (scan_any) | id 5 | <0.01 | 0.85× | 0.85× | 0.85× | 0.85× | 0.85× |  |
| set events | events_all (scan_all) | 6 ids | 0.22 | 1.11× | 1.04× | 1.02× | 1.02× | 1.02× |  |
| set events | events_find (find) | 1,849 matches | 10.76 | 1.61× | 1.37× | 1.31× | 1.30× | 1.29× | none |

Over `log-quiet` (1,048,658 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern error_line | error_lines (find_func) | 0 matches | 1.31 | 3.29× | 2.69× | 2.54× | 2.51× | 2.50× | none |
| pattern timestamp | timestamps (find_func) | 10,792 matches | 9.89 | 2.68× | 2.60× | 2.58× | 2.57× | 2.57× | none |
| pattern ipv4 | ip_addresses (find_func) | 9,564 matches | 7.76 | 2.56× | 2.45× | 2.42× | 2.42× | 2.41× | none |
| pattern slow | slow_requests (find_func) | 0 matches | 2.86 | 1.85× | 1.28× | 1.14× | 1.11× | 1.10× | none |
| set events | events_any (scan_any) | none | 8.96 | 1.06× | 0.99× | 0.98× | 0.97× | 0.97× |  |
| set events | events_all (scan_all) | 0 ids | 8.96 | 1.06× | 0.99× | 0.98× | 0.97× | 0.97× |  |
| set events | events_find (find) | 0 matches | 9.71 | 1.70× | 1.44× | 1.37× | 1.35× | 1.35× | none |

What the rows show:

- **`error_line` costs 1.7× to 2.5×** from 4 KiB up. Its whole-input find
  costs 1.3 to 2 fuel per byte, because it does not walk the log: it jumps
  from one ` ERROR ` to the next with a SIMD scan and reads only the lines
  that hold one. A stream cannot jump: the pattern begins with `(?m)^[^\n]*`,
  so every line is a possible match until its end, and the stream has to
  follow every line. It does so at 3.3 to 3.5 fuel per byte, because inside a
  line its automaton sits in a loop that only a newline or the start of
  ` ERROR ` leaves, and a stream crosses such a loop 16 bytes at a time with
  a SIMD probe (`compile --verbose` reports it as "in a looping state").
  Without that it walked every byte, at 29 fuel per byte: 15× to 22×.
- **`timestamp` and `ipv4` cost 2.4× to 2.6×.** Their whole-input finds look
  for a literal inside the pattern (`compile --verbose` reports "SIMD
  literal, mandatory literal"). The streams have no loop to cross and walk
  every byte of every match attempt, at 19 to 26 fuel per byte.
- **`slow`** starts with the literal `took `, which a stream scans for too.
  Its stream costs 3.2 fuel per byte at 64 KiB chunks against 2.9.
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
| pattern csv_file | csv_valid (match_func) | match, end 1,048,604 | 17.51 | 0.45× | 0.44× | 0.44× | 0.44× | 0.44× |  |
| pattern row | csv_rows (find_func) | 15,018 matches | 7.75 | 1.50× | 1.37× | 1.34× | 1.33× | 1.33× | none |
| pattern failed_row | failed_rows (find_func) | 748 matches | 10.19 | 2.06× | 1.96× | 1.93× | 1.93× | 1.93× | none |
| set shape | csv_any_shape (match_any) | id 3 | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |
| set shape | csv_all_shapes (match_all) | 4 ids | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |

Over `csv-broken` (1,048,593 bytes), the rows that change; `match_any` is as
above and the two finds are within 0.01× of it:

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern csv_file | csv_valid (match_func) | no match | 8.72 | 0.45× | 0.44× | 0.44× | 0.44× | 0.44× |  |
| set shape | csv_all_shapes (match_all) | 3 ids | 21.75 | 0.72× | 0.71× | 0.71× | 0.71× | 0.71× |  |

What the rows show:

- **Validating the file with a `match_func` stream costs less than half the
  whole-input match**: 7.6 fuel per byte against 17.5. On the broken file both
  stop at the bad row, at half the input, and the ratio is the same.
- **The anchored set capabilities cost 0.71×**, at every chunk size.
- **The two finds cost 1.3× and 1.9×.** The whole-input finds skip with a SIMD
  scan (`row` to the bytes a row can start with, `failed_row` to the literal
  `,failed,`). The streams follow every row, but cross the long fields
  (`[^\n]+`, `[^,\n]*`) 16 bytes at a time, at 10 and 20 fuel per byte. A row
  find matches at every line, so a stream of it is never idle.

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
| pattern aws_key | aws_keys (find_func) | 14 matches | 1.50 | 1.99× | 1.26× | 1.07× | 1.02× | 1.00× | none |
| pattern jwt | jwts (find_func) | 14 matches | 1.35 | 2.47× | 1.31× | 1.07× | 1.00× | 0.99× | none |
| set secrets | any_secret (scan_any) | id 0 | 0.04 | 1.81× | 1.55× | 1.26× | 1.26× | 1.26× |  |
| set secrets | which_secrets (scan_all) | 7 ids | 8.30 | 0.70× | 0.60× | 0.58× | 0.57× | 0.57× |  |
| set secrets | secrets_find (find) | 96 matches | 9.82 | 2.40× | 1.50× | 1.28× | 1.23× | 1.21× | none |

Over `text` (1,048,580 bytes), which holds no secret:

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern aws_key | aws_keys (find_func) | 0 matches | 1.48 | 2.00× | 1.26× | 1.07× | 1.02× | 1.00× | none |
| pattern jwt | jwts (find_func) | 0 matches | 1.31 | 2.52× | 1.34× | 1.09× | 1.02× | 1.01× | none |
| set secrets | any_secret (scan_any) | none | 9.50 | 1.57× | 1.37× | 1.33× | 1.32× | 1.32× |  |
| set secrets | which_secrets (scan_all) | 0 ids | 9.50 | 1.57× | 1.37× | 1.32× | 1.31× | 1.31× |  |
| set secrets | secrets_find (find) | 0 matches | 9.50 | 2.47× | 1.54× | 1.31× | 1.25× | 1.24× | none |

What the rows show:

- **A find for a secret with a fixed prefix streams for free from 4 KiB up**:
  1.07× at 4 KiB, 0.99× to 1.00× at 64 KiB. Both the whole-input find and the stream
  scan for the prefix (`AKIA`, `eyJ`) with SIMD and read almost nothing else,
  at about 1.5 fuel per byte.
- **This is where the chunk size matters most**: the same streams cost 1.3×
  at 1 KiB and 2× to 2.5× at 256 B. A stream that skips through its input
  pays a fixed cost per chunk to start and stop its scan. At 1.5 fuel per
  byte that fixed cost shows; at 30 fuel per byte it does not.
- **The set's streams cost 1.25× to 1.35×** at 4 KiB and more where everything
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
| pattern row | rows (groups_func) | 0 matches | 35.44 | 0.62× | 0.58× | 0.56× | 0.56× | 0.56× | none |

Over `csv` (1,048,604 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern level_line | level_lines (groups_func) | 0 matches | 1.44 | 17.22× | 16.48× | 16.30× | 16.25× | 16.24× | none |
| pattern login | logins (groups_func) | 0 matches | 1.31 | 2.41× | 1.35× | 1.09× | 1.02× | 1.01× | none |
| pattern request | requests (groups_func) | 0 matches | 1.31 | 3.17× | 1.54× | 1.14× | 1.03× | 1.01× | none |
| pattern row | rows (groups_func) | 15,018 matches | 145.68 | 0.17× | 0.16× | 0.16× | 0.16× | 0.16× | none |

What the rows show:

- **A groups stream costs about what a find stream of the same regexp
  costs.** The same four regexps as `find_func` streams, at 4 KiB: 18.0,
  2.8, 6.9 and 19.8 fuel per byte over `log`; as `groups_func` streams 18.8,
  3.5, 9.2 and 19.8. The stream tracks the groups in the walk that finds the
  match, with no second pass over it.
- **The whole-input groups export costs more than the whole-input find**,
  so the ratios are lower than a find's: it finds the match and then walks it
  again with the capture engine. `row` and `level_line` take Backtracking
  (`(?m)^` and `$` keep a pattern off the TDFA), and `row` costs 145.7 fuel
  per byte there against 23.3 for the stream.
- **`level_line` over `csv` costs 16×.** The whole-input export scans for a
  two-byte literal inside the pattern and finds none, at 1.4 fuel per byte. The
  stream reads forward only and walks the input byte by byte, at 23.4 fuel
  per byte. Its `find_func` stream costs the same 16×.

## Unbounded read-past

To decide where a match ends, a stream may have to read past the end. For
most patterns that is a fixed number of bytes. For some it has no limit, and
such a pattern streams only with `unbounded_buffer: SIZE`, the most bytes one
stream may keep (see [streaming.md](streaming.md#read-past-and-unbounded_buffer)).

`tools/streamtest/cases/unbounded-64k.yaml` and `unbounded-1m.yaml` hold the
same two entries, with `unbounded_buffer: 64KiB` and `unbounded_buffer: 1MiB`.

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
  space, so the stream reads one byte past each match. It never **arms**.
- `contacts-rules`: every address is followed by 1,500 to 2,500 dashes. The
  stream re-reads each run, sees that it is re-reading far more than it
  advances, and arms: it asks for a notes buffer and switches to a second
  copy of its automaton that keeps notes, which is what keeps a hostile input
  linear.

With `unbounded_buffer: 64KiB`, over `contacts` (1,048,622 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern email | emails (find_func) | 1,378 matches | 3.11 | 5.89× | 5.58× | 5.50× | 5.48× | 5.48× | none |
| set contacts | contacts_find (find) | 5,553 matches | 48.73 | 0.60× | 0.51× | 0.48× | 0.48× | 0.48× | none |

With `unbounded_buffer: 64KiB`, over `contacts-rules` (1,048,740 bytes):

| entry | export | answer | whole-input fuel/byte | 256 B | 1 KiB | 4 KiB | 16 KiB | 64 KiB | notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| pattern email | emails (find_func) | 480 matches | 83.42 | 1.73× | 1.72× | 1.72× | 1.72× | 1.72× | 4 KiB |
| set contacts | contacts_find (find) | 607 matches | 151.42 | 1.00× | 0.97× | 0.96× | 0.96× | 0.96× | 4 KiB |

With `unbounded_buffer: 1MiB` every cell of both tables is the same.

What the rows show:

- **The value of `unbounded_buffer` does not change the cost.** It is a limit
  on memory, not a tuning knob: 64 KiB and 1 MiB gave the same fuel on both
  inputs, and the notes buffer was 4 KiB in both, sized from what the stream
  actually re-read. The value decides one thing: a stream that would have to
  keep more bytes than it allows fails with the unbounded-buffer-cap error.
  Had a rule of dashes here been longer than the cap, that row would be an
  error and not a number.
- **An armed stream is dear in absolute terms**: 143 fuel per input byte for
  `email` over `contacts-rules`, against 17 over `contacts`. Most of that is
  the input: every run of dashes is read twice, with notes. The whole-input
  find pays for the same input too (83 fuel per byte against 3), so the
  stream's multiple is lower on the hostile input (1.7×) than on the ordinary
  one (5.5×).
- **`email` over ordinary text costs 5.5×**, the dearest stream on this page,
  and not because of the read-past. The whole-input find jumps from `@` to
  `@` with a SIMD scan. The stream cannot, and it has no loop to cross
  either: the loop of `[a-z0-9._%+-]+` is left by a space, and in text a
  probe that stops at every space costs more than it saves. So the stream
  walks every byte, at 17 fuel per byte.
- **The set's stream costs less than its whole-input `find`**: half as much on
  ordinary text (0.48×), and a little less on the hostile one (0.96×).

## What decides a stream's cost

1. **Whether the whole-input find can jump.** A whole-input find sees the
   whole input, so it may scan for a literal anywhere in the pattern and work
   backwards from each hit. A stream reads forward only. When the pattern
   starts with a literal, the stream scans for it as well and costs about the
   same (`aws_key`, `jwt`, `slow`). When it does not, the stream has to
   follow every attempt to its end, whatever the whole-input find costs.
   `regexped compile --verbose` names the whole-input find's scan. If it
   says "SIMD literal" or "SIMD pair probe" and the pattern does not begin
   with that literal, expect the stream to cost more.
2. **Whether the pattern loops over most bytes.** An attempt that sits in a
   loop few bytes leave (`[^\n]*`, `[^,\n]*`, `.*?` before a literal) is
   crossed 16 bytes at a time: 3.3 to 20 fuel per byte here (`error_line`,
   `row`, `failed_row`). `regexped compile --verbose` lists these loops under
   the stream, as "in a looping state". A set's find crosses them too,
   whether its members run in one automaton or side by side. An attempt with
   no such loop, or one that common bytes leave, is walked byte by byte at 17
   to 26 fuel per byte
   (`timestamp`, `ipv4`, `email`). In Unicode mode a loop such as `[^\n]*`
   is left by every byte of a non-ASCII character, so the probe stops at each
   one: ASCII text is crossed as in byte mode, text with few ASCII characters
   costs up to a third more than a byte-by-byte walk (about 40 fuel per
   byte). A `match_func` stream crosses such loops the same way: a check
   that a 1 MiB log is whole lines (`(?:[^\n]*\n)+`) costs 2.7 fuel per byte
   over ASCII text, 3.8 with one line in ten in Cyrillic, and 10.7 over
   all-Cyrillic text, against 8.9 walked byte by byte.
3. **How dense the matches are.** A find that matches on every line (`row`,
   `timestamp`) is never idle, so its stream cannot skip between matches.
4. **The chunk size, below about 4 KiB.** Between 16 KiB and 64 KiB no row
   differs by more than 2%, and between 4 KiB and 64 KiB by more than 8%. At
   256 B a stream that skips through its input can cost 2.5 times as much as
   at 64 KiB.
5. **Not the `unbounded_buffer` value**, and `results_per_call` only by a few
   percent in fuel (it is the call count it changes).

Sets come out better than single patterns in these measurements. A set's
whole-input capabilities cost 9 to 50 fuel per byte here on ordinary input
where everything is read, so there is less of a jump for a stream to lose.
