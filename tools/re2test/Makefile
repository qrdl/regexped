.PHONY: notes-armed stream stream-unicode stream-custom setcaps-stream setcaps-unicode-stream test exhaustive unicode unicode-all unicode-groups custom-unicode custom-tests-unicode unicode-variants unicode-ext unicode-likely unicode-force-backtrack unicode-bt-fallback unicode-notes-armed sets-unicode-all sets-unicode-likely custom adjusted sets sets-likely sets-unicode sets-exhaustive set-batch likelymatch likelynomatch force-backtrack-likelynomatch matchonly findonly groupsonly clean

TESTDATA     := re2-exhaustive.txt
TESTDATA_BZ2 := $(shell go env GOROOT)/src/regexp/testdata/re2-exhaustive.txt.bz2
CUSTOM       := custom-tests.txt
CUSTOM_SETS  := custom-sets.txt
CUSTOM_SETS_UNICODE := custom-sets-unicode.txt
ADJUSTED     := re2-adjusted.txt
UNICODE_VARIANTS := re2-unicode.txt
CUSTOM_UNICODE := custom-tests-unicode.txt

# RE2TEST_FLAGS is appended to every re2test invocation below, so one flag can
# be applied to the whole suite — e.g. `make test RE2TEST_FLAGS=--bt-fallback-always`
# runs every target with every Backtracking program answered by its memoised
# fallback body alone. From the repository root, `make re2test RE2TEST_FLAGS=...`
# reaches here through MAKEFLAGS. Empty by default: no invocation changes.
RE2TEST_FLAGS ?=

$(TESTDATA): $(TESTDATA_BZ2)
	bzip2 -dk -c $< > $@

# --all-matches closes the corpus's OTHER blind spot. re2-exhaustive.txt carries
# four columns, so col4 (every match) is absent and only the FIRST match of each
# row is ever checked. A pattern whose first match is right and whose later ones
# are wrong passed — which is half of why `\b` could skip every boundary after a
# word character, since its first match is at position 0 and was always found.
# The flag synthesises col4 from a Go oracle for rows that lack one: 4.9M rows,
# and it costs about 40% more wall time than the bare run.
exhaustive: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --all-matches $(TESTDATA)

# unicode compiles the corpus's six blocks with characters above 0x7F in
# Unicode mode and judges them against RE2's OWN columns — byte offsets, `.`
# reading a whole character — an oracle that is not Go. A \B row over such
# input is judged where RE2's columns equal Go's and skipped where RE2's \B
# holds inside a character (337 rows; Go's own exhaustive test skips every \B
# row over such input); --all-matches still adds Go's every-match column — for
# non-ASCII input too, which byte mode leaves to the twin — except where Go and
# Unicode mode differ by design (input that is not valid UTF-8, for a pattern
# that can match U+FFFD; this corpus has no such input). Never with
# --high-bytes, whose ASCII-twin oracle holds for byte mode only.
unicode: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --all-matches $(TESTDATA)

# unicode-all compiles EVERY block in Unicode mode, the all-ASCII ones too
# (-unicode-all): their answers are byte mode's — no character above 0x7F to
# read differently — but each pattern is lowered and its engine chosen as
# Unicode mode does, which `unicode`, skipping those blocks, never exercises.
# unicode-groups is the same over the capture-adjusted corpus with
# --validate-groups: the corpus's capture bodies, TDFA and Backtracking, in
# Unicode mode. custom-unicode runs custom-tests.txt that way, its rows naming
# characters above 0x7F — which `custom` skips in byte mode — included.
unicode-all: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode -unicode-all --all-matches $(TESTDATA)

unicode-groups: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) -unicode -unicode-all --validate-groups $(ADJUSTED)

custom-unicode:
	go run . $(RE2TEST_FLAGS) -unicode -unicode-all --validate-groups $(CUSTOM)

# The byte-mode targets' modes in Unicode mode, over the whole corpus
# (-unicode -unicode-all): each re-runs its byte-mode counterpart's legs with
# every pattern compiled — lowered, routed, emitted — as Unicode mode does.
# Outside `test`; unicode-ext runs them all.
U := -unicode -unicode-all

unicode-ext: unicode-all unicode-groups custom-unicode custom-tests-unicode unicode-variants unicode-likely unicode-force-backtrack unicode-bt-fallback unicode-notes-armed sets-unicode-all sets-unicode-likely

# custom-tests-unicode.txt: single patterns written for Unicode mode — \p{..},
# non-ASCII literals and ranges, (?i) over whole fold orbits, `.` and negated
# classes, empty matches and \b/\B/(?m) beside multi-byte characters, captures,
# runs long enough for the character skips, invalid input — over every mode the
# byte-mode targets run. Its rows are Go's answers without U+FFFD, regenerated
# with `go run ./make_adjusted -unicode-regen custom-tests-unicode.txt`.
custom-tests-unicode:
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --search-block=armed $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --search-block=off $(CUSTOM_UNICODE)
	for w in engines one-read jump; do \
		go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --groups-way=$$w $(CUSTOM_UNICODE) || exit 1; \
	done
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --likelymatch $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --likelynomatch $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --search-block=armed --likelymatch $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --force-backtrack $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --force-backtrack --likelynomatch $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --force-backtrack --search-block=armed $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --force-backtrack --bt-fallback-always $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --match-only $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --find-only $(CUSTOM_UNICODE)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --groups-only $(CUSTOM_UNICODE)

# The adjusted corpus's patterns over Unicode VARIANTS of its strings — a
# 2-byte character inside each, 3- and 4-byte ones around it, a stray 0xFF and
# a cut sequence — with every column, every match included, computed by Go
# over the pattern without U+FFFD: Unicode mode's own answers, invalid input
# included (-unicode-oracle). The corpus has six blocks of non-ASCII input
# and no invalid UTF-8; this is the rest of it.
$(UNICODE_VARIANTS): $(ADJUSTED)
	go run ./make_adjusted -unicode-variants $(ADJUSTED) $(UNICODE_VARIANTS)

unicode-variants: $(UNICODE_VARIANTS)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups $(UNICODE_VARIANTS)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --search-block=armed $(UNICODE_VARIANTS)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle --validate-groups --force-backtrack $(UNICODE_VARIANTS)

unicode-likely: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --likelymatch $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --likelymatch --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --likelymatch --validate-groups $(CUSTOM)
	go run . $(RE2TEST_FLAGS) $(U) --likelynomatch $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --likelynomatch --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --likelynomatch --validate-groups $(CUSTOM)

unicode-force-backtrack: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --force-backtrack $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --force-backtrack --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --force-backtrack --validate-groups $(CUSTOM)
	go run . $(RE2TEST_FLAGS) $(U) --force-backtrack --likelynomatch --validate-groups $(ADJUSTED)

# Every Backtracking program answered by its memoised fallback alone; a -2 is
# a failure here.
unicode-bt-fallback: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --bt-fallback-always --force-backtrack --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --bt-fallback-always --force-backtrack --validate-groups $(CUSTOM)

unicode-notes-armed: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --search-block=armed --all-matches $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --search-block=armed --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) $(U) --search-block=armed --validate-groups $(CUSTOM)
	go run . $(RE2TEST_FLAGS) $(U) --search-block=armed --likelymatch --all-matches $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --search-block=armed --force-backtrack --validate-groups $(ADJUSTED)

# `sets` and `sets-likely` in Unicode mode over the whole corpus — the
# all-ASCII blocks too, which sets-unicode skips.
sets-unicode-all: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=8  --sample=200 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=16 --sample=150 --set-shuffle --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=70 --sample=60  --set-shuffle --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=16 --sample=150 --set-shuffle --set-subset --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=8 --sample=250 --set-bt=1 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=8 --sample=200 --set-batch --set-profiles=batch $(TESTDATA)

sets-unicode-likely: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=8  --sample=200 --likelymatch   --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=16 --sample=150 --set-shuffle --likelymatch   --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=8  --sample=200 --likelynomatch --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=16 --sample=150 --set-shuffle --likelynomatch --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=0  --likelymatch   --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) $(U) --sets --set-chunk=0  --likelynomatch --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)

custom:
	# Expectation file vs Go, no WASM involved. Was commented out while its
	# col0 oracle was wrong (it used a leftmost-first find plus a span check
	# instead of matching the export's actual contract, and reported 167 false
	# disagreements). Fixed and clean now, so it runs again: it is
	# the only thing that keeps the file honest, since every other check
	# compares WASM against the file rather than against Go.
	go run . $(RE2TEST_FLAGS) --validate-go --validate-groups $(CUSTOM)
	go run . $(RE2TEST_FLAGS) --validate-groups $(CUSTOM)

$(ADJUSTED): $(TESTDATA)
	go run ./make_adjusted $(TESTDATA) $(ADJUSTED)

# Every way a groups export fills its groups, each forced in turn: the
# compiler's own choice leaves the TDFA and most of Backtracking to the patterns
# no automaton takes, and the pass to the finds that go straight to a literal.
adjusted: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --validate-groups $(ADJUSTED)
	for w in engines one-read jump; do \
		go run . $(RE2TEST_FLAGS) --validate-groups --groups-way=$$w $(ADJUSTED) || exit 1; \
		go run . $(RE2TEST_FLAGS) --validate-groups --groups-way=$$w $(CUSTOM) || exit 1; \
	done

force-backtrack: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --force-backtrack $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --force-backtrack --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --force-backtrack --validate-groups $(CUSTOM)

# Corpus inputs carrying a byte above 0x7F, which every other target SKIPS.
#
# The skip exists because the expectation columns are RE2's and RE2 decodes
# UTF-8, while this is a byte engine: for `.` and a negated class the two
# legitimately disagree, so the columns would report correct behaviour as
# failure. This target judges those rows against a Go oracle run on an ASCII
# TWIN of the input instead — see highbytes.go for why that is sound.
#
# It found `\b` missing every word boundary whose preceding byte was a word
# character (337 rows, one root cause, not actually high-byte specific — pure
# ASCII "a b" failed the same way). Fixed 2026-09-09, and this target has been
# part of `test` since.
#
# Worth knowing what this covers: without it the whole corpus is blind to high
# bytes, which is how a Backtracking engine that dropped every byte >= 0x80
# from a rune range stayed green across ~9.5M cases.
high-bytes: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --high-bytes $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --high-bytes --validate-groups $(ADJUSTED)
	# --high-bytes-check-corpus only here: custom-tests.txt's columns are
	# written for a BYTE engine, so they can be compared with the twin. The
	# RE2-derived corpora above carry UTF-8 answers that legitimately differ.
	go run . $(RE2TEST_FLAGS) --high-bytes --high-bytes-check-corpus --validate-groups $(CUSTOM)

# Run every test under LikelyMode=LikelyMatch. Patterns matching the lit-chain
# shape (literal + counted class) take the lit-chain emission path; others fall
# through to the standard DFA. Confirms LikelyMatch correctness across the
# full corpus.
likelymatch: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --likelymatch $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --likelymatch --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --likelymatch --validate-groups $(CUSTOM)

# Run every test under LikelyMode=LikelyNoMatch. Patterns with a dominant
# self-loop (≥240/256 byte classes back to itself, ≤4 exit bytes,
# mid-accepting) take the dominant-self-loop SIMD bulk-skip path; others fall through to
# the standard DFA. Confirms LikelyNoMatch correctness across the full corpus.
likelynomatch: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --likelynomatch $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --likelynomatch --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --likelynomatch --validate-groups $(CUSTOM)

# Run every test with the DFA forced to overflow (--force-backtrack, so
# find/match always fall back to Backtracking) AND under
# LikelyMode=LikelyNoMatch. This is the combination that exercises BT's own
# impossible-byte prefix-scan path (compile/engine_backtrack.go buildBTFindBody)
# across the full corpus: --force-backtrack alone never sets LikelyNoMatch,
# and --likelynomatch alone rarely forces BT (only for patterns whose DFA
# already overflows MaxDFAStates), so neither flag on its own reaches this
# code path at any real scale. Regression test for the bug where
# buildBTFindBody's v128-local allocation silently emitted invalid WASM for
# first-byte sets of 17..64 bytes routed through the Shufti path).
force-backtrack-likelynomatch: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --force-backtrack --likelynomatch $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --force-backtrack --likelynomatch --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --force-backtrack --likelynomatch --validate-groups $(CUSTOM)

# Run every test with match_func compiled alone (no find_func) for
# non-capturing patterns. Reaches the needMatch && !needFind call site
# (compile.go:921, buildLenAltMatchBody) that the default combined
# match+find dispatch never exercises. Regression test for
# the lit-chain-alt anchored-match bugs.
matchonly: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --match-only $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --match-only --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --match-only --validate-groups $(CUSTOM)

# Run every test with find_func compiled alone (no match_func) for
# non-capturing patterns. Mirror of matchonly: reaches the
# `needFind && !needMatch` call sites in compile.go — the alt-prefixed
# find body, the alt-range find body, and the strict/lenient alt find
# bodies — which the default combined match+find dispatch never reaches at
# all. Regression test for the lit-chain alternation find bodies.
findonly: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --find-only $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --find-only --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --find-only --validate-groups $(CUSTOM)

# Run every test with only groups_func compiled (no match_func/find_func)
# for capturing patterns. Surfaces lit-chain capture path bugs that depend
# on the narrow needGroups-only gate (compile.go), which the default
# combined match+find+groups dispatch never exercises in isolation.
groupsonly: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --groups-only $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --groups-only --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --groups-only --validate-groups $(CUSTOM)

test: exhaustive unicode custom adjusted high-bytes force-backtrack likelymatch likelynomatch force-backtrack-likelynomatch matchonly findonly groupsonly notes-armed sets sets-likely sets-unicode stream stream-unicode stream-custom setcaps-stream setcaps-unicode-stream

# STREAMS (-stream): every pattern's match_func compiled again as a STREAMING
# entry and driven through its stream exports — the whole input, every cut into
# two chunks, 1-byte chunks, an empty chunk among the cuts, the state block
# moved and the caller's buffer overwritten between calls, rebase at every
# push and near the 4 GiB position limit, the misuse answers — against the
# whole-input match export, standalone and embedded modules alternating.
# --match-only: the stream leg needs the match export only. stream covers byte
# mode (high bytes through --high-bytes), stream-unicode Unicode mode over
# every block and over the Unicode variants, stream-custom the two hand-written
# files.
# A find_func stream runs the whole-input find over the bytes it keeps. It is
# judged twice: against an automaton's interpreter, which says when each match
# is certain and what must be kept, and against the row's every-match column,
# an oracle that shares nothing with that automaton — the corpus's own
# column, the high-byte twin's, or Go's FindAll, which --all-matches adds for
# the rows that have none (re2-exhaustive.txt has four columns: every row). The
# run prints how many rows had the column and how many the interpreter alone
# judged. A pattern with a capture group gets a groups_func stream too, judged
# the same way, the every-match column being Go's FindAllSubmatchIndex (over the
# high-byte twin where the input has high bytes).
stream: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -stream -stream-late-max 0 --match-only --high-bytes --all-matches $(TESTDATA)

stream-unicode: $(TESTDATA) $(UNICODE_VARIANTS)
	go run . $(RE2TEST_FLAGS) $(U) -stream -stream-late-max 0 --match-only --all-matches $(TESTDATA)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle -stream -stream-late-max 0 --match-only --all-matches $(UNICODE_VARIANTS)

stream-custom:
	go run . $(RE2TEST_FLAGS) -stream -stream-late-max 0 --match-only --high-bytes --all-matches $(CUSTOM)
	go run . $(RE2TEST_FLAGS) $(U) -unicode-oracle -stream -stream-late-max 0 --match-only --all-matches $(CUSTOM_UNICODE)

# SET STREAMS (--sets -stream): every set chunk compiled again as ONE streaming
# set declaring all five capabilities and driven through its stream exports —
# the whole input, every cut, 1-byte chunks, every chunk pushed before the
# first step, moved blocks and buffers, a results buffer of one, partial takes
# under max_input_buffer, rebase, notes armed from the first byte, the misuse
# answers — against the live Go oracle the whole-input set capabilities are
# checked with. Standalone and embedded modules, and a switch window of 1 byte
# and the compiler's own, alternate chunk by chunk. setcaps-stream is byte mode,
# setcaps-unicode-stream Unicode mode (custom-sets-unicode.txt included).
setcaps-stream: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets -stream --set-chunk=8  --sample=200 $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets -stream --set-chunk=16 --sample=150 --set-shuffle --set-subset $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets -stream --set-chunk=0 $(CUSTOM_SETS)

setcaps-unicode-stream: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --sets -stream --set-chunk=8 --sample=200 $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --sets -stream --set-chunk=0 $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) -unicode --sets -stream --set-chunk=0 $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets -stream --set-chunk=2 --set-subset $(CUSTOM_SETS_UNICODE)

# Every find that keeps per-search notes has two copies: the ORDINARY one, which
# every other target drives (a stub's fresh block arms only on a drive that
# re-reads, which no corpus row does), and the MARKED one, which serves a search
# once it has gone bad. --search-block=armed hands every drive a block armed
# before its first call, so the marked copy answers every call — the comparison
# of the two copies over the corpus. A wrong note is a MISSED match, silently;
# this is the gate that would see it.
notes-armed: $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --search-block=armed --all-matches $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --search-block=armed --validate-groups $(ADJUSTED)
	go run . $(RE2TEST_FLAGS) --search-block=armed --validate-groups $(CUSTOM)
	go run . $(RE2TEST_FLAGS) --search-block=armed --high-bytes $(TESTDATA)
	# Hinted bodies carry notes of their own.
	go run . $(RE2TEST_FLAGS) --search-block=armed --likelymatch --all-matches $(TESTDATA)
	# The Backtracking find and capture bodies, tripped from the first call:
	# the fallback with the search's kept memo answers every call.
	go run . $(RE2TEST_FLAGS) --search-block=armed --force-backtrack $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --search-block=armed --force-backtrack --validate-groups $(ADJUSTED)
	# A set's split members keep notes too, through the blocks the set's
	# descriptor names: the same comparison for their searches.
	go run . $(RE2TEST_FLAGS) --search-block=armed --sets --set-chunk=16 --sample=150 --set-shuffle --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --search-block=armed --sets --set-chunk=0 --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)

# ---------------------------------------------------------------------------
# Set-capability coverage.
#
# Two scales, and the difference between them is only --sample:
#
#   sets             the standing gate, part of `make test`. Every one of the
#                    eight capabilities, both `find` modes, both find_batch
#                    capacities and every capability profile — over a SAMPLE of
#                    the corpus, in a few minutes.
#   sets-exhaustive  the same coverage over the WHOLE corpus, plus the
#                    whole-block configuration `--sets` used originally. Hours.
#                    Run it before a release or after touching a set emitter.
#
# Why the corpus is chunked: it has 27 blocks of 132..7020 patterns, so one set
# per block never crosses the thresholds the compiler specialises on from below
# (packed-pair <=16, Teddy <=64, AC >16, wide `_all` >64). --set-chunk fixes the
# set size; --set-shuffle makes a set hold unrelated patterns instead of
# variations of one generator family, which is the pattern INTERACTION the corpus
# says the corpus cannot otherwise produce. --set-subset makes the set select a
# NAMED SUBSET, the only configuration in which PATTERN_COUNT and ID_SPACE
# differ — and confusing those two is a memory-safety bug, not a wrong answer
# — the id-space hazard, which `patterns: all` can never expose.
SET_PROFILES := all-profiles

sets: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --sample=200 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=16 --sample=150 --set-shuffle --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=70 --sample=60  --set-shuffle --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=16 --sample=150 --set-shuffle --set-subset --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=70 --sample=60  --set-shuffle --set-subset --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=4  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --set-subset --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	# --set-bt forces set members onto the Backtracking fallback engine
	# which is the only way to reach a BT-backed bucket at corpus scale. It was
	# wired into no target at all, so that path had no standing gate.
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8 --sample=250 --set-bt=1 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0 --set-bt=1 --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)

# Sets in Unicode mode: every capability, both `find` policies and the answer
# cache legs, against Go read token by token, so no match may start and no
# empty match may be reported inside a character. Over the corpus's blocks with
# characters above 0x7F (an all-ASCII block is answered as byte mode answers
# it, and skipped), custom-sets.txt, and custom-sets-unicode.txt — the shapes
# whose empty matches could land inside a character, over 2- to 4-byte
# characters and invalid input — neutral, under both hints, on Backtracking
# members, and through the batch entry at capacity one.
sets-unicode: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=8  --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=16 --set-shuffle --set-subset --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=2  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --set-subset --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --likelymatch   --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --likelynomatch --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --set-bt=1 --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS_UNICODE)
	go run . $(RE2TEST_FLAGS) -unicode --sets --set-chunk=0  --set-batch --set-profiles=batch $(CUSTOM_SETS_UNICODE)

# The set capabilities under a non-neutral set-level hint.
#
# `sets` above runs entirely NEUTRAL, so every hint-gated set emitter had no
# correctness gate at all: the Shufti self-loop channels in the bucket
# suffix bodies, the counted-chain packer split, and the forced-Shufti frontend are all
# invisible to it. --likelymatch / --likelynomatch reach the set path as
# set-level `hints:` (see main.go's setHints resolution), so these runs compile
# genuinely different bodies from the ones `sets` checks.
#
# Deliberately fewer configurations than `sets`: the hint changes the BODY, not
# which capability or which oracle, so the chunk/subset/profile axes are
# already covered above. What is new here is the emission, and one chunk size
# per hint reaches it across the whole corpus.
sets-likely: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --sample=200 --likelymatch   --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=16 --sample=150 --set-shuffle --likelymatch   --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --sample=200 --likelynomatch --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=16 --sample=150 --set-shuffle --likelynomatch --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --likelymatch   --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --likelynomatch --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)

sets-exhaustive: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --set-profiles=all $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=32 --set-shuffle --set-profiles=all $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=70 --set-shuffle --set-profiles=all $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=32 --set-shuffle --set-subset --set-profiles=all $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --sample=10 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=16 --sample=10 --set-shuffle --set-subset --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=4  --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --set-subset --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=8  --set-bt=1 --set-profiles=$(SET_PROFILES) $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0  --set-bt=1 --set-profiles=$(SET_PROFILES) $(CUSTOM_SETS)
	$(MAKE) set-batch

# The original shape: ONE set per corpus block, `find` and `find_batch` only,
# against the same col4 oracle. This run must keep passing unchanged, and it
# is the only configuration that compiles sets of
# several thousand patterns. --set-batch drives find_batch at a buffer capacity
# of ONE so every multi-match position splits.
set-batch: $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0 --set-profiles=find $(TESTDATA)
	go run . $(RE2TEST_FLAGS) --sets --set-chunk=0 --set-batch --set-profiles=batch $(TESTDATA)

clean:
	rm -f $(TESTDATA) $(ADJUSTED) $(UNICODE_VARIANTS)
