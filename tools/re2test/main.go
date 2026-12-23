package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

const (
	// inputBase is the offset within WASM memory where test inputs are written.
	// tableBase must be at a higher page-aligned address to avoid overlap.
	inputBase = int32(0)
	tableBase = int64(65536) // page 1; page 0 is reserved for test inputs

	maxDFAStates = 100000
)

// setScratchBase tells a standalone module's Backtracking fallback the lowest
// address it may use as run-time scratch (abi.ScratchBaseExport): the first
// byte above everything this harness writes. Left at 0, the fallback takes
// fresh pages on every call that reaches it — still correct, but a
// --bt-fallback-always run, where every Backtracking call does, would grow
// memory by at least a page per call. A module with no Backtracking program has
// no such global.
func setScratchBase(store *wasmtime.Store, inst *wasmtime.Instance, top int32) error {
	exp := inst.GetExport(store, abi.ScratchBaseExport)
	if exp == nil || exp.Global() == nil {
		return nil
	}
	if err := exp.Global().Set(store, wasmtime.ValI32(top)); err != nil {
		return fmt.Errorf("set %s: %w", abi.ScratchBaseExport, err)
	}
	return nil
}

const (
	skipNonAnchored = "requires Backtracking (non-greedy find mode)"
	skipCaptures    = "requires Backtracking (capture groups)"
	skipUnicode     = "requires Unicode support"
	// The three Unicode-mode skips (-unicode). skipASCIIBlock: a block with
	// no character above 0x7F in its patterns or inputs, which the byte-mode
	// targets cover (unless -unicode-all runs it). skipREBInsideChar: RE2's \B holds at every byte
	// position, inside a UTF-8 sequence too, where Go's and Unicode mode's
	// do not — Go's own exhaustive test skips every \B row over such input;
	// this one skips only the rows whose columns differ from Go's. skipGoFFFD:
	// a Go-derived expectation on input that is not valid UTF-8 for a pattern
	// that can match U+FFFD, which Go matches there and Unicode mode, by
	// design, does not.
	skipASCIIBlock    = "ASCII-only block (the byte-mode targets cover it)"
	skipREBInsideChar = "RE2's \\B inside a character (RE2's columns differ from Go's)"
	skipGoFFFD        = "Go reads invalid UTF-8 as U+FFFD (Unicode mode matches nothing there)"
	skipStateLimit    = "requires larger DFA (state limit exceeded)"
	skipBadSyntax     = "unsupported RE2 syntax (invalid escape sequence)"
	skipParseError    = "parse/compile error"
	skipOther         = "other reasons"
	skipTimeout       = "timeout (exponential backtracking)"
	// skipBTOverflow is a Backtracking body answering abi.BTStackOverflow:
	// "the answer is unknown". It is a SKIP rather than a comparison because
	// -2 is not an answer, and it is counted on its own because the groups
	// helpers used to fold every negative result into -1 — a -2 on a
	// no-match row then compared equal to the expectation and PASSED, so
	// nothing that gave up could ever be seen.
	skipBTOverflow = "Backtracking overflow (-2, answer unknown)"
)

// skipOrder controls the display order of skip reasons in the summary.
var skipOrder = []string{
	skipNonAnchored,
	skipCaptures,
	skipUnicode,
	skipASCIIBlock,
	skipREBInsideChar,
	skipGoFFFD,
	skipStateLimit,
	skipBadSyntax,
	skipParseError,
	skipTimeout,
	skipBTOverflow,
	"requires " + compile.EngineBacktrack.String(),
	skipOther,
}

// unicodeFlag puts every compile of this run in Unicode mode
// (CompileOptions.Unicode); without it every compile is forced to byte mode
// (ForceByteMode), so no run is ever in a mode it did not ask for.
var unicodeFlag = flag.Bool("unicode", false, "compile in Unicode mode (CompileOptions.Unicode); without it, byte mode (ForceByteMode)")

// unicodeAll, with -unicode, runs the all-ASCII blocks too. Their answers are
// byte mode's — no character above 0x7F to read differently — but every
// pattern is compiled as Unicode mode compiles it: classes lowered, `.` a
// character, folding over the whole of Unicode, the engine chosen for the
// lowered program. Without it those blocks are skipped (skipASCIIBlock), and
// the corpus checks the Unicode-mode code only on its six non-ASCII blocks.
var unicodeAll = flag.Bool("unicode-all", false, "with -unicode, also run the all-ASCII blocks (their answers are byte mode's, their code Unicode mode's)")

// unicodeOracle, with -unicode, declares the file's columns Unicode mode's own
// answers — make_adjusted -unicode-variants computes them with Go over the
// pattern without U+FFFD — so the two skips that protect RE2's or Go's
// columns where Unicode mode differs (skipREBInsideChar, skipGoFFFD) do not
// apply: every row, invalid input included, is judged.
var unicodeOracle = flag.Bool("unicode-oracle", false, "with -unicode: the file's columns are Unicode mode's own answers (make_adjusted -unicode-variants); judge invalid-UTF-8 rows too")

// groupsWay forces the way every groups export fills its groups
// (compile.CompileOptions.GroupsWay); a pattern the way cannot serve keeps the
// way that can. Unset, the compiler chooses, which leaves the TDFA and most of
// Backtracking to the patterns no automaton takes.
var groupsWay = flag.String("groups-way", "auto", "how a groups export fills its groups: auto = the compiler's choice; engines = the find, then the TDFA or Backtracking; one-read = one read of the text; jump = the find, then one pass over the match")

var groupsWays = map[string]compile.GroupsWay{
	"auto": compile.GroupsWayAuto, "engines": compile.GroupsWayEngines,
	"one-read": compile.GroupsWayOneRead, "jump": compile.GroupsWayJump,
}

// withMode sets the mode -unicode asks for on o.
func withMode(o compile.CompileOptions) compile.CompileOptions {
	if *unicodeFlag {
		o.Unicode = true
	} else {
		o.ForceByteMode = true
	}
	return o
}

// setModeKey is the set-level `unicode:` key every set of this run compiles
// with: the mode -unicode asks for, stated rather than left to the members.
func setModeKey() *bool {
	v := *unicodeFlag
	return &v
}

func main() {
	verbose := flag.Bool("v", false, "print every test case result")
	maxErrors := flag.Int("max-errors", 100, "stop after this many failures (0 = unlimited)")
	validateGo := flag.Bool("validate-go", false, "validate test expectations against Go stdlib regexp (reports data errors, skips WASM testing)")
	validateGroups := flag.Bool("validate-groups", false, "enable col0 capture groups validation against Go stdlib and WASM (off by default for re2-exhaustive.txt compatibility)")
	forceBacktrack := flag.Bool("force-backtrack", false, "force Backtracking engine for match/find/groups (sets MaxDFAStates=-1 so DFA/TDFA always overflow to BT)")
	setsMode := flag.Bool("sets", false, "test the set capabilities: compile each regexps block's patterns as sets and verify every declared capability against a live Go oracle")
	setBatch := flag.Bool("set-batch", false, "with --sets, drive `find_batch` ONLY at a buffer capacity of one, so every multi-match position splits and every batch resume path is taken (default drives capacity 1 and capacity=pattern-count)")
	setChunk := flag.Int("set-chunk", 32, "with --sets, patterns per compiled set (0 = one set per corpus block, which is what --sets did originally). The RE2 corpus has 27 blocks of 132..7020 patterns, so without chunking the frontend and id-space thresholds (packed-pair <=16, Teddy <=64, AC >16, wide `_all` >64) are never crossed from below")
	setShuffle := flag.Bool("set-shuffle", false, "with --sets, deterministically permute a block's patterns before chunking, so a set holds unrelated patterns instead of variations of one generator family")
	setBT := flag.Int("set-bt", 0, "with --sets, force set members onto the Backtracking fallback engine by capping max_dfa_states at this many DFA states (0 = off, 1 = force everything BT can take). A member BT cannot take either fits no engine, and its chunk is counted as refused, not checked; this is the only way to exercise BT-backed buckets at corpus scale")
	btFallbackAlwaysF := flag.Bool("bt-fallback-always", false, "compile every Backtracking program with a FALLBACK body and make its fast body a bare tail call into it (compile.BTWorkBudgetForceFallback), so the memoised fallback alone answers every Backtracking call — pattern and set member alike. Under it an abi.BTStackOverflow (-2) answer is a FAILURE: the fallback sizes its frame stack and memo from the input at call time and answers -2 only when memory cannot grow, which no corpus input comes near")
	setSampleN := flag.Int("sample", 1, "with --sets, test only every Nth chunk (1 = all). This is what separates the sampled gate from the exhaustive run")
	setSubsetF := flag.Bool("set-subset", false, "with --sets, make each set select a NAMED SUBSET of the chunk's patterns (every second one, from index 1) instead of `patterns: all`; this is the only configuration in which PATTERN_COUNT and ID_SPACE differ, which is what sizes the gate array and the `_all` bitmap")
	setProfiles := flag.String("set-profiles", "all", "with --sets, comma-separated capability profiles to compile per chunk: all, anchored, scan, scan-any, find, find-ov, batch, batch-ov — or all-profiles")
	likelyMatch := flag.Bool("likelymatch", false, "compile every pattern with LikelyMode=LikelyMatch to exercise the lit-chain emission path on the full corpus")
	likelyNoMatch := flag.Bool("likelynomatch", false, "compile every pattern with LikelyMode=LikelyNoMatch to exercise the dominant-self-loop bulk-skip emission path on the full corpus")
	groupsOnly := flag.Bool("groups-only", false, "compile patterns with only groups_func set (omit match_func/find_func); surfaces lit-chain capture path bugs that depend on the narrow gate")
	matchOnly := flag.Bool("match-only", false, "compile non-capturing patterns with only match_func set (omit find_func); reaches the needMatch && !needFind call sites (e.g. analyseLitChainAltLenient's lenient path) that match+find-together dispatch never exercises")
	highByteCheck := flag.Bool("high-bytes-check-corpus", false, "with --high-bytes, also cross-check the corpus's own columns against the twin oracle. Sound ONLY for a corpus whose expectations were written for a BYTE engine (custom-tests.txt); the RE2-derived corpora carry UTF-8 answers that legitimately differ")
	allMatches := flag.Bool("all-matches", false, "synthesise col4 (EVERY match) from a Go oracle for rows whose corpus line has no such column, so later matches are checked and not just the first. re2-exhaustive.txt has four columns, so without this only one match per row is ever verified")
	highBytes := flag.Bool("high-bytes", false, "stop skipping corpus inputs that contain bytes above 0x7F: judge them against a Go oracle run on an ASCII twin of the input (see highbytes.go). The corpus columns come from RE2, which decodes UTF-8, and cannot judge a byte engine on such input")
	searchBlock := flag.String("search-block", "fresh", "per-search block handed to find and groups (see internal/abi): off = none, the search global left at 0; fresh = a zeroed block per drive and notes allocated when it arms, as a generated stub does; armed = a block ARMED before the first call, so the MARKED copy of every find with notes answers every call — the comparison of the two copies over the corpus")
	cacheHandover := flag.String("set-cache-handover", "lazy", "with --sets, how an overlapping drive's answer cache is handed over: lazy = the header alone and the region when the module asks for it, as every generated stub does; decline = the header alone, and NO region when the module asks (a refused allocation: the drive walks); eager = the whole region up front, as a raw caller may")
	findOnly := flag.Bool("find-only", false, "compile non-capturing patterns with only find_func set (omit match_func); reaches the needFind && !needMatch call sites — the alt-prefixed find body, the alt-range find body and the strict/lenient alt find bodies — which match+find-together dispatch never exercises")
	flag.Parse()
	switch *cacheHandover {
	case "lazy", "decline", "eager":
		setCacheHandover = *cacheHandover
	default:
		fmt.Fprintf(os.Stderr, "--set-cache-handover: unknown value %q (want lazy, decline or eager)\n", *cacheHandover)
		os.Exit(2)
	}
	// --high-bytes judges high-byte input against an ASCII twin, which is an
	// oracle for a BYTE engine only: in Unicode mode the twin's answers are
	// wrong, and RE2's own columns are the oracle.
	if *unicodeFlag && *highBytes {
		fmt.Fprintln(os.Stderr, "-unicode and --high-bytes cannot be combined: the ASCII twin is an oracle for byte mode only")
		os.Exit(2)
	}
	if _, ok := groupsWays[*groupsWay]; !ok {
		fmt.Fprintf(os.Stderr, "--groups-way must be auto, engines, one-read or jump, got %q\n", *groupsWay)
		os.Exit(2)
	}
	switch *searchBlock {
	case "off", "fresh", "armed":
		searchMode = *searchBlock
	default:
		fmt.Fprintf(os.Stderr, "--search-block must be off, fresh or armed, got %q\n", *searchBlock)
		os.Exit(2)
	}

	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] <test-file>\n", os.Args[0])
		os.Exit(1)
	}

	// The set-mode switches are package-level rather than further parameters on
	// run()/testSetBlock(): they change only what the set path COMPILES and
	// DRIVES, and threading eight more through would double the width of two
	// already-overlong signatures.
	setBatchCap1Only = *setBatch
	setSubset = *setSubsetF
	setChunkSize = *setChunk
	setShufflePats = *setShuffle
	setSample = *setSampleN
	setMaxPrint = *maxErrors
	setBTFallback = *setBT
	btFallbackAlways = *btFallbackAlwaysF
	if *setSampleN < 1 {
		fmt.Fprintln(os.Stderr, "--sample must be >= 1")
		os.Exit(1)
	}
	for _, f := range []struct {
		set  bool
		name string
	}{{*setBatch, "--set-batch"}, {*setChunk != 32, "--set-chunk"}, {*setShuffle, "--set-shuffle"},
		{*setSampleN != 1, "--sample"}, {*setProfiles != "all", "--set-profiles"},
		{*setSubsetF, "--set-subset"}} {
		if f.set && !*setsMode {
			fmt.Fprintf(os.Stderr, "%s requires --sets\n", f.name)
			os.Exit(1)
		}
	}
	if *setsMode {
		profs, err := resolveSetProfiles(*setProfiles)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		activeSetProfiles = profs
	}
	if err := run(flag.Arg(0), *verbose, *maxErrors, *validateGo, *validateGroups, *forceBacktrack, *setsMode, *likelyMatch, *likelyNoMatch, *groupsOnly, *matchOnly, *findOnly, *highBytes, *allMatches, *highByteCheck); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(testFile string, verbose bool, maxErrors int, validateGo bool, validateGroups bool, forceBacktrack bool, setsMode bool, likelyMatch bool, likelyNoMatch bool, groupsOnly bool, matchOnly bool, findOnly bool, highBytes bool, allMatches bool, highByteCheckCorpus bool) error {
	f, err := os.Open(testFile)
	if err != nil {
		return err
	}
	defer f.Close()

	cfg := wasmtime.NewConfig()
	cfg.SetEpochInterruption(true)
	engine := wasmtime.NewEngineWithConfig(cfg)
	wd := newWatchdog(engine)

	// Set-mode state: collect eligible patterns per regexps block, test at block boundaries.
	var (
		setBlockEntries []setBlockEntry // eligible patterns for current block
		setBlockStrings []string        // testStrings saved when "regexps" was seen
		setCurrentEntry *setBlockEntry  // entry being populated (nil = ineligible pattern)
		npassSet        int
		nfailSet        int
	)

	var (
		testStrings []string
		input       []string
		inStrings   bool
		pattern     string

		// per-pattern anchored mode (col 0); nil when pattern was skipped
		store   *wasmtime.Store
		matchFn *wasmtime.Func
		memory  *wasmtime.Memory

		// per-pattern find mode (col 1); nil when compilation failed
		findFn     *wasmtime.Func
		findMemory *wasmtime.Memory

		// per-pattern groups mode (col 0 captures); nil when not applicable
		groupsStore   *wasmtime.Store
		groupsFn      *wasmtime.Func
		groupsMemory  *wasmtime.Memory
		numGroups     int
		groupsPasses  *int // the counter of the way that fills the groups
		isCompiledDFA bool // true when compiled DFA engine is used

		// the stream leg (-stream): this pattern's streaming match_func
		streamMod *streamMatch
		streamFnd *streamFind
		streamGrp *streamFind
		streamSt  = newStreamStats()

		lineno           int
		npass            int
		nfail            int
		nDataErrors      int
		ncases           int
		stopped          bool
		npassDFA         int
		npassCompiledDFA int
		npassTDFA        int
		npassBacktrack   int
		npassOneRead     int // groups by one read of the text
		npassJump        int // groups by one pass over the find's match
		npassBTMatchFind int // BT match/find (--force-backtrack)
		nHighByte        int // rows judged via an ASCII twin (--high-bytes)
		nAllMatches      int // rows given a synthesised col4 (--all-matches)
		skipCount        = make(map[string]int)
	)

	scanner := bufio.NewScanner(f)
	for lineno = 1; scanner.Scan(); lineno++ {
		line := scanner.Text()

		switch {
		case line == "":
			return fmt.Errorf("%s:%d: unexpected blank line", testFile, lineno)

		case line[0] == '#':
			continue

		case 'A' <= line[0] && line[0] <= 'Z':
			if verbose {
				fmt.Println(line)
			}
			continue

		case line == "strings":
			if setsMode && !inStrings && len(setBlockEntries) >= 2 {
				p, f, setStats, testErr := testSetBlock(setBlockEntries, setBlockStrings, engine, wd, verbose, likelyMatch, likelyNoMatch)
				prevPassSet := npassSet
				npassSet += p
				nfailSet += f
				skipCount[skipTimeout] += setStats.nTimeout
				if testErr != nil {
					return testErr
				}
				if (prevPassSet / 500000) != (npassSet / 500000) {
					fmt.Fprintf(os.Stderr, "  ... %dK set cases\n", npassSet/1000)
				}
				if maxErrors > 0 && nfailSet >= maxErrors {
					fmt.Printf("Stopping after %d set failure(s)\n", nfailSet)
					stopped = true
					goto done
				}
			}
			testStrings = testStrings[:0]
			inStrings = true
			if setsMode {
				setBlockEntries = setBlockEntries[:0]
				setCurrentEntry = nil
			}

		case line == "regexps":
			inStrings = false
			if setsMode {
				setBlockStrings = append([]string(nil), testStrings...)
			}

		case line[0] == '"':
			q, err := strconv.Unquote(line)
			if err != nil {
				return fmt.Errorf("%s:%d: unquote %s: %w", testFile, lineno, line, err)
			}

			if inStrings {
				testStrings = append(testStrings, q)
				continue
			}

			// New pattern — verify previous pattern consumed all its inputs.
			if len(input) != 0 {
				return fmt.Errorf("%s:%d: out of sync: %d strings left before %q",
					testFile, lineno, len(input), q)
			}

			pattern = q
			if setsMode {
				if preCheck(q) == "" {
					setBlockEntries = append(setBlockEntries, setBlockEntry{pattern: q})
					setCurrentEntry = &setBlockEntries[len(setBlockEntries)-1]
				} else {
					setCurrentEntry = nil
				}
				input = append([]string(nil), testStrings...)
				continue // skip single-pattern compilation in sets mode
			}
			store, matchFn, memory = nil, nil, nil
			findFn, findMemory = nil, nil
			groupsStore, groupsFn, groupsMemory, numGroups, groupsPasses = nil, nil, nil, 0, nil
			isCompiledDFA = false
			streamMod, streamFnd, streamGrp = nil, nil, nil

			// Pre-check for unsupported features before attempting compilation.
			if reason := preCheck(pattern); reason != "" {
				skipCount[reason] += len(testStrings)
				input = append([]string(nil), testStrings...)
				continue
			}
			if *unicodeFlag && !*unicodeAll && !hasUnicode(pattern) && !slices.ContainsFunc(testStrings, hasUnicode) {
				skipCount[skipASCIIBlock] += len(testStrings)
				input = append([]string(nil), testStrings...)
				continue
			}

			// Always determine the naturally-selected engine, even under
			// --force-backtrack: it's still needed to decide whether this
			// pattern has genuinely-reachable capture groups (drives the
			// groupsFn/matchFn dispatch below) and for the passed-test engine
			// accounting further down. The actual compiled engine is forced
			// separately, via compileOpts below.
			selOpts := withMode(compile.CompileOptions{MaxDFAStates: maxDFAStates})
			engineType, selErr := compile.SelectEngine(pattern, selOpts)
			if selErr != nil && gateRefusedASCII(pattern, selErr) {
				nfail += len(testStrings)
				fmt.Printf("FAIL  pattern: %q\n      refused by the rune gate though it names nothing above 0x7F: %v\n", pattern, selErr)
				input = append([]string(nil), testStrings...)
				continue
			}
			if selErr != nil {
				errStr := selErr.Error()
				reason := skipParseError
				switch {
				case strings.Contains(errStr, "Unicode"):
					reason = skipUnicode
				case strings.Contains(errStr, "invalid escape sequence"):
					reason = skipBadSyntax
				}
				skipCount[reason] += len(testStrings)
				input = append([]string(nil), testStrings...)
				continue
			}
			if engineType != compile.EngineDFA && engineType != compile.EngineCompiledDFA && engineType != compile.EngineBacktrack && engineType != compile.EngineTDFA {
				skipCount["requires "+engineType.String()] += len(testStrings)
				input = append([]string(nil), testStrings...)
				continue
			}

			// Compile a single standalone WASM module containing all functions.
			// --groups-only applies only to patterns that actually have captures;
			// other patterns retain the usual match+find setup.
			patternHasCaptures := false
			if groupsOnly {
				// A group simplification removes (`(a){0}`) does not count: a
				// groups_func on such a pattern is refused (config.NoCaptureGroupProblem).
				if parsed, perr := syntax.Parse(pattern, syntax.Perl); perr == nil && parsed.MaxCap() > 0 &&
					!(config.PatternEntry{Regexp: pattern, GroupsFunc: "groups"}).GroupsWithoutCaptures() {
					patternHasCaptures = true
				}
			}
			re := config.PatternEntry{
				Regexp: pattern,
			}
			if !patternHasCaptures {
				if !findOnly {
					re.MatchFunc = "match"
				}
				if !matchOnly {
					re.FindFunc = "find"
				}
			}
			if patternHasCaptures || engineType == compile.EngineBacktrack || engineType == compile.EngineTDFA {
				re.GroupsFunc = "groups"
			}
			var compileOpts compile.CompileOptions
			var forceGroupsEngine compile.EngineType
			if forceBacktrack {
				// Captures: force the groups engine for real, via
				// CompileForced's forceGroupsEngine parameter (compile.go's
				// compilePattern reads this directly to override
				// selectBestEngine's TDFA-vs-Backtrack choice — no size
				// limits involved).
				forceGroupsEngine = compile.EngineBacktrack
				// Match/find: there is no engine-selection axis to force —
				// compilePattern's needMatch/needFindBody paths are always
				// DFA, with Backtracking only as an overflow fallback when
				// the DFA exceeds MaxDFAStates/MaxDFAMemory. MaxDFAStates: -1
				// is the documented, tested way to make that fallback trigger
				// unconditionally (resolveMaxDFAStates treats negative as 0,
				// so any real DFA "overflows"; see compile/compile_api_test.go's
				// match_dfa_overflow/find_dfa_overflow cases for the same
				// mechanism in production tests).
				compileOpts.MaxDFAStates = -1
			}
			if likelyMatch {
				compileOpts.LikelyMode = compile.LikelyMatch
			}
			if likelyNoMatch {
				compileOpts.LikelyMode = compile.LikelyNoMatch
			}
			if btFallbackAlways {
				compileOpts.BTWorkBudget = compile.BTWorkBudgetForceFallback
			}
			rep := &compile.Reporter{}
			compileOpts.Report = rep
			compileOpts.GroupsWay = groupsWays[*groupsWay]
			wasmBytes, _, searchSizes, compErr := compile.CompileWithSearchSizes([]config.PatternEntry{re}, tableBase, true, forceGroupsEngine, withMode(compileOpts))
			if compErr != nil && gateRefusedASCII(pattern, compErr) {
				nfail += len(testStrings)
				fmt.Printf("FAIL  pattern: %q\n      refused by the rune gate though it names nothing above 0x7F: %v\n", pattern, compErr)
				input = append([]string(nil), testStrings...)
				continue
			}
			if compErr != nil {
				errStr := compErr.Error()
				reason := skipOther
				if strings.Contains(errStr, "exceeds limit") {
					reason = skipStateLimit
				}
				skipCount[reason] += len(testStrings)
				input = append([]string(nil), testStrings...)
				continue
			}

			// Load single module — all functions share one memory.
			store = wasmtime.NewStore(engine)
			store.SetEpochDeadline(1)
			mod, modErr := wasmtime.NewModule(engine, wasmBytes)
			if modErr != nil {
				return fmt.Errorf("%s:%d: NewModule for %q: %w", testFile, lineno, pattern, modErr)
			}
			inst, instErr := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
			if instErr != nil {
				return fmt.Errorf("%s:%d: NewInstance for %q: %w", testFile, lineno, pattern, instErr)
			}
			// Inputs and capture slots all live in page 0, below the tables.
			if err := setScratchBase(store, inst, int32(tableBase)); err != nil {
				return fmt.Errorf("%s:%d: %q: %w", testFile, lineno, pattern, err)
			}
			matchFn = inst.GetFunc(store, "match")
			findFn = inst.GetFunc(store, "find")
			if *streamFlag {
				sf, why, serr := compileStreamFind(engine, pattern, withMode(compile.CompileOptions{}), streamSt.find.patterns%2 == 1)
				if serr != nil {
					return fmt.Errorf("%s:%d: find stream module for %q: %w", testFile, lineno, pattern, serr)
				}
				if sf == nil {
					streamSt.find.skipped[why] += len(testStrings)
				} else {
					streamFnd = sf
					streamSt.find.patterns++
					streamSt.find.took(sf, pattern)
				}
				sg, why, serr := compileStreamGroups(engine, pattern, withMode(compile.CompileOptions{GroupsWay: groupsWays[*groupsWay]}), streamSt.groups.patterns%2 == 1)
				if serr != nil {
					return fmt.Errorf("%s:%d: groups stream module for %q: %w", testFile, lineno, pattern, serr)
				}
				switch {
				case sg != nil:
					streamGrp = sg
					streamSt.groups.patterns++
					streamSt.groups.took(sg, pattern)
					streamSt.capturing++
				case why != "":
					streamSt.groups.skipped[why] += len(testStrings)
					streamSt.capturing++
				}
			}
			if *streamFlag && matchFn != nil {
				sm, why, serr := compileStreamMatch(engine, pattern, withMode(compile.CompileOptions{}), streamSt.patterns%2 == 1)
				if serr != nil {
					return fmt.Errorf("%s:%d: stream module for %q: %w", testFile, lineno, pattern, serr)
				}
				if sm == nil {
					streamSt.skipped[why] += len(testStrings)
				} else {
					streamMod = sm
					streamSt.patterns++
					if sm.embedded {
						streamSt.embedded++
					} else {
						streamSt.standalone++
					}
				}
			}
			if exp := inst.GetExport(store, "memory"); exp != nil {
				memory = exp.Memory()
			}
			findMemory = memory
			if err := beginSearchRegion(store, inst, memory, searchSizes, testStrings); err != nil {
				return fmt.Errorf("%s:%d: %q: %w", testFile, lineno, pattern, err)
			}
			isCompiledDFA = !forceBacktrack && (engineType == compile.EngineCompiledDFA)

			if re.GroupsFunc != "" {
				groupsFn = inst.GetFunc(store, "groups")
				groupsStore = store
				groupsMemory = memory
				switch way := rep.Patterns[0].GroupsWay; {
				case way == compile.GroupsWayOneRead:
					groupsPasses = &npassOneRead
				case way == compile.GroupsWayJump:
					groupsPasses = &npassJump
				case forceBacktrack || engineType == compile.EngineBacktrack:
					groupsPasses = &npassBacktrack
				default:
					groupsPasses = &npassTDFA
				}
				if p2, p2Err := syntax.Parse(pattern, syntax.Perl); p2Err == nil {
					numGroups = p2.MaxCap() + 1
				}
			}

			input = append([]string(nil), testStrings...)

		case line[0] == '-' || ('0' <= line[0] && line[0] <= '9'):
			if len(input) == 0 {
				return fmt.Errorf("%s:%d: out of sync: no input remaining", testFile, lineno)
			}
			text := input[0]
			input = input[1:]

			// Collect result line for set mode.
			if setsMode && setCurrentEntry != nil {
				setCurrentEntry.results = append(setCurrentEntry.results, line)
			}

			// Pattern was skipped — consume the result line without testing.
			if store == nil && groupsStore == nil && !validateGo {
				continue
			}

			ncases++
			if ncases%500000 == 0 {
				fmt.Fprintf(os.Stderr, "  ... %dK cases\n", ncases/1000)
			}
			results := strings.Split(line, ";")
			if len(results) < 4 {
				return fmt.Errorf("%s:%d: expected at least 4 results, got %d", testFile, lineno, len(results))
			}
			col0 := strings.TrimSpace(results[0])
			col1 := strings.TrimSpace(results[1])
			var col4, col5, col6 string
			if len(results) >= 5 {
				col4 = strings.TrimSpace(results[4])
			}
			if len(results) >= 6 {
				col5 = strings.TrimSpace(results[5])
			}
			if len(results) >= 7 {
				col6 = strings.TrimSpace(results[6])
			}

			// Inputs carrying a byte above 0x7F.
			//
			// Skipped by default because the expectation columns are RE2's,
			// and RE2 decodes UTF-8 while this is a byte engine — for `.` and
			// negated classes the two legitimately disagree, so the columns
			// would report correct behaviour as failure.
			//
			// Under --high-bytes the row is judged instead against a Go oracle
			// run on an ASCII twin of the input, which IS a valid oracle for a
			// byte engine (see highbytes.go). Without this the whole corpus is
			// blind to high bytes, which is how a Backtracking bug that lost
			// every match on such input survived ~9.5M cases.
			// Unicode mode reads such an input as RE2 does, so RE2's own
			// columns judge it — except where RE2's \B holds inside a
			// character. Unicode mode answers \B as Go does, so a \B row is
			// judged whenever RE2's columns equal Go's (2,359 of the corpus's
			// 2,696) and skipped only where they differ (`\B` over "a\u0080b":
			// RE2 2-2, between the two bytes of U+0080; Go no match).
			if *unicodeFlag && !*unicodeOracle && hasUnicode(text) && strings.Contains(pattern, `\B`) &&
				!corpusAgreesWithGo(pattern, text, col0, col1, col4, col5, col6) {
				skipCount[skipREBInsideChar]++
				continue
			}
			// Input that is not valid UTF-8, for a pattern that can match
			// U+FFFD: Unicode mode matches nothing at such a byte, by design,
			// where Go reads it as U+FFFD. Only RE2's own columns could judge
			// the row, and the one file that carries such input is a
			// Go-validated one (custom-tests.txt, whose columns say what Go and
			// byte mode answer) — the RE2 corpus has none.
			if *unicodeFlag && !*unicodeOracle && !utf8.ValidString(text) && canMatchReplacement(pattern) {
				skipCount[skipGoFFFD]++
				continue
			}
			if hasUnicode(text) && !*unicodeFlag {
				if !highBytes {
					skipCount[skipUnicode]++
					continue
				}
				hb0, hb1, hb4, hbOK := highByteCols(pattern, text)
				if !hbOK {
					skipCount[skipUnicode]++
					continue
				}
				// Cross-check against the corpus's own columns, so neither
				// oracle silently replaces the other — the same discipline
				// setcaps applies to col4.
				//
				// OPT-IN, and the reason is the whole point of the twin. It is
				// sound ONLY for a corpus whose columns were written for a BYTE
				// engine, which means custom-tests.txt and nothing else. The
				// RE2-derived corpora carry UTF-8 answers: `(?:a(?:a.))` over
				// "aa☺" has col1 0-5 there, because RE2's `.` consumes the
				// whole three-byte codepoint, while a byte engine correctly
				// answers 0-3. Comparing those reports 30,491 "data errors"
				// that are nothing of the kind — measured, after this check was
				// first written without the flag.
				if highByteCheckCorpus {
					for _, cc := range []struct {
						name, corpus, twin string
					}{{"col0", col0, hb0}, {"col1", col1, hb1}, {"col4", col4, hb4}} {
						if cc.corpus != "" && cc.corpus != cc.twin {
							nDataErrors++
							fmt.Printf("DATA  pattern: %q\n      input:   %q\n      %s corpus: %s\n      %s twin:   %s\n",
								pattern, text, cc.name, cc.corpus, cc.name, cc.twin)
						}
					}
				}
				// col5/col6 are not recomputed; col0 covers the capture path
				// under --validate-groups. See highByteCols.
				col0, col1, col4, col5, col6 = hb0, hb1, hb4, "-", "-"
				nHighByte++
			}
			// The corpus's own col4 always wins; this only fills in a column
			// the line does not have. re2-exhaustive.txt has four fields, so
			// for it that is every row.
			// Go is the oracle of the two checks below; the rows where Unicode
			// mode and Go differ by design were skipped above (skipGoFFFD).
			if allMatches && col4 == "" {
				if c4, ok := goAllMatchesCol(pattern, text); ok {
					col4 = c4
					nAllMatches++
				}
			}

			// --validate-go: check expectations against Go stdlib before WASM testing.
			if validateGo {
				re, reErr := regexp.Compile(pattern)
				if reErr != nil {
					// Pattern not supported by Go stdlib (e.g. \C) — skip validation.
					continue
				}
				// col0 (anchored groups): only when --validate-groups is on.
				//
				// The oracle must be FULL-CONSUMPTION — \A(?:pat)\z — not a
				// leftmost-first find that is then checked for having spanned
				// the input. Those differ whenever an earlier alternative
				// matches a prefix while a later one would consume everything:
				// `a|ab` on "ab" finds `a`, spans 0-1, and the span check calls
				// it "no match", when the anchored answer is a match at 0-2.
				// That mistake reported 167 false disagreements here, and is
				// the same trap that once cost a
				// 2026-08-19 sweep 96 false positives.
				//
				// Wrapping in (?: ) leaves capture-group numbering untouched,
				// so the submatch slots line up with col0's slots as before.
				if validateGroups && col0 != "-" {
					// col0 is produced by TWO different exports, with two
					// different contracts, and the oracle has to match whichever
					// one this row exercises (see the col0 test sites below):
					//
					//   captures  → the groups export: anchored at 0, and NOT
					//               full-consumption; it reports wherever the
					//               match ends.
					//   no captures → the match export: full-consumption.
					//
					// Using one oracle for both is what produced most of the
					// noise here. `(.*?)([0-9]+)` on "x123y" is col0 = 0-4,
					// which a \z oracle calls "no match"; `a|ab` on "ab" is
					// col0 = 0-2, which an un-anchored-end oracle calls 0-1.
					anchor := `\A(?:` + pattern + `)`
					if re.NumSubexp() == 0 {
						anchor += `\z`
					}
					reAnchored, anchErr := regexp.Compile(anchor)
					if anchErr != nil {
						continue
					}
					goSub0 := reAnchored.FindStringSubmatchIndex(text)
					expSlots0 := parseCaptures(col0, re.NumSubexp()+1)
					if !slotsEqualGo(goSub0, expSlots0) {
						nDataErrors++
						fmt.Printf("DATA  pattern: %q\n      input:   %q\n      col0 expected: %s\n      col0 go:       %s\n",
							pattern, text, fmtSlots(expSlots0), fmtGoSub(goSub0))
					}
				}
				// col1 (find): Go uses leftmost-first, same as our find DFA.
				goM := re.FindStringIndex(text)
				var goFind int64 = -1
				if goM != nil {
					goFind = int64(goM[0])<<32 | int64(goM[1])
				}
				if exp1 := parseCol1(col1); goFind != exp1 {
					nDataErrors++
					fmt.Printf("DATA  pattern: %q\n      input:   %q\n      col1 expected: %s\n      col1 go:       %s\n",
						pattern, text, fmtFindResult(exp1), fmtFindResult(goFind))
				}
				// col4 (all matches): validate if present.
				//
				// This is a plain whole-input
				// FindAllStringIndex — Go's own answer, and the project's
				// stated oracle.
				//
				// It USED to re-implement the WASM iteration loop instead:
				// FindStringIndex repeatedly over text[off:], advancing by one
				// after an empty match. That oracle carried the two defects the
				// expectations were supposed to catch, so WASM and oracle
				// agreed by being wrong the same way:
				//
				//   (A) the narrowed slice hides the byte before `off`, so \b,
				//       \B, (?m:^) and (?m:$) are judged against the slice edge;
				//   (B) Go SUPPRESSES an empty match beginning where the
				//       previous match ended, and the hand-rolled loop did not.
				//
				// Every DATA line this now reports names a row whose
				// expectation encodes (A) or (B).
				if col4 != "" && col4 != "-" {
					goAll := re.FindAllStringIndex(text, -1)
					expAll := parseCol4(col4)
					if !col4Equal(goAll, expAll) {
						nDataErrors++
						fmt.Printf("DATA  pattern: %q\n      input:   %q\n      col4 expected: %s\n      col4 go:       %s\n",
							pattern, text, fmtCol4(expAll), fmtCol4GoAll(goAll))
					}
				}
				// col5 (non-anchored find with captures): validate if present.
				if col5 != "" && col5 != "-" {
					goSub := re.FindStringSubmatchIndex(text)
					expSlots := parseCaptures(col5, re.NumSubexp()+1)
					if !slotsEqualGo(goSub, expSlots) {
						nDataErrors++
						fmt.Printf("DATA  pattern: %q\n      input:   %q\n      col5 expected: %s\n      col5 go:       %s\n",
							pattern, text, fmtSlots(expSlots), fmtGoSub(goSub))
					}
				}
				// col6 (groups exhaustive re-entry): validate if present.
				// Mirrors the GroupsIter/generator advance-by-matchEnd
				// convention — see tools/likelytest's expectedGroupsAll.
				if col6 != "" && col6 != "-" {
					goAll := expectedGroupsAllGo(re, text)
					expAll := parseCol6(col6, re.NumSubexp()+1)
					if !col6Equal(goAll, expAll) {
						nDataErrors++
						fmt.Printf("DATA  pattern: %q\n      input:   %q\n      col6 expected: %s\n      col6 go:       %s\n",
							pattern, text, fmtCol6(expAll), fmtCol6(goAll))
					}
				}
			}

			if !validateGo && streamFnd != nil {
				// The row's every match, when the row has that column: "-" is
				// "no match" only beside a first-match column that says the
				// same (custom-tests.txt also writes it for "not given").
				haveAll := col4 != "" && (col4 != "-" || col1 == "-")
				if fails := streamFnd.checkRow(&streamSt.find, text, pairRows(parseCol4(col4)), haveAll); len(fails) > 0 {
					nfail++
					fmt.Printf("FAIL  pattern: %q (stream find_func, embedded=%v)\n      input:   %q\n", pattern, streamFnd.embedded, text)
					for i, f := range fails {
						if i == 8 {
							fmt.Printf("      … %d more\n", len(fails)-i)
							break
						}
						fmt.Printf("      %s\n", f)
					}
					if maxErrors > 0 && nfail >= maxErrors {
						fmt.Printf("Stopping after %d failure(s)\n", nfail)
						stopped = true
						goto done
					}
				}
			}
			if !validateGo && streamGrp != nil {
				all, haveAll := goAllGroups(pattern, text)
				if !haveAll && col4 != "" && (col4 != "-" || col1 == "-") {
					// No Go groups (invalid UTF-8 in Unicode mode): the
					// row's every match still judges each match's extent.
					all, haveAll = pairRows(parseCol4(col4)), true
					streamSt.groups.extentRows++
				}
				if fails := streamGrp.checkRow(&streamSt.groups, text, all, haveAll); len(fails) > 0 {
					nfail++
					fmt.Printf("FAIL  pattern: %q (stream groups_func, embedded=%v)\n      input:   %q\n", pattern, streamGrp.embedded, text)
					for i, f := range fails {
						if i == 8 {
							fmt.Printf("      … %d more\n", len(fails)-i)
							break
						}
						fmt.Printf("      %s\n", f)
					}
					if maxErrors > 0 && nfail >= maxErrors {
						fmt.Printf("Stopping after %d failure(s)\n", nfail)
						stopped = true
						goto done
					}
				}
			}
			if !validateGo && streamMod != nil {
				// The stream leg: the whole-input match export is its oracle.
				want, callErr := callMatch(wd, store, matchFn, memory, text)
				if callErr != nil {
					streamSt.skipped["the whole-input match gave no answer"]++
				} else if fails := streamMod.checkRow(streamSt, text, want); len(fails) > 0 {
					nfail++
					fmt.Printf("FAIL  pattern: %q (stream match_func, embedded=%v)\n      input:   %q\n      want:    %d\n", pattern, streamMod.embedded, text, want)
					for i, f := range fails {
						if i == 8 {
							fmt.Printf("      … %d more\n", len(fails)-i)
							break
						}
						fmt.Printf("      %s\n", f)
					}
					if maxErrors > 0 && nfail >= maxErrors {
						fmt.Printf("Stopping after %d failure(s)\n", nfail)
						stopped = true
						goto done
					}
				}
			}

			if !validateGo {
				// col1: non-anchored find. Tested for every row with a findFn,
				// regardless of col0 — a pattern's anchored match succeeding
				// does not mean find() was ever exercised, and col1 is the
				// correct find oracle either way. Previously gated behind
				// `col0 == "-"`, which left find() completely unchecked for any
				// row whose anchored match also succeeds, hiding real find-mode
				// bugs (e.g. `a$00|^0` and `\b0|` vs "0").
				if findFn == nil {
					skipCount[skipNonAnchored]++
				} else {
					curSearch.begin(store, len(text))
					got, callErr := callFind(wd, store, findFn, findMemory, text, 0)
					if callErr != nil {
						if errors.Is(callErr, errBTOverflow) {
							noteBTOverflow(skipCount, verbose, "find", pattern, text)
							continue
						}
						if isTimeout(callErr) {
							if forceBacktrack {
								store, matchFn, memory = nil, nil, nil
								findFn, findMemory = nil, nil
								skipCount[skipTimeout]++
								continue
							}
							return fmt.Errorf("TIMEOUT: find pattern=%q input=%q", pattern, text)
						}
						return fmt.Errorf("%s:%d: wasm find call pattern=%q input=%q: %w",
							testFile, lineno, pattern, text, callErr)
					}
					expected := parseCol1(col1)
					if got == expected {
						npass++
						if forceBacktrack {
							npassBTMatchFind++
						} else if isCompiledDFA {
							npassCompiledDFA++
						} else {
							npassDFA++
						}
						if verbose {
							fmt.Printf("PASS %s:%d pattern=%q input=%q (find)\n", testFile, lineno, pattern, text)
						}
					} else {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      expected: %s\n      got:      %s\n",
							pattern, text, fmtFindResult(expected), fmtFindResult(got))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					}
				}

				if groupsFn != nil && validateGroups {
					// col0: anchored match with captures (only when --validate-groups is on).
					// groups is now non-anchored; treat as no match if result doesn't start at 0.
					endPos, slots, callErr := callGroups(wd, groupsStore, groupsFn, groupsMemory, text, numGroups)
					if callErr != nil {
						if errors.Is(callErr, errBTOverflow) {
							noteBTOverflow(skipCount, verbose, "groups", pattern, text)
							continue
						}
						if isTimeout(callErr) {
							if forceBacktrack {
								groupsStore, groupsFn, groupsMemory = nil, nil, nil
								skipCount[skipTimeout]++
								continue
							}
							return fmt.Errorf("TIMEOUT: groups pattern=%q input=%q", pattern, text)
						}
						return fmt.Errorf("%s:%d: wasm groups call pattern=%q input=%q: %w",
							testFile, lineno, pattern, text, callErr)
					}
					// Non-anchored groups: if match doesn't start at 0, treat as no match for col0.
					if endPos >= 0 && len(slots) > 0 && slots[0] != 0 {
						endPos = -1
						slots = nil
					}
					expectedEnd := parseCol0(col0)
					expectedSlots := parseCaptures(col0, numGroups)
					endMatch := endPos == expectedEnd
					slotsMatch := true
					if expectedSlots != nil && slots != nil {
						for i := range expectedSlots {
							if i < len(slots) && slots[i] != expectedSlots[i] {
								slotsMatch = false
								break
							}
						}
					} else if (expectedSlots == nil) != (slots == nil) {
						slotsMatch = false
					}
					if endMatch && slotsMatch {
						npass++
						*groupsPasses++
						if verbose {
							fmt.Printf("PASS %s:%d pattern=%q input=%q (groups)\n", testFile, lineno, pattern, text)
						}
					} else {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      expected: end=%d slots=%s\n      got:      end=%d slots=%s\n",
							pattern, text, expectedEnd, fmtSlots(expectedSlots), endPos, fmtSlots(slots))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					}
				} else if matchFn != nil && groupsFn == nil {
					// col0: anchored match (no captures). Skipped for capturing
					// patterns (groupsFn != nil) even when --validate-groups is
					// off: col0 is written for groupsFn's non-full-consumption
					// contract, not matchFn's full-consumption one.
					got, callErr := callMatch(wd, store, matchFn, memory, text)
					if callErr != nil {
						if errors.Is(callErr, errBTOverflow) {
							noteBTOverflow(skipCount, verbose, "match", pattern, text)
							continue
						}
						if isTimeout(callErr) {
							if forceBacktrack {
								store, matchFn, memory = nil, nil, nil
								findFn, findMemory = nil, nil
								skipCount[skipTimeout]++
								continue
							}
							return fmt.Errorf("TIMEOUT: match pattern=%q input=%q", pattern, text)
						}
						return fmt.Errorf("%s:%d: wasm call pattern=%q input=%q: %w",
							testFile, lineno, pattern, text, callErr)
					}
					expected := parseCol0(col0)
					if got == expected {
						npass++
						if forceBacktrack {
							npassBTMatchFind++
						} else if isCompiledDFA {
							npassCompiledDFA++
						} else {
							npassDFA++
						}
						if verbose {
							fmt.Printf("PASS %s:%d pattern=%q input=%q\n", testFile, lineno, pattern, text)
						}
					} else {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      expected: %s\n      got:      %s\n",
							pattern, text, fmtResult(expected), fmtResult(got))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					}
				}

				// col4: find iteration (all matches).
				if col4 != "" && col4 != "-" && findFn != nil {
					expAll := parseCol4(col4)
					var gotAll [][2]int
					offset := 0
					prevEnd := -1
					curSearch.begin(store, len(text))
					for offset <= len(text) {
						r, callErr := callFind(wd, store, findFn, findMemory, text, offset)
						if callErr != nil {
							if errors.Is(callErr, errBTOverflow) {
								noteBTOverflow(skipCount, verbose, "find-iter", pattern, text)
								goto nextResultLine
							}
							if isTimeout(callErr) {
								if forceBacktrack {
									store, matchFn, memory = nil, nil, nil
									findFn, findMemory = nil, nil
									skipCount[skipTimeout]++
									goto nextResultLine
								}
								return fmt.Errorf("TIMEOUT: find-iter pattern=%q input=%q", pattern, text)
							}
							return fmt.Errorf("%s:%d: wasm find-iter call pattern=%q input=%q: %w",
								testFile, lineno, pattern, text, callErr)
						}
						if r == -1 {
							break
						}
						s := int(r >> 32)
						e := int(uint32(r))
						// Go's FindAllIndex rule: suppress an EMPTY match
						// beginning exactly where the previous reported match
						// ended. This harness re-implements the stub iterator
						// loop rather than driving a stub, so the rule has to
						// live here too — moving the emitters alone would make
						// this loop disagree with them and misattribute the
						// difference to the engine.
						if s != e || s != prevEnd {
							gotAll = append(gotAll, [2]int{s, e})
							prevEnd = e
						}
						if e > s {
							offset = e
						} else {
							offset = s + 1
						}
					}
					if !col4WasmEqual(gotAll, expAll) {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      col4 expected: %s\n      col4 got:      %s\n",
							pattern, text, fmtCol4(expAll), fmtCol4Wasm(gotAll))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					} else {
						npass++
						if forceBacktrack {
							npassBTMatchFind++
						} else if isCompiledDFA {
							npassCompiledDFA++
						} else {
							npassDFA++
						}
					}
				}

				// col5: non-anchored find with captures.
				if col5 != "" && col5 != "-" && groupsFn != nil {
					endPos, slots, callErr := callGroups(wd, groupsStore, groupsFn, groupsMemory, text, numGroups)
					if callErr != nil {
						if errors.Is(callErr, errBTOverflow) {
							noteBTOverflow(skipCount, verbose, "groups-find", pattern, text)
							goto nextResultLine
						}
						if isTimeout(callErr) {
							if forceBacktrack {
								groupsStore, groupsFn, groupsMemory = nil, nil, nil
								skipCount[skipTimeout]++
								goto nextResultLine
							}
							return fmt.Errorf("TIMEOUT: groups-find pattern=%q input=%q", pattern, text)
						}
						return fmt.Errorf("%s:%d: wasm groups-find call pattern=%q input=%q: %w",
							testFile, lineno, pattern, text, callErr)
					}
					expectedEnd := parseCol0(col5)
					expectedSlots := parseCaptures(col5, numGroups)
					endMatch := endPos == expectedEnd
					slotsMatch := true
					if expectedSlots != nil && slots != nil {
						for i := range expectedSlots {
							if i < len(slots) && slots[i] != expectedSlots[i] {
								slotsMatch = false
								break
							}
						}
					} else if (expectedSlots == nil) != (slots == nil) {
						slotsMatch = false
					}
					if endMatch && slotsMatch {
						npass++
						*groupsPasses++
						if verbose {
							fmt.Printf("PASS %s:%d pattern=%q input=%q (groups-find)\n", testFile, lineno, pattern, text)
						}
					} else {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      col5 expected: end=%d slots=%s\n      col5 got:      end=%d slots=%s\n",
							pattern, text, expectedEnd, fmtSlots(expectedSlots), endPos, fmtSlots(slots))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					}
				}

				// col6: groups exhaustive re-entry — repeatedly call groups(),
				// advancing by the reported match's own relative end. This is
				// the shape col5 never exercises (col5 always calls groups()
				// at ptr=0): every generated stub's GroupsIter/generator
				// re-enters at a nonzero ptr after the first match, and a bug
				// in that composition (the whole-pattern
				// single-capture shortcut left edgeScratchOff at its zero
				// value instead of -1, so the groups wrapper scribbled an
				// (origPtr,origEnd) scratch pair over table-memory offset 0
				// on every call, corrupting the DFA table read by the next
				// find()) is invisible to col0/col5 and only surfaces here.
				if col6 != "" && col6 != "-" && groupsFn != nil {
					expAll := parseCol6(col6, numGroups)
					// Write the full text once; re-entry advances ptr into
					// this same buffer rather than re-copying a substring to
					// address 0 the way callGroups does — see callGroupsAt's
					// doc comment for why that distinction is load-bearing
					// here.
					buf := groupsMemory.UnsafeData(groupsStore)
					copy(buf[inputBase:], text)
					var gotAll [][]int32
					offset := int32(0)
					prevEnd := int32(-1)
					textLen := int32(len(text))
					curSearch.begin(groupsStore, int(textLen))
					for offset <= textLen {
						endPos, slots, callErr := callGroupsAt(wd, groupsStore, groupsFn, groupsMemory, inputBase, textLen, offset, numGroups)
						if callErr != nil {
							if errors.Is(callErr, errBTOverflow) {
								noteBTOverflow(skipCount, verbose, "groups-exhaust", pattern, text)
								goto nextResultLine
							}
							if isTimeout(callErr) {
								if forceBacktrack {
									groupsStore, groupsFn, groupsMemory = nil, nil, nil
									skipCount[skipTimeout]++
									goto nextResultLine
								}
								return fmt.Errorf("TIMEOUT: groups-exhaust pattern=%q input=%q", pattern, text)
							}
							return fmt.Errorf("%s:%d: wasm groups-exhaust call pattern=%q input=%q: %w",
								testFile, lineno, pattern, text, callErr)
						}
						if endPos < 0 {
							break
						}
						// Slots are absolute already.
						shifted := make([]int32, len(slots))
						copy(shifted, slots)
						// Go's FindAllSubmatchIndex rule, as in the col4 loop
						// above: suppress an EMPTY match beginning exactly
						// where the previous reported match ended.
						absStart, absEnd := shifted[0], shifted[1]
						if absStart != absEnd || absStart != prevEnd {
							gotAll = append(gotAll, shifted)
							prevEnd = absEnd
						}
						if absEnd > absStart {
							offset = absEnd
						} else {
							offset = absStart + 1
						}
					}
					if !col6Equal(gotAll, expAll) {
						nfail++
						fmt.Printf("FAIL  pattern: %q\n      input:   %q\n      col6 expected: %s\n      col6 got:      %s\n",
							pattern, text, fmtCol6(expAll), fmtCol6(gotAll))
						if maxErrors > 0 && nfail >= maxErrors {
							fmt.Printf("Stopping after %d failure(s)\n", nfail)
							stopped = true
							goto done
						}
					} else {
						npass++
						*groupsPasses++
						if verbose {
							fmt.Printf("PASS %s:%d pattern=%q input=%q (groups-exhaust)\n", testFile, lineno, pattern, text)
						}
					}
				}
			nextResultLine:
			} // end !validateGo
		default:
			return fmt.Errorf("%s:%d: unexpected line: %s", testFile, lineno, line)
		}
	}

done:
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	if !stopped && len(input) != 0 {
		return fmt.Errorf("out of sync: %d strings left at EOF", len(input))
	}

	// Test the final block (not triggered by a "strings" line).
	if setsMode && !stopped && !inStrings && len(setBlockEntries) >= 2 {
		p, f, setStats, testErr := testSetBlock(setBlockEntries, setBlockStrings, engine, wd, verbose, likelyMatch, likelyNoMatch)
		prevPassSet := npassSet
		npassSet += p
		nfailSet += f
		skipCount[skipTimeout] += setStats.nTimeout
		if testErr != nil {
			return testErr
		}
		if (prevPassSet / 500000) != (npassSet / 500000) {
			fmt.Fprintf(os.Stderr, "  ... %dK set cases\n", npassSet/1000)
		}
		if maxErrors > 0 && nfailSet >= maxErrors {
			fmt.Printf("Stopping after %d set failure(s)\n", nfailSet)
		}
	}

	totalSkipped := 0
	for _, n := range skipCount {
		totalSkipped += n
	}

	if *streamFlag && !setsMode {
		streamSt.print()
		if streamSt.drives == 0 || streamSt.find.drives == 0 {
			return errors.New("-stream: no match_func or find_func stream was driven")
		}
		if n := len(streamSt.find.late) + len(streamSt.groups.late); *streamLateMax >= 0 && n > *streamLateMax {
			return fmt.Errorf("-stream: %d streams may give a match late, over -stream-late-max %d", n, *streamLateMax)
		}
		if streamSt.capturing > 0 && streamSt.groups.drives == 0 {
			return fmt.Errorf("-stream: %d patterns have a capture group, and no groups_func stream was driven", streamSt.capturing)
		}
	}
	if *streamFlag && setsMode {
		setStreamSt.print()
		if setStreamSt.drives == 0 {
			return errors.New("-stream --sets: no set stream was driven")
		}
		if setStreamSt.fail > 0 {
			defer fmt.Printf("set stream leg: %d row(s) failed\n", setStreamSt.fail)
		}
	}

	fmt.Printf("\n=== RE2 Test Results ===\n")
	fmt.Printf("passed:  %d\n", npass)
	fmt.Printf("  %-38s %d\n", "DFA:", npassDFA)
	fmt.Printf("  %-38s %d\n", "Compiled DFA:", npassCompiledDFA)
	fmt.Printf("  %-38s %d\n", "TDFA:", npassTDFA)
	fmt.Printf("  %-38s %d\n", "Backtrack:", npassBacktrack)
	fmt.Printf("  %-38s %d\n", "groups, one read:", npassOneRead)
	fmt.Printf("  %-38s %d\n", "groups, one pass over the match:", npassJump)
	if npassBTMatchFind > 0 {
		fmt.Printf("  %-38s %d\n", "Backtrack (match/find):", npassBTMatchFind)
	}
	if nAllMatches > 0 {
		fmt.Printf("  %-38s %d\n", "rows with synthesised col4:", nAllMatches)
	}
	if nHighByte > 0 {
		// Reported separately because these rows are judged by a DIFFERENT
		// oracle (a Go run over an ASCII twin) than every other row, which is
		// something a reader comparing totals across runs has to be able to see.
		fmt.Printf("  %-38s %d\n", "high-byte inputs (--high-bytes):", nHighByte)
	}
	if searchDrives > 0 {
		// Drives that carried a per-search block: a run where this is 0 has not
		// exercised either copy of a find with notes.
		fmt.Printf("  %-38s %d\n", "drives with a search block ("+searchMode+"):", searchDrives)
		fmt.Printf("  %-38s %d\n", "  of them given notes:", notesDrives)
		fmt.Printf("  %-38s %d\n", "  of them given a Backtracking memo:", memoDrives)
	}
	fmt.Printf("failed:  %d\n", nfail)
	if nDataErrors > 0 {
		fmt.Printf("data errors (--validate-go): %d\n", nDataErrors)
	}
	fmt.Printf("skipped: %d\n", totalSkipped)
	for _, reason := range skipOrder {
		if n := skipCount[reason]; n > 0 {
			fmt.Printf("  %-38s %d\n", reason+":", n)
		}
	}

	if setsMode {
		fmt.Printf("\n=== Set Mode Results (all driven capabilities) ===\n")
		fmt.Printf("passed:  %d\n", npassSet)
		fmt.Printf("failed:  %d\n", nfailSet)
		setStats.report()
		// nfailSet is already the same total, taken as a delta per block; this
		// makes the exit status independent of that bookkeeping.
		nfailSet = setStats.totalFail()
		nDataErrors += setStats.dataErrs
		// Run-level gates: mass drops and systematic timeouts SHRINK what was
		// checked instead of reporting a wrong answer, so neither moves
		// setStats.fail and neither used to affect the exit status.
		// --set-bt deliberately drives BT past its budget, so
		// the timeout gate is lifted there as well as under --force-backtrack.
		for _, p := range setStats.gateProblems(forceBacktrack || setBTFallback > 0) {
			fmt.Printf("  GATE FAILURE: %s\n", p)
			setGateFailures++
		}
	}

	if nDataErrors > 0 {
		return fmt.Errorf("%d data error(s) — fix test file expectations", nDataErrors)
	}
	if nfail > 0 {
		return fmt.Errorf("%d test(s) failed", nfail)
	}
	if setStreamSt.fail > 0 {
		return fmt.Errorf("%d set stream row(s) failed", setStreamSt.fail)
	}
	// Under --bt-fallback-always a -2 is a failure, not a skip: the fallback
	// sizes its frame stack and memo from the input at call time, so it answers
	// -2 only when linear memory cannot grow, which no corpus input comes near.
	// An unknown answer means the fallback gave up on something it should have
	// answered.
	if btFallbackAlways {
		if n := skipCount[skipBTOverflow]; n > 0 {
			return fmt.Errorf("%d Backtracking call(s) answered -2 under --bt-fallback-always", n)
		}
		if setStats.btUnknown > 0 {
			return fmt.Errorf("%d set Backtracking call(s) answered -2 under --bt-fallback-always", setStats.btUnknown)
		}
	}
	if nfailSet > 0 {
		return fmt.Errorf("%d set test(s) failed", nfailSet)
	}
	if setGateFailures > 0 {
		return fmt.Errorf("%d set run-level gate(s) failed", setGateFailures)
	}
	// An armed run that handed out no notes (no Backtracking memo under
	// --force-backtrack, where the finds keep none) compared nothing.
	if searchMode == "armed" {
		if forceBacktrack && memoDrives == 0 {
			return fmt.Errorf("--search-block=armed --force-backtrack gave no drive a Backtracking memo")
		}
		if !forceBacktrack && notesDrives == 0 {
			return fmt.Errorf("--search-block=armed gave no drive notes")
		}
	}
	return nil
}

// setGateFailures counts the run-level gates gateProblems reported.
var setGateFailures int

// setBlockEntry holds one eligible pattern from a regexps block plus its result lines.
type setBlockEntry struct {
	pattern string
	results []string // one result line per testString
}

const setOutTupleBytes = 12 // (pattern_id i32, start i32, end i32)

// testSetBlockStats carries diagnostic counters from testSetBlock.
type testSetBlockStats struct {
	hasNonGreedy bool // at least one eligible pattern has a non-greedy quantifier
	ran          bool // block compiled and ran (not silently skipped)
	nTimeout     int  // number of test strings where find_all timed out
}

// testSetBlock drives every declared set capability over one corpus block.
//
// The block's eligible patterns are split into chunks (--set-chunk), each
// chunk is compiled once per selected capability profile (--set-profiles), and
// every capability that profile declares is checked against a Go oracle built
// once per chunk. See the header of setcaps.go.
//
// The returned counts are this block's contribution to the run total, taken as
// a delta of setStats so they cover every capability the profiles drove. The
// per-capability breakdown is setStats' own summary table.
func testSetBlock(
	entries []setBlockEntry,
	testStrings []string,
	engine *wasmtime.Engine,
	wd *watchdog,
	verbose bool,
	likelyMatch bool,
	likelyNoMatch bool,
) (npass, nfail int, stats testSetBlockStats, err error) {
	var (
		pats []string
		orig []int
		cols [][]string
	)
	for i, e := range entries {
		if preCheck(e.pattern) != "" {
			continue // skip unicode etc.
		}
		if _, perr := syntax.Parse(e.pattern, syntax.Perl); perr != nil {
			continue // skip unsupported syntax (\C etc.)
		}
		// The oracle is Go's own regexp, so a pattern Go will not compile
		// cannot be given an expectation. syntax.Parse accepting it makes this
		// unreachable in practice; it is here so a future divergence skips the
		// pattern instead of panicking inside the oracle.
		if _, cerr := regexp.Compile(e.pattern); cerr != nil {
			continue
		}
		pats = append(pats, e.pattern)
		orig = append(orig, i)
		cols = append(cols, e.results)
		if strings.Contains(e.pattern, "+?") || strings.Contains(e.pattern, "*?") || strings.Contains(e.pattern, "??") {
			stats.hasNonGreedy = true
		}
	}
	if len(pats) < 2 {
		return // not enough patterns to form a set
	}
	// Unicode mode answers an all-ASCII block as byte mode does, which the
	// byte-mode targets already check: the single-pattern rule (skipASCIIBlock).
	if *unicodeFlag && !*unicodeAll && !slices.ContainsFunc(pats, hasUnicode) && !slices.ContainsFunc(testStrings, hasUnicode) {
		setStats.asciiBlocks++
		return
	}

	var hints []string
	if likelyMatch {
		hints = []string{"prefer-match"}
	} else if likelyNoMatch {
		hints = []string{"prefer-no-match"}
	}

	profiles := activeSetProfiles
	if len(profiles) == 0 {
		p, _ := lookupSetProfile("all")
		profiles = []setProfile{p}
	}
	var needAnchored, needSPM, needFindAll bool
	for _, p := range profiles {
		a, s, f := p.needs()
		needAnchored = needAnchored || a
		needSPM = needSPM || s
		needFindAll = needFindAll || f
	}
	// The col4 cross-check below needs Go's FindAll even when no selected
	// profile drives a gated find, and it is cheap next to the start-position
	// map. Keeping it on means every run re-validates the corpus column that
	// --sets originally compared against, rather than quietly dropping it.
	needFindAll = true
	if *streamFlag {
		// The set stream leg checks all five capabilities.
		needAnchored, needSPM = true, true
	}

	timeoutsBefore := setStats.timeouts
	passBefore, failBefore := setStats.totalPass(), setStats.totalFail()
	for ci, chunk := range setChunksOf(pats, orig, cols) {
		if ci%setSample != 0 {
			setStats.skipped++
			continue
		}
		setStats.chunks++
		orc, oerr := buildSetOracle(chunk.pats, testStrings, needAnchored, needSPM, needFindAll)
		if oerr != nil {
			return npass, nfail, stats, oerr
		}
		crossCheckCol4(chunk, testStrings, orc)
		if *streamFlag {
			// The set stream leg is its own target: no whole-input profile.
			profiles = nil
		}
		for _, prof := range profiles {
			if perr := runSetProfile(engine, wd, chunk, testStrings, orc, prof, hints, verbose); perr != nil {
				// The PROFILE and the PATTERNS, not a bare wasmtime backtrace:
				// a trap names a wasm function index and nothing else, and
				// finding which of thousands of chunks produced it was a
				// bisect. The --set-bt gate hit exactly that on
				// its first run.
				return npass, nfail, stats, fmt.Errorf("profile %s over %s: %w",
					prof.name, fmtSetPatterns(chunk.pats), perr)
			}
			stats.ran = true
		}
		if *streamFlag {
			runSetStreamChunk(engine, chunk, testStrings, orc)
			stats.ran = true
		}
	}
	stats.nTimeout = setStats.timeouts - timeoutsBefore
	npass = setStats.totalPass() - passBefore
	nfail = setStats.totalFail() - failBefore
	return
}

// crossCheckCol4 compares the live Go oracle against the corpus's own col4
// column wherever the corpus has one.
//
// This is the two-oracle discipline made mechanical. The original --sets run compared
// the engine against col4; this file computes expectations from Go instead. If
// the two ever disagree, one of them is wrong and the run must say so — a
// silent switch of oracle would be exactly the earlier mistake, where the
// comparison and its oracle were narrowed the same way and agreed while both
// were wrong.
func crossCheckCol4(chunk setChunk, strs []string, orc *setOracle) {
	if orc.findAllByStr == nil {
		return
	}
	for pi := range chunk.pats {
		lines := chunk.cols[pi]
		for si, text := range strs {
			if si >= len(lines) || hasUnicode(text) {
				continue
			}
			c := strings.Split(lines[si], ";")
			if len(c) < 5 {
				continue
			}
			col4 := strings.TrimSpace(c[4])
			if col4 == "" {
				continue
			}
			want := parseCol4(col4)
			got := orc.findAllByStr[pi][si]
			if !col4WasmEqual(got, want) {
				setStats.dataErrs++
				setFailf("DATA  set oracle disagrees with col4: pattern %q input %q\n      col4: %s\n      Go:   %s\n",
					chunk.pats[pi], text, fmtCol4(want), fmtCol4(got))
			}
		}
	}
	crossCheckSPM(chunk, strs, orc)
}

// crossCheckSPM holds the oracle's two halves against each other.
//
// findAllByStr comes from Go's FindAllIndex on the RAW pattern; spm comes from
// the per-position probe `\A(?s:.{p})(?:re-serialised pattern)`. The probe path
// re-serialises through regexp/syntax (see normalizeSetOraclePattern) while
// findAll does not, so a round-trip that changed the pattern's meaning would
// leave the two halves quietly measuring different regexps — and each drive
// consults only one of them.
//
// The invariant: the FIRST span FindAllIndex reports is the span the
// lowest-position probe finds, because leftmost-first picks the earliest start
// and then the same extent. Recorded as a DATA error, exactly as the col4
// disagreement above is.
func crossCheckSPM(chunk setChunk, strs []string, orc *setOracle) {
	if orc.findAllByStr == nil || orc.spm == nil {
		return
	}
	for pi := range chunk.pats {
		if orc.spm[pi] == nil {
			continue
		}
		for si, text := range strs {
			// A high-byte input in byte mode is answered for its twin, which
			// is not text; in Unicode mode both halves read text itself.
			if si >= len(orc.spm[pi]) || si >= len(orc.findAllByStr[pi]) || (hasUnicode(text) && !*unicodeFlag) {
				continue
			}
			all, spm := orc.findAllByStr[pi][si], orc.spm[pi][si]
			if len(all) == 0 != (len(spm) == 0) {
				setStats.dataErrs++
				setFailf("DATA  set oracle halves disagree on whether %q matches %q: FindAll %d spans, per-position probe %d\n",
					chunk.pats[pi], text, len(all), len(spm))
				continue
			}
			if len(all) == 0 {
				continue
			}
			if all[0] != spm[0] {
				setStats.dataErrs++
				setFailf("DATA  set oracle halves disagree on the first match of %q in %q: FindAll %v, per-position probe %v\n",
					chunk.pats[pi], text, all[0], spm[0])
				continue
			}
			// The stronger form: replaying the gated selection from 0 over the
			// per-position map must reproduce FindAllIndex exactly. That is
			// what licenses spansFrom as the expectation for a drive starting
			// at a nonzero `from`, where FindAllIndex cannot
			// be asked directly.
			if replay := orc.spansFrom(pi, si, 0, false); !col4WasmEqual(replay, all) {
				setStats.dataErrs++
				setFailf("DATA  gated replay from 0 disagrees with FindAll for %q in %q: replay %s, FindAll %s\n",
					chunk.pats[pi], text, fmtCol4(replay), fmtCol4(all))
			}
		}
	}
}

const wasmCallTimeout = 2 * time.Second

// watchdog manages a single reusable timeout goroutine.
// Arm before a WASM call; Disarm when it completes normally.
// If the timeout fires before Disarm, the engine epoch is incremented.
type watchdog struct {
	arm    chan *wasmtime.Store
	disarm chan struct{}
}

func newWatchdog(eng *wasmtime.Engine) *watchdog {
	w := &watchdog{
		arm:    make(chan *wasmtime.Store),
		disarm: make(chan struct{}),
	}
	go func() {
		// The store itself is not touched here — see Arm.
		for range w.arm {
			select {
			case <-time.After(wasmCallTimeout):
				eng.IncrementEpoch()
				<-w.disarm // consume the disarm that will arrive after interrupt
			case <-w.disarm:
				// call completed before timeout — nothing to do
			}
		}
	}()
	return w
}

// Arm sets the store's epoch deadline ON THE CALLING GOROUTINE, then starts
// the timer.
//
// The deadline used to be set inside the watchdog goroutine, which is a data
// race on the Store: `w.arm <- store` returns as soon as the goroutine
// RECEIVES, not after it finishes with the store, so the caller went straight
// into fn.Call while the goroutine was still inside SetEpochDeadline on that
// same store. wasmtime.Store is not thread-safe, so that is a race into cgo.
// tools/fuzz/wasmrun.go fixed this; every set drive here ran through the racy
// copy.
//
// Only eng.IncrementEpoch stays on the goroutine, which is the one operation
// wasmtime documents as safe to call from another thread.
func (w *watchdog) Arm(store *wasmtime.Store) {
	store.SetEpochDeadline(1)
	w.arm <- store
}
func (w *watchdog) Disarm() { w.disarm <- struct{}{} }

// isTimeout reports whether a wasmtime error is an epoch interruption.
// btFallbackAlways is --bt-fallback-always: see its flag.
var btFallbackAlways bool

// errBTOverflow is what the call helpers return, in place of a result, when a
// Backtracking body answers abi.BTStackOverflow. Returning it as an error puts
// it on the path every call site already inspects before comparing, so no
// comparison can mistake -2 for "no match". See skipBTOverflow.
var errBTOverflow = errors.New("backtracking body returned abi.BTStackOverflow")

// noteBTOverflow counts one skipBTOverflow and names the call, so a count that
// moves can be traced to the rows that moved it. Printed like a FAIL line, but
// only the first btOverflowPrintCap per run unless -v: a count is the gate, the
// rows are for attribution.
func noteBTOverflow(skipCount map[string]int, verbose bool, what, pattern, text string) {
	skipCount[skipBTOverflow]++
	if verbose || skipCount[skipBTOverflow] <= btOverflowPrintCap {
		fmt.Printf("BTOVERFLOW (%s) pattern=%q input=%q\n", what, pattern, text)
	}
}

const btOverflowPrintCap = 50

func isTimeout(err error) bool {
	return err != nil && strings.Contains(err.Error(), "interrupt")
}

// callMatch writes text into WASM linear memory and invokes the match function.
func callMatch(wd *watchdog, store *wasmtime.Store, fn *wasmtime.Func, mem *wasmtime.Memory, text string) (int32, error) {
	wd.Arm(store)
	defer wd.Disarm()
	if len(text) > 0 {
		buf := mem.UnsafeData(store)
		copy(buf[inputBase:], text)
	}
	result, err := fn.Call(store, inputBase, int32(len(text)))
	if err != nil {
		return 0, err
	}
	if result.(int32) == abi.BTStackOverflow {
		return 0, errBTOverflow
	}
	return result.(int32), nil
}

// callFind writes text into WASM linear memory and invokes the find function.
// Returns packed (start<<32)|end as int64, or -1 on no match.
//
// from is where the SEARCH starts; the whole of text is always visible to the
// engine, so a leading \b, \B or (?m:^) at from > 0 is judged against the
// real preceding byte. Positions come back absolute.
func callFind(wd *watchdog, store *wasmtime.Store, fn *wasmtime.Func, mem *wasmtime.Memory, text string, from int) (int64, error) {
	wd.Arm(store)
	defer wd.Disarm()
	if len(text) > 0 {
		buf := mem.UnsafeData(store)
		copy(buf[inputBase:], text)
	}
	curSearch.before(store)
	result, err := fn.Call(store, inputBase, int32(len(text)), int32(from))
	if err != nil {
		return 0, err
	}
	if result.(int64) == abi.BTStackOverflow {
		return 0, errBTOverflow
	}
	if result.(int64) >= 0 {
		curSearch.after(store)
	}
	return result.(int64), nil
}

// slotsBase is the WASM memory address used for the groups output buffer.
const slotsBase = int32(512)

// callGroups writes text into WASM memory and invokes the groups function.
// Returns (endPos, slots) where slots[i*2],slots[i*2+1] = start,end for group i.
func callGroups(wd *watchdog, store *wasmtime.Store, fn *wasmtime.Func, mem *wasmtime.Memory, text string, numGroups int) (int32, []int32, error) {
	buf := mem.UnsafeData(store)
	if len(text) > 0 {
		copy(buf[inputBase:], text)
	}
	// Pre-initialize slots to -1.
	for i := 0; i < numGroups*2; i++ {
		off := slotsBase + int32(i*4)
		buf[off] = 0xFF
		buf[off+1] = 0xFF
		buf[off+2] = 0xFF
		buf[off+3] = 0xFF
	}
	wd.Arm(store)
	defer wd.Disarm()
	curSearch.begin(store, len(text))
	curSearch.before(store)
	result, err := fn.Call(store, inputBase, int32(len(text)), slotsBase, int32(0))
	if err != nil {
		return 0, nil, err
	}
	endPos := result.(int32)
	if endPos == abi.BTStackOverflow {
		return 0, nil, errBTOverflow
	}
	if endPos < 0 {
		return -1, nil, nil
	}
	slots := make([]int32, numGroups*2)
	for i := range slots {
		off := slotsBase + int32(i*4)
		slots[i] = int32(buf[off]) | int32(buf[off+1])<<8 | int32(buf[off+2])<<16 | int32(buf[off+3])<<24
	}
	return endPos, slots, nil
}

// callGroupsAt invokes the groups function at an explicit (ptr,len) into
// memory the caller has already populated — unlike callGroups, it does NOT
// copy any text to inputBase first. This distinction matters for exhaustive
// re-entry (col6): the real GroupsIter/generator convention every generated
// stub uses (generate/js_stub.go's genJSGroupsFunc, generate/rust_stub.go's
// iterator, etc.) calls groups() at successive nonzero ptr values into the
// SAME underlying buffer — it never re-writes a substring back to address 0
// between calls. callGroups' per-call re-copy makes every call start from a
// pristine buffer, which is exactly what hides an earlier task's bug class
// (a wrapper-composition bug that corrupts memory at address 0 as a side
// effect of one call, only visible on the NEXT call into the same,
// un-rewritten buffer).
// from bounds where the SEARCH starts; ptr/length always describe the whole
// input, so a leading \b, \B or (?m:^) is judged against the real preceding
// byte. Returned slots are absolute.
func callGroupsAt(wd *watchdog, store *wasmtime.Store, fn *wasmtime.Func, mem *wasmtime.Memory, ptr, length, from int32, numGroups int) (int32, []int32, error) {
	buf := mem.UnsafeData(store)
	for i := 0; i < numGroups*2; i++ {
		off := slotsBase + int32(i*4)
		buf[off] = 0xFF
		buf[off+1] = 0xFF
		buf[off+2] = 0xFF
		buf[off+3] = 0xFF
	}
	wd.Arm(store)
	defer wd.Disarm()
	curSearch.before(store)
	result, err := fn.Call(store, ptr, length, slotsBase, from)
	if err != nil {
		return 0, nil, err
	}
	endPos := result.(int32)
	if endPos == abi.BTStackOverflow {
		return 0, nil, errBTOverflow
	}
	if endPos < 0 {
		return -1, nil, nil
	}
	curSearch.after(store)
	buf = mem.UnsafeData(store)
	slots := make([]int32, numGroups*2)
	for i := range slots {
		off := slotsBase + int32(i*4)
		slots[i] = int32(buf[off]) | int32(buf[off+1])<<8 | int32(buf[off+2])<<16 | int32(buf[off+3])<<24
	}
	return endPos, slots, nil
}

// parseCaptures parses a col-0 result string that may include submatches.
// Returns nil if no match. Otherwise returns []int32{start0,end0,start1,end1,...}
// with -1,-1 for unmatched groups.
func parseCaptures(col string, numGroups int) []int32 {
	if col == "-" {
		return nil
	}
	parts := strings.Fields(col)
	slots := make([]int32, numGroups*2)
	for i := range slots {
		slots[i] = -1
	}
	for i, p := range parts {
		if i >= numGroups {
			break
		}
		if p == "-" {
			slots[i*2] = -1
			slots[i*2+1] = -1
			continue
		}
		dash := strings.IndexByte(p, '-')
		if dash < 0 {
			continue
		}
		s, err1 := strconv.ParseInt(p[:dash], 10, 32)
		e, err2 := strconv.ParseInt(p[dash+1:], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		slots[i*2] = int32(s)
		slots[i*2+1] = int32(e)
	}
	return slots
}

func fmtSlots(slots []int32) string {
	if slots == nil {
		return "no match"
	}
	var parts []string
	for i := 0; i < len(slots); i += 2 {
		if slots[i] < 0 {
			parts = append(parts, "-")
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", slots[i], slots[i+1]))
		}
	}
	return strings.Join(parts, " ")
}

// parseCol0 converts a col-0 result string to the expected WASM return value.
// "-" → -1 (no match); "0-N ..." → N (end position; submatches ignored).
func parseCol0(col string) int32 {
	if col == "-" {
		return -1
	}
	pair := col
	if idx := strings.IndexByte(col, ' '); idx >= 0 {
		pair = col[:idx]
	}
	dashIdx := strings.IndexByte(pair, '-')
	if dashIdx < 0 {
		return -1
	}
	end, err := strconv.ParseInt(pair[dashIdx+1:], 10, 32)
	if err != nil {
		return -1
	}
	return int32(end)
}

// parseCol1 converts a col-1 result string to the expected find return value.
// "-" → -1; "s-e ..." → packed (s<<32)|e (submatches ignored).
func parseCol1(col string) int64 {
	if col == "-" {
		return -1
	}
	pair := col
	if idx := strings.IndexByte(col, ' '); idx >= 0 {
		pair = col[:idx]
	}
	dashIdx := strings.IndexByte(pair, '-')
	if dashIdx < 0 {
		return -1
	}
	start, err1 := strconv.ParseInt(pair[:dashIdx], 10, 64)
	end, err2 := strconv.ParseInt(pair[dashIdx+1:], 10, 64)
	if err1 != nil || err2 != nil {
		return -1
	}
	return start<<32 | end
}

func fmtResult(v int32) string {
	if v < 0 {
		return "no match"
	}
	return fmt.Sprintf("end=%d", v)
}

func fmtFindResult(v int64) string {
	if v == -1 {
		return "no match"
	}
	start := uint32(v >> 32)
	end := uint32(v)
	return fmt.Sprintf("start=%d end=%d", start, end)
}

// preCheck detects patterns that cannot be tested without attempting compilation.
// Returns a skip reason string, or "" if compilation should be attempted.
func preCheck(pattern string) string {
	if hasUnicode(pattern) && !*unicodeFlag {
		return skipUnicode
	}
	_, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "" // let the compiler report the actual error
	}
	return ""
}

// gateRefusedASCII reports whether err is the compiler's rune gate refusing a
// pattern that names no code point above 0x7F. That is a compiler defect, not
// a skip: counted as a skip, `(?i)\W` and `(?i)[^a-z]` were refused without a
// single failure (custom-tests.txt Category 40). The fold artifacts (?i)
// manufactures — U+017F, U+212A — are never written, so they never count.
func gateRefusedASCII(pattern string, err error) bool {
	if !strings.Contains(err.Error(), "pattern contains the") {
		return false
	}
	parsed, perr := syntax.Parse(pattern, syntax.Perl)
	if perr != nil {
		return false
	}
	return namedRuneCeiling(pattern, parsed) <= 0x7F
}

// namedRuneCeiling is the highest code point pattern NAMES: written as a
// character, as an escape (\xHH, \x{…}, octal), as a \p/\P class
// (unbounded), or — for a class with no member at or below 0x7F, such as
// [^\x00-\x7f] — that class's lowest member. -1 when it names nothing above
// ASCII. tools/fuzz carries the same function for the same reason.
func namedRuneCeiling(pattern string, parsed *syntax.Regexp) rune {
	ceil := rune(-1)
	raise := func(r rune) {
		if r > 0x7F && r > ceil {
			ceil = r
		}
	}
	for i := 0; i < len(pattern); {
		r, w := utf8.DecodeRuneInString(pattern[i:])
		if r != '\\' {
			raise(r)
			i += w
			continue
		}
		if i+1 >= len(pattern) {
			break
		}
		switch c := pattern[i+1]; {
		case c == 'Q':
			// Literal text up to \E: only characters name a rune there, and
			// escape-looking text such as \x{212A} is plain ASCII.
			lit := pattern[i+2:]
			end := strings.Index(lit, `\E`)
			if end >= 0 {
				lit = lit[:end]
			}
			for _, r := range lit {
				raise(r)
			}
			i += 2 + len(lit)
			if end >= 0 {
				i += 2
			}
		case c == 'p' || c == 'P':
			raise(unicode.MaxRune)
			i += 2
		case c == 'x' && i+2 < len(pattern) && pattern[i+2] == '{':
			end := strings.IndexByte(pattern[i+3:], '}')
			if end < 0 {
				return unicode.MaxRune
			}
			v, _ := strconv.ParseUint(pattern[i+3:i+3+end], 16, 32)
			raise(rune(v))
			i += 4 + end
		case c == 'x':
			j := i + 2
			for j < len(pattern) && j < i+4 && strings.IndexByte("0123456789abcdefABCDEF", pattern[j]) >= 0 {
				j++
			}
			v, _ := strconv.ParseUint(pattern[i+2:j], 16, 32)
			raise(rune(v))
			i = j
		case c >= '0' && c <= '7':
			j := i + 1
			for j < len(pattern) && j < i+4 && pattern[j] >= '0' && pattern[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(pattern[i+1:j], 8, 32)
			raise(rune(v))
			i = j
		default:
			i += 2
		}
	}
	var walk func(re *syntax.Regexp)
	walk = func(re *syntax.Regexp) {
		if re.Op == syntax.OpCharClass && len(re.Rune) > 0 && re.Rune[0] > 0x7F {
			raise(re.Rune[0])
		}
		for _, s := range re.Sub {
			walk(s)
		}
	}
	walk(parsed)
	return ceil
}

// canMatchReplacement reports whether pattern has a rune instruction U+FFFD
// satisfies: the patterns that consume an invalid byte in Go, where Unicode
// mode matches nothing.
func canMatchReplacement(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return false
	}
	for _, in := range prog.Inst {
		switch in.Op {
		case syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			return true
		case syntax.InstRune, syntax.InstRune1:
			if in.MatchRune(utf8.RuneError) {
				return true
			}
		}
	}
	return false
}

// hasUnicode reports whether a pattern or input string needs Unicode mode: a
// rune above 127, or a \p/\P class escape. Byte-mode runs skip such rows.
func hasUnicode(s string) bool {
	for _, r := range s {
		if r > 127 {
			return true
		}
	}
	return strings.Contains(s, `\p`) || strings.Contains(s, `\P`)
}

// parseCol4 parses a col4 string like "0-1,3-5,7-8" into pairs, or nil for "-"/empty.
func parseCol4(col string) [][2]int {
	if col == "" || col == "-" {
		return nil
	}
	var pairs [][2]int
	for _, part := range strings.Split(col, ",") {
		part = strings.TrimSpace(part)
		dash := strings.IndexByte(part, '-')
		if dash < 0 {
			continue
		}
		s, err1 := strconv.Atoi(part[:dash])
		e, err2 := strconv.Atoi(part[dash+1:])
		if err1 != nil || err2 != nil {
			continue
		}
		pairs = append(pairs, [2]int{s, e})
	}
	return pairs
}

// col4Equal compares Go FindAllStringIndex results against parsed col4 pairs.
func col4Equal(goAll [][]int, exp [][2]int) bool {
	if len(goAll) != len(exp) {
		return false
	}
	for i, m := range goAll {
		if m[0] != exp[i][0] || m[1] != exp[i][1] {
			return false
		}
	}
	return true
}

// col4WasmEqual compares WASM iteration results against parsed col4 pairs.
// sortSpanPairs orders spans by (start, end) so a multiset comparison can be
// done element-wise: the order of the tuples within one `find` call is
// unspecified by the set ABI.
func sortSpanPairs(v [][2]int) {
	sort.Slice(v, func(i, j int) bool {
		if v[i][0] != v[j][0] {
			return v[i][0] < v[j][0]
		}
		return v[i][1] < v[j][1]
	})
}

func col4WasmEqual(got [][2]int, exp [][2]int) bool {
	if len(got) != len(exp) {
		return false
	}
	for i := range got {
		if got[i] != exp[i] {
			return false
		}
	}
	return true
}

func fmtCol4(pairs [][2]int) string {
	if pairs == nil {
		return "no matches"
	}
	var parts []string
	for _, p := range pairs {
		parts = append(parts, fmt.Sprintf("%d-%d", p[0], p[1]))
	}
	return strings.Join(parts, ",")
}

func fmtCol4GoAll(goAll [][]int) string {
	if goAll == nil {
		return "no matches"
	}
	var parts []string
	for _, m := range goAll {
		parts = append(parts, fmt.Sprintf("%d-%d", m[0], m[1]))
	}
	return strings.Join(parts, ",")
}

func fmtCol4Wasm(pairs [][2]int) string {
	return fmtCol4(pairs)
}

// parseCol6 parses a col6 string like "0-3 0-3|4-9 4-9" (matches separated by
// "|", each match's per-group spans space-separated like col5) into a slice
// of per-match slot arrays, or nil for "-"/empty.
func parseCol6(col string, numGroups int) [][]int32 {
	if col == "" || col == "-" {
		return nil
	}
	var all [][]int32
	for _, part := range strings.Split(col, "|") {
		all = append(all, parseCaptures(strings.TrimSpace(part), numGroups))
	}
	return all
}

// col6Equal compares two groups-exhaust match sequences — used for both the
// Go-oracle validation (--validate-go) and the WASM-vs-expected check.
func col6Equal(got [][]int32, exp [][]int32) bool {
	if len(got) != len(exp) {
		return false
	}
	for i := range got {
		if len(got[i]) != len(exp[i]) {
			return false
		}
		for j := range got[i] {
			if got[i][j] != exp[i][j] {
				return false
			}
		}
	}
	return true
}

func fmtCol6(all [][]int32) string {
	if all == nil {
		return "no matches"
	}
	var parts []string
	for _, m := range all {
		parts = append(parts, fmtSlots(m))
	}
	return strings.Join(parts, "|")
}

// expectedGroupsAllGo is the Go-stdlib oracle for col6: mirrors the
// GroupsIter/generator advance-by-matchEnd convention (advance by the
// match's own relative end, or off++ if that's zero) rather than Go's
// FindAllStringSubmatchIndex, which skips empty matches adjacent to the
// previous one. Matches tools/likelytest's expectedGroupsAll.
// expectedGroupsAllGo is col6's oracle: Go's own FindAllStringSubmatchIndex
// over the WHOLE input.
//
// It used to re-implement the stub iterators' loop over
// text[off:], which made it carry the same two defects as the code it was
// meant to check — see the col4 oracle above for what (A) and (B) are.
func expectedGroupsAllGo(re *regexp.Regexp, text string) [][]int32 {
	subs := re.FindAllStringSubmatchIndex(text, -1)
	all := make([][]int32, 0, len(subs))
	for _, sub := range subs {
		row := make([]int32, len(sub))
		for i, v := range sub {
			if v < 0 {
				row[i] = -1
			} else {
				row[i] = int32(v)
			}
		}
		all = append(all, row)
	}
	return all
}

// slotsEqualGo compares Go FindStringSubmatchIndex against expected slot pairs.
// corpusAgreesWithGo reports whether every column of a row that this harness
// judges says what Go's regexp says: col0 under the contract of the export
// that judges it (groups, anchored at 0, for a pattern with captures; the
// full-consumption match otherwise), col1 the first match, and col4, col5 and
// col6 when the row carries them. A pattern Go cannot compile never agrees.
func corpusAgreesWithGo(pattern, text, col0, col1, col4, col5, col6 string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	n := re.NumSubexp() + 1
	anchor := `\A(?:` + pattern + `)`
	if re.NumSubexp() == 0 {
		anchor += `\z`
	}
	reAnchored, err := regexp.Compile(anchor)
	if err != nil || !slotsEqualGo(reAnchored.FindStringSubmatchIndex(text), parseCaptures(col0, n)) {
		return false
	}
	var goFind int64 = -1
	if m := re.FindStringIndex(text); m != nil {
		goFind = int64(m[0])<<32 | int64(m[1])
	}
	if goFind != parseCol1(col1) {
		return false
	}
	if col4 != "" && col4 != "-" && !col4Equal(re.FindAllStringIndex(text, -1), parseCol4(col4)) {
		return false
	}
	if col5 != "" && col5 != "-" && !slotsEqualGo(re.FindStringSubmatchIndex(text), parseCaptures(col5, n)) {
		return false
	}
	if col6 != "" && col6 != "-" && !col6Equal(expectedGroupsAllGo(re, text), parseCol6(col6, n)) {
		return false
	}
	return true
}

func slotsEqualGo(goSub []int, exp []int32) bool {
	if len(goSub) == 0 && exp == nil {
		return true
	}
	if len(goSub) == 0 || exp == nil {
		return false
	}
	n := len(goSub)
	if n > len(exp) {
		n = len(exp)
	}
	for i := 0; i < n; i++ {
		if int32(goSub[i]) != exp[i] {
			return false
		}
	}
	return true
}

func fmtGoSub(goSub []int) string {
	if len(goSub) == 0 {
		return "no match"
	}
	var parts []string
	for i := 0; i+1 < len(goSub); i += 2 {
		if goSub[i] < 0 {
			parts = append(parts, "-")
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", goSub[i], goSub[i+1]))
		}
	}
	return strings.Join(parts, " ")
}
