// streamtest compares a config's STREAMS with its whole-input exports, in fuel.
//
// It takes the YAML `regexped compile` reads and an input file. Every export
// that can stream — a pattern's match_func, find_func and groups_func, every
// capability of a set — is compiled twice, as the whole-input export and as a stream, and
// both are driven over the same input: the whole-input export as a generated
// stub drives it, the stream with the input pushed in chunks of each size
// asked for. The table gives the whole-input drive's fuel per input byte and
// the stream's fuel as a multiple of it.
//
// An entry is measured whether or not it says `streaming:`: one that does
// keeps its settings, one that does not is measured with `streaming: true`.
// An entry that cannot be compiled as a stream is reported, with the reason,
// and the run goes on.
//
// Fuel is the number of WASM instructions the MODULE executes, counted by
// wasmtime. What the caller does is outside it: a find stream's caller copies
// every chunk into the stream's input buffer and moves the bytes the stream
// keeps, and the whole-input caller copies nothing in a merged build.
//
// The stream's answers are compared with the whole-input export's; a
// difference fails the run.
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
)

// inputList is a repeatable -input flag.
type inputList []string

func (l *inputList) String() string     { return strings.Join(*l, ",") }
func (l *inputList) Set(v string) error { *l = append(*l, v); return nil }

var (
	configFlag = flag.String("config", "", "the regexped YAML config to measure")
	chunksFlag = flag.String("chunks", "256,1KiB,4KiB,16KiB,64KiB", "chunk sizes, comma-separated (sizes as in the config: 4KiB, 64KB, 256)")
	mdFlag     = flag.Bool("md", false, "print Markdown tables")
	absFlag    = flag.Bool("abs", false, "print each stream's fuel per input byte instead of its multiple of the whole-input drive's")
	genFlag    = flag.String("gen", "", "generate an input of this kind and exit (-kinds lists them)")
	outFlag    = flag.String("o", "", "with -gen: the file to write")
	sizeFlag   = flag.Int("size", 1<<20, "with -gen: the least size of the file, in bytes")
	seedFlag   = flag.Uint64("seed", 1, "with -gen: the generator's seed")
	kindsFlag  = flag.Bool("kinds", false, "list the kinds -gen takes and exit")
	inputs     inputList
)

func main() {
	flag.Var(&inputs, "input", "an input file; repeat the flag for several")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage:\n  streamtest -config regexped.yaml -input file [-input file ...] [-chunks 256,4KiB] [-md] [-abs]\n"+
			"  streamtest -gen <kind> -o file [-size bytes] [-seed n]\n  streamtest -kinds\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		fatal("unexpected argument %q", flag.Arg(0))
	}
	switch {
	case *kindsFlag:
		fmt.Print(kindList())
		return
	case *genFlag != "":
		if *outFlag == "" {
			fatal("-gen needs -o <file>")
		}
		if err := generate(*genFlag, *outFlag, *sizeFlag, *seedFlag); err != nil {
			fatal("%v", err)
		}
		return
	}
	if *configFlag == "" || len(inputs) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	chunks, err := parseChunks(*chunksFlag)
	if err != nil {
		fatal("-chunks: %v", err)
	}

	raw, err := os.ReadFile(*configFlag)
	if err != nil {
		fatal("%v", err)
	}
	user, err := config.LoadConfig(*configFlag)
	if err != nil {
		fatal("%v", err)
	}
	whole, err := loadVariant(*configFlag, raw, nil)
	if err != nil {
		fatal("the config without streaming: %v", err)
	}
	if err := sameRegexps(user, whole); err != nil {
		fatal("%v", err)
	}

	wcfg := wasmtime.NewConfig()
	wcfg.SetConsumeFuel(true)
	engine := wasmtime.NewEngineWithConfig(wcfg)

	var entries []*entry
	for i := range whole.Patterns {
		if e := prepare(engine, *configFlag, raw, user, whole, entryRef{"patterns", i}); e != nil {
			entries = append(entries, e)
		}
	}
	for j := range whole.Sets {
		if e := prepare(engine, *configFlag, raw, user, whole, entryRef{"sets", j}); e != nil {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		fatal("%s has no export that can stream: a pattern's match_func, find_func and groups_func stream, and every capability of a set", *configFlag)
	}

	ok := true
	for k, path := range inputs {
		input, err := os.ReadFile(path)
		if err != nil {
			fatal("%v", err)
		}
		if k > 0 {
			fmt.Println()
		}
		if !report(*configFlag, path, input, entries, chunks) {
			ok = false
		}
	}
	if !ok {
		os.Exit(1)
	}
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "streamtest: "+format+"\n", args...)
	os.Exit(1)
}

// parseChunks reads -chunks: sizes as the config writes them.
func parseChunks(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		m, err := config.ParseMemorySize(strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		if m.Bytes() < 1 || m.Bytes() > 1<<30 {
			return nil, fmt.Errorf("%q: a chunk is 1 byte to 1 GiB", f)
		}
		out = append(out, int(m.Bytes())) //nolint:gosec // checked above
	}
	return out, nil
}

// entry is one config entry with an export that can stream, compiled both
// ways.
type entry struct {
	label   string
	exports []export
	keys    []string // each export's config key (find_func, scan_any, …)
	// settings is the entry's `streaming:` as measured, for the heading.
	settings string
	whole    *module
	stream   *module
	// skip, when set, is why the entry was not measured (short), and detail
	// the whole message.
	skip, detail string
}

// prepare compiles the entry at ref as whole-input exports and as streams.
// nil: the entry has no export that can stream.
func prepare(engine *wasmtime.Engine, path string, raw []byte, user, whole config.BuildConfig, ref entryRef) *entry {
	e := &entry{}
	var caps []config.SetCapability
	members, idSpace, groups := 0, 0, 0
	var written config.StreamingConfig
	if ref.list == "patterns" {
		p := whole.Patterns[ref.idx]
		e.label = "pattern " + clip(p.DisplayName(), 30)
		if p.MatchFunc != "" {
			caps = append(caps, config.SetCapability{Field: "match_func", Name: p.MatchFunc})
		}
		if p.FindFunc != "" {
			caps = append(caps, config.SetCapability{Field: "find_func", Name: p.FindFunc})
		}
		if p.GroupsFunc != "" {
			caps = append(caps, config.SetCapability{Field: "groups_func", Name: p.GroupsFunc})
			re, err := syntax.Parse(p.Regexp, syntax.Perl)
			if err != nil {
				fatal("%s: %v", e.label, err)
			}
			groups = re.MaxCap() + 1
		}
		written = user.Patterns[ref.idx].Streaming
	} else {
		s := whole.Sets[ref.idx]
		e.label = "set " + s.Name
		caps = s.Capabilities()
		members, idSpace = len(s.Members(whole)), s.IDSpaceSize(whole)
		written = user.Sets[ref.idx].Streaming
	}
	if len(caps) == 0 {
		return nil
	}
	for _, c := range caps {
		e.exports = append(e.exports, export{kind: kindOf[c.Field], name: c.Name, members: members, idSpace: idSpace, groups: groups})
		e.keys = append(e.keys, c.Field)
	}
	e.settings = describeSettings(written)

	w, top, sizes, err := compile.CompileFileWithSearchSizes(reduce(whole, ref))
	if err != nil {
		fatal("%s: the whole-input compile failed: %v", e.label, err)
	}
	if e.whole, err = newModule(engine, w, top, sizes); err != nil {
		fatal("%s: %v", e.label, err)
	}

	scfg, err := loadVariant(path, raw, &ref)
	if err == nil {
		w, top, sizes, err = compile.CompileFileWithSearchSizes(reduce(scfg, ref))
	}
	if err != nil {
		// The first line: a load error goes on with an excerpt of the
		// rewritten file, whose name and line numbers are not the user's.
		e.detail, _, _ = strings.Cut(err.Error(), "\n")
		e.detail = tempFilePrefix.ReplaceAllString(e.detail, "")
		e.skip = "cannot stream as written"
		if strings.Contains(e.detail, "unbounded_buffer") && strings.Contains(e.detail, "unbounded number of bytes") {
			e.skip = "needs unbounded_buffer"
		}
		return e
	}
	if e.stream, err = newModule(engine, w, top, sizes); err != nil {
		fatal("%s: %v", e.label, err)
	}
	return e
}

// tempFilePrefix is what config.LoadConfig puts before a load error of a
// rewritten config: its file name and the error's position in it.
var tempFilePrefix = regexp.MustCompile(`^config \S+: (?:\[\d+:\d+\] )?`)

// describeSettings is the `streaming:` an entry is measured with.
func describeSettings(s config.StreamingConfig) string {
	if !s.On {
		return "streaming: true (not in the config)"
	}
	var parts []string
	if s.UnboundedBuffer.IsSet() {
		parts = append(parts, "unbounded_buffer: "+s.UnboundedBuffer.String())
	}
	if s.MaxStates > 0 {
		parts = append(parts, fmt.Sprintf("max_states: %d", s.MaxStates))
	}
	if s.MaxInputBuffer.IsSet() {
		parts = append(parts, "max_input_buffer: "+s.MaxInputBuffer.String())
	}
	if s.ResultsPerCall > 0 {
		parts = append(parts, fmt.Sprintf("results_per_call: %d", s.ResultsPerCall))
	}
	if s.SetSwitchWindow.IsSet() {
		parts = append(parts, "set_switch_window: "+s.SetSwitchWindow.String())
	}
	if len(parts) == 0 {
		return "streaming: true"
	}
	return "streaming: {" + strings.Join(parts, ", ") + "}"
}

// report measures every entry over input and prints the table; false when a
// stream answered differently from the whole-input export, or a drive failed.
func report(configPath, inputPath string, input []byte, entries []*entry, chunks []int) bool {
	ok := true
	var notes []string
	head := []string{"entry", "export", "answer", "whole-input fuel/byte"}
	for _, c := range chunks {
		head = append(head, fmtChunk(c))
	}
	head = append(head, "notes")
	rows := [][]string{}
	per := float64(max(len(input), 1))
	for _, e := range entries {
		if e.skip != "" {
			rows = append(rows, []string{e.label, "(every export)", "not measured: " + e.skip})
			notes = append(notes, e.label+": not measured: "+e.detail)
			continue
		}
		for k, x := range e.exports {
			row := []string{e.label, fmt.Sprintf("%s (%s)", x.name, e.keys[k])}
			wf, want, err := e.whole.wholeDrive(x, input)
			if err != nil {
				rows = append(rows, append(row, "ERROR"))
				notes = append(notes, fmt.Sprintf("%s %s: the whole-input drive failed: %v", e.label, x.name, err))
				ok = false
				continue
			}
			row = append(row, want.describe(x.kind), fuelPerByte(wf, per))
			held := 0
			for _, c := range chunks {
				run, err := e.stream.streamDrive(x, input, c)
				switch {
				case err != nil:
					row = append(row, "ERROR")
					notes = append(notes, fmt.Sprintf("%s %s, %s chunks: %s", e.label, x.name, fmtChunk(c), streamErrText(err)))
					ok = false
				case !run.answer.same(want, x.kind):
					row = append(row, "DIFFERS")
					notes = append(notes, fmt.Sprintf("%s %s, %s chunks: the stream answered %s, the whole-input export %s",
						e.label, x.name, fmtChunk(c), run.answer.describe(x.kind), want.describe(x.kind)))
					ok = false
				case *absFlag:
					row = append(row, fuelPerByte(run.fuel, per))
				default:
					row = append(row, fmt.Sprintf("%.2f×", float64(run.fuel)/float64(max(wf, 1))))
				}
				held = max(held, run.notes)
			}
			switch {
			case !x.kind.find():
				row = append(row, "")
			case held == 0:
				row = append(row, "none")
			default:
				row = append(row, fmtBytes(held))
			}
			rows = append(rows, row)
		}
	}

	unit := "the stream's fuel ÷ the whole-input drive's"
	if *absFlag {
		unit = "the stream's fuel per input byte"
	}
	title := fmt.Sprintf("%s over %s (%s bytes); chunk columns: %s", configPath, inputPath, commas(uint64(len(input))), unit)
	if *mdFlag {
		fmt.Printf("%s\n\n", title)
		printMarkdown(head, rows)
	} else {
		fmt.Println(title)
		printPlain(head, rows)
	}
	fmt.Println()
	for _, e := range entries {
		if e.skip == "" {
			fmt.Println(e.label + ": measured with " + e.settings)
		}
	}
	for _, n := range notes {
		fmt.Println(n)
	}
	return ok
}

// fuelPerByte is fuel over the input's length; a drive that stopped after a
// few bytes is under a hundredth and is printed as that.
func fuelPerByte(fuel uint64, per float64) string {
	if v := float64(fuel) / per; v >= 0.005 || fuel == 0 {
		return fmt.Sprintf("%.2f", v)
	}
	return "<0.01"
}

func printPlain(head []string, rows [][]string) {
	width := make([]int, len(head))
	for i, h := range head {
		width[i] = len([]rune(h))
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(width) && (len(r) == len(head) || i < 2) {
				width[i] = max(width[i], len([]rune(c)))
			}
		}
	}
	line := func(r []string) {
		var b strings.Builder
		for i, c := range r {
			if i > 0 {
				b.WriteString("  ")
			}
			pad := 0
			if i < len(width) {
				pad = width[i] - len([]rune(c))
			}
			// Text columns left, number columns right.
			if i < 3 || len(r) != len(head) {
				b.WriteString(c + strings.Repeat(" ", max(pad, 0)))
			} else {
				b.WriteString(strings.Repeat(" ", max(pad, 0)) + c)
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
	line(head)
	for _, r := range rows {
		line(r)
	}
}

func printMarkdown(head []string, rows [][]string) {
	fmt.Println("| " + strings.Join(head, " | ") + " |")
	sep := make([]string, len(head))
	for i := range sep {
		sep[i] = "---"
		if i >= 3 {
			sep[i] = "---:"
		}
	}
	fmt.Println("|" + strings.Join(sep, "|") + "|")
	for _, r := range rows {
		cells := make([]string, len(head))
		for i := range cells {
			if i < len(r) {
				cells[i] = strings.ReplaceAll(r[i], "|", `\|`)
			}
		}
		fmt.Println("| " + strings.Join(cells, " | ") + " |")
	}
}

// fmtChunk is a size in the unit it is a whole number of.
func fmtChunk(n int) string { return fmtBytes(n) }

func fmtBytes(n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.Itoa(n>>20) + " MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.Itoa(n>>10) + " KiB"
	}
	return commas(uint64(n)) + " B" //nolint:gosec // a size
}

// clip is s cut to n runes.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
