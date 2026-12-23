package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// The stream leg's FIND half: every pattern's find_func compiled as a
// streaming entry and driven through its stream exports in each drive mode of
// A8 (push-drain-push over every cut, 1-byte chunks, push everything then
// drain, a results buffer of 4, the input buffer and the state block at new
// addresses, the caller's buffer overwritten, an empty chunk, rebase at every
// NEED INPUT and refused below the floor and away from NEED INPUT, the 4 GiB
// limit, partial takes under max_input_buffer = K + 4, a push refused after
// finish with bytes dropped, the misuse answers) — against the interpreter
// of the same automaton (compile.StreamFindOracle): the matches, and at every
// NEED INPUT the keep count, which must equal the interpreter's earliest live
// start (TIGHT, not merely safe). The interpreter shares the automaton's
// construction, so the matches of every drive are ALSO compared with the
// row's every-match column wherever the row has one (checkRow): the corpus's
// own, Go's FindAll under --all-matches, the high-byte twin's.
//
// The GROUPS half drives a capture pattern's groups_func stream the same
// way: every drive's matches with their groups against the interpreter of
// its own automaton (compile.NewStreamGroupsOracle) and against Go's
// FindAllSubmatchIndex — over the input, or over the high-byte twin.

// streamFind is one pattern's streaming find_func module and its oracle.
type streamFind struct {
	*streamMatch
	oracle *compile.StreamFindOracle
	// name is the export (sfind or sgroups); groups is the groups_func
	// stream's declared group count, 0 for find_func.
	name   string
	groups int
	// armedByJudge counts the drives not armed by the harness that asked for
	// notes: the module's own judge armed them.
	armedByJudge int
	// notesGrew counts the drives whose N was asked for again, larger.
	notesGrew int
	// capped is the same pattern under max_input_buffer: keptCapBytes, for a
	// find_func stream and a pattern with notes (nil otherwise).
	capped *streamMatch
	// jump: the stream runs the whole-input find over the kept bytes (every
	// find_func's, some groups_func's); its matches and keep counts are judged by jumpJudge.
	jump, unicode bool
}

// fixedMost is the largest input buffer a drive on fixed buffers is given: the
// module for any-length matches, under its huge max_input_buffer, is driven so
// under keptCapBytes instead.
const fixedMost = 1 << 20

// keptCapBytes is the capped module's max_input_buffer.
const keptCapBytes = 8

// compileStreamFind compiles pattern's streaming find_func; nil with a skip
// reason when it does not compile.
func compileStreamFind(engine *wasmtime.Engine, pattern string, opts compile.CompileOptions, embedded bool) (*streamFind, string, error) {
	return compileStreamFindShape(engine, pattern, opts, embedded, false)
}

// compileStreamGroups compiles pattern's streaming groups_func; nil with a
// skip reason when it does not compile (nil and "" for a pattern with no
// capture group that can take part in a match).
func compileStreamGroups(engine *wasmtime.Engine, pattern string, opts compile.CompileOptions, embedded bool) (*streamFind, string, error) {
	if (config.PatternEntry{Regexp: pattern, GroupsFunc: "sgroups"}).GroupsWithoutCaptures() {
		return nil, "", nil
	}
	return compileStreamFindShape(engine, pattern, opts, embedded, true)
}

func compileStreamFindShape(engine *wasmtime.Engine, pattern string, opts compile.CompileOptions, embedded, groups bool) (*streamFind, string, error) {
	re := config.PatternEntry{Regexp: pattern, FindFunc: "sfind",
		Streaming: config.StreamingConfig{On: true, MaxInputBuffer: streamUnbounded}}
	field, name, newOracle := "find_func", "sfind", compile.NewStreamFindOracle
	if groups {
		re.FindFunc, re.GroupsFunc = "", "sgroups"
		field, name, newOracle = "groups_func", "sgroups", compile.NewStreamGroupsOracle
	}
	sm, why, err := compileStream(engine, re, field, name, opts, embedded)
	if sm == nil {
		return nil, why, err
	}
	sf := &streamFind{streamMatch: sm, name: name, groups: sm.size.Groups, jump: sm.size.CreditOff > 0, unicode: opts.Unicode}
	sf.oracle, err = newOracle(re, opts)
	if err != nil && (!sf.jump || !strings.Contains(err.Error(), "states")) {
		return nil, "", err
	}
	if sm.size.NotesMax > 0 {
		c, err := config.ParseMemorySize(fmt.Sprint(keptCapBytes))
		if err != nil {
			return nil, "", err
		}
		re.Streaming.MaxInputBuffer = c
		if sf.capped, why, err = compileStream(engine, re, field, name, opts, embedded); sf.capped == nil {
			return nil, "", fmt.Errorf("the capped module: %s %v", why, err)
		}
	}
	return sf, "", nil
}

// runCapped drives the capped module 1 byte at a time: at every NEED INPUT
// whose kept bytes pass the cap the module must answer StreamInputBufferCap, and
// NEED INPUT otherwise; a dead stream's push answers the same code.
func (sf *streamFind) runCapped(text string) error {
	m := sf.capped
	m.cur = m.base
	o := sf.oracle.Fresh()
	s, err := streamstub.OpenFind(m, sf.name, m.size, m.alloc, streamstub.FindOptions{})
	if err != nil {
		return err
	}
	in := []byte(text)
	for k := 0; ; k++ {
		for {
			out, _, err := s.Step()
			var se *streamstub.Error
			switch {
			case errors.As(err, &se) && se.Code == abi.StreamInputBufferCap:
				if o.Kept() <= keptCapBytes {
					return fmt.Errorf("kept-cap at %d with %d kept", k, o.Kept())
				}
				if _, _, err := s.Push([]byte("x")); !errors.As(err, &se) || se.Code != abi.StreamInputBufferCap {
					return fmt.Errorf("push on a stream dead of its cap: %v", err)
				}
				return nil
			case err != nil:
				return err
			case out.Kind == streamstub.NeedInput && o.Kept() > keptCapBytes:
				return fmt.Errorf("NEED INPUT at %d with %d kept, over %d", k, o.Kept(), keptCapBytes)
			}
			if out.Kind != streamstub.Match {
				break
			}
		}
		if k == len(in) {
			return nil
		}
		if _, _, err := s.Push(in[k : k+1]); err != nil {
			return err
		}
		o.Push(in[k : k+1])
	}
}

// sameNotes checks an armed stream's notes against the interpreter's at its
// NEED INPUT, pushed bytes in: no bit of the records the ring holds — those
// of the last records positions, at the record number of the stream's byte
// count (A3: a move of I and a rebase change nothing in N) — is set where the
// interpreter has no note. (It may lack one: a position outside the ring
// when it was noted.)
func sameNotes(s *streamstub.Find, o *compile.StreamFindOracle, pushed int) error {
	rows := o.NotesRows()
	n := s.Notes()
	if rows == 0 || len(n) == 0 {
		return nil
	}
	rb := (rows + 7) / 8
	recs := 1
	for recs*2*rb <= len(n) {
		recs *= 2
	}
	for p := max(0, pushed-recs); p < pushed; p++ {
		rec := n[(p&(recs-1))*rb:]
		for r := range rows {
			if rec[r/8]>>(r%8)&1 == 1 && !o.Noted(r, p) {
				return fmt.Errorf("note (row %d, position %d) set, the interpreter has none (%d records)", r, p, recs)
			}
		}
	}
	return nil
}

// findDrive is one way of driving a find stream over a row's input.
type findDrive struct {
	name   string
	chunks [][]byte
	opts   streamstub.FindOptions
	// pushAll: push every chunk, then finish, then drain.
	pushAll bool
	// rebase: at every NEED INPUT, try below the floor (refused), then
	// rebase to the keep count; and try once after a push took bytes.
	rebase bool
	// rebaseAbove: rebase above the floor instead, by an amount that
	// varies from one NEED INPUT to the next (positions then move by shifts
	// a re-read does not cover).
	rebaseAbove bool
	// high: rebase a new stream near the 4 GiB limit first.
	high bool
	// limited: the smallest input buffer and its notes, which never grow, so
	// pushes take part of a chunk.
	limited bool
	// refuseAfterFinish: push again after finish, before draining — refused
	// with bytes dropped — and drive on.
	refuseAfterFinish bool
}

func findDrives(text string) []findDrive {
	in := []byte(text)
	ds := []findDrive{
		{name: "whole, no credit", chunks: [][]byte{in}, opts: streamstub.FindOptions{NoCredit: true}},
		{name: "1-byte, no credit", chunks: oneByteChunks(in), rebase: true, opts: streamstub.FindOptions{NoCredit: true}},
		{name: "whole", chunks: [][]byte{in}, refuseAfterFinish: true},
		{name: "1-byte", chunks: oneByteChunks(in), opts: streamstub.FindOptions{MoveInput: true}},
		{name: "1-byte rebase", chunks: oneByteChunks(in), rebase: true, opts: streamstub.FindOptions{Options: streamstub.Options{MoveState: true}}},
		{name: "1-byte push all", chunks: oneByteChunks(in), pushAll: true},
		{name: "limited", chunks: [][]byte{in}, limited: true},
		{name: "rebase near 4 GiB", chunks: [][]byte{in}, high: true},
		// Notes from the first byte (an unbounded find's marked walk), N
		// moved before every next, and with rebase at every NEED INPUT.
		{name: "armed", chunks: [][]byte{in}, opts: streamstub.FindOptions{Armed: true}},
		{name: "1-byte armed", chunks: oneByteChunks(in), opts: streamstub.FindOptions{Armed: true, MoveNotes: true}},
		{name: "1-byte armed rebase", chunks: oneByteChunks(in), rebase: true, opts: streamstub.FindOptions{Armed: true, MoveInput: true}},
		{name: "1-byte armed rebase above", chunks: oneByteChunks(in), rebase: true, rebaseAbove: true, opts: streamstub.FindOptions{Armed: true}},
	}
	for _, c := range cutPositions(len(in)) {
		d := findDrive{name: fmt.Sprintf("cut %d", c), chunks: [][]byte{in[:c], in[c:]}}
		switch c % 5 {
		case 0:
			d.opts.Cap = 4
		case 1:
			d.opts.MoveInput = true
		case 2:
			d.opts.MoveState = true
		case 3:
			d.name += " +empty"
			d.chunks = [][]byte{in[:c], nil, in[c:]}
		case 4:
			d.opts.Overwrite = true
		}
		ds = append(ds, d)
	}
	return ds
}

// cutPositions is every cut of an input of n bytes, or 16 spread over a long
// one.
func cutPositions(n int) []int {
	if n <= 256 {
		out := make([]int, n+1)
		for i := range out {
			out[i] = i
		}
		return out
	}
	out := []int{0, n}
	for k := 1; k <= 14; k++ {
		out = append(out, k*n/15)
	}
	return out
}

// runFind drives d; the matches in whole-input positions — start, end, then
// a groups stream's group starts and ends (−1: no part in the match) — or a
// failure.
func (sf *streamFind) runFind(d findDrive) ([][]int, error) {
	if sf.jump {
		return sf.runJump(sf.streamMatch, d, false)
	}
	sf.cur = sf.base
	o := sf.oracle.Fresh()
	if d.opts.Armed {
		o = sf.oracle.FreshArmed()
	}
	opts := d.opts
	if d.limited {
		opts.Fixed = true
	}
	s, err := streamstub.OpenFind(sf, sf.name, sf.size, sf.alloc, opts)
	if err != nil {
		return nil, err
	}
	var got [][]int
	// At most one match per position, the end included: more is a module
	// reporting one match for ever, stopped here before memory runs out.
	total := 0
	for _, ch := range d.chunks {
		total += len(ch)
	}
	base := int64(0)   // whole-input position − stream position
	pushed := int64(0) // bytes taken so far
	if d.high {
		const y = 0xFFFFFFF0
		if err := s.Rebase(y); err != nil {
			return nil, fmt.Errorf("rebase a new stream: %w", err)
		}
		base = -y
	}
	// drain steps to NEED INPUT or DONE, checking the keep count.
	drain := func(finished bool) (bool, error) {
		for {
			out, r, err := s.Step()
			if err != nil {
				return false, err
			}
			switch out.Kind {
			case streamstub.Match:
				m := []int{int(int64(r.Start) + base), int(int64(r.End) + base)}
				if len(r.Groups) != 2*max(sf.groups-1, 0) {
					return false, fmt.Errorf("%d group slots, want %d", len(r.Groups), 2*max(sf.groups-1, 0))
				}
				for _, g := range r.Groups {
					if g == abi.StreamGroupNone {
						m = append(m, -1)
					} else {
						m = append(m, int(int64(g)+base))
					}
				}
				got = append(got, m)
				if len(got) > total+1 {
					return false, fmt.Errorf("more than %d matches over %d bytes, the last %v", total+1, total, got[len(got)-1])
				}
			case streamstub.Done:
				return true, nil
			default:
				if finished {
					return false, errors.New("NEED INPUT after finish")
				}
				if want := o.Keep(); int(out.Value) != want {
					return false, fmt.Errorf("keep %d at %d, interpreter %d", out.Value, pushed, want)
				}
				if got, err := s.Needed(); err != nil || got != o.Needed() {
					return false, fmt.Errorf("bytes still needed %d (%v) at %d, interpreter %d", got, err, pushed, o.Needed())
				}
				if d.opts.Armed && !d.high {
					if err := sameNotes(s, o, int(pushed)); err != nil {
						return false, err
					}
				}
				if d.rebase {
					var se *streamstub.Error
					if out.Value > 0 {
						if err := s.Rebase(out.Value - 1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
							return false, fmt.Errorf("rebase below the floor: %v", err)
						}
					}
					y := out.Value
					if d.rebaseAbove {
						y += uint32(pushed%7)*3 + 1 //nolint:gosec // a small amount
					}
					if err := s.Rebase(y); err != nil {
						return false, fmt.Errorf("rebase(%d): %w", y, err)
					}
					base = pushed - int64(y)
				}
				return false, nil
			}
		}
	}
	for ci, ch := range d.chunks {
		rest := slices.Clone(ch)
		stuck := 0
		for {
			n, complete, err := s.Push(rest)
			var se *streamstub.Error
			if d.high && errors.As(err, &se) && se.Code == abi.StreamPositionOverflow {
				if err := s.Rebase(0); err != nil {
					return nil, fmt.Errorf("rebase after the 4 GiB refusal: %w", err)
				}
				base = pushed
				n, complete, err = s.Push(rest)
			}
			if err != nil {
				return nil, err
			}
			// A complete stream takes any push: it reads nothing more.
			if d.high && !complete && base == -0xFFFFFFF0 && 0xFFFFFFF0+int64(len(rest)) > 0xFFFFFFFF {
				return nil, errors.New("a push past 4 GiB was taken")
			}
			if n == 0 && len(rest) > 0 {
				if stuck++; stuck > 2 {
					return nil, fmt.Errorf("chunk %d: no byte taken with %d left (input buffer limit %d)", ci, len(rest), opts.Limit)
				}
			} else {
				stuck = 0
			}
			o.Push(ch[len(ch)-len(rest) : len(ch)-len(rest)+n])
			pushed += int64(n)
			rest = rest[n:]
			if complete {
				break
			}
			if d.rebase && n > 0 {
				var se2 *streamstub.Error
				if err := s.Rebase(0); !errors.As(err, &se2) || se2.Code != abi.StreamRebaseNotNow {
					return nil, fmt.Errorf("rebase after a push took bytes: %v", err)
				}
			}
			if d.pushAll && len(rest) == 0 {
				break
			}
			done, err := drain(false)
			if err != nil {
				return nil, fmt.Errorf("chunk %d: %w", ci, err)
			}
			if done || len(rest) == 0 {
				break
			}
		}
	}
	if err := s.Finish(); err != nil {
		return nil, err
	}
	o.Finish()
	if d.refuseAfterFinish {
		var se *streamstub.Error
		if _, _, err := s.Push([]byte("xyz")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("push after finish: %v", err)
		}
		if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
			return nil, fmt.Errorf("finish after finish: %v", err)
		}
	}
	if _, err := drain(true); err != nil {
		return nil, err
	}
	want := o.Groups()
	if !sameRows(got, want) {
		return got, fmt.Errorf("matches %v, interpreter %v", got, want)
	}
	if sf.size.NotesMax > 0 {
		switch {
		case d.opts.Armed && s.NotesAsked == 0:
			return got, errors.New("an armed stream with notes never asked for them")
		case !d.opts.Armed && s.NotesAsked > 0:
			sf.armedByJudge++
		}
		if s.NotesAsked > 1 {
			sf.notesGrew++
		}
	}
	return got, nil
}

// extentsLike is got cut to start and end when want holds extents only (a
// groups stream's matches against a find column).
func extentsLike(got, want [][]int) [][]int {
	if len(want) == 0 || len(want[0]) != 2 || len(got) == 0 || len(got[0]) == 2 {
		return got
	}
	out := make([][]int, len(got))
	for i, m := range got {
		out[i] = m[:2]
	}
	return out
}

// sameRows reports whether two lists of matches are equal.
func sameRows(a, b [][]int) bool {
	return slices.EqualFunc(a, b, slices.Equal)
}

// pairRows is a find's matches as rows.
func pairRows(ms [][2]int) [][]int {
	out := make([][]int, len(ms))
	for i, m := range ms {
		out[i] = []int{m[0], m[1]}
	}
	return out
}

// checkRow runs every find drive of text and returns the failures. all is
// the row's every match by an oracle that is not the stream's automaton —
// the corpus's own column, Go's FindAll (--all-matches) or the high-byte
// twin's; for a groups stream Go's FindAllSubmatchIndex — when haveAll:
// every drive's matches must equal it as well as the interpreter's, so an
// error in the automaton's construction, which the interpreter shares, fails
// the row.
func (sf *streamFind) checkRow(st *findStats, text string, all [][]int, haveAll bool) []string {
	var fails []string
	st.rows++
	if haveAll {
		st.allRows++
	}
	if sf.size.NotesMax > 0 {
		st.unboundedRows++
	}
	for _, d := range findDrives(text) {
		if !sf.jump && d.opts.NoCredit || sf.jump && d.limited && sf.size.InputMin > fixedMost {
			continue
		}
		st.drives++
		judged, grew := sf.armedByJudge, sf.notesGrew
		got, err := sf.runFind(d)
		switch {
		case err != nil:
			fails = append(fails, fmt.Sprintf("%s: %v", d.name, err))
		case haveAll && !sameRows(extentsLike(got, all), all):
			fails = append(fails, fmt.Sprintf("%s: matches %v, the row's every match %v", d.name, got, all))
		}
		if sf.jump && len(fails) > 0 {
			break
		}
		st.armedByJudge += sf.armedByJudge - judged
		st.notesGrew += sf.notesGrew - grew
	}
	if sf.jump {
		whole, bytes := [][]byte{[]byte(text)}, oneByteChunks([]byte(text))
		for _, d := range []findDrive{{name: "whole", chunks: whole}, {name: "1-byte", chunks: bytes},
			{name: "whole, limited", chunks: whole, limited: true}, {name: "1-byte, limited", chunks: bytes, limited: true}} {
			st.drives++
			if _, err := sf.runJump(sf.capped, d, true); err != nil {
				fails = append(fails, fmt.Sprintf("max_input_buffer %d, %s: %v", keptCapBytes, d.name, err))
			}
		}
	}
	if !sf.jump && sf.size.NotesMax > 0 && text != "" {
		// The row's input repeated to 512 bytes or more: long enough for a
		// re-reading pattern to arm its notes by the module's own judge.
		long := strings.Repeat(text, (512+len(text)-1)/len(text))
		in := []byte(long)
		var cuts [][]byte
		for k := 0; k < len(in); k += 64 {
			cuts = append(cuts, in[k:min(k+64, len(in))])
		}
		ds := []findDrive{{name: "repeated", chunks: [][]byte{in}}, {name: "repeated 64-byte", chunks: cuts, rebase: true},
			{name: "repeated 1-byte armed rebase above", chunks: oneByteChunks(in), rebase: true, rebaseAbove: true,
				opts: streamstub.FindOptions{Armed: true}}}
		for _, d := range ds {
			st.drives++
			judged, grew := sf.armedByJudge, sf.notesGrew
			if _, err := sf.runFind(d); err != nil {
				fails = append(fails, fmt.Sprintf("%s: %v", d.name, err))
			}
			st.armedByJudge += sf.armedByJudge - judged
			st.notesGrew += sf.notesGrew - grew
		}
	}
	if !sf.jump && sf.capped != nil {
		st.drives++
		if err := sf.runCapped(text); err != nil {
			fails = append(fails, fmt.Sprintf("kept cap %d: %v", keptCapBytes, err))
		}
	}
	if len(fails) == 0 {
		st.pass++
	} else {
		st.fail++
	}
	return fails
}

// row is the match r in whole-input positions, base above the stream's: its
// extent, then a groups stream's groups.
func (sf *streamFind) row(r streamstub.Result, base int64) []int {
	m := []int{int(int64(r.Start) + base), int(int64(r.End) + base)}
	for _, g := range r.Groups {
		if g == abi.StreamGroupNone {
			m = append(m, -1)
		} else {
			m = append(m, int(int64(g)+base))
		}
	}
	return m
}

// oracleRows is what row must give for each match of o.
func (sf *streamFind) oracleRows(o *compile.StreamFindOracle) [][]int {
	if sf.groups > 0 {
		return o.Groups()
	}
	return pairRows(o.Matches())
}

// jumpJudge judges what a jumping stream reported by the interpreter of the
// pattern's one-read automaton, which decides a match at the first byte that
// can decide it. The stream works on whole characters, so the interpreter
// has read only those (Unicode mode: up to 3 bytes held back), and one whose
// checks are loosened is given until the start is older than the longest
// match (StreamSize.LateBy). The stream may be earlier than the interpreter,
// by the byte the interpreter reads to learn that nothing longer follows;
// that a match was not reported too early shows in the drive's answers.
type jumpJudge struct {
	o      *compile.StreamFindOracle // nil: the automaton is too big
	in     []byte
	fed    int
	lateBy int
	uni    bool
	edge   bool // a match that ends where the bytes received end may wait for one more
	floor  int  // the earliest byte kept so far: no later match starts before
}

func (j *jumpJudge) push(b []byte) {
	j.in = append(j.in, b...)
	end := len(j.in)
	if j.uni {
		end -= heldBytes(j.in)
	}
	if j.o != nil && end > j.fed {
		j.o.Push(j.in[j.fed:end])
		j.fed = end
	}
}

// heldBytes is the length of the incomplete character in ends with.
func heldBytes(in []byte) int {
	for k := 1; k <= min(3, len(in)); k++ {
		if b := in[len(in)-k:]; utf8.RuneStart(b[0]) {
			if utf8.FullRune(b) {
				return 0
			}
			return k
		}
	}
	return 0
}

// check judges a NEED INPUT with keep count keep, n matches reported so far.
func (j *jumpJudge) check(n int, keep int) error {
	if j.o == nil {
		j.floor = max(j.floor, len(j.in)-keep)
		return nil
	}
	ms := j.o.Matches()
	first := j.fed - j.o.Keep() // the earliest start still open
	at := len(j.in) - keep
	j.floor = max(j.floor, at)
	if j.edge && n == len(ms)-1 && ms[n][1] == j.fed {
		n, first = n+1, min(first, ms[n][0])
	}
	switch {
	case n > len(ms):
		return nil
	case j.lateBy == 0:
		if n != len(ms) {
			return fmt.Errorf("%d matches reported at %d, the interpreter has %d", n, len(j.in), len(ms))
		}
		if at < first {
			return fmt.Errorf("the stream keeps from %d at %d, the interpreter from %d", at, len(j.in), first)
		}
	case j.lateBy > 0 && n < len(ms) && ms[n][0] < j.fed-j.lateBy-3:
		return fmt.Errorf("match %v not reported at %d", ms[n], len(j.in))
	}
	return nil
}

// runJump drives d over m, a stream that jumps; capped: m keeps at most
// keptCapBytes, and the drive ends well where it answers that it cannot.
func (sf *streamFind) runJump(m *streamMatch, d findDrive, capped bool) ([][]int, error) {
	m.cur = m.base
	opts := d.opts
	if d.limited {
		// The smallest buffers, which never grow, and the re-reading credit from nothing: a
		// stream that waits for credit must still find room for more input.
		opts.Fixed, opts.NoCredit = true, true
	}
	opts.NoAllowance = !opts.NoCredit
	s, err := streamstub.OpenFind(m, sf.name, m.size, m.alloc, opts)
	if err != nil {
		return nil, err
	}
	j := &jumpJudge{lateBy: m.size.LateBy, uni: sf.unicode, edge: m.size.EdgeWait}
	if sf.oracle != nil {
		j.o = sf.oracle.Fresh()
	}
	total := 0
	for _, ch := range d.chunks {
		total += len(ch)
	}
	var got [][]int
	base := int64(0)   // whole-input position − stream position
	pushed := int64(0) // bytes taken so far
	if d.high {
		const y = 0xFFFFFFF0
		if err := s.Rebase(y); err != nil {
			return nil, fmt.Errorf("rebase a new stream: %w", err)
		}
		base = -y
	}
	errCap := errors.New("capped")
	keep := 0
	drain := func(finished bool) (bool, error) {
		for {
			out, r, err := s.Step()
			var se *streamstub.Error
			if capped && errors.As(err, &se) && se.Code == abi.StreamInputBufferCap {
				// Right only when the open start is older than the limit.
				if j.o != nil && m.size.LateBy == 0 && j.o.Keep()+len(j.in)-j.fed <= keptCapBytes {
					return false, fmt.Errorf("over the limit at %d with %d kept", pushed, j.o.Keep())
				}
				if _, _, err := s.Push([]byte("x")); !errors.As(err, &se) || se.Code != abi.StreamInputBufferCap {
					return false, fmt.Errorf("push on a stream dead of its limit: %v", err)
				}
				return false, errCap
			}
			if err != nil {
				return false, err
			}
			switch out.Kind {
			case streamstub.Match:
				got = append(got, sf.row(r, base))
				if at := got[len(got)-1][0]; at < j.floor {
					return false, fmt.Errorf("match at %d, the stream kept from %d", at, j.floor)
				}
				if len(got) > total+1 {
					return false, fmt.Errorf("more than %d matches over %d bytes, the last %v", total+1, total, got[len(got)-1])
				}
				continue
			case streamstub.Done:
				return true, nil
			}
			if finished {
				return false, errors.New("NEED INPUT after finish")
			}
			keep = int(out.Value)
			most := keptCapBytes
			if opts.NoCredit {
				most *= 2 // the limit is judged when it does not wait for credit
				if sf.unicode {
					most += utf8.UTFMax - 1 // the bytes of a character not whole yet
				}
			}
			if capped && keep > most {
				return false, fmt.Errorf("NEED INPUT at %d with %d kept, over %d", pushed, keep, most)
			}
			if !opts.NoCredit {
				if err := j.check(len(got), keep); err != nil {
					return false, err
				}
			}
			need, err := s.Needed()
			if err != nil || need < keep || need > keep+4 {
				return false, fmt.Errorf("%d bytes needed (%v) at %d with %d kept", need, err, pushed, keep)
			}
			if d.rebase {
				var se *streamstub.Error
				if out.Value > 0 {
					if err := s.Rebase(out.Value - 1); !errors.As(err, &se) || se.Code != abi.StreamBelowFloor {
						return false, fmt.Errorf("rebase below the floor: %v", err)
					}
				}
				y := out.Value
				if d.rebaseAbove {
					y += uint32(pushed%7)*3 + 1 //nolint:gosec // a small amount
				}
				if err := s.Rebase(y); err != nil {
					return false, fmt.Errorf("rebase(%d): %w", y, err)
				}
				base = pushed - int64(y)
			}
			return false, nil
		}
	}
	run := func() error {
		for ci, ch := range d.chunks {
			rest := slices.Clone(ch)
			for stuck := 0; ; {
				n, complete, err := s.Push(rest)
				var se *streamstub.Error
				if d.high && errors.As(err, &se) && se.Code == abi.StreamPositionOverflow {
					if err := s.Rebase(0); err != nil {
						return fmt.Errorf("rebase after the 4 GiB refusal: %w", err)
					}
					base = pushed
					n, complete, err = s.Push(rest)
				}
				if err != nil {
					return err
				}
				if d.high && !complete && base == -0xFFFFFFF0 && 0xFFFFFFF0+int64(len(rest)) > 0xFFFFFFFF {
					return errors.New("a push past 4 GiB was taken")
				}
				if n == 0 && len(rest) > 0 {
					if stuck++; stuck > 2 {
						return fmt.Errorf("chunk %d: no byte taken with %d left", ci, len(rest))
					}
				} else {
					stuck = 0
				}
				j.push(ch[len(ch)-len(rest) : len(ch)-len(rest)+n])
				pushed += int64(n)
				rest = rest[n:]
				if complete {
					break
				}
				if d.rebase && n > 0 {
					var se2 *streamstub.Error
					if err := s.Rebase(0); !errors.As(err, &se2) || se2.Code != abi.StreamRebaseNotNow {
						return fmt.Errorf("rebase after a push took bytes: %v", err)
					}
				}
				if d.pushAll && len(rest) == 0 {
					break
				}
				done, err := drain(false)
				if err != nil {
					return fmt.Errorf("chunk %d: %w", ci, err)
				}
				if done || len(rest) == 0 {
					break
				}
			}
		}
		if err := s.Finish(); err != nil {
			return err
		}
		if d.refuseAfterFinish {
			var se *streamstub.Error
			if _, _, err := s.Push([]byte("xyz")); !errors.As(err, &se) || se.Code != abi.StreamFinished {
				return fmt.Errorf("push after finish: %v", err)
			}
			if err := s.Finish(); !errors.As(err, &se) || se.Code != abi.StreamFinished {
				return fmt.Errorf("finish after finish: %v", err)
			}
		}
		_, err := drain(true)
		return err
	}
	err = run()
	if errors.Is(err, errCap) {
		// The matches before it are the text's first.
		if j.o != nil {
			full := sf.oracle.Fresh()
			for _, ch := range d.chunks {
				full.Push(ch)
			}
			full.Finish()
			if ms := sf.oracleRows(full); len(got) > len(ms) || !sameRows(got, ms[:len(got)]) {
				return got, fmt.Errorf("matches before the limit %v, interpreter %v", got, ms)
			}
		}
		return got, nil
	}
	if err != nil {
		return got, err
	}
	if j.o != nil {
		full := sf.oracle.Fresh()
		for _, ch := range d.chunks {
			full.Push(ch)
		}
		full.Finish()
		if want := sf.oracleRows(full); !sameRows(got, want) {
			return got, fmt.Errorf("matches %v, interpreter %v", got, want)
		}
	}
	return got, nil
}
