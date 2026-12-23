package compile

import (
	"slices"

	"github.com/qrdl/regexped/config"
)

// The Go-side INTERPRETER of the streaming find automaton: the oracle of its
// construction (the automaton tests) and of its WASM (StreamFindOracle, which
// the harnesses drive beside a stream). It feeds chunks the way a stream does — a byte is read only
// once it has been pushed, a decision that needs the next byte waits for it,
// the end of the input is known only at finish — and keeps the whole stream,
// so a restart can re-read what the attempt read past its match.

// sfRun drives a find (or, anchored, a prefix match) automaton.
type sfRun struct {
	d       *streamAuto
	in      []byte
	eof     bool
	st, pos int
	regs    []int
	mS, mE  int
	// mC: a groups automaton's recorded match's slots 2… (−1: unset).
	mC   []int
	rej  bool
	done bool
	out  [][2]int
	// outC: each reported match's slots 2… (a groups automaton).
	outC  [][]int
	steps int // byte transitions taken, re-reads included

	// Notes (stream_notes.go): armed from the first byte when set.
	armed    bool
	notes    map[int64]bool // (row, position) noted: from here no new record
	rowOf    map[int32]int32
	recState int // the state entered by the last recording transition, -1 none
	recPos   int
}

func newSFRun(d *streamAuto, armed bool) *sfRun {
	r := &sfRun{d: d, st: int(d.restart[skBound][0][0]), regs: make([]int, d.maxRegs+1), armed: armed, recState: -1,
		mC: make([]int, d.nslots)}
	if armed {
		r.notes = map[int64]bool{}
		r.rowOf = map[int32]int32{}
		for i, s := range d.rows {
			r.rowOf[s] = int32(i)
		}
	}
	return r
}

func (r *sfRun) push(chunk []byte) {
	r.in = append(r.in, chunk...)
	r.run()
}

func (r *sfRun) finish() {
	r.eof = true
	r.run()
}

// record applies a record (an action's or an EOF entry's) at position pos;
// caps are a groups automaton's record's slots.
func (r *sfRun) record(rec int32, empty bool, pos int, caps []int32) {
	for k, v := range caps {
		switch v {
		case capUnset:
			r.mC[k] = -1
		case sfFreshReg:
			r.mC[k] = pos
		default:
			r.mC[k] = r.regs[v]
		}
	}
	switch {
	case empty:
		r.mS, r.mE = r.regs[rec], r.regs[rec]
	case rec == sfFreshReg:
		r.mS, r.mE = pos, pos
	default:
		r.mS, r.mE = r.regs[rec], pos
	}
}

func (r *sfRun) run() {
	d := r.d
	for !r.done {
		n := len(r.in)
		if r.st == d.final {
			r.decide(n)
			continue
		}
		if d.dead[r.st] {
			// COMPLETE: nothing can be reported any more.
			r.done = true
			return
		}
		if r.armed {
			if row, ok := r.rowOf[int32(r.st)]; ok && r.notes[int64(row)<<40|int64(r.pos)] {
				// Noted: from here no new record before the decision.
				r.rej = d.states[r.st].rejected
				r.st = d.final
				continue
			}
		}
		if r.pos == n {
			if !r.eof {
				return
			}
			e := d.eof[r.st]
			switch e.kind {
			case sfEOFNone:
				r.done = true
				return
			case sfEOFHit:
				r.record(e.rec, e.recEmpty, n, e.recCaps)
				r.recState = -1 // a record at the end: no tail to note
			}
			r.rej = e.rej
			r.st = d.final
			continue
		}
		c := int(r.in[r.pos])
		i := d.at(r.st, c)
		ai := d.act[i]
		to := int(d.trans[i])
		r.steps++
		if ai != 0 {
			a := &d.actions[ai]
			if a.rec != sfNoRec {
				r.record(a.rec, a.recEmpty, r.pos, a.recCaps)
			}
			for _, cp := range a.copies {
				r.regs[cp[0]] = r.regs[cp[1]]
			}
			if a.fresh >= 0 {
				r.regs[a.fresh] = r.pos
			}
			if a.final {
				r.rej = a.rej
			}
			if a.rec != sfNoRec && to != d.final {
				r.recState, r.recPos = to, r.pos+1
			}
		}
		r.pos++
		r.st = to
	}
}

// decide reports the decided match and restarts after it; n is the stream's
// length so far.
func (r *sfRun) decide(n int) {
	d := r.d
	if r.armed && r.recState >= 0 {
		r.noteTail()
	}
	if !r.rej {
		r.out = append(r.out, [2]int{r.mS, r.mE})
		if d.nslots > 0 {
			r.outC = append(r.outC, slices.Clone(r.mC))
		}
	}
	r.recState = -1
	if d.anchored {
		r.done = true
		return
	}
	rp, g, u := r.mE, 1, u8None
	ctx := skBound
	if r.mE == r.mS {
		rp, g = rp+1, 0
		if rp <= n {
			ctx = streamKind(int(r.in[r.mE]))
			if d.uE {
				u = u8Lead(int(r.in[r.mE]))
			}
		}
	} else if rp > 0 {
		ctx = streamKind(int(r.in[rp-1]))
	}
	if rp > n {
		// Only past the end of a finished stream: an empty match at the end.
		r.done = true
		return
	}
	r.pos, r.st, r.rej = rp, int(d.restart[ctx][g][u]), false
}

// noteTail notes every (row, position) the walk passed since its last record:
// from each, the walk reached its decision without a new record. It re-walks
// that tail, from the state the record entered to the decision.
func (r *sfRun) noteTail() {
	d := r.d
	st, end := r.recState, r.pos
	for p := r.recPos; p < end && st != d.final; p++ {
		if row, ok := r.rowOf[int32(st)]; ok {
			r.notes[int64(row)<<40|int64(p)] = true
		}
		st = int(d.trans[d.at(st, int(r.in[p]))])
	}
}

// StreamFindOracle is the interpreter of a pattern's streaming find
// automaton — the automaton its stream exports walk — for the harnesses: the
// matches a stream must report, and the keep count its NEED INPUT must give.
type StreamFindOracle struct{ r *sfRun }

// NewStreamFindOracle builds re's streaming find automaton as compile builds
// it (its mode, its streaming settings) and starts a stream over it. opts
// carries the harness's mode overrides (Unicode, ForceByteMode).
func NewStreamFindOracle(re config.PatternEntry, opts CompileOptions) (*StreamFindOracle, error) {
	return newStreamOracle(re, opts, false)
}

// NewStreamGroupsOracle is NewStreamFindOracle for re's streaming groups_func:
// its automaton carries the capture slots, and Groups gives them.
func NewStreamGroupsOracle(re config.PatternEntry, opts CompileOptions) (*StreamFindOracle, error) {
	return newStreamOracle(re, opts, true)
}

func newStreamOracle(re config.PatternEntry, opts CompileOptions, groups bool) (*StreamFindOracle, error) {
	opts.ByteMode = opts.ByteMode || re.IsByteMode()
	rp, err := resolvePattern(re.Regexp, re.Unicode, &opts)
	if err != nil {
		return nil, err
	}
	rp = collapseZeroWidthRepeats(rp)
	t, err := rp.parse()
	if err != nil {
		return nil, err
	}
	pg, _ := compileProg(t)
	var d *streamAuto
	if groups {
		d, err = buildStreamGroups(pg, re.Streaming.MaxStatesFor(pg.unicode()), declaredGroups(re.Regexp))
	} else {
		d, err = buildStreamFind(pg, re.Streaming.MaxStatesFor(pg.unicode()), false)
	}
	if err != nil {
		return nil, err
	}
	return &StreamFindOracle{r: newSFRun(d, false)}, nil
}

// Push pushes chunk and runs as far as the bytes pushed allow.
func (o *StreamFindOracle) Push(chunk []byte) { o.r.push(chunk) }

// Finish marks the end of the input and runs to the end.
func (o *StreamFindOracle) Finish() { o.r.finish() }

// Matches are the matches reported so far, as whole-stream positions.
func (o *StreamFindOracle) Matches() [][2]int { return o.r.out }

// Groups are a groups oracle's matches reported so far: each match's groups'
// starts and ends, as whole-stream positions (−1: the group took no part),
// group 0 first — Go's FindAllSubmatchIndex. A find oracle's are group 0's.
func (o *StreamFindOracle) Groups() [][]int {
	out := make([][]int, len(o.r.out))
	for i, m := range o.r.out {
		out[i] = []int{m[0], m[1]}
		if i < len(o.r.outC) {
			out[i] = append(out[i], o.r.outC[i]...)
		}
	}
	return out
}

// Keep is the keep count at the stream's NEED INPUT: the bytes pushed since
// the earliest start of an attempt still alive — the first live register —
// or 0 with none.
func (o *StreamFindOracle) Keep() int { return o.r.keep() }

// Kept is the bytes read past the recorded match's end at the stream's NEED
// INPUT (0 with none recorded): what max_input_buffer caps for an
// automaton that can read past a match without bound.
func (o *StreamFindOracle) Kept() int {
	r := o.r
	if r.done || !r.d.states[r.st].matched {
		return 0
	}
	return len(r.in) - r.mE
}

// Needed is the bytes at the end of what was pushed the stream may still
// read at its NEED INPUT — from the recorded match's end, else a pending
// start, else the read position — or 0 once done: what `_discardable` keeps.
func (o *StreamFindOracle) Needed() int {
	r := o.r
	st := r.d.states[r.st]
	switch {
	case r.done:
		return 0
	case st.matched:
		return len(r.in) - r.mE
	case st.pend:
		return len(r.in) - r.regs[st.nregs-1]
	}
	return len(r.in) - r.pos
}

// keep is Keep: the walk stands at the end of what was pushed.
func (r *sfRun) keep() int {
	if r.done {
		return 0
	}
	if r.d.states[r.st].nregs > 0 {
		return len(r.in) - r.regs[0]
	}
	return 0 // no thread: no match recorded either (keepLocals)
}

// FreshArmed is a new stream over the same automaton with its notes armed
// from the first byte, as a stream the harness arms.
func (o *StreamFindOracle) FreshArmed() *StreamFindOracle {
	return &StreamFindOracle{r: newSFRun(o.r.d, true)}
}

// NotesRows is the rows of a notes record (0: the automaton keeps no notes).
func (o *StreamFindOracle) NotesRows() int { return len(o.r.d.rows) }

// Noted reports whether an armed stream has noted row at stream position
// pos.
func (o *StreamFindOracle) Noted(row, pos int) bool { return o.r.notes[int64(row)<<40|int64(pos)] }

// Fresh is a new stream over the same automaton.
func (o *StreamFindOracle) Fresh() *StreamFindOracle {
	return &StreamFindOracle{r: newSFRun(o.r.d, false)}
}
