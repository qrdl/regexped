package compile

import (
	"encoding/binary"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// THE STREAMING EXPORTS of a pattern, in WASM.
//
// A stream's memory is the CALLER's (the stub's): every call takes the address
// of its STATE BLOCK in memory 0 — the host's in an embedded build, as today's
// bodies read their input — and the module stores offsets there, never an
// address, and allocates nothing. The tables are the module's own, read
// through the table memory.
//
// match_func is a ONE-SHOT stream over a WHOLE-INPUT match, as the
// whole-input export is: the stream matches when all of it, from its first
// byte to its end, matches the pattern (stream_anchored.go's automaton). Its
// answer is the end of the input, a stream position counted from the
// caller's rebase origin:
//
//	<f>_open(a, a_size) -> i32          0, or abi.StreamBlockTooSmall
//	<f>_push(a, ptr, len, out) -> i64   scans the chunk in place
//	<f>_finish(a, out) -> i64           the end, when the stream matches
//	<f>_rebase(a, y) -> i32             0: the next byte is position y
//
// push and finish return the status in the high 32 bits and the answers
// written to out in the low 32. A push answers nothing: it is COMPLETE, with
// no answer, once the automaton is dead — no continuation can match. Nothing
// the stream reports waits on a byte already pushed, so rebase has floor 0.

// The match_func state block. Offsets.
const (
	smState = 0 // the automaton state
	smPos   = 4 // the position of the next byte pushed
	smFlags = 8 // smComplete | smFinished
	// smBlockBytes is the block's size.
	smBlockBytes = 12

	smComplete = 1
	smFinished = 2
)

// A match_func table entry: the next state in the low 16 bits; smDead when
// it is dead.
const smDead = 1 << 16

// patternStream is a pattern's streaming exports.
type patternStream struct {
	match *streamMatchEmit // a streaming match_func, nil without one
	find  *streamFindEmit  // a streaming find_func, nil without one
	set   *setStreams      // a streaming set's exports (stream_set_emit.go)
}

// streamMatchEmit is a streaming match_func: its tables, laid out, and what
// its bodies need.
type streamMatchEmit struct {
	export    string
	auto      *anchoredAuto
	cmapOff   int32 // byte → class, 256 bytes
	acceptOff int32 // state → 1 when the input may end there, a byte each
	transOff  int32 // state × class → entry, 4 bytes each
	start     int32
}

// StreamSize is what a stub needs to know about one streaming export.
type StreamSize struct {
	// OneShot: the export is a one-shot stream (scans each chunk in place, no
	// input buffer); otherwise a `find` stream.
	OneShot bool
	// StateBytes is the size of the state block <f>_open is handed.
	StateBytes int
	// OutBytes is the size of the answer area push and finish write to
	// (one-shot), or of the results buffer next writes to (`find`).
	OutBytes int
	// `find` streams only. ResultsPerCall is the results buffer's entries,
	// the cap next is handed; InputMin the smallest input buffer the stream
	// can work in (K + 4: the bytes it may keep past a match, plus 4);
	// MaxInputBuffer the entry's max_input_buffer (unset: no limit).
	ResultsPerCall int
	InputMin       int
	MaxInputBuffer config.MemorySize
	// NotesMax is the largest notes buffer the stream asks for (WANT NOTES):
	// the record's bytes × the ring's most records, the unbounded_buffer
	// rounded up to a power of two. 0: the stream keeps no notes.
	NotesMax int64
	// Answer is what out holds; IDSpace, for a set's stream, one past the
	// largest id it reports (the `_all` form's bits).
	Answer  StreamAnswer
	IDSpace int
	// ArmFlags: a harness's notes-armed drive sets abi.StreamFindArmed in the
	// flags word at each of these offsets of the state block (a set's
	// members that keep notes; a pattern's at abi.StreamFindFlagsOff). Never
	// a stub's business.
	ArmFlags []int
}

// StreamAnswer is what a stream's out holds.
type StreamAnswer int

const (
	// StreamAnswerPattern: a pattern's — match_func's end (u32), or
	// find_func's {start, end} entries.
	StreamAnswerPattern StreamAnswer = iota
	// StreamAnswerID: one id (u32) — scan_any, match_any.
	StreamAnswerID
	// StreamAnswerIDs: the `_all` form — an i64 mask up to 64 ids, else a
	// bitmap of IDSpace bits; the count of ids in the low half of the result.
	StreamAnswerIDs
	// StreamAnswerSetFind: a set find's {id, start, end} entries.
	StreamAnswerSetFind
)

// size is the match_func stream's StreamSize.
func (m *streamMatchEmit) size() StreamSize {
	return StreamSize{OneShot: true, StateBytes: smBlockBytes, OutBytes: abi.StreamOutMinBytes}
}

// buildStreamMatchEmit builds re's streaming match_func over rp and lays its
// tables out from tableBase: the emit and its data segment, and one past the
// tables' end.
func buildStreamMatchEmit(re config.PatternEntry, rp resolvedProg, tableBase int64) (*streamMatchEmit, []byte, int64, error) {
	limit := re.Streaming.MaxStatesFor(rp.unicode())
	a, err := buildAnchoredAuto(rp, limit)
	if err != nil {
		return nil, nil, 0, streamLimitError(re.Owner(), "its streaming match_func automaton", limit)
	}
	m := &streamMatchEmit{export: re.MatchFunc, auto: a}
	n, nc := len(a.states), len(a.reps)
	m.cmapOff = int32(tableBase) //nolint:gosec // a table address
	m.acceptOff = m.cmapOff + 256
	m.transOff = (m.acceptOff + int32(n) + 3) &^ 3 //nolint:gosec // a state count
	data := make([]byte, int(m.transOff-m.cmapOff)+4*n*nc)
	copy(data, a.classOf[:])
	for s, acc := range a.accept {
		if acc {
			data[256+s] = 1
		}
	}
	tr := data[m.transOff-m.cmapOff:]
	for i, to := range a.trans {
		v := uint32(to) //nolint:gosec // a state below the limit, under 2^16
		if a.dead[to] {
			v |= smDead
		}
		binary.LittleEndian.PutUint32(tr[4*i:], v)
	}
	m.start = a.start // never dead: it holds the program's start
	seg := appendDataSegment(nil, m.cmapOff, data)
	return m, seg, int64(m.transOff) + int64(4*n*nc), nil
}

// The function slots a pattern's streams add, laid out after every other:
// match_func's, then find_func's.
func (p *compiledPattern) streamSlots() []funcSlotKind {
	if p.stream == nil {
		return nil
	}
	var out []funcSlotKind
	if p.stream.match != nil {
		out = append(out, slotStreamMatchOpen, slotStreamMatchPush, slotStreamMatchFinish, slotStreamMatchRebase)
	}
	if p.stream.find != nil {
		out = append(out, streamFindSlots...)
	}
	if st := p.stream.set; st != nil {
		for range st.oneShots {
			out = append(out, slotStreamMatchOpen, slotStreamMatchPush, slotStreamMatchFinish)
		}
		if st.find != nil {
			out = append(out, st.find.slots()...)
		}
	}
	return out
}

// streamExport is one streaming export of a pattern: its config key and
// name, the sub-index of its first function, its size and emitter.
type streamExport struct {
	field, export string
	at            int
	size          StreamSize
	// oneShot: open, push, finish (and rebase for match_func); otherwise
	// open, discardable, push, next, finish, rebase.
	oneShot bool
	// idSpace: a set's, for its `_all` answers.
	idSpace int
}

// streamList is the pattern's streaming exports, in streamSlots' order.
func (p *compiledPattern) streamList() []streamExport {
	if p.stream == nil {
		return nil
	}
	// The stream slots are the layout's last.
	at := len(p.funcLayout()) - len(p.streamSlots())
	var out []streamExport
	add := func(field, export string, sz StreamSize, slots int) {
		out = append(out, streamExport{field: field, export: export, at: at, size: sz, oneShot: sz.OneShot, idSpace: sz.IDSpace})
		at += slots
	}
	if m := p.stream.match; m != nil {
		add("match_func", m.export, m.size(), 4)
	}
	if f := p.stream.find; f != nil {
		add("find_func", f.export, f.size(), len(streamFindSlots))
	}
	if st := p.stream.set; st != nil {
		for _, e := range st.oneShots {
			add(e.field, e.export, e.size(), 3)
		}
		if st.find != nil {
			add("find", st.find.export, st.find.size(), len(st.find.slots()))
		}
	}
	return out
}

// streamExports is the pattern's stream exports: name and sub-index.
func (p *compiledPattern) streamExports() (names []string, offs []int) {
	for _, e := range p.streamList() {
		for i, n := range config.StreamExportNames(e.field, e.export) {
			names = append(names, n)
			offs = append(offs, e.at+i)
		}
	}
	return names, offs
}

// streamTypes is which stream function types an assembler declares.
type streamTypes struct{ oneShotPush, find bool }

func streamTypesFor(patterns []*compiledPattern) streamTypes {
	var t streamTypes
	for _, p := range patterns {
		if p.stream != nil {
			t.oneShotPush = t.oneShotPush || p.stream.match != nil
			t.find = t.find || p.stream.find != nil
			if st := p.stream.set; st != nil {
				t.oneShotPush = t.oneShotPush || len(st.oneShots) > 0
				t.find = t.find || st.find != nil
			}
		}
	}
	return t
}

// appendStreamBodies appends the pattern's stream functions, in streamSlots'
// order; base is the function index of the pattern's first function.
func (p *compiledPattern) appendStreamBodies(cs []byte, tableMemIdx, base int) []byte {
	if p.stream == nil {
		return cs
	}
	if m := p.stream.match; m != nil {
		cs = appendCodeEntry(cs, m.openBody())
		cs = appendCodeEntry(cs, m.pushBody(tableMemIdx))
		cs = appendCodeEntry(cs, m.finishBody(tableMemIdx))
		cs = appendCodeEntry(cs, m.rebaseBody())
	}
	if f := p.stream.find; f != nil {
		cs = f.appendBodies(cs, tableMemIdx)
	}
	if st := p.stream.set; st != nil {
		for _, e := range st.oneShots {
			cs = appendCodeEntry(cs, e.openBody())
			cs = appendCodeEntry(cs, e.pushBody(tableMemIdx))
			cs = appendCodeEntry(cs, e.finishBody(tableMemIdx))
		}
		if f := st.find; f != nil {
			first := base + len(p.funcLayout()) - len(f.slots())
			cs = f.appendBodies(cs, tableMemIdx, first)
		}
	}
	return cs
}

// Memory-0 access to the state block: i32.load / i32.store align=2 at off.
func smLoad(b []byte, off uint32) []byte {
	b = append(b, 0x28, 0x02)
	return utils.AppendULEB128(b, off)
}

func smStore(b []byte, off uint32) []byte {
	b = append(b, 0x36, 0x02)
	return utils.AppendULEB128(b, off)
}

func i32Const(b []byte, v int32) []byte {
	return utils.AppendSLEB128(append(b, 0x41), v)
}

func i64Const(b []byte, v int64) []byte {
	return utils.AppendSLEB128_64(append(b, 0x42), v)
}

// streamStatus is a one-shot push/finish result: status high, answers low.
func streamStatus(status int32, answers uint32) int64 {
	return int64(status)<<32 | int64(answers)
}

// openBody: (a, a_size) → i32.
func (m *streamMatchEmit) openBody() []byte {
	b := []byte{0x00} // no locals
	// a_size < the block → StreamBlockTooSmall.
	b = append(b, 0x20, 0x01)
	b = i32Const(b, smBlockBytes)
	b = append(b, 0x49, 0x04, 0x40) // i32.lt_u; if
	b = i32Const(b, abi.StreamBlockTooSmall)
	b = append(b, 0x0F, 0x0B) // return; end
	b = append(b, 0x20, 0x00)
	b = i32Const(b, m.start)
	b = smStore(b, smState)
	b = append(b, 0x20, 0x00)
	b = i32Const(b, 0)
	b = smStore(b, smPos)
	b = append(b, 0x20, 0x00)
	b = i32Const(b, 0)
	b = smStore(b, smFlags)
	b = i32Const(b, 0)
	return append(b, 0x0B)
}

// pushBody: (a, ptr, len, out) → i64.
func (m *streamMatchEmit) pushBody(tableMemIdx int) []byte {
	const (
		la, lptr, llen = 0, 1, 2
		lst, lp, lend  = 4, 5, 6
	)
	nc := int32(len(m.auto.reps)) //nolint:gosec // at most 256
	b := []byte{0x01, 0x03, 0x7F} // 3 i32 locals
	// Finished → StreamFinished; complete → COMPLETE, nothing scanned.
	b = append(b, 0x20, la)
	b = smLoad(b, smFlags)
	b = append(b, 0x04, 0x40) // if flags
	b = append(b, 0x20, la)
	b = smLoad(b, smFlags)
	b = i32Const(b, smFinished)
	b = append(b, 0x71, 0x04, 0x40)
	b = i64Const(b, streamStatus(abi.StreamFinished, 0))
	b = append(b, 0x0F, 0x0B)
	b = i64Const(b, streamStatus(abi.StreamComplete, 0))
	b = append(b, 0x0F, 0x0B)
	// pos + len past 2^32 - 1 → StreamPositionOverflow, nothing taken.
	b = append(b, 0x20, la)
	b = append(b, 0x35, 0x02) // i64.load32_u align=2
	b = utils.AppendULEB128(b, smPos)
	b = append(b, 0x20, llen, 0xAD, 0x7C) // i64.extend_i32_u; i64.add
	b = i64Const(b, 0xFFFFFFFF)
	b = append(b, 0x56, 0x04, 0x40) // i64.gt_u; if
	b = i64Const(b, streamStatus(abi.StreamPositionOverflow, 0))
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = smLoad(b, smState)
	b = append(b, 0x21, lst)
	b = append(b, 0x20, lptr, 0x21, lp)
	b = append(b, 0x20, lptr, 0x20, llen, 0x6A, 0x21, lend)
	b = append(b, 0x02, 0x40)                             // block $done
	b = append(b, 0x03, 0x40)                             // loop $L
	b = append(b, 0x20, lp, 0x20, lend, 0x46, 0x0D, 0x01) // p == end → br $done
	// st = trans[(st * nc + cmap[*p]) * 4]
	b = append(b, 0x20, lst)
	b = i32Const(b, nc)
	b = append(b, 0x6C)                       // i32.mul
	b = append(b, 0x20, lp, 0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	b = appendTableLoad8uAt(b, m.cmapOff, tableMemIdx)
	b = append(b, 0x6A) // i32.add
	b = i32Const(b, 2)
	b = append(b, 0x74) // i32.shl
	b = appendTableLoad32(b, tableMemIdx, uint32(m.transOff))
	b = append(b, 0x22, lst) // local.tee st
	b = i32Const(b, smDead)
	b = append(b, 0x4F, 0x04, 0x40) // i32.ge_u; if — dead: no continuation can match
	b = append(b, 0x20, la)
	b = i32Const(b, smComplete)
	b = smStore(b, smFlags)
	b = i64Const(b, streamStatus(abi.StreamComplete, 0))
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, lp)
	b = i32Const(b, 1)
	b = append(b, 0x6A, 0x21, lp)
	b = append(b, 0x0C, 0x00) // br $L
	b = append(b, 0x0B, 0x0B) // end loop; end block
	// Save the state and the next position.
	b = append(b, 0x20, la, 0x20, lst)
	b = smStore(b, smState)
	b = append(b, 0x20, la, 0x20, la)
	b = smLoad(b, smPos)
	b = append(b, 0x20, llen, 0x6A)
	b = smStore(b, smPos)
	b = i64Const(b, 0)
	return append(b, 0x0B)
}

// finishBody: (a, out) → i64.
func (m *streamMatchEmit) finishBody(tableMemIdx int) []byte {
	const la, lout, lfl = 0, 1, 2
	b := []byte{0x01, 0x01, 0x7F}
	b = append(b, 0x20, la)
	b = smLoad(b, smFlags)
	b = append(b, 0x22, lfl)
	b = i32Const(b, smFinished)
	b = append(b, 0x71, 0x04, 0x40)
	b = i64Const(b, streamStatus(abi.StreamFinished, 0))
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = i32Const(b, smFinished|smComplete)
	b = smStore(b, smFlags)
	// Complete before the end (dead): no match.
	b = append(b, 0x20, lfl, 0x04, 0x40)
	b = i64Const(b, 0)
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = smLoad(b, smState)
	b = appendTableLoad8uAt(b, m.acceptOff, tableMemIdx)
	b = append(b, 0x45, 0x04, 0x40) // i32.eqz; if — the input may not end here
	b = i64Const(b, 0)
	b = append(b, 0x0F, 0x0B)
	// The answer: the end of the input.
	b = append(b, 0x20, lout, 0x20, la)
	b = smLoad(b, smPos)
	b = smStore(b, 0)
	b = i64Const(b, 1)
	return append(b, 0x0B)
}

// rebaseBody: (a, y) → i32. Floor 0: nothing waits on a byte pushed.
func (m *streamMatchEmit) rebaseBody() []byte {
	b := []byte{0x00, 0x20, 0x00, 0x20, 0x01}
	b = smStore(b, smPos)
	b = i32Const(b, 0)
	return append(b, 0x0B)
}

// tableMemIdxFor is the table memory's index: 0 in a standalone module, 1 in
// an embedded one (memory 0 is the host's).
func tableMemIdxFor(standalone bool) int {
	if standalone {
		return 0
	}
	return 1
}

// appendStreamExports appends the pattern's stream exports, its functions
// starting at base.
func (p *compiledPattern) appendStreamExports(es []byte, base int) []byte {
	names, offs := p.streamExports()
	for i, n := range names {
		es = appendString(es, n)
		es = append(es, 0x00)
		es = utils.AppendULEB128(es, uint32(base+offs[i])) //nolint:gosec // a function index
	}
	return es
}

// addStreamMatch gives p re's streaming match_func, its tables laid out after
// p's, and records it in rep's open pattern.
func (p *compiledPattern) addStreamMatch(re config.PatternEntry, rp resolvedPattern, rep *Reporter) error {
	t, err := rp.parse() // a stream-only entry: nothing before parsed it
	if err != nil {
		return err
	}
	pg, _ := compileProg(t) // syntax.Compile never fails (see detectUnicodeRune)
	m, seg, end, err := buildStreamMatchEmit(re, pg, (p.tableEnd+3)&^3)
	if err != nil {
		return err
	}
	if p.stream == nil {
		p.stream = &patternStream{}
	}
	p.stream.match = m
	p.dataBytes = append(p.dataBytes, seg...)
	p.dataSegCount++
	p.tableEnd = end
	if rep != nil && rep.cur != nil {
		sz := m.size()
		rep.cur.Streams = append(rep.cur.Streams, ReportStream{Export: m.export, Of: "match_func", Shape: "one-shot",
			Automaton: "anchored, whole input", States: len(m.auto.states), Classes: len(m.auto.reps),
			StateBytes: sz.StateBytes, OutBytes: sz.OutBytes})
	}
	return nil
}

// addStreamFind gives p re's streaming find_func, its tables laid out after
// p's, and records it in rep's open pattern.
func (p *compiledPattern) addStreamFind(re config.PatternEntry, rp resolvedPattern, rep *Reporter) error {
	t, err := rp.parse() // a stream-only entry: nothing before parsed it
	if err != nil {
		return err
	}
	pg, _ := compileProg(t) // syntax.Compile never fails (see detectUnicodeRune)
	f, seg, end, err := buildStreamFindEmit(re, pg, (p.tableEnd+3)&^3)
	if err != nil {
		return err
	}
	if p.stream == nil {
		p.stream = &patternStream{}
	}
	p.stream.find = f
	p.dataBytes = append(p.dataBytes, seg...)
	p.dataSegCount++
	p.tableEnd = end
	if rep != nil && rep.cur != nil {
		sz := f.size()
		rep.cur.Streams = append(rep.cur.Streams, ReportStream{Export: f.export, Of: "find_func", Shape: "find",
			Automaton: "find, leftmost-first", States: len(f.auto.states), Classes: f.auto.nclass(),
			StateBytes: sz.StateBytes, OutBytes: sz.OutBytes, ReadPast: f.readPast, InputMin: sz.InputMin,
			MaxInputBuffer: int64(sz.MaxInputBuffer.Bytes()), //nolint:gosec // a configured size
			Unbounded:      f.unbounded, NotesRecordBytes: int(f.recBytes), NotesMaxBytes: sz.NotesMax,
			IdleSkip: f.idleSkipNote()})
	}
	return nil
}
