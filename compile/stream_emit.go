package compile

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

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

// A match_func table entry is the next state's ROW: its byte offset from the
// transition table's start (state × classes × 4), so a byte's step is one
// load with no multiply (at most 65,536 states × 256 classes × 4 = 64 MiB).
// The automaton is minimized first (minimizeAnchored), so there is at most
// one dead state, whose row loops to itself: push walks 8 bytes between dead
// tests, as a byte after death cannot leave it.
//
// THE LOOP SKIP. A state that every byte but a few (its EXIT set, sparse in
// text: shuftiBeatsScalar) leaves unchanged — `[^,\n]*` in a CSV line — is a
// SKIP state. The skip states are numbered first (at most smMaxSkips), so
// "the walk is in one" is `state < skipLimit`, tested once per 8-byte block;
// in one, a SIMD probe goes 16 bytes at a time to the first exit byte, and
// one masked probe over the 16 bytes ending at the chunk's end covers its
// last 1-15 (when that address is at least 16: the lanes before the read
// position are dropped). The state does not change over the bytes crossed,
// so the walk resumes at the exit byte in the same state. Streams are built
// for chunks of hundreds of bytes and more (docs/streaming.md, "Costs"):
// under 8 bytes a push pays the block test, at 8 the skip test.
const smMaxSkips = 8

// patternStream is a pattern's streaming exports.
type patternStream struct {
	match matchStream     // a streaming match_func, nil without one
	jump  *streamJumpEmit // a streaming find_func (stream_jump.go), nil without one
	// A streaming groups_func, one of two ways (stream_groups.go): groups, one
	// read whose results carry the capture groups (streamFindEmit.groups), or
	// jumpGroups, find_func's stream filling the groups of each match.
	groups     *streamFindEmit
	jumpGroups *streamJumpEmit
	set        *setStreams // a streaming set's exports (stream_set_emit.go)
}

// streamMatchEmit is a streaming match_func: its tables, laid out, and what
// its bodies need.
type streamMatchEmit struct {
	export  string
	auto    *anchoredAuto
	cmapOff int32 // byte → class, 256 bytes
	// cm4: the class map holds class × 4, a byte offset into a row (≤ 64
	// classes), so a step shifts nothing.
	cm4       bool
	acceptOff int32 // state → 1 when the input may end there, a byte each
	transOff  int32 // state × class → entry (the next row), 4 bytes each
	rowBytes  int32 // a row's bytes: classes × 4
	start     int32 // the start state's row
	deadRow   int32 // the dead state's row; -1 when nothing is dead
	// skips: the skip states' exit sets, state k's at k; skipLimit is
	// len(skips) × rowBytes, the rows below it are skip states'.
	skips     [][]byte
	skipLimit int32
}

// StreamSize is what a stub needs to know about one streaming export.
type StreamSize struct {
	// OneShot: the export is a one-shot stream (scans each chunk in place, no
	// input buffer); otherwise a `find` stream.
	OneShot bool
	// StateBytes is the size of the state block <f>_open is handed.
	StateBytes int
	// OutBytes is the size of the answer area push and finish write to
	// (one-shot), or of ONE result next writes (`find`): next is
	// handed room for one, or for the batch size a batch stream is opened with.
	OutBytes int
	// `find` streams only. InputMin the smallest input buffer the stream
	// can work in: what it may keep, and room for a push whatever it keeps;
	// MaxInputBuffer the most it may take (unset: no limit).
	// Batch: the entry has `batch: true` — a stub that opens the stream with a
	// batch size gives next room for that many results.
	Batch          bool
	InputMin       int
	MaxInputBuffer config.MemorySize
	// NotesMax is the largest notes buffer the stream asks for (WANT NOTES):
	// the record's bytes × the ring's most records, the max_input_buffer
	// rounded up to a power of two. 0: the stream keeps no notes.
	// NotesMin, where it is not NotesMax: the notes buffer that is enough,
	// whatever the input, with an input buffer of InputMin bytes — for a caller
	// that hands over buffers which never grow (NotesFixed).
	NotesMax, NotesMin int64
	// Answer is what out holds; IDSpace, for a set's stream, one past the
	// largest id it reports (the `_all` form's bits).
	Answer  StreamAnswer
	IDSpace int
	// ArmFlags: a harness's notes-armed drive sets abi.StreamFindArmed in the
	// flags word at each of these offsets of the state block (a set's
	// members that keep notes; a pattern's at abi.StreamFindFlagsOff). Never
	// a stub's business.
	ArmFlags []int
	// CreditOff, a find_func stream's: the offset of its re-reading credit in
	// the state block (0: the stream has none). LateBy: 0 when a match is
	// reported as soon as it is decided, else (its checks loosened or missing)
	// once its start is older than this many bytes, -1 without bound. A
	// harness's, both.
	CreditOff int
	LateBy    int
	// EdgeWait, a groups_func stream's, a harness's too: a match that ends
	// where the bytes received end is reported one byte later.
	EdgeWait bool
	// Prefix: a match_prefix match_func's stream — push answers as soon as
	// the match is decided, and a push that answers nothing writes the KEEP
	// COUNT to out (rebase's floor), which step's NEED INPUT carries.
	Prefix bool
	// Groups: a groups_func stream's group count, group 0 included (Answer
	// StreamAnswerGroups); 0 for every other stream.
	Groups int
}

// NotesFixed is the notes buffer for an input buffer of InputMin bytes
// neither of which grows: as much larger for a larger input buffer.
func (s StreamSize) NotesFixed() int64 {
	if s.NotesMin > 0 {
		return s.NotesMin
	}
	return s.NotesMax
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
	// StreamAnswerGroups: a groups_func stream's entries, each Groups ×
	// {start, end} (abi.StreamGroupsEntryBytes), abi.StreamGroupNone for a
	// group that took no part.
	StreamAnswerGroups
)

// size is the match_func stream's StreamSize.
func (m *streamMatchEmit) size() StreamSize {
	return StreamSize{OneShot: true, StateBytes: smBlockBytes, OutBytes: abi.StreamOutMinBytes}
}

// buildStreamMatchEmit builds re's streaming match_func over rp and lays its
// tables out from tableBase: the emit and its data segment, and one past the
// tables' end.
func buildStreamMatchEmit(re config.PatternEntry, rp resolvedProg, tableBase int64) (*streamMatchEmit, []byte, int64, error) {
	limit, err := streamMaxStates(re.Owner(), re.Streaming, rp.unicode())
	if err != nil {
		return nil, nil, 0, err
	}
	a, err := buildAnchoredAuto(rp, limit)
	if err != nil {
		return nil, nil, 0, streamLimitError(re.Owner(), "its streaming match_func automaton", limit)
	}
	m := &streamMatchEmit{export: re.MatchFunc}
	a, m.skips = skipStatesFirst(minimizeAnchored(a))
	m.auto = a
	n, nc := len(a.states), len(a.reps)
	m.rowBytes = int32(4 * nc)                     //nolint:gosec // at most 1,024
	m.skipLimit = int32(len(m.skips)) * m.rowBytes //nolint:gosec // at most 8 rows
	m.cmapOff = int32(tableBase)                   //nolint:gosec // a table address
	m.acceptOff = m.cmapOff + 256
	m.transOff = (m.acceptOff + int32(n) + 3) &^ 3 //nolint:gosec // a state count
	data := make([]byte, int(m.transOff-m.cmapOff)+4*n*nc)
	copy(data, a.classOf[:])
	if nc <= 64 {
		m.cm4 = true
		for c := range 256 {
			data[c] = a.classOf[c] * 4
		}
	}
	for s, acc := range a.accept {
		if acc {
			data[256+s] = 1
		}
	}
	tr := data[m.transOff-m.cmapOff:]
	for i, to := range a.trans {
		binary.LittleEndian.PutUint32(tr[4*i:], uint32(to)*uint32(m.rowBytes)) //nolint:gosec // under 64 MiB
	}
	m.deadRow = -1
	if d := slices.Index(a.dead, true); d >= 0 {
		m.deadRow = int32(d) * m.rowBytes //nolint:gosec // under 64 MiB
	}
	m.start = a.start * m.rowBytes // never dead: it holds the program's start
	seg := appendDataSegment(nil, m.cmapOff, data)
	return m, seg, int64(m.transOff) + int64(4*n*nc), nil
}

// skipStatesFirst finds a's skip states — a state every byte outside its
// exit set leaves unchanged, the set sparse in text — at most smMaxSkips of
// them, and renumbers them first: a and their exit sets, state k's at k. No
// limit on the exit set's SIZE (as for a find stream's loop skips): in
// Unicode mode every byte >= 0x80 leaves `[^,\n]*`, and 128 refused every
// such loop — a line check over ASCII text 8.89 → 2.66 fuel/byte without it,
// over all-Cyrillic text 8.89 → 10.67, as the skip stops at every character.
func skipStatesFirst(a *anchoredAuto) (*anchoredAuto, [][]byte) {
	n, nc := len(a.states), len(a.reps)
	var first, rest []int32
	var exits [][]byte
	for s := range n {
		if !a.dead[s] && len(first) < smMaxSkips {
			var exit []byte
			for c := range 256 {
				if a.trans[s*nc+int(a.classOf[c])] != int32(s) { //nolint:gosec // a state
					exit = append(exit, byte(c))
				}
			}
			if len(exit) > 0 && shuftiBeatsScalar(exit) {
				first = append(first, int32(s)) //nolint:gosec // a state
				exits = append(exits, exit)
				continue
			}
		}
		rest = append(rest, int32(s)) //nolint:gosec // a state
	}
	if len(first) == 0 {
		return a, nil
	}
	to := make([]int32, n)
	for i, s := range append(first, rest...) {
		to[s] = int32(i) //nolint:gosec // a state
	}
	return mergeAnchored(a, to, n), exits
}

// The function slots a pattern's streams add, laid out after every other:
// match_func's, then find_func's, then groups_func's.
func (p *compiledPattern) streamSlots() []funcSlotKind {
	if p.stream == nil {
		return nil
	}
	var out []funcSlotKind
	if p.stream.match != nil {
		out = append(out, slotStreamMatchOpen, slotStreamMatchPush, slotStreamMatchFinish, slotStreamMatchRebase)
	}
	if p.stream.jump != nil {
		out = append(out, streamJumpSlots...)
	}
	if p.stream.groups != nil {
		out = append(out, streamFindSlots...)
	}
	if p.stream.jumpGroups != nil {
		out = append(out, p.jumpGroupsSlots()...)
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

// jumpGroupsSlots is a jumping groups stream's functions: beside a find_func
// stream it runs that one's checks.
func (p *compiledPattern) jumpGroupsSlots() []funcSlotKind {
	if p.stream.jump != nil {
		return streamFindSlots
	}
	return streamJumpSlots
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
	// in: a component stream's input builtins under wasi: 0.3.0, nil
	// otherwise (component_stream.go).
	in *streamIn
	// badBatch: a component stream's bad-batch-size error-code case.
	badBatch uint32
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
		add("match_func", m.exportName(), m.size(), 4)
	}
	if j := p.stream.jump; j != nil {
		add("find_func", j.export, j.size(), len(streamJumpSlots))
	}
	if f := p.stream.groups; f != nil {
		add("groups_func", f.export, f.size(), len(streamFindSlots))
	}
	if j := p.stream.jumpGroups; j != nil {
		add("groups_func", j.export, j.size(), len(p.jumpGroupsSlots()))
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
			t.find = t.find || p.stream.jump != nil || p.stream.groups != nil || p.stream.jumpGroups != nil
			if st := p.stream.set; st != nil {
				t.oneShotPush = t.oneShotPush || len(st.oneShots) > 0
				t.find = t.find || st.find != nil
			}
		}
	}
	return t
}

// appendStreamBodies appends the pattern's stream functions, in streamSlots'
// order; base is the function index of the pattern's first function, globals
// the module's.
func (p *compiledPattern) appendStreamBodies(cs []byte, tableMemIdx, base int, globals *moduleGlobals) []byte {
	search, _ := globals.searchGlobal()
	if p.stream == nil {
		return cs
	}
	if m := p.stream.match; m != nil {
		cs = appendCodeEntry(cs, m.openBody())
		cs = appendCodeEntry(cs, m.pushBody(tableMemIdx))
		cs = appendCodeEntry(cs, m.finishBody(tableMemIdx))
		cs = appendCodeEntry(cs, m.rebaseBody())
	}
	fns := jumpFuncs{find: uint32(base + p.findWrapperOffset()), search: search} //nolint:gosec // a function index
	if j := p.stream.jump; j != nil {
		at := base + p.slotIndex(slotStreamJumpScan)
		cs = j.appendBodies(cs, tableMemIdx, at, true, fns)
	}
	if f := p.stream.groups; f != nil {
		cs = f.appendBodies(cs, tableMemIdx)
	}
	if j := p.stream.jumpGroups; j != nil {
		fns.capture = uint32(base + p.slotIndex(slotCapture)) //nolint:gosec // a function index
		if k := p.shortCaptureFuncIdx(base); k >= 0 {
			fns.short = uint32(k) //nolint:gosec // a function index
		}
		cs = j.appendBodies(cs, tableMemIdx, base+p.slotIndex(slotStreamJumpScan), p.stream.jump == nil, fns)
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

// streamStatus is a one-shot push/finish result: status high, answers low.
func streamStatus(status int32, answers uint32) int64 {
	return int64(status)<<32 | int64(answers)
}

// openBody: (a, a_size) → i32.
func (m *streamMatchEmit) openBody() []byte {
	w := newWbuf(2)
	// a_size < the block → StreamBlockTooSmall.
	w.get(1)
	w.i32(smBlockBytes)
	w.op(0x49) // i32.lt_u
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	for _, f := range [][2]int32{{smState, m.start}, {smPos, 0}, {smFlags, 0}} {
		w.get(0)
		w.i32(f[1])
		w.b = st32(w.b, uint32(f[0])) //nolint:gosec // a field offset
	}
	w.i32(0)
	return w.endBody()
}

// pushBody: (a, ptr, len, out) → i64.
func (m *streamMatchEmit) pushBody(tableMemIdx int) []byte {
	const la, lptr, llen = 0, 1, 2
	w := newWbuf(4)
	var lst, lp, lend, lmask uint32
	w.i32s(&lst, &lp, &lend)
	var lv byte // the loop skip's
	if len(m.skips) > 0 {
		lv = w.v128L()
		lmask = w.i32L()
	}
	// Finished → StreamFinished; complete → COMPLETE, nothing scanned.
	w.aLoad(la, smFlags)
	w.ifThen()
	w.aLoad(la, smFlags)
	w.i32(smFinished)
	w.op(0x71)
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamFinished, 0))
	w.op(0x0F)
	w.end()
	w.b = i64c(w.b, streamStatus(abi.StreamComplete, 0))
	w.op(0x0F)
	w.end()
	// pos + len past 2^32 - 1 → StreamPositionOverflow, nothing taken.
	w.get(la)
	w.op(0x35, 0x02) // i64.load32_u align=2
	w.b = utils.AppendULEB128(w.b, smPos)
	w.get(llen)
	w.op(0xAD, 0x7C) // i64.extend_i32_u; i64.add
	w.b = i64c(w.b, 0xFFFFFFFF)
	w.op(0x56) // i64.gt_u
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamPositionOverflow, 0))
	w.op(0x0F)
	w.end()
	w.aLoad(la, smState)
	w.set(lst)
	w.get(lptr)
	w.set(lp)
	w.get(lptr)
	w.get(llen)
	w.op(0x6A)
	w.set(lend)
	// st = trans[st + cmap[p[k]] * 4]: the next row (the class map holds
	// the × 4 already where cm4).
	step := func(k uint32) {
		w.get(lst)
		w.get(lp)
		w.op(0x2D, 0x00) // i32.load8_u (memory 0) offset k
		w.b = utils.AppendULEB128(w.b, k)
		w.b = appendTableLoad8uAt(w.b, m.cmapOff, tableMemIdx)
		if !m.cm4 {
			w.i32(2)
			w.op(0x74) // i32.shl
		}
		w.op(0x6A)                                                    // i32.add
		w.b = appendTableLoad32(w.b, tableMemIdx, uint32(m.transOff)) //nolint:gosec // a table address
	}
	// dead → COMPLETE: no continuation can match.
	ifDead := func() {
		w.i32(m.deadRow)
		w.op(0x46) // i32.eq
		w.ifThen()
		w.get(la)
		w.i32(smComplete)
		w.b = st32(w.b, smFlags)
		w.b = i64c(w.b, streamStatus(abi.StreamComplete, 0))
		w.op(0x0F)
		w.end()
	}
	// 8 bytes a turn while 8 are left; the dead row loops to itself, so one
	// dead test a turn.
	blocks := w.block()
	turn := w.loop()
	w.get(lend)
	w.get(lp)
	w.op(0x6B)
	w.i32(8)
	w.op(0x49) // i32.lt_u
	w.brIf(blocks)
	for k := range uint32(8) {
		step(k)
		w.set(lst)
	}
	w.get(lp)
	w.i32(8)
	w.op(0x6A)
	w.set(lp)
	if m.deadRow >= 0 {
		w.get(lst)
		ifDead()
	}
	if len(m.skips) > 0 {
		m.loopSkip(w, lst, lp, lend, lv, lmask)
	}
	w.br(turn)
	w.end()
	w.end()
	// The last 0-7 bytes, one at a time.
	done := w.block()
	one := w.loop()
	w.get(lp)
	w.get(lend)
	w.op(0x46) // p == end
	w.brIf(done)
	step(0)
	if m.deadRow >= 0 {
		w.tee(lst)
		ifDead()
	} else {
		w.set(lst)
	}
	w.get(lp)
	w.i32(1)
	w.op(0x6A)
	w.set(lp)
	w.br(one)
	w.end()
	w.end()
	// Save the state and the next position.
	w.get(la)
	w.get(lst)
	w.b = st32(w.b, smState)
	w.get(la)
	w.aLoad(la, smPos)
	w.get(llen)
	w.op(0x6A)
	w.b = st32(w.b, smPos)
	w.b = i64c(w.b, 0)
	return w.endBody()
}

// loopSkip: at a block's end, in a skip state, p goes on to the first byte
// of the state's exit set (or the chunk's end): 16 bytes a probe, then one
// masked probe over the 16 bytes ending at the chunk's end when that address
// is at least 16 (the lanes below p dropped).
func (m *streamMatchEmit) loopSkip(w *wbuf, lst, lp, lend uint32, lv byte, lmask uint32) {
	w.get(lst)
	w.i32(m.skipLimit)
	w.op(0x49) // i32.lt_u
	w.ifThen()
	out := w.block()
	for k, exit := range m.skips {
		w.get(lst)
		w.i32(int32(k) * m.rowBytes) //nolint:gosec // under smMaxSkips rows
		w.op(0x46)                   // i32.eq
		w.ifThen()
		probe := w.loop()
		w.get(lend)
		w.get(lp)
		w.op(0x6B)
		w.i32(16)
		w.op(0x49) // fewer than 16 left
		w.ifThen()
		// end >= 16 && p < end: the masked probe.
		w.get(lend)
		w.i32(16)
		w.op(0x4F) // ge_u
		w.get(lp)
		w.get(lend)
		w.op(0x49, 0x71) // lt_u; and
		w.ifThen()
		w.b = emitMaskedTailProbe(w.b, exit, lp, lend, uint32(lv), lmask)
		w.end()
		w.br(out)
		w.end()
		w.get(lp)
		w.op(0xFD, 0x00, 0x00, 0x00) // v128.load
		w.set(uint32(lv))
		w.b = emitShuftiMask(w.b, exit, lv, false)
		w.tee(lmask)
		w.ifThen()
		w.get(lp)
		w.get(lmask)
		w.op(0x68, 0x6A) // p += ctz
		w.set(lp)
		w.br(out)
		w.end()
		w.get(lp)
		w.i32(16)
		w.op(0x6A)
		w.set(lp)
		w.br(probe)
		w.end()
		w.end()
	}
	w.end()
	w.end()
}

// loopSkipNote is the report's line for the loop skip.
func (m *streamMatchEmit) loopSkipNote() string {
	if len(m.skips) == 0 {
		return ""
	}
	sizes := make([]string, len(m.skips))
	for i, e := range m.skips {
		sizes[i] = strconv.Itoa(len(e))
	}
	return fmt.Sprintf("%d looping state(s): SIMD probe for the %s byte(s) that leave it", len(m.skips), strings.Join(sizes, ", "))
}

// finishBody: (a, out) → i64.
func (m *streamMatchEmit) finishBody(tableMemIdx int) []byte {
	const la, lout = 0, 1
	w := newWbuf(2)
	lfl := w.i32L()
	w.aLoad(la, smFlags)
	w.tee(lfl)
	w.i32(smFinished)
	w.op(0x71)
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamFinished, 0))
	w.op(0x0F)
	w.end()
	w.get(la)
	w.i32(smFinished | smComplete)
	w.b = st32(w.b, smFlags)
	// Complete before the end (dead): no match.
	w.get(lfl)
	w.ifThen()
	w.b = i64c(w.b, 0)
	w.op(0x0F)
	w.end()
	w.aLoad(la, smState)
	w.i32(m.rowBytes)
	w.op(0x6E) // i32.div_u: the row's state
	w.b = appendTableLoad8uAt(w.b, m.acceptOff, tableMemIdx)
	w.op(0x45) // i32.eqz — the input may not end here
	w.ifThen()
	w.b = i64c(w.b, 0)
	w.op(0x0F)
	w.end()
	// The answer: the end of the input.
	w.get(lout)
	w.aLoad(la, smPos)
	w.b = st32(w.b, 0)
	w.b = i64c(w.b, 1)
	return w.endBody()
}

// rebaseBody: (a, y) → i32. Floor 0: nothing waits on a byte pushed.
func (m *streamMatchEmit) rebaseBody() []byte {
	w := newWbuf(2)
	w.get(0)
	w.get(1)
	w.b = st32(w.b, smPos)
	w.i32(0)
	return w.endBody()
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
	if re.MatchPrefix {
		return p.addStreamPrefix(re, pg, rep)
	}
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
			StateBytes: sz.StateBytes, OutBytes: sz.OutBytes, LoopSkip: m.loopSkipNote()})
	}
	return nil
}

// addStreamJump gives p re's streaming find_func: the find p compiled for it,
// no longer an export, and the checks' tables laid out after p's.
func (p *compiledPattern) addStreamJump(re config.PatternEntry, rp resolvedPattern, rep *Reporter) error {
	p.findExport = ""
	j, err := p.layOutJump(re, rp, "find")
	if err != nil {
		return err
	}
	if p.stream == nil {
		p.stream = &patternStream{}
	}
	j.export = re.FindFunc
	p.stream.jump = j
	if rep != nil && rep.cur != nil {
		rep.cur.Streams = append(rep.cur.Streams, j.reported())
	}
	return nil
}

// layOutJump builds the checks of a stream that jumps — re's streaming search,
// "find" or "groups" — and lays their tables out after p's.
func (p *compiledPattern) layOutJump(re config.PatternEntry, rp resolvedPattern, search string) (*streamJumpEmit, error) {
	j, seg, end, err := buildStreamJump(re, rp, p, search, (p.tableEnd+31)&^31)
	if err != nil {
		return nil, err
	}
	p.dataBytes = append(p.dataBytes, seg...)
	p.dataSegCount++
	p.tableEnd = end
	return j, nil
}
