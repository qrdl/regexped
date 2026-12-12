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
	find  *streamFindEmit // a streaming find_func, nil without one
	set   *setStreams     // a streaming set's exports (stream_set_emit.go)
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
	// Prefix: a match_prefix match_func's stream — push answers as soon as
	// the match is decided, and a push that answers nothing writes the KEEP
	// COUNT to out (rebase's floor), which step's NEED INPUT carries.
	Prefix bool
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
		add("match_func", m.exportName(), m.size(), 4)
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

// streamLayoutBytes is the most bytes one stream's FIXED memory takes in any
// output kind: the component resource's own fields (srA), the state block and
// the answer area each 8-aligned, next's return area, and the id words a stub
// keeps for an `_all` answer. Every offset into it is a 32-bit number — in the
// component adapter a signed one — so it must not pass
// config.MaxStreamLayoutBytes.
func streamLayoutBytes(sz StreamSize) int64 {
	n := int64(srA) + (int64(sz.StateBytes)+7)&^7 + (int64(sz.OutBytes)+7)&^7 + streamFindStepAreaB
	return n + 8*((int64(sz.IDSpace)+63)/64)
}

// checkStreamLayout refuses a find stream whose fixed memory is over
// config.MaxStreamLayoutBytes; owner names the pattern or set. The load check
// on results_per_call alone cannot see the state block. A one-shot stream's
// memory is a state block and an answer of a few words.
func (p *compiledPattern) checkStreamLayout(owner string) error {
	for _, e := range p.streamList() {
		n := streamLayoutBytes(e.size)
		if e.oneShot || n <= config.MaxStreamLayoutBytes {
			continue
		}
		return fmt.Errorf("%s: %s: the stream's memory — a %d-byte state block and a %d-byte results area (results_per_call: %d × %d bytes) — "+
			"takes %d bytes, over the %d a stream may take; lower results_per_call",
			owner, e.field, e.size.StateBytes, e.size.OutBytes, e.size.ResultsPerCall, e.size.OutBytes/e.size.ResultsPerCall,
			n, int64(config.MaxStreamLayoutBytes))
	}
	return nil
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
		lv, lmask      = 7, 8 // the loop skip's
	)
	b := []byte{0x01, 0x03, 0x7F} // 3 i32 locals
	if len(m.skips) > 0 {
		b = []byte{0x03, 0x03, 0x7F, 0x01, 0x7B, 0x01, 0x7F} // and a v128, an i32
	}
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
	// st = trans[st + cmap[p[k]] * 4]: the next row (the class map holds
	// the × 4 already where cm4).
	step := func(b []byte, k uint32) []byte {
		b = append(b, 0x20, lst)
		b = append(b, 0x20, lp, 0x2D, 0x00) // i32.load8_u (memory 0) offset k
		b = utils.AppendULEB128(b, k)
		b = appendTableLoad8uAt(b, m.cmapOff, tableMemIdx)
		if !m.cm4 {
			b = i32Const(b, 2)
			b = append(b, 0x74) // i32.shl
		}
		b = append(b, 0x6A)                                          // i32.add
		return appendTableLoad32(b, tableMemIdx, uint32(m.transOff)) //nolint:gosec // a table address
	}
	// dead → COMPLETE: no continuation can match.
	ifDead := func(b []byte) []byte {
		b = i32Const(b, m.deadRow)
		b = append(b, 0x46, 0x04, 0x40) // i32.eq; if
		b = append(b, 0x20, la)
		b = i32Const(b, smComplete)
		b = smStore(b, smFlags)
		b = i64Const(b, streamStatus(abi.StreamComplete, 0))
		return append(b, 0x0F, 0x0B)
	}
	// 8 bytes a turn while 8 are left; the dead row loops to itself, so one
	// dead test a turn.
	b = append(b, 0x02, 0x40, 0x03, 0x40) // block $blocks; loop $B
	b = append(b, 0x20, lend, 0x20, lp, 0x6B)
	b = i32Const(b, 8)
	b = append(b, 0x49, 0x0D, 0x01) // i32.lt_u; br_if $blocks
	for k := range uint32(8) {
		b = step(b, k)
		b = append(b, 0x21, lst)
	}
	b = append(b, 0x20, lp)
	b = i32Const(b, 8)
	b = append(b, 0x6A, 0x21, lp)
	if m.deadRow >= 0 {
		b = append(b, 0x20, lst)
		b = ifDead(b)
	}
	if len(m.skips) > 0 {
		b = m.loopSkip(b, lst, lp, lend, lv, lmask)
	}
	b = append(b, 0x0C, 0x00) // br $B
	b = append(b, 0x0B, 0x0B) // end loop; end block
	// The last 0-7 bytes, one at a time.
	b = append(b, 0x02, 0x40, 0x03, 0x40)                 // block $done; loop $L
	b = append(b, 0x20, lp, 0x20, lend, 0x46, 0x0D, 0x01) // p == end → br $done
	b = step(b, 0)
	if m.deadRow >= 0 {
		b = append(b, 0x22, lst) // local.tee st
		b = ifDead(b)
	} else {
		b = append(b, 0x21, lst)
	}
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

// loopSkip: at a block's end, in a skip state, p goes on to the first byte
// of the state's exit set (or the chunk's end): 16 bytes a probe, then one
// masked probe over the 16 bytes ending at the chunk's end when that address
// is at least 16 (the lanes below p dropped).
func (m *streamMatchEmit) loopSkip(b []byte, lst, lp, lend, lv, lmask byte) []byte {
	b = append(b, 0x20, lst)
	b = i32Const(b, m.skipLimit)
	b = append(b, 0x49, 0x04, 0x40) // i32.lt_u; if
	b = append(b, 0x02, 0x40)       // block $out
	for k, exit := range m.skips {
		b = append(b, 0x20, lst)
		b = i32Const(b, int32(k)*m.rowBytes)        //nolint:gosec // under smMaxSkips rows
		b = append(b, 0x46, 0x04, 0x40, 0x03, 0x40) // i32.eq; if $k; loop $S
		b = append(b, 0x20, lend, 0x20, lp, 0x6B)
		b = i32Const(b, 16)
		b = append(b, 0x49, 0x04, 0x40) // fewer than 16 left: if
		// end >= 16 && p < end: the masked probe.
		b = append(b, 0x20, lend)
		b = i32Const(b, 16)
		b = append(b, 0x4F, 0x20, lp, 0x20, lend, 0x49, 0x71, 0x04, 0x40) // ge_u; lt_u; and; if
		b = append(b, 0x20, lend)
		b = i32Const(b, 16)
		b = append(b, 0x6B, 0xFD, 0x00, 0x00, 0x00, 0x21, lv) // v128.load (memory 0)
		b = emitShuftiMask(b, exit, lv, false)
		// & −1 << (p − (end − 16)): not the lanes before p.
		b = i32Const(b, -1)
		b = append(b, 0x20, lp, 0x20, lend)
		b = i32Const(b, 16)
		b = append(b, 0x6B, 0x6B, 0x74, 0x71, 0x22, lmask, 0x04, 0x40) // sub; sub; shl; and; tee; if
		b = append(b, 0x20, lend)
		b = i32Const(b, 16)
		b = append(b, 0x6B, 0x20, lmask, 0x68, 0x6A, 0x21, lp) // p = end − 16 + ctz
		b = append(b, 0x05, 0x20, lend, 0x21, lp, 0x0B)        // else p = end
		b = append(b, 0x0B)                                    // end masked
		b = append(b, 0x0C, 0x03)                              // br $out (if, $S, $k, $out)
		b = append(b, 0x0B)                                    // end fewer
		b = append(b, 0x20, lp, 0xFD, 0x00, 0x00, 0x00, 0x21, lv)
		b = emitShuftiMask(b, exit, lv, false)
		b = append(b, 0x22, lmask, 0x04, 0x40)
		b = append(b, 0x20, lp, 0x20, lmask, 0x68, 0x6A, 0x21, lp) // p += ctz
		b = append(b, 0x0C, 0x03, 0x0B)                            // br $out; end
		b = append(b, 0x20, lp)
		b = i32Const(b, 16)
		b = append(b, 0x6A, 0x21, lp, 0x0C, 0x00) // p += 16; br $S
		b = append(b, 0x0B, 0x0B)                 // end loop; end if $k
	}
	return append(b, 0x0B, 0x0B) // end block $out; end if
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
	b = i32Const(b, m.rowBytes)
	b = append(b, 0x6E) // i32.div_u: the row's state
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
			IdleSkip: f.idleSkipNote(), LoopSkip: f.loopSkipNote()})
	}
	return nil
}
