package compile

import (
	"encoding/binary"
	"fmt"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// A STREAMING match_prefix match_func: the one-shot stream of `\A(?:p)`,
// leftmost-first — the match that starts at the stream's first byte and may
// end before its end. Its exports and their shapes are match_func's
// (stream_emit.go); what differs is the answer and when it comes:
//
//   - push answers as soon as the match's end is DECIDED (a match recorded and
//     no thread of higher priority alive): COMPLETE with one answer, the end
//     as a stream position. COMPLETE with none: no continuation can match.
//   - a push that decides nothing writes the KEEP COUNT to out[0] and answers
//     nothing: the bytes pushed after a recorded end that waits for its
//     decision (0 when none waits). rebase(y) needs y >= it, or a waiting end
//     would go below position 0 (`a(?:b*c)?` over "abbb", rebase(0): -3);
//     below it rebase answers abi.StreamBelowFloor and changes nothing.
//   - finish answers the recorded end, or the end of the input, by the
//     automaton's end-of-input entry.
//
// The automaton is stream_auto.go's find automaton built anchored (one
// attempt, from position 0), whose interpreter (stream_oracle.go, sfRun) is
// the semantics these bodies follow. Its table entries hold the next row's
// byte offset and, in the top three bits, what the step does besides moving:
// pfRec records the end at this byte's position, pfReport decides the match
// (after the record, when both), pfNoMatch ends the stream with no match (a
// rejected decision, or a dead next state). Any of them takes the walk off
// its four-instruction path.

// The prefix stream's state block. Offsets.
const (
	spRow   = 0  // the automaton state's row
	spPos   = 4  // the position of the next byte pushed
	spFlags = 8  // smComplete | smFinished | spRecorded
	spEnd   = 12 // the recorded end, when spRecorded
	// spBlockBytes is the state block's size.
	spBlockBytes = 16
	// spRecorded: an end is recorded and waits for its decision.
	spRecorded = 4
)

// The table entry's action bits; the row offset is below them.
const (
	pfRec     = 1 << 31
	pfReport  = 1 << 30
	pfNoMatch = 1 << 29
	pfRowMask = pfNoMatch - 1
)

// The end-of-input entry, a byte per state.
const (
	pfEOFNone     = 0 // no match
	pfEOFRecorded = 1 // the recorded end
	pfEOFHit      = 2 // the end of the input
)

// streamPrefixEmit is a streaming match_prefix match_func.
type streamPrefixEmit struct {
	export   string
	auto     *streamAuto
	cmapOff  int32 // byte → class (× 4 when cm4), 256 bytes
	cm4      bool
	eofOff   int32 // state → pfEOF*, a byte each
	transOff int32 // state × class → entry, 4 bytes each
	rowBytes int32
	start    int32 // the start state's row
	// startDead: the pattern cannot match at all; the stream opens complete.
	startDead bool
}

// matchStream is a streaming match_func's emitter: the whole-input one
// (streamMatchEmit) or the prefix one (streamPrefixEmit).
type matchStream interface {
	exportName() string
	size() StreamSize
	openBody() []byte
	pushBody(tableMemIdx int) []byte
	finishBody(tableMemIdx int) []byte
	rebaseBody() []byte
}

func (m *streamMatchEmit) exportName() string  { return m.export }
func (m *streamPrefixEmit) exportName() string { return m.export }

func (m *streamPrefixEmit) size() StreamSize {
	return StreamSize{OneShot: true, StateBytes: spBlockBytes, OutBytes: abi.StreamOutMinBytes, Prefix: true}
}

// buildStreamPrefixEmit builds re's streaming match_prefix match_func over rp
// and lays its tables out from tableBase: the emit, its data segment, and one
// past the tables' end.
func buildStreamPrefixEmit(re config.PatternEntry, rp resolvedProg, tableBase int64) (*streamPrefixEmit, []byte, int64, error) {
	limit, err := streamMaxStates(re.Owner(), re.Streaming, rp.unicode())
	if err != nil {
		return nil, nil, 0, err
	}
	d, err := buildStreamFind(rp, limit, true)
	if err != nil {
		return nil, nil, 0, streamLimitError(re.Owner(), "its streaming match_func automaton (match_prefix)", limit)
	}
	n, nc := len(d.states), d.nclass()
	m := &streamPrefixEmit{export: re.MatchFunc, auto: d}
	m.rowBytes = int32(4 * nc)   //nolint:gosec // at most 1,024
	m.cmapOff = int32(tableBase) //nolint:gosec // a table address
	m.eofOff = m.cmapOff + 256
	m.transOff = (m.eofOff + int32(n) + 3) &^ 3 //nolint:gosec // a state count
	data := make([]byte, int(m.transOff-m.cmapOff)+4*n*nc)
	copy(data, d.classOf[:])
	if nc <= 64 {
		m.cm4 = true
		for c := range 256 {
			data[c] = d.classOf[c] * 4
		}
	}
	for s, e := range d.eof {
		if e.recEmpty {
			return nil, nil, 0, fmt.Errorf("%s: internal error: a prefix stream records an empty match inside a character", re.Owner())
		}
		switch {
		case e.rej || e.kind == sfEOFNone:
		case e.kind == sfEOFRecorded:
			data[256+s] = pfEOFRecorded
		default:
			data[256+s] = pfEOFHit
		}
	}
	tr := data[m.transOff-m.cmapOff:]
	for i, to := range d.trans {
		a := d.actions[d.act[i]]
		if a.recEmpty {
			return nil, nil, 0, fmt.Errorf("%s: internal error: a prefix stream records an empty match inside a character", re.Owner())
		}
		var e uint32
		if a.rec != sfNoRec {
			e |= pfRec
		}
		switch {
		case int(to) == d.final && a.final && a.rej:
			e |= pfNoMatch
		case int(to) == d.final:
			e |= pfReport
		case d.dead[to]:
			e |= pfNoMatch
		default:
			e |= uint32(to) * uint32(m.rowBytes) //nolint:gosec // under 2^26
		}
		binary.LittleEndian.PutUint32(tr[4*i:], e)
	}
	st := d.restart[skBound][0][0]
	m.start = st * m.rowBytes
	m.startDead = d.dead[st]
	seg := appendDataSegment(nil, m.cmapOff, data)
	return m, seg, int64(m.transOff) + int64(4*n*nc), nil
}

// openBody: (a, a_size) → i32.
func (m *streamPrefixEmit) openBody() []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(spBlockBytes)
	w.op(0x49) // i32.lt_u
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	flags := int32(0)
	if m.startDead {
		flags = smComplete
	}
	for _, f := range [][2]int32{{spRow, m.start}, {spPos, 0}, {spFlags, flags}, {spEnd, 0}} {
		w.get(0)
		w.i32(f[1])
		w.b = st32(w.b, uint32(f[0])) //nolint:gosec // a small offset
	}
	w.i32(0)
	return w.endBody()
}

// pushBody: (a, ptr, len, out) → i64.
func (m *streamPrefixEmit) pushBody(tableMemIdx int) []byte {
	const la, lptr, llen, lout = 0, 1, 2, 3
	w := newWbuf(4)
	var lrow, lp, lend, le uint32
	w.i32s(&lrow, &lp, &lend, &le)
	// Finished → StreamFinished; complete → COMPLETE, nothing scanned.
	w.aLoad(la, spFlags)
	w.i32(smComplete | smFinished)
	w.op(0x71) // i32.and
	w.ifThen()
	w.aLoad(la, spFlags)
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
	w.b = utils.AppendULEB128(w.b, spPos)
	w.get(llen)
	w.op(0xAD, 0x7C) // i64.extend_i32_u; i64.add
	w.b = i64c(w.b, 0xFFFFFFFF)
	w.op(0x56) // i64.gt_u
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamPositionOverflow, 0))
	w.op(0x0F)
	w.end()
	w.aLoad(la, spRow)
	w.set(lrow)
	w.get(lptr)
	w.set(lp)
	w.get(lptr)
	w.get(llen)
	w.op(0x6A)
	w.set(lend)
	// complete: the flags COMPLETE, the answers n.
	complete := func(n uint32) {
		w.get(la)
		w.i32(smComplete)
		w.b = st32(w.b, spFlags)
		w.b = i64c(w.b, streamStatus(abi.StreamComplete, n))
		w.op(0x0F)
	}
	done := w.block()
	byByte := w.loop()
	w.get(lp)
	w.get(lend)
	w.op(0x46)
	w.brIf(done)
	// e = trans[row + cmap[*p]]
	w.get(lrow)
	w.get(lp)
	w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	w.b = appendTableLoad8uAt(w.b, m.cmapOff, tableMemIdx)
	if !m.cm4 {
		w.i32(2)
		w.op(0x74) // i32.shl
	}
	w.op(0x6A)
	w.b = appendTableLoad32(w.b, tableMemIdx, uint32(m.transOff)) //nolint:gosec // a table address
	w.tee(le)
	w.i32(pfNoMatch)
	w.op(0x4F) // i32.ge_u — an action
	w.ifThen()
	// pfRec (the sign bit): the end is this byte's position.
	w.get(le)
	w.i32(0)
	w.op(0x48) // i32.lt_s
	w.ifThen()
	w.get(la)
	w.aLoad(la, spPos)
	w.get(lp)
	w.get(lptr)
	w.op(0x6B, 0x6A) // pos + (p − ptr)
	w.b = st32(w.b, spEnd)
	w.get(la)
	w.i32(spRecorded)
	w.b = st32(w.b, spFlags)
	w.end()
	// pfReport: the recorded end is the answer.
	w.get(le)
	w.i32(pfReport)
	w.op(0x71) // i32.and
	w.ifThen()
	w.get(lout)
	w.aLoad(la, spEnd)
	w.b = st32(w.b, 0)
	complete(1)
	w.end()
	// pfNoMatch: no continuation can match.
	w.get(le)
	w.i32(pfNoMatch)
	w.op(0x71)
	w.ifThen()
	complete(0)
	w.end()
	w.end() // an action
	w.get(le)
	w.i32(pfRowMask)
	w.op(0x71) // row = e & mask
	w.set(lrow)
	w.get(lp)
	w.i32(1)
	w.op(0x6A)
	w.set(lp)
	w.br(byByte)
	w.end()
	w.end()
	// Save the row and the next position; the keep count to out.
	w.get(la)
	w.get(lrow)
	w.b = st32(w.b, spRow)
	w.get(la)
	w.aLoad(la, spPos)
	w.get(llen)
	w.op(0x6A)
	w.b = st32(w.b, spPos)
	w.get(lout)
	w.aLoad(la, spPos)
	w.aLoad(la, spEnd)
	w.op(0x6B) // pos − end
	w.i32(0)
	w.aLoad(la, spFlags) // spRecorded, the only flag a scanning stream has
	w.op(0x1B)           // select
	w.b = st32(w.b, 0)
	w.b = i64c(w.b, 0)
	return w.endBody()
}

// finishBody: (a, out) → i64.
func (m *streamPrefixEmit) finishBody(tableMemIdx int) []byte {
	const la, lout = 0, 1
	w := newWbuf(2)
	var lfl, lk uint32
	w.i32s(&lfl, &lk)
	w.aLoad(la, spFlags)
	w.tee(lfl)
	w.i32(smFinished)
	w.op(0x71)
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamFinished, 0))
	w.op(0x0F)
	w.end()
	w.get(la)
	w.i32(smFinished | smComplete)
	w.b = st32(w.b, spFlags)
	// Complete before the end: answered (or not) by a push already.
	w.get(lfl)
	w.i32(smComplete)
	w.op(0x71)
	w.ifThen()
	w.b = i64c(w.b, 0)
	w.op(0x0F)
	w.end()
	w.aLoad(la, spRow)
	w.i32(m.rowBytes)
	w.op(0x6E) // i32.div_u: the row's state
	w.b = appendTableLoad8uAt(w.b, m.eofOff, tableMemIdx)
	w.tee(lk)
	w.op(0x45) // i32.eqz — no match
	w.ifThen()
	w.b = i64c(w.b, 0)
	w.op(0x0F)
	w.end()
	// The answer: the end of the input (pfEOFHit) or the recorded end.
	w.get(lout)
	w.aLoad(la, spPos)
	w.aLoad(la, spEnd)
	w.get(lk)
	w.i32(pfEOFHit)
	w.op(0x46, 0x1B) // i32.eq; select
	w.b = st32(w.b, 0)
	w.b = i64c(w.b, 1)
	return w.endBody()
}

// rebaseBody: (a, y) → i32. The floor is the keep count while an end waits
// for its decision; the end moves with the origin.
func (m *streamPrefixEmit) rebaseBody() []byte {
	const la, ly = 0, 1
	w := newWbuf(2)
	w.aLoad(la, spFlags)
	w.i32(spRecorded | smComplete)
	w.op(0x71)
	w.i32(spRecorded)
	w.op(0x46) // i32.eq — an end waits
	w.ifThen()
	w.get(ly)
	w.aLoad(la, spPos)
	w.aLoad(la, spEnd)
	w.op(0x6B, 0x49) // y <u pos − end
	w.ifThen()
	w.i32(abi.StreamBelowFloor)
	w.op(0x0F)
	w.end()
	// end = end − pos + y
	w.get(la)
	w.aLoad(la, spEnd)
	w.aLoad(la, spPos)
	w.op(0x6B)
	w.get(ly)
	w.op(0x6A)
	w.b = st32(w.b, spEnd)
	w.end()
	w.get(la)
	w.get(ly)
	w.b = st32(w.b, spPos)
	w.i32(0)
	return w.endBody()
}

// addStreamPrefix gives p re's streaming match_prefix match_func, its tables
// laid out after p's, and records it in rep's open pattern.
func (p *compiledPattern) addStreamPrefix(re config.PatternEntry, pg resolvedProg, rep *Reporter) error {
	m, seg, end, err := buildStreamPrefixEmit(re, pg, (p.tableEnd+3)&^3)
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
			Automaton: "anchored, prefix (match_prefix)", States: len(m.auto.states), Classes: m.auto.nclass(),
			StateBytes: sz.StateBytes, OutBytes: sz.OutBytes})
	}
	return nil
}
