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
	b := []byte{0x00}
	b = append(b, 0x20, 0x01)
	b = i32Const(b, spBlockBytes)
	b = append(b, 0x49, 0x04, 0x40) // i32.lt_u; if
	b = i32Const(b, abi.StreamBlockTooSmall)
	b = append(b, 0x0F, 0x0B)
	flags := int32(0)
	if m.startDead {
		flags = smComplete
	}
	for _, f := range [][2]int32{{spRow, m.start}, {spPos, 0}, {spFlags, flags}, {spEnd, 0}} {
		b = append(b, 0x20, 0x00)
		b = i32Const(b, f[1])
		b = smStore(b, uint32(f[0])) //nolint:gosec // a small offset
	}
	b = i32Const(b, 0)
	return append(b, 0x0B)
}

// pushBody: (a, ptr, len, out) → i64.
func (m *streamPrefixEmit) pushBody(tableMemIdx int) []byte {
	const (
		la, lptr, llen, lout = 0, 1, 2, 3
		lrow, lp, lend, le   = 4, 5, 6, 7
	)
	b := []byte{0x01, 0x04, 0x7F} // 4 i32 locals
	// Finished → StreamFinished; complete → COMPLETE, nothing scanned.
	b = append(b, 0x20, la)
	b = smLoad(b, spFlags)
	b = i32Const(b, smComplete|smFinished)
	b = append(b, 0x71, 0x04, 0x40) // i32.and; if
	b = append(b, 0x20, la)
	b = smLoad(b, spFlags)
	b = i32Const(b, smFinished)
	b = append(b, 0x71, 0x04, 0x40)
	b = i64Const(b, streamStatus(abi.StreamFinished, 0))
	b = append(b, 0x0F, 0x0B)
	b = i64Const(b, streamStatus(abi.StreamComplete, 0))
	b = append(b, 0x0F, 0x0B)
	// pos + len past 2^32 - 1 → StreamPositionOverflow, nothing taken.
	b = append(b, 0x20, la)
	b = append(b, 0x35, 0x02) // i64.load32_u align=2
	b = utils.AppendULEB128(b, spPos)
	b = append(b, 0x20, llen, 0xAD, 0x7C) // i64.extend_i32_u; i64.add
	b = i64Const(b, 0xFFFFFFFF)
	b = append(b, 0x56, 0x04, 0x40) // i64.gt_u; if
	b = i64Const(b, streamStatus(abi.StreamPositionOverflow, 0))
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = smLoad(b, spRow)
	b = append(b, 0x21, lrow)
	b = append(b, 0x20, lptr, 0x21, lp)
	b = append(b, 0x20, lptr, 0x20, llen, 0x6A, 0x21, lend)
	// complete: the flags COMPLETE, the answers n.
	complete := func(b []byte, n uint32) []byte {
		b = append(b, 0x20, la)
		b = i32Const(b, smComplete)
		b = smStore(b, spFlags)
		b = i64Const(b, streamStatus(abi.StreamComplete, n))
		return append(b, 0x0F)
	}
	b = append(b, 0x02, 0x40, 0x03, 0x40) // block $done; loop $L
	b = append(b, 0x20, lp, 0x20, lend, 0x46, 0x0D, 0x01)
	// e = trans[row + cmap[*p]]
	b = append(b, 0x20, lrow)
	b = append(b, 0x20, lp, 0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	b = appendTableLoad8uAt(b, m.cmapOff, tableMemIdx)
	if !m.cm4 {
		b = i32Const(b, 2)
		b = append(b, 0x74) // i32.shl
	}
	b = append(b, 0x6A)
	b = appendTableLoad32(b, tableMemIdx, uint32(m.transOff)) //nolint:gosec // a table address
	b = append(b, 0x22, le)                                   // local.tee e
	b = i32Const(b, pfNoMatch)
	b = append(b, 0x4F, 0x04, 0x40) // i32.ge_u; if — an action
	// pfRec (the sign bit): the end is this byte's position.
	b = append(b, 0x20, le)
	b = i32Const(b, 0)
	b = append(b, 0x48, 0x04, 0x40) // i32.lt_s; if
	b = append(b, 0x20, la, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x20, lp, 0x20, lptr, 0x6B, 0x6A) // pos + (p − ptr)
	b = smStore(b, spEnd)
	b = append(b, 0x20, la)
	b = i32Const(b, spRecorded)
	b = smStore(b, spFlags)
	b = append(b, 0x0B)
	// pfReport: the recorded end is the answer.
	b = append(b, 0x20, le)
	b = i32Const(b, pfReport)
	b = append(b, 0x71, 0x04, 0x40) // i32.and; if
	b = append(b, 0x20, lout, 0x20, la)
	b = smLoad(b, spEnd)
	b = smStore(b, 0)
	b = complete(b, 1)
	b = append(b, 0x0B)
	// pfNoMatch: no continuation can match.
	b = append(b, 0x20, le)
	b = i32Const(b, pfNoMatch)
	b = append(b, 0x71, 0x04, 0x40)
	b = complete(b, 0)
	b = append(b, 0x0B)
	b = append(b, 0x0B) // end an action
	b = append(b, 0x20, le)
	b = i32Const(b, pfRowMask)
	b = append(b, 0x71, 0x21, lrow) // row = e & mask
	b = append(b, 0x20, lp)
	b = i32Const(b, 1)
	b = append(b, 0x6A, 0x21, lp)
	b = append(b, 0x0C, 0x00) // br $L
	b = append(b, 0x0B, 0x0B) // end loop; end block
	// Save the row and the next position; the keep count to out.
	b = append(b, 0x20, la, 0x20, lrow)
	b = smStore(b, spRow)
	b = append(b, 0x20, la, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x20, llen, 0x6A)
	b = smStore(b, spPos)
	b = append(b, 0x20, lout)
	b = append(b, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x20, la)
	b = smLoad(b, spEnd)
	b = append(b, 0x6B) // pos − end
	b = i32Const(b, 0)
	b = append(b, 0x20, la)
	b = smLoad(b, spFlags) // spRecorded, the only flag a scanning stream has
	b = append(b, 0x1B)    // select
	b = smStore(b, 0)
	b = i64Const(b, 0)
	return append(b, 0x0B)
}

// finishBody: (a, out) → i64.
func (m *streamPrefixEmit) finishBody(tableMemIdx int) []byte {
	const la, lout, lfl, lk = 0, 1, 2, 3
	b := []byte{0x01, 0x02, 0x7F}
	b = append(b, 0x20, la)
	b = smLoad(b, spFlags)
	b = append(b, 0x22, lfl)
	b = i32Const(b, smFinished)
	b = append(b, 0x71, 0x04, 0x40)
	b = i64Const(b, streamStatus(abi.StreamFinished, 0))
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = i32Const(b, smFinished|smComplete)
	b = smStore(b, spFlags)
	// Complete before the end: answered (or not) by a push already.
	b = append(b, 0x20, lfl)
	b = i32Const(b, smComplete)
	b = append(b, 0x71, 0x04, 0x40)
	b = i64Const(b, 0)
	b = append(b, 0x0F, 0x0B)
	b = append(b, 0x20, la)
	b = smLoad(b, spRow)
	b = i32Const(b, m.rowBytes)
	b = append(b, 0x6E) // i32.div_u: the row's state
	b = appendTableLoad8uAt(b, m.eofOff, tableMemIdx)
	b = append(b, 0x22, lk, 0x45, 0x04, 0x40) // tee k; i32.eqz; if — no match
	b = i64Const(b, 0)
	b = append(b, 0x0F, 0x0B)
	// The answer: the end of the input (pfEOFHit) or the recorded end.
	b = append(b, 0x20, lout, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x20, la)
	b = smLoad(b, spEnd)
	b = append(b, 0x20, lk)
	b = i32Const(b, pfEOFHit)
	b = append(b, 0x46, 0x1B) // i32.eq; select
	b = smStore(b, 0)
	b = i64Const(b, 1)
	return append(b, 0x0B)
}

// rebaseBody: (a, y) → i32. The floor is the keep count while an end waits
// for its decision; the end moves with the origin.
func (m *streamPrefixEmit) rebaseBody() []byte {
	const la, ly = 0, 1
	b := []byte{0x00}
	b = append(b, 0x20, la)
	b = smLoad(b, spFlags)
	b = i32Const(b, spRecorded|smComplete)
	b = append(b, 0x71)
	b = i32Const(b, spRecorded)
	b = append(b, 0x46, 0x04, 0x40) // i32.eq; if — an end waits
	b = append(b, 0x20, ly, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x20, la)
	b = smLoad(b, spEnd)
	b = append(b, 0x6B, 0x49, 0x04, 0x40) // y <u pos − end: if
	b = i32Const(b, abi.StreamBelowFloor)
	b = append(b, 0x0F, 0x0B)
	// end = end − pos + y
	b = append(b, 0x20, la, 0x20, la)
	b = smLoad(b, spEnd)
	b = append(b, 0x20, la)
	b = smLoad(b, spPos)
	b = append(b, 0x6B, 0x20, ly, 0x6A)
	b = smStore(b, spEnd)
	b = append(b, 0x0B)
	b = append(b, 0x20, la, 0x20, ly)
	b = smStore(b, spPos)
	b = i32Const(b, 0)
	return append(b, 0x0B)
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
