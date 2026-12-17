package compile

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// An OVERLAPPING set's streaming FIND (`overlapping: true` with
// `streaming:`), in WASM: the set's find stream (stream_set_find.go) with ONE
// automaton of a third kind beside its products and side members.
//
// Overlapping find reports, for every start position and every member, the
// member's leftmost-first match from that position (its anchored match, the
// real bytes before the position as its left context). A stream reads each
// byte once, so every start still undecided is carried forward:
//
//   - each member has its ANCHORED automaton with one start state per kind of
//     the byte before the start (buildStreamOverlap: states 0 … 3);
//   - a start is a NODE of 16 bytes in the notes buffer N; the starts of one
//     member in one automaton state form a GROUP, and they share their future,
//     so a byte steps a group, not a start: the work per byte is bounded by
//     the live states, not by the starts;
//   - a group holds BUCKETS, the starts that recorded the same match end: a
//     record collapses a group's buckets into one, a decision reports every
//     start of every bucket (an emit QUEUE drained into the results buffer,
//     resumed across calls), a dead state frees them;
//   - two groups that step into one state merge (a per-state stamp).
//
// N grows on demand (WANT NOTES, the stub copies the old nodes); a stream that
// needs more than NotesMax — unbounded_buffer, when a member can keep starts
// alive for ever — answers abi.StreamPendingStartsCap. Results come as soon as
// they are decided, in no particular order. Nothing is re-read, so the module
// needs no byte behind the read position; the keep count is the oldest
// undecided start's age.
//
// Positions in N are INTERNAL (the stream's own count, never rebased): a
// reported position is internal + delta, and rebase moves delta only — it is
// not handed N.
//
// UNICODE MODE. No match starts inside a character. A lowered program never
// consumes a continuation byte first, so a start there could only give an
// empty match; where some member can match empty before a continuation byte
// (the LATE members) a UTF-8 decoder decides which positions are inside a
// valid sequence, and a broken sequence's continuation bytes — positions held
// pending, up to two — get those members' empty matches once it breaks.

// The overlap automaton's block, after the set's header.
const (
	ovPos    = 0  // the read position (reported)
	ovEnd    = 4  // the position of the next byte pushed
	ovILen   = 8  // the bytes I holds
	ovFlags  = 12 // sfbFinish | sfbDone | sfbRebase
	ovFatal  = 16
	ovKind   = 20 // the kind of the byte before the read position
	ovDelta  = 24 // reported − internal
	ovU      = 28 // the UTF-8 decoder's state
	ovPendS  = 32 // the first pending position (internal)
	ovPendN  = 36 // pending positions, 0 … 2
	ovLive   = 40 // live nodes
	ovHW     = 44 // the next node never used
	ovFree   = 48 // the free list, 0 empty
	ovStamp  = 52
	ovNAct   = 56 // members with groups
	ovQH     = 60 // the emit queue's head and tail
	ovQT     = 64
	ovEOFd   = 68 // the end of the input is processed
	ovHeader = 72
)

// A member's table entry: the next state, or the flags.
const (
	ovREC  = 1 << 31 // record the match ending before this byte
	ovFIN  = 1 << 30 // decided: report
	ovDEAD = 1 << 29 // no match any more: drop
	ovNext = 1<<29 - 1
)

// A node in N, a group in the block, a member's descriptor in the tables.
const (
	onStart = 0
	onNext  = 4 // the next node of its bucket's circular list
	onEnd   = 8 // a bucket's end: valid in its HANDLE, the list's last node
	onNB    = 12
	ogState = 0
	ogFirst = 4 // the first bucket's handle
	ogLast  = 8
	ogMin   = 12 // the oldest start (internal)
	odID    = 0
	odCmap  = 4  // class × 4 per byte, u16
	odTrans = 8  // state × row + class × 4 → entry
	odRow   = 12 // a row's bytes
	odEOF   = 16 // a byte per state: 0 drop, 1 report, 2 report ending at the end
	odGrp   = 20 // its groups, in the block
	odStm   = 24 // its stamps, in the block
	odCnt   = 28 // its group count, in the block
)

// sfOverlapEmit is an overlapping set find's automaton.
type sfOverlapEmit struct {
	autos   []*streamAuto
	ids     []uint32
	labels  []string
	dec     bool  // the decoder (Unicode mode, late members)
	late    []int // members with an empty match before a continuation byte
	bounded []int // per member: the most bytes a start stays undecided; -1 unbounded
	notes   int64 // NotesMax
	// Tables (table memory).
	kindOff, canOff, decOff, descOff, listOff, rowOff, lateOff int32
	can                                                        []byte // the idle skip's stop bytes
	pair                                                       []byte // the bytes after one of can a start lives on
	simd, pairProbe                                            bool
	maxList                                                    int
	// Block (relative to its base).
	actOff, cntOff, qOff, stmOff, stmBytes uint32
	qCap                                   int
	blk                                    int
}

func (o *sfOverlapEmit) blockBytes() int { return o.blk }

// overlapReach is how long a start of d stays undecided: the longest path
// over live states from a start state, in bytes; unbounded when a cycle of
// live states is reachable.
func overlapReach(d *streamAuto) (longest int, unbounded bool) {
	n, nc := len(d.states), d.nclass()
	color := make([]int8, n)
	depth := make([]int, n)
	var visit func(s int) bool
	visit = func(s int) bool {
		color[s] = 1
		best := 0
		for cl := 0; cl < nc; cl++ {
			to := int(d.trans[s*nc+cl])
			if to == d.final || d.dead[to] {
				continue
			}
			switch color[to] {
			case 1:
				return false
			case 0:
				if !visit(to) {
					return false
				}
			}
			best = max(best, depth[to]+1)
		}
		depth[s] = best
		color[s] = 2
		return true
	}
	for s := 0; s < 4; s++ {
		if color[s] == 0 && !visit(s) {
			return 0, true
		}
		longest = max(longest, depth[s])
	}
	return longest, false
}

// ovEntry is d's table entry for state s, class cl.
func ovEntry(d *streamAuto, s, cl int, row int) uint32 {
	i := s*d.nclass() + cl
	to := int(d.trans[i])
	v := uint32(0)
	if d.actions[d.act[i]].rec != sfNoRec {
		v |= ovREC
	}
	switch {
	case to == d.final:
		v |= ovFIN
	case d.dead[to]:
		v |= ovDEAD
	default:
		v |= uint32(to) //nolint:gosec // under 2^16
	}
	_ = row
	return v
}

// ovStarts reports whether a start of d in state ctx does anything on byte
// c: records, or lives on.
func ovStarts(d *streamAuto, ctx int, c int) bool {
	e := ovEntry(d, ctx, int(d.classOf[c]), 0)
	return e&ovREC != 0 || e&ovDEAD == 0
}

// buildOverlapEmit lays out the overlapping find of the member automata
// autos (labels name them) from tableBase: the emit, its tables' bytes (from
// tableBase), and one past them.
func buildOverlapEmit(autos []*streamAuto, ids []uint32, labels []string, owner string, st config.StreamingConfig, tableBase int32) (*sfOverlapEmit, []byte, int32, error) {
	nm := len(autos)
	o := &sfOverlapEmit{autos: autos, ids: ids, labels: labels}
	// How long starts live; the members that can keep them for ever.
	var unb []string
	sumLive := 0
	for m, d := range autos {
		for ctx := range 4 {
			for c := range 256 {
				i := ctx*d.nclass() + int(d.classOf[c])
				if a := d.actions[d.act[i]]; a.rej || a.recEmpty {
					return nil, nil, 0, fmt.Errorf("%s: member %s: an overlapping streaming find cannot take its automaton (an internal limit); turn streaming off for it", owner, labels[m])
				}
			}
		}
		l, u := overlapReach(d)
		if u {
			unb = append(unb, labels[m])
			o.bounded = append(o.bounded, -1)
			continue
		}
		o.bounded = append(o.bounded, l)
		sumLive += l + 2
	}
	// Unicode mode: the late members.
	if autos[0].unicode {
		for m, d := range autos {
			any, all := false, true
			for c := 0x80; c < 0xC0; c++ {
				e := ovEntry(d, int(skOther), int(d.classOf[c]), 0)
				if ovStarts(d, int(skOther), c) {
					any = true
				}
				if e != ovREC|ovFIN {
					all = false
				}
			}
			if any && !all {
				return nil, nil, 0, fmt.Errorf("%s: member %s: an overlapping streaming find cannot take its automaton (an internal limit); turn streaming off for it", owner, labels[m])
			}
			if any {
				o.late = append(o.late, m)
			}
		}
		o.dec = len(o.late) > 0
	}
	minNotes := int64(16 * (2 + 2*nm + 2*len(o.late)))
	if len(unb) > 0 {
		if !st.UnboundedBuffer.IsSet() {
			return nil, nil, 0, fmt.Errorf("%s: an OVERLAPPING streaming find keeps every match start not yet decided, and %s can keep an unbounded number of them "+
				"(each takes 16 bytes until its match is decided); add streaming: {unbounded_buffer: %s} to this set (the most bytes those starts may take: "+
				"a stream that needs more fails), or turn streaming off for it", owner, memberList(unb), config.UnboundedBufferHint)
		}
		o.notes = int64(min(st.UnboundedBuffer.Bytes(), 1<<31-16)) &^ 15 //nolint:gosec // capped
		if o.notes < minNotes {
			return nil, nil, 0, fmt.Errorf("%s: streaming: {unbounded_buffer: %s} is below the %d bytes an OVERLAPPING streaming find of it needs "+
				"(the starts one byte can add, 16 bytes each); raise unbounded_buffer to at least %d", owner, st.UnboundedBuffer, minNotes, minNotes)
		}
	} else {
		o.notes = int64(16 * (2 + sumLive + 2*nm + 2*len(o.late)))
	}

	// Tables.
	var data []byte
	at := func() int32 { return tableBase + int32(len(data)) } //nolint:gosec // a table size
	align := func() {
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
	}
	o.kindOff = at()
	for c := range 256 {
		data = append(data, byte(streamKind(c)))
	}
	var can [256]bool
	for _, d := range autos {
		for ctx := range 4 {
			for c := range 256 {
				if ovStarts(d, ctx, c) {
					can[c] = true
				}
			}
		}
	}
	if o.dec {
		for c := 0x80; c < 0x100; c++ {
			can[c] = true
		}
	}
	o.canOff = at()
	for c := range 256 {
		if can[c] {
			data = append(data, 1)
		} else {
			data = append(data, 0)
		}
	}
	o.can = setBytes(&can)
	o.simd = len(o.can) > 0 && len(o.can) < 256 && shuftiBeatsScalar(o.can)
	if o.dec {
		o.decOff = at()
		for u := range u8State(8) {
			for c := range 256 {
				nu, brk, done := u8Step(u, c)
				v := byte(nu)
				if u != u8None && brk {
					v |= 1 << 4
				}
				if u != u8None && done {
					v |= 1 << 5
				}
				data = append(data, v)
			}
		}
	}
	// Each member's class map, entries, end-of-input actions.
	type mt struct{ cmap, trans, eof int32 }
	mts := make([]mt, nm)
	nsTotal := 0
	for m, d := range autos {
		align()
		nc, ns := d.nclass(), len(d.states)
		nsTotal += ns
		mts[m].cmap = at()
		for c := range 256 {
			data = binary.LittleEndian.AppendUint16(data, uint16(d.classOf[c])*4)
		}
		mts[m].trans = at()
		for s := range ns {
			for cl := range nc {
				data = binary.LittleEndian.AppendUint32(data, ovEntry(d, s, cl, 0))
			}
		}
		mts[m].eof = at()
		for s := range ns {
			k := byte(0)
			switch d.eof[s].kind {
			case sfEOFRecorded:
				k = 1
			case sfEOFHit:
				k = 2
			}
			data = append(data, k)
		}
	}
	// The block.
	off := uint32(ovHeader)
	o.actOff = off
	off += uint32(4 * nm) //nolint:gosec // a member count
	o.cntOff = off
	off += uint32(4 * nm) //nolint:gosec // a member count
	o.qCap = nsTotal + 2*nm + 2*len(o.late) + 1
	o.qOff = off
	off += uint32(8 * o.qCap) //nolint:gosec // a small size
	o.stmOff = off
	o.stmBytes = uint32(8 * nsTotal) //nolint:gosec // a small size
	off += o.stmBytes
	stm := o.stmOff
	align()
	o.descOff = at()
	for m, d := range autos {
		ns := len(d.states)
		for _, v := range []uint32{ids[m], uint32(mts[m].cmap), uint32(mts[m].trans), uint32(4 * d.nclass()), uint32(mts[m].eof), //nolint:gosec // table addresses
			off, stm, o.cntOff + uint32(4*m)} { //nolint:gosec // a small offset
			data = binary.LittleEndian.AppendUint32(data, v)
		}
		off += uint32(16 * (ns + 1)) //nolint:gosec // a small size
		stm += uint32(8 * ns)        //nolint:gosec // a small size
	}
	o.blk = int((off + 7) &^ 7)
	// The start lists. A list is the count, then the members; equal lists are
	// one.
	pool := map[string]int32{}
	listAt := func(ms []uint32) int32 {
		key := fmt.Sprint(ms)
		a, ok := pool[key]
		if !ok {
			a = at()
			pool[key] = a
			data = binary.LittleEndian.AppendUint32(data, uint32(len(ms))) //nolint:gosec // a member count
			for _, m := range ms {
				data = binary.LittleEndian.AppendUint32(data, m)
			}
		}
		o.maxList = max(o.maxList, len(ms))
		return a
	}
	// At the end of the input, by kind: the members matching empty there.
	o.listOff = at()
	data = append(data, make([]byte, 4*4)...)
	for ctx := range 4 {
		var ms []uint32
		for m, d := range autos {
			if d.eof[ctx].kind == sfEOFHit {
				ms = append(ms, uint32(m)) //nolint:gosec // a member index
			}
		}
		a := listAt(ms)
		binary.LittleEndian.PutUint32(data[int(o.listOff-tableBase)+4*ctx:], uint32(a)) //nolint:gosec // a table address
	}
	// At a byte, by (kind, byte): a ROW of lists by what follows — the next
	// byte (0 … 255), the end of the input (256), or nothing pushed yet (257,
	// every member that starts). A start that only lives on to die at the
	// next byte, recording nothing, does nothing a caller can see, so it is
	// not opened: most first bytes (a space, a common letter) begin no match.
	o.rowOff = at()
	data = append(data, make([]byte, 4*4*256)...)
	rows := map[string]int32{}
	var pair [256]bool
	type startSig struct {
		m      int
		forced bool // records or decides on its first byte
		s1     int  // else the state after it
	}
	for ctx := range 4 {
		for c := range 256 {
			var sig []startSig
			for m, d := range autos {
				if !ovStarts(d, ctx, c) {
					continue
				}
				e1 := ovEntry(d, ctx, int(d.classOf[c]), 0)
				if e1&(ovREC|ovFIN) != 0 {
					sig = append(sig, startSig{m: m, forced: true})
				} else {
					sig = append(sig, startSig{m: m, s1: int(e1 & ovNext)})
				}
			}
			var cols [258][]uint32
			for c2 := range 256 {
				for _, g := range sig {
					d := autos[g.m]
					if g.forced || ovEntry(d, g.s1, int(d.classOf[c2]), 0) != ovDEAD {
						cols[c2] = append(cols[c2], uint32(g.m)) //nolint:gosec // a member index
					}
				}
				if len(cols[c2]) > 0 && can[c] {
					pair[c2] = true
				}
			}
			for _, g := range sig {
				if g.forced || autos[g.m].eof[g.s1].kind != sfEOFNone {
					cols[256] = append(cols[256], uint32(g.m)) //nolint:gosec // a member index
				}
				cols[257] = append(cols[257], uint32(g.m)) //nolint:gosec // a member index
			}
			key := fmt.Sprint(cols)
			ra, ok := rows[key]
			if !ok {
				var addrs [258]int32
				for i := range cols {
					addrs[i] = listAt(cols[i])
				}
				ra = at()
				rows[key] = ra
				for _, a := range addrs {
					data = binary.LittleEndian.AppendUint32(data, uint32(a)) //nolint:gosec // a table address
				}
			}
			binary.LittleEndian.PutUint32(data[int(o.rowOff-tableBase)+4*(ctx*256+c):], uint32(ra)) //nolint:gosec // a table address
		}
	}
	o.pair = setBytes(&pair)
	// The idle skip also tests the byte after a stop byte where that leaves
	// few stops: a stop byte common in text, followed by a byte no start
	// lives on, is passed by the probe.
	o.pairProbe = o.simd && !o.dec && len(o.pair) < 256 && shuftiBeatsScalar(o.pair)
	o.lateOff = at()
	data = binary.LittleEndian.AppendUint32(data, uint32(len(o.late))) //nolint:gosec // a member count
	for _, m := range o.late {
		data = binary.LittleEndian.AppendUint32(data, uint32(m)) //nolint:gosec // a member index
	}
	return o, data, at(), nil
}

// memberList names members in a message.
func memberList(ls []string) string {
	if len(ls) == 1 {
		return "member " + ls[0]
	}
	return "members " + strings.Join(ls, ", ")
}

// ── The six functions ──────────────────────────────────────────────────────

// openBody: (a, a_size) → i32.
func (o *sfOverlapEmit) openBody() []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(int32(o.blk)) //nolint:gosec // a small block
	w.op(0x49)
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	w.get(0)
	w.i32(0)
	w.i32(ovHeader)
	w.op(0xFC, 0x0B, 0x00) // memory.fill: the header
	for _, x := range [][2]int32{{ovFlags, sfbRebase}, {ovHW, 1}, {ovStamp, 1}} {
		w.get(0)
		w.i32(x[1])
		w.b = st32(w.b, x[0])
	}
	// The group counts and the stamps.
	for _, r := range [][2]uint32{{o.cntOff, uint32(4 * len(o.autos))}, {o.stmOff, o.stmBytes}} { //nolint:gosec // a member count
		w.get(0)
		w.i32(int32(r[0])) //nolint:gosec // a small offset
		w.op(0x6A)
		w.i32(0)
		w.i32(int32(r[1])) //nolint:gosec // a small size
		w.op(0xFC, 0x0B, 0x00)
	}
	w.i32(0)
	return w.endBody()
}

// discardableBody: (a) → i32. Nothing behind the read position is needed.
func (o *sfOverlapEmit) discardableBody() []byte {
	w := newWbuf(1)
	w.aLoad(0, ovFatal)
	w.aLoad(0, ovFlags)
	w.i32(sfbDone)
	w.op(0x71, 0x72)
	w.ifThen()
	w.aLoad(0, ovILen)
	w.op(0x0F)
	w.end()
	w.aLoad(0, ovPos)
	w.aLoad(0, ovEnd)
	w.op(0x6B)
	w.aLoad(0, ovILen)
	w.op(0x6A)
	return w.endBody()
}

// pushBody: (a, dropped, written) → i32.
func (o *sfOverlapEmit) pushBody() []byte {
	const la, ldrop, lwr = 0, 1, 2
	w := newWbuf(3)
	lfl := w.i32L()
	w.get(la)
	w.aLoad(la, ovILen)
	w.get(ldrop)
	w.op(0x6B)
	w.b = st32(w.b, ovILen)
	w.aLoad(la, ovFatal)
	w.ifThen()
	w.aLoad(la, ovFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(la, ovFlags)
	w.tee(lfl)
	w.i32(sfbFinish)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamFinished)
	w.op(0x0F)
	w.end()
	w.get(lfl)
	w.i32(sfbDone)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamComplete)
	w.op(0x0F)
	w.end()
	w.get(la)
	w.op(0x35, 0x02, ovEnd) // i64.load32_u
	w.get(lwr)
	w.op(0xAD, 0x7C)
	w.b = i64c(w.b, 0xFFFFFFFF)
	w.op(0x56)
	w.ifThen()
	w.i32(abi.StreamPositionOverflow)
	w.op(0x0F)
	w.end()
	w.get(lwr)
	w.ifThen()
	for _, off := range []uint32{ovILen, ovEnd} {
		w.get(la)
		w.aLoad(la, off)
		w.get(lwr)
		w.op(0x6A)
		w.b = st32(w.b, off)
	}
	w.get(la)
	w.get(lfl)
	w.i32(^int32(sfbRebase))
	w.op(0x71)
	w.b = st32(w.b, ovFlags)
	w.end()
	w.i32(0)
	return w.endBody()
}

// finishBody: (a) → i32.
func (o *sfOverlapEmit) finishBody() []byte {
	w := newWbuf(1)
	w.aLoad(0, ovFatal)
	w.ifThen()
	w.aLoad(0, ovFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(0, ovFlags)
	w.i32(sfbFinish)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamFinished)
	w.op(0x0F)
	w.end()
	w.get(0)
	w.aLoad(0, ovFlags)
	w.i32(sfbFinish)
	w.op(0x72)
	w.b = st32(w.b, ovFlags)
	w.i32(0)
	return w.endBody()
}

// keep leaves the keep count in lk: the oldest undecided start's age at the
// internal position in lip. lt1 … lt4 are scratch.
func (o *sfOverlapEmit) keep(w *wbuf, memIdx int, la, lip, lk, lt1, lt2, lt3, lt4 uint32) {
	w.i32(0)
	w.set(lk)
	if o.dec {
		w.aLoad(la, ovPendN)
		w.ifThen()
		w.get(lip)
		w.aLoad(la, ovPendS)
		w.op(0x6B)
		w.set(lk)
		w.end()
	}
	// Every active member's groups (lt1 the member's slot, lt2 its groups,
	// lt3 the count left, lt4 an age).
	w.i32(0)
	w.set(lt1)
	ms := w.block()
	ml := w.loop()
	w.get(lt1)
	w.aLoad(la, ovNAct)
	w.i32(2)
	w.op(0x74)
	w.op(0x4F) // ge_u
	w.brIf(ms)
	w.get(la)
	w.get(lt1)
	w.op(0x6A)
	w.b = ld32(w.b, o.actOff)
	w.i32(32)
	w.op(0x6C)
	w.tee(lt2)
	w.tLoad32(memIdx, o.descOff+odCnt)
	w.get(la)
	w.op(0x6A)
	w.b = ld32(w.b, 0)
	w.set(lt3)
	w.get(lt2)
	w.tLoad32(memIdx, o.descOff+odGrp)
	w.get(la)
	w.op(0x6A)
	w.set(lt2)
	gs := w.block()
	gl := w.loop()
	w.get(lt3)
	w.op(0x45)
	w.brIf(gs)
	w.get(lip)
	w.get(lt2)
	w.b = ld32(w.b, ogMin)
	w.op(0x6B)
	w.tee(lt4)
	w.get(lk)
	w.op(0x4B) // gt_u
	w.ifThen()
	w.get(lt4)
	w.set(lk)
	w.end()
	w.get(lt2)
	w.i32(16)
	w.op(0x6A)
	w.set(lt2)
	w.get(lt3)
	w.i32(1)
	w.op(0x6B)
	w.set(lt3)
	w.br(gl)
	w.end()
	w.end()
	w.get(lt1)
	w.i32(4)
	w.op(0x6A)
	w.set(lt1)
	w.br(ml)
	w.end()
	w.end()
}

// rebaseBody: (a, y, apply) → i32 (stream_set_find.go's sub convention).
func (o *sfOverlapEmit) rebaseBody(memIdx int) []byte {
	const la, ly, lapply = 0, 1, 2
	w := newWbuf(3)
	var lip, lk, lt1, lt2, lt3, lt4, lsh uint32
	w.i32s(&lip, &lk, &lt1, &lt2, &lt3, &lt4, &lsh)
	w.get(lapply)
	w.op(0x45)
	w.ifThen()
	{
		w.aLoad(la, ovFatal)
		w.ifThen()
		w.aLoad(la, ovFatal)
		w.op(0x0F)
		w.end()
		w.aLoad(la, ovFlags)
		w.i32(sfbRebase)
		w.op(0x71, 0x45)
		w.ifThen()
		w.i32(abi.StreamRebaseNotNow)
		w.op(0x0F)
		w.end()
		w.aLoad(la, ovEnd)
		w.aLoad(la, ovDelta)
		w.op(0x6B)
		w.set(lip)
		o.keep(w, memIdx, la, lip, lk, lt1, lt2, lt3, lt4)
		w.get(lk)
		w.get(ly)
		w.op(0x4B) // keep >u y
		w.ifThen()
		w.i32(abi.StreamBelowFloor)
		w.op(0x0F)
		w.end()
		w.i32(0)
		w.op(0x0F)
	}
	w.end()
	w.aLoad(la, ovEnd)
	w.get(ly)
	w.op(0x6B)
	w.set(lsh)
	for _, off := range []uint32{ovPos, ovEnd, ovDelta} {
		w.get(la)
		w.aLoad(la, off)
		w.get(lsh)
		w.op(0x6B)
		w.b = st32(w.b, off)
	}
	w.i32(0)
	return w.endBody()
}

// ovNextEm is next's emitter.
type ovNextEm struct {
	o      *sfOverlapEmit
	w      *wbuf
	memIdx int
	// The walk's: read pointer, end pointer, internal bias (internal = p +
	// ib), delta, results, the answer, the previous byte's kind, and the
	// node and member bookkeeping kept in locals for the call.
	lP, lPE, lIB, lDelta, lCnt, lRet, lKind, lLive, lHW, lFree, lStamp, lNAct, lQH, lQT uint32
	lC, lIP, lM, lD, lK, lH, lNB, lNx, lT, lT2                                          uint32
	// The step's.
	lCm, lTr, lRow, lGrp, lStm, lCntA, lCls, lN, lI, lWr, lG, lSt, lF, lL, lMn, lE, lAct, lAW, lStart uint32
	v0                                                                                                byte
}

// Next's parameters.
const (
	ovA, ovI, ovNBuf, ovNSize, ovOut, ovCap = 0, 1, 2, 3, 4, 5
)

// node pushes the address of node k (local).
func (x *ovNextEm) node(k uint32) {
	x.w.get(ovNBuf)
	x.w.get(k)
	x.w.i32(4)
	x.w.op(0x74, 0x6A)
}

func (x *ovNextEm) nodeLd(k uint32, field uint32) {
	x.node(k)
	x.w.b = ld32(x.w.b, field)
}

func (x *ovNextEm) nodeSt(k uint32, field uint32, val func()) {
	x.node(k)
	val()
	x.w.b = st32(x.w.b, field)
}

// alloc takes a node into lK (the caller has checked there is one).
func (x *ovNextEm) alloc() {
	w := x.w
	w.get(x.lFree)
	w.ifThen()
	w.get(x.lFree)
	w.set(x.lK)
	x.nodeLd(x.lK, onNext)
	w.set(x.lFree)
	w.els()
	w.get(x.lHW)
	w.tee(x.lK)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lHW)
	w.end()
	w.get(x.lLive)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lLive)
}

// single makes node lK a bucket of its own: start, end and the list.
func (x *ovNextEm) single(start, end func()) {
	x.nodeSt(x.lK, onStart, start)
	x.nodeSt(x.lK, onNext, func() { x.w.get(x.lK) })
	x.nodeSt(x.lK, onEnd, end)
	x.nodeSt(x.lK, onNB, func() { x.w.i32(0) })
}

// enqueue appends (member m, bucket h) to the emit queue.
func (x *ovNextEm) enqueue(m, h uint32) {
	w := x.w
	w.get(ovA)
	w.get(x.lQT)
	w.i32(3)
	w.op(0x74, 0x6A)
	w.tee(x.lT)
	w.get(m)
	w.b = st32(w.b, x.o.qOff)
	w.get(x.lT)
	w.get(h)
	w.b = st32(w.b, x.o.qOff+4)
	w.get(x.lQT)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lQT)
}

// freeBuckets frees every node of the buckets from lF on.
func (x *ovNextEm) freeBuckets() {
	w := x.w
	bs := w.block()
	bl := w.loop()
	w.get(x.lF)
	w.op(0x45)
	w.brIf(bs)
	x.nodeLd(x.lF, onNB)
	w.set(x.lNB)
	x.nodeLd(x.lF, onNext)
	w.set(x.lK)
	nl := w.loop()
	x.nodeLd(x.lK, onNext)
	w.set(x.lNx)
	x.nodeSt(x.lK, onNext, func() { w.get(x.lFree) })
	w.get(x.lK)
	w.set(x.lFree)
	w.get(x.lLive)
	w.i32(1)
	w.op(0x6B)
	w.set(x.lLive)
	w.get(x.lK)
	w.get(x.lF)
	w.op(0x47)
	w.ifThen()
	w.get(x.lNx)
	w.set(x.lK)
	w.br(nl)
	w.end()
	w.end() // nl
	w.get(x.lNB)
	w.set(x.lF)
	w.br(bl)
	w.end()
	w.end()
}

// collapse joins the buckets from lF on into one, its end lIP: lF and lL
// become its handle.
func (x *ovNextEm) collapse() {
	w := x.w
	cs := w.block()
	cl := w.loop()
	x.nodeLd(x.lF, onNB)
	w.tee(x.lNB)
	w.op(0x45)
	w.brIf(cs)
	// Swap the two lists' next-of-handle: one circular list, handle lNB.
	x.nodeLd(x.lF, onNext)
	w.set(x.lT)
	x.nodeSt(x.lF, onNext, func() { x.nodeLd(x.lNB, onNext) })
	x.nodeSt(x.lNB, onNext, func() { w.get(x.lT) })
	w.get(x.lNB)
	w.set(x.lF)
	w.br(cl)
	w.end()
	w.end()
	x.nodeSt(x.lF, onEnd, func() { w.get(x.lIP) })
	w.get(x.lF)
	w.set(x.lL)
}

// member loads member lM's descriptor into the step's locals.
func (x *ovNextEm) member() {
	w, o := x.w, x.o
	w.get(x.lM)
	w.i32(32)
	w.op(0x6C)
	w.set(x.lD)
	ld := func(field int32, l uint32, rel bool) {
		w.get(x.lD)
		w.tLoad32(x.memIdx, o.descOff+field)
		if rel {
			w.get(ovA)
			w.op(0x6A)
		}
		w.set(l)
	}
	ld(odCmap, x.lCm, false)
	ld(odTrans, x.lTr, false)
	ld(odRow, x.lRow, false)
	ld(odGrp, x.lGrp, true)
	ld(odStm, x.lStm, true)
	ld(odCnt, x.lCntA, true)
}

// late adds the late members' empty matches at the pending positions.
func (x *ovNextEm) late() {
	w, o := x.w, x.o
	// lT2: positions left; lIP is saved in lE meanwhile.
	w.get(x.lIP)
	w.set(x.lE)
	w.aLoad(ovA, ovPendS)
	w.set(x.lIP)
	w.aLoad(ovA, ovPendN)
	w.set(x.lT2)
	ps := w.block()
	pl := w.loop()
	w.get(x.lT2)
	w.op(0x45)
	w.brIf(ps)
	for _, m := range o.late {
		w.i32(int32(m)) //nolint:gosec // a member index
		w.set(x.lM)
		x.alloc()
		x.single(func() { w.get(x.lIP) }, func() { w.get(x.lIP) })
		x.enqueue(x.lM, x.lK)
	}
	w.get(x.lIP)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lIP)
	w.get(x.lT2)
	w.i32(1)
	w.op(0x6B)
	w.set(x.lT2)
	w.br(pl)
	w.end()
	w.end()
	w.get(ovA)
	w.i32(0)
	w.b = st32(w.b, ovPendN)
	w.get(x.lE)
	w.set(x.lIP)
}

// fatal stores code and leaves through out.
func (x *ovNextEm) fatal(code int32, out int) {
	w := x.w
	w.get(ovA)
	w.i32(code)
	w.b = st32(w.b, ovFatal)
	w.i32(code)
	w.set(x.lRet)
	w.br(out)
}

// ensure leaves through out unless N has room for lT nodes more: results
// first, then WANT NOTES with the size wanted, or the cap's error.
func (x *ovNextEm) ensure(out int) {
	w, o := x.w, x.o
	// need ≠ 0 and live + need + 1 > the nodes N holds (node 0 is never used).
	w.get(x.lT)
	w.i32(0)
	w.op(0x47) // ne
	w.get(x.lLive)
	w.get(x.lT)
	w.op(0x6A)
	w.i32(1)
	w.op(0x6A)
	w.get(ovNSize)
	w.i32(4)
	w.op(0x76) // shr_u
	w.op(0x4B) // gt_u
	w.op(0x71)
	w.ifThen()
	{
		w.get(x.lCnt)
		w.ifThen()
		w.get(x.lCnt)
		w.set(x.lRet)
		w.br(out)
		w.end()
		// want = (live + need + 1) × 16
		w.get(x.lLive)
		w.get(x.lT)
		w.op(0x6A)
		w.i32(1)
		w.op(0x6A)
		w.i32(4)
		w.op(0x74)
		w.tee(x.lT)
		w.i32(int32(o.notes)) //nolint:gosec // under 2^31
		w.op(0x4B)            // gt_u
		w.ifThen()
		x.fatal(abi.StreamPendingStartsCap, out)
		w.end()
		// max(want, 2 × n_size, 1024), at most NotesMax, a multiple of 16.
		w.get(ovNSize)
		w.i32(1)
		w.op(0x74)
		w.tee(x.lT2)
		w.get(x.lT)
		w.get(x.lT2)
		w.get(x.lT)
		w.op(0x4B)
		w.op(0x1B)
		w.tee(x.lT)
		w.i32(1024)
		w.get(x.lT)
		w.i32(1024)
		w.op(0x4B)
		w.op(0x1B)
		w.tee(x.lT)
		w.i32(int32(o.notes)) //nolint:gosec // under 2^31
		w.get(x.lT)
		w.i32(int32(o.notes)) //nolint:gosec // under 2^31
		w.op(0x49)            // lt_u
		w.op(0x1B)
		w.i32(15)
		w.op(0x6A)
		w.i32(-16)
		w.op(0x71)
		w.set(x.lT)
		w.get(ovOut)
		w.get(x.lT)
		w.b = st32(w.b, 0)
		w.i32(abi.StreamNextWantNotes)
		w.set(x.lRet)
		w.br(out)
	}
	w.end()
}

// listCount leaves the start list for index (pushed by idx) in lT2 and its
// count in lT.
func (x *ovNextEm) listCount(idx func()) {
	w := x.w
	idx()
	w.i32(2)
	w.op(0x74)
	w.tLoad32(x.memIdx, x.o.listOff)
	w.tee(x.lT2)
	w.tLoad32(x.memIdx, 0)
	w.set(x.lT)
}

// rowList leaves in lT2 and lT the start list of byte lC at lP after kind
// lKind: its row's column for the next byte, the end of the input, or —
// nothing pushed after it yet — every member that starts there.
func (x *ovNextEm) rowList() {
	w := x.w
	w.get(x.lKind)
	w.i32(8)
	w.op(0x74)
	w.get(x.lC)
	w.op(0x6A)
	w.i32(2)
	w.op(0x74)
	w.tLoad32(x.memIdx, x.o.rowOff)
	w.get(x.lP)
	w.i32(1)
	w.op(0x6A)
	w.get(x.lPE)
	w.op(0x49) // lt_u
	w.ifResult(0x7F)
	w.get(x.lP)
	w.op(0x2D, 0x00, 0x01) // i32.load8_u offset 1
	w.i32(2)
	w.op(0x74)
	w.els()
	w.i32(4 * 256)
	w.i32(4 * 257)
	w.aLoad(ovA, ovFlags)
	w.i32(sfbFinish)
	w.op(0x71)
	w.op(0x1B) // select
	w.end()
	w.op(0x6A)
	w.tLoad32(x.memIdx, 0)
	w.tee(x.lT2)
	w.tLoad32(x.memIdx, 0)
	w.set(x.lT)
}

// startAll starts every member of the list in lT2 at lIP, in start state
// lKind: a group of its own each, or (atEnd) a bucket decided at once.
func (x *ovNextEm) startAll(atEnd bool) {
	w, o := x.w, x.o
	w.get(x.lT2)
	w.tLoad32(x.memIdx, 0)
	w.set(x.lStart) // the count left
	ss := w.block()
	sl := w.loop()
	w.get(x.lStart)
	w.op(0x45)
	w.brIf(ss)
	w.get(x.lT2)
	w.i32(4)
	w.op(0x6A)
	w.tee(x.lT2)
	w.tLoad32(x.memIdx, 0)
	w.set(x.lM)
	x.alloc()
	if atEnd {
		x.single(func() { w.get(x.lIP) }, func() { w.get(x.lIP) })
		x.enqueue(x.lM, x.lK)
	} else {
		x.single(func() { w.get(x.lIP) }, func() { w.i32(0) })
		// The member's groups: append {kind, k, k, ip}.
		w.get(x.lM)
		w.i32(32)
		w.op(0x6C)
		w.tee(x.lD)
		w.tLoad32(x.memIdx, o.descOff+odCnt)
		w.get(ovA)
		w.op(0x6A)
		w.tee(x.lCntA)
		w.b = ld32(w.b, 0)
		w.tee(x.lN)
		w.op(0x45)
		w.ifThen()
		// Not active yet.
		w.get(ovA)
		w.get(x.lNAct)
		w.i32(2)
		w.op(0x74, 0x6A)
		w.get(x.lM)
		w.b = st32(w.b, o.actOff)
		w.get(x.lNAct)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lNAct)
		w.end()
		w.get(x.lD)
		w.tLoad32(x.memIdx, o.descOff+odGrp)
		w.get(ovA)
		w.op(0x6A)
		w.get(x.lN)
		w.i32(4)
		w.op(0x74, 0x6A)
		w.tee(x.lG)
		w.get(x.lKind)
		w.b = st32(w.b, ogState)
		for _, f := range []uint32{ogFirst, ogLast} {
			w.get(x.lG)
			w.get(x.lK)
			w.b = st32(w.b, f)
		}
		w.get(x.lG)
		w.get(x.lIP)
		w.b = st32(w.b, ogMin)
		w.get(x.lCntA)
		w.get(x.lN)
		w.i32(1)
		w.op(0x6A)
		w.b = st32(w.b, 0)
	}
	w.get(x.lStart)
	w.i32(1)
	w.op(0x6B)
	w.set(x.lStart)
	w.br(sl)
	w.end()
	w.end()
}

// group loads group lI of the member into lG, lSt, lF, lL, lMn.
func (x *ovNextEm) group() {
	w := x.w
	w.get(x.lGrp)
	w.get(x.lI)
	w.i32(4)
	w.op(0x74, 0x6A)
	w.tee(x.lG)
	w.b = ld32(w.b, ogState)
	w.set(x.lSt)
	for _, f := range [][2]uint32{{ogFirst, x.lF}, {ogLast, x.lL}, {ogMin, x.lMn}} {
		w.get(x.lG)
		w.b = ld32(w.b, f[0])
		w.set(f[1])
	}
}

// eachGroup runs body over the member's groups, lI from 0; body branches to
// the label it is given to go on with the next.
func (x *ovNextEm) eachGroup(body func(next int)) {
	w := x.w
	w.i32(0)
	w.set(x.lI)
	gs := w.block()
	gl := w.loop()
	w.get(x.lI)
	w.get(x.lN)
	w.op(0x4F) // ge_u
	w.brIf(gs)
	nx := w.block()
	x.group()
	body(nx)
	w.end()
	w.get(x.lI)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lI)
	w.br(gl)
	w.end()
	w.end()
}

// stepAll steps every active member's groups over byte lC at lIP.
func (x *ovNextEm) stepAll() {
	w, o := x.w, x.o
	// A new stamp; past 2^32 − 1 every stamp is cleared.
	w.get(x.lStamp)
	w.i32(1)
	w.op(0x6A)
	w.tee(x.lStamp)
	w.op(0x45)
	w.ifThen()
	w.get(ovA)
	w.i32(int32(o.stmOff)) //nolint:gosec // a small offset
	w.op(0x6A)
	w.i32(0)
	w.i32(int32(o.stmBytes)) //nolint:gosec // a small size
	w.op(0xFC, 0x0B, 0x00)
	w.i32(1)
	w.set(x.lStamp)
	w.end()
	w.i32(0)
	w.tee(x.lAct)
	w.set(x.lAW)
	as := w.block()
	al := w.loop()
	w.get(x.lAct)
	w.get(x.lNAct)
	w.op(0x4F)
	w.brIf(as)
	w.get(ovA)
	w.get(x.lAct)
	w.i32(2)
	w.op(0x74, 0x6A)
	w.b = ld32(w.b, o.actOff)
	w.set(x.lM)
	x.member()
	w.get(x.lCm)
	w.get(x.lC)
	w.i32(1)
	w.op(0x74, 0x6A)
	w.b = appendTableLoad16u(w.b, x.memIdx)
	w.set(x.lCls)
	w.get(x.lCntA)
	w.b = ld32(w.b, 0)
	w.set(x.lN)
	w.i32(0)
	w.set(x.lWr)
	x.eachGroup(func(next int) {
		w.get(x.lTr)
		w.get(x.lSt)
		w.get(x.lRow)
		w.op(0x6C, 0x6A)
		w.get(x.lCls)
		w.op(0x6A)
		w.tLoad32(x.memIdx, 0)
		w.tee(x.lE)
		w.i32(0)
		w.op(0x48) // lt_s: REC
		w.ifThen()
		x.collapse()
		w.end()
		w.get(x.lE)
		w.i32(ovFIN)
		w.op(0x71)
		w.ifThen()
		x.enqueue(x.lM, x.lF)
		w.br(next)
		w.end()
		w.get(x.lE)
		w.i32(ovDEAD)
		w.op(0x71)
		w.ifThen()
		x.freeBuckets()
		w.br(next)
		w.end()
		// The next state's stamp: a group there already, merge.
		w.get(x.lStm)
		w.get(x.lE)
		w.i32(ovNext)
		w.op(0x71)
		w.tee(x.lSt)
		w.i32(3)
		w.op(0x74, 0x6A)
		w.tee(x.lT)
		w.b = ld32(w.b, 0)
		w.get(x.lStamp)
		w.op(0x46)
		w.ifThen()
		{
			w.get(x.lGrp)
			w.get(x.lT)
			w.b = ld32(w.b, 4)
			w.i32(4)
			w.op(0x74, 0x6A)
			w.tee(x.lG)
			w.b = ld32(w.b, ogLast)
			w.set(x.lH)
			x.nodeSt(x.lH, onNB, func() { w.get(x.lF) })
			w.get(x.lG)
			w.get(x.lL)
			w.b = st32(w.b, ogLast)
			// The older start (internal positions wrap: compare ages).
			w.get(x.lIP)
			w.get(x.lMn)
			w.op(0x6B)
			w.get(x.lIP)
			w.get(x.lG)
			w.b = ld32(w.b, ogMin)
			w.op(0x6B)
			w.op(0x4B) // gt_u
			w.ifThen()
			w.get(x.lG)
			w.get(x.lMn)
			w.b = st32(w.b, ogMin)
			w.end()
			w.br(next)
		}
		w.end()
		w.get(x.lT)
		w.get(x.lStamp)
		w.b = st32(w.b, 0)
		w.get(x.lT)
		w.get(x.lWr)
		w.b = st32(w.b, 4)
		w.get(x.lGrp)
		w.get(x.lWr)
		w.i32(4)
		w.op(0x74, 0x6A)
		w.tee(x.lG)
		w.get(x.lSt)
		w.b = st32(w.b, ogState)
		for _, f := range [][2]uint32{{ogFirst, x.lF}, {ogLast, x.lL}, {ogMin, x.lMn}} {
			w.get(x.lG)
			w.get(f[1])
			w.b = st32(w.b, f[0])
		}
		w.get(x.lWr)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lWr)
	})
	w.get(x.lCntA)
	w.get(x.lWr)
	w.b = st32(w.b, 0)
	w.get(x.lWr)
	w.ifThen()
	w.get(ovA)
	w.get(x.lAW)
	w.i32(2)
	w.op(0x74, 0x6A)
	w.get(x.lM)
	w.b = st32(w.b, o.actOff)
	w.get(x.lAW)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lAW)
	w.end()
	w.get(x.lAct)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lAct)
	w.br(al)
	w.end()
	w.end()
	w.get(x.lAW)
	w.set(x.lNAct)
}

// endAll decides every active member's groups at the end of the input (lIP).
func (x *ovNextEm) endAll() {
	w := x.w
	w.i32(0)
	w.set(x.lAct)
	as := w.block()
	al := w.loop()
	w.get(x.lAct)
	w.get(x.lNAct)
	w.op(0x4F)
	w.brIf(as)
	w.get(ovA)
	w.get(x.lAct)
	w.i32(2)
	w.op(0x74, 0x6A)
	w.b = ld32(w.b, x.o.actOff)
	w.set(x.lM)
	x.member()
	w.get(x.lD)
	w.tLoad32(x.memIdx, x.o.descOff+odEOF)
	w.set(x.lCls) // the end-of-input table
	w.get(x.lCntA)
	w.b = ld32(w.b, 0)
	w.set(x.lN)
	x.eachGroup(func(next int) {
		w.get(x.lCls)
		w.get(x.lSt)
		w.op(0x6A)
		w.tLoad8(x.memIdx, 0)
		w.tee(x.lE)
		w.op(0x45)
		w.ifThen()
		x.freeBuckets()
		w.br(next)
		w.end()
		w.get(x.lE)
		w.i32(2)
		w.op(0x46)
		w.ifThen()
		x.collapse()
		w.end()
		x.enqueue(x.lM, x.lF)
	})
	w.get(x.lCntA)
	w.i32(0)
	w.b = st32(w.b, 0)
	w.get(x.lAct)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lAct)
	w.br(al)
	w.end()
	w.end()
	w.i32(0)
	w.set(x.lNAct)
}

// drain writes queued results into out until it is full (leaving through
// out) or the queue is empty.
func (x *ovNextEm) drain(out int) {
	w, o := x.w, x.o
	ds := w.block()
	dl := w.loop()
	w.get(x.lQH)
	w.get(x.lQT)
	w.op(0x46)
	w.ifThen()
	w.i32(0)
	w.tee(x.lQH)
	w.set(x.lQT)
	w.br(ds)
	w.end()
	w.get(x.lCnt)
	w.get(ovCap)
	w.op(0x4F) // ge_u: full
	w.ifThen()
	w.get(x.lCnt)
	w.set(x.lRet)
	w.br(out)
	w.end()
	// The entry: member lM, bucket handle lH; lNx the head node.
	w.get(ovA)
	w.get(x.lQH)
	w.i32(3)
	w.op(0x74, 0x6A)
	w.tee(x.lT)
	w.b = ld32(w.b, o.qOff)
	w.set(x.lM)
	w.get(x.lT)
	w.b = ld32(w.b, o.qOff+4)
	w.set(x.lH)
	x.nodeLd(x.lH, onNext)
	w.set(x.lNx)
	// The result: id, start, end.
	w.get(ovOut)
	w.get(x.lCnt)
	w.i32(abi.StreamSetFindEntryBytes)
	w.op(0x6C, 0x6A)
	w.tee(x.lT2)
	w.get(x.lM)
	w.i32(32)
	w.op(0x6C)
	w.tLoad32(x.memIdx, o.descOff+odID)
	w.b = st32(w.b, 0)
	w.get(x.lT2)
	x.nodeLd(x.lNx, onStart)
	w.get(x.lDelta)
	w.op(0x6A)
	w.b = st32(w.b, 4)
	w.get(x.lT2)
	x.nodeLd(x.lH, onEnd)
	w.get(x.lDelta)
	w.op(0x6A)
	w.b = st32(w.b, 8)
	w.get(x.lCnt)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lCnt)
	w.get(x.lNx)
	w.get(x.lH)
	w.op(0x46)
	w.ifThen()
	{
		// The bucket's last start: the next bucket, or the next entry.
		x.nodeLd(x.lH, onNB)
		w.set(x.lNB)
		w.get(x.lNB)
		w.ifThen()
		w.get(x.lT)
		w.get(x.lNB)
		w.b = st32(w.b, o.qOff+4)
		w.els()
		w.get(x.lQH)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lQH)
		w.end()
	}
	w.els()
	x.nodeSt(x.lH, onNext, func() { x.nodeLd(x.lNx, onNext) })
	w.end()
	// Free the node reported.
	x.nodeSt(x.lNx, onNext, func() { w.get(x.lFree) })
	w.get(x.lNx)
	w.set(x.lFree)
	w.get(x.lLive)
	w.i32(1)
	w.op(0x6B)
	w.set(x.lLive)
	w.br(dl)
	w.end()
	w.end()
}

// skip moves lP on to the first byte that can start a match (or the end),
// updating lKind.
func (x *ovNextEm) skip() {
	w, o := x.w, x.o
	w.get(x.lP)
	w.set(x.lT)
	found := w.block()
	if o.simd {
		tail := w.block()
		l := w.loop()
		w.get(x.lP)
		if o.pairProbe {
			w.i32(17) // the next 16 bytes and the one after
		} else {
			w.i32(16)
		}
		w.op(0x6A)
		w.get(x.lPE)
		w.op(0x4B) // gt_u
		w.brIf(tail)
		w.get(x.lP)
		w.op(0xFD, 0x00, 0x00, 0x00) // v128.load
		w.op(0x21, x.v0)
		w.b = emitShuftiMask(w.b, o.can, x.v0, false)
		w.tee(x.lT2)
		w.ifThen()
		if o.pairProbe {
			// Only where the byte after can keep a start alive.
			w.get(x.lP)
			w.op(0xFD, 0x00, 0x00, 0x01) // v128.load offset 1
			w.op(0x21, x.v0)
			w.b = emitShuftiMask(w.b, o.pair, x.v0, false)
			w.get(x.lT2)
			w.op(0x71) // and
			w.tee(x.lT2)
			w.ifThen()
		}
		w.get(x.lP)
		w.get(x.lT2)
		w.op(0x68, 0x6A)
		w.set(x.lP)
		w.br(found)
		if o.pairProbe {
			w.end()
		}
		w.end()
		w.get(x.lP)
		w.i32(16)
		w.op(0x6A)
		w.set(x.lP)
		w.br(l)
		w.end()
		w.end() // tail
	}
	sl := w.loop()
	w.get(x.lP)
	w.get(x.lPE)
	w.op(0x46)
	w.brIf(found)
	w.get(x.lP)
	w.op(0x2D, 0x00, 0x00) // i32.load8_u
	w.tLoad8(x.memIdx, o.canOff)
	w.brIf(found)
	w.get(x.lP)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lP)
	w.br(sl)
	w.end()
	w.end() // found
	w.get(x.lP)
	w.get(x.lT)
	w.op(0x47)
	w.ifThen()
	w.get(x.lP)
	w.i32(1)
	w.op(0x6B)
	w.op(0x2D, 0x00, 0x00)
	w.tLoad8(x.memIdx, o.kindOff)
	w.set(x.lKind)
	w.end()
}

// nextBody: (a, i, n, n_size, out, cap) → i32.
func (o *sfOverlapEmit) nextBody(memIdx int) []byte {
	w := newWbuf(6)
	x := &ovNextEm{o: o, w: w, memIdx: memIdx}
	x.v0 = w.v128L()
	w.i32s(&x.lP, &x.lPE, &x.lIB, &x.lDelta, &x.lCnt, &x.lRet, &x.lKind, &x.lLive, &x.lHW, &x.lFree, &x.lStamp, &x.lNAct, &x.lQH, &x.lQT,
		&x.lC, &x.lIP, &x.lM, &x.lD, &x.lK, &x.lH, &x.lNB, &x.lNx, &x.lT, &x.lT2,
		&x.lCm, &x.lTr, &x.lRow, &x.lGrp, &x.lStm, &x.lCntA, &x.lCls, &x.lN, &x.lI, &x.lWr, &x.lG, &x.lSt, &x.lF, &x.lL, &x.lMn, &x.lE, &x.lAct, &x.lAW, &x.lStart)
	// A dead stream's code.
	w.aLoad(ovA, ovFatal)
	w.ifThen()
	w.aLoad(ovA, ovFatal)
	w.op(0x0F)
	w.end()
	// p = i + ilen − (end − pos); pe = i + ilen; internal = p + ib.
	w.get(ovI)
	w.aLoad(ovA, ovILen)
	w.op(0x6A)
	w.tee(x.lPE)
	w.aLoad(ovA, ovEnd)
	w.aLoad(ovA, ovPos)
	w.op(0x6B, 0x6B)
	w.set(x.lP)
	w.aLoad(ovA, ovDelta)
	w.set(x.lDelta)
	w.aLoad(ovA, ovPos)
	w.get(x.lDelta)
	w.op(0x6B)
	w.get(x.lP)
	w.op(0x6B)
	w.set(x.lIB)
	for _, f := range [][2]uint32{{ovKind, x.lKind}, {ovLive, x.lLive}, {ovHW, x.lHW}, {ovFree, x.lFree}, {ovStamp, x.lStamp},
		{ovNAct, x.lNAct}, {ovQH, x.lQH}, {ovQT, x.lQT}} {
		w.aLoad(ovA, f[0])
		w.set(f[1])
	}
	out := w.block()
	main := w.loop()
	{
		x.drain(out)
		// The end of what was pushed.
		w.get(x.lP)
		w.get(x.lPE)
		w.op(0x46)
		w.ifThen()
		{
			w.aLoad(ovA, ovFlags)
			w.i32(sfbFinish)
			w.op(0x71)
			w.ifThen()
			{
				w.get(x.lP)
				w.get(x.lIB)
				w.op(0x6A)
				w.set(x.lIP)
				w.aLoad(ovA, ovEOFd)
				w.op(0x45)
				w.ifThen()
				{
					x.listCount(func() { w.get(x.lKind) })
					if o.dec {
						w.get(x.lT)
						w.i32(int32(2 * len(o.late))) //nolint:gosec // a small count
						w.op(0x6A)
						w.set(x.lT)
					}
					w.get(x.lT2)
					w.set(x.lH) // ensure and late clobber lT2
					x.ensure(out)
					if o.dec {
						w.aLoad(ovA, ovPendN)
						w.ifThen()
						x.late()
						w.end()
						w.get(ovA)
						w.i32(0)
						w.b = st32(w.b, ovU)
					}
					w.get(x.lH)
					w.set(x.lT2)
					x.startAll(true)
					x.endAll()
					w.get(ovA)
					w.i32(1)
					w.b = st32(w.b, ovEOFd)
					w.br(main)
				}
				w.end()
				w.get(ovA)
				w.aLoad(ovA, ovFlags)
				w.i32(sfbDone)
				w.op(0x72)
				w.b = st32(w.b, ovFlags)
				w.get(x.lCnt)
				w.i32(abi.StreamNextDone)
				w.get(x.lCnt)
				w.op(0x1B)
				w.set(x.lRet)
				w.br(out)
			}
			w.end()
			// NEED INPUT, once this call's results are out.
			w.get(x.lCnt)
			w.ifThen()
			w.get(x.lCnt)
			w.set(x.lRet)
			w.br(out)
			w.end()
			w.get(x.lP)
			w.get(x.lIB)
			w.op(0x6A)
			w.set(x.lIP)
			// The keep count reads the groups from the block: store the count.
			w.get(ovA)
			w.get(x.lNAct)
			w.b = st32(w.b, ovNAct)
			o.keep(w, memIdx, ovA, x.lIP, x.lE, x.lT, x.lT2, x.lN, x.lMn)
			w.get(x.lE)
			w.b = i32c(w.b, int32(-0x80000000))
			w.op(0x4B) // keep >u 2^31: the attempt is too old
			w.ifThen()
			x.fatal(abi.StreamAttemptTooOld, out)
			w.end()
			w.get(ovOut)
			w.get(x.lE)
			w.b = st32(w.b, 0)
			w.get(ovA)
			w.aLoad(ovA, ovFlags)
			w.i32(sfbRebase)
			w.op(0x72)
			w.b = st32(w.b, ovFlags)
			w.i32(0)
			w.set(x.lRet)
			w.br(out)
		}
		w.end()
		// Idle: nothing alive, no sequence pending — skip to a byte that can
		// start a match.
		w.get(x.lNAct)
		w.op(0x45)
		if o.dec {
			w.aLoad(ovA, ovU)
			w.op(0x45, 0x71)
		}
		w.ifThen()
		x.skip()
		w.get(x.lP)
		w.get(x.lPE)
		w.op(0x46)
		w.brIf(main)
		w.end()
		// The byte.
		w.get(x.lP)
		w.op(0x2D, 0x00, 0x00)
		w.set(x.lC)
		x.rowList()
		if o.dec {
			w.get(x.lT)
			w.i32(int32(2 * len(o.late))) //nolint:gosec // a small count
			w.op(0x6A)
			w.set(x.lT)
		}
		w.get(x.lT2)
		w.set(x.lH)
		x.ensure(out)
		w.get(x.lH)
		w.set(x.lT2)
		w.get(x.lP)
		w.get(x.lIB)
		w.op(0x6A)
		w.set(x.lIP)
		if o.dec {
			// d = dec[u × 256 + c]: next | brk << 4 | done << 5.
			w.aLoad(ovA, ovU)
			w.tee(x.lE)
			w.i32(8)
			w.op(0x74)
			w.get(x.lC)
			w.op(0x6A)
			w.tLoad8(memIdx, o.decOff)
			w.set(x.lStart)
			w.get(ovA)
			w.get(x.lStart)
			w.i32(15)
			w.op(0x71)
			w.b = st32(w.b, ovU)
			w.get(x.lE)
			w.ifThen()
			{
				w.get(x.lStart)
				w.i32(1 << 4)
				w.op(0x71)
				w.ifThen()
				// Broken: the pending positions were characters of their own.
				w.aLoad(ovA, ovPendN)
				w.ifThen()
				w.get(x.lT2)
				w.set(x.lCls) // late clobbers lT2
				x.late()
				w.get(x.lCls)
				w.set(x.lT2)
				w.end()
				w.els()
				w.get(x.lStart)
				w.i32(1 << 5)
				w.op(0x71)
				w.ifThen()
				// Complete: they were inside a character.
				w.get(ovA)
				w.i32(0)
				w.b = st32(w.b, ovPendN)
				w.els()
				// Still open: this position is pending.
				w.aLoad(ovA, ovPendN)
				w.op(0x45)
				w.ifThen()
				w.get(ovA)
				w.get(x.lIP)
				w.b = st32(w.b, ovPendS)
				w.end()
				w.get(ovA)
				w.aLoad(ovA, ovPendN)
				w.i32(1)
				w.op(0x6A)
				w.b = st32(w.b, ovPendN)
				w.end()
				// Inside, or pending: no start here.
				w.i32(0)
				w.set(x.lT2)
				w.end()
			}
			w.end()
			w.get(x.lT2)
			w.ifThen()
			x.startAll(false)
			w.end()
		} else {
			x.startAll(false)
		}
		w.get(x.lNAct)
		w.ifThen()
		x.stepAll()
		w.end()
		w.get(x.lC)
		w.tLoad8(memIdx, o.kindOff)
		w.set(x.lKind)
		w.get(x.lP)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lP)
		w.br(main)
	}
	w.end() // main
	w.end() // out
	// Save what the call kept in locals.
	w.get(ovA)
	w.get(x.lP)
	w.get(x.lIB)
	w.op(0x6A)
	w.get(x.lDelta)
	w.op(0x6A)
	w.b = st32(w.b, ovPos)
	for _, f := range [][2]uint32{{ovKind, x.lKind}, {ovLive, x.lLive}, {ovHW, x.lHW}, {ovFree, x.lFree}, {ovStamp, x.lStamp},
		{ovNAct, x.lNAct}, {ovQH, x.lQH}, {ovQT, x.lQT}} {
		w.get(ovA)
		w.get(f[1])
		w.b = st32(w.b, f[0])
	}
	w.get(x.lRet)
	return w.endBody()
}

func (o *sfOverlapEmit) appendBodies(cs []byte, memIdx int) []byte {
	cs = appendCodeEntry(cs, o.openBody())
	cs = appendCodeEntry(cs, o.discardableBody())
	cs = appendCodeEntry(cs, o.pushBody())
	cs = appendCodeEntry(cs, o.nextBody(memIdx))
	cs = appendCodeEntry(cs, o.finishBody())
	return appendCodeEntry(cs, o.rebaseBody(memIdx))
}
