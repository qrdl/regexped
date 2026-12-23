package compile

import (
	"encoding/binary"
	"fmt"
	"math"
	"regexp/syntax"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// A streaming find_func, or groups_func (stream_groups.go), that JUMPS: the pattern's own whole-input find, run
// over the bytes received so far and not dropped yet.
//
// The exports and the caller's part — the state block, the input buffer I,
// the notes region N, push, finish, rebase — are the `find` stream shape's
// (stream_find_emit.go). next is a loop over the find: call it on what I
// holds, ask the two checks (stream_check.go) whether more input could still
// change its answer, write it when none could, go on behind it. The stream
// keeps the bytes from the earliest start still open.
//
//   - The BACKWARD check (scanBody) runs once per new end of the input: the
//     open starts of what I holds, in a list. A match that starts before the
//     earliest is settled.
//   - The FORWARD check (decideBody) runs from one open start: is its answer
//     settled, and where does its match end. An attempt left open keeps its
//     state between calls, so a long match is read once by it, however many
//     chunks it takes.
//
// THE ALLOWANCE. Some texts settle their open starts one at a time and have
// the kept bytes searched again each time. Every byte received earns the
// stream sjEarn bytes of re-reading, a new one starts with sjCredit0; a
// search the credit does not cover waits for more input, or the end. A match
// may then be reported later than it was settled, never wrongly. While it
// waits, I grows past max_input_buffer, to at most twice that: the limit is
// judged only when the stream is not waiting for credit.
//
// N holds, in this order, the list of open starts, and what the find keeps
// for one text — its search notes and its Backtracking memo. The find's
// search block is in the state block, cleared whenever the text's end moves.

const (
	sjEarn    = 2
	sjCredit0 = 4096
	// sjListMin is the open starts a list has room for at first.
	sjListMin = 64
	// sjContext is how many bytes before the search position stay in I: the
	// find judges `\b` and `^` by them, and never takes I's first byte for
	// the start of the text.
	sjContext = 4
	// sjSettleStates limits the forward check, unless max_states is written.
	sjSettleStates = 16384
)

// The state block. sfbPos (the search position), sfbEnd, sfbILen, sfbFlags
// and sfbFatal are where every find stream has them, so push and finish are
// shared.
const (
	sjRow    = 0  // the forward check's row of the attempt open at the search position, 0 none
	sjRead   = 16 // …the position it has read to
	sjREnd   = 20 // …the end of the match it recorded
	sjRec    = 24 // …1 when it recorded one
	sjCredit = 28
	sjSeen   = 40 // the end the find and the checks worked with last
	sjCount  = 44 // the open starts listed
	sjRoom   = 48 // …and the room for them
	sjScanP  = 52 // where a suspended backward check goes on
	sjScanE  = 56 // …its entry
	sjBlock  = 64 // the find's search block, when it uses one

	// Flags, beside the find stream's.
	sjAfter    = 16   // a non-empty match ends at the search position
	sjScanning = 32   // the backward check is suspended: its list is full
	sjScanned  = 64   // the list is sjSeen's
	sjWaiting  = 128  // nothing more to do until more input comes
	sjPoor     = 256  // …for want of credit
	sjNoNotes  = 512  // N cannot take the find's notes for this text
	sjLast     = 1024 // the end is the input's, and the find has been told
	sjFresh    = 2048 // no start has been asked about since the list was made
	sjPerText  = sjScanning | sjScanned | sjWaiting | sjPoor | sjNoNotes | sjFresh
)

// streamJumpEmit is a streaming find_func over the whole-input find: the two
// checks' tables, laid out, and what its bodies need.
type streamJumpEmit struct {
	export  string
	open    *openCheck
	settle  *settleCheck // nil: over the limit, an open start waits
	unicode bool
	begin   bool // it can match only where the text begins
	maxLen  int  // the longest match, -1 any length
	limit   config.MemorySize
	notes   int32 // the find's notes and memo bytes per position
	memo    int32
	block   bool
	batch   bool        // the entry's batch: true
	groups  *jumpGroups // a groups_func's: how a match's groups are filled

	openCls, openRows, openStart    int32
	kinds                           int32
	settleCls, settleRows           int32
	openRow, settleRow, settleExits int32 // bytes a row; a settle row's exit bytes
	loopSt                          int32
	loopExits                       []byte
}

// The jump stream's function slots: the find stream's exports, then the two
// checks.
var streamJumpSlots = append(append([]funcSlotKind{}, streamFindSlots...), slotStreamJumpScan, slotStreamJumpDecide)

// size is the stream's StreamSize.
func (j *streamJumpEmit) size() StreamSize {
	sz := StreamSize{StateBytes: j.blockBytes(), OutBytes: abi.StreamFindEntryBytes,
		InputMin: j.inputMin(), NotesMax: math.MaxInt32, Batch: j.batch}
	if g := j.groups; g != nil {
		sz.OutBytes, sz.Groups, sz.Answer, sz.EdgeWait = abi.StreamGroupsEntryBytes(g.count), g.count, StreamAnswerGroups, g.edge
	}
	// N: the open starts' list, whose room doubles, then the find's notes and
	// memo, a row per position (giveKept).
	sz.NotesMin = min(8*int64(max(sz.InputMin, sjListMin))+int64(sz.InputMin+1)*int64(j.notes+j.memo)+24, math.MaxInt32)
	sz.CreditOff = sjCredit
	if j.open.loosened > 0 || j.settle == nil {
		sz.LateBy = max(j.maxLen, -1)
		if j.maxLen >= 0 {
			sz.LateBy++
		}
	}
	if j.limit.IsSet() {
		// While it waits for credit a stream keeps up to twice its limit.
		sz.MaxInputBuffer = streamKeptBuffer(j.limit)
	}
	return sz
}

// inputMin is the smallest input buffer that never fills up for good. An open
// start's kept bytes are at most the longest match and at most the limit, and
// a wait for credit ends once as many bytes again were pushed: each earns
// sjEarn, and a search costs what is kept.
func (j *streamJumpEmit) inputMin() int {
	kept := int64(math.MaxInt32)
	if j.maxLen >= 0 {
		kept = int64(j.maxLen)
	}
	if j.limit.IsSet() {
		kept = min(kept, int64(min(j.limit.Bytes(), math.MaxInt32))) //nolint:gosec // at most 2^31 − 1
	}
	return int(streamKeptBuffer(config.MemorySizeOf(uint64(kept))).Bytes()) //nolint:gosec // at most 2^31 − 1
}

func (j *streamJumpEmit) blockBytes() int {
	if j.block {
		return sjBlock + abi.SearchBlockBytes
	}
	return sjBlock
}

// buildStreamJump builds re's checks and lays their tables out from
// tableBase: the emit, its data segment, and one past the tables. find is
// the compiled pattern whose find it calls, search what the entry streams.
func buildStreamJump(re config.PatternEntry, rp resolvedPattern, find *compiledPattern, search string, tableBase int64) (*streamJumpEmit, []byte, int64, error) {
	owner := re.Owner()
	limit, err := streamMaxStates(owner, re.Streaming, rp.unicode())
	if err != nil {
		return nil, nil, 0, err
	}
	rp = collapseZeroWidthRepeats(rp)
	t, _ := rp.parse() // its find is compiled
	stripCaptures(t.re)
	pg, _ := compileProg(t) // syntax.Compile never fails (see detectUnicodeRune)
	j := &streamJumpEmit{unicode: rp.unicode(), limit: re.Streaming.MaxInputBuffer, batch: re.Batch,
		begin: pg.prog.StartCond()&syntax.EmptyBeginText != 0,
		notes: find.notes.bytesPerPos(), block: find.notes.bytesPerPos() > 0 || find.btSearch}
	if find.btSearch {
		j.memo = int32(find.btMemoBytes) //nolint:gosec // at most ⌈instructions / 8⌉
	}
	if _, j.maxLen = t.minMaxLen(); j.maxLen < 0 && !j.limit.IsSet() {
		return nil, nil, 0, fmt.Errorf("%s: a match of it can have any length, and this STREAMING %s keeps a match's bytes until it is certain; "+
			"add streaming: {max_input_buffer: %s} to this entry (the most bytes one stream may keep; %s is a starting value), "+
			"or turn streaming off for it", owner, search, config.InputBufferHint, config.InputBufferHint)
	}
	if j.open = openCheckOf([]resolvedPattern{rp}, limit); j.open == nil {
		return nil, nil, 0, streamLimitError(owner, "the automaton that tells its streaming "+search+" which bytes to keep", limit)
	}
	settleLimit := sjSettleStates
	if re.Streaming.MaxStates > 0 {
		settleLimit = limit
	}
	j.settle = buildSettleCheck(pg, settleLimit)
	data, end := j.layOut(tableBase)
	return j, appendDataSegment(nil, int32(tableBase), data), end, nil //nolint:gosec // a table address
}

// The checks' table entries: a row's address (32- and 16-byte aligned), and
// below it what the step into it means.
const (
	ocKinds = 15 // the kinds of byte before which a start is open
	ocLoop  = 16 // the loop state's row; alone, no start before is open

	scRecord = 1 // a match ends before the byte
	scDone   = 2 // settled
	scLoop   = 4 // a loop's row
)

// layOut lays the tables out from base: the two class maps (each × 4 up to
// 64 classes), the byte kinds, the rows.
func (j *streamJumpEmit) layOut(base int64) ([]byte, int64) {
	var data []byte
	at := func() int32 { return int32(base) + int32(len(data)) } //nolint:gosec // a table address
	align := func(n int32) {
		for at()%n != 0 {
			data = append(data, 0)
		}
	}
	classes := func(classOf *[256]uint8, n int) int32 {
		a := at()
		mul := uint8(1)
		if n <= 64 {
			mul = 4
		}
		for _, c := range classOf {
			data = append(data, c*mul)
		}
		return a
	}
	o := j.open
	nc := len(o.reps)
	j.openCls = classes(&o.classOf, nc)
	if j.settle != nil {
		j.settleCls = classes(&j.settle.classOf, j.settle.nc)
	}
	j.kinds = at()
	for c := range 256 {
		data = append(data, byte(streamKind(c)))
	}
	align(32)
	j.openRow = int32(4*nc+31) &^ 31 //nolint:gosec // at most 1,024
	j.openRows = at()
	if st, exits, ok := o.loopState(); ok {
		j.loopSt, j.loopExits = st, exits
	}
	for s := range o.n {
		for c := range nc {
			to := o.trans[s*nc+c]
			v := uint32(ocLoop)
			if to != 0 {
				v = uint32(j.openRows + to*j.openRow) //nolint:gosec // a table address
				for k, m := range o.open[to] {
					if m != 0 {
						v |= 1 << k
					}
				}
				if j.loopExits != nil && to == j.loopSt {
					v |= ocLoop
				}
			}
			data = binary.LittleEndian.AppendUint32(data, v)
		}
		align(32)
	}
	j.openStart = j.openRows + j.openRow
	x := j.settle
	if x == nil {
		return data, base + int64(len(data))
	}
	align(16)
	j.settleRows, j.settleExits = at(), int32(4*x.nc)
	j.settleRow = (j.settleExits + 5 + 15) &^ 15
	type loop struct {
		exits   []byte
		rec, ok bool
	}
	loops := make([]loop, x.n)
	for s := range loops {
		loops[s].exits, loops[s].rec, loops[s].ok = x.loopOf(s)
	}
	for s := range x.n {
		for c := range x.nc {
			i := s*x.nc + c
			to := x.trans[i]
			v := uint32(scDone)
			if to >= 0 {
				v = uint32(j.settleRows + to*j.settleRow) //nolint:gosec // a table address
				if loops[to].ok && int(to) != s {
					v |= scLoop
				}
			}
			if x.rec[i] {
				v |= scRecord
			}
			data = binary.LittleEndian.AppendUint32(data, v)
		}
		l, exits := loops[s], [4]byte{}
		for k := range exits {
			if l.ok {
				exits[k] = l.exits[k%len(l.exits)]
			}
		}
		data = append(data, exits[:]...)
		rec := byte(0)
		if l.ok && l.rec {
			rec = 1
		}
		data = append(data, rec)
		align(16)
	}
	return data, base + int64(len(data))
}

// jumpFuncs is what a jumping stream's next calls — the find wrapper and, for
// a groups_func, the capture body and its copy for short matches (0: none) —
// and the module's search global.
type jumpFuncs struct{ find, capture, short, search uint32 }

// appendBodies appends the stream's functions, in streamJumpSlots' order; the
// checks, whose first function index is checks, only when they are its own.
func (j *streamJumpEmit) appendBodies(cs []byte, memIdx, checks int, own bool, fns jumpFuncs) []byte {
	shared := &streamFindEmit{}
	if j.groups != nil {
		shared.groups = j.groups.count
	}
	cs = appendCodeEntry(cs, j.openBody())
	cs = appendCodeEntry(cs, j.discardableBody())
	cs = appendCodeEntry(cs, shared.pushBody())
	cs = appendCodeEntry(cs, j.nextBody(memIdx, checks, fns))
	cs = appendCodeEntry(cs, shared.finishBody())
	cs = appendCodeEntry(cs, j.rebaseBody())
	if !own {
		return cs
	}
	cs = appendCodeEntry(cs, j.scanBody(memIdx))
	return appendCodeEntry(cs, j.decideBody(memIdx))
}

// ── Emission helpers ────────────────────────────────────────────────────────

// getAdd pushes local l + k.
func (w *wbuf) getAdd(l uint32, k int32) {
	w.get(l)
	w.i32(k)
	w.op(0x6A)
}

// inc adds k to local l.
func (w *wbuf) inc(l uint32, k int32) {
	w.getAdd(l, k)
	w.set(l)
}

// setSum sets dst to a + b, setDiff to a − b.
func (w *wbuf) setSum(dst, a, b uint32) {
	w.get(a)
	w.get(b)
	w.op(0x6A)
	w.set(dst)
}
func (w *wbuf) setDiff(dst, a, b uint32) {
	w.get(a)
	w.get(b)
	w.op(0x6B)
	w.set(dst)
}

// cmp pushes a op b.
func (w *wbuf) cmp(a uint32, op byte, b uint32) {
	w.get(a)
	w.get(b)
	w.op(op)
}

// bits pushes local l & mask.
func (w *wbuf) bits(l uint32, mask int32) {
	w.get(l)
	w.i32(mask)
	w.op(0x71)
}

// flag sets (or clears) bits of local l.
func (w *wbuf) flag(l uint32, set, clr int32) {
	w.get(l)
	if clr != 0 {
		w.i32(^clr)
		w.op(0x71)
	}
	if set != 0 {
		w.i32(set)
		w.op(0x72)
	}
	w.set(l)
}

func (w *wbuf) aStoreConst(a, off uint32, v int32) {
	w.get(a)
	w.i32(v)
	w.b = st32(w.b, off)
}

func (w *wbuf) ret() { w.op(0x0F) }

// Comparison opcodes.
const (
	opEQ  = 0x46
	opNE  = 0x47
	opLTS = 0x48
	opLTU = 0x49
	opGTU = 0x4B
	opGEU = 0x4F
	opEQZ = 0x45
)

// classAt pushes the class of the input byte at local p + off as a byte
// offset into a row.
func (j *streamJumpEmit) classAt(w *wbuf, memIdx int, cls int32, nc int, p uint32, off uint32) {
	w.get(p)
	w.op(0x2D, 0x00) // i32.load8_u, memory 0
	w.b = utils.AppendULEB128(w.b, off)
	w.tLoad8(memIdx, cls)
	if nc > 64 {
		w.i32(2)
		w.op(0x74)
	}
}

// ── open, discardable, rebase ───────────────────────────────────────────────

func (j *streamJumpEmit) openBody() []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(int32(j.blockBytes())) //nolint:gosec // a small size
	w.op(opLTU)
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.ret()
	w.end()
	for off := uint32(0); off < sjBlock; off += 4 {
		v := int32(0)
		switch off {
		case sfbFlags:
			v = sfbRebase
		case sjCredit:
			v = sjCredit0
		}
		w.aStoreConst(0, off, v)
	}
	w.i32(0)
	return w.endBody()
}

// discardableBody: every byte once the stream is done, else those further
// than sjContext before the search position.
func (j *streamJumpEmit) discardableBody() []byte {
	w := newWbuf(1)
	d := w.i32L()
	w.aLoad(0, sfbFatal)
	w.aLoad(0, sfbFlags)
	w.i32(sfbDone)
	w.op(0x71, 0x72)
	w.ifThen()
	w.aLoad(0, sfbILen)
	w.ret()
	w.end()
	w.aLoad(0, sfbPos)
	w.aLoad(0, sfbEnd)
	w.op(0x6B)
	w.aLoad(0, sfbILen)
	w.op(0x6A)
	w.set(d)
	w.getAdd(d, -sjContext)
	w.i32(0)
	w.get(d)
	w.i32(sjContext)
	w.op(opGTU)
	w.op(0x1B)
	return w.endBody()
}

func (j *streamJumpEmit) rebaseBody() []byte {
	const la, ly = 0, 1
	w := newWbuf(2)
	sh := w.i32L()
	w.aLoad(la, sfbFatal)
	w.ifThen()
	w.aLoad(la, sfbFatal)
	w.ret()
	w.end()
	w.aLoad(la, sfbFlags)
	w.i32(sfbRebase)
	w.op(0x71, opEQZ)
	w.ifThen()
	w.i32(abi.StreamRebaseNotNow)
	w.ret()
	w.end()
	w.aLoad(la, sfbEnd)
	w.aLoad(la, sfbPos)
	w.op(0x6B)
	w.get(ly)
	w.op(opGTU)
	w.ifThen()
	w.i32(abi.StreamBelowFloor)
	w.ret()
	w.end()
	if j.groups != nil {
		// A groups stream's positions stop at streamGroupsMaxPos, as push has it.
		w.get(ly)
		w.i32(-1) // 0xFFFFFFFF
		w.op(opEQ)
		w.ifThen()
		w.i32(abi.StreamPositionOverflow)
		w.ret()
		w.end()
	}
	w.aLoad(la, sfbEnd)
	w.get(ly)
	w.op(0x6B)
	w.set(sh)
	for _, off := range []uint32{sfbPos, sfbEnd, sjRead, sjREnd, sjSeen} {
		w.get(la)
		w.aLoad(la, off)
		w.get(sh)
		w.op(0x6B)
		w.b = st32(w.b, off)
	}
	w.i32(0)
	return w.endBody()
}

// ── The backward check ──────────────────────────────────────────────────────

// scanBody: (a, bias, list) → i32. Lists the open starts from sfbPos to
// sjSeen, latest first, on from sjScanP / sjScanE; bias is a byte's address
// less its position. 1: the list is full, call again with a longer one.
func (j *streamJumpEmit) scanBody(memIdx int) []byte {
	const la, bias, list = 0, 1, 2
	nc := len(j.open.reps)
	w := newWbuf(3)
	var from, p, q, e, top, room, k, base, m uint32
	w.i32s(&from, &p, &q, &e, &top, &room, &k, &base, &m)
	v := byte(0)
	if j.loopExits != nil {
		v = w.v128L()
	}
	pos := func(dst, off uint32) {
		w.aLoad(la, off)
		w.get(bias)
		w.op(0x6A)
		w.set(dst)
	}
	pos(from, sfbPos)
	pos(p, sjScanP)
	w.aLoad(la, sfbEnd) // the first byte I holds
	w.aLoad(la, sfbILen)
	w.op(0x6B)
	w.get(bias)
	w.op(0x6A)
	w.set(base)
	w.aLoad(la, sjScanE)
	w.set(e)
	addr := func(dst, off uint32) {
		w.get(list)
		w.aLoad(la, off)
		w.i32(2)
		w.op(0x74, 0x6A)
		w.set(dst)
	}
	addr(top, sjCount)
	addr(room, sjRoom)
	save := func() {
		w.get(la)
		w.get(top)
		w.get(list)
		w.op(0x6B)
		w.i32(2)
		w.op(0x76)
		w.b = st32(w.b, sjCount)
	}
	step := func(p uint32, off uint32) {
		w.get(e)
		j.classAt(w, memIdx, j.openCls, nc, p, off)
		w.op(0x6A)
		w.tLoad32(memIdx, 0)
		w.tee(e)
		w.i32(ocKinds | ocLoop)
		w.op(0x71)
	}
	done := w.block()
	loop := w.loop()
	w.cmp(p, 0x4D, from) // le_u
	w.brIf(done)
	w.cmp(top, opEQ, room)
	w.ifThen()
	save()
	w.get(la)
	w.get(p)
	w.get(bias)
	w.op(0x6B)
	w.b = st32(w.b, sjScanP)
	w.aStoreLocal(la, sjScanE, e)
	w.i32(1)
	w.ret()
	w.end()
	{ // to the next byte whose step means something: p at it
		evt := w.block()
		one := w.block()
		w.getAdd(p, -8)
		w.tee(q)
		w.get(from)
		w.op(0x6B)
		w.i32(0)
		w.op(opLTS)
		w.brIf(one)
		var xs [8]int
		for k := 7; k >= 0; k-- {
			xs[k] = w.block()
		}
		turn := w.loop()
		for k := range uint32(8) {
			step(q, 7-k)
			w.brIf(xs[k])
		}
		w.get(q)
		w.tee(p)
		w.i32(8)
		w.op(0x6B)
		w.tee(q)
		w.get(from)
		w.op(0x6B)
		w.i32(0)
		w.op(0x4E) // ge_s
		w.brIf(turn)
		w.br(one)
		w.end()
		for k := range int32(8) {
			w.end()
			w.getAdd(q, 7-k)
			w.set(p)
			w.br(evt)
		}
		w.end()
		single := w.loop()
		w.cmp(p, 0x4D, from)
		w.brIf(done)
		w.getAdd(p, -1)
		w.set(p)
		step(p, 0)
		w.op(opEQZ)
		w.brIf(single)
		w.end()
		w.end()
	}
	w.get(e)
	w.i32(ocLoop)
	w.op(opEQ)
	w.brIf(done) // no start before is open
	w.bits(e, ocKinds)
	w.tee(k)
	w.ifThen()
	{
		w.get(k)
		w.i32(ocKinds)
		w.op(opNE)
		w.ifThen() // by the byte before
		w.get(k)
		w.cmp(p, opGTU, base)
		w.ifResult(0x7F)
		w.getAdd(p, -1)
		w.op(0x2D, 0x00, 0x00)
		w.tLoad8(memIdx, j.kinds)
		w.els()
		w.i32(int32(skBound))
		w.end()
		w.op(0x76)
		w.i32(1)
		w.op(0x71)
		w.set(k)
		w.end()
		w.get(k)
		w.ifThen()
		w.get(top)
		w.get(p)
		w.get(bias)
		w.op(0x6B)
		w.b = st32(w.b, 0)
		w.inc(top, 4)
		w.end()
	}
	w.end()
	if j.loopExits != nil {
		// In the loop state: 16 bytes at a time, to one past the last byte
		// that leaves it, so the start behind that byte is still looked at.
		w.bits(e, ocLoop)
		w.ifThen()
		out := w.block()
		run := w.loop()
		w.get(p)
		w.get(from)
		w.op(0x6B)
		w.i32(17)
		w.op(opLTS)
		w.brIf(out)
		w.getAdd(p, -16)
		w.op(0xFD, 0x00, 0x00, 0x00) // v128.load
		w.set(uint32(v))
		w.b = emitShuftiMask(w.b, j.loopExits, v, false)
		w.tee(m)
		w.op(opEQZ)
		w.ifThen()
		w.inc(p, -15)
		w.br(run)
		w.end()
		w.getAdd(p, 31-14)
		w.get(m)
		w.op(0x67, 0x6B) // clz; sub
		w.tee(m)
		w.get(p)
		w.cmp(m, opLTU, p)
		w.op(0x1B)
		w.set(p)
		w.end()
		w.end()
		w.end()
	}
	w.bits(e, ^int32(ocKinds|ocLoop))
	w.set(e)
	w.br(loop)
	w.end()
	w.end()
	save()
	w.i32(0)
	return w.endBody()
}

// ── The forward check ───────────────────────────────────────────────────────

// decideBody: (a, bias, row) → i32. Runs the attempt in row on from sjRead to
// sjSeen: its row there, or 0 once it is settled. sjRead is then the position
// it read to, sjREnd / sjRec the match it recorded.
func (j *streamJumpEmit) decideBody(memIdx int) []byte {
	const la, bias, row = 0, 1, 2
	w := newWbuf(3)
	if j.settle == nil {
		w.i32(0)
		return w.endBody()
	}
	var p, end, x, q, m, re uint32
	w.i32s(&p, &end, &x, &q, &m, &re)
	v := uint32(w.v128L())
	pos := func(dst, off uint32) {
		w.aLoad(la, off)
		w.get(bias)
		w.op(0x6A)
		w.set(dst)
	}
	pos(p, sjRead)
	pos(end, sjSeen)
	// re is the recorded end's address + 1, 0 none.
	splat := func(k uint32) { // the byte at x + k in every lane
		w.get(x)
		if memIdx == 0 {
			w.op(0xFD, 0x07, 0x00)
		} else {
			w.op(0xFD, 0x07, 0x40)
			w.b = utils.AppendULEB128(w.b, uint32(memIdx)) //nolint:gosec // a memory index
		}
		w.b = utils.AppendULEB128(w.b, k)
	}
	skip := func() {
		w.get(p)
		w.set(q)
		out := w.block()
		run := w.loop()
		w.getAdd(p, 16)
		w.get(end)
		w.op(opGTU)
		w.brIf(out)
		w.get(p)
		w.op(0xFD, 0x00, 0x00, 0x00)
		w.set(v)
		for k := range uint32(4) {
			w.get(v)
			splat(k)
			w.op(0xFD, 0x23) // i8x16.eq
			if k > 0 {
				w.op(0xFD, 0x50) // v128.or
			}
		}
		w.op(0xFD, 0x64) // i8x16.bitmask
		w.tee(m)
		w.op(opEQZ)
		w.ifThen()
		w.inc(p, 16)
		w.br(run)
		w.end()
		w.get(p)
		w.get(m)
		w.op(0x68, 0x6A) // ctz
		w.set(p)
		w.end()
		w.end()
		w.cmp(p, opNE, q)
		w.get(x)
		w.tLoad8(memIdx, 4)
		w.op(0x71)
		w.ifThen()
		w.get(p)
		w.set(re)
		w.end()
	}
	step := func(off uint32) {
		w.get(row)
		j.classAt(w, memIdx, j.settleCls, j.settle.nc, p, off)
		w.op(0x6A)
		w.tLoad32(memIdx, 0)
		w.tee(row)
		w.i32(scRecord | scDone | scLoop)
		w.op(0x71)
	}
	unflag := func() {
		w.bits(row, ^int32(scRecord|scDone|scLoop))
		w.set(row)
	}
	recordAt := func(d int32) { // the match ends at p + d
		w.getAdd(p, d+1)
		w.set(re)
	}
	w.getAdd(row, j.settleExits)
	w.tee(x)
	w.tLoad32(memIdx, 0)
	w.ifThen()
	skip()
	w.end()
	out := w.block()
	loop := w.loop()
	{
		evt := w.block()
		one := w.block()
		w.getAdd(p, 8)
		w.get(end)
		w.op(opGTU)
		w.brIf(one)
		var xs [8]int
		for k := 7; k >= 0; k-- {
			xs[k] = w.block()
		}
		turn := w.loop()
		for k := range uint32(8) {
			step(k)
			w.brIf(xs[k])
		}
		w.getAdd(p, 8)
		w.tee(p)
		w.i32(8)
		w.op(0x6A)
		w.get(end)
		w.op(0x4D) // le_u
		w.brIf(turn)
		w.br(one)
		w.end()
		for k := range int32(8) {
			w.end()
			if k > 0 {
				w.inc(p, k)
			}
			w.br(evt)
		}
		w.end()
		single := w.loop()
		w.cmp(p, opGEU, end)
		w.brIf(out)
		step(0)
		w.brIf(evt)
		w.inc(p, 1)
		w.br(single)
		w.end()
		w.op(0x00) // unreachable
		w.end()
	}
	// Steps that only record come in runs.
	last := w.block()
	run := w.loop()
	only := func() {
		w.bits(row, scRecord|scDone|scLoop)
		w.i32(scRecord)
	}
	only()
	w.op(opNE)
	w.brIf(last)
	unflag()
	w.inc(p, 1)
	w.cmp(p, opGEU, end)
	w.ifThen()
	recordAt(-1)
	w.br(out)
	w.end()
	step(0)
	w.i32(scRecord)
	w.op(opEQ)
	w.brIf(run)
	recordAt(-1)
	w.end()
	w.end()
	// The step at p: 0 of a run's end, whose flags may be none at all.
	w.bits(row, scRecord)
	w.ifThen()
	recordAt(0)
	w.end()
	w.bits(row, scDone)
	w.ifThen()
	w.i32(0)
	w.set(row)
	w.br(out)
	w.end()
	w.inc(p, 1)
	w.bits(row, scLoop)
	w.ifThen()
	unflag()
	w.getAdd(row, j.settleExits)
	w.set(x)
	skip()
	w.els()
	unflag()
	w.end()
	w.br(loop)
	w.end()
	w.end()
	w.get(la)
	w.get(p)
	w.get(bias)
	w.op(0x6B)
	w.b = st32(w.b, sjRead)
	w.get(re)
	w.ifThen()
	w.get(la)
	w.getAdd(re, -1)
	w.get(bias)
	w.op(0x6B)
	w.b = st32(w.b, sjREnd)
	w.aStoreConst(la, sjRec, 1)
	w.end()
	w.get(row)
	return w.endBody()
}

// ── next ────────────────────────────────────────────────────────────────────

// sjNext is next's emitter.
type sjNext struct {
	j                        *streamJumpEmit
	w                        *wbuf
	memIdx                   int
	scanFn, decideFn, findFn uint32
	captureFn, shortFn       uint32
	search                   uint32 // the module's search global
	fl, base, bias, from, h  uint32 // positions; h: the end the find works with
	cnt, m, s, e, row, known uint32
	entry, rec, ret, t       uint32
	r, want                  uint32 // i64
	out, wait                int    // labels
}

// nextBody: (a, i, n, n_size, out, cap) → i32.
func (j *streamJumpEmit) nextBody(memIdx, checks int, fns jumpFuncs) []byte {
	x := &sjNext{j: j, w: newWbuf(6), memIdx: memIdx, scanFn: uint32(checks), decideFn: uint32(checks + 1),
		findFn: fns.find, captureFn: fns.capture, shortFn: fns.short, search: fns.search} //nolint:gosec // function indices
	w := x.w
	w.i32s(&x.fl, &x.base, &x.bias, &x.from, &x.h, &x.cnt, &x.m, &x.s, &x.e, &x.row, &x.known,
		&x.entry, &x.rec, &x.ret, &x.t)
	x.r, x.want = w.i64L(), w.i64L()
	w.aLoad(nxA, sfbFatal)
	w.ifThen()
	w.aLoad(nxA, sfbFatal)
	w.ret()
	w.end()
	w.aLoad(nxA, sfbFlags)
	w.tee(x.fl)
	w.i32(sfbDone)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamNextDone)
	w.ret()
	w.end()
	w.get(nxCap)
	w.op(opEQZ)
	w.ifThen()
	w.i32(1)
	w.set(nxCap)
	w.end()
	w.aLoad(nxA, sfbEnd)
	w.tee(x.h)
	w.aLoad(nxA, sfbILen)
	w.op(0x6B)
	w.set(x.base)
	w.setDiff(x.bias, nxI, x.base)
	w.aLoad(nxA, sfbPos)
	w.tee(x.from)
	w.set(x.entry)
	w.i32(-1)
	w.set(x.known)
	if j.unicode {
		w.bits(x.fl, sfbFinish)
		w.op(opEQZ)
		w.ifThen()
		x.dropPartialChar()
		w.end()
	}
	x.newText()

	x.out = w.block()
	x.wait = w.block()
	w.bits(x.fl, sjWaiting)
	w.brIf(x.wait)
	x.resume()
	x.loop()
	w.end() // wait
	x.waitTail()
	w.end() // out
	w.aStoreLocal(nxA, sfbPos, x.from)
	w.aStoreLocal(nxA, sfbFlags, x.fl)
	w.get(x.ret)
	return w.endBody()
}

// dropPartialChar takes a character whose last bytes have not come yet off
// h: 1 to 3 bytes at the end that begin one.
func (x *sjNext) dropPartialChar() {
	w := x.w
	at := func(k int32) { // the byte k before h
		w.getAdd(x.h, -k)
		w.get(x.bias)
		w.op(0x6A, 0x2D, 0x00, 0x00)
	}
	// is reports whether the byte in t is in [lo, hi].
	in := func(l uint32, lo, hi int32) {
		w.getAdd(l, -lo)
		w.i32(hi - lo)
		w.op(0x4D) // le_u
	}
	whole := w.block()
	for k := int32(1); k <= 3; k++ {
		// Fewer than k bytes behind the search position's context: whole.
		w.get(x.h)
		w.get(x.base)
		w.op(0x6B)
		w.i32(k)
		w.op(opLTU)
		w.brIf(whole)
		at(k)
		w.set(x.t)
		if k < 3 {
			w.bits(x.t, 0xC0)
			w.i32(0x80)
			w.op(opEQ)
			w.op(opEQZ)
			w.ifThen()
		}
		// A lead that needs more than k bytes: k = 1 any, 2 those of 3 and 4,
		// 3 those of 4 — its second byte one that may follow it.
		in(x.t, [4]int32{0, 0xC2, 0xE0, 0xF0}[k], 0xF4)
		w.op(opEQZ)
		w.brIf(whole)
		if k > 1 {
			at(k - 1)
			w.set(x.s)
			for _, r := range [][3]int32{{0xE0, 0xA0, 0xBF}, {0xED, 0x80, 0x9F}, {0xF0, 0x90, 0xBF}, {0xF4, 0x80, 0x8F}} {
				if k == 3 && r[0] < 0xF0 {
					continue
				}
				w.get(x.t)
				w.i32(r[0])
				w.op(opEQ)
				in(x.s, r[1], r[2])
				w.op(opEQZ, 0x71)
				w.brIf(whole)
			}
		}
		w.inc(x.h, -k)
		w.br(whole)
		if k < 3 {
			w.end()
		}
	}
	w.end()
}

// newText: when the end the find works with moved, or became the input's, the
// bytes earn the stream its credit and what is kept for one text starts
// afresh; otherwise the notes' addresses, which N may have moved from, are
// set again.
func (x *sjNext) newText() {
	w, j := x.w, x.j
	w.aLoad(nxA, sjSeen)
	w.get(x.h)
	w.op(opNE)
	// finish seen for the first time
	w.bits(x.fl, sfbFinish|sjLast)
	w.i32(sfbFinish)
	w.op(opEQ, 0x72)
	w.ifThen()
	{
		// credit = min(credit + sjEarn × (h − seen), 2^30)
		w.get(nxA)
		w.aLoad(nxA, sjCredit)
		w.op(0xAD) // i64.extend_i32_u
		w.get(x.h)
		w.aLoad(nxA, sjSeen)
		w.op(0x6B, 0xAD)
		w.b = i64c(w.b, sjEarn)
		w.op(0x7E, 0x7C) // mul; add
		w.set(x.r)
		w.get(x.r)
		w.b = i64c(w.b, 1<<30)
		w.get(x.r)
		w.b = i64c(w.b, 1<<30)
		w.op(0x54, 0x1B, 0xA7) // lt_u; select; wrap
		w.b = st32(w.b, sjCredit)
		w.aStoreLocal(nxA, sjSeen, x.h)
		w.flag(x.fl, 0, sjPerText)
		w.bits(x.fl, sfbFinish)
		w.ifThen()
		w.flag(x.fl, sjLast, 0)
		w.end()
		if j.block {
			for off := uint32(0); off < abi.SearchBlockBytes; off += 16 {
				w.get(nxA)
				w.op(0xFD, 0x0C) // v128.const 0
				w.op(make([]byte, 16)...)
				w.op(0xFD, 0x0B, 0x02) // v128.store align=4
				w.b = utils.AppendULEB128(w.b, sjBlock+off)
			}
			if j.notes > 0 {
				w.bits(x.fl, sfbArmed)
				w.ifThen()
				w.aStoreConst(nxA, sjBlock+abi.SearchArmedOff, 1)
				w.end()
			}
			if j.memo > 0 {
				w.bits(x.fl, sfbArmed)
				w.ifThen()
				w.aStoreConst(nxA, sjBlock+abi.SearchBTStateOff, abi.SearchBTTripped)
				w.end()
			}
		}
	}
	if j.notes > 0 || j.memo > 0 {
		w.els()
		for _, k := range x.kept() {
			w.aLoad(nxA, sjBlock+k.ptr)
			w.ifThen()
			w.get(nxA)
			x.keptAt(k)
			w.b = st32(w.b, sjBlock+k.ptr)
			w.end()
		}
	}
	w.end()
}

// sjKept is one of the things the find keeps for a text, in N behind the
// list: its bytes per position, and where the search block holds its address
// and its size.
type sjKept struct {
	per      int32
	ptr, cap uint32
	second   bool
}

func (x *sjNext) kept() []sjKept {
	var out []sjKept
	if x.j.notes > 0 {
		out = append(out, sjKept{per: x.j.notes, ptr: abi.SearchNotesOff, cap: abi.SearchNotesCapOff})
	}
	if x.j.memo > 0 {
		out = append(out, sjKept{per: x.j.memo, ptr: abi.SearchBTMemoOff, cap: abi.SearchBTMemoCapOff, second: len(out) > 0})
	}
	return out
}

// keptAt pushes k's address in N: behind the list, 8-aligned, the memo
// behind the notes.
func (x *sjNext) keptAt(k sjKept) {
	w := x.w
	w.aLoad(nxA, sjRoom)
	w.i32(2)
	w.op(0x74)
	w.i32(7)
	w.op(0x6A)
	if k.second {
		x.textBytes(x.j.notes)
		w.op(0x6A)
	}
	w.i32(-8)
	w.op(0x71)
	w.get(nxN)
	w.op(0x6A)
}

// textBytes pushes (the text's length + 1) × per, rounded up to 8.
func (x *sjNext) textBytes(per int32) {
	w := x.w
	w.get(x.h)
	w.get(x.base)
	w.op(0x6B)
	w.i32(1)
	w.op(0x6A)
	w.i32(per)
	w.op(0x6C)
	w.i32(7)
	w.op(0x6A)
	w.i32(-8)
	w.op(0x71)
}

// setFrom moves the search position to local p, where no non-empty match
// ends unless it stays.
func (x *sjNext) setFrom(p uint32) {
	w := x.w
	w.cmp(p, opNE, x.from)
	w.ifThen()
	w.get(p)
	w.set(x.from)
	w.flag(x.fl, 0, sjAfter)
	w.end()
}

// ifInput emits body for a stream whose input is not finished.
func (x *sjNext) ifInput(body func()) {
	w := x.w
	w.bits(x.fl, sfbFinish)
	w.op(opEQZ)
	w.ifThen()
	body()
	w.end()
}

// decide runs the forward check in local row on, and leaves its row in row.
func (x *sjNext) decide() {
	w := x.w
	w.get(nxA)
	w.get(x.bias)
	w.get(x.row)
	w.call(x.decideFn)
	w.set(x.row)
}

// resume goes on with the attempt left open at the search position: rec is
// then 1 when it is settled as a match, s to e.
func (x *sjNext) resume() {
	w := x.w
	x.ifInput(func() {
		w.aLoad(nxA, sjRow)
		w.tee(x.row)
		w.ifThen()
		x.decide()
		w.aStoreLocal(nxA, sjRow, x.row)
		w.get(x.row)
		w.brIf(x.wait)
		x.settled(x.from)
		w.end()
	})
}

// settled takes over the forward check's answer for the attempt at local at.
func (x *sjNext) settled(at uint32) {
	w := x.w
	w.get(at)
	w.set(x.known)
	w.aLoad(nxA, sjRec)
	w.tee(x.rec)
	w.ifThen()
	w.get(at)
	w.set(x.s)
	w.aLoad(nxA, sjREnd)
	w.set(x.e)
	w.end()
}

// done ends the stream: this call's results first.
func (x *sjNext) done() {
	w := x.w
	w.flag(x.fl, sfbDone, 0)
	w.get(x.cnt)
	w.i32(abi.StreamNextDone)
	w.get(x.cnt)
	w.op(0x1B)
	w.set(x.ret)
	w.br(x.out)
}

// fail ends the stream with code, results first: with some, the next call
// answers it.
func (x *sjNext) fail(code func()) {
	w := x.w
	w.get(nxA)
	code()
	w.b = st32(w.b, sfbFatal)
	w.get(x.cnt)
	w.aLoad(nxA, sfbFatal)
	w.get(x.cnt)
	w.op(0x1B)
	w.set(x.ret)
	w.br(x.out)
}

// wantN asks for an N of the i64 in want, once this call's results are out.
func (x *sjNext) wantN() {
	w := x.w
	w.get(x.cnt)
	w.tee(x.ret)
	w.brIf(x.out)
	w.get(nxOut)
	// Twice as many as it has, so a text that grows with every push does not
	// ask at every push.
	w.get(x.want)
	w.op(0xA7)
	w.tee(x.t)
	w.get(nxNSize)
	w.i32(1)
	w.op(0x74)
	w.tee(x.m)
	w.get(x.t)
	w.get(x.m)
	w.op(opGTU)
	w.get(nxNSize)
	w.i32(1 << 30)
	w.op(opGEU, 0x72) // or n_size ≥ 2^30: twice that is no size
	w.op(0x1B)
	w.b = st32(w.b, 0)
	w.i32(abi.StreamNextWantNotes)
	w.set(x.ret)
	w.br(x.out)
}

// loop is the search; it leaves by branching to out or wait.
func (x *sjNext) loop() {
	w, j := x.w, x.j
	loop := w.loop()
	w.cmp(x.cnt, opEQ, nxCap)
	w.ifThen()
	w.get(x.cnt)
	w.set(x.ret)
	w.br(x.out)
	w.end()
	report := w.block()
	w.get(x.rec)
	w.brIf(report)
	w.cmp(x.from, opGTU, x.h)
	w.ifThen()
	x.done() // only a finished input's find passes its end
	w.end()
	x.ifInput(func() {
		x.list()
		// m: the earliest open start, h with none.
		pop := w.loop()
		w.get(x.h)
		w.set(x.m)
		w.aLoad(nxA, sjCount)
		w.tee(x.t)
		w.ifThen()
		{
			w.get(nxN)
			w.getAdd(x.t, -1)
			w.i32(2)
			w.op(0x74, 0x6A)
			w.b = ld32(w.b, 0)
			w.tee(x.m)
			w.get(x.from)
			w.op(opLTU)
			w.cmp(x.m, opEQ, x.known)
			w.op(0x72)
			if j.maxLen >= 0 && (j.open.loosened > 0 || j.settle == nil) && j.maxLen < math.MaxInt32-3 {
				// Older than the longest match: settled, whatever the checks
				// say. Three bytes more where a character may be incomplete.
				age := int32(j.maxLen) //nolint:gosec // checked above
				if j.unicode {
					age += 3
				}
				w.get(x.h)
				w.get(x.m)
				w.op(0x6B)
				w.i32(age)
				w.op(opGTU, 0x72)
			}
			w.ifThen()
			w.get(nxA)
			w.getAdd(x.t, -1)
			w.b = st32(w.b, sjCount)
			w.br(pop)
			w.end()
		}
		w.end()
		w.end()
		// Nothing left to search.
		w.cmp(x.from, opEQ, x.h)
		w.brIf(x.wait)
		// An attempt open where the search begins is most often the one the
		// last call waited for: its answer needs no find.
		if j.settle != nil {
			w.cmp(x.m, opEQ, x.from)
			w.cmp(x.from, opEQ, x.entry)
			w.op(0x71)
			w.ifThen()
			x.decideAt(report)
			w.br(loop)
			w.end()
		}
	})
	x.find()
	x.ifInput(func() {
		w.cmp(x.s, opGEU, x.m)
		w.ifThen()
		if j.settle != nil {
			// Not a match that starts there: a loosened check may still list
			// a start that is settled.
			w.cmp(x.s, opEQ, x.m)
			if j.open.loosened > 0 {
				w.op(0x1A) // drop
				w.i32(1)
			}
			w.cmp(x.m, opLTU, x.h)
			w.op(0x71)
			w.cmp(x.m, opNE, x.known)
			w.op(0x71)
			w.ifThen()
			x.decideAt(report)
			w.br(loop)
			w.end()
		}
		if j.begin {
			w.cmp(x.m, opEQ, x.h)
			w.ifThen()
			x.done()
			w.end()
		}
		x.setFrom(x.m)
		w.br(x.wait)
		w.end()
	})
	w.end() // report
	w.i32(0)
	w.set(x.rec)
	if j.groups != nil && j.groups.edge {
		x.waitForEdge()
	}
	// Not the empty match right behind the match before it.
	w.cmp(x.s, opEQ, x.e)
	w.bits(x.fl, sjAfter)
	w.i32(0)
	w.op(opNE, 0x71)
	w.cmp(x.s, opEQ, x.from)
	w.op(0x71, opEQZ)
	w.ifThen()
	w.get(nxOut)
	w.get(x.cnt)
	if g := j.groups; g != nil {
		w.i32(int32(abi.StreamGroupsEntryBytes(g.count))) //nolint:gosec // a result's size
		w.op(0x6C, 0x6A)
		w.set(x.t)
		x.fillGroups()
	} else {
		w.i32(3)
		w.op(0x74, 0x6A)
		w.tee(x.t)
		w.get(x.s)
		w.b = st32(w.b, 0)
		w.get(x.t)
		w.get(x.e)
		w.b = st32(w.b, 4)
	}
	w.inc(x.cnt, 1)
	w.end()
	if j.begin {
		x.done() // it matches only at the text's first byte
	}
	w.cmp(x.e, opEQ, x.s)
	w.ifThen()
	w.flag(x.fl, 0, sjAfter)
	w.getAdd(x.s, 1)
	w.set(x.from)
	w.els()
	w.flag(x.fl, sjAfter, 0)
	w.get(x.e)
	w.set(x.from)
	w.end()
	w.br(loop)
	w.end() // loop
}

// list makes the open starts' list, once per text: the credit pays for it.
func (x *sjNext) list() {
	w := x.w
	w.bits(x.fl, sjScanned)
	w.op(opEQZ)
	w.ifThen()
	w.bits(x.fl, sjScanning)
	w.op(opEQZ)
	w.ifThen()
	{
		w.setDiff(x.t, x.h, x.from)
		w.aLoad(nxA, sjCredit)
		w.get(x.t)
		w.op(opLTU)
		w.bits(x.fl, abi.StreamFindNoAllowance)
		w.op(opEQZ, 0x71)
		w.ifThen()
		w.flag(x.fl, sjPoor, 0)
		w.br(x.wait)
		w.end()
		w.get(nxA)
		w.aLoad(nxA, sjCredit)
		w.get(x.t)
		w.op(0x6B)
		w.b = st32(w.b, sjCredit)
		w.aStoreLocal(nxA, sjScanP, x.h)
		w.aStoreConst(nxA, sjScanE, x.j.openStart)
		w.aStoreConst(nxA, sjCount, 0)
		w.flag(x.fl, sjScanning, 0)
	}
	w.end()
	w.aStoreLocal(nxA, sfbPos, x.from)
	scan := w.loop()
	w.get(nxA)
	w.get(x.bias)
	w.get(nxN)
	w.call(x.scanFn)
	w.ifThen()
	{
		// Room for twice as many.
		w.aLoad(nxA, sjRoom)
		w.i32(1)
		w.op(0x74)
		w.tee(x.t)
		w.i32(sjListMin)
		w.get(x.t)
		w.i32(sjListMin)
		w.op(opGTU, 0x1B)
		w.tee(x.t)
		w.op(0xAD)
		w.b = i64c(w.b, 4)
		w.op(0x7E)
		w.tee(x.want)
		w.get(nxNSize)
		w.op(0xAD, 0x56) // extend_u; gt_u
		w.ifThen()
		x.wantN()
		w.end()
		w.aStoreLocal(nxA, sjRoom, x.t)
		w.br(scan)
	}
	w.end()
	w.end()
	w.flag(x.fl, sjScanned|sjFresh, sjScanning)
	w.end()
}

// decideAt asks the forward check about the start m: settled as a match, on
// to report; as no match, falls through; open, waits there. Its reading is
// paid for by the credit; without credit left a second one in this text is
// not started, and the stream waits there.
func (x *sjNext) decideAt(report int) {
	w := x.w
	w.aLoad(nxA, sjCredit)
	w.bits(x.fl, sjFresh|abi.StreamFindNoAllowance)
	w.op(0x72, opEQZ)
	w.ifThen()
	x.setFrom(x.m)
	w.br(x.wait)
	w.end()
	w.flag(x.fl, 0, sjFresh)
	w.aStoreLocal(nxA, sjRead, x.m)
	w.aStoreConst(nxA, sjRec, 0)
	// The start row, by the byte before.
	w.cmp(x.m, opNE, x.base)
	w.ifResult(0x7F)
	w.setSum(x.t, x.m, x.bias)
	w.getAdd(x.t, -1)
	w.op(0x2D, 0x00, 0x00)
	w.tLoad8(x.memIdx, x.j.kinds)
	w.els()
	w.i32(int32(skBound))
	w.end()
	w.i32(x.j.settleRow)
	w.op(0x6C)
	w.i32(x.j.settleRows)
	w.op(0x6A)
	w.set(x.row)
	x.decide()
	// credit = max(credit − read, 0)
	w.aLoad(nxA, sjRead)
	w.get(x.m)
	w.op(0x6B)
	w.set(x.t)
	w.get(nxA)
	w.aLoad(nxA, sjCredit)
	w.get(x.t)
	w.op(0x6B)
	w.i32(0)
	w.aLoad(nxA, sjCredit)
	w.get(x.t)
	w.op(opGTU, 0x1B)
	w.b = st32(w.b, sjCredit)
	w.get(x.row)
	w.ifThen()
	w.aStoreLocal(nxA, sjRow, x.row)
	x.setFrom(x.m)
	w.br(x.wait)
	w.end()
	x.settled(x.m)
	w.get(x.rec)
	w.brIf(report)
}

// find calls the find from the search position: s to e, or s past h with no
// match — where the input is finished, the stream is done.
func (x *sjNext) find() {
	w, j := x.w, x.j
	if len(x.kept()) > 0 {
		x.giveKept()
	}
	if j.block {
		w.b = gget(w.b, x.search)
		w.set(x.t)
		w.getAdd(nxA, sjBlock)
		w.b = gset(w.b, x.search)
	}
	w.get(nxI)
	w.get(x.h)
	w.get(x.base)
	w.op(0x6B)
	w.get(x.from)
	w.get(x.base)
	w.op(0x6B)
	w.call(x.findFn)
	w.set(x.r)
	if j.block {
		w.get(x.t)
		w.b = gset(w.b, x.search)
	}
	w.get(x.r)
	w.b = i64c(w.b, 0)
	w.op(0x53) // i64.lt_s
	w.ifThen()
	{
		w.get(x.r)
		w.b = i64c(w.b, -1)
		w.op(0x52) // i64.ne
		w.ifThen()
		x.fail(func() {
			w.get(x.r)
			w.op(0xA7)
		})
		w.end()
		w.bits(x.fl, sfbFinish)
		w.ifThen()
		x.done()
		w.end()
		w.i32(-1)
		w.set(x.s)
	}
	w.els()
	{
		w.get(x.r)
		w.b = i64c(w.b, 32)
		w.op(0x88, 0xA7) // shr_u; wrap
		w.get(x.base)
		w.op(0x6A)
		w.set(x.s)
		w.get(x.r)
		w.op(0xA7)
		w.get(x.base)
		w.op(0x6A)
		w.set(x.e)
	}
	w.end()
}

// giveKept hands the find its notes and its memo, zeroed, once it asks for
// them: N is grown when they do not fit, and the find goes on without them
// where they would be over 1 GiB.
func (x *sjNext) giveKept() {
	w, j := x.w, x.j
	asks := func(k sjKept) {
		if k.ptr == abi.SearchNotesOff {
			w.aLoad(nxA, sjBlock+abi.SearchArmedOff)
			w.i32(0)
			w.op(opNE)
		} else {
			w.aLoad(nxA, sjBlock+abi.SearchBTStateOff)
			w.i32(abi.SearchBTTripped)
			w.op(opEQ)
		}
		w.aLoad(nxA, sjBlock+k.ptr)
		w.op(opEQZ, 0x71)
	}
	ks := x.kept()
	for i, k := range ks {
		asks(k)
		if i > 0 {
			w.op(0x72)
		}
	}
	w.bits(x.fl, sjNoNotes)
	w.op(opEQZ, 0x71)
	w.ifThen()
	{
		// want = the list, 8-aligned, and (h − base + 1) × both
		w.aLoad(nxA, sjRoom)
		w.op(0xAD)
		w.b = i64c(w.b, 4)
		w.op(0x7E)
		w.get(x.h)
		w.get(x.base)
		w.op(0x6B, 0xAD)
		w.b = i64c(w.b, 1)
		w.op(0x7C)
		w.b = i64c(w.b, int64(j.notes+j.memo))
		w.op(0x7E, 0x7C)
		w.b = i64c(w.b, 24) // the three roundings
		w.op(0x7C)
		w.tee(x.want)
		w.b = i64c(w.b, 1<<30)
		w.op(0x56)
		w.ifThen()
		w.flag(x.fl, sjNoNotes, 0)
		w.els()
		w.get(x.want)
		w.get(nxNSize)
		w.op(0xAD, 0x56)
		w.ifThen()
		x.wantN()
		w.end()
		for _, k := range ks {
			asks(k)
			w.ifThen()
			x.keptAt(k)
			w.tee(x.t)
			w.i32(0)
			x.textBytes(k.per)
			w.op(0xFC, 0x0B, 0x00) // memory.fill
			w.aStoreLocal(nxA, sjBlock+k.ptr, x.t)
			w.get(nxA)
			x.textBytes(k.per)
			w.b = st32(w.b, sjBlock+k.cap)
			w.end()
		}
		w.end()
	}
	w.end()
}

// waitTail: nothing more to do until more input comes. This call's results
// first; then the limit is judged and next answers NEED INPUT with the keep
// count.
func (x *sjNext) waitTail() {
	w, j := x.w, x.j
	w.flag(x.fl, sjWaiting, 0)
	w.get(x.cnt)
	w.tee(x.ret)
	w.brIf(x.out)
	w.get(nxOut)
	w.aLoad(nxA, sfbEnd)
	w.get(x.from)
	w.op(0x6B)
	w.tee(x.t)
	w.b = st32(w.b, 0)
	if j.limit.IsSet() && j.limit.Bytes() < 1<<31 {
		w.get(x.t)
		w.i32(int32(j.limit.Bytes())) //nolint:gosec // checked
		w.op(opGTU)
		w.bits(x.fl, sjPoor)
		w.op(opEQZ, 0x71)
		w.ifThen()
		x.fail(func() { w.i32(abi.StreamInputBufferCap) })
		w.end()
	}
	w.get(x.t)
	w.i32(math.MinInt32)
	w.op(opGTU)
	w.ifThen()
	x.fail(func() { w.i32(abi.StreamAttemptTooOld) })
	w.end()
	w.flag(x.fl, sfbRebase, 0)
}

// reported is the stream's entry in the report.
func (j *streamJumpEmit) reported() ReportStream {
	sz := j.size()
	decides := "as soon as it is certain"
	switch {
	case sz.LateBy > 0:
		decides = fmt.Sprintf("once its start is more than %d B old, or the input ends", sz.LateBy)
	case sz.LateBy < 0:
		decides = "possibly late: when max_input_buffer is reached or the input ends, at worst"
	}
	of, how := "find_func", ""
	if g := j.groups; g != nil {
		of, how = "groups_func", ", then "+[...]string{
			jgAffix:  "the group read off the match",
			jgPass:   "one pass over the match for its groups",
			jgWindow: "Backtracking over the match for its groups",
			jgMatch:  "the capture engine over the match for its groups",
			jgNative: "the whole-input groups search at the match's start",
		}[g.kind]
	}
	return ReportStream{Export: j.export, Of: of, Shape: "find",
		Automaton: "the whole-input find over the kept bytes" + how + "; states: the check for open starts", States: j.open.n, Classes: len(j.open.reps),
		StateBytes: sz.StateBytes, OutBytes: sz.OutBytes, InputMin: sz.InputMin,
		Decides: decides, MaxInputBuffer: int64(j.limit.Bytes()), Unbounded: j.maxLen < 0} //nolint:gosec // a configured size
}
