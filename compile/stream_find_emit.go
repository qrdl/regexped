package compile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/utils"
)

// A pattern's streaming FIND, in WASM: the `find` stream shape
// (stream_emit.go has the conventions every stream keeps).
//
//	<f>_open(a, a_size) -> i32                 0, or abi.StreamBlockTooSmall
//	<f>_discardable(a) -> i32                  bytes at I's start not needed any more
//	<f>_push(a, dropped, written) -> i32       records the stub's move and copy
//	<f>_next(a, i, n, n_size, out, cap) -> i32 results, NEED INPUT, DONE
//	<f>_finish(a) -> i32                       the end of the input
//	<f>_rebase(a, y) -> i32                    the next byte pushed is position y
//
// The STUB owns the input buffer I: it drops, moves, grows and copies, and
// tells the module what it did through push; next is handed I's address on
// every call. The module keeps in the state block only positions and the
// count of bytes I holds, so the byte at stream position q is at
// i + q − (end − ilen), end being the position of the next byte pushed.
//
// next walks the streaming find automaton (stream_auto.go) from the read
// position: each transition's action (a record, register copies, a fresh
// register, a decision) is straight-line code dispatched by its index. A
// record stores the match and the restart its decision will take — the
// state and the position the next attempt starts from (the match's end, or
// one past an empty match) — so a decision writes the result and moves the
// read position back to the restart: the bytes read past the match are read
// again, which is why the module needs I from the recorded end (discardable).
// At the end of what was pushed, before finish, next answers NEED INPUT with
// the KEEP COUNT: the bytes since the earliest start of a match not reported
// yet. Registers live in locals for the call.

// The find stream's state block.
const (
	sfbState  = 0
	sfbPos    = 4  // the read position
	sfbEnd    = 8  // the position of the next byte pushed
	sfbILen   = 12 // the bytes I holds
	sfbMS     = 16 // the recorded match
	sfbME     = 20
	sfbRP     = 24 // where the next attempt starts once it is decided
	sfbRS     = 28 // …and in which state
	sfbFlags  = 32
	sfbFatal  = 36 // a fatal code, 0 none
	sfbRegs   = 40 // the registers, 4 bytes each
	sfbFinish = 1  // flags
	sfbDone   = 2  // complete: nothing more will come
	sfbRebase = 4  // rebase allowed
)

// Per-state info: the live registers, whether a match is recorded, whether
// the state is dead, whether its last register is a pending start, and the
// end-of-input action (0 none).
const (
	sfiRegsMask = 0xFFF
	sfiMatched  = 1 << 12
	sfiDead     = 1 << 13
	sfiPend     = 1 << 14
	sfiEOFShift = 16
)

// sfCode is one action's code: what stream_auto.go's sfAction does, plus
// what the WASM needs that the interpreter computes when deciding.
type sfCode struct {
	rec      int32 // sfNoRec, sfFreshReg or a register
	recEmpty bool
	copies   [][2]int32
	fresh    int32
	final    bool
	rej      bool
	deadNext bool  // the next state is dead: the stream is complete
	rs       int32 // with a record: the restart state of its decision
	eof      bool  // an end-of-input action: no byte consumed
	// skip: the next state has a loop skip (stream_loop_skip.go), this one's
	// index + 1: the plain walk crosses its run right after the byte.
	skip int32
	// recCaps: a groups stream's record's capture slots 2… (registers,
	// sfFreshReg, capUnset).
	recCaps []int32
}

func (c sfCode) key() string { return fmt.Sprint(c) }

// streamFindEmit is a streaming find_func: its tables, laid out, and what its
// bodies need.
type streamFindEmit struct {
	export string
	// groups: a GROUPS stream (groups_func), its declared group count, group
	// 0 included; 0 for a find stream. Its automaton carries the capture
	// slots (buildStreamGroups), a result is groups × {start, end}, and a
	// position stops at streamGroupsMaxPos.
	groups int
	batch  bool   // the entry's batch: true
	pend   bool   // a state holds a pending start (Unicode mode)
	prefix []byte // the idle skip's prefix literal (D19 (b)); nil: the exit-set skip
	// lead: prefix is an INNER literal (stream_innerlit.go) with at most
	// lead bytes of a match before it; 0: a prefix. fold: its case-folded
	// letters, nil for none.
	lead     int32
	fold     []bool
	auto     *streamAuto
	readPast int
	limit    config.MemorySize // max_input_buffer
	codes    []sfCode          // index 1..; 0 is "no action"
	cmapOff  int32
	infoOff  int32
	transOff int32
	start    int32 // the start state, in the walk's terms (stateOf)
	// rowR: the state kept as a ROW OFFSET (rowR bytes a row), in the walk,
	// the state block and every table a body reads; 0: as a state number.
	// One table at transOff: a row is the state's nc entries (the next row's
	// offset | the action index << roActShift; a step into an idle state with
	// no action carries roIdle, so the unrolled walk leaves for the skip),
	// then its info (infoOff is that column's offset), then, unbounded, its
	// notes row entry (rowOff); the class map at cmapOff holds class × 4. A
	// step is then a load, a load, an add and a load, and the walk takes
	// eight of them a turn. Where the offsets do not fit roRowBits, over 64
	// classes or with roIdle actions or more, the walk keeps state numbers
	// over separate tables: the class map, info at infoOff (4 bytes a state),
	// the entries at transOff (next state | action << 16), the notes rows at
	// rowOff (u16). Measured (perftest finds, 64 KB chunks): total fuel
	// −6.3%, email-domain-find 29.9 → 14.9 fuel/byte, url-find +9.3%; WAF
	// sets with side-by-side members on dense input median −11.5%.
	rowR int32

	// An UNBOUNDED read-past: the kept bytes' cap, and the
	// notes (stream_notes.go) — a record of recBytes per byte, one bit per
	// row; rowOff the per-state row table (u16: row + 1, the rejected flag in
	// bit 15; 0 not a row); the ring's sizes, in records.
	unbounded bool
	keptCap   uint32
	recBytes  int32
	rowOff    int32
	minRecs   uint32
	maxRecs   uint32

	// The IDLE SKIP (stream_skip.go): perm renumbers the automaton's states
	// (old → emitted) so its idle states come first, nIdle of them; exit is
	// the bytes that can leave idleness, second (pair) the bytes after an
	// exit byte that keep it left; idleOff the per-byte idle state (u16).
	perm    []int32
	skip    bool
	pair    bool
	nIdle   int32
	exit    []byte
	second  []byte
	fused   *pairTables // the two probed as one (fusedPair)
	idleOff int32
	// A set's existence product has several groups of idle states (members
	// found are out of it): idleNextOff, when not 0, is each idle state's
	// successor by kind of byte (u16 × 4), kindOff the byte → kind table.
	idleNextOff, kindOff int32

	// The LOOP SKIPS (stream_loop_skip.go), and each state's (the
	// automaton's numbering; a loop skip's index + 1, 0 none). A step INTO a
	// state with one carries it in its action (sfCode.skip), so a byte that
	// enters no loop pays nothing for them.
	loops  []*loopSkip
	loopAt []int32

	// sm: a SET member run side by side (stream_set_find.go), nil for a
	// pattern's stream.
	sm *sfSetMode

	// whole: a groups_func over a text given whole (whole_groups.go): no
	// state block, one match a call. startOff is the state a search starts in
	// by the byte before it (u16 × 256), 0 when it is one state whatever the
	// byte.
	whole bool
	// noMatch: prefer-no-match, so the idle skip is emitted whatever starts a match.
	noMatch bool
	// longRuns: prefer-match on a groups pass, so its loops over whole
	// characters are crossed 16 bytes at a time where only a rare byte can end
	// one inside a match (`\pL+` before an `=`). Not without the hint: a run
	// of a few letters costs more by the skip than by the walk.
	longRuns bool
	startOff int32
	noIdle   bool // no idle state: the groups pass, one attempt
}

// emitted is the automaton's state s in the emitted numbering (a set
// product's states have only one).
func (f *streamFindEmit) emitted(s int32) int32 {
	if f.perm == nil {
		return s
	}
	return f.perm[s]
}

// sfSetMode is what a set member's find stream does differently: its results
// carry the member's id ({id, start, end}, 12 bytes), its walk stops at the
// window limit the set's next stores right after its block (returning
// sfWindow there), and its notes are one column of the set's shared ring — a
// record is stride bytes, this member's recBytes of them from col.
type sfSetMode struct {
	id     uint32
	stride int32
	col    int32
}

// sfWindow is a set member's next stopping at the window limit.
const sfWindow = 0x40000002

// The notes fields of an unbounded find's state block, after the registers
// (notesBase): the arming judge (i64: waste − 4 × progress), the frontier
// (one past the furthest position read), the ring's count bias (a byte's
// record number is its position + delta, which rebase keeps), the last
// restart position, the state and position after the last record (the tail a
// decision notes; state −1: none), the ring's records worked with, and the
// records it wants.
const (
	sfnJudge  = 0
	sfnHi     = 8
	sfnDelta  = 12
	sfnLastRP = 16
	sfnRecSt  = 20
	sfnRecPos = 24
	sfnNRecs  = 28
	sfnWant   = 32
	sfnBytes  = 40
)

// sfbArmed is the flag of an armed stream: it walks with notes.
const sfbArmed = abi.StreamFindArmed

// sfRowRejected marks a row whose recorded match a guard drops.
const sfRowRejected = 0x8000

// The row-offset table's entries (streamFindEmit.rowR): the next row's
// offset in the low roRowBits, the action index above roActShift; roIdle is a
// step into an idle state with no action.
const (
	roRowBits  = 20
	roActShift = 20
	roIdle     = 0xFFF
)

// stateOf is the emitted state s in the walk's terms: its row offset, or s.
func (f *streamFindEmit) stateOf(s int32) int32 {
	if f.rowR > 0 {
		return s * f.rowR
	}
	return s
}

// capOff is where a groups stream keeps the recorded match's capture slots
// in its state block, 4 bytes each, after the registers.
func (f *streamFindEmit) capOff() uint32 {
	return uint32(sfbRegs + 4*f.auto.maxRegs) //nolint:gosec // a small offset
}

func (f *streamFindEmit) notesBase() uint32 {
	return (f.capOff() + uint32(4*f.auto.nslots) + 7) &^ 7 //nolint:gosec // a small offset
}

func (f *streamFindEmit) blockBytes() int {
	if f.unbounded {
		return int(f.notesBase()) + sfnBytes
	}
	return int(f.capOff()) + 4*f.auto.nslots
}

// entryBytes is a groups stream's one result's bytes in out: {start, end} for
// each group.
func (f *streamFindEmit) entryBytes() int { return abi.StreamGroupsEntryBytes(f.groups) }

// streamGroupsMaxPos is the largest position a groups stream takes: a slot
// of 2^32 − 1 is a group that took no part. pushBody and rebaseBody both
// refuse a position above it.
const streamGroupsMaxPos = 0xFFFFFFFE

// size is the find stream's StreamSize.
func (f *streamFindEmit) size() StreamSize {
	sz := StreamSize{StateBytes: f.blockBytes(), OutBytes: f.entryBytes(),
		InputMin: f.readPast + 4, MaxInputBuffer: f.limit, Groups: f.groups, Batch: f.batch}
	if f.groups > 0 {
		sz.Answer = StreamAnswerGroups
	}
	if f.unbounded {
		sz.NotesMax = int64(f.recBytes) * int64(f.maxRecs)
	}
	return sz
}

// streamKeptBuffer is the input buffer a stream that keeps at most kept bytes
// may take: the kept bytes twice, so moving them down before a push is at
// most one copy per byte pushed, and room for a character on each side.
func streamKeptBuffer(kept config.MemorySize) config.MemorySize {
	return config.MemorySizeOf(min(2*kept.Bytes()+2*sjContext, math.MaxInt32))
}

// notesRecs is the ring's records for a cap of kept bytes: a power of two at
// least the cap, its bytes within 2^30; and the fewest a stream starts with
// when the bytes it may re-read do not ask for more (8: a stream armed with
// little to re-read grows its ring — and moves its records — early).
func notesRecs(keptCap uint64, recBytes int) (minRecs, maxRecs uint32) {
	maxRecs = 1
	for uint64(maxRecs) < keptCap && uint64(maxRecs)*2*uint64(recBytes) <= 1<<30 {
		maxRecs *= 2
	}
	return min(8, maxRecs), maxRecs
}

// errStreamTooLarge: an automaton within its state limit that has no emitted
// form.
var errStreamTooLarge = errors.New("too large to stream")

// newStreamFindEmit lays out the find automaton d (its read-past checked)
// from tableBase: the emit, its tables' bytes, and one past them. sm: a set
// member's (the set checks max_input_buffer against all its automata).
func newStreamFindEmit(d *streamAuto, owner, export string, st config.StreamingConfig, tableBase int64, sm *sfSetMode) (*streamFindEmit, []byte, int64, error) {
	rpast := d.readPast()
	unbounded := rpast == streamReadPastUnbounded
	if unbounded {
		// K is the cap: the most bytes a stream may keep past a match.
		rpast = int(min(st.MaxInputBuffer.Bytes(), 1<<31-5)) //nolint:gosec // capped
	} else if mib := st.MaxInputBuffer; sm == nil && mib.IsSet() && mib.Bytes() < uint64(rpast+4) { //nolint:gosec // a small bound
		return nil, nil, 0, fmt.Errorf("%s: streaming: {max_input_buffer: %s} is below the %d bytes a STREAMING %s of it needs "+
			"(%d bytes it may keep past a match, plus 4); raise max_input_buffer to at least %d, or turn streaming off for it",
			owner, mib, rpast+4, d.search(), rpast, rpast+4)
	}
	if d.maxRegs > sfiRegsMask {
		what := "find"
		if d.nslots > 0 {
			what = "groups"
		}
		return nil, nil, 0, fmt.Errorf("%s: %w: its streaming %s automaton needs %d registers, over %d; turn streaming off for it", owner, errStreamTooLarge, what, d.maxRegs, sfiRegsMask)
	}
	f := &streamFindEmit{export: export, auto: d, readPast: rpast, limit: st.MaxInputBuffer,
		unbounded: unbounded, sm: sm}
	return f.layout(owner, st, tableBase)
}

// layout lays f's tables out from tableBase: the emit, its tables' bytes, and
// one past them.
func (f *streamFindEmit) layout(owner string, st config.StreamingConfig, tableBase int64) (*streamFindEmit, []byte, int64, error) {
	d, sm, unbounded := f.auto, f.sm, f.unbounded
	if unbounded {
		f.limit = streamKeptBuffer(st.MaxInputBuffer)
		f.keptCap = uint32(min(st.MaxInputBuffer.Bytes(), 0xFFFFFFFF)) //nolint:gosec // capped
		f.recBytes = int32(d.notesRecordBytes())                       //nolint:gosec // ≤ 255
		stride := d.notesRecordBytes()
		if sm != nil {
			stride = int(sm.stride)
		}
		f.minRecs, f.maxRecs = notesRecs(st.MaxInputBuffer.Bytes(), stride)
	}
	f.codes = []sfCode{{}}
	idx := map[string]int{}
	add := func(c sfCode) int {
		k := c.key()
		if i, ok := idx[k]; ok {
			return i
		}
		idx[k] = len(f.codes)
		f.codes = append(f.codes, c)
		return len(f.codes) - 1
	}
	n, nc := len(d.states), d.nclass()
	f.planIdleSkip()
	f.planLoopSkips()
	trans := make([]uint32, n*nc)
	info := make([]uint32, n)
	for s := 0; s < n; s++ {
		st := d.states[s]
		for cl := 0; cl < nc; cl++ {
			i := s*nc + cl
			to := int(d.trans[i])
			at := int(f.perm[s])*nc + cl
			a := d.actions[d.act[i]]
			c := sfCode{rec: a.rec, recEmpty: a.recEmpty, copies: a.copies, fresh: a.fresh, final: a.final, rej: a.rej, recCaps: a.recCaps}
			if a.rec != sfNoRec && !f.whole {
				c.rs = f.restartAfter(st, a.rec, a.recEmpty, d.reps[cl])
			}
			if to != d.final && d.dead[to] {
				c.deadNext = true
			}
			v := uint32(0)
			if to != d.final {
				v = uint32(f.perm[to]) //nolint:gosec // under 2^16
				if f.loopAt != nil && !a.final && !c.deadNext {
					c.skip = f.loopAt[to]
				}
			}
			if a.rec != sfNoRec || len(a.copies) > 0 || a.fresh >= 0 || a.final || c.deadNext || c.skip != 0 {
				v |= uint32(add(c)) << 16 //nolint:gosec // checked below
			}
			trans[at] = v
		}
		e := d.eof[s]
		inf := uint32(st.nregs) //nolint:gosec // ≤ sfiRegsMask
		if st.matched {
			inf |= sfiMatched
		}
		if d.dead[s] {
			inf |= sfiDead
		}
		if st.pend {
			inf |= sfiPend
			f.pend = true
		}
		switch e.kind {
		case sfEOFRecorded:
			inf |= uint32(add(sfCode{rec: sfNoRec, fresh: -1, final: true, rej: e.rej, eof: true})) << sfiEOFShift //nolint:gosec // checked below
		case sfEOFHit:
			c := sfCode{rec: e.rec, recEmpty: e.recEmpty, fresh: -1, final: true, rej: e.rej, eof: true, recCaps: e.recCaps}
			if !f.whole {
				c.rs = f.restartAfter(st, e.rec, e.recEmpty, -1)
			}
			inf |= uint32(add(c)) << sfiEOFShift //nolint:gosec // checked below
		}
		info[f.perm[s]] = inf
	}
	if err := f.checkLoopSkips(trans); err != nil {
		return nil, nil, 0, err
	}
	if len(f.codes) > 0xFFFF {
		if f.whole {
			return nil, nil, 0, errWholeTooLarge
		}
		return nil, nil, 0, fmt.Errorf("%s: %w: its streaming automaton has %d actions, over 65,535; turn streaming off for it", owner, errStreamTooLarge, len(f.codes)-1)
	}
	f.cmapOff = int32(tableBase) //nolint:gosec // a table address
	cols := nc + 1               // the entries, then the info column
	if unbounded {
		cols++ // the notes row column
	}
	var size int
	if nc <= 64 && len(f.codes) < roIdle && n*cols*4 <= 1<<roRowBits {
		f.rowR = int32(cols * 4) //nolint:gosec // ≤ 264
		f.transOff = f.cmapOff + 256
		f.infoOff = f.transOff + int32(4*nc) //nolint:gosec // ≤ 256
		f.rowOff = f.infoOff + 4
		size = 256 + 4*n*cols
	} else {
		f.infoOff = f.cmapOff + 256
		f.transOff = f.infoOff + int32(4*n) //nolint:gosec // a state count
		size = 256 + 4*n + 4*n*nc
		if unbounded {
			f.rowOff = f.transOff + int32(4*n*nc) //nolint:gosec // a table size
			size += 2 * n
		}
	}
	if f.skip && f.nIdle > 1 {
		f.idleOff = f.cmapOff + int32(size) //nolint:gosec // a table size
		size += 512
	}
	if f.whole && len(f.startStates()) > 1 {
		if f.startOff = f.idleOff; f.startOff == 0 {
			f.startOff = f.cmapOff + int32(size) //nolint:gosec // a table size
			size += 512
		}
	}
	for _, l := range f.loops {
		if _, ok := l.constAfter(); ok {
			continue // no table: its runs end in one state
		}
		l.tabOff = f.cmapOff + int32(size) //nolint:gosec // a table size
		size += 512
	}
	data := make([]byte, size)
	rowEntry := func(st int32) uint32 {
		v := uint32(0)
		for r, rs := range d.rows {
			if rs == st {
				v = uint32(r + 1) //nolint:gosec // ≤ 2,040 rows
				if d.states[st].rejected {
					v |= sfRowRejected
				}
			}
		}
		return v
	}
	if f.rowR > 0 {
		for c := 0; c < 256; c++ {
			data[c] = d.classOf[c] * 4
		}
		at := func(s, col int) []byte { return data[256+4*(s*cols+col):] }
		for i, v := range trans {
			to, act := v&0xFFFF, v>>16
			if act == 0 && f.skip && int32(to) < f.nIdle { //nolint:gosec // under 2^16
				act = roIdle
			}
			binary.LittleEndian.PutUint32(at(i/nc, i%nc), to*uint32(f.rowR)|act<<roActShift) //nolint:gosec // checked above
		}
		for s, v := range info {
			binary.LittleEndian.PutUint32(at(s, nc), v)
		}
		if unbounded {
			for _, st := range d.rows {
				binary.LittleEndian.PutUint32(at(int(f.perm[st]), nc+1), rowEntry(st))
			}
		}
	} else {
		copy(data, d.classOf[:])
		for s, v := range info {
			binary.LittleEndian.PutUint32(data[256+4*s:], v)
		}
		for i, v := range trans {
			binary.LittleEndian.PutUint32(data[256+4*n+4*i:], v)
		}
		if unbounded {
			at := 256 + 4*n + 4*n*nc
			for _, st := range d.rows {
				binary.LittleEndian.PutUint16(data[at+2*int(f.perm[st]):], uint16(rowEntry(st))) //nolint:gosec // 16 bits
			}
		}
	}
	if off := max(f.idleOff, f.startOff); off != 0 {
		at := int(off - f.cmapOff)
		for c := 0; c < 256; c++ {
			binary.LittleEndian.PutUint16(data[at+2*c:], uint16(f.perm[d.restart[streamKind(c)][0][0]])) //nolint:gosec // under 2^16
		}
	}
	for _, l := range f.loops {
		if l.tabOff == 0 {
			continue
		}
		at := int(l.tabOff - f.cmapOff)
		for c := 0; c < 256; c++ {
			if l.loop[c] || l.utf8 && c >= 0x80 {
				binary.LittleEndian.PutUint16(data[at+2*c:], uint16(f.perm[l.after[c]])) //nolint:gosec // under 2^16
			}
		}
	}
	f.start = f.stateOf(f.perm[d.restart[skBound][0][0]])
	return f, data, int64(f.cmapOff) + int64(size), nil
}

// restartAfter is the state the next attempt starts in once a match recorded
// in state st (on byte c; c < 0 at the end of the input) is decided: after an
// empty match, one past it, with the context of the byte it sits before;
// after a non-empty one at its end, behind the guard — the decision the
// interpreter makes from the bytes (sfRun.decide).
func (f *streamFindEmit) restartAfter(st *sfState, rec int32, recEmpty bool, c int) int32 {
	d := f.auto
	switch {
	case recEmpty:
		// A pending start that turned out to be one: a continuation byte.
		return f.perm[d.restart[skOther][0][0]]
	case rec == sfFreshReg && c >= 0:
		u := u8None
		if d.uE {
			u = u8Lead(c)
		}
		return f.perm[d.restart[streamKind(c)][0][u]]
	case rec == sfFreshReg:
		return 0 // empty at the end of the input: one past it is past the end
	}
	return f.perm[d.restart[st.ctx][1][0]]
}

// The find stream's function slots and exports.
var streamFindSlots = []funcSlotKind{slotStreamFindOpen, slotStreamFindDiscardable, slotStreamFindPush,
	slotStreamFindNext, slotStreamFindFinish, slotStreamFindRebase}

// appendFindStreamBodies appends the find stream's functions, in
// streamFindSlots' order.
func (f *streamFindEmit) appendBodies(cs []byte, memIdx int) []byte {
	cs = appendCodeEntry(cs, f.openBody(memIdx))
	cs = appendCodeEntry(cs, f.discardableBody(memIdx))
	cs = appendCodeEntry(cs, f.pushBody())
	cs = appendCodeEntry(cs, f.nextBody(memIdx))
	cs = appendCodeEntry(cs, f.finishBody())
	return appendCodeEntry(cs, f.rebaseBody(memIdx))
}

// ── A small structured emitter: labels by identity, depths computed. ───────

type wbuf struct {
	b    []byte // the code; endBody puts the locals declaration before it
	bs   blockStack
	next int
	loc  *localAlloc
}

// newWbuf starts a function of nParams parameters. Its locals come from
// i32L / i64L / v128L (wlocals: allocation order is declaration order), and
// endBody declares them, so a body cannot use a local it does not declare.
func newWbuf(nParams uint32) *wbuf { return &wbuf{loc: newLocalAlloc(nParams)} }

func (w *wbuf) i32L() uint32 { return w.loc.I32W() }
func (w *wbuf) i64L() uint32 { return w.loc.I64W() }
func (w *wbuf) v128L() byte  { return w.loc.V128() }

// i32s allocates an i32 local for each of ls, in order.
func (w *wbuf) i32s(ls ...*uint32) {
	for _, l := range ls {
		*l = w.i32L()
	}
}

// open emits a block, loop or if (no result) and returns its label: an id
// the branches name it by, a blockStack label underneath.
func (w *wbuf) open(op byte) int {
	id := w.next
	w.next++
	w.bs.Push(strconv.Itoa(id))
	w.b = append(w.b, op, 0x40)
	return id
}
func (w *wbuf) block() int { return w.open(0x02) }
func (w *wbuf) loop() int  { return w.open(0x03) }
func (w *wbuf) ifThen() int {
	return w.open(0x04)
}
func (w *wbuf) end() {
	w.bs.Pop()
	w.b = append(w.b, 0x0B)
}

// ifResult emits an if with a result of type ty; els its else.
func (w *wbuf) ifResult(ty byte) int {
	id := w.open(0x04)
	w.b[len(w.b)-1] = ty
	return id
}
func (w *wbuf) els() { w.b = append(w.b, 0x05) }

// endBody ends the function and returns it: the locals declaration, the
// code and its end. Every block, loop and if must be closed.
func (w *wbuf) endBody() []byte {
	if w.bs.Open() != 0 {
		panic(fmt.Sprintf("compile: a stream body ends with %d blocks open", w.bs.Open()))
	}
	return append(w.loc.EmitDecls(nil), append(w.b, 0x0B)...)
}
func (w *wbuf) depth(id int) uint32 { return w.bs.DepthW(strconv.Itoa(id)) }
func (w *wbuf) br(id int)           { w.b = utils.AppendULEB128(append(w.b, 0x0C), w.depth(id)) }
func (w *wbuf) brIf(id int)         { w.b = utils.AppendULEB128(append(w.b, 0x0D), w.depth(id)) }
func (w *wbuf) op(ops ...byte) {
	w.b = append(w.b, ops...)
}
func (w *wbuf) get(l uint32) { w.b = utils.AppendULEB128(append(w.b, 0x20), l) }
func (w *wbuf) set(l uint32) { w.b = utils.AppendULEB128(append(w.b, 0x21), l) }
func (w *wbuf) tee(l uint32) { w.b = utils.AppendULEB128(append(w.b, 0x22), l) }
func (w *wbuf) i32(v int32)  { w.b = i32c(w.b, v) }

// load / store of the state block (memory 0) at the address in local a.
func (w *wbuf) aLoad(a uint32, off uint32) {
	w.get(a)
	w.b = ld32(w.b, off)
}
func (w *wbuf) aStoreLocal(a uint32, off uint32, l uint32) {
	w.get(a)
	w.get(l)
	w.b = st32(w.b, off)
}

// tLoad32 is i32.load of the table memory at a constant offset.
func (w *wbuf) tLoad32(memIdx int, off int32) { w.b = appendTableLoad32(w.b, memIdx, uint32(off)) } //nolint:gosec // a table address
func (w *wbuf) tLoad8(memIdx int, off int32)  { w.b = appendTableLoad8uAt(w.b, off, memIdx) }

// infoOf pushes info[st] for the state in local st.
func (f *streamFindEmit) infoOf(w *wbuf, memIdx int, st uint32) {
	w.get(st)
	f.info(w, memIdx)
}

// info replaces the state on the stack with its info.
func (f *streamFindEmit) info(w *wbuf, memIdx int) {
	if f.rowR == 0 {
		w.i32(2)
		w.op(0x74) // i32.shl
	}
	w.tLoad32(memIdx, f.infoOff)
}

// openBody: (a, a_size) → i32.
func (f *streamFindEmit) openBody(memIdx int) []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(int32(f.blockBytes())) //nolint:gosec // a small size
	w.op(0x49)                   // i32.lt_u
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	for _, off := range []uint32{sfbPos, sfbEnd, sfbILen, sfbMS, sfbME, sfbRP, sfbRS, sfbFatal} {
		w.get(0)
		w.i32(0)
		w.b = st32(w.b, off)
	}
	w.get(0)
	w.i32(f.start)
	w.b = st32(w.b, sfbState)
	if f.unbounded {
		nb := f.notesBase()
		w.get(0)
		w.b = i64c(w.b, 0)
		w.op(0x37, 0x03) // i64.store
		w.b = utils.AppendULEB128(w.b, nb+sfnJudge)
		for _, x := range [][2]int32{{sfnHi, 0}, {sfnDelta, 0}, {sfnLastRP, 0}, {sfnRecSt, -1}, {sfnRecPos, 0},
			{sfnNRecs, 0}, {sfnWant, int32(f.minRecs)}} { //nolint:gosec // ≤ 64
			w.get(0)
			w.i32(x[1])
			w.b = st32(w.b, nb+uint32(x[0])) //nolint:gosec // a field offset
		}
	}
	// Rebase is allowed on a new stream; a pattern that can never match is
	// complete at once.
	w.get(0)
	w.i32(sfbRebase)
	w.i32(f.start)
	f.info(w, memIdx)
	w.i32(sfiDead)
	w.op(0x71) // i32.and
	w.i32(13 - 1)
	w.op(0x76, 0x72) // i32.shr_u: sfiDead → sfbDone; i32.or
	w.b = st32(w.b, sfbFlags)
	w.i32(0)
	return w.endBody()
}

// need pushes what the module needs from I: the stream position from which
// bytes may still be read — the recorded end while a match is recorded, a
// pending start's position while one is held (Unicode mode: its empty match
// is recorded once the character breaks, up to 3 bytes later, and the walk
// restarts there), the read position otherwise. li is a scratch local, used
// only when a state holds a pending start.
func (f *streamFindEmit) need(w *wbuf, memIdx int, a, li uint32) {
	w.aLoad(a, sfbState)
	f.info(w, memIdx)
	if f.pend {
		w.tee(li)
	}
	w.i32(sfiMatched)
	w.op(0x71)
	w.ifResult(0x7F)
	w.aLoad(a, sfbME)
	w.els()
	if f.pend {
		// A pending start (never beside a recorded match): its empty match
		// may yet be recorded, and the walk restarts there.
		w.get(li)
		w.i32(sfiPend)
		w.op(0x71)
		w.ifResult(0x7F)
		w.get(a)
		w.get(li)
		w.i32(sfiRegsMask)
		w.op(0x71)
		w.i32(1)
		w.op(0x6B)
		w.i32(2)
		w.op(0x74, 0x6A) // shl; add
		w.b = ld32(w.b, sfbRegs)
		w.els()
	}
	w.aLoad(a, sfbPos)
	if f.pend {
		w.end()
	}
	w.end()
}

// discardableBody: (a) → i32. Every byte, once the stream is complete or dead.
func (f *streamFindEmit) discardableBody(memIdx int) []byte {
	w := newWbuf(1)
	var li uint32
	if f.pend {
		li = w.i32L() // need's scratch
	}
	w.aLoad(0, sfbFatal)
	w.aLoad(0, sfbFlags)
	w.i32(sfbDone)
	w.op(0x71, 0x72) // and; or
	w.ifThen()
	w.aLoad(0, sfbILen)
	w.op(0x0F)
	w.end()
	f.need(w, memIdx, 0, li)
	// − (end − ilen)
	w.aLoad(0, sfbEnd)
	w.op(0x6B)
	w.aLoad(0, sfbILen)
	w.op(0x6A)
	return w.endBody()
}

// pushBody: (a, dropped, written) → i32. The dropped bytes are recorded
// whatever the answer; the refusals are checked here and nowhere else.
func (f *streamFindEmit) pushBody() []byte {
	const la, ldrop, lwr = 0, 1, 2
	w := newWbuf(3)
	lfl := w.i32L()
	w.get(la)
	w.aLoad(la, sfbILen)
	w.get(ldrop)
	w.op(0x6B)
	w.b = st32(w.b, sfbILen)
	// A dead stream's code.
	w.aLoad(la, sfbFatal)
	w.ifThen()
	w.aLoad(la, sfbFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(la, sfbFlags)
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
	// end + written past 2^32 − 1 (a groups stream's: 2^32 − 2).
	w.get(la)
	w.op(0x35, 0x02) // i64.load32_u
	w.b = utils.AppendULEB128(w.b, sfbEnd)
	w.get(lwr)
	w.op(0xAD, 0x7C) // i64.extend_i32_u; i64.add
	if f.groups > 0 {
		w.b = i64c(w.b, streamGroupsMaxPos)
	} else {
		w.b = i64c(w.b, 0xFFFFFFFF)
	}
	w.op(0x56) // i64.gt_u
	w.ifThen()
	w.i32(abi.StreamPositionOverflow)
	w.op(0x0F)
	w.end()
	w.get(lwr)
	w.ifThen()
	for _, off := range []uint32{sfbILen, sfbEnd} {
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
	w.b = st32(w.b, sfbFlags)
	w.end()
	w.i32(0)
	return w.endBody()
}

// finishBody: (a) → i32.
func (f *streamFindEmit) finishBody() []byte {
	w := newWbuf(1)
	w.aLoad(0, sfbFatal)
	w.ifThen()
	w.aLoad(0, sfbFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(0, sfbFlags)
	w.i32(sfbFinish)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamFinished)
	w.op(0x0F)
	w.end()
	w.get(0)
	w.aLoad(0, sfbFlags)
	w.i32(sfbFinish)
	w.op(0x72)
	w.b = st32(w.b, sfbFlags)
	w.i32(0)
	return w.endBody()
}

// rebaseBody: (a, y) → i32. A set member's is (a, y, apply) → i32: with
// apply 0 it only checks (0, or the code the rebase would answer), with apply
// 1 it only shifts — the set checks every member before shifting any.
func (f *streamFindEmit) rebaseBody(memIdx int) []byte {
	const la, ly = 0, 1
	var lapply uint32
	w := newWbuf(2)
	if f.sm != nil {
		lapply = 2
		w = newWbuf(3)
	}
	var lst, lr0, lend, lsh uint32
	w.i32s(&lst, &lr0, &lend, &lsh)
	check := func() {
		w.aLoad(la, sfbFatal)
		w.ifThen()
		w.aLoad(la, sfbFatal)
		w.op(0x0F)
		w.end()
		w.aLoad(la, sfbFlags)
		w.i32(sfbRebase)
		w.op(0x71, 0x45) // and; eqz
		w.ifThen()
		w.i32(abi.StreamRebaseNotNow)
		w.op(0x0F)
		w.end()
	}
	if f.sm != nil {
		w.get(lapply)
		w.op(0x45)
		w.ifThen()
		check()
		w.end()
	} else {
		check()
	}
	w.aLoad(la, sfbState)
	w.set(lst)
	if f.auto.maxRegs > 0 {
		w.aLoad(la, sfbRegs)
		w.set(lr0)
	}
	w.aLoad(la, sfbEnd)
	w.set(lend)
	if f.sm != nil {
		w.get(lapply)
		w.op(0x45)
		w.ifThen()
	}
	f.keepLocals(w, memIdx, lst, lr0, func() { w.get(lend) })
	w.get(ly)
	w.op(0x4B) // floor >u y
	w.ifThen()
	w.i32(abi.StreamBelowFloor)
	w.op(0x0F)
	w.end()
	if f.groups > 0 {
		// A groups stream's positions stop at streamGroupsMaxPos (pushBody's
		// rule): a slot of 2^32 − 1 is a group that took no part.
		w.get(ly)
		w.i32(-1)  // 0xFFFFFFFF, the one y above streamGroupsMaxPos
		w.op(0x46) // i32.eq
		w.ifThen()
		w.i32(abi.StreamPositionOverflow)
		w.op(0x0F)
		w.end()
	}
	if f.sm != nil {
		w.i32(0)
		w.op(0x0F)
		w.end()
	}
	// shift = end − y, off every position.
	w.get(lend)
	w.get(ly)
	w.op(0x6B)
	w.set(lsh)
	offs := []uint32{sfbPos, sfbEnd, sfbMS, sfbME, sfbRP}
	for r := 0; r < f.auto.maxRegs; r++ {
		offs = append(offs, uint32(sfbRegs+4*r)) //nolint:gosec // a small offset
	}
	if f.unbounded {
		nb := f.notesBase()
		offs = append(offs, nb+sfnHi, nb+sfnLastRP, nb+sfnRecPos)
		// The ring's numbering is not rebased: delta takes the shift.
		w.get(la)
		w.aLoad(la, nb+sfnDelta)
		w.get(lsh)
		w.op(0x6A)
		w.b = st32(w.b, nb+sfnDelta)
	}
	for _, off := range offs {
		w.get(la)
		w.aLoad(la, off)
		w.get(lsh)
		w.op(0x6B)
		w.b = st32(w.b, off)
	}
	// A groups stream's recorded slots, but a group that took no part (−1).
	for k := range f.auto.nslots {
		off := f.capOff() + uint32(4*k) //nolint:gosec // a small offset
		w.get(la)
		w.aLoad(la, off)
		w.tee(lst)
		w.get(lsh)
		w.op(0x6B)
		w.get(lst)
		w.get(lst)
		w.i32(-1)
		w.op(0x47) // ne
		w.op(0x1B) // select: shifted unless −1
		w.b = st32(w.b, off)
	}
	w.i32(0)
	return w.endBody()
}

// next's parameters. Its locals (sfNext's l… fields) are allocated by
// nextBody: the walk's, then the registers, then (an unbounded find) the
// notes', then (a set member) the real end, then the skip's.
const (
	nxA, nxI, nxN, nxNSize, nxOut, nxCap = 0, 1, 2, 3, 4, 5
)

// sfNext is next's emitter: the module's tables, and the notes' locals.
type sfNext struct {
	f      *streamFindEmit
	w      *wbuf
	memIdx int
	// The walk's locals: state, read position, end of what may be read, the
	// position's bias, the results count, the table entry, the action, the
	// recorded match, the restart position and state, the reject flag, the
	// return code, the flags; lR0 the first register.
	lSt, lP, lPE, lBias, lCnt, lE, lAct, lMS, lME, lRP, lRS, lRej, lRet, lFl, lR0 uint32
	// lMC: a groups stream's recorded match's capture slots 2…
	lMC []uint32
	// An unbounded find's notes: the frontier, the ring's count bias, its
	// mask and records, the tail's state and position, the decision's
	// position, two temporaries.
	lhi, ldelta, lmask, lnr, lrecst, lrecp, ldp, lt, lrow uint32
	// sk: the idle skip's locals, nil without the skip.
	sk *skipLocals
	// lreal: a set member's real end of what was pushed (x.lPE is the window's).
	lreal uint32
	// The idle skip's view of the walk's locals: the state, the read
	// position, the end of what may be read, and the start of the readable
	// bytes (next's own, or a one-shot push's; newSFNext sets next's).
	kSt, kP, kPE, kI uint32
	// idleKnown: the caller has tested `state < nIdle` (skipIfIdle), so the
	// skips do not test it again.
	idleKnown bool
	// skipLb: the plain walk's label of each loop skip (an action that
	// enters a loop branches there); nil in the marked walk.
	skipLb []int
	// A text given whole (whole_groups.go): the body, and its look for the
	// needed words, nil for none.
	whole *wholeEmit
	needs *needScan
}

// newSFNext is next's emitter for f.
func newSFNext(f *streamFindEmit, memIdx int) *sfNext {
	return &sfNext{f: f, w: newWbuf(6), memIdx: memIdx, kI: nxI}
}

// pos pushes the read position; endPos the end of what was pushed.
func (x *sfNext) pos() {
	x.w.get(x.lP)
	if x.f.whole {
		return // a text given whole: positions are addresses until reported
	}
	x.w.get(x.lBias)
	x.w.op(0x6A)
}

func (x *sfNext) endPos() {
	if x.f.sm != nil {
		x.w.get(x.lreal)
	} else {
		x.w.get(x.lPE)
	}
	x.w.get(x.lBias)
	x.w.op(0x6A)
}

// complete: the stream is done; the results of this call first.
func (x *sfNext) complete(out int) {
	w := x.w
	if x.f.whole {
		w.i32(abi.NoMatch)
		w.op(0x0F)
		return
	}
	w.get(x.lFl)
	w.i32(sfbDone)
	w.op(0x72)
	w.set(x.lFl)
	w.get(x.lCnt)
	w.i32(abi.StreamNextDone)
	w.get(x.lCnt)
	w.op(0x1B) // select: cnt ? cnt : DONE
	w.set(x.lRet)
	w.br(out)
}

// baseLocals is next's i32 locals before the skip's.
func (f *streamFindEmit) baseLocals() uint32 {
	n := 14 + uint32(f.auto.maxRegs) //nolint:gosec // ≤ sfiRegsMask
	if f.unbounded {
		n += 9
	}
	if f.sm != nil {
		n++ // the real end, beside the window's
	}
	return n
}

// The idle skip next emits.
const (
	skipNone = iota
	skipPrefix
	skipExit
)

// skipKind is the idle skip next emits: its locals are byte indices, so a
// skip whose locals would pass 127 is left out.
func (f *streamFindEmit) skipKind() int {
	n := 6 + f.baseLocals()
	if f.whole {
		n = 0 // its body allocates the skip's locals first
	}
	if f.auto.unicode {
		n++ // utf8Run's base
	}
	switch {
	case f.prefix != nil && n+6+f.guardLocals() <= 128:
		return skipPrefix
	case f.prefix == nil && f.skip && n+4 <= 128:
		return skipExit
	}
	return skipNone
}

// locsKind is the skip whose locals the walk needs: the loop skips' are the
// exit skip's.
func (f *streamFindEmit) locsKind() int {
	kind := f.skipKind()
	if kind == skipNone && len(f.loops) > 0 {
		kind = skipExit
	}
	return kind
}

// skipLocs allocates the skips' locals.
func (x *sfNext) skipLocs(kind int) {
	f, w := x.f, x.w
	x.sk = &skipLocals{}
	w.i32s(&x.sk.from, &x.sk.mask)
	if kind == skipPrefix {
		w.i32s(&x.sk.ln, &x.sk.as)
		if f.guardLocals() > 0 {
			x.sk.guard = w.i32L()
		}
	}
	for _, l := range f.loops {
		if l.utf8 {
			x.sk.zero = w.i32L()
			break
		}
	}
	nv := 1
	if f.pair || len(f.loops) > 0 {
		nv = 2
	}
	x.sk.v0 = w.v128L()
	if nv > 1 {
		x.sk.v1 = w.v128L()
	}
}

// guardLocals is the inner literal's guard local: 1 with one, else 0.
func (f *streamFindEmit) guardLocals() uint32 {
	if f.lead > 0 {
		return 1
	}
	return 0
}

// idleSkipNote is the report's line for the idle skip.
func (f *streamFindEmit) idleSkipNote() string {
	switch f.skipKind() {
	case skipPrefix:
		if f.lead > 0 {
			return (&innerLit{lit: f.prefix, fold: f.fold, lead: f.lead}).note()
		}
		of := "pushed"
		if f.whole {
			of = "left"
		}
		return fmt.Sprintf("prefix literal %q, SIMD scan (from %d bytes %s; fewer: a SIMD probe for its first two bytes)", f.prefix, prefixScanMin, of)
	case skipExit:
		if f.fused != nil {
			return fmt.Sprintf("SIMD probe for the pairs of %d bytes that leave idleness and the %d that keep the attempt", len(f.exit), len(f.second))
		}
		if f.pair {
			return fmt.Sprintf("SIMD probe for %d bytes that leave idleness, then %d that keep the attempt", len(f.exit), len(f.second))
		}
		return fmt.Sprintf("SIMD probe for %d bytes that leave idleness", len(f.exit))
	}
	return ""
}

// nextBody: (a, i, n, n_size, out, cap) → i32.
func (f *streamFindEmit) nextBody(memIdx int) []byte {
	d := f.auto
	R := uint32(d.maxRegs) //nolint:gosec // ≤ sfiRegsMask
	x := newSFNext(f, memIdx)
	w := x.w
	w.i32s(&x.lSt, &x.lP, &x.lPE, &x.lBias, &x.lCnt, &x.lE, &x.lAct, &x.lMS, &x.lME, &x.lRP, &x.lRS, &x.lRej, &x.lRet, &x.lFl)
	x.kSt, x.kP, x.kPE = x.lSt, x.lP, x.lPE
	x.lR0 = w.loc.Next()
	for range R {
		w.i32L()
	}
	if f.unbounded {
		w.i32s(&x.lhi, &x.ldelta, &x.lmask, &x.lnr, &x.lrecst, &x.lrecp, &x.ldp, &x.lt, &x.lrow)
	}
	if f.sm != nil {
		x.lreal = w.i32L()
	}
	if kind := f.locsKind(); kind != skipNone {
		// skipKind keeps these under 128: the skips address them as bytes.
		x.skipLocs(kind)
	}
	// A groups stream's slots, after the skip's locals (which must stay
	// under 128).
	for range d.nslots {
		x.lMC = append(x.lMC, w.i32L())
	}
	// A dead stream's code; a complete one is done.
	w.aLoad(nxA, sfbFatal)
	w.ifThen()
	w.aLoad(nxA, sfbFatal)
	w.op(0x0F)
	w.end()
	w.aLoad(nxA, sfbFlags)
	w.tee(x.lFl)
	w.i32(sfbDone)
	w.op(0x71)
	w.ifThen()
	w.i32(abi.StreamNextDone)
	w.op(0x0F)
	w.end()
	w.get(nxCap)
	w.op(0x45)
	w.ifThen()
	w.i32(1)
	w.set(nxCap)
	w.end()
	// The state, the registers, I's addresses: bias = (end − ilen) − i, so a
	// byte's position is its address + bias.
	w.aLoad(nxA, sfbState)
	w.set(x.lSt)
	w.aLoad(nxA, sfbEnd)
	w.aLoad(nxA, sfbILen)
	w.op(0x6B)
	w.get(nxI)
	w.op(0x6B)
	w.set(x.lBias)
	w.aLoad(nxA, sfbPos)
	w.get(x.lBias)
	w.op(0x6B)
	w.set(x.lP)
	w.get(nxI)
	w.aLoad(nxA, sfbILen)
	w.op(0x6A)
	w.set(x.lPE)
	if f.sm != nil {
		// The window: PE = min(the real end, the limit's address).
		w.get(x.lPE)
		w.tee(x.lreal)
		w.aLoad(nxA, uint32(f.blockBytes())) //nolint:gosec // a small block
		w.get(x.lBias)
		w.op(0x6B)
		w.tee(x.lPE)
		w.get(x.lPE)
		w.get(x.lreal)
		w.op(0x49) // lt_u
		w.op(0x1B) // select
		w.set(x.lPE)
	}
	for _, l := range [][2]uint32{{sfbMS, x.lMS}, {sfbME, x.lME}, {sfbRP, x.lRP}, {sfbRS, x.lRS}} {
		w.aLoad(nxA, l[0])
		w.set(l[1])
	}
	for r := uint32(0); r < R; r++ {
		w.aLoad(nxA, sfbRegs+4*r)
		w.set(x.lR0 + r)
	}
	for k, l := range x.lMC {
		w.aLoad(nxA, f.capOff()+uint32(4*k)) //nolint:gosec // a small offset
		w.set(l)
	}
	if f.unbounded {
		x.notesEntry()
	}
	out := w.block()
	if f.unbounded {
		// An armed stream walks with its notes.
		plain := w.block()
		w.get(x.lFl)
		w.i32(sfbArmed)
		w.op(0x71, 0x45)
		w.brIf(plain)
		x.walk(true, out)
		w.end()
	}
	x.walk(false, out)
	w.end() // out
	// Save.
	w.aStoreLocal(nxA, sfbState, x.lSt)
	w.get(nxA)
	x.pos()
	w.b = st32(w.b, sfbPos)
	for _, l := range [][2]uint32{{sfbMS, x.lMS}, {sfbME, x.lME}, {sfbRP, x.lRP}, {sfbRS, x.lRS}, {sfbFlags, x.lFl}} {
		w.aStoreLocal(nxA, l[0], l[1])
	}
	for r := uint32(0); r < R; r++ {
		w.aStoreLocal(nxA, sfbRegs+4*r, x.lR0+r)
	}
	for k, l := range x.lMC {
		w.aStoreLocal(nxA, f.capOff()+uint32(4*k), l) //nolint:gosec // a small offset
	}
	if f.unbounded {
		// The frontier: no position read lies past it.
		x.pos()
		w.set(x.lt)
		x.maxInto(x.lhi, x.lt)
		nb := f.notesBase()
		for _, l := range [][2]uint32{{sfnHi, x.lhi}, {sfnRecSt, x.lrecst}, {sfnRecPos, x.lrecp}} {
			w.aStoreLocal(nxA, nb+l[0], l[1])
		}
	}
	w.get(x.lRet)
	return w.endBody()
}

// maxInto sets local dst to the larger (unsigned) of dst and src.
func (x *sfNext) maxInto(dst, src uint32) {
	w := x.w
	w.get(src)
	w.get(dst)
	w.get(src)
	w.get(dst)
	w.op(0x4B) // gt_u
	w.op(0x1B) // select
	w.set(dst)
}

// walk is next's walk over the unread bytes, with the notes when marked; it
// leaves only by branching to out.
func (x *sfNext) walk(marked bool, out int) {
	f, w, memIdx := x.f, x.w, x.memIdx
	d := f.auto
	loop := w.loop()
	dec := w.block()
	x.skipLb = nil
	if !marked && x.sk != nil {
		x.skipLb = make([]int, len(f.loops))
		for k := len(f.loops) - 1; k >= 0; k-- {
			x.skipLb[k] = w.block()
		}
	}
	adv := w.block()
	disp := w.block()
	// At the end of what was pushed.
	w.get(x.lP)
	w.get(x.lPE)
	w.op(0x46)
	w.ifThen()
	if f.whole {
		x.wholeEnd(loop, disp)
	} else {
		if f.sm != nil {
			// At the window's limit, short of the real end: the set's next
			// runs another member.
			w.get(x.lPE)
			w.get(x.lreal)
			w.op(0x47)
			w.ifThen()
			w.get(x.lCnt)
			w.i32(sfWindow)
			w.get(x.lCnt)
			w.op(0x1B)
			w.set(x.lRet)
			w.br(out)
			w.end()
		}
		w.get(x.lFl)
		w.i32(sfbFinish)
		w.op(0x71)
		w.ifThen()
		{
			// The end of the input: the state's end-of-input action.
			f.infoOf(w, memIdx, x.lSt)
			w.i32(sfiEOFShift)
			w.op(0x76)
			w.tee(x.lAct)
			w.op(0x45)
			w.ifThen()
			x.complete(out)
			w.end()
			w.br(disp)
		}
		w.end()
		// NEED INPUT, once this call's results are out.
		w.get(x.lCnt)
		w.ifThen()
		w.get(x.lCnt)
		w.set(x.lRet)
		w.br(out)
		w.end()
		if f.unbounded {
			x.keptCapCheck(out)
		}
		w.get(nxOut)
		f.keepLocals(w, memIdx, x.lSt, x.lR0, x.endPos)
		w.tee(x.lE)
		w.b = st32(w.b, 0)
		w.get(x.lE)
		w.b = i32c(w.b, int32(-0x80000000))
		w.op(0x4B) // keep >u 2^31: the attempt is too old
		w.ifThen()
		x.fatal(abi.StreamAttemptTooOld, out)
		w.end()
		w.get(x.lFl)
		w.i32(sfbRebase)
		w.op(0x72)
		w.set(x.lFl)
		w.i32(0)
		w.set(x.lRet)
		w.br(out)
	}
	w.end()
	if marked {
		if x.sk != nil && f.skipKind() != skipNone {
			x.markedSkip(loop)
		}
		x.notesAtByte(dec)
	} else if x.sk != nil && f.skipKind() != skipNone {
		x.skipIfIdle(func() {
			if f.prefix != nil {
				x.prefixOrExitSkip(*x.sk)
			} else {
				x.idleSkip(*x.sk)
			}
		}, func() {
			// The skip may have reached the end of what was pushed.
			w.get(x.lP)
			w.get(x.lPE)
			w.op(0x46)
			w.brIf(loop)
		})
	}
	if f.rowR > 0 {
		if !marked {
			x.unrolled(loop, disp)
		}
		// One byte: its entry, the state a row offset.
		w.get(x.lSt)
		w.get(x.lP)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(memIdx, f.cmapOff)
		w.op(0x6A)
		w.tLoad32(memIdx, f.transOff)
		w.tee(x.lE)
		w.i32(1<<roRowBits - 1)
		w.op(0x71)
		w.set(x.lSt)
		w.get(x.lE)
		w.i32(roActShift)
		w.op(0x76)
	} else {
		// One byte: its transition and action.
		w.get(x.lSt)
		w.i32(int32(d.nclass())) //nolint:gosec // at most 256
		w.op(0x6C)
		w.get(x.lP)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(memIdx, f.cmapOff)
		w.op(0x6A)
		w.i32(2)
		w.op(0x74)
		w.tLoad32(memIdx, f.transOff)
		w.tee(x.lE)
		w.i32(0xFFFF)
		w.op(0x71)
		w.set(x.lSt)
		w.get(x.lE)
		w.i32(16)
		w.op(0x76)
	}
	w.tee(x.lAct)
	w.op(0x45)
	w.brIf(adv)
	w.end() // disp
	// The actions, dispatched by index.
	n := len(f.codes)
	blocks := make([]int, n)
	for k := n - 1; k >= 0; k-- {
		blocks[k] = w.block()
	}
	w.get(x.lAct)
	w.op(0x0E)
	w.b = utils.AppendULEB128(w.b, uint32(n)) //nolint:gosec // ≤ 65,535
	for k := 0; k < n; k++ {
		w.b = utils.AppendULEB128(w.b, w.depth(blocks[k]))
	}
	if f.rowR > 0 {
		w.b = utils.AppendULEB128(w.b, w.depth(adv)) // roIdle: a step with no action
	} else {
		w.b = utils.AppendULEB128(w.b, w.depth(blocks[0]))
	}
	w.end()    // block 0
	w.op(0x00) // unreachable: action 0 never dispatches
	for k := 1; k < n; k++ {
		w.end() // block k
		x.actionCode(f.codes[k], marked, out, adv, dec)
	}
	w.end() // adv
	w.get(x.lP)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lP)
	w.br(loop)
	// A loop was entered: past the byte, then across its run. The loop's top
	// has the end-of-input test.
	for k := range x.skipLb {
		w.end()
		w.get(x.lP)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lP)
		x.loopSkip(f.loops[k], *x.sk)
		w.br(loop)
	}
	w.end() // dec
	x.decide(marked, out)
	if !f.whole {
		w.br(loop)
	}
	w.end() // loop
	if marked {
		w.br(out) // past the plain copy (the loop never falls out)
	}
}

// fatal makes the stream dead with code and leaves the call with it.
func (x *sfNext) fatal(code int32, out int) {
	w := x.w
	w.get(nxA)
	w.i32(code)
	w.b = st32(w.b, sfbFatal)
	w.i32(code)
	w.set(x.lRet)
	w.br(out)
}

// decide reports the decided match unless rejected, and restarts.
func (x *sfNext) decide(marked bool, out int) {
	f, w := x.f, x.w
	if f.whole {
		x.wholeReport()
		return
	}
	if f.unbounded {
		x.pos()
		w.set(x.ldp)
	}
	w.get(x.lRej)
	w.op(0x45)
	w.ifThen()
	if f.sm != nil {
		// {id, start, end}
		w.get(nxOut)
		w.get(x.lCnt)
		w.i32(12)
		w.op(0x6C)
		w.op(0x6A)
		w.tee(x.lE)
		w.i32(int32(f.sm.id)) //nolint:gosec // a pattern id
		w.b = st32(w.b, 0)
		w.get(x.lE)
		w.get(x.lMS)
		w.b = st32(w.b, 4)
		w.get(x.lE)
		w.get(x.lME)
		w.b = st32(w.b, 8)
		w.get(x.lCnt)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lCnt)
	} else {
		w.get(nxOut)
		w.get(x.lCnt)
		w.i32(int32(f.entryBytes())) //nolint:gosec // checked at build
		w.op(0x6C)
		w.op(0x6A)
		w.tee(x.lE)
		w.get(x.lMS)
		w.b = st32(w.b, 0)
		w.get(x.lE)
		w.get(x.lME)
		w.b = st32(w.b, 4)
		for k, l := range x.lMC {
			w.get(x.lE)
			w.get(l)
			w.b = st32(w.b, uint32(8+4*k)) //nolint:gosec // a small offset
		}
		w.get(x.lCnt)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lCnt)
	}
	w.end()
	if f.unbounded {
		x.maxInto(x.lhi, x.ldp)
		if marked {
			x.noteTail()
		} else {
			x.judge()
		}
	}
	w.get(x.lRS)
	w.set(x.lSt)
	w.get(x.lRP)
	w.get(x.lBias)
	w.op(0x6B)
	w.set(x.lP)
	// Past the end (an empty match at the end of the input), or a dead
	// restart: complete. rp − 1 ≥ end, not rp > end: after an empty match at
	// position 2^32 − 1, rp wraps to 0 (every other restart is ≥ 1).
	w.get(x.lRP)
	w.i32(1)
	w.op(0x6B)
	x.endPos()
	w.op(0x4F) // ge_u
	w.ifThen()
	x.complete(out)
	w.end()
	f.infoOf(w, x.memIdx, x.lSt)
	w.i32(sfiDead)
	w.op(0x71)
	w.ifThen()
	x.complete(out)
	w.end()
	if f.unbounded {
		if marked {
			x.growCheck(out)
		} else {
			x.armCheck(out)
		}
	}
	w.get(x.lCnt)
	w.get(nxCap)
	w.op(0x46)
	w.ifThen()
	w.get(x.lCnt)
	w.set(x.lRet)
	w.br(out)
	w.end()
}

// keepLocals pushes the keep count from next's locals (the end position by
// endPos): end − the first register, or 0 with none. A state with a match
// recorded always has one — its live threads each hold a register, and a
// step that records with no thread left is final — so the recorded match's
// start never decides it.
func (f *streamFindEmit) keepLocals(w *wbuf, memIdx int, st, r0 uint32, endPos func()) {
	if f.auto.maxRegs == 0 {
		w.op(0x41, 0x00) // i32.const 0
		return
	}
	endPos()
	f.infoOf(w, memIdx, st)
	w.i32(sfiRegsMask)
	w.op(0x71)
	w.ifResult(0x7F)
	w.get(r0)
	w.els()
	endPos()
	w.end()
	w.op(0x6B)
}

// actionCode is one action's straight-line code; it ends in a branch. In
// the marked walk a record also starts the tail a decision notes.
func (x *sfNext) actionCode(c sfCode, marked bool, out, adv, dec int) {
	w := x.w
	reg := func(r int32) uint32 { return x.lR0 + uint32(r) } //nolint:gosec // a register
	if x.f.whole {
		x.wholeAction(c, dec)
	} else if c.rec != sfNoRec {
		empty := c.rec == sfFreshReg || c.recEmpty
		switch {
		case c.recEmpty:
			w.get(reg(c.rec))
			w.tee(x.lMS)
			w.set(x.lME)
		case c.rec == sfFreshReg:
			x.pos()
			w.tee(x.lMS)
			w.set(x.lME)
		default:
			w.get(reg(c.rec))
			w.set(x.lMS)
			x.pos()
			w.set(x.lME)
		}
		w.get(x.lME)
		if empty {
			w.i32(1)
			w.op(0x6A)
		}
		w.set(x.lRP)
		w.i32(x.f.stateOf(c.rs))
		w.set(x.lRS)
		for k, r := range c.recCaps {
			switch r {
			case capUnset:
				w.i32(-1)
			case sfFreshReg:
				x.pos()
			default:
				w.get(reg(r))
			}
			w.set(x.lMC[k])
		}
		if marked {
			switch {
			case c.eof:
				// A record at the end: no tail to note.
				w.i32(-1)
				w.set(x.lrecst)
			case !c.final:
				w.get(x.lSt)
				w.set(x.lrecst)
				x.pos()
				w.i32(1)
				w.op(0x6A)
				w.set(x.lrecp)
			}
		}
	}
	for _, cp := range c.copies {
		w.get(reg(cp[1]))
		w.set(reg(cp[0]))
	}
	if c.fresh >= 0 {
		x.pos()
		w.set(reg(c.fresh))
	}
	switch {
	case c.deadNext:
		x.complete(out)
	case c.final && x.f.whole: // wholeAction left
	case c.final:
		if c.rej {
			w.i32(1)
		} else {
			w.i32(0)
		}
		w.set(x.lRej)
		if !c.eof {
			w.get(x.lP)
			w.i32(1)
			w.op(0x6A)
			w.set(x.lP)
		}
		w.br(dec)
	case c.skip != 0 && x.skipLb != nil:
		w.br(x.skipLb[c.skip-1])
	default:
		w.br(adv)
	}
}

// ── An unbounded find's notes (stream_notes.go; the ring of A3) ─────────────

// tLoad16 is i32.load16_u of the table memory at a constant offset.
func (w *wbuf) tLoad16(memIdx int, off int32) {
	if memIdx == 0 {
		w.op(0x2F, 0x01)
	} else {
		w.op(0x2F, 0x41)
		w.b = utils.AppendULEB128(w.b, uint32(memIdx)) //nolint:gosec // a memory index
	}
	w.b = utils.AppendULEB128(w.b, uint32(off)) //nolint:gosec // a table address
}

// rowOf pushes the row entry of the state in local st: row + 1 in the low 15
// bits (0: not a row), sfRowRejected.
func (x *sfNext) rowOf(st uint32) {
	x.w.get(st)
	if x.f.rowR > 0 {
		x.w.tLoad32(x.memIdx, x.f.rowOff) // the row's notes column
		return
	}
	x.w.i32(1)
	x.w.op(0x74)
	x.w.tLoad16(x.memIdx, x.f.rowOff)
}

// recAddr pushes the address in N of the record of the position in local p:
// n + ((p + delta) & mask) × recBytes.
func (x *sfNext) recAddr(p uint32) {
	w := x.w
	w.get(nxN)
	w.get(p)
	w.get(x.ldelta)
	w.op(0x6A)
	w.get(x.lmask)
	w.op(0x71)
	w.i32(x.stride())
	w.op(0x6C)
	w.op(0x6A)
	if sm := x.f.sm; sm != nil && sm.col != 0 {
		w.i32(sm.col)
		w.op(0x6A)
	}
}

// stride is a record's bytes in N: the member's own, or the set's record.
func (x *sfNext) stride() int32 {
	if x.f.sm != nil {
		return x.f.sm.stride
	}
	return x.f.recBytes
}

// clearCol clears this member's part of the records li … li + lc − 1 (the
// index wrapped by the ring's mask when wrap); li and lc are consumed. A set
// member's records interleave with the other members', so it clears its own
// column record by record.
func (x *sfNext) clearCol(li, lc uint32, wrap bool) {
	w := x.w
	brk := w.block()
	l := w.loop()
	w.get(lc)
	w.op(0x45)
	w.brIf(brk)
	w.get(nxN)
	w.get(li)
	if wrap {
		w.get(x.lmask)
		w.op(0x71)
	}
	w.i32(x.stride())
	w.op(0x6C)
	w.op(0x6A)
	if x.f.sm.col != 0 {
		w.i32(x.f.sm.col)
		w.op(0x6A)
	}
	w.i32(0)
	w.i32(x.f.recBytes)
	w.op(0xFC, 0x0B, 0x00) // memory.fill
	w.get(li)
	w.i32(1)
	w.op(0x6A)
	w.set(li)
	w.get(lc)
	w.i32(1)
	w.op(0x6B)
	w.set(lc)
	w.br(l)
	w.end()
	w.end()
}

// inWindow pushes whether the position in local p has a record of its own:
// the ring holds the last lnr positions below the frontier.
func (x *sfNext) inWindow(p uint32) {
	w := x.w
	w.get(x.lhi)
	w.get(p)
	w.op(0x6B)
	w.get(x.lnr)
	w.op(0x4D) // le_u
}

// noteBit pushes the address of the byte holding row (local, row + 1 in its
// low 15 bits) of the position in local p, and leaves the bit's shift in
// local e.
func (x *sfNext) noteBit(p, row uint32) {
	w := x.w
	w.get(row)
	w.i32(0x7FFF)
	w.op(0x71)
	w.i32(1)
	w.op(0x6B)
	w.tee(x.lE)
	w.i32(7)
	w.op(0x71)
	x.recAddr(p)
	w.get(x.lE)
	w.i32(3)
	w.op(0x76)
	w.op(0x6A)
	// stack: shift, address → keep the shift in e
	w.set(x.lAct) // the address
	w.set(x.lE)   // the shift
	w.get(x.lAct)
}

// notesEntry loads the notes' locals; an armed stream takes N as handed —
// or answers WANT NOTES when it holds fewer records than wanted — and puts
// the records of a smaller N it worked with in their new places.
func (x *sfNext) notesEntry() {
	f, w := x.f, x.w
	nb := f.notesBase()
	for _, l := range [][2]uint32{{sfnHi, x.lhi}, {sfnDelta, x.ldelta}, {sfnRecSt, x.lrecst}, {sfnRecPos, x.lrecp}} {
		w.aLoad(nxA, nb+l[0])
		w.set(l[1])
	}
	w.get(x.lFl)
	w.i32(sfbArmed)
	w.op(0x71)
	w.ifThen()
	{
		// The records N holds: the largest power of two in n_size / recBytes,
		// 0 with no N.
		w.get(nxNSize)
		w.i32(x.stride())
		w.op(0x6E) // div_u
		w.tee(x.lt)
		w.b = i32c(w.b, int32(-0x80000000))
		w.get(x.lt)
		w.op(0x67) // clz
		w.op(0x76) // shr_u
		w.op(0x71) // and: 0 when lt is 0 (the shift wrapped)
		w.i32(0)
		w.get(nxN)
		w.op(0x1B) // select: n ? records : 0
		w.tee(x.lt)
		w.aLoad(nxA, nb+sfnWant)
		w.op(0x49) // lt_u
		w.ifThen()
		w.get(nxOut)
		w.aLoad(nxA, nb+sfnWant)
		w.i32(x.stride())
		w.op(0x6C)
		w.b = st32(w.b, 0)
		w.i32(abi.StreamNextWantNotes)
		w.op(0x0F)
		w.end()
		w.aLoad(nxA, nb+sfnNRecs)
		w.tee(x.lnr)
		w.get(x.lt)
		w.op(0x49) // lt_u: N grew
		w.ifThen()
		{
			w.get(x.lnr)
			w.ifThen()
			x.relocate()
			w.els() // else: the first N, cleared — a stub hands it over as it is
			if f.sm != nil {
				w.i32(0)
				w.set(x.ldp)
				w.get(x.lt)
				w.set(x.lrow)
				x.clearCol(x.ldp, x.lrow, false)
			} else {
				w.get(nxN)
				w.i32(0)
				w.get(x.lt)
				w.i32(f.recBytes)
				w.op(0x6C)
				w.op(0xFC, 0x0B, 0x00) // memory.fill
			}
			w.end()
			w.get(nxA)
			w.get(x.lt)
			w.b = st32(w.b, nb+sfnNRecs)
			w.get(nxA)
			w.get(x.lt)
			w.b = st32(w.b, nb+sfnWant)
			w.get(x.lt)
			w.set(x.lnr)
		}
		w.end()
		w.get(x.lnr)
		w.i32(1)
		w.op(0x6B)
		w.set(x.lmask)
	}
	w.end()
}

// relocate moves the records of the last lnr positions below the frontier
// from a ring of lnr records to one of lt (both powers of two, lt larger) in
// the same N, and clears every other record of the larger ring.
func (x *sfNext) relocate() {
	f, w := x.f, x.w
	rb := f.recBytes
	// The new part, cleared.
	if f.sm != nil {
		w.get(x.lnr)
		w.set(x.ldp)
		w.get(x.lt)
		w.get(x.lnr)
		w.op(0x6B)
		w.set(x.lrow)
		x.clearCol(x.ldp, x.lrow, false)
	} else {
		w.get(nxN)
		w.get(x.lnr)
		w.i32(rb)
		w.op(0x6C)
		w.op(0x6A)
		w.i32(0)
		w.get(x.lt)
		w.get(x.lnr)
		w.op(0x6B)
		w.i32(rb)
		w.op(0x6C)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
	}
	// count c = hi + delta − lnr …, lnr of them.
	w.get(x.lhi)
	w.get(x.ldelta)
	w.op(0x6A)
	w.get(x.lnr)
	w.op(0x6B)
	w.set(x.lrow)
	w.get(x.lnr)
	w.set(x.ldp)
	brk := w.block()
	l := w.loop()
	w.get(x.ldp)
	w.op(0x45)
	w.brIf(brk)
	w.get(x.lrow)
	w.get(x.lnr)
	w.i32(1)
	w.op(0x6B)
	w.op(0x71)
	w.set(x.lE) // the old record
	w.get(x.lrow)
	w.get(x.lt)
	w.i32(1)
	w.op(0x6B)
	w.op(0x71)
	w.tee(x.lAct) // the new one
	w.get(x.lE)
	w.op(0x47) // ne
	w.ifThen()
	{
		recAt := func(l uint32) {
			w.get(nxN)
			w.get(l)
			w.i32(x.stride())
			w.op(0x6C)
			w.op(0x6A)
			if f.sm != nil && f.sm.col != 0 {
				w.i32(f.sm.col)
				w.op(0x6A)
			}
		}
		recAt(x.lAct)
		recAt(x.lE)
		w.i32(rb)
		w.op(0xFC, 0x0A, 0x00, 0x00) // memory.copy
		recAt(x.lE)
		w.i32(0)
		w.i32(rb)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
	}
	w.end()
	w.get(x.lrow)
	w.i32(1)
	w.op(0x6A)
	w.set(x.lrow)
	w.get(x.ldp)
	w.i32(1)
	w.op(0x6B)
	w.set(x.ldp)
	w.br(l)
	w.end()
	w.end()
}

// markedSkip is the idle skip in the marked walk: taken only at the
// frontier (a byte read for the first time), so every byte it crosses is
// read for the first time too — their records are cleared and the frontier
// moved past them, as notesAtByte would have done one byte at a time. An
// armed stream stays armed, and without the skip it walked every later byte
// of the stream (comments-100kb armed: +3,586% over the whole-input find at
// 64 KB chunks, +92% with it).
func (x *sfNext) markedSkip(loop int) {
	f, w := x.f, x.w
	x.pos()
	w.get(x.lhi)
	w.op(0x46) // eq: at the frontier
	w.ifThen()
	{
		if f.prefix != nil {
			x.prefixOrExitSkip(*x.sk)
		} else {
			x.idleSkip(*x.sk)
		}
		x.pos()
		w.tee(x.lt)
		w.get(x.lhi)
		w.op(0x47) // ne: it moved
		w.ifThen()
		x.clearRecords()
		w.get(x.lt)
		w.set(x.lhi)
		w.end()
		// The skip may have reached the end of what was pushed.
		w.get(x.lP)
		w.get(x.lPE)
		w.op(0x46)
		w.brIf(loop)
	}
	w.end()
}

// clearRecords clears the records of the positions lhi … lt − 1 (lt above
// lhi): the whole ring when they are at least as many, else one or two runs
// of the ring (the second when they wrap past its end).
func (x *sfNext) clearRecords() {
	w := x.w
	rb := x.f.recBytes
	if x.f.sm != nil {
		// k = lt − lhi records from lhi + delta, or the whole ring.
		w.get(x.lt)
		w.get(x.lhi)
		w.op(0x6B)
		w.tee(x.lrow)
		w.get(x.lnr)
		w.op(0x4F) // ge_u
		w.ifThen()
		w.i32(0)
		w.set(x.ldp)
		w.get(x.lnr)
		w.set(x.lrow)
		x.clearCol(x.ldp, x.lrow, false)
		w.els()
		w.get(x.lhi)
		w.get(x.ldelta)
		w.op(0x6A)
		w.set(x.ldp)
		x.clearCol(x.ldp, x.lrow, true)
		w.end()
		return
	}
	w.get(x.lt)
	w.get(x.lhi)
	w.op(0x6B)
	w.tee(x.ldp) // k, the count
	w.get(x.lnr)
	w.op(0x4F) // ge_u
	w.ifThen()
	{
		w.get(nxN)
		w.i32(0)
		w.get(x.lnr)
		w.i32(rb)
		w.op(0x6C)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
	}
	w.els() // else
	{
		// s, the first record's index; first run min(k, lnr − s).
		w.get(x.lhi)
		w.get(x.ldelta)
		w.op(0x6A)
		w.get(x.lmask)
		w.op(0x71)
		w.tee(x.lrow)
		w.i32(rb)
		w.op(0x6C)
		w.get(nxN)
		w.op(0x6A)
		w.i32(0)
		w.get(x.lnr)
		w.get(x.lrow)
		w.op(0x6B)
		w.tee(x.lrow) // lnr − s
		w.get(x.ldp)
		w.get(x.lrow)
		w.get(x.ldp)
		w.op(0x49)    // lt_u
		w.op(0x1B)    // select: min
		w.tee(x.lrow) // the first run
		w.i32(rb)
		w.op(0x6C)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
		// The rest from the ring's start (0 bytes when none).
		w.get(nxN)
		w.i32(0)
		w.get(x.ldp)
		w.get(x.lrow)
		w.op(0x6B)
		w.i32(rb)
		w.op(0x6C)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
	}
	w.end()
}

// notesAtByte runs before the marked walk reads a byte: a byte read for the
// first time gets its record cleared; at a row with a note, the walk is
// decided at once — its recorded match is the one reported.
func (x *sfNext) notesAtByte(dec int) {
	w := x.w
	x.pos()
	w.tee(x.lt)
	w.get(x.lhi)
	w.op(0x46)
	w.ifThen()
	{
		x.recAddr(x.lt)
		w.i32(0)
		w.i32(x.f.recBytes)
		w.op(0xFC, 0x0B, 0x00) // memory.fill
		w.get(x.lt)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lhi)
	}
	w.els() // else
	{
		x.rowOf(x.lSt)
		w.tee(x.lrow)
		w.i32(0x7FFF)
		w.op(0x71)
		w.ifThen()
		x.inWindow(x.lt)
		w.ifThen()
		x.noteBit(x.lt, x.lrow)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u
		w.get(x.lE)
		w.op(0x76)
		w.i32(1)
		w.op(0x71)
		w.ifThen()
		w.get(x.lrow)
		w.i32(15)
		w.op(0x76)
		w.set(x.lRej)
		w.br(dec)
		w.end()
		w.end()
		w.end()
	}
	w.end()
}

// noteTail notes every (row, position) the walk passed since its last
// record, re-walking that tail from the state the record entered: from each,
// the walk was decided without a new record.
func (x *sfNext) noteTail() {
	f, w := x.f, x.w
	d := f.auto
	w.get(x.lrecst)
	w.i32(-1)
	w.op(0x47)
	w.ifThen()
	{
		w.get(x.lrecp)
		w.set(x.lt)
		w.get(x.lrecst)
		w.set(x.lrow) // the tail's state, in lrow until the row is read
		brk := w.block()
		l := w.loop()
		w.get(x.lt)
		w.get(x.ldp)
		w.op(0x4F) // ge_u
		w.brIf(brk)
		w.get(x.lrow)
		w.set(x.lSt) // the decision restores the state from rs
		x.rowOf(x.lSt)
		w.tee(x.lrow)
		w.i32(0x7FFF)
		w.op(0x71)
		w.ifThen()
		x.inWindow(x.lt)
		w.ifThen()
		x.noteBit(x.lt, x.lrow)
		w.get(x.lAct)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u
		w.i32(1)
		w.get(x.lE)
		w.op(0x74)
		w.op(0x72)
		w.op(0x3A, 0x00, 0x00) // i32.store8
		w.end()
		w.end()
		// The next state: the transition on the byte at lt.
		w.get(x.lSt)
		if f.rowR == 0 {
			w.i32(int32(d.nclass())) //nolint:gosec // at most 256
			w.op(0x6C)
		}
		w.get(x.lt)
		w.get(x.lBias)
		w.op(0x6B)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(x.memIdx, f.cmapOff)
		w.op(0x6A)
		if f.rowR > 0 {
			w.tLoad32(x.memIdx, f.transOff)
			w.i32(1<<roRowBits - 1)
		} else {
			w.i32(2)
			w.op(0x74)
			w.tLoad32(x.memIdx, f.transOff)
			w.i32(0xFFFF)
		}
		w.op(0x71)
		w.set(x.lrow)
		w.get(x.lt)
		w.i32(1)
		w.op(0x6A)
		w.set(x.lt)
		w.br(l)
		w.end()
		w.end()
		w.i32(-1)
		w.set(x.lrecst)
	}
	w.end()
}

// judge adds a decision's waste and progress to the arming judge:
// waste − abi.SearchRuleMult × progress, waste the bytes the restart reads again, progress
// how far the restart position moved.
func (x *sfNext) judge() {
	w := x.w
	nb := x.f.notesBase()
	w.get(nxA)
	w.get(nxA)
	w.op(0x29, 0x03) // i64.load
	w.b = utils.AppendULEB128(w.b, nb+sfnJudge)
	w.get(x.ldp)
	w.get(x.lRP)
	w.op(0x6B)
	w.op(0xAC, 0x7C) // i64.extend_i32_s; i64.add
	w.get(x.lRP)
	w.aLoad(nxA, nb+sfnLastRP)
	w.op(0x6B)
	w.op(0xAC) // i64.extend_i32_s
	w.b = i64c(w.b, abi.SearchRuleMult)
	w.op(0x7E, 0x7D) // i64.mul; i64.sub
	w.op(0x37, 0x03) // i64.store
	w.b = utils.AppendULEB128(w.b, nb+sfnJudge)
	w.get(nxA)
	w.get(x.lRP)
	w.b = st32(w.b, nb+sfnLastRP)
}

// armCheck arms the stream once the judge passes abi.SearchRuleSlack, and asks for notes.
func (x *sfNext) armCheck(out int) {
	f, w := x.f, x.w
	nb := f.notesBase()
	w.get(nxA)
	w.op(0x29, 0x03) // i64.load
	w.b = utils.AppendULEB128(w.b, nb+sfnJudge)
	w.b = i64c(w.b, abi.SearchRuleSlack)
	w.op(0x55) // i64.gt_s
	w.ifThen()
	w.get(x.lFl)
	w.i32(sfbArmed)
	w.op(0x72)
	w.set(x.lFl)
	// The records wanted: the bytes a restart may read again, as a power of
	// two within [minRecs, maxRecs].
	w.get(nxA)
	x.wantFor()
	w.tee(x.lt)
	w.i32(int32(f.minRecs)) //nolint:gosec // ≤ 64
	w.get(x.lt)
	w.i32(int32(f.minRecs)) //nolint:gosec // ≤ 64
	w.op(0x4F)              // ge_u
	w.op(0x1B)              // select: lt ≥ min ? lt : min
	w.b = st32(w.b, nb+sfnWant)
	w.i32(-1)
	w.set(x.lrecst)
	x.request(out)
	w.end()
}

// growCheck asks, when the ring is too small for the bytes a restart may
// read again, for the records those bytes need — a power of two, at most
// maxRecs — in ONE request. Asking for twice the ring instead re-walked the
// whole stretch after every doubling: log₂(stretch / minRecs) walks, so a
// drive whose stretch grows with the input was n·log n (`a\w*z|a` over a×n
// armed, 1,324 fuel/byte at 4 KB, 2,045 at 1 MiB; 646 at both now).
func (x *sfNext) growCheck(out int) {
	f, w := x.f, x.w
	w.get(x.lhi)
	w.get(x.lRP)
	w.op(0x6B)
	w.get(x.lnr)
	w.op(0x4B) // gt_u
	w.get(x.lnr)
	w.i32(int32(f.maxRecs)) //nolint:gosec // ≤ 2^30
	w.op(0x49)              // lt_u
	w.op(0x71)
	w.ifThen()
	w.get(nxA)
	x.wantFor()
	w.b = st32(w.b, f.notesBase()+sfnWant)
	x.request(out)
	w.end()
}

// wantFor leaves the records the bytes a restart may read again need: the
// power of two at or above lhi − rp, that count capped at maxRecs.
func (x *sfNext) wantFor() {
	f, w := x.f, x.w
	w.get(x.lhi)
	w.get(x.lRP)
	w.op(0x6B)
	w.tee(x.lt)
	w.i32(int32(f.maxRecs)) //nolint:gosec // ≤ 2^30
	w.get(x.lt)
	w.i32(int32(f.maxRecs)) //nolint:gosec // ≤ 2^30
	w.op(0x4D)              // le_u
	w.op(0x1B)              // select: lt ≤ max ? lt : max
	w.set(x.lt)
	w.i32(1)
	w.i32(32)
	w.get(x.lt)
	w.i32(1)
	w.op(0x6B)
	w.op(0x67)       // clz
	w.op(0x6B, 0x74) // 32 − clz; 1 << that
}

// request leaves the call to ask for notes: with this call's results first
// (the next call asks), else WANT NOTES with the size.
func (x *sfNext) request(out int) {
	f, w := x.f, x.w
	w.get(x.lCnt)
	w.ifThen()
	w.get(x.lCnt)
	w.set(x.lRet)
	w.br(out)
	w.end()
	w.get(nxOut)
	w.aLoad(nxA, f.notesBase()+sfnWant)
	w.i32(x.stride())
	w.op(0x6C)
	w.b = st32(w.b, 0)
	w.i32(abi.StreamNextWantNotes)
	w.set(x.lRet)
	w.br(out)
}

// keptCapCheck: at NEED INPUT, the bytes kept past a recorded match over the
// max_input_buffer make the stream dead.
func (x *sfNext) keptCapCheck(out int) {
	f, w := x.f, x.w
	f.infoOf(w, x.memIdx, x.lSt)
	w.i32(sfiMatched)
	w.op(0x71)
	w.ifThen()
	x.endPos()
	w.get(x.lME)
	w.op(0x6B)
	w.i32(int32(f.keptCap)) //nolint:gosec // the u32's bits
	w.op(0x4B)              // gt_u
	w.ifThen()
	x.fatal(abi.StreamInputBufferCap, out)
	w.end()
	w.end()
}

// unrolled is the plain walk's eight steps a turn, the state a row offset,
// while eight bytes are left: a step with an action, or into an idle state
// (roIdle), leaves to the dispatch at its byte with its action and row; at
// the end of what was pushed it goes back to the walk's top, which tests it;
// with fewer than eight bytes left, on to the one-byte step.
func (x *sfNext) unrolled(top, disp int) {
	f, w, memIdx := x.f, x.w, x.memIdx
	brk := w.block()
	hdl := w.block()
	es := make([]int, 8)
	for k := 7; k >= 0; k-- {
		es[k] = w.block()
	}
	turn := w.loop()
	w.get(x.lPE)
	w.get(x.lP)
	w.op(0x6B)
	w.i32(8)
	w.op(0x49) // lt_u
	w.ifThen()
	w.get(x.lP)
	w.get(x.lPE)
	w.op(0x46)
	w.brIf(top)
	w.br(brk)
	w.end()
	for k := 0; k < 8; k++ {
		w.get(x.lSt)
		w.get(x.lP)
		w.op(0x2D, 0x00, byte(k)) // i32.load8_u offset k (memory 0)
		w.tLoad8(memIdx, f.cmapOff)
		w.op(0x6A)
		w.tLoad32(memIdx, f.transOff)
		w.tee(x.lSt)
		w.i32(1 << roActShift)
		w.op(0x4F) // ge_u: an action, or roIdle
		w.brIf(es[k])
	}
	w.get(x.lP)
	w.i32(8)
	w.op(0x6A)
	w.set(x.lP)
	w.br(turn)
	w.end() // turn
	for k := 0; k < 8; k++ {
		w.end() // es[k]: the step at p + k
		if k > 0 {
			w.get(x.lP)
			w.i32(int32(k)) //nolint:gosec // < 8
			w.op(0x6A)
			w.set(x.lP)
		}
		if k < 7 {
			w.br(hdl)
		}
	}
	w.end() // hdl
	w.get(x.lSt)
	w.tee(x.lE)
	w.i32(roActShift)
	w.op(0x76)
	w.set(x.lAct)
	w.get(x.lE)
	w.i32(1<<roRowBits - 1)
	w.op(0x71)
	w.set(x.lSt)
	w.br(disp)
	w.end() // brk
}
