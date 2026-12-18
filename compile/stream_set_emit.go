package compile

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// A SET's ONE-SHOT streams, in WASM: `scan_any`, `scan_all` (existence
// products, stream_exist.go) and `match_any`, `match_all` (anchored products,
// stream_anchored.go). Each is three exports, the one-shot shape of a
// pattern's match_func (stream_emit.go):
//
//	<f>_open(a, a_size) -> i32          0, or abi.StreamBlockTooSmall
//	<f>_push(a, ptr, len, out) -> i64   scans the chunk in place
//	<f>_finish(a, out) -> i64           the answers the end of the input decides
//
// push and finish return the status in the high 32 bits and the answers
// written to out in the low 32. `scan_any` / `match_any` write ONE id to out;
// `scan_all` / `match_all` write the ids found in the `_all` form — the bits
// of an i64 mask up to 64 ids, else a bitmap of ID_SPACE bits — out cleared
// first, so a push's out holds only what THAT push found. A set's products
// run one after another, each over the whole chunk (D22 (4) (a)); a product
// whose members are all found or dead is no longer stepped (D22 (1)); the
// stream is COMPLETE once every product is, or — `scan_any` — once one member
// is found. No positions: rebase does not exist here, and no push is refused
// for its length.

// ssKind is a one-shot set capability.
type ssKind int

const (
	ssScanAny ssKind = iota
	ssScanAll
	ssMatchAny
	ssMatchAll
)

func (k ssKind) all() bool  { return k == ssScanAll || k == ssMatchAll }
func (k ssKind) scan() bool { return k == ssScanAny || k == ssScanAll }

// The one-shot set state block: the flags, then each product's state.
const (
	ssFlags    = 0
	ssStates   = 4
	ssComplete = 1
	ssFinished = 2
)

// A one-shot set table entry: the next state in the low 16 bits, the index of
// the list of members found on the way in bits 16-30 (0: none), and bit 31
// when the next state is DONE (every member found or dead).
const (
	ssNextMask = 0xFFFF
	ssListMax  = 1<<15 - 1
	ssDoneBit  = 1 << 31
)

// ssProduct is one product's tables, laid out.
type ssProduct struct {
	// skip: the idle skip (the states renumbered, its idle states first);
	// idleOff the per-byte idle state (u16).
	skip                 *productSkip
	kindOff, idleNextOff int32
	nc                   int32
	start                int32
	startDone            bool
	cm4                  bool  // the class map holds class × 4 (≤ 64 classes)
	cmapOff              int32 // byte → class, 256 bytes
	doneOff              int32 // state → 1 when done, a byte each
	endOff               int32 // state → the list found / accepted at the end of the input, a u32 each
	transOff             int32 // state × class → entry, 4 bytes each
	states               int
	// inner: the skip scans for this inner literal, nil: the exit-set skip.
	inner *innerLit
}

// setOneShotEmit is one streaming one-shot set capability.
type setOneShotEmit struct {
	lc       ssLocals // the locals of the body being emitted
	field    string   // the config key: scan_any, scan_all, match_any or match_all
	export   string
	kind     ssKind
	idSpace  int
	prods    []ssProduct
	listsOff int32 // list → (first id's index, count), 8 bytes each; list 0 is empty
	idsOff   int32 // the lists' ids, u32 each, every list ascending
}

// blockBytes is the state block's size.
func (e *setOneShotEmit) blockBytes() int { return ssStates + 4*len(e.prods) }

// outBytes is the answer area: an id, or the `_all` form.
func (e *setOneShotEmit) outBytes() int {
	if !e.kind.all() || e.idSpace <= 64 {
		return abi.StreamOutMinBytes
	}
	return (e.idSpace + 63) / 64 * 8
}

func (e *setOneShotEmit) size() StreamSize {
	sz := StreamSize{OneShot: true, StateBytes: e.blockBytes(), OutBytes: e.outBytes(), IDSpace: e.idSpace}
	if e.kind.all() {
		sz.Answer = StreamAnswerIDs
	} else {
		sz.Answer = StreamAnswerID
	}
	return sz
}

// ssTables collects a one-shot set's lists while its products are laid out.
type ssTables struct {
	idx  map[string]int
	ids  []uint32
	list [][2]uint32 // (first, count); list 0 the empty one
}

func newSSTables() *ssTables { return &ssTables{idx: map[string]int{}, list: [][2]uint32{{0, 0}}} }

// add is the index of the list of global ids, sorted; 0 when empty.
func (t *ssTables) add(ids []uint32) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	s := slices.Clone(ids)
	slices.Sort(s)
	k := fmt.Sprint(s)
	if i, ok := t.idx[k]; ok {
		return i, nil
	}
	if len(t.list) > ssListMax {
		return 0, fmt.Errorf("its streaming automata report more than %d distinct lists of members", ssListMax)
	}
	i := len(t.list)
	t.idx[k] = i
	t.list = append(t.list, [2]uint32{uint32(len(t.ids)), uint32(len(s))}) //nolint:gosec // small counts
	t.ids = append(t.ids, s...)
	return i, nil
}

// ssProductSrc is what a one-shot product's tables are built from.
type ssProductSrc struct {
	// idle: the product's idle states (every member at its idle state of
	// one kind of byte before); nil: no skip.
	idle []int32
	// Existence products: each idle state's group, and each group's idle
	// state of each kind (−1: none).
	idleGroup map[int32]string
	groups    map[string]*[4]int32
	members   []int
	classOf   [256]uint8
	nc        int
	states    int
	start     int32
	// inner: a one-member existence product's inner literal (the skip
	// scans for it), nil for none.
	inner *innerLit
	next  func(state, class int) int32
	found func(state, class int) []int32 // product-local members; nil for anchored
	end   func(state int) []int32
	done  []bool
}

func existSrc(p *existProduct) ssProductSrc {
	src := ssProductSrc{members: p.members, classOf: p.classOf, nc: len(p.reps), states: len(p.tuples), start: p.start,
		next:  func(s, c int) int32 { return p.trans[s*len(p.reps)+c] },
		found: func(s, c int) []int32 { return p.found[s*len(p.reps)+c] },
		end:   func(s int) []int32 { return p.eof[s] }, done: p.done}
	// The idle states: every member not found or dead at its state with no
	// thread, all of one kind of byte before. Members found are sinks, so
	// the idle states fall in GROUPS by which members are sinks; a group's
	// state of each kind is its states' idle successor (idleNext).
	memberKind := existIdleKinds(p.autos)
	groups := map[string]*[4]int32{}
	src.idleGroup = map[int32]string{}
	for si, v := range p.tuples {
		if p.done[si] {
			continue
		}
		k, idle := int8(-1), true
		mask := make([]byte, len(v))
		for i, x := range v {
			if x == existSink {
				mask[i] = 1
				continue
			}
			mk, ok := memberKind[i][x]
			if !ok || (k >= 0 && mk != k) {
				idle = false
				break
			}
			k = mk
		}
		if !idle || k < 0 {
			continue
		}
		g := string(mask)
		if groups[g] == nil {
			groups[g] = &[4]int32{-1, -1, -1, -1}
		}
		groups[g][k] = int32(si)               //nolint:gosec // under 2^16
		src.idleGroup[int32(si)] = g           //nolint:gosec // under 2^16
		src.idle = append(src.idle, int32(si)) //nolint:gosec // under 2^16
	}
	src.groups = groups
	if len(p.autos) == 1 && innerResumable(p.autos[0], groups) {
		src.inner = p.autos[0].innerLiteral()
	}
	return src
}

// innerResumable reports whether a one-member product's inner-literal scan
// can resume after a hit. It resumes in the idle state of the byte before,
// or — where the member has none of that kind, every such byte starting an
// attempt the scan proved doomed — in the state it is in. Not where the
// member's state of that kind is DEAD: `^a?ey` after its first byte can
// never be found, and a resume in another state reported it found in
// "aaey".
func innerResumable(a *existAuto, groups map[string]*[4]int32) bool {
	for _, g := range groups {
		for k, s := range g {
			if s >= 0 {
				continue
			}
			for si, st := range a.states {
				if a.dead[si] && len(st.pcs) == 0 && !st.pend && st.u8 == u8None && int(st.ctx) == k {
					return false
				}
			}
		}
	}
	return true
}

func anchoredSrc(p *anchoredProduct) ssProductSrc {
	return ssProductSrc{members: p.members, classOf: p.classOf, nc: len(p.reps), states: len(p.tuples), start: p.start,
		next: func(s, c int) int32 { return p.trans[s*len(p.reps)+c] },
		end:  func(s int) []int32 { return p.accept[s] }, done: p.done}
}

// ssPlanSkip renumbers src's states so its idle states come first (perm: old
// → new) and plans the skip, nil where there is none: no idle states, or an
// exit set not sparse in text and no inner literal.
func ssPlanSkip(src ssProductSrc) ([]int32, *productSkip) {
	perm := make([]int32, src.states)
	for i := range perm {
		perm[i] = int32(i) //nolint:gosec // under 2^16
	}
	if len(src.idle) == 0 || src.found == nil {
		return perm, nil
	}
	// The exit set: the bytes on which an idle state does anything but move
	// to its group's idle state of that byte's kind.
	var exit [256]bool
	nExit := 0
	for c := 0; c < 256; c++ {
		cl := int(src.classOf[c])
		for _, s := range src.idle {
			t := src.groups[src.idleGroup[s]][streamKind(c)]
			if t < 0 || src.next(int(s), cl) != t || len(src.found(int(s), cl)) > 0 {
				exit[c] = true
				break
			}
		}
		if exit[c] {
			nExit++
		}
	}
	ex := setBytes(&exit)
	var sec []byte
	if nExit <= maxSkipExitBytes {
		sec = productPairSet(&exit, ex, func(c1 int, second *[256]bool) bool {
			cl1 := int(src.classOf[c1])
			for _, s := range src.idle {
				t1 := src.next(int(s), cl1)
				if t1 < 0 || len(src.found(int(s), cl1)) > 0 || src.done != nil && src.done[t1] {
					return false
				}
				g := src.groups[src.idleGroup[s]]
				for c2 := 0; c2 < 256; c2++ {
					cl2 := int(src.classOf[c2])
					t := g[streamKind(c2)]
					if t < 0 || src.next(int(t1), cl2) != t || len(src.found(int(t1), cl2)) > 0 {
						second[c2] = true
					}
				}
			}
			return true
		})
	}
	if src.inner == nil && (nExit > maxSkipExitBytes || !shuftiBeatsScalar(ex) && (sec == nil || !shuftiBeatsScalar(sec))) {
		return perm, nil
	}
	for i := range perm {
		perm[i] = -1
	}
	next := int32(0)
	for _, s := range src.idle {
		perm[s] = next
		next++
	}
	for s := range perm {
		if perm[s] < 0 {
			perm[s] = next
			next++
		}
	}
	sk := &productSkip{nIdle: int32(len(src.idle)), exit: ex, pair: sec != nil, second: sec} //nolint:gosec // under 2^16
	for _, s := range src.idle {
		g := src.groups[src.idleGroup[s]]
		var row [4]int32
		for k := range row {
			row[k] = perm[s]
			if g[k] >= 0 {
				row[k] = perm[g[k]]
			}
		}
		sk.idleNext = append(sk.idleNext, row)
	}
	return perm, sk
}

// buildSetOneShot lays out a one-shot set capability's tables from tableBase:
// the emit, its data segment, and one past the tables.
func buildSetOneShot(field, export string, kind ssKind, srcs []ssProductSrc, ids []uint32, idSpace int, tableBase int64) (*setOneShotEmit, []byte, int64, error) {
	e := &setOneShotEmit{field: field, export: export, kind: kind, idSpace: idSpace}
	lt := newSSTables()
	global := func(src ssProductSrc, local []int32) []uint32 {
		g := make([]uint32, len(local))
		for i, k := range local {
			g[i] = ids[src.members[k]]
		}
		return g
	}
	var data []byte
	at := int32(tableBase) //nolint:gosec // a table address
	for _, src := range srcs {
		perm, sk := ssPlanSkip(src)
		if src.states > ssNextMask+1 {
			return nil, nil, 0, fmt.Errorf("a streaming automaton of it has %d states, over the %d a one-shot table holds", src.states, ssNextMask+1)
		}
		p := ssProduct{nc: int32(src.nc), start: perm[src.start], startDone: src.done[src.start], states: src.states, skip: sk} //nolint:gosec // ≤ 256
		if sk != nil {
			p.inner = src.inner
		}
		p.cmapOff = at
		p.doneOff = p.cmapOff + 256
		p.endOff = (p.doneOff + int32(src.states) + 3) &^ 3 //nolint:gosec // ≤ 65,536
		p.transOff = p.endOff + 4*int32(src.states)         //nolint:gosec // ≤ 65,536
		end := p.transOff + 4*int32(src.states*src.nc)      //nolint:gosec // a table size
		if sk != nil {
			p.kindOff = end
			p.idleNextOff = end + 256
			end = p.idleNextOff + 8*int32(len(sk.idleNext)) //nolint:gosec // a table size
		}
		part := make([]byte, end-p.cmapOff)
		copy(part, src.classOf[:])
		if src.nc <= 64 {
			p.cm4 = true
			for c := 0; c < 256; c++ {
				part[c] = src.classOf[c] * 4
			}
		}
		if sk != nil {
			for c := 0; c < 256; c++ {
				part[p.kindOff-p.cmapOff+int32(c)] = byte(streamKind(c))
			}
			for i, row := range sk.idleNext {
				for k, t := range row {
					binary.LittleEndian.PutUint16(part[p.idleNextOff-p.cmapOff+int32(8*i+2*k):], uint16(t)) //nolint:gosec // under 2^16
				}
			}
		}
		for os := 0; os < src.states; os++ {
			s := int(perm[os])
			if src.done[os] {
				part[256+s] = 1
			}
			l, err := lt.add(global(src, src.end(os)))
			if err != nil {
				return nil, nil, 0, err
			}
			binary.LittleEndian.PutUint32(part[p.endOff-p.cmapOff+4*int32(s):], uint32(l)) //nolint:gosec // ≤ 32,767
			for c := 0; c < src.nc; c++ {
				to := src.next(os, c)
				v := uint32(perm[to]) //nolint:gosec // under 2^16
				if src.done[to] {
					v |= ssDoneBit
				}
				if src.found != nil {
					l, err := lt.add(global(src, src.found(os, c)))
					if err != nil {
						return nil, nil, 0, err
					}
					v |= uint32(l) << 16 //nolint:gosec // ≤ 32,767
				}
				binary.LittleEndian.PutUint32(part[p.transOff-p.cmapOff+4*int32(s*src.nc+c):], v) //nolint:gosec // a table index
			}
		}
		data = append(data, part...)
		at = end
		e.prods = append(e.prods, p)
	}
	e.listsOff = at
	e.idsOff = e.listsOff + 8*int32(len(lt.list)) //nolint:gosec // ≤ 32,768
	for _, l := range lt.list {
		data = binary.LittleEndian.AppendUint32(data, l[0])
		data = binary.LittleEndian.AppendUint32(data, l[1])
	}
	for _, id := range lt.ids {
		data = binary.LittleEndian.AppendUint32(data, id)
	}
	end := int64(e.idsOff) + 4*int64(len(lt.ids))
	return e, appendDataSegment(nil, int32(tableBase), data), end, nil //nolint:gosec // a table address
}

// openBody: (a, a_size) → i32.
func (e *setOneShotEmit) openBody() []byte {
	w := newWbuf(2)
	w.get(1)
	w.i32(int32(e.blockBytes())) //nolint:gosec // a small block
	w.op(0x49)                   // lt_u
	w.ifThen()
	w.i32(abi.StreamBlockTooSmall)
	w.op(0x0F)
	w.end()
	done := true
	for k, p := range e.prods {
		w.get(0)
		w.i32(p.start)
		w.b = st32(w.b, ssStates+4*uint32(k)) //nolint:gosec // a small index
		done = done && p.startDone
	}
	w.get(0)
	if done {
		w.i32(ssComplete)
	} else {
		w.i32(0)
	}
	w.b = st32(w.b, ssFlags)
	w.i32(0)
	return w.endBody()
}

// The parameters of push (a, ptr, len, out); finish's are (a, out).
const (
	ssA                  = 0
	ssPtr, ssLen, ssPOut = 1, 2, 3
)

// ssLocals are the locals of push and finish (e.lc while one is emitted):
// the walk's state, position and end, the table entry, the answers count,
// the products alive, a found list, an index into it, its length, an id; the
// idle skip's (from, mask, two v128s); scan_any's strides (the chunk's end,
// the next stride's start); an inner literal's scan (its length and position
// relative to ptr, the guard). Finish allocates only what it uses.
type ssLocals struct {
	st, p, end, e, cnt, alive, l, i, n, id uint32
	from, mask                             uint32
	v0, v1                                 byte
	chunkEnd, stride                       uint32
	ln, as, guard                          uint32
}

// ssStrideBytes is how far scan_any's push runs each of several automata
// before the next one takes the same bytes: the first match in any of them
// ends the push, so a later automaton's match is found after at most
// automata × 4 KB of walking rather than (automata − 1) chunks. A set with
// one automaton walks the whole chunk.
const ssStrideBytes = 4 << 10

// listOf leaves the list in local l at (first, count) in locals i, n.
func (e *setOneShotEmit) listOf(w *wbuf, memIdx int, l uint32) {
	w.get(l)
	w.i32(3)
	w.op(0x74) // shl
	w.tLoad32(memIdx, e.listsOff)
	w.set(e.lc.i)
	w.get(l)
	w.i32(3)
	w.op(0x74)
	w.tLoad32(memIdx, e.listsOff+4)
	w.set(e.lc.n)
}

// firstID pushes the list's first (lowest) id; listOf ran.
func (e *setOneShotEmit) firstID(w *wbuf, memIdx int) {
	w.get(e.lc.i)
	w.i32(2)
	w.op(0x74)
	w.tLoad32(memIdx, e.idsOff)
}

// record ORs every id of the list in local l into out (local o) and adds
// their count to cnt.
func (e *setOneShotEmit) record(w *wbuf, memIdx int, l, o uint32) {
	e.listOf(w, memIdx, l)
	w.get(e.lc.cnt)
	w.get(e.lc.n)
	w.op(0x6A)
	w.set(e.lc.cnt)
	brk := w.block()
	lp := w.loop()
	w.get(e.lc.n)
	w.op(0x45)
	w.brIf(brk)
	w.get(e.lc.i)
	w.i32(2)
	w.op(0x74)
	w.tLoad32(memIdx, e.idsOff)
	w.set(e.lc.id)
	// out[id >> 3] |= 1 << (id & 7)
	w.get(o)
	w.get(e.lc.id)
	w.i32(3)
	w.op(0x76)
	w.op(0x6A)
	w.tee(e.lc.e) // the byte's address
	w.get(e.lc.e)
	w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
	w.i32(1)
	w.get(e.lc.id)
	w.i32(7)
	w.op(0x71)
	w.op(0x74)
	w.op(0x72)
	w.op(0x3A, 0x00, 0x00) // i32.store8 (memory 0)
	w.get(e.lc.i)
	w.i32(1)
	w.op(0x6A)
	w.set(e.lc.i)
	w.get(e.lc.n)
	w.i32(1)
	w.op(0x6B)
	w.set(e.lc.n)
	w.br(lp)
	w.end()
	w.end()
}

// clearOut zeroes the `_all` answer area at local o.
func (e *setOneShotEmit) clearOut(w *wbuf, o uint32) {
	w.get(o)
	w.i32(0)
	w.i32(int32(e.outBytes())) //nolint:gosec // a small area
	w.op(0xFC, 0x0B, 0x00)     // memory.fill (memory 0)
}

// ret returns the i64 (status << 32 | answers in local cnt).
func ret(w *wbuf, status int32, cnt uint32) {
	w.b = i64c(w.b, int64(status)<<32)
	w.get(cnt)
	w.op(0xAD) // i64.extend_i32_u
	w.op(0x84) // i64.or
	w.op(0x0F)
}

// pushBody: (a, ptr, len, out) → i64.
func (e *setOneShotEmit) pushBody(memIdx int) []byte {
	w := newWbuf(4)
	l := &e.lc
	*l = ssLocals{}
	w.i32s(&l.st, &l.p, &l.end, &l.e, &l.cnt, &l.alive, &l.l, &l.i, &l.n, &l.id, &l.from, &l.mask)
	l.v0, l.v1 = w.v128L(), w.v128L()
	strides := e.kind == ssScanAny && len(e.prods) > 1
	inner := false
	for _, p := range e.prods {
		inner = inner || p.inner != nil
	}
	if inner || strides {
		w.i32s(&l.chunkEnd, &l.stride)
	}
	if inner {
		w.i32s(&l.ln, &l.as, &l.guard)
	}
	w.aLoad(ssA, ssFlags)
	w.ifThen()
	{
		w.aLoad(ssA, ssFlags)
		w.i32(ssFinished)
		w.op(0x71)
		w.ifThen()
		w.b = i64c(w.b, streamStatus(abi.StreamFinished, 0))
		w.op(0x0F)
		w.end()
		w.b = i64c(w.b, streamStatus(abi.StreamComplete, 0))
		w.op(0x0F)
	}
	w.end()
	if e.kind.all() {
		e.clearOut(w, ssPOut)
	}
	w.get(ssPtr)
	w.get(ssLen)
	w.op(0x6A)
	w.set(e.lc.end)
	var strideLoop int
	if strides {
		// Each stride: every automaton over [ptr, end) — ptr the stride's
		// start, end min(start + ssStrideBytes, the chunk's end).
		w.get(e.lc.end)
		w.set(e.lc.chunkEnd)
		w.get(ssPtr)
		w.set(e.lc.stride)
		w.block()
		strideLoop = w.loop()
		w.i32(0)
		w.set(e.lc.alive)
		w.get(e.lc.stride)
		w.set(ssPtr)
		w.get(e.lc.stride)
		w.i32(ssStrideBytes)
		w.op(0x6A)
		w.get(e.lc.chunkEnd)
		w.get(e.lc.chunkEnd)
		w.get(e.lc.stride)
		w.op(0x6B) // the bytes left: no address wraps
		w.i32(ssStrideBytes)
		w.op(0x4B) // gt_u
		w.op(0x1B) // select
		w.set(e.lc.end)
	}
	for k, p := range e.prods {
		so := ssStates + 4*uint32(k) //nolint:gosec // a small index
		prod := w.block()
		w.aLoad(ssA, so)
		w.tee(e.lc.st)
		w.tLoad8(memIdx, p.doneOff)
		w.brIf(prod)
		w.get(ssPtr)
		w.set(e.lc.p)
		if p.inner != nil {
			// A hit of an earlier product or stride is not this one's.
			w.i32(0)
			w.set(e.lc.guard)
		}
		stop := w.block()
		lp := w.loop()
		w.get(e.lc.p)
		w.get(e.lc.end)
		w.op(0x46)
		w.brIf(stop)
		if p.skip != nil {
			x := newSFNext(&streamFindEmit{nIdle: p.skip.nIdle, exit: p.skip.exit, pair: p.skip.pair, second: p.skip.second,
				kindOff: p.kindOff, idleNextOff: p.idleNextOff, auto: &streamAuto{}}, memIdx)
			x.w = w
			x.kSt, x.kP, x.kPE, x.kI = e.lc.st, e.lc.p, e.lc.end, ssPtr
			if p.inner != nil {
				// The inner literal's scan over the chunk in place (the
				// one-shot keeps no buffer): its last lead + len − 1 bytes
				// walked, so the state saved is exact.
				x.f.prefix, x.f.fold, x.f.lead = p.inner.lit, p.inner.folded(), p.inner.lead
			}
			x.skipIfIdle(func() {
				if p.inner != nil {
					x.prefixSkip(skipLocals{from: e.lc.from, mask: e.lc.mask, v0: e.lc.v0, v1: e.lc.v1, ln: e.lc.ln, as: e.lc.as, guard: e.lc.guard})
					return
				}
				x.idleSkip(skipLocals{from: e.lc.from, mask: e.lc.mask, v0: e.lc.v0, v1: e.lc.v1})
			}, func() {
				w.get(e.lc.p)
				w.get(e.lc.end)
				w.op(0x46)
				w.brIf(stop)
			})
		}
		// 8 bytes a turn while 8 are left; the plain step below takes the
		// byte an event left on, and the last 0-7.
		slow := w.block()
		t := productTurn{st: e.lc.st, p: e.lc.p, end: e.lc.end, e: e.lc.e, rowMul: p.nc, cm4: p.cm4,
			cmapOff: p.cmapOff, transOff: p.transOff, memIdx: memIdx}
		if p.skip != nil {
			t.nIdle = p.skip.nIdle
		}
		t.emit(w, slow, lp, func() {
			w.get(e.lc.p)
			w.get(e.lc.end)
			w.op(0x46)
			w.brIf(lp)
			w.br(slow)
		})
		w.end()
		w.get(e.lc.st)
		if p.cm4 {
			w.i32(4 * p.nc)
		} else {
			w.i32(p.nc)
		}
		w.op(0x6C)
		w.get(e.lc.p)
		w.op(0x2D, 0x00, 0x00) // i32.load8_u (memory 0)
		w.tLoad8(memIdx, p.cmapOff)
		w.op(0x6A)
		if !p.cm4 {
			w.i32(2)
			w.op(0x74)
		}
		w.tLoad32(memIdx, p.transOff)
		w.tee(e.lc.e)
		w.i32(ssNextMask)
		w.op(0x71)
		w.set(e.lc.st)
		w.get(e.lc.p)
		w.i32(1)
		w.op(0x6A)
		w.set(e.lc.p)
		w.get(e.lc.e)
		w.i32(ssNextMask + 1)
		w.op(0x4F) // ge_u: a list or done
		w.ifThen()
		{
			if e.kind.scan() {
				w.get(e.lc.e)
				w.i32(16)
				w.op(0x76)
				w.i32(ssListMax)
				w.op(0x71)
				w.tee(e.lc.l)
				w.ifThen()
				if e.kind == ssScanAny {
					e.listOf(w, memIdx, e.lc.l)
					w.get(ssPOut)
					e.firstID(w, memIdx)
					w.b = st32(w.b, 0)
					w.get(ssA)
					w.get(e.lc.st)
					w.b = st32(w.b, so)
					w.get(ssA)
					w.i32(ssComplete)
					w.b = st32(w.b, ssFlags)
					w.b = i64c(w.b, streamStatus(abi.StreamComplete, 1))
					w.op(0x0F)
				} else {
					e.record(w, memIdx, e.lc.l, ssPOut)
				}
				w.end()
			}
			w.get(e.lc.e)
			w.i32(0)
			w.op(0x48) // lt_s: bit 31, done
			w.brIf(stop)
		}
		w.end()
		w.br(lp)
		w.end() // loop
		w.end() // stop
		w.get(ssA)
		w.get(e.lc.st)
		w.b = st32(w.b, so)
		w.get(e.lc.st)
		w.tLoad8(memIdx, p.doneOff)
		w.op(0x45)
		w.get(e.lc.alive)
		w.op(0x72)
		w.set(e.lc.alive)
		w.end() // prod
	}
	if strides {
		// The next stride while one is left and an automaton lives.
		w.get(e.lc.end)
		w.set(e.lc.stride)
		w.get(e.lc.stride)
		w.get(e.lc.chunkEnd)
		w.op(0x47) // ne: a chunk ending at 4 GiB has its end wrapped to 0
		w.get(e.lc.alive)
		w.op(0x71) // and
		w.brIf(strideLoop)
		w.end() // loop
		w.end() // block
	}
	w.get(e.lc.alive)
	w.op(0x45)
	w.ifThen()
	w.get(ssA)
	w.i32(ssComplete)
	w.b = st32(w.b, ssFlags)
	ret(w, abi.StreamComplete, e.lc.cnt)
	w.end()
	ret(w, 0, e.lc.cnt)
	w.op(0x00) // unreachable: ret returned
	return w.endBody()
}

// finishBody: (a, out) → i64.
func (e *setOneShotEmit) finishBody(memIdx int) []byte {
	// Its own flags, state and best id, then (after two unused slots, kept so
	// the module is unchanged) the push's list locals the helpers use.
	w := newWbuf(2)
	l := &e.lc
	*l = ssLocals{}
	var sfnFl, sfnSt, sfnBest uint32
	w.i32s(&sfnFl, &sfnSt, &sfnBest)
	w.loc.Reserve(valI32, 2)
	w.i32s(&l.e, &l.cnt, &l.alive, &l.l, &l.i, &l.n, &l.id)
	const out = 1
	w.aLoad(ssA, ssFlags)
	w.tee(sfnFl)
	w.i32(ssFinished)
	w.op(0x71)
	w.ifThen()
	w.b = i64c(w.b, streamStatus(abi.StreamFinished, 0))
	w.op(0x0F)
	w.end()
	w.get(ssA)
	w.i32(ssFinished | ssComplete)
	w.b = st32(w.b, ssFlags)
	w.get(sfnFl)
	w.ifThen()
	w.b = i64c(w.b, 0)
	w.op(0x0F)
	w.end()
	if e.kind.all() {
		e.clearOut(w, out)
	}
	w.i32(-1)
	w.set(sfnBest)
	for k, p := range e.prods {
		so := ssStates + 4*uint32(k) //nolint:gosec // a small index
		w.aLoad(ssA, so)
		w.tee(sfnSt)
		w.i32(2)
		w.op(0x74)
		w.tLoad32(memIdx, p.endOff)
		w.tee(e.lc.l)
		w.ifThen()
		switch e.kind {
		case ssScanAny:
			e.listOf(w, memIdx, e.lc.l)
			w.get(out)
			e.firstID(w, memIdx)
			w.b = st32(w.b, 0)
			w.b = i64c(w.b, streamStatus(0, 1))
			w.op(0x0F)
		case ssMatchAny:
			e.listOf(w, memIdx, e.lc.l)
			e.firstID(w, memIdx)
			w.tee(e.lc.id)
			w.get(sfnBest)
			w.op(0x49) // lt_u
			w.ifThen()
			w.get(e.lc.id)
			w.set(sfnBest)
			w.end()
		default:
			e.record(w, memIdx, e.lc.l, out)
		}
		w.end()
	}
	if e.kind == ssMatchAny {
		w.get(sfnBest)
		w.i32(-1)
		w.op(0x47)
		w.ifThen()
		w.get(out)
		w.get(sfnBest)
		w.b = st32(w.b, 0)
		w.b = i64c(w.b, streamStatus(0, 1))
		w.op(0x0F)
		w.end()
	}
	ret(w, 0, e.lc.cnt)
	w.op(0x00)
	return w.endBody()
}

// ── A streaming set: its exports carried by a stream-only pattern ──────────

// setStreams is a streaming set's exports.
type setStreams struct {
	name     string
	oneShots []*setOneShotEmit
	find     *setFindEmit
}

// setStreamPattern compiles sc's streams into a pattern that carries only
// them, its tables from tableBase.
func setStreamPattern(cfg config.BuildConfig, sc config.SetConfig, tableBase int64, rep *Reporter) (*compiledPattern, error) {
	owner := "set " + strconv.Quote(sc.Name)
	ss, err := buildStreamSet(cfg, sc)
	if err != nil {
		return nil, err
	}
	members := sc.Members(cfg)
	ids := make([]uint32, len(members))
	for i, m := range members {
		ids[i] = uint32(m.ID) //nolint:gosec // a pattern id
	}
	idSpace := sc.IDSpaceSize(cfg)
	p := &compiledPattern{tableEnd: tableBase}
	st := &setStreams{name: sc.Name}
	p.stream = &patternStream{set: st}
	at := (tableBase + 3) &^ 3
	// scan_any and scan_all walk the same products, and so do match_any and
	// match_all: the second of a pair shares the first's tables.
	shared := map[bool]*setOneShotEmit{}
	add := func(field, export string, kind ssKind, srcs []ssProductSrc) error {
		if export == "" {
			return nil
		}
		if first := shared[kind.scan()]; first != nil {
			e := *first
			e.field, e.export, e.kind = field, export, kind
			st.oneShots = append(st.oneShots, &e)
			return nil
		}
		e, seg, end, err := buildSetOneShot(field, export, kind, srcs, ids, idSpace, at)
		if err != nil {
			return fmt.Errorf("%s: %s: %w", owner, field, err)
		}
		st.oneShots = append(st.oneShots, e)
		shared[kind.scan()] = e
		p.dataBytes = append(p.dataBytes, seg...)
		p.dataSegCount++
		at = (end + 3) &^ 3
		return nil
	}
	var scan, anch []ssProductSrc
	for _, x := range ss.scan {
		scan = append(scan, existSrc(x))
	}
	for _, x := range ss.anchored {
		anch = append(anch, anchoredSrc(x))
	}
	if err := add("scan_any", sc.ScanAny, ssScanAny, scan); err != nil {
		return nil, err
	}
	if err := add("scan_all", sc.ScanAll, ssScanAll, scan); err != nil {
		return nil, err
	}
	if err := add("match_any", sc.MatchAny, ssMatchAny, anch); err != nil {
		return nil, err
	}
	if err := add("match_all", sc.MatchAll, ssMatchAll, anch); err != nil {
		return nil, err
	}
	if sc.Find != "" {
		f, seg, end, err := buildSetFindEmit(sc, ss, ids, idSpace, at)
		if err != nil {
			return nil, err
		}
		st.find = f
		p.dataBytes = append(p.dataBytes, seg...)
		p.dataSegCount++
		at = end
	}
	p.tableEnd = at
	if err := p.checkStreamLayout(owner); err != nil {
		return nil, err
	}
	rep.noteSetStreams(sc, st, len(members), idSpace)
	return p, nil
}

// productTurn is a product walk's 8-byte turn: while 8 bytes are left before
// end, 8 steps a turn, each byte loaded at a constant offset from p. A table
// entry below 0x10000 is a QUIET step — its next state and nothing else — in
// both product tables (a one-shot set's: no list, not done; a find
// product's: no action, not dead), so one test a step finds every other
// entry, and, where the product has an idle skip (its nIdle idle states
// numbered first), a quiet step into an idle state too: (e − nIdle) ≥u
// 0x10000 − nIdle. A quiet step into an idle state is taken and the walk goes
// back to top, whose skip crosses the idle stretch; any other entry leaves p
// at its byte, the state before it, for the plain step at label event. A
// naive turn (one test per 8 bytes, the idle test once a turn) walked idle
// stretches instead of skipping them: +9% to +72% on the scans.
type productTurn struct {
	st, p, end, e     uint32 // locals: state, position, end, entry
	nIdle             int32  // the idle states, numbered first; 0 = no idle skip
	rowMul            int32  // a row's entries: the state × rowMul (× 4 more under cm4)
	cm4               bool   // the class map holds class × 4
	cmapOff, transOff int32
	memIdx            int
}

// emit writes the turn as a loop; fewer than 8 bytes left runs short, or,
// short nil, goes back to top.
func (t productTurn) emit(w *wbuf, event, top int, short func()) {
	turn := w.loop()
	w.get(t.end)
	w.get(t.p)
	w.op(0x6B)
	w.i32(8)
	w.op(0x49) // lt_u
	if short == nil {
		w.brIf(top)
	} else {
		w.ifThen()
		short()
		w.end()
	}
	for k := range int32(8) {
		w.get(t.st)
		if t.cm4 {
			w.i32(4 * t.rowMul)
		} else {
			w.i32(t.rowMul)
		}
		w.op(0x6C)
		w.get(t.p)
		w.op(0x2D, 0x00, byte(k)) // i32.load8_u (memory 0) offset k
		w.tLoad8(t.memIdx, t.cmapOff)
		w.op(0x6A)
		if !t.cm4 {
			w.i32(2)
			w.op(0x74)
		}
		w.tLoad32(t.memIdx, t.transOff)
		w.tee(t.e)
		if t.nIdle > 0 {
			w.i32(t.nIdle)
			w.op(0x6B)
			w.i32(0x10000 - t.nIdle)
		} else {
			w.i32(0x10000)
		}
		w.op(0x4F) // ge_u: not a quiet step, or into an idle state
		w.ifThen()
		{
			if t.nIdle > 0 {
				w.get(t.e)
				w.i32(0x10000)
				w.op(0x49) // lt_u: quiet, into an idle state
				w.ifThen()
				w.get(t.e)
				w.set(t.st)
				w.get(t.p)
				w.i32(k + 1)
				w.op(0x6A)
				w.set(t.p)
				w.br(top)
				w.end()
			}
			if k > 0 {
				w.get(t.p)
				w.i32(k)
				w.op(0x6A)
				w.set(t.p)
			}
			w.br(event)
		}
		w.end()
		w.get(t.e)
		w.set(t.st)
	}
	w.get(t.p)
	w.i32(8)
	w.op(0x6A)
	w.set(t.p)
	w.br(turn)
	w.end()
}
