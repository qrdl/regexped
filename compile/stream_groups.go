package compile

import (
	"errors"
	"fmt"
	"regexp/syntax"

	"github.com/qrdl/regexped/config"
)

// A streaming groups_func. Which way it searches is the choice a groups_func
// over a whole text gets (whole_groups.go, planWholeGroups):
//
//   - ONE READ: the groups automaton as a stream (stream_find_emit.go).
//   - JUMP: the stream of a find_func (stream_jump.go), which runs the
//     pattern's whole-input find over the kept bytes, and the pattern's
//     capture body over each match it reports. The capture body is the one a
//     whole text gets: the groups pass, the TDFA, Backtracking, or a literal
//     chain's own.
//
// A stream takes the second way, too, where the automaton of the first is
// over its limits.

// streamGroupsPlan is a streaming groups_func while its entry is compiled.
type streamGroupsPlan struct {
	entry config.PatternEntry // as the config has it
	// auto is the one-read automaton, chosen; nil: the find, then the capture
	// body compiled with it.
	auto *streamAuto
}

// oneRead decides whether the stream reads the text once: nil and why not, or
// the automaton. An error is the entry's.
func (g *streamGroupsPlan) oneRead(pg resolvedProg, limit int, forced bool) (*streamAuto, string, error) {
	re := g.entry
	d, err := buildStreamGroups(pg, limit, declaredGroups(re.Regexp))
	if err != nil {
		return nil, fmt.Sprintf("the groups automaton has more than %d states", limit), nil //nolint:nilerr // the other way needs no such automaton
	}
	if d.readPast() == streamReadPastUnbounded && !forced {
		return nil, "", nil
	}
	if _, err := checkReadPast(d, re.Owner(), "", re.Streaming); err != nil {
		return nil, "", err
	}
	// Whether it can be laid out, before the rest of the entry is compiled.
	if _, _, _, err := newStreamFindEmit(d, re.Owner(), re.GroupsFunc, re.Streaming, 0, nil); err != nil {
		if errors.Is(err, errStreamTooLarge) {
			return nil, "its automaton is too large: " + err.Error(), nil
		}
		return nil, "", err
	}
	return d, "", nil
}

// planStreamGroups is planWholeGroups for a stream, once no reason was found
// for the find to go first.
func planStreamGroups(re config.PatternEntry, rp resolvedPattern, pg resolvedProg, tableBase int64, limit int,
	forceGroupsEngine EngineType, buildOpts CompileOptions, hint *anchorHint,
	jump func(string) (*compiledPattern, int, error)) (*compiledPattern, int, error) {
	g := buildOpts.streamGroups
	d, why, err := g.oneRead(pg, limit, buildOpts.GroupsWay == GroupsWayOneRead)
	switch {
	case err != nil:
		return nil, 0, err
	case d == nil && why == "":
		return jump(whyReadPast)
	case d == nil:
		buildOpts.report().groupsWay(engineFallbackNote + why)
		return nil, 0, nil
	}
	g.auto = d
	buildOpts.streamGroups = nil
	re.GroupsFunc = ""
	p := &compiledPattern{tableEnd: tableBase}
	if re.FindFunc != "" {
		p, err = compileWithoutGroups(re, rp, tableBase, forceGroupsEngine, buildOpts, hint)
	}
	return p, 0, err
}

// addStreamGroups gives p its streaming groups_func, decided in g, its tables
// laid out after p's, and records it in rep's open pattern.
func (p *compiledPattern) addStreamGroups(re config.PatternEntry, rp resolvedPattern, g *streamGroupsPlan, rep *Reporter) error {
	if p.stream == nil {
		p.stream = &patternStream{}
	}
	if g.auto == nil {
		return p.addStreamJumpGroups(re, rp, rep)
	}
	f, data, end, err := newStreamFindEmit(g.auto, re.Owner(), re.GroupsFunc, re.Streaming, (p.tableEnd+3)&^3, nil)
	if err != nil {
		return err
	}
	f.groups, f.batch = declaredGroups(re.Regexp), re.Batch
	p.stream.groups = f
	p.dataBytes = append(p.dataBytes, appendDataSegment(nil, f.cmapOff, data)...)
	p.dataSegCount++
	p.tableEnd = end
	if rep != nil && rep.cur != nil {
		sz := f.size()
		rep.cur.Streams = append(rep.cur.Streams, ReportStream{Export: f.export, Of: "groups_func", Shape: "find",
			Automaton: "find, leftmost-first, capture registers", States: len(f.auto.states), Classes: f.auto.nclass(),
			StateBytes: sz.StateBytes, OutBytes: sz.OutBytes, ReadPast: f.readPast, InputMin: sz.InputMin,
			MaxInputBuffer: int64(sz.MaxInputBuffer.Bytes()), //nolint:gosec // a configured size
			Unbounded:      f.unbounded, NotesRecordBytes: int(f.recBytes), NotesMaxBytes: sz.NotesMax,
			IdleSkip: f.idleSkipNote(), LoopSkip: f.loopSkipNote()})
	}
	return nil
}

// addStreamJumpGroups gives p the groups_func stream that runs p's find, and
// its capture body over each match. An entry whose find_func streams too has
// the checks laid out already, and shares them.
func (p *compiledPattern) addStreamJumpGroups(re config.PatternEntry, rp resolvedPattern, rep *Reporter) error {
	p.findExport, p.groupsExport = "", ""
	var j *streamJumpEmit
	if p.stream.jump != nil {
		shared := *p.stream.jump
		j = &shared
	} else {
		var err error
		if j, err = p.layOutJump(re, rp, "groups"); err != nil {
			return err
		}
	}
	j.export, j.groups = re.GroupsFunc, p.jumpGroupsOf(rp)
	p.stream.jumpGroups = j
	if rep != nil && rep.cur != nil {
		rep.cur.Streams = append(rep.cur.Streams, j.reported())
	}
	return nil
}

// jumpGroups is how a jumping stream fills the groups of a match it reports:
// what it hands p's capture body, and what the slots that body writes are
// relative to.
type jumpGroups struct {
	kind   jumpGroupsKind
	count  int // the groups of a result (declaredGroups)
	filled int // …and of them, those the capture body writes
	pre    int32
	suf    int32
	win    int32 // the window globals, start then end
	origin int32 // the pass's: the address of position 0
	start  int32 // the match's start, for a body that writes absolute slots; -1 none
	// edge: a group may depend on the byte after the match, so a match that
	// ends where the bytes received end waits for one more.
	edge bool
}

type jumpGroupsKind int

const (
	jgAffix  jumpGroupsKind = iota // no body: the match less its literal affixes
	jgPass                         // the groups pass
	jgWindow                       // Backtracking, given the text and the match's window
	jgMatch                        // the TDFA or Backtracking, given the match alone
	jgNative                       // the whole search: a literal chain, or a pattern that begins the text
)

func (p *compiledPattern) jumpGroupsOf(rp resolvedPattern) *jumpGroups {
	g := &jumpGroups{count: p.outGroups(), filled: p.numGroups, win: p.winGlobal(), origin: p.passOriginP1 - 1, start: p.capStartGlobal()}
	switch {
	case p.affix != nil:
		g.kind, g.pre, g.suf = jgAffix, p.affix[0], p.affix[1]
		return g // no assertion decides a group
	case p.passOriginP1 > 0:
		g.kind = jgPass
	case p.anchored:
		g.kind = jgNative
	case g.win >= 0 && !p.isTDFA:
		g.kind = jgWindow
	default:
		g.kind = jgMatch
	}
	t, _ := rp.parse() // compiled already
	pg, _ := compileProg(t)
	g.edge = progLooksAhead(pg.prog)
	return g
}

// progLooksAhead reports whether p has an assertion the byte after it decides.
func progLooksAhead(p *syntax.Prog) bool {
	for _, i := range p.Inst {
		if i.Op == syntax.InstEmptyWidth && syntax.EmptyOp(i.Arg)&
			(syntax.EmptyWordBoundary|syntax.EmptyNoWordBoundary|syntax.EmptyEndLine|syntax.EmptyEndText) != 0 {
			return true
		}
	}
	return false
}

// waitForEdge: a match that ends where the bytes received end is reported
// once one more byte, or the end of the input, is there.
func (x *sjNext) waitForEdge() {
	x.ifInput(func() {
		w := x.w
		w.cmp(x.e, opEQ, x.h)
		w.ifThen()
		x.setFrom(x.s)
		w.br(x.wait)
		w.end()
	})
}

// fillGroups writes the match s to e, its groups with it, as the result at
// the address in t. A slot of a group that took no part holds −1,
// abi.StreamGroupNone.
func (x *sjNext) fillGroups() {
	w, j, g := x.w, x.j, x.j.groups
	slot := func(k int, push func()) {
		w.get(x.t)
		push()
		w.b = st32(w.b, uint32(4*k)) //nolint:gosec // a slot offset
	}
	setG := func(global int32, push func()) {
		push()
		w.b = gset(w.b, uint32(global)) //nolint:gosec // a global index
	}
	text := func() { // the text the find works with, and the result
		w.get(nxI)
		w.get(x.h)
		w.get(x.base)
		w.op(0x6B)
		w.get(x.t)
	}
	inText := func(l uint32) func() { // position l from the text's first byte
		return func() {
			w.get(l)
			w.get(x.base)
			w.op(0x6B)
		}
	}
	at := func(l uint32) func() { return func() { w.get(l) } }
	if j.block && g.kind != jgAffix {
		w.b = gget(w.b, x.search)
		w.set(x.m)
		w.getAdd(nxA, sjBlock)
		w.b = gset(w.b, x.search)
	}
	var add func() // what the slots lack
	switch g.kind {
	case jgAffix:
		slot(0, at(x.s))
		slot(1, at(x.e))
		slot(2, func() { w.getAdd(x.s, g.pre) })
		slot(3, func() { w.getAdd(x.e, -g.suf) })
	case jgPass:
		setG(g.win, at(x.s))
		setG(g.win+1, at(x.e))
		setG(g.origin, at(x.bias))
		text()
		w.call(x.captureFn)
		w.op(0x1A) // drop: the match's end, always
	case jgWindow:
		setG(g.win, inText(x.s))
		setG(g.win+1, inText(x.e))
		text()
		w.call(x.captureFn)
		w.set(x.row)
		add = at(x.base)
	case jgNative:
		setG(findFromGlobalIdx, inText(x.s))
		text()
		w.call(x.captureFn)
		w.set(x.row)
		add = at(x.base)
	default:
		if g.start >= 0 {
			setG(g.start, at(x.s))
		} else {
			add = at(x.s)
		}
		match := func(fn uint32) {
			w.get(x.s)
			w.get(x.bias)
			w.op(0x6A)
			w.get(x.e)
			w.get(x.s)
			w.op(0x6B)
			w.get(x.t)
			w.call(fn)
		}
		if x.shortFn > 0 {
			w.get(x.e)
			w.get(x.s)
			w.op(0x6B)
			w.i32(tdfaShortMatchBytes)
			w.op(opLTU)
			w.ifResult(0x7F)
			match(x.shortFn)
			w.els()
			match(x.captureFn)
			w.end()
		} else {
			match(x.captureFn)
		}
		w.set(x.row)
	}
	if j.block && g.kind != jgAffix {
		w.get(x.m)
		w.b = gset(w.b, x.search)
	}
	if g.kind != jgAffix && g.kind != jgPass {
		// Backtracking that cannot have the memory it needs.
		w.get(x.row)
		w.i32(0)
		w.op(opLTS)
		w.ifThen()
		x.fail(at(x.row))
		w.end()
		w.i32(0)
		w.set(x.row)
	}
	if add != nil {
		for k := range 2 * g.filled {
			slot(k, func() {
				w.get(x.t)
				w.b = ld32(w.b, uint32(4*k)) //nolint:gosec // a slot offset
				w.tee(x.m)
				add()
				w.i32(0)
				w.get(x.m)
				w.i32(-1)
				w.op(opNE)
				w.op(0x1B) // select: nothing to add to a slot not set
				w.op(0x6A)
			})
		}
	}
	w.b = emitRemovedGroupSlots(w.b, byte(x.t), 0, g.filled, g.count) //nolint:gosec // a local under 128
}
