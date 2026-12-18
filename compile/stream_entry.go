package compile

import (
	"fmt"
	"strconv"

	"github.com/qrdl/regexped/config"
)

// The streaming automata of a config ENTRY, and the compile errors streaming
// adds. Each error says it is because of streaming and names both remedies.

// streamPattern is a streaming pattern entry's automata.
type streamPattern struct {
	find  *streamAuto   // find_func, nil without one
	match *anchoredAuto // match_func (a whole-input match), nil without one
	// readPast is the find's read-past bound, streamReadPastUnbounded when it
	// is unbounded (and the entry opted in).
	readPast int
}

// streamSet is a streaming set's automata.
type streamSet struct {
	// find: the lockstep members' products, and the members run side by
	// side with their own automata (sideIdx: their member indices).
	findProducts []*streamProduct
	findSide     []*streamAuto
	sideIdx      []int
	// overlap: an OVERLAPPING find's member automata (buildStreamOverlap),
	// one per member, and the members' labels; nil otherwise.
	overlap       []*streamAuto
	overlapLabels []string
	// The scan pair's existence products, and the anchored pair's products.
	scan     []*existProduct
	anchored []*anchoredProduct
}

// streamLimitError is the compile error for an automaton over max_states.
// At config.MaxStreamStates the limit cannot be raised, and the error does not
// say to.
func streamLimitError(owner, what string, limit int) error {
	if limit >= config.MaxStreamStates {
		return fmt.Errorf("%s: %s is over %d states, the most max_states can be (a streaming table numbers its states in 16 bits), so it cannot stream; "+
			"turn streaming off for it", owner, what, limit)
	}
	return fmt.Errorf("%s: %s is over max_states (%d states), the limit on a STREAMING automaton; "+
		"raise it on this entry with streaming: {max_states: N} (at most %d), or turn streaming off for it",
		owner, what, limit, config.MaxStreamStates)
}

// streamGroupsLimitError is streamLimitError for a groups_func's automaton,
// whose states capture groups multiply: it says why, and the other ways out.
func streamGroupsLimitError(owner string, limit int) error {
	const why = "a groups stream keeps, in each state, which groups are set and which hold equal positions, " +
		"so optional groups and groups in an alternation inside a loop multiply its states"
	const out = "use fewer capture groups, turn streaming off for it, or stream a find_func and run a " +
		"whole-input groups_func (on an entry without streaming:) on each match it reports"
	if limit >= config.MaxStreamStates {
		return fmt.Errorf("%s: its streaming groups automaton is over %d states, the most max_states can be (a streaming table numbers its states in 16 bits), "+
			"so it cannot stream: %s. Instead, %s", owner, limit, why, out)
	}
	return fmt.Errorf("%s: its streaming groups automaton is over max_states (%d states), the limit on a STREAMING automaton: "+
		"%s. Raise it on this entry with streaming: {max_states: N} (at most %d), %s",
		owner, limit, why, config.MaxStreamStates, out)
}

// streamMaxStates is max_states for an entry of owner in Unicode mode
// (unicode) or byte mode, or the compile error for one over
// config.MaxStreamStates: a config built in code skips the load's check, and
// a table entry keeps a state's number in 16 bits.
func streamMaxStates(owner string, s config.StreamingConfig, unicode bool) (int, error) {
	limit := s.MaxStatesFor(unicode)
	if limit > config.MaxStreamStates {
		return 0, fmt.Errorf("%s: streaming max_states is %d, over %d, the most a streaming table can number",
			owner, limit, config.MaxStreamStates)
	}
	return limit, nil
}

// buildStreamPattern builds re's streaming automata. re streams (Streaming.On).
func buildStreamPattern(re config.PatternEntry) (*streamPattern, error) {
	owner := re.Owner()
	rp, err := resolvePattern(re.Regexp, re.Unicode, &CompileOptions{ByteMode: re.IsByteMode()})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", owner, err)
	}
	tr, err := rp.parse()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", owner, err)
	}
	pg, _ := compileProg(tr) // syntax.Compile never fails (see detectUnicodeRune)
	limit, err := streamMaxStates(owner, re.Streaming, rp.unicode())
	if err != nil {
		return nil, err
	}
	sp := &streamPattern{}
	if re.MatchFunc != "" {
		if sp.match, err = buildAnchoredAuto(pg, limit); err != nil {
			return nil, streamLimitError(owner, "its streaming match_func automaton", limit)
		}
	}
	if re.FindFunc != "" {
		if sp.find, err = buildStreamFind(pg, limit, false); err != nil {
			return nil, streamLimitError(owner, "its streaming find automaton", limit)
		}
		if sp.readPast, err = checkReadPast(sp.find, owner, "", re.Streaming); err != nil {
			return nil, err
		}
	}
	return sp, nil
}

// checkReadPast is the read-past bound of a find or groups automaton, or the compile
// error an unbounded one gets without unbounded_buffer, or past the notes
// record's size. owner names the entry, member (when not "") the set member.
func checkReadPast(d *streamAuto, owner, member string, st config.StreamingConfig) (int, error) {
	rp := d.readPast()
	if rp != streamReadPastUnbounded {
		return rp, nil
	}
	who := owner
	if member != "" {
		who = owner + ": member " + member
	}
	if !st.UnboundedBuffer.IsSet() {
		return 0, fmt.Errorf("%s: a STREAMING %s of it can read an unbounded number of bytes past a match's end "+
			"before deciding the match, and must keep them; add streaming: {unbounded_buffer: %s} to %s (the most bytes one stream may keep; %s is a starting value), "+
			"or turn streaming off for it", who, d.search(), config.UnboundedBufferHint, entryWord(member), config.UnboundedBufferHint)
	}
	if r := d.notesRecordBytes(); r > maxNotesBytesPerPos {
		return 0, fmt.Errorf("%s: a STREAMING %s of it needs %d bytes of notes per kept byte, over the %d it may have; "+
			"turn streaming off for %s, or simplify the pattern", who, d.search(), r, maxNotesBytesPerPos, entryWord(member))
	}
	return rp, nil
}

func entryWord(member string) string {
	if member != "" {
		return "this set"
	}
	return "this entry"
}

// memberLabel names a set member in a message.
func memberLabel(m config.SetMember, k int) string {
	switch {
	case m.Entry.Name != "":
		return strconv.Quote(m.Entry.Name)
	case m.Inline:
		return fmt.Sprintf("regexps[%d] %q", k, m.Entry.Written())
	}
	return strconv.Quote(m.Entry.Written())
}

// buildStreamSet builds sc's streaming automata. sc streams (Streaming.On).
func buildStreamSet(cfg config.BuildConfig, sc config.SetConfig) (*streamSet, error) {
	owner := "set " + strconv.Quote(sc.Name)
	members := sc.Members(cfg)
	sm, err := resolveSetMode(sc, members)
	if err != nil {
		return nil, err
	}
	progs := make([]resolvedProg, len(members))
	labels := make([]string, len(members))
	nInline := 0
	for i, m := range members {
		k := -1
		if m.Inline {
			k = nInline
			nInline++
		}
		labels[i] = memberLabel(m, k)
		tr, err := sm.member(m.Entry.Regexp).parse()
		if err != nil {
			return nil, fmt.Errorf("%s: member %s: %w", owner, labels[i], err)
		}
		progs[i], _ = compileProg(tr) // syntax.Compile never fails (see detectUnicodeRune)
	}
	limit, err := streamMaxStates(owner, sc.Streaming, progs[0].unicode())
	if err != nil {
		return nil, err
	}
	ss := &streamSet{}
	if sc.Find != "" && sc.Overlapping {
		for i := range members {
			d, err := buildStreamOverlap(progs[i], limit)
			if err != nil {
				return nil, streamLimitError(owner+": member "+labels[i], "its streaming overlapping find automaton", limit)
			}
			ss.overlap = append(ss.overlap, d)
		}
		ss.overlapLabels = labels
	} else if sc.Find != "" {
		var lock []int
		locks := make([]*lockAuto, len(members))
		product := func(g []int) (*streamProduct, bool) {
			as := make([]*lockAuto, len(g))
			for k, i := range g {
				as[k] = locks[i]
			}
			p := buildStreamProduct(as, g, limit)
			return p, p != nil
		}
		for i := range members {
			d, err := buildStreamFind(progs[i], limit, false)
			if err != nil {
				return nil, streamLimitError(owner+": member "+labels[i], "its streaming find automaton", limit)
			}
			if _, err := checkReadPast(d, owner, labels[i], sc.Streaming); err != nil {
				return nil, err
			}
			locks[i] = d.lockstep(limit)
			fits := locks[i] != nil
			if fits {
				_, fits = product([]int{i})
			}
			if fits {
				lock = append(lock, i)
			} else {
				ss.findSide = append(ss.findSide, d)
				ss.sideIdx = append(ss.sideIdx, i)
			}
		}
		_, ss.findProducts = partitionGreedy(lock, product)
		for i, p := range ss.findProducts {
			ss.findProducts[i] = minimizeStreamProduct(p)
		}
	}
	if sc.ScanAny != "" || sc.ScanAll != "" {
		autos := make([]*existAuto, len(members))
		all := make([]int, len(members))
		for i := range members {
			e, err := buildExistAuto(progs[i], limit)
			if err != nil {
				return nil, streamLimitError(owner+": member "+labels[i], "its streaming scan automaton", limit)
			}
			autos[i], all[i] = e, i
		}
		// A member with an inner literal (stream_innerlit.go) in a product
		// of its own, which scans for it; the rest grouped as before.
		var own, rest []int
		for _, i := range all {
			if autos[i].innerLiteral() != nil {
				own = append(own, i)
			} else {
				rest = append(rest, i)
			}
		}
		_, ss.scan = partitionGreedy(rest, func(g []int) (*existProduct, bool) {
			as := make([]*existAuto, len(g))
			for k, i := range g {
				as[k] = autos[i]
			}
			p := buildExistProduct(as, g, limit)
			return p, p != nil
		})
		for _, i := range own {
			p := buildExistProduct([]*existAuto{autos[i]}, []int{i}, limit)
			if p == nil {
				panic("regexped: buildStreamSet: one member alone does not build")
			}
			ss.scan = append(ss.scan, p)
		}
		for i, p := range ss.scan {
			ss.scan[i] = minimizeExistProduct(p)
		}
	}
	if sc.MatchAny != "" || sc.MatchAll != "" {
		autos := make([]*anchoredAuto, len(members))
		all := make([]int, len(members))
		for i := range members {
			a, err := buildAnchoredAuto(progs[i], limit)
			if err != nil {
				return nil, streamLimitError(owner+": member "+labels[i], "its streaming match_any / match_all automaton", limit)
			}
			autos[i], all[i] = a, i
		}
		_, ss.anchored = partitionGreedy(all, func(g []int) (*anchoredProduct, bool) {
			as := make([]*anchoredAuto, len(g))
			for k, i := range g {
				as[k] = autos[i]
			}
			p := buildAnchoredProduct(as, g, limit)
			return p, p != nil
		})
		for i, p := range ss.anchored {
			ss.anchored[i] = minimizeAnchoredProduct(p)
		}
	}
	return ss, nil
}
