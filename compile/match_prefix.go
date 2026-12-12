package compile

import (
	"slices"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/utils"
)

// MATCH_PREFIX: a match_func that answers the end of the leftmost-first match
// starting at the input's first byte, which may end before the input's end —
// `\A(?:regexp)`, Go's FindIndex of it.
//
// The whole-input export is the FIND of `\A(?:regexp)` called from position
// 0: every engine, hint and switch a find_func gets serves it, so any pattern
// that compiles as a find_func compiles as a prefix match, and a find of a
// pattern that can only match at 0 tries position 0 alone. The entry
// compiles in two parts (prefixMatchEntry): itself without match_func, and an
// internal pattern whose find is not exported and whose match export is the
// one-instruction wrapper appendPrefixMatchCodeEntry emits. A streaming
// match_func with match_prefix is a stream over the anchored prefix
// automaton instead (stream_prefix.go).

// prefixMatchEntry splits re when its match_func is a whole-input prefix
// match: rest is re without match_func, prefix the internal entry that serves
// it (its find_func names the match export until compilePrefixMatch takes it
// over). prefix is nil, and rest re, for any other entry.
func prefixMatchEntry(re config.PatternEntry) (rest config.PatternEntry, prefix *config.PatternEntry) {
	if !re.MatchPrefix || re.MatchFunc == "" || re.Streaming.On {
		return re, nil
	}
	rest = re
	rest.MatchFunc, rest.MatchPrefix = "", false
	inner := re.Regexp
	if config.EndsInQuote(inner) {
		// `ab\Qc.d`: the `)` below would be a literal inside the quote.
		inner += `\E`
	}
	q := config.PatternEntry{
		Regexp:   `\A(?:` + inner + `)`,
		ByteMode: re.ByteMode,
		Unicode:  re.Unicode,
		FindFunc: re.MatchFunc,
		Label:    re.DisplayName() + " (match_prefix)",
	}
	for _, h := range re.Hints {
		if h != "batch-find" {
			q.Hints = append(q.Hints, h)
		}
	}
	q.Hints = slices.Clip(q.Hints)
	return rest, &q
}

// compilePrefixMatch compiles prefix (prefixMatchEntry's) into the pattern
// serving its match export: the find kept internal, the export the wrapper.
// user is the entry as configured. alone says the report has no entry of its
// own for user (prefixRestOpts): this pattern's entry then IS the config
// pattern's, under its name; otherwise it is named `<name> (match_prefix)`.
func compilePrefixMatch(prefix, user config.PatternEntry, alone bool, tableBase int64, opts CompileOptions) (*compiledPattern, error) {
	p, err := compilePattern(prefix, tableBase, 0, opts)
	if err != nil {
		return nil, err
	}
	p.matchExport, p.findExport, p.prefixMatch = prefix.FindFunc, "", true
	// The name its bodies are marked with (funcsize.go, report.go noteCode),
	// which must be the report entry's displayName.
	p.label = user.DisplayName()
	if !alone {
		p.label += " (match_prefix)"
	}
	if r := p.report; r != nil && p.reportIdx < len(r.Patterns) {
		rp := &r.Patterns[p.reportIdx]
		rp.Name, rp.Pattern, rp.Expanded = "", user.Written(), ""
		if user.Expanded != nil {
			rp.Expanded = user.Regexp
		}
		if user.Name != "" || !alone {
			rp.Name = p.label
		}
		// Its find is no export: the report names the match it serves. The
		// match runs it with no search block (appendPrefixMatchCodeEntry),
		// so nothing is kept per search.
		rp.Exports = []string{"match"}
		rp.Search = SearchSize{}
		for i := range rp.bt {
			rp.bt[i].body, rp.bt[i].exports = "match", []string{"match"}
		}
		rp.Notes = append(rp.Notes, "match_prefix: the find of `"+prefix.Regexp+"` from position 0")
	}
	return p, nil
}

// prefixRestOpts are the options the rest of a match_prefix entry
// (prefixMatchEntry) compiles under, and whether the prefix match is then
// ALONE in the report: a rest that exports nothing and is reported for no
// other reason (heldInSet: a set holds it, and its entry says in which mode)
// gets no report entry, so the config pattern has one — the prefix match's.
func prefixRestOpts(rest config.PatternEntry, prefix *config.PatternEntry, heldInSet bool, opts CompileOptions) (CompileOptions, bool) {
	if prefix == nil || heldInSet || rest.MatchFunc != "" || rest.FindFunc != "" || rest.GroupsFunc != "" {
		return opts, false
	}
	opts.Report = nil
	return opts, true
}

// appendPrefixMatchCodeEntry appends the (ptr, len) → i32 match_prefix
// export over the find wrapper findWrapperIdx: find(ptr, len, 0)'s low half.
// A match found from 0 starts at 0, so the low half is its end; the find's
// negative answers (−1 no match, −2 out of memory) are i64s whose low half
// is the same i32.
//
// The call runs with NO search block: the search global is saved, set to 0
// and put back after. A match is one call per text, and no stub hands a block
// over for it, so whatever the global names when it is called — a finished
// iterator's block, freed memory — is not this call's (it hung, trapped, and
// wrote into that block). A search confined to one call needs none: the find
// of `\A(?:regexp)` tries position 0 alone, and a Backtracking one keeps its
// per-call budget and fallback. globals names the module's search global; a
// module with none emits the bare call.
func appendPrefixMatchCodeEntry(cs []byte, findWrapperIdx int, globals *moduleGlobals) []byte {
	g, hasSearch := globals.searchGlobal()
	b := []byte{0x00} // no locals
	if hasSearch {
		b = []byte{0x01, 0x01, 0x7F} // one i32: the saved global
		b = gget(b, g)
		b = lset(b, 2)
		b = append(b, 0x41, 0x00) // i32.const 0
		b = gset(b, g)
	}
	b = append(b, 0x20, 0x00, 0x20, 0x01)              // local.get ptr; local.get len
	b = append(b, 0x41, 0x00)                          // i32.const 0 (from)
	b = append(b, 0x10)                                // call
	b = utils.AppendULEB128(b, uint32(findWrapperIdx)) //nolint:gosec // a function index
	b = append(b, 0xA7)                                // i32.wrap_i64
	if hasSearch {
		b = lget(b, 2)
		b = gset(b, g)
	}
	b = append(b, 0x0B) // end
	return appendCodeEntry(cs, b)
}
