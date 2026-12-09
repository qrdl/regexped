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
	q := config.PatternEntry{
		Regexp:   `\A(?:` + re.Regexp + `)`,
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
func compilePrefixMatch(prefix config.PatternEntry, tableBase int64, opts CompileOptions) (*compiledPattern, error) {
	p, err := compilePattern(prefix, tableBase, 0, opts)
	if err != nil {
		return nil, err
	}
	p.matchExport, p.findExport, p.prefixMatch = prefix.FindFunc, "", true
	if r := p.report; r != nil && p.reportIdx < len(r.Patterns) {
		// Its find is no export: the report names the match it serves.
		rp := &r.Patterns[p.reportIdx]
		rp.Exports = []string{"match"}
		rp.Notes = append(rp.Notes, "match_prefix: the find of `"+prefix.Regexp+"` from position 0")
	}
	return p, nil
}

// appendPrefixMatchCodeEntry appends the (ptr, len) → i32 match_prefix
// export over the find wrapper findWrapperIdx: find(ptr, len, 0)'s low half.
// A match found from 0 starts at 0, so the low half is its end; the find's
// negative answers (−1 no match, −2 out of memory) are i64s whose low half
// is the same i32.
func appendPrefixMatchCodeEntry(cs []byte, findWrapperIdx int) []byte {
	b := []byte{0x00}                                  // no locals
	b = append(b, 0x20, 0x00, 0x20, 0x01)              // local.get ptr; local.get len
	b = append(b, 0x41, 0x00)                          // i32.const 0 (from)
	b = append(b, 0x10)                                // call
	b = utils.AppendULEB128(b, uint32(findWrapperIdx)) //nolint:gosec // a function index
	b = append(b, 0xA7, 0x0B)                          // i32.wrap_i64; end
	return appendCodeEntry(cs, b)
}
