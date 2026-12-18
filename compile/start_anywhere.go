package compile

import (
	"fmt"
	"regexp/syntax"
	"strings"
	"unicode"

	"github.com/qrdl/regexped/internal/utils"
)

// ── The start-anywhere find, and which find a pattern gets ─────────────────
//
// Today's general find tries start positions one at a time and walks the DFA
// from each until it dies, accepts or reaches the end. On a long run of bytes
// that keeps every attempt alive without ever matching (`a`×N for `a*b`), each
// attempt walks to the end: N²/2 steps. The literal-anchored find has the same
// shape once the part before its literal can itself contain the literal
// (`\w+abc\d` over `abc`×N).
//
// The START-ANYWHERE find is RE2's answer, and it is linear:
//
//   - FORWARD pass: the leftmost-first DFA of `(?s:.)*?(?:pat)`, walked once
//     from `from` until it dies or the input ends, remembering the last
//     accept. The lazy prefix gives every earlier start priority over a later
//     one, so the last accept is the END of the leftmost-first match. (Not
//     the match_func body: that one answers only for a match spanning the
//     WHOLE input.)
//   - BACKWARD pass: the whole pattern reversed, leftmost-longest, run from
//     that end down to the find-from floor. The smallest position it accepts
//     at is the leftmost start s with [s, end) in the language; no start left
//     of the leftmost match's start has any match, so s is that start.
//
// It costs ~29 fuel per byte, except in a forward state that loops on nearly
// every byte (l.dominantStates), whose runs emitDominantBulkSkip crosses at
// 1.6-4; input that enters and leaves such a state every byte costs up to 52
// (the find test corpus's shapes at 64 KB), and the context passes of a
// pattern with an assertion 34-45.
// Today's find costs 1.4-8 on ordinary text that its SIMD skip can leap over,
// and this one walks every match twice. So it is not a replacement.
// classifyFind picks, at compile time:
//
//   - TODAY'S FIND, unchanged, where it is PROVABLY linear (group A): a failed
//     attempt walks a bounded number of bytes (failedWalkBound), both shape
//     detectors apply, or the literal-anchored find's parts around its literal
//     cannot contain that literal (litAnchorLinear) — the last two only for a
//     pattern with no empty-width assertion, since they reason about accepts
//     without the context one puts on them. Also for a pattern anchored at 0.
//   - THE START-ANYWHERE FIND ALONE for two shapes, both starting with an
//     unbounded repeat of a class common in prose (byte-rarity score ≥ 40, the
//     Shufti threshold): without the space byte and with no literal to scan
//     for (group B, `\w+@\w+`) unless `prefer-match` — today's find costs
//     100+ fuel per byte there even on ordinary text; with the space byte
//     (group C, `[^,]*,`) only under `prefer-no-match`.
//   - TODAY'S FIND PLUS A WORK COUNTER (findSwitch) for everything else: once
//     the bytes its failed attempts have walked pass N × (bytes advanced) +
//     64, the call hands over to the start-anywhere find. Ordinary text never
//     trips it, so it costs what today's find costs plus 0-6% (perftest).
//
// A pattern with `\b`, `\B`, `^`, `$`, `\A` or `\z` gets the CONTEXT passes:
// the backward pass mirrors each assertion and judges it against the real
// bytes at both ends of its walk. Where the start-anywhere find cannot be built
// — its automaton over max_dfa_states, or an ambiguous boundary target — the
// switch hands over to the Backtracking find instead.

// findStrategy is how one pattern's find is served.
type findStrategy uint8

const (
	findToday     findStrategy = iota // today's body, nothing added
	findNewSearch                     // the start-anywhere find alone
	findSwitch                        // today's body + the counter + the start-anywhere find
	findSuffix                        // the backward pass alone, from the end of the input
)

func (s findStrategy) String() string {
	switch s {
	case findNewSearch:
		return "start-anywhere"
	case findSwitch:
		return "switch"
	case findSuffix:
		return "suffix"
	}
	return "today"
}

// kind is the strategy's name in the report (report.go).
func (s findStrategy) kind() string {
	switch s {
	case findNewSearch:
		return findKindStartAny
	case findSwitch:
		return findKindSwitch
	case findSuffix:
		return findKindSuffix
	}
	return findKindLinear
}

// defaultSwitchN is the counter's N: the same value serves every shape
// measured, and 8 and 16 behaved identically at 64 KB.
const defaultSwitchN = 4

// hasEmptyWidthAssertion reports whether re contains any assertion the
// backward pass would have to mirror.
func hasEmptyWidthAssertion(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, s := range re.Sub {
		if hasEmptyWidthAssertion(s) {
			return true
		}
	}
	return false
}

// leadingRepeatBytes returns the byte set of re's leading UNBOUNDED repeat
// (`X*`, `X+`, `X{n,}` over a class, a dot or one literal), and whether re
// starts with one. In Unicode mode the set is the first bytes of the repeated
// characters' UTF-8 encodings (utf8LeadBytes), not their rune values: `\pL`
// has none of 0xC0-0xFF as a rune of its own to contribute, and `[α-ω]` has
// 0xCE and 0xCF.
func leadingRepeatBytes(re *syntax.Regexp, unicode bool) (set [256]bool, ok bool) {
	for re.Op == syntax.OpConcat && len(re.Sub) > 0 {
		re = re.Sub[0]
	}
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
	case syntax.OpRepeat:
		if re.Max != -1 {
			return set, false
		}
	default:
		return set, false
	}
	sub := re.Sub[0]
	if unicode {
		return utf8LeadBytes(sub)
	}
	switch sub.Op {
	case syntax.OpAnyChar:
		for i := range set {
			set[i] = true
		}
	case syntax.OpAnyCharNotNL:
		for i := range set {
			set[i] = i != '\n'
		}
	case syntax.OpCharClass:
		for i := 0; i+1 < len(sub.Rune); i += 2 {
			for r := sub.Rune[i]; r <= sub.Rune[i+1] && r <= 0xFF; r++ {
				set[r] = true
			}
		}
	case syntax.OpLiteral:
		if len(sub.Rune) != 1 || sub.Rune[0] > 0xFF {
			return set, false
		}
		set[sub.Rune[0]] = true
		if sub.Flags&syntax.FoldCase != 0 {
			r := sub.Rune[0]
			if r >= 'a' && r <= 'z' {
				set[r-'a'+'A'] = true
			} else if r >= 'A' && r <= 'Z' {
				set[r-'A'+'a'] = true
			}
		}
	default:
		return set, false
	}
	return set, true
}

// utf8LeadBytes is leadingRepeatBytes' set in Unicode mode: the bytes the
// UTF-8 encoding of a character sub matches can begin with — every ASCII byte
// sub holds, and the lead byte ranges of its multi-byte sequences
// (appendUTF8Sequences, which leaves surrogates out). A literal stands for its
// fold orbit when it folds.
func utf8LeadBytes(sub *syntax.Regexp) (set [256]bool, ok bool) {
	var ranges []rune
	switch sub.Op {
	case syntax.OpAnyChar:
		ranges = []rune{0, unicode.MaxRune}
	case syntax.OpAnyCharNotNL:
		ranges = []rune{0, '\n' - 1, '\n' + 1, unicode.MaxRune}
	case syntax.OpCharClass:
		ranges = sub.Rune
	case syntax.OpLiteral:
		if len(sub.Rune) != 1 {
			return set, false
		}
		r := sub.Rune[0]
		ranges = []rune{r, r}
		if sub.Flags&syntax.FoldCase != 0 {
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				ranges = append(ranges, f, f)
			}
		}
	default:
		return set, false
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		for _, s := range appendUTF8Sequences(nil, ranges[i], ranges[i+1]) {
			for b := int(s[0].lo); b <= int(s[0].hi); b++ {
				set[b] = true
			}
		}
	}
	return set, true
}

// setRaritySum is firstByteSetRaritySum over a byte set.
func setRaritySum(set [256]bool) int {
	var bytes []byte
	for i, in := range set {
		if in {
			bytes = append(bytes, byte(i))
		}
	}
	return firstByteSetRaritySum(bytes)
}

// commonInText reports whether a leading repeat over the bytes of set is
// common in text: its rarity sum reaches wideClassThreshold, or, in Unicode
// mode, it holds a character above 0x7F (a lead byte in set). byteRarity
// grades every such byte rare — the model is English — but a class of Greek or
// Cyrillic letters is as dense in its own text as `[a-z]` is in English:
// judged rare, `[α-ω]+@[α-ω]+` kept a find that cost 144 fuel per byte over
// Greek words against 2.5 for the `@` scan it takes as common, and
// `[α-ω]+\d` 154 against 35 for the start-anywhere find.
func commonInText(set [256]bool, unicode bool) bool {
	if setRaritySum(set) >= wideClassThreshold {
		return true
	}
	if unicode {
		for b := 0x80; b < 0x100; b++ {
			if set[b] {
				return true
			}
		}
	}
	return false
}

// commonForStartAnywhere is commonInText for classifyFind's leading-repeat
// verdicts, which hand such a pattern to the start-anywhere find: a class
// common only for its characters above 0x7F qualifies only when it starts on
// at most maxForwardSkipExits bytes. Rare outside its own script, it leaves
// the forward pass sitting in its lead state over every other text, and that
// state is fast only when its bulk skip can stop on each of the class's first
// bytes: `\p{Han}+x` starts on nine, and its start-anywhere find cost 29 fuel
// per byte over English text against 2.13 for the switch, while `[α-ω]+\d`
// (two) cost 2.35 against 4.63 and over Greek 35 against 154.
func commonForStartAnywhere(set [256]bool, unicode bool) bool {
	if setRaritySum(set) >= wideClassThreshold {
		return true
	}
	if !commonInText(set, unicode) {
		return false
	}
	n := 0
	for _, in := range set {
		if in {
			n++
		}
	}
	return n <= maxForwardSkipExits
}

// maxForwardSkipExits is the bulk skip's exit-byte cap (detectDominantSelfLoop's
// maxExitBytes): the most first bytes a leading class may have for the
// start-anywhere forward pass to cross the text between them in SIMD strides.
const maxForwardSkipExits = 8

// wideClassThreshold is the rarity score at and above which a leading class is
// common in prose — the Shufti/scalar threshold of shuftiBeatsScalar, reused so
// the compiler has one notion of "common in text".
const wideClassThreshold = 40

// findClassInput is what classifyFind looks at.
type findClassInput struct {
	pattern resolvedPattern // the pattern parsed is parsed from
	parsed  *syntax.Regexp  // captures stripped
	table   *dfaTable       // the leftmost-first find DFA
	l       *dfaLayout      // its layout, with both shape detectors run
	lm      LikelyMode
	anchor  bool // today's body can only match at 0
	lap     *litAnchorPoint
	body    findBody // which body today's compiler builds
	literal bool     // today's body scans for a literal (prefix, mandatory literal, literal anchor)
	inSet   bool     // classifying a set member: only engine-independent proofs count
}

// findBody names today's body for a pattern.
type findBody uint8

const (
	bodyGeneral findBody = iota
	bodyLitAnchor
	bodyAltLitAnchor
)

// classifyFind decides how the pattern's find is served and why.
// suffixOnlyFind reports whether every match of t ends at the end of the
// input — it accepts at EOF and nowhere else, `admin\d@example\.com$` — and
// none is empty. Its find is then the start-anywhere BACKWARD pass alone, run
// from len down to the find-from floor: the smallest start it accepts is the
// answer, and the walk stops where the reversed automaton dies, a few bytes
// from the end, instead of scanning the input (`\.(?:exe|dll|bat)$`: 3.7
// instructions per byte of a no-match input). A match must end at len, so a
// drive is one such walk, and a second call from len.
func suffixOnlyFind(t *dfaTable) bool {
	if t == nil || t.startBeginAccept || len(t.acceptStates) == 0 {
		return false
	}
	for _, m := range []map[int]uint64{t.midAcceptStates, t.immediateAcceptStates,
		t.midAcceptWStates, t.midAcceptNWStates, t.midAcceptNLStates} {
		for _, v := range m {
			if v != 0 {
				return false
			}
		}
	}
	if t.acceptStates[t.startState] != 0 || t.acceptStates[t.midStartState] != 0 {
		return false
	}
	if t.hasWordBoundary && t.acceptStates[t.midStartWordState] != 0 {
		return false
	}
	if t.hasNewlineBoundary && t.acceptStates[t.midStartNewlineState] != 0 {
		return false
	}
	for _, v := range t.acceptStates {
		if v != 0 {
			return true
		}
	}
	return false
}

func classifyFind(in findClassInput) (findStrategy, string) {
	if in.anchor {
		return findToday, "matches only at 0"
	}
	if !in.inSet && suffixOnlyFind(in.table) {
		return findSuffix, "every match ends at the end of the input: one backward pass from there"
	}
	if k, ok := failedWalkBound(in.table); ok {
		return findToday, fmt.Sprintf("linear: a failed attempt walks at most %d bytes", k)
	}
	// The shape proofs below reason about accepts without the context an
	// empty-width assertion puts on them, so a pattern with one gets neither:
	// it is served by the switch, whose handover is the start-anywhere find or,
	// where that cannot be built, the Backtracking find.
	if !in.inSet && !hasEmptyWidthAssertion(in.parsed) {
		switch in.body {
		case bodyGeneral:
			if in.l.skipSafeOnDead && in.l.eofSkipSafe {
				return findToday, "linear: both shape detectors apply"
			}
		case bodyLitAnchor:
			// A one-byte literal is proved linear here too, but always takes
			// the counter: candidates of a common byte can be dense, and the
			// counter is what hands such a search back (emitFindSwitchChargeEvery).
			if in.lap != nil && !in.lap.oneByte() && litAnchorLinear(in.pattern, in.lap) {
				return findToday, "linear: the parts around the literal cannot contain it"
			}
		}
	}
	if set, ok := leadingRepeatBytes(in.parsed, in.pattern.unicode()); ok && commonForStartAnywhere(set, in.pattern.unicode()) {
		if set[' '] {
			if in.lm == LikelyNoMatch {
				return findNewSearch, whyLeadingCrossesWords + ", prefer-no-match"
			}
			return findSwitch, whyLeadingCrossesWords
		}
		if !in.literal {
			// prefer-match keeps today's body, which is what the hint tuned,
			// and adds the counter: the start-anywhere find alone measured
			// 15× today's fuel on `[a-z]{50,}[0-9]` over match-dense input,
			// the counter +0.25%.
			if in.lm == LikelyMatch {
				return findSwitch, "leading word repeat, prefer-match"
			}
			return findNewSearch, "leading word repeat, no literal to scan for"
		}
	}
	// A hinted pattern takes the switch like any other: its hint tunes today's
	// body, which the switch keeps, and the counter is what makes it linear.
	// Keeping today's find alone left `<[^>]+>` quadratic under either hint
	// (1.4 billion fuel over 8 KB of `<`, against 372 thousand switched) for a
	// body the hint had not changed at all; the counter costs +0.7% to +4.5%
	// on match-dense input and nothing measurable on no-match.
	return findSwitch, "not provably linear"
}

// lenientAltLinear reports whether the lenient literal-chain alternation find
// is linear on pattern. The body carries no work counter, so a pattern this
// cannot prove takes the ordinary find, which the classifier can switch. Two
// proofs, either enough:
//
//   - a failed walk of the pattern's own leftmost-first find DFA is bounded
//     (failedWalkBound). The body verifies the branches at a candidate in
//     priority order and stops at the first match, so a failed verify is a
//     walk the union DFA fails too;
//   - lenientAltLiteralFence: no walk can run past the next occurrence of a
//     branch literal, so walks from different candidates barely overlap.
//     `'\s*(?:OR|AND)\s+[0-9]+…|UNION\s+…` needs this one — its `\s*` loops
//     without accepting, but never across a `'` or a `UNION`.
func lenientAltLinear(pattern resolvedPattern, opts CompileOptions) bool {
	m, err := compile(pattern, CompileOptions{ForceEngine: EngineDFA, LeftmostFirst: true,
		ByteMode: opts.ByteMode})
	if err != nil {
		return false
	}
	d := m.(*dfa) // compile builds only a *dfa
	if _, bounded := failedWalkBound(dfaTableFrom(d)); bounded {
		return true
	}
	return lenientAltLiteralFence(pattern)
}

// lenientAltLiteralFence reports whether every branch of an alternation of
// literal-led branches either has a bounded continuation after its literal or
// has one that cannot read ANY branch's literal without dying.
//
// Why that is linear: the body tries a branch only at an occurrence of its
// literal, and a walk from occurrence c then reads the continuation. If the
// continuation cannot contain a literal, the walk ends before the end of the
// first literal occurrence that starts past c's own literal — so each walk
// covers at most the gap to the next occurrence plus one literal, and at most
// maxLiteral occurrences can start in any one gap. The total is linear in the
// input, with the longest literal as the constant. The same argument as
// litAnchorLinear's, over several literals.
func lenientAltLiteralFence(pattern resolvedPattern) bool {
	t, err := pattern.parse()
	if err != nil {
		return false
	}
	re := t.re
	for re.Op == syntax.OpCapture && len(re.Sub) == 1 {
		re = re.Sub[0]
	}
	if re.Op != syntax.OpAlternate {
		return false
	}
	type branch struct {
		lit  []byte
		rest *syntax.Regexp
	}
	var branches []branch
	for _, sub := range re.Sub {
		for sub.Op == syntax.OpCapture && len(sub.Sub) == 1 {
			sub = sub.Sub[0]
		}
		litNode, rest := sub, &syntax.Regexp{Op: syntax.OpEmptyMatch}
		if sub.Op == syntax.OpConcat && len(sub.Sub) > 0 {
			litNode = sub.Sub[0]
			rest = &syntax.Regexp{Op: syntax.OpConcat, Sub: sub.Sub[1:], Flags: sub.Flags}
		}
		if litNode.Op != syntax.OpLiteral || litNode.Flags&syntax.FoldCase != 0 {
			return false
		}
		lit := make([]byte, 0, len(litNode.Rune))
		for _, r := range litNode.Rune {
			if r > 0x7F {
				return false
			}
			lit = append(lit, byte(r))
		}
		branches = append(branches, branch{lit, rest})
	}
	for _, b := range branches {
		if _, maxLen := t.tree(b.rest).minMaxLen(); maxLen >= 0 {
			continue // a bounded walk, whatever it reads
		}
		for _, o := range branches {
			if regexpCanContain(t.tree(b.rest), o.lit) {
				return false
			}
		}
	}
	return true
}

// litAnchorLinear reports whether a literal-anchored find over lap is linear:
// every attempt starts at an occurrence of the literal, and when neither the
// part before it nor the part after it can contain the literal, the backward
// walk cannot cross the previous occurrence and the forward walk cannot cross
// the next, so each byte is walked a bounded number of times. pattern is the
// one lap was found in.
func litAnchorLinear(pattern resolvedPattern, lap *litAnchorPoint) bool {
	after := &syntax.Regexp{Op: syntax.OpEmptyMatch}
	if lap.suffixRe.Op == syntax.OpConcat && len(lap.suffixRe.Sub) > 1 {
		after = &syntax.Regexp{Op: syntax.OpConcat, Sub: lap.suffixRe.Sub[1:], Flags: lap.suffixRe.Flags}
	}
	for _, lit := range lap.litSet {
		if regexpCanContain(pattern.tree(lap.prefixRe), lit) || regexpCanContain(pattern.tree(after), lit) {
			return false
		}
	}
	return true
}

// regexpCanContain reports whether a walk of re's automaton can read lit
// without dying — from any state it can reach. Unsure answers (the automaton
// cannot be built) are true, the safe direction.
func regexpCanContain(re resolvedTree, lit []byte) bool {
	// syntax.Compile never returns a non-nil error (see its stdlib source).
	prog, _ := compileProg(re)
	d, ok := newDFA(prog, false, prog.dfaBuildCap())
	if !ok {
		return true
	}
	t := dfaTableFrom(d)
	reach := make([]bool, t.numStates)
	stack := []int{t.startState}
	reach[t.startState] = true
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for c := 0; c < 256; c++ {
			if n := t.transitions[s*256+c]; n >= 0 && !reach[n] {
				reach[n] = true
				stack = append(stack, n)
			}
		}
	}
	for s := 0; s < t.numStates; s++ {
		if !reach[s] {
			continue
		}
		q := s
		for _, c := range lit {
			q = t.transitions[q*256+int(c)]
			if q < 0 {
				break
			}
		}
		if q >= 0 {
			return true
		}
	}
	return false
}

// failedWalkBound returns how many bytes a find attempt can walk without
// accepting and then end — a FAILED walk, or the wasted tail a successful one
// walks past its last accept — from any find start state, and whether that is
// finite. It is finite exactly when no cycle is reachable on which a walk can
// keep going without accepting and from which it can still end that way;
// reachable through accepting states included, because a successful attempt
// keeps walking after its last accept and the next search re-walks those bytes.
// A finite bound makes every attempt's wasted walk at most that many bytes, so
// any find that tries start positions one at a time is linear, whichever code
// does the walking.
//
// "Accepting" is exact, empty-width assertions included:
//
//   - a state in midAcceptStates accepts on arrival, unconditionally;
//   - a state in midAcceptNW/W/NL accepts before the next byte only when that
//     byte is a non-word / word / newline byte — so taking such a byte accepts,
//     and taking any other does not;
//   - a walk that ENDS — a dead transition, or the end of the input — has
//     failed there only when that end does not accept: the dead byte does not
//     meet the state's condition, or the state is not in acceptStates.
//
// `a+\b` over `a`×N then `b` fails every attempt at the `b` after walking the
// whole run; `(?m:^)ERROR:.*(?m:$)` never fails inside `.*`, whose only exits —
// a newline and the end of the input — both accept. Without an assertion every
// non-accepting state fails at the end of the input (the EOF accepts are the
// mid accepts: 0 of 5,650 such corpus patterns differ), so for those patterns
// this is the plain rule — no reachable cycle of non-accepting states.
func failedWalkBound(t *dfaTable) (int, bool) {
	accepting := func(s int) bool { return t.midAcceptStates[s] != 0 }
	// edgeAccepts: the walk accepts at s before consuming c.
	edgeAccepts := func(s, c int) bool {
		w := isWordByte(byte(c))
		return (t.midAcceptNWStates[s] != 0 && !w) || (t.midAcceptWStates[s] != 0 && w) ||
			(t.midAcceptNLStates[s] != 0 && c == '\n')
	}
	// canFailHere: a walk can end at s without accepting.
	canFailHere := func(s int) bool {
		if t.acceptStates[s] == 0 {
			return true
		}
		for c := 0; c < 256; c++ {
			if t.transitions[s*256+c] < 0 && !edgeAccepts(s, c) {
				return true
			}
		}
		return false
	}
	// next reports the successor of s on c inside the graph of walks that have
	// not accepted: -1 when the edge accepts, dies, or reaches an accepting
	// state.
	next := func(s, c int) int {
		n := t.transitions[s*256+c]
		if n < 0 || accepting(n) || edgeAccepts(s, c) {
			return -1
		}
		return n
	}
	reach := dfaReachable(t)
	var stack []int
	// live: reachable, non-accepting, and able to end a walk without
	// accepting — through non-accepting edges — from here.
	live := make([]bool, t.numStates)
	preds := make([][]int, t.numStates)
	for s := 0; s < t.numStates; s++ {
		if !reach[s] || accepting(s) {
			continue
		}
		for c := 0; c < 256; c++ {
			if n := next(s, c); n >= 0 {
				preds[n] = append(preds[n], s)
			}
		}
		if canFailHere(s) {
			live[s] = true
			stack = append(stack, s)
		}
	}
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, p := range preds[s] {
			if !live[p] {
				live[p] = true
				stack = append(stack, p)
			}
		}
	}
	// Longest path through live states; a cycle among them is an unbounded
	// failed walk.
	longest, cyclic := longestPaths(t.numStates, func(s int) bool { return live[s] }, next)
	if cyclic {
		return 0, false
	}
	bound := 0
	for s := 0; s < t.numStates; s++ {
		if live[s] && longest[s] > bound {
			bound = longest[s]
		}
	}
	return bound, true
}

// buildStartAnywhereFind fills p with the two passes and reports whether it
// did. false leaves p untouched, and the caller keeps today's find.
// nr, when non-nil, asks for per-search notes in the forward pass.
func (p *compiledPattern) buildStartAnywhereFind(pattern resolvedPattern, base int64, opts CompileOptions, nr *walkNotesReq) bool {
	sa, ok := buildStartAnywherePasses(pattern, opts, base, utils.PageAlign, nr)
	if !ok {
		return false
	}
	p.saFwdBody, p.saRevBody, p.saCtx, p.saNotes = sa.fwdBody, sa.revBody, sa.ctx, sa.fwdNotes
	p.dataBytes = append(p.dataBytes, sa.data...)
	p.dataSegCount += sa.segs
	p.tableEnd = sa.end
	return true
}

// buildSwitchHandover builds what a switch hands over to, with its tables at
// base: the start-anywhere find, or — when that cannot be built for the
// pattern — the Backtracking find (buildBTFindParts), which is linear per call
// too: its fallback body memoises every (instruction, position) it has tried.
// False when neither can be built; the Backtracking find's fallback needs the
// module's global allocator.
func (p *compiledPattern) buildSwitchHandover(pattern resolvedPattern, base int64, table *dfaTable, mandLit *mandatoryLit, opts CompileOptions, nr *walkNotesReq) bool {
	if p.buildStartAnywhereFind(pattern, base, opts, nr) {
		return true
	}
	if opts.globals == nil {
		return false
	}
	parts, err := buildBTFindParts(pattern, table, mandLit, base, &opts)
	if err != nil {
		return false
	}
	p.saBT = &parts
	p.dataBytes = append(p.dataBytes, parts.data...)
	p.dataSegCount += parts.segs
	p.tableEnd = parts.end
	return true
}

// startAnywhereRefusal names why buildStartAnywherePasses refuses pattern.
func startAnywhereRefusal(pattern resolvedPattern) string {
	if startRuleFor(pattern) == startRuleScan {
		return "an empty match through \\B can fall inside a character, where its byte-wise restart would report it"
	}
	if parsed, err := pattern.parse(); err == nil && hasEmptyWidthAssertion(parsed.re) {
		return "its automaton is over the limits, or cannot represent an assertion exactly"
	}
	return "its automaton is over the limits"
}

// startAnywherePasses is the start-anywhere find's two passes: their
// size-prefixed bodies and their tables' data segments.
type startAnywherePasses struct {
	fwdBody, revBody []byte
	data             []byte
	segs             int
	end              int64
	// ctx: the pattern has an empty-width assertion, and the passes are the
	// context ones — the forward pass (ptr, len) → absolute end from the
	// find-from global, the backward pass (ptr, len, end) → start.
	ctx bool
	// fwdNotes: the forward pass's notes rows, nil for none.
	fwdNotes *notesRows
}

// buildStartAnywherePasses builds both passes for pattern, the forward
// tables at base and the backward ones at align(the forward end) — the
// context passes for a pattern with an empty-width assertion. Refused (false)
// for an unsupported rune, an automaton over opts' state or memory limit, or
// one with an ambiguous boundary target (dfaHasAmbiguousBoundaryTarget: the
// automaton cannot represent the assertion exactly). nr, when non-nil, gives
// the forward pass per-search notes (search_notes.go), their row tables
// placed right after its own.
func buildStartAnywherePasses(pattern resolvedPattern, opts CompileOptions, base int64, align func(int64) int64, nr *walkNotesReq) (startAnywherePasses, bool) {
	if startRuleFor(pattern) == startRuleScan {
		// The forward pass restarts at every byte, so it would find an empty
		// match through `\B` between two bytes of one character, which no
		// start position allows: such a pattern keeps the per-position find,
		// and a switch hands it over to the Backtracking find instead.
		return startAnywherePasses{}, false
	}
	parsed, err := pattern.parse()
	if err != nil {
		return startAnywherePasses{}, false
	}
	stripCaptures(parsed.re)
	ctx := hasEmptyWidthAssertion(parsed.re)
	maxStates := resolveMaxDFAStates(&opts, pattern.unicode())
	memLimit := resolveMaxDFAMemory(&opts)
	build := func(re resolvedTree, lf bool, lead bool) *dfaTable {
		// syntax.Compile never returns a non-nil error (see its stdlib source).
		prog, _ := compileProg(re)
		if lead {
			// The forward pass's `(?s:.)*?` restart, added to the LOWERED
			// program as the set union's is (appendStartAnywherePrefix): one
			// byte at a time, so the search restarts at every byte. Lowered
			// as a codepoint `.` it would die at the first invalid byte,
			// which matches nothing in Unicode mode — `abc` over "\xffabc"
			// found nothing, where Go finds [1,4).
			appendStartAnywherePrefix(prog.prog)
		}
		if !pattern.unicode() && unsupportedRune(prog.prog, opts.ByteMode) >= 0 {
			return nil
		}
		d, ok := newDFA(prog, lf, max(prog.dfaBuildCap(), maxStates))
		if !ok {
			return nil
		}
		t := dfaTableFrom(d)
		if t.numStates > maxStates || (memLimit > 0 && dfaTableBytes(t) > memLimit) || dfaHasAmbiguousBoundaryTarget(t) {
			return nil
		}
		return t
	}

	// Forward pass: the start-anywhere automaton, leftmost-first — built from
	// the SAME tree the backward pass reverses. It used to re-parse
	// parsed.String(), and any drift in that round trip would have made the
	// two passes disagree about a match, which the glue body traps on.
	// A constant pattern that parses, so the error is always nil. In byte
	// mode the lead is part of the tree, as it always was; in Unicode mode it
	// is added after lowering (build).
	fwdRe, byteLead := parsed, pattern.unicode()
	if !byteLead {
		lead, _ := syntax.Parse(`(?s:.)*?`, syntax.Perl)
		fwdRe = parsed.tree(&syntax.Regexp{Op: syntax.OpConcat, Flags: lead.Flags, Sub: []*syntax.Regexp{lead, parsed.re}})
	}
	fwdTable := build(fwdRe, true, byteLead)
	if fwdTable == nil {
		return startAnywherePasses{}, false
	}
	fwdL := buildDFALayout(dfaLayoutParams{t: fwdTable, tableBase: base, needFind: true, leftmostFirst: true, utf8Text: pattern.unicode(),
		skipFlag:        opts.skipFlag,
		sharedWordTable: opts.wordTable,
		lmCharLoop:      opts.LikelyMode == LikelyMatch})
	var fwdNotes *notesRows
	if nr != nil {
		if fwdNotes = newNotesRows(fwdTable, fwdL); fwdNotes != nil {
			fwdNotes.at = nr.at
			fwdNotes.stride = nr.at + fwdNotes.bytes
		}
	}
	// Backward pass: the whole pattern reversed, leftmost-longest.
	revTable := build(parsed.reversed(), false, false)
	if revTable == nil {
		return startAnywherePasses{}, false
	}
	revL := buildDFALayout(dfaLayoutParams{t: revTable, tableBase: align(fwdL.tableEnd), needFind: true, sharedWordTable: opts.wordTable, skipFlag: opts.skipFlag})

	fwdRaw, fwdSegs := stripSegCount(dfaDataSegments(fwdL, true, false))
	revRaw, revSegs := stripSegCount(dfaDataSegments(revL, true, false))
	sa := startAnywherePasses{
		data:     append(fwdRaw, revRaw...),
		segs:     fwdSegs + revSegs,
		end:      revL.tableEnd,
		ctx:      ctx,
		fwdNotes: fwdNotes,
	}
	var search searchRef
	var checkResume bool
	if fwdNotes != nil {
		sa.data = append(sa.data, fwdNotes.dataSegment()...)
		sa.segs++
		search, checkResume = nr.globals.SearchRef(), nr.checkResume
	}
	if ctx {
		sa.fwdBody = buildStartAnywhereForwardBodyCtx(fwdL, opts.tableMemIdx, fwdNotes, search, checkResume)
		sa.revBody = buildStartAnywhereBackBodyCtx(revL, opts.tableMemIdx)
	} else {
		sa.fwdBody = buildStartAnywhereForwardBody(fwdL, opts.tableMemIdx, fwdNotes, search, checkResume)
		sa.revBody = buildStartAnywhereBackBody(revL, opts.tableMemIdx)
	}
	return sa, true
}

// emitWalkerTransition emits one transition of state on the byte at ptr+pos,
// for a u8 (plain or class-compressed) or u16 layout. byteLocal is scratch.
func emitWalkerTransition(b []byte, l *dfaLayout, stateLocal, ptrLocal, posLocal, byteLocal byte, tableMemIdx int) []byte {
	switch {
	case l.useU8 && l.useCompression:
		return emitCompressedU8Transition(b, l.tableOff, l.classMapOff, l.numClasses,
			stateLocal, byteLocal, ptrLocal, posLocal, 0xff, tableMemIdx)
	case l.useU8:
		return emitSimpleU8Transition(b, l.tableOff, stateLocal, ptrLocal, posLocal, 0xff, tableMemIdx)
	}
	b = append(b, 0x20, ptrLocal, 0x20, posLocal, 0x6A)
	b = appendInputLoad8u(b)
	b = append(b, 0x21, byteLocal)
	return emitU16Transition(b, l.tableOff, l.useRowDedup, l.rowMapOff, stateLocal, byteLocal, tableMemIdx)
}

// buildStartAnywhereForwardBody returns the size-prefixed forward pass,
// (ptr, len) → i32: it walks input[0:len) from the start state and returns
// the position after the last accept, or -1 when nothing accepted. The
// caller passes (ptr + from, len - from), so the answer is relative to from.
//
// With nr (search_notes.go) it carries the per-search notes: a marked walk
// and the plain one, chosen at entry; nr == nil emits the plain walk alone,
// byte for byte what it was before notes existed.
func buildStartAnywhereForwardBody(l *dfaLayout, tableMemIdx int, nr *notesRows, search searchRef, checkResume bool) []byte {
	const (
		locPtr   = 0
		locLen   = 1
		locState = 2
		locPos   = 3
		locLast  = 4
		locByte  = 5
		locTmp   = 6 // bulk skip only
		locChunk = 7 // bulk skip only (v128)
	)
	// The states the SIMD bulk skip serves: a state that loops on nearly
	// every byte — `(?s:.)*?(?:[^\n]*ERROR)` sits in one looping on all but
	// `E` — is left 16 bytes at a time instead of one. Capped, since each
	// costs a compare on every byte.
	dominant := l.dominantStates
	if len(dominant) > maxForwardBulkSkipStates {
		dominant = dominant[:maxForwardBulkSkipStates]
	}
	var nc *notesCtx
	var b []byte
	switch {
	case nr == nil && len(dominant) > 0:
		b = []byte{0x02, 0x05, 0x7F, 0x01, 0x7B} // five i32, one v128
	case nr == nil:
		b = []byte{0x01, 0x04, 0x7F} // four i32 locals
	case len(dominant) > 0:
		// five i32, one v128, then the bias and the notes group
		b = []byte{0x03, 0x05, 0x7F, 0x01, 0x7B, 1 + walkNotesLocals, 0x7F}
		nc = newWalkNotes(nr, l, tableMemIdx, search, locPtr, locLen, locState, locPos, locLast, locChunk+1, locChunk+2)
	default:
		b = []byte{0x01, 4 + 1 + walkNotesLocals, 0x7F}
		nc = newWalkNotes(nr, l, tableMemIdx, search, locPtr, locLen, locState, locPos, locLast, locByte+1, locByte+2)
	}
	// The UTF-8 skip's error lanes (emitUTF8BulkSkip): one more v128, last.
	var locUTF8Err byte
	if hasUTF8Dominant(dominant) {
		b[0]++
		b = append(b, 0x01, 0x7B)
		locUTF8Err = locChunk + 1
		if nr != nil {
			locUTF8Err += 1 + walkNotesLocals
		}
	}
	if nc != nil {
		// The walk is handed input[from:], so from is its positions' bias.
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, findFromGlobalIdx)
		b = append(b, 0x21, nc.bias)
		b = nc.emitWalkEntry(b, checkResume)
	}

	walk := func(b []byte, marked bool) []byte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(l.wasmStart))
		b = append(b, 0x21, locState)
		b = append(b, 0x41, 0x00, 0x21, locPos)  // pos = 0
		b = append(b, 0x41, 0x7F, 0x21, locLast) // last = -1

		// An empty match at the start.
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, l.midAcceptOff)
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, int32(l.wasmStart))
		b = append(b, 0x6A)
		b = appendTableLoad8u(b, tableMemIdx)
		b = append(b, 0x04, 0x40, 0x41, 0x00, 0x21, locLast, 0x0B) // if: last = 0
		if marked {
			b = nc.emitWalkInit(b)
		}

		b = append(b, 0x02, 0x40) // block $done
		b = append(b, 0x03, 0x40) // loop $fwd

		// End of input: an accepting state accepts here, then stop.
		b = append(b, 0x20, locPos, 0x20, locLen, 0x4E) // pos >= len (signed)
		b = append(b, 0x04, 0x40)
		b = emitAcceptBitOnStack(b, locState, l.acceptLimit)
		b = append(b, 0x04, 0x40, 0x20, locLen, 0x21, locLast) // if: last = len
		if marked {
			b = nc.emitAcceptHook(b, locState)
		}
		b = append(b, 0x0B)
		b = append(b, 0x0C, 0x02) // br $done
		b = append(b, 0x0B)

		b = emitWalkerTransition(b, l, locState, locPtr, locPos, locByte, tableMemIdx)

		// Dead: every thread is gone, so no later accept can come.
		b = append(b, 0x20, locState, 0x45, 0x04, 0x40, 0x0C, 0x02, 0x0B)
		if marked {
			b = nc.emitWalkArrival(b, 1)
		}

		// An accept after this byte ends a match at pos + 1.
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, l.midAcceptOff)
		b = append(b, 0x20, locState, 0x6A)
		b = appendTableLoad8u(b, tableMemIdx)
		b = append(b, 0x04, 0x40)
		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6A, 0x21, locLast)
		if marked {
			b = nc.emitAcceptHook(b, locState)
		}
		b = append(b, 0x0B)

		// In a looping state, skip the run of bytes that keeps it there: pos
		// ends on the last of them, and the loop resumes on the byte that leaves.
		for _, info := range dominant {
			b = append(b, 0x20, locState, 0x41)
			b = utils.AppendSLEB128(b, info.state)
			b = append(b, 0x46, 0x04, 0x40) // i32.eq; if
			b = emitDominantBulkSkip(b, info, info.isMidAccept, locPos, locLen, locLast, locPtr, locChunk, locTmp, locUTF8Err)
			if marked {
				// The skip strides over the notes: test where it stopped. The
				// walk sat in this state the whole run, and a noted point's
				// whole path onward is noted, so a note inside the run means
				// one at its end.
				b = nc.emitWalkArrival(b, 2)
			}
			b = append(b, 0x0B)
		}

		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6A, 0x21, locPos) // pos++
		b = append(b, 0x0C, 0x00)                                   // br $fwd
		return append(b, 0x0B, 0x0B)                                // end loop, end block
	}
	if nc == nil {
		b = walk(b, false)
	} else {
		b = append(b, 0x20, nc.lMarked(), 0x04, 0x40) // if (marked)
		b = walk(b, true)
		b = nc.emitWalkAfter(b)
		b = append(b, 0x05)
		b = walk(b, false)
		b = nc.emitWalkWaste(b)
		b = append(b, 0x0B)
	}

	b = append(b, 0x20, locLast, 0x0B)
	sz := utils.AppendULEB128(nil, uint32(len(b)))
	return append(sz, b...)
}

// maxForwardBulkSkipStates caps how many looping states the forward pass
// tests for on every byte.
const maxForwardBulkSkipStates = 4

// buildStartAnywhereBackBody returns the size-prefixed backward pass,
// (ptr, scan_end) → i32: it walks input[scan_end], input[scan_end-1], … down
// to the find-from global on the reversed, leftmost-longest DFA and returns
// the lowest position it accepted at (the match start), or -1. It is the
// literal-anchored find's backward walker without the line-anchor handling —
// a pattern with an assertion gets the CONTEXT passes instead
// (buildStartAnywhereBackBodyCtx) — and on any table width.
func buildStartAnywhereBackBody(l *dfaLayout, tableMemIdx int) []byte {
	const (
		locPtr     = 0
		locScanEnd = 1
		locState   = 2
		locPos     = 3
		locLast    = 4
		locByte    = 5
		locChunk   = 6 // v128, declared only with a run loop
	)
	skips := emitBackRunLoops(nil, l, locState, locPtr, locPos, locLast, locByte, locChunk)
	b := []byte{0x01, 0x04, 0x7F} // four i32 locals
	if len(skips) > 0 {
		b = []byte{0x02, 0x04, 0x7F, 0x01, 0x7B} // and the chunk
	}
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(l.wasmStart))
	b = append(b, 0x21, locState)
	b = append(b, 0x20, locScanEnd, 0x21, locPos)
	b = append(b, 0x41, 0x7F, 0x21, locLast)

	// The reversed pattern accepting the empty string: a match ending here
	// may start here.
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, l.midAcceptOff)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, int32(l.wasmStart))
	b = append(b, 0x6A)
	b = appendTableLoad8u(b, tableMemIdx)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, locScanEnd, 0x41, 0x01, 0x6A, 0x21, locLast)
	b = append(b, 0x0B)

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $rev
	// pos < floor: an accepting state accepts at the floor, then stop.
	b = append(b, 0x20, locPos, 0x23)
	b = utils.AppendULEB128(b, findFromGlobalIdx)
	b = append(b, 0x48)       // i32.lt_s
	b = append(b, 0x04, 0x40) // if
	b = emitAcceptBitOnStack(b, locState, l.acceptLimit)
	b = append(b, 0x04, 0x40, 0x23)
	b = utils.AppendULEB128(b, findFromGlobalIdx)
	b = append(b, 0x21, locLast, 0x0B)
	b = append(b, 0x0C, 0x02) // br $done
	b = append(b, 0x0B)

	b = emitWalkerTransition(b, l, locState, locPtr, locPos, locByte, tableMemIdx)
	b = append(b, 0x20, locState, 0x45, 0x04, 0x40, 0x0C, 0x02, 0x0B) // dead → $done

	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, l.midAcceptOff)
	b = append(b, 0x20, locState, 0x6A)
	b = appendTableLoad8u(b, tableMemIdx)
	if len(skips) > 0 {
		// The run loops are entered from the accept: their states accept,
		// and a byte in any other state pays nothing for them.
		b = append(b, 0x04, 0x40, 0x20, locPos, 0x21, locLast)      // if accept: last = pos
		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6B, 0x21, locPos) // pos--
		b = append(b, skips...)
		b = append(b, 0x0C, 0x01, 0x0B) // br $rev; end
	} else {
		b = append(b, 0x04, 0x40, 0x20, locPos, 0x21, locLast, 0x0B) // accept: last = pos
	}

	b = append(b, 0x20, locPos, 0x41, 0x01, 0x6B, 0x21, locPos) // pos--
	b = append(b, 0x0C, 0x00)                                   // br $rev
	b = append(b, 0x0B, 0x0B)

	b = append(b, 0x20, locLast, 0x0B)
	sz := utils.AppendULEB128(nil, uint32(len(b)))
	return append(sz, b...)
}

// ── Patterns with empty-width assertions ─────────────────────────────────
//
// The two passes above read a slice and judge every accept by the state alone.
// An assertion makes an accept depend on a NEIGHBOURING byte: the state a
// walk starts in depends on the byte before it (text start, word, newline),
// `\b`/`\B`/`(?m:$)` accept only before a byte of the right kind (the
// midAcceptNW/W/NL tables), and `$` only at the end of the input. So the
// forward pass takes the WHOLE input and starts at the find-from global, and
// the backward pass takes the whole input and the match end: every assertion,
// the start position's included, is judged against the real bytes. The
// backward pass walks the pattern reversed, whose assertions reverseRegexp
// mirrors (`\b`/`\B` unchanged, `^`/`$`, `\A`/`\z` and `(?m:^)`/`(?m:$)`
// swapped), so at position p it judges them against the byte at p-1 — and at
// the find-from floor that is the real byte below the floor, not a text edge.
//
// A conditional accept is the generic find body's: 1 records the position and
// keeps walking (a higher-priority thread may still win), 2 records it and
// stops (it IS the leftmost-first winner). The backward pass is
// leftmost-longest and takes every accept.

// emitCtxStartState pushes the state a walk starts in: wasmStart when
// atStart leaves true on the stack, else the mid start the byte prev leaves on
// the stack selects — word, newline, or neither.
func emitCtxStartState(b []byte, l *dfaLayout, atStart, prev func([]byte) []byte, tableMemIdx int) []byte {
	midOrNewline := func(b []byte) []byte {
		if l.midAcceptNLBytes == nil {
			b = append(b, 0x41)
			return utils.AppendSLEB128(b, int32(l.wasmMidStart))
		}
		b = prev(b)
		b = append(b, 0x41, 0x0A, 0x46, 0x04, 0x7F, 0x41) // == '\n'; if (result i32)
		b = utils.AppendSLEB128(b, int32(l.wasmMidStartNewline))
		b = append(b, 0x05, 0x41)
		b = utils.AppendSLEB128(b, int32(l.wasmMidStart))
		return append(b, 0x0B)
	}
	b = atStart(b)
	b = append(b, 0x04, 0x7F, 0x41) // if (result i32)
	b = utils.AppendSLEB128(b, int32(l.wasmStart))
	b = append(b, 0x05)
	if l.needWordCharTable {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, l.wordCharTableOff)
		b = prev(b)
		b = append(b, 0x6A)
		b = appendTableLoad8u(b, tableMemIdx)
		b = append(b, 0x04, 0x7F, 0x41) // if prev is a word byte (result i32)
		b = utils.AppendSLEB128(b, int32(l.wasmMidStartWord))
		b = append(b, 0x05)
		b = midOrNewline(b)
		b = append(b, 0x0B)
	} else {
		b = midOrNewline(b)
	}
	return append(b, 0x0B)
}

// emitCtxCondAccept records pos in last when state accepts before the byte in
// cLocal — its unconditional mid accept, or the word/non-word/newline one the
// byte meets. stopDepth >= 0 also branches that far out on a dominant (2)
// conditional accept, from inside the if it is emitted in plus stopDepth.
func emitCtxCondAccept(b []byte, l *dfaLayout, stateLocal, posLocal, lastLocal, cLocal, vLocal byte, stopDepth int, tableMemIdx int) []byte {
	return emitCtxCondAcceptHook(b, l, stateLocal, posLocal, lastLocal, cLocal, vLocal, stopDepth, tableMemIdx, nil)
}

// emitCtxCondAcceptHook is emitCtxCondAccept with onAccept, when non-nil,
// emitted wherever it records pos in last.
func emitCtxCondAcceptHook(b []byte, l *dfaLayout, stateLocal, posLocal, lastLocal, cLocal, vLocal byte, stopDepth int, tableMemIdx int,
	onAccept func([]byte) []byte,
) []byte {
	hook := func(b []byte) []byte {
		if onAccept != nil {
			b = onAccept(b)
		}
		return b
	}
	loadAt := func(b []byte, off int32) []byte {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, off)
		b = append(b, 0x20, stateLocal, 0x6A)
		return appendTableLoad8u(b, tableMemIdx)
	}
	b = loadAt(b, l.midAcceptOff)
	b = append(b, 0x04, 0x40, 0x20, posLocal, 0x21, lastLocal)
	b = hook(b)
	b = append(b, 0x0B)
	record := func(b []byte) []byte {
		b = append(b, 0x22, vLocal, 0x04, 0x40, 0x20, posLocal, 0x21, lastLocal)
		b = hook(b)
		if stopDepth >= 0 {
			b = append(b, 0x20, vLocal, 0x41, 0x02, 0x46, 0x0D) // == 2: br_if out
			b = utils.AppendULEB128(b, uint32(stopDepth+1))     //nolint:gosec // a small depth
		}
		return append(b, 0x0B)
	}
	if l.needWordCharTable {
		b = append(b, 0x41)
		b = utils.AppendSLEB128(b, l.wordCharTableOff)
		b = append(b, 0x20, cLocal, 0x6A)
		b = appendTableLoad8u(b, tableMemIdx)
		b = append(b, 0x04, 0x7F) // if a word byte (result i32)
		b = loadAt(b, l.midAcceptWOff)
		b = append(b, 0x05)
		b = loadAt(b, l.midAcceptNWOff)
		b = append(b, 0x0B)
		b = record(b)
	}
	if l.midAcceptNLBytes != nil {
		b = append(b, 0x20, cLocal, 0x41, 0x0A, 0x46, 0x04, 0x7F) // == '\n' (result i32)
		b = loadAt(b, l.midAcceptNLOff)
		b = append(b, 0x05, 0x41, 0x00, 0x0B)
		b = record(b)
	}
	return b
}

// buildStartAnywhereForwardBodyCtx is the forward pass for a pattern with an
// assertion: (ptr, len) → i32 over the whole input from the find-from
// global, returning the ABSOLUTE end of the leftmost-first match, or -1.
// nr adds the per-search notes, as buildStartAnywhereForwardBody's does.
func buildStartAnywhereForwardBodyCtx(l *dfaLayout, tableMemIdx int, nr *notesRows, search searchRef, checkResume bool) []byte {
	const (
		locPtr   = 0
		locLen   = 1
		locState = 2
		locPos   = 3
		locLast  = 4
		locByte  = 5
		locC     = 6
		locV     = 7
	)
	var nc *notesCtx
	b := []byte{0x01, 0x06, 0x7F} // six i32 locals
	if nr != nil {
		b = []byte{0x01, 6 + walkNotesLocals, 0x7F}
		nc = newWalkNotes(nr, l, tableMemIdx, search, locPtr, locLen, locState, locPos, locLast, noBias, locV+1)
		b = nc.emitWalkEntry(b, checkResume)
	}
	walk := func(b []byte, marked bool) []byte {
		var hook func([]byte) []byte
		if marked {
			hook = func(b []byte) []byte { return nc.emitAcceptHook(b, locState) }
		}
		b = append(b, 0x23)
		b = utils.AppendULEB128(b, findFromGlobalIdx)
		b = append(b, 0x21, locPos)
		b = emitCtxStartState(b, l,
			func(b []byte) []byte { return append(b, 0x20, locPos, 0x45) },
			func(b []byte) []byte {
				b = append(b, 0x20, locPtr, 0x20, locPos, 0x6A, 0x41, 0x01, 0x6B)
				return appendInputLoad8u(b)
			}, tableMemIdx)
		b = append(b, 0x21, locState)
		b = append(b, 0x41, 0x7F, 0x21, locLast)
		if marked {
			b = nc.emitWalkInit(b)
		}

		b = append(b, 0x02, 0x40) // block $done
		b = append(b, 0x03, 0x40) // loop $fwd
		// End of input: an end-of-input accept ends a match here, then stop.
		b = append(b, 0x20, locPos, 0x20, locLen, 0x4E, 0x04, 0x40)
		b = emitAcceptBitOnStack(b, locState, l.acceptLimit)
		b = append(b, 0x04, 0x40, 0x20, locLen, 0x21, locLast)
		if marked {
			b = hook(b)
		}
		b = append(b, 0x0B)
		b = append(b, 0x0C, 0x02, 0x0B) // br $done
		// An accept at pos, judged against the byte it would read next.
		b = append(b, 0x20, locPtr, 0x20, locPos, 0x6A)
		b = appendInputLoad8u(b)
		b = append(b, 0x21, locC)
		b = emitCtxCondAcceptHook(b, l, locState, locPos, locLast, locC, locV, 1, tableMemIdx, hook)
		b = emitWalkerTransition(b, l, locState, locPtr, locPos, locByte, tableMemIdx)
		b = append(b, 0x20, locState, 0x45, 0x0D, 0x01) // dead → $done
		if marked {
			b = nc.emitWalkArrival(b, 1)
		}
		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6A, 0x21, locPos)
		b = append(b, 0x0C, 0x00) // br $fwd
		return append(b, 0x0B, 0x0B)
	}
	if nc == nil {
		b = walk(b, false)
	} else {
		b = append(b, 0x20, nc.lMarked(), 0x04, 0x40) // if (marked)
		b = walk(b, true)
		b = nc.emitWalkAfter(b)
		b = append(b, 0x05)
		b = walk(b, false)
		b = nc.emitWalkWaste(b)
		b = append(b, 0x0B)
	}

	b = append(b, 0x20, locLast, 0x0B)
	sz := utils.AppendULEB128(nil, uint32(len(b)))
	return append(sz, b...)
}

// buildStartAnywhereBackBodyCtx is the backward pass for a pattern with an
// assertion: (ptr, len, end) → i32, walking input[end-1], input[end-2], … down
// to the find-from global on the reversed, leftmost-longest DFA, and returning
// the lowest position it accepted at (the match start), or -1.
func buildStartAnywhereBackBodyCtx(l *dfaLayout, tableMemIdx int) []byte {
	const (
		locPtr   = 0
		locLen   = 1
		locEnd   = 2
		locState = 3
		locPos   = 4
		locLast  = 5
		locByte  = 6
		locC     = 7
		locV     = 8
	)
	b := []byte{0x01, 0x06, 0x7F} // six i32 locals
	b = append(b, 0x20, locEnd, 0x21, locPos)
	// Reversed, the text starts at the input's end; elsewhere the byte AT end
	// is the one before the walk.
	b = emitCtxStartState(b, l,
		func(b []byte) []byte { return append(b, 0x20, locEnd, 0x20, locLen, 0x46) },
		func(b []byte) []byte {
			b = append(b, 0x20, locPtr, 0x20, locEnd, 0x6A)
			return appendInputLoad8u(b)
		}, tableMemIdx)
	b = append(b, 0x21, locState)
	b = append(b, 0x41, 0x7F, 0x21, locLast)

	b = append(b, 0x02, 0x40) // block $done
	b = append(b, 0x03, 0x40) // loop $rev
	// At 0 the reversed text ends: an end-of-input accept starts a match here.
	b = append(b, 0x20, locPos, 0x45, 0x04, 0x40)
	b = emitAcceptBitOnStack(b, locState, l.acceptLimit)
	b = append(b, 0x04, 0x40, 0x41, 0x00, 0x21, locLast, 0x0B)
	b = append(b, 0x0C, 0x02, 0x0B) // br $done
	// An accept at pos, judged against input[pos-1] — below the floor too,
	// where it is the real byte the start follows.
	b = append(b, 0x20, locPtr, 0x20, locPos, 0x6A, 0x41, 0x01, 0x6B)
	b = appendInputLoad8u(b)
	b = append(b, 0x21, locC)
	b = emitCtxCondAccept(b, l, locState, locPos, locLast, locC, locV, -1, tableMemIdx)
	// At the floor: no start below it.
	b = append(b, 0x20, locPos, 0x23)
	b = utils.AppendULEB128(b, findFromGlobalIdx)
	b = append(b, 0x4C, 0x0D, 0x01)                             // i32.le_s; br_if $done
	b = append(b, 0x20, locPos, 0x41, 0x01, 0x6B, 0x21, locPos) // pos--
	b = emitWalkerTransition(b, l, locState, locPtr, locPos, locByte, tableMemIdx)
	b = append(b, 0x20, locState, 0x45, 0x0D, 0x01) // dead → $done
	b = append(b, 0x0C, 0x00)                       // br $rev
	b = append(b, 0x0B, 0x0B)

	b = append(b, 0x20, locLast, 0x0B)
	sz := utils.AppendULEB128(nil, uint32(len(b)))
	return append(sz, b...)
}

// buildStartAnywhereFindBodyCtx joins the two context passes into a find
// body, (ptr, len) → i64: both read `from` from the find-from global, the
// forward pass as its start and the backward pass as its floor.
//
// resume, when non-nil, is the search global: the body stores where the host
// resumes after its match in the search's block (search_notes.go).
func buildStartAnywhereFindBodyCtx(fwdFuncIdx, revFuncIdx int, resume *uint32, rule startRule) ([]byte, findFromMode) {
	const (
		locPtr = 0
		locLen = 1
	)
	a := newLocalAlloc(2)
	cur := a.ScanCursor()
	locEnd := a.I32()
	locStart := a.I32()
	var locBlk byte
	if resume != nil {
		locBlk = a.I32()
	}
	sl := startAnywhereStartLocals(a, rule)
	var b []byte
	b = a.EmitDecls(b)
	b, mode := emitStartAnywhereSeed(b, cur, rule, sl)
	b = append(b, 0x20, locPtr, 0x20, locLen, 0x10)
	b = utils.AppendULEB128(b, uint32(fwdFuncIdx))
	b = append(b, 0x22, locEnd, 0x41, 0x00, 0x48, 0x04, 0x40, 0x42, 0x7F, 0x0F, 0x0B) // < 0: return -1
	b = append(b, 0x20, locPtr, 0x20, locLen, 0x20, locEnd, 0x10)
	b = utils.AppendULEB128(b, uint32(revFuncIdx))
	b = append(b, 0x22, locStart, 0x41, 0x00, 0x48, 0x04, 0x40, 0x00, 0x0B) // the forward pass proved a match
	if resume != nil {
		b = emitStoreResume(b, *resume, locBlk,
			func(b []byte) []byte { return append(b, 0x20, locStart) },
			func(b []byte) []byte { return append(b, 0x20, locEnd) })
	}
	b = append(b, 0x20, locStart, 0xAD, 0x42, 0x20, 0x86)
	b = append(b, 0x20, locEnd, 0xAD, 0x84)
	b = append(b, 0x0B)
	return b, mode
}

// startAnywhereStartLocals allocates the Unicode start rule's scratch in a
// glue body, after its other locals, when rule needs any.
func startAnywhereStartLocals(a *localAlloc, rule startRule) utf8StartLocals {
	if rule == startRuleNone {
		return utf8StartLocals{}
	}
	if rule == startRuleScan {
		panic("compile: the start-anywhere find for a pattern whose empty match can fall inside a character")
	}
	return utf8StartLocals{ptr: 0, len: 1, c: uint32(a.I32()), k: uint32(a.I32()), n: uint32(a.I32())}
}

// emitStartAnywhereSeed is the glue's seed. Rounded to a start position, the
// seed is also written back to the find-from global, which the passes read:
// the context forward pass as its start, both backward passes as their floor.
func emitStartAnywhereSeed(b []byte, cur scanCursor, rule startRule, l utf8StartLocals) ([]byte, findFromMode) {
	b, mode := emitFindFromSeedRule(b, cur, rule, l)
	if rule != startRuleNone {
		b = emitFindFromSet(b, cur.Local())
	}
	return b, mode
}

// buildStartAnywhereFindBody joins the two passes into a find body,
// (ptr, len) → i64, returning (start << 32 | end) or -1. It is built at
// assembly time, when both passes' function indices are known. Unsized.
// resume is buildStartAnywhereFindBodyCtx's.
func buildStartAnywhereFindBody(fwdFuncIdx, revFuncIdx int, resume *uint32, rule startRule) ([]byte, findFromMode) {
	const (
		locPtr = 0
		locLen = 1
	)
	a := newLocalAlloc(2)
	cur := a.ScanCursor()
	locFrom := cur.Local()
	locEnd := a.I32()
	locStart := a.I32()
	var locBlk byte
	if resume != nil {
		locBlk = a.I32()
	}
	sl := startAnywhereStartLocals(a, rule)
	var b []byte
	b = a.EmitDecls(b)
	b, mode := emitStartAnywhereSeed(b, cur, rule, sl)

	// end = forward(ptr + from, len - from); negative = no match.
	b = append(b, 0x20, locPtr, 0x20, locFrom, 0x6A) // ptr + from
	b = append(b, 0x20, locLen, 0x20, locFrom, 0x6B) // len - from
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(fwdFuncIdx))
	b = append(b, 0x22, locEnd)                                    // local.tee end
	b = append(b, 0x41, 0x00, 0x48)                                // i32.const 0; i32.lt_s
	b = append(b, 0x04, 0x40)                                      // if
	b = append(b, 0x42, 0x7F, 0x0F)                                // i64.const -1; return
	b = append(b, 0x0B)                                            // end if
	b = append(b, 0x20, locFrom, 0x20, locEnd, 0x6A, 0x21, locEnd) // end = from + end

	// start = backward(ptr, end - 1); the walker's floor is the find-from
	// global. The forward pass proved a match ends at `end`, so a negative
	// start is a defect in one of the passes: trap rather than answer.
	b = append(b, 0x20, locPtr, 0x20, locEnd, 0x41, 0x01, 0x6B) // ptr, end - 1
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(revFuncIdx))
	b = append(b, 0x22, locStart)   // local.tee start
	b = append(b, 0x41, 0x00, 0x48) // i32.const 0; i32.lt_s
	b = append(b, 0x04, 0x40)       // if
	b = append(b, 0x00)             // unreachable
	b = append(b, 0x0B)             // end if
	if resume != nil {
		b = emitStoreResume(b, *resume, locBlk,
			func(b []byte) []byte { return append(b, 0x20, locStart) },
			func(b []byte) []byte { return append(b, 0x20, locEnd) })
	}

	b = append(b, 0x20, locStart, 0xAD, 0x42, 0x20, 0x86) // i64(start) << 32
	b = append(b, 0x20, locEnd, 0xAD, 0x84)               // | i64(end)
	b = append(b, 0x0B)                                   // end function
	return b, mode
}

// buildStartAnywhereDispatchBody is the find function every caller reaches
// for a pattern carrying the switch — the exported wrapper, `groups` and the
// batch entries alike: today's body first, and the start-anywhere find when
// today's answers the sentinel (having already set the find-from global to
// where the search resumes). (ptr, len) → i64. Unsized.
//
// resume, when non-nil, is the search global: a handed-over call's match is
// where the host resumes, and today's marked copy checks the next call
// against it (search_notes.go), so the dispatcher stores it.
func buildStartAnywhereDispatchBody(todayFuncIdx, startAnywhereFuncIdx int, resume *uint32, route *twinRoute) []byte {
	const (
		locPtr = 0
		locLen = 1
		locR   = 2
		locBlk = 3 // resume only
	)
	b := []byte{0x01, 0x01, 0x7E} // one i64 local: r
	if resume != nil {
		b = []byte{0x02, 0x01, 0x7E, 0x01, 0x7F} // r, blk
	}
	b = emitFindBodyCall(b, todayFuncIdx, route, true) // locPtr, locLen are locals 0 and 1
	b = append(b, 0x22, locR, 0x42)
	b = utils.AppendSLEB128(b, startAnywhereSwitchSentinel)
	b = append(b, 0x51, 0x04, 0x40) // i64.eq; if
	b = append(b, 0x20, locPtr, 0x20, locLen, 0x10)
	b = utils.AppendULEB128(b, uint32(startAnywhereFuncIdx))
	if resume != nil {
		b = append(b, 0x22, locR, 0x42, 0x00, 0x59, 0x04, 0x40) // tee r; i64.ge_s 0; if
		b = emitStoreResume(b, *resume, locBlk,
			func(b []byte) []byte { return append(b, 0x20, locR, 0x42, 0x20, 0x88, 0xA7) }, // i32(r >> 32)
			func(b []byte) []byte { return append(b, 0x20, locR, 0xA7) })                   // i32(r)
		b = append(b, 0x0B, 0x20, locR)
	}
	b = append(b, 0x0F, 0x0B) // return; end if
	b = append(b, 0x20, locR, 0x0B)
	return b
}

// startAnywhereSwitchSentinel is what today's find body answers when its work
// counter trips: "hand the rest of this search over". It never leaves the
// module — the dispatcher consumes it.
const startAnywhereSwitchSentinel = -3

// switchCounter configures the work counter emitFindSwitchCheck adds to a find
// body's failed-attempt exits.
type switchCounter struct {
	walkedLocal byte
	n           int32
	chargeAll   bool // charge every failed walk: switchChargesEveryWalk
}

// startAnywhereSwitchSlack is the constant in the budget
// N × (bytes advanced) + slack, so the first attempts of a call cannot trip
// it on their own.
const startAnywhereSwitchSlack = 64

// emitFindSwitchCheck compares the walks of the EARLIER failed attempts with
// the budget — stores the next start position in the find-from global and
// returns the sentinel when they are over it — and then adds this attempt's
// walk. Checking before adding is what keeps ONE long failed walk from
// tripping it: that is linear (`X[a-zA-Z]+Y` over `X` + a long tail without
// `Y` walks once, and a literal skip passes every later start), and it is
// the second long walk that shows the quadratic case. It is placed where the
// attempt has already been proved to have no match, just before
// attempt_start moves on, so no answer is skipped. No-op when sw is empty.
func emitFindSwitchCheck(b []byte, posLocal, attemptStartLocal byte, sw []switchCounter) []byte {
	if len(sw) == 0 {
		return b
	}
	// The general body tries start positions in order, so every start up to
	// attempt_start is proved to have no match: resume one past it.
	return emitFindSwitchCharge(b, sw[0].walkedLocal, func(b []byte) []byte {
		return append(b, 0x20, posLocal, 0x20, attemptStartLocal, 0x6B) // pos - attempt_start
	}, attemptStartLocal, sw[0].n, sw[0].chargeAll, true)
}

// switchShortWalk is the longest failed walk the counter does not charge. A
// failed attempt is usually a byte or two — a candidate that was not a match —
// and charging each one cost ~16 instructions, +14.5% on a log scan whose every
// line carries the mandatory literal. Skipping walks this short keeps the
// guarantee: each start position is tried once per call, so what goes uncounted
// is at most switchShortWalk bytes per position, which is linear; only long
// walks can make a find quadratic, and those are all counted.
const switchShortWalk = 32

// whyLeadingCrossesWords is classifyFind's reason for a pattern opening with an
// unbounded repeat of a class common in text that holds the space byte
// (`[^\n]*ERROR`, `[^"]*"`).
const whyLeadingCrossesWords = "leading repeat crosses words"

// switchChargesEveryWalk reports whether a switch whose strategy was chosen
// for why charges EVERY failed walk, not only those over switchShortWalk: one
// classifyFind gave whyLeadingCrossesWords. Such a pattern's failed walks end
// at the next line or field, so over lines of 32 bytes or less none was
// charged and the switch never handed over: `[^\n]*ERROR` over 30-byte lines
// with no ERROR cost 498 fuel per byte, charging every walk 1.58 (10-byte lines
// 195 → 1.98, ERROR in 1 line of 10 405 → 12.7). Text whose walks succeed is
// unchanged (`[^"]*"` over JSON 36.9, `[^\t]*\t` over TSV 17.4); 3-byte lines
// cost 79 → 118, lines each holding ERROR 94 → 113. Handing such a pattern the
// start-anywhere find instead cost 2-6× on match-dense text (JSON 36.9 → 63.5,
// Unicode `[^\n]+\n` over prose 5.85 → 37.5).
func switchChargesEveryWalk(why string) bool {
	return strings.HasPrefix(why, whyLeadingCrossesWords)
}

// emitFindSwitchCharge charges one failed attempt's walk — pushed by walk,
// which must be free of side effects, since it is emitted twice — to the i64
// counter in w: the budget is checked against the EARLIER attempts (see
// emitFindSwitchCheck), then the walk is added (emitAddWalk). A walk of at
// most switchShortWalk bytes is not charged at all, unless chargeAll
// (switchChargesEveryWalk).
//
// Computing the walk ONCE into a scratch local was measured and rejected: it
// moved ~3,400 fuel from bt-find-mand-lit (long failed walks, which it saves
// two instructions each) onto bt-find-prefix (thousands of short ones, which it
// costs one each) and left the total unchanged.
func emitFindSwitchCharge(b []byte, w byte, walk func([]byte) []byte, attemptStartLocal byte, n int32, chargeAll, resumeNext bool) []byte {
	b = walk(b)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, switchFloor(chargeAll))
	b = append(b, 0x4B, 0x04, 0x40) // i32.gt_u; if
	b = emitFindSwitchBudget(b, w, attemptStartLocal, n, resumeNext)
	b = emitAddWalk(b,
		func(b []byte) []byte { return append(b, 0x20, w) },
		func(b []byte) []byte { return append(b, 0x21, w) }, walk)
	return append(b, 0x0B)
}

// switchFloor is the longest failed walk a switch counter does not charge.
func switchFloor(chargeAll bool) int32 {
	if chargeAll {
		return 0
	}
	return switchShortWalk
}

// oneByteCandidateCharge is what a literal-anchored find on a ONE-byte literal
// charges every failed candidate on top of its walk. Such a literal can be
// common: a failed candidate cost ~300 fuel against the start-anywhere find's
// ~29 per byte, so past about one failed candidate per 11 bytes the literal
// scan loses. Under the counter's budget, N × (bytes advanced) + slack with
// N = 4, a charge of walk + 40 crosses it near that density. Measured on
// literal-dense, match-poor text (fuel/byte, start-anywhere → guarded find):
// `[a-z]+-[0-9]+` over "not-a-log-line"×N 29.0 → 29.1 (61.0 unguarded),
// `[a-z]+=[0-9]+` over "key=value …" 29.0 → 29.3 (39.9 unguarded); 20 tripped
// too late (43.1) and 80 too early (`\w+ \w+` over mixed text 37.9 against
// 33.2 before, 16.1 at 40).
const oneByteCandidateCharge = 40

// emitFindSwitchChargeEvery is emitFindSwitchCharge for a one-byte literal's
// candidates: EVERY failed candidate is charged, its walk plus
// oneByteCandidateCharge, with no short-walk exemption — the waste it guards
// against is many short walks, which the exemption exists to ignore.
func emitFindSwitchChargeEvery(b []byte, w byte, walk func([]byte) []byte, attemptStartLocal byte, n int32) []byte {
	b = emitFindSwitchBudget(b, w, attemptStartLocal, n, false)
	return emitAddWalk(b,
		func(b []byte) []byte { return append(b, 0x20, w) },
		func(b []byte) []byte { return append(b, 0x21, w) },
		func(b []byte) []byte {
			b = walk(b)
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, oneByteCandidateCharge)
			return append(b, 0x6A) // i32.add
		})
}

// emitAddWalk adds walk, an i32, to an i64 work counter. An i64 because the
// bytes a find walks pass 4 GiB on a large enough input, and a counter that
// wrapped would read as small again and keep the check passing on exactly the
// input it exists to catch. get and set read and write the counter (a local or
// a global).
func emitAddWalk(b []byte, get, set, walk func([]byte) []byte) []byte {
	b = get(b)
	b = walk(b)
	b = append(b, 0xAD, 0x7C) // i64.extend_i32_u; i64.add
	return set(b)
}

// emitSwitchOverBudget pushes 1 when an i64 work counter is past its budget,
// N × dist + slack. The budget is in i64 too: N × dist wraps an i32 on an
// input past 1 GiB, and a wrapped budget trips early or never. walked pushes
// the i64 counter and dist an i32.
func emitSwitchOverBudget(b []byte, walked, dist func([]byte) []byte, n int32) []byte {
	b = walked(b)
	b = dist(b)
	b = append(b, 0xAD, 0x42) // i64.extend_i32_u; i64.const
	b = utils.AppendSLEB128_64(b, int64(n))
	b = append(b, 0x7E, 0x42) // i64.mul; i64.const
	b = utils.AppendSLEB128_64(b, startAnywhereSwitchSlack)
	return append(b, 0x7C, 0x56) // i64.add; i64.gt_u
}

// emitFindSwitchBudget compares the counter with N × (attempt_start - from)
// + slack (emitSwitchOverBudget) and, when it is over, returns the sentinel. resumeNext moves the
// find-from global to attempt_start + 1 first; without it the start-anywhere
// find searches again from `from`, for a body (the literal-anchored ones)
// whose failed candidates do not prove every earlier start matchless.
func emitFindSwitchBudget(b []byte, w, attemptStartLocal byte, n int32, resumeNext bool) []byte {
	b = emitSwitchOverBudget(b, func(b []byte) []byte { return append(b, 0x20, w) },
		func(b []byte) []byte {
			b = append(b, 0x20, attemptStartLocal, 0x23)
			b = utils.AppendULEB128(b, findFromGlobalIdx)
			return append(b, 0x6B) // attempt_start - from
		}, n)
	b = append(b, 0x04, 0x40) // if
	if resumeNext {
		b = append(b, 0x20, attemptStartLocal, 0x41, 0x01, 0x6A)
		b = emitFindFromSetFromStack(b)
	}
	b = append(b, 0x42)
	b = utils.AppendSLEB128(b, startAnywhereSwitchSentinel)
	b = append(b, 0x0F, 0x0B) // return; end if
	return b
}

// emitFindFromSetFromStack appends `global.set find_from` for a value
// already on the stack.
func emitFindFromSetFromStack(b []byte) []byte {
	b = append(b, 0x24)
	return utils.AppendULEB128(b, findFromGlobalIdx)
}

// appendStartAnywhereBodies appends the start-anywhere find's functions in
// funcLayout's order — the two passes, the glue, and a switch's dispatcher —
// and settles the pattern's findFromMode. Both assemblers call it, after
// today's find, so the two cannot lay the slots out differently.
func (p *compiledPattern) appendStartAnywhereBodies(cs []byte, base int) []byte {
	if p.saBT != nil {
		// A switch whose handover is the Backtracking find: its body (the
		// fallback patched in), then the dispatcher.
		if !p.saSwitch || p.saFwdBody != nil {
			panic("compile: a Backtracking handover outside a switch, or beside the start-anywhere find")
		}
		if p.saBT.mode != p.findFromMode {
			panic("compile: start-anywhere switch: today's find and the Backtracking handover read `from` differently")
		}
		cs = appendBTFindParts(cs, p.saBT.fast, *p.saBT, base+p.slotIndex(slotSABT))
		d := buildStartAnywhereDispatchBody(base+p.todayFindOff(), base+p.slotIndex(slotSABT), p.notes.resumeGlobal(), p.twinRouteFor(p.todayFindOff()))
		cs = utils.AppendULEB128(cs, uint32(len(d)))
		return append(cs, d...)
	}
	if p.saFwdBody == nil {
		return cs
	}
	cs = append(cs, p.saFwdBody...)
	cs = append(cs, p.saRevBody...)
	// The glue stores the resume point only when it is the whole find: a
	// switch's dispatcher does it for both bodies.
	var glueResume *uint32
	if !p.saSwitch {
		glueResume = p.notes.resumeGlobal()
	}
	glue, glueMode := buildStartAnywhereFindBody(base+p.slotIndex(slotSAFwd), base+p.slotIndex(slotSARev), glueResume, p.startRule)
	if p.saCtx {
		glue, glueMode = buildStartAnywhereFindBodyCtx(base+p.slotIndex(slotSAFwd), base+p.slotIndex(slotSARevCtx), glueResume, p.startRule)
	}
	if p.saSuffix {
		rev := base + p.slotIndex(slotSARev)
		if p.saCtx {
			rev = base + p.slotIndex(slotSARevCtx)
		}
		glue, glueMode = buildSuffixFindBody(rev, p.saCtx, p.startRule)
	}
	cs = utils.AppendULEB128(cs, uint32(len(glue)))
	cs = append(cs, glue...)
	if !p.saSwitch {
		p.findFromMode = glueMode
		return cs
	}
	// The dispatcher returns whichever body answered, so the two must read
	// `from` the same way — both seed from the find-from global.
	if glueMode != p.findFromMode {
		panic("compile: start-anywhere switch: today's find and the start-anywhere find read `from` differently")
	}
	d := buildStartAnywhereDispatchBody(base+p.todayFindOff(), base+p.slotIndex(slotSAGlue), p.notes.resumeGlobal(), p.twinRouteFor(p.todayFindOff()))
	cs = utils.AppendULEB128(cs, uint32(len(d)))
	return append(cs, d...)
}

// switchNFor is the counter's N: the test override, or defaultSwitchN.
func switchNFor(opts CompileOptions) int32 {
	if opts.StartAnywhereSwitchN > 0 {
		return int32(opts.StartAnywhereSwitchN) //nolint:gosec // a small test knob
	}
	return defaultSwitchN
}

// chooseFindStrategy applies the test overrides, else classifyFind, to a
// pattern whose today's find body has just been decided (p carries the
// literal-anchored artifacts when it is one of those).
func (p *compiledPattern) chooseFindStrategy(pattern resolvedPattern, table *dfaTable, l *dfaLayout,
	lap *litAnchorPoint, mandLit *mandatoryLit, anchored bool, opts CompileOptions,
) (findStrategy, string) {
	switch {
	case opts.TodayFind:
		return findToday, "forced"
	case opts.StartAnywhereFind:
		return findNewSearch, "forced"
	case opts.StartAnywhereSwitchN > 0:
		return findSwitch, "forced"
	}
	parsed, err := syntax.Parse(pattern.src, syntax.Perl)
	if err != nil {
		return findToday, "unparseable"
	}
	stripCaptures(parsed)
	in := findClassInput{
		pattern: pattern,
		parsed:  parsed,
		table:   table,
		l:       l,
		lm:      opts.LikelyMode,
		anchor:  anchored,
		body:    bodyGeneral,
		literal: lap != nil || p.altLitAnchorBranches != nil || mandLit != nil || len(l.prefix) > 0,
	}
	switch {
	case p.litAnchorBackScanBody != nil:
		in.body, in.lap = bodyLitAnchor, lap
	case p.altLitAnchorBranches != nil:
		in.body = bodyAltLitAnchor
	}
	return classifyFind(in)
}

// stampAltLitAnchorBranches rebuilds every branch's backward walker and
// forward verifier to stamp where they stopped, for the switch's counter.
func (p *compiledPattern) stampAltLitAnchorBranches(tableMemIdx int) {
	g := p.backStampP1 - 1
	for i := range p.altLitAnchorBranches {
		br := &p.altLitAnchorBranches[i]
		br.backScanBody = buildLitAnchorBackScanBodyStamped(br.revL, br.revTable, tableMemIdx, true, false, g)
		br.forwardVerifyBody = buildAltLitAnchorForwardVerifyBodyStamped(br.fwdTable, br.fwdL, tableMemIdx, g)
	}
}

// buildSuffixFindBody is the find of a pattern whose every match ends at the
// end of the input (suffixOnlyFind): the backward pass from len, (ptr, len) →
// i64. Its floor is the find-from global, so a negative start is no match at
// or after `from`. ctx names the context pass, (ptr, len, end), over the plain
// one, (ptr, end - 1).
func buildSuffixFindBody(revFuncIdx int, ctx bool, rule startRule) ([]byte, findFromMode) {
	const (
		locPtr = 0
		locLen = 1
	)
	a := newLocalAlloc(2)
	cur := a.ScanCursor()
	locStart := a.I32()
	sl := startAnywhereStartLocals(a, rule)
	var b []byte
	b = a.EmitDecls(b)
	b, mode := emitStartAnywhereSeed(b, cur, rule, sl)
	if ctx {
		b = append(b, 0x20, locPtr, 0x20, locLen, 0x20, locLen)
	} else {
		b = append(b, 0x20, locPtr, 0x20, locLen, 0x41, 0x01, 0x6B) // ptr, len - 1
	}
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(revFuncIdx))                                      //nolint:gosec // a function index
	b = append(b, 0x22, locStart, 0x41, 0x00, 0x48, 0x04, 0x40, 0x42, 0x7F, 0x0F, 0x0B) // < 0: return -1
	b = append(b, 0x20, locStart, 0xAD, 0x42, 0x20, 0x86)                               // i64(start) << 32
	b = append(b, 0x20, locLen, 0xAD, 0x84)                                             // | i64(len)
	b = append(b, 0x0B)
	return b, mode
}

// emitBackRunLoops emits, for each looping state of the backward pass's
// reversed automaton that accepts and leaves its loop on at most
// maxBackRunExits bytes (a dominant state: `[^\n]*` read backward), a RUN
// LOOP that crosses the run without the table: 16 bytes at a time while none
// is an exit — a chunk holding one crosses the bytes above the nearest, found
// from the highest bit of its mask — and byte by byte against the exits where
// fewer than 16 bytes are left above the floor. Every crossed byte keeps the
// state and accepts, so it ends with last = pos + 1, pos at the exit byte (or
// below the floor), which the walk then reads. It is emitted where the walk
// has just accepted at pos and moved to pos − 1, inside `if state == D`.
//
// The walk read such a run at ~31 fuel per byte: a split set member
// `[^\n]*ERROR` over a 100 KB line cost 3.17M of its set's 10.08M (setperf
// greedy-3 late ERROR −30%; over 64 KB of 67-byte lines −53%, of 1,006-byte
// lines −81%). An arrival with no run to cross pays ~27 fuel: lines of bare
// `ERROR` +3.2%. The byte loop is ~16 fuel per byte against the walk's ~31,
// so a run under 16 bytes is cheaper too (15-byte lines −7.9%).
//
// locMask is i32 scratch (the transition's byte local, free here); locChunk a
// v128 local.
func emitBackRunLoops(b []byte, l *dfaLayout, locState, locPtr, locPos, locLast, locMask, locChunk byte) []byte {
	floor := func(b []byte) []byte {
		b = append(b, 0x23)
		return utils.AppendULEB128(b, findFromGlobalIdx)
	}
	n := 0
	for _, d := range l.dominantStates {
		if !d.isMidAccept || d.utf8 || d.selfLoopSet != nil || len(d.exitBytes) == 0 || len(d.exitBytes) > maxBackRunExits {
			continue
		}
		if n++; n > maxForwardBulkSkipStates {
			break
		}
		b = append(b, 0x20, locState, 0x41)
		b = utils.AppendSLEB128(b, d.state)
		b = append(b, 0x46, 0x04, 0x40)                   // if state == D
		b = append(b, 0x02, 0x40, 0x02, 0x40, 0x03, 0x40) // block $out; block $tail; loop $simd
		b = append(b, 0x20, locPos, 0x41, 0x0F, 0x6B)
		b = floor(b)
		b = append(b, 0x48, 0x0D, 0x01) // pos − 15 < floor: br_if $tail
		b = append(b, 0x20, locPtr, 0x20, locPos, 0x6A, 0x41, 0x0F, 0x6B)
		b = append(b, 0xFD, 0x00, 0x00, 0x00) // v128.load input[pos−15 … pos]
		for i, e := range d.exitBytes {
			if i == 0 {
				if len(d.exitBytes) > 1 {
					b = append(b, 0x22, locChunk) // local.tee: the other exits test it too
				}
			} else {
				b = append(b, 0x20, locChunk)
			}
			b = append(b, 0x41)
			b = utils.AppendSLEB128(b, int32(e))
			b = append(b, 0xFD, 0x0F, 0xFD, 0x23) // i8x16.splat; i8x16.eq
			if i > 0 {
				b = append(b, 0xFD, 0x50) // v128.or
			}
		}
		b = append(b, 0xFD, 0x64, 0x22, locMask, 0x04, 0x40) // i8x16.bitmask; tee; if an exit
		// The nearest exit is the highest lane: pos − 15 + (31 − clz(mask)).
		b = append(b, 0x20, locPos, 0x41, 0x10, 0x6A, 0x20, locMask, 0x67, 0x6B, 0x21, locPos)
		b = append(b, 0x0C, 0x03, 0x0B)                             // br $out; end if
		b = append(b, 0x20, locPos, 0x41, 0x10, 0x6B, 0x21, locPos) // pos −= 16
		b = append(b, 0x0C, 0x00, 0x0B, 0x0B)                       // br $simd; end loop; end $tail
		b = append(b, 0x03, 0x40)                                   // loop $byte
		b = append(b, 0x20, locPos)
		b = floor(b)
		b = append(b, 0x48, 0x0D, 0x01) // pos < floor: br_if $out
		b = append(b, 0x20, locPtr, 0x20, locPos, 0x6A)
		b = appendInputLoad8u(b)
		b = append(b, 0x21, locMask)
		for _, e := range d.exitBytes {
			b = append(b, 0x20, locMask, 0x41)
			b = utils.AppendSLEB128(b, int32(e))
			b = append(b, 0x46, 0x0D, 0x01) // an exit: br_if $out
		}
		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6B, 0x21, locPos)  // pos−−
		b = append(b, 0x0C, 0x00, 0x0B, 0x0B)                        // br $byte; end loop; end $out
		b = append(b, 0x20, locPos, 0x41, 0x01, 0x6A, 0x21, locLast) // last = pos + 1
		b = append(b, 0x0B)                                          // end if
	}
	return b
}

// maxBackRunExits is the most exit bytes a backward run loop tests: each is
// a compare per 16-byte chunk and per byte of the tail.
const maxBackRunExits = 4
