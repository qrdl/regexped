package fuzz

// FuzzLongInput: a differential fuzzer whose patterns and inputs are BUILT, not
// mutated. The byte-mutating targets (FuzzCorrectness and friends) never found
// the bugs that live in the SIMD skips — two looping states that can end a
// match, a \b / \B tail after a Teddy tier, a \B inside a prefer-match run, the
// last iteration of a captured counted repeat — because those need a realistic
// pattern shape AND an input that keeps matching it for 16+ bytes, which a
// mutated byte string practically never is. Here a small grammar draws the
// pattern (negated classes, \w, \s, \b, \B, line anchors, counted and lazy
// repeats, groups, alternation) and most inputs are WITNESSES: random walks of
// the pattern itself, an unbounded repeat taking 14-43 iterations and often the
// same one each time, mixed with runs over the pattern's own bytes. With only
// runs over the alphabet a prototype found nothing in 512 patterns; with
// witnesses it found ~2.7 failing patterns a minute on a tree with those bugs.
//
// Go's fuzz engine supplies only the generator's seed and the mode, so a
// failure replays from its seed, and every routine `go test` re-checks the seeds
// below. Each pattern is checked under all three hints, in byte mode or (uni)
// Unicode mode: the find drive as a stub runs it, finds from random positions,
// the anchored match, and for a pattern with captures the groups drive and
// groups from random positions — against Go throughout.
//
//	make -C tools/fuzz fuzz-long-input                 # 5 minutes
//	make -C tools/fuzz fuzz-long-input FUZZTIME=8h

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/searchblock"
)

// longGen draws patterns and inputs from one seeded source. byteMode (byte
// mode only): patterns may name runes 0x80-0xFF, which mean those bytes under
// `byte_mode: true`, and inputs may hold them.
type longGen struct {
	r        *rand.Rand
	uni      bool
	byteMode bool
}

var (
	longLits = []string{"a", "b", "c", "x", "z", " ", `\n`, "@", "=", ",", `\.`, "k", "ey", "ab",
		"://", "abc", "key", `(?i:ab)`, `(?i:key)`}
	longClasses = []string{`[a-c]`, `[^ ]`, `[^\n]`, `[^,]`, `\w`, `\d`, `\s`, `.`, `[a-z]`, `[^ab]`,
		`[^a]`, `[ab]`, `[^@]`, `\W`, `[a-z0-9]`, `[^ \n]`}
	longAsserts = []string{`\b`, `\B`, `^`, `$`, `(?m:^)`, `(?m:$)`}

	// The Unicode leg's additions: multi-byte literals and classes, and the
	// non-ASCII members of ASCII letters' fold orbits as (?i) literals.
	longUniLits = []string{"é", "ж", "日", "ß", "α", `(?i:ſ)`, "(?i:\u212A)", `(?i:k)`, `(?i:s)`, `(?i:ж)`,
		"жж", "日本", `(?i:жа)`}
	longUniClasses = []string{`[а-я]`, `\pL`, `[^ж]`, `[α-ω]`, `\p{Cyrillic}`, `[é-ü]`, `[^a-zа-я]`}
	longUniAlpha   = []rune("éжЖ日ßſ\u212AkKsSα")

	// The byte_mode leg's additions: runes 0x80-0xFF, which mean bytes.
	longByteLits    = []string{`\xe9`, `\xc9`, `\xff`, `\x80`, `(?i:\xe9)`, `caf\xe9`}
	longByteClasses = []string{`[\x80-\xff]`, `[^\x80-\xbf]`, `[\xe0-\xef]`, `[a\xe9]`}
	longByteAlpha   = []rune{0x80, 0xbf, 0xc9, 0xe0, 0xe9, 0xff}
)

// top is the highest rune a pattern or an input of g may hold.
func (g longGen) top() rune {
	switch {
	case g.uni:
		return unicode.MaxRune
	case g.byteMode:
		return 0xFF
	}
	return 0x7F
}

func (g longGen) pick(v []string) string { return v[g.r.Intn(len(v))] }

func (g longGen) atom(d int) string {
	n := g.r.Intn(100)
	switch {
	case n < 30:
		if g.uni && g.r.Intn(3) == 0 {
			return g.pick(longUniLits)
		}
		if g.byteMode && g.r.Intn(3) == 0 {
			return g.pick(longByteLits)
		}
		return g.pick(longLits)
	case n < 65:
		if g.uni && g.r.Intn(3) == 0 {
			return g.pick(longUniClasses)
		}
		if g.byteMode && g.r.Intn(3) == 0 {
			return g.pick(longByteClasses)
		}
		return g.pick(longClasses)
	case n < 72:
		return g.pick(longAsserts)
	case d > 0 && n < 86:
		capture := ""
		if g.r.Intn(2) == 0 {
			capture = "?:"
		}
		return "(" + capture + g.alt(d-1) + ")"
	default:
		return g.pick(longClasses)
	}
}

func (g longGen) quant(s string) string {
	for _, a := range longAsserts {
		if s == a {
			return s
		}
	}
	n := g.r.Intn(100)
	q := ""
	switch {
	case n < 45:
		return s
	case n < 60:
		q = "*"
	case n < 75:
		q = "+"
	case n < 83:
		q = "?"
	default:
		a := g.r.Intn(4)
		b := a + g.r.Intn(5)
		if g.r.Intn(4) == 0 {
			q = fmt.Sprintf("{%d,}", a)
		} else {
			q = fmt.Sprintf("{%d,%d}", a, b)
		}
	}
	if g.r.Intn(6) == 0 {
		q += "?"
	}
	return s + q
}

func (g longGen) seq(d int) string {
	var b strings.Builder
	for n := 1 + g.r.Intn(4); n > 0; n-- {
		b.WriteString(g.quant(g.atom(d)))
	}
	return b.String()
}

func (g longGen) alt(d int) string {
	s := g.seq(d)
	for g.r.Intn(4) == 0 {
		s += "|" + g.seq(d)
	}
	return s
}

// alphabet is the characters that can matter for pat plus boundary ones.
func (g longGen) alphabet(re *syntax.Regexp) []rune {
	set := map[rune]bool{}
	var walk func(*syntax.Regexp)
	walk = func(re *syntax.Regexp) {
		if re.Op == syntax.OpLiteral {
			for _, r := range re.Rune {
				set[r] = true
			}
		}
		for _, s := range re.Sub {
			walk(s)
		}
	}
	walk(re)
	for _, c := range " \n@=,.aAbz09_-" {
		set[c] = true
	}
	if g.uni {
		for _, c := range longUniAlpha {
			set[c] = true
		}
	}
	if g.byteMode {
		for _, c := range longByteAlpha {
			set[c] = true
		}
	}
	var out []rune
	for c := range set {
		if c > g.top() {
			continue
		}
		out = append(out, c)
	}
	// Map order is random: sort so a seed replays the same input.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// classRunes is what a witness may write for a class: the alphabet's members
// first, else the low end of each range.
func (g longGen) classRunes(re *syntax.Regexp, alpha []rune) []rune {
	in := func(c rune) bool {
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if c >= re.Rune[i] && c <= re.Rune[i+1] {
				return true
			}
		}
		return false
	}
	var pref []rune
	for _, c := range alpha {
		if in(c) {
			pref = append(pref, c)
		}
	}
	if len(pref) > 0 && g.r.Intn(3) != 0 {
		return pref
	}
	var lows []rune
	for i := 0; i+1 < len(re.Rune); i += 2 {
		lo := re.Rune[i]
		if (lo < 0x7F || lo <= g.top() && g.top() > 0x7F) && utf8.ValidRune(lo) && lo != 0 {
			lows = append(lows, lo)
		}
	}
	if len(lows) == 0 {
		return pref
	}
	return lows
}

// witness writes a string re (mostly) matches, with long runs so the SIMD
// skips engage.
func (g longGen) witness(re *syntax.Regexp, b *strings.Builder, alpha []rune) {
	if b.Len() > 400 {
		return
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && g.r.Intn(2) == 0 {
				if f := unicode.SimpleFold(r); f <= g.top() {
					r = f
				}
			}
			if r <= g.top() {
				b.WriteRune(r)
			}
		}
	case syntax.OpCharClass:
		if c := g.classRunes(re, alpha); len(c) > 0 {
			b.WriteRune(c[g.r.Intn(len(c))])
		}
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		b.WriteRune(alpha[g.r.Intn(len(alpha))])
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := re.Min, re.Max
		switch re.Op {
		case syntax.OpStar:
			lo, hi = 0, -1
		case syntax.OpPlus:
			lo, hi = 1, -1
		case syntax.OpQuest:
			lo, hi = 0, 1
		}
		n := lo
		switch {
		case hi < 0 && g.r.Intn(3) == 0:
			n = lo + g.r.Intn(3)
		case hi < 0:
			n = lo + 14 + g.r.Intn(30)
		case hi > lo:
			n = lo + g.r.Intn(hi-lo+1)
		}
		if g.r.Intn(2) == 0 { // the same iteration n times: a run
			var one strings.Builder
			g.witness(re.Sub[0], &one, alpha)
			for i := 0; i < n; i++ {
				b.WriteString(one.String())
			}
		} else {
			for i := 0; i < n; i++ {
				g.witness(re.Sub[0], b, alpha)
			}
		}
	case syntax.OpConcat:
		for _, s := range re.Sub {
			g.witness(s, b, alpha)
		}
	case syntax.OpAlternate:
		g.witness(re.Sub[g.r.Intn(len(re.Sub))], b, alpha)
	case syntax.OpCapture:
		g.witness(re.Sub[0], b, alpha)
	}
}

// input is 17-250 bytes: witnesses mixed with runs (witness), or runs over
// the alphabet alone.
func (g longGen) input(re *syntax.Regexp, alpha []rune, witness bool) string {
	n := 17 + g.r.Intn(184)
	var b strings.Builder
	for b.Len() < n {
		if witness && g.r.Intn(2) == 0 {
			g.witness(re, &b, alpha)
			continue
		}
		c := alpha[g.r.Intn(len(alpha))]
		k := 1
		switch g.r.Intn(4) {
		case 0:
			k = 1 + g.r.Intn(40)
		case 1:
			k = 1 + g.r.Intn(4)
		}
		for ; k > 0; k-- {
			b.WriteRune(c)
		}
	}
	s := b.String()
	for len(s) > 250 { // cut at a character boundary
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// longInstance is one instantiated module, a fresh search block per drive.
type longInstance struct {
	t     *testing.T
	store *wasmtime.Store
	inst  *wasmtime.Instance
	mem   *wasmtime.Memory
	sr    *searchRegion
	input string
}

// newLongInstance instantiates mod, built once per compile: a 1.4 MB Unicode
// module costs about a second to build, which per input put one fuzz call past
// the worker's 10 s deadline.
func newLongInstance(t *testing.T, mod *wasmtime.Module, sizes []searchblock.Size, input string) (*longInstance, func()) {
	t.Helper()
	engine, _ := sharedEngine()
	store := wasmtime.NewStore(engine)
	store.SetEpochDeadline(1)
	release := func() { store.Close() }
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{})
	if err != nil {
		release()
		t.Fatalf("instantiate: %v", err)
	}
	memExp := inst.GetExport(store, "memory")
	if memExp == nil || memExp.Memory() == nil {
		release()
		t.Fatal("module has no exported memory")
	}
	mem := memExp.Memory()
	copy(mem.UnsafeData(store)[pathsInputBase:], input)
	sr, err := newSearchRegion(store, inst, mem, len(input), sizes, searchblock.Fresh)
	if err != nil {
		release()
		t.Fatalf("search region: %v", err)
	}
	if sr == nil { // no block: the Backtracking scratch above everything the module holds
		if err := setScratchBase(store, inst, int32(mem.DataSize(store))); err != nil {
			release()
			t.Fatalf("scratch base: %v", err)
		}
	}
	return &longInstance{t: t, store: store, inst: inst, mem: mem, sr: sr, input: input}, release
}

// longCompile compiles pat's export through the package's compile cache, so
// a fuzz run's Unicode inputs are bounded by its deadlines (an over-long
// compile is errCompileTooSlow, and the input is skipped).
func longCompile(e config.PatternEntry, export, pat string, opts compile.CompileOptions) ([]byte, []searchblock.Size, error) {
	key := fmt.Sprintf("long\x00%d\x00%d\x00%v\x00%s\x00%s", opts.LikelyMode, opts.GroupsWay, opts.Unicode, export, pat)
	return cachedCompileSized(key, compileJob{Kind: jobSized, Entries: []config.PatternEntry{e}, Base: pathsTableBase,
		Opts: toJobOpts(opts), Export: export})
}

// longModule is w built once for a whole leg's inputs — the module the
// compile cache already warmed when there is one; done releases a module
// built here.
func longModule(t *testing.T, w []byte) (*wasmtime.Module, func()) {
	t.Helper()
	if mod := warmedModule(w); mod != nil {
		return mod, func() {}
	}
	engine, _ := sharedEngine()
	mod, err := wasmtime.NewModule(engine, w)
	if err != nil {
		t.Fatalf("module: %v", err)
	}
	return mod, mod.Close
}

// longBigModule is the module size past which a pattern is checked in neutral
// only: such a pattern's compiles run a second or two each, and six of them
// (three hints, find and groups) were most of a fuzz call's 10 s.
const longBigModule = 256 << 10

func (l *longInstance) begin() {
	if err := l.sr.begin(l.store); err != nil {
		l.t.Fatalf("search block: %v", err)
	}
}

// call runs fn with args, mapping a watchdog interrupt to hang.
func (l *longInstance) call(fn string, args ...interface{}) (interface{}, bool) {
	f := l.inst.GetFunc(l.store, fn)
	if f == nil {
		l.t.Fatalf("module has no %s export", fn)
	}
	l.sr.before(l.store)
	_, wd := sharedEngine()
	wd.Arm(l.store)
	r, err := f.Call(l.store, args...)
	wd.Disarm()
	if err != nil {
		if isTimeout(err) {
			return nil, true
		}
		l.t.Fatalf("%s: %v", fn, err)
	}
	return r, false
}

// find is one find call from from: the span, found, and a state for a hang or
// a Backtracking overflow.
func (l *longInstance) find(from int) ([]int, findState) {
	r, hang := l.call("find", pathsInputBase, int32(len(l.input)), int32(from))
	if hang {
		return nil, findHang
	}
	switch v := r.(int64); v {
	case abi.BTStackOverflow:
		return nil, findOverflow
	case abi.NoMatch:
		return nil, findNone
	default:
		if err := l.sr.after(l.store); err != nil {
			l.t.Fatalf("search block: %v", err)
		}
		return []int{int(uint32(v >> 32)), int(uint32(v))}, findMatch
	}
}

// groups is one groups call from from, the slots pre-filled with -1 as every
// stub does.
func (l *longInstance) groups(from, slots int) ([]int, findState) {
	buf := l.mem.UnsafeData(l.store)
	for i := 0; i < slots; i++ {
		binary.LittleEndian.PutUint32(buf[int(pathsOutBase)+4*i:], 0xFFFFFFFF)
	}
	r, hang := l.call("groups", pathsInputBase, int32(len(l.input)), pathsOutBase, int32(from))
	if hang {
		return nil, findHang
	}
	v := r.(int32)
	if int64(v) == abi.BTStackOverflow {
		return nil, findOverflow
	}
	if v < 0 {
		return nil, findNone
	}
	if err := l.sr.after(l.store); err != nil {
		l.t.Fatalf("search block: %v", err)
	}
	buf = l.mem.UnsafeData(l.store)
	out := make([]int, slots)
	for i := range out {
		out[i] = int(int32(binary.LittleEndian.Uint32(buf[int(pathsOutBase)+4*i:])))
	}
	return out, findMatch
}

// longDrive runs next the way a stub iterates: from the end of each match, one
// past an empty one, an empty match beginning where the previous one ended
// not reported. overflow reports a Backtracking -2, after which the drive's
// answer is unknown.
func longDrive(n int, next func(int) ([]int, findState)) (got [][]int, hang, overflow bool) {
	prevEnd := -1
	for pos := 0; pos <= n; {
		m, st := next(pos)
		switch st {
		case findHang:
			return got, true, false
		case findOverflow:
			return got, false, true
		case findNone:
			return got, false, false
		}
		if m[0] != m[1] || m[0] != prevEnd {
			got = append(got, m)
			prevEnd = m[1]
		}
		if m[1] > m[0] {
			pos = m[1]
		} else {
			pos = m[0] + 1
		}
	}
	return got, false, false
}

func FuzzLongInput(f *testing.F) {
	for _, seed := range []int64{1, 11, 21, 33, 44, 55} {
		f.Add(seed, false)
		f.Add(seed, true)
	}
	// Byte-mode seeds that failed before the double SIMD skip, the Teddy
	// tiers' boundary accepts, the prefer-match \B skip and the TDFA's
	// priority order were fixed: `[ab]+\B`, `c\W.*\B`, `[^,]{0,3}[a-c]+[^ab]*|[^@]*`
	// and three more, each now a standing regression.
	for _, seed := range []int64{1109, 1253, 1859, 1917, 1949, 2098} {
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, seed int64, uni bool) {
		// The run's mode, so a fuzz run's Unicode inputs get the package's
		// compile deadlines (cachedCompileSized, beginFuzzInput): a lowered
		// class can make one compile run for seconds, and an input past the
		// worker's 10 s is reported as a hang.
		defer func(v bool) { *unicodeMode = v }(*unicodeMode)
		*unicodeMode = uni
		beginFuzzInput()
		g := longGen{r: rand.New(rand.NewSource(seed)), uni: uni}
		pat := g.alt(2)
		if len(pat) > 60 {
			t.Skip()
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Skip()
		}
		parsed, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			t.Skip()
		}
		if prog, err := syntax.Compile(parsed.Simplify()); err != nil || len(prog.Inst) > maxNFAInsts() {
			t.Skip()
		}
		alpha := g.alphabet(parsed)
		ins := make([]string, 6)
		for i := range ins {
			ins[i] = g.input(parsed, alpha, i%3 != 0)
		}
		whole := regexp.MustCompile(`\A(?:` + pat + `)\z`)
		ncap := re.NumSubexp() + 1
		modes := []compile.LikelyMode{compile.LikelyNeutral, compile.LikelyMatch, compile.LikelyNoMatch}
		for i := 0; i < len(modes); i++ {
			lm := modes[i]
			opts := compile.CompileOptions{LikelyMode: lm, Unicode: uni, ForceByteMode: !uni}
			fail := func(kind, in string, from int, got, want interface{}) {
				t.Errorf("%s, mode %v, unicode=%v, seed %d\n  pattern %q\n  input   %q\n  from    %d\n  got     %v\n  want    %v",
					kind, lm, uni, seed, pat, in, from, got, want)
			}
			entry := config.PatternEntry{Regexp: pat, FindFunc: "find", MatchFunc: "match"}
			w, sizes, err := longCompile(entry, "find", pat, opts)
			if err != nil {
				t.Skip()
			}
			if len(w) > longBigModule {
				modes = modes[:1]
			}
			mod, done := longModule(t, w)
			for _, in := range ins {
				longCheckFind(t, mod, sizes, re, whole, pat, in, g, fail)
			}
			done()
			if ncap == 1 {
				continue
			}
			// Every way a groups export fills its groups: each forced once,
			// the compiler's own choice under the hints.
			ways := groupsWays[:1]
			if i == 0 {
				ways = groupsWays[1:]
			}
			for _, gw := range ways {
				opts.GroupsWay = gw.way
				entry = config.PatternEntry{Regexp: pat, GroupsFunc: "groups"}
				w, sizes, err = longCompile(entry, "groups", pat, opts)
				if err != nil {
					break // e.g. no group can take part in a match
				}
				mod, done = longModule(t, w)
				for _, in := range ins {
					longCheckGroups(t, mod, sizes, re, pat, in, ncap, g, func(kind, in string, from int, got, want interface{}) {
						fail(gw.name+" "+kind, in, from, got, want)
					})
				}
				done()
			}
		}
	})
}

// longFromProbe is Go's first match of pat at or after byte from of in (from
// on a character boundary): the WHOLE input, so the bytes before from are the
// match's left context.
func longFromProbe(pat, in string, from int) []int {
	k := utf8.RuneCountInString(in[:from])
	// Go takes a repeat count up to 1,000.
	skip := strings.Repeat(".{1000}", k/1000) + fmt.Sprintf(".{%d}", k%1000)
	m := regexp.MustCompile(fmt.Sprintf(`\A(?s:%s.*?)(%s)`, skip, pat)).FindStringSubmatchIndex(in)
	if m == nil {
		return nil
	}
	return m[2:]
}

// longFrom picks a character boundary of in.
func longFrom(g longGen, in string) int {
	from := g.r.Intn(len(in) + 1)
	for from < len(in) && !utf8.RuneStart(in[from]) {
		from++
	}
	return from
}

func longCheckFind(t *testing.T, mod *wasmtime.Module, sizes []searchblock.Size, re, whole *regexp.Regexp, pat, in string, g longGen,
	fail func(string, string, int, interface{}, interface{})) {
	l, release := newLongInstance(t, mod, sizes, in)
	defer release()
	l.begin()
	got, hang, overflow := longDrive(len(in), l.find)
	if hang {
		fail("find drive: watchdog", in, 0, got, nil)
	} else if !overflow {
		want := re.FindAllStringIndex(in, -1)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			fail("find drive", in, 0, got, want)
		}
	}
	for k := 0; k < 6; k++ {
		from := longFrom(g, in)
		l.begin()
		m, st := l.find(from)
		if st == findHang {
			fail("find from: watchdog", in, from, nil, nil)
			continue
		}
		if st == findOverflow {
			continue
		}
		want := longFromProbe(pat, in, from)
		if want != nil {
			want = want[:2]
		}
		if fmt.Sprint(m) != fmt.Sprint(want) {
			fail("find from", in, from, m, want)
		}
	}
	r, hang := l.call("match", pathsInputBase, int32(len(in)))
	if hang {
		fail("match: watchdog", in, 0, nil, nil)
		return
	}
	got32, want := r.(int32), int32(-1)
	if whole.MatchString(in) {
		want = int32(len(in))
	}
	if int64(got32) != abi.BTStackOverflow && got32 != want {
		fail("match", in, 0, got32, want)
	}
}

func longCheckGroups(t *testing.T, mod *wasmtime.Module, sizes []searchblock.Size, re *regexp.Regexp, pat, in string, ncap int, g longGen,
	fail func(string, string, int, interface{}, interface{})) {
	l, release := newLongInstance(t, mod, sizes, in)
	defer release()
	l.begin()
	got, hang, overflow := longDrive(len(in), func(p int) ([]int, findState) { return l.groups(p, 2*ncap) })
	if hang {
		fail("groups drive: watchdog", in, 0, got, nil)
	} else if !overflow {
		want := re.FindAllStringSubmatchIndex(in, -1)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			fail("groups drive", in, 0, got, want)
		}
	}
	for k := 0; k < 6; k++ {
		from := longFrom(g, in)
		l.begin()
		m, st := l.groups(from, 2*ncap)
		if st == findHang {
			fail("groups from: watchdog", in, from, nil, nil)
			continue
		}
		if st == findOverflow {
			continue
		}
		if want := longFromProbe(pat, in, from); fmt.Sprint(m) != fmt.Sprint(want) {
			fail("groups from", in, from, m, want)
		}
	}
}

// groupsWaysCases are patterns in the shapes a groups export is chosen a way
// for (compile/whole_groups.go): words every match holds, near and far into it;
// loops left on common bytes and on rare ones; a match whose end is known a
// byte later, at the text's end, or any distance on; and pieces of text each
// matches in, spread over long and short texts.
var groupsWaysCases = []struct {
	pat     string
	unicode bool
	pieces  []string
}{
	{pat: `(?m)^([0-9-]+)T[0-9:]+Z [a-z0-9-]+ (ERROR|WARN) \[([a-z]+)\]`, pieces: []string{"\n2026-01-02T10:11:12Z web-1 ERROR [db]", " ERROR ", "\n2026-01-02T10:1"}},
	{pat: `(GET|POST|PUT|DELETE) (/[^ ]*) status=([0-9]{3}) took ([0-9]+)ms`, pieces: []string{"GET /a/b status=200 took 15ms", "GET ", "took 3ms"}},
	{pat: `(\w+)=(\w+)`, pieces: []string{"key=value", "=", "a_long_name_of_a_key=1"}},
	{pat: `\b(\w+)=(\w+)\b`, pieces: []string{"key=value", "=", "a_long_name_of_a_key=1"}},
	{pat: `(\w+)@(\w+)\.com`, pieces: []string{"joe@example.com", "joe@example.org", "@"}},
	{pat: `(.+?)=(.*?) `, pieces: []string{"k=v ", "=", "\n"}},
	{pat: `(\S+)\s+(\S+)`, pieces: []string{"\n", "  ", "word"}},
	{pat: `"([^"]*)": "([^"]*)"`, pieces: []string{`"name": "a longer value than sixteen bytes"`, `"`, `": "`}},
	{pat: `(?m)^([^,\n]*),([^,\n]*),([^\n]*)$`, pieces: []string{"\na,b,c and more of the line, to its end\n", ",", "\n"}},
	{pat: `(https?)://([^/\s]+)(/[^\s?]*)?(\?[^\s]*)?`, pieces: []string{"https://example.com/a/b?c=d", "http://x", "://", "http"}},
	{pat: `(\d{2}):(\d{2})`, pieces: []string{"10:11:12", ":", "1:2", "10:1"}},
	{pat: `(\w{1,8})://(\w+)`, pieces: []string{"ftp://host", "://", "averylongscheme://host"}},
	{pat: `(\d+)ms|(\d+)ns took`, pieces: []string{"15ms", "20ns took", "ms", "ns took", "20ns"}},
	{pat: `(\w+)\.(\w+)$`, pieces: []string{"a.b", ".", "a.b\n"}},
	{pat: `\A(\w+)[ =](\w+)`, pieces: []string{"a=b", " "}},
	{pat: `^(\w+)=(\w+)$`, pieces: []string{"a=b", "x"}},
	{pat: `(a*b)|(a)`, pieces: []string{"aaaaaaaaaaaaaaaaaaaaaaaa", "b", "aab"}},
	{pat: `(a|ab)(c|bcd)(d*)`, pieces: []string{"abcd", "acd", "abc"}},
	{pat: `(?:(a+)|(b+))*(c)?`, pieces: []string{"aabbac", "ba", "c"}},
	{pat: `(\d+)\B(\w*?)x`, pieces: []string{"12ax", "9x", "123"}},
	{pat: `([A-Z])([a-z]{2,8})`, pieces: []string{"Word", "A", "Aa"}},
	{pat: `(x)((?s:.)*)`, pieces: []string{"x", "é\xff"}},
	{pat: `(\pL+)=([^\n]+)`, unicode: true, pieces: []string{"ключ=значение из многих букв", "=", "имя", "\n"}},
	{pat: `([α-ω]+)\s(\d+)`, unicode: true, pieces: []string{"αβγδεζηθικλμνξοπρστυ 12", "α ", "\xce"}},
	{pat: `<([^>\x{FFFD}]+)>(x)?`, unicode: true, pieces: []string{"<текст внутри скобок>x", "<", ">", "<\xff>"}},
	{pat: `(?i)(straße)\b(.?)`, unicode: true, pieces: []string{"STRAßE", "straßen", "Straße."}},
	{pat: `\b(.)(\w*?)(é|$)`, unicode: true, pieces: []string{"abcé", "é", " "}},
	// An empty match that holds between two bytes of a character: no search
	// begins there.
	{pat: `(\B|b)x?`, unicode: true, pieces: []string{"я", "€", "😀b", "bx"}},
	// A run of letters that ends on one, its state then told by its kind.
	{pat: `([^@])[^é]*\B`, unicode: true, pieces: []string{"яяяяяяяяяяяяяяяяяяяя", "привет", "é", "@"}},
}

// TestGroupsWaysMatchGo: a groups export answers as Go does by every way it can
// fill its groups, under every hint, over texts of 0 bytes to a few thousand —
// driven to the end, and searched from positions inside the text — as a
// standalone module, and as an embedded one whose text begins at the host
// memory's first byte or ends at its last, where a read outside the text and
// the memory traps.
func TestGroupsWaysMatchGo(t *testing.T) {
	filler := []string{" ", "a", "word ", "1", "-", "some text that no pattern looks for ", "\n", ".", "é", "0123456789abcdefghij", ","}
	reached := map[string]map[compile.GroupsWay]bool{}
	for ci, c := range groupsWaysCases {
		re := regexp.MustCompile(c.pat)
		ncap := re.NumSubexp() + 1
		r := rand.New(rand.NewSource(int64(ci)))
		text := func(n int) string {
			var b strings.Builder
			for b.Len() < n {
				if r.Intn(4) == 0 {
					b.WriteString(c.pieces[r.Intn(len(c.pieces))])
				} else {
					b.WriteString(filler[r.Intn(len(filler))])
				}
			}
			if !c.unicode { // a byte per character, as Go reads it
				return strings.Map(func(r rune) rune {
					if r >= 0x80 {
						return '~'
					}
					return r
				}, b.String())
			}
			return b.String()
		}
		texts := []string{"", c.pieces[0], strings.Repeat(" ", 40) + c.pieces[0], c.pieces[0] + strings.Repeat(".", 40), strings.Repeat("nothing here ", 60)}
		for _, n := range []int{1, 5, 9, 15, 16, 17, 33, 64, 64, 256, 700, 3000} {
			texts = append(texts, text(n))
		}
		for i := range texts {
			if !c.unicode {
				texts[i] = strings.ToValidUTF8(strings.ReplaceAll(texts[i], "é", "~"), "~")
			}
		}
		for _, gw := range groupsWays {
			for _, lm := range []compile.LikelyMode{compile.LikelyNeutral, compile.LikelyMatch, compile.LikelyNoMatch} {
				rep := &compile.Reporter{}
				opts := compile.CompileOptions{Unicode: c.unicode, ForceByteMode: !c.unicode, GroupsWay: gw.way, LikelyMode: lm, Report: rep}
				entry := []config.PatternEntry{{Regexp: c.pat, GroupsFunc: "groups"}}
				w, _, sizes, err := compile.CompileWithSearchSizes(entry, pathsTableBase, true, 0, opts)
				if err != nil {
					t.Fatalf("%q by %s: %v", c.pat, gw.name, err)
				}
				if reached[gw.name] == nil {
					reached[gw.name] = map[compile.GroupsWay]bool{}
				}
				way := rep.Patterns[0].GroupsWay
				reached[gw.name][way] = true
				mod, done := longModule(t, w)
				opts.Report = nil
				ew, _, err := compile.Compile(entry, 0, false, opts)
				if err != nil {
					t.Fatalf("%q by %s, embedded: %v", c.pat, gw.name, err)
				}
				emod, edone := longModule(t, ew)
				fail := func(kind, in string, from int, got, want interface{}) {
					t.Errorf("%s by %s, mode %v: pattern %q, text %q, from %d\n  got  %v\n  want %v", kind, gw.name, lm, c.pat, in, from, got, want)
				}
				for _, in := range texts {
					longCheckGroups(t, mod, searchblock.Of(sizes["groups"]), re, c.pat, in, ncap, longGen{r: r, uni: c.unicode}, fail)
					want := re.FindAllStringSubmatchIndex(in, -1)
					// A find reads a little past its text's end, so only the way
					// with no find is run over a text that ends the memory.
					ends := []bool{false}
					if way == compile.GroupsWayOneRead {
						ends = append(ends, true)
					}
					for _, atEnd := range ends {
						if got := groupsEmbedded(t, emod, fmt.Sprintf("%q by %s, mode %v", c.pat, gw.name, lm), in, 2*ncap, atEnd); fmt.Sprint(got) != fmt.Sprint(want) {
							fail(fmt.Sprintf("embedded groups drive, text at the memory's end %v", atEnd), in, 0, got, want)
						}
					}
				}
				done()
				edone()
			}
		}
	}
	for name, ways := range map[string][]compile.GroupsWay{
		"auto":    {compile.GroupsWayOneRead, compile.GroupsWayJump},
		"engines": {compile.GroupsWayAuto}, "one-read": {compile.GroupsWayOneRead}, "jump": {compile.GroupsWayJump},
	} {
		for _, w := range ways {
			if !reached[name][w] {
				t.Errorf("no pattern asked for way %s took way %d", name, w)
			}
		}
	}
}

// groupsEmbedded drives an embedded module's groups over text to its end, with
// no search block. The host's memory is as small as it can be: the text begins
// at its first byte, or ends at its last with the groups' slots at the first.
func groupsEmbedded(t *testing.T, mod *wasmtime.Module, what, text string, slots int, atEnd bool) [][]int {
	t.Helper()
	engine, _ := sharedEngine()
	store := wasmtime.NewStore(engine)
	defer store.Close()
	store.SetEpochDeadline(1)
	mt, err := wasmtime.NewMemoryType(1, false, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	host, err := wasmtime.NewMemory(store, mt)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := wasmtime.NewInstance(store, mod, []wasmtime.AsExtern{host})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	ptr, out := 0, 65536-4*slots
	if atEnd {
		ptr, out = 65536-len(text), 0
	}
	copy(host.UnsafeData(store)[ptr:], text)
	fn := inst.GetFunc(store, "groups")
	got, hang, overflow := longDrive(len(text), func(p int) ([]int, findState) {
		v, err := fn.Call(store, int32(ptr), int32(len(text)), int32(out), int32(p))
		if err != nil {
			t.Fatalf("%s: groups over %q from %d of %d: %v", what, text, p, len(text), err)
		}
		if v.(int32) < 0 {
			return nil, findNone
		}
		m := make([]int, slots)
		for i := range m {
			m[i] = int(int32(binary.LittleEndian.Uint32(host.UnsafeData(store)[out+4*i:])))
		}
		return m, findMatch
	})
	if hang || overflow {
		t.Fatalf("%s: groups over %q did not end", what, text)
	}
	return got
}
