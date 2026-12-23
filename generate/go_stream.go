package generate

// The Go stub of a STREAMING entry (A4): a stream value per streaming export
// — `<f>() (*<f>Stream, error)`, then Push, Step, Finish, Rebase (positions
// only) and Close, mandatory — over the two module ABI shapes
// (compile/stream_emit.go, compile/stream_find_emit.go, compile/stream_set_*.go).
//
// The stub holds all of a stream's memory (Part F): the state block A and the
// answer area B are fixed-size arrays inside the stream, a heap object whose
// address the garbage collector never moves; a `find` stream's input buffer I
// and notes buffer N are slices (Go has no realloc: growing is a new slice and
// a copy). The allocator failing is the program's crash, as Go cannot recover
// from it; with max_memory set, a take past it is ErrOutOfMemory. Close() gives
// the stream's bytes back to the count at once (F18).

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// goStreamShared is what every Go stream shares: Step, the kinds, the stream
// errors.
func goStreamShared(cfg config.BuildConfig) string {
	ns := func(n string) string { return namespaced(cfg, n) }
	// The overlapping set find stream's own error, only where one is.
	epscVar, epscCase := "", ""
	if cfg.AnyOverlappingStream() {
		e := streamErrorNamed(pendingStartsCap)
		epscVar = fmt.Sprintf("\t// %s: an overlapping set find stream would hold more pending match starts than its max_input_buffer allows. The stream is dead.\n\t%s = errors.New(%q)\n",
			ns("ErrPendingStartsCap"), ns("ErrPendingStartsCap"), e.msg)
		epscCase = fmt.Sprintf("\tcase %d:\n\t\treturn %s\n", e.code, ns("ErrPendingStartsCap"))
	}
	if cfg.AnyBatchStream() {
		e := streamErrorNamed(badBatchSize)
		epscVar += fmt.Sprintf("\t// %s: a batch size of 0, or one whose results pass 2 GiB; nothing opened.\n\t%s = errors.New(%q)\n",
			ns("ErrBadBatchSize"), ns("ErrBadBatchSize"), e.msg)
	}
	return streamErrorText("{OOM}", fmt.Sprint(abi.BTStackOverflow), "{EOOM}", ns("ErrOutOfMemory"), "{STEPKIND}", ns("StepKind"), "{STEP}", ns("Step"), "{STEPMATCH}", ns("StepMatch"),
		"{STEPNEED}", ns("StepNeedInput"), "{STEPDONE}", ns("StepDone"), "{SPAN}", ns("StreamSpan"),
		"{EFIN}", ns("ErrStreamFinished"), "{EFLOOR}", ns("ErrBelowFloor"), "{EPOS}", ns("ErrPositionOverflow"),
		"{ECAP}", ns("ErrInputBufferCap"), "{ENOW}", ns("ErrRebaseNotNow"), "{EOLD}", ns("ErrAttemptTooOld"),
		"{ESTATUS}", ns("ErrStreamStatus"), "{STATUS}", streamStatusMsg+streamStatusMsgEnd, "{EPSCVAR}", epscVar, "{EPSCCASE}", epscCase).Replace(`// {STEPKIND} is what a stream's Step yields.
type {STEPKIND} int

const (
	// {STEPMATCH}: an answer, in Step.Match.
	{STEPMATCH} {STEPKIND} = iota
	// {STEPNEED}: every byte pushed has been read and nothing more is
	// decided — push more, or Finish. A find stream gives its keep count in
	// Step.Keep: the last bytes pushed a match not reported yet can still
	// start in.
	{STEPNEED}
	// {STEPDONE}: nothing more will come.
	{STEPDONE}
)

// {STEP} is one step of a stream.
type {STEP}[M any] struct {
	Kind  {STEPKIND}
	Match M
	Keep  uint
}

// {SPAN} is a find stream's match, in stream positions.
type {SPAN} struct{ Start, End uint }

// The stream errors.
var (
	// {EFIN}: Push or Finish after Finish.
	{EFIN} = errors.New("{MSG:StreamFinished}")
	// {EFLOOR}: Rebase(y) with y below the keep count; nothing changed.
	{EFLOOR} = errors.New("{MSG:BelowFloor}")
	// {EPOS}: a position would pass 2^32 - 1; nothing taken: Rebase first.
	{EPOS} = errors.New("{MSG:PositionOverflow}")
	// {ECAP}: the stream would keep more bytes than its max_input_buffer allows. The stream is dead.
	{ECAP} = errors.New("{MSG:InputBufferCap}")
	// {ENOW}: Rebase other than on a new stream or after a need-input step with no byte taken since.
	{ENOW} = errors.New("{MSG:RebaseNotNow}")
	// {EOLD}: a match attempt has been alive for more than 2 GiB. The stream is dead.
	{EOLD} = errors.New("{MSG:AttemptTooOld}")
{EPSCVAR}	// {ESTATUS}: a stream status this stub does not know — the module was built from another config.
	{ESTATUS} = errors.New("{STATUS}")
)

func rxStreamError(code int32) error {
	switch code {
	case {OOM}: // a search that could not get memory
		return {EOOM}
	case {CODE:StreamFinished}:
		return {EFIN}
	case {CODE:BelowFloor}:
		return {EFLOOR}
	case {CODE:PositionOverflow}:
		return {EPOS}
	case {CODE:InputBufferCap}:
		return {ECAP}
	case {CODE:RebaseNotNow}:
		return {ENOW}
	case {CODE:AttemptTooOld}:
		return {EOLD}
{EPSCCASE}	}
	return {ESTATUS}
}

`)
}

// goStreamCount is a stream's take/give, or no-ops without max_memory.
func goStreamCount(t string, mc *memCount) string {
	if mc == nil {
		return fmt.Sprintf("func (s *%[1]s) take(n int) bool { return true }\nfunc (s *%[1]s) giveAll() {}\n\n", t)
	}
	return fmt.Sprintf(`func (s *%[1]s) take(n int) bool {
	if !rxMemTake(uint64(n)) {
		return false
	}
	s.held += uint64(n)
	return true
}

func (s *%[1]s) giveAll() {
	rxMemGive(s.held)
	s.held = 0
}

`, t)
}

func goStreamReplacer(cfg config.BuildConfig, im, f string, sz *compile.StreamSize, mc *memCount, extra ...string) *strings.Replacer {
	t := f + "Stream"
	words := (sz.StateBytes + 7) / 8
	ns := func(n string) string { return namespaced(cfg, n) }
	args := []string{"{IM}", im, "{F}", f, "{T}", t, "{W}", fmt.Sprint(words), "{ASIZE}", fmt.Sprint(sz.StateBytes),
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{COUNT}", goStreamCount(t, mc), "{STEP}", ns("Step"),
		"{STEPMATCH}", ns("StepMatch"), "{STEPNEED}", ns("StepNeedInput"), "{STEPDONE}", ns("StepDone"),
		"{SPAN}", ns("StreamSpan"), "{EOOM}", ns("ErrOutOfMemory"), "{EPOS}", ns("ErrPositionOverflow")}
	return strings.NewReplacer(append(args, extra...)...)
}

// genGoStream is a streaming entry's or set capability's stream.
func genGoStream(cfg config.BuildConfig, field, f string, sz *compile.StreamSize, mc *memCount) (string, error) {
	if sz == nil {
		return "", fmt.Errorf("%s %q: no stream sizes", field, f)
	}
	switch {
	case field == "match_func":
		return genGoMatchStream(cfg, f, sz, mc), nil
	case !sz.OneShot:
		return genGoFindStream(cfg, f, sz, mc, field == "find"), nil
	}
	return genGoIDStream(cfg, field, f, sz, mc), nil
}

// goPrefixEdits make the Go match_func stream a match_prefix one.
var goPrefixEdits = []string{
	"// {T} is a stream of {F}: the whole input pushed in chunks; its answer — the\n// end of the input, when the whole input matches — from the Step after\n// Finish. Close is mandatory.",
	"// {T} is a stream of {F} (match_prefix): the input pushed in chunks; its\n// answer — the end of the match that starts at the first byte — from the\n// Step after the Push that decides it, or after Finish. Close is mandatory.",
	"\theld     uint64\n}", "\theld     uint64\n\tkeep     uint32\n}",
	"\treturn uint(len(chunk)), false, nil\n}", "\ts.keep = s.out[0]\n\treturn uint(len(chunk)), false, nil\n}",
	"// Rebase makes the next byte pushed position y.",
	"// Rebase makes the next byte pushed position y. Under the keep count (the\n// floor) it fails and changes nothing.",
	"// Step is the answer once it is known, then {STEPDONE}; {STEPNEED} before.",
	"// Step is the answer once it is known, then {STEPDONE}; {STEPNEED} (Keep\n// set: the last bytes pushed the answer may end in, Rebase's floor) before.",
	"\treturn {STEP}[uint]{Kind: {STEPNEED}}, nil", "\treturn {STEP}[uint]{Kind: {STEPNEED}, Keep: uint(s.keep)}, nil",
}

func genGoMatchStream(cfg config.BuildConfig, f string, sz *compile.StreamSize, mc *memCount) string {
	r := goStreamReplacer(cfg, cfg.ImportModule, f, sz, mc, "{OUTW}", fmt.Sprint((sz.OutBytes+3)/4),
		"{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+sz.OutBytes))
	return r.Replace(prefixEdit(sz.Prefix, `//go:wasmimport {IM} {F}_open
//go:noescape
func ffi_{F}_open(a unsafe.Pointer, aSize int32) int32

//go:wasmimport {IM} {F}_push
//go:noescape
func ffi_{F}_push(a unsafe.Pointer, p unsafe.Pointer, n uint32, out unsafe.Pointer) int64

//go:wasmimport {IM} {F}_finish
//go:noescape
func ffi_{F}_finish(a unsafe.Pointer, out unsafe.Pointer) int64

//go:wasmimport {IM} {F}_rebase
//go:noescape
func ffi_{F}_rebase(a unsafe.Pointer, y int32) int32

// {T} is a stream of {F}: the whole input pushed in chunks; its answer — the
// end of the input, when the whole input matches — from the Step after
// Finish. Close is mandatory.
type {T} struct {
	a        [{W}]uint64
	out      [{OUTW}]uint32
	answer   uint
	has      bool
	complete bool
	finished bool
	held     uint64
}

// {F} opens a stream of {F}.
func {F}() (*{T}, error) {
	s := &{T}{}
	if !s.take({FIXED}) {
		return nil, {EOOM}
	}
	if r := ffi_{F}_open(unsafe.Pointer(&s.a[0]), {ASIZE}); r != 0 {
		s.giveAll()
		return nil, rxStreamError(r)
	}
	return s, nil
}

{COUNT}func (s *{T}) answers(r int64) int32 {
	if uint32(r) > 0 {
		s.answer, s.has = uint(s.out[0]), true
	}
	return int32(r >> 32)
}

// Push pushes the next bytes of the input, scanned in place: chunk is free
// when Push returns. complete: no continuation can match.
func (s *{T}) Push(chunk []byte) (n uint, complete bool, err error) {
	st := s.answers(ffi_{F}_push(unsafe.Pointer(&s.a[0]), unsafe.Pointer(unsafe.SliceData(chunk)), uint32(len(chunk)), unsafe.Pointer(&s.out[0])))
	switch {
	case st == {COMPLETE}:
		s.complete = true
		return 0, true, nil
	case st < 0:
		return 0, false, rxStreamError(st)
	}
	return uint(len(chunk)), false, nil
}

// Finish marks the end of the input: the answer comes from the next Step.
func (s *{T}) Finish() error {
	if st := s.answers(ffi_{F}_finish(unsafe.Pointer(&s.a[0]), unsafe.Pointer(&s.out[0]))); st < 0 {
		return rxStreamError(st)
	}
	s.finished = true
	return nil
}

// Rebase makes the next byte pushed position y.
func (s *{T}) Rebase(y uint) error {
	if y > 0xFFFFFFFF {
		return {EPOS}
	}
	if r := ffi_{F}_rebase(unsafe.Pointer(&s.a[0]), int32(uint32(y))); r != 0 {
		return rxStreamError(r)
	}
	return nil
}

// Step is the answer once it is known, then {STEPDONE}; {STEPNEED} before.
func (s *{T}) Step() ({STEP}[uint], error) {
	if s.has {
		s.has = false
		return {STEP}[uint]{Kind: {STEPMATCH}, Match: s.answer}, nil
	}
	if s.complete || s.finished {
		return {STEP}[uint]{Kind: {STEPDONE}}, nil
	}
	return {STEP}[uint]{Kind: {STEPNEED}}, nil
}

// Close gives the stream's memory back. Mandatory.
func (s *{T}) Close() {
	s.giveAll()
}

`, goPrefixEdits...))
}

func genGoFindStream(cfg config.BuildConfig, f string, sz *compile.StreamSize, mc *memCount, set bool) string {
	entry, item := 2, namespaced(cfg, "StreamSpan")
	first := "{SPAN}{Start: uint(s.b[0]), End: uint(s.b[1])}"
	kth := "{SPAN}{Start: uint(s.b[2*k]), End: uint(s.b[2*k+1])}"
	what := "every match of the whole input — Go's FindAll — one step at a time, in\n// stream positions."
	if set {
		entry, item = 3, "SetMatch"
		first = "SetMatch{PatternID: int(s.b[0]), Start: uint(s.b[1]), End: uint(s.b[2])}"
		kth = "SetMatch{PatternID: int(s.b[3*k]), Start: uint(s.b[3*k+1]), End: uint(s.b[3*k+2])}"
		what = "every member's matches of the whole input — each member's in Go's FindAll\n// order, the order between members unspecified — one step at a time."
	}
	groupsAt := ""
	if sz.Groups > 0 {
		// A groups_func stream: each match's groups, the whole-input groups
		// iterator's item.
		entry, item = 2*sz.Groups, "[]"+namespaced(cfg, "Span")
		first, kth = "s.groupsAt(0)", "s.groupsAt(k)"
		what = "every match of the whole input with its capture groups — Go's\n// FindAllSubmatchIndex — one step at a time, group 0 first, in stream positions;\n// a group that took no part has Ok false."
		groupsAt = fmt.Sprintf(`// groupsAt is match k of B as its groups.
func (s *%[4]s) groupsAt(k int) []%[1]s {
	g := make([]%[1]s, %[2]d)
	for j := range g {
		if st := s.b[%[5]d*k+2*j]; st != 0x%[3]X {
			g[j] = %[1]s{Start: uint(st), End: uint(s.b[%[5]d*k+2*j+1]), Ok: true}
		}
	}
	return g
}

`, namespaced(cfg, "Span"), sz.Groups, abi.StreamGroupNone, f+"Stream", entry)
	}
	limit := "1<<31 - 1"
	if sz.MaxInputBuffer.IsSet() {
		limit = fmt.Sprint(min(sz.MaxInputBuffer.Bytes(), 1<<31-1))
	}
	r := goStreamReplacer(cfg, cfg.ImportModule, f, sz, mc, "{E}", fmt.Sprint(entry), "{GROUPSAT}", groupsAt,
		"{ITEM}", item, "{WHAT}", what, "{LIMIT}", limit, "{NOTESMAX}", fmt.Sprint(sz.NotesMax),
		"{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+4*entry), "{ABYTES}", fmt.Sprint(((sz.StateBytes+7)/8)*8),
		"{EBYTES}", fmt.Sprint(4*entry), "{MAXBATCH}", fmt.Sprint(abi.MaxBatch(4*entry)), "{EBATCH}", namespaced(cfg, "ErrBadBatchSize"),
		"{DONE}", fmt.Sprint(abi.StreamNextDone), "{WANT}", fmt.Sprint(abi.StreamNextWantNotes))
	src := r.Replace(prefixEdit(sz.Batch, `//go:wasmimport {IM} {F}_open
//go:noescape
func ffi_{F}_open(a unsafe.Pointer, aSize int32) int32

//go:wasmimport {IM} {F}_discardable
//go:noescape
func ffi_{F}_discardable(a unsafe.Pointer) int32

//go:wasmimport {IM} {F}_push
//go:noescape
func ffi_{F}_push(a unsafe.Pointer, dropped int32, written int32) int32

//go:wasmimport {IM} {F}_next
//go:noescape
func ffi_{F}_next(a unsafe.Pointer, i unsafe.Pointer, n unsafe.Pointer, nSize int32, out unsafe.Pointer, capacity int32) int32

//go:wasmimport {IM} {F}_finish
//go:noescape
func ffi_{F}_finish(a unsafe.Pointer) int32

//go:wasmimport {IM} {F}_rebase
//go:noescape
func ffi_{F}_rebase(a unsafe.Pointer, y int32) int32

// {T} is a stream of {F}: the input pushed in chunks, {WHAT}
// Close is mandatory.
type {T} struct {
	a       [{W}]uint64
	b       [{E}]uint32
	i       []byte // I: the bytes the module may still read
	n       []byte // N: the notes the module asked for
	started bool
	done    bool
	dead    error
	batch   int
	at      int
	held    uint64
}

// {F} opens a stream of {F}.
func {F}() (*{T}, error) {
	s := &{T}{}
	if !s.take({FIXED}) {
		return nil, {EOOM}
	}
	if r := ffi_{F}_open(unsafe.Pointer(&s.a[0]), {ASIZE}); r != 0 {
		s.giveAll()
		return nil, rxStreamError(r)
	}
	return s, nil
}

{COUNT}func (s *{T}) ap() unsafe.Pointer { return unsafe.Pointer(&s.a[0]) }

// growInput makes I's capacity at least want, keeping its bytes.
func (s *{T}) growInput(want int) bool {
	if want <= cap(s.i) {
		return true
	}
	if !s.take(want - cap(s.i)) {
		return false
	}
	ni := make([]byte, len(s.i), want)
	copy(ni, s.i)
	s.i = ni
	return true
}

// Push pushes the next bytes of the input: copied into the stream, so chunk
// is free when Push returns. n below len(chunk) when max_input_buffer is
// full: Step, then push the rest. complete: nothing taken, nothing more can
// be reported.
func (s *{T}) Push(chunk []byte) (n uint, complete bool, err error) {
	if s.dead != nil {
		return 0, false, s.dead
	}
	dropped := 0
	if !s.started {
		s.started = true
		if !s.growInput(max(min(len(chunk), {LIMIT}), 1)) {
			return 0, false, {EOOM}
		}
	} else {
		d := int(ffi_{F}_discardable(s.ap()))
		if len(s.i)+len(chunk) > cap(s.i) {
			// Does not fit at the end: the bytes that stay move to the start.
			d = min(d, len(s.i))
			copy(s.i, s.i[d:])
			s.i = s.i[:len(s.i)-d]
			dropped = d
			if need := len(s.i) + len(chunk); need > cap(s.i) {
				if !s.growInput(min(max(need, 2*cap(s.i)), {LIMIT})) {
					ffi_{F}_push(s.ap(), int32(dropped), 0)
					return 0, false, {EOOM}
				}
			}
		}
	}
	k := min(len(chunk), max(min(cap(s.i), {LIMIT})-len(s.i), 0))
	had := len(s.i)
	s.i = append(s.i, chunk[:k]...)
	if r := ffi_{F}_push(s.ap(), int32(dropped), int32(k)); r < 0 {
		s.i = s.i[:had]
		if r == {COMPLETE} {
			return 0, true, nil
		}
		return 0, false, rxStreamError(r)
	}
	return uint(k), false, nil
}

// Finish marks the end of the input: the matches that needed it come from Step.
func (s *{T}) Finish() error {
	if s.dead != nil {
		return s.dead
	}
	if r := ffi_{F}_finish(s.ap()); r != 0 {
		return rxStreamError(r)
	}
	return nil
}

// Rebase makes the next byte pushed position y; allowed on a new stream and
// after a need-input step until a push takes a byte, with y >= the keep count.
func (s *{T}) Rebase(y uint) error {
	if y > 0xFFFFFFFF {
		return {EPOS}
	}
	if r := ffi_{F}_rebase(s.ap(), int32(uint32(y))); r != 0 {
		return rxStreamError(r)
	}
	return nil
}

// Step is the next match, {STEPNEED} (Keep set) once every byte pushed is
// read, or {STEPDONE}. An error from Step leaves the stream dead.
func (s *{T}) Step() ({STEP}[{ITEM}], error) {
	if s.at < s.batch {
		k := s.at
		s.at++
		return {STEP}[{ITEM}]{Kind: {STEPMATCH}, Match: {KTH}}, nil
	}
	if s.dead != nil {
		return {STEP}[{ITEM}]{}, s.dead
	}
	if s.done {
		return {STEP}[{ITEM}]{Kind: {STEPDONE}}, nil
	}
	for {
		r := ffi_{F}_next(s.ap(), unsafe.Pointer(unsafe.SliceData(s.i)), unsafe.Pointer(unsafe.SliceData(s.n)), int32(len(s.n)),
			unsafe.Pointer(&s.b[0]), 1)
		switch {
		case r == 0:
			return {STEP}[{ITEM}]{Kind: {STEPNEED}, Keep: uint(s.b[0])}, nil
		case r == {DONE}:
			s.done = true
			return {STEP}[{ITEM}]{Kind: {STEPDONE}}, nil
		case r == {WANT}:
			// N at the size asked, its records first (the module clears the rest).
			want := int(s.b[0])
			if want <= len(s.n) || want > {NOTESMAX} || !s.take(want-len(s.n)) {
				s.dead = {EOOM}
				return {STEP}[{ITEM}]{}, s.dead
			}
			nn := make([]byte, want)
			copy(nn, s.n)
			s.n = nn
		case r > 0:
			s.batch, s.at = int(r), 1
			return {STEP}[{ITEM}]{Kind: {STEPMATCH}, Match: {FIRST}}, nil
		default:
			s.dead = rxStreamError(r)
			return {STEP}[{ITEM}]{}, s.dead
		}
	}
}

{GROUPSAT}// Close gives the stream's memory back. Mandatory.
func (s *{T}) Close() {
	s.i, s.n = nil, nil
	s.giveAll()
}

`, goBatchEdits...))
	return strings.NewReplacer("{FIRST}", r.Replace(first), "{KTH}", r.Replace(kth)).Replace(src)
}

// goBatchEdits make a find stream's template one of an entry with
// `batch: true`: B holds as many results as the opener says.
var goBatchEdits = []string{
	"	b       [{E}]uint32\n", "	b       []uint32 // B: room for a batch of results\n",
	`func {F}() (*{T}, error) {
	s := &{T}{}
	if !s.take({FIXED}) {
		return nil, {EOOM}
	}
`, `func {F}() (*{T}, error) { return {F}_batch(1) }

// {F}_batch opens a stream of {F} that takes up to batch results from the
// module at a time: fewer calls where there are many matches. Its Step still
// gives them one by one, and never waits for a batch to fill. {EBATCH} for a
// batch of 0, or over {MAXBATCH}.
func {F}_batch(batch uint) (*{T}, error) {
	if batch == 0 || batch > {MAXBATCH} {
		return nil, {EBATCH}
	}
	s := &{T}{}
	if !s.take({ABYTES} + int(batch)*{EBYTES}) {
		return nil, {EOOM}
	}
	s.b = make([]uint32, batch*{E})
`,
	"unsafe.Pointer(&s.b[0]), 1)", "unsafe.Pointer(&s.b[0]), int32(len(s.b)/{E}))",
	"	s.i, s.n = nil, nil\n", "	s.i, s.n, s.b = nil, nil, make([]uint32, {E})\n	s.at, s.batch = 0, 0\n",
}

// genGoIDStream is a set's one-shot stream: the ids its pushes and finish
// answer, kept until Step gives them (A4, 2026-12-02 (a)) — a bitmap of the
// id space; scan_any keeps the first id.
func genGoIDStream(cfg config.BuildConfig, field, f string, sz *compile.StreamSize, mc *memCount) string {
	outw := sz.OutBytes / 8
	idw := max((sz.IDSpace+63)/64, 1)
	keep := `	if uint32(r) > 0 {
		for w := range s.out {
			s.pending[w] |= s.out[w]
		}
	}`
	step := `	for w := range s.pending {
		if v := s.pending[w]; v != 0 {
			b := bits.TrailingZeros64(v)
			s.pending[w] &^= 1 << b
			return {STEP}[int]{Kind: {STEPMATCH}, Match: w*64 + b}, nil
		}
	}`
	if sz.Answer == compile.StreamAnswerID {
		keep = `	if uint32(r) > 0 && !s.found {
		s.found, s.any = true, true
		s.pending[0] = s.out[0] & 0xFFFFFFFF
	}`
		step = `	if s.any {
		s.any = false
		return {STEP}[int]{Kind: {STEPMATCH}, Match: int(s.pending[0])}, nil
	}`
	}
	what := map[string]string{"scan_any": "the id of a pattern that matches somewhere (the first found)",
		"scan_all":  "the ids of every pattern that matches somewhere, each once, as found",
		"match_any": "the id of a pattern that matches the WHOLE input, after Finish",
		"match_all": "the ids of every pattern that matches the whole input, after Finish"}[field]
	r := goStreamReplacer(cfg, cfg.ImportModule, f, sz, mc, "{OUTW}", fmt.Sprint(outw), "{IDW}", fmt.Sprint(idw), "{WHAT}", what,
		"{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+sz.OutBytes+idw*8))
	return r.Replace(strings.NewReplacer("{KEEP}", keep, "{STEPIDS}", step).Replace(`//go:wasmimport {IM} {F}_open
//go:noescape
func ffi_{F}_open(a unsafe.Pointer, aSize int32) int32

//go:wasmimport {IM} {F}_push
//go:noescape
func ffi_{F}_push(a unsafe.Pointer, p unsafe.Pointer, n uint32, out unsafe.Pointer) int64

//go:wasmimport {IM} {F}_finish
//go:noescape
func ffi_{F}_finish(a unsafe.Pointer, out unsafe.Pointer) int64

// {T} is a stream of {F}: the whole input pushed in chunks; Step gives
// {WHAT}. Close is mandatory.
type {T} struct {
	a        [{W}]uint64
	out      [{OUTW}]uint64
	pending  [{IDW}]uint64
	found    bool
	any      bool
	complete bool
	finished bool
	held     uint64
}

// {F} opens a stream of {F}.
func {F}() (*{T}, error) {
	s := &{T}{}
	if !s.take({FIXED}) {
		return nil, {EOOM}
	}
	if r := ffi_{F}_open(unsafe.Pointer(&s.a[0]), {ASIZE}); r != 0 {
		s.giveAll()
		return nil, rxStreamError(r)
	}
	return s, nil
}

{COUNT}func (s *{T}) answers(r int64) int32 {
{KEEP}
	return int32(r >> 32)
}

// Push pushes the next bytes of the input, scanned in place: chunk is free
// when Push returns. complete: nothing more can change the answer.
func (s *{T}) Push(chunk []byte) (n uint, complete bool, err error) {
	st := s.answers(ffi_{F}_push(unsafe.Pointer(&s.a[0]), unsafe.Pointer(unsafe.SliceData(chunk)), uint32(len(chunk)), unsafe.Pointer(&s.out[0])))
	switch {
	case st == {COMPLETE}:
		s.complete = true
		return 0, true, nil
	case st < 0:
		return 0, false, rxStreamError(st)
	}
	return uint(len(chunk)), false, nil
}

// Finish marks the end of the input: what needed it comes from Step.
func (s *{T}) Finish() error {
	if st := s.answers(ffi_{F}_finish(unsafe.Pointer(&s.a[0]), unsafe.Pointer(&s.out[0]))); st < 0 {
		return rxStreamError(st)
	}
	s.finished = true
	return nil
}

// Step is the next id answered, then {STEPDONE} once the stream is complete or
// finished; {STEPNEED} before.
func (s *{T}) Step() ({STEP}[int], error) {
{STEPIDS}
	if s.complete || s.finished {
		return {STEP}[int]{Kind: {STEPDONE}}, nil
	}
	return {STEP}[int]{Kind: {STEPNEED}}, nil
}

// Close gives the stream's memory back. Mandatory.
func (s *{T}) Close() {
	s.giveAll()
}

`))
}

// goNeedsBits: a set's scan_all / match_all stream steps its ids with
// math/bits.
func goNeedsBits(cfg config.BuildConfig) bool {
	for _, s := range cfg.Sets {
		if s.Streaming.On && (s.ScanAll != "" || s.MatchAll != "") {
			return true
		}
	}
	return false
}
