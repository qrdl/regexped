package generate

// The C COMPONENT stub's streams: the module stub's header (c_stream.go),
// unchanged, over the stream RESOURCES the component exports
// (compile/component_stream.go). The component holds the stream's memory —
// state block, input and notes buffers — so the struct keeps only the
// resource handle (a[0]) and what step has not given yet; <f>_set_input and
// <f>_set_notes are accepted and unused, and a find stream hands the
// component at most max_input_buffer bytes per push.

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// cComponentStreamErr maps the WIT error-code (generate/wit.go's order) to the
// module stub's values, so a caller tests the same constants in both formats.
const cComponentStreamErr = `/* The WIT error-code, as the module stub's value: the stream cases follow
   out-of-memory, malformed-cache and out-of-order in the enum. */
static int rx_stream_err_(unsigned char code) {
    switch (code) {
    case 0: return RX_ERR_OUT_OF_MEMORY;
    case 1: return RX_ERR_MALFORMED_CACHE;
    case 2: return RX_ERR_OUT_OF_ORDER;
    case 3: return RX_ERR_STREAM_FINISHED;
    case 4: return RX_ERR_BELOW_FLOOR;
    case 5: return RX_ERR_POSITION_OVERFLOW;
    case 6: return RX_ERR_INPUT_BUFFER_CAP;
    case 7: return RX_ERR_REBASE_NOT_NOW;
{PSC}    default: return RX_ERR_ATTEMPT_TOO_OLD;
    }
}

`

// cComponentStreamErrOf is cComponentStreamErr for cfg: the overlapping set
// find stream's case and input-closed only where the WIT has them. The
// header has no name for input-closed (push after the input's writer was
// dropped): the stub keeps the writer for the stream's life, so it cannot
// receive it, and RX_ERR_STREAM_FINISHED stands for it.
func cComponentStreamErrOf(cfg config.BuildConfig) string {
	psc := ""
	if cfg.AnyOverlappingStream() {
		psc = "    case 9: return RX_ERR_PENDING_STARTS_CAP;\n"
	}
	if cfg.WasiP3() {
		psc += fmt.Sprintf("    case %d: return RX_ERR_STREAM_FINISHED;\n", inputClosedCase(cfg))
	}
	if cfg.AnyBatchStream() {
		psc += fmt.Sprintf("    case %d: return RX_ERR_BAD_BATCH_SIZE;\n", badBatchCase(cfg))
	}
	return strings.Replace(cComponentStreamErr, "{PSC}", psc, 1)
}

// cComponentStreamListed reports whether a stream's resource returns a list
// (lowered into the consumer's memory through cabi_realloc).
func cComponentStreamListed(field string) bool {
	return config.IsFindStreamField(field) || field == "scan_all" || field == "match_all"
}

// genCComponentStream is one streaming export's .c body; field is the config
// field (match_func, find_func, or a set capability).
//
// p3 (wasi: 0.3.0): the resource is built over the reading end of a new
// stream<u8>, whose writing end the struct keeps in a[0]'s upper half (the
// header is unchanged), and push writes the chunk to it straight from the
// caller's bytes — the raw stream.write builtin — calls the resource's push
// with the length, during which the component reads what it takes, and
// withdraws the rest. close drops the writing end, then the resource.
func genCComponentStream(module, field, f, kebab string, sz *compile.StreamSize, p3 bool) string {
	ffi := "ffi_" + f + "__st_"
	r := strings.NewReplacer("{F}", f, "{T}", cStreamType(f), "{NEW}", ffi+"new", "{PUSH}", ffi+"push",
		"{NEXT}", ffi+"next", "{FIN}", ffi+"finish", "{REB}", ffi+"rebase", "{DROP}", ffi+"drop",
		"{SNEW}", ffi+"stream_new", "{SWRITE}", ffi+"stream_write", "{SCANCEL}", ffi+"stream_cancel_write",
		"{SDROP}", ffi+"stream_drop_writable",
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete))
	// A stream with `batch: true` is opened with its batch size, last.
	newArgs, batchArg, noArgs := "", "", "void"
	if sz != nil && sz.Batch {
		newArgs, batchArg, noArgs = ", int batch", ", (int)r_cap", "int batch"
	}
	var b strings.Builder
	if p3 {
		fmt.Fprintf(&b, `__attribute__((__import_module__("%[1]s"), __import_name__("[constructor]%[2]s")))
extern int %[3]snew(int data%[4]s);

__attribute__((__import_module__("%[1]s"), __import_name__("[stream-new-0][constructor]%[2]s")))
extern unsigned long long %[3]sstream_new(void);

__attribute__((__import_module__("%[1]s"), __import_name__("[async-lower][stream-write-0][constructor]%[2]s")))
extern unsigned int %[3]sstream_write(unsigned int writer, const unsigned char *ptr, unsigned int len);

__attribute__((__import_module__("%[1]s"), __import_name__("[stream-cancel-write-0][constructor]%[2]s")))
extern unsigned int %[3]sstream_cancel_write(unsigned int writer);

`, module, kebab, ffi, newArgs)
		b.WriteString(cComponentImportDecl(module, "[stream-drop-writable-0][constructor]"+kebab, ffi+"stream_drop_writable",
			"unsigned int writer"))
		b.WriteString(cComponentImportDecl(module, "[method]"+kebab+".push", ffi+"push",
			"int handle, unsigned int len, unsigned char *ret"))
	} else {
		fmt.Fprintf(&b, `__attribute__((__import_module__("%s"), __import_name__("[constructor]%s")))
extern int %snew(%s);

`, module, kebab, ffi, noArgs)
		b.WriteString(cComponentImportDecl(module, "[method]"+kebab+".push", ffi+"push",
			"int handle, const unsigned char *ptr, unsigned int len, unsigned char *ret"))
	}
	if config.IsFindStreamField(field) {
		b.WriteString(cComponentImportDecl(module, "[method]"+kebab+".next", ffi+"next", "int handle, unsigned char *ret"))
	}
	b.WriteString(cComponentImportDecl(module, "[method]"+kebab+".finish", ffi+"finish", "int handle, unsigned char *ret"))
	if config.IsFindStreamField(field) || field == "match_func" {
		b.WriteString(cComponentImportDecl(module, "[method]"+kebab+".rebase", ffi+"rebase",
			"int handle, unsigned int origin, unsigned char *ret"))
	}
	b.WriteString(cComponentImportDecl(module, "[resource-drop]"+kebab, ffi+"drop", "int handle"))
	switch field {
	case "find_func", "groups_func", "find":
		b.WriteString(r.Replace(cStreamP3(cComponentFindStream(f, field == "find", sz, p3), p3, batchArg)))
	case "match_func":
		b.WriteString(r.Replace(cOneShotPieces(cStreamP3(prefixEdit(sz != nil && sz.Prefix, cComponentMatchStream, cComponentPrefixEdits...), p3, ""), sz, p3, true)))
	default:
		b.WriteString(r.Replace(cOneShotPieces(cStreamP3(cComponentIDStream(field, sz), p3, ""), sz, p3, false)))
	}
	if p3 {
		b.WriteString(r.Replace(`/* The writing end, then the resource; cleared, so a second close does
   nothing. */
void {F}_close({T} *s) {
    if (s->a[0] != 0) {
        {SDROP}((unsigned int)(s->a[0] >> 32));
        {DROP}((int)s->a[0]);
    }
    s->a[0] = 0;
}

`))
		return b.String()
	}
	b.WriteString(r.Replace(`/* The handle is cleared, so a second close does nothing. */
void {F}_close({T} *s) {
    if (s->a[0] != 0) {DROP}((int)s->a[0]);
    s->a[0] = 0;
}

`))
	return b.String()
}

// cStreamP3 turns a stream body into its wasi 0.3.0 form: open makes the
// input stream and keeps its writing end in a[0]'s upper half, and push
// writes the chunk to it from the caller's bytes before the resource's push
// reads it. batch is the constructor's last argument, "" for a stream with no
// batch size.
func cStreamP3(src string, p3 bool, batch string) string {
	if !p3 {
		return replaceEachOnce(src, "{NEW}();", "{NEW}("+strings.TrimPrefix(batch, ", ")+");")
	}
	return replaceEachOnce(src,
		"    s->a[0] = (unsigned long long)(unsigned int){NEW}();\n",
		`    /* The input stream: the resource reads it, this end writes it. */
    unsigned long long ends = {SNEW}();
    unsigned int reader = (unsigned int)ends;
    unsigned long long writer = ends >> 32;
    s->a[0] = (unsigned long long)(unsigned int){NEW}((int)reader`+batch+`) | (writer << 32);
`,
		"    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);\n",
		`    /* The chunk is written from the caller's bytes; the resource's push
       reads what it takes, and the rest of the write is withdrawn. */
    unsigned int writer = (unsigned int)(s->a[0] >> 32);
    unsigned int wrote = 0;
    if (len > 0) {
        wrote = {SWRITE}(writer, buf, (unsigned int)len);
    }
    {PUSH}((int)s->a[0], (unsigned int)len, area);
    if (wrote == 0xFFFFFFFFu) {
        {SCANCEL}(writer);
    }
`)
}

// cOneShotPieces turns a one-shot stream's wasi 0.3.0 push into pieces: the
// component reads at most abi.StreamPieceBytes in one push (a larger read
// traps the host), so the public push writes a larger chunk as several
// pushes of one call. Every check is made before the first piece: a
// match_func stream (pos) keeps its position — the bytes taken since open
// or rebase, in a[1], which a component's stream leaves free — and answers
// position-overflow for the whole chunk, as the component does for one
// piece, before any byte is scanned. a has a second word only when the state
// block (sz) is over 8 bytes, as a match_func stream's is: a smaller one is
// refused here, where the stub would write past the array.
func cOneShotPieces(src string, sz *compile.StreamSize, p3, pos bool) string {
	if !p3 {
		return src
	}
	piece := fmt.Sprint(abi.StreamPieceBytes)
	check, count := "", ""
	if pos {
		if sz != nil && (sz.StateBytes+7)/8 < 2 {
			panic(fmt.Sprintf("generate: a match_func stream's state block is %d bytes: the wasi 0.3.0 C stub keeps the stream's position in a[1], which needs a block over 8 bytes", sz.StateBytes))
		}
		check = `    /* The position check of every piece, made for the whole chunk before
       the first: no piece is scanned when the chunk cannot be taken. */
    if (len > ` + piece + `u && !s->complete && !s->finished && s->a[1] + len > 0xFFFFFFFFu) {
        return RX_ERR_POSITION_OVERFLOW;
    }
`
		count = "        s->a[1] += n;\n"
		src = replaceEachOnce(src,
			"    s->held = 0;\n", "    s->held = 0;\n    s->a[1] = 0; /* the position: bytes taken since open or rebase */\n",
			"    {REB}((int)s->a[0], (unsigned int)y, area);\n    if (area[0] != 0) return rx_stream_err_(area[1]);\n    return 0;\n",
			"    {REB}((int)s->a[0], (unsigned int)y, area);\n    if (area[0] != 0) return rx_stream_err_(area[1]);\n    s->a[1] = y;\n    return 0;\n")
	}
	return replaceEachOnce(src,
		"int {F}_push({T} *s, const unsigned char *buf, size_t len) {\n", "static int {F}_push_piece_({T} *s, const unsigned char *buf, size_t len) {\n",
		"int {F}_finish(", `/* At most `+piece+` bytes cross in one push: a larger chunk is pushed in
   pieces, in this one call. */
int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
`+check+`    size_t done = 0;
    do {
        size_t n = len - done;
        if (n > `+piece+`u) n = `+piece+`u;
        int r = {F}_push_piece_(s, buf + done, n);
        if (r < 0) return r;
`+count+`        done += n;
    } while (done < len);
    return (int)len;
}

int {F}_finish(`)
}

// The rebase body every stream with one shares: result<_, error-code> is
// @0 disc, @1 code.
const cComponentStreamRebase = `int {F}_rebase({T} *s, size_t y) {
    if (y > 0xFFFFFFFFu) return RX_ERR_POSITION_OVERFLOW;
    __attribute__((aligned(4))) unsigned char area[4] = {0};
    {REB}((int)s->a[0], (unsigned int)y, area);
    if (area[0] != 0) return rx_stream_err_(area[1]);
    return 0;
}

`

const cComponentMatchStream = `int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    s->answered = 0;
    s->complete = 0;
    s->finished = 0;
    s->held = 0;
    s->a[0] = (unsigned long long)(unsigned int){NEW}();
    return 0;
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
    /* result<bool, error-code>: @0 disc, @1 complete or the code. */
    __attribute__((aligned(4))) unsigned char area[4] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[1]);
    if (area[1] != 0) {
        s->complete = 1;
        return RX_PUSH_COMPLETE;
    }
    return (int)len;
}

int {F}_finish({T} *s) {
    /* result<option<u32>, error-code>: @0 disc, @4 option disc or the code, @8 end. */
    __attribute__((aligned(4))) unsigned char area[12] = {0};
    {FIN}((int)s->a[0], area);
    if (area[0] != 0) return rx_stream_err_(area[4]);
    if (area[4] != 0) {
        s->answer = (size_t)rx_cabi_u32(area + 8);
        s->answered = 1;
    }
    s->finished = 1;
    return 0;
}

` + cComponentStreamRebase + `int {F}_step({T} *s, rx_match_t *m) {
    if (s->answered) {
        m->start = 0;
        m->end = s->answer;
        s->answered = 0;
        return RX_STEP_MATCH;
    }
    if (s->complete || s->finished) return RX_STEP_DONE;
    m->start = 0;
    return RX_STEP_NEED_INPUT;
}

`

// cComponentPrefixEdits make cComponentMatchStream a match_prefix stream's.
var cComponentPrefixEdits = []string{
	"    s->answered = 0;\n    s->complete = 0;\n", "    s->answered = 0;\n    s->keep = 0;\n    s->complete = 0;\n",
	`    /* result<bool, error-code>: @0 disc, @1 complete or the code. */
    __attribute__((aligned(4))) unsigned char area[4] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[1]);
    if (area[1] != 0) {
        s->complete = 1;
        return RX_PUSH_COMPLETE;
    }
    return (int)len;`,
	`    /* result<prefix-push, error-code>: @0 disc, @4 the variant's disc
       (need-input 0, matched 1, complete 2) or the code, @8 the keep count
       or the end. */
    __attribute__((aligned(4))) unsigned char area[12] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[4]);
    if (area[4] == 0) {
        s->keep = rx_cabi_u32(area + 8);
        return (int)len;
    }
    if (area[4] == 1) {
        s->answer = (size_t)rx_cabi_u32(area + 8);
        s->answered = 1;
    }
    s->complete = 1;
    return RX_PUSH_COMPLETE;`,
	"    m->start = 0;\n    return RX_STEP_NEED_INPUT;", "    m->start = (size_t)s->keep;\n    return RX_STEP_NEED_INPUT;",
}

// cComponentIDStream is a set's one-shot stream: the same struct and step as
// the module stub's (genCIDStream), its ids from the resource's answers.
func cComponentIDStream(field string, sz *compile.StreamSize) string {
	idw := max((sz.IDSpace+63)/64, 1)
	one := sz.Answer == compile.StreamAnswerID
	keepOne := `static void {F}_one_({T} *s, unsigned int id) {
    if (!s->found) {
        s->found = 1;
        s->any = 1;
        s->pending[0] = id;
    }
}

`
	keepIDs := `static void {F}_ids_({T} *s, const unsigned char *ids, unsigned int count) {
    for (unsigned int k = 0; k < count; k++) {
        unsigned int id = rx_cabi_u32(ids + 4 * k);
        if (id < 64u * {IDW}) s->pending[id / 64] |= 1ull << (id % 64);
    }
}

`
	var push, finish, keep string
	switch field {
	case "match_any":
		keep = keepOne
		push = `    /* result<bool, error-code>: @0 disc, @1 complete or the code. */
    __attribute__((aligned(4))) unsigned char area[4] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[1]);
    int complete = area[1] != 0;`
	case "scan_any":
		keep = keepOne
		push = `    /* result<scan-push, error-code>: @0 disc, @4 found's disc or the code,
       @8 id, @12 complete. */
    __attribute__((aligned(4))) unsigned char area[16] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[4]);
    if (area[4] != 0) {F}_one_(s, rx_cabi_u32(area + 8));
    int complete = area[12] != 0;`
	default: // scan_all, match_all
		keep = keepIDs
		push = `    /* result<ids-push, error-code>: @0 disc, @4 list ptr or the code,
       @8 list len, @12 complete. The list is in OUR memory: rewound here. */
    __attribute__((aligned(4))) unsigned char area[16] = {0};
    unsigned mark = regexped_cabi_mark();
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) {
        regexped_cabi_release(mark);
        return rx_stream_err_(area[4]);
    }
    unsigned int count = rx_cabi_u32(area + 8);
    RX_CABI_EXPECT_OURS(mark, count);
    {F}_ids_(s, (const unsigned char *)(size_t)rx_cabi_u32(area + 4), count);
    regexped_cabi_release(mark);
    int complete = area[12] != 0;`
	}
	if one {
		finish = `    /* result<option<u32>, error-code>: @0 disc, @4 option disc or the code, @8 id. */
    __attribute__((aligned(4))) unsigned char area[12] = {0};
    {FIN}((int)s->a[0], area);
    if (area[0] != 0) return rx_stream_err_(area[4]);
    if (area[4] != 0) {F}_one_(s, rx_cabi_u32(area + 8));`
	} else {
		finish = `    /* result<list<u32>, error-code>: @0 disc, @4 list ptr or the code, @8 list len. */
    __attribute__((aligned(4))) unsigned char area[12] = {0};
    unsigned mark = regexped_cabi_mark();
    {FIN}((int)s->a[0], area);
    if (area[0] != 0) {
        regexped_cabi_release(mark);
        return rx_stream_err_(area[4]);
    }
    unsigned int count = rx_cabi_u32(area + 8);
    RX_CABI_EXPECT_OURS(mark, count);
    {F}_ids_(s, (const unsigned char *)(size_t)rx_cabi_u32(area + 4), count);
    regexped_cabi_release(mark);`
	}
	step := `    for (int w = 0; w < {IDW}; w++) {
        if (s->pending[w]) {
            int b = __builtin_ctzll(s->pending[w]);
            s->pending[w] &= ~(1ull << b);
            *id = w * 64 + b;
            return RX_STEP_MATCH;
        }
    }`
	if one {
		step = `    if (s->any) {
        s->any = 0;
        *id = (int)s->pending[0];
        return RX_STEP_MATCH;
    }`
	}
	return strings.NewReplacer("{IDW}", fmt.Sprint(idw)).Replace(keep + `int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    for (int w = 0; w < {IDW}; w++) s->pending[w] = 0;
    s->found = 0;
    s->any = 0;
    s->complete = 0;
    s->finished = 0;
    s->held = 0;
    s->a[0] = (unsigned long long)(unsigned int){NEW}();
    return 0;
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
` + push + `
    if (complete) {
        s->complete = 1;
        return RX_PUSH_COMPLETE;
    }
    return (int)len;
}

int {F}_finish({T} *s) {
` + finish + `
    s->finished = 1;
    return 0;
}

int {F}_step({T} *s, int *id) {
` + step + `
    if (s->complete || s->finished) return RX_STEP_DONE;
    return RX_STEP_NEED_INPUT;
}

`)
}

// cComponentFindStream is a find stream (a pattern's, or a set's when set).
func cComponentFindStream(f string, set bool, sz *compile.StreamSize, p3 bool) string {
	entry, mtype := 2, "rx_match_t"
	first := "    m->start = (size_t)s->b[0];\n    m->end = (size_t)s->b[1];"
	kth := "        m->start = (size_t)s->b[2 * s->at];\n        m->end = (size_t)s->b[2 * s->at + 1];"
	if set {
		entry, mtype = 3, "rx_set_match_t"
		first = "    m->pattern_id = (int)s->b[0];\n    m->start = (size_t)s->b[1];\n    m->end = (size_t)s->b[2];"
		kth = "        m->pattern_id = (int)s->b[3 * s->at];\n        m->start = (size_t)s->b[3 * s->at + 1];\n        m->end = (size_t)s->b[3 * s->at + 2];"
	}
	stepDecl := mtype + " *m"
	div := "" // a groups stream's list holds every group
	copyB := "    for (unsigned int k = 0; k < count * {ENTRY}; k++) s->b[k] = rx_cabi_u32(raw + 4 * k);"
	if sz.Groups > 0 {
		// A groups stream: list<option<tuple<u32, u32>>>, the matches' groups
		// one after another — an entry is @0 disc, @4 start, @8 end — into the
		// module stub's B layout, so the rest is its code.
		entry = 2 * sz.Groups
		stepDecl = "rx_stream_group_t m[static " + toUpperIdent(f) + "_GROUPS]"
		first, kth = cStreamGroupsCopy(sz.Groups, "0", "    "), cStreamGroupsCopy(sz.Groups, "s->at", "")
		copyB = fmt.Sprintf(`    for (unsigned int k = 0; k < count * %[1]d; k++) {
        const unsigned char *g = raw + 12 * k;
        int set = g[0] != 0;
        s->b[2 * k] = set ? rx_cabi_u32(g + 4) : 0x%[2]Xu;
        s->b[2 * k + 1] = set ? rx_cabi_u32(g + 8) : 0x%[2]Xu;
    }`, sz.Groups, abi.StreamGroupNone)
		mtype, div = "rx_stream_group_t", fmt.Sprintf(" / %d", sz.Groups)
	}
	lim := uint64(0x7FFFFFFF)
	if sz.MaxInputBuffer.IsSet() {
		lim = min(sz.MaxInputBuffer.Bytes(), lim)
	}
	if p3 {
		// One push reads at most abi.StreamPieceBytes: the component takes
		// no more, and a larger write traps the host.
		lim = min(lim, abi.StreamPieceBytes)
	}
	limit := fmt.Sprintf("%du", lim)
	if lim == 0x7FFFFFFF {
		limit = "0x7FFFFFFFu"
	}
	return strings.NewReplacer("{ENTRY}", fmt.Sprint(entry), "{STEPDECL}", stepDecl, "{DIV}", div,
		"{MT}", mtype, "{MGROUPS}", cBatchGroups(sz.Groups), "{MAXBATCH}", fmt.Sprint(abi.MaxBatch(4*entry)),
		"{COPY}", cBatchResults(sz.Batch, strings.ReplaceAll(copyB, "{ENTRY}", fmt.Sprint(entry))),
		"{FIRSTM}", cBatchResults(sz.Batch, first), "{KTHM}", cBatchResults(sz.Batch, kth), "{LIMIT}", limit,
		"{INMIN}", fmt.Sprint(sz.InputMin), "{NOTESMAX}", fmt.Sprint(sz.NotesMax), "{NOTESFIX}", fmt.Sprint(sz.NotesFixed())).Replace(cBatchBody(sz.Batch, `size_t {F}_input_min(void) { return {INMIN}; }
size_t {F}_notes_max(void) { return {NOTESFIX}; }

int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    s->i = 0;
    s->i_len = 0;
    s->i_cap = 0;
    s->n = 0;
    s->n_cap = 0;
    s->started = 0;
    s->own_i = 0;
    s->own_n = 0;
    s->done = 0;
    s->dead = 0;
    s->batch = 0;
    s->at = 0;
    s->held = 0;
    s->a[0] = (unsigned long long)(unsigned int){NEW}();
    return 0;
}

/* The component keeps its own input and notes buffers: these check their
   arguments as the module stub's do, and the buffers go unused. */
int {F}_set_input({T} *s, unsigned char *buf, size_t bytes) {
    if (!s || !buf) return RX_ERR_NULL_ARG;
    if (s->started || bytes < {INMIN}) return RX_ERR_RANGE;
    return 0;
}

int {F}_set_notes({T} *s, unsigned char *buf, size_t bytes) {
    if (!s || !buf) return RX_ERR_NULL_ARG;
    if (s->n_cap) return RX_ERR_RANGE;
    s->n_cap = bytes ? bytes : 1;
    return 0;
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (s->dead) return s->dead;
    s->started = 1;
    /* At most max_input_buffer bytes cross: more could not be taken. */
    if (len > {LIMIT}) len = {LIMIT};
    /* result<push-result, error-code>: @0 disc, @4 taken (0) / complete (1)
       or the code, @8 the bytes taken. */
    __attribute__((aligned(4))) unsigned char area[12] = {0};
    {PUSH}((int)s->a[0], buf, (unsigned int)len, area);
    if (area[0] != 0) return rx_stream_err_(area[4]);
    if (area[4] != 0) return RX_PUSH_COMPLETE;
    return (int)rx_cabi_u32(area + 8);
}

int {F}_finish({T} *s) {
    if (s->dead) return s->dead;
    /* result<_, error-code>: @0 disc, @1 code. */
    __attribute__((aligned(4))) unsigned char area[4] = {0};
    {FIN}((int)s->a[0], area);
    if (area[0] != 0) return rx_stream_err_(area[1]);
    return 0;
}

`+cComponentStreamRebase+`int {F}_step({T} *s, {STEPDECL}) {
    if (s->at < s->batch) {
{KTHM}
        s->at++;
        return RX_STEP_MATCH;
    }
    if (s->dead) return s->dead;
    if (s->done) return RX_STEP_DONE;
    /* result<step, error-code>: @0 disc, @4 results (0) / need-input (1) /
       done (2) or the code, @8 list ptr or the keep count, @12 list len. The
       list is in OUR memory: rewound once copied. */
    __attribute__((aligned(4))) unsigned char area[16] = {0};
    unsigned mark = regexped_cabi_mark();
    {NEXT}((int)s->a[0], area);
    if (area[0] != 0) {
        regexped_cabi_release(mark);
        s->dead = rx_stream_err_(area[4]);
        return s->dead;
    }
    if (area[4] == 2) {
        regexped_cabi_release(mark);
        s->done = 1;
        return RX_STEP_DONE;
    }
    if (area[4] == 1) {
        regexped_cabi_release(mark);
        m->start = (size_t)rx_cabi_u32(area + 8);
        m->end = 0;
        return RX_STEP_NEED_INPUT;
    }
    unsigned int count = rx_cabi_u32(area + 12){DIV};
    RX_CABI_EXPECT_OURS(mark, count);
    if (count > 1) count = 1;
    const unsigned char *raw = (const unsigned char *)(size_t)rx_cabi_u32(area + 8);
{COPY}
    regexped_cabi_release(mark);
    if (count == 0) {
        m->start = 0;
        m->end = 0;
        return RX_STEP_NEED_INPUT;
    }
    s->batch = count;
    s->at = 1;
{FIRSTM}
    return RX_STEP_MATCH;
}

`))
}
