package generate

// The C stub of a STREAMING pattern (A4; begun in Phase 3, extended in Phase
// 6): a caller-owned `rx_<f>_stream_t` per streaming export with
// `<f>_open` / `_push` / `_step` / `_finish` / `_rebase` / `_close`, over the
// two module ABI shapes. The stub holds all of a stream's memory (Part F): A
// and B are fields of the struct; a `find` stream's I and N come from malloc
// and realloc where libc is there (RX_STREAM_ALLOC, detected like
// RX_SET_CACHE and switched off with it), or from the caller's buffers —
// `<f>_set_input` / `<f>_set_notes`, sized from `<f>_input_min()` /
// `<f>_notes_max()` — which never grow (F21). `<f>_close` is mandatory.

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// cStreamPreamble is the header part every stream shares: the step outcomes,
// push's COMPLETE, the stream errors (derived names: the abi constants') and
// the allocator switch.
func cStreamPreamble(cfg config.BuildConfig) string {
	return cStreamPreambleBase() + cPendingStartsCap(cfg) + cBadBatchSize(cfg)
}

// cPendingStartsCap is the overlapping set find stream's own error, defined
// by a header of a config that has one (guarded: another header of one may
// define it too).
func cPendingStartsCap(cfg config.BuildConfig) string {
	if !cfg.AnyOverlappingStream() {
		return ""
	}
	e := streamErrorNamed(pendingStartsCap)
	return fmt.Sprintf("#ifndef RX_ERR_PENDING_STARTS_CAP\n#define RX_ERR_PENDING_STARTS_CAP   (%d) /* more pending match starts than max_input_buffer (an overlapping set find): the stream is dead */\n#endif\n\n", e.code)
}

// cBadBatchSize is <f>_batch_open's own error, defined by a header of a config
// with a `batch: true` stream (guarded, as cPendingStartsCap).
func cBadBatchSize(cfg config.BuildConfig) string {
	if !cfg.AnyBatchStream() {
		return ""
	}
	return fmt.Sprintf("#ifndef RX_ERR_BAD_BATCH_SIZE\n#define RX_ERR_BAD_BATCH_SIZE   (%d) /* a batch size of 0, or a batch of that many results passes 2 GiB */\n#endif\n\n", streamErrorNamed(badBatchSize).code)
}

func cStreamPreambleBase() string {
	return streamErrorText("{COMPLETE}", fmt.Sprint(abi.StreamComplete), "{SMALL}", fmt.Sprint(abi.StreamBlockTooSmall)).Replace(`#ifndef RX_STREAM_DEFINED
#define RX_STREAM_DEFINED
/* A stream's step: a match (in m); NEED INPUT -- every byte pushed has been
   read, push more or finish; a find stream's keep count (the last bytes
   pushed a match not reported yet can still start in) is in m->start;
   DONE -- nothing more will come; < 0 an error. */
/* A groups stream's group: stream positions (to 2^32 - 2, past the 2 GiB a
   ptrdiff_t holds in wasm32, hence not rx_group_t); a group that took no
   part in the match is {RX_GROUP_UNSET, RX_GROUP_UNSET}. */
typedef struct { size_t start, end; } rx_stream_group_t;
#define RX_GROUP_UNSET ((size_t)-1)
#define RX_STEP_DONE       0
#define RX_STEP_MATCH      1
#define RX_STEP_NEED_INPUT 2
/* push: >= 0 the bytes taken (fewer than asked when max_input_buffer is
   full: step, then push the rest); RX_PUSH_COMPLETE -- NOT an error: the
   stream is finished, nothing taken; any other negative an error. Test
   RX_PUSH_COMPLETE BEFORE the error test. */
#define RX_PUSH_COMPLETE   ({COMPLETE})
/* The stream errors. */
#define RX_ERR_BLOCK_TOO_SMALL      ({SMALL}) /* the module and this header come from different configs */
#define RX_ERR_STREAM_FINISHED      ({CODE:StreamFinished}) /* push or finish after finish */
#define RX_ERR_BELOW_FLOOR          ({CODE:BelowFloor}) /* rebase below the keep count; nothing changed */
#define RX_ERR_POSITION_OVERFLOW    ({CODE:PositionOverflow}) /* a position would pass 2^32 - 1 (2^32 - 2 on a groups stream): rebase lower */
#define RX_ERR_INPUT_BUFFER_CAP ({CODE:InputBufferCap}) /* more kept bytes than max_input_buffer: the stream is dead */
#define RX_ERR_REBASE_NOT_NOW       ({CODE:RebaseNotNow}) /* rebase only on a new stream or after NEED INPUT */
#define RX_ERR_ATTEMPT_TOO_OLD      ({CODE:AttemptTooOld}) /* an attempt alive for more than 2 GiB: the stream is dead */
/* A find stream's input and notes buffers: malloc / realloc / free where libc
   is there, detected like RX_SET_CACHE and switched off with it -- or the
   caller's own buffers (<f>_set_input, <f>_set_notes), which never grow. */
#ifndef RX_STREAM_ALLOC
` + cLibcDetect("RX_STREAM_ALLOC", "RX_SET_CACHE") + `#endif
#if RX_STREAM_ALLOC
#include <stdlib.h>
#endif
/* A find stream's push copies the chunk into the input buffer and moves the
   bytes that stay to its start: __builtin_memcpy / __builtin_memmove where
   libc is there (they become libc's memcpy / memmove, and no <string.h> is
   needed) or the build has bulk memory (memory.copy: -mbulk-memory; without
   it clang turns them into calls a build with no libc cannot link); else a
   byte loop. A move is always to a lower address, so the loop copies
   upwards. */
#if RX_STREAM_ALLOC || defined(__wasm_bulk_memory__)
#define RX_STREAM_COPY_(d, s, n) __builtin_memcpy((d), (s), (n))
#define RX_STREAM_MOVE_(d, s, n) __builtin_memmove((d), (s), (n))
#else
static inline void rx_stream_copy_(unsigned char *d, const unsigned char *s, size_t n) {
    for (size_t k = 0; k < n; k++) {
        d[k] = s[k];
    }
}
#define RX_STREAM_COPY_(d, s, n) rx_stream_copy_((d), (s), (n))
#define RX_STREAM_MOVE_(d, s, n) rx_stream_copy_((d), (s), (n))
#endif
#endif

`)
}

// cBatchGroups is how many of a stream's result type make one result, as a
// factor of its size: a groups stream's result is an array of its groups.
func cBatchGroups(groups int) string {
	if groups == 0 {
		return ""
	}
	return fmt.Sprintf(" * %d", groups)
}

// cStreamGroupsCopy is a groups stream's step copying match k of B into the
// caller's array m, indented by in more than the batch branch.
func cStreamGroupsCopy(groups int, k, in string) string {
	c := fmt.Sprintf(`        for (int g = 0; g < %[1]d; g++) {
            unsigned int st = s->b[%[2]d * %[3]s + 2 * g];
            m[g].start = st == 0x%[4]Xu ? RX_GROUP_UNSET : (size_t)st;
            m[g].end = st == 0x%[4]Xu ? RX_GROUP_UNSET : (size_t)s->b[%[2]d * %[3]s + 2 * g + 1];
        }`, groups, 2*groups, k, abi.StreamGroupNone)
	return in + strings.ReplaceAll(c, "\n", "\n"+in)
}

// cStreamType is a stream's C type: rx_<f>_stream_t.
func cStreamType(f string) string { return "rx_" + f + "_stream_t" }

// cStreamCount is the stream's count helpers' bodies.
func cStreamCount(f string, mc *memCount) string {
	t := cStreamType(f)
	if mc == nil {
		return fmt.Sprintf("static int %[1]s_take_(%[2]s *s, size_t n) { (void)s; (void)n; return 1; }\n"+
			"static void %[1]s_give_(%[2]s *s) { (void)s; }\n\n", f, t)
	}
	return fmt.Sprintf(`static int %[1]s_take_(%[2]s *s, size_t n) {
    if (!rx_mem_take_(n)) return 0;
    s->held += n;
    return 1;
}
static void %[1]s_give_(%[2]s *s) {
    rx_mem_give_(s->held);
    s->held = 0;
}

`, f, t)
}

// genCStream is a streaming export's header and .c parts; groups is the
// entry's groups_func's groups, for a groups stream's constants.
func genCStream(re config.PatternEntry, im, f string, sz *compile.StreamSize, mc *memCount, groups entryGroups) (h, c string, err error) {
	if sz == nil {
		return "", "", fmt.Errorf("pattern %q: no stream sizes", re.DisplayName())
	}
	if sz.OneShot {
		h, c = genCMatchStream(im, f, sz, mc)
	} else {
		h, c = genCFindStream(im, f, sz, mc, false)
	}
	if sz.Groups > 0 {
		gh, gc := genCGroupsConsts(f, groups.num, groups.named)
		h, c = gh+h, gc+c
	}
	return h, c, nil
}

// genCSetStream is a streaming set capability's header and .c parts.
func genCSetStream(im, field, f string, sz *compile.StreamSize, mc *memCount) (h, c string, err error) {
	if sz == nil {
		return "", "", fmt.Errorf("set capability %q: no stream sizes", f)
	}
	if field == "find" {
		h, c = genCFindStream(im, f, sz, mc, true)
	} else {
		h, c = genCIDStream(im, field, f, sz, mc)
	}
	return h, c, nil
}

// genCIDStream is a set's one-shot stream: the ids its pushes and finish
// answer, kept by the stream until step gives them (A4, 2026-12-02 (a)) — a
// bitmap of the id space; scan_any keeps the first id.
func genCIDStream(im, field, f string, sz *compile.StreamSize, mc *memCount) (string, string) {
	outw := sz.OutBytes / 8
	idw := max((sz.IDSpace+63)/64, 1)
	keep := `    if ((unsigned int)r > 0) {
        for (int w = 0; w < {OUTW}; w++) s->pending[w] |= s->out[w];
    }`
	step := `    for (int w = 0; w < {IDW}; w++) {
        if (s->pending[w]) {
            int b = __builtin_ctzll(s->pending[w]);
            s->pending[w] &= ~(1ull << b);
            *id = w * 64 + b;
            return RX_STEP_MATCH;
        }
    }`
	if sz.Answer == compile.StreamAnswerID {
		keep = `    if ((unsigned int)r > 0 && !s->found) {
        s->found = 1;
        s->any = 1;
        s->pending[0] = s->out[0] & 0xFFFFFFFFull;
    }`
		step = `    if (s->any) {
        s->any = 0;
        *id = (int)s->pending[0];
        return RX_STEP_MATCH;
    }`
	}
	what := map[string]string{"scan_any": "the id of a pattern that matches somewhere (the first found)",
		"scan_all":  "the ids of every pattern that matches somewhere, each once, as found",
		"match_any": "the id of a pattern that matches the WHOLE input, after finish",
		"match_all": "the ids of every pattern that matches the whole input, after finish"}[field]
	r := cStreamReplacer(im, f, sz, "{OUTW}", fmt.Sprint(outw), "{IDW}", fmt.Sprint(idw), "{WHAT}", what,
		"{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+sz.OutBytes+idw*8))
	h := r.Replace(`/* {F}: a STREAM of the whole input, pushed in chunks; step gives {WHAT}
   (in *id). Fields are private. {F}_close is mandatory. */
typedef struct {
    unsigned long long a[{W}];
    unsigned long long out[{OUTW}];
    unsigned long long pending[{IDW}];
    int found, any, complete, finished;
    unsigned long long held;
} {T};
int {F}_open({T} *s);
int {F}_push({T} *s, const unsigned char *buf, size_t len);
int {F}_step({T} *s, int *id);
int {F}_finish({T} *s);
void {F}_close({T} *s);

`)
	c := r.Replace(`__attribute__((import_module("{IM}"), import_name("{F}_open")))
extern int _ffi_{F}_open(unsigned long long *a, int a_size);
__attribute__((import_module("{IM}"), import_name("{F}_push")))
extern long long _ffi_{F}_push(unsigned long long *a, const unsigned char *p, size_t len, unsigned long long *out);
__attribute__((import_module("{IM}"), import_name("{F}_finish")))
extern long long _ffi_{F}_finish(unsigned long long *a, unsigned long long *out);

`) + cStreamCount(f, mc) + r.Replace(strings.NewReplacer("{KEEP}", keep, "{STEPIDS}", step).Replace(`int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    for (int w = 0; w < {IDW}; w++) s->pending[w] = 0;
    s->found = 0;
    s->any = 0;
    s->complete = 0;
    s->finished = 0;
    s->held = 0;
    if (!{F}_take_(s, {FIXED})) return RX_ERR_OUT_OF_MEMORY;
    int r = _ffi_{F}_open(s->a, {ASIZE});
    if (r != 0) {
        {F}_give_(s);
        return r;
    }
    return 0;
}

static int {F}_answers_({T} *s, long long r) {
{KEEP}
    return (int)(r >> 32);
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
    int st = {F}_answers_(s, _ffi_{F}_push(s->a, buf, len, s->out));
    if (st == {COMPLETE}) {
        s->complete = 1;
        return RX_PUSH_COMPLETE;
    }
    if (st < 0) return st;
    return (int)len;
}

int {F}_finish({T} *s) {
    int st = {F}_answers_(s, _ffi_{F}_finish(s->a, s->out));
    if (st < 0) return st;
    s->finished = 1;
    return 0;
}

int {F}_step({T} *s, int *id) {
{STEPIDS}
    if (s->complete || s->finished) return RX_STEP_DONE;
    return RX_STEP_NEED_INPUT;
}

void {F}_close({T} *s) {
    {F}_give_(s);
}

`))
	return h, c
}

func cStreamReplacer(im, f string, sz *compile.StreamSize, extra ...string) *strings.Replacer {
	words := (sz.StateBytes + 7) / 8
	args := []string{"{IM}", im, "{F}", f, "{T}", cStreamType(f), "{W}", fmt.Sprint(words), "{ASIZE}", fmt.Sprint(sz.StateBytes),
		"{COMPLETE}", fmt.Sprint(abi.StreamComplete)}
	return strings.NewReplacer(append(args, extra...)...)
}

// cPrefixEdits make the C match_func stream a match_prefix one: the
// header's (the first two pairs), then the body's.
var cPrefixEdits = []string{
	"/* {F}: a STREAM of the whole input, pushed in chunks; its answer -- the end\n   of the input, in m->end, when the whole input matches -- from the step\n   after finish. Fields are private. {F}_close is mandatory. */",
	"/* {F}: a STREAM of the input (match_prefix), pushed in chunks; its answer --\n   the end of the match that starts at the first byte, in m->end -- from the\n   step after the push that decides it, or after finish. At need-input,\n   m->start is the keep count: rebase's floor. Fields are private. {F}_close\n   is mandatory. */",
	"    int complete, finished, answered;\n", "    int complete, finished, answered;\n    unsigned int keep;\n",
	"    if (!s) return RX_ERR_NULL_ARG;\n    s->answered = 0;\n", "    if (!s) return RX_ERR_NULL_ARG;\n    s->answered = 0;\n    s->keep = 0;\n",
	"    if (st < 0) return st;\n    return (int)len;\n", "    if (st < 0) return st;\n    s->keep = s->out[0];\n    return (int)len;\n",
	"    m->start = 0;\n    return RX_STEP_NEED_INPUT;", "    m->start = (size_t)s->keep;\n    return RX_STEP_NEED_INPUT;",
}

func genCMatchStream(im, f string, sz *compile.StreamSize, mc *memCount) (string, string) {
	outw := (sz.OutBytes + 3) / 4
	r := cStreamReplacer(im, f, sz, "{OUTW}", fmt.Sprint(outw), "{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+sz.OutBytes))
	h := r.Replace(prefixEdit(sz.Prefix, `/* {F}: a STREAM of the whole input, pushed in chunks; its answer -- the end
   of the input, in m->end, when the whole input matches -- from the step
   after finish. Fields are private. {F}_close is mandatory. */
typedef struct {
    unsigned long long a[{W}];
    unsigned int out[{OUTW}];
    size_t answer;
    int complete, finished, answered;
    unsigned long long held;
} {T};
int {F}_open({T} *s);
int {F}_push({T} *s, const unsigned char *buf, size_t len);
int {F}_step({T} *s, rx_match_t *m);
int {F}_finish({T} *s);
int {F}_rebase({T} *s, size_t y);
void {F}_close({T} *s);

`, cPrefixEdits[:4]...))
	c := r.Replace(`__attribute__((import_module("{IM}"), import_name("{F}_open")))
extern int _ffi_{F}_open(unsigned long long *a, int a_size);
__attribute__((import_module("{IM}"), import_name("{F}_push")))
extern long long _ffi_{F}_push(unsigned long long *a, const unsigned char *p, size_t len, unsigned int *out);
__attribute__((import_module("{IM}"), import_name("{F}_finish")))
extern long long _ffi_{F}_finish(unsigned long long *a, unsigned int *out);
__attribute__((import_module("{IM}"), import_name("{F}_rebase")))
extern int _ffi_{F}_rebase(unsigned long long *a, int y);

`) + cStreamCount(f, mc) + r.Replace(prefixEdit(sz.Prefix, `int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    s->answered = 0;
    s->complete = 0;
    s->finished = 0;
    s->held = 0;
    if (!{F}_take_(s, {FIXED})) return RX_ERR_OUT_OF_MEMORY;
    int r = _ffi_{F}_open(s->a, {ASIZE});
    if (r != 0) {
        {F}_give_(s);
        return r;
    }
    return 0;
}

static int {F}_answers_({T} *s, long long r) {
    if ((unsigned int)r > 0) {
        s->answer = (size_t)s->out[0];
        s->answered = 1;
    }
    return (int)(r >> 32);
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
    int st = {F}_answers_(s, _ffi_{F}_push(s->a, buf, len, s->out));
    if (st == {COMPLETE}) {
        s->complete = 1;
        return RX_PUSH_COMPLETE;
    }
    if (st < 0) return st;
    return (int)len;
}

int {F}_finish({T} *s) {
    int st = {F}_answers_(s, _ffi_{F}_finish(s->a, s->out));
    if (st < 0) return st;
    s->finished = 1;
    return 0;
}

int {F}_rebase({T} *s, size_t y) {
    if (y > 0xFFFFFFFFu) return RX_ERR_POSITION_OVERFLOW;
    return _ffi_{F}_rebase(s->a, (int)(unsigned int)y);
}

int {F}_step({T} *s, rx_match_t *m) {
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

void {F}_close({T} *s) {
    {F}_give_(s);
}

`, cPrefixEdits[4:]...))
	return h, c
}

func genCFindStream(im, f string, sz *compile.StreamSize, mc *memCount, set bool) (string, string) {
	entry, mtype, what := 2, "rx_match_t", "every match of the whole\n   input (Go's FindAll)"
	first := "            m->start = (size_t)s->b[0];\n            m->end = (size_t)s->b[1];"
	kth := "        m->start = (size_t)s->b[2 * s->at];\n        m->end = (size_t)s->b[2 * s->at + 1];"
	if set {
		entry, mtype, what = 3, "rx_set_match_t", "every member's matches of the\n   whole input (each member's in Go's FindAll order, the order between members\n   unspecified)"
		first = "            m->pattern_id = (int)s->b[0];\n            m->start = (size_t)s->b[1];\n            m->end = (size_t)s->b[2];"
		kth = "        m->pattern_id = (int)s->b[3 * s->at];\n        m->start = (size_t)s->b[3 * s->at + 1];\n        m->end = (size_t)s->b[3 * s->at + 2];"
	}
	if sz.Groups > 0 {
		// A groups_func stream: each match's groups into the caller's array,
		// as the whole-input iterator's _next fills one.
		entry, mtype = 2*sz.Groups, "rx_stream_group_t"
		what = "every match of the whole\n   input with its capture groups (Go's FindAllSubmatchIndex)"
		first, kth = cStreamGroupsCopy(sz.Groups, "0", "    "), cStreamGroupsCopy(sz.Groups, "s->at", "")
	}
	stepDecl := mtype + " *m"
	if sz.Groups > 0 {
		stepDecl = "rx_stream_group_t m[static " + toUpperIdent(f) + "_GROUPS]"
	}
	limit := "0xFFFFFFFFu"
	if sz.MaxInputBuffer.IsSet() {
		limit = fmt.Sprintf("%du", min(sz.MaxInputBuffer.Bytes(), 0xFFFFFFFF))
	}
	r := cStreamReplacer(im, f, sz, "{STEPDECL}", stepDecl, "{LIMIT}", limit,
		"{INMIN}", fmt.Sprint(sz.InputMin), "{NOTESMAX}", fmt.Sprint(sz.NotesMax), "{NOTESFIX}", fmt.Sprint(sz.NotesFixed()),
		"{FIXED}", fmt.Sprint(((sz.StateBytes+7)/8)*8+4*entry),
		"{ENTRY}", fmt.Sprint(entry), "{MT}", mtype, "{WHAT}", what, "{MGROUPS}", cBatchGroups(sz.Groups),
		"{FIRSTM}", cBatchResults(sz.Batch, first), "{KTHM}", cBatchResults(sz.Batch, kth),
		"{DONE}", fmt.Sprint(abi.StreamNextDone), "{MAXBATCH}", fmt.Sprint(abi.MaxBatch(4*entry)),
		"{WANT}", fmt.Sprint(abi.StreamNextWantNotes))
	h := r.Replace(prefixEdit(sz.Batch, `/* {F}: a STREAM of the input, pushed in chunks: {WHAT}, one step at a time, as stream positions. Fields are
   private. {F}_close is mandatory. Its input buffer (I) and notes buffer (N)
   come from malloc where RX_STREAM_ALLOC is on, or from the caller: hand them
   over before the first push with {F}_set_input (at least {F}_input_min()
   bytes; it never grows, so it is also the stream's limit) and
   {F}_set_notes ({F}_notes_max() bytes, any contents -- the module clears
   what it uses; 0: it needs none). {F}_notes_max() is enough for an input
   buffer of {F}_input_min() bytes; a larger input buffer needs a notes
   buffer as many times larger. */
typedef struct {
    unsigned long long a[{W}];
    unsigned int b[{ENTRY}];
    unsigned char *i;
    size_t i_len, i_cap;
    unsigned char *n;
    size_t n_cap;
    int started, own_i, own_n, done, dead;
    size_t batch, at;
    unsigned long long held;
} {T};
int {F}_open({T} *s);
size_t {F}_input_min(void);
size_t {F}_notes_max(void);
int {F}_set_input({T} *s, unsigned char *buf, size_t bytes);
int {F}_set_notes({T} *s, unsigned char *buf, size_t bytes);
int {F}_push({T} *s, const unsigned char *buf, size_t len);
int {F}_step({T} *s, {STEPDECL});
int {F}_finish({T} *s);
int {F}_rebase({T} *s, size_t y);
void {F}_close({T} *s);

`, cBatchHeaderEdits...))
	c := r.Replace(`__attribute__((import_module("{IM}"), import_name("{F}_open")))
extern int _ffi_{F}_open(unsigned long long *a, int a_size);
__attribute__((import_module("{IM}"), import_name("{F}_discardable")))
extern int _ffi_{F}_discardable(unsigned long long *a);
__attribute__((import_module("{IM}"), import_name("{F}_push")))
extern int _ffi_{F}_push(unsigned long long *a, int dropped, int written);
__attribute__((import_module("{IM}"), import_name("{F}_next")))
extern int _ffi_{F}_next(unsigned long long *a, const unsigned char *i, unsigned char *n, int n_size, unsigned int *out, int cap);
__attribute__((import_module("{IM}"), import_name("{F}_finish")))
extern int _ffi_{F}_finish(unsigned long long *a);
__attribute__((import_module("{IM}"), import_name("{F}_rebase")))
extern int _ffi_{F}_rebase(unsigned long long *a, int y);

`) + cStreamCount(f, mc) + r.Replace(cBatchBody(sz.Batch, `size_t {F}_input_min(void) { return {INMIN}; }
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
    if (!{F}_take_(s, {FIXED})) return RX_ERR_OUT_OF_MEMORY;
    int r = _ffi_{F}_open(s->a, {ASIZE});
    if (r != 0) {
        {F}_give_(s);
        return r;
    }
    return 0;
}

int {F}_set_input({T} *s, unsigned char *buf, size_t bytes) {
    if (!s || !buf) return RX_ERR_NULL_ARG;
    if (s->started || bytes < {INMIN}) return RX_ERR_RANGE;
    s->i = buf;
    s->i_cap = bytes;
    s->own_i = 0;
    return 0;
}

int {F}_set_notes({T} *s, unsigned char *buf, size_t bytes) {
    if (!s || !buf) return RX_ERR_NULL_ARG;
    if (s->n_cap) return RX_ERR_RANGE;
    s->n = buf;
    s->n_cap = bytes;
    s->own_n = 0;
    return 0;
}

/* I grown to want bytes: only a buffer this stub allocated grows. */
static int {F}_grow_({T} *s, size_t want) {
    if (want <= s->i_cap) return 1;
#if RX_STREAM_ALLOC
    if (s->i && !s->own_i) return 0;
    if (!{F}_take_(s, want - s->i_cap)) return 0;
    unsigned char *p = (unsigned char *)realloc(s->own_i ? s->i : 0, want);
    if (!p) return 0;
    s->i = p;
    s->i_cap = want;
    s->own_i = 1;
    return 1;
#else
    return 0;
#endif
}

int {F}_push({T} *s, const unsigned char *buf, size_t len) {
    size_t dropped = 0;
    if (s->dead) return s->dead;
    if (!s->started) {
        s->started = 1;
        size_t want = len < {LIMIT} ? len : {LIMIT};
        if (!s->i && !{F}_grow_(s, want ? want : 1)) return RX_ERR_OUT_OF_MEMORY;
    } else {
        size_t d = (size_t)_ffi_{F}_discardable(s->a);
        if (s->i_len + len > s->i_cap) {
            /* Does not fit at the end: the bytes that stay move to the start. */
            if (d > s->i_len) d = s->i_len;
            RX_STREAM_MOVE_(s->i, s->i + d, s->i_len - d);
            s->i_len -= d;
            dropped = d;
            if (s->i_len + len > s->i_cap) {
                size_t want = s->i_len + len;
                if (want < 2 * s->i_cap) want = 2 * s->i_cap;
                if (want > {LIMIT}) want = {LIMIT};
                if (!{F}_grow_(s, want) && s->i_len == s->i_cap) {
                    _ffi_{F}_push(s->a, (int)dropped, 0);
                    /* The caller's buffer is the stream's limit: nothing taken. */
                    if (s->i && !s->own_i) return 0;
                    return RX_ERR_OUT_OF_MEMORY;
                }
            }
        }
    }
    size_t cap = s->i_cap < {LIMIT} ? s->i_cap : {LIMIT};
    size_t n = cap > s->i_len ? cap - s->i_len : 0;
    if (n > len) n = len;
    if (n > 0x7FFFFFFF) n = 0x7FFFFFFF;
    RX_STREAM_COPY_(s->i + s->i_len, buf, n);
    int r = _ffi_{F}_push(s->a, (int)dropped, (int)n);
    if (r < 0) return r == {COMPLETE} ? RX_PUSH_COMPLETE : r;
    s->i_len += n;
    return (int)n;
}

int {F}_finish({T} *s) {
    if (s->dead) return s->dead;
    return _ffi_{F}_finish(s->a);
}

int {F}_rebase({T} *s, size_t y) {
    if (y > 0xFFFFFFFFu) return RX_ERR_POSITION_OVERFLOW;
    return _ffi_{F}_rebase(s->a, (int)(unsigned int)y);
}

int {F}_step({T} *s, {STEPDECL}) {
    if (s->at < s->batch) {
{KTHM}
        s->at++;
        return RX_STEP_MATCH;
    }
    if (s->dead) return s->dead;
    if (s->done) return RX_STEP_DONE;
    for (;;) {
        int r = _ffi_{F}_next(s->a, s->i, s->n, (int)s->n_cap, s->b, 1);
        if (r == 0) {
            m->start = (size_t)s->b[0];
            m->end = 0;
            return RX_STEP_NEED_INPUT;
        }
        if (r == {DONE}) {
            s->done = 1;
            return RX_STEP_DONE;
        }
        if (r == {WANT}) {
            /* N at the size asked, the old records first; the module clears the rest. */
            size_t want = s->b[0];
            unsigned char *p = 0;
#if RX_STREAM_ALLOC
            if (want > s->n_cap && want <= {NOTESMAX} && (s->own_n || !s->n) && {F}_take_(s, want - s->n_cap)) {
                p = (unsigned char *)realloc(s->own_n ? s->n : 0, want);
            }
#endif
            if (!p) {
                s->dead = RX_ERR_OUT_OF_MEMORY;
                return RX_ERR_OUT_OF_MEMORY;
            }
            s->n = p;
            s->n_cap = want;
            s->own_n = 1;
            continue;
        }
        if (r > 0) {
            s->batch = (size_t)r;
            s->at = 1;
{FIRSTM}
            return RX_STEP_MATCH;
        }
        s->dead = r;
        return r;
    }
}

void {F}_close({T} *s) {
#if RX_STREAM_ALLOC
    if (s->own_i) free(s->i);
    if (s->own_n) free(s->n);
#endif
    s->i = 0;
    s->n = 0;
    {F}_give_(s);
}

`))
	return h, c
}

// cBatchHeaderEdits make a find stream's header one of an entry with
// `batch: true`: opened with <f>_batch_open, it keeps its results in the
// caller's array.
var cBatchHeaderEdits = []string{
	"    unsigned int b[{ENTRY}];\n", "    unsigned int b[{ENTRY}];\n    unsigned int *r; /* the results: b, or the caller's array */\n    size_t r_cap;\n",
	"int {F}_open({T} *s);\n", `int {F}_open({T} *s);
/* {F}_open, taking up to batch results from the module at a time: fewer
   calls where there are many matches. {F}_step still gives them one by one,
   and never waits for a batch to fill. results is room for batch of them, the
   stream's until {F}_close. RX_ERR_BAD_BATCH_SIZE for a batch of 0, or over
   {MAXBATCH}. */
int {F}_batch_open({T} *s, {MT} *results, size_t batch);
`,
}

// cBatchResults makes code that reads or writes results in s->b use s->r, where
// a stream of an entry with `batch: true` (on) keeps them.
func cBatchResults(on bool, src string) string {
	if !on {
		return src
	}
	return strings.ReplaceAll(src, "s->b[", "s->r[")
}

// cBatchBody makes a find stream's .c body, the module stub's or the
// component stub's, one of an entry with `batch: true` (on): its results are
// read from s->r, and <f>_batch_open points that at the caller's array —
// whose entries are the module's own, {MT} being {ENTRY} 32-bit words.
func cBatchBody(on bool, src string) string {
	if !on {
		return src
	}
	src = cBatchResults(on, src)
	src = strings.Replace(src, "(int)s->n_cap, s->b, 1);", "(int)s->n_cap, s->r, (int)s->r_cap);", 1)
	src = strings.Replace(src, "    if (count > 1) count = 1;", "    if (count > s->r_cap) count = (unsigned int)s->r_cap;", 1)
	return replaceEachOnce(src,
		"int {F}_open({T} *s) {\n    if (!s) return RX_ERR_NULL_ARG;\n", `static int {F}_open_({T} *s, unsigned int *res, size_t r_cap) {
    s->r = res;
    s->r_cap = r_cap;
`,
		"int {F}_set_input(", `int {F}_open({T} *s) {
    if (!s) return RX_ERR_NULL_ARG;
    return {F}_open_(s, s->b, 1);
}

_Static_assert(sizeof({MT}){MGROUPS} == 4 * {ENTRY}, "a result is {ENTRY} 32-bit words");

int {F}_batch_open({T} *s, {MT} *results, size_t batch) {
    if (!s || !results) return RX_ERR_NULL_ARG;
    if (batch == 0 || batch > {MAXBATCH}) return RX_ERR_BAD_BATCH_SIZE;
    return {F}_open_(s, (unsigned int *)results, batch);
}

int {F}_set_input(`)
}
