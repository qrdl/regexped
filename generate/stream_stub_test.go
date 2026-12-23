package generate

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/qrdl/regexped/config"
)

// The EARLY streaming stubs (Phase 3): the Rust and C stubs of a pattern's
// streaming find_func, groups_func and match_func, each built with a hand-written caller,
// merged with the module and run — every input pushed in chunks of 1, 7 and
// 4,096 bytes, a find stream rebased at every NEED INPUT to its keep count —
// and compared operation by operation with Go's regexp. The C stub runs both
// ways: with an allocator (its own malloc / realloc / free, no sysroot
// needed) and with no libc, on the caller's buffers.

const streamStubConfig = `import_module: rx
wasm_file: rx.wasm
output: merged.wasm
patterns:
  - regexp: 'a\w*z|a'
    find_func: unb_find
    streaming: {max_input_buffer: 64KiB}
  - regexp: '[a-z]+@[a-z]+\.com'
    find_func: mail_find
    batch: true
    streaming: {max_input_buffer: 8KiB}
  - regexp: 'ab+c'
    match_func: abc_match
    streaming: true
  - regexp: 'a(?:b*c)?'
    match_func: pre_match
    match_prefix: true
    streaming: true
  - regexp: '(?P<user>[a-z]+)@([a-z]+)(\.com)?'
    groups_func: grp_groups
    batch: true
    streaming: {max_input_buffer: 64KiB}
sets:
  - name: sx
    find: sx_find
    scan_any: sx_any
    scan_all: sx_all
    match_any: sx_many
    match_all: sx_mall
    regexps: ['foo[0-9]+', 'b+', 'q[a-z]*@[a-z]+\.com']
    batch: true
    streaming: true
  - name: so
    find: so_find
    overlapping: true
    regexps: ['fo+[0-9]', 'b+', 'q?[a-z]@']
    batch: true
    streaming: {max_input_buffer: 64KiB}
`

// invokedU32 is the i32 `wasmtime --invoke` printed for line k, as a uint32.
// A value with the top bit set may be printed as a negative number, so the
// signed and the unsigned 32-bit ranges are both taken; anything outside
// them fails the test.
func invokedU32(t *testing.T, k int, out []byte) uint32 {
	t.Helper()
	v, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	// The bounds are tested on the path that converts, in the form a reader
	// (and CodeQL's integer-conversion query) sees to hold at the conversion.
	if err == nil && v >= math.MinInt32 && v <= math.MaxUint32 {
		return uint32(v)
	}
	t.Fatalf("line %d printed %q", k, out)
	return 0
}

var streamStubInputs = []struct {
	piece string
	n     int
}{
	{"x a@b.com yy aaaz aa q@w.com", 1},
	{"a", 5000}, // unb_find re-reads every byte: its notes are asked for
	{"", 1},
	{"abbbc", 1},
	{"zz a@bb.com, aaz ", 300},
	{"ab", 2000},
	{"foo7 bb ", 3},
	{"bbb", 1},
}

var streamStubChunks = []int{1, 7, 4096}

// streamStubOps are the operations in the drivers' order: each stream over
// every input and chunk size — the pattern streams, then the set's.
type streamStubOp struct {
	fn, re   string
	find     bool
	in, chnk int
	prefix   bool // match_prefix: rebased to the keep count at every NEED INPUT
	groups   bool // groups_func: every match's groups hashed
}

// The groups stream's regexp.
const streamStubGroupsRe = `(?P<user>[a-z]+)@([a-z]+)(\.com)?`

// The set sx's members, ids 5, 6, 7 (after the five patterns).
var streamStubSet = []string{`foo[0-9]+`, `b+`, `q[a-z]*@[a-z]+\.com`}

// The overlapping set so's members, ids 5, 6, 7 too (a set's own regexps are
// numbered per set).
var streamStubOverlapSet = []string{`fo+[0-9]`, `b+`, `q?[a-z]@`}

func streamStubOps() []streamStubOp {
	var ops []streamStubOp
	for _, s := range []struct {
		fn, re string
		find   bool
	}{{"unb_find", `a\w*z|a`, true}, {"mail_find", `[a-z]+@[a-z]+\.com`, true}, {"abc_match", `ab+c`, false},
		{"sx_find", "", true}, {"sx_any", "", false}, {"sx_all", "", false}, {"sx_many", "", false}, {"sx_mall", "", false},
		{"pre_match", `a(?:b*c)?`, false}, {"grp_groups", streamStubGroupsRe, true}, {"so_find", "", true}} {
		for i := range streamStubInputs {
			for _, c := range streamStubChunks {
				ops = append(ops, streamStubOp{s.fn, s.re, s.find, i, c, s.fn == "pre_match", s.fn == "grp_groups"})
			}
		}
	}
	return ops
}

// streamStubCheck reports whether got is a right answer to op: Go's hash, or
// for scan_any / match_any one of the matching ids (NONE when none matches).
func streamStubCheck(op streamStubOp, got uint32) (bool, string) {
	x := streamStubInput(op.in)
	ids := func(whole bool) []uint32 {
		var out []uint32
		for k, p := range streamStubSet {
			re := regexp.MustCompile(p)
			if whole {
				re = regexp.MustCompile(`^(?:` + p + `)$`)
			}
			if re.MatchString(x) {
				out = append(out, uint32(5+k))
			}
		}
		return out
	}
	idsHash := func(ids []uint32) uint32 {
		sum := uint32(0)
		for _, id := range ids {
			sum += diffMix(diffBasis, id)
		}
		return diffMix(sum, uint32(len(ids)))
	}
	switch op.fn {
	case "sx_find":
		sum, cnt := uint32(0), 0
		for k, p := range streamStubSet {
			for _, m := range regexp.MustCompile(p).FindAllStringIndex(x, -1) {
				sum += diffMix(diffMix(diffMix(diffBasis, uint32(5+k)), uint32(m[0])), uint32(m[1]))
				cnt++
			}
		}
		w := diffMix(sum, uint32(cnt))
		return got == w, fmt.Sprint(w)
	case "so_find":
		// Every start, each member's match from it (no member reads context).
		sum, cnt := uint32(0), 0
		for k, p := range streamStubOverlapSet {
			re := regexp.MustCompile(`\A(?:` + p + `)`)
			for st := 0; st <= len(x); st++ {
				if m := re.FindStringIndex(x[st:]); m != nil {
					sum += diffMix(diffMix(diffMix(diffBasis, uint32(5+k)), uint32(st)), uint32(st+m[1]))
					cnt++
				}
			}
		}
		w := diffMix(sum, uint32(cnt))
		return got == w, fmt.Sprint(w)
	case "sx_all", "sx_mall":
		w := idsHash(ids(op.fn == "sx_mall"))
		return got == w, fmt.Sprint(w)
	case "sx_any", "sx_many":
		want := ids(op.fn == "sx_many")
		if len(want) == 0 {
			return got == 0xFFFFFFFF, "none"
		}
		for _, id := range want {
			if got == id {
				return true, ""
			}
		}
		return false, fmt.Sprint("one of ", want)
	}
	w := streamStubWant(op)
	return got == w, fmt.Sprint(w)
}

func streamStubInput(i int) string {
	return strings.Repeat(streamStubInputs[i].piece, streamStubInputs[i].n)
}

// streamStubWant is Go's answer, hashed as the drivers hash theirs.
func streamStubWant(op streamStubOp) uint32 {
	x := streamStubInput(op.in)
	if op.prefix {
		if loc := regexp.MustCompile(`\A(?:` + op.re + `)`).FindStringIndex(x); loc != nil {
			return uint32(loc[1])
		}
		return 0xFFFFFFFF
	}
	if !op.find {
		if regexp.MustCompile(`^(?:` + op.re + `)$`).MatchString(x) {
			return uint32(len(x))
		}
		return 0xFFFFFFFF
	}
	h := diffBasis
	if op.groups {
		// Each group's start and end, NONE twice for a group that took no part.
		ms := regexp.MustCompile(op.re).FindAllStringSubmatchIndex(x, -1)
		for _, m := range ms {
			for _, v := range m {
				h = diffMix(h, uint32(v)) //nolint:gosec // -1 is NONE
			}
		}
		return diffMix(h, uint32(len(ms)))
	}
	ms := regexp.MustCompile(op.re).FindAllStringIndex(x, -1)
	for _, m := range ms {
		h = diffMix(diffMix(h, uint32(m[0])), uint32(m[1]))
	}
	return diffMix(h, uint32(len(ms)))
}

func streamStubInputsLiteral(open, sep, close string) string {
	var parts []string
	for _, in := range streamStubInputs {
		parts = append(parts, open+strconv.Quote(in.piece)+sep+strconv.Itoa(in.n)+close)
	}
	return strings.Join(parts, ", ")
}

func streamStubRustDriver() string {
	return `include!("stubs.rs");
use rx::*;

const BASIS: u32 = 2166136261;
const NONE: u32 = 0xFFFFFFFF;
const ERR: u32 = 0xFFFFFFFE;
fn mix(h: u32, x: u32) -> u32 { (h ^ x).wrapping_mul(16777619) }

const INPUTS: &[(&str, usize)] = &[` + streamStubInputsLiteral("(", ", ", ")") + `];
const CHUNKS: &[usize] = &[1, 7, 4096];

macro_rules! drive_find {
    ($open:expr, $x:expr, $c:expr) => {{
        let x: &[u8] = $x;
        let c: usize = $c;
        let mut s = match $open { Ok(s) => s, Err(_) => return mix(BASIS, ERR) };
        let (mut h, mut cnt, mut base, mut pushed, mut sent, mut fin) = (BASIS, 0u32, 0usize, 0usize, 0usize, false);
        loop {
            match s.step() {
                Err(_) => return mix(BASIS, ERR),
                Ok(Step::Match((a, b))) => {
                    h = mix(mix(h, (a + base) as u32), (b + base) as u32);
                    cnt += 1;
                }
                Ok(Step::Done) => break,
                Ok(Step::NeedInput(keep)) => {
                    if fin || s.rebase(keep).is_err() {
                        return mix(BASIS, ERR);
                    }
                    base = pushed - keep;
                    if sent == x.len() {
                        if s.finish().is_err() {
                            return mix(BASIS, ERR);
                        }
                        fin = true;
                        continue;
                    }
                    let end = (sent + c).min(x.len());
                    match s.push(&x[sent..end]) {
                        Ok(Pushed::Taken(n)) => {
                            sent += n;
                            pushed += n;
                        }
                        Ok(Pushed::Complete) => {}
                        Err(_) => return mix(BASIS, ERR),
                    }
                }
            }
        }
        mix(h, cnt)
    }};
}

fn unb(x: &[u8], c: usize) -> u32 { drive_find!(unb_find(), x, c) }

fn grp(x: &[u8], c: usize) -> u32 {
    let mut s = match grp_groups_batch(3) { Ok(s) => s, Err(_) => return mix(BASIS, ERR) };
    let (mut h, mut cnt, mut base, mut pushed, mut sent, mut fin) = (BASIS, 0u32, 0usize, 0usize, 0usize, false);
    loop {
        match s.step() {
            Err(_) => return mix(BASIS, ERR),
            Ok(Step::Match(g)) => {
                if g.len() != grp_groups_count || g[grp_groups_user].is_none() {
                    return mix(BASIS, ERR);
                }
                for sp in g {
                    match sp {
                        Some(sp) => h = mix(mix(h, (sp.start + base) as u32), (sp.end + base) as u32),
                        None => h = mix(mix(h, NONE), NONE),
                    }
                }
                cnt += 1;
            }
            Ok(Step::Done) => break,
            Ok(Step::NeedInput(keep)) => {
                if fin || s.rebase(keep).is_err() {
                    return mix(BASIS, ERR);
                }
                base = pushed - keep;
                if sent == x.len() {
                    if s.finish().is_err() {
                        return mix(BASIS, ERR);
                    }
                    fin = true;
                    continue;
                }
                let end = (sent + c).min(x.len());
                match s.push(&x[sent..end]) {
                    Ok(Pushed::Taken(n)) => {
                        sent += n;
                        pushed += n;
                    }
                    Ok(Pushed::Complete) => {}
                    Err(_) => return mix(BASIS, ERR),
                }
            }
        }
    }
    mix(h, cnt)
}
fn mail(x: &[u8], c: usize) -> u32 { drive_find!(mail_find_batch(4), x, c) }

// A set's find stream: the results' hash summed, so their order does not
// matter (an overlapping set's results come in no fixed order).
macro_rules! drive_set {
    ($open:expr, $x:expr, $c:expr) => {{
    let x: &[u8] = $x;
    let c: usize = $c;
    let mut s = match $open { Ok(s) => s, Err(_) => return mix(BASIS, ERR) };
    let (mut sum, mut cnt, mut base, mut pushed, mut sent, mut fin) = (0u32, 0u32, 0usize, 0usize, 0usize, false);
    loop {
        match s.step() {
            Err(_) => return mix(BASIS, ERR),
            Ok(Step::Match(m)) => {
                sum = sum.wrapping_add(mix(mix(mix(BASIS, m.pattern_id as u32), (m.start + base) as u32), (m.end + base) as u32));
                cnt += 1;
            }
            Ok(Step::Done) => break,
            Ok(Step::NeedInput(keep)) => {
                if fin || s.rebase(keep).is_err() {
                    return mix(BASIS, ERR);
                }
                base = pushed - keep;
                if sent == x.len() {
                    if s.finish().is_err() {
                        return mix(BASIS, ERR);
                    }
                    fin = true;
                    continue;
                }
                let end = (sent + c).min(x.len());
                match s.push(&x[sent..end]) {
                    Ok(Pushed::Taken(n)) => {
                        sent += n;
                        pushed += n;
                    }
                    Ok(Pushed::Complete) => {}
                    Err(_) => return mix(BASIS, ERR),
                }
            }
        }
    }
    mix(sum, cnt)
    }};
}
fn sx(x: &[u8], c: usize) -> u32 { drive_set!(sx_find_batch(2), x, c) }
fn so(x: &[u8], c: usize) -> u32 { drive_set!(so_find_batch(2), x, c) }

// An id stream: a step after every push (the stream keeps what it found),
// then finish and the rest. any: the id (NONE for none); else a sum.
macro_rules! drive_ids {
    ($open:expr, $x:expr, $c:expr, $any:expr) => {{
        let x: &[u8] = $x;
        let c: usize = $c;
        let mut s = match $open { Ok(s) => s, Err(_) => return ERR };
        let mut ids: Vec<u32> = Vec::new();
        let mut sent = 0;
        let mut complete = false;
        while sent < x.len() && !complete {
            let end = (sent + c).min(x.len());
            match s.push(&x[sent..end]) {
                Ok(Pushed::Taken(n)) => sent += n,
                Ok(Pushed::Complete) => complete = true,
                Err(_) => return ERR,
            }
            loop {
                match s.step() {
                    Ok(Step::Match(id)) => ids.push(id as u32),
                    Ok(_) => break,
                    Err(_) => return ERR,
                }
            }
        }
        if s.finish().is_err() {
            return ERR;
        }
        loop {
            match s.step() {
                Ok(Step::Match(id)) => ids.push(id as u32),
                Ok(Step::Done) => break,
                _ => return ERR,
            }
        }
        if $any {
            match ids.len() {
                0 => NONE,
                1 => ids[0],
                _ => ERR,
            }
        } else {
            let mut sum = 0u32;
            for &id in &ids {
                sum = sum.wrapping_add(mix(BASIS, id));
            }
            mix(sum, ids.len() as u32)
        }
    }};
}

fn sx_a(x: &[u8], c: usize) -> u32 { drive_ids!(sx_any(), x, c, true) }
fn sx_l(x: &[u8], c: usize) -> u32 { drive_ids!(sx_all(), x, c, false) }
fn sx_ma(x: &[u8], c: usize) -> u32 { drive_ids!(sx_many(), x, c, true) }
fn sx_ml(x: &[u8], c: usize) -> u32 { drive_ids!(sx_mall(), x, c, false) }

fn abc(x: &[u8], c: usize) -> u32 {
    let mut s = match abc_match() { Ok(s) => s, Err(_) => return ERR };
    let mut sent = 0;
    while sent < x.len() {
        let end = (sent + c).min(x.len());
        match s.push(&x[sent..end]) {
            Ok(Pushed::Taken(n)) => sent += n,
            Ok(Pushed::Complete) => break,
            Err(_) => return ERR,
        }
    }
    if s.finish().is_err() {
        return ERR;
    }
    let mut ans = NONE;
    loop {
        match s.step() {
            Ok(Step::Match(end)) => ans = end as u32,
            Ok(Step::Done) => return ans,
            _ => return ERR,
        }
    }
}

fn pre(x: &[u8], c: usize) -> u32 {
    let mut s = match pre_match() { Ok(s) => s, Err(_) => return ERR };
    let (mut ans, mut base, mut pushed, mut sent, mut fin) = (NONE, 0usize, 0usize, 0usize, false);
    loop {
        match s.step() {
            Ok(Step::Match(end)) => ans = (end + base) as u32,
            Ok(Step::Done) => return ans,
            Ok(Step::NeedInput(keep)) => {
                if fin || s.rebase(keep).is_err() {
                    return ERR;
                }
                base = pushed - keep;
                if sent == x.len() {
                    if s.finish().is_err() {
                        return ERR;
                    }
                    fin = true;
                    continue;
                }
                let end = (sent + c).min(x.len());
                match s.push(&x[sent..end]) {
                    Ok(Pushed::Taken(n)) => {
                        sent += n;
                        pushed += n;
                    }
                    Ok(Pushed::Complete) => {}
                    Err(_) => return ERR,
                }
            }
            Err(_) => return ERR,
        }
    }
}

fn main() {
    // "big": the two checks of a one-shot chunk of more than 64 MiB alone.
    if std::env::args().nth(1).as_deref() == Some("big") {
        println!("{} {}", big(), bigover());
        return;
    }
    // "batch": a batch size refused, and one kept to, alone.
    if std::env::args().nth(1).as_deref() == Some("batch") {
        println!("{}", batch());
        return;
    }
    for f in [unb as fn(&[u8], usize) -> u32, mail, abc, sx, sx_a, sx_l, sx_ma, sx_ml, pre, grp, so] {
        for &(p, n) in INPUTS {
            let x = p.repeat(n).into_bytes();
            for &c in CHUNKS {
                println!("{}", f(&x, c));
            }
        }
    }
}

// A one-shot chunk of more than 64 MiB, which a wasi 0.3.0 component's stub
// pushes in pieces: an a and BIG_RUN b's (abc_match is ab+c, undecided over
// all of them).
const BIG_RUN: usize = 65 << 20;

fn big_chunk() -> Vec<u8> {
    let mut x = vec![b'b'; BIG_RUN + 1];
    x[0] = b'a';
    x
}

// A batch size of none, or of more results than 2 GiB of them: refused at the
// opening. A stream opened with no batch size beside it works as ever.
fn batch() -> u32 {
    let bad = matches!(mail_find_batch(0), Err(Error::BadBatchSize))
        && matches!(mail_find_batch(1 << 28), Err(Error::BadBatchSize))
        && matches!(grp_groups_batch(0), Err(Error::BadBatchSize))
        && matches!(grp_groups_batch(1 << 28), Err(Error::BadBatchSize))
        && matches!(sx_find_batch(0), Err(Error::BadBatchSize))
        && matches!(sx_find_batch(1 << 28), Err(Error::BadBatchSize));
    let mut s = match mail_find() { Ok(s) => s, Err(_) => return 0 };
    let ok = matches!(s.push(b"a@b.com c@d.com "), Ok(Pushed::Taken(16)))
        && s.finish().is_ok()
        && matches!(s.step(), Ok(Step::Match((0, 7))))
        && matches!(s.step(), Ok(Step::Match((8, 15))))
        && matches!(s.step(), Ok(Step::Done));
    (bad && ok) as u32
}

// The chunk in ONE push: all of it taken, and the match ends where it does in
// the whole input.
fn big() -> u32 {
    let x = big_chunk();
    let mut s = match abc_match() { Ok(s) => s, Err(_) => return 0 };
    let ok = matches!(s.push(&x), Ok(Pushed::Taken(n)) if n == x.len())
        && matches!(s.push(b"c"), Ok(Pushed::Taken(1)))
        && s.finish().is_ok()
        && matches!(s.step(), Ok(Step::Match(end)) if end == x.len() + 1)
        && matches!(s.step(), Ok(Step::Done));
    ok as u32
}

// The chunk pushed where its FIRST piece fits below 2^32 - 1 and the whole
// does not: position overflow for the whole chunk, none of it scanned — a
// stream that had scanned the first piece's a and b's would not match the
// abbc pushed next.
fn bigover() -> u32 {
    let x = big_chunk();
    let mut s = match abc_match() { Ok(s) => s, Err(_) => return 0 };
    let ok = s.rebase(0xFBFF_FF00).is_ok()
        && matches!(s.push(&x), Err(Error::PositionOverflow))
        && matches!(s.push(b"abbc"), Ok(Pushed::Taken(4)))
        && s.finish().is_ok()
        && matches!(s.step(), Ok(Step::Match(end)) if end as u64 == 0xFBFF_FF04)
        && matches!(s.step(), Ok(Step::Done));
    ok as u32
}
`
}

// streamStubCDriver: line(k) answers operation k. alloc: the C stub uses
// malloc / realloc (this driver's own arena); otherwise the caller's buffers.
func streamStubCDriver(alloc bool) string {
	var b strings.Builder
	if alloc {
		b.WriteString(`#include "stubs.h"
void *memset(void *d, int c, size_t n) {
    volatile unsigned char *p = d;
    while (n--) {
        *p++ = (unsigned char)c;
    }
    return d;
}
static unsigned char arena[8 << 20];
static size_t top;
static int fail_alloc;
/* Every block handed out scribbled over: the module clears the notes it uses. */
void *malloc(size_t n) {
    if (fail_alloc) return 0;
    n = (n + 15) & ~(size_t)15;
    if (top + n + 16 > sizeof arena) return 0;
    size_t *h = (size_t *)(arena + top);
    *h = n;
    top += 16 + n;
    volatile unsigned char *v = arena + top - n;
    for (size_t i = 0; i < n; i++) {
        v[i] = 0xC3;
    }
    return arena + top - n;
}
void free(void *p) { (void)p; }
/* memcpy / memmove: the stub copies with them where libc is there. */
void *memcpy(void *d, const void *src, size_t n) {
    volatile unsigned char *p = d;
    const unsigned char *q = src;
    for (size_t i = 0; i < n; i++) {
        p[i] = q[i];
    }
    return d;
}
void *memmove(void *d, const void *src, size_t n) {
    volatile unsigned char *p = d;
    const unsigned char *q = src;
    if (p < q) {
        for (size_t i = 0; i < n; i++) {
            p[i] = q[i];
        }
    } else {
        while (n--) {
            p[n] = q[n];
        }
    }
    return d;
}
void *realloc(void *p, size_t n) {
    unsigned char *q = malloc(n);
    if (q && p) {
        size_t o = *(size_t *)((unsigned char *)p - 16);
        volatile unsigned char *v = q;
        for (size_t i = 0; i < o && i < n; i++) {
            v[i] = ((unsigned char *)p)[i];
        }
    }
    return q;
}
#define GIVE(f, s)

/* malloc failing: every push answers out of memory, the first (no input
   buffer yet) and every later one; once malloc works again a push takes
   its bytes. */
__attribute__((export_name("oom")))
unsigned oom(void) {
    rx_mail_find_stream_t s;
    unsigned char text[4];
    unsigned ok = 1;
    volatile unsigned char *t = text;
    for (size_t k = 0; k < sizeof text; k++) {
        t[k] = 'x';
    }
    if (mail_find_open(&s) != 0) return 0;
    fail_alloc = 1;
    for (int k = 0; k < 3; k++) {
        if (mail_find_push(&s, text, sizeof text) != RX_ERR_OUT_OF_MEMORY) {
            ok = 0;
        }
    }
    fail_alloc = 0;
    if (mail_find_push(&s, text, sizeof text) != (int)sizeof text) {
        ok = 0;
    }
    mail_find_close(&s);
    return ok;
}
`)
	} else {
		b.WriteString(`#include "stubs.h"
static unsigned char in_buf[140000], notes_buf[4 << 20];
/* N is handed over scribbled over: the module clears what it uses. */
static void scribble_notes(void) {
    volatile unsigned char *p = notes_buf;
    for (size_t k = 0; k < sizeof notes_buf; k++) {
        p[k] = 0xC3;
    }
}
#define GIVE(f, s) do { \
    scribble_notes(); \
    if (f##_set_input(&s, in_buf, f##_input_min() > 64 ? f##_input_min() : 64) != 0) return ERRV; \
    if (f##_notes_max() && f##_set_notes(&s, notes_buf, f##_notes_max()) != 0) return ERRV; \
} while (0)

/* The caller's buffer full of bytes no match can start at, not stepped over: push takes none and
   answers 0, not an error; after a step the next push takes bytes. */
__attribute__((export_name("full")))
unsigned full(void) {
    rx_mail_find_stream_t s;
    rx_match_t m;
    static unsigned char text[20000];
    size_t cap = mail_find_input_min();
    unsigned ok = 0;
    volatile unsigned char *t = text;
    for (size_t k = 0; k < sizeof text; k++) {
        t[k] = ' ';
    }
    if (cap >= sizeof text || mail_find_open(&s) != 0) return 0;
    if (mail_find_set_input(&s, in_buf, cap) == 0 &&
        mail_find_set_notes(&s, notes_buf, mail_find_notes_max()) == 0 &&
        mail_find_push(&s, text, cap) == (int)cap &&
        mail_find_push(&s, text, 1) == 0 &&
        mail_find_step(&s, &m) == RX_STEP_NEED_INPUT &&
        mail_find_push(&s, text, 1) == 1) {
        ok = 1;
    }
    mail_find_close(&s);
    return ok;
}

/* Runs of 100 letters, never z, over more bytes than unb_find's buffer
   (a\w*z|a reads from each a to the run's end, then re-reads from the kept
   bytes): the buffer fills and the bytes kept are moved to its start (the
   stub's RX_STREAM_MOVE_), then re-read. The letters vary, so bytes not moved
   differ from those that should have been. Every a is a match of its own,
   found where it is. */
static unsigned char runs[101 * 2000];
__attribute__((export_name("moved")))
unsigned moved(void) {
    rx_unb_find_stream_t s;
    rx_match_t m;
    size_t sent = 0;
    size_t next = 0;
    unsigned ok = 1;
    for (size_t k = 0; k < sizeof runs; k++) {
        unsigned char c = (unsigned char)('a' + (k * 7 + k / 101) % 25);
        runs[k] = k % 101 == 100 ? ' ' : c;
    }
    if (unb_find_open(&s) != 0) return 0;
    scribble_notes();
    if (unb_find_set_input(&s, in_buf, unb_find_input_min()) != 0 ||
        unb_find_set_notes(&s, notes_buf, unb_find_notes_max()) != 0) {
        unb_find_close(&s);
        return 0;
    }
    for (;;) {
        int r = unb_find_step(&s, &m);
        if (r == RX_STEP_MATCH) {
            while (next < sizeof runs && runs[next] != 'a') {
                next++;
            }
            if (m.start != next || m.end != next + 1) {
                ok = 0;
            }
            next++;
            continue;
        }
        if (r == RX_STEP_DONE) {
            break;
        }
        if (r != RX_STEP_NEED_INPUT) {
            ok = 0;
            break;
        }
        if (sent == sizeof runs) {
            if (unb_find_finish(&s) != 0) {
                ok = 0;
                break;
            }
            continue;
        }
        size_t n = sizeof runs - sent < 4096 ? sizeof runs - sent : 4096;
        int t = unb_find_push(&s, runs + sent, n);
        if (t < 0) {
            ok = 0;
            break;
        }
        sent += (size_t)t;
    }
    unb_find_close(&s);
    while (next < sizeof runs && runs[next] != 'a') {
        next++;
    }
    return ok && next == sizeof runs;
}
`)
	}
	fmt.Fprintf(&b, `
#define BASIS 2166136261u
#define NONE 0xFFFFFFFFu
#define ERRV 0xFFFFFFFEu
static unsigned mix(unsigned h, unsigned x) { h ^= x; return h * 16777619u; }
static const struct { const char *p; int n; } inputs[] = {%s};
static const size_t chunks[] = {1, 7, 4096};
static unsigned char x[16384];

static size_t build(int i) {
    size_t k = 0, l = 0;
    while (inputs[i].p[l]) l++;
    for (int r = 0; r < inputs[i].n; r++)
        for (size_t c = 0; c < l; c++) x[k++] = (unsigned char)inputs[i].p[c];
    return k;
}

#define DRIVE_FIND(f, open) \
static unsigned f##_drive(size_t len, size_t c) { \
    rx_##f##_stream_t s; \
    rx_match_t m; \
    unsigned h = BASIS, cnt = 0; \
    size_t base = 0, pushed = 0, sent = 0; \
    int fin = 0, r; \
    if (open != 0) return mix(BASIS, ERRV); \
    GIVE(f, s); \
    for (;;) { \
        r = f##_step(&s, &m); \
        if (r < 0) break; \
        if (r == RX_STEP_DONE) break; \
        if (r == RX_STEP_MATCH) { \
            h = mix(mix(h, (unsigned)(m.start + base)), (unsigned)(m.end + base)); \
            cnt++; \
            continue; \
        } \
        size_t keep = (size_t)m.start; \
        if (fin || f##_rebase(&s, keep) != 0) { r = -100; break; } \
        base = pushed - keep; \
        if (sent == len) { \
            if (f##_finish(&s) != 0) { r = -100; break; } \
            fin = 1; \
            continue; \
        } \
        size_t n = len - sent < c ? len - sent : c; \
        int t = f##_push(&s, x + sent, n); \
        if (t == RX_PUSH_COMPLETE) continue; \
        if (t < 0) { r = t; break; } \
        sent += (size_t)t; \
        pushed += (size_t)t; \
    } \
    f##_close(&s); \
    return r < 0 ? mix(BASIS, ERRV) : mix(h, cnt); \
}
static rx_match_t mail_res[4];
static rx_set_match_t set_res[2];
static rx_stream_group_t grp_res[3 * GRP_GROUPS_GROUPS];
DRIVE_FIND(unb_find, unb_find_open(&s))
DRIVE_FIND(mail_find, mail_find_batch_open(&s, mail_res, 4))

static unsigned abc_drive(size_t len, size_t c) {
    rx_abc_match_stream_t s;
    rx_match_t m;
    unsigned ans = NONE;
    if (abc_match_open(&s) != 0) return ERRV;
    for (size_t sent = 0; sent < len;) {
        size_t n = len - sent < c ? len - sent : c;
        int t = abc_match_push(&s, x + sent, n);
        if (t == RX_PUSH_COMPLETE) break;
        if (t < 0) { abc_match_close(&s); return ERRV; }
        sent += (size_t)t;
    }
    if (abc_match_finish(&s) != 0) { abc_match_close(&s); return ERRV; }
    for (;;) {
        int r = abc_match_step(&s, &m);
        if (r == RX_STEP_MATCH) { ans = (unsigned)m.end; continue; }
        abc_match_close(&s);
        return r == RX_STEP_DONE ? ans : ERRV;
    }
}

static unsigned sx_drive(size_t len, size_t c) {
    rx_sx_find_stream_t s;
    rx_set_match_t m;
    unsigned sum = 0, cnt = 0;
    size_t base = 0, pushed = 0, sent = 0;
    int fin = 0, r;
    if (sx_find_batch_open(&s, set_res, 2) != 0) return mix(BASIS, ERRV);
    GIVE(sx_find, s);
    for (;;) {
        r = sx_find_step(&s, &m);
        if (r < 0) break;
        if (r == RX_STEP_DONE) break;
        if (r == RX_STEP_MATCH) {
            sum += mix(mix(mix(BASIS, (unsigned)m.pattern_id), (unsigned)(m.start + base)), (unsigned)(m.end + base));
            cnt++;
            continue;
        }
        size_t keep = (size_t)m.start;
        if (fin || sx_find_rebase(&s, keep) != 0) { r = -100; break; }
        base = pushed - keep;
        if (sent == len) {
            if (sx_find_finish(&s) != 0) { r = -100; break; }
            fin = 1;
            continue;
        }
        size_t n = len - sent < c ? len - sent : c;
        int t = sx_find_push(&s, x + sent, n);
        if (t == RX_PUSH_COMPLETE) continue;
        if (t < 0) { r = t; break; }
        sent += (size_t)t;
        pushed += (size_t)t;
    }
    sx_find_close(&s);
    return r < 0 ? mix(BASIS, ERRV) : mix(sum, cnt);
}

static unsigned so_drive(size_t len, size_t c) {
    rx_so_find_stream_t s;
    rx_set_match_t m;
    unsigned sum = 0, cnt = 0;
    size_t base = 0, pushed = 0, sent = 0;
    int fin = 0, r;
    if (so_find_batch_open(&s, set_res, 2) != 0) return mix(BASIS, ERRV);
    GIVE(so_find, s);
    for (;;) {
        r = so_find_step(&s, &m);
        if (r < 0) break;
        if (r == RX_STEP_DONE) break;
        if (r == RX_STEP_MATCH) {
            sum += mix(mix(mix(BASIS, (unsigned)m.pattern_id), (unsigned)(m.start + base)), (unsigned)(m.end + base));
            cnt++;
            continue;
        }
        size_t keep = (size_t)m.start;
        if (fin || so_find_rebase(&s, keep) != 0) { r = -100; break; }
        base = pushed - keep;
        if (sent == len) {
            if (so_find_finish(&s) != 0) { r = -100; break; }
            fin = 1;
            continue;
        }
        size_t n = len - sent < c ? len - sent : c;
        int t = so_find_push(&s, x + sent, n);
        if (t == RX_PUSH_COMPLETE) continue;
        if (t < 0) { r = t; break; }
        sent += (size_t)t;
        pushed += (size_t)t;
    }
    so_find_close(&s);
    return r < 0 ? mix(BASIS, ERRV) : mix(sum, cnt);
}

static unsigned grp_drive(size_t len, size_t c) {
    rx_grp_groups_stream_t s;
    rx_stream_group_t g[GRP_GROUPS_GROUPS];
    unsigned h = BASIS, cnt = 0;
    size_t base = 0, pushed = 0, sent = 0;
    int fin = 0, r;
    if (grp_groups_batch_open(&s, grp_res, 3) != 0) return mix(BASIS, ERRV);
    GIVE(grp_groups, s);
    for (;;) {
        r = grp_groups_step(&s, g);
        if (r < 0) break;
        if (r == RX_STEP_DONE) break;
        if (r == RX_STEP_MATCH) {
            for (int k = 0; k < GRP_GROUPS_GROUPS; k++) {
                if (g[k].start == RX_GROUP_UNSET) {
                    h = mix(mix(h, NONE), NONE);
                } else {
                    h = mix(mix(h, (unsigned)(g[k].start + base)), (unsigned)(g[k].end + base));
                }
            }
            cnt++;
            continue;
        }
        size_t keep = g[0].start;
        if (fin || grp_groups_rebase(&s, keep) != 0) {
            r = -100;
            break;
        }
        base = pushed - keep;
        if (sent == len) {
            if (grp_groups_finish(&s) != 0) {
                r = -100;
                break;
            }
            fin = 1;
            continue;
        }
        size_t n = len - sent < c ? len - sent : c;
        int t = grp_groups_push(&s, x + sent, n);
        if (t == RX_PUSH_COMPLETE) continue;
        if (t < 0) {
            r = t;
            break;
        }
        sent += (size_t)t;
        pushed += (size_t)t;
    }
    grp_groups_close(&s);
    return r < 0 ? mix(BASIS, ERRV) : mix(h, cnt);
}

static unsigned pre_drive(size_t len, size_t c) {
    rx_pre_match_stream_t s;
    rx_match_t m;
    unsigned ans = NONE;
    size_t base = 0, pushed = 0, sent = 0;
    int fin = 0;
    if (pre_match_open(&s) != 0) return ERRV;
    for (;;) {
        int r = pre_match_step(&s, &m);
        if (r == RX_STEP_MATCH) {
            ans = (unsigned)(m.end + base);
            continue;
        }
        if (r == RX_STEP_DONE) break;
        if (r != RX_STEP_NEED_INPUT || fin || pre_match_rebase(&s, m.start) != 0) {
            ans = ERRV;
            break;
        }
        base = pushed - (size_t)m.start;
        if (sent == len) {
            if (pre_match_finish(&s) != 0) {
                ans = ERRV;
                break;
            }
            fin = 1;
            continue;
        }
        size_t n = len - sent < c ? len - sent : c;
        int t = pre_match_push(&s, x + sent, n);
        if (t == RX_PUSH_COMPLETE) continue;
        if (t < 0) {
            ans = ERRV;
            break;
        }
        sent += (size_t)t;
        pushed += (size_t)t;
    }
    pre_match_close(&s);
    return ans;
}

#define DRIVE_IDS(f, any) \
static unsigned f##_drive(size_t len, size_t c) { \
    rx_##f##_stream_t s; \
    int id; \
    unsigned sum = 0, cnt = 0, first = NONE; \
    int complete = 0, r; \
    if (f##_open(&s) != 0) return ERRV; \
    for (size_t sent = 0; sent < len && !complete;) { \
        size_t n = len - sent < c ? len - sent : c; \
        int t = f##_push(&s, x + sent, n); \
        if (t == RX_PUSH_COMPLETE) complete = 1; \
        else if (t < 0) { f##_close(&s); return ERRV; } \
        else sent += (size_t)t; \
        while ((r = f##_step(&s, &id)) == RX_STEP_MATCH) { \
            sum += mix(BASIS, (unsigned)id); cnt++; if (first == NONE) first = (unsigned)id; \
        } \
        if (r < 0) { f##_close(&s); return ERRV; } \
    } \
    if (f##_finish(&s) != 0) { f##_close(&s); return ERRV; } \
    while ((r = f##_step(&s, &id)) == RX_STEP_MATCH) { \
        sum += mix(BASIS, (unsigned)id); cnt++; if (first == NONE) first = (unsigned)id; \
    } \
    f##_close(&s); \
    if (r != RX_STEP_DONE) return ERRV; \
    if (any) return cnt > 1 ? ERRV : first; \
    return mix(sum, cnt); \
}
DRIVE_IDS(sx_any, 1)
DRIVE_IDS(sx_all, 0)
DRIVE_IDS(sx_many, 1)
DRIVE_IDS(sx_mall, 0)

/* Positions at 2 GiB or later (rebased there) are reported, and read as
   they are: a match_func stream's end, a find stream's start and end. */
__attribute__((export_name("far")))
unsigned far(void) {
    rx_abc_match_stream_t s;
    rx_mail_find_stream_t f;
    rx_match_t m;
    unsigned ok = 0;
    if (abc_match_open(&s) != 0) return 0;
    if (abc_match_rebase(&s, 0x80000000u) == 0 &&
        abc_match_push(&s, (const unsigned char *)"abbc", 4) == 4 &&
        abc_match_finish(&s) == 0 &&
        abc_match_step(&s, &m) == RX_STEP_MATCH &&
        (unsigned long long)m.end == 0x80000004ull &&
        abc_match_step(&s, &m) == RX_STEP_DONE) {
        ok = 1;
    }
    abc_match_close(&s);
    if (!ok || mail_find_open(&f) != 0) return 0;
    GIVE(mail_find, f);
    ok = 0;
    if (mail_find_rebase(&f, 0xFFFFFF00u) == 0 &&
        mail_find_push(&f, (const unsigned char *)" ab@cd.com", 10) == 10 &&
        mail_find_finish(&f) == 0 &&
        mail_find_step(&f, &m) == RX_STEP_MATCH &&
        (unsigned long long)m.start == 0xFFFFFF01ull &&
        (unsigned long long)m.end == 0xFFFFFF0Aull &&
        mail_find_step(&f, &m) == RX_STEP_DONE) {
        ok = 1;
    }
    mail_find_close(&f);
    /* A groups stream's group positions past 2 GiB, and a group that took
       no part. */
    rx_grp_groups_stream_t gs;
    rx_stream_group_t g[GRP_GROUPS_GROUPS];
    if (!ok || grp_groups_open(&gs) != 0) return 0;
    GIVE(grp_groups, gs);
    ok = 0;
    if (grp_groups_rebase(&gs, 0xFFFFFF00u) == 0 &&
        grp_groups_push(&gs, (const unsigned char *)" ab@cd.com x@y", 14) == 14 &&
        grp_groups_finish(&gs) == 0 &&
        grp_groups_step(&gs, g) == RX_STEP_MATCH &&
        (unsigned long long)g[0].start == 0xFFFFFF01ull &&
        (unsigned long long)g[0].end == 0xFFFFFF0Aull &&
        (unsigned long long)g[2].start == 0xFFFFFF04ull &&
        (unsigned long long)g[3].end == 0xFFFFFF0Aull &&
        grp_groups_step(&gs, g) == RX_STEP_MATCH &&
        (unsigned long long)g[1].start == 0xFFFFFF0Bull &&
        g[3].start == RX_GROUP_UNSET && g[3].end == RX_GROUP_UNSET &&
        grp_groups_step(&gs, g) == RX_STEP_DONE) {
        ok = 1;
    }
    grp_groups_close(&gs);
    /* A groups stream refuses rebase to 2^32 - 1, and is unchanged. */
    if (!ok || grp_groups_open(&gs) != 0) return 0;
    GIVE(grp_groups, gs);
    ok = grp_groups_rebase(&gs, 0xFFFFFFFFu) == RX_ERR_POSITION_OVERFLOW &&
         grp_groups_rebase(&gs, 0xFFFFFF00u) == 0;
    grp_groups_close(&gs);
    return ok;
}

/* A batch size of none, or of more results than 2 GiB of them, is refused. */
__attribute__((export_name("badbatch")))
unsigned badbatch(void) {
    rx_mail_find_stream_t f;
    rx_grp_groups_stream_t g;
    rx_sx_find_stream_t s;
    return mail_find_batch_open(&f, mail_res, 0) == RX_ERR_BAD_BATCH_SIZE &&
           mail_find_batch_open(&f, mail_res, (size_t)1 << 28) == RX_ERR_BAD_BATCH_SIZE &&
           mail_find_batch_open(&f, 0, 4) == RX_ERR_NULL_ARG &&
           grp_groups_batch_open(&g, grp_res, 0) == RX_ERR_BAD_BATCH_SIZE &&
           grp_groups_batch_open(&g, grp_res, (size_t)1 << 28) == RX_ERR_BAD_BATCH_SIZE &&
           sx_find_batch_open(&s, set_res, 0) == RX_ERR_BAD_BATCH_SIZE &&
           sx_find_batch_open(&s, set_res, (size_t)1 << 28) == RX_ERR_BAD_BATCH_SIZE;
}

/* A one-shot chunk of more than 64 MiB, which a wasi 0.3.0 component's stub
   pushes in pieces: an a and BIG_RUN b's (abc_match is ab+c, undecided over
   all of them), in memory grown for it. */
#define BIG_RUN (65u << 20)
#define BIG_LEN (BIG_RUN + 1)
static unsigned char *big_chunk(void) {
    size_t base = __builtin_wasm_memory_grow(0, (BIG_LEN + 65535) / 65536);
    if (base == (size_t)-1) return 0;
    volatile unsigned char *p = (unsigned char *)(base * 65536);
    p[0] = 'a';
    for (size_t k = 1; k < BIG_LEN; k++) {
        p[k] = 'b';
    }
    return (unsigned char *)(base * 65536);
}

/* The chunk in ONE push: all of it taken, and the match ends where it does
   in the whole input. */
__attribute__((export_name("big")))
unsigned big(void) {
    rx_abc_match_stream_t s;
    rx_match_t m;
    unsigned ok = 0;
    unsigned char *p = big_chunk();
    if (!p || abc_match_open(&s) != 0) return 0;
    if (abc_match_push(&s, p, BIG_LEN) == (int)BIG_LEN &&
        abc_match_push(&s, (const unsigned char *)"c", 1) == 1 &&
        abc_match_finish(&s) == 0 &&
        abc_match_step(&s, &m) == RX_STEP_MATCH &&
        (unsigned long long)m.end == BIG_LEN + 1ull &&
        abc_match_step(&s, &m) == RX_STEP_DONE) {
        ok = 1;
    }
    abc_match_close(&s);
    return ok;
}

/* The chunk pushed where its FIRST piece fits below 2^32 - 1 and the whole
   does not: position overflow for the whole chunk, none of it scanned — a
   stream that had scanned the first piece's a and b's would not match the
   abbc pushed next. */
__attribute__((export_name("bigover")))
unsigned bigover(void) {
    rx_abc_match_stream_t s;
    rx_match_t m;
    unsigned ok = 0;
    unsigned char *p = big_chunk();
    if (!p || abc_match_open(&s) != 0) return 0;
    if (abc_match_rebase(&s, 0xFBFFFF00u) == 0 &&
        abc_match_push(&s, p, BIG_LEN) == RX_ERR_POSITION_OVERFLOW &&
        abc_match_push(&s, (const unsigned char *)"abbc", 4) == 4 &&
        abc_match_finish(&s) == 0 &&
        abc_match_step(&s, &m) == RX_STEP_MATCH &&
        (unsigned long long)m.end == 0xFBFFFF04ull &&
        abc_match_step(&s, &m) == RX_STEP_DONE) {
        ok = 1;
    }
    abc_match_close(&s);
    return ok;
}

__attribute__((export_name("line")))
unsigned line(int k) {
    int per = (int)(sizeof inputs / sizeof inputs[0]) * 3;
    int f = k / per, i = (k %% per) / 3;
    size_t c = chunks[k %% 3], len = build(i);
    switch (f) {
    case 0: return unb_find_drive(len, c);
    case 1: return mail_find_drive(len, c);
    case 2: return abc_drive(len, c);
    case 3: return sx_drive(len, c);
    case 4: return sx_any_drive(len, c);
    case 5: return sx_all_drive(len, c);
    case 6: return sx_many_drive(len, c);
    case 7: return sx_mall_drive(len, c);
    case 8: return pre_drive(len, c);
    case 9: return grp_drive(len, c);
    }
    return so_drive(len, c);
}
`, streamStubInputsLiteral("{", ", ", "}"))
	return b.String()
}

func TestStreamStubs(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a program per stub language; skipped in -short")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	bin := filepath.Join(t.TempDir(), "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	ops := streamStubOps()
	setup := func(t *testing.T, stub string, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		files["regexped.yaml"] = strings.Replace(streamStubConfig, "output: merged.wasm\n",
			"output: merged.wasm\nstub_file: "+stub+"\nwasm_merge_path: '"+merge+"'\n", 1)
		for name, body := range files {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
		run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
		return dir
	}
	compare := func(t *testing.T, got func(k int) uint32) {
		t.Helper()
		bad := 0
		for k, op := range ops {
			if g := got(k); !func() bool { ok, _ := streamStubCheck(op, g); return ok }() {
				_, w := streamStubCheck(op, g)
				t.Errorf("%s input %d chunks of %d: %d, Go's regexp gives %s", op.fn, op.in, op.chnk, g, w)
				if bad++; bad > 10 {
					t.Fatal("too many differences")
				}
			}
		}
	}

	t.Run("rust", func(t *testing.T) {
		if _, err := exec.LookPath("cargo"); err != nil {
			t.Skip("cargo not on PATH")
		}
		dir := setup(t, "stubs.rs", map[string]string{
			"Cargo.toml": "[package]\nname = \"drive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"drive\"\npath = \"main.rs\"\n",
			"main.rs":    streamStubRustDriver()})
		cmd := exec.Command("cargo", "build", "--offline", "--release", "--target", "wasm32-wasip1")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "RUSTFLAGS=-D warnings") // a stub that warns fails
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), "target may not be installed") {
				t.Skipf("no wasm32-wasip1 target:\n%s", out)
			}
			t.Fatalf("cargo build: %v\n%s", err, out)
		}
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=target/wasm32-wasip1/release/drive.wasm", "rx.wasm")
		out, err := exec.Command("wasmtime", "run", filepath.Join(dir, "merged.wasm")).CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s", err, out)
		}
		if out, err := exec.Command("wasmtime", "run", filepath.Join(dir, "merged.wasm"), "batch").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "1" {
			t.Errorf("a bad batch size: %v %q, want 1", err, out)
		}
		lines := strings.Fields(string(out))
		if len(lines) != len(ops) {
			t.Fatalf("%d results, want %d:\n%s", len(lines), len(ops), out)
		}
		compare(t, func(k int) uint32 {
			v, err := strconv.ParseUint(lines[k], 10, 32)
			if err != nil {
				t.Fatalf("driver printed %q", lines[k])
			}
			return uint32(v)
		})
	})

	parseLines := func(t *testing.T, out []byte) func(k int) uint32 {
		t.Helper()
		lines := strings.Fields(string(out))
		if len(lines) != len(ops) {
			t.Fatalf("%d results, want %d:\n%s", len(lines), len(ops), out)
		}
		return func(k int) uint32 {
			v, err := strconv.ParseUint(lines[k], 10, 32)
			if err != nil {
				t.Fatalf("driver printed %q", lines[k])
			}
			return uint32(v)
		}
	}
	t.Run("go", func(t *testing.T) {
		dir := setup(t, "stubs.go", map[string]string{"go.mod": "module drive\n\ngo 1.26\n", "main.go": streamStubGoDriver()})
		run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm"}, "go", "build", "-o", "main.wasm", ".")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=main.wasm", "rx.wasm")
		out, err := exec.Command("wasmtime", "run", filepath.Join(dir, "merged.wasm")).CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s", err, out)
		}
		compare(t, parseLines(t, out))
	})
	for _, ext := range []string{"js", "ts"} {
		t.Run(ext, func(t *testing.T) {
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not on PATH")
			}
			dir := setupStandalone(t, bin, "stubs."+ext, map[string]string{"drive.mjs": streamStubJSDriver()})
			if ext == "ts" {
				src, err := os.ReadFile(filepath.Join(dir, "stubs.ts"))
				if err != nil {
					t.Fatal(err)
				}
				js, err := transpileTS(t, dir, string(src))
				if err != nil {
					t.Skip(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "stubs.js"), []byte(js), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			writeESMPackageJSON(t, dir)
			cmd := exec.Command("node", "drive.mjs")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("node: %v\n%s", err, out)
			}
			compare(t, parseLines(t, out))
		})
	}
	// A call into the module that grows memory (a Backtracking groups search
	// over a long line) between two pushes: the grow replaces the buffer, and
	// a push that kept writing through the old view threw a TypeError.
	t.Run("js push after the module grew memory", func(t *testing.T) {
		if _, err := exec.LookPath("node"); err != nil {
			t.Skip("node not on PATH")
		}
		dir := t.TempDir()
		files := map[string]string{
			"regexped.yaml": "import_module: rx\nwasm_file: rx.wasm\nstub_file: stubs.js\npatterns:\n" +
				"  - regexp: 'a\\w*z|a'\n    find_func: unb_find\n    streaming: {max_input_buffer: 64KiB}\n" +
				"  - regexp: '^(aa|a)*b'\n    groups_func: bt_groups\n",
			"drive.mjs": `import { readFileSync } from 'node:fs';
import * as rx from './stubs.js';
await rx.init(readFileSync('rx.wasm'));
const s = rx.unb_find();
const got = [];
const drain = () => { for (let st = s.step(); st.kind === rx.STEP_MATCH; st = s.step()) got.push(st.start + ':' + st.end); };
s.push('x az a');
drain();
for (const g of rx.bt_groups('a'.repeat(300000))) { void g; }
s.push(' q aaz');
s.finish();
drain();
s.close();
console.log(got.join(' '));
`,
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
		run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
		writeESMPackageJSON(t, dir)
		cmd := exec.Command("node", "drive.mjs")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node: %v\n%s", err, out)
		}
		want := "2:4 5:6 9:12"
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("matches %q, want %q", got, want)
		}
	})
	t.Run("as", func(t *testing.T) {
		asc, err := exec.LookPath("asc")
		if err != nil {
			t.Skip("asc not on PATH")
		}
		dir := setup(t, "stubs.ts\nstub_type: as", map[string]string{"main.ts": streamStubASDriver()})
		run(t, dir, nil, asc, "main.ts", "--runtime", "stub", "--use", "abort=", "-O2", "-o", "main.wasm")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=main.wasm", "rx.wasm")
		compare(t, func(k int) uint32 {
			cmd := exec.Command("wasmtime", "run", "--invoke", "line", "merged.wasm", strconv.Itoa(k))
			cmd.Dir = dir
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("wasmtime --invoke line %d: %v\n%s", k, err, out)
			}
			return invokedU32(t, k, out)
		})
	})

	// The push's copies three ways: libc's memcpy / memmove (alloc), and with
	// no libc memory.copy (bulk memory) or the stub's byte loop.
	for _, v := range []struct{ alloc, bulk bool }{{true, false}, {false, false}, {false, true}} {
		alloc := v.alloc
		t.Run(fmt.Sprintf("c alloc=%v bulk=%v", alloc, v.bulk), func(t *testing.T) {
			clang := wasiClang(t)
			if clang == "" {
				t.Skip("no clang that targets wasm32-wasi")
			}
			files := map[string]string{"guest.c": streamStubCDriver(alloc)}
			flags := []string{"-DRX_SET_CACHE=0"}
			if alloc {
				files["inc/stdlib.h"] = "#include <stddef.h>\nvoid *malloc(size_t);\nvoid *realloc(void *, size_t);\nvoid free(void *);\n"
				flags = []string{"-DRX_SET_CACHE=1"}
			}
			if v.bulk {
				flags = append(flags, "-mbulk-memory")
			} else {
				flags = append(flags, "-mno-bulk-memory")
			}
			dir := setup(t, "stubs.h", files)
			args := append([]string{"--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry", "-O2", "-Wall", "-Werror"}, flags...)
			run(t, dir, nil, clang, append(args, "-isystem", "inc", "-o", "guest.wasm", "guest.c", "stubs.c")...)
			if wat, err := exec.Command("wasm-tools", "print", filepath.Join(dir, "guest.wasm")).Output(); err == nil {
				if got := strings.Contains(string(wat), "memory.copy"); got != v.bulk {
					t.Errorf("memory.copy in the guest: %v, want %v", got, v.bulk)
				}
			}
			run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "rx.wasm")
			for _, c := range []struct {
				fn, what string
				on       bool
			}{
				{"full", "a full caller's buffer", !alloc},
				{"oom", "push answers out of memory every time malloc fails", alloc},
				{"moved", "a match moved to the start of a caller's buffer", !alloc},
				{"far", "a match_func stream's end past 2 GiB", true},
				{"badbatch", "a bad batch size", true},
			} {
				if !c.on {
					continue
				}
				cmd := exec.Command("wasmtime", "run", "--invoke", c.fn, "merged.wasm")
				cmd.Dir = dir
				out, err := cmd.Output()
				if err != nil || strings.TrimSpace(string(out)) != "1" {
					t.Errorf("%s: %v %q, want 1", c.what, err, out)
				}
			}
			compare(t, func(k int) uint32 {
				cmd := exec.Command("wasmtime", "run", "--invoke", "line", "merged.wasm", strconv.Itoa(k))
				cmd.Dir = dir
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("wasmtime --invoke line %d: %v\n%s", k, err, out)
				}
				return invokedU32(t, k, out)
			})
		})
	}

	// The component stubs: the same drivers over the stream resources, under
	// wasi 0.2 and 0.3.0 (the input through stream<u8>: a Rust guest for
	// wasm32-wasip3, wasmtime with p3 and component-model-async).
	for _, p3 := range []bool{false, true} {
		componentStubLegs(t, bin, p3, compare, parseLines)
	}
}

// componentStubLegs runs TestStreamStubs' component legs under wasi 0.2 or,
// p3, 0.3.0.
func componentStubLegs(t *testing.T, bin string, p3 bool, compare func(*testing.T, func(int) uint32), parseLines func(*testing.T, []byte) func(int) uint32) {
	suffix, target, wasi, flags := "", "wasm32-wasip2", "", []string{"run"}
	// noP3: why this wasmtime cannot run a 0.3.0 component — it does not
	// know the options (before 0.3.0 support) — which skips the 0.3.0 legs.
	noP3 := ""
	if p3 {
		suffix, target, wasi, flags = " p3", "wasm32-wasip3", "wasi: 0.3.0\n", []string{"run", "-S", "p3", "-W", "component-model-async"}
		if out, err := exec.Command("wasmtime", append(flags, "--help")...).CombinedOutput(); err != nil {
			noP3 = fmt.Sprintf("this wasmtime does not run wasi 0.3.0 components (%v):\n%s", err, out)
		}
	}
	// runWasmtime runs wasmtime in dir, stdout and stderr together; a
	// wasmtime built without the component-model async support skips.
	runWasmtime := func(t *testing.T, dir string, args ...string) ([]byte, error) {
		t.Helper()
		cmd := exec.Command("wasmtime", append(append([]string{}, flags...), args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil && strings.Contains(string(out), "component-model-async was disabled at compile-time") {
			t.Skipf("this wasmtime was built without component-model-async:\n%s", out)
		}
		return out, err
	}
	compSetup := func(t *testing.T, stub string, files map[string]string) string {
		t.Helper()
		if noP3 != "" {
			t.Skip(noP3)
		}
		for _, tool := range []string{"wasm-tools", "wac"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skipf("%s not on PATH", tool)
			}
		}
		if p3 {
			wasmToolsP3(t)
		}
		dir := t.TempDir()
		files["regexped.yaml"] = strings.Replace(streamStubConfig, "output: merged.wasm\n",
			"wasm_format: component\n"+wasi+"output: composed.wasm\nstub_file: "+stub+"\n", 1)
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
		run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
		return dir
	}
	t.Run("rust component"+suffix, func(t *testing.T) {
		if _, err := exec.LookPath("cargo"); err != nil {
			t.Skip("cargo not on PATH")
		}
		dir := compSetup(t, "stubs.rs", map[string]string{
			"Cargo.toml": "[package]\nname = \"drive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"drive\"\npath = \"main.rs\"\n\n[dependencies]\nwit-bindgen = \"0.61\"\n",
			"main.rs":    streamStubRustDriver()})
		cargoBuild(t, dir, target)
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=target/"+target+"/release/drive.wasm", "rx.wasm")
		out, err := runWasmtime(t, dir, "composed.wasm")
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s", err, out)
		}
		compare(t, parseLines(t, out))
		if out, err := runWasmtime(t, dir, "composed.wasm", "batch"); err != nil || strings.TrimSpace(string(out)) != "1" {
			t.Errorf("a bad batch size: %v %q, want 1", err, out)
		}
		if p3 {
			// A one-shot push of more than abi.StreamPieceBytes: the stub's
			// piece loop, and its position check for the whole chunk (the
			// driver's big and bigover).
			if out, err := runWasmtime(t, dir, "composed.wasm", "big"); err != nil || strings.TrimSpace(string(out)) != "1 1" {
				t.Errorf("a one-shot chunk of more than 64 MiB in one push, then past 2^32 - 1: %v %q, want \"1 1\"", err, out)
			}
		}
	})
	if p3 {
		// The stub's streams used inside a plain exported func, not main: a
		// 0.3.0 push the stub makes never waits (it writes the input itself),
		// so a caller that may not wait can use it.
		t.Run("rust component p3 plain export", func(t *testing.T) {
			if _, err := exec.LookPath("cargo"); err != nil {
				t.Skip("cargo not on PATH")
			}
			dir := compSetup(t, "stubs.rs", map[string]string{
				"Cargo.toml": "[package]\nname = \"drive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\npath = \"lib.rs\"\n\n[dependencies]\nwit-bindgen = \"0.61\"\n",
				"lib.rs":     streamStubRustExportDriver()})
			patchConsumerWorld(t, filepath.Join(dir, "stubs.rs"), "    export all: func() -> list<u32>;\n")
			cargoBuild(t, dir, target)
			run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=target/"+target+"/release/drive.wasm", "rx.wasm")
			out, err := runWasmtime(t, dir, "--invoke", "all()", "composed.wasm")
			if err != nil {
				t.Fatalf("wasmtime --invoke all(): %v\n%s", err, out)
			}
			list := strings.Trim(strings.TrimSpace(string(out)), "[]")
			compare(t, parseLines(t, []byte(strings.ReplaceAll(list, ", ", "\n")+"\n")))
		})
	}
	t.Run("c component"+suffix, func(t *testing.T) {
		clang := wasiClang(t)
		if clang == "" {
			t.Skip("no clang that targets wasm32-wasi")
		}
		dir := compSetup(t, "stubs.h", map[string]string{"guest.c": streamStubCDriver(false)})
		cw, err := os.ReadFile(filepath.Join(dir, "wit", "consumer.wit"))
		if err != nil {
			t.Fatalf("generate wrote no consumer world: %v", err)
		}
		end := strings.LastIndex(string(cw), "}")
		world := string(cw[:end]) + "    export line: func(k: s32) -> u32;\n    export far: func() -> u32;\n    export badbatch: func() -> u32;\n" +
			"    export big: func() -> u32;\n    export bigover: func() -> u32;\n" + string(cw[end:])
		if err := os.WriteFile(filepath.Join(dir, "wit", "consumer.wit"), []byte(world), 0o644); err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`world (\S+) \{`).FindStringSubmatch(world)
		if m == nil {
			t.Fatalf("no world in the consumer WIT:\n%s", world)
		}
		run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry", "-O2", "-Wall", "-Werror",
			"-DRX_SET_CACHE=0", "-o", "core.wasm", "guest.c", "stubs.c")
		run(t, dir, nil, "wasm-tools", "component", "embed", "wit", "core.wasm", "--world", m[1], "-o", "embedded.wasm")
		run(t, dir, nil, "wasm-tools", "component", "new", "embedded.wasm", "-o", "guest.wasm")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "rx.wasm")
		// The guest's exports are plain funcs, a caller that may not wait: the
		// stub's pushes write the input themselves and never wait.
		if out, err := runWasmtime(t, dir, "--invoke", "far()", "composed.wasm"); err != nil || strings.TrimSpace(string(out)) != "1" {
			t.Errorf("a match_func stream's end past 2 GiB: %v %q, want 1", err, out)
		}
		if out, err := runWasmtime(t, dir, "--invoke", "badbatch()", "composed.wasm"); err != nil || strings.TrimSpace(string(out)) != "1" {
			t.Errorf("a bad batch size: %v %q, want 1", err, out)
		}
		if p3 {
			// A one-shot push of more than abi.StreamPieceBytes: the stub's
			// piece loop, and its position check for the whole chunk.
			for _, c := range [][2]string{
				{"big()", "a one-shot chunk of more than 64 MiB in one push"},
				{"bigover()", "such a chunk past 2^32 - 1: position overflow, nothing scanned"},
			} {
				if out, err := runWasmtime(t, dir, "--invoke", c[0], "composed.wasm"); err != nil || strings.TrimSpace(string(out)) != "1" {
					t.Errorf("%s: %v %q, want 1", c[1], err, out)
				}
			}
		}
		compare(t, func(k int) uint32 {
			out, err := runWasmtime(t, dir, "--invoke", fmt.Sprintf("line(%d)", k), "composed.wasm")
			if err != nil {
				t.Fatalf("wasmtime --invoke line(%d): %v\n%s", k, err, out)
			}
			v, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
			if err != nil {
				t.Fatalf("line %d printed %q", k, out)
			}
			return uint32(v)
		})
	})

}

// wasmToolsP3 skips a wasi 0.3.0 test when wasm-tools is absent or older than
// 1.258.0, the first version tested to encode stream types (1.215.0 does
// not, and no cheap probe tells the versions apart: both exit 0).
func wasmToolsP3(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("wasm-tools")
	if err != nil {
		t.Skip("wasm-tools not in PATH")
	}
	out, err := exec.Command(tool, "--version").CombinedOutput()
	m := regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if err != nil || m == nil {
		t.Skipf("wasm-tools --version: %v %q", err, out)
	}
	v := [3]int{}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	if v[0] < 1 || (v[0] == 1 && v[1] < 258) {
		t.Skipf("wasm-tools %s is older than 1.258.0, the first tested to encode wasi 0.3.0 stream types", m[0])
	}
	return tool
}

// cargoBuild builds the crate in dir for target, offline; a stub that warns
// fails the build.
func cargoBuild(t *testing.T, dir, target string) {
	t.Helper()
	cmd := exec.Command("cargo", "build", "--offline", "--release", "--target", target)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RUSTFLAGS=-D warnings")
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "target may not be installed") || strings.Contains(string(out), "offline") {
			t.Skipf("cannot build for %s offline:\n%s", target, out)
		}
		t.Fatalf("cargo build: %v\n%s", err, out)
	}
}

// patchConsumerWorld adds line to the consumer world of the Rust component
// stub at path.
func patchConsumerWorld(t *testing.T, path, line string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loc := regexp.MustCompile(`world \S+-consumer \{\n`).FindIndex(src)
	if loc == nil {
		t.Fatalf("no consumer world in %s", path)
	}
	out := string(src[:loc[1]]) + line + string(src[loc[1]:])
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
}

// streamStubRustExportDriver is streamStubRustDriver as a library: its
// operations answered by an exported plain func, all(), in a list.
func streamStubRustExportDriver() string {
	d := streamStubRustDriver()
	i := strings.Index(d, "fn main() {")
	return d[:i] + `struct G;

impl Guest for G {
    fn all() -> Vec<u32> {
        let mut v = Vec::new();
        for f in [unb as fn(&[u8], usize) -> u32, mail, abc, sx, sx_a, sx_l, sx_ma, sx_ml, pre, grp, so] {
            for &(p, n) in INPUTS {
                let x = p.repeat(n).into_bytes();
                for &c in CHUNKS {
                    v.push(f(&x, c));
                }
            }
        }
        v
    }
}

export!(G);
`
}

// The stream stubs' sources, generated in-process (TestStreamStubs runs the
// binary): every kind of stream, with and without max_memory, and a stream
// whose sizes are missing.
func TestStreamStubSources(t *testing.T) {
	// A non-streaming pattern and set beside the streams: the generators that
	// write both kinds must tell them apart.
	extra := `
  - name: plain
    find: plain_find
    regexps: ['zz+']
`
	plain := "patterns:\n  - regexp: 'xy+'\n    find_func: plain_pat\n"
	ext := map[string]string{"rust": "rs", "c": "h", "go": "go", "js": "js", "ts": "ts", "as": "ts", "wit": "wit"}
	for _, k := range []struct {
		st        string
		component bool
	}{{"rust", false}, {"c", false}, {"go", false}, {"js", false}, {"ts", false}, {"as", false},
		{"rust", true}, {"c", true}, {"wit", true}} {
		for _, mem := range []string{"", "max_memory: 100MB\n"} {
			if k.component && mem != "" {
				continue
			}
			dir := t.TempDir()
			p := filepath.Join(dir, "regexped.yaml")
			text := mem + strings.Replace(streamStubConfig, "patterns:\n", plain, 1) + extra
			if k.component {
				text = strings.Replace(text, "output: merged.wasm\n", "wasm_format: component\n", 1)
			}
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			cfg.StubType = k.st
			out := filepath.Join(dir, "stub."+ext[k.st])
			if err := CmdGenerateStub(cfg, out); err != nil {
				t.Fatalf("%s component %v %q: %v", k.st, k.component, mem, err)
			}
			src, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if k.st == "c" {
				c, err := os.ReadFile(strings.TrimSuffix(out, ".h") + ".c")
				if err != nil {
					t.Fatal(err)
				}
				src = append(src, c...)
			}
			names := []string{"abc_match", "pre_match", "unb_find", "mail_find", "sx_find", "sx_any", "sx_all", "sx_many", "sx_mall", "so_find", "plain_pat", "plain_find"}
			if k.st == "wit" {
				names = []string{"abc-match", "pre-match", "prefix-push", "unb-find", "mail-find", "sx-find", "sx-any", "sx-all", "sx-many", "sx-mall", "so-find", "plain-pat", "plain-find"}
			}
			// The batch opener's error (JS and TS take any size: they clamp it).
			if w := map[string]string{"rust": "BadBatchSize", "c": "RX_ERR_BAD_BATCH_SIZE", "go": "ErrBadBatchSize",
				"as": "mail_find_batch(", "wit": "bad-batch-size"}[k.st]; w != "" {
				names = append(names, w)
			}
			// The overlapping set's own error, named in every language.
			names = append(names, map[string]string{"rust": "PendingStartsCap", "c": "RX_ERR_PENDING_STARTS_CAP",
				"go": "ErrPendingStartsCap", "js": "pending match starts", "ts": "pending match starts",
				"as": "RX_ERR_PENDING_STARTS_CAP", "wit": "pending-starts-cap"}[k.st])
			for _, want := range names {
				if !strings.Contains(string(src), want) {
					t.Errorf("%s component %v %q: no %s", k.st, k.component, mem, want)
				}
			}
			if counts := map[string]string{"rust": "rx_take", "c": "rx_mem_take_", "go": "rxMemTake", "as": "_rxMemTake"}[k.st]; counts != "" && !k.component {
				if counted := strings.Contains(string(src), counts); counted != (mem != "") {
					t.Errorf("%s %q: max_memory counting %v", k.st, mem, counted)
				}
			}
		}
	}
	// One-shot streams with no find stream: the JS/TS runtime carries no find
	// class and no buffer that grows (a config's tests running it need node).
	for _, ts := range []bool{false, true} {
		src := jsStreamShared(ts, false, true, true, false, false, false)
		if !strings.Contains(src, "class _RxMatchStream") || strings.Contains(src, "// A find stream") ||
			strings.Contains(src, "function _resize(") || !strings.Contains(src, "function _drop(") {
			t.Errorf("ts %v: one-shot-only runtime:\n%s", ts, src)
		}
	}
	// A stream whose sizes are missing (the compile behind them failed) is an
	// error naming it, in every language.
	on := config.StreamingConfig{On: true}
	for _, st := range []string{"rust", "c", "go", "js", "ts", "as"} {
		for _, cfg := range []config.BuildConfig{
			{Patterns: []config.PatternEntry{{Regexp: `(`, FindFunc: "f", Streaming: on}}},
			{Patterns: []config.PatternEntry{{Regexp: `(`, MatchFunc: "m", Streaming: on}}},
			{Patterns: []config.PatternEntry{{Regexp: `(`, GroupsFunc: "g", Streaming: on}}},
			{Sets: []config.SetConfig{{Name: "s", Find: "sf", ScanAll: "sa", Regexps: []string{`(`}, Streaming: on}}},
		} {
			cfg.StubType, cfg.ImportModule, cfg.WasmFile = st, "im", "im.wasm"
			out := filepath.Join(t.TempDir(), "stub."+ext[st])
			if err := CmdGenerateStub(cfg, out); err == nil || !strings.Contains(err.Error(), "no stream sizes") ||
				!strings.Contains(err.Error(), "missing closing )") {
				t.Errorf("%s %+v: %v", st, cfg, err)
			}
			// The generators' own nets, under the check above: an error, or —
			// where a set's part cannot return one — the message in the stub.
			err := generateStub(cfg, st, out)
			if len(cfg.Sets) > 0 && st == "rust" {
				if src, rerr := os.ReadFile(out); err != nil || rerr != nil || !strings.Contains(string(src), "no stream sizes") {
					t.Errorf("%s set: %v %v", st, err, rerr)
				}
			} else if err == nil || !strings.Contains(err.Error(), "no stream sizes") &&
				// A groups_func's groups are read from the regexp first.
				(cfg.Patterns[0].GroupsFunc == "" || !strings.Contains(err.Error(), "missing closing )")) {
				t.Errorf("%s %+v unchecked: %v", st, cfg, err)
			}
		}
	}
	// prefixEdit refuses an old text that is not there exactly once.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("prefixEdit: no panic for a missing text")
			}
		}()
		prefixEdit(true, "abc", "x", "y")
	}()
	// The component stubs: the same, with the groups read first.
	for _, st := range []string{"rust", "c"} {
		cfg := config.BuildConfig{StubType: st, ImportModule: "im", WasmFile: "im.wasm", WasmFormat: "component",
			Patterns: []config.PatternEntry{{Regexp: `(`, GroupsFunc: "g", Streaming: on}}}
		out := filepath.Join(t.TempDir(), "stub."+ext[st])
		if err := CmdGenerateStub(cfg, out); err == nil || !strings.Contains(err.Error(), "no stream sizes") {
			t.Errorf("%s component: %v", st, err)
		}
		if err := generateStub(cfg, st, out); err == nil ||
			!strings.Contains(err.Error(), "no stream sizes") && !strings.Contains(err.Error(), "missing closing )") {
			t.Errorf("%s component unchecked: %v", st, err)
		}
	}
}

// streamStubGoDriver drives every stream of streamStubConfig through the Go
// stub and prints one answer per operation, in streamStubOps' order.
func streamStubGoDriver() string {
	return `package main

import (
	"fmt"
	"strings"
)

const basis = uint32(2166136261)
const none = uint32(0xFFFFFFFF)
const errv = uint32(0xFFFFFFFE)

func mix(h, x uint32) uint32 { return (h ^ x) * 16777619 }

var inputs = []struct {
	p string
	n int
}{` + streamStubInputsLiteral("{", ", ", "}") + `}
var chunks = []int{1, 7, 4096}

type findStream[M any] interface {
	Push([]byte) (uint, bool, error)
	Step() (Step[M], error)
	Finish() error
	Rebase(uint) error
	Close()
}

func driveFind[M any](s findStream[M], err error, x []byte, c int, key func(M) (uint32, uint, uint), set bool) uint32 {
	if err != nil {
		return mix(basis, errv)
	}
	defer s.Close()
	h, sum, cnt := basis, uint32(0), uint32(0)
	var base, pushed, sent uint
	fin := false
	for {
		st, err := s.Step()
		if err != nil {
			return mix(basis, errv)
		}
		switch st.Kind {
		case StepMatch:
			id, a, b := key(st.Match)
			if set {
				sum += mix(mix(mix(basis, id), uint32(a+base)), uint32(b+base))
			} else {
				h = mix(mix(h, uint32(a+base)), uint32(b+base))
			}
			cnt++
			continue
		case StepDone:
			if set {
				return mix(sum, cnt)
			}
			return mix(h, cnt)
		}
		if fin || s.Rebase(st.Keep) != nil {
			return mix(basis, errv)
		}
		base = pushed - st.Keep
		if sent == uint(len(x)) {
			if s.Finish() != nil {
				return mix(basis, errv)
			}
			fin = true
			continue
		}
		end := min(sent+uint(c), uint(len(x)))
		n, _, err := s.Push(x[sent:end])
		if err != nil {
			return mix(basis, errv)
		}
		sent += n
		pushed += n
	}
}

type idStream interface {
	Push([]byte) (uint, bool, error)
	Step() (Step[int], error)
	Finish() error
	Close()
}

func driveIDs(s idStream, err error, x []byte, c int, any bool) uint32 {
	if err != nil {
		return errv
	}
	defer s.Close()
	var ids []uint32
	take := func() bool {
		for {
			st, err := s.Step()
			if err != nil {
				return false
			}
			if st.Kind != StepMatch {
				return true
			}
			ids = append(ids, uint32(st.Match))
		}
	}
	for sent := 0; sent < len(x); {
		n, complete, err := s.Push(x[sent:min(sent+c, len(x))])
		if err != nil || !take() {
			return errv
		}
		if complete {
			break
		}
		sent += int(n)
	}
	if s.Finish() != nil || !take() {
		return errv
	}
	if any {
		switch len(ids) {
		case 0:
			return none
		case 1:
			return ids[0]
		}
		return errv
	}
	sum := uint32(0)
	for _, id := range ids {
		sum += mix(basis, id)
	}
	return mix(sum, uint32(len(ids)))
}

func abc(x []byte, c int) uint32 {
	s, err := abc_match()
	if err != nil {
		return errv
	}
	defer s.Close()
	for sent := 0; sent < len(x); {
		n, complete, err := s.Push(x[sent:min(sent+c, len(x))])
		if err != nil {
			return errv
		}
		if complete {
			break
		}
		sent += int(n)
	}
	if s.Finish() != nil {
		return errv
	}
	ans := none
	for {
		st, err := s.Step()
		if err != nil {
			return errv
		}
		if st.Kind == StepMatch {
			ans = uint32(st.Match)
			continue
		}
		return ans
	}
}

func pre(x []byte, c int) uint32 {
	s, err := pre_match()
	if err != nil {
		return errv
	}
	defer s.Close()
	ans, base, pushed, sent, fin := none, uint(0), uint(0), 0, false
	for {
		st, err := s.Step()
		if err != nil {
			return errv
		}
		switch st.Kind {
		case StepMatch:
			ans = uint32(st.Match + base)
			continue
		case StepDone:
			return ans
		}
		if fin || s.Rebase(st.Keep) != nil {
			return errv
		}
		base = pushed - st.Keep
		if sent == len(x) {
			if s.Finish() != nil {
				return errv
			}
			fin = true
			continue
		}
		n, complete, err := s.Push(x[sent:min(sent+c, len(x))])
		if err != nil {
			return errv
		}
		if !complete {
			sent += int(n)
			pushed += n
		}
	}
}

// grp drives the groups stream: each group's start and end, none twice for a
// group that took no part.
func grp(x []byte, c int) uint32 {
	s, err := grp_groups_batch(3)
	if err != nil {
		return mix(basis, errv)
	}
	defer s.Close()
	h, cnt := basis, uint32(0)
	var base, pushed, sent uint
	fin := false
	for {
		st, err := s.Step()
		if err != nil {
			return mix(basis, errv)
		}
		switch st.Kind {
		case StepMatch:
			for _, g := range st.Match {
				if g.Ok {
					h = mix(mix(h, uint32(g.Start+base)), uint32(g.End+base))
				} else {
					h = mix(mix(h, none), none)
				}
			}
			cnt++
			continue
		case StepDone:
			return mix(h, cnt)
		}
		if fin || s.Rebase(st.Keep) != nil {
			return mix(basis, errv)
		}
		base = pushed - st.Keep
		if sent == uint(len(x)) {
			if s.Finish() != nil {
				return mix(basis, errv)
			}
			fin = true
			continue
		}
		end := min(sent+uint(c), uint(len(x)))
		n, _, err := s.Push(x[sent:end])
		if err != nil {
			return mix(basis, errv)
		}
		sent += n
		pushed += n
	}
}

func span(m StreamSpan) (uint32, uint, uint) { return 0, m.Start, m.End }
func setm(m SetMatch) (uint32, uint, uint)   { return uint32(m.PatternID), m.Start, m.End }

// A batch size of none, or of more results than 2 GiB of them, is refused.
func badBatch() bool {
	for _, n := range []uint{0, 1 << 28} {
		if _, err := mail_find_batch(n); err != ErrBadBatchSize {
			return false
		}
		if _, err := grp_groups_batch(n); err != ErrBadBatchSize {
			return false
		}
		if _, err := sx_find_batch(n); err != ErrBadBatchSize {
			return false
		}
	}
	return true
}

func main() {
	if !badBatch() {
		panic("a bad batch size taken")
	}
	fs := []func([]byte, int) uint32{
		func(x []byte, c int) uint32 { s, err := unb_find(); return driveFind[StreamSpan](s, err, x, c, span, false) },
		func(x []byte, c int) uint32 { s, err := mail_find_batch(4); return driveFind[StreamSpan](s, err, x, c, span, false) },
		abc,
		func(x []byte, c int) uint32 { s, err := sx_find_batch(2); return driveFind[SetMatch](s, err, x, c, setm, true) },
		func(x []byte, c int) uint32 { s, err := sx_any(); return driveIDs(s, err, x, c, true) },
		func(x []byte, c int) uint32 { s, err := sx_all(); return driveIDs(s, err, x, c, false) },
		func(x []byte, c int) uint32 { s, err := sx_many(); return driveIDs(s, err, x, c, true) },
		func(x []byte, c int) uint32 { s, err := sx_mall(); return driveIDs(s, err, x, c, false) },
		pre,
		grp,
		func(x []byte, c int) uint32 { s, err := so_find_batch(2); return driveFind[SetMatch](s, err, x, c, setm, true) },
	}
	for _, f := range fs {
		for _, in := range inputs {
			x := []byte(strings.Repeat(in.p, in.n))
			for _, c := range chunks {
				fmt.Println(f(x, c))
			}
		}
	}
}
`
}

// streamStubJSDriver drives every stream through the JS stub (TS too, once
// transpiled): strings for the find streams, bytes for the rest.
func streamStubJSDriver() string {
	return `import { readFileSync } from 'node:fs';
import * as rx from './stubs.js';
await rx.init(readFileSync('rx.wasm'));
const basis = 2166136261, none = 0xFFFFFFFF, errv = 0xFFFFFFFE;
const mix = (h, x) => Math.imul((h ^ x) >>> 0, 16777619) >>> 0;
const inputs = [` + streamStubInputsLiteral("[", ", ", "]") + `];
const chunks = [1, 7, 4096];
function driveFind(open, x, c, set) {
    let s;
    try { s = open(); } catch { return mix(basis, errv); }
    let h = basis, sum = 0, cnt = 0, base = 0, pushed = 0, sent = 0, fin = false;
    try {
        for (;;) {
            const st = s.step();
            if (st.kind === rx.STEP_MATCH) {
                if (st.groups) {
                    if (st.groups.length !== 4 || !st.groups[rx.grp_groups_indices.user]) return mix(basis, errv);
                    for (const g of st.groups) h = g ? mix(mix(h, g[0] + base), g[1] + base) : mix(mix(h, none), none);
                } else if (set) sum = (sum + mix(mix(mix(basis, st.id), st.start + base), st.end + base)) >>> 0;
                else h = mix(mix(h, st.start + base), st.end + base);
                cnt++;
                continue;
            }
            if (st.kind === rx.STEP_DONE) return set ? mix(sum, cnt) : mix(h, cnt);
            if (fin) return mix(basis, errv);
            s.rebase(st.keep);
            base = pushed - st.keep;
            if (sent === x.length) { s.finish(); fin = true; continue; }
            const n = s.push(x.slice(sent, Math.min(sent + c, x.length)));
            if (n !== rx.PUSH_COMPLETE) { sent += n; pushed += n; }
        }
    } catch { return mix(basis, errv); } finally { s.close(); }
}
function driveIDs(open, x, c, any) {
    const s = open(), ids = [];
    try {
        const take = () => { for (let st = s.step(); st.kind === rx.STEP_MATCH; st = s.step()) ids.push(st.id ?? st.end); };
        const b = new TextEncoder().encode(x);
        for (let sent = 0; sent < b.length;) {
            const n = s.push(b.subarray(sent, Math.min(sent + c, b.length)));
            take();
            if (n === rx.PUSH_COMPLETE) break;
            sent += n;
        }
        s.finish();
        take();
    } catch { return errv; } finally { s.close(); }
    if (any) return ids.length === 0 ? none : ids.length === 1 ? ids[0] : errv;
    let sum = 0;
    for (const id of ids) sum = (sum + mix(basis, id)) >>> 0;
    return mix(sum, ids.length);
}
function abc(x, c) {
    const r = driveIDs(rx.abc_match, x, c, true);
    return r;
}
function pre(x, c) {
    let s;
    try { s = rx.pre_match(); } catch { return errv; }
    const b = new TextEncoder().encode(x);
    let ans = none, base = 0, pushed = 0, sent = 0, fin = false;
    try {
        for (;;) {
            const st = s.step();
            if (st.kind === rx.STEP_MATCH) { ans = (st.end + base) >>> 0; continue; }
            if (st.kind === rx.STEP_DONE) return ans;
            if (fin) return errv;
            s.rebase(st.keep);
            base = pushed - st.keep;
            if (sent === b.length) { s.finish(); fin = true; continue; }
            const n = s.push(b.subarray(sent, Math.min(sent + c, b.length)));
            if (n !== rx.PUSH_COMPLETE) { sent += n; pushed += n; }
        }
    } catch { return errv; } finally { s.close(); }
}
const fs = [
    (x, c) => driveFind(rx.unb_find, x, c, false),
    (x, c) => driveFind(() => rx.mail_find(4), x, c, false),
    abc,
    (x, c) => driveFind(() => rx.sx_find(2), x, c, true),
    (x, c) => driveIDs(rx.sx_any, x, c, true),
    (x, c) => driveIDs(rx.sx_all, x, c, false),
    (x, c) => driveIDs(rx.sx_many, x, c, true),
    (x, c) => driveIDs(rx.sx_mall, x, c, false),
    pre,
    (x, c) => driveFind(() => rx.grp_groups(3), x, c, false),
    (x, c) => driveFind(rx.so_find, x, c, true),
];
const out = [];
for (const f of fs) for (const [p, n] of inputs) for (const c of chunks) out.push(f(p.repeat(n), c));
console.log(out.join('\n'));
`
}

// streamStubASDriver: line(k) answers operation k through the AS stub.
func streamStubASDriver() string {
	return `import { unb_find, mail_find_batch, abc_match, pre_match, sx_find_batch, sx_any, sx_all, sx_many, sx_mall, grp_groups_batch, so_find_batch,
  STEP_MATCH, STEP_DONE, STEP_NEED_INPUT, PUSH_COMPLETE, GROUP_UNSET, GRP_GROUPS_GROUPS } from "./stubs";

const BASIS: u32 = 2166136261;
const NONE: u32 = 0xFFFFFFFF;
const ERRV: u32 = 0xFFFFFFFE;
function mix(h: u32, x: u32): u32 { return (h ^ x) * 16777619; }
const P: string[] = [` + func() string {
		var ps []string
		for _, in := range streamStubInputs {
			ps = append(ps, strconv.Quote(in.piece))
		}
		return strings.Join(ps, ", ")
	}() + `];
` + "const N: i32[] = [" + func() string {
		var ns []string
		for _, in := range streamStubInputs {
			ns = append(ns, strconv.Itoa(in.n))
		}
		return strings.Join(ns, ", ")
	}() + `];
const CH: i32[] = [1, 7, 4096];

function slice(x: ArrayBuffer, a: i32, b: i32): ArrayBuffer { return x.slice(a, b); }

// One generic drive per stream kind: AS has no interfaces over generated
// classes, so a macro-like copy per class.
` + func() string {
		var b strings.Builder
		for _, f := range []string{"unb_find", "mail_find", "sx_find", "so_find"} {
			set := f == "sx_find" || f == "so_find"
			fmt.Fprintf(&b, `function drive_%[1]s(x: ArrayBuffer, c: i32): u32 {
  %[4]sconst s = %[1]s%[5]s;
  if (s == null) return mix(BASIS, ERRV);
  let h = BASIS, sum: u32 = 0, cnt: u32 = 0, base: u32 = 0, pushed: u32 = 0, sent: i32 = 0, fin = false, bad = false;
  while (true) {
    const k = s.step();
    if (k == STEP_MATCH) {
      if (%[2]v) sum += mix(mix(mix(BASIS, <u32>%[3]s), s.start + base), s.end + base);
      else h = mix(mix(h, s.start + base), s.end + base);
      cnt++;
      continue;
    }
    if (k == STEP_DONE) break;
    if (k != STEP_NEED_INPUT || fin || s.rebase(s.keep) != 0) { bad = true; break; }
    base = pushed - s.keep;
    if (sent == x.byteLength) {
      if (s.finish() != 0) { bad = true; break; }
      fin = true;
      continue;
    }
    const e = min(sent + c, x.byteLength);
    const n = s.push(slice(x, sent, e));
    if (n == PUSH_COMPLETE) continue;
    if (n < 0) { bad = true; break; }
    sent += n;
    pushed += <u32>n;
  }
  s.close();
  if (bad) return mix(BASIS, ERRV);
  return %[2]v ? mix(sum, cnt) : mix(h, cnt);
}

`, f, set, map[bool]string{true: "s.id", false: "0"}[set], map[bool]string{true: "// A batch size of none, or of more than 2 GiB of results, is refused.\n  if (" + f + "_batch(0) != null || " + f + "_batch(1 << 28) != null) return ERRV;\n  "}[f != "unb_find"], map[bool]string{true: "_batch(3)", false: "()"}[f != "unb_find"])
		}
		for _, x := range [][2]string{{"abc_match", "true"}, {"sx_any", "true"}, {"sx_all", "false"}, {"sx_many", "true"}, {"sx_mall", "false"}} {
			fmt.Fprintf(&b, `function drive_%[1]s(x: ArrayBuffer, c: i32): u32 {
  const s = %[1]s();
  if (s == null) return ERRV;
  const ids = new Array<u32>();
  let bad = false;
  for (let sent = 0; sent < x.byteLength;) {
    const n = s.push(slice(x, sent, min(sent + c, x.byteLength)));
    while (s.step() == STEP_MATCH) ids.push(%[3]s);
    if (n == PUSH_COMPLETE) break;
    if (n < 0) { bad = true; break; }
    sent += n;
  }
  if (!bad && s.finish() != 0) bad = true;
  while (s.step() == STEP_MATCH) ids.push(%[3]s);
  s.close();
  if (bad) return ERRV;
  if (%[2]s) return ids.length == 0 ? NONE : ids.length == 1 ? ids[0] : ERRV;
  let sum: u32 = 0;
  for (let i = 0; i < ids.length; i++) sum += mix(BASIS, ids[i]);
  return mix(sum, <u32>ids.length);
}

`, x[0], x[1], map[bool]string{true: "s.end", false: "<u32>s.id"}[x[0] == "abc_match"])
		}
		b.WriteString(`function drive_grp_groups(x: ArrayBuffer, c: i32): u32 {
  const s = grp_groups_batch(3);
  if (s == null) return mix(BASIS, ERRV);
  let h = BASIS, cnt: u32 = 0, base: u32 = 0, pushed: u32 = 0, sent: i32 = 0, fin = false, bad = false;
  while (true) {
    const k = s.step();
    if (k == STEP_MATCH) {
      if (s.start != s.groupStart(0) || s.groupStart(GRP_GROUPS_GROUPS) != GROUP_UNSET) { bad = true; break; }
      for (let g = 0; g < GRP_GROUPS_GROUPS; g++) {
        if (s.groupStart(g) == GROUP_UNSET) h = mix(mix(h, NONE), NONE);
        else h = mix(mix(h, s.groupStart(g) + base), s.groupEnd(g) + base);
      }
      cnt++;
      continue;
    }
    if (k == STEP_DONE) break;
    if (k != STEP_NEED_INPUT || fin || s.rebase(s.keep) != 0) { bad = true; break; }
    base = pushed - s.keep;
    if (sent == x.byteLength) {
      if (s.finish() != 0) { bad = true; break; }
      fin = true;
      continue;
    }
    const n = s.push(slice(x, sent, min(sent + c, x.byteLength)));
    if (n == PUSH_COMPLETE) continue;
    if (n < 0) { bad = true; break; }
    sent += n;
    pushed += <u32>n;
  }
  s.close();
  return bad ? mix(BASIS, ERRV) : mix(h, cnt);
}

function drive_pre_match(x: ArrayBuffer, c: i32): u32 {
  const s = pre_match();
  if (s == null) return ERRV;
  let ans = NONE, base: u32 = 0, pushed: u32 = 0, sent: i32 = 0, fin = false, bad = false;
  while (true) {
    const k = s.step();
    if (k == STEP_MATCH) { ans = s.end + base; continue; }
    if (k == STEP_DONE) break;
    if (k != STEP_NEED_INPUT || fin || s.rebase(s.keep) != 0) { bad = true; break; }
    base = pushed - s.keep;
    if (sent == x.byteLength) {
      if (s.finish() != 0) { bad = true; break; }
      fin = true;
      continue;
    }
    const n = s.push(slice(x, sent, min(sent + c, x.byteLength)));
    if (n == PUSH_COMPLETE) continue;
    if (n < 0) { bad = true; break; }
    sent += n;
    pushed += <u32>n;
  }
  s.close();
  return bad ? ERRV : ans;
}

`)
		return b.String()
	}() + `export function line(k: i32): u32 {
  const per = P.length * 3;
  const f = k / per, i = (k % per) / 3;
  const c = CH[k % 3];
  const x = String.UTF8.encode(P[i].repeat(N[i]));
  switch (f) {
    case 0: return drive_unb_find(x, c);
    case 1: return drive_mail_find(x, c);
    case 2: return drive_abc_match(x, c);
    case 3: return drive_sx_find(x, c);
    case 4: return drive_sx_any(x, c);
    case 5: return drive_sx_all(x, c);
    case 6: return drive_sx_many(x, c);
    case 7: return drive_sx_mall(x, c);
    case 8: return drive_pre_match(x, c);
    case 9: return drive_grp_groups(x, c);
  }
  return drive_so_find(x, c);
}
`
}

// setupStandalone writes streamStubConfig as a STANDALONE build (no output:,
// for JS/TS) with stub, and files, then compiles and generates.
func setupStandalone(t *testing.T, bin, stub string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["regexped.yaml"] = strings.Replace(streamStubConfig, "output: merged.wasm\n", "stub_file: "+stub+"\n", 1)
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
	run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
	return dir
}

// The memory cases of the stream stubs, per language, under max_memory: two
// streams driven at once (the first one's input buffer growing while the
// second is open; in Rust the stream values MOVED between calls), max_memory
// reached at open (opens until out of memory, then all closed and a new one
// opened), and reached while the input buffer and notes grow (in push —
// retryable, the stream still answers — or in step — the stream dead). Each
// driver prints six numbers: the two streams' hashes, the open check, where
// the growth ran out (1 push, 2 step), the after-the-error check, and one
// per-language check (C: a too-small caller buffer refused; Go: the count
// back where it started; JS/TS: a string cut inside a 4-byte character, the
// hash of its matches; else 1).
const streamMemConfig = `import_module: rx
wasm_file: rx.wasm
output: merged.wasm
max_memory: 4MiB
patterns:
  - regexp: 'a\w*z|a'
    find_func: unb_find
    streaming: {max_input_buffer: 64MiB}
`

var streamMemX1 = strings.Repeat("a", 20000) + "z b"
var streamMemX2 = strings.Repeat("x aaz aa q", 50)

const streamMemCut = "xa\U0001F600az"

var streamMemX3 = strings.Repeat("x aaz aa q", 2000)

func streamMemWant(x string) uint32 {
	h := diffBasis
	ms := regexp.MustCompile(`a\w*z|a`).FindAllStringIndex(x, -1)
	for _, m := range ms {
		h = diffMix(diffMix(h, uint32(m[0])), uint32(m[1]))
	}
	return diffMix(h, uint32(len(ms)))
}

func streamMemRustDriver() string {
	return `include!("stubs.rs");
use rx::*;
const BASIS: u32 = 2166136261;
fn mix(h: u32, x: u32) -> u32 { (h ^ x).wrapping_mul(16777619) }

struct Drive { x: Vec<u8>, h: u32, cnt: u32, base: usize, pushed: usize, sent: usize, fin: bool, done: bool, bad: bool }

// Steps until one push (or the end).
fn round(s: &mut UnbFindStream, d: &mut Drive) {
    while !d.done && !d.bad {
        match s.step() {
            Err(_) => d.bad = true,
            Ok(Step::Match((a, b))) => {
                d.h = mix(mix(d.h, (a + d.base) as u32), (b + d.base) as u32);
                d.cnt += 1;
            }
            Ok(Step::Done) => d.done = true,
            Ok(Step::NeedInput(keep)) => {
                if d.fin || s.rebase(keep).is_err() {
                    d.bad = true;
                    break;
                }
                d.base = d.pushed - keep;
                if d.sent == d.x.len() {
                    if s.finish().is_err() {
                        d.bad = true;
                    }
                    d.fin = true;
                    continue;
                }
                let end = (d.sent + 7).min(d.x.len());
                match s.push(&d.x[d.sent..end]) {
                    Ok(Pushed::Taken(n)) => {
                        d.sent += n;
                        d.pushed += n;
                    }
                    Ok(Pushed::Complete) => {}
                    Err(_) => d.bad = true,
                }
                break;
            }
        }
    }
}

fn main() {
    let mut x1 = vec![b'a'; 20000];
    x1.extend_from_slice(b"z b");
    let mk = |x: Vec<u8>| Drive { x, h: BASIS, cnt: 0, base: 0, pushed: 0, sent: 0, fin: false, done: false, bad: false };
    let mut ds = [mk(x1), mk(b"x aaz aa q".repeat(50))];
    let mut ss = vec![unb_find().unwrap(), unb_find().unwrap()];
    while !(ds[0].done || ds[0].bad) || !(ds[1].done || ds[1].bad) {
        // Moved between calls: out of the Vec and back, in the other order.
        let b = ss.pop().unwrap();
        let mut a = ss.pop().unwrap();
        let mut b = Box::new(b);
        round(&mut a, &mut ds[0]);
        round(&mut b, &mut ds[1]);
        ss.push(a);
        ss.push(*b);
    }
    drop(ss);
    for d in &ds {
        println!("{}", if d.bad { 0 } else { mix(d.h, d.cnt) });
    }
    let mut open = Vec::new();
    let mut oom = false;
    while open.len() < 1_000_000 {
        match unb_find() {
            Ok(s) => open.push(s),
            Err(Error::OutOfMemory) => {
                oom = true;
                break;
            }
            Err(_) => break,
        }
    }
    let n = open.len();
    drop(open);
    println!("{}", (oom && n > 0 && unb_find().is_ok()) as u32);
    let mut s = unb_find().unwrap();
    let chunk = vec![b'a'; 65536];
    let (mut at, mut after) = (0u32, 0u32);
    'grow: for _ in 0..2000 {
        match s.push(&chunk) {
            Err(Error::OutOfMemory) => {
                at = 1;
                after = matches!(s.step(), Ok(Step::NeedInput(_))) as u32;
                break;
            }
            Err(_) => break,
            Ok(_) => {}
        }
        loop {
            match s.step() {
                Ok(Step::Match(_)) => {}
                Ok(_) => break,
                Err(Error::OutOfMemory) => {
                    at = 2;
                    after = matches!(s.step(), Err(Error::OutOfMemory)) as u32;
                    break 'grow;
                }
                Err(_) => break 'grow,
            }
        }
    }
    println!("{}", at);
    println!("{}", after);
    println!("1");
}
`
}

func streamMemGoDriver() string {
	return `package main

import (
	"errors"
	"fmt"
	"strings"
)

const basis = uint32(2166136261)

func mix(h, x uint32) uint32 { return (h ^ x) * 16777619 }

type drive struct {
	x                   []byte
	h, cnt              uint32
	base, pushed, sent  uint
	fin, done, bad      bool
}

func round(s *unb_findStream, d *drive) {
	for !d.done && !d.bad {
		st, err := s.Step()
		if err != nil {
			d.bad = true
			return
		}
		switch st.Kind {
		case StepMatch:
			d.h = mix(mix(d.h, uint32(st.Match.Start+d.base)), uint32(st.Match.End+d.base))
			d.cnt++
			continue
		case StepDone:
			d.done = true
			return
		}
		if d.fin || s.Rebase(st.Keep) != nil {
			d.bad = true
			return
		}
		d.base = d.pushed - st.Keep
		if d.sent == uint(len(d.x)) {
			if s.Finish() != nil {
				d.bad = true
			}
			d.fin = true
			continue
		}
		n, _, err := s.Push(d.x[d.sent:min(d.sent+7, uint(len(d.x)))])
		if err != nil {
			d.bad = true
		}
		d.sent += n
		d.pushed += n
		return
	}
}

func main() {
	start := rxMemHeld
	ds := []*drive{{x: []byte(strings.Repeat("a", 20000) + "z b"), h: basis}, {x: []byte(strings.Repeat("x aaz aa q", 50)), h: basis}}
	s1, _ := unb_find()
	s2, _ := unb_find()
	for !(ds[0].done || ds[0].bad) || !(ds[1].done || ds[1].bad) {
		round(s1, ds[0])
		round(s2, ds[1])
	}
	s1.Close()
	s2.Close()
	for _, d := range ds {
		if d.bad {
			fmt.Println(0)
		} else {
			fmt.Println(mix(d.h, d.cnt))
		}
	}
	var open []*unb_findStream
	oom := false
	for len(open) < 1000000 {
		s, err := unb_find()
		if err != nil {
			oom = errors.Is(err, ErrOutOfMemory)
			break
		}
		open = append(open, s)
	}
	n := len(open)
	for _, s := range open {
		s.Close()
	}
	s, err := unb_find()
	ok := oom && n > 0 && err == nil
	fmt.Println(map[bool]int{true: 1, false: 0}[ok])
	chunk := []byte(strings.Repeat("a", 65536))
	at, after := 0, 0
grow:
	for range 2000 {
		if _, _, err := s.Push(chunk); err != nil {
			if errors.Is(err, ErrOutOfMemory) {
				at = 1
				if st, err := s.Step(); err == nil && st.Kind != StepMatch && st.Kind != StepDone {
					after = 1
				}
			}
			break
		}
		for {
			st, err := s.Step()
			if err != nil {
				if errors.Is(err, ErrOutOfMemory) {
					at = 2
					if _, err := s.Step(); errors.Is(err, ErrOutOfMemory) {
						after = 1
					}
				}
				break grow
			}
			if st.Kind != StepMatch {
				break
			}
		}
	}
	s.Close()
	fmt.Println(at)
	fmt.Println(after)
	fmt.Println(map[bool]int{true: 1, false: 0}[rxMemHeld == start])
}
`
}

func streamMemCDriver() string {
	return `#include "stubs.h"
void *memset(void *d, int c, size_t n) {
    volatile unsigned char *p = d;
    while (n--) {
        *p++ = (unsigned char)c;
    }
    return d;
}
void *memcpy(void *d, const void *src, size_t n) {
    volatile unsigned char *p = d;
    const unsigned char *q = src;
    while (n--) {
        *p++ = *q++;
    }
    return d;
}
void *memmove(void *d, const void *src, size_t n) {
    volatile unsigned char *p = d;
    const unsigned char *q = src;
    if (p < q) {
        for (size_t i = 0; i < n; i++) {
            p[i] = q[i];
        }
    } else {
        while (n--) {
            p[n] = q[n];
        }
    }
    return d;
}
static unsigned char arena[48 << 20];
static size_t top;
void *malloc(size_t n) {
    n = (n + 15) & ~(size_t)15;
    if (top + n + 16 > sizeof arena) return 0;
    unsigned char *p = arena + top + 16;
    *(size_t *)(p - 16) = n;
    top += n + 16;
    return p;
}
void *realloc(void *old, size_t n) {
    unsigned char *p = malloc(n);
    if (!p || !old) return p;
    size_t had = *(size_t *)((unsigned char *)old - 16);
    for (size_t k = 0; k < had && k < n; k++) p[k] = ((unsigned char *)old)[k];
    return p;
}
void free(void *p) { (void)p; }

static unsigned mix(unsigned h, unsigned x) { return (h ^ x) * 16777619u; }

typedef struct {
    const unsigned char *x;
    size_t len, base, pushed, sent;
    unsigned h, cnt;
    int fin, done, bad;
} drive_t;

static void round_(rx_unb_find_stream_t *s, drive_t *d) {
    while (!d->done && !d->bad) {
        rx_match_t m;
        int r = unb_find_step(s, &m);
        if (r == RX_STEP_MATCH) {
            d->h = mix(mix(d->h, (unsigned)(m.start + d->base)), (unsigned)(m.end + d->base));
            d->cnt++;
            continue;
        }
        if (r == RX_STEP_DONE) {
            d->done = 1;
            return;
        }
        if (r != RX_STEP_NEED_INPUT || d->fin || unb_find_rebase(s, (size_t)m.start) != 0) {
            d->bad = 1;
            return;
        }
        d->base = d->pushed - (size_t)m.start;
        if (d->sent == d->len) {
            if (unb_find_finish(s) != 0) d->bad = 1;
            d->fin = 1;
            continue;
        }
        size_t e = d->sent + 7 < d->len ? d->sent + 7 : d->len;
        int n = unb_find_push(s, d->x + d->sent, e - d->sent);
        if (n < 0 && n != RX_PUSH_COMPLETE) {
            d->bad = 1;
            return;
        }
        if (n > 0) {
            d->sent += (size_t)n;
            d->pushed += (size_t)n;
        }
        return;
    }
}

static unsigned char x1[20003], x2[500], chunk[65536];
static rx_unb_find_stream_t ss[2];
static rx_unb_find_stream_t many[100000];

__attribute__((export_name("line")))
unsigned line(int k) {
    if (k <= 1) {
        for (int i = 0; i < 20000; i++) x1[i] = 'a';
        x1[20000] = 'z';
        x1[20001] = ' ';
        x1[20002] = 'b';
        for (int i = 0; i < 500; i++) x2[i] = "x aaz aa q"[i % 10];
        drive_t ds[2] = {{x1, sizeof x1, 0, 0, 0, 2166136261u, 0, 0, 0, 0}, {x2, sizeof x2, 0, 0, 0, 2166136261u, 0, 0, 0, 0}};
        unb_find_open(&ss[0]);
        unb_find_open(&ss[1]);
        while (!(ds[0].done || ds[0].bad) || !(ds[1].done || ds[1].bad)) {
            round_(&ss[0], &ds[0]);
            round_(&ss[1], &ds[1]);
        }
        unb_find_close(&ss[0]);
        unb_find_close(&ss[1]);
        return ds[k].bad ? 0 : mix(ds[k].h, ds[k].cnt);
    }
    if (k == 2) {
        int n = 0, r = 0;
        while (n < 100000 && (r = unb_find_open(&many[n])) == 0) n++;
        for (int i = 0; i < n; i++) unb_find_close(&many[i]);
        int again = unb_find_open(&many[0]);
        return r == RX_ERR_OUT_OF_MEMORY && n > 0 && again == 0;
    }
    if (k == 3 || k == 4) {
        rx_unb_find_stream_t *s = &ss[0];
        unb_find_open(s);
        for (int i = 0; i < 65536; i++) chunk[i] = 'a';
        unsigned at = 0, after = 0;
        for (int round = 0; round < 2000 && !at; round++) {
            int n = unb_find_push(s, chunk, sizeof chunk);
            rx_match_t m;
            if (n == RX_ERR_OUT_OF_MEMORY) {
                at = 1;
                after = unb_find_step(s, &m) == RX_STEP_NEED_INPUT;
                break;
            }
            if (n < 0) break;
            for (;;) {
                int r = unb_find_step(s, &m);
                if (r == RX_STEP_MATCH) continue;
                if (r == RX_ERR_OUT_OF_MEMORY) {
                    at = 2;
                    after = unb_find_step(s, &m) == RX_ERR_OUT_OF_MEMORY;
                }
                if (r < 0) round = 2000;
                break;
            }
        }
        unb_find_close(s);
        return k == 3 ? at : after;
    }
    rx_unb_find_stream_t s;
    unb_find_open(&s);
    int r = unb_find_set_input(&s, chunk, unb_find_input_min() - 1);
    unb_find_close(&s);
    return r == RX_ERR_RANGE && unb_find_input_min() > 0;
}
`
}

func streamMemJSDriver() string {
	return `import { readFileSync } from 'node:fs';
import * as rx from './stubs.js';
await rx.init(readFileSync('rx.wasm'));
const basis = 2166136261;
const mix = (h, x) => Math.imul((h ^ x) >>> 0, 16777619) >>> 0;
function mk(x) { return { x, h: basis, cnt: 0, base: 0, pushed: 0, sent: 0, fin: false, done: false, bad: false }; }
// Bytes, so positions and the keep count are in bytes.
function round(s, d) {
    try {
        while (!d.done && !d.bad) {
            const st = s.step();
            if (st.kind === rx.STEP_MATCH) { d.h = mix(mix(d.h, st.start + d.base), st.end + d.base); d.cnt++; continue; }
            if (st.kind === rx.STEP_DONE) { d.done = true; return; }
            if (d.fin) { d.bad = true; return; }
            s.rebase(st.keep);
            d.base = d.pushed - st.keep;
            if (d.sent === d.x.length) { s.finish(); d.fin = true; continue; }
            const n = s.push(d.x.subarray(d.sent, Math.min(d.sent + 7, d.x.length)));
            if (n !== rx.PUSH_COMPLETE) { d.sent += n; d.pushed += n; }
            return;
        }
    } catch { d.bad = true; }
}
const enc = new TextEncoder();
const out = [];
{
    const ds = [mk(enc.encode('a'.repeat(20000) + 'z b')), mk(enc.encode('x aaz aa q'.repeat(50)))];
    const s1 = rx.unb_find(), s2 = rx.unb_find();
    while (!(ds[0].done || ds[0].bad) || !(ds[1].done || ds[1].bad)) { round(s1, ds[0]); round(s2, ds[1]); }
    s1.close(); s2.close();
    for (const d of ds) out.push(d.bad ? 0 : mix(d.h, d.cnt));
}
{
    const open = [];
    let oom = false;
    while (open.length < 1000000) {
        try { open.push(rx.unb_find()); } catch (e) { oom = /memory/.test(String(e.message)); break; }
    }
    const n = open.length;
    for (let i = n - 1; i >= 0; i--) open[i].close();
    let again = false;
    try { rx.unb_find().close(); again = true; } catch {}
    out.push(oom && n > 0 && again ? 1 : 0);
}
{
    const s = rx.unb_find(), chunk = new Uint8Array(65536).fill(97);
    let at = 0, after = 0;
    grow: for (let r = 0; r < 2000; r++) {
        try { s.push(chunk); } catch (e) {
            if (/memory/.test(String(e.message))) {
                at = 1;
                try { after = s.step().kind === rx.STEP_NEED_INPUT ? 1 : 0; } catch {}
            }
            break;
        }
        for (;;) {
            let st;
            try { st = s.step(); } catch (e) {
                if (/memory/.test(String(e.message))) {
                    at = 2;
                    try { s.step(); } catch (e2) { after = /memory/.test(String(e2.message)) ? 1 : 0; }
                }
                break grow;
            }
            if (st.kind !== rx.STEP_MATCH) break;
        }
    }
    s.close();
    out.push(at, after);
}
{
    // A string cut inside a 4-byte character: push takes the units before it,
    // and the character goes whole with the next string. No rebase: positions
    // from the stream's start.
    const s = rx.unb_find();
    let h = basis, cnt = 0, carry = '', first = -1, ok = true;
    const pieces = ['xa\uD83D', '\uDE00az'];
    let p = 0, fin = false;
    for (;;) {
        const st = s.step();
        if (st.kind === rx.STEP_MATCH) { h = mix(mix(h, st.start), st.end); cnt++; continue; }
        if (st.kind === rx.STEP_DONE) break;
        if (p === pieces.length) { if (fin) { ok = false; break; } s.finish(); fin = true; continue; }
        const str = carry + pieces[p++];
        const n = s.push(str);
        if (first < 0) first = n;
        carry = str.substring(n);
    }
    s.close();
    out.push(ok && first === 2 && carry === '' ? mix(h, cnt) : 0);
}
{
    // A push that moves the kept bytes out and then cannot grow: refused, and
    // the module still learns of the bytes moved, so the retry's matches are
    // at the right positions. No rebase: positions from the stream's start.
    const x = enc.encode('x aaz aa q'.repeat(2000));
    const s = rx.unb_find();
    let h = basis, cnt = 0, ok = true, refused = 0;
    const drain = () => {
        for (;;) {
            const st = s.step();
            if (st.kind === rx.STEP_MATCH) { h = mix(mix(h, st.start), st.end); cnt++; continue; }
            return st.kind === rx.STEP_NEED_INPUT;
        }
    };
    drain();
    let sent = s.push(x.subarray(0, 100));
    drain();
    const fill = [];
    try { for (;;) fill.push(rx.unb_find()); } catch {}
    try { s.push(x.subarray(sent)); ok = false; } catch (e) { refused = /memory/.test(String(e.message)) ? 1 : 0; }
    for (let i = fill.length - 1; i >= 0; i--) fill[i].close();
    while (ok && sent < x.length) {
        const n = s.push(x.subarray(sent));
        sent += n;
        if (!drain()) ok = false;
    }
    if (ok) {
        s.finish();
        if (drain()) ok = false;
    }
    s.close();
    out.push(ok && refused ? mix(h, cnt) : 0);
}
console.log(out.join('\n'));
`
}

func streamMemASDriver() string {
	return `import { unb_find, unb_findStream, STEP_MATCH, STEP_DONE, STEP_NEED_INPUT, PUSH_COMPLETE, RX_ERR_OUT_OF_MEMORY } from "./stubs";

const BASIS: u32 = 2166136261;
function mix(h: u32, x: u32): u32 { return (h ^ x) * 16777619; }

class Drive {
  h: u32 = BASIS; cnt: u32 = 0; base: u32 = 0; pushed: u32 = 0; sent: i32 = 0;
  fin: bool = false; done: bool = false; bad: bool = false;
  constructor(public x: ArrayBuffer) {}
}

function round(s: unb_findStream, d: Drive): void {
  while (!d.done && !d.bad) {
    const k = s.step();
    if (k == STEP_MATCH) { d.h = mix(mix(d.h, s.start + d.base), s.end + d.base); d.cnt++; continue; }
    if (k == STEP_DONE) { d.done = true; return; }
    if (k != STEP_NEED_INPUT || d.fin || s.rebase(s.keep) != 0) { d.bad = true; return; }
    d.base = d.pushed - s.keep;
    if (d.sent == d.x.byteLength) { if (s.finish() != 0) d.bad = true; d.fin = true; continue; }
    const n = s.push(d.x.slice(d.sent, min(d.sent + 7, d.x.byteLength)));
    if (n == PUSH_COMPLETE) return;
    if (n < 0) { d.bad = true; return; }
    d.sent += n;
    d.pushed += <u32>n;
    return;
  }
}

export function line(k: i32): u32 {
  if (k <= 1) {
    const ds = [new Drive(String.UTF8.encode("a".repeat(20000) + "z b")), new Drive(String.UTF8.encode("x aaz aa q".repeat(50)))];
    const s1 = unb_find()!, s2 = unb_find()!;
    while (!(ds[0].done || ds[0].bad) || !(ds[1].done || ds[1].bad)) { round(s1, ds[0]); round(s2, ds[1]); }
    s1.close(); s2.close();
    return ds[k].bad ? 0 : mix(ds[k].h, ds[k].cnt);
  }
  if (k == 2) {
    const open = new Array<unb_findStream>();
    let oom = false;
    while (open.length < 1000000) {
      const s = unb_find();
      if (s == null) { oom = true; break; }
      open.push(s);
    }
    const n = open.length;
    for (let i = 0; i < n; i++) open[i].close();
    const again = unb_find();
    return oom && n > 0 && again != null ? 1 : 0;
  }
  if (k == 3 || k == 4) {
    const s = unb_find()!;
    const chunk = String.UTF8.encode("a".repeat(65536));
    let at: u32 = 0, after: u32 = 0;
    for (let r = 0; r < 2000 && at == 0; r++) {
      const n = s.push(chunk);
      if (n == RX_ERR_OUT_OF_MEMORY) { at = 1; after = s.step() == STEP_NEED_INPUT ? 1 : 0; break; }
      if (n < 0) break;
      let stop = false;
      while (true) {
        const st = s.step();
        if (st == STEP_MATCH) continue;
        if (st == RX_ERR_OUT_OF_MEMORY) { at = 2; after = s.step() == RX_ERR_OUT_OF_MEMORY ? 1 : 0; }
        if (st < 0) stop = true;
        break;
      }
      if (stop) break;
    }
    s.close();
    return k == 3 ? at : after;
  }
  return 1;
}
`
}

func TestStreamStubMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a program per stub language; skipped in -short")
	}
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not on PATH")
	}
	merge := wasmMergeForTest(t)
	if merge == "" {
		t.Skip("wasm-merge not found")
	}
	bin := filepath.Join(t.TempDir(), "regexped")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/qrdl/regexped").CombinedOutput(); err != nil {
		t.Fatalf("build regexped: %v\n%s", err, out)
	}
	setup := func(t *testing.T, stub string, files map[string]string, standalone bool) string {
		t.Helper()
		dir := t.TempDir()
		cfg := strings.Replace(streamMemConfig, "output: merged.wasm\n",
			"output: merged.wasm\nstub_file: "+stub+"\nwasm_merge_path: '"+merge+"'\n", 1)
		if standalone {
			cfg = strings.Replace(cfg, "output: merged.wasm\n", "", 1)
		}
		files["regexped.yaml"] = cfg
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		run(t, dir, nil, bin, "compile", "--config=regexped.yaml")
		run(t, dir, nil, bin, "generate", "--config=regexped.yaml")
		return dir
	}
	check := func(t *testing.T, got []uint32, cut bool) {
		t.Helper()
		want := 6
		if cut {
			want = 7 // JS/TS: also a refused push that moved kept bytes, retried
		}
		if len(got) != want {
			t.Fatalf("%d values, want %d: %v", len(got), want, got)
		}
		last := uint32(1)
		if cut {
			last = streamMemWant(streamMemCut)
			if got[6] != streamMemWant(streamMemX3) {
				t.Errorf("a refused push that moved kept bytes, retried: value 6 = %d", got[6])
			}
		}
		for k, c := range []struct {
			what string
			ok   bool
		}{
			{"first of two streams", got[0] == streamMemWant(streamMemX1)},
			{"second of two streams", got[1] == streamMemWant(streamMemX2)},
			{"opens until out of memory, then again", got[2] == 1},
			{"growth ran out in push (1) or step (2)", got[3] == 1 || got[3] == 2},
			{"after the error", got[4] == 1},
			{"the language's own check", got[5] == last},
		} {
			if !c.ok {
				t.Errorf("%s: value %d = %d", c.what, k, got[k])
			}
		}
	}
	lines := func(t *testing.T, out []byte) []uint32 {
		t.Helper()
		var vs []uint32
		for _, f := range strings.Fields(string(out)) {
			v, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				t.Fatalf("driver printed %q:\n%s", f, out)
			}
			vs = append(vs, uint32(v))
		}
		return vs
	}
	invoke := func(t *testing.T, dir string) []uint32 {
		t.Helper()
		var vs []uint32
		for k := range 6 {
			cmd := exec.Command("wasmtime", "run", "--invoke", "line", "merged.wasm", strconv.Itoa(k))
			cmd.Dir = dir
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("wasmtime --invoke line %d: %v\n%s", k, err, out)
			}
			vs = append(vs, lines(t, out)...)
		}
		return vs
	}

	t.Run("rust", func(t *testing.T) {
		if _, err := exec.LookPath("cargo"); err != nil {
			t.Skip("cargo not on PATH")
		}
		dir := setup(t, "stubs.rs", map[string]string{
			"Cargo.toml": "[package]\nname = \"drive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"drive\"\npath = \"main.rs\"\n",
			"main.rs":    streamMemRustDriver()}, false)
		cmd := exec.Command("cargo", "build", "--offline", "--release", "--target", "wasm32-wasip1")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "RUSTFLAGS=-D warnings") // a stub that warns fails
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cargo build: %v\n%s", err, out)
		}
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=target/wasm32-wasip1/release/drive.wasm", "rx.wasm")
		out, err := exec.Command("wasmtime", "run", filepath.Join(dir, "merged.wasm")).CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s", err, out)
		}
		check(t, lines(t, out), false)
	})
	t.Run("go", func(t *testing.T) {
		dir := setup(t, "stubs.go", map[string]string{"go.mod": "module drive\n\ngo 1.26\n", "main.go": streamMemGoDriver()}, false)
		run(t, dir, []string{"GOOS=wasip1", "GOARCH=wasm"}, "go", "build", "-o", "main.wasm", ".")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=main.wasm", "rx.wasm")
		out, err := exec.Command("wasmtime", "run", filepath.Join(dir, "merged.wasm")).CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime: %v\n%s", err, out)
		}
		check(t, lines(t, out), false)
	})
	t.Run("c", func(t *testing.T) {
		clang := wasiClang(t)
		if clang == "" {
			t.Skip("no clang that targets wasm32-wasi")
		}
		dir := setup(t, "stubs.h", map[string]string{"guest.c": streamMemCDriver(),
			"stdlib.h": "#include <stddef.h>\nvoid *malloc(size_t);\nvoid *realloc(void *, size_t);\nvoid free(void *);\n"}, false)
		run(t, dir, nil, clang, "--target=wasm32-wasi", "-nostdlib", "-Wl,--no-entry", "-O2", "-Wall", "-Werror",
			"-DRX_SET_CACHE=1", "-isystem", ".", "-o", "guest.wasm", "guest.c", "stubs.c")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=guest.wasm", "rx.wasm")
		check(t, invoke(t, dir), false)
	})
	for _, ext := range []string{"js", "ts"} {
		t.Run(ext, func(t *testing.T) {
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not on PATH")
			}
			dir := setup(t, "stubs."+ext, map[string]string{"drive.mjs": streamMemJSDriver()}, true)
			if ext == "ts" {
				src, err := os.ReadFile(filepath.Join(dir, "stubs.ts"))
				if err != nil {
					t.Fatal(err)
				}
				js, err := transpileTS(t, dir, string(src))
				if err != nil {
					t.Skip(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "stubs.js"), []byte(js), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			writeESMPackageJSON(t, dir)
			cmd := exec.Command("node", "drive.mjs")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("node: %v\n%s", err, out)
			}
			check(t, lines(t, out), true)
		})
	}
	t.Run("as", func(t *testing.T) {
		asc, err := exec.LookPath("asc")
		if err != nil {
			t.Skip("asc not on PATH")
		}
		dir := setup(t, "stubs.ts\nstub_type: as", map[string]string{"main.ts": streamMemASDriver()}, false)
		run(t, dir, nil, asc, "main.ts", "--runtime", "stub", "--use", "abort=", "-O2", "-o", "main.wasm")
		run(t, dir, nil, bin, "merge", "--config=regexped.yaml", "--main=main.wasm", "rx.wasm")
		check(t, invoke(t, dir), false)
	})
}

// A TypeScript stub with only find streams, or only one-shot streams, or
// only a set's one-shot streams, declares nothing it does not use: tsc
// refuses an unused declaration. A set's one-shot stream has no rebase (it
// reports no positions), a match_func stream has: in TS a call of the first
// is a compile error.
func TestTSStreamStubsCompileAlone(t *testing.T) {
	on := config.StreamingConfig{On: true}
	set := []config.SetConfig{{Name: "s", ScanAny: "sa", Patterns: config.PatternSelector{All: true}, Streaming: on}}
	capped := config.StreamingConfig{On: true, MaxInputBuffer: config.MemorySizeOf(1024)}
	for _, cfg := range []config.BuildConfig{
		{Patterns: []config.PatternEntry{{Regexp: `a+`, FindFunc: "f", Streaming: capped}}},
		{Patterns: []config.PatternEntry{{Regexp: `a+`, FindFunc: "f", Streaming: capped, Batch: true}}},
		{Patterns: []config.PatternEntry{{Regexp: `a+`, MatchFunc: "m", Streaming: on}}},
		{Patterns: []config.PatternEntry{{Regexp: `a+`, Name: "a"}}, Sets: set},
		{Patterns: []config.PatternEntry{{Regexp: `a+`, Name: "a", MatchFunc: "m", Streaming: on}}, Sets: set},
	} {
		dir := t.TempDir()
		cfg.StubType, cfg.WasmFile = "ts", "rx.wasm"
		if err := CmdGenerateStub(cfg, filepath.Join(dir, "stubs.ts")); err != nil {
			t.Fatal(err)
		}
		src, err := os.ReadFile(filepath.Join(dir, "stubs.ts"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transpileTS(t, dir, string(src)); err != nil {
			if strings.Contains(err.Error(), "error TS") {
				t.Errorf("%+v: %v", cfg, err)
			} else {
				t.Skip(err)
			}
		}
		if len(cfg.Sets) == 0 || cfg.Patterns[0].MatchFunc == "" {
			continue
		}
		// rebase: m's compiles, sa's is refused.
		if _, err := transpileTS(t, dir, string(src)+"export function good(): void { m().rebase(0); }\n"); err != nil {
			t.Errorf("match_func rebase: %v", err)
		}
		tsDir := filepath.Join(dir, "ts")
		if err := os.WriteFile(filepath.Join(tsDir, "stubs.ts"), append(src, "export function bad(): void { sa().rebase(0); }\n"...), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("tsc", "-p", tsDir).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Property 'rebase' does not exist") {
			t.Errorf("a set's one-shot stream's rebase compiled: %v\n%s", err, out)
		}
	}
}
