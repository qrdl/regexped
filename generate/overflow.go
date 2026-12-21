package generate

import (
	"fmt"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// ---------------------------------------------------------------------------
// abi.BTStackOverflow handling in generated stubs: the OUT OF MEMORY error.
//
// Every exported matcher can return abi.BTStackOverflow (-2) when the search
// could not get the memory it needed — today a Backtracking body whose memory
// cannot grow, or a stub whose allocation of notes or a memo failed. The stubs
// name it after what happened (out of memory), not after the engine, so no
// internals reach the caller. It means the search was not finished and does
// NOT know whether the input matches — so a stub that folds it into its existing
// "negative means no match" test turns an engine giving up into a confident
// wrong answer, which is exactly the BT stack-overflow defect.
//
// How each language surfaces it, after this table was rewritten twice:
//
//	Rust        Result<T, Error>
//	Go          an error return; Err() after the loop for the lazy iterators
//	JS, TS      throw
//	C, AS       return the sentinel to the caller
//
// Each is that LANGUAGE's own way of saying "this call cannot be answered", and
// the governing rule is that a stub reads like a native library rather than a
// translation of a shared design. Two shapes that look inconsistent across
// languages are correct if each is right at home.
//
// What changed and why:
//
//   - Rust and Go used to PANIC. A panic unwinding out of an FFI wrapper is a
//     poor fit for the contexts this library targets — under panic = "abort" it
//     is a hard process abort, and a server taking user input cannot have a
//     data-dependent abort in its matcher. Both languages report failure by
//     returning it, so now they do.
//
//   - AS used to be grouped with JS/TS as "throw", and that was WRONG. Verified
//     with the repo's own asc 0.28.13: `try { } catch { }` is rejected outright
//     ("ERROR AS100: Not implemented: Exceptions"), and a `throw` compiles to a
//     call to the imported `abort` — a one-way trap the AS caller cannot handle.
//     A throw there was strictly worse than a sentinel, not equivalent to one.
//     JS and TS are unaffected: exceptions are real and catchable there, and are
//     the normal error channel.
//
//   - C is unchanged. It has no unwinding, and its return types were already
//     integer error codes with a documented negative case.
//
// Whichever mechanism: the requirement is that a caller can tell overflow from
// no-match. Silence is the one unacceptable option — and it WAS the outcome in
// three exports (`match_any` and the narrow `match_all`/`scan_all`) until task
// 62, which folded the sentinel into "no match" and, for the two `_all` forms,
// into "every id except 0 matched".

// outOfMemoryMsg is the diagnostic text embedded in generated stubs. funcName is
// the public function the caller invoked, so the message names something the
// caller recognises rather than an internal export.
func outOfMemoryMsg(funcName string) string {
	return fmt.Sprintf("regexped: %s: out of memory — the search could not get the "+
		"memory it needed; the match result is unknown, not negative "+
		"(see docs/engines.md)", funcName)
}

// outOfMemory is abi.BTStackOverflow, for embedding as a literal in generated
// source. Named so generated code reads as a deliberate sentinel comparison
// rather than a magic -2.
const outOfMemory = abi.BTStackOverflow

// ---------------------------------------------------------------------------
// abi.OverlapCacheMalformed handling in generated stubs.
//
// The second unknowable answer, and it travels the same channels for the same
// reason: a `find` on an `overlapping: true` set returns -4 when the answer
// cache's header contradicts itself — a stride below 1, or a layout that does
// not describe what a sweep would have written. The drive has NOT finished; it
// cannot tell whether more matches exist.
//
// Every stub folded it into "n <= 0 means the scan is over", which is the same
// silent-wrong-answer the backtracking sentinel exists to prevent, on a code
// path a hand-written caller can reach by building its own descriptor.
//
// A generated `init` cannot produce it: it writes the stride from the same
// formula that sized the region. That is worth saying in each message, because
// a user who sees this has either built the descriptor themselves or reused one
// region for two scanners.

// malformedCacheMsg is the diagnostic text embedded in generated stubs, naming
// the public function the caller invoked.
func malformedCacheMsg(funcName string) string {
	return fmt.Sprintf("regexped: %s: the overlapping answer cache's header is "+
		"malformed; the scan result is unknown, not finished — a generated init "+
		"cannot produce this, so the descriptor was built by hand or shared "+
		"between two scanners (see docs/sets.md)", funcName)
}

// malformedCache is abi.OverlapCacheMalformed, for embedding as a literal.
const malformedCache = abi.OverlapCacheMalformed

// ---------------------------------------------------------------------------
// abi.OverlapCacheOutOfOrder handling in generated stubs.
//
// The third unknowable answer: an overlapping `find` asked for an offset BELOW
// the floor its engaged answer cache was swept from. Within one scan the offset
// must never go backwards, and a generated iterator never moves it backwards,
// so a user who sees this drove the raw ABI or reused a scanner's state.
// Detection is best effort — only an engaged cache can see it — which each
// message says, so nobody reads the absence of the error as a guarantee.

// outOfOrderMsg is the diagnostic text embedded in generated stubs, naming the
// public function the caller invoked.
func outOfOrderMsg(funcName string) string {
	return fmt.Sprintf("regexped: %s: the scan offset went backwards within one scan, "+
		"below where the overlapping answer cache was built; the scan result is unknown. "+
		"Offsets must never go backwards within a scan, and this is detected only on a "+
		"best-effort basis (see docs/sets.md)", funcName)
}

// outOfOrder is abi.OverlapCacheOutOfOrder, for embedding as a literal.
const outOfOrder = abi.OverlapCacheOutOfOrder

// ---------------------------------------------------------------------------
// The STREAM errors: what a stream's push, step, finish and rebase answer
// besides the sentinels above.

// streamErrors is the one list of them: every generator takes the code, the
// name in its language's style and the message from here.
type streamError struct {
	name string // Rust's and the WIT's; ErrX in Go, RX_ERR_X in C and AS
	code int32
	msg  string
}

var streamErrors = []streamError{
	{"StreamFinished", abi.StreamFinished, "regexped: the stream is finished: push or finish after finish"},
	{"BelowFloor", abi.StreamBelowFloor, "regexped: rebase below the stream's floor (the keep count); nothing changed"},
	{"PositionOverflow", abi.StreamPositionOverflow, "regexped: a stream position would pass 2^32 - 1 (2^32 - 2 on a groups stream); rebase to a lower position"},
	{"UnboundedBufferCap", abi.StreamUnboundedBufferCap, "regexped: the stream would keep more bytes than its unbounded_buffer allows; the stream is dead"},
	{"RebaseNotNow", abi.StreamRebaseNotNow, "regexped: rebase is allowed only on a new stream or after need-input, before a push takes a byte"},
	{"AttemptTooOld", abi.StreamAttemptTooOld, "regexped: a match attempt has been alive for more than 2 GiB; the stream is dead"},
	{"PendingStartsCap", abi.StreamPendingStartsCap, "regexped: the overlapping stream would hold more pending match starts than its unbounded_buffer allows; the stream is dead"},
	{"InputClosed", abi.StreamInputClosed, "regexped: push after the writer of the stream's input was dropped; nothing taken"},
}

// pendingStartsCap is the stream error only an overlapping set find stream
// answers: a config without one does not name it (cfg.AnyOverlappingStream).
const pendingStartsCap = "PendingStartsCap"

// inputClosed is the stream error only a `wasi: 0.3.0` component stream
// answers. Every stream stub names it all the same: a stub's API must not
// change with the wasi version or the output kind (a Rust match listing
// every variant would break).
const inputClosed = "InputClosed"

// streamErrorNamed is streamErrors' entry called name.
func streamErrorNamed(name string) streamError {
	for _, e := range streamErrors {
		if e.name == name {
			return e
		}
	}
	panic("generate: no stream error " + name)
}

// streamErrorsOf is streamErrors as cfg's stubs name them: without
// PendingStartsCap unless cfg has an overlapping set find stream.
func streamErrorsOf(cfg config.BuildConfig) []streamError {
	var out []streamError
	for _, e := range streamErrors {
		if e.name == pendingStartsCap && !cfg.AnyOverlappingStream() {
			continue
		}
		out = append(out, e)
	}
	return out
}

// streamStatusMsg is the message for a status streamErrors does not hold,
// around the code where the language's message carries it.
const streamStatusMsg, streamStatusMsgEnd = "regexped: unknown stream status", ": the module and the stub were generated from different configs"

// streamErrorText replaces {CODE:X} and {MSG:X} in a stub template by stream
// error X's code and message, and the pairs after them.
func streamErrorText(pairs ...string) *strings.Replacer {
	for _, e := range streamErrors {
		pairs = append(pairs, "{CODE:"+e.name+"}", fmt.Sprint(e.code), "{MSG:"+e.name+"}", e.msg)
	}
	return strings.NewReplacer(pairs...)
}
