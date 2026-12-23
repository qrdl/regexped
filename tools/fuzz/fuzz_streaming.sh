#!/usr/bin/env bash
# fuzz_streaming.sh — run every STREAM fuzz target in turn, each for TIME,
# through fuzz-budget.sh (which keeps fuzzing after a failure and saves every
# crasher under found/<TARGET>/…; see its header for how to replay one).
#
#   FuzzStreamCuts   a pattern or a set of 1-8 with every stream, short
#                    inputs cut whole / 1-byte / at random, rebased or not,
#                    memory moved and notes armed at random, settings,
#                    output kind and byte_mode at random; a third of the
#                    cases also as a component's core module
#   FuzzStreamLong   the same over 1-32 KB inputs under small max_input_buffer
#                    limits (the −15 past the limit)
#
# Both targets pick byte or Unicode mode per case themselves, so UNICODE is
# not used here.
#
# Usage:
#   [PARALLEL=N] [FRESH=1] [MEMORY_MAX=SIZE] ./fuzz_streaming.sh [TIME] [MAX_ERRORS]
#   TIME        budget PER TARGET, h/m/s chunks (1h, 1h30m, 45m). Default: 1h.
#   MAX_ERRORS  stop a target after this many distinct crashers. Default: 5.
#   PARALLEL=N  fuzz workers per target. Default: 4.
#   FRESH=1     start each target from its seeds only (see fuzz-budget.sh).
#   MEMORY_MAX  memory cap of each target's run, workers and compile
#               processes together (systemd-run --user --scope; run without
#               a cap when systemd-run is missing). Default: 10G.
#
# A target that stops early (a failing seed, a run killed at the memory cap)
# is reported and the next one still runs; the exit status is 1 if any did.

set -uo pipefail
cd "$(dirname "$0")"

TIME="${1:-1h}"
MAX_ERRORS="${2:-5}"
export PARALLEL="${PARALLEL:-4}"
MEMORY_MAX="${MEMORY_MAX:-10G}"
TARGETS=(FuzzStreamCuts FuzzStreamLong)

if [[ -f "$HOME/.profile" ]]; then
	# wasmtime's library path is set there. Without nounset: a profile may read
	# a variable a non-interactive shell leaves unset (PS1), which under -u
	# would end this script before any target ran.
	set +u
	# shellcheck disable=SC1091
	source "$HOME/.profile"
	set -u
fi

cap=()
if command -v systemd-run >/dev/null 2>&1; then
	cap=(systemd-run --user --scope -q -p MemoryMax="$MEMORY_MAX" -p MemorySwapMax=0)
else
	echo "systemd-run not found: running without a memory cap" >&2
fi

status=0
summary=()
for t in "${TARGETS[@]}"; do
	echo "===== $t: $TIME, up to $MAX_ERRORS crashers, $PARALLEL workers, started $(date '+%F %T') ====="
	if ${cap[@]+"${cap[@]}"} ./fuzz-budget.sh "$TIME" "$MAX_ERRORS" "$t"; then
		summary+=("$t: finished $(date '+%T')")
	else
		rc=$?
		status=1
		summary+=("$t: STOPPED with status $rc at $(date '+%T') (a failing seed, or killed at MEMORY_MAX=$MEMORY_MAX)")
	fi
done

echo "===== summary ====="
printf '%s\n' "${summary[@]}"
if compgen -G "found/FuzzStream*" >/dev/null; then
	echo "crashers saved so far:"
	find found -path 'found/FuzzStream*' -type f | sort
fi
exit "$status"
