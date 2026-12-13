package compile

// PER-SEARCH NOTES over a streaming find's kept bytes.
//
// A find whose read-past is unbounded (stream_readpast.go) can re-read the
// same bytes from every restart: `a\w*z|a` over `a`×n records [0,1), reads
// every `a` to the end looking for a `z`, decides [0,1), restarts at 1 and
// reads them all again — n²/2 steps. The notes make it linear, by the method
// compile/search_notes.go uses for the whole-input find.
//
// A NOTE on (state S, position p) says: a walk that was in S at p reached its
// decision without recording a new match. That is a fact about S and the bytes
// from p on, nothing else — the transitions from S are fixed — so every later
// walk that reaches S at p would do the same, and is decided there at once:
// the match it has recorded is the one reported (rejected or not, as S says).
//
// Only some states need a note: the ROWS, the states that hold a recorded
// match and lie on a cycle of transitions that record nothing, reachable from
// a record. Only those can carry a walk unboundedly far past its record; on
// every other state a walk stays a bounded number of bytes. A RECORD is the
// notes of one input byte: one bit per row, notesRecordBytes bytes.
//
// WHEN a walk is decided without a new record since its last one, every (row,
// position) it passed since that record is noted: the stream re-walks that
// tail, from the state the record entered, which costs the tail once.
//
// A record over maxNotesBytesPerPos (255 B, 2,040 rows), the whole-input limit, is a compile error.
// None measured comes near: 50 B in byte mode, 74 B in Unicode mode.

// noteRows computes d's rows, in state order, into d.rows.
func (d *streamAuto) noteRows() {
	n, nc := len(d.states), d.nclass()
	// quiet is state s's transition on a class when it keeps a recorded match
	// and records nothing, -1 otherwise.
	quiet := func(s, cl int) int {
		i := s*nc + cl
		if to := int(d.trans[i]); d.states[s].matched && to != d.final && d.states[to].matched &&
			d.actions[d.act[i]].rec == sfNoRec {
			return to
		}
		return -1
	}
	// reach: what a record enters, and what quiet steps lead to from there.
	reach := make([]bool, n)
	adj := make([][]int32, n)
	for s := 0; s < n; s++ {
		for cl := 0; cl < nc; cl++ {
			i := s*nc + cl
			if to := d.trans[i]; int(to) != d.final && d.states[to].matched && d.actions[d.act[i]].rec != sfNoRec {
				reach[to] = true
			}
			if to := quiet(s, cl); to >= 0 {
				adj[s] = append(adj[s], int32(to)) //nolint:gosec // a state
			}
		}
	}
	spread(adj, reach)
	d.rows = d.rows[:0]
	for s, row := range onCycles(n, nc, func(s int) bool { return reach[s] }, quiet) {
		if row {
			d.rows = append(d.rows, int32(s)) //nolint:gosec // a state
		}
	}
}

// notesRecordBytes is the bytes of one notes record: one bit per row.
func (d *streamAuto) notesRecordBytes() int { return (len(d.rows) + 7) / 8 }
