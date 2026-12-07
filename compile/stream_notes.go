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
// A record over maxNotesRecordBytes (255 B, 2,040 rows) is a compile error.
// None measured comes near: 50 B in byte mode, 74 B in Unicode mode.

// maxNotesRecordBytes is the largest notes record, in bytes.
const maxNotesRecordBytes = 255

// noteRows computes d's rows, in state order, into d.rows.
func (d *streamAuto) noteRows() {
	n := len(d.states)
	nc := d.nclass()
	adj := make([][]int, n)
	init := make([]bool, n)
	for i := 0; i < n; i++ {
		seen := map[int]bool{}
		for cl := 0; cl < nc; cl++ {
			to := int(d.trans[i*nc+cl])
			if to == d.final || !d.states[to].matched {
				continue
			}
			if d.actions[d.act[i*nc+cl]].rec != sfNoRec {
				init[to] = true
				continue
			}
			if d.states[i].matched && !seen[to] {
				seen[to] = true
				adj[i] = append(adj[i], to)
			}
		}
	}
	reach := make([]bool, n)
	var st []int
	for i := 0; i < n; i++ {
		if init[i] {
			reach[i] = true
			st = append(st, i)
		}
	}
	for len(st) > 0 {
		u := st[len(st)-1]
		st = st[:len(st)-1]
		for _, v := range adj[u] {
			if !reach[v] {
				reach[v] = true
				st = append(st, v)
			}
		}
	}
	// Tarjan's strongly connected components over the reachable states: a
	// state is a row when its component has a cycle.
	index := make([]int, n)
	low := make([]int, n)
	on := make([]bool, n)
	for i := range index {
		index[i] = -1
	}
	isRow := make([]bool, n)
	var stack []int
	next := 0
	var visit func(v int)
	visit = func(v int) {
		index[v], low[v] = next, next
		next++
		stack = append(stack, v)
		on[v] = true
		for _, w := range adj[v] {
			if index[w] < 0 {
				visit(w)
				low[v] = min(low[v], low[w])
			} else if on[w] {
				low[v] = min(low[v], index[w])
			}
		}
		if low[v] != index[v] {
			return
		}
		var comp []int
		for {
			w := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			on[w] = false
			comp = append(comp, w)
			if w == v {
				break
			}
		}
		cyc := len(comp) > 1
		for _, w := range adj[v] {
			cyc = cyc || w == v
		}
		if cyc {
			for _, w := range comp {
				isRow[w] = true
			}
		}
	}
	for s := 0; s < n; s++ {
		if reach[s] && index[s] < 0 {
			visit(s)
		}
	}
	d.rows = d.rows[:0]
	for s := 0; s < n; s++ {
		if isRow[s] {
			d.rows = append(d.rows, int32(s))
		}
	}
}

// notesRecordBytes is the bytes of one notes record: one bit per row.
func (d *streamAuto) notesRecordBytes() int { return (len(d.rows) + 7) / 8 }
