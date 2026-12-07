package compile

// READ-PAST: the most bytes a streaming find reads past a match's end before
// the match is decided. After a decision the search restarts at the match's
// end, so those bytes are read again; on a stream they are the bytes the
// module must keep once the chunk that held them is gone.
//
// `abcd|ab` over `abcx`: [0,2) is recorded after `ab`, but the higher-priority
// `abcd` is still alive, so `c` and `x` are read before [0,2) is decided, and
// the search from 2 reads them again. The unit: 1 = only the deciding byte,
// which needs no byte of an earlier chunk; a bound b keeps at most b − 1.
//
// From the automaton: a transition that RECORDS starts the count at 1; every
// further transition that records nothing, between states that hold a
// recorded match, adds 1; a transition to the decision that records nothing
// reads the deciding byte, 1 more. A CYCLE of such transitions reachable from
// a record makes it UNBOUNDED: `a\w*z|a` over `a` + letters with no `z` reads
// every letter past [0,1). A pending start that resolves into a record (the
// Unicode start rule) was recorded up to 3 bytes earlier: it counts 3.
//
// streamReadPastUnbounded (-1) is the unbounded answer.

const streamReadPastUnbounded = -1

// pendRecordReadPast is what a record of a pending start counts: the start it
// records is at most 3 bytes before the byte that resolves it.
const pendRecordReadPast = 3

// readPast is d's bound, or streamReadPastUnbounded.
func (d *streamAuto) readPast() int {
	n := len(d.states)
	nc := d.nclass()
	adj := make([][]int, n)
	nrFinal := make([]bool, n) // a transition to the decision that records nothing
	init := make([]int, n)     // > 0: reached by a recording transition, with that count
	best := 0
	for i := 0; i < n; i++ {
		seen := map[int]bool{}
		for cl := 0; cl < nc; cl++ {
			to := int(d.trans[i*nc+cl])
			a := &d.actions[d.act[i*nc+cl]]
			rec := a.rec != sfNoRec
			first := 1
			if a.recEmpty {
				first = pendRecordReadPast
			}
			if to == d.final {
				if rec && best < first {
					best = first
				}
				if !rec && d.states[i].matched {
					nrFinal[i] = true
				}
				continue
			}
			if !d.states[to].matched {
				continue
			}
			if rec {
				init[to] = max(init[to], first)
			} else if d.states[i].matched && !seen[to] {
				seen[to] = true
				adj[i] = append(adj[i], to)
			}
		}
	}
	// The longest path over adj from a recorded state; a cycle reachable from
	// one is unbounded. far[u]: the most bytes still read from u.
	color := make([]int8, n)
	far := make([]int, n)
	cyc := false
	var dfs func(u int)
	dfs = func(u int) {
		color[u] = 1
		if nrFinal[u] {
			far[u] = 1
		}
		for _, v := range adj[u] {
			switch color[v] {
			case 1:
				cyc = true
				continue
			case 0:
				dfs(v)
			}
			far[u] = max(far[u], far[v]+1)
		}
		color[u] = 2
	}
	for u := 0; u < n; u++ {
		if init[u] == 0 {
			continue
		}
		if color[u] == 0 {
			dfs(u)
		}
		if cyc {
			return streamReadPastUnbounded
		}
		best = max(best, init[u]+far[u])
	}
	return best
}
