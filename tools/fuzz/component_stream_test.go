package fuzz

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"
	"github.com/goccy/go-yaml"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/component"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/generate"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

// STREAMS under wasm_format: component, driven through the core module's
// canonical-ABI adapters (wasmtime-go has no component API; instantiateCore
// stands in the resource builtin): every streaming export of a pattern and a
// set, the input pushed whole, one byte at a time and cut at every position,
// a find under a small max_input_buffer (partial takes), and an input that
// makes the notes grow — each against Go's answer. Every call's post-return
// is run, as a host must.

const componentStreamConfig = `
wasm_format: component
import_module: t
patterns:
  - name: a
    regexp: 'foo[0-9]+'
    match_func: am
    find_func: af
    batch: true
    streaming: {max_input_buffer: 64KB}
  - name: b
    regexp: 'a\w*z|a'
    find_func: bf
    streaming: {max_input_buffer: 64KB}
  - name: c
    regexp: '(?:ab)+'
  - name: d
    regexp: '(fo+)(?:([0-9])|x)?'
    groups_func: dg
    batch: true
    streaming: true
sets:
  - name: s
    find: sf
    scan_any: ssa
    scan_all: ssl
    match_any: sma
    match_all: sml
    patterns: [a, b, c]
    streaming: {max_input_buffer: 64KB}
  - name: s2
    find: s2f
    patterns: [a, c]
    streaming: {max_input_buffer: 8}
`

type streamHarness struct {
	*setHarness
	names map[string]generate.PatternResourceNames
	// batched: the constructors of the streams with `batch: true`, which take
	// a batch size (batch; 0: 2); groups: a groups stream's groups, group 0
	// included.
	batched map[string]bool
	batch   int32
	groups  map[string]int
	// overlap: a set's find is overlapping, so the enum has pending-starts-cap.
	overlap bool
	// pipes stand in a wasi 0.3.0 component's input streams; readers is each
	// open resource's reading end. nil under 0.2.
	pipes   *streamPipes
	readers map[int32]int32
}

// open constructs a stream resource: under wasi 0.3.0 over a new pipe's
// reading end.
func (h *streamHarness) open(n generate.PatternResourceNames) int32 {
	var args []any
	r := int32(0)
	if n.InputStream {
		r = h.pipes.open()
		args = append(args, r)
	}
	if h.batched[n.Constructor] {
		size := h.batch
		if size == 0 {
			size = 2
		}
		args = append(args, size)
	}
	handle := h.call(n.Constructor, args...)
	if !n.InputStream {
		return handle
	}
	if h.readers == nil {
		h.readers = map[int32]int32{}
	}
	h.readers[handle] = r
	return handle
}

// push calls a stream resource's push with chunk — lowered as a list under
// 0.2, written to its pipe under 0.3.0 — and answers the result area and the
// bytes the component read from the pipe during the call (−1 under 0.2).
func (h *streamHarness) push(n generate.PatternResourceNames, handle int32, chunk []byte) (int32, int) {
	if !n.InputStream {
		ptr, l := h.lower(chunk)
		return h.call(n.Push, handle, ptr, l), -1
	}
	r := h.readers[handle]
	h.pipes.write(r, chunk)
	ret := h.call(n.Push, handle, int32(len(chunk))) //nolint:gosec // short chunks
	return ret, h.pipes.cancelWrite(r)
}

// newStreamHarness builds cfgYAML as a component's core module — under
// wasi: 0.3.0 when p3, its stream inputs through the harness's pipes — and
// its harness.
func newStreamHarness(t *testing.T, cfgYAML string, p3 bool) *streamHarness {
	t.Helper()
	if p3 {
		cfgYAML = "wasi: 0.3.0\n" + cfgYAML
	}
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(cfgYAML), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.WasiP3() != p3 {
		t.Fatalf("wasi: 0.3.0 is %v, want %v", cfg.WasiP3(), p3)
	}
	core, _, err := component.Core(cfg, nil)
	if err != nil {
		t.Fatalf("component core: %v", err)
	}
	_, _, names, _, _, err := generate.ComponentArtifactsWithSets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store, inst, mem, pipes := instantiateCoreModulePipes(t, compileCore(t, core))
	return (&streamHarness{setHarness: &setHarness{t: t, store: store, inst: inst, mem: mem}, names: names, pipes: pipes}).describe(cfg)
}

// describe reads the entries of cfg a harness must know about: the batched
// constructors and the groups streams' groups.
func (h *streamHarness) describe(cfg config.BuildConfig) *streamHarness {
	h.batched, h.groups = map[string]bool{}, map[string]int{}
	for _, re := range cfg.Patterns {
		if re.GroupsFunc != "" {
			h.groups[re.GroupsFunc] = regexp.MustCompile(re.Regexp).NumSubexp() + 1
		}
		for _, fn := range []string{re.FindFunc, re.GroupsFunc} {
			if fn != "" && re.Batch {
				h.batched[h.names[fn].Constructor] = true
			}
		}
	}
	for _, set := range cfg.Sets {
		if set.Batch {
			h.batched[h.names[set.Find].Constructor] = true
		}
		h.overlap = h.overlap || set.Overlapping
	}
	return h
}

// forWasi runs f under wasi 0.2 and 0.3.0.
func forWasi(t *testing.T, f func(t *testing.T, p3 bool)) {
	for _, p3 := range []bool{false, true} {
		t.Run(map[bool]string{false: "wasi-0.2", true: "wasi-0.3.0"}[p3], func(t *testing.T) { f(t, p3) })
	}
}

// dtor drops a stream resource; under 0.3.0 its reading end must be dropped.
func (h *streamHarness) dtor(n generate.PatternResourceNames, handle int32) {
	h.call(n.Dtor, handle)
	if n.InputStream && !h.pipes.dropped[h.readers[handle]] {
		h.t.Errorf("%s: the dtor left the input stream's reading end open", n.Dtor)
	}
}

func (h *streamHarness) post(name string, ret int32) { h.call("cabi_post_"+name, ret) }

// lower allocates and copies a chunk as the canonical ABI lowers a list.
func (h *streamHarness) lower(b []byte) (int32, int32) {
	h.t.Helper()
	ptr, n := h.writeInput(string(b))
	return ptr, n
}

func (h *streamHarness) b8(addr int32) byte { return h.mem.UnsafeData(h.store)[addr] }

// findDrive pushes the chunks into a find stream, stepping after each push,
// and returns its matches as {id, start, end} (id 0 for a pattern's).
func (h *streamHarness) findDrive(res string, set bool, chunks [][]byte) ([][3]uint32, error) {
	got, capped, _, err := h.findDriveRebase(res, set, chunks, false)
	if capped {
		return nil, fmt.Errorf("next: error %d", witInputBufferCap)
	}
	return got, err
}

// The error-code cases a stream drive reads (the WIT enum's order).
const (
	witStreamFinished = 3
	witBelowFloor     = 4
	witInputBufferCap = 6
	// witPendingStartsCap: the enum has it only where a find is overlapping.
	witPendingStartsCap = 9
)

// findDriveRebase is findDrive, rebasing at every need-input when rebase is
// set (the matches are given as input offsets all the same), and stopping
// with capped when next answers the max_input_buffer cap; taken is the bytes
// the stream accepted.
func (h *streamHarness) findDriveRebase(res string, set bool, chunks [][]byte, rebase bool) (got [][3]uint32, capped bool, taken uint32, err error) {
	rows, capped, taken, err := h.driveRebase(res, set, false, chunks, rebase)
	for _, r := range rows {
		got = append(got, [3]uint32{r[0], r[1], r[2]})
	}
	return got, capped, taken, err
}

// groupsDriveRebase is findDriveRebase for a groups stream resource: each
// result its groups' starts and ends (abi.StreamGroupNone for a group that
// took no part).
func (h *streamHarness) groupsDriveRebase(res string, chunks [][]byte, rebase bool) (got [][]uint32, capped bool, taken uint32, err error) {
	return h.driveRebase(res, false, true, chunks, rebase)
}

// driveRebase drives a find, set find or (groups) groups stream resource:
// each result {id, start, end}, a groups stream's its groups' starts and ends.
func (h *streamHarness) driveRebase(res string, set, groups bool, chunks [][]byte, rebase bool) (got [][]uint32, capped bool, taken uint32, err error) {
	n := h.names[res]
	handle := h.open(n)
	// base: the input offset of stream position 0; pushed: the bytes taken.
	base, pushed := uint32(0), uint32(0)
	step := func(finished bool) error {
		for {
			ret := h.call(n.Next, handle)
			if h.b8(ret) == 1 {
				code := h.b8(ret + 4)
				h.post(n.Next, ret)
				if code == witInputBufferCap || h.overlap && code == witPendingStartsCap {
					capped = true
				}
				return fmt.Errorf("next: error %d", code)
			}
			kind := h.b8(ret + 4)
			ptr, cnt := int32(h.u32(ret+8)), int32(h.u32(ret+12))
			switch kind {
			case 0:
				per := int32(h.groups[res]) //nolint:gosec // a few groups
				if groups && (cnt == 0 || cnt%per != 0) {
					return fmt.Errorf("%d groups in the results' list, a match has %d", cnt, per)
				}
				for i := int32(0); i < cnt; i++ {
					switch {
					case groups:
						// One flat list: every match's groups in turn.
						if i%per == 0 {
							got = append(got, nil)
						}
						row := &got[len(got)-1]
						at := ptr + 12*i
						if h.b8(at) == 0 {
							*row = append(*row, abi.StreamGroupNone, abi.StreamGroupNone)
							continue
						}
						*row = append(*row, h.u32(at+4)+base, h.u32(at+8)+base)
					case set:
						at := ptr + 12*i
						got = append(got, []uint32{h.u32(at), h.u32(at+4) + base, h.u32(at+8) + base})
					default:
						at := ptr + 8*i
						got = append(got, []uint32{0, h.u32(at) + base, h.u32(at+4) + base})
					}
				}
				h.post(n.Next, ret)
				continue
			case 1:
				keep := h.u32(ret + 8)
				h.post(n.Next, ret)
				if finished {
					return fmt.Errorf("need-input after finish")
				}
				if keep > pushed {
					return fmt.Errorf("need-input keeps %d of %d bytes pushed", keep, pushed)
				}
				if rebase {
					r := h.call(n.Rebase, handle, int32(keep)) //nolint:gosec // inputs under 2 GiB
					if h.b8(r) == 1 {
						return fmt.Errorf("rebase(%d): error %d", keep, h.b8(r+1))
					}
					h.post(n.Rebase, r)
					base = pushed - keep
				}
				return nil
			}
			h.post(n.Next, ret)
			return nil
		}
	}
	for _, ch := range chunks {
		rest := ch
		for stuck := 0; ; {
			ret, read := h.push(n, handle, rest)
			if h.b8(ret) == 1 {
				return nil, false, pushed, fmt.Errorf("push: error %d", h.b8(ret+4))
			}
			complete := h.b8(ret+4) == 1
			took := int(h.u32(ret + 8))
			h.post(n.Push, ret)
			if complete {
				if read > 0 {
					return nil, false, pushed, fmt.Errorf("a push answering complete read %d bytes of its stream", read)
				}
				break
			}
			if read >= 0 && read != took {
				return nil, false, pushed, fmt.Errorf("push read %d bytes of its stream and answered taken(%d)", read, took)
			}
			rest = rest[took:]
			pushed += uint32(took) //nolint:gosec // inputs under 4 GiB
			if err := step(false); err != nil {
				return got, capped, pushed, err
			}
			if len(rest) == 0 {
				break
			}
			if took == 0 {
				if stuck++; stuck > 2 {
					return nil, false, pushed, fmt.Errorf("no byte taken with %d left", len(rest))
				}
			}
		}
	}
	ret := h.call(n.Finish, handle)
	if h.b8(ret) == 1 {
		return nil, false, pushed, fmt.Errorf("finish: error %d", h.b8(ret+1))
	}
	h.post(n.Finish, ret)
	if err := step(true); err != nil {
		return got, capped, pushed, err
	}
	// A push after finish: stream-finished, nothing read of the stream.
	ret, read := h.push(n, handle, []byte("x"))
	if h.b8(ret) != 1 || h.b8(ret+4) != witStreamFinished {
		return nil, false, pushed, fmt.Errorf("push after finish: %d %d", h.b8(ret), h.b8(ret+4))
	}
	if read > 0 {
		return nil, false, pushed, fmt.Errorf("a push after finish read %d bytes of its stream", read)
	}
	h.post(n.Push, ret)
	h.dtor(n, handle)
	return got, false, pushed, nil
}

// prefixDrive pushes the chunks into a match_prefix stream and returns its
// answer as an input offset (-1: none). With r, it rebases at random
// need-inputs: below the keep count it must answer below-floor, at or above
// it the answer moves with the origin, which prefixDrive undoes.
func (h *streamHarness) prefixDrive(res string, chunks [][]byte, r *rand.Rand) (int64, error) {
	n := h.names[res]
	handle := h.open(n)
	var got []int64
	pushed, origin := int64(0), int64(0)
	// decided: a push answered matched. A later push answers without
	// reading its stream (a decided stream takes nothing).
	decided := false
	for _, ch := range chunks {
		ret, read := h.push(n, handle, ch)
		if h.b8(ret) == 1 {
			return 0, fmt.Errorf("push: error %d", h.b8(ret+4))
		}
		kind, v := h.b8(ret+4), h.u32(ret+8)
		// A push to a stream decided before it reads nothing: after matched,
		// or answering complete (a stream may be decided at open, which the
		// drive cannot tell: complete reads nothing or the whole chunk).
		want := len(ch)
		if decided || (kind == 2 && read == 0) {
			want = 0
		}
		if read >= 0 && read != want {
			return 0, fmt.Errorf("push read %d bytes of its stream, of %d (decided before: %v)", read, len(ch), decided)
		}
		h.post(n.Push, ret)
		pushed += int64(len(ch))
		if kind == 1 { // matched
			got = append(got, int64(v)+origin)
			decided = true
		}
		if kind == 2 { // complete
			break
		}
		if kind != 0 || r == nil || r.Intn(2) == 0 {
			continue
		}
		// need-input(keep): rebase's floor.
		if v > uint32(pushed) { //nolint:gosec // inputs under 4 GiB
			return 0, fmt.Errorf("keep count %d over the %d bytes pushed", v, pushed)
		}
		if v > 0 {
			rr := h.call(n.Rebase, handle, int32(v-1)) //nolint:gosec // inputs under 2 GiB
			if h.b8(rr) != 1 || h.b8(rr+1) != witBelowFloor {
				return 0, fmt.Errorf("rebase(%d) under the keep count %d: %d %d", v-1, v, h.b8(rr), h.b8(rr+1))
			}
			h.post(n.Rebase, rr)
		}
		y := v + uint32(r.Intn(3))               //nolint:gosec // small
		rr := h.call(n.Rebase, handle, int32(y)) //nolint:gosec // inputs under 2 GiB
		if h.b8(rr) == 1 {
			return 0, fmt.Errorf("rebase(%d) at the keep count %d: error %d", y, v, h.b8(rr+1))
		}
		h.post(n.Rebase, rr)
		origin = pushed - int64(y)
	}
	ret := h.call(n.Finish, handle)
	if h.b8(ret) == 1 {
		return 0, fmt.Errorf("finish: error %d", h.b8(ret+4))
	}
	if h.b8(ret+4) == 1 {
		got = append(got, int64(h.u32(ret+8))+origin)
	}
	h.post(n.Finish, ret)
	h.dtor(n, handle)
	switch len(got) {
	case 0:
		return -1, nil
	case 1:
		return got[0], nil
	}
	return 0, fmt.Errorf("%d answers %v", len(got), got)
}

// oneShotDrive pushes the chunks into a one-shot stream: the ids (or
// match_func's end) its pushes and finish answered.
func (h *streamHarness) oneShotDrive(res, field string, chunks [][]byte) ([]uint32, error) {
	n := h.names[res]
	handle := h.open(n)
	var got []uint32
	small := field == "match_func" || field == "match_any"
	for _, ch := range chunks {
		ret, read := h.push(n, handle, ch)
		if h.b8(ret) == 1 {
			return nil, fmt.Errorf("push: error")
		}
		var complete bool
		switch {
		case small:
			complete = h.b8(ret+1) == 1
		case field == "scan_any":
			if h.b8(ret+4) == 1 {
				got = append(got, h.u32(ret+8))
			}
			complete = h.b8(ret+12) == 1
		default:
			p, c := int32(h.u32(ret+4)), int32(h.u32(ret+8))
			for i := int32(0); i < c; i++ {
				got = append(got, h.u32(p+4*i))
			}
			complete = h.b8(ret+12) == 1
		}
		// A push to a stream decided before it (complete: possibly at open,
		// which the drive cannot tell) reads nothing; any other reads it all.
		if read >= 0 && read != len(ch) && !(complete && read == 0) {
			return nil, fmt.Errorf("push read %d bytes of its stream, of %d", read, len(ch))
		}
		h.post(n.Push, ret)
		if complete {
			break
		}
	}
	ret := h.call(n.Finish, handle)
	if h.b8(ret) == 1 {
		return nil, fmt.Errorf("finish: error")
	}
	if field == "scan_all" || field == "match_all" {
		p, c := int32(h.u32(ret+4)), int32(h.u32(ret+8))
		for i := int32(0); i < c; i++ {
			got = append(got, h.u32(p+4*i))
		}
	} else if h.b8(ret+4) == 1 {
		got = append(got, h.u32(ret+8))
	}
	h.post(n.Finish, ret)
	ret = h.call(n.Finish, handle)
	if h.b8(ret) != 1 || h.b8(ret+4) != 3 {
		return nil, fmt.Errorf("finish after finish: %d %d", h.b8(ret), h.b8(ret+4))
	}
	h.post(n.Finish, ret)
	h.dtor(n, handle)
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	return got, nil
}

func chunkings(in []byte) [][][]byte {
	out := [][][]byte{{in}}
	var one [][]byte
	for i := range in {
		one = append(one, in[i:i+1])
	}
	out = append(out, one)
	for c := 1; c < len(in) && c < 40; c++ {
		out = append(out, [][]byte{in[:c], in[c:]})
	}
	return out
}

func TestComponentStreams(t *testing.T) {
	forWasi(t, func(t *testing.T, p3 bool) {
		runComponentStreams(t, componentStreamConfig, []string{`foo[0-9]+`, `a\w*z|a`, `(?:ab)+`},
			[]string{"", "foo1", "foo1 foo22 x", "aaaaz ab abab foo7", "abab", strings.Repeat("a", 600) + "z" + strings.Repeat("a", 300)}, p3)
	})
}

// The same in Unicode mode, over multi-byte characters (valid UTF-8: Go is
// the oracle).
func TestComponentStreamsUnicode(t *testing.T) {
	cfg := strings.NewReplacer("'foo[0-9]+'", "'\\p{Cyrillic}+[0-9]'", "'a\\w*z|a'", "'ж[^,]*,|ж'", "'(?:ab)+'", "'(?:日本)+'",
		"patterns: [a, b, c]", "patterns: [a, b, c]\n    unicode: true", "patterns: [a, c]", "patterns: [a, c]\n    unicode: true", "max_input_buffer: 8", "max_input_buffer: 16").Replace(componentStreamConfig)
	cfg = strings.ReplaceAll(cfg, "    regexp:", "    unicode: true\n    regexp:")
	forWasi(t, func(t *testing.T, p3 bool) {
		runComponentStreams(t, cfg, []string{`\p{Cyrillic}+[0-9]`, `ж[^,]*,|ж`, `(?:日本)+`},
			[]string{"", "имя7", "жжж, имя1 日本日本 ж", "日本語,ж日本", strings.Repeat("ж", 300) + "," + strings.Repeat("ж", 100)}, p3)
	})
}

func runComponentStreams(t *testing.T, cfgYAML string, patterns, inputs []string, p3 bool) {
	t.Helper()
	h := newStreamHarness(t, cfgYAML, p3)
	var pats []*regexp.Regexp
	for _, p := range patterns {
		pats = append(pats, regexp.MustCompile(p))
	}
	whole := func(i int) *regexp.Regexp { return regexp.MustCompile(`\A(?:` + pats[i].String() + `)\z`) }
	for _, in := range inputs {
		b := []byte(in)
		spans := func(i int, id uint32) [][3]uint32 {
			var out [][3]uint32
			for _, m := range pats[i].FindAllStringIndex(in, -1) {
				out = append(out, [3]uint32{id, uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
			}
			return out
		}
		var scan, anchored []uint32
		for i := range pats {
			if pats[i].MatchString(in) {
				scan = append(scan, uint32(i)) //nolint:gosec // an id
			}
			if whole(i).MatchString(in) {
				anchored = append(anchored, uint32(i)) //nolint:gosec // an id
			}
		}
		sortMatches := func(m [][3]uint32) [][3]uint32 {
			out := slices.Clone(m)
			sort.Slice(out, func(i, j int) bool {
				if out[i][0] != out[j][0] {
					return out[i][0] < out[j][0]
				}
				return out[i][1] < out[j][1]
			})
			return out
		}
		chs := chunkings(b)
		if len(in) > 100 {
			chs = chs[:2]
		}
		for k, ch := range chs {
			for _, c := range []struct {
				res  string
				set  bool
				want [][3]uint32
			}{
				{"af", false, spans(0, 0)},
				{"bf", false, spans(1, 0)},
				{"sf", true, append(append(spans(0, 0), spans(1, 1)...), spans(2, 2)...)},
				{"s2f", true, append(spans(0, 0), spans(2, 2)...)},
			} {
				got, err := h.findDrive(c.res, c.set, ch)
				if err != nil {
					t.Fatalf("%s over %.20q chunking %d: %v", c.res, in, k, err)
				}
				if !slices.Equal(sortMatches(got), sortMatches(c.want)) {
					t.Errorf("%s over %.20q chunking %d: %v, want %v", c.res, in, k, got, c.want)
				}
			}
			var end []uint32
			if whole(0).MatchString(in) {
				end = []uint32{uint32(len(in))} //nolint:gosec // short inputs
			}
			for _, c := range []struct {
				res, field string
				want       []uint32
				any        bool
			}{
				{"am", "match_func", end, false},
				{"ssa", "scan_any", scan, true},
				{"ssl", "scan_all", scan, false},
				{"sma", "match_any", anchored, true},
				{"sml", "match_all", anchored, false},
			} {
				got, err := h.oneShotDrive(c.res, c.field, ch)
				switch {
				case err != nil:
					t.Fatalf("%s over %.20q chunking %d: %v", c.res, in, k, err)
				case c.any && (len(got) > 1 || (len(got) == 1) != (len(c.want) > 0) || len(got) == 1 && !slices.Contains(c.want, got[0])):
					t.Errorf("%s over %.20q chunking %d: %v, want one of %v", c.res, in, k, got, c.want)
				case !c.any && !slices.Equal(got, c.want):
					t.Errorf("%s over %.20q chunking %d: %v, want %v", c.res, in, k, got, c.want)
				}
			}
		}
	}
	// The groups stream (pattern d) over every input and chunking, rebased
	// and not, against Go's FindAllSubmatchIndex.
	dre := regexp.MustCompile(`(fo+)(?:([0-9])|x)?`)
	for _, in := range inputs {
		var want [][]uint32
		for _, m := range dre.FindAllStringSubmatchIndex(in, -1) {
			row := make([]uint32, len(m))
			for i, v := range m {
				row[i] = abi.StreamGroupNone
				if v >= 0 {
					row[i] = uint32(v) //nolint:gosec // short inputs
				}
			}
			want = append(want, row)
		}
		for k, ch := range chunkings([]byte(in)) {
			for _, rebase := range []bool{false, true} {
				got, _, _, err := h.groupsDriveRebase("dg", ch, rebase)
				if err != nil {
					t.Fatalf("dg over %.20q chunking %d rebase %v: %v", in, k, rebase, err)
				}
				if !slices.EqualFunc(got, want, slices.Equal) {
					t.Errorf("dg over %.20q chunking %d rebase %v: %v, want %v", in, k, rebase, got, want)
				}
			}
		}
	}
	_ = binary.LittleEndian
}

// A scan_all stream that one push completes: finish answers an empty list and
// writes no id at it. It wrote the completing push's ids there — past the end
// of a list allocated for none, over the allocator's next block.
func TestComponentStreamAllFinishAfterComplete(t *testing.T) {
	forWasi(t, testComponentStreamAllFinishAfterComplete)
}

func testComponentStreamAllFinishAfterComplete(t *testing.T, p3 bool) {
	h := newStreamHarness(t, componentStreamConfig, p3)
	n := h.names["ssl"]
	handle := h.open(n)
	ret, _ := h.push(n, handle, []byte("ab foo1 a x"))
	if h.b8(ret) != 0 || h.b8(ret+12) != 1 || h.u32(ret+8) != 3 {
		t.Fatalf("push: %v, want 3 ids and complete", h.mem.UnsafeData(h.store)[ret:ret+16])
	}
	h.post(n.Push, ret)
	ret = h.call(n.Finish, handle)
	if h.b8(ret) != 0 || h.u32(ret+8) != 0 {
		t.Fatalf("finish: %v, want an empty list", h.mem.UnsafeData(h.store)[ret:ret+12])
	}
	p := int32(h.u32(ret + 4))
	if h.u32(p) == 0 && h.u32(p+4) == 1 && h.u32(p+8) == 2 {
		t.Errorf("finish wrote the ids 0, 1, 2 at its empty list %d", p)
	}
	h.post(n.Finish, ret)
	h.dtor(n, handle)
}

// A one-shot stream's push after finish answers err(stream-finished) — an
// even module code (−12): the adapter's error test once and-ed st with a
// boolean, tested st's low bit only, and answered ok with the chunk dropped.
// Every one-shot shape: match_func, a match_prefix match_func, scan_any,
// scan_all, match_any, match_all.
func TestComponentStreamPushAfterFinish(t *testing.T) {
	cfgYAML := strings.Replace(componentStreamConfig, "sets:\n", `  - name: p
    regexp: 'foo[0-9]+'
    match_func: pm
    match_prefix: true
    streaming: true
sets:
`, 1)
	forWasi(t, func(t *testing.T, p3 bool) {
		testComponentStreamPushAfterFinish(t, cfgYAML, p3)
	})
}

func testComponentStreamPushAfterFinish(t *testing.T, cfgYAML string, p3 bool) {
	h := newStreamHarness(t, cfgYAML, p3)
	for _, c := range []struct {
		fn  string
		off int32 // the error payload's offset
	}{{"am", 1}, {"pm", 4}, {"ssa", 4}, {"ssl", 4}, {"sma", 1}, {"sml", 4}} {
		n, ok := h.names[c.fn]
		if !ok {
			t.Fatalf("%s: no resource", c.fn)
		}
		handle := h.open(n)
		ret := h.call(n.Finish, handle)
		if h.b8(ret) != 0 {
			t.Fatalf("%s finish: error %d", c.fn, h.b8(ret+4))
		}
		h.post(n.Finish, ret)
		ret, read := h.push(n, handle, []byte("foo1"))
		if h.b8(ret) != 1 || h.b8(ret+c.off) != 3 {
			t.Errorf("%s push after finish: %v, want err(stream-finished)", c.fn, h.mem.UnsafeData(h.store)[ret:ret+16])
		}
		if read > 0 {
			t.Errorf("%s push after finish read %d bytes of its stream", c.fn, read)
		}
		h.post(n.Push, ret)
		h.dtor(n, handle)
	}
}

// Under wasi: 0.3.0 a push after the writer of the stream's input was
// dropped answers err(input-closed), nothing taken — the first one learns
// it from its read, every later one without reading (a host traps on a read
// after it answered DROPPED; the harness's pipes fail the test). Every
// streaming resource: the find streams (a pattern's, a groups stream, a
// set's) and every one-shot shape. A push of an empty chunk asks for nothing
// and is not refused, nor is a push to a decided stream: it answers
// complete, checked first.
func TestComponentStreamInputClosed(t *testing.T) {
	cfgYAML := strings.Replace(componentStreamConfig, "sets:\n", `  - name: p
    regexp: 'foo[0-9]+'
    match_func: pm
    match_prefix: true
    streaming: true
sets:
`, 1)
	h := newStreamHarness(t, cfgYAML, true)
	for _, c := range []struct {
		fn  string
		off int32 // the error payload's offset
	}{{"af", 4}, {"dg", 4}, {"sf", 4}, {"am", 1}, {"pm", 4}, {"ssa", 4}, {"ssl", 4}, {"sma", 1}, {"sml", 4}} {
		n, ok := h.names[c.fn]
		if !ok {
			t.Fatalf("%s: no resource", c.fn)
		}
		if n.InputClosedCode == 0 {
			t.Fatalf("%s: no input-closed code", c.fn)
		}
		handle := h.open(n)
		// "fo" leaves every stream undecided: a decided one answers its
		// answer (complete) before it looks at the writer.
		ret, read := h.push(n, handle, []byte("fo"))
		if h.b8(ret) != 0 || read != 2 {
			t.Fatalf("%s push: %v, read %d", c.fn, h.mem.UnsafeData(h.store)[ret:ret+16], read)
		}
		h.post(n.Push, ret)
		h.pipes.closeWrite(h.readers[handle])
		for i := range 3 {
			ret = h.call(n.Push, handle, 4)
			if h.b8(ret) != 1 || uint32(h.b8(ret+c.off)) != n.InputClosedCode {
				t.Errorf("%s push %d after the writer was dropped: %v, want err(input-closed) = %d",
					c.fn, i, h.mem.UnsafeData(h.store)[ret:ret+16], n.InputClosedCode)
			}
			h.post(n.Push, ret)
		}
		ret = h.call(n.Push, handle, 0)
		if h.b8(ret) != 0 {
			t.Errorf("%s an empty push after the writer was dropped: %v, want ok", c.fn, h.mem.UnsafeData(h.store)[ret:ret+16])
		}
		h.post(n.Push, ret)
		h.dtor(n, handle)
	}
}

// Under wasi: 0.3.0 a find stream's push reads at most abi.StreamPieceBytes
// of its stream whatever its len says (a larger read traps a host: the
// harness's pipes fail the test): len = 2^28 over a 6-byte write takes the 6.
func TestComponentStreamFindPushHugeLen(t *testing.T) {
	h := newStreamHarness(t, componentStreamConfig, true)
	for _, fn := range []string{"af", "dg", "sf"} {
		n := h.names[fn]
		handle := h.open(n)
		r := h.readers[handle]
		h.pipes.write(r, []byte("x foo1"))
		ret := h.call(n.Push, handle, 1<<28)
		read := h.pipes.cancelWrite(r)
		if h.b8(ret) != 0 || h.b8(ret+4) != 0 || h.u32(ret+8) != 6 || read != 6 {
			t.Errorf("%s push(2^28) over 6 bytes: %v, read %d; want taken(6)", fn, h.mem.UnsafeData(h.store)[ret:ret+12], read)
		}
		h.post(n.Push, ret)
		h.dtor(n, handle)
	}
}

// Under max_memory a find stream's push that cannot grow its input buffer
// answers out-of-memory with nothing taken, and a smaller push afterwards is
// taken (D10 (b)); the stream is not dead.
func TestComponentStreamOutOfMemory(t *testing.T) {
	forWasi(t, testComponentStreamOutOfMemory)
}

func testComponentStreamOutOfMemory(t *testing.T, p3 bool) {
	h := newStreamHarness(t, "max_memory: 1500KB\n"+strings.ReplaceAll(componentStreamConfig, "64KB", "10MB"), p3)
	n := h.names["af"]
	handle := h.open(n)
	// Under 0.2 the chunk is lowered into the component's memory beside the
	// input buffer it is copied to; under 0.3.0 it is read straight into that
	// buffer, so 900 KB fits and the chunk must be larger to overflow.
	size := 900 << 10
	if p3 {
		size = 1400 << 10
	}
	big := []byte(strings.Repeat("x", size))
	ret, read := h.push(n, handle, big)
	if h.b8(ret) != 1 || h.b8(ret+4) != 0 {
		t.Fatalf("a push past max_memory: %v", h.mem.UnsafeData(h.store)[ret:ret+12])
	}
	if read > 0 {
		t.Errorf("a push answering out-of-memory read %d bytes of its stream", read)
	}
	h.post(n.Push, ret)
	ret, _ = h.push(n, handle, []byte("foo12 "))
	if h.b8(ret) != 0 || h.b8(ret+4) != 0 || h.u32(ret+8) != 6 {
		t.Fatalf("the push after it: %v", h.mem.UnsafeData(h.store)[ret:ret+12])
	}
	h.post(n.Push, ret)
	ret = h.call(n.Next, handle)
	if h.b8(ret) != 0 || h.b8(ret+4) != 0 || h.u32(ret+12) != 1 {
		t.Fatalf("next: %v", h.mem.UnsafeData(h.store)[ret:ret+16])
	}
	h.post(n.Next, ret)
	h.dtor(n, handle)
}

// TestUnicodeModeOutputKindsStreams is TestUnicodeModeOutputKinds for
// streams: one Unicode-mode config's find and match_func streams through a
// standalone module, an EMBEDDED one (its stream regions in the host's
// memory) and a component's resources, over 1- to 4-byte characters and
// invalid UTF-8, whole and one byte at a time. The three answer alike, and as
// Go does over the patterns without U+FFFD.
func TestUnicodeModeOutputKindsStreams(t *testing.T) {
	const cfgYAML = `
import_module: t
patterns:
  - name: a
    regexp: '\p{Cyrillic}+[0-9]'
    unicode: true
    match_func: am
    find_func: af
    streaming: {max_input_buffer: 64KB}
  - name: b
    regexp: 'ж[^,]*,|ж'
    unicode: true
    find_func: bf
    streaming: {max_input_buffer: 64KB}
`
	var cfg config.BuildConfig
	if err := yaml.Unmarshal([]byte(cfgYAML), &cfg); err != nil {
		t.Fatal(err)
	}
	inputs := append(characterRunInputs(), "", "имя7", "жжж, имя1 日本 ж", "ж\xffж,ж\xe2\x82,", "Straße 42, ж日本語,\xe2\x82,")
	engine, _ := sharedEngine()

	// drive runs every stream over in, in chunks, through m.
	type answers struct {
		finds map[string][][3]uint32
		match []uint32
	}
	drive := func(t *testing.T, m *streamFuelModule, sizes map[string]compile.SearchSize, chunks [][]byte) answers {
		t.Helper()
		a := answers{finds: map[string][][3]uint32{}}
		for _, f := range []string{"af", "bf"} {
			s, err := streamstub.OpenFind(m, f, *sizes[f].Stream, m.alloc, streamstub.FindOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var got [][3]uint32
			drain := func() {
				for {
					o, r, err := s.Step()
					if err != nil {
						t.Fatal(err)
					}
					if o.Kind != streamstub.Match {
						return
					}
					got = append(got, [3]uint32{0, r.Start, r.End})
				}
			}
			for _, ch := range chunks {
				for len(ch) > 0 {
					n, complete, err := s.Push(ch)
					if err != nil {
						t.Fatal(err)
					}
					if complete {
						break
					}
					ch = ch[n:]
					drain()
				}
			}
			if err := s.Finish(); err != nil {
				t.Fatal(err)
			}
			drain()
			a.finds[f] = got
		}
		s, err := streamstub.Open(m, "am", *sizes["am"].Stream, m.alloc, streamstub.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range chunks {
			if complete, err := s.Push(ch); err != nil || complete {
				if err != nil {
					t.Fatal(err)
				}
				break
			}
		}
		if err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		for o := s.Step(); o.Kind == streamstub.Match; o = s.Step() {
			a.match = append(a.match, o.Value)
		}
		return a
	}

	sw, stop, sizes, err := compile.CompileWithSearchSizes(cfg.Patterns, pathsTableBase, true, 0, compile.CompileOptions{})
	if err != nil {
		t.Fatalf("compile standalone: %v", err)
	}
	ew, _, _, err := compile.CompileWithSearchSizes(cfg.Patterns, 0, false, 0, compile.CompileOptions{})
	if err != nil {
		t.Fatalf("compile embedded: %v", err)
	}
	smod, err := wasmtime.NewModule(engine, sw)
	if err != nil {
		t.Fatal(err)
	}
	defer smod.Close()
	emod, err := wasmtime.NewModule(engine, ew)
	if err != nil {
		t.Fatal(err)
	}
	defer emod.Close()
	core, _, err := component.Core(func() config.BuildConfig { c := cfg; c.WasmFormat = "component"; return c }(), nil)
	if err != nil {
		t.Fatalf("component core: %v", err)
	}
	comp := cfg
	comp.WasmFormat = "component"
	_, _, names, _, _, err := generate.ComponentArtifactsWithSets(comp)
	if err != nil {
		t.Fatal(err)
	}
	cStore, cInst, cMem := instantiateCore(t, core)
	h := &streamHarness{setHarness: &setHarness{t: t, store: cStore, inst: cInst, mem: cMem}, names: names}

	oracle := map[string]*regexp.Regexp{}
	for _, e := range cfg.Patterns {
		if e.FindFunc != "" {
			oracle[e.FindFunc] = regexp.MustCompile(noReplacement(t, e.Regexp))
		}
	}
	whole := regexp.MustCompile(`\A(?:` + noReplacement(t, cfg.Patterns[0].Regexp) + `)\z`)
	for _, in := range inputs {
		b := []byte(in)
		var ones [][]byte
		for i := range b {
			ones = append(ones, b[i:i+1])
		}
		for k, chunks := range [][][]byte{{b}, ones} {
			st := wasmtime.NewStore(engine)
			st.SetEpochDeadline(1 << 40)
			si, err := wasmtime.NewInstance(st, smod, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := drive(t, &streamFuelModule{st: st, inst: si, mem: si.GetExport(st, "memory").Memory(), cur: int32((stop + 65535) &^ 65535)}, sizes, chunks) //nolint:gosec // a table top
			st.Close()

			est := wasmtime.NewStore(engine)
			est.SetEpochDeadline(1 << 40)
			mt, err := wasmtime.NewMemoryType(1, false, 0, false)
			if err != nil {
				t.Fatal(err)
			}
			host, err := wasmtime.NewMemory(est, mt)
			if err != nil {
				t.Fatal(err)
			}
			ei, err := wasmtime.NewInstance(est, emod, []wasmtime.AsExtern{host})
			if err != nil {
				t.Fatalf("instantiate embedded: %v", err)
			}
			emb := drive(t, &streamFuelModule{st: est, inst: ei, mem: host, cur: 64}, sizes, chunks)
			est.Close()

			cmp := answers{finds: map[string][][3]uint32{}}
			for _, f := range []string{"af", "bf"} {
				got, err := h.findDrive(f, false, chunks)
				if err != nil {
					t.Fatalf("component %s over %q: %v", f, in, err)
				}
				cmp.finds[f] = got
			}
			if cmp.match, err = h.oneShotDrive("am", "match_func", chunks); err != nil {
				t.Fatalf("component am over %q: %v", in, err)
			}
			for kind, got := range map[string]answers{"embedded": emb, "component": cmp} {
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s over %q chunking %d answers %v, the standalone module %v", kind, in, k, got, want)
				}
			}
			for f, re := range oracle {
				var goAll [][3]uint32
				for _, m := range re.FindAllStringIndex(in, -1) {
					goAll = append(goAll, [3]uint32{0, uint32(m[0]), uint32(m[1])}) //nolint:gosec // short inputs
				}
				if fmt.Sprint(want.finds[f]) != fmt.Sprint(goAll) {
					t.Errorf("%s over %q chunking %d: %v, Go without U+FFFD %v", f, in, k, want.finds[f], goAll)
				}
			}
			var end []uint32
			if whole.MatchString(in) {
				end = []uint32{uint32(len(in))} //nolint:gosec // short inputs
			}
			if fmt.Sprint(want.match) != fmt.Sprint(end) {
				t.Errorf("am over %q chunking %d: %v, Go without U+FFFD %v", in, k, want.match, end)
			}
		}
	}
}
