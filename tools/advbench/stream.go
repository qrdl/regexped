package main

// STREAM drives: what a stub does with a stream — push the input in chunks,
// step after every push (rebasing at NEED INPUT to the keep count, as a
// caller that keeps its positions bounded does), finish, step to the end —
// through internal/streamstub, the harnesses' one copy of a stub's stream
// handling. Fn is stream-<capability>: stream-find, stream-match,
// stream-groups (a pattern's find_func / match_func / groups_func), or a set capability (stream-find,
// stream-scan_any, ...) when Config names a config with a streaming set.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	wasmtime "github.com/bytecodealliance/wasmtime-go/v48"

	"github.com/qrdl/regexped/compile"
	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
	"github.com/qrdl/regexped/internal/streamstub"
)

func isStreamFn(fn string) bool { return strings.HasPrefix(fn, "stream-") }

// streamModule is one instance as streamstub sees it: memory 0 and the
// exports, regions allocated upwards from the tables' top.
type streamModule struct {
	st   *wasmtime.Store
	inst *wasmtime.Instance
	mem  *wasmtime.Memory
	cur  int64
	grew bool
}

func (m *streamModule) Mem() []byte { return m.mem.UnsafeData(m.st) }

func (m *streamModule) Call(fn string, args ...int32) (int64, error) {
	f := m.inst.GetFunc(m.st, fn)
	if f == nil {
		return 0, fmt.Errorf("no export %q", fn)
	}
	in := make([]any, len(args))
	for i, a := range args {
		in[i] = a
	}
	r, err := f.Call(m.st, in...)
	if err != nil {
		return 0, err
	}
	if v, ok := r.(int32); ok {
		return int64(v), nil
	}
	return r.(int64), nil
}

func (m *streamModule) alloc(n int) (int32, error) {
	at := (m.cur + 7) &^ 7
	end := at + int64(n)
	if have := int64(m.mem.DataSize(m.st)); end > have {
		if _, err := m.mem.Grow(m.st, uint64((end-have+65535)/65536)); err != nil {
			return 0, err
		}
		m.grew = true
	}
	m.cur = end
	return int32(at), nil //nolint:gosec // a test region
}

// streamConfig is the config a stream row compiles: Config, or Pattern with
// the row's `streaming:` value (Stream, `true` when empty).
func streamConfig(sp spec) (config.BuildConfig, error) {
	path := sp.Config
	if path == "" {
		field := "find_func"
		switch sp.Fn {
		case "stream-match":
			field = "match_func"
		case "stream-groups":
			field = "groups_func"
		}
		st := sp.Stream
		if st == "" {
			st = "true"
		}
		dir, err := os.MkdirTemp("", "advbench")
		if err != nil {
			return config.BuildConfig{}, err
		}
		defer os.RemoveAll(dir)
		path = filepath.Join(dir, "stream.yaml")
		mode := ""
		if sp.ByteMode {
			mode = "    byte_mode: true\n"
		}
		yml := fmt.Sprintf("import_module: t\npatterns:\n  - regexp: '%s'\n    %s: f\n%s    streaming: %s\n",
			strings.ReplaceAll(sp.Pattern, "'", "''"), field, mode, st)
		if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
			return config.BuildConfig{}, err
		}
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return cfg, fmt.Errorf("load: %w", err)
	}
	withConfigMode(&cfg)
	// The drive instantiates the module with no imports: a config with
	// `output:` (or a component one) would give a module that imports the
	// host's memory.
	cfg.Output, cfg.WasmFormat = "", ""
	return cfg, nil
}

// streamExport is the export a stream row drives.
func streamExport(sp spec, cfg config.BuildConfig) (string, error) {
	if sp.Config == "" {
		return "f", nil
	}
	want := strings.TrimPrefix(sp.Fn, "stream-")
	for _, s := range cfg.Sets {
		if !s.Streaming.On || (sp.Set != "" && s.Name != sp.Set) {
			continue
		}
		for _, c := range s.Capabilities() {
			if c.Field == want {
				return c.Name, nil
			}
		}
	}
	for _, p := range cfg.Patterns {
		if p.Streaming.On && want == "find" && p.FindFunc != "" {
			return p.FindFunc, nil
		}
		if p.Streaming.On && want == "match" && p.MatchFunc != "" {
			return p.MatchFunc, nil
		}
		if p.Streaming.On && want == "groups" && p.GroupsFunc != "" {
			return p.GroupsFunc, nil
		}
	}
	return "", fmt.Errorf("no streaming %s in %s", want, sp.Config)
}

func runStreamSpec(sp spec) ([]sizeResult, string, error) {
	cfg, err := streamConfig(sp)
	if err != nil {
		return nil, "", err
	}
	w, top, sizes, err := compile.CompileFileWithSearchSizes(cfg)
	if err != nil {
		return nil, "", fmt.Errorf("compile: %w", err)
	}
	name, err := streamExport(sp, cfg)
	if err != nil {
		return nil, "", err
	}
	size := sizes[name].Stream
	if size == nil {
		return nil, "", fmt.Errorf("%s: no stream sizes", name)
	}
	if *dump != "" {
		_ = os.WriteFile(*dump, w, 0o644)
	}
	wcfg := wasmtime.NewConfig()
	wcfg.SetConsumeFuel(true)
	wcfg.SetWasmSIMD(true)
	wcfg.SetEpochInterruption(true)
	engine := wasmtime.NewEngineWithConfig(wcfg)
	mod, err := wasmtime.NewModule(engine, w)
	if err != nil {
		return nil, "", fmt.Errorf("module: %w", err)
	}
	var out []sizeResult
	for _, n := range sp.Sizes {
		input, err := genInput(sp.Gen, n)
		if err != nil {
			return nil, "", err
		}
		r, err := driveStream(engine, mod, sp, name, *size, top, input)
		if err != nil {
			return nil, "", err
		}
		r.N = len(input)
		out = append(out, r)
		if r.Err != "" {
			break
		}
	}
	return out, fmt.Sprintf("module %d bytes, tables top %d, stream state %d bytes", len(w), top, size.StateBytes), nil
}

// driveStream is one size of a stream row. Chunk is the push size (4,096 by
// default); Ahead pushes until a push takes nothing before stepping (a
// caller that pushes ahead of reading, the input buffer at its limit).
func driveStream(engine *wasmtime.Engine, mod *wasmtime.Module, sp spec, name string, size compile.StreamSize, top int64, input []byte) (sizeResult, error) {
	var r sizeResult
	store := wasmtime.NewStore(engine)
	defer store.Close()
	if err := store.SetFuel(*fuelMax); err != nil {
		return r, err
	}
	store.SetEpochDeadline(1)
	inst, err := wasmtime.NewInstance(store, mod, nil)
	if err != nil {
		return r, fmt.Errorf("instance: %w", err)
	}
	m := &streamModule{st: store, inst: inst, mem: inst.GetExport(store, "memory").Memory(), cur: pageAlign(top)}
	r.StartPages = m.mem.Size(store)
	chunk := sp.Chunk
	if chunk == 0 {
		chunk = 4096
	}
	sum := uint64(14695981039346656037)
	mix := func(v uint32) {
		for i := range 4 {
			sum ^= uint64(byte(v >> (8 * i)))
			sum *= 1099511628211
		}
	}
	before, _ := store.GetFuel()
	t0 := time.Now()
	deadline := time.AfterFunc(*timeout, func() { engine.IncrementEpoch() })
	err = func() error {
		if size.OneShot {
			s, err := streamstub.Open(m, name, size, m.alloc, streamstub.Options{})
			if err != nil {
				return err
			}
			take := func() {
				for o := s.Step(); o.Kind == streamstub.Match; o = s.Step() {
					r.Calls++
					r.Matches++
					mix(o.Value)
				}
			}
			for at := 0; at < len(input); at += chunk {
				complete, err := s.Push(input[at:min(at+chunk, len(input))])
				r.Calls++
				if err != nil {
					return err
				}
				take()
				if complete {
					break
				}
			}
			r.Calls++
			if err := s.Finish(); err != nil {
				return err
			}
			take()
			return nil
		}
		s, err := streamstub.OpenFind(m, name, size, m.alloc, streamstub.FindOptions{})
		if err != nil {
			return err
		}
		pushed := uint32(0)
		base := uint32(0)
		drain := func() error {
			for {
				o, res, err := s.Step()
				r.Calls++
				if err != nil {
					return err
				}
				switch o.Kind {
				case streamstub.Match:
					r.Matches++
					mix(res.ID)
					mix(res.Start + base)
					mix(res.End + base)
					for _, g := range res.Groups {
						if g != abi.StreamGroupNone {
							g += base
						}
						mix(g)
					}
					continue
				case streamstub.NeedInput:
					if err := s.Rebase(o.Value); err != nil {
						return err
					}
					base = pushed - o.Value
				}
				return nil
			}
		}
		rest := input
		for len(rest) > 0 {
			n, complete, err := s.Push(rest[:min(chunk, len(rest))])
			r.Calls++
			if err != nil {
				return err
			}
			if complete {
				break
			}
			rest = rest[n:]
			pushed += uint32(n) //nolint:gosec // inputs under 4 GiB
			if sp.Ahead && n > 0 {
				continue
			}
			if err := drain(); err != nil {
				return err
			}
		}
		r.Calls++
		if err := s.Finish(); err != nil {
			return err
		}
		if err := drain(); err != nil {
			return err
		}
		r.Armed = s.NotesBytes() > 0
		return nil
	}()
	deadline.Stop()
	after, _ := store.GetFuel()
	r.Fuel = before - after
	r.Wall = time.Since(t0)
	r.Sum = sum
	r.Pages = m.mem.Size(store)
	if err != nil {
		var se *streamstub.Error
		if errors.As(err, &se) {
			r.Err = fmt.Sprintf(" stream error %d (%s)", se.Code, se.Call)
		} else {
			r.Err = " ERR: " + strings.ReplaceAll(err.Error(), "\n", " | ")
		}
	}
	return r, nil
}
