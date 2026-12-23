package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// Streaming: an entry's exports read their input in CHUNKS, pushed one after
// another, instead of as one whole input. One key on a `patterns:` entry or a
// `sets:` entry, acting only in that entry's scope:
//
//	streaming: true        # on, every setting at its default
//	streaming: {}          # the same
//	streaming:             # on, with settings
//	  max_states: 8192
//	  max_input_buffer: 64KB
//
// `false`, or no key, is off. The key takes either form the way a set's
// `patterns:` takes `all` or a list. A streaming entry's exports — a
// pattern's match_func, find_func and groups_func, every capability of a set —
// become streams INSTEAD of whole-input exports.

// StreamingConfig is the `streaming:` key. The zero value is off, and is what
// an entry without the key decodes to.
type StreamingConfig struct {
	// On is true for `true` and for a map of settings (`{}` included).
	On bool

	// MaxStates limits every streaming automaton of the entry. 0 = the
	// default (DefaultStreamMaxStates). max_dfa_states has no effect on
	// streaming.
	MaxStates Count
	// MaxInputBuffer is the most bytes a find stream may keep because a
	// match of them is not certain yet; past it the stream ends with an
	// error. Unset: no limit of its own, only max_memory — and a compile
	// error where what a stream keeps can grow without end.
	MaxInputBuffer MemorySize
}

// The settings' keys, in the order they are documented.
const (
	streamKeyMaxStates      = "max_states"
	streamKeyMaxInputBuffer = "max_input_buffer"
)

var streamKeys = []string{streamKeyMaxStates, streamKeyMaxInputBuffer}

// retiredStreamKeys are settings that no longer exist, and what to do
// instead.
var retiredStreamKeys = map[string]string{
	"unbounded_buffer":  "write max_input_buffer, the one limit on the bytes a stream keeps",
	"results_per_call":  "write batch: true on the entry, and pass the number of results per call when the stream is opened",
	"set_switch_window": "remove it, it is no longer adjustable",
}

// The defaults of the settings that have one.
const (
	// DefaultStreamMaxStates is max_states unset in byte mode;
	// DefaultStreamMaxStatesUnicode in Unicode mode, where one `\pL` alone
	// costs about 290 states.
	DefaultStreamMaxStates        = 4096
	DefaultStreamMaxStatesUnicode = 16384
	// MaxStreamStates is the most max_states may be: a streaming table
	// entry keeps the next state's number in 16 bits.
	MaxStreamStates = 1 << 16
	// MinMaxInputBuffer is the smallest max_input_buffer: one whole character
	// can need 4 bytes, and a push never takes part of a character, so with
	// room for fewer a 4-byte character is never taken and the caller is
	// stuck.
	MinMaxInputBuffer = 4
	// MaxMaxInputBuffer is the largest max_input_buffer: a wasm32 memory is
	// 4 GiB, and a stub's limit is a 32-bit size.
	MaxMaxInputBuffer = 1<<32 - 1
	// InputBufferHint is the max_input_buffer the messages suggest.
	InputBufferHint = "64KB"
)

// UnmarshalYAML implements yaml.NodeUnmarshaler: `true` / `false`, or a map
// of settings. It takes the node so that every refusal carries its token —
// a line-numbered error like every other load error. A null value never
// reaches here and leaves streaming off.
func (s *StreamingConfig) UnmarshalYAML(node ast.Node) error {
	refuse := func(n ast.Node, msg string) error {
		return &yaml.SyntaxError{Message: msg, Token: n.GetToken()}
	}
	switch n := node.(type) {
	case *ast.BoolNode:
		*s = StreamingConfig{On: n.Value}
		return nil
	case ast.MapNode:
		out := StreamingConfig{On: true}
		for it := n.MapRange(); it.Next(); {
			key, val := it.Key(), it.Value()
			name := key.GetToken().Value
			var err error
			switch name {
			case streamKeyMaxStates:
				err = out.MaxStates.UnmarshalYAML(val)
				if err == nil && int(out.MaxStates) > MaxStreamStates {
					return refuse(val, fmt.Sprintf("streaming: %s must be at most %d: a streaming table numbers its states in 16 bits",
						name, MaxStreamStates))
				}
			case streamKeyMaxInputBuffer:
				if _, ok := val.(*ast.BoolNode); ok {
					return refuse(val, fmt.Sprintf("streaming: %s takes a size, the most bytes one stream may keep, not true or false; %s is a starting value",
						name, InputBufferHint))
				}
				err = out.MaxInputBuffer.UnmarshalYAML(val)
				if err == nil && out.MaxInputBuffer.Bytes() < MinMaxInputBuffer {
					return refuse(val, fmt.Sprintf("streaming: %s must be at least %d bytes: one character can take %d, and a push never takes part of one",
						name, MinMaxInputBuffer, MinMaxInputBuffer))
				}
				if err == nil && out.MaxInputBuffer.Bytes() > MaxMaxInputBuffer {
					return refuse(val, fmt.Sprintf("streaming: %s must be at most %d bytes (4 GiB - 1): a wasm32 memory holds no more",
						name, uint64(MaxMaxInputBuffer)))
				}
			default:
				if instead := retiredStreamKeys[name]; instead != "" {
					return refuse(key, fmt.Sprintf("streaming: %s is no longer a setting: %s", name, instead))
				}
				return refuse(key, fmt.Sprintf("streaming: unknown setting %q (want %s)", name, strings.Join(streamKeys, ", ")))
			}
			if err != nil {
				return err
			}
		}
		*s = out
		return nil
	}
	return refuse(node, "streaming: want true, false, or a map of streaming settings ("+strings.Join(streamKeys, ", ")+")")
}

// MaxStatesFor is max_states for an entry in Unicode mode (unicode) or byte
// mode: the value written, else the mode's default.
func (s StreamingConfig) MaxStatesFor(unicode bool) int {
	switch {
	case s.MaxStates > 0:
		return int(s.MaxStates)
	case unicode:
		return DefaultStreamMaxStatesUnicode
	}
	return DefaultStreamMaxStates
}

// StreamsFind reports whether the pattern has a streaming find_func: a find
// stream, the shape that buffers input.
func (r PatternEntry) StreamsFind() bool { return r.Streaming.On && r.FindFunc != "" }

// StreamsGroups reports whether the pattern has a streaming groups_func: a
// find stream whose results carry the capture groups.
func (r PatternEntry) StreamsGroups() bool { return r.Streaming.On && r.GroupsFunc != "" }

// StreamsFindShape reports whether the pattern has a stream of the find shape
// (find_func or groups_func): one that buffers input.
func (r PatternEntry) StreamsFindShape() bool { return r.StreamsFind() || r.StreamsGroups() }

// StreamedExports lists the pattern's exports that are streams: match_func,
// find_func and groups_func, when the entry streams.
func (r PatternEntry) StreamedExports() []SetCapability {
	if !r.Streaming.On {
		return nil
	}
	var out []SetCapability
	if r.MatchFunc != "" {
		out = append(out, SetCapability{"match_func", r.MatchFunc})
	}
	if r.FindFunc != "" {
		out = append(out, SetCapability{"find_func", r.FindFunc})
	}
	if r.GroupsFunc != "" {
		out = append(out, SetCapability{"groups_func", r.GroupsFunc})
	}
	return out
}

// StreamedExports lists the set's exports that are streams: every capability,
// when the set streams.
func (s SetConfig) StreamedExports() []SetCapability {
	if !s.Streaming.On {
		return nil
	}
	return s.Capabilities()
}

// AnyStreaming reports whether any entry of cfg streams.
func (c BuildConfig) AnyStreaming() bool {
	for _, re := range c.Patterns {
		if re.Streaming.On {
			return true
		}
	}
	for _, s := range c.Sets {
		if s.Streaming.On {
			return true
		}
	}
	return false
}

// AnyOverlappingStream reports whether a set of c has a STREAMING overlapping
// find: only such a stream can answer the pending-starts-cap error, so only
// such a config's stubs and WIT name it (every other keeps them byte for byte).
func (c BuildConfig) AnyOverlappingStream() bool {
	for _, s := range c.Sets {
		if s.Streaming.On && s.Find != "" && s.Overlapping {
			return true
		}
	}
	return false
}

// AnyBatchStream reports whether some stream can be opened with a batch size.
func (c BuildConfig) AnyBatchStream() bool {
	for _, re := range c.Patterns {
		if re.Batch && re.Streaming.On {
			return true
		}
	}
	for _, s := range c.Sets {
		if s.Batch && s.Streaming.On {
			return true
		}
	}
	return false
}

// validateStreaming refuses the streaming settings that cannot act where they
// are written, and the combinations streaming does not support. raw is the
// file, for the line of each error; nil gives plain errors. It returns the
// first problem in config order. Runs after ValidateSets, so every set's
// member list is sound.
func validateStreaming(raw []byte, cfg *BuildConfig) error {
	// at finds the token of top[i].keys… in the file, nil when it cannot.
	at := func(top string, i int, keys []string) *token.Token {
		if raw == nil {
			return nil
		}
		file, err := parser.ParseBytes(raw, 0)
		if err != nil {
			return nil
		}
		b := (&yaml.PathBuilder{}).Root().Child(top).Index(uint(i)) //nolint:gosec // an index
		for _, k := range keys {
			b = b.Child(k)
		}
		n, err := b.Build().FilterFile(file)
		if err != nil || n == nil {
			return nil
		}
		return n.GetToken()
	}
	// fail is the error msg at top[i].keys….
	fail := func(top string, i int, msg string, keys ...string) error {
		if tok := at(top, i, keys); tok != nil {
			return &yaml.SyntaxError{Message: msg, Token: tok}
		}
		return errors.New(msg)
	}

	// The patterns each SCANNING set selects, split by whether the set
	// streams: anchor_literal acts in a set's find and scan pair (the bucket
	// literal), and not in a streaming one (a forward-only automaton).
	inPlainScan := map[int]bool{}
	inStreamScan := map[int]bool{}
	for _, sc := range cfg.Sets {
		if sc.Find == "" && sc.ScanAny == "" && sc.ScanAll == "" {
			continue
		}
		for _, m := range sc.Members(*cfg) {
			if m.Inline {
				continue
			}
			if sc.Streaming.On {
				inStreamScan[m.ID] = true
			} else {
				inPlainScan[m.ID] = true
			}
		}
	}

	for i, re := range cfg.Patterns {
		owner := "pattern " + strconv.Quote(re.DisplayName())
		st := re.Streaming
		if re.AnchorLiteral != "" && inStreamScan[i] && re.FindFunc == "" && re.GroupsFunc == "" && !inPlainScan[i] {
			return fail("patterns", i, owner+": anchor_literal cannot act: a streaming set reads every byte with one automaton, which looks for no literal; "+
				"remove anchor_literal, or turn streaming off", "anchor_literal")
		}
		if re.Batch {
			if msg := batchProblem(st.On, re.FindFunc != "" || re.GroupsFunc != "", "find_func or groups_func"); msg != "" {
				return fail("patterns", i, owner+": "+msg, "batch")
			}
		}
		if !st.On {
			continue
		}
		if re.MatchFunc == "" && re.FindFunc == "" && re.GroupsFunc == "" {
			return fail("patterns", i, owner+": streaming has nothing to stream: it declares no match_func, find_func or groups_func; "+
				"remove streaming, or add one", "streaming")
		}
		if re.FindFunc == "" && re.GroupsFunc == "" {
			if st.MaxInputBuffer.IsSet() {
				return fail("patterns", i, owner+": streaming: "+streamKeyMaxInputBuffer+" acts only on a streaming find_func or groups_func; a match_func stream reads each chunk where it is and keeps no buffer",
					"streaming", streamKeyMaxInputBuffer)
			}
		}
		for _, h := range re.Hints {
			switch h {
			case "prefer-match", "prefer-no-match":
				if re.FindFunc == "" && re.GroupsFunc == "" {
					return fail("patterns", i, fmt.Sprintf("%s: hints: %q cannot act: a match_func stream takes no hint; remove it",
						owner, h), "hints")
				}
			case "batch-find":
				return fail("patterns", i, owner+": hints: \"batch-find\" does not batch a stream; write batch: true on the entry instead",
					"hints")
			}
		}
	}

	for j, sc := range cfg.Sets {
		st := sc.Streaming
		owner := "set " + strconv.Quote(sc.Name)
		if sc.Batch {
			if msg := batchProblem(st.On, sc.Find != "", "find"); msg != "" {
				return fail("sets", j, owner+": "+msg, "batch")
			}
		}
		if !st.On {
			continue
		}
		for _, h := range sc.Hints {
			switch h {
			case "prefer-match", "prefer-no-match":
				return fail("sets", j, fmt.Sprintf("%s: hints: %q cannot act: every capability of a streaming set streams, and a stream's automaton takes no hint; remove it",
					owner, h), "hints")
			case "batch-find":
				return fail("sets", j, owner+": hints: \"batch-find\" does not batch a stream; write batch: true on the entry instead",
					"hints")
			}
		}
		if sc.Find == "" && st.MaxInputBuffer.IsSet() {
			return fail("sets", j, owner+": streaming: "+streamKeyMaxInputBuffer+" acts only on a streaming find; the set's other capabilities read each chunk where it is and keep no buffer",
				"streaming", streamKeyMaxInputBuffer)
		}
	}
	return nil
}

// batchProblem is why batch: true cannot act on an entry that streams or not
// and has an export to batch or not — the ones named want —, "" when it can.
func batchProblem(streams, has bool, want string) string {
	switch {
	case !has:
		return "batch: true has nothing to batch: it needs " + want + " on the same entry"
	case !streams:
		return "batch: true acts only on a streaming entry; for whole input write hints: [batch-find]"
	}
	return ""
}
