package config

import (
	"fmt"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

// WasiVersion is the `wasi:` key: which WASI version a component is built for.
//
//	0.2    (also p2)  the default: today's component, every host loads it
//	0.3.0  (also p3)  every STREAMING export's resource takes its input as a
//	                  `stream<u8>`: the constructor takes the reading end and
//	                  `push` takes the chunk's length, the stub writing the
//	                  chunk straight from the caller's bytes — one copy, the
//	                  host's, into the component's buffer, where 0.2 copies it
//	                  twice. Loads only in a WASI 0.3 host with component-model
//	                  async (wasmtime: -S p3 -W component-model-async).
//
// Versions, not p2/p3 alone, so that a later 0.3.x feature can be a higher
// value; p2/p3 are accepted as the names people use. Empty is the default.
// Only a component has it: a module imports no WASI and runs under every
// version, so the key is a load error there.
type WasiVersion string

const (
	// WasiP2 is WASI 0.2, the default.
	WasiP2 WasiVersion = "0.2"
	// WasiP3 is WASI 0.3.0: stream inputs.
	WasiP3 WasiVersion = "0.3.0"
)

// wasiValues is the accepted spellings and what each means.
var wasiValues = map[string]WasiVersion{
	"0.2": WasiP2, "p2": WasiP2,
	"0.3.0": WasiP3, "p3": WasiP3,
}

// wasiValid is the message's list of the accepted values.
const wasiValid = "0.2 (the default, also p2) or 0.3.0 (also p3)"

// UnmarshalYAML implements yaml.NodeUnmarshaler. It reads the value as
// WRITTEN — `wasi: 0.2` is a float node, `0.3.0` a string — and refuses any
// other value with the token, so the error is line-numbered.
func (w *WasiVersion) UnmarshalYAML(node ast.Node) error {
	var text string
	switch n := node.(type) {
	case *ast.StringNode:
		text = n.Value
	case *ast.FloatNode, *ast.IntegerNode:
		text = n.GetToken().Value
	default:
		return &yaml.SyntaxError{Message: "wasi: want a version, " + wasiValid + ", got " + node.Type().String(),
			Token: node.GetToken()}
	}
	v, ok := wasiValues[text]
	if !ok {
		return &yaml.SyntaxError{Message: fmt.Sprintf("wasi: %q is not a WASI version regexped builds for: %s", text, wasiValid),
			Token: node.GetToken()}
	}
	*w = v
	return nil
}

// WasiP3 reports whether a component's streams take their input as a
// `stream<u8>` (wasi: 0.3.0, or p3 — a config built in code keeps the
// spelling it was given). Always false for a module.
func (c BuildConfig) WasiP3() bool { return c.Component() && wasiValues[string(c.Wasi)] == WasiP3 }

// CheckWasi refuses a `wasi:` value that is not a version regexped builds
// for. A config loaded from YAML has one already (UnmarshalYAML); compile,
// generate and check call it first, for a config built in code, where a
// value WasiP3 does not know would silently mean 0.2.
func (c BuildConfig) CheckWasi() error {
	if _, ok := wasiValues[string(c.Wasi)]; c.Wasi != "" && !ok {
		return fmt.Errorf("wasi: %q is not a WASI version regexped builds for: %s", c.Wasi, wasiValid)
	}
	return nil
}

// validateWasi refuses `wasi:` in a module config, at its line when raw (the
// file) has it, and warns when 0.3.0 changes nothing: the version changes
// only the streaming exports, so a component with none is the 0.2 one.
func validateWasi(raw []byte, cfg *BuildConfig, warnf func(string, ...any)) error {
	if cfg.Wasi == "" {
		return nil
	}
	if !cfg.Component() {
		msg := fmt.Sprintf("wasi: is a component setting (it says which WASI version the component's interface uses); a module imports no WASI and runs under every version — remove it, or set wasm_format: %s",
			formatComponent)
		if raw != nil {
			if file, err := parser.ParseBytes(raw, 0); err == nil {
				path := (&yaml.PathBuilder{}).Root().Child("wasi").Build()
				if n, err := path.FilterFile(file); err == nil && n != nil {
					return &yaml.SyntaxError{Message: msg, Token: n.GetToken()}
				}
			}
		}
		return fmt.Errorf("%s", msg)
	}
	if cfg.WasiP3() && !cfg.AnyStreaming() {
		warnf("wasi: %s changes only streaming exports, and this config has none: the component is the %s one",
			WasiP3, WasiP2)
	}
	return nil
}
