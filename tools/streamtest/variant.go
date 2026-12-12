package main

// The two configs each measured entry is compiled from: the user's file with
// `streaming:` removed from every entry (the whole-input exports), and the
// same file with `streaming:` on for ONE entry (its streams).
//
// The change is made in the YAML and the result is read by config.LoadConfig,
// the loader `regexped compile` uses, so a variant is exactly the config a
// user would have after editing that one key — with every load error that
// edit would give (a hint that cannot act on a stream, an overlapping set).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/goccy/go-yaml"
	"github.com/qrdl/regexped/config"
)

// entryRef names one entry of the config: an element of `patterns:` or of
// `sets:`.
type entryRef struct {
	list string // "patterns" or "sets"
	idx  int
}

const streamingKey = "streaming"

// variantYAML is raw with `streaming:` removed from every entry, except only:
// that one keeps the settings it has, or gets `streaming: true` when it has
// none (or has `false`). only == nil removes it everywhere.
func variantYAML(raw []byte, only *entryRef) ([]byte, error) {
	var tree yaml.MapSlice
	if err := yaml.UnmarshalWithOptions(raw, &tree, yaml.UseOrderedMap()); err != nil {
		return nil, err
	}
	for k, item := range tree {
		list, _ := item.Key.(string)
		if list != "patterns" && list != "sets" {
			continue
		}
		entries, ok := item.Value.([]interface{})
		if !ok {
			continue
		}
		for i, e := range entries {
			m, ok := e.(yaml.MapSlice)
			if !ok {
				continue
			}
			on := only != nil && only.list == list && only.idx == i
			at := slices.IndexFunc(m, func(it yaml.MapItem) bool { return it.Key == streamingKey })
			switch {
			case !on && at >= 0:
				m = slices.Delete(m, at, at+1)
			case on && at < 0:
				m = append(m, yaml.MapItem{Key: streamingKey, Value: true})
			case on:
				if v, isBool := m[at].Value.(bool); m[at].Value == nil || (isBool && !v) {
					m[at].Value = true
				}
			}
			entries[i] = m
		}
		tree[k].Value = entries
	}
	return yaml.Marshal(tree)
}

// loadVariant loads the variant of the config at path (variantYAML) through
// config.LoadConfig. The variant is written beside the config, so every
// relative path in it means what it means in the user's file; it is removed
// before loadVariant returns.
func loadVariant(path string, raw []byte, only *entryRef) (config.BuildConfig, error) {
	out, err := variantYAML(raw, only)
	if err != nil {
		return config.BuildConfig{}, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".streamtest-*.yaml")
	if err != nil {
		if f, err = os.CreateTemp("", "streamtest-*.yaml"); err != nil {
			return config.BuildConfig{}, err
		}
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(out); err != nil {
		f.Close()
		return config.BuildConfig{}, err
	}
	if err := f.Close(); err != nil {
		return config.BuildConfig{}, err
	}
	return config.LoadConfig(f.Name())
}

// sameRegexps checks that a variant kept every regexp, name and export of the
// user's config: the YAML is decoded and encoded again to make a variant, and
// a regexp that did not survive that would be measured as another regexp.
func sameRegexps(user, variant config.BuildConfig) error {
	if len(user.Patterns) != len(variant.Patterns) || len(user.Sets) != len(variant.Sets) {
		return errors.New("the rewritten config has a different number of entries")
	}
	for i, p := range user.Patterns {
		v := variant.Patterns[i]
		if p.Regexp != v.Regexp || p.Name != v.Name || p.MatchFunc != v.MatchFunc || p.FindFunc != v.FindFunc || p.GroupsFunc != v.GroupsFunc {
			return fmt.Errorf("pattern %q changed when the config was rewritten", p.DisplayName())
		}
	}
	for j, s := range user.Sets {
		v := variant.Sets[j]
		if s.Name != v.Name || !slices.Equal(s.Regexps, v.Regexps) || !slices.Equal(s.Capabilities(), v.Capabilities()) {
			return fmt.Errorf("set %q changed when the config was rewritten", s.Name)
		}
	}
	return nil
}

// reduce is cfg with only the entry at ref left to compile: every other
// pattern keeps its place (a set member's id is its index in `patterns:`) but
// loses its exports, and every other set is dropped. The module is a
// standalone one whatever the config's output kind.
func reduce(cfg config.BuildConfig, ref entryRef) config.BuildConfig {
	out := cfg
	out.Output, out.WasmFormat = "", ""
	out.Patterns = slices.Clone(cfg.Patterns)
	for i := range out.Patterns {
		if ref.list == "patterns" && i == ref.idx {
			continue
		}
		p := &out.Patterns[i]
		p.MatchFunc, p.FindFunc, p.GroupsFunc = "", "", ""
		p.Streaming = config.StreamingConfig{}
	}
	out.Sets = nil
	if ref.list == "sets" {
		out.Sets = []config.SetConfig{cfg.Sets[ref.idx]}
	}
	return out
}
