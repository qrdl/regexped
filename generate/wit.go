package generate

import (
	"fmt"
	"os"
	"strings"

	"github.com/qrdl/regexped/config"
)

// WIT generation for `wasm_format: component`.
//
// One config is one WIT package is one component. The function names come from
// the config's own `_func` values, mapped to kebab case; the package and world
// names come from `wit_package` / `wit_world` (config/names.go).
//
// Names are REJECTED rather than mangled when they cannot be represented. Two
// config names that map to the same kebab identifier are a hard error naming
// both, because silently renaming one of them would change which WASM export a
// caller reaches.

// witKind says which SHAPE a configured export takes in the interface.
//
// `match_func` is a plain function: one call, one answer, nothing to carry
// between calls. `find_func` and `groups_func` ITERATE, and an iterating
// function has to be handed the input again on every step — which the
// canonical ABI copies. So they are RESOURCES: the constructor takes the input
// once, `next` takes only the handle, and `[dtor]` releases it. That is the
// same reason a set's `find` is a resource, and the cost it removes was
// measured there at 2,800 ns per stateless call against 230-400 ns for a
// resource `next` over 4 KB.
type witKind int

const (
	witKindMatch witKind = iota
	witKindFind
	witKindGroups
	// A STREAMING match_func / find_func / groups_func: a resource with no
	// constructor argument, its methods push, finish, rebase and (find and
	// groups) next.
	witKindStreamMatch
	witKindStreamFind
	witKindStreamGroups
)

// stream reports whether this export is a stream resource.
func (k witKind) stream() bool {
	return k == witKindStreamMatch || k == witKindStreamFind || k == witKindStreamGroups
}

// iterates reports whether this export is a resource rather than a function.
func (k witKind) iterates() bool { return k != witKindMatch }

// witFunc is one emitted WIT item: a function, or a resource when it iterates.
type witFunc struct {
	kebab  string // WIT name — of the function, or of the resource
	origin string // the config value it came from, for error messages
	field  string // match_func / find_func / groups_func
	kind   witKind
	doc    string
	// sig is the function's signature for witKindMatch, and the RETURN type of
	// `next` for a resource.
	sig string
	// prefix: a match_prefix match_func (a stream's push answers prefix-push).
	prefix bool
}

// witParts validates and derives, in ONE place, everything the WIT and the
// canonical export names are built from. Every caller goes through it, so a
// naming rule is enforced once and no caller carries an error branch that
// another caller has already made unreachable.
func witParts(cfg config.BuildConfig) (pkg, world string, funcs []witFunc, sets []witSet, err error) {
	if pkg, err = cfg.WitPackageName(); err != nil {
		return "", "", nil, nil, err
	}
	if world, err = cfg.WitWorldName(); err != nil {
		return "", "", nil, nil, err
	}
	if funcs, err = witFuncs(cfg); err != nil {
		return "", "", nil, nil, err
	}
	// The set names are checked against the ones the matcher interface already
	// claimed: a kebab form used by both interfaces is legal WIT but a
	// duplicate symbol in every generated stub.
	claimed := make(map[string]witFunc, len(funcs))
	for _, f := range funcs {
		claimed[f.kebab] = f
	}
	if sets, err = witSets(cfg, claimed); err != nil {
		return "", "", nil, nil, err
	}
	return pkg, world, funcs, sets, nil
}

// WitText renders the .wit file for cfg.
func WitText(cfg config.BuildConfig) (string, error) {
	pkg, world, funcs, sets, err := witParts(cfg)
	if err != nil {
		return "", err
	}
	return renderWit(cfg, pkg, world, funcs, sets), nil
}

// renderWit is the text itself, with nothing left to validate.
func renderWit(cfg config.BuildConfig, pkg, world string, funcs []witFunc, sets []witSet) string {
	var b strings.Builder
	pkgLine := "package regexped:" + pkg
	// The version is part of the package name and therefore of every export
	// name. Unset means no version at all — see config.BuildConfig.WitVersion.
	if cfg.WitVersion != "" {
		pkgLine += "@" + cfg.WitVersion
	}
	fmt.Fprintf(&b, "%s\n%s;\n\n", lineCommentHeader, pkgLine)

	if len(funcs) > 0 {
		b.WriteString("interface matcher {\n")
		// Emitted whenever the interface has any function: every return type
		// carries it, DFA-only patterns included. A uniform ABI beats a
		// per-pattern one and the adapter costs one compare.
		b.WriteString("    /// Why an answer is unknown. out-of-memory: the search could not get the\n")
		b.WriteString("    /// memory it needed. malformed-cache and out-of-order are never\n")
		b.WriteString("    /// returned by these functions — they belong to a set's overlapping find —\n")
		b.WriteString("    /// and are listed so both interfaces share one error type.\n")
		// A single-pattern export cannot return the second or third case — the
		// answer cache belongs to sets — but the two interfaces share the error type's
		// NAME, and a consumer that used both would see one enum with two
		// different shapes. One spelling, both interfaces.
		b.WriteString(errorCodeEnum(cfg))
		b.WriteString(witMatcherStreamTypes(funcs))
		for _, f := range funcs {
			b.WriteString("\n")
			for _, line := range strings.Split(f.doc, "\n") {
				if line == "" {
					b.WriteString("    ///\n")
					continue
				}
				fmt.Fprintf(&b, "    /// %s\n", line)
			}
			if !f.kind.iterates() {
				fmt.Fprintf(&b, "    %s: %s;\n", f.kebab, f.sig)
				continue
			}
			if f.kind.stream() {
				b.WriteString(f.sig)
				continue
			}
			// An iterating export is a RESOURCE: the constructor takes the
			// input, `next` takes only the handle, and dropping it ends the
			// scan. The constructor's `start` bounds where the FIRST step
			// searches from; it never truncates what the engine can see behind
			// that point, so a leading \b or (?m:^) still judges a real
			// preceding byte.
			fmt.Fprintf(&b, `    resource %s {
        constructor(input: list<u8>, start: u32);
        next: func() -> %s;
    }
`, f.kebab, f.sig)
		}
		b.WriteString("}\n\n")
	}
	b.WriteString(renderWitSets(cfg, sets))

	// The world exports only the interfaces that exist. A config with sets and
	// no single-pattern funcs gets no empty `matcher`, and vice versa.
	fmt.Fprintf(&b, "world %s {\n", world)
	if len(funcs) > 0 {
		b.WriteString("    export matcher;\n")
	}
	if len(sets) > 0 {
		b.WriteString("    export sets;\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// witFuncs maps the config's export names to WIT functions, in config order.
func witFuncs(cfg config.BuildConfig) ([]witFunc, error) {
	var out []witFunc
	// Collisions are reported against the FIRST name that claimed the kebab
	// form, so the message can name both originals.
	claimed := map[string]witFunc{}

	for _, re := range cfg.Patterns {
		streamMatch, streamFind, streamGroups := re.Streaming.On && re.MatchFunc != "", re.StreamsFind(), re.StreamsGroups()
		for _, c := range []struct {
			field, name, doc, sig string
			kind                  witKind
		}{
			{"match_func", re.MatchFunc,
				map[bool]string{false: "Anchored match against the whole input. some(end) on a match.",
					true: "Anchored match from the first byte that may end before the input's end\n(match_prefix): Go's FindIndex of \\A(?:regexp). some(end) on a match."}[re.MatchPrefix],
				"func(input: list<u8>) -> result<option<u32>, error-code>", witKindMatch},
			{"find_func", re.FindFunc,
				"A scan in progress. `next` answers the leftmost match at or after the\nposition the scan has reached, and none means it is finished. Positions\nare absolute.\n\nA resource rather than a function because the scan needs state between\ncalls — the input and the position — and a function would be handed the\ninput again on every step, which the canonical ABI copies. Constructed\nonce, the input crosses once.",
				"result<option<tuple<u32, u32>>, error-code>", witKindFind},
			{"groups_func", re.GroupsFunc,
				"A scan in progress, reporting each match's capture groups. Index 0 is\nthe whole match and an unset group is none, so the list length is fixed\nper pattern. An empty list means the scan is finished.\n\nA resource for the same reason find is: the input crosses once.",
				"result<list<option<tuple<u32, u32>>>, error-code>", witKindGroups},
		} {
			if c.name == "" {
				continue
			}
			switch {
			case c.field == "match_func" && streamMatch && re.MatchPrefix:
				c.kind, c.doc = witKindStreamMatch, streamDoc("match_prefix")
			case c.field == "match_func" && streamMatch:
				c.kind, c.doc = witKindStreamMatch, streamDoc("match_func")
			case c.field == "find_func" && streamFind:
				c.kind, c.doc = witKindStreamFind, streamDoc("find_func")
			case c.field == "groups_func" && streamGroups:
				c.kind, c.doc = witKindStreamGroups, streamDoc("groups_func")
			}
			kebab, err := config.KebabIdent(c.name)
			if err != nil {
				return nil, fmt.Errorf("%s %q cannot be used as a WIT function name (%v): rename it, or use wasm_format: module",
					c.field, c.name, err)
			}
			f := witFunc{kebab: kebab, origin: c.name, field: c.field, kind: c.kind, doc: c.doc, sig: c.sig,
				prefix: c.field == "match_func" && re.MatchPrefix}
			if c.kind.stream() {
				shape := c.field
				if f.prefix {
					shape = "match_prefix"
				}
				step := "find-step"
				if c.kind == witKindStreamGroups {
					step = "groups-step"
				}
				f.sig = streamResource(kebab, shape, step, cfg.WasiP3(), re.Batch)
			}
			if prev, dup := claimed[kebab]; dup {
				return nil, fmt.Errorf("%s %q and %s %q both map to the WIT name %q: rename one of them",
					prev.field, prev.origin, c.field, c.name, kebab)
			}
			claimed[kebab] = f
			out = append(out, f)
		}
	}
	return out, nil
}

// witStub writes the .wit file. `-` streams to stdout, like every other stub.
func witStub(cfg config.BuildConfig, out string) error {
	text, err := WitText(cfg)
	if err != nil {
		return fmt.Errorf("generate WIT: %w", err)
	}
	if out == "-" {
		_, err := os.Stdout.WriteString(text)
		return err
	}
	return writeStub(out, []byte(text))
}

// kebabNames maps each configured func name to its WIT (kebab) identifier — the
// name a WASM import_name must carry verbatim.
//
// It takes the ALREADY VALIDATED functions rather than the config, so it cannot
// fail. Deriving them from the config again meant re-running KebabIdent on names
// witFuncs had already checked, and the error branch that came with it was
// unreachable — which is the thing witParts exists to prevent.
func kebabNames(funcs []witFunc) map[string]string {
	out := make(map[string]string, len(funcs))
	for _, f := range funcs {
		out[f.origin] = f.kebab
	}
	return out
}

// dropWorld returns the lines of generated WIT without its `world … { … }`
// block. A dependency package supplies the interfaces only, and an exporting
// world left in one makes the document describe something else. The block is
// brace-balanced; a world that opens and closes on its own line is dropped
// alone. The Rust stub nests what remains and the C stub writes it to a deps
// directory, and each used to carry its own copy of this walk.
func dropWorld(witText string) []string {
	var out []string
	depth, inWorld := 0, false
	for _, l := range strings.Split(witText, "\n") {
		t := strings.TrimSpace(l)
		if !inWorld && strings.HasPrefix(t, "world ") {
			depth = strings.Count(t, "{") - strings.Count(t, "}")
			inWorld = depth > 0
			continue
		}
		if inWorld {
			depth += strings.Count(t, "{") - strings.Count(t, "}")
			inWorld = depth > 0
			continue
		}
		out = append(out, l)
	}
	return out
}

// ComponentArtifactsWithSets derives everything a component build needs from ONE
// place: the WIT text, the canonical export name per configured func name, the
// per-set name table, and the interface prefix those names are built from.
//
// One call rather than three because the three derivations share every failure
// mode — an unrepresentable package name, a func name that is not a WIT
// identifier, two names colliding — so three separate calls would give a caller
// two error branches that the first call has already made unreachable.
func ComponentArtifactsWithSets(cfg config.BuildConfig) (
	witText string, exportNames map[string]string, resourceNames map[string]PatternResourceNames,
	setNames map[string]SetExportNames, prefix string, err error,
) {
	pkg, world, funcs, sets, err := witParts(cfg)
	if err != nil {
		return "", nil, nil, nil, "", err
	}
	prefix = interfacePrefix(pkg, cfg.WitVersion)
	resources := resourceNamesFrom(prefix, funcs, cfg.WasiP3())
	// A streaming set's capabilities are stream resources too, keyed by
	// their configured names, in the sets interface.
	setsPrefix := setsInterfacePrefix(pkg, cfg.WitVersion)
	for _, s := range sets {
		for _, c := range s.streams {
			if resources == nil {
				resources = map[string]PatternResourceNames{}
			}
			resources[c.origin] = streamResourceNames(setsPrefix, c.kebab, c.field, cfg.WasiP3())
		}
	}
	for k, n := range resources {
		if n.InputStream {
			n.InputClosedCode = inputClosedCase(cfg)
		}
		if n.Stream {
			n.BadBatchCode = badBatchCase(cfg)
		}
		resources[k] = n
	}
	return renderWit(cfg, pkg, world, funcs, sets),
		exportNamesFrom(prefix, funcs),
		resources,
		setExportNames(setsPrefix, sets),
		prefix, nil
}

// witExportNames returns the canonical-ABI export name for each emitted
// function, keyed by the config's own func name. compile/ needs exactly this
// mapping to name its adapter exports, and deriving it in one place keeps the
// .wit and the core module from disagreeing.
//
//	regexped:<pkg>[@<ver>]/matcher#<kebab>
func witExportNames(cfg config.BuildConfig) (map[string]string, error) {
	pkg, _, funcs, _, err := witParts(cfg)
	if err != nil {
		return nil, err
	}
	return exportNamesFrom(interfacePrefix(pkg, cfg.WitVersion), funcs), nil
}

// exportNamesFrom keys the canonical name by the config's own func name.
//
// Only the FUNCTION-shaped exports appear here. An iterating export is a
// resource and contributes three names plus an imported builtin, which
// PatternResourceNames carries — see resourceNamesFrom.
func exportNamesFrom(prefix string, funcs []witFunc) map[string]string {
	names := make(map[string]string, len(funcs))
	for _, f := range funcs {
		if f.kind.iterates() {
			continue
		}
		names[f.origin] = prefix + "#" + f.kebab
	}
	return names
}

// PatternResourceNames is every canonical name ONE iterating pattern export
// contributes, keyed so compile/ can stamp its adapters without re-deriving a
// single one.
//
// It is the single-pattern twin of SetExportNames, and deliberately the same
// shape: the two resources differ in what `next` answers, not in how they are
// named, imported or destroyed.
type PatternResourceNames struct {
	// Groups marks the groups shape, whose `next` returns a list of capture
	// spans where find's returns one span pair. The adapters differ only
	// there, and compile/ needs to know which body to emit.
	Groups      bool
	Constructor string
	Next        string
	Dtor        string
	// ResourceImport is the synthetic module the canon builtins come from:
	// "[export]regexped:<pkg>/matcher[@<ver>]". ResourceNew is the field name
	// of the resource.new builtin within it.
	ResourceImport string
	ResourceNew    string
	// Stream marks a STREAMING export's resource (a pattern's match_func or
	// find_func, or a streaming set's capability): Push and Finish, Next on a
	// `find` stream, Rebase on a `find` stream and a match_func; Field is its
	// config key.
	Stream bool
	Field  string
	Push   string
	Finish string
	Rebase string
	// InputStream marks a stream resource under `wasi: 0.3.0`: its
	// constructor takes the input's reading end and its push the chunk's
	// length. StreamRead, StreamCancelRead and StreamDropReadable are the
	// fields of the canon builtins it reads that stream with, imported from
	// ResourceImport; the `-0` is the stream's place among the types the
	// constructor names.
	InputStream        bool
	StreamRead         string
	StreamCancelRead   string
	StreamDropReadable string
	// InputClosedCode is the error-code enum's input-closed case
	// (inputClosedCase), which such a push answers once the input's writer
	// is gone.
	InputClosedCode uint32
	// BadBatchCode is its bad-batch-size case (badBatchCase).
	BadBatchCode uint32
}

// resourceNamesFrom builds the per-resource name table for the iterating
// exports, keyed by the config's own func name.
func resourceNamesFrom(prefix string, funcs []witFunc, p3 bool) map[string]PatternResourceNames {
	var out map[string]PatternResourceNames
	for _, f := range funcs {
		if !f.kind.iterates() {
			continue
		}
		if out == nil {
			out = map[string]PatternResourceNames{}
		}
		if f.kind.stream() {
			out[f.origin] = streamResourceNames(prefix, f.kebab, f.field, p3)
			continue
		}
		out[f.origin] = PatternResourceNames{
			Groups:         f.kind == witKindGroups,
			Constructor:    prefix + "#[constructor]" + f.kebab,
			Next:           prefix + "#[method]" + f.kebab + ".next",
			Dtor:           prefix + "#[dtor]" + f.kebab,
			ResourceImport: "[export]" + prefix,
			ResourceNew:    "[resource-new]" + f.kebab,
		}
	}
	return out
}

// WitInterfacePrefix is `regexped:<pkg>[@<ver>]/matcher` — everything before
// the `#` in a canonical export name.
func WitInterfacePrefix(cfg config.BuildConfig) (string, error) {
	pkg, err := cfg.WitPackageName()
	if err != nil {
		return "", err
	}
	return interfacePrefix(pkg, cfg.WitVersion), nil
}

// interfacePrefix builds the prefix from an ALREADY VALIDATED package name. The
// version is part of it, and therefore part of every export name — see
// config.BuildConfig.WitVersion.
func interfacePrefix(pkg, version string) string {
	// The version sits AFTER the interface name, not after the package:
	//   regexped:secrets/matcher@2.3.0        correct
	//   regexped:secrets@2.3.0/matcher        REJECTED by wasm-tools with
	//                                         "failed to find export of interface"
	// This was wrong when wit_version shipped, and the unit test asserted the
	// wrong form too, so nothing caught it until a versioned component was
	// actually built. The original proof of concept had it right all along.
	prefix := "regexped:" + pkg + "/matcher"
	if version != "" {
		prefix += "@" + version
	}
	return prefix
}

// errorCodeEnum is an interface's error type: the three cases every
// interface has, and the stream cases only when the config streams (D13 (1):
// a config without streaming keeps its WIT byte for byte).
func errorCodeEnum(cfg config.BuildConfig) string {
	if !cfg.AnyStreaming() {
		return "    enum error-code { out-of-memory, malformed-cache, out-of-order }\n"
	}
	// pending-starts-cap only where an overlapping set find streams: the
	// enum is the interface's type, and every other config keeps it.
	psc, pscCase := ".\n", ""
	if cfg.AnyOverlappingStream() {
		psc = "; pending-starts-cap —\n    /// more pending match starts than max_input_buffer allows (an\n    /// overlapping set find), the stream is dead.\n"
		pscCase = ", pending-starts-cap"
	}
	// input-closed only under wasi 0.3.0, after every other case: a stream's
	// input is then a stream<u8> whose writer can be dropped.
	icCase := ""
	if cfg.WasiP3() {
		psc = strings.TrimSuffix(psc, ".\n") + "; input-closed —\n    /// push after the writer of the stream's input was dropped, nothing\n    /// taken.\n"
		icCase = ", input-closed"
	}
	// bad-batch-size only where a stream takes a batch size.
	bbCase := ""
	if cfg.AnyBatchStream() {
		psc = strings.TrimSuffix(psc, ".\n") + "; bad-batch-size — a batch\n    /// size of 0, or one whose results pass 2 GiB: the first answer of\n    /// such a stream, which is dead.\n"
		bbCase = ", bad-batch-size"
	}
	doc := "    /// The stream cases: stream-finished — push or finish after finish;\n" +
		"    /// below-floor — rebase below the keep count; position-overflow — a\n" +
		"    /// position would pass 2^32 - 1, 2^32 - 2 on a groups stream (rebase\n" +
		"    /// lower); input-buffer-cap — more kept bytes than max_input_buffer\n" +
		"    /// allows, the stream is dead; rebase-not-now —\n" +
		"    /// rebase only on a new stream or after need-input; attempt-too-old — an\n" +
		"    /// attempt alive for more than 2 GiB, the stream is dead" + psc
	return doc + "    enum error-code { out-of-memory, malformed-cache, out-of-order, stream-finished, below-floor, position-overflow, input-buffer-cap, rebase-not-now, attempt-too-old" + pscCase + icCase + bbCase + " }\n"
}

// inputClosedCase is the error-code enum's input-closed case under wasi
// 0.3.0: its last, after pending-starts-cap where that is there.
func inputClosedCase(cfg config.BuildConfig) uint32 {
	if cfg.AnyOverlappingStream() {
		return 10
	}
	return 9
}

// badBatchCase is the error-code enum's bad-batch-size case, its last.
func badBatchCase(cfg config.BuildConfig) uint32 {
	n := inputClosedCase(cfg)
	if cfg.WasiP3() {
		n++
	}
	return n
}

// witMatcherStreamTypes are the types the matcher interface's streams use.
func witMatcherStreamTypes(funcs []witFunc) string {
	prefix := ""
	for _, f := range funcs {
		if f.prefix && f.kind == witKindStreamMatch {
			prefix = "\n    /// What a match_prefix stream's push did: need-input with the keep count\n" +
				"    /// (the last bytes pushed the answer may end in: rebase's floor); matched,\n" +
				"    /// with the answer's end as a stream position; complete — no continuation\n" +
				"    /// can match.\n" +
				"    variant prefix-push { need-input(u32), matched(u32), complete }\n"
		}
	}
	find, groups := false, false
	for _, f := range funcs {
		find = find || f.kind == witKindStreamFind
		groups = groups || f.kind == witKindStreamGroups
	}
	out := prefix
	if find || groups {
		out += "\n    /// What a stream's push did: the bytes taken (fewer than pushed when\n" +
			"    /// max_input_buffer is full: step, then push the rest), or complete —\n" +
			"    /// nothing more can be reported, nothing taken.\n" +
			"    variant push-result { taken(u32), complete }\n"
	}
	if find {
		out += "\n    /// One step of a find stream: matches, as stream positions; need-input with\n" +
			"    /// the keep count (the last bytes pushed a match not reported yet can\n" +
			"    /// still start in); done.\n" +
			"    variant find-step { results(list<tuple<u32, u32>>), need-input(u32), done }\n"
	}
	if groups {
		out += "\n    /// One step of a groups stream: the matches' capture groups as stream\n" +
			"    /// positions, match after match — each match the same number of them,\n" +
			"    /// the first the whole match, none a group that took no part;\n" +
			"    /// need-input with the keep count; done.\n" +
			"    variant groups-step { results(list<option<tuple<u32, u32>>>), need-input(u32), done }\n"
	}
	return out
}

// streamDoc is a stream resource's doc comment.
func streamDoc(field string) string {
	switch field {
	case "match_func":
		return "A STREAM of the input, pushed in chunks: finish answers whether the whole\ninput matched, with its end as a stream position. push answers true once\nno continuation can match."
	case "match_prefix":
		return "A STREAM of the input, pushed in chunks (match_prefix): the end of the match\nthat starts at the first byte, from the push that decides it (matched) or\nfrom finish, as a stream position."
	case "find_func", "find":
		return "A STREAM of the input, pushed in chunks: next answers the matches of the\nwhole input as they are decided, need-input when every byte pushed has been\nread, done at the end. Positions count from rebase's origin."
	case "groups_func":
		return "A STREAM of the input, pushed in chunks: next answers the matches of the\nwhole input as they are decided, each with its capture groups (the first the\nwhole match, none a group that took no part, their number fixed per\npattern), need-input when every byte pushed has been read, done at the end.\nPositions count from rebase's origin."
	case "scan_any":
		return "A STREAM of the input: some(id) of a pattern that matches somewhere, from\nthe push that found it, or from finish."
	case "match_any":
		return "A STREAM of the input: finish answers some(id) of a pattern that matches\nthe WHOLE input. push answers true once none can."
	}
	return "A STREAM of the input: the ids found, from each push and from finish,\nascending within each answer."
}

// streamResource is a stream resource's WIT; step is the find stream's step
// type. p3 (wasi: 0.3.0): the constructor takes the input's reading end and
// push the length of the chunk the caller has started writing to it.
func streamResource(kebab, field, step string, p3, batch bool) string {
	var push, finish string
	rebase := false
	switch field {
	case "find_func", "groups_func", "find":
		push, finish, rebase = "result<push-result, error-code>", "result<_, error-code>", true
	case "match_func":
		push, finish, rebase = "result<bool, error-code>", "result<option<u32>, error-code>", true
	case "match_prefix":
		push, finish, rebase = "result<prefix-push, error-code>", "result<option<u32>, error-code>", true
	case "match_any":
		push, finish = "result<bool, error-code>", "result<option<u32>, error-code>"
	case "scan_any":
		push, finish = "result<scan-push, error-code>", "result<option<u32>, error-code>"
	default: // scan_all, match_all
		push, finish = "result<ids-push, error-code>", "result<list<u32>, error-code>"
	}
	batchDoc, batchArg, comma := "", "", ""
	if batch && config.IsFindStreamField(field) {
		batchDoc = "        /// batch: the most matches one next answers, 1 or more.\n"
		batchArg, comma = "batch: u32", ", "
	}
	var b strings.Builder
	if p3 {
		fmt.Fprintf(&b, "    resource %s {\n"+
			"        /// data: the input. Its writer starts writing a chunk, then calls push.\n"+
			"%s        constructor(data: stream<u8>%s);\n"+
			"        /// Takes the chunk being written to data, at most len bytes: len is\n"+
			"        /// the length of that write. Memory for len bytes is reserved before\n"+
			"        /// they are read. A read too large for the host traps (wasmtime 52:\n"+
			"        /// above 128 MiB by default): keep a chunk under 64 MiB. The write\n"+
			"        /// must be started before the call: a stream the host writes\n"+
			"        /// (stdin's) is not supported — its read would have to wait, and\n"+
			"        /// push may not.\n"+
			"        push: func(len: u32) -> %s;\n", kebab, batchDoc, comma+batchArg, push)
	} else {
		fmt.Fprintf(&b, "    resource %s {\n%s        constructor(%s);\n        push: func(chunk: list<u8>) -> %s;\n", kebab, batchDoc, batchArg, push)
	}
	if config.IsFindStreamField(field) {
		fmt.Fprintf(&b, "        next: func() -> result<%s, error-code>;\n", step)
	}
	fmt.Fprintf(&b, "        finish: func() -> %s;\n", finish)
	if rebase {
		b.WriteString("        rebase: func(origin: u32) -> result<_, error-code>;\n")
	}
	b.WriteString("    }\n")
	return b.String()
}

// streamResourceNames is a stream resource's canonical names.
func streamResourceNames(prefix, kebab, field string, p3 bool) PatternResourceNames {
	n := PatternResourceNames{Stream: true, Field: field,
		Constructor: prefix + "#[constructor]" + kebab,
		Push:        prefix + "#[method]" + kebab + ".push",
		Finish:      prefix + "#[method]" + kebab + ".finish",
		Dtor:        prefix + "#[dtor]" + kebab, ResourceImport: "[export]" + prefix, ResourceNew: "[resource-new]" + kebab}
	if p3 {
		n.InputStream = true
		n.StreamRead = "[async-lower][stream-read-0][constructor]" + kebab
		n.StreamCancelRead = "[stream-cancel-read-0][constructor]" + kebab
		n.StreamDropReadable = "[stream-drop-readable-0][constructor]" + kebab
	}
	if config.IsFindStreamField(field) {
		n.Next = prefix + "#[method]" + kebab + ".next"
	}
	if config.IsFindStreamField(field) || field == "match_func" {
		n.Rebase = prefix + "#[method]" + kebab + ".rebase"
	}
	return n
}
