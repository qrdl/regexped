package config

import (
	"fmt"
	"path/filepath"
	"regexp/syntax"
	"sort"
	"strings"
)

// Identifier validation for user-supplied export names.
//
// Every `match_func` / `find_func` / `groups_func` value, every set capability
// value (`match_any`, `match_all`, `scan_any`, `scan_all`, `find`), and
// `namespace:`, is interpolated verbatim into generated source in all six stub
// languages (see generate/). Without a check, a config file can plant
// arbitrary code in the caller's crate/module.
//
// `named_groups_func` is RETIRED and `match` / `scan` /
// `find_batch` are retired set keys; all four
// are load errors, so none reaches this file.
//
// The rules, agreed 2026-08-17:
//
//   - Shape: ^[A-Za-z_][A-Za-z0-9_]*$, ASCII only, regardless of what the
//     configured stub_type would itself accept. Rust, Go, JS and TS all permit
//     non-ASCII identifiers; C and AssemblyScript are narrower. One common
//     denominator is simpler to reason about than six.
//   - Reserved words: PER LANGUAGE. A name is checked against the keywords of
//     the language whose stub the config generates, and against WIT's when a
//     WIT document is produced (wasm_format: component, or stub_type: wit).
//     The consequence is deliberate: `match_func: defer` loads for a Rust stub
//     and fails once stub_type switches to Go — switching the language is
//     expected to change what is legal. A config that generates no stub gets no
//     keyword check at all.
//   - Violations are a hard error before any compile or generate work.
//
// Deliberately NOT validated: `patterns[].name` and `sets[].name`. Those are
// selection keys, and they reach generated code only as quoted string literals
// (%q) in the optional name-map helpers — not as identifiers. Applying the
// reserved-word rule to them would reject shipped configs such as
// examples/node/sql-validator/regexped.yaml, whose pattern names include
// "select" (a Go keyword) and "delete" (a JS keyword), for no benefit.
//
// Also deliberately out of scope: duplicate named capture groups within a
// pattern. That is a different defect with a different
// symptom — duplicate map keys in the named-groups stub — and shares no code
// with this check.

// The keyword lists below are applied PER LANGUAGE through keywordSets: a name
// is written into the language stub_type selects, and only that language's
// keywords can break it. `match` is in the Rust list because the Rust generator
// emits `pub fn <func>` for the public wrapper, so a func named "match" is
// invalid Rust.
//
// Contextual/soft keywords that are legal identifiers in their language (TS's
// `type`, `from`, `of`, `get`, `set`, `string`, `number`; Go's predeclared
// `len`, `cap`, `new`) are NOT included: they compile fine as function names,
// and rejecting them would be over-reach rather than safety.

// rustKeywords covers the 2015/2018/2021/2024 editions' strict keywords plus
// the reserved-for-future-use set (rejecting those keeps a name from breaking
// on a future edition bump in the caller's crate).
//
// `gen` is 2024's addition and was missing: a stub with
// `pub fn gen` compiles on 2021 and fails the moment the caller's crate moves
// to 2024, which is exactly the breakage the future-use list exists to prevent.
var rustKeywords = []string{
	"as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
	"enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
	"match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
	"static", "struct", "super", "trait", "true", "type", "unsafe", "use",
	"where", "while",
	// 2024 edition.
	"gen",
	// Reserved for future use.
	"abstract", "become", "box", "do", "final", "macro", "override", "priv",
	"try", "typeof", "unsized", "virtual", "yield",
}

// goKeywords is Go's complete 25-keyword set (spec: Keywords).
var goKeywords = []string{
	"break", "case", "chan", "const", "continue", "default", "defer", "else",
	"fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
	"map", "package", "range", "return", "select", "struct", "switch", "type",
	"var",
}

// cKeywords is C11 plus the C23 additions. The generated C stub is a header
// compiled by the caller's toolchain, so the newer set applies.
var cKeywords = []string{
	"auto", "break", "case", "char", "const", "continue", "default", "do",
	"double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
	"int", "long", "register", "restrict", "return", "short", "signed",
	"sizeof", "static", "struct", "switch", "typedef", "union", "unsigned",
	"void", "volatile", "while",
	"_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic",
	"_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local",
	// C23.
	"alignas", "alignof", "bool", "constexpr", "false", "nullptr",
	"static_assert", "thread_local", "true", "typeof",
}

// jsKeywords is ECMAScript's reserved-word set, including the strict-mode
// reserved words (the generated ES modules are strict by definition).
var jsKeywords = []string{
	"await", "break", "case", "catch", "class", "const", "continue", "debugger",
	"default", "delete", "do", "else", "enum", "export", "extends", "false",
	"finally", "for", "function", "if", "import", "in", "instanceof", "new",
	"null", "return", "super", "switch", "this", "throw", "true", "try",
	"typeof", "var", "void", "while", "with", "yield",
	// Strict-mode reserved.
	"implements", "interface", "let", "package", "private", "protected",
	"public", "static",
	// Not reserved words, but restricted binding names: strict-mode code may
	// not bind either, and a generated ES module is always strict. So
	// `export function eval(...)` is a SyntaxError even though `eval` passes
	// every reserved-word list.
	"eval", "arguments",
}

// tsKeywords are the TypeScript/AssemblyScript reserved words that JS does not
// already cover. AssemblyScript is a TypeScript dialect, so its reserved set is
// TS's; its builtin numeric types (i32, u32, f64, v128, …) are type aliases
// rather than keywords and are omitted for the same reason Go's predeclared
// identifiers are.
var tsKeywords = []string{
	"abstract", "declare", "is", "namespace", "readonly", "require",
}

// ValidateIdentifier reports whether name has the SHAPE of a generated function
// name in every stub language. Reserved words are not checked here: they depend
// on which language the config generates, which ValidateConfig knows and this
// does not.
func ValidateIdentifier(name string) error {
	if name == "" {
		return fmt.Errorf("must not be empty")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
			// Always allowed.
		case c >= '0' && c <= '9':
			if i == 0 {
				return fmt.Errorf("must not start with a digit (allowed: ASCII letters, digits and underscore, not starting with a digit)")
			}
		default:
			return fmt.Errorf("contains invalid character %q at offset %d (allowed: ASCII letters, digits and underscore, not starting with a digit)", string(name[i]), i)
		}
	}
	if name == "_" {
		// Shape-legal but not a NAME: `pub fn _` is invalid Rust, `func _()`
		// is invalid Go, and in JS it would silently become an ordinary
		// (shadowable) global.
		return fmt.Errorf("is the blank identifier, which is not a usable function name in Rust or Go")
	}
	return nil
}

// witKeywords is WIT's keyword set. Every one is refused by wasm-tools as a
// function, resource or package name.
var witKeywords = map[string]bool{}

func init() {
	for _, w := range []string{
		"as", "bool", "borrow", "char", "constructor", "enum", "export", "f32", "f64",
		"flags", "from", "func", "future", "import", "include", "interface", "list",
		"option", "own", "package", "record", "resource", "result", "s8", "s16", "s32",
		"s64", "static", "stream", "string", "tuple", "type", "u8", "u16", "u32", "u64",
		"use", "variant", "with", "world",
	} {
		witKeywords[w] = true
	}
}

// exportNameRefs lists every user-supplied export name with where it came from,
// in config order: the three _func fields, then every set capability.
func exportNameRefs(cfg *BuildConfig) []exportRef {
	var refs []exportRef
	for _, re := range cfg.Patterns {
		owner := re.Owner()
		for _, f := range []struct{ field, name string }{
			{"match_func", re.MatchFunc},
			{"find_func", re.FindFunc},
			{"groups_func", re.GroupsFunc},
		} {
			if f.name != "" {
				refs = append(refs, exportRef{owner: owner, field: f.field, name: f.name})
			}
		}
	}
	for _, s := range cfg.Sets {
		for _, c := range s.Capabilities() {
			refs = append(refs, exportRef{owner: fmt.Sprintf("set %q", s.Name), field: c.Field, name: c.Name})
		}
	}
	return refs
}

// validateWITNames checks the names that become WIT identifiers when a WIT
// document is produced, at LOAD rather than inside `wasm-tools component embed`.
//
// Every func and capability name is converted to kebab case, and that form must
// be representable, must not be a WIT keyword, and must not collide with a type
// the interface itself defines — `error-code` in both interfaces, `set-match` in
// `sets`, where escaping cannot help because the problem is a duplicate. The
// package and world names get the keyword check too.
//
// rustBindings adds the check a Rust COMPONENT stub needs: it reaches every
// export through wit-bindgen, whose identifier is the snake_case of the WIT
// name, so `Match` — not a Rust keyword as written — binds as `match`, which
// is. The package name becomes a module path segment the same way.
func validateWITNames(cfg *BuildConfig, rustBindings bool) []string {
	var problems []string
	// Every export name is one WIT namespace: the sets interface's names may
	// not repeat the matcher's either (generate/wit_sets.go). Two that kebab-
	// case alike (`Find`, `find`) used to pass load and fail at compile, the
	// first pair only.
	claimed := map[string]exportRef{}
	for _, r := range exportNameRefs(cfg) {
		if ValidateIdentifier(r.name) != nil {
			continue // already reported by its shape
		}
		kebab, err := KebabIdent(r.name)
		if err == nil {
			if prev, dup := claimed[kebab]; dup {
				problems = append(problems, fmt.Sprintf("%s: %s %q and %s: %s %q both map to the WIT name %q: rename one of them",
					prev.owner, prev.field, prev.name, r.owner, r.field, r.name, kebab))
			} else {
				claimed[kebab] = r
			}
		}
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %s %q cannot be a WIT identifier (%v)", r.owner, r.field, r.name, err))
			continue
		case witKeywords[kebab]:
			problems = append(problems, fmt.Sprintf("%s: %s %q is the WIT keyword %q once converted to a WIT name; pick another name",
				r.owner, r.field, r.name, kebab))
		case kebab == "error-code":
			problems = append(problems, fmt.Sprintf("%s: %s %q becomes the WIT name error-code, which the interface already defines as its error type; pick another name",
				r.owner, r.field, r.name))
		case kebab == "set-match" && len(cfg.Sets) > 0:
			problems = append(problems, fmt.Sprintf("%s: %s %q becomes the WIT name set-match, which the sets interface already defines as its match record; pick another name",
				r.owner, r.field, r.name))
		}
		if snake := strings.ReplaceAll(kebab, "-", "_"); rustBindings && keywordSets["rust"][snake] {
			problems = append(problems, fmt.Sprintf("%s: %s %q binds as %q in the Rust component stub (the snake_case of its WIT name %q), which is a Rust keyword; pick another name",
				r.owner, r.field, r.name, snake, kebab))
		}
	}

	// The types a stream's results take: an export kebab-cased to one of them
	// is a duplicate in the interface that defines it, as `error-code` is.
	matcherTypes, setTypes := witStreamTypeNames(cfg)
	streamType := func(owner, field, name, iface string, types map[string]bool) {
		if ValidateIdentifier(name) != nil {
			return
		}
		if kebab, err := KebabIdent(name); err == nil && types[kebab] {
			problems = append(problems, fmt.Sprintf("%s: %s %q becomes the WIT name %s, which the %s interface already defines as a stream's result type; pick another name",
				owner, field, name, kebab, iface))
		}
	}
	for _, re := range cfg.Patterns {
		for _, f := range []struct{ field, name string }{
			{"match_func", re.MatchFunc}, {"find_func", re.FindFunc}, {"groups_func", re.GroupsFunc},
		} {
			if f.name != "" {
				streamType(re.Owner(), f.field, f.name, "matcher", matcherTypes)
			}
		}
	}
	for _, st := range cfg.Sets {
		for _, c := range st.Capabilities() {
			streamType(fmt.Sprintf("set %q", st.Name), c.Field, c.Name, "sets", setTypes)
		}
	}

	pkgKey := "import_module"
	if cfg.WitPackage != "" {
		pkgKey = "wit_package"
	}
	if pkg, err := cfg.WitPackageName(); err == nil {
		if witKeywords[pkg] {
			problems = append(problems, fmt.Sprintf("%s %q gives the WIT package name %q, which is a WIT keyword", pkgKey, cfg.WitPackageRaw(), pkg))
		}
		if snake := strings.ReplaceAll(pkg, "-", "_"); rustBindings && keywordSets["rust"][snake] {
			problems = append(problems, fmt.Sprintf("%s %q gives the WIT package %q, which the Rust component stub reaches as the module path segment %q — a Rust keyword; set wit_package",
				pkgKey, cfg.WitPackageRaw(), pkg, snake))
		}
		if cfg.WitWorld != "" && witKeywords[cfg.WitWorld] {
			problems = append(problems, fmt.Sprintf("wit_world %q is a WIT keyword", cfg.WitWorld))
		}
	}
	return problems
}

// witStreamTypeNames are the type names the two interfaces define for their
// streams' results, in the config cfg (generate/wit.go witMatcherStreamTypes,
// generate/wit_sets.go witSetStreamTypes): matcher's prefix-push for a
// streaming match_prefix match_func, push-result and find-step for a find
// stream, push-result and groups-step for a groups stream; sets' push-result and set-step for a streaming find, scan-push for
// a streaming scan_any, ids-push for a streaming scan_all or match_all.
func witStreamTypeNames(cfg *BuildConfig) (matcher, sets map[string]bool) {
	matcher, sets = map[string]bool{}, map[string]bool{}
	for _, re := range cfg.Patterns {
		if re.Streaming.On && re.MatchFunc != "" && re.MatchPrefix {
			matcher["prefix-push"] = true
		}
		if re.StreamsFind() {
			matcher["push-result"], matcher["find-step"] = true, true
		}
		if re.StreamsGroups() {
			matcher["push-result"], matcher["groups-step"] = true, true
		}
	}
	for _, st := range cfg.Sets {
		if !st.Streaming.On {
			continue
		}
		if st.Find != "" {
			sets["push-result"], sets["set-step"] = true, true
		}
		if st.ScanAny != "" {
			sets["scan-push"] = true
		}
		if st.ScanAll != "" || st.MatchAll != "" {
			sets["ids-push"] = true
		}
	}
	return matcher, sets
}

// ValidateConfig checks every user-supplied export name in cfg, and the
// capture-group names of every entry that declares a groups_func. It
// reports all violations found rather than stopping at the first, so a config
// with several bad names is fixable in one pass.
//
// Called from LoadConfig, i.e. on the config-file path only. It is deliberately
// NOT called from compile.Compile / compile.CompileFile: the internal
// benchmark and test harnesses (tools/re2test, perftest, likelytest, pattest,
// fuzz, and the compile package's own tests) build config.PatternEntry values
// directly and use bare names such as "match", "find" and "groups". The threat
// model here is a checked-in regexped.yaml, which this placement covers.
func ValidateConfig(cfg *BuildConfig) error {
	var problems []string

	// Every regexp's size, references or not: expansion refuses one it would
	// build past the cap (references.go), and a regexp WRITTEN that long is
	// refused here.
	for _, re := range cfg.Patterns {
		if p := cfg.regexpSizeProblem(re.Owner(), uint64(len(re.Regexp))); p != "" {
			problems = append(problems, p)
		}
	}
	for _, s := range cfg.Sets {
		for k, r := range s.Regexps {
			if p := cfg.regexpSizeProblem(fmt.Sprintf("set %q regexps[%d]", s.Name, k), uint64(len(r))); p != "" {
				problems = append(problems, p)
			}
		}
	}

	for _, re := range cfg.Patterns {
		owner := re.Owner()
		for _, f := range []struct{ field, name string }{
			{"match_func", re.MatchFunc},
			{"find_func", re.FindFunc},
			{"groups_func", re.GroupsFunc},
		} {
			if f.name == "" {
				continue
			}
			if err := ValidateIdentifier(f.name); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %s %q %v", owner, f.field, f.name, err))
			}
		}
		if re.GroupsFunc != "" {
			for _, problem := range captureNameProblems(re.Regexp, re.Expanded) {
				problems = append(problems, fmt.Sprintf("%s: %s", owner, problem))
			}
			for _, problem := range captureHelperProblems(re.GroupsFunc, re.Regexp, re.Expanded) {
				problems = append(problems, fmt.Sprintf("%s: %s", owner, problem))
			}
			if re.GroupsWithoutCaptures() {
				problems = append(problems, fmt.Sprintf("%s: groups_func %q: %s", owner, re.GroupsFunc, NoCaptureGroupProblem))
			}
		}
	}

	for _, s := range cfg.Sets {
		owner := fmt.Sprintf("set %q", s.Name)
		for _, c := range s.Capabilities() {
			if err := ValidateIdentifier(c.Name); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %s %q %v", owner, c.Field, c.Name, err))
			}
		}
	}

	problems = append(problems, streamExportProblems(cfg)...)

	// Reserved words, PER LANGUAGE: the keywords of the one language whose stub
	// this config generates, and WIT's when a WIT document is produced. A config
	// that generates no source is not keyword-checked at all.
	stubType, stubErr := ResolveStubType(*cfg)
	if stubErr == nil && keywordSets[stubType] != nil {
		for _, r := range exportNameRefs(cfg) {
			if ValidateIdentifier(r.name) == nil && keywordSets[stubType][r.name] {
				problems = append(problems, fmt.Sprintf("%s: %s %q is a reserved word in %s, the language this config generates (stub_type %q); pick another name",
					r.owner, r.field, r.name, stubType, stubType))
			}
		}
	}
	if cfg.Component() || (stubErr == nil && stubType == "wit") {
		problems = append(problems, validateWITNames(cfg, cfg.Component() && stubErr == nil && stubType == "rust")...)
	}

	// `name:` reaches generated source as a STRING LITERAL when
	// `emit_name_map` is on, quoted with Go's %q — whose escapes (\x00,
	// \u00e9) are not valid in every one of the six languages, and whose
	// output for a control character is a sequence C and AssemblyScript read
	// differently from Go. Restricting the value to printable ASCII without a
	// quote or backslash makes %q's output identical in all six.
	// Only the names a lookup emits: the members of each set that asks for one.
	checked := map[string]bool{}
	for _, sc := range cfg.Sets {
		if !sc.EmitNameMap {
			continue
		}
		for _, m := range sc.Members(*cfg) {
			name := m.Entry.Name
			if name == "" || checked[name] {
				continue
			}
			checked[name] = true
			for i := 0; i < len(name); i++ {
				if c := name[i]; c < 0x20 || c > 0x7E || c == '"' || c == '\\' {
					problems = append(problems, fmt.Sprintf(
						"pattern name %q contains %q at offset %d, which cannot be emitted as a string literal in all six stub languages "+
							"(set %q has emit_name_map on)",
						name, string(rune(c)), i, sc.Name))
					break
				}
			}
		}
	}

	// `namespace:` is interpolated VERBATIM into generated identifiers in
	// Go/JS/TS/AS/C — `derivedFuncName(cfg.Namespace, name)` at every shared
	// symbol — so it is exactly the injection vector every _func value is
	// shape-checked for. It was not checked at all: `namespace: "x; } func
	// pwn() {"` planted code in the caller's package, and the merely-wrong
	// `my-ns` or `9x` produced a file that does not parse.
	if cfg.Namespace != "" {
		if err := ValidateIdentifier(cfg.Namespace); err != nil {
			problems = append(problems, fmt.Sprintf("namespace %q %v", cfg.Namespace, err))
		} else if stubErr == nil && keywordSets[stubType][cfg.Namespace] {
			problems = append(problems, fmt.Sprintf("namespace %q is a reserved word in %s, the language this config generates", cfg.Namespace, stubType))
		}
	}

	// Per-stub-type checks. These depend on which generator the
	// config targets, so they are skipped entirely when it targets none — a
	// compile-only config (no stub_type, no stub_file) generates no source and
	// cannot be broken by any of them.
	if stubType, err := ResolveStubType(*cfg); err == nil {
		problems = append(problems, validateImportModule(cfg, stubType)...)
		problems = append(problems, validateExportsForStubType(cfg, stubType)...)
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid config:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// duplicateCaptureNames returns, in sorted order, the capture-group names that
// appear more than once in pattern.
//
// regexp/syntax accepts duplicate names — `(?<a>x)(?<a>y)` parses without
// error — but generate.collectNamedGroups builds a name→slot map, so a repeated
// name silently resolves to whichever group is visited last. That only changes
// observable output where the NAMES are used — the generated index constants
// and the name->index lookup, which `groups_func` carries
// retired `named_groups_func` — so ValidateConfig applies this check to
// groups_func entries only, rather than rejecting a pattern that is legal and
// unambiguous everywhere else.
//
// A pattern that fails to parse yields no duplicates: reporting the syntax
// error is compile's job, and doing it here too would double up the message.
//
// x is the pattern's reference expansion, nil when it used none: a problem
// with a group a reference brought in says where each copy came from.
func captureNameProblems(pattern string, x *Expansion) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	var names []string
	seen := make(map[string]int)
	var walk func(*syntax.Regexp)
	walk = func(r *syntax.Regexp) {
		if r.Op == syntax.OpCapture && r.Name != "" {
			if seen[r.Name] == 0 {
				names = append(names, r.Name)
			}
			seen[r.Name]++
		}
		for _, sub := range r.Sub {
			walk(sub)
		}
	}
	walk(re)

	var problems []string

	// 1. Exact duplicates. regexp/syntax ACCEPTS these — verified: it parses
	//    `(?<a>x)(?<a>y)` with a nil error — so nothing upstream catches it.
	var duplicates []string
	for name, n := range seen {
		if n > 1 {
			duplicates = append(duplicates, name)
		}
	}
	sort.Strings(duplicates)
	for _, name := range duplicates {
		problems = append(problems, fmt.Sprintf("capture group name %q is used more than once; "+
			"group names become generated constants and a name→index lookup, so only one group of that name would be reachable%s", name, fromNote("it", x.groupOrigins(name))))
	}

	// NOT checked: reserved words. A group name never stands alone as an
	// identifier — every language prefixes it with the function's name
	// (`url_groups_type`) or uses it as a JS/TS object KEY, where a reserved
	// word is legal. An earlier version of this check rejected `(?<type>…)`,
	// which is a perfectly good group name and is used by one of this repo's
	// own examples.
	//
	// Nor the character set: regexp/syntax already refuses anything that is
	// not a word character — verified, `(?<a b>x)` and `(?<a-b>x)` are parse
	// errors — and a leading digit is fine once prefixed. A DIGIT-LEADING name
	// used to be a JS/TS hazard for the second reason above (`{ 1a: 3 }` is a
	// SyntaxError, not a legal key); the generators now quote every key, so
	// the waiver holds for that too.

	// 2. Names that collide with the SUFFIXES a generator derives from the
	//    same function's name. `groups_func: url` emits `url_count`,
	//    `url_index`, `url_names` (and `url_indices` in JS/TS) alongside one
	//    constant per named group — so a group called `index` makes
	//    derivedConstName("url","index") and derivedFuncName("url","index")
	//    the same symbol, declared twice in one file. The C stub also
	//    declares `url_init`, `url_next`, `url_free`, `url_notes_bytes` and
	//    `url_set_notes`. Refused in every language, like the others, so
	//    changing stub_type never changes which group names are valid.
	var reservedSuffix []string
	for _, name := range names {
		if reservedGroupSuffixes[name] {
			reservedSuffix = append(reservedSuffix, name)
		}
	}
	sort.Strings(reservedSuffix)
	for _, name := range reservedSuffix {
		problems = append(problems, fmt.Sprintf("capture group name %q is one of the suffixes the stub generators derive from the groups_func name "+
			"(<func>_index, <func>_names, <func>_count, <func>_indices, <func>_iter, and C's <func>_init, <func>_next, <func>_free, "+
			"<func>_notes_bytes, <func>_set_notes), so its constant would collide with the generated helper of the same name%s", name, fromNote("it", x.groupOrigins(name))))
	}

	// 3. Names that COLLIDE after sanitising. `host` and `Host` are two
	//    distinct groups to regexp/syntax — verified, both parse — but one
	//    constant stem, so a generated stub would define the same symbol twice.
	stems := make(map[string][]string)
	for _, name := range names {
		stem := strings.ToUpper(name)
		stems[stem] = append(stems[stem], name)
	}
	var collided []string
	for stem := range stems {
		if len(stems[stem]) > 1 {
			collided = append(collided, stem)
		}
	}
	sort.Strings(collided)
	for _, stem := range collided {
		group := append([]string(nil), stems[stem]...)
		sort.Strings(group)
		var from string
		for _, name := range group {
			from += fromNote(fmt.Sprintf("%q", name), x.groupOrigins(name))
		}
		problems = append(problems, fmt.Sprintf("capture group names %s differ only in case and collapse to one generated constant stem %q%s",
			strings.Join(quoteAll(group), " and "), stem, from))
	}
	return problems
}

// reservedGroupSuffixes are the group names captureNameProblems refuses
// whatever the groups_func is called (its rule 2).
var reservedGroupSuffixes = map[string]bool{
	"index": true, "names": true, "count": true, "indices": true, "iter": true,
	"init": true, "next": true, "free": true, "notes_bytes": true, "set_notes": true,
}

// captureHelperProblems refuses a named group whose index constant — the
// groups_func's name and the group's, joined as derivedName joins them — is a
// name some stub generator also declares for that groups_func: its stream type
// and stream functions (`groups_func: parse` over `(?<step>…)` gave C's
// `#define parse_step 1` beside `int parse_step(…)`; `groups_func: parseLine`
// over `(?<stream>…)` Go's constant and `type parseLineStream`), its import,
// group count or capture accessor. Compared against EVERY language's names,
// as rule 2 of captureNameProblems is, so changing stub_type or turning
// streaming on never changes which group names are valid. Names rule 2
// already refuses are left to it.
func captureHelperProblems(groupsFunc, pattern string, x *Expansion) []string {
	declared := map[string]string{
		groupsFunc + "Stream":             "the stream type",
		pascalCase(groupsFunc) + "Stream": "the stream type",
	}
	for _, lang := range []string{"c", "rust", "go", "as", "js", "ts"} {
		for _, n := range derivedHelperNames("groups_func", groupsFunc, lang) {
			if _, ok := declared[n]; !ok {
				declared[n] = "a function or constant"
			}
		}
	}
	var problems []string
	for _, g := range namedCaptureGroups(pattern) {
		if reservedGroupSuffixes[g] {
			continue
		}
		n := derivedName(groupsFunc, g)
		if what, clash := declared[n]; clash {
			problems = append(problems, fmt.Sprintf("capture group name %q gives the index constant %q, which is also %s a stub generator declares for groups_func %q; rename the group%s",
				g, n, what, groupsFunc, fromNote("it", x.groupOrigins(g))))
		}
	}
	return problems
}

// fromNote appends where a group came from to a message about it: `; it comes
// from piece "hostport"`. Empty when there is nothing to say.
func fromNote(subject, origins string) string {
	if origins == "" {
		return ""
	}
	return "; " + subject + " comes from " + origins
}

// quoteAll quotes each name for an error message.
func quoteAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return out
}

// ---------------------------------------------------------------------------
// Per-stub-type validation
//
// The `_func` / set-export rule above is deliberately language-agnostic: a name
// legal today must not become a compile error the moment stub_type changes.
// The checks below are the opposite — they are about the *one* generator a
// config actually targets, and enforcing them across all six would reject
// configs that are perfectly fine. Two concrete reasons this distinction was
// drawn (decision 2026-08-20):
//
//   - `import_module: "my-mod"` is invalid Rust (`pub mod my-mod`) and invalid
//     Go (`package my-mod`), but a JS/TS stub never emits it at all, so a
//     hyphenated module name is legitimate for a JS/TS config.
//   - The generators emit different helper names and apply different name
//     transforms, so the collision surface is genuinely per-language.
//
// Everything here is keyed off ResolveStubType(cfg). A config with neither
// stub_type nor a stub_file extension generates nothing, so none of it applies.

// stubSharedSymbols MIRRORS generate.sharedSymbols — the identifiers a
// generated file declares that the user did not name, and therefore the ones
// two stubs in one package collide on and `namespace:` rewrites.
//
// It is a mirror rather than the original because generate imports config and
// not the reverse. generate pins the two against each other
// (TestSharedSymbolsMirrorIsInStep), which is the only thing that keeps a copy
// honest.
var stubSharedSymbols = map[string][]string{
	"go": {"Span", "ErrOutOfMemory", "ErrMalformedCache", "ErrOutOfOrder", "SetMatch",
		"searchBlock", "searchNotes", "searchBTMemo", "ffi_regexped_search",
		"rxMemHeld", "rxMemTake", "rxMemGive", "rxMaxMemory", "rxModuleMemory", "rxStreamError"},
	"ts": {"SetMatch"},
	"as": {"SetMatch", "RX_ERR_OUT_OF_MEMORY", "RX_ERR_MALFORMED_CACHE", "RX_ERR_OUT_OF_ORDER", "RX_ITER_ERROR",
		"STEP_DONE", "STEP_MATCH", "STEP_NEED_INPUT", "PUSH_COMPLETE", "GROUP_UNSET",
		"RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR", "RX_ERR_POSITION_OVERFLOW",
		"RX_ERR_INPUT_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD", "RX_ERR_PENDING_STARTS_CAP", "RX_ERR_BAD_BATCH_SIZE"},
	"c": {
		"rx_match_t", "rx_group_t", "rx_set_match_t",
		"RX_ERR_OUT_OF_MEMORY", "RX_ERR_MALFORMED_CACHE", "RX_ERR_OUT_OF_ORDER", "RX_ERR_NULL_ARG", "RX_ERR_RANGE",
		"REGEXPED_TYPES_DEFINED", "rx_search_set_",
		"RX_STREAM_DEFINED", "RX_STREAM_ALLOC", "RX_STEP_MATCH", "RX_STEP_NEED_INPUT", "RX_STEP_DONE",
		"RX_PUSH_COMPLETE", "RX_ERR_BLOCK_TOO_SMALL", "RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR",
		"RX_ERR_POSITION_OVERFLOW", "RX_ERR_INPUT_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD", "RX_ERR_PENDING_STARTS_CAP", "RX_ERR_BAD_BATCH_SIZE",
		"rx_stream_copy_", "RX_STREAM_COPY_", "RX_STREAM_MOVE_",
		"rx_stream_group_t", "RX_GROUP_UNSET",
	},
	// Rust is deliberately absent from the SHARED list for the same reason it
	// is in generate: `pub mod <import_module>` isolates every stub. Its own
	// declarations are still denied below.
}

// stubPrivateHelpers are the other module-scope names a generator emits that a
// user export can duplicate: file-private helpers, and declarations the
// namespace key does not rewrite.
//
// The JS/TS list is the real set of top-level names genJSStubFile emits, not a
// sample. It was three renames out of date — `_w`, `_resize`, `_inBase` and
// `_outBase` are gone and eleven helpers were missing — which is exactly the
// drift this check exists to prevent.
//
// Names are denied unconditionally rather than conditioned on the current set
// list: otherwise a config that generates fine today starts failing when a set
// is added later, the churn this whole file exists to prevent.
var stubPrivateHelpers = map[string][]string{
	"js": {
		"init", "_exp", "_mem", "_staticTop", "_bump", "_regs", "_enc",
		"_align", "_grow", "_write", "_stage", "_open", "_close",
		"_att", "_notes", "_btmemo", "_lazy", "_offset", "_u32",
		// A streaming config's (js_stream.go): `find_func: _resize` gave a
		// module with two functions of that name, which does not parse.
		"_ex", "_streamError", "_streamErrors", "_region", "_giveTop", "_resize", "_drop", "_units",
		"_RxFindStream", "_RxOneShotStream", "_RxMatchStream",
	},
	// Go declares no private helpers of its own, but `init` is reserved by the
	// LANGUAGE: `func init(input []byte) (uint, bool, error)` is a compile
	// error, since Go's init takes no arguments and returns nothing.
	"go": {"init"},
	// The C COMPONENT stub's file-scope helpers. NOT namespaced on purpose: the
	// mark and release are shared by name between every regexped stub in one
	// guest, so they track the heap of the one cabi_realloc the linker keeps.
	"c": {
		"cabi_realloc", "regexped_cabi_mark", "regexped_cabi_release", "regexped_cabi_foreign_allocator",
		"rx_cabi_heap", "rx_cabi_used", "rx_cabi_copy", "rx_cabi_u32", "RX_CABI_EXPECT_OURS",
		"rx_search_notes_", "rx_search_btmemo_",
		// The header's square root, a macro: `match_func: rx_sqrt_` would be
		// expanded as one.
		"rx_sqrt_",
		// The .c file's own: the max_memory count (memcount.go) and the
		// libc test in front of the weak memset.
		"rx_mem_held_", "rx_mem_take_", "rx_mem_give_", "rx_max_memory_", "rx_module_memory_", "RX_LIBC_",
	},
	"rust": {"Span", "Error", "Result", "SetMatch", "SearchBlock", "search_notes", "search_btmemo", "ffi_regexped_search",
		// The max_memory count (memcount.go) and the stream errors' lookup.
		"rx_take", "rx_give", "RX_HELD", "RX_MAX_MEMORY", "RX_MODULE_MEMORY", "rx_stream_error"},
	"as": {"Span", "_ffi_regexped_search", "_searchNotes", "_searchBTMemo",
		// The max_memory count and the zeroed allocation (memcount.go).
		"_rxMemHeld", "_rxMemTake", "_rxMemGive", "_RX_MAX_MEMORY", "_RX_MODULE_MEMORY", "_rxZeroed", "_RX_REFUSED"},
}

func init() { stubPrivateHelpers["ts"] = stubPrivateHelpers["js"] }

// stubScopeNames are names a generated file brings into scope WITHOUT
// declaring them itself — Go's imported packages, the C header's standard
// headers — each with what it is, for the message. An export of the same name
// passed validation and gave a file that does not build: `find_func: errors`
// declares `func errors` beside `import "errors"`, and `match_func: free`
// clashes with <stdlib.h>, which the C header includes when the answer cache
// is enabled. Denied unconditionally, like the helpers: the C list does not
// depend on whether this config has an overlapping set today.
var stubScopeNames = map[string]map[string]string{
	"go": {
		"errors": `the "errors" package the Go stub imports`,
		"iter":   `the "iter" package the Go stub imports`,
		"unsafe": `the "unsafe" package the Go stub imports`,
	},
	"c": cHeaderScopeNames(),
}

// cHeaderScopeNames is every name <stddef.h> and <stdlib.h> declare (C11).
func cHeaderScopeNames() map[string]string {
	out := map[string]string{}
	for _, n := range []string{"size_t", "ptrdiff_t", "wchar_t", "max_align_t", "NULL", "offsetof"} {
		out[n] = "<stddef.h>'s " + n + ", which the C header includes"
	}
	for _, n := range []string{
		"malloc", "calloc", "realloc", "free", "aligned_alloc",
		"abort", "exit", "_Exit", "quick_exit", "at_quick_exit", "atexit", "getenv", "system",
		"bsearch", "qsort", "abs", "labs", "llabs", "div", "ldiv", "lldiv", "rand", "srand",
		"atof", "atoi", "atol", "atoll", "strtod", "strtof", "strtold", "strtol", "strtoll", "strtoul", "strtoull",
		"mblen", "mbtowc", "wctomb", "mbstowcs", "wcstombs",
		"div_t", "ldiv_t", "lldiv_t", "EXIT_SUCCESS", "EXIT_FAILURE", "RAND_MAX", "MB_CUR_MAX",
	} {
		out[n] = "<stdlib.h>'s " + n + ", which the C header includes when the answer cache is enabled"
	}
	return out
}

// stubHelperNames is every module-scope name stubType's generator declares for
// itself: the shared symbols plus the private helpers.
func stubHelperNames(stubType string) []string {
	out := append([]string(nil), stubSharedSymbols[stubType]...)
	out = append(out, streamSharedSymbols[stubType]...)
	return append(out, stubPrivateHelpers[stubType]...)
}

// streamSharedSymbols are the names a STREAMING stub declares that the user
// did not name: the step and push types, their constants and the stream
// errors. Go's take the `namespace:` prefix (go_stream.go names each through
// namespaced), C's and AssemblyScript's constants are in stubSharedSymbols
// above; the JS and TS ones are emitted as written here. Kept apart from
// stubSharedSymbols because that list mirrors the one applyNamespace
// rewrites. Denied unconditionally, as the helpers are: turning streaming on
// must not make a working config's export names collide.
var streamSharedSymbols = map[string][]string{
	"rust": {"Step", "Pushed"},
	"go": {"Step", "StepKind", "StepMatch", "StepNeedInput", "StepDone", "StreamSpan",
		"ErrStreamFinished", "ErrBelowFloor", "ErrPositionOverflow", "ErrInputBufferCap",
		"ErrRebaseNotNow", "ErrAttemptTooOld", "ErrPendingStartsCap", "ErrBadBatchSize", "ErrStreamStatus"},
	"js": {"STEP_MATCH", "STEP_NEED_INPUT", "STEP_DONE", "PUSH_COMPLETE"},
	"ts": {"STEP_MATCH", "STEP_NEED_INPUT", "STEP_DONE", "PUSH_COMPLETE"},
	"as": {"Step", "STEP_MATCH", "STEP_NEED_INPUT", "STEP_DONE", "PUSH_COMPLETE",
		"RX_ERR_STREAM_FINISHED", "RX_ERR_BELOW_FLOOR", "RX_ERR_POSITION_OVERFLOW",
		"RX_ERR_INPUT_BUFFER_CAP", "RX_ERR_REBASE_NOT_NOW", "RX_ERR_ATTEMPT_TOO_OLD", "RX_ERR_PENDING_STARTS_CAP", "RX_ERR_BAD_BATCH_SIZE"},
	"c": {"RX_STEP_MATCH", "RX_STEP_NEED_INPUT", "RX_STEP_DONE", "RX_PUSH_COMPLETE"},
}

// StubSharedSymbolsForValidation exposes the mirror above so the generate
// package can pin it against the list the generators really use. Not part of
// the config API otherwise.
func StubSharedSymbolsForValidation(stubType string) []string {
	return append([]string(nil), stubSharedSymbols[stubType]...)
}

// rustTransformedReserved are names the Rust generator's PascalCase transform
// can produce a collision with. Rust's iterator types get an "Iter" suffix, so
// only the verbatim struct name can collide.
var rustTransformedReserved = []string{"SetMatch"}

// ResolveStubType determines the stub type from cfg.StubType or the extension
// of cfg.StubFile. Returns one of "rust", "go", "js", "ts", "c", "as", or an
// error. generate.ResolveStubType delegates here so validation and generation
// can never disagree about which language a config targets.
func ResolveStubType(cfg BuildConfig) (string, error) {
	if cfg.StubType != "" {
		switch cfg.StubType {
		case "rust", "js", "ts", "go", "c", "as", "wit":
			return cfg.StubType, nil
		default:
			return "", fmt.Errorf("unknown stub_type %q (expected rust, js, ts, go, c, as, or wit)", cfg.StubType)
		}
	}
	switch strings.ToLower(filepath.Ext(cfg.StubFile)) {
	case ".rs":
		return "rust", nil
	case ".js":
		return "js", nil
	case ".ts":
		return "ts", nil
	case ".go":
		return "go", nil
	case ".h":
		return "c", nil
	case ".wit":
		return "wit", nil
	default:
		return "", fmt.Errorf("cannot infer stub type from %q: set stub_type in config (rust, js, ts, go, c, as, or wit)", cfg.StubFile)
	}
}

// exportRef is one user-supplied export name together with a human-readable
// description of where it came from, for error messages.
type exportRef struct {
	owner string // e.g. `pattern "url"` or `set "keywords"`
	field string // e.g. "find_func"
	name  string
}

// allExportRefs returns every user-supplied export name in cfg, in config
// order. Empty fields are skipped.
func allExportRefs(cfg *BuildConfig) []exportRef {
	var refs []exportRef
	for _, re := range cfg.Patterns {
		owner := re.Owner()
		for _, f := range []struct{ field, name string }{
			{"match_func", re.MatchFunc},
			{"find_func", re.FindFunc},
			{"groups_func", re.GroupsFunc},
		} {
			if f.name != "" {
				refs = append(refs, exportRef{owner, f.field, f.name})
			}
		}
	}
	for _, s := range cfg.Sets {
		owner := fmt.Sprintf("set %q", s.Name)
		for _, c := range s.Capabilities() {
			refs = append(refs, exportRef{owner, c.Field, c.Name})
		}
	}
	return refs
}

// validateIdentShape applies only the character-shape rule, without the
// reserved-word union. Used by the per-language import_module checks, which
// need their own language's keyword list rather than the union.
func validateIdentShape(name string) error {
	if name == "" {
		return fmt.Errorf("must not be empty")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return fmt.Errorf("must not start with a digit (allowed: ASCII letters, digits and underscore, not starting with a digit)")
			}
		default:
			return fmt.Errorf("contains invalid character %q at offset %d (allowed: ASCII letters, digits and underscore, not starting with a digit)", string(name[i]), i)
		}
	}
	return nil
}

// keywordSets maps a stub type to that language's own keyword set, for the
// checks that must not use the cross-language union.
var keywordSets = map[string]map[string]bool{}

func init() {
	add := func(k string, lists ...[]string) {
		m := map[string]bool{}
		for _, l := range lists {
			for _, w := range l {
				m[w] = true
			}
		}
		keywordSets[k] = m
	}
	add("rust", rustKeywords)
	add("go", goKeywords)
	add("c", cKeywords)
	add("js", jsKeywords)
	add("ts", jsKeywords, tsKeywords)
	add("as", jsKeywords, tsKeywords)
}

// validateImportModule checks the name a generator will emit against the
// requirements of the one generator stubType selects.
//
//   - rust: `pub mod <name>` — needs a real Rust identifier. The name is
//     `rust_module`, falling back to `import_module`.
//   - go:   `package <name>` when the stub lands in a directory of that name
//     (generate/go_stub.go:17-20) — needs a real Go identifier. The name is
//     `go_package`, falling back to `import_module`.
//   - c/as: `import_module` itself, emitted only inside a quoted attribute
//     string (`import_module("<name>")`, `@external("<name>", …)`) — anything
//     that cannot survive a C/TS string literal breaks the file, and a bare
//     `"` is an injection vector.
//   - js/ts: nothing emitted. No constraint at all.
//
// The identifier rules apply to the EFFECTIVE value, not to `import_module`:
// a config that sets neither role key still gets exactly the errors it always
// got, because the effective value IS `import_module` — while setting
// `rust_module`/`go_package` is now the escape hatch for a wire name that is
// a keyword or carries an underscore.
func validateImportModule(cfg *BuildConfig, stubType string) []string {
	switch stubType {
	case "rust", "go":
		field, name := "rust_module", cfg.RustModuleName()
		emitted := "`pub mod`"
		if stubType == "go" {
			field, emitted = "go_package", "`package`"
			name = cfg.GoPackageName()
		}
		if name == "" {
			return nil // required-ness is main.go's check, not this one
		}
		// Name whichever key actually carries the value, so the message points
		// at the line the user has to edit.
		src := field
		if (stubType == "rust" && cfg.RustModule == "") || (stubType == "go" && cfg.GoPackage == "") {
			src = "import_module"
		}
		if err := validateIdentShape(name); err != nil {
			return []string{fmt.Sprintf("%s %q %v (it is emitted as a %s identifier for stub_type %q; set %s to override)",
				src, name, err, emitted, stubType, field)}
		}
		if keywordSets[stubType][name] {
			return []string{fmt.Sprintf("%s %q is a reserved word in %s, and is emitted as a %s identifier (set %s to override)",
				src, name, stubType, emitted, field)}
		}
	case "c", "as":
		name := cfg.ImportModule
		if name == "" {
			return nil
		}
		for i := 0; i < len(name); i++ {
			if c := name[i]; c == '"' || c == '\\' || c < 0x20 || c == 0x7F {
				return []string{fmt.Sprintf("import_module %q contains %q at offset %d, which cannot appear in the quoted import attribute the %s generator emits",
					name, string(rune(c)), i, stubType)}
			}
		}
	}
	return nil
}

// validateExportsForStubType applies the collision checks that are specific to
// one generator.
func validateExportsForStubType(cfg *BuildConfig, stubType string) []string {
	var problems []string
	refs := allExportRefs(cfg)

	// (1) Collisions with names the generator emits for itself. Every language
	// including C and Go, which had no such check at all: `rx_match_t` and
	// `pattern_name` are valid C identifiers, and an export named `Span` was a
	// duplicate Go type declaration nothing diagnosed.
	{
		deny := map[string]bool{}
		for _, h := range stubHelperNames(stubType) {
			deny[h] = true
		}
		for _, r := range refs {
			if deny[r.name] {
				problems = append(problems, fmt.Sprintf("%s: %s %q collides with a name the %s stub generator emits itself; pick another name",
					r.owner, r.field, r.name, stubType))
			}
		}
		for _, r := range refs {
			if what, ok := stubScopeNames[stubType][r.name]; ok {
				problems = append(problems, fmt.Sprintf("%s: %s %q collides with %s, so the generated file would not build; pick another name",
					r.owner, r.field, r.name, what))
			}
		}
	}

	// (2) Collisions with the generated private FFI binding. Rust emits
	// `ffi_<export>` alongside `pub fn <export>`, Go emits `ffi_<export>` for the
	// //go:wasmimport shim, and C emits `ffi_<export>` for its import — plus, in
	// the component format, `ffi_<find>__res_new` / `__res_next` / `__res_drop`
	// for a set scanner's resource. An export literally named `ffi_x` duplicates
	// one of them.
	if stubType == "rust" || stubType == "go" || stubType == "c" {
		for _, r := range refs {
			if strings.HasPrefix(r.name, "ffi_") {
				problems = append(problems, fmt.Sprintf("%s: %s %q must not start with \"ffi_\": the %s generator emits ffi_<export> for its private FFI binding, so this name can collide with the shim for export %q",
					r.owner, r.field, r.name, stubType, strings.TrimPrefix(r.name, "ffi_")))
			}
		}
	}

	// (3) Collisions created by the RUST generator's name transform: two
	// exports differing only in shape (`a_b` and `aB`) collapse to one
	// PascalCase iterator TYPE (`ABIter`), so both cannot exist in one module.
	//
	// GO IS NOT HERE. Its names have been verbatim so
	// Pascal-folding them rejected valid configs (`url_match` + `urlMatch` are
	// two perfectly good Go functions) while MISSING the collision Go really
	// has — an export literally named `fooIter` against the `type fooIter`
	// that `find_func: foo` declares. That is check (3b) below.
	if stubType == "rust" {
		seen := map[string]exportRef{}
		for _, r := range refs {
			// The iterator type, not the function: two exports may share a
			// PascalCase form without colliding unless both declare one.
			pub := pascalCase(r.name)
			if prior, dup := seen[pub]; dup {
				problems = append(problems, fmt.Sprintf("%s: %s %q and %s %s %q are distinct WASM exports but both generate %s %q; rename one",
					r.owner, r.field, r.name, prior.owner, prior.field, prior.name, stubType, pub+"Iter"))
				continue
			}
			seen[pub] = r
			for _, res := range rustTransformedReserved {
				if pub == res {
					problems = append(problems, fmt.Sprintf("%s: %s %q generates %s %q, which is the name of a type the %s stub generator declares for sets",
						r.owner, r.field, r.name, stubType, pub, stubType))
				}
			}
		}
	}

	// (3b) Go's real collision surface, compared VERBATIM. Every find or
	// groups export X also declares `type XIter`; an export literally named
	// XIter duplicates it. AssemblyScript has the same shape with a
	// PascalCase iterator name.
	if stubType == "go" || stubType == "as" {
		iterOf := func(name string) string {
			if stubType == "as" {
				return pascalCase(name) + "Iter"
			}
			return name + "Iter"
		}
		deny := map[string]exportRef{}
		for _, r := range refs {
			if r.field == "find_func" || r.field == "groups_func" || r.field == "find" {
				deny[iterOf(r.name)] = r
			}
		}
		for _, r := range refs {
			emitted := r.name
			if stubType == "as" {
				emitted = pascalCase(r.name)
			}
			if owner, clash := deny[emitted]; clash && owner.name != r.name {
				problems = append(problems, fmt.Sprintf("%s: %s %q collides with the iterator type the %s generator declares for %s %s %q; rename one",
					r.owner, r.field, r.name, stubType, owner.owner, owner.field, owner.name))
			}
		}
	}

	// (3c) The STREAM type a streaming export declares, by the same rule as
	// the iterator type: Go and TypeScript `<f>Stream`, AssemblyScript the
	// PascalCase form plus `Stream`. Reserved for every export that CAN
	// stream, whether or not its entry streams today, so turning streaming on
	// never makes a working config's names collide. (Rust's `<F>Stream` is a
	// type and its exports are functions, which Rust keeps apart; C's
	// `rx_<f>_stream_t` is in derivedHelperNames.)
	if stubType == "go" || stubType == "ts" || stubType == "as" {
		streamOf := func(name string) string {
			if stubType == "as" {
				return pascalCase(name) + "Stream"
			}
			return name + "Stream"
		}
		deny := map[string]exportRef{}
		for _, r := range refs {
			deny[streamOf(r.name)] = r
		}
		for _, r := range refs {
			emitted := r.name
			if stubType == "as" {
				emitted = pascalCase(r.name)
			}
			if owner, clash := deny[emitted]; clash && owner.name != r.name {
				problems = append(problems, fmt.Sprintf("%s: %s %q collides with the stream type the %s generator declares for %s %s %q when it streams; rename one",
					r.owner, r.field, r.name, stubType, owner.owner, owner.field, owner.name))
			}
		}
	}

	// (4) Collisions with the constants a generator derives from a SET NAME.
	// Unlike (1), these are not a fixed list: `<SET>_PATTERN_COUNT` and its
	// three siblings are built from the set's own name, so what is reserved
	// depends on the config. Without this check a TS config with a set named
	// `scanner` and a capability exported as `scannerPatternCount` passes
	// validation and then emits both `export const scannerPatternCount` and
	// `export function scannerPatternCount`, which tsc rejects with no
	// diagnostic from us. See setDerivedNames for why all four are reserved
	// even when the set declares no find_batch.
	//
	// Compared against the same form the generator emits the export under,
	// which is the export name VERBATIM in every language.
	{
		deny := map[string]SetConfig{}
		for _, s := range cfg.Sets {
			for _, n := range setDerivedNames(s, stubType) {
				deny[n] = s
			}
		}
		for _, r := range refs {
			// Every generator emits the export name VERBATIM, Go included
			// verbatim — the Pascal-cased comparison that used to
			// live here flagged names verbatim emission cannot collide.
			emitted := r.name
			if s, clash := deny[emitted]; clash {
				problems = append(problems, fmt.Sprintf("%s: %s %q generates %s %q, which is also a name the %s stub generator derives from set %q; rename one",
					r.owner, r.field, r.name, stubType, emitted, stubType, s.Name))
			}
		}
	}

	// (5) Collisions with symbols a generator DERIVES from another export's
	// name. `groups_func: parse` emits parse_count / parse_index / parse_names
	// (+ parse_indices in JS/TS, parse_iter in AS); a second entry with
	// `match_func: parse_index` passes every check above and then duplicates
	// the symbol, with no diagnostic from us. Rust's per-stub `pub mod` does
	// not isolate these: they are inside the same module.
	//
	// Also one INDEX CONSTANT per named capture group of a groups_func, in
	// C, Rust, Go and AssemblyScript: `groups_func: kv` over `(?P<k>…)`
	// declares `kv_k`.
	{
		deny := map[string]exportRef{}
		for _, r := range refs {
			for _, suf := range derivedExportSuffixes(r.field, stubType) {
				deny[derivedName(r.name, suf)] = r
			}
			for _, n := range derivedHelperNames(r.field, r.name, stubType) {
				deny[n] = r
			}
		}
		if stubType == "c" || stubType == "rust" || stubType == "go" || stubType == "as" {
			for _, re := range cfg.Patterns {
				if re.GroupsFunc == "" {
					continue
				}
				owner := exportRef{re.Owner(), "groups_func", re.GroupsFunc}
				for _, g := range namedCaptureGroups(re.Regexp) {
					deny[derivedName(re.GroupsFunc, g)] = owner
				}
			}
		}
		for _, r := range refs {
			if owner, clash := deny[r.name]; clash && owner.name != r.name {
				problems = append(problems, fmt.Sprintf("%s: %s %q collides with a symbol the %s generator derives from %s %s %q; rename one",
					r.owner, r.field, r.name, stubType, owner.owner, owner.field, owner.name))
			}
		}
	}

	return problems
}

// derivedExportSuffixes lists the suffixes stubType's generator appends to one
// export's name. Mirrors the derivedConstName/derivedFuncName call sites in
// generate/{rust,go,c,as,js,ts}_stub.go.
func derivedExportSuffixes(field, stubType string) []string {
	switch field {
	case "groups_func":
		switch stubType {
		case "js", "ts":
			return []string{"indices"}
		case "as":
			return []string{"count", "index", "names", "iter"}
		default:
			return []string{"count", "index", "names"}
		}
	case "find_func", "find":
		if stubType == "as" {
			return []string{"iter"}
		}
		return nil
	}
	return nil
}

// derivedHelperNames lists the helpers a generator names after an export
// VERBATIM — fixed affixes, whatever the export's style — unlike the
// derivedExportSuffixes ones, which follow it. C gives every match_func,
// find_func and groups_func its import `_ffi_<name>`, every find_func and
// groups_func an iterator type and its functions, every groups_func its
// `<NAME>_GROUPS` count macro, and a set's `find` its scanner functions and
// the answer cache's sizing helpers; Rust gives a set's `find` the cache's
// plan function; AssemblyScript names its imports `_ffi_<name>` for a pattern
// export and `ffi_<name>` for a set capability. Each is emitted whether or not this config needs it (a set
// with no cache, a pattern with no notes), so each is denied unconditionally,
// as the private helpers are.
func derivedHelperNames(field, name, stubType string) []string {
	out := baseHelperNames(field, name, stubType)
	switch stubType {
	case "c":
		out = append(out, cStreamNames(field, name)...)
	case "as":
		// A stream's imports, `ffi_<export>` for a pattern and a set alike.
		for _, n := range StreamExportNames(field, name) {
			out = append(out, "ffi_"+n)
		}
	case "rust":
		// A find stream's limits (rust_stream.go).
		if IsFindStreamField(field) {
			out = append(out, name+"_INPUT_LIMIT", name+"_NOTES_MAX")
		}
	}
	return out
}

// cStreamNames is what the C stub declares for a streaming export `<f>`: the
// stream type and the functions the caller calls — open, push, step, finish,
// close, rebase where the stream has one, and for a find stream the
// caller-owned buffers' setters and sizes — and the import `_ffi_<export>` of
// each of the module's stream exports. Reserved for every export that can
// stream, whether or not its entry streams today.
func cStreamNames(field, name string) []string {
	out := []string{"rx_" + name + "_stream_t", name + "_open", name + "_push", name + "_step", name + "_finish", name + "_close",
		// The .c file's own statics (c_stream.go, c_component_stream.go): the
		// header's prototype of an export, or a group's index macro, of the
		// same name breaks them.
		name + "_take_", name + "_give_", name + "_answers_", name + "_grow_", name + "_one_"}
	for _, n := range StreamExportNames(field, name) {
		out = append(out, "_ffi_"+n)
	}
	if field == "match_func" || IsFindStreamField(field) {
		out = append(out, name+"_rebase")
	}
	if IsFindStreamField(field) {
		out = append(out, name+"_set_input", name+"_set_notes", name+"_input_min", name+"_notes_max", name+"_batch_open")
	}
	return out
}

// baseHelperNames is derivedHelperNames without the stream names.
func baseHelperNames(field, name, stubType string) []string {
	switch stubType {
	case "c":
		iter := []string{name + "_init", name + "_next", name + "_free", name + "_notes_bytes", name + "_set_notes",
			"rx_" + name + "_iter_t", "_ffi_" + name}
		switch field {
		case "match_func":
			return []string{"_ffi_" + name}
		case "find_func":
			return iter
		case "groups_func":
			return append(iter, strings.ToUpper(name)+"_GROUPS")
		case "find":
			return []string{name + "_init", name + "_free", name + "_notes_bytes", name + "_set_notes",
				name + "_cache_bytes", name + "_set_cache",
				"rx_" + name + "_cache_plan_", "rx_" + name + "_cache_only_", "rx_" + name + "_cache_head_",
				"rx_" + name + "_given_at_"}
		}
	case "rust":
		if field == "find" {
			return []string{"rx_" + name + "_cache_plan_", "rx_" + name + "_cache_only_"}
		}
	case "as":
		switch field {
		case "groups_func":
			// Its import, the group count and the capture accessor.
			return []string{"_ffi_" + name, strings.ToUpper(name) + "_GROUPS", name + "_capture"}
		case "match_func", "find_func":
			return []string{"_ffi_" + name}
		case "match_any", "match_all", "scan_any", "scan_all", "find":
			return []string{"ffi_" + name}
		}
	}
	return nil
}

// namedCaptureGroups lists the names of pattern's named capture groups, each
// once; none when it does not parse (reporting that is compile's job).
func namedCaptureGroups(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	var walk func(*syntax.Regexp)
	walk = func(r *syntax.Regexp) {
		if r.Op == syntax.OpCapture && r.Name != "" && !seen[r.Name] {
			seen[r.Name] = true
			names = append(names, r.Name)
		}
		for _, sub := range r.Sub {
			walk(sub)
		}
	}
	walk(re)
	return names
}

// derivedName reproduces generate.derivedFuncName: a name in the base's own
// style, snake_case appending `_suffix` and camelCase appending `Suffix`.
// Pinned against the generator by TestDerivedNameMatchesGenerator.
func derivedName(base, suffix string) string {
	if suffix == "" {
		return base
	}
	if isCamelStyleName(base) {
		return base + strings.ToUpper(suffix[:1]) + suffix[1:]
	}
	return base + "_" + suffix
}

// isCamelStyleName mirrors generate.isCamelStyle: an underscore anywhere
// settles a name as snake, otherwise an uppercase letter after the first
// character settles it as camel.
func isCamelStyleName(name string) bool {
	if strings.Contains(name, "_") {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' {
			return true
		}
	}
	return false
}

// The three set-name stem transforms. Each generator names its per-set
// constants by applying one of these to SanitizeSetName(set.Name); they live
// here, and generate/set_stub.go delegates to them, for the reason
// SanitizeSetName gives — a transform each side derives independently is a
// transform that can drift, and setDerivedNames below has to reproduce the
// generators' output EXACTLY or the check it feeds is theatre.

// ScreamingSetName returns the SCREAMING_SNAKE_CASE stem the Rust, C and
// AssemblyScript generators build their per-set constants from, inserting an
// underscore at lower→upper transitions so "sqlValidator" becomes
// "SQL_VALIDATOR" rather than "SQLVALIDATOR".
func ScreamingSetName(name string) string {
	base := SanitizeSetName(name)
	var out []rune
	for i, c := range base {
		if i > 0 && c >= 'A' && c <= 'Z' {
			prev := rune(base[i-1])
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
				out = append(out, '_')
			}
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

// PascalSetName returns the PascalCase stem the Go generator uses.
func PascalSetName(name string) string { return pascalCase(SanitizeSetName(name)) }

// CamelSetName returns the camelCase stem the JS and TS generators use.
func CamelSetName(name string) string {
	p := PascalSetName(name)
	if p == "" {
		return p
	}
	r := []rune(p)
	if r[0] >= 'A' && r[0] <= 'Z' {
		r[0] += 'a' - 'A'
	}
	return string(r)
}

// setDerivedNames returns the module-scope names stubType's generator
// synthesizes from one set's NAME — the pattern-count and id-space constants,
// JS/TS's batch-size limit, the `emit_name_map: true` lookup
// (SetPatternNameFunc), and C's scanner type `rx_<set>_scanner_t` (declared
// for a set with `find`, reserved for every set, so adding `find` never breaks
// a working config).
//
// The lookup is reserved whether or not the set asks for it, for the same
// reason as the batch constant: adding `emit_name_map: true` to a working
// config must not turn a valid export name into a collision.
//
// The batch constant is reserved whether or not the set carries
// `hints: [batch-find]` today, for the reason jsHelperNames denies its list
// unconditionally: conditioning the check on the hint would mean ADDING the
// hint to a working config turns a valid export name into a collision.
//
// It is reserved in every language even though only JS/TS emits it. Decision
// (11) keys batching on the hint and never on stub_type, precisely so that
// changing stub_type cannot break a working config — reserving the name in
// only two of the six would reintroduce exactly that.
//
// This check cannot be name-independent the way the others are: what a set is
// called decides what its constants are called, so unlike the helper lists this
// one has to be computed from cfg.Sets.
func setDerivedNames(s SetConfig, stubType string) []string {
	var stem string
	var suffixes []string
	switch stubType {
	case "rust", "c", "as":
		stem, suffixes = ScreamingSetName(s.Name), []string{
			"_PATTERN_COUNT", "_ID_SPACE", "_BATCH_MAX_SIZE"}
	case "go":
		stem, suffixes = PascalSetName(s.Name), []string{
			"PatternCount", "IDSpace", "BatchMaxSize"}
	case "js", "ts":
		stem, suffixes = CamelSetName(s.Name), []string{
			"PatternCount", "IdSpace", "BatchMaxSize"}
	default:
		return nil
	}
	out := make([]string, len(suffixes), len(suffixes)+2)
	for i, suf := range suffixes {
		out[i] = stem + suf
	}
	out = append(out, SetPatternNameFunc(s.Name, stubType))
	if stubType == "c" {
		out = append(out, "rx_"+SanitizeSetName(s.Name)+"_scanner_t")
	}
	return out
}

// SetPatternNameFunc is the name of the lookup a set with `emit_name_map:
// true` gets in stubType's stub: pattern id → that member's `name:`, "" for
// an unnamed member, an inline regexp, or an id the set does not hold. It is
// named from the set like the set's other derived symbols, so each set has
// its own — its inline regexps' ids are numbered per set and mean different
// regexps in different sets. "" for a stub type that emits none.
func SetPatternNameFunc(setName, stubType string) string {
	switch stubType {
	case "rust":
		return strings.ToLower(ScreamingSetName(setName)) + "_pattern_name"
	case "c":
		return "rx_" + SanitizeSetName(setName) + "_pattern_name"
	case "go":
		return PascalSetName(setName) + "PatternName"
	case "js", "ts", "as":
		return CamelSetName(setName) + "PatternName"
	}
	return ""
}

// SetDerivedNamesForValidation exposes setDerivedNames so the generate package
// — which can import config, but not the reverse — can pin this list against
// the constants the generators really emit. The stems cannot drift (the
// generators call the transforms above), but the four SUFFIXES are written out
// on both sides, and a reserved name that no generator emits is as broken as an
// emitted one that is not reserved. Not part of the config API otherwise.
func SetDerivedNamesForValidation(s SetConfig, stubType string) []string {
	return setDerivedNames(s, stubType)
}

// PascalCaseForValidation exposes pascalCase so the generate package — which
// can import config, but not the reverse — can pin this copy against the real
// goPublicName/iterTypeName transforms. Not part of the config API otherwise.
func PascalCaseForValidation(s string) string { return pascalCase(s) }

// pascalCase mirrors generate.goPublicName and generate.iterTypeName (minus the
// "Iter" suffix): underscores are dropped and the following letter uppercased.
// It must stay in step with them — it exists here only because config cannot
// import generate. generate's TestConfigPascalCaseMatchesGenerators enforces
// that.
func pascalCase(s string) string {
	var b strings.Builder
	upper := true
	for _, c := range s {
		if c == '_' {
			upper = true
			continue
		}
		if upper {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			upper = false
		}
		b.WriteRune(c)
	}
	return b.String()
}

// DerivedNameForValidation exposes derivedName so the generate package can pin
// it against generate.derivedFuncName. See StubSharedSymbolsForValidation for
// why the copy exists at all. Not part of the config API otherwise.
func DerivedNameForValidation(base, suffix string) string { return derivedName(base, suffix) }

// streamExportProblems refuses an export name that is also a module export a
// streaming export derives (StreamExportNames): `find_func: url` streams as
// url_open, url_push … and a second export named url_push would duplicate
// it. Reserved for every export that CAN stream, whether or not its entry
// streams today, so turning streaming on never makes a working config's names
// collide — the rule the `_batch` suffix follows.
func streamExportProblems(cfg *BuildConfig) []string {
	var problems []string
	refs := exportNameRefs(cfg)
	derived := map[string]exportRef{}
	for _, r := range refs {
		// No two exports derive one name: no suffix ends with another, so
		// a+s1 == b+s2 needs a == b, a duplicate reported elsewhere.
		for _, n := range StreamExportNames(r.field, r.name) {
			derived[n] = r
		}
	}
	for _, r := range refs {
		if owner, clash := derived[r.name]; clash {
			problems = append(problems, fmt.Sprintf("%s: %s %q collides with the export %q the streaming form of %s %s %q has; rename one",
				r.owner, r.field, r.name, r.name, owner.owner, owner.field, owner.name))
		}
	}
	return problems
}
