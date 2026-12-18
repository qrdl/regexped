package generate

import (
	"fmt"
	"github.com/qrdl/regexped/compile"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/qrdl/regexped/config"
	"github.com/qrdl/regexped/internal/abi"
)

// goStub generates a Go stub file (//go:build wasip1) for all regexp entries in cfg.
// out is the full output path for stub.go, or "-" for stdout.
// The Go package name is go_package, verbatim, when the config sets it.
// Otherwise it is import_module when the stub is placed in a subdirectory of
// that name, and "main" when it is not.
func goStub(cfg config.BuildConfig, out string) error {
	// `package` is a Go IDENTIFIER, so it takes go_package; the
	// //go:wasmimport lines keep the WIRE name. An explicit go_package is
	// never second-guessed: it used to become `main` too unless the stub's
	// directory happened to share its name, silently.
	pkgName := cfg.GoPackageName()
	if cfg.GoPackage == "" && filepath.Base(filepath.Dir(out)) != pkgName {
		pkgName = "main"
	}
	needsSpan := false
	for _, re := range cfg.Patterns {
		if re.GroupsFunc != "" {
			needsSpan = true
			break
		}
	}
	sizes := searchSizesFor(cfg)
	mc := memCountFor(cfg)
	singleBody, needsIter, err := genGoStubsBodyCounted(cfg.Patterns, cfg.ImportModule, sizes, mc)
	if err != nil {
		return fmt.Errorf("generate Go stub: %w", err)
	}
	shapes := newSetShapes(cfg)
	setBody, setNeedsIter, err := genGoSetBodyCounted(cfg, shapes, mc)
	if err != nil {
		return fmt.Errorf("generate Go stub: %w", err)
	}
	for _, s := range cfg.Sets {
		if s.Find != "" && !s.Streaming.On {
			blocks := sizes[s.Find].Blocks
			setBody = goSetWithBlocksCounted(setBody, s.Find, blocks, mc)
			setBody = goSetClose(setBody, s.Find, goSetFixedBytes(s, cfg, len(blocks)), len(blocks) > 0, mc)
		}
	}
	// A streaming pattern's streams (go_stream.go); a streaming set's are in
	// setBody.
	var streamBody strings.Builder
	for _, re := range cfg.Patterns {
		if !re.Streaming.On {
			continue
		}
		for _, x := range [][2]string{{"match_func", re.MatchFunc}, {"find_func", re.FindFunc}, {"groups_func", re.GroupsFunc}} {
			if x[1] == "" {
				continue
			}
			src, err := genGoStream(cfg, x[0], x[1], sizes[x[1]].Stream, mc)
			if err != nil {
				return fmt.Errorf("generate Go stub: %w", err)
			}
			streamBody.WriteString(src)
		}
	}
	singleBody += streamBody.String()
	if singleBody == "" && setBody == "" {
		return nil
	}
	needsIter = needsIter || setNeedsIter

	var sb strings.Builder
	sb.WriteString(lineCommentHeader + "\n")
	sb.WriteString("//go:build wasip1\n\n")
	fmt.Fprintf(&sb, "package %s\n\n", pkgName)
	// `math` is needed only by an overlapping set's cache sizing (the square
	// root), so it is imported only when one is emitted — an unused import is a
	// compile error in Go, which makes this conditional rather than cosmetic.
	needsMath := shapes.anyWantsCache()
	imports := []string{"errors"}
	if needsIter {
		imports = append(imports, "iter")
	}
	if needsMath {
		imports = append(imports, "math")
	}
	if goNeedsBits(cfg) {
		imports = append(imports, "math/bits")
	}
	imports = append(imports, "unsafe")
	sb.WriteString("import (\n")
	for _, im := range imports {
		fmt.Fprintf(&sb, "\t%q\n", im)
	}
	sb.WriteString(")\n\n")
	sb.WriteString(goErrorPreamble(cfg, needsSpan))
	if cfg.AnyStreaming() {
		sb.WriteString(goStreamShared(cfg))
	}
	sb.WriteString(goCountPreamble(mc))
	sb.WriteString(singleBody)
	sb.WriteString(setBody)
	warnUnexportedGoNames(cfg, pkgName)
	// One newline at the end, as gofmt leaves a file: the sections each end
	// with a blank line before the next.
	combined := strings.TrimRight(applyNamespace(cfg, "go", sb.String()), "\n") + "\n"

	if out == "-" {
		_, err := fmt.Print(combined)
		return err
	}
	return writeStub(out, []byte(combined))
}

// genGoSetBody generates Go set wrappers (body only, no file header or imports).
// Returns (body string, needsIter bool).
// Uses unified SetMatch for all match ops; SetAnchorMatch is removed.
func genGoSetBody(cfg config.BuildConfig, shapes *setShapes) (string, bool, error) {
	return genGoSetBodyCounted(cfg, shapes, nil)
}

// genGoSetBodyCounted is genGoSetBody with the max_memory count; nil mc means
// none.
func genGoSetBodyCounted(cfg config.BuildConfig, shapes *setShapes, mc *memCount) (string, bool, error) {
	if !hasSetExports(cfg) {
		return "", false, nil
	}
	var out strings.Builder
	fmt.Fprintf(&out, "// ---- set composition wrappers ----\n\n")
	fmt.Fprintf(&out, "// SetMatch is one match reported by a set Find iterator.\n"+
		"//\n"+
		"// Start and End are unsigned: an offset into the input cannot be negative,\n"+
		"// and the iterator reports absence by ending rather than by a sentinel, so\n"+
		"// nothing here needs a -1. PatternID stays signed because it is an id, not\n"+
		"// an offset.\ntype SetMatch struct {\n\tPatternID  int\n\tStart, End uint\n}\n\n")
	needsIter := false
	for setIdx, s := range cfg.Sets {
		n := patternsInSet(s, cfg)
		konst := pascalSet(s.Name) + "PatternCount"
		idN := idSpaceSize(s, cfg)
		idKonst := pascalSet(s.Name) + "IDSpace"
		takeBits, giveBits := goCallCount(mc, (idSpaceSize(s, cfg)+7)/8)
		wide := shapes.wideAll(setIdx)

		fmt.Fprintf(&out, "// %s is the number of patterns in set %q. It sizes the match buffer:\n// Find can report at most this many matches at one position.\nconst %s = %d\n\n", konst, s.Name, konst, n)
		fmt.Fprintf(&out, "// %s is one past the largest pattern id set %q can report. Pattern ids\n// index patterns: (then the set's own regexps:), so a set holding a few late-declared\n// patterns has a small count and a large id space. Everything indexed BY an\n// id \u2014 the gate array, the _all bitmask \u2014 is sized from this.\nconst %s = %d\n\n", idKonst, s.Name, idKonst, idN)

		if s.Streaming.On {
			// A streaming set's capabilities are all streams (go_stream.go).
			sizes := searchSizesFor(cfg)
			for _, c := range s.Capabilities() {
				src, err := genGoStream(cfg, c.Field, c.Name, sizes[c.Name].Stream, mc)
				if err != nil {
					return "", false, err
				}
				out.WriteString(src)
			}
			continue
		}
		imp := func(name, sig string) {
			fmt.Fprintf(&out, "//go:wasmimport %s %s\n//go:noescape\nfunc ffi_%s%s\n\n", cfg.ImportModule, name, name, sig)
		}
		// Parameter lists come from the ONE descriptor in set_stub.go; only
		// the Go spelling of each is decided here.
		setCaps := setCapabilities(s, cfg, wide)
		sig := func(kind string) string {
			capability := mustCapByKind(setCaps, kind, "Go")
			return "(" + capability.render(goABIParam, ", ") + ") " + goABIRet(capability.Ret)
		}

		if s.MatchAny != "" {
			imp(s.MatchAny, sig("match_any"))
			pub := s.MatchAny
			fmt.Fprintf(&out, `// %s returns the id of SOME pattern matching the whole input.
// A set is unordered, so which id you get is unspecified when several match.
//
// err is ErrOutOfMemory when the search could not get the memory it needed: the engine
// cannot tell whether the input matches, so ok=false — a definite "no" —
// would be a lie.
func %s(input []byte) (id int, ok bool, err error) {
	result := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)))
	// Tested EXACTLY, not as "negative": -1 is a real answer (nothing matched)
	// and the sentinel means the engine gave up. Folding the two — which this
	// did — turns "unknown" into a confident "no".
	if result == %d {
		return 0, false, ErrOutOfMemory
	}
	if result < 0 {
		return 0, false, nil
	}
	return int(result), true, nil
}

`, pub, pub, s.MatchAny, outOfMemory)
		}
		if s.MatchAll != "" {
			needsIter = true
			pub := s.MatchAll
			if wide {
				imp(s.MatchAll, sig("match_all"))
				fmt.Fprintf(&out, `// %s yields the id of every pattern matching the whole input.
//
// An iterator rather than a slice: the ABI hands back a bitmap whose set bits
// can be yielded lazily with nothing materialised, so a caller who only wants
// to know "any?" or to stop early allocates nothing. slices.Collect gives you
// a slice when you want one.
//
// The FFI call happens HERE, not per step, so the error is returned beside the
// iterator — the shape database/sql's Query has. Nothing after the call can
// fail, so the iterator itself is infallible.
func %s(input []byte) (iter.Seq[int], error) {
%s	bits := make([]byte, (%s+7)/8)
	// The wide form returns a count, so the sentinel is distinguishable:
	// overflow means the bitmap was never answered, not that it is empty.
	r := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)), unsafe.Pointer(&bits[0]))
%s	if r == %d {
		return nil, ErrOutOfMemory
	}
	return func(yield func(int) bool) {
		for patternID := 0; patternID < %s; patternID++ {
			if bits[patternID/8]&(1<<uint(patternID%%8)) != 0 {
				if !yield(patternID) {
					return
				}
			}
		}
	}, nil
}

`, pub, pub, takeBits, idKonst, s.MatchAll, giveBits, outOfMemory, idKonst)
			} else {
				imp(s.MatchAll, sig("match_all"))
				fmt.Fprintf(&out, `// %s yields the id of every pattern matching the whole input.
// See the wide form's comment for why this is an iterator.
func %s(input []byte) (iter.Seq[int], error) {
	raw := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)))
	// NO overflow sentinel here: the narrow form's return IS the bitmask, so
	// every 64-bit value is a legal answer. -2 is 0xFFFFFFFFFFFFFFFE — ids
	// 1..63 matched and id 0 did not — which a sentinel test would report as
	// an engine failure. The real sentinel cannot reach this form: the wide
	// form is chosen for any set with a Backtracking member.
	mask := uint64(raw)
	return func(yield func(int) bool) {
		for patternID := 0; patternID < %s; patternID++ {
			if mask&(1<<uint(patternID)) != 0 {
				if !yield(patternID) {
					return
				}
			}
		}
	}, nil
}

`, pub, pub, s.MatchAll, idKonst)
			}
		}
		if s.ScanAny != "" {
			imp(s.ScanAny, sig("scan_any"))
			pub := s.ScanAny
			fmt.Fprintf(&out, `// %s reports one pattern that matches somewhere at or after offset.
// Which id you get is unspecified when several patterns match; it names a
// genuinely matching pattern, and no position is reported.
func %s(input []byte, offset uint) (id int, ok bool, err error) {
	result := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)), int32(offset))
	// Tested exactly, not as "negative": -1 is a real answer (no pattern
	// matched), the sentinel means the engine gave up and the answer is unknown.
	if result == %d {
		return 0, false, ErrOutOfMemory
	}
	if result < 0 {
		return 0, false, nil
	}
	return int(result), true, nil
}

`, pub, pub, s.ScanAny, outOfMemory)
		}
		if s.ScanAll != "" {
			needsIter = true
			pub := s.ScanAll
			if wide {
				imp(s.ScanAll, sig("scan_all"))
				fmt.Fprintf(&out, `// %s yields the id of every pattern matching somewhere at or after offset.
func %s(input []byte, offset uint) (iter.Seq[int], error) {
%s	bits := make([]byte, (%s+7)/8)
	// The wide form returns a count, so the sentinel is distinguishable:
	// overflow means the bitmap was never answered, not that it is empty.
	r := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)), int32(offset), unsafe.Pointer(&bits[0]))
%s	if r == %d {
		return nil, ErrOutOfMemory
	}
	return func(yield func(int) bool) {
		for patternID := 0; patternID < %s; patternID++ {
			if bits[patternID/8]&(1<<uint(patternID%%8)) != 0 {
				if !yield(patternID) {
					return
				}
			}
		}
	}, nil
}

`, pub, pub, takeBits, idKonst, s.ScanAll, giveBits, outOfMemory, idKonst)
			} else {
				imp(s.ScanAll, sig("scan_all"))
				fmt.Fprintf(&out, `// %s yields the id of every pattern matching somewhere at or after offset.
func %s(input []byte, offset uint) (iter.Seq[int], error) {
	raw := ffi_%s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)), int32(offset))
	// NO overflow sentinel here: the narrow form's return IS the bitmask, so
	// every 64-bit value is a legal answer. -2 is 0xFFFFFFFFFFFFFFFE — ids
	// 1..63 matched and id 0 did not — which a sentinel test would report as
	// an engine failure. The real sentinel cannot reach this form: the wide
	// form is chosen for any set with a Backtracking member.
	mask := uint64(raw)
	return func(yield func(int) bool) {
		for patternID := 0; patternID < %s; patternID++ {
			if mask&(1<<uint(patternID)) != 0 {
				if !yield(patternID) {
					return
				}
			}
		}
	}, nil
}

`, pub, pub, s.ScanAll, idKonst)
			}
		}
		if s.Find != "" {
			needsIter = true
			pub := s.Find
			// EVERY set with `find` takes the gate array, overlapping included
			// — the branch that omitted it was unreachable
			// and is gone.
			imp(s.Find, sig("find"))
			// The gate array and the tuple buffer live in the ITERATOR, not
			// in the Matches() closure. Breaking out of a range over an
			// iter.Seq and ranging again is legal, and the generated docs
			// invite exactly that (break, then check Err()). With the state in
			// the closure, the second call rebuilt a ZEROED gate array
			// mid-drive — so a gated set could re-report a pattern inside the
			// extent of its own earlier match, violating the per-pattern
			// FindAllIndex contract — and re-drove the last position,
			// re-yielding tuples the caller had already seen. This is the
			// shape the Rust and AS iterators already have.
			gateDecl := "\t\tif iter.gates == nil {\n\t\t\titer.gates = make([]uint32, " + idKonst + ")\n\t\t}\n"
			// The SCRATCH DESCRIPTOR the export takes in place of a bare gate
			// pointer: magic, gate pointer, and the answer cache — the region
			// reserved below for a cache-eligible overlapping set, zero
			// otherwise.
			//
			// Rebuilt before EACH call: field 1 is the address of a slice the
			// garbage collector is free to move, so a descriptor written once
			// at construction could point at memory the gates have left.
			gateDecl += "\t\titer.scratch[0] = " + fmt.Sprint(abi.FindScratchMagic) + "\n" +
				"\t\titer.scratch[1] = uint32(uintptr(unsafe.Pointer(&iter.gates[0])))\n"
			cacheField, cacheWanted := "", ""
			if sh := shapes.cacheShape(setIdx); sh.Offered() {
				consts := overlapCacheConstsFor(sh)
				// The CHECKPOINTED answer cache, allocated ONCE for the scan.
				// Without one an overlapping drive is quadratic, and `find`
				// reads a cache exactly as the batching entry does.
				//
				// Allocated lazily beside the gates and reclaimed with the
				// iterator, which is what `init`/`free` are in a language with
				// a collector. The stride is the one field the caller owns,
				// because the caller is what sized the allocation from it, and
				// this arithmetic MUST match config.SetOverlapCheckpoint* —
				// the sweep validates what it is handed.
				cacheField = "\t// The overlapping answer cache; see docs/wasm.md. The header alone,\n" +
					"\t// its lazy word set, until the module asks for the region of\n" +
					"\t// cacheBytes bytes.\n\tcache      []uint32\n\tcacheBytes uint64\n"
				gateDecl += "\t\tif iter.cache == nil {\n\t\t\tm := uint64(len(iter.input)) + 1\n"
				if sh.Eligible {
					gateDecl += fmt.Sprintf(`			row := uint64(%[5]d)
			cell := uint64(%[6]d)
			k := m
			if %[3]d+cell+4+m*row > %[4]d {
				k = uint64(math.Sqrt(float64(m) * %[1]d * 4 / float64(row)))
				if k < 16 {
					k = 16
				}
				if k > m {
					k = m
				}
			}
			nb := (m + k - 1) / k
`, consts.Cells, sh.Patterns, consts.Hdr, consts.Max,
						consts.Row, consts.Cell)
				} else {
					// No answer cache, only the program sweep's part.
					gateDecl += "\t\t\tk := uint64(1)\n"
				}
				cacheN := "%[1]d + nb*cell + 4 + k*row"
				if !sh.Eligible {
					cacheN = "uint64(%[1]d)" // the bare header
				}
				sweep := ""
				if sh.SweepCells > 0 {
					// The program sweep's part, after the cache's, checkpointed
					// by the same formula over its own geometry.
					sweep = fmt.Sprintf(`				srow, scell, sk := uint64(%[3]d), uint64(%[4]d), m
				if %[1]d+scell+4+m*srow > %[2]d {
					sk = uint64(math.Sqrt(float64(m) * %[5]d * 4 / float64(srow)))
					if sk < 16 {
						sk = 16
					}
					if sk > m {
						sk = m
					}
				}
				if sb := %[1]d + (m+sk-1)/sk*scell + 4 + sk*srow; sb <= %[2]d {
					n = (n+7)&^7 + sb
				}
`, consts.Hdr, consts.Max, sh.SweepRow, sh.SweepCells*4+4, sh.SweepCells)
				}
				gateDecl += fmt.Sprintf(`			if n := `+cacheN+`; n <= %[2]d {
`+sweep+`				// LAZY: the header alone, its lazy word set. The module
				// answers %[5]d, delivering nothing, at the call where it would
				// start using the region, and most drives never get there.
				iter.cacheBytes = n
				iter.cache = make([]uint32, %[4]d)
				iter.cache[%[3]d] = uint32(k)
				iter.cache[%[6]d] = %[7]d
			} else {
				iter.cache = []uint32{}
			}
		}
		if len(iter.cache) == 0 {
			iter.scratch[2], iter.scratch[3] = 0, 0
		} else {
			iter.scratch[2] = uint32(uintptr(unsafe.Pointer(&iter.cache[0])))
			iter.scratch[3] = uint32(len(iter.cache) * 4)
		}
`, consts.Hdr, consts.Max, config.SetOverlapHdrStrideOff/4, config.SetOverlapCheckpointHeaderBytes/4,
					abi.OverlapCacheWanted, config.SetOverlapHdrLazyOff/4, uint32(abi.OverlapCacheLazy))
				cacheWanted = fmt.Sprintf(`			// %[1]d: the module would start using the answer cache now and
			// delivered nothing. Hand the whole region over, header first, and
			// call again; it never asks twice.
			if tupleCount == %[1]d {
				c := make([]uint32, (iter.cacheBytes+3)/4)
				copy(c, iter.cache)
				c[%[2]d] = 0
				iter.cache = c
				iter.scratch[2] = uint32(uintptr(unsafe.Pointer(&c[0])))
				iter.scratch[3] = uint32(len(c) * 4)
				continue
			}
`, abi.OverlapCacheWanted, config.SetOverlapHdrLazyOff/4)
			} else {
				gateDecl += "\t\titer.scratch[2], iter.scratch[3] = 0, 0\n"
			}
			gateArg := "unsafe.Pointer(&iter.scratch[0]), "
			gateDoc := " and a zeroed gate array"
			fmt.Fprintf(&out, `// %[1]sIter iterates the set's matches from position offset. It owns a
// reusable tuple buffer%[2]s; each step yields one match, and each WASM call
// returns every match at one position before the scan advances.
//
// Errors are reported by Err() AFTER the loop, the shape sql.Rows has. Check
// it: an unchecked Err() means a silently truncated match list.
type %[1]sIter struct {
	input  []byte
	offset uint
	err    error
	done   bool
	// Drive state, held here rather than in the Matches() closure so that
	// breaking out and ranging again resumes exactly where it stopped.
	gates []uint32
	// The scratch descriptor the find export takes (internal/abi). Rebuilt
	// before each call, because field 1 is the address of the gates slice.
	scratch [4]uint32
%[10]s
	// The tuples the last call returned, not yet yielded.
	buf [][3]int32
	// tuples still owed at iter.offset, and how many of them were consumed.
	pending  int32
	consumed int32
}

// %[1]s starts a scan at offset.
func %[1]s(input []byte, offset uint) *%[1]sIter {
	return &%[1]sIter{input: input, offset: offset}
}

// Err returns the error that stopped iteration, or nil if it ran to
// completion or the caller broke out early.
func (iter *%[1]sIter) Err() error { return iter.err }

// Matches yields each match in turn.
func (iter *%[1]sIter) Matches() iter.Seq[SetMatch] {
	return func(yield func(SetMatch) bool) {
		if iter.done {
			return
		}
		input := iter.input
		if iter.buf == nil {
			iter.buf = make([][3]int32, %[4]s)
		}
%[5]s		for {
			// Tuples left over from a drive that was broken out of mid
			// position are delivered before any new call is made.
			for iter.consumed < iter.pending {
				t := iter.buf[iter.consumed]
				// Consumed BEFORE the yield: a break must not leave this
				// tuple owed a second time.
				iter.consumed++
				if !yield(SetMatch{
					PatternID: int(t[0]),
					Start:     uint(t[1]),
					End:       uint(t[2]),
				}) {
					return
				}
			}
			if iter.pending > 0 {
				// Every tuple in one call shares a start; resume one past it.
				iter.offset = uint(iter.buf[0][1] + 1)
				iter.pending, iter.consumed = 0, 0
			}
			tupleCount := ffi_%[6]s(unsafe.Pointer(unsafe.SliceData(input)), int32(len(input)), int32(iter.offset), %[7]sunsafe.Pointer(&iter.buf[0]), %[8]s)
%[13]s			// Before the <= 0 test: overflow is "unknown", not "scan
			// finished", and ending the iteration here would report a partial
			// answer as a complete one.
			if tupleCount == %[9]d {
				iter.err = ErrOutOfMemory
				iter.done = true
				return
			}
			// And -4 the same way: the answer cache's header is malformed, so
			// the drive is not finished and cannot say what is left.
			if tupleCount == %[11]d {
				iter.err = ErrMalformedCache
				iter.done = true
				return
			}
			// And -6: the offset went below where the answer cache was built,
			// a scan that went backwards.
			if tupleCount == %[12]d {
				iter.err = ErrOutOfOrder
				iter.done = true
				return
			}
			if tupleCount <= 0 {
				iter.done = true
				return
			}
			iter.pending, iter.consumed = tupleCount, 0
		}
	}
}

`, pub, gateDoc, "", konst, gateDecl, s.Find, gateArg, konst, outOfMemory, cacheField,
				malformedCache, outOfOrder, cacheWanted)
		}
	}
	for _, s := range nameMapSets(cfg) {
		fn := config.SetPatternNameFunc(s.Name, "go")
		fmt.Fprintf(&out, "// %s %s\n", fn, nameMapDoc(s))
		fmt.Fprintf(&out, "func %s(id int) string {\n", fn)
		if named := namedMembers(s, cfg); len(named) > 0 {
			out.WriteString("\tswitch id {\n")
			for _, m := range named {
				fmt.Fprintf(&out, "\tcase %d:\n\t\treturn %q\n", m.ID, m.Entry.Name)
			}
			out.WriteString("\t}\n")
		}
		out.WriteString("\treturn \"\"\n}\n\n")
	}
	return out.String(), needsIter, nil
}

// genGoSetSection is kept for backward compatibility with tests.
func genGoSetSection(cfg config.BuildConfig, _ string) string {
	body, needsIter, err := genGoSetBody(cfg, newSetShapes(cfg))
	if err != nil || body == "" {
		return ""
	}
	if needsIter {
		return "import (\n    \"iter\"\n    \"unsafe\"\n)\n\n" + body
	}
	return body
}

// genGoMatchStub generates an anchored-match stub.
func genGoMatchStub(importModule, funcName string) string {
	ffi := "ffi_" + funcName
	pub := funcName
	return fmt.Sprintf(`//go:wasmimport %s %s
//go:noescape
func %s(ptr unsafe.Pointer, length uint32) int32

// %s returns the end position of the match (exclusive), or ok=false if the
// input does not match. The match is anchored: it starts at the beginning of
// input.
//
// The position is unsigned: it cannot be negative, and the comma-ok bool
// already carries "no match", so nothing here needs a -1.
//
// err is ErrOutOfMemory when the search could not get the memory it needed: the engine cannot tell
// whether the input matches, so ok=false — a definite "no" — would be a lie.
func %s(input []byte) (end uint, ok bool, err error) {
	result := %s(unsafe.Pointer(unsafe.SliceData(input)), uint32(len(input)))
	if result == %d {
		return 0, false, ErrOutOfMemory
	}
	if result < 0 {
		return 0, false, nil
	}
	return uint(result), true, nil
}

`, importModule, funcName, ffi, pub, pub, ffi, outOfMemory)
}

// genGoFindStub generates a find iterator returning iter.Seq2[int,int].
func genGoFindStub(importModule, funcName string) string {
	ffi := "ffi_" + funcName
	pub := funcName
	return fmt.Sprintf(`//go:wasmimport %[2]s %[5]s
//go:noescape
func %[3]s(ptr unsafe.Pointer, length uint32, from uint32) int64

// %[1]sIter iterates the non-overlapping matches at or after offset.
//
// Errors are reported by Err() AFTER the loop, the way database/sql and
// bufio.Scanner do it, because iter.Seq2's two slots are already spent on
// (start, end). Check it: an unchecked Err() means a silently truncated match
// list.
type %[1]sIter struct {
	input  []byte
	offset uint
	err    error
	// Set once iteration has finished, whether by exhausting the input or by
	// recording an error. Without it a caller who ignores Err() and ranges
	// again re-runs the identical failing call forever — the overflow is
	// deterministic and the offset never advanced.
	done bool
	// prevEnd is the end of the last match reported, -1 before the first: the
	// adjacent-empty rule needs it across a break and a second range, so it
	// lives here and not in Matches.
	prevEnd int
}

// %[1]s starts a scan at offset.
//
// The whole input is passed on every call and offset only bounds where the
// search STARTS, so a leading \b, \B, ^ or (?m:^) is judged against the real
// preceding byte rather than a slice edge.
func %[1]s(input []byte, offset uint) *%[1]sIter {
	return &%[1]sIter{input: input, offset: offset, prevEnd: -1}
}

// Err returns the error that stopped iteration, or nil if it ran to
// completion or the caller broke out early.
func (iter *%[1]sIter) Err() error { return iter.err }

// Matches yields each match as (start, end) absolute byte positions.
func (iter *%[1]sIter) Matches() iter.Seq2[uint, uint] {
	return func(yield func(uint, uint) bool) {
		if iter.done {
			return
		}
		input := iter.input
		pos := int(iter.offset)
		if pos > len(input) {
			return
		}
		var base unsafe.Pointer
		if len(input) > 0 {
			base = unsafe.Pointer(&input[0])
		}
		for pos <= len(input) {
			packed := %[3]s(base, uint32(len(input)), uint32(pos))
			if packed == %[4]d {
				iter.err = ErrOutOfMemory
				iter.done = true
				return
			}
			if packed < 0 {
				iter.done = true
				break
			}
			start := int(uint64(packed) >> 32)
			end := int(uint32(packed))
			// Go's FindAllIndex rule: an EMPTY match beginning exactly where
			// the previous match ended is suppressed. Without this the
			// iterator reports a strict superset of Go's answer — e.g. a* on
			// "a" gives 0-1 AND 1-1, where Go gives only 0-1.
			//
			// The advance itself is unchanged and still steps one byte past a
			// zero-length match, which is what stops the loop spinning; only
			// whether that match is REPORTED changes.
			//
			// The resume point and prevEnd are stored BEFORE yield: a caller
			// that breaks out and ranges again continues after this match. They
			// used to be stored after it, so the second range repeated the
			// match the loop was broken on.
			if end > start {
				pos = end
			} else {
				pos = start + 1
			}
			iter.offset = uint(pos)
			if start == end && iter.prevEnd >= 0 && start == iter.prevEnd {
				continue
			}
			iter.prevEnd = end
			if !yield(uint(start), uint(end)) {
				return
			}
		}
	}
}

`, pub, importModule, ffi, outOfMemory, funcName)
}

// genGoGroupsStub generates a groups iterator returning iter.Seq2[[][]int, bool].
// Each iteration yields a slice of [start, end] pairs (nil if the group didn't participate).
// declareFFI controls whether the //go:wasmimport block is emitted; pass false when
// a sibling named-groups stub in the same file already declared it.
func genGoGroupsStub(importModule, funcName, exportName string, declareFFI bool, numGroups int) string {
	ffi := "ffi_" + exportName
	pub := funcName
	slotCount := numGroups * 2

	var ffiDecl string
	if declareFFI {
		ffiDecl = fmt.Sprintf(`//go:wasmimport %s %s
//go:noescape
func %s(ptr unsafe.Pointer, length uint32, outPtr unsafe.Pointer, from uint32) int32

`, importModule, exportName, ffi)
	}

	return ffiDecl + fmt.Sprintf(`// %[1]sIter iterates the non-overlapping matches at or after offset: each
// step is one MATCH, represented by its capture groups.
//
// offset bounds the SEARCH only: the whole input is passed on every call, so a
// leading \b, \B, ^ or (?m:^) judges the real preceding byte. A
// negative result is therefore terminal — there is no match at or after
// offset — not a reason to try the next position.
type %[1]sIter struct {
	input  []byte
	offset uint
	err    error
	done   bool
	// prevEnd is the end of the last match reported, -1 before the first: the
	// adjacent-empty rule needs it across a break and a second range.
	prevEnd int
	// slotBuffer is a FIELD, not a make() inside the search loop. It used to be
	// the latter, which allocated on every position TRIED rather than every
	// match found — on a long input with sparse matches that dominated. It
	// rides inside the one allocation the iterator already is.
	slotBuffer [%[3]d]int32
}

// %[1]s starts a scan at offset.
func %[1]s(input []byte, offset uint) *%[1]sIter {
	return &%[1]sIter{input: input, offset: offset, prevEnd: -1}
}

// Err returns the error that stopped iteration, or nil if it ran to
// completion or the caller broke out early. An unchecked Err() means a
// silently truncated match list.
func (iter *%[1]sIter) Err() error { return iter.err }

// Matches yields one MATCH per step, represented by its capture groups: one
// Span per group, index 0 the whole match, Ok=false where the group did not
// participate. The length never depends on which groups participated.
func (iter *%[1]sIter) Matches() iter.Seq[[]Span] {
	return func(yield func([]Span) bool) {
		if iter.done {
			return
		}
		input := iter.input
		pos := int(iter.offset)
		if pos > len(input) {
			return
		}
		var base unsafe.Pointer
		if len(input) > 0 {
			base = unsafe.Pointer(&input[0])
		}
		for pos <= len(input) {
			slots := &iter.slotBuffer
			for i := range slots {
				slots[i] = -1
			}
			result := %[4]s(base, uint32(len(input)), unsafe.Pointer(&slots[0]), uint32(pos))
			if result == %[5]d {
				iter.err = ErrOutOfMemory
				iter.done = true
				return
			}
			if result < 0 {
				// Terminal, not "try the next position". the
				// groups export has SCAN-FROM semantics in both wrapper arms:
				// a negative result means there is no match at or after pos.
				// The advance-by-one retry this replaced re-scanned the tail
				// once per remaining byte — O(n^2) work where the find
				// iterator does O(n).
				iter.done = true
				break
			}
			groups := make([]Span, %[6]d)
			for groupNum := range groups {
				start, end := slots[groupNum*2], slots[groupNum*2+1]
				if start < 0 {
					groups[groupNum] = Span{}
				} else {
					// Absolute already: the whole input is passed on every
					// call, so slots are positions in it.
					groups[groupNum] = Span{Start: uint(start), End: uint(end), Ok: true}
				}
			}
			absStart, absEnd := int(slots[0]), int(slots[0])
			if slots[1] >= 0 {
				absEnd = int(slots[1])
			}
			if absEnd > absStart {
				pos = absEnd
			} else {
				pos = absStart + 1
			}
			iter.offset = uint(pos)
			// Go's FindAllSubmatchIndex rule: suppress an EMPTY match
			// beginning exactly where the previous reported match ended. The
			// advance above is unchanged.
			if absStart == absEnd && iter.prevEnd == absStart {
				continue
			}
			iter.prevEnd = absEnd
			if !yield(groups) {
				return
			}
		}
	}
}

`, pub, "", slotCount, ffi, outOfMemory, numGroups)
}

// genGoStubsBody returns the body (no header, no imports) for single-pattern stubs.
// Returns (body string, needsIter bool).
func genGoStubsBody(entries []config.PatternEntry, importModule string) (string, bool, error) {
	return genGoStubsBodySized(entries, importModule, nil)
}

// genGoStubsBodySized is genGoStubsBody with each export's search block
// (search_stub.go); nil sizes means none.
func genGoStubsBodySized(entries []config.PatternEntry, importModule string, sizes map[string]compile.SearchSize) (string, bool, error) {
	return genGoStubsBodyCounted(entries, importModule, sizes, nil)
}

// genGoStubsBodyCounted is genGoStubsBodySized with the max_memory count; nil
// mc means none.
func genGoStubsBodyCounted(entries []config.PatternEntry, importModule string, sizes map[string]compile.SearchSize, mc *memCount) (string, bool, error) {
	var parts []string
	needsIter := false
	if anySearchBlock(sizes) {
		parts = append(parts, goSearchPreamble(importModule, mc))
	}
	for _, re := range entries {
		part, err := genGoStubsForEntrySized(re, importModule, sizes, mc)
		if err != nil {
			return "", false, err
		}
		if part != "" {
			parts = append(parts, part)
			if !re.Streaming.On && (re.FindFunc != "" || re.GroupsFunc != "") {
				needsIter = true
			}
		}
	}
	return strings.Join(parts, ""), needsIter, nil
}

// genGoStubFile generates the full Go stub file for a slice of entries (no sets).
// Kept for backward compatibility with tests.
func genGoStubFile(entries []config.PatternEntry, importModule, pkgName string) (string, error) {
	body, needsIter, err := genGoStubsBody(entries, importModule)
	if err != nil || body == "" {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(lineCommentHeader + "\n")
	sb.WriteString("//go:build wasip1\n\n")
	fmt.Fprintf(&sb, "package %s\n\n", pkgName)
	if needsIter {
		sb.WriteString("import (\n\t\"iter\"\n\t\"unsafe\"\n)\n\n")
	} else {
		sb.WriteString("import \"unsafe\"\n\n")
	}
	sb.WriteString(body)
	return sb.String(), nil
}

// genGoStubsForEntrySized generates the Go stub content for a single regexp
// entry, with each export's search block; nil sizes means none.
func genGoStubsForEntrySized(re config.PatternEntry, importModule string, sizes map[string]compile.SearchSize, mc *memCount) (string, error) {
	var out string
	written := false
	if re.Streaming.On {
		// Its streams are written by genGoStream; a groups stream's index
		// constants here, as the whole-input iterator's.
		if re.GroupsFunc != "" {
			numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
			if err != nil {
				return "", err
			}
			out += genGoGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
			written = true
		}
		re.MatchFunc, re.FindFunc, re.GroupsFunc = "", "", ""
	}

	if re.MatchFunc != "" {
		out += genGoMatchStub(importModule, re.MatchFunc)
		written = true
	}
	if re.FindFunc != "" {
		sz := sizes[re.FindFunc]
		src := goWithSearchCounted(genGoFindStub(importModule, re.FindFunc), re.FindFunc, "ffi_"+re.FindFunc, sz, false, mc)
		out += goIterClose(src, re.FindFunc, searchFixedBytes(sz), sz, mc)
		written = true
	}
	if re.GroupsFunc != "" {
		numGroups, namedGroups, err := extractGroupInfo(re.Regexp)
		if err != nil {
			return "", err
		}
		sz := sizes[re.GroupsFunc]
		src := goWithSearchCounted(genGoGroupsStub(importModule, re.GroupsFunc, re.GroupsExportName(), true, numGroups),
			re.GroupsFunc, "ffi_"+re.GroupsExportName(), sz, true, mc)
		out += goIterClose(src, re.GroupsFunc, searchFixedBytes(sz)+numGroups*2*4, sz, mc)
		out += genGoGroupIndexConsts(re.GroupsFunc, numGroups, namedGroups)
		written = true
	}

	if !written {
		return "", nil
	}
	return out, nil
}

// goABIParam spells one set-ABI parameter in Go. set_stub.go's descriptor
// decides WHICH parameters a capability takes and in what order; this decides
// only how each is written.
func goABIParam(p abiParam) string {
	switch p {
	case abiInputPtr:
		return "ptr unsafe.Pointer"
	case abiInputLen:
		return "length int32"
	case abiFrom:
		return "from int32"
	case abiScratchPtr:
		return "scratchPtr unsafe.Pointer"
	case abiBitmapPtr, abiTuplePtr:
		return "outPtr unsafe.Pointer"
	case abiOutCap:
		return "outCap int32"
	case abiCursor:
		return "cursor int64"
	}
	panic("generate: unknown abiParam")
}

func goABIRet(r abiRet) string {
	if r == abiRetI64 {
		return "int64"
	}
	return "int32"
}

// genGoGroupIndexConsts emits name→index addressing for a groups function.
// Replaces the retired `named_groups_func`; see
// genRustGroupIndexConsts for why that key was never a separate capability.
//
// Names follow the config's own casing, so a `groups_func: url_groups` yields
// url_groups_host and url_groups_index — unexported, which is the user's
// choice to make and is warned about once per stub rather than corrected.
func genGoGroupIndexConsts(funcName string, numGroups int, namedGroups map[string]int) string {
	if len(namedGroups) == 0 {
		return ""
	}
	names := groupNameSlots(numGroups, namedGroups)

	var out strings.Builder
	fmt.Fprintf(&out, `// %s is how many capture-group slots %s reports, index 0 (the whole
// match) included. Every slot is present whether or not the group
// participated, so this is also the length of each yielded match.
const %s = %d

`, derivedConstName(funcName, "count"), funcName, derivedConstName(funcName, "count"), numGroups)

	out.WriteString("// Index of each NAMED capture group. Index 0 is the whole match; unnamed\n" +
		"// groups have no constant and are addressed by number.\n")
	out.WriteString("const (\n")
	// Aligned on the `=`, as gofmt aligns a const block.
	width := 0
	for _, name := range names {
		if name != "" {
			width = max(width, len(derivedConstName(funcName, name)))
		}
	}
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&out, "\t%-*s = %d\n", width, derivedConstName(funcName, name), idx)
	}
	out.WriteString(")\n\n")

	indexFn := derivedFuncName(funcName, "index")
	fmt.Fprintf(&out, `// %s returns the index of the capture group called name, and whether
// this pattern has a group of that name.
//
// The constants above cover a name known at compile time at no cost; this is
// for a name chosen at runtime. An EMPTY name is never found: a pattern may
// hold several unnamed groups, so "" identifies nothing.
func %s(name string) (int, bool) {
	switch name {
`, indexFn, indexFn)
	for idx, name := range names {
		if name == "" {
			continue
		}
		fmt.Fprintf(&out, "\tcase %q:\n\t\treturn %d, true\n", name, idx)
	}
	out.WriteString("\t}\n\treturn 0, false\n}\n\n")

	namesFn := derivedFuncName(funcName, "names")
	fmt.Fprintf(&out, `// %s returns the capture-group names ALIGNED WITH INDICES: entry i
// names the group at index i, and is "" where the group has no name — index 0,
// the whole match, always included. Same shape as regexp.SubexpNames.
func %s() []string {
	return []string{`, namesFn, namesFn)
	for i, name := range names {
		if i > 0 {
			out.WriteString(", ")
		}
		fmt.Fprintf(&out, "%q", name)
	}
	out.WriteString("}\n}\n\n")
	return out.String()
}

// goErrorPreamble emits the shared vocabulary every generated Go export
// speaks: the sentinel error, and Span when any pattern reports capture groups.
//
// Go reports a failure by RETURNING it, so that is what the stubs do — the
// panics are gone. Scalars return it last; the two eager set calls return it
// beside the data, the shape database/sql's Query has; the lazy iterators
// expose Err() after the loop, the shape sql.Rows has.
func goErrorPreamble(cfg config.BuildConfig, needsSpan bool) string {
	var sb strings.Builder
	errName := namespaced(cfg, "ErrOutOfMemory")
	cacheErrName := namespaced(cfg, "ErrMalformedCache")
	orderErrName := namespaced(cfg, "ErrOutOfOrder")
	fmt.Fprintf(&sb, `// %s means the search could not get the memory it needed:
// the allocator failed, or max_memory would be passed. The result is UNKNOWN —
// NOT "no match". Reporting it as "no" would be a false negative that scales
// with input length and carries no diagnostic, which is the failure this
// sentinel exists to prevent.
//
// Test for it with errors.Is.
var %s = errors.New("regexped: out of memory — " +
	"the search could not get the memory it needed; the match result is unknown, " +
	"not negative (see docs/engines.md)")

// %s means the overlapping answer cache handed to an overlapping set's find
// had a malformed header — a stride below 1, or a layout that does not
// describe what the sweep would have written. The scan is UNKNOWN, not
// finished. The generated iterator cannot produce it: it sizes the region and
// writes the stride from one formula. A caller driving the raw ABI, or sharing
// one region between two scanners, can.
//
// Test for it with errors.Is.
var %s = errors.New("regexped: the overlapping answer cache's header is " +
	"malformed; the scan result is unknown, not finished — a generated iterator " +
	"cannot produce this (see docs/sets.md)")

// %s means an overlapping set's find was asked for an offset BELOW where
// its answer cache was built: the scan went backwards, and its result is
// UNKNOWN. Offsets must never go backwards within one scan; the generated
// iterator never does. Detection is best effort — only an engaged cache can see
// it — so its absence is not a guarantee.
//
// Test for it with errors.Is.
var %s = errors.New("regexped: the scan offset went backwards within one scan; " +
	"the scan result is unknown. Offsets must never go backwards within a scan, " +
	"and this is detected only on a best-effort basis (see docs/sets.md)")

`, errName, errName, cacheErrName, cacheErrName, orderErrName, orderErrName)
	if needsSpan {
		fmt.Fprintf(&sb, `// %s is one capture group's extent, in absolute byte offsets.
//
// Ok distinguishes a group that did not participate from one that matched
// empty — both have Start == End. Go has no Option, so the flag carries what
// nil used to: a [][]uint cost one allocation for the outer slice plus one per
// group, where a []Span costs one for the lot.
type %s struct {
	Start, End uint
	Ok         bool
}

`, namespaced(cfg, "Span"), namespaced(cfg, "Span"))
	}
	return sb.String()
}

// warnUnexportedGoNames emits ONE warning per stub when the file lands in a
// library package and something the user named will not be visible outside it.
//
// Names are emitted verbatim, so a snake_case config yields
// snake_case Go functions — which Go's export rule makes package-private. That
// is the USER'S CHOICE and is accepted, not corrected: the name they wrote is
// the name they call. But it is worth saying once, because Go is the only
// target where casing decides visibility, and a caller in another package
// would otherwise just see the symbol missing.
//
// Silent when the package is main, which is where a stub lands without
// go_package unless its file sits in a directory named after the import module.
func warnUnexportedGoNames(cfg config.BuildConfig, pkgName string) {
	if pkgName == "main" {
		return
	}
	var hidden []string
	note := func(name string) {
		if name == "" || (name[0] >= 'A' && name[0] <= 'Z') {
			return
		}
		hidden = append(hidden, name)
	}
	for _, re := range cfg.Patterns {
		note(re.MatchFunc)
		note(re.FindFunc)
		note(re.GroupsFunc)
	}
	for _, set := range cfg.Sets {
		note(set.MatchAny)
		note(set.MatchAll)
		note(set.ScanAny)
		note(set.ScanAll)
		note(set.Find)
	}
	if len(hidden) == 0 {
		return
	}
	slog.Warn("Generated Go names are not exported and are unusable outside this package",
		"package", pkgName,
		"names", strings.Join(hidden, ", "),
		"hint", "names are emitted exactly as written in the config; capitalise them there to export, or place the stub in package main")
}
