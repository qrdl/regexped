package compile

import (
	"errors"
	"github.com/qrdl/regexped/internal/abi"

	"github.com/qrdl/regexped/internal/utils"
)

// Canonical-ABI adapters for `wasm_format: component`.
//
// The core module keeps every existing body and every existing export
// untouched; this file APPENDS a small fixed set of functions after all pattern
// functions, so no baseIdx or per-pattern offset moves:
//
//	cabi_realloc  (i32,i32,i32,i32)→i32   size-class free lists over a bump
//	                                      heap; links each block onto the
//	                                      per-call chain
//	cm_free       (i32)→()                returns one block to its class
//	cm_post       (i32)→()                post-return: frees the per-call chain
//	one adapter per exported pattern function, retptr-shaped
//
// `wasm-tools component new` then lifts those adapters into a component. The
// adapters do the whole canonical-ABI job: allocate a result area, call the
// existing body, and translate the -1 / -2 sentinels into the discriminated
// layouts wasm-tools expects.
//
// Everything here is emitted ONLY under asmOpts.Component. With it off the
// assembler must produce today's bytes exactly, which `make byteident` proves.

// asmOpts carries the assembler's component configuration, and the memory's
// maximum.
//
// Its ZERO VALUE MEANS MODULE, which is why it is a struct rather than two
// positional parameters: every existing call site passes asmOpts{} and cannot
// accidentally enable a component, and no field sits next to the adjacent
// `standalone` bool waiting to be transposed. Validation is not implied by the
// type — see validate.
type asmOpts struct {
	// MaxPages is the maximum the module's own memory declares, from
	// max_memory; 0 declares none. Never below the declared minimum:
	// memoryMaxPages refuses such a cap before anything is assembled.
	MaxPages uint32
	// Component emits the allocator, the post-return and the adapters.
	Component bool
	// ComponentPackage is the interface prefix every adapter export name is
	// built from, e.g. "regexped:regexps/matcher" (a version, when the config
	// sets one, is already part of it: "regexped:regexps@2.3.0/matcher").
	ComponentPackage string
	// ExportNames maps a pattern's configured func name to the canonical-ABI
	// export name for its adapter. Built by generate.witExportNames so the
	// .wit and the core module cannot disagree about a single name.
	ExportNames map[string]string
	// PatternResources is the name table for the ITERATING pattern exports,
	// keyed by the configured func name. `find` and `groups` are resources, so
	// they appear here rather than in ExportNames.
	PatternResources map[string]ComponentPatternResource
	// SetNames is the same thing for `sets:`, keyed by set name. Empty for a
	// config with no sets.
	SetNames map[string]ComponentSetNames
	// keepUnreadTables: CompileOptions.KeepUnreadTables (test-only).
	keepUnreadTables bool
	// owners, when non-nil, receives who owns each run of function bodies the
	// assembler appends (codeOwners), for the caller's check of WebAssembly's
	// function size cap. A pointer: asmOpts is passed by value.
	owners *codeOwners
}

// validate rejects the states the struct itself allows. A component with no
// package prefix would emit export names missing their package, and
// `wasm-tools component new` would then fail to match them against the WIT —
// late, and with a message about the WIT rather than about the config.
func (o asmOpts) validate() error {
	if !o.Component {
		return nil
	}
	if o.ComponentPackage == "" {
		return errComponentNoPackage
	}
	return nil
}

// errComponentNoPackage is asmOpts.validate's refusal: a component build with
// no interface prefix would name its exports without a package, and the failure
// would surface from wasm-tools rather than from here.
var errComponentNoPackage = errors.New("compile: component requested with no ComponentPackage — every canonical export name is built from it")

// errComponentNeedsStandalone is compileAll's refusal of an embedded component.
var errComponentNeedsStandalone = errors.New("compile: wasm_format: component requires standalone memory (a component owns and exports its own memory; it cannot import \"main\".\"memory\")")

// componentAdapter is one adapter the assembler must emit: which pattern
// function it fronts, and under what name.
type componentAdapter struct {
	kind    adapterKind
	funcIdx int    // the existing function the adapter calls
	export  string // canonical-ABI export name
	// numGroups is the capture-slot count: for the groups adapters it sizes the
	// element list, and for a resource CONSTRUCTOR it is what tells the groups
	// shape from find's — a find resource has none.
	numGroups int
	// resNewImport is the IMPORT index of the `[resource-new]` builtin a
	// constructor calls. A different index space from funcIdx, which is why it
	// is a separate field rather than one reused for both.
	resNewImport int
	// notes, for the resource trio of a pattern whose find keeps per-search
	// notes (search_notes.go): the search block lives in the representation,
	// and `next` hands it over and gives it its notes once it arms.
	notes resourceNotes
	// stream: a stream resource's adapter (component_stream.go).
	stream *streamExport
}

// resourceNotes is what a resource needs to keep per-search notes: the module's
// search global and the notes' bytes per position. The zero value means none.
type resourceNotes struct {
	search      uint32
	bytesPerPos int32
	// bt: a Backtracking body keeps its budget per search in the block
	// (bt_search.go); btMemoBytes is the memo bytes per position a search that
	// tripped is given, 0 for none.
	bt          bool
	btMemoBytes int32
	// heap is the allocator's heap-top global, which the reserve check reads
	// before the notes or memo are allocated (emitTryReserve); set at
	// emission (buildPatternAdapterBody).
	heap uint32
	// heads is where the allocator's free-list heads live, which the reserve
	// check reads too.
	heads int32
}

func (n resourceNotes) on() bool { return n.bytesPerPos > 0 || n.bt }

type adapterKind int

const (
	adapterMatch adapterKind = iota
	adapterFind
	adapterGroups
	// The single-pattern RESOURCE trio. `find` and `groups` are no longer
	// functions: see the resource section below for why.
	adapterPatCtor
	adapterPatFindNext
	adapterPatGroupsNext
	adapterPatDtor
	// A STREAM resource's (component_stream.go).
	adapterStreamCtor
	adapterStreamPush
	adapterStreamNext
	adapterStreamFinish
	adapterStreamRebase
	adapterStreamDtor
)

// needsPost reports whether this adapter's export needs a `cabi_post_` alias of
// the shared post-return.
//
// Everything that returns a RESULT AREA does, because that area and whatever
// hangs off it were allocated by the call. The constructor does not — it
// returns a bare handle, and giving it a post-return would free the scanner's
// own state the moment it was built — and neither does the destructor, which
// returns nothing at all.
func (k adapterKind) needsPost() bool {
	return k != adapterPatCtor && k != adapterPatDtor && k != adapterStreamCtor && k != adapterStreamDtor
}

// Result-area sizes and the element size of a groups list. From the canonical
// ABI: discriminants are u8, the area is 4-aligned, and each field sits at its
// own aligned offset.
//
//	result<option<u32>, error-code>                     12
//	  @0 result disc, @4 option disc, @8 payload
//	result<option<tuple<u32,u32>>, error-code>          16
//	  @0 result disc, @4 option disc, @8 start, @12 end
//	result<option<list<option<tuple<u32,u32>>>>, …>     16
//	  @0 result disc, @4 option disc, @8 list ptr, @12 list len
//	element option<tuple<u32,u32>>                      12
//	  @0 option disc, @4 start, @8 end
const (
	areaMatch    = 12
	areaFind     = 16
	areaGroups   = 16
	groupElemLen = 12
	slotPairLen  = 8 // two i32 capture slots per group, as the bodies write them
)

// componentAdapters lists the adapters for a module, in the order their
// functions are appended.
// firstFuncIdx is where the module's DEFINED functions begin. It is 0 for the
// single-pattern assembler, which imports no function, and the number of
// imported canon builtins for a set-bearing component — where a `find` resource
// imports `[resource-new]`. Getting it wrong does not fail to build: the
// adapters then call a function one index off, and validation reports a stack
// mismatch in the ADAPTER rather than naming the cause.
//
// inBase is the import index of the first wasi 0.3.0 stream builtin
// (streamInputImports): each such stream resource, in order, takes the next
// three.
func componentAdapters(patterns []*compiledPattern, names map[string]string,
	resources map[string]ComponentPatternResource, firstFuncIdx, inBase int,
) []componentAdapter {
	var out []componentAdapter
	baseIdx, _ := patternBaseIndices(patterns)
	// The resources first, so their import indices — assigned in this same
	// order by orderedPatternResources — line up with the import section.
	resIdx := map[string]int{}
	for i, r := range orderedPatternResources(patterns, resources, firstFuncIdx) {
		resIdx[r.funcName] = i
	}
	for i, p := range patterns {
		base := firstFuncIdx + baseIdx[i]
		matchOff, _, findOff, _, _ := p.offsets()
		if p.matchExport != "" && matchOff >= 0 {
			if name, ok := names[p.matchExport]; ok {
				out = append(out, componentAdapter{kind: adapterMatch, funcIdx: base + matchOff, export: name})
			}
		}
		// find and groups are RESOURCES, and a config that names one appears in
		// `resources` rather than in `names`. The function-shaped arms below
		// survive for a caller that supplies a plain name — the property tests
		// drive the adapters that way — and are never taken by a real build.
		if p.findExport != "" && findOff >= 0 {
			if name, ok := names[p.findExport]; ok {
				// The (ptr,len,from) wrapper, exactly what the raw export
				// points at — not the two-argument body it fronts.
				out = append(out, componentAdapter{kind: adapterFind, funcIdx: base + p.findWrapperOffset(), export: name})
			}
		}
		if p.hasGroupsFromWrapper() {
			if name, ok := names[p.groupsExport]; ok {
				inner := base + p.groupsFromWrapperOffsets()
				out = append(out, componentAdapter{
					kind: adapterGroups, funcIdx: inner, export: name, numGroups: p.outGroups(),
				})
			}
		}
	}
	in := inBase
	for _, r := range orderedPatternResources(patterns, resources, firstFuncIdx) {
		if r.stream != nil {
			if r.res.InputStream {
				// Set here, the one write in a function that otherwise only
				// reads: the built-ins' import indices are known only here.
				// allocBytes, inOff and every adapter body read it, so none
				// of them may be called before this.
				r.stream.in = &streamIn{read: uint32(in), cancel: uint32(in + 1), drop: uint32(in + 2), //nolint:gosec // import indices
					closed: r.res.InputClosedCode}
				in += streamInImports
			}
			r.stream.badBatch = r.res.BadBatchCode
			out = append(out, streamAdapters(r, resIdx[r.funcName])...)
			continue
		}
		nextKind := adapterPatFindNext
		if r.res.Groups {
			nextKind = adapterPatGroupsNext
		}
		out = append(out,
			componentAdapter{kind: adapterPatCtor, export: r.res.Constructor,
				resNewImport: resIdx[r.funcName], numGroups: r.numGroups, notes: r.notes},
			componentAdapter{kind: nextKind, export: r.res.Next,
				funcIdx: r.inner, numGroups: r.numGroups, notes: r.notes},
			componentAdapter{kind: adapterPatDtor, export: r.res.Dtor, numGroups: r.numGroups, notes: r.notes},
		)
	}
	return out
}

// patternResource is one iterating export of one pattern, resolved: its
// configured name, the canonical names it contributes, the DEFINED index of the
// body its `next` calls, and the capture-slot count that sizes a groups
// representation.
type patternResource struct {
	funcName  string
	res       ComponentPatternResource
	inner     int
	numGroups int
	notes     resourceNotes
	// stream: a streaming export's resource, at its first core function's
	// absolute index (component_stream.go).
	stream *streamExport
}

// orderedPatternResources lists the iterating exports that have a resource
// name, in EMISSION ORDER.
//
// ONE authority for that order, because three things must agree on it: the
// import section (which assigns each resource its `[resource-new]` index), the
// index arithmetic that offsets every defined function past those imports, and
// the adapter list. They derived it separately once and a mixed config put a
// constructor's builtin one slot off — which builds, and traps at the first
// call with a stack mismatch inside the adapter.
func orderedPatternResources(patterns []*compiledPattern, resources map[string]ComponentPatternResource,
	firstFuncIdx int,
) []patternResource {
	if len(resources) == 0 {
		return nil
	}
	var out []patternResource
	baseIdx, _ := patternBaseIndices(patterns)
	for i, p := range patterns {
		base := firstFuncIdx + baseIdx[i]
		_, _, findOff, _, _ := p.offsets()
		if p.findExport != "" && findOff >= 0 {
			if r, ok := resources[p.findExport]; ok && !r.Groups {
				out = append(out, patternResource{
					funcName: p.findExport, res: r, inner: base + p.findWrapperOffset(), notes: p.patternResource(),
				})
			}
		}
		if p.hasGroupsFromWrapper() {
			if r, ok := resources[p.groupsExport]; ok && r.Groups {
				notes := p.patternResource()
				if p.oneRead {
					notes = resourceNotes{} // it keeps nothing between calls
				}
				out = append(out, patternResource{
					funcName: p.groupsExport, res: r,
					inner: base + p.groupsFromWrapperOffsets(), numGroups: p.outGroups(), notes: notes,
				})
			}
		}
		for _, e := range p.streamList() {
			if r, ok := resources[e.export]; ok && r.Stream {
				e.at += base
				out = append(out, patternResource{funcName: e.export, res: r, stream: &e})
			}
		}
	}
	return out
}

// buildPatternAdapterBody dispatches to the body emitter for one resource
// adapter. The function-shaped kinds are the caller's own business.
func buildPatternAdapterBody(a componentAdapter, reallocIdx, freeIdx int, callListGlobal, heapGlobal uint32, classHeadsBase int32) []byte {
	a.notes.heap, a.notes.heads = heapGlobal, classHeadsBase
	switch a.kind {
	case adapterPatCtor:
		return buildPatternScannerCtorBody(reallocIdx, a.resNewImport, callListGlobal,
			a.numGroups > 0, a.numGroups, a.notes)
	case adapterPatFindNext:
		return buildPatternFindNextBody(reallocIdx, freeIdx, a.funcIdx, a.notes, callListGlobal)
	case adapterPatGroupsNext:
		return buildPatternGroupsNextBody(reallocIdx, freeIdx, a.funcIdx, a.numGroups, a.notes, callListGlobal)
	case adapterPatDtor:
		return buildPatternScannerDtorBody(freeIdx, a.numGroups, a.notes)
	}
	if a.stream != nil {
		return buildStreamAdapterBody(a, reallocIdx, freeIdx, callListGlobal, heapGlobal, classHeadsBase)
	}
	panic("compile: not a pattern resource adapter kind")
}

// patternBaseIndices assigns each pattern its base function index, and returns
// the total. Extracted so the adapter list and the assembler agree by
// construction rather than by both computing it.
func patternBaseIndices(patterns []*compiledPattern) ([]int, int) {
	baseIdx := make([]int, len(patterns))
	total := 0
	for i, p := range patterns {
		baseIdx[i] = total
		total += p.funcCount()
	}
	return baseIdx, total
}

// ---------------------------------------------------------------------------
// The component allocator.
//
// A component is not a module: some of what it allocates has to OUTLIVE the
// call that allocated it. A `resource` holds its state, and the input it was
// constructed from, until the handle is dropped — and a bump pointer cannot
// serve that. Measured before this was written: 20,000 construct/drop cycles
// over a 4 KB input leaked 82 MB with every handle correctly dropped, because
// `[dtor]` had nowhere to give anything back to.
//
// So this is a real allocator: segregated free lists by power-of-two SIZE
// CLASS, plus a per-call chain that the shared post-return walks.
//
//	block:  [ptr-8] class   [ptr-4] call-chain next / free-list next   [ptr] payload…
//
// Two header words, so the payload of an 8-aligned block is itself 8-aligned —
// wider than anything these interfaces allocate: lists of u8 and u32, and
// 4-aligned records such as `set-match`. A wider request TRAPS rather than
// returning a misaligned pointer the host would then read through.
//
// The word at ptr-4 carries the one piece of cleverness: while the block is
// live it links the per-call chain, and while it is free it links its class's
// free list. A block is never both, so the two uses cannot collide.
//
// WHY A PER-CALL CHAIN and not a saved mark. The canonical ABI lowers a call's
// `list<u8>` argument through cabi_realloc BEFORE the exported function runs,
// so a mark taken at function entry is already too late to cover it — the same
// proof of concept measured that leak at 82 MB over 20,000 calls. A chain has
// no ordering problem: an allocation joins it wherever it is made, and
// post-return frees the lot.
//
// There is no coalescing and no splitting: a block is reused only for a request
// of its own class. That is exactly what makes a repeated identical call FLAT
// in memory — the property this allocator exists to have — and it bounds the
// waste at 2x per allocation instead of trading it for unbounded fragmentation.
// What it does do is give a block that ends at the heap top back to the bump
// when it is freed (cm_free), so the memory of a finished drive serves a
// bigger request too.

const (
	// classHeadsBytes is the free-list head array: one i32 head per size class,
	// indexed by the class exponent directly. 32 entries covers every i32 size;
	// the classes below minClassShift are unreachable and cost 16 bytes of
	// address space.
	//
	// It lives in MEMORY rather than in globals because a WASM global cannot be
	// indexed, and the class is a runtime value.
	classHeadsBytes = 128

	// minClassShift is the smallest class: 16 bytes, the two header words plus
	// an 8-byte payload.
	minClassShift = 4
)

// buildComponentReallocBody emits cabi_realloc:
//
//	(old_ptr, old_size, align, new_size) → ptr
//
//	need  = new_size + 8
//	class = max(ceil_log2(need), minClassShift)
//	ptr   = pop classHeads[class], or carve 1<<class off the bump
//	*(ptr-8) = class ; *(ptr-4) = callList ; callList = ptr
//
// old_ptr/old_size stay ignored. The canonical ABI only reallocates a list it
// is growing, and nothing emitted here grows one: every result area's size is
// known before it is allocated. That is a contract met by never needing it.
func buildComponentReallocBody(heapGlobal, callListGlobal uint32, classHeadsBase int32) []byte {
	const (
		pAlign = 0x02 // param 2: align
		pSize  = 0x03 // param 3: new_size
	)
	alloc := newLocalAlloc(4)
	var (
		lP     = alloc.I32() // the payload pointer
		lClass = alloc.I32() // the size-class exponent
		lHead  = alloc.I32() // &classHeads[class]
		lEnd   = alloc.I32() // end of a freshly carved block
	)
	var b []byte
	b = alloc.EmitDecls(b)

	// An alignment wider than the header can promise traps.
	b = append(b, 0x20, pAlign)
	b = append(b, 0x41, 0x08)
	b = append(b, 0x4B)       // i32.gt_u
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x00)       // unreachable
	b = append(b, 0x0B)       // end if

	// A size the classes cannot represent TRAPS. Above 0x7FFFFFF0 the class
	// below would pass 31, so the carve `1 << class` wraps — and past
	// 0xFFFFFFF8 new_size + 7 wraps first. Both used to return a pointer into
	// live memory, one of them inside the DFA table, and the next carve then
	// overlapped it. Only a host lowering a list of 2 GiB or more gets here.
	b = append(b, 0x20, pSize)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, 0x7FFFFFF0)
	b = append(b, 0x4B)       // i32.gt_u
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x00)       // unreachable
	b = append(b, 0x0B)       // end if

	// class = 32 - clz(new_size + 7), floored at minClassShift.
	// new_size + 7 is (need - 1) with need = new_size + 8; a zero-size request
	// gives 32-clz(7) = 3, which the floor lifts.
	b = append(b, 0x41, 0x20) // i32.const 32
	b = append(b, 0x20, pSize)
	b = append(b, 0x41, 0x07)
	b = append(b, 0x6A)         // i32.add
	b = append(b, 0x67)         // i32.clz
	b = append(b, 0x6B)         // i32.sub  -> 32 - clz
	b = append(b, 0x22, lClass) // local.tee class
	b = append(b, 0x41, minClassShift)
	b = append(b, 0x49)       // i32.lt_u
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x41, minClassShift)
	b = append(b, 0x21, lClass)
	b = append(b, 0x0B) // end if
	// And the class itself stays below 32, so no carve can wrap even if the
	// size guard above is ever loosened.
	b = append(b, 0x20, lClass)
	b = append(b, 0x41, 0x1F) // i32.const 31
	b = append(b, 0x4B)       // i32.gt_u
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x00)       // unreachable
	b = append(b, 0x0B)       // end if

	// head = &classHeads[class]
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, classHeadsBase)
	b = append(b, 0x20, lClass)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74) // i32.shl
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x21, lHead)

	// p = *head
	b = append(b, 0x20, lHead)
	b = append(b, 0x28, 0x02, 0x00) // i32.load align=4 offset=0
	b = append(b, 0x22, lP)         // local.tee p
	b = append(b, 0x04, 0x40)       // if p != 0
	// reuse: *head = *(p-4)
	b = append(b, 0x20, lHead)
	b = appendLoadMinus(b, lP, 4)
	b = append(b, 0x36, 0x02, 0x00) // i32.store
	b = append(b, 0x05)             // else — carve a fresh block
	// end = heap + (1 << class)
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x20, lClass)
	b = append(b, 0x74) // i32.shl
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x21, lEnd)
	// The carve must not wrap the address space. Past 4 GiB `end` comes back as
	// a LOW address, which then PASSES the unsigned fit check below: the grow is
	// skipped, `heap` is reset to near zero, and the next carve overlaps the
	// static data instead of trapping on exhaustion. It takes a live heap over
	// 2 GiB — the size guard above bounds a single carve at 2 GiB, so no one
	// request can do it — and the failure is silent corruption, not a trap.
	b = append(b, 0x20, lEnd)
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x49)       // i32.lt_u
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x00)       // unreachable
	b = append(b, 0x0B)       // end if
	// grow if it does not fit; a failed grow traps rather than handing back a
	// pointer the host would read through.
	b = append(b, 0x02, 0x40) // block
	b = append(b, 0x20, lEnd)
	b = appendMemBytes(b)
	b = append(b, 0x4D)       // i32.le_u
	b = append(b, 0x0D, 0x00) // br_if 0
	b = append(b, 0x20, lEnd)
	b = appendMemBytes(b)
	b = append(b, 0x6B)       // i32.sub
	b = append(b, 0x41, 0x10) // i32.const 16
	b = append(b, 0x76)       // i32.shr_u
	b = append(b, 0x41, 0x01)
	b = append(b, 0x6A)       // i32.add — round up
	b = append(b, 0x40, 0x00) // memory.grow 0
	b = append(b, 0x41, 0x7F) // i32.const -1
	b = append(b, 0x46)       // i32.eq
	b = append(b, 0x04, 0x40) // if
	b = append(b, 0x00)       // unreachable
	b = append(b, 0x0B)       // end if
	b = append(b, 0x0B)       // end block
	// p = heap + 8 ; heap = end
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x41, 0x08)
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x21, lP)
	b = append(b, 0x20, lEnd)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x0B) // end if/else

	// *(p-8) = class
	b = appendAddrMinus(b, lP, 8)
	b = append(b, 0x20, lClass)
	b = append(b, 0x36, 0x02, 0x00)
	// *(p-4) = callList ; callList = p
	b = appendAddrMinus(b, lP, 4)
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x36, 0x02, 0x00)
	b = append(b, 0x20, lP)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)

	b = append(b, 0x20, lP)
	b = append(b, 0x0B) // end function
	return b
}

// appendAddrMinus pushes (local - off), the address of a header word.
func appendAddrMinus(b []byte, local byte, off byte) []byte {
	b = append(b, 0x20, local)
	b = append(b, 0x41, off)
	return append(b, 0x6B) // i32.sub
}

// appendLoadMinus pushes *(local - off).
func appendLoadMinus(b []byte, local byte, off byte) []byte {
	b = appendAddrMinus(b, local, off)
	return append(b, 0x28, 0x02, 0x00) // i32.load align=4 offset=0
}

// appendMemBytes pushes memory.size * 65536.
func appendMemBytes(b []byte) []byte {
	b = append(b, 0x3F, 0x00) // memory.size 0
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, 65536)
	return append(b, 0x6C) // i32.mul
}

// buildComponentFreeBody emits cm_free: (ptr i32) → ().
//
// It returns one block: to the bump, when the block ends at the heap top, and
// to its class's free list otherwise. A separate function rather than code
// inlined in the post-return because a `resource`'s destructor frees the same
// way — the state a handle owns is freed when the handle is dropped, not when a
// call ends — and two copies of a free list's update is two places for it to be
// wrong.
//
//	if ptr-8 + (1 << class) == heap { heap = ptr-8 ; return }
//	*(ptr-4) = classHeads[class] ; classHeads[class] = ptr
//
// TRIM TO TOP. A free list holds blocks of one size class only, so blocks
// freed onto it can serve nothing bigger: a long-lived instance that served a
// 40 KB drive kept its 64 KB-class blocks below the heap top, and under
// max_memory the next 80 KB drive — needing 128 KB-class blocks and the
// Backtracking scratch above the top — ran out of room after 21 matches, where
// a fresh instance answered all 80,000. A finished drive's blocks are the
// topmost ones, and the post-return frees a call's chain newest first, so each
// free in turn finds its block at the top: the drive's memory goes back to the
// bump block by block, with no search for what lies below. A block freed while
// a younger one is still alive goes onto its list as before.
func buildComponentFreeBody(heapGlobal uint32, classHeadsBase int32) []byte {
	const pP = 0x00 // param 0: the block
	alloc := newLocalAlloc(1)
	lHead := alloc.I32() // &classHeads[class]
	var b []byte
	b = alloc.EmitDecls(b)

	// A block that ends at the heap top gives its bytes back to the bump.
	b = appendAddrMinus(b, pP, 8)
	b = append(b, 0x41, 0x01)
	b = appendLoadMinus(b, pP, 8)
	b = append(b, 0x74, 0x6A) // i32.shl; i32.add — the block's end
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x46, 0x04, 0x40) // i32.eq; if
	b = appendAddrMinus(b, pP, 8)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0x0F, 0x0B) // return; end

	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, classHeadsBase)
	b = appendLoadMinus(b, pP, 8)
	b = append(b, 0x41, 0x02)
	b = append(b, 0x74) // i32.shl
	b = append(b, 0x6A) // i32.add
	b = append(b, 0x21, lHead)

	b = appendAddrMinus(b, pP, 4)
	b = append(b, 0x20, lHead)
	b = append(b, 0x28, 0x02, 0x00)
	b = append(b, 0x36, 0x02, 0x00)
	b = append(b, 0x20, lHead)
	b = append(b, 0x20, pP)
	b = append(b, 0x36, 0x02, 0x00)
	b = append(b, 0x0B) // end function
	return b
}

// buildComponentPostBody emits cm_post: (retptr i32) → ().
//
// It walks the per-call chain, frees every block on it, then empties the chain.
// That releases the result area AND the arguments the host lowered before the
// call — which a mark taken at function entry could not have covered, since the
// lowering happens first.
//
// One function serves every export: a WASM function may be exported under any
// number of names.
func buildComponentPostBody(callListGlobal uint32, freeIdx int) []byte {
	alloc := newLocalAlloc(1) // param 0: the result area, not read
	var (
		lP    = alloc.I32() // the block being freed
		lNext = alloc.I32() // the next block, read BEFORE the free clobbers that word
	)
	var b []byte
	b = alloc.EmitDecls(b)

	b = append(b, 0x23)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x21, lP)

	b = append(b, 0x02, 0x40) // block
	b = append(b, 0x03, 0x40) // loop
	b = append(b, 0x20, lP)
	b = append(b, 0x45)       // i32.eqz
	b = append(b, 0x0D, 0x01) // br_if 1 — chain exhausted
	b = appendLoadMinus(b, lP, 4)
	b = append(b, 0x21, lNext)
	b = append(b, 0x20, lP)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(freeIdx))
	b = append(b, 0x20, lNext)
	b = append(b, 0x21, lP)
	b = append(b, 0x0C, 0x00) // br 0
	b = append(b, 0x0B)       // end loop
	b = append(b, 0x0B)       // end block

	b = append(b, 0x41, 0x00)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x0B) // end function
	return b
}

// --- small store helpers, so the adapter bodies read as the layout they write.

// storeDisc writes a u8 discriminant at base+off.
//
// A memarg offset is a ULEB128 u32, not a byte: a groups adapter for a pattern
// with 22 capture groups reaches offset 252 and the next one does not fit in a
// byte, so a raw byte here would silently write the wrong address.
func storeDisc(b []byte, baseLocal byte, off int, value byte) []byte {
	b = append(b, 0x20, baseLocal)
	b = append(b, 0x41, value)
	b = append(b, 0x3A, 0x00) // i32.store8, align=0
	return utils.AppendULEB128(b, uint32(off))
}

// callReallocDyn is callRealloc with the size in a LOCAL rather than a
// constant, for the one allocation whose size is not known until the call runs:
// the overlapping answer cache, which is a function of the input length.
func callReallocDyn(b []byte, reallocIdx int, align int32, sizeLocal byte) []byte {
	b = append(b, 0x41, 0x00) // old_ptr
	b = append(b, 0x41, 0x00) // old_size
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, align)
	b = append(b, 0x20, sizeLocal)
	b = append(b, 0x10)
	return utils.AppendULEB128(b, uint32(reallocIdx))
}

// emitDetachedAlloc leaves in lP a cabi_realloc block of lSize bytes DETACHED
// from the per-call chain, so that the call's post-return does not free it: the
// resource that takes it does (emitReleaseHeld, or its destructor). lChain is
// an i32 scratch. The size is one the allocator can serve: emitTryReserve.
func emitDetachedAlloc(b []byte, reallocIdx int, align int32, chainGlobal, lSize, lP, lChain uint32) []byte {
	b = lset(gget(b, chainGlobal), lChain)
	b = lset(callReallocDyn(b, reallocIdx, align, byte(lSize)), lP) //nolint:gosec // < 128
	return gset(lget(b, lChain), chainGlobal)
}

// emitReleaseHeld frees the block whose address is at off past the address base
// pushes, if there is one, and zeroes that pointer: whoever runs next — a later
// call or the destructor — finds nothing to free. lTmp is an i32 scratch.
func emitReleaseHeld[T memOffset](b []byte, base func([]byte) []byte, off T, freeIdx int, lTmp uint32) []byte {
	b = append(ltee(ld32(base(b), off), lTmp), 0x04, 0x40) // if it is held
	b = utils.AppendULEB128(append(lget(b, lTmp), 0x10), uint32(freeIdx))
	b = st32(i32c(base(b), 0), off)
	return append(b, 0x0B)
}

// emitTryReserve pushes 1 when cabi_realloc can serve a request of size bytes
// (the i64 local sizeLocal) without growing memory — growing it here first
// when it must — and 0 when it cannot: a size the allocator would trap on, or
// a grow the engine refuses (`max_memory`). A search's OPTIONAL memory — its
// notes, its Backtracking memo, a set's answer cache — asks first, so a refusal
// leaves its pointer 0 and the module runs without it, as a module build does;
// calling the allocator straight would trap the whole call. The request's size
// class is computed as cabi_realloc computes it: a freed block on that class's
// list serves it outright, and otherwise exactly one block of the class,
// 1 << class bytes, must fit above the heap top. It used to ignore the free
// lists and reserve 2 × (size + 8), so it declined memory a freed block of
// the right size stood ready to give. needLocal is an i64 scratch local.
func emitTryReserve(b []byte, heapGlobal uint32, classHeadsBase int32, sizeLocal, needLocal byte) []byte {
	b = append(b, 0x20, sizeLocal, 0x42)
	b = utils.AppendSLEB128_64(b, 0x7FFFFFF0)
	b = append(b, 0x56, 0x04, 0x7F) // i64.gt_u; if (result i32): a size the allocator traps on
	b = append(b, 0x41, 0x00)
	b = append(b, 0x05)
	// need = class = max(64 - clz(size + 7), minClassShift)
	b = append(b, 0x42, 0xC0, 0x00, 0x20, sizeLocal, 0x42, 0x07, 0x7C, 0x79, 0x7D, 0x22, needLocal) // 64 - clz64
	b = append(b, 0x42, minClassShift, 0x54, 0x04, 0x40)                                            // i64.lt_u; if
	b = append(b, 0x42, minClassShift, 0x21, needLocal, 0x0B)
	// classHeads[class] != 0: a freed block of the class serves it.
	b = append(b, 0x20, needLocal, 0xA7, 0x41, 0x02, 0x74) // wrap; << 2
	b = append(b, 0x28, 0x02)
	b = utils.AppendULEB128(b, uint32(classHeadsBase)) //nolint:gosec // a static address
	b = append(b, 0x04, 0x7F, 0x41, 0x01, 0x05)        // if (result i32) 1 else
	// need = heap + (1 << class)
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, heapGlobal)
	b = append(b, 0xAD, 0x42, 0x01, 0x20, needLocal, 0x86, 0x7C, 0x22, needLocal)
	b = append(b, 0x3F, 0x00, 0xAD, 0x42, 0x10, 0x86) // memory.size × 64 KiB, in i64
	b = append(b, 0x58, 0x04, 0x7F)                   // i64.le_u; if (result i32): it fits
	b = append(b, 0x41, 0x01)
	b = append(b, 0x05) // else: grow by what is missing, rounded up to pages
	b = append(b, 0x20, needLocal, 0x3F, 0x00, 0xAD, 0x42, 0x10, 0x86, 0x7D)
	b = append(b, 0x42)
	b = utils.AppendSLEB128_64(b, 0xFFFF)
	b = append(b, 0x7C, 0x42, 0x10, 0x88, 0xA7) // + 0xFFFF; >> 16; wrap
	b = append(b, 0x40, 0x00, 0x41, 0x7F, 0x47) // memory.grow; != -1
	return append(b, 0x0B, 0x0B, 0x0B)
}

// emitGiveSearchMemory gives a search block its optional memory: (len + 1) ×
// nb zeroed bytes, pointed at by the block's (ptrOff, capOff) and DETACHED
// from the per-call chain (the scanner owns them; its dtor frees them) — or,
// when emitTryReserve refuses, nothing, leaving the pointer 0 so the module
// runs that search without it. lenPush pushes the text length (i32); the block
// is in lBlk. lSz, lP, lChain are i32 locals; lSz64, lNeed i64.
func emitGiveSearchMemory(b []byte, lenPush func([]byte) []byte, nb int32, ptrOff, capOff, reallocIdx int,
	heapGlobal uint32, classHeadsBase int32, callListGlobal uint32, lBlk, lSz, lP, lChain, lSz64, lNeed byte) []byte {
	b = lenPush(b)
	b = append(b, 0xAD, 0x42, 0x01, 0x7C, 0x42) // i64: len + 1
	b = utils.AppendSLEB128_64(b, int64(nb))
	b = append(b, 0x7E, 0x21, lSz64) // × nb
	b = emitTryReserve(b, heapGlobal, classHeadsBase, lSz64, lNeed)
	b = append(b, 0x04, 0x40) // if the allocator can serve it
	b = append(b, 0x20, lSz64, 0xA7, 0x21, lSz)
	b = emitDetachedAlloc(b, reallocIdx, 1, callListGlobal, uint32(lSz), uint32(lP), uint32(lChain))
	b = append(b, 0x20, lP, 0x41, 0x00, 0x20, lSz, 0xFC, 0x0B, 0x00) // memory.fill(p, 0, n)
	b = append(b, 0x20, lBlk, 0x20, lP)
	b = st32(b, ptrOff)
	b = append(b, 0x20, lBlk, 0x20, lSz)
	b = st32(b, capOff)
	return append(b, 0x0B)
}

// callRealloc pushes a cabi_realloc(0, 0, align, size) call.
func callRealloc(b []byte, reallocIdx int, align, size int32) []byte {
	b = append(b, 0x41, 0x00) // old_ptr
	b = append(b, 0x41, 0x00) // old_size
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, align)
	b = append(b, 0x41)
	b = utils.AppendSLEB128(b, size)
	b = append(b, 0x10)
	return utils.AppendULEB128(b, uint32(reallocIdx))
}

// buildMatchAdapterBody emits the match adapter: (ptr, len) → retptr.
//
// Inner signature: (ptr, len) → i32, answering an end position, -1 for no
// match, or -2 when a Backtracking search's memory could not grow.
//
//	result<option<u32>, error-code>   @0 result disc, @4 option disc, @8 end
func buildMatchAdapterBody(reallocIdx, innerIdx int) []byte {
	const (
		pPtr = 0x00
		pLen = 0x01
	)
	alloc := newLocalAlloc(2)
	lR, lRet := alloc.I32(), alloc.I32()
	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaMatch)
	b = append(b, 0x21, lRet)

	b = append(b, 0x20, pPtr, 0x20, pLen)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	// -2 first: an UNKNOWN answer is not a "no match", and conflating them
	// would report a definite negative the engine never established.
	b = append(b, 0x20, lR, 0x41, 0x7E, 0x46) // r == -2
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1) // err
	b = storeDisc(b, lRet, 4, 0) // enum index 0: out-of-memory
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0) // ok

	b = append(b, 0x20, lR, 0x41, 0x7F, 0x46) // r == -1
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 4, 0) // none
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 4, 1) // some
	b = append(b, 0x20, lRet, 0x20, lR)
	b = st32(b, 8)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// buildFindAdapterBody emits the find adapter: (ptr, len, start) → retptr.
//
// Inner signature: the exported (ptr, len, from) → i64 wrapper, answering
// (start << 32 | end), -1 for no match, or -2 for overflow. `ptr`/`len` always
// describe the WHOLE input, so left-context assertions judge real neighbours.
//
//	result<option<tuple<u32,u32>>, error-code>
//	  @0 result disc, @4 option disc, @8 start, @12 end
func buildFindAdapterBody(reallocIdx, innerIdx int) []byte {
	const (
		pPtr   = 0x00
		pLen   = 0x01
		pStart = 0x02
	)
	alloc := newLocalAlloc(3)
	lR := alloc.I64() // the packed (start << 32 | end), or a sentinel
	lRet := alloc.I32()
	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaFind)
	b = append(b, 0x21, lRet)

	b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, pStart)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	b = append(b, 0x20, lR, 0x42, 0x7E, 0x51) // i64: r == -2
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0)

	b = append(b, 0x20, lR, 0x42, 0x7F, 0x51) // i64: r == -1
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 4, 1)
	// start = wrap(r >> 32)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lR, 0x42, 0x20, 0x88, 0xA7) // i64.const 32, i64.shr_u, i32.wrap_i64
	b = st32(b, 8)
	// end = wrap(r)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lR, 0xA7)
	b = st32(b, 12)
	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// buildGroupsAdapterBody emits the groups adapter: (ptr, len, start) → retptr.
//
// Inner signature: the exported (ptr, len, out_ptr, from) → i32 wrapper, which
// fills out_ptr with numGroups PAIRS of i32 slots and answers an end position,
// -1, or -2.
//
//	result<option<list<option<tuple<u32,u32>>>>, error-code>
//	  @0 result disc, @4 option disc, @8 list ptr, @12 list len
//	element option<tuple<u32,u32>>  @0 option disc, @4 start, @8 end
//
// The per-group copy is unrolled: numGroups is a compile-time constant, so a
// loop would cost a counter and a bounds test per group to save nothing.
//
// A group is UNSET iff its START slot is negative — the same test the generated
// stubs apply (generate/rust_stub.go), so all six languages and the component
// agree on which groups participated.
func buildGroupsAdapterBody(reallocIdx, innerIdx, numGroups int) []byte {
	const (
		pPtr   = 0x00
		pLen   = 0x01
		pStart = 0x02
	)
	alloc := newLocalAlloc(3)
	var (
		lR     = alloc.I32()
		lRet   = alloc.I32()
		lSlots = alloc.I32()
		lElems = alloc.I32()
	)
	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaGroups)
	b = append(b, 0x21, lRet)
	b = callRealloc(b, reallocIdx, 4, int32(numGroups*slotPairLen))
	b = append(b, 0x21, lSlots)
	b = callRealloc(b, reallocIdx, 4, int32(numGroups*groupElemLen))
	b = append(b, 0x21, lElems)

	b = append(b, 0x20, pPtr, 0x20, pLen, 0x20, lSlots, 0x20, pStart)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	b = append(b, 0x20, lR, 0x41, 0x7E, 0x46) // r == -2
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0)

	b = append(b, 0x20, lR, 0x41, 0x7F, 0x46) // r == -1
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 4, 1)
	b = append(b, 0x20, lRet, 0x20, lElems)
	b = st32(b, 8)
	b = append(b, 0x20, lRet, 0x41)
	b = utils.AppendSLEB128(b, int32(numGroups))
	b = st32(b, 12)

	for g := 0; g < numGroups; g++ {
		slotStart := g * slotPairLen
		slotEnd := g*slotPairLen + 4
		elem := g * groupElemLen

		// if slots[start] < 0 { elem.disc = none } else { some(start, end) }
		b = append(b, 0x20, lSlots)
		b = ld32(b, slotStart)
		b = append(b, 0x41, 0x00)
		b = append(b, 0x48)       // i32.lt_s
		b = append(b, 0x04, 0x40) // if
		b = storeDisc(b, lElems, elem, 0)
		b = append(b, 0x05) // else
		b = storeDisc(b, lElems, elem, 1)
		b = append(b, 0x20, lElems)
		b = append(b, 0x20, lSlots)
		b = ld32(b, slotStart)
		b = st32(b, elem+4)
		b = append(b, 0x20, lElems)
		b = append(b, 0x20, lSlots)
		b = ld32(b, slotEnd)
		b = st32(b, elem+8)
		b = append(b, 0x0B) // end if
	}

	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// appendCodeEntry writes one size-prefixed function body into a code section.
func appendCodeEntry(cs []byte, body []byte) []byte {
	cs = utils.AppendULEB128(cs, uint32(len(body)))
	return append(cs, body...)
}

// asmOpts projects the component fields of CompileOptions onto the assembler's
// options, together with the set name tables. Keeping the projection in one
// place means a new component option is added once, not at each assembler: the
// set path used to build its asmOpts by hand, and this projection omitted the
// set names it needed. setNames is nil for a config with no sets.
func (o CompileOptions) asmOpts(setNames map[string]ComponentSetNames) asmOpts {
	return asmOpts{
		Component:        o.Component,
		ComponentPackage: o.ComponentPackage,
		ExportNames:      o.ComponentExportNames,
		PatternResources: o.ComponentPatternResources,
		SetNames:         setNames,
		keepUnreadTables: o.KeepUnreadTables,
	}
}

// ---------------------------------------------------------------------------
// The single-pattern find/groups RESOURCES.
//
// `match` stays a function: one call, one answer, nothing to carry. The two
// ITERATING exports do not, and the reason is the canonical ABI. A function
// taking `list<u8>` is handed the input again on every step, and the ABI copies
// it every time — so a scan of n bytes reporting m matches copied n*(m+1) bytes
// where the module stub copies none. As resources the input crosses ONCE, in
// the constructor, and `next` takes only the handle.
//
// This is the same move the set `find` made, and the measurement that justified
// it there applies unchanged: 2,800 ns per stateless call against 230-400 ns
// for a resource `next` over a 4 KB input.

// ComponentPatternResource is the canonical name of every function ONE
// iterating pattern export contributes, plus what its constructor needs to
// reach the canon builtins.
//
// Populated by the component/ package from generate/'s WIT derivation, for the
// reason ComponentSetNames is: generate/ imports compile/ and not the other way
// round, so the names travel in rather than being re-derived here — which is
// what keeps the .wit and the core module from disagreeing about one of them.
type ComponentPatternResource struct {
	// Groups selects the groups-shaped `next`, whose answer is a LIST of
	// capture spans where find's is one span pair. Everything else about the
	// two — the representation, the constructor, the destructor — is identical.
	Groups bool

	Constructor string
	Next        string
	// Dtor is not reachable from the WIT: `wasm-tools component new` binds it
	// to the resource's destructor BY NAME, and a component that omits it
	// builds and then traps when a handle is dropped.
	Dtor string

	// ResourceImport / ResourceNew name the `[resource-new]` canon builtin the
	// constructor calls. It is a FUNCTION IMPORT, which is why a component with
	// any iterating export offsets every defined function index.
	ResourceImport string
	ResourceNew    string

	// Stream marks a STREAMING export's resource (component_stream.go),
	// keyed by its configured name like the others: its constructor takes no
	// argument, and it has Push and Finish, Next on a `find` stream, Rebase on
	// a `find` stream and a match_func.
	Stream bool
	Push   string
	Finish string
	Rebase string

	// InputStream (wasi: 0.3.0): a stream resource whose constructor takes the
	// input's reading end and whose push takes the chunk's length, reading the
	// chunk with three more FUNCTION IMPORTS from ResourceImport — StreamRead
	// (async-lowered stream.read), StreamCancelRead and StreamDropReadable —
	// placed after every `[resource-new]` import (streamInputImports).
	InputStream        bool
	StreamRead         string
	StreamCancelRead   string
	StreamDropReadable string
	// InputClosedCode is the WIT error-code's input-closed case: what such a
	// push answers once the input's writer is gone.
	InputClosedCode uint32
	// BadBatchCode is the WIT error-code's bad-batch-size case: the first
	// answer of a stream opened with a batch size it cannot take.
	BadBatchCode uint32
}

// Scanner representation for a single pattern's iterating export. Allocated by
// the constructor, freed by the destructor.
const (
	patRepInput = 0 // the input block: the lowered one taken over, or its copy
	patRepLen   = 4 // its length
	patRepPos   = 8 // the next position to search from
	// patRepDone is a STATE, not a flag: 0 live, 1 finished, 2 backtracking
	// overflow. A scanner that reported an error and was then called again
	// answered "ok, finished" — the silent degradation the sentinels exist to
	// prevent, and reachable by any raw WIT consumer.
	patRepDone = 12
	// patRepSlots is where the GROUPS shape keeps its capture slots: numGroups
	// pairs of i32, filled by the inner body on every call. Inline rather than
	// separately allocated, because the representation never moves — it is
	// ours, and the handle holds it — so the pointer cannot go stale.
	patRepSlots = 16
	patRepBytes = patRepSlots
)

// patRepSize is the representation's size for one resource: the header, plus
// the capture slots when this is the groups shape.
func patRepSize(groups bool, numGroups int) int32 {
	if !groups {
		return patRepBytes
	}
	return patRepBytes + int32(numGroups*slotPairLen) //nolint:gosec // a group count
}

// patRepBlockOff is where a representation keeps its search block when the
// pattern keeps per-search notes: after its own fields, 8-aligned for the
// block's i64 fields. numGroups is 0 for a find resource.
func patRepBlockOff(numGroups int) int32 {
	return (patRepSize(numGroups > 0, numGroups) + 7) &^ 7
}

// emitResourceSearch hands a resource's search block to the module: the global
// is read by the call that follows.
func emitResourceSearch(b []byte, notes resourceNotes, pRep byte, numGroups int) []byte {
	b = append(b, 0x20, pRep, 0x41)
	b = utils.AppendSLEB128(b, patRepBlockOff(numGroups))
	b = append(b, 0x6A, 0x24)
	return utils.AppendULEB128(b, notes.search)
}

// emitResourceNotes gives a resource's search its notes once the module has
// armed it — (len + 1) × bytesPerPos zeroed bytes — DETACHED from the per-call
// chain like the constructor's blocks, since they outlive this call; the
// destructor frees them. Emitted after a call that reported a match.
func emitResourceNotes(b []byte, notes resourceNotes, pRep byte, numGroups, reallocIdx int, callListGlobal uint32, lBlk, lN, lP, lChain, lSz64, lNeed byte) []byte {
	if notes.btMemoBytes > 0 {
		b = emitResourceBTMemo(b, notes, pRep, numGroups, reallocIdx, callListGlobal, lBlk, lN, lP, lChain, lSz64, lNeed)
	}
	if notes.bytesPerPos == 0 {
		return b
	}
	b = append(b, 0x20, pRep, 0x41)
	b = utils.AppendSLEB128(b, patRepBlockOff(numGroups))
	b = append(b, 0x6A, 0x22, lBlk)
	b = ld32(b, abi.SearchArmedOff)
	b = append(b, 0x04, 0x40) // if armed
	b = append(b, 0x20, lBlk)
	b = ld32(b, abi.SearchNotesOff)
	b = append(b, 0x45, 0x04, 0x40) // if no notes yet
	b = emitGiveSearchMemory(b, func(b []byte) []byte {
		b = append(b, 0x20, pRep)
		return ld32(b, patRepLen)
	}, notes.bytesPerPos, abi.SearchNotesOff, abi.SearchNotesCapOff, reallocIdx,
		notes.heap, notes.heads, callListGlobal, lBlk, lN, lP, lChain, lSz64, lNeed)
	return append(b, 0x0B, 0x0B)
}

// buildPatternScannerCtorBody emits `[constructor]<res>`:
//
//	(ptr, len, start) → handle
//
// It is buildSetScannerCtorBody with the gate array and the answer cache taken
// out, and the same four non-obvious things hold here:
//
//   - it must return a HANDLE from the imported `[resource-new]` builtin;
//     returning the representation builds and traps at first use.
//   - the lowered input block is TAKEN OVER rather than borrowed, because a
//     later call's post-return would otherwise free it under a live scanner.
//   - the call chain is RESTORED, which detaches what this allocates from the
//     call and hands it to the destructor.
//   - `len` reaches the representation unchanged; nothing here does region
//     arithmetic on it.
func buildPatternScannerCtorBody(reallocIdx, resNewIdx int, callListGlobal uint32, groups bool, numGroups int, notes resourceNotes) []byte {
	const (
		pPtr   = 0x00
		pLen   = 0x01
		pStart = 0x02
	)
	alloc := newLocalAlloc(3)
	var (
		lRep   = alloc.I32()
		lCopy  = alloc.I32()
		lChain = alloc.I32()
	)
	var b []byte
	b = alloc.EmitDecls(b)

	// TAKE OVER THE LOWERED INPUT: on this signature the newest block on the
	// per-call chain IS the input the canonical ABI just lowered. Unlink it and
	// keep it. Anything else — a zero-length list the host did not allocate —
	// falls back to the copy below.
	b = append(b, 0x23)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x22, lChain)
	b = append(b, 0x20, pPtr, 0x46)
	b = append(b, 0x20, pPtr, 0x41, 0x00, 0x47)
	b = append(b, 0x71)
	b = append(b, 0x04, 0x40)
	b = appendLoadMinus(b, pPtr, 4)
	b = append(b, 0x22, lChain)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)
	b = append(b, 0x20, pPtr, 0x21, lCopy)
	b = append(b, 0x0B)

	if notes.on() {
		// The search block follows the representation's own fields, 8-aligned.
		b = callRealloc(b, reallocIdx, 8, patRepBlockOff(numGroups)+abi.SearchBlockBytes)
	} else {
		b = callRealloc(b, reallocIdx, 4, patRepSize(groups, numGroups))
	}
	b = append(b, 0x21, lRep)

	// The FALLBACK copy, only when the input was not taken over.
	b = append(b, 0x20, lCopy, 0x45)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x00)
	b = append(b, 0x41, 0x01)
	b = append(b, 0x20, pLen)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(reallocIdx))
	b = append(b, 0x21, lCopy)
	// memory.copy of 0 bytes is defined, so an empty input needs no guard.
	b = append(b, 0x20, lCopy)
	b = append(b, 0x20, pPtr)
	b = append(b, 0x20, pLen)
	b = append(b, 0xFC, 0x0A, 0x00, 0x00)
	b = append(b, 0x0B)

	b = append(b, 0x20, lRep, 0x20, lCopy)
	b = st32(b, patRepInput)
	b = append(b, 0x20, lRep, 0x20, pLen)
	b = st32(b, patRepLen)
	b = append(b, 0x20, lRep, 0x20, pStart)
	b = st32(b, patRepPos)
	b = append(b, 0x20, lRep, 0x41, 0x00)
	b = st32(b, patRepDone)
	if notes.on() {
		// A fresh search: its block zeroed (memory.fill).
		b = append(b, 0x20, lRep, 0x41)
		b = utils.AppendSLEB128(b, patRepBlockOff(numGroups))
		b = append(b, 0x6A, 0x41, 0x00, 0x41)
		b = utils.AppendSLEB128(b, abi.SearchBlockBytes)
		b = append(b, 0xFC, 0x0B, 0x00)
	}

	// Detach: the chain goes back to what it held on entry, so the blocks above
	// belong to the handle rather than to this call.
	b = append(b, 0x20, lChain)
	b = append(b, 0x24)
	b = utils.AppendULEB128(b, callListGlobal)

	b = append(b, 0x20, lRep)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(resNewIdx))
	b = append(b, 0x0B)
	return b
}

// emitPatReleaseFinished frees what a FINISHED scanner will never read again —
// its input block, and the notes and memo its search was given — and zeroes each
// pointer, so the destructor frees only what is left. Emitted where `next`
// records the end of the scan or an error: from then on `next` answers from the
// state alone and never calls the body.
//
// It exists because a dropped handle is the only other thing that frees them,
// and a JS guest does not reliably drop one: the engine FastEdge runs never
// calls the FinalizationRegistry its bindings register, so a scan run to its end
// without an explicit dispose held its whole input until the request ended.
func emitPatReleaseFinished(b []byte, pRep byte, freeIdx, numGroups int, notes resourceNotes, lTmp byte) []byte {
	rep := func(b []byte) []byte { return append(b, 0x20, pRep) }
	release := func(b []byte, at int) []byte {
		return emitReleaseHeld(b, rep, at, freeIdx, uint32(lTmp))
	}
	b = release(b, patRepInput)
	if notes.on() {
		for _, off := range []int{abi.SearchNotesOff, abi.SearchBTMemoOff} {
			b = release(b, int(patRepBlockOff(numGroups))+off)
		}
	}
	return b
}

// buildPatternScannerDtorBody emits `[dtor]<res>`: (rep) → ().
//
// It frees exactly what the constructor detached from the call chain and a
// finished `next` has not already released (emitPatReleaseFinished zeroes what
// it frees): the input block and the representation. Everything a `next`
// allocated was freed by that call's post-return.
func buildPatternScannerDtorBody(freeIdx, numGroups int, notes resourceNotes) []byte {
	const pRep = 0x00
	alloc := newLocalAlloc(1)
	lIn := alloc.I32()
	var lHi, lLo byte
	if notes.on() {
		lHi, lLo = alloc.I32(), alloc.I32()
	}
	var b []byte
	b = alloc.EmitDecls(b)
	free := func(b []byte, l byte) []byte {
		// cm_free reads the block's class from the word below the pointer,
		// so it must not see null.
		b = append(b, 0x20, l, 0x04, 0x40, 0x20, l, 0x10)
		b = utils.AppendULEB128(b, uint32(freeIdx))
		return append(b, 0x0B)
	}
	// Newest first, so each block is at the heap top when it is freed and
	// goes back to the bump (cm_free): the notes and memo a search was given
	// — the higher of the two first — then the representation, then the
	// input, which the host lowered before the constructor ran. Freeing the
	// input first left it on a free list below the representation.
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepInput)
	b = append(b, 0x21, lIn)
	if notes.on() {
		b = append(b, 0x20, pRep)
		b = ld32(b, int(patRepBlockOff(numGroups))+abi.SearchNotesOff)
		b = append(b, 0x21, lHi)
		b = append(b, 0x20, pRep)
		b = ld32(b, int(patRepBlockOff(numGroups))+abi.SearchBTMemoOff)
		b = append(b, 0x21, lLo)
		b = append(b, 0x20, lHi, 0x20, lLo, 0x49, 0x04, 0x40) // hi < lo: swap
		b = append(b, 0x20, lHi, 0x20, lLo, 0x21, lHi, 0x21, lLo)
		b = append(b, 0x0B)
		b = free(b, lHi)
		b = free(b, lLo)
	}
	b = append(b, 0x20, pRep, 0x10)
	b = utils.AppendULEB128(b, uint32(freeIdx))
	b = free(b, lIn)
	return append(b, 0x0B)
}

// buildPatternFindNextBody emits `[method]<res>.next` for a find resource:
//
//	(rep) → retptr, carrying result<option<tuple<u32,u32>>, error-code>
//
// Inner: the exported (ptr, len, from) → i64 wrapper, answering
// (start << 32 | end), -1 for no match, or -2 when a Backtracking search's
// memory could not grow. `ptr`/`len` always describe the WHOLE input, so a leading `\b`,
// `\B` or `(?m:^)` judges the real preceding byte rather than a slice edge.
//
// The advance is the module stubs' rule — one past the start of a zero-length
// match, the end otherwise — so the SEQUENCE of matches is the one every other
// language already reports. The adjacent-empty SUPPRESSION stays in the
// consumer stub, where the module-format stubs also keep it: it is a reporting
// rule rather than a scanning one, and moving it here would make the raw
// resource answer differently from the raw module export.
func buildPatternFindNextBody(reallocIdx, freeIdx, innerIdx int, notes resourceNotes, callListGlobal uint32) []byte {
	const pRep = 0x00
	alloc := newLocalAlloc(1)
	lRet := alloc.I32()
	lR := alloc.I64()
	lStart, lEnd, lState := alloc.I32(), alloc.I32(), alloc.I32()
	lTmp := alloc.I32()
	var lBlk, lN, lP, lChain, lSz64, lNeed byte
	if notes.on() {
		lBlk, lN, lP, lChain = alloc.I32(), alloc.I32(), alloc.I32(), alloc.I32()
		lSz64, lNeed = alloc.I64(), alloc.I64()
	}
	var b []byte
	b = alloc.EmitDecls(b)

	b = callRealloc(b, reallocIdx, 4, areaFind)
	b = append(b, 0x21, lRet)

	// Already finished: `none`, and no call into the body. A scanner that
	// reported an ERROR re-reports THAT error for as long as it is called —
	// answering "ok, finished" after an unknown is the silent degradation the
	// sentinels exist to prevent, and a raw WIT consumer has no `done` flag of
	// its own to catch it.
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepDone)
	b = append(b, 0x22, lState)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, lState, 0x41, 0x02, 0x4E) // state >= 2 -> an error to repeat
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lState, 0x41, 0x02, 0x6B)
	b = append(b, 0x3A, 0x00, 0x04)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)
	b = storeDisc(b, lRet, 0, 0)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	if notes.on() {
		b = emitResourceSearch(b, notes, pRep, 0)
	}
	// find(input, len, pos)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepInput)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepLen)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepPos)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	// -2 first: an UNKNOWN answer is not a "no match".
	b = append(b, 0x20, lR, 0x42, 0x7E, 0x51)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, pRep, 0x41, 0x02)
	b = st32(b, patRepDone)
	b = emitPatReleaseFinished(b, pRep, freeIdx, 0, notes, lTmp)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0) // enum index 0: out-of-memory
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0)

	b = append(b, 0x20, lR, 0x42, 0x7F, 0x51)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, pRep, 0x41, 0x01)
	b = st32(b, patRepDone)
	b = emitPatReleaseFinished(b, pRep, freeIdx, 0, notes, lTmp)
	b = storeDisc(b, lRet, 4, 0) // none
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	if notes.on() {
		b = emitResourceNotes(b, notes, pRep, 0, reallocIdx, callListGlobal, lBlk, lN, lP, lChain, lSz64, lNeed)
	}
	// start = wrap(r >> 32), end = wrap(r)
	b = append(b, 0x20, lR, 0x42, 0x20, 0x88, 0xA7, 0x21, lStart)
	b = append(b, 0x20, lR, 0xA7, 0x21, lEnd)

	b = storeDisc(b, lRet, 4, 1)
	b = append(b, 0x20, lRet, 0x20, lStart)
	b = st32(b, 8)
	b = append(b, 0x20, lRet, 0x20, lEnd)
	b = st32(b, 12)

	// pos = end > start ? end : start + 1 — the stub advance rule, so a
	// zero-length match cannot spin the scan.
	b = append(b, 0x20, pRep)
	b = append(b, 0x20, lEnd)
	b = append(b, 0x20, lStart, 0x41, 0x01, 0x6A)
	b = append(b, 0x20, lEnd, 0x20, lStart, 0x4B) // end > start (unsigned)
	b = append(b, 0x1B)                           // select
	b = st32(b, patRepPos)

	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// buildPatternGroupsNextBody emits `[method]<res>.next` for a groups resource:
//
//	(rep) → retptr, carrying result<list<option<tuple<u32,u32>>>, error-code>
//
// Inner: the exported (ptr, len, out_ptr, from) → i32 wrapper, which fills
// out_ptr with numGroups PAIRS of i32 slots and answers an end position, -1, or
// -2.
//
// An EMPTY list means the scan is finished, where find's answer is `none`. The
// two shapes differ because a list is already an option of sorts — a caller
// tests `is_empty()` — and wrapping it in one more discriminant would buy a
// distinction no consumer can act on.
//
// A group is UNSET iff its START slot is negative, the same test the generated
// stubs apply, so all six languages and the component agree on which groups
// participated. The per-group copy is unrolled: numGroups is a compile-time
// constant, so a loop would cost a counter and a bounds test per group to save
// nothing.
func buildPatternGroupsNextBody(reallocIdx, freeIdx, innerIdx, numGroups int, notes resourceNotes, callListGlobal uint32) []byte {
	const pRep = 0x00
	alloc := newLocalAlloc(1)
	var (
		lRet   = alloc.I32()
		lR     = alloc.I32()
		lSlots = alloc.I32()
		lElems = alloc.I32()
		lStart = alloc.I32()
		lEnd   = alloc.I32()
		lState = alloc.I32()
		lTmp   = alloc.I32()
	)
	var lBlk, lN, lP, lChain, lSz64, lNeed byte
	if notes.on() {
		lBlk, lN, lP, lChain = alloc.I32(), alloc.I32(), alloc.I32(), alloc.I32()
		lSz64, lNeed = alloc.I64(), alloc.I64()
	}
	var b []byte
	b = alloc.EmitDecls(b)

	// result<list<…>, error-code>: @0 result disc, @4 list ptr, @8 list len.
	b = callRealloc(b, reallocIdx, 4, areaSetAll)
	b = append(b, 0x21, lRet)

	// Finished, or an error to re-report — see the find body.
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepDone)
	b = append(b, 0x22, lState)
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, lState, 0x41, 0x02, 0x4E)
	b = append(b, 0x04, 0x40)
	b = storeDisc(b, lRet, 0, 1)
	b = append(b, 0x20, lRet)
	b = append(b, 0x20, lState, 0x41, 0x02, 0x6B)
	b = append(b, 0x3A, 0x00, 0x04)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)
	b = storeDisc(b, lRet, 0, 0)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = st32(b, 4)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = st32(b, 8)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	// The slots live INSIDE the representation, so nothing is allocated for
	// them per call and the pointer cannot go stale.
	b = append(b, 0x20, pRep, 0x41)
	b = utils.AppendSLEB128(b, patRepSlots)
	b = append(b, 0x6A, 0x21, lSlots)

	if notes.on() {
		b = emitResourceSearch(b, notes, pRep, numGroups)
	}
	// groups(input, len, slots, pos)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepInput)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepLen)
	b = append(b, 0x20, lSlots)
	b = append(b, 0x20, pRep)
	b = ld32(b, patRepPos)
	b = append(b, 0x10)
	b = utils.AppendULEB128(b, uint32(innerIdx))
	b = append(b, 0x21, lR)

	b = append(b, 0x20, lR, 0x41, 0x7E, 0x46) // r == -2
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, pRep, 0x41, 0x02)
	b = st32(b, patRepDone)
	b = emitPatReleaseFinished(b, pRep, freeIdx, numGroups, notes, lTmp)
	b = storeDisc(b, lRet, 0, 1)
	b = storeDisc(b, lRet, 4, 0)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	b = storeDisc(b, lRet, 0, 0)

	b = append(b, 0x20, lR, 0x41, 0x7F, 0x46) // r == -1
	b = append(b, 0x04, 0x40)
	b = append(b, 0x20, pRep, 0x41, 0x01)
	b = st32(b, patRepDone)
	b = emitPatReleaseFinished(b, pRep, freeIdx, numGroups, notes, lTmp)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = st32(b, 4)
	b = append(b, 0x20, lRet, 0x41, 0x00)
	b = st32(b, 8)
	b = append(b, 0x20, lRet, 0x0F)
	b = append(b, 0x0B)

	if notes.on() {
		b = emitResourceNotes(b, notes, pRep, numGroups, reallocIdx, callListGlobal, lBlk, lN, lP, lChain, lSz64, lNeed)
	}
	b = callRealloc(b, reallocIdx, 4, int32(numGroups*groupElemLen))
	b = append(b, 0x21, lElems)

	// Slot 0 is the whole match and is always set when the engine reported one;
	// its extent drives the advance.
	b = append(b, 0x20, lSlots)
	b = ld32(b, 0)
	b = append(b, 0x21, lStart)
	b = append(b, 0x20, lSlots)
	b = ld32(b, 4)
	b = append(b, 0x21, lEnd)

	for g := 0; g < numGroups; g++ {
		slotStart := g * slotPairLen
		slotEnd := g*slotPairLen + 4
		elem := g * groupElemLen

		b = append(b, 0x20, lSlots)
		b = ld32(b, slotStart)
		b = append(b, 0x41, 0x00)
		b = append(b, 0x48) // i32.lt_s -> unset
		b = append(b, 0x04, 0x40)
		b = storeDisc(b, lElems, elem, 0)
		b = append(b, 0x05)
		b = storeDisc(b, lElems, elem, 1)
		b = append(b, 0x20, lElems)
		b = append(b, 0x20, lSlots)
		b = ld32(b, slotStart)
		b = st32(b, elem+4)
		b = append(b, 0x20, lElems)
		b = append(b, 0x20, lSlots)
		b = ld32(b, slotEnd)
		b = st32(b, elem+8)
		b = append(b, 0x0B)
	}

	b = append(b, 0x20, lRet, 0x20, lElems)
	b = st32(b, 4)
	b = append(b, 0x20, lRet, 0x41)
	b = utils.AppendSLEB128(b, int32(numGroups))
	b = st32(b, 8)

	// The same advance rule find uses.
	b = append(b, 0x20, pRep)
	b = append(b, 0x20, lEnd)
	b = append(b, 0x20, lStart, 0x41, 0x01, 0x6A)
	b = append(b, 0x20, lEnd, 0x20, lStart, 0x4B)
	b = append(b, 0x1B)
	b = st32(b, patRepPos)

	b = append(b, 0x20, lRet)
	b = append(b, 0x0B)
	return b
}

// emitResourceBTMemo gives a resource's Backtracking search its memo once it
// has tripped — (len + 1) × btMemoBytes zeroed bytes, detached like the notes.
func emitResourceBTMemo(b []byte, notes resourceNotes, pRep byte, numGroups, reallocIdx int, callListGlobal uint32, lBlk, lN, lP, lChain, lSz64, lNeed byte) []byte {
	b = append(b, 0x20, pRep, 0x41)
	b = utils.AppendSLEB128(b, patRepBlockOff(numGroups))
	b = append(b, 0x6A, 0x22, lBlk)
	b = ld32(b, abi.SearchBTStateOff)
	b = append(b, 0x41, abi.SearchBTTripped, 0x46, 0x04, 0x40) // if tripped
	b = append(b, 0x20, lBlk)
	b = ld32(b, abi.SearchBTMemoOff)
	b = append(b, 0x45, 0x04, 0x40) // if no memo yet
	b = emitGiveSearchMemory(b, func(b []byte) []byte {
		b = append(b, 0x20, pRep)
		return ld32(b, patRepLen)
	}, notes.btMemoBytes, abi.SearchBTMemoOff, abi.SearchBTMemoCapOff, reallocIdx,
		notes.heap, notes.heads, callListGlobal, lBlk, lN, lP, lChain, lSz64, lNeed)
	return append(b, 0x0B, 0x0B)
}
