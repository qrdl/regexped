# Memory model

Where a search's memory lives, who allocates it, and what is copied, in each
of the three output kinds — for the whole-input API and for streams. The
details are in [wasm.md](wasm.md) (layouts, the raw ABI),
[component.md](component.md) (the copy a component costs),
[js-api.md](js-api.md) (the JavaScript stub's regions) and
[streaming.md](streaming.md) (streams).

| | Merged module (Rust, Go, C, AssemblyScript) | Standalone module (JavaScript, TypeScript) | Component (`wasm_format: component`) |
|---|---|---|---|
| Built | `output:` set; `regexped merge` (wasm-merge) links the regexp module into the program's | no `output:`; the stub loads the module | `wasm_format: component`; `regexped merge` (wac) composes it with the program |
| Memories | two: the PROGRAM's (index 0) and the regexp module's own (its tables) | one: the MODULE's — tables, input, everything | two instances, two memories: the program's and the component's |
| The input | read IN PLACE from the program's memory: no copy | COPIED into the module's memory by the stub, every call | COPIED into the component by the canonical ABI, every call that passes it |
| Per-search memory (notes, Backtracking memo, gate array, answer cache) | the program's, allocated by the stub | regions of the module's memory, allocated by the stub | the component's own heap |
| A stream's memory | the program's, held by the stub | regions of the module's memory, held by the stub | the component's own heap |
| `max_memory` | the regexp module's memory maximum (tables, Backtracking scratch), and the stubs COUNT what they allocate against it | the module memory's maximum: covers input, regions, streams | the component memory's maximum |

## Merged module: the program holds the memory

`wasm-merge` produces ONE module with two memories. Index 0 is the program's —
its stack, heap, and the input it wants searched — and the regexp code reads
it directly: a `find` over a buffer is a call with the buffer's address, and
nothing is copied. The regexp module's own memory holds its tables and, for a
Backtracking program, the scratch its fallback grows.

What a search needs beyond that — a per-search block and its notes, a
Backtracking memo, a set's gate array and answer cache, a stream's state
block, input buffer and notes — the generated stub allocates in the program's
memory: Rust `Vec`s, Go slices, C `malloc` or the caller's buffers,
AssemblyScript `heap.alloc`. The module allocates none of it; it says what it
needs and the stub hands it over. With `max_memory` set, the stub counts every
such allocation against it (a constant for the module's own memory included),
and a take that does not fit answers out of memory. Closing an iterator or a
stream gives its bytes back to the count.

## Standalone module: the module's memory is the only memory

A JavaScript or TypeScript program cannot hand WASM a pointer: a `string` or a
`Uint8Array` lives in the JavaScript heap, and WASM code can only address its
own linear memory. So the only memory is the module's, and the stub COPIES
every input into it — `encodeInto` writes a string's UTF-8 bytes straight into
WASM memory — before the module can read it.

The stub manages that memory as REGIONS on a stack: each live iterator or
stream owns one, holding its input, its out area and its search state; a
finished one is freed, and free regions at the top are given back. Memory
grows to fit (`memory.grow`) and never shrinks. `max_memory` is the module
memory's maximum, so it covers everything: the input copy, the regions, every
open stream. An input that does not fit throws a `RangeError`; a search or a
stream that cannot get memory throws the out-of-memory error.

## Component: the component holds the memory

A component shares nothing with its caller. Every call that passes input —
`match`, constructing a `find` or `groups` resource, a set capability, a
stream's `push` — has its bytes copied by the canonical ABI into the
component's memory (about 0.6-0.9 ns per byte between composed components, measured on wasmtime), where
the component keeps them as long as it needs them: a `find` resource for its
whole scan, a find stream until it has read them. Everything else lives there
too, on the component's own heap, and is freed when the resource is dropped
(or, for a finished scan, when it ends). `max_memory` caps the component's
memory; an input that does not fit traps the allocator. Under `wasi: 0.3.0` a
stream's `push` is the exception: its chunk comes through a `stream<u8>`, and
the host copies it once, from the caller's bytes straight into the stream's
input buffer (a one-shot stream: a block freed after the push), so the chunk
is not held twice
([component.md](component.md#wasi-030-the-input-through-a-streamu8)). A WASM program that
wants to avoid the copy can merge a MODULE into its core module before it
becomes a component — see
[component.md](component.md#avoiding-the-copy), "Avoiding the copy".

## Streams

A stream never holds the WHOLE input. Per open stream:

| | Merged module | Standalone module | Component |
|---|---|---|---|
| State block and answer area (a few dozen bytes; a find stream's answer area holds a batch of results when the stream is opened with a batch size, 8 bytes each, 12 in a set, 8 per group for a `groups_func`) | stub, in the program's memory | stub, a region | component |
| A find stream's input buffer (up to `max_input_buffer`; on a `find_func` up to twice that and 8 bytes) | stub: Rust `Vec`, Go slice, C `malloc` or the caller's, AS heap | stub, a region | component |
| Notes (where the pattern needs them, asked for by `step`; an overlapping set's `find`: its pending match starts, 16 bytes each) | stub, as above | stub, a region | component |
| The bytes a caller keeps for its matches (the keep count) | the CALLER | the CALLER | the CALLER |

The last row is the caller's own memory, which no `max_memory` covers: see
the warning in streaming.md, "Positions, the keep count and `rebase`".
