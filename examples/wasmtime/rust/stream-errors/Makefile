# regexped must be built first: run `make` in the repo root.
#
# A COMPONENT under WASI 0.3, consumed through a GENERATED stub: compile the
# pattern into a component, generate the stub, build the program as a guest
# component, compose the two with `regexped merge` (which calls `wac`).
REGEXPED    := ../../../../regexped
WASM_TARGET := wasm32-wasip3

COMPONENT := errors.wasm
WIT       := errors.wit
STUB      := stub.rs
GUEST     := target/$(WASM_TARGET)/release/stream_errors.wasm
FINAL     := composed.wasm

# A WASI 0.3 component runs only with these two wasmtime options.
WASMTIME := wasmtime run -S p3 -W component-model-async

.PHONY: all compile generate build compose run clean

all: compose

# $(REGEXPED) is a prerequisite of every rule that runs it: the stub and the
# component depend on the compiler as much as on the config. The component and
# its .wit come from ONE compile (a grouped target, GNU make 4.3 or later).
$(COMPONENT) $(WIT) &: regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

compile: $(COMPONENT)

$(STUB): regexped.yaml $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

generate: $(STUB)

$(GUEST): main.rs $(STUB) Cargo.toml
	cargo build --target $(WASM_TARGET) --release

build: $(GUEST)

# --main is the SOCKET (the program, with the unsatisfied import); the
# positional is regexped's component.
$(FINAL): $(GUEST) $(COMPONENT) regexped.yaml $(REGEXPED)
	$(REGEXPED) merge --config=regexped.yaml --main=$(GUEST) $(COMPONENT)

compose: $(FINAL)

# A log of 20,000 lines (about 1.2 MB), streamed through stdin in 4 KiB
# chunks; the program prints the 40 error lines among them.
run: $(FINAL)
	@awk 'BEGIN { for (i = 1; i <= 20000; i++) { if (i % 500 == 0) printf "2026-12-03 10:%02d:%02d ERROR disk %d is full\n", (i/60)%60, i%60, i; else printf "2026-12-03 10:%02d:%02d INFO request %d served\n", (i/60)%60, i%60, i } }' \
		| $(WASMTIME) $(FINAL)

clean:
	cargo clean
	rm -f $(STUB) $(COMPONENT) $(WIT) $(FINAL)
