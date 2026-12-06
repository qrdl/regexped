# regexped must be built first: run `make` in the repo root.
REGEXPED    := ../../../../regexped
WASM_TARGET := wasm32-wasip1

MAIN_WASM  := target/$(WASM_TARGET)/release/stream_errors.wasm
REGEX_WASM := errors.wasm
FINAL_WASM := final.wasm

.PHONY: all generate compile build merge run clean

all: merge

# $(REGEXPED) is a prerequisite of every rule that runs it: the stub and the
# compiled .wasm depend on the compiler as much as on the config.
stub.rs: regexped.yaml $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

generate: stub.rs

$(MAIN_WASM): main.rs stub.rs Cargo.toml
	cargo build --target $(WASM_TARGET) --release

build: $(MAIN_WASM)

$(REGEX_WASM): regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

compile: $(REGEX_WASM)

$(FINAL_WASM): $(MAIN_WASM) $(REGEX_WASM) regexped.yaml $(REGEXPED)
	$(REGEXPED) merge --config=regexped.yaml --main=$(MAIN_WASM) $(REGEX_WASM)

merge: $(FINAL_WASM)

# A log of 20,000 lines (about 1.2 MB), streamed through stdin in 4 KiB
# chunks; the program prints the 40 error lines among them.
run: $(FINAL_WASM)
	@awk 'BEGIN { for (i = 1; i <= 20000; i++) { if (i % 500 == 0) printf "2026-12-03 10:%02d:%02d ERROR disk %d is full\n", (i/60)%60, i%60, i; else printf "2026-12-03 10:%02d:%02d INFO request %d served\n", (i/60)%60, i%60, i } }' \
		| wasmtime run $(FINAL_WASM)

clean:
	cargo clean
	rm -f stub.rs $(REGEX_WASM) $(FINAL_WASM)
