# regexped must be built first: run `make` in the repo root. Needs cargo with
# the wasm32-wasip2 target, wasm-tools and wac (for `regexped merge`), and jco
# (npm install -g @bytecodealliance/jco) to run the composed component on
# Node.js.
REGEXPED    := ../../../regexped
WASM_TARGET := wasm32-wasip2
GUEST_WASM  := target/$(WASM_TARGET)/release/secrets_stream.wasm

.PHONY: all build run clean

all: composed.wasm

# One stamp for the component and its .wit, which `regexped compile` writes
# together; the stub is generated from the same config.
secrets.wasm: regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

stubs.rs: regexped.yaml $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

$(GUEST_WASM): main.rs stubs.rs Cargo.toml
	cargo build --release --target $(WASM_TARGET)

build: $(GUEST_WASM)

# The guest and the regexp component composed with wac, through the same
# `regexped merge` a module build runs.
composed.wasm: $(GUEST_WASM) secrets.wasm regexped.yaml $(REGEXPED)
	$(REGEXPED) merge --config=regexped.yaml --main=$(GUEST_WASM) secrets.wasm

# About 2 MB of text with a secret every 2,000 lines, piped into the
# component on Node.js.
run: composed.wasm
	@awk 'BEGIN { for (i = 1; i <= 40000; i++) { if (i % 6000 == 0) printf "key AKIAIOSFODNN7EXAMPL%d\n", i % 10; else if (i % 6000 == 2000) printf "token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345678%d\n", i % 10; else if (i % 6000 == 4000) printf "slack xoxb-1234567890-abcdefghijklmnopqrst%04d\n", i % 10000; else printf "line %d of ordinary text, nothing to see here\n", i } }' \
		| jco run composed.wasm

clean:
	cargo clean
	rm -f secrets.wasm secrets.wit stubs.rs composed.wasm
