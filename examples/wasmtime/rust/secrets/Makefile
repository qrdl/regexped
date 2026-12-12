# regexped must be built first: run `make` in the repo root.
#
# A COMPONENT example consumed through a GENERATED stub. Four steps: compile the
# patterns into a component, generate the stub, build the consumer as a guest
# component, compose the two. The last step is `regexped merge` — the same
# command a module build uses, which dispatches on wasm_format and calls `wac`
# where a module build calls `wasm-merge`.
REGEXPED  := ../../../../regexped
COMPONENT := secrets.wasm
WIT       := secrets.wit
STUB      := stubs.rs
GUEST     := target/wasm32-wasip2/release/secrets.wasm
FINAL     := composed.wasm

# --- the MERGED build ---------------------------------------------------------
# The same main.rs and patterns, also ending as one component, but the regexp
# code is merged into the app's core module first, so it reads the input in
# place instead of copying it into a second component. Everything it produces
# lives under merged/ so the two builds cannot collide.
MERGED_CFG   := regexped-merged.yaml
MERGED_DIR   := merged
MERGED_STUB  := $(MERGED_DIR)/stubs.rs
MERGED_REGEX := $(MERGED_DIR)/secrets.wasm
MERGED_GUEST := $(MERGED_DIR)/target/wasm32-wasip2/release/secrets.wasm
MERGED_CORE  := $(MERGED_DIR)/core.wasm
MERGED_FINAL := $(MERGED_DIR)/app.wasm

.PHONY: all compile generate build compose run merged merged-run clean

all: compose

# Step 1 – compile the patterns into a component, plus the sibling .wit.
# $(REGEXPED) is a prerequisite because the component depends on the COMPILER as
# much as on the config.
#
# Both come from ONE compile: a grouped target (`&:`, GNU make 4.3 or later)
# runs its recipe once for both, under -j too, and either one missing or out
# of date reruns it. A plain rule naming two targets would run it once per
# target, and twice at once under -j.
$(COMPONENT) $(WIT) &: regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

compile: $(COMPONENT)

# Step 2 – generate the Rust stub. Its API is identical to the module-format
# stub's; only what sits under it differs.
$(STUB): regexped.yaml $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

generate: $(STUB)

# Step 3 – build the consumer as a GUEST component. wasm32-wasip2 emits a
# component directly, so no cargo-component is needed.
$(GUEST): main.rs $(STUB) Cargo.toml
	cargo build --target wasm32-wasip2 --release

build: $(GUEST)

# Step 4 – compose the guest with the regexp component. Until this runs the guest
# has an unsatisfied import and will not instantiate. --main is the SOCKET (the
# component with the unsatisfied import); the positionals are regexped's own.
$(FINAL): $(GUEST) $(COMPONENT)
	$(REGEXPED) merge --config=regexped.yaml --main=$(GUEST) $(COMPONENT)

compose: $(FINAL)

# Step 5 – run with test inputs; `make run` and `make merged-run` share them
define run_inputs
	@echo "=== clean text ==="
	wasmtime run $(1) "nothing sensitive here"
	@echo ""
	@echo "=== GitHub personal access token ==="
	wasmtime run $(1) "Authorization: Bearer ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab"
	@echo ""
	@echo "=== JWT ==="
	wasmtime run $(1) "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	@echo ""
	@echo "=== AWS access key ==="
	wasmtime run $(1) "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
	@echo ""
	@echo "=== multiple secrets in one string (demonstrates the generated iterator) ==="
	wasmtime run $(1) "key=AKIAIOSFODNN7EXAMPLE token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789Ab"
endef

run: $(FINAL)
	$(call run_inputs,$(FINAL))

# Merged step 1 – compile the patterns into a core module (wasm_format: module).
$(MERGED_REGEX): $(MERGED_CFG) $(REGEXPED)
	$(REGEXPED) compile --config=$(MERGED_CFG)

# Merged step 2 – generate the module-format stub, with the same API.
$(MERGED_STUB): $(MERGED_CFG) $(REGEXPED)
	$(REGEXPED) generate --config=$(MERGED_CFG)

# Merged step 3 – build the app, stopping at its CORE module. rustc links
# wasm32-wasip2 through wasm-component-ld, which would go on to wrap the module
# into a component; --skip-wit-component tells it not to.
$(MERGED_GUEST): main.rs $(MERGED_STUB) Cargo.toml
	cargo rustc --target wasm32-wasip2 --release --features merged \
	  --target-dir $(MERGED_DIR)/target -- -C link-arg=--skip-wit-component

# Merged step 4 – merge the two core modules (wasm-merge).
$(MERGED_CORE): $(MERGED_GUEST) $(MERGED_REGEX)
	$(REGEXPED) merge --config=$(MERGED_CFG) --main=$(MERGED_GUEST) $(MERGED_REGEX)

# Merged step 5 – wrap the result into a component. The interface description
# it needs is already inside the app's module, and no adapter is needed.
$(MERGED_FINAL): $(MERGED_CORE)
	wasm-tools component new $(MERGED_CORE) -o $@

merged: $(MERGED_FINAL)

merged-run: $(MERGED_FINAL)
	$(call run_inputs,$(MERGED_FINAL))

clean:
	cargo clean
	rm -f $(COMPONENT) $(WIT) $(STUB) $(FINAL)
	rm -rf $(MERGED_DIR)
