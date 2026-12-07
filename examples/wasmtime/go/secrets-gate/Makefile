# regexped must be built first: run `make` in the repo root.
REGEXPED   := ../../../../regexped
GO         := go

APP_WASM   := app.wasm
REGEX_WASM := gate_regex.wasm
FINAL_WASM := final.wasm
STUB       := stub.go

# 100,000 log lines, about 6 MB. LOG_WITH_KEY is the same log with an AWS
# access key (AWS's own documentation example) on line 200.
LOG          := awk 'BEGIN { for (i = 1; i <= 100000; i++) printf "2026-12-07T10:%02d:%02d INFO request %d served in %d ms\n", (i / 60) % 60, i % 60, i, i % 97 }'
LOG_WITH_KEY := awk 'BEGIN { for (i = 1; i <= 100000; i++) { if (i == 200) print "2026-12-07T10:03:20 DEBUG env AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"; printf "2026-12-07T10:%02d:%02d INFO request %d served in %d ms\n", (i / 60) % 60, i % 60, i, i % 97 } }'

.PHONY: all generate build compile merge run clean

all: merge

# Step 1 – generate Go stub from config
# $(REGEXPED) is a prerequisite of every rule below that runs it: the generated
# stubs and the compiled .wasm depend on the COMPILER as much as on the config.
# Without it a rebuild after a compiler change keeps the stale .wasm and the
# merge fails with an import/export type mismatch.
$(STUB): regexped.yaml $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

generate: $(STUB)

# Step 2 – compile Go source to WASM (wasip1)
$(APP_WASM): main.go $(STUB) go.mod
	GOOS=wasip1 GOARCH=wasm $(GO) build -o $@ .

build: $(APP_WASM)

# Step 3 – compile regexp patterns to WASM
$(REGEX_WASM): regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

compile: $(REGEX_WASM)

# Step 4 – merge Go WASM and regexp WASM into a single module
$(FINAL_WASM): $(APP_WASM) $(REGEX_WASM) regexped.yaml $(REGEXPED)
	$(REGEXPED) merge --config=regexped.yaml --main=$(APP_WASM) $(REGEX_WASM)

merge: $(FINAL_WASM)

# Step 5 – run: a clean log, read to its end (exit status 0), then the same
# log with a key on line 200, where reading stops at the key (exit status 1,
# which is the answer here, not a failure).
run: $(FINAL_WASM)
	@echo "=== 100,000 log lines, no secret ==="
	$(LOG) | wasmtime $(FINAL_WASM)
	@echo ""
	@echo "=== the same log, an AWS key on line 200 ==="
	$(LOG_WITH_KEY) | wasmtime $(FINAL_WASM); test $$? -eq 1

clean:
	rm -f $(APP_WASM) $(REGEX_WASM) $(FINAL_WASM) $(STUB)
