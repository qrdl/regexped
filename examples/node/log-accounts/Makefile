# regexped must be built first: run `make` in the repo root.
REGEXPED := ../../../regexped

.PHONY: all build run clean

all: build

# $(REGEXPED) is a prerequisite of every rule that runs it: the stub and the
# compiled .wasm depend on the compiler as much as on the config.
accounts.wasm: regexped.yaml $(REGEXPED)
	$(REGEXPED) compile --config=regexped.yaml

accounts.js: regexped.yaml accounts.wasm $(REGEXPED)
	$(REGEXPED) generate --config=regexped.yaml

build: accounts.wasm accounts.js

# A log of 30,000 lines (about 1.5 MB), 30 of them account activations,
# read in 4 KiB chunks.
app.log:
	awk 'BEGIN { for (i = 1; i <= 30000; i++) { if (i % 1000 == 0) printf "2026-11-28 10:%02d:%02d INFO Account %d activated\n", (i/60)%60, i%60, 4700+i/1000; else printf "2026-11-28 10:%02d:%02d INFO request %d served in %d ms\n", (i/60)%60, i%60, i, i%97 } }' > $@

run: build app.log
	node main.mjs app.log

clean:
	rm -f accounts.wasm accounts.js app.log
