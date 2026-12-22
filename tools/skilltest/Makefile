.PHONY: run

# The repository root goes first on PATH: that is where `make` puts regexped,
# and where a downloaded wasm-merge usually is.
run:
	$(MAKE) -C ../.. regexped
	PATH="$(abspath ../..):$$PATH" go run . $(ARGS)
