# Recipes run under bash with pipefail. Two coverage targets below pipe
# `go test` into `grep` for readability, and a pipeline's status is its LAST
# command's: `FAIL` is in both filters, so a failing test printed FAIL, grep
# matched it and exited 0, and the gate reported success on failure. That is
# the worst way for a coverage gate to break, since it breaks silently and in
# the passing direction.
SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

GO_SRCS := main.go $(filter-out %_test.go, $(wildcard compile/*.go config/*.go generate/*.go internal/*/*.go merge/*.go))

# `docker` MUST stay in this list: it is now a directory as well as a target, so
# without it make compares docker/'s mtime against regexped's and reports the
# image "up to date" rather than building it.
.PHONY: from-coverage set-coverage re2test setcaps setcaps-likely setcaps-exhaustive setcaps-unicode perftest perftest-check setperf setperf-check setperf-fuel-cross adversary skilltest byteident examples clean unittest lint fmt docker

build: regexped

regexped: $(GO_SRCS) go.mod go.sum
	go build -o regexped .

re2test: build
	$(MAKE) -C tools/re2test test

# Set-capability coverage. `setcaps` is the sampled gate
# that `re2test` already includes; `setcaps-exhaustive` is the whole-corpus
# run, measured in hours — before a release, or after touching a set emitter.
setcaps:
	$(MAKE) -C tools/re2test sets

# The same capability coverage under a non-neutral set-level hint, which
# `setcaps` never applies — see tools/re2test/Makefile's `sets-likely`.
setcaps-likely:
	$(MAKE) -C tools/re2test sets-likely

setcaps-exhaustive:
	$(MAKE) -C tools/re2test sets-exhaustive

# The set capabilities in Unicode mode — see tools/re2test/Makefile's
# `sets-unicode`.
setcaps-unicode:
	$(MAKE) -C tools/re2test sets-unicode

# Emitter reach for the find/groups property sweeps.
#
# The sweeps assert that every exported find/groups answer matches Go at every
# `from`; this target additionally proves WHICH emitters they reach, from the
# coverage profile of that same run. Two facts, one execution — a second corpus
# would drift, and the drift is what let a find-from bug ship: the sweep
# passed for weeks over shapes reaching eight of fourteen find emitters, and two
# of the six it missed were broken.
#
# Kept out of `go test ./...` because it needs two steps; the check skips
# without REGEXPED_COVERPROFILE, so the plain test run stays self-contained.
FROM_COVERPROFILE := $(CURDIR)/tools/fuzz/from-coverage.out

from-coverage:
	cd tools/fuzz && go test -run 'TestFindFrom|TestGroupsFrom' \
		-coverpkg=github.com/qrdl/regexped/compile \
		-coverprofile=$(FROM_COVERPROFILE) ./...
	cd tools/fuzz && REGEXPED_COVERPROFILE=$(FROM_COVERPROFILE) \
		go test -run TestEveryEmitterIsReachedBySweeps -v ./... | grep -E 'emitters|FAIL|ok'
	@rm -f $(FROM_COVERPROFILE)

# Set-emitter reach. Same question as from-coverage, for compile/set_*.go:
# which emitters do the tests that CHECK ANSWERS actually drive? The smoke
# matrix in compile/set_module_test.go proves a shape still COMPILES,
# which is a different claim — see that file's opening comment for the gap it
# describes, and this target for the other side of it.
#
# Runs the whole tools/fuzz suite (~5 min), because the set targets are spread
# across it rather than named by one pattern.
SET_COVERPROFILE := $(CURDIR)/tools/fuzz/set-coverage.out

set-coverage:
	cd tools/fuzz && go test -coverpkg=github.com/qrdl/regexped/compile \
		-coverprofile=$(SET_COVERPROFILE) ./...
	cd tools/fuzz && REGEXPED_SETCOVERPROFILE=$(SET_COVERPROFILE) \
		go test -run TestEverySetEmitterIsReached -v ./... | grep -E 'set emitters|never reached|^ +[a-z]|FAIL|ok'
	@rm -f $(SET_COVERPROFILE)

perftest: build
	$(MAKE) -C tools/perftest

perftest-check: build
	$(MAKE) -C tools/perftest perftest-check

setperf:
	$(MAKE) -C tools/setperf run

setperf-check:
	$(MAKE) -C tools/setperf check

# Cross-engine FUEL: ours vs regex-automata's, both metered over one
# whole-input operation. Deterministic and machine-independent — the number to
# quote when wall-clock would only report this machine's placement noise.
setperf-fuel-cross:
	$(MAKE) -C tools/setperf fuel-cross

# Adversarial drives: every input shape known to make a drive quadratic, and
# the drives already measured linear. Fails when a row expected linear grows
# faster than x2.5 per input doubling; known quadratic rows are reported. Fuel
# is exact, so the verdict does not depend on machine load. See
# tools/advbench/rows.go.
adversary:
	$(MAKE) -C tools/advbench adversary
	$(MAKE) -C tools/advbench adversary-unicode

# The agent skill's code examples (skills/regexped/SKILL.md), built with this
# regexped and run. Needs wasm-merge, wasmtime, Node.js, Go, and cargo with the
# wasm32-wasip1 target.
skilltest:
	$(MAKE) -C tools/skilltest run

# Byte-identical regression net for the single-pattern paths: one fixture
# per code path, compared byte for byte —
# the evidence that a change to a shared emitter did not move single-pattern
# output. See compile/testdata/byteident/README.md.
byteident:
	go test ./compile -run TestByteIdentical -v

examples: build
	$(MAKE) -C examples

unittest:
	go test -p 1 -timeout 30m -coverprofile=cover.out ./compile ./config ./generate ./merge ./internal/... ./component ./check
	@go tool cover -func=cover.out | grep "total:" | awk '{print "Test coverage: " $$3}'
	@rm cover.out

# The build context is docker/, not the repo root: the image needs exactly four
# binaries, and a root context ships the whole tree — .git, testdata, examples —
# to the daemon to copy none of it. Everything the context needs is therefore
# ASSEMBLED in docker/ first, and every one of those four is gitignored.
# DOCKER_ARCH is the one architecture `make docker` builds for: this machine's,
# so the image it produces runs here. release.yml assembles BOTH and builds for
# both; the Dockerfile picks a set with TARGETARCH either way, which is why
# every binary carries its architecture in its name.
DOCKER_ARCH ?= $(shell ./docker/arch.sh)

docker: regexped
	# GOOS=linux as well as GOARCH: the image is Linux whatever this machine
	# is, and a macOS build would otherwise put a Mach-O binary in it that no
	# container can start.
	GOOS=linux GOARCH=$(DOCKER_ARCH) go build -trimpath -ldflags "-s -w" -o docker/regexped-$(DOCKER_ARCH) .
	./docker/get_wasm_merge.sh $(DOCKER_ARCH) "$(CURDIR)/docker/wasm-merge-$(DOCKER_ARCH)"
	# wasm-tools and wac are needed inside the image for `wasm_format:
	# component`, the same way wasm-merge is needed for a module `regexped
	# merge`: wasm-tools wraps the core module into a component, wac composes it
	# with the consumer. All three are fetched INTO the build context at an
	# explicit path, which skips each script's PATH short-circuit: a copy taken
	# from the host's PATH may be linked against a glibc the image does not
	# have. Nothing is ever copied from the host.
	./docker/get_wasm_tools.sh $(DOCKER_ARCH) "$(CURDIR)/docker/wasm-tools-$(DOCKER_ARCH)"
	./docker/get_wac.sh $(DOCKER_ARCH) "$(CURDIR)/docker/wac-$(DOCKER_ARCH)"
	# --platform as well as the build arg. The arg alone picks which binaries
	# are copied in, but the image would still be labelled with this machine's
	# architecture — so `make docker DOCKER_ARCH=arm64` on an amd64 box would
	# produce an amd64 image full of arm64 executables, which fails at run time
	# with no useful message.
	docker build --platform linux/$(DOCKER_ARCH) --build-arg TARGETARCH=$(DOCKER_ARCH) -t regexped docker

lint:
	golangci-lint run -D errcheck $$(go list -f '{{.Dir}}' ./... | grep -v '^$(CURDIR)/tmp/')

fmt:
	gofmt -s -w .

clean:
	rm -f regexped
	$(MAKE) -C tools/re2test clean
	$(MAKE) -C tools/perftest clean
	$(MAKE) -C examples clean
