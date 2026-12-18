.PHONY: run inputs doc clean

# The inputs docs/streaming_perf.md is measured on. Generated from a fixed
# seed, so they are the same bytes everywhere; not checked in.
KINDS  := log log-quiet csv csv-broken text secrets contacts contacts-rules
INPUTS := $(KINDS:%=inputs/%.txt)

# Your own config and input:
#   make run ARGS="-config ../../regexped.yaml -input access.log"
#   make run ARGS="-config my.yaml -input a.bin -input b.bin -chunks 512,8KiB,64KiB"
run:
	go run . $(ARGS)

inputs: $(INPUTS)

inputs/%.txt: gen.go
	@mkdir -p inputs
	go run . -gen $* -o $@

# Every table of docs/streaming_perf.md, as Markdown. Fuel is exact, so a
# second run prints the same numbers.
doc: inputs
	go run . -md -config cases/log.yaml     -input inputs/log.txt      -input inputs/log-quiet.txt
	go run . -md -config cases/csv.yaml     -input inputs/csv.txt      -input inputs/csv-broken.txt
	go run . -md -config cases/secrets.yaml -input inputs/secrets.txt  -input inputs/text.txt
	go run . -md -config cases/groups.yaml  -input inputs/log.txt      -input inputs/csv.txt
	go run . -md -config cases/unbounded-64k.yaml -input inputs/contacts.txt -input inputs/contacts-rules.txt
	go run . -md -config cases/unbounded-1m.yaml  -input inputs/contacts.txt -input inputs/contacts-rules.txt

clean:
	rm -rf streamtest inputs
