package main

// The generated inputs of docs/streaming_perf.md: `-gen <kind> -o <file>`.
// Every kind is built from a fixed seed by a generator written out here
// (splitmix64), so a kind is the same bytes on every machine and under every
// Go version. A file is the first whole lines that reach -size bytes.

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// rng is splitmix64.
type rng struct{ s uint64 }

func (r *rng) next() uint64 {
	r.s += 0x9E3779B97F4A7C15
	z := r.s
	z = (z ^ z>>30) * 0xBF58476D1CE4E5B9
	z = (z ^ z>>27) * 0x94D049BB133111EB
	return z ^ z>>31
}

// n is a number in [0, k).
func (r *rng) n(k int) int { return int(r.next() % uint64(k)) } //nolint:gosec // k > 0

func (r *rng) pick(s []string) string { return s[r.n(len(s))] }

// chars is k characters of alphabet.
func (r *rng) chars(alphabet string, k int) string {
	b := make([]byte, k)
	for i := range b {
		b[i] = alphabet[r.n(len(alphabet))]
	}
	return string(b)
}

const (
	lower    = "abcdefghijklmnopqrstuvwxyz"
	digits   = "0123456789"
	upperNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	alnum    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

var (
	firstNames = []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "niaj", "olivia", "peggy", "rupert", "sybil", "trent", "victor", "wendy", "yusuf"}
	lastNames  = []string{"brown", "smith", "jones", "garcia", "miller", "davis", "wilson", "moore", "taylor", "anderson", "thomas", "jackson", "white", "harris", "martin", "clark"}
	domains    = []string{"example.com", "example.org", "mail.example.net", "corp.example.io", "test.dev"}
	words      = strings.Fields(`the of and to in is that for it as was with be by on not he this are or his from at which but have an
		had they you were their one all we can her has there been if more when will would who so no out up into than them only
		some could time these two may then do first any my now such like our over man even most made after also did many before
		must through years where much your way well down should because each just those people how too little state good very
		make world still own see men work long get here between both life being under never day same another know while last
		might us great old year off come since against go came right used take three request server client value config token
		update service handler buffer stream chunk input output result error status deploy build release version module memory`)
)

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// sentence is a line of ordinary prose, about 40 to 110 bytes.
func (r *rng) sentence() string {
	var b strings.Builder
	n := 6 + r.n(12)
	for i := 0; i < n; i++ {
		w := r.pick(words)
		if i == 0 {
			w = capital(w)
		}
		b.WriteString(w)
		switch {
		case i == n-1:
			b.WriteString(".")
		case r.n(9) == 0:
			b.WriteString(", ")
		default:
			b.WriteString(" ")
		}
	}
	return b.String()
}

// textLine is a line of the `text` kind: prose, or now and then a line of the
// sort a config file or a source file holds.
func (r *rng) textLine() string {
	switch r.n(12) {
	case 0:
		return fmt.Sprintf("%s_%s = \"%s\"", r.pick(words), r.pick(words), r.chars(lower, 6+r.n(10)))
	case 1:
		return fmt.Sprintf("    %s.%s(%d, \"%s\");", r.pick(words), r.pick(words), r.n(5000), r.pick(words))
	case 2:
		return fmt.Sprintf("# %s %s: see https://docs.example.com/%s/%s", capital(r.pick(words)), r.pick(words), r.pick(words), r.pick(words))
	}
	return r.sentence()
}

// A secret of each kind the secrets case's set looks for.
func (r *rng) secret(kind int) string {
	base64ish := alnum + "/+"
	urlsafe := alnum + "_-"
	switch kind % 7 {
	case 0:
		return "AKIA" + r.chars(upperNum, 16)
	case 1:
		return "aws_secret_access_key = " + r.chars(base64ish, 40)
	case 2:
		return "ghp_" + r.chars(alnum, 36)
	case 3:
		return "eyJ" + r.chars(urlsafe, 30) + "." + r.chars(urlsafe, 60) + "." + r.chars(urlsafe, 40)
	case 4:
		return "xoxb-" + r.chars(alnum, 24)
	case 5:
		return "sk_live_" + r.chars(alnum, 28)
	}
	return "AIza" + r.chars(urlsafe, 35)
}

func (r *rng) email() string {
	return fmt.Sprintf("%s.%s@%s", r.pick(firstNames), r.pick(lastNames), r.pick(domains))
}

func (r *rng) ip() string {
	return fmt.Sprintf("%d.%d.%d.%d", 10+r.n(200), r.n(256), r.n(256), 1+r.n(254))
}

// genKinds is every kind -gen takes: the line generator, given the line's
// number and the bytes written so far out of size.
var genKinds = map[string]struct {
	about string
	line  func(r *rng, i, at, size int) string
}{
	"log": {"a service log: 80% INFO, 10% DEBUG, 6% WARN, 4% ERROR lines", func(r *rng, i, _, _ int) string {
		return logLine(r, i, false)
	}},
	"log-quiet": {"the same log with nothing wrong in it: INFO and DEBUG lines only", func(r *rng, i, _, _ int) string {
		return logLine(r, i, true)
	}},
	"csv": {"a CSV file of six fields a row: id,name,email,status,amount,date", func(r *rng, i, _, _ int) string {
		return csvRow(r, i)
	}},
	"csv-broken": {"the same CSV with one row of five fields at half its length", func(r *rng, i, at, size int) string {
		row := csvRow(r, i)
		if at < size/2 && at+len(row)+1 >= size/2 {
			return row[:strings.LastIndexByte(row, ',')]
		}
		return row
	}},
	"text": {"prose with a few config and source lines; holds no secret", func(r *rng, _, _, _ int) string {
		return r.textLine()
	}},
	"secrets": {"the same text with a secret planted about every 16 KB", func(r *rng, i, _, _ int) string {
		line := r.textLine()
		if i%200 == 100 {
			return fmt.Sprintf("%s_key: %s", r.pick(words), r.secret(i/200))
		}
		return line
	}},
	"contacts": {"prose with an e-mail address, a URL or a phone number about every 300 bytes", func(r *rng, i, _, _ int) string {
		line := r.textLine()
		switch i % 12 {
		case 3:
			return line + " Write to " + r.email() + " for details."
		case 7:
			return line + " See https://" + r.pick(domains) + "/" + r.pick(words) + "/" + r.pick(words) + " first."
		case 11:
			return fmt.Sprintf("%s Call +%d %03d %04d.", line, 1+r.n(98), r.n(1000), r.n(10000))
		}
		return line
	}},
	"contacts-rules": {"lines that keep an e-mail find reading far past each match: an address, then a long rule of dashes", func(r *rng, i, _, _ int) string {
		if i%4 == 0 {
			return r.email() + strings.Repeat("-", 1500+r.n(1000))
		}
		return r.textLine()
	}},
}

func logLine(r *rng, i int, quiet bool) string {
	sec := i * 2
	ts := fmt.Sprintf("2026-03-%02dT%02d:%02d:%02dZ", 1+sec/86400%28, sec/3600%24, sec/60%60, sec%60)
	host := fmt.Sprintf("web-%d", 1+r.n(6))
	roll := r.n(100)
	if quiet && roll >= 90 {
		roll = r.n(90)
	}
	switch {
	case roll < 60:
		status := []int{200, 200, 200, 204, 301, 304, 404}[r.n(7)]
		return fmt.Sprintf("%s %s INFO [http] GET /api/v1/%s/%d status=%d took %dms client=%s", ts, host, r.pick(words), r.n(100000), status, 1+r.n(900), r.ip())
	case roll < 80:
		return fmt.Sprintf("%s %s INFO [auth] user=%s_%d login ok from %s", ts, host, r.pick(firstNames), r.n(100), r.ip())
	case roll < 90:
		return fmt.Sprintf("%s %s DEBUG [cache] hit key=sess:%s ttl=%ds", ts, host, r.chars(lower+digits, 16), r.n(3600))
	case roll < 93:
		return fmt.Sprintf("%s %s WARN [db] slow query took %dms table=%s", ts, host, 1000+r.n(9000), r.pick(words))
	case roll < 96:
		return fmt.Sprintf("%s %s WARN [queue] timeout after %dms, retrying", ts, host, 1000*(1+r.n(30)))
	case roll < 97:
		return fmt.Sprintf("%s %s ERROR [http] POST /api/v1/%s status=5%02d took %dms client=%s", ts, host, r.pick(words), r.n(5), 1+r.n(30000), r.ip())
	case roll < 98:
		return fmt.Sprintf("%s %s ERROR [auth] user=%s_%d login failed from %s", ts, host, r.pick(firstNames), r.n(100), r.ip())
	case roll < 99:
		return fmt.Sprintf("%s %s ERROR [net] connection refused to %s:5432", ts, host, r.ip())
	}
	return fmt.Sprintf("%s %s ERROR [net] connection reset by %s", ts, host, r.ip())
}

func csvRow(r *rng, i int) string {
	first, last := r.pick(firstNames), r.pick(lastNames)
	status := "active"
	switch roll := r.n(100); {
	case roll < 5:
		status = "failed"
	case roll < 20:
		status = "pending"
	case roll < 30:
		status = "closed"
	}
	return fmt.Sprintf("%d,%s %s,%s.%s@%s,%s,%d.%02d,2026-%02d-%02d", 1000+i, capital(first), capital(last), first, last, r.pick(domains),
		status, r.n(5000), r.n(100), 1+r.n(12), 1+r.n(28))
}

// generate writes kind to path: whole lines until size bytes are reached.
func generate(kind, path string, size int, seed uint64) error {
	g, ok := genKinds[kind]
	if !ok {
		return fmt.Errorf("-gen %q: no such kind; kinds:\n%s", kind, kindList())
	}
	r := &rng{s: seed}
	var b strings.Builder
	b.Grow(size + 4096)
	for i := 0; b.Len() < size; i++ {
		b.WriteString(g.line(r, i, b.Len(), size))
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644) //nolint:gosec // a test input
}

func kindList() string {
	names := make([]string, 0, len(genKinds))
	for k := range genKinds {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, k := range names {
		fmt.Fprintf(&b, "  %-15s %s\n", k, genKinds[k].about)
	}
	return b.String()
}
