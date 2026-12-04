//go:build wasip1

// Parses a CSV file read from stdin as a STREAM: a writer goroutine reads
// stdin in 4 KiB chunks and sends them into a channel; csvRows owns the
// stream in a goroutine of its own and sends each row it finds; the program
// ranges over the rows in a plain loop and parses each one.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
)

// limit is the most bytes kept for one row: a row that never ends would
// otherwise keep growing (the stream stores none of those bytes; csvRows
// does).
const limit = 1 << 20

func main() {
	quiet := len(os.Args) > 1 && os.Args[1] == "-q"

	in := make(chan []byte, 4)
	go func() {
		defer close(in) // closing the channel is the end of the input
		r := bufio.NewReader(os.Stdin)
		for {
			buf := make([]byte, 4096)
			n, err := r.Read(buf)
			if n > 0 {
				in <- buf[:n]
			}
			if err == io.EOF {
				return
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "read:", err)
				return
			}
		}
	}()

	total, valid := 0, 0
	for ev := range csvRows(in, limit) {
		if ev.Err != nil {
			fmt.Fprintln(os.Stderr, "csv-stream:", ev.Err)
			os.Exit(2)
		}
		total++
		// The row's fields, by the whole-input groups search over the row.
		it := parse_csv_row(ev.Row, 0)
		for m := range it.Matches() {
			id, name, email := m[parse_csv_row_id], m[parse_csv_row_name], m[parse_csv_row_email]
			if !quiet {
				fmt.Printf("@%-6d id=%-6s name=%-26s email=%s\n", ev.Offset,
					ev.Row[id.Start:id.End], ev.Row[name.Start:name.End], ev.Row[email.Start:email.End])
			}
			valid++
			break
		}
		err := it.Err()
		it.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "parse_csv_row:", err)
			os.Exit(2)
		}
	}
	fmt.Printf("%d rows total, %d valid, %d with invalid email\n", total, valid, total-valid)
}

// rowEvent is one row the stream found — its bytes and its offset in the
// whole input — or the error that ended the stream.
type rowEvent struct {
	Offset uint64
	Row    []byte
	Err    error
}

// csvRows owns a find_csv_row stream in one goroutine: it pushes the chunks
// that arrive on in, finishes the stream when in is closed, and sends every
// row on the channel it returns, closing it at the end. It keeps the bytes a
// row not reported yet can start in — the last `keep` bytes at each NEED
// INPUT — and rebases the stream so position 0 is the first of them, so
// positions index the kept bytes directly. More than limit kept bytes is an
// error.
func csvRows(in <-chan []byte, limit int) <-chan rowEvent {
	out := make(chan rowEvent)
	go func() {
		defer close(out)
		fail := func(err error) {
			out <- rowEvent{Err: err}
			go func() { // let the writer finish
				for range in {
				}
			}()
		}
		s, err := find_csv_row()
		if err != nil {
			fail(err)
			return
		}
		defer s.Close() // mandatory: gives the stream's memory back
		var kept, chunk []byte
		var origin uint64
		finished := false
		for {
			st, err := s.Step()
			if err != nil {
				fail(err)
				return
			}
			switch st.Kind {
			case StepMatch:
				row := append([]byte(nil), kept[st.Match.Start:st.Match.End]...)
				out <- rowEvent{Offset: origin + uint64(st.Match.Start), Row: row}
				continue
			case StepDone:
				return
			}
			// NEED INPUT: only the last Keep bytes can still be part of a row.
			keep := int(st.Keep)
			if keep > limit {
				fail(fmt.Errorf("a row longer than %d bytes at offset %d", limit, origin+uint64(len(kept)-keep)))
				return
			}
			drop := len(kept) - keep
			kept = append(kept[:0], kept[drop:]...)
			origin += uint64(drop)
			if err := s.Rebase(uint(keep)); err != nil {
				fail(err)
				return
			}
			if len(chunk) == 0 {
				c, ok := <-in
				if !ok {
					if finished {
						fail(fmt.Errorf("the stream asked for input after finish"))
						return
					}
					if err := s.Finish(); err != nil {
						fail(err)
						return
					}
					finished = true
					continue
				}
				chunk = c
			}
			// FLOW CONTROL: push may take only part of the chunk; the rest
			// goes at the next NEED INPUT, after the stream read what it took.
			n, complete, err := s.Push(chunk)
			if err != nil {
				fail(err)
				return
			}
			if complete { // nothing more can be reported
				return
			}
			kept = append(kept, chunk[:n]...)
			chunk = chunk[n:]
		}
	}()
	return out
}
