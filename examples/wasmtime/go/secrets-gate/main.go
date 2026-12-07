//go:build wasip1

// Checks whether stdin holds any secret, as a STREAM, and stops reading at
// the first one: a reader goroutine reads stdin in 4 KiB chunks and sends
// them into a channel; a scanner goroutine owns a secrets_gate stream (the
// set's scan_any) and pushes each chunk; main waits for the scanner's one
// event — a secret found, or the end of the input with none — and on a
// secret cancels the reader, which would otherwise read the rest of the
// input for nothing.
//
// Exit status: 1 a secret was found, 0 none, 2 an error.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

// event is the scanner's answer: the id of a secret found (found), the bytes
// it scanned, or the error that ended the scan.
type event struct {
	found   bool
	id      int
	scanned int64
	err     error
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	chunks := make(chan []byte, 4)
	events := make(chan event, 2) // the reader's error and the scanner's answer
	readerDone := make(chan struct{})
	var read int64 // written by the reader only; read by main after readerDone

	// The reader: stdin into chunks, until the end of the input or a cancel.
	go func() {
		defer close(readerDone)
		defer close(chunks) // closing the channel is the end of the input
		for ctx.Err() == nil {
			buf := make([]byte, 4096)
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				read += int64(n)
				select {
				case chunks <- buf[:n]:
				case <-ctx.Done(): // the answer is in: stop reading
					return
				}
			}
			if err == io.EOF {
				return
			}
			if err != nil {
				events <- event{err: fmt.Errorf("read: %w", err)}
				return
			}
		}
	}()

	// The scanner: owns the stream, sends main one event.
	go func() {
		events <- scan(chunks)
	}()

	ev := <-events
	cancel()
	<-readerDone // the reader has stopped: read is final

	switch {
	case ev.err != nil:
		fmt.Fprintln(os.Stderr, "secrets-gate:", ev.err)
		os.Exit(2)
	case ev.found:
		fmt.Printf("secret found: %s — stopped after reading %d bytes (%d scanned)\n",
			SecretsPatternName(ev.id), read, ev.scanned)
		os.Exit(1)
	}
	fmt.Printf("no secret in %d bytes\n", ev.scanned)
}

// scan pushes every chunk into a secrets_gate stream until the stream is
// COMPLETE — a secret was found, nothing more can change the answer — or
// chunks is closed, then gives the answer. It stops taking chunks at the
// first secret: the reader is then left waiting on the channel until main
// cancels it.
func scan(chunks <-chan []byte) event {
	s, err := secrets_gate()
	if err != nil {
		return event{err: err}
	}
	defer s.Close() // mandatory: gives the stream's memory back

	var scanned int64
	complete := false
	for chunk := range chunks {
		// A one-shot stream scans the chunk where it is: nothing is copied,
		// and the chunk is free once Push returns.
		_, c, err := s.Push(chunk)
		if err != nil {
			return event{err: err}
		}
		scanned += int64(len(chunk))
		if c {
			complete = true
			break
		}
	}
	if !complete {
		if err := s.Finish(); err != nil {
			return event{err: err}
		}
	}
	st, err := s.Step()
	if err != nil {
		return event{err: err}
	}
	if st.Kind == StepMatch {
		return event{found: true, id: st.Match, scanned: scanned}
	}
	return event{scanned: scanned} // StepDone: no secret anywhere
}
