// Prints every log line that reports an error, reading the log from stdin in
// 4 KiB chunks: the whole input is never in memory, only the bytes a match
// can still need.
//
// The stream gives each match as (start, end) in STREAM POSITIONS. This
// program keeps the bytes it may still have to print — after each NeedInput,
// the last `keep` bytes pushed, the only ones a match not reported yet can
// start in — and rebases the stream so position 0 is the first of them, so
// positions stay small however long the input. A line longer than LIMIT is
// an error: the bytes kept for an unfinished line would otherwise grow with
// it.
include!("stub.rs");

use std::io::{Read, Write};

use errors::{error_lines, Pushed, Step};

const CHUNK: usize = 4096;
const LIMIT: usize = 1 << 20;

fn main() {
    if let Err(e) = run() {
        eprintln!("stream_errors: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut s = error_lines()?;
    // kept: the bytes from stream position 0 (the last rebase) onwards.
    // origin: their offset in the whole input, for the report — a u64:
    // usize is 32 bits here, and the input may be longer than 4 GiB.
    let mut kept: Vec<u8> = Vec::new();
    let mut origin = 0u64;
    // The chunk read and not yet taken by push.
    let mut chunk = vec![0u8; CHUNK];
    let (mut at, mut len) = (0usize, 0usize);
    let mut finished = false;
    loop {
        match s.step()? {
            Step::Match((start, end)) => {
                let line = String::from_utf8_lossy(&kept[start..end]);
                writeln!(out, "{}-{}: {}", origin + start as u64, origin + end as u64, line)?;
            }
            Step::Done => break,
            Step::NeedInput(keep) => {
                if keep > LIMIT {
                    return Err(format!("a line longer than {LIMIT} bytes at offset {}", origin + (kept.len() - keep) as u64).into());
                }
                // Only the last `keep` bytes can still be part of a match.
                let drop = kept.len() - keep;
                kept.drain(..drop);
                origin += drop as u64;
                s.rebase(keep)?;
                if at == len {
                    if finished {
                        // finish was called: NeedInput cannot follow it.
                        return Err("the stream asked for input after finish".into());
                    }
                    len = stdin.read(&mut chunk)?;
                    at = 0;
                    if len == 0 {
                        s.finish()?;
                        finished = true;
                        continue;
                    }
                }
                // FLOW CONTROL: push may take part of the chunk (the input
                // buffer is full); the next NeedInput pushes the rest.
                match s.push(&chunk[at..len])? {
                    Pushed::Taken(n) => {
                        kept.extend_from_slice(&chunk[at..at + n]);
                        at += n;
                    }
                    Pushed::Complete => {
                        s.finish()?;
                        finished = true;
                    }
                }
            }
        }
    }
    Ok(())
}
