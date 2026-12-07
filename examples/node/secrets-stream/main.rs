// Reports every secret in stdin — AWS access key ids, GitHub tokens, Slack
// tokens — reading it as a STREAM, asynchronously: a WRITER task reads stdin
// in 4 KiB chunks and sends them into a bounded channel; a MATCHER task owns
// the stream, pushes a chunk at each NeedInput — awaiting the channel for the
// next one — and prints the matches. `futures` runs both on one thread
// (block_on + join!): the writer gives the matcher a turn after every chunk,
// and the matcher waits while the channel is empty.
include!("stubs.rs");

use std::io::Read;
use std::task::Poll;

use futures::channel::mpsc;
use futures::{SinkExt, StreamExt};

use secrets::{secrets_find, Pushed, Step};

const KINDS: [&str; 3] = ["AWS access key id", "GitHub token", "Slack token"];

fn main() {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(2);
    let (written, matched) = futures::executor::block_on(async { futures::join!(writer(tx), matcher(rx)) });
    if let Err(e) = written.and(matched) {
        eprintln!("secrets_stream: {e}");
        std::process::exit(1);
    }
}

// writer sends stdin's chunks; dropping the sender is the end of the input.
// stdin.read BLOCKS the one thread both tasks run on, so the writer yields
// after every chunk: the matcher reports that chunk's matches before the next
// read. Without it the writer read until the channel was full, and on a slow
// input a match waited for chunks that came much later.
async fn writer(mut tx: mpsc::Sender<Vec<u8>>) -> Result<(), String> {
    let mut stdin = std::io::stdin();
    loop {
        let mut buf = vec![0u8; 4096];
        let n = stdin.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.truncate(n);
        if tx.send(buf).await.is_err() {
            return Ok(()); // the matcher stopped
        }
        yield_now().await;
    }
}

// yield_now gives the other task a turn: pending once, already woken.
async fn yield_now() {
    let mut yielded = false;
    futures::future::poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

// matcher owns the stream. Positions are rebased at every NeedInput to the
// keep count, so `origin` — the input offset of stream position 0 — turns a
// match's positions into offsets in the whole input. It is a u64: usize is
// 32 bits here, and the input may be longer than 4 GiB.
async fn matcher(mut rx: mpsc::Receiver<Vec<u8>>) -> Result<(), String> {
    let mut s = secrets_find().map_err(|e| e.to_string())?;
    let mut chunk: Vec<u8> = Vec::new();
    let mut at = 0;
    let (mut pushed, mut origin) = (0usize, 0u64);
    loop {
        match s.step().map_err(|e| e.to_string())? {
            Step::Match(m) => {
                println!("{}-{}: {}", origin + m.start as u64, origin + m.end as u64, KINDS[m.pattern_id as usize]);
            }
            Step::Done => return Ok(()),
            Step::NeedInput(keep) => {
                s.rebase(keep).map_err(|e| e.to_string())?;
                origin += (pushed - keep) as u64;
                pushed = keep;
                if at == chunk.len() {
                    match rx.next().await {
                        Some(c) => (chunk, at) = (c, 0),
                        None => {
                            s.finish().map_err(|e| e.to_string())?;
                            continue;
                        }
                    }
                }
                // FLOW CONTROL: push may take part of the chunk; the rest is
                // pushed at the next NeedInput.
                match s.push(&chunk[at..]).map_err(|e| e.to_string())? {
                    Pushed::Taken(n) => {
                        at += n;
                        pushed += n;
                    }
                    Pushed::Complete => return Ok(()),
                }
            }
        }
    }
}
