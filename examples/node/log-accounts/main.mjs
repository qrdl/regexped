// Prints <time>:<account> for every "Account ... activated" line of a log
// file, reading the file as a STREAM: createReadStream delivers it in 4 KiB
// chunks, and only the bytes a line not reported yet can start in are kept.
//
//   node main.mjs app.log
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import * as rx from './accounts.js';

// The most bytes kept for one line: a line that never ends would otherwise
// keep growing (the stream stores none of those bytes; lines() does).
const LIMIT = 1 << 20;

// lines yields every match of a find stream over source — an async iterable
// of byte chunks — as the matched bytes. At each NEED INPUT it keeps only the
// last `keep` bytes pushed (the only ones a match not reported yet can start
// in) and rebases the stream, so position 0 is the first of them and a
// match's start and end index the kept bytes directly. Flow control: a push
// may take only part of a chunk; the rest is pushed at the next NEED INPUT.
async function* lines(source, open) {
    const s = open();
    try {
        const it = source[Symbol.asyncIterator]();
        let kept = new Uint8Array(0);
        let chunk = new Uint8Array(0);
        for (;;) {
            const st = s.step();
            if (st.kind === rx.STEP_MATCH) {
                yield kept.slice(st.start, st.end);
                continue;
            }
            if (st.kind === rx.STEP_DONE) return;
            // STEP_NEED_INPUT
            if (st.keep > LIMIT) throw new Error(`a line longer than ${LIMIT} bytes`);
            kept = kept.slice(kept.length - st.keep);
            s.rebase(st.keep);
            if (chunk.length === 0) {
                const r = await it.next();
                if (r.done) {
                    s.finish(); // the lines that needed the end come from the next steps
                    continue;
                }
                chunk = r.value;
            }
            const n = s.push(chunk);
            if (n === rx.PUSH_COMPLETE) return; // nothing more can be reported: stop reading
            const k = new Uint8Array(kept.length + n);
            k.set(kept);
            k.set(chunk.subarray(0, n), kept.length);
            kept = k;
            chunk = chunk.subarray(n);
        }
    } finally {
        s.close(); // mandatory: gives the stream's memory back
    }
}

const dec = new TextDecoder();
try {
    if (process.argv.length < 3) throw new Error('usage: node main.mjs <log file>');
    await rx.init(await readFile(new URL('./accounts.wasm', import.meta.url)));
    const { time, account } = rx.parse_activation_indices;
    const source = createReadStream(process.argv[2], { highWaterMark: 4096 });
    for await (const line of lines(source, rx.activated_lines)) {
        const [g] = rx.parse_activation(line);
        console.log(`${dec.decode(line.subarray(g[time][0], g[time][1]))}:${dec.decode(line.subarray(g[account][0], g[account][1]))}`);
    }
} catch (e) {
    console.error(`log-accounts: ${e.message}`);
    process.exitCode = 1;
}
