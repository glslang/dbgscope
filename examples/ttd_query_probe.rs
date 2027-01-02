//! Scratch experiment (not part of the public API), and the record behind the typed TTD queries:
//! `ttd_calls`, `ttd_memory`, `ttd_events`, `ttd_threads`, `ttd_seek`, `ttd_excursion`,
//! `ttd_accesses_at` and the two searches back, driven against a real recording and checked
//! against what the recorded program is known to have done.
//!
//! The recording is windbg-mcp's `tests/fixtures/ttd/analysis_fixture.rs`, built with
//! `rustc --edition 2024 -C debuginfo=2 -C opt-level=0` and recorded with
//! `TTD.exe -out <dir> -launch <exe>`. It makes six `WriteFile` calls and one `CreateFileW`,
//! decodes a flag out of a table it never writes, and writes two heap copies of the flag — the
//! third and fourth writes — so every count and every hop below has an answer known before the
//! trace is opened. Nothing here names a position: each one is found from the recording, so the
//! probe runs against any recording of that program.
//!
//! ```text
//! cargo run --example ttd_query_probe -- <trace.run> [<symbol path>]
//! ```
//!
//! **The engine and TTD's replay DLLs have to be in `target/debug/examples`** (the `ttd`
//! directory beside `dbgeng.dll`) — see `ttd_position_probe.rs`.

use std::time::Instant;

use dbgscope::dbgeng::{DebugEngine, TtdAccessMask, TtdEventKind, TtdPosition};

const WAIT_MS: u32 = 60_000;
const BOUND_MS: u32 = 30_000;

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(trace) = args.next() else {
        println!("usage: ttd_query_probe <trace.run> [<symbol path>]");
        return;
    };
    let engine = DebugEngine::new();
    if let Some(path) = args.next() {
        engine.set_symbol_path(&path).expect("set the symbol path");
    }
    engine.open_trace(&trace).expect("open the trace");
    println!("load: {:?}", engine.wait_for_event(WAIT_MS));
    println!("start: {:?}", engine.ttd_position());
    println!("lifetime: {:?}", engine.ttd_lifetime());

    // A limit keeps the first records and still counts them all.
    let timed = Instant::now();
    let writes = engine
        .ttd_calls(&["kernelbase!WriteFile"], 2, BOUND_MS)
        .expect("query WriteFile");
    println!(
        "calls: kept {} of {} (complete {}, cut {:?}) in {:?}",
        writes.records.len(),
        writes.total,
        writes.complete,
        writes.cut_short,
        timed.elapsed()
    );
    for call in &writes.records {
        println!("  {call:x?}");
    }
    let all = engine
        .ttd_calls(
            &["kernelbase!WriteFile", "kernelbase!CreateFileW"],
            100,
            BOUND_MS,
        )
        .expect("query both");
    let order: Vec<String> = all.records.iter().map(|c| c.start.to_string()).collect();
    println!("both: {} calls, in order {order:?}", all.total);

    // A pattern reaches the model as a string argument, so a quote in one is only text.
    println!(
        "a quote in a pattern: {:?}",
        engine
            .ttd_calls(&["kernelbase!WriteFile\").Count()"], 5, BOUND_MS)
            .map(|l| (l.total, l.complete))
    );
    // TTD runs the debugger's `x` for a pattern it cannot evaluate, with the pattern as its text.
    // `dx` passes on whatever it is given, and a `;` there starts another command.
    let second = "kernelbase!WriteFil[e]; r $t0 = 0x5678";
    engine.execute_command("r $t0 = 0").expect("clear $t0");
    let asked = format!("dx @$cursession.TTD.Calls(\"{second}\").Count()");
    println!("through dx: {:?}", engine.execute_command(&asked));
    println!(
        "  $t0: {:x?}",
        engine.evaluate_masm_bounded("@$t0", BOUND_MS)
    );
    println!(
        "through ttd_calls: {:?}",
        engine.ttd_calls(&[second], 5, BOUND_MS).map(|l| l.total)
    );
    println!(
        "no such function: {:?}",
        engine
            .ttd_calls(&["nosuchmodule!nosuch"], 1, BOUND_MS)
            .map(|l| l.total)
    );
    // `decode` returns nothing, so its call record has no return value to read.
    println!(
        "decode calls: {:?}",
        engine
            .ttd_calls(&["fixture!analysis_fixture::decode"], 1, BOUND_MS)
            .map(|l| (l.total, l.records.first().map(|c| c.return_value)))
    );

    let events = engine.ttd_events(5, BOUND_MS).expect("list events");
    println!(
        "events: kept {} of {} complete {}",
        events.records.len(),
        events.total,
        events.complete
    );
    for event in &events.records {
        match &event.kind {
            TtdEventKind::ModuleLoaded(m) => {
                println!("  {} load {} at {:#x}", event.position, m.name, m.base)
            }
            other => println!("  {} {other:?}", event.position),
        }
    }
    println!("threads: {:x?}", engine.ttd_threads());

    let flag_writes = engine
        .ttd_calls(&["kernelbase!WriteFile"], 100, BOUND_MS)
        .expect("query WriteFile")
        .records;
    for (copy, call) in ["byte-wise", "memcpy"]
        .iter()
        .zip(flag_writes.iter().skip(2))
    {
        let buffer = call.parameters[1].expect("`WriteFile` takes no structure");
        println!("{copy} flag: buffer {buffer:#x}, written at {}", call.start);
        let excursion =
            engine.ttd_excursion(0, |engine, _| walk_one_hop(engine, call.start, buffer));
        println!("  landing: {:?}", excursion.map(|(_, landing)| landing));
    }
    println!("after: {:?}", engine.ttd_position());

    // The flag's source table is read once per byte and never written.
    let encoded = engine.evaluate_masm_bounded("fixture!analysis_fixture::ENCODED", BOUND_MS);
    if let Ok(dbgscope::dbgeng::Bounded {
        value: Some(at), ..
    }) = encoded
    {
        let at = at.value;
        let reads = engine.ttd_memory(at, at + 17, TtdAccessMask::parse("r").unwrap(), 3, BOUND_MS);
        println!(
            "ENCODED reads: {:x?}",
            reads.map(|l| (l.total, l.complete, l.records))
        );
        let writes = engine.ttd_memory(at, at + 17, TtdAccessMask::WRITES, 3, BOUND_MS);
        println!(
            "ENCODED writes: {:?}",
            writes.map(|l| (l.total, l.complete))
        );
        let end = engine.ttd_lifetime().unwrap().1;
        let none = engine.ttd_excursion(0, |engine, _| {
            engine.ttd_seek(end).expect("seek to the end");
            engine.ttd_previous_access(TtdAccessMask::WRITES, at, 1, BOUND_MS)
        });
        println!("previous write to ENCODED from the end: {none:x?}");
    } else {
        println!("ENCODED did not resolve: {encoded:x?}");
    }

    // A bound of 1 ms on a fresh query: is it cut, and does the session still answer?
    let cut = engine.ttd_calls(&["ntdll!*"], 10, 1);
    println!(
        "1 ms bound on ntdll!*: {:?}",
        cut.map(|l| (l.records.len(), l.total, l.complete, l.cut_short))
    );
    println!("still answering: {:?}", engine.ttd_position());
}

/// From a write call, the last store to the buffer's first byte, the instruction there, and the
/// register searches from it — including from the step the model's own search does not see.
fn walk_one_hop(engine: &DebugEngine, call: TtdPosition, buffer: u64) {
    engine.ttd_seek(call).expect("seek to the write call");
    println!(
        "  at the call: position {:?}, thread {:?}, bytes {:?}",
        engine.ttd_position(),
        engine.current_thread_system_id(),
        engine
            .read_memory(buffer, 17)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    );
    let timed = Instant::now();
    let write = engine
        .ttd_previous_access(TtdAccessMask::WRITES, buffer, 1, BOUND_MS)
        .expect("search back for the write");
    println!(
        "  last write to byte 0: {write:x?} in {:?}",
        timed.elapsed()
    );
    let Some(write) = write.value.flatten() else {
        return;
    };
    println!(
        "  accesses there: {:x?}",
        engine.ttd_accesses_at(write.position, TtdAccessMask::ALL)
    );
    // One step after the store is where the model's search misses it from; the corrected search
    // has to answer the store itself.
    let after = TtdPosition {
        sequence: write.position.sequence,
        steps: write.position.steps + 1,
    };
    engine
        .ttd_seek(after)
        .expect("seek one step past the store");
    println!(
        "  from {after}: last write to byte 0 is {:x?}",
        engine
            .ttd_previous_access(TtdAccessMask::WRITES, buffer, 1, BOUND_MS)
            .map(|b| b.value.flatten().map(|at| at.position))
    );
    // From the next sequence's first step the correction reads the whole of the write's sequence,
    // which is the slow case: with a 1 ms bound it has to report the deadline it overran, whether
    // or not it found the store.
    let next = TtdPosition {
        sequence: write.position.sequence + 1,
        steps: 0,
    };
    match engine.ttd_seek(next) {
        Ok(()) => {
            let timed = Instant::now();
            println!(
                "  from {next} with a 1 ms bound: {:x?} in {:?}",
                engine.ttd_previous_access(TtdAccessMask::WRITES, buffer, 1, 1),
                timed.elapsed()
            );
        }
        Err(error) => println!("  could not seek to {next}: {error}"),
    }
    engine.ttd_seek(write.position).expect("seek to the writer");
    println!(
        "  writer at {:?}: {:?}",
        engine.ttd_position(),
        engine
            .instruction_pointer()
            .and_then(|ip| engine.disassemble(ip, 1))
            .map(|i| i.into_iter().map(|i| i.text).collect::<Vec<_>>())
    );
    for name in ["w8", "x8", "q0", "v0", "nosuchregister"] {
        let timed = Instant::now();
        println!(
            "  previous write to {name}: {:x?} in {:?}",
            engine.ttd_previous_register_write(name, BOUND_MS),
            timed.elapsed()
        );
    }
}
