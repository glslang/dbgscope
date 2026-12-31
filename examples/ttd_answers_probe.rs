//! Scratch experiment (not part of the public API), and the record behind what the typed TTD
//! methods say of TTD's own answers: where its searches back are wrong, what a write's value is,
//! where a step back lands, and what is shown after a seek that missed.
//!
//! Each mode asks the same question more than one way at positions spread over a recording, and
//! counts how often the answers differ. The model's own answer is taken from `dx`, so that it can
//! still be compared with a typed method that no longer passes it on.
//!
//! ```text
//! cargo run --example ttd_answers_probe -- <mode> <trace.run> [<seconds>]
//! ```
//!
//! **The engine and TTD's replay DLLs have to be in `target/debug/examples`** (the `ttd`
//! directory beside `dbgeng.dll`) — see `ttd_position_probe.rs`.
//!
//! What it said on 2026-12-31 of twelve recordings, seven of x64 programs and five of x86 ones
//! (dbgeng 10.0.29661.1004 and TTD 1.11.617.0; recorded by TTD 1.11.584.0), from 12 to 14 seconds
//! of each in each mode:
//!
//! * `search`: the model's answer was not before the position for 75 of 1,152 searches from the
//!   first step of a sequence, and for none of 384 from a later one. The method gave the last
//!   access in TTD's list every time.
//! * `values`: the range query gave what was replaced for 175 of 42,873 writes that changed what
//!   was there, and `ttd_memory` gave what was written for all of those.
//! * `step`: the method landed where `t-` does all 1,610 times, and on the thread's last listed
//!   instruction for all but five, which came to a later position with none. 375 more were from
//!   where the thread had run nothing yet, and it said so. `t-` went to the recording's start.
//! * `bounds`: of 6,582 steps given 0, 1 or 5 ms, or broken into before they began, as they did or
//!   later, each was either cut short and put back or landed where it does without.
//! * `registers`: from the first step of a sequence, 23 of 316 answers were another thread's, 21
//!   of them later. From other steps, 20 of 416 named the first instruction of a sequence that had
//!   not written the register, each time after another thread ran.
//! * `seeks`: asked from within a sequence for the step past its last, the replay came to the start
//!   of the next and showed other bytes than the first load of them there read, for 134 of 926.
//!   The registers were that start's, all 239 times. From later positions, and asked for that
//!   start itself, it showed what was read every time.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use dbgscope::dbgeng::{
    BreakRequest, DebugEngine, InstructionSet, Operand, RegisterValue, TtdAccessKind,
    TtdAccessMask, TtdMemoryAccess, TtdPosition,
};

const WAIT_MS: u32 = 60_000;
const EVERYWHERE: std::ops::Range<u64> = 0..u64::MAX;
const EXECUTE: TtdAccessMask = TtdAccessMask {
    read: false,
    write: false,
    execute: true,
    code_fetch: false,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(mode), Some(trace)) = (args.first(), args.get(1)) else {
        println!(
            "usage: ttd_answers_probe <search|step|bounds|values|registers|seeks> <trace.run> \
             [<seconds>]"
        );
        return;
    };
    let seconds = args.get(2).map_or(40, |n| n.parse().expect("a number"));
    let e = DebugEngine::new();
    e.open_trace(trace).expect("open the trace");
    e.wait_for_event(WAIT_MS).expect("load the trace");
    println!(
        "{mode} of {trace}: {:?}, {:?}, {} thread(s)",
        e.instruction_set(),
        e.ttd_lifetime()
            .map(|(a, b)| (a.to_string(), b.to_string())),
        e.ttd_threads().map_or(0, |threads| threads.len()),
    );
    let mut run = Run {
        e: &e,
        until: Instant::now() + Duration::from_secs(seconds),
        tally: BTreeMap::new(),
        turn: 0,
        spent: Default::default(),
    };
    match mode.as_str() {
        "search" => run.search(),
        "step" => run.step(),
        "bounds" => run.bounds(),
        "values" => run.values(),
        "registers" => run.registers(),
        "seeks" => run.seeks(),
        other => println!("no mode `{other}`"),
    }
    if run.turn > 0 {
        let (command, method) = run.spent;
        let turns = run.turn;
        println!(
            "  `t-` took {:?} each and the method {:?}",
            command / turns,
            method / turns
        );
    }
    for (what, (count, example)) in &run.tally {
        println!("  {count:6} {what}   e.g. {example}");
    }
    let _ = e.end_session();
}

fn at(sequence: u64, steps: u64) -> TtdPosition {
    TtdPosition { sequence, steps }
}

fn shown(position: Option<TtdPosition>) -> String {
    position.map_or("none".into(), |at| at.to_string())
}

fn step_kind(at: TtdPosition) -> &'static str {
    match at.steps {
        0 => "a first step",
        1 => "a second step",
        _ => "a later step",
    }
}

struct Run<'a> {
    e: &'a DebugEngine,
    until: Instant,
    /// How often each thing was seen, and the first time it was.
    tally: BTreeMap<String, (u64, String)>,
    turn: u32,
    /// By the debugger's command, and by the method that does the same.
    spent: (Duration, Duration),
}

impl Run<'_> {
    fn saw(&mut self, what: impl Display, example: impl FnOnce() -> String) {
        self.tally
            .entry(what.to_string())
            .or_insert_with(|| (0, example()))
            .0 += 1;
    }

    /// The recording's sequences until the time is up, in an order that spreads however many
    /// that is over the whole of it.
    fn sequences(&self) -> impl Iterator<Item = u64> + use<> {
        let (first, last) = self.e.ttd_lifetime().expect("the lifetime");
        let count = last.sequence - first.sequence;
        let divides = |a: u64, b: u64| (2..=a).any(|n| a.is_multiple_of(n) && b.is_multiple_of(n));
        let stride = (137..).find(|&n| !divides(n, count)).expect("a stride");
        let until = self.until;
        (0..count)
            .map(move |n| first.sequence + n * stride % count)
            .take_while(move |_| Instant::now() < until)
    }

    /// The accesses of these kinds in a sequence's first `steps` steps.
    fn early(&self, sequence: u64, steps: u64, access: TtdAccessMask) -> Vec<TtdMemoryAccess> {
        self.e
            .ttd_accesses_in(EVERYWHERE, at(sequence, 0), at(sequence, steps), access)
            .expect("list a sequence")
    }

    /// The position `dx` prints for a query's answer, or `None` where it prints none.
    fn dx(&self, query: &str) -> Option<TtdPosition> {
        let text = self.e.execute_command(&format!("dx {query}")).expect("dx");
        text.lines().find_map(|line| {
            let value = line.trim_start().strip_prefix("Position")?;
            let position = value.trim_start().strip_prefix(':')?;
            let (sequence, rest) = position.trim_start().split_once(':')?;
            let steps = rest.split_whitespace().next()?;
            let hex = |text| u64::from_str_radix(text, 16).ok();
            Some(at(hex(sequence)?, hex(steps)?))
        })
    }

    /// The search back for an access, asked of the model, of the method and of TTD's list.
    fn search(&mut self) {
        let masks = ["w", "r", "rw"].map(|letters| TtdAccessMask::parse(letters).unwrap());
        let mut turn = 0;
        for sequence in self.sequences() {
            let rows: Vec<_> = self
                .early(sequence, 300, masks[2])
                .into_iter()
                .filter(|row| (1..=8).contains(&row.size))
                .collect();
            if rows.is_empty() {
                continue;
            }
            // From the sequence's first step, what it is about to touch; from a later step, what
            // that step touches.
            for (index, from_row) in [
                (0, false),
                (1, false),
                (rows.len() / 2, false),
                (rows.len() - 1, true),
            ] {
                let Some(row) = rows.get(index) else {
                    continue;
                };
                let from = if from_row { row.start } else { at(sequence, 0) };
                self.search_from(from, row.address, row.size, masks[turn % 3]);
                turn += 1;
            }
        }
    }

    fn search_from(&mut self, from: TtdPosition, address: u64, size: u64, access: TtdAccessMask) {
        let e = self.e;
        if e.ttd_seek(from).is_err() {
            return;
        }
        let kind = step_kind(from);
        let letters = access.letters();
        let query =
            format!("@$curprocess.TTD.PrevMemoryAccess(\"{letters}\", {address:#x}, {size})");
        let model = self.dx(&query);
        let left = e.ttd_position().unwrap();
        e.ttd_seek(from).expect("seek back");
        let method = e
            .ttd_previous_access(access, address, size, WAIT_MS)
            .expect("search back");
        assert_eq!(method.cut_short, None);
        let method = method.value.flatten().map(|found| found.position);
        let left_by_method = e.ttd_position().unwrap();
        let listed = e
            .ttd_accesses_in(address..address + size, at(0, 0), from, access)
            .expect("list what came before");
        if let Some(other) = listed.iter().find(|row| match row.kind {
            TtdAccessKind::Read => !access.read,
            TtdAccessKind::Write => !access.write,
            _ => true,
        }) {
            self.saw(format!("a list of `{letters}` holds another kind"), || {
                format!("{other:x?}")
            });
        }
        let listed = listed.last().map(|row| row.start);
        let example = || {
            format!(
                "`{letters}` to [{address:#x}]:{size} from {from}: the model {}, the method {}, \
                 the list {}",
                shown(model),
                shown(method),
                shown(listed)
            )
        };
        let verdict = |answer: Option<TtdPosition>| match (answer, listed) {
            (a, b) if a == b => "the last there was",
            (Some(a), _) if a >= from => "ONE NOT BEFORE IT",
            (Some(a), Some(b)) if a < b => "an older one",
            (None, Some(_)) => "NONE, where there is one",
            _ => "ONE THAT IS NOT LISTED",
        };
        self.saw(
            format!("from {kind} the model answers {}", verdict(model)),
            example,
        );
        if verdict(model) == "ONE NOT BEFORE IT" {
            self.saw(
                format!("asked for `{letters}` the model answers ONE NOT BEFORE IT"),
                example,
            );
            // What the method does there with less time than its three queries take.
            for bound in [1, 20] {
                e.ttd_seek(from).expect("seek back");
                let started = Instant::now();
                let cut = e
                    .ttd_previous_access(access, address, size, bound)
                    .expect("search back under a bound");
                let spent = started.elapsed();
                let what = match (cut.cut_short, cut.value) {
                    (None, Some(found)) if found.as_ref().map(|f| f.position) == listed => {
                        "answers in time"
                    }
                    (Some(_), None) => "says it was cut short",
                    (Some(_), Some(found)) if found.as_ref().map(|f| f.position) == listed => {
                        "answers late, and says so"
                    }
                    _ => "IS WRONG",
                };
                self.saw(
                    format!("there, given {bound} ms, the method {what}"),
                    || format!("after {spent:?}"),
                );
            }
        }
        self.saw(
            format!("from {kind} the method answers {}", verdict(method)),
            example,
        );
        for (who, left) in [("model", left), ("method", left_by_method)] {
            let moved = match left {
                Some(left) if left == from => "leaves the replay there",
                Some(left) if left < from => "LEAVES THE REPLAY EARLIER",
                _ => "LEAVES THE REPLAY LATER",
            };
            self.saw(format!("from {kind} the {who} {moved}"), || {
                format!("from {from}: {}", shown(left))
            });
        }
        // Asked from the next step, the model does not see what this one did. So what it answers
        // there is a second opinion on what the list says came before this one.
        if from.steps == 0 && e.ttd_seek(at(from.sequence, 1)).is_ok() {
            let next = self.dx(&query);
            let agrees = if next == listed { "is" } else { "IS NOT" };
            self.saw(
                format!(
                    "what the model answers from the step after a first one {agrees} the list's"
                ),
                || format!("{}; from the next step {}", example(), shown(next)),
            );
        }
    }

    /// A step back, by the debugger's command and by the method.
    fn step(&mut self) {
        let e = self.e;
        for span in e.ttd_threads().unwrap() {
            self.step_from(span.active.0, None, "a thread's first position");
        }
        let end = e.ttd_lifetime().unwrap().1;
        self.step_from(end, None, "the recording's last position");
        for sequence in self.sequences() {
            let first = at(sequence, 0);
            self.step_from(first, None, "a sequence's first step");
            self.step_from(at(sequence, 1), None, "a second step");
            self.step_from(at(sequence, 40), None, "a later step");
            // And of a thread that is not the one running there.
            if e.ttd_seek(first).is_ok() {
                let running = e.current_thread_system_id().unwrap();
                let threads = e.session_threads().unwrap();
                if let Some(&(_, other)) = threads.iter().find(|(_, id)| *id != running) {
                    self.step_from(first, Some(other), "where another thread was running");
                }
            }
        }
    }

    /// Moves the replay to `position`, on `thread` where one is named, and answers where that
    /// thread is and which it is.
    fn stand(&self, position: TtdPosition, thread: Option<u32>) -> Option<(TtdPosition, u32)> {
        let e = self.e;
        e.ttd_seek(position).ok()?;
        if let Some(thread) = thread {
            let threads = e.session_threads().unwrap();
            let (engine, _) = threads.into_iter().find(|(_, id)| *id == thread)?;
            e.set_current_thread_engine_id(engine).unwrap();
        }
        let from = e.ttd_position().unwrap().unwrap();
        Some((from, e.current_thread_system_id().unwrap()))
    }

    /// The last instruction a thread ran before `before`, by TTD's list of what ran. Looked for
    /// over 60 sequences, `Err` being that it is not in them.
    fn ran_before(&self, before: TtdPosition, thread: u32) -> Result<Option<TtdPosition>, ()> {
        let spans = self.e.ttd_threads().unwrap();
        let span = spans.iter().find(|span| {
            span.thread.id == thread && span.lifetime.0 <= before && before <= span.lifetime.1
        });
        let unique = span.ok_or(())?.thread.unique_id;
        if before <= span.unwrap().active.0 {
            return Ok(None);
        }
        let mut to = before;
        for _ in 0..60 {
            let from = match to.steps {
                0 => at(to.sequence.checked_sub(1).ok_or(())?, 0),
                steps => at(to.sequence, steps.saturating_sub(400)),
            };
            let ran = self.e.ttd_accesses_in(EVERYWHERE, from, to, EXECUTE);
            let last = ran
                .unwrap()
                .into_iter()
                .rfind(|ran| ran.kind == TtdAccessKind::Execute && ran.unique_thread_id == unique);
            if let Some(last) = last {
                return Ok(Some(last.start));
            }
            to = from;
        }
        Err(())
    }

    fn step_from(&mut self, position: TtdPosition, thread: Option<u32>, kind: &str) {
        let e = self.e;
        let Some((from, on)) = self.stand(position, thread) else {
            return;
        };
        let wanted = self.ran_before(from, on);
        let began = e.ttd_lifetime().unwrap().0;
        // Each first in turn, so that neither has the other's reading of the trace to go by.
        self.turn += 1;
        let (mut command, mut method) = (None, None);
        for typed in [self.turn.is_multiple_of(2), !self.turn.is_multiple_of(2)] {
            // At a thread's last positions a seek can come to another place the second time.
            let again = self.stand(position, thread);
            if again != Some((from, on)) {
                self.saw(
                    format!("from {kind} a second seek came somewhere else"),
                    || {
                        format!(
                            "to {position} on {thread:x?}: first {from} on {on:x}, then {again:x?}"
                        )
                    },
                );
                return;
            }
            let started = Instant::now();
            let step = if typed {
                let step = e.ttd_step_back(WAIT_MS).expect("step back");
                assert_eq!(step.cut_short, None);
                Some(step.value.expect("a step that was not cut short"))
            } else {
                let run = e.execute_and_wait("t-", WAIT_MS).expect("t-");
                assert_eq!(run.cut_short, None);
                None
            };
            let spent = started.elapsed();
            let now = e.ttd_position().unwrap().unwrap();
            let landed = (now, e.current_thread_system_id().unwrap());
            match step {
                Some(step) => method = Some((step, landed, spent)),
                None => command = Some((landed, spent)),
            }
        }
        let ((to, to_thread), by_command) = command.unwrap();
        let (answer, left, by_method) = method.unwrap();
        self.spent.0 += by_command;
        self.spent.1 += by_method;
        let example = || {
            format!(
                "from {from} on {on:x}: `t-` to {to} on {to_thread:x}, the method {} and left at \
                 {} on {:x}, the list {}",
                shown(answer),
                left.0,
                left.1,
                wanted.map_or("not looked at so far back".into(), shown)
            )
        };
        assert_eq!(left, (answer.unwrap_or(from), on), "{}", example());
        let said = match (answer, wanted) {
            (Some(at), Ok(Some(last))) if at == last => "the instruction it ran before",
            (Some(at), Ok(Some(last))) if at > last => "A LATER POSITION, where none is listed",
            (Some(_), Err(())) => "one further back than was looked at",
            (None, Ok(None)) => "none, as the list does",
            _ => "SOMETHING ELSE THAN IS LISTED",
        };
        let command = match answer {
            Some(at) if (to, to_thread) == (at, on) => "as `t-` does",
            Some(_) => "UNLIKE `t-`",
            None if (to, to_thread) == (from, on) => "where `t-` stays",
            None if to == began => "where `t-` goes to the recording's start, on another thread",
            None => "WHERE `t-` GOES SOMEWHERE ELSE",
        };
        self.saw(format!("from {kind} it answers {said}, {command}"), example);
    }

    /// Steps back that are cut short, by a bound and by a host, or that follow a break nobody
    /// waited for.
    fn bounds(&mut self) {
        let e = self.e;
        for sequence in self.sequences() {
            let Some((from, on)) = self.stand(at(sequence, 0), None) else {
                continue;
            };
            let whole = e.ttd_step_back(WAIT_MS).unwrap().value.unwrap();
            for how in [
                "0 ms",
                "1 ms",
                "5 ms",
                "a break before it",
                "a break as it begins",
                "a break during it",
            ] {
                if self.stand(from, None) != Some((from, on)) {
                    self.saw("a second seek came somewhere else", || from.to_string());
                    continue;
                }
                let handle = e.interrupt_handle();
                let started = Instant::now();
                let step = match how {
                    "a break before it" => {
                        handle.interrupt().expect("ask for a break");
                        e.ttd_step_back(WAIT_MS)
                    }
                    // Asked for until it is filed against the step, which is while that still
                    // reads where the replay is. The asking has to end with the step, which on a
                    // busy machine can be over before the other thread has had a turn.
                    "a break as it begins" => {
                        let (both, over) = (Barrier::new(2), AtomicBool::new(false));
                        let step = std::thread::scope(|threads| {
                            threads.spawn(|| {
                                both.wait();
                                while !over.load(Relaxed)
                                    && handle.interrupt().unwrap() == BreakRequest::NothingRunning
                                {
                                    std::hint::spin_loop();
                                }
                            });
                            both.wait();
                            let step = e.ttd_step_back(WAIT_MS);
                            over.store(true, Relaxed);
                            step
                        });
                        let _ = e.interrupted();
                        step
                    }
                    "a break during it" => {
                        let host = std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(2));
                            handle.interrupt().map(|_| ())
                        });
                        let step = e.ttd_step_back(WAIT_MS);
                        host.join().unwrap().expect("ask for a break");
                        // One that came after the step fails whatever reads the model next.
                        let _ = e.interrupted();
                        step
                    }
                    bound => e.ttd_step_back(bound[..1].parse().unwrap()),
                }
                .expect("a bounded step back");
                let spent = started.elapsed();
                let now = (
                    e.ttd_position().unwrap().unwrap(),
                    e.current_thread_system_id().unwrap(),
                );
                let what = match (step.cut_short, step.value) {
                    (None, Some(landed)) if landed == whole => {
                        assert_eq!(now, (landed.unwrap_or(from), on));
                        "lands where it did without"
                    }
                    (Some(_), None) => {
                        assert_eq!(now, (from, on));
                        "is cut short and put back"
                    }
                    _ => "IS WRONG",
                };
                self.saw(format!("with {how} a step {what}"), || {
                    format!("from {from}, {:?} after {spent:?}", step.cut_short)
                });
            }
        }
    }

    /// What a write is said to have written, against the memory before it and after it.
    fn values(&mut self) {
        let e = self.e;
        let (mut listed_ms, mut asked) = (0.0, 0u32);
        for sequence in self.sequences() {
            let rows = self.early(sequence, 300, TtdAccessMask::WRITES);
            let small = rows.iter().filter(|row| (1..=8).contains(&row.size));
            for (index, row) in small.take(60).enumerate() {
                let read = |at| {
                    e.ttd_seek(at).ok()?;
                    let bytes = e.read_memory(row.address, row.size as usize).ok()?;
                    let mut word = [0; 8];
                    word[..bytes.len()].copy_from_slice(&bytes);
                    Some(u64::from_le_bytes(word))
                };
                let next = at(sequence, row.start.steps + 1);
                let (Some(before), Some(after)) = (read(row.start), read(next)) else {
                    continue;
                };
                let is = |value| match (value == before, value == after) {
                    (true, true) => "what was there and still is",
                    (false, true) => "what it left",
                    (true, false) => "WHAT IT REPLACED",
                    (false, false) => "NEITHER",
                };
                let in_range = is(row.value);
                self.saw(format!("the range query gives {in_range}"), || {
                    format!("{row:x?}: {before:x} before, {after:x} after")
                });
                // The other query about the ones that are wrong, and about a few that are not.
                if in_range == "WHAT IT REPLACED" || index == 0 {
                    let started = Instant::now();
                    let bytes = (row.address, row.address + row.size);
                    let whole = e
                        .ttd_memory(bytes.0, bytes.1, TtdAccessMask::WRITES, 200_000, 5_000)
                        .expect("query the writes");
                    listed_ms += started.elapsed().as_secs_f64() * 1e3;
                    asked += 1;
                    let other = whole
                        .records
                        .iter()
                        .find(|w| w.start == row.start && w.address == row.address)
                        .map_or("nothing of it", |w| is(w.value));
                    self.saw(
                        format!("where that is {in_range}, `ttd_memory` gives {other}"),
                        || format!("{row:x?}: {before:x} before, {after:x} after"),
                    );
                }
            }
        }
        println!(
            "  `ttd_memory` took {:.1} ms each",
            listed_ms / f64::from(asked.max(1))
        );
    }

    /// What the replay shows of memory where it comes to from the step past a sequence's last,
    /// which is not there: the start of the next. Against what the first load of those bytes read
    /// in that sequence, and by where the replay was when it was asked.
    fn seeks(&mut self) {
        let e = self.e;
        let (first, last) = e.ttd_lifetime().unwrap();
        for sequence in self.sequences().filter(|&n| n > first.sequence) {
            let start = at(sequence, 0);
            let before = at(sequence - 1, 0);
            let ran = e.ttd_accesses_in(EVERYWHERE, before, start, EXECUTE);
            let ran = ran.expect("list a sequence");
            let Some(end) = ran
                .iter()
                .rfind(|ran| ran.kind == TtdAccessKind::Execute)
                .map(|ran| ran.start)
            else {
                continue;
            };
            let past = at(end.sequence, end.steps + 1);
            let registers = |to| {
                let _ = e.ttd_seek(end);
                let _ = e.ttd_seek(to);
                let thread = e.current_thread_system_id().unwrap();
                let shown = e.register_values().unwrap();
                (e.ttd_position().unwrap(), thread, format!("{shown:x?}"))
            };
            let (missed, there) = (registers(past), registers(start));
            if missed.0 == there.0 {
                let said = if missed == there {
                    "THE SAME"
                } else {
                    "OTHERS"
                };
                self.saw(
                    format!("the registers after a miss, and after a seek there: {said}"),
                    || format!("{past} came to {start}"),
                );
            }
            let mut touched: Vec<std::ops::Range<u64>> = Vec::new();
            for load in self.early(sequence, 40, TtdAccessMask::parse("rw").unwrap()) {
                let bytes = load.address..load.address + load.size;
                let known = |other: &std::ops::Range<u64>| {
                    other.start < bytes.end && bytes.start < other.end
                };
                let first_of_them = !touched.iter().any(known);
                touched.push(bytes);
                if !first_of_them || load.kind != TtdAccessKind::Read || load.size > 8 {
                    continue;
                }
                let read = load.value.to_le_bytes()[..load.size as usize].to_vec();
                for (from, place) in [
                    (before, "that sequence"),
                    (end, "its last step"),
                    (start, "the start of the next"),
                    (load.start, "the load"),
                    (last, "the recording's end"),
                ] {
                    if from == start && place == "the load" {
                        continue;
                    }
                    for (to, what) in [(past, "the step past the last"), (start, "that start")] {
                        let _ = e.ttd_seek(from);
                        let _ = e.ttd_seek(to);
                        let came = e.ttd_position().unwrap();
                        let shows = e.read_memory(load.address, load.size as usize);
                        let shows = shows.unwrap_or_default();
                        let said = match (came == Some(start), shows == read) {
                            (false, _) => "comes elsewhere",
                            (true, true) => "shows what the load read",
                            (true, false) => "SHOWS OTHER BYTES",
                        };
                        self.saw(format!("{what}, from {place}: {said}"), || {
                            format!(
                                "{to} from {from}: {shows:02x?} at {}, and the load at {} read \
                                 {read:02x?} from {:#x}",
                                shown(came),
                                load.start,
                                load.address
                            )
                        });
                    }
                }
            }
        }
    }

    /// The search back for a register's write, against what was run and what it did.
    fn registers(&mut self) {
        let e = self.e;
        let names: &[&str] = match e.instruction_set() {
            InstructionSet::Amd64 => &["rax", "al", "r15", "xmm0"],
            InstructionSet::X86 => &["eax", "al", "ebp", "xmm0"],
            _ => &["x8", "w8", "x28", "q0"],
        };
        for sequence in self.sequences() {
            let ran: Vec<_> = self
                .early(sequence, 60, EXECUTE)
                .into_iter()
                .filter(|row| row.kind == TtdAccessKind::Execute)
                .collect();
            let mut asked = vec![0, 1, ran.len().saturating_sub(1)];
            asked.dedup();
            for index in asked.into_iter().filter(|&index| index < ran.len()) {
                for name in names {
                    self.register_from(&ran[..index], &ran[index], name);
                }
            }
        }
    }

    fn register(&self, position: TtdPosition, name: &str) -> Option<u64> {
        self.e.ttd_seek(position).ok()?;
        let values = self.e.register_values().ok()?;
        match values.into_iter().find(|r| r.name == name)?.value {
            RegisterValue::Int(value) => Some(value),
            _ => None,
        }
    }

    /// How the instruction at `position` wrote the register `full`, as decoded, and its text.
    fn written_through(&self, position: TtdPosition, full: &str) -> (String, String) {
        let ran = self.e.ttd_accesses_at(position, EXECUTE).unwrap();
        let ran = ran.iter().find(|ran| ran.kind == TtdAccessKind::Execute);
        let code = ran.and_then(|ran| {
            self.e.ttd_seek(position).ok()?;
            self.e.disassemble(ran.instruction, 1).ok()?.pop()
        });
        let Some(code) = code else {
            return ("where no instruction is listed".into(), String::new());
        };
        let named = code.operands.iter().find_map(|operand| match operand {
            Operand::Register(register) if register.full == full => Some(&register.name),
            _ => None,
        });
        let writes = code.writes.iter().any(|register| register.full == full);
        // A 32-bit process makes its system calls from 64-bit code, by a far jump there.
        let calls = code.mnemonic == "syscall" || code.text.starts_with("jmp 0033:");
        let through = match named {
            Some(name) if writes => format!("through `{name}`"),
            _ if writes => "without its name".into(),
            _ if calls => "by a system call".into(),
            _ => "BY ONE THAT DOES NOT WRITE IT".into(),
        };
        (through, code.text)
    }

    fn register_from(&mut self, ran: &[TtdMemoryAccess], from: &TtdMemoryAccess, name: &str) {
        let e = self.e;
        let thread = from.unique_thread_id;
        let from = from.start;
        e.ttd_seek(from).expect("seek to an instruction");
        let found = match e.ttd_previous_register_write(name, WAIT_MS) {
            Ok(found) => found.value.flatten(),
            Err(why) => {
                self.saw(format!("`{name}` is refused"), || why.to_string());
                return;
            }
        };
        let left = e.ttd_position().unwrap();
        let kind = step_kind(from);
        let moved = match left {
            Some(left) if left == from => "leaves the replay there",
            Some(left) if left < from => "LEAVES THE REPLAY EARLIER",
            _ => "LEAVES THE REPLAY LATER",
        };
        self.saw(format!("from {kind} a search {moved}"), || {
            format!("from {from}: {}", shown(left))
        });
        let spans = e.ttd_threads().unwrap();
        let began = spans
            .iter()
            .find(|span| span.thread.unique_id == thread)
            .map(|span| span.active.0);
        let answer = found.as_ref().map(|found| found.position);
        let said = match answer {
            None => "nothing",
            Some(at) if Some(at) == began => "the thread's first position",
            Some(at) => match (at < from, found.as_ref().map(|w| w.unique_thread_id)) {
                (true, Some(by)) if by == thread => "one before it",
                (true, _) => "ANOTHER THREAD'S before it",
                (false, Some(by)) if by == thread => "ONE NOT BEFORE IT",
                (false, _) => "ANOTHER THREAD'S, NOT BEFORE IT",
            },
        };
        self.saw(format!("from {kind} a search answers {said}"), || {
            format!("`{name}` from {from}, on thread {thread}: {found:x?}")
        });
        let full = match (name, e.instruction_set()) {
            ("al", InstructionSet::X86) => "eax",
            ("al", _) => "rax",
            ("w8", _) => "x8",
            ("xmm0", _) => "zmm0",
            ("q0", _) => "v0",
            (name, _) => name,
        };
        if said == "one before it"
            && let Some(at) = answer
        {
            let (through, text) = self.written_through(at, full);
            let example = || format!("`{name}` from {from}: {text} at {at}");
            self.saw(
                format!("asked for `{name}` it finds a write {through}"),
                example,
            );
            if through.starts_with("BY") {
                let first = at.steps == 0;
                let id = spans.iter().find(|span| span.thread.unique_id == thread);
                let ran = id.map(|span| self.ran_before(at, span.thread.id));
                let others = ran.and_then(|ran| ran.ok().flatten()).map(|ran| {
                    let between = e.ttd_accesses_in(EVERYWHERE, ran, at, EXECUTE).unwrap();
                    between.iter().any(|row| row.unique_thread_id != thread)
                });
                self.saw(
                    format!(
                        "from {kind} it names one that does not write it: \
                         a sequence's first {first}, after another thread {others:?}"
                    ),
                    example,
                );
            }
        }
        // Whose value is not read here.
        if answer.is_some_and(|answer| answer >= from) || matches!(name, "xmm0" | "q0") {
            return;
        }
        // The instructions of this sequence that name the register among what they write, the last
        // first, down to the one that was answered.
        for (index, row) in ran.iter().enumerate().rev() {
            if answer.is_some_and(|answer| row.start <= answer) {
                break;
            }
            e.ttd_seek(row.start).expect("seek to an instruction");
            let Ok(code) = e.disassemble(row.instruction, 1) else {
                continue;
            };
            if !code[0].writes.iter().any(|w| w.full == full) {
                continue;
            }
            let next = ran.get(index + 1).map_or(from, |next| next.start);
            let (before, after) = (self.register(row.start, name), self.register(next, name));
            let what = match (index + 1 == ran.len(), before == after) {
                (true, false) => "the step before, WHICH CHANGED IT",
                (true, true) => "the step before, which left it as it was",
                (false, true) => "one that left it as it was",
                (false, false) => "ONE THAT CHANGED IT",
            };
            self.saw(format!("a search passed over {what}"), || {
                format!(
                    "`{name}` from {from}: {} at {}, {before:x?} to {after:x?}; it answered {}",
                    code[0].text,
                    row.start,
                    shown(answer)
                )
            });
        }
    }
}
