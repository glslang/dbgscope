//! Scratch experiment (not part of the public API), and the record behind `ttd_exception`: at every
//! exception that TTD lists, it finds the record that the program's own handler was given, however
//! the replay came there.
//!
//! One program is both sides of it. Run with no arguments it has exceptions of several kinds on
//! three threads, keeps what its handler is given of each, and ends in a `__fastfail`. That is what
//! to record. Given the recording, it moves to each exception and compares what the method says of
//! it with what the handler kept, and then it runs to them. It fails if the two differ, if the
//! method finds no record where the handler was given one, or if it finds one where there is none.
//! It also fails if the replay does not come back from an excursion or from a run that is cut
//! short, or if another thread or frame is chosen after one.
//!
//! ```text
//! cargo build --example ttd_exceptions_probe [--target i686-pc-windows-msvc]
//! TTD.exe -out <dir> -launch <that exe>            (elevated)
//! cargo run --example ttd_exceptions_probe -- <dir>/ttd_exceptions_probe01.run <that exe's directory>
//! ```
//!
//! **The engine and TTD's replay DLLs have to be in `target/debug/examples`** (the `ttd`
//! directory beside `dbgeng.dll`) — see `ttd_position_probe.rs`.
//!
//! What it said on 2027-01-01 (dbgeng 10.0.29661.1004 and TTD 1.11.617.0; recorded by TTD
//! 1.11.584.0), on x64 and x86 alike: the handler was given 55 exceptions, and the record of each
//! was found. TTD lists 57 of the x64 program and 93 of the x86 one.
//!
//! On ARM64 (2027-01-02, dbgeng 10.0.29617.1000 and TTD 1.11.610.0) the record of each of the 55 was
//! found as well. Then it fails, where `.frame /c` has chosen a function with another inlined in it:
//! afterwards `.frame` names that one. The thread and the registers are the chosen ones.

use std::panic::catch_unwind;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dbgscope::dbgeng::{
    DebugEngine, ExceptionRecord, InstructionSet, ReplayLanding, TtdEventKind, TtdExceptionAt,
    TtdExceptionHere,
};
use windows::Win32::Foundation::{NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_BREAKPOINT};
use windows::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, DebugBreak, EXCEPTION_POINTERS, EXCEPTION_RECORD, RaiseException,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc,
    VirtualProtect,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::core::{PCSTR, s};

const WAIT_MS: u32 = 60_000;
const PAGE: usize = 0x1000;
/// The codes of the exceptions that the program raises are this and a number.
const RAISED: u32 = 0xe000_0000;
/// Windows sets this in the flags of one that an x64 or ARM64 program raised, before a handler has them.
const BY_A_PROGRAM: u32 = 0x80;

/// What the handler was given: the thread, and the record's code, flags, nested record, address,
/// how many parameters there are, and those.
type Seen = [u64; 6 + 15];
static mut SEEN: [Seen; 64] = [[0; 21]; 64];
static SEEN_SO_FAR: AtomicUsize = AtomicUsize::new(0);

/// Keeps what it is given, and has the program go on.
unsafe extern "system" fn keep(given: *mut EXCEPTION_POINTERS) -> i32 {
    const GO_ON: i32 = -1;
    const SEARCH: i32 = 0;
    let record = unsafe { &*(*given).ExceptionRecord };
    let context = unsafe { &mut *(*given).ContextRecord };
    let mut seen = [0; 21];
    seen[..6].copy_from_slice(&[
        u64::from(unsafe { GetCurrentThreadId() }),
        u64::from(record.ExceptionCode.0 as u32),
        u64::from(record.ExceptionFlags),
        record.ExceptionRecord as u64,
        record.ExceptionAddress as u64,
        u64::from(record.NumberParameters),
    ]);
    let parameters = &record.ExceptionInformation[..record.NumberParameters as usize];
    for (kept, parameter) in seen[6..].iter_mut().zip(parameters) {
        *kept = *parameter as u64;
    }
    let at = SEEN_SO_FAR.fetch_add(1, Ordering::Relaxed);
    unsafe { (&raw mut SEEN[at]).write(seen) };
    match record.ExceptionCode {
        STATUS_ACCESS_VIOLATION => {
            let mut was = PAGE_PROTECTION_FLAGS::default();
            let page = parameters[1] as *const _;
            unsafe { VirtualProtect(page, 1, PAGE_READWRITE, &mut was) }.expect("no access given");
            GO_ON
        }
        STATUS_BREAKPOINT => {
            #[cfg(target_arch = "x86_64")]
            (context.Rip += 1);
            #[cfg(target_arch = "x86")]
            (context.Eip += 1);
            #[cfg(target_arch = "aarch64")]
            (context.Pc += 4);
            GO_ON
        }
        NTSTATUS(code) if code as u32 & 0xffff_0000 == RAISED => GO_ON,
        // A panic's, which `catch_unwind` has a handler for.
        _ => SEARCH,
    }
}

fn no_access() -> *mut u64 {
    let page = unsafe { VirtualAlloc(None, PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS) };
    assert!(!page.is_null());
    page.cast()
}

type Found = unsafe extern "system" fn() -> isize;

fn in_ntdll(name: PCSTR) -> Found {
    unsafe {
        let ntdll = GetModuleHandleA(s!("ntdll.dll")).expect("find ntdll");
        GetProcAddress(ntdll, name).expect("find the function")
    }
}

/// `RtlRaiseException`, which takes a record with another nested in it. It is looked up because the
/// one in `windows` is that of `kernel32`, and a 32-bit `kernel32` has none.
fn raise_record(record: &EXCEPTION_RECORD) {
    type Raise = unsafe extern "system" fn(*const EXCEPTION_RECORD);
    let raise = in_ntdll(s!("RtlRaiseException"));
    unsafe { std::mem::transmute::<Found, Raise>(raise)(record) };
}

/// Raises one as a program does that Windows takes to be debugged. It goes through the kernel then,
/// and TTD lists it twice on x64 as well.
fn raise_as_if_debugged(number: u32) {
    type Peb = unsafe extern "system" fn() -> *mut u8;
    const BEING_DEBUGGED: usize = 2;
    let peb = in_ntdll(s!("RtlGetCurrentPeb"));
    unsafe {
        let flag = std::mem::transmute::<Found, Peb>(peb)().add(BEING_DEBUGGED);
        flag.write_volatile(1);
        RaiseException(RAISED + number, 0, Some(&[0x1234]));
        flag.write_volatile(0);
    }
}

fn raise(number: u32) {
    for count in [0, 1, 4, 15] {
        let parameters: [usize; 15] =
            std::array::from_fn(|n| 0x1111_0000 + number as usize * 0x100 + n);
        let parameters = (count > 0).then_some(&parameters[..count]);
        unsafe { RaiseException(RAISED + number + count as u32, 0, parameters) };
    }
    let first = EXCEPTION_RECORD {
        ExceptionCode: NTSTATUS((RAISED + number + 0x20) as i32),
        ..Default::default()
    };
    let nested = EXCEPTION_RECORD {
        ExceptionCode: NTSTATUS((RAISED + number + 0x21) as i32),
        ExceptionRecord: (&raw const first).cast_mut(),
        ..Default::default()
    };
    raise_record(&nested);
    let _ = catch_unwind(|| panic!());
}

/// On each thread, exceptions that the program raises and some that it is stopped by.
fn have(number: u32) {
    for round in 0..2 {
        raise(number + round * 0x40);
        unsafe {
            no_access().add(5).read_volatile();
            no_access().add(6).write_volatile(1);
            DebugBreak();
        }
    }
}

/// A recording does not have all that was written at its end, but it has what was read there.
fn end() -> ! {
    std::hint::black_box(unsafe { (&raw const SEEN).read_volatile() });
    std::process::abort();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [trace, symbols] = args.as_slice() else {
        std::panic::set_hook(Box::new(|_| {}));
        unsafe { AddVectoredExceptionHandler(1, Some(keep)) };
        let through = &Barrier::new(3);
        std::thread::scope(|threads| {
            for n in 1..=3 {
                threads.spawn(move || {
                    have(0x100 * n);
                    through.wait();
                    // One outlives the others. A run back from the end then has it before them, and
                    // the engine numbers them so.
                    if n == 3 {
                        std::thread::sleep(Duration::from_millis(100));
                        raise_as_if_debugged(0x400);
                        end();
                    }
                });
            }
        });
        unreachable!();
    };
    let e = DebugEngine::new();
    e.set_symbol_path(symbols).expect("set the symbol path");
    e.open_trace(trace).expect("open the trace");
    e.wait_for_event(WAIT_MS).expect("load the trace");
    let (start, end) = e.ttd_lifetime().expect("read the recording's ends");

    // What the handler kept, from the end of the recording.
    e.ttd_seek(end).expect("seek to the end");
    let table = e
        .symbol_offset("ttd_exceptions_probe!ttd_exceptions_probe::SEEN")
        .expect("find what the handler kept");
    let kept = e
        .read_memory(table, 64 * size_of::<Seen>())
        .expect("read it");
    let (words, _) = kept.as_chunks();
    let words: Vec<u64> = words.iter().map(|word| u64::from_le_bytes(*word)).collect();
    let (kept, _): (&[Seen], _) = words.as_chunks();
    let kept: Vec<(u32, ExceptionRecord)> = kept
        .iter()
        .take_while(|seen| seen[0] != 0)
        .map(|seen| {
            let record = ExceptionRecord {
                code: seen[1] as u32,
                flags: seen[2] as u32 & !BY_A_PROGRAM,
                nested: Some(seen[3]).filter(|nested| *nested != 0),
                address: seen[4],
                parameters: seen[6..][..seen[5] as usize].to_vec(),
            };
            (seen[0] as u32, record)
        })
        .collect();

    let events = e.ttd_events(usize::MAX, WAIT_MS).expect("list the events");
    let listed: Vec<TtdExceptionAt> = events
        .records
        .iter()
        .filter_map(|event| match event.kind {
            TtdEventKind::Exception(exception) => Some(TtdExceptionAt {
                position: event.position,
                exception,
            }),
            _ => None,
        })
        .collect();
    // Where the recording starts and where TTD has an event of another kind, there is none. It has
    // some from before the start, and some that never were.
    let others = events.records.iter().map(|event| event.position);
    let others = others.filter(|other| (start..=end).contains(other));
    let others = others.filter(|other| listed.iter().all(|at| at.position != *other));
    let others: Vec<_> = others.chain([start]).collect();
    for position in &others {
        e.ttd_seek(*position).expect("seek to where there is none");
        let here = e.ttd_exception(WAIT_MS).expect("ask where there is none");
        assert!(
            here.exception.is_none() && here.record.value.is_none(),
            "{here:?}"
        );
        let next = listed.partition_point(|at| at.position < *position);
        assert_eq!(here.before, next.checked_sub(1).map(|n| listed[n]));
        assert_eq!(here.after, listed.get(next).copied());
    }

    let said = |command: &str| e.execute_command(command).expect(command);
    let chosen = || {
        let thread = e.current_thread_system_id().expect("the chosen thread");
        // Of the frame, its function. What is before that in the text can be another after
        // `.frame /c`, which has the engine count anew and take an inlined function for one that is
        // not. And without the word that the registers were set, which is not said of a thread's own.
        let frame = said(".frame");
        let function = frame
            .split_once('!')
            .map_or(&*frame, |(_, function)| function);
        let registers = said("r").replace("Last set context:\n", "");
        (thread, function.to_owned(), registers)
    };
    let all_but_thread = |here: &TtdExceptionHere| {
        let TtdExceptionHere {
            position,
            exception,
            before,
            after,
            ..
        } = *here;
        (
            position,
            exception,
            here.record.value.clone(),
            before,
            after,
        )
    };
    // Asks, and asks again with another thread and frame chosen, or a frame and its registers. That
    // is no matter to it, and stays as it was. Whether the replay was moved for the record shows in
    // the engine's own last event, which that loses. The thread is given by its own id, since the
    // engine can number them anew.
    let ask = |turn: usize| {
        let event = e.last_event().expect("the last event");
        let here = e.ttd_exception(WAIT_MS).expect("ask for the exception");
        let moved = e.last_event().expect("the last event") != event;
        let threads = e.session_threads().expect("list the threads");
        let (other, _) = threads[turn % threads.len()];
        e.set_current_thread_engine_id(other).expect("choose it");
        said([".frame 1", ".frame /c 1"][turn / threads.len() % 2]);
        let before = chosen();
        let again = e.ttd_exception(WAIT_MS).expect("ask again");
        assert_eq!(chosen(), before);
        assert_eq!(all_but_thread(&again), all_but_thread(&here));
        e.set_current_thread_engine_id(again.thread)
            .expect("choose it");
        let on = e.current_thread_system_id().expect("its own id");
        (on, here, moved)
    };

    let mut found = Vec::new();
    let mut answers = Vec::new();
    let mut stepped_to = 0;
    for (n, at) in listed.iter().enumerate() {
        e.ttd_seek(at.position).expect("seek to an exception");
        let on = e.current_thread_system_id().expect("its own id");
        let (thread, here, _) = ask(n);
        assert_eq!(thread, on);
        assert_eq!(here.exception, Some(at.exception));
        assert_eq!(here.before, n.checked_sub(1).map(|n| listed[n]));
        assert_eq!(here.after, listed.get(n + 1).copied());
        // After a step the engine has no last event, and it still has the thread that it stopped on.
        // A step back is not always to where the step on was from.
        for step in ["t", "t-"] {
            e.execute_and_wait(step, WAIT_MS).expect("step on and back");
        }
        let back = e.ttd_position().expect("where it is") == Some(at.position);
        if back && e.last_event().expect("the last event").is_none() {
            let threads = e.session_threads().expect("list the threads");
            e.set_current_thread_engine_id(threads[n % threads.len()].0)
                .expect("choose one");
            let again = e.ttd_exception(WAIT_MS).expect("ask after a step");
            assert_eq!(all_but_thread(&again), all_but_thread(&here));
            stepped_to += 1;
        }

        if let Some(mut record) = here.record.value.clone() {
            assert_eq!(record.flags, at.exception.flags);
            record.flags &= !BY_A_PROGRAM;
            found.push((on, record));
        }
        answers.push((on, here));
    }
    println!("{stepped_to} were stepped back to, and the answers were the same.");
    assert!(stepped_to > 0);
    let set = e.instruction_set();
    let by_a_program = |at: &&TtdExceptionAt| at.exception.flags & BY_A_PROGRAM != 0;
    let flagged = listed.iter().filter(by_a_program).count();
    assert_eq!(flagged, usize::from(set != InstructionSet::X86));
    // On each thread, in order. TTD lists some of them twice.
    let of_each_thread = |all: &[(u32, ExceptionRecord)]| {
        let mut all = all.to_vec();
        all.sort_by_key(|(thread, _)| *thread);
        all.dedup();
        all
    };
    assert_eq!(of_each_thread(&found), of_each_thread(&kept));
    let without = answers
        .iter()
        .filter(|(_, here)| here.record.value.is_none());
    let without: Vec<_> = without.filter_map(|(_, here)| here.exception).collect();
    assert_eq!(without.len(), 1);
    assert_eq!(without[0].code, 0xc000_0025, "that of the `__fastfail`");
    println!(
        "{set:?}: the handler was given {} exceptions, and the record of each was found.",
        kept.len()
    );
    println!(
        "TTD lists {}, one of them for the `__fastfail`. None were found at {} other places.",
        listed.len(),
        others.len()
    );

    // Run to rather than moved to.
    for filter in ["sxe *", "sxe eh"] {
        said(filter);
    }
    for (go, from) in [("g", start), ("g-", end)] {
        e.ttd_seek(from).expect("seek to where the run starts");
        let (mut ran_to, mut last) = (0, from);
        loop {
            e.execute_and_wait(go, WAIT_MS).expect("run on");
            let (on, here, moved) = ask(ran_to);
            if here.position == last {
                break;
            }
            last = here.position;
            if here.exception.is_some() {
                let moved_to = answers.iter().find(|(_, there)| there.position == last);
                let (thread, there) = moved_to.expect("one that is listed");
                assert_eq!(on, *thread);
                assert_eq!(all_but_thread(&here), all_but_thread(there));
                let record = here.record.value.as_ref();
                let has_parameters = record.is_some_and(|record| !record.parameters.is_empty());
                assert!(!(moved && has_parameters), "{here:?}");
                ran_to += 1;
            }
        }
        println!("{ran_to} were run to with `{go}`, and the answers were the same.");
        assert!(ran_to >= kept.len());
    }

    // On the way back from the end the engine meets the threads in another order, and numbers them
    // so. An excursion has it number them anew, and leaves the one chosen that was.
    let run_back = |turn: usize| {
        e.ttd_seek(start).expect("seek to the start");
        e.ttd_seek(end).expect("seek to the end");
        // Past the last exception, which is there twice, to where the other threads are as well.
        for _ in 0..3 {
            e.execute_and_wait("g-", WAIT_MS).expect("run back");
        }
        let at = e.ttd_position().expect("where it is").expect("a position");
        let threads = e.session_threads().expect("list the threads");
        e.set_current_thread_engine_id(threads[turn].0)
            .expect("choose one");
        said(".frame 1");
        (at, threads)
    };
    let mut numbered_anew = 0;
    for turn in 0..4 {
        let (to, threads) = run_back(turn);
        let before = chosen();
        let (_, landing) = e
            .ttd_excursion(0, |e, _| e.ttd_seek(start))
            .expect("leave and come back");
        assert_eq!(landing, ReplayLanding::Rewound { to });
        assert_eq!(chosen(), before);
        numbered_anew += usize::from(e.session_threads().ok() != Some(threads));

        // So does a run that is cut short. In the second of these the engine has been told to run
        // before it is asked where the replay is.
        let cut_short: [&dyn Fn() -> Option<ReplayLanding>; 3] = [
            &|| e.execute_and_wait("g", 0).expect("run on").replay,
            &|| {
                said("g");
                e.settle(0).expect("run on").expect("a run").replay
            },
            &|| e.run_to_address(1, 0).expect("run on").replay,
        ];
        for run in cut_short {
            // On a busy machine one can stop by itself first, and then it says nothing of this.
            let (to, before, landing) = (0..100)
                .find_map(|_| {
                    let (to, _) = run_back(turn);
                    let before = chosen();
                    run().map(|landing| (to, before, landing))
                })
                .expect("none was cut short");
            assert_eq!(landing, ReplayLanding::Rewound { to });
            assert_eq!(chosen(), before);
        }
    }
    println!("{numbered_anew} of 4 excursions had the threads numbered anew.");
    assert!(numbered_anew > 0);
    let _ = e.end_session();
}
