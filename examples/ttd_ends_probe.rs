//! Scratch experiment (not part of the public API), and the record behind what `ttd_calls` says of
//! a call that was left without returning: TTD gives some of those the return of another call, and
//! the method takes that back, and nothing else.
//!
//! One program is both sides of it. Run with no arguments it makes calls that return and calls
//! that a panic leaves, on two threads, and is what to record. The first argument of each says
//! whether it is left, and what it returns is ten times the second. Given the recording, it checks
//! each call that the method lists against those. It fails if a call that was left has an end or
//! a value, if one that returned has another's, or if it has none where TTD's was right.
//!
//! ```text
//! cargo build --example ttd_ends_probe [--target i686-pc-windows-msvc]
//! TTD.exe -out <dir> -launch <that exe>            (elevated)
//! cargo run --example ttd_ends_probe -- <dir>/ttd_ends_probe01.run <that exe's directory>
//! ```
//!
//! **The engine and TTD's replay DLLs have to be in `target/debug/examples`** (the `ttd`
//! directory beside `dbgeng.dll`) — see `ttd_position_probe.rs`.
//!
//! What it said on 2027-01-01 (dbgeng 10.0.29661.1004 and TTD 1.11.617.0; recorded by TTD
//! 1.11.584.0), on x64 and x86 alike: of 36 calls 18 returned. TTD had 26 ends, 14 of them right,
//! and the method gave those 14. The other 4 that returned are of a recursion, and TTD has no end
//! for them. On ARM64 it said the same on 2027-01-02 (dbgeng 10.0.29617.1000 and TTD 1.11.610.0,
//! which recorded it as well).
//!
//! What `ttd_calls` says of `longjmp` and of fibers was measured on the same days on C++ programs,
//! which this does not have. So was what it does with a function that ends in a jump to another,
//! and on ARM64 with one that does not save its return address.

use std::hint::black_box;
use std::panic::catch_unwind;

use dbgscope::dbgeng::DebugEngine;

const WAIT_MS: u32 = 60_000;
/// The call of `nested` that catches what the last of them raises, by its second argument.
const CATCHES: u32 = 4;

#[inline(never)]
pub fn risky(left: bool, n: u32) -> u32 {
    assert!(!black_box(left));
    10 * n
}

#[inline(never)]
pub fn other(left: bool, n: u32) -> u32 {
    black_box(left);
    10 * n
}

/// Calls either of them from one place.
#[inline(never)]
pub fn either(function: fn(bool, u32) -> u32, left: bool, n: u32) -> u32 {
    function(left, n)
}

/// Has a call that it makes be left, and returns.
#[inline(never)]
pub fn survives(left: bool, n: u32) -> u32 {
    let _ = catch_unwind(|| risky(!left, n));
    10 * n
}

/// Calls itself from one place, other than in the call that catches.
#[inline(never)]
pub fn nested(left: bool, n: u32) -> u32 {
    assert!(!left || n > 1);
    if n == CATCHES {
        let _ = catch_unwind(|| nested(true, n - 1));
    } else {
        nested(n < CATCHES, n - 1);
    }
    10 * n
}

fn make(n: u32) {
    for (n, left) in (n..).zip([true, true, false, true, false, false, true]) {
        let _ = catch_unwind(|| risky(left, n));
    }
    let _ = catch_unwind(|| either(risky, true, n + 10));
    either(other, false, n + 11);
    survives(false, n + 20);
    nested(false, CATCHES + 3);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [trace, symbols] = args.as_slice() else {
        std::panic::set_hook(Box::new(|_| {}));
        for thread in [100, 200].map(|n| std::thread::spawn(move || make(n))) {
            thread.join().expect("make the calls");
        }
        return;
    };
    let e = DebugEngine::new();
    e.set_symbol_path(symbols).expect("set the symbol path");
    e.open_trace(trace).expect("open the trace");
    e.wait_for_event(WAIT_MS).expect("load the trace");
    let patterns = ["risky", "other", "survives", "nested"]
        .map(|name| format!("ttd_ends_probe!ttd_ends_probe::{name}"));
    let list = |limit| {
        let patterns = patterns.each_ref().map(String::as_str);
        let listing = e.ttd_calls(&patterns, limit, WAIT_MS);
        listing.expect("list the calls").records
    };
    let count = |which: &str| {
        let calls = patterns.join("\", \"");
        let text = e
            .execute_command(&format!(
                "dx -r0 @$cursession.TTD.Calls(\"{calls}\").Where(c => {which}).Count()"
            ))
            .expect("dx");
        let (_, count) = text.trim_end().rsplit_once(": 0x").expect(&text);
        usize::from_str_radix(count, 16).expect("a count")
    };

    let calls = list(usize::MAX);
    let (mut left, mut ended) = (0, 0);
    for call in &calls {
        let [Some(was_left), Some(n)] = call.parameters[..] else {
            panic!("not the arguments it was passed: {call:?}");
        };
        let returned = call.end.map(|_| 10 * n).filter(|_| was_left == 0);
        assert_eq!(call.return_value, returned, "{call:?}");
        assert!(was_left == 0 || call.end.is_none(), "{call:?}");
        left += usize::from(was_left == 1);
        ended += usize::from(call.end.is_some());
    }
    let has = count("c.TimeEnd.Sequence != 0xfffffffffffffffe");
    let right = count("c.RawReturnValue == 10 * c.RawParameters[1]");
    println!(
        "{:?}: {} calls returned and {left} were left.",
        e.instruction_set(),
        calls.len() - left
    );
    println!("TTD has {has} ends, {right} of them right. The method gives {ended}.");
    assert!(has > right && ended == right);
    // The first call was left, which shows without the one that TTD gave it the return of.
    assert_eq!(list(1), calls[..1]);
    let _ = e.end_session();
}
