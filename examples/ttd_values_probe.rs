//! Scratch experiment (not part of the public API), and the record behind what `ttd_calls` says of
//! a call's arguments and of what it returned: which of TTD's own numbers are right, and which of
//! them the method passes on.
//!
//! One program is both sides of it. Run with no arguments it makes calls of known values, one for
//! each kind of argument and of return value, in Rust's own calling convention and in C's, and is
//! what to record. Given the recording, it reads each call back and compares what the method gives
//! and what TTD's model does with the values passed. The model is asked by `dx` whether its number
//! is equal to the value, so that one the method no longer passes on is still counted. It fails
//! if the method gives a number that is wrong.
//!
//! ```text
//! cargo build --example ttd_values_probe [--target i686-pc-windows-msvc]
//! TTD.exe -out <dir> -launch <that exe>            (elevated)
//! cargo run --example ttd_values_probe -- <dir>/ttd_values_probe01.run <that exe's directory>
//! ```
//!
//! **The engine and TTD's replay DLLs have to be in `target/debug/examples`** (the `ttd`
//! directory beside `dbgeng.dll`) — see `ttd_position_probe.rs`.
//!
//! What it said on 2026-12-31 (dbgeng 10.0.29661.1004 and TTD 1.11.617.0; recorded by TTD
//! 1.11.584.0):
//!
//! * x64: the method gave 114 arguments and 22 return values, all right. TTD had 23 more arguments
//!   wrong, and 61 right that the method does not give.
//! * x86: it gave 114 and 18, all right. TTD had 27 more arguments wrong and 49 right, and gave 0
//!   for each of the 4 `f32`s and `f64`s that were returned.
//! * Both: of `deep`'s four calls, TTD found a return for the first and the last. For the others it
//!   gives 0, and the method nothing.
//!
//! And on 2027-01-01 (dbgeng 10.0.29617.1000 and TTD 1.11.610.0):
//!
//! * ARM64: the method gave 114 arguments and 22 return values, all right. TTD had 22 more arguments
//!   wrong, and 62 right that the method does not give. `deep` was the same.
//!
//! What `ttd_calls` says of `__vectorcall`, of `...` and of C++'s pointers to member functions was
//! measured on C++ programs, which this does not have.

use std::hint::black_box;

use dbgscope::dbgeng::{DebugEngine, InstructionSet, TtdCall};

const WAIT_MS: u32 = 60_000;
const A: i32 = 0x0a0a_0a0a;
const B: i32 = 0x0b0b_0b0b;

/// A value's bits and how `dx` writes it, for one that is a number of 8 bytes or fewer.
trait Known {
    fn known(&self) -> Option<(u64, String)> {
        None
    }
}

macro_rules! numbers { ($($type:ty, $value:ident => $bits:expr;)*) => { $(
    impl Known for $type {
        fn known(&self) -> Option<(u64, String)> {
            let $value = *self;
            Some((u64::from($bits), format!("{self:?}")))
        }
    }
)* } }
numbers! {
    bool, v => v; i8, v => v as u8; u8, v => v; i16, v => v as u16; u16, v => v; i32, v => v as u32;
    u32, v => v; i64, v => v as u64; f32, v => v.to_bits(); f64, v => v.to_bits();
}
impl Known for u64 {
    fn known(&self) -> Option<(u64, String)> {
        // `dx` does not read the largest of them in decimal.
        Some((*self, format!("{self:#x}")))
    }
}

macro_rules! structures { ($($name:ident($type:ty);)*) => { $(
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct $name(#[allow(dead_code)] $type);
    impl Known for $name {}
)* } }
structures! { One([u8; 1]); Three([u8; 3]); Four(i32); Eight([i32; 2]); Twelve([i32; 3]); Real(f64); Two((i64, i64)); }
impl Known for &str {}
impl Known for Option<i32> {}
impl Known for (i64, i64) {}
impl Known for () {}
impl Known for u128 {}

/// A call and what is true of it. An argument that is not a number is `None`, and so is what was
/// returned, whose own `None` is for nothing at all.
struct Case {
    name: String,
    passed: Vec<Option<(u64, String)>>,
    returned: Option<Option<(u64, String)>>,
    /// Asking TTD for its values would end this process.
    wide: bool,
    /// Listing it in a 32-bit program can end this process (`ttd_calls`).
    too_long: bool,
}

macro_rules! calls { ($module:ident, $abi:literal: $($name:ident: $type:ty = $value:expr;)*) => {
    #[allow(improper_ctypes_definitions)]
    mod $module {
        use super::*;
        pub mod takes {
            use super::*;
            $(#[inline(never)] pub extern $abi fn $name(v: $type, a: i32, b: i32) {
                black_box((&v, a, b));
            })*
        }
        pub mod gives {
            use super::*;
            $(#[inline(never)] pub extern $abi fn $name(a: i32, b: i32) -> $type {
                black_box((a, b));
                $value
            })*
        }
        pub fn make() {
            $(takes::$name($value, A, B); black_box(gives::$name(A, B));)*
        }
        pub fn cases() -> Vec<Case> {
            let mut cases = Vec::new();
            $({
                let value: $type = $value;
                let wide = stringify!($type) == "u128";
                let nothing = stringify!($type) == "()";
                cases.push(Case {
                    name: format!("{}::takes::{}", stringify!($module), stringify!($name)),
                    passed: vec![value.known(), A.known(), B.known()],
                    returned: None,
                    wide,
                    too_long: matches!(stringify!($name), "of_two" | "of_pair" | "of_u128"),
                });
                cases.push(Case {
                    name: format!("{}::gives::{}", stringify!($module), stringify!($name)),
                    passed: vec![A.known(), B.known()],
                    returned: (!nothing).then(|| value.known()),
                    wide,
                    too_long: false,
                });
            })*
            cases
        }
    }
} }
macro_rules! both { ($($calls:tt)*) => {
    calls! { rust, "Rust": $($calls)* }
    calls! { c, "C": $($calls)* }
} }
both! {
    of_bool: bool = true; of_i8: i8 = -5; of_u8: u8 = 0xfe; of_i16: i16 = -300; of_u16: u16 = 0xfff0;
    of_i32: i32 = -6; of_u32: u32 = 0xffff_fff1; of_i64: i64 = -7; of_u64: u64 = u64::MAX - 12;
    of_f32: f32 = -1.5; of_f64: f64 = 2.5; of_one: One = One([7]); of_three: Three = Three([7; 3]);
    of_four: Four = Four(7); of_eight: Eight = Eight([7; 2]); of_twelve: Twelve = Twelve([7; 3]);
    of_real: Real = Real(4.5); of_two: Two = Two((7, 8)); of_str: &'static str = "text";
    of_option: Option<i32> = Some(7); of_pair: (i64, i64) = (7, 8); of_unit: () = ();
    of_u128: u128 = 7;
}

impl Four {
    /// Its `self` is an argument to TTD, and is not one of its type's parameters.
    #[inline(never)]
    pub fn wide(&self, v: u128, a: i32) -> i32 {
        black_box((&v, a));
        self.0
    }
}

/// Each call but the first and the last has no return that TTD finds.
#[inline(never)]
pub fn deep(n: i32) -> i32 {
    if n == 0 {
        7
    } else {
        n + deep(black_box(n - 1))
    }
}

/// How many were right, wrong and missing, and of the missing how many TTD had right.
#[derive(Default)]
struct Tally {
    method: [u32; 3],
    ttd: [u32; 2],
    missed: u32,
}

impl Tally {
    fn count(&mut self, what: &str, got: Option<u64>, value: &(u64, String), ttd: Option<bool>) {
        match got {
            Some(got) if got == value.0 => self.method[0] += 1,
            Some(got) => {
                self.method[1] += 1;
                println!(
                    "  WRONG: {what} is {:#x} and was given as {got:#x}",
                    value.0
                );
            }
            None => self.method[2] += 1,
        }
        if ttd == Some(false) {
            println!("  TTD does not have {what}");
        }
        if let Some(right) = ttd {
            self.ttd[usize::from(!right)] += 1;
            self.missed += u32::from(right && got.is_none());
        }
    }

    fn print(&self, of: &str) {
        let ([right, wrong, missing], [ttd_right, ttd_wrong]) = (self.method, self.ttd);
        println!("{of}: the method gave {right} right, {wrong} wrong and {missing} not at all.");
        println!(
            "  TTD had {ttd_right} right and {ttd_wrong} wrong, and {} right that were not given.",
            self.missed
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [trace, symbols] = args.as_slice() else {
        rust::make();
        c::make();
        black_box(Four(7).wide(8, A));
        black_box(deep(3));
        return;
    };
    let e = DebugEngine::new();
    e.set_symbol_path(symbols).expect("set the symbol path");
    e.open_trace(trace).expect("open the trace");
    e.wait_for_event(WAIT_MS).expect("load the trace");
    let calls = |name: &str| -> Vec<TtdCall> {
        let pattern = format!("ttd_values_probe!ttd_values_probe::{name}");
        let listing = e.ttd_calls(&[&pattern], 100, WAIT_MS);
        listing.expect("list the calls").records
    };
    let equal = |name: &str, field: &str, value: &str| {
        let text = e
            .execute_command(&format!(
                "dx -r0 @$cursession.TTD.Calls(\"ttd_values_probe!ttd_values_probe::{name}\")\
                 .First().{field} == {value}"
            ))
            .expect("dx");
        text.trim_end().ends_with(": true")
    };

    let set = e.instruction_set();
    let mut cases: Vec<Case> = rust::cases().into_iter().chain(c::cases()).collect();
    cases.retain(|case| set != InstructionSet::X86 || !case.too_long);
    println!("{set:?}: {} functions", cases.len());
    let (mut arguments, mut returns) = (Tally::default(), Tally::default());
    let mut others = 0;
    for case in &cases {
        let found = calls(&case.name);
        let [call] = found.as_slice() else {
            panic!("{} was called {} times", case.name, found.len());
        };
        assert_eq!(call.parameters.len(), case.passed.len(), "{}", case.name);
        for (index, value) in case.passed.iter().enumerate() {
            let what = format!("{} argument {index}", case.name);
            let got = call.parameters[index];
            let Some(value) = value else {
                others += 1;
                assert_eq!(got, None, "{what} is not a number");
                continue;
            };
            let field = format!("RawParameters[{index}]");
            let ttd = (!case.wide).then(|| equal(&case.name, &field, &value.1));
            arguments.count(&what, got, value, ttd);
        }
        match &case.returned {
            None => assert_eq!((call.return_value, call.return_unread), (None, false)),
            Some(None) => assert_eq!((call.return_value, call.return_unread), (None, true)),
            Some(Some(value)) => {
                assert_eq!(call.return_unread, call.return_value.is_none());
                let ttd = equal(&case.name, "RawReturnValue", &value.1);
                let what = format!("{} return", case.name);
                returns.count(&what, call.return_value, value, Some(ttd));
            }
        }
    }
    arguments.print("arguments that are numbers");
    returns.print("returns that are numbers");
    println!("{others} arguments are not numbers, and none was given as one.");
    if set != InstructionSet::X86 {
        let wide = calls("Four::wide").remove(0);
        assert_eq!(
            (wide.parameters, wide.return_value),
            (vec![None; 3], Some(7))
        );
    }
    for call in calls("deep") {
        let end = call.end.map_or("no end".into(), |end| end.to_string());
        println!(
            "deep({:?}) returned {:?}, {end}",
            call.parameters[0], call.return_value
        );
    }
    let _ = e.end_session();
    assert_eq!(arguments.method[1] + returns.method[1], 0, "wrong numbers");
}
