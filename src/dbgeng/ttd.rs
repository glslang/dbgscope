//! Typed queries over a Time Travel Debugging replay.
//!
//! TTD publishes what it knows about a recording through the debugger data model — the
//! collections `@$cursession.TTD.Calls(...)` and `.Memory(...)`, `@$curprocess.TTD.Events`, and
//! the searches `PrevMemoryAccess` and `PrevRegisterWrite` — and nowhere else. `dx` renders them
//! as text; this module reads them as values.
//!
//! **What a caller passes reaches the model as method arguments, never as expression text.** A
//! function pattern or a register name is a string object handed to the method's `Call`; the only
//! expressions evaluated are the literal roots written in this file (`@$cursession.TTD`,
//! `@$curprocess.TTD`, `@$curthread.TTD`). So there is nothing for a quote in one to break out of.
//!
//! **TTD makes a command of a function pattern all the same.** For one that it cannot evaluate, it
//! runs the debugger's `x` with the pattern as its text. A `;` ends that command and starts
//! another: `kernelbase!WriteFil[e]; r $t0 = 0x5678` set `$t0`. So [`DebugEngine::ttd_calls`]
//! refuses a pattern that has one. Measured 2027-01-01 on x64 and x86 (dbgeng 10.0.29661.1004, TTD
//! 1.11.617.0): of 1,081 characters put in that place, line breaks among them, only the `;` did it.
//! TTD refused the same text in a register's name, and ran nothing.
//!
//! Measured 2026-12-14 on an ARM64 host (dbgeng 10.0.29617.1000, TTD 1.11.610.0) against a
//! purpose-built recording, and the basis of every shape read below:
//!
//! * a call record carries `ThreadId`, `UniqueThreadId`, `TimeStart`/`TimeEnd`, `Function` (a
//!   string), `FunctionAddress`, `ReturnAddress`, `RawReturnValue` and `RawParameters` (four
//!   words by default — `TTD.DefaultParameterCount` — or as many as the function's symbols
//!   declare). The `Raw` forms are read because the others are typed objects when the symbols
//!   carry types: a `Raw` one is then a number of the declared type, or a sentence for what is
//!   not one ([`TtdCall`]). A function declared to return nothing has an empty `RawReturnValue`;
//! * a memory record carries `AccessType` (a string), `IP`, `Address`, `Size`, `Value` and the same
//!   position pair; an event, `Type` and `Position` with a `Module` or `Thread` record beside them;
//! * calls and accesses come back **in position order**;
//! * `PrevMemoryAccess` answers an object with no value when nothing matches, rather than an
//!   error.
//!
//! **Some of what TTD answers is not what was asked for**, and each method says which of it it
//! makes up for and which it passes on. Measured 2026-12-31 on x64 and x86 (dbgeng
//! 10.0.29661.1004, TTD 1.11.617.0, over twelve recordings made by TTD 1.11.584.0), where nothing
//! else is said; `examples/ttd_answers_probe.rs` is the record.

use super::*;

use windows::Win32::Foundation::E_BOUNDS;
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    CallingConventionUnknown, IDataModelManager, IDebugHostContext, IDebugHostModule,
    IDebugHostModule2, IDebugHostSymbols, IDebugHostType, IDebugHostType2, IIterableConcept,
    IModelIterator, IStringDisplayableConcept, IntrinsicVoid, Location, ObjectError,
    ObjectIntrinsic, ObjectNoValue, ObjectSynthetic, VarArgsNone,
};
use windows::Win32::System::Variant::{
    VARENUM, VARIANT, VT_BOOL, VT_BSTR, VT_I1, VT_I2, VT_R4, VT_R8, VT_UI1, VT_UI2, VT_VOID,
};
use windows::core::BSTR;

/// The first records a TTD query produced, and how many it produced in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdListing<T> {
    /// At most the `limit` the query was asked for, in the order the model yields them — which
    /// for calls and memory accesses is position order (measured).
    pub records: Vec<T>,
    /// How many records the query produced. When [`Self::complete`] is false this is how many had
    /// been counted when it stopped, so it is a floor and not the answer.
    pub total: u64,
    /// Whether the query ran to its end. A listing cut short by its bound or by a host's
    /// interrupt says so here and in [`Self::cut_short`]; a listing merely cut by `limit` is still
    /// complete, and `records.len() < total` is what says the rest were left out.
    pub complete: bool,
    /// What stopped the query, when something did.
    pub cut_short: Option<Interruption>,
}

/// One call a TTD query found: `@$cursession.TTD.Calls(...)`.
///
/// **A value is a number, or it is missing.** Where the function's symbols give its types, a
/// number is its type's own bits with zeros above them: a negative `int` is `0xfffffffb`, a
/// `double` its eight bytes, a `bool` 0 or 1. With no types it is the whole word, and whether
/// that means anything is the caller's knowledge of the function. What TTD gives that is not such
/// a number, or is not this call's, is missing here rather than passed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdCall {
    /// The function as the model names it, `module!name`.
    pub function: String,
    pub function_address: u64,
    pub return_address: u64,
    /// What it returned. `None` when its symbols say it returns nothing, when it has no
    /// [`Self::end`], and when [`Self::return_unread`] says there was something else.
    pub return_value: Option<u64>,
    /// It returned something that is not passed on: a structure or anything else of over 8 bytes,
    /// or on x86 a `float` or a `double`, for which TTD gives 0 whatever it was.
    pub return_unread: bool,
    /// What it was passed: as many values as its symbols declare, `this` before them, and four
    /// words (`TTD.DefaultParameterCount`) when they carry no types.
    ///
    /// `None` for a structure and for anything else of over 8 bytes, such as an `i128` or some
    /// of C++'s pointers to member functions, and **for every argument that TTD may have taken
    /// from the wrong place**. It finds each by counting on from the first, and measured on x64,
    /// x86 and ARM64 that goes wrong
    ///
    /// * in a function that returns one of those, whose first place can hold the address to write
    ///   it to. TTD gave that address as the first argument, and the first as the second;
    /// * in a `__vectorcall` function, for which it gave 0 or bytes from elsewhere;
    /// * after an argument that is one. A Rust `&str` takes two places and a `()` none, and on x86
    ///   what is over 8 bytes takes more than TTD steps over;
    /// * after a `float` or a `double` in an ARM64 function that takes a `...` as well, which has
    ///   them where whole numbers go.
    ///
    /// So no argument is given for the first two, and none from such an argument on for the others,
    /// though TTD has many of them right: which those are is not in the record.
    pub parameters: Vec<Option<u64>>,
    /// The operating system's id for the thread.
    pub thread_id: u32,
    /// TTD's own id for the thread, which, unlike `thread_id`, is never reused in a recording.
    pub unique_thread_id: u32,
    /// The call, before the callee's first instruction runs.
    pub start: TtdPosition,
    /// The return. `None` for a call that was left without returning, as far as
    /// [`DebugEngine::ttd_calls`] can tell, and where TTD found none: for a call still running when
    /// the recording ended, and for one during which a call that was made from the same place
    /// returned there, as most of a recursion's calls are, though those did return.
    pub end: Option<TtdPosition>,
}

/// What a memory access did, as the model's `AccessType` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtdAccessKind {
    Read,
    Write,
    Execute,
    CodeFetch,
    /// A name this build does not know, kept rather than guessed at.
    Other(String),
}

impl TtdAccessKind {
    fn from_model(name: &str) -> Self {
        match name {
            "Read" => Self::Read,
            "Write" => Self::Write,
            "Execute" => Self::Execute,
            "CodeFetch" => Self::CodeFetch,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Which accesses a memory query asks for: the `"rwec"` mask `TTD.Memory` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TtdAccessMask {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub code_fetch: bool,
}

impl TtdAccessMask {
    /// Every kind of access.
    pub const ALL: Self = Self {
        read: true,
        write: true,
        execute: true,
        code_fetch: true,
    };
    pub const WRITES: Self = Self {
        read: false,
        write: true,
        execute: false,
        code_fetch: false,
    };

    /// Reads the mask from TTD's own letters, refusing any other and an empty mask: an empty
    /// one would ask the model for no accesses and answer an empty listing as if it had looked.
    pub fn parse(letters: &str) -> Result<Self, DbgEngError> {
        let mut mask = Self::default();
        for letter in letters.chars() {
            match letter.to_ascii_lowercase() {
                'r' => mask.read = true,
                'w' => mask.write = true,
                'e' => mask.execute = true,
                'c' => mask.code_fetch = true,
                other => {
                    return Err(DbgEngError::InvalidTtdQuery(format!(
                        "access mask letter `{other}` is not one of `r`, `w`, `e`, `c`"
                    )));
                }
            }
        }
        if mask == Self::default() {
            return Err(DbgEngError::InvalidTtdQuery(
                "an access mask must name at least one of `r`, `w`, `e`, `c`".into(),
            ));
        }
        Ok(mask)
    }

    /// The mask in TTD's letters, in the order its own documentation writes them.
    pub fn letters(self) -> String {
        [
            (self.read, 'r'),
            (self.write, 'w'),
            (self.execute, 'e'),
            (self.code_fetch, 'c'),
        ]
        .into_iter()
        .filter_map(|(on, letter)| on.then_some(letter))
        .collect()
    }
}

/// One access a TTD memory query found: `@$cursession.TTD.Memory(...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdMemoryAccess {
    pub kind: TtdAccessKind,
    pub address: u64,
    pub size: u64,
    /// The bytes read or written, as the model's integer — little-endian, `size` bytes of it.
    ///
    /// Of a write that was asked for by position it is now and then what the write replaced: see
    /// [`DebugEngine::ttd_accesses_in`].
    pub value: u64,
    /// The instruction that made the access.
    pub instruction: u64,
    pub thread_id: u32,
    pub unique_thread_id: u32,
    pub start: TtdPosition,
    pub end: TtdPosition,
}

/// A module as a TTD event names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdModule {
    /// The image's full path as recorded.
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub checksum: u64,
    pub timestamp: u64,
}

/// A thread as a TTD event names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtdThread {
    pub unique_id: u32,
    pub id: u32,
}

/// What a TTD event recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtdEventKind {
    ModuleLoaded(TtdModule),
    ModuleUnloaded(TtdModule),
    ThreadCreated(TtdThread),
    ThreadTerminated(TtdThread),
    /// An exception. Its fields are not read: no recording this was measured on raised one, and
    /// a field read from documentation alone is a field that can be wrong in silence.
    Exception,
    /// A type this build does not know, kept by name.
    Other(String),
}

/// One event in a recording's timeline: `@$curprocess.TTD.Events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdEvent {
    /// Where it happened. A module still loaded when the recording ended is reported unloaded at
    /// `FFFFFFFFFFFFFFFE:0` — TTD's own marker for "after the end" — and that is passed through.
    pub position: TtdPosition,
    pub kind: TtdEventKind,
}

/// An access found by searching back from the current position:
/// `@$curprocess.TTD.PrevMemoryAccess(...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdAccessAt {
    /// The accessing instruction, **before it runs** — seeking here lands on it.
    pub position: TtdPosition,
    pub kind: TtdAccessKind,
    pub address: u64,
    pub size: u64,
    pub unique_thread_id: u32,
}

impl From<TtdMemoryAccess> for TtdAccessAt {
    fn from(access: TtdMemoryAccess) -> Self {
        Self {
            position: access.start,
            kind: access.kind,
            address: access.address,
            size: access.size,
            unique_thread_id: access.unique_thread_id,
        }
    }
}

/// A register write found by searching back from the current position:
/// `@$curthread.TTD.PrevRegisterWrite(...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdRegisterWrite {
    /// The register as the model named it.
    pub register: String,
    /// The writing instruction, before it runs.
    pub position: TtdPosition,
    /// The register's value before the write.
    pub before: u64,
    /// Its value after the write — the value the search was following.
    pub after: u64,
    pub unique_thread_id: u32,
}

/// A thread a recording holds: `@$curprocess.TTD.Threads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtdThreadSpan {
    pub thread: TtdThread,
    /// From the first position it existed at to the last.
    pub lifetime: (TtdPosition, TtdPosition),
    /// From the first position it ran at to the last.
    pub active: (TtdPosition, TtdPosition),
}

/// How a listing walk ended, independent of the engine — see [`collect_listing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walked {
    /// The source said it had no more.
    Exhausted,
    /// `stop` said to stop before the next item was asked for.
    Stopped,
}

/// The listing walk, over any source of items: keeps the first `limit` that `read` turns into
/// records, counts every one, and asks `stop` before each item rather than after it.
///
/// Before, because the question it answers is whether to *start* more work: an item already
/// fetched has been paid for, and asking afterwards would report a walk that finished as one cut
/// short. A record that cannot be read fails the walk — a listing with a hole in it, counted as
/// whole, is worse than no listing.
///
/// `settle` is given the records once the last of them is read, and before the rest are counted:
/// there can be far more of those, and a bound that runs out on them is no reason to hand over
/// records that are not settled. It can drop some, and then the walk is over.
fn collect_listing<I, T, E>(
    mut next: impl FnMut() -> Result<Option<I>, E>,
    read: impl Fn(&I) -> Result<T, E>,
    limit: usize,
    mut stop: impl FnMut() -> bool,
    settle: impl FnOnce(&mut Vec<T>, &mut dyn FnMut() -> bool) -> Result<Walked, E>,
) -> (Vec<T>, u64, Result<Walked, E>) {
    let mut records = Vec::new();
    let mut total = 0u64;
    let mut ended = None;
    while records.len() < limit && ended.is_none() {
        if stop() {
            ended = Some(Walked::Stopped);
            break;
        }
        match next() {
            Ok(Some(item)) => {
                total += 1;
                match read(&item) {
                    Ok(record) => records.push(record),
                    Err(error) => return (records, total, Err(error)),
                }
            }
            Ok(None) => ended = Some(Walked::Exhausted),
            Err(error) => return (records, total, Err(error)),
        }
    }
    match settle(&mut records, &mut stop) {
        Ok(Walked::Exhausted) => {}
        stopped_or_failed => return (records, total, stopped_or_failed),
    }
    let walked = loop {
        if let Some(ended) = ended {
            break Ok(ended);
        }
        if stop() {
            break Ok(Walked::Stopped);
        }
        match next() {
            Ok(Some(_)) => total += 1,
            Ok(None) => break Ok(Walked::Exhausted),
            Err(error) => break Err(error),
        }
    };
    (records, total, walked)
}

/// The `settle` of a listing whose records are as they were read.
fn as_read<T, E>(_: &mut Vec<T>, _: &mut dyn FnMut() -> bool) -> Result<Walked, E> {
    Ok(Walked::Exhausted)
}

/// The data model's manager, which is what makes the argument objects a method call takes, and
/// the debugger under it, which has the symbols.
fn data_model(engine: &DebugEngine) -> windows::core::Result<(IDataModelManager, IDebugHost)> {
    let access: IHostDataModelAccess = engine.client.cast()?;
    let mut manager = None;
    let mut host = None;
    unsafe { access.GetDataModel(&mut manager, &mut host) }?;
    manager
        .zip(host)
        .ok_or_else(|| windows::core::Error::from_hresult(E_UNEXPECTED))
}

fn model_manager(engine: &DebugEngine) -> windows::core::Result<IDataModelManager> {
    data_model(engine).map(|(manager, _)| manager)
}

/// A string the model can be handed as a method argument.
fn string_argument(manager: &IDataModelManager, text: &str) -> windows::core::Result<IModelObject> {
    // Zeroed rather than `Default`, whose impl is gated on two features this crate does not
    // otherwise need. A zeroed variant is `VT_EMPTY`, which is a valid one.
    let mut variant: VARIANT = unsafe { std::mem::zeroed() };
    unsafe {
        let inner = &mut *variant.Anonymous.Anonymous;
        inner.vt = VT_BSTR;
        inner.Anonymous.bstrVal = std::mem::ManuallyDrop::new(BSTR::from(text));
    }
    let object = unsafe { manager.CreateIntrinsicObject(ObjectIntrinsic, &variant) };
    // The model copies an intrinsic; the string this variant owns is released here either way.
    let _ = unsafe { VariantClear(&mut variant) };
    object
}

/// Refuses a function pattern that has more in it than one command's text: see the top of this
/// file. A line break ended nothing when that was measured. It is refused with the `;` because no
/// function's name has one.
fn refuse_a_second_command(pattern: &str) -> Result<(), DbgEngError> {
    if pattern.contains([';', '\n', '\r']) {
        return Err(DbgEngError::InvalidTtdQuery(format!(
            "a function pattern cannot have a `;` or a line break in it, as {pattern:?} does"
        )));
    }
    Ok(())
}

/// An unsigned integer the model can be handed as a method argument.
fn u64_argument(manager: &IDataModelManager, value: u64) -> windows::core::Result<IModelObject> {
    let mut variant: VARIANT = unsafe { std::mem::zeroed() };
    unsafe {
        let inner = &mut *variant.Anonymous.Anonymous;
        inner.vt = VT_UI8;
        inner.Anonymous.ullVal = value;
    }
    unsafe { manager.CreateIntrinsicObject(ObjectIntrinsic, &variant) }
}

/// Calls the method `name` on `object` with `arguments` — `object.name(arguments...)` in `dx` —
/// and returns what it answered.
fn invoke(
    object: &IModelObject,
    name: &str,
    arguments: &[IModelObject],
) -> windows::core::Result<IModelObject> {
    let mut method = unsafe { model_key(object, name)?.GetIntrinsicValue() }?;
    // See `call_model_method`: cloned out so the clear releases the variant's own reference.
    let unknown = unsafe {
        let inner = &method.Anonymous.Anonymous;
        match inner.vt {
            VT_UNKNOWN => (*inner.Anonymous.punkVal).clone(),
            _ => None,
        }
    };
    let _ = unsafe { VariantClear(&mut method) };
    let method: IModelMethod = unknown
        .ok_or_else(|| windows::core::Error::from_hresult(E_NOINTERFACE))?
        .cast()?;
    let arguments: Vec<Option<IModelObject>> = arguments.iter().cloned().map(Some).collect();
    let mut result = None;
    if let Err(error) = unsafe { method.Call(object, &arguments, &mut result, None) } {
        // A method that fails hands back an error object saying why — "No symbols found that
        // match the specified pattern(s)" for a call pattern that names nothing — and the bare
        // `HRESULT` beside it is `E_FAIL`, which names nothing. Measured: the code alone read as
        // "Unspecified error" for a pattern `dx` explains in a sentence.
        return Err(match result.as_ref().and_then(model_error_message) {
            Some(message) => windows::core::Error::new(error.code(), message),
            None => error,
        });
    }
    result.ok_or_else(|| windows::core::Error::from_hresult(E_UNEXPECTED))
}

/// The text of a data-model error object, as `dx` prints it.
fn model_error_message(object: &IModelObject) -> Option<String> {
    if unsafe { object.GetKind() }.ok()? != ObjectError {
        return None;
    }
    let mut concept = None;
    unsafe { object.GetConcept(&IStringDisplayableConcept::IID, &mut concept, None) }.ok()?;
    let display: IStringDisplayableConcept = concept?.cast().ok()?;
    let text = unsafe { display.ToDisplayString(object, None) }.ok()?;
    let text = String::from_utf16_lossy(&text);
    (!text.is_empty()).then_some(text)
}

/// An iterator over a collection the model can iterate.
fn iterator_of(collection: &IModelObject) -> windows::core::Result<IModelIterator> {
    let mut concept = None;
    unsafe { collection.GetConcept(&IIterableConcept::IID, &mut concept, None) }?;
    let iterable: IIterableConcept = concept
        .ok_or_else(|| windows::core::Error::from_hresult(E_NOINTERFACE))?
        .cast()?;
    unsafe { iterable.GetIterator(collection) }
}

/// The next item, or `None` at the end — which the model reports as `E_BOUNDS`.
fn next_item(iterator: &IModelIterator) -> windows::core::Result<Option<IModelObject>> {
    let mut object = None;
    match unsafe { iterator.GetNext(&mut object, None, None) } {
        Ok(()) => object
            .map(Some)
            .ok_or_else(|| windows::core::Error::from_hresult(E_UNEXPECTED)),
        Err(error) if error.code() == E_BOUNDS => Ok(None),
        // A query is lazy, so this is where most of them fail — and, as from a method call, the
        // reason is in the error object rather than in the code.
        Err(error) => Err(match object.as_ref().and_then(model_error_message) {
            Some(message) => windows::core::Error::new(error.code(), message),
            None => error,
        }),
    }
}

/// An intrinsic string value.
fn model_string(object: &IModelObject) -> windows::core::Result<String> {
    let mut value = unsafe { object.GetIntrinsicValue() }?;
    let (kind, read) = unsafe {
        let inner = &value.Anonymous.Anonymous;
        let read =
            (inner.vt == VT_BSTR).then(|| String::from_utf16_lossy(&inner.Anonymous.bstrVal));
        (inner.vt, read)
    };
    let _ = unsafe { VariantClear(&mut value) };
    read.ok_or_else(|| {
        windows::core::Error::new(
            E_INVALIDARG,
            format!(
                "a data-model value of variant type {} is not a string",
                kind.0
            ),
        )
    })
}

fn key_u64(object: &IModelObject, key: &str) -> windows::core::Result<u64> {
    model_u64(&model_key(object, key)?)
}

fn key_u32(object: &IModelObject, key: &str) -> windows::core::Result<u32> {
    let value = key_u64(object, key)?;
    u32::try_from(value).map_err(|_| {
        windows::core::Error::new(
            E_INVALIDARG,
            format!("`{key}` is {value:#x}, wider than the 32 bits it names"),
        )
    })
}

fn key_string(object: &IModelObject, key: &str) -> windows::core::Result<String> {
    model_string(&model_key(object, key)?)
}

/// A position object's value.
fn model_position(object: &IModelObject) -> windows::core::Result<TtdPosition> {
    Ok(TtdPosition {
        sequence: key_u64(object, "Sequence")?,
        steps: key_u64(object, "Steps")?,
    })
}

fn key_position(object: &IModelObject, key: &str) -> windows::core::Result<TtdPosition> {
    model_position(&model_key(object, key)?)
}

/// What a call record holds for an argument or for what was returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallValue {
    /// No value, which is what a function declared to return nothing gave back.
    Nothing,
    /// An integer, a pointer or a `bool`.
    Whole(u64),
    /// A `float`'s bits or a `double`'s.
    Real(u64),
    /// Something else. For a structure it is a sentence, `Unsupported: ... size: 8, value 0x5`.
    /// The number in that is not passed on: it is one word of the structure or the address of a
    /// copy, cut to the structure's size, and for a structure passed in a vector register it is
    /// what the integer register in the same place held.
    Other,
}

impl CallValue {
    fn number(self) -> Option<u64> {
        match self {
            Self::Whole(bits) | Self::Real(bits) => Some(bits),
            Self::Nothing | Self::Other => None,
        }
    }
}

/// A variant's number, as its own type's bits.
fn variant_value(value: &VARIANT) -> CallValue {
    // SAFETY: `vt` says which of the union's fields is set, and each arm reads that one.
    unsafe {
        let inner = &value.Anonymous.Anonymous;
        let held = &inner.Anonymous;
        CallValue::Whole(match inner.vt {
            VT_I1 => u64::from(held.cVal.cast_unsigned()),
            VT_UI1 => u64::from(held.bVal),
            VT_I2 => u64::from(held.iVal.cast_unsigned()),
            VT_UI2 => u64::from(held.uiVal),
            VT_I4 => u64::from(held.lVal.cast_unsigned()),
            VT_UI4 => u64::from(held.ulVal),
            VT_I8 => held.llVal.cast_unsigned(),
            VT_UI8 => held.ullVal,
            VT_BOOL => u64::from(held.boolVal.as_bool()),
            VT_R4 => return CallValue::Real(u64::from(held.fltVal.to_bits())),
            VT_R8 => return CallValue::Real(held.dblVal.to_bits()),
            _ => return CallValue::Other,
        })
    }
}

/// Whether TTD can be asked for a value the debugger carries this way: as nothing, or as one of
/// the numbers [`variant_value`] reads.
///
/// It is not asked for an integer of 16 bytes, because that ends this process.
fn can_be_asked_for(carrier: VARENUM) -> bool {
    let numbers = [
        VT_I1, VT_UI1, VT_I2, VT_UI2, VT_I4, VT_UI4, VT_I8, VT_UI8, VT_BOOL, VT_R4, VT_R8,
    ];
    carrier == VT_VOID || numbers.contains(&carrier)
}

fn call_value(object: &IModelObject) -> windows::core::Result<CallValue> {
    let kind = unsafe { object.GetKind() }?;
    if kind == ObjectNoValue {
        return Ok(CallValue::Nothing);
    }
    if kind != ObjectIntrinsic {
        return Ok(CallValue::Other);
    }
    let mut value = unsafe { object.GetIntrinsicValue() }?;
    let read = variant_value(&value);
    let _ = unsafe { VariantClear(&mut value) };
    Ok(read)
}

/// What a function's symbols say that bears on reading its calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Declared {
    /// How many arguments it takes, when TTD cannot be asked for one of them. It then cannot be
    /// asked for any, because its list of them makes the first on being opened.
    unaskable: Option<usize>,
    /// How many of its arguments, from the first, TTD can have right: those before the first of
    /// over 8 bytes, and none in a `__vectorcall` function.
    placed: usize,
    /// It returns something of over 8 bytes.
    returns_long: bool,
}

impl Declared {
    /// What holds for a function with no types, which TTD reads as whole words.
    const NOTHING: Self = Self {
        unaskable: None,
        placed: usize::MAX,
        returns_long: false,
    };
}

/// The module that has `address` in it.
///
/// A `Location` has a copy constructor in C++, so ARM64 code passes one by the address of a copy.
/// The binding passes its two words in registers there, and the engine took the second of them,
/// `address`, for where to write its answer. On x64 and x86 the binding's call is right.
fn module_around(
    symbols: &IDebugHostSymbols,
    context: &IDebugHostContext,
    address: u64,
) -> windows::core::Result<IDebugHostModule> {
    let at = Location {
        HostDefined: 0,
        Offset: address,
    };
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        symbols.FindModuleByLocation(context, at)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        type Find = unsafe extern "system" fn(
            *mut std::ffi::c_void,
            *mut std::ffi::c_void,
            *const Location,
            *mut *mut std::ffi::c_void,
        ) -> HRESULT;
        let find: Find = std::mem::transmute(symbols.vtable().FindModuleByLocation);
        let mut module = std::ptr::null_mut();
        find(symbols.as_raw(), context.as_raw(), &at, &mut module).ok()?;
        Ok(IDebugHostModule::from_raw(module))
    }
}

/// What the symbols at `address` declare. TTD finds a function's types the same way, by address
/// and from the same debugger, so two functions at one address are the same one to both.
fn declared_at(engine: &DebugEngine, address: u64) -> windows::core::Result<Declared> {
    let (_, host) = data_model(engine)?;
    let missing = || windows::core::Error::from_hresult(E_UNEXPECTED);
    let function = unsafe {
        let module = module_around(&host.cast()?, &host.GetCurrentContext()?, address)?;
        let base = module.GetBaseLocation()?.Offset;
        let rva = address.checked_sub(base).ok_or_else(missing)?;
        let (mut symbol, mut past) = (None, 0);
        module
            .cast::<IDebugHostModule2>()?
            .FindContainingSymbolByRVA(rva, &mut symbol, &mut past)?;
        symbol.ok_or_else(missing)?.GetType()?
    };
    let count = unsafe { function.GetFunctionParameterTypeCount() }?;
    // From here it is a function with types. One of them that does not answer is taken for the
    // worst it can be, so that nothing is asked for on a guess.
    // A pointer and a structure have no carrier, and TTD answers for both.
    let carrier = |of: &IDebugHostType| {
        let (mut kind, mut carrier) = (IntrinsicVoid, 0);
        let read = unsafe { of.GetIntrinsicType(Some(&mut kind), Some(&mut carrier)) };
        read.is_ok().then_some(VARENUM(carrier))
    };
    let askable = |of: &IDebugHostType| carrier(of).is_none_or(can_be_asked_for);
    let short = |of: &IDebugHostType| unsafe { of.GetSize() }.is_ok_and(|size| size <= 8);
    let more = function.cast::<IDebugHostType2>();
    // `this` is an argument to TTD and is not one of the function type's parameters.
    let this = more
        .as_ref()
        .is_ok_and(|function| unsafe { function.GetFunctionInstancePointerType() }.is_ok());
    let this = usize::from(this);
    // With a `...` after them, ARM64 passes a `float` and a `double` in the registers for whole
    // numbers, and TTD looks for them in their own.
    let real_elsewhere = engine.instruction_set() == InstructionSet::Arm64
        && !more.is_ok_and(|function| {
            unsafe { function.GetFunctionVarArgsKind() }.is_ok_and(|kind| kind == VarArgsNone)
        });
    let real = |of: &IDebugHostType| matches!(carrier(of), Some(VT_R4 | VT_R8));
    let mut declared = Declared::NOTHING;
    for (index, place) in (0..count).zip(this..) {
        let argument = unsafe { function.GetFunctionParameterTypeAt(index) };
        if !argument.as_ref().is_ok_and(askable) {
            declared.unaskable = Some(this + count as usize);
        }
        if !argument.as_ref().is_ok_and(short)
            || real_elsewhere && argument.as_ref().is_ok_and(real)
        {
            declared.placed = declared.placed.min(place);
        }
    }
    let returns = unsafe { function.GetFunctionReturnType() };
    declared.returns_long = !returns.is_ok_and(|of| askable(&of) && short(&of));
    // `__vectorcall` is the one convention the debugger had no name for, measured on x64 and x86
    // beside `__cdecl`, `__stdcall`, `__fastcall` and a member function's own.
    if matches!(
        engine.instruction_set(),
        InstructionSet::X86 | InstructionSet::Amd64
    ) && unsafe { function.GetFunctionCallingConvention() }
        .is_ok_and(|convention| convention == CallingConventionUnknown)
    {
        declared.placed = 0;
    }
    Ok(declared)
}

/// The arguments that are where TTD took them from — see [`TtdCall::parameters`]. At most the
/// first `placed` can be, and none is that comes after one with no number.
fn arguments(values: Vec<CallValue>, placed: usize) -> Vec<Option<u64>> {
    let mut known = true;
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            known &= index < placed && value.number().is_some();
            value.number().filter(|_| known)
        })
        .collect()
}

/// [`TtdCall::end`], for what the record holds. A return that TTD did not find is at its own
/// marker for "after the end", `FFFFFFFFFFFFFFFE:FFFFFFFFFFFFFFFE`, which is no position.
fn return_position(end: TtdPosition) -> Option<TtdPosition> {
    (end.sequence != u64::MAX - 1).then_some(end)
}

/// [`TtdCall::return_value`] and [`TtdCall::return_unread`], for what the record holds.
fn returned(
    value: CallValue,
    end: Option<TtdPosition>,
    set: InstructionSet,
) -> (Option<u64>, bool) {
    match value {
        // TTD gives 0 for a return it did not find.
        _ if end.is_none() => (None, false),
        CallValue::Nothing => (None, false),
        // It comes back on the x87 stack, and TTD gives 0 for it.
        CallValue::Real(_) if set == InstructionSet::X86 => (None, true),
        CallValue::Whole(bits) | CallValue::Real(bits) => (Some(bits), false),
        CallValue::Other => (None, true),
    }
}

fn read_call(
    object: &IModelObject,
    function_address: u64,
    declared: Declared,
    set: InstructionSet,
) -> windows::core::Result<TtdCall> {
    let end = return_position(key_position(object, "TimeEnd")?);
    let value = if declared.returns_long {
        CallValue::Other
    } else {
        raw_return_value(object)?
    };
    let parameters = match declared.unaskable {
        Some(count) => vec![None; count],
        None => {
            let list = iterator_of(&model_key(object, "RawParameters")?)?;
            let mut values = Vec::new();
            while let Some(argument) = next_item(&list)? {
                values.push(call_value(&argument)?);
            }
            // The address to write such a value to can come before the first of them.
            let shifted = value == CallValue::Other;
            arguments(values, if shifted { 0 } else { declared.placed })
        }
    };
    let (return_value, return_unread) = returned(value, end, set);
    Ok(TtdCall {
        function: key_string(object, "Function")?,
        function_address,
        return_address: key_u64(object, "ReturnAddress")?,
        return_value,
        return_unread,
        parameters,
        thread_id: key_u32(object, "ThreadId")?,
        unique_thread_id: key_u32(object, "UniqueThreadId")?,
        start: key_position(object, "TimeStart")?,
        end,
    })
}

/// An access's `Value` cut to its `Size`.
///
/// Measured: the model's integer is eight bytes whatever the access was, and the bytes past the
/// access are not zero — a four-byte stack read came back `0x1253a54800000046`, its own value
/// being `0x46`. Read uncut, a caller comparing values would see two equal reads differ.
fn access_value(value: u64, size: u64) -> u64 {
    match size {
        0 => 0,
        1..=7 => value & ((1u64 << (size * 8)) - 1),
        _ => value,
    }
}

/// A call's `RawReturnValue`, which a record without the key has nothing for.
fn raw_return_value(object: &IModelObject) -> windows::core::Result<CallValue> {
    model_key(object, "RawReturnValue").map_or(Ok(CallValue::Nothing), |value| call_value(&value))
}

fn read_access(object: &IModelObject) -> windows::core::Result<TtdMemoryAccess> {
    let size = key_u64(object, "Size")?;
    Ok(TtdMemoryAccess {
        kind: TtdAccessKind::from_model(&key_string(object, "AccessType")?),
        address: key_u64(object, "Address")?,
        size,
        value: access_value(key_u64(object, "Value")?, size),
        instruction: key_u64(object, "IP")?,
        thread_id: key_u32(object, "ThreadId")?,
        unique_thread_id: key_u32(object, "UniqueThreadId")?,
        start: key_position(object, "TimeStart")?,
        end: key_position(object, "TimeEnd")?,
    })
}

/// An access from `MemoryForPositionRange`, whose records name one `Position` where `Memory`'s
/// name a `TimeStart`/`TimeEnd` pair (measured). Both ends are that position.
fn read_access_at(object: &IModelObject) -> windows::core::Result<TtdMemoryAccess> {
    let size = key_u64(object, "Size")?;
    let position = key_position(object, "Position")?;
    Ok(TtdMemoryAccess {
        kind: TtdAccessKind::from_model(&key_string(object, "AccessType")?),
        address: key_u64(object, "Address")?,
        size,
        value: access_value(key_u64(object, "Value")?, size),
        instruction: key_u64(object, "IP")?,
        thread_id: key_u32(object, "ThreadId")?,
        unique_thread_id: key_u32(object, "UniqueThreadId")?,
        start: position,
        end: position,
    })
}

fn read_module(object: &IModelObject) -> windows::core::Result<TtdModule> {
    let module = model_key(object, "Module")?;
    Ok(TtdModule {
        name: key_string(&module, "Name")?,
        base: key_u64(&module, "Address")?,
        size: key_u64(&module, "Size")?,
        checksum: key_u64(&module, "Checksum")?,
        timestamp: key_u64(&module, "Timestamp")?,
    })
}

fn read_thread(object: &IModelObject) -> windows::core::Result<TtdThread> {
    Ok(TtdThread {
        unique_id: key_u32(object, "UniqueId")?,
        id: key_u32(object, "Id")?,
    })
}

fn read_event(object: &IModelObject) -> windows::core::Result<TtdEvent> {
    let kind = match key_string(object, "Type")?.as_str() {
        "ModuleLoaded" => TtdEventKind::ModuleLoaded(read_module(object)?),
        "ModuleUnloaded" => TtdEventKind::ModuleUnloaded(read_module(object)?),
        "ThreadCreated" => TtdEventKind::ThreadCreated(read_thread(&model_key(object, "Thread")?)?),
        "ThreadTerminated" => {
            TtdEventKind::ThreadTerminated(read_thread(&model_key(object, "Thread")?)?)
        }
        "Exception" => TtdEventKind::Exception,
        other => TtdEventKind::Other(other.to_string()),
    };
    Ok(TtdEvent {
        position: key_position(object, "Position")?,
        kind,
    })
}

fn read_thread_span(object: &IModelObject) -> windows::core::Result<TtdThreadSpan> {
    let span = |key: &str| -> windows::core::Result<(TtdPosition, TtdPosition)> {
        let range = model_key(object, key)?;
        Ok((
            key_position(&range, "MinPosition")?,
            key_position(&range, "MaxPosition")?,
        ))
    };
    Ok(TtdThreadSpan {
        thread: read_thread(object)?,
        lifetime: span("Lifetime")?,
        active: span("ActiveTime")?,
    })
}

/// Where the accesses the model's previous-access search does not see from `here` begin: the
/// step before it, or the whole previous sequence from a sequence's first step, since a step
/// count cannot be taken back across one. `None` at the very start of the recording.
fn unseen_from(here: TtdPosition) -> Option<TtdPosition> {
    match (here.sequence, here.steps) {
        (0, 0) => None,
        (sequence, 0) => Some(TtdPosition {
            sequence: sequence - 1,
            steps: 0,
        }),
        (sequence, steps) => Some(TtdPosition {
            sequence,
            steps: steps - 1,
        }),
    }
}

/// The last access before `here`, from what the model's search back from there `found`.
///
/// That is the last one if it is before `here` at all. If it is not, `last_in` is asked for the
/// last in one stretch `[from, to)` after another, going back from `unread` — what lies between
/// that and `here` has been read by then. Each stretch has twice as many sequences as the one
/// after it: a list from the start of the recording could be of every access there was to a stack
/// slot.
fn last_before<E>(
    found: Option<TtdAccessAt>,
    here: TtdPosition,
    unread: TtdPosition,
    mut last_in: impl FnMut(TtdPosition, TtdPosition) -> Result<Option<TtdAccessAt>, E>,
) -> Result<Option<TtdAccessAt>, E> {
    if found.as_ref().is_none_or(|found| found.position < here) {
        return Ok(found);
    }
    let (mut to, mut sequences) = (unread, 1u64);
    while (to.sequence, to.steps) != (0, 0) {
        let from = TtdPosition {
            sequence: to.sequence.saturating_sub(sequences),
            steps: 0,
        };
        if let Some(last) = last_in(from, to)? {
            return Ok(Some(last));
        }
        (to, sequences) = (from, sequences.saturating_mul(2));
    }
    Ok(None)
}

/// Whether the thread with the system id `id` that is at `position` ran nothing before it.
///
/// By that thread's life as well as its id, which the system can give to a new thread once the
/// one that had it has ended.
fn ran_nothing_before(threads: &[TtdThreadSpan], id: u32, position: TtdPosition) -> bool {
    threads
        .iter()
        .any(|span| span.thread.id == id && (span.lifetime.0..=span.active.0).contains(&position))
}

/// Whether a search's answer is its "nothing found": measured, `PrevMemoryAccess` answers an
/// object with no value rather than failing. A synthetic object without the field every hit
/// carries is treated the same way, because that is what an empty answer looks like once the
/// model wraps it; anything else that lacks the field is an error, not an absence.
fn found_nothing(object: &IModelObject, field: &str) -> windows::core::Result<bool> {
    let kind = unsafe { object.GetKind() }?;
    if kind == ObjectNoValue {
        return Ok(true);
    }
    if kind == ObjectSynthetic && model_key(object, field).is_err() {
        return Ok(true);
    }
    Ok(false)
}

/// Every address, for a query of what an instruction did wherever that was.
const EVERYWHERE: std::ops::Range<u64> = 0..u64::MAX;

/// How many steps around a call's start are looked at. Before it is the call instruction, which is
/// the last one before unless the call went by way of a jump, as through an import thunk or the
/// check of a guarded call. From it on is the first that tells where the stack pointer is.
const NEAR: u64 = 32;

/// A run of the function that Windows takes a thread out of calls with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unwind {
    start: TtdPosition,
    /// The frame it goes to, an address on the stack: the return addresses of the calls it leaves
    /// are below that, and the others are not. It is 0 where it leaves all of them.
    frame: u64,
}

/// The function of [`Unwind`], which the handler of an exception calls, and on x64 `longjmp` too.
/// `None` where [`EndCheck`] cannot use it: ARM64 has the return address in a register.
fn unwinder(set: InstructionSet) -> Option<&'static str> {
    match set {
        InstructionSet::Amd64 => Some("ntdll!RtlUnwindEx"),
        InstructionSet::X86 => Some("ntdll!RtlUnwind"),
        InstructionSet::Arm64 | InstructionSet::Other(_) => None,
    }
}

/// `steps` before `position`, or the first step of its sequence: how many the one before that had
/// is not known.
fn back(position: TtdPosition, steps: u64) -> TtdPosition {
    TtdPosition {
        sequence: position.sequence,
        steps: position.steps.saturating_sub(steps),
    }
}

/// An x86 or x64 instruction of `size` bytes from after its prefixes on, by its bytes with the first
/// one lowest. Before that is its REX prefix, or 0 where it has none.
fn past_prefixes(mut bytes: u64, mut size: u64) -> (u8, [u8; 8]) {
    let mut rex = 0;
    // One byte is no prefix: on x86, those of a REX prefix are instructions of their own.
    while size > 1 {
        match bytes as u8 {
            prefix @ 0x40..=0x4f => rex = prefix,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf2 | 0xf3 => {}
            _ => break,
        }
        (bytes, size) = (bytes >> 8, size - 1);
    }
    (rex, bytes.to_le_bytes())
}

/// Whether an x86 or x64 instruction is a return to what called, `ret` or `ret n`.
fn is_return(bytes: u64, size: u64) -> bool {
    matches!(past_prefixes(bytes, size).1[0], 0xc2 | 0xc3)
}

/// What an instruction does with the stack pointer.
#[derive(Debug, PartialEq, Eq)]
enum StackUse {
    /// It writes right below it, as a `push` or a `call` does.
    Puts,
    /// It reads where it is, as a `pop` or a return does.
    Takes,
    /// It moves it down by this, or up by what this is short of 2 to the 64th.
    Moves(u64),
    /// It sets it to something that the instruction does not say.
    Sets,
    /// None of these.
    Other,
}

/// That of an x86 or x64 instruction of `size` bytes, for what a function starts with.
fn stack_use(bytes: u64, size: u64) -> StackUse {
    let (rex, bytes) = past_prefixes(bytes, size);
    let moves = |by: i64| StackUse::Moves(by as u64);
    match bytes {
        [0x50..=0x57 | 0x68 | 0x6a | 0x9c | 0xc8 | 0xe8, ..] => StackUse::Puts,
        // The second byte says which of several it is: 2 is a `call` and 6 is a `push`.
        [0xff, which, ..] if matches!(which >> 3 & 7, 2 | 6) => StackUse::Puts,
        [0x58..=0x5f | 0xc2 | 0xc3, ..] => StackUse::Takes,
        // In what comes next, one bit of the prefix makes a register r12 that is the stack pointer
        // without it.
        [0x29 | 0x81 | 0x83 | 0x89, ..] if rex & 1 != 0 => StackUse::Other,
        [0x2b | 0x8b | 0x8d, ..] if rex & 4 != 0 => StackUse::Other,
        [0x83, 0xec, by, ..] => moves(i64::from(by as i8)),
        [0x83, 0xc4, by, ..] => moves(-i64::from(by as i8)),
        [0x81, 0xec, a, b, c, d, ..] => moves(i64::from(i32::from_le_bytes([a, b, c, d]))),
        [0x81, 0xc4, a, b, c, d, ..] => moves(-i64::from(i32::from_le_bytes([a, b, c, d]))),
        // `and` with a number, `xchg` and `leave`; and `sub`, `mov` and `lea` with a register.
        [0x81 | 0x83, 0xe4, ..] | [0x94 | 0xc9, ..] => StackUse::Sets,
        [0x29 | 0x89, which, ..] if which & 0xc7 == 0xc4 => StackUse::Sets,
        [0x2b | 0x8b | 0x8d, which, ..] if which >> 3 & 7 == 4 => StackUse::Sets,
        _ => StackUse::Other,
    }
}

/// Finds the calls that TTD has ending where they did not.
///
/// **TTD takes a thread's next arrival at a call's return address for the call's return**, unless
/// the stack pointer is then below where it was when the call was made. Read from TTDAnalyze.dll
/// 1.11.617.0, and measured with it. A call that an exception left never returns. So what it is
/// given is the return of a later call from the same place, or of an earlier one that was made from
/// there further up the stack. Or nothing returned, and a `catch` block or a loop went on from the
/// instruction after the call.
///
/// Only the ends in doubt are looked at: that of a call during which the unwinder ran, and the one
/// that two calls of one function share. **A call returned there if the return went by the call's own
/// return address**: if that is where it read the address from, and no later call had put one there.
/// Where that cannot be told, the call keeps the end.
///
/// The last call instruction to run before a call starts need not be its own. A function can end in
/// a jump to another, and may have called from the same place by then.
struct EndCheck<Q> {
    /// By unique thread id, in position order, and as late as the last end.
    unwinds: HashMap<u32, Vec<Unwind>>,
    /// What the recording has of accesses to some addresses in some stretch of it, of the kinds
    /// that TTD's letters for them name.
    accesses: Q,
}

impl<E, Q> EndCheck<Q>
where
    Q: FnMut(
        std::ops::Range<u64>,
        std::ops::Range<TtdPosition>,
        &str,
    ) -> Result<Vec<TtdMemoryAccess>, E>,
{
    /// Takes the end, and what it returned, from each of `records` that did not end there.
    ///
    /// Where a query fails, `records` is cut before the first call that it was for.
    fn take_back(&mut self, records: &mut Vec<TtdCall>) -> Result<(), E> {
        for calls in self.in_doubt(records) {
            let asked: Vec<&TtdCall> = calls.iter().map(|&index| &records[index]).collect();
            let left = match self.left(&asked) {
                Ok(left) => left,
                Err(error) => {
                    records.truncate(calls[0]);
                    return Err(error);
                }
            };
            for (index, _) in calls.into_iter().zip(left).filter(|(_, left)| *left) {
                let call = &mut records[index];
                (call.end, call.return_value, call.return_unread) = (None, None, false);
            }
        }
        Ok(())
    }

    /// The calls whose end is in doubt, those that share one together. Both the calls of a group
    /// and the groups are in the order they started.
    fn in_doubt(&self, records: &[TtdCall]) -> Vec<Vec<usize>> {
        let mut ended: Vec<usize> = (0..records.len())
            .filter(|&index| records[index].end.is_some())
            .collect();
        ended.sort_by_key(|&index| records[index].end);
        let mut groups: Vec<Vec<usize>> = ended
            .chunk_by(|&a, &b| records[a].end == records[b].end)
            .filter(|calls| {
                let calls = || calls.iter().map(|&index| &records[index]);
                one_function_twice(calls()) || calls().any(|call| !self.during(call).is_empty())
            })
            .map(<[usize]>::to_vec)
            .collect();
        groups.sort_by_key(|calls| calls[0]);
        groups
    }

    /// The unwinds of `call`'s thread from its start to where TTD has it end.
    fn during(&self, call: &TtdCall) -> &[Unwind] {
        let unwinds = self.unwinds.get(&call.unique_thread_id);
        let unwinds = unwinds.map_or(&[][..], Vec::as_slice);
        let from = unwinds.partition_point(|unwind| unwind.start <= call.start);
        let to = unwinds.partition_point(|unwind| Some(unwind.start) < call.end);
        unwinds.get(from..to).unwrap_or_default()
    }

    /// Which of `calls` the thread left without returning from. They share one end.
    fn left(&mut self, calls: &[&TtdCall]) -> Result<Vec<bool>, E> {
        let none = vec![false; calls.len()];
        // What ran before the first step of a sequence is not known.
        let Some(end) = calls[0].end.filter(|end| end.steps > 0) else {
            return Ok(none);
        };
        // A query takes as long whatever it is for, 6 to 40 ms as measured. This takes one for each
        // call, and the rest takes more.
        if !one_function_twice(calls.iter().copied()) && self.no_unwind_left(calls)? {
            return Ok(none);
        }
        let arrival = (self.accesses)(EVERYWHERE, back(end, 1)..end, "re")?;
        let returned = arrival
            .iter()
            .any(|step| step.kind == TtdAccessKind::Execute && is_return(step.value, step.size));
        let read = arrival.iter().find(|step| step.kind == TtdAccessKind::Read);
        let Some(slot) = read.filter(|_| returned).map(|read| read.address) else {
            return Ok(vec![true; calls.len()]);
        };
        let put = self.last_write(slot, calls, end)?;
        // A call instruction ends at the address that it puts there. Where something else put it, the
        // function moved its return address, and whose that is cannot be told.
        let place = calls[0].return_address;
        if let Some(put) = &put
            && !(1..=15).contains(&place.wrapping_sub(put.instruction))
        {
            return Ok(none);
        }
        let put = put.map(|put| put.start);
        let mut left = Vec::new();
        for call in calls {
            left.push(Some(call.start) < put || self.slot(call)?.is_some_and(|own| own != slot));
        }
        Ok(left)
    }

    /// Whether each of `calls` is further up the stack than any unwind during it went.
    fn no_unwind_left(&mut self, calls: &[&TtdCall]) -> Result<bool, E> {
        for call in calls {
            if self.during(call).is_empty() {
                continue;
            }
            let Some(slot) = self.slot(call)? else {
                return Ok(false);
            };
            let stays = |unwind: &Unwind| (1..=slot).contains(&unwind.frame);
            if !self.during(call).iter().all(stays) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The last write to `slot` before `end`, if that is not from long before `calls`.
    fn last_write(
        &mut self,
        slot: u64,
        calls: &[&TtdCall],
        end: TtdPosition,
    ) -> Result<Option<TtdMemoryAccess>, E> {
        // A stack is written to all the time, so this goes back over the calls a few at a time.
        let (mut to, mut before, mut further) = (end, calls.len(), 1);
        while before > 0 {
            before = before.saturating_sub(further);
            let from = back(calls[before].start, NEAR);
            if from < to {
                let written = (self.accesses)(slot..slot.saturating_add(1), from..to, "w")?;
                if let Some(last) = written.into_iter().next_back() {
                    return Ok(Some(last));
                }
                to = from;
            }
            further *= 2;
        }
        Ok(None)
    }

    /// Where `call`'s return address was, by the first of its instructions that tells. Measured on
    /// 4,846 calls of what Microsoft's compiler and GCC made: in 4,769 that was where the call
    /// instruction had put it, and in the others none of them told.
    fn slot(&mut self, call: &TtdCall) -> Result<Option<u64>, E> {
        let to = TtdPosition {
            steps: call.start.steps.saturating_add(NEAR),
            ..call.start
        };
        let first = (self.accesses)(EVERYWHERE, call.start..to, "rwe")?;
        let mut down = 0u64;
        for run in first.iter().filter(|it| it.kind == TtdAccessKind::Execute) {
            let at = |kind| {
                first
                    .iter()
                    .find(|it| it.kind == kind && it.start == run.start)
            };
            let found = match stack_use(run.value, run.size) {
                StackUse::Puts => {
                    at(TtdAccessKind::Write).map(|put| put.address.wrapping_add(put.size))
                }
                StackUse::Takes => at(TtdAccessKind::Read).map(|taken| taken.address),
                StackUse::Moves(by) => {
                    down = down.wrapping_add(by);
                    continue;
                }
                // As the 32-bit `main` of GCC does, to align it.
                StackUse::Sets => None,
                StackUse::Other => continue,
            };
            return Ok(found.map(|found| found.wrapping_add(down)));
        }
        Ok(None)
    }
}

/// Whether two of `calls` are of the same function.
fn one_function_twice<'a>(mut calls: impl Iterator<Item = &'a TtdCall>) -> bool {
    let mut functions = HashSet::new();
    calls.any(|call| !functions.insert(call.function_address))
}

impl DebugEngine {
    /// Refuses anything that is not a replay, with the error that says so.
    fn require_replay(&self) -> Result<TtdPosition, DbgEngError> {
        self.refuse_without_a_debuggee()?;
        self.ttd_position()?.ok_or(DbgEngError::NotAReplay)
    }

    /// One of this module's three literal roots, typed.
    fn ttd_root(&self, root: &'static str) -> windows::core::Result<IModelObject> {
        self.evaluate_model(root)
    }

    /// Runs a listing query under a bound: `query` produces the collection, the walk keeps the
    /// first `limit` records, has `settle` go over them, and counts the rest.
    ///
    /// **Bounded by the walk alone**, which checks the clock and the host's request before each
    /// item, the move `read_memory_bounded` makes between chunks. So a query outlives its bound by
    /// the call it is in when that runs out. The longest is the first `GetNext`, which is where the
    /// model runs the query.
    ///
    /// **No break is let through to TTD**, because none was seen to stop it and one can end the
    /// process. Measured 2027-01-01 on TTD 1.11.617.0: a search for memory accesses took 2.0 s to
    /// its first item with breaks from 30 ms on, and 2.0 s with none, and a longer one 5.1 s and
    /// 5.6 s. And where TTD looks for the functions a pattern names, a break became an exception
    /// that nothing caught.
    fn ttd_listing<T>(
        &self,
        what: &'static str,
        timeout_ms: u32,
        limit: usize,
        query: impl FnOnce(&Self) -> windows::core::Result<IModelObject>,
        read: impl Fn(&IModelObject) -> windows::core::Result<T>,
        settle: impl FnOnce(&mut Vec<T>, &mut dyn FnMut() -> bool) -> windows::core::Result<Walked>,
    ) -> Result<TtdListing<T>, DbgEngError> {
        self.require_replay()?;
        let operation = self.begin_operation();
        let _held = self.hold_breaks();
        let bound = Duration::from_millis(u64::from(timeout_ms));
        let started = Instant::now();
        let mut past_deadline = false;
        let (records, total, walked) = match query(self).and_then(|c| iterator_of(&c)) {
            Ok(iterator) => collect_listing(
                || next_item(&iterator),
                &read,
                limit,
                || {
                    past_deadline = timeout_ms > 0 && started.elapsed() >= bound;
                    past_deadline || operation.break_requested()
                },
                settle,
            ),
            Err(error) => (Vec::new(), 0, Err(error)),
        };
        let cut_short = operation.cut_short_by(past_deadline, timeout_ms);
        match walked {
            // The count is exact, whatever raced the end of it.
            Ok(Walked::Exhausted) => Ok(TtdListing {
                records,
                total,
                complete: true,
                cut_short: None,
            }),
            Ok(Walked::Stopped) => Ok(TtdListing {
                records,
                total,
                complete: false,
                cut_short,
            }),
            Err(source) => Err(DbgEngError::Context {
                operation: what.into(),
                source,
            }),
        }
    }

    /// Every call to the functions `patterns` name, across the whole recording:
    /// `@$cursession.TTD.Calls(patterns...)`.
    ///
    /// A pattern is `module!name` and may carry wildcards (`kernelbase!Virtual*`). Several
    /// patterns are one query whose calls come back in one position order. `limit` caps the
    /// records kept, not the count — see [`TtdListing`] — and `timeout_ms` of 0 means unbounded.
    ///
    /// A pattern with a `;` or a line break in it is refused before TTD is asked, because TTD can
    /// run what follows a `;` as a debugger command.
    ///
    /// What a call was passed and returned is TTD's account of it, less what is not so: see
    /// [`TtdCall`]. TTD is not asked for an integer of 16 bytes, because that ends the process.
    ///
    /// **A call that an exception or a `longjmp` left has no end, and returned nothing**, on x64
    /// and x86. TTD ends a call where its thread next comes to the return address, and so gives one
    /// of those the return of another call from the same place. This goes over the calls that share
    /// an end with another of the same function, and those during which Windows' own unwinder ran
    /// (`RtlUnwindEx`, or `RtlUnwind` on x86), and takes back the ends that are not the call's.
    /// Measured 2027-01-01 with the same dbgeng and TTD as the rest;
    /// `examples/ttd_ends_probe.rs` is the record.
    ///
    /// * **It takes time where a program throws a lot**: a query for each call that was still there
    ///   afterwards, and about three for each that was not. One took 6 to 40 ms. `timeout_ms` covers
    ///   those. Where it runs out, the listing ends before the first call that was still to be looked
    ///   at.
    /// * **A call that was left in another way can keep the end TTD gave it**, such as by a switch of
    ///   fibers, or on x86 by a `longjmp` with no handler on its way. It loses that only where the
    ///   call that did return there is listed as well, and is of the same function.
    /// * **So can one where the recording does not show whose return that was**: at the first step of
    ///   a sequence, by a return address that was moved, or where the first steps of a function do
    ///   not tell where its own is.
    /// * On ARM64, each call has the end that TTD gives it.
    ///
    /// **Listing a call of a 32-bit program can end this process**, when the function takes long
    /// structures by value.
    pub fn ttd_calls(
        &self,
        patterns: &[&str],
        limit: usize,
        timeout_ms: u32,
    ) -> Result<TtdListing<TtdCall>, DbgEngError> {
        if patterns.is_empty() {
            return Err(DbgEngError::InvalidTtdQuery(
                "a call query needs at least one function pattern".into(),
            ));
        }
        for pattern in patterns {
            refuse_a_second_command(pattern)?;
        }
        let set = self.instruction_set();
        let unwinder = unwinder(set);
        let declared = RefCell::new(HashMap::new());
        self.ttd_listing(
            "querying TTD calls",
            timeout_ms,
            limit,
            |engine| {
                // TTD goes over the recording for a query, and keeps what it found for each
                // function. Asked for the unwinder's runs with the rest, it finds both at once.
                if let Some(unwinder) = unwinder {
                    let _ = engine.calls_of(&[patterns, &[unwinder]].concat());
                }
                engine.calls_of(patterns)
            },
            |call| {
                let function = key_u64(call, "FunctionAddress")?;
                // A function the debugger has no type for is one TTD has none for either.
                let declared = *declared
                    .borrow_mut()
                    .entry(function)
                    .or_insert_with(|| declared_at(self, function).unwrap_or(Declared::NOTHING));
                read_call(call, function, declared, set)
            },
            |calls, stop| match unwinder {
                Some(unwinder) => self.take_back_ends(unwinder, calls, stop),
                None => Ok(Walked::Exhausted),
            },
        )
    }

    /// `@$cursession.TTD.Calls(patterns...)`.
    fn calls_of(&self, patterns: &[&str]) -> windows::core::Result<IModelObject> {
        let manager = model_manager(self)?;
        let arguments = patterns
            .iter()
            .map(|pattern| string_argument(&manager, pattern))
            .collect::<windows::core::Result<Vec<_>>>()?;
        invoke(&self.ttd_root("@$cursession.TTD")?, "Calls", &arguments)
    }

    /// Has [`EndCheck`] go over `calls`, until `stop` says to.
    ///
    /// The unwinder's runs are read whatever that says. TTD has them by now, reading one takes
    /// 17 us as measured, and only with them is it known which of the calls are in no doubt.
    fn take_back_ends(
        &self,
        unwinder: &str,
        calls: &mut Vec<TtdCall>,
        stop: &mut dyn FnMut() -> bool,
    ) -> windows::core::Result<Walked> {
        let Some(last) = calls.iter().filter_map(|call| call.end).max() else {
            return Ok(Walked::Exhausted);
        };
        let runs = self.calls_of(&[unwinder]).map_err(|error| {
            windows::core::Error::new(error.code(), format!("{unwinder}: {}", error.message()))
        })?;
        let runs = iterator_of(&runs)?;
        let mut unwinds: HashMap<u32, Vec<Unwind>> = HashMap::new();
        while let Some(run) = next_item(&runs)? {
            let start = key_position(&run, "TimeStart")?;
            if start > last {
                break;
            }
            let arguments = iterator_of(&model_key(&run, "RawParameters")?)?;
            let frame = next_item(&arguments)?.map(|value| call_value(&value));
            let frame = frame.transpose()?.and_then(CallValue::number).unwrap_or(0);
            let thread = unwinds.entry(key_u32(&run, "UniqueThreadId")?);
            thread.or_default().push(Unwind { start, frame });
        }
        let mut check = EndCheck {
            unwinds,
            accesses: |addresses, positions: std::ops::Range<TtdPosition>, kinds: &str| match self
                .accesses_in(addresses, positions, kinds, &mut *stop)
            {
                Ok((found, Walked::Exhausted)) => Ok(found),
                Ok((_, Walked::Stopped)) => Err(None),
                Err(error) => Err(Some(error)),
            },
        };
        match check.take_back(calls) {
            Ok(()) => Ok(Walked::Exhausted),
            Err(None) => Ok(Walked::Stopped),
            Err(Some(error)) => Err(error),
        }
    }

    /// Every access of the kinds `access` names to `[start, end)`, across the whole recording:
    /// `@$cursession.TTD.Memory(start, end, mask)`.
    pub fn ttd_memory(
        &self,
        start: u64,
        end: u64,
        access: TtdAccessMask,
        limit: usize,
        timeout_ms: u32,
    ) -> Result<TtdListing<TtdMemoryAccess>, DbgEngError> {
        if end <= start {
            return Err(DbgEngError::InvalidTtdQuery(format!(
                "the range [{start:#x}, {end:#x}) is empty"
            )));
        }
        let letters = access.letters();
        self.ttd_listing(
            "querying TTD memory accesses",
            timeout_ms,
            limit,
            |engine| {
                let manager = model_manager(engine)?;
                let arguments = [
                    u64_argument(&manager, start)?,
                    u64_argument(&manager, end)?,
                    string_argument(&manager, &letters)?,
                ];
                invoke(&engine.ttd_root("@$cursession.TTD")?, "Memory", &arguments)
            },
            read_access,
            as_read,
        )
    }

    /// The recording's timeline — modules loaded and unloaded, threads created and ended,
    /// exceptions: `@$curprocess.TTD.Events`.
    pub fn ttd_events(
        &self,
        limit: usize,
        timeout_ms: u32,
    ) -> Result<TtdListing<TtdEvent>, DbgEngError> {
        self.ttd_listing(
            "listing TTD events",
            timeout_ms,
            limit,
            |engine| model_key(&engine.ttd_root("@$curprocess.TTD")?, "Events"),
            read_event,
            as_read,
        )
    }

    /// The memory accesses the instruction at `position` made, of the kinds `access` names:
    /// `@$cursession.TTD.MemoryForPositionRange(0, max, mask, position, position + 1)`.
    ///
    /// This is how a caller learns what a load read or a store wrote **without computing an
    /// effective address**: TTD recorded the access, so the answer is the same on every
    /// architecture and for every addressing form — a pre-indexed `ldr`, a `movs`, a `push` of
    /// memory. Measured: the range has to be one step wide; a range whose two ends are the same
    /// position answers nothing. An instruction that touches no memory answers an empty list.
    ///
    /// So do a few that touch it, one that wrote nothing can have a write listed, and the value of
    /// a write is not always what it wrote: see [`Self::ttd_accesses_in`].
    pub fn ttd_accesses_at(
        &self,
        position: TtdPosition,
        access: TtdAccessMask,
    ) -> Result<Vec<TtdMemoryAccess>, DbgEngError> {
        let after = TtdPosition {
            sequence: position.sequence,
            steps: position.steps.checked_add(1).ok_or_else(|| {
                DbgEngError::InvalidTtdQuery(format!("{position} is the last position there is"))
            })?,
        };
        self.ttd_accesses_in(0..u64::MAX, position, after, access)
    }

    /// Every memory access of the kinds `access` names that overlaps `addresses` and was made in
    /// `[from, to)`, on any thread:
    /// `@$cursession.TTD.MemoryForPositionRange(start, end, mask, from, to)`, in position order.
    ///
    /// Over every address and with the execute kind this is the list of instructions that ran in
    /// the window, each with its address and thread — which is what lets a caller find the writer
    /// of a register TTD's register search will not name (the vector registers, measured on
    /// ARM64) by decoding the instructions that ran before a position. Keep the window short when
    /// the address range is wide: it is unbounded in what it returns.
    ///
    /// **A write's [`TtdMemoryAccess::value`] is now and then the one it replaced**: for 175 of
    /// 42,873 writes that changed the memory they were made to, which was read before and after
    /// each. [`Self::ttd_memory`] gave what was written for all 175. So a caller that needs it asks
    /// there, or reads the memory at the next position.
    ///
    /// **And what is listed is not always what was done**, as measured on x64 on 2026-12-30, and on
    /// ARM64 with TTD 1.11.610.0 the day after:
    ///
    /// * an ARM64 exclusive store that failed is listed as a write, of what was there already. The
    ///   status register it leaves tells, unless that is `wzr`: by it, 44 of the 156 in one
    ///   recording had not stored;
    /// * some stores are not listed. Of 39 kinds tried on x64 these were `maskmovdqu`,
    ///   `vmaskmovdqu`, `maskmovq` and `movdir64b`, and on ARM64 `dc zva`, `stnp`, `sttr` and an
    ///   `st1`, `st2` or `st4` whose registers run on from `v31` to `v0`;
    /// * nor are some loads on ARM64: `ldnp`, `ldpsw`, `ldtr`, `ld1r` to `ld4r`, and an `ld1`,
    ///   `ld2` or `ld4` whose registers run on like that.
    pub fn ttd_accesses_in(
        &self,
        addresses: std::ops::Range<u64>,
        from: TtdPosition,
        to: TtdPosition,
        access: TtdAccessMask,
    ) -> Result<Vec<TtdMemoryAccess>, DbgEngError> {
        self.require_replay()?;
        if to <= from {
            return Err(DbgEngError::InvalidTtdQuery(format!(
                "the position range [{from}, {to}) is empty"
            )));
        }
        self.accesses_in(addresses, from..to, &access.letters(), || false)
            .map(|(accesses, _)| accesses)
            .map_err(|source| DbgEngError::Context {
                operation: format!("reading the memory accesses in [{from}, {to})"),
                source,
            })
    }

    /// [`Self::ttd_accesses_in`] for ranges that are known not to be empty, until `stop` says to
    /// stop. `kinds` is a mask in TTD's letters.
    fn accesses_in(
        &self,
        addresses: std::ops::Range<u64>,
        positions: std::ops::Range<TtdPosition>,
        kinds: &str,
        stop: impl FnMut() -> bool,
    ) -> windows::core::Result<(Vec<TtdMemoryAccess>, Walked)> {
        let manager = model_manager(self)?;
        let arguments = [
            u64_argument(&manager, addresses.start)?,
            u64_argument(&manager, addresses.end)?,
            string_argument(&manager, kinds)?,
            string_argument(&manager, &positions.start.to_string())?,
            string_argument(&manager, &positions.end.to_string())?,
        ];
        let accesses = invoke(
            &self.ttd_root("@$cursession.TTD")?,
            "MemoryForPositionRange",
            &arguments,
        )?;
        let iterator = iterator_of(&accesses)?;
        let (accesses, _, walked) = collect_listing(
            || next_item(&iterator),
            read_access_at,
            usize::MAX,
            stop,
            as_read,
        );
        Ok((accesses, walked?))
    }

    /// The threads the recording holds, with when each existed and ran:
    /// `@$curprocess.TTD.Threads`.
    pub fn ttd_threads(&self) -> Result<Vec<TtdThreadSpan>, DbgEngError> {
        self.require_replay()?;
        let read = || -> windows::core::Result<Vec<TtdThreadSpan>> {
            let threads = model_key(&self.ttd_root("@$curprocess.TTD")?, "Threads")?;
            let iterator = iterator_of(&threads)?;
            let mut spans = Vec::new();
            while let Some(thread) = next_item(&iterator)? {
                spans.push(read_thread_span(&thread)?);
            }
            Ok(spans)
        };
        read().map_err(|source| DbgEngError::Context {
            operation: "listing TTD threads".into(),
            source,
        })
    }

    /// The recording's first and last positions: `@$curprocess.TTD.Lifetime`.
    pub fn ttd_lifetime(&self) -> Result<(TtdPosition, TtdPosition), DbgEngError> {
        self.require_replay()?;
        let read = || -> windows::core::Result<(TtdPosition, TtdPosition)> {
            let lifetime = model_key(&self.ttd_root("@$curprocess.TTD")?, "Lifetime")?;
            Ok((
                key_position(&lifetime, "MinPosition")?,
                key_position(&lifetime, "MaxPosition")?,
            ))
        };
        read().map_err(|source| DbgEngError::Context {
            operation: "reading the TTD lifetime".into(),
            source,
        })
    }

    /// Moves the replay to `position`, and confirms it arrived:
    /// `@$curprocess.TTD.SetPosition("S:T")`.
    ///
    /// Confirmed by reading the position back, as [`ReplayLanding`] is, and refused when it does
    /// not match — a seek the model accepted and did not complete would leave every read that
    /// follows answering about somewhere else. The current thread becomes whichever thread the
    /// model selects there; [`Self::current_thread_system_id`] says which.
    ///
    /// **After a miss, the memory shown can be of another time.** The step past a sequence's last
    /// is not there, and asked for from that sequence, TTD goes on to the start of the next with
    /// other bytes than the next load of them read: for 134 of 926 loads. It shows them until the
    /// replay moves away, and beside them the registers of the place it came to. From later
    /// positions, and for one that is there, it showed what was read every time. So a caller that
    /// reads memory where a miss came to seeks away first, and then there.
    ///
    /// This moves the replay, which a caller usually wants undone: [`Self::ttd_excursion`] is the
    /// form that puts it back.
    pub fn ttd_seek(&self, position: TtdPosition) -> Result<(), DbgEngError> {
        self.require_replay()?;
        let seek = || -> windows::core::Result<()> {
            let manager = model_manager(self)?;
            let target = string_argument(&manager, &position.to_string())?;
            invoke(
                &self.ttd_root("@$curprocess.TTD")?,
                "SetPosition",
                &[target],
            )?;
            Ok(())
        };
        seek().map_err(|source| DbgEngError::Context {
            operation: format!("seeking the replay to {position}"),
            source,
        })?;
        match self.ttd_position()? {
            Some(now) if now == position => Ok(()),
            now => Err(DbgEngError::TtdSeekMissed {
                asked: position,
                arrived: now,
            }),
        }
    }

    /// Runs `body`, then puts the replay back where it was — position and current thread — and
    /// says whether it got there.
    ///
    /// The travel back is [`ReplayLanding`]'s, the same confirmed `SeekTo` the bounded run paths
    /// use, so `Rewound` means both were read back and matched. Refused up front when the replay's
    /// position cannot be read, because there would be nowhere to put it back to.
    pub fn ttd_excursion<R>(
        &self,
        body: impl FnOnce(&Self) -> R,
    ) -> Result<(R, ReplayLanding), DbgEngError> {
        self.require_replay()?;
        let mark = self.replay_mark();
        if !matches!(mark, ReplayMark::Read { .. }) {
            return Err(DbgEngError::Context {
                operation: "marking the replay's position before an excursion".into(),
                source: windows::core::Error::from_hresult(E_UNEXPECTED),
            });
        }
        let result = body(self);
        let landing = self.rewind_replay(mark).ok_or(DbgEngError::NotAReplay)?;
        Ok((result, landing))
    }

    /// The last access of the kinds `access` names to `[address, address + size)` before the
    /// current position: `@$curprocess.TTD.PrevMemoryAccess(mask, address, size)`, corrected for
    /// the two things that search gets wrong. `None` when there is none in the recording.
    ///
    /// **The model's search skips the instruction one step before the position it is asked
    /// from**, measured 2026-12-14 on TTD 1.11.610.0: a byte stored at `37:E3B` was invisible from
    /// `37:E3C` — which answered an older write at `37:DE1` instead — and found from `37:E3D`;
    /// four other writes to the same byte behaved the same way, each missed from one step after it
    /// and found from two. That step is where a store-then-reload leaves its writer, so it is the
    /// commonest place to look. So the step before is read first, with
    /// [`Self::ttd_accesses_in`] over the range alone, and the model is asked only when nothing
    /// there touched it. At the first step of a sequence the whole previous sequence is read that
    /// way, since a step count cannot be taken back across a sequence.
    ///
    /// **From the first step of a sequence it can also answer an access that is not before it**:
    /// the one made there, or a later one. It did so for 75 of 1,152 searches from one, and for
    /// none of 384 from a later step. Such an answer is dropped, and the last access is taken from
    /// [`Self::ttd_accesses_in`] instead, going back from the position over twice as many
    /// sequences at a time. What that list leaves out, or has though it was not done, is so here.
    ///
    /// Searches the whole process, not only the current thread. Bounded the way
    /// [`Self::evaluate_masm_bounded`] is, **all of it under one watchdog**: a correction is
    /// no cheaper than the search — at a sequence's first step it reads the whole sequence before
    /// — so leaving it outside the bound would let it overrun `timeout_ms` and answer as if it had
    /// not. Measured once, from `39:0` in the probe's trace with a 1 ms bound: the range query
    /// heard the interrupt and the search answered `cut_short` with no value, where the same call
    /// with the correction outside the bound had answered the store and `cut_short: None`. So
    /// `cut_short` is the evidence, not a promise, and a hit that arrived after the deadline is
    /// returned with it set.
    pub fn ttd_previous_access(
        &self,
        access: TtdAccessMask,
        address: u64,
        size: u64,
        timeout_ms: u32,
    ) -> Result<Bounded<Option<TtdAccessAt>>, DbgEngError> {
        self.require_replay()?;
        let here = self.ttd_position()?.ok_or(DbgEngError::NotAReplay)?;
        let letters = access.letters();
        self.bounded_symbol_call(timeout_ms, || {
            let end = address.saturating_add(size.max(1));
            let last_in = |from, to| -> Result<Option<TtdAccessAt>, DbgEngError> {
                let listed = self.ttd_accesses_in(address..end, from, to, access)?;
                Ok(listed.into_iter().next_back().map(TtdAccessAt::from))
            };
            let mut unread = here;
            if let Some(from) = unseen_from(here) {
                if let Some(last) = last_in(from, here)? {
                    return Ok(Some(last));
                }
                unread = from;
            }
            let search = || -> windows::core::Result<Option<TtdAccessAt>> {
                let manager = model_manager(self)?;
                let arguments = [
                    string_argument(&manager, &letters)?,
                    u64_argument(&manager, address)?,
                    u64_argument(&manager, size)?,
                ];
                let found = invoke(
                    &self.ttd_root("@$curprocess.TTD")?,
                    "PrevMemoryAccess",
                    &arguments,
                )?;
                if found_nothing(&found, "Position")? {
                    return Ok(None);
                }
                Ok(Some(TtdAccessAt {
                    position: key_position(&found, "Position")?,
                    kind: TtdAccessKind::from_model(&key_string(&found, "AccessType")?),
                    address: key_u64(&found, "Address")?,
                    size: key_u64(&found, "Size")?,
                    unique_thread_id: key_u32(&found, "UniqueThreadId")?,
                }))
            };
            let found = search().map_err(|source| DbgEngError::Context {
                operation: "searching back for a memory access".into(),
                source,
            })?;
            last_before(found, here, unread, last_in)
        })
    }

    /// Steps the replay back by one instruction of the current thread and answers the position it
    /// landed at: `DEBUG_STATUS_REVERSE_STEP_INTO`, the status behind the debugger's `t-`. `None`
    /// when the thread ran nothing earlier.
    ///
    /// The step follows the thread, over whatever other threads ran in between. It lands where
    /// `t-` does. For 1,605 of 1,610 steps that was the last instruction TTD lists for the thread
    /// before the position, and for the other five a later position with no instruction listed at
    /// it. So a caller that needs one asks [`Self::ttd_accesses_at`] whether it is there. On ARM64
    /// `t-` came to that instruction each of 1,394 times, and this method has not been run.
    ///
    /// **The engine does not answer that `None`.** From a thread's first position it goes to the
    /// start of the recording, on whichever thread began it, and reports a step like any other. So
    /// [`Self::ttd_threads`] is asked first, and the replay is not moved.
    ///
    /// A step that was cut short before it landed has no value, and the replay is put back where it
    /// was. `timeout_ms` means what it does to [`Self::run_to_address`]: zero breaks in at once,
    /// where to the searches here it is no bound.
    pub fn ttd_step_back(
        &self,
        timeout_ms: u32,
    ) -> Result<Bounded<Option<TtdPosition>>, DbgEngError> {
        let operation = self.begin_operation();
        // Before the first read of the model, every one of which fails under a break left pending.
        self.drain_an_unowned_break(Some(operation.id));
        let before = || -> Result<_, DbgEngError> {
            let from = self.require_replay()?;
            let thread = self.current_thread_system_id()?;
            let first = ran_nothing_before(&self.ttd_threads()?, thread, from);
            Ok((from, thread, first, self.replay_mark()))
        };
        let before = before();
        // A host's break can arrive while those are read, and fails the reads.
        if let Some(cut_short) = operation.cut_short_by(false, timeout_ms) {
            let _ = self.interrupted();
            return Ok(Bounded {
                value: None,
                cut_short: Some(cut_short),
            });
        }
        let (from, thread, first, mark) = before?;
        if first {
            return Ok(Bounded {
                value: Some(None),
                cut_short: None,
            });
        }
        let failed = |source| DbgEngError::Context {
            operation: format!("stepping the replay back from {from}"),
            source,
        };
        unsafe {
            self.control
                .SetExecutionStatus(DEBUG_STATUS_REVERSE_STEP_INTO)
        }
        .map_err(failed)?;
        let mut cut_short = self
            .pump(Bound::Watchdog(timeout_ms), &operation)?
            .cut_short(timeout_ms);
        let mut landed = None;
        if cut_short.is_none() {
            let now = self.require_replay();
            // A host's break can still arrive while that is read, and fails the read.
            cut_short = operation.cut_short_by(false, timeout_ms);
            landed = match cut_short {
                Some(_) => now.ok(),
                None => Some(now?),
            };
        }
        if cut_short.is_some() {
            let _ = self.interrupted();
        }
        let Some(landed) = landed else {
            return match self.rewind_replay(mark) {
                Some(ReplayLanding::Rewound { .. }) => Ok(Bounded {
                    value: None,
                    cut_short,
                }),
                Some(ReplayLanding::NotRewound { left_at, .. }) => {
                    Err(DbgEngError::TtdSeekMissed {
                        asked: from,
                        arrived: left_at,
                    })
                }
                None => Err(DbgEngError::NotAReplay),
            };
        };
        if landed < from && self.current_thread_system_id()? == thread {
            return Ok(Bounded {
                value: Some(Some(landed)),
                cut_short,
            });
        }
        Err(failed(windows::core::Error::new(
            E_UNEXPECTED,
            format!("it came to {landed}, which is not an earlier position of its thread"),
        )))
    }

    /// The model's answer to what last wrote the register `name` on the current thread before the
    /// current position: `@$curthread.TTD.PrevRegisterWrite(name)`.
    ///
    /// **It is passed on as it comes, and is not always that write**:
    ///
    /// * the instruction one step before the current position is not seen, the same blind spot as
    ///   [`Self::ttd_previous_access`]'s: measured on ARM64 from `37:E3B`, the search for `w8`
    ///   skipped the `ldrb w8,[x8]` at `37:E3A` and answered the `ldr x8,[sp]` at `37:E39`; from
    ///   `37:E3C` it found `37:E3A`. Unlike memory, no range query can name a register's writer, so
    ///   this is not corrected here: a caller that needs that step decodes the instruction there
    ///   (the execute access [`Self::ttd_accesses_at`] reports for it) and reads what it wrote;
    /// * a write that left the register as it was is passed over, so what comes back is the last
    ///   *change*;
    /// * where nothing wrote it, the thread's first position comes back rather than `None`, as if
    ///   what the thread began with had been written there;
    /// * where another thread ran just before a sequence, the first instruction of that sequence
    ///   can come back though it did not write the register. Its decoding tells;
    /// * and from that first instruction itself, the answer can be the other thread's, and later
    ///   than the current position. `position` and `unique_thread_id` tell.
    ///
    /// The first holds on x64 and x86 too, and the others were measured there. On ARM64, with TTD
    /// 1.11.610.0, it passed over 88 of 89 writes that changed nothing, all but a recording's first
    /// instruction. Its answer was a later position each of the 15 times it was asked from a
    /// recording's first step, and none of the 96 from the first step of another sequence.
    ///
    /// **What `name` stands for is the architecture's.** ARM64 matches it exactly, width included
    /// — `x8` does not find a write to `w8` — so there a caller following bytes through a register
    /// asks for every name that overlaps them and takes the latest; vector registers are refused
    /// as invalid names. On x64 and x86 it stands for the bytes it covers, whatever name they were
    /// written through: `rax` finds a write to `al`. x64 takes `xmm0`, for its low eight bytes; x86
    /// refuses it.
    ///
    /// **It can leave the replay elsewhere**: one step earlier when asked from any but the first
    /// step of a sequence, and later with an answer that is. [`Self::ttd_excursion`] puts it back.
    pub fn ttd_previous_register_write(
        &self,
        name: &str,
        timeout_ms: u32,
    ) -> Result<Bounded<Option<TtdRegisterWrite>>, DbgEngError> {
        self.require_replay()?;
        self.bounded_symbol_call(timeout_ms, || {
            let search = || -> windows::core::Result<Option<TtdRegisterWrite>> {
                let manager = model_manager(self)?;
                let found = invoke(
                    &self.ttd_root("@$curthread.TTD")?,
                    "PrevRegisterWrite",
                    &[string_argument(&manager, name)?],
                )?;
                if found_nothing(&found, "Position")? {
                    return Ok(None);
                }
                Ok(Some(TtdRegisterWrite {
                    register: key_string(&found, "Register")?,
                    position: key_position(&found, "Position")?,
                    before: key_u64(&found, "Value")?,
                    after: key_u64(&found, "OriginalValue")?,
                    unique_thread_id: key_u32(&found, "UniqueThreadId")?,
                }))
            };
            search().map_err(|source| DbgEngError::Context {
                operation: format!("searching back for a write to `{name}`"),
                source,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unseen_step_is_the_one_before_or_the_previous_sequence() {
        let at = |sequence, steps| TtdPosition { sequence, steps };
        assert_eq!(unseen_from(at(0x37, 0xe3c)), Some(at(0x37, 0xe3b)));
        // A step count cannot be taken back across a sequence, so all of the previous one.
        assert_eq!(unseen_from(at(0x38, 0)), Some(at(0x37, 0)));
        assert_eq!(unseen_from(at(0, 0)), None);
    }

    #[test]
    fn test_an_answer_that_is_not_before_the_position_is_replaced_by_the_last_that_is() {
        let at = |sequence, steps| TtdPosition { sequence, steps };
        let write = |position| TtdAccessAt {
            position,
            kind: TtdAccessKind::Write,
            address: 0x1000,
            size: 8,
            unique_thread_id: 2,
        };
        // The last of `writes` before `here` where the model answered `answer`, and how many lists
        // that took.
        let last = |here, writes: &[TtdPosition], answer: Option<TtdPosition>| {
            let mut lists = 0;
            let unread = unseen_from(here).unwrap();
            let found = last_before(answer.map(write), here, unread, |from, to| {
                lists += 1;
                let within = writes.iter().filter(|&&made| from <= made && made < to);
                Ok::<_, ()>(within.max().copied().map(write))
            });
            (found.unwrap().map(|found| found.position), lists)
        };

        let here = at(0x40, 0);
        let writes = [at(2, 9), at(0x31, 7), at(0x31, 8), here, at(0x40, 3)];
        for not_before in [at(0x40, 3), here] {
            assert_eq!(last(here, &writes, Some(not_before)).0, Some(at(0x31, 8)));
        }
        // One that is before it is the model's to give, and so is that there is none.
        let before = Some(at(0x31, 8));
        assert_eq!(last(here, &writes, before), (before, 0));
        assert_eq!(last(here, &writes, None), (None, 0));

        // No position lies between two lists, and they are few.
        for here in [here, at(0x41, 0), at(0x40, 5), at(0, 5)] {
            let unread = unseen_from(here).unwrap();
            let earlier =
                (0..=here.sequence).flat_map(|sequence| [at(sequence, 0), at(sequence, 3)]);
            for made in earlier.filter(|&made| made < unread) {
                let (found, lists) = last(here, &[made, here], Some(here));
                assert_eq!(found, Some(made), "from {here}");
                assert!(lists <= 7, "{made} from {here} took {lists}");
            }
            assert_eq!(last(here, &[here], Some(here)).0, None);
        }

        // A list that was cut short is no answer.
        let cut = last_before(Some(write(here)), here, at(0x3f, 0), |_, _| Err("aborted"));
        assert_eq!(cut, Err("aborted"));
    }

    #[test]
    fn test_a_thread_has_run_nothing_before_its_own_first_position() {
        let at = |sequence, steps| TtdPosition { sequence, steps };
        let span = |unique_id, id, lifetime, active| TtdThreadSpan {
            thread: TtdThread { unique_id, id },
            lifetime,
            active,
        };
        // The third has the id of the first, which had ended.
        let threads = [
            span(2, 0x10, (at(5, 0), at(0x30, 0)), (at(7, 0), at(0x2f, 4))),
            span(3, 0x20, (at(8, 0), at(0x60, 0)), (at(9, 0), at(0x5f, 1))),
            span(
                4,
                0x10,
                (at(0x40, 0), at(0x60, 0)),
                (at(0x42, 0), at(0x5e, 0)),
            ),
        ];
        for (id, first) in [(0x10, at(7, 0)), (0x20, at(9, 0)), (0x10, at(0x42, 0))] {
            assert!(ran_nothing_before(&threads, id, first));
            assert!(!ran_nothing_before(&threads, id, at(first.sequence, 1)));
        }
        // It exists before it runs, and the last can be of the first thread's instructions.
        assert!(ran_nothing_before(&threads, 0x10, at(6, 0)));
        assert!(!ran_nothing_before(&threads, 0x10, at(0x2f, 4)));
        assert!(!ran_nothing_before(&threads, 0x30, at(7, 0)));
    }

    #[test]
    fn test_an_access_mask_reads_ttds_letters_and_refuses_anything_else() {
        let mask = TtdAccessMask::parse("RW").unwrap();
        assert!(mask.read && mask.write && !mask.execute && !mask.code_fetch);
        assert_eq!(mask.letters(), "rw");
        assert_eq!(TtdAccessMask::parse("cewr").unwrap().letters(), "rwec");
        assert_eq!(TtdAccessMask::ALL.letters(), "rwec");
        assert!(matches!(
            TtdAccessMask::parse("rx"),
            Err(DbgEngError::InvalidTtdQuery(_))
        ));
        // An empty mask would ask for nothing and answer an empty listing as if it had looked.
        assert!(matches!(
            TtdAccessMask::parse(""),
            Err(DbgEngError::InvalidTtdQuery(_))
        ));
    }

    #[test]
    fn test_a_pattern_with_a_second_command_in_it_is_refused() {
        for pattern in [
            "kernelbase!WriteFil[e]; r $t0 = 0x5678",
            // A quote did not keep what follows from running.
            "kernelbase!WriteFil[e]\"; r $t0 = 0x5678",
            "; r $t0 = 0x5678",
            "kernelbase!WriteFile;",
            "kernelbase!WriteFil[e]\n r $t0 = 0x5678",
            "kernelbase!WriteFil[e]\r r $t0 = 0x5678",
        ] {
            assert!(
                matches!(
                    refuse_a_second_command(pattern),
                    Err(DbgEngError::InvalidTtdQuery(_))
                ),
                "{pattern:?}"
            );
        }
        for pattern in [
            "kernelbase!WriteFile",
            "kernelbase!Virtual*",
            "kernelbase![R]egOpenKeyExW",
            "probe!operator \"\" _km",
            "probe!std::vector<int,std::allocator<int> >::push_back",
            "probe!`anonymous namespace'::operator()",
        ] {
            assert!(refuse_a_second_command(pattern).is_ok(), "{pattern:?}");
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn test_calls_are_not_asked_for_by_a_pattern_with_a_second_command_in_it() {
        let _debuggee = super::super::tests::one_debuggee();
        let engine = DebugEngine::new();
        let ask = |patterns: &[&str]| engine.ttd_calls(patterns, 1, 0);
        // The control: with no target, patterns that may be asked for fail for want of one.
        assert!(matches!(
            ask(&["kernelbase!WriteFile", "kernelbase!CreateFileW"]),
            Err(DbgEngError::NoDebuggee)
        ));
        for patterns in [
            [
                "kernelbase!WriteFil[e]; r $t0 = 1",
                "kernelbase!CreateFileW",
            ],
            [
                "kernelbase!CreateFileW",
                "kernelbase!WriteFil[e]; r $t0 = 1",
            ],
        ] {
            assert!(
                matches!(ask(&patterns), Err(DbgEngError::InvalidTtdQuery(_))),
                "{patterns:?}"
            );
        }
    }

    /// Functions for `test_what_a_functions_types_declare_is_read_from_its_symbols` to ask about.
    #[cfg(not(miri))]
    mod declaring {
        use std::hint::black_box;

        #[inline(never)]
        pub fn numbers(a: i32, b: u64) -> i32 {
            black_box((a, b)).0
        }
        #[inline(never)]
        pub fn a_pair(a: i32, pair: (i64, i64), b: i32) -> (i64, i64) {
            black_box((a, pair, b)).1
        }
        #[inline(never)]
        pub fn a_wide_number(a: i32, wide: u128, b: i32) -> i32 {
            black_box((a, wide, b)).0
        }
        /// Calls them, so that they are in the program.
        pub fn all() {
            black_box((numbers(1, 2), a_pair(1, (2, 3), 4), a_wide_number(1, 2, 3)));
        }
    }

    /// On this test's own program, whose symbols have them. The first thing asked, which module has
    /// the function, ended the process on ARM64.
    #[test]
    #[cfg(not(miri))]
    fn test_what_a_functions_types_declare_is_read_from_its_symbols() {
        let _debuggee = super::super::tests::one_debuggee();
        declaring::all();
        let program = std::env::current_exe().expect("no path to this program");
        let beside = program.parent().and_then(|path| path.to_str()).unwrap();
        let engine = DebugEngine::new();
        engine.set_symbol_path(beside).expect("no symbol path");
        engine
            .launch_process(&format!("\"{}\" --list", program.display()))
            .expect("launch failed");
        let modules = engine.modules().expect("no modules");
        let named = program.file_name().and_then(|name| name.to_str()).unwrap();
        let module = modules
            .iter()
            .find(|module| module.image_name.ends_with(named))
            .expect("the program is not among its own modules");
        let of = |function: &str| {
            let name = format!("{}!{}::declaring::{function}", module.name, module_path!());
            let at = engine.symbol_offset(&name).expect("no such symbol");
            declared_at(&engine, at).expect("no types")
        };
        assert_eq!(of("numbers"), Declared::NOTHING);
        assert_eq!(
            of("a_pair"),
            Declared {
                unaskable: None,
                placed: 1,
                returns_long: true,
            }
        );
        assert_eq!(
            of("a_wide_number"),
            Declared {
                unaskable: Some(3),
                placed: 1,
                returns_long: false,
            }
        );
        engine.end_session().expect("test process cleanup failed");
    }

    #[test]
    fn test_an_access_value_is_cut_to_its_size() {
        // The measured case: a four-byte read whose model value carried four bytes of whatever
        // lay past it.
        assert_eq!(access_value(0x1253_a548_0000_0046, 4), 0x46);
        assert_eq!(access_value(0x1253_a548_0000_0046, 1), 0x46);
        assert_eq!(access_value(0xffff, 2), 0xffff);
        assert_eq!(access_value(u64::MAX, 8), u64::MAX);
        assert_eq!(access_value(u64::MAX, 16), u64::MAX);
        assert_eq!(access_value(u64::MAX, 0), 0);
    }

    /// A variant of `carrier` whose union holds `held`. It is never dropped: a drop calls
    /// `VariantClear`, which Miri cannot run, and which would free what a pointer in `held` names.
    fn variant(carrier: VARENUM, held: u64) -> std::mem::ManuallyDrop<VARIANT> {
        let mut variant: VARIANT = unsafe { std::mem::zeroed() };
        let inner = unsafe { &mut *variant.Anonymous.Anonymous };
        inner.vt = carrier;
        inner.Anonymous.ullVal = held;
        std::mem::ManuallyDrop::new(variant)
    }

    #[test]
    fn test_a_call_value_is_its_types_own_bits() {
        // Above each value is what a narrower one leaves in the union, which is not part of it.
        let cases = [
            (VT_I1, 0xaaaa_aaaa_aaaa_aafb, CallValue::Whole(0xfb)),
            (VT_UI1, 0xaaaa_aaaa_aaaa_aafe, CallValue::Whole(0xfe)),
            (VT_I2, 0xaaaa_aaaa_aaaa_fed4, CallValue::Whole(0xfed4)),
            (VT_UI2, 0xaaaa_aaaa_aaaa_fff0, CallValue::Whole(0xfff0)),
            (VT_I4, 0xaaaa_aaaa_c000_0005, CallValue::Whole(0xc000_0005)),
            (VT_UI4, 0xaaaa_aaaa_ffff_fff1, CallValue::Whole(0xffff_fff1)),
            (VT_I8, -7i64 as u64, CallValue::Whole(0xffff_ffff_ffff_fff9)),
            (VT_UI8, u64::MAX, CallValue::Whole(u64::MAX)),
            (VT_BOOL, 0xaaaa_aaaa_aaaa_ffff, CallValue::Whole(1)),
            (VT_BOOL, 0xaaaa_aaaa_aaaa_0000, CallValue::Whole(0)),
            (VT_R4, 0xaaaa_aaaa_bfc0_0000, CallValue::Real(0xbfc0_0000)),
            (
                VT_R8,
                2.5f64.to_bits(),
                CallValue::Real(0x4004_0000_0000_0000),
            ),
            // A structure's sentence, and an integer of 16 bytes as TTD would carry it.
            (VT_BSTR, 0, CallValue::Other),
            (VARENUM(0x2014), 0, CallValue::Other),
        ];
        for (carrier, held, read) in cases {
            assert_eq!(variant_value(&variant(carrier, held)), read, "{carrier:?}");
        }
    }

    #[test]
    fn test_ttd_is_asked_for_nothing_it_would_carry_as_anything_but_a_number() {
        // Measured: what the debugger names for `i128` and for `u128`.
        assert!(!can_be_asked_for(VARENUM(0x2014)));
        assert!(!can_be_asked_for(VARENUM(0x2015)));
        // Every type there is, and an array of it, a pointer to it and a vector of it.
        let flags = [0, 0x1000, 0x2000, 0x4000];
        let carriers = flags
            .into_iter()
            .flat_map(|flag| (0..=73).map(move |of| flag | of));
        for carrier in carriers.map(VARENUM) {
            let is_read = variant_value(&variant(carrier, 0)) != CallValue::Other;
            assert_eq!(
                can_be_asked_for(carrier),
                is_read || carrier == VT_VOID,
                "{carrier:?}"
            );
        }
    }

    #[test]
    fn test_an_argument_that_may_be_misplaced_is_not_passed_on() {
        let (one, two) = (CallValue::Whole(1), CallValue::Real(2));
        assert_eq!(
            arguments(vec![one, two, one], usize::MAX),
            [Some(1), Some(2), Some(1)]
        );
        assert_eq!(
            arguments(vec![one, CallValue::Other, two], usize::MAX),
            [Some(1), None, None],
            "a structure may take any number of places"
        );
        assert_eq!(
            arguments(vec![one, two, two], 1),
            [Some(1), None, None],
            "the second is a number to TTD and over 8 bytes to the symbols"
        );
        assert_eq!(
            arguments(vec![one, two], 0),
            [None, None],
            "the first place may hold where to write what is returned"
        );
    }

    #[test]
    fn test_a_return_ttd_does_not_have_is_not_passed_on() {
        let (x64, x86) = (InstructionSet::Amd64, InstructionSet::X86);
        let (whole, real) = (CallValue::Whole(5), CallValue::Real(6));
        let end = return_position(TtdPosition {
            sequence: 0x97,
            steps: 0,
        });
        assert_eq!(returned(whole, end, x64), (Some(5), false));
        assert_eq!(returned(real, end, x64), (Some(6), false));
        assert_eq!(returned(whole, end, x86), (Some(5), false));
        assert_eq!(returned(real, end, x86), (None, true), "left in st0");
        assert_eq!(returned(CallValue::Other, end, x64), (None, true));
        assert_eq!(returned(CallValue::Nothing, end, x64), (None, false));

        // The end TTD gives a call it found no return for, with a value of 0 beside it.
        let none = return_position(TtdPosition {
            sequence: 0xffff_ffff_ffff_fffe,
            steps: 0xffff_ffff_ffff_fffe,
        });
        assert_eq!(none, None);
        assert_eq!(returned(CallValue::Whole(0), none, x64), (None, false));
        assert_eq!(returned(CallValue::Other, none, x64), (None, false));
    }

    #[test]
    fn test_an_access_kind_keeps_a_name_it_does_not_know() {
        assert_eq!(TtdAccessKind::from_model("Write"), TtdAccessKind::Write);
        assert_eq!(
            TtdAccessKind::from_model("Overwrite"),
            TtdAccessKind::Other("Overwrite".into())
        );
    }

    /// A fake source of `count` items, as the model's iterator would yield them.
    fn source(count: u64) -> impl FnMut() -> Result<Option<u64>, &'static str> {
        let mut next = 0;
        move || {
            if next == count {
                Ok(None)
            } else {
                next += 1;
                Ok(Some(next))
            }
        }
    }

    #[test]
    fn test_a_listing_keeps_the_first_limit_and_counts_every_one() {
        let (records, total, walked) =
            collect_listing(source(5), |&n| Ok(n * 10), 2, || false, as_read);
        assert_eq!(records, vec![10, 20]);
        assert_eq!(total, 5, "the count is of everything, not of what was kept");
        assert_eq!(walked, Ok(Walked::Exhausted));
    }

    #[test]
    fn test_a_listing_reads_only_what_it_keeps() {
        // Reading a record is the costly half — several model calls — so the count beyond the
        // limit must not pay for it.
        let reads = std::cell::Cell::new(0);
        let (_, total, _) = collect_listing(
            source(100),
            |&n| {
                reads.set(reads.get() + 1);
                Ok::<_, &str>(n)
            },
            3,
            || false,
            as_read,
        );
        assert_eq!((reads.get(), total), (3, 100));
    }

    #[test]
    fn test_a_listing_stopped_before_its_end_says_so_and_keeps_what_it_has() {
        let mut asked = 0;
        let (records, total, walked) = collect_listing(
            source(10),
            |&n| Ok(n),
            usize::MAX,
            || {
                asked += 1;
                asked > 4
            },
            as_read,
        );
        assert_eq!(records, vec![1, 2, 3, 4]);
        assert_eq!(
            total, 4,
            "a stopped walk's total is a floor: what it had counted"
        );
        assert_eq!(walked, Ok(Walked::Stopped));
    }

    #[test]
    fn test_a_listing_asks_to_stop_before_each_item_not_after() {
        // Asked after, a walk whose last item had already been fetched would be reported cut
        // short with nothing left to fetch.
        let mut asked = 0;
        let (_, total, walked) = collect_listing(
            source(3),
            |&n| Ok::<_, &str>(n),
            usize::MAX,
            || {
                asked += 1;
                false
            },
            as_read,
        );
        assert_eq!((total, walked), (3, Ok(Walked::Exhausted)));
        assert_eq!(
            asked, 4,
            "once before each of three items and once before the end"
        );
    }

    #[test]
    fn test_a_record_that_cannot_be_read_fails_the_listing() {
        let (records, total, walked) = collect_listing(
            source(5),
            |&n| if n == 2 { Err("unreadable") } else { Ok(n) },
            usize::MAX,
            || false,
            as_read,
        );
        assert_eq!(records, vec![1]);
        assert_eq!(total, 2);
        assert_eq!(walked, Err("unreadable"));
    }

    #[test]
    fn test_an_iterator_that_fails_fails_the_listing() {
        let mut calls = 0;
        let (_, _, walked) = collect_listing(
            || {
                calls += 1;
                if calls == 3 {
                    Err("broken")
                } else {
                    Ok(Some(calls))
                }
            },
            |&n| Ok(n),
            usize::MAX,
            || false,
            as_read,
        );
        assert_eq!(walked, Err("broken"));
    }

    #[test]
    fn test_a_listing_settles_what_it_keeps_before_it_counts_the_rest() {
        let fetched = std::cell::Cell::new(0);
        let mut items = source(100);
        let mut next = || {
            fetched.set(fetched.get() + 1);
            items()
        };
        let settle = |records: &mut Vec<u64>, _: &mut dyn FnMut() -> bool| {
            assert_eq!((records.as_slice(), fetched.get()), (&[1, 2, 3][..], 3));
            records[0] = 7;
            Ok(Walked::Exhausted)
        };
        // Stopped while it counts, it still has them settled.
        let stop = || fetched.get() == 10;
        let (records, total, walked) = collect_listing(&mut next, |&n| Ok(n), 3, stop, settle);
        assert_eq!((records, total), (vec![7, 2, 3], 10));
        assert_eq!(walked, Ok(Walked::Stopped));

        // And where that cannot be finished, there is nothing more to count for.
        let cut = |records: &mut Vec<u64>, stop: &mut dyn FnMut() -> bool| {
            assert!(!stop(), "the walk's own question is handed on");
            records.truncate(1);
            Ok(Walked::Stopped)
        };
        let (records, total, walked) = collect_listing(source(5), |&n| Ok(n), 9, || false, cut);
        assert_eq!((records, total), (vec![1], 5));
        assert_eq!(walked, Ok(Walked::Stopped));
        let fails = |_: &mut Vec<u64>, _: &mut dyn FnMut() -> bool| Err("unsettled");
        let (_, _, walked) = collect_listing(source(5), |&n| Ok(n), 9, || false, fails);
        assert_eq!(walked, Err("unsettled"));
    }

    #[test]
    fn test_a_return_is_told_by_its_bytes() {
        let returns: [&[u8]; 8] = [
            // `ret` and `ret 8`, and with what can come before them: `repz`, `bnd`, `rex.W`, a
            // segment, and two of these.
            &[0xc3],
            &[0xc2, 0x08, 0x00],
            &[0xf3, 0xc3],
            &[0xf2, 0xc3],
            &[0xf2, 0xc2, 0x08, 0x00],
            &[0x48, 0xc3],
            &[0x2e, 0xc3],
            &[0xf2, 0x48, 0xc3],
        ];
        let others: [&[u8]; 8] = [
            // `jmp rax` with a prefix and without, `iretq`, a far return, a `call`, `repz movsb`,
            // `dec eax` of a 32-bit program, and `mov bl, 0C3h`.
            &[0xff, 0xe0],
            &[0x48, 0xff, 0xe0],
            &[0x48, 0xcf],
            &[0xcb],
            &[0xe8, 0x00, 0x10, 0x00, 0x00],
            &[0xf3, 0xa4],
            &[0x48],
            &[0xb3, 0xc3],
        ];
        for (instructions, are) in [(returns, true), (others, false)] {
            for bytes in instructions {
                // A `ret` comes next each time.
                let mut read = [0xc3; 8];
                read[..bytes.len()].copy_from_slice(bytes);
                let is = is_return(u64::from_le_bytes(read), bytes.len() as u64);
                assert_eq!(is, are, "{bytes:02x?}");
            }
        }
    }

    #[test]
    fn test_what_an_instruction_does_with_the_stack_pointer() {
        use StackUse::*;
        let up = |by: u64| Moves(by.wrapping_neg());
        let cases: [(&[u8], StackUse); 46] = [
            // `push rbx`, `push r12`, `push ebp`, `push 5`, `push 1000h`, `pushfq`, `enter 10h, 0`,
            // a `push` and a `call` of what is in memory, and two other calls.
            (&[0x40, 0x53], Puts),
            (&[0x41, 0x54], Puts),
            (&[0x55], Puts),
            (&[0x6a, 0x05], Puts),
            (&[0x68, 0x00, 0x10, 0x00, 0x00], Puts),
            (&[0x9c], Puts),
            (&[0xc8, 0x10, 0x00, 0x00], Puts),
            (&[0xff, 0x74, 0x24, 0x08], Puts),
            (&[0xff, 0x15, 0x00, 0x10, 0x00, 0x00], Puts),
            (&[0x41, 0xff, 0xd2], Puts),
            (&[0xe8, 0x00, 0x10, 0x00, 0x00], Puts),
            // `push fs:[0]`, and a `call` after `bnd` and after `notrack`.
            (&[0x64, 0xff, 0x35, 0x00, 0x00, 0x00, 0x00], Puts),
            (&[0xf2, 0xe8, 0x00, 0x10, 0x00, 0x00], Puts),
            (&[0x3e, 0xff, 0xd0], Puts),
            // `pop rbx`, `pop r12`, `ret`, `ret 8`, and a `ret` with a prefix.
            (&[0x5b], Takes),
            (&[0x41, 0x5c], Takes),
            (&[0xc3], Takes),
            (&[0xc2, 0x08, 0x00], Takes),
            (&[0x48, 0xc3], Takes),
            // `sub rsp, 28h`, `sub esp, 28h`, `sub rsp, 1234h`, and `add rsp, -80h`, which is the
            // shorter way to make room for that much.
            (&[0x48, 0x83, 0xec, 0x28], Moves(0x28)),
            (&[0x83, 0xec, 0x28], Moves(0x28)),
            (&[0x48, 0x81, 0xec, 0x34, 0x12, 0x00, 0x00], Moves(0x1234)),
            (&[0x48, 0x83, 0xc4, 0x80], Moves(0x80)),
            // `add rsp, 28h` and `add rsp, 1234h`.
            (&[0x48, 0x83, 0xc4, 0x28], up(0x28)),
            (&[0x48, 0x81, 0xc4, 0x34, 0x12, 0x00, 0x00], up(0x1234)),
            // `and esp, -10h`, `and rsp, -20h`, `and rsp, -1000h`, `xchg eax, esp` and `leave`.
            (&[0x83, 0xe4, 0xf0], Sets),
            (&[0x48, 0x83, 0xe4, 0xe0], Sets),
            (&[0x48, 0x81, 0xe4, 0x00, 0xf0, 0xff, 0xff], Sets),
            (&[0x94], Sets),
            (&[0xc9], Sets),
            // `mov rsp, rcx` in both its forms, `sub rsp, rax` likewise, and `lea rsp, [rsp-8]`.
            (&[0x48, 0x8b, 0xe1], Sets),
            (&[0x48, 0x89, 0xcc], Sets),
            (&[0x48, 0x2b, 0xe0], Sets),
            (&[0x48, 0x29, 0xc4], Sets),
            (&[0x48, 0x8d, 0x64, 0x24, 0xf8], Sets),
            // The same of r12: `sub r12, 28h`, `mov r12, rcx` in both its forms, and a `lea`.
            (&[0x49, 0x83, 0xec, 0x28], Other),
            (&[0x4c, 0x8b, 0xe1], Other),
            (&[0x49, 0x89, 0xcc], Other),
            (&[0x4c, 0x8d, 0x64, 0x24, 0x08], Other),
            // What only reads it: `mov rax, rsp`, `mov [rsp+8], rsp`, and `lea ecx, [esp+4]`.
            (&[0x48, 0x8b, 0xc4], Other),
            (&[0x48, 0x89, 0x64, 0x24, 0x08], Other),
            (&[0x8d, 0x4c, 0x24, 0x04], Other),
            // `inc eax` of a 32-bit program, `mov [rsp+8], rbx`, `cmp esp, 28h`, and a jump to what
            // is in memory.
            (&[0x40], Other),
            (&[0x48, 0x89, 0x5c, 0x24, 0x08], Other),
            (&[0x83, 0xfc, 0x28], Other),
            (&[0xff, 0x25, 0x00, 0x10, 0x00, 0x00], Other),
        ];
        for (bytes, does) in cases {
            // A `push` comes next each time.
            let mut read = [0x53; 8];
            read[..bytes.len()].copy_from_slice(bytes);
            let did = stack_use(u64::from_le_bytes(read), bytes.len() as u64);
            assert_eq!(did, does, "{bytes:02x?}");
        }
    }

    /// What a made-up function starts with.
    #[derive(Clone, Copy, PartialEq)]
    enum Starts {
        /// A `push`, after a register was saved above the return address.
        Push,
        /// A `push`, after room was made on the stack.
        Room,
        /// A `push`, after the stack pointer was set. This does not tell where that was.
        Aligned,
        /// It does without the stack for too long to tell where that is.
        Late,
    }

    /// A made-up call that has not returned.
    struct Live {
        /// Which of [`Thread::calls`] it is: two where the function jumped to another.
        calls: Vec<usize>,
        /// Where its return address is.
        slot: u64,
    }

    /// What is true of a made-up call, and how far TTD has got with it.
    struct Truth {
        slot: u64,
        returned: Option<TtdPosition>,
        given_up: bool,
    }

    /// A made-up thread and its recording. It knows which of its calls returned and when, and gives
    /// them the ends that TTD would.
    struct Thread {
        id: u32,
        x86: bool,
        at: TtdPosition,
        stack: u64,
        live: Vec<Live>,
        calls: Vec<TtdCall>,
        truth: Vec<Truth>,
        unwinds: Vec<Unwind>,
        accesses: Vec<TtdMemoryAccess>,
        /// How many steps a call takes from its instruction to the function, or [`AWAY`].
        way: u64,
        start: Starts,
    }

    /// Where an exception's handler is called from, where that calls the function which calls the
    /// unwinder, and where that does.
    const DISPATCH: u64 = 0x7000;
    const HANDLE: u64 = 0x7100;
    const UNWIND: u64 = 0x7200;
    /// Somewhere that no call returns to.
    const ELSEWHERE: u64 = 0x8000;
    /// For a function that starts in the sequence after its call's.
    const AWAY: u64 = u64::MAX;

    impl Thread {
        /// One that is in a first function, which it does not leave.
        fn new(id: u32, x86: bool) -> Self {
            let mut thread = Self {
                id,
                x86,
                at: TtdPosition {
                    sequence: u64::from(id),
                    steps: 0,
                },
                stack: 0x10_0000 * u64::from(id),
                live: Vec::new(),
                calls: Vec::new(),
                truth: Vec::new(),
                unwinds: Vec::new(),
                accesses: Vec::new(),
                way: 0,
                start: Starts::Push,
            };
            thread.call(0x1000, 0x1800);
            thread
        }

        fn pointer(&self) -> u64 {
            if self.x86 { 4 } else { 8 }
        }

        /// Has the instruction it is at read, write or execute something.
        fn access(&mut self, kind: TtdAccessKind, address: u64, size: u64, value: u64) {
            self.accesses.push(TtdMemoryAccess {
                kind,
                address,
                size,
                value,
                instruction: 0,
                thread_id: self.id,
                unique_thread_id: self.id,
                start: self.at,
                end: self.at,
            });
        }

        /// Runs the instruction at `address`, which is the end of what it does.
        fn step(&mut self, address: u64, size: u64, bytes: u64) {
            self.access(TtdAccessKind::Execute, address, size, bytes);
            let its = self.accesses.iter_mut().rev();
            its.take_while(|it| it.start == self.at)
                .for_each(|it| it.instruction = address);
            self.at.steps += 1;
        }

        /// Writes over what is free of the stack, a slot to each step.
        fn work(&mut self, steps: u64) {
            for step in 1..=steps {
                let free = self.stack - step * self.pointer();
                self.access(TtdAccessKind::Write, free, self.pointer(), 0x5a5a);
                self.step(0x6000, 3, 0x89);
            }
        }

        /// Starts a later sequence, as a system call does. No two threads share one.
        fn next_sequence(&mut self) {
            self.at.sequence += 2;
            self.at.steps = 0;
        }

        /// Runs a `push` of something with the stack pointer at `stack`.
        fn push(&mut self, stack: u64) {
            let below = stack - self.pointer();
            self.access(TtdAccessKind::Write, below, self.pointer(), 0x7777);
            self.step(0x6600, 1, 0x53);
        }

        /// Starts a function, which has its return address at `slot`.
        fn starts(&mut self, function: u64, place: u64, slot: u64) -> usize {
            self.calls.push(TtdCall {
                function: String::new(),
                function_address: function,
                return_address: place,
                return_value: None,
                return_unread: false,
                parameters: Vec::new(),
                thread_id: self.id,
                unique_thread_id: self.id,
                start: self.at,
                end: None,
            });
            self.truth.push(Truth {
                slot,
                returned: None,
                given_up: false,
            });
            match self.start {
                Starts::Push => {
                    let above = slot + self.pointer();
                    self.access(TtdAccessKind::Write, above, self.pointer(), 0x7777);
                    self.step(0x6605, 5, 0x0008_245c_8948);
                    self.push(slot);
                }
                Starts::Room => {
                    self.step(0x6610, 3, 0x0018_ec83);
                    self.push(slot - 0x18);
                }
                Starts::Aligned => {
                    self.step(0x6620, 3, 0x00f0_e483);
                    self.push(slot - 8);
                }
                Starts::Late => {
                    (0..NEAR).for_each(|_| self.step(0x6620, 2, 0xd08b));
                    self.push(slot);
                }
            }
            self.calls.len() - 1
        }

        /// Calls `function`, to return to `place`.
        fn call(&mut self, place: u64, function: u64) -> usize {
            let slot = self.stack - self.pointer();
            self.access(TtdAccessKind::Write, slot, self.pointer(), place);
            self.step(place - 5, 5, 0xe8);
            if self.way == AWAY {
                self.next_sequence();
            } else {
                (0..self.way).for_each(|_| self.step(0x6500, 3, 0x89));
            }
            let call = self.starts(function, place, slot);
            let calls = vec![call];
            self.live.push(Live { calls, slot });
            self.stack = slot - 0x30;
            call
        }

        /// Jumps from the function just called to another, as one of `kernel32`'s does.
        fn jump(&mut self, function: u64) -> usize {
            self.step(0x6100, 6, 0x25ff);
            let Live { calls, slot } = self.live.last().unwrap();
            let place = self.calls[calls[0]].return_address;
            let call = self.starts(function, place, *slot);
            self.live.last_mut().unwrap().calls.push(call);
            call
        }

        fn returns(&mut self) {
            self.returns_by(self.live.last().unwrap().slot);
        }

        /// Returns from the last call by way of `slot`, to where the function moved the address.
        fn returns_by(&mut self, slot: u64) {
            let Live { calls, slot: own } = self.live.pop().unwrap();
            let place = self.calls[calls[0]].return_address;
            if slot != own {
                self.access(TtdAccessKind::Write, slot, self.pointer(), place);
                self.step(0x6200, 1, 0x51);
            }
            self.access(TtdAccessKind::Read, slot, self.pointer(), place);
            // `repz ret`, or `rex.W ret`.
            self.step(0x6300, 2, if self.x86 { 0xc3f3 } else { 0xc348 });
            self.stack = own + self.pointer();
            for call in calls {
                self.truth[call].returned = Some(self.at);
            }
            self.arrives(place);
        }

        /// TTD's rule: a call's end is the first arrival at its return address, and there is none
        /// where the stack pointer is still below it then.
        fn arrives(&mut self, place: u64) {
            for (call, truth) in self.calls.iter_mut().zip(&mut self.truth) {
                if call.return_address == place && call.end.is_none() && !truth.given_up {
                    truth.given_up = self.stack < truth.slot;
                    call.end = (!truth.given_up).then_some(self.at);
                    // One of the functions returns something that is not read.
                    call.return_unread = call.end.is_some() && call.function_address == 0x3100;
                    call.return_value = call.end.filter(|_| !call.return_unread).map(|_| 1);
                }
            }
        }

        /// The frame of the function that made the first call after `stay` of them.
        fn frame(&self, stay: usize) -> u64 {
            self.live[stay].slot + self.pointer()
        }

        /// Calls the unwinder, to leave all but the first `stay` calls.
        fn unwinds(&mut self, stay: usize) {
            let frame = self.frame(stay);
            let call = self.call(UNWIND, 0x7a00);
            let start = self.calls[call].start;
            self.unwinds.push(Unwind { start, frame });
            self.work(2);
        }

        /// Raises an exception that is caught with the first `stay` calls left.
        fn raises(&mut self, stay: usize, place: u64) {
            self.raises_and_stays(stay, stay, place);
        }

        /// The same, but a `__finally` block that the unwinder runs on the way returns from a
        /// function further down, so that the first `stay` calls are left.
        fn raises_and_stays(&mut self, caught: usize, stay: usize, place: u64) {
            self.stack -= 0x40;
            // A handler that does not want it, and one that does.
            self.call(DISPATCH, 0x7800);
            self.returns();
            self.call(DISPATCH, 0x7800);
            self.call(HANDLE, 0x7900);
            self.unwinds(caught);
            if self.x86 && caught == stay {
                // The unwinder comes back there, and so does its caller.
                self.returns();
                self.returns();
            } else if caught != stay && !self.x86 {
                self.unwinds(stay);
            }
            self.goes_on(stay, place);
        }

        /// Goes on at `place` with the first `stay` calls left.
        fn goes_on(&mut self, stay: usize, place: u64) {
            self.stack = self.frame(stay);
            self.live.truncate(stay);
            if self.x86 {
                self.step(0x6400, 2, 0xe0ff);
            } else {
                // It is an `iretq`, which has read the address, as a return has.
                self.access(TtdAccessKind::Read, self.stack - 0x80, 8, place);
                self.step(0x6400, 2, 0xcf48);
            }
            self.arrives(place);
            self.work(1);
        }

        /// Which of `calls` have an end once they are checked, where only they were listed, and how
        /// many queries that takes. TTD gave each of them one.
        fn ended(&self, calls: &[usize]) -> (Vec<bool>, usize) {
            let listed: Vec<_> = calls.iter().map(|&it| self.calls[it].clone()).collect();
            let returned = |it: &TtdCall| it.return_value.is_some() || it.return_unread;
            assert!(listed.iter().all(|it| it.end.is_some() && returned(it)));
            let (checked, queries) = check(listed, &[self], usize::MAX);
            let ended = checked.unwrap().into_iter().map(|it| {
                assert_eq!(returned(&it), it.end.is_some());
                it.end.is_some()
            });
            (ended.collect(), queries)
        }
    }

    /// Has [`EndCheck`] go over `calls` of `threads`, with up to `queries` of them. `Err` is with
    /// what it leaves of the calls where it needs more.
    fn check(
        mut calls: Vec<TtdCall>,
        threads: &[&Thread],
        queries: usize,
    ) -> (Result<Vec<TtdCall>, Vec<TtdCall>>, usize) {
        let mut accesses: Vec<_> = threads.iter().flat_map(|it| it.accesses.clone()).collect();
        accesses.sort_by_key(|access| access.start);
        let mut asked = 0;
        let unwinds = threads.iter().map(|it| (it.id, it.unwinds.clone()));
        let mut check = EndCheck {
            unwinds: unwinds.collect(),
            accesses: |addresses: std::ops::Range<u64>,
                       positions: std::ops::Range<TtdPosition>,
                       kinds: &str| {
                assert!(!addresses.is_empty() && !positions.is_empty());
                asked += 1;
                let mut found = accesses.clone();
                found.retain(|access| {
                    let kind = match access.kind {
                        TtdAccessKind::Read => 'r',
                        TtdAccessKind::Write => 'w',
                        _ => 'e',
                    };
                    let last = access.address + access.size - 1;
                    kinds.contains(kind)
                        && positions.contains(&access.start)
                        && (access.address < addresses.end && last >= addresses.start)
                });
                if asked > queries { Err(()) } else { Ok(found) }
            },
        };
        let checked = check.take_back(&mut calls);
        (checked.map(|()| calls.clone()).map_err(|()| calls), asked)
    }

    #[test]
    fn test_a_call_that_an_exception_left_has_no_end() {
        for x86 in [false, true] {
            // Another from the same place returned, both by way of a thunk.
            let mut thread = Thread::new(1, x86);
            thread.way = 2;
            let left = thread.call(0x2000, 0x3000);
            thread.raises(1, ELSEWHERE);
            let next = thread.call(0x2000, 0x3000);
            thread.returns();
            assert_eq!(thread.calls[left].end, thread.calls[next].end);
            assert_eq!(thread.ended(&[left, next]), (vec![false, true], 3));

            // One of another function did, so that no two calls of one have the same end.
            let mut thread = Thread::new(1, x86);
            let left = thread.call(0x2000, 0x3100);
            thread.raises(1, ELSEWHERE);
            let next = thread.call(0x2000, 0x3000);
            thread.returns();
            assert_eq!(thread.ended(&[left, next]).0, [false, true]);

            // None did. The `catch` block goes on at the instruction after the call.
            let mut thread = Thread::new(1, x86);
            let left = thread.call(0x2000, 0x3000);
            thread.raises(1, 0x2000);
            assert_eq!(thread.ended(&[left]), (vec![false], 2));

            // The same, where how it starts does not tell where its return address is.
            let mut thread = Thread::new(1, x86);
            thread.start = Starts::Late;
            let left = thread.call(0x2000, 0x3000);
            thread.raises(1, 0x2000);
            assert_eq!(thread.ended(&[left]).0, [false]);

            // One did that starts in a way that does not tell where its return address is.
            for start in [Starts::Aligned, Starts::Late] {
                let mut thread = Thread::new(1, x86);
                let left = thread.call(0x2000, 0x3100);
                thread.raises(1, ELSEWHERE);
                thread.start = start;
                let next = thread.call(0x2000, 0x3000);
                thread.returns();
                assert_eq!(thread.ended(&[left, next]).0, [false, true]);
            }

            // The one that caught it did, which had been called from there too.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            let left = thread.call(0x2000, 0x3000);
            thread.raises(2, ELSEWHERE);
            thread.returns();
            assert_eq!(thread.ended(&[first, left]).0, [true, false]);

            // The same, and the one that returned is not listed.
            assert_eq!(thread.ended(&[left]).0, [false]);

            // Each is of a function that another jumped to, the first from a call further down.
            let mut thread = Thread::new(1, x86);
            thread.call(0x2000, 0x3000);
            thread.call(0x2000, 0x3000);
            let left = thread.jump(0x3800);
            thread.raises(2, ELSEWHERE);
            let next = thread.jump(0x3800);
            thread.returns();
            assert_eq!(thread.ended(&[left, next]).0, [false, true]);

            // Many were left from one place, which takes fewer queries than there are of them.
            let mut thread = Thread::new(1, x86);
            let mut calls = Vec::new();
            for _ in 0..9 {
                calls.push(thread.call(0x2000, 0x3000));
                thread.raises(1, ELSEWHERE);
            }
            calls.push(thread.call(0x2000, 0x3000));
            thread.returns();
            let ended = [&[false; 9][..], &[true]].concat();
            assert_eq!(thread.ended(&calls), (ended, 3));

            // As many were, and the call that they were all made in returned.
            let mut thread = Thread::new(1, x86);
            let mut calls = vec![thread.call(0x2000, 0x3000)];
            for _ in 0..9 {
                calls.push(thread.call(0x2000, 0x3000));
                thread.raises(2, ELSEWHERE);
            }
            thread.returns();
            let ended = [&[true][..], &[false; 9]].concat();
            assert_eq!(thread.ended(&calls), (ended, 15));

            // The call instruction is far back from where the function starts.
            for way in [NEAR + 8, AWAY] {
                let mut thread = Thread::new(1, x86);
                thread.way = way;
                let left = thread.call(0x2000, 0x3000);
                thread.raises(1, ELSEWHERE);
                let next = thread.call(0x2000, 0x3100);
                thread.returns();
                assert_eq!(thread.ended(&[left, next]).0, [false, true]);
            }

            // It was left without the unwinder, and the next call shows that.
            let mut thread = Thread::new(1, x86);
            let left = thread.call(0x2000, 0x3000);
            thread.goes_on(1, ELSEWHERE);
            let next = thread.call(0x2000, 0x3000);
            thread.returns();
            assert_eq!(thread.ended(&[left, next]), (vec![false, true], 3));
        }
    }

    #[test]
    fn test_a_call_that_returned_keeps_its_end() {
        for x86 in [false, true] {
            // No exception, and a function that jumps to another: nothing is asked.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            let second = thread.jump(0x3100);
            thread.returns();
            assert_eq!(thread.calls[first].end, thread.calls[second].end);
            assert_eq!(thread.ended(&[first, second]), (vec![true; 2], 0));

            // It jumps to itself, so that both calls are of one function.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            let second = thread.jump(0x3000);
            thread.returns();
            assert_eq!(thread.ended(&[first, second]).0, [true; 2]);

            // One was raised and caught further down. It is one query for each.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            let second = thread.jump(0x3100);
            thread.call(0x2100, 0x3200);
            thread.raises(2, ELSEWHERE);
            thread.returns();
            assert_eq!(thread.ended(&[first, second]), (vec![true; 2], 2));
            // It may go to right where the return address is.
            thread.unwinds[0].frame = thread.truth[first].slot;
            assert_eq!(thread.ended(&[first, second]), (vec![true; 2], 2));

            // The unwinder itself, which comes back on x86.
            let unwinder = thread
                .calls
                .iter()
                .position(|it| it.function_address == 0x7a00);
            if x86 {
                assert_eq!(thread.ended(&[unwinder.unwrap()]), (vec![true], 0));
            }

            // It was caught before the jump, so that there is only the first one to ask about.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            thread.call(0x2100, 0x3200);
            thread.raises(2, ELSEWHERE);
            let second = thread.jump(0x3100);
            thread.returns();
            assert_eq!(thread.ended(&[first, second]), (vec![true; 2], 1));

            // The function that jumps had called from the same place first, and that call came back
            // or was left. The one that it jumps to catches something too, or does not.
            for (left, catches) in [(false, true), (true, true), (true, false)] {
                let mut thread = Thread::new(1, x86);
                thread.call(0x2000, 0x3000);
                let down = thread.call(0x2000, 0x3800);
                if left {
                    thread.raises(2, ELSEWHERE);
                } else {
                    thread.returns();
                }
                let call = thread.jump(0x3800);
                if catches {
                    thread.call(0x2100, 0x3200);
                    thread.raises(2, ELSEWHERE);
                }
                thread.returns();
                assert_eq!(thread.ended(&[call]).0, [true]);
                if left {
                    assert_eq!(thread.ended(&[down, call]).0, [false, true]);
                }
            }

            // It was to be caught further up, and a `__finally` block returned on the way.
            let mut thread = Thread::new(1, x86);
            let call = thread.call(0x2000, 0x3000);
            thread.call(0x2100, 0x3200);
            thread.raises_and_stays(1, 2, ELSEWHERE);
            thread.returns();
            assert_eq!(thread.ended(&[call]).0, [true]);

            // The same, with another thread making the same call meanwhile.
            let mut thread = Thread::new(1, x86);
            let call = thread.call(0x2000, 0x3000);
            thread.call(0x2100, 0x3200);
            thread.raises_and_stays(1, 2, ELSEWHERE);
            let mut other = Thread::new(2, x86);
            other.call(0x2000, 0x3000);
            other.returns();
            thread.next_sequence();
            thread.returns();
            let listed = vec![thread.calls[call].clone()];
            assert!(listed[0].end.is_some());
            let (checked, _) = check(listed, &[&thread, &other], usize::MAX);
            assert!(checked.unwrap()[0].end.is_some());

            // It moved its return address, after it had caught what another call from the same place
            // was left by. That it was not the other one's is not seen.
            let mut thread = Thread::new(1, x86);
            let first = thread.call(0x2000, 0x3000);
            let left = thread.call(0x2000, 0x3000);
            thread.raises(2, ELSEWHERE);
            thread.returns_by(thread.stack + 8);
            assert_eq!(thread.ended(&[first, left]).0, [true; 2]);

            // One was raised and caught further down, and where the return address was cannot be
            // told.
            for start in [Starts::Aligned, Starts::Late] {
                let mut thread = Thread::new(1, x86);
                thread.start = start;
                let call = thread.call(0x2000, 0x3000);
                thread.call(0x2100, 0x3200);
                thread.raises(2, ELSEWHERE);
                thread.returns();
                assert_eq!(thread.ended(&[call]).0, [true]);
            }

            // What came before an end at the first step of a sequence is not known.
            let mut thread = Thread::new(1, x86);
            let call = thread.call(0x2000, 0x3000);
            thread.goes_on(1, ELSEWHERE);
            let next = thread.call(0x2000, 0x3000);
            thread.stack = thread.frame(1);
            thread.next_sequence();
            thread.arrives(0x2000);
            assert_eq!(thread.ended(&[call, next]), (vec![true; 2], 0));
        }
    }

    #[test]
    fn test_an_unwind_on_another_stack_does_not_take_a_call_s_end() {
        // A call waits on one stack while the thread runs on another, further up or down.
        for to in [0x8_0000, 0x18_0000] {
            let mut thread = Thread::new(1, false);
            let waits = thread.call(0x2000, 0x3000);
            let (own, slot) = (thread.stack, thread.live[1].slot);
            thread.stack = to;
            thread.call(0x2100, 0x3100);
            thread.call(0x2200, 0x3200);
            thread.raises(3, ELSEWHERE);
            thread.returns();
            thread.live.truncate(2);
            (thread.stack, thread.live[1].slot) = (own, slot);
            thread.returns();
            assert_eq!(thread.ended(&[waits]).0, [true], "{to:#x}");
            // Nor does one that is to leave every call, if this one returned all the same. It takes
            // more to tell than where that went.
            thread.unwinds[0].frame = 0;
            let (ended, queries) = thread.ended(&[waits]);
            assert!(ended[0] && queries > 1, "{to:#x}: {queries}");
        }
    }

    #[test]
    fn test_a_check_that_is_stopped_keeps_the_calls_before_the_one_it_was_on() {
        let mut thread = Thread::new(1, false);
        let mut left = Vec::new();
        for _ in 0..2 {
            thread.call(0x2100, 0x3100);
            thread.returns();
            left.push(thread.call(0x2000, 0x3000));
            thread.raises(1, 0x2000);
        }
        let (whole, _) = check(thread.calls.clone(), &[&thread], usize::MAX);
        let whole = whole.unwrap();
        assert_eq!((whole[left[0]].end, whole[left[1]].end), (None, None));
        // The next in doubt is the handler's second call, which did not return either.
        for (queries, kept) in [(0, left[0]), (1, left[0]), (2, left[0] + 2)] {
            let (stopped, _) = check(thread.calls.clone(), &[&thread], queries);
            assert_eq!(stopped.unwrap_err(), whole[..kept], "{queries}");
        }

        // They are asked about in the order they started, though the second ends first.
        let mut thread = Thread::new(1, false);
        thread.call(0x2000, 0x3000);
        thread.call(0x2100, 0x3100);
        thread.raises(2, 0x2100);
        thread.returns();
        for (queries, kept) in [(0, 1), (1, 2), (2, 2)] {
            let (stopped, _) = check(thread.calls.clone(), &[&thread], queries);
            assert_eq!(stopped.unwrap_err(), thread.calls[..kept], "{queries}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "an hour long, and the tests above run the same code")]
    fn test_the_ends_that_are_left_are_those_that_are_true() {
        let (mut kept, mut taken) = (0, 0);
        for seed in 1..=400 {
            // Numbers that are the same each time.
            let mut state: u64 = seed * 0x9e37_79b9;
            let mut pick = |below: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % below as u64) as usize
            };
            // In one recording of four there is what cannot be told.
            let told = seed % 4 != 0;
            let mut threads = [1, 2].map(|id| Thread::new(id, seed % 8 < 4));
            for _ in 0..80 {
                let thread = &mut threads[pick(2)];
                let live = thread.live.len();
                let place = 0x2000 + 0x100 * pick(3) as u64;
                let on = [place, ELSEWHERE][pick(2)];
                thread.way = [0, 2, 12, AWAY][pick(4)];
                let starts = [Starts::Push, Starts::Room, Starts::Aligned, Starts::Late];
                thread.start = starts[pick(if told { 2 } else { 4 })];
                match pick(12) {
                    0..=3 if live < 7 => {
                        thread.call(place, 0x3000 + 0x100 * pick(2) as u64);
                    }
                    4 | 5 if live > 1 => thread.returns(),
                    6 => {
                        // A helper that ends its caller's frame, and moves its own way back.
                        thread.call(0x2f00, 0x3900);
                        thread.returns_by(thread.stack + 8);
                    }
                    7 if live > 1 => thread.raises(1 + pick(live - 1), on),
                    8 if live > 2 => {
                        let stay = 2 + pick(live - 2);
                        thread.raises_and_stays(1 + pick(stay - 1), stay, on);
                    }
                    9 if live > 1 => {
                        thread.jump(0x3000 + 0x800 * pick(2) as u64);
                    }
                    10 if live > 1 && !told => thread.returns_by(thread.stack + 8),
                    _ => {
                        thread.work(1);
                        thread.next_sequence();
                    }
                }
            }
            // A listing has only the functions that were asked for.
            let listed = 1 + pick(7);
            let all = threads.iter().flat_map(|it| it.calls.iter().zip(&it.truth));
            let mut all: Vec<_> = all.collect();
            all.retain(|(call, _)| listed & (1 << (call.function_address / 0x100 % 3)) != 0);
            all.sort_by_key(|(call, _)| call.start);
            let calls = all.iter().map(|(call, _)| (*call).clone()).collect();
            let (checked, _) = check(calls, &[&threads[0], &threads[1]], usize::MAX);
            for (found, (call, truth)) in checked.unwrap().iter().zip(all) {
                let end = call.end.filter(|end| truth.returned == Some(*end));
                // One that is not the call's may be left where that cannot be told.
                if told || end.is_some() {
                    assert_eq!(found.end, end, "{seed}: {call:?}");
                }
                kept += usize::from(end.is_some());
                taken += usize::from(found.end.is_none() && call.end.is_some());
            }
        }
        // It is of both kinds.
        assert!(kept > taken && taken > 20, "{kept} and {taken}");
    }
}
