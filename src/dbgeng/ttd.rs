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
//! `@$curprocess.TTD`, `@$curthread.TTD`). So there is nothing for a quote or a semicolon in a
//! pattern to break out of.
//!
//! Measured 2026-12-14 on an ARM64 host (dbgeng 10.0.29617.1000, TTD 1.11.610.0) against a
//! purpose-built recording, and the basis of every shape read below:
//!
//! * a call record carries `ThreadId`, `UniqueThreadId`, `TimeStart`/`TimeEnd`, `Function` (a
//!   string), `FunctionAddress`, `ReturnAddress`, `RawReturnValue` and `RawParameters` (four
//!   words by default — `TTD.DefaultParameterCount` — or as many as the function's symbols
//!   declare). The `Raw` forms are read because the others are typed objects when the symbols
//!   carry types, and a function declared to return nothing has an empty `RawReturnValue`;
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
    IDataModelManager, IIterableConcept, IModelIterator, IStringDisplayableConcept, ObjectError,
    ObjectIntrinsic, ObjectNoValue, ObjectSynthetic,
};
use windows::Win32::System::Variant::{VARIANT, VT_BSTR};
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtdCall {
    /// The function as the model names it, `module!name`.
    pub function: String,
    pub function_address: u64,
    pub return_address: u64,
    /// The raw return register, or `None` when the function's symbols say it returns nothing —
    /// measured: a Rust function returning `()` has no `ReturnValue` at all and an empty
    /// `RawReturnValue`. A function with no type information always has one, since nothing says
    /// otherwise; whether it means anything is the caller's knowledge of the function.
    pub return_value: Option<u64>,
    /// The argument words the model read at the call, by the platform's calling convention: as
    /// many as the function's symbols declare when they carry types (one for a measured one-argument
    /// Rust function), and otherwise `TTD.DefaultParameterCount` of them, which is four.
    pub parameters: Vec<u64>,
    /// The operating system's id for the thread.
    pub thread_id: u32,
    /// TTD's own id for the thread, which, unlike `thread_id`, is never reused in a recording.
    pub unique_thread_id: u32,
    /// The call, before the callee's first instruction runs.
    pub start: TtdPosition,
    /// The return.
    pub end: TtdPosition,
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
fn collect_listing<I, T, E>(
    mut next: impl FnMut() -> Result<Option<I>, E>,
    read: impl Fn(&I) -> Result<T, E>,
    limit: usize,
    mut stop: impl FnMut() -> bool,
) -> (Vec<T>, u64, Result<Walked, E>) {
    let mut records = Vec::new();
    let mut total = 0u64;
    loop {
        if stop() {
            return (records, total, Ok(Walked::Stopped));
        }
        let item = match next() {
            Ok(Some(item)) => item,
            Ok(None) => return (records, total, Ok(Walked::Exhausted)),
            Err(error) => return (records, total, Err(error)),
        };
        total += 1;
        if records.len() < limit {
            match read(&item) {
                Ok(record) => records.push(record),
                Err(error) => return (records, total, Err(error)),
            }
        }
    }
}

/// The data model's manager, which is what makes the argument objects a method call takes.
fn model_manager(engine: &DebugEngine) -> windows::core::Result<IDataModelManager> {
    let access: IHostDataModelAccess = engine.client.cast()?;
    let mut manager = None;
    let mut host = None;
    unsafe { access.GetDataModel(&mut manager, &mut host) }?;
    manager.ok_or_else(|| windows::core::Error::from_hresult(E_UNEXPECTED))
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

/// Every item of an iterable value, as integers.
fn model_u64s(collection: &IModelObject) -> windows::core::Result<Vec<u64>> {
    let iterator = iterator_of(collection)?;
    let mut values = Vec::new();
    while let Some(item) = next_item(&iterator)? {
        values.push(model_u64(&item)?);
    }
    Ok(values)
}

fn read_call(object: &IModelObject) -> windows::core::Result<TtdCall> {
    Ok(TtdCall {
        function: key_string(object, "Function")?,
        function_address: key_u64(object, "FunctionAddress")?,
        return_address: key_u64(object, "ReturnAddress")?,
        return_value: raw_return_value(object)?,
        parameters: model_u64s(&model_key(object, "RawParameters")?)?,
        thread_id: key_u32(object, "ThreadId")?,
        unique_thread_id: key_u32(object, "UniqueThreadId")?,
        start: key_position(object, "TimeStart")?,
        end: key_position(object, "TimeEnd")?,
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

/// A call's `RawReturnValue`, or `None` where there is no value to read — see
/// [`TtdCall::return_value`]. Only absence is `None`: a value that is there and is not an integer
/// is an error, as everywhere else here.
fn raw_return_value(object: &IModelObject) -> windows::core::Result<Option<u64>> {
    let Ok(value) = model_key(object, "RawReturnValue") else {
        return Ok(None);
    };
    if unsafe { value.GetKind() }? == ObjectNoValue {
        return Ok(None);
    }
    model_u64(&value).map(Some)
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
    /// first `limit` records and counts the rest.
    ///
    /// **Bounded twice, because the two halves are different calls.** The walk checks the clock
    /// and the host's request before each item — the move `read_memory_bounded` makes between
    /// chunks, and certain to work because it is this crate's own loop. A single item can still be
    /// slow: the first `GetNext` is where the model runs the query, which on a long recording is
    /// most of the cost. So the same watchdog the bounded commands arm `SetInterrupt`s the engine
    /// at the deadline as well. **Whether that interrupt reaches a data-model query in progress is
    /// unmeasured**, so a query that blocks in one call may outlive its bound by that call; the
    /// listing then says it was cut short, from the watchdog's own flag, rather than claiming a
    /// bound it did not keep.
    fn ttd_listing<T>(
        &self,
        what: &'static str,
        timeout_ms: u32,
        limit: usize,
        query: impl FnOnce(&Self) -> windows::core::Result<IModelObject>,
        read: impl Fn(&IModelObject) -> windows::core::Result<T>,
    ) -> Result<TtdListing<T>, DbgEngError> {
        self.require_replay()?;
        let operation = self.begin_operation();
        self.drain_an_unowned_break(Some(operation.id));
        let bound = Duration::from_millis(u64::from(timeout_ms));
        let started = Instant::now();
        let watchdog = (timeout_ms > 0).then(|| {
            let handle = self.interrupt_handle();
            Watchdog::arm(bound, move || {
                let _ = handle.break_in_only();
            })
        });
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
            ),
            Err(error) => (Vec::new(), 0, Err(error)),
        };
        let by_watchdog = watchdog.is_some_and(Watchdog::disarm);
        let cut_short = operation.cut_short_by(by_watchdog || past_deadline, timeout_ms);
        if by_watchdog {
            // The watchdog's break may still be pending if no engine call consumed it.
            let _ = self.interrupted();
        }
        match (walked, cut_short) {
            // Finished: the count is exact whatever raced the end of it.
            (Ok(Walked::Exhausted), _) => Ok(TtdListing {
                records,
                total,
                complete: true,
                cut_short: None,
            }),
            (Ok(Walked::Stopped), cut_short) | (Err(_), cut_short @ Some(_)) => Ok(TtdListing {
                records,
                total,
                complete: false,
                // `Stopped` is only ever the clock or a request, so this is never `None` — but a
                // request taken between the walk's look and `cut_short_by`'s is still reported as
                // one rather than invented.
                cut_short: cut_short.or(Some(Interruption::OnRequest)),
            }),
            (Err(source), None) => Err(DbgEngError::Context {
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
        self.ttd_listing(
            "querying TTD calls",
            timeout_ms,
            limit,
            |engine| {
                let manager = model_manager(engine)?;
                let arguments = patterns
                    .iter()
                    .map(|pattern| string_argument(&manager, pattern))
                    .collect::<windows::core::Result<Vec<_>>>()?;
                invoke(&engine.ttd_root("@$cursession.TTD")?, "Calls", &arguments)
            },
            read_call,
        )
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
        let letters = access.letters();
        let read = || -> windows::core::Result<Vec<TtdMemoryAccess>> {
            let manager = model_manager(self)?;
            let arguments = [
                u64_argument(&manager, addresses.start)?,
                u64_argument(&manager, addresses.end)?,
                string_argument(&manager, &letters)?,
                string_argument(&manager, &from.to_string())?,
                string_argument(&manager, &to.to_string())?,
            ];
            let accesses = invoke(
                &self.ttd_root("@$cursession.TTD")?,
                "MemoryForPositionRange",
                &arguments,
            )?;
            let iterator = iterator_of(&accesses)?;
            let mut out = Vec::new();
            while let Some(item) = next_item(&iterator)? {
                out.push(read_access_at(&item)?);
            }
            Ok(out)
        };
        read().map_err(|source| DbgEngError::Context {
            operation: format!("reading the memory accesses in [{from}, {to})"),
            source,
        })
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
        let (records, total, walked) = collect_listing(source(5), |&n| Ok(n * 10), 2, || false);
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
        );
        assert_eq!(walked, Err("broken"));
    }
}
