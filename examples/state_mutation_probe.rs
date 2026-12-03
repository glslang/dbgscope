//! Native smoke probe for the typed state-mutation surface.
//!
//! It launches a sacrificial process stopped at its loader breakpoint, changes and restores one
//! stack word and one full integer register, toggles a breakpoint, and changes/restores both
//! categories of event filter. Run it on each engine architecture after changing these APIs:
//!
//! ```text
//! cargo run --example state_mutation_probe
//! ```

use std::error::Error;

use dbgscope::dbgeng::{
    BreakpointAt, BreakpointSpec, DebugEngine, EventFilter, EventFilterContinuation,
    EventFilterExecution, EventFilterKind,
};

const PROBE_EXCEPTION: u32 = 0xe042_4242;

fn filters(engine: &DebugEngine) -> Result<(), Box<dyn Error>> {
    let before = engine.event_filters()?;
    println!("{} event filters", before.len());

    let event = before
        .iter()
        .find(|filter| {
            filter.kind == EventFilterKind::SpecificEvent
                && !matches!(
                    filter.execution,
                    EventFilterExecution::Unknown(_) | EventFilterExecution::Remove
                )
                && !matches!(filter.continuation, EventFilterContinuation::Unknown(_))
        })
        .ok_or("the engine exposed no mutable specific-event filter")?
        .clone();
    let changed_execution = match event.execution {
        EventFilterExecution::Break => EventFilterExecution::Output,
        _ => EventFilterExecution::Break,
    };
    let changed =
        engine.set_specific_event_filter(event.index, changed_execution, event.continuation)?;
    assert_eq!(changed.readback_error, None);
    assert_eq!(
        changed.filter.as_ref().map(|filter| filter.execution),
        Some(changed_execution)
    );
    let restored =
        engine.set_specific_event_filter(event.index, event.execution, event.continuation)?;
    assert_eq!(restored.readback_error, None);
    let restored = restored.filter.ok_or("the event filter was not restored")?;
    assert_eq!(restored.execution, event.execution);
    assert_eq!(restored.continuation, event.continuation);
    println!("specific event {} changed and restored", event.index);

    let previous_exception = before
        .iter()
        .find(|filter| filter.exception_code == Some(PROBE_EXCEPTION))
        .cloned();
    let changed = engine.set_exception_filter(
        PROBE_EXCEPTION,
        EventFilterExecution::Break,
        EventFilterContinuation::NotHandled,
    )?;
    assert_eq!(changed.readback_error, None);
    let changed = changed
        .filter
        .ok_or("the probe exception was not installed")?;
    assert_eq!(changed.exception_code, Some(PROBE_EXCEPTION));
    assert_eq!(changed.execution, EventFilterExecution::Break);
    assert_eq!(changed.continuation, EventFilterContinuation::NotHandled);

    match previous_exception {
        Some(EventFilter {
            execution,
            continuation,
            ..
        }) => {
            let restored = engine.set_exception_filter(PROBE_EXCEPTION, execution, continuation)?;
            assert_eq!(restored.readback_error, None);
            let restored = restored
                .filter
                .ok_or("the pre-existing probe exception was not restored")?;
            assert_eq!(restored.execution, execution);
            assert_eq!(restored.continuation, continuation);
        }
        None => {
            let removed = engine.set_exception_filter(
                PROBE_EXCEPTION,
                EventFilterExecution::Remove,
                EventFilterContinuation::NotHandled,
            )?;
            assert_eq!(removed.filter, None);
            assert_eq!(removed.readback_error, None);
        }
    }
    println!("exception {PROBE_EXCEPTION:#010x} changed and restored");
    Ok(())
}

fn memory(engine: &DebugEngine) -> Result<(), Box<dyn Error>> {
    let stack = engine
        .integer_register("rsp")
        .or_else(|_| engine.integer_register("sp"))?;
    let before = engine.read_memory(stack, 8)?;
    let mut requested = before.clone();
    requested[0] ^= 0x5a;
    let wrote = engine.write_memory(stack, &requested)?;
    assert!(wrote.complete());
    assert_eq!(engine.read_memory(stack, requested.len())?, requested);
    let restored = engine.write_memory(stack, &before)?;
    assert!(restored.complete());
    assert_eq!(engine.read_memory(stack, before.len())?, before);
    println!("memory at {stack:#x} changed and restored");
    Ok(())
}

fn register(engine: &DebugEngine) -> Result<(), Box<dyn Error>> {
    let (name, before) = match engine.integer_register("x0") {
        Ok(value) => ("x0", value),
        Err(_) => ("rax", engine.integer_register("rax")?),
    };
    let requested = before ^ 0x5a5a;
    let changed = engine.write_integer_register(name, requested)?;
    assert_eq!(changed.previous, before);
    assert_eq!(changed.observed, Some(requested));
    assert_eq!(changed.readback_error, None);
    let restored = engine.write_integer_register(name, before)?;
    assert_eq!(restored.previous, requested);
    assert_eq!(restored.observed, Some(before));
    assert_eq!(restored.readback_error, None);
    println!("register {name} changed and restored");
    Ok(())
}

fn breakpoint(engine: &DebugEngine) -> Result<(), Box<dyn Error>> {
    let set = engine.set_breakpoint(&BreakpointSpec::code(BreakpointAt::Address(
        engine.instruction_pointer()?,
    )))?;
    let id = set.breakpoint.id;
    engine.enable_breakpoint(id, false)?;
    assert!(
        !engine
            .breakpoints()?
            .into_iter()
            .find(|held| held.id == id)
            .ok_or("the disabled breakpoint disappeared")?
            .enabled
    );
    engine.enable_breakpoint(id, true)?;
    assert!(
        engine
            .breakpoints()?
            .into_iter()
            .find(|held| held.id == id)
            .ok_or("the enabled breakpoint disappeared")?
            .enabled
    );
    engine.remove_breakpoint(id)?;
    println!("breakpoint {id} disabled, enabled, and removed");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let engine = DebugEngine::new();
    engine.launch_process("cmd.exe /c ping -n 60 127.0.0.1")?;
    filters(&engine)?;
    memory(&engine)?;
    register(&engine)?;
    breakpoint(&engine)?;
    engine.end_session()?;
    println!("state mutation probe passed");
    Ok(())
}
