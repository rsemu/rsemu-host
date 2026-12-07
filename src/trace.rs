//! Collecting a run's counters into a [`Table`] somebody can read.
//!
//! [`crate::core::trace`] is the counter core: channels, a static array, and a
//! two-column rendering. This module is the other half — the part that knows
//! about a *machine*, walks it when the run ends, and turns what it finds into
//! rows.
//!
//! # Why the interesting numbers need no hook at all
//!
//! The tree already counts almost everything anybody has wanted. `jit::
//! DispatchStats` has counted block entries, chained entries, lookups and
//! translations since the block cache landed; `cpu::x86::JitStats` and
//! `cpu::arm::a64::JitStats` add retired-inside-a-block against interpreted.
//! Those numbers are why `docs/platforms/pc64.md` can say "364 481 972 blocks
//! executed from 132 053 translations, 311 713 835 of them (86%) reached by
//! following a patched exit".
//!
//! What did not exist was any way to **get them out of a process**. They are
//! reachable from a `&X86`, and a built machine hands back `Arc<dyn Device>`;
//! every figure in those documents was therefore read by hand out of a private
//! patch that was reverted afterwards. So the first thing this module does is
//! not to add counters but to open a door to the ones already there — which is
//! also why the `cpu` channel costs the block-entry path *nothing*: it reads a
//! `u64` once, after the guest has stopped.
//!
//! # How it gets hold of a processor
//!
//! Through each core family's [`TraceHook`]: `Device` has no `Any` in its
//! supertrait chain, so there is no route from a `dyn Device` to a concrete
//! core, and a hook takes its handle at construction instead
//! ([`core::trace::cpu`](crate::core::trace::cpu) has the whole story). The
//! hooks live with their cores (`cpu::<x>::trace`) and are registered into a
//! [`Catalog`](crate::machine::Catalog); [`install_hooks`] runs the ones it is
//! handed and files them with the build's host objects, and [`collect`] finds
//! them there. So this module names no core, and [`install`], which installs
//! every hook this build has, is the umbrella's.
//!
//! # What is not here
//!
//! A reason for each quantum boundary, which needs a "why did this round end"
//! type `core::sched` has not grown. `docs/testing/tracing.md` specifies it
//! precisely enough to apply.
//!
//! Per-region MMIO counts *are* here, and they are the exception to everything
//! above: the only channel whose numbers are pushed from a hook rather than
//! read off the machine, because an MMIO access leaves no trace on any object
//! this module can reach afterwards. `core::space::flat` interns each aperture
//! when it flattens and counts into `core::trace`'s per-region array from the
//! three dispatch arms that end in a `MemOps` call. What that costs — nothing
//! at all on the RAM path, in instructions or in bytes of `FlatEntry` — is
//! measured in `docs/testing/tracing.md`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::core::error::Result;
use crate::core::hosts::{Captured, HostObjects};
use crate::core::trace::cpu::{KIND, TraceHook};
use crate::core::trace::{Channel, Table};
use crate::machine::Machine;

pub use crate::core::trace::cpu::captured;
pub use crate::host::trace::compat::{TRACE_HOOKS, install};

mod compat;

/// The name the installed hooks are filed under, beside the cores they
/// captured. No CPU class is called that.
///
/// Not API: `pub` because the CLI's compatibility list (`compat`, which is
/// the CLI's once the frontends are their own crate) checks what
/// [`install_hooks`] filed under it (`docs/split/design.md` §4).
#[doc(hidden)]
pub const HOOKS: &str = "trace.hooks";

/// Turn on the counting for `channels`.
///
/// Separate from [`install_hooks`] because they happen at different moments
/// and one of them may be skipped: the interception has to be in place
/// *before* the machine is built, while enabling can wait until the run is
/// about to start — and a caller that only wants `sched` never needs the
/// interception at all.
pub fn enable(channels: &[Channel]) {
    for ch in channels {
        crate::core::trace::enable(*ch);
    }
}

/// Whether this build can actually count anything.
///
/// False without the `trace` feature. The caller that has to *say* so rather
/// than counting nothing quietly is the command line.
#[must_use]
pub fn available() -> bool {
    cfg!(feature = "trace")
}

/// Intercept the processor constructors `hooks` name, so the `cpu` channel
/// has something to read when the run ends.
///
/// Call it on the [`BuildOptions`](crate::machine::BuildOptions) *before*
/// [`crate::machine::build`], with a catalog's
/// [`Hooks::traces`](crate::machine::compose::Hooks::traces) (or this
/// build's whole set, [`TRACE_HOOKS`], which is what [`install`] does). The
/// hooks are filed with the options' host objects, which is how [`collect`]
/// finds them. Harmless with no hooks, or on a build with no processor of
/// theirs: nothing is replaced and [`collect`] finds nothing.
///
/// # Errors
///
/// [`Error::Config`](crate::Error::Config) if something else has already
/// claimed this build's capture table under one of the hooks' class names.
pub fn install_hooks(
    options: &mut crate::machine::BuildOptions,
    hooks: &[TraceHook],
) -> Result<()> {
    if hooks.is_empty() {
        return Ok(());
    }
    let installed: Arc<Captured<TraceHook>> =
        options.realize.hosts.open(KIND, HOOKS, Captured::new)?;
    for hook in hooks {
        if installed.all().iter().any(|h| h.name == hook.name) {
            continue;
        }
        (hook.install)(options)?;
        installed.push(&Arc::new(*hook));
    }
    Ok(())
}

/// Everything the run has to say, as a table ready to render.
///
/// `hosts` is the same [`HostObjects`] [`install`] was given; without it the
/// `cpu` channel has nothing to read and reports nothing, which is what a
/// caller that never installed should get.
#[must_use]
pub fn collect(machine: &Machine, hosts: &HostObjects, channels: &[Channel]) -> Table {
    let mut table = Table::new();
    table.note("machine", machine.name());
    table.note("guest-ns", &machine.now().as_nanos().to_string());
    table.note("threading", &machine.threading_mode().to_string());
    table.note(
        "channels",
        &channels
            .iter()
            .map(|c| c.name())
            .collect::<Vec<_>>()
            .join(","),
    );
    // The state hash goes in the header because a trace is only comparable
    // against another trace of *the same run*, and this is what says so. A
    // parallel or accelerated run has none, and says that instead of a number.
    match machine.state_hash() {
        Ok(hash) if machine.threading_mode().is_deterministic() => {
            table.note("state-hash", &format!("{hash:#018x}"));
        }
        _ => table.note("state-hash", "not reproducible under this threading mode"),
    }

    for ch in channels {
        match *ch {
            Channel::SCHED => table.collect(Channel::SCHED),
            Channel::CLOCK => clocks(machine, &mut table),
            Channel::CPU => cpus(machine, hosts, &mut table),
            Channel::MMIO => mmio(&mut table),
            Channel::EXC => exceptions(machine, &mut table),
            _ => {}
        }
    }
    table
}

/// Per-region MMIO reads and writes, out of the counters
/// `core::space::flat`'s dispatch arms fed while the run was going.
///
/// The only channel here whose numbers were *pushed* rather than read off the
/// machine, so it is also the only one that needs no handle on anything: the
/// identity is interned process-wide, and the names come back with it.
///
/// A region with no accesses at all still gets its two rows. The set is small
/// and bounded by the board's apertures, and "the guest never touched the
/// RTC" is exactly the kind of answer this channel exists to give — unlike a
/// per-core zero, which cannot be told apart from a core that does not count.
fn mmio(table: &mut Table) {
    let (names, dropped) = crate::core::trace::mmio_regions();
    if names.is_empty() {
        table.note("mmio", "no MMIO aperture was flattened in this process");
        return;
    }
    let (mut reads, mut writes) = (0u64, 0u64);
    for (id, name) in names.iter().enumerate() {
        let Ok(id) = u16::try_from(id) else { break };
        let r = crate::core::trace::mmio_get(id, false);
        let w = crate::core::trace::mmio_get(id, true);
        // A row is two whitespace-separated fields and there is no quoting, so
        // a region whose name has a space in it would break the format for
        // every reader. Nothing in the tree names one that way; this is what
        // keeps that from being a promise the next device has to remember.
        let name: String = name
            .chars()
            .map(|c| if c.is_whitespace() { '_' } else { c })
            .collect();
        table.set(&format!("mmio.{name}.read"), r);
        table.set(&format!("mmio.{name}.write"), w);
        reads = reads.saturating_add(r);
        writes = writes.saturating_add(w);
    }
    table.set("mmio.read", reads);
    table.set("mmio.write", writes);
    if dropped != 0 {
        // Named rather than counted into some other region: a dense index has
        // to say when it ran out, or its totals quietly stop adding up.
        table.note(
            "mmio",
            &format!("{dropped} apertures past the counter array are not counted"),
        );
    }
}

/// Per-processor exceptions and interrupts, by vector, out of each core's own
/// [`Exceptions`](crate::core::trace::Exceptions).
///
/// Rows are `exc.<path>.<sync|async>.<vector>`, then per core
/// `exc.<path>.sync`, `exc.<path>.async` and `exc.<path>.total`, then the same
/// three machine-wide. A core that counts gets its three totals even at zero —
/// "this processor took no interrupts" is the answer to the question — while a
/// vector it never took gets no row, because a 496-interrupt NVIC of zeroes
/// would bury the four lines that matter.
///
/// No handle on a concrete core is needed, unlike `cpu`: the counters are
/// reached through [`Device::exceptions`](crate::core::device::Device::exceptions),
/// so this channel works without [`install`] and on every core that implements
/// it.
fn exceptions(machine: &Machine, table: &mut Table) {
    let (mut sync, mut asynchronous) = (0u64, 0u64);
    let mut counted = false;
    for device in machine.devices() {
        let Some(rows) = device.device().exceptions() else {
            continue;
        };
        counted = true;
        let path = device.path();
        let (mut s, mut a) = (0u64, 0u64);
        for row in rows {
            let kind = if row.asynchronous { "async" } else { "sync" };
            // The same defence `mmio` makes for a region name: a row is two
            // whitespace-separated fields with no quoting.
            let name: String = row
                .name
                .chars()
                .map(|c| if c.is_whitespace() { '_' } else { c })
                .collect();
            // `add` rather than `set`, so two codes a core happens to name the
            // same way are summed rather than one silently replacing the other.
            table.add(&format!("exc.{path}.{kind}.{name}"), row.count);
            if row.asynchronous {
                a = a.saturating_add(row.count);
            } else {
                s = s.saturating_add(row.count);
            }
        }
        table.set(&format!("exc.{path}.sync"), s);
        table.set(&format!("exc.{path}.async"), a);
        table.set(&format!("exc.{path}.total"), s.saturating_add(a));
        sync = sync.saturating_add(s);
        asynchronous = asynchronous.saturating_add(a);
    }
    if !counted {
        // A sentence rather than three zeroes, for the reason `cpus` gives.
        table.note("exc", "no processor in this machine counts exceptions");
        return;
    }
    table.set("exc.sync", sync);
    table.set("exc.async", asynchronous);
    table.set("exc.total", sync.saturating_add(asynchronous));
}

/// Per-clock-domain tick totals.
///
/// The same numbers `rsemu run` already prints in its summary, in a form a
/// script can read — and in the same file as everything else, which is the
/// point: "the CPU ran 24 818 rounds and its domain turned over a billion
/// ticks" is one question, not two.
fn clocks(machine: &Machine, table: &mut Table) {
    for device in machine.devices() {
        let Some(domain) = device.domain() else {
            continue;
        };
        if let Ok(ticks) = machine.clocks().ticks(domain) {
            table.set(&format!("clock.{}.ticks", device.path()), ticks);
        }
    }
}

/// Per-processor execution statistics, out of each core's own `jit_stats`.
///
/// Rows are named by the *instance path* from the machine file — `cpu.cpu0.
/// blocks`, not `cpu.0.blocks` — because that is the name the machine file, the
/// summary and gdb all use, and a trace that invented a third naming would be a
/// trace nobody could correlate. The captured handles carry no path (they are
/// taken at construction, before the instance exists), so the two are matched
/// by construction order, which is declaration order; a machine where the
/// counts disagree falls back to an index rather than mislabelling a row.
/// The rows themselves are each family's [`TraceHook`]'s; the totals are
/// this function's.
fn cpus(machine: &Machine, hosts: &HostObjects, table: &mut Table) {
    // One hook per core family that keeps translation statistics, in the
    // order they were installed: a family whose hook was not installed is
    // not in the trace, and that is visible in the list handed to
    // `install_hooks` rather than by running it.
    let installed = hosts
        .get::<Captured<TraceHook>>(KIND, HOOKS)
        .ok()
        .flatten()
        .map(|seen| seen.all())
        .unwrap_or_default();
    for hook in &installed {
        (hook.collect)(machine, hosts, table);
    }

    // A board whose processors keep none of these counters — a 6502, an
    // accelerated core, a build with no translation runtime — gets a sentence
    // rather than a column of zeroes. "Zero blocks executed" and "nothing here
    // counts blocks" are different facts, and a table that spelled them the
    // same way would be a table that lies about the second one.
    if !table.rows().any(|(name, _)| name.starts_with("cpu.")) {
        table.note(
            "cpu",
            "no processor in this machine keeps translation statistics",
        );
        return;
    }

    // Machine-wide totals. On a one-processor board they repeat the per-core
    // rows, which is the price of a script being able to ask one question of
    // any board; on an SMP one they are the number anybody actually wanted.
    //
    // A total is written only where at least one core contributed a row. A core
    // running the interpreter has a cycle count and no block count, and
    // `cpu.blocks 0` beside it would read as "the JIT ran and did nothing"
    // rather than "this core is not translating".
    for row in ["blocks", "compiled", "chained", "translated", "invalidated"] {
        if let Some(total) = sum_over(table, row) {
            table.set(&format!("cpu.{row}"), total);
        }
    }
    let retired = sum_over(table, "retired");
    let interpreted = sum_over(table, "interpreted");
    if let Some(retired) = retired {
        table.set("cpu.retired", retired);
    }
    if let Some(interpreted) = interpreted {
        table.set("cpu.interpreted", interpreted);
    }
    let (retired, interpreted) = (retired.unwrap_or(0), interpreted.unwrap_or(0));
    // Integer per-mille rather than a percentage with a decimal point: the
    // determinism rule forbids a float in anything a run produces, and the
    // documents' "99.3%" is this ÷ 10. The raw counts are both above it, so a
    // reader who wants more digits has them. A machine that retired no
    // instructions at all gets no row rather than a nought.
    if let Some(permille) = retired
        .saturating_mul(1_000)
        .checked_div(retired + interpreted)
    {
        table.set("cpu.retired.permille", permille);
    }
}

/// Add up every per-core row with this suffix.
///
/// Reads the table back rather than accumulating alongside it, so a core family
/// added later is included in the totals without touching this function.
fn sum_over(table: &Table, row: &str) -> Option<u64> {
    let suffix = format!(".{row}");
    let aggregate = format!("cpu.{row}");
    let mut total = None;
    for (_, value) in table.rows().filter(|(name, _)| {
        // The aggregate row itself is excluded by name rather than by counting
        // dots: an instance path can be nested (`soc.cpu0`), and a dot count
        // would then drop a real row.
        name.starts_with("cpu.") && name.ends_with(&suffix) && *name != aggregate
    }) {
        total = Some(total.unwrap_or(0) + value);
    }
    total
}

#[cfg(test)]
mod tests;
