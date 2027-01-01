//! What the protocol talks to: the debug seam, and a [`Machine`] behind it.
//!
//! [`DebugTarget`] is everything [`stub`](super::stub) needs and nothing more —
//! registers, memory, breakpoints, and two ways to make time pass. Keeping it a
//! trait means the packet layer is testable against a stub target with no
//! machine at all, which is how the protocol tests below run in a `--no-default-
//! features` build's worth of time.
//!
//! # The two rules
//!
//! **Every debugger access sets [`MemAttrs::debug`]** — `ROADMAP.md` §15
//! invariant 5. There is exactly one place in this file that builds a
//! `MemAttrs`, [`debug_attrs`], and it starts from [`MemAttrs::DEBUG`]. A
//! debugger read must not acknowledge an interrupt, pop a FIFO or advance a
//! pointer, and the polled half of the watchpoint implementation below *reads
//! memory after every instruction*, so a single careless access would be a
//! side effect a thousand times a second.
//!
//! **Every address in a packet is virtual.** `m`, `M`, `X` and the `Z` packets
//! name addresses the *guest* uses, so with an MMU on they are not the
//! addresses the bus wants. [`MachineTarget::translate`] is where that is
//! answered, through [`Device::debug_translate`](rsemu_core::device::Device::debug_translate)
//! — which means the page-table walk is the core's, runs with `debug` set, and
//! sets no accessed or dirty bit on the way. A core with no MMU answers the
//! identity and pays nothing. Breakpoints need none of this: they are compared
//! against the program counter, which is itself virtual, so a `Z0` address and
//! a `$pc` are already in the same space. [`MachineTarget::read_physical`] is
//! the deliberate way out for a caller that really does mean a bus address.
//!
//! **A write is not only a write.** Guest memory a debugger changes may be
//! *code*, and on a translating engine there may be a compiled block standing
//! behind it. `MachineTarget::invalidate_translations` is where that is
//! answered, and its docs have the measurement — without it a `gdb` patch into
//! a hot loop is executed a few times in forty and ignored the rest.
//!
//! **Attaching stops the world.** The machine advances only inside
//! [`DebugTarget::resume`] and [`DebugTarget::step`], both of which are called
//! from the same thread that services packets and never while a packet is being
//! answered. `Machine::step_until` returns at a scheduling boundary with every
//! runnable unwound to the scheduler, which is §4.7's safe point — under
//! `parallel` as much as under `deterministic`, because a parallel round joins
//! every job it submitted before it returns and that join is the rendezvous.
//! Nothing here reaches into a running CPU, and nothing races the scheduler.
//! See [`super`]'s "Stopping the world", and `tests/gdb_multicpu.rs`.

use ::core::fmt;
use ::core::fmt::Write as _;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rsemu_core::bitband::BitBands;
use rsemu_core::clock::GlobalTime;
use rsemu_core::device::DeviceClass;
use rsemu_core::exec::observe::{
    AccessKinds, AccessObserver, AccessWatch, MemAccess, MemAccessKind, PendingAccess, Verdict,
    WatchSet,
};
use rsemu_core::machine::Machine;
use rsemu_core::sched::ThreadingMode;
use rsemu_core::space::{AddressSpace, MemAttrs, RequesterId};
use rsemu_core::state::{ChunkReader, MachineShape, StateReader, StateWriter};

use rsemu_core::debug::{Arch, RegDesc};

/// Attributes for every access a debugger makes.
///
/// The single constructor, so "does the gdbstub set `debug`?" has one place to
/// look. `requester` is the CPU's own, so an IOMMU or a per-master filter
/// translates a debugger read exactly as it would translate that CPU's.
#[must_use]
pub fn debug_attrs(requester: RequesterId) -> MemAttrs {
    MemAttrs::DEBUG.with_requester(requester)
}

/// Why a target refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum TargetError {
    /// No CPU with that index — a thread id the client made up.
    NoSuchCpu,
    /// No register with that number.
    NoSuchRegister,
    /// The guest bus refused the access, or there is no address space to make
    /// it in.
    Fault,
    /// The CPU's page tables map nothing at that virtual address.
    ///
    /// Distinct from [`TargetError::Fault`] because the two send a user to
    /// different places: a fault means the machine has no memory there, and
    /// this means the *guest* has not mapped any — usually that the debugger is
    /// looking at an address belonging to a process that is not current.
    Unmapped,
    /// A well-formed request this target cannot serve.
    Unsupported,
    /// A `vFlashErase` or `vFlashWrite` for an address that is not in a region
    /// the memory map declared `flash`.
    ///
    /// Its own variant because the protocol has its own reply for it —
    /// `E.memtype`, which GDB reports as "flash memory operation on
    /// non-flash memory" rather than as an errno.
    NotFlash,
    /// A core changed its snapshot layout out from under its register map.
    LayoutMismatch {
        /// The device class whose layout moved.
        class: &'static str,
        /// The version the map was written against.
        expected: u32,
        /// The version the class is at now.
        found: u32,
    },
    /// Whatever the machine reported.
    Machine(rsemu_core::Error),
}

impl TargetError {
    /// The number this becomes in an `E<xx>` reply.
    ///
    /// GDB shows these to the user as errno values, so they are chosen to read
    /// sensibly: `EIO` for a bus fault, `EINVAL` for a bad request, `ESRCH` for
    /// a thread that does not exist.
    #[must_use]
    pub const fn code(&self) -> u8 {
        match self {
            TargetError::NoSuchCpu => 3,                       // ESRCH
            TargetError::Fault | TargetError::Machine(_) => 5, // EIO
            TargetError::Unmapped => 14,                       // EFAULT
            TargetError::NoSuchRegister | TargetError::Unsupported | TargetError::NotFlash => 22, // EINVAL
            TargetError::LayoutMismatch { .. } => 8, // ENOEXEC
        }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetError::NoSuchCpu => f.write_str("no such cpu"),
            TargetError::NoSuchRegister => f.write_str("no such register"),
            TargetError::Fault => f.write_str("the guest bus refused the access"),
            TargetError::Unmapped => f.write_str("nothing is mapped at that virtual address"),
            TargetError::Unsupported => f.write_str("unsupported"),
            TargetError::NotFlash => f.write_str("not a flash region"),
            TargetError::LayoutMismatch {
                class,
                expected,
                found,
            } => write!(
                f,
                "`{class}` state version {found} but its gdb register map was written \
                 against version {expected}"
            ),
            TargetError::Machine(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TargetError {}

impl From<rsemu_core::Error> for TargetError {
    fn from(e: rsemu_core::Error) -> TargetError {
        TargetError::Machine(e)
    }
}

/// The usual result in this module.
pub type TargetResult<T> = Result<T, TargetError>;

/// Why the target stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    /// A step finished, or the client asked for a halt.
    Trap,
    /// A `Z0`/`Z1` breakpoint address was reached.
    Breakpoint {
        /// Whether the client asked for a *hardware* breakpoint (`Z1`).
        ///
        /// Both are the same mechanism here — a program-counter comparison —
        /// but the stop reply is not the same packet, and GDB matches the
        /// reason it is given against the breakpoint it set. Telling it
        /// `swbreak` about a `Z1` is telling it about a breakpoint it does not
        /// have. (GDB manual, "Stop Reply Packets".)
        hardware: bool,
    },
    /// A watchpoint was hit: the watched bytes changed, or the guest accessed
    /// them.
    ///
    /// Which of `watch`, `rwatch` and `awatch` the stop reply says is the
    /// [`WatchKind`] of the watchpoint that was hit, and it is not in this
    /// variant, which predates read and access watchpoints and cannot grow a
    /// field without breaking every `match` on it. The target is asked
    /// instead: [`DebugTarget::watch_stop_kind`].
    Watchpoint {
        /// An address inside the watched range: the range's first address
        /// for a polled watchpoint, and the first watched byte the access
        /// touched for an observed one.
        addr: u64,
    },
    /// The client sent Ctrl-C.
    Interrupt,
}

/// A stop, as a stop reply will report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stop {
    /// Which CPU stopped, as an index into the target's CPU list.
    pub cpu: usize,
    /// What happened.
    pub kind: StopKind,
}

impl Stop {
    /// The signal number GDB is told about.
    #[must_use]
    pub const fn signal(&self) -> u8 {
        match self.kind {
            // SIGINT, so Ctrl-C in GDB reads as an interrupt rather than a
            // mysterious trap.
            StopKind::Interrupt => 2,
            _ => 5, // SIGTRAP
        }
    }
}

/// Which of the three watchpoint packets a watchpoint was set with.
///
/// What [`DebugTarget::add_watchpoint_kind`] is told, and what
/// [`DebugTarget::watch_stop_kind`] answers so that a stop reply can say
/// `watch`, `rwatch` or `awatch` (GDB manual, "Stop Reply Packets").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WatchKind {
    /// `Z2`: stop when the guest writes the watched bytes.
    Write,
    /// `Z3`: stop when the guest reads them.
    Read,
    /// `Z4`: stop on either.
    Access,
}

impl WatchKind {
    /// The kind a `Z`/`z` packet's type digit names: `2`, `3` or `4`.
    #[must_use]
    pub const fn from_packet_type(digit: u8) -> Option<WatchKind> {
        match digit {
            b'2' => Some(WatchKind::Write),
            b'3' => Some(WatchKind::Read),
            b'4' => Some(WatchKind::Access),
            _ => None,
        }
    }

    /// The name a stop reply gives a hit: `watch`, `rwatch` or `awatch`.
    #[must_use]
    pub const fn stop_reason(self) -> &'static str {
        match self {
            WatchKind::Write => "watch",
            WatchKind::Read => "rwatch",
            WatchKind::Access => "awatch",
        }
    }

    /// The guest accesses a watchpoint of this kind is armed for.
    const fn accesses(self) -> AccessKinds {
        match self {
            WatchKind::Write => AccessKinds::STORE,
            WatchKind::Read => AccessKinds::LOAD,
            WatchKind::Access => AccessKinds::ALL,
        }
    }
}

/// Which watchpoint kinds a target can honour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WatchSupport {
    /// `Z2` — stop when the guest writes the watched bytes.
    pub write: bool,
    /// `Z3` — stop when the guest reads the watched bytes.
    pub read: bool,
    /// `Z4` — stop on either.
    pub access: bool,
}

impl WatchSupport {
    /// Whether a watchpoint of `kind` can be set.
    #[must_use]
    pub const fn allows(self, kind: WatchKind) -> bool {
        match kind {
            WatchKind::Write => self.write,
            WatchKind::Read => self.read,
            WatchKind::Access => self.access,
        }
    }
}

/// What a region of the guest's address space is, as far as GDB's memory map
/// has words for it.
///
/// All three types the memory-map DTD has — `ram`, `rom` and `flash` — and
/// what separates them is **how GDB writes**: `ram` with `M`/`X`, `rom` not at
/// all, and `flash` only through `vFlashErase`, `vFlashWrite` and
/// `vFlashDone`. So a stub may claim [`MemKind::Flash`] exactly when it answers
/// those three for the range: a range declared flash by a stub that does not is
/// a `load` that stalls rather than one that fails cleanly, which is why this
/// enumeration had two variants until the packets existed to justify a third.
///
/// What makes a range flash here is not that a device is called one. It is that
/// the device answering writes there published a
/// [`FlashLayout`](rsemu_core::space::FlashLayout) — a device's promise that a
/// *debug* write reaches its array, and a description of the blocks an erase
/// works in. `core::space` still refuses a write to a read-only mapping,
/// including a debug one, so a plain `rom` object is `rom` here and `load` into
/// one still fails exactly as it did. The door is the device's, not a hole in
/// the address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemKind {
    /// Readable and writable: GDB may patch it.
    Ram,
    /// Readable only. GDB refuses to write here and says why, instead of
    /// issuing a write the bus will refuse.
    Rom,
    /// Programmable through the `vFlash` packets, and through nothing else.
    Flash {
        /// The erase granularity, which is what GDB aligns its `vFlashErase`
        /// ranges to. A part whose sectors are unequal is several regions, one
        /// per run of equal sectors, rather than one region with a blocksize
        /// that is a lie about most of it.
        blocksize: u64,
    },
}

impl MemKind {
    /// The `type` attribute this is in a memory map.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            MemKind::Ram => "ram",
            MemKind::Rom => "rom",
            MemKind::Flash { .. } => "flash",
        }
    }

    /// Whether this is a range the `vFlash` packets own.
    #[must_use]
    pub const fn is_flash(self) -> bool {
        matches!(self, MemKind::Flash { .. })
    }
}

/// One `<memory>` element of `qXfer:memory-map:read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemRegion {
    /// What kind of memory this is.
    pub kind: MemKind,
    /// First address covered.
    pub start: u64,
    /// How many bytes.
    pub length: u64,
}

/// One run of equal erase blocks, in the *bus* addresses a debugger uses.
///
/// [`MemRegion`] is what the protocol says; this is what the machine said, and
/// it carries the two things the protocol has no room for: which byte an
/// erased cell reads as, and the fact that a device promised a debug write
/// would land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlashSpan {
    /// First address covered.
    start: u64,
    /// How many bytes, a whole number of blocks.
    length: u64,
    /// The erase granularity.
    blocksize: u64,
    /// What an erased cell reads as.
    erased: u8,
}

/// Append a region, merging it into the last one when the two are the same
/// kind and touch.
///
/// The flat view splits on every mapping boundary and GDB has no use for the
/// seams.
fn push_region(out: &mut Vec<MemRegion>, kind: MemKind, start: u64, length: u64) {
    if length == 0 {
        return;
    }
    match out.last_mut() {
        Some(last) if last.kind == kind && last.start.saturating_add(last.length) == start => {
            last.length = last.length.saturating_add(length);
        }
        _ => out.push(MemRegion {
            kind,
            start,
            length,
        }),
    }
}

/// Render a memory map as the document `qXfer:memory-map:read` serves.
///
/// The shape is the memory-map DTD's, which the GDB manual's "Memory Map
/// Format" appendix gives in full.
#[must_use]
pub fn memory_map_xml(regions: &[MemRegion]) -> String {
    let mut xml = String::with_capacity(96 + regions.len() * 64);
    xml.push_str("<?xml version=\"1.0\"?>\n");
    xml.push_str(
        "<!DOCTYPE memory-map PUBLIC \"+//IDN gnu.org//DTD GDB Memory Map V1.0//EN\" \
                  \"http://sourceware.org/gdb/gdb-memory-map.dtd\">\n",
    );
    xml.push_str("<memory-map>\n");
    for region in regions {
        let _ = write!(
            xml,
            "  <memory type=\"{}\" start=\"{:#x}\" length=\"{:#x}\"",
            region.kind.as_str(),
            region.start,
            region.length
        );
        // A flash region carries its erase granularity as a child element: the
        // one property the DTD defines, and the one GDB will not guess. A
        // flash region without it is a region `load` cannot use.
        match region.kind {
            MemKind::Flash { blocksize } => {
                let _ = writeln!(
                    xml,
                    ">\n    <property name=\"blocksize\">{blocksize:#x}</property>\n  </memory>"
                );
            }
            MemKind::Ram | MemKind::Rom => xml.push_str("/>\n"),
        }
    }
    xml.push_str("</memory-map>\n");
    xml
}

/// What the debugger can do to a machine.
///
/// Every method takes an explicit CPU index rather than an implicit "current
/// thread": which thread a packet applies to is the protocol's business (the
/// `H` packets), and leaking that into the target is how a stub ends up reading
/// the wrong CPU's registers after a `vCont`.
pub trait DebugTarget {
    /// How many CPUs this machine presents as GDB threads.
    fn cpu_count(&self) -> usize;

    /// The instance path of a CPU, which is also what `qThreadExtraInfo`
    /// reports.
    fn cpu_path(&self, cpu: usize) -> TargetResult<&str>;

    /// The register map for a CPU.
    fn arch(&self, cpu: usize) -> TargetResult<&'static Arch>;

    /// Every register, concatenated in `g`-packet order.
    fn read_registers(&self, cpu: usize) -> TargetResult<Vec<u8>>;

    /// Overwrite every register from a `G` payload.
    fn write_registers(&mut self, cpu: usize, data: &[u8]) -> TargetResult<()>;

    /// One register, by its number in the target description.
    fn read_register(&self, cpu: usize, index: usize) -> TargetResult<Vec<u8>>;

    /// Overwrite one register.
    fn write_register(&mut self, cpu: usize, index: usize, data: &[u8]) -> TargetResult<()>;

    /// Read guest memory as this CPU sees it, with no side effects.
    ///
    /// **`addr` is virtual.** Every address GDB sends in an `m`, `M`, `X` or
    /// `Z` packet is one the guest would use — that is what "as this CPU sees
    /// it" has always meant — so an implementation with an MMU must translate
    /// it, with [`Device::debug_translate`](rsemu_core::device::Device::debug_translate)
    /// or its own equivalent. On a machine with no MMU, or with the MMU off,
    /// that translation is the identity and nothing changes.
    fn read_memory(&self, cpu: usize, addr: u64, dst: &mut [u8]) -> TargetResult<()>;

    /// Write guest memory as this CPU sees it.
    ///
    /// `addr` is virtual, exactly as in [`read_memory`](DebugTarget::read_memory).
    fn write_memory(&mut self, cpu: usize, addr: u64, src: &[u8]) -> TargetResult<()>;

    /// Arm a breakpoint at `addr`. Arming one twice is not an error.
    ///
    /// `hardware` is `Z1` rather than `Z0`. It changes nothing about how the
    /// breakpoint works — see [`MachineTarget`] — and everything about which
    /// stop reply reports it.
    fn add_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()>;

    /// Disarm a breakpoint. Disarming one that is not set is not an error.
    fn remove_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()>;

    /// Which watchpoint kinds this target honours.
    fn watch_support(&self) -> WatchSupport {
        WatchSupport::default()
    }

    /// Which watchpoint kinds this target honours **for `cpu`**, which is
    /// what the `Z` packets ask: on a machine with two kinds of processor
    /// the answer is not one answer. Defaults to
    /// [`watch_support`](DebugTarget::watch_support) for every CPU.
    fn watch_support_for(&self, _cpu: usize) -> WatchSupport {
        self.watch_support()
    }

    /// Arm a write watchpoint over `len` bytes at `addr`, as `cpu` sees it.
    ///
    /// **`addr` is virtual, and it belongs to a CPU**, exactly as in
    /// [`read_memory`](DebugTarget::read_memory). The watched bytes are read
    /// back repeatedly while the guest runs, so the space and the page tables
    /// they are read through have to be the ones the address was written
    /// against — which is the thread GDB had selected, not thread 1.
    fn add_watchpoint(&mut self, _cpu: usize, _addr: u64, _len: u64) -> TargetResult<()> {
        Err(TargetError::Unsupported)
    }

    /// Disarm a write watchpoint.
    fn remove_watchpoint(&mut self, _cpu: usize, _addr: u64, _len: u64) -> TargetResult<()> {
        Err(TargetError::Unsupported)
    }

    /// Arm a watchpoint of `kind` over `len` bytes at `addr`, as `cpu` sees
    /// it: what `Z2`, `Z3` and `Z4` call. Arming one twice is not an error.
    ///
    /// The stub calls this only for a kind
    /// [`watch_support_for`](DebugTarget::watch_support_for) allows. The
    /// default serves [`WatchKind::Write`] with
    /// [`add_watchpoint`](DebugTarget::add_watchpoint) and refuses the rest,
    /// which is what a target written before this method existed does.
    ///
    /// # Errors
    ///
    /// [`TargetError::Unsupported`] for a kind this target cannot serve.
    fn add_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        match kind {
            WatchKind::Write => self.add_watchpoint(cpu, addr, len),
            _ => Err(TargetError::Unsupported),
        }
    }

    /// Disarm a watchpoint of `kind`: `z2`, `z3` and `z4`. Disarming one
    /// that is not set is not an error.
    ///
    /// # Errors
    ///
    /// [`TargetError::Unsupported`] for a kind this target cannot serve.
    fn remove_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        match kind {
            WatchKind::Write => self.remove_watchpoint(cpu, addr, len),
            _ => Err(TargetError::Unsupported),
        }
    }

    /// The kind of the watchpoint behind the last
    /// [`StopKind::Watchpoint`] this target returned from
    /// [`step`](DebugTarget::step) or [`resume`](DebugTarget::resume).
    ///
    /// Asked once, straight after such a stop, because [`StopKind`] has no
    /// room to say it. Defaults to [`WatchKind::Write`], the only kind there
    /// was.
    fn watch_stop_kind(&self) -> WatchKind {
        WatchKind::Write
    }

    /// Told that the client has gone: it detached, killed the session or
    /// hung up.
    ///
    /// Defaults to doing nothing. A machine uses it to take its access
    /// observers off the processors, so that a guest nobody is debugging
    /// runs as one that never was debugged.
    fn client_gone(&mut self) {}

    /// Run one instruction on `cpu`.
    fn step(&mut self, cpu: usize) -> TargetResult<Stop>;

    /// Told that a continue is starting, before the first [`DebugTarget::resume`].
    ///
    /// A target that stopped *on* a breakpoint has to get off it before it
    /// starts looking again, or `continue` reports the same breakpoint forever.
    fn begin_resume(&mut self) {}

    /// Let the machine run for a bounded slice, and report a stop if one
    /// happened.
    ///
    /// Bounded rather than open-ended so the caller keeps servicing the socket:
    /// this is what makes Ctrl-C work.
    ///
    /// A target that has more than one stop to report at once returns one
    /// and keeps the rest for the calls that follow, each of which returns
    /// the next **without running the machine**: a stop reply carries one
    /// stop, and the protocol's all-stop mode answers one resume with one
    /// reply. [`step`](DebugTarget::step) does the same.
    fn resume(&mut self) -> TargetResult<Option<Stop>>;

    /// Told that a run is being stopped with no stop of the target's own
    /// to report — the client sent Ctrl-C, or attached to a machine that
    /// was running — and asked to leave the machine where a client can
    /// look at it and step it: every CPU on an instruction boundary, at the
    /// instant virtual time says, so that the registers read next are the
    /// machine's and the [`step`](DebugTarget::step) after is one
    /// instruction.
    ///
    /// A target whose [`resume`](DebugTarget::resume) always returns in
    /// that state has nothing to do, which is the default. A machine may
    /// have run past instructions it has not executed yet
    /// ([`Machine::settle`]) and executes them here; a stop that happens on
    /// the way — a watched access — is returned and is what the client is
    /// told in place of the interrupt, and any more are kept for the
    /// resumes that follow, as [`resume`](DebugTarget::resume) keeps them.
    ///
    /// # Errors
    ///
    /// Whatever the machine reported.
    fn settle(&mut self) -> TargetResult<Option<Stop>> {
        Ok(None)
    }

    /// Told whether the session currently has the machine stopped.
    ///
    /// Defaults to doing nothing, which is right for a target that is not a
    /// whole machine. A machine passes it on to its devices, and a board's
    /// debug unit turns it into the freeze lines an `STM32`'s
    /// `DBGMCU_APB1_FZ` bits ask for — the reason a breakpoint in a loop that
    /// kicks the watchdog does not reset the board underneath you.
    ///
    /// A level rather than an edge: the session says what it is on every turn
    /// and the machine ignores a repeat, so no caller has to remember what it
    /// last said.
    fn set_debug_halted(&mut self, _halted: bool) {}

    /// What is mapped where, for `qXfer:memory-map:read`.
    ///
    /// GDB asks once per session and uses the answer to decide whether a write
    /// is allowed at all, so a target that cannot describe itself should keep
    /// refusing rather than guess: with no map GDB treats every address as
    /// ordinary writable memory, which is what it did before this existed.
    ///
    /// **The addresses are the CPU's bus addresses**, not translated ones.
    /// That is what a memory map means — it describes the machine, not a
    /// process — and it is exact on every machine without an MMU. On one with
    /// an MMU and paging on, GDB is matching the map against virtual addresses
    /// from its own packets, so treat it as advisory there.
    ///
    /// # Errors
    ///
    /// [`TargetError::Unsupported`] when there is no map to give.
    fn memory_map(&self, _cpu: usize) -> TargetResult<Vec<MemRegion>> {
        Err(TargetError::Unsupported)
    }

    /// Erase every block the range `[addr, addr + len)` touches, as `vFlashErase`
    /// asks.
    ///
    /// **Whole blocks.** A part cannot erase half a sector, so a range that
    /// starts or ends inside one takes the whole one with it; GDB aligns its
    /// requests to the blocksize the memory map declared, so in practice the
    /// two agree and this only decides what happens when they do not.
    ///
    /// Afterwards the range reads as the erased byte, which for NOR flash is
    /// `0xff`.
    ///
    /// # Errors
    ///
    /// [`TargetError::NotFlash`] when any of the range is outside a region the
    /// map declared `flash`, [`TargetError::Unsupported`] when this target has
    /// no flash at all.
    fn flash_erase(&mut self, _cpu: usize, _addr: u64, _len: u64) -> TargetResult<()> {
        Err(TargetError::Unsupported)
    }

    /// Program `data` at `addr`, as `vFlashWrite` asks.
    ///
    /// The bytes go in as they are: this is the loader's door into the array,
    /// not a guest store, so no programming sequence runs and no status bit
    /// moves. A real part would only clear bits and would need the range
    /// erased first; GDB erases before it writes, and a stub that re-imposed
    /// the rule would fail a `load` the part itself would accept over SWD.
    ///
    /// # Errors
    ///
    /// As [`flash_erase`](DebugTarget::flash_erase).
    fn flash_write(&mut self, _cpu: usize, _addr: u64, _data: &[u8]) -> TargetResult<()> {
        Err(TargetError::Unsupported)
    }

    /// Finish a flash programming sequence, as `vFlashDone` asks.
    ///
    /// The point a stub with a write buffer empties it. This one has none —
    /// every erase and every write has already landed in the array, which is
    /// what a part with no page latch does — so "commit" here means the two
    /// things that are only true once the loading stops: derived state built
    /// from the bytes that changed is dropped, and any device holding the
    /// array over a host medium is asked to write it back.
    ///
    /// # Errors
    ///
    /// [`TargetError::Unsupported`] when this target has no flash, and
    /// whatever the machine reported when a flush failed.
    fn flash_done(&mut self, _cpu: usize) -> TargetResult<()> {
        Err(TargetError::Unsupported)
    }

    /// Answer a `qRcmd` monitor command. `None` means "no such command".
    ///
    /// `cpu` is the thread GDB had selected when the user typed it, because
    /// half of what a monitor is for — reading memory, translating an address —
    /// has no answer without one.
    fn monitor(&mut self, _cpu: usize, _command: &str) -> Option<String> {
        None
    }
}

// ---------------------------------------------------------------------------
// A Machine as a target
// ---------------------------------------------------------------------------

/// How much virtual time one free-running slice covers.
///
/// Ten milliseconds, matching the console loop in `src/bin/rsemu.rs`: short
/// enough that a Ctrl-C is noticed straight away, long enough that the socket
/// poll is not the bottleneck.
const FREE_SLICE: GlobalTime = GlobalTime::from_nanos(10_000_000);

/// How many single ticks one breakpoint-checking slice covers.
///
/// With a breakpoint or a watchpoint armed the machine advances one clock tick
/// at a time so nothing can be stepped over, which costs one or two orders of
/// magnitude of speed. That is the price of not patching trap instructions into
/// guest memory — see [`MachineTarget`]'s docs.
const FINE_TICKS: u32 = 4096;

/// The largest span a single translation is trusted for.
///
/// One kibibyte, because that is the *smallest* page any MMU in the tree can
/// map: VMSAv5's tiny page (ARM ARM B4.3.2) is 1 KiB, and RISC-V's smallest is
/// four times that. A run that fits inside an aligned granule cannot straddle a
/// page boundary, so one translation covers it. Lowering this is always safe;
/// raising it needs an MMU with no page smaller than the new value.
const TRANSLATION_GRANULE: u64 = 1024;

/// How many ticks one instruction is allowed to take before the stepper gives
/// up and reports what it has.
///
/// The slowest documented instruction on any core rsemu has is well under
/// twenty cycles; the margin is for a core that is paying down scheduler debt,
/// which costs ticks without retiring anything.
const MAX_TICKS_PER_INSN: u32 = 4096;

/// One CPU, as the debugger sees it.
#[derive(Debug)]
struct Cpu {
    /// Index into `Machine::devices`.
    device: usize,
    path: String,
    class: &'static DeviceClass,
    arch: &'static Arch,
    domain: rsemu_core::clock::DomainId,
    requester: RequesterId,
    space: Option<usize>,
    /// The bits of an address this processor compares a watchpoint on: all
    /// of them, or all but the top byte ([`TAG_MASK`]) on AArch64.
    compared: u64,
    /// The bit-band alias windows this core decodes, as it publishes them
    /// ([`BitBands::of`]): `None` for a core that has none. Asked once,
    /// because the answer is fixed when the core is built.
    bit_bands: Option<BitBands>,
    /// What this processor's access observer has seen and not yet been
    /// asked about.
    tap: Arc<AccessTap>,
}

/// A watched range and the bytes it last held.
#[derive(Debug)]
struct Watch {
    /// The CPU whose address space and MMU `addr` is to be read through.
    ///
    /// Not a decoration and not CPU 0: on a machine with two cores the same
    /// number is two different bytes, and polling the wrong space reads
    /// whatever `unassigned` says — usually a constant, so the shadow never
    /// changes and the watchpoint silently never fires.
    cpu: usize,
    addr: u64,
    len: u64,
    shadow: Vec<u8>,
}

/// A watchpoint served by the guest memory access observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observed {
    /// The CPU the client had selected, whose address space `addr` is in.
    cpu: usize,
    kind: WatchKind,
    addr: u64,
    len: u64,
}

impl Observed {
    /// The last watched address. A range that would run off the top of the
    /// address space ends there.
    const fn last(&self) -> u64 {
        self.addr.saturating_add(self.len - 1)
    }

    /// Whether an access of `width` bytes at `address` touches this range,
    /// comparing only the address bits in `compared`.
    fn touched_by(&self, address: u64, width: u64, compared: u64) -> bool {
        let (first, last) = self.bounds(compared);
        let address = if self.spans_tags(compared) {
            address
        } else {
            address & compared
        };
        let end = address.wrapping_add(width - 1);
        if end < address {
            // Off the top of the address space and round to zero, as
            // `WatchSet::hits` reads it.
            return last >= address || first <= end;
        }
        first <= end && last >= address
    }

    /// The watched range with only the bits in `compared` kept.
    ///
    /// A range whose two ends differ outside those bits — one that crosses
    /// a top-byte boundary — is compared whole, as it was given.
    const fn bounds(&self, compared: u64) -> (u64, u64) {
        if self.spans_tags(compared) {
            (self.addr, self.last())
        } else {
            (self.addr & compared, self.last() & compared)
        }
    }

    /// Whether the two ends of the range differ in a bit outside
    /// `compared`.
    const fn spans_tags(&self, compared: u64) -> bool {
        self.addr & !compared != self.last() & !compared
    }

    /// The address a stop reply gives for an access at `address` that
    /// touched this range: the access's own first byte when that is a
    /// watched one, and the range's first address when the access began
    /// below it. Always an address inside the range **as the client wrote
    /// it**, because a client looks the address up among its own
    /// watchpoints — so a pointer's tag byte is replaced by the range's.
    fn reported(&self, address: u64, compared: u64) -> u64 {
        let address = if self.spans_tags(compared) {
            address
        } else {
            (address & compared) | (self.addr & !compared)
        };
        if (self.addr..=self.last()).contains(&address) {
            address
        } else {
            self.addr
        }
    }
}

/// The address bits an AArch64 watchpoint is compared on: all but the top
/// byte.
///
/// With top-byte-ignore on (`TCR_ELx.TBI0`/`TBI1`) bits 63:56 of a pointer
/// are a tag the translation ignores, and the core reports an access at the
/// address *with* its tag, as `FAR_ELx` would. Hardware does not compare
/// that byte: a watchpoint's address is matched with the top byte ignored
/// when the address is tagged (Arm ARM, DDI 0487, D2.10 "Watchpoint
/// exceptions", on the address used for comparison). So a watchpoint on an
/// AArch64 core is armed at every top byte and matched with it masked.
///
/// This costs nothing in accuracy where top-byte-ignore is *off*: an
/// address that differs from a mapped one only in its top byte is then not
/// canonical, the access faults, and a faulting access is never reported.
const TAG_MASK: u64 = 0x00ff_ffff_ffff_ffff;

// # Bit-banding
//
// An M-profile part that bit-bands gives every bit of two regions of its
// address map a word of its own in an alias window, and reports an access
// made through one at the **alias** address ([`rsemu_core::bitband`]) —
// which is not the address a client watching the variable gave. `watch
// flags` on firmware that sets its flags through the alias would never be
// hit. So a watchpoint whose range lies in a bit-band region is armed on
// the alias words of its bytes as well, and an access to one of those is
// reported at the address of the *byte holding the bit* — byte-exact,
// though the core's read-modify-write is of the whole word, because the
// other three bytes are written back unchanged and a watchpoint on one of
// them has nothing to show. The kind is the alias access's: a store to the
// alias is a write and not a read, although the core reads the word to
// make it.
//
// Not the other way about: a watchpoint set on an alias address is hit by
// an access to that alias and not by one to the word behind it.
//
// Whether a part has the windows, and where, is the core's to know and the
// core is asked: [`BitBands::of`] reads what it publishes as
// `ExportId::BIT_BAND`, once, when the target is built (`Cpu::bit_bands`).
// A core that publishes nothing has no alias, whatever its bus does with
// those addresses, and nothing here knows a window's address.

/// How many accesses a tap keeps between two looks at it.
///
/// A core stops at the end of the instruction that made the first, so more
/// than a handful means an instruction that ended some other way — a fault
/// delivered inside the guest — over and over. Past this they are dropped
/// rather than kept for ever.
const TAP_LIMIT: usize = 1024;

/// One watched access a processor made, or was stopped short of: what an
/// [`AccessTap`] keeps of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    kind: MemAccessKind,
    /// The address of the first byte, as the core reports it.
    address: u64,
    width: u8,
    /// The address of the instruction, as the core reports it.
    pc: u64,
    /// Whether the access was **refused**: it has not been made, and the
    /// processor stands on the instruction. Otherwise it has been made and
    /// the processor is past it — or past the exception delivery it was
    /// part of.
    refused: bool,
    /// Whether it came through the watch's before-set — offered, and then
    /// refused or not — rather than through the set of accesses reported
    /// once made. The two are told apart because while an instruction is
    /// let through a range can be in both (`MachineTarget::rearm`).
    offered: bool,
}

/// The observer of one processor's watched accesses: it keeps each and
/// stops the core.
///
/// Nothing to decide, because the [`WatchSet`]s it is attached with already
/// hold exactly the armed ranges, per kind, and a core only reports or
/// offers an access one of them covers. It *keeps* them, rather than
/// leaving the stop to [`Machine::take_access_stops`], because that exit
/// names only the first access an instruction was stopped for, and an
/// instruction can make several — a copy that loads from one watched word
/// and stores to another. One tap per processor, so each access is known
/// by who made it.
///
/// Both conventions come through here. An access the watch's set covers is
/// shown [after it is made](AccessObserver::access). One its before-set
/// covers is [offered first](AccessObserver::before) and refused, which
/// stops the core on the instruction — unless it is one the core cannot
/// refuse (the frame an exception pushes), which is going to be made
/// whatever is answered and is kept as an access that was.
#[derive(Debug, Default)]
struct AccessTap {
    seen: Mutex<Vec<Seen>>,
}

impl AccessTap {
    /// Everything seen since the last call, in program order.
    fn take(&self) -> Vec<Seen> {
        match self.seen.lock() {
            Ok(mut seen) => std::mem::take(&mut *seen),
            Err(_) => Vec::new(),
        }
    }

    fn keep(&self, entry: Seen) {
        // A leaf lock, held for one push: what an observer is allowed.
        if let Ok(mut seen) = self.seen.lock()
            && seen.len() < TAP_LIMIT
        {
            seen.push(entry);
        }
    }
}

impl AccessObserver for AccessTap {
    fn access(&self, access: &MemAccess) -> Verdict {
        self.keep(Seen {
            kind: access.kind(),
            address: access.address(),
            width: access.width(),
            pc: access.pc(),
            refused: false,
            offered: false,
        });
        Verdict::Stop
    }

    fn before(&self, access: &PendingAccess) -> Verdict {
        self.keep(Seen {
            kind: access.kind(),
            address: access.address(),
            width: access.width(),
            pc: access.pc(),
            refused: access.can_refuse(),
            offered: true,
        });
        Verdict::Stop
    }
}

/// What a stop that has not been reported yet was for, so that it can be
/// checked against what is still armed when its turn comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    /// An access an observed watchpoint covers, made.
    Observed(Observed),
    /// An access an observed watchpoint covers, refused: the processor
    /// stands on the instruction at `pc` with the access not made.
    Refused {
        /// The watchpoint the access belongs to.
        watch: Observed,
        /// Where the processor stood when it was refused.
        pc: u64,
    },
    /// A polled watchpoint whose bytes changed.
    Polled {
        /// The CPU the watchpoint was set on.
        cpu: usize,
        addr: u64,
        len: u64,
    },
    /// A CPU arrived on a breakpoint.
    Breakpoint(Breakpoint),
}

/// A stop waiting to be reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    stop: Stop,
    cause: Cause,
}

/// A processor stopped before a watched access: where it stands, and the
/// watchpoint the access it was refused belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    pc: u64,
    watch: Observed,
}

/// A processor that was let through the instruction it was stopped on
/// ([`Machine::pass_access_stop`]), as it stood when the pass was armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Passed {
    pc: u64,
    /// Its retirement counter then, if it has one.
    retired: Option<u64>,
    /// The watchpoint it was stopped for, which the instruction is not
    /// reported for again. The *other* watchpoints it can be stopped
    /// before are, if the instruction goes on to touch them: see
    /// `MachineTarget::rearm`.
    watch: Observed,
}

/// An armed breakpoint: an address, and which `Z` packet set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Breakpoint {
    addr: u64,
    hardware: bool,
}

/// A realized [`Machine`], as a GDB target.
///
/// # Breakpoints are compared, not planted
///
/// The usual gdbstub writes a trap instruction over the guest's code and puts
/// the original byte back afterwards. That needs a per-architecture trap
/// encoding, it does not work in ROM — which is where an Apple 1 or a NES spends
/// most of its time — and it makes the guest's own view of its code wrong. This
/// target instead compares each CPU's program counter against the armed set
/// after every clock tick. It costs speed while a breakpoint is armed and
/// nothing at all while none is, it works identically in RAM and ROM, and it
/// cannot corrupt the guest.
///
/// # Watchpoints are observed where a core can, and polled where it cannot
///
/// A processor that reports its guest's data accesses
/// ([`Device::access_watch_kinds`](rsemu_core::device::Device::access_watch_kinds),
/// the seam of [`rsemu_core::exec::observe`]) serves all three kinds: `Z2`
/// stops on a store to the range whether or not it changes a byte, `Z3` on a
/// load from it, `Z4` on either. The core stops itself on the instruction —
/// before the access where it can, after it where it cannot (see "Before
/// the access" below) — so no other instruction has run, and a machine with
/// one CPU runs at full speed until then. On an M-profile Arm
/// core that bit-bands, a watchpoint in a bit-band region is hit through the
/// alias of its bytes as well: the core says which windows it decodes
/// ([`rsemu_core::bitband`]), and one that says nothing has none.
///
/// On every other processor `Z2` is honoured the way a breakpoint is: the
/// watched bytes are read (with [`MemAttrs::debug`] set, so the read itself
/// cannot be what changed them) after every tick and compared against a
/// shadow copy, which sees a *change* and not a store of the same value.
/// `Z3` and `Z4` are refused there rather than faked — a read leaves nothing
/// behind to poll for. The module docs of [`super`] say which watchpoint is
/// served which way, what address it is matched against, and where the
/// program counter is when it is reported.
///
/// # Before the access, where a core can
///
/// Which side of the access a processor stops on is asked of the processor,
/// watchpoint by watchpoint
/// ([`Device::access_refuse_kinds`](rsemu_core::device::Device::access_refuse_kinds)).
/// One that can refuse the accesses a watchpoint is about is handed the
/// range in its watch's
/// [before-set](rsemu_core::exec::observe::AccessWatch::before_set) and
/// stops **on** the instruction, the access not made: the stop is reported
/// with the program counter as it is, which is the convention of an Arm
/// watchpoint, and a client that knows it steps the instruction and
/// compares values for itself. One that cannot is handed the range in the
/// set of accesses reported once made, and stops past the instruction —
/// the convention of an x86 data breakpoint. Both can be on one bus, each
/// reporting its own way.
///
/// A processor stopped before an access is **let through** when the machine
/// next runs — a `c`, or an `s` of any thread —
/// ([`Machine::pass_access_stop`]): the instruction it stands on runs once
/// with nothing of it refused, so a step from such a stop is that
/// instruction and is not reported a second time, and the watch covers the
/// instruction after as it did before. Only the instruction the client was
/// told about is let through, and only while the watchpoint it was told
/// about is armed: not when the client moved the program counter, and not
/// when it deleted the watchpoint — a watchpoint set in its place over the
/// same bytes is owed its own stop, from the same instruction. Taking a
/// watchpoint out and putting it back, as a client does around every stop,
/// changes nothing.
///
/// What follows from stopping short:
///
/// * **An instruction that makes several accesses is stopped at the first
///   that is watched**, and is then let through whole. Accesses the
///   instruction made *before* the one it was refused have happened and
///   stand — the first word of a pair store — and are made again when it
///   is let through.
/// * **A second watchpoint the instruction goes on to hit is a second
///   stop, after it.** Let through, the instruction is refused nothing, so
///   for that one instruction the *other* watchpoints are armed as accesses
///   reported once made (`rearm`): the processor stops past the
///   instruction and the stop names the second watchpoint. Hardware would
///   say nothing — one debug exception an instruction, one address — but
///   on hardware it is the debugger that steps the instruction, watchpoints
///   out, and looks for itself; when the stub does the stepping, with the
///   watchpoints in, it is the only one placed to see the access, and a
///   stop reply has room for one address (GDB manual, "Stop Reply
///   Packets"), so it is a reply of its own. The watchpoint the
///   instruction was stopped for is not reported again, whatever else of
///   it the instruction touches, and nor is an access that watchpoint
///   covers under the name of another. A client that takes its
///   watchpoints out to step has nothing armed and hears nothing.
/// * **What a core cannot be stopped short of is reported after it.** The
///   frame an M-profile core pushes on exception entry is not an
///   instruction it can abandon: the same watchpoint stops it with the
///   exception taken, the program counter on the handler. The convention
///   is a property of each stop, not of the core.
/// * **Two cores stopped before accesses in one tick are found a resume
///   apart.** Such a core closes the scheduling round where it stands, so
///   the cores whose turn came after it have not run; the resume that
///   follows finds the next of them stopped, with nothing having moved but
///   the round. A step during which *another* core is stopped this way,
///   before the stepped one has finished its instruction, is answered with
///   that core's stop.
///
/// # One stop at a time
///
/// A stop reply names one thread and one reason, and in all-stop mode a
/// resume is answered by exactly one (GDB manual, "Stop Reply Packets" and
/// "Packets", `vCont`). A machine can have more to say than that: two
/// processors make watched accesses in the same tick, one instruction loads
/// from one watched word and stores to another, a second core arrives on a
/// breakpoint in the tick the first one's watchpoint fires. Every one of
/// them is queued, and [`resume`](DebugTarget::resume) and
/// [`step`](DebugTarget::step) hand out the oldest *before running
/// anything*, so the client is told about each in turn and the guest does
/// not move in between.
///
/// The order is fixed, so a session replays: watched accesses first — by
/// thread number, and for one thread in the order its program made them —
/// then breakpoints by thread number, then polled watchpoints in the order
/// they were set. A step reports what the stepped thread did; what another
/// thread did meanwhile waits for the next resume.
///
/// A queued stop is dropped, unreported, if what it was for is no longer
/// armed when its turn comes — the watchpoint or breakpoint was removed and
/// not put back, or the program counter was moved off the breakpoint. It is
/// asked then and not at the removal because a client removes everything it
/// has inserted each time the target stops and inserts it again before
/// resuming.
#[derive(Debug)]
pub struct MachineTarget<'a> {
    machine: &'a mut Machine,
    cpus: Vec<Cpu>,
    breakpoints: Vec<Breakpoint>,
    /// The polled watchpoints.
    watchpoints: Vec<Watch>,
    /// The watchpoints the processors' access observers serve.
    observed: Vec<Observed>,
    /// Stops that happened and have not been reported: see "One stop at a
    /// time" above.
    pending: VecDeque<Pending>,
    /// The kind of the watchpoint behind the last watchpoint stop.
    last_watch: WatchKind,
    /// Per CPU: an address the resume loop must not report until the program
    /// counter has moved off it. Set by [`DebugTarget::begin_resume`].
    suppress: Vec<Option<u64>>,
    /// Per CPU: the stop before an access it is standing on, from the run
    /// that refused the access to the next one. See "Before the access".
    held: Vec<Option<Held>>,
    /// Per CPU: the pass the last run was started with, until it is known
    /// to be spent.
    passed: Vec<Option<Passed>>,
}

impl<'a> MachineTarget<'a> {
    /// Wrap a machine, discovering its CPUs among the register maps `arches`.
    ///
    /// Pass the register maps from the catalog that built the machine
    /// ([`Hooks::gdb_arches`](rsemu_core::machine::compose::Hooks::gdb_arches)).
    /// Each CPU family registers its own maps.
    ///
    /// A device is a CPU here when `arches` has a register map for its class
    /// ([`core::debug::for_cpu`](rsemu_core::debug::for_cpu)) and the machine
    /// gave it a clock domain. A core with no domain cannot be stepped, and
    /// presenting a thread that cannot be stepped is worse than not presenting
    /// it.
    ///
    /// The map is chosen per *instance*, not per class: `cpu.x86` is an 8088 on
    /// one board and an x86-64 part on another, and the width of the address
    /// space the board gave it is what says which.
    /// [`core::debug::for_cpu`](rsemu_core::debug::for_cpu) has the reasoning.
    #[must_use]
    pub fn new(machine: &'a mut Machine, arches: &[&'static Arch]) -> MachineTarget<'a> {
        let mut cpus = Vec::new();
        for (index, entry) in machine.devices().iter().enumerate() {
            let bits = entry
                .space_index()
                .and_then(|i| machine.spaces().get(i))
                .map(|entry| entry.space().bits());
            let Some(arch) = rsemu_core::debug::for_cpu(arches, entry.class().name, bits) else {
                continue;
            };
            let Some(domain) = entry.domain() else {
                continue;
            };
            cpus.push(Cpu {
                device: index,
                path: entry.path().to_string(),
                class: entry.class(),
                arch,
                domain,
                requester: entry.requester(),
                space: entry.space_index(),
                compared: if arch.architecture == Some("aarch64") {
                    TAG_MASK
                } else {
                    u64::MAX
                },
                bit_bands: BitBands::of(entry.device().as_ref()),
                tap: Arc::new(AccessTap::default()),
            });
        }
        let suppress = vec![None; cpus.len()];
        let held = vec![None; cpus.len()];
        let passed = vec![None; cpus.len()];
        MachineTarget {
            machine,
            cpus,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            observed: Vec::new(),
            pending: VecDeque::new(),
            last_watch: WatchKind::Write,
            suppress,
            held,
            passed,
        }
    }

    /// The machine being debugged.
    #[must_use]
    pub fn machine(&self) -> &Machine {
        self.machine
    }

    /// Read guest memory at a **physical** address, skipping translation.
    ///
    /// The untranslated half of the pair, and it is not a leftover: a monitor
    /// inspecting a boot ROM, a board bring-up check and anything that wants to
    /// see what is under a page table rather than through it all name bus
    /// addresses. GDB's own packets never do — there is no physical-address
    /// packet in the protocol — which is why this is an inherent method on the
    /// concrete target rather than part of [`DebugTarget`].
    ///
    /// # Errors
    ///
    /// [`TargetError::Fault`] if the bus refuses.
    pub fn read_physical(&self, cpu: usize, addr: u64, dst: &mut [u8]) -> TargetResult<()> {
        let entry = self.cpu(cpu)?;
        let space = self.space(entry)?;
        space
            .read_bytes(addr, dst, debug_attrs(entry.requester))
            .map_err(|_| TargetError::Fault)
    }

    /// Write guest memory at a **physical** address, skipping translation.
    ///
    /// See [`read_physical`](MachineTarget::read_physical).
    ///
    /// # Errors
    ///
    /// [`TargetError::Fault`] if the bus refuses.
    pub fn write_physical(&mut self, cpu: usize, addr: u64, src: &[u8]) -> TargetResult<()> {
        {
            let entry = self.cpu(cpu)?;
            let space = self.space(entry)?;
            space
                .write_bytes(addr, src, debug_attrs(entry.requester))
                .map_err(|_| TargetError::Fault)?;
        }
        self.invalidate_translations();
        self.resync_watchpoints();
        Ok(())
    }

    /// The machine being debugged, mutably.
    ///
    /// For a front end that has work of its own between session turns — pumping
    /// a console, checking a deadline. Running it from here would race the
    /// debugger's own idea of whether the guest is stopped, so do not.
    pub fn machine_mut(&mut self) -> &mut Machine {
        self.machine
    }

    fn cpu(&self, index: usize) -> TargetResult<&Cpu> {
        self.cpus.get(index).ok_or(TargetError::NoSuchCpu)
    }

    /// The address space a CPU's accesses go through.
    fn space(&self, cpu: &Cpu) -> TargetResult<&AddressSpace> {
        let index = cpu.space.ok_or(TargetError::Fault)?;
        self.machine
            .spaces()
            .get(index)
            .map(|entry| entry.space().as_ref())
            .ok_or(TargetError::Fault)
    }

    /// Where a virtual address lives, as this CPU's MMU maps it.
    ///
    /// The whole of the debugger's answer to paging: a `m` packet names an
    /// address the *guest* would use, and with the MMU on that is not the
    /// address the bus wants. A core with no MMU — or one whose MMU is off —
    /// answers [`DebugTranslation::Identity`](rsemu_core::device::DebugTranslation::Identity)
    /// and this is free.
    ///
    /// The walk itself is the core's, runs with [`MemAttrs::debug`] set, and
    /// sets no accessed or dirty bit; see
    /// [`Device::debug_translate`](rsemu_core::device::Device::debug_translate).
    ///
    /// # Errors
    ///
    /// [`TargetError::Unmapped`] when the tables map nothing there.
    pub fn translate(&self, cpu: usize, va: u64) -> TargetResult<u64> {
        let device = self.cpu(cpu)?.device;
        let entry = self
            .machine
            .devices()
            .get(device)
            .ok_or(TargetError::NoSuchCpu)?;
        entry
            .device()
            .debug_translate(va)
            .phys(va)
            .ok_or(TargetError::Unmapped)
    }

    /// Split a virtual range into runs that are contiguous in physical memory.
    ///
    /// Returns `(physical address, offset into the caller's buffer, length)`.
    ///
    /// Translating once per byte would be correct and unusably slow — a
    /// watchpoint poll runs this on every clock tick — and translating once for
    /// the whole range would be wrong the moment it crosses a page boundary,
    /// which a `m` packet for a 4 KiB region routinely does. So the range is cut
    /// on [`TRANSLATION_GRANULE`] boundaries: no MMU in the tree has a page
    /// smaller than that, so a run inside one is guaranteed contiguous, and the
    /// common case — a request that fits inside a single granule — is one
    /// translation and one bulk bus access, exactly as it was before this
    /// existed. Bulk, and not a byte at a time, because a 32-bit-only register
    /// must still see a 32-bit access.
    fn chunks(&self, cpu: usize, addr: u64, len: usize) -> TargetResult<Vec<(u64, usize, usize)>> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while at < len {
            let va = addr.wrapping_add(at as u64);
            // How far to the next granule boundary, capped by what is left.
            let to_boundary = TRANSLATION_GRANULE - (va & (TRANSLATION_GRANULE - 1));
            let run = to_boundary.min((len - at) as u64) as usize;
            out.push((self.translate(cpu, va)?, at, run));
            at += run;
        }
        Ok(out)
    }

    /// A CPU's architectural state, as its snapshot chunk.
    ///
    /// This is `Device::save` into a chunk of its own rather than
    /// `Machine::save` of everything: a register read happens on every stop and
    /// on every tick of a breakpoint-checking run, and serialising the guest's
    /// RAM each time would make the debugger unusable.
    fn chunk(&self, cpu: &Cpu) -> TargetResult<Vec<u8>> {
        if !cpu.arch.check() {
            return Err(TargetError::LayoutMismatch {
                class: cpu.class.name,
                expected: cpu.arch.verified_version,
                found: cpu.class.version,
            });
        }
        let entry = self
            .machine
            .devices()
            .get(cpu.device)
            .ok_or(TargetError::NoSuchCpu)?;
        let mut writer = StateWriter::new(MachineShape::new());
        {
            let mut chunk = writer.chunk(&cpu.path, cpu.class.name, cpu.class.version)?;
            entry.device().save(&mut chunk)?;
        }
        let bytes = writer.to_vec()?;
        let reader = StateReader::new(&bytes)?;
        let (_, _, data) = reader.load_raw(&cpu.path)?;
        if data.len() < cpu.arch.chunk_reach() {
            return Err(TargetError::LayoutMismatch {
                class: cpu.class.name,
                expected: cpu.arch.verified_version,
                found: cpu.class.version,
            });
        }
        Ok(data.to_vec())
    }

    /// Put a patched chunk back.
    fn set_chunk(&mut self, cpu: usize, data: &[u8]) -> TargetResult<()> {
        let device = self.cpu(cpu)?.device;
        let entry = self
            .machine
            .devices()
            .get(device)
            .ok_or(TargetError::NoSuchCpu)?;
        let mut reader = ChunkReader::new(data);
        entry.device().load(&mut reader)?;
        Ok(())
    }

    /// A little-endian field of the chunk, widened.
    fn field(chunk: &[u8], offset: usize, bytes: usize) -> TargetResult<u64> {
        let slice = chunk
            .get(offset..offset.checked_add(bytes).ok_or(TargetError::Fault)?)
            .ok_or(TargetError::Fault)?;
        let mut value: u64 = 0;
        for (i, byte) in slice.iter().enumerate() {
            value |= u64::from(*byte) << (i * 8);
        }
        Ok(value)
    }

    /// A CPU's program counter.
    fn pc_of(&self, index: usize) -> TargetResult<u64> {
        let cpu = self.cpu(index)?;
        let chunk = self.chunk(cpu)?;
        let reg = cpu
            .arch
            .regs
            .get(cpu.arch.pc)
            .ok_or(TargetError::NoSuchRegister)?;
        // Every core in the tree keeps its program counter at a fixed offset,
        // so the hook is asked only for form's sake — but a map that ever put
        // one behind a variable-length field would otherwise read the wrong
        // eight bytes on every tick of a breakpoint-checking run.
        if let Some(answer) = cpu.arch.read_computed(&chunk, cpu.arch.pc) {
            let bytes = answer.ok_or(TargetError::NoSuchRegister)?;
            return Self::field(&bytes, 0, bytes.len());
        }
        Self::field(&chunk, reg.offset, reg.bytes)
    }

    /// A CPU's instruction-retirement counter, if it has one.
    fn retired(&self, index: usize) -> TargetResult<Option<u64>> {
        let cpu = self.cpu(index)?;
        let Some(counter) = cpu.arch.retire else {
            return Ok(None);
        };
        let chunk = self.chunk(cpu)?;
        Self::field(&chunk, counter.offset, counter.bytes).map(Some)
    }

    /// Bring every processor level with virtual time, and queue a stop for
    /// each watched access made on the way. Returns whether anything ran.
    ///
    /// **What stands between a free run and a step.** A free-running slice
    /// ends wherever [`FREE_SLICE`] puts it, which is as a rule inside a
    /// scheduling round, and [`Machine::run_until`] does not split one:
    /// virtual time moves to the deadline, the round is not started, and the
    /// processors make the difference up when they are next run. That is
    /// right for a run and wrong for what a client does after stopping one:
    /// its `s`, which is one tick, would run everything deferred — many
    /// instructions for one step — and the registers it reads first would
    /// be those of a machine that is not where its clock says.
    /// [`Machine::settle`] runs exactly what was deferred, to an instruction
    /// boundary, without moving virtual time, so the stub does not have to
    /// know the rule rounds end by.
    ///
    /// A processor an observed watchpoint stops on the way ends a settle
    /// early. The stop is queued and this returns with the rest still
    /// deferred — the machine is on the instruction, which is where the
    /// client is about to be told it is — and the next call carries on.
    fn level(&mut self) -> TargetResult<bool> {
        let mut ran = false;
        loop {
            let owed = self.machine.deferred();
            if !self.machine.settle()? {
                break;
            }
            ran = true;
            let queued = self.pending.len();
            self.collect_accesses();
            // Level, stopped, or — which a scheduler keeping its own rules
            // does not do — no further on than before.
            let left = self.machine.deferred();
            if self.pending.len() != queued || left == GlobalTime::ZERO || left == owed {
                break;
            }
        }
        Ok(ran)
    }

    /// Advance virtual time by one tick of the finest CPU clock domain.
    ///
    /// The finest, so that on a machine with a fast and a slow core neither is
    /// stepped over. Time is advanced through `Machine::step_until`, which
    /// returns with every runnable unwound — the safe point of §4.7.
    fn tick(&mut self) -> TargetResult<()> {
        let now = self.machine.now();
        let mut deadline: Option<GlobalTime> = None;
        {
            let forest = self.machine.clocks();
            for cpu in &self.cpus {
                let Ok(tick) = forest.ticks(cpu.domain) else {
                    continue;
                };
                // A domain whose next tick has already gone by (it is behind
                // the timeline, or gated) needs the next one that has not.
                let mut ahead = 1u64;
                while let Ok(at) =
                    forest.global_time_of_tick(cpu.domain, tick.saturating_add(ahead))
                {
                    if at > now {
                        deadline = Some(match deadline {
                            Some(best) if best <= at => best,
                            _ => at,
                        });
                        break;
                    }
                    ahead += 1;
                    if ahead > 1024 {
                        break;
                    }
                }
            }
        }
        // No CPU could name a future tick — a machine with every clock gated.
        // Fall back to a plain slice so the scheduler's own events still fire.
        let deadline = deadline.unwrap_or_else(|| now.saturating_add(FREE_SLICE));
        // `step_until`, not `run_until`: one CPU tick is far inside a
        // scheduling round, and `run_until` declines a round its deadline falls
        // inside so that a sliced run and an unsliced one agree (§11.6). A
        // debugger is the one caller that needs the fragment instead — waiting
        // for the round's own boundary would step over every breakpoint between
        // here and it.
        self.machine.step_until(deadline)?;
        Ok(())
    }

    /// Every range of `cpu`'s bus a device will let a loader program, in
    /// ascending order.
    ///
    /// The one place the geometry is worked out: [`DebugTarget::memory_map`]
    /// turns these into `<memory type="flash">` elements and the three
    /// `vFlash` operations bound themselves by them, so the blocks GDB aligns
    /// its erases to and the blocks an erase actually clears cannot drift
    /// apart.
    ///
    /// A span exists when the leaf a *write* to the range lands on is a device
    /// that published a [`FlashLayout`](rsemu_core::space::FlashLayout),
    /// which is that device's promise that a
    /// debug write reaches its array (`core::space` itself still refuses a
    /// write to a read-only mapping, debug or not). Repeating windows are
    /// skipped: a mirror puts one sector at several addresses, and erasing it
    /// once per image is not what anyone means.
    fn flash_spans(&self, cpu: usize) -> TargetResult<Vec<FlashSpan>> {
        use rsemu_core::space::{FlatTarget, Perms};

        let entry = self.cpu(cpu)?;
        let space = self.space(entry)?;
        let view = space.try_view().ok_or(TargetError::Unsupported)?;
        let mut out: Vec<FlashSpan> = Vec::new();
        for flat in view.flat_view().entries() {
            if flat.is_empty() {
                continue;
            }
            let Some(leaf) = flat.write_to().or_else(|| flat.leaf()) else {
                continue;
            };
            if !leaf.perms().contains(Perms::WRITE) || leaf.period().is_some() {
                continue;
            }
            let FlatTarget::Io(ops, _) = leaf.target() else {
                continue;
            };
            let Some(layout) = ops.flash_layout() else {
                continue;
            };
            // The entry covers `[base, base + len)` of the device's own
            // region; each run of blocks is intersected with that, and the
            // result put back in bus addresses.
            let base = leaf.offset();
            let covered = base.saturating_add(flat.len());
            for run in &layout.blocks {
                if run.blocksize == 0 {
                    continue;
                }
                let lo = run.offset.max(base);
                let hi = run.offset.saturating_add(run.length).min(covered);
                if lo >= hi {
                    continue;
                }
                let span = FlashSpan {
                    start: flat.start().saturating_add(lo - base),
                    length: hi - lo,
                    blocksize: run.blocksize,
                    erased: layout.erased,
                };
                match out.last_mut() {
                    Some(last)
                        if last.blocksize == span.blocksize
                            && last.erased == span.erased
                            && last.start.saturating_add(last.length) == span.start =>
                    {
                        last.length = last.length.saturating_add(span.length);
                    }
                    _ => out.push(span),
                }
            }
        }
        Ok(out)
    }

    /// The spans, refusing a target that has no flash at all rather than
    /// answering `vFlashErase` with a silent success.
    fn flash_or_refuse(&self, cpu: usize) -> TargetResult<Vec<FlashSpan>> {
        let spans = self.flash_spans(cpu)?;
        if spans.is_empty() {
            return Err(TargetError::Unsupported);
        }
        Ok(spans)
    }

    /// Put `src` at bus address `addr` through the debug door.
    ///
    /// **Bus address, not virtual.** Everything `vFlash*` carries was matched
    /// by GDB against the memory map, and the map is the machine's own
    /// addresses — see [`DebugTarget::memory_map`].
    ///
    /// The whole slice is offered first, because a store that takes a burst
    /// should get one call. When it is refused the transfer is redone as
    /// aligned stores, widest first: `st.flash`'s array declines a bulk write
    /// on purpose — a block copy into flash is not a transfer the part can
    /// perform — and a loader on the real part does the same thing, one
    /// aligned store at a time through the programming interface.
    fn flash_poke(&self, cpu: usize, addr: u64, src: &[u8]) -> TargetResult<()> {
        let entry = self.cpu(cpu)?;
        let space = self.space(entry)?;
        let attrs = debug_attrs(entry.requester);
        if src.is_empty() || space.write_bytes(addr, src, attrs).is_ok() {
            return Ok(());
        }
        let mut at = 0u64;
        let total = src.len() as u64;
        while at < total {
            let here = addr.wrapping_add(at);
            let left = total - at;
            // The widest power-of-two store, at most eight bytes, that both
            // fits and is aligned where it lands.
            let mut n = 8u64;
            while n > 1 && (n > left || !here.is_multiple_of(n)) {
                n /= 2;
            }
            let piece = &src[at as usize..(at + n) as usize];
            space
                .write_bytes(here, piece, attrs)
                .map_err(|_| TargetError::Fault)?;
            at += n;
        }
        Ok(())
    }

    /// Fill `[addr, addr + len)` with `byte`, which is how an erase is done:
    /// the device's own door writes what the cells hold afterwards.
    fn flash_fill(&self, cpu: usize, addr: u64, len: u64, byte: u8) -> TargetResult<()> {
        /// Enough that a sector erase is a few hundred calls rather than tens
        /// of thousands, small enough to be a stack-sized allocation.
        const CHUNK: u64 = 4096;

        let buf = vec![byte; CHUNK.min(len.max(1)) as usize];
        let mut at = 0u64;
        while at < len {
            let n = CHUNK.min(len - at);
            self.flash_poke(cpu, addr.wrapping_add(at), &buf[..n as usize])?;
            at += n;
        }
        Ok(())
    }

    /// Whether two CPUs make their accesses in the same address space.
    fn shares_space(&self, a: usize, b: usize) -> bool {
        if a == b {
            return true;
        }
        let space = |index: usize| self.cpus.get(index).and_then(|cpu| cpu.space);
        matches!((space(a), space(b)), (Some(x), Some(y)) if x == y)
    }

    /// Which of its guest's accesses a CPU can report to an observer.
    fn observable(&self, cpu: usize) -> AccessKinds {
        self.cpus
            .get(cpu)
            .and_then(|cpu| self.machine.devices().get(cpu.device))
            .map_or(AccessKinds::NONE, |entry| {
                entry.device().access_watch_kinds()
            })
    }

    /// Which of its guest's accesses a CPU can be stopped before making.
    fn refusable(&self, cpu: usize) -> AccessKinds {
        self.cpus
            .get(cpu)
            .and_then(|cpu| self.machine.devices().get(cpu.device))
            .map_or(AccessKinds::NONE, |entry| {
                entry.device().access_refuse_kinds()
            })
    }

    /// Whether a watchpoint of `kind` stops `cpu` **before** the access
    /// rather than after it: the core says it can refuse every access the
    /// kind is about. Asked of each processor, so the two conventions can
    /// stand side by side on one bus.
    fn stops_before(&self, cpu: usize, kind: WatchKind) -> bool {
        self.refusable(cpu).contains(kind.accesses())
    }

    /// Whether a watchpoint of `kind` set on `cpu` is served by the access
    /// observer rather than by polling.
    ///
    /// It is when **every CPU in `cpu`'s address space** can report the
    /// accesses the kind is about, or be stopped before them. A watchpoint is on memory, and GDB sets
    /// one for the whole program rather than for a thread, so on a machine
    /// with several processors on one bus a store by any of them has to be
    /// seen. Where one of them cannot report, arming the others would be a
    /// watchpoint that misses silently, so `Z2` is polled as before — the
    /// poll reads the bytes, whoever wrote them — and `Z3`/`Z4` are refused.
    fn observes(&self, cpu: usize, kind: WatchKind) -> bool {
        cpu < self.cpus.len()
            && (0..self.cpus.len())
                .filter(|peer| self.shares_space(cpu, *peer))
                .all(|peer| {
                    self.observable(peer).contains(kind.accesses()) || self.stops_before(peer, kind)
                })
    }

    /// Whether two observed watchpoints are the same one: the same range and
    /// kind in the same address space.
    fn same_watch(&self, a: &Observed, b: &Observed) -> bool {
        a.kind == b.kind && a.addr == b.addr && a.len == b.len && self.shares_space(a.cpu, b.cpu)
    }

    /// Whether `watch` is armed now: set, or taken out and set again —
    /// with whichever thread of its address space selected, which after a
    /// stop is the thread that stopped.
    fn armed(&self, watch: &Observed) -> bool {
        self.observed.iter().any(|w| self.same_watch(w, watch))
    }

    /// The bit-band alias words of `watch`'s bytes as `cpu` reaches them:
    /// one inclusive range per window whose region the watch touches, and
    /// none on a core that publishes no windows.
    fn alias_spans(
        &self,
        cpu: usize,
        watch: &Observed,
    ) -> [Option<(u64, u64)>; BitBands::MAX_WINDOWS] {
        self.cpus
            .get(cpu)
            .and_then(|entry| entry.bit_bands)
            .map_or([None; BitBands::MAX_WINDOWS], |bands| {
                bands.alias_spans(watch.addr, watch.last())
            })
    }

    /// Whether an access by `cpu` at `address` is to a bit-band alias of a
    /// byte `watch` covers, and if so that byte's address.
    fn aliased(&self, cpu: usize, watch: &Observed, address: u64) -> Option<u64> {
        let (byte, _bit) = self.cpus.get(cpu)?.bit_bands?.target(address)?;
        (watch.addr..=watch.last()).contains(&byte).then_some(byte)
    }

    /// Give every CPU the watch its observed watchpoints add up to.
    ///
    /// Each watchpoint goes into one of the watch's two sets, by what the
    /// processor answers: the **before-set** where it can refuse the
    /// accesses the kind is about, so that it stops on the instruction, and
    /// the set of accesses reported once made where it cannot. Never both:
    /// a range in both would be heard of twice, refused and then made. The
    /// one kind of access a before-set cannot stop short of — a frame an
    /// exception pushes — is offered through it all the same and is not
    /// lost (see [`AccessTap`]).
    ///
    /// **While a processor is let through an instruction** it was stopped
    /// before (`passed`), nothing of that instruction is refused, so the
    /// before-set says nothing of what else it touches. For that long the
    /// *other* watchpoints of the before-set are in the set of accesses
    /// reported once made as well: an instruction that goes on to a second
    /// watchpoint is stopped past it, and that is a stop of its own (see
    /// "Before the access" on [`MachineTarget`]). The watchpoint the
    /// processor was stopped for is left out, so the access the client has
    /// been told about is not told again. Left in place once the pass is
    /// spent, the extra ranges hear nothing: a refused access is not made.
    ///
    /// Called only when the list changed, or which watchpoint a processor
    /// is being let past: attaching throws a translating engine's blocks
    /// away, and a target with no observed watchpoint never touches a
    /// core. Returns whether every core accepted.
    fn rearm(&mut self) -> bool {
        let mut accepted = true;
        for index in 0..self.cpus.len() {
            let compared = self.cpus[index].compared;
            let passing = self.passed[index].map(|pass| pass.watch);
            let reports = self.observable(index);
            let mut after = WatchSet::new();
            let mut before = WatchSet::new();
            for watch in &self.observed {
                if !self.shares_space(watch.cpu, index) {
                    continue;
                }
                let spans = self.alias_spans(index, watch);
                let arm = |set: &mut WatchSet| {
                    let (first, last) = watch.bounds(compared);
                    if compared == u64::MAX || watch.spans_tags(compared) {
                        set.watch(watch.kind.accesses(), watch.addr..=watch.last());
                    } else {
                        // Every value of the bits this processor does not
                        // compare: see `TAG_MASK`.
                        for tag in 0..=u64::from(u8::MAX) {
                            let tag = tag << TAG_MASK.trailing_ones();
                            set.watch(watch.kind.accesses(), first | tag..=last | tag);
                        }
                    }
                    for (first, last) in spans.into_iter().flatten() {
                        set.watch(watch.kind.accesses(), first..=last);
                    }
                };
                if !self.stops_before(index, watch.kind) {
                    arm(&mut after);
                    continue;
                }
                arm(&mut before);
                // A core that could refuse a kind and not report it would
                // refuse the whole watch: it is left as it was.
                if passing.is_some_and(|held| !self.same_watch(&held, watch))
                    && reports.contains(watch.kind.accesses())
                {
                    arm(&mut after);
                }
            }
            let tap = Arc::clone(&self.cpus[index].tap);
            let watch = (!after.is_empty() || !before.is_empty())
                .then(|| AccessWatch::new(after, tap).with_before_set(before));
            let device = self.cpus[index].device;
            accepted &= self.machine.attach_access_watch(device, watch);
        }
        accepted
    }

    /// Queue a stop for every watched access the processors made, or were
    /// stopped short of, during the run that has just returned. Returns
    /// whether a processor was newly stopped **before** an access.
    ///
    /// Called after every run while an observed watchpoint is armed, so
    /// nothing is left with a core to be mistaken for a later access. The
    /// order is the one the stops are reported in: processors in thread
    /// order, and each processor's accesses in the order its program made
    /// them. Several accesses by one processor that belong to the same
    /// watchpoint — both halves of a read-modify-write under `Z4` — are one
    /// stop, as they are one debug exception on hardware; accesses that
    /// belong to different watchpoints are a stop each.
    ///
    /// A **refused** access is the one stop of its instruction, which went
    /// no further. The processor is noted as standing on it
    /// ([`MachineTarget::release`] is what lets it go), and it stands there
    /// through any run that does not release it — it is offered the access
    /// again each time and refused again — so a refusal of the access it
    /// is already held for is the same stop and is not queued twice.
    ///
    /// The machine's own record of which processors an observer stopped
    /// ([`Machine::take_access_stops`]) says less than the taps do — the
    /// first access of an instruction that may have made several — and is
    /// taken so that it does not grow. One thing in it is acted on: a
    /// processor stopped before an access that no tap can account for. It
    /// is not left refusing the same instruction for ever; the instruction
    /// is let through.
    fn collect_accesses(&mut self) -> bool {
        if self.observed.is_empty() {
            return false;
        }
        let stops = self.machine.take_access_stops();
        let mut stopped_before = false;
        for cpu in 0..self.cpus.len() {
            let compared = self.cpus[cpu].compared;
            let passing = self.passed[cpu].map(|pass| pass.watch);
            let mut claimed: Vec<Observed> = Vec::new();
            for access in self.cpus[cpu].tap.take() {
                let wanted = AccessKinds::of(access.kind);
                let width = u64::from(access.width.max(1));
                // The watchpoint set first is the one an access that
                // touches several is named for. An access to a bit-band
                // alias of a watched byte is an access to that byte.
                let Some((watch, addr)) = self.observed.iter().copied().find_map(|w| {
                    if !self.shares_space(w.cpu, cpu) || !w.kind.accesses().contains(wanted) {
                        return None;
                    }
                    if w.touched_by(access.address, width, compared) {
                        return Some((w, w.reported(access.address, compared)));
                    }
                    Some((w, self.aliased(cpu, &w, access.address)?))
                }) else {
                    // No watchpoint claims it: one was removed between the
                    // access and now. The core has stopped all the same.
                    continue;
                };
                // An access heard of once made, of a watchpoint this
                // processor is stopped before: the instruction was let
                // through (`rearm`). It is a stop for any watchpoint but
                // the one the instruction was let through for — that
                // access is the one the client was told of before it was
                // made, and an access is named for one watchpoint.
                if !access.offered
                    && self.stops_before(cpu, watch.kind)
                    && passing.is_none_or(|held| self.same_watch(&held, &watch))
                {
                    continue;
                }
                let stop = Stop {
                    cpu,
                    kind: StopKind::Watchpoint { addr },
                };
                if access.refused {
                    // The program counter as a register read will give it,
                    // which is what it is compared with from here on.
                    let pc = self.pc_of(cpu).unwrap_or(access.pc);
                    let hold = Held { pc, watch };
                    if self.held[cpu]
                        .is_some_and(|held| held.pc == pc && self.same_watch(&held.watch, &watch))
                    {
                        continue;
                    }
                    self.held[cpu] = Some(hold);
                    stopped_before = true;
                    self.pending.push_back(Pending {
                        stop,
                        cause: Cause::Refused { watch, pc },
                    });
                    continue;
                }
                if claimed.contains(&watch) {
                    continue;
                }
                claimed.push(watch);
                self.pending.push_back(Pending {
                    stop,
                    cause: Cause::Observed(watch),
                });
            }
        }
        for stop in stops.into_iter().filter(|stop| stop.is_before()) {
            let known = self
                .cpus
                .iter()
                .position(|cpu| cpu.device == stop.device)
                .is_some_and(|cpu| self.held[cpu].is_some());
            if !known {
                let _ = self.machine.pass_access_stop(stop.device, true);
            }
        }
        stopped_before
    }

    /// Let go of every processor that stands stopped before an access, at
    /// the point the machine is about to run again.
    ///
    /// The instruction such a processor stands on is **passed**
    /// ([`Machine::pass_access_stop`]): it runs with nothing of it
    /// refused, once, and the watch — never touched — covers the
    /// instruction after. That is what a client's `s` from such a stop and
    /// its `c` both need, and it is given only to the instruction the
    /// client was told about:
    ///
    /// * not when the program counter has been moved off it — the pass
    ///   would be spent on an instruction nobody was told anything about;
    /// * not when the watchpoint is no longer armed. A client that takes
    ///   its watchpoints out to step over one needs no pass, and one that
    ///   deleted the watchpoint and set another over the same bytes is
    ///   owed that one's stop.
    ///
    /// A pass given and not yet used — the processor did not get to run:
    /// it sleeps, its clock is gated — is looked at again here. It is
    /// taken back when the program counter has moved since, and given
    /// again while the processor demonstrably has not run, because a
    /// client's register or memory write reloads a core and a reload
    /// disarms its pass.
    fn release(&mut self) {
        let mut changed = false;
        for cpu in 0..self.cpus.len() {
            let device = self.cpus[cpu].device;
            let was = self.passed[cpu].map(|pass| pass.watch);
            if let Some(hold) = self.held[cpu].take() {
                let here = self.pc_of(cpu).ok() == Some(hold.pc);
                let armed = here && self.armed(&hold.watch);
                let armed = self.machine.pass_access_stop(device, armed) && armed;
                self.passed[cpu] = armed.then(|| Passed {
                    pc: hold.pc,
                    retired: self.retired(cpu).ok().flatten(),
                    watch: hold.watch,
                });
            } else if let Some(pass) = self.passed[cpu] {
                let retired = self.retired(cpu).ok().flatten();
                let waiting = self.pc_of(cpu).ok() == Some(pass.pc)
                    && retired.is_some()
                    && retired == pass.retired;
                let _ = self.machine.pass_access_stop(device, waiting);
                if !waiting {
                    self.passed[cpu] = None;
                }
            }
            changed |= was != self.passed[cpu].map(|pass| pass.watch);
        }
        // Which watchpoint a processor is let past decides what else its
        // instruction is reported for, and that is in the watch: `rearm`.
        // With one watchpoint there is nothing else.
        if changed && self.observed.len() > 1 {
            let _ = self.rearm();
        }
    }

    /// Forget every stop before an access and take back every pass: the
    /// client they were for has gone.
    fn forget_held(&mut self) {
        for cpu in 0..self.cpus.len() {
            if self.held[cpu].take().is_some() || self.passed[cpu].take().is_some() {
                let _ = self.machine.pass_access_stop(self.cpus[cpu].device, false);
            }
        }
    }

    /// Whether a queued stop is still worth reporting.
    ///
    /// It is while what it was for is still armed. A client takes its
    /// breakpoints and watchpoints out when the target stops and puts them
    /// back before it resumes, so this is asked at the resume and not at
    /// the removal: a stop whose watchpoint went and came back is still
    /// owed, and one whose watchpoint was deleted is not.
    fn still_owed(&self, pending: &Pending) -> bool {
        match pending.cause {
            Cause::Observed(watch) => self.armed(&watch),
            // And the CPU has to be standing on the instruction still: an
            // access that was not made is not going to be, once the client
            // has moved the program counter.
            Cause::Refused { watch, pc } => {
                self.armed(&watch) && self.pc_of(pending.stop.cpu).ok() == Some(pc)
            }
            Cause::Polled { cpu, addr, len } => self
                .watchpoints
                .iter()
                .any(|w| w.cpu == cpu && w.addr == addr && w.len == len),
            // And the CPU has to be standing on it still: the client may
            // have moved the program counter.
            Cause::Breakpoint(point) => {
                self.breakpoints.contains(&point)
                    && self.pc_of(pending.stop.cpu).ok() == Some(point.addr)
            }
        }
    }

    /// The next queued stop that is still owed, taken off the queue.
    ///
    /// `wanted` picks among them; the ones it passes over stay queued, and
    /// the ones no longer owed are dropped as they are met.
    fn take_pending(&mut self, wanted: impl Fn(&Pending) -> bool) -> Option<Stop> {
        let mut at = 0;
        while let Some(pending) = self.pending.get(at).copied() {
            if !self.still_owed(&pending) {
                self.pending.remove(at);
            } else if wanted(&pending) {
                self.pending.remove(at);
                match pending.cause {
                    Cause::Observed(watch) | Cause::Refused { watch, .. } => {
                        self.last_watch = watch.kind;
                    }
                    Cause::Polled { .. } => self.last_watch = WatchKind::Write,
                    Cause::Breakpoint(_) => {}
                }
                return Some(pending.stop);
            } else {
                at += 1;
            }
        }
        None
    }

    /// Re-read every polled range, and queue a stop for each one that moved.
    fn poll_watchpoints(&mut self) {
        for i in 0..self.watchpoints.len() {
            let (cpu, addr, len) = {
                let watch = &self.watchpoints[i];
                (watch.cpu, watch.addr, watch.len)
            };
            let mut now = vec![0u8; usize::try_from(len).unwrap_or(0)];
            // A range the bus refuses is not a hit; it is a watchpoint the user
            // put somewhere there is no memory, and saying so once a tick would
            // drown the session.
            if self.read_memory(cpu, addr, &mut now).is_err() {
                continue;
            }
            let watch = &mut self.watchpoints[i];
            if watch.shadow != now {
                watch.shadow = now;
                self.pending.push_back(Pending {
                    stop: Stop {
                        cpu,
                        kind: StopKind::Watchpoint { addr },
                    },
                    cause: Cause::Polled { cpu, addr, len },
                });
            }
        }
    }

    /// Tell every CPU that guest memory changed under it.
    ///
    /// **A debugger that writes code has to say so, or the guest keeps running
    /// the old instructions.** A core on `engine = "jit"` caches blocks lifted
    /// from guest memory and drops them again when a *guest* store lands in
    /// the page they came from — `jit::cache`'s `note_write`, driven from the
    /// core's own execution path. A write from here does not go through that
    /// path: it goes straight at the address space, so nothing notices, and
    /// the cached block outlives the bytes it was lifted from. Measured on
    /// `cpu.riscv` with a four-instruction loop, a `gdb` patch one instruction
    /// into a hot block was executed forty times out of twenty-five thousand
    /// — the interpreter's share of the run — and ignored the rest.
    ///
    /// The route out is the one seam that already exists between this file and
    /// a `dyn Device`: `save` followed by `load`. Restoring a snapshot is
    /// *defined* to discard derived state (`ROADMAP.md` §4.5), and every core
    /// implements it that way for exactly this reason — `cpu.x86`'s `load`
    /// opens with "guest memory is about to be replaced wholesale by the rest
    /// of the restore, and a block cache filled from the old RAM describes a
    /// machine that no longer exists". A debugger write is a smaller version
    /// of the same event, so it gets the same answer. The chunk that goes back
    /// in is the one that just came out, so the architectural state is
    /// unchanged by construction, and the round trip is what a `P` packet
    /// already does on every register write.
    ///
    /// It is a bigger hammer than the page-granular `note_write` a core uses
    /// on itself, and deliberately: this file cannot see which pages a core
    /// lifted from, and a debugger write is not a hot path. What it costs is
    /// one `save`/`load` per CPU per `M` or `X` packet.
    ///
    /// **Known gap.** `cpu.arm.a64`'s `load` flushes its TLB but not its block
    /// cache, so this does not reach it — the same omission also means a
    /// snapshot restored into a warm AArch64 core keeps stale translations,
    /// which is the more serious half. `cpu.riscv` and `cpu.x86` both flush.
    /// The fix belongs in that core, next to the `jit.flush()` its `reset` is
    /// also missing.
    fn invalidate_translations(&mut self) {
        for index in 0..self.cpus.len() {
            let Ok(cpu) = self.cpu(index) else { continue };
            // A core whose chunk this build cannot decode is left alone: it is
            // already refusing every register access, and handing its own
            // bytes back to it would be the one operation that could not be
            // checked first.
            let Ok(chunk) = self.chunk(cpu) else { continue };
            let _ = self.set_chunk(index, &chunk);
        }
    }

    /// Refresh every shadow without reporting a hit.
    ///
    /// Called after the debugger writes memory itself, so that GDB poking a
    /// watched byte does not immediately trip its own watchpoint.
    fn resync_watchpoints(&mut self) {
        for i in 0..self.watchpoints.len() {
            let (cpu, addr, len) = {
                let watch = &self.watchpoints[i];
                (watch.cpu, watch.addr, watch.len)
            };
            let mut now = vec![0u8; usize::try_from(len).unwrap_or(0)];
            if self.read_memory(cpu, addr, &mut now).is_ok() {
                self.watchpoints[i].shadow = now;
            }
        }
    }

    /// Queue a stop for every CPU that has arrived on an armed breakpoint.
    ///
    /// Every one, in thread order: two cores can reach breakpoints in the
    /// same tick, and the one not reported now would be standing on its
    /// breakpoint at the next resume, which is exactly what
    /// [`DebugTarget::begin_resume`] tells this not to report.
    fn breakpoint_hits(&mut self) -> TargetResult<()> {
        if self.breakpoints.is_empty() {
            return Ok(());
        }
        for index in 0..self.cpus.len() {
            let pc = self.pc_of(index)?;
            if self.suppress.get(index).copied().flatten() == Some(pc) {
                continue;
            }
            if let Some(slot) = self.suppress.get_mut(index) {
                *slot = None;
            }
            if let Some(point) = self.breakpoints.iter().find(|b| b.addr == pc).copied() {
                self.pending.push_back(Pending {
                    stop: Stop {
                        cpu: index,
                        kind: StopKind::Breakpoint {
                            hardware: point.hardware,
                        },
                    },
                    cause: Cause::Breakpoint(point),
                });
            }
        }
        Ok(())
    }
}

/// `rwx` for a mapping's terms, which is what a user reads a memory map for.
///
/// `Perms` is a bitfield newtype and its `Debug` is the number, which is not
/// what anybody wants in a map dump.
fn perms_text(perms: rsemu_core::space::Perms) -> String {
    let bit = |set: bool, c: char| if set { c } else { '-' };
    [
        bit(perms.contains(rsemu_core::space::Perms::READ), 'r'),
        bit(perms.contains(rsemu_core::space::Perms::WRITE), 'w'),
        bit(perms.contains(rsemu_core::space::Perms::EXEC), 'x'),
    ]
    .into_iter()
    .collect()
}

/// What `monitor help` prints.
///
/// The commands are the ones with machinery already behind them, and the pair
/// that justifies the whole surface is `x` and `xp`: GDB's own `x` is always
/// virtual, because the protocol has no physical-address packet, so a *bus*
/// address — a boot ROM under a page table, a BAR before the guest has mapped
/// it — is not reachable from a GDB session by any other route.
const MONITOR_HELP: &str = "\
rsemu monitor commands (addresses are hex, lengths decimal):
  devices            the device tree, with class and instance path
  diagnostics [path [field]] read counters and status
  spaces             the machine's address spaces
  map [space]        what is mapped where, for this CPU's space or a named one
  x <addr> [len]     read guest memory at a VIRTUAL address, through this CPU
  xp <addr> [len]    read guest memory at a PHYSICAL address, no translation
  translate <addr>   where this CPU's MMU maps a virtual address
  time [raw|detail]  virtual time, exact @count or scheduling progress
  hash               the machine state hash (ROADMAP.md \u{a7}0)
Every read here sets MemAttrs::debug, so nothing it looks at changes.
";

/// How many bytes `x` and `xp` show when nobody says.
const MONITOR_DUMP_DEFAULT: u64 = 64;

/// The most they will show, so a typo cannot ask for a megabyte over a socket
/// that frames one packet at a time.
const MONITOR_DUMP_MAX: u64 = 1024;

fn diagnostic_fields(machine: &Machine, path: &str) -> Result<Vec<rsemu_core::Diagnostic>, String> {
    let entry = machine
        .device(path)
        .ok_or_else(|| format!("no device at `{}`\n", path.escape_debug()))?;
    let _guard = machine.stop_the_world();
    Ok(entry.device().diagnostics())
}

/// Take the same read-only sample for the console's wait command and GDB.
pub(crate) fn diagnostic_field(
    machine: &Machine,
    path: &str,
    field: &str,
) -> Result<rsemu_core::Diagnostic, String> {
    diagnostic_fields(machine, path)?
        .into_iter()
        .find(|f| f.name == field)
        .ok_or_else(|| {
            format!(
                "no diagnostic `{}` for `{}`\n",
                field.escape_debug(),
                path.escape_debug()
            )
        })
}

impl MachineTarget<'_> {
    /// `<addr>` as a monitor command writes it: hex, with an optional `0x`.
    fn monitor_addr(text: Option<&str>) -> Result<u64, String> {
        let text = text.ok_or_else(|| String::from("an address is needed\n"))?;
        let body = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
        u64::from_str_radix(body.unwrap_or(text), 16)
            .map_err(|_| format!("`{text}` is not a hex address\n"))
    }

    /// `[len]` as a monitor command writes it: decimal, bounded.
    fn monitor_len(text: Option<&str>) -> Result<u64, String> {
        let Some(text) = text else {
            return Ok(MONITOR_DUMP_DEFAULT);
        };
        let len: u64 = text
            .parse()
            .map_err(|_| format!("`{text}` is not a length\n"))?;
        if len == 0 || len > MONITOR_DUMP_MAX {
            return Err(format!("a length must be 1..={MONITOR_DUMP_MAX}\n"));
        }
        Ok(len)
    }

    /// `x` and `xp`: the same dump, one translated and one not.
    fn monitor_dump(
        &self,
        cpu: usize,
        addr: Option<&str>,
        len: Option<&str>,
        physical: bool,
    ) -> String {
        let (addr, len) = match (Self::monitor_addr(addr), Self::monitor_len(len)) {
            (Ok(a), Ok(l)) => (a, l),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        let mut buf = vec![0u8; len as usize];
        let read = if physical {
            self.read_physical(cpu, addr, &mut buf)
        } else {
            self.read_memory(cpu, addr, &mut buf)
        };
        if let Err(e) = read {
            return format!("{e}\n");
        }
        let mut out = String::new();
        for (row, chunk) in buf.chunks(16).enumerate() {
            let at = addr.wrapping_add(row as u64 * 16);
            let _ = write!(out, "{at:08x} ");
            for byte in chunk {
                let _ = write!(out, " {byte:02x}");
            }
            for _ in chunk.len()..16 {
                out.push_str("   ");
            }
            out.push_str("  |");
            for byte in chunk {
                out.push(if byte.is_ascii_graphic() || *byte == b' ' {
                    char::from(*byte)
                } else {
                    '.'
                });
            }
            out.push_str("|\n");
        }
        out
    }

    /// `translate`: the debug MMU walk, on its own, so a user can see the
    /// answer the `x`/`xp` pair differ by.
    fn monitor_translate(&self, cpu: usize, addr: Option<&str>) -> String {
        let addr = match Self::monitor_addr(addr) {
            Ok(a) => a,
            Err(e) => return e,
        };
        match self.translate(cpu, addr) {
            Ok(pa) if pa == addr => format!("{addr:#x} -> {pa:#x} (identity)\n"),
            Ok(pa) => format!("{addr:#x} -> {pa:#x}\n"),
            Err(e) => format!("{addr:#x}: {e}\n"),
        }
    }

    /// A run can advance the clock without finishing a scheduling
    /// round. Show both positions without settling the machine.
    fn monitor_time_detail(&self) -> String {
        let scheduler = self.machine.scheduler();
        let mut out = String::new();
        for (name, time) in [
            ("now", scheduler.now()),
            ("frontier", scheduler.frontier()),
            ("deferred", scheduler.deferred()),
            ("quantum", scheduler.config().quantum),
        ] {
            let _ = writeln!(
                out,
                "{name:<8} {} ns (@{})",
                time.as_nanos_nearest(),
                time.raw()
            );
        }
        out
    }

    /// Take the sample first, then format it outside the stop guard.
    /// A request for one device need not visit the others.
    fn monitor_diagnostics(&self, path: Option<&str>) -> String {
        let mut out = String::new();
        if let Some(path) = path {
            let fields = match diagnostic_fields(self.machine, path) {
                Ok(fields) => fields,
                Err(err) => return err,
            };
            if fields.is_empty() {
                return format!("no diagnostics for `{}`\n", path.escape_debug());
            }
            for field in fields {
                let _ = writeln!(out, "{}.{field}", path.escape_debug());
            }
        } else {
            for (path, field) in self.machine.diagnostics() {
                let _ = writeln!(out, "{}.{field}", path.escape_debug());
            }
            if out.is_empty() {
                out.push_str("no device diagnostics available\n");
            }
        }
        out
    }

    /// `map`: what is mapped where in a space.
    fn monitor_map(&self, cpu: usize, name: Option<&str>) -> String {
        let index = match name {
            Some(name) => {
                match self
                    .machine
                    .spaces()
                    .iter()
                    .position(|entry| entry.name() == name)
                {
                    Some(i) => i,
                    None => return format!("no address space named `{name}`\n"),
                }
            }
            None => match self.cpu(cpu).ok().and_then(|entry| entry.space) {
                Some(i) => i,
                None => return String::from("this CPU has no address space\n"),
            },
        };
        let Some(entry) = self.machine.spaces().get(index) else {
            return String::from("no such address space\n");
        };
        let space = entry.space();
        // `try_view` rather than `view`: the map is a nicety, and blocking a
        // debugger behind a topology change that is mid-flight is not.
        let Some(view) = space.try_view() else {
            return String::from("the address space is being rebuilt; try again\n");
        };
        let mut rows: Vec<(u64, u64, String, String)> = view
            .mappings()
            .map(|(_, m)| {
                (
                    m.base,
                    m.region.len(),
                    m.region.name().to_string(),
                    perms_text(m.perms),
                )
            })
            .collect();
        rows.sort_by_key(|(base, len, _, _)| (*base, *len));
        let mut out = format!("{} ({} bits)\n", entry.name(), space.bits());
        for (base, len, name, perms) in rows {
            let _ = writeln!(
                out,
                "  {base:#014x}-{:#014x}  {name}  {perms}",
                base.saturating_add(len).saturating_sub(1)
            );
        }
        out
    }
}

impl DebugTarget for MachineTarget<'_> {
    fn cpu_count(&self) -> usize {
        self.cpus.len()
    }

    fn cpu_path(&self, cpu: usize) -> TargetResult<&str> {
        Ok(self.cpu(cpu)?.path.as_str())
    }

    fn arch(&self, cpu: usize) -> TargetResult<&'static Arch> {
        Ok(self.cpu(cpu)?.arch)
    }

    fn read_registers(&self, cpu: usize) -> TargetResult<Vec<u8>> {
        let entry = self.cpu(cpu)?;
        let chunk = self.chunk(entry)?;
        let mut out = Vec::with_capacity(entry.arch.packet_len());
        for (index, reg) in entry.arch.regs.iter().enumerate() {
            match entry.arch.read_computed(&chunk, index) {
                Some(Some(bytes)) => out.extend_from_slice(&bytes),
                Some(None) => return Err(TargetError::NoSuchRegister),
                None => {
                    let slice = chunk
                        .get(reg.offset..reg.offset + reg.bytes)
                        .ok_or(TargetError::NoSuchRegister)?;
                    out.extend_from_slice(slice);
                }
            }
        }
        Ok(out)
    }

    fn write_registers(&mut self, cpu: usize, data: &[u8]) -> TargetResult<()> {
        let entry = self.cpu(cpu)?;
        if data.len() != entry.arch.packet_len() {
            return Err(TargetError::NoSuchRegister);
        }
        let arch = entry.arch;
        let mut chunk = self.chunk(entry)?;
        // A register that *selects where another one lives* has to go in
        // first, whatever order the packet has them in — `Computed::selects`
        // names them, and AArch64's `cpsr`/`sp` pair is why. So the write is
        // two passes: everything but the selected-into registers, then those.
        let selects: &[usize] = arch.computed.map_or(&[], |c| c.selects);
        let mut later: Vec<(usize, usize, usize)> = Vec::new();
        let mut at = 0usize;
        for (index, reg) in arch.regs.iter().enumerate() {
            let src = data.get(at..at + reg.bytes).ok_or(TargetError::Fault)?;
            at += reg.bytes;
            // A computed register that is not itself a selector waits for the
            // second pass. `RegDesc::COMPUTED` is what marks one, and it is
            // the same marker `Arch::chunk_reach` reads.
            if reg.offset == RegDesc::COMPUTED && !selects.is_empty() && !selects.contains(&index) {
                later.push((index, at - reg.bytes, reg.bytes));
                continue;
            }
            match arch.write_computed(&mut chunk, index, src) {
                Some(true) => {}
                Some(false) => return Err(TargetError::NoSuchRegister),
                None => {
                    let dst = chunk
                        .get_mut(reg.offset..reg.offset + reg.bytes)
                        .ok_or(TargetError::Fault)?;
                    dst.copy_from_slice(src);
                }
            }
        }
        for (index, at, bytes) in later {
            let src = data.get(at..at + bytes).ok_or(TargetError::Fault)?;
            if arch.write_computed(&mut chunk, index, src) != Some(true) {
                return Err(TargetError::NoSuchRegister);
            }
        }
        self.set_chunk(cpu, &chunk)
    }

    fn read_register(&self, cpu: usize, index: usize) -> TargetResult<Vec<u8>> {
        let entry = self.cpu(cpu)?;
        let reg = entry
            .arch
            .regs
            .get(index)
            .ok_or(TargetError::NoSuchRegister)?;
        let chunk = self.chunk(entry)?;
        if let Some(answer) = entry.arch.read_computed(&chunk, index) {
            return answer.ok_or(TargetError::NoSuchRegister);
        }
        chunk
            .get(reg.offset..reg.offset + reg.bytes)
            .map(<[u8]>::to_vec)
            .ok_or(TargetError::NoSuchRegister)
    }

    fn write_register(&mut self, cpu: usize, index: usize, data: &[u8]) -> TargetResult<()> {
        let entry = self.cpu(cpu)?;
        let reg = *entry
            .arch
            .regs
            .get(index)
            .ok_or(TargetError::NoSuchRegister)?;
        if data.len() != reg.bytes {
            return Err(TargetError::NoSuchRegister);
        }
        let arch = entry.arch;
        let mut chunk = self.chunk(entry)?;
        match arch.write_computed(&mut chunk, index, data) {
            Some(true) => {}
            Some(false) => return Err(TargetError::NoSuchRegister),
            None => {
                let dst = chunk
                    .get_mut(reg.offset..reg.offset + reg.bytes)
                    .ok_or(TargetError::Fault)?;
                dst.copy_from_slice(data);
            }
        }
        self.set_chunk(cpu, &chunk)
    }

    fn read_memory(&self, cpu: usize, addr: u64, dst: &mut [u8]) -> TargetResult<()> {
        let entry = self.cpu(cpu)?;
        let space = self.space(entry)?;
        let attrs = debug_attrs(entry.requester);
        for (pa, at, len) in self.chunks(cpu, addr, dst.len())? {
            space
                .read_bytes(pa, &mut dst[at..at + len], attrs)
                .map_err(|_| TargetError::Fault)?;
        }
        Ok(())
    }

    fn write_memory(&mut self, cpu: usize, addr: u64, src: &[u8]) -> TargetResult<()> {
        {
            let entry = self.cpu(cpu)?;
            let space = self.space(entry)?;
            let attrs = debug_attrs(entry.requester);
            for (pa, at, len) in self.chunks(cpu, addr, src.len())? {
                space
                    .write_bytes(pa, &src[at..at + len], attrs)
                    .map_err(|_| TargetError::Fault)?;
            }
        }
        self.invalidate_translations();
        self.resync_watchpoints();
        Ok(())
    }

    fn add_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()> {
        let point = Breakpoint { addr, hardware };
        if !self.breakpoints.contains(&point) {
            self.breakpoints.push(point);
        }
        Ok(())
    }

    fn remove_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()> {
        self.breakpoints
            .retain(|b| !(b.addr == addr && b.hardware == hardware));
        Ok(())
    }

    /// What holds for every CPU: `Z2`, which is polled where it cannot be
    /// observed. [`watch_support_for`](DebugTarget::watch_support_for) is
    /// the per-CPU answer the `Z` packets use.
    fn watch_support(&self) -> WatchSupport {
        WatchSupport {
            write: true,
            read: false,
            access: false,
        }
    }

    fn watch_support_for(&self, cpu: usize) -> WatchSupport {
        WatchSupport {
            write: true,
            // Seeing a guest *read* takes a core that reports its accesses.
            // Refused rather than faked on one that does not.
            read: self.observes(cpu, WatchKind::Read),
            access: self.observes(cpu, WatchKind::Access),
        }
    }

    fn add_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        self.cpu(cpu)?;
        if len == 0 {
            return Err(TargetError::Unsupported);
        }
        if self.observes(cpu, kind) {
            let watch = Observed {
                cpu,
                kind,
                addr,
                len,
            };
            // One watchpoint per range and kind in an address space,
            // whichever of its threads the client had selected: it is the
            // memory that is watched, and the `z` that takes it out may
            // come with another thread selected.
            if self.observed.iter().any(|w| self.same_watch(w, &watch)) {
                return Ok(());
            }
            self.observed.push(watch);
            if self.rearm() {
                return Ok(());
            }
            // A core said it could observe and then refused the watch. Take
            // the watchpoint back out and serve it the old way if there is
            // one.
            self.observed.pop();
            let _ = self.rearm();
        }
        match kind {
            WatchKind::Write => self.add_watchpoint(cpu, addr, len),
            _ => Err(TargetError::Unsupported),
        }
    }

    fn remove_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        let watch = Observed {
            cpu,
            kind,
            addr,
            len,
        };
        // Whichever thread of that address space it was set with: a client
        // removes a watchpoint with the thread selected that last stopped,
        // which need not be the one selected when it was inserted.
        let kept: Vec<Observed> = self
            .observed
            .iter()
            .copied()
            .filter(|w| !self.same_watch(w, &watch))
            .collect();
        let removed = kept.len() != self.observed.len();
        self.observed = kept;
        if removed {
            // A stop already queued for it stays queued: the client may be
            // about to put the watchpoint back, and `still_owed` is asked
            // when it resumes. Nothing new can be: every run is followed by
            // `collect_accesses`, so no core is holding an access now. A
            // processor stopped before an access of this watchpoint stays
            // noted as such until the resume, for the same reason.
            let _ = self.rearm();
            let _ = self.machine.take_access_stops();
        }
        match kind {
            WatchKind::Write => self.remove_watchpoint(cpu, addr, len),
            _ => Ok(()),
        }
    }

    fn watch_stop_kind(&self) -> WatchKind {
        self.last_watch
    }

    fn client_gone(&mut self) {
        // Nobody is left to report a queued stop to.
        self.pending.clear();
        self.forget_held();
        if !self.observed.is_empty() {
            self.observed.clear();
            let _ = self.rearm();
            let _ = self.machine.take_access_stops();
        }
    }

    /// The polled write watchpoint, on any CPU.
    /// [`add_watchpoint_kind`](DebugTarget::add_watchpoint_kind) is what
    /// picks between this and the access observer.
    fn add_watchpoint(&mut self, cpu: usize, addr: u64, len: u64) -> TargetResult<()> {
        if len == 0 || len > 4096 {
            return Err(TargetError::Unsupported);
        }
        // A CPU index the client made up is refused here rather than papered
        // over with zero, which is what the polling loop used to do.
        self.cpu(cpu)?;
        if self
            .watchpoints
            .iter()
            .any(|w| w.cpu == cpu && w.addr == addr && w.len == len)
        {
            return Ok(());
        }
        let mut shadow = vec![0u8; usize::try_from(len).map_err(|_| TargetError::Unsupported)?];
        self.read_memory(cpu, addr, &mut shadow)?;
        self.watchpoints.push(Watch {
            cpu,
            addr,
            len,
            shadow,
        });
        Ok(())
    }

    fn remove_watchpoint(&mut self, cpu: usize, addr: u64, len: u64) -> TargetResult<()> {
        // For any thread of the address space it was set in, as an observed
        // one is removed.
        let kept: Vec<usize> = (0..self.watchpoints.len())
            .filter(|&i| {
                let w = &self.watchpoints[i];
                !(self.shares_space(w.cpu, cpu) && w.addr == addr && w.len == len)
            })
            .collect();
        let mut index = 0;
        self.watchpoints.retain(|_| {
            index += 1;
            kept.contains(&(index - 1))
        });
        Ok(())
    }

    fn step(&mut self, cpu: usize) -> TargetResult<Stop> {
        self.cpu(cpu)?;
        // A stop already owed to the client is this resume's answer, and
        // nothing runs: see "One stop at a time".
        if let Some(stop) = self.take_pending(|_| true) {
            return Ok(stop);
        }
        // A processor stopped before an access makes it now: for this CPU
        // that is the step, and it is not reported a second time.
        self.release();
        // One tick is one instruction only on a machine that stands where
        // its clock says. A session's own free run is settled when it is
        // interrupted (`DebugTarget::settle`); this is for a machine
        // somebody else ran — the monitor's `run`, a front end between two
        // turns. A watched access made on the way is what the client is
        // told, and nothing more runs.
        if self.level()?
            && let Some(stop) = self.take_pending(|_| true)
        {
            return Ok(stop);
        }
        let before_pc = self.pc_of(cpu)?;
        let before_retired = self.retired(cpu)?;
        // Where the *other* CPUs stand, so that one of them arriving on a
        // breakpoint while this one steps is told from one that was
        // already there.
        let mut stood: Vec<Option<u64>> = Vec::new();
        if !self.breakpoints.is_empty() {
            for index in 0..self.cpus.len() {
                stood.push(self.pc_of(index).ok());
            }
        }
        let mut finished = false;
        for _ in 0..MAX_TICKS_PER_INSN {
            self.tick()?;
            let stopped_before = self.collect_accesses();
            // A core an observer stopped has finished its instruction — or
            // was refused it, and stands on it — and when it is this one
            // that is where the step ends.
            if self.pending.iter().any(|p| p.stop.cpu == cpu) {
                finished = true;
                break;
            }
            let moved = match before_retired {
                Some(before) => self.retired(cpu)? != Some(before),
                // No retirement counter: fall back to the program counter,
                // which is right except for an instruction that branches to
                // itself.
                None => self.pc_of(cpu)? != before_pc,
            };
            if moved {
                finished = true;
                break;
            }
            // Another CPU was stopped before an access, and this one has
            // not finished its instruction. That processor stands where it
            // is until it is let go, and a round it closes on its way may
            // be one this CPU never ran in: ticking on could wait for ever.
            // Its stop is what the step ends in.
            if stopped_before {
                break;
            }
        }
        if let Some(slot) = self.suppress.get_mut(cpu) {
            *slot = None;
        }
        for (index, before) in stood.into_iter().enumerate() {
            if index == cpu {
                // Stepping onto a breakpoint is a finished step.
                continue;
            }
            let Ok(pc) = self.pc_of(index) else { continue };
            if before == Some(pc) {
                continue;
            }
            if let Some(point) = self.breakpoints.iter().find(|b| b.addr == pc).copied() {
                self.pending.push_back(Pending {
                    stop: Stop {
                        cpu: index,
                        kind: StopKind::Breakpoint {
                            hardware: point.hardware,
                        },
                    },
                    cause: Cause::Breakpoint(point),
                });
            }
        }
        self.poll_watchpoints();
        // What this CPU's own instruction did comes first, and a polled
        // watchpoint with it — a changed byte does not say who changed it.
        // What another CPU did meanwhile is reported at the next resume: the
        // client asked for this thread's step and is told it finished.
        if let Some(stop) =
            self.take_pending(|p| p.stop.cpu == cpu || matches!(p.cause, Cause::Polled { .. }))
        {
            return Ok(stop);
        }
        if !finished && let Some(stop) = self.take_pending(|_| true) {
            return Ok(stop);
        }
        Ok(Stop {
            cpu,
            kind: StopKind::Trap,
        })
    }

    fn begin_resume(&mut self) {
        for index in 0..self.cpus.len() {
            let here = self.pc_of(index).ok();
            if let Some(slot) = self.suppress.get_mut(index) {
                *slot = here;
            }
        }
    }

    fn set_debug_halted(&mut self, halted: bool) {
        self.machine.set_debug_halted(halted);
    }

    fn settle(&mut self) -> TargetResult<Option<Stop>> {
        self.level()?;
        Ok(self.take_pending(|_| true))
    }

    fn resume(&mut self) -> TargetResult<Option<Stop>> {
        // A stop already owed to the client is this resume's answer, and
        // nothing runs: see "One stop at a time".
        if let Some(stop) = self.take_pending(|_| true) {
            return Ok(Some(stop));
        }
        // Every stop has been told: a processor stopped before an access
        // makes it now.
        self.release();
        // Nothing armed: run flat out. This is the case that matters for
        // "attach, look around, continue".
        if self.breakpoints.is_empty() && self.watchpoints.is_empty() {
            // Any deadline will do: what a slice that ends inside a
            // scheduling round leaves deferred is run by the next slice,
            // or by `level` when the client stops the run.
            let deadline = self.machine.now().saturating_add(FREE_SLICE);
            if self.observed.is_empty() {
                self.machine.run_until(deadline)?;
                return Ok(None);
            }
            // Only observed watchpoints, and one CPU: nothing needs a look
            // after every tick, because the run itself returns at the close
            // of the round the core stopped in, on the instruction. With
            // more than one CPU the others would be up to a quantum past
            // it, so that machine is walked a tick at a time below, as it
            // is for a breakpoint. So is one on a scheduler whose rounds a
            // core cannot close where it stops (`Machine::attach_access_watch`,
            // "Where exactly the machine stops"): the round would run out,
            // virtual time with it, and the core be left that far behind
            // its clock — which no settling makes up, and the step after
            // the stop would: a quantum of instructions for one `s`.
            if self.cpus.len() == 1 && self.machine.threading_mode() == ThreadingMode::Deterministic
            {
                self.machine.run_until(deadline)?;
                self.collect_accesses();
                return Ok(self.take_pending(|_| true));
            }
        }
        // A walk a tick at a time starts from a machine that stands where
        // its clock says, or its first tick is not one instruction. What
        // was reached on the way there is looked for as after any tick.
        if self.level()? {
            self.breakpoint_hits()?;
            self.poll_watchpoints();
            if let Some(stop) = self.take_pending(|_| true) {
                return Ok(Some(stop));
            }
        }
        for _ in 0..FINE_TICKS {
            self.tick()?;
            // In this order, which is the order they are reported in. The
            // accesses come before the breakpoints: an access was made by
            // the instruction that has just finished, and a breakpoint the
            // core now stands on is the next one's.
            self.collect_accesses();
            self.breakpoint_hits()?;
            self.poll_watchpoints();
            if let Some(stop) = self.take_pending(|_| true) {
                return Ok(Some(stop));
            }
        }
        Ok(None)
    }

    /// Built from the flat view of the CPU's own address space, so it is the
    /// map the machine file actually produced rather than a board-specific
    /// string someone has to remember to update.
    ///
    /// The classification is the one question GDB asks of a region — may I
    /// write here — answered from where a *write* to that range would land:
    /// its own leaf, or the separate one an incompletely decoded board sends
    /// writes to. A range whose write side is a
    /// [`FlatTarget::Rom`](rsemu_core::space::FlatTarget::Rom) is `rom` however
    /// the mapping is permitted, because a ROM store answers a write by
    /// ignoring it or faulting either way.
    ///
    /// A range whose write side is a device that published a
    /// [`FlashLayout`](rsemu_core::space::FlashLayout) is `flash`, split into
    /// one region per run of equal-sized erase blocks — which is where the
    /// blocksize GDB aligns its erases to comes from. The device publishing
    /// that layout is also what says a debug write reaches the array, so
    /// nothing here has to decide whether `vFlashWrite` will work: only a
    /// region that has already promised it is offered.
    ///
    /// **Only while the CPU is not translating**, because the ranges are bus
    /// addresses: see the first lines of the body. "Not translating" is the
    /// core's own word,
    /// [`DebugTranslation::Identity`](rsemu_core::device::DebugTranslation::Identity)
    /// from `debug_translate`: a core with no MMU, and one whose MMU is off
    /// and says so — the x86 core before paging is on, and the AArch32
    /// A-profile core from `rsemu-cpu-arm` 0.4.20 (before that it answered
    /// a mapping of each address onto itself, and was given no map). A client fetches the map
    /// once, so one that attached before the guest turned its MMU on keeps
    /// the map it was given; `set mem inaccessible-by-default off` is what
    /// that session needs to read a virtual address the map does not list.
    ///
    /// Adjacent ranges of the same kind are merged. The flat view splits on
    /// every mapping boundary and GDB has no use for the seams; a board with
    /// sixteen consecutive peripheral pages is one `<memory>` element here.
    fn memory_map(&self, cpu: usize) -> TargetResult<Vec<MemRegion>> {
        use rsemu_core::space::{FlatTarget, Perms};

        let entry = self.cpu(cpu)?;
        // The map is of the bus, and a client reads it as a map of the
        // addresses it uses — which are virtual. With no translation in
        // force the two are one. With the MMU on they are not, and a map
        // of physical ranges is then worse than none: GDB refuses, without
        // sending a packet, to read any address the map leaves out (its
        // manual, "Memory Region Attributes", `set mem
        // inaccessible-by-default`), which is most of a paged guest's
        // address space — a watchpoint there has no value to compare and
        // is never reported. So a CPU that is translating has no map to
        // give, and the stub does not offer one.
        if self
            .machine
            .devices()
            .get(entry.device)
            .is_some_and(|device| {
                device.device().debug_translate(0) != rsemu_core::device::DebugTranslation::Identity
            })
        {
            return Err(TargetError::Unsupported);
        }
        let space = self.space(entry)?;
        // `try_view` rather than `view`, for the reason `monitor_map` gives:
        // a description is a nicety and blocking on a mid-flight retopology
        // is not.
        let spans = self.flash_spans(cpu)?;
        let view = space.try_view().ok_or(TargetError::Unsupported)?;
        let mut out: Vec<MemRegion> = Vec::new();
        for flat in view.flat_view().entries() {
            if flat.is_empty() {
                continue;
            }
            // Where a write lands: the entry's own leaf unless the board sends
            // writes somewhere else. A combined entry — a wired-or of several
            // devices — has no single leaf, and is writable if it answers a
            // write at all, which is what `ram` claims.
            let kind = match flat.write_to().or_else(|| flat.leaf()) {
                Some(leaf) if leaf.perms().contains(Perms::WRITE) => {
                    match leaf.target() {
                        // A ROM store ignores or faults a write whatever the
                        // mapping permits, so `rom` is the truth.
                        FlatTarget::Rom { .. } => MemKind::Rom,
                        _ => MemKind::Ram,
                    }
                }
                Some(_) => MemKind::Rom,
                // No leaf at all: a combined entry, which answers writes.
                None => MemKind::Ram,
            };
            // A device that published an erase geometry gets `flash` for the
            // part of this entry its blocks cover, and the ordinary answer for
            // the rest — a board may map half an array, and half an array is
            // still a real half.
            let end = flat.end();
            let mut pos = flat.start();
            for span in &spans {
                let lo = span.start.max(pos);
                let hi = span.start.saturating_add(span.length).min(end);
                if lo >= hi {
                    continue;
                }
                push_region(&mut out, kind, pos, lo - pos);
                let blocksize = span.blocksize;
                push_region(&mut out, MemKind::Flash { blocksize }, lo, hi - lo);
                pos = hi;
            }
            push_region(&mut out, kind, pos, end.saturating_sub(pos));
        }
        Ok(out)
    }

    fn flash_erase(&mut self, cpu: usize, addr: u64, len: u64) -> TargetResult<()> {
        let spans = self.flash_or_refuse(cpu)?;
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(TargetError::NotFlash)?;
        // Worked out in full before anything is written, so a request that
        // runs off the end of the flash erases nothing rather than erasing up
        // to the point it noticed.
        let mut work: Vec<(u64, u64, u8)> = Vec::new();
        let mut pos = addr;
        while pos < end {
            let span = spans
                .iter()
                .find(|s| pos >= s.start && pos - s.start < s.length)
                .ok_or(TargetError::NotFlash)?;
            let span_end = span.start.saturating_add(span.length);
            let stop = end.min(span_end);
            // Whole blocks: a part cannot erase half a sector, so a range that
            // starts or ends inside one takes the whole one with it.
            let lo = span.start + (pos - span.start) / span.blocksize * span.blocksize;
            let hi = span.start
                + ((stop - span.start).div_ceil(span.blocksize) * span.blocksize).min(span.length);
            work.push((lo, hi - lo, span.erased));
            pos = stop;
        }
        for (start, length, erased) in work {
            self.flash_fill(cpu, start, length, erased)?;
        }
        Ok(())
    }

    fn flash_write(&mut self, cpu: usize, addr: u64, data: &[u8]) -> TargetResult<()> {
        let spans = self.flash_or_refuse(cpu)?;
        if data.is_empty() {
            return Ok(());
        }
        let end = addr
            .checked_add(data.len() as u64)
            .ok_or(TargetError::NotFlash)?;
        // Every byte has to land in flash before any of them does: a write
        // that ran off the end of the array and reported it afterwards would
        // have already put half an image somewhere.
        let mut pos = addr;
        while pos < end {
            let span = spans
                .iter()
                .find(|s| pos >= s.start && pos - s.start < s.length)
                .ok_or(TargetError::NotFlash)?;
            pos = span.start.saturating_add(span.length);
        }
        self.flash_poke(cpu, addr, data)
    }

    fn flash_done(&mut self, cpu: usize) -> TargetResult<()> {
        self.flash_or_refuse(cpu)?;
        // Nothing is buffered here, so this is not where the bytes land — they
        // landed as the packets arrived, which is what a part with no page
        // latch does. What is true only now is that the loading has stopped:
        // the decoded blocks a JIT lifted from the old contents are dead, the
        // watchpoint shadows are stale, and a device holding the array over a
        // host medium has a reason to write it back.
        self.invalidate_translations();
        self.resync_watchpoints();
        self.machine.flush().map_err(TargetError::Machine)?;
        Ok(())
    }

    fn monitor(&mut self, cpu: usize, command: &str) -> Option<String> {
        let mut words = command.split_whitespace();
        match words.next()? {
            "help" => Some(String::from(MONITOR_HELP)),
            "devices" => {
                let mut out = String::new();
                for entry in self.machine.devices() {
                    out.push_str(entry.path());
                    out.push_str("  ");
                    out.push_str(entry.class().name);
                    out.push('\n');
                }
                Some(out)
            }
            "diagnostics" => Some(match (words.next(), words.next(), words.next()) {
                (path, None, None) => self.monitor_diagnostics(path),
                (Some(path), Some(field), None) => {
                    match diagnostic_field(self.machine, path, field) {
                        Ok(value) => format!("{}.{value}\n", path.escape_debug()),
                        Err(err) => err,
                    }
                }
                _ => String::from("usage: diagnostics [path [field]]\n"),
            }),
            "spaces" => {
                let mut out = String::new();
                for entry in self.machine.spaces() {
                    let space = entry.space();
                    let _ = writeln!(
                        out,
                        "{}  {} bits, {} bytes",
                        entry.name(),
                        space.bits(),
                        space.size()
                    );
                }
                Some(out)
            }
            "map" => Some(self.monitor_map(cpu, words.next())),
            "x" => Some(self.monitor_dump(cpu, words.next(), words.next(), false)),
            "xp" => Some(self.monitor_dump(cpu, words.next(), words.next(), true)),
            "translate" => Some(self.monitor_translate(cpu, words.next())),
            "time" => Some(match (words.next(), words.next()) {
                (None, _) => format!("{} ns\n", self.machine.now().as_nanos_nearest()),
                (Some("raw"), None) => format!("@{}\n", self.machine.now().raw()),
                (Some("detail"), None) => self.monitor_time_detail(),
                _ => String::from("usage: time [raw|detail]\n"),
            }),
            "hash" => Some(match self.machine.state_hash() {
                Ok(hash) => format!("{hash:#018x}\n"),
                Err(e) => format!("cannot hash state: {e}\n"),
            }),
            _ => None,
        }
    }
}
