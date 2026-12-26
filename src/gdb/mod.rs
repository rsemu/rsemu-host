//! The GDB remote serial protocol, over TCP (`ROADMAP.md` §8).
//!
//! ```console
//! $ rsemu debug apple1 --gdb :1234
//! $ gdb -ex 'target remote :1234'
//! ```
//!
//! This is the highest-leverage tool for every later phase: building x86
//! protected mode or bringing up a kernel without a debugger is a self-inflicted
//! wound. It is also the code path that violates `ROADMAP.md` §15's invariant 5
//! first if nobody is careful, so that invariant has a section of its own below.
//!
//! # Layout
//!
//! | Module | Covers |
//! | --- | --- |
//! | [`packet`] | framing, checksums, `+`/`-`, escapes, run-length encoding |
//! | [`rsemu_core::debug`] | per-CPU register maps and the `qXfer:features:read` XML |
//! | [`target`] | the [`DebugTarget`] seam, the memory map, and a [`Machine`] behind it |
//! | [`stub`] | the protocol: one packet in, one reply out |
//! | this module | the listener, the session loop, and [`serve`] |
//!
//! The split is deliberate: [`stub::Stub`] owns no socket and no machine, so the
//! whole protocol is tested against a fake target with neither, and
//! [`target::MachineTarget`] is tested against a real machine with no socket.
//! Only this module needs both.
//!
//! # Invariant 5: every debugger access is a debug access
//!
//! Reading a device register from GDB must not acknowledge an interrupt, pop a
//! FIFO or advance a pointer. There is exactly one constructor for access
//! attributes in this subsystem — [`target::debug_attrs`] — and it starts from
//! [`MemAttrs::DEBUG`](rsemu_core::space::MemAttrs::DEBUG). Nothing else here
//! builds a `MemAttrs`, so honouring the invariant is a property of the code's
//! shape rather than of everyone remembering.
//!
//! It matters more here than anywhere else because a watchpoint on a core
//! that cannot report its accesses is *polled*: the watched bytes are re-read
//! after every clock tick, so one non-debug read would be a side effect a
//! million times a second.
//!
//! # Watchpoints
//!
//! `Z2`, `Z3` and `Z4` — `watch`, `rwatch` and `awatch` — are served in one of
//! two ways, chosen per watchpoint from the thread it was set on:
//!
//! * **Observed**, when every CPU in that thread's address space reports its
//!   guest's data accesses
//!   ([`Device::access_watch_kinds`](rsemu_core::device::Device::access_watch_kinds);
//!   the table below says which do). The stub hands each of those
//!   cores the armed ranges through
//!   [`Machine::attach_access_watch`](rsemu_core::machine::Machine::attach_access_watch)
//!   and the core stops itself. `Z2` stops on any store that touches the
//!   range, **including one that writes the value already there**; `Z3` on
//!   any load; `Z4` on either. The reply is `T05thread:<n>;watch:<addr>;`,
//!   `rwatch` or `awatch` by the kind of the watchpoint that was hit, and
//!   the thread is the CPU that made the access — or, on a core that is
//!   stopped *before* it, is about to: the table's last column, and "Where
//!   the program counter is" below.
//! * **Polled**, on every other core, and for `Z2` only: the bytes are
//!   compared with a shadow copy after every tick, so a store is seen when it
//!   *changes* a byte. `Z3` and `Z4` get the empty reply there, which is how a
//!   client learns the kind is not available: a read leaves nothing behind to
//!   poll for, and they are refused rather than faked.
//!
//! Which core is served which way is asked of the core and not kept in a
//! list here, so this table is what the cores answer today:
//!
//! | Core | `Z2` | `Z3`, `Z4` | the core stops |
//! | --- | --- | --- | --- |
//! | `cpu.arm.a64` — AArch64 | observed | observed | before the access (`rsemu-cpu-arm` 0.4.21 on; after it, earlier) |
//! | `cpu.arm` — AArch32 A profile, ARMv5TE to ARMv8-A, ARM and Thumb state (`rsemu-cpu-arm` 0.4.18 on) | observed | observed | before the access (0.4.21 on) |
//! | `cpu.arm.v7m` — M profile, ARMv6-M, ARMv7-M and Armv8-M parts (`rsemu-cpu-arm` 0.4.18 on) | observed | observed | before the access (0.4.21 on), but after an exception entry's frame |
//! | `cpu.x86` — every variant and mode | observed | observed | after the access |
//! | every other core — the 6502, RISC-V and the rest | polled | refused | after the tick the bytes changed in |
//! | any core sharing its address space with one that is polled | polled | refused | the same |
//!
//! The last column is asked of the core too
//! ([`Device::access_refuse_kinds`](rsemu_core::device::Device::access_refuse_kinds)),
//! per watchpoint and per processor: two cores on one bus can each stop
//! their own way for the same watchpoint.
//!
//! What that leaves a user to know:
//!
//! * **What is seen.** An observed watchpoint sees what the *guest program*
//!   does — the accesses [`rsemu_core::exec::observe`] lists. A device
//!   writing by DMA, and the debugger's own `M` and `X`, are not accesses the
//!   processor made and do not stop it. A polled `Z2` sees a changed byte
//!   whoever changed it, except the debugger.
//! * **The address is the one the guest program uses.** A watchpoint is
//!   matched against the address the core reports for the access
//!   ([`MemAccess::address`](rsemu_core::exec::observe::MemAccess::address)):
//!   virtual on AArch64 and on the AArch32 A profile, linear on x86, and
//!   the bus address on the M profile, which translates nothing. That is
//!   the address a `Z` packet
//!   carries and the one `m` reads through
//!   [`Device::debug_translate`](rsemu_core::device::Device::debug_translate),
//!   so for a flat guest — and for a paged one watched at the virtual address
//!   its program uses — the two agree and nothing is translated. Where they
//!   part: an observed watchpoint follows the *address*, not the memory, so
//!   the same page reached through a second mapping is not watched, where a
//!   polled one reads through the mapping it was given and sees the bytes
//!   change. On x86 with a segment whose base is not zero the linear address
//!   is the one to give, as it is for `m`. On AArch64 the top byte of the
//!   address is not compared, as hardware does not compare it (Arm ARM, DDI
//!   0487, D2.10): with top-byte-ignore on the core reports an access at the
//!   pointer's address, tag and all, and a watchpoint set on the untagged
//!   address — the one a client has — is hit through a tagged pointer. The
//!   stop reply names the address with the top byte the `Z` packet had.
//! * **Bit-banding, on the M profile.** A Cortex-M3 or -M4 gives every bit
//!   of its first megabyte of SRAM and of peripherals a word of its own in
//!   an alias window (`0x22000000` and `0x42000000`), and the core reports
//!   an access through one at the *alias* address — as its own comparators
//!   see it, and not as the read-modify-write of the word behind. Firmware
//!   that sets a flag that way would never hit `watch flags`, so a
//!   watchpoint in a bit-band region is armed on the alias words of its
//!   bytes too, and an access to one stops with the address of the **byte
//!   that holds the bit**. A store through the alias is a write and not a
//!   read. The other way about is not done: a watchpoint set on an alias
//!   address is hit by an access to that alias only, not by one to the word
//!   behind it. Whether the part has the windows, and where they are, is
//!   the core's to say and the core is asked: it publishes the windows it
//!   decodes ([`rsemu_core::bitband`], `rsemu-cpu-arm` 0.4.22 on), and the
//!   stub arms and reports through exactly those. A core that publishes
//!   none — a Cortex-M7, every ARMv6-M and Armv8-M part, a Cortex-M4 built
//!   with `bit-band = false`, and every core that is not M-profile — has
//!   no alias: `0x42000000` there is a bus address like any other, where
//!   an SoC may have peripherals, and an access to it is nothing to a
//!   watchpoint on `0x40000000`, whatever the board maps or its bus
//!   answers.
//! * **An exception frame is an access, on the M profile.** The words an
//!   exception entry pushes and its return pops are the processor's own
//!   stores and loads and hit a watchpoint on the stack like any other. An
//!   entry is not an instruction the core can be stopped short of, so that
//!   stop — alone on this core — comes *after* the access: the frame is
//!   pushed, the exception *taken*, and the program counter is the
//!   handler's first instruction. A return's pops are the returning
//!   instruction's own (`bx lr`, `pop {pc}`) and stop the core on it like
//!   any load, still in the handler. The record of an access does not
//!   carry the security state it was made in, so on a part with the
//!   Security Extension a watchpoint is matched on the address in both
//!   states.
//! * **It is the memory's, not a thread's.** A `Z` packet's address is read
//!   through the selected thread, but the watchpoint is one per range and
//!   kind in that thread's *address space*: `z` removes it whichever thread
//!   of that space is selected by then, which after a stop is the thread
//!   that stopped.
//! * **Where the program counter is** depends on the core, and is the
//!   convention of its architecture. The protocol's documentation gives a
//!   watchpoint stop a data address and says nothing of the program counter
//!   (GDB manual, "Stop Reply Packets"), so what a client expects is what
//!   its architecture's hardware does.
//!
//!   On the Arm cores it is **on the instruction, which has not made the
//!   access**: the store is not in memory, the load not in its register,
//!   no base register written back. That is where an AArch64 watchpoint
//!   exception is taken, with the preferred return address the
//!   instruction's own (Arm ARM, DDI 0487, D2.10), and where a synchronous
//!   AArch32 watchpoint debug event is (DDI 0406C, chapter C3). A client
//!   for those architectures steps the instruction itself and compares the
//!   watched bytes before and after, so the old and new values it shows
//!   are this instruction's and the location is this instruction. The M
//!   profile is stopped the same way because the core offers it, not
//!   because its hardware does: a DWT comparator match is a debug event
//!   taken after the instruction (ARMv7-M ARM, DDI 0403E, C1.8), so a
//!   client that expects *that* of an M-profile target finds the watched
//!   bytes unchanged at the stop, and changed one step on. Nothing has happened yet at an `rwatch` or `awatch` stop
//!   either; the value a client shows for one is whatever it reads, when it
//!   reads it. The stub does the stepping-over for a client that does not:
//!   the resume after such a stop — `c`, or `s`, which is then exactly that
//!   instruction — lets the one instruction through, and it is not reported
//!   again. A client that takes the watchpoint out to step, as GDB does,
//!   and one that leaves it in get the same machine.
//!
//!   The address is the instruction's and nothing else: in Thumb state, and
//!   on the M profile always, the state bit is in `cpsr` or `xpsr` and not
//!   in bit 0 of `pc`, as it is not in a breakpoint's address. What was
//!   tried against these stops is the stub's own protocol tests
//!   (`tests/gdb_watch.rs`): the GDB this was developed against has no Arm
//!   port.
//!
//!   On x86 it is **past the instruction**, which is complete: a data
//!   breakpoint there is a trap, taken after the instruction (Intel SDM
//!   volume 3, §18.2.4). Nothing is stepped over on the resume.
//!
//!   What stopping short costs, on the cores that do it:
//!
//!   * An instruction that makes several accesses stops at the **first**
//!     that is watched and is then let through whole. If it goes on to
//!     hit a **second watchpoint** — the two words of a pair store or a
//!     `push`, each under a watchpoint of its own — that is a second
//!     stop, reported when the instruction has been let through and
//!     therefore *after* it: the program counter is past the instruction
//!     and the access is made, as on x86, where each is a stop too. This
//!     is more than hardware says (one debug exception an instruction,
//!     with one address), and deliberately. On hardware the debugger
//!     steps the instruction with its watchpoints out and looks at the
//!     watched bytes itself; a client that does that here has nothing
//!     armed during the step and hears nothing more. One that leaves its
//!     watchpoints in and resumes has the stub do the stepping, and then
//!     only the stub can see the second access — an `rwatch` hit leaves
//!     nothing behind to find later. A stop reply carries one data
//!     address ("Stop Reply Packets"), so it is a reply of its own. The
//!     reply does not say which side of the access it is on: a stop that
//!     answers the resume from a watchpoint stop on the same thread, for
//!     a different watchpoint, with the program counter one instruction
//!     on, is this one. The watchpoint the instruction was stopped for is
//!     not reported a second time.
//!   * Accesses the instruction made *before* the one it was stopped at
//!     have happened: the first word of an `stp` or a `push` whose second
//!     is watched is in memory at the stop, and is stored again when the
//!     instruction is let through, as when such an instruction faults part
//!     way and is restarted.
//!   * The instruction is let through only if it is still the one the
//!     client was told about: the program counter has not been moved, and
//!     the watchpoint is still set (taken out and put back counts as set).
//!     A watchpoint deleted at the stop and another set over the same
//!     bytes is a second stop from the same instruction, for the new one.
//!   * A breakpoint on the same instruction is reported first, on arriving
//!     there, and the watchpoint by the resume after it, from the same
//!     place.
//!   * Two cores stopped before accesses in the same tick are reported a
//!     resume apart like any two stops, but the second is *found* by that
//!     resume: a core stopped this way ends the scheduling round where it
//!     stands, before the turn of the cores after it. Nothing but the round
//!     moves in between. A `s` during which another core is stopped before
//!     an access, with the stepped one not yet through its instruction, is
//!     answered with that stop.
//! * **Several stops at once are reported one at a time.** A stop reply
//!   carries one thread and one reason, and with every thread stopped
//!   together a resume is answered by one reply ("Stop Reply Packets";
//!   `vCont`). When two CPUs make watched accesses in one tick, or one
//!   instruction touches two watchpoints on a core that stops after the
//!   access, or a breakpoint is reached in the
//!   tick of a watchpoint, the first is reported and the rest are kept: the
//!   next `c`, `s` or `vCont` is answered with the next of them and the
//!   machine does not run. The order is fixed — watched accesses by thread
//!   number and then in program order, breakpoints by thread number, polled
//!   watchpoints in the order they were set — and a `s` reports the stepped
//!   thread's own stop first. One kept for a watchpoint or breakpoint that
//!   has been removed, and not put back, by the time of that resume is
//!   dropped. `?` repeats the last stop reported and does not take one from
//!   the queue: the manual has `?` answered with every stopped thread in
//!   turn only in non-stop mode, which this stub does not offer.
//!   [`MachineTarget`] has the details.
//! * **Speed.** With only observed watchpoints armed, a machine with one CPU
//!   runs in whole slices and the run returns on the instruction; a
//!   translating engine interprets while it is watched. With several CPUs, or
//!   with a breakpoint or a polled watchpoint armed as well, or under the
//!   `parallel` scheduler — where a core cannot close its round on the
//!   instruction it stops at, and would be left a round behind its clock —
//!   the machine is walked a tick at a time so that every CPU is on the
//!   instruction.
//!   A slice of free running is ten milliseconds of virtual time from
//!   wherever it began and is run with
//!   [`Machine::run_until`](rsemu_core::machine::Machine::run_until), so
//!   a session that never stops the guest runs it as `rsemu run` does.
//!   Such a slice as a rule ends inside a scheduling round, which is then
//!   not started: the processors stand behind virtual time until the next
//!   slice. When the run is stopped instead — Ctrl-C, or a client
//!   attaching to a machine that was running — the stub has the machine
//!   run what it left deferred
//!   ([`Machine::settle`](rsemu_core::machine::Machine::settle), through
//!   [`DebugTarget::settle`]) before it answers, so the registers a client
//!   reads are those of a machine standing where its clock says and the
//!   step after is one instruction. A watched access among the deferred
//!   instructions ends that early and is what the client is told, in place
//!   of the interrupt; the rest is run by the next resume. A step or a
//!   continue that finds the machine behind its clock for any other reason
//!   — the monitor's `run` — settles it first in the same way. Settling
//!   puts a scheduling boundary where the client stopped, as a step does,
//!   so a session that interrupts a run is not instruction-for-instruction
//!   the run that was never stopped.
//!
//! The watch is taken off the cores again when the watchpoint is removed and
//! when the client goes away ([`DebugTarget::client_gone`]).
//!
//! # Stopping the world
//!
//! A debugger must not race the scheduler (`ROADMAP.md` §4.7). It does not have
//! to here, because the session loop and the machine share one thread: virtual
//! time advances only inside [`DebugTarget::resume`] and
//! [`DebugTarget::step`], both called from [`GdbServer::poll`] and never while a
//! packet is being answered.
//!
//! **That holds under `parallel` too**, which is worth stating because it is
//! the mode where two cores really are on host threads of their own. A round
//! joins every job it submitted before it returns, and that join *is* §4.7's
//! rendezvous — so `Machine::run_until` and `Machine::step_until` both come back
//! with every runnable unwound to the scheduler whatever the threading mode is,
//! and there is no instant at which a packet is answered while a guest core is
//! mid-instruction. The stub therefore never has to raise a stop-the-world
//! barrier of its own; if `Machine` ever grew a way to leave a round in flight
//! across a return, [`Machine::stop_the_world`](rsemu_core::machine::Machine::stop_the_world)
//! is what would go around each of those two calls. `tests/gdb_multicpu.rs`
//! debugs a two-core machine in that mode rather than leaving this a claim.
//!
//! What `parallel` does cost the debugger is *speed*, not correctness: a
//! breakpoint-checking run advances one clock tick at a time, and under
//! `parallel` each of those ticks is a job dispatch per core.
//!
//! # What is not here
//!
//! * **Read and access watchpoints on a core that reports no accesses.** `Z3`
//!   and `Z4` need to observe a guest *read*, which only the core making it
//!   can. Where it cannot they are refused, not faked — see "Watchpoints"
//!   above.
//! * **A stop before the access on a core that cannot refuse one.** Which
//!   convention a watchpoint stop uses is the core's
//!   ([`Device::access_refuse_kinds`](rsemu_core::device::Device::access_refuse_kinds)):
//!   the Arm cores stop before, x86 after, and the stub does not turn one
//!   into the other — see "Watchpoints".
//! * **A register view on `Device`.** There is no route from a `dyn Device` to a
//!   concrete CPU, so registers are read and written through the device's
//!   snapshot chunk with a per-class byte map. See [`rsemu_core::debug`].
//! * **A gdbarch for every core.** A target description gives a client the
//!   register file; upstream GDB additionally insists on knowing the machine,
//!   and has no 6502. `rsemu debug` says so at startup rather than letting the
//!   user find out from GDB's error. [`rsemu_core::debug`] has the long form.
//! * **`load` into a ROM.** `qXfer:memory-map:read` claims `flash` for a range
//!   whose device published an erase geometry — see [`MemKind`] — and the three
//!   `vFlash` packets program it. A `rom` object publishes none, because there
//!   is nothing behind it that could take the write: `core::space` refuses a
//!   write to a read-only mapping *including a debug one*, deliberately and in
//!   as many words. So `load` into a board's ROM still fails, and fails with
//!   GDB naming the read-only region rather than with a bus error from
//!   nowhere.
//!
//! # Sources
//!
//! The GDB manual's "Remote Protocol" and "Target Descriptions" appendices;
//! `docs/system/debug-protocols.md` for why implementing a published wire
//! protocol from its specification is not a provenance problem.

pub mod packet;
pub mod stub;
pub mod target;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use rsemu_core::machine::Machine;

pub use stub::Outcome;
pub use target::{
    DebugTarget, MachineTarget, MemKind, MemRegion, Stop, StopKind, TargetError, TargetResult,
    WatchKind, WatchSupport, memory_map_xml,
};

/// How long an idle poll waits rather than spinning on a socket that has
/// nothing to say.
///
/// One millisecond: below a person's reaction time, and it keeps a halted
/// session off the CPU entirely. It is the longest a poll holds its caller,
/// not how long a packet waits — see [`wait_for_packet`].
const IDLE_SLEEP: Duration = Duration::from_millis(1);

/// How many bytes one poll takes from the socket.
///
/// Twice the `PacketSize` the stub advertises, so a whole packet — a 4 KiB `X`
/// of a `load`, escapes and all — arrives in one turn rather than being
/// reassembled across four.
const READ_CHUNK: usize = 8192;

/// How many bytes of reply may be waiting for a client before the server stops
/// taking requests from it.
///
/// A megabyte: several hundred times the largest reply the stub produces, so a
/// debugger that is merely slow never notices. One that has stopped reading is
/// another matter. Every request earns a reply, and a `-` earns a *copy of the
/// last one* for a single byte, so a peer that writes and never reads could
/// otherwise grow this process's heap at ninety times the rate it sent — and
/// the far end of this socket is whoever reached the port.
const MAX_PENDING: usize = 1024 * 1024;

/// Wait up to [`IDLE_SLEEP`] for the client to say something.
///
/// What a halted session does between packets, in place of an unconditional
/// sleep. A sleep made every request wait out the rest of its millisecond
/// whether or not the bytes were already there: GDB's protocol is strictly
/// request and reply, a single `stepi` with a register window open is dozens
/// of round trips, and each of them cost a full tick.
///
/// A blocking `peek` with a receive timeout returns the moment a byte arrives
/// and consumes nothing, so the next poll reads it normally. The socket is put
/// back to non-blocking before returning; if the mode cannot be changed at all
/// this degrades to the sleep it replaces.
fn wait_for_packet(stream: &TcpStream) {
    if stream.set_nonblocking(false).is_err() {
        std::thread::sleep(IDLE_SLEEP);
        return;
    }
    if stream.set_read_timeout(Some(IDLE_SLEEP)).is_ok() {
        // The result is deliberately unread: data, a timeout, a hang-up and an
        // error are all "go round again", and the poll's own read is what
        // tells them apart.
        let _ = stream.peek(&mut [0u8; 1]);
    } else {
        std::thread::sleep(IDLE_SLEEP);
    }
    let _ = stream.set_nonblocking(true);
}

/// Where a session has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// No client has ever connected. The machine is held stopped, so that
    /// attaching lands on the reset vector rather than wherever the guest had
    /// got to.
    Waiting,
    /// A client is connected and has the machine stopped.
    Halted,
    /// A client is connected and has asked the machine to run.
    Running,
    /// A client attached and detached. The machine is free to run.
    Detached,
    /// The client sent `k`: shut the machine down.
    Kill,
}

/// One accepted connection.
#[derive(Debug)]
struct Conn {
    stream: TcpStream,
    peer: Option<SocketAddr>,
    framer: packet::Framer,
    stub: stub::Stub,
    /// Bytes written but not yet accepted by the socket.
    pending: Vec<u8>,
    /// Bytes read from the socket and not yet acted on, because acting on them
    /// would have taken `pending` past [`MAX_PENDING`]. Empty except while a
    /// client is not reading its replies.
    unread: Vec<u8>,
}

/// A GDB remote-protocol server listening on a TCP port.
///
/// Single connection at a time, on purpose: two debuggers driving one machine's
/// execution state would fight, and the second one's `continue` would be the
/// first one's mystery.
#[derive(Debug)]
pub struct GdbServer {
    listener: TcpListener,
    conn: Option<Conn>,
    /// Whether the machine is held stopped until the first client attaches.
    wait_for_attach: bool,
    /// Set once a client has attached and gone.
    detached: bool,
}

impl GdbServer {
    /// Bind a listener.
    ///
    /// `addr` may be `1234`, `:1234`, `host:1234` or `[::1]:1234`. **A bare
    /// port or a leading colon binds the loopback interface only**: the far end
    /// of this socket can read and write every byte of guest memory and change
    /// the program counter, so exposing it to the network is a decision someone
    /// has to make explicitly by naming an address (`0.0.0.0:1234`).
    ///
    /// # Errors
    ///
    /// An address that does not parse or resolve, or a port that cannot be
    /// bound.
    pub fn bind(addr: &str) -> std::io::Result<GdbServer> {
        let resolved = resolve(addr)?;
        let listener = TcpListener::bind(&resolved[..])?;
        listener.set_nonblocking(true)?;
        Ok(GdbServer {
            listener,
            conn: None,
            wait_for_attach: true,
            detached: false,
        })
    }

    /// Let the machine run before anyone attaches.
    ///
    /// The default is to hold it stopped, which is what `rsemu debug` wants:
    /// attaching then lands on the reset vector rather than wherever a
    /// free-running guest happened to be.
    #[must_use]
    pub fn without_waiting(mut self) -> GdbServer {
        self.wait_for_attach = false;
        self
    }

    /// The address actually bound, which is how a test finds the ephemeral port
    /// it asked for with `:0`.
    ///
    /// # Errors
    ///
    /// Whatever the operating system says about the socket.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Whether a client is connected.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.conn.is_some()
    }

    /// Service the debugger, and let the machine run if it has been told to.
    ///
    /// One call is one turn of the session loop: accept a connection if one is
    /// waiting, read and answer whatever packets have arrived, and advance the
    /// machine by one slice if the client asked for that. It never blocks for
    /// longer than a millisecond, so a caller can pump a console between calls.
    ///
    /// # Errors
    ///
    /// A socket error other than "would block" and other than a peer that hung
    /// up — that one closes the connection and is reported as
    /// [`Progress::Detached`].
    pub fn poll(&mut self, target: &mut dyn DebugTarget) -> std::io::Result<Progress> {
        if self.accept()? {
            // A machine nobody was debugging has been running free, and
            // the client's first packets read it and may step it: it is
            // stood where its clock says first. Nothing is armed without a
            // client, so there is no stop to meet on the way, and an error
            // is the machine's to give again at the first resume.
            let _ = target.settle();
        }
        let Some(conn) = self.conn.as_mut() else {
            std::thread::sleep(IDLE_SLEEP);
            return Ok(if self.wait_for_attach && !self.detached {
                Progress::Waiting
            } else {
                Progress::Detached
            });
        };

        let mut out = Vec::new();
        let mut outcome = Outcome::Continue;
        let mut closed = false;

        // Nothing new is read while requests already read are still waiting
        // for room: what the client sends next stays in the kernel's buffer,
        // where its own flow control pays for it.
        if conn.unread.is_empty() && conn.pending.len() < MAX_PENDING {
            let mut buf = [0u8; READ_CHUNK];
            match conn.stream.read(&mut buf) {
                Ok(0) => closed = true,
                Ok(n) => conn.unread.extend_from_slice(buf.get(..n).unwrap_or(&[])),
                // `TimedOut` is how Windows spells a receive timeout, and one
                // is armed on this socket by `wait_for_packet`.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
                    ) => {}
                Err(_) => closed = true,
            }
        }

        // Act on what has been read, a byte at a time, for as long as there is
        // room for the replies. The check is per byte rather than per read
        // because one byte can be a whole request: a `-` asks for the last
        // packet again.
        let unread = std::mem::take(&mut conn.unread);
        let mut taken = 0;
        for byte in &unread {
            if conn.pending.len().saturating_add(out.len()) >= MAX_PENDING {
                break;
            }
            taken += 1;
            if let Some(event) = conn.framer.push(*byte) {
                match conn.stub.on_event(event, target, &mut out) {
                    Outcome::Continue => {}
                    other => outcome = other,
                }
            }
        }
        conn.unread = unread;
        conn.unread.drain(..taken);
        // A client that is not reading is not waited *on* either: its next
        // bytes are already in the socket, so a wait for them would return at
        // once and the session would spin.
        let throttled = !conn.unread.is_empty() || conn.pending.len() >= MAX_PENDING;

        if !closed && outcome == Outcome::Continue {
            // Whatever the packets just decided is what the machine is about
            // to do, and `drive` is the only thing here that advances virtual
            // time — so the machine is told *before* it moves rather than
            // after. A device that freezes while the core is halted (an
            // STM32's `DBGMCU`, through `Device::debug_halt`) needs the level
            // in place for the slice, not a turn late.
            //
            // A single-step is deliberately not un-halting: `s` is serviced
            // inside `on_event` above, with the level still where the last
            // stop left it. That is what the hardware does too — stepping is
            // halting repeatedly, and a watchdog frozen at a breakpoint stays
            // frozen while you walk through the loop.
            target.set_debug_halted(!conn.stub.is_running());
            conn.stub.drive(target, &mut out);
        }

        conn.pending.extend_from_slice(&out);
        if !closed && !Self::flush(conn) {
            closed = true;
        }

        let running = conn.stub.is_running();
        match outcome {
            Outcome::Kill => {
                self.conn = None;
                target.client_gone();
                return Ok(Progress::Kill);
            }
            Outcome::Detach => {
                // Flush the `OK` before hanging up, or GDB reports the detach
                // as a protocol error.
                let _ = conn.stream.flush();
                closed = true;
            }
            Outcome::Continue => {}
        }

        if closed {
            self.conn = None;
            self.detached = true;
            // Nothing is holding the core any more, whether the client said
            // `D` or simply went away. A machine that kept a frozen watchdog
            // after its debugger hung up would be a machine that never reset.
            target.set_debug_halted(false);
            // And nothing is listening for a watchpoint.
            target.client_gone();
            return Ok(Progress::Detached);
        }
        if running {
            Ok(Progress::Running)
        } else {
            // Nothing to do but wait for the next packet — and to wake when it
            // comes, rather than a tick later.
            if throttled {
                std::thread::sleep(IDLE_SLEEP);
            } else {
                wait_for_packet(&conn.stream);
            }
            Ok(Progress::Halted)
        }
    }

    /// Take a waiting connection, if there is one.
    fn accept(&mut self) -> std::io::Result<bool> {
        if self.conn.is_some() {
            return Ok(false);
        }
        match self.listener.accept() {
            Ok((stream, peer)) => {
                stream.set_nonblocking(true)?;
                // Debug traffic is small and latency-sensitive: a stop reply
                // held back by Nagle's algorithm is a debugger that feels
                // broken.
                let _ = stream.set_nodelay(true);
                self.conn = Some(Conn {
                    stream,
                    peer: Some(peer),
                    framer: packet::Framer::new(),
                    stub: stub::Stub::new(),
                    pending: Vec::new(),
                    unread: Vec::new(),
                });
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Push as much of the pending output as the socket will take.
    ///
    /// Returns false when the peer has gone. A short write is normal on a
    /// non-blocking socket and simply leaves the rest queued for the next poll.
    fn flush(conn: &mut Conn) -> bool {
        while !conn.pending.is_empty() {
            match conn.stream.write(&conn.pending) {
                Ok(0) => return false,
                Ok(n) => {
                    conn.pending.drain(..n);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        let _ = conn.stream.flush();
        true
    }

    /// The connected client's address, for a status line.
    #[must_use]
    pub fn peer(&self) -> Option<SocketAddr> {
        self.conn.as_ref().and_then(|c| c.peer)
    }
}

/// Turn `1234`, `:1234` or `host:1234` into addresses to bind.
///
/// The rule — a bare port or a leading colon binds the loopback interface only
/// — and the reason for it live in [`crate::listen`], so that the two
/// frontends which hand a stranger something dangerous cannot drift apart about
/// what an address means.
fn resolve(addr: &str) -> std::io::Result<Vec<SocketAddr>> {
    crate::listen::resolve(addr)
}

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// The client sent `k`.
    Killed,
    /// The caller's stop condition fired — a deadline, or a console interrupt.
    Stopped,
}

/// Run `machine` under a debugger until it is killed or `keep_going` says stop,
/// serving the register maps in `arches` (see [`MachineTarget::new`]).
///
/// The whole session loop in one call, so a front end is three lines. Between
/// turns it calls `keep_going`, which is where a console is pumped and a
/// Ctrl-C on the emulator's own terminal is noticed; returning `false` from it
/// ends the session.
///
/// # Errors
///
/// A socket error the session cannot continue past.
pub fn serve(
    machine: &mut Machine,
    arches: &[&'static rsemu_core::debug::Arch],
    server: &mut GdbServer,
    mut keep_going: impl FnMut(&mut Machine) -> bool,
) -> std::io::Result<ExitReason> {
    let mut target = MachineTarget::new(machine, arches);
    loop {
        let progress = server.poll(&mut target)?;
        if progress == Progress::Kill {
            return Ok(ExitReason::Killed);
        }
        if progress == Progress::Detached {
            // Nobody is watching: let it run rather than freezing a guest whose
            // debugger has gone home.
            if let Err(e) = target.resume() {
                return Err(std::io::Error::other(e.to_string()));
            }
        }
        if !keep_going(target.machine_mut()) {
            // The machine outlives this target, and an access watch left on
            // one of its cores would go on stopping it for nobody.
            target.client_gone();
            return Ok(ExitReason::Stopped);
        }
    }
}

#[cfg(test)]
mod tests;
