//! `Z2`, `Z3` and `Z4` against real cores: the ones that report their guest's
//! memory accesses, and one that does not.
//!
//! `src/gdb/stub/tests.rs` holds the packets against a fake target. What it
//! cannot hold is the claim the packets make — that a watchpoint stops the
//! guest on the instruction that touched the watched bytes — and that claim
//! is two different mechanisms behind one packet (`rsemu_host::gdb`,
//! "Watchpoints"):
//!
//! * the **A64** and **x86** cores report their accesses, so the stub hands
//!   them the armed ranges and each stops itself. Everything a poll cannot
//!   do is asserted here: a store of the value already in memory stops, a
//!   load stops, and an access watchpoint says `awatch` for both;
//! * a **6502** reports nothing, so `Z2` is still a poll that sees a byte
//!   change and `Z3`/`Z4` still get the empty reply.
//!
//! Each test drives the protocol state machine itself — [`Stub`] over a
//! [`MachineTarget`] over a machine built for the test — so what is asserted
//! is the stop reply a client would read, and no socket is involved.
//!
//! Machine code below is assembled by hand: A64 from the Arm ARM (DDI
//! 0487), C6.2 — `MOVZ`, `LDR`/`STR` (immediate, unsigned offset) and `B` —
//! x86 from the Intel SDM volume 2's opcode tables, and the 6502's from its
//! datasheet. No assembler runs in `cargo test`, and no emulator of any
//! licence was consulted.

#![cfg(feature = "gdb")]

mod common;

use std::sync::Arc;

use crate::common::host::gdb::packet::{Event, Framer, frame};
use crate::common::host::gdb::stub::Stub;
use crate::common::host::gdb::{DebugTarget, MachineTarget, WatchKind};
use crate::common::machine::{BuildOptions, Machine, build, catalog};
use rsemu_core::Captured;
use rsemu_core::exec::observe::AccessKinds;

// ---------------------------------------------------------------------------
// A session with no socket
// ---------------------------------------------------------------------------

/// A client's view of a machine: packets in, payloads out.
struct Session<'m> {
    stub: Stub,
    target: MachineTarget<'m>,
}

impl<'m> Session<'m> {
    fn new(machine: &'m mut Machine) -> Session<'m> {
        let target = MachineTarget::new(machine, crate::common::host::gdb::arch::all());
        assert!(target.cpu_count() > 0, "the board presents a CPU");
        Session {
            stub: Stub::new(),
            target,
        }
    }

    /// The payload of the one packet in `wire`, or `None` if it holds none.
    fn payload(wire: &[u8]) -> Option<String> {
        let mut framer = Framer::new();
        let mut found = None;
        for byte in wire {
            if let Some(Event::Packet(payload)) = framer.push(*byte) {
                assert!(found.is_none(), "one reply at a time");
                found = Some(String::from_utf8(payload).expect("ASCII"));
            }
        }
        found
    }

    /// Send a packet without waiting for anything.
    fn tell(&mut self, packet: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        frame(packet.as_bytes(), &mut wire);
        let mut framer = Framer::new();
        let mut out = Vec::new();
        for byte in wire {
            if let Some(event) = framer.push(byte) {
                self.stub.on_event(event, &mut self.target, &mut out);
            }
        }
        out
    }

    /// Send a packet and return the reply's payload.
    fn ask(&mut self, packet: &str) -> String {
        let out = self.tell(packet);
        Session::payload(&out).unwrap_or_else(|| panic!("`{packet}` got no reply"))
    }

    /// Let the machine run for up to `slices` turns of the session loop, and
    /// return the stop reply if one came.
    fn run(&mut self, slices: usize) -> Option<String> {
        for _ in 0..slices {
            let mut out = Vec::new();
            self.stub.drive(&mut self.target, &mut out);
            if let Some(reply) = Session::payload(&out) {
                return Some(reply);
            }
        }
        None
    }

    /// `c`, and the stop reply it ends in.
    fn cont(&mut self) -> String {
        assert!(
            Session::payload(&self.tell("c")).is_none(),
            "`c` has no reply"
        );
        self.run(64)
            .expect("the guest ran on and nothing stopped it")
    }

    /// `c`, expecting the guest to run on: nothing stops it for `slices`
    /// turns, and then Ctrl-C does.
    fn runs_on(&mut self, slices: usize) {
        assert!(
            Session::payload(&self.tell("c")).is_none(),
            "`c` has no reply"
        );
        if let Some(reply) = self.run(slices) {
            panic!("nothing was armed, and the guest stopped with `{reply}`");
        }
        let mut out = Vec::new();
        self.stub
            .on_event(Event::Interrupt, &mut self.target, &mut out);
        assert_eq!(self.run(1).as_deref(), Some("T02thread:1;"));
    }

    /// A CPU's program counter, through the register map.
    fn pc(&self, cpu: usize) -> u64 {
        let arch = self.target.arch(cpu).expect("an arch");
        let bytes = self
            .target
            .read_register(cpu, arch.pc)
            .expect("the program counter reads");
        let mut le = [0u8; 8];
        le[..bytes.len()].copy_from_slice(&bytes);
        u64::from_le_bytes(le)
    }

    /// Write guest memory the way `M` does.
    fn poke(&mut self, addr: u64, bytes: &[u8]) {
        self.target
            .write_memory(0, addr, bytes)
            .expect("the fixture's RAM is writable");
    }

    /// Read guest memory the way `m` does.
    fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.target
            .read_memory(0, addr, &mut out)
            .expect("the fixture's RAM is readable");
        out
    }
}

/// The access kinds every device of a machine reports, CPUs and all.
fn observable(machine: &Machine) -> Vec<AccessKinds> {
    machine
        .devices()
        .iter()
        .map(|entry| entry.device().access_watch_kinds())
        .filter(|kinds| !kinds.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// AArch64
// ---------------------------------------------------------------------------

/// A clock, RAM and one A64 core that resets to address zero.
const A64_BOARD: &str = r#"
machine "gdb-watch-a64" {
  osc cpu = 100000000 Hz
  space mem { width = 64 }
  object cpu0 "cpu.arm.a64" {
    clock  = cpu
    space  = mem
    cpu    = "cortex-a53"
    reset  = 0x00000000
  }
  object dram "ram" { size = 1M }
  map mem 0x00000000 size 1M = dram
}
"#;

/// The same with a second core on the same bus, resetting to `0x100`.
const A64_PAIR: &str = r#"
machine "gdb-watch-a64-pair" {
  osc cpu = 100000000 Hz
  space mem { width = 64 }
  object cpu0 "cpu.arm.a64" {
    clock  = cpu
    space  = mem
    cpu    = "cortex-a53"
    reset  = 0x00000000
  }
  object cpu1 "cpu.arm.a64" {
    clock  = cpu
    space  = mem
    cpu    = "cortex-a53"
    mpidr  = 1
    reset  = 0x00000100
  }
  object dram "ram" { size = 1M }
  map mem 0x00000000 size 1M = dram
}
"#;

/// A loop that loads one doubleword and stores it to the next, for ever.
///
/// The store always writes the value already there — both words are zero and
/// stay zero — which is the case a polled watchpoint can never see.
///
/// ```text
///   00  d2820007  movz x7, #0x1000
///   04  f94000e6  ldr  x6, [x7]        ; the load, of 0x1000
///   08  f90004e6  str  x6, [x7, #8]    ; the store, to 0x1008
///   0c  17fffffe  b    .-8
/// ```
const A64_LOOP: [u32; 4] = [0xd282_0007, 0xf940_00e6, 0xf900_04e6, 0x17ff_fffe];
/// The load, and the instruction after it.
const A64_LOAD: u64 = 0x04;
/// The store, and the instruction after it.
const A64_STORE: u64 = 0x08;
const A64_BRANCH: u64 = 0x0c;
/// What the load reads and what the store writes.
const LOADED: u64 = 0x1000;
const STORED: u64 = 0x1008;

/// What the second core of [`A64_PAIR`] runs: a load of `0x2000`, for ever.
///
/// ```text
///   100  d2840007  movz x7, #0x2000
///   104  f94000e6  ldr  x6, [x7]
///   108  17ffffff  b    .-4
/// ```
const A64_OTHER: [u32; 3] = [0xd284_0007, 0xf940_00e6, 0x17ff_ffff];

fn words(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Build an A64 board, keeping its cores so a test has an oracle that is not
/// the register map.
fn a64(source: &str, tag: &str) -> (Machine, Vec<Arc<rsemu_cpu_arm::a64::Cpu>>) {
    use rsemu_cpu_arm::a64::Cpu;

    let cores: Arc<Captured<Cpu>> = Arc::new(Captured::new());
    let kept = Arc::clone(&cores);
    let mut bindings = catalog::bindings().expect("this build's bindings");
    bindings.replace("cpu.arm.a64", move |props| {
        let cpu = Arc::new(Cpu::from_props(props)?);
        kept.push(&cpu);
        Ok(cpu)
    });
    let options = BuildOptions::new()
        .with_classes(catalog::classes())
        .with_bindings(bindings);
    let registry = catalog::registry().expect("a registry");
    let machine = build(&format!("gdb-watch-a64.{tag}"), source, &registry, &options)
        .unwrap_or_else(|e| panic!("the A64 fixture does not realize: {e}"));
    (machine, cores.all())
}

/// One A64 core at the top of [`A64_LOOP`].
fn a64_session(machine: &mut Machine) -> Session<'_> {
    let mut session = Session::new(machine);
    session.poke(0, &words(&A64_LOOP));
    session
}

#[test]
fn an_a64_write_watchpoint_stops_on_a_store_of_the_same_value() {
    let (mut machine, cores) = a64(A64_BOARD, "z2");
    assert_eq!(observable(&machine), vec![AccessKinds::ALL]);
    let mut gdb = a64_session(&mut machine);

    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    for round in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:1008;", "round {round}");
        // The store is complete and nothing after it has run.
        assert_eq!(gdb.pc(0), A64_BRANCH);
        assert_eq!(cores[0].pc(), A64_BRANCH);
        // And it changed nothing, which is why no poll could have seen it.
        assert_eq!(gdb.peek(STORED, 8), [0u8; 8]);
        assert_eq!(gdb.ask("?"), "T05thread:1;watch:1008;");
    }

    // Removed, it stops nothing.
    assert_eq!(gdb.ask("z2,1008,8"), "OK");
    gdb.runs_on(8);
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
}

#[test]
fn an_a64_read_watchpoint_stops_on_the_load_and_not_on_the_store() {
    let (mut machine, _cores) = a64(A64_BOARD, "z3");
    let mut gdb = a64_session(&mut machine);

    // On the word the loop loads: the load stops it, every time round.
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
        assert_eq!(gdb.pc(0), A64_STORE, "past the load, short of the store");
    }
    assert_eq!(gdb.ask("z3,1000,8"), "OK");

    // On the word the loop only stores to: a read watchpoint is not hit.
    assert_eq!(gdb.ask("Z3,1008,8"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z3,1008,8"), "OK");

    // And the other way about: a write watchpoint on the word it only loads.
    assert_eq!(gdb.ask("Z2,1000,8"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_a64_access_watchpoint_stops_on_either() {
    let (mut machine, _cores) = a64(A64_BOARD, "z4");
    let mut gdb = a64_session(&mut machine);

    assert_eq!(gdb.ask("Z4,1000,10"), "OK");
    // One range over both words: the load, then the store, then the load.
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1000;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1008;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1000;");
    assert_eq!(gdb.ask("z4,1000,10"), "OK");
    gdb.runs_on(8);
}

#[test]
fn two_a64_watchpoints_are_armed_at_once_and_removed_one_at_a_time() {
    let (mut machine, _cores) = a64(A64_BOARD, "two");
    let mut gdb = a64_session(&mut machine);

    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    // Setting one twice is not a second watchpoint.
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");

    // The read watchpoint goes; the write one is still there.
    assert_eq!(gdb.ask("z3,1000,8"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
        assert_eq!(gdb.pc(0), A64_BRANCH);
    }
    // Removing a kind that was never set on that range removes nothing.
    assert_eq!(gdb.ask("z4,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.ask("z2,1008,8"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_a64_watchpoint_reports_an_address_inside_the_watched_range() {
    let (mut machine, _cores) = a64(A64_BOARD, "inside");
    let mut gdb = a64_session(&mut machine);

    // One byte in the middle of the doubleword the store writes. The access
    // starts below it, and the client is told the byte it asked about.
    assert_eq!(gdb.ask("Z2,100c,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:100c;");
    assert_eq!(gdb.ask("z2,100c,1"), "OK");
    // A range that starts below the access is told where the access was.
    assert_eq!(gdb.ask("Z2,1004,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.ask("z2,1004,8"), "OK");
    // The byte after the doubleword is not part of the store.
    assert_eq!(gdb.ask("Z2,1010,1"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_a64_watchpoint_is_reported_by_a_step_and_beside_a_breakpoint() {
    let (mut machine, _cores) = a64(A64_BOARD, "step");
    let mut gdb = a64_session(&mut machine);

    assert_eq!(gdb.ask("Z4,1000,10"), "OK");
    // `movz`, then the load: a step that makes the access says so.
    let mut steps = 0;
    let reply = loop {
        let reply = gdb.ask("s");
        steps += 1;
        if reply != "T05thread:1;" {
            break reply;
        }
        assert!(steps < 8, "the load never came");
    };
    assert_eq!(reply, "T05thread:1;awatch:1000;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert_eq!(gdb.ask("s"), "T05thread:1;awatch:1008;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
    assert_eq!(gdb.ask("s"), "T05thread:1;", "the branch touches nothing");
    assert_eq!(gdb.pc(0), A64_LOAD);
    assert_eq!(gdb.ask("z4,1000,10"), "OK");

    // A breakpoint and a watchpoint together: each stop is its own.
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.ask("Z0,4,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
    assert_eq!(gdb.cont(), "T05thread:1;");
    assert_eq!(gdb.pc(0), A64_LOAD, "the breakpoint on the load");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
}

#[test]
fn a_watchpoint_on_a_shared_bus_is_armed_on_every_core_and_names_the_one_that_hit() {
    let (mut machine, cores) = a64(A64_PAIR, "pair");
    assert_eq!(cores.len(), 2);
    let mut gdb = Session::new(&mut machine);
    assert_eq!(gdb.target.cpu_count(), 2);
    gdb.poke(0, &words(&A64_LOOP));
    gdb.poke(0x100, &words(&A64_OTHER));

    // Set on thread 1; only the second core ever loads from `0x2000`.
    assert_eq!(gdb.ask("Z3,2000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:2;rwatch:2000;");
    assert_eq!(gdb.pc(1), 0x108, "the second core is past its load");
    assert_eq!(cores[1].pc(), 0x108);
    // Every core is on the instruction: the machine was walked a tick at a
    // time, so the first has not run on by a quantum.
    assert!(gdb.pc(0) <= A64_BRANCH);
    assert_eq!(gdb.ask("qC"), "QC2", "the stop selects the thread it names");

    // And the first core's own store, with the second still looping.
    assert_eq!(gdb.ask("z3,2000,8"), "OK");
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
}

/// Run `machine` as a client that has said `c` does, for `slices` turns.
fn free_run(target: &mut MachineTarget<'_>, slices: usize) {
    target.begin_resume();
    for _ in 0..slices {
        assert_eq!(target.resume().expect("the machine runs"), None);
    }
}

#[test]
fn a_watchpoint_that_is_never_hit_or_was_removed_leaves_the_machine_as_it_was() {
    // The machine nobody watched.
    let (mut plain, _) = a64(A64_BOARD, "plain");
    let want = {
        let mut gdb = a64_session(&mut plain);
        free_run(&mut gdb.target, 6);
        let machine = gdb.target.machine();
        (machine.now(), machine.state_hash().expect("it hashes"))
    };

    // One watched where the guest never goes: the observer is attached for
    // the whole run and changes nothing.
    let (mut watched, _) = a64(A64_BOARD, "watched");
    let mut gdb = a64_session(&mut watched);
    gdb.target
        .add_watchpoint_kind(0, WatchKind::Access, 0x8000, 16)
        .expect("an A64 core serves access watchpoints");
    free_run(&mut gdb.target, 6);
    let machine = gdb.target.machine();
    assert_eq!(
        (machine.now(), machine.state_hash().expect("it hashes")),
        want
    );

    // One whose watchpoint was set and removed, and one whose client went
    // away with the watchpoint still set.
    for gone in [false, true] {
        let (mut machine, _) = a64(A64_BOARD, if gone { "gone" } else { "removed" });
        let mut gdb = a64_session(&mut machine);
        gdb.target
            .add_watchpoint_kind(0, WatchKind::Write, STORED, 8)
            .expect("an A64 core serves write watchpoints");
        if gone {
            gdb.target.client_gone();
        } else {
            gdb.target
                .remove_watchpoint_kind(0, WatchKind::Write, STORED, 8)
                .expect("removal");
        }
        free_run(&mut gdb.target, 6);
        let machine = gdb.target.machine();
        assert_eq!(
            (machine.now(), machine.state_hash().expect("it hashes")),
            want,
            "gone = {gone}"
        );
    }
    assert_eq!(LOADED + 8, STORED);
}

// ---------------------------------------------------------------------------
// x86
// ---------------------------------------------------------------------------

/// A clock, RAM from zero, RAM under the reset vector, and an x86 core.
///
/// The guest stays in real mode with `CS`, `DS` at base zero once it has
/// left the reset vector, so the linear address the core reports for an
/// access is the offset the program used and the address a `Z` packet names.
const X86_BOARD: &str = r#"
machine "gdb-watch-x86" {
  osc cpu = 100000000 Hz
  space mem { width = 64, unassigned = read-as-ones }
  object cpu0 "cpu.x86" {
    clock   = cpu
    space   = mem
    variant = "x86-64"
  }
  object dram "ram" { size = 1M }
  object high "ram" { size = 64K }
  map mem 0x00000000 size 1M  = dram
  map mem 0xffff0000 size 64K = high
}
"#;

/// At the reset vector, `F000:FFF0` with a segment base of `0xFFFF0000`:
/// `jmp far 0000:1000`, which loads `CS` with a base of zero.
const X86_RESET: [u8; 5] = [0xea, 0x00, 0x10, 0x00, 0x00];

/// The x86 twin of [`A64_LOOP`], in sixteen-bit code at `0x1000`.
///
/// ```text
///   1000  a1 00 20   mov ax, [0x2000]   ; the load
///   1003  a3 02 20   mov [0x2002], ax   ; the store, of the value already there
///   1006  eb f8      jmp 0x1000
/// ```
const X86_LOOP: [u8; 8] = [0xa1, 0x00, 0x20, 0xa3, 0x02, 0x20, 0xeb, 0xf8];
const X86_ENTRY: u64 = 0x1000;
const X86_STORE: u64 = 0x1003;
const X86_JUMP: u64 = 0x1006;

/// An x86 core that has left its reset vector and stands on [`X86_LOOP`].
fn x86_session(machine: &mut Machine) -> Session<'_> {
    let mut gdb = Session::new(machine);
    gdb.poke(0xffff_fff0, &X86_RESET);
    gdb.poke(X86_ENTRY, &X86_LOOP);
    for _ in 0..8 {
        if gdb.pc(0) == X86_ENTRY {
            return gdb;
        }
        assert_eq!(gdb.ask("s"), "T05thread:1;");
    }
    panic!("the core never reached the loop; it is at {:#x}", gdb.pc(0));
}

fn x86(tag: &str) -> Machine {
    let options = catalog::build_options().expect("the catalog agrees with itself");
    let registry = catalog::registry().expect("a registry");
    build(
        &format!("gdb-watch-x86.{tag}"),
        X86_BOARD,
        &registry,
        &options,
    )
    .unwrap_or_else(|e| panic!("the x86 fixture does not realize: {e}"))
}

#[test]
fn an_x86_core_serves_write_read_and_access_watchpoints() {
    let mut machine = x86("kinds");
    assert_eq!(observable(&machine), vec![AccessKinds::ALL]);
    let mut gdb = x86_session(&mut machine);

    // `Z2`: the store writes the zero that is already there, and stops.
    assert_eq!(gdb.ask("Z2,2002,2"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:2002;");
        assert_eq!(gdb.pc(0), X86_JUMP, "past the store");
        assert_eq!(gdb.peek(0x2002, 2), [0, 0]);
    }
    assert_eq!(gdb.ask("z2,2002,2"), "OK");
    gdb.runs_on(8);

    // `Z3`: the load, and only the load.
    assert_eq!(gdb.ask("Z3,2000,2"), "OK");
    assert_eq!(gdb.ask("Z3,2002,2"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;");
        assert_eq!(gdb.pc(0), X86_STORE, "past the load");
    }
    assert_eq!(gdb.ask("z3,2000,2"), "OK");
    assert_eq!(gdb.ask("z3,2002,2"), "OK");

    // `Z4` over both words, beside a `Z2` on a byte of the second: the
    // watchpoint set first is the one a store that hits both is named for.
    assert_eq!(gdb.ask("Z4,2000,4"), "OK");
    assert_eq!(gdb.ask("Z2,2003,1"), "OK");
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push((gdb.cont(), gdb.pc(0)));
    }
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen,
        vec![
            (String::from("T05thread:1;awatch:2000;"), X86_STORE),
            (String::from("T05thread:1;awatch:2002;"), X86_JUMP),
        ]
    );
    // With the access watchpoint gone the store is the write watchpoint's,
    // and the client is told the byte it asked about.
    assert_eq!(gdb.ask("z4,2000,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:2003;");
    assert_eq!(gdb.ask("z2,2003,1"), "OK");
    gdb.runs_on(8);
}

// ---------------------------------------------------------------------------
// AArch64 with the MMU on
// ---------------------------------------------------------------------------

/// A load of the doubleword at `x7` and a store of it eight bytes on, for
/// ever. `x7` is the test's to set, through the core.
///
/// ```text
///   00  f94000e6  ldr x6, [x7]
///   04  f90004e6  str x6, [x7, #8]
///   08  17fffffe  b   .-8
/// ```
const A64_COPY: [u32; 3] = [0xf940_00e6, 0xf900_04e6, 0x17ff_fffe];
const A64_COPY_STORE: u64 = 0x04;
const A64_COPY_BRANCH: u64 = 0x08;

/// Where the paged fixtures put their translation tables, in physical
/// memory: one page each, adjacent.
const TABLES: u64 = 0x1_0000;
/// The virtual page both paged architectures' fixtures map away from its own
/// address, and the one after it.
const VIRT: u64 = 0x4000_0000;
/// The physical pages those two are mapped onto — deliberately not
/// adjacent, so that an access crossing from the first virtual page to the
/// second lands in two places.
const PHYS: u64 = 0x5000;
const PHYS_NEXT: u64 = 0x9000;

/// Turn the stage 1 MMU of an A64 core on, with `tcr` or-ed into `TCR_EL1`.
///
/// A 39-bit address space on a 4 KiB granule, so the walk starts at level 1
/// (Arm ARM, DDI 0487, D8.2): the first gigabyte is one block mapped onto
/// itself, which is where the code and these tables are, and the first two
/// pages of the second gigabyte — [`VIRT`] — are mapped onto [`PHYS`] and
/// [`PHYS_NEXT`]. Descriptors are valid, with the access flag set and
/// read-write at EL1 (D8.3); `MAIR_EL1` attribute 0 is normal memory.
///
/// The registers are written through the core rather than by guest code:
/// what is under test is the debugger, and a bring-up sequence in front of
/// every test would test the core.
fn a64_mmu_on(gdb: &mut Session<'_>, core: &rsemu_cpu_arm::a64::Cpu, tcr: u64) {
    const TABLE: u64 = 0b11;
    const BLOCK: u64 = 0b01 | (1 << 10) | (0b11 << 8);
    const PAGE: u64 = 0b11 | (1 << 10) | (0b11 << 8);
    let (l1, l2, l3) = (TABLES, TABLES + 0x1000, TABLES + 0x2000);
    let mut put = |addr: u64, entry: u64| {
        gdb.target
            .write_physical(0, addr, &entry.to_le_bytes())
            .expect("the tables are in RAM");
    };
    put(l1, BLOCK);
    put(l1 + 8, l2 | TABLE);
    put(l2, l3 | TABLE);
    put(l3, PHYS | PAGE);
    put(l3 + 8, PHYS_NEXT | PAGE);

    let mut sys = core.sysregs();
    sys.ttbr0 = l1;
    // T0SZ = 25, a 4 KiB granule, a 40-bit physical size, and no walks
    // through TTBR1 (EPD1).
    sys.tcr = 25 | (1 << 23) | (0b010 << 32) | tcr;
    sys.mair = 0xff;
    sys.sctlr |= 1;
    core.set_sysregs(sys);
}

/// `TCR_EL1.TBI0`: the top byte of a pointer translated through `TTBR0` is
/// ignored (Arm ARM D8.8, "Address tagging").
const TCR_TBI0: u64 = 1 << 37;

/// One A64 core with its MMU on, standing on [`A64_COPY`] with `x7` set.
fn a64_paged<'m>(
    machine: &'m mut Machine,
    cores: &[Arc<rsemu_cpu_arm::a64::Cpu>],
    tcr: u64,
    x7: u64,
) -> Session<'m> {
    let mut gdb = Session::new(machine);
    gdb.poke(0, &words(&A64_COPY));
    a64_mmu_on(&mut gdb, &cores[0], tcr);
    cores[0].set_x(7, x7);
    gdb
}

/// What is at a physical address, under the page tables rather than through
/// them.
fn physical(gdb: &Session<'_>, addr: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    gdb.target
        .read_physical(0, addr, &mut out)
        .expect("the fixture's RAM is readable");
    out
}

#[test]
fn an_a64_watchpoint_under_the_mmu_is_on_the_virtual_address() {
    let (mut machine, cores) = a64(A64_BOARD, "mmu");
    let mut gdb = a64_paged(&mut machine, &cores, 0, VIRT);
    assert!(!gdb.ask("qSupported").contains("qXfer:memory-map:read+"));
    let value = 0x1122_3344_5566_7788u64.to_le_bytes();
    gdb.target
        .write_physical(0, PHYS, &value)
        .expect("the page is RAM");
    // The debugger's own translation agrees with the tables.
    assert_eq!(gdb.target.translate(0, VIRT + 8).ok(), Some(PHYS + 8));
    assert_eq!(gdb.ask("m40000000,8"), "8877665544332211");

    // `Z2` names the address the program uses, and the reply names it back.
    assert_eq!(gdb.ask("Z2,40000008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:40000008;");
    assert_eq!(gdb.pc(0), A64_COPY_BRANCH);
    // The store went where the tables put that address, and `m` reads it
    // back through them.
    assert_eq!(physical(&gdb, PHYS + 8, 8), value);
    assert_eq!(gdb.ask("m40000008,8"), "8877665544332211");
    assert_eq!(gdb.ask("z2,40000008,8"), "OK");

    // `Z3` and `Z4` the same way.
    assert_eq!(gdb.ask("Z3,40000000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:40000000;");
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(gdb.ask("z3,40000000,8"), "OK");
    assert_eq!(gdb.ask("Z4,40000004,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40000008;");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40000004;");
    assert_eq!(gdb.ask("z4,40000004,8"), "OK");

    // An observed watchpoint follows the address and not the memory: the
    // same bytes are also at their own physical address, which the block
    // over the first gigabyte maps, and the program does not go that way.
    assert_eq!(gdb.ask("m5008,8"), "8877665544332211");
    assert_eq!(gdb.ask("Z4,5000,10"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_a64_watchpoint_is_hit_by_an_access_that_crosses_into_its_page() {
    let (mut machine, cores) = a64(A64_BOARD, "cross");
    // The load is of `…ff4`, inside the first page; the store, eight bytes
    // on, is of `…ffc` to `…003`: four bytes in each page.
    let mut gdb = a64_paged(&mut machine, &cores, 0, VIRT + 0xff4);
    let value = 0xa1a2_a3a4_b1b2_b3b4u64.to_le_bytes();
    gdb.target
        .write_physical(0, PHYS + 0xff4, &value)
        .expect("the page is RAM");

    // A range that itself crosses the boundary, and starts inside the store.
    assert_eq!(gdb.ask("Z2,40000ffe,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:40000ffe;");
    assert_eq!(gdb.pc(0), A64_COPY_BRANCH);
    // The two halves of the store are in two physical pages that are not
    // neighbours, and a read through the tables joins them up again.
    assert_eq!(physical(&gdb, PHYS + 0xffc, 4), value[..4]);
    assert_eq!(physical(&gdb, PHYS_NEXT, 4), value[4..]);
    assert_eq!(gdb.ask("m40000ffc,8"), "b4b3b2b1a4a3a2a1");
    assert_eq!(gdb.ask("z2,40000ffe,4"), "OK");

    // A range wholly in the second page: the store begins in the first, and
    // the client is told the first byte it asked about.
    assert_eq!(gdb.ask("Z2,40001000,2"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:40001000;");
    assert_eq!(gdb.ask("z2,40001000,2"), "OK");
    // One byte, which an access eight wide covers: the last the store writes.
    assert_eq!(gdb.ask("Z4,40001003,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40001003;");
    assert_eq!(gdb.pc(0), A64_COPY_BRANCH, "the store, not the load");
    assert_eq!(gdb.ask("z4,40001003,1"), "OK");
    // And the byte after it is nobody's.
    assert_eq!(gdb.ask("Z4,40001004,4"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z4,40001004,4"), "OK");
    // A read watchpoint over the boundary is not the store's business, and
    // the load stops short of it.
    assert_eq!(gdb.ask("Z3,40000ffc,8"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_a64_watchpoint_is_hit_through_a_tagged_pointer() {
    let (mut machine, cores) = a64(A64_BOARD, "tbi");
    // Top-byte-ignore on, and a pointer with a tag in its top byte.
    let tag = 0xab00_0000_0000_0000u64;
    let mut gdb = a64_paged(&mut machine, &cores, TCR_TBI0, tag | VIRT);
    let value = 0x0123_4567_89ab_cdefu64.to_le_bytes();
    gdb.target
        .write_physical(0, PHYS, &value)
        .expect("the page is RAM");

    // Set on the address without the tag, which is the one a client has:
    // hit, and reported as the address that was set.
    assert_eq!(gdb.ask("Z2,40000008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:40000008;");
    assert_eq!(gdb.pc(0), A64_COPY_BRANCH);
    assert_eq!(physical(&gdb, PHYS + 8, 8), value);
    assert_eq!(gdb.ask("z2,40000008,8"), "OK");
    gdb.runs_on(4);

    // Set on a tagged address, hit through a pointer with a different tag:
    // the reply carries the tag the client used.
    assert_eq!(gdb.ask("Z3,1200000040000000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1200000040000000;");
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(gdb.ask("z3,1200000040000000,8"), "OK");

    // The tag is all that is ignored: the next doubleword is not watched.
    assert_eq!(gdb.ask("Z4,40000010,8"), "OK");
    gdb.runs_on(4);
    assert_eq!(gdb.ask("z4,40000010,8"), "OK");
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
}

// ---------------------------------------------------------------------------
// Several stops at once
// ---------------------------------------------------------------------------

/// Where the machine has got to: virtual time and every CPU's program
/// counter. Two stops reported from the same place have this in common.
fn place(gdb: &Session<'_>) -> (rsemu_core::clock::GlobalTime, Vec<u64>) {
    let cpus = gdb.target.cpu_count();
    (
        gdb.target.machine().now(),
        (0..cpus).map(|cpu| gdb.pc(cpu)).collect(),
    )
}

/// Two A64 cores on one bus, each about to load a word of its own: the
/// first `0x1000`, the second `0x2000`, each as its second instruction.
fn a64_pair_session(machine: &mut Machine) -> Session<'_> {
    let mut gdb = Session::new(machine);
    assert_eq!(gdb.target.cpu_count(), 2);
    gdb.poke(0, &words(&A64_LOOP));
    gdb.poke(0x100, &words(&A64_OTHER));
    gdb
}

#[test]
fn two_cores_that_stop_in_one_tick_are_reported_one_resume_apart() {
    let (mut machine, _cores) = a64(A64_PAIR, "both");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z3,2000,8"), "OK");

    // Both loads retire in the same tick. Thread 1 is reported…
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    let here = place(&gdb);
    assert_eq!(
        here.1,
        [A64_STORE, 0x108],
        "both cores are past their loads"
    );
    assert_eq!(gdb.ask("qC"), "QC1");
    // …and thread 2 at the next resume, with nothing having run.
    assert_eq!(gdb.cont(), "T05thread:2;rwatch:2000;");
    assert_eq!(place(&gdb), here, "the second stop is the same instant");
    assert_eq!(gdb.ask("qC"), "QC2");
    assert_eq!(gdb.ask("?"), "T05thread:2;rwatch:2000;");

    // Nothing is left over: the next resume runs, and the stop after it is
    // a new access. The second core's loop is the shorter.
    assert_eq!(gdb.cont(), "T05thread:2;rwatch:2000;");
    assert!(place(&gdb).0 > here.0, "the machine ran");
}

#[test]
fn a_step_reports_its_own_thread_first_and_the_other_at_the_next_resume() {
    let (mut machine, _cores) = a64(A64_PAIR, "step-both");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z3,2000,8"), "OK");

    // Thread 2 is stepped, so thread 2's access is the step's answer though
    // thread 1 is the lower number.
    assert_eq!(gdb.ask("Hg2"), "OK");
    assert_eq!(gdb.ask("s"), "T05thread:2;", "`movz`");
    assert_eq!(gdb.ask("s"), "T05thread:2;rwatch:2000;");
    let here = place(&gdb);
    // Thread 1's is owed, and the next resume of any kind pays it.
    assert_eq!(gdb.ask("vCont;s:2"), "T05thread:1;rwatch:1000;");
    assert_eq!(place(&gdb), here, "nothing was stepped");
    // Now the step happens.
    assert_eq!(gdb.ask("vCont;s:2"), "T05thread:2;");
    assert_eq!(
        gdb.pc(1),
        0x104,
        "the second core's branch, back to its load"
    );
}

#[test]
fn a_watchpoint_removed_while_its_stop_is_pending_is_not_reported() {
    for kind in ["z3", "z4"] {
        let (mut machine, _cores) = a64(A64_PAIR, kind);
        let mut gdb = a64_pair_session(&mut machine);
        // Thread 1's load is watched whichever kind is under test, and
        // thread 2's by the kind that is. (`z2` has a test of its own with
        // a store behind it: the x86 string move below.)
        assert_eq!(gdb.ask("Z3,1000,8"), "OK");
        let watch = format!("{},2000,8", &kind[1..]);
        assert_eq!(gdb.ask(&format!("Z{watch}")), "OK");

        assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
        let here = place(&gdb);
        // Removed with its stop still queued.
        assert_eq!(gdb.ask(&format!("z{watch}")), "OK");
        // The next stop is thread 1's next load, three instructions on, and
        // not the one that was owed to a watchpoint that no longer exists.
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;", "{kind}");
        assert!(place(&gdb).0 > here.0, "{kind}: the machine ran");
        assert_eq!(gdb.ask("z3,1000,8"), "OK");
        gdb.runs_on(4);
    }
}

#[test]
fn a_pending_stop_survives_its_watchpoint_being_taken_out_and_put_back() {
    // What a client does around every stop: remove everything it inserted,
    // look around, and insert it again before resuming.
    let (mut machine, _cores) = a64(A64_PAIR, "reinsert");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z4,2000,8"), "OK");

    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    let here = place(&gdb);
    assert_eq!(gdb.ask("z3,1000,8"), "OK");
    assert_eq!(gdb.ask("z4,2000,8"), "OK");
    assert_eq!(gdb.ask("m2000,8"), "0000000000000000");
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z4,2000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:2;awatch:2000;");
    assert_eq!(place(&gdb), here, "the stop that was owed, not a new one");

    // And once the client has gone, nothing is owed to anybody.
    assert_eq!(gdb.cont(), "T05thread:2;awatch:2000;");
    gdb.target.client_gone();
    free_run(&mut gdb.target, 2);
}

#[test]
fn a_breakpoint_reached_in_the_tick_of_a_watchpoint_is_reported_after_it() {
    let (mut machine, _cores) = a64(A64_PAIR, "bp");
    let mut gdb = a64_pair_session(&mut machine);
    // The first core's load is watched, and the second core's branch —
    // which it reaches in the tick of that load — has a breakpoint on it.
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z0,108,4"), "OK");

    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    let here = place(&gdb);
    assert_eq!(here.1, [A64_STORE, 0x108]);
    // The second core is standing on its breakpoint, which a resume would
    // otherwise take for one it had already been told about.
    assert_eq!(gdb.cont(), "T05thread:2;");
    assert_eq!(place(&gdb), here);
    assert_eq!(gdb.ask("qC"), "QC2");

    // Two breakpoints, two cores, one tick: both are reported. From here
    // the first core goes `0c`, `04`, `08` and round, and the second `104`,
    // `108` and round, so the next tick has them on `0c` and `104` together.
    assert_eq!(gdb.ask("z3,1000,8"), "OK");
    assert_eq!(gdb.ask("z0,108,4"), "OK");
    assert_eq!(gdb.ask("Z0,c,4"), "OK");
    assert_eq!(gdb.ask("Z1,104,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;");
    let here = place(&gdb);
    assert_eq!(here.1, [A64_BRANCH, 0x104]);
    assert_eq!(gdb.cont(), "T05thread:2;");
    assert_eq!(place(&gdb), here, "one tick, two reports");

    // Run on until the two coincide again. A taken branch costs more than
    // one tick, so the cores drift against each other; what is asserted is
    // that every stop on the way is one core's alone, and that the run is
    // the same run every time.
    let mut alone = Vec::new();
    loop {
        let reply = gdb.cont();
        let pcs = place(&gdb).1;
        if reply == "T05thread:1;" && pcs == [A64_BRANCH, 0x104] {
            break;
        }
        alone.push((reply, pcs));
        assert!(
            alone.len() < 32,
            "the cores never coincided again: {alone:x?}"
        );
    }
    assert!(alone.iter().all(|(reply, pcs)| {
        (reply == "T05thread:1;" && pcs[0] == A64_BRANCH)
            || (reply == "T05thread:2;" && pcs[1] == 0x104)
    }));
    assert!(alone.iter().any(|(reply, _)| reply == "T05thread:2;"));
    let here = place(&gdb);
    // A breakpoint deleted with its stop still queued is not reported: the
    // next stop is the first core's, three instructions on.
    assert_eq!(gdb.ask("z1,104,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
    assert!(place(&gdb).0 > here.0, "the machine ran");
}

// ---------------------------------------------------------------------------
// x86 in its other worlds
// ---------------------------------------------------------------------------

/// Build the x86 board, keeping its core.
fn x86_with_core(tag: &str) -> (Machine, Arc<rsemu_cpu_x86::X86>) {
    use rsemu_cpu_x86::X86;

    let cores: Arc<Captured<X86>> = Arc::new(Captured::new());
    let kept = Arc::clone(&cores);
    let mut bindings = catalog::bindings().expect("this build's bindings");
    bindings.replace("cpu.x86", move |props| {
        let cpu = Arc::new(X86::from_props(props)?);
        kept.push(&cpu);
        Ok(cpu)
    });
    let options = BuildOptions::new()
        .with_classes(catalog::classes())
        .with_bindings(bindings);
    let registry = catalog::registry().expect("a registry");
    let machine = build(
        &format!("gdb-watch-x86.{tag}"),
        X86_BOARD,
        &registry,
        &options,
    )
    .unwrap_or_else(|e| panic!("the x86 fixture does not realize: {e}"));
    let cpu = cores.last().expect("the binding captured the core");
    (machine, cpu)
}

/// Where the protected-mode fixtures put their code.
const X86_CODE: u64 = 0x3000;
/// The linear page the x86 fixtures map away from its own address: the
/// third 2 MiB of a long-mode space, and the second 4 MiB of a 32-bit one.
const X86_VIRT: u64 = 0x40_0000;

/// Which protected world to put an x86 core in.
#[derive(Clone, Copy, PartialEq)]
enum World {
    /// Flat 32-bit protected mode with two-level paging.
    Paged32,
    /// 64-bit long mode.
    Long,
}

/// Put an x86 core that has left its reset vector into `world`, standing on
/// `code` at [`X86_CODE`].
///
/// Either way the low megabytes are mapped onto themselves with one large
/// page — where the code and the tables are — and the two pages at
/// [`X86_VIRT`] onto [`PHYS`] and [`PHYS_NEXT`]. The tables are the ones
/// the Intel SDM volume 3 describes in chapter 4: 32-bit paging with
/// `CR4.PSE` (§4.3), and 4-level paging (§4.5). The system registers and the
/// segment caches are written through the core, as `rsemu-cpu-x86`'s own
/// tests enter these modes, and for the reason [`a64_mmu_on`] gives.
fn x86_enter(gdb: &mut Session<'_>, cpu: &rsemu_cpu_x86::X86, world: World, code: &[u8]) {
    use rsemu_cpu_x86::isa::seg;
    use rsemu_cpu_x86::paging::pte;
    use rsemu_cpu_x86::prot::{SegReg, ar, cr0, cr4, efer};

    let table = pte::PRESENT | pte::WRITABLE | pte::USER;
    let large = table | pte::PAGE_SIZE;
    let mut put = |addr: u64, entry: u64, width: usize| {
        gdb.target
            .write_physical(0, addr, &entry.to_le_bytes()[..width])
            .expect("the tables are in RAM");
    };
    let mut sys = cpu.sys();
    sys.cr0 |= cr0::PE | cr0::PG;
    sys.cr3 = TABLES;
    match world {
        World::Paged32 => {
            let (dir, tab) = (TABLES, TABLES + 0x1000);
            put(dir, large, 4);
            put(dir + 4, tab | table, 4);
            put(tab, PHYS | table, 4);
            put(tab + 4, PHYS_NEXT | table, 4);
            sys.cr4 |= cr4::PSE;
        }
        World::Long => {
            let (pml4, pdpt, dir, tab) =
                (TABLES, TABLES + 0x1000, TABLES + 0x2000, TABLES + 0x3000);
            put(pml4, pdpt | table, 8);
            put(pdpt, dir | table, 8);
            put(dir, large, 8);
            put(dir + 16, tab | table, 8);
            put(tab, PHYS | table, 8);
            put(tab + 8, PHYS_NEXT | table, 8);
            sys.cr4 |= cr4::PAE;
            sys.efer |= efer::LME | efer::LMA;
        }
    }
    let flat = ar::PRESENT | ar::S | ar::RW | ar::ACCESSED | ar::GRANULAR;
    for index in [seg::DS, seg::ES, seg::SS, seg::FS, seg::GS] {
        sys.segs[usize::from(index)] = SegReg {
            selector: 0x10,
            base: 0,
            limit: 0xffff_ffff,
            ar: flat | ar::DB,
        };
    }
    sys.segs[usize::from(seg::CS)] = SegReg {
        selector: 0x08,
        base: 0,
        limit: 0xffff_ffff,
        ar: flat | ar::CODE | if world == World::Long { ar::L } else { ar::DB },
    };
    cpu.set_sys(sys);

    let mut regs = cpu.regs();
    regs.cs = 0x08;
    for selector in [
        &mut regs.ds,
        &mut regs.es,
        &mut regs.ss,
        &mut regs.fs,
        &mut regs.gs,
    ] {
        *selector = 0x10;
    }
    regs.rip = X86_CODE;
    regs.rsp = 0x9000;
    cpu.set_regs(regs);

    gdb.target
        .write_physical(0, X86_CODE, code)
        .expect("the code is in RAM");
    assert_eq!(gdb.pc(0), X86_CODE);
}

#[test]
fn an_x86_watchpoint_in_long_mode_is_on_the_linear_address() {
    let (mut machine, cpu) = x86_with_core("long");
    let mut gdb = x86_session(&mut machine);
    // 3000  48 8b 04 25 00 00 40 00   mov rax, [0x400000]
    // 3008  48 89 04 25 08 00 40 00   mov [0x400008], rax
    // 3010  eb ee                     jmp 0x3000
    let code = [
        0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x40, 0x00, //
        0x48, 0x89, 0x04, 0x25, 0x08, 0x00, 0x40, 0x00, //
        0xeb, 0xee,
    ];
    // A memory map is a map of the bus, so it is offered while the
    // addresses a client uses are bus addresses and not once they are
    // translated: GDB will not read an address its map leaves out.
    assert!(
        gdb.ask("qSupported:swbreak+")
            .contains("qXfer:memory-map:read+")
    );
    x86_enter(&mut gdb, &cpu, World::Long, &code);
    assert!(
        !gdb.ask("qSupported:swbreak+")
            .contains("qXfer:memory-map:read+")
    );
    let value = 0x1122_3344_5566_7788u64.to_le_bytes();
    gdb.target
        .write_physical(0, PHYS, &value)
        .expect("the page is RAM");
    assert_eq!(gdb.target.translate(0, X86_VIRT + 8).ok(), Some(PHYS + 8));
    assert_eq!(gdb.ask("m400000,8"), "8877665544332211");

    assert_eq!(gdb.ask("Z2,400008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:400008;");
    assert_eq!(gdb.pc(0), X86_CODE + 0x10, "past the store");
    assert_eq!(physical(&gdb, PHYS + 8, 8), value);
    assert_eq!(gdb.ask("m400008,8"), "8877665544332211");
    assert_eq!(gdb.ask("z2,400008,8"), "OK");

    assert_eq!(gdb.ask("Z3,400000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:400000;");
    assert_eq!(gdb.pc(0), X86_CODE + 8, "past the load");
    assert_eq!(gdb.ask("z3,400000,8"), "OK");

    // One byte of a quadword access, and a range that begins below it.
    assert_eq!(gdb.ask("Z4,40000f,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40000f;");
    assert_eq!(gdb.ask("z4,40000f,1"), "OK");
    assert_eq!(gdb.ask("Z2,400004,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:400008;");
    assert_eq!(gdb.ask("z2,400004,8"), "OK");

    // The physical address of the same bytes is a linear address too — the
    // large page over the low megabytes maps it — and not the one used.
    assert_eq!(gdb.ask("Z4,5000,10"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_x86_watchpoint_is_hit_by_an_access_that_crosses_into_its_page() {
    for world in [World::Long, World::Paged32] {
        let (mut machine, cpu) = x86_with_core("cross");
        let mut gdb = x86_session(&mut machine);
        // A doubleword store of `…ffe` to `…001`, two bytes in each page:
        //
        //   3000  a1 fa 0f 40 00   mov eax, [0x400ffa]     (32-bit)
        //   3005  a3 fe 0f 40 00   mov [0x400ffe], eax
        //   300a  eb f4            jmp 0x3000
        //
        // and in 64-bit mode, where `A1`/`A3` take an eight-byte address,
        // the ModRM forms of the same two:
        //
        //   3000  8b 04 25 fa 0f 40 00   mov eax, [0x400ffa]
        //   3007  89 04 25 fe 0f 40 00   mov [0x400ffe], eax
        //   300e  eb f0                  jmp 0x3000
        let code: &[u8] = match world {
            World::Paged32 => &[
                0xa1, 0xfa, 0x0f, 0x40, 0x00, //
                0xa3, 0xfe, 0x0f, 0x40, 0x00, //
                0xeb, 0xf4,
            ],
            World::Long => &[
                0x8b, 0x04, 0x25, 0xfa, 0x0f, 0x40, 0x00, //
                0x89, 0x04, 0x25, 0xfe, 0x0f, 0x40, 0x00, //
                0xeb, 0xf0,
            ],
        };
        let jump = X86_CODE + code.len() as u64 - 2;
        x86_enter(&mut gdb, &cpu, world, code);
        let value = [0xd1, 0xd2, 0xd3, 0xd4];
        gdb.target
            .write_physical(0, PHYS + 0xffa, &value)
            .expect("the page is RAM");

        // A range over the boundary.
        assert_eq!(gdb.ask("Z2,400fff,2"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;watch:400fff;");
        assert_eq!(gdb.pc(0), jump, "past the store");
        assert_eq!(physical(&gdb, PHYS + 0xffe, 2), value[..2]);
        assert_eq!(physical(&gdb, PHYS_NEXT, 2), value[2..]);
        assert_eq!(gdb.ask("m400ffe,4"), "d1d2d3d4");
        assert_eq!(gdb.ask("z2,400fff,2"), "OK");
        // A range wholly in the second page, which the store begins below.
        assert_eq!(gdb.ask("Z2,401000,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;watch:401000;");
        assert_eq!(gdb.ask("z2,401000,4"), "OK");
        // The last byte it writes, and then the first it does not.
        assert_eq!(gdb.ask("Z4,401001,1"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;awatch:401001;");
        assert_eq!(gdb.pc(0), jump);
        assert_eq!(gdb.ask("z4,401001,1"), "OK");
        assert_eq!(gdb.ask("Z4,401002,2"), "OK");
        gdb.runs_on(8);
    }
}

#[test]
fn an_x86_watchpoint_under_32_bit_paging_is_on_the_linear_address() {
    let (mut machine, cpu) = x86_with_core("paged32");
    let mut gdb = x86_session(&mut machine);
    // 3000  a1 00 00 40 00   mov eax, [0x400000]
    // 3005  a3 08 00 40 00   mov [0x400008], eax
    // 300a  eb f4            jmp 0x3000
    let code = [
        0xa1, 0x00, 0x00, 0x40, 0x00, //
        0xa3, 0x08, 0x00, 0x40, 0x00, //
        0xeb, 0xf4,
    ];
    x86_enter(&mut gdb, &cpu, World::Paged32, &code);
    gdb.target
        .write_physical(0, PHYS, &[0x78, 0x56, 0x34, 0x12])
        .expect("the page is RAM");
    assert_eq!(gdb.target.translate(0, X86_VIRT + 8).ok(), Some(PHYS + 8));

    assert_eq!(gdb.ask("Z2,400008,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:400008;");
    assert_eq!(gdb.pc(0), X86_CODE + 0x0a, "past the store");
    assert_eq!(physical(&gdb, PHYS + 8, 4), [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(gdb.ask("m400008,4"), "78563412");
    assert_eq!(gdb.ask("z2,400008,4"), "OK");
    assert_eq!(gdb.ask("Z3,400000,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:400000;");
    assert_eq!(gdb.pc(0), X86_CODE + 5, "past the load");
    assert_eq!(gdb.ask("z3,400000,4"), "OK");
    assert_eq!(gdb.ask("Z4,5000,10"), "OK");
    gdb.runs_on(8);
}

#[test]
fn an_x86_watchpoint_through_fs_and_gs_is_on_the_linear_address() {
    let (mut machine, cpu) = x86_with_core("fsgs");
    let mut gdb = x86_session(&mut machine);
    // 3000  65 48 8b 04 25 10 00 00 00   mov rax, gs:[0x10]
    // 3009  64 48 89 04 25 18 00 00 00   mov fs:[0x18], rax
    // 3012  eb ec                        jmp 0x3000
    let code = [
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00, //
        0x64, 0x48, 0x89, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, //
        0xeb, 0xec,
    ];
    x86_enter(&mut gdb, &cpu, World::Long, &code);
    // In 64-bit mode `FS` and `GS` are the two segments whose base is not
    // zero (Intel SDM volume 3, §3.4.4): `GS` at the second mapped page and
    // `FS` at the first.
    let mut sys = cpu.sys();
    for (index, base) in [
        (rsemu_cpu_x86::isa::seg::FS, X86_VIRT),
        (rsemu_cpu_x86::isa::seg::GS, X86_VIRT + 0x1000),
    ] {
        sys.segs[usize::from(index)].base = base;
    }
    sys.fs_base = X86_VIRT;
    sys.gs_base = X86_VIRT + 0x1000;
    cpu.set_sys(sys);
    let value = 0x0bad_cafe_f00d_d00du64.to_le_bytes();
    gdb.target
        .write_physical(0, PHYS_NEXT + 0x10, &value)
        .expect("the page is RAM");

    // The store is to `FS` base + 0x18, and that sum is what is watched.
    assert_eq!(gdb.ask("Z2,400018,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:400018;");
    assert_eq!(gdb.pc(0), X86_CODE + 0x12, "past the store");
    assert_eq!(physical(&gdb, PHYS + 0x18, 8), value);
    assert_eq!(gdb.ask("z2,400018,8"), "OK");
    // The load is from `GS` base + 0x10.
    assert_eq!(gdb.ask("Z3,401010,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:401010;");
    assert_eq!(gdb.pc(0), X86_CODE + 9, "past the load");
    assert_eq!(gdb.ask("z3,401010,8"), "OK");
    // The offsets the instructions name are addresses too, in the low
    // megabytes, and nothing touches them.
    assert_eq!(gdb.ask("Z4,10,10"), "OK");
    gdb.runs_on(8);
}

#[test]
fn one_x86_instruction_that_hits_two_watchpoints_is_two_stops() {
    let mut machine = x86("movs");
    let mut gdb = x86_session(&mut machine);
    // A string move loads from `DS:SI` and stores to `ES:DI`:
    //
    //   1000  be 00 20   mov si, 0x2000
    //   1003  bf 02 20   mov di, 0x2002
    //   1006  a5         movsw
    //   1007  eb f7      jmp 0x1000
    gdb.poke(
        X86_ENTRY,
        &[0xbe, 0x00, 0x20, 0xbf, 0x02, 0x20, 0xa5, 0xeb, 0xf7],
    );
    gdb.poke(0x2000, &[0x34, 0x12]);
    let after = X86_ENTRY + 7;

    // A read watchpoint on its source and a write watchpoint on its
    // destination: the load first, as the instruction makes it, and the
    // store at the next resume with nothing run in between.
    assert_eq!(gdb.ask("Z2,2002,2"), "OK");
    assert_eq!(gdb.ask("Z3,2000,2"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;");
        let here = place(&gdb);
        assert_eq!(here.1, [after], "the whole instruction is complete");
        assert_eq!(gdb.peek(0x2002, 2), [0x34, 0x12]);
        assert_eq!(gdb.cont(), "T05thread:1;watch:2002;");
        assert_eq!(place(&gdb), here);
    }
    // The write watchpoint removed while its stop is queued: the stop is
    // not reported, and the next one is the next trip's load.
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;");
    let here = place(&gdb);
    assert_eq!(gdb.ask("z2,2002,2"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;");
    assert!(place(&gdb).0 > here.0, "the machine ran");
    // …and one put back before the resume is reported after all.
    assert_eq!(gdb.ask("Z2,2002,2"), "OK");
    assert_eq!(gdb.ask("z2,2002,2"), "OK");
    assert_eq!(gdb.ask("Z2,2002,2"), "OK");
    let here = place(&gdb);
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;");
    assert!(place(&gdb).0 > here.0);
    assert_eq!(gdb.cont(), "T05thread:1;watch:2002;");

    // The same by single steps: the step that runs the move reports the
    // load, and the next step reports the store instead of stepping.
    let mut steps = 0;
    while gdb.ask("s") != "T05thread:1;rwatch:2000;" {
        steps += 1;
        assert!(steps < 8, "the move never came");
    }
    assert_eq!(gdb.ask("s"), "T05thread:1;watch:2002;");
    assert_eq!(gdb.pc(0), after);
    assert_eq!(gdb.ask("s"), "T05thread:1;", "and now the jump");
    assert_eq!(gdb.pc(0), X86_ENTRY);
    assert_eq!(gdb.ask("z2,2002,2"), "OK");
    assert_eq!(gdb.ask("z3,2000,2"), "OK");

    // One access watchpoint over both words is one watchpoint, and both
    // halves of the instruction are one stop for it.
    assert_eq!(gdb.ask("Z4,2000,4"), "OK");
    let mut last = place(&gdb).0;
    for _ in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;awatch:2000;");
        assert_eq!(gdb.pc(0), after);
        let now = place(&gdb).0;
        assert!(now > last, "each stop is a new trip round the loop");
        last = now;
    }
}

// ---------------------------------------------------------------------------
// A client rsemu did not write
// ---------------------------------------------------------------------------

/// Find a GDB to drive, or explain why there is none: `$RSEMU_GDB`, else
/// `gdb`, else `gdb-multiarch` — what rsemu's `tests/gdb_real_client.rs`
/// looks for.
fn find_gdb() -> Option<String> {
    use std::process::{Command, Stdio};

    if let Ok(explicit) = std::env::var("RSEMU_GDB")
        && !explicit.is_empty()
    {
        return Some(explicit);
    }
    ["gdb", "gdb-multiarch"]
        .into_iter()
        .find(|candidate| {
            Command::new(candidate)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(String::from)
}

/// Whether this GDB has a gdbarch for `arch` compiled in, by its own list.
fn gdb_knows(gdb: &str, arch: &str) -> bool {
    let want = format!("set architecture {arch}");
    std::process::Command::new(gdb)
        .args(["-batch", "-nx", "-ex", "complete set architecture "])
        .output()
        .is_ok_and(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|line| line.trim() == want)
        })
}

/// Run `command` to the end, or kill it at `deadline`: its exit status if it
/// had one, and what it wrote.
///
/// A client waiting for a stop reply that never comes waits for ever, and a
/// test that hangs says less than one that fails with the session so far.
fn run_with_deadline(
    mut command: std::process::Command,
    deadline: std::time::Duration,
) -> (Option<std::process::ExitStatus>, String, String) {
    use std::io::Read as _;
    use std::process::Stdio;

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("gdb runs");
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    (
        status,
        stdout.join().unwrap_or_default(),
        stderr.join().unwrap_or_default(),
    )
}

/// What the real client debugs: a counter in the page mapped away from its
/// own address, and a word beside it that is only read.
///
/// ```text
///   3000  48 ff 04 25 08 00 40 00   inc qword [0x400008]
///   3008  48 8b 04 25 00 00 40 00   mov rax, [0x400000]
///   3010  90                        nop
///   3011  eb ed                     jmp 0x3000
/// ```
///
/// and, where the session sends it by hand, one instruction that loads from
/// one place and stores to another:
///
/// ```text
///   3013  48 a5                     movsq
///   3015  90                        nop
///   3016  eb fe                     jmp 0x3016
/// ```
const X86_COUNTER: [u8; 24] = [
    0x48, 0xff, 0x04, 0x25, 0x08, 0x00, 0x40, 0x00, //
    0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x40, 0x00, //
    0x90, 0xeb, 0xed, //
    0x48, 0xa5, 0x90, 0xeb, 0xfe,
];

/// `watch`, `rwatch` and `awatch` typed into a real `gdb`, against a 64-bit
/// guest with paging on.
///
/// Every other test in this file is a client of ours reading a stub of ours.
/// This one asserts on what GDB printed: that it took the stop reply for the
/// watchpoint it had set, at the instruction after the access, with the
/// values it read back through `m` on either side of it.
///
/// Running a GDB binary is black-box use of a GPL program; nothing here was
/// taken from its source. **It skips rather than fails** where there is no
/// `gdb` or the one there is has no x86-64 gdbarch, so `cargo test` stays
/// hermetic — CI has none. `RSEMU_GDB_DEBUG_REMOTE=1 cargo test --test
/// gdb_watch a_real_gdb -- --nocapture` prints every packet.
#[test]
fn a_real_gdb_sets_and_reports_all_three_kinds_of_watchpoint() {
    use crate::common::host::gdb::{GdbServer, Progress};
    use std::sync::atomic::{AtomicBool, Ordering};

    let Some(gdb) = find_gdb() else {
        eprintln!("skipping: no gdb binary. Set $RSEMU_GDB, or install gdb.");
        return;
    };
    if !gdb_knows(&gdb, "i386:x86-64") {
        eprintln!("skipping: `{gdb}` has no x86-64 gdbarch, so it cannot attach to this guest.");
        return;
    }

    let server = GdbServer::bind(":0").expect("bind an ephemeral loopback port");
    let port = server.local_addr().expect("local_addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    // The machine is built on the session's thread: a `Machine` is not
    // `Send`, and the debugger and the machine share a thread on purpose.
    let session = std::thread::Builder::new()
        .name(String::from("gdb-watch-client"))
        .spawn(move || {
            let mut server = server;
            let (mut machine, cpu) = x86_with_core("real-gdb");
            let mut fixture = x86_session(&mut machine);
            x86_enter(&mut fixture, &cpu, World::Long, &X86_COUNTER);
            fixture
                .target
                .write_physical(0, PHYS, &0x1122_3344_5566_7788u64.to_le_bytes())
                .expect("the page is RAM");
            let mut target = fixture.target;
            while !flag.load(Ordering::Relaxed) {
                match server.poll(&mut target) {
                    Ok(Progress::Kill) => break,
                    Ok(_) => {}
                    Err(e) => panic!("gdb server: {e}"),
                }
            }
            // Where the counter ended up, under the tables.
            let mut counter = [0u8; 8];
            target
                .read_physical(0, PHYS + 8, &mut counter)
                .expect("the page is RAM");
            u64::from_le_bytes(counter)
        })
        .expect("spawn");

    let mut script = Vec::new();
    if std::env::var_os("RSEMU_GDB_DEBUG_REMOTE").is_some() {
        script.push(String::from("set debug remote 1"));
    }
    script.extend(
        [
            &format!("target remote 127.0.0.1:{port}")[..],
            "show architecture",
            "printf \"RSEMU pc0 [%#lx]\\n\", $pc",
            // `watch`: the counter, which the `inc` both loads and stores.
            "watch *(unsigned long *) 0x400008",
            "continue",
            "printf \"RSEMU pc1 [%#lx]\\n\", $pc",
            "continue",
            "printf \"RSEMU pc2 [%#lx]\\n\", $pc",
            "delete",
            // `rwatch`: the word the `mov` loads and nothing stores to.
            "rwatch *(unsigned long *) 0x400000",
            "continue",
            "printf \"RSEMU pc3 [%#lx]\\n\", $pc",
            "delete",
            // `awatch` on the counter again: an access watchpoint reports
            // the change the `inc` makes.
            "awatch *(unsigned long *) 0x400008",
            "continue",
            "printf \"RSEMU pc4 [%#lx]\\n\", $pc",
            "delete",
            // An access watchpoint on the word that is only read reports
            // its value, and one byte of it is enough to be hit by the
            // quadword load.
            "awatch *(unsigned char *) 0x400003",
            "continue",
            "printf \"RSEMU pc5 [%#lx]\\n\", $pc",
            "delete",
            // Two at once, one instruction apart.
            "watch *(unsigned long *) 0x400008",
            "rwatch *(unsigned long *) 0x400000",
            "continue",
            "printf \"RSEMU pc6 [%#lx]\\n\", $pc",
            "continue",
            "printf \"RSEMU pc7 [%#lx]\\n\", $pc",
            "delete",
            "printf \"RSEMU counter [%lu]\\n\", *(unsigned long *) 0x400008",
            // One instruction, two watchpoints: the stub reports the load
            // and then, at the next resume, the store.
            "set $pc = 0x3013",
            "set $rsi = 0x400000",
            "set $rdi = 0x400010",
            "rwatch *(unsigned long *) 0x400000",
            "watch *(unsigned long *) 0x400010",
            "break *0x3016",
            "continue",
            "printf \"RSEMU pc8 [%#lx]\\n\", $pc",
            "continue",
            "printf \"RSEMU pc9 [%#lx]\\n\", $pc",
            "continue",
            "printf \"RSEMU pc10 [%#lx]\\n\", $pc",
            "detach",
        ]
        .map(String::from),
    );
    let mut command = std::process::Command::new(&gdb);
    command.arg("-batch").arg("-nx");
    for line in &script {
        command.arg("-ex").arg(line);
    }
    let (status, stdout, stderr) = run_with_deadline(command, std::time::Duration::from_secs(120));
    stop.store(true, Ordering::Relaxed);
    let counter = session.join().expect("the session thread");
    println!("--- gdb stdout ---\n{stdout}\n--- gdb stderr ---\n{stderr}");
    let all = format!("{stdout}\n{stderr}");
    // The session in order: each needle is looked for after the last.
    let mut from = 0;
    let mut says = |needle: &str| match stdout[from..].find(needle) {
        Some(at) => from += at + needle.len(),
        None => panic!(
            "gdb never said `{needle}` (after byte {from}).\n--- stdout ---\n{stdout}\n\
             --- stderr ---\n{stderr}"
        ),
    };

    says("(currently \"i386:x86-64\")");
    says("RSEMU pc0 [0x3000]");
    // `watch`: twice round the loop, the stop on the instruction after the
    // `inc` each time, and the values GDB read on either side.
    says("Hardware watchpoint 1: *(unsigned long *) 0x400008");
    says("Hardware watchpoint 1: *(unsigned long *) 0x400008");
    says("Old value = 0");
    says("New value = 1");
    says("RSEMU pc1 [0x3008]");
    says("Hardware watchpoint 1: *(unsigned long *) 0x400008");
    says("Old value = 1");
    says("New value = 2");
    says("RSEMU pc2 [0x3008]");
    // `rwatch`: the load, reported with the value that was read.
    says("Hardware read watchpoint 2: *(unsigned long *) 0x400000");
    says("Hardware read watchpoint 2: *(unsigned long *) 0x400000");
    says("Value = 1234605616436508552");
    says("RSEMU pc3 [0x3010]");
    // `awatch` on the counter: the next `inc`.
    says("Hardware access (read/write) watchpoint 3: *(unsigned long *) 0x400008");
    says("Hardware access (read/write) watchpoint 3: *(unsigned long *) 0x400008");
    says("Old value = 2");
    says("New value = 3");
    says("RSEMU pc4 [0x3008]");
    // `awatch` on a byte of the word that is only read: 0x55 is its fourth.
    says("Hardware access (read/write) watchpoint 4: *(unsigned char *) 0x400003");
    says("Hardware access (read/write) watchpoint 4: *(unsigned char *) 0x400003");
    says("Value = 85 'U'");
    says("RSEMU pc5 [0x3010]");
    // Both armed: from after the load, the `inc` comes first.
    says("Hardware watchpoint 5: *(unsigned long *) 0x400008");
    says("Hardware read watchpoint 6: *(unsigned long *) 0x400000");
    says("Hardware watchpoint 5: *(unsigned long *) 0x400008");
    says("Old value = 3");
    says("New value = 4");
    says("RSEMU pc6 [0x3008]");
    says("Hardware read watchpoint 6: *(unsigned long *) 0x400000");
    says("Value = 1234605616436508552");
    says("RSEMU pc7 [0x3010]");
    says("RSEMU counter [4]");
    // The string move: its load, then — from the same place, because the
    // stub kept it — its store, and only then the breakpoint two
    // instructions on.
    says("Hardware read watchpoint 7: *(unsigned long *) 0x400000");
    says("Hardware watchpoint 8: *(unsigned long *) 0x400010");
    says("Hardware read watchpoint 7: *(unsigned long *) 0x400000");
    says("Value = 1234605616436508552");
    says("RSEMU pc8 [0x3015]");
    says("Hardware watchpoint 8: *(unsigned long *) 0x400010");
    says("Old value = 0");
    says("New value = 1234605616436508552");
    says("RSEMU pc9 [0x3015]");
    says("Breakpoint 9, 0x0000000000003016");
    says("RSEMU pc10 [0x3016]");

    for bad in [
        "Architecture rejected target-supplied description",
        "Truncated register",
        "Remote failure reply",
        "Cannot access memory",
        "Remote communication error",
        "Ignoring packet error",
        "Could not insert",
        "Software watchpoint",
        "not supported",
    ] {
        assert!(
            !all.contains(bad),
            "gdb reported `{bad}`:\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
    }
    assert!(
        status.is_some_and(|status| status.success()),
        "gdb did not finish cleanly: {status:?}"
    );
    // And the guest did what GDB said it did — no instruction ran twice.
    assert!(counter >= 4, "the counter is {counter}");
}

// ---------------------------------------------------------------------------
// A core that reports nothing
// ---------------------------------------------------------------------------

#[test]
fn a_core_that_reports_no_accesses_still_polls_z2_and_refuses_z3_and_z4() {
    let mut machine = catalog::build_catalog("apple1", &[("rom", rsemu_dev_apple::apple1::RSMON)])
        .expect("apple1 builds");
    assert_eq!(
        observable(&machine),
        Vec::new(),
        "nothing on an Apple 1 reports its accesses"
    );
    let mut gdb = Session::new(&mut machine);
    // The reset sequence, then a program of our own:
    //
    //   0300  a9 42     LDA #$42
    //   0302  8d 10 03  STA $0310   ; a store that changes the byte once
    //   0305  ad 11 03  LDA $0311   ; a load
    //   0308  4c 00 03  JMP $0300
    for _ in 0..4 {
        assert_eq!(gdb.ask("s"), "T05thread:1;");
    }
    assert_eq!(gdb.ask("M300,b:a9428d1003ad11034c0003"), "OK");
    assert_eq!(gdb.ask("M310,2:0000"), "OK");
    assert_eq!(gdb.ask("P5=0003"), "OK");

    // Read and access watchpoints: the empty reply, as before.
    assert_eq!(gdb.ask("Z3,311,1"), "");
    assert_eq!(gdb.ask("Z4,310,2"), "");
    assert_eq!(gdb.ask("z3,311,1"), "");

    // `Z2` is the poll it was: it sees the byte change…
    assert_eq!(gdb.ask("Z2,310,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:310;");
    assert_eq!(gdb.ask("m310,1"), "42");
    // …and nothing was attached to anything to see it.
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
    // …and it does not see the same value stored again, which is what
    // separates it from a core that reports the store.
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z2,310,1"), "OK");
}
