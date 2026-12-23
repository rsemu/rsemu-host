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
