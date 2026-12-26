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
//! * the **M-profile** core and the **AArch32 A-profile** core do the same
//!   from `rsemu-cpu-arm` 0.4.18. What is theirs alone is asserted too: one
//!   word of a `PUSH` or `STM`, the frame an exception pushes, a variable
//!   reached through its bit-band alias, ARM and Thumb state with the MMU
//!   off and on, and a program counter with no Thumb bit in it;
//! * the three **Arm** cores are stopped *before* the access, from
//!   `rsemu-cpu-arm` 0.4.21, and the **x86** core after it. So the Arm
//!   tests assert a program counter on the instruction, memory and
//!   registers as they were, and a step from the stop that is that one
//!   instruction and is not reported again — unless it goes on to a second
//!   watchpoint, which is a stop of its own past the instruction; the x86
//!   tests assert what they always did; and "Two conventions" has both on
//!   one bus;
//! * **bit-banding** is asked of the core (`rsemu_core::bitband`, published
//!   by the M-profile core from `rsemu-cpu-arm` 0.4.22): a Cortex-M4 is hit
//!   through the alias, and a part that publishes no windows is not,
//!   whatever its board maps there and whatever its bus answers;
//! * a **6502** reports nothing, so `Z2` is still a poll that sees a byte
//!   change and `Z3`/`Z4` still get the empty reply.
//!
//! Each test drives the protocol state machine itself — [`Stub`] over a
//! [`MachineTarget`] over a machine built for the test — so what is asserted
//! is the stop reply a client would read, and no socket is involved.
//!
//! Machine code below is assembled by hand: A64 from the Arm ARM (DDI
//! 0487), C6.2 — `MOVZ`, `LDR`/`STR` (immediate, unsigned offset) and `B` —
//! Thumb for the M profile from the ARMv7-M ARM (DDI 0403E.b) and A32 and
//! Thumb for the A profile from the ARMv7-A ARM (DDI 0406C), x86 from the
//! Intel SDM volume 2's opcode tables, and the 6502's from its datasheet. No assembler runs in `cargo test`, and no emulator of any
//! licence was consulted.

#![cfg(feature = "gdb")]

mod common;

use std::sync::Arc;

use crate::common::host::gdb::packet::{Event, Framer, frame};
use crate::common::host::gdb::stub::Stub;
use crate::common::host::gdb::{DebugTarget, MachineTarget, MemKind, MemRegion, WatchKind};
use crate::common::machine::{BuildOptions, Machine, build, catalog};
use rsemu_core::Captured;
use rsemu_core::clock::GlobalTime;
use rsemu_core::exec::observe::AccessKinds;
use rsemu_core::sched::ThreadingMode;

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
        // The core is on the store, which it has not made: an A64 core is
        // stopped before the access, as its own watchpoint exception is
        // taken.
        assert_eq!(gdb.pc(0), A64_STORE);
        assert_eq!(cores[0].pc(), A64_STORE);
        // It would change nothing, which is why no poll could have seen it.
        assert_eq!(gdb.peek(STORED, 8), [0u8; 8]);
        assert_eq!(gdb.ask("?"), "T05thread:1;watch:1008;");
    }
    // A store that does change something has not changed it at the stop,
    // and has one step later: the client compares the two for itself.
    cores[0].set_x(6, 0x1122_3344_5566_7788);
    assert_eq!(gdb.ask("vCont;s:1"), "T05thread:1;", "the store, once");
    assert_eq!(gdb.pc(0), A64_BRANCH);
    assert_eq!(gdb.ask("m1008,8"), "8877665544332211");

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
        assert_eq!(gdb.pc(0), A64_LOAD, "on the load");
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
    assert_eq!(gdb.pc(0), A64_LOAD);
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1008;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1000;");
    assert_eq!(gdb.pc(0), A64_LOAD);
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
        assert_eq!(gdb.pc(0), A64_STORE);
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
    let (mut machine, cores) = a64(A64_BOARD, "step");
    let mut gdb = a64_session(&mut machine);

    assert_eq!(gdb.ask("Z4,1000,10"), "OK");
    // `movz`, and then the load: a step that comes to a watched access is
    // stopped before it and says so, having executed nothing.
    assert_eq!(gdb.ask("s"), "T05thread:1;", "`movz`");
    assert_eq!(gdb.pc(0), A64_LOAD);
    for round in 0..2 {
        let cycles = cores[0].cycles();
        assert_eq!(gdb.ask("s"), "T05thread:1;awatch:1000;", "round {round}");
        assert_eq!(gdb.pc(0), A64_LOAD);
        assert_eq!(cores[0].cycles(), cycles, "nothing was charged for it");
        // The step from there is that instruction, once, and it is not
        // reported a second time.
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the load");
        assert_eq!(gdb.pc(0), A64_STORE);
        assert!(cores[0].cycles() > cycles);
        assert_eq!(gdb.ask("s"), "T05thread:1;awatch:1008;");
        assert_eq!(gdb.pc(0), A64_STORE);
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the store");
        assert_eq!(gdb.pc(0), A64_BRANCH);
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the branch touches nothing");
        assert_eq!(gdb.pc(0), A64_LOAD);
    }
    assert_eq!(gdb.ask("z4,1000,10"), "OK");

    // A breakpoint and a watchpoint together: each stop is its own.
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.ask("Z0,4,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert_eq!(gdb.cont(), "T05thread:1;");
    assert_eq!(gdb.pc(0), A64_LOAD, "the breakpoint on the load");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.ask("z0,4,4"), "OK");

    // And both on the one instruction. The core arrives on the store and
    // that is the breakpoint; resumed, it is refused the store and that is
    // the watchpoint, from the same place; resumed again, it makes it.
    assert_eq!(gdb.ask("Z0,8,4"), "OK");
    for round in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;", "round {round}");
        assert_eq!(gdb.pc(0), A64_STORE);
        let cycles = cores[0].cycles();
        assert_eq!(gdb.cont(), "T05thread:1;watch:1008;", "round {round}");
        assert_eq!(gdb.pc(0), A64_STORE);
        assert_eq!(cores[0].cycles(), cycles, "nothing ran in between");
    }
    // A step from the watchpoint stop does not report the breakpoint it is
    // standing on either.
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), A64_BRANCH);
}

#[test]
fn an_a64_pair_store_stopped_at_its_second_word_is_one_stop_and_is_made_whole() {
    // Arm ARM C6.2 `STP` (signed offset, 64-bit), which stores two
    // registers as two accesses:
    //
    //   00  d2820005  movz x5, #0x1000
    //   04  a9001ca6  stp  x6, x7, [x5]    ; x6 to 0x1000, x7 to 0x1008
    //   08  17ffffff  b    .-4
    let (mut machine, cores) = a64(A64_BOARD, "stp");
    let mut gdb = Session::new(&mut machine);
    gdb.poke(0, &words(&[0xd282_0005, 0xa900_1ca6, 0x17ff_ffff]));
    cores[0].set_x(6, 0x6666_6666_6666_6666);
    cores[0].set_x(7, 0x7777_7777_7777_7777);

    // A watchpoint on the second word. The core is stopped before that
    // store with the first one made: it happened before the refusal and
    // stands, as it does when a pair store faults at its second register.
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), 0x04, "on the `stp`");
    assert_eq!(gdb.ask("m1000,10"), "66666666666666660000000000000000");
    // Resumed, the instruction is run from its start — the first word is
    // stored again, which a changed register shows — and neither store is
    // reported: the client was told about this instruction once.
    cores[0].set_x(6, 0x1111_1111_1111_1111);
    let cycles = cores[0].cycles();
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), 0x08);
    assert_eq!(gdb.ask("m1000,10"), "11111111111111117777777777777777");
    assert!(cores[0].cycles() > cycles);
    // By `c`, one stop a trip round the loop and not two.
    let mut last = gdb.target.machine().now();
    for round in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:1008;", "round {round}");
        assert_eq!(gdb.pc(0), 0x04);
        let now = gdb.target.machine().now();
        assert!(now > last, "round {round}: each stop is a new trip");
        last = now;
    }
    assert_eq!(gdb.ask("z2,1008,8"), "OK");

    // One watchpoint over both words: refused at the first, with nothing
    // stored, and let through whole.
    gdb.poke(0x1000, &[0; 16]);
    assert_eq!(gdb.ask("Z4,1000,10"), "OK");
    // The core still stands on the `stp` the deleted watchpoint stopped it
    // before, so this one's stop is from the same place.
    assert_eq!(gdb.cont(), "T05thread:1;awatch:1000;");
    assert_eq!(gdb.pc(0), 0x04);
    assert_eq!(gdb.ask("m1000,10"), "00000000000000000000000000000000");
    let mut last = gdb.target.machine().now();
    for round in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;awatch:1000;", "round {round}");
        assert_eq!(gdb.pc(0), 0x04);
        let now = gdb.target.machine().now();
        assert!(now > last, "round {round}: each stop is a new trip");
        last = now;
    }
    assert_eq!(gdb.ask("m1000,10"), "11111111111111117777777777777777");
    assert_eq!(gdb.ask("z4,1000,10"), "OK");

    // A watchpoint on each word: stopped before the first, and the second
    // store — made when the instruction is let through — is the other
    // watchpoint's and a stop of its own, past the `stp`.
    assert_eq!(gdb.ask("Z2,1000,8"), "OK");
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    for round in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:1000;", "round {round}");
        assert_eq!(gdb.pc(0), 0x04);
        assert_eq!(gdb.cont(), "T05thread:1;watch:1008;", "round {round}");
        assert_eq!(gdb.pc(0), 0x08, "past the `stp`");
    }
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
    assert_eq!(gdb.pc(1), 0x104, "the second core is on its load");
    assert_eq!(cores[1].pc(), 0x104);
    // Every core is on the instruction: the machine was walked a tick at a
    // time, so the first has not run on by a quantum.
    assert!(gdb.pc(0) <= A64_BRANCH);
    assert_eq!(gdb.ask("qC"), "QC2", "the stop selects the thread it names");

    // And the first core's own store, with the second still looping: the
    // watchpoint it was stopped for is gone, and it loads without it.
    assert_eq!(gdb.ask("z3,2000,8"), "OK");
    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert_ne!(gdb.pc(1), 0x104, "the second core went on");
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
    // Before the store: the core is on it and the bytes are as they were.
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(physical(&gdb, PHYS + 8, 8), [0u8; 8]);
    assert_eq!(gdb.ask("s"), "T05thread:1;", "the store");
    assert_eq!(gdb.pc(0), A64_COPY_BRANCH);
    // The store went where the tables put that address, and `m` reads it
    // back through them.
    assert_eq!(physical(&gdb, PHYS + 8, 8), value);
    assert_eq!(gdb.ask("m40000008,8"), "8877665544332211");
    assert_eq!(gdb.ask("z2,40000008,8"), "OK");

    // `Z3` and `Z4` the same way.
    assert_eq!(gdb.ask("Z3,40000000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:40000000;");
    assert_eq!(gdb.pc(0), 0, "on the load");
    assert_eq!(gdb.ask("z3,40000000,8"), "OK");
    assert_eq!(gdb.ask("Z4,40000004,8"), "OK");
    // The core stands on the load the read watchpoint stopped it before,
    // and that watchpoint is gone: the load is this one's now, and the
    // store after it.
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40000004;");
    assert_eq!(gdb.pc(0), 0);
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40000008;");
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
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
    // Neither half has been written: the access is refused whole.
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(physical(&gdb, PHYS + 0xffc, 4), [0u8; 4]);
    assert_eq!(physical(&gdb, PHYS_NEXT, 4), [0u8; 4]);
    assert_eq!(gdb.ask("s"), "T05thread:1;", "the store");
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
    // The core still stands on the store it was refused for the watchpoint
    // that has just been deleted, and the one set in its place is owed the
    // same store: no loop is run to get there.
    let cycles = cores[0].cycles();
    assert_eq!(gdb.ask("Z4,40001003,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40001003;");
    assert_eq!(gdb.pc(0), A64_COPY_STORE, "the store, not the load");
    assert_eq!(cores[0].cycles(), cycles);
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
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(physical(&gdb, PHYS + 8, 8), [0u8; 8]);
    // Continued with the watchpoint still in, the store is made — once —
    // and the next stop is the next time round.
    assert_eq!(gdb.cont(), "T05thread:1;watch:40000008;");
    assert_eq!(gdb.pc(0), A64_COPY_STORE);
    assert_eq!(physical(&gdb, PHYS + 8, 8), value);
    assert_eq!(gdb.ask("z2,40000008,8"), "OK");
    gdb.runs_on(4);

    // Set on a tagged address, hit through a pointer with a different tag:
    // the reply carries the tag the client used.
    assert_eq!(gdb.ask("Z3,1200000040000000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1200000040000000;");
    assert_eq!(gdb.pc(0), 0, "on the load");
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
    let (mut machine, cores) = a64(A64_PAIR, "both");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z3,2000,8"), "OK");

    // Both loads come up in the same tick, and each core is stopped before
    // its own. A core stopped that way closes the scheduling round where it
    // stands, so the two are found one resume apart — in the order of the
    // cores' turns, which is the scheduler's and not asserted — and the
    // resume between them moves nothing: the one already reported is let
    // through only when the machine really runs.
    let first = gdb.cont();
    let here = place(&gdb);
    assert_eq!(here.1, [A64_LOAD, 0x104], "both cores are on their loads");
    let cycles = [cores[0].cycles(), cores[1].cycles()];
    let second = gdb.cont();
    assert_eq!(place(&gdb), here, "the second stop is the same instant");
    assert_eq!([cores[0].cycles(), cores[1].cycles()], cycles);
    let mut replies = [first, second.clone()];
    replies.sort();
    assert_eq!(
        replies,
        ["T05thread:1;rwatch:1000;", "T05thread:2;rwatch:2000;"]
    );
    assert_eq!(gdb.ask("?"), second);

    // Nothing is left over: the next resume runs, both loads are made, and
    // the stop after it is a new access. The second core's loop is the
    // shorter.
    assert_eq!(gdb.cont(), "T05thread:2;rwatch:2000;");
    assert!(place(&gdb).0 > here.0, "the machine ran");
    assert_eq!(gdb.pc(1), 0x104);
    assert!(cores[0].cycles() > cycles[0] && cores[1].cycles() > cycles[1]);
}

#[test]
fn a_step_that_another_core_is_stopped_in_reports_that_stop_and_then_happens() {
    let (mut machine, cores) = a64(A64_PAIR, "step-both");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z3,2000,8"), "OK");

    // Thread 2 is stepped onto its load and is stopped before it.
    assert_eq!(gdb.ask("Hg2"), "OK");
    assert_eq!(gdb.ask("s"), "T05thread:2;", "`movz`");
    let mut replies = Vec::new();
    let here = place(&gdb);
    assert_eq!(here.1, [A64_LOAD, 0x104]);
    // The two steps after that are the two cores being refused their
    // loads, whichever has its turn first: a step that finds another core
    // stopped before an access, and has not itself finished, is answered
    // with that stop. Neither moves anything.
    for _ in 0..2 {
        replies.push(gdb.ask("vCont;s:2"));
        assert_eq!(place(&gdb), here, "nothing was stepped");
    }
    replies.sort();
    assert_eq!(
        replies,
        ["T05thread:1;rwatch:1000;", "T05thread:2;rwatch:2000;"]
    );
    // Now the step happens: thread 2's load, once, and not reported again.
    let cycles = cores[1].cycles();
    assert_eq!(gdb.ask("vCont;s:2"), "T05thread:2;");
    assert_eq!(gdb.pc(1), 0x108, "the second core's branch");
    assert!(cores[1].cycles() > cycles);
    // Thread 1 was let through with it: every thread runs in a step.
    assert_eq!(gdb.pc(0), A64_STORE);
}

#[test]
fn a_watchpoint_removed_while_its_core_is_stopped_before_it_is_not_reported() {
    for kind in ["z3", "z4"] {
        let (mut machine, _cores) = a64(A64_PAIR, kind);
        let mut gdb = a64_pair_session(&mut machine);
        // Thread 1's load is watched whichever kind is under test, and
        // thread 2's by the kind that is. (`z2` has a test of its own with
        // a store behind it, and a stop that is really queued: the x86
        // string move below.)
        assert_eq!(gdb.ask("Z3,1000,8"), "OK");
        let watch = format!("{},2000,8", &kind[1..]);
        assert_eq!(gdb.ask(&format!("Z{watch}")), "OK");

        // Whichever core is stopped first, thread 2's watchpoint goes
        // before the next resume: with its stop told, or with the core
        // about to be refused its load.
        let first = gdb.cont();
        let here = place(&gdb);
        assert_eq!(gdb.ask(&format!("z{watch}")), "OK");
        if first == "T05thread:1;rwatch:1000;" {
            // Thread 2 loads unwatched, and the next stop is thread 1's
            // next load, three instructions on.
            assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;", "{kind}");
            assert!(place(&gdb).0 > here.0, "{kind}: the machine ran");
        } else {
            // Thread 2 was told, and is not passed through an instruction
            // on behalf of a watchpoint that no longer exists: it just
            // runs. Thread 1 is refused its load as that happens.
            let name = if kind == "z3" { "rwatch" } else { "awatch" };
            assert_eq!(first, format!("T05thread:2;{name}:2000;"));
            assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;", "{kind}");
            assert_eq!(place(&gdb), here, "{kind}");
            assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;", "{kind}");
            assert!(place(&gdb).0 > here.0, "{kind}: the machine ran");
        }
        assert_ne!(gdb.pc(1), 0x104, "{kind}: thread 2 went on unwatched");
        assert_eq!(gdb.ask("z3,1000,8"), "OK");
        gdb.runs_on(4);
    }
}

#[test]
fn a_stop_before_an_access_survives_its_watchpoint_being_taken_out_and_put_back() {
    // What a client does around every stop: remove everything it inserted,
    // look around, and insert it again before resuming.
    let (mut machine, cores) = a64(A64_PAIR, "reinsert");
    let mut gdb = a64_pair_session(&mut machine);
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.ask("Z4,2000,8"), "OK");
    let around = |gdb: &mut Session<'_>| {
        assert_eq!(gdb.ask("z3,1000,8"), "OK");
        assert_eq!(gdb.ask("z4,2000,8"), "OK");
        assert_eq!(gdb.ask("m2000,8"), "0000000000000000");
        assert_eq!(gdb.ask("Z3,1000,8"), "OK");
        assert_eq!(gdb.ask("Z4,2000,8"), "OK");
    };

    let first = gdb.cont();
    let here = place(&gdb);
    around(&mut gdb);
    let second = gdb.cont();
    assert_eq!(place(&gdb), here, "the other core's stop, not a new one");
    let mut replies = [first, second];
    replies.sort();
    assert_eq!(
        replies,
        ["T05thread:1;rwatch:1000;", "T05thread:2;awatch:2000;"]
    );
    // Both cores were told, both watchpoints went and came back, and both
    // cores are let through the one instruction each was stopped on: the
    // loads are made once and are not reported again.
    around(&mut gdb);
    let cycles = [cores[0].cycles(), cores[1].cycles()];
    assert_eq!(gdb.cont(), "T05thread:2;awatch:2000;");
    assert!(place(&gdb).0 > here.0, "the machine ran");
    assert_eq!(place(&gdb).1[1], 0x104, "round its loop to the load again");
    assert!(cores[0].cycles() > cycles[0]);

    // And once the client has gone, nothing is owed to anybody and nothing
    // is refused.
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
    assert_eq!(
        here.1,
        [A64_LOAD, 0x108],
        "one on its load, one past its own"
    );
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
// Two conventions
// ---------------------------------------------------------------------------

/// What `Device::access_refuse_kinds` answers for each device that reports
/// accesses at all.
fn refusable(machine: &Machine) -> Vec<AccessKinds> {
    machine
        .devices()
        .iter()
        .filter(|entry| !entry.device().access_watch_kinds().is_empty())
        .map(|entry| entry.device().access_refuse_kinds())
        .collect()
}

#[test]
fn which_cores_can_be_stopped_before_an_access_is_asked_of_each() {
    // What the tests in this file rest on: the three Arm cores say they can
    // refuse an access and are stopped before it, and the x86 core says it
    // cannot and is stopped after.
    let (a64_machine, _) = a64(A64_BOARD, "refuse");
    assert_eq!(refusable(&a64_machine), [AccessKinds::ALL]);
    for part in ["cortex-m0", "cortex-m4", "cortex-m33"] {
        let (m, _) = arm_m(&format!("part = \"{part}\""), "", "refuse");
        assert_eq!(refusable(&m), [AccessKinds::ALL], "{part}");
    }
    for part in ARM_PARTS {
        let (a, _) = arm_a(part, "refuse");
        assert_eq!(refusable(&a), [AccessKinds::ALL], "{part}");
    }
    assert_eq!(refusable(&x86("refuse")), [AccessKinds::NONE]);
}

/// An A64 core and an x86 core on one bus.
const MIXED_BOARD: &str = r#"
machine "gdb-watch-mixed" {
  osc cpu = 100000000 Hz
  space mem { width = 64, unassigned = read-as-ones }
  object cpu0 "cpu.arm.a64" {
    clock  = cpu
    space  = mem
    cpu    = "cortex-a53"
    reset  = 0x00000000
  }
  object cpu1 "cpu.x86" {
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

/// Where the x86 core of [`MIXED_BOARD`] and of [`X86_PAIR`] runs its loop.
const X86_SHARED: u64 = 0x3000;
/// At its reset vector: `jmp far 0000:3000`.
const X86_SHARED_RESET: [u8; 5] = [0xea, 0x00, 0x30, 0x00, 0x00];
/// [`X86_LOOP`] on the words [`A64_LOOP`] uses:
///
/// ```text
///   3000  a1 00 10   mov ax, [0x1000]
///   3003  a3 08 10   mov [0x1008], ax
///   3006  eb f8      jmp 0x3000
/// ```
const X86_SHARED_LOOP: [u8; 8] = [0xa1, 0x00, 0x10, 0xa3, 0x08, 0x10, 0xeb, 0xf8];

#[test]
fn a_bus_with_both_kinds_of_core_stops_each_by_its_own_convention() {
    let (mut machine, cores) = a64(MIXED_BOARD, "mixed");
    assert_eq!(
        refusable(&machine),
        [AccessKinds::ALL, AccessKinds::NONE],
        "the A64 core can be stopped before an access and the x86 core cannot"
    );
    let mut gdb = Session::new(&mut machine);
    assert_eq!(gdb.target.cpu_count(), 2);
    gdb.poke(0xffff_fff0, &X86_SHARED_RESET);
    gdb.poke(X86_SHARED, &X86_SHARED_LOOP);
    // `b .` for the A64 core while the x86 core leaves its reset vector.
    gdb.poke(0, &words(&[0x1400_0000]));
    assert_eq!(gdb.ask("Hg2"), "OK");
    for _ in 0..8 {
        if gdb.pc(1) == X86_SHARED {
            break;
        }
        assert_eq!(gdb.ask("s"), "T05thread:2;");
    }
    assert_eq!(gdb.pc(1), X86_SHARED);
    gdb.poke(0, &words(&A64_LOOP));
    cores[0].set_pc(0);
    assert_eq!(gdb.ask("Hg1"), "OK");

    // One watchpoint, on the word both cores store to. It is the memory's:
    // set once, armed on both, each core's hit reported the way that core
    // stops — the A64 core on its store, which it has not made, and the x86
    // core past its store, which it has. (An instruction of the x86 core's
    // takes several times the ticks one of the other's does, so its stops
    // are the fewer.)
    assert_eq!(gdb.ask("Z2,1008,2"), "OK");
    let (mut before, mut after) = (0, 0);
    for _ in 0..60 {
        match gdb.cont().as_str() {
            "T05thread:1;watch:1008;" => {
                assert_eq!(gdb.pc(0), A64_STORE, "on the store");
                before += 1;
            }
            "T05thread:2;watch:1008;" => {
                assert_eq!(gdb.pc(1), X86_SHARED + 6, "past the store");
                after += 1;
            }
            other => panic!("{other}"),
        }
        // What a client does around a stop.
        assert_eq!(gdb.ask("z2,1008,2"), "OK");
        assert_eq!(gdb.ask("Z2,1008,2"), "OK");
    }
    assert!(before >= 20 && after >= 3, "{before} before, {after} after");

    // A read watchpoint the same, by single steps of the A64 core: its own
    // load is reported before it is made and then stepped, once; the x86
    // core's, made while the other was being stepped, is told at the resume
    // after with that core past it.
    assert_eq!(gdb.ask("z2,1008,2"), "OK");
    assert_eq!(gdb.ask("Z3,1000,2"), "OK");
    let (mut before, mut after) = (0, 0);
    for _ in 0..160 {
        let cycles = cores[0].cycles();
        match gdb.ask("vCont;s:1").as_str() {
            "T05thread:1;" => assert!(cores[0].cycles() > cycles, "a step is a step"),
            "T05thread:1;rwatch:1000;" => {
                assert_eq!(gdb.pc(0), A64_LOAD, "on the load");
                assert_eq!(cores[0].cycles(), cycles);
                before += 1;
            }
            "T05thread:2;rwatch:1000;" => {
                assert_eq!(gdb.pc(1), X86_SHARED + 3, "past the load");
                after += 1;
            }
            other => panic!("{other}"),
        }
    }
    assert!(before >= 20 && after >= 2, "{before} before, {after} after");
}

/// Two x86 cores on one bus: the convention that stops after the access,
/// twice over.
const X86_PAIR: &str = r#"
machine "gdb-watch-x86-pair" {
  osc cpu = 100000000 Hz
  space mem { width = 64, unassigned = read-as-ones }
  object cpu0 "cpu.x86" {
    clock   = cpu
    space   = mem
    variant = "x86-64"
  }
  object cpu1 "cpu.x86" {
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

#[test]
fn two_cores_that_stop_after_an_access_in_one_tick_are_both_queued() {
    // What the A64 pair above asserted while an A64 core was stopped after
    // its access, kept on the cores that still are: both make the access in
    // one tick, both stops are queued, and they are told a resume apart
    // with nothing run in between — thread order, the stepped thread first.
    let options = catalog::build_options().expect("the catalog agrees with itself");
    let registry = catalog::registry().expect("a registry");
    for stepped in [false, true] {
        let mut machine = build("gdb-watch-x86.pair", X86_PAIR, &registry, &options)
            .unwrap_or_else(|e| panic!("the x86 pair does not realize: {e}"));
        let mut gdb = Session::new(&mut machine);
        assert_eq!(gdb.target.cpu_count(), 2);
        gdb.poke(0xffff_fff0, &X86_SHARED_RESET);
        gdb.poke(X86_SHARED, &X86_SHARED_LOOP);
        // Both cores run the same code from the same reset, in step.
        for _ in 0..8 {
            if gdb.pc(0) == X86_SHARED {
                break;
            }
            assert_eq!(gdb.ask("s"), "T05thread:1;");
        }
        assert_eq!(place(&gdb).1, [X86_SHARED, X86_SHARED]);

        assert_eq!(gdb.ask("Z3,1000,2"), "OK");
        let (first, second) = if stepped {
            assert_eq!(gdb.ask("Hg2"), "OK");
            (gdb.ask("vCont;s:2"), gdb.ask("vCont;s:2"))
        } else {
            (gdb.cont(), gdb.cont())
        };
        let here = place(&gdb);
        assert_eq!(
            here.1,
            [X86_SHARED + 3, X86_SHARED + 3],
            "both past the load"
        );
        if stepped {
            assert_eq!(first, "T05thread:2;rwatch:1000;", "its own thread first");
            assert_eq!(second, "T05thread:1;rwatch:1000;");
        } else {
            assert_eq!(first, "T05thread:1;rwatch:1000;");
            assert_eq!(second, "T05thread:2;rwatch:1000;");
        }
        // Nothing is left over, and nothing is passed through: the next
        // resume runs to the next load.
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
        assert!(place(&gdb).0 > here.0, "the machine ran");
    }
}

#[test]
fn a_core_moved_off_the_instruction_it_was_stopped_before_is_not_let_through_another() {
    let (mut machine, cores) = a64(A64_BOARD, "moved");
    let mut gdb = a64_session(&mut machine);
    let pc = gdb.target.arch(0).expect("an arch").pc;
    let set_pc = |gdb: &mut Session<'_>, to: u64| {
        let value: String = to
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(gdb.ask(&format!("P{pc:x}={value}")), "OK");
    };

    assert_eq!(gdb.ask("Z2,1008,8"), "OK");
    assert_eq!(gdb.ask("Z3,1000,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    assert_eq!(gdb.pc(0), A64_LOAD);
    // The client moves the core onto the store instead. The instruction it
    // was told about is not going to run, and the one it stands on now is
    // owed its own stop: nothing is passed.
    set_pc(&mut gdb, A64_STORE);
    assert_eq!(gdb.cont(), "T05thread:1;watch:1008;");
    assert_eq!(gdb.pc(0), A64_STORE);
    // Moved back onto the load, a step is refused it again and the next
    // makes it.
    set_pc(&mut gdb, A64_LOAD);
    assert_eq!(gdb.ask("s"), "T05thread:1;rwatch:1000;");
    assert_eq!(gdb.pc(0), A64_LOAD);
    // Writing registers and memory at a stop — the same program counter, a
    // word nobody watches — reloads the core and loses nothing: the load is
    // made once and not reported again.
    set_pc(&mut gdb, A64_LOAD);
    assert_eq!(gdb.ask("M3000,2:beef"), "OK");
    let cycles = cores[0].cycles();
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), A64_STORE);
    assert!(cores[0].cycles() > cycles);
    // Stepped onto the store, with the store's watchpoint deleted while the
    // core stands refused: it runs, unreported.
    assert_eq!(gdb.ask("s"), "T05thread:1;watch:1008;");
    assert_eq!(gdb.ask("z2,1008,8"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:1000;");
    assert_eq!(gdb.pc(0), A64_LOAD);
    // A client that goes away leaves nothing refusing and nothing passed.
    gdb.target.client_gone();
    free_run(&mut gdb.target, 2);
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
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
// The M profile
// ---------------------------------------------------------------------------

/// A Cortex-M with RAM at zero — the vector table and the code, writable
/// from the debugger — and RAM at `0x20000000`, the bit-band region.
/// `PART` and `EXTRA` are the test's to fill in, and `SPACE` is the bus's
/// properties.
const M_BOARD: &str = r#"
machine "gdb-watch-m" {
  osc hclk = 168000000 Hz
  space mem { SPACE }
  object cpu "cpu.arm.v7m" {
    clock  = hclk
    space  = mem
    PART
  }
  object code "ram" { size = 64K }
  object sram "ram" { size = 64K }
  map mem 0x00000000 size 64K = code
  map mem 0x20000000 size 64K = sram
  EXTRA
}
"#;

/// Where the M-profile programs are, where their one handler is, the stack
/// they start with, and the data they work on.
const M_CODE: u64 = 0x1000;
const M_HANDLER: u64 = 0x2000;
const M_STACK: u32 = 0x2000_0100;
const M_DATA: u32 = 0x2000_0000;

/// Build an M-profile board, keeping the core.
fn arm_m(part: &str, extra: &str, tag: &str) -> (Machine, Arc<rsemu_cpu_arm::v7m::ArmV7m>) {
    arm_m_under(ThreadingMode::Deterministic, part, extra, tag)
}

/// [`arm_m`], on a scheduler in `mode`.
fn arm_m_under(
    mode: ThreadingMode,
    part: &str,
    extra: &str,
    tag: &str,
) -> (Machine, Arc<rsemu_cpu_arm::v7m::ArmV7m>) {
    arm_m_board(mode, "width = 32", part, extra, tag)
}

/// [`arm_m_under`], on a bus with the properties `space`.
fn arm_m_board(
    mode: ThreadingMode,
    space: &str,
    part: &str,
    extra: &str,
    tag: &str,
) -> (Machine, Arc<rsemu_cpu_arm::v7m::ArmV7m>) {
    use rsemu_cpu_arm::v7m::ArmV7m;

    let cores: Arc<Captured<ArmV7m>> = Arc::new(Captured::new());
    let kept = Arc::clone(&cores);
    let mut bindings = catalog::bindings().expect("this build's bindings");
    bindings.replace("cpu.arm.v7m", move |props| {
        let cpu = Arc::new(ArmV7m::from_props(props)?);
        kept.push(&cpu);
        Ok(cpu)
    });
    let mut options = BuildOptions::new()
        .with_classes(catalog::classes())
        .with_bindings(bindings);
    options.realize.scheduler.mode = mode;
    options.realize.scheduler.workers = 2;
    let registry = catalog::registry().expect("a registry");
    let source = M_BOARD
        .replace("SPACE", space)
        .replace("PART", part)
        .replace("EXTRA", extra);
    let machine = build(&format!("gdb-watch-m.{tag}"), &source, &registry, &options)
        .unwrap_or_else(|e| panic!("the M-profile fixture does not realize: {e}"));
    let cpu = cores.last().expect("the binding captured the core");
    (machine, cpu)
}

fn halfwords(code: &[u16]) -> Vec<u8> {
    code.iter().flat_map(|half| half.to_le_bytes()).collect()
}

/// An M-profile core that has taken its reset and stands on `code` at
/// [`M_CODE`], with `bx lr` at [`M_HANDLER`] and `vectors` — exception
/// number and handler — in the table beside the two reset reads.
///
/// Booted through the vector table, as the silicon does it (DDI 0403E.b
/// B1.5.5) and as `tests/gdb_v7m.rs` says why: a freshly built machine has a
/// reset pending, and it overwrites `sp` and `pc`.
fn m_session<'m>(machine: &'m mut Machine, code: &[u16], vectors: &[usize]) -> Session<'m> {
    let mut gdb = Session::new(machine);
    gdb.poke(0, &M_STACK.to_le_bytes());
    gdb.poke(4, &(M_CODE as u32 | 1).to_le_bytes());
    for vector in vectors {
        gdb.poke(*vector as u64 * 4, &(M_HANDLER as u32 | 1).to_le_bytes());
    }
    gdb.poke(M_CODE, &halfwords(code));
    // `bx lr` (A7.7.20): an exception return when `lr` is `EXC_RETURN`.
    gdb.poke(M_HANDLER, &halfwords(&[0x4770]));
    for _ in 0..4 {
        if gdb.pc(0) == M_CODE {
            return gdb;
        }
        assert_eq!(gdb.ask("s"), "T05thread:1;");
    }
    panic!("the core never reached its code; it is at {:#x}", gdb.pc(0));
}

/// The M-profile twin of [`A64_LOOP`]: a load of the word at `r0` and a store
/// of it four bytes on, for ever (DDI 0403E.b A7.7.43 `LDR`, A7.7.161 `STR`,
/// A7.7.12 `B`, encodings T1, T1 and T2).
///
/// ```text
///   1000  6801  ldr r1, [r0]
///   1002  6041  str r1, [r0, #4]
///   1004  e7fc  b   0x1000
/// ```
const M_LOOP: [u16; 3] = [0x6801, 0x6041, 0xe7fc];

#[test]
fn a_cortex_m_core_serves_write_read_and_access_watchpoints() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "kinds");
    assert_eq!(observable(&machine), vec![AccessKinds::ALL]);
    let mut gdb = m_session(&mut machine, &M_LOOP, &[]);
    core.set_reg(0, M_DATA);

    // `Z2`: the store writes the zero that is already there, and stops.
    assert_eq!(gdb.ask("Z2,20000004,4"), "OK");
    for round in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;", "round {round}");
        // The program counter is the instruction's address — the store has
        // not been made — with no Thumb bit in it: the bit is `xPSR.T` and
        // not part of `pc`.
        assert_eq!(gdb.pc(0), M_CODE + 2, "on the store");
        assert_eq!(u64::from(core.pc()), M_CODE + 2);
        assert_eq!(gdb.peek(0x2000_0004, 4), [0u8; 4]);
        assert_eq!(gdb.ask("?"), "T05thread:1;watch:20000004;");
    }
    assert_eq!(gdb.ask("z2,20000004,4"), "OK");
    gdb.runs_on(8);

    // `Z3`: the load, and only the load.
    assert_eq!(gdb.ask("Z3,20000000,4"), "OK");
    assert_eq!(gdb.ask("Z3,20000004,4"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:20000000;");
        assert_eq!(gdb.pc(0), M_CODE, "on the load");
    }
    assert_eq!(gdb.ask("z3,20000000,4"), "OK");
    assert_eq!(gdb.ask("z3,20000004,4"), "OK");
    // And a write watchpoint on the word it only loads is not hit.
    assert_eq!(gdb.ask("Z2,20000000,4"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z2,20000000,4"), "OK");

    // `Z4` over both words: the load and the store, turn about.
    assert_eq!(gdb.ask("Z4,20000000,8"), "OK");
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push((gdb.cont(), gdb.pc(0)));
    }
    assert_ne!(seen[0], seen[1]);
    assert_eq!(seen[..2], seen[2..]);
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen,
        vec![
            (String::from("T05thread:1;awatch:20000000;"), M_CODE),
            (String::from("T05thread:1;awatch:20000004;"), M_CODE + 2),
        ]
    );
    assert_eq!(gdb.ask("z4,20000000,8"), "OK");

    // One byte of the stored word is told as the byte that was asked about.
    assert_eq!(gdb.ask("Z2,20000006,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000006;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert_eq!(gdb.ask("z2,20000006,1"), "OK");

    // By single steps, which is what a client does from a watchpoint its
    // architecture reports before the access: a step that comes to a
    // watched access is stopped before it and says so, the step after is
    // that instruction and says nothing, and nor does the branch. The core
    // begins on the store the watchpoint just deleted stopped it before,
    // which is this watchpoint's now.
    assert_eq!(gdb.ask("Z4,20000000,8"), "OK");
    for _ in 0..2 {
        let cycles = core.cycles();
        assert_eq!(gdb.ask("s"), "T05thread:1;awatch:20000004;");
        assert_eq!(gdb.pc(0), M_CODE + 2);
        assert_eq!(core.cycles(), cycles, "nothing was executed");
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the store");
        assert_eq!(gdb.pc(0), M_CODE + 4);
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the branch");
        assert_eq!(gdb.pc(0), M_CODE);
        assert_eq!(gdb.ask("s"), "T05thread:1;awatch:20000000;");
        assert_eq!(gdb.pc(0), M_CODE);
        assert_eq!(gdb.ask("s"), "T05thread:1;", "the load");
        assert_eq!(gdb.pc(0), M_CODE + 2);
    }
    assert_eq!(gdb.ask("z4,20000000,8"), "OK");
    // A breakpoint and a watchpoint on the one instruction, which the core
    // is standing on: an address with no Thumb bit, and each stop its own.
    // The watchpoint first, because the core is already there; then, each
    // time round, the breakpoint on arriving and the watchpoint on going on.
    assert_eq!(gdb.ask("Z2,20000004,4"), "OK");
    assert_eq!(gdb.ask("Z1,1002,2"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;");
        assert_eq!(gdb.pc(0), M_CODE + 2, "the breakpoint on the store");
        assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;");
        assert_eq!(gdb.pc(0), M_CODE + 2);
    }
    assert_eq!(gdb.ask("z1,1002,2"), "OK");
    assert_eq!(gdb.ask("z2,20000004,4"), "OK");

    // The byte after the stored word is nobody's, and with everything
    // removed nothing is attached.
    assert_eq!(gdb.ask("Z4,20000008,4"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z4,20000008,4"), "OK");
    gdb.runs_on(8);
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
}

#[test]
fn an_armv6m_and_an_armv8m_part_are_observed_as_a_cortex_m4_is() {
    // One class, three architectures: the watch is the M-profile core's,
    // whichever part it is built as. Neither of these has bit-banding.
    for part in ["cortex-m0", "cortex-m33"] {
        let (mut machine, _core) = arm_m(&format!("part = \"{part}\""), "", part);
        assert_eq!(observable(&machine), vec![AccessKinds::ALL], "{part}");
        let mut gdb = m_session(&mut machine, &M_LOOP, &[]);
        assert_eq!(gdb.ask(&format!("P0={:08x}", M_DATA.swap_bytes())), "OK");

        assert_eq!(gdb.ask("Z2,20000004,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE + 2, "{part}: on the store");
        assert_eq!(gdb.ask("z2,20000004,4"), "OK");
        assert_eq!(gdb.ask("Z3,20000000,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:20000000;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE, "{part}: on the load");
        assert_eq!(gdb.ask("z3,20000000,4"), "OK");
        // The load the core stands on is this watchpoint's too, and then
        // the store.
        assert_eq!(gdb.ask("Z4,20000002,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;awatch:20000002;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE, "{part}");
        assert_eq!(gdb.cont(), "T05thread:1;awatch:20000004;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE + 2, "{part}");
        assert_eq!(gdb.ask("z4,20000002,4"), "OK");
        gdb.runs_on(4);
    }
}

#[test]
fn a_step_after_a_free_run_is_one_instruction() {
    // Under both schedulers: what a free run leaves deferred is the
    // scheduler's, and `parallel` runs the same rounds on other threads.
    for mode in [ThreadingMode::Deterministic, ThreadingMode::Parallel] {
        let (mut machine, core) = arm_m_under(mode, r#"part = "cortex-m4""#, "", "step-after-run");
        assert_eq!(machine.threading_mode(), mode);
        let mut gdb = m_session(&mut machine, &M_LOOP, &[]);
        core.set_reg(0, M_DATA);
        let next = |pc: u64| if pc == M_CODE + 4 { M_CODE } else { pc + 2 };

        // Stepping takes the session off the scheduler's quantum grid by a
        // few cycles, and a free slice ends ten milliseconds on from
        // wherever it began: inside a round, which the machine does not
        // start. Unsettled, the core stood that far behind virtual time
        // when the run was interrupted and the step after it — one tick —
        // ran it all: several instructions, by however long had been
        // stepped.
        let mut deferred = false;
        for stepped in [5, 40] {
            for _ in 0..stepped {
                assert_eq!(gdb.ask("s"), "T05thread:1;");
            }
            // The run, a slice at a time, and then Ctrl-C: the machine is
            // behind its clock until the interrupt is answered and level
            // with it after.
            assert!(Session::payload(&gdb.tell("c")).is_none());
            assert!(gdb.run(2).is_none());
            deferred |= gdb.target.machine().deferred() != GlobalTime::ZERO;
            let mut out = Vec::new();
            gdb.stub
                .on_event(Event::Interrupt, &mut gdb.target, &mut out);
            assert_eq!(gdb.run(1).as_deref(), Some("T02thread:1;"));
            assert_eq!(gdb.target.machine().deferred(), GlobalTime::ZERO);
            for _ in 0..7 {
                let (pc, cycles) = (gdb.pc(0), core.cycles());
                assert_eq!(gdb.ask("s"), "T05thread:1;");
                assert_eq!(
                    gdb.pc(0),
                    next(pc),
                    "{mode}: after {stepped} steps and a run"
                );
                assert!(core.cycles() - cycles <= 3, "one instruction's cycles");
            }
        }
        assert!(deferred, "{mode}: no slice ended inside a round");
        // The same with a watchpoint armed for the run, which is the run
        // that returns on the instruction: the step after its stop is the
        // store.
        assert_eq!(gdb.ask("Z2,20000004,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;");
        assert_eq!(gdb.pc(0), M_CODE + 2, "{mode}");
        assert_eq!(gdb.ask("z2,20000004,4"), "OK");
        for _ in 0..7 {
            let (pc, cycles) = (gdb.pc(0), core.cycles());
            assert_eq!(gdb.ask("s"), "T05thread:1;");
            assert_eq!(gdb.pc(0), next(pc), "{mode}");
            assert!(core.cycles() - cycles <= 3, "{mode}: one instruction");
        }
    }
}

/// Leave `gdb`'s machine behind its clock, as a free slice that ends inside
/// a scheduling round does, and say by how much.
fn run_past_a_round(gdb: &mut Session<'_>) -> GlobalTime {
    let machine = gdb.target.machine_mut();
    // Not a whole number of anything the scheduler counts in.
    let deadline = machine
        .now()
        .saturating_add(GlobalTime::from_nanos(10_012_345));
    machine.run_until(deadline).expect("the machine runs");
    let deferred = machine.deferred();
    assert_ne!(
        deferred,
        GlobalTime::ZERO,
        "the deadline fell on a boundary"
    );
    deferred
}

#[test]
fn a_watched_access_met_while_settling_is_what_the_client_is_told() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "settle-stop");
    let mut gdb = m_session(&mut machine, &M_LOOP, &[]);
    core.set_reg(0, M_DATA);
    let next = |pc: u64| if pc == M_CODE + 4 { M_CODE } else { pc + 2 };

    // Ctrl-C on a run whose deferred instructions store to a watched word.
    // Settling stops on the first of them, so the interrupt is answered
    // with the watchpoint: one stop reply, the core on the instruction,
    // and the rest still deferred.
    let owed = run_past_a_round(&mut gdb);
    assert_eq!(gdb.ask("Z2,20000004,4"), "OK");
    assert!(Session::payload(&gdb.tell("c")).is_none());
    let mut out = Vec::new();
    gdb.stub
        .on_event(Event::Interrupt, &mut gdb.target, &mut out);
    let cycles = core.cycles();
    assert_eq!(gdb.run(1).as_deref(), Some("T05thread:1;watch:20000004;"));
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert!(
        core.cycles() - cycles <= 6,
        "the first store, and no further"
    );
    let left = gdb.target.machine().deferred();
    assert!(
        left != GlobalTime::ZERO && left < owed,
        "{left:?} of {owed:?}"
    );
    // The interrupt was spent on that stop: nothing is owed to the next
    // resume but what the guest does.
    //
    // A step from there carries on settling and is stopped the same way,
    // by the next store and not after one instruction.
    assert_eq!(gdb.ask("s"), "T05thread:1;watch:20000004;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert!(gdb.target.machine().deferred() < left);
    // So is a continue, which with a watchpoint only is a free run.
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000004;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    // With the watchpoint gone the step settles what is left and then
    // steps; after it the machine is level and a step is an instruction.
    assert_eq!(gdb.ask("z2,20000004,4"), "OK");
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.target.machine().deferred(), GlobalTime::ZERO);
    for _ in 0..7 {
        let (pc, cycles) = (gdb.pc(0), core.cycles());
        assert_eq!(gdb.ask("s"), "T05thread:1;");
        assert_eq!(gdb.pc(0), next(pc));
        assert!(core.cycles() - cycles <= 3, "one instruction's cycles");
    }

    // A machine somebody else ran — the monitor's `run`, a front end
    // between two turns — is settled by the step itself.
    let owed = run_past_a_round(&mut gdb);
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.target.machine().deferred(), GlobalTime::ZERO);
    assert!(owed > GlobalTime::ZERO);
    let (pc, cycles) = (gdb.pc(0), core.cycles());
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), next(pc));
    assert!(core.cycles() - cycles <= 3);
    // And by a walk a tick at a time, which a breakpoint makes of a
    // continue: it starts from a machine that is level, so each of its
    // ticks is an instruction at most and the breakpoint is not stepped
    // over.
    run_past_a_round(&mut gdb);
    assert_eq!(gdb.ask("Z1,1002,2"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert_eq!(gdb.target.machine().deferred(), GlobalTime::ZERO);
}

#[test]
fn a_cortex_m_watchpoint_is_hit_by_one_word_of_a_push_and_of_a_store_multiple() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "multi");
    // DDI 0403E.b A7.7.101 `PUSH`, A7.7.99 `POP`, A7.7.159 `STM` and A7.7.174
    // `SUB` (immediate, T2):
    //
    //   1000  b406  push  {r1, r2}        ; r1 to 0x200000f8, r2 to 0x200000fc
    //   1002  bc06  pop   {r1, r2}
    //   1004  c006  stmia r0!, {r1, r2}   ; r1 to 0x20000010, r2 to 0x20000014
    //   1006  3808  subs  r0, #8
    //   1008  e7fa  b     0x1000
    let mut gdb = m_session(&mut machine, &[0xb406, 0xbc06, 0xc006, 0x3808, 0xe7fa], &[]);
    core.set_reg(0, M_DATA + 0x10);
    core.set_reg(1, 0x1111_1111);
    core.set_reg(2, 0x2222_2222);
    assert_eq!(core.reg(13), M_STACK);

    // The second word a `PUSH` writes, and not the first.
    assert_eq!(gdb.ask("Z2,200000fc,4"), "OK");
    assert_eq!(gdb.ask("m200000f8,8"), "0000000000000000");
    for round in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000fc;");
        // The core is on the `PUSH`, refused its second word. The first is
        // on the stack — it was stored before the refusal, and stands, as
        // it does when a multiple store faults part way — and the stack
        // pointer has not moved.
        assert_eq!(gdb.pc(0), M_CODE, "round {round}");
        assert_eq!(core.reg(13), M_STACK);
        assert_eq!(
            gdb.ask("m200000f8,8"),
            if round == 0 {
                "1111111100000000"
            } else {
                "1111111122222222"
            }
        );
        // Stepped, the whole instruction is made — the first word again —
        // and it is one step, reported once.
        if round == 0 {
            assert_eq!(gdb.ask("s"), "T05thread:1;");
            assert_eq!(gdb.pc(0), M_CODE + 2);
            assert_eq!(core.reg(13), M_STACK - 8);
            assert_eq!(gdb.ask("m200000f8,8"), "1111111122222222");
        }
    }
    assert_eq!(gdb.ask("z2,200000fc,4"), "OK");
    // The first word the `POP` reads.
    assert_eq!(gdb.ask("Z3,200000f8,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:200000f8;");
    assert_eq!(gdb.pc(0), M_CODE + 2, "on the `POP`");
    assert_eq!(core.reg(13), M_STACK - 8);
    assert_eq!(gdb.ask("z3,200000f8,4"), "OK");
    // The second word of the `STM`: the first is stored and the base
    // register is not written back.
    gdb.poke(0x2000_0010, &[0; 8]);
    assert_eq!(gdb.ask("Z2,20000014,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000014;");
    assert_eq!(gdb.pc(0), M_CODE + 4, "on the `STM`");
    assert_eq!(core.reg(0), M_DATA + 0x10);
    assert_eq!(gdb.ask("m20000010,8"), "1111111100000000");
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), M_CODE + 6);
    assert_eq!(core.reg(0), M_DATA + 0x18);
    assert_eq!(gdb.ask("m20000010,8"), "1111111122222222");
    assert_eq!(gdb.ask("z2,20000014,4"), "OK");
    // And then one byte of it.
    assert_eq!(gdb.ask("Z2,20000016,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000016;");
    assert_eq!(gdb.pc(0), M_CODE + 4);
    assert_eq!(gdb.ask("z2,20000016,1"), "OK");
    // The words either side of each are not written.
    assert_eq!(gdb.ask("Z4,200000f0,8"), "OK");
    assert_eq!(gdb.ask("Z4,2000000c,4"), "OK");
    assert_eq!(gdb.ask("Z4,20000018,4"), "OK");
    gdb.runs_on(8);
    for range in ["200000f0,8", "2000000c,4", "20000018,4"] {
        assert_eq!(gdb.ask(&format!("z4,{range}")), "OK");
    }

    // One watchpoint over both words of the push: the core is stopped
    // before the first, and let through the instruction it makes both, so
    // the push is one stop and the pop — two loads — is the next.
    assert_eq!(gdb.ask("Z4,200000f8,8"), "OK");
    let mut seen = Vec::new();
    for _ in 0..4 {
        assert_eq!(gdb.cont(), "T05thread:1;awatch:200000f8;");
        seen.push(gdb.pc(0));
    }
    assert_ne!(seen[0], seen[1]);
    assert_eq!(seen[..2], seen[2..]);
    seen.sort_unstable();
    assert_eq!(seen, [M_CODE, M_CODE, M_CODE + 2, M_CODE + 2]);
}

#[test]
fn a_cortex_m_watchpoint_is_hit_by_the_frame_an_exception_pushes() {
    // An exception entry pushes eight words below the stack pointer — `r0`
    // to `r3`, `r12`, `lr`, the return address and `xPSR` (DDI 0403E.b
    // B1.5.6) — so with `sp` at 0x20000100 the frame is 0x200000e0 to
    // 0x200000ff and the return address is the word at 0x200000f8.
    //
    //   1000  df01  svc #1        ; A7.7.175
    //   1002  e7fd  b   0x1000
    //   2000  4770  bx  lr
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "svc");
    let mut gdb = m_session(&mut machine, &[0xdf01, 0xe7fd], &[11]);

    assert_eq!(gdb.ask("Z2,200000f8,4"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000f8;");
        // The instruction that made the access is the `svc`, and it is
        // complete: the exception is taken and the handler is next. This
        // is the one stop of this core's that comes after the access: an
        // exception entry is not an instruction the core can be stopped
        // short of, so its frame is pushed and then reported.
        assert_eq!(gdb.pc(0), M_HANDLER);
        assert_eq!(u64::from(core.pc()), M_HANDLER);
        assert_eq!(core.reg(13), M_STACK - 32);
        assert_eq!(gdb.ask("m200000f8,4"), "02100000", "the return address");
    }
    assert_eq!(gdb.ask("z2,200000f8,4"), "OK");
    // The return pops the frame, which is a load of every word of it —
    // and the returning instruction's own access, so the core is stopped
    // before it: on the `bx lr`, still in the handler.
    assert_eq!(gdb.ask("Z3,200000f8,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;rwatch:200000f8;");
    assert_eq!(gdb.pc(0), M_HANDLER, "on the return");
    assert_eq!(core.reg(13), M_STACK - 32);
    assert_eq!(gdb.ask("s"), "T05thread:1;", "the return, once");
    assert_eq!(gdb.pc(0), M_CODE + 2, "back where the frame said");
    assert_eq!(core.reg(13), M_STACK);
    assert_eq!(gdb.ask("z3,200000f8,4"), "OK");
    // A watchpoint over the whole frame is one stop for the entry and one
    // for the return, not eight of each: the entry's after it, with the
    // handler next, and the return's before it, from the same place and
    // with nothing run in between.
    assert_eq!(gdb.ask("Z4,200000e0,20"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;awatch:200000e0;");
        assert_eq!(gdb.pc(0), M_HANDLER);
        assert_eq!(gdb.ask("m200000f8,4"), "02100000", "the frame is pushed");
        let cycles = core.cycles();
        assert_eq!(gdb.cont(), "T05thread:1;awatch:200000e0;");
        assert_eq!(gdb.pc(0), M_HANDLER);
        assert_eq!(core.cycles(), cycles, "the return has not been made");
        assert_eq!(core.reg(13), M_STACK - 32);
    }
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert_eq!(gdb.ask("z4,200000e0,20"), "OK");
    // The word below the frame is not part of it.
    assert_eq!(gdb.ask("Z4,200000dc,4"), "OK");
    gdb.runs_on(8);
}

#[test]
fn a_cortex_m_watchpoint_is_hit_by_the_frame_of_an_interrupt() {
    // The same frame, pushed between two instructions rather than by one:
    // the program enables IRQ0 (`NVIC_ISER0`, DDI 0403E.b B3.4.4) and then
    // sets it pending (`NVIC_ISPR0`, B3.4.6) each time round.
    //
    //   1000  6001  str r1, [r0]    ; r0 = 0xe000e100, r1 = 1
    //   1002  6011  str r1, [r2]    ; r2 = 0xe000e200
    //   1004  bf00  nop
    //   1006  e7fc  b   0x1002
    //   2000  4770  bx  lr
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "irq");
    let mut gdb = m_session(&mut machine, &[0x6001, 0x6011, 0xbf00, 0xe7fc], &[16]);
    core.set_reg(0, 0xe000_e100);
    core.set_reg(1, 1);
    core.set_reg(2, 0xe000_e200);

    assert_eq!(gdb.ask("Z2,200000f8,4"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000f8;");
        // Stopped with the exception taken and nothing of the handler run.
        assert_eq!(gdb.pc(0), M_HANDLER);
        assert_eq!(core.reg(13), M_STACK - 32);
        // The frame's return address is in the loop, past the store that
        // made the interrupt pending.
        let back = u32::from_le_bytes(gdb.peek(0x2000_00f8, 4).try_into().expect("four"));
        assert!(
            (M_CODE as u32 + 4..=M_CODE as u32 + 6).contains(&back),
            "{back:#x}"
        );
    }
    assert_eq!(gdb.ask("z2,200000f8,4"), "OK");
    // The stores to the System Control Space are accesses like any other.
    assert_eq!(gdb.ask("Z2,e000e200,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:e000e200;");
    assert_eq!(gdb.ask("z2,e000e200,4"), "OK");
    gdb.runs_on(8);
}

/// What the bit-band tests run: a store to the word at `r0` and a load of
/// it.
///
/// ```text
///   1000  6001  str r1, [r0]
///   1002  6802  ldr r2, [r0]
///   1004  e7fc  b   0x1000
/// ```
const M_ALIAS: [u16; 3] = [0x6001, 0x6802, 0xe7fc];
/// The alias word of bit 3 of the byte at `0x20000021`: `0x22000000 +
/// 0x21 * 32 + 3 * 4` (DDI 0403E.b B3.1; Cortex-M4 TRM, "Bit-banding").
const M_ALIAS_WORD: u32 = 0x2200_042c;

#[test]
fn a_watchpoint_on_a_variable_is_hit_through_its_bit_band_alias() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "bitband");
    let mut gdb = m_session(&mut machine, &M_ALIAS, &[]);
    core.set_reg(0, M_ALIAS_WORD);
    core.set_reg(1, 1);

    // `watch var`, where `var` is the word at 0x20000020 and the firmware
    // sets a bit of it through the alias. The core reports the access at
    // the alias; the client is told the byte of its variable that holds
    // the bit.
    assert_eq!(gdb.ask("Z2,20000020,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000021;");
    assert_eq!(gdb.pc(0), M_CODE, "on the store");
    assert_eq!(gdb.ask("m20000020,4"), "00000000", "which is not made");
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert_eq!(
        gdb.ask("m20000020,4"),
        "00080000",
        "bit 3 of the second byte"
    );
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000021;");
    assert_eq!(gdb.pc(0), M_CODE, "and the next time round");
    assert_eq!(gdb.ask("z2,20000020,4"), "OK");
    gdb.runs_on(8);

    // The load through the alias is a read of that byte, and the store is
    // not one — though the core reads the word to make it.
    assert_eq!(gdb.ask("Z3,20000021,1"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:20000021;");
        assert_eq!(gdb.pc(0), M_CODE + 2, "on the load");
        core.set_reg(2, 0xdead_beef);
        assert_eq!(gdb.ask("s"), "T05thread:1;");
        assert_eq!(core.reg(2), 1, "the bit, and nothing else");
    }
    assert_eq!(gdb.ask("z3,20000021,1"), "OK");
    // Both, under `Z4`.
    assert_eq!(gdb.ask("Z4,20000020,4"), "OK");
    let mut seen = Vec::new();
    for _ in 0..4 {
        assert_eq!(gdb.cont(), "T05thread:1;awatch:20000021;");
        seen.push(gdb.pc(0));
    }
    seen.sort_unstable();
    assert_eq!(seen, [M_CODE, M_CODE, M_CODE + 2, M_CODE + 2]);
    assert_eq!(gdb.ask("z4,20000020,4"), "OK");

    // Byte-exact: the other three bytes of the word the core rewrote are
    // written back as they were, and a watchpoint on one of them is not hit.
    assert_eq!(gdb.ask("Z4,20000020,1"), "OK");
    assert_eq!(gdb.ask("Z4,20000022,2"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z4,20000020,1"), "OK");
    assert_eq!(gdb.ask("z4,20000022,2"), "OK");

    // A watchpoint on the alias address itself is on the address the
    // program used, and reported there.
    assert_eq!(gdb.ask("Z2,2200042c,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:2200042c;");
    assert_eq!(gdb.pc(0), M_CODE);
    assert_eq!(gdb.ask("z2,2200042c,4"), "OK");
    // The alias word of a different bit of the same byte is another word.
    assert_eq!(gdb.ask("Z4,22000430,4"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("z4,22000430,4"), "OK");
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
}

#[test]
fn a_watchpoint_set_on_an_alias_is_not_hit_by_an_access_to_the_word_behind_it() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "bitband-direct");
    let mut gdb = m_session(&mut machine, &M_ALIAS, &[]);
    // The same program, on the word itself this time.
    core.set_reg(0, 0x2000_0020);
    core.set_reg(1, 8);

    for bit in 0..8 {
        let alias = 0x2200_0000u32 + 0x21 * 32 + bit * 4;
        assert_eq!(gdb.ask(&format!("Z4,{alias:x},4")), "OK");
    }
    gdb.runs_on(8);
    // The watchpoint on the word is the one that sees it.
    assert_eq!(gdb.ask("Z2,20000021,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:20000021;");
}

#[test]
fn a_part_without_bit_banding_has_ordinary_memory_where_the_alias_would_be() {
    // The same part built without the alias windows, on a board with RAM
    // there: the store is to that RAM and has nothing to do with the word
    // at 0x20000020. The core publishes no windows, which is what the stub
    // asks (`rsemu_host::gdb`, "Watchpoints", on bit-banding).
    let (mut machine, core) = arm_m(
        "part = \"cortex-m4\"\n    bit-band = false",
        "object high \"ram\" { size = 64K }\n  map mem 0x22000000 size 64K = high",
        "no-bitband",
    );
    let mut gdb = m_session(&mut machine, &M_ALIAS, &[]);
    core.set_reg(0, M_ALIAS_WORD);
    core.set_reg(1, 1);

    assert_eq!(gdb.ask("Z4,20000020,4"), "OK");
    gdb.runs_on(8);
    assert_eq!(gdb.ask("m20000020,4"), "00000000");
    assert_eq!(gdb.ask("m2200042c,4"), "01000000");
    assert_eq!(gdb.ask("z4,20000020,4"), "OK");
    assert_eq!(gdb.ask("Z2,2200042c,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:2200042c;");
    assert_eq!(gdb.pc(0), M_CODE);
}

/// The bit-band windows the core of a machine publishes, as the stub asks.
fn bit_bands(machine: &Machine) -> Vec<Option<rsemu_core::bitband::BitBands>> {
    machine
        .devices()
        .iter()
        .filter(|entry| entry.class().name == "cpu.arm.v7m")
        .map(|entry| rsemu_core::bitband::BitBands::of(entry.device().as_ref()))
        .collect()
}

#[test]
fn a_part_that_does_not_bit_band_has_its_peripherals_where_the_alias_would_be() {
    // A Cortex-M7 and an Armv8-M part decode no alias: 0x42000000 is a
    // bus address like any other, and an SoC has peripherals there. A
    // watchpoint on the "region" is armed on nothing else, so the store to
    // the device is not a hit, and is one for a watchpoint on the device.
    for part in ["cortex-m7", "cortex-m33"] {
        let (mut machine, core) = arm_m(
            &format!("part = \"{part}\""),
            "object periph \"ram\" { size = 64K }\n  map mem 0x40000000 size 64K = periph\n  \
             object high \"ram\" { size = 64K }\n  map mem 0x42000000 size 64K = high",
            &format!("no-alias-{part}"),
        );
        assert_eq!(bit_bands(&machine), [None], "{part}");
        let mut gdb = m_session(&mut machine, &M_ALIAS, &[]);
        core.set_reg(0, 0x4200_042c);
        core.set_reg(1, 1);

        assert_eq!(gdb.ask("Z4,40000020,4"), "OK");
        gdb.runs_on(8);
        assert_eq!(gdb.ask("m40000020,4"), "00000000", "{part}");
        assert_eq!(gdb.ask("m4200042c,4"), "01000000", "{part}");
        assert_eq!(gdb.ask("z4,40000020,4"), "OK");
        assert_eq!(gdb.ask("Z2,4200042c,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;watch:4200042c;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE, "{part}");
    }
    // The part that does bit-band says so, and that is the whole
    // difference.
    let (machine, _core) = arm_m(r#"part = "cortex-m4""#, "", "alias-m4");
    let bands = bit_bands(&machine)[0].expect("a Cortex-M4 bit-bands");
    assert_eq!(
        bands.target(u64::from(M_ALIAS_WORD)),
        Some((0x2000_0021, 3))
    );
}

#[test]
fn a_part_without_bit_banding_is_not_hit_through_an_alias_on_a_bus_that_answers_everything() {
    // Nothing is mapped where the alias would be, and the bus answers an
    // unmapped access instead of faulting it: the store and the load both
    // complete, at an address that is nobody's. Judged by what the board
    // maps, that looked like a bit-banding part; the core is asked, and
    // says it has no alias.
    for part in [
        "part = \"cortex-m4\"\n    bit-band = false",
        "part = \"cortex-m7\"",
        "part = \"cortex-m0\"",
        "part = \"cortex-m33\"",
    ] {
        let (mut machine, core) = arm_m_board(
            ThreadingMode::Deterministic,
            "width = 32, unassigned = read-as-zeros",
            part,
            "",
            "answers-everything",
        );
        assert_eq!(bit_bands(&machine), [None], "{part}");
        let mut gdb = m_session(&mut machine, &M_ALIAS, &[]);
        core.set_reg(0, M_ALIAS_WORD);
        core.set_reg(1, 1);

        for kind in ["2", "3", "4"] {
            assert_eq!(gdb.ask(&format!("Z{kind},20000020,4")), "OK");
        }
        gdb.runs_on(8);
        assert_eq!(gdb.ask("m20000020,4"), "00000000", "{part}");
        for kind in ["2", "3", "4"] {
            assert_eq!(gdb.ask(&format!("z{kind},20000020,4")), "OK");
        }
        // The accesses are made, and are there for a watchpoint on the
        // address the program used.
        assert_eq!(gdb.ask("Z4,2200042c,4"), "OK");
        assert_eq!(gdb.cont(), "T05thread:1;awatch:2200042c;", "{part}");
        assert_eq!(gdb.ask("s"), "T05thread:1;", "{part}: not a fault");
        assert_eq!(gdb.cont(), "T05thread:1;awatch:2200042c;", "{part}");
        assert_eq!(gdb.pc(0), M_CODE + 2, "{part}: on the load");
    }
}

#[test]
fn an_instruction_that_hits_two_watchpoints_is_a_stop_for_each() {
    let (mut machine, core) = arm_m(r#"part = "cortex-m4""#, "", "two-watchpoints");
    // The push and the pop of `a_cortex_m_watchpoint_is_hit_by_one_word_…`:
    //
    //   1000  b406  push  {r1, r2}        ; r1 to 0x200000f8, r2 to 0x200000fc
    //   1002  bc06  pop   {r1, r2}
    //   1004  e7fc  b     0x1000
    let mut gdb = m_session(&mut machine, &[0xb406, 0xbc06, 0xe7fc], &[]);
    core.set_reg(1, 0x1111_1111);
    core.set_reg(2, 0x2222_2222);

    // A watchpoint on each word. The core is stopped before the first
    // store; let through, it makes both, and the second is the other
    // watchpoint's: a stop of its own, past the instruction, where a stop
    // that could not be made before the access always is.
    assert_eq!(gdb.ask("Z2,200000f8,4"), "OK");
    assert_eq!(gdb.ask("Z2,200000fc,4"), "OK");
    for round in 0..3 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000f8;", "round {round}");
        assert_eq!(gdb.pc(0), M_CODE, "on the push");
        let cycles = core.cycles();
        if round == 1 {
            // A step is the same instruction and says the same.
            assert_eq!(gdb.ask("s"), "T05thread:1;watch:200000fc;");
        } else {
            assert_eq!(gdb.cont(), "T05thread:1;watch:200000fc;", "round {round}");
        }
        assert_eq!(gdb.pc(0), M_CODE + 2, "past the push, and no further");
        assert!(core.cycles() - cycles <= 4, "one instruction");
        assert_eq!(gdb.ask("m200000f8,8"), "1111111122222222");
        assert_eq!(gdb.ask("?"), "T05thread:1;watch:200000fc;");
    }
    // A client that takes its watchpoints out to step, as GDB does, hears
    // nothing from the step and compares the bytes for itself.
    assert_eq!(gdb.cont(), "T05thread:1;watch:200000f8;");
    assert_eq!(gdb.ask("z2,200000f8,4"), "OK");
    assert_eq!(gdb.ask("z2,200000fc,4"), "OK");
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), M_CODE + 2);
    assert_eq!(gdb.ask("Z2,200000f8,4"), "OK");
    assert_eq!(gdb.ask("Z2,200000fc,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:200000f8;");
    assert_eq!(gdb.pc(0), M_CODE);
    assert_eq!(gdb.ask("z2,200000f8,4"), "OK");
    assert_eq!(gdb.ask("z2,200000fc,4"), "OK");

    // Two watchpoints over the *same* access are one stop, named for the
    // one set first: the access the client was told of is not told again
    // under another name.
    assert_eq!(gdb.ask("Z2,200000fc,4"), "OK");
    assert_eq!(gdb.ask("Z4,200000fc,2"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000fc;");
        assert_eq!(gdb.pc(0), M_CODE, "on the push");
        // The pop's load is the access watchpoint's alone.
        assert_eq!(gdb.cont(), "T05thread:1;awatch:200000fc;");
        assert_eq!(gdb.pc(0), M_CODE + 2, "on the pop");
    }
    assert_eq!(gdb.ask("z2,200000fc,4"), "OK");
    assert_eq!(gdb.ask("z4,200000fc,2"), "OK");

    // The load and the store of one loop, each watched, are an instruction
    // each and stop before each as they always did. The core stands on
    // the pop.
    assert_eq!(gdb.ask("Z3,200000f8,4"), "OK");
    assert_eq!(gdb.ask("Z2,200000fc,4"), "OK");
    for _ in 0..2 {
        assert_eq!(gdb.cont(), "T05thread:1;rwatch:200000f8;");
        assert_eq!(gdb.pc(0), M_CODE + 2);
        assert_eq!(gdb.cont(), "T05thread:1;watch:200000fc;");
        assert_eq!(gdb.pc(0), M_CODE);
    }
    assert_eq!(gdb.ask("z3,200000f8,4"), "OK");
    assert_eq!(gdb.ask("z2,200000fc,4"), "OK");
    gdb.runs_on(8);
    assert!(gdb.target.machine_mut().take_access_stops().is_empty());
}

// ---------------------------------------------------------------------------
// AArch32, A profile
// ---------------------------------------------------------------------------

/// A clock, four megabytes of RAM and one A-profile core, which resets to
/// address zero in ARM state. `PART` is the test's.
const ARM_BOARD: &str = r#"
machine "gdb-watch-arm" {
  osc cpu = 100000000 Hz
  space mem { width = 32 }
  object cpu0 "cpu.arm" {
    clock  = cpu
    space  = mem
    PART
  }
  object dram "ram" { size = 4M }
  map mem 0x00000000 size 4M = dram
}
"#;

/// The two A-profile parts the tests run on: an ARMv5TE with the VMSAv5 MMU
/// and Thumb, and an ARMv7-A with VMSAv7 and Thumb-2.
const ARM_PARTS: [&str; 2] = [
    "cpu = \"arm926ejs\"\n    cp15 = \"arm926ejs\"",
    "cpu = \"cortex-a9\"",
];

/// Build an A-profile board, keeping the core.
fn arm_a(part: &str, tag: &str) -> (Machine, Arc<rsemu_cpu_arm::aprofile::Arm>) {
    use rsemu_cpu_arm::aprofile::Arm;

    let cores: Arc<Captured<Arm>> = Arc::new(Captured::new());
    let kept = Arc::clone(&cores);
    let mut bindings = catalog::bindings().expect("this build's bindings");
    bindings.replace("cpu.arm", move |props| {
        let cpu = Arc::new(Arm::from_props(props)?);
        kept.push(&cpu);
        Ok(cpu)
    });
    let options = BuildOptions::new()
        .with_classes(catalog::classes())
        .with_bindings(bindings);
    let registry = catalog::registry().expect("a registry");
    let source = ARM_BOARD.replace("PART", part);
    let machine = build(
        &format!("gdb-watch-arm.{tag}"),
        &source,
        &registry,
        &options,
    )
    .unwrap_or_else(|e| panic!("the A-profile fixture does not realize ({part}): {e}"));
    let cpu = cores.last().expect("the binding captured the core");
    (machine, cpu)
}

/// The A32 twin of [`A64_LOOP`], from the reset vector (ARM ARM, DDI 0406C,
/// A8.8.63 `LDR` (immediate), A8.8.64 `LDR` (literal), A8.8.204 `STR` and
/// A8.8.18 `B`):
///
/// ```text
///   00  e59f7018  ldr r7, [pc, #24]   ; the word at 0x20: 0x2000
///   04  e5976000  ldr r6, [r7]        ; the load
///   08  e5876004  str r6, [r7, #4]    ; the store
///   0c  eafffffc  b   0x04
/// ```
const ARM_LOOP: [u32; 4] = [0xe59f_7018, 0xe597_6000, 0xe587_6004, 0xeaff_fffc];
/// The same loop in Thumb, at `0x40` (A8.8.63 and A8.8.204 encoding T1,
/// A8.8.18 encoding T2):
///
/// ```text
///   40  683e  ldr r6, [r7]
///   42  607e  str r6, [r7, #4]
///   44  e7fc  b   0x40
/// ```
const THUMB_LOOP: [u16; 3] = [0x683e, 0x607e, 0xe7fc];
const THUMB_CODE: u64 = 0x40;
/// What turns the MMU on, at `0x100`: three writes to CP15 (A8.8.98 `MCR`;
/// B4.1.154 `TTBR0`, B4.1.43 `DACR`, B4.1.130 `SCTLR`), with the values in
/// `r0` to `r2`.
///
/// ```text
///   100  ee020f10  mcr p15, 0, r0, c2, c0, 0
///   104  ee031f10  mcr p15, 0, r1, c3, c0, 0
///   108  ee012f10  mcr p15, 0, r2, c1, c0, 0
///   10c  e1a00000  nop
/// ```
const ARM_MMU_ON: [u32; 4] = [0xee02_0f10, 0xee03_1f10, 0xee01_2f10, 0xe1a0_0000];
/// `CPSR.T` (B1.3.3).
const CPSR_T: u32 = 1 << 5;
/// The two megabytes [`VIRT`] and the megabyte after it are mapped onto —
/// not neighbours, as [`PHYS`] and [`PHYS_NEXT`] are not.
const ARM_PHYS: u64 = 0x10_0000;
const ARM_PHYS_NEXT: u64 = 0x30_0000;

/// Which instruction set an A-profile test runs its loop in, and where the
/// three instructions of the loop then are.
#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Arm,
    Thumb,
}

impl State {
    /// The load.
    const fn load(self) -> u64 {
        match self {
            State::Arm => 0x04,
            State::Thumb => THUMB_CODE,
        }
    }

    /// The store, and the branch after it.
    const fn places(self) -> (u64, u64) {
        match self {
            State::Arm => (0x08, 0x0c),
            State::Thumb => (THUMB_CODE + 2, THUMB_CODE + 4),
        }
    }
}

/// An A-profile core that has left reset and stands on the load of
/// [`ARM_LOOP`], with `r7` pointing at `0x2000`.
fn arm_session(machine: &mut Machine) -> Session<'_> {
    let mut gdb = Session::new(machine);
    gdb.poke(0, &words(&ARM_LOOP));
    gdb.poke(0x20, &0x2000u32.to_le_bytes());
    gdb.poke(THUMB_CODE, &halfwords(&THUMB_LOOP));
    gdb.poke(0x100, &words(&ARM_MMU_ON));
    for _ in 0..4 {
        if gdb.pc(0) == 4 {
            return gdb;
        }
        assert_eq!(gdb.ask("s"), "T05thread:1;");
    }
    panic!("the core never reached its loop; it is at {:#x}", gdb.pc(0));
}

/// Put the core on the load of its loop in `state`, with `r7` the address
/// it loads from.
fn arm_enter(core: &rsemu_cpu_arm::aprofile::Arm, state: State, r7: u32) {
    match state {
        State::Arm => {
            core.set_cpsr(core.cpsr() & !CPSR_T);
            core.set_pc(4);
        }
        State::Thumb => {
            core.set_cpsr(core.cpsr() | CPSR_T);
            core.set_pc(THUMB_CODE as u32);
        }
    }
    core.set_reg(7, r7);
    assert_eq!(core.is_thumb(), state == State::Thumb);
}

/// Turn an A-profile core's MMU on, by having the guest run [`ARM_MMU_ON`]:
/// the core's CP15 has no other way in.
///
/// A first-level table of sections at [`TABLES`] (DDI 0406C B3.5.1, and for
/// the ARMv5 part DDI 0100I B4.7.4): the first megabyte onto itself, where
/// the code and the table are, and the two megabytes at [`VIRT`] onto
/// [`ARM_PHYS`] and [`ARM_PHYS_NEXT`]. Every section is read-write
/// (`AP = 0b11`) in domain 0, which `DACR` makes a client domain. Bit 4 of a
/// section descriptor is should-be-one on ARMv5 and execute-never on ARMv7.
fn arm_mmu_on(gdb: &mut Session<'_>, core: &rsemu_cpu_arm::aprofile::Arm) {
    let v7 = core.cp15v7().is_some();
    let section: u64 = 0b10 | (0b11 << 10) | if v7 { 0 } else { 1 << 4 };
    let mut put = |index: u64, base: u64| {
        gdb.target
            .write_physical(
                0,
                TABLES + index * 4,
                &((base | section) as u32).to_le_bytes(),
            )
            .expect("the table is in RAM");
    };
    put(0, 0);
    put(VIRT >> 20, ARM_PHYS);
    put((VIRT >> 20) + 1, ARM_PHYS_NEXT);
    let sctlr = match (core.cp15v7(), core.cp15()) {
        (Some(cp15), _) => cp15.sctlr(),
        (None, Some(cp15)) => cp15.control(),
        (None, None) => panic!("the part has no CP15"),
    };
    core.set_cpsr(core.cpsr() & !CPSR_T);
    core.set_reg(0, TABLES as u32);
    core.set_reg(1, 0b01);
    core.set_reg(2, sctlr | 1);
    core.set_pc(0x100);
    for _ in 0..3 {
        assert_eq!(gdb.ask("s"), "T05thread:1;");
    }
    assert_eq!(gdb.pc(0), 0x10c);
    assert_eq!(
        gdb.target.translate(0, VIRT + 4).ok(),
        Some(ARM_PHYS + 4),
        "the MMU is on and the debugger walks its tables"
    );
}

#[test]
fn an_aarch32_core_serves_write_read_and_access_watchpoints_in_arm_and_thumb_state() {
    for part in ARM_PARTS {
        let (mut machine, core) = arm_a(part, "kinds");
        assert_eq!(observable(&machine), vec![AccessKinds::ALL], "{part}");
        let mut gdb = arm_session(&mut machine);
        let cpsr = gdb.target.arch(0).expect("an arch").regs.len() - 1;

        for state in [State::Arm, State::Thumb] {
            let (store, branch) = state.places();
            let what = format!("{part}, {state:?}");
            arm_enter(&core, state, 0x2000);

            // `Z2`: the store of the zero already there.
            assert_eq!(gdb.ask("Z2,2004,4"), "OK");
            for _ in 0..2 {
                assert_eq!(gdb.cont(), "T05thread:1;watch:2004;", "{what}");
                // The instruction's own address — the store is not made —
                // with no Thumb bit in it: the state is `CPSR.T`, which
                // the register file has.
                assert_eq!(gdb.pc(0), store, "{what}: on the store");
                assert_eq!(u64::from(core.pc()), store, "{what}");
                let flags = gdb.target.read_register(0, cpsr).expect("cpsr reads");
                assert_eq!(
                    u32::from_le_bytes(flags.try_into().expect("four bytes")) & CPSR_T != 0,
                    state == State::Thumb,
                    "{what}"
                );
                assert_eq!(gdb.peek(0x2004, 4), [0u8; 4]);
            }
            assert_eq!(gdb.ask("z2,2004,4"), "OK");
            gdb.runs_on(8);

            // `Z3`: the load, and only the load.
            assert_eq!(gdb.ask("Z3,2000,4"), "OK");
            assert_eq!(gdb.ask("Z3,2004,4"), "OK");
            for _ in 0..2 {
                assert_eq!(gdb.cont(), "T05thread:1;rwatch:2000;", "{what}");
                assert_eq!(gdb.pc(0), state.load(), "{what}: on the load");
            }
            assert_eq!(gdb.ask("z3,2000,4"), "OK");
            assert_eq!(gdb.ask("z3,2004,4"), "OK");

            // `Z4` over both, and one byte of the stored word.
            assert_eq!(gdb.ask("Z4,2000,8"), "OK");
            let mut seen = Vec::new();
            for _ in 0..4 {
                seen.push((gdb.cont(), gdb.pc(0)));
            }
            assert_ne!(seen[0], seen[1], "{what}");
            seen.sort();
            seen.dedup();
            assert_eq!(
                seen,
                vec![
                    (String::from("T05thread:1;awatch:2000;"), state.load()),
                    (String::from("T05thread:1;awatch:2004;"), store),
                ],
                "{what}"
            );
            assert_eq!(gdb.ask("z4,2000,8"), "OK");
            assert_eq!(gdb.ask("Z2,2006,1"), "OK");
            assert_eq!(gdb.cont(), "T05thread:1;watch:2006;", "{what}");
            assert_eq!(gdb.pc(0), store, "{what}");
            assert_eq!(gdb.ask("z2,2006,1"), "OK");

            // By single steps from that stop: the step that comes to the
            // access is stopped before it and says so, and the step after
            // is that instruction, once, and says nothing.
            assert_eq!(gdb.ask("Z4,2004,4"), "OK");
            for _ in 0..2 {
                let cycles = core.cycles();
                assert_eq!(gdb.ask("s"), "T05thread:1;awatch:2004;", "{what}");
                assert_eq!(gdb.pc(0), store, "{what}");
                assert_eq!(core.cycles(), cycles, "{what}: nothing was executed");
                assert_eq!(gdb.ask("s"), "T05thread:1;", "{what}: the store");
                assert_eq!(gdb.pc(0), branch, "{what}");
                assert_eq!(gdb.ask("s"), "T05thread:1;", "{what}: the branch");
                assert_eq!(gdb.ask("s"), "T05thread:1;", "{what}: the load");
                assert_eq!(gdb.pc(0), store, "{what}");
            }
            assert_eq!(gdb.ask("z4,2004,4"), "OK");
            // A breakpoint is an address with no Thumb bit, as the program
            // counter is.
            assert_eq!(gdb.ask(&format!("Z1,{store:x},2")), "OK");
            assert_eq!(gdb.cont(), "T05thread:1;", "{what}");
            assert_eq!(gdb.pc(0), store, "{what}");
            assert_eq!(gdb.ask(&format!("z1,{store:x},2")), "OK");

            // The word after the stored one is nobody's.
            assert_eq!(gdb.ask("Z4,2008,4"), "OK");
            gdb.runs_on(8);
            assert_eq!(gdb.ask("z4,2008,4"), "OK");
        }
        assert!(gdb.target.machine_mut().take_access_stops().is_empty());
    }
}

#[test]
fn an_aarch32_watchpoint_under_the_mmu_is_on_the_virtual_address() {
    for part in ARM_PARTS {
        let (mut machine, core) = arm_a(part, "mmu");
        let mut gdb = arm_session(&mut machine);
        // With the MMU off the addresses a client uses are the bus's, the
        // core says so (`debug_translate` answers the identity, from
        // `rsemu-cpu-arm` 0.4.20), and the map of the bus is offered: the
        // board's one RAM, whole.
        assert!(
            gdb.ask("qSupported:swbreak+")
                .contains("qXfer:memory-map:read+"),
            "{part}"
        );
        assert_eq!(
            gdb.target.memory_map(0).expect("a map with the MMU off"),
            [MemRegion {
                kind: MemKind::Ram,
                start: 0,
                length: 4 << 20,
            }],
            "{part}"
        );
        let xml = gdb.ask("qXfer:memory-map:read::0,400");
        assert!(
            xml.contains(r#"<memory type="ram" start="0x0" length="0x400000"/>"#),
            "{part}: {xml}"
        );
        arm_mmu_on(&mut gdb, &core);
        // As on the other paged cores, a map of the bus is not offered to a
        // client whose addresses are virtual.
        assert!(
            !gdb.ask("qSupported:swbreak+")
                .contains("qXfer:memory-map:read+"),
            "{part}"
        );
        assert!(gdb.target.memory_map(0).is_err(), "{part}");
        let value = [0x78, 0x56, 0x34, 0x12];
        gdb.target
            .write_physical(0, ARM_PHYS, &value)
            .expect("the section is RAM");
        assert_eq!(gdb.ask("m40000000,4"), "78563412");

        for state in [State::Arm, State::Thumb] {
            let (store, branch) = state.places();
            let what = format!("{part}, {state:?}");
            arm_enter(&core, state, VIRT as u32);
            gdb.target
                .write_physical(0, ARM_PHYS + 4, &[0; 4])
                .expect("the section is RAM");

            // `Z2` names the address the program uses, and the reply names
            // it back; the store went where the table put that address.
            assert_eq!(gdb.ask("Z2,40000004,4"), "OK");
            assert_eq!(gdb.cont(), "T05thread:1;watch:40000004;", "{what}");
            assert_eq!(gdb.pc(0), store, "{what}");
            assert_eq!(physical(&gdb, ARM_PHYS + 4, 4), [0u8; 4], "{what}");
            assert_eq!(gdb.ask("s"), "T05thread:1;", "{what}: the store");
            assert_eq!(gdb.pc(0), branch, "{what}");
            assert_eq!(physical(&gdb, ARM_PHYS + 4, 4), value, "{what}");
            assert_eq!(gdb.ask("m40000004,4"), "78563412");
            assert_eq!(gdb.ask("z2,40000004,4"), "OK");
            assert_eq!(gdb.ask("Z3,40000000,4"), "OK");
            assert_eq!(gdb.cont(), "T05thread:1;rwatch:40000000;", "{what}");
            assert_eq!(gdb.pc(0), state.load(), "{what}");
            assert_eq!(gdb.ask("z3,40000000,4"), "OK");
            assert_eq!(gdb.ask("Z4,40000006,4"), "OK");
            assert_eq!(gdb.cont(), "T05thread:1;awatch:40000006;", "{what}");
            assert_eq!(gdb.pc(0), store, "{what}: the store, not the load");
            assert_eq!(gdb.ask("z4,40000006,4"), "OK");

            // The watchpoint follows the address and not the memory: the
            // same bytes are at their own physical address too, which the
            // table does not map, and the program does not go that way.
            assert_eq!(gdb.ask("Z4,100000,8"), "OK");
            gdb.runs_on(8);
            assert_eq!(gdb.ask("z4,100000,8"), "OK");
        }
        assert!(gdb.target.machine_mut().take_access_stops().is_empty());
    }
}

#[test]
fn an_aarch32_watchpoint_is_hit_by_an_access_that_crosses_into_its_section() {
    // ARMv7 only: an ARMv5 part issues an unaligned word access at the
    // address rounded down, so it has no access that crosses.
    let (mut machine, core) = arm_a(ARM_PARTS[1], "cross");
    let mut gdb = arm_session(&mut machine);
    arm_mmu_on(&mut gdb, &core);
    // The load is of `…ffffa`, inside the first megabyte; the store, four
    // bytes on, is of `…ffffe` to `…00001`: two bytes in each section.
    arm_enter(&core, State::Arm, VIRT as u32 + 0xf_fffa);
    let value = [0xd1, 0xd2, 0xd3, 0xd4];
    gdb.target
        .write_physical(0, ARM_PHYS + 0xf_fffa, &value)
        .expect("the section is RAM");

    assert_eq!(gdb.ask("Z2,400fffff,2"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:400fffff;");
    // Refused whole: neither half is written.
    assert_eq!(gdb.pc(0), 0x08, "on the store");
    assert_eq!(physical(&gdb, ARM_PHYS + 0xf_fffe, 2), [0u8; 2]);
    assert_eq!(physical(&gdb, ARM_PHYS_NEXT, 2), [0u8; 2]);
    assert_eq!(gdb.ask("s"), "T05thread:1;");
    assert_eq!(gdb.pc(0), 0x0c, "past the store");
    // Two halves, in two sections that are not neighbours.
    assert_eq!(physical(&gdb, ARM_PHYS + 0xf_fffe, 2), value[..2]);
    assert_eq!(physical(&gdb, ARM_PHYS_NEXT, 2), value[2..]);
    assert_eq!(gdb.ask("m400ffffe,4"), "d1d2d3d4");
    assert_eq!(gdb.ask("z2,400fffff,2"), "OK");
    // A range wholly in the second section, which the store begins below.
    assert_eq!(gdb.ask("Z2,40100000,4"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;watch:40100000;");
    assert_eq!(gdb.ask("z2,40100000,4"), "OK");
    // The last byte it writes, and then the first it does not.
    assert_eq!(gdb.ask("Z4,40100001,1"), "OK");
    assert_eq!(gdb.cont(), "T05thread:1;awatch:40100001;");
    assert_eq!(gdb.pc(0), 0x08);
    assert_eq!(gdb.ask("z4,40100001,1"), "OK");
    assert_eq!(gdb.ask("Z4,40100002,2"), "OK");
    gdb.runs_on(8);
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
