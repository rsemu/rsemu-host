use super::*;
use crate::gdb::packet::Framer;
use crate::gdb::target::{MemKind, MemRegion, TargetResult, WatchKind, WatchSupport};
use rsemu_core::debug::{Arch, Feature, RegDesc, RegType};

/// A target with no machine behind it: two "CPUs" with four bytes of state
/// each and a 256-byte memory. Enough to drive every packet, and it makes
/// the protocol tests independent of any CPU feature being enabled.
#[derive(Debug)]
struct FakeTarget {
    regs: [[u8; 4]; 2],
    mem: [u8; 256],
    breakpoints: Vec<(u64, bool)>,
    watchpoints: Vec<(usize, u64, u64)>,
    /// CPU 1 as a processor that reports its guest's accesses: what it
    /// answers [`DebugTarget::watch_support_for`]. CPU 0 never can.
    observing: WatchSupport,
    /// The read and access watchpoints, which only `observing` lets in.
    observed: Vec<(usize, WatchKind, u64, u64)>,
    /// A watchpoint hit for the next step or resume to report.
    hit: Option<(Stop, WatchKind)>,
    /// What [`DebugTarget::watch_stop_kind`] answers.
    hit_kind: WatchKind,
    /// How many times the session said the client had gone.
    gone: usize,
    /// How many times the session asked for the machine to be settled.
    settled: usize,
    steps: usize,
    resumed: usize,
    began: usize,
    /// Every level [`DebugTarget::set_debug_halted`] has been given, in
    /// order. A machine turns these into `Device::debug_halt`.
    halted: Vec<bool>,
    /// What `qXfer:memory-map:read` answers. Empty means the target has no
    /// map, which is the default and the pre-existing behaviour.
    map: Vec<MemRegion>,
}

static FAKE_REGS: &[RegDesc] = &[
    RegDesc {
        name: "r0",
        bytes: 2,
        offset: 0,
        ty: RegType::Int,
    },
    RegDesc {
        name: "pc",
        bytes: 2,
        offset: 2,
        ty: RegType::CodePtr,
    },
];

static FAKE_CLASS: rsemu_core::device::DeviceClass = rsemu_core::device::DeviceClass {
    name: "cpu.fake",
    version: 1,
    summary: "a test target",
    properties: &[],
    construct: |_| Err(rsemu_core::Error::State(String::from("not constructible"))),
};

static FAKE_ARCH: Arch = Arch {
    class: &FAKE_CLASS,
    verified_version: 1,
    features: &[Feature::whole("org.rsemu.fake")],
    architecture: None,
    regs: FAKE_REGS,
    pc: 1,
    retire: None,
    computed: None,
};

impl FakeTarget {
    fn new() -> FakeTarget {
        let mut mem = [0u8; 256];
        for (i, byte) in mem.iter_mut().enumerate() {
            *byte = i as u8;
        }
        FakeTarget {
            regs: [[0x11, 0x22, 0x00, 0xc0], [0x33, 0x44, 0x00, 0xd0]],
            mem,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            observing: WatchSupport {
                write: true,
                read: false,
                access: false,
            },
            observed: Vec::new(),
            hit: None,
            hit_kind: WatchKind::Write,
            gone: 0,
            settled: 0,
            steps: 0,
            resumed: 0,
            began: 0,
            halted: Vec::new(),
            map: Vec::new(),
        }
    }
}

impl DebugTarget for FakeTarget {
    fn cpu_count(&self) -> usize {
        2
    }
    fn memory_map(&self, _cpu: usize) -> TargetResult<Vec<MemRegion>> {
        if self.map.is_empty() {
            return Err(TargetError::Unsupported);
        }
        Ok(self.map.clone())
    }
    fn cpu_path(&self, cpu: usize) -> TargetResult<&str> {
        match cpu {
            0 => Ok("cpu0"),
            1 => Ok("cpu1"),
            _ => Err(TargetError::NoSuchCpu),
        }
    }
    fn arch(&self, cpu: usize) -> TargetResult<&'static Arch> {
        if cpu < 2 {
            Ok(&FAKE_ARCH)
        } else {
            Err(TargetError::NoSuchCpu)
        }
    }
    fn read_registers(&self, cpu: usize) -> TargetResult<Vec<u8>> {
        self.regs
            .get(cpu)
            .map(|r| r.to_vec())
            .ok_or(TargetError::NoSuchCpu)
    }
    fn write_registers(&mut self, cpu: usize, data: &[u8]) -> TargetResult<()> {
        let slot = self.regs.get_mut(cpu).ok_or(TargetError::NoSuchCpu)?;
        if data.len() != 4 {
            return Err(TargetError::NoSuchRegister);
        }
        slot.copy_from_slice(data);
        Ok(())
    }
    fn read_register(&self, cpu: usize, index: usize) -> TargetResult<Vec<u8>> {
        let slot = self.regs.get(cpu).ok_or(TargetError::NoSuchCpu)?;
        let reg = FAKE_REGS.get(index).ok_or(TargetError::NoSuchRegister)?;
        Ok(slot[reg.offset..reg.offset + reg.bytes].to_vec())
    }
    fn write_register(&mut self, cpu: usize, index: usize, data: &[u8]) -> TargetResult<()> {
        let slot = self.regs.get_mut(cpu).ok_or(TargetError::NoSuchCpu)?;
        let reg = FAKE_REGS.get(index).ok_or(TargetError::NoSuchRegister)?;
        if data.len() != reg.bytes {
            return Err(TargetError::NoSuchRegister);
        }
        slot[reg.offset..reg.offset + reg.bytes].copy_from_slice(data);
        Ok(())
    }
    fn read_memory(&self, _cpu: usize, addr: u64, dst: &mut [u8]) -> TargetResult<()> {
        let start = usize::try_from(addr).map_err(|_| TargetError::Fault)?;
        let end = start.checked_add(dst.len()).ok_or(TargetError::Fault)?;
        let src = self.mem.get(start..end).ok_or(TargetError::Fault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn write_memory(&mut self, _cpu: usize, addr: u64, src: &[u8]) -> TargetResult<()> {
        let start = usize::try_from(addr).map_err(|_| TargetError::Fault)?;
        let end = start.checked_add(src.len()).ok_or(TargetError::Fault)?;
        let dst = self.mem.get_mut(start..end).ok_or(TargetError::Fault)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn add_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()> {
        self.breakpoints.push((addr, hardware));
        Ok(())
    }
    fn remove_breakpoint(&mut self, addr: u64, hardware: bool) -> TargetResult<()> {
        self.breakpoints.retain(|b| *b != (addr, hardware));
        Ok(())
    }
    fn watch_support(&self) -> WatchSupport {
        WatchSupport {
            write: true,
            read: false,
            access: false,
        }
    }
    fn add_watchpoint(&mut self, cpu: usize, addr: u64, len: u64) -> TargetResult<()> {
        self.watchpoints.push((cpu, addr, len));
        Ok(())
    }
    fn remove_watchpoint(&mut self, cpu: usize, addr: u64, len: u64) -> TargetResult<()> {
        self.watchpoints.retain(|w| *w != (cpu, addr, len));
        Ok(())
    }
    fn watch_support_for(&self, cpu: usize) -> WatchSupport {
        if cpu == 1 {
            self.observing
        } else {
            self.watch_support()
        }
    }
    fn add_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        match kind {
            // The route a target written before the kinds existed takes.
            WatchKind::Write => self.add_watchpoint(cpu, addr, len),
            _ => {
                self.observed.push((cpu, kind, addr, len));
                Ok(())
            }
        }
    }
    fn remove_watchpoint_kind(
        &mut self,
        cpu: usize,
        kind: WatchKind,
        addr: u64,
        len: u64,
    ) -> TargetResult<()> {
        match kind {
            WatchKind::Write => self.remove_watchpoint(cpu, addr, len),
            _ => {
                self.observed.retain(|w| *w != (cpu, kind, addr, len));
                Ok(())
            }
        }
    }
    fn watch_stop_kind(&self) -> WatchKind {
        self.hit_kind
    }
    fn client_gone(&mut self) {
        self.gone += 1;
    }
    fn step(&mut self, cpu: usize) -> TargetResult<Stop> {
        self.steps += 1;
        if let Some((stop, kind)) = self.hit.take() {
            self.hit_kind = kind;
            return Ok(stop);
        }
        let slot = self.regs.get_mut(cpu).ok_or(TargetError::NoSuchCpu)?;
        let pc = u16::from_le_bytes([slot[2], slot[3]]).wrapping_add(1);
        slot[2..4].copy_from_slice(&pc.to_le_bytes());
        Ok(Stop {
            cpu,
            kind: StopKind::Trap,
        })
    }
    fn begin_resume(&mut self) {
        self.began += 1;
    }
    fn settle(&mut self) -> TargetResult<Option<Stop>> {
        self.settled += 1;
        Ok(self.hit.take().map(|(stop, kind)| {
            self.hit_kind = kind;
            stop
        }))
    }
    fn set_debug_halted(&mut self, halted: bool) {
        self.halted.push(halted);
    }
    fn resume(&mut self) -> TargetResult<Option<Stop>> {
        self.resumed += 1;
        if let Some((stop, kind)) = self.hit.take() {
            self.hit_kind = kind;
            return Ok(Some(stop));
        }
        if self.resumed >= 3 {
            Ok(Some(Stop {
                cpu: 0,
                kind: StopKind::Breakpoint { hardware: false },
            }))
        } else {
            Ok(None)
        }
    }
    fn monitor(&mut self, cpu: usize, command: &str) -> Option<String> {
        // The CPU is echoed, because which thread a monitor command was
        // typed on is the whole reason it is a parameter.
        (command == "ping").then(|| format!("pong from {cpu}\n"))
    }
}

/// The session tells the target when it has the machine stopped.
///
/// The producing half of the `DBGMCU` freeze path: `DBG_IWDG_STOP` means
/// "stopped when core is halted", and nothing below `host/` knows a
/// debugger has the core — a halt here is the run loop not being called.
/// So the level has to be *pushed*, once a turn, before
/// [`GdbServer::poll`] lets the machine move. This drives a real listener
/// over loopback because that is where the level is computed.
#[test]
fn a_session_tells_its_target_when_it_has_the_machine_stopped() {
    use crate::gdb::packet::frame;
    use crate::gdb::{GdbServer, Progress};
    use std::io::Write;

    let mut server = GdbServer::bind(":0").expect("bind");
    let addr = server.local_addr().expect("local_addr");
    let mut client = std::net::TcpStream::connect(addr).expect("connect");
    client.set_nodelay(true).expect("nodelay");
    let mut target = FakeTarget::new();

    /// Turn the session over until `target` has been told `want`, or give
    /// up. Bounded rather than a spin: a failure here must be a failing
    /// test, not a hung one.
    fn pump(server: &mut GdbServer, target: &mut FakeTarget, want: bool) -> bool {
        for _ in 0..200 {
            server.poll(target).expect("poll");
            if target.halted.last() == Some(&want) {
                return true;
            }
        }
        false
    }

    // Attached and sitting at the prompt: nothing has said `c`, so the
    // machine is stopped and the target is told so.
    assert!(pump(&mut server, &mut target, true), "{:?}", target.halted);

    // `c` — and the level has to be false *before* the slice runs, so the
    // last thing the target heard when `resume` was first called is the
    // release rather than the halt.
    let mut wire = Vec::new();
    frame(b"c", &mut wire);
    client.write_all(&wire).expect("write");
    assert!(pump(&mut server, &mut target, false), "{:?}", target.halted);
    assert!(target.resumed > 0, "the machine never ran");

    // Ctrl-C, which arrives as a bare 0x03 outside a packet.
    client.write_all(&[0x03]).expect("write");
    assert!(pump(&mut server, &mut target, true), "{:?}", target.halted);

    // And hanging up releases it, from the halted state it is in now: a
    // board whose watchdog stayed frozen after its debugger went away
    // would never reset again.
    drop(client);
    let mut detached = false;
    for _ in 0..200 {
        if server.poll(&mut target).expect("poll") == Progress::Detached {
            detached = true;
            break;
        }
    }
    assert!(detached, "the server never noticed the client hang up");
    assert_eq!(
        target.gone, 1,
        "a target is told once that its client went away"
    );
    assert_eq!(
        target.halted.last(),
        Some(&false),
        "a detach left the machine halted: {:?}",
        target.halted
    );
}

/// Send one packet and return everything the stub wrote, as text.
fn ask(stub: &mut Stub, target: &mut FakeTarget, packet: &[u8]) -> String {
    let mut wire = Vec::new();
    frame(packet, &mut wire);
    let mut framer = Framer::new();
    let mut out = Vec::new();
    for byte in wire {
        if let Some(event) = framer.push(byte) {
            stub.on_event(event, target, &mut out);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The payload of the last packet in a reply, acknowledgements stripped and
/// the wire encoding undone — so a test asserts on what GDB would see, not
/// on how many spaces the run-length encoder folded away.
fn payload(reply: &str) -> String {
    let start = reply.rfind('$').unwrap_or(0) + 1;
    let end = reply.rfind('#').unwrap_or(reply.len());
    let body = &reply.as_bytes()[start..end];
    let decoded = super::super::packet::decode_body(body).expect("a well-formed body");
    String::from_utf8_lossy(&decoded).into_owned()
}

#[test]
fn a_packet_is_acknowledged_before_it_is_answered() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let reply = ask(&mut stub, &mut target, b"?");
    assert!(reply.starts_with('+'), "{reply}");
    assert_eq!(payload(&reply), "T05thread:1;");
}

#[test]
fn negotiation_advertises_only_what_is_implemented() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let reply = payload(&ask(
        &mut stub,
        &mut target,
        b"qSupported:multiprocess+;swbreak+",
    ));
    for feature in [
        "PacketSize=",
        "qXfer:features:read+",
        "QStartNoAckMode+",
        "swbreak+",
        "vContSupported+",
    ] {
        assert!(reply.contains(feature), "{feature} missing from {reply}");
    }
    assert!(!reply.contains("multiprocess+"), "{reply}");
}

#[test]
fn no_ack_mode_takes_effect_after_its_own_reply() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let reply = ask(&mut stub, &mut target, b"QStartNoAckMode");
    assert!(reply.starts_with('+'), "the request itself is still acked");
    assert_eq!(payload(&reply), "OK");
    assert!(stub.acks_disabled());
    let next = ask(&mut stub, &mut target, b"?");
    assert!(!next.starts_with('+'), "{next}");
}

#[test]
fn registers_read_and_write_in_target_description_order() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"g")), "112200c0");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"p1")), "00c0");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"P1=34d0")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"g")), "112234d0");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Gdeadbeef")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"g")), "deadbeef");
    // A register that does not exist is an error, not a panic.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"p9")), "E16");
}

#[test]
fn memory_reads_and_both_kinds_of_write() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"m10,4")), "10111213");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"M10,2:aabb")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"m10,4")), "aabb1213");
    // The binary form, with a byte that has to be escaped on the wire.
    let mut packet = b"X20,2:".to_vec();
    packet.extend_from_slice(&[b'#', 0x7f]);
    assert_eq!(payload(&ask(&mut stub, &mut target, &packet)), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"m20,2")), "237f");
    // The probe GDB uses to find out whether `X` works at all.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"X0,0:")), "OK");
    // Off the end of memory: an error reply, and the session survives.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"mfff0,20")), "E05");
}

#[test]
fn cpus_are_threads_and_h_selects_between_them() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"qfThreadInfo")),
        "m1,2"
    );
    assert_eq!(payload(&ask(&mut stub, &mut target, b"qsThreadInfo")), "l");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"qC")), "QC1");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Hg2")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"qC")), "QC2");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"g")), "334400d0");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"T2")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"T9")), "E03");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Hg9")), "E03");
    let extra = payload(&ask(&mut stub, &mut target, b"qThreadExtraInfo,2"));
    let decoded = hex_decode(extra.as_bytes()).expect("hex");
    assert_eq!(String::from_utf8_lossy(&decoded), "cpu1 (cpu.fake)");
}

#[test]
fn the_target_description_is_served_in_pieces() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let xml = FAKE_ARCH.target_xml();
    let first = payload(&ask(
        &mut stub,
        &mut target,
        b"qXfer:features:read:target.xml:0,10",
    ));
    assert!(first.starts_with('m'), "{first}");
    assert_eq!(&first[1..], &xml[..0x10]);
    let mut whole = String::new();
    let mut offset = 0usize;
    loop {
        let request = format!("qXfer:features:read:target.xml:{offset:x},20");
        let reply = payload(&ask(&mut stub, &mut target, request.as_bytes()));
        let (tag, body) = reply.split_at(1);
        whole.push_str(body);
        offset += body.len();
        if tag == "l" {
            break;
        }
    }
    assert_eq!(whole, xml);
    // An annex that does not exist is an error, not an empty document.
    assert_eq!(
        payload(&ask(
            &mut stub,
            &mut target,
            b"qXfer:features:read:threads:0,10"
        )),
        "E00"
    );
}

/// A target that cannot describe itself must not be advertised as one
/// that can: GDB reads `qXfer:memory-map:read` exactly once, and a stub
/// that offers the object and then errors has told GDB the machine tried
/// to describe itself and failed.
#[test]
fn a_target_with_no_memory_map_never_offers_the_object() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let reply = payload(&ask(&mut stub, &mut target, b"qSupported:swbreak+"));
    assert!(!reply.contains("memory-map"), "{reply}");
    // And asking anyway is the error the target gave, not a panic and not
    // an empty document.
    assert_eq!(
        payload(&ask(
            &mut stub,
            &mut target,
            b"qXfer:memory-map:read::0,100"
        )),
        "E16"
    );
}

#[test]
fn a_memory_map_is_advertised_and_served_in_pieces() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    target.map = vec![
        MemRegion {
            kind: MemKind::Rom,
            start: 0,
            length: 0x1000,
        },
        MemRegion {
            kind: MemKind::Ram,
            start: 0x2000_0000,
            length: 0x8000,
        },
    ];
    let reply = payload(&ask(&mut stub, &mut target, b"qSupported:swbreak+"));
    assert!(reply.contains("qXfer:memory-map:read+"), "{reply}");

    let mut whole = String::new();
    let mut offset = 0usize;
    loop {
        let request = format!("qXfer:memory-map:read::{offset:x},20");
        let reply = payload(&ask(&mut stub, &mut target, request.as_bytes()));
        let (tag, body) = reply.split_at(1);
        whole.push_str(body);
        offset += body.len();
        if tag == "l" {
            break;
        }
    }
    assert!(whole.starts_with("<?xml"), "{whole}");
    assert!(whole.contains("<memory type=\"rom\" start=\"0x0\" length=\"0x1000\"/>"));
    assert!(
        whole.contains("<memory type=\"ram\" start=\"0x20000000\" length=\"0x8000\"/>"),
        "{whole}"
    );
    // This object's annex is empty. One that names a document is asking
    // for something that does not exist.
    assert_eq!(
        payload(&ask(
            &mut stub,
            &mut target,
            b"qXfer:memory-map:read:map.xml:0,10"
        )),
        "E00"
    );
}

/// A flash region is a `<memory>` element with a child, and a target with
/// no flash answers the three packets the way it answers any packet it
/// does not know: empty.
///
/// The empty reply is the load-bearing half. `E` would tell GDB a
/// programming sequence had started and failed, and GDB would report that
/// to a user who never asked for one — a stub that does not program flash
/// has to look like a stub that has never heard of the packet.
#[test]
fn a_flash_region_carries_a_blocksize_and_a_target_without_one_says_nothing() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    target.map = vec![MemRegion {
        kind: MemKind::Flash { blocksize: 0x1000 },
        start: 0x0800_0000,
        length: 0x2000,
    }];
    let mut whole = String::new();
    let mut offset = 0usize;
    loop {
        let request = format!("qXfer:memory-map:read::{offset:x},40");
        let reply = payload(&ask(&mut stub, &mut target, request.as_bytes()));
        let (tag, body) = reply.split_at(1);
        whole.push_str(body);
        offset += body.len();
        if tag == "l" {
            break;
        }
    }
    assert!(
        whole.contains(
            "<memory type=\"flash\" start=\"0x8000000\" length=\"0x2000\">\n    \
                 <property name=\"blocksize\">0x1000</property>\n  </memory>"
        ),
        "{whole}"
    );

    // `FakeTarget` implements none of the three, which is the default
    // every `DebugTarget` gets.
    for packet in [
        &b"vFlashErase:8000000,1000"[..],
        &b"vFlashWrite:8000000:\x01\x02"[..],
        &b"vFlashDone"[..],
    ] {
        assert_eq!(
            payload(&ask(&mut stub, &mut target, packet)),
            "",
            "{}",
            String::from_utf8_lossy(packet)
        );
    }
}

#[test]
fn breakpoints_and_watchpoints_land_where_they_are_supported() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z0,c000,1")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z1,c010,1")), "OK");
    // `Z0` and `Z1` are the same mechanism and different stop replies, so
    // which one was asked for reaches the target.
    assert_eq!(target.breakpoints, vec![(0xc000, false), (0xc010, true)]);
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z0,c000,1")), "OK");
    assert_eq!(target.breakpoints, vec![(0xc010, true)]);
    // A watchpoint carries the thread `H g` selected: its address is read
    // back through that CPU's space for as long as it is armed.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Hg2")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z2,20,4")), "OK");
    assert_eq!(target.watchpoints, vec![(1, 0x20, 4)]);
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Hg1")), "OK");
    // Read and access watchpoints are not supported, and say so the way
    // the protocol says so: an empty reply, not an error.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z3,20,4")), "");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z4,20,4")), "");
    // Malformed point packets are refused rather than parsed halfway.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z0,zz,1")), "E16");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z0")), "E16");
    // A condition list this stub never advertised is ignored rather than
    // refused: the breakpoint is still a breakpoint at that address.
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"Z0,c020,1;X3,010203")),
        "OK"
    );
    assert!(target.breakpoints.contains(&(0xc020, false)));
}

/// `Z3` and `Z4` reach a target on the thread whose processor can see a
/// read, and get the empty reply on one that cannot — on the same machine.
#[test]
fn read_and_access_watchpoints_are_offered_per_thread() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    target.observing = WatchSupport {
        write: true,
        read: true,
        access: true,
    };
    // Thread 1's processor reports nothing: refused, and nothing is armed.
    for packet in [&b"Z3,20,4"[..], b"Z4,20,4", b"z3,20,4", b"z4,20,4"] {
        assert_eq!(payload(&ask(&mut stub, &mut target, packet)), "");
    }
    assert!(target.observed.is_empty());
    // Thread 2's does.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Hg2")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z3,20,4")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z4,30,1")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z2,40,2")), "OK");
    assert_eq!(
        target.observed,
        vec![
            (1, WatchKind::Read, 0x20, 4),
            (1, WatchKind::Access, 0x30, 1)
        ]
    );
    assert_eq!(target.watchpoints, vec![(1, 0x40, 2)]);
    // A kind of zero is still a byte, as it is for `Z2`.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z3,50,0")), "OK");
    assert_eq!(target.observed.last(), Some(&(1, WatchKind::Read, 0x50, 1)));
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z3,50,0")), "OK");
    // Removal names the kind: `z4` on the read watchpoint's range leaves it.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z4,20,4")), "OK");
    assert_eq!(target.observed.len(), 2);
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z3,20,4")), "OK");
    assert_eq!(target.observed, vec![(1, WatchKind::Access, 0x30, 1)]);
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z4,30,1")), "OK");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"z2,40,2")), "OK");
    assert!(target.observed.is_empty() && target.watchpoints.is_empty());
    // Only the watchpoint types exist past `Z1`.
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z5,20,4")), "");
}

/// The stop reply says which kind of watchpoint was hit, by the name the
/// protocol gives each: `watch`, `rwatch`, `awatch`, then the data address.
#[test]
fn a_watchpoint_stop_is_named_for_its_kind() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let stop = |cpu, addr| Stop {
        cpu,
        kind: StopKind::Watchpoint { addr },
    };
    for (kind, name) in [
        (WatchKind::Read, "rwatch"),
        (WatchKind::Access, "awatch"),
        (WatchKind::Write, "watch"),
    ] {
        // From a continue…
        target.hit = Some((stop(1, 0x1f0), kind));
        assert_eq!(ask(&mut stub, &mut target, b"c"), "+");
        let mut out = Vec::new();
        stub.drive(&mut target, &mut out);
        let reply = String::from_utf8_lossy(&out).into_owned();
        assert_eq!(payload(&reply), format!("T05thread:2;{name}:1f0;"));
        assert!(!stub.is_running());
        // …which `?` repeats, whatever the target has stopped for since.
        target.hit_kind = WatchKind::Write;
        assert_eq!(
            payload(&ask(&mut stub, &mut target, b"?")),
            format!("T05thread:2;{name}:1f0;")
        );
        // …and from a step.
        target.hit = Some((stop(0, 0x20), kind));
        assert_eq!(
            payload(&ask(&mut stub, &mut target, b"s")),
            format!("T05thread:1;{name}:20;")
        );
    }
    // A stop that is not a watchpoint does not ask the target for a kind.
    target.hit_kind = WatchKind::Access;
    assert_eq!(payload(&ask(&mut stub, &mut target, b"s")), "T05thread:1;");
}

#[test]
fn a_stop_reply_names_a_breakpoint_only_to_a_client_that_asked() {
    // The GDB manual's "Stop Reply Packets": `swbreak` and `hwbreak` are
    // sent only when the client offered them in its own `qSupported`.
    // Sending one unasked is a reason an older client may reject.
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"Z0,c000,1")), "OK");
    stub.last_stop = Stop {
        cpu: 0,
        kind: StopKind::Breakpoint { hardware: false },
    };
    assert_eq!(payload(&ask(&mut stub, &mut target, b"?")), "T05thread:1;");

    // Now negotiate, and the same stop says why it happened.
    let mut stub = Stub::new();
    assert!(
        payload(&ask(
            &mut stub,
            &mut target,
            b"qSupported:multiprocess+;swbreak+;hwbreak+"
        ))
        .contains("swbreak+")
    );
    stub.last_stop = Stop {
        cpu: 0,
        kind: StopKind::Breakpoint { hardware: false },
    };
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"?")),
        "T05thread:1;swbreak:;"
    );
    stub.last_stop = Stop {
        cpu: 0,
        kind: StopKind::Breakpoint { hardware: true },
    };
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"?")),
        "T05thread:1;hwbreak:;",
        "a `Z1` is reported as the hardware breakpoint it was"
    );
}

#[test]
fn continue_runs_until_the_target_reports_a_stop() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    // Negotiate first, so the stop reply is allowed to say *why* it
    // stopped — see `a_stop_reply_names_a_breakpoint_only_to_a_client_that_asked`.
    ask(&mut stub, &mut target, b"qSupported:swbreak+;hwbreak+");
    // `c` has no reply of its own.
    assert_eq!(ask(&mut stub, &mut target, b"c"), "+");
    assert!(stub.is_running());
    assert_eq!(target.began, 1);
    let mut out = Vec::new();
    stub.drive(&mut target, &mut out);
    stub.drive(&mut target, &mut out);
    assert!(out.is_empty(), "no stop yet");
    stub.drive(&mut target, &mut out);
    assert_eq!(
        payload(&String::from_utf8_lossy(&out)),
        "T05thread:1;swbreak:;"
    );
    assert!(!stub.is_running());
}

#[test]
fn ctrl_c_while_running_stops_with_sigint() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    ask(&mut stub, &mut target, b"c");
    let mut out = Vec::new();
    stub.on_event(Event::Interrupt, &mut target, &mut out);
    assert!(out.is_empty(), "the interrupt itself is silent");
    stub.drive(&mut target, &mut out);
    assert_eq!(payload(&String::from_utf8_lossy(&out)), "T02thread:1;");
    assert!(!stub.is_running());
}

#[test]
fn ctrl_c_settles_the_target_and_reports_a_stop_met_on_the_way() {
    // The run ends at the interrupt, and the client reads registers and
    // steps next: the target is asked to stand where its clock says before
    // the stop reply goes out.
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    ask(&mut stub, &mut target, b"c");
    let mut out = Vec::new();
    stub.drive(&mut target, &mut out);
    assert_eq!(
        (target.resumed, target.settled),
        (1, 0),
        "a slice settles nothing"
    );
    stub.on_event(Event::Interrupt, &mut target, &mut out);
    stub.drive(&mut target, &mut out);
    assert_eq!(payload(&String::from_utf8_lossy(&out)), "T02thread:1;");
    assert_eq!((target.resumed, target.settled), (1, 1));

    // A watched access the target makes while settling is the one stop
    // reply the client gets, in place of the interrupt and not beside it.
    ask(&mut stub, &mut target, b"c");
    target.hit = Some((
        Stop {
            cpu: 1,
            kind: StopKind::Watchpoint { addr: 0x40 },
        },
        WatchKind::Read,
    ));
    let mut out = Vec::new();
    stub.on_event(Event::Interrupt, &mut target, &mut out);
    stub.drive(&mut target, &mut out);
    assert_eq!(
        payload(&String::from_utf8_lossy(&out)),
        "T05thread:2;rwatch:40;"
    );
    assert!(!stub.is_running());
    assert_eq!((target.resumed, target.settled), (1, 2));
    // The interrupt is spent: the next continue runs.
    ask(&mut stub, &mut target, b"c");
    let mut out = Vec::new();
    stub.drive(&mut target, &mut out);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(target.resumed, 2);
}

/// The GDB manual, "Interrupts": "Interrupts received while the program
/// is stopped are queued and the program will be interrupted when it is
/// resumed next time."
///
/// The stub used to answer one with a stop reply on the spot. The client
/// was not waiting for one, so it took it for the answer to its next
/// packet — here a `g` — and every reply after that was one out of step.
#[test]
fn ctrl_c_while_stopped_is_queued_rather_than_answered() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut out = Vec::new();
    stub.on_event(Event::Interrupt, &mut target, &mut out);
    assert!(out.is_empty(), "nobody asked: {out:?}");
    // The next request gets its own reply and nothing else.
    assert_eq!(ask(&mut stub, &mut target, b"g"), "+$112200c0#b9");

    // And the interrupt is owed to the next resume: no slice runs.
    assert_eq!(ask(&mut stub, &mut target, b"c"), "+");
    assert!(stub.is_running());
    let mut out = Vec::new();
    stub.drive(&mut target, &mut out);
    assert_eq!(payload(&String::from_utf8_lossy(&out)), "T02thread:1;");
    assert!(!stub.is_running());
    assert_eq!(target.resumed, 0, "interrupted before it ran");

    // Paid once. The continue after that runs.
    assert_eq!(ask(&mut stub, &mut target, b"c"), "+");
    let mut out = Vec::new();
    stub.drive(&mut target, &mut out);
    assert!(out.is_empty());
    assert_eq!(target.resumed, 1);
}

#[test]
fn a_queued_ctrl_c_interrupts_a_step_too() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut out = Vec::new();
    stub.on_event(Event::Interrupt, &mut target, &mut out);
    assert!(out.is_empty());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"s")), "T02thread:1;");
    assert_eq!(target.steps, 0, "a step is a resume");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"s")), "T05thread:1;");
    assert_eq!(target.steps, 1);
}

#[test]
fn stepping_works_through_both_spellings() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    assert_eq!(payload(&ask(&mut stub, &mut target, b"s")), "T05thread:1;");
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"vCont;s:1")),
        "T05thread:1;"
    );
    assert_eq!(target.steps, 2);
    assert_eq!(payload(&ask(&mut stub, &mut target, b"g")), "112202c0");
    assert_eq!(
        payload(&ask(&mut stub, &mut target, b"vCont?")),
        "vCont;c;C;s;S;t"
    );
    assert_eq!(ask(&mut stub, &mut target, b"vCont;c"), "+");
    assert!(stub.is_running());
}

#[test]
fn a_continue_with_an_address_moves_the_program_counter() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    ask(&mut stub, &mut target, b"cbeef");
    assert_eq!(payload(&ask(&mut stub, &mut target, b"p1")), "efbe");
}

#[test]
fn monitor_commands_reach_the_target() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut request = b"qRcmd,".to_vec();
    push_hex(&mut request, b"ping");
    let reply = ask(&mut stub, &mut target, &request);
    // "pong from 0\n": the reply carries the thread `H g` had selected.
    assert!(reply.contains("$O706f6e672066726f6d20300a#"), "{reply}");
    assert_eq!(payload(&reply), "OK");
    let mut unknown = b"qRcmd,".to_vec();
    push_hex(&mut unknown, b"nope");
    assert_eq!(payload(&ask(&mut stub, &mut target, &unknown)), "");
}

#[test]
fn detach_and_kill_are_distinguishable() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut wire = Vec::new();
    frame(b"D", &mut wire);
    let mut framer = Framer::new();
    let mut out = Vec::new();
    let mut outcome = Outcome::Continue;
    for byte in wire {
        if let Some(event) = framer.push(byte) {
            outcome = stub.on_event(event, &mut target, &mut out);
        }
    }
    assert_eq!(outcome, Outcome::Detach);
    assert_eq!(payload(&String::from_utf8_lossy(&out)), "OK");

    let mut kill = Vec::new();
    frame(b"k", &mut kill);
    let mut out = Vec::new();
    let mut outcome = Outcome::Continue;
    for byte in kill {
        if let Some(event) = framer.push(byte) {
            outcome = stub.on_event(event, &mut target, &mut out);
        }
    }
    assert_eq!(outcome, Outcome::Kill);
    assert_eq!(out, b"+", "`k` has no reply");
}

#[test]
fn an_unknown_packet_gets_the_empty_reply() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    for packet in [
        &b"vFile:open:2f746d70,0,0"[..],
        b"qTStatus",
        b"qOffsets",
        b"\x7f\xff",
    ] {
        assert_eq!(
            payload(&ask(&mut stub, &mut target, packet)),
            "",
            "{packet:?}"
        );
    }
}

#[test]
fn a_corrupt_packet_is_refused_and_the_good_one_after_it_is_answered() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut framer = Framer::new();
    let mut out = Vec::new();
    for byte in b"$?#00" {
        if let Some(event) = framer.push(*byte) {
            stub.on_event(event, &mut target, &mut out);
        }
    }
    assert_eq!(out, b"-");
    out.clear();
    let mut good = Vec::new();
    frame(b"?", &mut good);
    for byte in good {
        if let Some(event) = framer.push(byte) {
            stub.on_event(event, &mut target, &mut out);
        }
    }
    assert_eq!(payload(&String::from_utf8_lossy(&out)), "T05thread:1;");
}

#[test]
fn arbitrary_bytes_from_the_wire_never_panic() {
    // The socket is untrusted input and this is the parser on it. A
    // deterministic pseudo-random stream stands in for a `fuzz/` target,
    // which cannot live in the same file as the code it fuzzes: the point
    // is that no sequence of bytes reaches an index, a slice or a
    // conversion that can abort.
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let mut framer = Framer::new();
    let mut out = Vec::new();
    // xorshift64*, seeded so a failure is reproducible.
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // A mixture of pure noise and plausible packet fragments, because pure
    // noise almost never produces a valid checksum and would only ever
    // exercise the rejection path.
    let seeds: &[&[u8]] = &[
        b"$m",
        b"$M",
        b"$X",
        b"$Z",
        b"$z",
        b"$q",
        b"$Q",
        b"$v",
        b"$H",
        b"$p",
        b"$P",
        b"$G",
        b"#",
        b",",
        b":",
        b";",
        b"*",
        b"}",
        b"ffffffffffffffffffff",
    ];
    for i in 0..200_000u32 {
        let r = next();
        if i % 5 == 0 {
            let seed = seeds[(r as usize) % seeds.len()];
            for byte in seed {
                if let Some(event) = framer.push(*byte) {
                    stub.on_event(event, &mut target, &mut out);
                }
            }
        } else if let Some(event) = framer.push(r as u8) {
            stub.on_event(event, &mut target, &mut out);
        }
        out.clear();
    }
}

#[test]
fn a_negative_acknowledgement_resends_the_last_reply() {
    let (mut stub, mut target) = (Stub::new(), FakeTarget::new());
    let first = ask(&mut stub, &mut target, b"?");
    let mut out = Vec::new();
    stub.on_event(Event::Nak, &mut target, &mut out);
    assert_eq!(
        String::from_utf8_lossy(&out),
        first.trim_start_matches('+').to_string()
    );
}
