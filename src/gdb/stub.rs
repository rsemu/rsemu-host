//! The protocol itself: one packet in, one reply out.
//!
//! [`Stub`] is a pure state machine over a [`DebugTarget`]. It owns no socket
//! and no machine, which is what makes the whole protocol testable without
//! either — see the tests at the bottom of this file, which drive a fake target
//! through a complete session.
//!
//! # What is implemented
//!
//! | Packet | Meaning |
//! | --- | --- |
//! | `?` | why the target is stopped |
//! | `g` `G` | read and write the whole register file |
//! | `p` `P` | one register |
//! | `m` `M` `X` | read and write memory, hex and binary |
//! | `c` `C` `s` `S` `vCont` | continue and step, per thread |
//! | `Z0` `z0` `Z1` `z1` | breakpoints, software and hardware |
//! | `Z2` `z2` | write watchpoints, on the selected thread's space |
//! | `Z3` `z3` `Z4` `z4` | read and access watchpoints, where the target can see a read |
//! | `H` `qC` `qfThreadInfo` `qsThreadInfo` `T` `qThreadExtraInfo` | CPUs as threads |
//! | `qSupported` `qXfer:features:read` | negotiation and the target description |
//! | `qXfer:memory-map:read` | what is mapped where, when the target can say |
//! | `vFlashErase` `vFlashWrite` `vFlashDone` | `load` into a range the map called flash |
//! | `QStartNoAckMode` | drop the `+`/`-` handshake |
//! | `qRcmd` | the `monitor` command, answered for the selected thread |
//! | `qAttached` `qSymbol` `!` | the attach handshake |
//! | `k` `D` | kill and detach |
//!
//! Anything else gets an empty reply, which is the protocol's "I do not know
//! that packet" and is what GDB expects for everything it probes. That list is
//! not a guess: `RSEMU_GDB_DEBUG_REMOTE=1 cargo test --test gdb_real_client`
//! in rsemu (and `--test gdb_watch a_real_gdb` here, for the watchpoint
//! packets) prints every packet a real GDB sends over a whole session, and the only two
//! it sends that end up here are `vMustReplyEmpty` and `qTStatus`, both of
//! which are *supposed* to be answered this way.
//!
//! # A stop reply says only what the client asked to hear
//!
//! `swbreak` and `hwbreak` post-date the protocol, so a stop reply may name one
//! **only** when the client offered it in its own `qSupported` — the manual is
//! explicit, and a client that never asked is entitled to treat an unknown stop
//! reason as a malformed packet. What we advertise says we *can* report them;
//! what the client advertises says it will understand them, and the two are
//! tracked separately.
//!
//! # Sources
//!
//! The GDB manual's "Remote Protocol" appendix: Packets, Stop Reply Packets,
//! General Query Packets, and Tracepoint/`vCont` sections.

use super::packet::{
    ACK, Event, NAK, frame, hex_decode, parse_hex_u64, parse_hex_usize, push_hex, push_hex_u8,
    push_hex_u64,
};
use super::target::{DebugTarget, Stop, StopKind, TargetError, WatchKind, memory_map_xml};

/// What the caller should do once the stub has processed an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Carry on.
    Continue,
    /// The client sent `D`: it is finished, but the machine should keep going.
    Detach,
    /// The client sent `k`: shut the machine down.
    Kill,
}

/// Which thread a `c`/`s`/`g` applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadSel {
    /// `0` — any thread; the stub picks the first.
    Any,
    /// `-1` — all threads.
    All,
    /// A one-based thread id, as CPU index.
    One(usize),
}

impl ThreadSel {
    /// Parse a thread id as it appears after `H` or in a `vCont` action.
    fn parse(text: &[u8]) -> Option<ThreadSel> {
        // Multiprocess syntax (`p<pid>.<tid>`) is not advertised, but GDB will
        // still send a bare `p1.1` in some configurations; take the tid.
        let text = match text.split(|b| *b == b'.').next_back() {
            Some(tail) if text.first() == Some(&b'p') => tail,
            _ => text,
        };
        if text == b"-1" {
            return Some(ThreadSel::All);
        }
        let id = parse_hex_u64(text)?;
        if id == 0 {
            return Some(ThreadSel::Any);
        }
        usize::try_from(id - 1).ok().map(ThreadSel::One)
    }

    /// The CPU index this selects, given a fallback for "any" and "all".
    fn cpu(self, fallback: usize) -> usize {
        match self {
            ThreadSel::One(i) => i,
            _ => fallback,
        }
    }
}

/// The GDB remote protocol, as a state machine.
#[derive(Debug)]
pub struct Stub {
    /// Whether the `+`/`-` handshake is still in force.
    no_ack: bool,
    /// Set once `QStartNoAckMode` has been answered, so the flag flips *after*
    /// that reply's own acknowledgement.
    no_ack_pending: bool,
    /// Whether the machine should be advancing.
    running: bool,
    /// The thread `g`, `p`, `m` and friends apply to.
    query_thread: usize,
    /// The thread `c` and `s` apply to when the packet does not say.
    cont_thread: ThreadSel,
    /// Ctrl-C arrived and has not been answered yet: either the target is
    /// running and the next [`Stub::drive`] stops it, or it was stopped and
    /// the interrupt is queued for the next resume.
    interrupt_pending: bool,
    /// Whether the client said `swbreak+` in its `qSupported`.
    ///
    /// The GDB manual is explicit that a stop reply may only carry `swbreak`
    /// or `hwbreak` when the client asked for it ("Stop Reply Packets"): the
    /// reasons post-date the protocol, and a client that has not asked for one
    /// is entitled to treat an unknown reason as a malformed packet. Real GDB
    /// always asks; an older one, or a client of our own, does not have to.
    client_swbreak: bool,
    /// Whether the client said `hwbreak+`.
    client_hwbreak: bool,
    /// Why the target last stopped, for `?`.
    last_stop: Stop,
    /// Which kind of watchpoint `last_stop` was, when it was one: the name
    /// its stop reply carries.
    last_watch: WatchKind,
    /// The last packet sent, for a `-` retransmission.
    last_sent: Vec<u8>,
}

impl Default for Stub {
    fn default() -> Self {
        Stub::new()
    }
}

impl Stub {
    /// A stub for a freshly accepted connection: acknowledgements on, target
    /// halted, thread 1 selected.
    #[must_use]
    pub fn new() -> Stub {
        Stub {
            no_ack: false,
            no_ack_pending: false,
            running: false,
            query_thread: 0,
            cont_thread: ThreadSel::Any,
            interrupt_pending: false,
            client_swbreak: false,
            client_hwbreak: false,
            last_stop: Stop {
                cpu: 0,
                kind: StopKind::Trap,
            },
            last_watch: WatchKind::Write,
            last_sent: Vec::new(),
        }
    }

    /// Whether the client has asked the machine to run.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Whether the `+`/`-` handshake has been turned off.
    #[must_use]
    pub const fn acks_disabled(&self) -> bool {
        self.no_ack
    }

    /// Frame `payload` into `out` and remember it in case of a `-`.
    fn send(&mut self, payload: &[u8], out: &mut Vec<u8>) {
        self.last_sent.clear();
        frame(payload, &mut self.last_sent);
        out.extend_from_slice(&self.last_sent);
    }

    fn send_ok(&mut self, out: &mut Vec<u8>) {
        self.send(b"OK", out);
    }

    fn send_empty(&mut self, out: &mut Vec<u8>) {
        self.send(b"", out);
    }

    fn send_error(&mut self, error: &TargetError, out: &mut Vec<u8>) {
        let mut payload = vec![b'E'];
        push_hex_u8(&mut payload, error.code());
        self.send(&payload, out);
    }

    /// An `O` packet: text for the user's GDB console.
    fn send_console(&mut self, text: &str, out: &mut Vec<u8>) {
        let mut payload = vec![b'O'];
        push_hex(&mut payload, text.as_bytes());
        self.send(&payload, out);
    }

    /// The stop reply for [`Stub::last_stop`].
    fn send_stop(&mut self, out: &mut Vec<u8>) {
        let stop = self.last_stop;
        let mut payload = vec![b'T'];
        push_hex_u8(&mut payload, stop.signal());
        payload.extend_from_slice(b"thread:");
        push_hex_u64(&mut payload, stop.cpu as u64 + 1);
        payload.push(b';');
        match stop.kind {
            StopKind::Breakpoint { hardware: false } if self.client_swbreak => {
                payload.extend_from_slice(b"swbreak:;");
            }
            StopKind::Breakpoint { hardware: true } if self.client_hwbreak => {
                payload.extend_from_slice(b"hwbreak:;");
            }
            StopKind::Breakpoint { .. } => {}
            StopKind::Watchpoint { addr } => {
                // `watch`, `rwatch` or `awatch`, then the data address.
                payload.extend_from_slice(self.last_watch.stop_reason().as_bytes());
                payload.push(b':');
                push_hex_u64(&mut payload, addr);
                payload.push(b';');
            }
            StopKind::Trap | StopKind::Interrupt => {}
        }
        self.send(&payload, out);
    }

    /// Take a stop the target reported from a step or a resume.
    fn stopped(&mut self, stop: Stop, target: &dyn DebugTarget) {
        self.running = false;
        self.query_thread = stop.cpu;
        self.last_stop = stop;
        if matches!(stop.kind, StopKind::Watchpoint { .. }) {
            self.last_watch = target.watch_stop_kind();
        }
    }

    /// Process one framer event.
    pub fn on_event(
        &mut self,
        event: Event,
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        match event {
            Event::Corrupt => {
                if !self.no_ack {
                    out.push(NAK);
                }
                Outcome::Continue
            }
            Event::Ack => Outcome::Continue,
            Event::Nak => {
                // The peer did not understand the last reply. Send it again;
                // this is the whole point of keeping a copy.
                let again = self.last_sent.clone();
                out.extend_from_slice(&again);
                Outcome::Continue
            }
            Event::Interrupt => {
                // Running or not, the interrupt is only *noted* here. While
                // the target runs, `drive` turns it into a stop reply at the
                // next slice. While it is stopped there is nothing to send:
                // the client is not waiting for a stop reply, so one sent now
                // would be read as the answer to whatever it asks next and
                // every reply after it would be one packet out of step. That
                // is not a contrived case — it is what happens when the user
                // presses Ctrl-C in the instant a breakpoint is being
                // reported. The GDB manual, "Interrupts": "Interrupts received
                // while the program is stopped are queued and the program will
                // be interrupted when it is resumed next time."
                self.interrupt_pending = true;
                Outcome::Continue
            }
            Event::Packet(payload) => {
                if !self.no_ack {
                    out.push(ACK);
                }
                let outcome = self.dispatch(&payload, target, out);
                if self.no_ack_pending {
                    self.no_ack_pending = false;
                    self.no_ack = true;
                }
                outcome
            }
        }
    }

    /// Advance the machine one slice, if the client asked it to run.
    ///
    /// Separate from [`Stub::on_event`] because the caller has to interleave
    /// the two: this is what lets a Ctrl-C arrive while the guest is running.
    pub fn drive(&mut self, target: &mut dyn DebugTarget, out: &mut Vec<u8>) -> Outcome {
        if !self.running {
            return Outcome::Continue;
        }
        if self.interrupt_pending {
            self.interrupt_pending = false;
            self.running = false;
            // The run ends here, and the client's next packets read
            // registers and step: the target is asked to stand where its
            // clock says first. A stop it meets on the way is the answer to
            // this resume — one reply, and the client that sent Ctrl-C is
            // waiting for exactly one — and the interrupt has done what it
            // was for.
            match target.settle() {
                Ok(Some(stop)) => self.stopped(stop, target),
                Ok(None) => {
                    self.last_stop = Stop {
                        cpu: self.cont_thread.cpu(self.query_thread),
                        kind: StopKind::Interrupt,
                    };
                }
                Err(e) => {
                    let text = format!("rsemu: the machine stopped: {e}\n");
                    self.send_console(&text, out);
                    self.last_stop = Stop {
                        cpu: self.query_thread,
                        kind: StopKind::Trap,
                    };
                }
            }
            self.send_stop(out);
            return Outcome::Continue;
        }
        match target.resume() {
            Ok(None) => {}
            Ok(Some(stop)) => {
                self.stopped(stop, target);
                self.send_stop(out);
            }
            Err(e) => {
                // The machine itself failed — a scheduler that cannot advance,
                // a device that refused to save. Stopping and saying so beats
                // spinning on the same error every slice.
                self.running = false;
                let text = format!("rsemu: the machine stopped: {e}\n");
                self.send_console(&text, out);
                self.last_stop = Stop {
                    cpu: self.query_thread,
                    kind: StopKind::Trap,
                };
                self.send_stop(out);
            }
        }
        Outcome::Continue
    }

    // -- dispatch ----------------------------------------------------------

    fn dispatch(
        &mut self,
        packet: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some((&head, rest)) = packet.split_first() else {
            // An empty packet is not a request; GDB never sends one.
            self.send_empty(out);
            return Outcome::Continue;
        };
        match head {
            b'?' => {
                self.send_stop(out);
                Outcome::Continue
            }
            b'!' => {
                // Extended mode: accepted, though `R` (restart) is not offered.
                self.send_ok(out);
                Outcome::Continue
            }
            b'g' => self.read_registers(target, out),
            b'G' => self.write_registers(rest, target, out),
            b'p' => self.read_one_register(rest, target, out),
            b'P' => self.write_one_register(rest, target, out),
            b'm' => self.read_memory(rest, target, out),
            b'M' => self.write_memory_hex(rest, target, out),
            b'X' => self.write_memory_binary(rest, target, out),
            b'c' | b'C' => self.resume_packet(head, rest, target, out),
            b's' | b'S' => self.step_packet(head, rest, target, out),
            b'v' => self.v_packet(rest, target, out),
            b'H' => self.set_thread(rest, target, out),
            b'T' => self.thread_alive(rest, target, out),
            b'Z' => self.insert_point(rest, target, out),
            b'z' => self.remove_point(rest, target, out),
            b'q' | b'Q' => self.query(head, rest, target, out),
            b'D' => {
                self.running = false;
                self.send_ok(out);
                Outcome::Detach
            }
            b'k' => {
                self.running = false;
                // `k` has no reply, by specification.
                Outcome::Kill
            }
            _ => {
                self.send_empty(out);
                Outcome::Continue
            }
        }
    }

    // -- registers ---------------------------------------------------------

    fn read_registers(&mut self, target: &mut dyn DebugTarget, out: &mut Vec<u8>) -> Outcome {
        match target.read_registers(self.query_thread) {
            Ok(bytes) => {
                let mut payload = Vec::with_capacity(bytes.len() * 2);
                push_hex(&mut payload, &bytes);
                self.send(&payload, out);
            }
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn write_registers(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(bytes) = hex_decode(rest) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        match target.write_registers(self.query_thread, &bytes) {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn read_one_register(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(index) = parse_hex_usize(rest) else {
            self.send_error(&TargetError::NoSuchRegister, out);
            return Outcome::Continue;
        };
        match target.read_register(self.query_thread, index) {
            Ok(bytes) => {
                let mut payload = Vec::with_capacity(bytes.len() * 2);
                push_hex(&mut payload, &bytes);
                self.send(&payload, out);
            }
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn write_one_register(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(split) = rest.iter().position(|b| *b == b'=') else {
            self.send_error(&TargetError::NoSuchRegister, out);
            return Outcome::Continue;
        };
        let (number, value) = rest.split_at(split);
        let value = value.get(1..).unwrap_or(&[]);
        let Some(index) = parse_hex_usize(number) else {
            self.send_error(&TargetError::NoSuchRegister, out);
            return Outcome::Continue;
        };
        let Some(bytes) = hex_decode(value) else {
            self.send_error(&TargetError::NoSuchRegister, out);
            return Outcome::Continue;
        };
        match target.write_register(self.query_thread, index, &bytes) {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    // -- memory ------------------------------------------------------------

    /// Split `addr,len` and reject anything that would allocate absurdly.
    fn parse_range(rest: &[u8]) -> Option<(u64, usize)> {
        let comma = rest.iter().position(|b| *b == b',')?;
        let addr = parse_hex_u64(rest.get(..comma)?)?;
        let len = parse_hex_usize(rest.get(comma + 1..)?)?;
        // The advertised PacketSize bounds a reply; anything larger is either a
        // confused client or a hostile one.
        if len > super::packet::MAX_PACKET / 2 {
            return None;
        }
        Some((addr, len))
    }

    fn read_memory(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some((addr, len)) = Self::parse_range(rest) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let mut buf = vec![0u8; len];
        match target.read_memory(self.query_thread, addr, &mut buf) {
            Ok(()) => {
                let mut payload = Vec::with_capacity(len * 2);
                push_hex(&mut payload, &buf);
                self.send(&payload, out);
            }
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn write_memory_hex(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(colon) = rest.iter().position(|b| *b == b':') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let (range, data) = rest.split_at(colon);
        let data = data.get(1..).unwrap_or(&[]);
        let (Some((addr, len)), Some(bytes)) = (Self::parse_range(range), hex_decode(data)) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        if bytes.len() != len {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        }
        match target.write_memory(self.query_thread, addr, &bytes) {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn write_memory_binary(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(colon) = rest.iter().position(|b| *b == b':') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let (range, data) = rest.split_at(colon);
        let data = data.get(1..).unwrap_or(&[]);
        let Some((addr, len)) = Self::parse_range(range) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        // `X<addr>,0:` is how GDB asks whether binary writes work at all.
        if len == 0 {
            self.send_ok(out);
            return Outcome::Continue;
        }
        if data.len() != len {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        }
        match target.write_memory(self.query_thread, addr, data) {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    // -- flash programming -------------------------------------------------

    /// `vFlashErase:<addr>,<length>` — erase the blocks that range touches.
    ///
    /// The length is a *sector* length rather than a packet length, so it is
    /// not run through [`Stub::parse_range`]'s packet-size cap: erasing a
    /// megabyte in one request is ordinary.
    fn flash_erase(
        &mut self,
        args: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(comma) = args.iter().position(|b| *b == b',') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let (Some(addr), Some(len)) = (
            parse_hex_u64(&args[..comma]),
            parse_hex_u64(args.get(comma + 1..).unwrap_or(&[])),
        ) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        match target.flash_erase(self.query_thread, addr, len) {
            Ok(()) => self.send_ok(out),
            Err(TargetError::Unsupported) => self.send_empty(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    /// `vFlashWrite:<addr>:<binary>` — program bytes into an erased range.
    ///
    /// The payload is binary rather than hex and has already been unescaped by
    /// the framer, exactly as `X`'s is. Its length is whatever is left of the
    /// packet: unlike `X` there is no count to check it against, which is the
    /// protocol's own choice and why a truncated write cannot be detected
    /// here.
    fn flash_write(
        &mut self,
        args: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(colon) = args.iter().position(|b| *b == b':') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let Some(addr) = parse_hex_u64(&args[..colon]) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let data = args.get(colon + 1..).unwrap_or(&[]);
        match target.flash_write(self.query_thread, addr, data) {
            Ok(()) => self.send_ok(out),
            Err(TargetError::Unsupported) => self.send_empty(out),
            // The protocol's own word for it, and the reason
            // `TargetError::NotFlash` is a variant of its own: GDB turns this
            // into "flash memory operation on non-flash memory" and names the
            // address, where an errno would have it report a bus error.
            Err(TargetError::NotFlash) => self.send(b"E.memtype", out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    // -- execution ---------------------------------------------------------

    /// The address a `c`/`s` packet optionally carries, and where it starts.
    fn resume_address(head: u8, rest: &[u8]) -> Option<u64> {
        // `c[addr]`, `s[addr]`, `C sig[;addr]`, `S sig[;addr]`.
        let tail = if head == b'C' || head == b'S' {
            let semi = rest.iter().position(|b| *b == b';')?;
            rest.get(semi + 1..)?
        } else {
            rest
        };
        if tail.is_empty() {
            None
        } else {
            parse_hex_u64(tail)
        }
    }

    /// Move a CPU's program counter, for the `c addr` form.
    fn set_pc(target: &mut dyn DebugTarget, cpu: usize, addr: u64) -> Result<(), TargetError> {
        let arch = target.arch(cpu)?;
        let reg = *arch.regs.get(arch.pc).ok_or(TargetError::NoSuchRegister)?;
        let bytes = addr.to_le_bytes();
        let value = bytes.get(..reg.bytes).ok_or(TargetError::NoSuchRegister)?;
        target.write_register(cpu, arch.pc, value)
    }

    fn resume_packet(
        &mut self,
        head: u8,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let cpu = self.cont_thread.cpu(self.query_thread);
        if let Some(addr) = Self::resume_address(head, rest)
            && let Err(e) = Self::set_pc(target, cpu, addr)
        {
            self.send_error(&e, out);
            return Outcome::Continue;
        }
        target.begin_resume();
        // `interrupt_pending` is deliberately left alone: one queued while
        // the target was stopped is owed to this resume, and `drive` pays it.
        self.running = true;
        // No reply: the next thing this connection sends is a stop reply.
        Outcome::Continue
    }

    fn step_packet(
        &mut self,
        head: u8,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let cpu = self.cont_thread.cpu(self.query_thread);
        if let Some(addr) = Self::resume_address(head, rest)
            && let Err(e) = Self::set_pc(target, cpu, addr)
        {
            self.send_error(&e, out);
            return Outcome::Continue;
        }
        self.do_step(cpu, target, out);
        Outcome::Continue
    }

    fn do_step(&mut self, cpu: usize, target: &mut dyn DebugTarget, out: &mut Vec<u8>) {
        // A step is a resume, so a queued interrupt is owed to it exactly as
        // it is to a continue: the stop is reported and nothing runs.
        if self.interrupt_pending {
            self.interrupt_pending = false;
            self.running = false;
            self.last_stop = Stop {
                cpu,
                kind: StopKind::Interrupt,
            };
            self.send_stop(out);
            return;
        }
        match target.step(cpu) {
            Ok(stop) => {
                self.stopped(stop, target);
                self.send_stop(out);
            }
            Err(e) => self.send_error(&e, out),
        }
    }

    fn v_packet(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        if rest == b"Cont?" {
            self.send(b"vCont;c;C;s;S;t", out);
            return Outcome::Continue;
        }
        if let Some(args) = rest.strip_prefix(b"FlashErase:") {
            return self.flash_erase(args, target, out);
        }
        if let Some(args) = rest.strip_prefix(b"FlashWrite:") {
            return self.flash_write(args, target, out);
        }
        if rest == b"FlashDone" {
            match target.flash_done(self.query_thread) {
                Ok(()) => self.send_ok(out),
                // An empty reply, not an error, for a target with no flash:
                // "this stub does not do that" is what GDB needs to hear, and
                // an `E` would have it report a failed programming sequence it
                // never started.
                Err(TargetError::Unsupported) => self.send_empty(out),
                Err(e) => self.send_error(&e, out),
            }
            return Outcome::Continue;
        }
        let Some(actions) = rest.strip_prefix(b"Cont;") else {
            // `vMustReplyEmpty`, `vFile:…`, `vRun`, everything else.
            self.send_empty(out);
            return Outcome::Continue;
        };
        // Actions are tried in order and the first that names this thread wins.
        // With one action and no thread it applies to everything, which is what
        // `vCont;c` means.
        let mut chosen: Option<(u8, ThreadSel)> = None;
        for action in actions.split(|b| *b == b';') {
            let Some((&kind, tail)) = action.split_first() else {
                continue;
            };
            let tail = match kind {
                // `C sig[:thread]` and `S sig[:thread]` carry a signal first.
                b'C' | b'S' => tail.get(2..).unwrap_or(&[]),
                _ => tail,
            };
            let sel = match tail.strip_prefix(b":") {
                Some(id) => ThreadSel::parse(id).unwrap_or(ThreadSel::Any),
                None => ThreadSel::Any,
            };
            if chosen.is_none() {
                chosen = Some((kind, sel));
            }
        }
        match chosen {
            Some((b's' | b'S', sel)) => {
                let cpu = sel.cpu(self.query_thread);
                self.do_step(cpu, target, out);
            }
            Some((b'c' | b'C', sel)) => {
                self.cont_thread = sel;
                target.begin_resume();
                self.running = true;
            }
            Some((b't', _)) => {
                self.running = false;
                self.last_stop = Stop {
                    cpu: self.query_thread,
                    kind: StopKind::Interrupt,
                };
                self.send_stop(out);
            }
            _ => self.send_empty(out),
        }
        Outcome::Continue
    }

    // -- threads -----------------------------------------------------------

    fn set_thread(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some((&op, id)) = rest.split_first() else {
            self.send_error(&TargetError::NoSuchCpu, out);
            return Outcome::Continue;
        };
        let Some(sel) = ThreadSel::parse(id) else {
            self.send_error(&TargetError::NoSuchCpu, out);
            return Outcome::Continue;
        };
        match op {
            b'c' => self.cont_thread = sel,
            b'g' => {
                let cpu = sel.cpu(0);
                if cpu >= target.cpu_count() {
                    self.send_error(&TargetError::NoSuchCpu, out);
                    return Outcome::Continue;
                }
                self.query_thread = cpu;
            }
            _ => {
                self.send_empty(out);
                return Outcome::Continue;
            }
        }
        self.send_ok(out);
        Outcome::Continue
    }

    fn thread_alive(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        match ThreadSel::parse(rest) {
            Some(ThreadSel::One(cpu)) if cpu < target.cpu_count() => self.send_ok(out),
            Some(ThreadSel::Any | ThreadSel::All) if target.cpu_count() > 0 => self.send_ok(out),
            _ => self.send_error(&TargetError::NoSuchCpu, out),
        }
        Outcome::Continue
    }

    // -- breakpoints -------------------------------------------------------

    /// `<type>,<addr>,<kind>` — the body shared by `Z` and `z`.
    fn parse_point(rest: &[u8]) -> Option<(u8, u64, u64)> {
        // `Z0,addr,kind[;cond_list][;cmds]`. The tail only appears when the stub
        // advertised `ConditionalBreakpoints` or `BreakpointCommands`, which
        // this one does not — but cutting it off costs one line and turns a
        // future `E22` into a working breakpoint.
        let rest = match rest.iter().position(|b| *b == b';') {
            Some(semi) => rest.get(..semi)?,
            None => rest,
        };
        let mut parts = rest.split(|b| *b == b',');
        let ty = parts.next()?;
        let addr = parse_hex_u64(parts.next()?)?;
        let kind = parse_hex_u64(parts.next()?)?;
        // The type is one digit; anything else is not a point packet.
        let &[ty] = ty else { return None };
        Some((ty, addr, kind))
    }

    fn insert_point(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some((ty, addr, kind)) = Self::parse_point(rest) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let result = match ty {
            // Software and hardware breakpoints are the same mechanism here —
            // a program-counter comparison — so `hbreak` works too. Which one
            // was asked for still has to be remembered: the stop reply that
            // reports it is a different packet.
            b'0' | b'1' => target.add_breakpoint(addr, ty == b'1'),
            _ => match WatchKind::from_packet_type(ty) {
                // A watchpoint belongs to the selected thread: its address
                // is one that CPU uses, and what can be watched depends on
                // which processor it is.
                Some(watch) if target.watch_support_for(self.query_thread).allows(watch) => {
                    target.add_watchpoint_kind(self.query_thread, watch, addr, kind.max(1))
                }
                _ => {
                    // An empty reply means "not supported", which is how GDB
                    // learns that `rwatch` and `awatch` are not available on
                    // this processor. An `E` would make it think the
                    // watchpoint failed rather than that the kind does not
                    // exist.
                    self.send_empty(out);
                    return Outcome::Continue;
                }
            },
        };
        match result {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    fn remove_point(
        &mut self,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some((ty, addr, kind)) = Self::parse_point(rest) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let result = match ty {
            b'0' | b'1' => target.remove_breakpoint(addr, ty == b'1'),
            _ => match WatchKind::from_packet_type(ty) {
                Some(watch) if target.watch_support_for(self.query_thread).allows(watch) => {
                    target.remove_watchpoint_kind(self.query_thread, watch, addr, kind.max(1))
                }
                _ => {
                    self.send_empty(out);
                    return Outcome::Continue;
                }
            },
        };
        match result {
            Ok(()) => self.send_ok(out),
            Err(e) => self.send_error(&e, out),
        }
        Outcome::Continue
    }

    // -- queries -----------------------------------------------------------

    fn query(
        &mut self,
        head: u8,
        rest: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        if head == b'Q' {
            if rest == b"StartNoAckMode" {
                self.send_ok(out);
                self.no_ack_pending = true;
            } else {
                self.send_empty(out);
            }
            return Outcome::Continue;
        }
        if let Some(offer) = rest.strip_prefix(b"Supported") {
            // The client's own list, which is what decides whether a stop reply
            // may name a breakpoint kind. `swbreak+` in *our* reply says we can
            // report it; `swbreak+` in *theirs* says it will understand it.
            let offer = offer.strip_prefix(b":").unwrap_or(offer);
            for feature in offer.split(|b| *b == b';') {
                match feature {
                    b"swbreak+" => self.client_swbreak = true,
                    b"hwbreak+" => self.client_hwbreak = true,
                    _ => {}
                }
            }
            // `PacketSize` is hex, and is the size of a *packet*, so a reply
            // never needs splitting below it.
            let mut reply = Vec::from(
                &b"PacketSize=1000;qXfer:features:read+;QStartNoAckMode+;swbreak+;hwbreak+;\
                   vContSupported+"[..],
            );
            // Offered only by a target that has a map to give. A stub that
            // advertised it and then answered `E00` would have GDB believe the
            // machine described itself and found nothing mapped, which is a
            // worse answer than never claiming it: with no map at all GDB
            // treats every address as writable, exactly as it did before.
            if target.memory_map(self.query_thread).is_ok() {
                reply.extend_from_slice(b";qXfer:memory-map:read+");
            }
            self.send(&reply, out);
            return Outcome::Continue;
        }
        if rest == b"C" {
            let mut payload = b"QC".to_vec();
            push_hex_u64(&mut payload, self.query_thread as u64 + 1);
            self.send(&payload, out);
            return Outcome::Continue;
        }
        if rest == b"fThreadInfo" {
            if target.cpu_count() == 0 {
                self.send(b"l", out);
                return Outcome::Continue;
            }
            let mut payload = vec![b'm'];
            for cpu in 0..target.cpu_count() {
                if cpu > 0 {
                    payload.push(b',');
                }
                push_hex_u64(&mut payload, cpu as u64 + 1);
            }
            self.send(&payload, out);
            return Outcome::Continue;
        }
        if rest == b"sThreadInfo" {
            self.send(b"l", out);
            return Outcome::Continue;
        }
        if let Some(id) = rest.strip_prefix(b"ThreadExtraInfo,") {
            let cpu = ThreadSel::parse(id).unwrap_or(ThreadSel::Any).cpu(0);
            let text = match (target.cpu_path(cpu), target.arch(cpu)) {
                (Ok(path), Ok(arch)) => format!("{path} ({})", arch.class.name),
                _ => {
                    self.send_error(&TargetError::NoSuchCpu, out);
                    return Outcome::Continue;
                }
            };
            let mut payload = Vec::new();
            push_hex(&mut payload, text.as_bytes());
            self.send(&payload, out);
            return Outcome::Continue;
        }
        if rest == b"Attached" {
            // `1`: the machine existed before the debugger did, so detaching
            // leaves it running rather than killing it.
            self.send(b"1", out);
            return Outcome::Continue;
        }
        if rest.starts_with(b"Symbol:") {
            self.send_ok(out);
            return Outcome::Continue;
        }
        if let Some(args) = rest.strip_prefix(b"Rcmd,") {
            return self.monitor(args, target, out);
        }
        if let Some(args) = rest.strip_prefix(b"Xfer:features:read:") {
            return self.features(args, target, out);
        }
        if let Some(args) = rest.strip_prefix(b"Xfer:memory-map:read:") {
            return self.memory_map(args, target, out);
        }
        self.send_empty(out);
        Outcome::Continue
    }

    fn monitor(&mut self, args: &[u8], target: &mut dyn DebugTarget, out: &mut Vec<u8>) -> Outcome {
        let Some(bytes) = hex_decode(args) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let Ok(command) = String::from_utf8(bytes) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        match target.monitor(self.query_thread, &command) {
            // The reply to `qRcmd` is either `OK`, `E<xx>`, or `O`-packet
            // output followed by `OK`. Text comes back as the latter.
            Some(text) => {
                self.send_console(&text, out);
                self.send_ok(out);
            }
            None => self.send_empty(out),
        }
        Outcome::Continue
    }

    /// `qXfer:memory-map:read::<offset>,<length>` — what is mapped where.
    ///
    /// GDB reads this once and uses it to decide whether a write is allowed at
    /// all, which is what makes `load` report "cannot write to read-only
    /// memory" instead of issuing a write the bus silently refuses.
    ///
    /// The annex is **empty** for this object, unlike `features`, whose annex
    /// names the document. A client that sends one anyway is asking for
    /// something that does not exist.
    fn memory_map(
        &mut self,
        args: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        let Some(colon) = args.iter().position(|b| *b == b':') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let (annex, range) = args.split_at(colon);
        if !annex.is_empty() {
            self.send(b"E00", out);
            return Outcome::Continue;
        }
        let Some((offset, length)) = Self::parse_range(range.get(1..).unwrap_or(&[])) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        // The map belongs to the selected thread's address space, for the same
        // reason the target description does: two cores on two buses are two
        // different maps and the protocol has one.
        let regions = match target.memory_map(self.query_thread) {
            Ok(regions) => regions,
            Err(e) => {
                self.send_error(&e, out);
                return Outcome::Continue;
            }
        };
        let xml = memory_map_xml(&regions);
        self.send_chunk(xml.as_bytes(), offset, length, out);
        Outcome::Continue
    }

    /// Reply with `[offset, offset + length)` of `document`, marked `m` when
    /// more follows and `l` when it does not.
    ///
    /// The tail end of every `qXfer` read, and shared so that a new object
    /// cannot get the continuation marker subtly wrong — a document whose
    /// last chunk says `m` makes GDB ask for an empty one forever.
    fn send_chunk(&mut self, document: &[u8], offset: u64, length: usize, out: &mut Vec<u8>) {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let slice = document.get(offset..).unwrap_or(&[]);
        let take = slice.len().min(length);
        let mut payload = Vec::with_capacity(take + 1);
        payload.push(if take < slice.len() { b'm' } else { b'l' });
        payload.extend_from_slice(slice.get(..take).unwrap_or(&[]));
        self.send(&payload, out);
    }

    fn features(
        &mut self,
        args: &[u8],
        target: &mut dyn DebugTarget,
        out: &mut Vec<u8>,
    ) -> Outcome {
        // `<annex>:<offset>,<length>`
        let Some(colon) = args.iter().position(|b| *b == b':') else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        let (annex, range) = args.split_at(colon);
        let range = range.get(1..).unwrap_or(&[]);
        if annex != b"target.xml" {
            // Only one annex exists; anything else is genuinely absent.
            self.send(b"E00", out);
            return Outcome::Continue;
        }
        let Some((offset, length)) = Self::parse_range(range) else {
            self.send_error(&TargetError::Unsupported, out);
            return Outcome::Continue;
        };
        // The description belongs to the thread GDB is asking about. A machine
        // with two different architectures can only be described once this way;
        // the second one's registers would need a second inferior.
        let Ok(arch) = target.arch(self.query_thread) else {
            self.send_error(&TargetError::NoSuchCpu, out);
            return Outcome::Continue;
        };
        let xml = arch.target_xml();
        self.send_chunk(xml.as_bytes(), offset, length, out);
        Outcome::Continue
    }
}

#[cfg(test)]
mod tests;
