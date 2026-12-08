use super::*;

#[test]
fn a_bare_port_binds_the_loopback_only() {
    let addrs = resolve("1234").expect("a bare port");
    assert!(addrs.iter().all(|a| a.ip().is_loopback()), "{addrs:?}");
    let addrs = resolve(":1234").expect("a leading colon");
    assert!(addrs.iter().all(|a| a.ip().is_loopback()), "{addrs:?}");
    // An explicit address is honoured as written, which is the only way to
    // expose the port.
    let addrs = resolve("0.0.0.0:1234").expect("an explicit address");
    assert!(addrs.iter().any(|a| a.ip().is_unspecified()), "{addrs:?}");
}

#[test]
fn a_nonsense_address_is_an_error_not_a_panic() {
    assert!(resolve("").is_err());
    assert!(resolve("not a host name at all:1").is_err());
}

/// A target nothing is ever asked of: the two tests below are about the
/// socket, and never get as far as a packet that needs a machine.
#[derive(Debug)]
struct Inert;

impl DebugTarget for Inert {
    fn cpu_count(&self) -> usize {
        0
    }
    fn cpu_path(&self, _cpu: usize) -> TargetResult<&str> {
        Err(TargetError::NoSuchCpu)
    }
    fn arch(&self, _cpu: usize) -> TargetResult<&'static crate::core::debug::Arch> {
        Err(TargetError::NoSuchCpu)
    }
    fn read_registers(&self, _cpu: usize) -> TargetResult<Vec<u8>> {
        Err(TargetError::NoSuchCpu)
    }
    fn write_registers(&mut self, _cpu: usize, _data: &[u8]) -> TargetResult<()> {
        Err(TargetError::NoSuchCpu)
    }
    fn read_register(&self, _cpu: usize, _index: usize) -> TargetResult<Vec<u8>> {
        Err(TargetError::NoSuchCpu)
    }
    fn write_register(&mut self, _cpu: usize, _index: usize, _data: &[u8]) -> TargetResult<()> {
        Err(TargetError::NoSuchCpu)
    }
    fn read_memory(&self, _cpu: usize, _addr: u64, _dst: &mut [u8]) -> TargetResult<()> {
        Err(TargetError::Fault)
    }
    fn write_memory(&mut self, _cpu: usize, _addr: u64, _src: &[u8]) -> TargetResult<()> {
        Err(TargetError::Fault)
    }
    fn add_breakpoint(&mut self, _addr: u64, _hardware: bool) -> TargetResult<()> {
        Ok(())
    }
    fn remove_breakpoint(&mut self, _addr: u64, _hardware: bool) -> TargetResult<()> {
        Ok(())
    }
    fn step(&mut self, _cpu: usize) -> TargetResult<Stop> {
        Err(TargetError::NoSuchCpu)
    }
    fn resume(&mut self) -> TargetResult<Option<Stop>> {
        Ok(None)
    }
}

/// Attach a client and turn the crank until the server has it.
fn attached(server: &mut GdbServer, target: &mut Inert) -> TcpStream {
    let client = TcpStream::connect(server.local_addr().expect("addr")).expect("connect");
    for _ in 0..1000 {
        server.poll(target).expect("poll");
        if server.is_attached() {
            return client;
        }
    }
    panic!("the server never accepted the connection");
}

/// Waking on the client's packet must not have turned the halted wait
/// into a spin: with nothing arriving, each poll still gives the host its
/// millisecond back. A lower bound only — how *long* a sleep overshoots is
/// the host's business and asserting on it would be a flaky test.
#[test]
fn a_halted_session_with_nothing_to_read_stays_off_the_cpu() {
    let mut server = GdbServer::bind(":0").expect("bind");
    let mut target = Inert;
    let _client = attached(&mut server, &mut target);
    let start = std::time::Instant::now();
    for _ in 0..50 {
        assert_eq!(server.poll(&mut target).expect("poll"), Progress::Halted);
    }
    assert!(
        start.elapsed() >= IDLE_SLEEP * 25,
        "50 idle polls took {:?}; the wait is not waiting",
        start.elapsed()
    );
}

/// And the wait leaves the socket as it found it: the byte it noticed is
/// still there for the poll to read, and a packet that arrives during a
/// wait is answered by the very next turn.
#[test]
fn a_packet_that_arrives_during_the_wait_is_answered_next_turn() {
    let mut server = GdbServer::bind(":0").expect("bind");
    let mut target = Inert;
    let mut client = attached(&mut server, &mut target);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    for _ in 0..20 {
        client.write_all(b"$qAttached#8f").expect("write");
        // At most two turns: one whose wait the packet ends, one to answer.
        server.poll(&mut target).expect("poll");
        server.poll(&mut target).expect("poll");
        let mut reply = [0u8; 6];
        client.read_exact(&mut reply).expect("the reply");
        assert_eq!(&reply, b"+$1#31");
    }
}

/// The far end of this socket is whoever reached the port, and it does not
/// have to read. Every request earns a reply and a `-` earns a copy of the
/// last one for a single byte, so without a bound a peer that only writes
/// grows this process at many times the rate it sends.
#[test]
fn a_client_that_never_reads_cannot_grow_the_reply_queue_without_bound() {
    let mut server = GdbServer::bind(":0").expect("bind");
    let mut target = Inert;
    let mut client = attached(&mut server, &mut target);
    client.set_nonblocking(true).expect("non-blocking");

    // One real request, so there is a reply worth repeating — about ninety
    // bytes of feature list — and then nothing but "say that again".
    client.write_all(b"$qSupported#37").expect("write");
    let naks = [packet::NAK; 16 * 1024];
    let pending = |server: &GdbServer| server.conn.as_ref().map_or(0, |c| c.pending.len());
    // One reply of slack: the check is made before a request is taken.
    let most = MAX_PENDING + 4096;

    let mut throttled = 0;
    for _ in 0..20_000 {
        // Whatever the socket will take; a full buffer is the point.
        let _ = client.write(&naks);
        server.poll(&mut target).expect("poll");
        assert!(server.is_attached(), "not reading is not hanging up");
        let queued = pending(&server);
        assert!(queued <= most, "{queued} bytes of reply queued");
        if queued >= MAX_PENDING {
            throttled += 1;
            if throttled >= 20 {
                break;
            }
        }
    }
    assert!(
        throttled >= 20,
        "the queue never filled: {}",
        pending(&server)
    );

    // And it is back pressure rather than a hang-up: once the client reads,
    // the queue drains and the requests held back are answered after all.
    let mut received = 0usize;
    let mut buf = [0u8; 65536];
    for _ in 0..20_000 {
        server.poll(&mut target).expect("poll");
        match client.read(&mut buf) {
            Ok(n) => received += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => panic!("read: {e}"),
        }
        if received > MAX_PENDING * 2 {
            break;
        }
    }
    assert!(
        received > MAX_PENDING * 2,
        "only {received} bytes ever arrived"
    );
}

#[test]
fn an_ephemeral_port_reports_where_it_landed() {
    let server = GdbServer::bind(":0").expect("bind");
    let addr = server.local_addr().expect("local_addr");
    assert!(addr.port() != 0);
    assert!(addr.ip().is_loopback());
    assert!(!server.is_attached());
}
