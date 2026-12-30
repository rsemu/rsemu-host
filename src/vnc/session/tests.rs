use super::*;
use rsemu_core::host::display::SurfaceInfo;
use rsemu_core::host::input::{InputEvent, Keysym};
use std::sync::Mutex;

/// A scanout with nothing behind it, so the loop can be tested without a
/// display device in the build.
#[derive(Debug)]
struct Blank;

impl Scanout for Blank {
    fn info(&self) -> SurfaceInfo {
        SurfaceInfo::new(4, 2, PixelFormat::BGRA8888)
    }
    fn frame_counter(&self) -> u64 {
        0
    }
    fn capture(&self, dst: &mut Surface) -> u64 {
        dst.fill([0, 0, 0]);
        0
    }
}

/// A sink that remembers what it was given.
#[derive(Debug, Default)]
struct Seen(Mutex<Vec<InputEvent>>);

impl InputSink for Seen {
    fn deliver(&self, event: InputEvent) {
        self.0.lock().expect("not poisoned").push(event);
    }
}

fn a_machine() -> Machine {
    // RAM is a builtin: an empty catalog has every class this board names.
    let catalog = rsemu_core::machine::Catalog::new();
    let registry = catalog.registry();
    let options = rsemu_core::machine::BuildOptions::new()
        .with_classes(catalog.classes().clone())
        .with_bindings(catalog.bindings().clone());
    rsemu_core::machine::build(
        "vnc-session.machine",
        r#"
            machine "vnc-session" {
              osc x = 1000000 Hz
              space mem { width = 16, unassigned = open-bus }
              object dram "ram" { size = 256 }
              map mem 0x0000 size 0x100 = dram
            }
            "#,
        registry,
        &options,
    )
    .expect("a machine with nothing but memory")
}

#[test]
fn a_replay_delivers_at_the_instant_it_was_recorded_at() {
    use rsemu_core::record::{InputEvent as Record, InputLog, Recorder};

    // A recording made elsewhere, with one event on the session's channel
    // at an instant this machine's rounds land on.
    let at = GlobalTime::from_nanos(5_000_000);
    let mut log = InputLog::new();
    let channel = rsemu_core::host::input::channel(rsemu_core::host::input::DEFAULT_STREAM);
    log.push(Record {
        at,
        channel: channel.clone(),
        payload: InputEvent::Key {
            keysym: Keysym::from_ascii(b'a'),
            down: true,
        }
        .encode()
        .to_vec(),
    })
    .expect("an empty log takes anything");

    let seen = Arc::new(Seen::default());
    let server = VncServer::bind(":0").expect("an ephemeral port");
    let session =
        VncSession::new(server, Box::new(Blank)).with_sink(Arc::clone(&seen) as Arc<dyn InputSink>);
    let replay = Arc::new(Recorder::replaying(log));
    session.attach(&replay).expect("a fresh recorder");

    let mut machine = a_machine();
    machine
        .set_recorder(Arc::clone(&replay))
        .expect("a deterministic machine");
    let mut session = session;

    // Before the event's instant, nothing.
    session.poll(&mut machine).expect("poll");
    machine.run_until(at).expect("run");
    assert!(seen.0.lock().expect("not poisoned").is_empty());

    // The round that starts on it delivers it, and the frontend's slice had
    // nothing to do with when.
    session.poll(&mut machine).expect("poll");
    let deadline = session.deadline(&machine);
    assert_eq!(deadline, machine.now().saturating_add(SLICE));
    machine.run_until(deadline).expect("run");
    assert_eq!(seen.0.lock().expect("not poisoned").len(), 1);
    assert_eq!(replay.cursor(), 1);
}

#[test]
fn a_session_with_no_recorder_delivers_straight_to_its_sinks() {
    let seen = Arc::new(Seen::default());
    let server = VncServer::bind(":0").expect("an ephemeral port");
    let mut session =
        VncSession::new(server, Box::new(Blank)).with_sink(Arc::clone(&seen) as Arc<dyn InputSink>);
    let mut machine = a_machine();
    // Nothing is connected, so nothing was typed — what is asserted is that
    // the unrecorded path exists and reports honestly.
    assert_eq!(session.poll(&mut machine).expect("poll"), 0);
    assert_eq!(session.channel().to_string(), "input:vnc");
    assert_eq!(session.feed().len(), 1);
    // And the feed is what a recorded payload lands in.
    rsemu_core::record::InputSink::deliver(
        &**session.feed(),
        &InputEvent::Key {
            keysym: Keysym::RETURN,
            down: true,
        }
        .encode(),
    );
    assert_eq!(seen.0.lock().expect("not poisoned").len(), 1);
}

#[test]
fn a_stream_can_be_named() {
    let server = VncServer::bind(":0").expect("an ephemeral port");
    let session = VncSession::new(server, Box::new(Blank)).on_stream("second");
    assert_eq!(session.channel().to_string(), "input:second");
}

/// An audio source that hands over one frame every time it is drained, and
/// counts how often that was.
#[derive(Debug, Default)]
struct Ticker(std::sync::atomic::AtomicU64);

impl rsemu_core::host::audio::AudioSource for Ticker {
    fn info(&self) -> rsemu_core::host::audio::StreamInfo {
        rsemu_core::host::audio::StreamInfo::new(
            48_000,
            1,
            1,
            rsemu_core::host::audio::SampleFormat::S16,
        )
    }
    fn drain(&self, out: &mut Vec<i16>) -> u64 {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out.push(0);
        1
    }
}

#[test]
fn a_session_drains_the_sound_every_slice() {
    let server = VncServer::bind(":0").expect("an ephemeral port");
    let stream = AudioStream::new(
        Box::new(Ticker::default()),
        48_000,
        rsemu_core::host::audio::SampleFormat::S16,
    );
    let mut session = VncSession::new(server, Box::new(Blank)).with_audio(stream);
    let mut machine = a_machine();
    assert_eq!(session.audio().map(AudioStream::dropped), Some(0));
    for _ in 0..4 {
        session.poll(&mut machine).expect("poll");
    }
    // Four slices, four drains: the device's ring never has to hold more
    // than one slice, which is the whole point.
    assert_eq!(
        session.audio().expect("a stream").buffer().frames(),
        4,
        "one frame per slice reached the queue"
    );
    assert!(session.audio_mut().is_some());
}

#[test]
fn installing_the_clock_makes_pacing_answerable() {
    let server = VncServer::bind(":0").expect("an ephemeral port");
    let session = VncSession::new(server, Box::new(Blank));
    let mut machine = a_machine();
    // Without a host clock, real-time pacing is refused rather than
    // silently unthrottled — which is the whole reason `install` exists.
    session.install(&mut machine);
    assert!(machine.scheduler_mut().pace().is_ok());
}

#[test]
fn a_deadline_can_end_the_session_partway_through_a_slice() {
    let server = VncServer::bind(":0").unwrap();
    let mut session = VncSession::new(server, Box::new(Blank));
    let mut machine = a_machine();
    let mut stops = Vec::new();
    let end = SLICE.saturating_add(GlobalTime::from_nanos(1_000_000));
    session
        .run_until(&mut machine, end, |m| {
            stops.push(m.now());
            true
        })
        .unwrap();
    assert_eq!(stops, [SLICE, end]);
    session
        .run_until(&mut machine, end, |_| panic!("deadline reached"))
        .unwrap();
    assert_eq!(machine.now(), end);
}

#[test]
fn the_last_slice_is_drained_even_when_the_callback_stops_the_run() {
    use rsemu_core::host::audio::SampleFormat;
    for by_callback in [false, true] {
        let server = VncServer::bind(":0").unwrap();
        let stream = AudioStream::new(Box::new(Ticker::default()), 48_000, SampleFormat::S16);
        let mut session = VncSession::new(server, Box::new(Blank)).with_audio(stream);
        let mut machine = a_machine();
        if by_callback {
            session.run(&mut machine, |_| false).unwrap();
            assert_eq!(machine.now(), SLICE);
        } else {
            let until = GlobalTime::from_nanos(1_000_000);
            session.run_until(&mut machine, until, |_| true).unwrap();
            assert_eq!(machine.now(), until);
        }
        // One poll before running, one pull after the final machine slice.
        assert_eq!(session.audio().unwrap().buffer().frames(), 2);
    }
}
