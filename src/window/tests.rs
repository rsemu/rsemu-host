use super::*;

/// A geometry no window holds is refused with its numbers in the message,
/// and one that fits is sized without a 32-bit multiply.
#[test]
fn an_absurd_geometry_is_refused_rather_than_multiplied() {
    assert_eq!(words_for(720, 400).ok(), Some(288_000));
    assert_eq!(words_for(0, 0).ok(), Some(0));
    assert_eq!(
        words_for(MAX_SIDE, MAX_SIDE).ok(),
        Some(MAX_SIDE as usize * MAX_SIDE as usize)
    );
    // 65 536 squared is zero as a `u32` product: the old sizing made an
    // empty buffer for it in release and panicked in debug.
    for (w, h) in [(65_536, 65_536), (MAX_SIDE + 1, 1), (1, u32::MAX)] {
        let e = words_for(w, h).expect_err("too large");
        let text = e.to_string();
        assert!(text.contains(&format!("{w}x{h}")), "{text}");
        assert!(text.contains("16384"), "{text}");
    }
}

#[test]
fn keys_map_to_x11_keysyms() {
    assert_eq!(keysym(Key::A), Some(Keysym(0x61)));
    assert_eq!(keysym(Key::Z), Some(Keysym(0x7a)));
    assert_eq!(keysym(Key::Key7), Some(Keysym(0x37)));
    assert_eq!(keysym(Key::Enter), Some(Keysym::RETURN));
    assert_eq!(keysym(Key::LeftShift), Some(Keysym::SHIFT_L));
    assert_eq!(keysym(Key::Pause), None, "unmapped keys send nothing");
}

/// The keys a VNC client can already send and this window could not: the
/// guest keyboards in `host::input` map all of them, so dropping them here
/// made the native window the one frontend a firmware setup screen or an
/// Amiga function key could not be reached from.
#[test]
fn the_function_keys_and_delete_reach_the_guest() {
    assert_eq!(keysym(Key::F1), Some(Keysym::F1));
    assert_eq!(keysym(Key::F6), Some(Keysym(0xffc3)));
    assert_eq!(keysym(Key::F10), Some(Keysym(0xffc7)));
    assert_eq!(keysym(Key::F12), Some(Keysym::F12));
    assert_eq!(keysym(Key::Delete), Some(Keysym::DELETE));
}
