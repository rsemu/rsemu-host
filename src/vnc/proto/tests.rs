use super::*;

#[test]
fn a_version_string_is_clamped_to_one_we_speak() {
    assert_eq!(Version::parse(b"RFB 003.008\n"), Some(Version::V3_8));
    assert_eq!(Version::parse(b"RFB 003.007\n"), Some(Version::V3_7));
    assert_eq!(Version::parse(b"RFB 003.003\n"), Some(Version::V3_3));
    // §7.1.1: a client claiming more than we offer gets our best.
    assert_eq!(Version::parse(b"RFB 004.001\n"), Some(Version::V3_8));
    // 3.5 was never a thing; the RFC says treat it as 3.3.
    assert_eq!(Version::parse(b"RFB 003.005\n"), Some(Version::V3_3));
    assert_eq!(Version::parse(b"not a version"), None);
    assert_eq!(Version::parse(b"RFB 003.00"), None, "short");
    assert_eq!(Version::parse(b"RFB 0x3.008\n"), None, "not digits");
}

#[test]
fn the_default_pixel_format_survives_its_own_encoding() {
    let bytes = PixelFormat::DEFAULT.encode();
    assert_eq!(bytes.len(), PIXEL_FORMAT_LEN);
    assert_eq!(PixelFormat::parse(&bytes), Some(PixelFormat::DEFAULT));
    assert!(PixelFormat::DEFAULT.is_supported());
    assert_eq!(PixelFormat::DEFAULT.bytes_per_pixel(), 4);
}

#[test]
fn a_colour_map_format_is_refused() {
    let mut format = PixelFormat::DEFAULT;
    format.true_colour = false;
    assert!(!format.is_supported());
    let mut format = PixelFormat::DEFAULT;
    format.bits_per_pixel = 24;
    assert!(!format.is_supported(), "24bpp is not one of 8, 16, 32");
}

/// The `vnc_proto` fuzz target's first finding: sixteen bytes of `0xff`
/// parsed into a PIXEL_FORMAT claiming 255 bits per pixel, and
/// `bytes_per_pixel` answered 32. Every clause of §7.4 is checked here,
/// because every one of these bytes arrives from an unauthenticated peer.
#[test]
fn a_pixel_format_the_rfc_forbids_is_refused_at_the_parse() {
    // The crash itself: `ff * 15, 01`, which is 255 bits per pixel.
    assert_eq!(PixelFormat::parse(&[0xff; PIXEL_FORMAT_LEN]), None);

    let legal = PixelFormat::DEFAULT.encode();
    assert!(PixelFormat::parse(&legal).is_some(), "the control");

    let with = |edit: &dyn Fn(&mut [u8; PIXEL_FORMAT_LEN])| {
        let mut bytes = legal;
        edit(&mut bytes);
        PixelFormat::parse(&bytes)
    };

    // "bits-per-pixel ... must be 8, 16, or 32."
    for bpp in [0u8, 1, 4, 24, 33, 64, 255] {
        assert_eq!(
            with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[0] = bpp),
            None,
            "{bpp} bits per pixel"
        );
    }
    for bpp in [8u8, 16, 32] {
        // Depth follows, or the next clause rejects it instead.
        assert!(
            with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| {
                b[0] = bpp;
                b[1] = bpp;
                // Eight bits of each channel do not fit in eight bits of
                // pixel, so narrow the channels to nothing as well.
                b[4..10].fill(0);
                b[10..13].fill(0);
            })
            .is_some(),
            "{bpp} bits per pixel is one of the three"
        );
    }

    // "depth ... must be less than or equal to bits-per-pixel."
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[1] = 33),
        None,
        "depth past bits-per-pixel"
    );
    assert!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[1] = 32).is_some(),
        "depth may equal it"
    );

    // "red-max is the maximum red value. This value is (2^N)-1" — so a
    // mask with a hole in it is not one.
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[4..6].copy_from_slice(&[0x00, 0xfe])),
        None
    );
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[6..8].copy_from_slice(&[0x01, 0x00])),
        None
    );
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[8..10].copy_from_slice(&[0x00, 0x7e])),
        None
    );

    // "red-shift is the number of shifts needed to get the red value in a
    // pixel to the least significant bit" — so the channel has to land
    // inside the pixel. Eight bits of red shifted by 25 do not.
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[10] = 25),
        None,
        "red past the word"
    );
    assert_eq!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[11] = 255),
        None,
        "green past the word"
    );
    assert!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| b[12] = 24).is_some(),
        "blue exactly fills the word"
    );

    // §7.4 gives the six colour fields meaning only under true-colour, so
    // a colour-map format's nonsense shifts are not a protocol violation.
    assert!(
        with(&|b: &mut [u8; PIXEL_FORMAT_LEN]| {
            b[3] = 0;
            b[10] = 255;
        })
        .is_some(),
        "a colour-map format is well formed whatever its colour fields say"
    );

    // And the property the fuzz target asserts, for every format that can
    // now come off the wire.
    for bpp in [8u8, 16, 32] {
        let mut bytes = legal;
        bytes[0] = bpp;
        bytes[1] = bpp;
        bytes[4..13].fill(0);
        let format = PixelFormat::parse(&bytes).expect("well formed");
        assert!(format.bytes_per_pixel() <= 4);
    }
}

/// The same finding one level up: a SetPixelFormat whose twenty bytes are
/// all present but whose format is illegal is *fatal*, not `Incomplete`.
/// Answering `Incomplete` would leave the session waiting for bytes that
/// can never make the message valid.
#[test]
fn a_forbidden_pixel_format_ends_the_connection() {
    let mut message = [0u8; 20];
    message[0] = client_msg::SET_PIXEL_FORMAT;
    message[4..20].copy_from_slice(&PixelFormat::DEFAULT.encode());
    assert!(matches!(parse_client(&message), Parsed::Message(..)));

    message[4] = 255; // bits-per-pixel
    assert_eq!(parse_client(&message), Parsed::Malformed);
    // Still incomplete while it is short, so framing is unchanged.
    assert_eq!(parse_client(&message[..19]), Parsed::Incomplete);
}

/// A shift a peer chose must never panic, whatever it is — the fields are
/// public, so `pack` cannot lean on the parse having run.
#[test]
fn packing_survives_a_shift_off_the_end_of_the_word() {
    let mut format = PixelFormat::DEFAULT;
    format.red_shift = 200;
    assert_eq!(format.pack([0xff, 0, 0]), 0, "the channel is dropped");
}

#[test]
fn packing_honours_the_clients_masks_and_byte_order() {
    // The default: 0x00RRGGBB little-endian, so B G R x in memory.
    let mut out = Vec::new();
    let value = PixelFormat::DEFAULT.pack([0x12, 0x34, 0x56]);
    assert_eq!(value, 0x0012_3456);
    PixelFormat::DEFAULT.put(value, &mut out);
    assert_eq!(out, [0x56, 0x34, 0x12, 0x00]);

    // RGB565, big-endian: red 5 bits at 11, green 6 at 5, blue 5 at 0.
    let rgb565 = PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: true,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    };
    assert!(rgb565.is_supported());
    assert_eq!(rgb565.bytes_per_pixel(), 2);
    let white = rgb565.pack([0xff, 0xff, 0xff]);
    assert_eq!(white, 0xffff);
    let black = rgb565.pack([0, 0, 0]);
    assert_eq!(black, 0);
    let mut out = Vec::new();
    rgb565.put(white, &mut out);
    assert_eq!(out, [0xff, 0xff]);
}

#[test]
fn every_client_message_round_trips_from_its_own_bytes() {
    // SetPixelFormat
    let mut bytes = alloc::vec![client_msg::SET_PIXEL_FORMAT, 0, 0, 0];
    bytes.extend_from_slice(&PixelFormat::DEFAULT.encode());
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(ClientMessage::SetPixelFormat(PixelFormat::DEFAULT), 20)
    );

    // SetEncodings: two of them.
    let bytes = alloc::vec![
        client_msg::SET_ENCODINGS,
        0,
        0,
        2,
        0,
        0,
        0,
        0, // Raw
        0xff,
        0xff,
        0xff,
        0x21, // -223, DesktopSize
    ];
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(
            ClientMessage::SetEncodings(alloc::vec![encoding::RAW, encoding::DESKTOP_SIZE]),
            12
        )
    );

    // FramebufferUpdateRequest
    let bytes = alloc::vec![
        client_msg::FRAMEBUFFER_UPDATE_REQUEST,
        1,
        0,
        0,
        0,
        0,
        0x02,
        0xd0,
        0x01,
        0x90,
    ];
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(
            ClientMessage::UpdateRequest {
                incremental: true,
                x: 0,
                y: 0,
                width: 720,
                height: 400,
            },
            10
        )
    );

    // KeyEvent: 'a' down.
    let bytes = alloc::vec![client_msg::KEY_EVENT, 1, 0, 0, 0, 0, 0, 0x61];
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(
            ClientMessage::Key {
                key: 0x61,
                down: true
            },
            8
        )
    );

    // PointerEvent
    let bytes = alloc::vec![client_msg::POINTER_EVENT, 0b001, 0x01, 0x00, 0x00, 0x40];
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(
            ClientMessage::Pointer {
                x: 256,
                y: 64,
                buttons: 1
            },
            6
        )
    );

    // ClientCutText
    let mut bytes = alloc::vec![client_msg::CLIENT_CUT_TEXT, 0, 0, 0, 0, 0, 0, 2];
    bytes.extend_from_slice(b"hi");
    assert_eq!(
        parse_client(&bytes),
        Parsed::Message(ClientMessage::CutText(String::from("hi")), 10)
    );
}

#[test]
fn a_half_arrived_message_waits_rather_than_guessing() {
    for prefix in 0..8 {
        let bytes = alloc::vec![client_msg::KEY_EVENT, 1, 0, 0, 0, 0, 0, 0x61];
        assert_eq!(
            parse_client(&bytes[..prefix]),
            Parsed::Incomplete,
            "{prefix} bytes of an 8-byte KeyEvent"
        );
    }
}

#[test]
fn an_unknown_message_type_is_fatal_not_skipped() {
    assert_eq!(parse_client(&[250, 0, 0, 0]), Parsed::Unknown(250));
}

#[test]
fn the_server_headers_are_the_shape_the_rfc_prints() {
    assert_eq!(update_header(1), [0, 0, 0, 1]);
    assert_eq!(
        rect_header(0, 0, 720, 400, encoding::RAW),
        [0, 0, 0, 0, 0x02, 0xd0, 0x01, 0x90, 0, 0, 0, 0]
    );
    assert_eq!(
        rect_header(0, 0, 640, 480, encoding::DESKTOP_SIZE),
        [0, 0, 0, 0, 0x02, 0x80, 0x01, 0xe0, 0xff, 0xff, 0xff, 0x21]
    );
    assert_eq!(bell(), [2]);
    assert_eq!(server_cut_text("ab"), [3, 0, 0, 0, 0, 0, 0, 2, b'a', b'b']);
    assert_eq!(security_types(), [1, SECURITY_NONE]);
    assert_eq!(security_type_3_3(), [0, 0, 0, 1]);
    assert_eq!(security_result_ok(), [0, 0, 0, 0]);
    assert_eq!(
        security_result_failed("no"),
        [0, 0, 0, 1, 0, 0, 0, 2, b'n', b'o']
    );
}

/// The fuzz target's properties, on a corpus this build generates — so the
/// invariant is checked by `cargo test` and not only by a `cargo fuzz` run
/// nobody remembers to start (`fuzz/fuzz_targets/vnc_proto.rs`).
///
/// A 64-bit xorshift rather than a dependency: the sequence has to be the
/// same on every host and in every build, or a failure is not reproducible
/// (`CLAUDE.md`, determinism).
#[test]
fn arbitrary_bytes_parse_exactly_or_not_at_all() {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let len = (next() % 40) as usize;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            // Biased towards the six message types, so most cases are a
            // real message with a hostile body rather than an unknown byte.
            let word = next();
            #[allow(clippy::cast_possible_truncation)]
            bytes.push(if word % 3 == 0 {
                (word % 7) as u8
            } else {
                word as u8
            });
        }
        match parse_client(&bytes) {
            Parsed::Incomplete | Parsed::Unknown(_) | Parsed::Malformed => {}
            Parsed::Message(message, used) => {
                assert!(used > 0 && used <= bytes.len(), "{used} of {len}");
                // Exactly its own bytes parse to exactly itself.
                assert_eq!(
                    parse_client(&bytes[..used]),
                    Parsed::Message(message, used),
                    "framing is not exact for {bytes:02x?}"
                );
                // And no proper prefix is a whole message: a packet split
                // at the wrong byte must not become a keystroke.
                for cut in 1..used {
                    assert_eq!(
                        parse_client(&bytes[..cut]),
                        Parsed::Incomplete,
                        "a {cut}-byte prefix of {bytes:02x?} parsed whole"
                    );
                }
            }
        }
    }
}

#[test]
fn server_init_carries_the_geometry_and_the_name() {
    let bytes = server_init(720, 400, PixelFormat::DEFAULT, "rsemu");
    assert_eq!(&bytes[..4], [0x02, 0xd0, 0x01, 0x90]);
    assert_eq!(&bytes[4..20], PixelFormat::DEFAULT.encode());
    assert_eq!(&bytes[20..24], [0, 0, 0, 5]);
    assert_eq!(&bytes[24..], b"rsemu");
}
