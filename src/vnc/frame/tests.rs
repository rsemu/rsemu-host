use super::*;

fn surface(width: u32, height: u32, fill: [u8; 3]) -> Surface {
    let mut s = Surface::new(SurfaceFormat::BGRA8888, width, height);
    s.fill(fill);
    s
}

#[test]
fn the_first_update_is_a_whole_frame_even_when_incremental_was_asked() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    let s = surface(4, 2, [1, 2, 3]);
    let update = enc
        .update(&s, true)
        .expect("a client with nothing gets a frame");
    assert_eq!(&update[..4], update_header(1), "one rectangle");
    assert_eq!(
        update.len(),
        4 + 12 + 4 * 2 * 4,
        "header, rect header, and 4x2 32-bit pixels"
    );
    // BGRA8888 in, the default RFB format out: byte for byte the same.
    assert_eq!(&update[16..20], [3, 2, 1, 0xff]);
}

#[test]
fn an_unchanged_frame_produces_nothing_incrementally_and_a_frame_otherwise() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    let s = surface(4, 2, [1, 2, 3]);
    enc.update(&s, false).expect("the first one");
    assert!(enc.update(&s, true).is_none(), "nothing changed");
    assert!(
        enc.update(&s, false).is_some(),
        "a full request is always answered"
    );
}

#[test]
fn only_the_changed_rows_are_sent() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 4);
    let mut s = surface(4, 4, [0, 0, 0]);
    enc.update(&s, false).expect("the first one");
    s.put(2, 1, [0xff, 0, 0]);
    let update = enc.update(&s, true).expect("row 1 changed");
    assert_eq!(&update[..4], update_header(1));
    // y = 1, height = 1, full width.
    assert_eq!(&update[4..16], rect_header(0, 1, 4, 1, encoding::RAW));
    assert_eq!(update.len(), 4 + 12 + 4 * 4);
}

#[test]
fn two_separated_changes_become_two_rectangles() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 5);
    let mut s = surface(4, 5, [0, 0, 0]);
    enc.update(&s, false).expect("the first one");
    s.put(0, 0, [1, 1, 1]);
    s.put(0, 4, [1, 1, 1]);
    let update = enc.update(&s, true).expect("two bands changed");
    assert_eq!(&update[..4], update_header(2));
    assert_eq!(&update[4..16], rect_header(0, 0, 4, 1, encoding::RAW));
    let second = 16 + 4 * 4;
    assert_eq!(
        &update[second..second + 12],
        rect_header(0, 4, 4, 1, encoding::RAW)
    );
}

#[test]
fn a_changed_format_forces_a_whole_frame() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    let s = surface(4, 2, [1, 2, 3]);
    enc.update(&s, false).expect("the first one");
    assert!(enc.update(&s, true).is_none());
    let mut other = PixelFormat::DEFAULT;
    other.red_shift = 0;
    other.blue_shift = 16;
    enc.set_format(other);
    let update = enc
        .update(&s, true)
        .expect("everything it has is wrong now");
    assert_eq!(&update[16..20], [1, 2, 3, 0], "R G B in memory now");
}

#[test]
fn a_resize_tells_a_client_that_asked_and_crops_for_one_that_did_not() {
    // Asked for it.
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    enc.set_encodings(&[encoding::RAW, encoding::DESKTOP_SIZE]);
    assert!(enc.resizable());
    enc.update(&surface(4, 2, [0, 0, 0]), false).expect("first");
    let big = surface(8, 4, [9, 9, 9]);
    let update = enc.update(&big, true).expect("resized");
    // §7.8.2: DesktopSize is "the last rectangle in an update", and
    // nothing in the new geometry can come before the client knows it.
    assert_eq!(&update[..4], update_header(1), "DesktopSize, alone");
    assert_eq!(
        &update[4..16],
        rect_header(0, 0, 8, 4, encoding::DESKTOP_SIZE)
    );
    assert_eq!(update.len(), 4 + 12, "no pixel data in this update");
    assert_eq!(enc.announced(), (8, 4));
    // "...a complete update of the framebuffer at the next update", even
    // though the surface has not changed since and incremental was asked.
    let update = enc.update(&big, true).expect("the whole new frame");
    assert_eq!(&update[..4], update_header(1));
    assert_eq!(&update[4..16], rect_header(0, 0, 8, 4, encoding::RAW));
    assert_eq!(update.len(), 4 + 12 + 8 * 4 * 4);
    assert!(enc.update(&big, true).is_none(), "and then it is quiet");

    // Did not ask.
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    enc.set_encodings(&[encoding::RAW]);
    assert!(!enc.resizable());
    enc.update(&surface(4, 2, [0, 0, 0]), false).expect("first");
    let update = enc
        .update(&surface(8, 4, [9, 9, 9]), true)
        .expect("changed");
    assert_eq!(&update[..4], update_header(1));
    assert_eq!(&update[4..16], rect_header(0, 0, 4, 2, encoding::RAW));
    assert_eq!(
        update.len(),
        4 + 12 + 4 * 2 * 4,
        "still the geometry it was promised"
    );
    assert_eq!(enc.announced(), (4, 2));
}

/// RFC 6143 §7.6.1 describes an update as "a sequence of rectangles of
/// pixel data that the client should put into its framebuffer" — its
/// framebuffer, which for a client that never asked for DesktopSize is
/// still the size ServerInit gave it. The first frame after a resize was
/// cropped; every incremental one after it was not.
#[test]
fn a_cropped_client_is_never_sent_a_row_below_its_own_framebuffer() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    enc.set_encodings(&[encoding::RAW]);
    let mut s = surface(8, 4, [0, 0, 0]);
    enc.update(&s, false).expect("the cropped first frame");

    // A change the client cannot see is not an update at all.
    s.put(0, 3, [9, 9, 9]);
    assert!(
        enc.update(&s, true).is_none(),
        "row 3 is outside a 4x2 framebuffer"
    );

    // One it can see, next to one it cannot: only the visible band goes,
    // and it stops at the client's bottom edge.
    s.put(0, 1, [7, 7, 7]);
    s.put(0, 2, [7, 7, 7]);
    let update = enc.update(&s, true).expect("row 1 changed");
    assert_eq!(&update[..4], update_header(1));
    assert_eq!(&update[4..16], rect_header(0, 1, 4, 1, encoding::RAW));
    assert_eq!(update.len(), 4 + 12 + 4 * 4);
}

#[test]
fn a_shrunken_surface_pads_with_black_rather_than_running_off_the_end() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 4, 2);
    let update = enc
        .update(&surface(2, 1, [0xff, 0xff, 0xff]), false)
        .expect("a frame");
    assert_eq!(update.len(), 4 + 12 + 4 * 2 * 4);
    // Row 1 does not exist in the surface, so it is black.
    let row1 = 16 + 4 * 4;
    assert_eq!(&update[row1..row1 + 4], [0, 0, 0, 0]);
}

/// What the encoder did before it had a table: one pixel at a time,
/// through the two functions `proto` defines the format with. The repack
/// in `raw_rect` has to produce exactly these bytes.
fn reference(format: PixelFormat, s: &Surface, y: u16, width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    for row in 0..u32::from(height) {
        for column in 0..u32::from(width) {
            let rgb = s.get(column, u32::from(y) + row).unwrap_or([0, 0, 0]);
            format.put(format.pack(rgb), &mut out);
        }
    }
    out
}

/// Every pixel format shape the wire can ask for, against every surface
/// layout a scanout can hand over, at a geometry that crops on the right,
/// pads on the right and pads below — so the table, the row walk and the
/// black fill are all compared with the per-pixel definition.
#[test]
fn a_repacked_rectangle_is_byte_for_byte_the_per_pixel_definition() {
    let mut formats = Vec::new();
    for (bits, max, shifts) in [
        (32u8, [255u16, 255, 255], [16u8, 8, 0]),
        (32, [255, 255, 255], [0, 8, 16]),
        (32, [1023, 1023, 1023], [20, 10, 0]),
        (16, [31, 63, 31], [11, 5, 0]),
        (16, [31, 31, 31], [0, 5, 10]),
        (8, [7, 7, 3], [0, 3, 6]),
    ] {
        for big_endian in [false, true] {
            formats.push(PixelFormat {
                bits_per_pixel: bits,
                depth: bits,
                big_endian,
                true_colour: true,
                red_max: max[0],
                green_max: max[1],
                blue_max: max[2],
                red_shift: shifts[0],
                green_shift: shifts[1],
                blue_shift: shifts[2],
            });
        }
    }
    for layout in [
        SurfaceFormat::BGRA8888,
        SurfaceFormat::RGBA8888,
        SurfaceFormat::RGB888,
    ] {
        let mut s = Surface::new(layout, 5, 4);
        for y in 0..4u32 {
            for x in 0..5u32 {
                let v = (x * 53 + y * 101) as u8;
                s.put(x, y, [v, v.wrapping_mul(7), !v]);
            }
        }
        for format in &formats {
            assert!(format.is_well_formed(), "{format:?}");
            // Narrower than the surface, exactly it, and wider and taller.
            for (width, height) in [(3u16, 2u16), (5, 4), (7, 6)] {
                let mut enc = FrameEncoder::new(*format, width, height);
                let update = enc.update(&s, false).expect("a frame");
                assert_eq!(&update[..4], update_header(1));
                assert_eq!(
                    &update[4..16],
                    rect_header(0, 0, width, height, encoding::RAW)
                );
                assert_eq!(
                    &update[16..],
                    reference(*format, &s, 0, width, height),
                    "{layout} as {format:?} at {width}x{height}"
                );
            }
        }
    }
}

/// The table is `pack`, and `set_format` rebuilds it: every channel value
/// of every channel, after a format change, through the encoder.
#[test]
fn the_packing_table_is_the_packing_function() {
    let rgb565 = PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: false,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    };
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 1, 1);
    enc.set_format(rgb565);
    for value in 0..=255u8 {
        for rgb in [[value, 0, 0], [0, value, 0], [0, 0, value], [value; 3]] {
            let packed = enc.table[0][usize::from(rgb[0])]
                | enc.table[1][usize::from(rgb[1])]
                | enc.table[2][usize::from(rgb[2])];
            assert_eq!(packed, rgb565.pack(rgb), "{rgb:?}");
        }
    }
}

#[test]
fn an_empty_surface_is_not_a_panic() {
    let mut enc = FrameEncoder::new(PixelFormat::DEFAULT, 1, 1);
    let update = enc.update(&Surface::empty(), false).expect("a frame");
    assert_eq!(update.len(), 4 + 12 + 4);
}

#[test]
fn a_sixteen_bit_client_gets_two_bytes_a_pixel() {
    let rgb565 = PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: false,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    };
    let mut enc = FrameEncoder::new(rgb565, 2, 2);
    let update = enc
        .update(&surface(2, 2, [0xff, 0xff, 0xff]), false)
        .expect("a frame");
    assert_eq!(update.len(), 4 + 12 + 2 * 2 * 2);
    assert_eq!(&update[16..18], [0xff, 0xff]);
}
