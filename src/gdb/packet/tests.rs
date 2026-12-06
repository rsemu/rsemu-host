use super::*;

/// Everything the framer would see for one packet, acknowledgement first.
fn feed(framer: &mut Framer, bytes: &[u8]) -> Vec<Event> {
    bytes.iter().filter_map(|b| framer.push(*b)).collect()
}

#[test]
fn a_packet_round_trips_through_the_framer() {
    let mut out = Vec::new();
    frame(b"OK", &mut out);
    assert_eq!(out, b"$OK#9a");
    let mut framer = Framer::new();
    assert_eq!(feed(&mut framer, &out), vec![Event::Packet(b"OK".to_vec())]);
}

#[test]
fn the_four_special_bytes_are_escaped_and_come_back() {
    let payload = b"a#b$c}d*e";
    let mut wire = Vec::new();
    frame(payload, &mut wire);
    // None of the four may appear raw in the body.
    let body = &wire[1..wire.len() - 3];
    for special in *b"#$*" {
        assert!(!body.contains(&special), "raw {special:?} in {body:?}");
    }
    let mut framer = Framer::new();
    assert_eq!(
        feed(&mut framer, &wire),
        vec![Event::Packet(payload.to_vec())]
    );
}

#[test]
fn long_runs_compress_and_expand_exactly() {
    // 200 identical bytes: more than one count character can hold, so the
    // encoder has to emit several groups.
    let payload = vec![0x41u8; 200];
    let body = encode_body(&payload);
    assert!(body.len() < 20, "200 bytes compressed to {}", body.len());
    assert_eq!(decode_body(&body).as_deref(), Some(&payload[..]));
}

#[test]
fn every_run_length_round_trips() {
    // The count characters near `#` and `$` are the ones an encoder gets
    // wrong, so walk every length rather than spot-checking.
    for len in 1..=300usize {
        let payload = vec![0x30u8; len];
        let body = encode_body(&payload);
        assert!(
            !body.contains(&b'#') && !body.contains(&b'$'),
            "len {len} produced a packet terminator: {body:?}"
        );
        assert_eq!(
            decode_body(&body).as_deref(),
            Some(&payload[..]),
            "len {len}"
        );
    }
}

#[test]
fn a_bad_checksum_is_reported_not_believed() {
    let mut framer = Framer::new();
    assert_eq!(feed(&mut framer, b"$OK#00"), vec![Event::Corrupt]);
    // And the framer is usable again straight away.
    assert_eq!(
        feed(&mut framer, b"$OK#9a"),
        vec![Event::Packet(b"OK".to_vec())]
    );
}

#[test]
fn a_packet_split_across_reads_still_arrives() {
    let mut framer = Framer::new();
    let mut events = Vec::new();
    for chunk in [&b"$m1"[..], b"0,4", b"#", b"2", b"e"] {
        events.extend(feed(&mut framer, chunk));
    }
    assert_eq!(events, vec![Event::Packet(b"m10,4".to_vec())]);
}

#[test]
fn control_c_between_packets_is_an_interrupt() {
    let mut framer = Framer::new();
    assert_eq!(feed(&mut framer, &[INTERRUPT]), vec![Event::Interrupt]);
}

#[test]
fn acknowledgements_are_events_of_their_own() {
    let mut framer = Framer::new();
    assert_eq!(feed(&mut framer, b"+-"), vec![Event::Ack, Event::Nak]);
}

#[test]
fn malformed_bodies_are_rejected_rather_than_panicking() {
    // A trailing escape, a repeat with nothing to repeat, a count below the
    // bias, and a repeat that would blow the size limit.
    assert_eq!(decode_body(b"abc}"), None);
    assert_eq!(decode_body(b"*!"), None);
    assert_eq!(decode_body(b"a* "), Some(b"aaaa".to_vec()));
    assert_eq!(decode_body(b"a*\x00"), None);
    assert_eq!(decode_body(b"a*"), None);
}

#[test]
fn an_oversized_packet_is_refused_without_allocating_forever() {
    let mut framer = Framer::new();
    framer.push(b'$');
    for _ in 0..(MAX_PACKET + 16) {
        framer.push(b'z');
    }
    framer.push(b'#');
    framer.push(b'0');
    assert_eq!(framer.push(b'0'), Some(Event::Corrupt));
}

#[test]
fn hex_helpers_refuse_what_they_cannot_represent() {
    assert_eq!(parse_hex_u64(b""), None);
    assert_eq!(parse_hex_u64(b"12g4"), None);
    assert_eq!(parse_hex_u64(b"ffffffffffffffff"), Some(u64::MAX));
    assert_eq!(parse_hex_u64(b"1ffffffffffffffff"), None);
    assert_eq!(hex_decode(b"abc"), None);
    assert_eq!(hex_decode(b"00ff"), Some(vec![0x00, 0xff]));
    let mut out = Vec::new();
    push_hex_u64(&mut out, 0);
    push_hex_u64(&mut out, 0xc0de);
    assert_eq!(out, b"0c0de");
}
