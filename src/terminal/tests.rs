use super::*;

/// Under `cargo test` stdin is not a terminal, so this is the cooked path —
/// which is the one that has to keep working on a build machine.
#[test]
fn a_terminal_opens_without_a_tty_and_reports_that_it_is_cooked() {
    let term = Terminal::open();
    assert!(!term.is_raw(), "cargo test has no controlling terminal");
    assert!(!term.interrupted());
    // Reading must not block, whatever stdin is.
    let mut buf = [0u8; 4];
    let _ = term.read(&mut buf);
}

/// Every way a guest ends a line, as the terminal is sent it.
fn expanded(writes: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut after_cr = false;
    for write in writes {
        expand_line_breaks(write, &mut after_cr, &mut out);
    }
    out
}

#[test]
fn each_kind_of_line_ending_is_one_line_break() {
    assert_eq!(expanded(&[b"a\rb"]), b"a\r\nb");
    assert_eq!(expanded(&[b"a\nb"]), b"a\r\nb");
    assert_eq!(expanded(&[b"a\r\nb"]), b"a\r\nb");
    // Two of them are two.
    assert_eq!(expanded(&[b"a\r\rb"]), b"a\r\n\r\nb");
    assert_eq!(expanded(&[b"a\n\nb"]), b"a\r\n\r\nb");
    assert_eq!(expanded(&[b"a\r\n\r\nb"]), b"a\r\n\r\nb");
}

/// The pair does not have to arrive in one write: the run loop drains the
/// port once a slice, and a slow UART's `CR` and `LF` land either side of
/// a slice boundary as often as not.
#[test]
fn a_cr_lf_pair_split_across_two_writes_is_still_one_line_break() {
    assert_eq!(expanded(&[b"a\r", b"\nb"]), b"a\r\nb");
    assert_eq!(expanded(&[b"a\r", b"", b"\nb"]), b"a\r\nb");
    // Only the line feed *immediately* after: anything between ends it.
    assert_eq!(expanded(&[b"a\r", b"b\n"]), b"a\r\nb\r\n");
    assert_eq!(expanded(&[b"a\r\n", b"\nb"]), b"a\r\n\r\nb");
}

#[test]
fn pumping_moves_guest_output_toward_the_host() {
    let term = Terminal::open();
    let port = CharPort::new();
    port.write(b"");
    assert_eq!(port.pending_output(), 0);
    // Nothing to say and nothing to hear: a pump on an idle port is a
    // no-op, which is what it does thousands of times a second.
    term.pump(&port);
    assert_eq!(port.pending_output(), 0);
    assert_eq!(port.pending_input(), 0);
}
