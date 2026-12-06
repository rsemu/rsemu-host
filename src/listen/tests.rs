use super::*;

#[test]
fn a_bare_port_binds_the_loopback_only() {
    let addrs = resolve("5900").expect("a bare port");
    assert!(addrs.iter().all(|a| a.ip().is_loopback()), "{addrs:?}");
    let addrs = resolve(":5900").expect("a leading colon");
    assert!(addrs.iter().all(|a| a.ip().is_loopback()), "{addrs:?}");
    let addrs = resolve("0.0.0.0:5900").expect("an explicit address");
    assert!(addrs.iter().any(|a| a.ip().is_unspecified()), "{addrs:?}");
}

#[test]
fn a_nonsense_address_is_an_error_not_a_panic() {
    assert!(resolve("").is_err());
    assert!(resolve("not a host name at all:1").is_err());
}

#[test]
fn an_ephemeral_port_lands_somewhere_and_says_where() {
    let listener = bind(":0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    assert!(addr.port() != 0);
    assert!(addr.ip().is_loopback());
}
