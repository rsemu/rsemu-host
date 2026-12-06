use super::*;

#[test]
fn a_bare_path_is_a_file_and_not_a_scheme() {
    // Reading fails, but it fails as a *path*, which is the whole claim:
    // a Windows drive letter must not be mistaken for a media source.
    let e = read("C:\\roms\\fw.bin").unwrap_err();
    let Error::Config { at, message } = e else {
        panic!("expected a config error");
    };
    assert_eq!(at, "C:\\roms\\fw.bin");
    assert!(message.contains("cannot be read"), "{message}");
}

#[test]
fn a_missing_file_names_itself() {
    let e = read("/nonexistent/rsemu/media-test.bin").unwrap_err();
    let Error::Config { at, .. } = e else {
        panic!("expected a config error");
    };
    assert_eq!(at, "/nonexistent/rsemu/media-test.bin");
}

#[cfg(not(feature = "media-adf"))]
#[test]
fn an_adf_scheme_this_build_lacks_says_which_feature_it_wants() {
    let e = read("adf:/some/disk.adf").unwrap_err();
    let Error::Config { message, .. } = e else {
        panic!("expected a config error");
    };
    assert!(message.contains("media-adf"), "{message}");
}

#[cfg(not(feature = "media-kickstart"))]
#[test]
fn a_scheme_this_build_lacks_says_which_feature_it_wants() {
    let e = read("kickstart:/some/kick.rom").unwrap_err();
    let Error::Config { message, .. } = e else {
        panic!("expected a config error");
    };
    assert!(message.contains("media-kickstart"), "{message}");
}
