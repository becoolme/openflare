#[test]
fn socket_file_matches_securefs_encoding() {
    assert_eq!(super::socket_file("w1"), "w1.sock");
    assert_eq!(super::socket_file("team-1:edge"), "team-1%3Aedge.sock");
    assert_eq!(
        super::socket_file("team-1:edge-qconsumer"),
        "team-1%3Aedge-qconsumer.sock"
    );
}

#[test]
fn socket_file_is_bounded_for_long_ids() {
    // The e2e overflow that motivated the budget: composite ids of this
    // length crash workerd with SUN_LEN when rendered legibly.
    let long = "team-1796242958194-160767:assets-1796242958194-160767";
    let file = super::socket_file(long);
    assert!(
        file.len() <= super::SOCKET_FILE_BUDGET,
        "file too long: {file}"
    );
    assert!(file.starts_with('h'), "long ids must hash: {file}");
    assert!(file.ends_with(".sock"));
    // deterministic — render and dial side compose independently
    assert_eq!(file, super::socket_file(long));
    // distinct inputs never share a name (within hash collision bounds)
    assert_ne!(file, super::socket_file(&format!("{long}x")));
    // aux suffixes are bounded too
    assert!(super::socket_file(&format!("{long}-qconsumer")).len() <= super::SOCKET_FILE_BUDGET);
    // short ids keep the legible shape
    assert_eq!(super::socket_file("w1"), "w1.sock");
}

#[test]
fn unix_socket_addr_fails_closed_beyond_budget() {
    assert!(super::unix_socket_addr("/run", "w1.sock").is_ok());
    let deep = "x".repeat(200);
    let err = super::unix_socket_addr(&deep, "w1.sock");
    assert!(
        err.is_err(),
        "overlong dir must fail closed, not reach workerd"
    );
}

#[test]
fn unix_socket_addr_rejects_dot_and_empty_segments() {
    for file in [
        "",
        "..",
        "../w1.sock",
        "tenant/../w1.sock",
        "tenant/./w1.sock",
        "tenant//w1.sock",
        "/tenant/w1.sock",
        "tenant/w1.sock/",
    ] {
        assert!(
            super::unix_socket_addr("/run", file).is_err(),
            "{file:?} must fail closed"
        );
    }
    assert_eq!(
        super::unix_socket_addr("/run", "tenant/ctr/http.sock").unwrap(),
        "/run/tenant/ctr/http.sock"
    );
}

#[test]
fn container_socket_path_rejects_path_component_identifiers() {
    for (tenant, container) in [
        (".", "ctr"),
        ("..", "ctr"),
        ("tenant", "."),
        ("tenant", ".."),
    ] {
        assert!(
            super::container_socket_path("/run/containers", tenant, container, "http").is_err(),
            "tenant={tenant:?} container={container:?} must fail closed"
        );
    }
    assert_eq!(
        super::container_socket_path("/run/containers", "team.v1", "ctr.v1", "http").unwrap(),
        "/run/containers/team.v1/ctr.v1/http.sock"
    );
    assert!(
        super::container_socket_path("/run/containers", "team", "ctr", "../http").is_err(),
        "a traversal port name must fail closed"
    );
}

use super::*;

#[test]
fn env_name_is_injective_and_env_charset_safe() {
    // `__` separator can never appear inside an encoded half, so the
    // (workerId, bindingName) → name mapping cannot collide.
    let cases = [
        ("w-1", "TOK", "OF_S_w_x2d1__TOK"),
        ("w_1", "$A", "OF_S_w_x5f1___x24A"),
        ("a.b:c", "N", "OF_S_a_x2eb_x3ac__N"),
    ];
    for (w, n, want) in cases {
        let got = secret_env_name(w, n);
        assert_eq!(got, want);
        assert!(got.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    }
    // Tricky pairs that naive `A_B` joining would collide are
    // distinct here.
    let a = secret_env_name("x", "y_z");
    let b = secret_env_name("x_y", "z");
    assert_ne!(a, b);
    assert_eq!(a, "OF_S_x__y_x5fz");
    assert_eq!(b, "OF_S_x_x5fy__z");
}
