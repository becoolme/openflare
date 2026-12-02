//! Cross-crate parity gate: the render side (`vrt_config::capnp::socket_file`)
//! and the dial side (`vrt_securefs::socket_file_name` / `socket_path`) cannot
//! depend on each other, so the bounded socket-file encoding is duplicated by
//! design. If the two implementations ever drift, workerd binds one file name
//! while ingress dials another — a silent, total ingress outage for exactly
//! the long-id tenants this encoding exists to save. This test pins them
//! byte-for-byte across the shapes that matter.

use std::path::Path;

fn parity_corpus() -> Vec<String> {
    let mut segments = vec![
        // Short ids — must keep the legible pass-through shape.
        "w1".to_string(),
        "team-1:edge".to_string(),
        // Boundary probes around the 48-byte file-name budget.
        "a".repeat(43),
        "a".repeat(44),
        "x".repeat(100),
        // Bytes that exercise the %XX escape path (multi-byte UTF-8,
        // colons, dots, slashes, spaces).
        "team:worker.name/with spaces".to_string(),
        "téam-αβγ:wörker-δ".to_string(),
    ];
    // The exact composite id shape that crash-looped production in the
    // control-plane e2e (team-<ts>-<rand> + assets-<ts>-<rand>), plus
    // every aux-socket facade the render emits for it.
    let failing = "team-1796242958194-160767:assets-1796242958194-160767";
    segments.push(failing.to_string());
    for suffix in ["-qconsumer", "-wfops", "-cron", "-images"] {
        segments.push(format!("{failing}{suffix}"));
    }
    segments
}

#[test]
fn render_and_dial_sides_produce_identical_file_names() {
    for segment in parity_corpus() {
        let render_side = vrt_config::capnp::socket_file(&segment);
        let dial_side = vrt_securefs::socket_file_name(&segment);
        assert_eq!(
            render_side, dial_side,
            "socket file name drift for segment {segment:?}: render={render_side} dial={dial_side}"
        );
    }
}

#[test]
fn socket_path_carries_the_same_file_name() {
    let dir = Path::new("/tmp/openflare-parity-probe");
    for segment in parity_corpus() {
        let path = vrt_securefs::socket_path(dir, &segment);
        let expected = vrt_config::capnp::socket_file(&segment);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(expected.as_str()),
            "socket_path file-name drift for segment {segment:?}"
        );
    }
}

#[test]
fn hashed_names_stay_inside_the_budget() {
    for segment in parity_corpus() {
        let name = vrt_config::capnp::socket_file(&segment);
        assert!(
            name.len() <= vrt_config::capnp::SOCKET_FILE_BUDGET,
            "socket file name {name:?} ({} bytes) exceeds the budget",
            name.len()
        );
    }
}

#[test]
fn distinct_long_segments_never_collide() {
    // The hash truncation is 128 bits, but the collision that would actually
    // hurt is two realistic ids mapping to the same file. Pin determinism
    // and distinctness for near-identical long inputs.
    let base = "team-1796242958194-160767:assets-1796242958194-16076";
    let a = vrt_config::capnp::socket_file(&format!("{base}7"));
    let b = vrt_config::capnp::socket_file(&format!("{base}8"));
    assert_ne!(a, b);
    assert_eq!(a, vrt_config::capnp::socket_file(&format!("{base}7")));
}
