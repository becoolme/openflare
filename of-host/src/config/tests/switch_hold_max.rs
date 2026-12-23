//! #1268: `ingress.switchHoldMaxMs` validation bounds.

use super::*;

#[test]
fn switch_hold_max_ms_validation() {
    let bad: Vec<(&str, IngressConfig)> = vec![
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_max_ms: Some(0),
                ..Default::default()
            },
        ),
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_max_ms: Some(600_001),
                ..Default::default()
            },
        ),
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_ms: 10_000,
                switch_hold_max_ms: Some(9_999),
                ..Default::default()
            },
        ),
    ];
    for (field, cfg) in bad {
        let e = cfg.validate().unwrap_err().to_string();
        assert!(e.contains(field), "{field}: {e}");
    }
    IngressConfig {
        switch_hold_ms: 0,
        switch_hold_max_ms: Some(1),
        ..Default::default()
    }
    .validate()
    .unwrap();
}

/// A config that raised `switchHoldMs` before the ceiling key existed must
/// keep starting: the unset ceiling follows it.
#[test]
fn unset_switch_hold_max_ms_follows_a_large_switch_hold_ms() {
    for (hold, want) in [
        (0, 60_000),
        (10_000, 60_000),
        (30_001, 60_000),
        (60_001, 60_001),
        (300_000, 300_000),
    ] {
        let cfg: IngressConfig =
            serde_json::from_value(serde_json::json!({ "switchHoldMs": hold })).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_switch_hold_max_ms(), want, "hold={hold}");
    }
}
