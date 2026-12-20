//! #1268: `ingress.switchHoldMaxMs` validation bounds.

use super::*;

#[test]
fn switch_hold_max_ms_validation() {
    let bad: Vec<(&str, IngressConfig)> = vec![
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_max_ms: 0,
                ..Default::default()
            },
        ),
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_max_ms: 600_001,
                ..Default::default()
            },
        ),
        (
            "switchHoldMaxMs",
            IngressConfig {
                switch_hold_ms: 10_000,
                switch_hold_max_ms: 9_999,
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
        switch_hold_max_ms: 1,
        ..Default::default()
    }
    .validate()
    .unwrap();
}
