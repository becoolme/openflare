//! Regression guard for the production reconcile ordering. The behavior
//! evidence is the real browser-run smoke lane; this source-level guard
//! makes the one-line ordering regression fail in ordinary Rust tests.

#[test]
fn render_inputs_refresh_precedes_desired_reconcile() {
    let source = include_str!("../src/bin/cell-controller.rs");
    let refresh = source
        .find("if let Some((source, dir)) = &render_inputs {")
        .expect("render-inputs refresh block missing");
    let reconcile = source
        .find("match controller.reconcile_once(now).await {")
        .expect("desired reconcile block missing");
    assert!(
        refresh < reconcile,
        "render-inputs must refresh before desired reconcile so same-transaction secrets are visible"
    );
}
