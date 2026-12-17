//! Capability operator opt-ins: feature bits that depend on cell-local
//! data-plane configuration must stay false unless the controller config
//! explicitly claims them.

fn parse(extra: &str) -> cell_controller::prod::ProdConfig {
    let text = format!(
        "cell_id = \"c1\"\ncontrol_plane_url = \"https://cp\"\ntoken_file = \"/token\"\ntrusted_keys = []\n{extra}"
    );
    toml::from_str(&text).unwrap()
}

#[test]
fn ai_capability_is_operator_opt_in() {
    assert!(!parse("").ai);
    assert!(parse("ai = true\n").ai);
}

#[test]
fn traffic_analytics_section_is_optional_with_defaults() {
    assert!(parse("").traffic_analytics.is_none());
    let cfg = parse("[traffic_analytics]\n").traffic_analytics.unwrap();
    assert_eq!(cfg.token_env, "OF_TRAFFIC_ANALYTICS_TOKEN");
    assert_eq!(cfg.interval_secs, 30);
    assert_eq!(cfg.timeout_ms, 10_000);
    let cfg = parse("[traffic_analytics]\ntokenEnv = \"T\"\nintervalSecs = 15\n")
        .traffic_analytics
        .unwrap();
    assert_eq!(cfg.token_env, "T");
    assert_eq!(cfg.interval_secs, 15);
    let text = "cell_id = \"c1\"\ncontrol_plane_url = \"https://cp\"\ntoken_file = \"/token\"\ntrusted_keys = []\n[traffic_analytics]\nbogus = 1\n";
    assert!(toml::from_str::<cell_controller::prod::ProdConfig>(text).is_err());
}
