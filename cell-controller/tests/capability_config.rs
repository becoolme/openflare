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
