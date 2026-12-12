//! T16/B3: both shipped provider example configs must parse + validate.

use of_provider::config::ProviderConfig;
use std::path::{Path, PathBuf};

#[path = "../../test-support/example_trusted_keys.rs"]
mod example_trusted_keys;

/// T37b: drop guard — no fixture-root litter under target/tmp.
struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!("tmp cleanup {}: {e}", self.0.display());
        }
    }
}

#[test]
fn platform_and_standalone_provider_examples_validate() {
    let root = TmpDir(
        Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("of-provider-examples-{}", std::process::id())),
    );
    std::fs::create_dir_all(&root.0).unwrap();
    let root = &root.0;
    for name in ["platform-of-provider.toml", "standalone-of-provider.toml"] {
        let raw = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../examples")
                .join(name),
        )
        .unwrap();
        example_trusted_keys::assert_example_key_placeholders(name, &raw);
        let text = example_trusted_keys::substitute_operator_key(&raw)
            .replace("__OF_ROOT__", &root.to_string_lossy())
            // RV-R72: every placeholder `of init` renders must be
            // substituted — an unparseable address now fails validate.
            .replace("__OF_CELL__", "cell-example-1")
            .replace("__OF_PROVIDER_METRICS__", "127.0.0.1:9100")
            .replace("__OF_SQL_ADDR__", "http://127.0.0.1:8082");
        let cfg: ProviderConfig = toml::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        cfg.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
        if name == "platform-of-provider.toml" {
            example_trusted_keys::assert_fixture_envelope_rejected(&cfg.desired.trusted_keys);
        }
    }
}
