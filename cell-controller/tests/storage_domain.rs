//! Storage-domain fingerprint wiring through the real controller config loader.

use std::path::Path;

fn write_config(
    dir: &Path,
    objstore: &str,
    storage_purge: &str,
) -> Result<cell_controller::prod::ProdConfig, String> {
    let token = dir.join("cell-token");
    std::fs::write(&token, "test-cell-token-32bytes-000000000000").expect("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    let state = dir.join("state");
    let text = format!(
        concat!(
            "cell_id = \"c1\"\n",
            "control_plane_url = \"http://127.0.0.1:9\"\n",
            "allow_insecure_http = true\n",
            "token_file = {:?}\n",
            "cron_state_dir = {:?}\n",
            "trusted_keys = []\n",
            "{}\n{}"
        ),
        token.to_string_lossy(),
        state.to_string_lossy(),
        objstore,
        storage_purge
    );
    let path = dir.join("cell-controller.toml");
    std::fs::write(&path, text).expect("config");
    cell_controller::prod::load_config(path.to_str().expect("utf-8 path"))
}

fn s3_objstore(prefix: &str) -> String {
    format!(
        concat!(
            "[objstore]\n",
            "backend = \"s3\"\n",
            "[objstore.s3]\n",
            "endpoint = \"https://s3.internal:9000\"\n",
            "region = \"of\"\n",
            "bucket = \"of-prod\"\n",
            "access_key_file = \"/secrets/access-key\"\n",
            "secret_key_file = \"/secrets/secret-key\"\n",
            "prefix = \"{}\"\n"
        ),
        prefix
    )
}

fn kvrocks(url: &str) -> String {
    format!(
        "[storage_purge]\n[storage_purge.kvrocks]\nurl = \"{}\"\n",
        url
    )
}

#[test]
fn same_bucket_prefix_and_kvrocks_report_the_same_storage_domain() {
    let a_dir = tempfile::tempdir().expect("tempdir");
    let b_dir = tempfile::tempdir().expect("tempdir");
    let a = write_config(
        a_dir.path(),
        &s3_objstore("team-a"),
        &kvrocks("redis://:pass-a@kv.internal:6379/0"),
    )
    .expect("config a");
    let b = write_config(
        b_dir.path(),
        &s3_objstore("team-a"),
        &kvrocks("redis://:pass-b@kv.internal:6379/0"),
    )
    .expect("config b");
    let a_domain = cell_controller::storage_domain::from_config(&a).expect("cell a shared storage");
    let b_domain = cell_controller::storage_domain::from_config(&b).expect("cell b shared storage");
    assert_eq!(a_domain, b_domain);
}

#[test]
fn different_prefix_changes_the_storage_domain() {
    let a_dir = tempfile::tempdir().expect("tempdir");
    let b_dir = tempfile::tempdir().expect("tempdir");
    let a = write_config(
        a_dir.path(),
        &s3_objstore("team-a"),
        &kvrocks("redis://kv.internal:6379/0"),
    )
    .expect("config a");
    let b = write_config(
        b_dir.path(),
        &s3_objstore("team-b"),
        &kvrocks("redis://kv.internal:6379/0"),
    )
    .expect("config b");
    assert_ne!(
        cell_controller::storage_domain::from_config(&a),
        cell_controller::storage_domain::from_config(&b)
    );
}

#[test]
fn local_silo_and_no_external_kvrocks_omit_the_storage_domain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs_objstore = concat!(
        "[objstore]\n",
        "backend = \"fs\"\n",
        "[objstore.fs]\n",
        "root = \"/var/lib/of/objstore\"\n"
    );
    let cfg = write_config(dir.path(), fs_objstore, "").expect("config");
    assert_eq!(cell_controller::storage_domain::from_config(&cfg), None);
}
