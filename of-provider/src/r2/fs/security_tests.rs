//! Local object-file hardening regression tests.

use super::*;

/// Issue #1273: a symlink planted at an object file's leaf path must
/// fail the read instead of being followed outside the bucket layout.
#[test]
fn object_read_rejects_a_symlinked_object_file() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir has a workspace parent")
        .join("target/tmp-issue1273-object-symlink")
        .join(uuid::Uuid::now_v7().hyphenated().to_string());
    let bucket = base.join("tenant").join("bucket");
    std::fs::create_dir_all(&bucket).unwrap();
    let path = object_path(&bucket, "obj");
    let body = b"body";
    let checksums = hash_bytes(body);
    let etag = hex::encode(checksums.md5);
    let metadata = R2ObjectMetadata {
        key: "obj".to_string(),
        version: uuid::Uuid::now_v7().hyphenated().to_string(),
        size: body.len() as u64,
        etag: etag.clone(),
        http_etag: format!("\"{etag}\""),
        uploaded: now_ms(),
        http_metadata: Some(Default::default()),
        custom_metadata: Some(Default::default()),
        range: None,
        checksums: checksums.exposed(None),
        storage_class: "Standard".to_string(),
        ssec_key_md5: None,
    };
    write_object(&path, &metadata, body).unwrap();
    let escaped = base.join("escaped-object");
    std::fs::rename(&path, &escaped).unwrap();
    std::os::unix::fs::symlink(&escaped, &path).unwrap();

    assert!(
        read_object(&path, true).is_err(),
        "body read must not follow an object-file symlink"
    );
    assert!(
        read_object(&path, false).is_err(),
        "header read must not follow an object-file symlink"
    );
    let _ = std::fs::remove_dir_all(&base);
}
