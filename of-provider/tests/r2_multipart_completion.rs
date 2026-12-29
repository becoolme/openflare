//! Multipart completion evidence: a retry is acknowledged only for the
//! exact upload that committed, across metadata differences, overwrites,
//! expiry, and provider restarts.

mod support;

use of_provider::context::ResourceKind;
use of_provider::error::ProviderError;
use of_provider::r2::fs::FsR2Provider;
use of_provider::r2::s3::S3R2Provider;
use of_provider::r2::wire::{R2HttpMetadata, R2MultipartCreateOptions, R2UploadedPart};
use of_provider::r2::{MemoryR2Provider, R2Provider};
use of_provider::BindingContext;
use std::collections::BTreeMap;
use std::time::Duration;
use support::mock_s3::{mock_s3, s3_provider, s3_provider_with_ttl, CompleteFault};
use support::*;

fn ctx_for_tid(tid: &str, bucket: &str) -> BindingContext {
    let f = fixture();
    let store = store_with(
        &f,
        &desired(
            7,
            vec![
                tenant(
                    TENANT,
                    vec![worker(
                        WORKER,
                        VERSION,
                        DIGEST,
                        vec![r2_binding("BUCKET", BUCKET)],
                    )],
                ),
                tenant(
                    OTHER_TENANT,
                    vec![worker(
                        "w-other",
                        VERSION,
                        DIGEST,
                        vec![r2_binding("BUCKET", BUCKET)],
                    )],
                ),
            ],
        ),
        7,
    );
    let auth = authorizer(store, 30_000);
    let id = identity(
        if tid == TENANT { WORKER } else { "w-other" },
        "BUCKET",
        if tid == TENANT { WORKER } else { "w-other" },
        VERSION,
        DIGEST,
        bucket,
        7,
    );
    authorize(&auth, tid, &id, ResourceKind::R2).unwrap()
}

fn opts(metadata: &str) -> R2MultipartCreateOptions {
    R2MultipartCreateOptions {
        http_metadata: R2HttpMetadata {
            content_type: Some("text/plain".to_string()),
            ..Default::default()
        },
        custom_metadata: BTreeMap::from([("k".to_string(), metadata.to_string())]),
        ..Default::default()
    }
}

async fn upload_single(
    p: &dyn R2Provider,
    c: &BindingContext,
    key: &str,
    metadata: &str,
) -> (String, R2UploadedPart) {
    let id = p
        .create_multipart(c, key, &opts(metadata))
        .await
        .unwrap()
        .upload_id;
    let uploaded = p.upload_part(c, key, &id, 1, b"same", None).await.unwrap();
    (id, uploaded)
}

async fn shared_scenario(p: &dyn R2Provider) {
    let c = ctx_for_tid(TENANT, BUCKET);

    // Upload A commits and its exact retry is still acknowledged.
    let (up_a, pa) = upload_single(p, &c, "mp/obj", "v").await;
    let meta_a = p
        .complete_multipart(&c, "mp/obj", &up_a, std::slice::from_ref(&pa))
        .await
        .unwrap()
        .expect("A completes");
    assert_eq!(
        meta_a
            .custom_metadata
            .as_ref()
            .and_then(|m| m.get("k"))
            .map(String::as_str),
        Some("v")
    );
    let retried = p
        .complete_multipart(&c, "mp/obj", &up_a, std::slice::from_ref(&pa))
        .await
        .unwrap()
        .expect("A retry returns original metadata");
    assert_eq!(retried, meta_a);

    // B has identical part bytes but different metadata and is aborted.
    let (up_b, pb) = upload_single(p, &c, "mp/obj", "different").await;
    assert_eq!(
        pb.etag, pa.etag,
        "identical part bytes produce the same etag"
    );
    p.abort_multipart(&c, "mp/obj", &up_b).await.unwrap();
    assert!(matches!(
        p.complete_multipart(&c, "mp/obj", &up_b, &[pb]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));

    // Even identical metadata cannot make aborted B look like A's retry.
    let (up_c, pc) = upload_single(p, &c, "mp/same-meta", "v").await;
    p.complete_multipart(&c, "mp/same-meta", &up_c, &[pc])
        .await
        .unwrap()
        .expect("C completes");
    let (up_d, pd) = upload_single(p, &c, "mp/same-meta", "v").await;
    p.abort_multipart(&c, "mp/same-meta", &up_d).await.unwrap();
    assert!(matches!(
        p.complete_multipart(&c, "mp/same-meta", &up_d, &[pd]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));

    // A later overwrite by put does not turn B into a success and does not
    // erase A's own idempotent completion result.
    let (up_o, po) = upload_single(p, &c, "mp/overwrite", "original").await;
    let meta_o = p
        .complete_multipart(&c, "mp/overwrite", &up_o, std::slice::from_ref(&po))
        .await
        .unwrap()
        .expect("overwrite base completes");
    p.put(
        &c,
        "mp/overwrite",
        b"same",
        &of_provider::r2::wire::R2PutOptions {
            custom_metadata: BTreeMap::from([("k".to_string(), "new".to_string())]),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .expect("put overwrites");
    let (up_x, px) = upload_single(p, &c, "mp/overwrite", "aborted").await;
    p.abort_multipart(&c, "mp/overwrite", &up_x).await.unwrap();
    assert!(matches!(
        p.complete_multipart(&c, "mp/overwrite", &up_x, &[px]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));
    let retried_o = p
        .complete_multipart(&c, "mp/overwrite", &up_o, &[po])
        .await
        .unwrap()
        .expect("original upload retry survives overwrite");
    assert_eq!(retried_o, meta_o);
}

async fn expires_after_ttl(p: &dyn R2Provider, c: &BindingContext, key: &str) {
    let (up, uploaded) = upload_single(p, c, key, "v").await;
    let meta = p
        .complete_multipart(c, key, &up, std::slice::from_ref(&uploaded))
        .await
        .unwrap()
        .expect("completes before expiry");
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert!(matches!(
        p.complete_multipart(c, key, &up, &[uploaded]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));
    let _ = meta;
}

#[tokio::test]
async fn memory_completion_evidence_and_expiry() {
    let p = MemoryR2Provider::new();
    shared_scenario(&p).await;
    let expiring = MemoryR2Provider::new().with_upload_ttl_ms(150);
    expires_after_ttl(&expiring, &ctx_for_tid(TENANT, BUCKET), "mp/expire").await;
}

#[tokio::test]
async fn fs_completion_evidence_overwrite_expiry_and_restart() {
    let dir = TestDir::new();
    let root = dir.path().join("r2");
    let p = FsR2Provider::new(root.clone(), 64 * 1024 * 1024).unwrap();
    shared_scenario(&p).await;

    let expiring = FsR2Provider::new(dir.path().join("r2-exp"), 64 * 1024 * 1024)
        .unwrap()
        .with_upload_ttl_ms(150);
    expires_after_ttl(&expiring, &ctx_for_tid(TENANT, BUCKET), "mp/expire").await;

    let c = ctx_for_tid(TENANT, BUCKET);
    let (up_a, pa) = upload_single(&p, &c, "mp/restart", "persisted").await;
    let meta_a = p
        .complete_multipart(&c, "mp/restart", &up_a, std::slice::from_ref(&pa))
        .await
        .unwrap()
        .expect("A completes before restart");
    assert_eq!(p.sweep_staging().unwrap().expired, 0);
    let (up_b, pb) = upload_single(&p, &c, "mp/restart", "aborted").await;
    p.abort_multipart(&c, "mp/restart", &up_b).await.unwrap();
    drop(p);

    let restarted = FsR2Provider::new(root, 64 * 1024 * 1024).unwrap();
    assert_eq!(
        restarted
            .complete_multipart(&c, "mp/restart", &up_a, &[pa])
            .await
            .unwrap()
            .expect("A retry survives restart"),
        meta_a
    );
    assert!(matches!(
        restarted
            .complete_multipart(&c, "mp/restart", &up_b, &[pb])
            .await,
        Err(ProviderError::R2MultipartInvalid)
    ));
}

#[tokio::test]
async fn s3_completion_evidence_overwrite_expiry_and_restart() {
    let (addr, _state) = mock_s3();
    let p = s3_provider(addr);
    shared_scenario(&p).await;

    let expiring = s3_provider_with_ttl(addr, 150);
    expires_after_ttl(&expiring, &ctx_for_tid(TENANT, BUCKET), "mp/expire").await;

    let c = ctx_for_tid(TENANT, BUCKET);
    let (up_a, pa) = upload_single(&p, &c, "mp/restart", "persisted").await;
    let meta_a = p
        .complete_multipart(&c, "mp/restart", &up_a, std::slice::from_ref(&pa))
        .await
        .unwrap()
        .expect("A completes before restart");
    let (up_b, pb) = upload_single(&p, &c, "mp/restart", "aborted").await;
    p.abort_multipart(&c, "mp/restart", &up_b).await.unwrap();
    drop(p);

    let restarted: S3R2Provider = s3_provider(addr);
    assert_eq!(
        restarted
            .complete_multipart(&c, "mp/restart", &up_a, &[pa])
            .await
            .unwrap()
            .expect("A retry survives provider restart via marker"),
        meta_a
    );
    assert!(matches!(
        restarted
            .complete_multipart(&c, "mp/restart", &up_b, &[pb])
            .await,
        Err(ProviderError::R2MultipartInvalid)
    ));
}

#[tokio::test]
async fn s3_pending_retry_rejects_same_bytes_overwrite() {
    let (addr, state) = mock_s3();
    let p = s3_provider(addr);
    let c = ctx_for_tid(TENANT, BUCKET);
    let (up_a, pa) = upload_single(&p, &c, "mp/pending", "A").await;
    {
        let mut g = state.lock().unwrap();
        g.complete_fault = Some((CompleteFault::Status500, true));
        g.drop_next_head = true;
    }
    assert!(matches!(
        p.complete_multipart(&c, "mp/pending", &up_a, std::slice::from_ref(&pa))
            .await,
        Err(ProviderError::R2ResultUnknown(_))
    ));

    // A second multipart upload commits identical part bytes to the same
    // key, so the composite etag matches but the object version does not.
    let (up_c, pc) = upload_single(&p, &c, "mp/pending", "C").await;
    let meta_c = p
        .complete_multipart(&c, "mp/pending", &up_c, &[pc.clone()])
        .await
        .unwrap()
        .expect("C completes over the ambiguous object");
    assert!(matches!(
        p.complete_multipart(&c, "mp/pending", &up_a, &[pa]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));
    assert_eq!(
        p.complete_multipart(&c, "mp/pending", &up_c, &[pc])
            .await
            .unwrap()
            .expect("C retry still returns its own metadata"),
        meta_c
    );
}

#[tokio::test]
async fn s3_ambiguous_complete_cannot_claim_an_older_same_bytes_object() {
    for (restart, label) in [(false, "B"), (true, "B"), (true, "A")] {
        let (addr, state) = mock_s3();
        let p = s3_provider(addr);
        let c = ctx_for_tid(TENANT, BUCKET);
        let key = "mp/preexisting";
        let (old_id, old_part) = upload_single(&p, &c, key, "A").await;
        let old = p
            .complete_multipart(&c, key, &old_id, &[old_part])
            .await
            .unwrap()
            .unwrap();
        let (id, part) = upload_single(&p, &c, key, label).await;
        let p = if restart { s3_provider(addr) } else { p };
        state.lock().unwrap().complete_fault = Some((CompleteFault::Status500, false));
        let outcome = p
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await;
        assert!(
            matches!(outcome, Err(ProviderError::R2ResultUnknown(_))),
            "{outcome:?}"
        );

        // A real commit of the same bytes must still be confirmable after
        // switching replicas, even when the successful response was lost.
        let next = s3_provider(addr);
        state.lock().unwrap().complete_fault = Some((CompleteFault::Status500, true));
        let committed = next
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(committed.version, old.version);
        assert_eq!(committed.custom_metadata.as_ref().unwrap()["k"], label);
        assert_eq!(
            s3_provider(addr)
                .complete_multipart(&c, key, &id, &[part])
                .await
                .unwrap()
                .unwrap(),
            committed
        );
    }
}

#[tokio::test]
async fn s3_rejected_completion_keeps_identity_for_fresh_provider() {
    for (fault, auth_rejection) in [
        (CompleteFault::AccessDenied, true),
        (CompleteFault::InvalidPart, false),
    ] {
        let (addr, state) = mock_s3();
        let p = s3_provider(addr);
        let c = ctx_for_tid(TENANT, BUCKET);
        let key = "mp/rejected";
        let (id, part) = upload_single(&p, &c, key, "rejected").await;
        state.lock().unwrap().complete_fault = Some((fault, false));
        let err = p
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await
            .unwrap_err();
        if auth_rejection {
            assert!(matches!(err, ProviderError::R2ProviderAuth(_)), "{err:?}");
        } else {
            assert!(matches!(err, ProviderError::R2MultipartInvalid), "{err:?}");
        }

        let reset_written = state
            .lock()
            .unwrap()
            .log
            .iter()
            .any(|(method, path, headers)| {
                method == "PUT"
                    && path.contains("of-mp-complete")
                    && headers
                        .iter()
                        .any(|(k, v)| k == "if-match" && !v.is_empty())
            });
        assert!(
            reset_written,
            "rejection must clear completion evidence conditionally"
        );

        // The upload is still open. A fresh provider (also a restart) must
        // recover the create-time identity and commit it.
        let committed = s3_provider(addr)
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await
            .unwrap()
            .expect("fresh provider commits after rejection");
        assert_eq!(committed.custom_metadata.as_ref().unwrap()["k"], "rejected");
        assert_eq!(
            s3_provider(addr)
                .complete_multipart(&c, key, &id, &[part])
                .await
                .unwrap()
                .unwrap(),
            committed
        );
    }
}

#[tokio::test]
async fn s3_rejected_completion_allows_corrected_parts_retry() {
    let (addr, state) = mock_s3();
    let p = s3_provider(addr);
    let c = ctx_for_tid(TENANT, BUCKET);
    let key = "mp/corrected";
    let (id, part) = upload_single(&p, &c, key, "v").await;
    let wrong = R2UploadedPart {
        part_number: 1,
        etag: "0".repeat(32),
    };
    assert!(matches!(
        p.complete_multipart(&c, key, &id, &[wrong]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));
    state.lock().unwrap().complete_fault = Some((CompleteFault::AccessDenied, false));
    assert!(matches!(
        p.complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ProviderAuth(_))
    ));

    // The open upload accepts a corrected part after both rejections.
    let corrected = p
        .upload_part(&c, key, &id, 1, b"fixed", None)
        .await
        .unwrap();
    assert_ne!(corrected.etag, part.etag);
    let meta = s3_provider(addr)
        .complete_multipart(&c, key, &id, std::slice::from_ref(&corrected))
        .await
        .unwrap()
        .expect("fresh provider commits corrected part");
    assert_eq!(meta.size, 5);
    assert_eq!(meta.custom_metadata.as_ref().unwrap()["k"], "v");
}

#[tokio::test]
async fn s3_rejected_completion_identity_ends_on_abort_and_expiry() {
    let (addr, state) = mock_s3();
    let p = s3_provider(addr);
    let c = ctx_for_tid(TENANT, BUCKET);
    let key = "mp/aborted";
    let (id, part) = upload_single(&p, &c, key, "abort").await;
    state.lock().unwrap().complete_fault = Some((CompleteFault::AccessDenied, false));
    assert!(matches!(
        p.complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ProviderAuth(_))
    ));
    p.abort_multipart(&c, key, &id).await.unwrap();
    assert!(matches!(
        p.complete_multipart(&c, key, &id, &[part.clone()]).await,
        Err(ProviderError::R2MultipartInvalid)
    ));
    assert!(matches!(
        s3_provider(addr)
            .complete_multipart(&c, key, &id, &[part])
            .await,
        Err(ProviderError::R2MultipartInvalid)
    ));

    let (addr, state) = mock_s3();
    let short = s3_provider_with_ttl(addr, 150);
    let c = ctx_for_tid(TENANT, BUCKET);
    let key = "mp/expired";
    let (id, part) = upload_single(&short, &c, key, "expiry").await;
    state.lock().unwrap().complete_fault = Some((CompleteFault::AccessDenied, false));
    assert!(matches!(
        short
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ProviderAuth(_))
    ));
    tokio::time::sleep(Duration::from_millis(220)).await;
    let out = s3_provider_with_ttl(addr, 150)
        .complete_multipart(&c, key, &id, &[part])
        .await;
    assert!(
        matches!(out, Err(ProviderError::R2ResultUnknown(_))),
        "{out:?}"
    );
}

#[tokio::test]
async fn s3_rejected_completion_cannot_claim_older_same_bytes_object() {
    let (addr, state) = mock_s3();
    let p = s3_provider(addr);
    let c = ctx_for_tid(TENANT, BUCKET);
    let key = "mp/rejected-older";
    let (old_id, old_part) = upload_single(&p, &c, key, "old").await;
    let old = p
        .complete_multipart(&c, key, &old_id, &[old_part])
        .await
        .unwrap()
        .unwrap();
    let (id, part) = upload_single(&p, &c, key, "new").await;
    state.lock().unwrap().complete_fault = Some((CompleteFault::AccessDenied, false));
    assert!(matches!(
        p.complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ProviderAuth(_))
    ));

    // An ambiguous retry must not confirm the older object, even though
    // its bytes and composite etag are identical.
    state.lock().unwrap().complete_fault = Some((CompleteFault::Status500, false));
    assert!(matches!(
        s3_provider(addr)
            .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ResultUnknown(_))
    ));

    state.lock().unwrap().complete_fault = Some((CompleteFault::Status500, true));
    let committed = s3_provider(addr)
        .complete_multipart(&c, key, &id, &[part])
        .await
        .unwrap()
        .unwrap();
    assert_ne!(committed.version, old.version);
    assert_eq!(committed.custom_metadata.as_ref().unwrap()["k"], "new");
}

#[tokio::test]
async fn s3_an_uncommitted_attempt_does_not_leave_a_success_marker() {
    let (addr, state) = mock_s3();
    let p = s3_provider(addr);
    let c = ctx_for_tid(TENANT, BUCKET);
    let key = "mp/uncommitted";
    let (old, first) = upload_single(&p, &c, key, "old").await;
    p.complete_multipart(&c, key, &old, &[first])
        .await
        .unwrap()
        .unwrap();
    let (id, part) = upload_single(&p, &c, key, "new").await;
    state.lock().unwrap().complete_fault = Some((CompleteFault::Status500, false));
    assert!(matches!(
        p.complete_multipart(&c, key, &id, std::slice::from_ref(&part))
            .await,
        Err(ProviderError::R2ResultUnknown(_))
    ));
    p.abort_multipart(&c, key, &id).await.unwrap();
    for provider in [p, s3_provider(addr)] {
        assert!(matches!(
            provider
                .complete_multipart(&c, key, &id, std::slice::from_ref(&part))
                .await,
            Err(ProviderError::R2MultipartInvalid)
        ));
    }
}
