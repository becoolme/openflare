//! Raw-key ListObjectsV2 scan for the S3 R2 backend.
//!
//! Kept outside `s3.rs` because the backend file is already at the
//! repository's shrink-only size budget.

use super::{S3R2Provider, LIST_FETCH_BOUND, LIST_KEY_BOUND, S3_MAX_XML_BODY_BYTES};
use crate::context::BindingContext;
use crate::error::ProviderError;
use crate::limits::{R2_MAX_KEY_BYTES, R2_MAX_LIST_LIMIT};
use crate::r2::wire::{
    delimited_prefix_containing_key, list_entry_key, R2ListEntry, R2ListPage, R2ObjectMetadata,
};
use crate::upstream_body::read_body_capped;
use of_objstore::sigv4::SignedRequest;
use of_objstore::xml::from_str_bounded as xml_from_str;
use serde::Deserialize;
use std::collections::BTreeSet;

#[allow(clippy::too_many_arguments)]
pub(super) async fn scan_list(
    provider: &S3R2Provider,
    ctx: &BindingContext,
    prefix: &str,
    delimiter: Option<&str>,
    after: Option<&str>,
    resume: bool,
    limit: u16,
) -> Result<R2ListPage, ProviderError> {
    if limit == 0 || limit > R2_MAX_LIST_LIMIT || delimiter.is_some_and(str::is_empty) {
        return Err(ProviderError::R2InvalidOptions);
    }
    if prefix.len() > R2_MAX_KEY_BYTES {
        return Err(ProviderError::R2KeyTooLarge);
    }
    let root = provider.physical_key(ctx, "");
    let physical_prefix = format!("{root}{prefix}");
    let physical_after = after.map(|k| format!("{root}{k}"));
    #[derive(Deserialize)]
    struct ListBucketResult {
        #[serde(rename = "Contents", default)]
        contents: Vec<Contents>,
        #[serde(rename = "IsTruncated", default)]
        truncated: bool,
        #[serde(rename = "NextContinuationToken")]
        next_token: Option<String>,
    }
    #[derive(Deserialize)]
    struct Contents {
        #[serde(rename = "Key")]
        key: String,
    }
    let suppress_group = if resume {
        after.and_then(|key| {
            delimiter.and_then(|separator| delimited_prefix_containing_key(key, prefix, separator))
        })
    } else {
        None
    };
    let mut selected: Vec<(R2ListEntry, String)> = Vec::with_capacity(limit.into());
    let mut start_after = physical_after.clone();
    let mut continuation_token: Option<String> = None;
    let mut seen_tokens = BTreeSet::new();
    let mut furthest_key: Option<String> = None;
    let mut consumed_raw: Option<String> = None;
    let mut fetches = 0usize;
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut complete = false;
    'outer: while fetches < LIST_FETCH_BOUND && scanned < LIST_KEY_BOUND {
        fetches += 1;
        let mut query = vec![
            ("list-type".to_string(), "2".to_string()),
            ("prefix".to_string(), physical_prefix.clone()),
            ("max-keys".to_string(), "1000".to_string()),
        ];
        if let Some(token) = &continuation_token {
            query.push(("continuation-token".to_string(), token.clone()));
        } else if let Some(after_key) = &start_after {
            query.push(("start-after".to_string(), after_key.clone()));
        }
        let req = SignedRequest {
            method: reqwest::Method::GET,
            path: format!("/{}", provider.config.bucket),
            query,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = provider.send(req, ctx.remaining()).await?;
        if !response.status().is_success() {
            return Err(provider.s3_error(response, ctx.remaining()).await);
        }
        let bytes = tokio::time::timeout(
            ctx.remaining(),
            read_body_capped(response, S3_MAX_XML_BODY_BYTES),
        )
        .await
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        let page: ListBucketResult = xml_from_str(
            std::str::from_utf8(&bytes).map_err(|_| ProviderError::R2ProviderUnavailable(None))?,
        )
        .map_err(|_| ProviderError::R2ProviderUnavailable(None))?;
        scanned += page.contents.len();
        for object in &page.contents {
            let Some(logical) = object.key.strip_prefix(&root) else {
                continue;
            };
            if !logical.starts_with(prefix) {
                complete = true;
                break 'outer;
            }
            let entry = delimiter
                .and_then(|sep| {
                    logical[prefix.len()..].find(sep).map(|pos| {
                        R2ListEntry::DelimitedPrefix(
                            logical[..prefix.len() + pos + sep.len()].to_owned(),
                        )
                    })
                })
                .unwrap_or_else(|| {
                    R2ListEntry::Object(R2ObjectMetadata {
                        key: logical.to_string(),
                        version: String::new(),
                        size: 0,
                        etag: String::new(),
                        http_etag: String::new(),
                        uploaded: 0,
                        http_metadata: None,
                        custom_metadata: None,
                        range: None,
                        checksums: Default::default(),
                        storage_class: "Standard".into(),
                        ssec_key_md5: None,
                    })
                });
            if suppress_group
                .as_deref()
                .is_some_and(|suppressed| suppressed == list_entry_key(&entry))
            {
                consumed_raw = Some(logical.to_string());
                continue;
            }
            if let Some((last_entry, last_raw)) = selected.last_mut() {
                if list_entry_key(last_entry) == list_entry_key(&entry) {
                    *last_raw = logical.to_string();
                    consumed_raw = Some(logical.to_string());
                    continue;
                }
            }
            if selected.len() == usize::from(limit) {
                truncated = true;
                break 'outer;
            }
            consumed_raw = Some(logical.to_string());
            selected.push((entry, logical.to_string()));
        }
        if !page.truncated {
            complete = true;
            break;
        }
        // A continuation token is opaque, not an object key: echo it
        // in `continuation-token`. When the endpoint repeats a token,
        // only real key progress can move the scan forward; otherwise
        // the next request would repeat this page. Ending here leaves
        // the scan truncated instead of spinning until the fetch bound.
        let returned_token = page.next_token;
        let page_last_key = page.contents.last().map(|c| c.key.clone());
        let token_progress = returned_token
            .as_ref()
            .is_some_and(|token| !seen_tokens.contains(token));
        let key_progress = page_last_key
            .as_ref()
            .is_some_and(|key| furthest_key.as_ref().is_none_or(|furthest| key > furthest));
        if !token_progress && !key_progress {
            break;
        }
        if key_progress {
            furthest_key = page_last_key.clone();
        }
        if token_progress {
            continuation_token = returned_token.clone();
            start_after = None;
        } else {
            continuation_token = None;
            start_after = page_last_key;
        }
        if let Some(token) = returned_token {
            seen_tokens.insert(token);
        }
    }
    let truncated = truncated || !complete;
    let next_after = if truncated {
        consumed_raw.clone().or_else(|| after.map(str::to_owned))
    } else {
        None
    };
    // Resolve object metadata via HEAD fanout (bounded by limit).
    let mut objects = Vec::new();
    let mut delimited_prefixes = Vec::new();
    for (entry, _) in &selected {
        match entry {
            R2ListEntry::DelimitedPrefix(p) => delimited_prefixes.push(p.clone()),
            R2ListEntry::Object(meta) => {
                let physical = provider.checked_physical_key(ctx, &meta.key)?;
                let Some(headers) = provider.s3_head(&physical, None, ctx.remaining()).await?
                else {
                    // The object vanished between ListObjects and
                    // this HEAD. That is ordinary delete churn, not
                    // a backend failure of the whole page (the fs
                    // backend hides the same race).
                    continue;
                };
                objects.push(provider.decode_head(&meta.key, &headers, None)?);
            }
        }
    }
    Ok(R2ListPage {
        objects,
        delimited_prefixes,
        next_after,
    })
}
