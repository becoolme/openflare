//! Client-side validation for the source-map text carried by a
//! control-plane version upload. This mirrors the plane's acceptance
//! boundary so a generated map fails locally with a clear error rather
//! than after the rest of the deploy body has been assembled.

/// Largest accepted source map JSON text (UTF-8 bytes).
pub const MAX_SOURCE_MAP_BYTES: usize = 8 * 1024 * 1024;

/// Validate one source-map v3 JSON document against the control-plane
/// upload contract. This intentionally checks structure only; decoding
/// and cache safety are the plane's job.
pub fn validate_source_map_text(text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("source map must be non-empty text".into());
    }
    if text.contains('\0') {
        return Err("source map must not contain NUL characters".into());
    }
    if text.len() > MAX_SOURCE_MAP_BYTES {
        return Err(format!(
            "source map exceeds {MAX_SOURCE_MAP_BYTES} UTF-8 bytes"
        ));
    }
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "source map must be valid JSON".to_string())?;
    let map = value
        .as_object()
        .ok_or_else(|| "source map must be a JSON object".to_string())?;
    if map.get("version").and_then(|v| v.as_f64()) != Some(3.0) {
        return Err("source map version must be 3".into());
    }
    if map.contains_key("sections") {
        return Err("indexed source maps are not supported".into());
    }
    let valid_string_array = |key: &str, required: bool| -> Result<(), String> {
        match map.get(key) {
            Some(serde_json::Value::Array(values))
                if values.iter().all(|value| value.is_string()) =>
            {
                Ok(())
            }
            Some(_) => Err(format!("source map {key} must be an array of strings")),
            None if required => Err(format!("source map {key} must be an array of strings")),
            None => Ok(()),
        }
    };
    valid_string_array("sources", true)?;
    valid_string_array("names", false)?;
    for key in ["sourceRoot", "file"] {
        if map.get(key).is_some_and(|value| !value.is_string()) {
            return Err(format!("source map {key} must be a string"));
        }
    }
    if !map.get("mappings").is_some_and(|value| value.is_string()) {
        return Err("source map mappings must be a string".into());
    }
    Ok(())
}

/// Validate a generated source map (when the build emitted one) and
/// attach it to the control-plane version-upload body under the
/// contract shape `{ "sourceMap": { "text" } }`. Runs before the upload
/// request is sent, so an unuploadable map fails the deploy locally
/// with guidance rather than as a remote 400.
pub fn set_version_body_source_map(
    body: &mut serde_json::Value,
    source_map: Option<&str>,
) -> Result<(), String> {
    let Some(text) = source_map else {
        return Ok(());
    };
    validate_source_map_text(text).map_err(|err| {
        format!(
            "generated source map is not uploadable ({err}); set upload_source_maps = false to deploy without it"
        )
    })?;
    body["sourceMap"] = serde_json::json!({ "text": text });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_body_field_carries_text_only_when_present() {
        let mut body = serde_json::json!({ "mainModule": "index.js" });
        set_version_body_source_map(&mut body, None).unwrap();
        assert!(body.get("sourceMap").is_none());
        set_version_body_source_map(
            &mut body,
            Some(r#"{"version":3,"sources":["index.ts"],"mappings":"AAAA"}"#),
        )
        .unwrap();
        assert_eq!(
            body["sourceMap"]["text"].as_str().unwrap(),
            r#"{"version":3,"sources":["index.ts"],"mappings":"AAAA"}"#
        );
        let err = set_version_body_source_map(&mut body, Some("not json")).unwrap_err();
        assert!(err.contains("upload_source_maps = false"), "{err}");
    }

    #[test]
    fn valid_source_map_shape_passes() {
        validate_source_map_text(
            r#"{"version":3,"file":"index.js","sources":["index.ts"],"names":[],"mappings":"AAAA"}"#,
        )
        .unwrap();
    }

    #[test]
    fn invalid_shapes_fail_closed() {
        for (text, expected) in [
            ("", "non-empty"),
            ("not json", "valid JSON"),
            ("[]", "JSON object"),
            (r#"{"version":2,"sources":[],"mappings":""}"#, "version"),
            (
                r#"{"version":3,"sections":[],"sources":[],"mappings":""}"#,
                "indexed",
            ),
            (r#"{"version":3,"sources":{},"mappings":""}"#, "sources"),
            (
                r#"{"version":3,"sources":[],"names":[1],"mappings":""}"#,
                "names",
            ),
            (
                r#"{"version":3,"sources":[],"file":1,"mappings":""}"#,
                "file",
            ),
            (r#"{"version":3,"sources":[],"mappings":[]}"#, "mappings"),
        ] {
            let err = validate_source_map_text(text).unwrap_err();
            assert!(err.contains(expected), "{text}: {err}");
        }
        let oversized = format!(
            "{{\"version\":3,\"sources\":[\"{}\"],\"mappings\":\"\"}}",
            "x".repeat(MAX_SOURCE_MAP_BYTES)
        );
        assert!(validate_source_map_text(&oversized)
            .unwrap_err()
            .contains("exceeds"));
    }
}
