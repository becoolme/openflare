//! Client-side validation for the source-map text carried by a
//! control-plane version upload. This mirrors the plane's acceptance
//! boundary so a generated map fails locally with a clear error rather
//! than after the rest of the deploy body has been assembled.

/// Largest accepted source map JSON text (UTF-8 bytes).
pub const MAX_SOURCE_MAP_BYTES: usize = 8 * 1024 * 1024;

/// Most mapping segments the plane decodes before rejecting the map.
pub const MAX_MAPPING_SEGMENTS: usize = 1_000_000;

/// Why a source map cannot be uploaded.
enum Rejection {
    /// Well-formed, but over a plane size limit. Large bundles hit this
    /// legitimately, so the deploy proceeds without the map.
    Limit(String),
    /// Not a map the plane accepts at all; indicates a bundler problem.
    Shape(String),
}

impl Rejection {
    fn into_message(self) -> String {
        match self {
            Rejection::Limit(message) | Rejection::Shape(message) => message,
        }
    }
}

fn mapping_segment_count(mappings: &str) -> usize {
    mappings
        .split([';', ','])
        .filter(|segment| !segment.is_empty())
        .count()
}

fn check_source_map_text(text: &str) -> Result<(), Rejection> {
    let shape = |message: &str| Rejection::Shape(message.to_string());
    if text.is_empty() {
        return Err(shape("source map must be non-empty text"));
    }
    if text.contains('\0') {
        return Err(shape("source map must not contain NUL characters"));
    }
    if text.len() > MAX_SOURCE_MAP_BYTES {
        return Err(Rejection::Limit(format!(
            "source map exceeds {MAX_SOURCE_MAP_BYTES} UTF-8 bytes"
        )));
    }
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| shape("source map must be valid JSON"))?;
    let map = value
        .as_object()
        .ok_or_else(|| shape("source map must be a JSON object"))?;
    if map.get("version").and_then(|v| v.as_f64()) != Some(3.0) {
        return Err(shape("source map version must be 3"));
    }
    if map.contains_key("sections") {
        return Err(shape("indexed source maps are not supported"));
    }
    let valid_string_array = |key: &str, required: bool| -> Result<(), Rejection> {
        match map.get(key) {
            Some(serde_json::Value::Array(values))
                if values.iter().all(|value| value.is_string()) =>
            {
                Ok(())
            }
            Some(_) => Err(Rejection::Shape(format!(
                "source map {key} must be an array of strings"
            ))),
            None if required => Err(Rejection::Shape(format!(
                "source map {key} must be an array of strings"
            ))),
            None => Ok(()),
        }
    };
    valid_string_array("sources", true)?;
    valid_string_array("names", false)?;
    for key in ["sourceRoot", "file"] {
        if map.get(key).is_some_and(|value| !value.is_string()) {
            return Err(Rejection::Shape(format!(
                "source map {key} must be a string"
            )));
        }
    }
    let Some(mappings) = map.get("mappings").and_then(|value| value.as_str()) else {
        return Err(shape("source map mappings must be a string"));
    };
    if mapping_segment_count(mappings) > MAX_MAPPING_SEGMENTS {
        return Err(Rejection::Limit(format!(
            "source map has more than {MAX_MAPPING_SEGMENTS} mapping segments"
        )));
    }
    Ok(())
}

/// Validate one source-map v3 JSON document against the control-plane
/// upload contract. This intentionally checks structure and size only;
/// decoding and cache safety are the plane's job.
pub fn validate_source_map_text(text: &str) -> Result<(), String> {
    check_source_map_text(text).map_err(Rejection::into_message)
}

/// Validate a generated source map (when the build emitted one) and
/// attach it to the control-plane version-upload body under the
/// contract shape `{ "sourceMap": { "text" } }`. Runs before the upload
/// request is sent.
///
/// A map over a plane size limit is left out and `Ok(Some(warning))` is
/// returned, so large minified bundles keep deploying (stack traces for
/// that version just stay minified). A malformed map fails the deploy
/// with guidance, since it points at a bundler problem.
pub fn set_version_body_source_map(
    body: &mut serde_json::Value,
    source_map: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(text) = source_map else {
        return Ok(None);
    };
    match check_source_map_text(text) {
        Ok(()) => {
            body["sourceMap"] = serde_json::json!({ "text": text });
            Ok(None)
        }
        Err(Rejection::Limit(reason)) => Ok(Some(format!(
            "generated source map not uploaded ({reason}); exception stack traces for this version stay minified"
        ))),
        Err(Rejection::Shape(reason)) => Err(format!(
            "generated source map is not uploadable ({reason}); set upload_source_maps = false to deploy without it"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_body_field_carries_text_only_when_present() {
        let mut body = serde_json::json!({ "mainModule": "index.js" });
        assert_eq!(set_version_body_source_map(&mut body, None).unwrap(), None);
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
    fn maps_over_plane_limits_are_skipped_with_a_warning() {
        let oversized = format!(
            "{{\"version\":3,\"sources\":[\"{}\"],\"mappings\":\"\"}}",
            "x".repeat(MAX_SOURCE_MAP_BYTES)
        );
        let segments = vec!["AAAA"; MAX_MAPPING_SEGMENTS + 1].join(",");
        let too_many_segments =
            format!(r#"{{"version":3,"sources":["index.ts"],"mappings":"{segments}"}}"#);
        for text in [oversized, too_many_segments] {
            let mut body = serde_json::json!({ "mainModule": "index.js" });
            let warning = set_version_body_source_map(&mut body, Some(&text))
                .unwrap()
                .expect("limit warning");
            assert!(warning.contains("not uploaded"), "{warning}");
            assert!(body.get("sourceMap").is_none());
        }
        let at_limit = vec!["AAAA"; MAX_MAPPING_SEGMENTS].join(";");
        validate_source_map_text(&format!(
            r#"{{"version":3,"sources":["index.ts"],"mappings":"{at_limit}"}}"#
        ))
        .unwrap();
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
