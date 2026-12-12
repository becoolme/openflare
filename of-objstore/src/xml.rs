//! Bounded deserialization for S3 XML responses.
//!
//! The S3 endpoints parsed here are not all operator-controlled: a
//! tenant can register a managed R2 mount pointing at a server it
//! controls, so response bodies reaching this parser are
//! tenant-controlled input. quick-xml 0.38 (the previously pinned
//! version) ran an O(N^2) duplicate-attribute check per start tag and
//! pushed every `xmlns` declaration into the namespace resolver
//! without a per-tag bound, so one crafted page inside the 16 MiB
//! body cap could burn minutes of provider CPU or allocate far more
//! heap than the input size (becoolme/openflare#543).
//!
//! Two layers now apply:
//!
//! - quick-xml is pinned to 0.41, where the duplicate check switches
//!   to a hashed path and the namespace resolver caps declarations
//!   per element (256);
//! - [`from_str_bounded`] additionally pre-scans the document in
//!   linear time and rejects it *before* deserialization when any
//!   start tag carries more than [`MAX_ATTRS_PER_ELEMENT`]
//!   attributes, any element declares more than
//!   [`MAX_NS_DECLS_PER_ELEMENT`] namespaces, more than
//!   [`MAX_NS_DECLS_IN_SCOPE`] namespace declarations are in scope at
//!   once (nested elements each declaring a few namespaces would
//!   otherwise accumulate resolver heap proportional to depth), or
//!   elements nest deeper than [`MAX_DEPTH`].
//!
//! The bounds are far above every legitimate S3 response shape: the
//! root element carries at most a default `xmlns` (plus optionally
//! `xmlns:xsi`/`xsi:schemaLocation` on some backends), item elements
//! carry no attributes, and nesting is at most a handful of levels
//! (`ListBucketResult > Contents > Key`). The scan is a single
//! left-to-right pass that never allocates proportionally to the
//! attribute count and stops at the first violation, so its cost is
//! linear in the (already byte-capped) input.

use std::fmt;

/// Maximum attributes allowed on one start tag.
pub const MAX_ATTRS_PER_ELEMENT: usize = 16;
/// Maximum namespace declarations (`xmlns` / `xmlns:*`) on one element.
pub const MAX_NS_DECLS_PER_ELEMENT: usize = 16;
/// Maximum namespace declarations in scope at any point in the document.
pub const MAX_NS_DECLS_IN_SCOPE: usize = 64;
/// Maximum element nesting depth.
pub const MAX_DEPTH: usize = 128;

/// A bounded-parse rejection, or the underlying quick-xml parse error.
#[derive(Debug)]
pub enum BoundedXmlError {
    /// A start tag carried more than [`MAX_ATTRS_PER_ELEMENT`] attributes.
    TooManyAttributes,
    /// An element (or the in-scope total) carried too many namespace
    /// declarations.
    TooManyNamespaceDeclarations,
    /// Elements nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The pre-scan hit markup it could not tokenise; fail closed and
    /// let the caller report the same corrupt/unavailable outcome a
    /// parse failure would have produced.
    Malformed,
    /// quick-xml rejected the document after the bounds check passed.
    Parse(quick_xml::de::DeError),
}

impl fmt::Display for BoundedXmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAttributes => {
                write!(
                    f,
                    "s3 xml start tag exceeds {MAX_ATTRS_PER_ELEMENT} attributes"
                )
            }
            Self::TooManyNamespaceDeclarations => {
                write!(f, "s3 xml exceeds namespace declaration bounds")
            }
            Self::TooDeep => write!(f, "s3 xml exceeds {MAX_DEPTH} nesting depth"),
            Self::Malformed => write!(f, "s3 xml malformed markup"),
            Self::Parse(e) => write!(f, "s3 xml parse: {e}"),
        }
    }
}

impl std::error::Error for BoundedXmlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(e) => Some(e),
            _ => None,
        }
    }
}

/// Deserialize `xml` into `T`, rejecting documents that violate the
/// tag bounds above before quick-xml allocates anything for them.
pub fn from_str_bounded<'de, T>(xml: &'de str) -> Result<T, BoundedXmlError>
where
    T: serde::Deserialize<'de>,
{
    check_s3_xml_bounds(xml)?;
    quick_xml::de::from_str(xml).map_err(BoundedXmlError::Parse)
}

/// Linear pre-scan enforcing the bounds documented at the module top.
/// Returns `Err` on the first violation (or on markup the scanner
/// cannot tokenise, failing closed).
pub fn check_s3_xml_bounds(xml: &str) -> Result<(), BoundedXmlError> {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    // Namespace declarations contributed by each open element, and
    // their running total (what the resolver would hold live).
    let mut ns_stack: Vec<usize> = Vec::new();
    let mut ns_live = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        if rest.starts_with(b"<!--") {
            i = skip_until(bytes, i + 4, b"-->").ok_or(BoundedXmlError::Malformed)? + 3;
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            i = skip_until(bytes, i + 9, b"]]>").ok_or(BoundedXmlError::Malformed)? + 3;
            continue;
        }
        if rest.starts_with(b"<?") {
            if is_xml_decl(rest) {
                // The XML declaration's pseudo-attributes are parsed
                // as attributes downstream, so they get the same
                // per-tag bound instead of a free pass.
                i = scan_xml_decl(bytes, i + 5)?;
            } else {
                i = skip_until(bytes, i + 2, b"?>").ok_or(BoundedXmlError::Malformed)? + 2;
            }
            continue;
        }
        if rest.starts_with(b"<!") {
            // S3 responses never carry a DOCTYPE or other `<!...>`
            // declaration. Refuse them instead of guessing where one
            // ends: a scanner that disagrees with quick-xml's DTD
            // parser (for example on a quote inside a comment in the
            // internal subset) would skip real tags the parser keeps.
            return Err(BoundedXmlError::Malformed);
        }
        if rest.starts_with(b"</") {
            i = skip_until(bytes, i + 2, b">").ok_or(BoundedXmlError::Malformed)? + 1;
            if let Some(declared) = ns_stack.pop() {
                ns_live -= declared;
            }
            continue;
        }

        // Start tag or empty-element tag.
        i += 1;
        let name_start = i;
        while i < bytes.len() && !is_xml_space(bytes[i]) && bytes[i] != b'/' && bytes[i] != b'>' {
            i += 1;
        }
        if i == name_start {
            return Err(BoundedXmlError::Malformed);
        }

        let mut attrs = 0usize;
        let mut ns_elem = 0usize;
        let mut empty = false;
        loop {
            skip_space(bytes, &mut i);
            if i >= bytes.len() {
                return Err(BoundedXmlError::Malformed);
            }
            match bytes[i] {
                b'>' => {
                    i += 1;
                    break;
                }
                b'/' => {
                    i += 1;
                    skip_space(bytes, &mut i);
                    if i >= bytes.len() || bytes[i] != b'>' {
                        return Err(BoundedXmlError::Malformed);
                    }
                    i += 1;
                    empty = true;
                    break;
                }
                _ => {
                    let attr_start = i;
                    while i < bytes.len()
                        && bytes[i] != b'='
                        && !is_xml_space(bytes[i])
                        && bytes[i] != b'/'
                        && bytes[i] != b'>'
                    {
                        i += 1;
                    }
                    if i == attr_start {
                        return Err(BoundedXmlError::Malformed);
                    }
                    let name = &bytes[attr_start..i];
                    attrs += 1;
                    // Namespace declarations are also attributes, but
                    // report the more specific bound when both trip on
                    // the same attribute.
                    if name == b"xmlns" || name.starts_with(b"xmlns:") {
                        ns_elem += 1;
                        if ns_elem > MAX_NS_DECLS_PER_ELEMENT
                            || ns_live + ns_elem > MAX_NS_DECLS_IN_SCOPE
                        {
                            return Err(BoundedXmlError::TooManyNamespaceDeclarations);
                        }
                    }
                    if attrs > MAX_ATTRS_PER_ELEMENT {
                        return Err(BoundedXmlError::TooManyAttributes);
                    }
                    skip_space(bytes, &mut i);
                    if i < bytes.len() && bytes[i] == b'=' {
                        i += 1;
                        skip_space(bytes, &mut i);
                        if i >= bytes.len() {
                            return Err(BoundedXmlError::Malformed);
                        }
                        if bytes[i] == b'"' || bytes[i] == b'\'' {
                            let quote = bytes[i];
                            i += 1;
                            while i < bytes.len() && bytes[i] != quote {
                                i += 1;
                            }
                            if i >= bytes.len() {
                                return Err(BoundedXmlError::Malformed);
                            }
                            i += 1;
                        } else {
                            // Unquoted values are not well-formed XML;
                            // scan the token anyway so a lenient
                            // backend quick-xml accepted before is not
                            // rejected here, and counting stays exact.
                            while i < bytes.len()
                                && !is_xml_space(bytes[i])
                                && bytes[i] != b'/'
                                && bytes[i] != b'>'
                            {
                                i += 1;
                            }
                        }
                    }
                    // An attribute without `=` (also not well-formed
                    // XML) still counted above; keep scanning.
                }
            }
        }

        if empty {
            // Declarations on an empty element are in scope only for
            // that element; the live-total check above already
            // included them transiently via `ns_live + ns_elem`.
            continue;
        }
        if ns_stack.len() >= MAX_DEPTH {
            return Err(BoundedXmlError::TooDeep);
        }
        ns_live += ns_elem;
        ns_stack.push(ns_elem);
    }
    Ok(())
}

fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn skip_space(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && is_xml_space(bytes[*i]) {
        *i += 1;
    }
}

/// Index of the first occurrence of `needle` at or after `from`.
fn skip_until(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Whether `rest` (starting at `<`) is an XML declaration
/// (`<?xml ...?>`) as opposed to a processing instruction whose
/// target merely begins with `xml` (e.g. `<?xml-stylesheet ...?>`).
fn is_xml_decl(rest: &[u8]) -> bool {
    rest.starts_with(b"<?xml") && rest.get(5).is_none_or(|&b| is_xml_space(b) || b == b'?')
}

/// Scan an XML declaration starting just after `<?xml`, returning the
/// index just past `?>`. Pseudo-attributes are counted under the same
/// per-element bound as real attributes.
fn scan_xml_decl(bytes: &[u8], mut i: usize) -> Result<usize, BoundedXmlError> {
    let mut attrs = 0usize;
    loop {
        skip_space(bytes, &mut i);
        if i >= bytes.len() {
            return Err(BoundedXmlError::Malformed);
        }
        if bytes[i] == b'?' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'>' {
                return Ok(i + 1);
            }
            return Err(BoundedXmlError::Malformed);
        }
        let name_start = i;
        while i < bytes.len()
            && bytes[i] != b'='
            && bytes[i] != b'?'
            && bytes[i] != b'>'
            && !is_xml_space(bytes[i])
        {
            i += 1;
        }
        if i == name_start {
            return Err(BoundedXmlError::Malformed);
        }
        attrs += 1;
        if attrs > MAX_ATTRS_PER_ELEMENT {
            return Err(BoundedXmlError::TooManyAttributes);
        }
        skip_space(bytes, &mut i);
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            skip_space(bytes, &mut i);
            if i >= bytes.len() {
                return Err(BoundedXmlError::Malformed);
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(BoundedXmlError::Malformed);
                }
                i += 1;
            } else {
                while i < bytes.len()
                    && bytes[i] != b'?'
                    && bytes[i] != b'>'
                    && !is_xml_space(bytes[i])
                {
                    i += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    fn attrs(n: usize) -> String {
        (0..n)
            .map(|i| format!(" a{i}=\"{i}\""))
            .collect::<Vec<_>>()
            .join("")
    }

    fn ns_attrs(n: usize) -> String {
        (0..n)
            .map(|i| format!(" xmlns:n{i}=\"urn:example:{i}\""))
            .collect::<Vec<_>>()
            .join("")
    }

    #[test]
    fn accepts_typical_s3_documents() {
        // Root declaring the S3 namespace, 1000 attribute-free items,
        // the shape every backend emits for a list page.
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <IsTruncated>false</IsTruncated>",
        );
        for i in 0..1000 {
            xml.push_str(&format!("<Contents><Key>k{i}</Key></Contents>"));
        }
        xml.push_str("</ListBucketResult>");
        assert!(check_s3_xml_bounds(&xml).is_ok());

        // XSI-flavoured root some backends emit, plus single-quoted
        // and empty elements, stays well inside the bounds.
        let xml = "<Error xmlns=\"urn:x\" xmlns:xsi=\"urn:y\" \
                   xsi:schemaLocation=\"urn:y urn:z\">\
                   <Code>NoSuchKey</Code><Empty/></Error>";
        assert!(check_s3_xml_bounds(xml).is_ok());
        assert!(check_s3_xml_bounds("<A b='1' c=\"2\"/>").is_ok());
    }

    #[test]
    fn accepts_attributes_at_the_bound() {
        let xml = format!("<A{}>x</A>", attrs(MAX_ATTRS_PER_ELEMENT));
        assert!(check_s3_xml_bounds(&xml).is_ok(), "{xml}");
        let xml = format!("<A{}>x</A>", ns_attrs(MAX_NS_DECLS_PER_ELEMENT));
        assert!(check_s3_xml_bounds(&xml).is_ok(), "{xml}");
    }

    #[test]
    fn rejects_attribute_flood_on_one_tag() {
        // The quadratic-check shape from the finding: a huge number
        // of distinct attributes on a single start tag must be
        // refused by the pre-scan, not reach the deserializer.
        for n in [MAX_ATTRS_PER_ELEMENT + 1, 10_000] {
            let xml = format!(
                "<ListBucketResult{}><IsTruncated>false</IsTruncated></ListBucketResult>",
                attrs(n)
            );
            assert!(
                matches!(
                    check_s3_xml_bounds(&xml),
                    Err(BoundedXmlError::TooManyAttributes)
                ),
                "n={n} must be refused"
            );
        }
        // Duplicate names flood the same bound (all counted, the
        // check does not dedupe before counting).
        let dup = format!("<A{}>x</A>", " a=\"1\"".repeat(500));
        assert!(matches!(
            check_s3_xml_bounds(&dup),
            Err(BoundedXmlError::TooManyAttributes)
        ));
        // Self-closing tags are start tags for this purpose.
        let xml = format!("<A{}/>", attrs(MAX_ATTRS_PER_ELEMENT + 1));
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooManyAttributes)
        ));
    }

    #[test]
    fn rejects_namespace_flood_on_one_tag() {
        let xml = format!(
            "<ListBucketResult{}><IsTruncated>false</IsTruncated></ListBucketResult>",
            ns_attrs(1_000)
        );
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooManyNamespaceDeclarations)
        ));
        let xml = format!("<A{}>x</A>", ns_attrs(MAX_NS_DECLS_PER_ELEMENT + 1));
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooManyNamespaceDeclarations)
        ));
    }

    #[test]
    fn rejects_namespace_accumulation_through_nesting() {
        // Each tag declares few namespaces but nesting keeps them all
        // in scope in the resolver: 20 levels x 4 declarations = 80
        // live bindings, over the in-scope bound.
        let per_level = ns_attrs(4);
        let mut xml = String::new();
        for _ in 0..20 {
            xml.push_str(&format!("<N{per_level}>"));
        }
        xml.push('x');
        for _ in 0..20 {
            xml.push_str("</N>");
        }
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooManyNamespaceDeclarations)
        ));

        // The same declarations on closed siblings do not accumulate.
        let mut xml = String::from("<R>");
        for _ in 0..100 {
            xml.push_str(&format!("<N{per_level}/>"));
        }
        xml.push_str("</R>");
        assert!(check_s3_xml_bounds(&xml).is_ok());
    }

    #[test]
    fn rejects_excessive_nesting() {
        let depth = MAX_DEPTH + 1;
        let xml = format!("{}x{}", "<N>".repeat(depth), "</N>".repeat(depth));
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooDeep)
        ));
        let xml = format!("{}x{}", "<N>".repeat(MAX_DEPTH), "</N>".repeat(MAX_DEPTH));
        assert!(check_s3_xml_bounds(&xml).is_ok());
    }

    #[test]
    fn xml_declaration_pseudo_attributes_are_bounded() {
        // A flood smuggled into the XML declaration must be refused
        // the same way a start-tag flood is.
        let xml = format!("<?xml{}?><A/>", attrs(500));
        assert!(matches!(
            check_s3_xml_bounds(&xml),
            Err(BoundedXmlError::TooManyAttributes)
        ));
        // The three legitimate pseudo-attributes are fine, and a
        // processing instruction whose target merely starts with
        // "xml" keeps its free-form data unscanned.
        assert!(check_s3_xml_bounds(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><A/>"
        )
        .is_ok());
        let pi_data = " a=\"1\"".repeat(500);
        assert!(check_s3_xml_bounds(&format!("<?xml-stylesheet{pi_data}?><A/>")).is_ok());
    }

    #[test]
    fn markup_like_text_in_comments_cdata_and_values_is_not_counted() {
        // A fake over-bound tag inside a comment, a CDATA section, a
        // processing instruction round-trip, and a quoted attribute
        // value must neither be counted nor derail the scan; the real
        // tag after them is still checked.
        let fake = format!("<Fake{}>", attrs(500));
        let fake_single_quoted = format!(
            "<Fake{}>",
            (0..500)
                .map(|i| format!(" a{i}='{i}'"))
                .collect::<Vec<_>>()
                .join("")
        );
        let xml = format!(
            "<!-- {fake} --><R a=\"> {fake_single_quoted} \"><![CDATA[{fake}]]>\
             <?pi {fake} ?><Ok/></R>"
        );
        assert!(check_s3_xml_bounds(&xml).is_ok(), "{xml}");

        let bad = format!("<R>{fake}<Ok/></R>");
        assert!(check_s3_xml_bounds(&bad).is_err(), "{bad}");
    }

    #[test]
    fn doctype_and_other_declarations_are_refused() {
        // A quote inside a comment in the internal subset used to
        // desynchronise the scanner from quick-xml's DTD parser, so
        // the real over-bound tag after it went uncounted.
        let flood = format!("<R{}/>", attrs(500));
        for xml in [
            format!("<!DOCTYPE a [<!-- ' -->]>{flood}"),
            "<!DOCTYPE ListBucketResult><ListBucketResult/>".to_string(),
            "<!ENTITY x \"y\"><A/>".to_string(),
        ] {
            assert!(
                matches!(check_s3_xml_bounds(&xml), Err(BoundedXmlError::Malformed)),
                "{xml:?} must be refused"
            );
        }
    }

    #[test]
    fn malformed_markup_fails_closed() {
        for xml in [
            "<A",
            "<A b=\"unterminated",
            "<!-- never closed",
            "<![CDATA[never closed",
            "<?pi never closed",
            "<>x</>",
        ] {
            assert!(
                check_s3_xml_bounds(xml).is_err(),
                "{xml:?} must fail closed"
            );
        }
    }

    #[derive(Deserialize, Debug, PartialEq)]
    struct ListPage {
        #[serde(rename = "IsTruncated", default)]
        truncated: bool,
        #[serde(rename = "Contents", default)]
        contents: Vec<Contents>,
    }

    #[derive(Deserialize, Debug, PartialEq)]
    struct Contents {
        #[serde(rename = "Key")]
        key: String,
    }

    #[test]
    fn bounded_parse_accepts_legitimate_and_refuses_flood() {
        let xml = "<ListBucketResult xmlns=\"urn:s3\">\
                   <IsTruncated>true</IsTruncated>\
                   <Contents><Key>a</Key></Contents>\
                   <Contents><Key>b</Key></Contents></ListBucketResult>";
        let page: ListPage = from_str_bounded(xml).expect("legit page parses");
        assert!(page.truncated);
        assert_eq!(page.contents.len(), 2);
        assert_eq!(page.contents[1].key, "b");

        // The flood must be refused by the bounds check, before any
        // deserialization of the page happens.
        let xml = format!(
            "<ListBucketResult{}><IsTruncated>false</IsTruncated></ListBucketResult>",
            attrs(5_000)
        );
        assert!(matches!(
            from_str_bounded::<ListPage>(&xml),
            Err(BoundedXmlError::TooManyAttributes)
        ));
        let xml = format!(
            "<ListBucketResult{}><IsTruncated>false</IsTruncated></ListBucketResult>",
            ns_attrs(5_000)
        );
        assert!(matches!(
            from_str_bounded::<ListPage>(&xml),
            Err(BoundedXmlError::TooManyNamespaceDeclarations)
        ));
    }
}
