//! `of hyperdrive` command implementation.

use std::io::Read;

use super::args::{arg, positional};
use super::output::print_json;
use super::plane::{plane_context, resource_list};

/// Origin cap mirrors the plane's write boundary. A percent-encoded PEM
/// CA pin in `?sslrootcert=` is far larger than a bare host/database URL,
/// so the old 512-byte cap made certificate pinning unreachable.
const ORIGIN_MAX_BYTES: usize = 16 * 1024;
/// The runtime's own ceiling for a decoded CA pin
/// (`cell-controller::render_inputs`).
const SSLROOTCERT_MAX_BYTES: usize = 64 * 1024;
/// `of hyperdrive create` requires an encrypted upstream, so it accepts
/// only the libpq postures that mandate TLS. The plane nevertheless
/// accepts the full libpq vocabulary verbatim for API clients; the CLI
/// deliberately narrows the operator path rather than storing a posture
/// that permits plaintext.
const TLS_REQUIRED_SSLMODES: &[&str] = &["require", "verify-ca", "verify-full"];

fn valid_plane_hyperdrive_origin(origin: &str) -> Result<(), String> {
    if origin.is_empty() || origin.len() > ORIGIN_MAX_BYTES || origin.bytes().any(|b| b == 0) {
        return Err(format!(
            "hyperdrive origin must be 1-{ORIGIN_MAX_BYTES} bytes with no NUL"
        ));
    }
    if origin.chars().any(char::is_whitespace) {
        return Err("hyperdrive origin must not contain whitespace".into());
    }
    let url = reqwest::Url::parse(origin).map_err(|e| format!("invalid hyperdrive origin: {e}"))?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.host_str().is_none_or(|h| h.is_empty())
        || url.path().len() <= 1
        || url.fragment().is_some()
    {
        return Err(
            "hyperdrive origin must be postgres://host[:port]/database without fragment".into(),
        );
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("hyperdrive origin must not embed credentials; use --user and stdin".into());
    }
    // Structural checks (supported keys, duplicates) run before any value
    // check, so a repeated parameter always reports the ambiguity rather
    // than whichever of its values happens to be invalid.
    let mut sslmode_seen = false;
    let mut sslrootcert_seen = false;
    for (key, _) in url.query_pairs() {
        match key.as_ref() {
            "sslmode" => {
                if std::mem::replace(&mut sslmode_seen, true) {
                    return Err(
                        "hyperdrive origin carries sslmode twice; the TLS posture must be \
                         unambiguous"
                            .into(),
                    );
                }
            }
            "sslrootcert" => {
                if std::mem::replace(&mut sslrootcert_seen, true) {
                    return Err(
                        "hyperdrive origin carries sslrootcert twice; the CA pin must be \
                         unambiguous"
                            .into(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "hyperdrive origin query parameter {other:?} is not supported; only \
                     sslmode and sslrootcert are applied"
                ));
            }
        }
    }
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sslmode" => {
                if !TLS_REQUIRED_SSLMODES.contains(&value.as_ref()) {
                    return Err(format!(
                        "hyperdrive origin sslmode {value:?} is not accepted; `of hyperdrive \
                         create` requires upstream TLS: use sslmode=require, verify-ca, or \
                         verify-full"
                    ));
                }
            }
            "sslrootcert" => {
                // The runtime consumes PEM content, not a client
                // filesystem path, so a value that is not shaped like a
                // certificate would fail the connection far from its
                // cause. Never echo the value: it can be large and is
                // not useful in an error.
                if value.is_empty()
                    || value.len() > SSLROOTCERT_MAX_BYTES
                    || !value.contains("-----BEGIN CERTIFICATE-----")
                {
                    return Err(
                        "hyperdrive origin sslrootcert must be percent-encoded PEM certificate \
                         content (-----BEGIN CERTIFICATE-----...), not a file path"
                            .into(),
                    );
                }
            }
            _ => unreachable!("the structural pass admits only sslmode and sslrootcert"),
        }
    }
    if sslrootcert_seen && !sslmode_seen {
        return Err(
            "hyperdrive origin sslrootcert requires sslmode=require, verify-ca, or verify-full; \
             a CA pin without a verifying mode would never be enforced"
                .into(),
        );
    }
    Ok(())
}

fn valid_hyperdrive_credential_part(
    kind: &str,
    value: &str,
    max_units: usize,
) -> Result<(), String> {
    if !value.is_empty() && value.encode_utf16().count() <= max_units {
        Ok(())
    } else {
        Err(format!(
            "hyperdrive credential {kind} must be 1-{max_units} UTF-16 code units"
        ))
    }
}

fn read_hyperdrive_password() -> Result<String, String> {
    let mut password = String::new();
    std::io::stdin()
        .read_to_string(&mut password)
        .map_err(|e| format!("read hyperdrive credential password from stdin: {e}"))?;
    let password = password.trim_end_matches(['\n', '\r']).to_string();
    valid_hyperdrive_credential_part("password", &password, 1024)?;
    Ok(password)
}

async fn hyperdrive_resource_id(
    client: &crate::plane::PlaneClient,
    base: &str,
    team: &str,
    wanted: &str,
) -> Result<String, String> {
    let list = resource_list(client, &format!("{base}?teamId={team}")).await?;
    crate::plane::resolve_named_resource(&list, "hyperdrives", "hyperdrive_id", "name", wanted)
}

pub async fn cmd_hyperdrive(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "create" | "get" | "delete" | "rm" | "credential" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err("usage: of hyperdrive list|create <name> --origin <postgres://host[:port]/db> --user <user> [--no-caching]|get <name|id>|delete <name|id>|credential <name|id> --user <user> [--profile <name>] (passwords are read from stdin)".into());
    }
    let (client, cell, team) = plane_context(args).await?;
    let base = format!("/api/v1/cells/{cell}/hyperdrive");
    match action {
        "list" | "ls" => {
            print_json(&resource_list(&client, &format!("{base}?teamId={team}")).await?)
        }
        "create" => {
            let name = pos.get(1).expect("arity checked");
            crate::plane::valid_plane_id("hyperdrive name", name)?;
            let origin = arg(args, "--origin")
                .ok_or("hyperdrive create requires --origin <postgres://host[:port]/db>")?;
            valid_plane_hyperdrive_origin(origin)?;
            let user = arg(args, "--user")
                .ok_or("hyperdrive create requires --user <user>; password is read from stdin")?;
            valid_hyperdrive_credential_part("user", user, 128)?;
            let password = read_hyperdrive_password()?;
            print_json(
                &client
                    .post(
                        &base,
                        serde_json::json!({
                            "teamId": team,
                            "name": name,
                            "origin": origin,
                            "caching": !args.iter().any(|a| a == "--no-caching"),
                            "credentials": {"user": user, "password": password},
                        }),
                    )
                    .await?,
            );
        }
        "get" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.get(&format!("{base}/{segment}")).await?);
        }
        "delete" | "rm" => {
            let wanted = pos.get(1).expect("arity checked");
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(&client.delete(&format!("{base}/{segment}")).await?);
        }
        "credential" => {
            let wanted = pos.get(1).expect("arity checked");
            let user = arg(args, "--user").ok_or("hyperdrive credential requires --user <user>")?;
            valid_hyperdrive_credential_part("user", user, 128)?;
            let password = read_hyperdrive_password()?;
            let id = hyperdrive_resource_id(&client, &base, &team, wanted).await?;
            let segment = crate::plane::id_segment(&id)?;
            print_json(
                &client
                    .put(
                        &format!("{base}/{segment}/credential"),
                        serde_json::json!({"user": user, "password": password}),
                    )
                    .await?,
            );
        }
        _ => unreachable!("hyperdrive arity validation rejects unknown actions"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{valid_plane_hyperdrive_origin, ORIGIN_MAX_BYTES};

    const PEM_QUERY: &str =
        "sslrootcert=-----BEGIN%20CERTIFICATE-----%0Adummy%0A-----END%20CERTIFICATE-----%0A";

    fn assert_accepts(origin: &str) {
        assert!(
            valid_plane_hyperdrive_origin(origin).is_ok(),
            "{origin} should be accepted"
        );
    }

    fn assert_rejects(origin: &str, needle: &str) {
        let err = valid_plane_hyperdrive_origin(origin)
            .expect_err(&format!("{origin} should be rejected"));
        assert!(
            err.contains(needle),
            "error for {origin} should mention {needle:?}: {err}"
        );
    }

    #[test]
    fn accepts_plain_origin_and_the_tls_requiring_modes() {
        assert_accepts("postgres://db.internal:5432/app");
        assert_accepts("postgresql://db.internal/app");
        for mode in ["require", "verify-ca", "verify-full"] {
            assert_accepts(&format!("postgres://db.internal:5432/app?sslmode={mode}"));
            assert_accepts(&format!(
                "postgres://db.internal:5432/app?sslmode={mode}&{PEM_QUERY}"
            ));
        }
    }

    #[test]
    fn rejects_plaintext_and_case_changed_modes() {
        for mode in ["disable", "allow", "prefer", "VERIFY-FULL", "required"] {
            let err = valid_plane_hyperdrive_origin(&format!(
                "postgres://db.internal:5432/app?sslmode={mode}"
            ))
            .expect_err("plaintext-capable or misspelled modes must be refused");
            assert!(err.contains("requires upstream TLS"), "{mode}: {err}");
            assert!(err.contains(mode), "{mode}: {err}");
        }
    }

    #[test]
    fn rejects_unknown_and_duplicate_query_parameters() {
        assert_rejects(
            "postgres://db.internal:5432/app?connect_timeout=10",
            "connect_timeout",
        );
        assert_rejects(
            "postgres://db.internal:5432/app?application_name=x",
            "application_name",
        );
        assert_rejects(
            "postgres://db.internal:5432/app?sslmode=disable&sslmode=verify-full",
            "sslmode twice",
        );
        assert_rejects(
            "postgres://db.internal:5432/app?sslmode=verify-full&sslrootcert=-----BEGIN%20CERTIFICATE-----%0Aa%0A-----END%20CERTIFICATE-----%0A&sslrootcert=-----BEGIN%20CERTIFICATE-----%0Ab%0A-----END%20CERTIFICATE-----%0A",
            "sslrootcert twice",
        );
    }

    #[test]
    fn rejects_a_ca_pin_without_a_verifying_mode_or_without_pem_content() {
        assert_rejects(
            "postgres://db.internal:5432/app?sslrootcert=-----BEGIN%20CERTIFICATE-----%0Adummy%0A-----END%20CERTIFICATE-----%0A",
            "requires sslmode",
        );
        let err = valid_plane_hyperdrive_origin(
            "postgres://db.internal:5432/app?sslmode=verify-full&sslrootcert=/etc/ssl/ca.crt",
        )
        .expect_err("a file path is not PEM content");
        assert!(err.contains("PEM certificate content"), "{err}");
        assert!(!err.contains("/etc/ssl"), "the error must not echo the pin");
        assert_rejects(
            "postgres://db.internal:5432/app?sslmode=verify-full&sslrootcert=",
            "PEM certificate content",
        );
    }

    #[test]
    fn rejects_origin_shapes_outside_the_contract() {
        assert_rejects("postgres://user:pw@db.internal/app", "embed credentials");
        assert_rejects("postgres://db.internal/app#fragment", "fragment");
        assert_rejects("postgres://db.internal", "database without fragment");
        assert_rejects("postgres://db.internal/", "database without fragment");
        assert_rejects("mysql://db.internal/app", "database without fragment");
        assert_rejects("postgres://db.internal/app path", "whitespace");
        assert_rejects("postgres://db.internal/app\0", "no NUL");
        let too_long = format!("postgres://db.internal/{}", "a".repeat(ORIGIN_MAX_BYTES));
        assert_rejects(&too_long, &format!("1-{ORIGIN_MAX_BYTES} bytes"));
    }
}
