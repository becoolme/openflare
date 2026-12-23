//! `of features`: list and switch registered features on the control plane.
//!
//! The plane's feature registry has two scopes. The installation (instance)
//! scope is the ceiling and needs the master admin token; the team scope lets
//! a team owner turn a feature off for that team, or opt into a beta or labs
//! feature the installation allows, without affecting other teams. Writes are
//! compare-and-swap on the feature's revision, so the CLI always reads the
//! current revision first and sends it back with the change.

use super::args::{arg, positional};
use super::output::{json_mode, print_json};
use super::plane::selected_plane_profile;

const USAGE: &str = "usage: of features list|impact <feature-id>|enable <feature-id>|disable <feature-id>|reset <feature-id> [--scope team|instance] [--team <team-id>] [--profile <name>] [--json]";

/// Which override layer a command reads or writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureScope {
    Instance,
    Team(String),
}

impl FeatureScope {
    fn base(&self) -> String {
        match self {
            Self::Instance => "/api/v1/system/features".into(),
            Self::Team(team) => format!("/api/v1/teams/{team}/features"),
        }
    }

    /// The read path. The installation list lives at `/api/v1/features`;
    /// `/api/v1/system/features` only carries per-feature impact and writes.
    fn list_path(&self) -> String {
        match self {
            Self::Instance => "/api/v1/features".into(),
            Self::Team(_) => self.base(),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Instance => "installation".into(),
            Self::Team(team) => format!("team {team}"),
        }
    }
}

/// The change a write command asks for. `Reset` clears the override so the
/// feature follows its default (team scope: the installation's state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureChange {
    Enable,
    Disable,
    Reset,
}

impl FeatureChange {
    fn enabled(self) -> serde_json::Value {
        match self {
            Self::Enable => serde_json::Value::Bool(true),
            Self::Disable => serde_json::Value::Bool(false),
            Self::Reset => serde_json::Value::Null,
        }
    }
}

/// Feature ids are registry keys such as `queues` or `r2PublicAccess`.
pub fn valid_feature_id(id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "feature id '{id}' is not valid; run `of features list` for the registered ids"
        ))
    }
}

/// Resolve the scope from `--scope` / `--team` and the profile's team.
pub fn feature_scope(args: &[String], profile_team: Option<&str>) -> Result<FeatureScope, String> {
    let team_flag = arg(args, "--team");
    match arg(args, "--scope") {
        Some("instance") => {
            if team_flag.is_some() {
                return Err("--team cannot be combined with --scope instance".into());
            }
            Ok(FeatureScope::Instance)
        }
        Some("team") | None => {
            let team = team_flag.or(profile_team).ok_or(
                "team scope needs a team: pass --team <team-id>, run `of login` again, or use --scope instance",
            )?;
            crate::plane::valid_plane_id("team id", team)?;
            Ok(FeatureScope::Team(team.to_string()))
        }
        Some(other) => Err(format!("--scope must be team or instance, got '{other}'")),
    }
}

fn features_array(list: &serde_json::Value) -> Result<&Vec<serde_json::Value>, String> {
    list.get("features")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "plane feature response has no features list".to_string())
}

fn find_feature<'a>(
    list: &'a serde_json::Value,
    id: &str,
    scope: &FeatureScope,
) -> Result<&'a serde_json::Value, String> {
    features_array(list)?
        .iter()
        .find(|f| f.get("id").and_then(|v| v.as_str()) == Some(id))
        .ok_or_else(|| match scope {
            FeatureScope::Instance => format!(
                "feature '{id}' is not registered; run `of features list --scope instance` for the registered ids"
            ),
            FeatureScope::Team(_) => format!(
                "feature '{id}' is not a team-scoped feature; run `of features list` for the team-scoped ids, or use --scope instance"
            ),
        })
}

/// The member view (`{id, on}`) has no revision: the caller is not an
/// administrator of this scope, so it cannot change it either.
fn feature_revision(feature: &serde_json::Value, scope: &FeatureScope) -> Result<u64, String> {
    feature
        .get("revision")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| match scope {
            FeatureScope::Instance => {
                "changing an installation feature requires the master admin token".to_string()
            }
            FeatureScope::Team(team) => format!(
                "changing features of team {team} requires the team owner role (member credential or console session) or the master admin token"
            ),
        })
}

/// Turn a plane error into an actionable CLI error. Step-up and conflict
/// answers get a hint because the CLI cannot complete either by itself.
fn explain_write_error(error: String) -> String {
    if error.contains("OF_STEP_UP_REQUIRED") {
        return format!(
            "{error}; of cannot perform a console second-factor step-up: change this feature in the console, or use the master admin token"
        );
    }
    if error.contains("OF_FEATURE_CONFLICT") {
        return format!(
            "{error}; the feature changed concurrently, so no change was made: run the command again"
        );
    }
    if error.contains("OF_FEATURE_UNAVAILABLE") {
        return format!(
            "{error}; the installation does not allow this feature here (it is off, not installed, or a dependency is off)"
        );
    }
    error
}

pub async fn list_features(
    client: &crate::plane::PlaneClient,
    scope: &FeatureScope,
) -> Result<serde_json::Value, String> {
    client.get(&scope.list_path()).await
}

pub async fn feature_impact(
    client: &crate::plane::PlaneClient,
    scope: &FeatureScope,
    id: &str,
) -> Result<serde_json::Value, String> {
    valid_feature_id(id)?;
    let path = format!("{}/{}/impact", scope.base(), crate::plane::id_segment(id)?);
    client.get(&path).await
}

/// Read the current revision, then write the change against it.
pub async fn change_feature(
    client: &crate::plane::PlaneClient,
    scope: &FeatureScope,
    id: &str,
    change: FeatureChange,
) -> Result<serde_json::Value, String> {
    valid_feature_id(id)?;
    let list = list_features(client, scope).await?;
    let revision = feature_revision(find_feature(&list, id, scope)?, scope)?;
    let path = format!("{}/{}", scope.base(), crate::plane::id_segment(id)?);
    client
        .put(
            &path,
            serde_json::json!({"enabled": change.enabled(), "revision": revision}),
        )
        .await
        .map_err(explain_write_error)
}

fn status_of(feature: &serde_json::Value) -> String {
    if let Some(status) = feature.get("status").and_then(|v| v.as_str()) {
        return status.to_string();
    }
    match feature.get("on").and_then(|v| v.as_bool()) {
        Some(true) => "on".into(),
        Some(false) => "off".into(),
        None => "?".into(),
    }
}

fn reason_of(feature: &serde_json::Value) -> String {
    let Some(reason) = feature.get("reason") else {
        return String::new();
    };
    let code = reason.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let detail = reason
        .get("featureIds")
        .or_else(|| reason.get("missingKeys"))
        .or_else(|| reason.get("cells"))
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .or_else(|| {
            reason
                .get("check")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if detail.is_empty() {
        code.to_string()
    } else {
        format!("{code} ({detail})")
    }
}

/// Human table for `of features list`. Member views carry only id and on.
pub fn render_feature_table(list: &serde_json::Value) -> Result<String, String> {
    let features = features_array(list)?;
    let detailed = features.iter().any(|f| f.get("stage").is_some());
    let mut rows: Vec<Vec<String>> = Vec::new();
    if detailed {
        rows.push(
            [
                "FEATURE", "STATUS", "STAGE", "OVERRIDE", "INSTANCE", "REASON",
            ]
            .map(str::to_string)
            .to_vec(),
        );
    } else {
        rows.push(["FEATURE", "STATUS"].map(str::to_string).to_vec());
    }
    for feature in features {
        let id = feature
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string();
        if !detailed {
            rows.push(vec![id, status_of(feature)]);
            continue;
        }
        let stage = feature
            .get("stage")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let overridden = if feature.get("overridden").and_then(|v| v.as_bool()) == Some(true) {
            "yes"
        } else {
            "-"
        };
        let instance = feature
            .get("instance")
            .and_then(|i| i.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        rows.push(vec![
            id,
            status_of(feature),
            stage,
            overridden.to_string(),
            instance,
            reason_of(feature),
        ]);
    }
    let columns = rows[0].len();
    let widths: Vec<usize> = (0..columns)
        .map(|c| rows.iter().map(|r| r[c].chars().count()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for row in &rows {
        let line = row
            .iter()
            .enumerate()
            .map(|(c, cell)| {
                if c + 1 == columns {
                    cell.clone()
                } else {
                    format!("{cell:<width$}", width = widths[c])
                }
            })
            .collect::<Vec<_>>()
            .join("  ");
        out.push_str(line.trim_end());
        out.push('\n');
    }
    Ok(out)
}

fn impact_message(result: &serde_json::Value) -> Option<String> {
    result
        .get("impact")
        .and_then(|i| i.get("message"))
        .and_then(|v| v.as_str())
        .map(crate::terminal_text::sanitize_terminal_text)
}

pub async fn cmd_features(args: &[String]) -> Result<(), String> {
    let pos = positional(args);
    let action = pos.first().map(String::as_str).unwrap_or("");
    let arity_ok = match action {
        "list" | "ls" => pos.len() == 1,
        "impact" | "enable" | "disable" | "reset" => pos.len() == 2,
        _ => false,
    };
    if !arity_ok {
        return Err(USAGE.into());
    }
    if let Some(id) = pos.get(1) {
        valid_feature_id(id)?;
    }
    let (_, profile) = selected_plane_profile(args)?;
    let scope = feature_scope(args, profile.team_id.as_deref())?;
    let client = crate::plane::PlaneClient::new(&profile)?;
    let json = json_mode(args);
    match action {
        "list" | "ls" => {
            let list = list_features(&client, &scope).await?;
            if json {
                print_json(&list);
            } else {
                print!("{}", render_feature_table(&list)?);
            }
        }
        "impact" => {
            let id = pos.get(1).expect("arity checked");
            let result = feature_impact(&client, &scope, id).await?;
            if json {
                print_json(&result);
            } else {
                let status = result.get("feature").map(status_of).unwrap_or_default();
                println!("{id} ({}): {status}", scope.label());
                if let Some(message) = impact_message(&result) {
                    println!("{message}");
                }
            }
        }
        _ => {
            let id = pos.get(1).expect("arity checked");
            let change = match action {
                "enable" => FeatureChange::Enable,
                "disable" => FeatureChange::Disable,
                _ => FeatureChange::Reset,
            };
            let result = change_feature(&client, &scope, id, change).await?;
            if json {
                print_json(&result);
            } else {
                let status = result.get("feature").map(status_of).unwrap_or_default();
                println!("{id} is now {status} for the {}", scope.label());
                if let Some(message) = impact_message(&result) {
                    println!("{message}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::argv;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    #[test]
    fn scope_defaults_to_profile_team_and_validates_flags() {
        assert_eq!(
            feature_scope(&argv(&["list"]), Some("team-a")).unwrap(),
            FeatureScope::Team("team-a".into())
        );
        assert_eq!(
            feature_scope(&argv(&["list", "--team", "team-b"]), Some("team-a")).unwrap(),
            FeatureScope::Team("team-b".into())
        );
        assert_eq!(
            feature_scope(&argv(&["list", "--scope", "instance"]), Some("team-a")).unwrap(),
            FeatureScope::Instance
        );
        assert_eq!(
            feature_scope(&argv(&["list", "--scope=team", "--team=t1"]), None).unwrap(),
            FeatureScope::Team("t1".into())
        );
        let missing = feature_scope(&argv(&["list"]), None).unwrap_err();
        assert!(missing.contains("--team"), "{missing}");
        let both = feature_scope(&argv(&["list", "--scope", "instance", "--team", "t"]), None)
            .unwrap_err();
        assert!(both.contains("cannot be combined"), "{both}");
        let bad = feature_scope(&argv(&["list", "--scope", "cell"]), None).unwrap_err();
        assert!(bad.contains("team or instance"), "{bad}");
        assert!(feature_scope(&argv(&["list", "--team", "Bad/Team"]), None).is_err());
    }

    #[test]
    fn feature_ids_are_registry_keys() {
        for ok in [
            "queues",
            "r2PublicAccess",
            "d1TimeTravel",
            "git-deploy",
            "a_b",
        ] {
            assert!(valid_feature_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1queues", "../x", "a b", "q/x", &"x".repeat(65)] {
            assert!(valid_feature_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn table_renders_detailed_and_member_views() {
        let detailed = serde_json::json!({"features": [
            {"id": "queues", "status": "off", "overridden": true, "default": true,
             "stage": "stable", "revision": 2,
             "instance": {"status": "on", "overridden": false, "revision": 0}},
            {"id": "browserRun", "status": "unavailable", "overridden": false, "default": false,
             "stage": "beta", "revision": 0,
             "reason": {"code": "dependency_off", "featureIds": ["workerContainers"]}}
        ]});
        let table = render_feature_table(&detailed).unwrap();
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("FEATURE"), "{table}");
        assert!(
            lines[1].contains("queues") && lines[1].contains("off"),
            "{table}"
        );
        assert!(
            lines[1].contains("yes") && lines[1].contains("on"),
            "{table}"
        );
        assert!(
            lines[2].contains("dependency_off (workerContainers)"),
            "{table}"
        );
        let member = serde_json::json!({"features": [{"id": "queues", "on": false}]});
        let table = render_feature_table(&member).unwrap();
        assert_eq!(table, "FEATURE  STATUS\nqueues   off\n");
        assert!(render_feature_table(&serde_json::json!({})).is_err());
    }

    #[derive(Clone, Default)]
    struct Fake {
        puts: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        /// Answer every PUT with this status and error code.
        put_error: Option<(u16, &'static str)>,
        /// List responses carry only the member view.
        member_view: bool,
    }

    fn feature_json(id: &str, status: &str, revision: u64) -> serde_json::Value {
        serde_json::json!({"id": id, "status": status, "overridden": false, "default": true,
            "stage": "stable", "revision": revision})
    }

    async fn list(State(fake): State<Fake>, headers: HeaderMap) -> Json<serde_json::Value> {
        assert_eq!(
            headers.get("authorization").unwrap(),
            "Bearer 0123456789abcdef0123456789abcdef"
        );
        if fake.member_view {
            return Json(serde_json::json!({"data": {"features": [{"id": "queues", "on": true}]}}));
        }
        Json(serde_json::json!({"data": {"features": [
            feature_json("queues", "on", 7),
            feature_json("hyperdrive", "on", 0),
        ]}}))
    }

    async fn impact(Path(params): Path<Vec<String>>) -> Json<serde_json::Value> {
        let id = params.last().unwrap().clone();
        Json(serde_json::json!({"data": {
            "feature": feature_json(&id, "on", 7),
            "impact": {"message": "3 queues keep running", "counts": {"existingQueues": 3}}
        }}))
    }

    async fn put(
        State(fake): State<Fake>,
        uri: axum::http::Uri,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        fake.puts
            .lock()
            .unwrap()
            .push((uri.path().to_string(), body.clone()));
        if let Some((status, code)) = fake.put_error {
            return (
                StatusCode::from_u16(status).unwrap(),
                Json(serde_json::json!({"error": {"code": code, "message": "refused"}})),
            );
        }
        let status = match body["enabled"].as_bool() {
            Some(false) => "off",
            _ => "on",
        };
        (
            StatusCode::OK,
            Json(serde_json::json!({"data": {"feature": feature_json("queues", status, 8)}})),
        )
    }

    async fn serve(fake: Fake) -> crate::plane::PlaneClient {
        let app = Router::new()
            .route("/api/v1/features", get(list))
            .route("/api/v1/teams/{team}/features", get(list))
            .route("/api/v1/system/features/{id}", axum::routing::put(put))
            .route(
                "/api/v1/teams/{team}/features/{id}",
                axum::routing::put(put),
            )
            .route("/api/v1/system/features/{id}/impact", get(impact))
            .route("/api/v1/teams/{team}/features/{id}/impact", get(impact))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        crate::plane::PlaneClient::new(&crate::plane::PlaneProfile {
            url: format!("http://{addr}"),
            token: "0123456789abcdef0123456789abcdef".into(),
            cell_id: Some("cell".into()),
            team_id: Some("team-a".into()),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn enable_disable_reset_send_current_revision_to_the_scope_route() {
        let fake = Fake::default();
        let client = serve(fake.clone()).await;
        let team = FeatureScope::Team("team-a".into());
        let off = change_feature(&client, &team, "queues", FeatureChange::Disable)
            .await
            .unwrap();
        assert_eq!(off["feature"]["status"], "off");
        change_feature(
            &client,
            &FeatureScope::Instance,
            "queues",
            FeatureChange::Enable,
        )
        .await
        .unwrap();
        change_feature(&client, &team, "hyperdrive", FeatureChange::Reset)
            .await
            .unwrap();
        let puts = fake.puts.lock().unwrap().clone();
        assert_eq!(
            puts,
            vec![
                (
                    "/api/v1/teams/team-a/features/queues".to_string(),
                    serde_json::json!({"enabled": false, "revision": 7})
                ),
                (
                    "/api/v1/system/features/queues".to_string(),
                    serde_json::json!({"enabled": true, "revision": 7})
                ),
                (
                    "/api/v1/teams/team-a/features/hyperdrive".to_string(),
                    serde_json::json!({"enabled": null, "revision": 0})
                ),
            ]
        );
    }

    #[tokio::test]
    async fn list_and_impact_read_the_scope_routes() {
        let client = serve(Fake::default()).await;
        let instance = list_features(&client, &FeatureScope::Instance)
            .await
            .unwrap();
        assert_eq!(features_array(&instance).unwrap().len(), 2);
        let team = list_features(&client, &FeatureScope::Team("team-a".into()))
            .await
            .unwrap();
        assert_eq!(team["features"][0]["id"], "queues");
        let impact = feature_impact(&client, &FeatureScope::Team("team-a".into()), "queues")
            .await
            .unwrap();
        assert_eq!(impact_message(&impact).unwrap(), "3 queues keep running");
    }

    #[tokio::test]
    async fn writes_fail_before_put_for_unknown_ids_and_member_views() {
        let fake = Fake::default();
        let client = serve(fake.clone()).await;
        let team = FeatureScope::Team("team-a".into());
        let unknown = change_feature(&client, &team, "nope", FeatureChange::Enable)
            .await
            .unwrap_err();
        assert!(unknown.contains("not a team-scoped feature"), "{unknown}");

        let member = Fake {
            member_view: true,
            ..Fake::default()
        };
        let member_client = serve(member.clone()).await;
        let denied = change_feature(&member_client, &team, "queues", FeatureChange::Disable)
            .await
            .unwrap_err();
        assert!(denied.contains("team owner role"), "{denied}");
        assert!(fake.puts.lock().unwrap().is_empty());
        assert!(member.puts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn write_errors_explain_step_up_conflict_and_ceiling() {
        for (status, code, hint) in [
            (403, "OF_STEP_UP_REQUIRED", "second-factor step-up"),
            (409, "OF_FEATURE_CONFLICT", "changed concurrently"),
            (409, "OF_FEATURE_UNAVAILABLE", "installation does not allow"),
            (403, "OF_TEAM_OWNER_REQUIRED", "OF_TEAM_OWNER_REQUIRED"),
        ] {
            let client = serve(Fake {
                put_error: Some((status, code)),
                ..Fake::default()
            })
            .await;
            let err = change_feature(
                &client,
                &FeatureScope::Team("team-a".into()),
                "queues",
                FeatureChange::Enable,
            )
            .await
            .unwrap_err();
            assert!(err.contains(code) && err.contains(hint), "{code}: {err}");
        }
    }
}
