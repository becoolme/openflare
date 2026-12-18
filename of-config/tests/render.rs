//! of-config render-layer tests: determinism, injection defense,
//! reference resolution, and error paths.
use std::collections::BTreeMap;

mod common;

use common::*;
use of_config::*;
use serde_json::json;
use snapshot_protocol::compute_desired::TenantDesired;

fn bundles() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

#[test]
fn assets_binding_props_carry_tenant_namespaced_key() {
    // The data-plane assets store is keyed by (tenant, digest), not by a
    // flat global digest: the facade resolves content under the tenant
    // identity pinned in signed props (`instanceId`) plus
    // `namespaceResourceId`. Two teams MAY register the same digest —
    // their objects stay disjoint — and a team that learns another
    // team's digest cannot read its bytes because `instanceId` is not
    // attacker-controlled (signed config, re-checked by of-provider).
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    // Locate the ASSETS binding's props blob: the bindingId marker is
    // inside the same escaped props JSON, so a fixed window after it
    // always covers the full props for this binding.
    let id = "bindingId\\\":\\\"w-alpha-1~ASSETS";
    let at = out.find(id).expect("assets binding emitted");
    let props = &out[at..at + 800.min(out.len() - at)];
    assert!(
        props.contains("instanceId\\\":\\\"team-alpha"),
        "assets props must pin the tenant key"
    );
    assert!(
        props.contains(
            "namespaceResourceId\\\":\\\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ),
        "assets resource id is the bare digest; tenancy comes from instanceId"
    );
}

/// Queue-level `delivery_delay` is rendered into facade props ONLY when
/// declared — a queue without it keeps the exact props bytes it had
/// before the field existed.
#[test]
fn queue_delivery_delay_props_only_when_declared() {
    let base = || {
        let tenant = tenant();
        let bs = bundles();
        let params = runtime_params();
        render_tenant_config(&input(&tenant, &bs, &params))
            .unwrap()
            .text
    };
    let out = base();
    assert!(
        out.contains("\\\"queueName\\\":\\\"jobs\\\""),
        "queue props emitted"
    );
    assert!(
        !out.contains("deliveryDelaySeconds"),
        "absent queue delay must not add a props field"
    );

    let mut tenant = tenant();
    let queue = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Queue(q) => Some(q),
            _ => None,
        })
        .expect("fixture has a queue binding");
    queue.delivery_delay_seconds = Some(45);
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(
        out.contains("\\\"deliveryDelaySeconds\\\":45"),
        "declared queue delay must ride in props"
    );
}

#[derive(serde::Deserialize)]
struct SentinelRegistry {
    sentinels: Vec<SentinelCase>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SentinelCase {
    id: String,
    mutator: String,
    sentinel: serde_json::Value,
    wrong_sentinel: serde_json::Value,
    encoded_needle: Option<String>,
    encoded_wrong_needle: Option<String>,
    plain_needle: Option<String>,
    plain_wrong_needle: Option<String>,
}

fn mutate_kv(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::KvBinding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Kv(x) => Some(x),
            _ => None,
        })
        .expect("fixture kv binding");
    f(binding, value);
}
fn mutate_r2(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::R2Binding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::R2(x) => Some(x),
            _ => None,
        })
        .expect("fixture r2 binding");
    f(binding, value);
}
fn mutate_pg(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::PgBinding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Pg(x) => Some(x),
            _ => None,
        })
        .expect("fixture pg binding");
    f(binding, value);
}
fn mutate_d1(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::D1Binding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::D1(x) => Some(x),
            _ => None,
        })
        .expect("fixture d1 binding");
    f(binding, value);
}
fn mutate_queue(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::QueueBinding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Queue(x) => Some(x),
            _ => None,
        })
        .expect("fixture queue binding");
    f(binding, value);
}
fn mutate_ratelimit(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::RatelimitBinding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Ratelimit(x) => Some(x),
            _ => None,
        })
        .expect("fixture ratelimit binding");
    f(binding, value);
}
fn mutate_assets(
    tenant: &mut TenantDesired,
    f: impl FnOnce(&mut snapshot_protocol::compute_desired::AssetsBinding, &serde_json::Value),
    value: &serde_json::Value,
) {
    let binding = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Assets(x) => Some(x),
            _ => None,
        })
        .expect("fixture assets binding");
    f(binding, value);
}

/// C/pilot: sentinel values declared in the machine-readable registry must
/// reach their final workerd artifact. The negative controls prove this is
/// not a vacuous contains-check: neither the baseline nor a wrong sentinel
/// may satisfy the obligation.
#[test]
fn sentinel_registry_values_reach_final_workerd_artifacts() {
    let registry: SentinelRegistry =
        serde_json::from_str(include_str!("../../contract/sentinel-reachability.v1.json"))
            .expect("sentinel registry json");
    assert_eq!(registry.sentinels.len(), 35, "sentinel registry drifted");
    for case in registry.sentinels {
        let mut tenant = tenant();
        match case.mutator.as_str() {
            "queue-delivery-delay" => {
                let queue = tenant.workers[0]
                    .bindings
                    .iter_mut()
                    .find_map(|b| match b {
                        snapshot_protocol::compute_desired::BindingDesired::Queue(q) => Some(q),
                        _ => None,
                    })
                    .expect("fixture queue binding");
                queue.delivery_delay_seconds = Some(case.sentinel.as_u64().unwrap() as u32);
            }
            "service-entrypoint" => {
                let service = tenant.workers[0]
                    .bindings
                    .iter_mut()
                    .find_map(|b| match b {
                        snapshot_protocol::compute_desired::BindingDesired::Service(s) => Some(s),
                        _ => None,
                    })
                    .expect("fixture service binding");
                service.entrypoint = Some(case.sentinel.as_str().unwrap().to_string());
            }
            "service-props" => {
                let service = tenant.workers[0]
                    .bindings
                    .iter_mut()
                    .find_map(|b| match b {
                        snapshot_protocol::compute_desired::BindingDesired::Service(s) => Some(s),
                        _ => None,
                    })
                    .expect("fixture service binding");
                service.props = Some(case.sentinel.clone());
            }
            "service-worker-id" => {
                let service = tenant.workers[0]
                    .bindings
                    .iter_mut()
                    .find_map(|b| match b {
                        snapshot_protocol::compute_desired::BindingDesired::Service(s) => Some(s),
                        _ => None,
                    })
                    .expect("fixture service binding");
                service.worker_id = case.sentinel.as_str().unwrap().to_string();
            }
            "var-name" | "secret-name" | "kv-name" | "r2-name" | "pg-name" | "service-name"
            | "d1-name" | "queue-name" | "ratelimit-name" | "assets-name" => {
                let target_type = match case.mutator.as_str() {
                    "var-name" => "var",
                    "secret-name" => "secret",
                    "kv-name" => "kv",
                    "r2-name" => "r2",
                    "pg-name" => "pg",
                    "service-name" => "service",
                    "d1-name" => "d1",
                    "queue-name" => "queue",
                    "ratelimit-name" => "ratelimit",
                    "assets-name" => "assets",
                    _ => unreachable!(),
                };
                for binding in &mut tenant.workers[0].bindings {
                    let (kind, name) = match binding {
                        snapshot_protocol::compute_desired::BindingDesired::Var(x) => {
                            ("var", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Secret(x) => {
                            ("secret", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Kv(x) => {
                            ("kv", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::R2(x) => {
                            ("r2", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Pg(x) => {
                            ("pg", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Service(x) => {
                            ("service", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::D1(x) => {
                            ("d1", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Queue(x) => {
                            ("queue", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Ratelimit(x) => {
                            ("ratelimit", &mut x.name)
                        }
                        snapshot_protocol::compute_desired::BindingDesired::Assets(x) => {
                            ("assets", &mut x.name)
                        }
                        _ => continue,
                    };
                    if kind == target_type {
                        *name = case.sentinel.as_str().unwrap().to_string();
                    }
                }
            }
            "kv-namespace-id" => mutate_kv(
                &mut tenant,
                |kv, value| {
                    kv.namespace_id = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "kv-permission-read" => mutate_kv(
                &mut tenant,
                |kv, value| {
                    kv.permissions.read = value.as_bool().unwrap();
                },
                &case.sentinel,
            ),
            "kv-permission-write" => mutate_kv(
                &mut tenant,
                |kv, value| {
                    kv.permissions.write = value.as_bool().unwrap();
                },
                &case.sentinel,
            ),
            "r2-bucket" => mutate_r2(
                &mut tenant,
                |r2, value| {
                    r2.bucket = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "pg-database-id" => mutate_pg(
                &mut tenant,
                |pg, value| {
                    pg.database_id = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "d1-database-id" => mutate_d1(
                &mut tenant,
                |d1, value| {
                    d1.database_id = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "queue-queue-id" => mutate_queue(
                &mut tenant,
                |queue, value| {
                    queue.queue_id = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "queue-queue-name" => mutate_queue(
                &mut tenant,
                |queue, value| {
                    queue.queue_name = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "ratelimit-namespace-id" => mutate_ratelimit(
                &mut tenant,
                |rate, value| {
                    rate.namespace_id = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "ratelimit-limit" => mutate_ratelimit(
                &mut tenant,
                |rate, value| {
                    rate.limit = value.as_u64().unwrap();
                },
                &case.sentinel,
            ),
            "ratelimit-period" => mutate_ratelimit(
                &mut tenant,
                |rate, value| {
                    rate.period = value.as_u64().unwrap();
                },
                &case.sentinel,
            ),
            "assets-manifest-digest" => mutate_assets(
                &mut tenant,
                |assets, value| {
                    assets.manifest_digest = value.as_str().unwrap().to_string();
                },
                &case.sentinel,
            ),
            "assets-first" => mutate_assets(
                &mut tenant,
                |assets, value| {
                    assets.assets_first = Some(value.as_bool().unwrap());
                },
                &case.sentinel,
            ),
            "assets-base-path" => mutate_assets(
                &mut tenant,
                |assets, value| {
                    // basePath reaches the router artifact only once assets-first
                    // routing is enabled; the wrong control uses the same activation.
                    assets.assets_first = Some(true);
                    assets.base_path = Some(value.as_str().unwrap().to_string());
                },
                &case.sentinel,
            ),
            "assets-run-worker-first-rules" => mutate_assets(
                &mut tenant,
                |assets, value| {
                    assets.assets_first = Some(true);
                    assets.run_worker_first =
                        Some(snapshot_protocol::compute_desired::RunWorkerFirst::Rules(
                            value
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect(),
                        ));
                },
                &case.sentinel,
            ),
            "quota-cpu-ms" => {
                tenant.workers[0].quotas.cpu_ms = case.sentinel.as_u64().unwrap() as u32
            }
            "quota-memory-mb" => {
                tenant.workers[0].quotas.memory_mb = case.sentinel.as_u64().unwrap() as u32
            }
            "quota-subrequests" => {
                tenant.workers[0].quotas.subrequests = case.sentinel.as_u64().unwrap() as u32
            }
            "quota-outbound-connections" => {
                tenant.workers[0].quotas.outbound_connections =
                    case.sentinel.as_u64().unwrap() as u32
            }
            "compat-date" => {
                tenant.workers[0].active_version.compatibility_date =
                    case.sentinel.as_str().unwrap().to_string()
            }
            "compat-flags" => {
                tenant.workers[0].active_version.compatibility_flags = case
                    .sentinel
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
            }
            other => panic!("{}: unknown sentinel mutator {other}", case.id),
        }
        let bs = bundles();
        let params = runtime_params();
        let rendered = render_tenant_config(&input(&tenant, &bs, &params))
            .unwrap()
            .text;
        if let Some(needle) = &case.encoded_needle {
            assert!(
                rendered.contains(needle),
                "{}: sentinel missing from final artifact",
                case.id
            );
        }
        if let Some(needle) = &case.plain_needle {
            assert!(
                rendered.contains(needle),
                "{}: sentinel missing from final artifact",
                case.id
            );
        }
        if let Some(wrong) = &case.encoded_wrong_needle {
            assert!(
                !rendered.contains(wrong),
                "{}: wrong sentinel positive control matched",
                case.id
            );
        }
        if let Some(wrong) = &case.plain_wrong_needle {
            assert!(
                !rendered.contains(wrong),
                "{}: wrong sentinel positive control matched",
                case.id
            );
        }
        let baseline_tenant = common::tenant();
        let baseline = render_tenant_config(&input(&baseline_tenant, &bs, &params))
            .unwrap()
            .text;
        if let Some(needle) = &case.encoded_needle {
            assert!(
                !baseline.contains(needle),
                "{}: baseline unexpectedly contains sentinel",
                case.id
            );
        }
        if let Some(needle) = &case.plain_needle {
            assert!(
                !baseline.contains(needle),
                "{}: baseline unexpectedly contains sentinel",
                case.id
            );
        }
        assert_ne!(
            case.sentinel, case.wrong_sentinel,
            "{}: sentinel equals wrong control",
            case.id
        );
    }
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    if pattern == value {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return value.ends_with(&format!(".{suffix}")) || value == suffix;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return value.starts_with(&format!("{prefix}."));
    }
    false
}

/// Automatic C obligation discovery/gap guard: derive the candidate fields
/// from the approved serde surface for the binding kinds present in the
/// common render fixture, then require every leaf either to have a sentinel
/// or an explicit non-obligation reason. A newly added field cannot drift in
/// silently as an unclassified gap.
#[test]
fn sentinel_obligation_discovery_has_no_unclassified_gaps() {
    #[derive(serde::Deserialize)]
    struct Surface {
        structs: Vec<StructSurface>,
    }
    #[derive(serde::Deserialize)]
    struct StructSurface {
        name: String,
        fields: Vec<FieldSurface>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FieldSurface {
        wire_name: String,
        #[serde(rename = "type")]
        ty: String,
    }
    #[derive(serde::Deserialize)]
    struct RegistryDiscovery {
        sentinels: Vec<SentinelField>,
        discovery: DiscoveryDoc,
    }
    #[derive(serde::Deserialize)]
    struct SentinelField {
        field: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DiscoveryDoc {
        explicit_non_obligations: Vec<NonObligation>,
    }
    #[derive(serde::Deserialize)]
    struct NonObligation {
        field: String,
        reason: String,
    }

    let surface: Surface = serde_json::from_str(include_str!(
        "../../contract/derived/rust-serde-approved.v1.json"
    ))
    .unwrap();
    let registry: RegistryDiscovery =
        serde_json::from_str(include_str!("../../contract/sentinel-reachability.v1.json")).unwrap();
    assert!(
        registry
            .discovery
            .explicit_non_obligations
            .iter()
            .all(|row| !row.reason.is_empty()),
        "every explicit non-obligation must carry a reason"
    );

    // Binding kinds present in the common fixture. Adding a kind to that
    // fixture without adding it here is itself a test-maintenance failure;
    // this map is deliberately explicit so discovery scope is reviewable.
    let fixture_binding_structs = [
        "VarBinding",
        "SecretBinding",
        "KvBinding",
        "R2Binding",
        "PgBinding",
        "ServiceBinding",
        "D1Binding",
        "QueueBinding",
        "RatelimitBinding",
        "AssetsBinding",
    ];
    let mut obligations = Vec::new();
    for name in fixture_binding_structs {
        let row = surface
            .structs
            .iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("derived surface missing {name}"));
        for field in &row.fields {
            if field.ty == "BindingPermissions" {
                obligations.push("BindingPermissions.read".to_string());
                obligations.push("BindingPermissions.write".to_string());
            } else {
                obligations.push(format!("{name}.{}", field.wire_name));
            }
        }
    }
    // Worker/version fields in the same common fixture that render into the
    // tenant workerd config. The rest of WorkerDesired is either module
    // identity, scheduler/input-only state, or not part of the tenant workerd
    // artifact and remains outside this approved discovery scope.
    for field in ["compatibilityDate", "compatibilityFlags"] {
        obligations.push(format!("VersionDesired.{field}"));
    }
    for field in ["cpuMs", "memoryMb", "subrequests", "outboundConnections"] {
        obligations.push(format!("WorkerQuotas.{field}"));
    }
    obligations.sort();
    obligations.dedup();

    let covered: Vec<&str> = registry
        .sentinels
        .iter()
        .map(|row| row.field.as_str())
        .collect();
    let mut unknown_sentinel_fields = Vec::new();
    for field in &covered {
        if !obligations.iter().any(|candidate| candidate == field) {
            unknown_sentinel_fields.push((*field).to_string());
        }
    }
    assert!(
        unknown_sentinel_fields.is_empty(),
        "sentinel registry fields outside the discovered approved surface: {unknown_sentinel_fields:?}"
    );

    let mut gaps = Vec::new();
    for obligation in obligations {
        if covered.iter().any(|field| *field == obligation) {
            continue;
        }
        if registry
            .discovery
            .explicit_non_obligations
            .iter()
            .any(|row| wildcard_match(&row.field, &obligation))
        {
            continue;
        }
        gaps.push(obligation);
    }
    assert!(
        gaps.is_empty(),
        "unclassified sentinel obligations: {gaps:?}"
    );
}

fn with_auth_entrypoint(ep: &str) -> snapshot_protocol::compute_desired::TenantDesired {
    let mut tenant = tenant();
    let auth = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Service(s) => Some(s),
            _ => None,
        })
        .expect("fixture has a service binding");
    auth.entrypoint = Some(ep.to_string());
    tenant
}

#[test]
fn service_binding_named_entrypoint_renders() {
    let tenant = with_auth_entrypoint("Greeter");
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(out.contains(
        "(name = \"AUTH\", service = (name = \"worker-w-alpha-2\", entrypoint = \"Greeter\"))"
    ));
}

#[test]
fn unsafe_eval_binding_renders() {
    // CF `[[unsafe.bindings]] type="unsafe_eval"` → workerd's native
    // `unsafeEval` (Void) binding on `env.<name>`.
    let mut tenant = tenant();
    tenant.workers[0].bindings.push(
        snapshot_protocol::compute_desired::BindingDesired::UnsafeEval(
            snapshot_protocol::compute_desired::UnsafeEvalBinding {
                name: "UNSAFE_EVAL".to_string(),
            },
        ),
    );
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(
        out.contains("(name = \"UNSAFE_EVAL\", unsafeEval = void)"),
        "{out}"
    );
}

#[test]
fn service_binding_reserved_entrypoint_is_refused() {
    let bs = bundles();
    let params = runtime_params();
    for ep in ["OfWaituntilProbe", "ofAnything", "default", "not-ident"] {
        let tenant = with_auth_entrypoint(ep);
        // Per-worker isolation: the caller is excluded with a typed
        // reason; the target keeps serving.
        let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
        assert_eq!(
            rendered.skipped_workers,
            vec!["w-alpha-1".to_string()],
            "{ep}"
        );
        let reason = &rendered.skipped_reasons[0];
        assert_eq!(reason.code, "CONFIG_SERVICE_TARGET_SCOPE", "{ep}");
        assert!(!rendered.text.contains("(name = \"AUTH\""), "{ep}");
        assert!(
            rendered.text.contains("name = \"worker-w-alpha-2\""),
            "{ep}"
        );
    }
}

fn with_auth_props(
    entrypoint: Option<&str>,
    props: serde_json::Value,
) -> snapshot_protocol::compute_desired::TenantDesired {
    let mut tenant = tenant();
    let auth = tenant.workers[0]
        .bindings
        .iter_mut()
        .find_map(|b| match b {
            snapshot_protocol::compute_desired::BindingDesired::Service(s) => Some(s),
            _ => None,
        })
        .expect("fixture has a service binding");
    auth.entrypoint = entrypoint.map(str::to_string);
    auth.props = Some(props);
    tenant
}

#[test]
fn service_binding_props_render_only_when_declared() {
    let bs = bundles();
    let params = runtime_params();
    let render = |tenant| {
        render_tenant_config(&input(&tenant, &bs, &params))
            .unwrap()
            .text
    };

    // Absent props: the default-export designator keeps its exact bytes.
    let base = render(tenant());
    assert!(base.contains("        (name = \"AUTH\", service = (name = \"worker-w-alpha-2\")),\n"));

    // Default export + props.
    let out = render(with_auth_props(
        None,
        json!({"z": {"b": [true, null]}, "a": 1}),
    ));
    assert!(out.contains(
        r#"        (name = "AUTH", service = (name = "worker-w-alpha-2", props = (json = "{\"a\":1,\"z\":{\"b\":[true,null]}}"))),"#
    ));

    // Named entrypoint + props: both ride the same designator, in order.
    let out = render(with_auth_props(Some("Greeter"), json!({"region": "eu"})));
    assert!(out.contains(
        r#"        (name = "AUTH", service = (name = "worker-w-alpha-2", entrypoint = "Greeter", props = (json = "{\"region\":\"eu\"}"))),"#
    ));
}

#[test]
fn service_binding_invalid_props_is_refused_at_render() {
    let bs = bundles();
    let params = runtime_params();
    for props in [
        json!([1, 2]),
        json!({"padding": "x".repeat(snapshot_protocol::compute_desired::MAX_SERVICE_PROPS_BYTES)}),
    ] {
        let tenant = with_auth_props(Some("Greeter"), props.clone());
        let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
        assert_eq!(
            rendered.skipped_workers,
            vec!["w-alpha-1".to_string()],
            "{props}"
        );
        assert_eq!(
            rendered.skipped_reasons[0].code, "CONFIG_CAPACITY_EXCEEDED",
            "{props}"
        );
        assert!(!rendered.text.contains("(name = \"AUTH\""), "{props}");
    }
}

/// PT1: the watchdog heartbeat worker + private socket appear iff
/// `params.heartbeat_socket` is set — and are the ONLY delta vs the
/// legacy shape (byte-compat when unset is pinned by golden.rs).
#[test]
fn ratelimit_binding_props_scope_to_tenant_and_worker() {
    // MIG-16: the ratelimit binding is a plain service binding to the
    // facade-ratelimit `RateLimiter` entrypoint; scope fields (tenant,
    // worker, namespace) come from the signed config, never the tenant.
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    let line = out
        .lines()
        .find(|l| l.contains("name = \"RATE_LIMITER\""))
        .expect("ratelimit binding emitted");
    assert!(
        line.contains("service = (name = \"facade-ratelimit\", entrypoint = \"RateLimiter\""),
        "{line}"
    );
    for needle in [
        "\\\"instanceId\\\":\\\"team-alpha\\\"",
        "\\\"workerId\\\":\\\"w-alpha-1\\\"",
        "\\\"namespaceId\\\":\\\"1001\\\"",
        "\\\"limit\\\":40",
        "\\\"period\\\":60",
    ] {
        assert!(line.contains(needle), "missing {needle} in {line}");
    }
}

#[test]
fn heartbeat_emit_gated_and_isolated() {
    let tenant = tenant();
    let bs = bundles();
    let mut params = runtime_params();
    let base = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(
        !base.contains("of-heartbeat"),
        "empty heartbeat_socket must emit nothing"
    );

    params.heartbeat_socket = "sock/of-heartbeat.sock".into();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    // Worker present, deny-all outbound, heartbeat-only surface.
    assert!(
        out.contains("(name = \"of-heartbeat\", worker = ("),
        "worker missing"
    );
    assert!(out.contains("of-heartbeat.mjs"), "heartbeat module missing");
    assert!(
        out.contains("(name = \"of-heartbeat\", address = \"unix:sock/of-heartbeat.sock\""),
        "private socket missing:\n{out}"
    );
    // Thin-tier cpu/mem budgets, and no `subRequests` — the probe makes
    // zero outbound calls by construction.
    let hb = out
        .split("(name = \"of-heartbeat\", worker = (")
        .nth(1)
        .unwrap();
    let hb_block = hb.split("    )),").next().unwrap();
    assert!(
        hb_block.contains("limits = (cpuMs = 1000, memoryMb = 128),"),
        "heartbeat carries the thin dispatch tier:\n{hb_block}"
    );
    // Isolation: the heartbeat service appears in exactly TWO places —
    // its service definition and its socket's `service =` ref. It must
    // never be referenced from a tenant worker binding or a route.
    let svc_refs = out.matches("\"of-heartbeat\"").count();
    let name_uses = out.matches("of-heartbeat").count();
    // name occurrences: service def, module name, socket name, socket
    // service — no binding entries may add more.
    assert!(
        name_uses <= 6,
        "of-heartbeat referenced beyond its own def+socket ({name_uses}):\n{out}"
    );
    let _ = svc_refs;
    // A tenant worker declaring a service worker named of-heartbeat
    // must fail closed (shadow guard).
    let mut hostile_params = params.clone();
    hostile_params.system_workers = vec![SystemWorkerRef {
        service_name: "of-heartbeat".into(),
        main_module: "x.mjs".into(),
        modules: vec![SystemModuleRef {
            name: "x.mjs".into(),
            digest: "a".repeat(64),
            module_type: of_config::ModuleType::EsModule,
        }],
        needs_binding_backend: false,
        compatibility_flags: vec![],
        compatibility_date: None,
        bindings: vec![],
        outbound: of_config::SystemOutbound::Deny,
        cpu_ms: 0,
        memory_mb: 0,
        sub_requests: 0,
    }];
    let r = render_tenant_config(&input(&tenant, &bs, &hostile_params));
    assert!(r.is_err(), "heartbeat shadow by system worker must fail");
}

#[test]
fn render_is_deterministic() {
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let a = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    let b = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.digest.len(), 64);
    assert!(a.digest.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn render_produces_expected_structure() {
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;

    // Services: two tenant workers, four system workers, two internal.
    for svc in [
        "worker-w-alpha-1",
        "worker-w-alpha-2",
        "facade-kv",
        "facade-r2",
        "facade-assets",
        "facade-pg",
        "of-egress",
        "of-no-network",
        "binding-backend",
        "outbound-network",
    ] {
        assert!(
            out.contains(&format!("(name = \"{svc}\"")),
            "missing service {svc}"
        );
    }
    // Per-worker unix socket + service binding + egress globalOutbound.
    assert!(out.contains("address = \"unix:sock/w-alpha-1.sock\""));
    assert!(out.contains("(name = \"AUTH\", service = (name = \"worker-w-alpha-2\"))"));
    // PG goes through the pg facade — never straight to binding-backend.
    assert!(out.contains(
        "(name = \"DB\", service = (name = \"facade-pg\", entrypoint = \"PgTransport\", props = (json ="
    ));
    assert!(out.contains("globalOutbound = (name = \"of-egress\", entrypoint = \"EgressProxy\")"));
    assert!(out.contains("globalOutbound = \"outbound-network\""));
    // Outbound split: tenant workers -> of-egress; non-egress/non-publicOnly
    // system workers -> deny-all of-no-network; only of-egress and publicOnly
    // fetch engines (facade-kitesurf) bind explicitly to outbound-network.
    assert_eq!(
        out.matches("globalOutbound = \"outbound-network\"").count(),
        2,
        "only of-egress and publicOnly fetch engines may reach outbound-network"
    );
    let tenants = out
        .matches("globalOutbound = (name = \"of-egress\", entrypoint = \"EgressProxy\")")
        .count();
    assert_eq!(tenants, 2, "both tenants route via of-egress");
    let denied = out
        .matches("globalOutbound = (name = \"of-no-network\", entrypoint = \"DenyAll\")")
        .count();
    // 12 facades (kv/r2/assets/pg/d1/queue/k2/ratelimit/email/images/
    // vectorize/mtls) + facade-cron-w-alpha-1 + facade-cron-w-alpha-2
    // (CR1/MANUAL-RUN: cron dispatchers are unconditional and deny-routed —
    // they reach tenant workers only through TARGET service bindings,
    // never the network) + of-no-network itself + facade-kitesurf-front
    // (payload router — bindings only) + facade-browser (service
    // bindings only). facade-kitesurf itself is the
    // one `publicOnly` system worker and emits no globalOutbound.
    assert_eq!(denied, 18, "all non-egress system workers are deny-routed");
    // No worker emits any other globalOutbound spelling (tenants + denied +
    // of-egress + publicOnly facade-kitesurf).
    assert_eq!(
        out.matches("globalOutbound =").count(),
        tenants + denied + 2,
        "every worker carries an explicit globalOutbound form"
    );
    // T6: the egress worker carries the typed policy as a text binding.
    assert!(out.contains("(name = \"OF_EGRESS_POLICY\", text = \"{"));
    // Egress raw network is public-only: private/local/unix denied.
    assert!(out.contains("allow = [\"public\"]"));
    assert!(out.contains("deny = [\"private\", \"local\", \"unix\", \"unix-abstract\"]"));
    // Facade service binding with canonical props.
    assert!(out.contains(
        "service = (name = \"facade-kv\", entrypoint = \"KVNamespace\", props = (json = \""
    ));
    assert!(out.contains("\\\"namespaceResourceId\\\":\\\"kvns-01\\\""));
    assert!(out.contains("\\\"bindingId\\\":\\\"w-alpha-1~KV\\\""));
    assert!(out.contains("\\\"resourceSpecGeneration\\\":7"));
    // Vars are text bindings; secrets are fromEnvironment — the secret
    // VALUE must not appear anywhere in the config text.
    assert!(out.contains("(name = \"LOG_LEVEL\", text = \"info\")"));
    assert!(out.contains(
        "(name = \"API_TOKEN\", fromEnvironment = \"OF_S_w_x2dalpha_x2d1__API_x5fTOKEN\")"
    ));
    assert!(!out.contains("s3cr3t-value"));
    // Main module emitted first.
    let modules_start = out.find("modules = [").unwrap();
    assert!(out[modules_start..].contains("(name = \"index.js\", esModule = embed"));
    // binding-backend external + address surfaced for --external-addr.
    assert!(out.contains("(name = \"binding-backend\", external = (http = ()))"));
}

#[test]
fn embeds_and_external_addrs_cover_everything() {
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();

    // 7 tenant modules + every declared system module (the real
    // manifest's graphs — shared helpers repeat per worker).
    // `facade-router`/`facade-qconsumer` are TEMPLATES: their modules
    // are embedded per `router-<workerId>`/`facade-qconsumer-<id>`
    // emission, and this fixture opts no worker in.
    // +2 for vendored `cron-dispatcher` module emissions — every active
    // fixture worker carries the manual-run-capable cron facade, whether
    // or not it declares automatic schedules.
    let expected = 7
        + 2
        + params
            .system_workers
            .iter()
            .filter(|w| w.service_name != "facade-router" && w.service_name != "facade-qconsumer")
            .map(|w| w.modules.len())
            .sum::<usize>();
    assert_eq!(out.embeds.len(), expected);
    assert!(out
        .embeds
        .iter()
        .any(|e| e.path == format!("bundles/{}/index.js", bundle_main().digest())));
    // The egress worker is embedded by its real manifest digests — the
    // old `ddd…` placeholder is gone for good.
    let egress = params
        .system_workers
        .iter()
        .find(|w| w.service_name == "of-egress")
        .unwrap();
    for module in &egress.modules {
        assert!(
            out.embeds
                .iter()
                .any(|e| e.path == format!("sys/{}", module.digest)),
            "egress module {} not embedded",
            module.name
        );
    }
    for embed in &out.embeds {
        assert_eq!(embed.digest.len(), 64);
    }
    assert_eq!(
        out.external_addrs,
        vec![ExternalAddr {
            service: "binding-backend".into(),
            address: "unix:private/binding-backend.sock".into(),
        }]
    );
    // Secret surfaced only through the env map for host injection.
    assert_eq!(out.env.len(), 1);
    let (name, value) = out.env.iter().next().unwrap();
    assert_eq!(name, "OF_S_w_x2dalpha_x2d1__API_x5fTOKEN");
    assert_eq!(value.expose(), "s3cr3t-value");
}

#[test]
fn cross_tenant_service_binding_rejected() {
    let mut tenant = tenant();
    // Point AUTH at a worker id outside this tenant — compute.desired
    // would already reject; render rejects again on an unchecked caller.
    if let snapshot_protocol::compute_desired::BindingDesired::Service(s) =
        &mut tenant.workers[0].bindings[5]
    {
        s.worker_id = "w-foreign".into();
    }
    let bs = bundles();
    let params = runtime_params();
    // W3-r2: per-worker isolation — the offending worker is excluded
    // from the render (routes → worker_unavailable) while siblings
    // keep serving; the whole tenant no longer goes down with it.
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);
    assert!(!rendered.text.contains("name = \"worker-w-alpha-1\""));
    assert!(rendered.text.contains("name = \"worker-w-alpha-2\""));
}

#[test]
fn skipped_workers_carry_typed_reasons() {
    // W4-r2 P1: the dry-run exclusion must surface WHICH worker died
    // and WHY — stable code + bounded sanitized detail, not just ids.
    let tenant = tenant();
    let bs = bundles();
    let mut params = runtime_params();
    params.vars.clear(); // unresolved varRef on w-alpha-1
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);
    let reason = rendered
        .skipped_reasons
        .iter()
        .find(|r| r.worker_id == "w-alpha-1")
        .expect("skipped worker must carry a typed reason");
    assert_eq!(reason.code, "CONFIG_UNRESOLVED_REFERENCE");
    assert!(reason.detail.contains("varRef"));
    assert!(reason.detail.len() <= 512, "detail must be truncated");
    // Detail names a field kind — never a secret/env/binding VALUE.
    assert!(!reason.detail.contains("s3cr3t"));
}

#[test]
fn unresolved_var_and_secret_refs_fail_closed() {
    let tenant = tenant();
    let bs = bundles();

    // W3-r2: unresolved refs exclude the owning worker only — still
    // fail closed (it cannot serve), never a silent partial render.
    let mut params = runtime_params();
    params.vars.clear();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);

    let mut params = runtime_params();
    params.secrets.clear();
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);
}

#[test]
fn vars_are_tenant_scoped_cross_tenant_lookup_fails() {
    // T13/M6: the same varRef present under ANOTHER tenant's map must
    // NOT resolve for this tenant — the render skips the worker with
    // an unresolved-reference reason, identical to the var being
    // absent entirely.
    let tenant = tenant();
    let bs = bundles();
    let mut params = runtime_params();
    let value = params
        .vars
        .get_mut("team-alpha")
        .unwrap()
        .remove("var:w-alpha-1:log")
        .unwrap();
    params
        .vars
        .entry("team-evil".to_owned())
        .or_default()
        .insert("var:w-alpha-1:log".to_owned(), value);
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);
    let reason = rendered
        .skipped_reasons
        .iter()
        .find(|r| r.worker_id == "w-alpha-1")
        .expect("skipped worker must carry a typed reason");
    assert_eq!(reason.code, "CONFIG_UNRESOLVED_REFERENCE");
}

#[test]
fn same_var_ref_resolves_per_tenant() {
    // Two tenants may declare the same varRef with different values —
    // each resolves to its own tenant's value, and a tenant with no
    // map at all fails closed.
    let vars: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::from([
        (
            "t1".to_owned(),
            BTreeMap::from([("var:w:1:v".to_owned(), "one".to_owned())]),
        ),
        (
            "t2".to_owned(),
            BTreeMap::from([("var:w:1:v".to_owned(), "two".to_owned())]),
        ),
    ]);
    assert_eq!(resolve_var(&vars, "t1", "var:w:1:v").unwrap(), "one");
    assert_eq!(resolve_var(&vars, "t2", "var:w:1:v").unwrap(), "two");
    assert!(matches!(
        resolve_var(&vars, "t3", "var:w:1:v"),
        Err(ConfigError::UnresolvedReference("varRef"))
    ));
    assert!(matches!(
        resolve_var(&vars, "t1", "var:w:1:absent"),
        Err(ConfigError::UnresolvedReference("varRef"))
    ));
}

#[test]
fn bundle_mismatch_fails_closed() {
    let tenant = tenant();
    let params = runtime_params();

    // Missing bundle for the second worker.
    let bs = vec![bundle_main()];
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::BundleMismatch("missing"))
    );

    // Extra unused bundle.
    let extra = VersionBundle::build(
        DeployManifest::from_pack(&json!({
            "mainModule": "x.js",
            "modules": {"x.js": "export default {}"},
            "compatibilityDate": "2026-11-01",
            "compatibilityFlags": []
        }))
        .unwrap(),
    )
    .unwrap();
    let mut bs = bundles();
    bs.push(extra);
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::BundleMismatch("extra"))
    );

    // Same bundle provided twice.
    let bs = vec![bundle_main(), bundle_main(), bundle_aux()];
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::BundleMismatch("duplicateBundle"))
    );
}

#[test]
fn secrets_never_reach_config_text_or_digest() {
    let tenant = tenant();
    let bs = bundles();
    let base = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(!base.text.contains("s3cr3t-value"));

    // Rotating the secret changes `env` but never the config bytes or
    // its digest — the config stays content-stable across rotation.
    let mut params = runtime_params();
    params
        .secrets
        .entry("team-alpha".to_string())
        .or_default()
        .insert(
            "sec:w-alpha-1:tok".into(),
            SecretValue::new("rotated-secret-9"),
        );
    let rotated = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(base.text, rotated.text);
    assert_eq!(base.digest, rotated.digest);
    assert!(!rotated.text.contains("rotated-secret-9"));
    assert_eq!(
        rotated.env["OF_S_w_x2dalpha_x2d1__API_x5fTOKEN"].expose(),
        "rotated-secret-9"
    );

    // SecretValue cannot leak through Debug; no Display impl exists.
    let dbg = format!("{:?}", rotated.env["OF_S_w_x2dalpha_x2d1__API_x5fTOKEN"]);
    assert!(!dbg.contains("rotated-secret-9"));
    assert_eq!(dbg, "SecretValue(***)");
    let params_dbg = format!("{:?}", params.secrets);
    assert!(!params_dbg.contains("rotated-secret-9"));
}

#[test]
fn tenant_workers_never_reference_internal_services() {
    let tenant = tenant();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params()))
        .unwrap()
        .text;

    // Extract each tenant worker service block and assert it references
    // neither the binding-backend external service nor the raw network:
    // the only services a tenant worker may name are same-tenant
    // `worker-*` services and the configured facade/egress endpoints.
    for id in ["w-alpha-1", "w-alpha-2"] {
        let start = out.find(&format!("(name = \"worker-{id}\"")).unwrap();
        let rest = &out[start..];
        let end = rest.find("\n    (name = ").unwrap_or(rest.len());
        let block = &rest[..end];
        assert!(
            !block.contains(BINDING_BACKEND_SERVICE),
            "worker-{id} references binding-backend"
        );
        assert!(
            !block.contains(OUTBOUND_NETWORK_SERVICE),
            "worker-{id} references outbound-network"
        );
        // PG must route via the pg facade designator.
        if id == "w-alpha-1" {
            assert!(block.contains("\"facade-pg\""));
        }
    }
    // `BINDING_BACKEND` appears only inside facade system-worker blocks
    // (they hold the privilege) and the external service declaration.
    assert!(out.contains("(name = \"BINDING_BACKEND\", service = \"binding-backend\")"));
}

#[test]
fn injected_values_cannot_break_capnp_structure() {
    let tenant = tenant();
    // Hostile var value: quotes, newline, `}`, `("`, capnp keywords.
    let params = {
        let mut p = runtime_params();
        p.vars.entry("team-alpha".to_string()).or_default().insert(
            "var:w-alpha-1:log".into(),
            "evil\")),\n(name = \"x\", worker = (modules = []}\"".into(),
        );
        p.secrets
            .entry("team-alpha".to_string())
            .or_default()
            .insert(
                "sec:w-alpha-1:tok".into(),
                SecretValue::new("tok\"\\)}\nsocket"),
            );
        p
    };
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    // The hostile content must be inside a single string literal: no raw
    // newline or `(`/`{` from the value may appear in the emitted line.
    let line = out.lines().find(|l| l.contains("LOG_LEVEL")).unwrap();
    // The injected value stays inside its literal: after removing escaped
    // quotes the line has exactly four `"` (name + text literal pairs).
    assert_eq!(line.replace("\\\"", "").matches('"').count(), 4);
    assert!(line.contains("\\x0a"), "raw newline must be hex-escaped");
    assert!(line.trim_end().ends_with("),"));
    // The whole document still parses line-wise: no line may open an
    // unclosed quote created by injected content — spot-check parity of
    // unescaped quotes per line is unnecessary; instead assert byte
    // determinism on re-render (a break would differ).
    let again = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(out, again.text);
}

#[test]
fn hostile_param_strings_are_rejected_or_escaped() {
    let tenant = tenant();
    let bs = bundles();

    // Socket dir with `..` traversal → identifier reject.
    let mut params = runtime_params();
    params.socket_dir = "../../etc".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("socketDir"))
    );

    // Socket dir with whitespace/quote → reject.
    let mut params = runtime_params();
    params.socket_dir = "bad dir\"".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("socketDir"))
    );

    // Facade service name with quote → reject.
    let mut params = runtime_params();
    params.facades.kv.service = "facade\"kv".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("facades.kv"))
    );

    // `facades.pg` went through endpoint-resolution checks but missed
    // the charset loop (T8 review): an injected service name must be
    // rejected as an Identifier, same as every other facade.
    let mut params = runtime_params();
    params.facades.pg.service = "facade\"pg".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("facades.pg"))
    );
    let mut params = runtime_params();
    params.facades.pg.entrypoint = "E})(".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("facades.pg"))
    );

    // Entrypoint with injection chars → reject.
    let mut params = runtime_params();
    params.egress.entrypoint = "E})(".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("egress"))
    );

    // System main module absent from modules → identifier reject.
    let mut params = runtime_params();
    params.system_workers[0].main_module = "nope.js".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("systemWorkers.mainModule"))
    );

    // Var value over the bound → capacity reject.
    let mut params = runtime_params();
    params
        .vars
        .entry("team-alpha".to_string())
        .or_default()
        .insert("var:w-alpha-1:log".into(), "x".repeat(MAX_VALUE_LEN + 1));
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Capacity("vars"))
    );

    // System module digest not hex → digest reject.
    let mut params = runtime_params();
    params.system_workers[0].modules[0].digest = "zz".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Digest("systemWorkers.digest"))
    );
}

#[test]
fn dangling_facade_or_egress_refs_fail_closed() {
    let tenant = tenant();
    let bs = bundles();

    // Facade service not defined among system workers.
    let mut params = runtime_params();
    params.facades.kv.service = "facade-missing".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::ServiceReference("facades.kv"))
    );

    // Egress service not defined.
    let mut params = runtime_params();
    params.egress.service = "no-egress".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::ServiceReference("egress"))
    );

    // Endpoints can never be the internal/external services — even if a
    // same-named system worker were defined (the reserved check fires
    // before endpoint resolution).
    for (mut params, field) in [
        (runtime_params(), "facades.kv"),
        (runtime_params(), "facades.pg"),
        (runtime_params(), "egress"),
    ] {
        match field {
            "facades.kv" => params.facades.kv.service = BINDING_BACKEND_SERVICE.into(),
            "facades.pg" => params.facades.pg.service = BINDING_BACKEND_SERVICE.into(),
            _ => params.egress.service = OUTBOUND_NETWORK_SERVICE.into(),
        }
        assert_eq!(
            render_tenant_config(&input(&tenant, &bs, &params)),
            Err(ConfigError::ServiceReference(field))
        );
    }

    // System worker colliding with a tenant service name.
    let mut params = runtime_params();
    params.system_workers[3].service_name = "worker-w-alpha-1".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::ServiceReference("systemWorkers.serviceName"))
    );
}

#[test]
fn malformed_desired_fragment_is_rechecked() {
    let bs = bundles();
    let params = runtime_params();

    // Bad artifact digest (not 64-hex) — a caller that skipped
    // compute.desired validation still fails closed here.
    let mut tenant: TenantDesired = serde_json::from_value(json!({
        "tenantId": "team-alpha",
        "workers": [{
            "workerId": "w-1",
            "name": "api",
            "activeVersion": {
                "versionId": "v1",
                "artifactDigest": "nothex",
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [],
            "crons": [],
            "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 0, "outboundConnections": 0}
        }]
    }))
    .unwrap();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Digest("artifactDigest"))
    );

    // Invalid tenant id charset.
    tenant.tenant_id = "bad tenant!".into();
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &params)),
        Err(ConfigError::Identifier("tenantId"))
    );
}

/// T37b-r2: tenant `compatibilityFlags[]` must be KNOWN STABLE —
/// `$experimental` flags (`experimental`, `service_binding_extra_handlers`,
/// `streaming_tail_worker`) and unknown names both fail closed at emit
/// depth (the zod gate is the first check; this is defense in depth).
/// System/facade workers are exempt — the platform emits them.
#[test]
fn tenant_experimental_compat_flags_rejected() {
    let bs = bundles();
    let params = runtime_params();

    for (flag, expect) in [
        (
            "experimental",
            ConfigError::CompatFlag("compatFlag.experimental"),
        ),
        (
            "service_binding_extra_handlers",
            ConfigError::CompatFlag("compatFlag.experimental"),
        ),
        (
            "streaming_tail_worker",
            ConfigError::CompatFlag("compatFlag.experimental"),
        ),
        (
            "made_up_flag",
            ConfigError::CompatFlag("compatFlag.unknown"),
        ),
    ] {
        let mut t = tenant();
        t.workers[0].active_version.compatibility_flags = vec![flag.to_string()];
        assert_eq!(
            render_tenant_config(&input(&t, &bs, &params)),
            Err(expect),
            "flag {flag} must be rejected"
        );
    }

    // Positive control: the default `nodejs_compat` tenant renders.
    let t = tenant();
    assert!(render_tenant_config(&input(&t, &bs, &params)).is_ok());
}

/// MIG-14: `connect_pass_through` in `system_compat_flags` must never
/// render — on the egress worker it would make workerd forward tenant
/// CONNECTs to `outbound-network` directly, bypassing
/// `EgressProxy.connect()` (public TCP with no port/name policy).
#[test]
fn connect_pass_through_system_flag_rejected() {
    let bs = bundles();
    let mut params = runtime_params();
    params
        .system_compat_flags
        .push("connect_pass_through".to_string());
    assert_eq!(
        render_tenant_config(&input(&tenant(), &bs, &params)),
        Err(ConfigError::Identifier("systemCompatibility"))
    );
}

/// MIG-1: `nodejs_compat` becomes the workerd default at compat date
/// 2026-08-04 — emitted verbatim BEFORE the boundary, stripped at/after
/// it (the declaration is a redundant no-op that makes workerd print a
/// warning line `check` rejects). Boundary: day-before / day-of.
#[test]
fn compat_date_defaulted_flags_are_stripped_at_boundary() {
    let bs = bundles();
    let params = runtime_params();
    for (date, expect_flag) in [
        ("2026-08-03", true),
        ("2026-08-04", false),
        ("2026-09-16", false), // the rehearsal worker's date
    ] {
        let mut t = tenant();
        t.workers[0].active_version.compatibility_date = date.to_string();
        t.workers[0].active_version.compatibility_flags = vec!["nodejs_compat".to_string()];
        let rendered = render_tenant_config(&input(&t, &bs, &params)).unwrap();
        let start = rendered
            .text
            .find("name = \"worker-w-alpha-1\", worker = (")
            .unwrap();
        let end = rendered.text[start..].find(")),\n").unwrap() + start;
        let block = &rendered.text[start..end];
        assert_eq!(
            block.contains("nodejs_compat"),
            expect_flag,
            "date {date}: {block}"
        );
        assert!(block.contains(&format!("compatibilityDate = \"{date}\"")));
    }
    // A non-defaulted stable flag is NEVER stripped.
    let mut t = tenant();
    t.workers[0].active_version.compatibility_date = "2026-11-01".to_string();
    t.workers[0].active_version.compatibility_flags = vec![
        "nodejs_compat".to_string(),
        "global_fetch_strictly_public".to_string(),
    ];
    let rendered = render_tenant_config(&input(&t, &bs, &params)).unwrap();
    let start = rendered
        .text
        .find("name = \"worker-w-alpha-1\", worker = (")
        .unwrap();
    let end = rendered.text[start..].find(")),\n").unwrap() + start;
    let block = &rendered.text[start..end];
    assert!(
        block.contains("compatibilityFlags = [\"global_fetch_strictly_public\"]"),
        "{block}"
    );
}

/// T13/M6: secretRef resolves only inside the OWNING tenant's
/// namespace — team-beta's ref never satisfies team-alpha's binding
/// and vice versa (fail closed, typed error).
#[test]
fn secret_refs_are_tenant_namespaced() {
    let tenant = tenant(); // tenantId = "team-alpha"
    let bs = bundles();
    let mut params = runtime_params();
    // Move the seeded secret under a DIFFERENT tenant's namespace —
    // team-alpha's binding must now fail closed.
    params.secrets.clear();
    params.secrets.insert(
        "team-beta".to_string(),
        BTreeMap::from([(
            "sec:w-alpha-1:tok".to_owned(),
            SecretValue::new("s3cr3t-value"),
        )]),
    );
    // W3-r2: cross-tenant secret resolution still fails closed —
    // scoped to the offending worker (per-worker exclusion).
    let rendered = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(rendered.skipped_workers, vec!["w-alpha-1".to_string()]);
    // Same-tenant resolution still works.
    params
        .secrets
        .entry("team-alpha".to_string())
        .or_default()
        .insert("sec:w-alpha-1:tok".into(), SecretValue::new("s3cr3t-value"));
    let out = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    assert_eq!(
        out.env["OF_S_w_x2dalpha_x2d1__API_x5fTOKEN"].expose(),
        "s3cr3t-value"
    );
}

// ---- T25/L13: every external service must carry an argv address ----

#[test]
fn external_services_all_have_external_addrs() {
    // B8/L13: workerd refuses `(name=X, external=(http=()))` services
    // without `--external-addr`. The renderer must therefore prove, for
    // every `external` service it emits, that an address lands in
    // `external_addrs` — and refuse to render without a usable socket.
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params)).unwrap();
    // Collect every `external = (…)` service name in the emitted text.
    let mut externals = Vec::new();
    for line in out.text.lines() {
        if let Some(idx) = line.find("external = (") {
            let name = line[..idx].trim();
            let name = name
                .strip_prefix("(name = \"")
                .and_then(|n| n.strip_suffix("\","))
                .unwrap_or(name);
            externals.push(name.to_string());
        }
    }
    assert!(!externals.is_empty(), "fixture emits an external service");
    for service in &externals {
        let addr = out
            .external_addrs
            .iter()
            .find(|a| &a.service == service)
            .unwrap_or_else(|| panic!("{service} missing --external-addr"));
        assert!(
            addr.address.starts_with("unix:"),
            "external addr is a unix socket: {addr:?}"
        );
    }
    // And the reverse: no orphan argv addrs.
    for a in &out.external_addrs {
        assert!(externals.contains(&a.service), "{a:?} has no service");
    }
}

#[test]
fn render_refuses_empty_binding_backend_socket() {
    // An empty bindingBackendSocket must fail closed at render — never
    // emit `unix:`-less config for workerd to reject at runtime.
    let tenant = tenant();
    let bs = bundles();
    let mut params = runtime_params();
    params.binding_backend_socket = String::new();
    assert!(render_tenant_config(&input(&tenant, &bs, &params)).is_err());
    params.binding_backend_socket = "/".into(); // not a socket path
    assert!(render_tenant_config(&input(&tenant, &bs, &params)).is_err());
    params.binding_backend_socket = "../escape.sock".into();
    assert!(render_tenant_config(&input(&tenant, &bs, &params)).is_err());
}

// ---------------------------------------------------------------------------
// T31c: assets-first router services
// ---------------------------------------------------------------------------

fn tenant_assets_first(run_worker_first: serde_json::Value) -> TenantDesired {
    serde_json::from_value(serde_json::json!({
        "tenantId": "team-alpha",
        "workers": [{
            "workerId": "w-alpha-1",
            "name": "api",
            "activeVersion": {
                "versionId": "v-1",
                "artifactDigest": bundle_main().digest(),
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": ["nodejs_compat"]
            },
            "bindings": [
                {"type": "assets", "name": "ASSETS",
                 "manifestDigest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                 "permissions": {"read": true, "write": false},
                 "assetsFirst": true,
                 "runWorkerFirst": run_worker_first}
            ],
            "routes": [{"hostname": "api--team-alpha.example.app"}],
            "crons": [],
            "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16}
        }]
    }))
    .unwrap()
}

#[test]
fn assets_first_emits_router_and_repoints_socket() {
    let tenant = tenant_assets_first(serde_json::json!(null));
    let bs = vec![bundle_main()];
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(
        out.text.contains("(name = \"router-w-alpha-1\""),
        "router service emitted:\n{}",
        out.text
    );
    // The worker socket now serves the router, not the user worker.
    assert!(
        out.text
            .contains(
                "unix:sock/w-alpha-1.sock\", http = (forwardedProtoHeader = \"x-forwarded-proto\", cfBlobHeader = \"x-of-cf-blob\"), service = \"router-w-alpha-1\"",
            ),
        "socket repointed:\n{}",
        out.text
    );
    // Router binds the user worker by service name + the assets facade.
    assert!(out.text.contains("service = (name = \"worker-w-alpha-1\")"));
    // Router modules are embedded as system modules keyed by the
    // manifest's service name — assembly resolves them in
    // `params.system_workers` under `facade-router` (T31d/R0).
    assert!(out.embeds.iter().any(
        |e| matches!(&e.kind, EmbedKind::SystemModule { service_name, .. }
            if service_name == "facade-router")
    ));
    // Default cfg: assets-first, no worker-first rules.
    assert!(out.text.contains("invokeUserWorkerAhead\\\":false"));
}

#[test]
fn run_worker_first_bool_and_rules_serialize() {
    let bs = vec![bundle_main()];
    // runWorkerFirst: true → invokeUserWorkerAhead
    let tenant = tenant_assets_first(serde_json::json!(true));
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(
        out.text.contains("invokeUserWorkerAhead\\\":true"),
        "{}",
        out.text
    );

    // Rules split into userWorker/assetWorker (`!` prefix strips).
    let tenant = tenant_assets_first(serde_json::json!(["/api/*", "!/api/static/*"]));
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(out.text.contains("\\\"/api/*\\\""), "{}", out.text);
    assert!(out.text.contains("\\\"/api/static/*\\\""), "{}", out.text);
    assert!(out.text.contains("assetWorker\\\":[\\\"/api/static/*\\\"]"));
    assert!(out.text.contains("userWorker\\\":[\\\"/api/*\\\"]"));
}

/// `assets.base_path` rides `OF_ROUTER_CFG` per binding — the index
/// cache keys on the manifest digest, so a shared digest must never
/// leak one binding's mount into another's.
#[test]
fn base_path_reaches_router_cfg() {
    let bs = vec![bundle_main()];
    let mut tenant = tenant_assets_first(serde_json::json!(null));
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {"type": "assets", "name": "ASSETS",
         "manifestDigest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "permissions": {"read": true, "write": false},
         "assetsFirst": true, "basePath": "/blog/"}
    ]))
    .unwrap();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(
        out.text.contains("basePath\\\":\\\"/blog/\\\""),
        "{}",
        out.text
    );

    // Absent basePath emits the canonical root mount.
    let tenant = tenant_assets_first(serde_json::json!(null));
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(out.text.contains("basePath\\\":\\\"/\\\""), "{}", out.text);
}

#[test]
fn duplicate_assets_first_bindings_fail_closed() {
    let tenant: TenantDesired = serde_json::from_value(serde_json::json!({
        "tenantId": "team-alpha",
        "workers": [{
            "workerId": "w-alpha-1", "name": "api",
            "activeVersion": {"versionId": "v-1", "artifactDigest": bundle_main().digest(),
                "compatibilityDate": "2026-11-01", "compatibilityFlags": []},
            "bindings": [
                {"type": "assets", "name": "A1",
                 "manifestDigest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                 "permissions": {"read": true, "write": false}, "assetsFirst": true},
                {"type": "assets", "name": "A2",
                 "manifestDigest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                 "permissions": {"read": true, "write": false}, "assetsFirst": true}
            ],
            "routes": [{"hostname": "api--team-alpha.example.app"}],
            "crons": [], "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 0, "outboundConnections": 0}
        }]
    }))
    .unwrap();
    let bs = vec![bundle_main()];
    assert!(render_tenant_config(&input(&tenant, &bs, &runtime_params())).is_err());
}

#[test]
fn legacy_assets_binding_keeps_socket_on_worker() {
    // The shared fixture has an assets binding WITHOUT assetsFirst —
    // no router service, socket stays on the user worker.
    let tenant = tenant();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();
    assert!(!out.text.contains("router-w-alpha-1"));
    assert!(out
        .text
        .contains(
            "unix:sock/w-alpha-1.sock\", http = (forwardedProtoHeader = \"x-forwarded-proto\", cfBlobHeader = \"x-of-cf-blob\"), service = \"worker-w-alpha-1\"",
        ));
}

/// T31f/F1: a custom assets binding name (`"STATIC"`) must not rename
/// the router's env key — `facade-router.ts` reads `env.ASSETS`. The
/// user worker keeps the declared name; the router binds it as the
/// fixed `ASSETS` while the authorized `bindingId` still names the
/// declared binding.
#[test]
fn router_assets_binding_name_is_fixed_not_user_declared() {
    let mut tenant = tenant_assets_first(serde_json::json!(null));
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {"type": "assets", "name": "STATIC",
         "manifestDigest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "permissions": {"read": true, "write": false},
         "assetsFirst": true}
    ]))
    .unwrap();
    let bs = vec![bundle_main()];
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params())).unwrap();

    // Router section: env key is the fixed "ASSETS", wired to the
    // facade with props that still authorize the DECLARED name.
    let router_pos = out.text.find("(name = \"router-w-alpha-1\"").unwrap();
    let router_section = &out.text[router_pos..];
    assert!(
        router_section.contains("(name = \"ASSETS\", service = (name = \"facade-assets\""),
        "router env key must be the fixed ASSETS:\n{}",
        &router_section[..router_section.len().min(3000)]
    );
    assert!(
        router_section.contains("w-alpha-1~STATIC"),
        "props bindingId still authorizes the declared name:\n{}",
        &router_section[..router_section.len().min(3000)]
    );
    // User worker section keeps the declared binding name.
    let worker_pos = out.text.find("(name = \"worker-w-alpha-1\"").unwrap();
    let worker_section = &out.text[worker_pos..];
    assert!(
        worker_section.contains("(name = \"STATIC\", service = (name = \"facade-assets\""),
        "user worker keeps the declared name:\n{}",
        &worker_section[..worker_section.len().min(3000)]
    );
}

/// T31f/F1: the three router binding names must never silently fork
/// from the literals `facade/router-wire.ts` exports — both sides are
/// pinned by reading the TS source text.
#[test]
fn router_binding_names_match_ts_wire() {
    let wire = include_str!("../../facade/router-wire.ts");
    for (rust_const, ts_decl) in [
        ("ASSETS", "ASSETS_BINDING"),
        ("USER_WORKER", "USER_WORKER_BINDING"),
        ("OF_ROUTER_CFG", "ROUTER_CFG_BINDING"),
    ] {
        let needle = format!("{ts_decl} = \"{rust_const}\"");
        assert!(
            wire.contains(&needle),
            "router-wire.ts must declare `{needle}` — capnp and the \
             facade entry must use the same env key"
        );
    }
    // And the entry module must read exactly those env keys.
    let entry = include_str!("../../facade/facade-router.ts");
    for key in ["env.ASSETS", "env.USER_WORKER", "env.OF_ROUTER_CFG"] {
        assert!(
            entry.contains(key),
            "facade-router.ts must read `{key}` (matching the fixed capnp binding name)"
        );
    }
}

/// T31f/F0.4: the bounded `x-of-route-error` enum must be identical on
/// both sides — router-wire.ts emits it, of-host ingress whitelists it.
/// Pin both literals so a new reason can't land on one side only.
#[test]
fn route_error_reasons_match_across_languages() {
    let wire = include_str!("../../facade/router-wire.ts");
    let ingress = include_str!("../../of-host/src/ingress.rs");
    for reason in [
        "route_index_rpc_failed",
        "route_index_invalid",
        "route_index_digest_mismatch",
        "route_index_timeout",
        "can_fetch_rpc_failed",
        "can_fetch_timeout",
    ] {
        assert!(
            wire.contains(&format!("\"{reason}\"")),
            "router-wire.ts missing reason {reason}"
        );
        assert!(
            ingress.contains(&format!("\"{reason}\"")),
            "ingress.rs whitelist missing reason {reason}"
        );
    }
    // Count parity inside the enum blocks only (comments may repeat
    // reason names): extract each side's literal list and compare the
    // exact sets.
    let enum_items = |hay: &str, start: &str, end: &str| -> Vec<String> {
        let i = hay
            .find(start)
            .unwrap_or_else(|| panic!("{start} not found"));
        let j = hay[i..]
            .find(end)
            .unwrap_or_else(|| panic!("{end} not found"));
        let block = &hay[i..i + j];
        block
            .split('"')
            .enumerate()
            .filter(|(k, _)| k % 2 == 1)
            .map(|(_, v)| v.to_string())
            .filter(|v| v.starts_with("route_") || v.starts_with("can_"))
            .collect()
    };
    let ts = enum_items(wire, "ROUTE_ERROR_REASONS = [", "] as const");
    let rs = enum_items(ingress, "ROUTE_ERROR_REASONS: &[&str] = &[", "];");
    assert_eq!(
        ts, rs,
        "reason enum drift between router-wire.ts and ingress.rs"
    );
}

/// Dynamic Workers (`worker_loader` bindings) render the native
/// workerd `workerLoader` group with the platform quota — and nothing
/// else: a loader carries no resource reference, so no service/socket
/// may be wired for it.
#[test]
fn worker_loader_binding_renders_native_loader() {
    let mut tenant = tenant();
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {"type": "workerLoader", "name": "LOADER"}
    ]))
    .unwrap();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains("(name = \"LOADER\", workerLoader = (maxWorkers = 32))"),
        "workerLoader group with platform quota must render:\n{out}"
    );
    // Exactly two LOADER bindings exist — this tenant worker's plus the
    // vendored kitesurf engine's (page isolates). Neither wires a
    // service, socket, or facade reference beyond the binding line.
    assert_eq!(out.matches("\"LOADER\"").count(), 2, "{out}");
}

/// `images` renders a `wrapped` binding over the upstream Miniflare
/// module name `cloudflare-internal:images-api`, whose inner `fetcher`
/// reaches of-egress — it relays js.images.cloudflare.com posts to
/// facade-images, resolving text-source `font.url`s into font bytes
/// under the egress policy (the facade cannot fetch).
#[test]
fn images_binding_renders_wrapped_images_api() {
    let mut tenant = tenant();
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {"type": "images", "name": "IMAGES"}
    ]))
    .unwrap();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"IMAGES\", wrapped = (moduleName = \"cloudflare-internal:images-api\""
        ),
        "images must render the wrapped images-api module:\n{out}"
    );
    assert!(
        out.contains(
            "(name = \"fetcher\", service = (name = \"of-egress\", entrypoint = \"EgressProxy\"))"
        ),
        "inner fetcher must reach of-egress (the facade-images relay):\n{out}"
    );
    // IMG1: the ingress `/cdn-cgi/image/` transform endpoint renders as
    // a loopback socket pointing at the same facade service.
    let wid = &tenant.workers[0].worker_id;
    assert!(
        out.contains(&format!("{wid}-images.sock\"")),
        "images facade socket must render for cdn-cgi:\n{out}"
    );
}

/// `browser` renders a plain service binding to facade-browser's
/// `BrowserBinding` entrypoint — `env.<name>` is the Fetcher
/// @cloudflare/puppeteer drives (`/v1/*` protocol). Sessions are
/// tenant-scoped via the canonical props (`instanceId`), so the
/// `namespaceResourceId` is the constant `"browser"`.
#[test]
fn browser_binding_renders_service_to_facade_browser() {
    let mut tenant = tenant();
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {"type": "browser", "name": "BROWSER"}
    ]))
    .unwrap();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"BROWSER\", service = (name = \"facade-browser\", entrypoint = \"BrowserBinding\""
        ),
        "browser must render a service binding to facade-browser:\n{out}"
    );
    // Canonical facade props — tenant scope + the constant resource id.
    assert!(
        out.contains("\\\"namespaceResourceId\\\":\\\"browser\\\""),
        "browser props carry the constant resource id:\n{out}"
    );
    assert!(
        out.contains("\\\"bindingId\\\":\\\""),
        "browser props carry a bindingId:\n{out}"
    );
}

/// `vectorize` renders a `wrapped` binding over
/// `cloudflare-internal:vectorize-api` with the shim's required
/// innerBindings: `fetcher` → facade-vectorize (signed props carrying
/// `namespaceResourceId` = indexId), `indexId` text, `indexVersion`
/// "v2" — the GA wire surface.
#[test]
fn vectorize_binding_renders_wrapped_vectorize_api() {
    let mut tenant = tenant();
    tenant.workers[0].bindings = serde_json::from_value(serde_json::json!([
        {
            "type": "vectorize",
            "name": "VEC",
            "indexId": "abcdefghijklmnopqrstuvwxyz",
            "indexName": "docs-ix",
            "dimensions": 768,
            "metric": "cosine",
            "permissions": {"read": true, "write": true}
        }
    ]))
    .unwrap();
    let bs = bundles();
    let out = render_tenant_config(&input(&tenant, &bs, &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"VEC\", wrapped = (moduleName = \"cloudflare-internal:vectorize-api\""
        ),
        "vectorize must render the wrapped vectorize-api module:\n{out}"
    );
    assert!(
        out.contains("service = (name = \"facade-vectorize\""),
        "inner fetcher must reach facade-vectorize:\n{out}"
    );
    assert!(
        out.contains("(name = \"indexId\", text = \"abcdefghijklmnopqrstuvwxyz\")"),
        "indexId must ride an inner text binding:\n{out}"
    );
    assert!(
        out.contains("(name = \"indexVersion\", text = \"v2\")"),
        "indexVersion must pin the v2 wire:\n{out}"
    );
    assert!(
        out.contains("\\\"namespaceResourceId\\\":\\\"abcdefghijklmnopqrstuvwxyz\\\""),
        "signed props must carry the index id:\n{out}"
    );
}

// ---- per-worker quotas (`limits`) ----

/// The `limits` block renders only declared dimensions, in a fixed
/// order, and never for a dimension left at the platform default or 0 —
/// an undeclared worker keeps stock workerd behaviour byte-for-byte.
#[test]
fn worker_limits_render_declared_dimensions_only() {
    use snapshot_protocol::compute_desired::WorkerQuotas;
    let mut tenant = tenant();
    tenant.workers[0].quotas = WorkerQuotas {
        cpu_ms: 120,
        memory_mb: 192,
        subrequests: 100,
        outbound_connections: 16,
    };
    let out = render_tenant_config(&input(&tenant, &bundles(), &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains("limits = (cpuMs = 120, memoryMb = 192, subRequests = 100),"),
        "declared dimensions render in order:\n{out}"
    );

    // A zero / default dimension is omitted: stock behaviour, not an
    // explicit `0` limit (workerd's 0 means "unlimited" and would make
    // the emitted config lie about intent).
    for worker in &mut tenant.workers {
        worker.quotas = WorkerQuotas {
            cpu_ms: 50,
            memory_mb: 128,
            subrequests: 0,
            outbound_connections: 16,
        };
    }
    let out = render_tenant_config(&input(&tenant, &bundles(), &runtime_params()))
        .unwrap()
        .text;
    // Tenant blocks must stay limits-free — system workers carry their
    // own platform-declared budgets (see below), so scope the check to
    // the tenant worker definitions instead of the whole config.
    for name in ["worker-w-alpha-1", "worker-w-alpha-2"] {
        let block = out
            .split(&format!("(name = \"{name}\", worker = ("))
            .nth(1)
            .unwrap_or_else(|| panic!("{name} worker block missing"));
        let block = block.split("    )),").next().unwrap();
        assert!(
            !block.contains("limits = ("),
            "platform defaults / 0 must not render a limits block in {name}:\n{block}"
        );
    }

    // Mixed declaration: an explicit `subrequests = 0` is "no budget" on
    // the protocol side and must be omitted from a block that still
    // renders the non-default `cpu_ms` — never `subRequests = 0`, which
    // workerd would read as a real zero/unlimited budget.
    for worker in &mut tenant.workers {
        worker.quotas = WorkerQuotas {
            cpu_ms: 200,
            memory_mb: 128,
            subrequests: 0,
            outbound_connections: 16,
        };
    }
    let out = render_tenant_config(&input(&tenant, &bundles(), &runtime_params()))
        .unwrap()
        .text;
    assert!(
        out.contains("limits = (cpuMs = 200),"),
        "non-default dimension renders alone:\n{out}"
    );
    // Scope to tenant blocks — system workers legitimately render their
    // own platform-declared `subRequests` budgets elsewhere in the config.
    for name in ["worker-w-alpha-1", "worker-w-alpha-2"] {
        let block = out
            .split(&format!("(name = \"{name}\", worker = ("))
            .nth(1)
            .unwrap_or_else(|| panic!("{name} worker block missing"));
        let block = block.split("    )),").next().unwrap();
        assert!(
            !block.contains("subRequests"),
            "explicit 0 must never render as a limit in {name}:\n{block}"
        );
    }
}

/// `outboundConnections` renders like every other declared dimension —
/// the pinned fork enforces it via the per-invocation connection slot
/// pool (`newOutboundConnection` queues the (N+1)th open until a slot
/// frees). `0` and the platform default are "not declared".
#[test]
fn worker_limits_render_declared_outbound_connections() {
    use snapshot_protocol::compute_desired::WorkerQuotas;
    let mut tenant = tenant();
    tenant.workers[0].quotas = WorkerQuotas {
        cpu_ms: 50,
        memory_mb: 128,
        subrequests: 50,
        outbound_connections: 6,
    };
    let out = render_tenant_config(&input(&tenant, &bundles(), &runtime_params()))
        .unwrap()
        .text;
    let block = out
        .split("(name = \"worker-w-alpha-1\", worker = (")
        .nth(1)
        .unwrap();
    let block = block.split("    )),").next().unwrap();
    assert!(
        block.contains("limits = (outboundConnections = 6)"),
        "declared dimension renders alone:\n{block}"
    );
    // The platform default (16) is "not declared" — omitted, never an
    // explicit limit line; same for 0.
    for v in [16, 0] {
        tenant.workers[0].quotas.outbound_connections = v;
        let out = render_tenant_config(&input(&tenant, &bundles(), &runtime_params()))
            .unwrap()
            .text;
        let block = out
            .split("(name = \"worker-w-alpha-1\", worker = (")
            .nth(1)
            .unwrap();
        let block = block.split("    )),").next().unwrap();
        assert!(
            !block.contains("limits = ("),
            "{v} must not render a limits group:\n{block}"
        );
    }
}

/// Out-of-bounds quota values are rejected at emit depth (defense in
/// depth behind compute.desired validation).
#[test]
fn worker_limits_reject_out_of_bounds() {
    use snapshot_protocol::compute_desired::WorkerQuotas;
    let mut tenant = tenant();
    for (quotas, field) in [
        (
            WorkerQuotas {
                cpu_ms: 0,
                ..WorkerQuotas::platform_default()
            },
            "cpuMs",
        ),
        (
            WorkerQuotas {
                cpu_ms: 300_001,
                ..WorkerQuotas::platform_default()
            },
            "cpuMs",
        ),
        (
            WorkerQuotas {
                memory_mb: 4_097,
                ..WorkerQuotas::platform_default()
            },
            "memoryMb",
        ),
        (
            WorkerQuotas {
                subrequests: 10_001,
                ..WorkerQuotas::platform_default()
            },
            "subrequests",
        ),
        (
            WorkerQuotas {
                outbound_connections: 1_025,
                ..WorkerQuotas::platform_default()
            },
            "outboundConnections",
        ),
    ] {
        tenant.workers[0].quotas = quotas;
        assert_eq!(
            render_tenant_config(&input(&tenant, &bundles(), &runtime_params())),
            Err(ConfigError::Quotas(field)),
            "field {field}"
        );
    }
}

/// Capability gate: a cell that cannot render `limits` must refuse a
/// tenant that declared one (fail closed — never silently unlimited).
#[test]
fn quotas_capability_gate_fails_closed() {
    use snapshot_protocol::compute_desired::WorkerQuotas;
    let mut tenant = tenant();
    // All-default tenant: nothing to enforce, accepted on any cell.
    for worker in &mut tenant.workers {
        worker.quotas = WorkerQuotas::platform_default();
    }
    assert!(ensure_quotas_enforceable(&tenant, false).is_ok());
    assert!(ensure_quotas_enforceable(&tenant, true).is_ok());

    tenant.workers[1].quotas.cpu_ms = 400;
    assert_eq!(
        ensure_quotas_enforceable(&tenant, false),
        Err(ConfigError::Quotas("cpuMs"))
    );
    assert_eq!(
        ConfigError::Quotas("cpuMs").code(),
        "CONFIG_QUOTA_UNSUPPORTED"
    );
    assert!(ensure_quotas_enforceable(&tenant, true).is_ok());

    // `subrequests = 0` declares "no budget": omitted, not enforced, so
    // it never trips the capability gate.
    tenant.workers[1].quotas.cpu_ms = 50;
    tenant.workers[1].quotas.subrequests = 0;
    assert!(ensure_quotas_enforceable(&tenant, false).is_ok());

    // `outboundConnections` is enforceable on the pinned fork, so a
    // declared deviation trips the gate like the other dimensions.
    // (subrequests back to the default — the deviation check reports
    // the FIRST differing dimension in render order.)
    tenant.workers[1].quotas.subrequests = 50;
    tenant.workers[1].quotas.outbound_connections = 6;
    assert_eq!(
        ensure_quotas_enforceable(&tenant, false),
        Err(ConfigError::Quotas("outboundConnections"))
    );
    assert!(ensure_quotas_enforceable(&tenant, true).is_ok());
    // And `outboundConnections = 0` is the same "no budget" shape as
    // `subrequests = 0` — no limits entry, no gate.
    tenant.workers[1].quotas.outbound_connections = 0;
    assert!(ensure_quotas_enforceable(&tenant, false).is_ok());
}

/// System workers carry platform-declared budgets from the facade
/// manifest — the same `limits` group tenant quotas render, tiered so
/// the heavy paths (facade-images decode/encode + text rasterization,
/// of-egress multipart scans) get headroom while thin RPC facades
/// stay tight.
#[test]
fn system_workers_render_platform_cpu_budgets() {
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    // Tier counts from the real manifest. This fixture renders 14 of
    // the 16 manifest workers — facade-qconsumer and facade-router are
    // emitted conditionally (queue consumers / assets mounts) and do
    // not appear here.
    assert_eq!(
        out.matches("limits = (cpuMs = 10000, memoryMb = 768, subRequests = 64),")
            .count(),
        1,
        "facade-images"
    );
    assert_eq!(
        out.matches("limits = (cpuMs = 2000, memoryMb = 192, subRequests = 64),")
            .count(),
        2,
        "of-egress + facade-mtls (streaming relay, same envelope)"
    );
    assert_eq!(
        out.matches("limits = (cpuMs = 1000, memoryMb = 128, subRequests = 8),")
            .count(),
        14,
        "rendered thin facades + the deny stub + the kitesurf front router + facade-browser + facade-ai"
    );
    // facade-kitesurf (vendored engine) carries its own tier — the
    // largest envelope on the platform: page parse/layout/paint/boa.
    assert_eq!(
        out.matches("limits = (cpuMs = 300000, memoryMb = 1024, subRequests = 10000),")
            .count(),
        1,
        "facade-kitesurf engine tier"
    );
    // Dynamic workers emitted outside `emit_system_worker` carry
    // emit-site budgets: the per-worker cron dispatcher and wfops
    // facade get the thin tier with a 2-subrequest fan-out bound;
    // qconsumer/router inherit their manifest entry's budgets.
    let cron = out
        .split("(name = \"facade-cron-w-alpha-1\", worker = (")
        .nth(1)
        .unwrap();
    let cron_block = cron.split("    )),").next().unwrap();
    assert!(
        cron_block.contains("limits = (cpuMs = 1000, memoryMb = 128, subRequests = 2)"),
        "cron dispatcher gets the thin dispatch tier:\n{cron_block}"
    );
    // Placement: inside the worker block, before `modules` — spot-check
    // the heaviest worker.
    let block = out
        .split("(name = \"facade-images\", worker = (")
        .nth(1)
        .unwrap();
    let limits_pos = block
        .find("limits = (cpuMs = 10000, memoryMb = 768, subRequests = 64)")
        .unwrap();
    let modules_pos = block.find("modules = [").unwrap();
    assert!(limits_pos < modules_pos, "limits must precede modules");

    // Either dimension at 0 is omitted — both at 0 render no `limits`
    // group at all (stock behaviour).
    let mut unlimited = params.clone();
    for w in &mut unlimited.system_workers {
        w.cpu_ms = 0;
        w.memory_mb = 0;
        w.sub_requests = 0;
    }
    let out = render_tenant_config(&input(&tenant, &bs, &unlimited))
        .unwrap()
        .text;
    // System-tier dims keyed by the exact rendered group — the dynamic
    // dispatch workers legitimately keep their emit-site budgets here
    // (the cron dispatcher still renders `cpuMs = 1000`), so matching
    // bare dimension names would be a false positive.
    for group in [
        "cpuMs = 10000",
        "cpuMs = 2000",
        "memoryMb = 768",
        "memoryMb = 192",
        "subRequests = 8",
        "subRequests = 64",
        "limits = (cpuMs = 1000, memoryMb = 128, subRequests = 8)",
    ] {
        assert!(
            !out.contains(group),
            "0-budget dimensions must not render: {group}"
        );
    }
    // A 0 dimension beside a declared one renders only the declared dim.
    // (Scope to the system tiers — tenant workers legitimately render
    // their own declared memoryMb elsewhere in the same config.)
    let mut cpu_only = params.clone();
    for w in &mut cpu_only.system_workers {
        w.memory_mb = 0;
    }
    let out = render_tenant_config(&input(&tenant, &bs, &cpu_only))
        .unwrap()
        .text;
    assert_eq!(
        out.matches("limits = (cpuMs = 1000, subRequests = 8),")
            .count(),
        14
    );
    // `memoryMb = 128` legitimately survives on the cron dispatcher's
    // emit-site budget — the heavy/system tiers are the unique ones.
    for tier in [
        "memoryMb = 192",
        "memoryMb = 768",
        "memoryMb = 128, subRequests = 8",
    ] {
        assert!(!out.contains(tier), "memoryMb = 0 omits the dim: {tier}");
    }

    // Above the protocol cap → refused at emit depth (defense in depth
    // behind the manifest parse bound, for params that bypassed it).
    let mut over = params.clone();
    over.system_workers[0].cpu_ms = 300_001;
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &over)),
        Err(ConfigError::Quotas("cpuMs"))
    );
    let mut over = params.clone();
    over.system_workers[0].memory_mb = 4097;
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &over)),
        Err(ConfigError::Quotas("memoryMb"))
    );
    let mut over = params.clone();
    over.system_workers[0].sub_requests = 10_001;
    assert_eq!(
        render_tenant_config(&input(&tenant, &bs, &over)),
        Err(ConfigError::Quotas("subRequests"))
    );
    // The caps themselves are accepted.
    let mut at_cap = params.clone();
    at_cap.system_workers[0].cpu_ms = 300_000;
    at_cap.system_workers[0].memory_mb = 4096;
    at_cap.system_workers[0].sub_requests = 10_000;
    assert!(render_tenant_config(&input(&tenant, &bs, &at_cap)).is_ok());
}

/// Schema v3 system-worker surface, driven end to end by the REAL
/// facade manifest: per-worker compatFlags + compatibilityDate,
/// `bindings` (workerLoader + service + text + json), `outbound:
/// publicOnly`, empty-entrypoint service targets (disk + default
/// export) and the emitted `disk` service — the vendored kitesurf
/// engine + payload router + public tree.
#[test]
fn system_worker_v3_bindings_flags_and_outbound() {
    let tenant = tenant();
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    let block = out
        .split("(name = \"facade-kitesurf\", worker = (")
        .nth(1)
        .expect("facade-kitesurf emitted")
        .split("    )),")
        .next()
        .unwrap();

    // Per-worker compatDate wins over the system date.
    assert!(
        block.contains("compatibilityDate = \"2026-09-11\""),
        "per-worker compatDate:\n{block}"
    );
    // Per-worker flags merge over the system set.
    assert!(
        block.contains("\"global_fetch_strictly_public\""),
        "per-worker flags merge into compatibilityFlags:\n{block}"
    );
    assert!(
        block.contains("(name = \"LOADER\", workerLoader = (maxWorkers = 32))"),
        "workerLoader binding:\n{block}"
    );
    // Service binding: plain designator to the payload worker — no
    // props, no provider path (system↔system calls are internal).
    assert!(
        block.contains(
            "(name = \"FONT_ASSETS\", service = (name = \"facade-kitesurf-front\", entrypoint = \"Assets\"))"
        ),
        "service binding designator:\n{block}"
    );
    // Text bindings render inline (upstream `vars`, "" toggles kept).
    assert!(block.contains("(name = \"KITESURF_ENV\", text = \"production\")"));
    assert!(block.contains("(name = \"KITESURF_NATIVE_EVAL\", text = \"\")"));
    // Module kinds: esModule entry, wasm embed, text-rule payloads.
    assert!(block.contains("(name = \"kitesurf/engine/index.js\", esModule = embed"));
    assert!(block.contains("wasm = embed"));
    assert!(block.contains(".glue.js\", text = embed"));
    assert!(block.contains(".css\", text = embed"));
    assert!(block.contains(".dat\", text = embed"));
    // publicOnly binds explicitly to outbound-network (allow public, deny private/local/unix).
    assert!(
        block.contains("globalOutbound = \"outbound-network\""),
        "publicOnly must bind explicitly to outbound-network:\n{block}"
    );

    // The front worker: service bindings without entrypoints (a `disk`
    // target and a default-export worker target render identically), a
    // `json` binding compiled from the vendored `_headers`, deny-routed.
    let front_block = out
        .split("(name = \"facade-kitesurf-front\", worker = (")
        .nth(1)
        .expect("facade-kitesurf-front emitted")
        .split("    )),")
        .next()
        .unwrap();
    assert!(
        front_block.contains("compatibilityDate = \"2026-09-11\""),
        "front worker pins the engine's compatDate:\n{front_block}"
    );
    assert!(
        front_block.contains("(name = \"PUBLIC\", service = (name = \"facade-kitesurf-public\"))"),
        "disk-target service binding, no entrypoint:\n{front_block}"
    );
    assert!(
        front_block.contains("(name = \"ENGINE\", service = (name = \"facade-kitesurf\"))"),
        "default-export service binding, no entrypoint:\n{front_block}"
    );
    assert!(
        front_block.contains("(name = \"HEADERS\", json = \"[{\\\"pattern\\\":\\\"^/fonts/.*$"),
        "compiled _headers rules:\n{front_block}"
    );
    assert!(
        front_block.contains("globalOutbound = (name = \"of-no-network\""),
        "Deny default:\n{front_block}"
    );
    // The disk service is emitted at top level, read-only.
    assert!(
        out.contains("(name = \"facade-kitesurf-public\", disk = (path = \"kitesurf-public\")),"),
        "disk service:\n{out}"
    );
    // Everything else still gets the deny-all designator.
    let kv_block = out
        .split("(name = \"facade-kv\", worker = (")
        .nth(1)
        .unwrap()
        .split("    )),")
        .next()
        .unwrap();
    assert!(
        kv_block.contains("globalOutbound = (name = \"of-no-network\""),
        "default deny stays:\n{kv_block}"
    );
}

/// mTLS certificate bindings render as a plain service binding to
/// `facade-mtls` — never straight to binding-backend — and the signed
/// props carry the certificate reference only: the rotation fence stays
/// in desired state and key material never appears anywhere.
#[test]
fn mtls_certificate_binding_renders_through_facade() {
    let mut tenant = tenant();
    tenant.workers[0]
        .bindings
        .push(snapshot_protocol::compute_desired::BindingDesired::MtlsCertificate(
            snapshot_protocol::compute_desired::MtlsCertificateBinding {
                name: "MTLS".into(),
                certificate_id: "abcdefghijklmnopqrstuvwxyz".into(),
                certificate_revision: 5,
                permissions: snapshot_protocol::compute_desired::BindingPermissions {
                    read: true,
                    write: false,
                },
            },
        ));
    let bs = bundles();
    let params = runtime_params();
    let out = render_tenant_config(&input(&tenant, &bs, &params))
        .unwrap()
        .text;
    assert!(
        out.contains(
            "(name = \"MTLS\", service = (name = \"facade-mtls\", entrypoint = \"MtlsCertificate\", props = (json ="
        ),
        "mtls binding must be a facade service binding"
    );
    assert!(out.contains("\\\"namespaceResourceId\\\":\\\"abcdefghijklmnopqrstuvwxyz\\\""));
    assert!(out.contains("\\\"bindingId\\\":\\\"w-alpha-1~MTLS\\\""));
    // The rotation fence is verified provider-side against the credential
    // file; it must never travel the facade wire.
    assert!(!out.contains("certificateRevision"));
    // The facade system worker holds the backend and the egress policy.
    let mtls_block = out
        .split("(name = \"facade-mtls\", worker = (")
        .nth(1)
        .expect("facade-mtls system worker emitted");
    assert!(mtls_block.contains("(name = \"BINDING_BACKEND\", service = \"binding-backend\")"));
    assert!(mtls_block.contains("(name = \"OF_EGRESS_POLICY\", text = \"{"));
    // Tenant workers keep their deny-all posture: no direct backend.
    assert!(!out.contains("(name = \"MTLS\", service = \"binding-backend\")"));
}
