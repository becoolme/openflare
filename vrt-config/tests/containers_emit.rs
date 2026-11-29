//! M2.2: container-enabled DO rendering — per-tenant agent socket,
//! digest-pinned sidecar, immutable ContainerOptions, and empty
//! platform-owned privileges.

mod common;

use common::*;
use serde_json::json;
use snapshot_protocol::compute_desired::TenantDesired;
use vrt_config::*;

fn bs() -> Vec<VersionBundle> {
    vec![bundle_main(), bundle_aux()]
}

fn digest(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn image(ch: char) -> String {
    format!("registry.example.com/vrt/app@sha256:{}", digest(ch))
}

fn tenant_with_container(policy: &str) -> TenantDesired {
    let mut value = serde_json::to_value(tenant()).unwrap();
    value["workers"][0]["durableObjectClasses"] = json!([{
        "className": "Counter",
        "uniqueKey": digest('a'),
        "enableSql": true
    }]);
    value["workers"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"durableObject","name":"COUNTER","className":"Counter"}));
    value["workers"][0]["containers"] = if policy == "default" {
        json!([{
            "className": "Counter",
            "schedulingPolicy": "default",
            "imageName": image('c')
        }])
    } else {
        json!([{
            "className": "Counter",
            "schedulingPolicy": "durable_object",
            "namedImages": [{"name":"base","image":image('d')}]
        }])
    };
    serde_json::from_value(value).unwrap()
}

fn container_params() -> RuntimeParams {
    let mut params = runtime_params();
    params.container_agent_socket = "/run/vrt-containers/team-alpha.sock".into();
    params.container_egress_interceptor_image = image('e');
    params.container_session_id = session_id_for_tenant("team-alpha");
    params
}

#[test]
fn default_policy_renders_engine_and_container_options() {
    let tenant = tenant_with_container("default");
    let params = container_params();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;

    assert!(out.contains("containerEngine = (localDocker = ("), "{out}");
    assert!(
        out.contains("socketPath = \"unix:/run/vrt-containers/team-alpha.sock\""),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "containerEgressInterceptorImage = \"{}\"",
            image('e')
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "sessionId = \"{}\"",
            session_id_for_tenant("team-alpha")
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!("container = (imageName = \"{}\", ", image('c'))),
        "{out}"
    );
    assert!(
        out.contains("privileges = (capabilities = [], devices = [], securityOpt = [])"),
        "{out}"
    );
    // The non-container worker must not receive an engine.
    let auth = out
        .split("(name = \"worker-w-alpha-2\", worker = (")
        .nth(1)
        .unwrap();
    let auth_block = auth.split("    )),").next().unwrap();
    assert!(!auth_block.contains("containerEngine"), "{auth_block}");
}

#[test]
fn durable_object_policy_renders_named_images_without_default_image() {
    let tenant = tenant_with_container("durable_object");
    let params = container_params();
    let out = render_tenant_config(&input(&tenant, &bs(), &params))
        .unwrap()
        .text;
    assert!(
        out.contains(&format!(
            "images = [(name = \"base\", image = \"{}\")], ",
            image('d')
        )),
        "{out}"
    );
    assert!(!out.contains("imageName ="), "{out}");
    assert!(
        out.contains("privileges = (capabilities = [], devices = [], securityOpt = [])"),
        "{out}"
    );
}

#[test]
fn missing_container_runtime_fails_closed() {
    let tenant = tenant_with_container("default");
    let params = runtime_params();
    assert!(render_tenant_config(&input(&tenant, &bs(), &params)).is_err());
}

#[test]
fn mutable_tag_cross_worker_or_non_sqlite_class_fails_closed() {
    for (image_name, sqlite, suffix) in [
        ("registry.example.com/vrt/app:latest", true, "mutable tag"),
        (image('c').as_str(), false, "non-sqlite"),
    ] {
        let mut value = serde_json::to_value(tenant_with_container("default")).unwrap();
        value["workers"][0]["containers"][0]["imageName"] = json!(image_name);
        value["workers"][0]["durableObjectClasses"][0]["enableSql"] = json!(sqlite);
        let tenant: TenantDesired = serde_json::from_value(value).unwrap();
        let params = container_params();
        assert!(
            render_tenant_config(&input(&tenant, &bs(), &params)).is_err(),
            "{suffix} must fail"
        );
    }

    let mut value = serde_json::to_value(tenant_with_container("default")).unwrap();
    value["workers"][0]["containers"][0]["className"] = json!("Ghost");
    let tenant: TenantDesired = serde_json::from_value(value).unwrap();
    let params = container_params();
    assert!(render_tenant_config(&input(&tenant, &bs(), &params)).is_err());
}

#[test]
fn privileges_are_not_representable_on_the_signed_wire() {
    let mut value = serde_json::to_value(tenant_with_container("default")).unwrap();
    value["workers"][0]["containers"][0]["privileges"] = json!({"capabilities":["SYS_ADMIN"]});
    assert!(serde_json::from_value::<TenantDesired>(value).is_err());
}
