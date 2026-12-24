//! `/readyz` reporting of DO classes a degraded launch left out.

use of_host::supervisor::TenantRuntime;

/// Degraded launch: the left-out DO classes are listed once per tenant
/// under `degradedDo` and mark the pod `degraded`, but are never a
/// tenant failure and never gate readiness (the deploy did land).
#[test]
fn readyz_lists_degraded_do_classes_without_failing_the_tenant() {
    let reg = of_host::supervisor::TenantRegistry::new();
    let t1 = TenantRuntime::new("t1");
    let ep = of_host::endpoint::WorkerEndpoint::Tcp("127.0.0.1:1".parse().unwrap());
    t1.test_install(std::collections::BTreeMap::from([
        ("w1".to_string(), ep.clone()),
        ("w2".to_string(), ep),
    ]));
    t1.set_degraded_do_classes(vec!["ck-bad".to_string()]);
    reg.insert("t1".to_string(), t1);
    let st = of_host::status::new_status();
    {
        let mut inner = st.write().unwrap();
        inner.revision = Some(1);
        inner.assigned = vec![
            ("t1".to_string(), "w1".to_string()),
            ("t1".to_string(), "w2".to_string()),
        ];
    }
    let view = of_host::status::readyz_view(&st, &reg);
    assert!(view.ready, "{view:?}");
    assert!(view.tenant_failures.is_empty(), "{view:?}");
    assert_eq!(view.state, "degraded");
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(
        json["degradedDo"],
        serde_json::json!([{ "tenant": "t1", "classes": ["ck-bad"] }])
    );

    let rt = reg.get("t1").unwrap();
    rt.set_degraded_do_classes(Vec::new());
    let view = of_host::status::readyz_view(&st, &reg);
    assert_eq!(view.state, "running", "{view:?}");
    let json = serde_json::to_value(&view).unwrap();
    assert!(json.get("degradedDo").is_none(), "omitted when empty");
}
