//! `docs/api/openapi.yaml` describes exactly the routes the public router serves: every route in the
//! router is in the spec and every operation in the spec is a route in the router.

use std::collections::BTreeSet;

use serde_yaml_ng::Value;

const SPEC: &str = include_str!("../../../docs/api/openapi.yaml");
const METHODS: [&str; 8] = ["get", "put", "post", "delete", "patch", "head", "options", "trace"];

fn spec_routes() -> BTreeSet<(String, String)> {
    let doc: Value = serde_yaml_ng::from_str(SPEC).expect("openapi.yaml is valid YAML");
    let version = doc["openapi"].as_str().expect("openapi version");
    assert!(version.starts_with("3.1"), "OpenAPI 3.1 expected, got {version}");
    let paths = doc["paths"].as_mapping().expect("paths mapping");
    let mut out = BTreeSet::new();
    for (path, item) in paths {
        let path = path.as_str().expect("path key").to_string();
        let item = item.as_mapping().expect("path item");
        for (k, op) in item {
            let k = k.as_str().expect("key");
            if METHODS.contains(&k) {
                assert!(op["responses"].as_mapping().is_some_and(|m| !m.is_empty()), "{k} {path} has no responses");
                assert!(op["operationId"].as_str().is_some(), "{k} {path} has no operationId");
                out.insert((k.to_uppercase(), path.clone()));
            }
        }
    }
    out
}

#[test]
fn router_and_spec_list_the_same_routes() {
    let router: BTreeSet<(String, String)> =
        qstate_node::api::route_list().into_iter().map(|(m, p)| (m.to_string(), p.to_string())).collect();
    assert_eq!(router.len(), qstate_node::api::route_list().len(), "a route is registered twice");
    let spec = spec_routes();
    let missing_in_spec: Vec<_> = router.difference(&spec).collect();
    let missing_in_router: Vec<_> = spec.difference(&router).collect();
    assert!(missing_in_spec.is_empty(), "routes served but not documented: {missing_in_spec:?}");
    assert!(missing_in_router.is_empty(), "routes documented but not served: {missing_in_router:?}");
}

#[test]
fn served_spec_is_the_file() {
    assert_eq!(qstate_node::api::OPENAPI_YAML, SPEC);
}

#[test]
fn operation_ids_are_unique_and_refs_resolve() {
    let doc: Value = serde_yaml_ng::from_str(SPEC).unwrap();
    let mut ids = BTreeSet::new();
    for (_, item) in doc["paths"].as_mapping().unwrap() {
        for (k, op) in item.as_mapping().unwrap() {
            if METHODS.contains(&k.as_str().unwrap()) {
                assert!(ids.insert(op["operationId"].as_str().unwrap().to_string()), "duplicate operationId");
            }
        }
    }
    // Every local $ref points at an existing component.
    let mut refs = Vec::new();
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Mapping(m) => {
                for (k, x) in m {
                    if k.as_str() == Some("$ref") {
                        out.push(x.as_str().unwrap().to_string());
                    } else {
                        walk(x, out);
                    }
                }
            }
            Value::Sequence(s) => s.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(&doc, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let parts: Vec<&str> = r.trim_start_matches("#/").split('/').collect();
        let mut cur = &doc;
        for p in &parts {
            cur = &cur[*p];
        }
        assert!(!cur.is_null(), "unresolved $ref {r}");
    }
}
