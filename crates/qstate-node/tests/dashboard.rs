//! The dashboard (`web/dashboard/`) is self-contained, talks only to routes the server has, shows
//! the honesty label, never builds HTML from strings, and is served with its Content-Security-Policy.

mod common;

use std::collections::BTreeSet;

use common::start_lab;
use qstate_node::adversary::SIMULATED_LABEL;
use qstate_node::api::{DASHBOARD_CSP, DASHBOARD_CSS, DASHBOARD_HTML, DASHBOARD_JS, route_list};
use qstate_node::coordinator::NOTICE;

/// Every `/api/v1/...` path the script or the page names, with `${...}` template parts kept.
fn api_paths(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find("/api/v1/") {
        let s = &rest[i..];
        let mut path = String::new();
        let mut chars = s.char_indices().peekable();
        while let Some((_, c)) = chars.next() {
            if c == '$' && chars.peek().map(|&(_, d)| d) == Some('{') {
                // A template expression: copy it whole (it may contain quotes or parentheses).
                let mut depth = 0;
                path.push('$');
                for (_, d) in chars.by_ref() {
                    path.push(d);
                    match d {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if matches!(c, '\'' | '"' | '`' | '?' | ')' | '<' | ' ' | '\n' | '\r') {
                break;
            }
            path.push(c);
        }
        out.push(path.trim_end_matches(['.', ',', ':', ';']).to_string());
        rest = &s[1..];
    }
    out
}

/// True if a concrete or templated path matches a route template (`{param}` segments).
fn matches(path: &str, template: &str) -> bool {
    let p: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    let t: Vec<&str> = template.split('/').collect();
    p.len() == t.len() && p.iter().zip(&t).all(|(a, b)| a == b || b.starts_with('{') || a.contains("${"))
}

#[test]
fn every_api_path_the_dashboard_uses_is_a_route() {
    let routes: Vec<&str> = route_list().into_iter().map(|(_, p)| p).collect();
    let mut used: BTreeSet<String> = api_paths(DASHBOARD_JS).into_iter().collect();
    used.extend(api_paths(DASHBOARD_HTML));
    assert!(used.len() >= 15, "found only {used:?}");
    for p in &used {
        assert!(routes.iter().any(|t| matches(p, t)), "the dashboard uses {p}, which is not a route");
    }
    // And the page loads exactly its two assets, which are routes.
    for asset in ["/dashboard/app.js", "/dashboard/style.css"] {
        assert!(DASHBOARD_HTML.contains(&format!("\"{asset}\"")), "{asset} not referenced");
        assert!(routes.contains(&asset), "{asset} is not served");
    }
}

#[test]
fn assets_are_self_contained_and_csp_compatible() {
    // No external origins: the only absolute URL anywhere is the SVG namespace identifier.
    for (name, src) in [("index.html", DASHBOARD_HTML), ("app.js", DASHBOARD_JS), ("style.css", DASHBOARD_CSS)] {
        let mut rest = src;
        while let Some(i) = rest.find("http") {
            let s = &rest[i..];
            if s.starts_with("http://") || s.starts_with("https://") {
                assert!(s.starts_with("http://www.w3.org/2000/svg"), "{name}: external URL {}", &s[..s.len().min(60)]);
            }
            rest = &s[4..];
        }
        assert!(!src.contains("@import"), "{name}: @import");
    }
    // The CSP forbids inline script and inline style attributes: the page has neither.
    let html = DASHBOARD_HTML.to_ascii_lowercase();
    let scripts: Vec<&str> =
        html.match_indices("<script").map(|(i, _)| &html[i..i + html[i..].find('>').unwrap()]).collect();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    assert!(scripts[0].contains("src=\"/dashboard/app.js\""), "{}", scripts[0]);
    assert!(!html.contains("<style"), "inline <style> element");
    assert!(!html.contains(" style="), "inline style attribute");
    for attr in [" onclick=", " onload=", " onerror=", " onchange=", " onsubmit=", "javascript:"] {
        assert!(!html.contains(attr), "inline handler {attr}");
    }
    // Server strings go into the DOM as text, never parsed as HTML, and nothing is evaluated.
    for bad in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setAttribute('style'",
    ] {
        assert!(!DASHBOARD_JS.contains(bad), "app.js uses {bad}");
    }
    assert!(DASHBOARD_CSP.contains("script-src 'self'") && DASHBOARD_CSP.contains("connect-src 'self'"));
    assert!(!DASHBOARD_CSP.contains("unsafe-inline") && !DASHBOARD_CSP.contains("unsafe-eval"));
    assert!(!DASHBOARD_CSP.contains("  ") && DASHBOARD_CSP.split("; ").count() == 8, "{DASHBOARD_CSP}");
}

#[test]
fn honesty_label_and_notice_are_on_the_page() {
    assert!(DASHBOARD_HTML.contains(SIMULATED_LABEL), "index.html lacks the simulated-attack label");
    assert!(DASHBOARD_JS.contains(SIMULATED_LABEL), "app.js lacks the simulated-attack label");
    assert!(DASHBOARD_HTML.contains(NOTICE), "index.html lacks the research-software notice");
    // Both adversary panels (live adversary and simulation) carry the label in static markup, so
    // it is visible before any data arrives and cannot be scrolled out of a collapsed section.
    assert!(DASHBOARD_HTML.matches("class=\"honesty\"").count() >= 3);
    // The benchmark panel shows simulator results (the tradeoff section's signing and custody
    // columns): its static markup carries the label, and so does the rendered tradeoff table.
    let bench = &DASHBOARD_HTML[DASHBOARD_HTML.find("id=\"bench-panel\"").expect("bench panel")..];
    let bench = &bench[..bench.find("</section>").expect("bench panel end")];
    assert!(bench.contains("class=\"honesty\"") && bench.contains(SIMULATED_LABEL.split(" (").next().unwrap()));
    let tradeoff = DASHBOARD_JS.find("table(R, 'tradeoff')").expect("tradeoff table");
    let line_end = DASHBOARD_JS[tradeoff..].find(char::from(10)).map_or(DASHBOARD_JS.len(), |i| tradeoff + i);
    let render = &DASHBOARD_JS[tradeoff..(line_end + 200).min(DASHBOARD_JS.len())];
    assert!(
        render.contains("class: 'honesty'") && render.contains("LABEL"),
        "tradeoff table rendered without the label"
    );
    // Nothing claims more than the FIPS assumptions.
    for claim in
        ["quantum-proof", "quantum proof", "quantum-safe", "unbreakable", "production-ready", "certified secure"]
    {
        assert!(!DASHBOARD_HTML.to_ascii_lowercase().contains(claim), "index.html claims {claim:?}");
        assert!(!DASHBOARD_JS.to_ascii_lowercase().contains(claim), "app.js claims {claim:?}");
    }
}

#[test]
fn dashboard_listens_for_every_event_type() {
    let spec: serde_yaml_ng::Value = serde_yaml_ng::from_str(qstate_node::api::OPENAPI_YAML).unwrap();
    let enum_types: BTreeSet<String> = spec["components"]["schemas"]["Event"]["properties"]["type"]["enum"]
        .as_sequence()
        .expect("Event.type enum")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let start = DASHBOARD_JS.find("const EVENT_TYPES = [").expect("EVENT_TYPES");
    let end = start + DASHBOARD_JS[start..].find("];").unwrap();
    let js_types: BTreeSet<String> =
        DASHBOARD_JS[start..end].split('\'').skip(1).step_by(2).map(str::to_string).collect();
    assert_eq!(js_types, enum_types, "app.js EVENT_TYPES and the OpenAPI Event.type enum differ");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_is_served_with_its_headers() {
    let lab = start_lab(3, 2, "mldsa44", 0, 0).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    for (path, ctype, body) in [
        ("/", "text/html", DASHBOARD_HTML),
        ("/dashboard/app.js", "text/javascript", DASHBOARD_JS),
        ("/dashboard/style.css", "text/css", DASHBOARD_CSS),
    ] {
        let r = http.get(format!("{}{path}", lab.public_url())).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        let h = r.headers().clone();
        let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        assert!(get("content-type").starts_with(ctype), "{path}: {}", get("content-type"));
        assert_eq!(get("content-security-policy"), DASHBOARD_CSP, "{path}");
        assert_eq!(get("x-content-type-options"), "nosniff", "{path}");
        assert_eq!(get("cache-control"), "no-cache", "{path}");
        assert_eq!(r.text().await.unwrap(), body, "{path}");
    }
    lab.shutdown().await;
}
