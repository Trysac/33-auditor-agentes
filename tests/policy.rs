//! S2 T1-T2 (P1, P2, P5, P12): policy parser errors, ids, limits and request parsing.

use agent_auditor::policy::{self, Decision, Request};
use serde_json::json;

fn errors(src: &str) -> Vec<policy::PolicyError> {
    match policy::parse(src) {
        Ok(_) => panic!("expected a parse error for:\n{src}"),
        Err(e) => e,
    }
}

fn first_message(src: &str) -> String {
    errors(src)[0].message.to_lowercase()
}

#[test]
fn valid_policies_parse_and_count() {
    let set = policy::parse(
        "permit (principal, action, resource);\n\
         forbid (principal == User::\"a\", action in [Action::\"x\", Action::\"y\"], resource in Folder::\"f\")\n\
         when { context.n >= 2 && resource has path }\n\
         unless { resource.path like \"/tmp/*\" };",
    )
    .expect("parses");
    assert_eq!(set.len(), 2);
}

#[test]
fn missing_semicolon_is_an_error() {
    let e = errors("permit (principal, action, resource)");
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].line, 1);
}

#[test]
fn error_position_is_line_and_column() {
    let e = errors("permit (principal, action, resource)\nwhen { context.x == };");
    assert_eq!((e[0].line, e[0].col), (2, 21), "{:?}", e[0]);
}

#[test]
fn unsupported_features_are_named() {
    let base = |cond: &str| format!("permit (principal, action, resource) when {{ {cond} }};");
    assert!(first_message("permit (principal is User, action, resource);").contains("`is`"));
    assert!(
        first_message("permit (principal == ?principal, action, resource);").contains("template")
    );
    assert!(first_message(&base("ip(\"1.2.3.4\") == context.ip")).contains("extension"));
    assert!(first_message(&base("context.r == { \"a\": 1 }")).contains("record literal"));
    assert!(first_message(&base("context.n + 1 == 2")).contains("arithmetic"));
    assert!(first_message(&base("context.n * 2 == 2")).contains("arithmetic"));
}

#[test]
fn errors_in_separate_policies_are_all_reported() {
    let e = errors(
        "permit (principal action, resource);\n\
         permit (principal, action, resource);\n\
         forbid (principal, action, resource) when { };",
    );
    let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
    assert_eq!(lines, vec![1, 3], "{e:?}");
}

#[test]
fn ids_default_to_position_or_annotation() {
    let set = policy::parse(
        "permit (principal, action, resource);\n\
         @id(\"named\") @advice(\"ignored\")\n\
         forbid (principal, action, resource);\n\
         permit (principal, action, resource);",
    )
    .expect("parses");
    assert_eq!(set.ids(), vec!["policy0", "named", "policy2"]);
}

#[test]
fn duplicate_ids_are_an_error() {
    let msg = first_message(
        "@id(\"x\") permit (principal, action, resource);\n\
         @id(\"x\") forbid (principal, action, resource);",
    );
    assert!(msg.contains("duplicate"), "{msg}");
}

#[test]
fn deep_nesting_is_an_error_not_a_crash() {
    let wrap = |open: &str, inner: &str, close: &str| {
        format!(
            "permit (principal, action, resource) when {{ context.s == {}{inner}{} }};",
            open.repeat(100),
            close.repeat(100)
        )
    };
    assert!(first_message(&wrap("(", "true", ")")).contains("nesting"));
    assert!(first_message(&wrap("[", "1", "]")).contains("nesting"));
    assert!(first_message(&wrap("!", "true", "")).contains("nesting"));
    let ok = format!(
        "permit (principal, action, resource) when {{ {}true{} }};",
        "(".repeat(20),
        ")".repeat(20)
    );
    assert!(policy::parse(&ok).is_ok());
}

#[test]
fn oversized_policy_is_an_error() {
    let big = format!(
        "// {}\npermit (principal, action, resource);",
        "x".repeat(1024 * 1024)
    );
    assert!(first_message(&big).contains("1 mib"));
}

#[test]
fn comments_and_namespaced_entities_parse() {
    let set = policy::parse(
        "// header\npermit (principal == App::Users::\"a\", action, resource); // trailing\n",
    )
    .expect("parses");
    let req = Request::from_json(&json!({
        "principal": {"type": "App::Users", "id": "a"},
        "action": "Action::\"x\"",
        "resource": "R::\"r\""
    }))
    .expect("request parses");
    assert_eq!(set.authorize(&req).decision, Decision::Allow);
}

#[test]
fn request_json_is_validated() {
    let ok = json!({"principal": "U::\"a\"", "action": "Action::\"x\"", "resource": "R::\"r\""});
    assert!(Request::from_json(&ok).is_ok());
    let missing = json!({"action": "Action::\"x\"", "resource": "R::\"r\""});
    assert!(
        Request::from_json(&missing)
            .unwrap_err()
            .contains("principal")
    );
    let bad_uid = json!({"principal": "U", "action": "Action::\"x\"", "resource": "R::\"r\""});
    assert!(Request::from_json(&bad_uid).is_err());
    let bad_context = json!({
        "principal": "U::\"a\"", "action": "Action::\"x\"", "resource": "R::\"r\"", "context": 3
    });
    assert!(Request::from_json(&bad_context).is_err());
    let bad_parent = json!({
        "principal": "U::\"a\"", "action": "Action::\"x\"", "resource": "R::\"r\"",
        "entities": [{"uid": "U::\"a\"", "attrs": {}, "parents": ["nope"]}]
    });
    assert!(Request::from_json(&bad_parent).is_err());
}

#[test]
fn authorization_is_deterministic_and_serializes() {
    let set = policy::parse(
        "@id(\"b\") permit (principal, action, resource);\n\
         @id(\"e\") forbid (principal, action, resource) when { context.x };",
    )
    .expect("parses");
    let req = Request::from_json(&json!({
        "principal": "U::\"a\"", "action": "Action::\"x\"", "resource": "R::\"r\"", "context": {}
    }))
    .unwrap();
    let a = set.authorize(&req);
    assert_eq!(a, set.authorize(&req));
    let v = serde_json::to_value(&a).unwrap();
    assert_eq!(v["decision"], "allow");
    assert_eq!(v["reasons"], json!(["b"]));
    let err = v["errors"][0].as_str().unwrap();
    assert!(err.starts_with("e: "), "{err}");
}
