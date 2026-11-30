//! S5 T1 (G1-G4, G6): badge message, colors, SVG, endpoint JSON, escaping, attack report input.

use agent_auditor::badge::{self, Badge};

const GOLDEN_SVG: &str = include_str!("golden/badge-92-a.svg");

#[test]
fn message_is_score_space_grade() {
    assert_eq!(Badge::new("agent audit", 92, 'A').message(), "92 A");
    assert_eq!(Badge::new("x", 0, 'F').message(), "0 F");
}

#[test]
fn colors_per_grade() {
    assert_eq!(badge::color('A'), "#4c1");
    assert_eq!(badge::color('B'), "#97ca00");
    assert_eq!(badge::color('C'), "#dfb317");
    assert_eq!(badge::color('D'), "#fe7d37");
    assert_eq!(badge::color('F'), "#e05d44");
    assert_eq!(badge::color('Z'), "#9f9f9f");
}

#[test]
fn svg_matches_golden() {
    let svg = Badge::new(badge::DEFAULT_LABEL, 92, 'A').to_svg();
    assert_eq!(svg, GOLDEN_SVG.replace("\r\n", "\n"));
}

#[test]
fn svg_is_accessible_and_uses_grade_color() {
    let svg = Badge::new("trust", 55, 'D').to_svg();
    assert!(svg.contains(r#"role="img""#), "{svg}");
    assert!(svg.contains(r#"aria-label="trust: 55 D""#), "{svg}");
    assert!(svg.contains("<title>trust: 55 D</title>"), "{svg}");
    assert!(svg.contains(r##"fill="#555""##), "{svg}");
    assert!(svg.contains(r##"fill="#fe7d37""##), "{svg}");
}

#[test]
fn svg_width_grows_with_label_length() {
    let short = Badge::new("ab", 92, 'A').to_svg();
    let long = Badge::new("abcdefgh", 92, 'A').to_svg();
    // 7 px per character plus 10 px padding per part: (2*7+10) + (4*7+10) = 62.
    assert!(
        short.contains(r#"width="62" height="20" role="img""#),
        "{short}"
    );
    // (8*7+10) + 38 = 104.
    assert!(
        long.contains(r#"width="104" height="20" role="img""#),
        "{long}"
    );
}

#[test]
fn svg_escapes_label() {
    let svg = Badge::new(r#"a&b<c>"d'"#, 92, 'A').to_svg();
    assert!(svg.contains("a&amp;b&lt;c&gt;&quot;d&apos;"), "{svg}");
    assert!(!svg.contains("a&b"), "{svg}");
    assert!(!svg.contains("<c>"), "{svg}");
}

#[test]
fn svg_is_deterministic() {
    let a = Badge::new("agent audit", 75, 'B').to_svg();
    let b = Badge::new("agent audit", 75, 'B').to_svg();
    assert_eq!(a, b);
}

#[test]
fn endpoint_json_is_shields_schema() {
    let j = Badge::new("agent audit", 92, 'A').to_endpoint_json();
    assert_eq!(
        j,
        "{\"schemaVersion\":1,\"label\":\"agent audit\",\"message\":\"92 A\",\"color\":\"4c1\"}\n"
    );
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["schemaVersion"], 1);
}

#[test]
fn endpoint_json_escapes_quotes() {
    let j = Badge::new("say \"hi\"", 10, 'F').to_endpoint_json();
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["label"], "say \"hi\"");
    assert_eq!(v["color"], "e05d44");
}

fn report(score: &str, grade: &str) -> String {
    format!(
        r#"{{"schema":"agent-auditor.attack.v1","tool_version":"0.4.0","score":{score},"grade":"{grade}","passed":true,"findings":[]}}"#
    )
}

#[test]
fn from_attack_json_recomputes_grade() {
    let b = badge::from_attack_json(&report("92", "F")).unwrap();
    assert_eq!(b.score, 92);
    assert_eq!(b.grade, 'A');
    assert_eq!(b.label, badge::DEFAULT_LABEL);
    let b = badge::from_attack_json(&report("40", "A")).unwrap();
    assert_eq!(b.grade, 'D');
}

#[test]
fn from_attack_json_rejects_bad_input() {
    assert!(badge::from_attack_json("not json").is_err());
    assert!(badge::from_attack_json(&report("101", "A")).is_err());
    assert!(badge::from_attack_json(&report("-1", "A")).is_err());
    assert!(badge::from_attack_json(&report("9.5", "A")).is_err());
    assert!(badge::from_attack_json(&report("\"92\"", "A")).is_err());
    assert!(badge::from_attack_json(r#"{"schema":"agent-auditor.attack.v1"}"#).is_err());
    let wrong = report("92", "A").replace("attack.v1", "sandbox.v1");
    assert!(badge::from_attack_json(&wrong).is_err());
}
