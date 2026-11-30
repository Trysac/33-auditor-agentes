//! T5 (R11): synthetic corpus against hand-written ground truth.
//! Writes `target/corpus-metrics.json`; `make corpus` copies it to `evidence/`.

use agent_auditor::scan;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

type Key = (String, String, usize);

fn files_under(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            files_under(&p, root, out);
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

#[test]
fn corpus_meets_recall_and_false_positive_targets() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus = manifest.join("fixtures/corpus");
    let mut cases: Vec<PathBuf> = fs::read_dir(&corpus)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    cases.sort();
    assert!(cases.len() >= 12, "corpus too small: {}", cases.len());

    let (mut tp, mut fp, mut fn_) = (0usize, 0usize, 0usize);
    let (mut clean_files, mut clean_files_flagged) = (0usize, 0usize);
    let mut mismatches = Vec::new();
    let mut per_case = Vec::new();

    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().into_owned();
        let input = case.join("input");
        let expected: Vec<Value> =
            serde_json::from_str(&fs::read_to_string(case.join("expected.json")).unwrap()).unwrap();
        let want: BTreeSet<Key> = expected
            .iter()
            .map(|e| {
                (
                    e["rule_id"].as_str().unwrap().to_string(),
                    e["file"].as_str().unwrap().to_string(),
                    e["line"].as_u64().unwrap() as usize,
                )
            })
            .collect();
        let report = scan::scan_paths(std::slice::from_ref(&input)).unwrap();
        let got: BTreeSet<Key> = report
            .findings
            .iter()
            .map(|f| (f.rule_id.clone(), f.file.clone(), f.line))
            .collect();

        let case_tp = want.intersection(&got).count();
        let missed: Vec<&Key> = want.difference(&got).collect();
        let extra: Vec<&Key> = got.difference(&want).collect();
        tp += case_tp;
        fn_ += missed.len();
        fp += extra.len();
        for (kind, k) in missed
            .iter()
            .map(|k| ("missed", *k))
            .chain(extra.iter().map(|k| ("unexpected", *k)))
        {
            mismatches.push(
                json!({"case": name, "kind": kind, "rule_id": k.0, "file": k.1, "line": k.2}),
            );
        }

        let mut files = Vec::new();
        files_under(&input, &input, &mut files);
        for f in &files {
            if !want.iter().any(|k| &k.1 == f) {
                clean_files += 1;
                if got.iter().any(|k| &k.1 == f) {
                    clean_files_flagged += 1;
                }
            }
        }
        per_case.push(json!({"case": name, "expected": want.len(), "reported": got.len(), "true_positives": case_tp}));
    }

    let reported = tp + fp;
    let recall = if tp + fn_ == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_) as f64
    };
    let fp_rate = if reported == 0 {
        0.0
    } else {
        fp as f64 / reported as f64
    };
    let clean_fp_rate = if clean_files == 0 {
        0.0
    } else {
        clean_files_flagged as f64 / clean_files as f64
    };
    let round = |x: f64| (x * 10000.0).round() / 10000.0;
    let metrics = json!({
        "cases": cases.len(),
        "expected": tp + fn_,
        "reported": reported,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn_,
        "recall": round(recall),
        "false_positive_rate": round(fp_rate),
        "clean_files": clean_files,
        "clean_files_flagged": clean_files_flagged,
        "clean_file_false_positive_rate": round(clean_fp_rate),
        "targets": {"recall_min": 0.90, "false_positive_rate_max": 0.10},
        "per_case": per_case,
        "mismatches": mismatches,
    });
    let out = manifest.join("target/corpus-metrics.json");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    fs::write(&out, serde_json::to_string_pretty(&metrics).unwrap() + "\n").unwrap();

    assert!(
        recall >= 0.90,
        "recall {recall:.3} < 0.90; mismatches: {mismatches:#?}"
    );
    assert!(
        fp_rate <= 0.10,
        "false-positive rate {fp_rate:.3} > 0.10; mismatches: {mismatches:#?}"
    );
}
