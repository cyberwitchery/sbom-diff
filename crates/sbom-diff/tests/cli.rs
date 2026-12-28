#![cfg(feature = "cli")]

use serde_json::json;
use std::path::PathBuf;
use std::process::Command;

fn sbom_diff() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sbom-diff"))
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn fail_on_added_components_exits_3() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on added-components"),
        "stderr should mention the violated condition"
    );
}

#[test]
fn fail_on_removed_components_exits_3() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("removed-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--fail-on removed-components"));
}

#[test]
fn fail_on_changed_components_exits_3() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("changed-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--fail-on changed-components"));
}

#[test]
fn fail_on_deps_exits_3() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("deps")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--fail-on deps"));
}

#[test]
fn fail_on_deps_kind_changed_reports_error() {
    let out = sbom_diff()
        .arg(fixture("kind-change-old.spdx.json"))
        .arg(fixture("kind-change-new.spdx.json"))
        .arg("--fail-on")
        .arg("deps")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("changed kind"),
        "stderr should mention a kind change, got: {}",
        stderr
    );
    assert!(
        stderr.contains("dev -> runtime"),
        "stderr should report old and new kind, got: {}",
        stderr
    );
}

#[test]
fn fail_on_missing_hashes_exits_3() {
    let out = sbom_diff()
        .arg(fixture("missing-hashes-old.json"))
        .arg(fixture("missing-hashes-new.json"))
        .arg("--fail-on")
        .arg("missing-hashes")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--fail-on missing-hashes"));
}

#[test]
fn fail_on_no_violation_exits_0() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-old.json"))
        .arg("--fail-on")
        .arg("added-components")
        .arg("--fail-on")
        .arg("removed-components")
        .arg("--fail-on")
        .arg("changed-components")
        .arg("--fail-on")
        .arg("deps")
        .arg("--fail-on")
        .arg("license-changed")
        .arg("--fail-on")
        .arg("hash-algorithm-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_multiple_conditions_all_checked() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("added-components")
        .arg("--fail-on")
        .arg("removed-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on added-components"),
        "should report added-components violation"
    );
    assert!(
        stderr.contains("--fail-on removed-components"),
        "should report removed-components violation"
    );
}

#[test]
fn gate_messages_name_purl_less_components_as_the_report_does() {
    let gates = ["purl-less-gates-old.json", "purl-less-gates-new.json"];
    let empty_name = ["purl-less-gates-empty-name.json"; 2];
    let scoped_cycle = ["gates-scoped-purl-cycle.json"; 2];
    let cases: [([&str; 2], [&str; 2], &[&str]); 9] = [
        (
            gates,
            ["--fail-on", "added-components"],
            &[
                "error: added component busybox@1.37.0 (h:18e91983ca49) (--fail-on added-components)",
                "error: added component busybox@1.37.0 (h:362aab88d0f5) (--fail-on added-components)",
                "error: added component musl@1.2.6 (--fail-on added-components)",
            ],
        ),
        (
            gates,
            ["--fail-on", "removed-components"],
            &["error: removed component zlib@1.3.1 (--fail-on removed-components)"],
        ),
        (
            gates,
            ["--fail-on", "changed-components"],
            &["error: changed component alpine@3.24.3 (--fail-on changed-components)"],
        ),
        (
            gates,
            ["--fail-on", "deps"],
            &[
                "error: added dependency edge alpine@3.24.3 -> musl@1.2.6 (--fail-on deps)",
                "error: removed dependency edge alpine@3.24.3 -> zlib@1.3.1 (--fail-on deps)",
                "error: added dependency edge musl@1.2.6 -> alpine@3.24.3 (--fail-on deps)",
            ],
        ),
        (
            gates,
            ["--fail-on", "cyclic-dependency"],
            &["error: dependency cycle detected: alpine@3.24.3 -> musl@1.2.6 -> alpine@3.24.3 (--fail-on cyclic-dependency)"],
        ),
        (
            gates,
            ["--allow-license", "MIT"],
            &[
                "error: component app has no license information (--allow-license requires it)",
                "error: component alpine@3.24.3 has no license information (--allow-license requires it)",
                "error: license GPL-2.0-only is not allowed (component busybox@1.37.0 (h:362aab88d0f5))",
                "error: license GPL-2.0-only is not allowed (component busybox@1.37.0 (h:18e91983ca49))",
            ],
        ),
        (
            gates,
            ["--deny-license", "GPL-2.0-only"],
            &[
                "error: license GPL-2.0-only is denied (component busybox@1.37.0 (h:362aab88d0f5))",
                "error: license GPL-2.0-only is denied (component busybox@1.37.0 (h:18e91983ca49))",
            ],
        ),
        (
            empty_name,
            ["--allow-license", "MIT"],
            &["error: component h:446cb7cf9a59575e4638df39ac540b19eb35c1cac0be080ce4bad643db1b01e2 has no license information (--allow-license requires it)"],
        ),
        (
            scoped_cycle,
            ["--fail-on", "cyclic-dependency"],
            &["error: dependency cycle detected: pkg:npm/%40scope/a@1.0.0 -> pkg:npm/%40scope/b@1.0.0 -> pkg:npm/%40scope/a@1.0.0 (--fail-on cyclic-dependency)"],
        ),
    ];

    for ([old, new], gate, expected) in cases {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .args(gate)
            .arg("--quiet")
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.lines().collect::<Vec<_>>(), expected, "{gate:?}");
    }
}

#[test]
fn fail_on_license_changed_exits_3() {
    let out = sbom_diff()
        .arg(fixture("license-changed-old.json"))
        .arg(fixture("license-changed-new.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on license-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("license changed on component"),
        "stderr should report the changed component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("introduces license(s)"),
        "stderr should report the added component's licenses, got: {}",
        stderr
    );
}

#[test]
fn fail_on_license_changed_no_change_exits_0() {
    // same file as both old and new — no license changes
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn deny_license_match_exits_2() {
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--deny-license")
        .arg("MIT")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("license MIT is denied"));
}

#[test]
fn deny_license_case_insensitive() {
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--deny-license")
        .arg("mit")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn deny_license_no_match_exits_0() {
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--deny-license")
        .arg("GPL-3.0-only")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn allow_license_violation_exits_2() {
    // only allow Apache-2.0 — the MIT component should trigger a violation.
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--allow-license")
        .arg("Apache-2.0")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not allowed"));
}

#[test]
fn allow_license_all_match_exits_0() {
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--allow-license")
        .arg("MIT")
        .arg("--allow-license")
        .arg("Apache-2.0")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn deny_license_catches_licenseref_in_mixed_expression() {
    let out = sbom_diff()
        .arg(fixture("cli-license-ref.json"))
        .arg(fixture("cli-license-ref.json"))
        .arg("--deny-license")
        .arg("LicenseRef-proprietary")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LicenseRef-proprietary"));
}

#[test]
fn deny_license_catches_spdx_id_in_mixed_expression() {
    let out = sbom_diff()
        .arg(fixture("cli-license-ref.json"))
        .arg(fixture("cli-license-ref.json"))
        .arg("--deny-license")
        .arg("Apache-2.0")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Apache-2.0"));
}

#[test]
fn allow_license_requires_licenseref_in_mixed_expression() {
    // allow only MIT and Apache-2.0 — LicenseRef-proprietary should trigger a violation.
    let out = sbom_diff()
        .arg(fixture("cli-license-ref.json"))
        .arg(fixture("cli-license-ref.json"))
        .arg("--allow-license")
        .arg("MIT")
        .arg("--allow-license")
        .arg("Apache-2.0")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("LicenseRef-proprietary"));
}

#[test]
fn license_violation_takes_precedence_over_fail_on() {
    let fail_on_only = sbom_diff()
        .arg(fixture("dual-violation-old.json"))
        .arg(fixture("dual-violation-new.json"))
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    assert_eq!(
        fail_on_only.status.code(),
        Some(3),
        "fixture pair must trigger a fail-on violation on its own"
    );

    let both = sbom_diff()
        .arg(fixture("dual-violation-old.json"))
        .arg(fixture("dual-violation-new.json"))
        .arg("--deny-license")
        .arg("GPL-3.0-only")
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&both.stderr);
    assert!(
        stderr.contains("license GPL-3.0-only is denied"),
        "license violation should be reported, got: {}",
        stderr
    );
    assert!(
        stderr.contains("--fail-on added-components"),
        "fail-on violation should be reported too, got: {}",
        stderr
    );
    assert_eq!(both.status.code(), Some(2));
}

#[test]
fn usage_errors_exit_1() {
    let (old, new) = (fixture("golden-old.json"), fixture("golden-new.json"));
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
    for (args, named) in [
        (
            vec![old, new, "--fail-on", "added-component"],
            "'added-component'",
        ),
        (vec![old, new, "--no-such-flag"], "'--no-such-flag'"),
        (vec![old], "<NEW>"),
    ] {
        let out = sbom_diff()
            .args(&args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.starts_with("error: ") && stderr.contains(named),
            "{args:?}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn help_and_version_exit_0() {
    for (flag, expected) in [
        ("--help", "Usage: sbom-diff [OPTIONS] <OLD> <NEW>"),
        (
            "--version",
            concat!("sbom-diff ", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        let out = sbom_diff().arg(flag).env("NO_COLOR", "1").output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(expected),
            "{flag}"
        );
        assert!(out.stderr.is_empty(), "{flag}");
    }
}

#[test]
fn sarif_reports_each_violation_the_run_prints() {
    for (old, new, args, rule, code) in [
        (
            "cli-license.json",
            "cli-license.json",
            ["--deny-license", "MIT"],
            "license-policy",
            2,
        ),
        (
            "purl-less-gates-empty-name.json",
            "purl-less-gates-empty-name.json",
            ["--allow-license", "MIT"],
            "license-policy",
            2,
        ),
        (
            "golden-old.json",
            "golden-new.json",
            ["--fail-on", "added-components"],
            "fail-on",
            3,
        ),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .args(args)
            .args(["--output", "sarif"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let errors: Vec<&str> = stderr
            .lines()
            .filter_map(|l| l.strip_prefix("error: "))
            .collect();
        let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let messages: Vec<&str> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["ruleId"] == rule && r["level"] == "error")
            .map(|r| r["message"]["text"].as_str().unwrap())
            .collect();
        assert!(!errors.is_empty(), "{args:?}");
        assert_eq!(messages, errors, "{args:?}");
    }
}

#[test]
fn quiet_suppresses_stdout() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--quiet")
        .output()
        .unwrap();

    assert!(
        out.stdout.is_empty(),
        "stdout should be empty with --quiet, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn quiet_still_emits_stderr_on_violation() {
    let out = sbom_diff()
        .arg(fixture("cli-license.json"))
        .arg(fixture("cli-license.json"))
        .arg("--quiet")
        .arg("--deny-license")
        .arg("MIT")
        .output()
        .unwrap();

    assert!(out.stdout.is_empty(), "stdout should be empty with --quiet");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("license MIT is denied"),
        "stderr should still contain error messages"
    );
}

#[test]
fn quiet_preserves_fail_on_exit_code() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--quiet")
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    assert!(out.stdout.is_empty());
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn auto_detects_each_input_format() {
    for (old, new, added, removed, changed) in [
        ("golden-old.spdx.json", "golden-new.spdx.json", 1, 1, 2),
        ("golden-old.cdx.xml", "golden-new.cdx.xml", 1, 1, 2),
        ("golden-old.spdx", "golden-new.spdx", 1, 1, 2),
        ("old.spdx.xml", "new.spdx.xml", 0, 0, 1),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .arg("--summary")
            .arg("--output")
            .arg("json")
            .output()
            .unwrap();

        assert_eq!(out.status.code(), Some(0), "{old}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let v: serde_json::Value =
            serde_json::from_str(&stdout).expect("output should be valid JSON");
        assert_eq!(v["added"], added, "{old}");
        assert_eq!(v["removed"], removed, "{old}");
        assert_eq!(v["changed"], changed, "{old}");
    }
}

#[test]
fn explicit_spdx_xml_format_matches_auto() {
    let run = |format: Option<&str>| {
        let mut cmd = sbom_diff();
        cmd.arg(fixture("old.spdx.xml"))
            .arg(fixture("new.spdx.xml"));
        if let Some(f) = format {
            cmd.arg("--format").arg(f);
        }
        let out = cmd.arg("--output").arg("json").output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    assert_eq!(run(Some("spdx-xml")), run(None));
}

#[test]
fn trivy_image_spdx_json_loads() {
    let out = sbom_diff()
        .arg(fixture("trivy-image.spdx.json"))
        .arg(fixture("trivy-image.spdx.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
    assert_eq!(v["changed"], 0);
}

#[test]
fn spdx_xml_diffs_identically_to_spdx_json() {
    let run = |old: &str, new: &str| {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .arg("--output")
            .arg("json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    assert_eq!(
        run("old.spdx.xml", "new.spdx.xml"),
        run("old.spdx.json", "new.spdx.json")
    );
}

#[test]
fn spdx_xml_errors_name_the_detected_format() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-spdx-xml");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("broken.spdx.xml");
    std::fs::write(&path, b"<Document><spdxVersion>SPDX-2.3</Document>").unwrap();

    let out = sbom_diff()
        .arg(&path)
        .arg(fixture("new.spdx.xml"))
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("SPDX XML"), "got {stderr}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn explicit_format_overrides_auto() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--format")
        .arg("cyclonedx")
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");
    for (key, expected) in [
        ("added", 1),
        ("removed", 1),
        ("changed", 2),
        ("unchanged", 2),
        ("edge_changes", 1),
    ] {
        assert_eq!(v[key], expected, "{key}");
    }
}

#[test]
fn wrong_explicit_format_fails() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--format")
        .arg("spdx")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to load old sbom"), "got {stderr}");
    assert!(stderr.contains("spdx error"), "got {stderr}");
}

#[test]
fn summary_text_is_compact() {
    let full = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .output()
        .unwrap();

    let summary = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .output()
        .unwrap();

    assert_eq!(summary.status.code(), Some(0));
    let full_out = String::from_utf8_lossy(&full.stdout);
    let summary_out = String::from_utf8_lossy(&summary.stdout);

    assert!(
        summary_out.len() < full_out.len(),
        "summary ({} bytes) should be shorter than full output ({} bytes)",
        summary_out.len(),
        full_out.len()
    );
    assert_eq!(
        summary_out,
        "Old total:        5 components\n\
         New total:        5 components\n\
         Unchanged:        2\n\
         Added:            1\n\
         Removed:          1\n\
         Changed:          2\n\
         Edge changes:     1\n\
         Metadata changed: yes\n"
    );
}

#[test]
fn summary_json_output() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("summary JSON should parse");

    assert_eq!(v["added"], 1);
    assert_eq!(v["removed"], 1);
    assert_eq!(v["changed"], 2);
    assert_eq!(v["unchanged"], 2);
    assert_eq!(v["edge_changes"], 1);
}

#[test]
fn summary_markdown_output() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--output")
        .arg("markdown")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("| Added | 1 |"), "got {stdout}");
    assert!(stdout.contains("| Removed | 1 |"), "got {stdout}");
    assert!(stdout.contains("| Changed | 2 |"), "got {stdout}");
}

#[test]
fn markdown_output_escapes_hostile_sbom_values() {
    let out = sbom_diff()
        .arg(fixture("markdown-hostile-old.json"))
        .arg(fixture("markdown-hostile-new.json"))
        .arg("--output")
        .arg("markdown")
        .arg("--show-warnings")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "- **old:** CycloneDX: dependency bom-ref '\\</details>\\<img src=x>' does not match any component",
        "- **new:** CycloneDX: dependency bom-ref '\\</details>\\<img src=x>  # injected heading' does not match any component",
        "- ``` pkg:npm/pipe@1?q=``a|b`` ```",
        "- **Version**: `1.0` &rarr; ``1.0` | `2.0``",
        "- **Description**: `plain` &rarr; `line one - injected item`",
    ] {
        assert!(stdout.lines().any(|l| l == line), "missing {line:?} in:\n{stdout}");
    }
    let opened = stdout
        .lines()
        .filter(|l| l.starts_with("<details>"))
        .count();
    let closed = stdout.lines().filter(|l| *l == "</details>").count();
    assert_eq!(opened, 3);
    assert_eq!(closed, 3);
}

#[test]
fn summary_with_quiet_produces_no_output() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--quiet")
        .output()
        .unwrap();

    assert!(out.stdout.is_empty());
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_version_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("version-downgrade-old.json"))
        .arg(fixture("version-downgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on version-downgrade"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("version downgrade on component"),
        "stderr should report the downgraded component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("2.0.0 -> 1.5.0"),
        "stderr should show old and new versions, got: {}",
        stderr
    );
}

#[test]
fn fail_on_version_downgrade_deb_revision_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("deb-upgrade-old.json"))
        .arg(fixture("deb-upgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "1.2.3-1ubuntu2 -> 1.2.3-2 and 1.0~rc1 -> 1.0 are upgrades per dpkg, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_version_downgrade_deb_revision_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("deb-upgrade-old.json"))
        .arg(fixture("deb-downgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1.2.3-1ubuntu2 -> 1.2.3-1ubuntu1"),
        "stderr should report the real revision downgrade, got: {stderr}"
    );
}

#[test]
fn fail_on_version_downgrade_rpm_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("rpm-upgrade-old.json"))
        .arg(fixture("rpm-upgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "1.a -> 1.1 is an upgrade per rpm (a downgrade per dpkg), got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_version_downgrade_rpm_release_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("rpm-upgrade-old.json"))
        .arg(fixture("rpm-downgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("4.4.2-2.el7_9 -> 4.4.2-1.el7_9"),
        "stderr should report the release downgrade, got: {stderr}"
    );
}

#[test]
fn fail_on_version_downgrade_maven_qualifier_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("maven-upgrade-old.json"))
        .arg(fixture("maven-upgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "1.0-SNAPSHOT -> 1.0-Final and 1.7.0_80 -> 1.7.0_81 are upgrades per Maven, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_version_downgrade_maven_dotted_qualifier_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("maven-dotted-qualifier-old.json"))
        .arg(fixture("maven-dotted-qualifier-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "1.0.0.CR1 -> 1.0.0-CR2 and 3.1.0.M1 -> 3.1.0.RELEASE are upgrades per Maven, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_version_downgrade_maven_qualifier_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("maven-upgrade-old.json"))
        .arg(fixture("maven-downgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1.0-SNAPSHOT -> 1.0-alpha1"),
        "stderr should report the qualifier downgrade, got: {stderr}"
    );
}

#[test]
fn fail_on_version_downgrade_pypi_pre_release_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("pypi-upgrade-old.json"))
        .arg(fixture("pypi-upgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "1.0.2a -> 1.0.2 and 1.0+0 -> 1.0r are upgrades per PEP 440, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_version_downgrade_pypi_pre_release_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("pypi-upgrade-new.json"))
        .arg(fixture("pypi-upgrade-old.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1.0.2 -> 1.0.2a"),
        "stderr should report the pre-release downgrade, got: {stderr}"
    );
}

#[test]
fn fail_on_version_downgrade_ranks_a_composer_patch_above_its_release() {
    for (old, new, code) in [
        ("composer-patch-old.json", "composer-patch-new.json", 0),
        ("composer-patch-new.json", "composer-patch-old.json", 3),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .arg("--fail-on")
            .arg("version-downgrade")
            .output()
            .unwrap();

        assert_eq!(out.status.code(), Some(code), "{old} -> {new}");
    }
}

#[test]
fn fail_on_version_downgrade_go_stdlib_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("go-stdlib-new.json"))
        .arg(fixture("go-stdlib-old.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn fail_on_version_downgrade_upgrade_exits_0() {
    // golden fixtures only have upgrades (1.0.0 -> 1.1.0)
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_version_downgrade_multi_version_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("multi-version-old.json"))
        .arg(fixture("multi-version-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "9.0.0/10.0.0 -> 9.0.1/10.0.1 upgrades both lines, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Version: 9.0.0 -> 9.0.1"), "got: {stdout}");
    assert!(
        stdout.contains("Version: 10.0.0 -> 10.0.1"),
        "got: {stdout}"
    );
}

#[test]
fn fail_on_version_downgrade_ignores_packages_in_other_namespaces_exits_0() {
    let out = sbom_diff()
        .arg(fixture("namespace-collision-old.json"))
        .arg(fixture("namespace-collision-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "org.jetbrains:annotations and com.google.code.findbugs:annotations are different packages, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("13.0 -> 3.0.1"), "got: {stdout}");
    assert!(
        stdout.contains("Version: 18.2.0 -> 19.0.0"),
        "got: {stdout}"
    );
    assert!(
        stdout.contains("Version: 18.2.79 -> 18.3.12"),
        "got: {stdout}"
    );
}

#[test]
fn gates_compare_one_variant_of_a_package_with_itself() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-variants");
    std::fs::create_dir_all(&dir).unwrap();
    // each purl is the only dependency of its own app
    let sbom = |file: &str, package: &str, specs: &[&str]| {
        let (mut components, mut dependencies) = (Vec::new(), Vec::new());
        for (i, spec) in specs.iter().enumerate() {
            let (app, purl) = (format!("app{i}"), format!("{package}@{spec}"));
            let version = spec.split(['?', '#']).next().unwrap();
            components.push(json!({"type": "application", "bom-ref": app, "name": app}));
            components.push(json!({"type": "library", "bom-ref": purl, "name": package,
                "version": version, "purl": purl}));
            dependencies.push(json!({"ref": app, "dependsOn": [purl]}));
        }
        let document = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components, "dependencies": dependencies});
        let path = dir.join(file);
        std::fs::write(&path, document.to_string()).unwrap();
        path
    };

    let glibc = (
        "pkg:rpm/redhat/glibc",
        &["2.34-100?arch=x86_64", "2.34-83?arch=i686"][..],
        &["2.34-90?arch=x86_64", "2.34-125?arch=i686"][..],
    );
    let azure = (
        "pkg:golang/github.com/Azure/azure-sdk-for-go",
        &["v1.6.0#sdk/azcore", "v1.3.0#sdk/azidentity"][..],
        &[
            "v1.12.0#sdk/azcore",
            "v1.6.0#sdk/azidentity",
            "v0.9.0#sdk/armresourcegraph",
        ][..],
    );
    let azure_leftovers = (
        "pkg:golang/github.com/Azure/azure-sdk-for-go",
        &["v1.0.0#sdk/a", "v2.0.0#sdk/b"][..],
        &["v2.5.0#sdk/a", "v1.5.0#sdk/c"][..],
    );
    let azure_unchanged = (
        "pkg:golang/github.com/Azure/azure-sdk-for-go",
        &["v2.5.0#sdk/a", "v2.0.0#sdk/b"][..],
        &["v2.5.0#sdk/a", "v1.5.0#sdk/c"][..],
    );
    let glibc_leftovers = (
        "pkg:rpm/redhat/glibc",
        &["1.0?arch=x86_64", "2.0?arch=i686"][..],
        &["2.5?arch=x86_64", "1.5?arch=aarch64"][..],
    );
    let conda = (
        "pkg:conda/openssl",
        &["3.0.9?subdir=linux-64", "3.0.2?subdir=osx-arm64"][..],
        &["3.0.5?subdir=linux-64", "3.0.12?subdir=osx-arm64"][..],
    );
    let arch_appears = (
        "pkg:rpm/redhat/y",
        &["2.0"][..],
        &["1.0?arch=x86_64", "1.0?arch=i686"][..],
    );
    let arch_disappears = (
        "pkg:rpm/redhat/y",
        &["2.0?arch=x86_64", "2.0?arch=i686"][..],
        &["1.0"][..],
    );
    let arch_appears_ambiguous = (
        "pkg:rpm/redhat/y",
        &["2.0"][..],
        &["2.5?arch=x86_64", "1.5?arch=i686"][..],
    );
    let arch_disappears_ambiguous = (
        "pkg:rpm/redhat/y",
        &["2.5?arch=x86_64", "1.5?arch=i686"][..],
        &["2.0"][..],
    );
    let maven_classifiers = (
        "pkg:maven/io.netty/netty-tcnative",
        &["2.0.61", "2.0.61?classifier=linux-x86_64"][..],
        &["2.0.62", "2.0.60?classifier=linux-aarch_64"][..],
    );
    let go_root = (
        "pkg:golang/github.com/Azure/azure-sdk-for-go",
        &["v2.0.0"][..],
        &["v1.5.0#sdk/b", "v1.5.0#sdk/c"][..],
    );
    let go_major = (
        "pkg:golang/github.com/google/go-github",
        &["v53.2.0#v53", "v1.0.0#scrape"][..],
        &["v63.0.0#v63", "v1.0.0#scrape"][..],
    );
    for ((package, old, new), gate, code) in [
        (glibc, "version-downgrade", 3),
        (glibc, "deps", 0),
        (conda, "version-downgrade", 3),
        (azure, "version-downgrade", 0),
        (azure_leftovers, "version-downgrade", 0),
        (azure_leftovers, "added-components", 3),
        (azure_leftovers, "removed-components", 3),
        (azure_unchanged, "version-downgrade", 0),
        (glibc_leftovers, "version-downgrade", 0),
        (arch_appears, "version-downgrade", 3),
        (arch_disappears, "version-downgrade", 3),
        (arch_appears_ambiguous, "version-downgrade", 0),
        (arch_disappears_ambiguous, "version-downgrade", 0),
        (maven_classifiers, "version-downgrade", 0),
        (maven_classifiers, "added-components", 3),
        (go_root, "version-downgrade", 0),
        (go_major, "added-components", 0),
        (go_major, "version-downgrade", 0),
    ] {
        let out = sbom_diff()
            .arg(sbom("old.json", package, old))
            .arg(sbom("new.json", package, new))
            .args(["--fail-on", gate])
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(code),
            "{package} {gate}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fail_on_version_downgrade_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-old.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_version_downgrade_letter_suffix_exits_3() {
    let out = sbom_diff()
        .arg(fixture("os-letter-version-old.json"))
        .arg(fixture("os-letter-version-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1.0.2d -> 1.0.2c"),
        "openssl letter rollback should be reported, got: {stderr}"
    );
    assert!(
        stderr.contains("2025a -> 2024h"),
        "tzdata year rollback should be reported, got: {stderr}"
    );
}

#[test]
fn fail_on_version_downgrade_letter_suffix_upgrade_exits_0() {
    let out = sbom_diff()
        .arg(fixture("os-letter-upgrade-old.json"))
        .arg(fixture("os-letter-upgrade-new.json"))
        .arg("--fail-on")
        .arg("version-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    for change in [
        "1.0.2 -> 1.0.2a",
        "1.0.2a -> 1.0.2b",
        "2024h -> 2025a",
        "1.1.1a-r0 -> 1.1.1d-r0",
    ] {
        assert!(
            stdout.contains(change),
            "{change} should be listed: {stdout}"
        );
    }
}

#[test]
fn fail_on_supplier_changed_exits_3() {
    let out = sbom_diff()
        .arg(fixture("supplier-changed-old.json"))
        .arg(fixture("supplier-changed-new.json"))
        .arg("--fail-on")
        .arg("supplier-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on supplier-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("supplier changed on component"),
        "stderr should report the changed component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("Acme Corp -> Evil Corp"),
        "stderr should show old and new suppliers, got: {}",
        stderr
    );
    assert!(
        stderr.contains("added component") && stderr.contains("has supplier"),
        "stderr should report the added component's supplier, got: {}",
        stderr
    );
}

#[test]
fn fail_on_supplier_changed_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("supplier-changed-old.json"))
        .arg(fixture("supplier-changed-old.json"))
        .arg("--fail-on")
        .arg("supplier-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_supplier_changed_spdx_noassertion_exits_0() {
    let out = sbom_diff()
        .arg(fixture("supplier-noassertion-old.spdx.json"))
        .arg(fixture("supplier-noassertion-new.spdx.json"))
        .arg("--fail-on")
        .arg("supplier-changed")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "sentinel supplier must not trip the gate. stdout: {}\nstderr: {}",
        stdout,
        stderr
    );
    assert!(
        !stdout.contains("Supplier"),
        "no supplier change should be reported, got: {}",
        stdout
    );
    assert!(
        !stdout.contains("NOASSERTION"),
        "NOASSERTION should never reach the output, got: {}",
        stdout
    );
}

#[test]
fn fail_on_purl_changed_exits_3() {
    let out = sbom_diff()
        .arg(fixture("purl-changed-old.json"))
        .arg(fixture("purl-changed-new.json"))
        .arg("--fail-on")
        .arg("purl-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on purl-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("purl changed on component"),
        "stderr should report the changed component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("pkg:npm/pkg-a@1.0.0 -> pkg:npm/pkg-a-fork@1.0.0"),
        "stderr should show old and new purls, got: {}",
        stderr
    );
}

#[test]
fn fail_on_purl_changed_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("purl-changed-old.json"))
        .arg(fixture("purl-changed-old.json"))
        .arg("--fail-on")
        .arg("purl-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_purl_changed_version_bump_exits_0() {
    let out = sbom_diff()
        .arg(fixture("purl-version-bump-old.json"))
        .arg(fixture("purl-version-bump-new.json"))
        .arg("--fail-on")
        .arg("purl-changed")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Purl: pkg:npm/left-pad@1.0.0 -> pkg:npm/left-pad@1.1.0"),
        "got: {stdout}"
    );
}

#[test]
fn fail_on_purl_changed_qualifier_or_rename_exits_3() {
    let out = sbom_diff()
        .arg(fixture("purl-version-bump-old.json"))
        .arg(fixture("purl-coordinates-changed-new.json"))
        .arg("--fail-on")
        .arg("purl-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("repository_url=https://repo.maven.apache.org/maven2&type=jar -> pkg:maven/org.apache.commons/commons-lang3@3.12.0?repository_url=https://repo.example.com/maven2&type=jar"),
        "got: {stderr}"
    );
    assert!(
        stderr.contains("pkg:npm/left-pad@1.0.0 -> pkg:npm/left-pad-fork@1.1.0"),
        "got: {stderr}"
    );
}

#[test]
fn fail_on_ecosystem_changed_exits_3() {
    let out = sbom_diff()
        .arg(fixture("ecosystem-changed-old.json"))
        .arg(fixture("ecosystem-changed-new.json"))
        .arg("--fail-on")
        .arg("ecosystem-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on ecosystem-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("ecosystem changed on component"),
        "stderr should report the changed component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("<none> -> npm"),
        "stderr should show old and new ecosystems, got: {}",
        stderr
    );
}

#[test]
fn fail_on_ecosystem_changed_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("ecosystem-changed-old.json"))
        .arg(fixture("ecosystem-changed-old.json"))
        .arg("--fail-on")
        .arg("ecosystem-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn identity_diff_exits_0_with_no_output_changes() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-old.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
    assert_eq!(v["changed"], 0);
}

#[test]
fn include_ecosystem_non_matching_shows_zero() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Added:            0"));
    assert!(stdout.contains("Removed:          0"));
    assert!(stdout.contains("Changed:          0"));
    assert!(stdout.contains("Old total:        0 components"));
}

#[test]
fn exclude_ecosystem_removes_matching() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--exclude-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // all components are npm, so excluding npm should yield zero
    assert!(stdout.contains("Added:            0"));
    assert!(stdout.contains("Removed:          0"));
    assert!(stdout.contains("Changed:          0"));
}

#[test]
fn include_ecosystem_case_insensitive() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--include-ecosystem")
        .arg("NPM")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Added:            1"));
}

#[test]
fn include_ecosystem_json_output() {
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
    assert_eq!(v["changed"], 0);
    assert_eq!(v["old_total"], 0);
}

#[test]
fn include_and_exclude_ecosystem_combined() {
    // include npm then exclude npm → should be empty
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--summary")
        .arg("--include-ecosystem")
        .arg("npm")
        .arg("--exclude-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Added:            0"));
}

#[test]
fn include_ecosystem_with_fail_on_respects_filter() {
    // fail-on added-components + include cargo → no npm adds visible → exit 0
    let out = sbom_diff()
        .arg(fixture("golden-old.json"))
        .arg(fixture("golden-new.json"))
        .arg("--fail-on")
        .arg("added-components")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "filtering out all adds should prevent fail-on trigger"
    );
}

#[test]
fn ecosystem_filter_scopes_every_gate() {
    for (old, new, filter, gate, code) in [
        (
            "dual-violation-old.json",
            "dual-violation-new.json",
            ["--exclude-ecosystem", "npm"],
            ["--deny-license", "GPL-3.0-only"],
            0,
        ),
        (
            "checksum-changed-old.json",
            "checksum-changed-new.json",
            ["--exclude-ecosystem", "npm"],
            ["--allow-license", "MIT"],
            0,
        ),
        (
            "cyclic-dep-old.json",
            "cyclic-dep-new.json",
            ["--include-ecosystem", "none"],
            ["--fail-on", "cyclic-dependency"],
            0,
        ),
        (
            "ecosystem-changed-new.json",
            "ecosystem-changed-old.json",
            ["--include-ecosystem", "npm"],
            ["--fail-on", "ecosystem-changed"],
            3,
        ),
        (
            "edge-scope-parent-old.json",
            "edge-scope-parent-new.json",
            ["--include-ecosystem", "npm"],
            ["--fail-on", "deps"],
            3,
        ),
        (
            "edge-scope-parent-new.json",
            "edge-scope-parent-old.json",
            ["--include-ecosystem", "npm"],
            ["--fail-on", "deps"],
            3,
        ),
        (
            "edge-scope-child-old.json",
            "edge-scope-child-new.json",
            ["--exclude-ecosystem", "golang"],
            ["--fail-on", "deps"],
            0,
        ),
        (
            "ecosystem-straddle-old.json",
            "ecosystem-straddle-new.json",
            ["--include-ecosystem", "npm"],
            ["--deny-license", "GPL-3.0-only"],
            2,
        ),
        (
            "ecosystem-straddle-old.json",
            "ecosystem-straddle-new.json",
            ["--include-ecosystem", "npm"],
            ["--fail-on", "cyclic-dependency"],
            3,
        ),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .arg("-q")
            .args(filter)
            .args(gate)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{old} {new} {filter:?} {gate:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn fail_on_hash_algorithm_downgrade_exits_3() {
    let out = sbom_diff()
        .arg(fixture("hash-downgrade-old.json"))
        .arg(fixture("hash-downgrade-new.json"))
        .arg("--fail-on")
        .arg("hash-algorithm-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on hash-algorithm-downgrade"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("hash algorithm downgrade on component"),
        "stderr should report the downgraded component, got: {}",
        stderr
    );
    // pkg-a: SHA-256 → MD5 (downgrade), pkg-b: SHA-512 → SHA-512 (no change);
    // only pkg-a should be reported
    assert!(
        stderr.contains("pkg-a"),
        "stderr should mention pkg-a, got: {}",
        stderr
    );
    assert!(
        !stderr.contains("pkg-b"),
        "stderr should NOT mention pkg-b (unchanged hash), got: {}",
        stderr
    );
}

#[test]
fn fail_on_checksum_changed_exits_3() {
    let out = sbom_diff()
        .arg(fixture("checksum-changed-old.json"))
        .arg(fixture("checksum-changed-new.json"))
        .arg("--fail-on")
        .arg("checksum-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on checksum-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("same-version"),
        "stderr should report the re-published component, got: {}",
        stderr
    );
    for quiet in [
        "bumped-version",
        "recased-digest",
        "algo-added",
        "disjoint-algos",
    ] {
        assert!(
            !stderr.contains(quiet),
            "{} should not be reported, got: {}",
            quiet,
            stderr
        );
    }
}

#[test]
fn fail_on_checksum_changed_components_are_matched_pairs() {
    // the components the gate stays quiet about must be matched changes, not
    // add/remove pairs it never sees.
    let out = sbom_diff()
        .arg(fixture("checksum-changed-old.json"))
        .arg(fixture("checksum-changed-new.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid JSON");
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
    assert_eq!(v["changed"], 4);
    assert_eq!(v["unchanged"], 1, "the recased digest is not a change");
}

#[test]
fn fail_on_checksum_changed_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("checksum-changed-old.json"))
        .arg(fixture("checksum-changed-old.json"))
        .arg("--fail-on")
        .arg("checksum-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_checksum_changed_is_independent_of_algorithm_downgrade() {
    // pkg-a: SHA-256 -> MD5 (no shared algorithm), pkg-b: SHA-512 changed at the same version
    let out = sbom_diff()
        .arg(fixture("hash-downgrade-old.json"))
        .arg(fixture("hash-downgrade-new.json"))
        .arg("--fail-on")
        .arg("checksum-changed")
        .arg("--fail-on")
        .arg("hash-algorithm-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hash algorithm downgrade on component pkg:npm/pkg-a@1.0.0"),
        "stderr should still report the algorithm downgrade, got: {}",
        stderr
    );
    assert!(
        stderr.contains("checksum changed on component pkg:npm/pkg-b@2.0.0"),
        "stderr should report the changed checksum, got: {}",
        stderr
    );
}

#[test]
fn fail_on_checksum_changed_survives_only_hashes() {
    let out = sbom_diff()
        .arg(fixture("checksum-changed-old.json"))
        .arg(fixture("checksum-changed-new.json"))
        .arg("--only")
        .arg("hashes")
        .arg("--fail-on")
        .arg("checksum-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("same-version"),
        "stderr should report the re-published component, got: {}",
        stderr
    );
    assert!(
        !stderr.contains("bumped-version"),
        "a bumped version is still a version change with --only hashes, got: {}",
        stderr
    );
}

#[test]
fn fail_on_hash_algorithm_downgrade_no_change_exits_0() {
    let out = sbom_diff()
        .arg(fixture("hash-downgrade-old.json"))
        .arg(fixture("hash-downgrade-old.json"))
        .arg("--fail-on")
        .arg("hash-algorithm-downgrade")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn mixed_eco_include_npm_text() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--include-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // summary counts: 1 added (axios), 1 removed (express), 1 changed (lodash)
    assert!(stdout.contains("Old total:        2 components"));
    assert!(stdout.contains("New total:        2 components"));
    assert!(stdout.contains("Added:            1"));
    assert!(stdout.contains("Removed:          1"));
    assert!(stdout.contains("Changed:          1"));
    // npm components present
    assert!(stdout.contains("pkg:npm/axios@1.0.0"));
    assert!(stdout.contains("pkg:npm/express@4.18.0"));
    assert!(stdout.contains("pkg:npm/lodash@4.17.21"));
    // non-npm components absent
    assert!(!stdout.contains("pkg:cargo/"));
    assert!(!stdout.contains("pkg:pypi/"));
}

#[test]
fn mixed_eco_include_cargo_text() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Old total:        1 components"));
    assert!(stdout.contains("New total:        2 components"));
    assert!(stdout.contains("Added:            1"));
    assert!(stdout.contains("Removed:          0"));
    assert!(stdout.contains("Changed:          0"));
    assert!(stdout.contains("Unchanged:        1"));
    assert!(stdout.contains("pkg:cargo/tokio@1.0.0"));
    assert!(!stdout.contains("pkg:npm/"));
    assert!(!stdout.contains("pkg:pypi/"));
}

#[test]
fn mixed_eco_exclude_npm_text() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--exclude-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Old total:        3 components"));
    assert!(stdout.contains("New total:        3 components"));
    assert!(stdout.contains("Added:            1"));
    assert!(stdout.contains("Removed:          1"));
    assert!(stdout.contains("Changed:          0"));
    assert!(stdout.contains("Unchanged:        2"));
    // cargo and pypi components present
    assert!(stdout.contains("pkg:cargo/tokio@1.0.0"));
    assert!(stdout.contains("pkg:pypi/requests@2.28.0"));
    // npm components absent
    assert!(!stdout.contains("pkg:npm/"));
}

#[test]
fn mixed_eco_include_npm_json() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--output")
        .arg("json")
        .arg("--include-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["old_total"], 2);
    assert_eq!(v["new_total"], 2);
    assert_eq!(v["unchanged"], 0);

    let added = v["added"].as_array().unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0]["ecosystem"], "npm");
    assert_eq!(added[0]["name"], "axios");

    let removed = v["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["ecosystem"], "npm");
    assert_eq!(removed[0]["name"], "express");

    let changed = v["changed"].as_array().unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["new"]["name"], "lodash");
}

#[test]
fn mixed_eco_exclude_npm_json() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--output")
        .arg("json")
        .arg("--exclude-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["old_total"], 3);
    assert_eq!(v["new_total"], 3);
    assert_eq!(v["unchanged"], 2);

    let added = v["added"].as_array().unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0]["ecosystem"], "cargo");

    let removed = v["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["ecosystem"], "pypi");

    // no npm components in output
    let changed = v["changed"].as_array().unwrap();
    assert!(changed.is_empty());
}

#[test]
fn mixed_eco_include_cargo_markdown() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--output")
        .arg("markdown")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("| Old total | 1 |"));
    assert!(stdout.contains("| New total | 2 |"));
    assert!(stdout.contains("| Added | 1 |"));
    assert!(stdout.contains("| Removed | 0 |"));
    assert!(stdout.contains("`pkg:cargo/tokio@1.0.0`"));
    assert!(!stdout.contains("npm"));
    assert!(!stdout.contains("pypi"));
}

#[test]
fn mixed_eco_exclude_npm_markdown() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--output")
        .arg("markdown")
        .arg("--exclude-ecosystem")
        .arg("npm")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("| Old total | 3 |"));
    assert!(stdout.contains("| Added | 1 |"));
    assert!(stdout.contains("| Removed | 1 |"));
    assert!(stdout.contains("`pkg:cargo/tokio@1.0.0`"));
    assert!(stdout.contains("`pkg:pypi/requests@2.28.0`"));
    assert!(!stdout.contains("npm"));
}

#[test]
fn mixed_eco_multi_include_text() {
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--include-ecosystem")
        .arg("npm")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Old total:        3 components"));
    assert!(stdout.contains("New total:        4 components"));
    assert!(stdout.contains("Added:            2"));
    assert!(stdout.contains("Removed:          1"));
    assert!(stdout.contains("Changed:          1"));
    assert!(stdout.contains("Unchanged:        1"));
    // both npm and cargo present
    assert!(stdout.contains("pkg:npm/axios@1.0.0"));
    assert!(stdout.contains("pkg:cargo/tokio@1.0.0"));
    assert!(stdout.contains("pkg:npm/express@4.18.0"));
    assert!(stdout.contains("pkg:npm/lodash@4.17.21"));
    // pypi excluded
    assert!(!stdout.contains("pkg:pypi/"));
}

#[test]
fn mixed_eco_include_unknown_text() {
    // components without a purl default to "unknown" ecosystem
    let out = sbom_diff()
        .arg(fixture("mixed-eco-old.json"))
        .arg(fixture("mixed-eco-new.json"))
        .arg("--include-ecosystem")
        .arg("unknown")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // only no-purl-lib (unchanged in both) should remain
    assert!(stdout.contains("Old total:        1 components"));
    assert!(stdout.contains("New total:        1 components"));
    assert!(stdout.contains("Unchanged:        1"));
    assert!(stdout.contains("Added:            0"));
    assert!(stdout.contains("Removed:          0"));
    assert!(stdout.contains("Changed:          0"));
}

#[test]
fn fail_on_cyclic_dependency_exits_3() {
    let out = sbom_diff()
        .arg(fixture("cyclic-dep-old.json"))
        .arg(fixture("cyclic-dep-new.json"))
        .arg("--fail-on")
        .arg("cyclic-dependency")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on cyclic-dependency"),
        "stderr should mention the violated condition"
    );
    assert!(
        stderr.contains("dependency cycle detected"),
        "stderr should describe the cycle"
    );
}

#[test]
fn fail_on_cyclic_dependency_no_cycle_exits_0() {
    // use the old fixture for both sides — no cycles in either
    let out = sbom_diff()
        .arg(fixture("cyclic-dep-old.json"))
        .arg(fixture("cyclic-dep-old.json"))
        .arg("--fail-on")
        .arg("cyclic-dependency")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn cross_format_identity_no_changes() {
    // the same logical SBOM in CycloneDX and SPDX formats — should produce
    // zero diffs despite different serialisation and hash algorithm naming
    // (CycloneDX "SHA-256" vs SPDX "SHA256").
    let out = sbom_diff()
        .arg(fixture("cross-format-base.json"))
        .arg(fixture("cross-format-base.spdx.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");
    assert_eq!(v["added"], 0, "no components should be added");
    assert_eq!(v["removed"], 0, "no components should be removed");
    assert_eq!(v["changed"], 0, "no components should be changed");
    assert_eq!(v["unchanged"], 4, "all four components should be unchanged");
}

#[test]
fn cross_format_identity_spdx_to_cdx() {
    // same test but with SPDX as old and CycloneDX as new
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-base.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
    assert_eq!(v["changed"], 0);
    assert_eq!(v["unchanged"], 4);
}

#[test]
fn cross_format_identity_fail_on_gates_pass() {
    // all --fail-on gates should pass when diffing identical SBOMs
    // across formats — this is the strongest test that canonicalisation
    // (hashes, licenses, identity) works end-to-end.
    let out = sbom_diff()
        .arg(fixture("cross-format-base.json"))
        .arg(fixture("cross-format-base.spdx.json"))
        .arg("--fail-on")
        .arg("added-components")
        .arg("--fail-on")
        .arg("removed-components")
        .arg("--fail-on")
        .arg("changed-components")
        .arg("--fail-on")
        .arg("deps")
        .arg("--fail-on")
        .arg("license-changed")
        .arg("--fail-on")
        .arg("hash-algorithm-downgrade")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "identical cross-format SBOMs should pass all gates, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cross_format_modification_detected() {
    // diff SPDX base (old) against modified CycloneDX (new):
    // alpha: version 2.0.0 → 2.1.0
    // beta: license Apache-2.0 → GPL-3.0-only, hash changed
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-modified.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");
    assert_eq!(v["changed"], 2, "alpha and beta should be changed");
    assert_eq!(v["unchanged"], 2, "gamma and delta should be unchanged");
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
}

#[test]
fn cross_format_modification_full_json() {
    // verify the exact field changes in the JSON detail output
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-modified.json"))
        .arg("--output")
        .arg("json")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");

    let changed = v["changed"].as_array().expect("changed should be an array");
    assert_eq!(changed.len(), 2);

    // collect changed component names for flexible assertion order
    let names: Vec<&str> = changed
        .iter()
        .map(|c| c["new"]["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"alpha"), "alpha should appear in changed");
    assert!(names.contains(&"beta"), "beta should appear in changed");
}

#[test]
fn cross_format_fail_on_license_changed_exits_3() {
    // beta's license change (Apache-2.0 → GPL-3.0-only) should trigger
    // --fail-on license-changed even across formats
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-modified.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on license-changed"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
}

#[test]
fn cross_format_ecosystem_filter_works() {
    // filter to cargo ecosystem only — should see 2 unchanged (gamma, delta)
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-modified.json"))
        .arg("--summary")
        .arg("--output")
        .arg("json")
        .arg("--include-ecosystem")
        .arg("cargo")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("output should be valid JSON");
    assert_eq!(v["changed"], 0, "cargo components are unchanged");
    assert_eq!(v["unchanged"], 2, "gamma and delta are cargo");
    assert_eq!(v["added"], 0);
    assert_eq!(v["removed"], 0);
}

#[test]
fn fail_on_gate_fires_whatever_only_excludes() {
    for (gate, old, new, only) in [
        (
            "version-downgrade",
            "version-downgrade-old.json",
            "version-downgrade-new.json",
            "license",
        ),
        (
            "license-changed",
            "copyleft-added-permissive-old.json",
            "copyleft-added-permissive-new.json",
            "version",
        ),
        (
            "copyleft-added",
            "cross-format-base.json",
            "cross-format-modified.json",
            "version",
        ),
        (
            "supplier-changed",
            "supplier-changed-new.json",
            "supplier-changed-old.json",
            "version",
        ),
        (
            "purl-changed",
            "purl-changed-old.json",
            "purl-changed-new.json",
            "version",
        ),
        (
            "ecosystem-changed",
            "ecosystem-changed-old.json",
            "ecosystem-changed-new.json",
            "version",
        ),
        (
            "hash-algorithm-downgrade",
            "hash-downgrade-old.json",
            "hash-downgrade-new.json",
            "version",
        ),
        (
            "missing-hashes",
            "missing-hashes-old.json",
            "missing-hashes-dropped.json",
            "version",
        ),
        (
            "checksum-changed",
            "checksum-changed-old.json",
            "checksum-changed-new.json",
            "version",
        ),
        (
            "deps",
            "edge-change-old.json",
            "edge-change-new.json",
            "license",
        ),
        (
            "changed-components",
            "supplier-changed-old.json",
            "supplier-changed-new.json",
            "deps",
        ),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .args(["--only", only, "--fail-on", gate])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(3),
            "--fail-on {gate} --only {only}: {stderr}"
        );
        assert!(
            stderr.contains(&format!("--fail-on {gate}")),
            "--fail-on {gate} --only {only}: {stderr}"
        );
    }
}

#[test]
fn fail_on_copyleft_added_exits_3() {
    // pkg-a: MIT -> GPL-3.0-only (changed component), pkg-c: new AGPL-3.0-only
    // component (added component) — both paths must fire.
    let out = sbom_diff()
        .arg(fixture("license-changed-old.json"))
        .arg(fixture("license-changed-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on copyleft-added"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("GPL-3.0-only"),
        "stderr should name the copyleft license introduced on the changed component, got: {}",
        stderr
    );
    assert!(
        stderr.contains("AGPL-3.0-only"),
        "stderr should name the copyleft license introduced by the added component, got: {}",
        stderr
    );
}

#[test]
fn fail_on_copyleft_added_no_change_exits_0() {
    // same file on both sides: copyleft licenses are present but nothing is
    // introduced, so the gate must not fire.
    let out = sbom_diff()
        .arg(fixture("license-changed-new.json"))
        .arg(fixture("license-changed-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn fail_on_copyleft_added_permissive_change_exits_0() {
    // a genuine license change that stays permissive (MIT -> Apache-2.0) must
    // not fire the copyleft gate.
    let out = sbom_diff()
        .arg(fixture("copyleft-added-permissive-old.json"))
        .arg(fixture("copyleft-added-permissive-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));

    // the change is still a license change, just not a copyleft one
    let license_out = sbom_diff()
        .arg(fixture("copyleft-added-permissive-old.json"))
        .arg(fixture("copyleft-added-permissive-new.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();
    assert_eq!(license_out.status.code(), Some(3));
}

#[test]
fn cross_format_fail_on_copyleft_added_exits_3() {
    // beta's license change (Apache-2.0 -> GPL-3.0-only) across formats
    // introduces copyleft and must trip the gate.
    let out = sbom_diff()
        .arg(fixture("cross-format-base.spdx.json"))
        .arg(fixture("cross-format-modified.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--fail-on copyleft-added"),
        "stderr should mention the violated condition, got: {}",
        stderr
    );
    assert!(
        stderr.contains("GPL-3.0-only"),
        "stderr should name beta's introduced copyleft license, got: {}",
        stderr
    );
}

#[test]
fn deny_license_ignores_an_avoidable_choice() {
    let out = sbom_diff()
        .arg(fixture("license-expression.json"))
        .arg(fixture("license-expression.json"))
        .arg("--deny-license")
        .arg("gpl-3.0-only")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "MIT OR GPL-3.0-only can be taken under MIT: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn deny_license_fires_on_an_unavoidable_conjunct() {
    let out = sbom_diff()
        .arg(fixture("license-expression-conjunction.json"))
        .arg(fixture("license-expression-conjunction.json"))
        .arg("--deny-license")
        .arg("gpl-3.0-only")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("license GPL-3.0-only is denied"),
        "expected the denied conjunct to be named, got: {stderr}"
    );
}

#[test]
fn allow_license_accepts_a_satisfiable_expression() {
    let out = sbom_diff()
        .arg(fixture("license-expression.json"))
        .arg(fixture("license-expression.json"))
        .arg("--allow-license")
        .arg("mit")
        .arg("--allow-license")
        .arg("bsd-3-clause")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "(MIT OR Apache-2.0) AND BSD-3-Clause is satisfiable inside the allow-list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn allow_license_fires_when_no_choice_is_allowed() {
    let out = sbom_diff()
        .arg(fixture("license-expression.json"))
        .arg(fixture("license-expression.json"))
        .arg("--allow-license")
        .arg("mit")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("BSD-3-Clause is not allowed"),
        "expected the unsatisfiable conjunct to be named, got: {stderr}"
    );
}

#[test]
fn spdx_deny_license_ignores_an_avoidable_choice() {
    let out = sbom_diff()
        .arg(fixture("license-expression.spdx.json"))
        .arg(fixture("license-expression.spdx.json"))
        .arg("--deny-license")
        .arg("gpl-3.0-only")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pkg:npm/both-lib@1.0.0"),
        "the conjunction must be denied, got: {stderr}"
    );
    assert!(
        !stderr.contains("pkg:npm/dual-lib@1.0.0"),
        "the choice must not be denied, got: {stderr}"
    );
}

#[test]
fn fail_on_copyleft_added_ignores_a_dual_license() {
    let out = sbom_diff()
        .arg(fixture("copyleft-added-permissive-old.json"))
        .arg(fixture("copyleft-choice-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "MIT -> MIT OR GPL-3.0-only imposes no copyleft obligation: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_copyleft_added_fires_on_a_conjunction() {
    let out = sbom_diff()
        .arg(fixture("copyleft-added-permissive-old.json"))
        .arg(fixture("copyleft-conjunction-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("copyleft license introduced") && stderr.contains("GPL-3.0-only"));
}

#[test]
fn fail_on_copyleft_added_ignores_an_unchanged_copyleft_choice() {
    let out = sbom_diff()
        .arg(fixture("copyleft-unchanged-choice-old.json"))
        .arg(fixture("copyleft-unchanged-choice-new.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "only the permissive operand changed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = sbom_diff()
        .arg(fixture("copyleft-unchanged-choice-old.json"))
        .arg(fixture("copyleft-unchanged-choice-new.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn fail_on_copyleft_added_ignores_a_license_name_case_change() {
    for (old, new) in [
        ("copyleft-name.json", "copyleft-name-lowercase.json"),
        ("copyleft-name-lowercase.json", "copyleft-name.json"),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .arg("--fail-on")
            .arg("copyleft-added")
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(0),
            "{old} -> {new}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn a_component_named_like_another_ones_fields_does_not_hide_it_from_the_gates() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-forged-identity");
    std::fs::create_dir_all(&dir).unwrap();
    let old = dir.join("old.json");
    let new = dir.join("new.json");
    std::fs::write(
        &old,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#,
    )
    .unwrap();
    std::fs::write(
        &new,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
            {"type":"library","name":"pkg","supplier":{"name":"acme"},"licenses":[{"license":{"id":"GPL-3.0-only"}}]},
            {"type":"library","name":"pkg|supplier:acme","licenses":[{"license":{"id":"MIT"}}]}]}"#,
    )
    .unwrap();

    let out = sbom_diff()
        .args([&old, &new])
        .args(["--deny-license", "GPL-3.0-only"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn deeply_nested_xml_is_an_error_and_not_a_crash() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-nested-xml");
    std::fs::create_dir_all(&dir).unwrap();
    let (open, close) = ("<a>".repeat(30_000), "</a>".repeat(30_000));
    for (name, root, namespace) in [
        ("spdx.xml", "Document", ""),
        (
            "cdx.xml",
            "bom",
            r#" xmlns="http://cyclonedx.org/schema/bom/1.5""#,
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, format!("<{root}{namespace}>{open}{close}</{root}>")).unwrap();
        let out = sbom_diff().args([&path, &path]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{name}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("nested more than 128 deep"), "{stderr}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
#[cfg(unix)]
fn the_deepest_accepted_document_reads_with_a_small_main_stack() {
    let path = std::env::temp_dir().join("sbom-diff-cli-test-nested-components.json");
    let mut component = r#"{"type":"library","name":"a"}"#.to_string();
    for _ in 1..63 {
        component = format!(r#"{{"type":"library","name":"a","components":[{component}]}}"#);
    }
    let sbom =
        format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{component}]}}"#);
    std::fs::write(&path, sbom).unwrap();
    // windows gives the main thread 1 MB
    let out = Command::new("sh")
        .args(["-c", r#"ulimit -s 1024 && exec "$0" "$@""#])
        .arg(env!("CARGO_BIN_EXE_sbom-diff"))
        .args([&path, &path])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    std::fs::remove_file(&path).ok();
}

#[test]
fn license_gates_read_deprecated_ids_and_a_gnu_plus_inside_an_expression() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-deprecated-license-ids");
    std::fs::create_dir_all(&dir).unwrap();
    let sbom = |name: &str, expression: &str| {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{{"type":"library","name":"x","version":"1.0","purl":"pkg:npm/x@1.0","licenses":[{{"expression":"{expression}"}}]}}]}}"#
            ),
        )
        .unwrap();
        path
    };

    for (old, new, gate, code) in [
        (
            "MIT AND GPL-2.0",
            "MIT AND GPL-2.0",
            &["--deny-license", "GPL-2.0"][..],
            2,
        ),
        (
            "MIT AND GPL-3.0+",
            "MIT AND GPL-3.0+",
            &["--deny-license", "GPL-3.0+"],
            2,
        ),
        (
            "MIT AND GPL-3.0+",
            "MIT AND GPL-3.0+",
            &["--deny-license", "GPL-3.0-or-later"],
            2,
        ),
        (
            "Apache-2.0 OR LGPL-2.1+",
            "Apache-2.0 OR LGPL-2.1+",
            &["--allow-license", "MIT", "--allow-license", "Apache-2.0"],
            0,
        ),
        (
            "MIT",
            "MIT AND AGPL-3.0",
            &["--fail-on", "copyleft-added"],
            3,
        ),
        (
            "MIT AND GPL-2.0",
            "GPL-2.0 AND MIT",
            &["--fail-on", "license-changed"],
            0,
        ),
        (
            "GPL-3.0",
            "GPL-3.0-only",
            &["--fail-on", "license-changed"],
            0,
        ),
        (
            "MIT OR (MIT AND GPL-3.0-only)",
            "MIT",
            &["--fail-on", "license-changed"],
            0,
        ),
        (
            "GPL-3.0-or-later",
            "GPL-3.0-or-later",
            &["--allow-license", "GPL-3.0+"],
            0,
        ),
        ("MIT", "MIT", &["--allow-license", "MIT OR mit"], 0),
        (
            "GPL-2.0-only",
            "GPL-2.0-only",
            &[
                "--allow-license",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ],
            2,
        ),
    ] {
        let out = sbom_diff()
            .arg(sbom("old.json", old))
            .arg(sbom("new.json", new))
            .args(gate)
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(code),
            "{old} -> {new} {gate:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn license_gates_read_an_expression_in_a_license_name() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-license-name");
    std::fs::create_dir_all(&dir).unwrap();
    let sbom = |file: &str, names: &str| {
        let path = dir.join(file);
        let names = names.replace(" | ", r#""}},{"license":{"name":""#);
        std::fs::write(
            &path,
            format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{{"type":"library","name":"x","version":"1.0","purl":"pkg:npm/x@1.0","licenses":[{{"license":{{"id":"MIT"}}}},{{"license":{{"name":"{names}"}}}}]}}]}}"#
            ),
        )
        .unwrap();
        path
    };

    for (old, new, gate, code) in [
        (
            "ISC",
            "GPL-2.0-only AND BSD-3-Clause",
            ["--deny-license", "GPL-2.0-only"],
            2,
        ),
        (
            "ISC",
            "GPL-2.0-only AND BSD-3-Clause",
            ["--fail-on", "copyleft-added"],
            3,
        ),
        ("ISC", "MIT OR GPL-3.0-only", ["--allow-license", "MIT"], 0),
        ("isc", "ISC", ["--fail-on", "license-changed"], 0),
        (
            "ISC OR GPL-3.0-only | Acme License",
            "ISC AND GPL-3.0-only | Acme License",
            ["--fail-on", "license-changed"],
            3,
        ),
        (
            "ISC",
            "ISC OR GPL-3.0-only | Acme License",
            ["--deny-license", "GPL-3.0-only"],
            0,
        ),
    ] {
        let out = sbom_diff()
            .arg(sbom("old.json", old))
            .arg(sbom("new.json", new))
            .args(gate)
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(code),
            "{old} -> {new} {gate:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn license_policy_entries_that_cannot_match_an_spdx_license_are_rejected_or_warned() {
    let dir = std::env::temp_dir().join("sbom-diff-cli-test-policy-entries");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sbom.json");

    for (flag, entry, license, code, warns) in [
        (
            "--deny-license",
            "GPL-3.0-only OR AGPL-3.0-only",
            r#"{"license":{"id":"GPL-3.0-only"}}"#,
            1,
            false,
        ),
        (
            "--allow-license",
            "MIT OR Apache-2.0",
            r#"{"license":{"id":"MIT"}}"#,
            1,
            false,
        ),
        (
            "--deny-license",
            "GLP-3.0-only",
            r#"{"license":{"id":"GPL-3.0-only"}}"#,
            0,
            true,
        ),
        (
            "--deny-license",
            "Proprietary",
            r#"{"license":{"name":"Proprietary"}}"#,
            2,
            true,
        ),
        (
            "--deny-license",
            "GPL-2.0-only WITH Foo-exception",
            r#"{"license":{"id":"GPL-2.0-only"}}"#,
            0,
            true,
        ),
        (
            "--deny-license",
            "LicenseRef-acme",
            r#"{"expression":"LicenseRef-acme"}"#,
            2,
            false,
        ),
        (
            "--deny-license",
            "GPL-2.0+",
            r#"{"expression":"GPL-2.0-or-later"}"#,
            2,
            false,
        ),
        (
            "--deny-license",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            r#"{"expression":"GPL-2.0-only WITH Classpath-exception-2.0"}"#,
            2,
            false,
        ),
        (
            "--deny-license",
            "GPL-2.0",
            r#"{"expression":"MIT AND GPL-2.0"}"#,
            2,
            false,
        ),
        (
            "--allow-license",
            "mit",
            r#"{"license":{"id":"MIT"}}"#,
            0,
            false,
        ),
    ] {
        std::fs::write(
            &path,
            format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{{"type":"library","name":"x","version":"1.0","purl":"pkg:npm/x@1.0","licenses":[{license}]}}]}}"#
            ),
        )
        .unwrap();
        let out = sbom_diff()
            .arg(&path)
            .arg(&path)
            .args([flag, entry])
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{flag} {entry}: {stderr}");
        assert_eq!(
            stderr.contains("once per license"),
            code == 1,
            "{flag} {entry}: {stderr}"
        );
        assert_eq!(
            stderr.contains("can only match a free-text license name"),
            warns,
            "{flag} {entry}: {stderr}"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn dropping_a_license_exception_is_a_license_change() {
    let out = sbom_diff()
        .arg(fixture("license-exception-old.spdx.json"))
        .arg(fixture("license-exception-new.spdx.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("license expression changed")
            && stderr.contains("GPL-2.0-only WITH Classpath-exception-2.0 -> GPL-2.0-only"),
        "expected the dropped exception to be named, got: {stderr}"
    );

    let text = sbom_diff()
        .arg(fixture("license-exception-old.spdx.json"))
        .arg(fixture("license-exception-new.spdx.json"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(
        stdout.contains("License expression"),
        "expected the diff to render the change, got: {stdout}"
    );
}

#[test]
fn license_exception_is_nameable_in_a_deny_list() {
    let out = sbom_diff()
        .arg(fixture("license-exception-old.spdx.json"))
        .arg(fixture("license-exception-old.spdx.json"))
        .arg("--deny-license")
        .arg("GPL-2.0-only WITH Classpath-exception-2.0")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn losing_a_choice_to_a_flat_set_is_a_copyleft_addition() {
    let out = sbom_diff()
        .arg(fixture("copyleft-choice-new.json"))
        .arg(fixture("copyleft-choice-flattened.json"))
        .arg("--fail-on")
        .arg("copyleft-added")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("copyleft license introduced") && stderr.contains("GPL-3.0-only"),
        "expected the now-mandatory copyleft to be named, got: {stderr}"
    );
}

#[test]
fn losing_a_choice_to_a_flat_set_is_a_license_change() {
    let out = sbom_diff()
        .arg(fixture("copyleft-choice-new.json"))
        .arg(fixture("copyleft-choice-flattened.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("license expression changed")
            && stderr.contains("MIT OR GPL-3.0-only -> <none>"),
        "expected the dropped choice to be named, got: {stderr}"
    );
}

#[test]
fn flattening_a_conjunction_is_not_a_license_change() {
    let out = sbom_diff()
        .arg(fixture("license-expression-conjunction.json"))
        .arg(fixture("license-conjunction-flattened.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "MIT AND GPL-3.0-only already means every identifier applies: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn reordering_expression_operands_is_not_a_license_change() {
    let out = sbom_diff()
        .arg(fixture("copyleft-choice-new.json"))
        .arg(fixture("copyleft-choice-reordered.json"))
        .arg("--fail-on")
        .arg("license-changed")
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "GPL-3.0-only OR MIT offers the same choice: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn spdx_tag_value_unreadable_line_does_not_hide_an_added_component() {
    let out = sbom_diff()
        .arg(fixture("unreadable-line-old.spdx"))
        .arg(fixture("unreadable-line-new.spdx"))
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("gamma"), "gamma is added: {stdout}");
}

#[test]
fn spdx_tag_value_unreadable_line_is_reported_on_stderr() {
    let out = sbom_diff()
        .arg(fixture("unreadable-line-old.spdx"))
        .arg(fixture("unreadable-line-new.spdx"))
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("dropped 1 unreadable line(s)")
            && stderr.contains("this line carries no tag at all"),
        "the dropped line must be named: {stderr}"
    );
}

#[test]
fn spdx_tag_value_unreadable_line_does_not_invent_a_removed_component() {
    let out = sbom_diff()
        .arg(fixture("unreadable-line-new.spdx"))
        .arg(fixture("unreadable-line-old.spdx"))
        .arg("--fail-on")
        .arg("removed-components")
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("gamma") && !stdout.contains("alpha"),
        "only gamma is removed: {stdout}"
    );
}

#[test]
fn spdx_tag_value_empty_license_expression_does_not_abort_the_run() {
    let out = sbom_diff()
        .arg(fixture("unreadable-line-old.spdx"))
        .arg(fixture("empty-license-expression.spdx"))
        .arg("--fail-on")
        .arg("added-components")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("delta"), "delta is added: {stdout}");
    assert!(
        stderr.contains("the license expression is empty"),
        "the dropped tag must be named: {stderr}"
    );
}

#[test]
fn a_newer_cyclonedx_document_diffs_against_its_1_5_downgrade_as_unchanged() {
    for (old, new) in [
        ("cyclonedx-1.6-as-1.5.json", "cyclonedx-1.6.json"),
        ("cyclonedx-1.6-as-1.5.json", "cyclonedx-1.7.json"),
        ("cyclonedx-1.6-as-1.5.cdx.xml", "cyclonedx-1.6.cdx.xml"),
    ] {
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .args([
                "--fail-on",
                "added-components",
                "--fail-on",
                "removed-components",
                "--fail-on",
                "changed-components",
                "--fail-on",
                "deps",
                "--fail-on",
                "metadata-changed",
            ])
            .output()
            .unwrap();

        assert_eq!(
            out.status.code(),
            Some(0),
            "{old} -> {new}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn an_unknown_cyclonedx_version_is_refused_by_name() {
    let out = sbom_diff()
        .arg(fixture("cyclonedx-1.7.json"))
        .arg(fixture("cyclonedx-2.0.json"))
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported CycloneDX specVersion '2.0'") && stderr.contains("1.3–1.7"),
        "{stderr}"
    );
}

#[test]
fn output_is_identical_across_runs() {
    for output in ["text", "markdown", "json", "sarif", "csv"] {
        let run = || {
            let out = sbom_diff()
                .arg(fixture("interleaved-old.json"))
                .arg(fixture("interleaved-new.json"))
                .arg("--output")
                .arg(output)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(0), "{output}");
            String::from_utf8(out.stdout).unwrap()
        };
        let first = run();
        for _ in 0..4 {
            assert_eq!(run(), first, "{output}");
        }
    }
}

#[test]
fn a_closed_stdout_pipe_keeps_the_gate_exit_code() {
    for (old, new, args, code) in [
        (
            "golden-old.json",
            "golden-new.json",
            &["--fail-on", "added-components"][..],
            3,
        ),
        (
            "cli-license.json",
            "cli-license.json",
            &["--deny-license", "MIT", "--output", "json", "--summary"],
            2,
        ),
        (
            "golden-old.json",
            "golden-new.json",
            &["--output", "json"],
            0,
        ),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = sbom_diff()
            .arg(fixture(old))
            .arg(fixture(new))
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {stderr}");
        assert!(!stderr.contains("Broken pipe"), "{args:?}: {stderr}");
    }
}
