use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

const COMMIT: &str = "1234567890abcdef1234567890abcdef12345678";

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fw-sbom"))
}

fn run(mut command: Command) -> Output {
    let output = command.output().expect("CLI starts");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn scan(
    root: Option<&Path>,
    db: Option<&Path>,
    artifact: Option<&Path>,
    catalog: Option<&Path>,
    format: &str,
) -> Vec<u8> {
    let mut command = cli();
    command.env("SOURCE_DATE_EPOCH", "1695000000").args([
        "scan",
        "--name",
        "Test firmware",
        "--version",
        "release-8",
        "--format",
        format,
        "--output",
        "-",
    ]);
    for (flag, value) in [
        ("--project-root", root),
        ("--compile-commands", db),
        ("--artifact", artifact),
        ("--catalog", catalog),
    ] {
        if let Some(value) = value {
            command.arg(flag).arg(value);
        }
    }
    run(command).stdout
}

fn property<'a>(component: &'a Value, name: &str) -> Option<&'a str> {
    component["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|property| {
            (property["name"] == format!("fw-sbom:{name}"))
                .then(|| property["value"].as_str().unwrap())
        })
}

fn write_freertos(path: &Path, version: &str) {
    fs::create_dir_all(path.join("include")).unwrap();
    fs::write(
        path.join("tasks.c"),
        b"void vTaskStartScheduler(void) {}\nint xTaskCreate(void) { return 0; }\n",
    )
    .unwrap();
    fs::write(
        path.join("queue.c"),
        b"int xQueueGenericSend(void) { return 0; }\nint xQueueReceive(void) { return 0; }\n",
    )
    .unwrap();
    fs::write(
        path.join("include/task.h"),
        format!("#define tskKERNEL_VERSION_NUMBER \"{version}\"\n"),
    )
    .unwrap();
}

#[test]
fn uses_build_evidence_and_safe_reproducible_exports() {
    let temp = tempfile::tempdir().unwrap();
    let vendor = temp.path().join("company-confidential-path");
    write_freertos(&vendor, "V11.1.0");
    let db = temp.path().join("compile_commands.json");
    fs::write(
        &db,
        serde_json::to_vec(&json!([{
            "directory": vendor,
            "file": "tasks.c",
            "command": "this command must never run"
        }]))
        .unwrap(),
    )
    .unwrap();
    let first = scan(Some(temp.path()), Some(&db), None, None, "cyclonedx");
    assert_eq!(
        first,
        scan(Some(temp.path()), Some(&db), None, None, "cyclonedx")
    );
    assert!(!String::from_utf8_lossy(&first).contains("company-confidential-path"));
    let bom: Value = serde_json::from_slice(&first).unwrap();
    let library = &bom["components"][0];
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(library["version"], "11.1.0");
    assert_eq!(
        library["purl"],
        "pkg:github/freertos/freertos-kernel@V11.1.0"
    );
    assert_eq!(property(library, "scope"), Some("compiled-source"));
    assert_eq!(
        property(library, "version-origin"),
        Some("source-declaration")
    );
    let bytes = scan(Some(temp.path()), None, None, None, "spdx");
    let spdx: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    assert_eq!(
        spdx["packages"][1]["externalRefs"][0]["referenceType"],
        "purl"
    );
}

#[test]
fn corroborates_a_catalog_snapshot_and_drops_a_conflicting_version() {
    let temp = tempfile::tempdir().unwrap();
    write_freertos(temp.path(), "V11.1.0");
    let catalog = temp.path().join("reference.json");
    let mut add = cli();
    add.args([
        "catalog",
        "add",
        "--component",
        "freertos",
        "--version",
        "11.1.0",
        "--commit",
        COMMIT,
    ])
    .arg("--catalog")
    .arg(&catalog)
    .arg("--source")
    .arg(temp.path());
    run(add);
    let code = fs::read_to_string(temp.path().join("tasks.c")).unwrap();
    fs::write(
        temp.path().join("tasks.c"),
        format!("/* vendored */\n{code}"),
    )
    .unwrap();
    let bytes = scan(Some(temp.path()), None, None, Some(&catalog), "cyclonedx");
    let bom: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(property(&bom["components"][0], "commit"), Some(COMMIT));
    assert_eq!(
        property(&bom["components"][0], "match-method"),
        Some("catalog-fingerprint")
    );
    fs::write(
        temp.path().join("include/task.h"),
        "#define tskKERNEL_VERSION_NUMBER \"V11.2.0\"\n",
    )
    .unwrap();
    let bytes = scan(Some(temp.path()), None, None, Some(&catalog), "cyclonedx");
    let bom: Value = serde_json::from_slice(&bytes).unwrap();
    let component = &bom["components"][0];
    assert!(component.get("version").is_none());
    assert!(component.get("purl").is_none());
    assert_eq!(
        property(component, "version-origin"),
        Some("conflicting-evidence")
    );
}

#[test]
fn binary_markers_keep_version_and_package_identity_unconfirmed() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("firmware.bin");
    fs::write(&artifact, b"\0Mbed TLS 3.6.4\0not-a-complete-firmware").unwrap();
    let bytes = scan(None, None, Some(&artifact), None, "cyclonedx");
    let bom: Value = serde_json::from_slice(&bytes).unwrap();
    let component = &bom["components"][0];
    assert_eq!(component["name"], "Mbed TLS");
    assert!(component.get("version").is_none());
    assert!(component.get("purl").is_none());
    assert_eq!(property(component, "confidence"), Some("low"));
    assert_eq!(property(component, "scope"), Some("artifact-indicator"));
}

#[test]
fn empty_or_invalid_artifacts_do_not_succeed() {
    let temp = tempfile::tempdir().unwrap();
    let artifact = temp.path().join("firmware.elf");
    for contents in [b"".as_slice(), b"\x7fELFinvalid", b"regular text"] {
        fs::write(&artifact, contents).unwrap();
        let output = cli()
            .args([
                "scan",
                "--name",
                "Device",
                "--version",
                "1",
                "--output",
                "-",
                "--artifact",
            ])
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}
