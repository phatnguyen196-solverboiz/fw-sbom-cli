use anyhow::{Context, Result};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::Format;
use crate::detect::{Finding, Inventory};
use crate::fingerprint::sha256;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ROOT: &str = "product";

pub fn render(name: &str, version: &str, format: Format, inventory: Inventory) -> Result<Value> {
    let timestamp = timestamp()?;
    match format {
        Format::Cyclonedx => Ok(cyclonedx(name, version, &timestamp, &inventory)),
        Format::Spdx => spdx(name, version, &timestamp, &inventory),
    }
}

fn timestamp() -> Result<String> {
    let now = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(value) => OffsetDateTime::from_unix_timestamp(
            value
                .parse()
                .context("SOURCE_DATE_EPOCH must be a Unix timestamp in seconds")?,
        )?,
        Err(std::env::VarError::NotPresent) => OffsetDateTime::now_utc().replace_nanosecond(0)?,
        Err(error) => return Err(error.into()),
    };
    Ok(now.format(&Rfc3339)?)
}

fn cyclonedx(name: &str, version: &str, timestamp: &str, inventory: &Inventory) -> Value {
    let mut root = json!({
        "type": "firmware",
        "bom-ref": ROOT,
        "name": name,
        "version": version,
    });
    let mut properties = vec![property(
        "source-scanned",
        inventory.source_scanned.to_string(),
    )];
    if let Some(entries) = inventory.compile_commands_entries {
        properties.push(property("compilation-paths-resolved", entries.to_string()));
    }
    if let Some(artifact) = &inventory.artifact {
        root["hashes"] = json!([{"alg": "SHA-256", "content": artifact.sha256}]);
        properties.push(property("artifact-format", artifact.format));
    }
    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "fw-sbom", "version": VERSION}]},
            "component": root,
            "properties": properties
        },
        "components": inventory.findings.iter().map(cyclonedx_component).collect::<Vec<_>>(),
        "compositions": [{"aggregate": "incomplete", "assemblies": [ROOT]}]
    })
}

fn property(key: &str, value: impl Into<Value>) -> Value {
    json!({"name": format!("fw-sbom:{key}"), "value": value.into()})
}

fn cyclonedx_component(finding: &Finding) -> Value {
    let mut properties = vec![
        property("match-method", finding.method),
        property("confidence", finding.confidence),
        property("scope", finding.scope),
        property("upstream", finding.component.upstream()),
        property("version-origin", finding.version_origin),
    ];
    if let Some(commit) = &finding.commit {
        properties.push(property("commit", commit.as_str()));
    }
    if let Some(method) = &finding.artifact_evidence {
        properties.push(property("artifact-evidence", method.as_str()));
    }
    for evidence in &finding.evidence {
        properties.push(property("evidence", evidence.as_str()));
    }
    let mut component = json!({
        "type": "library",
        "name": finding.component.name(),
        "bom-ref": finding.id,
        "properties": properties,
        "externalReferences": [{"type": "vcs", "url": finding.component.upstream()}]
    });
    if let Some(version) = &finding.version {
        component["version"] = json!(version);
        component["purl"] = json!(finding.component.purl(version));
    }
    component
}

fn spdx(name: &str, version: &str, timestamp: &str, inventory: &Inventory) -> Result<Value> {
    let digest = sha256(&serde_json::to_vec(&(
        name, version, timestamp, VERSION, inventory,
    ))?);
    let root_id = "SPDXRef-Product";
    let mut root = json!({
        "SPDXID": root_id,
        "name": name,
        "versionInfo": version,
        "primaryPackagePurpose": "FIRMWARE",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION"
    });
    if let Some(artifact) = &inventory.artifact {
        root["checksums"] = json!([{"algorithm": "SHA256", "checksumValue": artifact.sha256}]);
    }
    let packages = std::iter::once(root)
        .chain(inventory.findings.iter().map(spdx_package))
        .collect::<Vec<_>>();
    let relationships = inventory
        .findings
        .iter()
        .map(|finding| {
            json!({
                "spdxElementId": root_id,
                "relationshipType": "OTHER",
                "relatedSpdxElement": format!("SPDXRef-{}", finding.id),
                "comment": format!("Component evidence scope: {}", finding.scope)
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{name} {version}"),
        "documentNamespace": format!("https://fw-sbom.invalid/spdx/{digest}"),
        "creationInfo": {"created": timestamp, "creators": [format!("Tool: fw-sbom-{VERSION}")]},
        "documentDescribes": [root_id],
        "packages": packages,
        "relationships": relationships
    }))
}

fn spdx_package(finding: &Finding) -> Value {
    let mut evidence = vec![
        format!("match-method: {}", finding.method),
        format!("confidence: {}", finding.confidence),
        format!("scope: {}", finding.scope),
        format!("upstream: {}", finding.component.upstream()),
        format!("version-origin: {}", finding.version_origin),
    ];
    if let Some(commit) = &finding.commit {
        evidence.push(format!("commit: {commit}"));
    }
    if let Some(method) = &finding.artifact_evidence {
        evidence.push(format!("artifact-evidence: {method}"));
    }
    evidence.extend(
        finding
            .evidence
            .iter()
            .map(|value| format!("evidence: {value}")),
    );
    let mut package = json!({
        "SPDXID": format!("SPDXRef-{}", finding.id),
        "name": finding.component.name(),
        "primaryPackagePurpose": "LIBRARY",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "comment": evidence.join("\n")
    });
    if let Some(version) = &finding.version {
        package["versionInfo"] = json!(version);
        package["externalRefs"] = json!([{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": finding.component.purl(version)
        }]);
    }
    package
}
