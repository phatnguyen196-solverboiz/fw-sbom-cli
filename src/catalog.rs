use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::detect::{
    Component, DeclaredVersion, declared_version, fingerprint_root, normalize_version,
};
use crate::{read_limited, write_json};

const SCHEMA_VERSION: u32 = 1;
const MAX_CATALOG_BYTES: u64 = 8 * 1024 * 1024;
const BUILTIN: &str = include_str!("../catalog/builtin.json");

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    schema_version: u32,
    entries: BTreeSet<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    component: Component,
    pub version: String,
    pub commit: String,
    files: BTreeMap<String, String>,
}

pub enum CatalogMatch<'a> {
    None,
    Unique(&'a Entry),
    Multiple,
}

impl Catalog {
    fn empty() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            entries: BTreeSet::new(),
        }
    }

    pub fn for_scan(custom: Option<&Path>) -> Result<Self> {
        let mut catalog = Self::parse(BUILTIN.as_bytes()).context("invalid built-in catalog")?;
        if let Some(path) = custom {
            let custom = Self::load(path)?;
            catalog.entries.extend(custom.entries);
        }
        Ok(catalog)
    }

    fn load(path: &Path) -> Result<Self> {
        let bytes = read_limited(path, MAX_CATALOG_BYTES)?;
        Self::parse(&bytes).with_context(|| format!("invalid reference catalog {}", path.display()))
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let catalog: Self = serde_json::from_slice(bytes)?;
        ensure!(
            catalog.schema_version == SCHEMA_VERSION,
            "unsupported catalog schema_version"
        );
        for entry in &catalog.entries {
            ensure!(
                normalize_version(&entry.version).as_deref() == Some(&entry.version),
                "reference version must be X.Y.Z"
            );
            ensure!(
                valid_hex(&entry.commit, 40),
                "reference commit must be a lowercase Git SHA-1"
            );
            let anchors = entry.component.anchors();
            ensure!(
                entry.files.len() == anchors.len()
                    && anchors.iter().all(|anchor| entry
                        .files
                        .get(anchor.file)
                        .is_some_and(|hash| valid_hex(hash, 64))),
                "reference must contain all {} anchor SHA-256 hashes",
                entry.component.name()
            );
        }
        Ok(catalog)
    }

    pub fn lookup<'a>(
        &'a self,
        component: Component,
        files: &BTreeMap<String, String>,
    ) -> CatalogMatch<'a> {
        let mut candidates = self
            .entries
            .iter()
            .filter(|entry| entry.component == component && &entry.files == files);
        match candidates.next() {
            Some(entry) if candidates.next().is_none() => CatalogMatch::Unique(entry),
            Some(_) => CatalogMatch::Multiple,
            None => CatalogMatch::None,
        }
    }
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn add(
    path: &Path,
    component: Component,
    source: &Path,
    version: String,
    commit: String,
) -> Result<()> {
    ensure!(path != Path::new("-"), "catalog output must be a file");
    let version = normalize_version(&version).context("reference version must be X.Y.Z")?;
    let commit = commit.to_ascii_lowercase();
    ensure!(
        valid_hex(&commit, 40),
        "provide the full 40-character upstream Git commit SHA"
    );
    let source = source
        .canonicalize()
        .with_context(|| format!("could not resolve upstream checkout {}", source.display()))?;
    let files = fingerprint_root(component, &source)?
        .with_context(|| format!("complete {} source anchors not found", component.name()))?;
    ensure!(
        declared_version(component, &source)? == DeclaredVersion::One(version.clone()),
        "upstream version header does not corroborate release {version}"
    );
    let mut catalog = match path.try_exists()? {
        true => Catalog::load(path)?,
        false => Catalog::empty(),
    };
    catalog.entries.insert(Entry {
        component,
        version,
        commit,
        files,
    });
    write_json(path, &catalog)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_components_and_wrong_schema() {
        assert!(Catalog::parse(br#"{"schema_version":0,"entries":[]}"#).is_err());
        assert!(Catalog::parse(br#"{"schema_version":1,"entries":[{"component":"vendor","version":"1.0.0","commit":"","files":{}}]}"#).is_err());
        assert!(Catalog::for_scan(None).is_ok());
    }
}
