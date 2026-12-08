use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use object::{Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use walkdir::{DirEntry, WalkDir};

use crate::catalog::{Catalog, CatalogMatch};
use crate::fingerprint::{contains_identifiers, macro_values, normalized_sha256, sha256};
use crate::read_limited;

pub const SOURCE_LIMIT: u64 = 2 * 1024 * 1024;
const ARTIFACT_LIMIT: u64 = 128 * 1024 * 1024;
const COMPILE_COMMANDS_LIMIT: u64 = 64 * 1024 * 1024;
const PROJECT_ENTRY_LIMIT: usize = 500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Component {
    Freertos,
    Lwip,
    Mbedtls,
}

pub struct Anchor {
    pub file: &'static str,
    pub identifiers: &'static [&'static str],
}

impl Component {
    pub const ALL: [Self; 3] = [Self::Freertos, Self::Lwip, Self::Mbedtls];

    pub fn key(self) -> &'static str {
        match self {
            Self::Freertos => "freertos",
            Self::Lwip => "lwip",
            Self::Mbedtls => "mbedtls",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Freertos => "FreeRTOS-Kernel",
            Self::Lwip => "lwIP",
            Self::Mbedtls => "Mbed TLS",
        }
    }

    pub fn upstream(self) -> &'static str {
        match self {
            Self::Freertos => "https://github.com/FreeRTOS/FreeRTOS-Kernel",
            Self::Lwip => "https://github.com/lwip-tcpip/lwip",
            Self::Mbedtls => "https://github.com/Mbed-TLS/mbedtls",
        }
    }

    pub fn purl(self, version: &str) -> String {
        match self {
            Self::Freertos => format!("pkg:github/freertos/freertos-kernel@V{version}"),
            Self::Lwip => format!(
                "pkg:github/lwip-tcpip/lwip@STABLE-{}_RELEASE",
                version.replace('.', "_")
            ),
            Self::Mbedtls => format!("pkg:github/mbed-tls/mbedtls@mbedtls-{version}"),
        }
    }

    pub fn anchors(self) -> &'static [Anchor] {
        match self {
            Self::Freertos => &[
                Anchor {
                    file: "tasks.c",
                    identifiers: &["vTaskStartScheduler", "xTaskCreate"],
                },
                Anchor {
                    file: "queue.c",
                    identifiers: &["xQueueGenericSend", "xQueueReceive"],
                },
            ],
            Self::Lwip => &[
                Anchor {
                    file: "src/core/tcp.c",
                    identifiers: &["tcp_new", "tcp_abort"],
                },
                Anchor {
                    file: "src/core/tcp_in.c",
                    identifiers: &["tcp_input", "tcp_process"],
                },
            ],
            Self::Mbedtls => &[
                Anchor {
                    file: "library/ssl_tls.c",
                    identifiers: &["mbedtls_ssl_setup", "mbedtls_ssl_free"],
                },
                Anchor {
                    file: "library/x509_crt.c",
                    identifiers: &["mbedtls_x509_crt_parse", "mbedtls_x509_crt_free"],
                },
            ],
        }
    }

    fn version_headers(self) -> &'static [&'static str] {
        match self {
            Self::Freertos => &["include/task.h"],
            Self::Lwip => &["src/include/lwip/init.h"],
            Self::Mbedtls => &["include/mbedtls/build_info.h", "include/mbedtls/version.h"],
        }
    }

    fn symbols(self) -> &'static [&'static str] {
        match self {
            Self::Freertos => &[
                "vTaskStartScheduler",
                "xTaskGetTickCount",
                "xQueueGenericSend",
                "xQueueReceive",
            ],
            Self::Lwip => &["tcp_input", "lwip_init", "tcp_new", "lwip_socket"],
            Self::Mbedtls => &[
                "mbedtls_ssl_setup",
                "mbedtls_ssl_free",
                "mbedtls_x509_crt_parse",
                "mbedtls_version_get_number",
            ],
        }
    }

    fn markers(self) -> &'static [&'static str] {
        match self {
            Self::Freertos => &["FreeRTOS Kernel V", "FreeRTOS V"],
            Self::Lwip => &["lwIP-", "lwIP version ", "lwIP "],
            Self::Mbedtls => &["Mbed TLS ", "mbed TLS ", "mbedTLS "],
        }
    }
}

#[derive(Serialize)]
pub struct Finding {
    pub id: String,
    pub component: Component,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub version_origin: &'static str,
    pub method: &'static str,
    pub confidence: &'static str,
    pub scope: &'static str,
    pub evidence: Vec<String>,
    pub artifact_evidence: Option<String>,
}

#[derive(Serialize)]
pub struct Inventory {
    pub findings: Vec<Finding>,
    pub source_scanned: bool,
    pub compile_commands_entries: Option<usize>,
    pub artifact: Option<Artifact>,
}

#[derive(Serialize)]
pub struct Artifact {
    pub format: &'static str,
    pub sha256: String,
}

pub fn scan(
    root: Option<&Path>,
    compile_db: Option<&Path>,
    artifact: Option<&Path>,
    catalog: &Catalog,
    include_paths: bool,
) -> Result<Inventory> {
    let compile_paths = compile_db.map(load_compile_db).transpose()?;
    let mut findings = match root {
        Some(root) => scan_source(root, compile_paths.as_ref(), catalog, include_paths)?,
        None => Vec::new(),
    };
    let artifact = artifact
        .map(|path| scan_artifact(path, &mut findings))
        .transpose()?;
    findings.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    Ok(Inventory {
        findings,
        source_scanned: root.is_some(),
        compile_commands_entries: compile_paths.map(|paths| paths.len()),
        artifact,
    })
}

fn scan_source(
    root: &Path,
    compile_paths: Option<&BTreeSet<PathBuf>>,
    catalog: &Catalog,
    include_paths: bool,
) -> Result<Vec<Finding>> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not resolve project directory {}", root.display()))?;
    ensure!(root.is_dir(), "project root must be a directory");
    let mut candidates = BTreeSet::new();
    for (index, entry) in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(include_entry)
        .enumerate()
    {
        ensure!(
            index < PROJECT_ENTRY_LIMIT,
            "project exceeds the {PROJECT_ENTRY_LIMIT} entry limit"
        );
        let entry = entry.context("could not read project tree")?;
        if !entry.file_type().is_file() {
            continue;
        }
        for component in Component::ALL {
            let anchor = Path::new(component.anchors()[0].file);
            if entry.path().ends_with(anchor) {
                let anchor_root = entry
                    .path()
                    .ancestors()
                    .nth(anchor.components().count())
                    .expect("an anchor suffix has a parent");
                candidates.insert((component, anchor_root.to_owned()));
            }
        }
    }
    let mut findings = Vec::new();
    let mut instances = BTreeMap::<Component, usize>::new();
    for (component, candidate) in candidates {
        let Some(files) = fingerprint_root(component, &candidate)? else {
            continue;
        };
        let declared = declared_version(component, &candidate)?;
        let (version, commit, version_origin, method, confidence) =
            match (catalog.lookup(component, &files), declared) {
                (CatalogMatch::Unique(entry), DeclaredVersion::One(header))
                    if header != entry.version =>
                {
                    (
                        None,
                        None,
                        "conflicting-evidence",
                        "source-signature",
                        "medium",
                    )
                }
                (CatalogMatch::Unique(_), DeclaredVersion::Conflict) => (
                    None,
                    None,
                    "conflicting-evidence",
                    "source-signature",
                    "medium",
                ),
                (CatalogMatch::Unique(entry), _) => (
                    Some(entry.version.clone()),
                    Some(entry.commit.clone()),
                    "upstream-fingerprint",
                    "catalog-fingerprint",
                    "verified",
                ),
                (CatalogMatch::Multiple, _) => (
                    None,
                    None,
                    "ambiguous-fingerprint",
                    "source-signature",
                    "medium",
                ),
                (CatalogMatch::None, DeclaredVersion::One(header)) => (
                    Some(header),
                    None,
                    "source-declaration",
                    "source-signature",
                    "medium",
                ),
                (CatalogMatch::None, DeclaredVersion::Conflict) => (
                    None,
                    None,
                    "conflicting-evidence",
                    "source-signature",
                    "medium",
                ),
                (CatalogMatch::None, DeclaredVersion::Absent) => {
                    (None, None, "unknown", "source-signature", "medium")
                }
            };
        let mut evidence = Vec::new();
        let mut compiled = false;
        for name in files.keys() {
            let path = candidate.join(name);
            let in_compile_db = compile_paths
                .is_some_and(|paths| path.canonicalize().is_ok_and(|path| paths.contains(&path)));
            compiled |= in_compile_db;
            let label = if include_paths {
                project_relative(&root, &path)
            } else {
                name.clone()
            };
            evidence.push(if in_compile_db {
                format!("{label} (compile database)")
            } else {
                label
            });
        }
        let instance = instances.entry(component).or_default();
        *instance += 1;
        findings.push(Finding {
            id: format!("{}-{instance}", component.key()),
            component,
            version,
            commit,
            version_origin,
            method,
            confidence,
            scope: if compiled {
                "compiled-source"
            } else {
                "source-inventory"
            },
            evidence,
            artifact_evidence: None,
        });
    }
    Ok(findings)
}

fn include_entry(entry: &DirEntry) -> bool {
    entry.depth() == 0
        || !entry.file_type().is_dir()
        || !matches!(
            entry.file_name().to_str(),
            Some(".git" | ".hg" | ".svn" | "node_modules")
        )
}

fn project_relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("discovered project paths remain under the scan root")
        .components()
        .map(|entry| entry.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn fingerprint_root(
    component: Component,
    root: &Path,
) -> Result<Option<BTreeMap<String, String>>> {
    let mut fingerprints = BTreeMap::new();
    for anchor in component.anchors() {
        let path = root.join(anchor.file);
        let Some(bytes) = source_file(root, &path)? else {
            return Ok(None);
        };
        if !contains_identifiers(&bytes, anchor.identifiers) {
            return Ok(None);
        }
        fingerprints.insert(anchor.file.to_owned(), normalized_sha256(&bytes));
    }
    Ok(Some(fingerprints))
}

fn source_file(root: &Path, path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("could not inspect {}", path.display()));
        }
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    let resolved = path.canonicalize()?;
    // The final component check above does not cover intermediate symlinks.
    if !resolved.starts_with(root) || metadata.len() > SOURCE_LIMIT {
        return Ok(None);
    }
    read_limited(&resolved, SOURCE_LIMIT).map(Some)
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeclaredVersion {
    One(String),
    Absent,
    Conflict,
}

pub fn declared_version(component: Component, root: &Path) -> Result<DeclaredVersion> {
    let mut candidates = BTreeSet::new();
    for header in component.version_headers() {
        let Some(bytes) = source_file(root, &root.join(header))? else {
            continue;
        };
        let values = match component {
            Component::Freertos => macro_values(&bytes, "tskKERNEL_VERSION_NUMBER"),
            Component::Lwip => lwip_versions(&bytes),
            Component::Mbedtls => macro_values(&bytes, "MBEDTLS_VERSION_STRING"),
        };
        for value in values {
            candidates.insert(normalize_version(&value));
        }
    }
    Ok(match candidates.len() {
        0 => DeclaredVersion::Absent,
        1 => candidates
            .first()
            .cloned()
            .flatten()
            .map_or(DeclaredVersion::Absent, DeclaredVersion::One),
        _ => DeclaredVersion::Conflict,
    })
}

fn lwip_versions(header: &[u8]) -> Vec<String> {
    let releases = macro_values(header, "LWIP_VERSION_RC");
    if !releases.is_empty()
        && releases
            .iter()
            .any(|value| !matches!(value.as_str(), "LWIP_RC_RELEASE" | "255"))
    {
        return vec!["development".to_owned()];
    }
    let mut parts = Vec::new();
    for key in [
        "LWIP_VERSION_MAJOR",
        "LWIP_VERSION_MINOR",
        "LWIP_VERSION_REVISION",
    ] {
        let values: BTreeSet<_> = macro_values(header, key).into_iter().collect();
        if values.len() != 1 {
            return Vec::new();
        }
        parts.push(values.into_iter().next().expect("one version part"));
    }
    vec![parts.join(".")]
}

pub fn normalize_version(version: &str) -> Option<String> {
    let version = version.strip_prefix(['V', 'v']).unwrap_or(version);
    let parts: Vec<_> = version.split('.').collect();
    if parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 5
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && !(part.len() > 1 && part.starts_with('0'))
        })
    {
        Some(version.to_owned())
    } else {
        None
    }
}

#[derive(Deserialize)]
struct CompileCommand {
    directory: PathBuf,
    file: PathBuf,
}

fn load_compile_db(path: &Path) -> Result<BTreeSet<PathBuf>> {
    let path = path
        .canonicalize()
        .with_context(|| format!("could not resolve compile database {}", path.display()))?;
    let parent = path
        .parent()
        .context("compile database must have a parent directory")?;
    let data = read_limited(&path, COMPILE_COMMANDS_LIMIT)?;
    let entries: Vec<CompileCommand> =
        serde_json::from_slice(&data).context("invalid compile_commands JSON")?;
    let paths = entries.into_iter().filter_map(|item| {
        let path = if item.file.is_absolute() {
            item.file
        } else {
            parent.join(item.directory).join(item.file)
        };
        path.canonicalize().ok()
    });
    Ok(paths.collect())
}

fn scan_artifact(path: &Path, findings: &mut Vec<Finding>) -> Result<Artifact> {
    let bytes = read_limited(path, ARTIFACT_LIMIT)?;
    ensure!(!bytes.is_empty(), "artifact is empty");
    let is_elf = bytes.starts_with(b"\x7fELF");
    let mut matches = BTreeMap::new();
    if is_elf {
        let elf = object::File::parse(bytes.as_slice()).context("invalid ELF artifact")?;
        ensure!(
            matches!(
                elf.kind(),
                object::ObjectKind::Executable | object::ObjectKind::Dynamic
            ),
            "expected a linked ELF executable or shared image"
        );
        let watched: BTreeSet<_> = Component::ALL
            .iter()
            .flat_map(|component| component.symbols())
            .copied()
            .collect();
        let mut symbols = BTreeSet::new();
        for symbol in elf.symbols().chain(elf.dynamic_symbols()) {
            if symbol.is_definition()
                && symbol.kind() == object::SymbolKind::Text
                && let Ok(name) = symbol.name()
                && watched.contains(name)
            {
                symbols.insert(name);
            }
        }
        for component in Component::ALL {
            if component
                .symbols()
                .iter()
                .filter(|name| symbols.contains(**name))
                .count()
                >= 2
            {
                matches.insert(component, "elf-symbols");
            }
        }
    } else if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
    {
        bail!("unsupported firmware artifact (expected ELF magic or a flat .bin file)");
    }
    for chunk in bytes.split(|byte| !matches!(byte, b' '..=b'~')) {
        if !(8..=256).contains(&chunk.len()) {
            continue;
        }
        let text = std::str::from_utf8(chunk).expect("artifact markers are ASCII");
        for component in Component::ALL {
            if component.markers().iter().any(|prefix| {
                let Some(tail) = text.strip_prefix(prefix) else {
                    return false;
                };
                let version = tail
                    .split(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
                    .next();
                version.is_some_and(|version| normalize_version(version).is_some())
            }) {
                matches.entry(component).or_insert("embedded-marker");
            }
        }
    }
    for (component, method) in matches {
        let matching_instances = findings
            .iter_mut()
            .filter(|item| item.component == component);
        let mut matching_instances = matching_instances.peekable();
        if let Some(finding) = matching_instances.next()
            && matching_instances.peek().is_none()
        {
            finding.artifact_evidence = Some(method.to_owned());
        } else {
            findings.push(Finding {
                id: format!("{}-artifact", component.key()),
                component,
                version: None,
                commit: None,
                version_origin: "unknown",
                method,
                confidence: if method == "elf-symbols" {
                    "medium"
                } else {
                    "low"
                },
                scope: "artifact-indicator",
                evidence: Vec::new(),
                artifact_evidence: Some(method.to_owned()),
            });
        }
    }
    Ok(Artifact {
        format: if is_elf { "elf" } else { "bin" },
        sha256: sha256(&bytes),
    })
}
