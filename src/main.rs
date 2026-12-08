mod catalog;
mod detect;
mod fingerprint;
mod sbom;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::detect::Component;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inventory C/C++ source, an ELF image, or a raw .bin image
    Scan(Scan),
    /// Maintain reference fingerprints from clean upstream snapshots
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
}

#[derive(Args)]
struct Scan {
    /// Root of a local source checkout
    #[arg(long)]
    project_root: Option<PathBuf>,
    /// Compilation database emitted by CMake or another build tool
    #[arg(long, requires = "project_root")]
    compile_commands: Option<PathBuf>,
    /// ELF image or flat .bin image
    #[arg(long)]
    artifact: Option<PathBuf>,
    /// Reference catalog JSON. Entries supplement the bundled catalog.
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Product name
    #[arg(long)]
    name: String,
    /// Product release or build version
    #[arg(long)]
    version: String,
    /// Output JSON schema
    #[arg(long, value_enum, default_value = "cyclonedx")]
    format: Format,
    /// Destination file or '-' for standard output
    #[arg(long)]
    output: PathBuf,
    /// Include project-relative source locations in evidence
    #[arg(long)]
    include_paths: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Cyclonedx,
    Spdx,
}

#[derive(Subcommand)]
enum CatalogCommand {
    /// Record fingerprints after verifying the upstream source and commit
    Add {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long, value_enum)]
        component: Component,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        commit: String,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Scan(args) => {
            ensure!(
                args.project_root.is_some() || args.artifact.is_some(),
                "provide --project-root, --artifact, or both"
            );
            for (label, input) in [("name", &args.name), ("version", &args.version)] {
                ensure!(
                    !input.trim().is_empty()
                        && input.len() <= 200
                        && !input.chars().any(char::is_control),
                    "{label} must be 1–200 bytes and contain no control characters"
                );
            }
            if let Ok(output) = args.output.canonicalize() {
                for input in [&args.compile_commands, &args.catalog, &args.artifact]
                    .into_iter()
                    .flatten()
                {
                    ensure!(
                        input.canonicalize().ok().as_ref() != Some(&output),
                        "output would replace a scan input"
                    );
                }
            }
            let catalog = catalog::Catalog::for_scan(args.catalog.as_deref())?;
            let inventory = detect::scan(
                args.project_root.as_deref(),
                args.compile_commands.as_deref(),
                args.artifact.as_deref(),
                &catalog,
                args.include_paths,
            )?;
            let document = sbom::render(&args.name, &args.version, args.format, inventory)?;
            write_json(&args.output, &document)
        }
        Command::Catalog {
            command:
                CatalogCommand::Add {
                    catalog,
                    component,
                    source,
                    version,
                    commit,
                },
        } => catalog::add(&catalog, component, &source, version, commit),
    }
}

fn write_json<T: serde::Serialize>(output: &Path, document: &T) -> Result<()> {
    if output == Path::new("-") {
        let mut writer = io::stdout().lock();
        serde_json::to_writer_pretty(&mut writer, document)?;
        writer.write_all(b"\n")?;
        return Ok(());
    }
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("could not create temporary output in {}", parent.display()))?;
    serde_json::to_writer_pretty(&mut temporary, document)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(output)
        .with_context(|| format!("could not replace {}", output.display()))?;
    Ok(())
}

fn read_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file =
        std::fs::File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a file",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "{} exceeds the {} byte limit",
        path.display(),
        max_bytes
    );
    Ok(bytes)
}
