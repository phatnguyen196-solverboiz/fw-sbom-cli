# fw-sbom

Inventory vendored firmware libraries from a C/C++ project or linked firmware image. The Rust CLI runs offline and exports CycloneDX 1.6 or SPDX 2.3 JSON. It recognizes FreeRTOS-Kernel, lwIP and Mbed TLS.

## Install and scan

Download the archive for your operating system and verify it against `SHA256SUMS`. To build from source, install Rust 1.88 or later and the platform linker, then run the commands below from the repository root. [Scanner releases](https://github.com/phatnguyen196-solverboiz/fw-sbom-cli/releases)

```sh
cargo install --path . --locked

fw-sbom scan --project-root ./firmware \
  --name controller --version 1.4.2 --output controller.cdx.json
```

Use a compile database and the linked ELF when available. The database is read as JSON. Command lines in it are ignored.

```sh
fw-sbom scan --project-root ./firmware \
  --compile-commands ./firmware/build/compile_commands.json \
  --artifact ./firmware/build/controller.elf \
  --name controller --version 1.4.2 --output controller.cdx.json

fw-sbom scan --artifact controller.bin \
  --name controller --version 1.4.2 --format spdx --output controller.spdx.json
```

Use `--output -` for standard output. Set `SOURCE_DATE_EPOCH` in CI for byte-reproducible output from identical inputs. Local paths are excluded by default. Use `--include-paths` when you want project-relative source paths in the output.

See the [build integration examples](integrations/README.md) for CMake, Make, STM32Cube and ESP-IDF.

## Review the evidence

| Evidence | Interpretation |
| --- | --- |
| `catalog-fingerprint` | Selected implementation files match a unique upstream catalog entry after token normalization. The recorded commit identifies the reference snapshot. |
| `source-signature` | Two expected source files contain characteristic C identifiers. An unambiguous release header can supply the declared version. |
| `elf-symbols` | Two or more characteristic function symbols are defined in the linked ELF. |
| `embedded-marker` | A printable release string identifies a possible library in an ELF or raw binary. |

The catalog hash ignores comments and ordinary formatting and preserves token boundaries, string and character literals, and preprocessor directive boundaries. Headers are evaluated for simple version declarations. Local patches outside the fingerprinted files and conditional compilation still require review.

`compiled-source` means the compilation database lists an implementation file. `source-inventory` means the library was found in a source tree. `artifact-indicator` identifies a component by artifact evidence alone. When source and artifact evidence agree on a library name, the artifact evidence can corroborate identity. Resolving the shipped version still requires the matching build inputs.

The CLI omits unknown and conflicting versions and their package URLs. Stripped, optimized, compressed, encrypted or marker-free images may yield an empty inventory. The CycloneDX output marks the inventory incomplete. Use authoritative build and supplier inputs to fill dependency coverage gaps.

## Add a release snapshot

Use a clean checkout of the release tag and verify its commit against the upstream repository before adding an entry. A matching release header is required. The bundled catalog runs automatically. An optional internal catalog adds entries for the same supported families.

```sh
fw-sbom catalog add --catalog company-catalog.json \
  --component freertos --source ./upstream/FreeRTOS-Kernel \
  --version 11.1.0 --commit dbf70559b27d39c1fdb68dfb9a32140b6a6777a0

fw-sbom scan --project-root ./firmware --catalog company-catalog.json \
  --name controller --version 1.4.2 --output controller.cdx.json
```

See the [catalog provenance](catalog/README.md) for bundled versions. CycloneDX library records carry the `fw-sbom:match-method`, `fw-sbom:confidence`, `fw-sbom:scope`, `fw-sbom:version-origin`, and `fw-sbom:upstream` properties. Hash matches also carry `fw-sbom:commit`. SPDX records carry the same evidence in package comments.

Run `cargo test --locked` to verify fingerprint normalization, compilation database handling, artifact validation, deterministic output and the catalog workflow.

[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) · [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3.1/)
