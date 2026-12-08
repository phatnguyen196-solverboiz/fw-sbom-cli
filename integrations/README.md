# Firmware build integration

Run `fw-sbom` on the build host after compilation. Preserve the unstripped ELF as a release artifact when available. The scanner uses the ELF for evidence of library symbols and the compilation database for evidence of translation units. With LTO, stripped binaries, compressed images, SDK files outside the project root, or generated dependency layouts, review the inventory alongside linker maps and SDK manifests.

## CMake and STM32CubeMX CMake projects

Use CMake 3.20 or later. Configure with `cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` to generate `compile_commands.json` with a single-configuration Ninja or Makefile generator. Add the snippet after the firmware executable, replacing `firmware.elf` with the CMake target name.

```cmake
include(path/to/FirmwareSBOM.cmake)
add_firmware_sbom(firmware.elf
  PROJECT_ROOT "${CMAKE_SOURCE_DIR}"
  NAME "Pump Controller"
  VERSION "2.4.0"
  COMPILE_COMMANDS "${CMAKE_BINARY_DIR}/compile_commands.json"
)
```

Omit `COMPILE_COMMANDS` for generators that skip the database. `cmake --build build --target firmware.elf_sbom` regenerates the inventory explicitly.

## GNU Make and STM32CubeIDE

Include `firmware-sbom.mk` after defining the variables below. `make sbom` builds the ELF and exports the SBOM.

```make
FW_SBOM_NAME = Pump Controller
FW_SBOM_VERSION = 2.4.0
FW_SBOM_ELF = build/firmware.elf
FW_SBOM_OUTPUT = build/firmware.cdx.json
include path/to/firmware-sbom.mk
```

For a CubeIDE-managed build, put the command below in the project's post-build step. Set the project path and output paths for the active build configuration.

```sh
fw-sbom scan --project-root /path/to/project --artifact ./firmware.elf --name pump-controller --version 2.4.0 --format cyclonedx --output ./firmware.cdx.json
```

## ESP-IDF

From your firmware project, run the scanner after the SDK build. Replace `build/sensor-hub.elf` with the project ELF. Keep ESP-IDF's component and SDK version manifests as additional inventory evidence.

```sh
idf.py build
fw-sbom scan --project-root . --compile-commands build/compile_commands.json --artifact build/sensor-hub.elf --name sensor-hub --version 2.4.0 --format cyclonedx --output build/sensor-hub.cdx.json
```

## Binary input

Use `--artifact firmware.elf` or `--artifact firmware.bin`. The ELF can carry symbols. Raw `.bin` evidence is restricted to stable visible markers. Keep the source and build records for dependable component version attribution.
