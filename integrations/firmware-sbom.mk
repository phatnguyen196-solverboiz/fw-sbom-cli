# Set FW_SBOM_NAME, FW_SBOM_VERSION and FW_SBOM_ELF in the including Makefile.
FW_SBOM ?= fw-sbom
FW_SBOM_ROOT ?= .
FW_SBOM_OUTPUT ?= firmware.cdx.json

.PHONY: sbom
sbom: $(FW_SBOM_ELF)
	"$(FW_SBOM)" scan --project-root "$(FW_SBOM_ROOT)" \
		$(if $(FW_SBOM_COMPILE_COMMANDS),--compile-commands "$(FW_SBOM_COMPILE_COMMANDS)") \
		--artifact "$(FW_SBOM_ELF)" --name "$(FW_SBOM_NAME)" \
		--version "$(FW_SBOM_VERSION)" --format cyclonedx --output "$(FW_SBOM_OUTPUT)"
