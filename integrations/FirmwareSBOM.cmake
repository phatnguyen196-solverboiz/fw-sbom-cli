include_guard(GLOBAL)

function(add_firmware_sbom target)
  cmake_parse_arguments(SBOM "" "PROJECT_ROOT;NAME;VERSION;OUTPUT;EXECUTABLE;COMPILE_COMMANDS" "" ${ARGN})
  if(NOT TARGET "${target}")
    message(FATAL_ERROR "add_firmware_sbom requires an existing firmware target")
  endif()
  if(NOT SBOM_NAME OR NOT SBOM_VERSION)
    message(FATAL_ERROR "Set NAME and VERSION to the shipped firmware identity")
  endif()
  if(NOT SBOM_EXECUTABLE)
    find_program(SBOM_EXECUTABLE NAMES fw-sbom REQUIRED)
  endif()
  if(NOT SBOM_PROJECT_ROOT)
    set(SBOM_PROJECT_ROOT "${PROJECT_SOURCE_DIR}")
  endif()
  if(NOT SBOM_OUTPUT)
    set(SBOM_OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${target}.cdx.json")
  endif()
  cmake_path(ABSOLUTE_PATH SBOM_OUTPUT BASE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}" NORMALIZE)
  cmake_path(GET SBOM_OUTPUT PARENT_PATH sbom_dir)
  set(compile_database_args)
  if(SBOM_COMPILE_COMMANDS)
    list(APPEND compile_database_args --compile-commands "${SBOM_COMPILE_COMMANDS}")
  endif()
  add_custom_target("${target}_sbom" ALL
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${sbom_dir}"
    COMMAND "${SBOM_EXECUTABLE}" scan --project-root "${SBOM_PROJECT_ROOT}"
      ${compile_database_args} --artifact "$<TARGET_FILE:${target}>"
      --name "${SBOM_NAME}" --version "${SBOM_VERSION}"
      --format cyclonedx --output "${SBOM_OUTPUT}"
    DEPENDS "${target}"
    BYPRODUCTS "${SBOM_OUTPUT}"
    VERBATIM
  )
endfunction()
