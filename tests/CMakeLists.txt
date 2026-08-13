# Unit tests: a small dependency-free test harness (see unit/TestFramework.hpp)
# linked directly against lpa_core, so tests exercise the real
# implementation without going through the CLI.
add_executable(lpa_unit_tests
  unit/main.cpp
  unit/test_mode.cpp
  unit/test_ownership.cpp
  unit/test_exclusions.cpp
  unit/test_knownpaths.cpp
  unit/test_analyzer.cpp
  unit/test_recommendations.cpp
  unit/test_report.cpp
  unit/test_json.cpp
  unit/test_cli.cpp
  unit/test_scanner.cpp
  unit/test_acl.cpp
)
target_link_libraries(lpa_unit_tests PRIVATE lpa_core)
target_include_directories(lpa_unit_tests PRIVATE unit)
if(LPA_ENABLE_WARNINGS)
  target_compile_options(lpa_unit_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME unit_tests COMMAND lpa_unit_tests)

# Integration tests: drive the *compiled* linux-permission-auditor binary
# against controlled temporary filesystem fixtures.
add_test(NAME integration_tests
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/integration/run_integration_tests.sh
          $<TARGET_FILE:linux-permission-auditor>)
