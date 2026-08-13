cmake_minimum_required(VERSION 3.16)

project(linux-permission-auditor
  VERSION 1.0.0
  DESCRIPTION "Read-only Linux filesystem permission, ownership and special-bit auditor"
  LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "linux-permission-auditor only supports Linux (uses /proc/self/mountinfo, POSIX ACLs, etc.)")
endif()

option(LPA_WITH_ACL "Build with POSIX ACL support via libacl" ON)
option(LPA_BUILD_TESTS "Build unit and integration tests" ON)
option(LPA_ENABLE_WARNINGS "Build with -Wall -Wextra -Wpedantic" ON)

add_library(lpa_core STATIC
  src/permissions/Mode.cpp
  src/permissions/Ownership.cpp
  src/filesystem/MountTable.cpp
  src/filesystem/Exclusions.cpp
  src/filesystem/Scanner.cpp
  src/analysis/Finding.cpp
  src/analysis/KnownPaths.cpp
  src/analysis/Analyzer.cpp
  src/analysis/Report.cpp
  src/analysis/Pipeline.cpp
  src/recommendations/Recommendations.cpp
  src/output/JsonWriter.cpp
  src/output/TextFormatter.cpp
  src/output/JsonFormatter.cpp
  src/output/MarkdownFormatter.cpp
  src/cli/Cli.cpp
  src/cli/FilesCommand.cpp
)

target_include_directories(lpa_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

if(LPA_ENABLE_WARNINGS)
  target_compile_options(lpa_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# --- POSIX ACL support -------------------------------------------------
find_path(LPA_ACL_INCLUDE_DIR sys/acl.h)
find_library(LPA_ACL_LIBRARY acl)

if(LPA_WITH_ACL AND LPA_ACL_INCLUDE_DIR AND LPA_ACL_LIBRARY)
  message(STATUS "linux-permission-auditor: building with POSIX ACL support (libacl)")
  target_sources(lpa_core PRIVATE src/acl/AclLibacl.cpp)
  target_link_libraries(lpa_core PUBLIC ${LPA_ACL_LIBRARY})
  set(LPA_ACL_ENABLED TRUE)
else()
  if(LPA_WITH_ACL)
    message(WARNING "linux-permission-auditor: libacl/sys/acl.h not found, building WITHOUT POSIX ACL support")
  else()
    message(STATUS "linux-permission-auditor: POSIX ACL support disabled (LPA_WITH_ACL=OFF)")
  endif()
  target_sources(lpa_core PRIVATE src/acl/AclUnsupported.cpp)
  set(LPA_ACL_ENABLED FALSE)
endif()

add_executable(linux-permission-auditor src/main.cpp)
target_link_libraries(linux-permission-auditor PRIVATE lpa_core)
if(LPA_ENABLE_WARNINGS)
  target_compile_options(linux-permission-auditor PRIVATE -Wall -Wextra -Wpedantic)
endif()

install(TARGETS linux-permission-auditor RUNTIME DESTINATION bin)
install(FILES man/linux-permission-auditor.1 DESTINATION share/man/man1)

if(LPA_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

message(STATUS "linux-permission-auditor ${PROJECT_VERSION} configured (ACL support: ${LPA_ACL_ENABLED})")
