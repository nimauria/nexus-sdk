cmake_minimum_required(VERSION 3.16)
project(nexus_client VERSION 0.1.0 LANGUAGES C CXX)

# Default to building tests only when this is the top-level project, so
# consumers (e.g. add_subdirectory from the Xenon launcher) get just the library.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(_nexus_top_level ON)
else()
  set(_nexus_top_level OFF)
endif()

option(NEXUS_CLIENT_BUILD_TESTS "Build the nexus_client test executable" ${_nexus_top_level})
option(NEXUS_CLIENT_WARNINGS_AS_ERRORS "Treat warnings in SDK sources as errors" ${_nexus_top_level})
option(NEXUS_CLIENT_BUILD_CURL_EXAMPLE "Build the libcurl example (only if libcurl is found)" ${_nexus_top_level})
set(NEXUS_CLIENT_NLOHMANN_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    CACHE PATH "Directory containing nlohmann/json.hpp (defaults to the vendored copy)")
set(NEXUS_CLIENT_FIXTURES_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../fixtures/interop"
    CACHE PATH "Interop fixtures (fixtures/interop in the nexus-sdk repository)")

# --- Monocypher (vendored C, CC0/BSD-2): Ed25519 verification ----------------
add_library(nexus_monocypher STATIC
  third_party/monocypher/monocypher.c
  third_party/monocypher/monocypher-ed25519.c)
set_target_properties(nexus_monocypher PROPERTIES
  C_STANDARD 99 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
target_include_directories(nexus_monocypher SYSTEM PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party>)

# --- SDK warnings ------------------------------------------------------------
add_library(nexus_client_warnings INTERFACE)
if(MSVC)
  target_compile_options(nexus_client_warnings INTERFACE /W4 /permissive- /EHsc /utf-8 /Zc:__cplusplus)
  if(NEXUS_CLIENT_WARNINGS_AS_ERRORS)
    target_compile_options(nexus_client_warnings INTERFACE /WX)
  endif()
else()
  target_compile_options(nexus_client_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor -Wold-style-cast -Wcast-align
    -Wunused -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2)
  if(NEXUS_CLIENT_WARNINGS_AS_ERRORS)
    target_compile_options(nexus_client_warnings INTERFACE -Werror)
  endif()
endif()

# --- Library -----------------------------------------------------------------
add_library(nexus_client STATIC
  src/canonical_json.cpp
  src/client.cpp
  src/common.cpp
  src/crypto.cpp
  src/http_util.cpp
  src/keys.cpp
  src/licensing.cpp
  src/lockdown.cpp
  src/tuf.cpp
  src/update_client.cpp
  src/update_plan.cpp
  src/verify.cpp
  src/version.cpp)
add_library(nexus::client ALIAS nexus_client)
target_compile_features(nexus_client PUBLIC cxx_std_17)
set_target_properties(nexus_client PROPERTIES CXX_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
target_include_directories(nexus_client
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_include_directories(nexus_client SYSTEM PUBLIC
  $<BUILD_INTERFACE:${NEXUS_CLIENT_NLOHMANN_INCLUDE_DIR}>)
target_include_directories(nexus_client SYSTEM PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_link_libraries(nexus_client PRIVATE nexus_monocypher $<BUILD_INTERFACE:nexus_client_warnings>)
if(WIN32)
  # BCryptGenRandom (installation keys, nonces) and the owner-only file DACL.
  target_link_libraries(nexus_client PRIVATE bcrypt advapi32)
endif()

install(TARGETS nexus_client nexus_monocypher ARCHIVE DESTINATION lib)
install(DIRECTORY include/nexus DESTINATION include)

# --- Tests -------------------------------------------------------------------
if(NEXUS_CLIENT_BUILD_TESTS)
  enable_testing()
  add_executable(nexus_client_tests
    tests/main.cpp
    tests/test_crypto.cpp
    tests/test_canonical.cpp
    tests/test_tuf.cpp
    tests/test_update.cpp
    tests/test_licensing.cpp
    tests/test_lockdown.cpp
    tests/test_client.cpp
    tests/test_verify.cpp)
  target_link_libraries(nexus_client_tests PRIVATE nexus_client nexus_client_warnings)
  target_include_directories(nexus_client_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_compile_definitions(nexus_client_tests PRIVATE
    NEXUS_CLIENT_FIXTURES_DIR="${NEXUS_CLIENT_FIXTURES_DIR}")
  add_test(NAME nexus_client_tests COMMAND nexus_client_tests "${NEXUS_CLIENT_FIXTURES_DIR}")
endif()

# --- Optional libcurl example (never required by the core or the tests) -------
if(NEXUS_CLIENT_BUILD_CURL_EXAMPLE)
  find_package(CURL QUIET)
  if(CURL_FOUND)
    add_executable(nexus_curl_check examples/curl_check.cpp)
    target_link_libraries(nexus_curl_check PRIVATE nexus_client CURL::libcurl nexus_client_warnings)
    message(STATUS "nexus_client: libcurl found, building examples/curl_check.cpp")
  else()
    message(STATUS "nexus_client: libcurl not found, skipping the curl example")
  endif()
endif()
