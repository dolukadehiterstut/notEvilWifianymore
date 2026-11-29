cmake_minimum_required(VERSION 3.16)

project(notEvilWifianymore
        VERSION 0.1.0
        DESCRIPTION "notEvilWifianymore - passive 802.11 wireless intrusion detection"
        LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NEWA_BUILD_TESTS "Build the GoogleTest suite" ON)
option(NEWA_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(NEWA_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)
option(NEWA_ENABLE_TSAN "Enable ThreadSanitizer" OFF)
option(NEWA_ENABLE_COVERAGE "Enable gcov coverage instrumentation" OFF)

function(newa_warnings target)
  target_compile_options(${target} PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Werror)
endfunction()

function(newa_sanitizers target)
  if(NEWA_ENABLE_ASAN)
    target_compile_options(${target} PRIVATE -fsanitize=address -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=address)
  endif()
  if(NEWA_ENABLE_UBSAN)
    target_compile_options(${target} PRIVATE -fsanitize=undefined -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=undefined)
  endif()
  if(NEWA_ENABLE_TSAN)
    target_compile_options(${target} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=thread)
  endif()
  if(NEWA_ENABLE_COVERAGE)
    target_compile_options(${target} PRIVATE --coverage -O0 -g)
    target_link_options(${target} PRIVATE --coverage)
  endif()
endfunction()

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
find_package(SQLite3 REQUIRED)
# FindSQLite3 has used SQLite::SQLite3 since CMake 3.14, while the
# SQLite3::SQLite3 spelling was only introduced in CMake 4.3. Honour the
# declared 3.16 minimum by selecting whichever imported target exists.
if(TARGET SQLite3::SQLite3)
  set(NEWA_SQLITE_TARGET SQLite3::SQLite3)
else()
  set(NEWA_SQLITE_TARGET SQLite::SQLite3)
endif()
pkg_check_modules(PCAP IMPORTED_TARGET REQUIRED libpcap)
pkg_check_modules(NL3 IMPORTED_TARGET REQUIRED libnl-3.0)
pkg_check_modules(NLGENL IMPORTED_TARGET REQUIRED libnl-genl-3.0)
pkg_check_modules(SECCOMP IMPORTED_TARGET REQUIRED libseccomp)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)
# Some vendored dependencies still declare very old minimum CMake versions.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
  FetchContent_Declare(nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3 GIT_SHALLOW TRUE)
  set(JSON_BuildTests OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(nlohmann_json)
endif()

find_package(spdlog QUIET)
if(NOT spdlog_FOUND)
  FetchContent_Declare(spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    GIT_TAG v1.14.1 GIT_SHALLOW TRUE)
  set(SPDLOG_BUILD_SHARED OFF CACHE INTERNAL "")
  set(SPDLOG_BUILD_EXAMPLE OFF CACHE INTERNAL "")
  set(SPDLOG_BUILD_TESTS OFF CACHE INTERNAL "")
  set(SPDLOG_INSTALL OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(spdlog)
endif()

find_package(CLI11 QUIET)
if(NOT CLI11_FOUND)
  FetchContent_Declare(CLI11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG v2.4.2 GIT_SHALLOW TRUE)
  set(CLI11_BUILD_TESTS OFF CACHE INTERNAL "")
  set(CLI11_BUILD_EXAMPLES OFF CACHE INTERNAL "")
  set(CLI11_INSTALL OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(CLI11)
endif()

find_package(yaml-cpp QUIET)
if(NOT yaml-cpp_FOUND)
  FetchContent_Declare(yaml_cpp
    GIT_REPOSITORY https://github.com/jbeder/yaml-cpp.git
    GIT_TAG 0.8.0 GIT_SHALLOW TRUE
    PATCH_COMMAND sh -c "sed -i '1i #include <cstdint>' <SOURCE_DIR>/src/emitterutils.cpp")
  set(YAML_CPP_BUILD_TESTS OFF CACHE INTERNAL "")
  set(YAML_CPP_BUILD_TOOLS OFF CACHE INTERNAL "")
  set(YAML_CPP_BUILD_CONTRIB OFF CACHE INTERNAL "")
  set(YAML_CPP_INSTALL OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(yaml_cpp)
endif()

set(NEWA_CORE_SOURCES
  src/core/log.cpp
  src/core/types.cpp
  src/core/privileges.cpp
  src/core/seccomp.cpp
  src/parse/radiotap.cpp
  src/parse/dot11.cpp
  src/parse/ies.cpp
  src/parse/frame.cpp
  src/capture/capture.cpp
  src/capture/channel_hopper.cpp
  src/baseline/baseline.cpp
  src/detect/detector_registry.cpp
  src/detect/et001.cpp
  src/detect/et002.cpp
  src/detect/et003.cpp
  src/detect/et004.cpp
  src/detect/et005.cpp
  src/detect/et006.cpp
  src/detect/et007.cpp
  src/detect/et008.cpp
  src/detect/da001.cpp
  src/detect/da002.cpp
  src/detect/da003.cpp
  src/detect/da004.cpp
  src/detect/da005.cpp
  src/alert/alert.cpp
  src/alert/alert_io.cpp
  src/alert/alert_manager.cpp
  src/alert/evidence.cpp
  src/alert/rules.cpp
  src/dashboard/dashboard.cpp
  src/integrations/integrations.cpp
  src/db/sqlite_history.cpp
  src/db/sqlite_sink.cpp
  src/trust/trust_score.cpp
  src/output/console.cpp
  src/output/jsonl.cpp
  src/app/config.cpp
  src/app/cli.cpp
  src/app/pipeline.cpp
  src/scenario/scenario.cpp
  src/validation/validation.cpp)

add_library(newa_core STATIC ${NEWA_CORE_SOURCES})
target_include_directories(newa_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(newa_core
  PUBLIC nlohmann_json::nlohmann_json spdlog::spdlog CLI11::CLI11 yaml-cpp
         ${NEWA_SQLITE_TARGET} Threads::Threads PkgConfig::PCAP PkgConfig::NL3 PkgConfig::NLGENL
         PkgConfig::SECCOMP)
newa_warnings(newa_core)
newa_sanitizers(newa_core)

add_executable(notevilwifianymore src/main.cpp)
set_target_properties(notevilwifianymore PROPERTIES OUTPUT_NAME notevilwifianymore)
target_link_libraries(notevilwifianymore PRIVATE newa_core)
newa_warnings(notevilwifianymore)
newa_sanitizers(notevilwifianymore)

include(GNUInstallDirs)
set(NEWA_INSTALL_DOCDIR ${CMAKE_INSTALL_DATADIR}/doc/notevilwifianymore)
set(NEWA_INSTALL_LICENSEDIR ${CMAKE_INSTALL_DATADIR}/licenses/notevilwifianymore)
install(TARGETS notevilwifianymore RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES README.md CHANGELOG.md SECURITY.md DESTINATION ${NEWA_INSTALL_DOCDIR})
install(FILES docs/ARCHITECTURE.md docs/RELEASING.md docs/SCHEMA.md
        DESTINATION ${NEWA_INSTALL_DOCDIR})
install(FILES LICENSE DESTINATION ${NEWA_INSTALL_LICENSEDIR})
install(FILES config/rules.example.yaml
        DESTINATION ${CMAKE_INSTALL_DATADIR}/notevilwifianymore)

if(NEWA_BUILD_TESTS)
  enable_testing()
  find_package(GTest QUIET)
  if(NOT GTest_FOUND)
    FetchContent_Declare(googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG v1.14.0 GIT_SHALLOW TRUE)
    set(gtest_force_shared_crt ON CACHE INTERNAL "")
    FetchContent_MakeAvailable(googletest)
  endif()
  add_subdirectory(tests)
endif()
