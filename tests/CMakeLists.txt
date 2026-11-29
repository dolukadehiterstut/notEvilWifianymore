add_executable(newa_tests
  test_radiotap.cpp
  test_dot11.cpp
  test_ies.cpp
  test_frame.cpp
  test_detectors.cpp
  test_baseline.cpp
  test_alert.cpp
  test_config.cpp
  test_phase2a.cpp
  test_sqlite_history.cpp
  test_seccomp.cpp
  test_pcap.cpp
  test_scenario.cpp
  test_phase3c.cpp
  test_phase4.cpp
  test_phase5.cpp)

target_include_directories(newa_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(newa_tests PRIVATE
  NEWA_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(newa_tests PRIVATE newa_core GTest::gtest_main)
newa_warnings(newa_tests)
newa_sanitizers(newa_tests)

include(GoogleTest)
gtest_discover_tests(newa_tests)

find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_test(NAME packaging-tests
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_packaging.py)
set_tests_properties(packaging-tests PROPERTIES
  ENVIRONMENT "NEWA_REPO_ROOT=${CMAKE_SOURCE_DIR};NEWA_RELEASE_SCRIPT=${CMAKE_SOURCE_DIR}/tools/release_artifacts.py"
  WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
