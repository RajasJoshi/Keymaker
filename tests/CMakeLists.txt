find_package(GTest REQUIRED)
find_package(Threads REQUIRED)

add_executable(keymaker_tests
  unit/test_base64.cpp
  unit/test_e2e.cpp
  unit/test_spake2plus.cpp
  unit/test_session.cpp
  unit/test_vectors.cpp
)
target_link_libraries(keymaker_tests PRIVATE keymaker::core keymaker::link GTest::gtest_main
                      nlohmann_json::nlohmann_json OpenSSL::Crypto Threads::Threads)
target_compile_definitions(keymaker_tests PRIVATE KEYMAKER_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
keymaker_apply_safety(keymaker_tests)
# Test code: GoogleTest macros expand to constructs the strictest checks dislike.
target_compile_options(keymaker_tests PRIVATE -Wno-unsafe-buffer-usage -Wno-global-constructors
                       -Wno-missing-prototypes -Wno-shadow-field-in-constructor)
set_target_properties(keymaker_tests PROPERTIES CXX_CLANG_TIDY "")

include(GoogleTest)
gtest_discover_tests(keymaker_tests DISCOVERY_TIMEOUT 60 PROPERTIES TIMEOUT 120)
