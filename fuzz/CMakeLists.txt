# libFuzzer targets (configure with the `fuzz` preset).
# Every Keymaker target gets -fsanitize=fuzzer-no-link (coverage) from the top
# level; only the fuzzer executables link the libFuzzer runtime.
set(KEYMAKER_FUZZ_TARGETS
  fuzz_chunk
  fuzz_text
  fuzz_messages
  fuzz_cert
  fuzz_profile
  fuzz_device_raw
  fuzz_device_session
  fuzz_configurator
  fuzz_receipt
)
foreach(name IN LISTS KEYMAKER_FUZZ_TARGETS)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE keymaker::core nlohmann_json::nlohmann_json)
  if(name STREQUAL "fuzz_receipt")
    target_link_libraries(${name} PRIVATE keymaker::cli)
  endif()
  target_compile_definitions(${name} PRIVATE KEYMAKER_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
  keymaker_apply_safety(${name})
  target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
  target_link_options(${name} PRIVATE -fsanitize=fuzzer)
  # The harnesses use .value() and abort() on purpose: a harness failure must crash.
  target_compile_options(${name} PRIVATE -Wno-exit-time-destructors -Wno-global-constructors)
  set_target_properties(${name} PROPERTIES CXX_CLANG_TIDY "")
endforeach()
