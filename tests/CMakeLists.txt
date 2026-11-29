find_package(GTest REQUIRED)
find_package(Threads REQUIRED)

add_executable(keymaker_tests
  unit/test_base64.cpp
  unit/test_e2e.cpp
  unit/test_engine.cpp
  unit/test_receipts.cpp
  unit/test_factory.cpp
  unit/test_gateway.cpp
  unit/test_gateway_files.cpp
  unit/test_spake2plus.cpp
  unit/test_session.cpp
  unit/test_vectors.cpp
)
target_link_libraries(keymaker_tests PRIVATE keymaker::core keymaker::link keymaker::gateway keymaker::cli GTest::gtest_main
                      nlohmann_json::nlohmann_json OpenSSL::Crypto Threads::Threads)
target_compile_definitions(keymaker_tests PRIVATE KEYMAKER_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
keymaker_apply_safety(keymaker_tests)
# Test code: GoogleTest macros expand to constructs the strictest checks dislike.
target_compile_options(keymaker_tests PRIVATE -Wno-unsafe-buffer-usage -Wno-global-constructors
                       -Wno-missing-prototypes -Wno-shadow-field-in-constructor)
set_target_properties(keymaker_tests PROPERTIES CXX_CLANG_TIDY "")

include(GoogleTest)
gtest_discover_tests(keymaker_tests DISCOVERY_TIMEOUT 60 PROPERTIES TIMEOUT 120)

# The status service on a private D-Bus session bus (docs/GATEWAY.md §12).
# Needs the daemon's adapters and dbus-run-session. Not under ThreadSanitizer:
# GDBus runs a worker thread inside uninstrumented GLib, which TSan cannot see.
if(TARGET keymaker_gateway_glib AND NOT KEYMAKER_SANITIZERS MATCHES "thread")
  find_program(KEYMAKER_DBUS_RUN_SESSION dbus-run-session)
  if(KEYMAKER_DBUS_RUN_SESSION)
    add_executable(keymaker_dbus_tests unit/test_status_service.cpp)
    target_link_libraries(keymaker_dbus_tests PRIVATE keymaker_gateway_glib GTest::gtest_main)
    keymaker_apply_safety(keymaker_dbus_tests)
    target_compile_options(keymaker_dbus_tests PRIVATE -Wno-unsafe-buffer-usage -Wno-global-constructors
                           -Wno-missing-prototypes)
    set_target_properties(keymaker_dbus_tests PROPERTIES CXX_CLANG_TIDY "")
    add_test(NAME GatewayDbus.StatusService COMMAND ${KEYMAKER_DBUS_RUN_SESSION} -- $<TARGET_FILE:keymaker_dbus_tests>)
    # GLib keeps type-system allocations until exit by design; LeakSanitizer
    # would report them. Leaks in Keymaker's own code are covered by keymaker_tests.
    set_tests_properties(GatewayDbus.StatusService PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0" TIMEOUT 60)
  else()
    message(STATUS "dbus-run-session not found: skipping the D-Bus status service test")
  endif()
endif()

# The Python test configurator (tests/hw/provision.py, built on the independent
# Python reference) provisions the real gateway agent over the simulated link
# (tests/sim/sim_gateway.cpp): checks the hardware test client against the
# C++ agent before any Pi is involved (docs/GATEWAY.md §12).
add_executable(keymaker_sim_gateway sim/sim_gateway.cpp)
target_link_libraries(keymaker_sim_gateway PRIVATE keymaker::gateway keymaker::link)
target_compile_definitions(keymaker_sim_gateway PRIVATE KEYMAKER_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
keymaker_apply_safety(keymaker_sim_gateway)
set_target_properties(keymaker_sim_gateway PROPERTIES CXX_CLANG_TIDY "")
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  execute_process(COMMAND ${Python3_EXECUTABLE} -c "import cryptography" RESULT_VARIABLE KEYMAKER_PY_CRYPTO
                  OUTPUT_QUIET ERROR_QUIET)
endif()
if(Python3_FOUND AND KEYMAKER_PY_CRYPTO EQUAL 0)
  add_test(NAME Gateway.PythonConfiguratorOverSim
           COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/hw/run_sim_e2e.py $<TARGET_FILE:keymaker_sim_gateway>)
  set_tests_properties(Gateway.PythonConfiguratorOverSim PROPERTIES TIMEOUT 120)
else()
  message(STATUS "python3 with cryptography not found: skipping Gateway.PythonConfiguratorOverSim")
endif()

# The keymaker binary end to end (Stage 4): JSON mode against the real agent,
# factory personalize, no secrets in arguments or events (tests/cli/run_cli_e2e.py).
if(TARGET keymaker AND Python3_FOUND)
  add_test(NAME Cli.EndToEnd
           COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/cli/run_cli_e2e.py $<TARGET_FILE:keymaker>
                   $<TARGET_FILE:keymaker_sim_gateway>)
  set_tests_properties(Cli.EndToEnd PROPERTIES TIMEOUT 180)
endif()

# The GUI's JobDriver against the real keymaker and agent, without GTK or a
# display (tests/gui/run_gui_driver.py, CONFIGURATOR §10.4).
if(TARGET keymaker AND Python3_FOUND)
  add_test(NAME Gui.Driver
           COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/gui/run_gui_driver.py $<TARGET_FILE:keymaker>
                   $<TARGET_FILE:keymaker_sim_gateway>)
  set_tests_properties(Gui.Driver PROPERTIES TIMEOUT 120)
endif()
