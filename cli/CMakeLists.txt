# keymaker: the configurator (ARCHITECTURE §2, CONFIGURATOR.md).
#
#   keymaker_cli      the provisioning engine, message catalogue, receipts and
#                     the simulated radio: no GLib, builds everywhere, tested in CI
#   keymaker          the command-line program: wizard, JSON mode,
#                     `factory personalize`; the BlueZ radio (cli/bluez/) when
#                     gio is available
add_library(keymaker_cli
  src/catalogue.cpp
  src/engine.cpp
  src/receipts.cpp
  src/sim_radio.cpp
)
add_library(keymaker::cli ALIAS keymaker_cli)
target_include_directories(keymaker_cli PUBLIC include)
target_link_libraries(keymaker_cli PUBLIC keymaker::core keymaker::link PRIVATE nlohmann_json::nlohmann_json)
keymaker_apply_safety(keymaker_cli)

if(NOT KEYMAKER_FUZZ)
  find_package(PkgConfig)
  if(PkgConfig_FOUND)
    pkg_check_modules(KEYMAKER_CLI_GIO IMPORTED_TARGET gio-2.0>=2.80)
  endif()
  add_executable(keymaker main.cpp)
  target_link_libraries(keymaker PRIVATE keymaker::cli keymaker::compute nlohmann_json::nlohmann_json)
  target_compile_definitions(keymaker PRIVATE KEYMAKER_VERSION="${PROJECT_VERSION}"
                             KEYMAKER_SOURCE_CA="${PROJECT_SOURCE_DIR}/demo/pki/teton-demo-root-ca.crt")
  if(KEYMAKER_CLI_GIO_FOUND)
    target_sources(keymaker PRIVATE bluez/bluez_radio.cpp)
    target_include_directories(keymaker PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(keymaker PRIVATE PkgConfig::KEYMAKER_CLI_GIO)
    target_compile_definitions(keymaker PRIVATE KEYMAKER_HAVE_BLUEZ=1)
  else()
    message(STATUS "gio-2.0 not found: keymaker builds without BlueZ (simulated link only)")
  endif()
  keymaker_apply_safety(keymaker)
  install(TARGETS keymaker RUNTIME DESTINATION bin COMPONENT configurator)
endif()
