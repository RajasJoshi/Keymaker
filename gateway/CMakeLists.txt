# keymaker_gateway: the gateway agent core (docs/GATEWAY.md §2). No GLib, no
# radio: lifecycle, sessions, timers and the agent's files. The BlueZ /
# NetworkManager / D-Bus adapters and main() live in gateway/glib/.
add_library(keymaker_gateway
  src/agent.cpp
  src/files.cpp
)
add_library(keymaker::gateway ALIAS keymaker_gateway)
target_include_directories(keymaker_gateway PUBLIC include)
target_link_libraries(keymaker_gateway PUBLIC keymaker::core PRIVATE nlohmann_json::nlohmann_json)
keymaker_apply_safety(keymaker_gateway)

# keymaker-gateway (the daemon): GLib/GIO, libnm and libsystemd adapters.
# Built when those libraries are present (Linux gateways, CI); the agent core
# above builds everywhere.
find_package(PkgConfig)
if(PkgConfig_FOUND)
  pkg_check_modules(KEYMAKER_GIO IMPORTED_TARGET gio-2.0>=2.80 gio-unix-2.0>=2.80)
  pkg_check_modules(KEYMAKER_NM IMPORTED_TARGET libnm>=1.46)
  pkg_check_modules(KEYMAKER_SYSTEMD IMPORTED_TARGET libsystemd>=255)
endif()
option(KEYMAKER_GATEWAY_DAEMON "Build the keymaker-gateway daemon (needs gio, libnm, libsystemd)"
       ${KEYMAKER_GIO_FOUND})
if(KEYMAKER_GATEWAY_DAEMON AND NOT KEYMAKER_FUZZ)
  if(NOT (KEYMAKER_GIO_FOUND AND KEYMAKER_NM_FOUND AND KEYMAKER_SYSTEMD_FOUND))
    message(FATAL_ERROR "keymaker-gateway needs gio-2.0 >= 2.80, libnm >= 1.46 and libsystemd >= 255 "
                        "(Debian/Ubuntu: libglib2.0-dev libnm-dev libsystemd-dev), "
                        "or configure with -DKEYMAKER_GATEWAY_DAEMON=OFF")
  endif()
  # The adapters as a library, so tests can link them without main().
  add_library(keymaker_gateway_glib STATIC
    glib/bluez.cpp
    glib/glib.cpp
    glib/nm.cpp
    glib/regdomain.cpp
    glib/status.cpp
  )
  target_include_directories(keymaker_gateway_glib PUBLIC glib)
  target_link_libraries(keymaker_gateway_glib PUBLIC keymaker::gateway PkgConfig::KEYMAKER_GIO PkgConfig::KEYMAKER_NM
                        PkgConfig::KEYMAKER_SYSTEMD)
  keymaker_apply_safety(keymaker_gateway_glib)

  add_executable(keymaker-gateway glib/main.cpp)
  target_link_libraries(keymaker-gateway PRIVATE keymaker_gateway_glib)
  target_compile_definitions(keymaker-gateway PRIVATE KEYMAKER_VERSION="${PROJECT_VERSION}")
  keymaker_apply_safety(keymaker-gateway)
  install(TARGETS keymaker-gateway RUNTIME DESTINATION bin COMPONENT gateway)
endif()
