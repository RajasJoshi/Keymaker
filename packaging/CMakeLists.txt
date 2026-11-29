# Two .deb packages, one per device (docs/GATEWAY.md §13.1), built with CPack:
#   cmake --preset release -DKEYMAKER_PACKAGE_SUFFIX=debian13
#   cmake --build --preset release
#   (cd build/release && cpack -G DEB)
#
#   teton-gateway  the Teton gateway: the agent, its systemd/D-Bus/polkit files,
#                  and the common DEMO identity. One package per distribution
#                  and architecture: a build on Debian 13 does not run on
#                  Ubuntu 24.04 (newer glibc), so CI builds each in its own container.
#   keymaker       the provisioning device: the `keymaker` CLI (wizard, JSON
#                  mode, --loop, verify-receipts, export-csv, factory
#                  personalize), keymaker-gui, the menu entries, and the Python test
#                  configurator `keymaker-provision` kept for hardware tests.
#                  Built per distribution and architecture, like teton-gateway
#                  (owner's decision 2026-11-29). Releases: docs/RELEASE.md.

set(KEYMAKER_PACKAGE_SUFFIX "" CACHE STRING "Distribution tag in the package version, e.g. debian13 or ubuntu24.04")

# ---------------------------------------------------------------- keymaker (provisioning device)
set(C ${CMAKE_CURRENT_SOURCE_DIR}/configurator)
install(PROGRAMS ${C}/keymaker-provision DESTINATION bin COMPONENT configurator)
install(FILES ${PROJECT_SOURCE_DIR}/tests/hw/provision.py ${PROJECT_SOURCE_DIR}/tests/hw/bluez_agent.py
              ${PROJECT_SOURCE_DIR}/tests/vectors/generate.py
              ${PROJECT_SOURCE_DIR}/tests/vectors/spake2plus.py ${PROJECT_SOURCE_DIR}/demo/pki/teton-demo-root-ca.crt
        DESTINATION share/keymaker COMPONENT configurator)
install(FILES ${PROJECT_SOURCE_DIR}/LICENSE DESTINATION share/doc/keymaker COMPONENT configurator)
# Technician GUI (docs/CONFIGURATOR.md §10) and the menu entries (docs/RELEASE.md §5):
# "Keymaker" opens the GUI, "Keymaker (terminal)" the wizard in a terminal.
install(PROGRAMS ${C}/keymaker-gui DESTINATION bin COMPONENT configurator)
install(FILES ${PROJECT_SOURCE_DIR}/gui/keymaker_gui.py DESTINATION share/keymaker COMPONENT configurator)
install(FILES ${C}/com.example.Keymaker.desktop ${C}/keymaker-terminal.desktop DESTINATION share/applications
        COMPONENT configurator)
install(PROGRAMS ${C}/keymaker-desktop DESTINATION share/keymaker COMPONENT configurator)
install(FILES ${C}/keymaker.svg DESTINATION share/icons/hicolor/scalable/apps COMPONENT configurator)
set(components configurator)

# ---------------------------------------------------------------- teton-gateway
if(TARGET keymaker-gateway)
  set(G ${CMAKE_CURRENT_SOURCE_DIR}/gateway)
  install(FILES ${G}/keymaker-gateway.service ${G}/keymaker-provisioned.target DESTINATION lib/systemd/system
          COMPONENT gateway)
  install(FILES ${G}/bluetooth-keymaker.conf DESTINATION lib/systemd/system/bluetooth.service.d RENAME keymaker.conf
          COMPONENT gateway)
  install(FILES ${G}/keymaker-gateway.sysusers DESTINATION lib/sysusers.d RENAME keymaker-gateway.conf
          COMPONENT gateway)
  install(FILES ${G}/com.example.Keymaker1.conf DESTINATION share/dbus-1/system.d COMPONENT gateway)
  install(FILES ${G}/50-keymaker-gateway.rules DESTINATION share/polkit-1/rules.d COMPONENT gateway)
  install(FILES ${G}/bluetooth-main.conf DESTINATION share/teton-gateway COMPONENT gateway)
  install(FILES ${PROJECT_SOURCE_DIR}/docs/GATEWAY.md ${PROJECT_SOURCE_DIR}/LICENSE
          DESTINATION share/doc/teton-gateway COMPONENT gateway)
  install(FILES ${G}/gateway.conf DESTINATION /etc/keymaker COMPONENT gateway)

  # DEMO identity, common to every gateway (Teton-3F9A2C, setup code 48213-90756):
  # the public vector certificate and key, and the SPAKE2+ record taken from the
  # reference vectors, so the package needs no Python and derives nothing.
  # postinst copies it to /var/lib/keymaker/identity only if no identity exists.
  # Production gateways get a unique identity from the factory instead (§13.1).
  file(READ ${PROJECT_SOURCE_DIR}/tests/vectors/handshake_v1.json vectors)
  string(JSON demo_id GET "${vectors}" device_id)
  string(JSON demo_w0 GET "${vectors}" w0_hex)
  string(JSON demo_L GET "${vectors}" L_hex)
  set(D ${CMAKE_CURRENT_BINARY_DIR}/demo-identity)
  file(WRITE ${D}/device-id "${demo_id}\n")
  file(WRITE ${D}/verifier.json "{\"v\":1,\"w0\":\"${demo_w0}\",\"L\":\"${demo_L}\"}")
  set(demo_dest share/teton-gateway/demo-identity)
  set(demo_perms PERMISSIONS OWNER_READ OWNER_WRITE) # root-only in /usr/share; postinst hands copies to keymaker
  install(FILES ${D}/device-id ${D}/verifier.json DESTINATION ${demo_dest} ${demo_perms} COMPONENT gateway)
  install(FILES ${PROJECT_SOURCE_DIR}/tests/vectors/vector-device.crt DESTINATION ${demo_dest} RENAME device.crt
          ${demo_perms} COMPONENT gateway)
  install(FILES ${PROJECT_SOURCE_DIR}/tests/vectors/vector-device.key DESTINATION ${demo_dest} RENAME device.key
          ${demo_perms} COMPONENT gateway)
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/conffiles "/etc/keymaker/gateway.conf\n")
  list(APPEND components gateway)
endif()

# ---------------------------------------------------------------- CPack
set(CPACK_GENERATOR DEB)
set(CPACK_DEB_COMPONENT_INSTALL ON)
set(CPACK_COMPONENTS_ALL ${components})
set(CPACK_COMPONENTS_GROUPING IGNORE)
set(CPACK_PACKAGE_NAME keymaker)
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGING_INSTALL_PREFIX /usr)
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Keymaker demo <keymaker@example.com>")
set(CPACK_DEBIAN_PACKAGE_SECTION net)
if(KEYMAKER_PACKAGE_SUFFIX)
  set(CPACK_DEBIAN_PACKAGE_VERSION "${PROJECT_VERSION}~${KEYMAKER_PACKAGE_SUFFIX}")
endif()
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)

set(CPACK_DEBIAN_GATEWAY_PACKAGE_NAME teton-gateway)
set(CPACK_DEBIAN_GATEWAY_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_GATEWAY_PACKAGE_DEPENDS "bluez, network-manager, dbus, polkitd, systemd")
set(CPACK_DEBIAN_GATEWAY_PACKAGE_CONTROL_EXTRA ${CMAKE_CURRENT_SOURCE_DIR}/gateway/postinst
    ${CMAKE_CURRENT_SOURCE_DIR}/gateway/prerm ${CMAKE_CURRENT_SOURCE_DIR}/gateway/postrm
    ${CMAKE_CURRENT_BINARY_DIR}/conffiles)
set(CPACK_DEBIAN_GATEWAY_DESCRIPTION
    "Teton gateway: Keymaker BLE Wi-Fi provisioning agent (DEMO)\n"
    " Advertises over Bluetooth Low Energy while unprovisioned, runs the Keymaker\n"
    " provisioning protocol (SPAKE2+ with a device certificate, AES-256-GCM records)\n"
    " and hands the received Wi-Fi credentials to NetworkManager. Ships one common,\n"
    " public demo identity (Teton-3F9A2C, setup code 48213-90756); never use it\n"
    " outside a lab.")

set(CPACK_DEBIAN_CONFIGURATOR_PACKAGE_NAME keymaker)
set(CPACK_DEBIAN_CONFIGURATOR_PACKAGE_SHLIBDEPS ON)
# bluez: the CLI talks to bluetoothd; the python3 packages are for keymaker-provision.
set(CPACK_DEBIAN_CONFIGURATOR_PACKAGE_DEPENDS "bluez, python3, python3-cryptography, python3-bleak, python3-dbus-fast")
# keymaker-gui (GTK 4 through PyGObject); the CLI works without them, apt installs Recommends by default.
set(CPACK_DEBIAN_CONFIGURATOR_PACKAGE_RECOMMENDS "python3-gi, gir1.2-gtk-4.0")
set(CPACK_DEBIAN_CONFIGURATOR_DESCRIPTION
    "Keymaker provisioning device: Wi-Fi setup for Teton gateways over BLE (DEMO)\n"
    " keymaker sends Wi-Fi credentials to a Teton gateway over Bluetooth Low Energy\n"
    " with the Keymaker protocol (SPAKE2+ with the setup code from the label,\n"
    " device certificate check, AES-256-GCM records): a guided wizard, a JSON mode\n"
    " for scripts, batches with signed receipts (verify-receipts, export-csv),\n"
    " `keymaker factory personalize` for new gateway identities, keymaker-gui\n"
    " (a GTK 4 technician GUI over the JSON mode) and desktop menu entries.\n"
    " Also ships keymaker-provision, the Python hardware-test client.")
include(CPack)
