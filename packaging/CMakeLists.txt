# Two .deb packages, one per device (docs/COMPUTE.md §13.1), built with CPack:
#   cmake --preset release -DKEYMAKER_PACKAGE_SUFFIX=debian13
#   cmake --build --preset release
#   (cd build/release && cpack -G DEB)
#
#   teton-compute  the Teton compute: the agent, its systemd/D-Bus/polkit files,
#                  and the common DEMO identity. One package per distribution
#                  and architecture: a build on Debian 13 does not run on
#                  Ubuntu 24.04 (newer glibc), so CI builds each in its own container.
#   keymaker       the provisioning device: the `keymaker` CLI (wizard, JSON
#                  mode, --loop, verify-receipts, export-csv, factory
#                  personalize), keymaker-gui, the menu entries, and the Python test
#                  configurator `keymaker-provision` kept for hardware tests.
#                  Built per distribution and architecture, like teton-compute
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

# ---------------------------------------------------------------- keymaker-demo-factory (DEMO only)
# The demo CA's private key, so `keymaker factory personalize` works straight
# after install in the lab (owner's decision 2026-11-30, RELEASE.md §2.1). The
# key is public in demo/pki/ anyway; a production factory key never leaves its
# HSM, and the keymaker package itself never carries it. Not built for Arch.
install(FILES ${PROJECT_SOURCE_DIR}/demo/pki/teton-demo-root-ca.key DESTINATION share/keymaker/demo-factory
        PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ COMPONENT demofactory)
list(APPEND components demofactory)

# ---------------------------------------------------------------- teton-compute
if(TARGET keymaker-compute)
  set(G ${CMAKE_CURRENT_SOURCE_DIR}/compute)
  install(FILES ${G}/keymaker-compute.service ${G}/keymaker-provisioned.target DESTINATION lib/systemd/system
          COMPONENT compute)
  install(FILES ${G}/bluetooth-keymaker.conf DESTINATION lib/systemd/system/bluetooth.service.d RENAME keymaker.conf
          COMPONENT compute)
  install(FILES ${G}/keymaker-compute.sysusers DESTINATION lib/sysusers.d RENAME keymaker-compute.conf
          COMPONENT compute)
  install(FILES ${G}/com.example.Keymaker1.conf DESTINATION share/dbus-1/system.d COMPONENT compute)
  install(FILES ${G}/50-keymaker-compute.rules DESTINATION share/polkit-1/rules.d COMPONENT compute)
  install(FILES ${G}/bluetooth-main.conf DESTINATION share/teton-compute COMPONENT compute)
  install(FILES ${PROJECT_SOURCE_DIR}/docs/COMPUTE.md ${PROJECT_SOURCE_DIR}/LICENSE
          DESTINATION share/doc/teton-compute COMPONENT compute)
  install(FILES ${G}/compute.conf DESTINATION /etc/keymaker COMPONENT compute)
  # Read-only hardening audit (COMPUTE.md §7.2, R19).
  install(PROGRAMS ${G}/keymaker-compute-audit DESTINATION bin COMPONENT compute)

  # DEMO identity, common to every compute (Teton-3F9A2C, setup code 48213-90756):
  # the public vector certificate and key, and the SPAKE2+ record taken from the
  # reference vectors, so the package needs no Python and derives nothing.
  # postinst copies it to /var/lib/keymaker/identity only if no identity exists.
  # Production computes get a unique identity from the factory instead (§13.1).
  file(READ ${PROJECT_SOURCE_DIR}/tests/vectors/handshake_v1.json vectors)
  string(JSON demo_id GET "${vectors}" device_id)
  string(JSON demo_w0 GET "${vectors}" w0_hex)
  string(JSON demo_L GET "${vectors}" L_hex)
  set(D ${CMAKE_CURRENT_BINARY_DIR}/demo-identity)
  file(WRITE ${D}/device-id "${demo_id}\n")
  file(WRITE ${D}/verifier.json "{\"v\":1,\"w0\":\"${demo_w0}\",\"L\":\"${demo_L}\"}")
  set(demo_dest share/teton-compute/demo-identity)
  set(demo_perms PERMISSIONS OWNER_READ OWNER_WRITE) # root-only in /usr/share; postinst hands copies to keymaker
  install(FILES ${D}/device-id ${D}/verifier.json DESTINATION ${demo_dest} ${demo_perms} COMPONENT compute)
  install(FILES ${PROJECT_SOURCE_DIR}/tests/vectors/vector-device.crt DESTINATION ${demo_dest} RENAME device.crt
          ${demo_perms} COMPONENT compute)
  install(FILES ${PROJECT_SOURCE_DIR}/tests/vectors/vector-device.key DESTINATION ${demo_dest} RENAME device.key
          ${demo_perms} COMPONENT compute)
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/conffiles "/etc/keymaker/compute.conf\n")
  list(APPEND components compute)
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

set(CPACK_DEBIAN_COMPUTE_PACKAGE_NAME teton-compute)
set(CPACK_DEBIAN_COMPUTE_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_COMPUTE_PACKAGE_DEPENDS "bluez, network-manager, dbus, polkitd, systemd")
# The package was called teton-gateway before 2026-11-30 (owner's rename to
# "compute"): installing teton-compute removes it and takes over its files
# (same D-Bus policy and polkit rule names); the identity in /var/lib/keymaker
# and the attempt counter are kept.
set(CPACK_DEBIAN_COMPUTE_PACKAGE_CONFLICTS "teton-gateway")
set(CPACK_DEBIAN_COMPUTE_PACKAGE_REPLACES "teton-gateway")
set(CPACK_DEBIAN_COMPUTE_PACKAGE_PROVIDES "teton-gateway")
set(CPACK_DEBIAN_COMPUTE_PACKAGE_CONTROL_EXTRA ${CMAKE_CURRENT_SOURCE_DIR}/compute/postinst
    ${CMAKE_CURRENT_SOURCE_DIR}/compute/prerm ${CMAKE_CURRENT_SOURCE_DIR}/compute/postrm
    ${CMAKE_CURRENT_BINARY_DIR}/conffiles)
set(CPACK_DEBIAN_COMPUTE_DESCRIPTION
    "Teton compute: Keymaker BLE Wi-Fi provisioning agent (DEMO)\n"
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
    "Keymaker provisioning device: Wi-Fi setup for Teton computes over BLE (DEMO)\n"
    " keymaker sends Wi-Fi credentials to a Teton compute over Bluetooth Low Energy\n"
    " with the Keymaker protocol (SPAKE2+ with the setup code from the label,\n"
    " device certificate check, AES-256-GCM records): a guided wizard, a JSON mode\n"
    " for scripts, batches with signed receipts (verify-receipts, export-csv),\n"
    " `keymaker factory personalize` for new compute identities, keymaker-gui\n"
    " (a GTK 4 technician GUI over the JSON mode) and desktop menu entries.\n"
    " Also ships keymaker-provision, the Python hardware-test client.")
set(CPACK_DEBIAN_DEMOFACTORY_PACKAGE_NAME keymaker-demo-factory)
set(CPACK_DEBIAN_DEMOFACTORY_PACKAGE_DEPENDS "keymaker")
set(CPACK_DEBIAN_DEMOFACTORY_DESCRIPTION
    "Keymaker DEMO factory key: the public demo CA private key (lab only)\n"
    " Installs /usr/share/keymaker/demo-factory/teton-demo-root-ca.key, the private\n"
    " key of the public Keymaker demo CA, so keymaker factory personalize can sign\n"
    " compute identities in a lab. Anyone can mint demo certificates with it: never\n"
    " install it where real devices are provisioned.")
include(CPack)
