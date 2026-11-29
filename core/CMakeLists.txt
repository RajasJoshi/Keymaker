add_library(keymaker_core
  src/base64.cpp
  src/bytes.cpp
  src/cert.cpp
  src/chunk.cpp
  src/configurator.cpp
  src/aead.cpp
  src/crypto.cpp
  src/device.cpp
  src/factory.cpp
  src/json.cpp
  src/label.cpp
  src/msg.cpp
  src/profile.cpp
  src/spake2plus.cpp
  src/wifi.cpp
)
add_library(keymaker::core ALIAS keymaker_core)
target_include_directories(keymaker_core PUBLIC include PRIVATE src)
target_link_libraries(keymaker_core PUBLIC OpenSSL::Crypto PRIVATE nlohmann_json::nlohmann_json)
keymaker_apply_safety(keymaker_core)
