find_package(Threads REQUIRED)

add_library(keymaker_link
  src/capture.cpp
  src/link.cpp
  src/sim.cpp
)
add_library(keymaker::link ALIAS keymaker_link)
target_include_directories(keymaker_link PUBLIC include)
target_link_libraries(keymaker_link PUBLIC keymaker::core Threads::Threads PRIVATE nlohmann_json::nlohmann_json)
keymaker_apply_safety(keymaker_link)
