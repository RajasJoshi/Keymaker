// The message catalogue (ARCHITECTURE §2.1): every failure code maps to one
// text that says what happened and what to do next. The CLI wizard, JSON mode
// and a later GUI all use it, so they say the same thing.
#pragma once

#include "keymaker/cli/engine.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace keymaker::cli {

/// The technician's text for a failure (English).
std::string message(const Failure& f, std::string_view device_id);
/// Every code the engine can produce, for tests and documentation.
const std::vector<std::string_view>& catalogue_codes();

} // namespace keymaker::cli
