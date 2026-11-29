// The message catalogue (ARCHITECTURE §2.1): every failure code maps to one
// text that says what happened and what to do next. The CLI wizard, JSON mode
// and a later GUI all use it, so they say the same thing.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/cli/engine.hpp"
#include "keymaker/error.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace keymaker::cli {

/// The technician's text for a failure (English).
std::string message(const Failure& f, std::string_view device_id);
/// Every code the engine can produce, for tests and documentation.
const std::vector<std::string_view>& catalogue_codes();

/// A receipt (PROTOCOL §7.3): the signed result plus what re-verifies it later
/// (`keymaker verify-receipts`, Stage 5). No secrets.
Bytes receipt_json(const configurator::SignedResult& r, std::uint64_t received_unix);
/// Write the receipt to `dir/<device_id>-<received_unix>.json` (0644); returns the path.
Result<std::filesystem::path> save_receipt(const std::filesystem::path& dir, const configurator::SignedResult& r,
                                           std::uint64_t received_unix);

} // namespace keymaker::cli
