// The configurator's radio on BlueZ (ARCHITECTURE §2.1, PROTOCOL §2.5), over
// GDBus on the system bus. Scans for Teton-<ID>, connects, pairs with its own
// NoInputNoOutput agent (registered as the default agent only while a
// connection is open, and accepting only the compute being provisioned),
// moves chunks through the RX / TX characteristics, and removes the compute
// afterwards so no bond is kept.
#pragma once

#include "keymaker/cli/radio.hpp"

#include <memory>
#include <string>

namespace keymaker::cli {

/// `adapter`: hci name such as "hci0", or empty for the first adapter.
Result<std::unique_ptr<Radio>> make_bluez_radio(const std::string& adapter);

} // namespace keymaker::cli
