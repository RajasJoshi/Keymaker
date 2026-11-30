// Wi-Fi regulatory domain (PROTOCOL §7.2 country, COMPUTE.md §5.4, §14 Q3).
#pragma once

#include "keymaker/error.hpp"

#include <string_view>

namespace keymaker::compute::glib {

/// Ask the kernel to use the regulatory domain of `country` (ISO 3166-1
/// alpha-2, validated by the core): one generic-netlink NL80211_CMD_REQ_SET_REG
/// request. Needs CAP_NET_ADMIN (the service's only capability).
keymaker::Status set_regulatory_domain(std::string_view country);

} // namespace keymaker::compute::glib
