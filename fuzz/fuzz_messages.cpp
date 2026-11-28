// Every JSON message parser, selected by the first byte.
#include "common.hpp"
#include "keymaker/msg.hpp"
#include "keymaker/wifi.hpp"

using namespace keymaker;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const ByteView in = fuzz::input(data, size);
    if (in.empty()) {
        return 0;
    }
    const ByteView body = in.subspan(1);
    switch (in[0] % 4) {
    case 0:
        (void)msg::parse_to_device(body);
        break;
    case 1:
        (void)msg::parse_to_configurator(body);
        break;
    case 2:
        (void)msg::parse_inner(body);
        break;
    default:
        if (auto r = ResultBody::from_json(body)) {
            // Accepted bodies must serialize and parse back to the same value.
            auto again = ResultBody::from_json(r->to_json());
            if (!again || again->to_json() != r->to_json()) {
                std::abort();
            }
        }
        break;
    }
    return 0;
}
