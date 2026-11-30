// The compute's view of the air before any key exists: arbitrary messages into a
// fresh DeviceSession (hello parsing, record parsing, state checks).
#include "common.hpp"

using namespace keymaker;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    device::DeviceSession dev(fuzz::identity());
    fuzz::FuzzStore store;
    for (const ByteView m : fuzz::frames(fuzz::input(data, size))) {
        (void)dev.handle(m, store, fuzz::kNow);
        if (dev.is_closed()) {
            break;
        }
    }
    return 0;
}
