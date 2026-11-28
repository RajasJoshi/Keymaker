// Device certificate verification on arbitrary DER.
#include "common.hpp"

using namespace keymaker;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    (void)cert::verify_device_cert(fuzz::anchor(), fuzz::input(data, size), fuzz::kDeviceId, fuzz::kDeviceId,
                                   fuzz::kNow);
    return 0;
}
