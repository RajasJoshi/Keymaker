// Strict Base64: one valid encoding per value.

#include "keymaker/base64.hpp"

#include <gtest/gtest.h>

using namespace keymaker;

TEST(Base64, Rfc4648TestVectors) {
    const std::pair<const char*, const char*> cases[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
    for (const auto& [plain, enc] : cases) {
        EXPECT_EQ(base64::encode(as_bytes(plain)), enc);
        EXPECT_EQ(base64::decode(enc).value(), to_bytes(plain));
    }
}

TEST(Base64, RejectsAnythingNonCanonical) {
    for (const char* bad : {"Zg", "Zg=", "Z===", "Zm9v!", "Zm 9v", "Zh==", "Zm9=", "=Zm9", "Zg==Zg==", "Zm8=Zm8="}) {
        EXPECT_FALSE(base64::decode(bad).has_value()) << bad;
    }
}
