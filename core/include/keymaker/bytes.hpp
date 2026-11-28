// Byte buffers and secret-holding types.
//
// Secrets (keys, passwords, setup codes) live only in types that overwrite
// their memory when it is released: SecureBytes (vector with a wiping
// allocator, so even reallocations are wiped), SecretArray<N> and Secret.
// std::string is never used for secrets: its small-string buffer bypasses
// allocators and would not be wiped.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <vector>

namespace keymaker {

using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;

/// Overwrite memory so the compiler cannot optimise it away (OPENSSL_cleanse).
void secure_wipe(void* ptr, std::size_t len) noexcept;

/// Allocator that wipes memory before returning it to the heap.
template <class T> struct SecureAllocator {
    using value_type = T;
    SecureAllocator() noexcept = default;
    template <class U> explicit SecureAllocator(const SecureAllocator<U>& /*other*/) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) { return std::allocator<T>{}.allocate(n); }
    void deallocate(T* ptr, std::size_t n) noexcept {
        secure_wipe(ptr, n * sizeof(T));
        std::allocator<T>{}.deallocate(ptr, n);
    }
    template <class U> bool operator==(const SecureAllocator<U>& /*other*/) const noexcept { return true; }
};

using SecureBytes = std::vector<std::uint8_t, SecureAllocator<std::uint8_t>>;

/// Fixed-size secret (keys). Wiped on destruction.
template <std::size_t N> struct SecretArray {
    std::array<std::uint8_t, N> bytes{};

    SecretArray() = default;
    SecretArray(const SecretArray&) = default;
    SecretArray& operator=(const SecretArray&) = default;
    SecretArray(SecretArray&& other) noexcept : bytes(other.bytes) { secure_wipe(other.bytes.data(), N); }
    SecretArray& operator=(SecretArray&& other) noexcept {
        bytes = other.bytes;
        secure_wipe(other.bytes.data(), N);
        return *this;
    }
    ~SecretArray() { secure_wipe(bytes.data(), N); }

    [[nodiscard]] ByteView view() const noexcept { return bytes; }
    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return bytes; }
};

/// A secret string (password, setup code). Stored in SecureBytes, so it is
/// wiped on destruction and on every reallocation.
class Secret {
  public:
    Secret() = default;
    explicit Secret(std::string_view text) : buf_(text.begin(), text.end()) {}

    [[nodiscard]] std::string_view view() const noexcept {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): uint8_t -> char view, same size
        return {reinterpret_cast<const char*>(buf_.data()), buf_.size()};
    }
    [[nodiscard]] ByteView bytes() const noexcept { return buf_; }
    [[nodiscard]] bool empty() const noexcept { return buf_.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }

    friend bool operator==(const Secret& a, const Secret& b) noexcept { return a.buf_ == b.buf_; }

  private:
    SecureBytes buf_;
};

// --- C-interop boundary --------------------------------------------------------
// The two helpers below build views from (pointer, length) pairs taken from a
// std::string_view / std::span, so the bound always matches the buffer. They
// are the only places outside the OpenSSL glue that opt out of Safe Buffers.
#pragma clang unsafe_buffer_usage begin

/// View a string's bytes without copying.
inline ByteView as_bytes(std::string_view s) noexcept {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): char -> uint8_t view, same size
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

/// View bytes as characters without copying.
inline std::string_view as_chars(ByteView b) noexcept {
    return {reinterpret_cast<const char*>(b.data()), b.size()}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
}

#pragma clang unsafe_buffer_usage end

inline Bytes to_bytes(std::string_view s) {
    return {s.begin(), s.end()};
}

/// Lowercase hex encoding (used for serial numbers and tests).
std::string to_hex(ByteView data);

} // namespace keymaker
