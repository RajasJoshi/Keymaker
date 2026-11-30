// Error handling: every fallible function returns Result<T> (std::expected).
// Callers must look at the result ([[nodiscard]] on std::expected + -Werror).
#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <utility>

namespace keymaker {

enum class ErrorKind : std::uint8_t {
    Protocol,       // malformed or unexpected message
    Version,        // unsupported protocol version
    BadRecord,      // encrypted record failed authentication
    Sequence,       // record counter out of sequence (replay / reorder)
    Certificate,    // device certificate rejected
    WrongDevice,    // genuine device, but not the one on the label
    BadSignature,   // device signature invalid
    WrongCode,      // SPAKE2+ confirmation failed: the setup code does not match this device
    Invalid,        // invalid input (credentials, label, profile fields)
    ProfileDecrypt, // wrong site-profile passphrase or damaged file
    State,          // operation not allowed in the current session state
    Crypto,         // a cryptographic library call failed
    Io,             // I/O (sockets, files)
};

class Error {
  public:
    Error(ErrorKind kind, std::string message) : kind_(kind), message_(std::move(message)) {}

    static Error protocol(std::string m) { return {ErrorKind::Protocol, std::move(m)}; }
    static Error invalid(std::string m) { return {ErrorKind::Invalid, std::move(m)}; }
    static Error certificate(std::string m) { return {ErrorKind::Certificate, std::move(m)}; }
    static Error crypto(std::string m) { return {ErrorKind::Crypto, std::move(m)}; }
    static Error state(std::string m) { return {ErrorKind::State, std::move(m)}; }
    static Error io(std::string m) { return {ErrorKind::Io, std::move(m)}; }

    [[nodiscard]] ErrorKind kind() const noexcept { return kind_; }
    [[nodiscard]] const std::string& message() const noexcept { return message_; }

  private:
    ErrorKind kind_;
    std::string message_;
};

template <class T> using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

/// Shorthand for returning an error from a Result-returning function.
inline std::unexpected<Error> fail(ErrorKind kind, std::string message) {
    return std::unexpected<Error>(Error(kind, std::move(message)));
}
inline std::unexpected<Error> fail(Error e) {
    return std::unexpected<Error>(std::move(e));
}

} // namespace keymaker
