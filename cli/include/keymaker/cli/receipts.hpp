// Receipts (PROTOCOL §7.3, CONFIGURATOR §4, §9.3, §9.4): written after every
// success, read back and re-verified offline with only the CA certificate,
// and exported as a CSV handover sheet. No secrets are involved anywhere here.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/cert.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/error.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace keymaker::cli {

/// The receipt file format: the signed result plus what re-verifies it.
Bytes receipt_json(const configurator::SignedResult& r, std::uint64_t received_unix);
/// Write the receipt to `dir/<device_id>-<received_unix>.json` (0644), or
/// `…-2.json` and so on when that name is taken; never overwrites, and the
/// file appears under its name only when complete. Returns the path.
Result<std::filesystem::path> save_receipt(const std::filesystem::path& dir, const configurator::SignedResult& r,
                                           std::uint64_t received_unix);

/// A receipt file, decoded but not yet verified.
struct StoredReceipt {
    std::string device_id;
    std::uint64_t received_at = 0;
    Bytes body_bytes;
    Bytes sig_der;
    crypto::Hash transcript_hash{};
    Bytes cert_der;
};
Result<StoredReceipt> parse_receipt(ByteView file);

/// The outcome of checking one receipt file.
struct ReceiptCheck {
    std::string file; // the file name, without the directory
    bool verified = false;
    std::string problem;            // why it failed; empty when verified
    std::optional<ResultBody> body; // the verified body, or what an unverified file claims
    std::uint64_t received_at = 0;  // 0 when the file does not parse
    std::string cert_serial;        // hex, when the certificate verified
    std::string result_id;          // device ID + transcript hash: one per signed result (finds copies)
};

/// Verify one receipt: certificate at `received_at`, signature over TH and
/// body, same device, and a success (CONFIGURATOR §9.3).
ReceiptCheck check_receipt(const cert::TrustAnchor& anchor, std::string file, ByteView contents);
/// Every `*.json` in `dir`, sorted by name; a second file with the same signed
/// result (a copy) fails as a duplicate. Fails only if `dir` cannot be listed.
Result<std::vector<ReceiptCheck>> check_receipts(const cert::TrustAnchor& anchor, const std::filesystem::path& dir);

/// "2026-11-30T09:12:25Z".
std::string iso8601_utc(std::uint64_t unix_s);
/// The CSV header line and one row (CONFIGURATOR §9.4), each ending in "\r\n" (RFC 4180).
std::string_view csv_header();
std::string csv_row(const ReceiptCheck& c);
/// One CSV field: control characters escaped (terminal_safe), a leading '
/// before = + - @ so a spreadsheet shows it as text instead of evaluating it,
/// and RFC 4180 quoting.
std::string csv_field(std::string_view value);
/// Text for a terminal: C0 controls and DEL become \xNN, UTF-8 C1 controls
/// (U+0080..U+009F) \u00NN, so a receipt cannot send escape sequences.
std::string terminal_safe(std::string_view text);

/// Write a new file without ever replacing one: a temporary file is written,
/// fsynced and closed, then renamed with RENAME_NOREPLACE (link() where the
/// file system lacks it), and the directory is fsynced. For CSV exports.
Status write_new_file(const std::filesystem::path& path, ByteView data, unsigned mode);
/// Read a file of at most `max_bytes`; larger files are refused.
Result<Bytes> read_small_file(const std::filesystem::path& path, std::size_t max_bytes);

} // namespace keymaker::cli
