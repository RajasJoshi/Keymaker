// Receipt files (CONFIGURATOR §9.3, §9.4): `verify-receipts` and `export-csv`
// read files that may come from anywhere (an audit takes receipts from many
// laptops). Parse, verify against the demo CA, and render the CSV row; any
// row must be a single well-formed RFC 4180 record.
#include "common.hpp"
#include "keymaker/cli/receipts.hpp"

using namespace keymaker;

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);

/// Before fuzzing: the reference result from the vectors, as a receipt, must
/// verify. A verifier that rejects everything would otherwise pass the
/// invariants below and never reach the verified path.
extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
    nlohmann::ordered_json j;
    j["v"] = 1;
    j["device_id"] = std::string(fuzz::kDeviceId);
    j["received_at"] = fuzz::kNow;
    j["body"] = base64::encode(fuzz::vec("result_body_b64"));
    j["sig"] = base64::encode(fuzz::vec("result_sig_b64"));
    j["transcript_hash"] = base64::encode(fuzz::vec("th_hex"));
    j["cert"] = base64::encode(fuzz::vec("device_cert_der_b64"));
    const std::string text = j.dump();
    const cli::ReceiptCheck c = cli::check_receipt(fuzz::anchor(), "reference.json", as_bytes(text));
    if (!c.verified) {
        fuzz::harness_bug("the reference receipt does not verify: " + c.problem);
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const cli::ReceiptCheck c = cli::check_receipt(fuzz::anchor(), "fuzz.json", fuzz::input(data, size));
    if (c.verified != c.problem.empty()) {
        std::abort(); // verified exactly when there is no problem
    }
    const std::string row = cli::csv_row(c);
    // Outside quotes, a row holds no line break except its final CRLF, and its quotes balance.
    bool quoted = false;
    for (std::size_t i = 0; i + 2 < row.size(); ++i) {
        const char ch = row.at(i);
        if (ch == '"') {
            quoted = !quoted;
        } else if (!quoted && (ch == '\r' || ch == '\n')) {
            std::abort();
        }
    }
    if (quoted || !row.ends_with("\r\n")) {
        std::abort();
    }
    return 0;
}
