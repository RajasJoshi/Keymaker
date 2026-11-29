// Receipt files (CONFIGURATOR §9.3, §9.4): `verify-receipts` and `export-csv`
// read files that may come from anywhere (an audit takes receipts from many
// laptops). Parse, verify against the demo CA, and render the CSV row; any
// row must be a single well-formed RFC 4180 record.
#include "common.hpp"
#include "keymaker/cli/receipts.hpp"

using namespace keymaker;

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
