#include "keymaker/link/capture.hpp"

#include <format>

namespace keymaker::link {

Result<std::shared_ptr<Capture>> Capture::create(const std::string& path) {
    std::ofstream out(path, std::ios::out | std::ios::trunc);
    if (!out) {
        return fail(ErrorKind::Io, "cannot create capture file " + path);
    }
    out << "# Keymaker air capture: every BLE chunk (ATT payload) in order\n"
        << "# dir   time(s)  len  hdr  payload (printable; '.' = non-printable)\n";
    return std::shared_ptr<Capture>(new Capture(std::move(out))); // private ctor
}

void Capture::record(std::string_view dir, ByteView chunk) {
    const std::scoped_lock lock(mu_);
    const double t = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0_).count();
    const unsigned hdr = chunk.empty() ? 0U : chunk.front();
    const std::string head = std::format(" {:8.3f} {:4} 0x{:02x} ", t, chunk.size(), hdr);
    std::string text;
    if (!chunk.empty()) {
        for (const std::uint8_t b : chunk.subspan(1)) {
            text.push_back((b >= 0x20 && b < 0x7F) ? static_cast<char>(b) : '.');
        }
    }
    out_ << dir << head << text << '\n';
    out_.flush();
}

} // namespace keymaker::link
