#include "glib.hpp"

#include <string>
#include <sys/uio.h>
#include <systemd/sd-journal.h>
#include <unistd.h>
#include <vector>

namespace keymaker::compute::glib {

Bytes variant_bytes(GVariant* ay) {
    gsize n = 0;
    const gconstpointer p = g_variant_get_fixed_array(ay, &n, sizeof(guint8));
    if (p == nullptr || n == 0) {
        return {};
    }
    // C-interop: GLib returns (pointer, element count) for the byte array;
    // the count is exactly the number of bytes it owns.
#pragma clang unsafe_buffer_usage begin
    const auto* b = static_cast<const std::uint8_t*>(p);
    return {b, b + n}; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
#pragma clang unsafe_buffer_usage end
}

gpointer ptr_at(const GPtrArray* a, guint i) noexcept {
    if (a == nullptr || i >= a->len) {
        return nullptr;
    }
    // C-interop: pdata holds exactly len pointers, and i < len.
#pragma clang unsafe_buffer_usage begin
    return a->pdata[i]; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
#pragma clang unsafe_buffer_usage end
}

GVariant* bytes_variant(ByteView data) {
    return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, data.data(), data.size(), sizeof(guint8));
}

void print_line(std::FILE* f, std::string_view text) noexcept {
    std::string line(text);
    line.push_back('\n');
    ByteView rest = as_bytes(line);
    const int fd = ::fileno(f);
    while (!rest.empty()) {
        const ssize_t n = ::write(fd, rest.data(), rest.size());
        if (n <= 0) {
            return; // nothing sensible to do if stdout / stderr is gone
        }
        rest = rest.subspan(static_cast<std::size_t>(n));
    }
}

void log(std::string_view event, std::string_view detail, std::string_view state, std::string_view outcome) {
    // One "FIELD=value" string per journal field, passed as iovecs: no format
    // strings, and a field is simply left out when it has no value.
    std::vector<std::string> fields;
    fields.emplace_back("MESSAGE=keymaker: " + std::string(event) + (detail.empty() ? "" : " " + std::string(detail)));
    fields.emplace_back("SYSLOG_IDENTIFIER=keymaker-compute");
    fields.emplace_back("KEYMAKER_EVENT=" + std::string(event));
    if (!state.empty()) {
        fields.emplace_back("KEYMAKER_STATE=" + std::string(state));
    }
    if (!outcome.empty()) {
        fields.emplace_back("KEYMAKER_OUTCOME=" + std::string(outcome));
    }
    std::vector<iovec> iov;
    iov.reserve(fields.size());
    for (std::string& f : fields) {
        iov.emplace_back(iovec{.iov_base = f.data(), .iov_len = f.size()});
    }
    (void)sd_journal_sendv(iov.data(), static_cast<int>(iov.size()));
}

} // namespace keymaker::compute::glib
