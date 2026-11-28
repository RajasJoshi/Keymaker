// GLib / GIO glue for the gateway adapters (docs/GATEWAY.md §2).
//
// Owning pointers for GLib objects, the same idea as ossl.hpp for OpenSSL:
// every GLib allocation has exactly one owner and is released once. GLib's C
// API is only used in gateway/glib/; the agent core never sees it.
#pragma once

#include "keymaker/bytes.hpp"

#include <cstdio>
#include <gio/gio.h>
#include <memory>
#include <string>
#include <string_view>

namespace keymaker::gateway::glib {

struct GObjectUnref {
    void operator()(gpointer p) const noexcept { g_object_unref(p); }
};
template <class T> using ObjectPtr = std::unique_ptr<T, GObjectUnref>;

struct GVariantUnref {
    void operator()(GVariant* v) const noexcept { g_variant_unref(v); }
};
using VariantPtr = std::unique_ptr<GVariant, GVariantUnref>;

struct GErrorFree {
    void operator()(GError* e) const noexcept { g_error_free(e); }
};
using ErrorPtr = std::unique_ptr<GError, GErrorFree>;

struct GFree {
    void operator()(gpointer p) const noexcept { g_free(p); }
};
using CharPtr = std::unique_ptr<gchar, GFree>;

struct NodeInfoUnref {
    void operator()(GDBusNodeInfo* n) const noexcept { g_dbus_node_info_unref(n); }
};
using NodeInfoPtr = std::unique_ptr<GDBusNodeInfo, NodeInfoUnref>;

/// The message of a GError, or a fallback. Never contains secrets: GLib and
/// D-Bus errors describe the call, not our data.
inline std::string message(const GError* e, std::string_view fallback = "unknown error") {
    return e != nullptr && e->message != nullptr ? std::string(e->message) : std::string(fallback);
}

/// GLib stores every signal handler as a GCallback (void (*)(void)) and calls
/// it with the signal's real signature; that cast is how its C API works. The
/// strict function-cast warning, right for every other cast in the code base,
/// is switched off for this one line only.
template <class F> GCallback callback(F* fn) noexcept {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wcast-function-type-strict"
    return reinterpret_cast<GCallback>(fn); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
#pragma clang diagnostic pop
}

/// One line of text to stdout / stderr (no printf: no format strings to get wrong).
void print_line(std::FILE* f, std::string_view text) noexcept;

/// Element `i` of a GPtrArray (i < len, checked by the caller).
gpointer ptr_at(const GPtrArray* a, guint i) noexcept;

/// Bytes of a GVariant of type "ay" (copied).
Bytes variant_bytes(GVariant* ay);
/// A new floating GVariant of type "ay" holding `data`.
GVariant* bytes_variant(ByteView data);

/// Journal entry with Keymaker's structured fields (GATEWAY.md §8, §11):
/// `event` -> KEYMAKER_EVENT, `state` -> KEYMAKER_STATE, `outcome` ->
/// KEYMAKER_OUTCOME (each only when non-empty), `detail` -> MESSAGE.
/// Never pass secrets.
void log(std::string_view event, std::string_view detail, std::string_view state = {}, std::string_view outcome = {});

} // namespace keymaker::gateway::glib
