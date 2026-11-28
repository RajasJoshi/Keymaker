#include "json.hpp"

#include <set>
#include <vector>

namespace keymaker::json {

namespace {

/// SAX handler that only validates structure: depth and duplicate keys.
class StrictValidator {
  public:
    using number_integer_t = Value::number_integer_t;
    using number_unsigned_t = Value::number_unsigned_t;
    using number_float_t = Value::number_float_t;
    using string_t = Value::string_t;
    using binary_t = Value::binary_t;

    static bool null() { return true; }
    static bool boolean(bool /*v*/) { return true; }
    static bool number_integer(number_integer_t /*v*/) { return true; }
    static bool number_unsigned(number_unsigned_t /*v*/) { return true; }
    static bool number_float(number_float_t /*v*/, const string_t& /*s*/) { return true; }
    static bool string(string_t& /*v*/) { return true; }
    static bool binary(binary_t& /*v*/) { return false; }
    bool start_object(std::size_t /*n*/) { return push(true); }
    bool end_object() { return pop(); }
    bool start_array(std::size_t /*n*/) { return push(false); }
    bool end_array() { return pop(); }
    bool key(string_t& k) {
        if (frames_.empty() || !frames_.back().is_object) {
            return false;
        }
        return frames_.back().keys.insert(k).second; // false => duplicate key
    }
    static bool parse_error(std::size_t /*pos*/, const std::string& /*token*/,
                            const nlohmann::detail::exception& /*e*/) {
        return false;
    }

  private:
    struct Frame {
        bool is_object;
        std::set<std::string> keys;
    };
    bool push(bool is_object) {
        if (frames_.size() >= kMaxDepth) {
            return false;
        }
        frames_.push_back(Frame{.is_object = is_object, .keys = {}});
        return true;
    }
    bool pop() {
        if (frames_.empty()) {
            return false;
        }
        frames_.pop_back();
        return true;
    }
    std::vector<Frame> frames_;
};

std::string fmt_error(std::string_view what, std::string_view detail) {
    std::string m = "malformed ";
    m.append(what);
    if (!detail.empty()) {
        m.append(" (");
        m.append(detail);
        m.append(")");
    }
    return m;
}

} // namespace

Bytes dump(const Ordered& j) {
    const std::string s = j.dump(-1, ' ', false, Ordered::error_handler_t::replace);
    return {s.begin(), s.end()};
}

SecureBytes dump_secure(Ordered& j, std::initializer_list<std::string_view> secret_keys) {
    std::string s = j.dump(-1, ' ', false, Ordered::error_handler_t::replace);
    SecureBytes out(s.begin(), s.end());
    secure_wipe(s.data(), s.size());
    for (const std::string_view k : secret_keys) {
        const auto it = j.find(std::string(k));
        if (it != j.end() && it->is_string()) {
            auto& str = it->get_ref<std::string&>();
            secure_wipe(str.data(), str.size());
        }
    }
    return out;
}

Result<Value> parse(ByteView data, std::string_view what) {
    StrictValidator v;
    if (!Value::sax_parse(data.begin(), data.end(), &v, nlohmann::detail::input_format_t::json, true)) {
        return fail(ErrorKind::Protocol, fmt_error(what, "invalid JSON, too deep, or duplicate keys"));
    }
    Value j = Value::parse(data.begin(), data.end(), nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return fail(ErrorKind::Protocol, fmt_error(what, "not a JSON object"));
    }
    return j;
}

void wipe_string(Value& j, std::string_view key) noexcept {
    try {
        if (!j.is_object()) {
            return;
        }
        const auto it = j.find(key); // transparent lookup, no allocation
        if (it == j.end()) {
            return;
        }
        if (auto* str = it->get_ptr<std::string*>(); str != nullptr) {
            secure_wipe(str->data(), str->size());
        }
    } catch (...) { // NOLINT(bugprone-empty-catch): wiping is best effort and must never throw
    }
}

Error Object::bad(std::string_view key) const {
    return {ErrorKind::Protocol, fmt_error(what_, "field '" + std::string(key) + "'")};
}

const Value* Object::find(std::string_view key) const noexcept {
    try {
        const auto it = j_.find(key); // transparent lookup, no allocation
        return it == j_.end() ? nullptr : &*it;
    } catch (...) {
        return nullptr;
    }
}

Result<std::string> Object::string(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || !v->is_string()) {
        return fail(bad(key));
    }
    return v->get<std::string>();
}

Result<std::uint64_t> Object::uint(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || !v->is_number_unsigned()) {
        return fail(bad(key));
    }
    return v->get<std::uint64_t>();
}

Result<bool> Object::boolean(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || !v->is_boolean()) {
        return fail(bad(key));
    }
    return v->get<bool>();
}

Result<std::optional<std::string>> Object::opt_string(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || v->is_null()) {
        return std::optional<std::string>{};
    }
    if (!v->is_string()) {
        return fail(bad(key));
    }
    return std::optional<std::string>(v->get<std::string>());
}

Result<std::optional<bool>> Object::opt_boolean(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || v->is_null()) {
        return std::optional<bool>{};
    }
    if (!v->is_boolean()) {
        return fail(bad(key));
    }
    return std::optional<bool>(v->get<bool>());
}

Result<std::optional<std::uint64_t>> Object::opt_uint(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || v->is_null()) {
        return std::optional<std::uint64_t>{};
    }
    if (!v->is_number_unsigned()) {
        return fail(bad(key));
    }
    return std::optional<std::uint64_t>(v->get<std::uint64_t>());
}

Result<const Value*> Object::array(std::string_view key) const {
    const Value* v = find(key);
    if (v == nullptr || !v->is_array()) {
        return fail(bad(key));
    }
    return v;
}

} // namespace keymaker::json
