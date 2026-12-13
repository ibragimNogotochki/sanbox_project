#pragma once

#include "sandbox/sandbox.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace sandbox::detail {

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool boolean = false;
    std::string text;
    std::vector<Json> array;
    std::map<std::string, Json> object;
    static Json null() {
        return {};
    }
    static Json string(std::string value) {
        Json j;
        j.type = Type::String;
        j.text = std::move(value);
        return j;
    }
    static Json number(std::uint64_t value) {
        Json j;
        j.type = Type::Number;
        j.text = std::to_string(value);
        return j;
    }
    static Json boolean_value(bool value) {
        Json j;
        j.type = Type::Bool;
        j.boolean = value;
        return j;
    }
    static Json list(std::vector<Json> values) {
        Json j;
        j.type = Type::Array;
        j.array = std::move(values);
        return j;
    }
    static Json map(std::map<std::string, Json> values) {
        Json j;
        j.type = Type::Object;
        j.object = std::move(values);
        return j;
    }
    SANDBOX_API const Json &at(const std::string &key) const;
    SANDBOX_API const Json &get(const std::string &key, const Json &fallback) const;
    SANDBOX_API bool has(const std::string &key) const;
    SANDBOX_API std::string as_string() const;
    SANDBOX_API std::uint64_t as_uint() const;
    SANDBOX_API bool as_bool() const;
    SANDBOX_API const std::vector<Json> &as_array() const;
    SANDBOX_API const std::map<std::string, Json> &as_object() const;
    SANDBOX_API std::string dump(bool pretty = false) const;
};

SANDBOX_API Json parse_json(const std::string &input);
SANDBOX_API std::string base64_encode(const std::string &bytes);
SANDBOX_API std::string base64_decode(const std::string &input);
SANDBOX_API bool text_safe(const std::string &bytes);
SANDBOX_API std::string display_text(const std::string &bytes);

} // namespace sandbox::detail
