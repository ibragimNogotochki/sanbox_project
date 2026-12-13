#include "json.hpp"
#include "sandbox/sandbox.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace sandbox::detail {
namespace {
class Parser {
  public:
    explicit Parser(const std::string &input) : input_(input) {}
    Json parse() {
        Json result = value(0);
        space();
        if (pos_ != input_.size())
            fail("trailing data");
        return result;
    }

  private:
    const std::string &input_;
    std::size_t pos_ = 0;
    [[noreturn]] void fail(const std::string &message) const {
        throw Error("JSON: " + message + " at byte " + std::to_string(pos_));
    }
    void space() {
        while (pos_ < input_.size() &&
               (input_[pos_] == ' ' || input_[pos_] == '\t' || input_[pos_] == '\n' || input_[pos_] == '\r'))
            ++pos_;
    }
    char peek() const {
        return pos_ < input_.size() ? input_[pos_] : '\0';
    }
    bool take(char c) {
        if (peek() == c) {
            ++pos_;
            return true;
        }
        return false;
    }
    void expect(char c) {
        if (!take(c))
            fail(std::string("expected '") + c + "'");
    }
    static bool digit(char c) {
        return c >= '0' && c <= '9';
    }
    static int hex(char c) {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }
    std::uint32_t unicode() {
        std::uint32_t result = 0;
        for (int i = 0; i < 4; ++i) {
            if (pos_ == input_.size() || hex(input_[pos_]) < 0)
                fail("invalid Unicode escape");
            result = (result << 4U) | static_cast<unsigned>(hex(input_[pos_++]));
        }
        return result;
    }
    static void utf8(std::string &out, std::uint32_t cp) {
        if (cp <= 0x7f)
            out.push_back(static_cast<char>(cp));
        else if (cp <= 0x7ff) {
            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else if (cp <= 0xffff) {
            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else {
            out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        }
    }
    std::string string() {
        expect('"');
        std::string out;
        while (pos_ < input_.size()) {
            auto c = static_cast<unsigned char>(input_[pos_++]);
            if (c == '"')
                return out;
            if (c < 0x20)
                fail("control character in string");
            if (c == '\\') {
                if (pos_ == input_.size())
                    fail("unterminated escape");
                char e = input_[pos_++];
                switch (e) {
                case '"':
                case '\\':
                case '/':
                    out.push_back(e);
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    auto cp = unicode();
                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        if (!take('\\') || !take('u'))
                            fail("unpaired surrogate");
                        auto low = unicode();
                        if (low < 0xdc00 || low > 0xdfff)
                            fail("unpaired surrogate");
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    } else if (cp >= 0xdc00 && cp <= 0xdfff)
                        fail("unpaired surrogate");
                    utf8(out, cp);
                    break;
                }
                default:
                    fail("invalid escape");
                }
            } else if (c < 0x80)
                out.push_back(static_cast<char>(c));
            else {
                int count;
                std::uint32_t cp;
                std::uint32_t minimum;
                if (c >= 0xc2 && c <= 0xdf) {
                    count = 1;
                    cp = c & 0x1f;
                    minimum = 0x80;
                } else if (c >= 0xe0 && c <= 0xef) {
                    count = 2;
                    cp = c & 0x0f;
                    minimum = 0x800;
                } else if (c >= 0xf0 && c <= 0xf4) {
                    count = 3;
                    cp = c & 0x07;
                    minimum = 0x10000;
                } else
                    fail("invalid UTF-8");
                out.push_back(static_cast<char>(c));
                for (int i = 0; i < count; ++i) {
                    if (pos_ == input_.size())
                        fail("invalid UTF-8");
                    auto next = static_cast<unsigned char>(input_[pos_++]);
                    if ((next & 0xc0) != 0x80)
                        fail("invalid UTF-8");
                    cp = (cp << 6) | (next & 0x3f);
                    out.push_back(static_cast<char>(next));
                }
                if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
                    fail("invalid UTF-8");
            }
        }
        fail("unterminated string");
    }
    Json number() {
        auto begin = pos_;
        if (take('-')) {
            if (!digit(peek()))
                fail("invalid number");
        }
        if (take('0')) {
            if (digit(peek()))
                fail("leading zero");
        } else {
            if (!digit(peek()))
                fail("invalid number");
            while (digit(peek()))
                ++pos_;
        }
        if (take('.')) {
            if (!digit(peek()))
                fail("invalid fraction");
            while (digit(peek()))
                ++pos_;
        }
        if (take('e') || take('E')) {
            if (!take('+'))
                take('-');
            if (!digit(peek()))
                fail("invalid exponent");
            while (digit(peek()))
                ++pos_;
        }
        Json j;
        j.type = Json::Type::Number;
        j.text = input_.substr(begin, pos_ - begin);
        return j;
    }
    Json value(unsigned depth) {
        if (depth > 32)
            fail("nesting limit exceeded");
        space();
        if (peek() == '"')
            return Json::string(string());
        if (peek() == '[') {
            ++pos_;
            std::vector<Json> values;
            space();
            if (take(']'))
                return Json::list(std::move(values));
            do {
                space();
                values.push_back(value(depth + 1));
                space();
                if (take(']'))
                    return Json::list(std::move(values));
                expect(',');
            } while (true);
        }
        if (peek() == '{') {
            ++pos_;
            std::map<std::string, Json> values;
            space();
            if (take('}'))
                return Json::map(std::move(values));
            do {
                space();
                if (peek() != '"')
                    fail("object key must be a string");
                std::string key = string();
                if (values.find(key) != values.end())
                    fail("duplicate key");
                space();
                expect(':');
                values.emplace(std::move(key), value(depth + 1));
                space();
                if (take('}'))
                    return Json::map(std::move(values));
                expect(',');
            } while (true);
        }
        if (peek() == '-' || digit(peek()))
            return number();
        if (input_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            return Json::boolean_value(true);
        }
        if (input_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            return Json::boolean_value(false);
        }
        if (input_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            return Json::null();
        }
        fail("invalid value");
    }
};

void quote(std::string &out, const std::string &value) {
    static const char hex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : value) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out.push_back(hex[c >> 4]);
                out.push_back(hex[c & 0xf]);
            } else
                out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
}

void dump(const Json &j, std::string &out, bool pretty, unsigned depth) {
    auto indent = [&]() {
        if (pretty)
            out.append(depth * 2, ' ');
    };
    switch (j.type) {
    case Json::Type::Null:
        out += "null";
        break;
    case Json::Type::Bool:
        out += j.boolean ? "true" : "false";
        break;
    case Json::Type::Number:
        out += j.text;
        break;
    case Json::Type::String:
        quote(out, j.text);
        break;
    case Json::Type::Array:
        out += '[';
        for (std::size_t i = 0; i < j.array.size(); ++i) {
            if (i)
                out += ',';
            if (pretty) {
                out += '\n';
                indent();
                out += "  ";
            }
            dump(j.array[i], out, pretty, depth + 1);
        }
        if (pretty && !j.array.empty()) {
            out += '\n';
            indent();
        }
        out += ']';
        break;
    case Json::Type::Object:
        out += '{';
        {
            bool first = true;
            for (const auto &item : j.object) {
                if (!first)
                    out += ',';
                first = false;
                if (pretty) {
                    out += '\n';
                    indent();
                    out += "  ";
                }
                quote(out, item.first);
                out += pretty ? ": " : ":";
                dump(item.second, out, pretty, depth + 1);
            }
        }
        if (pretty && !j.object.empty()) {
            out += '\n';
            indent();
        }
        out += '}';
        break;
    }
}
} // namespace

const Json &Json::at(const std::string &key) const {
    if (type != Type::Object)
        throw Error("JSON: expected object");
    auto it = object.find(key);
    if (it == object.end())
        throw Error("JSON: missing field '" + key + "'");
    return it->second;
}
const Json &Json::get(const std::string &key, const Json &fallback) const {
    if (type != Type::Object)
        throw Error("JSON: expected object");
    auto it = object.find(key);
    return it == object.end() ? fallback : it->second;
}
bool Json::has(const std::string &key) const {
    return type == Type::Object && object.find(key) != object.end();
}
std::string Json::as_string() const {
    if (type != Type::String)
        throw Error("JSON: expected string");
    return text;
}
std::uint64_t Json::as_uint() const {
    if (type != Type::Number || text.empty())
        throw Error("JSON: expected unsigned integer");
    std::uint64_t n = 0;
    for (char c : text) {
        if (c < '0' || c > '9')
            throw Error("JSON: expected unsigned integer");
        unsigned digit = static_cast<unsigned>(c - '0');
        if (n > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
            throw Error("JSON: integer overflow");
        n = n * 10 + digit;
    }
    return n;
}
bool Json::as_bool() const {
    if (type != Type::Bool)
        throw Error("JSON: expected boolean");
    return boolean;
}
const std::vector<Json> &Json::as_array() const {
    if (type != Type::Array)
        throw Error("JSON: expected array");
    return array;
}
const std::map<std::string, Json> &Json::as_object() const {
    if (type != Type::Object)
        throw Error("JSON: expected object");
    return object;
}
std::string Json::dump(bool pretty) const {
    std::string out;
    detail::dump(*this, out, pretty, 0);
    return out;
}
Json parse_json(const std::string &input) {
    if (input.size() > max_frame_bytes)
        throw Error("JSON: input too large");
    return Parser(input).parse();
}

std::string base64_encode(const std::string &bytes) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < bytes.size();) {
        std::uint32_t n = static_cast<unsigned char>(bytes[i++]) << 16;
        if (i < bytes.size())
            n |= static_cast<unsigned char>(bytes[i++]) << 8;
        if (i < bytes.size())
            n |= static_cast<unsigned char>(bytes[i++]);
        out.push_back(alphabet[(n >> 18) & 63]);
        out.push_back(alphabet[(n >> 12) & 63]);
        out.push_back(alphabet[(n >> 6) & 63]);
        out.push_back(alphabet[n & 63]);
    }
    if (bytes.size() % 3 == 1) {
        out[out.size() - 2] = '=';
        out[out.size() - 1] = '=';
    } else if (bytes.size() % 3 == 2)
        out[out.size() - 1] = '=';
    return out;
}
std::string base64_decode(const std::string &input) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z')
            return c - 'A';
        if (c >= 'a' && c <= 'z')
            return c - 'a' + 26;
        if (c >= '0' && c <= '9')
            return c - '0' + 52;
        if (c == '+')
            return 62;
        if (c == '/')
            return 63;
        return -1;
    };
    if (input.size() % 4)
        throw Error("invalid base64 length");
    std::string out;
    for (std::size_t i = 0; i < input.size(); i += 4) {
        int a = val(input[i]);
        int b = val(input[i + 1]);
        int c = val(input[i + 2]);
        int d = val(input[i + 3]);
        if (a < 0 || b < 0)
            throw Error("invalid base64");
        if (i + 4 != input.size() && (c < 0 || d < 0))
            throw Error("invalid base64 padding");
        if (c < 0 && input[i + 2] != '=')
            throw Error("invalid base64");
        if (d < 0 && input[i + 3] != '=')
            throw Error("invalid base64");
        if (c < 0 && d >= 0)
            throw Error("invalid base64 padding");
        if (c < 0 && (b & 15))
            throw Error("invalid base64 padding bits");
        if (d < 0 && c >= 0 && (c & 3))
            throw Error("invalid base64 padding bits");
        out.push_back(static_cast<char>((a << 2) | (b >> 4)));
        if (c >= 0)
            out.push_back(static_cast<char>((b << 4) | (c >> 2)));
        if (d >= 0)
            out.push_back(static_cast<char>((c << 6) | d));
    }
    return out;
}

bool text_safe(const std::string &bytes) {
    for (std::size_t i = 0; i < bytes.size();) {
        auto c = static_cast<unsigned char>(bytes[i++]);
        if (c < 0x80) {
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f)
                return false;
            continue;
        }
        int count;
        std::uint32_t cp;
        std::uint32_t min;
        if (c >= 0xc2 && c <= 0xdf) {
            count = 1;
            cp = c & 0x1f;
            min = 0x80;
        } else if (c >= 0xe0 && c <= 0xef) {
            count = 2;
            cp = c & 0x0f;
            min = 0x800;
        } else if (c >= 0xf0 && c <= 0xf4) {
            count = 3;
            cp = c & 7;
            min = 0x10000;
        } else
            return false;
        for (int n = 0; n < count; ++n) {
            if (i == bytes.size())
                return false;
            auto next = static_cast<unsigned char>(bytes[i++]);
            if ((next & 0xc0) != 0x80)
                return false;
            cp = (cp << 6) | (next & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return false;
    }
    return true;
}
std::string display_text(const std::string &bytes) {
    if (text_safe(bytes))
        return bytes;
    return "[binary data; use data_base64]";
}

} // namespace sandbox::detail
