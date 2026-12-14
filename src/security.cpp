#include "sandbox/sandbox.hpp"
#include "internal.hpp"
#include "json.hpp"

#include <chrono>
#include <limits>
#include <string>
#include <utility>

namespace sandbox::detail {
namespace {
constexpr std::size_t text_limit = 512;
const char hex[] = "0123456789ABCDEF";
void escape_byte(std::string &out, unsigned char value) {
    out += "\\x";
    out.push_back(hex[value >> 4]);
    out.push_back(hex[value & 15]);
}
void escape_unicode(std::string &out, std::uint32_t value) {
    out += "\\u";
    out.push_back(hex[(value >> 12) & 15]);
    out.push_back(hex[(value >> 8) & 15]);
    out.push_back(hex[(value >> 4) & 15]);
    out.push_back(hex[value & 15]);
}
std::string quoted(const std::string &value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"')
            out += "\\x22";
        else
            out.push_back(c);
    }
    out.push_back('"');
    return out;
}
std::uint64_t add_saturated(std::uint64_t a, std::uint64_t b) {
    return b > std::numeric_limits<std::uint64_t>::max() - a ? std::numeric_limits<std::uint64_t>::max() : a + b;
}
bool same(const SecurityEvent &a, const SecurityEvent &b) {
    return a.type == b.type && a.action == b.action && a.outcome == b.outcome && a.source == b.source &&
           a.pid == b.pid && a.target_pid == b.target_pid && a.code == b.code && a.code_kind == b.code_kind &&
           a.access_mask == b.access_mask && a.target == b.target && a.detail == b.detail;
}
} // namespace

std::string security_text(const std::string &value) {
    std::string out;
    for (std::size_t i = 0; i < value.size();) {
        auto c = static_cast<unsigned char>(value[i]);
        std::string part;
        std::size_t length = 1;
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f)
                escape_byte(part, c);
            else
                part.push_back(static_cast<char>(c));
        } else {
            if (c >= 0xc2 && c <= 0xdf)
                length = 2;
            else if (c >= 0xe0 && c <= 0xef)
                length = 3;
            else if (c >= 0xf0 && c <= 0xf4)
                length = 4;
            if (length > 1 && i + length <= value.size() && text_safe(value.substr(i, length))) {
                std::uint32_t code = c & (length == 2 ? 0x1fU : length == 3 ? 0x0fU : 7U);
                for (std::size_t j = 1; j < length; ++j)
                    code = (code << 6) | (static_cast<unsigned char>(value[i + j]) & 0x3fU);
                if ((code >= 0x80 && code <= 0x9f) || code == 0x200b || code == 0x2028 || code == 0x2029 ||
                    (code >= 0x202a && code <= 0x202e) || code == 0x2060 || (code >= 0x2066 && code <= 0x2069) ||
                    code == 0xfeff)
                    escape_unicode(part, code);
                else
                    part = value.substr(i, length);
            } else {
                length = 1;
                escape_byte(part, c);
            }
        }
        if (out.size() + part.size() > text_limit) {
            if (out.size() <= text_limit - 3)
                out += "...";
            else {
                while (out.size() > text_limit - 3) {
                    auto back = static_cast<unsigned char>(out.back());
                    out.pop_back();
                    while (!out.empty() && (back & 0xc0) == 0x80) {
                        back = static_cast<unsigned char>(out.back());
                        out.pop_back();
                    }
                }
                out += "...";
            }
            break;
        }
        out += part;
        i += length;
    }
    return out;
}

void record_security_event(RunResult &result, SecurityEvent event) {
    event.action = security_text(event.action);
    event.source = security_text(event.source);
    event.code_kind = security_text(event.code_kind);
    event.target = security_text(event.target);
    event.detail = security_text(event.detail);
    if (!event.count)
        event.count = 1;
    if (!event.timestamp_ms)
        event.timestamp_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                              std::chrono::system_clock::now().time_since_epoch())
                                                              .count());
    for (auto &existing : result.security_events) {
        if (same(existing, event)) {
            existing.count = add_saturated(existing.count, event.count);
            return;
        }
    }
    if (result.security_events.size() >= max_security_events) {
        result.security_events_dropped = add_saturated(result.security_events_dropped, event.count);
        return;
    }
    result.security_events.push_back(std::move(event));
}

std::string security_line(const SecurityEvent &event) {
    std::string line = "type=" + security_event_name(event.type) + " action=" + quoted(security_text(event.action)) +
                       " outcome=" + security_outcome_name(event.outcome) +
                       " source=" + quoted(security_text(event.source));
    if (event.timestamp_ms)
        line += " timestamp_ms=" + std::to_string(event.timestamp_ms);
    if (event.pid)
        line += " pid=" + std::to_string(event.pid);
    if (event.target_pid)
        line += " target_pid=" + std::to_string(event.target_pid);
    if (event.code) {
        line += " code=" + std::to_string(event.code);
        if (!event.code_kind.empty())
            line += " code_kind=" + quoted(security_text(event.code_kind));
    }
    if (event.access_mask) {
        line += " access_mask=0x";
        for (int shift = 28; shift >= 0; shift -= 4)
            line.push_back(hex[(event.access_mask >> shift) & 15]);
    }
    if (!event.target.empty())
        line += " target=" + quoted(security_text(event.target));
    if (!event.detail.empty())
        line += " detail=" + quoted(security_text(event.detail));
    if (event.count != 1)
        line += " count=" + std::to_string(event.count);
    return line;
}

} // namespace sandbox::detail
