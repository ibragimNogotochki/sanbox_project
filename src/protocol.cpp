#include "sandbox/sandbox.hpp"
#include "protocol.hpp"
#include "json.hpp"
#include "internal.hpp"

#include <algorithm>
#include <limits>

namespace sandbox::detail {
namespace {
using Json = detail::Json;
std::uint32_t read_u32(const std::string &data, std::size_t offset) {
    return (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset])) << 24) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 1])) << 16) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 2])) << 8) |
           static_cast<unsigned char>(data[offset + 3]);
}
void write_u32(std::string &data, std::uint32_t n) {
    data.push_back(static_cast<char>((n >> 24) & 255));
    data.push_back(static_cast<char>((n >> 16) & 255));
    data.push_back(static_cast<char>((n >> 8) & 255));
    data.push_back(static_cast<char>(n & 255));
}
std::string response(bool ok, const std::string &error = {}) {
    return Json::map({{"ok", Json::boolean_value(ok)},
                      {"error", Json::string(error)},
                      {"version", Json::number(protocol_version)}})
        .dump();
}
std::string result_response(const RunResult &result) {
    return Json::map({{"ok", Json::boolean_value(true)},
                      {"version", Json::number(protocol_version)},
                      {"result", parse_json(to_json(result))}})
        .dump();
}
} // namespace

std::uint32_t crc32(const std::string &data) {
    std::uint32_t crc = 0xffffffffU;
    for (unsigned char c : data) {
        crc ^= c;
        for (int i = 0; i < 8; ++i)
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}
std::string encode_frame(const std::string &payload) {
    if (payload.empty() || payload.size() > max_frame_bytes)
        throw Error("invalid frame payload length");
    std::string frame = "SBX1";
    write_u32(frame, static_cast<std::uint32_t>(payload.size()));
    write_u32(frame, crc32(payload));
    frame += payload;
    return frame;
}
std::uint32_t frame_length(const std::string &header) {
    if (header.size() != frame_header_size || header.compare(0, 4, "SBX1") != 0)
        throw Error("invalid frame magic/header");
    auto length = read_u32(header, 4);
    if (length == 0 || length > max_frame_bytes)
        throw Error("invalid frame length");
    return length;
}
bool frame_valid(const std::string &header, const std::string &payload) {
    if (header.size() != frame_header_size || payload.size() != frame_length(header))
        return false;
    return read_u32(header, 8) == crc32(payload);
}
std::string decode_frame(const std::string &frame) {
    if (frame.size() < frame_header_size)
        throw Error("truncated frame");
    auto header = frame.substr(0, frame_header_size);
    auto length = frame_length(header);
    if (frame.size() != frame_header_size + length)
        throw Error("frame length mismatch");
    auto payload = frame.substr(frame_header_size);
    if (!frame_valid(header, payload))
        throw Error("frame CRC mismatch");
    return payload;
}
std::string pipe_request(const std::string &operation, const std::string &id, const RunRequest *request) {
    std::map<std::string, Json> object{{"op", Json::string(operation)}, {"version", Json::number(protocol_version)}};
    if (!id.empty())
        object.emplace("run_id", Json::string(id));
    if (request)
        object.emplace("request", parse_json(to_json(*request)));
    return Json::map(std::move(object)).dump();
}
std::string handle_request(ISandboxRunner &runner, const std::string &data) {
    try {
        auto j = parse_json(data);
        const auto &object = j.as_object();
        for (const auto &field : object)
            if (field.first != "op" && field.first != "version" && field.first != "request" && field.first != "run_id")
                throw Error("unknown request field: " + field.first);
        if (j.at("version").as_uint() != protocol_version)
            throw Error("unsupported protocol version");
        auto op = j.at("op").as_string();
        if (op == "ping")
            return Json::map({{"ok", Json::boolean_value(true)},
                              {"version", Json::number(protocol_version)},
                              {"pong", Json::boolean_value(true)}})
                .dump();
        if (op == "run") {
            if (!j.has("request"))
                throw Error("missing request");
            auto request = request_from_json(j.at("request").dump());
            return result_response(runner.run(request));
        }
        if (op == "cancel") {
            if (!j.has("run_id"))
                throw Error("missing run_id");
            auto id = sanitize_run_id(j.at("run_id").as_string());
            return Json::map({{"ok", Json::boolean_value(true)},
                              {"version", Json::number(protocol_version)},
                              {"cancelled", Json::boolean_value(runner.cancel(id))}})
                .dump();
        }
        if (op == "inspect") {
            std::string id;
            if (j.has("run_id"))
                id = sanitize_run_id(j.at("run_id").as_string());
            std::vector<Json> results;
            for (const auto &result : runner.history()) {
                if (id.empty() || result.run_id == id) {
                    auto item = result;
                    if (id.empty()) {
                        item.stdout_stream.data.clear();
                        item.stderr_stream.data.clear();
                    }
                    results.push_back(parse_json(to_json(item)));
                }
            }
            if (!id.empty() && results.empty())
                throw Error("run not found");
            return Json::map({{"ok", Json::boolean_value(true)},
                              {"version", Json::number(protocol_version)},
                              {"results", Json::list(std::move(results))}})
                .dump();
        }
        if (op == "clean") {
            auto id = j.has("run_id") ? sanitize_run_id(j.at("run_id").as_string()) : std::string{};
            return Json::map({{"ok", Json::boolean_value(true)},
                              {"version", Json::number(protocol_version)},
                              {"cleaned", Json::boolean_value(runner.clean(id))}})
                .dump();
        }
        if (op == "profiles") {
            std::vector<Json> names;
            for (const auto &name : runner.profiles())
                names.push_back(Json::string(name));
            return Json::map({{"ok", Json::boolean_value(true)},
                              {"version", Json::number(protocol_version)},
                              {"profiles", Json::list(std::move(names))}})
                .dump();
        }
        throw Error("unknown operation");
    } catch (const std::exception &e) {
        return response(false, e.what());
    }
}

} // namespace sandbox::detail
