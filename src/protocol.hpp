#pragma once

#include "sandbox/sandbox.hpp"
#include <cstdint>
#include <string>

namespace sandbox::detail {

constexpr std::size_t frame_header_size = 12;
SANDBOX_API std::uint32_t crc32(const std::string &data);
SANDBOX_API std::string encode_frame(const std::string &payload);
SANDBOX_API std::uint32_t frame_length(const std::string &header);
SANDBOX_API bool frame_valid(const std::string &header, const std::string &payload);
SANDBOX_API std::string decode_frame(const std::string &frame);
SANDBOX_API std::string handle_request(ISandboxRunner &runner, const std::string &data);
SANDBOX_API std::string pipe_request(const std::string &operation, const std::string &id = "",
                                     const RunRequest *request = nullptr);

} // namespace sandbox::detail
