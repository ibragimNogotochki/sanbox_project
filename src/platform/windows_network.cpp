#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

#include <fwpmu.h>

namespace sandbox::detail {
namespace {
// The GUIDs are part of fwpmu.h in the Windows SDK; spelling them here also supports MinGW cross-toolchains.
constexpr GUID layer_connect_v4{0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
constexpr GUID layer_connect_v6{0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
constexpr GUID layer_receive_v4{0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
constexpr GUID layer_receive_v6{0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}};
constexpr GUID layer_listen_v4{0x88bb5dad, 0x76d7, 0x4227, {0x9c, 0x71, 0xdf, 0x0a, 0x3e, 0xd7, 0xbe, 0x7e}};
constexpr GUID layer_listen_v6{0x7ac9de24, 0x17dd, 0x4814, {0xb4, 0xbd, 0xa9, 0xfb, 0xc9, 0x5a, 0x32, 0x1b}};
constexpr GUID layer_resource_v4{0x1247d66d, 0x0b60, 0x4a15, {0x8d, 0x44, 0x71, 0x55, 0xd0, 0xf5, 0x3a, 0x0c}};
constexpr GUID layer_resource_v6{0x55a650e1, 0x5f0a, 0x4eca, {0xa6, 0x53, 0x88, 0xf5, 0x3b, 0x26, 0xaa, 0x8c}};
constexpr GUID condition_package{0x71bc78fa, 0xf17c, 0x4997, {0xa6, 0x02, 0x6a, 0xbb, 0x26, 0x1f, 0x35, 0x1c}};
constexpr UINT32 dynamic_session = 0x00000001; // FWPM_SESSION_FLAG_DYNAMIC
constexpr UINT32 disabled_filter = 0x00000020; // FWPM_FILTER_FLAG_DISABLED
constexpr UINT64 filter_weight = 0x0fffffffffffffffULL; // FWPM_AUTO_WEIGHT_MAX (60 bits)
struct Layer {
    GUID key;
    const wchar_t *name;
};
const std::array<Layer, 8> layers{{{layer_connect_v4, L"connect-v4"}, {layer_connect_v6, L"connect-v6"},
                                  {layer_receive_v4, L"receive-v4"}, {layer_receive_v6, L"receive-v6"},
                                  {layer_listen_v4, L"listen-v4"}, {layer_listen_v6, L"listen-v6"},
                                  {layer_resource_v4, L"resource-v4"}, {layer_resource_v6, L"resource-v6"}}};
bool same_guid(const GUID &left, const GUID &right) {
    return left.Data1 == right.Data1 && left.Data2 == right.Data2 && left.Data3 == right.Data3 &&
           std::equal(std::begin(left.Data4), std::end(left.Data4), std::begin(right.Data4));
}
GUID random_guid() {
    auto id = new_run_id();
    GUID value{};
    value.Data1 = static_cast<unsigned long>(std::stoul(id.substr(0, 8), nullptr, 16));
    value.Data2 = static_cast<unsigned short>(std::stoul(id.substr(9, 4), nullptr, 16));
    value.Data3 = static_cast<unsigned short>(std::stoul(id.substr(14, 4), nullptr, 16));
    for (int i = 0; i < 8; ++i) {
        auto offset = i < 2 ? 19 + i * 2 : 24 + (i - 2) * 2;
        value.Data4[i] = static_cast<unsigned char>(std::stoul(id.substr(offset, 2), nullptr, 16));
    }
    return value;
}
std::string wfp_error(const std::string &operation, DWORD code) {
    auto message = process_error("WFP " + operation + " (network isolation)", code);
    if (code >= 0x80000000U) {
        std::ostringstream out;
        out << " (0x" << std::hex << code << ")";
        message += out.str();
    }
    return message;
}
void wfp_check(DWORD code, const std::string &operation) {
    if (code != ERROR_SUCCESS)
        throw Error(wfp_error(operation, code));
}
void cleanup_error(RunResult &result, const std::string &message) {
    result.reason = Reason::InternalError;
    if (result.error.empty())
        result.error = message;
    else if (result.error.find(message) == std::string::npos)
        result.error += "; " + message;
}
} // namespace

struct NetworkPolicy::Impl {
    Impl(const std::string &run_id, const std::string &package, std::uint64_t sequence) : id(run_id), sid(sid_bytes(package)),
        sublayer(random_guid()), memory_sequence(sequence) {
        session_name = L"SandboxRunner " + wide_from_utf8(run_id) + L" network session";
        sublayer_name = L"SandboxRunner " + wide_from_utf8(run_id) + L" network";
        memory_snapshot(memory_sequence, "network-guid");
    }
    void initialize() {
        FWPM_SESSION0 session{};
        session.displayData.name = session_name.data();
        session.flags = dynamic_session;
        wfp_check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "FwpmEngineOpen0");
        memory_snapshot(memory_sequence, "network-open");
        FWPM_SUBLAYER0 layer{};
        layer.subLayerKey = sublayer;
        layer.displayData.name = sublayer_name.data();
        layer.flags = 0;
        layer.weight = 0xffff;
        wfp_check(FwpmSubLayerAdd0(engine, &layer, nullptr), "FwpmSubLayerAdd0");
        sublayer_added = true;
        FWPM_SUBLAYER0 *stored_layer = nullptr;
        wfp_check(FwpmSubLayerGetByKey0(engine, &sublayer, &stored_layer), "FwpmSubLayerGetByKey0");
        if (stored_layer) {
            auto weight = stored_layer->weight;
            auto key_matches = same_guid(stored_layer->subLayerKey, sublayer);
            FwpmFreeMemory0(reinterpret_cast<void **>(&stored_layer));
            // BFE assigns the closest available weight when another sublayer already owns 0xffff.
            // The default block action is hard; verify the assigned key and a nonzero priority, then
            // independently read back every filter, its action, and its package condition below.
            if (!key_matches || !weight)
                throw Error("WFP network sublayer verification failed (requested weight=65535, actual weight=" +
                            std::to_string(weight) + ")");
            assigned_weight = weight;
        } else
            throw Error("WFP network sublayer verification returned no object");
        memory_snapshot(memory_sequence, "network-layer");
        for (const auto &entry : layers) {
            FWPM_FILTER_CONDITION0 condition{};
            condition.fieldKey = condition_package;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_SID;
            condition.conditionValue.sid = reinterpret_cast<SID *>(sid.data());
            auto name = L"SandboxRunner " + wide_from_utf8(id) + L" " + entry.name;
            FWPM_FILTER0 filter{};
            filter.displayData.name = name.data();
            filter.layerKey = entry.key;
            filter.subLayerKey = sublayer;
            filter.weight.type = FWP_UINT64;
            UINT64 weight = filter_weight;
            filter.weight.uint64 = &weight;
            filter.numFilterConditions = 1;
            filter.filterCondition = &condition;
            filter.action.type = static_cast<FWP_ACTION_TYPE>(FWP_ACTION_BLOCK);
            UINT64 filter_id = 0;
            wfp_check(FwpmFilterAdd0(engine, &filter, nullptr, &filter_id), utf8_from_wide(entry.name));
            if (!filter_id)
                throw Error("WFP filter did not return a runtime ID");
            filters.push_back(filter_id);
            FWPM_FILTER0 *stored = nullptr;
            wfp_check(FwpmFilterGetById0(engine, filter_id, &stored), "FwpmFilterGetById0");
            if (!stored)
                throw Error("WFP filter verification returned no object");
            bool valid = stored->action.type == static_cast<FWP_ACTION_TYPE>(FWP_ACTION_BLOCK) &&
                         !(stored->flags & disabled_filter) && stored->weight.type == FWP_UINT64 && stored->weight.uint64 &&
                         *stored->weight.uint64 == filter_weight && same_guid(stored->layerKey, entry.key) &&
                         same_guid(stored->subLayerKey, sublayer) && stored->numFilterConditions == 1 &&
                         stored->filterCondition && same_guid(stored->filterCondition[0].fieldKey, condition_package) &&
                         stored->filterCondition[0].matchType == FWP_MATCH_EQUAL &&
                         stored->filterCondition[0].conditionValue.type == FWP_SID &&
                         stored->filterCondition[0].conditionValue.sid &&
                         EqualSid(stored->filterCondition[0].conditionValue.sid, sid.data());
            FwpmFreeMemory0(reinterpret_cast<void **>(&stored));
            if (!valid)
                throw Error("WFP filter verification failed for " + utf8_from_wide(entry.name));
        }
        memory_snapshot(memory_sequence, "network-filters");
    }
    void cleanup() {
        if (!engine)
            return;
        std::string error;
        auto record = [&](DWORD code, const std::string &operation) {
            if (code != ERROR_SUCCESS && code != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND) &&
                code != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) && code != ERROR_NOT_FOUND && error.empty())
                error = wfp_error(operation, code);
        };
        for (auto it = filters.rbegin(); it != filters.rend(); ++it)
            record(FwpmFilterDeleteById0(engine, *it), "FwpmFilterDeleteById0");
        filters.clear();
        if (sublayer_added)
            record(FwpmSubLayerDeleteByKey0(engine, &sublayer), "FwpmSubLayerDeleteByKey0");
        sublayer_added = false;
        record(FwpmEngineClose0(engine), "FwpmEngineClose0");
        engine = nullptr;
        if (!error.empty())
            throw Error(error);
    }
    std::string id;
    std::vector<unsigned char> sid;
    GUID sublayer{};
    std::wstring session_name;
    std::wstring sublayer_name;
    std::uint64_t memory_sequence = 0;
    HANDLE engine = nullptr;
    bool sublayer_added = false;
    UINT16 assigned_weight = 0;
    std::vector<UINT64> filters;
};
NetworkPolicy::NetworkPolicy(const std::string &run_id, const std::string &package, RunResult &result,
                             std::uint64_t memory_sequence)
    : impl_(std::make_unique<Impl>(run_id, package, memory_sequence)), result_(result) {
    try {
        impl_->initialize();
    } catch (const std::exception &e) {
        std::string error = e.what();
        try {
            impl_->cleanup();
        } catch (const std::exception &cleanup) {
            error += std::string("; ") + cleanup.what();
        }
        throw Error(error);
    }
}
unsigned short NetworkPolicy::sublayer_weight() const {
    return impl_->assigned_weight;
}
NetworkPolicy::~NetworkPolicy() {
    try {
        impl_->cleanup();
    } catch (const std::exception &e) {
        cleanup_error(result_, std::string("network isolation cleanup failed: ") + e.what());
    }
}
} // namespace sandbox::detail
#endif
