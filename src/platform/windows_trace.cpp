#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <evntrace.h>
#include <tdh.h>

namespace sandbox::detail {
namespace {
const GUID mitigation_provider = {0xfae10392, 0xf0af, 0x4ac0, {0xb8, 0xff, 0x9f, 0x4d, 0x92, 0x0c, 0x3c, 0xdf}};
const GUID general_provider = {0xa68ca8b7, 0x004f, 0xd7b6, {0xa6, 0x98, 0x07, 0xe2, 0xde, 0x0f, 0x1f, 0x5d}};
const GUID registry_provider = {0x70eb4f03, 0xc1de, 0x4f73, {0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd}};
const GUID file_provider = {0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}};
constexpr std::uint64_t filetime_epoch = 11644473600000ULL;
constexpr std::uint32_t status_access_denied = 0xc0000022U;
constexpr std::uint32_t status_privilege_not_held = 0xc0000061U;
constexpr std::size_t max_pending_files = 256;

bool provider_is(const GUID &left, const GUID &right) {
    return left.Data1 == right.Data1 && left.Data2 == right.Data2 && left.Data3 == right.Data3 &&
           std::memcmp(left.Data4, right.Data4, sizeof(left.Data4)) == 0;
}
std::uint64_t event_time(const EVENT_RECORD &record) {
    if (record.EventHeader.TimeStamp.QuadPart <= 0)
        return 0;
    auto value = static_cast<std::uint64_t>(record.EventHeader.TimeStamp.QuadPart);
    auto milliseconds = value / 10000;
    return milliseconds > filetime_epoch ? milliseconds - filetime_epoch : 0;
}
std::uint64_t now_ms() {
    FILETIME file{};
    GetSystemTimeAsFileTime(&file);
    ULARGE_INTEGER value{};
    value.LowPart = file.dwLowDateTime;
    value.HighPart = file.dwHighDateTime;
    return value.QuadPart / 10000 - filetime_epoch;
}
std::string warning(const std::string &provider, ULONG code) {
    return "ETW " + provider + " unavailable (" + std::to_string(code) + "); security audit is best-effort";
}
void add_warning(RunResult &result, const std::string &message) {
    if (!message.empty() && std::find(result.warnings.begin(), result.warnings.end(), message) == result.warnings.end())
        result.warnings.push_back(message);
}
void count_tdh(const EVENT_RECORD &record) {
    if (provider_is(record.EventHeader.ProviderId, mitigation_provider))
        memory_counter(MemoryCounter::MitigationTdh);
    else if (provider_is(record.EventHeader.ProviderId, registry_provider))
        memory_counter(MemoryCounter::RegistryTdh);
    else if (provider_is(record.EventHeader.ProviderId, file_provider))
        memory_counter(MemoryCounter::FileTdh);
    else if (provider_is(record.EventHeader.ProviderId, general_provider))
        memory_counter(MemoryCounter::GeneralTdh);
}

template <class T> bool property_dword(const EVENT_RECORD &record, const wchar_t *name, T &value) {
    count_tdh(record);
    static_assert(sizeof(T) == sizeof(DWORD), "ETW DWORD property must be 32 bits");
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
    descriptor.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    DWORD raw = 0;
    if (TdhGetPropertySize(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
        size != sizeof(raw))
        return false;
    if (TdhGetProperty(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, size,
                       reinterpret_cast<PBYTE>(&raw)) != ERROR_SUCCESS)
        return false;
    value = static_cast<T>(raw);
    return true;
}
bool property_pointer(const EVENT_RECORD &record, const wchar_t *name, std::uint64_t &value) {
    count_tdh(record);
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
    descriptor.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
        (size != 4 && size != 8))
        return false;
    std::uint64_t raw = 0;
    if (TdhGetProperty(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, size,
                       reinterpret_cast<PBYTE>(&raw)) != ERROR_SUCCESS)
        return false;
    value = raw;
    return true;
}
bool property_string(const EVENT_RECORD &record, const wchar_t *name, std::wstring &value) {
    count_tdh(record);
    PROPERTY_DATA_DESCRIPTOR descriptor{};
    descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
    descriptor.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
        size == 0 || size > 65536 || size % sizeof(wchar_t) != 0)
        return false;
    std::vector<unsigned char> bytes(size);
    if (TdhGetProperty(const_cast<PEVENT_RECORD>(&record), 0, nullptr, 1, &descriptor, size, bytes.data()) !=
        ERROR_SUCCESS)
        return false;
    value.resize(size / sizeof(wchar_t));
    std::memcpy(value.data(), bytes.data(), size);
    auto end = value.find(L'\0');
    if (end != std::wstring::npos)
        value.resize(end);
    return true;
}

class Payload {
  public:
    explicit Payload(const EVENT_RECORD &record)
        : data_(static_cast<const unsigned char *>(record.UserData)), size_(record.UserDataLength) {}
    bool u16(std::uint16_t &value) {
        if (!data_ || offset_ + 2 > size_)
            return false;
        value = static_cast<std::uint16_t>(data_[offset_] | (static_cast<std::uint16_t>(data_[offset_ + 1]) << 8));
        offset_ += 2;
        return true;
    }
    bool u32(std::uint32_t &value) {
        if (!data_ || offset_ + 4 > size_)
            return false;
        std::memcpy(&value, data_ + offset_, sizeof(value));
        offset_ += 4;
        return true;
    }
    bool pointer(std::uint64_t &value, std::size_t size) {
        if ((size != 4 && size != 8) || !data_ || offset_ > size_ || size > size_ - offset_)
            return false;
        value = 0;
        std::memcpy(&value, data_ + offset_, size);
        offset_ += size;
        return true;
    }
    bool sized(std::wstring &value, bool bytes) {
        std::uint16_t length = 0;
        if (!u16(length))
            return false;
        if (bytes && (length % 2))
            return false;
        auto count = bytes ? length / 2 : length;
        if (static_cast<std::size_t>(count) > (size_ - offset_) / sizeof(wchar_t))
            return false;
        value.resize(count);
        if (count)
            std::memcpy(value.data(), data_ + offset_, static_cast<std::size_t>(count) * sizeof(wchar_t));
        offset_ += static_cast<std::size_t>(count) * sizeof(wchar_t);
        auto end = value.find(L'\0');
        if (end != std::wstring::npos)
            value.resize(end);
        return true;
    }
    bool skip_sized(bool bytes) {
        std::uint16_t length = 0;
        if (!u16(length) || (bytes && (length % 2)))
            return false;
        auto count = bytes ? length / 2 : length;
        return skip(static_cast<std::size_t>(count) * sizeof(wchar_t));
    }
    bool null_string(std::wstring &value) {
        if (!data_)
            return false;
        value.clear();
        while (offset_ + sizeof(wchar_t) <= size_) {
            wchar_t c{};
            std::memcpy(&c, data_ + offset_, sizeof(c));
            offset_ += sizeof(c);
            if (!c)
                return true;
            if (value.size() < 32768)
                value.push_back(c);
        }
        return false;
    }
    bool skip(std::size_t count) {
        if (!data_ || offset_ > size_ || count > size_ - offset_)
            return false;
        offset_ += count;
        return true;
    }
    void align(std::size_t boundary) {
        if (offset_ % boundary)
            offset_ += boundary - offset_ % boundary;
    }
    bool at_end() const { return offset_ == size_; }

  private:
    const unsigned char *data_;
    std::size_t size_;
    std::size_t offset_ = 0;
};

bool raw_mitigation_pid(const EVENT_RECORD &record, bool bytes, bool aligned, DWORD &pid) {
    Payload data(record);
    if (!data.skip_sized(bytes) || !data.skip_sized(bytes))
        return false;
    if (aligned)
        data.align(4);
    std::uint32_t value = 0;
    if (!data.u32(value) || !value)
        return false;
    pid = value;
    return true;
}
bool raw_mitigation(const EVENT_RECORD &record, bool bytes, bool aligned, DWORD &pid, std::wstring &target) {
    Payload data(record);
    std::wstring ignored;
    std::uint32_t raw_pid = 0;
    if (!data.sized(ignored, bytes) || !data.sized(ignored, bytes))
        return false;
    if (aligned)
        data.align(4);
    if (!data.u32(raw_pid) || !raw_pid)
        return false;
    pid = raw_pid;
    auto id = record.EventHeader.EventDescriptor.Id;
    if (id == 3 || id == 4 || id == 5 || id == 6 || id == 11 || id == 12) {
        // Creation time (8), start key (8), three signature/protection bytes, thread ID (4), thread time (8).
        if (!data.skip(19))
            return true;
        if (aligned)
            data.align(4);
        if (!data.skip(12))
            return true;
        if ((id == 11 || id == 12) && !data.skip(2))
            return true;
        (void)data.sized(target, bytes);
    }
    return true;
}
void raw_general(const EVENT_RECORD &record, std::wstring &mode, std::wstring &object_type, std::wstring &target) {
    Payload data(record);
    (void)data.null_string(mode);
    (void)data.null_string(object_type);
    (void)data.null_string(target);
}
std::size_t pointer_size(const EVENT_RECORD &record) {
    if (record.EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER)
        return 4;
    if (record.EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER)
        return 8;
    return sizeof(void *);
}
bool raw_file_create(const EVENT_RECORD &record, std::uint64_t &irp, std::wstring &target) {
    Payload data(record);
    auto size = pointer_size(record);
    if (!data.pointer(irp, size))
        return false;
    auto version = record.EventHeader.EventDescriptor.Version;
    if (!data.skip(version == 0 ? 2 * size + 12 : size + 16))
        return false;
    // FileName is the final field. Some kernel builds omit the terminator or report an empty name;
    // keep the bounded tail instead of invoking TDH for every tracked file open.
    return data.null_string(target) || !target.empty() || data.at_end();
}
bool raw_file_end(const EVENT_RECORD &record, std::uint64_t &irp, std::uint32_t &status) {
    Payload data(record);
    auto size = pointer_size(record);
    if (!data.pointer(irp, size) || !data.skip(size))
        return false;
    return data.u32(status);
}
std::wstring join_target(const std::wstring &base, const std::wstring &name) {
    if (base.empty())
        return name;
    if (name.empty())
        return base;
    if (base.back() == L'\\' && name.front() == L'\\')
        return base + name.substr(1);
    if (base.back() == L'\\' || name.front() == L'\\')
        return base + name;
    return base + L"\\" + name;
}
bool raw_registry_status(const EVENT_RECORD &record, std::uint32_t &status) {
    Payload data(record);
    auto id = record.EventHeader.EventDescriptor.Id;
    auto size = pointer_size(record);
    if (!data.skip(id == 1 || id == 2 ? 2 * size : size) || !data.u32(status))
        return false;
    return status == 0 || (status & 0xc0000000U) == 0xc0000000U || (status & 0xc0000000U) == 0x80000000U;
}
bool raw_registry(const EVENT_RECORD &record, std::uint32_t &status, std::wstring &target) {
    Payload data(record);
    auto id = record.EventHeader.EventDescriptor.Id;
    auto size = pointer_size(record);
    if (!data.skip(id == 1 || id == 2 ? 2 * size : size) || !data.u32(status))
        return false;
    if (id == 1 || id == 2) {
        if (!data.skip(4))
            return true;
        std::wstring base, name;
        (void)data.null_string(base);
        (void)data.null_string(name);
        target = join_target(base, name);
    } else {
        if (id == 4 || id == 5 || id == 7 || id == 10 || id == 11) {
            if (!data.skip(8))
                return true;
        } else if (id == 8 || id == 9) {
            if (!data.skip(12))
                return true;
        }
        (void)data.null_string(target);
        if (id == 5 || id == 6 || id == 7) {
            std::wstring value;
            (void)data.null_string(value);
            target = join_target(target, value);
        }
    }
    return true;
}
bool access_status(std::uint32_t status) {
    return status == status_access_denied || status == status_privilege_not_held;
}
std::string utf8(const std::wstring &value) {
    try {
        return utf8_from_wide(value);
    } catch (const std::exception &) {
        return {};
    }
}
bool looks_like_path(const std::wstring &value) {
    return !value.empty() && (value[0] == L'\\' || (value.size() >= 2 && value[1] == L':'));
}

struct RunTrace {
    Profile profile;
    bool win32k = false;
    std::uint64_t started = 0;
    std::uint64_t memory_sequence = 0;
    bool closing = false;
    bool loss_baseline = false;
    std::uint64_t lost_start = 0, buffers_lost_start = 0;
    RunResult events;
    std::mutex mutex;
};

class Trace {
  public:
    Trace() {
        try {
            enable_privilege(SE_SYSTEM_PROFILE_NAME);
        } catch (const std::exception &) {
            // The service can still collect user-mode providers if this privilege is unavailable.
        }
        name_ = L"SandboxRunner-Security-" + std::to_wstring(GetCurrentProcessId());
        properties_.properties.Wnode.BufferSize = static_cast<ULONG>(sizeof(properties_));
        properties_.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties_.properties.BufferSize = 64;
        properties_.properties.MinimumBuffers = 4;
        properties_.properties.MaximumBuffers = 16;
        properties_.properties.FlushTimer = 1;
        properties_.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        properties_.properties.LoggerNameOffset = static_cast<ULONG>(offsetof(TraceProperties, name));
        auto code = StartTraceW(&session_, name_.c_str(), &properties_.properties);
        if (code == ERROR_ALREADY_EXISTS) {
            // The name contains this process ID; only an orphan from the same PID can own it.
            (void)ControlTraceW(0, name_.c_str(), &properties_.properties, EVENT_TRACE_CONTROL_STOP);
            code = StartTraceW(&session_, name_.c_str(), &properties_.properties);
        }
        if (code != ERROR_SUCCESS) {
            session_ = 0;
            session_warning_ = warning("security audit session", code);
            memory_trace_state(0);
            return;
        }
        memory_trace_state(1);
        EVENT_TRACE_LOGFILEW log{};
        log.LoggerName = name_.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.EventRecordCallback = event_callback;
        log.BufferCallback = buffer_callback;
        log.Context = this;
        consumer_ = OpenTraceW(&log);
        if (consumer_ == INVALID_PROCESSTRACE_HANDLE) {
            auto error = GetLastError();
            session_warning_ = warning("security audit consumer", error ? error : ERROR_GEN_FAILURE);
            (void)ControlTraceW(session_, nullptr, &properties_.properties, EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
            memory_trace_state(0);
            return;
        }
        memory_trace_state(3);
        try {
            thread_ = std::thread([this] {
                auto code = ProcessTrace(&consumer_, 1, nullptr, nullptr);
                if (code != ERROR_SUCCESS && code != ERROR_CANCELLED && code != ERROR_CTX_CLOSE_PENDING)
                    process_error_.store(code);
            });
        } catch (const std::exception &) {
            session_warning_ = "ETW security audit consumer unavailable (thread creation failed); security audit is best-effort";
            (void)CloseTrace(consumer_);
            consumer_ = INVALID_PROCESSTRACE_HANDLE;
            (void)ControlTraceW(session_, nullptr, &properties_.properties, EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
            memory_trace_state(0);
            return;
        }
        code = EnableTraceEx2(session_, &mitigation_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                              0xffffffffffffffffULL, 0, 1000, nullptr);
        mitigation_ = code == ERROR_SUCCESS;
        if (!mitigation_)
            mitigation_warning_ = warning("security mitigations", code);
        code = EnableTraceEx2(session_, &general_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                              0x20, 0, 1000, nullptr);
        general_ = code == ERROR_SUCCESS;
        if (!general_)
            general_warning_ = warning("kernel access checks", code) + "; file/registry/handle denials may be unreported";
        code = EnableTraceEx2(session_, &registry_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                              0xff7e, 0, 1000, nullptr);
        registry_ = code == ERROR_SUCCESS;
        if (!registry_)
            registry_warning_ = warning("kernel registry", code) + "; registry denials may be unreported";
        code = EnableTraceEx2(session_, &file_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                              0xc0, 0, 1000, nullptr);
        file_ = code == ERROR_SUCCESS;
        if (!file_)
            file_warning_ = warning("kernel file", code) + "; file denials may be unreported";
        memory_trace_state(3U | (mitigation_ ? 4U : 0U) | (general_ ? 8U : 0U) | (registry_ ? 16U : 0U) |
                           (file_ ? 32U : 0U));
    }
    ~Trace() {
        if (consumer_ != INVALID_PROCESSTRACE_HANDLE) {
            (void)CloseTrace(consumer_);
            if (thread_.joinable())
                thread_.join();
        }
        if (session_) {
            (void)ControlTraceW(session_, nullptr, &properties_.properties, EVENT_TRACE_CONTROL_STOP);
            session_ = 0;
        }
    }
    void add(DWORD pid, const std::shared_ptr<RunTrace> &state) {
        if (!pid)
            return;
        auto loss = loss_counts();
        std::lock_guard<std::mutex> lock(mutex_);
        if (!state->loss_baseline) {
            state->lost_start = loss.events;
            state->buffers_lost_start = loss.buffers;
            state->loss_baseline = true;
        }
        runs_[pid] = state;
    }
    void warnings(RunResult &result) const {
        add_warning(result, session_warning_);
        add_warning(result, mitigation_warning_);
        add_warning(result, general_warning_);
        add_warning(result, registry_warning_);
        add_warning(result, file_warning_);
    }
    void finish(const std::shared_ptr<RunTrace> &state, RunResult &result) {
        if (session_ && (mitigation_ || general_ || registry_ || file_)) {
            {
                std::lock_guard<std::mutex> lock(control_mutex_);
                auto code = ControlTraceW(session_, nullptr, &properties_.properties, EVENT_TRACE_CONTROL_FLUSH);
                memory_trace_flush(code);
            }
            memory_snapshot(state->memory_sequence, "trace-flush");
            // FlushTrace queues delivery; give the consumer a bounded interval to process it.
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            memory_snapshot(state->memory_sequence, "trace-delivery");
        }
        auto process_error = process_error_.load();
        if (process_error)
            add_warning(result, warning("security audit consumer", process_error));
        auto loss = loss_counts();
        memory_snapshot(state->memory_sequence, "trace-loss");
        if (loss.events > state->lost_start)
            add_warning(result, "ETW security audit lost " + std::to_string(loss.events - state->lost_start) +
                                    " event(s); some attempts may be missing");
        if (loss.buffers > state->buffers_lost_start)
            add_warning(result, "ETW security audit lost " + std::to_string(loss.buffers - state->buffers_lost_start) +
                                    " real-time buffer(s); some attempts may be missing");
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto it = runs_.begin(); it != runs_.end();) {
                if (it->second == state)
                    it = runs_.erase(it);
                else
                    ++it;
            }
            for (auto it = files_.begin(); it != files_.end();) {
                if (it->second.state == state)
                    it = files_.erase(it);
                else
                    ++it;
            }
        }
        memory_snapshot(state->memory_sequence, "trace-cleared");
        std::lock_guard<std::mutex> lock(state->mutex);
        state->closing = true;
        for (const auto &event : state->events.security_events)
            record_security_event(result, event);
        auto dropped = state->events.security_events_dropped;
        auto max = std::numeric_limits<std::uint64_t>::max();
        result.security_events_dropped = dropped > max - result.security_events_dropped
                                             ? max
                                             : result.security_events_dropped + dropped;
    }

  private:
    struct TraceProperties {
        EVENT_TRACE_PROPERTIES properties{};
        wchar_t name[128]{};
    };
    struct Loss {
        std::uint64_t events = 0, buffers = 0;
    };
    Loss loss_counts() {
        if (!session_)
            return {};
        std::lock_guard<std::mutex> lock(control_mutex_);
        TraceProperties stats{};
        stats.properties.Wnode.BufferSize = static_cast<ULONG>(sizeof(stats));
        stats.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        stats.properties.LoggerNameOffset = static_cast<ULONG>(offsetof(TraceProperties, name));
        std::copy(name_.begin(), name_.end(), stats.name);
        if (ControlTraceW(session_, nullptr, &stats.properties, EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS)
            return {};
        return {stats.properties.EventsLost, stats.properties.RealTimeBuffersLost};
    }
    struct FileRequest {
        std::shared_ptr<RunTrace> state;
        DWORD pid = 0;
        std::string target;
        std::chrono::steady_clock::time_point time;
    };
    void file_start(const EVENT_RECORD &record, const std::shared_ptr<RunTrace> &state) {
        std::uint64_t irp = 0;
        std::wstring target;
        bool has_target = raw_file_create(record, irp, target);
        if (!irp)
            (void)property_pointer(record, L"Irp", irp);
        if (!has_target)
            (void)property_string(record, L"FileName", target);
        if (!irp)
            return;
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        for (auto it = files_.begin(); it != files_.end();) {
            if (now - it->second.time > std::chrono::seconds(10))
                it = files_.erase(it);
            else
                ++it;
        }
        if (files_.size() >= max_pending_files && !files_.count(irp)) {
            auto oldest = std::min_element(files_.begin(), files_.end(), [](const auto &left, const auto &right) {
                return left.second.time < right.second.time;
            });
            files_.erase(oldest);
        }
        files_[irp] = {state, record.EventHeader.ProcessId, security_text(utf8(target)), now};
    }
    void file_end(const EVENT_RECORD &record) {
        // File completion is global. The first raw field is the IRP: filter by it before calling TDH.
        // Decoding all system completions while a payload has any outstanding request is expensive and
        // can retain private memory in the service across runs.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (files_.empty())
                return;
        }
        std::uint64_t irp = 0;
        std::uint32_t status = 0;
        bool has_status = raw_file_end(record, irp, status);
        if (!irp)
            return; // The v0 manifest starts with IRP; an absent IRP cannot be correlated safely.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!files_.count(irp))
                return;
        }
        if (!has_status)
            has_status = property_dword(record, L"Status", status);
        if (!has_status)
            return;
        FileRequest request;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto it = files_.find(irp);
            if (it == files_.end())
                return;
            if (std::chrono::steady_clock::now() - it->second.time > std::chrono::seconds(10)) {
                files_.erase(it);
                return;
            }
            request = std::move(it->second);
            files_.erase(it);
        }
        if (!request.state || !access_status(status))
            return;
        SecurityEvent event;
        event.type = SecurityEventType::AccessDenied;
        event.action = "file_open";
        event.outcome = SecurityOutcome::Blocked;
        event.source = "etw_kernel_file";
        event.pid = request.pid;
        event.code = status;
        event.code_kind = "ntstatus";
        event.timestamp_ms = event_time(record);
        event.target = request.target;
        event.detail = "Windows kernel file operation returned a security denial";
        append_event(request.state, event);
    }
    static const char *registry_action(USHORT id) {
        switch (id) {
        case 1:
            return "registry_create_key";
        case 2:
            return "registry_open_key";
        case 3:
            return "registry_delete_key";
        case 4:
            return "registry_query_key";
        case 5:
            return "registry_set_value";
        case 6:
            return "registry_delete_value";
        case 7:
            return "registry_query_value";
        case 8:
            return "registry_enumerate_key";
        case 9:
            return "registry_enumerate_value";
        case 10:
            return "registry_query_multiple_values";
        case 11:
            return "registry_set_information";
        case 14:
            return "registry_query_security";
        case 15:
            return "registry_set_security";
        default:
            return nullptr;
        }
    }
    void registry_event(const EVENT_RECORD &record, const std::shared_ptr<RunTrace> &state) {
        auto action = registry_action(record.EventHeader.EventDescriptor.Id);
        if (!action)
            return;
        std::uint32_t status = 0;
        bool has_status = raw_registry_status(record, status);
        if (!has_status)
            has_status = property_dword(record, L"Status", status);
        if (!has_status || !access_status(status))
            return;
        std::wstring target, base, name, value;
        std::uint32_t raw_status = 0;
        bool has_target = raw_registry(record, raw_status, target) && !target.empty();
        if (!has_target) {
            if (record.EventHeader.EventDescriptor.Id == 1 || record.EventHeader.EventDescriptor.Id == 2) {
                bool has_base = property_string(record, L"BaseName", base);
                bool has_name = property_string(record, L"RelativeName", name);
                has_target = has_base && has_name;
                target = join_target(base, name);
            } else {
                has_target = property_string(record, L"KeyName", target);
                if (record.EventHeader.EventDescriptor.Id == 5 || record.EventHeader.EventDescriptor.Id == 6 ||
                    record.EventHeader.EventDescriptor.Id == 7) {
                    bool has_value = property_string(record, L"ValueName", value);
                    has_target = has_target && has_value;
                    target = join_target(target, value);
                }
            }
        }
        SecurityEvent event;
        event.type = SecurityEventType::AccessDenied;
        event.action = action;
        event.outcome = SecurityOutcome::Blocked;
        event.source = "etw_kernel_registry";
        event.pid = record.EventHeader.ProcessId;
        event.code = status;
        event.code_kind = "ntstatus";
        event.timestamp_ms = event_time(record);
        event.target = utf8(target);
        event.detail = "Windows kernel registry operation returned a security denial";
        append_event(state, event);
    }
    static ULONG WINAPI buffer_callback(PEVENT_TRACE_LOGFILEW) {
        // Loss statistics are queried from EVENT_TRACE_PROPERTIES, not this callback's unused EventsLost field.
        return TRUE;
    }
    static VOID WINAPI event_callback(PEVENT_RECORD record) {
        if (record && record->UserContext)
            static_cast<Trace *>(record->UserContext)->event(*record);
    }
    std::shared_ptr<RunTrace> find(DWORD pid) {
        if (!pid)
            return {};
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = runs_.find(pid);
        return it == runs_.end() ? std::shared_ptr<RunTrace>{} : it->second;
    }
    bool has_runs() {
        std::lock_guard<std::mutex> lock(mutex_);
        return !runs_.empty();
    }
    void event(const EVENT_RECORD &record) {
        auto timestamp = event_time(record);
        if (provider_is(record.EventHeader.ProviderId, mitigation_provider)) {
            auto id = record.EventHeader.EventDescriptor.Id;
            if (id < 1 || id > 12 || record.EventHeader.EventDescriptor.Version != 0)
                return;
            memory_counter(MemoryCounter::Mitigation);
            if (!has_runs())
                return;
            DWORD pid = record.EventHeader.ProcessId;
            auto state = find(pid);
            bool raw_pid_found = false;
            if (!state) {
                for (bool bytes : {false, true}) {
                    for (bool aligned : {false, true}) {
                        DWORD raw_pid = 0;
                        if (raw_mitigation_pid(record, bytes, aligned, raw_pid)) {
                            raw_pid_found = true;
                            state = find(raw_pid);
                            if (state) {
                                pid = raw_pid;
                                break;
                            }
                        }
                    }
                    if (state)
                        break;
                }
            }
            if (!state && !raw_pid_found) {
                // The manifest is authoritative for version 0. Only unknown raw layouts need TDH;
                // decoding every global mitigation event can retain memory in the service.
                if (!property_dword(record, L"CallingProcessId", pid))
                    (void)property_dword(record, L"ProcessId", pid);
                state = find(pid);
            }
            if (!state || (state->started && timestamp && timestamp < state->started && state->started - timestamp > 100))
                return;
            if (id <= 2 && state->profile.dynamic_code)
                return;
            if ((id == 3 || id == 4) && !state->profile.child_policy)
                return;
            if ((id == 9 || id == 10) && !state->win32k)
                return;
            if ((id == 11 || id == 12) && !state->profile.microsoft_only)
                return;
            SecurityEvent event;
            event.source = "etw_security_mitigations";
            event.outcome = id % 2 ? SecurityOutcome::Blocked : SecurityOutcome::Observed;
            event.pid = pid ? pid : record.EventHeader.ProcessId;
            event.timestamp_ms = timestamp;
            if (id <= 2) {
                event.type = SecurityEventType::DynamicCode;
                event.action = "dynamic_code";
            } else if (id <= 4) {
                event.type = SecurityEventType::SpawnAttempt;
                event.action = "child_process_policy";
            } else if (id <= 6) {
                event.type = SecurityEventType::ImageLoad;
                event.action = "low_integrity_image";
            } else if (id <= 8) {
                event.type = SecurityEventType::ImageLoad;
                event.action = "remote_image";
            } else if (id <= 10) {
                event.type = SecurityEventType::Win32k;
                event.action = "win32k_system_call";
            } else {
                event.type = SecurityEventType::ImageLoad;
                event.action = "signature";
            }
            std::wstring target;
            if (id == 3 || id == 4 || id == 5 || id == 6 || id == 11 || id == 12) {
                DWORD raw_pid = 0;
                for (bool bytes : {false, true}) {
                    for (bool aligned : {false, true}) {
                        if (raw_mitigation(record, bytes, aligned, raw_pid, target) && raw_pid == pid &&
                            looks_like_path(target))
                            break;
                        target.clear();
                    }
                    if (!target.empty())
                        break;
                }
                if (target.empty()) {
                    if (id == 3 || id == 4)
                        (void)property_string(record, L"ChildImagePathName", target);
                    else
                        (void)property_string(record, L"ImageName", target);
                }
            }
            event.target = utf8(target);
            event.detail = id % 2 ? "Windows reported a process mitigation violation"
                                  : "Windows reported a mitigation warning; the event does not confirm enforcement";
            append_event(state, event);
        } else if (provider_is(record.EventHeader.ProviderId, general_provider) &&
                   record.EventHeader.EventDescriptor.Id == 14 && record.EventHeader.EventDescriptor.Version == 0) {
            // This Error-level event is emitted by SeLogAccessFailure, not for successful access checks.
            auto state = find(record.EventHeader.ProcessId);
            if (!state || (state->started && timestamp && timestamp < state->started && state->started - timestamp > 100))
                return;
            memory_counter(MemoryCounter::General);
            std::wstring mode, object_type, target;
            bool has_mode = property_string(record, L"Mode", mode);
            bool has_type = property_string(record, L"ObjectType", object_type);
            bool has_target = property_string(record, L"ObjectName", target);
            if (!has_mode || !has_type || !has_target) {
                std::wstring raw_mode, raw_type, raw_target;
                raw_general(record, raw_mode, raw_type, raw_target);
                if (!has_mode)
                    mode = raw_mode;
                if (!has_type)
                    object_type = raw_type;
                if (!has_target)
                    target = raw_target;
            }
            if (object_type.empty() && target.empty())
                return;
            SecurityEvent event;
            event.type = SecurityEventType::AccessDenied;
            event.action = "access_check";
            event.outcome = SecurityOutcome::Blocked;
            event.source = "etw_kernel_general";
            event.pid = record.EventHeader.ProcessId;
            event.timestamp_ms = timestamp;
            event.target = utf8(target);
            (void)property_dword(record, L"AccessMask", event.access_mask);
            event.detail = "Windows reported a failed access check";
            if (!object_type.empty())
                event.detail += "; object type: " + utf8(object_type);
            if (!mode.empty())
                event.detail += "; mode: " + utf8(mode);
            append_event(state, event);
        } else if (provider_is(record.EventHeader.ProviderId, registry_provider)) {
            if (record.EventHeader.EventDescriptor.Version != 0)
                return;
            auto state = find(record.EventHeader.ProcessId);
            if (state && (!state->started || !timestamp || timestamp >= state->started || state->started - timestamp <= 100)) {
                memory_counter(MemoryCounter::Registry);
                registry_event(record, state);
            }
        } else if (provider_is(record.EventHeader.ProviderId, file_provider)) {
            auto id = record.EventHeader.EventDescriptor.Id;
            auto version = record.EventHeader.EventDescriptor.Version;
            if (id == 12 && version <= 1) {
                auto state = find(record.EventHeader.ProcessId);
                if (state && (!state->started || !timestamp || timestamp >= state->started || state->started - timestamp <= 100)) {
                    memory_counter(MemoryCounter::FileStart);
                    file_start(record, state);
                }
            } else if (id == 24 && version == 0) {
                memory_counter(MemoryCounter::FileEnd);
                file_end(record);
            }
        }
    }
    static void append_event(const std::shared_ptr<RunTrace> &state, const SecurityEvent &event) {
        std::lock_guard<std::mutex> lock(state->mutex);
        if (!state->closing)
            record_security_event(state->events, event);
    }
    std::wstring name_;
    TraceProperties properties_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE consumer_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread thread_;
    std::mutex mutex_, control_mutex_;
    std::map<DWORD, std::shared_ptr<RunTrace>> runs_;
    std::map<std::uint64_t, FileRequest> files_;
    std::atomic<ULONG> process_error_{0};
    bool mitigation_ = false, general_ = false, registry_ = false, file_ = false;
    std::string session_warning_, mitigation_warning_, general_warning_, registry_warning_, file_warning_;
};

std::mutex global_mutex;
std::shared_ptr<Trace> global_trace;
bool diagnostic_trace_disabled() {
    auto root = path_from_utf8(service_data_root());
    return GetFileAttributesW((root / L"memory-diagnostics.enabled").wstring().c_str()) != INVALID_FILE_ATTRIBUTES &&
           GetFileAttributesW((root / L"trace-diagnostics.disabled").wstring().c_str()) != INVALID_FILE_ATTRIBUTES;
}
std::shared_ptr<Trace> get_trace() {
    if (diagnostic_trace_disabled())
        return {};
    std::lock_guard<std::mutex> lock(global_mutex);
    if (!global_trace)
        global_trace = std::make_shared<Trace>();
    return global_trace;
}
} // namespace

struct SecurityTraceSubscription::Impl {
    std::shared_ptr<Trace> trace;
    std::shared_ptr<RunTrace> state;
    RunResult *result = nullptr;
};
SecurityTraceSubscription::SecurityTraceSubscription(DWORD pid, const Profile &profile, bool win32k, RunResult &result,
                                                       std::uint64_t memory_sequence) {
    try {
        impl_ = std::make_unique<Impl>();
        impl_->trace = get_trace();
        if (!impl_->trace) {
            impl_.reset();
            return;
        }
        impl_->state = std::make_shared<RunTrace>();
        impl_->state->memory_sequence = memory_sequence;
        impl_->state->profile = profile;
        impl_->state->win32k = win32k;
        impl_->state->started = now_ms();
        impl_->result = &result;
        impl_->trace->warnings(result);
        impl_->trace->add(pid, impl_->state);
    } catch (const std::exception &) {
        add_warning(result, "ETW security audit unavailable (initialization failed); security audit is best-effort");
        impl_.reset();
    }
}
SecurityTraceSubscription::~SecurityTraceSubscription() {
    if (impl_ && impl_->trace && impl_->state && impl_->result)
        impl_->trace->finish(impl_->state, *impl_->result);
}
void SecurityTraceSubscription::track(DWORD pid) {
    if (impl_ && impl_->trace && impl_->state)
        impl_->trace->add(pid, impl_->state);
}
void shutdown_security_trace() {
    std::shared_ptr<Trace> old;
    {
        std::lock_guard<std::mutex> lock(global_mutex);
        old = std::move(global_trace);
    }
    old.reset();
}
} // namespace sandbox::detail
#endif
