#ifdef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"
#include "windows_internal.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

#include <heapapi.h>
#include <psapi.h>

namespace sandbox::detail {
namespace {
std::mutex sequence_mutex;
std::uint64_t sequence = 0;
std::atomic<bool> diagnostics{false};
std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(MemoryCounter::Count)> counters{};
bool marker_exists() {
    auto path = path_from_utf8(service_data_root()) / L"memory-diagnostics.enabled";
    return GetFileAttributesW(path.wstring().c_str()) != INVALID_FILE_ATTRIBUTES;
}
const char *counter_name(MemoryCounter counter) {
    switch (counter) {
    case MemoryCounter::Mitigation: return "mitigation";
    case MemoryCounter::MitigationTdh: return "mitigation_tdh";
    case MemoryCounter::Registry: return "registry";
    case MemoryCounter::RegistryTdh: return "registry_tdh";
    case MemoryCounter::FileStart: return "file_start";
    case MemoryCounter::FileEnd: return "file_end";
    case MemoryCounter::FileTdh: return "file_tdh";
    case MemoryCounter::General: return "general";
    case MemoryCounter::GeneralTdh: return "general_tdh";
    case MemoryCounter::Count: break;
    }
    return "";
}
struct SizeCount {
    SIZE_T size = 0;
    std::uint64_t count = 0;
};
std::string heap_stats() {
    std::array<HANDLE, 64> heaps{};
    auto count = GetProcessHeaps(static_cast<DWORD>(heaps.size()), heaps.data());
    if (count > heaps.size())
        count = static_cast<DWORD>(heaps.size());
    std::string output;
    for (DWORD i = 0; i < count; ++i) {
        auto heap = heaps[i];
        if (!heap || !HeapLock(heap))
            continue;
        HEAP_SUMMARY summary{};
        bool have_summary = false;
        std::array<SizeCount, 128> sizes{};
        std::uint64_t busy = 0, blocks = 0;
        {
            struct Unlock {
                HANDLE heap;
                ~Unlock() { HeapUnlock(heap); }
            } unlock{heap};
            summary.cb = sizeof(summary);
            have_summary = HeapSummary(heap, 0, &summary) != 0;
            PROCESS_HEAP_ENTRY entry{};
            while (HeapWalk(heap, &entry)) {
                if (!(entry.wFlags & PROCESS_HEAP_ENTRY_BUSY))
                    continue;
                busy += entry.cbData;
                ++blocks;
                auto it = std::find_if(sizes.begin(), sizes.end(), [&](const auto &item) {
                    return item.size == entry.cbData;
                });
                if (it == sizes.end()) {
                    it = std::find_if(sizes.begin(), sizes.end(), [](const auto &item) { return !item.count; });
                    if (it == sizes.end())
                        it = std::min_element(sizes.begin(), sizes.end(), [](const auto &left, const auto &right) {
                            return left.count < right.count;
                        });
                    *it = {entry.cbData, 1};
                } else
                    ++it->count;
            }
        }
        std::sort(sizes.begin(), sizes.end(), [](const auto &left, const auto &right) {
            return left.size * left.count > right.size * right.count;
        });
        if (!output.empty())
            output += ';';
        output += std::to_string(i) + ':' + std::to_string(busy) + '/' + std::to_string(blocks);
        if (have_summary)
            output += '/' + std::to_string(summary.cbCommitted) + '/' + std::to_string(summary.cbReserved);
        for (std::size_t j = 0; j < 5 && sizes[j].count; ++j)
            output += ',' + std::to_string(sizes[j].size) + 'x' + std::to_string(sizes[j].count);
    }
    return output;
}
std::string virtual_stats() {
    std::uint64_t private_bytes = 0, private_rw = 0, mapped = 0, image = 0, reserved = 0;
    std::array<SizeCount, 128> sizes{};
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    auto address = reinterpret_cast<std::uintptr_t>(system.lpMinimumApplicationAddress);
    auto maximum = reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress);
    while (address <= maximum) {
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(address), &info, sizeof(info)))
            break;
        auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
        if (base < address || !info.RegionSize || info.RegionSize > maximum - base)
            break;
        if (info.State == MEM_COMMIT) {
            if (info.Type == MEM_PRIVATE) {
                private_bytes += info.RegionSize;
                if ((info.Protect & 0xff) == PAGE_READWRITE || (info.Protect & 0xff) == PAGE_EXECUTE_READWRITE)
                    private_rw += info.RegionSize;
                auto it = std::find_if(sizes.begin(), sizes.end(), [&](const auto &item) {
                    return item.size == info.RegionSize;
                });
                if (it == sizes.end()) {
                    it = std::find_if(sizes.begin(), sizes.end(), [](const auto &item) { return !item.count; });
                    if (it == sizes.end())
                        it = std::min_element(sizes.begin(), sizes.end(), [](const auto &left, const auto &right) {
                            return left.count < right.count;
                        });
                    *it = {info.RegionSize, 1};
                } else
                    ++it->count;
            } else if (info.Type == MEM_MAPPED)
                mapped += info.RegionSize;
            else if (info.Type == MEM_IMAGE)
                image += info.RegionSize;
        } else if (info.State == MEM_RESERVE) {
            reserved += info.RegionSize;
        }
        address = base + info.RegionSize;
    }
    std::sort(sizes.begin(), sizes.end(), [](const auto &left, const auto &right) {
        return left.size * left.count > right.size * right.count;
    });
    std::string regions;
    for (std::size_t i = 0; i < 5 && sizes[i].count; ++i) {
        if (!regions.empty())
            regions += ',';
        regions += std::to_string(sizes[i].size) + 'x' + std::to_string(sizes[i].count);
    }
    return std::to_string(private_bytes) + '/' + std::to_string(private_rw) + '/' + std::to_string(mapped) + '/' +
           std::to_string(image) + '/' + std::to_string(reserved) + ";regions=" + regions;
}
} // namespace

std::uint64_t memory_run() {
    std::lock_guard<std::mutex> lock(sequence_mutex);
    auto active = marker_exists();
    if (active && !diagnostics.load()) {
        sequence = 0;
        for (auto &counter : counters)
            counter.store(0);
    }
    diagnostics.store(active);
    if (!active)
        return 0;
    return ++sequence;
}
void memory_counter(MemoryCounter counter) {
    if (diagnostics.load() && counter < MemoryCounter::Count)
        ++counters[static_cast<std::size_t>(counter)];
}
void memory_snapshot(std::uint64_t run, const char *phase) {
    if (!run || (run > 8 && run % 100 != 5 && run % 100 != 6))
        return;
    if (run > 8 && run % 100 == 6 && std::string(phase) != "end")
        return;
    PROCESS_MEMORY_COUNTERS_EX process{};
    process.cb = sizeof(process);
    DWORD memory_error = 0;
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PPROCESS_MEMORY_COUNTERS>(&process), process.cb))
        memory_error = GetLastError();
    DWORD handles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handles);
    std::string line = "MEMORY n=" + std::to_string(run) + " phase=" + phase + " rss=" +
                       std::to_string(process.WorkingSetSize) + " private=" + std::to_string(process.PrivateUsage) +
                       " handles=" + std::to_string(handles) + " memory_error=" + std::to_string(memory_error) +
                       " virtual=" + virtual_stats() + " heaps=" + heap_stats();
    for (std::size_t i = 0; i < static_cast<std::size_t>(MemoryCounter::Count); ++i)
        line += std::string(" ") + counter_name(static_cast<MemoryCounter>(i)) + '=' +
                std::to_string(counters[i].load());
    emit_log(default_config().log_file, line);
}
} // namespace sandbox::detail
#endif
