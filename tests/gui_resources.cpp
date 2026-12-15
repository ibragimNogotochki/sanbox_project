#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "../src/gui/dialogs.h"

#include <iostream>
#include <string>
#include <string_view>

namespace {
const LPCWSTR manifest_type = MAKEINTRESOURCEW(24); // RT_MANIFEST for wide resource APIs.
const LPCWSTR dialog_type = MAKEINTRESOURCEW(5);    // RT_DIALOG for wide resource APIs, even without UNICODE.

struct ManifestCount {
    unsigned int names = 0;
    unsigned int languages = 0;
    bool has_application_id = false;
    bool ok = true;
};

BOOL CALLBACK count_language(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR parameter) {
    auto &count = *reinterpret_cast<ManifestCount *>(parameter);
    ++count.languages;
    return TRUE;
}

BOOL CALLBACK count_name(HMODULE module, LPCWSTR, LPWSTR name, LONG_PTR parameter) {
    auto &count = *reinterpret_cast<ManifestCount *>(parameter);
    ++count.names;
    if (IS_INTRESOURCE(name) && reinterpret_cast<ULONG_PTR>(name) == 1)
        count.has_application_id = true;
    if (!EnumResourceLanguagesW(module, manifest_type, name, count_language, parameter))
        count.ok = false;
    return TRUE;
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::cerr << "usage: sandbox_gui_resources <sandboxgui.exe>\n";
        return 1;
    }
    const int length = MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, nullptr, 0);
    if (length <= 0) {
        std::cerr << "cannot convert executable path\n";
        return 1;
    }
    std::wstring path(static_cast<std::size_t>(length), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, path.data(), length)) {
        std::cerr << "cannot convert executable path\n";
        return 1;
    }
    HMODULE module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
    if (!module) {
        std::cerr << "cannot load GUI resources: " << GetLastError() << '\n';
        return 1;
    }

    ManifestCount count;
    if (!EnumResourceNamesW(module, manifest_type, count_name, reinterpret_cast<LONG_PTR>(&count))) {
        std::cerr << "cannot enumerate manifest resources: " << GetLastError() << '\n';
        FreeLibrary(module);
        return 1;
    }
    if (!count.ok || count.names != 1 || count.languages != 1 || !count.has_application_id) {
        std::cerr << "expected exactly one RT_MANIFEST/1; names=" << count.names << ", languages=" << count.languages
                  << ", application ID=" << count.has_application_id << '\n';
        FreeLibrary(module);
        return 1;
    }

    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(1), manifest_type);
    HGLOBAL data = resource ? LoadResource(module, resource) : nullptr;
    const char *bytes = data ? static_cast<const char *>(LockResource(data)) : nullptr;
    const DWORD size = resource ? SizeofResource(module, resource) : 0;
    if (!bytes || size == 0) {
        std::cerr << "cannot read application manifest\n";
        FreeLibrary(module);
        return 1;
    }
    const std::string_view manifest(bytes, size);
    const bool expected = manifest.find("SandboxRunner.GUI") != std::string_view::npos &&
                          manifest.find("Microsoft.Windows.Common-Controls") != std::string_view::npos &&
                          manifest.find("asInvoker") != std::string_view::npos &&
                          manifest.find("PerMonitorV2") != std::string_view::npos;
    const bool dialogs = FindResourceW(module, MAKEINTRESOURCEW(IDD_ADVANCED), dialog_type) != nullptr &&
                         FindResourceW(module, MAKEINTRESOURCEW(IDD_SERVICE), dialog_type) != nullptr;
    FreeLibrary(module);
    if (!expected) {
        std::cerr << "application manifest is missing expected identity or settings\n";
        return 1;
    }
    if (!dialogs) {
        std::cerr << "advanced limits or service dialog resource is missing\n";
        return 1;
    }
    return 0;
}
