#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
extern "C" EXPORT int sandbox_unsigned_marker() {
    return 1;
}

#ifdef _WIN32
#include <windows.h>
extern "C" EXPORT void CALLBACK Entry(HWND, HINSTANCE, LPSTR, int) {}
#endif
