#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <string>
#include <vector>
#include <new>

static HMODULE moduleHandle;
static LONG references = 0;

// Independent CLSID dedicated to CleanShare / HuaweiShare.exe (never collides with HonorHardwareSuite).
static const CLSID CleanShareClsid = {0x3ac55b4a, 0xab04, 0x4191, {0x99, 0xf4, 0x4c, 0x34, 0xcb, 0x9c, 0xf7, 0x9a}};

static int ShareIconResource() {
    DWORD light = 1, bytes = sizeof(light);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &bytes);
    return light ? 101 : 102;
}

static const wchar_t* ShareText(bool title, LANGID language = GetUserDefaultUILanguage()) {
    bool chinese = PRIMARYLANGID(language) == LANG_CHINESE;
    return title
        ? (chinese ? L"通过华为分享发送" : L"Send with Huawei Share")
        : (chinese ? L"通过独立华为分享发送到附近设备" : L"Send selected files or folders with Huawei Share");
}

static std::wstring ModulePath() {
    std::vector<wchar_t> buffer(32768);
    DWORD count = GetModuleFileNameW(moduleHandle, buffer.data(), static_cast<DWORD>(buffer.size()));
    return count && count < buffer.size() ? std::wstring(buffer.data(), count) : L"";
}

static std::wstring ResolveHuaweiShareExe() {
    auto path = ModulePath();
    auto slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return L"";
    std::wstring dir = path.substr(0, slash);
    std::wstring sameDir = dir + L"\\HuaweiShare.exe";
    if (GetFileAttributesW(sameDir.c_str()) != INVALID_FILE_ATTRIBUTES) return sameDir;
    auto parentSlash = dir.find_last_of(L"\\/");
    if (parentSlash != std::wstring::npos) {
        std::wstring parentExe = dir.substr(0, parentSlash) + L"\\HuaweiShare.exe";
        if (GetFileAttributesW(parentExe.c_str()) != INVALID_FILE_ATTRIBUTES) return parentExe;
    }
    return sameDir;
}

static std::wstring Quote(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t c : value) {
        if (c == L'\\') { ++slashes; continue; }
        result.append(slashes * (c == L'"' ? 2 : 1), L'\\');
        slashes = 0;
        if (c == L'"') result += L'\\';
        result += c;
    }
    result.append(slashes * 2, L'\\');
    result += L'"';
    return result;
}

static HRESULT Launch(const std::wstring& exe, std::wstring command) {
    STARTUPINFOW startup = { sizeof(startup) };
    PROCESS_INFORMATION process = {};
    if (CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process)) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return S_OK;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ELEVATION_REQUIRED) {
        std::wstring quotedExe = Quote(exe);
        std::wstring params;
        if (command.size() > quotedExe.size() && command.compare(0, quotedExe.size(), quotedExe) == 0) {
            params = command.substr(quotedExe.size());
            while (!params.empty() && params.front() == L' ') params.erase(params.begin());
        }
        SHELLEXECUTEINFOW sei = { sizeof(sei) };
        sei.fMask = SEE_MASK_NOASYNC;
        sei.lpVerb = L"runas";
        sei.lpFile = exe.c_str();
        sei.lpParameters = params.empty() ? nullptr : params.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&sei)) return S_OK;
        err = GetLastError();
    }
    return HRESULT_FROM_WIN32(err);
}

class CleanShareCommand final : public IExplorerCommand, public IObjectWithSite {
    LONG count = 1;
    IUnknown* site = nullptr;

    HRESULT Selection(IShellItemArray* supplied, IShellItemArray** result) {
        *result = nullptr;
        if (supplied) { supplied->AddRef(); *result = supplied; return S_OK; }
        if (!site) return E_FAIL;
        IFolderView2* view = nullptr;
        HRESULT hr = IUnknown_QueryService(site, SID_SFolderView, IID_PPV_ARGS(&view));
        if (FAILED(hr)) return hr;
        hr = view->GetSelection(FALSE, result);
        view->Release();
        return hr;
    }

public:
    CleanShareCommand() { InterlockedIncrement(&references); }
    ~CleanShareCommand() {
        if (site) site->Release();
        InterlockedDecrement(&references);
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        if (IsEqualIID(iid, IID_IUnknown) || IsEqualIID(iid, IID_IExplorerCommand)) {
            *result = static_cast<IExplorerCommand*>(this); AddRef(); return S_OK;
        }
        if (IsEqualIID(iid, IID_IObjectWithSite)) {
            *result = static_cast<IObjectWithSite*>(this); AddRef(); return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override { return InterlockedIncrement(&count); }
    ULONG STDMETHODCALLTYPE Release() override { auto left = InterlockedDecrement(&count); if (!left) delete this; return left; }

    HRESULT STDMETHODCALLTYPE SetSite(IUnknown* value) override {
        if (value) value->AddRef();
        if (site) site->Release();
        site = value;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetSite(REFIID iid, void** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        return site ? site->QueryInterface(iid, result) : E_FAIL;
    }

    HRESULT STDMETHODCALLTYPE GetTitle(IShellItemArray*, LPWSTR* value) override {
        return SHStrDupW(ShareText(true), value);
    }

    HRESULT STDMETHODCALLTYPE GetIcon(IShellItemArray*, LPWSTR* value) override {
        std::wstring spec = ModulePath() + L",-" + std::to_wstring(ShareIconResource());
        return SHStrDupW(spec.c_str(), value);
    }

    HRESULT STDMETHODCALLTYPE GetToolTip(IShellItemArray*, LPWSTR* value) override {
        return SHStrDupW(ShareText(false), value);
    }

    HRESULT STDMETHODCALLTYPE GetCanonicalName(GUID* value) override {
        if (!value) return E_POINTER;
        *value = CleanShareClsid;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetState(IShellItemArray* items, BOOL, EXPCMDSTATE* value) override {
        if (!value) return E_POINTER;
        *value = ECS_HIDDEN;
        IShellItemArray* selection = nullptr;
        if (FAILED(Selection(items, &selection))) return S_OK;
        DWORD itemCount = 0;
        if (FAILED(selection->GetCount(&itemCount)) || itemCount == 0) { selection->Release(); return S_OK; }
        IShellItem* item = nullptr;
        if (SUCCEEDED(selection->GetItemAt(0, &item))) {
            SFGAOF flags = 0;
            if (SUCCEEDED(item->GetAttributes(SFGAO_FILESYSTEM, &flags)) && (flags & SFGAO_FILESYSTEM))
                *value = ECS_ENABLED;
            item->Release();
        }
        selection->Release();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Invoke(IShellItemArray* items, IBindCtx*) override {
        IShellItemArray* selection = nullptr;
        HRESULT hr = Selection(items, &selection);
        if (FAILED(hr)) return hr;
        struct Guard { IShellItemArray* p; ~Guard() { p->Release(); } } guard{selection};

        const auto exe = ResolveHuaweiShareExe();
        if (exe.empty() || GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES)
            return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);

        DWORD itemCount = 0;
        hr = selection->GetCount(&itemCount);
        if (FAILED(hr)) return hr;

        const auto prefix = Quote(exe) + L" --share";
        std::wstring command = prefix;
        bool pending = false;
        for (DWORD i = 0; i < itemCount; ++i) {
            IShellItem* item = nullptr;
            if (FAILED(selection->GetItemAt(i, &item))) continue;
            SFGAOF flags = 0;
            LPWSTR path = nullptr;
            hr = item->GetAttributes(SFGAO_FILESYSTEM, &flags);
            if (SUCCEEDED(hr) && (flags & SFGAO_FILESYSTEM))
                hr = item->GetDisplayName(SIGDN_FILESYSPATH, &path);
            item->Release();
            if (FAILED(hr) || !path) continue;
            std::wstring arg = L" " + Quote(path);
            CoTaskMemFree(path);
            if (prefix.size() + arg.size() >= 32760) return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
            if (command.size() + arg.size() >= 32760 && pending) {
                hr = Launch(exe, command);
                if (FAILED(hr)) return hr;
                command = prefix;
                pending = false;
            }
            command += arg;
            pending = true;
        }
        return pending ? Launch(exe, command) : E_INVALIDARG;
    }

    HRESULT STDMETHODCALLTYPE GetFlags(EXPCMDFLAGS* value) override {
        if (!value) return E_POINTER;
        *value = ECF_DEFAULT;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE EnumSubCommands(IEnumExplorerCommand** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        return E_NOTIMPL;
    }
};

class Factory final : public IClassFactory {
    LONG count = 1;
public:
    Factory() { InterlockedIncrement(&references); }
    ~Factory() { InterlockedDecrement(&references); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (IsEqualIID(iid, IID_IUnknown) || IsEqualIID(iid, IID_IClassFactory)) {
            *value = static_cast<IClassFactory*>(this); AddRef(); return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return InterlockedIncrement(&count); }
    ULONG STDMETHODCALLTYPE Release() override { auto left = InterlockedDecrement(&count); if (!left) delete this; return left; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** result) override {
        if (outer) return CLASS_E_NOAGGREGATION;
        auto cmd = new(std::nothrow) CleanShareCommand();
        if (!cmd) return E_OUTOFMEMORY;
        HRESULT hr = cmd->QueryInterface(iid, result);
        cmd->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) InterlockedIncrement(&references); else InterlockedDecrement(&references);
        return S_OK;
    }
};

extern "C" __declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void** result) {
    if (!IsEqualCLSID(clsid, CleanShareClsid)) return CLASS_E_CLASSNOTAVAILABLE;
    auto factory = new(std::nothrow) Factory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT hr = factory->QueryInterface(iid, result);
    factory->Release();
    return hr;
}

extern "C" __declspec(dllexport) HRESULT WINAPI DllCanUnloadNow() {
    return references == 0 ? S_OK : S_FALSE;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        moduleHandle = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}

#ifdef CLEANSHARE_MENU_HOST
int WINAPI wWinMain(HINSTANCE module, HINSTANCE, PWSTR, int) {
    moduleHandle = module;
    auto exe = ResolveHuaweiShareExe();
    return FAILED(Launch(exe, Quote(exe)));
}
#endif
