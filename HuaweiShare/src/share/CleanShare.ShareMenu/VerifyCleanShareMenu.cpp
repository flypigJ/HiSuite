#include "CleanShareMenu.cpp"
#include <shellapi.h>
#include <iostream>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return 2;
    if (std::wstring(ShareText(true, 0x0804)) != L"通过华为分享发送" ||
        std::wstring(ShareText(true, 0x0409)) != L"Send with Huawei Share") return 13;

    const std::vector<std::wstring> paths = { L"C:\\测试 文件夹\\A & B.txt", L"C:\\测试 文件夹\\末尾\\", L"quote\"inside.txt" };
    std::wstring cmd = L"HuaweiShare.exe --share";
    for (const auto& p : paths) cmd += L" " + Quote(p);
    int count = 0;
    auto parsed = CommandLineToArgvW(cmd.c_str(), &count);
    if (!parsed || count != 5) return 3;
    for (int i = 0; i < 3; ++i)
        if (parsed[i + 2] != paths[i]) { LocalFree(parsed); return 4; }
    LocalFree(parsed);

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    HMODULE dll = nullptr;
    IExplorerCommand* explorer = nullptr;
    HRESULT hr = E_FAIL;
    if (std::wstring(argv[1]) == L"--registered") {
        hr = CoCreateInstance(CleanShareClsid, nullptr, CLSCTX_LOCAL_SERVER, IID_IExplorerCommand, reinterpret_cast<void**>(&explorer));
        if (FAILED(hr)) { std::cerr << "COM activation failed: " << std::hex << hr << std::endl; return 12; }
    } else {
        dll = LoadLibraryW(argv[1]);
        if (!dll) return 5;
        auto getClass = reinterpret_cast<HRESULT (WINAPI*)(REFCLSID, REFIID, void**)>(GetProcAddress(dll, "DllGetClassObject"));
        IClassFactory* factory = nullptr;
        if (!getClass || FAILED(getClass(CleanShareClsid, IID_IClassFactory, reinterpret_cast<void**>(&factory)))) return 6;
        hr = factory->CreateInstance(nullptr, IID_IExplorerCommand, reinterpret_cast<void**>(&explorer));
        factory->Release();
        if (FAILED(hr)) return 7;
    }

    LPWSTR title = nullptr;
    hr = explorer->GetTitle(nullptr, &title);
    if (FAILED(hr) || !title || std::wstring(title) != ShareText(true)) return 8;
    CoTaskMemFree(title);

    LPWSTR icon = nullptr;
    hr = explorer->GetIcon(nullptr, &icon);
    if (FAILED(hr) || !icon) return 9;
    std::wstring iconStr(icon);
    CoTaskMemFree(icon);
    auto iconPath = iconStr.substr(0, iconStr.rfind(L','));
    for (int resId : { 101, 102 }) {
        HICON extracted = nullptr;
        UINT iconCount = ExtractIconExW(iconPath.c_str(), -resId, &extracted, nullptr, 1);
        if (iconCount != 1 || !extracted) return 10;
        DestroyIcon(extracted);
    }

    EXPCMDSTATE state = ECS_ENABLED;
    if (FAILED(explorer->GetState(nullptr, FALSE, &state)) || state != ECS_HIDDEN) return 11;

    for (int i = 2; i < argc; ++i) {
        IShellItem* item = nullptr;
        IShellItemArray* items = nullptr;
        if (FAILED(SHCreateItemFromParsingName(argv[i], nullptr, IID_PPV_ARGS(&item)))) return 14;
        hr = SHCreateShellItemArrayFromShellItem(item, IID_PPV_ARGS(&items));
        item->Release();
        if (FAILED(hr)) return 15;
        hr = explorer->GetState(items, FALSE, &state);
        items->Release();
        if (FAILED(hr) || state != ECS_ENABLED) return 16;
    }

    explorer->Release();
    if (dll) FreeLibrary(dll);
    CoUninitialize();
    std::cout << "{\"passed\":true,\"clsid\":\"3ac55b4a-ab04-4191-99f4-4c34cb9cf79a\",\"filesAndFolders\":true}" << std::endl;
    return 0;
}
