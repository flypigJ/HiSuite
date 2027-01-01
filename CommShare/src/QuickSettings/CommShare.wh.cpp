// ==WindhawkMod==
// @id              honor-companion-control-center
// @name            CommShare Mobile Data
// @description     A two-part mobile data control for the Windows 11 Quick Settings grid.
// @version         0.1.0
// @author          CommShare contributors
// @include         ShellHost.exe
// @architecture    x86-64
// @compilerOptions -lole32 -loleaut32 -lruntimeobject -luser32 -ladvapi32
// ==/WindhawkMod==

// This module is built with the project's existing portable Windhawk adapter.
// Its manager validates ShellHost.exe and ControlCenter.dll before enabling it.
// The mod has no network, process-launch, driver, or pairing capabilities.
#define WH_WINRT_WINUI2
#include <windows.h>
#include <windhawk_utils.h>
#include <winrt/Windows.ApplicationModel.Core.h>
#include <winrt/Windows.ApplicationModel.DataTransfer.h>
#include "TileGrid.h"
#include "TrayLink.h"
#include <atomic>
#include <mutex>
#include <thread>

namespace {
using namespace mobile;
using Dispatcher = winrt::Windows::UI::Core::CoreDispatcher;
using Focus = int (WINAPI*)(void*,void*);
using Count = int (WINAPI*)(void*);
using GridEvent = void (WINAPI*)(void*,void**,void**);
Focus systemFocus = nullptr;
Count systemCount = nullptr;
GridEvent updatePageDots = nullptr, systemDrag = nullptr;
std::atomic<bool> leaving{false};
std::atomic<DWORD> ownerThread{0};
std::mutex dispatcherLock;
Dispatcher dispatcher{nullptr};
C::GridViewItem launchItem{nullptr};
std::thread deferred;
winrt::handle stop;
constexpr wchar_t prefs[] = LR"(Software\CommShareLocal\QuickSettings)";
DWORD preference(const wchar_t* key, DWORD fallback) {
    DWORD value, size=sizeof(DWORD);
    return RegGetValueW(HKEY_CURRENT_USER,prefs,key,RRF_RT_REG_DWORD,nullptr,&value,&size)==ERROR_SUCCESS ?
        value : fallback;
}
void remember(const wchar_t* key, DWORD value) {
    RegSetKeyValueW(HKEY_CURRENT_USER,prefs,key,REG_DWORD,&value,sizeof(value));
}
void guard(bool begin) {
    if (begin) remember(L"PendingGridLayout",2);
    else RegDeleteKeyValueW(HKEY_CURRENT_USER,prefs,L"PendingGridLayout");
}
bool foreground() {
    auto window = GetForegroundWindow();
    DWORD id = 0;
    wchar_t name[80]{};
    return window && GetWindowThreadProcessId(window,&id) && id == GetCurrentProcessId() &&
        GetClassNameW(window,name,ARRAYSIZE(name)) && !wcscmp(name,L"ControlCenterWindow");
}

// Prefer the actual page grid inside the flyout. The CoreWindow's outer
// layout can cover the desktop and must never be used as the detail surface.
C::Grid pageHost(C::GridView const& list) {
    C::Grid best{nullptr};
    double score = 1e9;
    for (auto n=M::VisualTreeHelper::GetParent(list); n; n=M::VisualTreeHelper::GetParent(n)) {
        auto g=n.try_as<C::Grid>();
        if (!g) continue;
        auto w=g.ActualWidth(), h=g.ActualHeight();
        if (w<305 || w>490 || h<335 || h>740) continue;
        auto cost=std::abs(w-360)*3 + std::abs(h-386);
        if (cost<score) { best=g; score=cost; }
    }
    return best;
}

class Flyout {
    winrt::weak_ref<X::FrameworkElement> root;
    X::FrameworkElement pager{nullptr};
    X::DispatcherTimer timer;
    winrt::event_token pulse{};
    TrayLink link;
    std::unique_ptr<TileGrid> content;
    Subscriptions gestures;
    int attempts = 0, inactive = 0;
    bool needsLayout = false, pagePending = false, dragging = false, installing = false;
    void* pageOwner = nullptr;

    void schedule(int delay) {
        timer.Stop();
        timer.Interval(std::chrono::milliseconds(delay));
        timer.Start();
    }
    void notifyPager() {
        if (!pageOwner || !pagePending || !pager) return;
        pagePending = false;
        void* sender = nullptr;
        void* args = nullptr;
        updatePageDots(pageOwner,&sender,&args);
    }

    bool locate() {
        auto view = root.get();
        if (!view) return false;
        auto group = descend(view,[](auto const& node) {
            return winrt::get_class_name(node)==L"ControlCenter.PaginatedGridView";
        },44);
        if (!group) return false;
        auto list = named(group,L"RootGridView").try_as<C::GridView>();
        if (!list || !list.IsLoaded() || !list.ItemsSource() || !list.Items().Size() || list.ActualHeight()<40) return false;
        if (content && list==content->control() && content->attached()) return true;
        detach();
        pager=group.as<X::FrameworkElement>();
        auto host=pageHost(list);
        if (!host) return false;
        auto position=preference(L"MobileDataIndex",2);
        if (position > 255) position=2;
        auto ready=std::make_unique<TileGrid>(list,host,position,
            [](uint32_t pos) { remember(L"MobileDataIndex",pos); },
            [this](Command request) {
                if (!foreground() || leaving || dragging) return;
                link.click(request);
                schedule(1);
            },std::exchange(launchItem,nullptr));
        guard(true);
        needsLayout = true;
        pagePending = true;
        content = std::move(ready);
        content->attach();
        auto begin=list.DragItemsStarting([this](auto&&,auto&&) noexcept { dragging=true; });
        gestures.add([list,begin]{ list.DragItemsStarting(begin); });
        auto end=list.DragItemsCompleted([this](auto&&,auto&&) noexcept {
            dragging=false;
            // Let the GridView finish recycling the moved container first.
            try { if (!leaving) schedule(16); } catch (...) {}
        });
        gestures.add([list,end]{ list.DragItemsCompleted(end); });
        Wh_Log(L"CommShare grid: %d items, %d per page, host %dx%d",content->count(),
            content->capacity(),int(host.ActualWidth()),int(host.ActualHeight()));
        return true;
    }
    void tick() {
        timer.Stop();
        if (leaving) return;
        // A measured grid can be populated before Win+A gets focus. Only
        // visible panels should keep polling the tray or accept commands.
        bool showing=foreground();
        if (!content || (showing && (!content->attached() || !content->control().IsLoaded()))) {
            installing = true;
            bool available=locate();
            installing = false;
            if (!available) {
                if (++attempts<16) schedule(75);
                else detach();
                return;
            }
        }
        attempts=0;
        if (!showing) {
            if (++inactive<4) { schedule(50); return; }
            content->view().close();
            link.reset();
            dragging=false;
            if (needsLayout) { guard(false); needsLayout=false; }
            return;
        }
        inactive=0;
        if (!dragging && content->refresh(needsLayout)) pagePending=true;
        if (needsLayout && content->control().Items().Size()==uint32_t(content->count()) &&
            content->control().ItemsPanelRoot()) {
            needsLayout=false;
            guard(false);
        }
        if (!dragging) notifyPager();
        schedule(link.tick(content->view()));
    }
public:
    explicit Flyout(X::FrameworkElement const& view) : root(winrt::make_weak(view)) {
        pulse=timer.Tick([this](auto&&,auto&&) noexcept {
            try { tick(); }
            catch (...) {
                Wh_Log(L"CommShare: grid unavailable (%08X)", unsigned(winrt::to_hresult()));
                installing=false;
                detach();
            }
        });
    }
    bool same(X::FrameworkElement const& view) { return root.get()==view; }
    void prepare() {
        if (installing || dragging) return;
        if (!timer.IsEnabled()) {
            needsLayout = true;
            inactive=attempts=0;
            schedule(16);
        }
    }
    int pages(void* owner,int native) {
        if (!content || !pager || !owner || leaving) return native;
        if (!pageOwner) {
            // Associate a receiver already supplied by Windows with this exact
            // visible pager. Never synthesize a receiver from an object offset.
            auto control=pager.try_as<C::IControlOverrides>();
            auto iface=reinterpret_cast<uintptr_t>(winrt::get_abi(control));
            auto instance=reinterpret_cast<uintptr_t>(owner);
            if (iface>=instance && iface-instance<256) pageOwner=owner;
        }
        if (pageOwner!=owner) return native;
        return pageCount(content->count(),content->capacity(),native);
    }

    bool isCustom(void** sender, void** args) {
        if (!content || !sender || !*sender || !args || !*args) return false;
        Object source{nullptr};
        winrt::copy_from_abi(source,*sender);
        if (source != content->control()) return false;
        C::DragItemsStartingEventArgs drag{nullptr};
        winrt::copy_from_abi(drag,*args);
        auto items=drag.Items();
        if (items.Size() && content->builtin(items.GetAt(0))) return false;
        // A custom GridViewItem isn't a QuickActionViewModel. Use the grid's
        // own move operation without asking the shell to cast it to one.
        using namespace winrt::Windows::ApplicationModel::DataTransfer;
        drag.Data().RequestedOperation(DataPackageOperation::Move);
        drag.Data().SetText(L"CommShareLocal.MobileData");
        return true;
    }

    void detach() noexcept {
        bool had=bool(content);
        try { link.reset(); } catch (...) {}
        gestures.clear();
        content.reset();
        try { if (had) { pagePending=true; notifyPager(); } } catch (...) {}
        pager=nullptr;
        pageOwner=nullptr;
        if (needsLayout) guard(false);
        needsLayout=dragging=pagePending=false;
    }
    ~Flyout() {
        try { timer.Stop(); timer.Tick(pulse); } catch (...) {}
        detach();
    }
};

std::unique_ptr<Flyout> active;
bool useDispatcher(Dispatcher const& target) {
    if (!target || !target.HasThreadAccess() || leaving) return false;
    if (!ownerThread) {
        std::lock_guard lock(dispatcherLock);
        if (!ownerThread && !leaving) {
            dispatcher=target;
            ownerThread=GetCurrentThreadId();
        }
    }
    return ownerThread==GetCurrentThreadId() && !leaving;
}
void prepareView(X::FrameworkElement const& view) {
    if (!view || !useDispatcher(view.Dispatcher())) return;
    if (!active || !active->same(view)) active=std::make_unique<Flyout>(view);
    active->prepare();
}

// ShellHost can already have a Quick Settings view when CommShare starts.
// Use the owning XAML dispatcher. Never activate the window to discover it.
void prepareExistingView() noexcept {
    if (leaving || ownerThread) return;
    try {
        auto window=X::Window::Current();
        if (!window || !useDispatcher(window.Dispatcher())) return;
        // A DesktopWindowXamlSource can have a working dispatcher but a null
        // Window.Content. Keep the item detached until the shell supplies its view.
        launchItem=TileView::createItem();
        auto find=[](X::DependencyObject const& root) {
            auto match=[](auto const& node){ return winrt::get_class_name(node)==L"ControlCenter.ControlCenterView"; };
            if (root && match(root)) return root.as<X::FrameworkElement>();
            return descend(root,match,24).try_as<X::FrameworkElement>();
        };
        auto view=find(window.Content());
        if (!view) {
            for (auto const& popup : M::VisualTreeHelper::GetOpenPopups(window))
                if ((view=find(popup.Child()))) break;
        }
        prepareView(view);
    } catch (...) { Wh_Log(L"CommShare: waiting for Quick Settings layout"); }
}

void prepareOnLaunch(DWORD windowThread) noexcept {
    try { winrt::init_apartment(winrt::apartment_type::multi_threaded); }
    catch (...) { return; }
    try {
        using namespace winrt::Windows::ApplicationModel::Core;
        for (auto const& view : CoreApplication::Views()) {
            if (leaving || ownerThread) break;
            try {
                // Wait on this worker so no startup callback survives unloading.
                // On desktop XAML islands CoreApplicationView.Dispatcher can
                // return ERROR_NOT_FOUND even though the CoreWindow is live.
                auto window=view.CoreWindow();
                if (!window) continue;
                auto target=window.Dispatcher();
                if (!target) continue;
                target.RunAsync(winrt::Windows::UI::Core::CoreDispatcherPriority::Normal,[windowThread] {
                    if (GetCurrentThreadId()==windowThread) prepareExistingView();
                }).get();
            } catch (...) {} // The view may have closed during enumeration.
        }
    } catch (...) {} // Some XAML islands only expose their view on first focus.
    winrt::uninit_apartment();
}

int WINAPI focus(void* self,void* args) {
    int result=systemFocus(self,args);
    if (leaving || FAILED(result)) return result;
    try {
        X::FrameworkElement view{nullptr};
        if (FAILED(static_cast<IUnknown*>(self)->QueryInterface(winrt::guid_of<X::FrameworkElement>(),winrt::put_abi(view))) || !view)
            return result;
        prepareView(view);
    } catch (...) { Wh_Log(L"CommShare: couldn't prepare grid"); }
    return result;
}
int WINAPI pages(void* self) {
    int native=systemCount(self);
    if (ownerThread==GetCurrentThreadId() && active && !leaving)
        try { return active->pages(self,native); } catch (...) {}
    return native;
}
void WINAPI drag(void* self,void** sender,void** args) {
    bool custom=false;
    if (ownerThread==GetCurrentThreadId() && active) {
        try { custom=active->isCustom(sender,args); }
        catch (...) { custom=true; }
    }
    if (!custom) { systemDrag(self,sender,args); return; }
    // These projected event parameters are passed by value. We consume their
    // references only on the path where the default handler doesn't run.
    for (auto slot : {sender,args}) if (slot && *slot) static_cast<IUnknown*>(*slot)->Release();
}

bool bindControls(HMODULE module) {
    WindhawkUtils::SYMBOL_HOOK events[] = {
        {{LR"(public: virtual int __cdecl winrt::impl::produce<struct winrt::ControlCenter::implementation::ControlCenterView,struct winrt::Windows::UI::Xaml::Controls::IControlOverrides>::OnGotFocus(void *))"},&systemFocus,focus},
        {{LR"(public: int __cdecl winrt::ControlCenter::implementation::PaginatedGridView::NumberOfPages(void))"},&systemCount,pages},
        {{LR"(private: void __cdecl winrt::ControlCenter::implementation::PaginatedGridView::OnDisplayedQuickActionsVectorChanged(struct winrt::Windows::Foundation::Collections::IObservableVector<struct winrt::ControlCenter::QuickActionViewModel>,struct winrt::Windows::Foundation::Collections::IVectorChangedEventArgs))"},&updatePageDots,nullptr},
        {{LR"(public: void __cdecl winrt::ControlCenter::implementation::PaginatedGridView::OnDragItemsStarting(struct winrt::Windows::Foundation::IInspectable,struct winrt::Windows::UI::Xaml::Controls::DragItemsStartingEventArgs))"},&systemDrag,drag}
    };
    return WindhawkUtils::HookSymbols(module,events,ARRAYSIZE(events));
}
} // namespace

BOOL Wh_ModInit() {
    if (preference(L"PendingGridLayout",0)==2) {
        Wh_Log(L"Previous Quick Settings layout did not finish. Leaving the system grid alone.");
        return FALSE;
    }
    stop.attach(CreateEventW(nullptr,TRUE,FALSE,nullptr));
    if (!stop) return FALSE;
    auto module=GetModuleHandleW(L"ControlCenter.dll");
    return !module || bindControls(module);
}

void Wh_ModAfterInit() {
    deferred=std::thread([] {
        if (!systemFocus) {
            for (;;) {
                if (auto module=GetModuleHandleW(L"ControlCenter.dll")) {
                    if (leaving || !bindControls(module) || leaving) return;
                    if (!Wh_ApplyHookOperations()) return;
                    break;
                }
                if (WaitForSingleObject(stop.get(),500)!=WAIT_TIMEOUT) return;
            }
        }
        if (leaving || ownerThread) return;
        DWORD pid=0;
        auto window=FindWindowW(L"ControlCenterWindow",nullptr);
        DWORD thread=window ? GetWindowThreadProcessId(window,&pid) : 0;
        if (thread && pid==GetCurrentProcessId()) prepareOnLaunch(thread);
    });
}

void Wh_ModBeforeUninit() {
    leaving=true;
    if (stop) SetEvent(stop.get());
    if (deferred.joinable()) deferred.join();
    Dispatcher target{nullptr};
    {
        std::lock_guard lock(dispatcherLock);
        target=std::exchange(dispatcher,nullptr);
    }
    auto clear=[] { active.reset(); launchItem=nullptr; };
    try {
        if (target && !target.HasThreadAccess()) {
            target.RunAsync(winrt::Windows::UI::Core::CoreDispatcherPriority::High,clear).get();
        } else clear();
    } catch (...) { Wh_Log(L"Quick Settings dispatcher has closed."); }
}

void Wh_ModUninit() {}
