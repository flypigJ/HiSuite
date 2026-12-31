#pragma once
#include "TileView.h"

namespace mobile {
namespace Lists = F::Collections;
using Items = Lists::IObservableVector<Object>;
using Entries = std::vector<Object>;

template<typename Match>
X::DependencyObject descend(X::DependencyObject const& parent, Match match, int depth) {
    if (!parent || depth <= 0) return nullptr;
    int count = M::VisualTreeHelper::GetChildrenCount(parent);
    for (int i = 0; i < count; ++i) {
        auto child = M::VisualTreeHelper::GetChild(parent,i);
        if (match(child)) return child;
        if (auto found = descend(child,match,depth-1)) return found;
    }
    return nullptr;
}

inline X::FrameworkElement named(X::DependencyObject const& root, const wchar_t* name) {
    auto found = descend(root, [=](X::DependencyObject const& candidate) {
        auto node = candidate.try_as<X::FrameworkElement>();
        return node && node.Name() == name;
    }, 14);
    return found.try_as<X::FrameworkElement>();
}

struct Layout {
    TileMetrics tile;
    int capacity = 0;

    static Layout measure(C::GridView const& grid) {
        Layout result;
        int columns = 3;
        if (auto wrap = grid.ItemsPanelRoot().try_as<C::ItemsWrapGrid>()) {
            auto count = wrap.MaximumRowsOrColumns();
            if (count > 0 && count <= 8 && wrap.Orientation() == C::Orientation::Horizontal) columns = count;
        }
        for (int i = 0; i < std::min(36,int(grid.Items().Size())); ++i) {
            auto cell = grid.ContainerFromIndex(i).try_as<X::FrameworkElement>();
            if (!cell || cell.Name() == L"CommShareMobileData" || cell.ActualHeight() < 30) continue;
            auto margin = cell.Margin();
            auto width = cell.ActualWidth()+margin.Left+margin.Right;
            auto height = cell.ActualHeight()+margin.Top+margin.Bottom;
            if (width > 50 && grid.ActualWidth() > 0)
                columns = std::clamp(int(std::round(grid.ActualWidth()/width)),1,8);
            if (grid.ActualHeight() > 0)
                result.capacity = columns*std::max(1,int(std::round(grid.ActualHeight()/height)));
            auto button = named(cell, L"ToggleButton").try_as<C::Control>();
            if (!button) continue;
            auto row = M::VisualTreeHelper::GetParent(button).try_as<X::FrameworkElement>();
            if (row && row.ActualWidth() >= 72 && row.ActualWidth() <= 174 &&
                row.ActualHeight() >= 34 && row.ActualHeight() <= 80) {
                result.tile.width = row.ActualWidth();
                result.tile.height = row.ActualHeight();
                if (button.CornerRadius().TopLeft > 0) result.tile.radius = button.CornerRadius().TopLeft;
            }
            result.tile.background = button.Background();
            result.tile.stroke = button.BorderBrush();
            if (auto label = named(cell,L"TitleText").try_as<C::TextBlock>())
                result.tile.font = std::clamp(label.FontSize(),11.0,16.0);
            break;
        }
        return result;
    }
};

inline Entries read(Object const& source) {
    Entries all;
    if (auto list = source.try_as<Lists::IIterable<Object>>()) {
        for (auto const& value : list) all.push_back(value);
    } else if (auto list = source.try_as<X::Interop::IBindableIterable>()) {
        for (auto it = list.First(); it.HasCurrent(); it.MoveNext()) all.push_back(it.Current());
    }
    return all;
}

inline int pageCount(int count, int slots, int native) {
    return slots > 0 ? std::max(native, (count+slots-1)/slots) : native;
}

// Keep the projected object in the GridView but never in Windows' typed list.
// Only a completed move of a Windows item can change the original source.
class TileGrid {
    C::GridView grid;
    Object source;
    X::Data::BindingBase binding{nullptr};
    Items rows{nullptr};
    std::function<void(uint32_t)> save;
    uint32_t position;
    bool changing = false;
    bool dirty = false;
    Subscriptions events;
    std::unique_ptr<TileView> tile;
    int slots = 0;
    struct Guard {
        bool& flag;
        explicit Guard(bool& value) : flag(value) { flag = true; }
        ~Guard() { flag = false; }
    };

    template<class Vector>
    void move(Vector const& list, uint32_t from, uint32_t to, Object const& what) {
        list.RemoveAt(from);
        try {
            list.InsertAt(to,what);
        } catch (...) {
            // A canceled drag must not drop a built-in tile.
            list.InsertAt(std::min(from,list.Size()),what);
            throw;
        }
    }

    void moved(uint32_t index) {
        if (changing || index >= rows.Size()) return;
        auto before = read(source);
        uint32_t next;
        if (before.size()+1 != rows.Size() || !rows.IndexOf(tile->item,next)) {
            dirty = true;
            return;
        }
        Guard busy(changing);
        auto dragged = rows.GetAt(index);
        auto projected = read(rows);
        projected.erase(projected.begin()+next);
        if (before != projected) {
            auto old = std::find(before.begin(),before.end(),dragged);
            if (old == before.end() || index == next) { dirty = true; return; }
            auto from = uint32_t(old-before.begin());
            auto to = index - (index > next ? 1 : 0);
            before.erase(old);
            before.insert(before.begin()+to,dragged);
            if (before != projected) { dirty = true; return; }
            if (auto list = source.try_as<Lists::IVector<Object>>()) move(list,from,to,dragged);
            else if (auto list = source.try_as<X::Interop::IBindableVector>()) move(list,from,to,dragged);
            else { dirty = true; return; }
        }
        if (position != next) { position = next; save(position); }
    }

public:
    TileGrid(C::GridView const& target, C::Grid const& host, uint32_t preferred,
             std::function<void(uint32_t)> remember, std::function<void(Command)> send, C::GridViewItem prepared)
        : grid(target), source(grid.ItemsSource()), save(remember), position(preferred) {
        if (!source) throw winrt::hresult_invalid_argument();
        if (auto expression = grid.GetBindingExpression(C::ItemsControl::ItemsSourceProperty()))
            binding = expression.ParentBinding();
        auto all = read(source);
        if (all.empty()) throw winrt::hresult_invalid_argument();
        auto layout = Layout::measure(grid);
        slots = layout.capacity;
        tile = std::make_unique<TileView>(host,layout.tile,std::move(send),std::move(prepared));
        all.insert(all.begin()+std::min(all.size(),size_t(position)),tile->item);
        rows = winrt::single_threaded_observable_vector<Object>(std::move(all));
        auto changed = rows.VectorChanged([this](auto&&, Lists::IVectorChangedEventArgs const& args) noexcept {
            try {
                if (!changing && args.CollectionChange() == Lists::CollectionChange::ItemInserted)
                    moved(args.Index());
            } catch (...) { dirty = true; }
        });
        events.add([r=rows,changed]{ r.VectorChanged(changed); });
        auto refresh = [this](auto&&,auto&&) noexcept { if (!changing) dirty = true; };
        if (auto observable = source.try_as<Items>()) {
            auto token = observable.VectorChanged(refresh);
            events.add([observable,token]{ observable.VectorChanged(token); });
        } else if (auto observable = source.try_as<X::Interop::IBindableObservableVector>()) {
            auto token = observable.VectorChanged(refresh);
            events.add([observable,token]{ observable.VectorChanged(token); });
        }
    }
    void attach() { grid.ItemsSource(rows); }
    bool attached() const { return grid.ItemsSource() == rows; }
    bool builtin(Object const& value) const {
        if (!value) return false;
        auto all = read(source);
        return std::find(all.begin(),all.end(),value) != all.end();
    }
    C::GridView control() const { return grid; }
    TileView& view() const { return *tile; }
    int count() const { return int(rows.Size()); }
    int capacity() const { return slots; }
    bool refresh(bool remeasure) {
        if (changing || !attached()) return false;
        tile->restoreFace();
        bool changed = false;
        if (remeasure) {
            int measured = Layout::measure(grid).capacity;
            if (measured && measured != slots) { slots = measured; changed = true; }
        }
        if (!dirty && !remeasure) return changed;
        auto wanted = read(source);
        if (wanted.empty()) return changed;
        wanted.insert(wanted.begin()+std::min(size_t(position),wanted.size()),tile->item);
        if (wanted != read(rows)) {
            Guard busy(changing);
            rows.ReplaceAll(wanted);
            changed = true;
        }
        dirty = false;
        return changed;
    }
    ~TileGrid() {
        events.clear();
        try {
            if (attached()) {
                if (binding) grid.SetBinding(C::ItemsControl::ItemsSourceProperty(),binding);
                else grid.ItemsSource(source);
            }
        } catch (...) {}
    }
};
} // namespace mobile
