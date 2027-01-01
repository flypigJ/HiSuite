#pragma once
#include "TileView.h"

namespace mobile {
// Byte-mode local pipe. Never wait on the shell's dispatcher, including while
// the tray is starting or showing the native driver installation prompt.
class TrayLink {
    winrt::handle pipe;
    bool awaiting = false;
    Command pending = Command::Poll;
    Command next = Command::Poll;
    ULONGLONG expires = 0, nextPoll = 0;

    bool connect() {
        DWORD session;
        if (!ProcessIdToSessionId(GetCurrentProcessId(),&session)) return false;
        auto path = LR"(\\.\pipe\CommShareLocal.MobileData.v2.)" + std::to_wstring(session);
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        pipe.attach(file);
        DWORD mode = PIPE_NOWAIT | PIPE_READMODE_BYTE;
        return SetNamedPipeHandleState(file,&mode,nullptr,nullptr) != FALSE;
    }
    bool write(Command cmd, ULONGLONG now) {
        DWORD count;
        if (!WriteFile(pipe.get(),&cmd,1,&count,nullptr) || count != 1) return false;
        pending = cmd;
        awaiting = true;
        expires = now+1800;
        nextPoll = now+(cmd == Command::Poll ? 1000 : 220);
        return true;
    }
    template <typename T> bool receive(T& reply) {
        DWORD count;
        return ReadFile(pipe.get(),&reply,sizeof(reply),&count,nullptr) && count == sizeof(reply);
    }
    bool step(TileView& view, ULONGLONG now) {
        if (!pipe && !connect()) return false;
        if (awaiting) {
            DWORD available = 0;
            if (!PeekNamedPipe(pipe.get(),nullptr,0,nullptr,&available,nullptr)) return false;
            bool isArt = pending == Command::Art;
            if (available < (isArt ? sizeof(Icons) : sizeof(Snapshot))) return now < expires;
            if (isArt) {
                Icons content;
                if (!receive(content)) return false;
                view.setArt(content);
                nextPoll = 0;
            } else {
                Snapshot frame;
                if (!receive(frame) || !frame.valid()) return false;
                view.update(frame);
            }
            awaiting = false;
        }
        // Rebuilding the Quick Settings grid replaces the view but can reuse
        // this link. Only the view knows whether it still has its artwork.
        if (view.needsArt()) return write(Command::Art,now);
        if (next != Command::Poll) return write(std::exchange(next,Command::Poll),now);
        return now < nextPoll || write(Command::Poll,now);
    }
public:
    void reset() {
        pipe.close();
        awaiting = false;
        next = Command::Poll;
        nextPoll = 0;
    }
    void click(Command action) { next = action; }
    int tick(TileView& view) {
        auto now = GetTickCount64();
        if (!step(view,now)) {
            reset();
            view.update(Snapshot{});
            return 950;
        }
        if (awaiting) return 40;
        return int(std::clamp<ULONGLONG>(nextPoll > now ? nextPoll-now : 0,40,240));
    }
};
} // namespace mobile
