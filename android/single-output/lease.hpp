#pragma once
#include <array>
#include <cstdint>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace rillframe::single_output {
using Serial = std::uint64_t;
using Digest = std::array<std::uint8_t, 32>;
struct Key {
    Serial owner, load, surface;
    bool operator==(const Key& rhs) const {
        return owner == rhs.owner && load == rhs.load && surface == rhs.surface;
    }
};
struct ClearAsset {
    Digest sha256;
    std::uint64_t bytes;
};
enum class Result { rejected, lease, submitted, retired, quarantine };

// One owner and sole producer for one surface lifetime. Internal native API only.
// No IPC, ordinary renderer registration, or authority for arbitrary content.
class Lease {
public:
    using Hash = bool (*)(int fd, std::uint64_t bytes, Digest& actual);
    Lease(Serial owner, Serial surface) : owner_(owner), surface_(surface) {}
    ~Lease() { close_fd(); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;

    // trusted must come from native compiled policy for an audited clear SDR
    // artifact, never from decoder labels, an app/JS caller, or server metadata.
    // prepare borrows fd through stop(), takes no ownership, uses exactly this
    // source with a fresh decoder, and must not submit output. On failure it
    // must release partial resources before returning. Hash uses pread only.
    template<class Prepare>
    Result begin(Key k, int source_fd, const ClearAsset& trusted, Hash hash, Prepare&& prepare) {
        std::lock_guard lock(lock_);
        if (!matches(k) || !k.load || state_ != State::idle) return Result::rejected;
        // One attempt per producer/Surface lifetime, including failed admission.
        state_ = State::quarantine;
        const int duplicate = fcntl(source_fd, F_DUPFD_CLOEXEC, 0);
        if (duplicate < 0) return Result::quarantine;
        fd_ = duplicate;
        constexpr int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
        const int seals = fcntl(fd_, F_GET_SEALS);
        struct stat st {};
        Digest actual{};
        if (seals < 0 || (seals & required) != required || fstat(fd_, &st) != 0 ||
            !S_ISREG(st.st_mode) || st.st_size <= 0 || trusted.bytes != static_cast<std::uint64_t>(st.st_size) ||
            !hash || !hash(fd_, trusted.bytes, actual) || actual != trusted.sha256 ||
            !std::forward<Prepare>(prepare)(fd_)) {
            close_fd();
            return Result::quarantine;
        }
        key_ = k;
        state_ = State::active;
        return Result::lease;
    }

    bool set_optics(Key k, bool enabled) {
        std::lock_guard lock(lock_);
        if (!active(k)) return false;
        optics_ = enabled;
        return true;
    }

    // Frame provenance is asserted by the sole native decode/render worker, not
    // an app-controlled number. draw must upload this frame and draw its whole
    // backbuffer (including bars) and may then swap once. Never reuse prior texture.
    template<class Draw>
    Result submit(Key k, Serial frame, Draw&& draw) {
        std::lock_guard lock(lock_);
        if (!active(k) || !frame || frame <= last_frame_) return Result::rejected;
        if (!std::forward<Draw>(draw)(optics_)) {
            optics_ = false;
            state_ = State::quarantine;
            return Result::quarantine;
        }
        last_frame_ = frame;
        return Result::submitted;  // enqueue only; not presentation
    }

    // Cross-thread source/surface cancellation waits for any current enqueue and
    // rejects every later one before returning. GL clear/stop run on the worker.
    bool request_retire(Key k) {
        std::lock_guard lock(lock_);
        if (state_ == State::idle && k.load && matches(k)) {
            state_ = State::retired;  // cancellation before worker admission
            return true;
        }
        if (!active(k)) return false;
        state_ = State::quarantine;
        optics_ = false;
        return true;
    }


    // Same thread as GL context; no callbacks may reenter Lease.
    // External shutdown requests must dispatch to the owning worker. If the
    // worker stops native submissions, they must join before producer handoff.
    // stop closes the old decoder before the held fd is released. clear draws
    // opaque black over the entire same backbuffer and swaps; it isn't a fence.
    template<class Stop, class Clear>
    Result retire(Key k, Stop&& stop, Clear&& clear) {
        std::lock_guard lock(lock_);
        if (fd_ < 0 || !(k == key_)) return Result::rejected;
        state_ = State::quarantine;
        optics_ = false;
        if (!std::forward<Stop>(stop)()) return Result::quarantine;
        close_fd();
        if (!std::forward<Clear>(clear)()) return Result::quarantine;
        state_ = State::retired;
        return Result::retired;
    }

private:
    enum class State { idle, active, retired, quarantine };
    bool matches(Key k) const { return owner_ && surface_ && k.owner == owner_ && k.surface == surface_; }
    bool active(Key k) const { return state_ == State::active && k == key_; }
    void close_fd() { if (fd_ >= 0) { close(fd_); fd_ = -1; } }
    const Serial owner_, surface_;
    Key key_{};
    std::mutex lock_;
    int fd_ = -1;
    State state_ = State::idle;
    Serial last_frame_ = 0;
    bool optics_ = false;
};
}
