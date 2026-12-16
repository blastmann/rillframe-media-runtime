#include "lease.hpp"
#include <cassert>
#include <chrono>
#include <future>
#include <openssl/sha.h>
#include <sys/mman.h>
#include <vector>

using namespace rillframe::single_output;
bool hash_file(int fd, std::uint64_t size, Digest& out) {
    assert(size == 3);
    unsigned char data[3];
    return pread(fd, data, sizeof data, 0) == sizeof data &&
        SHA256(data, sizeof data, out.data()) != nullptr;
}
int make_fd(const char* word, bool seal) {
    const int fd = memfd_create("lease-test", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    assert(fd >= 0 && write(fd, word, 3) == 3);
    if (seal) assert(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    return fd;
}
int main() {
    int trusted_fd = make_fd("one", true);
    int different_fd = make_fd("two", true);
    int mutable_fd = make_fd("one", false);
    ClearAsset trusted{{}, 3};
    assert(hash_file(trusted_fd, trusted.bytes, trusted.sha256));
    auto untouched = [](auto) { assert(false); return false; };
    Lease unsealed(10, 20), other_content(10, 20), active(10, 20);
    Key source{10, 30, 20}, next{10, 31, 20}, stale_surface{10, 30, 19}, other_owner{11, 30, 20};
    assert(unsealed.begin(source, mutable_fd, trusted, hash_file, untouched) == Result::quarantine);
    assert(other_content.begin(source, different_fd, trusted, hash_file, untouched) == Result::quarantine);
    Lease cancelled(10, 20);
    assert(!cancelled.request_retire(other_owner));
    assert(cancelled.request_retire(source));
    assert(cancelled.begin(source, trusted_fd, trusted, hash_file, untouched) == Result::rejected);
    assert(active.begin(other_owner, trusted_fd, trusted, hash_file, untouched) == Result::rejected);
    int decoder_fd = -1;
    auto prepare = [&](int fd) { decoder_fd = fd; return true; };
    assert(active.begin(source, trusted_fd, trusted, hash_file, prepare) == Result::lease);
    close(trusted_fd);  // worker-bound source is still the sealed one
    assert(fcntl(decoder_fd, F_GETFD) & FD_CLOEXEC);
    Digest after_close{};
    assert(hash_file(decoder_fd, trusted.bytes, after_close) && trusted.sha256 == after_close);
    assert(active.submit(next, 1, untouched) == Result::rejected);
    assert(active.submit(stale_surface, 1, untouched) == Result::rejected);
    std::vector<int> enqueued;
    assert(active.set_optics(source, true));
    auto draw = [&](bool effect) { enqueued.push_back(effect ? 11 : 10); return true; };
    assert(active.submit(source, 1, draw) == Result::submitted);
    assert(active.submit(source, 1, untouched) == Result::rejected);
    assert(!active.request_retire(next));
    assert(active.set_optics(source, false));
    assert(active.submit(source, 2, draw) == Result::submitted);
    assert(active.request_retire(source));
    assert(!active.set_optics(source, true));
    assert(active.submit(source, 3, untouched) == Result::rejected);
    auto stop = [&] { assert(fcntl(decoder_fd, F_GETFD) >= 0); return true; };
    auto clear = [&] { assert(fcntl(decoder_fd, F_GETFD) < 0); enqueued.push_back(0); return true; };
    assert(active.retire(source, stop, clear) == Result::retired);
    assert(active.begin(next, different_fd, trusted, hash_file, untouched) == Result::rejected);
    Lease replacement(10, 21);
    ClearAsset trusted_next{{}, 3};
    assert(hash_file(different_fd, trusted_next.bytes, trusted_next.sha256));
    assert(replacement.begin({10, 31, 21}, different_fd, trusted_next, hash_file, prepare) == Result::lease);
    assert(replacement.submit(source, 3, untouched) == Result::rejected);
    assert(replacement.submit({10, 31, 21}, 1, [&](bool effect) {
        assert(!effect);
        enqueued.push_back(20);
        return true;
    }) == Result::submitted);
    assert((enqueued == std::vector<int>{11, 10, 0, 20}));
    const auto abort = [](bool) { return false; };
    const auto no = [] { return false; };
    const auto unexpected = [] { assert(false); return false; };
    assert(replacement.submit({10, 31, 21}, 2, abort) == Result::quarantine);
    assert(replacement.retire({10, 31, 21}, no, unexpected) == Result::quarantine);
    assert(replacement.retire({10, 31, 21}, stop, no) == Result::quarantine);
    assert(replacement.submit({10, 31, 21}, 3, untouched) == Result::rejected);
    Lease concurrent(10, 22);
    const Key key{10, 32, 22};
    assert(concurrent.begin(key, different_fd, trusted_next, hash_file, prepare) == Result::lease);
    std::promise<void> drawing, allow_draw_exit, retire_started;
    auto allow_exit = allow_draw_exit.get_future();
    auto draw_done = std::async(std::launch::async, [&] {
        return concurrent.submit(key, 1, [&](bool) {
            drawing.set_value();
            allow_exit.get();
            return true;
        });
    });
    drawing.get_future().get();
    auto retirement = std::async(std::launch::async, [&] {
        retire_started.set_value();
        return concurrent.request_retire(key);
    });
    retire_started.get_future().get();
    assert(retirement.wait_for(std::chrono::milliseconds(5)) == std::future_status::timeout);
    allow_draw_exit.set_value();
    assert(draw_done.get() == Result::submitted && retirement.get());
    assert(concurrent.submit(key, 2, untouched) == Result::rejected);
    assert(concurrent.retire(key, stop, clear) == Result::retired);

    close(different_fd);
    close(mutable_fd);
}
