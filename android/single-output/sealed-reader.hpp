#pragma once
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <unistd.h>

namespace rillframe::single_output {
// One mpv demux reader; only cancel is invoked on a different thread.
// FD is borrowed from a lease which must outlive mpv_terminate_destroy.
struct SealedReader {
    int fd=-1;
    std::int64_t bytes=0;
    std::int64_t position=0;
    std::atomic<bool> consumed{false},cancelled{false};

    bool open() {
        return fd>=0&&bytes>0&&!cancelled&&!consumed.exchange(true);
    }
    std::int64_t read(char* buf,std::uint64_t n) {
        if(cancelled||!consumed||(!buf&&n))return -1;
        const auto max=std::min<std::uint64_t>(static_cast<std::uint64_t>(bytes-position),1u<<20);
        const auto bounded=static_cast<std::size_t>(std::min(n,max));
        if(!bounded)return 0;
        ssize_t got;
        do {got=pread(fd,buf,bounded,static_cast<off_t>(position));}
        while(got<0&&errno==EINTR&&!cancelled);
        if(got<0||cancelled)return -1;
        position+=got;
        return got;
    }
    std::int64_t seek(std::int64_t offset) {
        if(cancelled||!consumed||offset<0||offset>bytes)return -1;
        return position=offset;
    }
    void cancel(){cancelled=true;}
};
}
