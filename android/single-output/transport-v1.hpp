#pragma once
#include "runtime-v1.h"
#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>

namespace rillframe::single_output {
class Transport {
public:
    using Command=rillframe_single_output_transport_command_v1;
    using Status=rillframe_single_output_transport_status_v1;
    explicit Transport(rillframe_single_output_key_v1 key) : status_{key,0,0,-1,-1,0,0,-1,0,0} {}
    bool enqueue(Command c) noexcept {
        if(pending_||!c.serial||c.serial<=highest_||c.serial==UINT64_MAX)return false;
        switch(c.operation){
        case 1:case 2:case 6:break;
        case 3:if(c.position_ns<0)return false;break;
        case 4:if(!std::isfinite(c.value)||c.value<.25||c.value>4)return false;break;
        case 5:if(!std::isfinite(c.value)||c.value<0||c.value>100)return false;break;
        default:return false;
        }
        highest_=c.serial;
        pending_=c;
        dispatched_=reply_=seek_=restart_=false;
        return true;
    }
    std::optional<Command> take() noexcept {
        if(!pending_||dispatched_)return {};
        dispatched_=true;
        return pending_;
    }
    static std::uint64_t tag(Command c) noexcept {return c.serial+1;} // 1 is loadfile
    void property(std::int64_t position,int paused,double speed,std::int64_t duration,bool eof) noexcept {
        status_.position_ns=position;
        status_.paused=paused;
        status_.speed=speed;
        status_.duration_ns=duration;
        if(status_.snapshot_serial!=UINT64_MAX)++status_.snapshot_serial;
        status_.playback_state=eof?3:paused<0?0:paused?2:1;
    }
    void reply(std::uint64_t id,int error) noexcept {
        if(!pending_||!dispatched_||tag(*pending_)!=id)return;
        if(error<0){finish(-1);return;}
        reply_=true;
    }
    void seek_event() noexcept { if(seeking()){seek_=true;restart_=false;} }
    void restart_event() noexcept { if(seeking()&&seek_)restart_=true; }
    void reconcile() noexcept {
        if(!pending_||!reply_)return;
        switch(pending_->operation){
        case 1:if(status_.paused==1)finish(1);break;
        case 2:if(status_.paused==0)finish(1);break;
        case 3:if(restart_&&status_.position_ns>=0)finish(1);break;
        case 4:if(std::abs(status_.speed-pending_->value)<1e-5)finish(1);break;
        }
    }
    void reject(int result) noexcept {if(pending_)finish(result);}
    void retired(bool success) noexcept {
        status_.playback_state=success?4:-1;
        if(status_.snapshot_serial!=UINT64_MAX)++status_.snapshot_serial;
        if(pending_)finish(success&&pending_->operation==6?1:-1);
    }
    bool awaiting() const noexcept {return !!pending_;}
    Status status() const noexcept {return status_;}
private:
    bool seeking() const noexcept {return pending_&&dispatched_&&pending_->operation==3;}
    void finish(int result) noexcept {
        status_.completed_serial=pending_->serial;
        status_.result=result;
        pending_.reset();
    }
    Status status_;
    std::optional<Command> pending_;
    std::uint64_t highest_=0;
    bool dispatched_=false,reply_=false,seek_=false,restart_=false;
};
}
