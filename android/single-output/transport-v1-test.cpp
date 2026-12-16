#include "transport-v1.hpp"
#include <cassert>
#include <cstdio>

using rillframe::single_output::Transport;
int main(){
    Transport t({4,5,6});
    assert(t.status().audio_supported==0&&t.status().snapshot_serial==0);
    assert(t.enqueue({1,1,0,0})&&!t.enqueue({2,2,0,0}));
    const auto pause=t.take();
    assert(pause&&!t.take());
    t.reply(100,0);
    t.property(12,1,1.0,90,false);
    t.reconcile();
    assert(t.awaiting()&&t.status().completed_serial==0);
    t.reply(Transport::tag(*pause),0);t.reconcile();
    assert(t.status().completed_serial==1&&t.status().result==1&&t.status().playback_state==2);
    assert(!t.enqueue({1,2,0,0}));
    assert(t.enqueue({2,2,0,0})); t.take();
    t.reply(3,0); t.property(20,0,1.0,90,false);t.reconcile();
    assert(t.status().completed_serial==2&&t.status().playback_state==1);
    assert(!t.enqueue({3,3,-1,0}));
    assert(t.enqueue({3,3,4000000000,0})); t.take();
    t.restart_event();t.reply(4,0);t.reconcile();
    assert(t.awaiting()); // restart without actual seek event is not a receipt
    t.seek_event();t.restart_event();t.property(4025000000,0,1.0,10000000000,false);t.reconcile();
    assert(t.status().completed_serial==3&&t.status().position_ns==4025000000);
    assert(t.enqueue({4,4,0,1.25}));t.take();t.reply(5,0);t.reconcile();
    assert(t.awaiting());t.property(6000000000,0,1.25,10000000000,false);t.reconcile();
    assert(t.status().completed_serial==4&&t.status().speed==1.25);
    assert(t.enqueue({5,5,0,50}));t.reject(-2);
    assert(t.status().completed_serial==5&&t.status().result==-2&&t.status().audio_supported==0);
    t.property(10000000000,1,1.25,10000000000,true);
    assert(t.status().playback_state==3&&t.status().duration_ns==10000000000);
    assert(t.enqueue({6,6,0,0}));
    assert(t.awaiting()&&t.status().completed_serial==5);
    t.retired(true);
    assert(t.status().completed_serial==6&&t.status().result==1&&t.status().playback_state==4);
    Transport fail({4,5,7});
    assert(fail.enqueue({1,6,0,0}));fail.retired(false);
    assert(fail.status().completed_serial==1&&fail.status().result==-1&&fail.status().playback_state==-1);
    std::puts("PASS native transport command tags, actual snapshot, seek and teardown gates");
}
