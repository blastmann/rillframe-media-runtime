#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include "mpv/client.h"
#include "track-wire.inc"
using namespace rillframe_tracks;
static mpv_node str(const char *s) { mpv_node n{}; n.format=MPV_FORMAT_STRING; n.u.string=const_cast<char *>(s); return n; }
static mpv_node number(int64_t i) { mpv_node n{}; n.format=MPV_FORMAT_INT64; n.u.int64=i; return n; }
static mpv_node flag(int i) { mpv_node n{}; n.format=MPV_FORMAT_FLAG; n.u.flag=i; return n; }
struct Row {
    std::vector<mpv_node> values;
    std::vector<char *> keys;
    mpv_node_list list{};
    void add(const char *k, mpv_node n){keys.push_back(const_cast<char *>(k));values.push_back(n);}
    mpv_node finish(){list.num=static_cast<int>(values.size());list.values=values.data();list.keys=keys.data();mpv_node n{};n.format=MPV_FORMAT_NODE_MAP;n.u.list=&list;return n;}
};
static mpv_node array(std::vector<mpv_node> &v, mpv_node_list &l){l.num=static_cast<int>(v.size());l.values=v.data();l.keys=nullptr;mpv_node n{};n.format=MPV_FORMAT_NODE_ARRAY;n.u.list=&l;return n;}
static Row audio(int id){Row r;r.add("type",str("audio"));r.add("id",number(id));return r;}
int main(){
    Wire w;mpv_node_list list{};
    std::vector<mpv_node> rows;
    assert(encode(array(rows,list),w)&&w.size==4&&w.bytes[2]==0);
    Row r=audio(7);r.add("selected",flag(1));r.add("forced",flag(0));r.add("title",str("\xe6\x97\xa5\xe6\x9c\xac"));r.add("lang",str("jpn"));r.add("codec",str("aac"));r.add("external-filename",str("secret sentinel"));r.add("metadata",str("private sentinel"));rows={r.finish()};
    assert(encode(array(rows,list),w));assert(w.bytes[2]==1&&w.bytes[4]==1&&w.bytes[5]==7&&w.bytes[9]==5&&w.bytes[10]==1);assert(w.bytes[15]==6&&memcmp(w.bytes+16,"\xe6\x97\xa5\xe6\x9c\xac",6)==0);
    assert(std::string(reinterpret_cast<char *>(w.bytes),w.size).find("sentinel")==std::string::npos);
    uint8_t out[max_text];std::string long_utf(99,'x');long_utf+="\xe6\x97\xa5";auto n=str(long_utf.c_str());assert(safe_text(&n,out)==99);
    n=str("\xf0\x80\x80\x80");assert(safe_text(&n,out)==0);n=str("https://hidden");assert(safe_text(&n,out)==0);n=str("a\x01" "b");assert(safe_text(&n,out)==2&&out[0]=='a'&&out[1]=='b');
    n=str("Commentary: Director / English / SDH");assert(safe_text(&n,out)==strlen("Commentary: Director / English / SDH"));
    n=str("C:\\secret");assert(safe_text(&n,out)==0);n=str("/private/path");assert(safe_text(&n,out)==0);
    n=str("file:private");assert(safe_text(&n,out)==0);
    // Three accepted replies, can arrive in any order; independent selector
    // properties are correlated but not atomic with the structured list.
    ReplyGroup group;assert(!group.begin(0,true)&&!group.begin(snapshot_id_mask+1,true));assert(valid_id(snapshot_id_mask));assert(reply_role(snapshot_tag|81)==track_role&&reply_role(aid_tag|81)==aid_role&&reply_role(sid_tag|81)==sid_role&&reply_role(81)==0);assert(group.begin(81,true)&&!group.begin(82,false));
    group.queued(track_role);group.queued(aid_role);group.queued(sid_role);
    const char *aid="7", *sid="no";
    mpv_event_property pa{"aid",MPV_FORMAT_STRING,&aid}, ps{"sid",MPV_FORMAT_STRING,&sid};
    auto node=array(rows,list);mpv_event_property pt{"track-list",MPV_FORMAT_NODE,&node};
    assert(group.receive(81,sid_role,0,&ps)&&!group.done());
    assert(!group.receive(81,sid_role,0,&ps)&&!group.receive(80,aid_role,0,&pa));
    assert(group.receive(81,track_role,0,&pt)&&!group.done());
    assert(group.receive(81,aid_role,0,&pa)&&group.done()&&group.finish()==0);
    assert(group.wire.bytes[1]==1&&group.wire.bytes[group.wire.size-8]==7&&group.wire.bytes[group.wire.size-4]==0);
    // Partial enqueue failure retains earlier accepted roles until their reply.
    group.reset();assert(group.begin(82,true));group.queued(track_role);group.failed(-1);
    assert(!group.done()&&group.id==82);
    assert(group.receive(82,track_role,0,&pt)&&group.done()&&group.finish()==-1);
    // Invalid/unknown and failed role cannot manufacture success or free peer replies.
    group.reset();assert(group.begin(83,true));group.queued(track_role);group.queued(aid_role);group.queued(sid_role);
    aid="auto";assert(group.receive(83,aid_role,0,&pa)&&!group.done());
    assert(group.receive(83,track_role,0,&pt)&&!group.done());
    assert(group.receive(83,sid_role,-2,nullptr)&&group.done()&&group.finish()<0);
    // Read-only uses no selector role or trailer.
    group.reset();assert(group.begin(84,false));group.queued(track_role);
    assert(group.receive(84,track_role,0,&pt)&&group.done()&&group.finish()==0&&group.wire.bytes[1]==0);
    Row duplicate=audio(7);rows.push_back(duplicate.finish());assert(!encode(array(rows,list),w));
    Row sub;sub.add("type",str("sub"));sub.add("id",number(7));rows.back()=sub.finish();assert(encode(array(rows,list),w)&&w.bytes[2]==2);
    Row video;video.add("type",str("video"));rows={video.finish()};assert(encode(array(rows,list),w)&&w.bytes[2]==0);
    Row invalid=audio(0);rows={invalid.finish()};assert(!encode(array(rows,list),w));
    Row bad=audio(1);bad.add("selected",number(1));rows={bad.finish()};assert(!encode(array(rows,list),w));
    std::vector<Row> many;many.reserve(257);rows.clear();
    for(int i=1;i<=257;++i){many.push_back(audio(i));rows.push_back(many.back().finish());}
    assert(!encode(array(rows,list),w));rows.pop_back();assert(encode(array(rows,list),w)&&w.bytes[2]==0&&w.bytes[3]==1);
    return 0;
}
