#include "admission-v1.h"
extern "C" {
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/mem.h>
#include <libavutil/pixfmt.h>
#include <libavutil/sha.h>
}
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Clock=std::chrono::steady_clock;
struct Scan {
    int fd=-1;
    int64_t bytes=0,pos=0;
    Clock::time_point deadline;
    rillframe_ff_cancel_v1 cancel;
    void* opaque;
    bool interrupted=false;
    AVIOContext* io=nullptr;
    AVFormatContext* format=nullptr;
    AVCodecContext* decoder=nullptr;
    AVPacket* packet=nullptr;
    AVFrame* frame=nullptr;
    AVSHA* sha=nullptr;

    ~Scan(){
        av_frame_free(&frame);
        av_packet_free(&packet);
        avcodec_free_context(&decoder);
        if(format)avformat_close_input(&format);
        if(io)av_freep(&io->buffer);
        avio_context_free(&io);
        av_free(sha);
        if(fd>=0)close(fd);
    }
    bool expired(){
        interrupted=interrupted||Clock::now()>=deadline||(cancel&&cancel(opaque));
        return interrupted;
    }
    static int check(void* p){return static_cast<Scan*>(p)->expired();}
    static int read(void* p,uint8_t* dest,int size){
        auto& self=*static_cast<Scan*>(p);
        if(self.expired())return AVERROR_EXIT;
        if(size<=0)return AVERROR(EINVAL);
        const auto n=static_cast<size_t>(std::min<int64_t>(size,self.bytes-self.pos));
        if(!n)return AVERROR_EOF;
        ssize_t got;
        do {got=pread(self.fd,dest,n,static_cast<off_t>(self.pos));}
        while(got<0&&errno==EINTR&&!self.expired());
        if(self.expired())return AVERROR_EXIT;
        if(got<=0)return AVERROR(EIO);
        self.pos+=got;
        return static_cast<int>(got);
    }
    static int64_t seek(void* p,int64_t offset,int raw){
        auto& self=*static_cast<Scan*>(p);
        if(self.expired())return AVERROR_EXIT;
        const int flags=raw&~AVSEEK_FORCE;
        if(flags==AVSEEK_SIZE)return self.bytes;
        int64_t start;
        switch(flags){
        case SEEK_SET:start=0;break;
        case SEEK_CUR:start=self.pos;break;
        case SEEK_END:start=self.bytes;break;
        default:return AVERROR(EINVAL);
        }
        if(offset < -start || offset > self.bytes-start)return AVERROR(EINVAL);
        return self.pos=start+offset;
    }
    static int deny_io(AVFormatContext*,AVIOContext**,const char*,int,AVDictionary**){
        return AVERROR(EACCES);
    }
    static AVPixelFormat software_420(AVCodecContext*,const AVPixelFormat* offered){
        for(const auto* p=offered;*p!=AV_PIX_FMT_NONE;++p)if(*p==AV_PIX_FMT_YUV420P)return *p;
        return AV_PIX_FMT_NONE;
    }
    bool digest(uint8_t out[32]){
        sha=av_sha_alloc();
        if(!sha||av_sha_init(sha,256)<0)return false;
        uint8_t buf[16384];
        pos=0;
        while(pos<bytes){
            const auto count=read(this,buf,sizeof buf);
            if(count<=0)return false;
            av_sha_update(sha,buf,static_cast<size_t>(count));
        }
        av_sha_final(sha,out);
        pos=0;
        return true;
    }
};

int scan(Scan& s,const rillframe_ff_admission_input_v1& expected,rillframe_ff_admission_receipt_v1& proof) {
    uint8_t hash[32];
    if(!s.digest(hash))return RF_FF_INPUT;
    if(std::memcmp(hash,expected.structural_sha256,sizeof hash)!=0)return RF_FF_INPUT;
    auto* buffer=static_cast<uint8_t*>(av_malloc(32768));
    if(!buffer)return RF_FF_DEMUX;
    s.io=avio_alloc_context(buffer,32768,0,&s,Scan::read,nullptr,Scan::seek);
    if(!s.io){av_free(buffer);return RF_FF_DEMUX;}
    s.format=avformat_alloc_context();
    if(!s.format)return RF_FF_DEMUX;
    s.format->max_streams=1;
    s.format->pb=s.io;
    s.format->flags|=AVFMT_FLAG_CUSTOM_IO;
    s.format->interrupt_callback={Scan::check,&s};
    s.format->io_open=Scan::deny_io;
    const auto* mov=av_find_input_format("mov");
    if(!mov||avformat_open_input(&s.format,nullptr,mov,nullptr)<0||s.format->nb_streams!=1)
        return RF_FF_DEMUX;
    const auto* par=s.format->streams[0]->codecpar;
    if(par->codec_type!=AVMEDIA_TYPE_VIDEO||par->codec_id!=AV_CODEC_ID_H264||
       par->codec_tag!=MKTAG('a','v','c','1')||par->nb_coded_side_data||
       !par->extradata||par->extradata_size<=0||par->extradata_size>65536)return RF_FF_DEMUX;
    const auto* h264=avcodec_find_decoder_by_name("h264");
    if(!h264||h264->id!=AV_CODEC_ID_H264)return RF_FF_DECODE;
    s.decoder=avcodec_alloc_context3(h264);
    if(!s.decoder)return RF_FF_DECODE;
    // Only give the codec elementary configuration bytes. Do NOT copy
    // AVCodecParameters: container color labels must not satisfy this gate.
    s.decoder->extradata=static_cast<uint8_t*>(av_mallocz(par->extradata_size+AV_INPUT_BUFFER_PADDING_SIZE));
    if(!s.decoder->extradata)return RF_FF_DECODE;
    std::memcpy(s.decoder->extradata,par->extradata,par->extradata_size);
    s.decoder->extradata_size=par->extradata_size;
    s.decoder->get_format=Scan::software_420;
    s.decoder->thread_count=1;
    s.decoder->max_pixels=1280*736;
    s.decoder->err_recognition=AV_EF_EXPLODE|AV_EF_CAREFUL|AV_EF_BITSTREAM|AV_EF_BUFFER;
    if(avcodec_open2(s.decoder,h264,nullptr)<0)return RF_FF_DECODE;
    s.frame=av_frame_alloc();
    s.packet=av_packet_alloc();
    if(!s.frame||!s.packet)return RF_FF_DECODE;
    uint32_t frames=0,packets=0;
    auto drain=[&](bool finishing)->int {
        while(!s.expired()){
            const int result=avcodec_receive_frame(s.decoder,s.frame);
            if(result==AVERROR_EOF)return finishing?RF_FF_QUALIFIED:RF_FF_DECODE;
            if(result==AVERROR(EAGAIN))return finishing?RF_FF_DECODE:RF_FF_QUALIFIED;
            if(result<0)return RF_FF_DECODE;
            const auto& f=*s.frame;
            if(++frames>expected.samples||f.width!=static_cast<int>(expected.width)||
               f.height!=static_cast<int>(expected.height)||f.decode_error_flags||
               f.flags&(AV_FRAME_FLAG_CORRUPT|AV_FRAME_FLAG_INTERLACED)||f.hw_frames_ctx)
                return RF_FF_DECODE;
            if(f.format!=AV_PIX_FMT_YUV420P||f.color_range!=AVCOL_RANGE_MPEG||
               f.colorspace!=AVCOL_SPC_BT709||f.color_primaries!=AVCOL_PRI_BT709||
               f.color_trc!=AVCOL_TRC_BT709||f.nb_side_data)
                return RF_FF_COLOR;
            av_frame_unref(s.frame);
        }
        return RF_FF_BUDGET;
    };
    int ret;
    while(!s.expired()&&(ret=av_read_frame(s.format,s.packet))>=0){
        const auto& p=*s.packet;
        if(++packets>expected.samples||p.stream_index!=0||p.size<=0||p.size>4*1024*1024||
           p.side_data_elems||(p.flags&(AV_PKT_FLAG_CORRUPT|AV_PKT_FLAG_DISCARD))||
           p.pos<0||p.pos>s.bytes-p.size)return RF_FF_DEMUX;
        if(avcodec_send_packet(s.decoder,s.packet)<0)return RF_FF_DECODE;
        av_packet_unref(s.packet);
        const int decoded=drain(false);
        if(decoded!=RF_FF_QUALIFIED)return decoded;
    }
    if(s.expired())return RF_FF_BUDGET;
    if(ret!=AVERROR_EOF||s.io->error||packets!=expected.samples)return RF_FF_DEMUX;
    if(avcodec_send_packet(s.decoder,nullptr)<0)return RF_FF_DECODE;
    const int last=drain(true);
    if(last!=RF_FF_QUALIFIED)return last;
    if(frames!=expected.samples)return RF_FF_DECODE;
    proof.bytes=expected.bytes;
    proof.packets=packets;
    proof.frames=frames;
    std::memcpy(proof.sha256,hash,sizeof hash);
    return RF_FF_QUALIFIED;
}
}
extern "C" int rillframe_ff_admit_v1(int fd,const rillframe_ff_admission_input_v1* expected,
    uint32_t budget_ms,rillframe_ff_cancel_v1 cancel,void* opaque,rillframe_ff_admission_receipt_v1* out) {
    if(!out)return RF_FF_INPUT;
    *out={};
    if(!expected||fd<0||!budget_ms||budget_ms>10000||!expected->bytes||expected->bytes>32u*1024*1024||
       !expected->width||expected->width>1280||!expected->height||expected->height>720||
       !expected->samples||expected->samples>120000)return RF_FF_INPUT;
    Scan s{-1,static_cast<int64_t>(expected->bytes),0,Clock::now()+std::chrono::milliseconds(budget_ms),cancel,opaque};
    s.fd=fcntl(fd,F_DUPFD_CLOEXEC,0);
    if(s.fd<0)return RF_FF_INPUT;
    constexpr int needed=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    const int flags=fcntl(s.fd,F_GET_SEALS);
    struct stat st {};
    if(flags<0||(flags&needed)!=needed||fstat(s.fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_size!=s.bytes)
        return RF_FF_INPUT;
    rillframe_ff_admission_receipt_v1 proof{};
    const int result=scan(s,*expected,proof);
    if(s.expired())return RF_FF_BUDGET;
    if(result==RF_FF_QUALIFIED)*out=proof;
    return result;
}
