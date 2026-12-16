#pragma once
#include "qualified-callback-v1.h"
#include <fcntl.h>
#include <sys/stat.h>

namespace rillframe {
inline bool immutable_source(int fd,struct stat& st){
    constexpr int seal=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    const int flags=fcntl(fd,F_GET_SEALS);
    return flags>=0&&(flags&seal)==seal&&fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&
        st.st_size>0&&st.st_size<=32*1024*1024;
}
template<class Remain> bool verify_structure(
    int exact_fd,Remain remaining,rillframe_structure_verify_callback_v1 verifier,
    rillframe_structure_receipt_v1& out){
    out={};
    struct stat before{},after{};
    if(!verifier||!immutable_source(exact_fd,before))return false;
    const auto budget=remaining();
    rillframe_structure_receipt_v1 receipt{};
    if(!budget||verifier(exact_fd,budget,&receipt)!=1||!remaining()||
       !immutable_source(exact_fd,after)||before.st_dev!=after.st_dev||
       before.st_ino!=after.st_ino||before.st_size!=after.st_size||
       receipt.bytes!=static_cast<uint64_t>(before.st_size)||
       !receipt.width||receipt.width>1280||!receipt.height||receipt.height>720||
       !receipt.samples||receipt.samples>120000)return false;
    out=receipt;
    return true;
}
}
