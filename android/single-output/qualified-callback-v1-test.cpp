#include "qualified-callback-v1.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <cassert>
static ino_t inode;
static int calls;
static uint32_t room=100;
static int result=1;
static int32_t check(int fd,uint32_t budget,rillframe_structure_receipt_v1* out){
    struct stat info{};
    assert(fstat(fd,&info)==0 && info.st_ino==inode && budget==100);
    assert(lseek(fd,0,SEEK_CUR)==1);
    char byte=0;assert(pread(fd,&byte,1,0)==1 && byte=='x');
    ++calls;
    *out={1,32,32,1,{}};
    return result;
}
static int32_t expired(int fd,uint32_t b,rillframe_structure_receipt_v1* out){
    check(fd,b,out);room=0;return 1;
}
int main(){
    auto remaining=[](){return room;};
    const int fd=memfd_create("qualified-callback-test",MFD_ALLOW_SEALING);
    assert(fd>=0 && write(fd,"x",1)==1);
    struct stat st{};assert(fstat(fd,&st)==0);
    inode=st.st_ino;
    rillframe_structure_receipt_v1 out{};
    assert(!rillframe::verify_structure(fd,remaining,check,out) && calls==0);
    assert(fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE)==0);
    const int owned=fcntl(fd,F_DUPFD_CLOEXEC,0);
    assert(owned>=0);
    assert(!rillframe::verify_structure(owned,remaining,nullptr,out) && calls==0);
    result=2;
    assert(!rillframe::verify_structure(owned,remaining,check,out) && out.bytes==0);
    result=1;
    assert(rillframe::verify_structure(owned,remaining,check,out) && out.bytes==1);
    assert(!rillframe::verify_structure(owned,remaining,expired,out) && out.bytes==0);
    assert(calls==3 && lseek(fd,0,SEEK_CUR)==1);
    close(owned);close(fd);
}
