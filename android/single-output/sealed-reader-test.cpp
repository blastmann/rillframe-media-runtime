#include "sealed-reader.hpp"
#include <cassert>
#include <fcntl.h>
#include <sys/mman.h>

using rillframe::single_output::SealedReader;
int main(){
    const auto fd=memfd_create("sealed-reader",MFD_ALLOW_SEALING|MFD_CLOEXEC);
    assert(fd>=0 && write(fd,"abcdef",6)==6);
    assert(fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)==0);
    const auto held=fcntl(fd,F_DUPFD_CLOEXEC,0);
    assert(held>=0);
    SealedReader reader;
    reader.fd=held;
    reader.bytes=6;
    assert(reader.open() && !reader.open());
    char bytes[8]{};
    assert(lseek(fd,5,SEEK_SET)==5);
    assert(reader.read(bytes,2)==2 && bytes[0]=='a' && bytes[1]=='b');
    assert(lseek(fd,0,SEEK_CUR)==5);
    assert(lseek(fd,1,SEEK_SET)==1);
    assert(reader.seek(4)==4 && reader.read(bytes,sizeof bytes)==2);
    assert(bytes[0]=='e' && bytes[1]=='f' && reader.read(bytes,sizeof bytes)==0);
    assert(lseek(fd,0,SEEK_CUR)==1);
    assert(reader.seek(-1)<0 && reader.seek(7)<0);
    assert(close(fd)==0 && reader.seek(1)==1 && reader.read(bytes,2)==2);
    assert(bytes[0]=='b' && bytes[1]=='c');
    reader.cancel();
    assert(reader.read(bytes,2)<0 && reader.seek(0)<0 && !reader.open());
    assert(fcntl(held,F_GETFD)>=0 && close(held)==0);
}
