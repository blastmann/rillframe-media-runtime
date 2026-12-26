"""Pin and project only upstream run_stage.sh lines 29-58, never run the full script."""
from pathlib import Path
import hashlib
import os
import stat
import sys

FULL_SHA="99de8aa4f18cd7d8fb90b36ddd040ae6b383b3814a87b693d884e99f12150fc5"
FULL_BLOB="f1c42bb24252b0ed75576fefec49302c64258cd7"
BLOCK_SHA="dc60156df100514e3a49a33b6475a5c8a63047868cec3bfe55acafddb8e170d4"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def projection(raw):
    need(len(raw)==2201 and hashlib.sha256(raw).hexdigest()==FULL_SHA
         and hashlib.sha1(b"blob 2201\0"+raw).hexdigest()==FULL_BLOB,
         "FFBuild upstream run_stage identity mismatch")
    block=b"".join(raw.splitlines(keepends=True)[28:58])
    need(len(block)==1195 and hashlib.sha256(block).hexdigest()==BLOCK_SHA,
         "FFBuild postprocess projection mismatch")
    return block


def validate_install(root):
    # Only the fresh owned installation tree, not any historical/image path.
    archive=root/"opt/ffbuild/lib/libz.a"
    need(root.is_dir() and not root.is_symlink(),"Invalid isolated installation")
    eligible=[]
    count=total=0
    def fail(exc):
        raise exc
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        for name in dirs+files:
            p=Path(directory)/name
            info=p.lstat()
            count+=1
            need(count<=1024,"Installation entry bound")
            need(stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink==1),
                 "Installation contains a special/link object")
            if stat.S_ISREG(info.st_mode):
                total+=info.st_size
                need(total<=32*1024**2,"Installation size bound")
                if name.endswith(".a") and not name.endswith(".dll.a"):
                    eligible.append(p)
                need(not name.endswith(".a.strip"),"Ambiguous preexisting strip temporary")
    need(eligible==[archive] and 0<archive.stat().st_size<=8*1024**2,
         "Expected exactly one eligible installed zlib archive")


def main():
    try:
        if len(sys.argv)==3 and sys.argv[1]=="derive":
            sys.stdout.buffer.write(projection(Path(sys.argv[2]).read_bytes()))
        elif len(sys.argv)==3 and sys.argv[1]=="validate-install":
            root=Path(sys.argv[2])
            need(root==Path("/work/install"),"Unexpected installation root")
            validate_install(root)
        else:
            return 2
    except (OSError,ValueError):
        print("zlib_postprocess_projection_refused",file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
