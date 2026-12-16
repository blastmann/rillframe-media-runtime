"""Extract only the exact independently built Android archive."""
import hashlib
import pathlib
import shutil
import sys
import zipfile

stage = pathlib.Path(sys.argv[1])
target = stage / "android-runtime.zip"
with zipfile.ZipFile(stage / "base-archive.zip") as archive:
    if archive.namelist().count("android-runtime.zip") != 1:
        raise ValueError("expected one exact Android runtime archive")
    with archive.open("android-runtime.zip") as source, target.open("xb") as out:
        shutil.copyfileobj(source, out)
with target.open("rb") as binary:
    if hashlib.file_digest(binary, "sha256").hexdigest() != "5358779925749dcbb27ab70fcae1cb4a81965f708fb56beb5293a990fe2f29c2":
        raise ValueError("unexpected inner Android archive digest")
