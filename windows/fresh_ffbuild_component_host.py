"""Shared bounded host driver for fresh Windows component proof jobs.
Only fixed public OCI image, no arbitrary source/build/release activation.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
try:
    import resource
except ImportError:
    resource=None
import subprocess
import time
import fresh_ffbuild_source_consumer as intake
import zlib_proof_boundary as boundary

MAX_STREAM=34*1024**2
IMAGE = "ghcr.io/ffmpeg-builds/ffmpeg-builds/win64-lgpl@sha256:dab52ef55a953011d2b476462d16ca5948f982fad4f9c4cca2662b441ee6bedf"
CONFIG = "sha256:8618bd6ba164ac73f566c1dd08914802943498e20ad1f5cdb33f489891e41f42"
CAP = 1024**2
IMAGE_CAP = 8*1024**3
PULL_CAP = 4*1024**3


def need(ok, message): intake.need(ok, message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def strict_json(raw): return json.loads(raw, object_pairs_hook=boundary.unique_pairs,
                                      parse_constant=intake.stage.manifest.bad_constant)


def check_oci(raw):
    need(type(raw) is bytes and 0<len(raw)<=CAP, "OCI manifest size")
    data=strict_json(raw)
    need(data["schemaVersion"]==2 and data["config"]["digest"]==CONFIG, "OCI manifest config mismatch")
    layers=data["layers"]
    need(type(layers) is list and 0<len(layers)<=128 and all(type(x["size"]) is int and
         0<x["size"]<=PULL_CAP and re.fullmatch("sha256:[0-9a-f]{64}",x["digest"]) for x in layers),
         "Invalid OCI layer identity")
    total=sum(x["size"] for x in layers)
    need(total<=PULL_CAP, "Compressed OCI layers exceed bound")
    return total


class Docker:
    # Deliberate minimal subprocess env; no GH_TOKEN, credential helpers,
    # secret-backed Docker config or inherited remote daemon endpoint.
    def __init__(self, root):
        need(resource is not None and os.name == 'posix','Linux resource limits required')
        self.root=root
        self.home=root/"docker-home";self.home.mkdir()
        self.config=self.home/".docker";self.config.mkdir()
        self.env={"PATH":"/usr/bin:/bin:/usr/local/bin","HOME":str(self.home),
                  "DOCKER_CONFIG":str(self.config),"LC_ALL":"C","LANG":"C","TZ":"UTC"}
        self.deadline=time.monotonic()+720
        self.last_returncode=None

    def run(self, args, seconds, cap=CAP):
        self.last_returncode=None
        need(0<cap<=MAX_STREAM and time.monotonic()<self.deadline,"Docker command bound")
        out=self.root/"command.out";err=self.root/"command.err"
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        # Scratch owned by this exact job. Never append or expose stdout on
        # error. Timeout cleanup below is by the exact created container ID.
        with out.open("wb") as stdout,err.open("wb") as stderr:
            result=subprocess.run(["/usr/bin/docker",*args],stdin=subprocess.DEVNULL,cwd=self.root,
                                  stdout=stdout,stderr=stderr,env=self.env,preexec_fn=limits,
                                  timeout=min(seconds,max(1,self.deadline-time.monotonic())))
        self.last_returncode=result.returncode
        need(result.returncode==0 and out.stat().st_size<=cap and err.stat().st_size<=cap,"Docker command failed")
        return out.read_bytes()

    def cleanup(self,cid):
        # Independent short cleanup budget even if shared work deadline elapsed.
        need(re.fullmatch("[0-9a-f]{64}",cid),"Invalid owned container ID")
        result=subprocess.run(["/usr/bin/docker","rm","-f",cid],env=self.env,cwd=self.root,
                              stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        need(result.returncode==0,"Owned container removal failed")


def bind(source,target):
    path=Path(source).resolve(strict=True)
    intake.stage.no_symlink_chain(path)
    need("," not in str(path),"Unsupported bind path")
    return "type=bind,src="+str(path)+",dst="+target+",readonly,bind-propagation=rprivate"
