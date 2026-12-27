import hashlib
import io
import os
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest import mock
import fresh_ffbuild_source_stage as p
import fresh_libiconv_index as idx

def oid(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def row(name,b,mode="100644"):return (name,mode,oid(b))
def stream(rows, data):
    return io.BytesIO(b"".join((f"{h} blob {len(data[name])}\n".encode()+data[name]+b"\n") for name,mode,h in rows))

class FullStageTests(unittest.TestCase):
    def test_canonical_nested_tree(self):
        a=b"A";b=b"B";rows=[row("x/a",a),row("x.c",b)]
        inner=b"100644 a\0"+bytes.fromhex(oid(a))
        sub=hashlib.sha1(b"tree "+str(len(inner)).encode()+b"\0"+inner).digest()
        outer=b"100644 x.c\0"+bytes.fromhex(oid(b))+b"40000 x\0"+sub
        self.assertEqual(p.tree_hash(rows),hashlib.sha1(b"tree "+str(len(outer)).encode()+b"\0"+outer).hexdigest())
    def test_tree_paths_and_modes(self):
        h=oid(b"a").encode();good=b"100755 blob "+h+b"\ta\0"
        self.assertEqual(p.parse_tree(good,"sources/iconv"),[("a","100755",h.decode())])
        for bad in (good+good,b"160000 commit "+h+b"\tsub\0",b"100644 blob "+h+b"\t../a\0",
                    b"100644 blob "+h+b"\t.git/config\0",good+b"100644 blob "+h+b"\ta/b\0",
                    b"100644 blob "+h+b"\t/a\0",good[:-1]):
            with self.assertRaises(ValueError):p.parse_tree(bad,"sources/iconv")
    def test_nested_mount_collision(self):
        p.nested_preflight([row("a",b"a"),row("gnulib-copy/file",b"x")],"gnulib")
        for name in ("gnulib","gnulib/a"):
            with self.assertRaises(ValueError):p.nested_preflight([row(name,b"x")],"gnulib")
    def test_sizes_fail_closed(self):
        h=oid(b"a")
        self.assertEqual(p.parse_sizes((h+" blob 1\n").encode(),[h]),{h:1})
        for v in (h+" tree 1\n",h+" blob 9999999999\n",h+" blob -1\n",h+" blob 01\n",h+" missing\n",h+" blob 1\n"+h+" blob 1\n"):
            with self.assertRaises(ValueError):p.parse_sizes(v.encode(),[h])
    def test_materialize_regular_exact_bytes_duplicate_oid(self):
        data={"a":b"\x00abc","b/c":b"\x00abc"};rows=[row(n,v,"100755" if n=="a" else "100644") for n,v in data.items()]
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"stage"
            receipt=p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},dest)
            self.assertEqual(len(receipt),2)
            for name,b in data.items():self.assertEqual((dest/name).read_bytes(),b)
            self.assertEqual(receipt[0]["git_blob"],oid(data["a"]))
    def test_payload_cap_and_tamper(self):
        rows=[row("a",b"abcd")];h=rows[0][2]
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"stage"
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,{"a":b"abcd"}),rows,{h:4},target,cap=3)
            self.assertFalse(target.exists())
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,{"a":b"dcba"}),rows,{h:4},target)
        with tempfile.TemporaryDirectory() as d:
            st=stream(rows,{"a":b"abcd"}).getvalue()+b"x"
            with self.assertRaises(ValueError):p.materialize_stream(io.BytesIO(st),rows,{h:4},Path(d)/"stage")
    def test_link_graph_internal_and_rejected(self):
        rows=[row("a",b"a"),row("d/l",b"../a","120000"),row("link",b"d/l","120000")]
        p.validate_repo_links(rows,{"d/l":"../a","link":"d/l"})
        for target in ("../outside","/etc","a/no"):
            with self.assertRaises(ValueError):
                p.relative_link("link",target)
                p.validate_repo_links(rows,{"d/l":"../a","link":target})
        with self.assertRaises(ValueError):p.validate_repo_links(rows,{"link":"d/l","d/l":"../link"})
        with self.assertRaises(ValueError):p.validate_repo_links(rows,{"link":"missing","d/l":"../a"})
    @unittest.skipUnless(os.name=="posix","actual symlinks on hosted Linux")
    def test_blob_symlink_and_unsafe_destination_ancestor(self):
        data={"a":b"a","d/l":b"../a"};rows=[row(n,b,"120000" if n=="d/l" else "100644") for n,b in data.items()]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            dest=root/"stage"
            p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},dest)
            self.assertTrue((dest/"d/l").is_symlink());self.assertEqual(os.readlink(dest/"d/l"),"../a")
            (root/"alias").symlink_to(dest,target_is_directory=True)
            with self.assertRaises(ValueError):p.materialize_stream(stream(rows,data),rows,{oid(v):len(v) for v in data.values()},root/"alias"/"nested")
            self.assertFalse((dest/"nested").exists())
    def test_network_retry_exact_allowlist(self):
        url=p.PROFILE[1][2]
        good=(f"fatal: unable to access '{url}/': The requested URL returned error: 503\n").encode()
        self.assertTrue(p.git_transient(good,url))
        for raw in (good+ b"error: fsck failed\n",good.replace(b"503",b"429"),good.replace(b"503",b"404"),
                    good.replace(url.encode(),b"https://mirror.invalid"),b"fatal: object corrupt\n",good+b"x"):
            self.assertFalse(p.git_transient(raw,url))
        with mock.patch.object(p,"head",side_effect=[(503,{}),(200,{})]) as h, mock.patch.object(p,"retry_pause"):
            self.assertEqual(p.checked_head(url,lambda:None),(200,{}))
            self.assertEqual(h.call_count,2)
        for code in (401,403,404,429,302):
            with mock.patch.object(p,"head",return_value=(code,{})) as h, mock.patch.object(p,"retry_pause") as retry:
                self.assertEqual(p.checked_head(url,lambda:None),(code,{}));self.assertEqual(h.call_count,1);retry.assert_not_called()
        with mock.patch.object(p,"head",side_effect=[TimeoutError(),(200,{})]) as h, mock.patch.object(p,"retry_pause"):
            self.assertEqual(p.checked_head(url,lambda:None),(200,{}));self.assertEqual(h.call_count,2)
        with mock.patch.object(p,"head",return_value=(503,{})) as h, mock.patch.object(p,"retry_pause"):
            with self.assertRaises(p.TransientHead):p.checked_head(url,lambda:None)
            self.assertEqual(h.call_count,2)
    def test_fresh_fetch_repo_on_transient_only(self):
        with tempfile.TemporaryDirectory() as d:
            r=mock.Mock();r.scratch=Path(d)
            r.run.side_effect=[None,p.TransientGitFetch(),None,None]
            with mock.patch.object(p,"retry_pause"):
                self.assertEqual(p.fresh_fetch(r,"zlib",p.PROFILE[0][2],p.PROFILE[0][3]),Path(d)/"zlib-retry")
            self.assertTrue((Path(d)/"zlib").is_dir())
            self.assertEqual(r.run.call_count,4)
        with tempfile.TemporaryDirectory() as d:
            r=mock.Mock();r.scratch=Path(d);r.run.side_effect=[None,ValueError("exact commit mismatch")]
            with self.assertRaises(ValueError),mock.patch.object(p,"retry_pause") as delay:
                p.fresh_fetch(r,"zlib",p.PROFILE[0][2],p.PROFILE[0][3])
            delay.assert_not_called();self.assertEqual(r.run.call_count,2)
    def test_diagnostic_reason_never_contains_error_text(self):
        self.assertEqual(p.diagnostic_reason(ValueError("https://secret.invalid/token")),"validation_refused")
        self.assertEqual(p.diagnostic_reason(ValueError("exact tree mismatch")),"tree_mismatch")

    def test_git_init_io_refusal_phase_no_retry(self):
        import errno,json
        role,_,url,commit,*_=p.LEAF_A_SPECS[2]
        self.assertEqual(role,"fribidi")
        with tempfile.TemporaryDirectory() as d:
            r=mock.Mock();r.scratch=Path(d);(r.scratch/role).mkdir()
            with self.assertRaises(FileExistsError) as failure,mock.patch.object(p,"retry_pause") as delay:
                p.fresh_fetch(r,role,url,commit)
            delay.assert_not_called();r.run.assert_not_called()
            record=p.failure_record(failure.exception);self.assertEqual(record["phase"],"git_init_directory");self.assertEqual(record["reason"],"io_path_exists");self.assertIsNone(record["command_step"]);self.assertNotIn(d,json.dumps(record))
        with tempfile.TemporaryDirectory() as d:
            r=mock.Mock();r.scratch=Path(d);r.run.side_effect=OSError(errno.ENOSPC,"private diagnostic text",d)
            with self.assertRaises(OSError) as failure,mock.patch.object(p,"retry_pause") as delay:
                p.fresh_fetch(r,role,url,commit)
            delay.assert_not_called();self.assertEqual(r.run.call_count,1)
            record=p.failure_record(failure.exception);self.assertEqual(record["phase"],"git_init_command");self.assertEqual(record["reason"],"io_no_space");self.assertNotIn("private",json.dumps(record))

    def test_sampled_size_git_atomic_lock_rename_and_postflight(self):
        with tempfile.TemporaryDirectory() as d:
            scratch=Path(d)/"scratch";scratch.mkdir();output=Path(d)/"out";output.mkdir()
            runner=p.Runner(scratch,output)
            repo=scratch/"winmd";repo.mkdir()
            (repo/"retained").write_bytes(b"keep")
            lock=repo/"config.lock";lock.write_bytes(b"write")
            (output/"output").write_bytes(b"xy")
            original_lstat=Path.lstat
            renamed=[]
            def racing_lstat(path,*args,**kwargs):
                if path==lock:
                    path.replace(repo/"config")
                    renamed.append(path)
                return original_lstat(path,*args,**kwargs)
            with mock.patch.object(p,"SCRATCH_CAP",6):
                with mock.patch.object(Path,"lstat",new=racing_lstat):
                    runner.check()
                self.assertEqual(renamed,[lock])
                self.assertEqual(p.size(scratch),9)
                self.assertEqual(p.size(output),2)
                with self.assertRaisesRegex(ValueError,"sampled scratch cap"):
                    runner.check()

    def test_sampled_size_propagates_other_io_failures(self):
        import errno
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);entry=root/"required";entry.write_bytes(b"x")
            original_lstat=Path.lstat
            for failure in (PermissionError(errno.EACCES,"denied"),OSError(errno.EIO,"device")):
                def failing_lstat(path,*args,**kwargs):
                    if path==entry:raise failure
                    return original_lstat(path,*args,**kwargs)
                with self.subTest(errno=failure.errno),mock.patch.object(Path,"lstat",new=failing_lstat):
                    with self.assertRaises(OSError) as caught:p.size(root)
                    self.assertEqual(caught.exception.errno,failure.errno)

    def test_runner_io_substep_and_reap_preserves_original_failure(self):
        import errno,json
        with tempfile.TemporaryDirectory() as d:
            scratch=Path(d)/"scratch";scratch.mkdir();output=Path(d)/"out";output.mkdir();runner=p.Runner(scratch,output)
            p.phase("git_init_command")
            with mock.patch.object(p.subprocess,"Popen",side_effect=OSError(errno.EAGAIN,"secret process launch")):
                with self.assertRaises(OSError) as failure:runner.run(["fixture"],scratch)
            record=p.failure_record(failure.exception);self.assertEqual(record["command_step"],"spawn");self.assertEqual(record["reason"],"io_resource_limit");self.assertNotIn("secret",json.dumps(record))
            proc=mock.Mock();proc.poll.side_effect=OSError(errno.EIO,"secret monitor failure");proc.pid=123
            with mock.patch.object(p.subprocess,"Popen",return_value=proc),mock.patch.object(p.os,"killpg",create=True) as kill,mock.patch.object(p.signal,"SIGKILL",9,create=True):
                with self.assertRaises(OSError) as failure:runner.run(["fixture"],scratch)
            kill.assert_called_once_with(123,9);proc.wait.assert_called_once()
            record=p.failure_record(failure.exception);self.assertEqual(record["command_step"],"monitor");self.assertEqual(record["reason"],"io_device");self.assertNotIn("secret",json.dumps(record))
            with mock.patch.object(runner,"check",side_effect=FileNotFoundError(errno.ENOENT,"secret scratch race")):
                with self.assertRaises(OSError) as failure:runner.run(["fixture"],scratch)
            record=p.failure_record(failure.exception);self.assertEqual(record["command_step"],"preflight");self.assertEqual(record["reason"],"io_path_missing")
            p.phase("verify_tree");self.assertIsNone(p.COMMAND_STEP)

    def test_fixed_errno_categories_and_schema_do_not_leak(self):
        import errno,json
        for name,category in (("ENOSPC","io_no_space"),("EEXIST","io_path_exists"),("ENOENT","io_path_missing"),("EACCES","io_permission"),("EMFILE","io_descriptor_limit"),("EAGAIN","io_resource_limit"),("EROFS","io_readonly"),("EDQUOT","io_quota")):
            if hasattr(errno,name):
                secret=OSError(getattr(errno,name),"secret token","/private/path")
                self.assertEqual(p.diagnostic_reason(secret),category)
                record=p.failure_record(secret);raw=json.dumps(record);self.assertEqual(record["schema"],"fresh-source-stage-failure-v2");self.assertFalse(record["release_authorized"]);self.assertNotIn("secret",raw);self.assertNotIn("/private",raw)
        self.assertEqual(p.diagnostic_reason(OSError(9999,"unrecognized secret")),"io_refused")

    def test_exact_branch_and_canonical_identity(self):
        with mock.patch.dict(os.environ,{"GITHUB_REF":"refs/heads/main"},clear=True),mock.patch.object(Path,"cwd") as cwd:
            with self.assertRaises(ValueError):p.main()
            cwd.assert_not_called()
        name,original,canonical,*_=p.PROFILE[1];suffix="/info/refs?service=git-upload-pack"
        with mock.patch.object(p,"head",side_effect=[(302,{"Location":canonical+suffix}),(200,{"Content-Type":"application/x-git-upload-pack-advertisement"})]) as h:
            self.assertFalse(p.canonical_identity(original,canonical)["redirects_followed"])
            self.assertEqual(h.call_args_list,[mock.call(original+suffix),mock.call(canonical+suffix)])
        with mock.patch.object(p,"head",return_value=(302,{"Location":"https://mirror.invalid"})):
            with self.assertRaises(ValueError):p.canonical_identity(original,canonical)
    def test_fresh_same_run_identity_and_no_closure(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_OS":"Linux","GITHUB_REPOSITORY":p.REPOSITORY,
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":p.PRODUCER_REF,
             "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"42",
             "RILLFRAME_CANDIDATE_VERSION":"0.2.0"}
        ident=p.candidate_identity(env)
        self.assertEqual(ident["source_stage_artifact_name"],"rillframe-media-windows-source-stage-0.2.0-"+"a"*40)
        for k,v in (("GITHUB_REPOSITORY","other/repo"),("GITHUB_EVENT_NAME","push"),("GITHUB_RUN_ATTEMPT","2"),
                    ("GITHUB_SHA","bad"),("GITHUB_RUN_ID","0"),("RILLFRAME_CANDIDATE_VERSION","0.2.0\n"),
                    ("GITHUB_REF","refs/tags/v1"),("GITHUB_REF","refs/heads/other")):
            with self.subTest(field=k),self.assertRaises(ValueError):p.candidate_identity({**env,k:v})
        ev={n:{"bytes":10,"sha256":"1"*64} for n in ("staged.json","full-git-trees.json","staged-tree.tar.gz","stage-verification.json","archive-verification.json")}
        tree="2"*40;body=b"tree "+tree.encode()+b"\nparent "+b"3"*40+b"\n\nsynthetic fixture\n"
        commit=hashlib.sha1(idx.raw_object("commit",body)).hexdigest()
        meta=idx.metadata(body,commit.encode()+b"\n",commit,tree)
        ev.update({"libiconv.commit-body":{"bytes":len(body),"sha256":idx.sha(body)},
                   "libiconv.shallow":{"bytes":41,"sha256":idx.sha(commit.encode()+b"\n")},
                   "libiconv-commit-metadata.json":{"bytes":len(p.manifest.canonical_json(meta)),"sha256":idx.sha(p.manifest.canonical_json(meta))}})
        profile=list(p.PROFILE);profile[1]=(*profile[1][:3],commit,tree,profile[1][5])
        def receipt(*args):
            with mock.patch.object(p,"PROFILE",tuple(profile)):return p.make_receipt(*args,meta)
        out=receipt(ident,"1"*64,100,ev)
        self.assertEqual(out["status"],"INITIAL_SOURCE_GROUP_STAGED_NOT_CONSUMED")
        self.assertEqual(out["source_repository_count"],3)
        self.assertEqual([c["component"] for c in out["components"]],["zlib","libiconv"])
        self.assertTrue(out["source_group_bytes_verified"])
        for flag in ("same_run_build_consumed","source_assembly_verified","all_required_inputs_verified",
                     "actual_complete_toolchain_source_verified","opaque_ffbuild_inputs_replaced",
                     "build_performed","actual_link_closure_verified","notice_completeness_verified","relink_verified",
                     "historical_binary_correspondence_verified","release_authorized"):
            self.assertIs(out[flag],False)
        for bad in ({**ident,"run_attempt":2},{**ident,"run_id":True},{**ident,"source_stage_artifact_name":"forged"},{**ident,"producer_ref":"refs/heads/other"},
                    {**ident,"release_authorized":True}):
            with self.assertRaises(ValueError):receipt(bad,"1"*64,100,ev)
        with self.assertRaises(ValueError):receipt(ident,"2"*64,100,ev)
        with self.assertRaises(ValueError):receipt(ident,"1"*64,100,{**ev,"private.txt":{"bytes":1,"sha256":"1"*64}})
        with self.assertRaises(ValueError):receipt(ident,"1"*64,p.RAW_CAP+1,ev)
    @staticmethod
    def archive_fixture():
        rows=[];files={}
        for role in ("sources","recipes","tools"):
            rows.append({"path":role,"role":role,"kind":"directory","mode":0o755})
            n=role+"/a";body=(role+" data").encode();files[n]=body
            rows.append({"path":n,"role":role,"kind":"file","mode":0o644,"bytes":len(body),"sha256":hashlib.sha256(body).hexdigest()})
        target="a";rows.append({"path":"sources/link","role":"sources","kind":"symlink","mode":0o777,
                               "bytes":len(target),"sha256":hashlib.sha256(target.encode()).hexdigest(),"target":target})
        raw=p.manifest.canonical_json(p.manifest.manifest_from_entries("a"*40,rows))
        return rows,files,raw
    @staticmethod
    def tar_bytes(rows,files,*,extra=None,format=tarfile.USTAR_FORMAT):
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=format) as t:
            root=tarfile.TarInfo("stage");root.type=tarfile.DIRTYPE;root.mode=0o755;t.addfile(root)
            for row in rows:
                info=tarfile.TarInfo("stage/"+row["path"]);info.mode=row["mode"]
                if row["kind"]=="directory":info.type=tarfile.DIRTYPE
                elif row["kind"]=="symlink":info.type=tarfile.SYMTYPE;info.linkname=row["target"]
                elif row["kind"]=="hardlink":info.type=tarfile.LNKTYPE;info.linkname=row["target"]
                else:info.size=len(files[row["path"]])
                t.addfile(info,io.BytesIO(files[row["path"]]) if info.type==tarfile.REGTYPE else None)
            if extra is not None:t.addfile(extra,io.BytesIO(b"x"*extra.size) if extra.type==tarfile.REGTYPE else None)
        return out.getvalue()
    def test_archive_exact_contents_modes_and_internal_symlink(self):
        rows,files,raw=self.archive_fixture();sha=hashlib.sha256(raw).hexdigest()
        tar=self.tar_bytes(rows,files)
        receipt=p.verify_tar(io.BytesIO(tar),raw,sha)
        self.assertEqual(receipt["verified_entry_count"],len(rows))
        self.assertEqual(receipt["verified_file_bytes"],sum(map(len,files.values())))
        self.assertEqual(receipt["raw_tar_bytes"],len(tar))
        self.assertTrue(receipt["all_manifest_entries_match"])
        with self.assertRaises(ValueError):p.verify_tar(io.BytesIO(tar),raw,"f"*64)
        with self.assertRaises(ValueError):p.verify_tar(io.BytesIO(tar),raw,sha,cap=len(tar)-1)
    def test_archive_rejects_hidden_extra_missing_duplicate_and_wrong_bytes(self):
        rows,files,raw=self.archive_fixture();sha=hashlib.sha256(raw).hexdigest()
        def changed(path,**updates):return [{**row,**updates} if row["path"]==path else dict(row) for row in rows]
        normal=self.tar_bytes(rows,files)
        extra=tarfile.TarInfo("stage/private");extra.size=1
        escape=tarfile.TarInfo("stage/../private");escape.size=1
        cases=[self.tar_bytes(rows+[rows[-1]],files),self.tar_bytes(rows[:-1],files),
               self.tar_bytes(changed("sources/link",target="../recipes/a"),files),
               self.tar_bytes(changed("sources/link",kind="hardlink",target="stage/sources/a"),files),
               self.tar_bytes(changed("sources/a",mode=0o755),files),
               self.tar_bytes(rows,{**files,"sources/a":b"x"*len(files["sources/a"])}),
               self.tar_bytes(rows,files,extra=extra),self.tar_bytes(rows,files,extra=escape),
               normal+b"bad",normal[:-1]]
        # PAX and GNU extensions are refused before TarInfo can hide paths.
        extended=tarfile.TarInfo("stage/private");extended.type=tarfile.XHDTYPE;extended.size=0
        cases.append(self.tar_bytes(rows,files,extra=extended,format=tarfile.PAX_FORMAT))
        for n,b in enumerate(cases):
            with self.subTest(case=n),self.assertRaises(ValueError):p.verify_tar(io.BytesIO(b),raw,sha)
    def test_fixed_recipes_and_direct_git_transport_policy(self):
        for component,local in zip(p.COMPONENTS,p.FIXED_COMPONENT_FILES):
            self.assertEqual(hashlib.sha256((Path(__file__).parent/local).read_bytes()).hexdigest(),component["recipe_sha256"])
        self.assertIn("http.followRedirects=false",p.GIT)
        self.assertIn("credential.helper=",p.GIT)
        self.assertIn("protocol.allow=never",p.GIT)
        for name,original,canonical,commit,tree,dest in p.PROFILE:
            self.assertTrue(original.startswith("https://"));self.assertTrue(canonical.startswith("https://"))
            self.assertRegex(commit,r"^[0-9a-f]{40}$");self.assertRegex(tree,r"^[0-9a-f]{40}$")
        self.assertEqual(p.PROFILE[0][1],p.PROFILE[0][2])
    def test_leaf_c_exact_pins_and_required_plugin_material(self):
        sources,components,recipes=p.source_profile(p.LEAF_C_GROUP)
        self.assertEqual(sources[:3],p.PROFILE)
        self.assertEqual(components[:2],p.COMPONENTS)
        self.assertEqual(recipes[:2],p.FIXED_COMPONENT_FILES)
        self.assertEqual([x[0] for x in sources[3:]],["lcms2","libxml2"])
        self.assertEqual([x["planned_output_names"] for x in components[2:]],[["liblcms2.a","liblcms2_fast_float.a","liblcms2_threaded.a"],["libxml2.a"]])
        self.assertEqual(components[-1]["required_development_prefix"],["libiconv","zlib"])
        self.assertFalse(set(sources[3:]) & set(p.LEAF_A_SPECS+p.LEAF_B_SPECS))
        for row,n in zip(components[2:],recipes[2:],strict=True):
            self.assertEqual(p.sha_file(Path(__file__).resolve().parent/n),row["recipe_sha256"])

    def test_leaf_a_exact_pins_and_no_profile_overlap(self):
        sources,components,recipes=p.source_profile(p.LEAF_A_GROUP)
        self.assertEqual(sources[:3],p.PROFILE)
        self.assertEqual(components[:2],p.COMPONENTS)
        self.assertEqual(recipes[:2],p.FIXED_COMPONENT_FILES)
        self.assertEqual([x[0] for x in sources[3:]],["brotli","zstd","fribidi","libunibreak"])
        self.assertEqual([x["planned_output_names"] for x in components[2:]],[["libbrotlicommon.a","libbrotlidec.a","libbrotlienc.a"],["libzstd.a"],["libfribidi.a"],["libunibreak.a"]])
        self.assertFalse(set(sources[3:]) & set(p.LEAF_B_SPECS))
        for row,n in zip(components[2:],recipes[2:],strict=True):
            self.assertEqual(p.sha_file(Path(__file__).resolve().parent/n),row["recipe_sha256"])

    def test_leaf_b_exact_pins_and_unchanged_legacy_profiles(self):
        sources,components,recipes=p.source_profile(p.LEAF_B_GROUP)
        self.assertEqual(sources[:3],p.PROFILE)
        self.assertEqual(components[:2],p.COMPONENTS)
        self.assertEqual(recipes[:2],p.FIXED_COMPONENT_FILES)
        self.assertEqual([x[0] for x in sources[3:]],["ogg","gmp","libsamplerate"])
        self.assertEqual([x["planned_output_names"] for x in components[2:]],[["libogg.a"],["libgmp.a"],["libsamplerate.a"]])
        self.assertEqual([x[3:5] for x in sources[3:]],[('06a5e0262cdc28aa4ae6797627a783b5010440f0', '64942becdcbd17cf063a72027b89f71f94accbb8'), ('f9095918ead819c0a2340232891b5acac24b8085', '9487f9bc0086cf7d05de22c322c74431b2a63ff5'), ('0844c208f683527c08ea8a80acc13b398aa9c8bf', 'aaeafa8675eca452a6b38dfa1918290e0e495137')])
        for component,local in zip(components[2:],recipes[2:],strict=True):
            self.assertEqual(hashlib.sha256((Path(__file__).parent/local).read_bytes()).hexdigest(),component["recipe_sha256"])
        for group,count in ((p.BASE_GROUP,3),(p.LIBPNG_GROUP,4),(p.XZ_GROUP,4),(p.FOUNDATION_GROUP,5)):
            self.assertEqual(len(p.source_profile(group)[0]),count)
        for bad in ("base-leaf", "base-leaf-b,base-xz", "leaf-b"):
            with self.assertRaises(ValueError):p.source_profile(bad)

class WorkflowReceiptGate(unittest.TestCase):
    def test_actual_workflow_poststage_heredoc_exact_fixed_group(self):
        # Execute the actual inline validator, not a duplicate implementation.
        # Only synthetic receipts and an owned temporary GITHUB_OUTPUT path.
        import json,os,subprocess,sys,tempfile,textwrap
        workflow=(Path(__file__).resolve().parent.parent/"docs/experiments/workflows/fresh-ffbuild-source-stage.yml").read_text(encoding="utf8")
        start=workflow.index("          python3 -B - <<'PY'\n")+len("          python3 -B - <<'PY'\n")
        end=workflow.index("          PY\n",start);code=textwrap.dedent(workflow[start:end])
        cases={"base":"INITIAL_SOURCE_GROUP_STAGED_NOT_CONSUMED","base-libpng":"BASE_LIBPNG_SOURCE_GROUP_STAGED_NOT_CONSUMED","base-xz":"BASE_XZ_SOURCE_GROUP_STAGED_NOT_CONSUMED","base-leaf-b":"BASE_LEAF_B_SOURCE_GROUP_STAGED_NOT_CONSUMED","base-leaf-a":"BASE_LEAF_A_SOURCE_GROUP_STAGED_NOT_CONSUMED","base-leaf-c":"BASE_LEAF_C_SOURCE_GROUP_STAGED_NOT_CONSUMED","foundation-v1":"FOUNDATION_SOURCE_GROUP_STAGED_NOT_CONSUMED"}
        for group,status in cases.items():
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);out=root/"fresh-ffbuild-source-stage-out";out.mkdir();receipt=out/"receipt.json"
                result=root/"outputs";v="0.2.8";sha="a"*40
                d={"status":status,"schema":"rillframe-windows-fresh-source-group-"+("v2" if group=="base" else "v3"),
                   "release_authorized":False,"candidate_version":v,"producer_revision":sha,"producer_ref":"refs/heads/feat/windows-link-evidence-20261226",
                   "run_id":42,"run_attempt":1,"source_stage_artifact_name":"rillframe-media-windows-source-stage-"+v+"-"+sha,"stage_manifest_sha256":"b"*64}
                if group!="base":d["source_group"]=group
                env={**os.environ,"RILLFRAME_SOURCE_GROUP":group,"RILLFRAME_CANDIDATE_VERSION":v,"GITHUB_SHA":sha,"GITHUB_REF":d["producer_ref"],"GITHUB_RUN_ID":"42","GITHUB_OUTPUT":str(result)}
                def run(value,selected=group):
                    receipt.write_text(json.dumps(value),encoding="ascii")
                    return subprocess.run([sys.executable,"-B","-c",code],cwd=root,env={**env,"RILLFRAME_SOURCE_GROUP":selected},
                                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5).returncode
                self.assertEqual(run(d),0);self.assertIn("manifest_sha="+"b"*64,result.read_text())
                before=result.read_bytes()
                for bad,selected in (({**d,"release_authorized":True},group),({**d,"status":"OTHER"},group),(d,"arbitrary"),({**d,"source_group":"other"},group)):
                    self.assertNotEqual(run(bad,selected),0);self.assertEqual(result.read_bytes(),before)

if __name__=="__main__":unittest.main()
