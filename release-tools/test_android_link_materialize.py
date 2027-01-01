import hashlib,io,pathlib,tarfile,tempfile,unittest
import android_link_materialize as M
S=M.S

class MaterializeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name).resolve()
    def archive(self,name,items):
        p=self.root/name
        with tarfile.open(p,"w:gz") as t:
            for n,kind,data in items:
                i=tarfile.TarInfo(n);i.mode=0o600
                if kind=="file":i.size=len(data);t.addfile(i,io.BytesIO(data))
                elif kind=="dir":i.type=tarfile.DIRTYPE;i.mode=0o700;t.addfile(i)
                elif kind=="hard":i.type=tarfile.LNKTYPE;i.linkname=data;t.addfile(i)
                else:i.type=tarfile.SYMTYPE;i.linkname=data;t.addfile(i)
        return p
    def test_exact_release_root_and_hardlink_copy(self):
        p=self.archive("a.tar.gz",[("top","dir",None),("top/sub/a","file",b"abc"),("top/sub/b","hard","top/sub/a")])
        rows=S.tar_inventory(p,True);dest=self.root/"out"
        self.assertEqual(M.extract_verified(p,dest,S.inventory_summary(rows),True,False),S.inventory_summary(rows))
        self.assertEqual((dest/"sub/a").read_bytes(),(dest/"sub/b").read_bytes())
        self.assertNotEqual((dest/"sub/a").stat().st_ino,(dest/"sub/b").stat().st_ino)
    def test_exact_git_archive_no_git_recreation(self):
        p=self.archive("git.tar.gz",[(".","dir",None),("./a","file",b"abc")])
        rows=S.tar_inventory(p,False);dest=self.root/"out"
        M.extract_verified(p,dest,S.inventory_summary(rows),False,False)
        self.assertEqual((dest/"a").read_bytes(),b"abc")
        self.assertFalse((dest/".git").exists())
    def test_preflight_reject_bad_tree_or_traversal_before_dest(self):
        p=self.archive("bad.tar.gz",[("top/a","file",b"abc")])
        with self.assertRaisesRegex(ValueError,"MATERIAL_TREE_PIN"):
            M.extract_verified(p,self.root/"out",{},True,False)
        self.assertFalse((self.root/"out").exists())
        for name,items in [("escape.tar.gz",[("top/../outside","file",b"x")]),
            ("gitbad.tar.gz",[(".git/config","file",b"x")]),
            ("symlink.tar.gz",[("top/a","link","../outside")]),
            ("hard.tar.gz",[("top/a","hard","top/absent")])]:
            bad=self.archive(name,items)
            with self.subTest(name=name),self.assertRaises(ValueError):
                M.extract_verified(bad,self.root/"out",{},True,False)
            self.assertFalse((self.root/"out").exists())
    def test_copy_exact_exclusive_growth_and_wrong_hash(self):
        data=b"abc";meta={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        p=self.root/"x";M.copy_exact(io.BytesIO(data),p,meta,32)
        self.assertEqual(p.read_bytes(),data)
        with self.assertRaises(FileExistsError):M.copy_exact(io.BytesIO(data),p,meta,32)
        with self.assertRaisesRegex(ValueError,"MATERIAL_GROWTH"):M.copy_exact(io.BytesIO(data+b"x"),self.root/"grow",meta,32)
        with self.assertRaisesRegex(ValueError,"MATERIAL_DIGEST"):M.copy_exact(io.BytesIO(b"xyz"),self.root/"bad",meta,32)
    def test_zip_member_no_links_or_oversize(self):
        import zipfile,stat
        p=self.root/"test.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("ok",b"abc")
            i=zipfile.ZipInfo("link");i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(i,b"target")
        with zipfile.ZipFile(p) as z:
            self.assertEqual(M.read_member(z,"ok",16),b"abc")
            with self.assertRaisesRegex(ValueError,"MATERIAL_ZIP_MEMBER"):M.read_member(z,"ok",2)
            with self.assertRaisesRegex(ValueError,"MATERIAL_ZIP_MEMBER"):M.read_member(z,"link",16)

if __name__=="__main__":unittest.main()
