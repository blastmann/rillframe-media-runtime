import json
import errno
import unittest
from contextlib import redirect_stderr
import io
import fresh_ffbuild_iconv_diagnostics as diag

class FailureDiagnostics(unittest.TestCase):
    def trace(self,*args):
        return b"".join(diag.PREFIX+x.encode()+bytes([10]) for x in args)
    def test_exact_phase_and_failure(self):
        raw=self.trace("phase guest_preflight","phase manifest_parse","failure manifest_parse guest_evidence_bound")
        self.assertEqual(diag.guest_trace(raw),{"status":"GUEST_REPORTED_FAILURE","last_guest_phase":"manifest_parse","guest_reason":"guest_evidence_bound"})
        for malformed in (self.trace("phase stage_verify"),self.trace("phase guest_preflight","phase stage_verify"),
                          self.trace("phase guest_preflight","failure guest_preflight arbitrary_secret"),
                          raw+self.trace("phase stage_verify"),raw[:-1]):
            self.assertEqual(diag.guest_trace(malformed)["status"],"INVALID")
    def test_secret_exception_and_noise_not_retained(self):
        secret="https://example.invalid/private-token"
        raw=secret.encode()+bytes([10])+self.trace("phase guest_preflight")
        guest=diag.guest_trace(raw)
        result=diag.failure("guest_execute",diag.reason(ValueError(secret)),guest,False,1)
        self.assertNotIn(secret,json.dumps(result))
        self.assertEqual(result["host_reason"],"other_value_error")
        self.assertFalse(result["component_build_accepted"])
    def test_container_exit_is_observation_only(self):
        for x,v in ((b"exited/1"+bytes([10]),1),(b"exited/0",0),(b"running/0",None),(b"exited/256",None),(b"exited/01",None)):
            self.assertEqual(diag.observe_exit(x),v)
    def test_errno_labels_no_path_or_unknown_exception_text(self):
        for n in ("ENOENT","ENOSPC","EACCES","EPERM","EIO","ENOMEM","EFBIG","EROFS"):
            code=getattr(errno,n)
            self.assertEqual(diag.reason(OSError(code,"secret", "/private/path")),"io_"+n.lower())
            self.assertEqual(diag.reason(diag.ScratchSampleIOError(code)),"scratch_sample_io_"+n.lower())
        self.assertEqual(diag.reason(OSError(99999,"secret","/private/path")),"io_error")
        self.assertEqual(diag.reason(ValueError("guest scratch sample repeated ENOENT")),"guest_scratch_sample_churn")
    def test_fixed_enum_emit(self):
        out=io.StringIO()
        with redirect_stderr(out):diag.breadcrumb("guest_preflight","guest_network")
        self.assertEqual(out.getvalue(),"RF_FRESH_ICONV_DIAGNOSTIC_V1 failure guest_preflight guest_network"+chr(10))
        with self.assertRaises(ValueError):diag.breadcrumb("secret")
if __name__=="__main__":unittest.main()
