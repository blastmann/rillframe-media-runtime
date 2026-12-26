import io
import json
import unittest
from contextlib import redirect_stderr
import whole_direct_runtime as d

class RuntimeFailureDiagnostics(unittest.TestCase):
    def test_only_fixed_phase_and_categories_emitted(self):
        raw=(b'RF_WHOLE_RUNTIME_STAGE setup\n'
             b'RF_WHOLE_RUNTIME_STAGE source_verification\n'
             b'RF_WHOLE_RUNTIME_STAGE compile\n'
             b'::group::Building FFmpeg\n'
             b'error: could not compile early-secret\n'
             b'::group::Building subrandr\n'
             b'error: no matching package named `private-package` found\n'
             b'RF_WHOLE_RUNTIME_STAGE private-secret\n'
             b'/work/private token=SECRET\n'
             b'RF_WHOLE_RUNTIME_ERR mingw 73 1\n'
             b'RF_WHOLE_RUNTIME_ERR producer 102 1\n'
             b'RF_WHOLE_RUNTIME_ERR producer 10001 1\n'
             b'RF_WHOLE_RUNTIME_ERR private-secret 1 1\n'
             b'RF_WHOLE_RUNTIME_ERR producer 8 256\n')
        result=d.runtime_log_diagnostics(io.BytesIO(raw),len(raw))
        self.assertEqual(result['phase'],'compile')
        self.assertEqual(result['subphase'],'subrandr')
        self.assertEqual(result['categories'],['cargo_dependency_unavailable'])
        self.assertEqual(result['errors'],[{'role':'mingw','line':73,'exit_code':1},{'role':'producer','line':102,'exit_code':1}])
        self.assertNotIn('private',json.dumps(result))
        self.assertNotIn('SECRET',json.dumps(result))

    def test_bound_long_line_and_invalid_utf8(self):
        raw=(b'RF_WHOLE_RUNTIME_STAGE setup\n'+b'x'*20000+
             b'RF_WHOLE_RUNTIME_STAGE compile\n'+b'\xff\n')
        result=d.runtime_log_diagnostics(io.BytesIO(raw),len(raw))
        self.assertEqual(result['phase'],'setup')
        self.assertEqual(result['subphase'],'none')
        self.assertEqual(result['categories'],[])
        self.assertEqual(d.runtime_log_diagnostics(io.BytesIO(raw),d.RUNTIME_LOG_CAP+1)['log_status'],'over_cap')

    def test_postcompile_checkpoint_and_unclassified_failure(self):
        raw=(b'RF_WHOLE_RUNTIME_STAGE setup\nRF_WHOLE_RUNTIME_STAGE source_verification\nRF_WHOLE_RUNTIME_STAGE compile\n'
             b'::group::Packaging\nRF_WHOLE_RUNTIME_STAGE postcompile\nRF_WHOLE_RUNTIME_STAGE link_evidence\n'
             b'RF_WHOLE_RUNTIME_STAGE wine_smoke\nRF_WHOLE_RUNTIME_STAGE meson_tests\n'
             b'FAIL: some secret media\nRF_WHOLE_RUNTIME_STAGE setup\n')
        obs=d.runtime_log_diagnostics(io.BytesIO(raw),len(raw))
        self.assertEqual(obs['phase'],'meson_tests')
        self.assertEqual(obs['subphase'],'none')
        self.assertEqual(obs['categories'],['test_failure'])

    def test_report_is_only_fixed_schema_even_if_reader_fails(self):
        stream=io.StringIO()
        class BrokenLog:
            def seek(self, pos):raise OSError("SECRET /home/user")
        with redirect_stderr(stream):
            d.report_runtime_failure(BrokenLog(),3,"SECRET","SECRET")
        line=stream.getvalue()
        self.assertTrue(line.startswith("RF_WHOLE_RUNTIME_FAILURE "))
        self.assertNotIn("SECRET",line)
        self.assertEqual(json.loads(line.split(" ",1)[1]),{"phase":"unknown","subphase":"none",
                         "categories":[],"errors":[],"log_status":"unreadable","reason":"unknown","exit_code":None})
        self.assertEqual(len(stream.getvalue().splitlines()),1)

if __name__=='__main__':unittest.main()
