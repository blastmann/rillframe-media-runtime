import unittest
import android_gpl_gap_inventory as G

class GapInventory(unittest.TestCase):
    def test_checksum_names_closed(self):
        raw=b"a"*64+b"  ./build/recipe.txt\n"
        self.assertEqual(G.checksum_inventory(raw),{"build/recipe.txt":"a"*64})
        for bad in (raw+raw,b"a"*64+b"  ./../escape\n",b"a"*64+b"  ./build//a\n",b"a"*64+b"  /absolute\n"):
            with self.assertRaises(ValueError):G.checksum_inventory(bad)
    def test_config_macros_require_one_exact_value(self):
        spec={"CONFIG_GPL":1,"CONFIG_NONFREE":0}
        self.assertEqual(G.flags(b"#define CONFIG_GPL 1\n#define CONFIG_NONFREE 0\n",spec),spec)
        for raw in (b"#define CONFIG_GPL 0\n#define CONFIG_NONFREE 0\n",
                    b"#define CONFIG_GPL 1\n#define CONFIG_GPL 1\n#define CONFIG_NONFREE 0\n",
                    b"#define CONFIG_GPL 1\n"):
            with self.assertRaises(ValueError):G.flags(raw,spec)
    def test_dynamic_is_not_static_or_extra_shipped_role(self):
        r=G.classify_needed([{"needed":["libz.so","libc++_shared.so","libmpv.so","libc.so"]}])
        self.assertEqual(r["packagedNamesObserved"],["libc++_shared.so","libmpv.so"])
        self.assertEqual(r["unbundledDynamicNamesObserved"],["libc.so","libz.so"])
        self.assertIs(r["staticLinkInputsInferred"],False)
    def test_actual_pinned_input_not_replaceable(self):
        with self.assertRaisesRegex(ValueError,"exact retained metadata set"):G.observe({})
        with self.assertRaisesRegex(ValueError,"exact GPL metadata pins"):
            G.observe({name:b"synthetic" for name in G.PINS.keys()|G.CONFIGS})
if __name__=="__main__":unittest.main()