import hashlib
import json
import math
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

import voice_batch as b
import voice_tools as v

class PersonalVoiceTests(unittest.TestCase):
    def test_phoneme_override_matches_exact_words(self):
        self.assertEqual(b.mark("О́б'їзд, об’їздом і об’їзд", {"об’їзд":"obˈjizd"}, "objizdˈ"),
                         "О́б'їзд, об’їздом і [[obˈjizd]]")
        for ipa in ("[[a]]", "a\na", "aɐ"):
            with self.assertRaises(ValueError):
                b.mark("об’їзд", {"об’їзд":ipa}, "ab")
        with self.assertRaises(ValueError):
            b.mark("об’їздом", {"об’їзд":"a"}, "a")

    @unittest.skipUnless(shutil.which("ffmpeg"), "production normalizer requires ffmpeg")
    def test_adapter_uses_single_load_and_independent_normalizer(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            src=d/"script.json"; src.write_text(json.dumps(v.base()),encoding="utf-8")
            model=d/"test.onnx"; model.write_bytes(b"synthetic loader fixture, not an ONNX model")
            cfg=d/"test.json"; cfg.write_text(json.dumps(
                dict(espeak={"voice":"uk"}, num_speakers=1, phoneme_id_map={"a":[1]})))
            h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
            calls=[]
            class ToneOnly:
                def synthesize_wav(self,text,f):
                    calls.append(text)
                    f.setparams((1,2,22050,0,'NONE','not compressed'))
                    f.writeframes(b"".join(struct.pack("<h",int(5000*math.sin(i/5)))
                                           for i in range(12000)))
            def fixture(path,*,config_path,use_cuda):
                calls.append((path,config_path,use_cuda))
                return ToneOnly()
            kw=dict(script=src, output=d/"preview.zip",model=model,config=cfg,
                    model_sha256=h(model), config_sha256=h(cfg), rights="synthetic control",
                    only=["left","right"], voice_loader=fixture)
            b.render(**kw)
            self.assertEqual(calls,[(str(model),str(cfg),False),
                                    "Поверніть ліворуч.","Поверніть праворуч."])
            v.verify_edited(src,d/"preview.zip")
            kw["model_sha256"]="0"*64
            with self.assertRaisesRegex(ValueError,"SHA-256"):
                b.render(**kw)
            self.assertEqual(len(calls),3)

if __name__ == "__main__":
    unittest.main()
