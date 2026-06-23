import base64
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import main as vip


class YunmaPayloadTests(unittest.TestCase):
    def test_default_yunma_type_uses_vipshop_dual_image_mode_30026(self):
        self.assertEqual(vip.DEFAULT_YUNMA_TYPE, "30026")

    def test_build_yunma_payload_sends_prompt_and_click_image_separately_for_30026(self):
        with tempfile.TemporaryDirectory() as td:
            q_path = Path(td) / "q.bin"
            a_path = Path(td) / "a.bin"
            q_path.write_bytes(b"prompt")
            a_path.write_bytes(b"target")

            payload = vip.build_yunma_payload("tok", q_path, "30026", a_path)

        self.assertEqual(
            payload,
            {
                "token": "tok",
                "type": "30026",
                "image": base64.b64encode(b"prompt").decode(),
                "image2": base64.b64encode(b"target").decode(),
            },
        )

    def test_adjust_yunma_points_does_not_subtract_prompt_height_for_30026(self):
        self.assertEqual(vip.adjust_yunma_points([[10, 120], [30, 140]], "30026", 80), [[10, 120], [30, 140]])

    def test_legacy_30009_still_subtracts_prompt_height(self):
        self.assertEqual(vip.adjust_yunma_points([[10, 120], [30, 140]], "30009", 80), [[10, 40], [30, 60]])


if __name__ == "__main__":
    unittest.main()
