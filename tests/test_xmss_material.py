import unittest
from ot_pqc.xmss_material import recognize_xmss_public_key

class TestXMSS(unittest.TestCase):
    def test_parameters(self):
        for code in range(1, 13):
            with self.subTest(code=code):
                n = 32 if code in (1,2,3,7,8,9) else 64
                data = code.to_bytes(4, "big") + bytes(2*n)
                self.assertEqual(recognize_xmss_public_key(data, family="XMSS")["parameter_id"], code)
                for bad in (data[:-1], data+b"x", bytes(4)+data[4:]):
                    self.assertIsNone(recognize_xmss_public_key(bad, family="XMSS"))
                self.assertIsNone(recognize_xmss_public_key(data, family="XMSS-MT"))
                self.assertIsNone(recognize_xmss_public_key(data, family="unknown"))
