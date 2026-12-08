import unittest
from ot_pqc.xmssmt_material import recognize_xmssmt_public_key as parse

class TestXMSSMT(unittest.TestCase):
    def test_parameters(self):
        for code in range(1,57):
            with self.subTest(code=code):
                n = 24 if 33 <= code <= 40 or 49 <= code <= 56 else (64 if 9 <= code <= 16 or 25 <= code <= 32 else 32)
                data = code.to_bytes(4,"big") + bytes(2*n)
                self.assertEqual(parse(data,family="XMSS-MT")["parameter_id"],code)
                for bad in (data[:-1],data+b"x",bytes(4)+data[4:]):
                    self.assertIsNone(parse(bad,family="XMSS-MT"))
                self.assertIsNone(parse(data,family="XMSS"))
                self.assertIsNone(parse(data,family="unknown"))
