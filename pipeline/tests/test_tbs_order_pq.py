import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tbs_order as T
from test_tbs_order import make_rsa_cert
from cryptography.hazmat.primitives import serialization

FIX = Path(__file__).resolve().parents[1] / "fixtures"
ALGS = ["Falcon-512", "ML-DSA-44", "ML-DSA-65"]


class PqOrderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.orig_cert = make_rsa_cert()
        cls.crl = (FIX / "sample.crl").read_bytes()
        cls.roa = (FIX / "sample.roa").read_bytes()
        cls.mft = (FIX / "sample.mft").read_bytes()
        cls.keys = {a: (T.OqsSigner(a), T.OqsSigner(a)) for a in ALGS}  # (CA, subject/EE)

    def test_certificate_correct_vs_old_order(self):
        for a in ALGS:
            with self.subTest(alg=a):
                ca, subj = self.keys[a]
                oid = T.PQ_OIDS[a]
                good = T.resign_certificate(self.orig_cert, subj.spki_der, oid, ca.sign)
                bad = T.resign_certificate_old_order(self.orig_cert, subj.spki_der, oid, ca.sign)
                self.assertTrue(T.verify_output_cert_pq(good.der, a, ca.public_key))
                self.assertFalse(T.verify_output_cert_pq(bad.der, a, ca.public_key))
                # output carries the new PQ SPKI and recomputed SKI
                out_oid, out_key = T.pq_spki_public_key(T.cert_spki_der(good.der))
                self.assertEqual(out_oid, oid)
                self.assertEqual(out_key, subj.public_key)
                cert = T.x509.Certificate.load(good.der)
                ski = [e["extn_value"].parsed.native for e in cert["tbs_certificate"]["extensions"]
                       if e["extn_id"].dotted == T.OID_SKI][0]
                self.assertEqual(ski, T.ski_of_spki(T.keys.PublicKeyInfo.load(subj.spki_der)))

    def test_certificate_tampered_and_wrong_key(self):
        for a in ALGS:
            with self.subTest(alg=a):
                ca, subj = self.keys[a]
                good = T.resign_certificate(self.orig_cert, subj.spki_der, T.PQ_OIDS[a], ca.sign)
                bad = bytearray(good.der); bad[-1] ^= 1
                self.assertFalse(T.verify_output_cert_pq(bytes(bad), a, ca.public_key))
                self.assertFalse(T.verify_output_cert_pq(good.der, a, subj.public_key))

    def test_crl_correct_vs_old_order(self):
        for a in ALGS:
            with self.subTest(alg=a):
                ca, _ = self.keys[a]
                aki = T.ski_of_spki(T.keys.PublicKeyInfo.load(ca.spki_der))
                good = T.resign_crl(self.crl, T.PQ_OIDS[a], ca.sign, aki)
                bad = T.resign_crl_old_order(self.crl, T.PQ_OIDS[a], ca.sign, aki)
                self.assertTrue(T.verify_output_crl_pq(good.der, a, ca.public_key))
                self.assertFalse(T.verify_output_crl_pq(bad.der, a, ca.public_key))

    def test_cms_correct_order_and_ee_cert(self):
        for a in ALGS:
            for name, obj in (("roa", self.roa), ("mft", self.mft)):
                with self.subTest(alg=a, obj=name):
                    ca, ee = self.keys[a]
                    res = T.resign_cms(obj, T.PQ_OIDS[a], ee.sign, ee.spki_der, ca.sign)
                    self.assertEqual(T.verify_output_cms_pq(res.der, a, ee.public_key), (True, True))
                    self.assertTrue(T.verify_output_cert_pq(T.get_cms_ee_cert(res.der), a, ca.public_key))
                    self.assertEqual(T.get_cms_sid(res.der), T.ski_of_spki(T.keys.PublicKeyInfo.load(ee.spki_der)))

    def test_cms_regenerated_econtent_old_vs_new_order(self):
        for a in ALGS:
            with self.subTest(alg=a):
                ca, ee = self.keys[a]
                content = bytearray(T.get_cms_econtent(self.mft)); content[-1] ^= 1
                good = T.resign_cms(self.mft, T.PQ_OIDS[a], ee.sign, ee.spki_der, ca.sign, None, bytes(content))
                bad = T.resign_cms_old_order(self.mft, T.PQ_OIDS[a], ee.sign, ee.spki_der, ca.sign, None, bytes(content))
                self.assertEqual(T.verify_output_cms_pq(good.der, a, ee.public_key), (True, True))
                self.assertFalse(T.verify_output_cms_pq(bad.der, a, ee.public_key)[0])

    def test_cms_tampered_rejected(self):
        for a in ALGS:
            with self.subTest(alg=a):
                ca, ee = self.keys[a]
                res = T.resign_cms(self.roa, T.PQ_OIDS[a], ee.sign, ee.spki_der, ca.sign)
                bad = bytearray(res.der); bad[-1] ^= 1
                self.assertFalse(T.verify_output_cms_pq(bytes(bad), a, ee.public_key)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)