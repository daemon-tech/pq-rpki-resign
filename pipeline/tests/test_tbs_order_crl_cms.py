import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tbs_order as T

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def spki_der(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def ec_signer(key):
    return lambda data: key.sign(data, ec.ECDSA(hashes.SHA256()))


class CrlOrderTest(unittest.TestCase):
    def setUp(self):
        self.crl = (FIX / "sample.crl").read_bytes()
        self.ca = ec.generate_private_key(ec.SECP256R1())
        self.aki = T.ski_of_spki(T.keys.PublicKeyInfo.load(spki_der(self.ca.public_key())))

    def test_correct_order_verifies(self):
        res = T.resign_crl(self.crl, T.OID_ECDSA_SHA256, ec_signer(self.ca), self.aki)
        self.assertTrue(T.verify_output_crl_ecdsa(res.der, self.ca.public_key()))

    def test_old_order_fails(self):
        res = T.resign_crl_old_order(self.crl, T.OID_ECDSA_SHA256, ec_signer(self.ca), self.aki)
        self.assertFalse(T.verify_output_crl_ecdsa(res.der, self.ca.public_key()))

    def test_aki_and_entries_preserved(self):
        from asn1crypto import crl as crl_mod
        res = T.resign_crl(self.crl, T.OID_ECDSA_SHA256, ec_signer(self.ca), self.aki)
        out = crl_mod.CertificateList.load(res.der)
        akis = [e["extn_value"].parsed["key_identifier"].native
                for e in out["tbs_cert_list"]["crl_extensions"] if e["extn_id"].dotted == T.OID_AKI]
        self.assertEqual(akis, [self.aki])
        orig = crl_mod.CertificateList.load(self.crl)
        self.assertEqual(len(out["tbs_cert_list"]["revoked_certificates"]),
                         len(orig["tbs_cert_list"]["revoked_certificates"]))

    def test_tampered_crl_rejected(self):
        res = T.resign_crl(self.crl, T.OID_ECDSA_SHA256, ec_signer(self.ca), self.aki)
        bad = bytearray(res.der); bad[-1] ^= 1
        self.assertFalse(T.verify_output_crl_ecdsa(bytes(bad), self.ca.public_key()))


class CmsOrderTest(unittest.TestCase):
    def setUp(self):
        self.roa = (FIX / "sample.roa").read_bytes()
        self.mft = (FIX / "sample.mft").read_bytes()
        self.ca = ec.generate_private_key(ec.SECP256R1())
        self.ee = ec.generate_private_key(ec.SECP256R1())
        self.ee_spki = spki_der(self.ee.public_key())
        self.ca_ski = T.ski_of_spki(T.keys.PublicKeyInfo.load(spki_der(self.ca.public_key())))

    def run_cms(self, obj, fn=T.resign_cms, new_econtent=None):
        return fn(obj, T.OID_ECDSA_SHA256, ec_signer(self.ee), self.ee_spki,
                  ec_signer(self.ca), self.ca_ski, new_econtent)

    def test_roa_correct_order(self):
        res = self.run_cms(self.roa)
        self.assertEqual(T.verify_output_cms(res.der, self.ee.public_key(), "ecdsa"), (True, True))

    def test_mft_correct_order(self):
        res = self.run_cms(self.mft)
        self.assertEqual(T.verify_output_cms(res.der, self.ee.public_key(), "ecdsa"), (True, True))

    def test_ee_cert_reissued_under_new_ca(self):
        res = self.run_cms(self.roa)
        eec = T.get_cms_ee_cert(res.der)
        self.assertTrue(T.verify_output_ecdsa(eec, self.ca.public_key()))
        c = cx509.load_der_x509_certificate(eec)
        self.assertEqual(c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo), self.ee_spki)
        ski = c.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest
        self.assertEqual(ski, T.ski_of_spki(T.keys.PublicKeyInfo.load(self.ee_spki)))
        aki = c.extensions.get_extension_for_class(cx509.AuthorityKeyIdentifier).value.key_identifier
        self.assertEqual(aki, self.ca_ski)

    def test_sid_is_new_ee_ski(self):
        res = self.run_cms(self.roa)
        self.assertEqual(T.get_cms_sid(res.der), T.ski_of_spki(T.keys.PublicKeyInfo.load(self.ee_spki)))

    def test_regenerated_econtent_digest_recomputed(self):
        old = bytearray(T.get_cms_econtent(self.mft))
        old[-1] ^= 0x01  # stand-in for a regenerated manifest file list
        res = self.run_cms(self.mft, new_econtent=bytes(old))
        self.assertEqual(T.get_cms_econtent(res.der), bytes(old))
        self.assertEqual(T.verify_output_cms(res.der, self.ee.public_key(), "ecdsa"), (True, True))

    def test_old_order_with_changed_econtent_fails(self):
        old = bytearray(T.get_cms_econtent(self.mft))
        old[-1] ^= 0x01
        res = self.run_cms(self.mft, fn=T.resign_cms_old_order, new_econtent=bytes(old))
        sig_ok, md_ok = T.verify_output_cms(res.der, self.ee.public_key(), "ecdsa")
        self.assertFalse(sig_ok)
        self.assertTrue(md_ok)  # digest attribute was updated, but the signature covers the old attrs

    def test_old_order_same_econtent_passes(self):
        # Documents why the bug is invisible without an eContent change: with unchanged signedAttrs
        # signing before or after the EE-cert swap gives the same signed bytes.
        res = self.run_cms(self.roa, fn=T.resign_cms_old_order)
        self.assertEqual(T.verify_output_cms(res.der, self.ee.public_key(), "ecdsa")[0], True)

    def test_tampered_cms_signature_rejected(self):
        res = self.run_cms(self.roa)
        bad = bytearray(res.der); bad[-1] ^= 1
        self.assertFalse(T.verify_output_cms(bytes(bad), self.ee.public_key(), "ecdsa")[0])

    def test_wrong_ee_key_rejected(self):
        res = self.run_cms(self.roa)
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertFalse(T.verify_output_cms(res.der, other.public_key(), "ecdsa")[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)