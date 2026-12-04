import datetime
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tbs_order as T

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_rsa_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "test-ca")])
    now = datetime.datetime(2026, 12, 4, tzinfo=datetime.timezone.utc)
    ski = cx509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        cx509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(ski, critical=False)
        .add_extension(cx509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def ec_spki_der(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class TbsOrderTest(unittest.TestCase):
    def setUp(self):
        self.orig = make_rsa_cert()
        self.issuer = ec.generate_private_key(ec.SECP256R1())
        self.subject = ec.generate_private_key(ec.SECP256R1())

    def sign(self, data):
        return self.issuer.sign(data, ec.ECDSA(hashes.SHA256()))

    def test_correct_order_verifies_with_independent_library(self):
        res = T.resign_certificate(self.orig, ec_spki_der(self.subject.public_key()), T.OID_ECDSA_SHA256, self.sign)
        self.assertTrue(T.verify_output_ecdsa(res.der, self.issuer.public_key()))

    def test_old_order_fails_verification(self):
        res = T.resign_certificate_old_order(self.orig, ec_spki_der(self.subject.public_key()), T.OID_ECDSA_SHA256, self.sign)
        self.assertFalse(T.verify_output_ecdsa(res.der, self.issuer.public_key()))

    def test_output_carries_new_key_alg_and_ski(self):
        res = T.resign_certificate(self.orig, ec_spki_der(self.subject.public_key()), T.OID_ECDSA_SHA256, self.sign)
        out = cx509.load_der_x509_certificate(res.der)
        self.assertIsInstance(out.public_key(), ec.EllipticCurvePublicKey)
        self.assertEqual(out.signature_algorithm_oid.dotted_string, T.OID_ECDSA_SHA256)
        ski = out.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest
        expected = hashlib.sha1(
            self.subject.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        ).digest()
        self.assertEqual(ski, expected)

    def test_tampered_output_rejected(self):
        res = T.resign_certificate(self.orig, ec_spki_der(self.subject.public_key()), T.OID_ECDSA_SHA256, self.sign)
        bad = bytearray(res.der)
        bad[-1] ^= 0x01  # corrupt signature
        self.assertFalse(T.verify_output_ecdsa(bytes(bad), self.issuer.public_key()))

    def test_wrong_issuer_key_rejected(self):
        res = T.resign_certificate(self.orig, ec_spki_der(self.subject.public_key()), T.OID_ECDSA_SHA256, self.sign)
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertFalse(T.verify_output_ecdsa(res.der, other.public_key()))


if __name__ == "__main__":
    unittest.main(verbosity=2)