import base64, sys, os
from asn1crypto import x509
sys.path.insert(0, "/r/pipeline")
import tbs_order as T
T.register_pq_oids()
alg, ripe_ta, apnic_root, outdir = sys.argv[1:5]
os.makedirs(outdir, exist_ok=True)
for name, path, uri in (("ripe", ripe_ta, "rsync://rpki.ripe.net/ta/ripe-ncc-ta.cer"),
                        ("apnic", apnic_root, "rsync://rpki.apnic.net/repository/apnic-rpki-root-iana-origin.cer")):
    c = x509.Certificate.load(open(path, "rb").read())
    spki = c["tbs_certificate"]["subject_public_key_info"].dump()
    b = base64.b64encode(spki).decode()
    open(f"{outdir}/{name}-{alg}.tal", "w").write(uri + "\n\n" + "\n".join(b[i:i+64] for i in range(0, len(b), 64)) + "\n")
    print(name, alg, len(spki))