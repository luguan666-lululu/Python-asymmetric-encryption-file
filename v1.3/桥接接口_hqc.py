import oqs

def generate_keypair():
    with oqs.KeyEncapsulation("HQC-5") as kem:
        pk = kem.generate_keypair()
        sk = kem.export_secret_key()
        return pk, sk
def encrypt_(pk):
    with oqs.KeyEncapsulation("HQC-5") as kem:
        ct, ss = kem.encap_secret(pk)
        return ss, ct
def decrypt(sk, ct):
    with oqs.KeyEncapsulation("HQC-5", secret_key=sk) as kem:
        return kem.decap_secret(ct)