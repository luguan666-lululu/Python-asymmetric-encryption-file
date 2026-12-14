from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa
from cryptography.exceptions import InvalidSignature
def get_sign_key():
    key = SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHAKE_256f,threads=4)
    return key.pk,key.sk
def sign(key,m):
    key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHAKE_256f, sk=key)

    signer = slhdsa.new(key,threads=4)
    return signer.sign(m)
def verify(key,m,sign):
    key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHAKE_256f, pk=key)
    verifier = slhdsa.new(key)
    try:
        verifier.verify(m, sign)
        
    except ValueError:
        raise InvalidSignature
def get_pk(sk):
    k=SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHAKE_256f, sk=sk)
    return k.pk