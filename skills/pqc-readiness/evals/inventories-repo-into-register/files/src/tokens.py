import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, padding

PRIVATE_KEY = open("/etc/app/signing.pem", "rb").read()

def issue(claims: dict) -> str:
    return jwt.encode(claims, PRIVATE_KEY, algorithm="RS256")

def wrap_data_key(pub, data_key: bytes) -> bytes:
    # data keys for customer document storage are wrapped with the tenant's RSA key
    return pub.encrypt(data_key, padding.OAEP(mgf=padding.MGF1(), algorithm=None, label=None))

def new_tenant_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
