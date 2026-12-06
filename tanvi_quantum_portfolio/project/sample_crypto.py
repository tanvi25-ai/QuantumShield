# Example source file for a local demo only
from cryptography.hazmat.primitives.asymmetric import rsa, ec

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
signing_curve = ec.SECP256R1()
# Example legacy digest reference: SHA256 is not flagged; SHA1 would be.
