import hashlib
import bcrypt
from argon2 import PasswordHasher

from hashguard.hashing import HashAlgo, identify_hash, verify_candidate


def test_identify_and_verify_fast_hashes() -> None:
    secret = "audit-test-99"
    md5_hex = hashlib.md5(secret.encode()).hexdigest()
    sha256_hex = hashlib.sha256(secret.encode()).hexdigest()

    md5_meta = identify_hash(md5_hex)
    sha256_meta = identify_hash(sha256_hex)

    assert md5_meta.algorithm == HashAlgo.MD5
    assert md5_meta.nist_compliant is False
    assert verify_candidate(secret, md5_meta) is True
    assert verify_candidate("wrong", md5_meta) is False

    assert sha256_meta.algorithm == HashAlgo.SHA256
    assert verify_candidate(secret, sha256_meta) is True


def test_identify_and_verify_bcrypt_and_argon2() -> None:
    bc = bcrypt.hashpw(b"portfolio-secret", bcrypt.gensalt(rounds=10)).decode()
    bc_meta = identify_hash(bc)
    assert bc_meta.algorithm == HashAlgo.BCRYPT
    assert bc_meta.salted is True
    assert bc_meta.nist_compliant is True
    assert verify_candidate("portfolio-secret", bc_meta) is True

    a2 = PasswordHasher().hash("portfolio-secret")
    a2_meta = identify_hash(a2)
    assert a2_meta.algorithm == HashAlgo.ARGON2
    assert a2_meta.salted is True
    assert verify_candidate("portfolio-secret", a2_meta) is True
