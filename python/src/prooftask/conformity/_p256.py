"""ECDSA P-256 with SHA-256 (JWS ES256, RFC 7518 section 3.4), pure Python, verification only.

Used for issuer signatures of current records (S11 dual signing) and issuer key-history entries. Verification handles only public
data, so constant-time arithmetic is not required. The check is FIPS 186-5 section 6.4.2: 1 <= r, s < n, the public key a
valid point of the curve, and x([u1]G + [u2]Q) mod n == r. Like OpenSSL (the Node.js reference verifier), both values of
s are accepted. A signature is the 64-byte R || S of JWS.
"""
import base64
import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
# SubjectPublicKeyInfo of an uncompressed P-256 key: id-ecPublicKey, prime256v1, then 0x04 || X || Y.
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _on_curve(point):
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def _double(p):
    """Jacobian doubling for a = -3 (x = X/Z^2, y = Y/Z^3); no inversion."""
    x, y, z = p
    if not y or not z:
        return 1, 1, 0
    delta, gamma = z * z % P, y * y % P
    beta, alpha = x * gamma % P, 3 * (x - delta) * (x + delta) % P
    x3 = (alpha * alpha - 8 * beta) % P
    return x3, (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P, 2 * y * z % P


def _add_affine(p, q):
    """A Jacobian point plus an affine one."""
    x1, y1, z1 = p
    if not z1:
        return q[0], q[1], 1
    zz = z1 * z1 % P
    h, r = (q[0] * zz - x1) % P, (q[1] * zz * z1 - y1) % P
    if not h:
        return _double(p) if not r else (1, 1, 0)
    hh = h * h % P
    hhh, v = h * hh % P, x1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - y1 * hhh) % P, z1 * h % P


def _combine(u, p, v, q):
    """u*p + v*q for affine points, with one inversion at the end; None for the point at infinity."""
    both, total = _add(p, q), (1, 1, 0)
    for bit in range(max(u.bit_length(), v.bit_length()) - 1, -1, -1):
        total = _double(total)
        a, b = u >> bit & 1, v >> bit & 1
        term = both if a and b else p if a else q if b else None
        if term is not None:
            total = _add_affine(total, term)
    x, y, z = total
    if not z:
        return None
    inverse = pow(z, -1, P)
    square = inverse * inverse % P
    return x * square % P, y * square * inverse % P


def public_key_from_pem(pem):
    """The (x, y) point of a PEM SubjectPublicKeyInfo P-256 key, or None for any other key or encoding."""
    if not isinstance(pem, str):
        return None
    body = "".join(line.strip() for line in pem.strip().splitlines() if not line.startswith("-----"))
    if not pem.strip().startswith("-----BEGIN PUBLIC KEY-----") or not pem.strip().endswith("-----END PUBLIC KEY-----"):
        return None
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError:
        return None
    if len(der) != 91 or not der.startswith(SPKI_PREFIX) or der[26] != 4:
        return None
    point = (int.from_bytes(der[27:59], "big"), int.from_bytes(der[59:91], "big"))
    return point if _on_curve(point) else None


def verify(public_key, message, signature):
    """True when the 64-byte R || S `signature` verifies over `message` (SHA-256) under the (x, y) `public_key`."""
    if public_key is None or len(signature) != 64 or not _on_curve(public_key):
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, N)
    point = _combine(e * w % N, G, r * w % N, public_key)
    return point is not None and point[0] % N == r
