"""BIP-340 signatures and bech32 text, with nothing to install but `cryptography`.

Two small compiled or unmaintained packages did this before. A new Python has no wheel of
such a package until somebody makes one, and then nothing that needs it can be installed.

Whatever is secret is multiplied by OpenSSL, which takes the same time for every key. What
is done here in plain Python is done to public values, and to numbers modulo the order.
"""

import hashlib
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _tagged(tag, data):
    head = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(head + head + data).digest()


def _times_g(scalar):
    """The point `scalar` times the generator, by OpenSSL."""
    numbers = ec.derive_private_key(scalar, ec.SECP256K1()).public_key().public_numbers()
    return numbers.x, numbers.y


def _secret(key):
    d = int.from_bytes(key, "big")
    if len(key) != 32 or not 0 < d < N:
        raise ValueError("not a secp256k1 private key")
    return d


def public_key(key):
    """The x-only public key, 32 bytes, of a 32-byte private key."""
    return _times_g(_secret(key))[0].to_bytes(32, "big")


def sign(key, message, aux=None):
    """The 64-byte BIP-340 signature of `message` by `key`."""
    d = _secret(key)
    x, y = _times_g(d)
    d = N - d if y & 1 else d
    px = x.to_bytes(32, "big")
    aux = secrets.token_bytes(32) if aux is None else aux
    hidden = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k = int.from_bytes(_tagged("BIP0340/nonce", hidden + px + message), "big") % N
    if k == 0:
        raise ValueError("no nonce")  # one in 2**256
    rx, ry = _times_g(k)
    k = N - k if ry & 1 else k
    r = rx.to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", r + px + message), "big") % N
    made = r + ((k + e * d) % N).to_bytes(32, "big")
    if not verify(px, message, made):
        raise ValueError("the signature made does not verify")
    return made


def verify(pubkey, message, signature):
    """Is `signature` the BIP-340 signature of `message` by the x-only `pubkey`?"""
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    point = _lifted(int.from_bytes(pubkey, "big"))
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if point is None or r >= P or s >= N:
        return False
    e = int.from_bytes(
        _tagged("BIP0340/challenge", signature[:32] + pubkey + message), "big"
    ) % N
    if not _maybe(point, r, s, e):
        return False
    x, y = _sum_of(s, N - e, point) or (None, 1)
    return x == r and y & 1 == 0


def _maybe(point, r, s, e):
    """What is false is found out by OpenSSL, forty times sooner: an ECDSA check that
    comes to the same sum, but for the sign of what it adds up to."""
    if not (0 < r < N and s and e):
        return True  # it cannot say
    inverse = -r * pow(e, -1, N) % N
    digest = (s * inverse % N).to_bytes(32, "big")
    key = ec.EllipticCurvePublicNumbers(*point, ec.SECP256K1()).public_key()
    try:
        key.verify(
            utils.encode_dss_signature(r, inverse),
            digest,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    except InvalidSignature:
        return False
    return True


def _lifted(x):
    """The point with this x and an even y, or None if there is none."""
    if x >= P:
        return None
    square = (pow(x, 3, P) + 7) % P
    y = pow(square, (P + 1) // 4, P)
    if y * y % P != square:
        return None
    return x, P - y if y & 1 else y


def _double(point):
    x, y, z = point
    if not y:
        return 0, 0, 0
    a, b = x * x % P, y * y % P
    c = b * b % P
    d = 2 * ((x + b) * (x + b) - a - c) % P
    e = 3 * a % P
    x3 = (e * e - 2 * d) % P
    return x3, (e * (d - x3) - 8 * c) % P, 2 * y * z % P


def _add(one, two):
    if not one[2]:
        return two
    if not two[2]:
        return one
    (x1, y1, z1), (x2, y2, z2) = one, two
    zz1, zz2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * zz2 % P, x2 * zz1 % P
    s1, s2 = y1 * z2 * zz2 % P, y2 * z1 * zz1 % P
    if u1 == u2:
        return _double(one) if s1 == s2 else (0, 0, 0)
    h, r = u2 - u1, s2 - s1
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, h * z1 * z2 % P


def _sum_of(a, b, point):
    """a times the generator and b times `point`, all of them public."""
    g, q = (*G, 1), (*point, 1)
    both = _add(g, q)
    total = (0, 0, 0)
    for bit in range(max(a.bit_length(), b.bit_length()) - 1, -1, -1):
        total = _double(total)
        which = (a >> bit & 1) + 2 * (b >> bit & 1)
        if which:
            total = _add(total, (g, q, both)[which - 1])
    x, y, z = total
    if not z:
        return None
    inverse = pow(z, -1, P)
    return x * inverse**2 % P, y * inverse**3 % P


# --- bech32 (BIP-173), as NIP-19 has it: no bech32m, and no version byte -----------------
_LETTERS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _checksum(values):
    total = 1
    for value in values:
        top = total >> 25
        total = (total & 0x1FFFFFF) << 5 ^ value
        for i, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            total ^= part if top >> i & 1 else 0
    return total


def _expanded(prefix):
    return [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]


def _regrouped(values, had, want, pad):
    bits = count = 0
    out = []
    for value in values:
        bits, count = bits << had | value, count + had
        while count >= want:
            count -= want
            out.append(bits >> count & (1 << want) - 1)
        bits &= (1 << count) - 1
    if pad and count:
        out.append(bits << want - count & (1 << want) - 1)
    elif not pad and (count >= had or bits):
        raise ValueError("bits left over")
    return out


def to_text(prefix, data):
    """32 bytes as `npub1...` or `nsec1...`."""
    values = _regrouped(data, 8, 5, True)
    check = _checksum(_expanded(prefix) + values + [0] * 6) ^ 1
    values += [check >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(_LETTERS[v] for v in values)


def from_text(prefix, text):
    """The 32 bytes that `text` says, or ValueError if it is not one of `prefix`."""
    if text.lower() != text and text.upper() != text:
        raise ValueError("mixed case")
    head, _, tail = text.lower().rpartition("1")
    if head != prefix or len(tail) < 6 or any(c not in _LETTERS for c in tail):
        raise ValueError(f"not an {prefix}")
    values = [_LETTERS.index(c) for c in tail]
    if _checksum(_expanded(prefix) + values) != 1:
        raise ValueError(f"not an {prefix}: mistyped")
    data = bytes(_regrouped(values[:-6], 5, 8, False))
    if len(data) != 32:
        raise ValueError(f"not an {prefix}")
    return data
