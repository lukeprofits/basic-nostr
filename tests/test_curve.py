"""`_curve`: against BIP-340's own vectors, and what a signature must not be."""

import os

import pytest

from basic_nostr import _curve as c
from basic_nostr import basic_nostr as nostr

# (private key, public key, aux, message, signature), from the BIP
VECTORS = [
    (
        "0000000000000000000000000000000000000000000000000000000000000003",
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
    ),
    (
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
    ),
]


@pytest.mark.parametrize("vector", VECTORS)
def test_the_vectors_of_the_bip(vector):
    key, public, aux, message, signature = map(bytes.fromhex, vector)
    assert c.public_key(key) == public
    assert c.sign(key, message, aux) == signature
    assert c.verify(public, message, signature)


def test_nothing_else_verifies():
    key, message = os.urandom(32), os.urandom(32)
    public, made = c.public_key(key), c.sign(key, message)
    assert c.verify(public, message, made)
    for at in range(0, 512, 7):
        wrong = bytearray(made)
        wrong[at // 8] ^= 1 << at % 8
        assert not c.verify(public, message, bytes(wrong))
    assert not c.verify(public, os.urandom(32), made)
    assert not c.verify(os.urandom(32), message, made)
    assert not c.verify(public, message, made[:63])
    assert not c.verify(b"\xff" * 32, message, made)
    assert not c.verify(public, message, b"\xff" * 64)
    # of the two points with one x, a signature has the even one: the other passes
    # OpenSSL's look and not this one's
    negated = made[:32] + (c.N - int.from_bytes(made[32:], "big")).to_bytes(32, "big")
    assert not c.verify(public, message, negated)
    assert not c.verify(public, message, _with_an_odd_y(key, message))


def _with_an_odd_y(key, message):
    d = int.from_bytes(key, "big")
    x, y = c._times_g(d)
    d = c.N - d if y & 1 else d
    k = 1
    while c._times_g(k)[1] % 2 == 0:
        k += 1
    r = c._times_g(k)[0].to_bytes(32, "big")
    e = int.from_bytes(c._tagged("BIP0340/challenge", r + x.to_bytes(32, "big") + message), "big")
    return r + ((k + e * d) % c.N).to_bytes(32, "big")


def test_keys_that_are_none_are_refused():
    for wrong in (bytes(32), c.N.to_bytes(32, "big"), b"short"):
        with pytest.raises(ValueError):
            c.public_key(wrong)


def test_text_and_back():
    # NIP-19's own example
    hexed = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
    npub = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"
    assert c.to_text("npub", bytes.fromhex(hexed)) == npub
    assert nostr._pubkey_to_hex(npub) == hexed
    for wrong in (npub[:-1] + "x", "nsec" + npub[4:], npub[:20], npub[:-1] + "W"):
        with pytest.raises(ValueError):
            c.from_text("npub", wrong)


def test_an_event_signed_here_is_verified_here():
    npub, nsec = nostr.make_keys()
    assert nostr.keys_from_nsec(nsec) == (npub, nsec)
    public = nostr._pubkey_to_hex(npub)
    event = nostr._build_event(public, 1, "hello", [])
    nostr._sign_event(event, nostr._privkey_to_hex(nsec))
    assert nostr.verify_event(event)
    assert not nostr.verify_event({**event, "content": "hullo"})
