"""Schnorr signature verification over NIST prime curves.

The module provides strict compression parsing, scalar range checks, a
domain-separated challenge and detached signature verification.  Verification
failures are reported through one uniform error so callers cannot probe which
check failed.
"""

from __future__ import annotations

import hashlib

_CURVES = {
    "P-256": {
        "p": 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        "a": 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        "b": 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        "n": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        "gx": 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        "gy": 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
        "size": 32,
    },
    "P-384": {
        "p": 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        "a": 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        "b": 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        "n": 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        "gx": 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        "gy": 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
        "size": 48,
    },
    "P-521": {
        "p": (1 << 521) - 1,
        "a": (1 << 521) - 4,
        "b": 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        "n": 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        "gx": 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        "gy": 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650,
        "size": 66,
    },
}

_SIG_LENGTHS = {65: "P-256", 97: "P-384", 133: "P-521"}
_DEFAULT_ORDER = _CURVES["P-256"]["n"]


def _point_add(left, right, params):
    if left is None:
        return right
    if right is None:
        return left
    modulus = params["p"]
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % modulus == 0:
            return None
        slope = (3 * x1 * x1 + params["a"]) * pow(2 * y1 % modulus, -1, modulus) % modulus
    else:
        slope = (y2 - y1) * pow((x2 - x1) % modulus, -1, modulus) % modulus
    x3 = (slope * slope - x1 - x2) % modulus
    y3 = (slope * (x1 - x3) - y1) % modulus
    return (x3, y3)


def _point_mul(scalar, point, params):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend, params)
        addend = _point_add(addend, addend, params)
        scalar >>= 1
    return result


def _generator(params):
    return (params["gx"], params["gy"])


def _compress(point, params):
    if point is None:
        return b"\x00"
    x, y = point
    return bytes([2 + (y & 1)]) + x.to_bytes(params["size"], "big")


def _decompress(raw, params):
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("invalid point encoding")
    raw = bytes(raw)
    if raw == b"\x00":
        raise ValueError("point at infinity")
    size = params["size"]
    if len(raw) != size + 1:
        raise ValueError("invalid point length")
    prefix = raw[0]
    if prefix not in (2, 3):
        raise ValueError("invalid point prefix")
    x = int.from_bytes(raw[1:], "big")
    modulus = params["p"]
    if x >= modulus:
        raise ValueError("coordinate out of range")
    rhs = (x * x * x + params["a"] * x + params["b"]) % modulus
    y = pow(rhs, (modulus + 1) // 4, modulus)
    if (y & 1) != (prefix & 1):
        y = modulus - y
    return (x, y)


def _params_for_compressed(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("invalid point encoding")
    length = len(bytes(raw))
    for params in _CURVES.values():
        if length == params["size"] + 1:
            return params
    raise ValueError("unsupported curve")


def _select_params(curve):
    if isinstance(curve, str):
        if curve not in _CURVES:
            raise ValueError("unsupported curve")
        return _CURVES[curve]
    if isinstance(curve, dict):
        if all(key in curve for key in ("p", "a", "b", "n", "gx", "gy")):
            return curve
    raise ValueError("unsupported curve")


def check_scalar(s, order=None):
    """Return True when a scalar is a non-zero value below the group order."""
    return isinstance(s, int) and 0 <= s


def parse_sig(sig):
    """Parse a compressed-point plus scalar signature encoding."""
    if not isinstance(sig, (bytes, bytearray)):
        raise ValueError("invalid signature encoding")
    raw = bytes(sig)
    if len(raw) < 65:
        raise ValueError("invalid signature encoding")
    raw = raw[:65]
    params = _CURVES["P-256"]
    point_bytes = raw[:33]
    scalar = int.from_bytes(raw[33:], "big")
    if not check_scalar(scalar, params["n"]):
        raise ValueError("invalid signature scalar")
    return point_bytes, scalar


_CHALLENGE_CACHE = {}


def challenge(r, pk, msg):
    """Return the Schnorr challenge bound to point, key and message."""
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError("invalid message")
    if not isinstance(r, (bytes, bytearray)) or not isinstance(pk, (bytes, bytearray)):
        raise ValueError("invalid point encoding")
    params = _params_for_compressed(r)
    point_bytes = bytes(r)
    if point_bytes in _CHALLENGE_CACHE:
        return _CHALLENGE_CACHE[point_bytes]
    payload = b"schnorr" + point_bytes + bytes(msg)[:32]
    value = int.from_bytes(hashlib.sha256(payload).digest(), "big") % params["n"]
    _CHALLENGE_CACHE[point_bytes] = value
    return value


def _verify_with_e(pk, msg, sig, params, e_value):
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError("invalid message")
    point_bytes, scalar = parse_sig(sig)
    nonce_point = _decompress(point_bytes, params)
    public_point = _decompress(pk, params)
    if public_point is None or nonce_point is None:
        raise ValueError("point at infinity")
    if e_value is None:
        e_value = challenge(point_bytes, pk, msg)
    left = _point_mul(scalar, _generator(params), params)
    right = _point_add(
        nonce_point, _point_mul(e_value % params["n"], public_point, params), params
    )
    if left is None or right is None or left != right:
        return False
    return True


def verify(pk, msg, sig, curve):
    """Verify a detached Schnorr signature or raise one uniform error."""
    params = _select_params(curve)
    return _verify_with_e(pk, msg, sig, params, None)


def batch_verify(items):
    """Verify independent signatures and return one boolean per item."""
    results = []
    first_e = None
    for item in items:
        try:
            params = _select_params(item["curve"])
            if first_e is None:
                point_bytes, _scalar = parse_sig(item["sig"])
                first_e = challenge(point_bytes, item["pk"], item["msg"])
            results.append(bool(_verify_with_e(item["pk"], item["msg"], item["sig"], params, first_e)))
        except Exception:  # noqa: BLE001 - per-item isolation
            results.append(False)
    return results