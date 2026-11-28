"""Schnorr signature verification over NIST prime curves.

The module provides strict compression parsing, scalar range checks, a
domain-separated challenge and detached signature verification.  Verification
failures are reported through one uniform error so callers cannot probe which
check failed.

Only the three standard NIST prime curves are supported: ``P-256``, ``P-384``
and ``P-521``.  A caller may name a curve or hand in a parameter mapping whose
``p``, ``a``, ``b``, ``n``, ``gx`` and ``gy`` fields match a standard set
exactly; every custom parameter set is rejected.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

_FAILURE = "verification failed"
_DOMAIN = b"schnorr"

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

# A signature is a compressed point (size + 1 bytes) plus a fixed width scalar.
_SIGNATURE_LENGTHS = {
    2 * params["size"] + 1: params for params in _CURVES.values()
}
_PARAM_FIELDS = ("p", "a", "b", "n", "gx", "gy")
_DEFAULT_ORDER = _CURVES["P-256"]["n"]


def _fail():
    raise ValueError(_FAILURE)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _as_bytes(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return _fail()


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
    if point is None or scalar <= 0:
        return None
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


def _is_on_curve(point, params):
    if point is None:
        return False
    x, y = point
    modulus = params["p"]
    return (y * y - (x * x * x + params["a"] * x + params["b"])) % modulus == 0


def _decompress(raw, params):
    """Decode one compressed point, enforcing every structural invariant.

    The point must use prefix ``02``/``03``, have exactly ``size + 1`` bytes,
    carry an x coordinate inside the prime field, satisfy the curve equation
    and belong to the order-``n`` subgroup.  The point at infinity is rejected.
    """
    data = _as_bytes(raw)
    size = params["size"]
    modulus = params["p"]
    if len(data) != size + 1:
        _fail()
    prefix = data[0]
    if prefix not in (2, 3):
        _fail()
    x = int.from_bytes(data[1:], "big")
    if x >= modulus:
        _fail()
    rhs = (x * x * x + params["a"] * x + params["b"]) % modulus
    # All supported primes satisfy p == 3 (mod 4), so this is a square root.
    y = pow(rhs, (modulus + 1) // 4, modulus)
    if (y * y) % modulus != rhs:
        _fail()
    if (y & 1) != (prefix & 1):
        y = (-y) % modulus
    # A prefix whose requested parity has no solution (only y == 0 on a curve
    # that has no order-two point) is not a valid canonical encoding.
    if (y & 1) != (prefix & 1):
        _fail()
    point = (x, y)
    if not _is_on_curve(point, params):
        _fail()
    if _point_mul(params["n"], point, params) is not None:
        _fail()
    return point


def _point_params(length):
    for params in _CURVES.values():
        if length == params["size"] + 1:
            return params
    _fail()


def _signature_params(length):
    return _SIGNATURE_LENGTHS.get(length) or _fail()


def _select_params(curve):
    """Return the canonical parameters for a curve name or standard table."""
    if isinstance(curve, str):
        if curve in _CURVES:
            return _CURVES[curve]
        _fail()
    if isinstance(curve, Mapping):
        try:
            supplied = tuple(curve[field] for field in _PARAM_FIELDS)
        except KeyError:
            _fail()
        if all(_is_int(value) for value in supplied):
            for params in _CURVES.values():
                if all(supplied[i] == params[field] for i, field in enumerate(_PARAM_FIELDS)):
                    return params
        _fail()
    _fail()


def check_scalar(s, order=None):
    """Return True when ``s`` is an integer strictly inside ``(0, order)``."""
    if order is None:
        order = _DEFAULT_ORDER
    elif not _is_int(order) or order <= 0:
        return False
    if not _is_int(s):
        return False
    return 0 < s < order


def _split_signature(raw, params):
    """Split a signature under known parameters, validating both halves."""
    size = params["size"]
    if len(raw) != 2 * size + 1:
        _fail()
    point_bytes = raw[: size + 1]
    if point_bytes[0] not in (2, 3):
        _fail()
    scalar = int.from_bytes(raw[size + 1 :], "big")
    if not check_scalar(scalar, params["n"]):
        _fail()
    point = _decompress(point_bytes, params)
    return point_bytes, scalar, point


def parse_sig(sig):
    """Parse a compressed-point plus scalar signature encoding.

    The total length must be exactly 65, 97 or 133 bytes, which selects the
    P-256, P-384 or P-521 curve respectively.  Trailing or missing bytes, a
    point at infinity, a malformed point and a scalar outside ``1..n-1`` are
    rejected.
    """
    raw = _as_bytes(sig)
    params = _signature_params(len(raw))
    point_bytes, scalar, _point = _split_signature(raw, params)
    return point_bytes, scalar


def _challenge_value(point_bytes, pk_bytes, message, params):
    payload = (
        _DOMAIN
        + point_bytes
        + pk_bytes
        + len(message).to_bytes(4, "big")
        + message
    )
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % params["n"]


def challenge(r, pk, msg):
    """Return the challenge bound to the nonce point, public key and message.

    The hash input is the domain separator, the compressed nonce point, the
    compressed public key, the four-byte big-endian message length and the
    full message.  Nothing is truncated and nothing is cached, so the same
    point under a different message or key yields a different challenge.
    """
    try:
        point_bytes = _as_bytes(r)
        pk_bytes = _as_bytes(pk)
        message = _as_bytes(msg)
        params = _point_params(len(point_bytes))
        if len(pk_bytes) != params["size"] + 1:
            _fail()
        if len(message) > 0xFFFFFFFF:
            _fail()
        return _challenge_value(point_bytes, pk_bytes, message, params)
    except Exception:  # noqa: BLE001 - uniform failure surface
        raise ValueError(_FAILURE) from None


def _verify_checked(pk, msg, sig, params):
    message = _as_bytes(msg)
    pk_bytes = _as_bytes(pk)
    if len(pk_bytes) != params["size"] + 1:
        _fail()
    public_point = _decompress(pk_bytes, params)

    sig_bytes = _as_bytes(sig)
    point_bytes, scalar, nonce_point = _split_signature(sig_bytes, params)

    e_value = _challenge_value(point_bytes, pk_bytes, message, params)
    left = _point_mul(scalar, _generator(params), params)
    right = _point_add(nonce_point, _point_mul(e_value, public_point, params), params)
    if left is None or right is None or left != right:
        _fail()
    return True


def verify(pk, msg, sig, curve):
    """Verify a detached Schnorr signature or raise one uniform error."""
    try:
        params = _select_params(curve)
        return _verify_checked(pk, msg, sig, params)
    except Exception:  # noqa: BLE001 - uniform failure surface
        raise ValueError(_FAILURE) from None


def _item_field(item, name):
    try:
        return item[name]
    except (KeyError, IndexError, TypeError):
        pass
    try:
        return getattr(item, name)
    except AttributeError:
        _fail()


def _item_params(item):
    try:
        curve = _item_field(item, "curve")
    except ValueError:
        # No curve supplied: infer it from the public key width.
        pk_bytes = _as_bytes(_item_field(item, "pk"))
        return _point_params(len(pk_bytes))
    # A supplied curve is honoured strictly; a custom table stays rejected.
    return _select_params(curve)


def batch_verify(items):
    """Verify independent signatures and return one boolean per item.

    Each item computes its own challenge and runs its own verification; no
    challenge or nonce state is shared between entries, and a failure in one
    item leaves the others untouched.  An item's curve may be given by name,
    as a standard parameter mapping, or inferred from the public key width.
    """
    try:
        entries = list(items)
    except TypeError:
        raise ValueError(_FAILURE) from None

    results = []
    for item in entries:
        try:
            params = _item_params(item)
            results.append(
                bool(
                    _verify_checked(
                        _item_field(item, "pk"),
                        _item_field(item, "msg"),
                        _item_field(item, "sig"),
                        params,
                    )
                )
            )
        except Exception:  # noqa: BLE001 - per-item isolation
            results.append(False)
    return results
