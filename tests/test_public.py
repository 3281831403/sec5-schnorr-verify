"""Public contract tests for Schnorr signature verification."""

from __future__ import annotations

import pytest

from schnorr import batch_verify, check_scalar, parse_sig, verify

PK = bytes.fromhex(
    "02fb50388f29498d0a93ad25ec4c34037b9d3cc3cca4787eb6fedabe2b3003eac8"
)
SIG_HELLO = bytes.fromhex(
    "03e13800beaf6a7dede4dddf874e4adcc271bf069e8cfc2c5ef989084bec33b260"
    "359eed99eea102e6f430659d45502e9b6b62c0408b9b52229c44301ee64de9d0"
)
SIG_SECOND = bytes.fromhex(
    "034d365cae5df23c7b140f372588c4da844d9e1fce0b07f8d39f7d5099dccbda68"
    "60b3a475f097cea37e101479b103082655bb224c5436beb4f42c9460540e0b2b"
)


def test_valid_signature_is_accepted() -> None:
    assert verify(PK, b"hello schnorr", SIG_HELLO, "P-256") is True


def test_tampered_message_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify(PK, b"second message", SIG_HELLO, "P-256")


def test_zero_scalar_is_rejected() -> None:
    assert check_scalar(0) is False


def test_trailing_signature_bytes_are_rejected() -> None:
    with pytest.raises(ValueError):
        parse_sig(SIG_HELLO + b"\x00")


def test_batch_verifies_each_signature() -> None:
    items = [
        {"pk": PK, "msg": b"hello schnorr", "sig": SIG_HELLO, "curve": "P-256"},
        {"pk": PK, "msg": b"second message", "sig": SIG_SECOND, "curve": "P-256"},
    ]
    assert batch_verify(items) == [True, True]