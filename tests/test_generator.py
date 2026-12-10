"""Tests for passgen password generator."""

import pytest

from passgen.generator import PasswordOptions, check_strength


def test_generate_password_length():
    opts = PasswordOptions(length=12, count=1)
    passwords = opts.generate()
    assert len(passwords) == 1
    assert len(passwords[0]) == 12


def test_generate_password_with_classes():
    opts = PasswordOptions(
        length=20,
        lowercase=True,
        uppercase=True,
        digits=True,
        symbols=True,
        count=3,
    )
    passwords = opts.generate()
    assert len(passwords) == 3
    for pwd in passwords:
        assert len(pwd) == 20


def test_generate_exclude_ambiguous():
    opts = PasswordOptions(
        length=16,
        exclude_ambiguous=True,
        count=1,
    )
    pwd = opts.generate_one()
    ambiguous = set("lIo01")
    assert not any(c in ambiguous for c in pwd)


def test_generate_minimum_length():
    opts = PasswordOptions(length=4, count=1)
    pwd = opts.generate_one()
    assert len(pwd) == 4


def test_invalid_length():
    with pytest.raises(ValueError):
        PasswordOptions(length=3)


def test_invalid_count():
    with pytest.raises(ValueError):
        PasswordOptions(count=0)


def test_invalid_no_classes():
    with pytest.raises(ValueError):
        PasswordOptions(
            length=16,
            lowercase=False,
            uppercase=False,
            digits=False,
            symbols=False,
        )


def test_check_strength_weak():
    result = check_strength("abcdefgh")
    assert result["label"] == "weak"


def test_check_strength_strong():
    result = check_strength("Xk9#mP2$vLqR!wZ8")
    assert result["label"] in ("strong", "very strong")


def test_check_strength_full():
    result = check_strength("Xk9#mP2$vLqR")
    assert "password" in result
    assert "length" in result
    assert "classes" in result
    assert "entropy" in result
    assert "label" in result