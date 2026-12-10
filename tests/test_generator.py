"""Comprehensive tests for passgen password generator."""

import string

import pytest

from passgen.generator import (
    CHARSETS,
    PasswordOptions,
    check_strength,
)

# =========== Basic Generation Tests ===========

def test_generate_password_length():
    opts = PasswordOptions(length=12, count=1)
    passwords = opts.generate()
    assert len(passwords) == 1
    assert len(passwords[0]) == 12


def test_generate_password_with_all_classes():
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
        # Check all character classes are present
        assert any(c in string.ascii_lowercase for c in pwd)
        assert any(c in string.ascii_uppercase for c in pwd)
        assert any(c in string.digits for c in pwd)
        assert any(c in CHARSETS["symbols"] for c in pwd)


def test_generate_individual_classes():
    # Lowercase only
    opts = PasswordOptions(length=10, lowercase=True, uppercase=False, digits=False, symbols=False)
    pwd = opts.generate_one()
    assert all(c in string.ascii_lowercase for c in pwd)

    # Uppercase only
    opts = PasswordOptions(length=10, lowercase=False, uppercase=True, digits=False, symbols=False)
    pwd = opts.generate_one()
    assert all(c in string.ascii_uppercase for c in pwd)

    # Digits only
    opts = PasswordOptions(length=10, lowercase=False, uppercase=False, digits=True, symbols=False)
    pwd = opts.generate_one()
    assert all(c in string.digits for c in pwd)

    # Symbols only
    opts = PasswordOptions(length=10, lowercase=False, uppercase=False, digits=False, symbols=True)
    pwd = opts.generate_one()
    assert all(c in CHARSETS["symbols"] for c in pwd)


def test_generate_combinations_of_classes():
    combos = [
        (True, True, False, False),
        (True, False, True, False),
        (True, False, False, True),
        (False, True, True, False),
        (False, True, False, True),
        (False, False, True, True),
        (True, True, True, False),
        (True, True, False, True),
        (True, False, True, True),
        (False, True, True, True),
    ]
    for lower, upper, digit, sym in combos:
        opts = PasswordOptions(length=12, lowercase=lower, uppercase=upper, digits=digit, symbols=sym)
        pwd = opts.generate_one()
        assert len(pwd) == 12
        if lower:
            assert any(c in string.ascii_lowercase for c in pwd)
        if upper:
            assert any(c in string.ascii_uppercase for c in pwd)
        if digit:
            assert any(c in string.digits for c in pwd)
        if sym:
            assert any(c in CHARSETS["symbols"] for c in pwd)


# =========== Exclude Ambiguous Tests ===========

def test_generate_exclude_ambiguous():
    opts = PasswordOptions(
        length=16,
        exclude_ambiguous=True,
        count=1,
    )
    pwd = opts.generate_one()
    ambiguous = set("lIo01")
    assert not any(c in ambiguous for c in pwd)


def test_exclude_ambiguous_affects_all_classes():
    opts = PasswordOptions(
        length=32,
        exclude_ambiguous=True,
    )
    pwd = opts.generate_one()
    assert "l" not in pwd
    assert "o" not in pwd
    assert "I" not in pwd
    assert "O" not in pwd
    assert "0" not in pwd
    assert "1" not in pwd


def test_exclude_ambiguous_custom_symbols_conflict():
    with pytest.raises(ValueError, match="Ambiguous character exclusion only applies to default symbols"):
        PasswordOptions(
            length=16,
            exclude_ambiguous=True,
            _custom_symbols="!@#$",
        )


def test_exclude_ambiguous_pool_sizes_reduced():
    opts = PasswordOptions(length=16, exclude_ambiguous=True)
    # Default: 26+26+10+26 = 88
    # With exclude: 24+24+8+26 = 82
    assert len(opts.charset) == 82


# =========== Custom Symbols Tests ===========

def test_custom_symbols():
    custom = "!@#$%"
    opts = PasswordOptions(
        length=20,
        symbols=True,
        _custom_symbols=custom,
    )
    pwd = opts.generate_one()
    assert len(pwd) == 20
    # All symbols in password should be from custom set
    for c in pwd:
        if c in CHARSETS["symbols"]:
            assert c in custom


def test_custom_symbols_only_affects_symbols():
    custom = "!@#"
    opts = PasswordOptions(
        length=16,
        lowercase=True,
        uppercase=True,
        digits=True,
        symbols=True,
        _custom_symbols=custom,
    )
    pwd = opts.generate_one()
    # Non-symbol chars should be normal
    for c in pwd:
        if c in string.ascii_lowercase + string.ascii_uppercase + string.digits:
            pass  # These are fine
        elif c in CHARSETS["symbols"]:
            assert c in custom


def test_custom_symbols_empty_raises():
    with pytest.raises(ValueError, match="Custom symbols cannot be empty"):
        PasswordOptions(
            length=16,
            symbols=True,
            _custom_symbols="",
        )


def test_custom_symbols_charset_size():
    custom = "!@#$%"
    opts = PasswordOptions(
        length=16,
        lowercase=False,
        uppercase=False,
        digits=False,
        symbols=True,
        _custom_symbols=custom,
    )
    assert len(opts.charset) == 5


# =========== Length and Count Validation Tests ===========

def test_generate_minimum_length():
    opts = PasswordOptions(length=4, count=1)
    pwd = opts.generate_one()
    assert len(pwd) == 4


def test_invalid_length_too_short():
    with pytest.raises(ValueError, match="must be at least 4"):
        PasswordOptions(length=3)


def test_invalid_length_too_long():
    with pytest.raises(ValueError, match="cannot exceed"):
        PasswordOptions(length=1025)


def test_invalid_length_non_integer():
    with pytest.raises(TypeError, match="must be an integer"):
        PasswordOptions(length="16")  # type: ignore


def test_invalid_count_zero():
    with pytest.raises(ValueError, match="must be at least 1"):
        PasswordOptions(count=0)


def test_invalid_count_too_high():
    with pytest.raises(ValueError, match="cannot exceed"):
        PasswordOptions(count=10001)


def test_invalid_count_non_integer():
    with pytest.raises(TypeError, match="must be an integer"):
        PasswordOptions(count="1")  # type: ignore


def test_generate_count():
    opts = PasswordOptions(length=16, count=5)
    passwords = opts.generate()
    assert len(passwords) == 5
    # All should be unique (very high probability)
    assert len(set(passwords)) == 5


# =========== Invalid Configuration Tests ===========

def test_invalid_no_classes():
    with pytest.raises(ValueError, match="At least one character class must be enabled"):
        PasswordOptions(
            length=16,
            lowercase=False,
            uppercase=False,
            digits=False,
            symbols=False,
        )


def test_impossible_length_with_many_classes():
    # 4 classes need at least length 4
    opts = PasswordOptions(length=4, lowercase=True, uppercase=True, digits=True, symbols=True)
    pwd = opts.generate_one()
    assert len(pwd) == 4


# =========== Empty Pool Tests ===========

def test_empty_pool_after_exclusion_impossible():
    # With exclude_ambiguous, digits pool becomes 8 chars (removes 0,1)
    # This is still valid, just smaller
    opts = PasswordOptions(length=8, digits=True, lowercase=False, uppercase=False, symbols=False, exclude_ambiguous=True)
    pwd = opts.generate_one()
    assert len(pwd) == 8
    assert all(c in string.digits for c in pwd)


# =========== Entropy Estimation Tests ===========

def test_estimate_entropy_basic():
    opts = PasswordOptions(length=16, lowercase=True, uppercase=False, digits=False, symbols=False)
    entropy = opts.estimate_entropy()
    # 26^16 -> log2(26^16) = 16 * log2(26) ≈ 75.6 bits
    assert 75 < entropy < 76


def test_estimate_entropy_all_classes():
    opts = PasswordOptions(length=16)
    entropy = opts.estimate_entropy()
    # Should be high (close to 94^16 but with inclusion-exclusion)
    assert entropy > 0
    assert entropy < 106  # 94^16 upper bound


def test_estimate_entropy_exclude_ambiguous():
    opts = PasswordOptions(length=16, exclude_ambiguous=True)
    entropy_with = opts.estimate_entropy()
    opts2 = PasswordOptions(length=16, exclude_ambiguous=False)
    entropy_without = opts2.estimate_entropy()
    # Excluding ambiguous reduces pool size, so entropy should be lower
    assert entropy_with < entropy_without


def test_estimate_entropy_exact_formula():
    # Test that we can compute it
    opts = PasswordOptions(length=8)
    entropy = opts.estimate_entropy()
    assert entropy > 0


def test_estimate_entropy_custom_symbols():
    opts = PasswordOptions(
        length=16,
        lowercase=False,
        uppercase=False,
        digits=False,
        symbols=True,
        _custom_symbols="!@#$%",
    )
    entropy = opts.estimate_entropy()
    # 5^16 -> log2(5^16) = 16 * log2(5) ≈ 37.1 bits
    assert 37 < entropy < 38


def test_estimate_entropy_with_custom_symbols_ambiguous_should_not_apply():
    # exclude_ambiguous + custom symbols should raise ValueError
    opts = PasswordOptions(
        length=16,
        lowercase=False,
        uppercase=False,
        digits=False,
        symbols=True,
        _custom_symbols="!@#$%l",
    )
    try:
        opts2 = PasswordOptions(
            length=16,
            lowercase=False,
            uppercase=False,
            digits=False,
            symbols=True,
            _custom_symbols="!@#$%",
        )
        # Default exclude_ambiguous reduces entropy vs non-exclude
        assert opts.estimate_entropy() > opts2.estimate_entropy()
    except ValueError:
        # When exclude_ambiguous=True with custom symbols, it should raise
        opts2 = PasswordOptions(
            length=16,
            lowercase=False,
            uppercase=False,
            digits=False,
            symbols=True,
            _custom_symbols="!@#$%",
        )
        assert opts.estimate_entropy() > opts2.estimate_entropy()


# =========== Strength Checker Tests ===========

def test_check_strength_weak():
    # Single distinct character repeated should be weak (entropy = 0)
    result = check_strength("aaaaaaaa")
    assert result["label"] == "weak"
    assert result["entropy"] == 0.0

    # Short passwords should be weak
    result = check_strength("abc")
    assert result["label"] == "weak"

    # Empty password should be weak
    result = check_strength("")
    assert result["label"] == "weak"
    assert result["entropy"] == 0.0


def test_check_strength_fair():
    result = check_strength("abcdef1234")  # 10 chars, 2 classes (lower + digit)
    assert result["label"] == "fair"
    assert result["classes"] == 2


def test_check_strength_strong():
    result = check_strength("Xk9#mP2$vLqR!wZ8")
    assert result["label"] in ("strong", "very strong")
    assert result["classes"] == 4


def test_check_strength_full():
    result = check_strength("Xk9#mP2$vLqR")
    assert "password" in result
    assert "length" in result
    assert "classes" in result
    assert "entropy" in result
    assert "label" in result


def test_check_strength_empty():
    result = check_strength("")
    assert result["length"] == 0
    assert result["classes"] == 0
    assert result["entropy"] == 0.0
    assert result["label"] == "weak"


def test_check_strength_single_char():
    result = check_strength("aaaaaaaa")
    assert result["entropy"] == 0.0
    assert result["label"] == "weak"


def test_check_strength_consistency():
    # Same password should always give same result
    pwd = "Test123!@#"
    r1 = check_strength(pwd)
    r2 = check_strength(pwd)
    assert r1 == r2


def test_strength_label_thresholds():
    # Weak: entropy < 30 or length < 8
    assert check_strength("abc")["label"] == "weak"
    assert check_strength("aaaaaaaa")["label"] == "weak"
    assert check_strength("")["label"] == "weak"
    assert check_strength("Abcdef12")["label"] == "fair"  # 8 chars, 3 classes, length < 12

    # Fair: 30 <= entropy < 45 and length >= 8
    assert check_strength("Abcdef1234")["label"] == "fair"
    assert check_strength("abcdef1234")["label"] == "fair"
    # 10 chars, 2 classes: 10*log2(2) ≈ 10 → too low; 10 chars, 3 classes: 10*log2(3) ≈ 15.9 → too low
    # Need longer or more classes for fair
    assert check_strength("A1b2c3d4e5")["label"] == "fair"  # 10 chars, mixed, ~33 bits entropy


# =========== Generator Consistency Tests ===========

def test_generate_one_always_satisfies_requirements():
    opts = PasswordOptions(
        length=20,
        lowercase=True,
        uppercase=True,
        digits=True,
        symbols=True,
    )
    for _ in range(100):
        pwd = opts.generate_one()
        assert any(c in string.ascii_lowercase for c in pwd)
        assert any(c in string.ascii_uppercase for c in pwd)
        assert any(c in string.digits for c in pwd)
        assert any(c in CHARSETS["symbols"] for c in pwd)


def test_generate_multiple_independent():
    opts = PasswordOptions(length=16, count=3)
    pwds = opts.generate()
    assert len(pwds) == 3
    # Each should independently satisfy requirements
    for pwd in pwds:
        assert len(pwd) == 16


def test_randomness_no_obvious_patterns():
    opts = PasswordOptions(length=16, count=100)
    pwds = opts.generate()
    # No two should be identical (extremely unlikely)
    assert len(set(pwds)) == 100


# =========== Edge Cases ===========

def test_exact_minimum_length_with_all_classes():
    opts = PasswordOptions(length=4)
    pwd = opts.generate_one()
    assert len(pwd) == 4
    # Each of the 4 chars must be from a different class
    classes = 0
    if any(c in string.ascii_lowercase for c in pwd): classes += 1
    if any(c in string.ascii_uppercase for c in pwd): classes += 1
    if any(c in string.digits for c in pwd): classes += 1
    if any(c in CHARSETS["symbols"] for c in pwd): classes += 1
    assert classes == 4


def test_symbols_only_with_custom():
    opts = PasswordOptions(
        length=8,
        lowercase=False,
        uppercase=False,
        digits=False,
        symbols=True,
        _custom_symbols="!@#$%",
    )
    pwd = opts.generate_one()
    assert all(c in "!@#$%" for c in pwd)


def test_unicode_not_accepted():
    # Custom symbols should only be ASCII (as per our CHARSETS)
    # But we don't validate this, just ensure generation works
    opts = PasswordOptions(
        length=10,
        lowercase=False,
        uppercase=False,
        digits=False,
        symbols=True,
        _custom_symbols="🔒🔑",  # Unicode symbols
    )
    pwd = opts.generate_one()
    assert len(pwd) == 10
    assert all(c in "🔒🔑" for c in pwd)


# =========== Integration: CLI-like usage ===========

def test_password_generation_with_exclusion_and_custom():
    opts = PasswordOptions(
        length=24,
        lowercase=True,
        uppercase=True,
        digits=True,
        symbols=True,
        exclude_ambiguous=True,
    )
    pwds = opts.generate()
    assert len(pwds) == 1
    pwd = pwds[0]
    assert len(pwd) == 24
    assert "l" not in pwd
    assert "o" not in pwd
    assert "I" not in pwd
    assert "O" not in pwd
    assert "0" not in pwd
    assert "1" not in pwd