"""Core password generation logic."""

import secrets
import string
from dataclasses import dataclass


CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!@#$%^&*()-_=+[]{};:,.<>?/",
}


@dataclass
class PasswordOptions:
    length: int = 16
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    exclude_ambiguous: bool = False
    count: int = 1
    _custom_symbols: str | None = None

    def __post_init__(self) -> None:
        if self.length < 4:
            raise ValueError("Password length must be at least 4.")
        if self.count < 1:
            raise ValueError("Count must be at least 1.")
        if not any([self.lowercase, self.uppercase, self.digits, self.symbols]):
            raise ValueError("At least one character class must be enabled.")
        if self.exclude_ambiguous and self._custom_symbols is None:
            pass

    @property
    def charset(self) -> str:
        parts = []
        if self.lowercase:
            chars = CHARSETS["lower"]
            if self.exclude_ambiguous:
                chars = chars.replace("l", "").replace("o", "")
            parts.append(chars)
        if self.uppercase:
            chars = CHARSETS["upper"]
            if self.exclude_ambiguous:
                chars = chars.replace("I", "").replace("O", "")
            parts.append(chars)
        if self.digits:
            chars = CHARSETS["digits"]
            if self.exclude_ambiguous:
                chars = chars.replace("0", "").replace("1", "")
            parts.append(chars)
        if self.symbols:
            parts.append(self._custom_symbols or CHARSETS["symbols"])
        return "".join(parts)

    def _required_pools(self) -> list[str]:
        pools = []
        if self.lowercase:
            chars = CHARSETS["lower"]
            if self.exclude_ambiguous:
                chars = chars.replace("l", "").replace("o", "")
            pools.append(chars)
        if self.uppercase:
            chars = CHARSETS["upper"]
            if self.exclude_ambiguous:
                chars = chars.replace("I", "").replace("O", "")
            pools.append(chars)
        if self.digits:
            chars = CHARSETS["digits"]
            if self.exclude_ambiguous:
                chars = chars.replace("0", "").replace("1", "")
            pools.append(chars)
        if self.symbols:
            pools.append(self._custom_symbols or CHARSETS["symbols"])
        return pools

    def generate_one(self) -> str:
        charset = self.charset
        required = self._required_pools()
        # Guarantee at least one char from each enabled pool
        password_chars = [secrets.choice(pool) for pool in required]
        remaining = self.length - len(password_chars)
        password_chars += [secrets.choice(charset) for _ in range(remaining)]
        secrets.SystemRandom().shuffle(password_chars)
        return "".join(password_chars)

    def generate(self) -> list[str]:
        return [self.generate_one() for _ in range(self.count)]


def check_strength(password: str) -> dict:
    """Evaluate password strength and return a report."""
    length = len(password)
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in CHARSETS["symbols"] for c in password)

    classes = sum([has_lower, has_upper, has_digit, has_symbol])
    entropy = length * (classes * 2.0 if classes else 0)

    if entropy < 40 or length < 8:
        label = "weak"
    elif entropy < 60 or length < 12:
        label = "fair"
    elif entropy < 80:
        label = "strong"
    else:
        label = "very strong"

    return {
        "password": password,
        "length": length,
        "classes": classes,
        "entropy": round(entropy, 1),
        "label": label,
    }