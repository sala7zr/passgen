"""Core password generation logic with cryptographically secure randomness and entropy estimation."""

import math
import secrets
import string
from dataclasses import dataclass

CHARSETS = {
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "digits": string.digits,
    "symbols": "!@#$%^&*()-_=+[]{};:,.<>?/",
}

AMBIGUOUS_CHARS = {
    "lower": {"l", "o"},
    "upper": {"I", "O"},
    "digits": {"0", "1"},
}


def _filter_ambiguous(chars: str, ambiguous: set) -> str:
    """Remove ambiguous characters from a charset."""
    return "".join(c for c in chars if c not in ambiguous)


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

    MAX_LENGTH = 1024
    MAX_COUNT = 10000

    def __post_init__(self) -> None:
        if not isinstance(self.length, int):
            raise TypeError("Password length must be an integer.")
        if self.length < 4:
            raise ValueError("Password length must be at least 4.")
        if self.length > self.MAX_LENGTH:
            raise ValueError(f"Password length cannot exceed {self.MAX_LENGTH}.")
        if not isinstance(self.count, int):
            raise TypeError("Count must be an integer.")
        if self.count < 1:
            raise ValueError("Count must be at least 1.")
        if self.count > self.MAX_COUNT:
            raise ValueError(f"Count cannot exceed {self.MAX_COUNT}.")
        if not any([self.lowercase, self.uppercase, self.digits, self.symbols]):
            raise ValueError("At least one character class must be enabled.")
        if self._custom_symbols is not None and len(self._custom_symbols) == 0:
            raise ValueError("Custom symbols cannot be empty.")
        if self.exclude_ambiguous and self._custom_symbols is not None:
            raise ValueError("Ambiguous character exclusion only applies to default symbols.")

    @property
    def _symbols_charset(self) -> str:
        """Get the symbols charset (custom or default)."""
        return self._custom_symbols or CHARSETS["symbols"]

    def _build_charset(self, class_name: str) -> str:
        """Build a charset for a given class with ambiguous filtering."""
        base = CHARSETS[class_name]
        if self.exclude_ambiguous:
            base = _filter_ambiguous(base, AMBIGUOUS_CHARS.get(class_name, set()))
        return base

    @property
    def charset(self) -> str:
        """Full combined charset for password generation."""
        parts = []
        if self.lowercase:
            parts.append(self._build_charset("lower"))
        if self.uppercase:
            parts.append(self._build_charset("upper"))
        if self.digits:
            parts.append(self._build_charset("digits"))
        if self.symbols:
            parts.append(self._symbols_charset)
        return "".join(parts)

    def _required_pools(self) -> list[str]:
        """Get list of required character pools (one per enabled class)."""
        pools = []
        if self.lowercase:
            pools.append(self._build_charset("lower"))
        if self.uppercase:
            pools.append(self._build_charset("upper"))
        if self.digits:
            pools.append(self._build_charset("digits"))
        if self.symbols:
            pools.append(self._symbols_charset)
        return pools

    def generate_one(self) -> str:
        """Generate a single password satisfying all enabled character class requirements."""
        required_pools = self._required_pools()
        full_charset = self.charset

        if not required_pools:
            raise ValueError("No character pools available for generation")

        # Ensure at least one character from each required pool
        password_chars = [secrets.choice(pool) for pool in required_pools]
        remaining_length = self.length - len(password_chars)

        # Add remaining characters from full charset
        if remaining_length > 0:
            password_chars += [secrets.choice(full_charset) for _ in range(remaining_length)]

        # Shuffle using cryptographically secure random
        secrets.SystemRandom().shuffle(password_chars)
        return "".join(password_chars)

    def generate(self) -> list[str]:
        """Generate multiple passwords."""
        return [self.generate_one() for _ in range(self.count)]

    def get_pool_sizes(self) -> list[int]:
        """Return sizes of each enabled character pool."""
        sizes = []
        if self.lowercase:
            sizes.append(len(self._build_charset("lower")))
        if self.uppercase:
            sizes.append(len(self._build_charset("upper")))
        if self.digits:
            sizes.append(len(self._build_charset("digits")))
        if self.symbols:
            sizes.append(len(self._symbols_charset))
        return sizes

    def estimate_entropy(self) -> float:
        """
        Estimate entropy (in bits) for passwords generated by this configuration.

        This is an upper-bound heuristic, not exact entropy. The generator guarantees
        at least one character from each enabled pool, which constrains the output
        space. The exact entropy would require counting all valid passwords via
        inclusion-exclusion, but overlapping pools (e.g., custom symbols overlapping
        with default symbols, or characters shared across classes) make this
        computationally expensive and potentially misleading.

        This estimate uses the total pool size (full charset) raised to the power
        of remaining positions, multiplied by the product of pool sizes for the
        guaranteed positions. This provides a reasonable upper bound for the
        entropy of the generated password.

        Note: This is an ESTIMATE. Actual entropy depends on the specific pool
        overlap and the guarantee constraints. For a more accurate estimate,
        use Monte Carlo sampling or explicit enumeration for small pools.
        """
        pool_sizes = self.get_pool_sizes()
        if not pool_sizes:
            return 0.0

        full_size = len(self.charset)
        if full_size <= 1:
            return 0.0

        L = self.length
        k = len(pool_sizes)

        if L < k:
            # Impossible to satisfy all class requirements
            return 0.0

        # Upper-bound estimate: total charset size ^ length
        # This is an overestimate because the generator guarantees at least one
        # character from each pool, which reduces the total number of possible
        # passwords. However, it provides a reasonable upper bound that accounts
        # for the full alphabet size.
        #
        # For more accurate estimation, we use a conservative approach:
        # guaranteed_chars = k characters, one from each pool
        # remaining_chars = L - k characters from full charset
        # total_combinations = (product of pool_sizes) * (full_size ^ remaining)
        # entropy = log2(total_combinations)

        import math
        guaranteed_entropy = sum(math.log2(max(1, size)) for size in pool_sizes)
        remaining_entropy = (L - k) * math.log2(full_size) if L > k else 0.0
        total_entropy = guaranteed_entropy + remaining_entropy

        # Cap at log2(full_size^L) as absolute upper bound
        max_entropy = L * math.log2(full_size)
        return min(total_entropy, max_entropy)


def check_strength(password: str) -> dict:
    """
    Evaluate password strength and return a report.

    This is a HEURISTIC assessment, not a precise entropy calculation.
    It estimates the entropy of a password based on its length and the
    number of character classes present. The estimate assumes:
    - Each character in the password is chosen uniformly from a set
      equal to the number of distinct characters in the password.
    - This provides an upper bound on entropy.

    For actual generated passwords, use PasswordOptions.estimate_entropy()
    which accounts for the generation constraints and pool sizes.

    The strength labels are:
    - weak: entropy < 30 bits or length < 8
    - fair: 30 <= entropy < 45 bits and length >= 8
    - strong: 45 <= entropy < 60 bits
    - very strong: entropy >= 60 bits
    """
    length = len(password)
    if length == 0:
        return {
            "password": password,
            "length": 0,
            "classes": 0,
            "entropy": 0.0,
            "label": "weak",
        }

    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in CHARSETS["symbols"] for c in password)

    classes = sum([has_lower, has_upper, has_digit, has_symbol])

    # Heuristic entropy estimate based on character classes present
    # This is NOT exact entropy - it's a rough heuristic for strength assessment
    unique_chars = len(set(password))
    if unique_chars <= 1 or classes == 0:
        entropy = 0.0
    elif classes == 1:
        entropy = length * math.log2(26) if has_lower or has_upper else length * math.log2(10)
    elif classes == 2:
        entropy = length * math.log2(26 + 10)  # letter + digit approximation
    elif classes == 3:
        entropy = length * math.log2(26 + 26 + 10)  # lower + upper + digit
    else:  # classes == 4
        entropy = length * math.log2(26 + 26 + 10 + 26)  # all classes

    if entropy < 30 or length < 8:
        label = "weak"
    elif entropy < 45 or length < 12:
        label = "fair"
    elif entropy < 60:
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


def get_generator_entropy(options: PasswordOptions) -> float:
    """Get entropy estimate from a PasswordOptions instance."""
    return options.estimate_entropy()