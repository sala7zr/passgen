# passgen

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Tests: 44 passing](https://img.shields.io/badge/tests-44-passing-brightgreen.svg)](https://github.com/sala7zr/passgen)
[![CI](https://github.com/sala7zr/passgen/actions/workflows/python-ci.yml/badge.svg)](https://github.com/sala7zr/passgen/actions)

## Secure Password Generator CLI

**passgen** is a cryptographically secure command-line password generator written in Python.
It generates random passwords using Python's `secrets` module, guaranteeing at least one
character from every enabled character class before shuffling for unpredictability.

### Features

- **Cryptographically secure**: Uses Python's `secrets.SystemRandom` — suitable for
  generating passwords, tokens, and other security-sensitive values.
- **Configurable character classes**: Toggle lowercase, uppercase, digits, and symbols.
- **Exclude ambiguous characters**: Remove easily-confused characters (`l`, `o`, `I`, `O`,
  `0`, `1`) from default character sets. **Note**: This only applies to default character
  sets, not custom symbol sets.
- **Custom symbol sets**: Supply your own symbol characters instead of the default.
  **Note**: Custom symbols are used as-is, even when `--exclude-ambiguous` is used.
- **Entropy & strength analysis**: Reports password length, active character classes,
  estimated entropy (in bits), and a strength rating (`weak`, `fair`, `strong`, `very strong`).
- **Clipboard copy**: Copy generated passwords directly to clipboard (optional, via
  `pyperclip`).
- **CLI and Python API**: Use from the command line or import the `PasswordOptions`
  class in your own Python code.

### Installation

```bash
# Install from source (not currently published on PyPI)
git clone https://github.com/sala7zr/passgen.git
cd passgen
pip install .
```

Or, for development:

```bash
pip install -e ".[dev]"
```

### Usage

#### From the command line

```bash
# Generate a 20-character password with all character classes
passgen --length 20

# Generate 3 passwords with digits and symbols only
passgen --length 16 --count 3 --no-lower --no-upper

# Generate a password excluding ambiguous characters
passgen --length 20 --exclude-ambiguous

# Show strength analysis
passgen --length 24 --strength

# Copy first password to clipboard
passgen --length 16 --copy

# Use custom symbols
passgen --length 16 --custom-symbols "!@#$%"

# Combine all options
passgen --length 32 --strength --copy
```

#### From Python

```python
from passgen.generator import PasswordOptions, check_strength

# Configure and generate
opts = PasswordOptions(length=20, lowercase=True, uppercase=True, digits=True, symbols=True)
passwords = opts.generate()

# Check strength of a password (heuristic assessment)
report = check_strength("Xk9#mP2$vLqR!wZ8")
print(report)
# {'password': 'Xk9#mP2$vLqR!wZ8', 'length': 16, 'classes': 4, 'entropy': 47.6, 'label': 'strong'}
```

### CLI Options

| Option | Short | Description |
|--------|-------|-------------|
| `--length` | `-l` | Password length (default: `16`). Minimum: 4. |
| `--count` | `-n` | Number of passwords to generate (default: `1`). Max: 10,000. |
| `--no-lower` | — | Exclude lowercase letters from the password. |
| `--no-upper` | — | Exclude uppercase letters from the password. |
| `--no-digits` | — | Exclude digits from the password. |
| `--no-symbols` | — | Exclude symbols from the password. |
| `--exclude-ambiguous` | — | Exclude ambiguous characters (`l`, `o`, `I`, `O`, `0`, `1`) from default symbol sets. **Only applies to default sets, not custom symbols.** |
| `--custom-symbols` | — | Use a custom symbol set instead of the default (e.g. `--custom-symbols "!@#$%"`). Custom symbols are used as-is. |
| `--strength` | — | Show entropy and strength analysis after each generated password. |
| `--copy` | `-c` | Copy the first generated password to the clipboard. |

### Security Design

- **Randomness**: Uses `secrets.SystemRandom` which draws from the operating's CSPRNG
  (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows). This is suitable for
  security-sensitive contexts such as password generation.
- **Character class guarantees**: At least one character from each enabled class is
  included before shuffling, ensuring all requested character types are present.
- **Entropy estimation**: The `estimate_entropy()` method provides an **upper-bound
  heuristic** based on the total pool size and generation constraints. It is NOT
  exact entropy due to overlapping pools and the guarantee constraints. For more
  accurate estimates, use Monte Carlo sampling or explicit enumeration.
- **Strength assessment**: `check_strength()` uses a heuristic based on character
  classes and length. It is NOT a precise entropy calculation — it provides a
  rough strength rating for user guidance.
- **Ambiguous character exclusion**: When enabled, removes `l`, `o` from lowercase;
  `I`, `O` from uppercase; `0`, `1` from digits. This only applies to the default
  symbol set; custom symbols are used as-is.

### Entropy Estimation

The entropy reported by `--strength` and `estimate_entropy()` is an **upper-bound
heuristic**, not exact entropy. The generator guarantees at least one character
from each enabled pool, which constrains the output space. The exact entropy would
require counting all valid passwords via inclusion-exclusion, but overlapping pools
(e.g., custom symbols overlapping with default symbols, or characters shared across
classes) make this computationally expensive and potentially misleading.

The estimate uses:
```
guaranteed_entropy = Σ log2(pool_size_i)  (one char from each pool)
remaining_entropy = (length - k) * log2(full_charset_size)
total = min(guaranteed_entropy + remaining_entropy, length * log2(full_charset_size))
```

This provides a reasonable upper bound that accounts for the full alphabet size and
generation constraints.

### Development

```bash
# Install in development mode
pip install -e ".[dev]"

# Run tests
python -m pytest

# Run linting
python -m ruff check passgen tests

# Test a quick manual invocation
python -m passgen.cli --length 12 --strength
```

### License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

### Limitations

- **Custom symbols and ambiguous exclusion**: Custom symbols are not filtered when
  `--exclude-ambiguous` is used. The exclusion only applies to default character
  sets.
- **Entropy estimation**: The entropy values are upper-bound heuristics, not exact
  entropy calculations. Exact entropy would require enumeration of all valid
  passwords, which is computationally expensive.
- **Strength assessment**: `check_strength()` uses a heuristic based on character
  classes and length, not precise entropy. It provides guidance, not exact security.
- **Clipboard functionality**: Requires the optional `pyperclip` dependency.
- **Not published on PyPI**: Install from source or use `pip install -e .`.
- For truly high-security environments, consider using a dedicated password manager
  or hardware security module rather than CLI-generated passwords.
