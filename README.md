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
  `0`, `1`) from default character sets.
- **Custom symbol sets**: Supply your own symbol characters instead of the default.
- **Entropy & strength analysis**: Reports password length, active character classes,
  entropy (in bits), and a strength rating (`weak`, `fair`, `strong`, `very strong`).
- **Clipboard copy**: Copy generated passwords directly to clipboard (optional, via
  `pyperclip`).
- **CLI and Python API**: Use from the command line or import the `PasswordOptions`
  class in your own Python code.

### Installation

```bash
# Install from PyPI or from this repository
pip install passgen
```

Or, to install from source:

```bash
git clone https://github.com/sala7zr/passgen.git
cd passgen
pip install .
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

# Combine all options
passgen --length 32 --strength --copy
```

#### From Python

```python
from passgen.generator import PasswordOptions, check_strength

# Configure and generate
opts = PasswordOptions(length=20, lowercase=True, uppercase=True, digits=True, symbols=True)
passwords = opts.generate()

# Check strength of a password
report = check_strength("Xk9#mP2$vLqR!wZ8")
print(report)
# {'password': 'Xk9#mP2$vLqR!wZ8', 'length': 16, 'classes': 4, 'entropy': 64.0, 'label': 'very strong'}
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
| `--exclude-ambiguous` | — | Exclude ambiguous characters (`l`, `o`, `I`, `O`, `0`, `1`) from default symbol sets. |
| `--custom-symbols` | — | Use a custom symbol set instead of the default (e.g. `--custom-symbols "!@#$%"`). |
| `--strength` | — | Show entropy and strength analysis after each generated password. |
| `--copy` | `-c` | Copy the first generated password to the clipboard. |

### Security Design

- **Randomness**: Uses `secrets.SystemRandom` which draws from the operating's CSPRNG
  (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows). This is suitable for
  security-sensitive contexts such as password generation.
- **Character class guarantees**: At least one character from each enabled class is
  included before shuffling, ensuring all requested character types are present.
- **Entropy estimation**: The `estimate_entropy()` method uses inclusion-exclusion to
  count the exact number of valid passwords satisfying the class constraints, then
  returns `log2(valid_count)` bits of entropy. For example, a 16-character password
  with all four classes has ~77.8 bits of entropy (vs. the naive `16 * log2(94) ≈ 126.5`).
- **Ambiguous character exclusion**: When enabled, removes `l`, `o` from lowercase;
  `I`, `O` from uppercase; `0`, `1` from digits. This only applies to the default
  symbol set; custom symbols are used as-is.

### Entropy Estimation

The entropy reported by `--strength` and `check_strength()` is based on the number
of valid passwords that satisfy the configured character class constraints. It uses
the inclusion-exclusion principle:

```
valid = Σ_{S ⊆ pools} (-1)^{|S|} (total_size - Σ_{i∈S} pool_size_i)^length
entropy = log2(valid)
```

This gives the exact log2 of the number of possible passwords given the constraints,
which is more accurate than naive `length * log2(pool_size)` when classes are mixed.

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

- Custom symbols that contain ambiguous characters (when `--exclude-ambiguous` is used)
  are not automatically filtered; the option only applies to the default symbol sets.
- Clipboard functionality requires the optional `pyperclip` dependency.
- For truly high-security environments, consider using a dedicated password manager
  or hardware security module rather than CLI-generated passwords.