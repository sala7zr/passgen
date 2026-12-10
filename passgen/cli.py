"""Command-line interface for passgen with improved error handling and UX."""

import click

from .generator import PasswordOptions, check_strength


@click.command()
@click.option(
    "-l", "--length",
    type=int,
    default=16,
    help="Password length (default: 16)",
)
@click.option(
    "-n", "--count",
    type=int,
    default=1,
    help="Number of passwords to generate (default: 1)",
)
@click.option(
    "--no-lower", is_flag=True, help="Exclude lowercase letters"
)
@click.option(
    "--no-upper", is_flag=True, help="Exclude uppercase letters"
)
@click.option(
    "--no-digits", is_flag=True, help="Exclude digits"
)
@click.option(
    "--no-symbols", is_flag=True, help="Exclude symbols"
)
@click.option(
    "--exclude-ambiguous",
    is_flag=True,
    help="Exclude ambiguous characters (l, o, I, O, 0, 1) from default symbol sets",
)
@click.option(
    "--custom-symbols",
    type=str,
    default=None,
    help="Use custom symbol set instead of default (overrides --no-symbols behavior)",
)
@click.option(
    "--strength", is_flag=True, help="Show strength analysis after each password"
)
@click.option(
    "--copy", "-c",
    is_flag=True,
    help="Copy the first generated password to clipboard",
)
def main(
    length: int,
    count: int,
    no_lower: bool,
    no_upper: bool,
    no_digits: bool,
    no_symbols: bool,
    exclude_ambiguous: bool,
    custom_symbols: str | None,
    strength: bool,
    copy: bool,
) -> None:
    """Generate secure random passwords with configurable character classes."""
    try:
        opts = PasswordOptions(
            length=length,
            lowercase=not no_lower,
            uppercase=not no_upper,
            digits=not no_digits,
            symbols=not no_symbols,
            exclude_ambiguous=exclude_ambiguous,
            count=count,
            _custom_symbols=custom_symbols,
        )
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)

    passwords = opts.generate()

    if not passwords:
        click.echo("No passwords generated.", err=True)
        raise click.Exit(code=1)

    for pwd in passwords:
        click.echo(pwd)
        if strength:
            report = check_strength(pwd)
            click.echo(
                f"  Length: {report['length']} | "
                f"Classes: {report['classes']} | "
                f"Entropy: {report['entropy']} bits | "
                f"Strength: {report['label']}"
            )

    if copy:
        try:
            import pyperclip  # optional dependency

            pyperclip.copy(passwords[0])
            click.echo("\n[Copied to clipboard]", err=True)
        except ImportError:
            click.echo(
                "\n[Clipboard support not installed: pip install pyperclip]",
                err=True,
            )
        except Exception:  # noqa: BLE001
            # Clipboard might be unavailable on some systems
            click.echo("\n[Clipboard unavailable]", err=True)


if __name__ == "__main__":
    main()