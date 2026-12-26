"""Command-line interface. The analyzed password is never echoed or printed."""

import argparse
import getpass
import json
import secrets
import string
import sys
import warnings
from dataclasses import asdict
from typing import NoReturn

from analyzer.models import Analysis
from analyzer.patterns import find_patterns
from analyzer.scorer import analyze

DEFAULT_LENGTH = 16
MIN_LENGTH = 12
MAX_LENGTH = 1024
BAR_WIDTH = 20
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
ALPHABETS = (
    string.ascii_lowercase,
    string.ascii_uppercase,
    string.digits,
    SYMBOLS,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130


class SafeParser(argparse.ArgumentParser):
    """argparse quotes bad arguments in its errors, which could leak a password."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(
            EXIT_USAGE,
            "error: invalid arguments. Passwords are never accepted on the "
            "command line; run without one to be prompted. --generate takes "
            f"a length from {MIN_LENGTH} to {MAX_LENGTH}.\n",
        )


def build_parser() -> SafeParser:
    parser = SafeParser(
        prog="python -m analyzer",
        description="Analyze password strength.",
        allow_abbrev=False,
    )
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument(
        "--generate",
        nargs="?",
        type=int,
        const=DEFAULT_LENGTH,
        metavar="LENGTH",
        help=f"create a password (default {DEFAULT_LENGTH}, minimum {MIN_LENGTH})",
    )
    return parser


def generate_password(length: int = DEFAULT_LENGTH) -> str:
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be from {MIN_LENGTH} to {MAX_LENGTH}")
    alphabet = "".join(ALPHABETS)
    while True:
        chars = [secrets.choice(a) for a in ALPHABETS]
        chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
        secrets.SystemRandom().shuffle(chars)
        password = "".join(chars)
        if not find_patterns(password).issues:  # Re-roll accidental patterns.
            return password


def strength_bar(score: int) -> str:
    filled = round(score * BAR_WIDTH / 100)
    return f"[{'#' * filled}{'-' * (BAR_WIDTH - filled)}]"


def format_report(result: Analysis) -> str:
    lines = [
        f"Score:    {result.score}/100",
        f"Rating:   {result.rating}",
        f"Strength: {strength_bar(result.score)}",
        f"Length:   {result.length_band} characters",
    ]
    if result.issues:
        lines += ["", "Issues found:"]
        lines += [f"  - {issue.message}" for issue in result.issues]
    if result.suggestions:
        lines += ["", "Suggestions:"]
        lines += [f"  {n}. {tip}" for n, tip in enumerate(result.suggestions, 1)]
    return "\n".join(lines)


def read_password() -> str:
    """Prompt with hidden input; refuse rather than fall back to visible input."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass("Password to analyze: ")


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return EXIT_ERROR


def _run(argv: list[str] | None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.generate is not None:
        if not MIN_LENGTH <= args.generate <= MAX_LENGTH:
            parser.error("length out of range")
        password = generate_password(args.generate)
        print(json.dumps({"password": password}) if args.json else password)
        return EXIT_OK

    try:
        password = read_password()
    except getpass.GetPassWarning:
        return _fail("cannot hide input here; run this in an interactive terminal.")
    except EOFError:
        return _fail("no password entered.")
    except UnicodeError:  # Its message would include the raw input bytes.
        return _fail("input is not valid text.")

    if not password:
        return _fail("no password entered.")

    result = analyze(password)
    print(json.dumps(asdict(result), indent=2) if args.json else format_report(result))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return EXIT_INTERRUPTED
