"""Detection of commonly used password patterns (case-insensitive)."""

import re
from datetime import date
from functools import lru_cache
from importlib import resources

from analyzer.models import Issue, PatternResult

MIN_RUN = 4
MIN_BASE = 4
# Shorter words ("pass", "love") turn up inside too many innocent ones.
MIN_EMBEDDED = 5

KEYBOARD_ROWS = (
    "1234567890",
    "!@#$%^&*()",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz",
    "2wsx",
    "3edc",
    "qazwsx",
)

_LEET = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g",
    "#": "h", "!": "i", "1": "i", "|": "i", "0": "o", "$": "s", "5": "s",
    "7": "t", "+": "t", "2": "z",
}
LEET_TABLES = (
    str.maketrans(_LEET),
    str.maketrans({**_LEET, "!": "l", "1": "l", "|": "l"}),
)

MESSAGES = {
    "common_password": "This is one of the most commonly used passwords.",
    "common_variant": "It is a common password with simple substitutions or a suffix.",
    "contains_common": "Contains a commonly used password inside it.",
    "sequence": "Contains a sequence of consecutive letters or digits.",
    "keyboard_run": "Contains a run of neighbouring keyboard keys.",
    "repeated_chars": "Contains the same character three or more times in a row.",
    "repeated_block": "Contains a repeated block of characters.",
    "date": "Contains something that looks like a date.",
    "year": "Contains a year.",
}


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    path = resources.files("analyzer") / "data" / "common_passwords.txt"
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(line.strip().lower() for line in lines if line.strip())


def _lower(password: str) -> str:
    """Lowercase one character at a time so that positions do not shift."""
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in password)


def is_common(text: str) -> bool:
    return _lower(text) in common_passwords()


def is_common_variant(password: str) -> bool:
    """A common password disguised with leetspeak and/or a non-letter suffix."""
    text = _lower(password)
    if text in common_passwords():
        return False
    for cut in range(len(text), MIN_BASE - 1, -1):
        if any(c.isalpha() for c in text[cut:]):
            break
        base = text[:cut]
        candidates = [base, *(base.translate(table) for table in LEET_TABLES)]
        if any(c in common_passwords() for c in candidates):
            return True
    return False


def find_embedded_common(password: str) -> set[int]:
    """Common passwords buried in a longer one, including leetspeak forms."""
    text = _lower(password)
    words = [
        word
        for word in common_passwords()
        # Digit-only entries are left to the sequence and repeat checks.
        if len(word) >= MIN_EMBEDDED and any(c.isalpha() for c in word)
    ]
    found: set[int] = set()
    for candidate in (text, *(text.translate(table) for table in LEET_TABLES)):
        for word in words:
            start = candidate.find(word)
            while start != -1:
                # The whole word counts as a single character of real length.
                found.update(range(start + 1, start + len(word)))
                start = candidate.find(word, start + 1)
    return found


def _is_step(a: str, b: str, step: int) -> bool:
    both_letters = "a" <= a <= "z" and "a" <= b <= "z"
    both_digits = "0" <= a <= "9" and "0" <= b <= "9"
    return (both_letters or both_digits) and ord(b) - ord(a) == step


def _is_sequence(text: str) -> bool:
    return any(
        all(_is_step(a, b, step) for a, b in zip(text, text[1:]))
        for step in (1, -1)
    )


def find_sequences(password: str) -> set[int]:
    text = _lower(password)
    found: set[int] = set()
    for i in range(len(text) - MIN_RUN + 1):
        if _is_sequence(text[i : i + MIN_RUN]):
            found.update(range(i + 1, i + MIN_RUN))
    return found


def find_keyboard_runs(password: str) -> set[int]:
    text = _lower(password)
    rows = KEYBOARD_ROWS + tuple(row[::-1] for row in KEYBOARD_ROWS)
    found: set[int] = set()
    for i in range(len(text) - MIN_RUN + 1):
        window = text[i : i + MIN_RUN]
        # Runs like 1234 are reported as sequences, not twice.
        if not _is_sequence(window) and any(window in row for row in rows):
            found.update(range(i + 1, i + MIN_RUN))
    return found


def find_repeated_chars(password: str) -> set[int]:
    matches = re.finditer(r"(.)\1{2,}", _lower(password), re.DOTALL)
    return {i for m in matches for i in range(m.start() + 1, m.end())}


def find_repeated_blocks(password: str) -> set[int]:
    """Blocks of 3+ characters seen twice, or 2 characters seen three times."""
    text = _lower(password)
    found: set[int] = set()
    for regex in (r"(.{3,}?)\1+", r"(.{2})\1{2,}"):
        for match in re.finditer(regex, text, re.DOTALL):
            block = match.group(1)
            if len(set(block)) > 1:  # "aaaaaa" is a repeated character.
                found.update(range(match.start() + len(block), match.end()))
    return found


def _valid_date(year: str, month: str, day: str) -> bool:
    full_year = int(year) if len(year) == 4 else 2000 + int(year)
    if not 1900 <= full_year <= 2099:
        return False
    try:
        date(full_year, int(month), int(day))
    except ValueError:
        return False
    return True


def _day_month_year(a: str, b: str, year: str) -> bool:
    """Accept both day-month and month-day order."""
    return _valid_date(year, b, a) or _valid_date(year, a, b)


def has_date(password: str) -> bool:
    separated = r"(?<![0-9])([0-9]{1,4})([-/. ])([0-9]{1,2})\2([0-9]{1,4})(?![0-9])"
    for a, _, b, c in re.findall(separated, password):
        if len(a) == 4 and len(c) <= 2 and _valid_date(a, b, c):
            return True
        if len(a) <= 2 and len(c) in (2, 4) and _day_month_year(a, b, c):
            return True

    for run in re.findall(r"[0-9]+", password):
        if len(run) not in (6, 8):
            continue
        y = len(run) - 4  # Year width: 2 for six digits, 4 for eight.
        if _valid_date(run[:y], run[y : y + 2], run[y + 2 :]):
            return True
        if _day_month_year(run[:2], run[2:4], run[4:]):
            return True
    return False


def has_year(password: str) -> bool:
    return re.search(r"(?:19|20)[0-9]{2}", password) is not None


def find_patterns(password: str) -> PatternResult:
    codes: list[str] = []
    predictable: set[int] = set()

    if is_common(password):
        codes.append("common_password")
    elif is_common_variant(password):
        codes.append("common_variant")
    else:
        positions = find_embedded_common(password)
        if positions:
            codes.append("contains_common")
            predictable |= positions

    for code, finder in (
        ("sequence", find_sequences),
        ("keyboard_run", find_keyboard_runs),
        ("repeated_chars", find_repeated_chars),
        ("repeated_block", find_repeated_blocks),
    ):
        positions = finder(password)
        if positions:
            codes.append(code)
            predictable |= positions

    if has_date(password):
        codes.append("date")
    elif has_year(password):
        codes.append("year")

    issues = [Issue(code, MESSAGES[code]) for code in codes]
    return PatternResult(issues, frozenset(predictable))
