"""Turn check and pattern results into a 0-100 score."""

from analyzer.checks import character_set, length_band
from analyzer.models import Analysis, CharacterSet, Issue
from analyzer.patterns import find_patterns
from analyzer.suggestions import suggest

# Length: the largest share of the score.
POINTS_PER_CHAR = 4
MAX_LENGTH_POINTS = 70

# Character variety (30 points in total).
LOWERCASE_POINTS = 7
UPPERCASE_POINTS = 7
DIGIT_POINTS = 7
SYMBOL_POINTS = 7
SPACE_POINTS = 2

PENALTIES = {
    "common_password": 60,
    "common_variant": 50,
    "contains_common": 15,
    "sequence": 15,
    "keyboard_run": 15,
    "repeated_chars": 15,
    "repeated_block": 15,
    "date": 15,
    "year": 10,
}

COMMON_PASSWORD_CAP = 5
SHORT_PASSWORD_CAP = 25
SHORT_PASSWORD_LENGTH = 8
MAX_SCORE = 100

# (minimum score, rating), highest first.
RATINGS = (
    (80, "Very Strong"),
    (60, "Strong"),
    (40, "Fair"),
    (20, "Weak"),
    (0, "Very Weak"),
)


def rating_for(score: int) -> str:
    return next(name for minimum, name in RATINGS if score >= minimum)


def variety_points(chars: CharacterSet) -> int:
    return (
        chars.lowercase * LOWERCASE_POINTS
        + chars.uppercase * UPPERCASE_POINTS
        + chars.digits * DIGIT_POINTS
        + chars.symbols * SYMBOL_POINTS
        + chars.spaces * SPACE_POINTS
    )


def calculate_score(
    length: int,
    chars: CharacterSet,
    issues: list[Issue],
    predictable_count: int = 0,
) -> int:
    """Characters that are part of a pattern earn no length points."""
    effective_length = max(length - predictable_count, 0)
    score = min(effective_length * POINTS_PER_CHAR, MAX_LENGTH_POINTS)
    score += variety_points(chars)
    score -= sum(PENALTIES[issue.code] for issue in issues)
    score = max(0, min(score, MAX_SCORE))

    if any(issue.code == "common_password" for issue in issues):
        score = min(score, COMMON_PASSWORD_CAP)
    if length < SHORT_PASSWORD_LENGTH:
        score = min(score, SHORT_PASSWORD_CAP)
    return score


def analyze(password: str) -> Analysis:
    chars = character_set(password)
    patterns = find_patterns(password)
    score = calculate_score(
        len(password), chars, patterns.issues, len(patterns.predictable)
    )
    rating = rating_for(score)
    return Analysis(
        score=score,
        rating=rating,
        length_band=length_band(password),
        characters=chars,
        issues=patterns.issues,
        suggestions=suggest(len(password), chars, patterns.issues, rating),
    )
