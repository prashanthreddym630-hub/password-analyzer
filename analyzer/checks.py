"""Length and character-type checks."""

import unicodedata

from analyzer.models import CharacterSet


def length_band(password: str) -> str:
    length = len(password)
    if length < 8:
        return "<8"
    if length < 12:
        return "8-11"
    if length < 16:
        return "12-15"
    return "16+"


def character_set(password: str) -> CharacterSet:
    return CharacterSet(
        lowercase=any(c.islower() for c in password),
        uppercase=any(c.isupper() for c in password),
        digits=any(c.isdigit() for c in password),
        # Punctuation and symbol categories, which includes emoji.
        symbols=any(unicodedata.category(c)[0] in "PS" for c in password),
        spaces=any(c.isspace() for c in password),
    )
