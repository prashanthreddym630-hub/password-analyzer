"""Data types shared by the analyzer modules.

None of these hold the password or any part of it.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class CharacterSet:
    lowercase: bool
    uppercase: bool
    digits: bool
    symbols: bool
    spaces: bool


@dataclass(frozen=True)
class Issue:
    code: str
    message: str  # Always fixed text; never quotes the password.


@dataclass(frozen=True)
class PatternResult:
    issues: list[Issue]
    predictable: frozenset[int]  # Positions that add no real length.


@dataclass(frozen=True)
class Analysis:
    score: int
    rating: str
    length_band: str
    characters: CharacterSet
    issues: list[Issue]
    suggestions: list[str]
