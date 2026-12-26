"""Advice tied to the issues found, most important first.

The text is fixed and contains no example passwords.
"""

from analyzer.models import CharacterSet, Issue

# Order here is priority order.
ISSUE_TIPS = {
    "common_password": "Replace it completely: attackers try common passwords first.",
    "common_variant": "Do not build on a common password; swapped symbols and "
    "added digits are easy to guess.",
    "contains_common": "Remove the common password inside it; adding text "
    "around one does not hide it.",
    "keyboard_run": "Avoid patterns that follow the keyboard layout.",
    "sequence": "Remove alphabetical and numerical sequences.",
    "repeated_block": "Do not repeat the same block to make it longer.",
    "repeated_chars": "Avoid repeating one character several times in a row.",
    "date": "Remove dates, especially birthdays and anniversaries.",
    "year": "Remove years; they are among the first things guessed.",
}

SHORT_TIP = "Make it at least 12 characters long; 16 or more is better."
LONGER_TIP = "Make it 16 characters or longer."
PASSPHRASE_TIP = "Consider a passphrase of four or more random, unrelated words."
UNIQUE_TIP = "Use a different password for every account."
MANAGER_TIP = "Use a password manager to generate and remember passwords."


def suggest(
    length: int, chars: CharacterSet, issues: list[Issue], rating: str
) -> list[str]:
    found = {issue.code for issue in issues}
    tips = [tip for code, tip in ISSUE_TIPS.items() if code in found]

    if rating == "Very Strong":
        return tips

    if length < 12:
        tips.insert(_after_common(found), SHORT_TIP)
    elif length < 16:
        tips.append(LONGER_TIP)

    missing = [
        name
        for present, name in (
            (chars.lowercase, "lowercase letters"),
            (chars.uppercase, "uppercase letters"),
            (chars.digits, "digits"),
            (chars.symbols, "symbols"),
        )
        if not present
    ]
    if missing:
        tips.append(f"Mix in {', '.join(missing)}.")

    return [*tips, PASSPHRASE_TIP, UNIQUE_TIP, MANAGER_TIP]


def _after_common(found: set[str]) -> int:
    """Length advice ranks just below the common-password warnings."""
    return 1 if found & {"common_password", "common_variant", "contains_common"} else 0
