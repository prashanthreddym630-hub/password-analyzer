import pytest

from analyzer.checks import character_set
from analyzer.cli import generate_password
from analyzer.scorer import analyze, calculate_score, rating_for

STRONG = {"Strong", "Very Strong"}
WEAK = {"Very Weak", "Weak"}


@pytest.mark.parametrize(
    "score, rating",
    [(0, "Very Weak"), (19, "Very Weak"), (20, "Weak"), (39, "Weak"),
     (40, "Fair"), (59, "Fair"), (60, "Strong"), (79, "Strong"),
     (80, "Very Strong"), (100, "Very Strong")],
)
def test_rating_boundaries(score, rating):
    assert rating_for(score) == rating


def test_password_is_very_weak():
    result = analyze("password")
    assert result.rating == "Very Weak"
    assert result.score <= 5


@pytest.mark.parametrize("password", ["P@ssw0rd123", "qwerty12345"])
def test_disguised_common_passwords_are_weak(password):
    assert analyze(password).rating in WEAK


@pytest.mark.parametrize(
    "password", ["correct-horse-battery-staple", "correcthorsebatterystaple"]
)
def test_long_passphrase_is_strong(password):
    assert analyze(password).rating in STRONG


def test_generated_password_is_strong():
    for _ in range(200):
        assert analyze(generate_password(16)).rating in STRONG


@pytest.mark.parametrize("password", ["MyPassword2024!", "Summer-Sunshine!"])
def test_embedded_common_passwords_are_weak(password):
    assert analyze(password).rating in WEAK


def test_one_common_word_does_not_sink_a_long_passphrase():
    assert analyze("velvet-anchor-monkey-thistle-quartz").rating in STRONG


def test_under_8_is_capped():
    assert analyze("vT7#qL!").score <= 25
    assert analyze("vT7#qL!2").score > 25


@pytest.mark.parametrize("shorter, longer", [(7, 8), (11, 12), (15, 16)])
def test_longer_scores_higher_at_boundaries(shorter, longer):
    base = "vT7#qLm2!xRz9$Kp"
    assert analyze(base[:shorter]).score < analyze(base[:longer]).score


def test_length_contributes_more_than_variety():
    chars = character_set("aA1! ")
    assert calculate_score(30, character_set("a"), []) > calculate_score(5, chars, [])
    assert calculate_score(16, character_set(""), []) > calculate_score(
        0, chars, []
    )


@pytest.mark.parametrize(
    "password", ["a" * 30, "abc" * 10, "abcdefghijklmnopqrstuvwxyz"]
)
def test_padding_with_patterns_does_not_help(password):
    assert analyze(password).rating in WEAK


def test_score_stays_in_range():
    assert analyze("aA1! " * 100).score <= 100
    assert analyze("1111").score >= 0


def test_empty_input():
    result = analyze("")
    assert (result.score, result.rating, result.length_band) == (0, "Very Weak", "<8")


def test_unicode_password():
    assert analyze("Žluťoučký-kůň-úpěl-ďábelské").rating in STRONG
