import pytest

from analyzer.checks import character_set, length_band


@pytest.mark.parametrize(
    "length, band",
    [(0, "<8"), (7, "<8"), (8, "8-11"), (11, "8-11"), (12, "12-15"),
     (15, "12-15"), (16, "16+"), (100, "16+")],
)
def test_length_band_boundaries(length, band):
    assert length_band("x" * length) == band


@pytest.mark.parametrize(
    "password, field",
    [("a", "lowercase"), ("A", "uppercase"), ("7", "digits"),
     ("!", "symbols"), (" ", "spaces")],
)
def test_each_character_type(password, field):
    chars = character_set(password)
    assert [name for name, present in vars(chars).items() if present] == [field]


def test_empty_has_no_character_types():
    assert not any(vars(character_set("")).values())


def test_unicode():
    chars = character_set("Éß٣€🔒\u3000")
    assert all(vars(chars).values())


def test_uncased_letters_are_not_symbols():
    assert not any(vars(character_set("密码安全")).values())


def test_unicode_length_counts_characters():
    assert length_band("🔒" * 8) == "8-11"
