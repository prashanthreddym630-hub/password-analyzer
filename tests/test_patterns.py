import pytest

from analyzer import patterns
from analyzer.patterns import find_patterns


def codes(password):
    return {issue.code for issue in find_patterns(password).issues}


def test_common_list_size():
    assert 190 <= len(patterns.common_passwords()) <= 220


@pytest.mark.parametrize("password", ["password", "PASSWORD", "LetMeIn", "123456"])
def test_exact_common(password):
    assert "common_password" in codes(password)
    assert "common_variant" not in codes(password)


@pytest.mark.parametrize(
    "password",
    ["p@ssw0rd", "P4$$W0RD", "password123", "P@ssw0rd123", "dragon!!",
     "1etmein", "monkey2024!"],
)
def test_common_variant(password):
    assert "common_variant" in codes(password)


@pytest.mark.parametrize("password", ["passwordless", "zebraquilt99", "my password"])
def test_not_a_common_variant(password):
    assert "common_variant" not in codes(password)


@pytest.mark.parametrize(
    "password",
    ["MyPassword2024!", "xx-dragon-yy", "Summer-Sunshine!", "zq-P@ssw0rd-zq",
     "vt1etmeinkq"],
)
def test_embedded_common_password(password):
    assert "contains_common" in codes(password)


@pytest.mark.parametrize(
    "password",
    ["password", "password123", "correct-horse-battery-staple", "zq-pass-zq",
     "vT7#qLm2!xRz"],
)
def test_no_embedded_report(password):
    assert "contains_common" not in codes(password)


@pytest.mark.parametrize("password", ["abcd", "xxDCBAxx", "1234", "x4321x", "MnOp"])
def test_sequences(password):
    assert "sequence" in codes(password)


@pytest.mark.parametrize("password", ["abc", "321", "aceg", "89:;"])
def test_not_sequences(password):
    assert "sequence" not in codes(password)


@pytest.mark.parametrize("password", ["qwerty", "ASDF", "fdsa", "mnbv", "!@#$", "7890"])
def test_keyboard_runs(password):
    assert "keyboard_run" in codes(password)


def test_short_keyboard_run_ignored():
    assert "keyboard_run" not in codes("qwe-asd")


def test_digit_sequence_is_not_counted_twice():
    assert "keyboard_run" not in codes("x1234x")


@pytest.mark.parametrize("password", ["aaa", "xxAaAxx", "!!!", "ééé"])
def test_repeated_chars(password):
    assert "repeated_chars" in codes(password)


def test_two_repeats_are_fine():
    assert "repeated_chars" not in codes("aabbcc")


@pytest.mark.parametrize("password", ["abcabc", "XyZxyz", "ababab", "k9#k9#"])
def test_repeated_blocks(password):
    assert "repeated_block" in codes(password)


@pytest.mark.parametrize("password", ["abab", "aaaaaa", "banana"])
def test_not_repeated_blocks(password):
    assert "repeated_block" not in codes(password)


@pytest.mark.parametrize("password", ["x1900x", "x1987x", "x2099x"])
def test_years(password):
    assert "year" in codes(password)


@pytest.mark.parametrize("password", ["x1899x", "x2100x"])
def test_outside_year_range(password):
    assert "year" not in codes(password)


@pytest.mark.parametrize(
    "password",
    ["14/02/1990", "02-14-1990", "1990-02-14", "14.02.90", "14021990",
     "02141990", "19900214", "140290"],
)
def test_dates(password):
    assert "date" in codes(password)
    assert "year" not in codes(password)


@pytest.mark.parametrize("password", ["99/99/9999", "31-02-2500", "995511"])
def test_invalid_dates(password):
    assert "date" not in codes(password)


def test_clean_and_empty_input():
    assert codes("vT7#qLm2!xRz") == set()
    assert codes("") == set()


def test_lowercasing_does_not_shift_positions():
    result = find_patterns("İİİabcd")
    assert max(result.predictable) < len("İİİabcd")


def test_messages_do_not_quote_the_password():
    password = "Qwerty-zzz-abcabc-14/02/1990"
    for issue in find_patterns(password).issues:
        for fragment in ("qwerty", "zzz", "abcabc", "1990"):
            assert fragment not in issue.message.lower()
