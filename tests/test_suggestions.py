from analyzer.scorer import analyze
from analyzer.suggestions import (
    ISSUE_TIPS,
    LONGER_TIP,
    MANAGER_TIP,
    PASSPHRASE_TIP,
    SHORT_TIP,
    UNIQUE_TIP,
)


def test_common_password_tip_comes_first():
    tips = analyze("password").suggestions
    assert tips[0] == ISSUE_TIPS["common_password"]
    assert tips[1] == SHORT_TIP


def test_recommends_passphrase_uniqueness_and_manager():
    tips = analyze("kite").suggestions
    assert {PASSPHRASE_TIP, UNIQUE_TIP, MANAGER_TIP} <= set(tips)


def test_tips_match_issues_found():
    tips = analyze("zebra-1987-quilt").suggestions
    assert ISSUE_TIPS["year"] in tips
    assert ISSUE_TIPS["keyboard_run"] not in tips


def test_missing_character_types_are_named():
    tips = analyze("vtqlmxrz").suggestions
    assert "Mix in uppercase letters, digits, symbols." in tips


def test_length_boundaries():
    # Lowercase only, so none of these is Very Strong (which drops general tips).
    base = "vtqlmxrzkwpbnhdg"
    assert SHORT_TIP in analyze(base[:11]).suggestions
    assert LONGER_TIP in analyze(base[:12]).suggestions
    assert LONGER_TIP in analyze(base[:15]).suggestions
    sixteen = analyze(base).suggestions
    assert SHORT_TIP not in sixteen and LONGER_TIP not in sixteen


def test_no_filler_when_very_strong():
    assert analyze("vT7#qLm2!xRz9$Kp").suggestions == []


def test_very_strong_still_reports_real_issues():
    result = analyze("vT7#qLm2!xRz9$Kp-zebra-1987")
    assert result.rating == "Very Strong"
    assert result.suggestions == [ISSUE_TIPS["year"]]
