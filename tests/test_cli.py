import getpass
import json
import warnings

import pytest

from analyzer import cli

SECRETS = [
    "Zebra!Quilt-Mango7Vortex",
    "qwerty-Marmot-aaa-1987",
    "P@ssw0rd123",
    "correct-horse-battery-staple",
    "Ünï 🔒 çødé",
]


def feed(monkeypatch, value):
    def fake(prompt=""):
        if isinstance(value, BaseException):
            raise value
        return value

    monkeypatch.setattr(cli.getpass, "getpass", fake)


@pytest.mark.parametrize("secret", SECRETS)
@pytest.mark.parametrize("argv", [[], ["--json"]])
def test_password_never_appears_in_output(monkeypatch, capsys, caplog, secret, argv):
    feed(monkeypatch, secret)
    assert cli.main(argv) == 0
    out, err = capsys.readouterr()
    assert secret not in out + err + caplog.text
    assert json.dumps(secret)[1:-1] not in out


def test_text_report(monkeypatch, capsys):
    feed(monkeypatch, "password")
    cli.main([])
    out = capsys.readouterr().out
    for expected in ("Score:", "Very Weak", "Strength: [", "Issues found:", "Suggestions:"):
        assert expected in out


def test_json_output(monkeypatch, capsys):
    feed(monkeypatch, "qwerty12345")
    cli.main(["--json"])
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {
        "score", "rating", "length_band", "characters", "issues", "suggestions"
    }


@pytest.mark.parametrize("value", ["", EOFError()])
def test_empty_input(monkeypatch, capsys, value):
    feed(monkeypatch, value)
    assert cli.main([]) == cli.EXIT_ERROR
    assert "no password entered" in capsys.readouterr().err


def test_ctrl_c(monkeypatch, capsys):
    feed(monkeypatch, KeyboardInterrupt())
    assert cli.main([]) == cli.EXIT_INTERRUPTED
    out, err = capsys.readouterr()
    assert "Cancelled." in err and "Traceback" not in out + err


def test_undecodable_input_is_not_echoed(monkeypatch, capsys):
    feed(monkeypatch, UnicodeDecodeError("utf-8", b"s3cr\xff", 4, 5, "bad"))
    assert cli.main([]) == cli.EXIT_ERROR
    assert "s3cr" not in capsys.readouterr().err


def test_refuses_visible_input(monkeypatch, capsys):
    def fake(prompt=""):
        warnings.warn("echo on", getpass.GetPassWarning)
        pytest.fail("must not go on to read visible input")

    monkeypatch.setattr(cli.getpass, "getpass", fake)
    assert cli.main([]) == cli.EXIT_ERROR
    assert "cannot hide input" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [["hunter2secret"], ["--password", "hunter2secret"],
     ["--password=hunter2secret"], ["--generate", "hunter2secret"],
     ["--json=hunter2secret"]],
)
def test_password_arguments_are_rejected_without_echo(capsys, argv):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(argv)
    assert exit_info.value.code == cli.EXIT_USAGE
    out, err = capsys.readouterr()
    assert "hunter2secret" not in out + err


@pytest.mark.parametrize("argv, length", [(["--generate"], 16), (["--generate", "12"], 12),
                                          (["--generate", "40"], 40)])
def test_generate(capsys, argv, length):
    assert cli.main(argv) == 0
    assert len(capsys.readouterr().out.rstrip("\n")) == length


def test_generate_json(capsys):
    cli.main(["--generate", "--json"])
    assert len(json.loads(capsys.readouterr().out)["password"]) == 16


@pytest.mark.parametrize("length", ["11", "0", "-5", "5000"])
def test_generate_rejects_bad_length(length):
    with pytest.raises(SystemExit):
        cli.main(["--generate", length])


def test_generated_password_has_every_type():
    password = cli.generate_password(12)
    assert all(set(password) & set(alphabet) for alphabet in cli.ALPHABETS)


@pytest.mark.parametrize("score, filled", [(0, 0), (50, 10), (100, 20)])
def test_strength_bar(score, filled):
    assert cli.strength_bar(score) == f"[{'#' * filled}{'-' * (20 - filled)}]"
