# Password Security Analyzer

A command-line tool that scores password strength from 0 to 100, lists the weak
patterns it finds, and suggests how to fix them. It runs offline, uses only the
standard library, and never prints, logs or stores the password you analyze.

## Setup

Requires Python 3.10+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Usage

```bash
python -m analyzer                 # prompts with hidden input
python -m analyzer --json          # machine-readable output
python -m analyzer --generate      # new 16-character password
python -m analyzer --generate 24   # 12 to 1024 characters
```

Passwords cannot be passed as arguments, because they would be saved in shell
history. The tool also refuses to run if it cannot hide your input.

`--generate` does print the new password, so mind your scrollback and logs.

## Web interface

```bash
python -m analyzer.web             # then open http://127.0.0.1:8899
python -m analyzer.web --port 8080
```

The server listens on `127.0.0.1` only, logs no requests and stores nothing.
The password goes from your browser to this local process over plain HTTP and
goes no further. It is meant for your own computer: do not expose it to a
network or deploy it. Browser extensions can read what you type into any page.

## Sample output

```
Password to analyze:
Score:    0/100
Rating:   Very Weak
Strength: [--------------------]
Length:   8-11 characters

Issues found:
  - It is a common password with simple substitutions or a suffix.
  - Contains a sequence of consecutive letters or digits.
  - Contains a run of neighbouring keyboard keys.

Suggestions:
  1. Do not build on a common password; swapped symbols and added digits are easy to guess.
  2. Make it at least 12 characters long; 16 or more is better.
  ...
```

## How scoring works

| Part | Points |
|---|---|
| Length | 4 per character, up to 70 |
| Lowercase, uppercase, digits, symbols | 7 each |
| Spaces | 2 |
| Exact common password | -60 |
| Disguised common password | -50 |
| Common password inside a longer one (5+ characters, with a letter) | -15 |
| Sequence, keyboard run, repeated characters or block, date | -15 each |
| Year (when no date was found) | -10 |

Characters that only continue a pattern (the `bcd` in `abcd`, the second `xyz`
in `xyzxyz`) earn no length points, so padding does not help. An embedded
common password counts as a single character of length.

Caps: an exact common password scores at most 5, and anything under 8
characters at most 25.

Ratings: 0-19 Very Weak, 20-39 Weak, 40-59 Fair, 60-79 Strong,
80-100 Very Strong.

The weights are constants at the top of `analyzer/scorer.py`.

## Limitations

This is a heuristic, not a measure of real cracking time.

- The common list has only 200 entries, and it does not check breach databases.
- Common passwords under 5 characters are not looked for inside longer ones,
  and ordinary words containing a listed one (`stranger`, `ranger`) are
  penalized.
- Dictionary words and famous phrases are not recognised, so a well-known
  passphrase can score highly.
