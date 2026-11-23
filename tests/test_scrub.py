from vigil.scrub import PLACEHOLDER_PREFIX, build_expressions, placeholder


def test_placeholder_deterministic():
    a = placeholder("abc123", "aws-key")
    b = placeholder("abc123", "aws-key")
    assert a == b
    assert a.startswith(PLACEHOLDER_PREFIX)
    assert placeholder("abc123", "aws-key") != placeholder("abc124", "aws-key")


def test_build_expressions_literal_and_multiline():
    leaks = [
        {"Secret": "ghp_tokenvalue1234", "RuleID": "github-pat"},
        {"Secret": "-----BEGIN KEY-----\nabcd\nefgh\n-----END KEY-----", "RuleID": "private-key"},
        {"Secret": "x", "RuleID": "too-short"},  # below MIN_SECRET_LEN -> skipped
        {"Secret": "VIGIL_REDACTED_x_deadbeef00", "RuleID": "already"},  # placeholder -> skipped
    ]
    lines, real = build_expressions(leaks)
    assert real == 2
    assert any(line.startswith("regex:") for line in lines)  # multiline -> regex
    assert any("ghp_tokenvalue1234==>" in line for line in lines)  # literal


def test_longest_literal_first():
    leaks = [{"Secret": "abc", "RuleID": "r"}, {"Secret": "abcdefgh", "RuleID": "r"}]
    # 'abc' is below MIN_SECRET_LEN(4)? no, len 3 < 4 -> skipped. Use 4+.
    leaks = [{"Secret": "abcd", "RuleID": "r"}, {"Secret": "abcdefgh", "RuleID": "r"}]
    lines, real = build_expressions(leaks)
    assert real == 2
    idx_long = next(i for i, l in enumerate(lines) if l.startswith("abcdefgh"))
    idx_short = next(i for i, l in enumerate(lines) if l.startswith("abcd==>"))
    assert idx_long < idx_short
