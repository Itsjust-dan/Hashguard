from hashguard.rules import apply_rule, parse_rule_line


def test_rule_mutations() -> None:
    r_leet = parse_rule_line("c sa@ se3 $!")
    assert r_leet is not None
    assert apply_rule("apple", r_leet) == "Appl3!"

    r_rev = parse_rule_line("r $2 $6")
    assert r_rev is not None
    assert apply_rule("pass", r_rev) == "ssap26"

    assert parse_rule_line("# comment line") is None
