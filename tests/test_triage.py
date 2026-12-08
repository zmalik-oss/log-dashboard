"""The two demo logs are synthetic, so every attack step in them is known."""
from pathlib import Path

import pytest

from triage import analyze

SAMPLES = Path(__file__).parents[1] / "samples"


def incidents(name):
    return analyze(name, (SAMPLES / name).read_bytes())


def test_linux_attack_chain_is_ranked_first():
    _, inc, info = incidents("demo_auth.log")
    assert info["format"] == "syslog"
    assert inc.iloc[0]["category"] == "auth success"  # the login right after the brute force
    top = set(inc[inc["tier"].isin(["High", "Medium"])]["category"])
    assert {"auth fail", "auth success", "execution", "account change", "persistence"} <= top


def test_windows_attack_chain_is_ranked_first():
    _, inc, _ = incidents("demo_windows_security.csv")
    assert "1102" in inc.iloc[0]["summary"]  # audit log cleared
    assert (inc["tier"] == "High").sum() == 5


def test_every_line_belongs_to_one_incident():
    lines, inc, _ = incidents("demo_auth.log")
    nums = [n for group in inc["line_numbers"] for n in group]
    assert sorted(nums) == sorted(lines["line_no"])


def test_tiers_follow_the_score():
    _, inc, _ = incidents("demo_auth.log")
    assert (inc.loc[inc["tier"] == "High", "score"] >= 70).all()
    assert (inc.loc[inc["tier"] == "Low", "score"] < 40).all()


def test_empty_file_is_rejected():
    with pytest.raises(ValueError):
        analyze("empty.log", b"")


def test_unknown_text_still_parses():
    lines, inc, _ = analyze("notes.txt", b"hello world\nsomething happened\nERROR disk failed\n")
    assert len(lines) == 3 and len(inc) >= 1
