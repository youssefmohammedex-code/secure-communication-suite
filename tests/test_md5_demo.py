"""The MD5 against SHA-256 demo: the collision is real and SHA-256 catches it."""

from Crypto.Hash import MD5

from modules.hashing_module import sha256
from scripts import md5_vs_sha256_demo as demo


def test_collision_pair_is_a_real_md5_collision():
    assert demo.COLLISION_A != demo.COLLISION_B
    assert len(demo.COLLISION_A) == len(demo.COLLISION_B) == 128
    assert MD5.new(demo.COLLISION_A).digest() == MD5.new(demo.COLLISION_B).digest()


def test_sha256_tells_the_collision_pair_apart():
    assert sha256(demo.COLLISION_A) != sha256(demo.COLLISION_B)


def test_collision_survives_a_shared_suffix():
    suffix = b"same readable content"
    assert demo.md5(demo.COLLISION_A + suffix) == demo.md5(demo.COLLISION_B + suffix)


def test_demo_runs_with_expected_outcomes(capsys, monkeypatch):
    # Keep the speed section small so the test stays quick.
    original_speed = demo.demo_speed
    monkeypatch.setattr(demo, "demo_speed",
                        lambda: original_speed(size=64 * 1024, repeats=1))
    assert demo.main() == 0
    output = capsys.readouterr().out
    assert "FAIL" not in output
    assert "SHA-256 rejected it" in output


def test_speed_section_prints_both_rates(capsys):
    demo.demo_speed(size=64 * 1024, repeats=1)
    output = capsys.readouterr().out
    assert "MD5" in output
    assert "SHA-256" in output
    assert "faster on this machine" in output


def test_unexpected_outcome_is_reported(capsys):
    demo._failures.clear()
    demo._report("forced mismatch", actual=True, expected=False)
    assert demo._failures == ["forced mismatch"]
    assert "FAIL" in capsys.readouterr().out
    demo._failures.clear()
