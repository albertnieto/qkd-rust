import random

import pytest

import qkd_rust


@pytest.mark.parametrize("protocol", ["bb84", "decoy", "six-state", "bbm92"])
def test_simulated_session(protocol):
    result = qkd_rust.simulate(protocol)
    assert result["keys_match"] and result["authenticated"]
    assert len(result["key"]) >= 32


def test_two_sides_with_own_data(tmp_path):
    n = 120_000
    rng = random.Random(1)  # test data only
    bits = bytes(rng.getrandbits(1) for _ in range(n))
    a_bases = bytes(rng.random() < 0.3 for _ in range(n))
    b_bases = bytes(rng.random() < 0.3 for _ in range(n))
    measured = bytes(
        bits[i] if a_bases[i] == b_bases[i] else rng.getrandbits(1) for i in range(n)
    )
    a_pool, b_pool = tmp_path / "a.psk", tmp_path / "b.psk"
    qkd_rust.create_pool(a_pool, 1024)
    b_pool.write_bytes(a_pool.read_bytes())
    alice = qkd_rust.Alice("bb84", a_pool, bits, a_bases)
    bob = qkd_rust.Bob("bb84", b_pool, bytes([1]) * n, b_bases, measured)
    to_bob = alice.start()
    while to_bob:
        to_alice = [reply for frame in to_bob for reply in bob.handle(frame)]
        to_bob = [reply for frame in to_alice for reply in alice.handle(frame)]
    assert alice.outcome()["key"] == bob.outcome()["key"]


def test_errors():
    with pytest.raises(qkd_rust.QkdError):
        qkd_rust.simulate("bb84", noise=0.2)
    with pytest.raises(ValueError):
        qkd_rust.simulate("nope")
    with pytest.raises(ValueError):
        qkd_rust.Alice("bb84", None, b"\x00", b"\x00")
