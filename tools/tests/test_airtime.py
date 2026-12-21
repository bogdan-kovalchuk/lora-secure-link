from __future__ import annotations

import pytest

import airtime as at


def radiolib_symbols(sf: int, pl: int, cr_denominator: int, preamble: int, crc: bool, ldro: bool) -> float:
    """A port of PhysicalLayer::getNumSymbols from RadioLib 8.0.0 (explicit header, SF 7..12)."""
    sf_divisor = 4 * (sf - 2) if ldro else 4 * sf
    bit_count = max(8 * pl + (16 if crc else 0) - 4 * sf + 8 + 20, 0)
    pre_coded = (bit_count + sf_divisor - 1) // sf_divisor
    return ((preamble + 8) * 4 + 17 + pre_coded * cr_denominator * 4) / 4.0


@pytest.mark.parametrize("sf", range(7, 13))
@pytest.mark.parametrize("cr", range(1, 5))
def test_symbols_match_radiolib_port(sf: int, cr: int) -> None:
    s = at.Settings("x", sf=sf, bw_hz=125_000, cr=cr)
    for pl in range(0, 256):
        ours = s.preamble + 4.25 + at.payload_symbols(s, pl)
        assert ours == radiolib_symbols(sf, pl, cr + 4, s.preamble, True, s.low_data_rate)


def test_hand_computed_values() -> None:
    # SF7/125 kHz/4/5, 31-byte frame: T_sym = 1.024 ms; ceil((248 - 28 + 28 + 16) / 28) = 10;
    # 8 + 10 * 5 = 58 payload symbols; (8 + 4.25 + 58) * 1.024 = 71.936 ms.
    assert at.time_on_air_ms(at.FAST, 31) == pytest.approx(71.936)
    # SF12/125 kHz/4/5 with LDRO, 31 bytes: T_sym = 32.768 ms; ceil((248 - 48 + 28 + 16) / 40) = 7;
    # 8 + 7 * 5 = 43; (12.25 + 43) * 32.768 = 1810.432 ms.
    assert at.time_on_air_ms(at.SLOW, 31) == pytest.approx(1810.432)


def test_low_data_rate_switch() -> None:
    assert not at.FAST.low_data_rate
    assert at.SLOW.low_data_rate
    assert at.Settings("sf11", sf=11, bw_hz=125_000, cr=1).low_data_rate  # 16.384 ms


def test_payload_bounds() -> None:
    with pytest.raises(ValueError):
        at.payload_symbols(at.FAST, 256)
    assert at.payload_symbols(at.Settings("ih", sf=12, bw_hz=500_000, cr=1, implicit_header=True, crc=False), 0) == 8


def test_table_shape() -> None:
    text = at.table()
    lines = text.splitlines()
    assert len(lines) == 2 + 6
    assert "n/a (over 255)" in text  # 230-byte payload does not fit with a sent nonce
