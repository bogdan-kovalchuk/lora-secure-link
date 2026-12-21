#!/usr/bin/env python3
"""LoRa time on air for an SX127x explicit-header packet, and the table in docs/airtime.md.

Formula (SX1276/77/78/79 datasheet Rev. 5, section 4.1.1.7 "Time on air"; the same expression
as PhysicalLayer::getNumSymbols in RadioLib 8.0.0):

    T_sym      = 2^SF / BW
    n_payload  = 8 + max(ceil((8*PL - 4*SF + 28 + 16*CRC - 20*IH) / (4*(SF - 2*DE))) * (CR + 4), 0)
    T_packet   = (n_preamble + 4.25) * T_sym + n_payload * T_sym

PL is the PHY payload in bytes (here the whole secure-link frame), CR is 1..4 for coding
rates 4/5..4/8, IH is 1 for implicit header, DE is 1 when low-data-rate optimisation is on.
"""

from __future__ import annotations

import math
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    name: str
    sf: int
    bw_hz: int
    cr: int  # 1..4 = 4/5..4/8
    preamble: int = 8
    crc: bool = True
    implicit_header: bool = False

    @property
    def low_data_rate(self) -> bool:
        # RadioLib 8.0.0 (SX1278.cpp, automatic LDRO) switches low-data-rate optimisation on
        # when the symbol time is 16 ms or more; the examples keep that default.
        return (1 << self.sf) / self.bw_hz * 1000.0 >= 16.0


def payload_symbols(s: Settings, pl: int) -> int:
    if not 0 <= pl <= 255:
        raise ValueError("PHY payload is 0..255 bytes")
    de = 1 if s.low_data_rate else 0
    numerator = 8 * pl - 4 * s.sf + 28 + 16 * int(s.crc) - 20 * int(s.implicit_header)
    return 8 + max(math.ceil(numerator / (4 * (s.sf - 2 * de))) * (s.cr + 4), 0)


def time_on_air_ms(s: Settings, pl: int) -> float:
    t_sym_ms = (1 << s.sf) / s.bw_hz * 1000.0
    return (s.preamble + 4.25) * t_sym_ms + payload_symbols(s, pl) * t_sym_ms


FAST = Settings("SF7 / 125 kHz / 4/5", sf=7, bw_hz=125_000, cr=1)
SLOW = Settings("SF12 / 125 kHz / 4/5", sf=12, bw_hz=125_000, cr=1)

HEADER = 9
TAG = 16
EXPLICIT_NONCE = 12
# Explicit-nonce alternative: version/type, source, destination, the 12-byte nonce (which then
# carries session and counter), tag.
EXPLICIT_HEADER = 3 + EXPLICIT_NONCE


def table(payloads: tuple[int, ...] = (6, 32, 230)) -> str:
    rows = [
        "| Settings | App payload (B) | Frame, rebuilt nonce (B) | Airtime (ms) | "
        "Frame, sent nonce (B) | Airtime (ms) | Difference (ms) |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in (FAST, SLOW):
        for app in payloads:
            ours = app + HEADER + TAG
            alt = app + EXPLICIT_HEADER + TAG
            if alt > 255:
                alt_cells = "n/a (over 255) | n/a"
                diff = "n/a"
            else:
                alt_ms = time_on_air_ms(s, alt)
                alt_cells = f"{alt} | {alt_ms:.1f}"
                diff = f"{alt_ms - time_on_air_ms(s, ours):.1f}"
            rows.append(f"| {s.name} | {app} | {ours} | {time_on_air_ms(s, ours):.1f} | {alt_cells} | {diff} |")
    return "\n".join(rows)


if __name__ == "__main__":
    print(table())
    sys.exit(0)
