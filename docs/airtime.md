# Overhead and airtime

## Formula

Time on air of an SX127x LoRa packet with explicit header, as implemented in
`tools/airtime.py`:

```text
T_sym     = 2^SF / BW
n_payload = 8 + max(ceil((8*PL - 4*SF + 28 + 16*CRC - 20*IH) / (4*(SF - 2*DE))) * (CR + 4), 0)
T_packet  = (n_preamble + 4.25) * T_sym + n_payload * T_sym
```

PL is the PHY payload, here the whole frame; CRC = 1 (LoRa CRC on); IH = 0 (explicit header);
CR = 1 for coding rate 4/5; DE = 1 when low-data-rate optimisation is on.

Source: Semtech SX1276/77/78/79 datasheet, Rev. 5, August 2016, section 4.1.1.7 "Time on air"
(read 2026-12-21 from a distributor copy; semtech.com refused automated requests). The
datasheet says low-data-rate optimisation is "mandated when the symbol duration exceeds 16ms".
The expression is also the one in RadioLib 8.0.0 (`PhysicalLayer::getNumSymbols` and
`calculateTimeOnAir`, read 2026-12-20), and `tools/tests/test_airtime.py` compares the two for
SF 7..12, all four coding rates and every PHY payload from 0 to 255 bytes. RadioLib switches
low-data-rate optimisation on when the symbol time is 16 ms or more (`SX1278.cpp`); at 125 kHz
that is SF 11 and 12 (16.4 and 32.8 ms) under either rule, and the table follows it.

An online LoRaWAN calculator gives larger numbers for the same entry because it adds 13 bytes of
LoRaWAN header and integrity code to the payload; to cross-check, enter the frame length minus
13 bytes there and match SF, bandwidth, coding rate, preamble and CRC.

## Settings

| Name | SF | Bandwidth | Coding rate | Preamble | Header | CRC | LDRO | T_sym |
|---|---|---|---|---|---|---|---|---|
| fast | 7 | 125 kHz | 4/5 | 8 | explicit | on | off | 1.024 ms |
| slow | 12 | 125 kHz | 4/5 | 8 | explicit | on | on | 32.768 ms |

The examples use SF 9, 125 kHz, 4/5 (`examples/common/board_config.h`): the 31-byte demo
reading frame takes 246.8 ms there.

## Overhead decision

The alternative was to send a 12-byte nonce. It would replace the session and counter fields
(the receiver needs them for replay checks, so they would live inside the nonce), giving
3 + 12 + 16 = 31 bytes of overhead against 9 + 16 = 25 bytes with a rebuilt nonce.

Output of `python tools/airtime.py`:

| Settings | App payload (B) | Frame, rebuilt nonce (B) | Airtime (ms) | Frame, sent nonce (B) | Airtime (ms) | Difference (ms) |
|---|---|---|---|---|---|---|
| SF7 / 125 kHz / 4/5 | 6 | 31 | 71.9 | 37 | 82.2 | 10.2 |
| SF7 / 125 kHz / 4/5 | 32 | 57 | 107.8 | 63 | 118.0 | 10.2 |
| SF7 / 125 kHz / 4/5 | 230 | 255 | 399.6 | n/a (over 255) | n/a | n/a |
| SF12 / 125 kHz / 4/5 | 6 | 31 | 1810.4 | 37 | 1974.3 | 163.8 |
| SF12 / 125 kHz / 4/5 | 32 | 57 | 2629.6 | 63 | 2793.5 | 163.8 |
| SF12 / 125 kHz / 4/5 | 230 | 255 | 9019.4 | n/a (over 255) | n/a | n/a |

For the 6-byte demo reading, the rebuilt nonce saves 6 bytes, about 8 % to 12 % of the
airtime, and keeps 6 more payload bytes inside the 255-byte limit. Under a duty-cycle limit
the saving is the same fraction of the messages per hour. The 16-byte tag is the largest part
of the overhead; a shorter tag was rejected in ADR 0001.
