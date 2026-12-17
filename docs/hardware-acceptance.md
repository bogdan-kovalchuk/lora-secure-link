# Hardware acceptance (pending)

Nothing in this repository has run on hardware yet. One bench session with two ESP32 DevKit V1
boards and two Ra-02 (SX1278, 433 MHz) modules, antennas fitted, wired as in the README. The load
on the sensor's GPIO 4 is an LED with a series resistor or a driver that is off while the pin is
low; the pin is driven low at start-up, which would switch on an active-low relay module. Log
both serial ports at 115200 baud.

Before transmitting: frequency, output power and duty cycle must meet the rules for the band in
the country of use. In Europe that is ETSI EN 300 220 together with ERC Recommendation 70-03,
Annex 1, and the national frequency table. This document gives no legal advice; the example
settings (433 MHz, 10 dBm, SF 9, one reading every 10 s, 246.8 ms per reading frame) must be
checked against those rules by the operator.

Record: date, board revision, PlatformIO platform and library versions from the build output.

Erasing a board resets its sender to session 1, so the same keys must never be flashed again
after an erase. Generate both headers from a test label used for this bench session only, for
example `bench-2027-01-15-a`, and record it:

```sh
python tools/provision_keys.py header --test-label <label> --node 1 --link 1:2 --out examples/base_node/link_keys.h
python tools/provision_keys.py header --test-label <label> --node 2 --link 1:2 --out examples/sensor_node/link_keys.h
```

| # | Step | Command or action | Expected | Measured |
|---|---|---|---|---|
| 1 | Erase both boards, flash base | `pio run -e base_node -t erase -t upload --upload-port <base port>` | log shows `BOOT base id=1 peers=1` | |
| 2 | Erase and flash sensor | `pio run -e sensor_node -t erase -t upload --upload-port <sensor port>` | `BOOT sensor id=2 session=1` | |
| 3 | Readings arrive | wait 40 s | base: `RX data from=2 session=1 counter=N rssi=... snr=...` every 10 s, counters rising; RSSI and SNR logged | |
| 4 | Command and ack | wait for reading `seq=2` | base `TX command to=2 relay=1 status=ok`; sensor `RX command relay=1 ...`, relay pin 4 high, `TX ack status=ok`; base `RX ack ... for session=1 counter=0 relay=1` | |
| 5 | Over-the-air replay | type `R` on the sensor console | sensor `TX replay of last frame`; base `RX rejected replay len=...` with RSSI and SNR | |
| 6 | Local replay | type `P` on the base console | `LOCAL replay of last raw frame: replay` | |
| 7 | Sender reset | press EN on the sensor | sensor `BOOT sensor id=2 session=2`; next base line `RX data from=2 session=2 counter=0` | |
| 8 | Receiver reset | press EN on the base between two readings | base boots; at most 16 readings rejected as `replay` (step 16, ADR 0002), then readings accepted again; with step 16 and one reading per 10 s that is up to 160 s | |
| 9 | Old-session replay after resets | after step 8, type `R` on the sensor | base `RX rejected replay` | |
| 10 | Wrong key | flash the sensor with a header made from another fresh label, for example `<label>-wrong` | base `RX rejected auth-failed` for every frame | |

Steps 7 to 9 show the reset behaviour of ADR 0002 on real NVS; step 8 also shows the frame loss
the design accepts in exchange for no replay window.
