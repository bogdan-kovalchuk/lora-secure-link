# lora-secure-link

A C++ library for ESP32 that gives a few SX127x LoRa nodes an authenticated, encrypted and
replay-protected datagram link, with a sensor-node and a base-node example.

Unlike the author's `esp32-lora-gps-tracker`, which is a fixed-packet firmware pair, this is a
payload-agnostic library for several addressed nodes whose replay protection survives resets.

## Features

- AES-256-GCM frames with 25 bytes of overhead: a 9-byte authenticated header and a 16-byte tag;
  the 12-byte nonce is rebuilt from the header, never sent.
- Nonces cannot repeat under one key, also after a power loss in the middle of a storage write:
  a boot counter is reserved in flash before use, in a two-slot record that survives torn writes
  and the loss of one slot.
- Replay protection without a clock: per-peer (session, counter) state with a persisted
  checkpoint, so no recorded frame is accepted again after either node resets.
- Fixed validation order: format, then tag, then replay state; plaintext is released only
  after all checks, and only authenticated frames change state.
- Radio and storage behind small interfaces: the whole protocol runs in host tests with a
  fake radio and a fake flash that models both raw flash and ESP-IDF NVS faults.
- Host tool that derives per-link keys from a master key with HKDF; the CI workflow is configured
  to check that no example image or header contains the master key (CI verification is pending).

## Build

Requirements: PlatformIO Core 6.1.19, Python 3.10 or newer; for host builds GCC and Mbed TLS
2.28 (`sudo apt-get install libmbedtls-dev` on Ubuntu 24.04). Firmware: platform
`espressif32@6.12.0` with `framework = arduino` (Arduino core 2.0.17, ESP-IDF 4.4, Mbed TLS
2.28.7) and RadioLib 8.0.0.

```sh
pip install platformio==6.1.19 -r tools/requirements-dev.txt
pio test -e native                       # host tests
pio run -e host_demo && .pio/build/host_demo/program
cp examples/sensor_node/link_keys.example.h examples/sensor_node/link_keys.h   # TEST keys
cp examples/base_node/link_keys.example.h examples/base_node/link_keys.h
pio run -e sensor_node -e base_node      # compile both examples for ESP32
```

For real keys, keep a 32-byte master key as hex in a file outside the repository and write
each node's header:

```sh
python tools/provision_keys.py header --master-file ~/lsl-master.key --node 1 --link 1:2 --link 1:3 \
    --out examples/base_node/link_keys.h
```

`--link 1:2@1` selects key generation 1 for that link. Whenever a node's storage is erased,
every link of that node needs a new generation, on both ends: the same generation gives the
same key, and with reset counters the node would reuse nonces. The examples keep their records
in a dedicated NVS partition (`partitions_lsl.csv`) that the Arduino core never formats on its
own.

## Hardware and wiring

ESP32 DevKit V1 and Ra-02 (SX1278, 433 MHz), the same wiring on both nodes:

| Ra-02 | ESP32 |
|---|---|
| NSS | GPIO 5 |
| RESET | GPIO 14 |
| DIO0 | GPIO 2 |
| SCK, MISO, MOSI | GPIO 18, 19, 23 (VSPI default) |
| 3.3V, GND | 3V3, GND |

The sensor node drives an active-high load on GPIO 4: an LED with a series resistor to GND, or a
relay driver that is off while its input is low. The example drives the pin low at start-up and
high only after a command with relay state 1. Do not connect an active-low relay module: it would
switch its load on at start-up, before any command, and off when the command says on.

Frequency, output power and duty cycle are the operator's responsibility: in Europe, ETSI EN
300 220 and ERC Recommendation 70-03, Annex 1, apply with the national frequency table. This is
not legal advice.

## Usage

`examples/host_demo/main.cpp` seals a 6-byte sensor reading on node 2 and opens it on node 1
with the public demo test keys, then replays the frame:

```cpp
lsl::SecureLink sensor(sensor_config, sensor_storage);   // Config: own id, peer keys
sensor.begin();                                         // reserves this boot's session
sensor.seal(base_keys::kSelfId, lsl::MsgType::kData, reading, sizeof(reading),
            frame, sizeof(frame), &frame_len);
base.open(frame, frame_len, &opened);                   // kOk, then kReplay the second time
```

Output on the host:

```text
seal: ok, 6 payload bytes -> 31 frame bytes (overhead 25)
frame: 110201000001000000f6a74d3e8c3231aea85e7fb0d7a901233237153f959c
open: ok, from node 2, session 1, counter 0
payload: 012c03e80007
replay of the same frame: replay
```

Frame layout ([`docs/protocol.md`](docs/protocol.md) has the validation order):

| version, type | source | destination | session | counter | ciphertext | tag |
|---|---|---|---|---|---|---|
| 1 | 1 | 1 | 3 | 3 | 0..230 | 16 |

Overhead decision: sending the 12-byte nonce would cost 31 bytes of overhead instead of 25. For
the 31-byte demo frame that is 71.9 against 82.2 ms at SF7/125 kHz/4/5 and 1810.4 against
1974.3 ms at SF12/125 kHz/4/5 ([`docs/airtime.md`](docs/airtime.md)). Design records are in
[`docs/adr/`](docs/adr/), the threat model in [`docs/threat-model.md`](docs/threat-model.md).

## Scope and limitations

- Point-to-point links between provisioned nodes, up to 8 peers per node. No mesh or routing,
  no LoRaWAN, no key exchange over the air, no retransmission; the demo sends one
  application-level acknowledgement per command.
- No randomness is used: nonces are deterministic, so the library takes no random source and
  does not depend on `esp_random()`.
- A receiver reset rejects up to 16 fresh frames per peer (the checkpoint step) in exchange for
  opening no replay window. Late or out-of-order frames are rejected.
- Not protected: traffic analysis, denial of service, delayed delivery, forward secrecy.
- The no-reuse and no-replay guarantees hold while storage never goes backwards. Each record is
  written to two slots in turn, so a power loss during a write or the loss of one slot is
  survived; a read error with no valid slot beside it fails closed. Losing both slots looks like
  an erase, which no node can detect: erasing a node's flash without a new key generation would
  make it reuse nonces ([`docs/failure-modes.md`](docs/failure-modes.md)).
- Hardware acceptance is pending: both examples are compiled for the target, nothing has run on
  a board yet ([`docs/hardware-acceptance.md`](docs/hardware-acceptance.md)).

## Development

The format and lint commands also need `sudo apt-get install clang-format-18 clang-tidy-18`
(Ubuntu 24.04).

```sh
find lib examples test tools -name '*.cpp' -o -name '*.h' | grep -v keys | xargs clang-format-18 --dry-run --Werror
bash scripts/tidy.sh                                # clang-tidy, checks in .clang-tidy
ruff check tools && ruff format --check tools && mypy
pytest --cov=tools --cov-fail-under=90
pio test -e native && pio test -e native_sanitize   # ASan and UBSan
bash scripts/coverage.sh                            # gcovr, fails under 90 % of lines
pio run -e gen_vectors && .pio/build/gen_vectors/program | diff vectors/frames.json -
python tools/check_vectors.py vectors/frames.json   # independent Python implementation
pio run -e sensor_node -e base_node                 # with the test key headers copied as above
python tools/provision_keys.py check --test-label example examples/*/link_keys*.h .pio/build/*/firmware.*
```

## License

Licensed under the MIT License. See [`LICENSE`](LICENSE).
LoRa is a trademark of Semtech Corporation; this project is not affiliated with Semtech.
