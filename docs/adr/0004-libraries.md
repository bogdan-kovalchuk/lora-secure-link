# ADR 0004: Radio and crypto libraries

Status: accepted, 2026-12-20. Versions and dates read from the PlatformIO registry
(`pio pkg show`, 2026-12-20).

## Radio driver: RadioLib 8.0.0

| Candidate | Last release | Licence | Fit |
|---|---|---|---|
| `jgromes/RadioLib` | 8.0.0, 2026-11-07 | MIT | SX1278 class, interrupt-driven receive, RSSI and SNR per packet, its own time-on-air function to cross-check `docs/airtime.md` |
| `sandeepmistry/LoRa` | 0.8.0, 2020-12-05 | MIT | no release for six years |

RadioLib 8.0.0 changed `begin()` to take a `ConfigLoRa_t` structure with frequency and
bandwidth in Hz (`PhysicalLayer.h`, read 2026-12-20); `examples/common/radiolib_radio.cpp`
uses that API. The library itself does not depend on RadioLib: the radio is behind
`lsl::Radio`.

## AES-GCM: Mbed TLS 2.28

| Candidate | Version | Licence | Maintenance | Fit |
|---|---|---|---|---|
| Mbed TLS in the ESP32 Arduino core 2.0.17 (`espressif32@6.12.0`) | 2.28.7 (`mbedtls/version.h`), `CONFIG_MBEDTLS_GCM_C=y` | Apache-2.0 | 2.28 branch ended: last release 2.28.10, 2025-03-24; supported branches are 3.6 and 4.1 only | ships with the core; the same 2.28 API is in Ubuntu 24.04 (`libmbedtls-dev` 2.28.8), so host tests and target use one backend file |
| `rweather/Crypto` | 0.4.0, 2022-03-20 | MIT | no release since 2022 | Arduino-only per its registry entry, so host tests would need a second backend |

Sources for the maintenance column: Mbed TLS `BRANCHES.md` on the `development` branch and
the 2.28.10 `ChangeLog` (both read 2026-12-21), the PlatformIO registry for `rweather/Crypto`.

`mbedtls_gcm_auth_decrypt` checks the tag before the library hands out plaintext (and zeroes
the output on a mismatch); the wrapper also clears its output on failure. The library uses only
AES-GCM (`mbedtls_gcm_setkey`, `mbedtls_gcm_crypt_and_tag`, `mbedtls_gcm_auth_decrypt`).

Why an ended branch is acceptable here: the core that the examples pin ships 2.28.7, and the
2.28.8 to 2.28.10 change logs hold two AES entries and none for GCM (read 2026-12-21): AES-NI
support in Windows builds with clang (2.28.8) and a fix of the AES-NI inline-assembly
constraints for x86_64 builds (2.28.10). The ESP32 uses neither; the host tests run on Ubuntu's 2.28.8 and check the wrapper against GCM test cases and an
independent Python implementation, so a miscompiled host AES would fail them. It is a known
risk, not a choice: Mbed TLS 3.6 or 4.x needs a newer core. `espressif32` 9.0.0 (registry,
2026-11-30) is the next step; moving to it means porting the wrapper to the Mbed TLS version of
that core, checking the NVS adapter and the partition table against it, and re-running every
check in this repository.

## Test framework

Unity through PlatformIO `native@1.2.1`.
Python `cryptography` 51.0.1 for the independent vector checker and the HKDF tool.
