# ASUS RT-AX59U DDNS Logging Research Package

Independent security research note on observed plaintext DDNS-related values in ASUSWRT syslog output.

* **Author:** Muhammad YasiN, Chittagong, Bangladesh
* **Version:** 1.0.0
* **Date:** December 5, 2026
* **Research note ID:** `INDEPENDENT-RESEARCH-NOTE-2026-1205-ASUS-RTAX59U-DDNS-LOGGING`

## Important Notice

This is an **independent researcher observation**, not an ASUS security advisory. It does not claim vendor confirmation, CVE assignment, demonstrated remote exploitation, or verified remediation in any ASUS firmware release.

## Observed Firmware Builds

| Firmware Build | Observation |
| :--- | :--- |
| `3.0.0.4_388_34013-g5cd9f51` | Plaintext DDNS-related values observed in `ddns_token` syslog output; `inadyn` request and `Basic` authorization header also observed. |
| `3.0.0.4_388_34098-g9b0c9ae` | Plaintext DDNS-related values observed in `ddns_token` syslog output; `inadyn` request block not observed in the available capture. |
| `3.0.0.4.388_34157` | Not tested. Remediation status is unverified. |

## Contents

* `report/` — sanitized research note
* `evidence/` — redacted structural log excerpts and hashes
* `verification/` — self-contained verification harness (`verify_harness.py`) and unit tests (`tests/test_harness.py`)
* `docs/` — reproduction guide, redaction standard, and research limitations
* `release/` — package checksums (`PACKAGE-SHA256SUMS.txt`)
* `DISCLOSURE.md` — disclosure timeline
* `SECURITY.md` — security policy
* `CHANGELOG.md` — version history

## Not Included

Raw router logs, unredacted screenshots, credentials, private vendor correspondence, hardware serials, MAC addresses, public IP addresses, and real DDNS hostnames.

## Licenses

* **Report, documentation, evidence manifest:** CC BY 4.0 (see `LICENSE-REPORT.txt`)
* **Code and scripts:** MIT (see `LICENSE-CODE.txt`)

## Verification

```bash
python3 verification/verify_harness.py
python3 -m unittest discover -s verification/tests
sha256sum -c release/PACKAGE-SHA256SUMS.txt
```

Run these commands from the repository root. Each should finish without errors.

## Citation

Muhammad YasiN (2026). *Plaintext DDNS-Related Values in ASUSWRT Syslog Output on ASUS RT-AX59U*. Independent Security Research Note, `INDEPENDENT-RESEARCH-NOTE-2026-1205-ASUS-RTAX59U-DDNS-LOGGING`, v1.0.0.

DOI: to be added after Zenodo archiving.
