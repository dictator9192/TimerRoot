# Contributing

Thanks for helping make Android root research transparent and reproducible.

1. Open an issue describing the exact kernel release (`uname -r`), firmware
   build fingerprint, device model and which existing profile you tested.
2. Never submit another device's hardcoded addresses as a new profile without
   its official firmware/vmlinux evidence and a validation log.
3. Do not include keystores, personal device data, account information,
   proprietary binaries or closed-source exploit payloads.
4. Keep intentional changes to GPL-licensed files under GPL-2.0-only and
   preserve notices. Original Java/scripts/docs contributions are accepted
   under MITNC-1.0 (`LicenseRef-MITNC-1.0`, source-available).
5. Run `build.ps1`, verify the embedded asset hashes and update
   `THIRD_PARTY_NOTICES.md` if dependencies change.

By contributing you agree your original contribution may be distributed
under MITNC-1.0; imported files keep their existing licenses.
