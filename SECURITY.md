# Security research / responsible use

TimerRoot is an **Android local-privilege-escalation research project**. It is
not a banking-compatible root hider, not a commercial root solution, and comes
with no warranty of stability or fitness for a particular device.

- Test only on devices you own or are explicitly authorized to test.
- The code changes live kernel memory using UAF primitives and loads an
  official KernelSU LKM into RAM. A crash, reboot, data loss or unstable apps
  are possible. Hard reboot clears the injected changes described here.
- The published ports do not write partitions, boot images, vbmeta or unlock a
  bootloader. Do not add flashing/downgrade features to this project.
- Do not use on banking/payment apps or devices holding irreplaceable data.
- Kernel addresses, symbols and profiles are exact-build-specific. Never run
  another build's profile or replace a profile with guessed addresses.
- This project has no INTERNET permission, no telemetry and no bundled root
  manager APK. Shizuku and KernelSU must be installed separately by the user.

## Reporting a vulnerability

Please use GitHub's private security advisory channel for the repository, not
a public issue, when reporting a flaw that could lead to unintended privilege
escalation or unsafe behavior. This is a research-oriented repository;
response times are best effort.

## Legal

Original TimerRoot code is **MITNC-1.0** (MIT + NO CLAUDE; source-available,
not OSI open source). Imported research components retain their licenses; see
`THIRD_PARTY_NOTICES.md` and `licenses/`. MITNC-1.0 does not grant rights to
third-party GPL components contrary to their terms, and those components are
not relicensed by it.
