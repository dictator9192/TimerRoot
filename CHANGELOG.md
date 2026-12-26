# Changelog

## 3.0.2 — MITNC-1.0 source-available release

- Original TimerRoot code, helper scripts and documentation are now licensed
  under the community **MIT + NO CLAUDE License (MITNC-1.0,
  `LicenseRef-MITNC-1.0`)** rather than plain MIT, at the project owner's
  request. It is source-available, not OSI-approved open source.
- Visible header now says `SOURCE-AVAILABLE · LOCAL RESEARCH BUILD`, matching
  the license. No vulnerability numbers are shown in the UI or app logs.
- Bundled third-party components keep their own licenses (Wacom port
  GPL-2.0-only, official KernelSU LKM GPL-3.0, Shizuku MIT, etc.).
- The integrated clean-boot one-tap flow was run on the target device by the
  project owner and confirmed working with applications stable.

## 3.0.1 — research preview

- Neutral UI branding; removed misleading vulnerability numbers from the
  visible interface and logs. The old timer path is labelled simply as the
  legacy temporary-root mode.
- Device validation now overrides the version-only guess for the audited
  OS4.0.100.4 build instead of claiming its old timer path is affected.
- Integrated the Wacom UAF → SELinux policycap rebuild → official KernelSU
  v3.3.2 LKM flow for `6.12.69-android16-6-gb1d12d482d76-ab16966461-4k`.
- Bundled pinned arm64 helper tools, official LKM, new 243-entry symbol table
  and `wacom-run.sh`; removed dependence on host-side offline adaptation.
- Repository cleanup: removed local signing key from repository tree, added
  build/native-source documentation and explicit third-party licenses.

## 3.0.0 — integrated new-kernel chain

- Added `WacomKsuLoader` assets and automatic Shizuku-orchestrated path for
  OS4.0.100.4. Manual research chain was validated on-device first.

## 2.0.0

- Renamed package from the earlier model-specific research identifier to
  `org.openroot.timerroot`, neutral TimerRoot label and new v2.0.0.
- Added real `su` authorization probe from the app's own UID and locked out
  UAF buttons while KernelSU is active.
- Added OS4.0.100.1 one-tap KernelSU RAM loader (legacy real-cred chain).

## 1.1.0 / 1.2.0

- Legacy Android research builds; replaced hardcoded model/fingerprint gate
  with exact compiled kernel-release profile matching, then KernelSU detection.
