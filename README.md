# TimerRoot

[简体中文](README.zh-CN.md) · [Research status](#research-status) · [Build](#build) · [Licensing](#licensing)

TimerRoot is a small, offline, source-available Android research front end for
loading **official KernelSU v3.3.2** into the running kernel of specifically
adapted Xiaomi/Redmi devices. It never flashes a partition or boot image.
Every kernel-side effect is temporary and is cleared by a normal hard reboot.

> **Experimental security research software. Use only on devices you own and
> have backed up. This is not a hidden/undetectable root and is not intended
> for banking, payments or daily production use.**

## Research status

| Device / build | Kernel release | Path | Evidence level |
|---|---|---|---|
| REDMI K100 Pro Max `songyuan`, **OS4.0.100.4.XGNCNXM** | `6.12.69-android16-6-gb1d12d482d76-ab16966461-4k` | Wacom HID controlled write → temporary root helper → SELinux policy rebuild → RAM-only official KernelSU LKM | Manual staged chain verified end-to-end on device; Manager shows **Working / LKM / Enforcing**, `su -c id` is uid0 `u:r:ksu:s0`, Settings/TimerRoot/Manager remain stable. The one-tap integrated v3.0.2 flow was then run by the project owner after a clean reboot and reported working with apps stable. |
| REDMI K100 Pro Max `songyuan`, **OS4.0.100.1.XGNCNXM** | `6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k` | Real-cred timer chain → finit_module official LKM | End-to-end on-device success; v1–v3 legacy path retained. |
| Other compiled legacy releases | exact release string in `DeviceCheck.java` | Old timer exploit / compatibility only | Not revalidated by this project on this device; upstream configurations. |

The **fresh-kernel one-tap flow has been user-confirmed on the target device**,
but this is still experimental research software: review `CHANGELOG.md` and
run your own acceptance test on a backed-up device before relying on it. The
verified implementation has no persistence mechanism:

- no partition/block-device writes, no `dd`, no fastboot flashing;
- no boot/init_boot/vendor_boot/vbmeta/super image modification;
- no bootloader unlock or security patch bypass;
- no INTERNET permission, analytics, downloads or closed-source payloads;
- the bundled official KernelSU `.ko` is only copied/relocated in
  `/data/local/tmp` and loaded with `finit_module` into RAM.

## What the app does

- Shows the exact kernel release and which compiled profiles are really built.
  **The version number alone is never treated as proof that a bug is present.**
  The visible UI intentionally shows no vulnerability IDs: those labels depend
  on the build and were misleading on the updated system.
- Uses the installed **Shizuku** (API 13) ADB-shell service to deploy only
  pinned, SHA-256-checked assets to `/data/local/tmp`; the app itself has no
  privileged permission.
- Once KernelSU is active and this app's UID is authorized, performs a real
  `su -c` probe from its own UID and disables both UAF buttons. It never
  stacks another exploit on an already-rooted kernel.
- While KernelSU is not active, its one main button selects the exact-build
  loader. The legacy timer trigger is a separate fallback and is mutually
  exclusive with the loader in the same process.

### OS4.0.100.4 Wacom → KernelSU chain

The updated firmware had backported the earlier POSIX timer fix. The project
therefore uses a different public research path, ported to this build:

1. **Address disclosure.** A forged Wacom USB-HID descriptor makes the Wacom
   driver return a pointer from its ToolSerialNumber handling as
   `EV_MSC/MSC_SERIAL`; link address + per-boot 2 MiB-aligned slide are checked
   against the newly reconstructed vmlinux.
2. **Own helper only.** The UAF reclaims a freed `input_dev` with a forged
   `vals` pointer; fixed 8-byte stores modify **only the exploit's own child
   helper credentials** (uid/euid/fsuid=0 and a restricted capability set).
3. **SELinux window repair.** A second controlled store opens a short
   permissive window. Immediately afterwards the helper reloads the running
   SELinux policy to rebuild `policycap`. **Skipping this step caused framework
   ANRs/app crashes in an earlier attempt; the repair is critical.**
4. **Relocated official LKM.** 243 undefined symbols are emitted for the new
   vmlinux. `ko_patch` writes only `/data/local/tmp/timerroot-wacom/ksu-patched.ko`,
   fixes vermagic and the two offsets documented by woshigenm, then the helper
   calls `finit_module`.
5. **Cleanup.** KernelSU's own `su` restores Enforcing; the shell-domain
   helper is killed. Only KernelSU's allowlist-managed su remains until reboot.

No module is installed in the kernel's persistent module directory. After
reboot the kernel is stock again and Manager returns to “not installed”.

## Requirements

- Exact supported firmware/kernel listed above. Do not run a profile on another
  build; addresses and structure layouts differ even when `uname -r` starts
  with the same `6.12.69`.
- Official Shizuku running over ADB wireless/debugging, TimerRoot granted
  Shizuku permission.
- Official KernelSU Manager v3.3.2 installed. The loader extracts/uses the
  matching official userspace/LKM; the official manager is not redistributed
  here as an APK.

## Repository layout

```text
AndroidManifest.xml            minimal app: only Shizuku provider permission
src/main/java/.../MainActivity  offline UI + staged log rendering
src/.../DeviceCheck             exact profile selection, no version-only execution
src/.../ShizukuBridge           Shizuku newProcess stdin/stdout and remote SHA-256
src/.../KsuLoader               legacy OS4.0.100.1 asset loader
src/.../WacomKsuLoader          OS4.0.100.4 pinned asset loader
src/.../KernelSu                app-UID real su authorization probe
assets/                         pinned arm64 tools, scripts, profiles and LKM
native/wacom/                   modified GPL-2.0-only Wacom port source + rebuild notes
native/legacy-timer/            legacy timer exploit source (research only)
native/legacy-ksu-loader/       legacy loader / ko relocation source
libs/                           unmodified Shizuku API 13.1.5 / annotation jars
licenses/                       full upstream license texts
docs/images/                    sanitized on-device screenshots
build.ps1                       reproducible Windows PowerShell build
```

Native assets are compiled from the included upstream/MIT/GPL sources; see
`native/wacom/NOTICE.md`, `native/wacom/build.sh` and
`THIRD_PARTY_NOTICES.md`. Historical build logs and personal device dumps are
not part of this repository.

## Build

Tested on Windows PowerShell with Android SDK build-tools 36.0.0,
platform android-36 and JDK 17:

```powershell
$env:ANDROID_HOME = 'C:\path\to\Android\Sdk'
$env:JAVA_HOME    = 'C:\path\to\jdk-17'
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The build checks the pinned legacy ELF hash, compiles Java → DEX, packages the
pinned assets, aligns, signs and verifies v2/v3 signatures. If no local test
keystore exists, `build.ps1` generates a **throwaway local test key** in
`signing/` (gitignored). For a public GitHub release maintainers must use
their own protected release key; never commit a private keystore.

`TimerRoot-3.0.2.apk` (2,065,780 bytes) SHA-256:
`5fd6e24ee3990ba7048bf37f47c0b9d07972e1ff07d5fd374024e932eff0f0c6`.
That artifact was signed by the disposable research key; build from source for
your own signing identity.

## Verification and recovery

- Always test on a backed-up, authorized device.
- Keep the app foreground while it runs (about tens of seconds).
- On an incomplete run, if SELinux is still Permissive or a shell-domain root
  helper remains, **hard reboot** clears LKM, credentials, policy window and
  temporary slab state. No partition restore is needed.
- Manager/Play Integrity/anti-cheat detection is expected to be possible; no
  hiding or banking compatibility is promised.
- Old timer-only mode is for the original OS4.0.100.1 build and is not a
  substitute for the Wacom loader on OS4.0.100.4.

See `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` for project policy.

## Licensing

Original TimerRoot code, scripts and documentation are released under the
community **MIT + NO CLAUDE License, MITNC-1.0** (`LicenseRef-MITNC-1.0`;
`LICENSE`, Copyright (c) 2026 TimerRoot contributors). It keeps MIT-style
permissions to use, modify and redistribute the work, but excludes the
specific "Excluded Party" defined in Section 2 (Anthropic PBC and affiliated
actors/systems). It is **not OSI-approved open source**. The canonical frozen
upstream license text is also kept at
`licenses/MITNC-1.0-upstream-license.txt`.

The repository also contains third-party GPL code/binaries, which remain under
their own licenses: the modified Wacom port is **GPL-2.0-only**, and the
unmodified official bundled KernelSU LKM is **GPL-3.0**. Those components are
not relicensed under MITNC-1.0. See `THIRD_PARTY_NOTICES.md` and `licenses/`
before redistributing the APK. If you need a repository containing only the
original MITNC-licensed files, remove the GPL components and their assets; the
new OS4.0.100.4 root flow cannot ship without them.

## Credits / upstream research

This project stands on public security research:

- woshigenm/CVE-2026-98260 and CVE-2026-99491 (MIT research / real-cred chain)
- YuKongA timer exploit family (legacy timer profile source)
- cl0925/CVE-2026-99491 (GPL-2.0-only 6.12 Wacom port used as the basis of
  our Songyuan adaptation)
- KernelSU v3.3.2 and Shizuku API 13.1.5

No warranty, no liability. See `THIRD_PARTY_NOTICES.md`.
