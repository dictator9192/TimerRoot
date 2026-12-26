# Licensing and third-party notices

TimerRoot is a **source-available security research project**. The original
TimerRoot code (the Java UI/orchestration, PowerShell build script, original
helper source/scripts and documentation) is licensed under the community
**MIT + NO CLAUDE License, MITNC-1.0** (`LicenseRef-MITNC-1.0`) — see
`LICENSE` (Copyright (c) 2026 TimerRoot contributors). This is not an
OSI-approved open-source license: it grants MIT-style permissions to
everyone except the defined Anthropic PBC "Excluded Party".

The repository and APK also contain or load third-party components under
their own licenses. MITNC-1.0 on our original code does not replace those
licenses.

| Component / files | Source | License | Use |
|---|---|---|---|
| Original TimerRoot Java, scripts, documentation | this repository | MITNC-1.0 (`LicenseRef-MITNC-1.0`) | UI, Shizuku transport, device gate, orchestration |
| `libs/*.jar` — Shizuku API 13.1.5 classes | https://github.com/RikkaApps/Shizuku-API | MIT (`licenses/Shizuku-API-MIT.txt`) | binder delivery / `newProcess` |
| AndroidX annotation 1.3.0 runtime classes | Android Open Source Project | Apache-2.0 (`licenses/Apache-2.0.txt`) | transitive Shizuku dependency |
| `assets/timer-arm64`, `native/legacy-timer/` | YuKongA / woshigenm CVE-2026-98260 work, Songyuan legacy adapter | MIT + Apache-2.0 notices in `native/legacy-timer/` and `licenses/` | legacy OS4.0.100.1 temporary timer exploit only |
| `assets/ksu-magicroot`, `ksu-libmagicroot.so`, `ksu-run.sh`, `ksu-root_stage.sh` and `native/legacy-ksu-loader/` | woshigenm/CVE-2026-98260 v1.4.7-app | MIT (`licenses/woshigenm-CVE-2026-98260-MIT.txt`) | legacy OS4.0.100.1 KernelSU RAM loader |
| `assets/wacom-plant`, `assets/wacom-perm`; `native/wacom/W61258_agent.c`, `W61258_uaf_write.inc`, `songyuan_probe.c`, `songyuan_perm.c` | cl0925/CVE-2026-99491 6.12 port and woshigenm upstream; Songyuan changes in this repo | **GPL-2.0-only** (`licenses/GPL-2.0-only-wacom-port.txt`) | Wacom UAF write / temporary root helper / SELinux policycap rebuild for OS4.0.100.4 |
| `assets/wacom-official.ko` | Official KernelSU v3.3.2 release, https://github.com/tiann/KernelSU/releases/tag/v3.3.2 | **GPL-3.0** (`licenses/KernelSU-GPL-3.0.txt`) | unmodified official `android16-6.12_kernelsu.ko`; APK patches only a runtime copy in `/data/local/tmp` |
| `assets/wacom-ko-patch`, `native/legacy-ksu-loader/ko_patch.c` | woshigenm/CVE-2026-98260 | MIT | offline relocation of the temporary LKM copy |
| `assets/wacom-load`, `native/wacom/ksu_load.c` | TimerRoot contributors | MITNC-1.0 | thin `finit_module` syscall runner |

The official KernelSU **manager APK** and Shizuku **manager APK** are not
bundled. The official KernelSU LKM binary is bundled unmodified; its complete
corresponding source is available at the tagged upstream repository above and
in `licenses/`.

The modified Wacom port sources are provided in `native/wacom/` under
GPL-2.0-only. They are derived from cl0925/CVE-2026-99491 (Copyright its
contributors) and woshigenm's original research; see upstream repositories:

- https://github.com/cl0925/CVE-2026-99491
- https://github.com/woshigenm/CVE-2026-99491

The test APK in `dist/` is signed with a disposable local test key and is for
sideloading/evaluation only. Do not confuse it with a production-signed build.
