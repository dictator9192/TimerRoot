# Wacom port source notice

`songyuan_probe.c` is a modified copy of `tools/w61258/W61258_plant.c` from
<https://github.com/cl0925/CVE-2026-99491> with Songyuan OS4.0.100.4 trace
layout, call sites and link addresses. `songyuan_perm.c` is the same work with
a `__perm` mode that writes the SELinux state and intentionally skips the
ColorOS-specific vendor tracepoint callback clear. `W61258_agent.c` and
`W61258_uaf_write.inc` are unmodified upstream files included to make the
modified binaries reproducible. Those files and the resulting `wacom-plant`
and `wacom-perm` binaries are distributed under **GPL-2.0-only**; see
`licenses/GPL-2.0-only-wacom-port.txt`.

`ksu_load.c` is an original TimerRoot helper source under MITNC-1.0.
`leakprobe.c` is our wrapper but includes the upstream GPL helper header at
compile time; its compiled form is not shipped in the APK and any
redistribution including the included upstream code must respect
GPL-2.0-only.

These are security-research proof-of-concept tools, not production software.
