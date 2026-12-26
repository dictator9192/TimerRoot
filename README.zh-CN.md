# TimerRoot

[English](README.md) · [构建](#构建) · [许可](#许可)

TimerRoot 是一个小型、离线、源代码公开的 Android 安全研究前端：在**精确适配的**
Redmi/Xiaomi 构建上，把官方 KernelSU v3.3.2 加载到当前运行内核。它不刷写
分区或启动镜像，所有内核侧改动均为临时，硬重启清除。

> **实验性安全研究软件。仅在自己拥有并已备份的设备上使用。它不是可隐身的
> root，不适合银行、支付或日常生产使用。**

## 当前验证状态

| 设备 / 系统 | 内核 | 路径 | 验证程度 |
|---|---|---|---|
| REDMI K100 Pro Max `songyuan`，OS4.0.100.4.XGNCNXM | `6.12.69-android16-6-gb1d12d482d76-ab16966461-4k` | Wacom HID 受控写 → 仅修改工具自己的临时 root helper → 重建 SELinux policycap → 内存加载官方 KernelSU LKM | 分阶段链已在真机端到端验证：Manager 显示工作中/LKM/强制执行，`su -c id` 为 root、`u:r:ksu:s0`，设置、TimerRoot、Manager 稳定。随后项目所有者在干净重启后实际运行了 v3.0.2 集成的一键流程，确认成功且应用正常。 |
| REDMI K100 Pro Max `songyuan`，OS4.0.100.1.XGNCNXM | `6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k` | 真实 cred 计时器链 → 内存加载官方 LKM | 旧版真机端到端成功；v3 保留该旧路径。 |
| 其它历史编译 profile | `DeviceCheck.java` 中精确 release | 旧计时器利用 | 本项目未在本机重新验证。 |

**v3.0.2 的干净重启后一键流程已在目标设备上得到用户实测确认。** 这仍是
实验性安全研究软件，使用前请备份并自行复验。

**核心原则：`uname -r` 前几位相同不代表同一内核，更不代表仍可利用。**
所有地址、结构偏移、符号表必须来自对应的官方固件/vmlinux 并实机校验。

应用界面不展示漏洞编号：旧计时器编号在新固件上会误导，而新固件的链路
是独立的 Wacom 受控写研究。对本机 OS4.0.100.4，设备检查已特别标记：
旧计时器链不适用，使用新 Wacom→KernelSU 链。

## 权限与安全边界

- App 本身无特权，只带 Shizuku provider 所需权限；无 INTERNET、无统计、
  无下载器、无闭源载荷。
- 通过用户授权的 Shizuku ADB shell 部署固定 SHA-256 的原生资产到
  `/data/local/tmp`。
- 新链中 UAF 写入只修改**本工具自己 fork 的临时 helper** 的 uid/euid/fsuid
  和受控 capability 集合，不修改银行/其它 App，也不在已加载 KernelSU 时
  再次触发任何 UAF。
- 打开短时 SELinux permissive 窗口后，**在加载 LKM 之前重载当前策略**以恢复
  `policycap`；缺少这一步曾在早期尝试中导致系统 ANR/闪退，此修复是必须的。
- 随后通过 `finit_module` 加载按新 build 的 243 条符号与本次 KASLR slide
  重定位后的官方 LKM 临时副本，再通过 KernelSU 自己的 `su` 恢复 Enforcing，
  最后停掉 shell-domain helper。
- **不写任何分区、boot/init_boot/vendor_boot/vbmeta/super 镜像，不解锁 BL。**
  重启后 LKM、helper、cred、SELinux 窗口全部消失，恢复原厂内核。

## 应用行为

- 精确显示内核 release、已内置的旧版计时器 profile 和 KernelSU 加载链。
- KernelSU 活跃且本应用 UID 被授权时，从自身 UID 执行真实 `su` 探测；成功
  后显示“KernelSU root 已授权”并禁用两个 UAF 按钮，避免叠加利用。
- 未激活时，主按钮按精确 release 选择加载链；旧版备用按钮只能用于旧 build
  的对应 profile，失败/hang 时请硬重启。
- 研究性质：可能崩溃、重启或产生未知兼容问题；不保证隐藏 root，也不保证
  银行、反作弊、Play Integrity 通过。

## 仓库结构

```text
src/                  Java UI、设备/资产门禁、Shizuku 传输、加载编排
assets/               固定哈希的 arm64 工具、脚本、profile、官方 LKM 副本
native/wacom/         基于 cl0925 GPL-2.0-only 代码的 Songyuan 适配源码/构建说明
native/legacy-timer/  旧计时器利用研究源码
native/legacy-ksu-loader/ 旧版加载器与 ko 重定位工具源码
libs/                 未修改的 Shizuku API 13.1.5 / annotation jars
licenses/             上游完整许可证文本
docs/images/          脱敏真机截图
build.ps1             Windows PowerShell 可复现构建
```

## 构建

在 Windows PowerShell、Android SDK build-tools 36.0.0、android-36、JDK 17
实测：

```powershell
$env:ANDROID_HOME = 'C:\path\to\Android\Sdk'
$env:JAVA_HOME    = 'C:\path\to\jdk-17'
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

脚本校验固定嵌入资产、编译 DEX、打包、对齐、签名并验证 v2/v3。缺少密钥时
会在被 `.gitignore` 忽略的 `signing/` 生成一次性测试密钥；**不要把私钥提交
GitHub**。发布请用维护者自己的正式签名密钥。

研究预览 APK：`TimerRoot-3.0.2.apk`，2,065,780 字节，
SHA-256 `5fd6e24ee3990ba7048bf37f47c0b9d07972e1ff07d5fd374024e932eff0f0c6`。

## 恢复

任何阶段失败或系统异常：**硬重启**即可清除临时 LKM、root helper、cred、
SELinux 窗口及 slab 状态；不需要刷机或恢复分区。不要将带临时 root helper 的
状态用于日常使用或金融应用。

## 许可

TimerRoot **原创代码、脚本和文档采用社区制定的 MIT + NO CLAUDE 许可证
（MITNC-1.0，`LicenseRef-MITNC-1.0`）**：见 `LICENSE`（Copyright (c) 2026
TimerRoot contributors）。它对未被排除的主体保留 MIT 式使用、修改、分发等
许可，但按第 2 条排除所定义的 Anthropic PBC 及其关联主体/系统。该许可证
**不是 OSI 认可的开源许可证**。官方冻结的原始文本保存在
`licenses/MITNC-1.0-upstream-license.txt`。

仓库同时包含第三方 GPL 组件，它们保留各自许可，不能被重新标为 MITNC-1.0：

- 修改后的 Wacom 适配源码及 `wacom-plant`/`wacom-perm`：**GPL-2.0-only**；
- 随 APK 原样分发的官方 KernelSU v3.3.2 LKM：**GPL-3.0**。

完整来源、版权及许可证见 `THIRD_PARTY_NOTICES.md`、`native/wacom/NOTICE.md`
和 `licenses/`。如果只需要仅含原创 MITNC 许可文件的仓库，应保留原创
Java/文档并移除 GPL 组件及其产物；那样 OS4.0.100.4 的 root 功能无法随
APK 分发。

## 上游研究致谢

woshigenm（CVE-2026-98260 / 99491，MIT）、YuKongA（旧计时器利用族）、
cl0925/CVE-2026-99491（GPL-2.0-only 的6.12 Wacom移植基础）、KernelSU
v3.3.2、Shizuku API 13.1.5。详见 `THIRD_PARTY_NOTICES.md`。
