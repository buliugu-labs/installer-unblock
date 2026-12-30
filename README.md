# installer-unblock

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

> 📦 收录于 [rooted-modules](https://github.com/buliugu-labs/rooted-modules) —— Android root 模块合集索引

**省流**：去掉 HyperOS/MIUI 安装器（`com.miui.packageinstaller`）那条"检测到涉诈风险应用……已禁止安装！"的硬拦截——安装按钮不再消失，走回正常"安全提醒 → 仍然安装"流程。Vector/Xposed 模块，作用域仅限安装器进程，不碰任何系统组件。

## 背景

HyperOS 安装器在 prepare 阶段会走自己的云端风控通道（加密缓存 `systemimp_cache` + Gson 反序列化），给待装应用下发 `CloudParams`：其中 `areaForbiddenInstall`（区域监管禁止安装）、`installNotAllow`、`riskDetailTip`、`useMiRiskyApp` 等字段命中即渲染红色拦截页、**移除安装按钮只留取消**。

这跟设置里的"安全守护"开关无关（关了照拦），也跟 guardprovider 病毒扫描、securitycenter 的反诈服务/provider 都无关——禁用它们全部无效，判决只认安装器自己解析出来的那份 `CloudParams`。

## 原理

钩住安装器进程内 Gson 的**全部**反序列化入口（混淆类 `com.google.gson.e` 的 k/l/m/g/h/i/j，以及 `com.google.gson.TypeAdapter.fromJson`/`fromJsonTree`），解析完成后递归清洗结果对象图里的风险字段：

- 置 null：`riskType`、`sourceRiskType`、`useMiRiskyApp`、`riskTypeExempt`、`areaForbiddenInstall`、`riskDetailTip`、`securityTip`
- 置 false：`isProhibitInstalling`、`prohibitInstalling`、`installNotAllow`

另加保险：`Virus`/`ExtraGuardVirusInfoEntity` 的 `isProhibitInstalling()` 恒 false、`Virus.setProhibitInstalling()` 强制存 false、`ApkInfo` 的反诈标签（`AppAntiLabel`）置空。

## 安装

```bash
adb install installerunblock.apk
adb shell su -c '/data/adb/modules/zygisk_vector/cli modules enable dev.buliugu.installerunblock'
adb shell su -c '/data/adb/modules/zygisk_vector/cli scope add dev.buliugu.installerunblock com.miui.packageinstaller'
adb shell am force-stop com.miui.packageinstaller
```

（LSPosed 同理：启用模块 + 作用域勾 `com.miui.packageinstaller`。）

## 验证

- Xiaomi 13 Pro（HyperOS 4 / Android 17），安装器 5.5.9.0.0-20261119
- Xiaomi Pad 7 Pro（P7P），安装器 5.5.9.0.2-20261208P：基线同样拦截（只剩取消安装）；装模块后拦截页消失、"继续安装"按钮回归——5.5.9.x 两条 build 混淆名一致，钩子全命中
- 靶子 FlClash 0.9.7（13P 实测端到端）：拦截页消失 → 正常"安全提醒/未验证应用提醒"弹窗 → "仍然安装" → **完成**
- 调查期间禁用过的系统组件（guardprovider 扫描服务、securitycenter 反诈服务与 provider）已全部恢复启用，仅靠本模块即生效

## 局限

- 安装器混淆名（`com.google.gson.e` 的方法字母等）随版本更新可能变化；届时钩子静默失效，需重新反编译适配
- 只影响安装器进程内的判决渲染，不修改系统组件、不改 hosts、不拦网络
- 非官方手段，风控判定本身仍在云端；本模块只是让安装器"看不见"判决

---

署名：buliugu-labs × Qwen4-35B
