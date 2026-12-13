# Lenovo TB8703N · Android 16 / Linux 6.12

本仓库维护 Lenovo TB8703N 的 Android repo 清单和平台补丁。Android 部分基于 LineageOS 23.0 和 AOSP `android-16.0.0_r1`。Linux 6.12、lk2nd、libcamera、设备树和 Vulkan 代码使用 `tb8703n/6.12-mainline` 分支的固定提交。

| 清单 | 项目路径 | 用途 |
| --- | ---: | --- |
| [default.xml](default.xml) | 1,136 | 公开源码、Android 上游基线与 14 个项目的补丁 |
| [release.xml](release.xml) | 1,140 | 公开源码、两个 vendor 仓库、GCC 和脱敏后的 M248 镜像 |
| [developer.xml](developer.xml) | 1,140 | 在公开源码上加入受限的设备和平台 vendor、AArch64 交叉工具链及开发镜像输入 |

公开清单适合查阅和继续开发。生成完整的设备启动镜像还需要授权的厂商文件和本机开发输入。公开镜像和校验和由 release.xml 指向的独立仓库提供。

## 同步公开源码

在 Linux 上准备好 Git 和 Android repo 工具，使用空目录。

```bash
repo init -u https://github.com/Xboxpig/android_manifest_tb8703n.git \
  -b tb8703n/6.12-mainline -m default.xml --depth=1 --no-clone-bundle
repo sync -c --no-tags --no-clone-bundle -j4 --fail-fast
python3 .repo/manifests/tools/apply.py --check
python3 .repo/manifests/tools/apply.py
```

只查阅内核、引导程序和相机源码时，可在 `repo init` 中加上 `-g tb8703n-mainline`，然后同步即可。这种精简检出不包含平台补丁需要的全部项目。

## 仓库与路径

| Android 工作区路径 | GitHub |
| --- | --- |
| `TB8703/linux-msm8953-mainline` | [Linux 6.12 与设备树](https://github.com/Xboxpig/linux-msm8953-mainline/tree/tb8703n/6.12-mainline) |
| `TB8703/lk2nd` | [lk2nd](https://github.com/Xboxpig/lk2nd/tree/tb8703n/6.12-mainline) |
| `TB8703/libcamera-work/libcamera` | [libcamera 与 Android HAL3](https://github.com/Xboxpig/libcamera/tree/tb8703n/6.12-mainline) |
| `device/lenovo/TB8703N` | [产品配置与启动镜像规则](https://github.com/Xboxpig/android_device_lenovo_TB8703N/tree/tb8703n/6.12-mainline) |
| `device/lenovo/msm8953-common` | [MSM8953 公共设备配置](https://github.com/Xboxpig/android_device_lenovo_msm8953-common/tree/tb8703n/6.12-mainline) |
| `vendor/tb8703n-vulkan` | [Adreno 5xx Vulkan 驱动与测试工具](https://github.com/Xboxpig/android_vendor_tb8703n-vulkan/tree/tb8703n/6.12-mainline) |

## 平台补丁

[patches/index.json](patches/index.json) 记录上游 Git 提交、补丁 SHA-256 和应用后的 Git tree ID。改动涉及图形栈、系统服务、硬件接口、ADB、存储和构建配置。公共补丁不包含任何开发机的 ADB 公钥。

工具会先核对所有项目的 HEAD、补丁校验和及可应用性，再写入工作区。已应用的补丁会跳过。补丁作为工作区变更保留，重新同步前请先保存需要保留的开发改动。更新版本时请同时更新 [Android 清单](snippets/android.xml)、对应补丁及索引。

## 同步公开发布版

在空目录将 `repo init` 的 `-m default.xml` 改成 `-m release.xml`，然后执行相同的同步和平台补丁命令。

厂商文件使用两个原 vendor 仓库的 `tb8703n/6.12-mainline` 分支。GCC 使用原工具链仓库的 `tb8703n/6.12-mainline-public` 分支。镜像由 Linux 仓库的 `tb8703n/m248-public-boot` 分支提供。

公开镜像位于 `TB8703/release/images/tb8703n-m248-public-boot.img`。使用 `(cd TB8703/release && sha256sum -c SHA256SUMS)` 验证镜像和构建产物。公开镜像使用重新编译的 6.12 内核，并已移除预置 ADB 公钥和本机授权逻辑。已通过离线预检，尚未刷入实机验证。

下方的 `m bootimage` 复现原版 M248，仍使用 `developer.xml` 的历史打包输入。公开版提供已打包的镜像。

## 授权开发环境

开发清单需要 Git 凭据读取两个内部 vendor 仓库和私有镜像仓库。在另一个空目录执行以下命令。

```bash
repo init -u https://github.com/Xboxpig/android_manifest_tb8703n.git \
  -b tb8703n/6.12-mainline -m developer.xml --depth=1 --no-clone-bundle
repo sync -c --no-tags --no-clone-bundle -j4 --fail-fast
python3 .repo/manifests/tools/apply.py --developer --check
python3 .repo/manifests/tools/apply.py --developer
```

`--developer` 会核对基线镜像和六个 M248 输入文件的哈希，在内核工作区创建被 Git 忽略的相对符号链接。工具会保护已有文件。设备授权变更单独保存在私有仓库，不会自动应用。

## 启动镜像构建

使用 Linux x86-64 主机以及 Android 16 和内核构建所需的主机工具。以下命令在完整的授权开发工作区中执行。

```bash
source build/envsetup.sh
export LINEAGE_BUILD=TB8703N
lunch lineage_TB8703N bp2a userdebug
m -j1 bootimage
```

`m kernel` 生成拼接设备树的内核。通过 `BOARD_CUSTOM_BOOTIMG_MK` 接入的 `m bootimage` 使用 M246 基线 ramdisk、M248 相机库及对焦模块。目标路径为 `out/target/product/TB8703N/boot.img`。开发镜像带有本机调试授权信息，只供原开发设备使用。

本次基线已单独验证内核、设备树和镜像打包。完整 Android 工作区的端到端构建尚未完成。源码与各项目沿用原有的许可和版权声明。
