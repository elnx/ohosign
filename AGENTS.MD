# CLAUDE.md

本项目是 OpenHarmony HAP 签名工具的 Go 实现。

## 项目结构

- `main.go` - CLI 入口，使用 cobra 定义命令（dump/adjust/sign/auto/update）
- `sign.go` - 资源更新（updateCertificate/updatePermissionDefinitions）
- `auto_sign.go` - 一键签名工作流（AutoSignHap/generateProfile），复用 AdjustProfile 处理 MDM/APL/ACL
- `profile.go` - Profile 结构体定义、dumpProfile、AdjustProfile（含 MDM 检测/APL 提升/ACL 过滤）、InsertPermsToHap
- `permission.go` - 权限定义加载和模糊匹配（MapPermission）
- `java.go` - Java 调用封装（runJava/runFastDumpHap）
- `embed.go` - embed.FS 资源提取逻辑

## 关键常量

- 默认签名密钥库: `keystore.p12`（`open_app` 签 HAP，`open_profile` 签 profile；profile 类型不影响密钥）
- `OpenHarmony.p12`: 仅 `update` 生成 `oh_app.cer` 时使用
- `auto` 环境变量: `OHOSIGN_APL`（初始 APL，默认 normal；同时推导 app-feature）、`OHOSIGN_APP_FEATURE`（覆盖 app-feature）
- 默认密码: `123456`
- 签名算法: `SHA256withECDSA` / `SHA384withECDSA`
- APL 级别: `normal`, `system_basic`, `system_core`
- 分发类型: `app_gallery`, `enterprise`, `enterprise_normal`, `enterprise_mdm`, `os_integration` 等

## 权限签名逻辑

AdjustProfile 处理权限的规则（对齐 OHOS `permission_manager.cpp` 的 `IsAclSatisfied` / `IsPermAvailableRangeSatisfied`）：

- `provisionEnable=true` 的权限：加入 `acls.allowed-acls`，通过 ACL 授权
- `provisionEnable=false` 的权限：不加入 ACL，靠提升 app APL 到权限要求级别来授权
- `availableType=MDM` 的权限：自动设置 `app-distribution-type` 为 `enterprise_mdm`，并将 profile `type` 改为 `debug`（shell 安装限制：`bundle_install_checker.cpp:535` 拒绝 release 类型的 enterprise 包通过 hdc 安装）
- `permissions.restricted-permissions` 字段在安装链路中不被消费，无需填写

## appIdentifier

`auto` 生成 profile 时 `bundle-info.app-identifier` 的取值顺序：

1. `-i/--app-identifier` 显式指定
2. HAP 内已有 profile 的 `app-identifier`（FastDumpHap 读取，未签名包读取失败即回退）
3. 由 `bundleName` 的 SHA-256 前 8 字节对 10^19 取模（十进制，最多 19 位）

不使用时间戳：appIdentifier 是应用唯一标识，OH 侧升级校验要求新旧 appIdentifier 或 appId 相同（`base_bundle_installer.cpp:3436`），重复签名必须稳定。

## 构建

```bash
make build          # 更新权限定义 + 当前平台 → bin/ohosign
make dist           # 更新权限定义 + 交叉编译 linux/darwin/windows → dist/
make sign-tool      # hap-sign-tool CLI → bin/hap-sign-tool
make update-perms   # 单独刷新权限定义（build/dist 已自动执行）
make run ARGS="..." # 直接运行
make fmt            # gofmt
make clean          # 删除 bin/ 和 dist/
```

## 嵌入资源

`resources/` 中实际通过 `//go:embed` 嵌入二进制的资源：
- `permission_definitions.json` - 权限定义
- `keystore.p12` / `OpenHarmony.p12` - 密钥库
- `oh_app.cer` / `open_app.cer` / `open_profile.cer` / `root_ca.cer` / `sub_ca.cer` - 证书

`hap-sign-tool.jar`、`FastDumpHap.class`、`OpenHarmonyProfile*.pem` 仅用于测试/对照，不进入二进制。

资源首次使用时提取到缓存目录（可执行文件同级或系统缓存）。

## 代码规范

- 不使用注释（除非明确要求）
- 错误处理使用 `fmt.Errorf("...: %w", err)` 包装
- CLI 使用 cobra 框架
- 资源提取使用 sync.Once 懒加载缓存
