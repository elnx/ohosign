# 纯 Go hap-sign-tool 风险与验证记录

本文记录 `hapsigntool/` 与 `cmd/hap-sign-tool` 替代上游 Java `hap-sign-tool.jar` 时的已知差异、风险和实测结果。

## 1. 已验证的兼容性

- Go `sign-profile` → Java `verify-profile`：通过。
- Java `sign-profile` → Go `VerifyProfileFile`：通过。
- Go `sign-app`（含 `signCode=1`、`permSign=1`）→ Java `verify-app`：通过。
- Java `sign-app` → Go `VerifyAppFile`：通过。
- 同一输入下，Go 与 Java 输出的 ZIP 条目顺序、数据偏移、`.pages.info` 内容逐字节一致（`zxc.hap`、`enter.hap`、`entry-default-unsigned.hap`）。
- code sign block 的 `dataSize`、Merkle tree 长度/偏移/root、native lib 列表与 Java 输出一致；差异仅为 ECDSA 签名本身。
- 运行期无 Java：`env -i PATH=/nonexistent ohosign auto ...` 可正常签名。

## 2. 设备实测

设备：一台 OpenHarmony API 26 真机（具体型号、序列号与系统版本不在仓库内记录）。

全部 HAP 使用 `ohosign auto` 重新签名后安装、启动：

| 输入 | bundleName | 请求权限 | 安装 | 启动 |
|---|---|---|---|---|
| `zxc.hap` | com.example.ddkpoc | ACCESS_DDK_SCSI_PERIPHERAL, ACCESS_EXTENSIONAL_DEVICE_DRIVER | OK | OK |
| `enter.hap` | com.example.dlptest | ENTERPRISE_GET_DEVICE_INFO | OK | OK |
| `entry-default-unsigned.hap` | com.example.ddkpoc | ACCESS_DDK_SCSI_PERIPHERAL, ACCESS_EXTENSIONAL_DEVICE_DRIVER | OK | OK |
| `entry-default-unsigned-signed.hap` | com.example.ddkpoc | 同上 | OK | OK |
| `attacker-signed.hap` | com.example.dlpsbxprobe | ACCESS_DLP_FILE | OK | OK |
| `resources/entry-default-signed.hap` | com.example.fsprobe | ACCESS_SEARCH_SERVICE, START_ABILITIES_FROM_BACKGROUND, GET_BUNDLE_INFO_PRIVILEGED | OK | OK |
| `resources/entry-default-sysbasic-signed.hap` | com.poc.dhboverwrite | BACKUP | OK | OK |
| `dist/a.hap` | com.example.dlpsbxprobe | ACCESS_DLP_FILE | OK | OK |

安装命令：

```bash
ohosign auto <input.hap> -o <signed.hap>
hdc install -r <signed.hap>
hdc shell "aa start -b <bundleName> -a EntryAbility"
```

## 3. 风险清单

### R1. page-info V2 fs-verity descriptor 布局与 C++ 实现不一致

Java 实现的 `getDiscByteCsv2` 把 `csVersion=2` 放在 offset 255；C++ `GetByteForGenerateDigestCsv2` 放在 offset 247。
当前 Go 实现跟随 Java 布局。Java `verify-app` 不校验 page-info 签名，因此差分测试无法发现该差异。
**影响**：设备侧若严格校验 V2 descriptor，可能拒绝 code sign。
**缓解**：在目标设备上验证带 `.so` 的 HAP 运行；如需对齐 C++，切换 `fsVerityDescriptor` 的 V2 尾部布局并重新做设备测试。

### R2. 权限签名块只生成、未做上游交叉校验

内嵌 `resources/hap-sign-tool.jar` 为 2024 年版本，尚不支持 `permSign`，因此无法用该 jar 对比权限签名块。Go 实现按当前 Java 源码移植。
**影响**：权限签名块格式/签名错误可能只在设备侧暴露。
**缓解**：用支持 `permSign` 的新版 jar 或 C++ 工具做一次字节级对比；设备安装测试暂未发现拒绝。

### R3. Go `VerifyAppFile` 的校验范围小于设备

当前 Go 校验：主签名块、内容 digest、profile 签名/证书链、code sign block 的 HAP fs-verity 与 native lib 签名。
未校验：page-info V2 签名、权限签名块、profile 证书与签名证书的 subject/serial 一致性。
**影响**：`verify-app` 成功不等于设备一定接受。
**缓解**：安装验收以 `hdc install` 为准；后续补齐这些校验。

### R4. ZIP64 不支持

`writeZip` 检测到 ZIP64 会返回明确错误，不会输出损坏文件。
**影响**：超过 4 GiB 或条目数超过 65535 的 HAP 无法签名。
**缓解**：后续基于 `archive/zip` 的 ZIP64 EOCD 重写实现。

### R5. HNP 内嵌 ELF 未签名

`CodeSigning` 目前只对 HAP 内 `libs/`、`.an` 条目生成 SignInfo，未展开 `hnp/*.hnp` 内的 ELF。
**影响**：含 HNP 的 HAP 可安装，但 HNP 内库缺少 code sign 信息，运行时可能被拒绝。
**缓解**：补齐 HNP 解包与 ELF 签名逻辑。

### R6. ELF/BIN、remoteSign、密钥/证书生成、resign、staple 未实现

CLI 对 `-inForm elf|bin`、`resign-enterprise-app`、`staple-app`、`validate-staple`、`generate-keypair`、`generate-csr`、`generate-ca`、`generate-cert` 会返回明确的不支持错误。
`generate-app-cert` / `generate-profile-cert` 已实现。

### R7. 仅支持 PKCS#12

JKS 密钥库未实现。PKCS#12 支持 3DES、RC2-40/128、PBES2(AES-CBC)，以及 SHA1/SHA256/HMAC-SHA256 组合；非常规 KDF/PRF 会报错。

### R8. 签名密钥本身不构成安全边界

OpenHarmony 上游 `OpenHarmony.p12` 以密码 `123456` 公开 Root CA、Application CA 等私钥。任何拿到仓库的人都能签发链到官方根的证书；`oh_app.cer` 即此类产物。该风险与上游一致，不是本实现引入的。

### R9. `ohosign auto` 的 profile/cert 绑定

`auto` 生成的 profile 内嵌 `open_app.cer` 整条 PEM 链，并使用 `open_app` 私钥签名 HAP。若替换 `keystore.p12` 或证书，需保证 profile 的 `distribution-certificate` 与 `appCertFile` 公钥一致，否则 `sign-app` 会拒绝。

`sign profile`/`sign hap` 与 `auto` 使用同一签名身份：`open_profile` 签 profile、`open_app` 签 HAP；profile 类型（debug/release）不影响密钥选择，debug profile 的设备安装验证见第 2 节。

### R10. 内存占用

签名/验签会整体读入 HAP；超大 HAP 的内存占用与文件大小同阶。当前工具定位是开发/测试签名，未做流式处理。
