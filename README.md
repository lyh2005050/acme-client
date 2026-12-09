# ACME 证书客户端（安卓）

Kotlin 手写的 ACME v2（RFC 8555）客户端，通过 **DNS-01** 校验向 Let's Encrypt 申请免费证书。
不依赖 acme4j（其安卓侧硬依赖 `java.net.http`，不可用），网络层只用 `HttpURLConnection`，CSR 由 BouncyCastle 生成。

## 功能

- 账户密钥 ECDSA P-256，ES256 JWS 签名（RFC 7638 指纹）
- 注册账户 → 下单 → DNS-01 挑战 → 生成 CSR（含 SAN 扩展）→ finalize → 下载证书链
- Let's Encrypt **staging / prod** 一键切换
- 申请结果（私钥 PEM + 证书链 PEM）一键复制到剪贴板

## 使用流程

1. 填写域名，多个用逗号分隔，例如 `a.example.com, b.example.com`
2. 选择环境：**staging**（测试用，证书不被浏览器信任）或 **prod**（正式签发）
3. 点「开始」，App 列出每条 `_acme-challenge.<域名>` 对应的 TXT 记录名和 TXT 值
4. 到 DNS 控制台（华为云等）**手动添加**这些 TXT 记录
5. 回 App 点「继续校验」，App 自动轮询授权与订单状态（超时 5 分钟）
6. 签发成功后点「复制」，得到私钥和证书链 PEM，再部署到服务器 / CDN / 边缘节点

## 限制与说明

- **仅 DNS-01**：手机处于 NAT 内网，HTTP-01、TLS-ALPN-01 都不具备可达条件。
- **手动加记录**：未接云厂商 DNS API，TXT 记录需要自己去控制台添加；App 只负责展示值和轮询校验。
- 暂不支持通配符 `*.example.com`（需要时可在挑战解析处扩展）。
- 私钥与证书只保留在本次会话和剪贴板，App 不做持久化保管；拿到后请自行妥善保存。
- 先用 **staging** 跑通全流程，确认无误再切 **prod**，避免触发 LE 正式环境限流。

## 构建

环境要求：JDK 17、Android SDK（compileSdk 36）、Gradle 8.13（wrapper 自带）。

```bash
./gradlew :app:assembleRelease   # 正式签名包
./gradlew :app:assembleDebug     # 调试包
```

产物路径：`app/build/outputs/apk/release/app-release.apk`

## 签名信息

签名凭据**不写进仓库**。工程根目录放一个 `keystore.properties`（已在 `.gitignore` 中排除），构建时自动读取：

```properties
storeFile=../acme-release.jks
storePassword=你的密码
keyAlias=你的别名
keyPassword=你的密码
```

也可以用环境变量：`ACME_STORE_FILE`、`ACME_STORE_PASSWORD`、`ACME_KEY_ALIAS`、`ACME_KEY_PASSWORD`。

没有提供凭据时，`assembleRelease` 仍可跑通，只是产出 **unsigned** 包，供 clone 后用自己的密钥签名。

**keystore 必须长期保存**：以后升级同一个 App 必须用同一份密钥签名，丢了就无法覆盖安装，只能卸载重装。
另外这是自签名证书，不是 CA 签发，属于正常现象——Android 只要求签名一致，不要求 CA 可信。

## 目录结构

| 文件 | 作用 |
| --- | --- |
| `app/src/main/java/com/example/acmeclient/AcmeClient.kt` | ACME 协议层：目录、账户、JWS、挑战、CSR、轮询 |
| `app/src/main/java/com/example/acmeclient/MainActivity.kt` | 界面与两段式流程编排、结果复制 |
| `app/src/main/res/layout/activity_main.xml` | 界面布局 |

## 安全提示

- 私钥等同站点身份，不要泄露、不要提交到公开仓库。
- **签名密钥同样要保密**，泄露后别人可以签发冒充你的更新包。
- 本工程未在真机/模拟器完成过完整签发联调，首次使用请先在 staging 环境验证 ES256 签名、CSR 与订单状态流转。

## 贡献者

- **lyh2005050** — 开发与维护
- **Status Bot**（`github-actions[bot]`）— 自动应答议题与拉取请求、每周维护 [STATUS.md](STATUS.md)

> GitHub 的贡献者统计会过滤 bot 账号，所以机器人的提交不会计入右侧 Contributors 数字。此处为人工登记。
