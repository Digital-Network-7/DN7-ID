# DN7 ID

第七网络的统一身份认证服务。用户在一个账号中心管理资料、验证方式和登录设备。应用通过 OpenID Connect（OIDC）接入，DN7 ID 验证账号和会话。内部应用自行决定业务权限，授权应用可在 DN7 ID 设置登录准入条件。

[应用接入指南](docs/应用接入指南.md) · [接口索引](docs/接口索引.md) · [部署与运维](docs/部署与运维.md)

## 选择接入方式

目前支持能在后端保管客户端密钥的网站。两类应用都使用授权码流程和 PKCE（S256）。接入方式由管理员创建应用时指定，与网站域名无关。

| | 内部应用 | 授权应用 |
| --- | --- | --- |
| 适用场景 | 支持统一登录、退出与实时鉴权的自有服务 | 使用通用 OIDC 插件或独立管理会话的网站 |
| 登录与资料 | 可自动单点登录，按申请范围自动授权 | 用户主动登录，首次使用及申请新资料时确认授权 |
| 用户关联 | 永久数字 ID，`sub` 为十进制字符串 | 使用 `(iss, sub)`，`sub` 为站点专属标识 |
| 身份组 | 用户资料和有效令牌内省含当前 `groups`、`is_system_admin`。正式凭据另可读取全部组目录 | 仅获得准入结果，不提供组明细 |
| 退出 | 正式接入经确认后统一退出，本地调试仅退出本应用 | 仅退出该网站的本地会话 |
| 发现文档 | `/.well-known/openid-configuration` | `/oidc/.well-known/openid-configuration` |

用户可以用密码或通行密钥登录。每把通行密钥默认保留验证器这一步，用户可单独为正常登录开启豁免。账号中心按操作风险确认身份。修改密码等敏感操作每次都需验证，可用已绑定的通行密钥，或使用当前密码及已启用的动态验证码。详见[本人验证规则](docs/接口索引.md#本人验证)。

界面和邮件支持简中、繁中、英、日、韩、法、德、西、葡、俄。页面始终跟随当前浏览器的语言和时区，账号不保存手动设置。安全通知使用收件人最近一次登录后使用的浏览器语言。

内部应用按 `groups.changed` 刷新业务权限，按 `access.changed` 复核账号和应用的平台资格。用户离线时可通过 `GET /api/v1/app/users/{id}/access` 核对准入，无需访问令牌。详见[接入指南](docs/应用接入指南.md)。

DN7 Distribution 只需登记一个内部应用。下载保持公开，管理页面及管理 API 每次先验证令牌，再由应用要求 `is_system_admin=true` 或匹配指定业务组 UUID。从 v0.1.3 或更早版本升级时，迁移 0021 会移除内部应用的身份组准入条件，请先在应用后端落实权限检查。授权应用的准入策略保持不变。

**v0.1.14**　内部应用使用永久服务标识，独立配置登录、调用和提供服务。新增应用令牌、实例管理、用户委托和应用事件恢复。升级前先核对 ID 映射，运行 0029–0031 迁移。[升级清单](docs/protocol/migration-0.1.14.md) · [OpenAPI](docs/protocol/openapi.json) · [在线应用身份协议](https://id.dn7.cn/docs?type=internal#protocol)

**v0.1.13**　[内部应用 SDK](docs/内部应用SDK.md) 支持配置预检、并行回调状态读取、暂停退出后转官方确认和同源会话同步。改进登录高峰处理、二次验证及邮件限额，账号紧急退出和清除凭据分开操作。升级前请核对[密钥文件权限、数据库授权与入口代理](docs/部署与运维.md#升级前后的必检项)。

**v0.1.12**　[内部应用 Rust SDK](docs/内部应用SDK.md) 新增整页票据登录与退出、浏览器会话绑定和发现文档校验，区分无权限、登录失效和临时故障。更新听音提示、局域网调试确认及[高峰限流与告警](docs/部署与运维.md#容量告警与限流)。从 v0.1.11 升级无需数据库迁移。

**v0.1.11**　内部应用可在自己的界面确认全域退出。浏览器统一加载[在线 SDK](https://id.dn7.cn/dn7-id.js)，后端可选 [Rust SDK](sdk/rust)。[技术文档](https://id.dn7.cn/docs?type=internal)提供初始化代码和匿名交互模拟。升级请核对[迁移清单](docs/内部应用迁移.md)，无需数据库迁移。

**v0.1.10**　[内部应用 SDK](docs/内部应用SDK.md) 支持自定义登录和注册表单，保留静默认证和官方小窗。查看[在线指南](https://id.dn7.cn/docs?type=internal#sdk)和 [Rust 示例](examples/dn7-internal.rs)。从 v0.1.9 升级无需数据库迁移，请先复核已登记的 DN7 回调来源，仅向完全信任的页面提供自定义登录。

**v0.1.9 升级提示**　内部应用支持[静默认证及嵌入式登录](docs/内部应用SDK.md)。修复受限运行角色授权，新增调试确认、管理员复核和分层限流。升级需执行迁移 0028，内置备份工具已移除。详见[安装说明](docs/安装发行包.md)。

**v0.1.7 升级提示**　系统管理员支持多人，DN7-ID 管理员仅处理普通用户。内部应用须将旧管理字段切换至 `is_system_admin` 或指定的身份组 UUID。通行密钥登录使用记住我的会话时长。请先阅读[迁移说明](docs/安装发行包.md)。

**v0.1.6 升级提示**　身份组只使用系统生成的 UUID。组目录和用户身份组仅返回 `id` 与 `name`，请移除对 `code` 的依赖。管理员为唯一内置组。升级前请核对接入应用使用的 UUID 并阅读[迁移说明](docs/安装发行包.md)。

需要本地联调时，在应用卡片的「管理凭据」中启用单独的[本地调试凭据](docs/应用接入指南.md#本地调试)。使用真实账号、预登记的本地 HTTPS 回调和只读基础范围，调试密钥与正式密钥分开保管。

## 手机主屏幕

在手机浏览器打开部署后的 HTTPS 账号中心，从分享菜单选择「添加到主屏幕」，如有「作为网页 App 打开」选项请开启。图标始终打开 `/account/`，不携带安装时的链接参数。登录和管理操作需要联网，客户端不额外缓存账号资料或授权响应。

## 下载与发布

从 [GitHub Releases](https://github.com/Digital-Network-7/DN7-ID/releases) 或 [DN7 分发站](https://dist.dn7.cn/dn7-id/) 下载 Linux `x86_64` 或 `aarch64` 单文件可执行程序。前端和数据库迁移已内嵌，无需解压。按 `uname -m` 选择架构，核对 SHA-256 后执行 `chmod +x <文件名>` 和 `./<文件名> --version`。启动服务仍需 PostgreSQL、Redis 和身份密钥，详见[安装说明](docs/安装发行包.md)。

- `Package DN7 ID` 在推送与 `Cargo.toml`、`web/package.json` 版本一致的 `vX.Y.Z` 标签时发布。两个架构都通过静态链接检查和独立启动测试后，工作流创建 GitHub Release，并将原始附件作为一个批次同步至 `dn7-id`。预发布版进入 `preview` 通道。主分支在依赖或构建配置变化时检查元数据并预热依赖缓存。标签构建一次前端，两个架构分别验证摘要、运行测试和编译程序。手动运行只做验证。
- 同步使用 GitHub Actions 仓库密钥 `DN7_DISTRIBUTION_KEY`，仅需该项目的 `upload`、`publish` 权限。手动发布 GitHub Release 时也要附带两个可执行文件。附件命名为 `dn7-id-<标签>-linux-<架构>`，标签保留 `v`。
- 同步中断时，在 Actions 中选择 `Sync release to DN7 Distribution`，从 `main` 运行并输入已发布的完整标签。系统校验文件大小、SHA-256 和发布签名。已发布内容不能覆盖，修订时请使用新版本号。

## 本地启动

准备 Rust 1.90 或更新版本、OpenSSL 开发库、Node.js 24、npm、PostgreSQL 17 和 Redis 7.4。以下命令适用于 macOS 和 Linux，请使用普通用户，在仓库根目录执行。

```sh
npm --prefix web ci
npm --prefix web run build

export DN7_LOCAL_PG="$(pg_config --bindir)"
export DN7_LOCAL_REDIS="$(command -v redis-server)"
cargo run --locked --example dn7-local
```

`DN7_LOCAL_PG` 应指向含 `initdb` 和 `pg_ctl` 的 PostgreSQL 17 目录，`DN7_LOCAL_REDIS` 应指向 `redis-server` 可执行文件。如果系统安装了多个版本，请直接指定绝对路径。

1. 启动器在本机启动独立的 PostgreSQL 和 Redis，分别使用端口 `56273` 和 `56274`。身份服务监听 `127.0.0.1:17170`。
2. 打开 [DN7 ID](http://localhost:17170/)，在本机读取 `.local/development/bootstrap.txt` 的一次性初始凭据，绑定验证器并创建首位管理员。系统没有默认密码。
3. 从[账号中心](http://localhost:17170/account/)管理个人资料、验证器、通行密钥、设备与关联应用。从[管理后台](http://localhost:17170/admin/)管理用户、应用、身份组、账号申诉和安全记录。
4. 按 Ctrl+C 停止服务。开发数据库和身份密钥保留在 `.local/development/`。本地启动器不发送邮件，邮件相关流程需另行配置 SMTP。

### 接入联调

启动后打开[技术文档](http://localhost:17170/docs)，选择应用类型即可查看当前环境的签发方、端点和请求示例。也可以直接检查服务与模拟接口。

```sh
curl -fsS http://localhost:17170/healthz
curl -fsS http://localhost:17170/api/v1/mock
```

模拟接口无需登录，只返回示例响应，不读取真实用户数据、不签发有效令牌。请勿向它发送凭据。

## 开发与测试

| 目录 | 内容 |
| --- | --- |
| [src/](src/) | Rust、Axum 和 Tokio 服务，包含认证、会话、OIDC、风控与后台接口 |
| [web/src/](web/src/) | React、TypeScript 和 Vite 前端，包含认证页面、账号中心与管理后台 |
| [migrations/](migrations/) | 服务启动时由 SQLx 执行的 PostgreSQL 迁移 |
| [tests/](tests/) · [web/tests/](web/tests/) | 后端业务流程与前端交互测试 |

安装前端依赖后，在仓库根目录运行常规检查。

```sh
npm --prefix web test
cargo test --locked
```

需要独立数据库和 Redis 的集成测试默认跳过。运行前须准备隔离的本机测试实例，配置 `TEST_DATABASE_URL` 和 `TEST_REDIS_URL`。部分用例还需要 PostgreSQL 客户端工具及已构建的前端。不要连接生产库或日常使用的开发库。

## 部署与配置

正式签发方为 `https://id.dn7.cn` 和 `https://id.dn7.cn/oidc`。本地开发使用 `localhost`。正式部署请按[部署与运维](docs/部署与运维.md)配置 Docker Compose、HTTPS、邮件和密钥。自 v0.1.5 起，生产库迁移与运行必须分开授权，并显式配置入口代理或直连模式。

仓库提供 [.env.example](.env.example) 和部署模板。每个环境独立生成凭据。请勿提交实际的 `.env`、`.local/`、`secrets/`、备份、日志、用户资料或测试数据。
