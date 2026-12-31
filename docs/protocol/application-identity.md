# 应用身份协议 v1

适用于 DN7-ID v0.1.14 及兼容版本。[接口定义](openapi.json) · [测试数据](examples.json) · [服务发现](service-discovery.md)

## 注册、签发和续领

1. 从可信部署配置读取签发方，生产为 `https://id.dn7.cn`。校对根发现文档中的 `issuer`、`jwks_uri` 和 `dn7_application_token_endpoint`。只接受已配置签发方的密钥，忽略来路不明的密钥地址。
2. 使用本应用后端凭据，以 HTTP Basic 访问 `/api/v1/app/`。用户名、密钥分别按表单规则编码后用一个冒号连接，再做 Base64。浏览器不能保存或发送这组密钥。已启用的内部应用可读取目录。实际签发还要求来源开启调用服务、目标开启提供服务。
3. 每个部署实例在本地生成独立的 P-256 密钥，私钥存入仅服务账号可读的持久存储。重建同一实例时恢复其密钥与实例 ID。扩容时使用新的实例。不要复制含私钥的镜像。使用 `service_key` 找到目标，选取双方都支持的协议版本。
4. `POST /api/v1/app/token`，表单 `grant_type=client_credentials`、单个 `resource`、`protocol_version`，可选 `instance_name`（至多 64 字符）及 `instance_id`。需同时发送 Basic 和下述 DPoP。首发省略 ID，ID 根据实际凭据和公钥指纹原子登记，同一把密钥不会重复注册。每个实际凭据最多 256 个未撤销实例。返回 `token_type=DPoP`、`access_token`、`instance_id`、`resource`、`expires_in`、`renew_after`。持久化返回的实例 ID。
5. 正式令牌最长 86400 秒，剩余 3600 秒时用同一实例、全新证明重新签发。调试令牌同时受两端调试有效期限制。`renew_after=0` 时避免立即循环申请，先核对调试期限。按目标、环境、实例和协议版本隔离缓存。临时故障在期限内退避，失效后停止调用。没有用户刷新令牌。
6. 主动退役使用 `POST /api/v1/app/instances/retire`，表单 `instance_id`，附同一实例生成的新 DPoP。系统管理员可在后台撤销单个实例。30 天未申请令牌的实例标记为长期离线。撤销后禁止 SDK 自动重建。共享应用密钥也可能失效时，应执行整应用紧急撤销并替换部署凭据。

## 持有证明及业务核验

采用 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) 的 DPoP。签发及退役时每次只带一个 `DPoP` 头，最多 4096 字节。JWT 头仅使用 `typ=dpop+jwt`、`alg=ES256`、`jwk`。公钥包含 `kty=EC`、`crv=P-256`、`x`、`y`，坐标是无填充 Base64URL 编码的 32 字节。载荷含唯一 `jti`（16 至 128 个可见 ASCII 字符）、`htm=POST`、精确的公开端点绝对地址 `htu`（去掉查询和片段）及秒级 `iat`。时钟容差 60 秒。ID 对同一指纹和编号保存 125 秒去重记录。失败重试重新签名。

目标收到 `Authorization: DPoP <access_token>` 和独立的业务请求证明时，逐项检查以下内容。

- 使用可信签发方的 JWKS 验证 `at+jwt`、RS256、`kid`、签名和时效，`iss` 精确匹配。`sub` 与 `application_id` 为来源正式身份，`client_id` 为发起请求的实际凭据。`aud` 为目标唯一资源。`target_client_id` 标识目标实际凭据。核对 `environment`、`instance_id`、`protocol_version`、`jti`、`iat`、`exp`。
- `security_version` 与 `target_security_version` 分别对应来源和目标应用。`credential_version` 与 `target_credential_version` 对应两端实际凭据。校验有效版本、启用标记、能力、实例撤销记录及 `cnf.jkt`。指纹按 [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) 的公钥成员计算。
- 校验当前请求的 ES256 证明、方法、公开 URL、时间、唯一编号及 `ath`，后者是对访问令牌 ASCII 字节做 SHA-256 后的无填充 Base64URL。公钥指纹须与 `cnf.jkt` 一致。跨实例共享防重放状态。请求体、来源和业务操作还需由目标单独核验。
- 高风险请求及调试环境使用目标自身的 Basic 向 `POST /api/v1/app/token/introspect` 提交表单 `token`。仅匹配的有效目标返回 `active=true` 及声明。收到 `active=false` 停止使用。不可用时暂停依赖实时核验的操作。内省不代替逐次请求的 DPoP 校验。

## 内置身份及撤销

DN7-ID 以固定 `dn7_identity`、`service_key=id` 和 `builtin=true` 识别。系统内部按需生成实例证明并使用共同签发逻辑。没有管理员可复制的共享密钥，也不绑定个人账号。受管实例密钥用安装身份加密持久保存。单实例默认使用 `primary`，多实例按部署设置稳定且不同的 `DN7_ID_INSTANCE`。重建同一实例应保留该设置。紧急撤销推进安全版本并替换后续使用的托管实例凭据。

常规凭据轮换留有最长一小时交接期，已签发应用令牌继续在各自有效期内使用。紧急撤销使旧版本失效，同时轮换共享密钥、停用调试及撤销用户授权。单实例撤销仅使该实例失效。离线服务恢复前可能尚未看到变更，按[离线边界](service-discovery.md)执行。

`invalid_client` 请核对凭据与环境，`invalid_dpop_proof` 检查密钥、时钟和地址，`access_denied` 检查目标、能力、实例与环境，`protocol_incompatible` 更新协议，`rate_limited` 退避。应用令牌没有用户资料或业务权限。
