# 用户委托协议 v1

示例为 Desk 代表登录用户操作 Drive。所有 `/api/v1/app/delegations/` 路径使用 POST、JSON 和后端 Basic。传参和结构见 [OpenAPI](openapi.json)。目标服务负责资源、配额、操作权限和自己的 Cookie。

## 真实业务请求优先

1. 浏览器直接向目标服务的委托接口发起业务请求，使用凭据模式并携带 `X-DN7-App-ID`。目标仅允许登记过的精确来源，核对 Origin、绑定和 CSRF。应用 ID 仅选择委托关系。目标在本次请求内通过 `introspect` 验证会话，不额外发浏览器探测。
2. 缺少或自然过期时，目标生成独立的 32 字节随机值，按无填充 Base64URL 编成 `code_verifier`。将其保存在后端短时记录，绑定本浏览器、来源、目标、请求标识和回跳状态。返回其 ASCII 字节的 SHA-256 摘要作为 `code_challenge`（同样编码）。仅返回给预先核准的来源。不得把 verifier、应用密钥或用户访问令牌放入前端地址。
3. 来源应用以当前浏览器登录为准，核对来源、CSRF 和挑战状态。由后端调用 `create`，提供本应用自己的有效用户 `access_token`，目标正式 `target_id`、`origin`、不透明 `source_session_id`、`session_version`、`protocol_version` 及挑战值。来源会话标识使用 16 至 128 位 URL 安全随机字符。每个用户令牌族固定一个本地登录及版本。轮换用户令牌保持此关系，换号或重新登录使用新关系。
4. 来源把有效期 60 秒的 `code` 交给浏览器，由浏览器在原事务内提交给目标。目标验证原浏览器绑定，以目标凭据调用 `exchange`，提交 `code`、来源 `application_id`、精确 `origin` 和原始 `code_verifier`。只有目标可兑换，成功一次。收到 `active=true` 后，保存 `delegation_id`、来源、用户、环境、协议版本、来源站点和有效期。兑换结果不明时丢弃该事务，重新取得新的凭据。
5. 由目标服务设置独立的 HttpOnly、Secure、Path=/、无 Domain 的主机 Cookie。按同站场景选择 SameSite，跨站还须验证浏览器策略。Cookie 只引用一个不透明浏览器容器，服务端允许多条相互独立的来源与用户绑定。Desk 和 Mail 可以并存，切换用户不得复用旧绑定。不能读取、共享或复制 ID 的主站 Cookie。
6. 目标调用 `introspect`，发送 `delegation_id`、`application_id`、`origin`。无效返回 `active=false`。有效时校对用户与已绑定身份后再执行业务权限判断。浏览器无法设置 Cookie 时可在用户操作后打开官方页面重试一次，仍不可用则明确提示。仅安全、幂等或已有可靠去重的原请求可自动恢复一次。

## 来源登录核验

只有完全以 ID 令牌族作为本地登录的应用可留空 `source_verify_url`，退出前必须结束对应来源登录。独立登录必须登记公网可达的 `https://来源域名/api/dn7/session/verify`。目标仅向 ID 核验。ID 在兑换、重新授权和受保护请求内省时向来源发 POST。调用预算共 2 秒，不跟随重定向。

来源验证 `application/jwt` 请求体，头为 `typ=dn7-session-check+jwt`、RS256、`kid`。使用已配置 ID 签发方的 JWKS，验证 `iss`、`aud`（本环境实际客户端）、`htu`、`htm=POST`、`iat`、`exp`（20 秒）、唯一 `jti`、`environment`、`target_id`、`sub`（十进制用户 ID 字符串）、`source_session_id` 和 `session_version`。阻止重放。仅查本地登录记录，不递归调用 ID，也不再请求目标。

在 2048 字节内以 HTTP 200 JSON 返回 `request_id`（原 `jti`）及 `active`。有效时须含当前整数 `session_version`。明确失效或版本不符会终止该来源会话的委托。超时、非 200、响应过大、格式错误及标识不符均返回 503 并保留记录。暂停本次操作，恢复后重新核验。用户委托无离线放行期。

## 结束和恢复

| 情形 | 操作 | 后续处理 |
| --- | --- | --- |
| 目标单条会话结束 | 目标以与内省相同参数调用 `revoke` | 仅结束此绑定 |
| 仅退出来源 | 来源后端调用 `revoke-session`，提交原 `source_session_id` 和 `session_version`。先停用本地登录，可靠重试通知 | 此次来源登录的全部委托结束，其他来源继续 |
| 全域退出或用户令牌族撤销 | ID 级联终止绑定并通知目标 | 仅在已有有效新登录时可按普通流程恢复 |
| 主动撤销 | 用户在 ID 账号中心的内部应用下撤销委托 | 按用户、来源、目标和环境持久停用，清除 Cookie、重新登录和换设备都不会恢复 |
| 业务权限不足或来源不符 | 停止当前操作 | 不尝试通过重新登录获得权限 |

收到 `delegation_revoked` 立即停止自动重试。用户主动点击重新授权后，来源后端用与 `create` 相同的请求调用 `authorize`，在官方窗口或整页打开返回的 `url`。授权请求仅在原 ID 用户和会话中有效，5 分钟过期。GET 仅预览，必须由本人 POST 确认。取消仍保持撤销。窗口可向确切来源发送 `dn7.delegation.confirmed`。来源需校验消息 origin、窗口及原 request，并以服务端新建和兑换的结果为准。独立页面无法回传时提示用户返回原应用。既有凭据及旧绑定始终失效。

`delegation_expired` 先检查原登录及凭据期限，禁止无限静默循环。429、503 退避，结果未知的写操作先核对。登出和最终注销的事件按[应用事件协议](application-events.md)处理。
