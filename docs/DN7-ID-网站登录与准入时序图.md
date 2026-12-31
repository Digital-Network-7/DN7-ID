# DN7 ID 与业务网站的三种交互

[应用接入指南](应用接入指南.md) · [接口索引](接口索引.md)

下图展示保留的顶层跳转流程。正式内部应用还可使用[静默认证和嵌入式登录](内部应用SDK.md)。下文按仅允许系统管理员的策略举例，业务组请改用已配置的组 UUID。

以下示例由 Dist 后端对每次管理请求检查当前管理员身份。公开下载无需登录。DN7 ID 和 Dist 使用各自的会话，用户的登录信息由浏览器在跳转时提供给相应网站。

## 1. 从 dist 发起登录，浏览器还没有 DN7 ID 会话

Dist 跳转到 DN7 ID 登录，换码后核验身份与权限。示例中用户属于管理员组。

<details>
<summary>查看登录流程源码</summary>

```text
%%{init: {"theme":"base","sequence":{"mirrorActors":false,"useMaxWidth":true,"wrap":true},"themeVariables":{"background":"transparent","actorBkg":"transparent","noteBkgColor":"transparent","labelBoxBkgColor":"transparent","activationBkgColor":"transparent","actorBorder":"#718aa4","actorLineColor":"#7792aa","signalColor":"#6786a3","noteBorderColor":"#7990a6","labelBoxBorderColor":"#7792aa","actorTextColor":"#637d95","signalTextColor":"#637d95","noteTextColor":"#637d95","labelTextColor":"#637d95","loopTextColor":"#637d95"},"themeCSS":"svg{background:transparent!important}rect,polygon.labelBox,path.labelBox{fill:none!important}text,tspan{fill:#2c4358!important}@media (prefers-color-scheme:dark){text,tspan{fill:#b9cbdd!important}}"}}%%
sequenceDiagram
    participant B as 用户浏览器
    participant S as dist 后台
    participant I as DN7 ID
    B->>S: 点击登录，准备访问管理页面
    S->>S: 保存原页面、state、nonce 和 PKCE 校验值
    S-->>B: 引导浏览器前往 id.dn7.cn
    B->>I: GET /oauth/authorize，携带 dist 的授权请求
    I-->>B: 显示 DN7 ID 托管的登录页
    B->>I: 提交登录名、密码，按需完成二次验证
    I-->>B: 设置仅属于 id.dn7.cn 的登录 Cookie
    I->>I: 检查账号、会话及应用是否可用
    I->>I: 内部应用按请求范围自动取得资料权限
    I-->>B: 跳转到 dist 已登记的回调地址
    B->>S: 带回一次性授权码 code、state、iss
    S->>S: 核对 state 和签发方
    S->>I: POST /oauth/token，应用凭据、授权码和 PKCE 校验值
    I-->>S: 返回 dist 专属的身份、访问和续期令牌
    S->>S: 验签并核对目标应用、有效期和 nonce
    S->>I: GET /oauth/userinfo，携带访问令牌
    I-->>S: 返回永久用户 ID 和已获准的资料
    S->>I: POST /oauth/introspect，实时核验令牌
    I-->>S: active=true，is_system_admin=true
    S->>S: 核验签发方、客户端、账号、会话、有效期、范围和管理身份
    S-->>B: 建立 dist 管理会话，跳回原页面
```

</details>

密码及二次验证码只交给 DN7 ID。浏览器负责中转一次性授权码。应用后端持有令牌，使用永久用户 ID 关联本站数据。读取具体受保护数据前，仍须实时鉴权并检查业务权限。

## 2. 同一浏览器已通过 DN7 Desk 登录，首次进入 dist

Dist 使用自己的凭据完成登录，实时核验后仅向管理员开放后台。其他用户看到 403，Desk 登录不受影响。

<details>
<summary>查看单点登录流程源码</summary>

```text
%%{init: {"theme":"base","sequence":{"mirrorActors":false,"useMaxWidth":true,"wrap":true},"themeVariables":{"background":"transparent","actorBkg":"transparent","noteBkgColor":"transparent","labelBoxBkgColor":"transparent","activationBkgColor":"transparent","actorBorder":"#718aa4","actorLineColor":"#7792aa","signalColor":"#6786a3","noteBorderColor":"#7990a6","labelBoxBorderColor":"#7792aa","actorTextColor":"#637d95","signalTextColor":"#637d95","noteTextColor":"#637d95","labelTextColor":"#637d95","loopTextColor":"#637d95"},"themeCSS":"svg{background:transparent!important}rect,polygon.labelBox,path.labelBox{fill:none!important}text,tspan{fill:#2c4358!important}@media (prefers-color-scheme:dark){text,tspan{fill:#b9cbdd!important}}"}}%%
sequenceDiagram
    participant B as 用户浏览器
    participant S as dist 后台
    participant I as DN7 ID
    Note over B,I: 已通过 DN7 Desk 登录，DN7 ID 会话仍有效
    B->>S: 访问 dist 管理页面
    S-->>B: 本站尚无会话，发起 dist 自己的授权请求
    B->>I: 跳转至 id.dn7.cn，自动携带 ID 的 Cookie
    I->>I: 确认当前会话及应用有效
    I-->>B: 无需再输入密码，带授权码跳回 dist
    B->>S: 回调携带 code、state、iss
    S->>I: 核对回调后，使用 dist 凭据和 PKCE 换取令牌
    I-->>S: 返回 dist 专属令牌，用户 ID 与 Desk 相同
    S->>S: 验签并核对身份
    S->>I: POST /oauth/introspect
    I-->>S: active=true，返回当前身份及有效组
    S->>S: 核验签发方、客户端、账号、会话、有效期与范围
    alt is_system_admin=true
        S-->>B: 建立管理会话，显示原页面
    else is_system_admin=false
        S-->>B: 返回 403，保留 Desk 和 DN7 ID 登录
    end
```

</details>

内部应用不需要额外资料确认，DN7 Desk 无需参与本次通信。正式内部应用通过在线 SDK 在本应用确认退出，或在 ID 官方页面确认退出。新账号登录后只清理原业务会话。本地调试仅清理本端令牌和会话。授权应用不使用此静默登录流程。

## 3. 之前登录过 dist，被移出管理员组后失去管理权限

同一有效令牌在下一次内省时可以返回 `active=true`、`is_system_admin=false`。Dist 应立即拒绝受保护操作。

<details>
<summary>查看身份变化流程源码</summary>

```text
%%{init: {"theme":"base","sequence":{"mirrorActors":false,"useMaxWidth":true,"wrap":true},"themeVariables":{"background":"transparent","actorBkg":"transparent","noteBkgColor":"transparent","labelBoxBkgColor":"transparent","activationBkgColor":"transparent","actorBorder":"#718aa4","actorLineColor":"#7792aa","signalColor":"#6786a3","noteBorderColor":"#7990a6","labelBoxBorderColor":"#7792aa","actorTextColor":"#637d95","signalTextColor":"#637d95","noteTextColor":"#637d95","labelTextColor":"#637d95","loopTextColor":"#637d95"},"themeCSS":"svg{background:transparent!important}rect,polygon.labelBox,path.labelBox{fill:none!important}text,tspan{fill:#2c4358!important}@media (prefers-color-scheme:dark){text,tspan{fill:#b9cbdd!important}}"}}%%
sequenceDiagram
    participant B as 用户浏览器
    participant S as dist 后台
    participant I as DN7 ID
    Note over B,I: dist 已有本站会话，DN7 ID 会话仍有效
    I->>I: 将用户移出管理员组，变更生效
    par 异步通知
        I-->>S: groups.changed 提醒重新检查业务权限
    and 下一次受保护请求
        B->>S: 打开管理页或提交管理操作
        S->>I: POST /oauth/introspect，携带 dist 凭据和原访问令牌
        I->>I: 令牌仍有效，重新读取管理身份和有效身份组
        I-->>S: active=true，is_system_admin=false
        S-->>B: 拒绝管理操作，返回 403
    end
    Note over B,I: DN7 ID 和其他仍有权限的应用继续保持登录
```

</details>

没有在线会话时，正式内部应用可通过 `GET /api/v1/app/users/{id}/access` 单独复核准入。此结果不建立会话，也不授予后台权限。

即使事件延迟，dist 也必须在每次受保护请求前鉴权。事件可通过签名通知或应用主动拉取送达。已显示的内容不会被远程抹除，后续请求不能继续读取或修改受保护数据。

如果 dist 只留下登录历史，已没有可用的本站会话或令牌，则重新走第 2 图的授权流程。即使 DN7 ID 已确认登录，Dist 仍须先检查当前管理身份。普通用户无法访问后台，仍可下载公开文件。
