# DN7 ID 与业务网站的三种交互

[应用接入指南](应用接入指南.md) · [接口索引](接口索引.md)

这里的 `dist.dn7.cn` 后台与 DN7 Desk 均为内部应用示例，假设后台只允许「网站维护」组。图中 dist 代表应用后端，浏览器包括用户操作和页面跳转。历史图中的额外资料授权步骤已取消，现行接口与授权网站流程见[应用接入指南](应用接入指南.md)。

## 1. 从 dist 发起登录，浏览器还没有 DN7 ID 会话

![从网站发起登录](diagrams/dn7-id-01-login.svg)

[单独打开透明图](diagrams/dn7-id-01-login.svg)

<details>
<summary>查看可编辑的 Mermaid 源码</summary>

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
    I->>I: 检查当前用户是否属于网站维护组
    I->>I: 内部应用按请求范围自动取得资料权限
    I-->>B: 准入通过，跳转到 dist 回调地址
    B->>S: 带回一次性授权码 code、state、iss
    S->>S: 核对 state 和签发方
    S->>I: POST /oauth/token，应用凭据、授权码和 PKCE 校验值
    I-->>S: 返回 dist 专属的身份、访问和续期令牌
    S->>S: 验签并核对目标应用、有效期和 nonce
    S->>I: GET /oauth/userinfo，携带访问令牌
    I-->>S: 返回永久用户 ID 和已获准的资料
    S-->>B: 建立 dist 本站会话，跳回原页面
```

</details>

密码及二次验证码只交给 DN7 ID。浏览器负责中转一次性授权码。应用后端持有令牌，使用永久用户 ID 关联本站数据。读取具体受保护数据前，仍须实时鉴权并检查业务权限。

## 2. 同一浏览器已通过 DN7 Desk 登录，首次进入 dist

![跨站自动登录](diagrams/dn7-id-02-sso.svg)

[单独打开透明图](diagrams/dn7-id-02-sso.svg)

<details>
<summary>查看可编辑的 Mermaid 源码</summary>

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
    I->>I: 确认登录有效，单独检查 dist 的准入规则
    alt 满足网站维护组要求
        I-->>B: 无需再输入密码，带授权码跳回 dist
        B->>S: 回调携带 code、state、iss
        S->>I: 核对回调后，使用 dist 凭据和 PKCE 换取令牌
        I-->>S: 返回 dist 专属令牌，用户 ID 与 Desk 相同
        S->>S: 校验令牌，建立本站会话
        S->>I: POST /oauth/introspect，确认受保护请求
        I-->>S: active=true，返回当前用户 ID 和授权范围
        S-->>B: 本站业务权限通过后显示原页面
    else 不满足身份组要求
        I-->>B: 回调仅带 access_denied、state、iss
        B->>S: 带回拒绝结果，没有授权码
        S-->>B: 显示无权限页面，保留 Desk 登录
    end
```

</details>

内部应用不需要额外资料确认，DN7 Desk 无需参与本次通信。内部应用发起的退出经 ID 确认后会结束本浏览器的统一会话。授权应用不使用此静默登录流程。

## 3. 之前登录过 dist，身份组发生变化后失去准入资格

![身份组变更后失去权限](diagrams/dn7-id-03-access-change.svg)

[单独打开透明图](diagrams/dn7-id-03-access-change.svg)

<details>
<summary>查看可编辑的 Mermaid 源码</summary>

```text
%%{init: {"theme":"base","sequence":{"mirrorActors":false,"useMaxWidth":true,"wrap":true},"themeVariables":{"background":"transparent","actorBkg":"transparent","noteBkgColor":"transparent","labelBoxBkgColor":"transparent","activationBkgColor":"transparent","actorBorder":"#718aa4","actorLineColor":"#7792aa","signalColor":"#6786a3","noteBorderColor":"#7990a6","labelBoxBorderColor":"#7792aa","actorTextColor":"#637d95","signalTextColor":"#637d95","noteTextColor":"#637d95","labelTextColor":"#637d95","loopTextColor":"#637d95"},"themeCSS":"svg{background:transparent!important}rect,polygon.labelBox,path.labelBox{fill:none!important}text,tspan{fill:#2c4358!important}@media (prefers-color-scheme:dark){text,tspan{fill:#b9cbdd!important}}"}}%%
sequenceDiagram
    participant B as 用户浏览器
    participant S as dist 后台
    participant I as DN7 ID
    Note over B,I: dist 已有本站会话，DN7 ID 会话仍有效
    I->>I: 管理员移除网站维护组成员资格，变更生效
    par 异步通知
        I-->>S: groups.changed 更新组信息，access.changed 提醒复核准入
    and 下一次受保护请求
        B->>S: 打开管理页或提交管理操作
        S->>I: POST /oauth/introspect，携带 dist 凭据和原访问令牌
        I->>I: 原令牌尚未到期，但当前身份组不满足要求
        I-->>S: active=false，error=access_denied
        S-->>B: 拒绝操作，显示无权限页面，建议返回 403
    end
    Note over B,I: DN7 ID 和其他仍有权限的应用继续保持登录
```

</details>

没有在线会话时，内部应用可通过 `GET /api/v1/app/users/{id}/access` 单独复核准入。此结果不建立会话，也不授予后台权限。

即使事件延迟，dist 也必须在每次受保护请求前鉴权。事件可通过签名通知或应用主动拉取送达。已显示的内容不会被远程抹除，后续请求不能继续读取或修改受保护数据。

如果 dist 只留下登录历史，已没有可用的本站会话或令牌，则重新走第 2 图的授权流程。只要 DN7 ID 会话仍有效、准入资格仍不满足，就会直接返回 `access_denied`，不签发授权码，也不要求重复登录。
