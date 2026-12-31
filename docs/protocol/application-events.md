# 应用事件协议 v1

正式内部应用用后端 Basic 接入。应用事件与 `/oauth/events` 的用户事件分别持久化和确认。事件对象含唯一 UUID `id`、类型 `type`、主题 `topic`、正式 `application_id`、时间 `at`、递增整数 `cursor` 和 `data`。没有用户字段。样例见 [examples.json](examples.json)。

## 类型与处理

| 类型 | data | 消费方操作 |
| --- | --- | --- |
| `application.created`、`application.updated` | `version`、`security_version`、`min_protocol_version` | 按应用 ID 获取新目录项，重新协商版本 |
| `application.disabled`、`application.enabled` | 同上 | 停用立即拒绝，重新启用后先获取新状态 |
| `application.secret_rotated` | 同上 | 更新元数据，常规轮换允许既有有效令牌自然到期 |
| `application.credentials_revoked` | 同上 | 废弃旧安全版本，停止使用失效凭据 |
| `application.deleted` | `security_version` | 废弃旧绑定并保留删除标记 |
| `application.instance_revoked` | `instance_id`、`jkt` | 只拒绝对应实例，保存撤销记录 |
| `delegation.revoked` | `delegation_id` | 只发给指定目标，清理对应本地委托 |

前七类应用生命周期变化及实例撤销使用 `applications.changed`。委托会话使用 `delegations.changed`，通知只用于提前清理，在线核验决定是否有效。内部应用后端通过已登记的 webhook 接收正式事件，调试数据不在正式目录中广播。`account.removed` 仍走原用户事件和独立的清理回执，覆盖曾成功建立正式委托且没有直接登录的目标。禁止把应用事件当成用户退出。

## 签名与重试

- 接收端只接受 HTTPS POST。`X-DN7-Stream: applications` 表示应用流。读取 `X-DN7-Time` 的十进制秒时间戳，以已登记的通知密钥对“时间戳 ASCII、一个点、原始 JSON 字节”依次做 HMAC-SHA256。常量时间比较 `X-DN7-Signature` 的十六进制摘要。先验签，再按载荷结构、类型白名单、时间窗口和事件 ID 防重放。不要重新序列化 JSON。
- 持久化后返回 2xx。ID 不跟随重定向，单次投递预算 10 秒，失败退避，最多 8 次。投递失败也可主动补拉。以事件 ID 去重，重复处理不得重复撤权或触发业务写入。
- `GET /api/v1/app/events?cursor=N` 每页至多 100 条。只处理当前应用可见事件。游标可跳过其他收件人的位置。处理完一页后与新游标原子提交，`more=true` 则继续。收到乱序 webhook 时不能用它直接跳过未补拉的区间。
- `POST /api/v1/app/events/ack` 提交表单 `event_id`。重复回执幂等，已确认事件仍可在保留期内补拉。回执不推进本地游标。

## 恢复

控制面变更、序号、收件人事务内提交。事件保留 90 天。超过保留期、游标超前或收到 409 `snapshot_required` 时，暂停依赖未知状态的操作，读取 `GET /api/v1/app/state/snapshot`，验证并原子替换目录、应用安全版本、删除标记和撤销实例。保留安全版本较新的本地变更，避免乱序覆盖。重新按快照游标补拉。委托始终重新在线核验。
