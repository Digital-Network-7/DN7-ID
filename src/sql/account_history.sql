-- Keep the displayed action name and its searchable text identical.
WITH history AS (
    SELECT id, action, at, ip, detail,
           CASE action
               WHEN 'logout' THEN '退出登录'
               WHEN 'app.logout' THEN '从应用退出登录'
               WHEN 'login' THEN '登录账号'
               WHEN 'register' THEN '创建账号'
               WHEN 'login.failed' THEN '登录未成功'
               WHEN 'authorization' THEN '登录应用'
               WHEN 'authorization.switch' THEN '切换登录账号'
               WHEN 'authorization.denied' THEN '应用登录未完成'
               WHEN 'grant.revoked' THEN '撤销资料授权'
               WHEN 'delegation.revoked' THEN '撤销委托'
               WHEN 'delegation.authorized' THEN '重新授权'
               WHEN 'session.exit' THEN '远程退出设备'
               WHEN 'profile.username' THEN '修改用户名'
               WHEN 'profile.nickname' THEN '更新昵称'
               WHEN 'password.changed' THEN '修改密码'
               WHEN 'email.changed' THEN '更新绑定邮箱'
               WHEN 'security.appeal_failed' THEN '申诉动态码核验未通过'
               WHEN 'security.verification_failed' THEN '验证失败'
               WHEN 'security.login_check' THEN '异常登录验证'
               WHEN 'security.compromised' THEN '确认账号被盗，退出全部设备'
               WHEN 'security.totp' THEN '设置动态验证'
               WHEN 'security.removed' THEN '移除验证器'
               WHEN 'security.passkey_added' THEN '添加通行密钥'
               WHEN 'security.passkey_removed' THEN '移除通行密钥'
               WHEN 'security.passkey_renamed' THEN '重命名通行密钥'
               WHEN 'security.passkey_enabled' THEN '开启通行密钥免二次验证'
               WHEN 'security.passkey_disabled' THEN '关闭通行密钥免二次验证'
               WHEN 'account.pending' THEN '申请注销账号'
               WHEN 'account.restored' THEN '撤销注销申请'
               WHEN 'security.recovered' THEN '恢复账号'
               WHEN 'security.code_used' THEN '使用恢复码'
               WHEN 'security.codes_changed' THEN '重新生成恢复码'
               WHEN 'security.appeal_objected' THEN '对账号申诉提出异议'
               ELSE action
           END AS label
    FROM audit
    WHERE user_id = $1 AND at > now() - interval '90 days'
      AND action NOT LIKE 'admin.%'
      AND ($6::timestamptz IS NULL OR (at,id) < ($6,$7))
)
SELECT jsonb_build_object('action', action, 'label', label, 'at', at, 'ip', ip, 'detail', detail), (at,id)
FROM history
WHERE $2::text = ''
   OR label = ANY($5::text[])
   OR strpos(lower(concat_ws(' ', label, action, detail->>'os', detail->>'browser', detail->>'origin', ip)), lower($2)) > 0
ORDER BY at DESC, id DESC
LIMIT $3 OFFSET $4
