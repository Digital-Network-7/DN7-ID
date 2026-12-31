//! Shared content for plain text and HTML. Only server-generated values are inserted.
mod html;
mod labels;
use uuid::Uuid;
#[cfg(test)]
mod tests;

pub(crate) const LOGO_CID: &str = "dn7-id-logo@id.dn7.cn";

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(crate) enum Template<'a> {
    Signup(&'a str),
    Contact(&'a str),
    LoginCode(&'a str),
    Bind(&'a str),
    Change(&'a str),
    Reset(&'a str),
    Supplement(&'a str),
    Denied(Uuid),
    Recovery { url: &'a str, resend: &'a str },
    Objection(&'a str),
    Unlinked,
    Notice { action: &'a str, url: &'a str },
}

struct Text {
    signup: &'static str,
    contact: &'static str,
    login_code: &'static str,
    bind: &'static str,
    change: &'static str,
    prompt: &'static str,
    signup_hint: &'static str,
    contact_hint: &'static str,
    login_hint: &'static str,
    bind_hint: &'static str,
    change_hint: &'static str,
    reset: &'static str,
    reset_link: &'static str,
    ignore: &'static str,
    recovery: &'static str,
    resend: &'static str,
    supplement_title: &'static str,
    supplement: &'static str,
    denied_title: &'static str,
    denied: &'static str,
    objection_title: &'static str,
    objection: &'static str,
    unlinked: &'static str,
    security: &'static str,
    protect: &'static str,
    login: &'static str,
    failed: &'static str,
    appeal_failed: &'static str,
    check: &'static str,
    compromised: &'static str,
    password: &'static str,
    email: &'static str,
    pending: &'static str,
    restored: &'static str,
    used: &'static str,
    codes: &'static str,
    recovered: &'static str,
    totp: &'static str,
    removed: &'static str,
    added: &'static str,
    deleted: &'static str,
    enabled: &'static str,
    disabled: &'static str,
    renamed: &'static str,
    other: &'static str,
}

fn text(language: &str) -> &'static Text {
    match language {
        "zh-CN" => &ZH_CN,
        "zh-TW" => &ZH_TW,
        "ja" => &JA,
        "ko" => &KO,
        "fr" => &FR,
        "de" => &DE,
        "es" => &ES,
        "pt" => &PT,
        "ru" => &RU,
        _ => &EN,
    }
}

impl Text {
    fn event(&self, action: &str) -> &'static str {
        match action {
            "login" => self.login,
            "login.failed" => self.failed,
            "security.appeal_failed" => self.appeal_failed,
            "security.login_check" => self.check,
            "security.compromised" => self.compromised,
            "password.changed" => self.password,
            "email.changed" => self.email,
            "account.pending" => self.pending,
            "account.restored" => self.restored,
            "security.code_used" => self.used,
            "security.codes_changed" => self.codes,
            "security.recovered" => self.recovered,
            "security.totp" => self.totp,
            "security.removed" => self.removed,
            "security.passkey_added" => self.added,
            "security.passkey_removed" => self.deleted,
            "security.passkey_enabled" => self.enabled,
            "security.passkey_disabled" => self.disabled,
            "security.passkey_renamed" => self.renamed,
            _ => self.other,
        }
    }
}

enum Body<'a> {
    Code {
        prompt: &'static str,
        digits: &'a str,
        validity: String,
        summary: &'static str,
        note: &'static str,
    },
    Plain(String),
}

impl<'a> Template<'a> {
    fn parts(self, t: &Text, copy: &labels::Labels) -> (&'static str, Body<'a>) {
        let code = |digits: &'a str, minutes: &str, summary, note| Body::Code {
            prompt: t.prompt,
            digits,
            validity: copy.validity.replace("{minutes}", minutes),
            summary,
            note,
        };
        match self {
            Self::Signup(c) => (t.signup, code(c, "5", t.signup_hint, copy.code_note)),
            Self::Contact(c) => (t.contact, code(c, "5", t.contact_hint, copy.code_note)),
            Self::LoginCode(c) => (t.login_code, code(c, "5", t.login_hint, copy.code_note)),
            Self::Bind(c) => (t.bind, code(c, "10", t.bind_hint, copy.code_note)),
            Self::Change(c) => (t.change, code(c, "10", t.change_hint, copy.change_note)),
            Self::Reset(url) => (
                t.reset,
                Body::Plain(format!("{}\n\n{url}\n\n{}", t.reset_link, t.ignore)),
            ),
            Self::Supplement(url) => (
                t.supplement_title,
                Body::Plain(format!("{}\n\n{url}", t.supplement)),
            ),
            Self::Denied(id) => (
                t.denied_title,
                Body::Plain(t.denied.replace("{id}", &id.to_string())),
            ),
            Self::Recovery { url, resend } => (
                t.reset,
                Body::Plain(format!(
                    "{}\n\n{url}\n\n{}\n\n{}\n{resend}",
                    t.reset_link, t.recovery, t.resend
                )),
            ),
            Self::Objection(url) => (
                t.objection_title,
                Body::Plain(format!("{}\n\n{url}", t.objection)),
            ),
            Self::Unlinked => (t.security, Body::Plain(t.unlinked.to_owned())),
            Self::Notice { action, url } => {
                let event = t.event(action);
                (
                    t.security,
                    Body::Plain(format!("{event}\n\n{}\n{url}", t.protect)),
                )
            }
        }
    }

    pub(crate) fn render(self, language: &str) -> (String, String) {
        let (title, body) = self.parts(text(language), labels::labels(language));
        let plain = match body {
            Body::Code {
                prompt,
                digits,
                validity,
                summary,
                note,
            } => format!("{prompt} {digits}\n{validity}\n\n{summary}\n{note}"),
            Body::Plain(plain) => plain,
        };
        let separator = if language.starts_with("zh-") {
            " "
        } else {
            " · "
        };
        (format!("DN7 ID{separator}{title}"), plain)
    }
}

#[test]
fn translations_preserve_values_for_every_language() {
    use Template::*;
    use std::collections::HashSet;
    let mut subjects = HashSet::new();
    let id = Uuid::nil();
    for lang in super::LANGUAGES {
        let digits = "012345";
        for mail in [
            Signup(digits),
            Contact(digits),
            LoginCode(digits),
            Bind(digits),
            Change(digits),
        ] {
            let (title, body) = mail.render(lang);
            assert!(title.starts_with("DN7 ID") && !title.contains(['\n', '\r']));
            assert!(body.contains(digits) && !body.contains(['{', '}']));
        }
        let url = "https://example.invalid/reset#ticket=TEST";
        let resend = "https://example.invalid/appeal#resend=TEST";
        for mail in [
            Reset(url),
            Objection(url),
            Supplement(url),
            Recovery { url, resend },
        ] {
            let (_, body) = mail.render(lang);
            assert!(body.lines().any(|s| s == url));
        }
        assert!(
            Recovery { url, resend }
                .render(lang)
                .1
                .lines()
                .any(|s| s == resend)
        );
        assert!(Denied(id).render(lang).1.contains(&id.to_string()));
        let (title, body) = Notice {
            action: "security.passkey_enabled",
            url,
        }
        .render(lang);
        assert!(subjects.insert(title));
        let copy = text(lang);
        let event = "security.appeal_failed";
        let notification = Notice { action: event, url };
        assert_eq!(copy.event(event), copy.appeal_failed);
        assert_ne!(copy.event(event), copy.other);
        assert!(notification.render(lang).1.starts_with(copy.appeal_failed));
        assert!(
            notification
                .html(lang)
                .contains(&html::escape(copy.appeal_failed))
        );
        assert_ne!(
            body,
            Notice {
                action: "security.passkey_disabled",
                url
            }
            .render(lang)
            .1
        );
    }
}

const EN: Text = Text {
    signup: "Registration code",
    contact: "Recovery email verification code",
    login_code: "Sign-in code",
    bind: "Email verification code",
    change: "Code for your current email address",
    prompt: "Your verification code is",
    signup_hint: "Use this to finish creating your account.",
    contact_hint: "Confirm the address for your recovery request.",
    login_hint: "Confirm your sign-in request.",
    bind_hint: "Confirm the email address you’re adding to your account.",
    change_hint: "Confirm your current address before changing your email.",
    reset: "Reset your password",
    reset_link: "Use this one-time link within 15 minutes to reset your password.",
    ignore: "If you didn’t request a reset, ignore this email.",
    recovery: "Confirming links this email, signs out all devices and removes your authenticator, recovery codes and passkeys. Set up your authenticator again.",
    resend: "Keep these links private. If the reset link expires, request another within 24 hours here.",
    supplement_title: "More proof needed for account recovery",
    supplement: "Within 72 hours, confirm ownership using your previous authenticator, a recovery code or a device you used to sign in. Don’t share the link. Support will never ask for your password.",
    denied_title: "Recovery request result",
    denied: "Request {id} was denied or expired. Wait 24 hours before trying again. Never email passwords or recovery codes.",
    objection_title: "Account recovery request",
    objection: "A recovery request passed the initial review. A recovery link will be sent after 24 hours. If this wasn’t you, object immediately in Account Security or confirm your objection below. Don’t share this link.",
    unlinked: "Your account was recovered and this email was unlinked. If this wasn’t you, contact a system administrator.",
    security: "Account security alert",
    protect: "If this wasn’t you, review your devices and secure your account here.",
    login: "Someone signed in to your account.",
    failed: "A sign-in attempt failed.",
    appeal_failed: "Authenticator code verification failed during an account recovery request.",
    check: "An unusual sign-in requires extra verification. If this wasn’t you, change your password immediately.",
    compromised: "Your account was reported compromised. All devices were signed out. Reset your password on a trusted device and check your sign-in methods.",
    password: "Your password was changed.",
    email: "Your linked email was changed.",
    pending: "Account deletion was requested.",
    restored: "Account deletion was canceled.",
    used: "A one-time recovery code was used.",
    codes: "New recovery codes were generated. The previous codes no longer work.",
    recovered: "Your account was recovered.",
    totp: "Your authenticator was set up or replaced.",
    removed: "Your authenticator was removed.",
    added: "A passkey was added.",
    deleted: "A passkey was removed.",
    enabled: "A passkey can now skip the authenticator code on normal sign-ins.",
    disabled: "A passkey can no longer skip the authenticator code.",
    renamed: "A passkey was renamed.",
    other: "Your two-step verification settings changed.",
};

const ZH_CN: Text = Text {
    signup: "注册验证码",
    contact: "申诉邮箱验证码",
    login_code: "登录验证码",
    bind: "邮箱验证码",
    change: "原邮箱验证码",
    prompt: "您的验证码是",
    signup_hint: "用于完成账号注册。",
    contact_hint: "用于确认接收申诉通知的联系邮箱。",
    login_hint: "用于确认本次登录。",
    bind_hint: "用于确认您要绑定的邮箱。",
    change_hint: "用于更换邮箱时验证原邮箱。",
    reset: "重置密码",
    reset_link: "请在 15 分钟内打开以下一次性链接重置密码。",
    ignore: "若非本人操作，请忽略此邮件。",
    recovery: "确认后会绑定当前邮箱、退出全部设备，并移除原验证器、恢复码和通行密钥。请重新设置验证器。",
    resend: "请勿转发链接。若重置链接过期，可在 24 小时内通过以下链接重新获取。",
    supplement_title: "申诉补充核验",
    supplement: "请在 72 小时内补充账号归属证明。可使用原验证器、恢复码或原登录设备。请勿转发链接，客服不会要求您提供密码。",
    denied_title: "申诉结果",
    denied: "申诉 {id} 未通过或已过期。如需重新申请，请间隔 24 小时再试。请勿通过邮件发送密码或恢复码。",
    objection_title: "账号申诉通知",
    objection: "您的账号有一份申诉已通过初审。24 小时后我们将发送恢复链接。如非本人操作，请立即在账号安全页提出异议，或打开以下链接确认异议。请勿转发此链接。",
    unlinked: "您的账号已通过申诉完成恢复，原邮箱已解绑。如非本人操作，请联系系统管理员。",
    security: "账号安全通知",
    protect: "若非本人操作，请前往以下页面查看设备并保护账号。",
    login: "账号完成登录。",
    failed: "有一次登录尝试未成功。",
    appeal_failed: "有一次账号申诉未通过验证器动态码核验。",
    check: "本次异常登录需要额外验证，如非本人操作，请立即修改密码。",
    compromised: "已收到账号被盗报告，所有设备均已退出。请从可信设备重置密码并核对验证方式。",
    password: "密码已更新。",
    email: "绑定邮箱已更新。",
    pending: "账号已申请注销。",
    restored: "已撤销注销申请。",
    used: "已使用一枚一次性恢复码。",
    codes: "已重新生成恢复码，原有恢复码已失效。",
    recovered: "账号已完成安全恢复。",
    totp: "已绑定或更换验证器。",
    removed: "已移除验证器。",
    added: "已添加一把通行密钥。",
    deleted: "已移除一把通行密钥。",
    enabled: "已允许一把通行密钥在正常登录时免输动态码。",
    disabled: "已关闭一把通行密钥的免输动态码设置。",
    renamed: "已重命名一把通行密钥。",
    other: "二次验证方式已变更。",
};

const ES: Text = Text {
    signup: "Código de registro",
    contact: "Código para el correo de recuperación",
    login_code: "Código de inicio de sesión",
    bind: "Código de verificación de correo",
    change: "Código para tu correo actual",
    prompt: "Tu código de verificación es",
    signup_hint: "Completa el registro de tu cuenta.",
    contact_hint: "Confirma el correo de contacto para recuperar tu cuenta.",
    login_hint: "Confirma este inicio de sesión.",
    bind_hint: "Confirma el correo que quieres vincular a tu cuenta.",
    change_hint: "Confirma tu dirección de correo actual antes de cambiarla.",
    reset: "Restablece tu contraseña",
    reset_link: "Abre este enlace de un solo uso en un plazo de 15 minutos para restablecer tu contraseña.",
    ignore: "Si no lo solicitaste, ignora este mensaje.",
    recovery: "Al confirmar, se vinculará este correo, se cerrarán todas las sesiones y se eliminarán el autenticador, los códigos de recuperación y las llaves de acceso. Vuelve a configurar tu autenticador.",
    resend: "No compartas los enlaces. Si el enlace caduca, puedes pedir otro aquí en un plazo de 24 horas.",
    supplement_title: "Se necesitan más pruebas para recuperar tu cuenta",
    supplement: "En un plazo de 72 horas, confirma que la cuenta es tuya con tu autenticador anterior, un código de recuperación o un dispositivo que hayas usado para iniciar sesión. No compartas el enlace. El servicio de asistencia nunca te pedirá tu contraseña.",
    denied_title: "Resultado de la solicitud",
    denied: "La solicitud {id} se rechazó o caducó. Espera 24 horas antes de volver a intentarlo. No envíes contraseñas ni códigos de recuperación por correo.",
    objection_title: "Solicitud de recuperación de cuenta",
    objection: "Una solicitud superó la revisión inicial. Enviaremos un enlace de recuperación pasadas 24 horas. Si no la hiciste tú, presenta una objeción de inmediato en Seguridad de la cuenta o confírmala con este enlace. No lo compartas.",
    unlinked: "Se recuperó tu cuenta y se desvinculó esta dirección. Si no fuiste tú, contacta con un administrador del sistema.",
    security: "Alerta de seguridad de la cuenta",
    protect: "Si no fuiste tú, revisa tus dispositivos y protege tu cuenta aquí.",
    login: "Se inició sesión en tu cuenta.",
    failed: "Falló un intento de inicio de sesión.",
    appeal_failed: "No se pudo verificar el código de la aplicación de autenticación durante una solicitud de recuperación de la cuenta.",
    check: "Un inicio de sesión inusual requiere verificación adicional. Si no fuiste tú, cambia tu contraseña de inmediato.",
    compromised: "Se notificó un robo de cuenta y se cerraron todas las sesiones. Restablece la contraseña desde un dispositivo de confianza y revisa los métodos de acceso.",
    password: "Se cambió tu contraseña.",
    email: "Se cambió el correo vinculado.",
    pending: "Se solicitó la eliminación de tu cuenta.",
    restored: "Se canceló la eliminación de tu cuenta.",
    used: "Se usó un código de recuperación de un solo uso.",
    codes: "Se generaron nuevos códigos de recuperación. Los anteriores ya no son válidos.",
    recovered: "Se recuperó tu cuenta.",
    totp: "Se configuró o cambió tu autenticador.",
    removed: "Se eliminó tu autenticador.",
    added: "Se añadió una llave de acceso.",
    deleted: "Se eliminó una llave de acceso.",
    enabled: "Una llave de acceso permite omitir el código del autenticador en los inicios de sesión habituales.",
    disabled: "Una llave de acceso ya no permite omitir el código del autenticador.",
    renamed: "Se cambió el nombre de una llave de acceso.",
    other: "Se modificó la verificación en dos pasos.",
};

const ZH_TW: Text = Text {
    signup: "註冊驗證碼",
    contact: "申訴聯絡信箱驗證碼",
    login_code: "登入驗證碼",
    bind: "電子郵件驗證碼",
    change: "原信箱驗證碼",
    prompt: "您的驗證碼是",
    signup_hint: "用於完成帳號註冊。",
    contact_hint: "用於確認接收申訴通知的聯絡信箱。",
    login_hint: "用於確認這次登入。",
    bind_hint: "用於確認您要綁定的信箱。",
    change_hint: "用於變更信箱時驗證原信箱。",
    reset: "重設密碼",
    reset_link: "請在 15 分鐘內開啟以下一次性連結重設密碼。",
    ignore: "若非本人操作，請忽略此郵件。",
    recovery: "確認後將綁定這個信箱、登出所有裝置，並移除原有的驗證器、復原碼和通行密鑰。請重新設定驗證器。",
    resend: "請勿轉寄連結。若重設連結已過期，可在 24 小時內透過以下連結重新取得。",
    supplement_title: "申訴補充驗證",
    supplement: "請在 72 小時內使用原驗證器、復原碼或原登入裝置，補充帳號所有權證明。請勿轉寄連結，客服不會要求您提供密碼。",
    denied_title: "申訴結果",
    denied: "申訴 {id} 未通過或已過期。如需重新申請，請在 24 小時後再試。請勿透過電子郵件傳送密碼或復原碼。",
    objection_title: "帳號申訴通知",
    objection: "您的帳號有一份申訴已通過初審。我們將在 24 小時後寄出復原連結。若非本人操作，請立即前往帳號安全頁提出異議，或開啟以下連結確認異議。請勿轉寄此連結。",
    unlinked: "您的帳號已透過申訴復原，原信箱已解除綁定。若非本人操作，請聯絡系統管理員。",
    security: "帳號安全通知",
    protect: "若非本人操作，請前往以下頁面查看裝置並保護帳號。",
    login: "帳號已登入。",
    failed: "有一次登入嘗試未成功。",
    appeal_failed: "有一次帳號申訴未通過驗證器動態碼驗證。",
    check: "這次異常登入需要額外驗證。若非本人操作，請立即變更密碼。",
    compromised: "已收到帳號遭盜用的通報，所有裝置均已登出。請從可信任的裝置重設密碼並檢查驗證方式。",
    password: "密碼已更新。",
    email: "綁定信箱已更新。",
    pending: "已申請刪除帳號。",
    restored: "已取消刪除帳號的申請。",
    used: "已使用一組一次性復原碼。",
    codes: "已重新產生復原碼，原有復原碼已失效。",
    recovered: "已完成帳號復原。",
    totp: "已設定或更換驗證器。",
    removed: "已移除驗證器。",
    added: "已新增一把通行密鑰。",
    deleted: "已移除一把通行密鑰。",
    enabled: "已允許一把通行密鑰在正常登入時略過動態驗證碼。",
    disabled: "已關閉一把通行密鑰的略過動態驗證碼設定。",
    renamed: "已重新命名一把通行密鑰。",
    other: "兩步驟驗證方式已變更。",
};

const JA: Text = Text {
    signup: "新規登録の確認コード",
    contact: "アカウント復旧用メールアドレスの確認コード",
    login_code: "ログインの確認コード",
    bind: "メールアドレスの確認コード",
    change: "変更前のメールアドレスの確認コード",
    prompt: "確認コード",
    signup_hint: "アカウントの登録を完了してください。",
    contact_hint: "アカウント復旧の連絡先を確認してください。",
    login_hint: "今回のログインを確認してください。",
    bind_hint: "登録するメールアドレスを確認してください。",
    change_hint: "メールアドレスの変更には現在のアドレスの確認が必要です。",
    reset: "パスワードの再設定",
    reset_link: "15 分以内に以下のリンクを開き、パスワードを再設定してください。リンクは 1 回のみ有効です。",
    ignore: "心当たりがない場合はこのメールを無視してください。",
    recovery: "確定すると、このメールアドレスが登録され、すべての端末からログアウトします。認証アプリ、復旧コード、パスキーの登録は解除されます。認証アプリを再設定してください。",
    resend: "リンクを転送しないでください。期限切れの場合は 24 時間以内に以下から再発行を申請できます。",
    supplement_title: "アカウント復旧の追加確認",
    supplement: "72 時間以内に、以前の認証アプリ、復旧コード、またはログインに使った端末で本人確認を行ってください。リンクを転送しないでください。サポート担当者がパスワードを尋ねることはありません。",
    denied_title: "復旧申請の結果",
    denied: "申請 {id} は却下されたか、期限が切れました。再申請は 24 時間後に行ってください。パスワードや復旧コードをメールで送らないでください。",
    objection_title: "アカウント復旧申請のお知らせ",
    objection: "復旧申請が一次審査を通過しました。24 時間後に復旧リンクを送信します。心当たりがない場合は、すぐにアカウントのセキュリティ画面または以下のリンクから異議を申し立ててください。リンクは転送しないでください。",
    unlinked: "アカウントの復旧に伴い、このメールアドレスの登録が解除されました。心当たりがない場合はシステム管理者にご連絡ください。",
    security: "セキュリティ通知",
    protect: "心当たりがない場合は、以下から端末を確認し、アカウントを保護してください。",
    login: "アカウントへのログインがありました。",
    failed: "ログインに失敗しました。",
    appeal_failed: "アカウント復旧申請で認証アプリのコードを確認できませんでした。",
    check: "通常と異なるログインのため、追加確認が必要です。心当たりがない場合は、すぐにパスワードを変更してください。",
    compromised: "アカウント乗っ取りの報告を受け、すべての端末からログアウトしました。信頼できる端末でパスワードを再設定し、認証方法を確認してください。",
    password: "パスワードが変更されました。",
    email: "登録メールアドレスが変更されました。",
    pending: "アカウント削除の申請がありました。",
    restored: "アカウント削除の申請が取り消されました。",
    used: "使い捨ての復旧コードが使用されました。",
    codes: "復旧コードが再発行されました。以前のコードは無効です。",
    recovered: "アカウントが復旧されました。",
    totp: "認証アプリが設定または変更されました。",
    removed: "認証アプリの登録が解除されました。",
    added: "パスキーが追加されました。",
    deleted: "パスキーが削除されました。",
    enabled: "通常のログイン時に認証アプリのコードを省略できるよう、パスキーが設定されました。",
    disabled: "パスキーで認証アプリのコードを省略する設定が解除されました。",
    renamed: "パスキーの名前が変更されました。",
    other: "2 段階認証の設定が変更されました。",
};

const KO: Text = Text {
    signup: "회원 가입 인증 코드",
    contact: "계정 복구용 이메일 인증 코드",
    login_code: "로그인 인증 코드",
    bind: "이메일 인증 코드",
    change: "기존 이메일 인증 코드",
    prompt: "인증 코드",
    signup_hint: "계정 등록을 완료해 주세요.",
    contact_hint: "계정 복구에 사용할 연락처를 확인해 주세요.",
    login_hint: "이번 로그인 요청을 확인해 주세요.",
    bind_hint: "계정에 추가할 이메일 주소를 확인해 주세요.",
    change_hint: "이메일을 변경하려면 기존 주소를 확인해 주세요.",
    reset: "비밀번호 재설정",
    reset_link: "15분 이내에 아래 일회용 링크를 열어 비밀번호를 재설정하세요.",
    ignore: "본인이 요청하지 않았다면 이 이메일을 무시하세요.",
    recovery: "확인하면 이 이메일이 연결되고 모든 기기에서 로그아웃됩니다. 기존 인증 앱, 복구 코드 및 패스키가 삭제됩니다. 인증 앱을 다시 설정하세요.",
    resend: "링크를 공유하지 마세요. 재설정 링크가 만료되면 24시간 이내에 아래에서 새 링크를 요청할 수 있습니다.",
    supplement_title: "계정 복구 추가 인증",
    supplement: "72시간 이내에 기존 인증 앱, 복구 코드 또는 이전에 로그인한 기기로 계정 소유권을 확인하세요. 링크를 공유하지 마세요. 고객 지원팀은 비밀번호를 요청하지 않습니다.",
    denied_title: "계정 복구 요청 결과",
    denied: "요청 {id}이(가) 거부되었거나 만료되었습니다. 24시간 후에 다시 신청하세요. 이메일로 비밀번호나 복구 코드를 보내지 마세요.",
    objection_title: "계정 복구 요청 안내",
    objection: "계정 복구 요청이 1차 심사를 통과했습니다. 24시간 후 복구 링크가 전송됩니다. 본인이 신청하지 않았다면 즉시 계정 보안 페이지 또는 아래 링크에서 이의를 제기하세요. 링크를 공유하지 마세요.",
    unlinked: "계정이 복구되었으며 이 이메일의 연결이 해제되었습니다. 본인이 요청하지 않았다면 시스템 관리자에게 문의하세요.",
    security: "계정 보안 알림",
    protect: "본인이 한 작업이 아니라면 아래에서 기기를 확인하고 계정을 보호하세요.",
    login: "계정에 로그인했습니다.",
    failed: "로그인 시도가 실패했습니다.",
    appeal_failed: "계정 복구 요청 중 인증 앱 코드를 확인하지 못했습니다.",
    check: "평소와 다른 로그인으로 추가 인증이 필요합니다. 본인이 아니라면 즉시 비밀번호를 변경하세요.",
    compromised: "계정 도용 신고가 접수되어 모든 기기에서 로그아웃되었습니다. 신뢰할 수 있는 기기에서 비밀번호를 재설정하고 인증 수단을 확인하세요.",
    password: "비밀번호가 변경되었습니다.",
    email: "연결된 이메일이 변경되었습니다.",
    pending: "계정 삭제가 요청되었습니다.",
    restored: "계정 삭제 요청이 취소되었습니다.",
    used: "일회용 복구 코드가 사용되었습니다.",
    codes: "새 복구 코드가 발급되었습니다. 기존 코드는 더 이상 사용할 수 없습니다.",
    recovered: "계정이 복구되었습니다.",
    totp: "인증 앱이 설정되거나 변경되었습니다.",
    removed: "인증 앱이 삭제되었습니다.",
    added: "패스키가 추가되었습니다.",
    deleted: "패스키가 삭제되었습니다.",
    enabled: "패스키 한 개에 일반 로그인 시 인증 앱 코드를 생략하는 설정이 적용되었습니다.",
    disabled: "패스키 한 개에서 인증 앱 코드 생략 설정이 해제되었습니다.",
    renamed: "패스키 이름이 변경되었습니다.",
    other: "2단계 인증 설정이 변경되었습니다.",
};

const FR: Text = Text {
    signup: "Code d’inscription",
    contact: "Code de vérification de l’adresse de récupération",
    login_code: "Code de connexion",
    bind: "Code de vérification de l’adresse e-mail",
    change: "Code pour votre adresse e-mail actuelle",
    prompt: "Votre code de vérification est",
    signup_hint: "Terminez la création de votre compte.",
    contact_hint: "Confirmez l’adresse de contact pour votre demande de récupération.",
    login_hint: "Confirmez votre demande de connexion.",
    bind_hint: "Confirmez l’adresse e-mail à associer à votre compte.",
    change_hint: "Confirmez votre adresse actuelle avant de la modifier.",
    reset: "Réinitialisez votre mot de passe",
    reset_link: "Ouvrez ce lien à usage unique dans les 15 minutes pour réinitialiser votre mot de passe.",
    ignore: "Si vous n’avez pas fait cette demande, ignorez cet e-mail.",
    recovery: "La confirmation associera cette adresse à votre compte, déconnectera tous vos appareils et supprimera votre application d’authentification, vos codes de récupération et vos clés d’accès. Configurez de nouveau votre application.",
    resend: "Ne partagez pas ces liens. Si le lien expire, vous pouvez en demander un autre ci-dessous dans les 24 heures.",
    supplement_title: "Justificatifs supplémentaires pour récupérer votre compte",
    supplement: "Sous 72 heures, confirmez que le compte vous appartient avec votre ancienne application d’authentification, un code de récupération ou un appareil déjà utilisé pour vous connecter. Ne partagez pas ce lien. L’assistance ne vous demandera jamais votre mot de passe.",
    denied_title: "Résultat de votre demande de récupération",
    denied: "La demande {id} a été refusée ou a expiré. Attendez 24 heures avant de réessayer. N’envoyez jamais de mot de passe ni de code de récupération par e-mail.",
    objection_title: "Demande de récupération de compte",
    objection: "Une demande a passé la première vérification. Un lien de récupération sera envoyé après 24 heures. Si vous n’êtes pas à l’origine de cette demande, contestez-la immédiatement dans la rubrique Sécurité du compte ou via ce lien. Ne partagez pas le lien.",
    unlinked: "Votre compte a été récupéré et cette adresse en a été dissociée. Si vous n’avez rien demandé, contactez un administrateur système.",
    security: "Alerte de sécurité du compte",
    protect: "Si vous n’êtes pas à l’origine de cette action, vérifiez vos appareils et protégez votre compte ici.",
    login: "Une connexion à votre compte a eu lieu.",
    failed: "Une tentative de connexion a échoué.",
    appeal_failed: "Le code de l’application d’authentification n’a pas pu être vérifié lors d’une demande de récupération de compte.",
    check: "Une connexion inhabituelle nécessite une vérification supplémentaire. Si ce n’est pas vous, changez immédiatement votre mot de passe.",
    compromised: "Votre compte a été signalé comme compromis. Tous les appareils ont été déconnectés. Sur un appareil de confiance, réinitialisez votre mot de passe et vérifiez vos méthodes de connexion.",
    password: "Votre mot de passe a été modifié.",
    email: "Votre adresse e-mail a été modifiée.",
    pending: "La suppression de votre compte a été demandée.",
    restored: "La suppression de votre compte a été annulée.",
    used: "Un code de récupération à usage unique a été utilisé.",
    codes: "De nouveaux codes de récupération ont été générés. Les anciens ne sont plus valides.",
    recovered: "Votre compte a été récupéré.",
    totp: "Votre application d’authentification a été configurée ou remplacée.",
    removed: "Votre application d’authentification a été dissociée.",
    added: "Une clé d’accès a été ajoutée.",
    deleted: "Une clé d’accès a été supprimée.",
    enabled: "Une clé d’accès permet désormais de se connecter sans code d’authentification lors des connexions habituelles.",
    disabled: "Une clé d’accès ne permet plus de se connecter sans code d’authentification.",
    renamed: "Une clé d’accès a été renommée.",
    other: "Vos paramètres de vérification en deux étapes ont changé.",
};

const DE: Text = Text {
    signup: "Registrierungscode",
    contact: "Bestätigungscode für die Wiederherstellungsadresse",
    login_code: "Anmeldecode",
    bind: "Bestätigungscode für Ihre E-Mail-Adresse",
    change: "Code für Ihre bisherige E-Mail-Adresse",
    prompt: "Ihr Bestätigungscode lautet",
    signup_hint: "Schließen Sie die Registrierung ab.",
    contact_hint: "Bestätigen Sie die Kontaktadresse für die Kontowiederherstellung.",
    login_hint: "Bestätigen Sie Ihre Anmeldung.",
    bind_hint: "Bestätigen Sie die E-Mail-Adresse, die Sie Ihrem Konto hinzufügen möchten.",
    change_hint: "Bestätigen Sie Ihre bisherige E-Mail-Adresse, bevor Sie sie ändern.",
    reset: "Passwort zurücksetzen",
    reset_link: "Öffnen Sie diesen einmalig gültigen Link innerhalb von 15 Minuten, um Ihr Passwort zurückzusetzen.",
    ignore: "Falls Sie dies nicht angefordert haben, ignorieren Sie diese E-Mail.",
    recovery: "Mit der Bestätigung verknüpfen Sie diese Adresse mit Ihrem Konto und melden alle Geräte ab. Die bisherige Authenticator-App, Wiederherstellungscodes und Passkeys werden entfernt. Richten Sie die App erneut ein.",
    resend: "Geben Sie die Links nicht weiter. Falls der Link abläuft, können Sie hier innerhalb von 24 Stunden einen neuen anfordern.",
    supplement_title: "Weitere Nachweise für die Kontowiederherstellung",
    supplement: "Bestätigen Sie innerhalb von 72 Stunden mit Ihrer bisherigen Authenticator-App, einem Wiederherstellungscode oder einem zuvor verwendeten Gerät, dass das Konto Ihnen gehört. Geben Sie den Link nicht weiter. Der Support fragt nie nach Ihrem Passwort.",
    denied_title: "Ergebnis der Kontowiederherstellung",
    denied: "Antrag {id} wurde abgelehnt oder ist abgelaufen. Warten Sie vor einem neuen Versuch 24 Stunden. Senden Sie niemals Passwörter oder Wiederherstellungscodes per E-Mail.",
    objection_title: "Antrag auf Kontowiederherstellung",
    objection: "Ein Antrag hat die erste Prüfung bestanden. Nach 24 Stunden wird ein Link zur Wiederherstellung versendet. Falls Sie den Antrag nicht gestellt haben, widersprechen Sie sofort unter Kontosicherheit oder über diesen Link. Geben Sie ihn nicht weiter.",
    unlinked: "Ihr Konto wurde wiederhergestellt und diese Adresse wurde entfernt. Falls Sie dies nicht veranlasst haben, wenden Sie sich an die Systemadministration.",
    security: "Sicherheitsmeldung zu Ihrem Konto",
    protect: "Falls Sie dies nicht veranlasst haben, überprüfen Sie hier Ihre Geräte und schützen Sie Ihr Konto.",
    login: "Es gab eine Anmeldung bei Ihrem Konto.",
    failed: "Ein Anmeldeversuch ist fehlgeschlagen.",
    appeal_failed: "Bei einem Antrag auf Kontowiederherstellung konnte der Code der Authenticator-App nicht bestätigt werden.",
    check: "Eine ungewöhnliche Anmeldung erfordert eine zusätzliche Bestätigung. Falls Sie das nicht waren, ändern Sie sofort Ihr Passwort.",
    compromised: "Ihr Konto wurde als kompromittiert gemeldet. Alle Geräte wurden abgemeldet. Setzen Sie Ihr Passwort auf einem vertrauenswürdigen Gerät zurück und prüfen Sie Ihre Anmeldemethoden.",
    password: "Ihr Passwort wurde geändert.",
    email: "Ihre E-Mail-Adresse wurde geändert.",
    pending: "Die Löschung Ihres Kontos wurde beantragt.",
    restored: "Die Löschung Ihres Kontos wurde abgebrochen.",
    used: "Ein einmaliger Wiederherstellungscode wurde verwendet.",
    codes: "Neue Wiederherstellungscodes wurden erstellt. Die bisherigen Codes sind ungültig.",
    recovered: "Ihr Konto wurde wiederhergestellt.",
    totp: "Ihre Authenticator-App wurde eingerichtet oder ersetzt.",
    removed: "Ihre Authenticator-App wurde entfernt.",
    added: "Ein Passkey wurde hinzugefügt.",
    deleted: "Ein Passkey wurde entfernt.",
    enabled: "Mit einem Passkey lässt sich der App-Code bei normalen Anmeldungen jetzt überspringen.",
    disabled: "Mit einem Passkey lässt sich der App-Code nicht mehr überspringen.",
    renamed: "Ein Passkey wurde umbenannt.",
    other: "Ihre Einstellungen für die Bestätigung in zwei Schritten wurden geändert.",
};

const PT: Text = Text {
    signup: "Código de cadastro",
    contact: "Código para o e-mail de recuperação",
    login_code: "Código de acesso",
    bind: "Código de verificação de e-mail",
    change: "Código para seu e-mail atual",
    prompt: "Seu código de verificação é",
    signup_hint: "Conclua a criação da sua conta.",
    contact_hint: "Confirme o e-mail de contato para recuperar sua conta.",
    login_hint: "Confirme este acesso à sua conta.",
    bind_hint: "Confirme o e-mail que você quer vincular à sua conta.",
    change_hint: "Confirme seu endereço de e-mail atual antes de alterá-lo.",
    reset: "Redefina sua senha",
    reset_link: "Abra este link de uso único em até 15 minutos para redefinir sua senha.",
    ignore: "Se você não fez essa solicitação, ignore este e-mail.",
    recovery: "Ao confirmar, você vinculará este e-mail à conta e encerrará todas as sessões. O autenticador, os códigos de recuperação e as chaves de acesso serão removidos. Configure o autenticador novamente.",
    resend: "Não compartilhe os links. Se o link expirar, você pode pedir outro aqui em até 24 horas.",
    supplement_title: "Confirmação adicional para recuperar a conta",
    supplement: "Em até 72 horas, confirme que a conta é sua usando o autenticador anterior, um código de recuperação ou um dispositivo já usado para entrar na conta. Não compartilhe o link. A equipe de suporte nunca solicitará sua senha.",
    denied_title: "Resultado da solicitação de recuperação",
    denied: "A solicitação {id} foi recusada ou expirou. Aguarde 24 horas antes de tentar novamente. Nunca envie senhas ou códigos de recuperação por e-mail.",
    objection_title: "Solicitação de recuperação de conta",
    objection: "A solicitação passou pela análise inicial. Um link de recuperação será enviado após 24 horas. Se você não fez essa solicitação, conteste-a imediatamente em Segurança da conta ou pelo link abaixo. Não compartilhe o link.",
    unlinked: "Sua conta foi recuperada e este e-mail foi desvinculado. Se não foi você, entre em contato com um administrador do sistema.",
    security: "Alerta de segurança da conta",
    protect: "Se não foi você, verifique seus dispositivos e proteja sua conta aqui.",
    login: "Houve um novo acesso à sua conta.",
    failed: "Uma tentativa de acesso falhou.",
    appeal_failed: "Não foi possível verificar o código do aplicativo autenticador durante uma solicitação de recuperação da conta.",
    check: "Uma tentativa de acesso incomum exige verificação adicional. Se não foi você, altere sua senha imediatamente.",
    compromised: "Recebemos um aviso de invasão da conta e encerramos todas as sessões. Redefina a senha em um dispositivo confiável e confira seus métodos de acesso.",
    password: "Sua senha foi alterada.",
    email: "O e-mail vinculado foi alterado.",
    pending: "A exclusão da sua conta foi solicitada.",
    restored: "A exclusão da sua conta foi cancelada.",
    used: "Foi usado um código de recuperação de uso único.",
    codes: "Foram gerados novos códigos de recuperação. Os anteriores perderam a validade.",
    recovered: "Sua conta foi recuperada.",
    totp: "Seu autenticador foi configurado ou substituído.",
    removed: "Seu autenticador foi removido.",
    added: "Uma chave de acesso foi adicionada.",
    deleted: "Uma chave de acesso foi removida.",
    enabled: "Uma chave de acesso agora permite entrar sem o código do autenticador em acessos habituais.",
    disabled: "Uma chave de acesso não permite mais pular o código do autenticador.",
    renamed: "Uma chave de acesso foi renomeada.",
    other: "Suas configurações de verificação em duas etapas foram alteradas.",
};

const RU: Text = Text {
    signup: "Код регистрации",
    contact: "Код для почты восстановления",
    login_code: "Код для входа",
    bind: "Код подтверждения почты",
    change: "Код для текущего адреса почты",
    prompt: "Ваш код подтверждения",
    signup_hint: "Завершите регистрацию аккаунта.",
    contact_hint: "Подтвердите контактный адрес для восстановления доступа.",
    login_hint: "Подтвердите вход в аккаунт.",
    bind_hint: "Подтвердите адрес почты, который вы добавляете в аккаунт.",
    change_hint: "Подтвердите текущий адрес почты перед его изменением.",
    reset: "Сброс пароля",
    reset_link: "Чтобы сбросить пароль, перейдите по этой одноразовой ссылке в течение 15 минут.",
    ignore: "Если вы не запрашивали сброс пароля, проигнорируйте это письмо.",
    recovery: "После подтверждения этот адрес будет привязан к аккаунту, а все сеансы завершатся. Приложение для аутентификации, резервные коды и ключи доступа будут удалены из аккаунта. Настройте приложение заново.",
    resend: "Не пересылайте ссылки. Если срок действия ссылки истёк, запросите новую в течение 24 часов по адресу ниже.",
    supplement_title: "Дополнительная проверка для восстановления доступа",
    supplement: "В течение 72 часов подтвердите, что аккаунт принадлежит вам. Используйте прежнее приложение для аутентификации, резервный код или устройство, с которого вы уже входили. Не пересылайте ссылку. Служба поддержки никогда не попросит ваш пароль.",
    denied_title: "Результат рассмотрения заявки",
    denied: "Заявка {id} отклонена или срок её действия истёк. Повторите попытку через 24 часа. Не отправляйте пароли и резервные коды по почте.",
    objection_title: "Заявка на восстановление доступа",
    objection: "Заявка прошла первичную проверку. Через 24 часа будет отправлена ссылка для восстановления доступа. Если вы не подавали заявку, немедленно оспорьте её в разделе безопасности аккаунта или по ссылке ниже. Не пересылайте ссылку.",
    unlinked: "Доступ к аккаунту восстановлен, этот адрес отвязан. Если вы этого не делали, свяжитесь с системным администратором.",
    security: "Уведомление о безопасности аккаунта",
    protect: "Если это были не вы, проверьте устройства и защитите аккаунт по ссылке ниже.",
    login: "Выполнен вход в аккаунт.",
    failed: "Неудачная попытка входа.",
    appeal_failed: "При подаче заявки на восстановление аккаунта не удалось подтвердить код из приложения-аутентификатора.",
    check: "Необычный вход требует дополнительной проверки. Если это были не вы, немедленно смените пароль.",
    compromised: "Получено сообщение о взломе аккаунта. Все сеансы завершены. Сбросьте пароль на доверенном устройстве и проверьте способы входа.",
    password: "Пароль изменён.",
    email: "Привязанный адрес почты изменён.",
    pending: "Подана заявка на удаление аккаунта.",
    restored: "Удаление аккаунта отменено.",
    used: "Использован одноразовый резервный код.",
    codes: "Созданы новые резервные коды. Прежние коды больше не действуют.",
    recovered: "Доступ к аккаунту восстановлен.",
    totp: "Приложение для аутентификации настроено или заменено.",
    removed: "Приложение для аутентификации отвязано.",
    added: "Добавлен ключ доступа.",
    deleted: "Удалён ключ доступа.",
    enabled: "Для одного из ключей доступа разрешён обычный вход без кода из приложения.",
    disabled: "Для одного из ключей доступа отменён вход без кода из приложения.",
    renamed: "Ключ доступа переименован.",
    other: "Настройки двухэтапной проверки изменены.",
};
