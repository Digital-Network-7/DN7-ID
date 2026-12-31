pub(super) struct Labels {
    pub(super) validity: &'static str,
    pub(super) change_note: &'static str,
    pub(super) code_note: &'static str,
    pub(super) reset: &'static str,
    pub(super) supplement: &'static str,
    pub(super) objection: &'static str,
    pub(super) security: &'static str,
    pub(super) footer: &'static str,
    pub(super) fallback: &'static str,
    #[cfg(test)]
    pub(super) preview: &'static str,
}

pub(super) fn labels(language: &str) -> &'static Labels {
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

const ZH_CN: Labels = Labels {
    validity: "{minutes} 分钟内有效",
    change_note: "用于验证原邮箱。如非本人操作，请立即保护账号。",
    code_note: "请勿将验证码告诉他人。若非本人操作，请忽略此邮件。",
    reset: "重置密码",
    supplement: "补充申诉材料",
    objection: "查看申诉并提出异议",
    security: "查看账号安全",
    footer: "此邮件由 DN7 ID 自动发送，请勿回复。",
    fallback: "如按钮无法使用，请复制下方链接到浏览器中打开。",
    #[cfg(test)]
    preview: "这是一封样式预览邮件，示例验证码无效，无需操作。",
};

const ZH_TW: Labels = Labels {
    validity: "{minutes} 分鐘內有效",
    change_note: "用於驗證原信箱。若非本人操作，請立即保護帳號。",
    code_note: "請勿將驗證碼提供給他人。若非本人操作，請忽略此郵件。",
    reset: "重設密碼",
    supplement: "補充申訴資料",
    objection: "查看申訴並提出異議",
    security: "查看帳號安全性",
    footer: "此郵件由 DN7 ID 自動寄出，請勿回覆。",
    fallback: "若無法使用按鈕，請複製下方連結並貼到瀏覽器開啟。",
    #[cfg(test)]
    preview: "這是郵件樣式預覽。範例驗證碼無效，無須採取任何動作。",
};

const EN: Labels = Labels {
    validity: "Valid for {minutes} minutes",
    change_note: "Use this code to verify your current email address. If you didn’t request this change, secure your account immediately.",
    code_note: "Never share this code. If you didn’t request it, ignore this email.",
    reset: "Reset password",
    supplement: "Provide more proof",
    objection: "Review and dispute request",
    security: "Review account security",
    footer: "DN7 ID sent this email automatically. Please don’t reply.",
    fallback: "If the button doesn’t work, copy the link below and paste it into your browser.",
    #[cfg(test)]
    preview: "This is a preview of the email design. The sample code is invalid. No action is needed.",
};

const JA: Labels = Labels {
    validity: "{minutes} 分間有効",
    change_note: "現在のメールアドレスを確認するためのコードです。心当たりがない場合は、すぐにアカウントを保護してください。",
    code_note: "確認コードは他の人に教えないでください。心当たりがない場合はこのメールを無視してください。",
    reset: "パスワードを再設定する",
    supplement: "追加の本人確認を行う",
    objection: "申請を確認して異議を申し立てる",
    security: "アカウントのセキュリティを確認する",
    footer: "このメールは DN7 ID から自動送信されています。返信はご遠慮ください。",
    fallback: "ボタンが使えない場合は、以下のリンクをコピーしてブラウザのアドレスバーに貼り付けてください。",
    #[cfg(test)]
    preview: "メールのデザインを確認するためのプレビューです。サンプルの確認コードは無効です。操作は不要です。",
};

const KO: Labels = Labels {
    validity: "{minutes}분 동안 유효",
    change_note: "기존 이메일 주소를 인증하는 코드입니다. 본인이 변경을 요청하지 않았다면 즉시 계정을 보호하세요.",
    code_note: "인증 코드를 다른 사람에게 알려 주지 마세요. 본인이 요청하지 않았다면 이 이메일을 무시하세요.",
    reset: "비밀번호 재설정",
    supplement: "계정 소유권 추가 인증",
    objection: "복구 요청 확인 및 이의 제기",
    security: "계정 보안 확인",
    footer: "DN7 ID에서 자동으로 보낸 이메일입니다. 회신하지 마세요.",
    fallback: "버튼이 작동하지 않으면 아래 링크를 복사해 브라우저 주소창에 붙여 넣으세요.",
    #[cfg(test)]
    preview: "이메일 디자인 미리보기입니다. 예시 인증 코드는 유효하지 않으며 별도의 조치가 필요하지 않습니다.",
};

const FR: Labels = Labels {
    validity: "Valable pendant {minutes} minutes",
    change_note: "Ce code sert à vérifier votre adresse e-mail actuelle. Si vous n’avez pas demandé ce changement, protégez immédiatement votre compte.",
    code_note: "Ne communiquez ce code à personne. Si vous ne l’avez pas demandé, ignorez cet e-mail.",
    reset: "Réinitialiser le mot de passe",
    supplement: "Fournir des justificatifs",
    objection: "Vérifier et contester la demande",
    security: "Vérifier la sécurité du compte",
    footer: "Cet e-mail a été envoyé automatiquement par DN7 ID. Merci de ne pas y répondre.",
    fallback: "Si le bouton ne fonctionne pas, copiez le lien ci-dessous et collez-le dans votre navigateur.",
    #[cfg(test)]
    preview: "Ceci est un aperçu de la mise en page de l’e-mail. Le code fourni en exemple est invalide. Aucune action n’est requise.",
};

const DE: Labels = Labels {
    validity: "{minutes} Minuten gültig",
    change_note: "Mit diesem Code bestätigen Sie Ihre bisherige E-Mail-Adresse. Falls Sie die Änderung nicht angefordert haben, schützen Sie sofort Ihr Konto.",
    code_note: "Geben Sie den Code nicht weiter. Falls Sie ihn nicht angefordert haben, ignorieren Sie diese E-Mail.",
    reset: "Passwort zurücksetzen",
    supplement: "Nachweise ergänzen",
    objection: "Antrag prüfen und widersprechen",
    security: "Kontosicherheit prüfen",
    footer: "DN7 ID hat diese E-Mail automatisch versendet. Bitte antworten Sie nicht darauf.",
    fallback: "Falls die Schaltfläche nicht funktioniert, kopieren Sie den folgenden Link in die Adresszeile Ihres Browsers.",
    #[cfg(test)]
    preview: "Dies ist eine Vorschau des E-Mail-Designs. Der Beispielcode ist ungültig. Sie müssen nichts tun.",
};

const ES: Labels = Labels {
    validity: "Válido durante {minutes} minutos",
    change_note: "Usa este código para verificar tu correo actual. Si no solicitaste el cambio, protege tu cuenta de inmediato.",
    code_note: "No compartas este código con nadie. Si no lo solicitaste, ignora este mensaje.",
    reset: "Restablecer contraseña",
    supplement: "Aportar más pruebas",
    objection: "Revisar y objetar la solicitud",
    security: "Revisar la seguridad de la cuenta",
    footer: "DN7 ID envió este correo automáticamente. Por favor, no respondas.",
    fallback: "Si el botón no funciona, copia el enlace de abajo y pégalo en tu navegador.",
    #[cfg(test)]
    preview: "Esta es una vista previa del diseño del correo. El código de ejemplo no es válido. No tienes que hacer nada.",
};

const PT: Labels = Labels {
    validity: "Válido por {minutes} minutos",
    change_note: "Use este código para verificar seu e-mail atual. Se você não solicitou a alteração, proteja sua conta imediatamente.",
    code_note: "Não compartilhe este código com ninguém. Se você não o solicitou, ignore este e-mail.",
    reset: "Redefinir senha",
    supplement: "Enviar mais comprovantes",
    objection: "Analisar e contestar a solicitação",
    security: "Verificar a segurança da conta",
    footer: "Este e-mail foi enviado automaticamente pelo DN7 ID. Por favor, não responda.",
    fallback: "Se o botão não funcionar, copie o link abaixo e cole na barra de endereços do navegador.",
    #[cfg(test)]
    preview: "Esta é uma prévia do visual do e-mail. O código de exemplo é inválido. Você não precisa fazer nada.",
};

const RU: Labels = Labels {
    validity: "Действует {minutes} минут",
    change_note: "Этот код нужен для подтверждения текущего адреса почты. Если вы не запрашивали смену адреса, немедленно защитите аккаунт.",
    code_note: "Никому не сообщайте этот код. Если вы его не запрашивали, проигнорируйте это письмо.",
    reset: "Сбросить пароль",
    supplement: "Подтвердить владение аккаунтом",
    objection: "Проверить и оспорить заявку",
    security: "Проверить безопасность аккаунта",
    footer: "DN7 ID отправил это письмо автоматически. Пожалуйста, не отвечайте на него.",
    fallback: "Если кнопка не работает, скопируйте ссылку ниже и вставьте её в адресную строку браузера.",
    #[cfg(test)]
    preview: "Это предварительный просмотр оформления письма. Код из примера недействителен. Ничего делать не нужно.",
};
