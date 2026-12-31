use super::Template::*;
use super::{Template, labels::labels};
use uuid::Uuid;

#[test]
fn every_template_has_a_localized_responsive_alternative() {
    let url = "https://example.invalid/reset?via=mail&lang=en#ticket=sample";
    let resend = "https://example.invalid/appeal#resend=sample";
    let id = Uuid::nil();
    for lang in crate::locale::LANGUAGES {
        let copy = labels(lang);
        for message in [
            Signup("012345"),
            Contact("012345"),
            LoginCode("012345"),
            Bind("012345"),
            Change("012345"),
            Reset(url),
            Supplement(url),
            Recovery { url, resend },
            Objection(url),
            Denied(id),
            Unlinked,
            Notice {
                action: "security.passkey_enabled",
                url,
            },
        ] {
            let html = message.html(lang);
            assert!(html.contains(&format!("lang=\"{lang}\"")));
            assert!(html.contains("prefers-color-scheme: dark") && html.contains("viewport"));
            assert!(html.contains("DN7 ID") && html.contains("</html>") && html.len() < 18000);
            assert_eq!(html.matches("<img ").count(), 1);
            assert!(html.contains(r#"src="cid:dn7-id-logo@id.dn7.cn""#));
            assert!(!html.contains("<script") && !html.contains("url("));
            assert!(!html.contains("{minutes}") && !html.contains("{code}"));
            match message {
                Signup(_) | Contact(_) | LoginCode(_) | Bind(_) | Change(_) => {
                    assert_eq!(html.matches("012345").count(), 1);
                    assert!(!html.contains("href="));
                    let minutes = if matches!(message, Bind(_) | Change(_)) {
                        "10"
                    } else {
                        "5"
                    };
                    assert!(html.contains(&super::html::escape(
                        &copy.validity.replace("{minutes}", minutes)
                    )));
                    let note = if matches!(message, Change(_)) {
                        copy.change_note
                    } else {
                        copy.code_note
                    };
                    assert!(html.contains(&super::html::escape(note)));
                }
                Denied(_) => assert!(html.contains(&id.to_string())),
                Unlinked => assert!(!html.contains("href=")),
                _ => {
                    let encoded = url.replace('&', "&amp;");
                    assert!(html.contains(&format!("href=\"{encoded}\"")));
                    assert!(html.contains(&format!(">{encoded}</a>")));
                    if matches!(message, Recovery { .. }) {
                        assert!(html.contains(resend));
                    }
                }
            }
        }
    }
}

#[test]
fn variable_text_is_escaped_and_only_web_links_become_actions() {
    let html = Template::Bind("<em>\"&'").html("unknown");
    assert!(!html.contains("<em>") && html.contains("&lt;em&gt;"));
    assert!(html.contains("lang=\"en\""));
    let html = Template::Reset("not a link").html("zh-CN");
    assert!(!html.contains("href="));
    let html = Template::Reset("http://localhost:17170/reset#ticket=sample").html("zh-CN");
    assert!(html.contains("href=\"http://localhost:17170/reset#ticket=sample\""));
}

#[test]
fn preview_uses_a_fictitious_code_and_has_no_actions() {
    let lang = "zh-CN";
    let sample = Template::LoginCode("306821");
    let html = sample.preview(lang);
    assert!(!html.contains("href="));
    assert!(html.contains(labels(lang).preview));
    assert!(html.contains("306821"));
    let live = sample.html(lang);
    assert_eq!(summary(&html), summary(&live));
    assert_eq!(
        html.split_once("306821").unwrap().0,
        live.split_once("306821").unwrap().0
    );
    assert!(html.find("306821").unwrap() < html.find(labels(lang).preview).unwrap());
    if std::env::var_os("DN7_PRINT_MAIL_SAMPLE").is_some() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let (subject, body) = sample.render(lang);
        let data = serde_json::json!({
            "to":"recipient@example.invalid", "subject":subject,
            "body":format!("{body}\n\n{}",labels(lang).preview)
        });
        let message =
            crate::mail::compose_message("mail@example.invalid", &data, Some(html.clone()))
                .unwrap();
        println!(
            "DN7_SAMPLE={}",
            serde_json::json!({"subject":subject,"html":html,"mime":STANDARD.encode(message.formatted())})
        );
    }
}

fn summary(html: &str) -> &str {
    html.split_once("mso-hide:all\">")
        .unwrap()
        .1
        .split_once("&zwnj;")
        .unwrap()
        .0
}

#[test]
fn localized_codes_are_adjacent_to_the_prompt_and_absent_from_the_inbox_preview() {
    for (lang, keyword) in [
        ("zh-CN", "验证码"),
        ("zh-TW", "驗證碼"),
        ("en", "code"),
        ("ja", "確認コード"),
        ("ko", "인증 코드"),
        ("fr", "code"),
        ("de", "code"),
        ("es", "código"),
        ("pt", "código"),
        ("ru", "код"),
    ] {
        let mut titles = std::collections::HashSet::new();
        let mut summaries = std::collections::HashSet::new();
        let digits = "004821";
        for mail in [
            Signup(digits),
            Contact(digits),
            LoginCode(digits),
            Bind(digits),
            Change(digits),
        ] {
            let (subject, plain) = mail.render(lang);
            let html = mail.html(lang);
            let preview = summary(&html);
            assert!(subject.to_lowercase().contains(keyword), "{subject}");
            assert!(!subject.contains(digits));
            assert!(
                !preview.is_empty() && !preview.contains(|c: char| c.is_ascii_digit()),
                "{preview}"
            );
            assert!(titles.insert(subject));
            assert!(summaries.insert(preview.to_string()));
            let (intro, _) = plain.split_once(digits).unwrap();
            assert!(
                intro.to_lowercase().contains(keyword) && intro.ends_with(' '),
                "{plain}"
            );
            assert!(!intro.contains(|c: char| c.is_ascii_digit()));
            assert_eq!(plain.matches(digits).count(), 1);
            assert_eq!(html.matches(digits).count(), 1);
            // Read the same paragraph a mail client receives, ignoring the typography.
            let paragraph = html
                .split("</p>")
                .find(|part| part.contains(digits))
                .unwrap()
                .rsplit_once("<p ")
                .unwrap()
                .1
                .split_once('>')
                .unwrap()
                .1;
            let visible: String = paragraph
                .split('<')
                .map(|s| s.split_once('>').map_or(s, |(_, v)| v))
                .collect();
            assert_eq!(visible, format!("{}{digits}", super::html::escape(intro)));
        }
    }
}

#[test]
fn chinese_login_is_identifiable_without_opening_the_message() {
    let mail = LoginCode("123456");
    let (subject, plain) = mail.render("zh-CN");
    assert_eq!(subject, "DN7 ID 登录验证码");
    assert!(plain.starts_with("您的验证码是 123456"));
    assert!(summary(&mail.html("zh-CN")).contains("登录"));
}
