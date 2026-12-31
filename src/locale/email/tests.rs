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
            assert!(!html.contains("<img") && !html.contains("<script") && !html.contains("url("));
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
    if std::env::var_os("DN7_PRINT_MAIL_SAMPLE").is_some() {
        println!(
            "DN7_SAMPLE={}",
            serde_json::json!({"subject":"DN7 ID · 登录验证邮件样式预览（测试）","html":html})
        );
    }
}
