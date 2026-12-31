//! Table-based layout with inline defaults for clients that strip head styles.
use super::{Template, labels::labels, text};

pub(super) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn paragraph(s: &str) -> String {
    format!(
        r#"<p class="sub" style="margin:0 0 16px;font-size:15px;line-height:26px;color:#425675;overflow-wrap:anywhere">{}</p>"#,
        escape(s)
    )
}

fn panel(code: &str, validity: &str) -> String {
    format!(
        r#"<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:22px 0"><tr>
<td align="center" class="panel" style="background-color:#eff4ff;border:1px solid #dbe5ff;border-radius:14px;padding:22px 6px 18px">
<div class="otp" dir="ltr" style="font:700 38px/48px 'SFMono-Regular',Consolas,'Liberation Mono',monospace;color:#204cb5;letter-spacing:8px;padding-left:8px;font-variant-numeric:tabular-nums;white-space:nowrap">{}</div>
<div class="muted" style="font-size:13px;line-height:22px;margin-top:6px;color:#536988">{}</div>
</td></tr></table>"#,
        escape(code),
        escape(validity)
    )
}

// Use the original, escaped URL in both forms. Never rewrite hash fragments
// or route one-time links through an external tracker.
fn web_link(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    (url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && (url.scheme() == "https" || (local && url.scheme() == "http"))
        && !raw.chars().any(char::is_control))
    .then(|| escape(raw))
}

fn address(url: &str) -> String {
    format!(
        r#"<a class="link" dir="ltr" href="{url}" style="color:#265cde;font-family:Arial,sans-serif;font-size:13px;line-height:20px;word-break:break-all;overflow-wrap:anywhere;text-decoration:underline">{url}</a>"#
    )
}

fn action(url: &str, label: &str, fallback: &str) -> String {
    let Some(url) = web_link(url) else {
        return String::new();
    };
    format!(
        r#"<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:22px 0"><tr><td class="button" align="center" style="background-color:#265cde;border-radius:10px;mso-padding-alt:13px 24px">
<a class="button" href="{url}" style="display:inline-block;background-color:#265cde;border-radius:10px;padding:13px 24px;color:#ffffff;text-decoration:none;font-size:15px;line-height:22px;font-weight:600">{}</a>
</td></tr></table>
<p class="muted" style="margin:0 0 20px;color:#63728a;font-size:13px;line-height:21px">{}<br>{}</p>"#,
        escape(label),
        escape(fallback),
        address(&url)
    )
}

impl Template<'_> {
    pub(crate) fn html(self, language: &str) -> String {
        self.frame(language, None)
    }

    #[cfg(test)]
    pub(super) fn preview(self, language: &str) -> String {
        self.frame(language, Some(labels(language).preview))
    }

    fn frame(self, language: &str, preview: Option<&str>) -> String {
        let lang = if crate::locale::LANGUAGES.contains(&language) {
            language
        } else {
            "en"
        };
        let t = text(lang);
        let copy = labels(lang);
        let (title, plain) = self.parts(t);
        let mut content = String::new();
        if let Some(caption) = preview {
            content.push_str(&paragraph(caption));
        }
        let preheader = match self {
            Self::Signup(code)
            | Self::Contact(code)
            | Self::LoginCode(code)
            | Self::Bind(code)
            | Self::Change(code) => {
                let minutes = if matches!(self, Self::Bind(_) | Self::Change(_)) {
                    "10"
                } else {
                    "5"
                };
                let note = if matches!(self, Self::Change(_)) {
                    copy.change_note
                } else {
                    copy.code_note
                };
                content.push_str(&panel(code, &copy.validity.replace("{minutes}", minutes)));
                content.push_str(&paragraph(note));
                note
            }
            Self::Reset(url) | Self::Recovery { url, .. } => {
                content.push_str(&paragraph(t.reset_link));
                if matches!(self, Self::Recovery { .. }) {
                    content.push_str(&paragraph(t.recovery));
                }
                content.push_str(&action(url, copy.reset, copy.fallback));
                if let Self::Recovery { resend, .. } = self {
                    content.push_str(&paragraph(t.resend));
                    if let Some(link) = web_link(resend) {
                        content.push_str(&address(&link));
                    }
                } else {
                    content.push_str(&paragraph(t.ignore));
                }
                t.reset_link
            }
            Self::Supplement(url) | Self::Objection(url) => {
                let (note, button) = if matches!(self, Self::Supplement(_)) {
                    (t.supplement, copy.supplement)
                } else {
                    (t.objection, copy.objection)
                };
                content.push_str(&paragraph(note));
                content.push_str(&action(url, button, copy.fallback));
                note
            }
            Self::Notice { action: event, url } => {
                let note = t.event(event);
                content.push_str(&paragraph(note));
                content.push_str(&paragraph(t.protect));
                content.push_str(&action(url, copy.security, copy.fallback));
                note
            }
            Self::Denied(_) | Self::Unlinked => {
                content.push_str(&paragraph(&plain));
                title
            }
        };
        format!(
            include_str!("frame.html"),
            title = escape(title),
            lang = lang,
            content = content,
            preheader = escape(preview.unwrap_or(preheader)),
            spacer = "&zwnj;&nbsp;".repeat(48),
            footer = escape(copy.footer)
        )
    }
}
