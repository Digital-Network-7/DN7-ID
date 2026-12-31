//! Separate budgets for interactive codes, recovery and security notices.
//! Use an outbox ID for per-recipient idempotence, and charge each physical
//! delivery attempt to the appropriate shared hourly ceiling.
use super::*;
use crate::protection::window;
#[derive(Clone, Copy)]
pub(crate) enum Class {
    Code,
    Recovery,
    Security,
}
impl Class {
    pub(crate) fn from_template(template: Template<'_>) -> Self {
        match template {
            Template::Signup(_)
            | Template::Contact(_)
            | Template::LoginCode(_)
            | Template::Bind(_)
            | Template::Change(_) => Self::Code,
            Template::Reset(_)
            | Template::Supplement(_)
            | Template::Recovery { .. }
            | Template::Denied(_) => Self::Recovery,
            Template::Objection(_) | Template::Unlinked | Template::Notice { .. } => Self::Security,
        }
    }
    fn limits(self) -> (&'static str, i64, i64) {
        match self {
            Self::Code => ("code", 10, 750),
            Self::Recovery => ("recovery", 4, 100),
            Self::Security => ("security", 6, 150),
        }
    }
    async fn warning(self, s: &State, scope: &'static str) -> Result<()> {
        let (kind, _, _) = self.limits();
        if s.rate_exact("mail-alert", &format!("{kind}:{scope}"), i64::MAX, 600)
            .await?
            == 1
        {
            tracing::warn!(target:"dn7_id::capacity",event="mail_limit",kind,scope,"outbound mail throttled");
        }
        Ok(())
    }
    pub(crate) async fn recipient(self, s: &State, to: &str, id: Uuid) -> Result<()> {
        let (kind, daily, _) = self.limits();
        let address = valid_mail(to)?;
        let key = s.key(&format!("mail-day-{kind}"), &address);
        if !window::reserve(s, &key, &id.to_string(), 86400, daily).await? {
            self.warning(s, "recipient").await?;
            return Err(slow());
        }
        Ok(())
    }
    pub(super) async fn release_recipient(self, s: &State, to: &str, id: Uuid) -> Result<()> {
        let (kind, _, _) = self.limits();
        let key = s.key(&format!("mail-day-{kind}"), &valid_mail(to)?);
        s.redis
            .clone()
            .zrem::<_, _, ()>(key, id.to_string())
            .await?;
        Ok(())
    }
    pub(crate) async fn delivery(self, s: &State, to: &str, id: Uuid) -> Result<()> {
        self.recipient(s, to, id).await?;
        let (kind, _, hourly) = self.limits();
        if !window::reserve(
            s,
            &s.key("mail-hour", kind),
            &Uuid::new_v4().to_string(),
            3600,
            hourly,
        )
        .await?
        {
            self.warning(s, "hour").await?;
            return Err(slow());
        }
        Ok(())
    }
}
