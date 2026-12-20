use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

pub struct Mailer {
    transport: Option<AsyncSmtpTransport<Tokio1Executor>>,
    from: Option<Mailbox>,
}

impl Mailer {
    pub fn new(cfg: &Config) -> Result<Self> {
        if cfg.smtp_host.is_empty() {
            tracing::warn!("SMTP_HOST 未配置，邮件将只写入日志");
            return Ok(Self {
                transport: None,
                from: None,
            });
        }

        let from: Mailbox = cfg
            .smtp_from
            .parse()
            .context("SMTP_FROM 不是合法的邮箱地址")?;

        let builder = if !cfg.smtp_tls {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.smtp_host)
        } else if cfg.smtp_port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.smtp_host)?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host)?
        }
        .port(cfg.smtp_port);

        let builder = if cfg.smtp_username.is_empty() {
            builder
        } else {
            builder.credentials(Credentials::new(
                cfg.smtp_username.clone(),
                cfg.smtp_password.clone(),
            ))
        };

        Ok(Self {
            transport: Some(builder.build()),
            from: Some(from),
        })
    }

    /// 返回 true 表示已交给 SMTP；false 表示未配置 SMTP，仅记录日志。
    pub async fn send(&self, recipient: &str, subject: &str, body: &str) -> Result<bool> {
        let Some(transport) = &self.transport else {
            tracing::info!(recipient, subject, %body, "邮件未发送（SMTP 未配置）");
            return Ok(false);
        };
        let from = self
            .from
            .clone()
            .ok_or_else(|| anyhow!("SMTP_FROM 未配置"))?;

        let email = Message::builder()
            .from(from)
            .to(recipient
                .parse::<Mailbox>()
                .with_context(|| format!("收件人格式不正确：{recipient}"))?)
            .subject(subject)
            .body(body.to_string())?;
        transport.send(email).await?;
        Ok(true)
    }
}
