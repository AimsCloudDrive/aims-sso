use anyhow::Result;
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::{decode, encode, Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use rsa::pkcs8::EncodePublicKey;
use rsa::{Oaep, RsaPrivateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 忘记密码流程中用于前端加密新密码的 RSA-OAEP 密钥对（仅存在于服务进程内存）。
pub struct PasswordCipher {
    private_key: RsaPrivateKey,
    public_key_spki_base64: String,
}

impl PasswordCipher {
    pub fn generate() -> Result<Self> {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, 3072)
            .map_err(|error| anyhow::anyhow!("生成密码加密密钥失败: {error}"))?;
        let public_key = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|error| anyhow::anyhow!("导出密码加密公钥失败: {error}"))?;
        Ok(Self {
            private_key,
            public_key_spki_base64: STANDARD.encode(public_key.as_bytes()),
        })
    }

    pub fn public_key_spki_base64(&self) -> &str {
        &self.public_key_spki_base64
    }

    pub fn decrypt(&self, ciphertext_base64: &str) -> Result<String> {
        let ciphertext = STANDARD
            .decode(ciphertext_base64.trim())
            .map_err(|error| anyhow::anyhow!("密码密文格式错误: {error}"))?;
        let plaintext = self
            .private_key
            .decrypt(Oaep::new::<Sha256>(), &ciphertext)
            .map_err(|error| anyhow::anyhow!("密码解密失败: {error}"))?;
        String::from_utf8(plaintext).map_err(|error| anyhow::anyhow!("密码编码无效: {error}"))
    }
}

pub const ISSUER: &str = "aims-sso";

pub fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buffer);
    URL_SAFE_NO_PAD.encode(buffer)
}

/// 生成满足门户密码策略的随机密码（8-64 位，至少包含字母和数字）。
pub fn random_password() -> String {
    loop {
        let candidate = random_token(24);
        let has_letter = candidate.chars().any(|c| c.is_ascii_alphabetic());
        let has_digit = candidate.chars().any(|c| c.is_ascii_digit());
        if has_letter && has_digit && candidate.len() >= 8 && candidate.len() <= 64 {
            return candidate;
        }
    }
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// S256 PKCE: BASE64URL(SHA256(ASCII(verifier)))，无 padding。
pub fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn argon2() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, Some(32)).expect("argon2 参数合法");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("密码哈希失败: {error}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => argon2().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

/// 定长比较，避免通过比较耗时推断密钥。
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub name: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(default)]
    pub sid: String,
}

pub fn issue_access_token(
    secret: &str,
    client_id: &str,
    user: &crate::models::User,
    session_id: &str,
    ttl_seconds: i64,
) -> Result<String> {
    let issued_at = chrono::Utc::now().timestamp();
    let claims = Claims {
        iss: ISSUER.to_string(),
        aud: client_id.to_string(),
        sub: user.id.clone(),
        username: user.username.clone(),
        email: user.email.clone().unwrap_or_default(),
        name: user.name.clone(),
        iat: issued_at,
        exp: issued_at + ttl_seconds,
        jti: uuid::Uuid::new_v4().to_string(),
        sid: session_id.to_string(),
    };
    encode(
        &Header::new(JwtAlgorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|error| anyhow::anyhow!("签发访问令牌失败: {error}"))
}

pub fn verify_access_token(secret: &str, token: &str) -> Option<Claims> {
    let mut validation = Validation::new(JwtAlgorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.validate_aud = false;
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .ok()
    .map(|data| data.claims)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepUpClaims {
    pub purpose: String,
    pub sub: String,
    pub aud: String,
    pub sid: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub fn issue_step_up_token(
    secret: &str,
    user_id: &str,
    session_id: &str,
    ttl_seconds: i64,
) -> Result<String> {
    let issued_at = chrono::Utc::now().timestamp();
    let claims = StepUpClaims {
        purpose: "step_up".to_string(),
        sub: user_id.to_string(),
        aud: crate::access::PATROL_CLIENT_ID.to_string(),
        sid: session_id.to_string(),
        iat: issued_at,
        exp: issued_at + ttl_seconds,
        jti: uuid::Uuid::new_v4().to_string(),
    };
    encode(
        &Header::new(JwtAlgorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|error| anyhow::anyhow!("签发二次验证令牌失败: {error}"))
}

pub fn verify_step_up_token(
    secret: &str,
    token: &str,
    user_id: &str,
    session_id: &str,
) -> bool {
    let mut validation = Validation::new(JwtAlgorithm::HS256);
    validation.validate_aud = false;
    let Ok(data) = decode::<StepUpClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    ) else {
        return false;
    };
    let claims = data.claims;
    claims.purpose == "step_up"
        && claims.sub == user_id
        && claims.aud == crate::access::PATROL_CLIENT_ID
        && claims.sid == session_id
}
