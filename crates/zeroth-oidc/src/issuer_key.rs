use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use p256::pkcs8::DecodePrivateKey;

/// Decode the configured ES256 issuer key into its 32-byte P-256 scalar.
pub fn es256_private_scalar_from_config(private_key: &str) -> Result<Vec<u8>, String> {
    let trimmed = private_key.trim();
    if trimmed.starts_with("-----BEGIN ") {
        let pem = trimmed.replace("\\n", "\n");
        let secret = if pem.starts_with("-----BEGIN EC PRIVATE KEY-----") {
            p256::SecretKey::from_sec1_pem(&pem)
                .map_err(|_| "invalid P-256 SEC1 private key".to_owned())?
        } else {
            p256::SecretKey::from_pkcs8_pem(&pem)
                .map_err(|_| "invalid P-256 PKCS#8 private key".to_owned())?
        };
        return Ok(secret.to_bytes().to_vec());
    }
    if trimmed.starts_with('{') {
        let value = serde_json::from_str::<serde_json::Value>(trimmed)
            .map_err(|error| format!("invalid ES256 JWK JSON: {error}"))?;
        let d = value
            .get("d")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "ES256 JWK private key is missing d".to_owned())?;
        return decode_private_key_bytes(d, "ES256 JWK d");
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return hex_to_bytes(trimmed);
    }

    decode_private_key_bytes(trimmed, "ES256 private key")
}

fn decode_private_key_bytes(value: &str, field_name: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| STANDARD.decode(value))
        .map_err(|error| format!("{field_name} must be base64url, base64, or hex: {error}"))
        .and_then(|bytes| {
            if bytes.len() == 32 {
                Ok(bytes)
            } else {
                Err(format!("{field_name} must decode to 32 bytes"))
            }
        })
}

fn hex_to_bytes(value: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        let byte = u8::from_str_radix(&value[index..index + 2], 16)
            .map_err(|error| format!("invalid hex ES256 private key: {error}"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

use zeroth_machine::crypto::{JwtSigningKey, SigningAlgorithm};

pub fn signing_key_from_config(
    algorithm: SigningAlgorithm,
    private_key: &str,
) -> Result<JwtSigningKey, String> {
    match algorithm {
        SigningAlgorithm::MlDsa44 => {
            JwtSigningKey::ml_dsa_from_config(private_key).map_err(String::from)
        }
        SigningAlgorithm::Es256 => {
            let scalar = es256_private_scalar_from_config(private_key)?;
            p256::ecdsa::SigningKey::from_slice(&scalar)
                .map(JwtSigningKey::Es256)
                .map_err(|_| "invalid ES256 private key".into())
        }
    }
}
