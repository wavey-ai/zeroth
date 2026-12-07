//! The JOSE algorithms supported for Zeroth signatures (RFC 7518 and RFC 9964).
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer as _, Verifier as _},
};
use p256::ecdsa::{
    signature::{Signer as _, Verifier as _},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

pub const ML_DSA_44: &str = "ML-DSA-44";
pub const ML_DSA_SEED_PREFIX: &str = "ml-dsa-44:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum SigningAlgorithm {
    #[default]
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ES256")]
    Es256,
}

impl SigningAlgorithm {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            ML_DSA_44 => Ok(Self::MlDsa44),
            "ES256" => Ok(Self::Es256),
            _ => Err("signing algorithm must be ML-DSA-44 or ES256"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => ML_DSA_44,
            Self::Es256 => "ES256",
        }
    }

    pub(crate) fn signature_size(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::SIG_LEN,
            Self::Es256 => 64,
        }
    }

    pub fn private_key_binding(self) -> &'static str {
        match self {
            Self::MlDsa44 => "JWT_ML_DSA_44_PRIVATE_KEY",
            Self::Es256 => "JWT_ES256_PRIVATE_KEY",
        }
    }
}

pub enum JwtSigningKey {
    MlDsa44(Box<ml_dsa_44::PrivateKey>),
    Es256(SigningKey),
}

impl JwtSigningKey {
    pub fn ml_dsa_from_config(value: &str) -> Result<Self, &'static str> {
        let encoded = value
            .trim()
            .strip_prefix(ML_DSA_SEED_PREFIX)
            .ok_or("missing ML-DSA-44 seed prefix")?;
        let mut seed = [0; 32];
        if encoded.len() != 43 || URL_SAFE_NO_PAD.decode_slice(encoded, &mut seed) != Ok(32) {
            return Err("invalid ML-DSA-44 seed");
        }
        let (_, key) = ml_dsa_44::KG::keygen_from_seed(&seed);
        Ok(Self::MlDsa44(Box::new(key)))
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::MlDsa44(_) => SigningAlgorithm::MlDsa44,
            Self::Es256(_) => SigningAlgorithm::Es256,
        }
    }

    pub fn public_jwk(&self, kid: &str) -> PublicJwk {
        let mut jwk = PublicJwk {
            kid: kid.into(),
            key_use: "sig".into(),
            alg: self.algorithm().name().into(),
            kty: String::new(),
            crv: String::new(),
            x: String::new(),
            y: String::new(),
            public_key: None,
        };
        match self {
            Self::MlDsa44(key) => {
                jwk.kty = "AKP".into();
                jwk.public_key = Some(URL_SAFE_NO_PAD.encode(key.get_public_key().into_bytes()));
            }
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                // A P-256 verifying key always has an affine uncompressed point.
                jwk.kty = "EC".into();
                jwk.crv = "P-256".into();
                jwk.x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
                jwk.y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
            }
        }
        jwk
    }

    pub fn sign(&self, input: &[u8]) -> Result<String, &'static str> {
        match self {
            Self::MlDsa44(key) => {
                let mut randomness = [0; 32];
                getrandom::getrandom(&mut randomness)
                    .map_err(|_| "ML-DSA signing randomness unavailable")?;
                key.try_sign_with_seed(&randomness, input, &[])
                    .map(|sig| URL_SAFE_NO_PAD.encode(sig))
            }
            Self::Es256(key) => {
                let sig: Signature = key.try_sign(input).map_err(|_| "ES256 signing failed")?;
                Ok(URL_SAFE_NO_PAD.encode(sig.to_bytes()))
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicJwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub alg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub crv: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub y: String,
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

pub enum JwtVerifyingKey {
    MlDsa44(Box<ml_dsa_44::PublicKey>),
    Es256(VerifyingKey),
}

impl PublicJwk {
    pub fn verifying_key(&self) -> Result<JwtVerifyingKey, &'static str> {
        if self.key_use != "sig" || self.kid.trim().is_empty() {
            return Err("public JWK requires use=sig and a key ID");
        }
        match (self.kty.as_str(), self.alg.as_str()) {
            ("AKP", ML_DSA_44) if self.crv.is_empty() && self.x.is_empty() && self.y.is_empty() => {
                let encoded = self
                    .public_key
                    .as_deref()
                    .ok_or("missing ML-DSA-44 public key")?;
                let mut bytes = [0; ml_dsa_44::PK_LEN];
                if encoded.len() != (bytes.len() * 4).div_ceil(3)
                    || URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(ml_dsa_44::PK_LEN)
                {
                    return Err("invalid ML-DSA-44 public key encoding");
                }
                let key = ml_dsa_44::PublicKey::try_from_bytes(bytes)?;
                Ok(JwtVerifyingKey::MlDsa44(Box::new(key)))
            }
            ("EC", "ES256") if self.crv == "P-256" && self.public_key.is_none() => {
                let mut point = [0; 65];
                point[0] = 4;
                for (coordinate, dest) in [(&self.x, 1), (&self.y, 33)] {
                    let dest = &mut point[dest..dest + 32];
                    if URL_SAFE_NO_PAD
                        .decode_slice(coordinate, dest)
                        .or_else(|_| URL_SAFE.decode_slice(coordinate, dest))
                        != Ok(32)
                    {
                        return Err("invalid base64url P-256 coordinate");
                    }
                }
                VerifyingKey::from_sec1_bytes(&point)
                    .map(JwtVerifyingKey::Es256)
                    .map_err(|_| "invalid P-256 public point")
            }
            _ => Err("unsupported JWK algorithm or key parameters"),
        }
    }
}

impl JwtVerifyingKey {
    pub fn verify(&self, input: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::MlDsa44(key) => sig.try_into().is_ok_and(|sig| key.verify(input, sig, &[])),
            Self::Es256(key) => {
                Signature::try_from(sig).is_ok_and(|sig| key.verify(input, &sig).is_ok())
            }
        }
    }
}
