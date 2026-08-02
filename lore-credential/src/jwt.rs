// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use jsonwebtoken::TokenData;
use lore_base::lore_debug;
use lore_error_set::prelude::*;
use serde::Deserialize;
use serde_with::OneOrMany;
use serde_with::formats::PreferMany;
use serde_with::serde_as;

use crate::token_store::IdentityToken;

#[derive(Debug, Default, Clone)]
pub struct UserInfo {
    pub id: String,
    pub name: String,
    pub token: String,
    pub preferred_username: String,
    pub is_service_account: bool,
    pub expires: u64,
}

// An AuthN or an AuthZ token
#[serde_as]
#[derive(Debug, Deserialize, Clone)]
pub struct JWTUserInfo {
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "sub")]
    pub user_id: String,
    pub name: String,
    pub preferred_username: Option<String>,
    pub is_service_account: Option<bool>,
    #[serde(rename = "exp")]
    pub expires: u64,
    #[serde_as(as = "OneOrMany<_, PreferMany>")]
    #[serde(rename = "aud")]
    pub audience: Vec<String>,
}

impl JWTUserInfo {
    /// All the root domains this token are intended for
    pub fn acceptable_root_domains(&self) -> Vec<String> {
        [
            // Whoever issued it already knows about the token and thus
            // the token can be given back to that endpoint.
            std::slice::from_ref(&self.issuer),
            // The Auth Service defines audienes as a list of root domains
            self.audience.as_slice(),
        ]
        .concat()
    }
}

pub async fn user_info<P>(auth_url: &str, identity: &str, token_filter: P) -> Option<UserInfo>
where
    P: FnMut(&&IdentityToken) -> bool,
{
    lore_debug!("Get user {identity} info from {auth_url}");

    let Ok(token) = crate::token_store::load_user_token(auth_url, identity, token_filter).await
    else {
        return None;
    };

    user_info_from_token(token)
}

/// Decode a JWT's claims WITHOUT verifying its signature or any temporal claim.
///
/// The no-validation behaviour is intentional and unchanged: this reads
/// identity claims for display out of a token the client already holds, and it
/// is never an authorization decision. Callers must not treat a successful
/// decode as evidence the token is genuine.
///
/// jsonwebtoken 10 deprecated `Validation::insecure_disable_signature_validation`
/// in favour of `dangerous::insecure_decode`, and 11 removes it. The previous
/// construction hand-assembled the same thing from a dummy empty-secret key
/// plus four disabled checks; the replacement states the dangerous intent
/// once, at the call, instead of leaving it emergent from those flags.
pub fn insecure_decode_token(
    token: &str,
) -> Result<TokenData<JWTUserInfo>, jsonwebtoken::errors::Error> {
    jsonwebtoken::dangerous::insecure_decode::<JWTUserInfo>(token)
}

pub fn user_info_from_token(token: String) -> Option<UserInfo> {
    let Ok(token_data) = insecure_decode_token(&token) else {
        return None;
    };
    Some(UserInfo {
        id: token_data.claims.user_id.clone(),
        name: token_data.claims.name.clone(),
        token,
        preferred_username: token_data.claims.preferred_username.unwrap_or_default(),
        is_service_account: token_data.claims.is_service_account.unwrap_or_default(),
        // JWT has number of seconds since UNIX epoch in UTC - we want milliseconds like
        // all other timestamps in Lore, also in UTC
        expires: token_data.claims.expires * 1000,
    })
}

#[error_set]
pub enum JwtUsageError {}

pub fn domain_in_root_domains(domain: &str, root_domains: &[String]) -> bool {
    root_domains.iter().any(|acceptable_root| {
        // Require a label boundary, not a raw suffix, so `epicgames.net`
        // rejects a look-alike such as `evilepicgames.net`. A leading `.`
        // is optional and does not change the match.
        let apex = acceptable_root.strip_prefix('.').unwrap_or(acceptable_root);
        domain == apex || domain.ends_with(&format!(".{apex}"))
    })
}

pub fn verify_jwt_usage_for_remote(
    jwt: &JWTUserInfo,
    remote_domain: &str,
) -> Result<(), JwtUsageError> {
    let root_domains = jwt.acceptable_root_domains();
    if domain_in_root_domains(remote_domain, &root_domains) {
        return Ok(());
    }

    lore_debug!(
        "JWT acceptable domains '{root_domains:?}' does not contain '{remote_domain}' - forbidding JWT leak"
    );
    Err(JwtUsageError::internal(format!(
        "JWT 'aud' does not specify remote domain '{remote_domain}'"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A structurally valid token whose signature is deliberate garbage.
    /// RS256 header, real claims, third segment that could never verify.
    const BAD_SIGNATURE_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoidXNlci0xIiwibmFtZSI6IkFsaWNlIiwiZXhwIjoxNzE4MDAwMDAwLCJhdWQiOlsibG9yZS5leGFtcGxlLmNvbSJdfQ.not-a-real-signature";

    /// Parity coverage for the jsonwebtoken 10 migration of
    /// `insecure_decode_token` off the deprecated
    /// `Validation::insecure_disable_signature_validation` construction.
    ///
    /// This asserts the DANGEROUS behaviour is intact on purpose. The function
    /// exists to read identity claims out of a token the client already holds,
    /// so accepting an unverifiable signature is the contract, not a defect —
    /// and if a future change quietly started verifying, callers relying on
    /// display claims would break silently. Nothing here is an authorization
    /// decision.
    #[test]
    fn claims_are_decoded_even_though_the_signature_cannot_verify() {
        let decoded = insecure_decode_token(BAD_SIGNATURE_TOKEN)
            .expect("no-validation decode must accept an unverifiable signature");
        assert_eq!(decoded.claims.user_id, "user-1");
        assert_eq!(decoded.claims.name, "Alice");
        assert_eq!(
            decoded.claims.audience,
            vec!["lore.example.com".to_string()]
        );
    }

    /// The other half: no validation still means the token must PARSE. A
    /// malformed token is rejected rather than yielding empty claims, which is
    /// what stops "decodes fine" from being mistaken for "is a JWT".
    #[test]
    fn a_malformed_token_is_still_rejected() {
        for bad in ["", "not-a-jwt", "only.two", "a.b.c"] {
            assert!(
                insecure_decode_token(bad).is_err(),
                "malformed token {bad:?} must not decode"
            );
        }
    }
}
