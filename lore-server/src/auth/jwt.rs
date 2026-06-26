// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::sync::Arc;

use jsonwebtoken::DecodingKey;
use jsonwebtoken::Validation;
use jsonwebtoken::decode;
use jsonwebtoken::decode_header;
use serde::Deserialize;
use serde::Serialize;
use serde_with::OneOrMany;
use serde_with::formats::PreferMany;
use serde_with::serde_as;
use thiserror::Error;
use tracing::debug;
use tracing::warn;

use super::jwk::JWKServiceError;
use crate::auth::jwk::JWKService;

#[serde_as]
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq)]
pub struct JWTUserInfo {
    #[serde(rename = "sub")]
    pub user_id: String,
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "iat")]
    pub issued_at: u64,
    #[serde_as(as = "OneOrMany<_, PreferMany>")]
    #[serde(rename = "aud")]
    pub audience: Vec<String>,
    pub env: String,
    pub name: String,
    pub preferred_username: String,
    pub is_service_account: Option<bool>,
    #[serde(rename = "exp")]
    pub expires: u64,
}

/// From Lore protos, but cannot derive deserialize on external type
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq)]
pub struct ResourcePermission {
    pub resource_id: String,
    pub permission: Vec<String>,
}

/// The "read" permission ordinal carried in a [`ResourcePermission::permission`]
/// list. Presence of the matching resource (regardless of permission) has
/// historically been treated as read-level access (see [`verify_authorization`]).
pub const PERMISSION_READ: &str = "read";
/// The "write" permission ordinal carried in a [`ResourcePermission::permission`]
/// list. Required by every mutating RPC (SBAI-4213).
pub const PERMISSION_WRITE: &str = "write";

impl ResourcePermission {
    pub fn is_wildcard_resource(&self) -> bool {
        self.resource_id == "urc-*"
    }

    pub fn matches_repository(&self, repository_id: &String) -> bool {
        self.resource_id == *repository_id || self.is_wildcard_resource()
    }

    /// SBAI-4213: does this resource grant `permission` (e.g. `"write"`)?
    ///
    /// The check is membership in the token's `permission` Vec. An empty Vec
    /// grants nothing — historically the field was minted-but-unenforced, so a
    /// token that lists a repo with no `permission` entries is read-presence
    /// only and must NOT pass a write gate.
    pub fn grants(&self, permission: &str) -> bool {
        self.permission.iter().any(|p| p == permission)
    }
}

#[serde_as]
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Default)]
pub struct AuthorizationToken {
    #[serde(rename = "sub")]
    pub user_id: String,
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "iat")]
    pub issued_at: u64,
    #[serde(rename = "exp")]
    pub expires: u64,
    #[serde_as(as = "OneOrMany<_, PreferMany>")]
    #[serde(rename = "aud")]
    pub audience: Vec<String>,
    pub env: String,
    pub name: String,
    pub preferred_username: String,
    pub resources: Option<Vec<ResourcePermission>>,
    pub groups: Option<Vec<String>>,
    pub is_service_account: Option<bool>,
    pub idp: String,
}

#[derive(Debug, Error)]
pub enum JwtVerifierError {
    #[error("JWT header does not contain a kid")]
    HeaderKIDMissing,
    #[error("JWT header could not be parsed")]
    KeyNotFound(#[from] JWKServiceError),
    #[error("JWT validation failed")]
    ValidationFailed(#[from] jsonwebtoken::errors::Error),
    #[error("JWT authorization failed")]
    NotAuthorized,
}

#[derive(Clone)]
pub struct JwtVerifier {
    pub jwk_service: Arc<dyn JWKService>,
    pub jwt_issuer: Option<String>,
    pub jwt_audience: Option<Vec<String>>,
}

impl JwtVerifier {
    pub async fn verify_token(&self, token: &str) -> Result<AuthorizationToken, JwtVerifierError> {
        let header = decode_header(token).map_err(JwtVerifierError::ValidationFailed)?;
        let kid = header.kid.ok_or(JwtVerifierError::HeaderKIDMissing)?;

        let (key, alg) = self
            .jwk_service
            .get_key(&kid)
            .await
            .map_err(JwtVerifierError::KeyNotFound)?;

        self.verify_token_internal(token, &key, &alg)
    }

    fn verify_token_internal(
        &self,
        token: &str,
        key: &DecodingKey,
        alg: &jsonwebtoken::Algorithm,
    ) -> Result<AuthorizationToken, JwtVerifierError> {
        let mut validation = Validation::new(*alg);
        if let Some(iss) = self.jwt_issuer.as_ref() {
            validation.set_issuer(&[iss]);
        }
        if let Some(aud) = self.jwt_audience.as_ref() {
            validation.set_audience(aud);
        }

        validation.validate_exp = true;

        debug!("Decoding JWT token");

        if let Ok(token_data) = decode::<AuthorizationToken>(token, key, &validation) {
            debug!("Decoded user info: {:?}", token_data.claims);
            Ok(token_data.claims)
        } else {
            let token_data = decode::<JWTUserInfo>(token, key, &validation).map_err(|error| {
                if matches!(
                    error.kind(),
                    jsonwebtoken::errors::ErrorKind::ExpiredSignature
                ) {
                    debug!(error = ?error, "Allowable error decoding JWT AuthN token");
                } else {
                    warn!(error = ?error, "Unexpected error decoding JWT AuthN token");
                }
                JwtVerifierError::ValidationFailed(error)
            })?;

            let token = token_data.claims;
            Ok(AuthorizationToken {
                user_id: token.user_id,
                issuer: token.issuer,
                issued_at: token.issued_at,
                expires: token.expires,
                audience: token.audience,
                env: token.env,
                name: token.name,
                preferred_username: token.preferred_username,
                resources: None,
                groups: None,
                is_service_account: token.is_service_account,
                idp: String::default(),
            })
        }
    }
}

pub fn verify_authorization(
    authorization: &AuthorizationToken,
    repository: lore_revision::lore::RepositoryId,
) -> Result<(), JwtVerifierError> {
    if let Some(resources) = authorization.resources.as_ref() {
        let checked_repository = format!("urc-{repository}");
        for authorized_resource in resources.iter() {
            if authorized_resource.matches_repository(&checked_repository) {
                return Ok(());
            }
        }
    }

    Err(JwtVerifierError::NotAuthorized)
}

/// SBAI-4213: authorize `required_permission` on `repository`.
///
/// Unlike [`verify_authorization`] — which only checks that the token *lists*
/// the repository (read-presence) and is run for EVERY RPC by the shared
/// `JWTInterceptor` — this gate additionally requires the matching resource to
/// carry `required_permission` (e.g. `"write"`) in its `permission` Vec. It is
/// the close for the historical read/write gap: a read-only Lore Service Grant
/// that merely lists a repo (`permission: ["read"]`) must not be able to mutate
/// it. Mutating handlers (branch push/create/delete, repository create/delete,
/// metadata set, protect/unprotect) call this with [`PERMISSION_WRITE`].
///
/// A wildcard resource (`urc-*`) still applies, but only if it itself carries
/// the permission — a wildcard read grant does not silently confer write.
pub fn verify_permission(
    authorization: &AuthorizationToken,
    repository: lore_revision::lore::RepositoryId,
    required_permission: &str,
) -> Result<(), JwtVerifierError> {
    if let Some(resources) = authorization.resources.as_ref() {
        let checked_repository = format!("urc-{repository}");
        for authorized_resource in resources.iter() {
            if authorized_resource.matches_repository(&checked_repository)
                && authorized_resource.grants(required_permission)
            {
                return Ok(());
            }
        }
    }

    Err(JwtVerifierError::NotAuthorized)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use lore_base::types::Context;
    use lore_revision::lore::RepositoryId;

    use super::*;

    #[test]
    fn resource_permission_matches_wildcard_resource() {
        let wildcard_resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: "urc-*".to_string(),
        };
        let non_wildcard_resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: "urc-123456".to_string(),
        };
        assert!(wildcard_resource_permission.is_wildcard_resource());
        assert!(!non_wildcard_resource_permission.is_wildcard_resource());
    }

    #[test]
    fn resource_permission_matches_repository() {
        let test_repository_id = "urc-0194b726b34e72b0b45550b88a967076".to_string();
        let unrelated_repository_id = "urc-0192ae48ccf17060bc1ba9d04f6acb2f".to_string();
        let wildcard_resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: "urc-*".to_string(),
        };
        let regular_resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: test_repository_id.clone(),
        };
        assert!(wildcard_resource_permission.matches_repository(&test_repository_id));
        assert!(wildcard_resource_permission.matches_repository(&unrelated_repository_id));
        assert!(regular_resource_permission.matches_repository(&test_repository_id));
        assert!(!regular_resource_permission.matches_repository(&unrelated_repository_id));
    }

    #[test]
    fn verify_authorization_allows_repo_from_token() {
        let allowed_repository_id = "urc-0194b726b34e72b0b45550b88a967076".to_string();
        let resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: allowed_repository_id.clone(),
        };
        let authorization_token = AuthorizationToken {
            audience: vec!["test".to_string()],
            env: "test".to_string(),
            expires: 1234,
            user_id: "test".to_string(),
            idp: "test".to_string(),
            issuer: "test".to_string(),
            name: "test".to_string(),
            preferred_username: "test".to_string(),
            groups: None,
            is_service_account: Some(false),
            issued_at: 123,
            resources: Some(vec![resource_permission]),
        };
        let allowed_context: RepositoryId = Context::from_str("0194b726b34e72b0b45550b88a967076")
            .unwrap()
            .into();
        let unexpected_context: RepositoryId =
            Context::from_str("f6ca55437aa34198ba0f0fdc33154d51")
                .unwrap()
                .into();
        verify_authorization(&authorization_token, allowed_context).expect("verify auth failed");
        verify_authorization(&authorization_token, unexpected_context)
            .expect_err("verify auth should have failed");
    }

    // SBAI-4213: write-permission enforcement (close the read/write gap).
    fn authz_with_resources(resources: Vec<ResourcePermission>) -> AuthorizationToken {
        AuthorizationToken {
            audience: vec!["lore-service".to_string()],
            env: "test".to_string(),
            expires: 1234,
            user_id: "user-abc".to_string(),
            idp: "studiobrain-accounts".to_string(),
            issuer: "citybrains-backend".to_string(),
            name: "user-abc".to_string(),
            preferred_username: "user-abc".to_string(),
            groups: None,
            is_service_account: Some(false),
            issued_at: 123,
            resources: Some(resources),
        }
    }

    #[test]
    fn write_permission_rejects_read_only_token() {
        // A read-only LSG that lists the repo passes verify_authorization (read
        // presence) but MUST be rejected by the write gate.
        let repo_id = "urc-0194b726b34e72b0b45550b88a967076".to_string();
        let read_only = authz_with_resources(vec![ResourcePermission {
            resource_id: repo_id.clone(),
            permission: vec![PERMISSION_READ.to_string()],
        }]);
        let context: RepositoryId = Context::from_str("0194b726b34e72b0b45550b88a967076")
            .unwrap()
            .into();

        // read presence is granted ...
        verify_authorization(&read_only, context).expect("read presence should pass");
        // ... but write is denied.
        verify_permission(&read_only, context, PERMISSION_WRITE)
            .expect_err("read-only token must be rejected on write");
        // read permission is satisfied.
        verify_permission(&read_only, context, PERMISSION_READ).expect("read should pass");
    }

    #[test]
    fn write_permission_allows_read_write_token() {
        let repo_id = "urc-0194b726b34e72b0b45550b88a967076".to_string();
        let read_write = authz_with_resources(vec![ResourcePermission {
            resource_id: repo_id,
            permission: vec![PERMISSION_READ.to_string(), PERMISSION_WRITE.to_string()],
        }]);
        let context: RepositoryId = Context::from_str("0194b726b34e72b0b45550b88a967076")
            .unwrap()
            .into();
        verify_permission(&read_write, context, PERMISSION_WRITE)
            .expect("read+write token must pass the write gate");
    }

    #[test]
    fn write_permission_denies_empty_permission_and_other_repo() {
        let repo_id = "urc-0194b726b34e72b0b45550b88a967076".to_string();
        // Resource matches but carries NO permission entries (minted-but-unenforced
        // legacy shape) -> write must be denied.
        let empty_perm = authz_with_resources(vec![ResourcePermission {
            resource_id: repo_id,
            permission: vec![],
        }]);
        let context: RepositoryId = Context::from_str("0194b726b34e72b0b45550b88a967076")
            .unwrap()
            .into();
        verify_permission(&empty_perm, context, PERMISSION_WRITE)
            .expect_err("empty permission Vec must not grant write");

        // A write grant on a DIFFERENT repo must not authorize this one.
        let other = authz_with_resources(vec![ResourcePermission {
            resource_id: "urc-0192ae48ccf17060bc1ba9d04f6acb2f".to_string(),
            permission: vec![PERMISSION_WRITE.to_string()],
        }]);
        verify_permission(&other, context, PERMISSION_WRITE)
            .expect_err("write grant on another repo must not authorize this repo");
    }

    #[test]
    fn write_permission_wildcard_requires_the_permission() {
        let context: RepositoryId = Context::from_str("0194b726b34e72b0b45550b88a967076")
            .unwrap()
            .into();
        // Wildcard READ grant -> no write.
        let wildcard_read = authz_with_resources(vec![ResourcePermission {
            resource_id: "urc-*".to_string(),
            permission: vec![PERMISSION_READ.to_string()],
        }]);
        verify_permission(&wildcard_read, context, PERMISSION_WRITE)
            .expect_err("wildcard read grant must not confer write");
        // Wildcard WRITE grant -> write allowed.
        let wildcard_write = authz_with_resources(vec![ResourcePermission {
            resource_id: "urc-*".to_string(),
            permission: vec![PERMISSION_READ.to_string(), PERMISSION_WRITE.to_string()],
        }]);
        verify_permission(&wildcard_write, context, PERMISSION_WRITE)
            .expect("wildcard write grant should confer write");
    }

    #[test]
    fn verify_authorization_allows_all_repos_for_wildcard_token() {
        let resource_permission = ResourcePermission {
            permission: vec![],
            resource_id: "urc-*".to_string(),
        };
        let wildcard_authorization_token = AuthorizationToken {
            audience: vec!["test".to_string()],
            env: "test".to_string(),
            expires: 1234,
            user_id: "test".to_string(),
            idp: "test".to_string(),
            issuer: "test".to_string(),
            name: "test".to_string(),
            preferred_username: "test".to_string(),
            groups: None,
            is_service_account: Some(false),
            issued_at: 123,
            resources: Some(vec![resource_permission]),
        };
        let test_contexts: Vec<RepositoryId> = vec![
            Context::from_str("0194b726b34e72b0b45550b88a967076")
                .unwrap()
                .into(),
            Context::from_str("f6ca55437aa34198ba0f0fdc33154d51")
                .unwrap()
                .into(),
            Context::from_str("54006a8ca619475881f7083d625a7947")
                .unwrap()
                .into(),
        ];

        for context in test_contexts {
            verify_authorization(&wildcard_authorization_token, context)
                .expect("verify auth failed");
        }
    }

    mod jwt_verifier {

        use std::error::Error;
        use std::ops::Add;
        use std::time::Duration;

        use jsonwebtoken::Algorithm;
        use jsonwebtoken::EncodingKey;
        use jsonwebtoken::Header;
        use jsonwebtoken::encode;
        use serde_json::json;

        use super::*;

        const AGREED_UPON_ALGORITHM: Algorithm = Algorithm::HS256;
        const AGREED_UPON_SIGNING_SECRET: &str = "the-secret";

        mockall::mock! {

            #[derive(Debug)]
            pub TestJWKService {}

            #[async_trait::async_trait]
            impl JWKService for TestJWKService {
                async fn get_key(
            &self,
            kid: &str,
        ) -> Result<(DecodingKey, jsonwebtoken::Algorithm), JWKServiceError>;
            }
        }

        fn encode_jwt<T>(jwt_claims: &T) -> String
        where
            T: Serialize,
        {
            let jwt_key = EncodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref());
            let jwt_header = {
                let mut header = Header::new(AGREED_UPON_ALGORITHM);
                header.kid = Some("the kid".into());
                header
            };

            encode(&jwt_header, &jwt_claims, &jwt_key).unwrap()
        }

        fn mock_authz_token(audience: Vec<String>) -> AuthorizationToken {
            AuthorizationToken {
                user_id: "the u".to_string(),
                issuer: "the issuer".to_string(),
                issued_at: 1,
                audience,
                env: "the env".to_string(),
                name: "the name".to_string(),
                preferred_username: "pu".to_string(),
                resources: None,
                groups: None,
                is_service_account: Some(false),
                expires: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .add(Duration::from_secs(5))
                    .as_secs(),
                idp: "the idp".to_string(),
            }
        }

        fn mock_authn_token(audience: Vec<String>) -> JWTUserInfo {
            JWTUserInfo {
                user_id: "the u".to_string(),
                issuer: "the issuer".to_string(),
                issued_at: 1,
                audience,
                env: "the env".to_string(),
                name: "the name".to_string(),
                preferred_username: "pu".to_string(),
                is_service_account: Some(false),
                expires: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .add(Duration::from_secs(5))
                    .as_secs(),
            }
        }

        fn make_authz_token_with_audience(audience: Vec<String>) -> (AuthorizationToken, String) {
            let jwt_claims = mock_authz_token(audience);
            let encoded = encode_jwt(&jwt_claims);
            (jwt_claims, encoded)
        }

        fn make_authn_token_with_audience(audience: Vec<String>) -> (JWTUserInfo, String) {
            let jwt_claims = mock_authn_token(audience);
            let encoded = encode_jwt(&jwt_claims);
            (jwt_claims, encoded)
        }

        // a legacy token verified against an updated server with multiple audiences allowed
        #[tokio::test]
        async fn verify_string_audience_in_authn_token_against_multiple_allowed()
        -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().returning(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(vec!["urc.example.com".to_string(), "URC_test".to_string()]),
            };

            let authn_string_audience = json!({
                "sub": "the u".to_string(),
                "iss": "the issuer".to_string(),
                "iat": 1,
                "aud": "URC_test", // crucial bit
                "env": "the env".to_string(),
                "name": "the name".to_string(),
                "preferred_username": "pu".to_string(),
                "is_service_account": false,
                "exp": SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .add(Duration::from_secs(5))
                    .as_secs(),
            });
            let encoded = encode_jwt(&authn_string_audience);
            let verified_authn_token = verifier.verify_token(&encoded).await?;
            assert_eq!(verified_authn_token.audience, vec!["URC_test".to_string()]);

            Ok(())
        }

        #[tokio::test]
        async fn verify_string_audience_in_authz_token_against_multiple_allowed()
        -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().returning(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(vec!["urc.example.com".to_string(), "URC_test".to_string()]),
            };

            let base_authz_token = mock_authz_token(vec!["URC_test".to_string()]);
            let authz_string_audience = json!({
                "idp": base_authz_token.idp,
                "sub": base_authz_token.user_id,
                "iss": base_authz_token.issuer,
                "iat":base_authz_token.issued_at,
                "aud": "URC_test", // crucial bit
                "env": base_authz_token.env,
                "name": base_authz_token.name,
                "preferred_username": base_authz_token.preferred_username,
                "is_service_account": false,
                "exp": base_authz_token.expires
            });
            let encoded = encode_jwt(&authz_string_audience);
            let verified_authz_token = verifier.verify_token(&encoded).await?;
            assert_eq!(verified_authz_token, base_authz_token);

            Ok(())
        }

        #[tokio::test]
        async fn verify_single_audience_against_multiple_allowed() -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().returning(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(vec!["urc.example.com".to_string(), "Lore".to_string()]),
            };
            let (original_authz_token, encoded_authz_token) =
                make_authz_token_with_audience(vec!["Lore".to_string()]);
            let (original_authn_token, encoded_authn_token) =
                make_authn_token_with_audience(vec!["Lore".to_string()]);

            let verified_authz_token = verifier.verify_token(&encoded_authz_token).await?;
            let verified_authn_token = verifier.verify_token(&encoded_authn_token).await?;
            assert_eq!(original_authz_token, verified_authz_token);
            assert_eq!(
                original_authn_token.audience,
                verified_authn_token.audience.clone()
            );

            Ok(())
        }

        // an updated token verified against an updated server with multiple audiences allowed
        #[tokio::test]
        async fn verify_multiple_audience_against_multiple_allowed() -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().return_once(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let common_audience = vec!["urc.example.com".to_string(), "Lore".to_string()];

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(common_audience.clone()),
            };

            let (original_token, encoded_token) = make_authz_token_with_audience(common_audience);

            let verified_token = verifier.verify_token(&encoded_token).await?;
            assert_eq!(original_token, verified_token);

            Ok(())
        }

        // an updated token verified against a old server config with a single audience allowed
        #[tokio::test]
        async fn verify_multiple_audience_against_single_allowed() -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().return_once(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(vec!["Lore".to_string()]),
            };

            let (original_token, encoded_token) = make_authz_token_with_audience(vec![
                "urc.example.com".to_string(),
                "Lore".to_string(),
            ]);

            let verified_token = verifier.verify_token(&encoded_token).await?;
            assert_eq!(original_token, verified_token);

            Ok(())
        }

        // SBAI-4233 (EW.2.7): end-to-end attribution + scope enforcement.
        //
        // Builds tokens in the EXACT shape StudioBrain accounts mints for a
        // per-user write LSG (create_lore_user_token): sub = the editing user,
        // identity fields populated (env/name/preferred_username/idp),
        // is_service_account = false, and resources carrying the native
        // permission Vec. Verifies through lore's REAL JwtVerifier, then asserts:
        //   (1) attribution — the decoded user_id (== sub) is the editing user,
        //       i.e. what execution_context().user_id() stamps as the author; and
        //   (2) scope enforcement — a read+write token passes the write gate
        //       while a read-only token (same user, same repo) is rejected.
        fn accounts_native_lsg(
            editing_user: &str,
            repo_urc: &str,
            permission: &[&str],
        ) -> serde_json::Value {
            json!({
                "iss": "citybrains-backend",
                "aud": "lore-service",
                "sub": editing_user,            // the AUTHOR lore attributes to
                "env": "prod",
                "name": editing_user,           // NON-PII (the stable lore id)
                "preferred_username": editing_user,
                "idp": "studiobrain-accounts",
                "is_service_account": false,
                "resources": [
                    { "resource_id": repo_urc,
                      "permission": permission.iter().collect::<Vec<_>>() }
                ],
                "iat": 1,
                "exp": SystemTime::now()
                    .duration_since(UNIX_EPOCH).unwrap()
                    .add(Duration::from_secs(60)).as_secs(),
            })
        }

        #[tokio::test]
        async fn attribution_and_write_enforcement_native_shape()
        -> Result<(), Box<dyn Error>> {
            use std::str::FromStr;

            use lore_base::types::Context;
            use lore_revision::lore::RepositoryId;

            let mut service = MockTestJWKService::new();
            service.expect_get_key().returning(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });
            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: Some("citybrains-backend".to_string()),
                jwt_audience: Some(vec!["lore-service".to_string()]),
            };

            let repo_hex = "0194b726b34e72b0b45550b88a967076";
            let repo_urc = format!("urc-{repo_hex}");
            let repository: RepositoryId = Context::from_str(repo_hex).unwrap().into();
            let editor = "user-42";

            // --- a per-user WRITE LSG ------------------------------------------
            let write_jwt = encode_jwt(&accounts_native_lsg(editor, &repo_urc, &["read", "write"]));
            let write_token = verifier.verify_token(&write_jwt).await?;
            // (1) attribution: the author lore will stamp is the editing user.
            assert_eq!(write_token.user_id, editor);
            assert_eq!(write_token.is_service_account, Some(false));
            // (2a) the write gate passes for a read+write token.
            verify_authorization(&write_token, repository).expect("read presence");
            verify_permission(&write_token, repository, PERMISSION_WRITE)
                .expect("write token must pass the write gate");

            // --- a read-only LSG (same user, same repo) -----------------------
            let read_jwt = encode_jwt(&accounts_native_lsg(editor, &repo_urc, &["read"]));
            let read_token = verifier.verify_token(&read_jwt).await?;
            assert_eq!(read_token.user_id, editor); // still correctly attributed
            // read presence still granted ...
            verify_authorization(&read_token, repository).expect("read presence");
            // ... but the write gate REJECTS it (the read/write gap is closed).
            verify_permission(&read_token, repository, PERMISSION_WRITE)
                .expect_err("a read-only LSG must be rejected on write");

            Ok(())
        }

        #[tokio::test]
        async fn rejects_unrecognised_audience() -> Result<(), Box<dyn Error>> {
            let mut service = MockTestJWKService::new();
            service.expect_get_key().return_once(|_| {
                Ok((
                    DecodingKey::from_secret(AGREED_UPON_SIGNING_SECRET.as_ref()),
                    AGREED_UPON_ALGORITHM,
                ))
            });

            let verifier = JwtVerifier {
                jwk_service: Arc::new(service),
                jwt_issuer: None,
                jwt_audience: Some(vec!["skein".to_string()]),
            };

            let (_, encoded_token) = make_authz_token_with_audience(vec!["Lore".to_string()]);

            let verify_error = verifier.verify_token(&encoded_token).await.unwrap_err();
            assert!(matches!(
                verify_error,
                JwtVerifierError::ValidationFailed(_)
            ));

            Ok(())
        }
    }
}
