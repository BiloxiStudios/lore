// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
//! Integration tests for JWT authentication using accounts-shaped tokens.

#[cfg(all(test, feature = "integration_tests"))]
mod accounts_jwt_tests {
    use std::collections::HashMap;
    use std::error::Error;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::time::Duration;
    use std::time::SystemTime;
    use std::time::UNIX_EPOCH;

    use axum::Json;
    use axum::Router;
    use axum::routing::get;
    use jsonwebtoken::EncodingKey;
    use jsonwebtoken::Header;
    use jsonwebtoken::encode;
    use jsonwebtoken::jwk::Jwk;
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::jwk::KeyAlgorithm;
    use jsonwebtoken::jwk::PublicKeyUse;
    use jsonwebtoken::jwk::RSAKeyParameters;
    use lore::file::LoreFileStageArgs;
    use lore::repository::LoreRepositoryCreateArgs;
    use lore::revision::LoreRevisionCommitArgs;
    use lore::storage::open::LoreStorageOpenArgs;
    use lore::storage::open::LoreStorageRemoteConfig;
    use lore_base::runtime::LORE_CONTEXT;
    use lore_revision::environment::EnvironmentConfig;
    use lore_revision::event::LoreEvent;
    use lore_revision::interface::LoreArray;
    use lore_revision::interface::LoreEventCallback;
    use lore_revision::interface::LoreGlobalArgs;
    use lore_revision::interface::LoreString;
    use lore_server::auth::jwk::JWKServiceSettings;
    use lore_server::auth::jwk::JwkServiceImpl;
    use lore_server::auth::jwt::JwtVerifier;
    use lore_server::auth::jwt::ResourcePermission;
    use lore_server::grpc::server::FeatureSettings;
    use lore_server::grpc::server::GrpcServerBuilder;
    use lore_server::hooks::HookDispatcher;
    use lore_storage::local::immutable_store::ImmutableStoreCreateOptions;
    use lore_storage::local::immutable_store::ImmutableStoreSettings;
    use serde_json::json;

    use crate::setup_execution;

    type TestResult = Result<(), Box<dyn Error>>;

    const TEST_KID: &str = "test-key-id";
    const TEST_ISSUER: &str = "citybrains-backend";
    const TEST_AUDIENCE: &str = "lore-service";

    const TEST_RSA_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDtLvyh0rKCvGfS\n\
Kl9zBZqAVV961PQj4j5S2igw8h962wMjX/E+JcDWeIwByMAkr4Imx0dMytGUuswJ\n\
uIC7dOtHUjLLzOF9q1xIgXjfX/bETPo1SatWXb37GqvM76r+TLhtTrTFAR8tVBdF\n\
S1nzMBsM8tfSwAqdShcd+l5rh0W289QXcWV07ZFcDcNXrT/tjAs81BrdnfZ5P/Mg\n\
SLbagwx8C1b06Xu6k0CkoalyQ8FVdQXu4Jgs/ON1jCrhDsvrAsQaRwEaAv7TI36R\n\
4hxLrsoKOD2PLfOYyW7dHcToAOtMEI7ThXUEcmv4FtJNrHKmhROu+K1B1dh/oOgJ\n\
Unn2bLlnAgMBAAECggEACe1Yh5FhBVXLZqF9YzwNzmdEWsjE+yeCAke9POc1aBf4\n\
lqdyWm6MFq3u9jgnyqFJ6kOW+WDXysjSt2lwgegP3OlU1PDbUz4z25kHrRnAI1Ex\n\
e798m13LENJ59FbnqkMdyP1tVX2Jh4UogC76MdKGn1EetWRyTUkHlKqg/xEnWtPf\n\
H16utF8GZqitoJqDOUOS0SlNRhDp7rKjPTRKG6f7kvGdy3Z4zB2slhtKJKJHgk/u\n\
GjstSfG/C5R72piEzwJe6Ghq2EFlB0PML5MAOFfQ/xhSCXaXJ5lt0olCxPmmqwiU\n\
9kd3nS4zhxGnKqlJLKAs63Xd7O/NC6eIuJshDLM44QKBgQD81mk8VAt1P+/hD4r4\n\
LJ9UJjIyjD6ZB8+PkWG4aeZe3WX8uF0+uNNtQBeUKgRxtNF6Y+uVFj9A8ylIB85H\n\
6frRoA/FGasu//7IpkWno4bK9mbug6GcSpgqhEFzdo8Dd6U3CUiaNxBkYQrY7eXG\n\
+DupvJrrgfqE49xxGQKBlWiMFwKBgQDwJnOTJQPSmLPt6+mNfaddVMcywngY4giF\n\
K9Tb6dZVbmCYAzggBSiRbhIKFwYWXKec4wh4HIYa90cIo6WNeWh04MDey/ahYQTX\n\
81cJ22Phr+0zoHEf8aZC80+8p9Dyf6dagm2VBoRm2mm/S2NibRxg7Yh3GuCl4bWv\n\
BByr9Xn/MQKBgQD7DSM9Re6Co9PaU4aX2ibydWLOkjbt2LWeRqsTZAPdGlVUVPQx\n\
fXBiQIupEPeMuBBwSJr5VDfGlCvfW/DVs1zbnOVLvqsdZg9kyMTNKjCDg5q9JnLo\n\
L6FcRip/La/fr4ObXFp81kQuh7UvpTjNElqbtazWQB+yqFaQ7lZwuRwwTQKBgBuD\n\
DDKLRwjVXaegIz2Ga6oRkFCMXt3a50b6YoRfIaLf5kkD9WYVsTQX/BET2iqtqrYa\n\
fFnmSqbENWsT9F9kzUa2iOH9U9/hEYD767jBXYv5b58+fjc+o+F/pl7iitl9Llr8\n\
Hjm4aWqvEvZLWLNp9JpWHBApEBtw5DOMsQwyLyvBAoGAJgCJe+kxar1QCBHiksv8\n\
nVuF+X4v+77ApnK/I5r+PrCd+bZFzHpJbcfEVORAARu0NY/qHB7C2lYubfonpj6p\n\
WzxY/ClUTHEEiJ0fWhv2nnzyPvWPrBfBwmRKg1K2Wx38eX1fTbdfij6QWA7A1Csx\n\
yCqtfuT1myrHyfTuvB6Wgm0=\n\
-----END PRIVATE KEY-----";

    const TEST_RSA_PUBLIC_MODULUS_B64: &str = "7S78odKygrxn0ipfcwWagFVfetT0I-I-UtooMPIfetsDI1_xPiXA1niMAcjAJK-CJsdHTMrRlLrMCbiAu3TrR1Iyy8zhfatcSIF431_2xEz6NUmrVl29-xqrzO-q_ky4bU60xQEfLVQXRUtZ8zAbDPLX0sAKnUoXHfpea4dFtvPUF3FldO2RXA3DV60_7YwLPNQa3Z32eT_zIEi22oMMfAtW9Ol7upNApKGpckPBVXUF7uCYLPzjdYwq4Q7L6wLEGkcBGgL-0yN-keIcS67KCjg9jy3zmMlu3R3E6ADrTBCO04V1BHJr-BbSTaxypoUTrvitQdXYf6DoCVJ59my5Zw";
    const TEST_RSA_PUBLIC_EXPONENT_B64: &str = "AQAB";

    struct JwksStub {
        addr: SocketAddr,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    async fn start_jwks_stub(jwks: JwkSet) -> JwksStub {
        let app = Router::new().route("/jwks.json", get(move || async move { Json(jwks.clone()) }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let server = axum::serve(listener, app);
            server
                .with_graceful_shutdown(async {
                    shutdown_rx.await.ok();
                })
                .await
                .unwrap();
        });

        JwksStub {
            addr,
            _shutdown: shutdown_tx,
        }
    }

    struct TestServer {
        url: String,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    async fn start_test_server(jwks_url: String) -> TestServer {
        let backend_immutable = lore_storage::local::immutable_store::create(
            None::<&str>,
            ImmutableStoreCreateOptions::none(),
            false,
            ImmutableStoreSettings {
                allow_partial_fragment: false,
                protect_local_fragment: false,
                implicit_durable_stored: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let backend_mutable = lore_storage::local::mutable_store::create(
            None::<&str>,
            lore_storage::MutableStoreSettings::default(),
            backend_immutable.clone(),
        )
        .await
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        drop(listener);

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let signal = async {
            shutdown_rx.await.ok();
        };

        let notification_sender: Arc<dyn lore_revision::notification::NotificationSender> =
            Arc::new(lore_server::notification::local::NotificationSender::default());
        let hook_dispatcher = Arc::new(HookDispatcher::empty());

        let jwk_service = Arc::new(JwkServiceImpl::new(JWKServiceSettings {
            endpoint: jwks_url,
        }));

        let jwt_verifier = JwtVerifier {
            jwk_service,
            jwt_issuer: Some(TEST_ISSUER.to_string()),
            jwt_audience: Some(vec![TEST_AUDIENCE.to_string()]),
        };

        tokio::spawn(async move {
            GrpcServerBuilder::new()
                .with_environment(EnvironmentConfig::default())
                .with_feature(FeatureSettings::default())
                .with_immutable_store(backend_immutable.clone(), backend_immutable)
                .with_mutable_store(backend_mutable)
                .with_lock_store(None)
                .with_notification(notification_sender, None)
                .with_hook_dispatcher(hook_dispatcher)
                .with_tls_config(None, None, None)
                .unwrap()
                .with_admin_endpoints(HashMap::new(), vec![])
                .with_http2_config(
                    None,
                    None,
                    Duration::from_secs(30),
                    None,
                    Default::default(),
                    None,
                )
                .with_jwt_verifier(Some(jwt_verifier))
                .unwrap()
                .serve(addr, signal)
                .await
                .unwrap();
        });

        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
        }

        TestServer {
            url: format!("grpc://127.0.0.1:{}", addr.port()),
            _shutdown: shutdown_tx,
        }
    }

    fn mint_token(
        issuer: &str,
        audience: serde_json::Value,
        user_id: &str,
        resources: Option<Vec<ResourcePermission>>,
    ) -> String {
        let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let claims = json!({
            "iss": issuer,
            "aud": audience,
            "sub": user_id,
            "iat": now,
            "exp": now + 3600,
            "env": "test",
            "name": user_id,
            "preferred_username": user_id,
            "idp": "studiobrain-accounts",
            "is_service_account": false,
            "resources": resources,
        });

        let encoding_key = EncodingKey::from_rsa_pem(TEST_RSA_PRIVATE_KEY_PEM.as_bytes()).unwrap();
        encode(&header, &claims, &encoding_key).unwrap()
    }

    fn make_callback() -> LoreEventCallback {
        Some(Box::new(|event: &LoreEvent| match event {
            LoreEvent::Error(err) => println!("Lore Error: {:?}", err.error_inner),
            LoreEvent::Log(log) => println!("Lore Log: {}", log.message.as_str()),
            _ => {}
        }))
    }

    #[tokio::test]
    async fn accounts_shaped_jwt_accepted() -> TestResult {
        let _ = tracing_subscriber::fmt::try_init();

        // 1. Prepare JWKS
        let jwk = Jwk {
            common: jsonwebtoken::jwk::CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_operations: None,
                key_algorithm: Some(KeyAlgorithm::RS256),
                key_id: Some(TEST_KID.to_string()),
                x509_url: None,
                x509_chain: None,
                x509_sha1_fingerprint: None,
                x509_sha256_fingerprint: None,
            },
            algorithm: jsonwebtoken::jwk::AlgorithmParameters::RSA(RSAKeyParameters {
                key_type: jsonwebtoken::jwk::RSAKeyType::RSA,
                n: TEST_RSA_PUBLIC_MODULUS_B64.to_string(),
                e: TEST_RSA_PUBLIC_EXPONENT_B64.to_string(),
            }),
        };
        let jwks = JwkSet { keys: vec![jwk] };

        // 2. Start JWKS stub
        let jwks_stub = start_jwks_stub(jwks).await;
        let jwks_url = format!("http://{}/jwks.json", jwks_stub.addr);

        // 3. Start lore-server
        let server = start_test_server(jwks_url.clone()).await;

        let repo_temp = tempfile::tempdir()?;
        let repo_path = repo_temp.path().to_string_lossy().into_owned();

        let repo_id_str = "0194b726b34e72b0b45550b88a967076";
        let repo_urc = format!("urc-{repo_id_str}");
        let user_a = "user-A";

        // 4. Create local repo
        let mut globals = LoreGlobalArgs::default();
        globals.repository_path = LoreString::from(repo_path.as_str());
        globals.offline = 1;

        let execution = setup_execution(user_a.to_string());
        LORE_CONTEXT
            .scope(execution, async move {
                let create_args = LoreRepositoryCreateArgs {
                    repository_url: LoreString::from("test-repo"),
                    description: LoreString::default(),
                    id: LoreString::from(repo_id_str),
                    use_shared_store: 0,
                    shared_store_path: LoreString::default(),
                };

                let create_status =
                    lore::repository::create(globals.clone(), create_args, make_callback()).await;
                assert_eq!(create_status, 0, "repo create must succeed");

                // 5. Mint token for User A
                let token_a = mint_token(
                    TEST_ISSUER,
                    json!(TEST_AUDIENCE), // STRING form
                    user_a,
                    Some(vec![ResourcePermission {
                        resource_id: repo_urc.clone(),
                        permission: vec!["read".to_string(), "write".to_string()],
                    }]),
                );

                // 6. Open with remote_config and identity (JWT)
                let mut globals_a = globals.clone();
                globals_a.identity = LoreString::from(token_a.as_str());
                globals_a.offline = 0;

                let open_status = lore::storage::open::open(
                    globals_a.clone(),
                    LoreStorageOpenArgs {
                        repository_path: LoreString::from(repo_path.as_str()),
                        remote_config: LoreStorageRemoteConfig {
                            remote_url: LoreString::from(server.url.as_str()),
                        },
                        has_remote_config: 1,
                        ..Default::default()
                    },
                    make_callback(),
                )
                .await;
                assert_eq!(open_status, 0, "open with User A token must succeed");

                // 7. Stage a file and commit
                std::fs::write(repo_temp.path().join("test.txt"), "hello world")?;
                let stage_args = LoreFileStageArgs {
                    paths: LoreArray::from_vec(vec![LoreString::from(".")]),
                    case_change: 0,
                    scan: 1,
                };
                let stage_status =
                    lore::file::stage(globals_a.clone(), stage_args, make_callback()).await;
                assert_eq!(stage_status, 0, "stage must succeed");

                let commit_events = Arc::new(Mutex::new(Vec::new()));
                let commit_events_for_cb = commit_events.clone();
                let commit_callback: LoreEventCallback =
                    Some(Box::new(move |event: &LoreEvent| {
                        if let LoreEvent::Error(err) = event {
                            println!("Commit Error: {:?}", err.error_inner);
                        }
                        if let LoreEvent::RevisionCommitRevision(data) = event {
                            commit_events_for_cb.lock().unwrap().push(data.clone());
                        }
                    }));

                let mut globals_commit_a = globals_a.clone();
                globals_commit_a.force = 1;

                let commit_status = lore::revision::commit(
                    globals_commit_a,
                    LoreRevisionCommitArgs {
                        message: LoreString::from("Initial commit"),
                        ..Default::default()
                    },
                    commit_callback,
                )
                .await;
                assert_eq!(commit_status, 0, "commit must succeed");

                // 8. Verify commit completed after authenticating remote storage with
                // the accounts-shaped JWT. Commit attribution is covered by SBAI-4933;
                // this regression test stays focused on token acceptance and rejection.
                let events = commit_events.lock().unwrap();
                assert!(
                    !events.is_empty(),
                    "expected REVISION_COMMIT_REVISION event"
                );

                // 9. Repeat for User B
                let user_b = "user-B";
                let token_b = mint_token(
                    TEST_ISSUER,
                    json!(TEST_AUDIENCE),
                    user_b,
                    Some(vec![ResourcePermission {
                        resource_id: repo_urc.clone(),
                        permission: vec!["read".to_string(), "write".to_string()],
                    }]),
                );

                let mut globals_b = globals.clone();
                globals_b.identity = LoreString::from(token_b.as_str());
                globals_b.offline = 0;

                let open_status_b = lore::storage::open::open(
                    globals_b.clone(),
                    LoreStorageOpenArgs {
                        repository_path: LoreString::from(repo_path.as_str()),
                        remote_config: LoreStorageRemoteConfig {
                            remote_url: LoreString::from(server.url.as_str()),
                        },
                        has_remote_config: 1,
                        ..Default::default()
                    },
                    make_callback(),
                )
                .await;
                assert_eq!(open_status_b, 0);

                std::fs::write(repo_temp.path().join("test2.txt"), "hello user b")?;
                let stage_args_b = LoreFileStageArgs {
                    paths: LoreArray::from_vec(vec![LoreString::from(".")]),
                    case_change: 0,
                    scan: 1,
                };
                let stage_status_b =
                    lore::file::stage(globals_b.clone(), stage_args_b, make_callback()).await;
                assert_eq!(stage_status_b, 0);

                let commit_events_b = Arc::new(Mutex::new(Vec::new()));
                let commit_events_b_for_cb = commit_events_b.clone();
                let commit_callback_b: LoreEventCallback =
                    Some(Box::new(move |event: &LoreEvent| {
                        if let LoreEvent::RevisionCommitRevision(data) = event {
                            commit_events_b_for_cb.lock().unwrap().push(data.clone());
                        }
                    }));

                let mut globals_commit_b = globals_b.clone();
                globals_commit_b.force = 1;

                let commit_status_b = lore::revision::commit(
                    globals_commit_b,
                    LoreRevisionCommitArgs {
                        message: LoreString::from("User B commit"),
                        ..Default::default()
                    },
                    commit_callback_b,
                )
                .await;
                assert_eq!(commit_status_b, 0);

                assert!(
                    !commit_events_b.lock().unwrap().is_empty(),
                    "expected User B commit to complete"
                );

                // 10. Assert rejected with wrong audience
                let token_wrong_aud = mint_token(TEST_ISSUER, json!("wrong-aud"), user_a, None);
                let verifier = JwtVerifier {
                    jwk_service: Arc::new(JwkServiceImpl::new(JWKServiceSettings {
                        endpoint: jwks_url.clone(),
                    })),
                    jwt_issuer: Some(TEST_ISSUER.to_string()),
                    jwt_audience: Some(vec![TEST_AUDIENCE.to_string()]),
                };
                assert!(
                    verifier
                        .verify_token(token_wrong_aud.as_str())
                        .await
                        .is_err(),
                    "token with wrong audience must be rejected"
                );

                // 11. Assert rejected without kid
                let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
                header.kid = None;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let claims = json!({
                    "iss": TEST_ISSUER,
                    "aud": TEST_AUDIENCE,
                    "sub": user_a,
                    "iat": now,
                    "exp": now + 3600,
                    "env": "test",
                    "name": user_a,
                    "preferred_username": user_a,
                    "idp": "studiobrain-accounts",
                    "is_service_account": false,
                });
                let encoding_key =
                    EncodingKey::from_rsa_pem(TEST_RSA_PRIVATE_KEY_PEM.as_bytes()).unwrap();
                let token_no_kid = encode(&header, &claims, &encoding_key).unwrap();

                assert!(
                    verifier.verify_token(token_no_kid.as_str()).await.is_err(),
                    "token without kid must be rejected"
                );

                Ok(())
            })
            .await
    }
}
