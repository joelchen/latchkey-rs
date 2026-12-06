#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! ConnectRPC & gRPC authorization server, embedded engine, OIDC/modules-identity auth, and SPA UI.

pub mod config;
pub mod embedded;
pub mod health;
pub mod identity;
pub mod jit;
pub mod pagination;
pub mod server;
pub mod ui;

pub use config::{ConfigError, ServerConfig};
pub use embedded::Latchkey;
pub use health::{BuildInfo, HealthState, VERSION, build_info, health_router, startup_banner};
pub use identity::{
    AuthError, Authenticator, Caller, ModulesAuthenticatorAdapter, StaticAuthenticator, oidc,
};
pub use jit::JitSaver;
pub use pagination::{
    DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, decode_cursor, encode_cursor, page_of, page_response,
    slice_page,
};
pub use server::{
    AccessLevel, Authority, Local, MAX_BATCH_CHECKS, MAX_MESSAGE_BYTES, Server, rule_for_procedure,
};
pub use ui::{UiConfig, content_security_policy};

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use latchkey_datastore::SqliteStore;
    use latchkey_engine::{DomainRegistrar, Subject};
    use latchkey_proto::{
        Action as ProtoAction, AddSubjectRequest, CheckRequest, CheckResponse, ConnectRequest,
        CreateBindingRequest, CreateRoleRequest, Kind as ProtoKind, Member,
        Permission as ProtoPermission, RegisterDomainRequest, Scope,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_embedded_and_connect_server_routes() {
        let store = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        store.migrate().await.unwrap();

        let auth = Arc::new(StaticAuthenticator::new(None));
        let lk = Latchkey::new(store.clone(), auth, "filament").unwrap();
        lk.start().await.unwrap();

        // Register domain kinds via DomainRegistrar
        let reg_resp = lk
            .register_domain(ConnectRequest::new(RegisterDomainRequest {
                domain: "filament".to_string(),
                version: "v1.0.0".to_string(),
                kinds: vec![ProtoKind {
                    name: "filament.pipeline".to_string(),
                    actions: vec![
                        ProtoAction::Read,
                        ProtoAction::Create,
                        ProtoAction::Update,
                        ProtoAction::Invoke,
                    ],
                    admin_only: false,
                    resource_scoped: true,
                    parent_kind: String::new(),
                    retired: false,
                    display_name: "Pipeline".to_string(),
                    has_unknown_fields: false,
                }],
                retired_kinds: Vec::new(),
                retired_actions: BTreeMap::new(),
                display_name: "Filament".to_string(),
                logo_url: String::new(),
                validate_only: false,
            }))
            .await
            .unwrap();
        assert!(reg_resp.msg.changed);

        // Ensure tenant "acme" with admin "alice"
        let created = lk
            .ensure_tenant("acme", Some(Subject::user("alice")))
            .await
            .unwrap();
        assert!(created);

        // Local admin creates a role and binding
        let alice_local = lk.as_caller(Caller::new(Subject::user("alice"), "acme"));
        let role_resp = alice_local
            .create_role(CreateRoleRequest {
                tenant: "acme".to_string(),
                name: "Operator".to_string(),
                description: "Can invoke pipelines".to_string(),
                permissions: vec![ProtoPermission {
                    kind_pattern: "filament.pipeline".to_string(),
                    action: ProtoAction::Invoke,
                }],
            })
            .await
            .unwrap();
        assert_eq!(role_resp.role.unwrap().name, "Operator");

        // Add user "bob" and grant "Operator" on pipeline "p-42"
        alice_local
            .add_subject(AddSubjectRequest {
                tenant: "acme".to_string(),
                subject: Some(Subject::user("bob").to_proto()),
                display_name: "Bob".to_string(),
                email: "bob@example.com".to_string(),
            })
            .await
            .unwrap();
        alice_local
            .create_binding(CreateBindingRequest {
                tenant: "acme".to_string(),
                role: "Operator".to_string(),
                member: Some(Member::subject(Subject::user("bob").to_proto())),
                scope: Some(Scope::resource("filament.pipeline", "p-42")),
            })
            .await
            .unwrap();

        // Check via unified /latchkey.v1.LatchkeyService/Check HTTP endpoint
        let router = lk.router();
        let check_req = CheckRequest {
            tenant: "acme".to_string(),
            subject: Some(Subject::user("bob").to_proto()),
            kind: "filament.pipeline".to_string(),
            action: ProtoAction::Invoke,
            resource_id: "p-42".to_string(),
            min_revision: 0,
            actor: None,
            min_instance_revision: 0,
        };
        let http_req = Request::builder()
            .method("POST")
            .uri("/latchkey.v1.LatchkeyService/Check")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-latchkey-subject", "service:other-svc")
            .body(Body::from(serde_json::to_vec(&check_req).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(http_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let check_resp: CheckResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert!(check_resp.allowed);

        // Verify NotSelfAuthenticator blocks service:filament over HTTP
        let self_req = Request::builder()
            .method("POST")
            .uri("/latchkey.v1.AuthorizationService/Check")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-latchkey-subject", "service:filament")
            .body(Body::from("{}"))
            .unwrap();
        let self_resp = router.oneshot(self_req).await.unwrap();
        assert_eq!(self_resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_ui_csp_and_config() {
        let csp = content_security_policy("https://auth.example.com/realms/main");
        assert!(csp.contains("connect-src 'self' https://auth.example.com"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[tokio::test]
    async fn test_oidc_and_modules_identity_adapter_and_health_ui_routes() {
        let mut service_clients = std::collections::HashMap::new();
        service_clients.insert("filament-client".to_string(), "filament".to_string());
        let oidc_auth = oidc::OidcAuthenticator::new(oidc::Options {
            issuer_url: "https://idp.example.com".to_string(),
            audience: "latchkey".to_string(),
            tenant_claim: "tenant".to_string(),
            client_id_claim: "azp".to_string(),
            impersonation_claim: "act".to_string(),
            service_clients,
        })
        .unwrap();

        let claims_json = serde_json::json!({
            "iss": "https://idp.example.com",
            "aud": ["latchkey"],
            "sub": "alice",
            "tenant": "acme",
            "act": { "sub": "support-agent" }
        });
        let caller = oidc_auth
            .caller_from_claims(claims_json.as_object().unwrap())
            .unwrap();
        assert_eq!(caller.subject, Subject::user("alice"));
        assert_eq!(caller.tenant, "acme");
        assert_eq!(caller.impersonator, Some(Subject::user("support-agent")));

        let mc = modules_identity::Caller {
            user_id: "user:bob".to_string(),
            tenant_external_id: "globex".to_string(),
            ..Default::default()
        };
        let mapped = Caller::from_modules_caller(&mc).unwrap();
        assert_eq!(mapped.subject, Subject::user("bob"));
        assert_eq!(mapped.tenant, "globex");

        // Verify health and UI endpoints
        let store = Arc::new(SqliteStore::open(":memory:").await.unwrap());
        store.migrate().await.unwrap();
        let holder = Arc::new(latchkey_engine::Holder::new(store));
        holder.load().await.unwrap();
        let app = health_router(HealthState {
            snapshots: holder,
            max_snapshot_age: std::time::Duration::from_secs(60),
            pg_store: None,
        })
        .merge(ui::handler(UiConfig {
            issuer_url: "https://idp.example.com".to_string(),
            client_id: "latchkey-ui".to_string(),
            audience: "latchkey".to_string(),
        }));

        for path in [
            "/livez",
            "/startupz",
            "/readyz",
            "/version",
            "/ui-config.json",
            "/",
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "failed on GET {path}");
        }
    }
}
