//! End-to-end tests for the per-tenant password policy over HTTP: the public/admin policy
//! endpoints, structured violations, and the login-time check that closes the
//! shared-credential gap (a password set under a lax tenant used on a strict one).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;

struct App {
    state: Arc<authrs::api::state::AppState>,
}

impl App {
    async fn new(pool: PgPool) -> Self {
        create_tenant(&pool, TENANT).await;
        create_tenant(&pool, OTHER_TENANT).await;
        Self { state: Arc::new(app_state(&pool)) }
    }

    async fn call(&self, method: &str, uri: &str, tenant: &str, body: Option<Value>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Tenant-ID", tenant)
            .header("Content-Type", "application/json");
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty);
        let resp = authrs::routes::router()
            .with_state(self.state.clone())
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()));
        (status, body)
    }

    async fn login(&self, tenant: &str, email: &str, password: &str) -> (StatusCode, Value) {
        self.call("POST", "/login/email-password", tenant, Some(json!({ "email": email, "password": password })))
            .await
    }
}

fn codes(body: &Value) -> Vec<String> {
    body["violations"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .map(|v| v["code"].as_str().unwrap().to_string())
        .collect()
}

#[sqlx::test]
async fn default_policy_applies_without_config(pool: PgPool) {
    let app = App::new(pool).await;
    let (s, b) = app.call("GET", "/password-policy", TENANT, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["policy"]["minLength"], 8);
    assert_eq!(b["policy"]["blockCommonPasswords"], true);

    let (s, b) = app
        .call("POST", "/admin/users", TENANT, Some(json!({
            "email": "a@acme.test", "password": "password", "retypePassword": "password"
        })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "bad_request");
    assert_eq!(codes(&b), vec!["common_password"]);
}

#[sqlx::test]
async fn admin_policy_crud_and_all_violations_reported(pool: PgPool) {
    let app = App::new(pool).await;

    let (s, b) = app
        .call("PUT", "/admin/password-policy", TENANT, Some(json!({ "minLength": 20, "maxLength": 10 })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    let (s, _) = app
        .call("PUT", "/admin/password-policy", TENANT, Some(json!({ "min_length": 10 })))
        .await;
    assert!(s.is_client_error(), "unknown fields must be rejected");

    let policy = json!({ "minLength": 12, "requireUppercase": true, "requireDigit": true, "requireSpecial": true });
    let (s, b) = app.call("PUT", "/admin/password-policy", TENANT, Some(policy)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["configured"], true);

    // Cache was invalidated: the public endpoint sees the new policy immediately.
    let (_, b) = app.call("GET", "/password-policy", TENANT, None).await;
    assert_eq!(b["policy"]["minLength"], 12);

    let (s, b) = app
        .call("POST", "/admin/users", TENANT, Some(json!({
            "email": "a@acme.test", "password": "short", "retypePassword": "short"
        })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(
        codes(&b),
        vec!["password_too_short", "missing_uppercase", "missing_digit", "missing_special"]
    );

    // Symbol allow-list: '-' is not listed, so it is rejected; the public endpoint exposes the list.
    let (s, b) = app
        .call("PUT", "/admin/password-policy", TENANT, Some(json!({ "allowedSpecialCharacters": "!@#" })))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = app.call("GET", "/password-policy", TENANT, None).await;
    assert_eq!(b["policy"]["allowedSpecialCharacters"], "!@#");
    let (s, b) = app
        .call("POST", "/admin/users", TENANT, Some(json!({
            "email": "sym@acme.test", "password": "river-stone-42", "retypePassword": "river-stone-42"
        })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(codes(&b), vec!["disallowed_character"]);
    let (s, b) = app
        .call("PUT", "/admin/password-policy", TENANT, Some(json!({ "allowedSpecialCharacters": "!a" })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    let (s, b) = app.call("DELETE", "/admin/password-policy", TENANT, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = app.call("GET", "/admin/password-policy", TENANT, None).await;
    assert_eq!(b["configured"], false);
    assert_eq!(b["policy"]["minLength"], 8);
}

#[sqlx::test]
async fn login_requires_change_when_shared_password_violates_tenant_policy(pool: PgPool) {
    let app = App::new(pool.clone()).await;
    let email = "shared@example.test";
    let weak = "lowercase-only-pw";

    // Password set under the lax tenant (built-in default only).
    let (s, b) = app
        .call("POST", "/admin/users", OTHER_TENANT, Some(json!({
            "email": email, "password": weak, "retypePassword": weak
        })))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let identity_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE email = $1")
        .bind(email)
        .fetch_one(&pool)
        .await
        .unwrap();
    create_membership(&pool, identity_id, TENANT).await;

    // Strict tenant.
    let (s, _) = app
        .call("PUT", "/admin/password-policy", TENANT, Some(json!({ "requireUppercase": true, "requireDigit": true })))
        .await;
    assert_eq!(s, StatusCode::OK);

    // Lax tenant: normal session.
    let (s, b) = app.login(OTHER_TENANT, email, weak).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["sessionToken"].is_string(), "{b}");

    // Strict tenant: correct password, but a change is required before a session.
    let (s, b) = app.login(TENANT, email, weak).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["passwordChangeRequired"], true, "{b}");
    assert!(b["sessionToken"].is_null());
    let change_token = b["changeToken"].as_str().unwrap().to_string();

    // The global flag is not set, so the lax tenant is unaffected.
    let (_, b) = app.login(OTHER_TENANT, email, weak).await;
    assert!(b["sessionToken"].is_string(), "{b}");

    // The new password must satisfy the strict tenant's policy.
    let (s, b) = app
        .call("POST", "/session/force-change-password", TENANT, Some(json!({
            "changeToken": change_token, "newPassword": weak, "retypePassword": weak
        })))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    let strong = "Stronger-Pass-42";
    let (s, b) = app
        .call("POST", "/session/force-change-password", TENANT, Some(json!({
            "changeToken": change_token, "newPassword": strong, "retypePassword": strong
        })))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["sessionToken"].is_string(), "{b}");

    let (_, b) = app.login(TENANT, email, strong).await;
    assert!(b["sessionToken"].is_string(), "{b}");
}

#[sqlx::test]
async fn enforce_on_login_can_be_disabled(pool: PgPool) {
    let app = App::new(pool).await;
    let email = "legacy@acme.test";
    let weak = "lowercase-only-pw";
    let (s, b) = app
        .call("POST", "/admin/users", TENANT, Some(json!({
            "email": email, "password": weak, "retypePassword": weak
        })))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    app.call("PUT", "/admin/password-policy", TENANT, Some(json!({ "requireDigit": true, "enforceOnLogin": false })))
        .await;
    let (_, b) = app.login(TENANT, email, weak).await;
    assert!(b["sessionToken"].is_string(), "{b}");
}
