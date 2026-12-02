//! Tenant config loader: reads from kv_store with per-tenant caching.

use crate::repo::kv_store::{KvStoreRepo, KvValue};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub use crate::services::password_policy::PasswordPolicy;

const CACHE_TTL_SECS: u64 = 60;
const PASSWORD_POLICY_GROUP: &str = "password_policy";
const PASSWORD_POLICY_KEY: &str = "default";

struct CacheEntry {
    value: KvValue,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct TenantConfigLoader {
    repo: KvStoreRepo,
    cache: Arc<RwLock<HashMap<String, CacheEntry>>>,
}

impl TenantConfigLoader {
    pub fn new(repo: KvStoreRepo) -> Self {
        Self {
            repo,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn cache_key(tenant_id: &str, group_key: &str, key: &str) -> String {
        format!("{}:{}:{}", tenant_id, group_key, key)
    }

    pub async fn get(
        &self,
        tenant_id: &str,
        group_key: &str,
        key: &str,
    ) -> Result<Option<KvValue>, crate::error::AppError> {
        let ck = Self::cache_key(tenant_id, group_key, key);
        {
            let guard = self.cache.read().unwrap();
            if let Some(ent) = guard.get(&ck) {
                if ent.expires_at > Instant::now() {
                    return Ok(Some(ent.value.clone()));
                }
            }
        }
        let value = self.repo.get(tenant_id, group_key, key).await?;
        if let Some(ref v) = value {
            let mut guard = self.cache.write().unwrap();
            guard.insert(
                ck,
                CacheEntry {
                    value: v.clone(),
                    expires_at: Instant::now() + Duration::from_secs(CACHE_TTL_SECS),
                },
            );
        }
        Ok(value)
    }

    pub async fn get_oauth(&self, tenant_id: &str, provider: &str) -> Result<Option<OauthConfig>, crate::error::AppError> {
        let v = self.get(tenant_id, "oauth", provider).await?;
        Ok(v.and_then(|j| serde_json::from_value(j).ok()))
    }

    /// The tenant's explicitly stored password policy, if any. A stored value that does not
    /// parse is logged and treated as absent (callers then fall back to the built-in default,
    /// never to "no rules").
    pub async fn get_stored_password_policy(&self, tenant_id: &str) -> Result<Option<PasswordPolicy>, crate::error::AppError> {
        let Some(v) = self.get(tenant_id, PASSWORD_POLICY_GROUP, PASSWORD_POLICY_KEY).await? else {
            return Ok(None);
        };
        match serde_json::from_value::<PasswordPolicy>(v) {
            Ok(p) => Ok(Some(p)),
            Err(e) => {
                tracing::error!(
                    tenant_id,
                    error = %e,
                    "invalid password_policy in kv_store; falling back to built-in default"
                );
                Ok(None)
            }
        }
    }

    /// Effective password policy: the stored one, or the built-in default.
    pub async fn get_password_policy(&self, tenant_id: &str) -> Result<PasswordPolicy, crate::error::AppError> {
        Ok(self.get_stored_password_policy(tenant_id).await?.unwrap_or_default())
    }

    /// Store a tenant's password policy (caller validates it first) and drop the cached copy.
    pub async fn set_password_policy(&self, tenant_id: &str, policy: &PasswordPolicy) -> Result<(), crate::error::AppError> {
        let value = serde_json::to_value(policy).map_err(|e| crate::error::AppError::Internal(e.to_string()))?;
        self.repo
            .set(tenant_id, PASSWORD_POLICY_GROUP, PASSWORD_POLICY_KEY, &value, false)
            .await?;
        self.invalidate_key(tenant_id, PASSWORD_POLICY_GROUP, PASSWORD_POLICY_KEY);
        Ok(())
    }

    /// Remove a tenant's stored password policy (reverts to the built-in default).
    pub async fn delete_password_policy(&self, tenant_id: &str) -> Result<bool, crate::error::AppError> {
        let deleted = self.repo.delete(tenant_id, PASSWORD_POLICY_GROUP, PASSWORD_POLICY_KEY).await?;
        self.invalidate_key(tenant_id, PASSWORD_POLICY_GROUP, PASSWORD_POLICY_KEY);
        Ok(deleted)
    }

    fn invalidate_key(&self, tenant_id: &str, group_key: &str, key: &str) {
        self.cache.write().unwrap().remove(&Self::cache_key(tenant_id, group_key, key));
    }

    pub async fn get_session_policy(&self, tenant_id: &str) -> Result<Option<SessionPolicy>, crate::error::AppError> {
        let v = self.get(tenant_id, "session_policy", "default").await?;
        Ok(v.and_then(|j| serde_json::from_value(j).ok()))
    }

    pub async fn get_rate_limits(&self, tenant_id: &str, name: &str) -> Result<Option<RateLimitConfig>, crate::error::AppError> {
        let v = self.get(tenant_id, "rate_limits", name).await?;
        Ok(v.and_then(|j| serde_json::from_value(j).ok()))
    }

    pub async fn get_login_methods(&self, tenant_id: &str) -> Result<Option<Vec<i32>>, crate::error::AppError> {
        let v = self.get(tenant_id, "login_methods", "allowed").await?;
        Ok(v.and_then(|j| serde_json::from_value(j).ok()))
    }

    /// Per-tenant allowlist of email domains permitted for signup/login. Stored as a
    /// JSON array of strings under group "email_policy", key "allowed_domains".
    /// `None` or an empty list means all domains are permitted.
    pub async fn get_allowed_email_domains(&self, tenant_id: &str) -> Result<Option<Vec<String>>, crate::error::AppError> {
        let v = self.get(tenant_id, "email_policy", "allowed_domains").await?;
        Ok(v.and_then(|j| serde_json::from_value(j).ok()))
    }

    /// Per-tenant frontend base URL used to build links (e.g. password reset).
    /// Stored as a plain JSON string under group "frontend_config", key "base_url".
    pub async fn get_frontend_base_url(&self, tenant_id: &str) -> Result<Option<String>, crate::error::AppError> {
        let v = self.get(tenant_id, "frontend_config", "base_url").await?;
        Ok(v.and_then(|j| j.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty()))
    }

    /// Invalidate cache for a tenant (e.g. after admin updates kv_store).
    pub fn invalidate_tenant(&self, tenant_id: &str) {
        let prefix = format!("{}:", tenant_id);
        let mut guard = self.cache.write().unwrap();
        guard.retain(|k, _| !k.starts_with(&prefix));
    }
}

/// Per-tenant OAuth provider config: kv_store group "oauth", key = provider
/// ("google" | "microsoft").
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OauthConfig {
    pub client_id: String,
    pub client_secret: String,
    /// Redirect URI registered with the provider — the frontend page that receives
    /// `code` + `state` and forwards them to `GET /oauth/:provider/callback`.
    pub redirect_url: String,
    /// Microsoft only: which directory may sign in — "common" (default), "organizations",
    /// "consumers", or a specific Entra tenant ID (GUID) to restrict to one organization.
    #[serde(default)]
    pub tenant: Option<String>,
    /// Whether a first-time OAuth sign-in may create the identity and/or membership in this
    /// tenant. Defaults to true; set false to allow only users who already have a membership.
    #[serde(default)]
    pub allow_signup: Option<bool>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPolicy {
    pub idle_timeout_mins: Option<u64>,
    pub absolute_timeout_mins: Option<u64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitConfig {
    pub max_requests: Option<u32>,
    pub window_secs: Option<u64>,
}
