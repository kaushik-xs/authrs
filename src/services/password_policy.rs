//! Per-tenant password policy: configuration, defaults, and validation.
//!
//! Stored in `kv_store` under group `password_policy`, key `default`, as camelCase JSON.
//! A tenant without a stored policy gets [`PasswordPolicy::default`] (a safe baseline),
//! never "no rules".

use serde::{Deserialize, Serialize};

/// Built-in floor/ceiling for length settings. Argon2 hashes whatever it is given, so an
/// unbounded maximum lets a single request burn a lot of CPU.
pub const ABSOLUTE_MAX_LENGTH: u32 = 1024;
const DEFAULT_MIN_LENGTH: u32 = 8;
const DEFAULT_MAX_LENGTH: u32 = 128;
/// Shortest name/email fragment that `disallowUserInfo` looks for (avoids matching "al").
const MIN_USER_INFO_FRAGMENT: usize = 3;
/// Upper bound on the `allowedSpecialCharacters` list (keeps the error message readable).
const MAX_ALLOWED_SPECIAL_CHARS: usize = 64;

static COMMON_PASSWORDS: &str = include_str!("common_passwords.txt");

fn d_min() -> u32 {
    DEFAULT_MIN_LENGTH
}
fn d_max() -> u32 {
    DEFAULT_MAX_LENGTH
}
fn d_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordPolicy {
    /// Minimum length in characters (Unicode scalar values, not bytes).
    #[serde(default = "d_min")]
    pub min_length: u32,
    /// Maximum length in characters.
    #[serde(default = "d_max")]
    pub max_length: u32,
    #[serde(default)]
    pub require_uppercase: bool,
    #[serde(default)]
    pub require_lowercase: bool,
    #[serde(default)]
    pub require_digit: bool,
    /// Any character that is not a letter or digit (punctuation, symbols, spaces). When
    /// `allowed_special_characters` is set, only those characters count.
    #[serde(default)]
    pub require_special: bool,
    /// Optional allow-list of special characters, e.g. `"!@#$%^&*-_+=?."`. When set, any
    /// character that is not a letter, a digit, or in this list is rejected. Unset (default)
    /// allows every character. For input compatibility only (kiosks, legacy systems): it is
    /// not a security control -- passwords are hashed and never placed in SQL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_special_characters: Option<String>,
    /// "At least N of the 4 classes" (uppercase, lowercase, digit, special). 1..=4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_character_classes: Option<u8>,
    /// Reject passwords containing the user's email local part, username, or name.
    #[serde(default)]
    pub disallow_user_info: bool,
    /// Reject passwords on the built-in common-password list (case-insensitive).
    #[serde(default = "d_true")]
    pub block_common_passwords: bool,
    /// When the tenant has an explicitly stored policy, check the password at login too and
    /// require a change if it no longer complies (e.g. set under a laxer tenant, or before the
    /// policy was tightened). Ignored for tenants on the built-in default.
    #[serde(default = "d_true")]
    pub enforce_on_login: bool,
    /// Reserved: password expiry. Accepted and stored, not enforced yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_days: Option<u32>,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: DEFAULT_MIN_LENGTH,
            max_length: DEFAULT_MAX_LENGTH,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_special: false,
            allowed_special_characters: None,
            min_character_classes: None,
            disallow_user_info: false,
            block_common_passwords: true,
            enforce_on_login: true,
            max_age_days: None,
        }
    }
}

/// What is known about the account a password is being set for, for `disallowUserInfo`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PasswordContext<'a> {
    pub email: Option<&'a str>,
    pub username: Option<&'a str>,
    pub first_name: Option<&'a str>,
    pub last_name: Option<&'a str>,
}

/// One failed rule. `code` is stable for clients; `message` is human-readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyViolation {
    pub code: &'static str,
    pub message: String,
}

impl PolicyViolation {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl PasswordPolicy {
    /// Reject configurations that are contradictory or unsafe. Used by the admin endpoint.
    pub fn validate_config(&self) -> Result<(), String> {
        if self.min_length < 1 {
            return Err("minLength must be at least 1".into());
        }
        if self.max_length > ABSOLUTE_MAX_LENGTH {
            return Err(format!("maxLength must be at most {}", ABSOLUTE_MAX_LENGTH));
        }
        if self.min_length > self.max_length {
            return Err("minLength must not exceed maxLength".into());
        }
        if let Some(n) = self.min_character_classes {
            if !(1..=4).contains(&n) {
                return Err("minCharacterClasses must be between 1 and 4".into());
            }
        }
        if let Some(allowed) = &self.allowed_special_characters {
            if allowed.chars().count() > MAX_ALLOWED_SPECIAL_CHARS {
                return Err(format!(
                    "allowedSpecialCharacters may list at most {} characters",
                    MAX_ALLOWED_SPECIAL_CHARS
                ));
            }
            if allowed.chars().any(char::is_alphanumeric) {
                return Err(
                    "allowedSpecialCharacters must contain only symbols (letters and digits are always allowed)".into(),
                );
            }
            if allowed.chars().any(char::is_control) {
                return Err("allowedSpecialCharacters must not contain control characters".into());
            }
            if allowed.is_empty() && self.require_special {
                return Err("requireSpecial cannot be satisfied when allowedSpecialCharacters is empty".into());
            }
        }
        Ok(())
    }

    /// Check a candidate password. Returns every failed rule (empty = compliant), so a UI
    /// can show them all at once.
    pub fn check(&self, password: &str, ctx: &PasswordContext<'_>) -> Vec<PolicyViolation> {
        let mut v = Vec::new();
        let len = password.chars().count();
        if len < self.min_length as usize {
            v.push(PolicyViolation::new(
                "password_too_short",
                format!("Password must be at least {} characters", self.min_length),
            ));
        }
        if len > self.max_length as usize {
            v.push(PolicyViolation::new(
                "password_too_long",
                format!("Password must be at most {} characters", self.max_length),
            ));
        }

        let has_upper = password.chars().any(char::is_uppercase);
        let has_lower = password.chars().any(char::is_lowercase);
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let allowed_special = self.allowed_special_characters.as_deref();
        let is_allowed_special =
            |c: char| !c.is_alphanumeric() && allowed_special.map_or(true, |a| a.contains(c));
        let has_special = password.chars().any(is_allowed_special);

        if self.require_uppercase && !has_upper {
            v.push(PolicyViolation::new(
                "missing_uppercase",
                "Password must contain at least one uppercase letter",
            ));
        }
        if self.require_lowercase && !has_lower {
            v.push(PolicyViolation::new(
                "missing_lowercase",
                "Password must contain at least one lowercase letter",
            ));
        }
        if self.require_digit && !has_digit {
            v.push(PolicyViolation::new("missing_digit", "Password must contain at least one digit"));
        }
        if let Some(allowed) = allowed_special {
            if password.chars().any(|c| !c.is_alphanumeric() && !allowed.contains(c)) {
                v.push(PolicyViolation::new(
                    "disallowed_character",
                    if allowed.is_empty() {
                        "Password may only contain letters and digits".to_string()
                    } else {
                        format!(
                            "Password may only contain letters, digits and these symbols: {}",
                            allowed
                        )
                    },
                ));
            }
        }
        if self.require_special && !has_special {
            v.push(PolicyViolation::new(
                "missing_special",
                "Password must contain at least one special character",
            ));
        }
        if let Some(n) = self.min_character_classes {
            let classes = [has_upper, has_lower, has_digit, has_special].iter().filter(|b| **b).count();
            if classes < n as usize {
                v.push(PolicyViolation::new(
                    "insufficient_character_classes",
                    format!(
                        "Password must contain at least {} of: uppercase, lowercase, digit, special character",
                        n
                    ),
                ));
            }
        }

        let lowered = password.to_lowercase();
        if self.block_common_passwords && is_common_password(&lowered) {
            v.push(PolicyViolation::new(
                "common_password",
                "Password is too common; choose a less predictable one",
            ));
        }
        if self.disallow_user_info && contains_user_info(&lowered, ctx) {
            v.push(PolicyViolation::new(
                "contains_user_info",
                "Password must not contain your name, username, or email",
            ));
        }
        v
    }
}

fn is_common_password(lowered: &str) -> bool {
    COMMON_PASSWORDS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| l == lowered)
}

fn contains_user_info(lowered: &str, ctx: &PasswordContext<'_>) -> bool {
    let email_local = ctx.email.and_then(|e| e.split('@').next());
    [email_local, ctx.username, ctx.first_name, ctx.last_name]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s.chars().count() >= MIN_USER_INFO_FRAGMENT)
        .any(|s| lowered.contains(&s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(p: &PasswordPolicy, pw: &str, ctx: &PasswordContext<'_>) -> Vec<&'static str> {
        p.check(pw, ctx).into_iter().map(|v| v.code).collect()
    }

    #[test]
    fn default_has_floor_and_blocklist() {
        let p = PasswordPolicy::default();
        assert_eq!(codes(&p, "a", &Default::default()), vec!["password_too_short"]);
        assert_eq!(codes(&p, "password", &Default::default()), vec!["common_password"]);
        assert!(codes(&p, "correct horse battery", &Default::default()).is_empty());
    }

    #[test]
    fn length_counts_chars_not_bytes() {
        let p = PasswordPolicy { min_length: 5, block_common_passwords: false, ..Default::default() };
        // 4 chars, 8 bytes: must be too short.
        assert_eq!(codes(&p, "éééé", &Default::default()), vec!["password_too_short"]);
        assert!(codes(&p, "ééééé", &Default::default()).is_empty());
    }

    #[test]
    fn reports_all_violations() {
        let p = PasswordPolicy {
            min_length: 12,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_special: true,
            ..Default::default()
        };
        assert_eq!(
            codes(&p, "abc", &Default::default()),
            vec!["password_too_short", "missing_uppercase", "missing_digit", "missing_special"]
        );
        assert!(codes(&p, "Abcdefgh1!xy", &Default::default()).is_empty());
    }

    #[test]
    fn character_classes() {
        let p = PasswordPolicy { min_character_classes: Some(3), ..Default::default() };
        assert_eq!(codes(&p, "abcdefgh12", &Default::default()), vec!["insufficient_character_classes"]);
        assert!(codes(&p, "abcdefgh1!", &Default::default()).is_empty());
    }

    #[test]
    fn user_info() {
        let p = PasswordPolicy { disallow_user_info: true, ..Default::default() };
        let ctx = PasswordContext {
            email: Some("Jane.Doe@example.com"),
            username: Some("jd"),
            first_name: Some("Jane"),
            last_name: None,
        };
        assert_eq!(codes(&p, "xxJANE.DOExx", &ctx), vec!["contains_user_info"]);
        assert_eq!(codes(&p, "iamjane2024!", &ctx), vec!["contains_user_info"]);
        // 2-char username is below the fragment minimum.
        assert!(codes(&p, "xjdx-river-stone", &ctx).is_empty());
    }

    #[test]
    fn allowed_special_characters() {
        let p = PasswordPolicy {
            require_special: true,
            allowed_special_characters: Some("!@#".into()),
            ..Default::default()
        };
        assert_eq!(codes(&p, "river-stone!", &Default::default()), vec!["disallowed_character"]);
        assert!(codes(&p, "river@stone!", &Default::default()).is_empty());
        // A disallowed symbol does not satisfy requireSpecial.
        assert_eq!(
            codes(&p, "river-stone9", &Default::default()),
            vec!["disallowed_character", "missing_special"]
        );
        // Space is a special character too: rejected unless listed.
        assert_eq!(codes(&p, "river stone@", &Default::default()), vec!["disallowed_character"]);
        // Non-ASCII letters are letters, always allowed.
        assert!(codes(&p, "rivière@stone", &Default::default()).is_empty());

        let alnum_only = PasswordPolicy { allowed_special_characters: Some(String::new()), ..Default::default() };
        assert_eq!(codes(&alnum_only, "river@stone9", &Default::default()), vec!["disallowed_character"]);
        assert!(codes(&alnum_only, "riverstone9x", &Default::default()).is_empty());
    }

    #[test]
    fn legacy_stored_json_still_parses() {
        let p: PasswordPolicy = serde_json::from_value(serde_json::json!({
            "minLength": 10, "requireUppercase": true, "requireDigit": true, "maxAgeDays": 90
        }))
        .unwrap();
        assert_eq!(p.min_length, 10);
        assert_eq!(p.max_length, DEFAULT_MAX_LENGTH);
        assert!(p.require_uppercase && p.require_digit && p.block_common_passwords);
    }

    #[test]
    fn unknown_fields_rejected() {
        let r: Result<PasswordPolicy, _> = serde_json::from_value(serde_json::json!({ "min_length": 10 }));
        assert!(r.is_err());
    }

    #[test]
    fn config_validation() {
        assert!(PasswordPolicy::default().validate_config().is_ok());
        let bad = |p: PasswordPolicy| p.validate_config().is_err();
        assert!(bad(PasswordPolicy { min_length: 0, ..Default::default() }));
        assert!(bad(PasswordPolicy { min_length: 20, max_length: 10, ..Default::default() }));
        assert!(bad(PasswordPolicy { max_length: ABSOLUTE_MAX_LENGTH + 1, ..Default::default() }));
        assert!(bad(PasswordPolicy { min_character_classes: Some(5), ..Default::default() }));
        let list = |s: &str| Some(s.to_string());
        assert!(bad(PasswordPolicy { allowed_special_characters: list("!@a"), ..Default::default() }));
        assert!(bad(PasswordPolicy { allowed_special_characters: list("!\n"), ..Default::default() }));
        assert!(bad(PasswordPolicy {
            allowed_special_characters: list(""),
            require_special: true,
            ..Default::default()
        }));
        assert!(PasswordPolicy { allowed_special_characters: list("!@# "), ..Default::default() }
            .validate_config()
            .is_ok());
    }
}
