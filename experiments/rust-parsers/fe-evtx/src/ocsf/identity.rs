//! Username / SID helpers ported from ``identity_artifacts`` (used by ``evtx_ocsf``).

use regex::Regex;
use std::sync::LazyLock;

static SID_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^S-\d+-\d+(-\d+)+$").expect("sid regex"));
static UUID_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .expect("uuid regex")
});
static STRUCTURED_ARTIFACT_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\[.*0x[0-9a-f]+|\(\d+\)\s*\(\d+\)").expect("artifact regex"));
static LDAP_DN_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(dc|cn|ou)=[^,\\]]+").expect("ldap regex"));
static HEX_LIKE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[0-9a-f\s\-_,]+$").expect("hex regex"));
static SYSTEM_SESSION_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:font\s+driver\s+host\\umfd-\d+|window\s+manager\\dwm-\d+)$")
        .expect("system session regex")
});

/// Port of ``identity_artifacts.is_likely_username``.
pub fn is_likely_username(name: &str) -> bool {
    let s = name.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if SID_PATTERN.is_match(s) || UUID_PATTERN.is_match(s) {
        return false;
    }
    if STRUCTURED_ARTIFACT_PATTERN.is_match(s) {
        return false;
    }
    if LDAP_DN_PATTERN.is_match(s) {
        return false;
    }
    if s.len() >= 32 && HEX_LIKE_PATTERN.is_match(s) {
        return false;
    }
    if SYSTEM_SESSION_PATTERN.is_match(s) {
        return false;
    }
    true
}

/// Port of ``identity_artifacts.normalize_username_canonical``.
pub fn normalize_username_canonical(username: &str) -> String {
    let s = username.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some((domain, user)) = s.split_once('\\') {
        let domain_lower = domain.to_lowercase();
        let domain_clean = if let Some(stripped) = domain_lower.strip_suffix(".local") {
            stripped.to_string()
        } else {
            domain_lower
        };
        return format!("{domain_clean}\\{user}");
    }
    s.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_sid_as_username() {
        assert!(!is_likely_username("S-1-5-21-1-2-3"));
    }

    #[test]
    fn strips_local_domain_suffix() {
        assert_eq!(
            normalize_username_canonical(r"CONTOSO.LOCAL\alice"),
            r"contoso\alice"
        );
    }
}
