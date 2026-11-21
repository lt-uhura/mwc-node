//! Optional peer presentation metadata. Addresses remain the protocol identity.
use std::sync::RwLock;

static PROFILE: RwLock<(String, String)> = RwLock::new((String::new(), String::new()));
pub const MARKER: &str = ";mwc-profile=1;name=";

pub fn set(name: &str, wallet: &str) -> Result<(), String> {
    if name.len() > 32 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("Use up to 32 letters, numbers, underscores or hyphens".into());
    }
    if !wallet.is_empty() && (wallet.len() != 56 || !wallet.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))) {
        return Err("Invalid receiving wallet address".into());
    }
    *PROFILE.write().map_err(|_| "Peer profile unavailable")? = (name.into(), wallet.into());
    Ok(())
}

pub fn user_agent() -> String {
    let profile = PROFILE.read().unwrap_or_else(|e| e.into_inner());
    encode(crate::msg::USER_AGENT, &profile.0, &profile.1)
}
fn encode(base: &str, name: &str, wallet: &str) -> String {
    if name.is_empty() && wallet.is_empty() { return base.into(); }
    format!("{}{}{};wallet={}", base, MARKER, name, wallet)
}
pub fn version() -> &'static str { env!("CARGO_PKG_VERSION") }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_validation_and_wire_format() {
        assert!(set("abc_node", "").is_ok());
        assert!(user_agent().contains(";mwc-profile=1;name=abc_node;wallet="));
        for name in ["bad;wallet=other", "bad\nname", "💰", &"a".repeat(33)] { assert!(set(name, "").is_err()); }
        assert!(set("abc_node", "http://example.com").is_err());
        assert!(set("abc_node", &"a".repeat(56)).is_ok());
        assert_eq!(encode("base", "", ""), "base");
        set("", "").unwrap();
    }
}
