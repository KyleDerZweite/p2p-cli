/// Security levels available in the application
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum SecurityLevel {
    Quick = 0,   // Encrypted and signed, explicit approval each session
    Tofu = 1,    // Persistently pin peer identities
    Secure = 2,  // Authenticated forward-secret sessions, same transport as Tofu
    Maximum = 3, // Secure plus memory-only history/trust state
}

impl SecurityLevel {
    /// Parse security level from a string or number
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "0" | "quick" => Ok(SecurityLevel::Quick),
            "1" | "tofu" => Ok(SecurityLevel::Tofu),
            "2" | "secure" => Ok(SecurityLevel::Secure),
            "3" | "max" | "maximum" => Ok(SecurityLevel::Maximum),
            _ => Err(format!(
                "Invalid security level: {}. Use 0-3 or quick/tofu/secure/max",
                s
            )),
        }
    }

    /// Get display name for UI
    pub fn display_name(&self) -> &'static str {
        match self {
            SecurityLevel::Quick => "QUICK MODE",
            SecurityLevel::Tofu => "TOFU MODE",
            SecurityLevel::Secure => "SECURE MODE",
            SecurityLevel::Maximum => "MAX SECURITY",
        }
    }

    /// Check if this security level disables persistent history
    pub fn disable_persistent_history(&self) -> bool {
        match self {
            SecurityLevel::Quick | SecurityLevel::Tofu | SecurityLevel::Secure => false,
            SecurityLevel::Maximum => true,
        }
    }

    /// Report the effective shared policy conservatively: a session is only as
    /// strong as the weaker endpoint's declared policy.
    pub fn negotiate_with(self, peer_level: SecurityLevel) -> SecurityLevel {
        match (self as u8).min(peer_level as u8) {
            0 => SecurityLevel::Quick,
            1 => SecurityLevel::Tofu,
            2 => SecurityLevel::Secure,
            3 => SecurityLevel::Maximum,
            _ => SecurityLevel::Quick,
        }
    }
}

impl From<u8> for SecurityLevel {
    fn from(value: u8) -> Self {
        match value {
            1 => SecurityLevel::Tofu,
            2 => SecurityLevel::Secure,
            3 => SecurityLevel::Maximum,
            _ => SecurityLevel::Quick, // Default
        }
    }
}

impl std::fmt::Display for SecurityLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

/// Application configuration
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub port: u16,
    pub security_level: SecurityLevel,
}

impl AppConfig {
    /// Create new application configuration
    pub fn new(port: u16, security_level: SecurityLevel) -> Self {
        Self {
            port,
            security_level,
        }
    }

    /// Create default configuration
    #[cfg(test)]
    pub fn default() -> Self {
        Self {
            port: 8080,
            security_level: SecurityLevel::Quick,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SecurityLevel;

    #[test]
    fn parses_numeric_and_named_levels() {
        for (input, expected) in [
            ("0", SecurityLevel::Quick),
            ("quick", SecurityLevel::Quick),
            ("1", SecurityLevel::Tofu),
            ("tofu", SecurityLevel::Tofu),
            ("2", SecurityLevel::Secure),
            ("secure", SecurityLevel::Secure),
            ("3", SecurityLevel::Maximum),
            ("max", SecurityLevel::Maximum),
            ("maximum", SecurityLevel::Maximum),
        ] {
            assert_eq!(SecurityLevel::from_str(input).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_unknown_levels() {
        assert!(SecurityLevel::from_str("paranoid").is_err());
        assert!(SecurityLevel::from_str("4").is_err());
    }

    #[test]
    fn only_maximum_disables_persistent_history() {
        assert!(!SecurityLevel::Quick.disable_persistent_history());
        assert!(!SecurityLevel::Tofu.disable_persistent_history());
        assert!(!SecurityLevel::Secure.disable_persistent_history());
        assert!(SecurityLevel::Maximum.disable_persistent_history());
    }

    #[test]
    fn negotiation_uses_the_weaker_policy() {
        assert_eq!(
            SecurityLevel::Maximum.negotiate_with(SecurityLevel::Quick),
            SecurityLevel::Quick
        );
        assert_eq!(
            SecurityLevel::Tofu.negotiate_with(SecurityLevel::Secure),
            SecurityLevel::Tofu
        );
        assert_eq!(
            SecurityLevel::Secure.negotiate_with(SecurityLevel::Maximum),
            SecurityLevel::Secure
        );
    }
}
