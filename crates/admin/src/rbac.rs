//! Roles and permissions, checked on the server for every request.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Administrator,
    Owner,
}

/// What an action needs. API tokens carry a subset of their owner's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read status, metrics, routes, certificates, configuration.
    Read,
    /// Change routes, upstreams, middlewares (a new configuration version).
    ConfigWrite,
    /// Certificates and ACME settings.
    Certificates,
    /// Accounts, roles, sessions of others, API tokens of others.
    Users,
    /// SMTP, panel settings, security settings.
    Settings,
    /// Create and restore backups.
    Backups,
    /// Read the audit log.
    Audit,
    /// Watch visitors' requests as they are answered: who asked for what.
    Requests,
}

pub const ALL: [Permission; 8] = [
    Permission::Read,
    Permission::ConfigWrite,
    Permission::Certificates,
    Permission::Users,
    Permission::Settings,
    Permission::Backups,
    Permission::Audit,
    Permission::Requests,
];

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "owner" => Self::Owner,
            "administrator" => Self::Administrator,
            "operator" => Self::Operator,
            "viewer" => Self::Viewer,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Administrator => "administrator",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }

    pub fn allows(self, p: Permission) -> bool {
        use Permission as P;
        match self {
            Self::Owner => true,
            // Everything but managing owners (checked where roles change)
            // and backups, which hold every secret.
            Self::Administrator => !matches!(p, P::Backups),
            Self::Operator => matches!(p, P::Read | P::ConfigWrite | P::Certificates | P::Requests),
            Self::Viewer => matches!(p, P::Read),
        }
    }

    /// Whether an account with this role may give `other` to someone, or
    /// manage (change, disable, remove, sign out, reset the second factor
    /// of, revoke the tokens of) an account that has `other`. Owners manage
    /// everyone (the last-owner rules still apply); everyone else only
    /// roles strictly below their own, so administrators cannot act on
    /// each other.
    pub fn may_grant(self, other: Role) -> bool {
        match self {
            Self::Owner => true,
            _ => self.allows(Permission::Users) && other < self,
        }
    }

    pub fn permissions(self) -> Vec<Permission> {
        ALL.into_iter().filter(|p| self.allows(*p)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_ordered_and_bounded() {
        assert!(Role::Owner.allows(Permission::Backups));
        assert!(!Role::Administrator.allows(Permission::Backups));
        assert!(Role::Operator.allows(Permission::ConfigWrite));
        assert!(!Role::Operator.allows(Permission::Users));
        assert!(!Role::Viewer.allows(Permission::ConfigWrite));
        assert!(Role::Operator.allows(Permission::Requests));
        assert!(
            !Role::Viewer.allows(Permission::Requests),
            "visitors' addresses are not for everybody who may look at figures"
        );
        assert!(Role::Owner.may_grant(Role::Owner));
        assert!(Role::Administrator.may_grant(Role::Operator));
        assert!(
            !Role::Administrator.may_grant(Role::Administrator),
            "administrators do not manage their peers"
        );
        assert!(!Role::Administrator.may_grant(Role::Owner));
        assert!(!Role::Operator.may_grant(Role::Viewer));
        for r in ["owner", "administrator", "operator", "viewer"] {
            assert_eq!(Role::parse(r).map(Role::as_str), Some(r));
        }
        assert_eq!(Role::parse("root"), None);
        // A permission that was removed is no longer a name.
        assert!(serde_json::from_str::<Permission>("\"logs\"").is_err());
    }
}
