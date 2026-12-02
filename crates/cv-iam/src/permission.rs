use std::{collections::BTreeSet, fmt, str::FromStr, sync::LazyLock};

use thiserror::Error;

/// A registered permission.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Permission(&'static str);

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("unknown permission")]
pub struct UnknownPermission;

impl Permission {
    pub fn as_str(self) -> &'static str {
        self.0
    }
}

impl FromStr for Permission {
    type Err = UnknownPermission;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        permission_registry()
            .get(name)
            .copied()
            .map(Self)
            .ok_or(UnknownPermission)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

pub fn permission_registry() -> &'static BTreeSet<&'static str> {
    &REGISTRY
}

static REGISTRY: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    crate::predefined_roles()
        .flat_map(|role| role.permissions.iter().copied())
        .collect()
});
