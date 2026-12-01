use std::collections::BTreeSet;

use crate::{member::canonical_email, role, Member, Policy};

/// An authenticated identity and its group email addresses from a trusted source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Principal {
    pub member: Member,
    pub groups: Vec<String>,
}

/// Return requested permissions granted by any of the supplied allow policies.
pub fn test_permissions(
    principal: &Principal,
    policies: &[&Policy],
    wanted: &[&str],
) -> BTreeSet<String> {
    let Ok(member) = principal.member.canonicalized() else {
        return BTreeSet::new();
    };
    if matches!(member, Member::Group(_) | Member::AllAuthenticatedUsers) {
        return BTreeSet::new();
    }

    let groups: BTreeSet<_> = principal
        .groups
        .iter()
        .filter_map(|group| canonical_email(group).ok())
        .collect();
    let wanted: BTreeSet<_> = wanted.iter().copied().collect();
    let mut granted = BTreeSet::new();
    for policy in policies
        .iter()
        .filter(|policy| policy.version == Policy::VERSION)
    {
        for binding in &policy.bindings {
            let Some(role) = role(&binding.role) else {
                continue;
            };
            if binding
                .members
                .iter()
                .any(|selector| match selector.canonicalized() {
                    Ok(Member::AllAuthenticatedUsers) => true,
                    Ok(Member::Group(email)) => groups.contains(&email),
                    Ok(selector) => selector == member,
                    Err(_) => false,
                })
            {
                granted.extend(
                    role.permissions
                        .iter()
                        .filter(|permission| wanted.contains(**permission))
                        .map(|permission| (*permission).to_owned()),
                );
            }
        }
    }
    granted
}
