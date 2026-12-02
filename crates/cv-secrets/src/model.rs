use std::{collections::BTreeMap, time::SystemTime};

use cv_api::{values::SecretVersionState, ApiError};
use cv_iam::resource::{parse_version, valid_id};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Replication {
    Automatic,
    UserManaged { locations: Vec<String> },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    #[serde(with = "time::serde::rfc3339")]
    pub next_rotation_time: OffsetDateTime,
    /// Seconds between scheduled events.
    pub rotation_period: u64,
}

impl Rotation {
    pub(crate) fn next_after(&self, now: OffsetDateTime) -> Option<Self> {
        let period = i64::try_from(self.rotation_period).ok()?;
        let elapsed = (now - self.next_rotation_time).whole_seconds();
        let periods = elapsed.div_euclid(period).checked_add(1)?;
        let next = self
            .next_rotation_time
            .checked_add(Duration::seconds(periods.checked_mul(period)?))?;
        Some(Self {
            next_rotation_time: next,
            rotation_period: self.rotation_period,
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSettings {
    pub labels: Option<BTreeMap<String, String>>,
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expire_time: Option<OffsetDateTime>,
    /// Relative expiration in seconds.
    pub ttl: Option<u64>,
    /// An explicit null clears the schedule.
    #[serde(default, deserialize_with = "present_rotation")]
    pub rotation: Option<Option<Rotation>>,
    pub replication: Option<Replication>,
    pub cmek: Option<String>,
    /// Replaces the alias map. Values are canonical decimal version IDs.
    pub version_aliases: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Secret {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expire_time: Option<OffsetDateTime>,
    pub rotation: Option<Rotation>,
    pub replication: Replication,
    pub cmek: Option<String>,
    pub version_aliases: BTreeMap<String, String>,
}

impl Secret {
    pub(crate) fn new(name: String) -> Self {
        Self {
            name,
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            expire_time: None,
            rotation: None,
            replication: Replication::Automatic,
            cmek: None,
            version_aliases: BTreeMap::new(),
        }
    }

    pub(crate) fn apply(&mut self, settings: SecretSettings) -> Result<(), ApiError> {
        let invalid = |message: &str| ApiError::InvalidArgument(message.into());
        if settings.cmek.is_some() {
            return Err(ApiError::FailedPrecondition(
                "Per-secret CMEK is not available until M3.4".into(),
            ));
        }
        if let Some(labels) = settings.labels {
            self.labels = labels;
        }
        if let Some(annotations) = settings.annotations {
            self.annotations = annotations;
        }
        match (settings.expire_time, settings.ttl) {
            (Some(_), Some(_)) => return Err(invalid("Specify either expire_time or ttl")),
            (Some(expires), None) => self.expire_time = Some(expires),
            (None, Some(0)) => return Err(invalid("ttl must be positive")),
            (None, Some(ttl)) => {
                self.expire_time = Some(
                    i64::try_from(ttl)
                        .ok()
                        .and_then(|ttl| now().checked_add(Duration::seconds(ttl)))
                        .ok_or_else(|| invalid("ttl is out of range"))?,
                );
            }
            (None, None) => {}
        }
        if let Some(rotation) = settings.rotation {
            if let Some(schedule) = &rotation {
                if schedule.rotation_period == 0 {
                    return Err(invalid("rotation_period must be positive"));
                }
                if schedule.next_after(schedule.next_rotation_time).is_none() {
                    return Err(invalid("rotation_period is out of range"));
                }
            }
            self.rotation = rotation;
        }
        if let Some(replication) = settings.replication {
            if let Replication::UserManaged { locations } = &replication {
                let unique = locations.iter().collect::<std::collections::BTreeSet<_>>();
                if locations.is_empty()
                    || unique.len() != locations.len()
                    || locations.iter().any(|location| !valid_id(location))
                {
                    return Err(invalid("Invalid replication locations"));
                }
            }
            self.replication = replication;
        }
        if let Some(aliases) = settings.version_aliases {
            if aliases.iter().any(|(alias, version)| {
                !valid_alias(alias) || alias == "latest" || parse_version(version).is_none()
            }) {
                return Err(invalid("Invalid secret version alias"));
            }
            self.version_aliases = aliases;
        }
        Ok(())
    }

    pub(crate) fn expired(&self, at: OffsetDateTime) -> bool {
        self.expire_time.is_some_and(|expires| expires <= at)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Version {
    pub name: String,
    pub state: SecretVersionState,
}

pub(crate) fn valid_alias(value: &str) -> bool {
    valid_id(value) && value.as_bytes()[0].is_ascii_lowercase()
}

pub(crate) fn now() -> OffsetDateTime {
    SystemTime::now().into()
}

fn present_rotation<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Rotation>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}
