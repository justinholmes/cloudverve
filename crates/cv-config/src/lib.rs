//! Load typed configuration from defaults, a TOML file, and environment overrides.

use serde::{
    de::{self, DeserializeOwned, Error as _},
    Serialize,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;
use toml::{Table, Value};

/// An error reading or applying a configuration source.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("invalid configuration{}: {message}", .path.as_deref().map(|path| format!(" in {}", path.display())).unwrap_or_default())]
    Parse {
        path: Option<PathBuf>,
        message: String,
    },
    #[error("invalid environment override {var}: {message}")]
    Env {
        /// The variable name, or a comma-separated list when the field is unknown.
        var: String,
        message: String,
    },
    #[error("invalid configuration from {path} or environment overrides {}: {message}", .vars.join(", "))]
    Ambiguous {
        path: PathBuf,
        vars: Vec<String>,
        message: String,
    },
}

/// Applies a TOML file and then environment overrides to `T::default()`.
/// The default value must serialize to a TOML table.
///
/// Pass the literal prefix, including its delimiter, such as `"CV_"`.
/// Environment keys must use uppercase ASCII, with `__` separating nested
/// keys. For example, `CV_META__DATA_DIR` sets `meta.data_dir`. Existing string
/// values take the environment text verbatim. Other values can use TOML syntax.
///
/// If Serde reports an error without a field path after buffering values, the
/// error lists the environment variables that contributed to that subtree and
/// the file path if file values also contributed.
///
/// Use `#[serde(deny_unknown_fields)]` on configuration structs and nested
/// structs to reject unrecognized fields.
pub fn load<T: DeserializeOwned + Default + Serialize>(
    path: Option<&Path>,
    env_prefix: &str,
) -> Result<T, ConfigError> {
    let mut env = BTreeMap::new();
    for (var, value) in std::env::vars_os() {
        let Some(var) = var
            .into_string()
            .ok()
            .filter(|var| has_prefix(var, env_prefix))
        else {
            continue;
        };
        let value = value.into_string().map_err(|_| ConfigError::Env {
            var: var.clone(),
            message: "value must be valid UTF-8".into(),
        })?;
        env.insert(var, value);
    }
    load_with_env(path, env_prefix, &env)
}

fn load_with_env<T: DeserializeOwned + Default + Serialize>(
    path: Option<&Path>,
    env_prefix: &str,
    env: &BTreeMap<String, String>,
) -> Result<T, ConfigError> {
    let parse_error = |message| ConfigError::Parse {
        path: path.map(Path::to_path_buf),
        message,
    };
    let defaults = Table::try_from(T::default()).map_err(|error| parse_error(error.to_string()))?;
    let mut env_layer = Table::new();
    let mut overrides = EnvOverrides::default();

    let file = if let Some(path) = path {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&contents).map_err(|error| parse_error(error.to_string()))?
    } else {
        Table::new()
    };

    for (var, raw) in env.iter().filter(|(var, _)| has_prefix(var, env_prefix)) {
        let env_error = |message| ConfigError::Env {
            var: var.clone(),
            message,
        };
        let suffix = var.strip_prefix(env_prefix).ok_or_else(|| {
            env_error(format!("expected the case-sensitive prefix {env_prefix:?}"))
        })?;
        if !suffix.split("__").all(|key| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        }) {
            return Err(env_error("expected uppercase keys separated by __".into()));
        }

        let mut table = &mut env_layer;
        let mut file_table = Some(&file);
        let mut default_table = Some(&defaults);
        let mut sources = &mut overrides;
        let key = suffix.to_ascii_lowercase();
        let mut sections = key.split("__").peekable();
        while let Some(section) = sections.next() {
            let default = default_table.and_then(|table| table.get(section));
            let file_value = file_table.and_then(|table| table.get(section));
            sources = sources.children.entry(section.to_owned()).or_default();
            if sections.peek().is_none() {
                let literal = table.get(section).or(file_value).is_some_and(Value::is_str)
                    || default.is_some_and(Value::is_str);
                let value = if default.is_some_and(Value::is_str) {
                    Value::String(raw.clone())
                } else {
                    parse_env_value(raw).unwrap_or_else(|| Value::String(raw.clone()))
                };
                *sources = EnvOverrides::for_value(var, &value);
                sources.raw = Some(raw);
                sources.literal = literal;
                table.insert(section.to_owned(), value);
                break;
            }
            let value = table
                .entry(section)
                .or_insert_with(|| Value::Table(Table::new()));
            table = value
                .as_table_mut()
                .ok_or_else(|| env_error(format!("{section:?} is not a table")))?;
            default_table = default.and_then(Value::as_table);
            file_table = file_value.and_then(Value::as_table);
        }
    }

    // Compose higher-priority layers first so a replaced file scalar cannot
    // erase defaults for siblings in the environment table.
    let mut overlay = file.clone();
    merge(&mut overlay, env_layer);
    let mut config = defaults;
    merge(&mut config, overlay);

    T::deserialize(ConfigValue {
        value: Value::Table(config),
        sources: Sources {
            env: Some(&overrides),
            file: path.map(|_| &file),
            from_file: path.is_some(),
        },
    })
    .map_err(|error| match (error.origin, path) {
        (Some(Origin::Ambiguous(vars)), Some(path)) => ConfigError::Ambiguous {
            path: path.to_path_buf(),
            vars,
            message: error.message,
        },
        (Some(Origin::Env(vars) | Origin::Ambiguous(vars)), _) => ConfigError::Env {
            var: vars.join(", "),
            message: error.message,
        },
        (Some(Origin::Default), _) => ConfigError::Parse {
            path: None,
            message: error.message,
        },
        _ => parse_error(error.message),
    })
}

#[derive(Default)]
struct EnvOverrides<'a> {
    var: Option<&'a str>,
    raw: Option<&'a str>,
    literal: bool,
    replaces_value: bool,
    children: BTreeMap<String, EnvOverrides<'a>>,
}

impl<'a> EnvOverrides<'a> {
    fn for_value(var: &'a str, value: &Value) -> Self {
        let children = value
            .as_table()
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.clone(), Self::for_value(var, value)))
            .collect();
        Self {
            var: Some(var),
            replaces_value: !value.is_table(),
            children,
            ..Self::default()
        }
    }

    fn collect_vars(&self, vars: &mut BTreeSet<&'a str>) {
        vars.extend(self.var);
        for child in self.children.values() {
            child.collect_vars(vars);
        }
    }

    fn file_values_survive(&self, file: &Table) -> bool {
        file.iter().any(|(key, value)| {
            let Some(env) = self.children.get(key) else {
                return true;
            };
            !env.replaces_value
                && value
                    .as_table()
                    .is_some_and(|table| env.file_values_survive(table))
        })
    }
}

#[derive(Debug)]
enum Origin {
    Default,
    File,
    Env(Vec<String>),
    Ambiguous(Vec<String>),
}

// Carry each layer's path alongside the value. An absent origin at a child
// means that layer did not supply the child, even when it supplied its parent.
#[derive(Clone, Copy)]
struct Sources<'a> {
    env: Option<&'a EnvOverrides<'a>>,
    file: Option<&'a Table>,
    from_file: bool,
}

impl<'a> Sources<'a> {
    fn child(self, key: &str) -> Self {
        let file_value = self.file.and_then(|file| file.get(key));
        Self {
            env: self.env.and_then(|env| env.children.get(key)),
            file: file_value.and_then(Value::as_table),
            from_file: file_value.is_some(),
        }
    }

    fn origin(self) -> Origin {
        let mut vars = BTreeSet::new();
        if let Some(env) = self.env {
            env.collect_vars(&mut vars);
        }
        if vars.is_empty() {
            if self.from_file {
                Origin::File
            } else {
                Origin::Default
            }
        } else {
            Origin::Env(vars.into_iter().map(str::to_owned).collect())
        }
    }

    fn table_origin(self) -> Origin {
        // Only values that survived the overlay can cause a deferred error.
        match self.origin() {
            Origin::Env(vars)
                if self
                    .env
                    .zip(self.file)
                    .is_some_and(|(env, file)| env.file_values_survive(file)) =>
            {
                Origin::Ambiguous(vars)
            }
            origin => origin,
        }
    }
}

#[derive(Debug, Error)]
#[error("{message}")]
struct ValidationError {
    message: String,
    origin: Option<Origin>,
}

impl de::Error for ValidationError {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self {
            message: message.to_string(),
            origin: None,
        }
    }
}

impl ValidationError {
    fn with_origin(mut self, origin: impl FnOnce() -> Origin) -> Self {
        // Direct key/value failures get an origin before the enclosing visitor
        // sees them. Buffered errors only have the enclosing table as context.
        if self.origin.is_none() {
            self.origin = Some(origin());
        }
        self
    }
}

struct ConfigValue<'a> {
    value: Value,
    sources: Sources<'a>,
}

impl ConfigValue<'_> {
    fn into_text_value(self, allow_table: bool) -> Self {
        // An environment value can look like a TOML number or boolean even when
        // the destination is a string and the defaults omit that field.
        let Some(env) = self.sources.env else {
            return self;
        };
        let Some(raw) = env.raw else { return self };
        let matches_destination = self.value.is_str() || allow_table && self.value.is_table();
        if env.children.is_empty() && (env.literal || !matches_destination) {
            return Self {
                value: Value::String(raw.to_owned()),
                ..self
            };
        }
        self
    }
}

impl<'de> de::Deserializer<'de> for ConfigValue<'_> {
    type Error = ValidationError;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.value {
            Value::Table(table) => visitor
                .visit_map(ConfigMap::new(table, self.sources))
                .map_err(|error| error.with_origin(|| self.sources.table_origin())),
            value => value
                .deserialize_any(visitor)
                .map_err(ValidationError::custom),
        }
    }

    fn deserialize_str<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.into_text_value(false).deserialize_any(visitor)
    }

    fn deserialize_string<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let Self { value, sources } = self.into_text_value(true);
        match value {
            Value::Table(table)
                if table.len() == 1 && sources.env.is_some_and(|env| !env.children.is_empty()) =>
            {
                visitor
                    .visit_enum(de::value::MapAccessDeserializer::new(ConfigMap::new(
                        table, sources,
                    )))
                    .map_err(|error| error.with_origin(|| sources.origin()))
            }
            value => value
                .deserialize_enum(name, variants, visitor)
                .map_err(ValidationError::custom),
        }
    }

    fn deserialize_option<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char bytes byte_buf
        unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
}

// Attach an environment source even when Serde rejects a map key before reading
// its value, as happens with deny_unknown_fields.
struct ConfigMap<'a> {
    entries: <Table as IntoIterator>::IntoIter,
    pending: Option<ConfigValue<'a>>,
    sources: Sources<'a>,
}

impl<'a> ConfigMap<'a> {
    fn new(table: Table, sources: Sources<'a>) -> Self {
        Self {
            entries: table.into_iter(),
            pending: None,
            sources,
        }
    }
}

impl<'de> de::MapAccess<'de> for ConfigMap<'_> {
    type Error = ValidationError;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((key, value)) = self.entries.next() else {
            return Ok(None);
        };
        let sources = self.sources.child(&key);
        self.pending = Some(ConfigValue { value, sources });
        seed.deserialize(de::value::StringDeserializer::<ValidationError>::new(key))
            .map(Some)
            .map_err(|error| error.with_origin(|| sources.origin()))
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let value = self
            .pending
            .take()
            .ok_or_else(|| ValidationError::custom("value is missing"))?;
        let sources = value.sources;
        seed.deserialize(value)
            .map_err(|error| error.with_origin(|| sources.origin()))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

fn has_prefix(var: &str, prefix: &str) -> bool {
    var.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn parse_env_value(raw: &str) -> Option<Value> {
    let mut parsed: Table = toml::from_str(&format!("value = {raw}")).ok()?;
    if parsed.len() == 1 {
        return parsed.remove("value");
    }
    None
}

fn merge(base: &mut Table, overlay: Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(Value::Table(base)), Value::Table(overlay)) => merge(base, overlay),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        meta: Meta,
        name: String,
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Meta {
        data_dir: String,
        voters: u8,
    }

    impl Default for Settings {
        fn default() -> Self {
            Self {
                meta: Meta {
                    data_dir: "data".into(),
                    voters: 3,
                },
                name: "example".into(),
            }
        }
    }

    struct ConfigFile(PathBuf);

    impl ConfigFile {
        fn new(contents: &str) -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            loop {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let directory =
                    std::env::temp_dir().join(format!("cv-config-{}-{id}", std::process::id()));
                match fs::create_dir(&directory) {
                    Ok(()) => {
                        let file = Self(directory);
                        fs::write(file.path(), contents).unwrap();
                        return file;
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("could not create fixture directory: {error}"),
                }
            }
        }

        fn path(&self) -> PathBuf {
            self.0.join("config.toml")
        }
    }

    impl Drop for ConfigFile {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn load_settings(
        path: Option<&Path>,
        overrides: &[(&str, &str)],
    ) -> Result<Settings, ConfigError> {
        let env = overrides
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        load_with_env(path, "CV_", &env)
    }

    #[test]
    fn defaults_when_no_file_no_env() {
        assert_eq!(load_settings(None, &[]).unwrap(), Settings::default());
    }

    #[test]
    fn file_overrides_default() {
        let file = ConfigFile::new("name = 'from-file'\n[meta]\nvoters = 4\n");
        let config = load_settings(Some(&file.path()), &[]).unwrap();
        assert_eq!(config.name, "from-file");
        assert_eq!(config.meta.voters, 4);
        assert_eq!(config.meta.data_dir, Settings::default().meta.data_dir);
    }

    #[test]
    fn env_overrides_file() {
        let file = ConfigFile::new("[meta]\nvoters = 4\n");
        let config = load_settings(Some(&file.path()), &[("CV_META__VOTERS", "5")]).unwrap();
        assert_eq!(config.meta.voters, 5);
    }

    #[test]
    fn env_override_fixes_bad_file_value() {
        let file = ConfigFile::new("[meta]\nvoters = 'bad'\n");
        let config = load_settings(Some(&file.path()), &[("CV_META__VOTERS", "5")]).unwrap();
        assert_eq!(config.meta.voters, 5);
    }

    #[test]
    fn env_nested_override_replaces_file_scalar() {
        let file = ConfigFile::new("meta = 'bad'\n");
        let config = load_settings(Some(&file.path()), &[("CV_META__VOTERS", "5")]).unwrap();
        assert_eq!(config.meta.voters, 5);
        assert_eq!(config.meta.data_dir, Settings::default().meta.data_dir);
    }

    #[test]
    fn flatten_type_error_attributed_to_env_var() {
        #[derive(Debug, Default, Deserialize, Serialize)]
        struct FlattenedSettings {
            #[serde(flatten)]
            limits: Limits,
        }

        #[derive(Debug, Default, Deserialize, Serialize)]
        struct Limits {
            voters: u8,
        }

        let file = ConfigFile::new("voters = 4\n");
        let env = BTreeMap::from([("CV_VOTERS".to_owned(), "bad".to_owned())]);
        let error =
            load_with_env::<FlattenedSettings>(Some(&file.path()), "CV_", &env).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "CV_VOTERS"));
    }

    #[derive(Debug, Default, Deserialize, Serialize)]
    struct SettingsWithFlatten {
        meta: FlattenedMeta,
        name: String,
    }

    #[derive(Debug, Default, Deserialize, Serialize)]
    struct FlattenedMeta {
        data_dir: String,
        #[serde(flatten)]
        limits: FlattenedLimits,
    }

    #[derive(Debug, Default, Deserialize, Serialize)]
    struct FlattenedLimits {
        voters: u8,
    }

    #[test]
    fn flatten_error_lists_only_vars_in_its_subtree_when_path_is_missing() {
        let env = BTreeMap::from([
            ("CV_META__DATA_DIR".to_owned(), "example".to_owned()),
            ("CV_META__VOTERS".to_owned(), "bad".to_owned()),
            ("CV_NAME".to_owned(), "example".to_owned()),
        ]);
        let error = load_with_env::<SettingsWithFlatten>(None, "CV_", &env).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Env { var, .. } if var == "CV_META__DATA_DIR, CV_META__VOTERS"
        ));
    }

    #[test]
    fn flatten_bad_file_value_with_unrelated_env_override_is_ambiguous() {
        let file = ConfigFile::new("[meta]\nvoters = 'bad'\n");
        let path = file.path();
        let env = BTreeMap::from([
            ("CV_META__DATA_DIR".to_owned(), "data".to_owned()),
            ("CV_NAME".to_owned(), "example".to_owned()),
        ]);
        let error = load_with_env::<SettingsWithFlatten>(Some(&path), "CV_", &env).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Ambiguous { path: error_path, vars, message }
                if error_path == path && vars == ["CV_META__DATA_DIR"] && message.contains("u8")
        ));
    }

    #[test]
    fn multiple_env_keys_fill_required_nested_struct() {
        #[derive(Debug, Default, Deserialize, Serialize)]
        struct OptionalSettings {
            meta: Option<Meta>,
        }

        let env = BTreeMap::from([
            ("CV_META__DATA_DIR".to_owned(), "data".to_owned()),
            ("CV_META__VOTERS".to_owned(), "5".to_owned()),
        ]);
        let settings = load_with_env::<OptionalSettings>(None, "CV_", &env).unwrap();
        let meta = settings.meta.unwrap();
        assert_eq!(meta.voters, 5);
        assert_eq!(meta.data_dir, "data");
    }

    #[test]
    fn env_override_case_sensitive_error() {
        let error = load_settings(None, &[("cv_meta__voters", "5")]).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "cv_meta__voters"));
    }

    #[test]
    fn unknown_field_rejected() {
        let file = ConfigFile::new("[meta]\nvotres = 4\n");
        let path = file.path();
        let error = load_settings(Some(&path), &[]).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Parse { path: Some(error_path), message }
                if error_path == path && message.contains("votres")
        ));
    }

    #[test]
    fn bad_type_in_env_names_var() {
        let error =
            load_settings(None, &[("CV_META__VOTERS", "x"), ("CV_NAME", "new-name")]).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "CV_META__VOTERS"));
    }

    #[test]
    fn bad_file_value_names_file_even_with_unrelated_env_override() {
        let file = ConfigFile::new("[meta]\nvoters = 'bad'\n");
        let path = file.path();
        let error = load_settings(Some(&path), &[("CV_META__DATA_DIR", "other-data")]).unwrap_err();
        assert!(
            matches!(error, ConfigError::Parse { path: Some(error_path), .. } if error_path == path)
        );
    }

    #[test]
    fn unknown_env_key_names_var() {
        let error = load_settings(None, &[("CV_META__VOTRES", "5")]).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "CV_META__VOTRES"));
    }

    #[test]
    fn string_overrides_preserve_literal_text() {
        let settings = load_settings(
            None,
            &[
                ("CV_META__DATA_DIR", "true"),
                ("CV_NAME", " text # literal "),
            ],
        )
        .unwrap();
        assert_eq!(settings.meta.data_dir, "true");
        assert_eq!(settings.name, " text # literal ");
    }

    #[test]
    fn optional_string_can_be_set_from_env() {
        #[derive(Debug, Default, Deserialize, Serialize)]
        struct OptionalSettings {
            name: Option<String>,
        }

        let env = BTreeMap::from([("CV_NAME".to_owned(), "123".to_owned())]);
        let settings = load_with_env::<OptionalSettings>(None, "CV_", &env).unwrap();
        assert_eq!(settings.name.as_deref(), Some("123"));
    }

    #[test]
    fn env_override_with_lowercase_key_is_rejected() {
        let error = load_settings(None, &[("CV_META__voters", "5")]).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "CV_META__voters"));
    }

    #[test]
    fn missing_file_reports_its_path() {
        let file = ConfigFile::new("");
        let path = file.0.join("missing.toml");
        let error = load_settings(Some(&path), &[]).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Io { path: error_path, source }
                if error_path == path && source.kind() == io::ErrorKind::NotFound
        ));
    }
}
