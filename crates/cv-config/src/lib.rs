//! Load typed configuration from defaults, a TOML file, and environment overrides.

use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::BTreeMap,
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
    Env { var: String, message: String },
}

/// Applies a TOML file and then environment overrides to `T::default()`.
///
/// Pass the literal prefix, including its delimiter, such as `"CV_"`.
/// Environment keys must use uppercase ASCII, with `__` separating nested
/// keys. For example, `CV_META__DATA_DIR` sets `meta.data_dir`. Existing string
/// values take the environment text verbatim. Other values can use TOML syntax.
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
    let defaults = T::default();
    let mut config = Table::try_from(&defaults).map_err(|error| parse_error(error.to_string()))?;
    let mut settings = defaults;

    if let Some(path) = path {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let file = toml::from_str(&contents).map_err(|error| parse_error(error.to_string()))?;
        merge(&mut config, file);
        settings = config
            .clone()
            .try_into()
            .map_err(|error| parse_error(error.to_string()))?;
    }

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

        let key = suffix.to_ascii_lowercase();
        let mut sections: Vec<_> = key.split("__").collect();
        let leaf = sections
            .pop()
            .expect("split always yields at least one key");
        let table = section_table(&mut config, &sections).map_err(&env_error)?;

        let text = Value::String(raw.clone());
        let existing = table.get(leaf);
        let allow_string_fallback = existing.is_none();
        let value = if matches!(existing, Some(Value::String(_))) {
            text.clone()
        } else {
            parse_env_value(raw).unwrap_or_else(|| text.clone())
        };
        let retry_with_string = allow_string_fallback && !matches!(value, Value::String(_));
        table.insert(leaf.to_owned(), value);
        settings = match config.clone().try_into() {
            Err(error) if retry_with_string => {
                // An optional field can be absent from both defaults and the file.
                section_table(&mut config, &sections)
                    .map_err(&env_error)?
                    .insert(leaf.to_owned(), text);
                config
                    .clone()
                    .try_into()
                    .map_err(|_| env_error(error.to_string()))?
            }
            result => result.map_err(|error| env_error(error.to_string()))?,
        };
    }

    Ok(settings)
}

fn section_table<'a>(mut table: &'a mut Table, sections: &[&str]) -> Result<&'a mut Table, String> {
    for &section in sections {
        table = table
            .entry(section)
            .or_insert_with(|| Value::Table(Table::new()))
            .as_table_mut()
            .ok_or_else(|| format!("{section:?} is not a table"))?;
    }
    Ok(table)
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
        let error = load_settings(None, &[("CV_META__VOTERS", "x")]).unwrap_err();
        assert!(matches!(error, ConfigError::Env { var, .. } if var == "CV_META__VOTERS"));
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
