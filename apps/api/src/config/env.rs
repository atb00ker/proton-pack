//! Environment parsing helpers.
//!
//! Parsing takes an [`Env`] map rather than reading the process environment directly so tests
//! can pass fixed values. Every invalid or missing variable is collected before failing, and the
//! error message is a dotted key followed by the variable names.

use std::collections::HashMap;
use std::str::FromStr;

/// A snapshot of environment variables. Blank values count as unset.
#[derive(Clone, Debug, Default)]
pub struct Env(HashMap<String, String>);

impl Env {
    /// Reads the process environment.
    pub fn load() -> Self {
        std::env::vars().collect()
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

impl FromIterator<(String, String)> for Env {
    fn from_iter<I: IntoIterator<Item = (String, String)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<const N: usize> From<[(&str, &str); N]> for Env {
    fn from(pairs: [(&str, &str); N]) -> Self {
        pairs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{key} {}", fields.join(", "))]
pub struct EnvError {
    pub key: &'static str,
    pub fields: Vec<String>,
}

/// Collects values and the names of variables that are missing or invalid.
#[derive(Debug)]
pub struct EnvParser<'a> {
    env: &'a Env,
    invalid: Vec<String>,
}

impl<'a> EnvParser<'a> {
    pub fn new(env: &'a Env) -> Self {
        Self {
            env,
            invalid: Vec::new(),
        }
    }

    /// A required string. Records the variable as invalid when unset.
    pub fn required(&mut self, name: &'static str) -> String {
        match self.env.get(name) {
            Some(value) => value.to_owned(),
            None => {
                self.reject(name);
                String::new()
            }
        }
    }

    pub fn optional(&self, name: &'static str) -> Option<String> {
        self.env.get(name).map(str::to_owned)
    }

    /// A required value parsed with `FromStr`.
    pub fn parse<T: FromStr + Default>(&mut self, name: &'static str) -> T {
        match self.env.get(name).map(str::parse) {
            Some(Ok(value)) => value,
            _ => {
                self.reject(name);
                T::default()
            }
        }
    }

    /// An optional value parsed with `FromStr`, falling back to `default` when unset.
    pub fn parse_or<T: FromStr>(&mut self, name: &'static str, default: T) -> T {
        match self.env.get(name).map(str::parse) {
            None => default,
            Some(Ok(value)) => value,
            Some(Err(_)) => {
                self.reject(name);
                default
            }
        }
    }

    /// Records a variable as invalid for a rule checked by the caller.
    pub fn reject(&mut self, name: &str) {
        if !self.invalid.iter().any(|invalid| invalid == name) {
            self.invalid.push(name.to_owned());
        }
    }

    /// Fails with `key` and every invalid variable name, if any.
    pub fn finish(self, key: &'static str) -> Result<(), EnvError> {
        if self.invalid.is_empty() {
            Ok(())
        } else {
            Err(EnvError {
                key,
                fields: self.invalid,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn treats_blank_values_as_unset() {
        let env = Env::from([("HOST", "  ")]);
        assert_eq!(env.get("HOST"), None);
    }

    #[test]
    fn lists_every_invalid_variable() {
        let env = Env::from([("PORT", "http")]);
        let mut parser = EnvParser::new(&env);
        let _ = parser.required("NAME");
        let _ = parser.parse_or::<u16>("PORT", 3000);
        let error = parser
            .finish("api.config.env.invalid")
            .expect_err("invalid");
        assert_eq!(error.fields, vec!["NAME", "PORT"]);
        assert_eq!(error.to_string(), "api.config.env.invalid NAME, PORT");
    }
}
