//! The composition root: reads the configuration, installs the logger, and builds the HTTP app.

use axum::Router;
use proton_pack_core::BoxError;
use proton_pack_logger::LoggerOptions;

use crate::config::{AppConfig, Env};
use crate::{AppDependencies, create_app};

pub struct ApiContext {
    pub config: AppConfig,
    pub app: Router,
}

impl ApiContext {
    /// Builds the context from the process environment.
    pub fn create() -> Result<Self, BoxError> {
        let config = AppConfig::parse(&Env::load())?;
        proton_pack_logger::init(LoggerOptions {
            environment: config.environment,
            level: config.log_level,
        })?;

        let app = create_app(AppDependencies {
            config: config.clone(),
        });

        Ok(Self { config, app })
    }
}
