//! HTTP cross-cutting concerns for axum apps.
//!
//! Layer order in `apps/api` (outermost first): [`security_headers()`], [`request_id()`],
//! [`request_logger()`], [`catch_panics()`], then [`deadline()`] around the routes. Handlers return
//! `Result<_, HttpError>` and let [`HttpError`] map domain errors to status codes and the shared
//! error body.

pub mod deadline;
pub mod error_handler;
pub mod extract;
pub mod headers;
pub mod panics;
pub mod request_id;
pub mod request_logger;

pub use crate::deadline::{REQUEST_TIMEOUT, deadline};
pub use crate::error_handler::{HttpError, method_not_allowed, not_found};
pub use crate::extract::{JsonBody, PathParams, QueryParams};
pub use crate::headers::security_headers;
pub use crate::panics::catch_panics;
pub use crate::request_id::{REQUEST_ID_HEADER, request_id};
pub use crate::request_logger::request_logger;
