//! HTTP cross-cutting concerns for axum apps.
//!
//! Layer order in `apps/api` (outermost first): [`security_headers()`], [`request_id()`], then
//! [`request_logger()`] around the routes. Handlers return `Result<_, HttpError>` and let
//! [`HttpError`] map domain errors to status codes and the shared error body.

pub mod error_handler;
pub mod extract;
pub mod headers;
pub mod request_id;
pub mod request_logger;

pub use crate::error_handler::{HttpError, not_found};
pub use crate::extract::JsonBody;
pub use crate::headers::security_headers;
pub use crate::request_id::{REQUEST_ID_HEADER, request_id};
pub use crate::request_logger::request_logger;
