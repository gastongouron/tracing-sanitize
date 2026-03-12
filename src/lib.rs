//! # tracing-sanitize
//!
//! A [`tracing`] layer that automatically strips PII from log output using
//! [`sanitize-pii`](https://crates.io/crates/sanitize-pii).
//!
//! ```rust,no_run
//! use tracing_subscriber::prelude::*;
//! use tracing_sanitize::SanitizeLayer;
//!
//! tracing_subscriber::registry()
//!     .with(SanitizeLayer::default())
//!     .with(tracing_subscriber::fmt::layer())
//!     .init();
//!
//! // PII in log fields is automatically masked
//! tracing::info!(email = "joe@gmail.com", "user logged in");
//! ```

mod layer;

pub use layer::SanitizeLayer;
