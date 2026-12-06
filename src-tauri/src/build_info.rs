//! Build metadata embedded at compile time by build.rs (single source: package.json version, release.json channel).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_COMMIT: &str = env!("SP_GIT_COMMIT");
pub const BUILD_TIMESTAMP: &str = env!("SP_BUILD_TIMESTAMP");
pub const CHANNEL: &str = env!("SP_RELEASE_CHANNEL");
