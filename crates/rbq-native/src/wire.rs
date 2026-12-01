//! Native wire helpers; the portable ones live in `rebsync_core::wire`.
pub use rebsync_core::wire::*;

#[cfg(feature = "peer-http")]
pub mod http {
    use std::time::Duration;

    /// HTTP client for rbq: redirects are never followed, so a bearer token is
    /// only ever sent to the origin it was configured for.
    pub fn agent(connect: Duration, total: Duration) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout_connect(connect)
            .timeout(total)
            .redirects(0)
            .build()
    }

    /// Bearer authentication in the header (never the URL) plus the rbq user agent.
    pub fn authorize(request: ureq::Request, token: &str) -> ureq::Request {
        request
            .set("Authorization", &format!("Bearer {token}"))
            .set("User-Agent", concat!("rbq/", env!("CARGO_PKG_VERSION")))
    }
}
