//! containerd.services.version.v1.Version.

use kiri_api_proto::containerd::services::version::v1::{version_server, VersionResponse};
use tonic::{Request, Response, Status};

/// The containerd release whose API Kiri serves.
pub const CONTAINERD_API: &str = "2.4.2";

/// `2.4.2+kiri.<version>`: a containerd version, so clients that check one
/// pass, and Kiri's after the `+`.
pub fn version() -> String {
    format!("{CONTAINERD_API}+kiri.{}", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug)]
pub struct Service;

#[tonic::async_trait]
impl version_server::Version for Service {
    async fn version(&self, _: Request<()>) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse { version: version(), revision: option_env!("KIRI_REVISION").unwrap_or_default().to_owned() }))
    }
}
