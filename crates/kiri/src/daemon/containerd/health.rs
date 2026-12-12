//! grpc.health.v1.Health: containerd serves it, and its Go client's
//! `IsServing` (which containerd's own tests wait on) asks it. Everything
//! on the socket is served by this one process, so the answer for the
//! server (`""`) and for any service name is the same: serving.

use kiri_api_proto::grpc::health::v1::{health_check_response::ServingStatus, health_server, HealthCheckRequest, HealthCheckResponse};
use tonic::{Request, Response, Status};

#[derive(Debug)]
pub struct Service;

#[tonic::async_trait]
impl health_server::Health for Service {
    async fn check(&self, _: Request<HealthCheckRequest>) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse { status: ServingStatus::Serving as i32 }))
    }
}
