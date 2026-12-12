//! containerd.services.events.v1.Events: Subscribe. Publish and Forward
//! answer Unimplemented until clients may publish (DESIGN.md 9.3: only under
//! topics no Kiri component emits).

use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};

use kiri_api_proto::containerd::services::events::v1::{events_server, SubscribeRequest};
use kiri_api_proto::containerd::types::Envelope;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use super::Ctx;
use crate::daemon::events::{Subscription, MAX_SUBSCRIBERS, QUEUE};
use crate::daemon::filter::Filter;

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

#[tonic::async_trait]
impl events_server::Events for Service {
    /// Every namespace's events unless filtered (`namespace==moby`), as
    /// containerd: Subscribe is not namespaced.
    async fn subscribe(&self, req: Request<SubscribeRequest>) -> Result<Response<BoxStream<Envelope>>, Status> {
        // Off the gRPC thread: a filter's regexes take time to compile.
        let filters = req.into_inner().filters;
        let filter = super::blocking(move || Filter::parse_all(&filters)).await?.map_err(|e| Status::invalid_argument(e.to_string()))?;
        let sub = self.0.engine.bus.subscribe(filter).map_err(|_| Status::resource_exhausted(format!("{MAX_SUBSCRIBERS} event subscribers already")))?;
        Ok(Response::new(Box::pin(Stream { sub: Some(sub) })))
    }
}

/// A subscriber's stream. When the client goes, tonic drops it, and the
/// subscription leaves the bus with it.
struct Stream {
    sub: Option<Subscription>,
}

impl tokio_stream::Stream for Stream {
    type Item = Result<Envelope, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let Some(sub) = self.sub.as_mut() else { return Poll::Ready(None) };
        match sub.rx.poll_recv(cx) {
            Poll::Ready(Some(e)) => Poll::Ready(Some(Ok(e))),
            Poll::Ready(None) => {
                let cut = sub.cut.load(Ordering::SeqCst);
                self.sub = None;
                if cut {
                    // Fell behind: end with the reason, so the client resubscribes.
                    Poll::Ready(Some(Err(Status::resource_exhausted(format!("more than {QUEUE} events behind: subscribe again")))))
                } else {
                    Poll::Ready(None)
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
