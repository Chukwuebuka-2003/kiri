//! containerd.services.streaming.v1.Streaming: streams a client opens for
//! the Transfer service to use (progress, credentials, archive bytes).
//!
//! The client sends `StreamInit{id}` first and gets an empty message back
//! once the stream is registered; the Transfer request then names the id.
//! Streams are kept per namespace, at most [`MAX`] at once, and one not
//! claimed by a Transfer within [`UNCLAIMED`] is dropped (which ends it).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kiri_api_proto::containerd::services::streaming::v1::{streaming_server, StreamInit};
use prost::{Message, Name};
use prost_types::Any;
use tokio_stream::StreamExt;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status, Streaming};

use super::{required, Ctx};

pub const MAX: usize = 1024;
pub const UNCLAIMED: Duration = Duration::from_secs(60);

/// One registered stream, for a Transfer to take.
#[derive(Debug)]
pub struct Stream {
    pub tx: tokio::sync::mpsc::Sender<Result<Any, Status>>,
    pub rx: Streaming<Any>,
}

impl Stream {
    pub async fn send<M: Message + Name>(&self, m: &M) -> bool {
        self.tx.send(Ok(any(m))).await.is_ok()
    }

    /// The next message from the client; None when it closed its side.
    pub async fn recv(&mut self) -> Option<Any> {
        self.rx.next().await.and_then(Result::ok)
    }
}

pub fn any<M: Message + Name>(m: &M) -> Any {
    Any { type_url: M::full_name(), value: m.encode_to_vec() }
}

/// True if `a` holds an `M`, named the bare way or with a type URL prefix.
pub fn is<M: Name>(a: &Any) -> bool {
    a.type_url.rsplit('/').next() == Some(M::full_name().as_str())
}

pub fn decode<M: Message + Name + Default>(a: &Any) -> Result<M, Status> {
    if !is::<M>(a) {
        return Err(Status::invalid_argument(format!("expected {}, got {}", M::full_name(), a.type_url)));
    }
    M::decode(&a.value[..]).map_err(|e| Status::invalid_argument(format!("{}: {e}", M::full_name())))
}

#[derive(Debug, Default)]
pub struct Registry {
    streams: Mutex<HashMap<(String, String), (Stream, Instant)>>,
}

impl Registry {
    /// Streams clients have open for Transfer now.
    pub fn count(&self) -> usize {
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn put(&self, ns: &str, id: &str, s: Stream) -> Result<(), Status> {
        let mut all = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|_, (_, at)| at.elapsed() < UNCLAIMED);
        if all.len() >= MAX {
            return Err(Status::resource_exhausted(format!("{MAX} streams open already")));
        }
        let key = (ns.to_owned(), id.to_owned());
        if all.contains_key(&key) {
            return Err(Status::already_exists(format!("stream {id}: already exists")));
        }
        all.insert(key, (s, Instant::now()));
        Ok(())
    }

    /// The stream `id` of `ns`, for the Transfer that names it.
    pub fn take(&self, ns: &str, id: &str) -> Result<Stream, Status> {
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&(ns.to_owned(), id.to_owned())).map(|(s, _)| s).ok_or_else(|| Status::not_found(format!("stream {id}: not found")))
    }
}

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

#[tonic::async_trait]
impl streaming_server::Streaming for Service {
    async fn stream(&self, req: Request<Streaming<Any>>) -> Result<Response<BoxStream<Any>>, Status> {
        let ns = required(&req)?;
        let mut rx = req.into_inner();
        let first = tokio::time::timeout(Duration::from_secs(30), rx.next()).await.map_err(|_| Status::deadline_exceeded("no StreamInit"))?;
        let init: StreamInit = decode(&first.ok_or_else(|| Status::invalid_argument("no StreamInit"))??)?;
        if init.id.is_empty() || init.id.len() > 256 || init.id.chars().any(char::is_control) {
            return Err(Status::invalid_argument("stream id: empty, too long or not printable"));
        }
        let (tx, out) = tokio::sync::mpsc::channel(16);
        // The ack: an empty message once the stream is registered.
        tx.send(Ok(Any { type_url: "google.protobuf.Empty".into(), value: Vec::new() })).await.map_err(|_| Status::cancelled("client gone"))?;
        self.0.streams.put(&ns, &init.id, Stream { tx, rx })?;
        Ok(Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(out))))
    }
}
