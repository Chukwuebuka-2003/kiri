//! containerd.services.content.v1.Content over Kiri's blob store
//! (DESIGN.md 2.2, 3.1).
//!
//! The bytes are the store's (`blobs/sha256/<hex>`), shared by every
//! namespace and Docker. What a namespace sees is its records in the
//! metadata store; in `moby`, also the blobs of Docker's images (moby.rs).
//! Writes go through named ingests (ingest.rs), are verified against their
//! digest on commit, and are added to the request's lease. containerd's
//! "shared" policy holds: a write of a blob the store already has commits
//! at once, with no bytes sent.

use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::sync::Arc;

use kiri_api_proto::containerd::events as ev;
use kiri_api_proto::containerd::services::content::v1::{
    content_server, AbortRequest, DeleteContentRequest, Info, InfoRequest, InfoResponse, ListContentRequest, ListContentResponse, ListStatusesRequest, ListStatusesResponse, ReadContentRequest, ReadContentResponse,
    Status as IngestStatus, StatusRequest, StatusResponse, UpdateRequest, UpdateResponse, WriteAction, WriteContentRequest, WriteContentResponse,
};
use tokio_stream::StreamExt;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status, Streaming};

use super::{blocking, lease, required, status, Ctx};
use crate::daemon::events::{Event, MOBY};
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::ingest;
use crate::daemon::meta::{self, timestamp, Content, Error, Labels};

/// Read chunks and List batches.
const CHUNK: usize = 1 << 20;
const BATCH: usize = 512;

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

fn info(digest: &str, c: &Content) -> Info {
    Info { digest: digest.to_owned(), size: c.size, created_at: Some(timestamp(c.created)), updated_at: Some(timestamp(c.updated)), labels: c.labels.clone().into_iter().collect() }
}

fn digest_ok(d: &str) -> Result<(), Status> {
    kiri_image::store::digest_hex(d).map(drop).map_err(|e| Status::invalid_argument(e.to_string()))
}

/// What `ns` sees: its records, and in `moby` the Docker view under them.
pub fn visible(ctx: &Ctx, ns: &str) -> BTreeMap<String, Content> {
    let mut all = if ns == MOBY { super::moby::content(&ctx.engine.store) } else { BTreeMap::new() };
    ctx.meta.read(ns, |s| {
        for (d, c) in &s.content {
            match all.get_mut(d) {
                Some(v) => v.labels.extend(c.labels.clone()),
                None => {
                    all.insert(d.clone(), c.clone());
                }
            }
        }
    });
    // A record whose bytes are gone (deleted by hand) is not content.
    all.retain(|d, c| ctx.engine.store.has_blob(d, c.size as u64));
    all
}

/// One blob as `ns` sees it.
pub fn one(ctx: &Ctx, ns: &str, digest: &str) -> Option<Content> {
    let rec = ctx.meta.read(ns, |s| s.content.get(digest).cloned());
    let view = if ns == MOBY { super::moby::content(&ctx.engine.store).remove(digest) } else { None };
    let c = match (view, rec) {
        (Some(mut v), Some(r)) => {
            v.labels.extend(r.labels);
            v
        }
        (Some(v), None) => v,
        (None, Some(r)) => r,
        (None, None) => return None,
    };
    ctx.engine.store.has_blob(digest, c.size as u64).then_some(c)
}

/// Records `digest` in `ns` (a commit, a pull, an import), adding it to
/// `lease`. An existing record keeps its labels unless `labels` is given.
pub fn record(ctx: &Ctx, ns: &str, digest: &str, size: i64, labels: Option<Labels>, lease: Option<&str>) -> Result<bool, Error> {
    if let Some(l) = &labels {
        meta::validate_labels(l)?;
    }
    ctx.meta.mutate(ns, |s| {
        s.lease_add(lease, "content", digest)?;
        let now = meta::now();
        let fresh = !s.content.contains_key(digest);
        let e = s.content.entry(digest.to_owned()).or_insert_with(|| Content { size, created: now, updated: now, labels: Labels::new() });
        if let Some(l) = labels {
            e.labels.extend(l);
            e.updated = now;
        }
        Ok(fresh)
    })
}

/// `digest`, `size`, `labels.<key>` for List's filter.
struct C<'a>(&'a str, &'a Content);

impl Fields for C<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "digest" => self.0.to_owned(),
            "size" => self.1.size.to_string(),
            "labels" => self.1.labels.get(&path[1..].join("."))?.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

/// `ref`, `expected` (and the others containerd allows) for ListStatuses.
struct S<'a>(&'a ingest::Status);

impl Fields for S<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "ref" => self.0.r#ref.clone(),
            "expected" => self.0.expected.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

fn ingest_pb(s: &ingest::Status) -> IngestStatus {
    IngestStatus { started_at: Some(timestamp(s.started)), updated_at: Some(timestamp(s.updated)), r#ref: s.r#ref.clone(), offset: s.offset, total: s.total, expected: s.expected.clone() }
}

#[tonic::async_trait]
impl content_server::Content for Service {
    async fn info(&self, req: Request<InfoRequest>) -> Result<Response<InfoResponse>, Status> {
        let ns = required(&req)?;
        let d = req.into_inner().digest;
        digest_ok(&d)?;
        let ctx = self.0.clone();
        let (d2, ns2) = (d.clone(), ns.clone());
        let c = blocking(move || one(&ctx, &ns2, &d2)).await?.ok_or_else(|| Status::not_found(format!("content digest {d}: not found")))?;
        Ok(Response::new(InfoResponse { info: Some(info(&d, &c)) }))
    }

    async fn update(&self, req: Request<UpdateRequest>) -> Result<Response<UpdateResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let given = r.info.ok_or_else(|| Status::invalid_argument("info is missing"))?;
        digest_ok(&given.digest)?;
        let paths = r.update_mask.map(|m| m.paths).unwrap_or_default();
        let ctx = self.0.clone();
        let d = given.digest.clone();
        let out = blocking(move || -> Result<Content, Error> {
            let current = one(&ctx, &ns, &d).ok_or_else(|| Error::NotFound(format!("content digest {d}: not found")))?;
            let labels = meta::apply_labels(&current.labels, &given.labels.into_iter().collect(), &paths, &mut |p| Err(Error::Invalid(format!("cannot update {p:?} field on content info {d:?}"))))?;
            ctx.meta.mutate(&ns, |s| {
                let now = meta::now();
                let e = s.content.entry(d.clone()).or_insert_with(|| Content { size: current.size, created: current.created, updated: now, labels: Labels::new() });
                e.labels = labels.clone();
                e.updated = now;
                Ok(())
            })?;
            Ok(Content { labels, updated: meta::now(), ..current })
        })
        .await?
        .map_err(status)?;
        Ok(Response::new(UpdateResponse { info: Some(info(&given.digest, &out)) }))
    }

    async fn list(&self, req: Request<ListContentRequest>) -> Result<Response<BoxStream<ListContentResponse>>, Status> {
        let ns = required(&req)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        // Parsed and matched off the gRPC thread: a filter can be costly.
        let infos: Vec<Info> = blocking(move || -> Result<Vec<Info>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(visible(&ctx, &ns).iter().filter(|(d, c)| filter.matches(&C(d, c))).map(|(d, c)| info(d, c)).collect())
        })
        .await??;
        let batches: Vec<Result<ListContentResponse, Status>> = infos.chunks(BATCH).map(|b| Ok(ListContentResponse { info: b.to_vec() })).collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(batches))))
    }

    async fn delete(&self, req: Request<DeleteContentRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let d = req.into_inner().digest;
        digest_ok(&d)?;
        let ctx = self.0.clone();
        let (ns2, d2) = (ns.clone(), d.clone());
        blocking(move || -> Result<(), Error> {
            if ns2 == MOBY && super::moby::content(&ctx.engine.store).contains_key(&d2) {
                return Err(Error::Precondition(format!("content {d2} belongs to a Docker image: remove the image with docker rmi")));
            }
            ctx.meta.mutate(&ns2, |s| s.content.remove(&d2).map(drop).ok_or_else(|| Error::NotFound(format!("content digest {d2}: not found"))))
        })
        .await?
        .map_err(status)?;
        self.0.engine.bus.publish(&Event::new(&ns, "/content/delete", &ev::ContentDelete { digest: d.clone() }, vec![("digest", d)]));
        self.0.engine.gc.schedule();
        Ok(Response::new(()))
    }

    async fn read(&self, req: Request<ReadContentRequest>) -> Result<Response<BoxStream<ReadContentResponse>>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        digest_ok(&r.digest)?;
        if r.offset < 0 || r.size < 0 {
            return Err(Status::invalid_argument("offset and size must not be negative"));
        }
        let ctx = self.0.clone();
        let d = r.digest.clone();
        let (c, file) = blocking(move || -> Result<(Content, std::fs::File), Error> {
            let c = one(&ctx, &ns, &d).ok_or_else(|| Error::NotFound(format!("content digest {d}: not found")))?;
            let f = std::fs::File::open(ctx.engine.store.blob_path(&d).map_err(|e| Error::Invalid(e.to_string()))?)?;
            Ok((c, f))
        })
        .await?
        .map_err(status)?;
        if r.offset > c.size {
            return Err(Status::out_of_range(format!("offset {} is past the end ({})", r.offset, c.size)));
        }
        let end = if r.size == 0 { c.size } else { (r.offset.saturating_add(r.size)).min(c.size) };
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<ReadContentResponse, Status>>(4);
        let start = r.offset;
        // Each chunk is read on the pool, but sent from here: a client that
        // stops reading holds no thread (review 2 #1).
        tokio::spawn(async move {
            let mut f = file;
            if f.seek(std::io::SeekFrom::Start(start as u64)).is_err() {
                let _ = tx.send(Err(Status::internal("seek failed"))).await;
                return;
            }
            let mut at = start;
            while at < end {
                let n = ((end - at) as usize).min(CHUNK);
                let read = blocking(move || {
                    let mut buf = vec![0u8; n];
                    let r = f.read_exact(&mut buf).map(|()| buf);
                    (f, r)
                })
                .await;
                let buf = match read {
                    Ok((back, Ok(buf))) => {
                        f = back;
                        buf
                    }
                    Ok((_, Err(e))) => {
                        let _ = tx.send(Err(Status::data_loss(e.to_string()))).await;
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                if tx.send(Ok(ReadContentResponse { offset: at, data: buf })).await.is_err() {
                    return; // the client went away
                }
                at += n as i64;
            }
        });
        Ok(Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))))
    }

    async fn status(&self, req: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner().r#ref;
        let s = self.0.engine.ingests.status(&ns, &r).ok_or_else(|| Status::not_found(format!("ref {r}: not found")))?;
        Ok(Response::new(StatusResponse { status: Some(ingest_pb(&s)) }))
    }

    async fn list_statuses(&self, req: Request<ListStatusesRequest>) -> Result<Response<ListStatusesResponse>, Status> {
        let ns = required(&req)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        let statuses = blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(ctx.engine.ingests.list(&ns).iter().filter(|s| filter.matches(&S(s))).map(ingest_pb).collect())
        })
        .await??;
        Ok(Response::new(ListStatusesResponse { statuses }))
    }

    async fn abort(&self, req: Request<AbortRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner().r#ref;
        let ing = self.0.engine.ingests.clone();
        blocking(move || ing.abort(&ns, &r)).await?.map_err(status)?;
        Ok(Response::new(()))
    }

    async fn write(&self, req: Request<Streaming<WriteContentRequest>>) -> Result<Response<BoxStream<WriteContentResponse>>, Status> {
        let ns = required(&req)?;
        let lease = lease(&req);
        let mut stream = req.into_inner();
        let ctx = self.0.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<WriteContentResponse, Status>>(4);
        tokio::spawn(async move {
            if let Err(e) = session(&ctx, &ns, lease, &mut stream, &tx).await {
                let _ = tx.send(Err(e)).await;
            }
        });
        Ok(Response::new(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))))
    }
}

/// One `Write` stream, as containerd's content server runs it: the first
/// message names the ref (and may give the size and digest), then any
/// number of STAT and WRITE, then COMMIT.
/// One write step's outcome: the writer back (unless a commit used it up),
/// and the offset reached and, after a commit, the digest.
type Step = (Option<ingest::Writer>, Result<(i64, Option<String>), Error>);

async fn session(ctx: &Arc<Ctx>, ns: &str, lease: Option<String>, stream: &mut Streaming<WriteContentRequest>, tx: &tokio::sync::mpsc::Sender<Result<WriteContentResponse, Status>>) -> Result<(), Status> {
    let Some(first) = stream.next().await else { return Ok(()) };
    let mut req = first?;
    if req.r#ref.is_empty() {
        return Err(Status::invalid_argument("first message must have a reference"));
    }
    let r = req.r#ref.clone();
    // The shared policy: the blob is already here, so there is nothing to send.
    if !req.expected.is_empty() {
        digest_ok(&req.expected)?;
        let (c, ns2, exp, total, l) = (ctx.clone(), ns.to_owned(), req.expected.clone(), req.total, lease.clone());
        let done = blocking(move || -> Result<bool, Error> {
            if one(&c, &ns2, &exp).is_some() {
                c.meta.mutate(&ns2, |s| s.lease_add(l.as_deref(), "content", &exp))?;
                return Ok(true);
            }
            let _g = c.engine.gc.read();
            match c.engine.store.blob_size(&exp) {
                Some(size) if total == 0 || total == size as i64 => {
                    record(&c, &ns2, &exp, size as i64, None, l.as_deref())?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
        .await?
        .map_err(status)?;
        if done {
            return Err(Status::already_exists(format!("content {}: already exists", req.expected)));
        }
    }
    let (ing, ns2, r2, total, exp, l) = (ctx.engine.ingests.clone(), ns.to_owned(), r.clone(), req.total, req.expected.clone(), lease.clone());
    let meta = ctx.meta.clone();
    let mut w = blocking(move || -> Result<ingest::Writer, Error> {
        if let Some(l) = l.as_deref() {
            meta.mutate(&ns2, |s| s.lease_add(Some(l), "ingests", &r2))?;
        }
        ing.writer(&ns2, &r2, total, &exp)
    })
    .await?
    .map_err(status)?;
    loop {
        let action = WriteAction::try_from(req.action).map_err(|_| Status::invalid_argument(format!("unknown action {}", req.action)))?;
        if req.total > 0 {
            w.set_total(req.total).map_err(status)?;
        }
        let st = w.status().map_err(status)?;
        let mut msg = WriteContentResponse { action: req.action, offset: st.offset, total: st.total, started_at: Some(timestamp(st.started)), updated_at: Some(timestamp(st.updated)), digest: String::new() };
        match action {
            WriteAction::Stat => {
                msg.digest = w.digest().map_err(status)?;
            }
            WriteAction::Write | WriteAction::Commit => {
                if req.offset > 0 && req.offset != st.offset {
                    return Err(Status::out_of_range(format!("write @{} must occur at current offset {}", req.offset, st.offset)));
                }
                let data = std::mem::take(&mut req.data);
                let (truncate, commit) = (req.offset == 0 && st.offset > 0, action == WriteAction::Commit);
                let (c, ns2, l, exp, total, labels) = (ctx.clone(), ns.to_owned(), lease.clone(), req.expected.clone(), req.total, req.labels.clone());
                let (back, out) = blocking(move || -> Step {
                    let r = (|| {
                        if truncate {
                            w.truncate()?;
                        }
                        if !data.is_empty() {
                            w.write(&data)?;
                        }
                        Ok(w.status()?.offset)
                    })();
                    match r {
                        Ok(off) if commit => {
                            let labels: Labels = labels.into_iter().collect();
                            if let Err(e) = meta::validate_labels(&labels) {
                                return (Some(w), Err(e));
                            }
                            // Moved into place and recorded with the collector held off.
                            let _g = c.engine.gc.read();
                            let r#ref = w.r#ref.clone();
                            let res = w.commit(&c.engine.store, total, &exp).and_then(|(d, size)| {
                                // Already in this namespace: containerd's AlreadyExists
                                // (the blob is the same either way).
                                let existed = one(&c, &ns2, &d).is_some();
                                if existed {
                                    c.meta.mutate(&ns2, |s| s.lease_add(l.as_deref(), "content", &d))?;
                                } else {
                                    record(&c, &ns2, &d, size, Some(labels), l.as_deref())?;
                                }
                                if let Some(l) = l.as_deref() {
                                    let _ = c.meta.mutate(&ns2, |s| {
                                        if let Some(rec) = s.leases.get_mut(l) {
                                            rec.resources.remove(&("ingests".to_owned(), r#ref.clone()));
                                        }
                                        Ok(())
                                    });
                                }
                                if existed {
                                    return Err(Error::Exists(format!("content {d}: already exists")));
                                }
                                Ok((off, Some(d)))
                            });
                            (None, res)
                        }
                        Ok(off) => (Some(w), Ok((off, None))),
                        Err(e) => (Some(w), Err(e)),
                    }
                })
                .await?;
                let (off, committed) = out.map_err(status)?;
                msg.offset = off;
                if let Some(d) = committed {
                    msg.digest = d.clone();
                    let _ = tx.send(Ok(msg)).await;
                    ctx.engine.bus.publish(&Event::new(ns, "/content/create", &ev::ContentCreate { digest: d.clone(), size: off, media_type: String::new() }, vec![("digest", d)]));
                    return Ok(());
                }
                w = back.ok_or_else(|| Status::internal("writer lost"))?;
                msg.digest = w.digest().map_err(status)?;
            }
        }
        if tx.send(Ok(msg)).await.is_err() {
            return Ok(());
        }
        match stream.next().await {
            Some(next) => req = next?,
            None => return Ok(()),
        }
    }
}
