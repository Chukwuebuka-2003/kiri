//! The event bus containerd clients subscribe to (DESIGN.md 3.5).
//!
//! Events are typed containerd events (`containerd.events.TaskExit` and so
//! on) in a namespace. Docker's activity is published here as it happens,
//! in namespace `moby`, translated the way dockerd's own containerd sees it
//! (`docker run` is `/containers/create`, `/tasks/create`, `/tasks/start`,
//! then `/tasks/exit`, `/tasks/delete`, `/containers/delete`), so `ctr
//! events` shows Docker's containers next to containerd's own.
//!
//! Each subscriber has a bounded queue (256, as `docker events` listeners
//! have). A subscriber that falls that far behind is cut off: its stream ends
//! with `ResourceExhausted` and containerd clients subscribe again. Nothing
//! is ever buffered without bound, and a subscriber whose stream closes
//! leaves the bus at once (its handle's `Drop`).
//!
//! Docker's `/events` keeps its own JSON list in the engine for now; both
//! are fed from the same call sites (`Engine::emit_container`, `emit_image`).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use kiri_api_proto::containerd::events as ev;
use kiri_api_proto::containerd::types::Envelope;
use kiri_api_proto::containerd::services::images::v1 as image_ev;
use prost::{Message, Name};

use super::filter::{Fields, Filter};

/// Events queued for one subscriber before it is cut off.
pub const QUEUE: usize = 256;
/// Subscribers at once.
pub const MAX_SUBSCRIBERS: usize = 256;
/// Events waiting for the matcher. If it falls this far behind (a costly
/// filter), every subscriber is cut off and subscribes again.
const PENDING: usize = 1024;

/// Docker's namespace.
pub const MOBY: &str = "moby";

/// containerd's runtime name, which Docker's containers report.
const RUNTIME: &str = "io.containerd.runc.v2";

/// One event: where, what, and its payload ready to send.
#[derive(Debug, Clone)]
pub struct Event {
    pub namespace: String,
    pub topic: &'static str,
    type_url: String,
    payload: Vec<u8>,
    /// The payload's string fields, for `event.<field>` filters (containerd
    /// filters on string fields only; numbers are "unhandled").
    fields: Vec<(&'static str, String)>,
    time: SystemTime,
}

impl Event {
    pub fn new<M: Message + Name>(namespace: &str, topic: &'static str, msg: &M, fields: Vec<(&'static str, String)>) -> Event {
        Event { namespace: namespace.to_owned(), topic, type_url: M::full_name(), payload: msg.encode_to_vec(), fields, time: SystemTime::now() }
    }

    pub fn envelope(&self) -> Envelope {
        Envelope {
            timestamp: Some(timestamp(self.time)),
            namespace: self.namespace.clone(),
            topic: self.topic.to_owned(),
            event: Some(prost_types::Any { type_url: self.type_url.clone(), value: self.payload.clone() }),
        }
    }
}

/// containerd's envelope adaptor: `namespace`, `topic`, `event.<field>`.
impl Fields for Event {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "namespace" => self.namespace.clone(),
            "topic" => self.topic.to_owned(),
            "event" if path.len() == 2 => self.fields.iter().find(|(k, _)| *k == path[1])?.1.clone(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

pub fn timestamp(t: SystemTime) -> prost_types::Timestamp {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    prost_types::Timestamp { seconds: d.as_secs() as i64, nanos: d.subsec_nanos() as i32 }
}

struct Sub {
    id: u64,
    filter: Filter,
    tx: tokio::sync::mpsc::Sender<Envelope>,
    cut: Arc<AtomicBool>,
}

/// The bus. Publishing never blocks: it is called from engine threads.
/// Filters are matched on the bus's own thread, never by the publisher, the
/// gRPC threads or under the subscriber list's lock: a costly filter delays
/// only events, not the engine.
#[derive(Default)]
pub struct Bus {
    subs: Mutex<Vec<Arc<Sub>>>,
    /// Exact length of `subs`, updated under `subs` lock so hot Docker event
    /// paths skip locking and protobuf encoding when nobody is subscribed.
    sub_count: AtomicUsize,
    next: AtomicU64,
    matcher: std::sync::OnceLock<std::sync::mpsc::SyncSender<Msg>>,
}

enum Msg {
    Event(Arc<Event>),
    #[cfg(test)]
    Flush(std::sync::mpsc::SyncSender<()>),
}

/// The matcher: one thread per bus, which ends when the bus goes.
// `Msg` has one variant outside tests.
#[allow(clippy::infallible_destructuring_match)]
fn matcher(bus: std::sync::Weak<Bus>, rx: std::sync::mpsc::Receiver<Msg>) {
    while let Ok(m) = rx.recv() {
        let e = match m {
            Msg::Event(e) => e,
            #[cfg(test)]
            Msg::Flush(done) => {
                let _ = done.send(());
                continue;
            }
        };
        let Some(bus) = bus.upgrade() else { break };
        let subs: Vec<Arc<Sub>> = bus.subs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut gone = Vec::new();
        let mut envelope = None;
        for s in &subs {
            if !s.filter.matches(&*e) {
                if s.tx.is_closed() {
                    gone.push(s.id);
                }
                continue;
            }
            match s.tx.try_send(envelope.get_or_insert_with(|| e.envelope()).clone()) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    // Too far behind: dropping the sender ends its stream.
                    s.cut.store(true, Ordering::SeqCst);
                    gone.push(s.id);
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => gone.push(s.id),
            }
        }
        drop(subs);
        if !gone.is_empty() {
            let mut subs = bus.subs.lock().unwrap_or_else(|e| e.into_inner());
            subs.retain(|s| !gone.contains(&s.id));
            bus.sub_count.store(subs.len(), Ordering::Release);
        }
    }
}

impl std::fmt::Debug for Bus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bus({} subscribers)", self.subscribers())
    }
}

/// A subscriber's end. Dropping it (the client went away) leaves the bus.
#[derive(Debug)]
pub struct Subscription {
    pub rx: tokio::sync::mpsc::Receiver<Envelope>,
    /// Set when the subscriber was cut off for falling behind.
    pub cut: Arc<AtomicBool>,
    id: u64,
    bus: Arc<Bus>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut subs = self.bus.subs.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|s| s.id != self.id);
        self.bus.sub_count.store(subs.len(), Ordering::Release);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct TooMany;

impl Bus {
    pub fn subscribe(self: &Arc<Self>, filter: Filter) -> Result<Subscription, TooMany> {
        let (tx, rx) = tokio::sync::mpsc::channel(QUEUE);
        let cut = Arc::new(AtomicBool::new(false));
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
        if subs.len() >= MAX_SUBSCRIBERS {
            return Err(TooMany);
        }
        subs.push(Arc::new(Sub { id, filter, tx, cut: cut.clone() }));
        self.sub_count.store(subs.len(), Ordering::Release);
        drop(subs);
        self.matcher.get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel(PENDING);
            let bus = Arc::downgrade(self);
            let _ = std::thread::Builder::new().name("kiri-events".into()).spawn(move || matcher(bus, rx));
            tx
        });
        Ok(Subscription { rx, cut, id, bus: self.clone() })
    }

    pub fn subscribers(&self) -> usize {
        self.subs.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn publish(&self, e: &Event) {
        if self.sub_count.load(Ordering::Acquire) == 0 {
            return;
        }
        if self.subs.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            return;
        }
        let Some(q) = self.matcher.get() else { return };
        if let Err(std::sync::mpsc::TrySendError::Full(_)) = q.try_send(Msg::Event(Arc::new(e.clone()))) {
            // The matcher is that far behind: everyone subscribes again
            // rather than events being lost without a word.
            let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
            for s in subs.drain(..) {
                s.cut.store(true, Ordering::SeqCst);
            }
            self.sub_count.store(0, Ordering::Release);
        }
    }

    /// Waits until the matcher has handled everything published so far.
    #[cfg(test)]
    fn flush(&self) {
        if let Some(q) = self.matcher.get() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            if q.send(Msg::Flush(tx)).is_ok() {
                let _ = rx.recv();
            }
        }
    }

    /// A Docker container event, as containerd would publish it in `moby`.
    pub fn docker_container(&self, action: &str, id: &str, image: &str, attrs: &serde_json::Map<String, serde_json::Value>, pid: u32) {
        if self.sub_count.load(Ordering::Acquire) == 0 {
            return;
        }
        for e in from_docker_container(action, id, image, attrs, pid) {
            self.publish(&e);
        }
    }

    /// A Docker image event, as containerd would publish it in `moby`.
    pub fn docker_image(&self, action: &str, name: &str) {
        if self.sub_count.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(e) = from_docker_image(action, name) {
            self.publish(&e);
        }
    }
}

fn attr(attrs: &serde_json::Map<String, serde_json::Value>, k: &str) -> String {
    attrs.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_owned()
}

/// What containerd's `moby` namespace sees for one Docker container event.
pub fn from_docker_container(action: &str, id: &str, image: &str, attrs: &serde_json::Map<String, serde_json::Value>, pid: u32) -> Vec<Event> {
    let cid = || vec![("container_id", id.to_owned())];
    let now = || Some(timestamp(SystemTime::now()));
    let code = || attr(attrs, "exitCode").parse::<i32>().map_or(0, |c| c as u32);
    let exec = attr(attrs, "execID");
    // `exec_create: sh -c …`, `health_status: healthy`: the action is the word before ':'.
    match action.split(':').next().unwrap_or_default() {
        "create" => vec![Event::new(
            MOBY,
            "/containers/create",
            &ev::ContainerCreate { id: id.to_owned(), image: image.to_owned(), runtime: Some(ev::container_create::Runtime { name: RUNTIME.to_owned(), options: None }) },
            vec![("id", id.to_owned()), ("image", image.to_owned())],
        )],
        "start" => vec![
            Event::new(MOBY, "/tasks/create", &ev::TaskCreate { container_id: id.to_owned(), pid, ..Default::default() }, cid()),
            Event::new(MOBY, "/tasks/start", &ev::TaskStart { container_id: id.to_owned(), pid }, cid()),
        ],
        "die" => {
            let at = now();
            vec![
                Event::new(MOBY, "/tasks/exit", &ev::TaskExit { container_id: id.to_owned(), id: id.to_owned(), pid, exit_status: code(), exited_at: at }, vec![("container_id", id.to_owned()), ("id", id.to_owned())]),
                Event::new(MOBY, "/tasks/delete", &ev::TaskDelete { container_id: id.to_owned(), id: id.to_owned(), pid, exit_status: code(), exited_at: at }, vec![("container_id", id.to_owned()), ("id", id.to_owned())]),
            ]
        }
        "destroy" => vec![Event::new(MOBY, "/containers/delete", &ev::ContainerDelete { id: id.to_owned() }, vec![("id", id.to_owned())])],
        "pause" => vec![Event::new(MOBY, "/tasks/paused", &ev::TaskPaused { container_id: id.to_owned() }, cid())],
        "unpause" => vec![Event::new(MOBY, "/tasks/resumed", &ev::TaskResumed { container_id: id.to_owned() }, cid())],
        "rename" | "update" => vec![Event::new(
            MOBY,
            "/containers/update",
            &ev::ContainerUpdate { id: id.to_owned(), image: image.to_owned(), ..Default::default() },
            vec![("id", id.to_owned()), ("image", image.to_owned())],
        )],
        "oom" => vec![Event::new(MOBY, "/tasks/oom", &ev::TaskOom { container_id: id.to_owned() }, cid())],
        "exec_create" if !exec.is_empty() => vec![Event::new(
            MOBY,
            "/tasks/exec-added",
            &ev::TaskExecAdded { container_id: id.to_owned(), exec_id: exec.clone() },
            vec![("container_id", id.to_owned()), ("exec_id", exec)],
        )],
        "exec_start" if !exec.is_empty() => vec![Event::new(
            MOBY,
            "/tasks/exec-started",
            &ev::TaskExecStarted { container_id: id.to_owned(), exec_id: exec.clone(), pid },
            vec![("container_id", id.to_owned()), ("exec_id", exec)],
        )],
        "exec_die" if !exec.is_empty() => vec![Event::new(
            MOBY,
            "/tasks/exit",
            &ev::TaskExit { container_id: id.to_owned(), id: exec.clone(), pid, exit_status: code(), exited_at: now() },
            vec![("container_id", id.to_owned()), ("id", exec)],
        )],
        // kill, stop, attach, commit, health_status…: no containerd event.
        _ => Vec::new(),
    }
}

/// What containerd's `moby` namespace sees for one Docker image event.
pub fn from_docker_image(action: &str, name: &str) -> Option<Event> {
    if name.is_empty() {
        return None;
    }
    // Named as `ctr -n moby images ls` lists it.
    let name = &super::containerd::moby::full_name(name);
    let f = || vec![("name", name.to_owned())];
    Some(match action {
        "pull" | "tag" | "load" | "import" => Event::new(MOBY, "/images/create", &image_ev::ImageCreate { name: name.to_owned(), labels: Default::default() }, f()),
        "untag" | "delete" => Event::new(MOBY, "/images/delete", &image_ev::ImageDelete { name: name.to_owned() }, f()),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> serde_json::Map<String, serde_json::Value> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), serde_json::Value::from(*v))).collect()
    }

    fn topics(es: &[Event]) -> Vec<&'static str> {
        es.iter().map(|e| e.topic).collect()
    }

    #[test]
    fn a_docker_run_reads_as_containerd_would_send_it() {
        let a = attrs(&[("exitCode", "3")]);
        let mut all = Vec::new();
        for action in ["create", "attach", "start", "die", "destroy"] {
            all.extend(from_docker_container(action, "c1", "alpine", &a, 42));
        }
        assert_eq!(topics(&all), ["/containers/create", "/tasks/create", "/tasks/start", "/tasks/exit", "/tasks/delete", "/containers/delete"]);
        assert!(all.iter().all(|e| e.namespace == MOBY));
        let exit = ev::TaskExit::decode(&all[3].payload[..]).unwrap();
        assert_eq!((exit.container_id.as_str(), exit.id.as_str(), exit.exit_status, exit.pid), ("c1", "c1", 3, 42));
        assert_eq!(all[3].envelope().event.unwrap().type_url, "containerd.events.TaskExit");
        let create = ev::ContainerCreate::decode(&all[0].payload[..]).unwrap();
        assert_eq!(create.runtime.unwrap().name, RUNTIME);
    }

    #[test]
    fn execs_carry_their_exec_id() {
        let a = attrs(&[("execID", "e1"), ("exitCode", "0")]);
        let es: Vec<Event> = ["exec_create: sh -c true", "exec_start: sh -c true", "exec_die"].iter().flat_map(|x| from_docker_container(x, "c1", "alpine", &a, 7)).collect();
        assert_eq!(topics(&es), ["/tasks/exec-added", "/tasks/exec-started", "/tasks/exit"]);
        assert_eq!(ev::TaskExit::decode(&es[2].payload[..]).unwrap().id, "e1");
        assert_eq!(es[2].envelope().event.unwrap().type_url, "containerd.events.TaskExit");
    }

    #[test]
    fn image_events_use_the_images_package() {
        let e = from_docker_image("pull", "alpine:latest").unwrap();
        assert_eq!(e.topic, "/images/create");
        assert_eq!(e.envelope().event.unwrap().type_url, "containerd.services.images.v1.ImageCreate");
        assert_eq!(from_docker_image("delete", "alpine:latest").unwrap().topic, "/images/delete");
        assert!(from_docker_image("pull", "").is_none());
        assert!(from_docker_image("save", "x").is_none());
    }

    #[test]
    fn filters_see_envelope_and_event_fields() {
        let e = &from_docker_container("start", "c1", "alpine", &attrs(&[]), 1)[1];
        let f = |s: &str| Filter::parse_all(&[s]).unwrap().matches(e);
        assert!(f(r#"topic=="/tasks/start""#));
        assert!(f("namespace==moby"));
        assert!(f("event.container_id==c1"));
        assert!(!f("event.container_id==c2"));
        assert!(!f("event.pid"), "numbers are not filterable, as in containerd");
        assert!(!f("timestamp"));
    }

    #[test]
    fn subscribers_get_matching_events_in_order() {
        let bus = Arc::new(Bus::default());
        let mut all = bus.subscribe(Filter::default()).unwrap();
        let mut exits = bus.subscribe(Filter::parse_all(&[r#"topic=="/tasks/exit""#]).unwrap()).unwrap();
        bus.docker_container("create", "c1", "alpine", &attrs(&[]), 0);
        bus.docker_container("die", "c1", "alpine", &attrs(&[("exitCode", "0")]), 0);
        bus.flush();
        let got: Vec<String> = std::iter::from_fn(|| all.rx.try_recv().ok()).map(|e| e.topic).collect();
        assert_eq!(got, ["/containers/create", "/tasks/exit", "/tasks/delete"]);
        assert_eq!(exits.rx.try_recv().unwrap().topic, "/tasks/exit");
        assert!(exits.rx.try_recv().is_err());
    }

    #[test]
    fn a_slow_subscriber_is_cut_off_not_buffered() {
        let bus = Arc::new(Bus::default());
        let mut slow = bus.subscribe(Filter::default()).unwrap();
        for _ in 0..QUEUE + 10 {
            bus.docker_image("pull", "a");
        }
        bus.flush();
        assert!(slow.cut.load(Ordering::SeqCst));
        assert_eq!(bus.subscribers(), 0, "it has left the bus");
        let mut n = 0;
        while slow.rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, QUEUE, "what was queued is still delivered, then the stream ends");
    }

    #[test]
    fn a_costly_filter_holds_up_no_publisher() {
        let bus = Arc::new(Bus::default());
        // Every event a full scan of a long regex: slow, but on the matcher.
        let slow = format!("topic~=(?:.{{9}}){{9}}x|{}", "a".repeat(200));
        let _s = bus.subscribe(Filter::parse_all(&[slow.as_str()]).unwrap()).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..PENDING * 4 {
            bus.docker_image("pull", "a");
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "publishing took {:?}", t.elapsed());
        bus.flush();
    }

    #[test]
    fn subscribers_leave_when_dropped_and_are_capped() {
        let bus = Arc::new(Bus::default());
        let subs: Vec<Subscription> = (0..MAX_SUBSCRIBERS).map(|_| bus.subscribe(Filter::default()).unwrap()).collect();
        assert_eq!(bus.subscribe(Filter::default()).unwrap_err(), TooMany);
        drop(subs);
        assert_eq!(bus.subscribers(), 0);
        assert!(bus.subscribe(Filter::default()).is_ok());
    }
}
