//! containerd.services.tasks.v1.Tasks (DESIGN.md 2.6, 3.4, 5): a
//! container's init process, run by the engine as one of its own
//! containers (`Spec::owner`), on the container's snapshot, and the
//! processes clients exec in it.
//!
//! Create lowers the record's OCI spec (`spec::lower`), makes the engine
//! container with the snapshot's id (so its writable layer in the guest is
//! the snapshot's) and starts it held: the process exists, stopped just
//! before exec, until Start sends `Go`. The agent answers only once the
//! child is ready to exec, so a missing program fails Create, as with
//! runc. Exec lowers an OCI `process` with the same rules
//! (`spec::process`); its Start runs it, failing the same way.
//!
//! IO is the client's FIFOs, a terminal, a `file://` log or nothing, wired
//! by `taskio.rs` in the client's own filesystem. A process's exit is
//! reported (Wait, `/tasks/exit`) once its output is written.
//!
//! In `moby`, Docker's running containers are its tasks: they can be
//! listed, looked at and signalled, nothing else.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

use kiri_api_proto::containerd::events as ev;
use kiri_api_proto::containerd::services::tasks::v1::{
    tasks_server, CheckpointTaskRequest, CheckpointTaskResponse, CloseIoRequest, CreateTaskRequest, CreateTaskResponse, DeleteProcessRequest, DeleteResponse, DeleteTaskRequest,
    ExecProcessRequest, GetRequest, GetResponse, KillRequest, ListPidsRequest, ListPidsResponse, ListTasksRequest, ListTasksResponse, MetricsRequest,
    MetricsResponse, PauseTaskRequest, ResizePtyRequest, ResumeTaskRequest, StartRequest, StartResponse, UpdateTaskRequest, WaitRequest, WaitResponse,
};
use kiri_api_proto::containerd::types::Metric;
use kiri_api_proto::containerd::v1::types::{Process, ProcessInfo, Status as PStatus};
use tonic::{Request, Response, Status};

use super::taskio::{self, Opener, ProcIo};
use super::{blocking, required, status, Ctx};
use crate::daemon::engine::{self, Owner, OwnedHooks};
use crate::daemon::events::{Bus, Event, MOBY};
use crate::daemon::filter::{Fields, Filter};
use crate::daemon::meta::{self, timestamp, Nanos, SnapKind};
use crate::daemon::peer::Peer;

/// Execs per task, and in all (DESIGN.md 9.5).
const MAX_EXECS_PER_TASK: usize = 128;
const MAX_EXECS: usize = 1024;

#[derive(Debug)]
pub struct Service(pub Arc<Ctx>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Created,
    Running,
    Paused,
    Stopped,
}

/// A task's init, or an exec.
struct Proc {
    /// The engine's id: the task's container's (init), or the exec's
    /// (empty until it is created).
    engine_id: String,
    pid: u32,
    state: State,
    exit: Option<(u32, Nanos)>,
    io: (String, String, String),
    terminal: bool,
    pio: Option<Arc<ProcIo>>,
}

impl Proc {
    fn cancel_io(&self) {
        if let Some(p) = &self.pio {
            p.cancel();
        }
    }
}

struct Task {
    /// The engine container's id: the snapshot's Kiri id.
    engine_id: String,
    init: Proc,
    /// By the client's exec id.
    execs: HashMap<String, Proc>,
    /// The init's state when it was paused, to go back to.
    before_pause: State,
}

#[derive(Default)]
struct Registry {
    /// (namespace, container id) → task.
    tasks: Mutex<HashMap<(String, String), Task>>,
    changed: Condvar,
}

fn registry() -> &'static Registry {
    static R: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    R.get_or_init(Registry::default)
}

fn lock() -> std::sync::MutexGuard<'static, HashMap<(String, String), Task>> {
    registry().tasks.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a container has a task (any state).
pub fn exists(ns: &str, id: &str) -> bool {
    lock().contains_key(&(ns.to_owned(), id.to_owned()))
}

/// Whether a task (not yet deleted) runs on the snapshot with this Kiri id.
pub fn live_on(snapshot_id: &str) -> bool {
    lock().values().any(|t| t.engine_id == snapshot_id)
}

/// (tasks, execs) alive now, for the leak checks.
pub fn counts() -> (usize, usize) {
    let t = lock();
    (t.len(), t.values().map(|t| t.execs.len()).sum())
}

/// The IO and engine settings a caller in the daemon (the CRI) gives a
/// task in place of a client's stdio strings.
pub struct Own<'a> {
    /// Makes the process's IO, given its engine id.
    #[allow(clippy::type_complexity)]
    pub io: Box<dyn FnOnce(&str) -> Result<Option<Arc<ProcIo>>, Status> + 'a>,
    /// The process keeps a stdin open (written with `Engine::input`).
    pub stdin: bool,
    /// Last changes to the lowered spec (the pod's namespaces, the user).
    pub adjust: Box<dyn FnOnce(&mut engine::Spec) + 'a>,
    /// The user the exec runs as, as the container's (`name` or `uid:gid`),
    /// in place of the process spec's numbers.
    pub user: Option<String>,
    /// Control link that owns this task (`LinkId::AGENT` outside node mode, or
    /// the pod's keeper link in node mode; Piece 3b-2c).
    pub link_id: crate::daemon::vmlink::LinkId,
}

/// A process's state, as the CRI reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub pid: u32,
    pub created: bool,
    pub running: bool,
    /// (exit code, when).
    pub exit: Option<(u32, Nanos)>,
}

/// Told of each task init's exit (namespace, container id, code, OOM),
/// as the engine reports it (its output may still be draining).
type ExitListener = Box<dyn Fn(&str, &str, u32, bool) + Send + Sync>;

static ON_EXIT: std::sync::OnceLock<ExitListener> = std::sync::OnceLock::new();

/// Sets the exit listener (once: the CRI's).
pub fn on_exit(f: ExitListener) {
    let _ = ON_EXIT.set(f);
}

/// A task's init, or one of its execs.
pub fn info(ns: &str, cid: &str, xid: &str) -> Option<Info> {
    let t = lock();
    let task = t.get(&(ns.to_owned(), cid.to_owned()))?;
    let p = if xid.is_empty() { &task.init } else { task.execs.get(xid)? };
    Some(Info { pid: p.pid, created: p.state == State::Created, running: matches!(p.state, State::Running | State::Paused) && p.exit.is_none(), exit: p.exit })
}

/// The engine id of a task's container, or of one of its execs.
pub fn engine_id(ns: &str, cid: &str, xid: &str) -> Option<String> {
    let t = lock();
    let task = t.get(&(ns.to_owned(), cid.to_owned()))?;
    if xid.is_empty() { Some(task.engine_id.clone()) } else { task.execs.get(xid).map(|p| p.engine_id.clone()) }
}

/// Waits for a process's exit until `deadline`: None if it has not.
#[allow(clippy::result_large_err)]
/// Wakes any waiters blocked in [`wait_until`] / [`wait_until_cancel`] (e.g.
/// when a gRPC caller cancels an in-flight `ExecSync`).
pub fn notify_changed() {
    registry().changed.notify_all();
}

pub fn wait_until(ns: &str, cid: &str, xid: &str, deadline: std::time::Instant) -> Result<Option<(u32, Nanos)>, Status> {
    wait_until_cancel(ns, cid, xid, deadline, None)
}

pub fn wait_until_cancel(
    ns: &str,
    cid: &str,
    xid: &str,
    deadline: std::time::Instant,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Option<(u32, Nanos)>, Status> {
    let mut t = lock();
    loop {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
            return Err(Status::cancelled("wait cancelled"));
        }
        let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
        let p = if xid.is_empty() { Some(&task.init) } else { task.execs.get(xid) };
        match p {
            None => return Err(Status::not_found(format!("process {xid} not found"))),
            Some(Proc { exit: Some(e), .. }) => return Ok(Some(*e)),
            Some(_) => {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Ok(None);
                }
                let slice = if cancel.is_some() { left.min(std::time::Duration::from_millis(50)) } else { left };
                t = registry().changed.wait_timeout(t, slice).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
    }
}

/// Creates a task for a container record, with IO from the daemon.
#[allow(clippy::result_large_err)]
pub fn create_own(ctx: &Ctx, ns: &str, cid: &str, terminal: bool, own: Own<'_>, peer: Option<Peer>) -> Result<u32, Status> {
    let r = CreateTaskRequest { container_id: cid.to_owned(), terminal, ..Default::default() };
    create_inner(ctx, ns, r, peer, Some(own)).map(|r| r.pid)
}

/// Adds an exec (`process`: an OCI process) with IO from the daemon.
#[allow(clippy::result_large_err)]
pub fn exec_own(ctx: &Ctx, ns: &str, cid: &str, xid: &str, process: &serde_json::Value, terminal: bool, own: Own<'_>) -> Result<(), Status> {
    let spec = Some(prost_types::Any { type_url: "types.containerd.io/opencontainers/runtime-spec/1/Process".into(), value: serde_json::to_vec(process).unwrap_or_default() });
    let r = ExecProcessRequest { container_id: cid.to_owned(), exec_id: xid.to_owned(), terminal, spec, ..Default::default() };
    exec_inner(ctx, ns, r, None, Some(own))
}

/// Starts a created task.
#[allow(clippy::result_large_err)]
pub fn start_task(ctx: &Ctx, ns: &str, cid: &str) -> Result<u32, Status> {
    start(ctx, ns, cid)
}

#[allow(clippy::result_large_err)]
pub fn start_process(ctx: &Ctx, ns: &str, cid: &str, xid: &str) -> Result<u32, Status> {
    start_exec(ctx, ns, cid, xid)
}

#[allow(clippy::result_large_err)]
pub fn signal(ctx: &Ctx, ns: &str, cid: &str, xid: &str, signal: u32) -> Result<(), Status> {
    kill(ctx, ns, cid, xid, signal)
}

/// Rebuilds a task-table entry for an adopted CRI container on a restarted
/// node-mode daemon with an empty exec table (design.md K13, Piece 3r-2).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn adopt_own(ns: &str, cid: &str, engine_id: &str, pid: u32, running: bool, paused: bool, terminal: bool) {
    let state = if paused {
        State::Paused
    } else if running {
        State::Running
    } else {
        State::Created
    };
    let task = Task {
        engine_id: engine_id.to_owned(),
        init: Proc {
            engine_id: engine_id.to_owned(),
            pid,
            state,
            exit: None,
            io: (String::new(), String::new(), String::new()),
            terminal,
            pio: None,
        },
        execs: HashMap::new(),
        before_pause: State::Running,
    };
    lock().insert((ns.to_owned(), cid.to_owned()), task);
    registry().changed.notify_all();
}

/// Marks a task init stopped (e.g. after dead-keeper cleanup, Piece 3c-2c)
/// and wakes any `Wait` callers.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn mark_dead(ns: &str, cid: &str, exit_code: u32) {
    let mut t = lock();
    if let Some(task) = t.get_mut(&(ns.to_owned(), cid.to_owned())) {
        task.init.state = State::Stopped;
        if task.init.exit.is_none() {
            task.init.exit = Some((exit_code, meta::now()));
        }
        task.init.cancel_io();
        for (_, x) in task.execs.iter() {
            x.cancel_io();
        }
        task.execs.clear();
    }
    registry().changed.notify_all();
}

/// Deletes a stopped task (or never started one).
#[allow(clippy::result_large_err)]
pub fn remove(ctx: &Ctx, ns: &str, cid: &str) -> Result<(), Status> {
    delete(ctx, ns, cid).map(|_| ())
}

/// Ends a task init's IO now, whatever is left (its exit then follows).
pub fn cut_io(ns: &str, cid: &str) {
    if let Some(p) = lock().get(&(ns.to_owned(), cid.to_owned())).and_then(|t| t.init.pio.clone()) {
        p.cancel();
    }
}

/// Drops an exec whatever its state (ExecSync past its timeout, with a
/// child still holding its output).
pub fn drop_process(ctx: &Ctx, ns: &str, cid: &str, xid: &str) {
    let p = lock().get_mut(&(ns.to_owned(), cid.to_owned())).and_then(|t| t.execs.remove(xid));
    if let Some(p) = p {
        p.cancel_io();
        if !p.engine_id.is_empty() {
            ctx.engine.forget_exec(&p.engine_id);
        }
        registry().changed.notify_all();
    }
}

#[allow(clippy::result_large_err)]
pub fn remove_process(ctx: &Ctx, ns: &str, cid: &str, xid: &str) -> Result<(), Status> {
    delete_process(ctx, ns, cid, xid).map(|_| ())
}

fn not_found(cid: &str) -> Status {
    Status::not_found(format!("no running task found: task {cid} not found"))
}

/// How the engine tells this service about its tasks' processes.
pub struct Hooks(pub Arc<Bus>);

impl OwnedHooks for Hooks {
    fn output(&self, id: &str, stream: kiri_proto::Stream, data: &[u8]) {
        taskio::route(id, stream, data);
    }

    fn exited(&self, engine_id: &str, owner: &Owner, code: i32, oom: bool) {
        let key = (owner.namespace.clone(), owner.id.clone());
        let pio = {
            let t = lock();
            let Some(task) = t.get(&key).filter(|t| t.engine_id == engine_id) else { return };
            task.init.pio.clone()
        };
        // Told now, not once the output drains: a child that keeps the
        // output open does not keep the container running (containerd's
        // CRI reports the exit as it happens).
        if let Some(f) = ON_EXIT.get() {
            f(&key.0, &key.1, code as u32, oom);
        }
        let bus = self.0.clone();
        let engine_id = engine_id.to_owned();
        let done = move || {
            let now = meta::now();
            let pid = {
                let mut t = lock();
                let Some(task) = t.get_mut(&key).filter(|t| t.engine_id == engine_id) else { return };
                task.init.state = State::Stopped;
                task.init.exit = Some((code as u32, now));
                task.init.pid
            };
            registry().changed.notify_all();
            let (ns, id) = (key.0.as_str(), key.1.clone());
            if oom {
                bus.publish(&Event::new(ns, "/tasks/oom", &ev::TaskOom { container_id: id.clone() }, vec![("container_id", id.clone())]));
            }
            bus.publish(&Event::new(
                ns,
                "/tasks/exit",
                &ev::TaskExit { container_id: id.clone(), id: id.clone(), pid, exit_status: code as u32, exited_at: Some(timestamp(now)) },
                vec![("container_id", id.clone()), ("id", id)],
            ));
        };
        match pio {
            Some(p) => p.finish(Box::new(done)),
            None => done(),
        }
    }

    fn exec_exited(&self, exec_engine_id: &str, owner: &Owner, code: i32) {
        let key = (owner.namespace.clone(), owner.id.clone());
        let found = {
            let t = lock();
            t.get(&key).and_then(|task| task.execs.iter().find(|(_, p)| p.engine_id == exec_engine_id).map(|(x, p)| (x.clone(), p.pio.clone())))
        };
        let Some((exec_id, pio)) = found else { return };
        let bus = self.0.clone();
        let done = move || {
            let now = meta::now();
            let pid = {
                let mut t = lock();
                let Some(p) = t.get_mut(&key).and_then(|task| task.execs.get_mut(&exec_id)) else { return };
                p.state = State::Stopped;
                p.exit = Some((code as u32, now));
                p.pid
            };
            registry().changed.notify_all();
            let (ns, cid) = (key.0.as_str(), key.1.clone());
            bus.publish(&Event::new(
                ns,
                "/tasks/exit",
                &ev::TaskExit { container_id: cid.clone(), id: exec_id.clone(), pid, exit_status: code as u32, exited_at: Some(timestamp(now)) },
                vec![("container_id", cid), ("id", exec_id)],
            ));
        };
        match pio {
            Some(p) => p.finish(Box::new(done)),
            None => done(),
        }
    }
}

pub(crate) fn engine_status(e: engine::Error) -> Status {
    match e {
        engine::Error::NotFound(m) => Status::not_found(m),
        engine::Error::Conflict(m) => Status::failed_precondition(m),
        engine::Error::BadRequest(m) => Status::invalid_argument(m),
        engine::Error::Unauthorized(m) | engine::Error::Forbidden(m) => Status::permission_denied(m),
        engine::Error::Io(e) => Status::internal(e.to_string()),
    }
}

/// A start the agent refused (the program is missing, the user unknown):
/// the reason, as runc gives it.
fn start_status(what: &str, e: engine::Error) -> Status {
    match e {
        engine::Error::Io(e) => Status::failed_precondition(format!("OCI runtime {what} failed: {e}")),
        e => engine_status(e),
    }
}

/// Where this client's stdio is opened. A request with no peer tag
/// (never one from the socket) names no files.
#[allow(clippy::result_large_err)]
fn opener(ctx: &Ctx, peer: Option<Peer>, wants_io: bool) -> Result<Option<Opener>, Status> {
    match peer {
        Some(peer) => Ok(Some(Opener { peer, engine: ctx.engine.clone() })),
        None if wants_io => Err(Status::permission_denied("stdio from an unknown client")),
        None => Ok(None),
    }
}

/// The fields of runc's `Options` that name host programs or paths.
#[derive(Clone, PartialEq, prost::Message)]
struct RuncOptions {
    #[prost(string, tag = "6")]
    binary_name: String,
    #[prost(string, tag = "7")]
    root: String,
    #[prost(string, tag = "10")]
    criu_image_path: String,
    #[prost(string, tag = "11")]
    criu_work_path: String,
}

/// runc options asking for another runtime binary or root are refused, as
/// runc refuses a binary it cannot find: Kiri never runs a host program.
fn check_runc_options(type_url: &str, value: &[u8]) -> Result<(), Status> {
    if !type_url.ends_with("containerd.runc.v1.Options") {
        return Ok(());
    }
    let o = <RuncOptions as prost::Message>::decode(value).map_err(|e| Status::invalid_argument(format!("runtime options: {e}")))?;
    if !o.binary_name.is_empty() && o.binary_name != "runc" {
        return Err(Status::invalid_argument(format!("runtime binary {:?}: Kiri runs tasks itself and does not run another runtime", o.binary_name)));
    }
    if !o.root.is_empty() || !o.criu_image_path.is_empty() || !o.criu_work_path.is_empty() {
        return Err(Status::invalid_argument("runtime options root and criu paths are not accepted: Kiri runs tasks itself"));
    }
    Ok(())
}

/// Sets up a process's stdio; None when it has none.
#[allow(clippy::result_large_err)]
fn proc_io(ctx: &Ctx, peer: Option<Peer>, id: &str, stdin: &str, stdout: &str, stderr: &str, terminal: bool) -> Result<Option<Arc<ProcIo>>, Status> {
    let wants = !(stdin.is_empty() && stdout.is_empty() && stderr.is_empty());
    let Some(op) = opener(ctx, peer, wants)? else { return Ok(None) };
    if !wants {
        return Ok(None);
    }
    let targets = taskio::check(&op.peer, stdin, stdout, stderr)?;
    Ok(Some(ProcIo::new(id, targets, terminal, op)?))
}

fn create(ctx: &Ctx, ns: &str, r: CreateTaskRequest, peer: Option<Peer>) -> Result<CreateTaskResponse, Status> {
    create_inner(ctx, ns, r, peer, None)
}

#[allow(clippy::result_large_err)]
fn create_inner(ctx: &Ctx, ns: &str, r: CreateTaskRequest, peer: Option<Peer>, own: Option<Own<'_>>) -> Result<CreateTaskResponse, Status> {
    let cid = r.container_id.clone();
    if r.checkpoint.is_some() {
        return Err(Status::unimplemented("checkpoint/restore is not supported"));
    }
    if !r.runtime_path.is_empty() || !r.task_api_address.is_empty() {
        return Err(Status::invalid_argument("Kiri runs tasks itself: a runtime path or shim address is not accepted"));
    }
    let rec = ctx.meta.read(ns, |s| s.containers.get(&cid).cloned()).ok_or_else(|| Status::not_found(format!("container \"{cid}\" in namespace \"{ns}\": not found")))?;
    super::containers::check_runtime(&rec.runtime).map_err(status)?;
    for o in [rec.runtime_options.as_ref().map(|a| (a.type_url.as_str(), a.value.as_slice())), r.options.as_ref().map(|a| (a.type_url.as_str(), a.value.as_slice()))].into_iter().flatten() {
        check_runc_options(o.0, o.1)?;
    }
    if exists(ns, &cid) {
        return Err(Status::already_exists(format!("task {cid}: already exists")));
    }
    let key = rec.snapshot_key.clone();
    if key.is_empty() {
        return Err(Status::failed_precondition("the container has no snapshot: create it with a snapshot (ctr: from an image)"));
    }
    let snap = ctx.meta.read(ns, |s| s.snapshots.get(&key).cloned()).ok_or_else(|| Status::not_found(format!("snapshot {key:?}: not found")))?;
    if snap.kind != SnapKind::Active || snap.extract {
        return Err(Status::failed_precondition(format!("snapshot {key:?} is not an active container snapshot")));
    }
    if live_on(&snap.id) {
        return Err(Status::failed_precondition(format!("snapshot {key:?} is in use by another task")));
    }
    // The rootfs must be what the snapshotter handed out, or nothing.
    if !r.rootfs.is_empty() {
        let ours = super::snapshots::mounts(ctx, ns, &key, peer.as_ref()).map_err(status)?;
        if r.rootfs != ours {
            return Err(Status::invalid_argument("rootfs must come from the Kiri snapshotter (the container's snapshot mounts), or be empty"));
        }
    }
    let oci = super::containers::spec_json(&rec).map_err(status)?;
    let owner = Owner { namespace: ns.to_owned(), id: cid.clone() };
    let lowered = crate::daemon::spec::lower(&oci, owner, &rec.image).map_err(|e| Status::invalid_argument(format!("spec refused: {e}")))?;
    if lowered.spec.cmd.is_empty() {
        return Err(Status::invalid_argument("spec refused: process.args must not be empty"));
    }
    if r.terminal != lowered.terminal {
        return Err(Status::invalid_argument("the task's terminal must match the spec's process.terminal"));
    }
    let id = snap.id.clone();
    let (pio, adjust, link_id) = match own {
        Some(o) => {
            let pio = (o.io)(&id)?;
            (pio, Some((o.adjust, o.stdin)), o.link_id)
        }
        None => (proc_io(ctx, peer.clone(), &id, &r.stdin, &r.stdout, &r.stderr, r.terminal)?, None, crate::daemon::vmlink::LinkId::AGENT),
    };
    let mut spec = lowered.spec;
    spec.tty = r.terminal;
    spec.open_stdin = !r.stdin.is_empty();
    // A bind's source is a path in the client's own filesystem; one from
    // inside the engine would be read as the host's (DESIGN.md 6). tmpfs
    // mounts name no path.
    if lowered.mounts.iter().any(|m| m["Type"] == "bind") && matches!(peer.as_ref().map(|p| &p.kind), Some(crate::daemon::peer::Kind::Engine { .. })) {
        return Err(Status::unimplemented("bind mounts from a client inside the engine are not supported yet"));
    }
    let m = crate::daemon::api::spec_mounts(&crate::daemon::spec::mounts_body(&lowered.mounts), &ctx.engine).map_err(engine_status)?;
    spec.mounts = m.guest;
    spec.mount_info = m.info;
    // After the mounts: an owner may add its own (CRI image volumes).
    if let Some((f, stdin)) = adjust {
        spec.open_stdin = stdin;
        f(&mut spec);
    }
    // The snapshot's layers, top first, in the guest.
    let layers = ctx.meta.read(ns, |s| if snap.parent.is_empty() { Ok(Vec::new()) } else { super::snapshots::layers_of(s, &snap.parent) }).map_err(status)?;
    // The guest checks what it unpacks against the diffID Kiri computed
    // from the blob; that must be the one this namespace recorded.
    let got = ctx.engine.ensure_layers_of(&layers).map_err(engine_status)?;
    for (digest, d) in layers.iter().zip(got) {
        if ctx.meta.diff_id_of(digest).is_some_and(|known| known != d) {
            return Err(Status::failed_precondition(format!("layer {digest}: wrong diff id calculated on extraction {d:?}")));
        }
        ctx.meta.note_diff_id(digest, &d);
    }
    ctx.meta
        .mutate(ns, |s| {
            if let Some(n) = s.snapshots.get_mut(&key) {
                n.used = true;
            }
            Ok(())
        })
        .map_err(status)?;
    let custom_cg = spec.host_opts["CgroupParent"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|p| format!("{p}/{id}"));
    if let Some(ref cg) = custom_cg {
        ctx.cgroups.register(&id, cg);
    }
    ctx.engine.create_owned_on_link(&id, spec, layers, link_id).map_err(|e| {
        if custom_cg.is_some() {
            ctx.cgroups.unregister(&id);
        }
        engine_status(e)
    })?;
    // Recorded before it starts, so its exit cannot come before its task;
    // its output has somewhere to go from its first byte.
    let init = Proc { engine_id: id.clone(), pid: 0, state: State::Created, exit: None, io: (r.stdin.clone(), r.stdout.clone(), r.stderr.clone()), terminal: r.terminal, pio: pio.clone() };
    lock().insert((ns.to_owned(), cid.clone()), Task { engine_id: id.clone(), init, execs: HashMap::new(), before_pause: State::Created });
    if let Some(p) = &pio {
        p.start();
    }
    let pid = match ctx.engine.start_owned(&id) {
        Ok(pid) => pid,
        Err(e) => {
            if let Some(t) = lock().remove(&(ns.to_owned(), cid.clone())) {
                t.init.cancel_io();
            }
            registry().changed.notify_all();
            let _ = ctx.engine.forget_owned(&id);
            ctx.cgroups.unregister(&id);
            return Err(start_status("create", e));
        }
    };
    if let Some(t) = lock().get_mut(&(ns.to_owned(), cid.clone())) {
        t.init.pid = pid;
    }
    ctx.engine.bus.publish(&Event::new(
        ns,
        "/tasks/create",
        &ev::TaskCreate {
            container_id: cid.clone(),
            bundle: String::new(),
            rootfs: r.rootfs,
            io: Some(ev::TaskIo { stdin: r.stdin, stdout: r.stdout, stderr: r.stderr, terminal: r.terminal }),
            checkpoint: String::new(),
            pid,
        },
        vec![("container_id", cid.clone())],
    ));
    Ok(CreateTaskResponse { container_id: cid, pid })
}

fn start(ctx: &Ctx, ns: &str, cid: &str) -> Result<u32, Status> {
    let (id, pid) = {
        let t = lock();
        let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
        if task.init.state != State::Created {
            return Err(Status::failed_precondition(format!("task {cid} has been started already")));
        }
        (task.engine_id.clone(), task.init.pid)
    };
    ctx.engine.go(&id).map_err(engine_status)?;
    if let Some(t) = lock().get_mut(&(ns.to_owned(), cid.to_owned())).filter(|t| t.init.state == State::Created) {
        t.init.state = State::Running;
    }
    ctx.engine.bus.publish(&Event::new(ns, "/tasks/start", &ev::TaskStart { container_id: cid.to_owned(), pid }, vec![("container_id", cid.to_owned())]));
    Ok(pid)
}

fn exec(ctx: &Ctx, ns: &str, r: ExecProcessRequest, peer: Option<Peer>) -> Result<(), Status> {
    exec_inner(ctx, ns, r, peer, None)
}

#[allow(clippy::result_large_err)]
fn exec_inner(ctx: &Ctx, ns: &str, r: ExecProcessRequest, peer: Option<Peer>, own: Option<Own<'_>>) -> Result<(), Status> {
    let (cid, xid) = (r.container_id.clone(), r.exec_id.clone());
    meta::validate_identifier(&xid).map_err(|e| Status::invalid_argument(format!("exec id: {e}")))?;
    let any = r.spec.as_ref().ok_or_else(|| Status::invalid_argument("exec: a process spec is required"))?;
    if !any.type_url.ends_with("opencontainers/runtime-spec/1/Process") {
        return Err(Status::invalid_argument(format!("exec: spec type {:?} is not an OCI process", any.type_url)));
    }
    let json: serde_json::Value = serde_json::from_slice(&any.value).map_err(|e| Status::invalid_argument(format!("exec: process spec: {e}")))?;
    let mut p = crate::daemon::spec::process(&json).map_err(|e| Status::invalid_argument(format!("exec refused: {e}")))?;
    if p.args.is_empty() {
        return Err(Status::invalid_argument("exec refused: process.args must not be empty"));
    }
    // As the runc shim: the request's terminal (the client's IO) is the
    // exec's, whatever the copied spec says.
    p.terminal = r.terminal;
    let engine_cid = {
        let t = lock();
        let task = t.get(&(ns.to_owned(), cid.clone())).ok_or_else(|| not_found(&cid))?;
        if task.execs.contains_key(&xid) {
            return Err(Status::already_exists(format!("id {xid}: already exists")));
        }
        if matches!(task.init.state, State::Stopped) || task.init.exit.is_some() {
            return Err(Status::failed_precondition(format!("task {cid} is not running")));
        }
        if task.execs.len() >= MAX_EXECS_PER_TASK || t.values().map(|t| t.execs.len()).sum::<usize>() >= MAX_EXECS {
            return Err(Status::resource_exhausted("too many exec processes"));
        }
        task.engine_id.clone()
    };
    let config = engine::ExecConfig {
        console_size: None,
        argv: p.args,
        env: p.env,
        cwd: p.cwd,
        user: own.as_ref().and_then(|o| o.user.clone()).unwrap_or_else(|| format!("{}:{}", p.uid, p.gid)),
        tty: r.terminal,
        stdin: own.as_ref().map_or(!r.stdin.is_empty(), |o| o.stdin),
        privileged: false,
        internal: true,
        caps: Some(if p.keep == 0 { 1u64 << 63 } else { p.keep }),
        report: true,
    };
    let eid = ctx.engine.exec_create(&format!("{}{engine_cid}", engine::OWNED_KEY), config).map_err(engine_status)?;
    let made = match own {
        Some(o) => (o.io)(&eid),
        None => proc_io(ctx, peer, &eid, &r.stdin, &r.stdout, &r.stderr, r.terminal),
    };
    let pio = match made {
        Ok(p) => p,
        Err(e) => {
            ctx.engine.forget_exec(&eid);
            return Err(e);
        }
    };
    let added = {
        let mut t = lock();
        match t.get_mut(&(ns.to_owned(), cid.clone())) {
            Some(task) if !task.execs.contains_key(&xid) => {
                let io = (r.stdin.clone(), r.stdout.clone(), r.stderr.clone());
                task.execs.insert(xid.clone(), Proc { engine_id: eid.clone(), pid: 0, state: State::Created, exit: None, io, terminal: r.terminal, pio });
                true
            }
            _ => false,
        }
    };
    if !added {
        ctx.engine.forget_exec(&eid);
        return Err(Status::already_exists(format!("id {xid}: already exists")));
    }
    ctx.engine.bus.publish(&Event::new(
        ns,
        "/tasks/exec-added",
        &ev::TaskExecAdded { container_id: cid.clone(), exec_id: xid.clone() },
        vec![("container_id", cid)],
    ));
    Ok(())
}

fn start_exec(ctx: &Ctx, ns: &str, cid: &str, xid: &str) -> Result<u32, Status> {
    let (eid, pio) = {
        let t = lock();
        let p = t.get(&(ns.to_owned(), cid.to_owned())).and_then(|t| t.execs.get(xid)).ok_or_else(|| Status::not_found(format!("process {xid} not found")))?;
        if p.state != State::Created {
            return Err(Status::failed_precondition(format!("process {xid} has been started already")));
        }
        (p.engine_id.clone(), p.pio.clone())
    };
    if let Some(p) = &pio {
        p.start_output();
    }
    if let Err(e) = ctx.engine.exec_start(&eid) {
        // It never ran: as runc's exec, the process is gone with an error.
        let now = meta::now();
        if let Some(p) = lock().get_mut(&(ns.to_owned(), cid.to_owned())).and_then(|t| t.execs.get_mut(xid)) {
            p.state = State::Stopped;
            p.exit = Some((255, now));
            p.cancel_io();
        }
        registry().changed.notify_all();
        return Err(start_status("exec", e));
    }
    if let Some(p) = &pio {
        p.start_input();
    }
    let pid = ctx.engine.with_exec(&eid, |e| e.pid).unwrap_or(0);
    if let Some(p) = lock().get_mut(&(ns.to_owned(), cid.to_owned())).and_then(|t| t.execs.get_mut(xid)) {
        p.pid = pid;
        if p.state == State::Created {
            p.state = State::Running;
        }
    }
    ctx.engine.bus.publish(&Event::new(
        ns,
        "/tasks/exec-started",
        &ev::TaskExecStarted { container_id: cid.to_owned(), exec_id: xid.to_owned(), pid },
        vec![("container_id", cid.to_owned())],
    ));
    Ok(pid)
}

fn wait(ns: &str, cid: &str, xid: &str) -> Result<WaitResponse, Status> {
    let mut t = lock();
    loop {
        let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
        let p = if xid.is_empty() { Some(&task.init) } else { task.execs.get(xid) };
        match p {
            None => return Err(Status::not_found(format!("process {xid} not found"))),
            Some(Proc { exit: Some((code, at)), .. }) => return Ok(WaitResponse { exit_status: *code, exited_at: Some(timestamp(*at)) }),
            Some(_) => t = registry().changed.wait(t).unwrap_or_else(|e| e.into_inner()),
        }
    }
}

fn kill(ctx: &Ctx, ns: &str, cid: &str, xid: &str, signal: u32) -> Result<(), Status> {
    if signal == 0 || signal > 64 {
        return Err(Status::invalid_argument(format!("invalid signal {signal}")));
    }
    if ns == MOBY {
        if !xid.is_empty() {
            return Err(Status::failed_precondition("the moby namespace's execs are Docker's"));
        }
        return ctx.engine.kill(cid, signal).map_err(engine_status);
    }
    let (id, exec) = {
        let t = lock();
        let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
        let p = if xid.is_empty() { &task.init } else { task.execs.get(xid).ok_or_else(|| Status::not_found(format!("process {xid} not found")))? };
        if p.exit.is_some() || p.state == State::Stopped {
            return Err(Status::not_found(format!("process already finished: {}", if xid.is_empty() { cid } else { xid })));
        }
        if !xid.is_empty() && p.state == State::Created {
            return Err(Status::failed_precondition(format!("process {xid} has not started")));
        }
        (p.engine_id.clone(), !xid.is_empty())
    };
    if exec {
        return ctx.engine.kill_exec(&id, signal).map_err(engine_status);
    }
    ctx.engine.kill(&format!("{}{id}", engine::OWNED_KEY), signal).map_err(engine_status)
}

/// Waits (a little) for a process the engine has seen end but whose exit
/// is still being written out.
fn settle(ctx: &Ctx, ns: &str, cid: &str) {
    let k = (ns.to_owned(), cid.to_owned());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    let mut t = lock();
    loop {
        let Some(task) = t.get(&k) else { return };
        if task.init.exit.is_some() || task.init.state == State::Created {
            return;
        }
        let key = format!("{}{}", engine::OWNED_KEY, task.engine_id);
        drop(t);
        let ended = ctx.engine.with(&key, |c| c.status != engine::Status::Running).unwrap_or(true);
        t = lock();
        if !ended {
            return;
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        t = registry().changed.wait_timeout(t, left.min(std::time::Duration::from_millis(100))).unwrap_or_else(|e| e.into_inner()).0;
    }
}

fn delete(ctx: &Ctx, ns: &str, cid: &str) -> Result<DeleteResponse, Status> {
    let k = (ns.to_owned(), cid.to_owned());
    settle(ctx, ns, cid);
    let (id, state) = {
        let t = lock();
        let task = t.get(&k).ok_or_else(|| not_found(cid))?;
        (task.engine_id.clone(), task.init.state)
    };
    match state {
        State::Running | State::Paused => return Err(Status::failed_precondition(format!("task {cid} must be stopped before deletion: running"))),
        // Never started: it goes as runc's created init does.
        State::Created => {
            let _ = ctx.engine.kill(&format!("{}{id}", engine::OWNED_KEY), libc::SIGKILL as u32);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut t = lock();
            while t.get(&k).is_some_and(|t| t.init.exit.is_none()) {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(Status::deadline_exceeded(format!("task {cid} did not stop")));
                }
                t = registry().changed.wait_timeout(t, left).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        State::Stopped => {}
    }
    ctx.engine.forget_owned(&id).map_err(engine_status)?;
    ctx.cgroups.unregister(&id);
    let task = lock().remove(&k).ok_or_else(|| Status::not_found(format!("task {cid} not found")))?;
    task.init.cancel_io();
    for p in task.execs.values() {
        p.cancel_io();
        if !p.engine_id.is_empty() {
            ctx.engine.forget_exec(&p.engine_id);
        }
    }
    registry().changed.notify_all();
    let (code, at) = task.init.exit.unwrap_or((255, meta::now()));
    ctx.engine.bus.publish(&Event::new(
        ns,
        "/tasks/delete",
        &ev::TaskDelete { container_id: cid.to_owned(), pid: task.init.pid, exit_status: code, exited_at: Some(timestamp(at)), id: cid.to_owned() },
        vec![("container_id", cid.to_owned()), ("id", cid.to_owned())],
    ));
    Ok(DeleteResponse { id: cid.to_owned(), pid: task.init.pid, exit_status: code, exited_at: Some(timestamp(at)) })
}

fn delete_process(ctx: &Ctx, ns: &str, cid: &str, xid: &str) -> Result<DeleteResponse, Status> {
    let k = (ns.to_owned(), cid.to_owned());
    let p = {
        let mut t = lock();
        let task = t.get_mut(&k).ok_or_else(|| not_found(cid))?;
        let p = task.execs.get(xid).ok_or_else(|| Status::not_found(format!("process {xid} not found")))?;
        if p.state == State::Running && p.exit.is_none() {
            return Err(Status::failed_precondition(format!("process {xid} must be stopped before deletion: running")));
        }
        task.execs.remove(xid).expect("present")
    };
    p.cancel_io();
    ctx.engine.forget_exec(&p.engine_id);
    registry().changed.notify_all();
    // One created and never started has nothing to report: 0, as runc's.
    let (code, at) = p.exit.unwrap_or((if p.state == State::Created { 0 } else { 255 }, meta::now()));
    Ok(DeleteResponse { id: xid.to_owned(), pid: p.pid, exit_status: code, exited_at: Some(timestamp(at)) })
}

fn to_pb(cid: &str, id: &str, p: &Proc) -> Process {
    let status = match p.state {
        State::Created => PStatus::Created,
        State::Running => PStatus::Running,
        State::Paused => PStatus::Paused,
        State::Stopped => PStatus::Stopped,
    };
    Process {
        container_id: cid.to_owned(),
        id: id.to_owned(),
        pid: p.pid,
        status: status as i32,
        stdin: p.io.0.clone(),
        stdout: p.io.1.clone(),
        stderr: p.io.2.clone(),
        terminal: p.terminal,
        exit_status: p.exit.map_or(0, |e| e.0),
        exited_at: p.exit.map(|e| timestamp(e.1)),
    }
}

fn process(ns: &str, cid: &str, xid: &str) -> Result<Process, Status> {
    let t = lock();
    let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
    if xid.is_empty() {
        return Ok(to_pb(cid, cid, &task.init));
    }
    let p = task.execs.get(xid).ok_or_else(|| Status::not_found(format!("process {xid} not found")))?;
    Ok(to_pb(cid, xid, p))
}

/// Docker's running containers as `moby` tasks.
fn moby(ctx: &Ctx) -> Vec<Process> {
    ctx.engine.each(|c| {
        (c.status == engine::Status::Running).then(|| Process {
            container_id: c.id.clone(),
            id: c.id.clone(),
            pid: c.pid,
            status: if c.paused { PStatus::Paused } else { PStatus::Running } as i32,
            terminal: c.spec.tty,
            ..Default::default()
        })
    })
}

fn all(ctx: &Ctx, ns: &str) -> Vec<Process> {
    if ns == MOBY {
        return moby(ctx);
    }
    let t = lock();
    t.iter().filter(|((n, _), _)| n == ns).map(|((_, c), task)| to_pb(c, c, &task.init)).collect()
}

/// A running (or paused) task's engine key, for the calls below.
#[allow(clippy::result_large_err)]
fn running_key(ns: &str, cid: &str) -> Result<String, Status> {
    let t = lock();
    let task = t.get(&(ns.to_owned(), cid.to_owned())).ok_or_else(|| not_found(cid))?;
    if task.init.exit.is_some() || task.init.state == State::Stopped {
        return Err(Status::failed_precondition(format!("task {cid} is not running")));
    }
    Ok(format!("{}{}", engine::OWNED_KEY, task.engine_id))
}

fn pause(ctx: &Ctx, ns: &str, cid: &str, paused: bool) -> Result<(), Status> {
    let key = running_key(ns, cid)?;
    {
        let t = lock();
        let state = t.get(&(ns.to_owned(), cid.to_owned())).map(|t| t.init.state);
        if paused && state == Some(State::Paused) {
            return Err(Status::failed_precondition(format!("task {cid} is already paused")));
        }
        if !paused && state != Some(State::Paused) {
            return Err(Status::failed_precondition(format!("task {cid} is not paused")));
        }
    }
    ctx.engine.pause(&key, paused).map_err(engine_status)?;
    if let Some(t) = lock().get_mut(&(ns.to_owned(), cid.to_owned())) {
        if paused {
            t.before_pause = t.init.state;
            t.init.state = State::Paused;
        } else if t.init.state == State::Paused {
            // A held init that is paused, then resumed, is still held.
            t.init.state = t.before_pause;
        }
    }
    if paused {
        ctx.engine.bus.publish(&Event::new(ns, "/tasks/paused", &ev::TaskPaused { container_id: cid.to_owned() }, vec![("container_id", cid.to_owned())]));
    } else {
        ctx.engine.bus.publish(&Event::new(ns, "/tasks/resumed", &ev::TaskResumed { container_id: cid.to_owned() }, vec![("container_id", cid.to_owned())]));
    }
    Ok(())
}

fn pids(ctx: &Ctx, ns: &str, cid: &str) -> Result<Vec<ProcessInfo>, Status> {
    let key = running_key(ns, cid)?;
    let execs: Vec<(u32, String)> = {
        let t = lock();
        t.get(&(ns.to_owned(), cid.to_owned())).map(|t| t.execs.iter().filter(|(_, p)| p.pid != 0).map(|(x, p)| (p.pid, x.clone())).collect()).unwrap_or_default()
    };
    let lines = ctx.engine.top(&key).map_err(engine_status)?;
    Ok(lines
        .iter()
        .filter_map(|l| l.split('\t').nth(1)?.trim().parse::<u32>().ok())
        .map(|pid| ProcessInfo {
            pid,
            info: execs.iter().find(|(p, _)| *p == pid).map(|(_, x)| prost_types::Any {
                type_url: "containerd.runc.v1.ProcessDetails".into(),
                value: prost::Message::encode_to_vec(&ProcessDetails { exec_id: x.clone() }),
            }),
        })
        .collect())
}

/// The runc shim's `ProcessDetails` (api/types/runc/options/oci.proto),
/// which `ctr t ps` knows.
#[derive(Clone, PartialEq, prost::Message)]
struct ProcessDetails {
    #[prost(string, tag = "1")]
    exec_id: String,
}

fn update(ctx: &Ctx, ns: &str, r: UpdateTaskRequest) -> Result<(), Status> {
    let key = running_key(ns, &r.container_id)?;
    let Some(res) = r.resources else { return Ok(()) };
    if !res.type_url.ends_with("opencontainers/runtime-spec/1/LinuxResources") {
        return Err(Status::invalid_argument(format!("update: resources of type {:?} are not Linux resources", res.type_url)));
    }
    let json: serde_json::Value = serde_json::from_slice(&res.value).map_err(|e| Status::invalid_argument(format!("update: resources: {e}")))?;
    let base = ctx.engine.with(&key, |c| c.spec.limits).map_err(engine_status)?;
    let limits = crate::daemon::spec::update_limits(&json, base).map_err(|e| Status::invalid_argument(format!("update refused: {e}")))?;
    ctx.engine.update(&key, limits, None).map_err(engine_status)
}

/// io.containerd.cgroups.v2.Metrics, the part Kiri measures
/// (github.com/containerd/cgroups v3 cgroup2/stats/metrics.proto).
mod cg2 {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Metrics {
        #[prost(message, optional, tag = "1")]
        pub pids: Option<PidsStat>,
        #[prost(message, optional, tag = "2")]
        pub cpu: Option<CpuStat>,
        #[prost(message, optional, tag = "4")]
        pub memory: Option<MemoryStat>,
        #[prost(message, optional, tag = "6")]
        pub io: Option<IoStat>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct PidsStat {
        #[prost(uint64, tag = "1")]
        pub current: u64,
        #[prost(uint64, tag = "2")]
        pub limit: u64,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct CpuStat {
        #[prost(uint64, tag = "1")]
        pub usage_usec: u64,
        #[prost(uint64, tag = "2")]
        pub user_usec: u64,
        #[prost(uint64, tag = "3")]
        pub system_usec: u64,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct MemoryStat {
        #[prost(uint64, tag = "13")]
        pub inactive_file: u64,
        #[prost(uint64, tag = "32")]
        pub usage: u64,
        #[prost(uint64, tag = "33")]
        pub usage_limit: u64,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct IoStat {
        #[prost(message, repeated, tag = "1")]
        pub usage: Vec<IoEntry>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct IoEntry {
        #[prost(uint64, tag = "3")]
        pub rbytes: u64,
        #[prost(uint64, tag = "4")]
        pub wbytes: u64,
    }
}

fn metrics(ctx: &Ctx, ns: &str, filters: &[String]) -> Result<Vec<Metric>, Status> {
    let filter = Filter::parse_all(filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
    // Matched after the task table's lock is let go: a filter can be costly.
    let running: Vec<(String, String, _)> = {
        let t = lock();
        t.iter().filter(|((n, _), task)| n == ns && task.init.exit.is_none()).map(|((_, c), task)| (c.clone(), task.engine_id.clone(), to_pb(c, c, &task.init))).collect()
    };
    let wanted: Vec<(String, String)> = running.into_iter().filter(|(_, _, p)| filter.matches(&F(p))).map(|(c, id, _)| (c, id)).collect();
    let mut out = Vec::new();
    for (cid, id) in wanted {
        let key = format!("{}{id}", engine::OWNED_KEY);
        let Ok((_, _, s)) = ctx.engine.stats(&key) else { continue };
        let limit = ctx.engine.with(&key, |c| c.spec.limits).ok();
        let m = cg2::Metrics {
            pids: Some(cg2::PidsStat { current: s.pids as u64, limit: limit.map_or(0, |l| l.pids_max as u64) }),
            cpu: Some(cg2::CpuStat { usage_usec: s.cpu_usage_usec, user_usec: s.cpu_user_usec, system_usec: s.cpu_system_usec }),
            memory: Some(cg2::MemoryStat { inactive_file: s.mem_inactive_file, usage: s.mem_current, usage_limit: if s.mem_max == 0 { u64::MAX } else { s.mem_max } }),
            io: Some(cg2::IoStat { usage: vec![cg2::IoEntry { rbytes: s.io_read_bytes, wbytes: s.io_write_bytes }] }),
        };
        out.push(Metric {
            timestamp: Some(timestamp(meta::now())),
            id: cid,
            data: Some(prost_types::Any { type_url: "io.containerd.cgroups.v2.Metrics".into(), value: prost::Message::encode_to_vec(&m) }),
        });
    }
    Ok(out)
}

fn resize(ctx: &Ctx, ns: &str, r: &ResizePtyRequest) -> Result<(), Status> {
    let (rows, cols) = (r.height.min(u16::MAX as u32) as u16, r.width.min(u16::MAX as u32) as u16);
    let id = {
        let t = lock();
        let task = t.get(&(ns.to_owned(), r.container_id.clone())).ok_or_else(|| not_found(&r.container_id))?;
        let p = if r.exec_id.is_empty() { &task.init } else { task.execs.get(&r.exec_id).ok_or_else(|| Status::not_found(format!("process {} not found", r.exec_id)))? };
        if !p.terminal {
            return Err(Status::failed_precondition("the process has no terminal"));
        }
        if r.exec_id.is_empty() { format!("{}{}", engine::OWNED_KEY, p.engine_id) } else { p.engine_id.clone() }
    };
    ctx.engine.resize(&id, rows, cols).map_err(engine_status)
}

fn close_io(ctx: &Ctx, ns: &str, r: &CloseIoRequest) -> Result<(), Status> {
    if !r.stdin {
        return Ok(());
    }
    let (id, pio) = {
        let t = lock();
        let task = t.get(&(ns.to_owned(), r.container_id.clone())).ok_or_else(|| not_found(&r.container_id))?;
        let p = if r.exec_id.is_empty() { &task.init } else { task.execs.get(&r.exec_id).ok_or_else(|| Status::not_found(format!("process {} not found", r.exec_id)))? };
        (p.engine_id.clone(), p.pio.clone())
    };
    match pio {
        // Its stdin stream reads what the client wrote, then closes.
        Some(p) if p.has_stdin() => p.close_stdin(),
        _ => {
            let _ = ctx.engine.close_stdin(&id);
        }
    }
    Ok(())
}

struct F<'a>(&'a Process);

impl Fields for F<'_> {
    fn field(&self, path: &[String]) -> Option<String> {
        let v = match path.first()?.as_str() {
            "id" | "container_id" => self.0.container_id.clone(),
            "pid" => self.0.pid.to_string(),
            "status" => PStatus::try_from(self.0.status).map(|s| s.as_str_name().to_ascii_lowercase()).unwrap_or_default(),
            _ => return None,
        };
        (!v.is_empty()).then_some(v)
    }
}

#[allow(clippy::result_large_err)]
fn not_moby(ns: &str) -> Result<(), Status> {
    if ns == MOBY { Err(Status::failed_precondition("the moby namespace is Docker's: its tasks can be listed and signalled only (use the docker CLI)")) } else { Ok(()) }
}

fn peer_of<T>(req: &Request<T>) -> Option<Peer> {
    req.extensions().get::<Peer>().cloned()
}

#[tonic::async_trait]
impl tasks_server::Tasks for Service {
    async fn create(&self, req: Request<CreateTaskRequest>) -> Result<Response<CreateTaskResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let peer = peer_of(&req);
        let r = req.into_inner();
        let ctx = self.0.clone();
        Ok(Response::new(blocking(move || create(&ctx, &ns, r, peer)).await??))
    }

    async fn start(&self, req: Request<StartRequest>) -> Result<Response<StartResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        let pid = blocking(move || if r.exec_id.is_empty() { start(&ctx, &ns, &r.container_id) } else { start_exec(&ctx, &ns, &r.container_id, &r.exec_id) }).await??;
        Ok(Response::new(StartResponse { pid }))
    }

    async fn delete(&self, req: Request<DeleteTaskRequest>) -> Result<Response<DeleteResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let cid = req.into_inner().container_id;
        let ctx = self.0.clone();
        Ok(Response::new(blocking(move || delete(&ctx, &ns, &cid)).await??))
    }

    async fn delete_process(&self, req: Request<DeleteProcessRequest>) -> Result<Response<DeleteResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        Ok(Response::new(blocking(move || delete_process(&ctx, &ns, &r.container_id, &r.exec_id)).await??))
    }

    async fn get(&self, req: Request<GetRequest>) -> Result<Response<GetResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        let p = blocking(move || {
            if ns == MOBY {
                if !r.exec_id.is_empty() {
                    return Err(Status::not_found(format!("process {} not found", r.exec_id)));
                }
                return moby(&ctx).into_iter().find(|p| p.container_id == r.container_id).ok_or_else(|| not_found(&r.container_id));
            }
            process(&ns, &r.container_id, &r.exec_id)
        })
        .await??;
        Ok(Response::new(GetResponse { process: Some(p) }))
    }

    async fn list(&self, req: Request<ListTasksRequest>) -> Result<Response<ListTasksResponse>, Status> {
        let ns = required(&req)?;
        let f = req.into_inner().filter;
        let filters: Vec<String> = if f.is_empty() { Vec::new() } else { vec![f] };
        let ctx = self.0.clone();
        let tasks = blocking(move || -> Result<Vec<_>, Status> {
            let filter = Filter::parse_all(&filters).map_err(|e| Status::invalid_argument(e.to_string()))?;
            Ok(all(&ctx, &ns).into_iter().filter(|p| filter.matches(&F(p))).collect())
        })
        .await??;
        Ok(Response::new(ListTasksResponse { tasks }))
    }

    async fn kill(&self, req: Request<KillRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        // `all`: the init's signal reaches the rest through its exit (the
        // PID namespace goes with it), as with runc's init-only kill.
        blocking(move || kill(&ctx, &ns, &r.container_id, &r.exec_id, r.signal)).await??;
        Ok(Response::new(()))
    }

    async fn exec(&self, req: Request<ExecProcessRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let peer = peer_of(&req);
        let r = req.into_inner();
        let ctx = self.0.clone();
        blocking(move || exec(&ctx, &ns, r, peer)).await??;
        Ok(Response::new(()))
    }

    async fn resize_pty(&self, req: Request<ResizePtyRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        blocking(move || resize(&ctx, &ns, &r)).await??;
        Ok(Response::new(()))
    }

    async fn close_io(&self, req: Request<CloseIoRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        blocking(move || close_io(&ctx, &ns, &r)).await??;
        Ok(Response::new(()))
    }

    async fn pause(&self, req: Request<PauseTaskRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let cid = req.into_inner().container_id;
        let ctx = self.0.clone();
        blocking(move || pause(&ctx, &ns, &cid, true)).await??;
        Ok(Response::new(()))
    }

    async fn resume(&self, req: Request<ResumeTaskRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let cid = req.into_inner().container_id;
        let ctx = self.0.clone();
        blocking(move || pause(&ctx, &ns, &cid, false)).await??;
        Ok(Response::new(()))
    }

    async fn list_pids(&self, req: Request<ListPidsRequest>) -> Result<Response<ListPidsResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let cid = req.into_inner().container_id;
        let ctx = self.0.clone();
        let processes = blocking(move || pids(&ctx, &ns, &cid)).await??;
        Ok(Response::new(ListPidsResponse { processes }))
    }

    async fn checkpoint(&self, _req: Request<CheckpointTaskRequest>) -> Result<Response<CheckpointTaskResponse>, Status> {
        Err(Status::unimplemented("checkpoint/restore is not supported"))
    }

    async fn update(&self, req: Request<UpdateTaskRequest>) -> Result<Response<()>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let r = req.into_inner();
        let ctx = self.0.clone();
        blocking(move || update(&ctx, &ns, r)).await??;
        Ok(Response::new(()))
    }

    async fn metrics(&self, req: Request<MetricsRequest>) -> Result<Response<MetricsResponse>, Status> {
        let ns = required(&req)?;
        not_moby(&ns)?;
        let filters = req.into_inner().filters;
        let ctx = self.0.clone();
        let metrics = blocking(move || metrics(&ctx, &ns, &filters)).await??;
        Ok(Response::new(MetricsResponse { metrics }))
    }

    async fn wait(&self, req: Request<WaitRequest>) -> Result<Response<WaitResponse>, Status> {
        let ns = required(&req)?;
        let r = req.into_inner();
        if ns == MOBY {
            if !r.exec_id.is_empty() {
                return Err(Status::not_found(format!("process {} not found", r.exec_id)));
            }
            let ctx = self.0.clone();
            let cid = r.container_id.clone();
            let code = super::long_blocking(move || ctx.engine.wait(&cid, "not-running")).await?.map_err(engine_status)?;
            return Ok(Response::new(WaitResponse { exit_status: code as u32, exited_at: Some(timestamp(meta::now())) }));
        }
        // It lasts as long as the process: off the pool other calls share.
        Ok(Response::new(super::long_blocking(move || wait(&ns, &r.container_id, &r.exec_id)).await??))
    }
}

/// Hooks the task service into the engine, once.
pub fn install(ctx: &Ctx) {
    ctx.engine.set_owned_hooks(Arc::new(Hooks(ctx.engine.bus.clone())));
}
