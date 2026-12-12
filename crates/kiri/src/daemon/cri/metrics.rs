//! ListMetricDescriptors and ListPodSandboxMetrics: pod and container stats
//! under standard cAdvisor / CRI Conformance metric names (what kubelet's
//! `/metrics/cadvisor` serves when reading from CRI).

use std::time::{SystemTime, UNIX_EPOCH};

use super::pb;
use crate::daemon::containerd::Ctx;

const LABELS: [&str; 4] = ["container", "id", "pod", "namespace"];
const NET_LABELS: [&str; 5] = ["container", "id", "pod", "namespace", "interface"];
const FS_LABELS: [&str; 5] = ["container", "id", "pod", "namespace", "device"];
const BLKIO_LABELS: [&str; 6] = ["container", "id", "pod", "namespace", "device", "operation"];
const MEM_FAIL_LABELS: [&str; 6] = ["container", "id", "pod", "namespace", "failure_type", "scope"];

/// Standard per-container/pod metrics with `LABELS` (`container,id,pod,namespace`).
/// `(name, help, is_counter)`.
const BASE_METRICS: [(&str, &str, bool); 27] = [
    ("container_cpu_usage_seconds_total", "Cumulative cpu time consumed in seconds.", true),
    ("container_cpu_user_seconds_total", "Cumulative user cpu time consumed in seconds.", true),
    ("container_cpu_system_seconds_total", "Cumulative system cpu time consumed in seconds.", true),
    ("container_cpu_cfs_periods_total", "Number of elapsed enforcement period intervals.", true),
    ("container_cpu_cfs_throttled_periods_total", "Number of throttled period intervals.", true),
    ("container_cpu_cfs_throttled_seconds_total", "Total time duration the container has been throttled.", true),
    ("container_memory_usage_bytes", "Current memory usage in bytes, including all memory regardless of when it was accessed.", false),
    ("container_memory_working_set_bytes", "Current working set in bytes.", false),
    ("container_memory_rss", "Size of RSS in bytes.", false),
    ("container_memory_cache", "Number of bytes of page cache memory.", false),
    ("container_memory_kernel_usage", "Size of kernel memory allocated in bytes.", false),
    ("container_memory_mapped_file", "Size of memory mapped files in bytes.", false),
    ("container_memory_max_usage_bytes", "Maximum memory usage recorded in bytes.", false),
    ("container_memory_swap", "Container swap usage in bytes.", false),
    ("container_memory_failcnt", "Number of memory usage hits limits.", true),
    ("container_oom_events_total", "Count of out of memory events observed for the container.", true),
    ("container_file_descriptors", "Number of open file descriptors for the container.", false),
    ("container_sockets", "Number of open sockets for the container.", false),
    ("container_processes", "Number of processes running inside the container.", false),
    ("container_threads", "Number of threads running inside the container.", false),
    ("container_threads_max", "Maximum number of threads allowed inside the container.", false),
    ("container_spec_cpu_period", "CPU period of the container.", false),
    ("container_spec_cpu_shares", "CPU share of the container.", false),
    ("container_spec_memory_limit_bytes", "Memory limit for the container.", false),
    ("container_spec_memory_swap_limit_bytes", "Memory swap limit for the container.", false),
    ("container_start_time_seconds", "Start time of the container since unix epoch in seconds.", false),
    ("container_last_seen", "Last time a container was seen by the exporter.", false),
];

const MEM_FAIL_METRICS: [(&str, &str, bool); 1] = [
    ("container_memory_failures_total", "Cumulative count of memory allocation failures.", true),
];

const FS_METRICS: [(&str, &str, bool); 8] = [
    ("container_fs_usage_bytes", "Number of bytes that are consumed by the container on this filesystem.", false),
    ("container_fs_limit_bytes", "Number of bytes that can be consumed by the container on this filesystem.", false),
    ("container_fs_inodes_total", "Number of inodes available on this filesystem.", false),
    ("container_fs_inodes_free", "Number of available inodes on this filesystem.", false),
    ("container_fs_reads_bytes_total", "Cumulative count of bytes read.", true),
    ("container_fs_reads_total", "Cumulative count of reads completed.", true),
    ("container_fs_writes_bytes_total", "Cumulative count of bytes written.", true),
    ("container_fs_writes_total", "Cumulative count of writes completed.", true),
];

const BLKIO_METRICS: [(&str, &str, bool); 1] = [
    ("container_blkio_device_usage_total", "Blkio device bytes usage.", true),
];

const NET_METRICS: [(&str, &str); 8] = [
    ("container_network_receive_bytes_total", "Cumulative count of bytes received."),
    ("container_network_receive_errors_total", "Cumulative count of errors encountered while receiving."),
    ("container_network_receive_packets_total", "Cumulative count of packets received."),
    ("container_network_receive_packets_dropped_total", "Cumulative count of packets dropped while receiving."),
    ("container_network_transmit_bytes_total", "Cumulative count of bytes transmitted."),
    ("container_network_transmit_errors_total", "Cumulative count of errors encountered while transmitting."),
    ("container_network_transmit_packets_total", "Cumulative count of packets transmitted."),
    ("container_network_transmit_packets_dropped_total", "Cumulative count of packets dropped while transmitting."),
];

pub fn descriptors() -> Vec<pb::MetricDescriptor> {
    let d = |name: &str, help: &str, keys: &[&str]| pb::MetricDescriptor {
        name: name.into(),
        help: help.into(),
        label_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
    };
    BASE_METRICS
        .iter()
        .map(|(n, h, _)| d(n, h, &LABELS))
        .chain(MEM_FAIL_METRICS.iter().map(|(n, h, _)| d(n, h, &MEM_FAIL_LABELS)))
        .chain(FS_METRICS.iter().map(|(n, h, _)| d(n, h, &FS_LABELS)))
        .chain(BLKIO_METRICS.iter().map(|(n, h, _)| d(n, h, &BLKIO_LABELS)))
        .chain(NET_METRICS.iter().map(|(n, h)| d(n, h, &NET_LABELS)))
        .collect()
}

fn metric(name: &str, ts: i64, counter: bool, labels: &[String], value: u64) -> pb::Metric {
    pb::Metric {
        name: name.into(),
        timestamp: ts,
        metric_type: if counter { pb::MetricType::Counter } else { pb::MetricType::Gauge } as i32,
        label_values: labels.to_vec(),
        value: Some(pb::UInt64Value { value }),
    }
}

#[derive(Default)]
struct ExtraCgroupStats {
    cpu_user_sec: u64,
    cpu_sys_sec: u64,
    cfs_periods: u64,
    cfs_throttled_periods: u64,
    cfs_throttled_sec: u64,
    cpu_period: u64,
    cpu_shares: u64,
    mem_cache: u64,
    mem_kernel: u64,
    mem_mapped_file: u64,
    mem_max_usage: u64,
    mem_swap: u64,
    mem_failcnt: u64,
    oom_events: u64,
    mem_limit: u64,
    mem_swap_limit: u64,
    pids_current: u64,
    pids_max: u64,
    fds: u64,
    sockets: u64,
    io_rbytes: u64,
    io_rios: u64,
    io_wbytes: u64,
    io_wios: u64,
    fs_usage: u64,
    fs_limit: u64,
    fs_inodes_total: u64,
    fs_inodes_free: u64,
    start_sec: u64,
}

#[cfg(target_os = "linux")]
fn read_extra_cgroup_stats(cgroup_rel: Option<&str>, pid: u32, root_path: Option<&std::path::Path>, start_ns: i64) -> ExtraCgroupStats {
    let mut out = ExtraCgroupStats {
        cpu_period: 100_000,
        cpu_shares: 1024,
        start_sec: if start_ns > 0 { (start_ns as u64) / 1_000_000_000 } else { 0 },
        ..Default::default()
    };
    if let Some(rel) = cgroup_rel
        && !rel.is_empty()
    {
        let dir = if rel.starts_with("/sys/fs/cgroup") {
            std::path::PathBuf::from(rel)
        } else {
            std::path::PathBuf::from(format!("/sys/fs/cgroup/{}", rel.trim_start_matches('/')))
        };
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
        let keyed = |text: &str, key: &str| -> u64 {
            text.lines()
                .find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix(' ')))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0)
        };

        let cpu_stat = read("cpu.stat");
        out.cpu_user_sec = keyed(&cpu_stat, "user_usec") / 1_000_000;
        out.cpu_sys_sec = keyed(&cpu_stat, "system_usec") / 1_000_000;
        out.cfs_periods = keyed(&cpu_stat, "nr_periods");
        out.cfs_throttled_periods = keyed(&cpu_stat, "nr_throttled");
        out.cfs_throttled_sec = keyed(&cpu_stat, "throttled_usec") / 1_000_000;

        let cpu_max = read("cpu.max");
        if let Some((_, p)) = cpu_max.trim().split_once(' ')
            && let Ok(v) = p.trim().parse::<u64>()
        {
            out.cpu_period = v;
        }
        if let Ok(weight) = read("cpu.weight").trim().parse::<u64>() {
            // Convert cgroup v2 weight (1..10000, default 100) to cAdvisor shares (default 1024).
            out.cpu_shares = (weight.saturating_mul(1024) / 100).max(2);
        }

        let mem_stat = read("memory.stat");
        out.mem_cache = keyed(&mem_stat, "file");
        out.mem_kernel = keyed(&mem_stat, "kernel");
        out.mem_mapped_file = keyed(&mem_stat, "file_mapped");
        out.mem_max_usage = read("memory.peak").trim().parse().unwrap_or(0);
        out.mem_swap = read("memory.swap.current").trim().parse().unwrap_or(0);
        out.mem_limit = read("memory.max").trim().parse().unwrap_or(0);
        out.mem_swap_limit = read("memory.swap.max").trim().parse().unwrap_or(0);
        let mem_events = read("memory.events");
        out.mem_failcnt = keyed(&mem_events, "max");
        out.oom_events = keyed(&mem_events, "oom_kill");

        out.pids_current = read("pids.current").trim().parse().unwrap_or(0);
        out.pids_max = read("pids.max").trim().parse().unwrap_or(0);

        for line in read("io.stat").lines() {
            for field in line.split_whitespace().skip(1) {
                if let Some(v) = field.strip_prefix("rbytes=") {
                    out.io_rbytes = out.io_rbytes.saturating_add(v.parse().unwrap_or(0));
                } else if let Some(v) = field.strip_prefix("rios=") {
                    out.io_rios = out.io_rios.saturating_add(v.parse().unwrap_or(0));
                } else if let Some(v) = field.strip_prefix("wbytes=") {
                    out.io_wbytes = out.io_wbytes.saturating_add(v.parse().unwrap_or(0));
                } else if let Some(v) = field.strip_prefix("wios=") {
                    out.io_wios = out.io_wios.saturating_add(v.parse().unwrap_or(0));
                }
            }
        }
    }
    if pid > 0
        && let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd"))
    {
        for entry in rd.flatten() {
            out.fds += 1;
            if let Ok(target) = std::fs::read_link(entry.path())
                && target.to_string_lossy().starts_with("socket:[")
            {
                out.sockets += 1;
            }
        }
    }
    let fs_target = root_path.unwrap_or_else(|| std::path::Path::new("/var/lib/kiri"));
    if let Ok(cpath) = std::ffi::CString::new(fs_target.to_string_lossy().as_bytes()) {
        // SAFETY: statvfs fills a zero-initialized struct for a valid NUL-terminated path.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } == 0 {
            let bsize = st.f_frsize as u64;
            out.fs_limit = (st.f_blocks as u64).saturating_mul(bsize);
            out.fs_usage = (st.f_blocks.saturating_sub(st.f_bfree) as u64).saturating_mul(bsize);
            out.fs_inodes_total = st.f_files as u64;
            out.fs_inodes_free = st.f_ffree as u64;
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn read_extra_cgroup_stats(_cgroup_rel: Option<&str>, _pid: u32, _root_path: Option<&std::path::Path>, start_ns: i64) -> ExtraCgroupStats {
    ExtraCgroupStats {
        cpu_period: 100_000,
        cpu_shares: 1024,
        start_sec: if start_ns > 0 { (start_ns as u64) / 1_000_000_000 } else { 0 },
        ..Default::default()
    }
}

#[cfg(target_os = "linux")]
fn read_net_packets(pid: u32, iface: &str) -> (u64, u64, u64, u64) {
    if pid == 0 {
        return (0, 0, 0, 0);
    }
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/dev")) else {
        return (0, 0, 0, 0);
    };
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name != iface && !(iface == "eth0" && name != "lo") {
            continue;
        }
        let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() >= 12 {
            // rx_packets=v[1], rx_drop=v[3], tx_packets=v[9], tx_drop=v[11]
            return (v[1], v[3], v[9], v[11]);
        }
    }
    (0, 0, 0, 0)
}

#[cfg(not(target_os = "linux"))]
fn read_net_packets(_pid: u32, _iface: &str) -> (u64, u64, u64, u64) {
    (0, 0, 0, 0)
}

fn now_sec() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn resource_metrics(
    cpu: Option<&pb::CpuUsage>,
    mem: Option<&pb::MemoryUsage>,
    fs: Option<&pb::FilesystemUsage>,
    extra: &ExtraCgroupStats,
    labels: &[String],
) -> Vec<pb::Metric> {
    let mut out = Vec::with_capacity(BASE_METRICS.len() + FS_METRICS.len() + 2);
    let v = |x: &Option<pb::UInt64Value>| x.as_ref().map(|v| v.value);
    let ts = cpu
        .map(|c| c.timestamp)
        .or_else(|| mem.map(|m| m.timestamp))
        .unwrap_or(0);
    let cpu_sec = cpu.and_then(|c| v(&c.usage_core_nano_seconds)).unwrap_or(0) / 1_000_000_000;
    let mem_usage = mem.and_then(|m| v(&m.usage_bytes)).unwrap_or(0);
    let mem_ws = mem.and_then(|m| v(&m.working_set_bytes)).unwrap_or(0);
    let mem_rss = mem.and_then(|m| v(&m.rss_bytes)).unwrap_or(0);
    let mem_max = if extra.mem_max_usage > 0 { extra.mem_max_usage } else { mem_usage };
    let fs_usage = fs.and_then(|f| v(&f.used_bytes)).unwrap_or(extra.fs_usage);
    let last_seen = now_sec();
    let start_sec = if extra.start_sec > 0 { extra.start_sec } else { last_seen };

    let base_vals: [u64; 27] = [
        cpu_sec,
        extra.cpu_user_sec,
        extra.cpu_sys_sec,
        extra.cfs_periods,
        extra.cfs_throttled_periods,
        extra.cfs_throttled_sec,
        mem_usage,
        mem_ws,
        mem_rss,
        extra.mem_cache,
        extra.mem_kernel,
        extra.mem_mapped_file,
        mem_max,
        extra.mem_swap,
        extra.mem_failcnt,
        extra.oom_events,
        extra.fds,
        extra.sockets,
        extra.pids_current,
        extra.pids_current,
        extra.pids_max,
        extra.cpu_period,
        extra.cpu_shares,
        extra.mem_limit,
        extra.mem_swap_limit,
        start_sec,
        last_seen,
    ];
    for ((name, _, counter), val) in BASE_METRICS.iter().zip(base_vals) {
        out.push(metric(name, ts, *counter, labels, val));
    }

    let mut fail_labels = labels.to_vec();
    fail_labels.push("pgfault".into());
    fail_labels.push("container".into());
    out.push(metric(MEM_FAIL_METRICS[0].0, ts, true, &fail_labels, extra.mem_failcnt));

    let mut fs_labels = labels.to_vec();
    fs_labels.push("overlay".into());
    let fs_vals: [u64; 8] = [
        fs_usage,
        extra.fs_limit,
        extra.fs_inodes_total,
        extra.fs_inodes_free,
        extra.io_rbytes,
        extra.io_rios,
        extra.io_wbytes,
        extra.io_wios,
    ];
    for ((name, _, counter), val) in FS_METRICS.iter().zip(fs_vals) {
        out.push(metric(name, ts, *counter, &fs_labels, val));
    }

    let mut blk_labels = labels.to_vec();
    blk_labels.push("overlay".into());
    blk_labels.push("Async".into());
    out.push(metric(
        BLKIO_METRICS[0].0,
        ts,
        true,
        &blk_labels,
        extra.io_rbytes.saturating_add(extra.io_wbytes),
    ));

    out
}

/// One pod's metrics from its stats, enriched with live Linux cgroup v2 / procfs
/// stats from `ctx`.
pub fn of_pod_ctx(ctx: &Ctx, s: &pb::PodSandboxStats) -> pb::PodSandboxMetrics {
    let attrs = s.attributes.clone().unwrap_or_default();
    let pod_id = attrs.id.clone();
    let (pod_cg, pod_created, ctr_info) = {
        let recs = ctx.cri.store().lock();
        let pod_rec = recs.pods.get(&pod_id);
        let pod_cg = pod_rec.map(|p| p.holder_cgroup.clone()).filter(|s| !s.is_empty());
        let pod_created = pod_rec.map_or(0, |p| p.created);
        let map: std::collections::HashMap<String, (String, String, i64)> = recs
            .containers
            .values()
            .filter(|c| c.pod == pod_id)
            .map(|c| (c.id.clone(), (c.cgroup.clone(), c.engine_id.clone(), c.started)))
            .collect();
        (pod_cg, pod_created, map)
    };
    let pod_pid = ctx
        .engine
        .with(&format!("{}{pod_id}", crate::daemon::engine::OWNED_KEY), |c| c.pid)
        .unwrap_or(0);
    let data_root = ctx.engine.store.root();

    of_pod_with(s, pod_cg.as_deref(), pod_pid, pod_created, Some(data_root), |cid| {
        let (cg, eid, started) = ctr_info.get(cid).cloned().unwrap_or_default();
        let pid = if !eid.is_empty() {
            ctx.engine
                .with(&format!("{}{eid}", crate::daemon::engine::OWNED_KEY), |c| c.pid)
                .unwrap_or(0)
        } else {
            0
        };
        (if cg.is_empty() { None } else { Some(cg) }, pid, started)
    })
}

/// One pod's metrics from its stats alone (for unit tests without a live daemon).
#[cfg_attr(not(test), allow(dead_code))]
pub fn of_pod(s: &pb::PodSandboxStats) -> pb::PodSandboxMetrics {
    of_pod_with(s, None, 0, 0, None, |_| (None, 0, 0))
}

fn of_pod_with(
    s: &pb::PodSandboxStats,
    pod_cg: Option<&str>,
    pod_pid: u32,
    pod_created: i64,
    fs_root: Option<&std::path::Path>,
    ctr_lookup: impl Fn(&str) -> (Option<String>, u32, i64),
) -> pb::PodSandboxMetrics {
    let attrs = s.attributes.clone().unwrap_or_default();
    let meta = attrs.metadata.unwrap_or_default();
    let labels = |container: &str, id: &str| vec![container.to_owned(), id.to_owned(), meta.name.clone(), meta.namespace.clone()];
    let linux = s.linux.clone().unwrap_or_default();
    let pod_labels = labels("POD", &attrs.id);
    let pod_extra = read_extra_cgroup_stats(pod_cg, pod_pid, fs_root, pod_created);
    let mut metrics = resource_metrics(linux.cpu.as_ref(), linux.memory.as_ref(), None, &pod_extra, &pod_labels);

    let net_ts = linux.network.as_ref().map_or(0, |n| n.timestamp);
    let ifaces: Vec<pb::NetworkInterfaceUsage> = match &linux.network {
        Some(net) => {
            let list: Vec<pb::NetworkInterfaceUsage> = net.default_interface.iter().chain(net.interfaces.iter()).cloned().collect();
            if list.is_empty() {
                vec![pb::NetworkInterfaceUsage { name: "eth0".into(), ..Default::default() }]
            } else {
                list
            }
        }
        None => vec![pb::NetworkInterfaceUsage { name: "eth0".into(), ..Default::default() }],
    };
    for i in &ifaces {
        let mut l = pod_labels.clone();
        l.push(i.name.clone());
        let (rx_pkts, rx_drop, tx_pkts, tx_drop) = read_net_packets(pod_pid, &i.name);
        let vals: [u64; 8] = [
            i.rx_bytes.as_ref().map_or(0, |x| x.value),
            i.rx_errors.as_ref().map_or(0, |x| x.value),
            rx_pkts,
            rx_drop,
            i.tx_bytes.as_ref().map_or(0, |x| x.value),
            i.tx_errors.as_ref().map_or(0, |x| x.value),
            tx_pkts,
            tx_drop,
        ];
        for ((name, _), val) in NET_METRICS.iter().zip(vals) {
            metrics.push(metric(name, net_ts, true, &l, val));
        }
    }

    let container_metrics = linux
        .containers
        .iter()
        .map(|c| {
            let a = c.attributes.clone().unwrap_or_default();
            let name = a.metadata.map(|m| m.name).unwrap_or_default();
            let (cg, pid, started) = ctr_lookup(&a.id);
            let extra = read_extra_cgroup_stats(cg.as_deref(), pid, fs_root, started);
            pb::ContainerMetrics {
                container_id: a.id.clone(),
                metrics: resource_metrics(c.cpu.as_ref(), c.memory.as_ref(), c.writable_layer.as_ref(), &extra, &labels(&name, &a.id)),
            }
        })
        .collect();
    pb::PodSandboxMetrics { pod_sandbox_id: attrs.id, metrics, container_metrics }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_and_container_metrics() {
        let u = |v| Some(pb::UInt64Value { value: v });
        let ctr = pb::ContainerStats {
            attributes: Some(pb::ContainerAttributes { id: "c1".into(), metadata: Some(pb::ContainerMetadata { name: "web".into(), attempt: 0 }), ..Default::default() }),
            cpu: Some(pb::CpuUsage { timestamp: 5, usage_core_nano_seconds: u(3_000_000_000), ..Default::default() }),
            memory: Some(pb::MemoryUsage { timestamp: 5, working_set_bytes: u(10), usage_bytes: u(12), rss_bytes: u(8), ..Default::default() }),
            ..Default::default()
        };
        let s = pb::PodSandboxStats {
            attributes: Some(pb::PodSandboxAttributes { id: "p1".into(), metadata: Some(pb::PodSandboxMetadata { name: "pod".into(), namespace: "ns".into(), ..Default::default() }), ..Default::default() }),
            linux: Some(pb::LinuxPodSandboxStats { cpu: ctr.cpu, memory: ctr.memory, containers: vec![ctr], ..Default::default() }),
            windows: None,
        };
        let m = of_pod(&s);
        assert_eq!(m.pod_sandbox_id, "p1");
        let cpu_m = m.metrics.iter().find(|x| x.name == "container_cpu_usage_seconds_total").unwrap();
        assert_eq!(cpu_m.label_values, ["POD", "p1", "pod", "ns"]);
        assert_eq!((cpu_m.metric_type, cpu_m.value.as_ref().unwrap().value), (pb::MetricType::Counter as i32, 3));
        let c = &m.container_metrics[0];
        let ws = c.metrics.iter().find(|x| x.name == "container_memory_working_set_bytes").unwrap();
        assert_eq!((c.container_id.as_str(), ws.value.as_ref().unwrap().value), ("c1", 10));
        assert_eq!(ws.label_values[0], "web");
        // Every descriptor is represented and every metric's label count matches its descriptor.
        let d = descriptors();
        for desc in &d {
            let found = m.metrics.iter().chain(&c.metrics).find(|x| x.name == desc.name);
            assert!(found.is_some(), "descriptor {} missing from pod metrics", desc.name);
            assert_eq!(desc.label_keys.len(), found.unwrap().label_values.len(), "label count mismatch for {}", desc.name);
        }
    }
}
