# Kiri as a Linux Kubernetes Node Runtime

Kiri runs natively on Linux hosts (`x86_64` and `arm64`, Debian/Ubuntu and Fedora/RHEL/Rocky) as a standalone Kubernetes CRI v1 container runtime on `unix:///run/kiri/cri.sock`.

## Setup

1. Install Kiri (`kiri-lite` or `kiri` `.deb`/`.rpm`, or `/usr/bin/kiri` + `/usr/bin/kiri-init` + `kiri.service`).
2. Install CNI plugins into `/opt/cni/bin` and configure a CNI network in `/etc/cni/net.d` (for example Cilium, Calico, Flannel, or bridge/portmap/loopback).
3. Enable node mode:

```sh
sudo kiri node enable --yes
```

`kiri node enable` writes `node = true` in `/etc/kiri/cri.toml` and installs the systemd drop-in (`/etc/systemd/system/kiri.service.d/node.conf`) setting `KillMode=process`, `RestartPreventExitStatus=78`, and `ManagedOOMPreference=omit`, so per-pod `kiri-keeper` processes survive daemon upgrades and restarts without restarting running pods.

4. Point kubelet (`kubeadm`, `k3s`, or standalone kubelet) at Kiri's CRI socket:

- **k3s**: `k3s server --container-runtime-endpoint=unix:///run/kiri/cri.sock`
- **kubeadm**: `kubeadm init --cri-socket=unix:///run/kiri/cri.sock` (or `criSocket: unix:///run/kiri/cri.sock` in `InitConfiguration`/`JoinConfiguration`)

Verify runtime readiness and advertised features:

```sh
sudo crictl -r unix:///run/kiri/cri.sock info
```

## Supported Kubernetes CRI Features (Tested Through Kubernetes 1.37)

- **Per-pod keepers (`kiri-keeper`)**: Each pod runs under an isolated keeper process with `CLONE_PIDFD` process tracking, zero-allocation CRI log streaming, and daemon restart adoption with zero pod restarts.
- **CNI networking**: Full CNI v0.3.1 through v1.0.0 lifecycle (`ADD`, `DEL`, `CHECK`, `STATUS`, `GC`, `VERSION`), dual-stack IPv4/IPv6, `portMappings`, bandwidth annotations, and Cilium/Calico/Flannel compatibility.
- **Systemd cgroup v2 driver**: Transient systemd scopes per container and pod sandbox (`cgroup_parent`, `cpu`, `memory`, `pids`, `oom_score_adj`, `cpuset.cpus`, `cpuset.mems`, and `hugetlb.<size>.max`).
- **User Namespaces (`hostUsers: false`, KEP-127)**:
  - Advertised via `RuntimeHandlerFeatures.user_namespaces: true` when the host kernel supports `open_tree`, `move_mount`, and `mount_setattr(MOUNT_ATTR_IDMAP)`.
  - Zero-copy ID-mapped overlayfs lower layers (`MOUNT_ATTR_IDMAP`), container-owned `upper`/`work`, ID-mapped volume bind mounts (`uid_mappings`/`gid_mappings`), and `exec` into user-namespace containers.
  - Refuses privileged containers, `hostPID`, and `hostIPC` inside user-namespace pods.
- **Recursive Read-Only Mounts (`recursiveReadOnly: Enabled`, KEP-3857)**:
  - Advertised via `RuntimeHandlerFeatures.recursive_read_only_mounts: true` and enforced with `mount_setattr(MOUNT_ATTR_RDONLY, AT_RECURSIVE)`.
- **Supplemental Groups Policy (`Merge` and `Strict`, KEP-3619)**:
  - Resolves effective `ContainerStatus.User.Linux` (`uid`, `gid`, `supplemental_groups`) from image `/etc/passwd` and `/etc/group`.
- **Container Device Interface (CDI `cdi_devices`)**:
  - Loads JSON CDI specs from `/etc/cdi` and `/var/run/cdi` (override with `KIRI_CDI_SPEC_DIRS`), merges spec-level and device-level environment variables, device nodes, bind mounts, and `additionalGids` from both `cdi_devices` and `cdi.k8s.io/*` annotations.
  - Rejects world-writable CDI directories/files and refuses host-executed CDI hooks by policy.
- **Devices and CSI raw block volumes**: Supports renamed device paths and unprivileged CSI raw block volumes under `/var/lib/kubelet/`.
- **Mandatory Access Control (AppArmor and SELinux)**:
  - **AppArmor** (Ubuntu/Debian): Loads `kiri-default` and honors CRI `RuntimeDefault`, `Unconfined`, and `Localhost` profiles.
  - **SELinux Enforcing** (Fedora/RHEL/Rocky with `container-selinux`): Assigns unique MCS pairs per pod sandbox, inherits the pod MCS context across all containers in a pod, supports `:Z` / `selinux_relabel` with `EROFS` tolerance on read-only mounts, skips `:Z` relabeling for unconfined privileged containers, and automatically labels unpacked lower layers under `/var/lib/kiri/layers` with `system_u:object_r:container_ro_file_t:s0`.
- **Seccomp**: Enforces Kiri's host-boundary filter (blocking `io_uring`, `AF_VSOCK`, and foreign-architecture syscalls) on all containers, plus Docker-compatible `RuntimeDefault` and trusted `seccomp_root` `Localhost` profiles.

## Validation

Run the official CRI conformance suite (`critest v1.37.0`) on a Linux host with Kiri running in node mode:

```sh
sudo bash tests/cri/critest.sh
```
