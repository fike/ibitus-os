// SPDX-License-Identifier: Apache-2.0
//! Bounded, symlink-safe hardware inventory and NUMA topology probing (`quatiara#9`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use quatiara::v0::{
    CpuInfo, GetHardwareInventoryResponse, GetTopologyResponse, NicHardwareInfo, NumaDistance,
    NumaNodeTopology, NvmeDeviceInfo, PciDeviceInfo, SmbiosInfo,
};

const MAX_SYSFS_TEXT_BYTES: usize = 64 * 1024;
const MAX_PROC_TEXT_BYTES: usize = 1024 * 1024;
const SECTOR_SIZE_BYTES: u64 = 512;

fn read_bounded_text(path: &Path, max_bytes: usize) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let limit = u64::try_from(max_bytes).unwrap_or(65_536);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).trim().to_owned())
}

fn read_trimmed(path: &Path) -> String {
    read_bounded_text(path, MAX_SYSFS_TEXT_BYTES).unwrap_or_default()
}

fn read_symlink_basename(path: &Path) -> String {
    fs::read_link(path)
        .ok()
        .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

fn parse_numa_node(path: &Path) -> u32 {
    read_bounded_text(path, 64)
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&n| n >= 0)
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

fn read_smbios(sysroot: &Path) -> SmbiosInfo {
    let dmi = sysroot.join("sys/class/dmi/id");
    SmbiosInfo {
        manufacturer: read_trimmed(&dmi.join("sys_vendor")),
        product_name: read_trimmed(&dmi.join("product_name")),
        serial_number: read_trimmed(&dmi.join("product_serial")),
        bios_version: read_trimmed(&dmi.join("bios_version")),
        board_name: read_trimmed(&dmi.join("board_name")),
    }
}

fn discover_numa_node_ids(sysroot: &Path) -> Vec<u32> {
    let node_dir = sysroot.join("sys/devices/system/node");
    let Ok(entries) = fs::read_dir(node_dir) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(rest) = name.strip_prefix("node")
            && let Ok(id) = rest.parse::<u32>()
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn parse_cpu_info(sysroot: &Path, numa_node_count: u32) -> CpuInfo {
    let raw =
        read_bounded_text(&sysroot.join("proc/cpuinfo"), MAX_PROC_TEXT_BYTES).unwrap_or_default();
    let mut model_name = String::new();
    let mut logical_cpus = 0u32;
    let mut sockets = BTreeSet::new();
    let mut physical_pairs = BTreeSet::new();
    let mut cur_phys = 0u32;
    let mut cur_core: Option<u32> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "processor" => {
                if let Some(core) = cur_core.take() {
                    physical_pairs.insert((cur_phys, core));
                }
                logical_cpus = logical_cpus.saturating_add(1);
            }
            "model name" if model_name.is_empty() => {
                model_name = val.to_owned();
            }
            "physical id" => {
                if let Ok(p) = val.parse::<u32>() {
                    cur_phys = p;
                    sockets.insert(p);
                }
            }
            "core id" => {
                if let Ok(c) = val.parse::<u32>() {
                    cur_core = Some(c);
                }
            }
            _ => {}
        }
    }
    if let Some(core) = cur_core.take() {
        physical_pairs.insert((cur_phys, core));
    }

    let physical_cores = u32::try_from(physical_pairs.len())
        .unwrap_or(logical_cpus)
        .max(if logical_cpus > 0 && physical_pairs.is_empty() {
            logical_cpus
        } else {
            0
        });
    let socket_count = u32::try_from(sockets.len())
        .unwrap_or(1)
        .max(u32::from(logical_cpus > 0 && sockets.is_empty()));

    CpuInfo {
        model_name,
        logical_cpus,
        physical_cores,
        sockets: socket_count,
        numa_nodes: numa_node_count.max(u32::from(logical_cpus > 0)),
    }
}

fn parse_meminfo_bytes(raw: &str, key_prefix: &str) -> u64 {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key_prefix)
            && let Some(num_str) = rest.split_whitespace().next()
            && let Ok(kib) = num_str.parse::<u64>()
        {
            return kib.saturating_mul(1024);
        }
    }
    0
}

fn read_pci_devices(sysroot: &Path) -> Vec<PciDeviceInfo> {
    let pci_root = sysroot.join("sys/bus/pci/devices");
    let Ok(entries) = fs::read_dir(pci_root) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let address = entry.file_name().to_string_lossy().into_owned();
        let class_code = read_trimmed(&path.join("class"));
        let is_gpu = class_code.to_ascii_lowercase().starts_with("0x03");
        devices.push(PciDeviceInfo {
            address,
            vendor_id: read_trimmed(&path.join("vendor")),
            device_id: read_trimmed(&path.join("device")),
            class_code,
            driver: read_symlink_basename(&path.join("driver")),
            numa_node: parse_numa_node(&path.join("numa_node")),
            is_gpu,
            model_name: read_trimmed(&path.join("label")),
        });
    }
    devices.sort_by(|a, b| a.address.cmp(&b.address));
    devices
}

fn read_nics(sysroot: &Path) -> Vec<NicHardwareInfo> {
    let net_root = sysroot.join("sys/class/net");
    let Ok(entries) = fs::read_dir(net_root) else {
        return Vec::new();
    };
    let mut nics = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let path = entry.path();
        let dev_dir = path.join("device");
        let speed_mbps = read_bounded_text(&path.join("speed"), 64)
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&v| v > 0)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let sriov_total_vfs = read_bounded_text(&dev_dir.join("sriov_totalvfs"), 64)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let sriov_num_vfs = read_bounded_text(&dev_dir.join("sriov_numvfs"), 64)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        nics.push(NicHardwareInfo {
            name,
            pci_address: read_symlink_basename(&dev_dir),
            mac_address: read_trimmed(&path.join("address")),
            speed_mbps,
            link_up: read_trimmed(&path.join("operstate")) == "up",
            sriov_total_vfs,
            sriov_num_vfs,
            numa_node: parse_numa_node(&dev_dir.join("numa_node")),
        });
    }
    nics.sort_by(|a, b| a.name.cmp(&b.name));
    nics
}

fn read_nvme_devices(sysroot: &Path) -> Vec<NvmeDeviceInfo> {
    let nvme_root = sysroot.join("sys/class/nvme");
    let Ok(entries) = fs::read_dir(nvme_root) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let controller_name = entry.file_name().to_string_lossy().into_owned();
        if !controller_name.starts_with("nvme") {
            continue;
        }
        let path = entry.path();
        let dev_dir = path.join("device");
        let pci_address = {
            let from_addr = read_trimmed(&path.join("address"));
            if from_addr.is_empty() {
                read_symlink_basename(&dev_dir)
            } else {
                from_addr
            }
        };
        let mut namespace_count = 0u32;
        let mut capacity_bytes = 0u64;
        let ns_prefix = format!("{controller_name}n");
        if let Ok(children) = fs::read_dir(&path) {
            for child in children.flatten() {
                let cname = child.file_name().to_string_lossy().into_owned();
                if cname.starts_with(&ns_prefix) {
                    namespace_count = namespace_count.saturating_add(1);
                    if let Some(sectors) = read_bounded_text(&child.path().join("size"), 64)
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        capacity_bytes = capacity_bytes
                            .saturating_add(sectors.saturating_mul(SECTOR_SIZE_BYTES));
                    }
                }
            }
        }
        devices.push(NvmeDeviceInfo {
            controller_name,
            pci_address,
            model: read_trimmed(&path.join("model")),
            firmware_version: read_trimmed(&path.join("firmware_rev")),
            serial: read_trimmed(&path.join("serial")),
            capacity_bytes,
            namespace_count,
            numa_node: parse_numa_node(&dev_dir.join("numa_node")),
        });
    }
    devices.sort_by(|a, b| a.controller_name.cmp(&b.controller_name));
    devices
}

/// Parses a Linux `cpulist` string (e.g. `"0-3,8,10-11"`) into sorted unique CPU IDs.
#[must_use]
pub fn parse_cpulist(raw: &str) -> Vec<u32> {
    let mut ids = BTreeSet::new();
    for part in raw.trim().split(',') {
        let seg = part.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = seg.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u32>(), end_s.trim().parse::<u32>())
                && start <= end
                && end.saturating_sub(start) <= 4096
            {
                for id in start..=end {
                    ids.insert(id);
                }
            }
        } else if let Ok(id) = seg.parse::<u32>() {
            ids.insert(id);
        }
    }
    ids.into_iter().collect()
}

/// Probes SMBIOS, CPU, memory, PCI/GPU, NIC/SR-IOV, and NVMe hardware inventory under `sysroot`.
#[must_use]
pub fn probe_hardware_inventory(sysroot: &Path) -> GetHardwareInventoryResponse {
    let node_ids = discover_numa_node_ids(sysroot);
    let node_count = u32::try_from(node_ids.len()).unwrap_or(0);
    let mem_raw =
        read_bounded_text(&sysroot.join("proc/meminfo"), MAX_SYSFS_TEXT_BYTES).unwrap_or_default();
    GetHardwareInventoryResponse {
        smbios: Some(read_smbios(sysroot)),
        cpu: Some(parse_cpu_info(sysroot, node_count)),
        memory_total_bytes: parse_meminfo_bytes(&mem_raw, "MemTotal:"),
        pci_devices: read_pci_devices(sysroot),
        nics: read_nics(sysroot),
        nvme_devices: read_nvme_devices(sysroot),
    }
}

/// Probes NUMA node CPUs, memory, distance matrix, and PCI device locality under `sysroot`.
#[must_use]
pub fn probe_numa_topology(sysroot: &Path) -> GetTopologyResponse {
    let node_ids = discover_numa_node_ids(sysroot);
    let pci_devices = read_pci_devices(sysroot);
    let mut pci_by_node: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for dev in pci_devices {
        pci_by_node
            .entry(dev.numa_node)
            .or_default()
            .push(dev.address);
    }

    let mut numa_nodes = Vec::with_capacity(node_ids.len());
    for &node_id in &node_ids {
        let dir = sysroot.join(format!("sys/devices/system/node/node{node_id}"));
        let cpu_ids = parse_cpulist(&read_trimmed(&dir.join("cpulist")));
        let mem_raw = read_trimmed(&dir.join("meminfo"));
        let prefix = format!("Node {node_id} MemTotal:");
        let memory_bytes = parse_meminfo_bytes(&mem_raw, &prefix);
        let dist_raw = read_trimmed(&dir.join("distance"));
        let distances = dist_raw
            .split_whitespace()
            .enumerate()
            .filter_map(|(idx, tok)| {
                let target_node = *node_ids.get(idx)?;
                let distance = tok.parse::<u32>().ok()?;
                Some(NumaDistance {
                    target_node,
                    distance,
                })
            })
            .collect();
        let pci_addresses = pci_by_node.remove(&node_id).unwrap_or_default();
        numa_nodes.push(NumaNodeTopology {
            node_id,
            cpu_ids,
            memory_bytes,
            distances,
            pci_addresses,
        });
    }
    GetTopologyResponse { numa_nodes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn probes_full_synthetic_hardware_inventory_and_numa_topology() {
        let dir = tempdir().unwrap();
        let r = dir.path();

        write_file(&r.join("sys/class/dmi/id/sys_vendor"), "IbitusLab\n");
        write_file(&r.join("sys/class/dmi/id/product_name"), "Node-X1\n");
        write_file(&r.join("sys/class/dmi/id/product_serial"), "SN-001\n");
        write_file(&r.join("sys/class/dmi/id/bios_version"), "1.2.3\n");
        write_file(&r.join("sys/class/dmi/id/board_name"), "MB-42\n");
        write_file(
            &r.join("proc/cpuinfo"),
            "processor\t: 0\nmodel name\t: Test EPYC\nphysical id\t: 0\ncore id\t\t: 0\n\
             processor\t: 1\nmodel name\t: Test EPYC\nphysical id\t: 0\ncore id\t\t: 0\n\
             processor\t: 2\nmodel name\t: Test EPYC\nphysical id\t: 1\ncore id\t\t: 0\n",
        );
        write_file(&r.join("proc/meminfo"), "MemTotal:       16384 kB\n");

        // PCI GPU on node 1 and NIC on node 0.
        let gpu = r.join("sys/bus/pci/devices/0000:81:00.0");
        write_file(&gpu.join("vendor"), "0x10de\n");
        write_file(&gpu.join("device"), "0x2684\n");
        write_file(&gpu.join("class"), "0x030000\n");
        write_file(&gpu.join("numa_node"), "1\n");
        write_file(&gpu.join("label"), "GPU-0\n");
        symlink("/sys/bus/pci/drivers/vfio-pci", gpu.join("driver")).unwrap();

        let nic_pci = r.join("sys/bus/pci/devices/0000:01:00.0");
        write_file(&nic_pci.join("vendor"), "0x8086\n");
        write_file(&nic_pci.join("device"), "0x1592\n");
        write_file(&nic_pci.join("class"), "0x020000\n");
        write_file(&nic_pci.join("numa_node"), "0\n");
        write_file(&nic_pci.join("sriov_totalvfs"), "64\n");
        write_file(&nic_pci.join("sriov_numvfs"), "8\n");

        let lo = r.join("sys/class/net/lo");
        write_file(&lo.join("operstate"), "unknown\n");
        let eth0 = r.join("sys/class/net/eth0");
        write_file(&eth0.join("address"), "52:54:00:aa:bb:cc\n");
        write_file(&eth0.join("speed"), "25000\n");
        write_file(&eth0.join("operstate"), "up\n");
        symlink(&nic_pci, eth0.join("device")).unwrap();

        // NVMe controller with two namespaces.
        let nvme = r.join("sys/class/nvme/nvme0");
        write_file(&nvme.join("model"), "Ibitus-NVMe\n");
        write_file(&nvme.join("firmware_rev"), "FW99\n");
        write_file(&nvme.join("serial"), "NV-77\n");
        write_file(&nvme.join("address"), "0000:02:00.0\n");
        write_file(&nvme.join("nvme0n1/size"), "2048\n");
        write_file(&nvme.join("nvme0n2/size"), "1024\n");
        write_file(&nvme.join("device/numa_node"), "-1\n");

        // Two NUMA nodes.
        write_file(&r.join("sys/devices/system/node/node0/cpulist"), "0-1\n");
        write_file(
            &r.join("sys/devices/system/node/node0/meminfo"),
            "Node 0 MemTotal: 8192 kB\n",
        );
        write_file(&r.join("sys/devices/system/node/node0/distance"), "10 21\n");

        write_file(&r.join("sys/devices/system/node/node1/cpulist"), "2,4-5\n");
        write_file(
            &r.join("sys/devices/system/node/node1/meminfo"),
            "Node 1 MemTotal: 8192 kB\n",
        );
        write_file(&r.join("sys/devices/system/node/node1/distance"), "21 10\n");

        let inv = probe_hardware_inventory(r);
        assert_eq!(inv.smbios.as_ref().unwrap().manufacturer, "IbitusLab");
        let cpu = inv.cpu.as_ref().unwrap();
        assert_eq!(cpu.logical_cpus, 3);
        assert_eq!(cpu.physical_cores, 2);
        assert_eq!(cpu.sockets, 2);
        assert_eq!(cpu.numa_nodes, 2);
        assert_eq!(inv.memory_total_bytes, 16_384 * 1024);
        assert_eq!(inv.pci_devices.len(), 2);
        assert!(inv.pci_devices[1].is_gpu);
        assert_eq!(inv.pci_devices[1].driver, "vfio-pci");
        assert_eq!(inv.nics.len(), 1);
        assert_eq!(inv.nics[0].speed_mbps, 25_000);
        assert!(inv.nics[0].link_up);
        assert_eq!(inv.nics[0].sriov_total_vfs, 64);
        assert_eq!(inv.nics[0].sriov_num_vfs, 8);
        assert_eq!(inv.nics[0].pci_address, "0000:01:00.0");
        assert_eq!(inv.nvme_devices.len(), 1);
        assert_eq!(inv.nvme_devices[0].namespace_count, 2);
        assert_eq!(inv.nvme_devices[0].capacity_bytes, 3072 * 512);
        assert_eq!(inv.nvme_devices[0].numa_node, 0);

        let topo = probe_numa_topology(r);
        assert_eq!(topo.numa_nodes.len(), 2);
        assert_eq!(topo.numa_nodes[0].cpu_ids, vec![0, 1]);
        assert_eq!(topo.numa_nodes[0].memory_bytes, 8192 * 1024);
        assert_eq!(
            topo.numa_nodes[0].pci_addresses,
            vec!["0000:01:00.0".to_owned()]
        );
        assert_eq!(topo.numa_nodes[1].cpu_ids, vec![2, 4, 5]);
        assert_eq!(topo.numa_nodes[1].distances[0].distance, 21);
        assert_eq!(
            topo.numa_nodes[1].pci_addresses,
            vec!["0000:81:00.0".to_owned()]
        );
    }

    #[test]
    fn handles_missing_sysroot_and_invalid_cpulist_safely() {
        let dir = tempdir().unwrap();
        let inv = probe_hardware_inventory(dir.path());
        assert_eq!(inv.memory_total_bytes, 0);
        assert!(inv.pci_devices.is_empty());
        assert!(inv.nics.is_empty());
        assert!(inv.nvme_devices.is_empty());
        assert!(probe_numa_topology(dir.path()).numa_nodes.is_empty());
        assert_eq!(parse_cpulist(""), Vec::<u32>::new());
        assert_eq!(parse_cpulist("5-2,abc,3,1-2"), vec![1, 2, 3]);
    }
}
