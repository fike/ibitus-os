// SPDX-License-Identifier: Apache-2.0
//! Datacenter L2/L3 `NETLINK_ROUTE` link management (`bonding`, `bridge`, `vrf`, `IFLA_MASTER`,
//! and `RTM_DELLINK`) matching Linux 6.12.121 UAPI definitions (`#31`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SystemRandom, generate};
use ibitus_cotis_rt::dirfs::{fsync_dir, open_dir_nofollow, unlinkat_in_dir};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat, renameat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::netlink::{
    AF_UNSPEC, IFLA_IFNAME, IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_LINKINFO, LinuxNetlinkDriver,
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkDriver, NetlinkError, RTM_NEWLINK,
    RTM_SETLINK, open_route_socket, patch_nlmsg_len, push_nlmsghdr, push_rtattr,
    push_rtattr_nested, send_and_expect_ack, validate_ifindex, validate_netlink_ifname,
};
use crate::service::PisanState;
use crate::sysfs::validate_mtu;
use crate::wg_netlink::ensure_private_pisan_dir;

/// Linux `RTM_DELLINK` message type (`include/uapi/linux/rtnetlink.h`).
pub const RTM_DELLINK: u16 = 17;
/// Linux `IFLA_MASTER` attribute (`u32`, `0` unenslaves; `include/uapi/linux/if_link.h`).
pub const IFLA_MASTER: u16 = 10;

/// Linux `IFLA_BOND_MODE` attribute (`u8`).
pub const IFLA_BOND_MODE: u16 = 1;
/// Linux `IFLA_BOND_MIIMON` attribute (`u32`).
pub const IFLA_BOND_MIIMON: u16 = 3;
/// Linux `IFLA_BOND_XMIT_HASH_POLICY` attribute (`u8`).
pub const IFLA_BOND_XMIT_HASH_POLICY: u16 = 14;
/// Linux `IFLA_BOND_MIN_LINKS` attribute (`u32`).
pub const IFLA_BOND_MIN_LINKS: u16 = 18;
/// Linux `IFLA_BOND_AD_LACP_RATE` attribute (`u8`; valid only for `802.3ad`).
pub const IFLA_BOND_AD_LACP_RATE: u16 = 21;

/// Linux `BOND_MODE_ACTIVEBACKUP` (`include/uapi/linux/if_bonding.h`).
pub const BOND_MODE_ACTIVEBACKUP: u8 = 1;
/// Linux `BOND_MODE_XOR` (`include/uapi/linux/if_bonding.h`).
pub const BOND_MODE_XOR: u8 = 2;
/// Linux `BOND_MODE_8023AD` (`include/uapi/linux/if_bonding.h`).
pub const BOND_MODE_8023AD: u8 = 4;

/// Linux `BOND_XMIT_POLICY_LAYER2`.
pub const BOND_XMIT_POLICY_LAYER2: u8 = 0;
/// Linux `BOND_XMIT_POLICY_LAYER34`.
pub const BOND_XMIT_POLICY_LAYER34: u8 = 1;
/// Linux `BOND_XMIT_POLICY_LAYER23`.
pub const BOND_XMIT_POLICY_LAYER23: u8 = 2;

/// Linux `AD_LACP_SLOW` (`include/net/bond_3ad.h`).
pub const AD_LACP_SLOW: u8 = 0;
/// Linux `AD_LACP_FAST` (`include/net/bond_3ad.h`).
pub const AD_LACP_FAST: u8 = 1;

/// Linux `IFLA_BR_STP_STATE` attribute (`u32`).
pub const IFLA_BR_STP_STATE: u16 = 5;
/// Linux `IFLA_BR_VLAN_FILTERING` attribute (`u8`).
pub const IFLA_BR_VLAN_FILTERING: u16 = 7;

/// Linux `IFLA_VRF_TABLE` attribute (`u32`).
pub const IFLA_VRF_TABLE: u16 = 1;

const RT_TABLE_UNSPEC: u32 = 0;
const RT_TABLE_DEFAULT: u32 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;

const MAX_MIIMON_MS: u32 = 60_000;
const MAX_BOND_MIN_LINKS: u32 = 64;
const MAX_DATACENTER_JSON_BYTES: usize = 1024 * 1024;
const DATACENTER_STATE_FILE: &str = "datacenter.json";

/// Supported Linux bonding modes for datacenter uplinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondMode {
    /// Active/backup failover bonding (`BOND_MODE_ACTIVEBACKUP = 1`).
    ActiveBackup,
    /// Static balance-xor hashing (`BOND_MODE_XOR = 2`).
    BalanceXor,
    /// IEEE 802.3ad LACP dynamic link aggregation (`BOND_MODE_8023AD = 4`).
    Ieee8023ad,
}

impl BondMode {
    /// Returns the Linux `IFLA_BOND_MODE` `u8` value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ActiveBackup => BOND_MODE_ACTIVEBACKUP,
            Self::BalanceXor => BOND_MODE_XOR,
            Self::Ieee8023ad => BOND_MODE_8023AD,
        }
    }
}

/// Supported Linux bonding transmit hash policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondXmitHashPolicy {
    /// Layer 2 MAC hash (`BOND_XMIT_POLICY_LAYER2 = 0`).
    Layer2,
    /// Layer 2+3 MAC+IP hash (`BOND_XMIT_POLICY_LAYER23 = 2`).
    Layer23,
    /// Layer 3+4 IP+port hash (`BOND_XMIT_POLICY_LAYER34 = 1`).
    Layer34,
}

impl BondXmitHashPolicy {
    /// Returns the Linux `IFLA_BOND_XMIT_HASH_POLICY` `u8` value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Layer2 => BOND_XMIT_POLICY_LAYER2,
            Self::Layer23 => BOND_XMIT_POLICY_LAYER23,
            Self::Layer34 => BOND_XMIT_POLICY_LAYER34,
        }
    }
}

/// Typed configuration for a Linux `bonding` interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondConfig {
    /// Aggregation / failover mode.
    pub mode: BondMode,
    /// MII link monitoring interval in milliseconds (`1..=60_000`).
    pub miimon_ms: u32,
    /// Transmit hash policy for `balance-xor` and `802.3ad`.
    pub xmit_hash_policy: BondXmitHashPolicy,
    /// Enable fast LACPDU transmission (`1s`) when `mode == BondMode::Ieee8023ad`.
    pub lacp_rate_fast: bool,
    /// Minimum number of active slave links required for carrier (`0..=64`).
    pub min_links: u32,
}

impl Default for BondConfig {
    fn default() -> Self {
        Self {
            mode: BondMode::Ieee8023ad,
            miimon_ms: 100,
            xmit_hash_policy: BondXmitHashPolicy::Layer34,
            lacp_rate_fast: true,
            min_links: 1,
        }
    }
}

impl BondConfig {
    /// Validates bonding parameters before encoding netlink frames.
    pub fn validate(&self) -> Result<(), NetlinkError> {
        if self.miimon_ms == 0 || self.miimon_ms > MAX_MIIMON_MS {
            return Err(NetlinkError::Malformed(format!(
                "invalid bond miimon_ms {} (must be 1..={MAX_MIIMON_MS})",
                self.miimon_ms
            )));
        }
        if self.min_links > MAX_BOND_MIN_LINKS {
            return Err(NetlinkError::Malformed(format!(
                "invalid bond min_links {} (must be 0..={MAX_BOND_MIN_LINKS})",
                self.min_links
            )));
        }
        Ok(())
    }
}

/// Typed configuration for a Linux `bridge` interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// Enable Spanning Tree Protocol (`IFLA_BR_STP_STATE`).
    pub stp_enabled: bool,
    /// Enable VLAN-aware bridge filtering (`IFLA_BR_VLAN_FILTERING`).
    pub vlan_filtering: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            stp_enabled: false,
            vlan_filtering: true,
        }
    }
}

/// Typed configuration for a Linux `vrf` interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfConfig {
    /// Kernel routing table ID (must not be reserved `0`, `253`, `254`, or `255`).
    pub table_id: u32,
}

impl VrfConfig {
    /// Validates that `table_id` is a non-reserved routing table identifier.
    pub fn validate(&self) -> Result<(), NetlinkError> {
        if matches!(
            self.table_id,
            RT_TABLE_UNSPEC | RT_TABLE_DEFAULT | RT_TABLE_MAIN | RT_TABLE_LOCAL
        ) {
            return Err(NetlinkError::Malformed(format!(
                "reserved VRF routing table id {} (must not be 0, 253, 254, or 255)",
                self.table_id
            )));
        }
        Ok(())
    }
}

/// Datacenter virtual link kind managed by `pisand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DatacenterLinkKind {
    /// Linux `bonding` interface.
    Bond(BondConfig),
    /// Linux `bridge` interface.
    Bridge(BridgeConfig),
    /// Linux `vrf` interface.
    Vrf(VrfConfig),
}

impl DatacenterLinkKind {
    /// Returns the kernel `IFLA_INFO_KIND` string.
    #[must_use]
    pub const fn as_kind_str(&self) -> &'static str {
        match self {
            Self::Bond(_) => "bond",
            Self::Bridge(_) => "bridge",
            Self::Vrf(_) => "vrf",
        }
    }
}

/// Full declarative specification for a datacenter bond, bridge, or VRF link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatacenterLinkSpec {
    /// Kernel interface name (`1..=15` ASCII chars).
    pub name: String,
    /// MTU (`0` to keep kernel default, or `576..=9000`; `>= 1280` when IPv6 addresses are set).
    pub mtu: u32,
    /// Desired `IFF_UP` administrative state.
    pub admin_up: bool,
    /// Virtual link type and parameters.
    pub kind: DatacenterLinkKind,
    /// Subordinate interfaces to enslave to this link.
    pub slaves: Vec<String>,
    /// Optional master interface (e.g. a VRF) to enslave this link into.
    pub master: Option<String>,
    /// IPv4/IPv6 CIDR addresses to attach after creation.
    pub cidrs: Vec<(IpAddr, u8)>,
}

impl DatacenterLinkSpec {
    /// Validates interface naming, MTU, inner config, slave uniqueness, and CIDR prefixes.
    pub fn validate(&self) -> Result<(), String> {
        validate_netlink_ifname(&self.name).map_err(|e| e.to_string())?;
        validate_mtu(self.mtu).map_err(|e| e.to_string())?;
        match &self.kind {
            DatacenterLinkKind::Bond(cfg) => cfg.validate().map_err(|e| e.to_string())?,
            DatacenterLinkKind::Bridge(_) => {}
            DatacenterLinkKind::Vrf(cfg) => cfg.validate().map_err(|e| e.to_string())?,
        }
        let mut seen = BTreeSet::new();
        for slave in &self.slaves {
            validate_netlink_ifname(slave).map_err(|e| e.to_string())?;
            if slave == &self.name {
                return Err(format!("interface '{}' cannot enslave itself", self.name));
            }
            if !seen.insert(slave.as_str()) {
                return Err(format!(
                    "duplicate slave interface '{slave}' for '{}'",
                    self.name
                ));
            }
        }
        if let Some(master) = &self.master {
            validate_netlink_ifname(master).map_err(|e| e.to_string())?;
            if master == &self.name {
                return Err(format!(
                    "interface '{}' cannot be its own master",
                    self.name
                ));
            }
        }
        for &(ip, prefix) in &self.cidrs {
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => {
                    if self.mtu != 0 && self.mtu < 1280 {
                        return Err(format!(
                            "IPv6 address '{ip}/{prefix}' requires MTU >= 1280 (got {})",
                            self.mtu
                        ));
                    }
                    128
                }
            };
            if prefix == 0 || prefix > max_prefix {
                return Err(format!(
                    "invalid interface prefix '/{prefix}' for '{ip}' (must be 1..={max_prefix})"
                ));
            }
        }
        Ok(())
    }
}

/// Persisted record of an applied datacenter link in `<state_dir>/pisan/datacenter.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedDatacenterLink {
    /// Interface name.
    pub name: String,
    /// Kernel `IFLA_INFO_KIND` (`"bond"`, `"bridge"`, or `"vrf"`).
    pub kind: String,
    /// Assigned kernel `ifindex`.
    pub ifindex: u32,
    /// Configured MTU (`0` if unchanged).
    pub mtu: u32,
    /// Desired `IFF_UP` administrative state.
    pub admin_up: bool,
    /// Enslaved subordinate interfaces.
    pub slaves: Vec<String>,
    /// Optional master interface name.
    pub master: Option<String>,
    /// Applied CIDR addresses rendered as `"ip/prefix"`.
    pub cidrs: Vec<String>,
}

fn push_newlink_header(pkt: &mut Vec<u8>, seq: u32, name: &str) -> Result<(), NetlinkError> {
    validate_netlink_ifname(name)?;
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    push_nlmsghdr(pkt, 0, RTM_NEWLINK, flags, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&0i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    let mut name_bytes = name.as_bytes().to_vec();
    name_bytes.push(0);
    push_rtattr(pkt, IFLA_IFNAME, &name_bytes)
}

/// Builds an `RTM_NEWLINK` request creating a Linux `bonding` interface.
///
/// `IFLA_BOND_AD_LACP_RATE` is emitted only when `config.mode == BondMode::Ieee8023ad` because
/// Linux returns `-EINVAL` for LACP attributes on non-802.3ad bonds.
pub fn build_rtm_newlink_bond_request(
    seq: u32,
    name: &str,
    config: &BondConfig,
) -> Result<Vec<u8>, NetlinkError> {
    config.validate()?;
    let mut pkt = Vec::with_capacity(128);
    push_newlink_header(&mut pkt, seq, name)?;
    push_rtattr_nested(&mut pkt, IFLA_LINKINFO, |nested| {
        push_rtattr(nested, IFLA_INFO_KIND, b"bond\0")?;
        push_rtattr_nested(nested, IFLA_INFO_DATA, |data| {
            push_rtattr(data, IFLA_BOND_MODE, &[config.mode.as_u8()])?;
            push_rtattr(data, IFLA_BOND_MIIMON, &config.miimon_ms.to_ne_bytes())?;
            push_rtattr(
                data,
                IFLA_BOND_XMIT_HASH_POLICY,
                &[config.xmit_hash_policy.as_u8()],
            )?;
            push_rtattr(data, IFLA_BOND_MIN_LINKS, &config.min_links.to_ne_bytes())?;
            if config.mode == BondMode::Ieee8023ad {
                let lacp_rate = if config.lacp_rate_fast {
                    AD_LACP_FAST
                } else {
                    AD_LACP_SLOW
                };
                push_rtattr(data, IFLA_BOND_AD_LACP_RATE, &[lacp_rate])?;
            }
            Ok(())
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_NEWLINK` request creating a Linux `bridge` interface.
pub fn build_rtm_newlink_bridge_request(
    seq: u32,
    name: &str,
    config: &BridgeConfig,
) -> Result<Vec<u8>, NetlinkError> {
    let mut pkt = Vec::with_capacity(112);
    push_newlink_header(&mut pkt, seq, name)?;
    let stp_state: u32 = u32::from(config.stp_enabled);
    let vlan_filtering: u8 = u8::from(config.vlan_filtering);
    push_rtattr_nested(&mut pkt, IFLA_LINKINFO, |nested| {
        push_rtattr(nested, IFLA_INFO_KIND, b"bridge\0")?;
        push_rtattr_nested(nested, IFLA_INFO_DATA, |data| {
            push_rtattr(data, IFLA_BR_STP_STATE, &stp_state.to_ne_bytes())?;
            push_rtattr(data, IFLA_BR_VLAN_FILTERING, &[vlan_filtering])
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_NEWLINK` request creating a Linux `vrf` interface bound to `config.table_id`.
pub fn build_rtm_newlink_vrf_request(
    seq: u32,
    name: &str,
    config: &VrfConfig,
) -> Result<Vec<u8>, NetlinkError> {
    config.validate()?;
    let mut pkt = Vec::with_capacity(96);
    push_newlink_header(&mut pkt, seq, name)?;
    push_rtattr_nested(&mut pkt, IFLA_LINKINFO, |nested| {
        push_rtattr(nested, IFLA_INFO_KIND, b"vrf\0")?;
        push_rtattr_nested(nested, IFLA_INFO_DATA, |data| {
            push_rtattr(data, IFLA_VRF_TABLE, &config.table_id.to_ne_bytes())
        })
    })?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_SETLINK` request setting `IFLA_MASTER` (`0` unenslaves the subordinate link).
pub fn build_rtm_setlink_master_request(
    seq: u32,
    slave_ifindex: u32,
    master_ifindex: u32,
) -> Result<Vec<u8>, NetlinkError> {
    let slave_i32 = validate_ifindex(slave_ifindex)?;
    if master_ifindex != 0 {
        let _ = validate_ifindex(master_ifindex)?;
        if slave_ifindex == master_ifindex {
            return Err(NetlinkError::Malformed(format!(
                "ifindex {slave_ifindex} cannot be its own master"
            )));
        }
    }
    let mut pkt = Vec::with_capacity(48);
    push_nlmsghdr(&mut pkt, 0, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&slave_i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    push_rtattr(&mut pkt, IFLA_MASTER, &master_ifindex.to_ne_bytes())?;
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

/// Builds an `RTM_DELLINK` request deleting the interface identified by `ifindex`.
pub fn build_rtm_dellink_request(seq: u32, ifindex: u32) -> Result<Vec<u8>, NetlinkError> {
    let ifindex_i32 = validate_ifindex(ifindex)?;
    let mut pkt = Vec::with_capacity(32);
    push_nlmsghdr(&mut pkt, 0, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    pkt.extend_from_slice(&[AF_UNSPEC, 0, 0, 0]);
    pkt.extend_from_slice(&ifindex_i32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    pkt.extend_from_slice(&0u32.to_ne_bytes());
    patch_nlmsg_len(&mut pkt)?;
    Ok(pkt)
}

fn create_typed_link(
    driver: &LinuxNetlinkDriver,
    name: &str,
    expected_kind: &str,
    req: &[u8],
    seq: u32,
) -> Result<u32, NetlinkError> {
    let fd = open_route_socket()?;
    let eexist = Errno::EXIST.raw_os_error().saturating_neg();
    if let Err(err) = send_and_expect_ack(&fd, req, seq)
        && !matches!(err, NetlinkError::KernelErrno(code) if code == eexist)
    {
        return Err(err);
    }
    let details = driver.get_link_details(name)?.ok_or_else(|| {
        NetlinkError::Malformed(format!(
            "{expected_kind} link '{name}' missing after RTM_NEWLINK"
        ))
    })?;
    if details.kind.as_deref() != Some(expected_kind) {
        return Err(NetlinkError::Malformed(format!(
            "existing interface '{name}' has link kind '{}', expected '{expected_kind}'",
            details.kind.unwrap_or_else(|| "none".to_owned())
        )));
    }
    Ok(details.ifindex)
}

pub(crate) fn linux_create_bond_link(
    driver: &LinuxNetlinkDriver,
    name: &str,
    config: &BondConfig,
) -> Result<u32, NetlinkError> {
    let seq = 80u32;
    let req = build_rtm_newlink_bond_request(seq, name, config)?;
    create_typed_link(driver, name, "bond", &req, seq)
}

pub(crate) fn linux_create_bridge_link(
    driver: &LinuxNetlinkDriver,
    name: &str,
    config: &BridgeConfig,
) -> Result<u32, NetlinkError> {
    let seq = 81u32;
    let req = build_rtm_newlink_bridge_request(seq, name, config)?;
    create_typed_link(driver, name, "bridge", &req, seq)
}

pub(crate) fn linux_create_vrf_link(
    driver: &LinuxNetlinkDriver,
    name: &str,
    config: &VrfConfig,
) -> Result<u32, NetlinkError> {
    let seq = 82u32;
    let req = build_rtm_newlink_vrf_request(seq, name, config)?;
    create_typed_link(driver, name, "vrf", &req, seq)
}

pub(crate) fn linux_enslave_link(
    slave_ifindex: u32,
    master_ifindex: u32,
    down_before_enslave: bool,
) -> Result<(), NetlinkError> {
    let fd = open_route_socket()?;
    if down_before_enslave && master_ifindex != 0 {
        let down_seq = 83u32;
        let down_req =
            crate::netlink::build_rtm_setlink_request(down_seq, slave_ifindex, 0, Some(false))?;
        send_and_expect_ack(&fd, &down_req, down_seq)?;
    }
    let master_seq = 84u32;
    let master_req = build_rtm_setlink_master_request(master_seq, slave_ifindex, master_ifindex)?;
    send_and_expect_ack(&fd, &master_req, master_seq)
}

pub(crate) fn linux_delete_link(ifindex: u32) -> Result<(), NetlinkError> {
    let fd = open_route_socket()?;
    let seq = 85u32;
    let req = build_rtm_dellink_request(seq, ifindex)?;
    let enodev = Errno::NODEV.raw_os_error().saturating_neg();
    match send_and_expect_ack(&fd, &req, seq) {
        Ok(()) => Ok(()),
        Err(NetlinkError::KernelErrno(code)) if code == enodev => Ok(()),
        Err(err) => Err(err),
    }
}

fn resolve_ifindex(state: &PisanState, name: &str) -> Result<u32, String> {
    if let Some((idx, _)) = state
        .netlink
        .get_link_info(name)
        .map_err(|e| format!("get_link_info('{name}'): {e}"))?
    {
        return Ok(idx);
    }
    let sysfs_ifindex = state.sys_net_root.join(name).join("ifindex");
    let raw = std::fs::read_to_string(&sysfs_ifindex).map_err(|e| {
        format!(
            "interface '{name}' not found ({}): {e}",
            sysfs_ifindex.display()
        )
    })?;
    let parsed: u32 = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid ifindex for '{name}': {e}"))?;
    let _ = validate_ifindex(parsed).map_err(|e| e.to_string())?;
    Ok(parsed)
}

fn datacenter_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("pisan").join(DATACENTER_STATE_FILE)
}

fn load_datacenter_map(
    state_dir: &Path,
) -> Result<BTreeMap<String, AppliedDatacenterLink>, String> {
    let path = datacenter_state_path(state_dir);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let dir_fd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(format!("open '{}': {err}", parent.display())),
    };
    let fd = match openat(
        &dir_fd,
        DATACENTER_STATE_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(BTreeMap::new()),
        Err(err) => {
            return Err(format!(
                "open '{}': {}",
                path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ));
        }
    };
    let st = fstat(&fd).map_err(|e| {
        format!(
            "fstat '{}': {}",
            path.display(),
            std::io::Error::from_raw_os_error(e.raw_os_error())
        )
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let max_u64 = u64::try_from(MAX_DATACENTER_JSON_BYTES).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(format!(
            "'{}' exceeds {MAX_DATACENTER_JSON_BYTES} bytes",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    File::from(fd)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read '{}': {e}", path.display()))?;
    if raw.len() > MAX_DATACENTER_JSON_BYTES {
        return Err(format!(
            "'{}' exceeds {MAX_DATACENTER_JSON_BYTES} bytes",
            path.display()
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| format!("parse '{}': {e}", path.display()))
}

fn save_datacenter_map(
    state_dir: &Path,
    map: &BTreeMap<String, AppliedDatacenterLink>,
) -> Result<(), String> {
    let mut encoded = serde_json::to_vec_pretty(map).map_err(|e| e.to_string())?;
    encoded.push(b'\n');
    if encoded.len() > MAX_DATACENTER_JSON_BYTES {
        return Err(format!(
            "datacenter state exceeds {MAX_DATACENTER_JSON_BYTES} bytes"
        ));
    }
    let pisan_dir = state_dir.join("pisan");
    ensure_private_pisan_dir(&pisan_dir)?;
    let dir_fd = open_dir_nofollow(&pisan_dir).map_err(|e| e.to_string())?;
    let rand_bytes = generate::<[u8; 4]>(&SystemRandom::new())
        .map_err(|_| "CSPRNG failure generating temp suffix".to_owned())?;
    let hex: String = rand_bytes
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let tmp_name = format!(".{DATACENTER_STATE_FILE}.{}.{hex}.tmp", std::process::id());
    let mode = Mode::from_raw_mode(0o600);
    let fd = openat(
        &dir_fd,
        tmp_name.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())?;
    let write_res = fchmod(&fd, mode)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
        .and_then(|()| {
            let mut f = File::from(fd);
            f.write_all(&encoded).and_then(|()| f.sync_all())
        });
    if let Err(err) = write_res {
        let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
        return Err(err.to_string());
    }
    if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, DATACENTER_STATE_FILE) {
        let _ = unlinkat_in_dir(dir_fd.as_fd(), std::ffi::OsStr::new(&tmp_name), false);
        return Err(std::io::Error::from_raw_os_error(err.raw_os_error()).to_string());
    }
    fsync_dir(dir_fd.as_fd()).map_err(|e| e.to_string())
}

/// Loads persisted datacenter links from `<state_dir>/pisan/datacenter.json`.
pub fn load_datacenter_links(state_dir: &Path) -> Result<Vec<AppliedDatacenterLink>, String> {
    Ok(load_datacenter_map(state_dir)?.into_values().collect())
}

/// Validates, creates, enslaves, configures, and persists a datacenter bond, bridge, or VRF link.
pub fn apply_datacenter_link(
    state: &PisanState,
    spec: &DatacenterLinkSpec,
) -> Result<AppliedDatacenterLink, String> {
    let (applied, _created) = apply_datacenter_link_with_created(state, spec)?;
    Ok(applied)
}

pub(crate) fn apply_datacenter_link_with_created(
    state: &PisanState,
    spec: &DatacenterLinkSpec,
) -> Result<(AppliedDatacenterLink, bool), String> {
    spec.validate()?;
    let _guard = state
        .lock
        .lock()
        .map_err(|_| "pisand state lock poisoned".to_owned())?;

    let existed_before = state
        .netlink
        .get_link_info(&spec.name)
        .ok()
        .flatten()
        .is_some();
    let ifindex = match &spec.kind {
        DatacenterLinkKind::Bond(cfg) => state.netlink.create_bond_link(&spec.name, cfg),
        DatacenterLinkKind::Bridge(cfg) => state.netlink.create_bridge_link(&spec.name, cfg),
        DatacenterLinkKind::Vrf(cfg) => state.netlink.create_vrf_link(&spec.name, cfg),
    }
    .map_err(|e| format!("create {} '{}': {e}", spec.kind.as_kind_str(), spec.name))?;

    let mut enslaved_slaves: Vec<u32> = Vec::new();
    let mut master_enslaved = false;
    let rollback = |master_enslaved: bool, enslaved_slaves: &[u32]| {
        if master_enslaved {
            let _ = state.netlink.enslave_link(ifindex, 0, false);
        }
        for &slave_idx in enslaved_slaves {
            let _ = state.netlink.enslave_link(slave_idx, 0, false);
        }
        if !existed_before {
            let _ = state.netlink.delete_link(ifindex);
        }
    };

    let down_before_enslave = matches!(spec.kind, DatacenterLinkKind::Bond(_));
    for slave in &spec.slaves {
        let slave_ifindex = match resolve_ifindex(state, slave) {
            Ok(idx) => idx,
            Err(err) => {
                rollback(master_enslaved, &enslaved_slaves);
                return Err(err);
            }
        };
        if let Err(e) = state
            .netlink
            .enslave_link(slave_ifindex, ifindex, down_before_enslave)
        {
            rollback(master_enslaved, &enslaved_slaves);
            return Err(format!("enslave '{slave}' -> '{}': {e}", spec.name));
        }
        enslaved_slaves.push(slave_ifindex);
    }

    if let Some(master_name) = &spec.master {
        let master_ifindex = match resolve_ifindex(state, master_name) {
            Ok(idx) => idx,
            Err(err) => {
                rollback(master_enslaved, &enslaved_slaves);
                return Err(err);
            }
        };
        if let Err(e) = state.netlink.enslave_link(ifindex, master_ifindex, false) {
            rollback(master_enslaved, &enslaved_slaves);
            return Err(format!(
                "enslave '{}' -> master '{master_name}': {e}",
                spec.name
            ));
        }
        master_enslaved = true;
    }

    if let Err(e) =
        state
            .netlink
            .apply_interface(ifindex, spec.mtu, Some(spec.admin_up), &spec.cidrs)
    {
        rollback(master_enslaved, &enslaved_slaves);
        return Err(format!("configure '{}': {e}", spec.name));
    }

    let applied = AppliedDatacenterLink {
        name: spec.name.clone(),
        kind: spec.kind.as_kind_str().to_owned(),
        ifindex,
        mtu: spec.mtu,
        admin_up: spec.admin_up,
        slaves: spec.slaves.clone(),
        master: spec.master.clone(),
        cidrs: spec
            .cidrs
            .iter()
            .map(|(ip, prefix)| format!("{ip}/{prefix}"))
            .collect(),
    };
    let save_res = (|| -> Result<(), String> {
        let mut map = load_datacenter_map(&state.state_dir)?;
        map.insert(applied.name.clone(), applied.clone());
        save_datacenter_map(&state.state_dir, &map)
    })();
    if let Err(err) = save_res {
        rollback(master_enslaved, &enslaved_slaves);
        return Err(err);
    }
    Ok((applied, !existed_before))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_attr_payload(mut buf: &[u8], target_type: u16) -> Option<&[u8]> {
        while buf.len() >= 4 {
            let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
            let rtype = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3FFF;
            if len < 4 || len > buf.len() {
                return None;
            }
            if rtype == target_type {
                return Some(&buf[4..len]);
            }
            let step = len.checked_add(3)? & !3;
            if step >= buf.len() {
                break;
            }
            buf = &buf[step..];
        }
        None
    }

    fn extract_info_data(pkt: &[u8]) -> Option<&[u8]> {
        let linkinfo = find_attr_payload(&pkt[32..], IFLA_LINKINFO)?;
        find_attr_payload(linkinfo, IFLA_INFO_DATA)
    }

    #[test]
    fn bond_encoder_uses_exact_uapi_types_and_omits_lacp_for_non_8023ad() {
        let lacp_cfg = BondConfig {
            mode: BondMode::Ieee8023ad,
            miimon_ms: 100,
            xmit_hash_policy: BondXmitHashPolicy::Layer34,
            lacp_rate_fast: true,
            min_links: 2,
        };
        let pkt = build_rtm_newlink_bond_request(1, "bond0", &lacp_cfg).unwrap();
        assert_eq!(u16::from_ne_bytes([pkt[4], pkt[5]]), RTM_NEWLINK);
        assert!(pkt.windows(5).any(|w| w == b"bond\0"));
        let data = extract_info_data(&pkt).unwrap();
        assert_eq!(find_attr_payload(data, IFLA_BOND_MODE), Some(&[4u8][..]));
        assert_eq!(
            find_attr_payload(data, IFLA_BOND_MIIMON),
            Some(&100u32.to_ne_bytes()[..])
        );
        assert_eq!(
            find_attr_payload(data, IFLA_BOND_XMIT_HASH_POLICY),
            Some(&[1u8][..])
        );
        assert_eq!(
            find_attr_payload(data, IFLA_BOND_MIN_LINKS),
            Some(&2u32.to_ne_bytes()[..])
        );
        assert_eq!(
            find_attr_payload(data, IFLA_BOND_AD_LACP_RATE),
            Some(&[1u8][..])
        );

        let ab_cfg = BondConfig {
            mode: BondMode::ActiveBackup,
            miimon_ms: 250,
            xmit_hash_policy: BondXmitHashPolicy::Layer2,
            lacp_rate_fast: true,
            min_links: 0,
        };
        let ab_pkt = build_rtm_newlink_bond_request(2, "bond1", &ab_cfg).unwrap();
        let ab_data = extract_info_data(&ab_pkt).unwrap();
        assert_eq!(find_attr_payload(ab_data, IFLA_BOND_MODE), Some(&[1u8][..]));
        assert_eq!(
            find_attr_payload(ab_data, IFLA_BOND_XMIT_HASH_POLICY),
            Some(&[0u8][..])
        );
        assert_eq!(find_attr_payload(ab_data, IFLA_BOND_AD_LACP_RATE), None);

        let xor_cfg = BondConfig {
            mode: BondMode::BalanceXor,
            miimon_ms: 50,
            xmit_hash_policy: BondXmitHashPolicy::Layer23,
            lacp_rate_fast: false,
            min_links: 1,
        };
        let xor_pkt = build_rtm_newlink_bond_request(3, "bond2", &xor_cfg).unwrap();
        let xor_data = extract_info_data(&xor_pkt).unwrap();
        assert_eq!(
            find_attr_payload(xor_data, IFLA_BOND_MODE),
            Some(&[2u8][..])
        );
        assert_eq!(
            find_attr_payload(xor_data, IFLA_BOND_XMIT_HASH_POLICY),
            Some(&[2u8][..])
        );
        assert_eq!(find_attr_payload(xor_data, IFLA_BOND_AD_LACP_RATE), None);

        assert!(
            build_rtm_newlink_bond_request(
                4,
                "bond0",
                &BondConfig {
                    miimon_ms: 0,
                    ..BondConfig::default()
                }
            )
            .is_err()
        );
        assert!(
            build_rtm_newlink_bond_request(
                5,
                "bond0",
                &BondConfig {
                    min_links: 65,
                    ..BondConfig::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn bridge_vrf_master_and_dellink_encoders_match_linux_uapi() {
        let br_pkt = build_rtm_newlink_bridge_request(
            10,
            "br0",
            &BridgeConfig {
                stp_enabled: true,
                vlan_filtering: true,
            },
        )
        .unwrap();
        assert!(br_pkt.windows(7).any(|w| w == b"bridge\0"));
        let br_data = extract_info_data(&br_pkt).unwrap();
        assert_eq!(
            find_attr_payload(br_data, IFLA_BR_STP_STATE),
            Some(&1u32.to_ne_bytes()[..])
        );
        assert_eq!(
            find_attr_payload(br_data, IFLA_BR_VLAN_FILTERING),
            Some(&[1u8][..])
        );

        let vrf_pkt =
            build_rtm_newlink_vrf_request(11, "vrf-prod", &VrfConfig { table_id: 100 }).unwrap();
        assert!(vrf_pkt.windows(4).any(|w| w == b"vrf\0"));
        let vrf_data = extract_info_data(&vrf_pkt).unwrap();
        assert_eq!(
            find_attr_payload(vrf_data, IFLA_VRF_TABLE),
            Some(&100u32.to_ne_bytes()[..])
        );

        for reserved in [0, 253, 254, 255] {
            assert!(
                build_rtm_newlink_vrf_request(12, "vrf-bad", &VrfConfig { table_id: reserved })
                    .is_err(),
                "reserved table {reserved} must be rejected"
            );
        }

        let master_pkt = build_rtm_setlink_master_request(13, 2, 10).unwrap();
        assert_eq!(
            u16::from_ne_bytes([master_pkt[4], master_pkt[5]]),
            RTM_SETLINK
        );
        assert_eq!(
            find_attr_payload(&master_pkt[32..], IFLA_MASTER),
            Some(&10u32.to_ne_bytes()[..])
        );
        let unenslave_pkt = build_rtm_setlink_master_request(14, 2, 0).unwrap();
        assert_eq!(
            find_attr_payload(&unenslave_pkt[32..], IFLA_MASTER),
            Some(&0u32.to_ne_bytes()[..])
        );
        assert!(build_rtm_setlink_master_request(15, 0, 10).is_err());
        assert!(build_rtm_setlink_master_request(16, 5, 5).is_err());

        let del_pkt = build_rtm_dellink_request(17, 42).unwrap();
        assert_eq!(u16::from_ne_bytes([del_pkt[4], del_pkt[5]]), RTM_DELLINK);
        assert_eq!(
            i32::from_ne_bytes([del_pkt[20], del_pkt[21], del_pkt[22], del_pkt[23]]),
            42
        );
        assert!(build_rtm_dellink_request(18, 0).is_err());
    }

    #[test]
    fn datacenter_spec_validation_rejects_self_reference_duplicates_and_bad_ipv6_mtu() {
        let base = DatacenterLinkSpec {
            name: "bond0".to_owned(),
            mtu: 9000,
            admin_up: true,
            kind: DatacenterLinkKind::Bond(BondConfig::default()),
            slaves: vec!["eth0".to_owned(), "eth1".to_owned()],
            master: Some("vrf-prod".to_owned()),
            cidrs: vec![("fd00::1".parse().unwrap(), 64)],
        };
        assert!(base.validate().is_ok());

        let mut dup = base.clone();
        dup.slaves = vec!["eth0".to_owned(), "eth0".to_owned()];
        assert!(dup.validate().is_err());

        let mut self_slave = base.clone();
        self_slave.slaves = vec!["bond0".to_owned()];
        assert!(self_slave.validate().is_err());

        let mut self_master = base.clone();
        self_master.master = Some("bond0".to_owned());
        assert!(self_master.validate().is_err());

        let mut low_v6_mtu = base;
        low_v6_mtu.mtu = 1200;
        assert!(low_v6_mtu.validate().is_err());
    }

    #[test]
    fn apply_datacenter_link_rolls_back_created_link_on_slave_failure() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let nl = Arc::new(crate::netlink::RecordingNetlinkDriver::default());
        let state = PisanState::new(dir.path(), Arc::clone(&nl) as Arc<dyn NetlinkDriver>).unwrap();
        let spec = DatacenterLinkSpec {
            name: "bond9".to_owned(),
            mtu: 1500,
            admin_up: true,
            kind: DatacenterLinkKind::Bond(BondConfig::default()),
            slaves: vec!["nonexistent0".to_owned()],
            master: None,
            cidrs: vec![],
        };
        assert!(apply_datacenter_link(&state, &spec).is_err());
        assert!(nl.get_link_info("bond9").unwrap().is_none());
    }
}
