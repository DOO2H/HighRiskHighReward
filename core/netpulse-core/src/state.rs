use crate::config::{LintWarning, NetPulseConfig};
use crate::darwin::CapabilityReport;
use crate::geoip::GeoInfo;
use crate::speedtest::SpeedTestReport as SpeedTriggerReport;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub client_ip: String,
    pub target_host: String,
    pub target_ip: String,
    pub target_port: u16,
    pub mode: String,
    pub geo: GeoInfo,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub srtt_ms: u32,
    pub active: bool,
    pub frozen: bool,
    pub started_at: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadManStatus {
    pub pending: bool,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub version: String,
    pub uptime_secs: u64,
    pub bypass_until_unix: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub active_connections: usize,
    pub deadman: DeadManStatus,
    pub last_pf_message: String,
    pub lint_warnings: Vec<LintWarning>,
    pub config: NetPulseConfig,
    pub capabilities: CapabilityReport,
    pub connections: Vec<ConnectionRecord>,
    pub last_speedtest: Option<SpeedTriggerReport>,
}

pub struct RuntimeState {
    pub started_at: u64,
    pub bypass_until_unix: u64,
    pub deadman_deadline_unix: Option<u64>,
    pub previous_safe_config: Option<NetPulseConfig>,
    pub last_pf_message: String,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub connections: HashMap<u64, ConnectionRecord>,
    pub frozen_ids: HashSet<u64>,
    pub killed_ids: HashSet<u64>,
    pub last_speedtest: Option<SpeedTriggerReport>,
}

impl RuntimeState {
    pub fn new() -> Self {
        Self {
            started_at: now_unix_secs(),
            bypass_until_unix: 0,
            deadman_deadline_unix: None,
            previous_safe_config: None,
            last_pf_message: "وضع الاستعداد الآمن (Safe-Standby) مفعل.".to_string(),
            total_bytes_up: 0,
            total_bytes_down: 0,
            connections: HashMap::new(),
            frozen_ids: HashSet::new(),
            killed_ids: HashSet::new(),
            last_speedtest: None,
        }
    }

    pub fn is_bypass_active(&self) -> bool {
        now_unix_secs() < self.bypass_until_unix
    }

    pub fn register_connection(
        &mut self,
        client_ip: String,
        target_host: String,
        target_ip: String,
        target_port: u16,
        mode: String,
        geo: GeoInfo,
    ) -> u64 {
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_secs();
        if self.connections.len() > 200 {
            let inactive_ids: Vec<u64> = self
                .connections
                .iter()
                .filter(|(_, c)| !c.active)
                .map(|(k, _)| *k)
                .take(80)
                .collect();
            for k in inactive_ids {
                self.connections.remove(&k);
                self.frozen_ids.remove(&k);
                self.killed_ids.remove(&k);
            }
        }
        self.connections.insert(
            id,
            ConnectionRecord {
                id,
                client_ip,
                target_host,
                target_ip,
                target_port,
                mode,
                geo,
                bytes_up: 0,
                bytes_down: 0,
                srtt_ms: 0,
                active: true,
                frozen: false,
                started_at: now,
                last_seen: now,
            },
        );
        id
    }

    pub fn add_traffic(&mut self, id: u64, up: u64, down: u64, srtt_ms: u32) {
        self.total_bytes_up = self.total_bytes_up.saturating_add(up);
        self.total_bytes_down = self.total_bytes_down.saturating_add(down);
        if let Some(c) = self.connections.get_mut(&id) {
            c.bytes_up = c.bytes_up.saturating_add(up);
            c.bytes_down = c.bytes_down.saturating_add(down);
            if srtt_ms > 0 {
                c.srtt_ms = srtt_ms;
            }
            c.last_seen = now_unix_secs();
        }
    }

    pub fn close_connection(&mut self, id: u64) {
        if let Some(c) = self.connections.get_mut(&id) {
            c.active = false;
            c.last_seen = now_unix_secs();
        }
        self.frozen_ids.remove(&id);
        self.killed_ids.remove(&id);
    }

    pub fn deadman_status(&self) -> DeadManStatus {
        match self.deadman_deadline_unix {
            Some(dl) => {
                let now = now_unix_secs();
                DeadManStatus {
                    pending: true,
                    remaining_secs: dl.saturating_sub(now),
                }
            }
            None => DeadManStatus {
                pending: false,
                remaining_secs: 0,
            },
        }
    }

    pub fn snapshot(&self, cfg: &NetPulseConfig, caps: &CapabilityReport) -> DaemonSnapshot {
        let mut conns: Vec<ConnectionRecord> = self.connections.values().cloned().collect();
        conns.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        conns.truncate(100);
        let active_connections = self.connections.values().filter(|c| c.active).count();
        let nat64 = caps.nat64_v6_found && !caps.nat64_v4_found;

        DaemonSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: now_unix_secs().saturating_sub(self.started_at),
            bypass_until_unix: self.bypass_until_unix,
            total_bytes_up: self.total_bytes_up,
            total_bytes_down: self.total_bytes_down,
            active_connections,
            deadman: self.deadman_status(),
            last_pf_message: self.last_pf_message.clone(),
            lint_warnings: cfg.lint(nat64),
            config: cfg.clone(),
            capabilities: caps.clone(),
            connections: conns,
            last_speedtest: self.last_speedtest.clone(),
        }
    }
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}
