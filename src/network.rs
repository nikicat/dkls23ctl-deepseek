use anyhow::{Context, Result};
use dkls23_secp256k1::protocols::PartyIndex;
use iroh::{Endpoint, EndpointAddr, endpoint::{Connection, presets}, protocol::{AcceptError, ProtocolHandler, Router}};
use n0_error::StdResultExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};
use tracing::{debug, info, warn};

const TOOL_ALPN: &[u8] = b"dkls23ctl/0";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HelloMsg { pub peer_id: String, pub key_id: String, pub original_party_index: u8 }

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope { pub msg_type: String, pub payload: Vec<u8> }

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerInfo { pub peer_id: String, pub key_id: String, pub endpoint_id: String, pub ports: Vec<u16>, pub original_party_index: u8 }

pub struct P2PNetwork {
    pub endpoint: Endpoint,
    pub our_peer_id: String,
    pub key_id: String,
    pub original_party_index: Option<PartyIndex>,
    connections: Arc<Mutex<HashMap<String, Connection>>>,
    /// Message buffer: peer_id -> buffered incoming messages
    msg_buffers: Arc<Mutex<HashMap<String, Vec<Envelope>>>>,
    peer_original_indices: Arc<Mutex<HashMap<String, PartyIndex>>>,
    peer_session_indices: Arc<Mutex<HashMap<String, PartyIndex>>>,
    sorted_peers: Arc<Mutex<Option<Vec<String>>>>,
    peer_connected: Arc<Notify>,
    _router: Router,
}

#[derive(Debug, Clone)]
struct MessageHandler {
    connections: Arc<Mutex<HashMap<String, Connection>>>,
    peer_connected: Arc<Notify>,
    our_peer_id: String,
    key_id: String,
    our_original_index: u8,
}

impl ProtocolHandler for MessageHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let mut lb = [0u8;4]; recv.read_exact(&mut lb).await.map_err(|e| AcceptError::from_err(e))?;
        let l = u32::from_be_bytes(lb) as usize; let mut d = vec![0u8;l]; recv.read_exact(&mut d).await.map_err(|e| AcceptError::from_err(e))?;
        let hello: HelloMsg = serde_json::from_slice(&d).map_err(|e| AcceptError::from_err(e))?;
        let oh = HelloMsg { peer_id: self.our_peer_id.clone(), key_id: self.key_id.clone(), original_party_index: self.our_original_index };
        let ob = serde_json::to_vec(&oh).map_err(|e| AcceptError::from_err(e))?;
        send.write_all(&(ob.len() as u32).to_be_bytes()).await.map_err(|e| AcceptError::from_err(e))?;
        send.write_all(&ob).await.map_err(|e| AcceptError::from_err(e))?;
        send.finish().map_err(|e| AcceptError::from_err(e))?;
        let mut conns = self.connections.lock().await;
        conns.insert(hello.peer_id.clone(), connection.clone());
        drop(conns);
        self.peer_connected.notify_one();
        debug!("Accepted and stored connection from {}", hello.peer_id);
        connection.closed().await;
        Ok(())
    }
}

impl P2PNetwork {
    pub async fn new(key_id: &str, peer_id: &str, our_original_index: Option<PartyIndex>) -> Result<Self> {
        let endpoint = Endpoint::builder(presets::Minimal).alpns(vec![TOOL_ALPN.to_vec()]).bind().await?;
        info!("Endpoint bound, id={}", endpoint.id());
        let disco = std::path::PathBuf::from("/tmp/dkls23ctl").join(key_id);
        tokio::fs::create_dir_all(&disco).await?;
        let orig = our_original_index.map(|i| i.as_u8()).unwrap_or(0);
        let ports: Vec<u16> = endpoint.bound_sockets().iter().filter_map(|s| match s { SocketAddr::V4(a) => Some(a.port()), _ => None }).collect();
        let pinfo = PeerInfo { peer_id: peer_id.to_string(), key_id: key_id.to_string(), endpoint_id: endpoint.id().to_string(), ports, original_party_index: orig };
        tokio::fs::write(disco.join(format!("{peer_id}.json")), serde_json::to_string(&pinfo)?).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let msg_buffers = Arc::new(Mutex::new(HashMap::new()));
        let peer_connected = Arc::new(Notify::new());
        let handler = MessageHandler { connections: connections.clone(), peer_connected: peer_connected.clone(), our_peer_id: peer_id.to_string(), key_id: key_id.to_string(), our_original_index: orig };
        let router = Router::builder(endpoint.clone()).accept(TOOL_ALPN, handler).spawn();
        Ok(Self { endpoint, our_peer_id: peer_id.to_string(), key_id: key_id.to_string(), original_party_index: our_original_index, connections, msg_buffers, peer_original_indices: Arc::new(Mutex::new(HashMap::new())), peer_session_indices: Arc::new(Mutex::new(HashMap::new())), sorted_peers: Arc::new(Mutex::new(None)), peer_connected, _router: router })
    }

    pub async fn session_party_index(&self) -> PartyIndex { *self.peer_session_indices.lock().await.get(&self.our_peer_id).unwrap_or(&PartyIndex::new(1).unwrap()) }
    pub async fn peer_ids(&self) -> Vec<String> { self.sorted_peers.lock().await.clone().unwrap_or_default() }
    pub async fn all_original_indices(&self) -> HashMap<String, PartyIndex> { self.peer_original_indices.lock().await.clone() }
    pub async fn peer_by_original_index(&self, target: PartyIndex) -> Result<String> {
        let m = self.peer_original_indices.lock().await;
        for (pid, idx) in m.iter() { if *idx == target { return Ok(pid.clone()); } }
        anyhow::bail!("no peer for idx {:?}", target)
    }

    pub async fn wait_for_peers(&self, required: usize) -> Result<()> {
        let disco = std::path::PathBuf::from("/tmp/dkls23ctl").join(&self.key_id);
        info!("Waiting for {required} peers...");
        let mut consecutive_failures = 0;
        loop {
            let mut infos: Vec<PeerInfo> = Vec::new();
            if let Ok(mut entries) = tokio::fs::read_dir(&disco).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let p = entry.path();
                    if p.extension().map(|e| e == "json").unwrap_or(false) {
                        if let Ok(c) = tokio::fs::read_to_string(&p).await {
                            if let Ok(info) = serde_json::from_str::<PeerInfo>(&c) {
                                if info.key_id == self.key_id { infos.push(info); }
                            }
                        }
                    }
                }
            }
            infos.sort_by(|a,b| a.peer_id.cmp(&b.peer_id));
            let ids: Vec<String> = infos.iter().map(|p| p.peer_id.clone()).collect();
            if ids.len() >= required {
                let mut si = HashMap::new(); let mut oi = HashMap::new();
                for (i, info) in infos.iter().enumerate() {
                    let idx = PartyIndex::new((i+1) as u8).unwrap();
                    si.insert(info.peer_id.clone(), idx);
                    if info.original_party_index > 0 { oi.insert(info.peer_id.clone(), PartyIndex::new(info.original_party_index).unwrap()); }
                }
                info!("Discovered: {:?}", ids);
                *self.peer_session_indices.lock().await = si;
                *self.peer_original_indices.lock().await = oi;
                *self.sorted_peers.lock().await = Some(ids.clone());

                // Connect
                for info in &infos {
                    if info.peer_id == self.our_peer_id { continue; }
                    if self.connections.lock().await.contains_key(&info.peer_id) { continue; }
                    let eid: iroh::EndpointId = info.endpoint_id.parse()?;
                    let mut addr = EndpointAddr::new(eid);
                    for port in &info.ports { addr = addr.with_ip_addr(SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127,0,0,1)), *port)); }
                    match self.endpoint.connect(addr, TOOL_ALPN).await {
                        Ok(conn) => {
                            info!("Connected to {}", info.peer_id);
                            let oi = self.original_party_index.map(|i| i.as_u8()).unwrap_or(0);
                            let hello = HelloMsg { peer_id: self.our_peer_id.clone(), key_id: self.key_id.clone(), original_party_index: oi };
                            let hb = serde_json::to_vec(&hello)?;
                            let (mut hs, mut hr) = conn.open_bi().await.anyerr()?;
                            hs.write_all(&(hb.len() as u32).to_be_bytes()).await?;
                            hs.write_all(&hb).await?;
                            hs.finish().anyerr()?;
                            let mut lb = [0u8;4]; hr.read_exact(&mut lb).await?;
                            let l = u32::from_be_bytes(lb) as usize;
                            let mut d = vec![0u8;l]; hr.read_exact(&mut d).await?;
                            let _: HelloMsg = serde_json::from_slice(&d)?;
                            self.connections.lock().await.insert(info.peer_id.clone(), conn);
                            self.peer_connected.notify_one();
                            consecutive_failures = 0;
                        }
                        Err(e) => {
                            consecutive_failures += 1;
                            warn!("Connect to {} failed ({e}). Retry {consecutive_failures}", info.peer_id);
                            if consecutive_failures > 10 { anyhow::bail!("too many connection failures"); }
                        }
                    }
                }

                let exp = ids.len()-1;
                let mut missing: Vec<String> = ids.iter().filter(|id| **id != self.our_peer_id).cloned().collect();
                let start = std::time::Instant::now();
                loop {
                    let conns = self.connections.lock().await;
                    missing.retain(|id| !conns.contains_key(id));
                    let cnt = conns.len();
                    drop(conns);
                    if missing.is_empty() { info!("All {exp} peers connected."); return Ok(()); }
                    if start.elapsed() > Duration::from_secs(30) {
                        info!("Retrying discovery...");
                        break; // Go back to outer loop to retry
                    }
                    info!("Connections: {}/{} missing: {:?}", cnt, exp, missing);
                    tokio::time::timeout(Duration::from_secs(5), self.peer_connected.notified()).await.ok();
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn get_conn(&self, peer_id: &str) -> Result<Connection> {
        self.connections.lock().await.get(peer_id).cloned().context(format!("no conn to {peer_id}"))
    }

    async fn send_to_peer(&self, peer_id: &str, msg_type: &str, payload: &[u8]) -> Result<()> {
        let conn = self.get_conn(peer_id).await?;
        let env = Envelope { msg_type: msg_type.to_string(), payload: payload.to_vec() };
        let data = serde_json::to_vec(&env)?;
        let (mut send, _recv) = conn.open_bi().await.anyerr()?;
        send.write_all(&(data.len() as u32).to_be_bytes()).await?;
        send.write_all(&data).await?;
        send.finish().anyerr()?;
        Ok(())
    }

    async fn recv_from_peer(&self, peer_id: &str, expected_type: &str) -> Result<Vec<u8>> {
        // First check the message buffer
        {
            let mut bufs = self.msg_buffers.lock().await;
            if let Some(buf) = bufs.get_mut(peer_id) {
                for i in 0..buf.len() {
                    if buf[i].msg_type == expected_type {
                        let env = buf.remove(i);
                        return Ok(env.payload);
                    }
                }
            }
        }

        // Read from connection until we get the expected type
        let conn = self.get_conn(peer_id).await?;
        loop {
            let (mut _send, mut recv) = conn.accept_bi().await.anyerr()?;
            let mut lb = [0u8;4]; recv.read_exact(&mut lb).await?;
            let l = u32::from_be_bytes(lb) as usize;
            let mut d = vec![0u8;l]; recv.read_exact(&mut d).await?;
            let env: Envelope = serde_json::from_slice(&d)?;
            if env.msg_type == expected_type {
                return Ok(env.payload);
            }
            // Buffer for later
            let mut bufs = self.msg_buffers.lock().await;
            bufs.entry(peer_id.to_string()).or_default().push(env);
        }
    }

    async fn pid_for_session(&self, idx: PartyIndex) -> Result<String> {
        self.peer_session_indices.lock().await.iter().find(|(_,i)| **i == idx).map(|(p,_)| p.clone()).context(format!("no peer for {idx:?}"))
    }

    pub async fn send_phase1_frag(&self, t: PartyIndex, f: String) -> Result<()> { let p = serde_json::to_vec(&f)?; let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_phase1_frag", &p).await }
    pub async fn recv_phase1_frag(&self, s: PartyIndex) -> Result<String> { let pid = self.pid_for_session(s).await?; let p = self.recv_from_peer(&pid, "dkg_phase1_frag").await?; Ok(serde_json::from_slice(&p)?) }
    pub async fn send_proof_commitment(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_proof", p).await }
    pub async fn recv_proof_commitment(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_proof").await }
    pub async fn send_bip_broadcast_phase2(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_bip2", p).await }
    pub async fn recv_bip_broadcast_phase2(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_bip2").await }
    pub async fn send_zero_phase2(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_zero2", p).await }
    pub async fn recv_zero_phase2(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_zero2").await }
    pub async fn send_bip_broadcast_phase3(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_bip3", p).await }
    pub async fn recv_bip_broadcast_phase3(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_bip3").await }
    pub async fn send_zero_phase3(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_zero3", p).await }
    pub async fn recv_zero_phase3(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_zero3").await }
    pub async fn send_mul_phase3(&self, t: PartyIndex, p: &[u8]) -> Result<()> { let pid = self.pid_for_session(t).await?; self.send_to_peer(&pid, "dkg_mul3", p).await }
    pub async fn recv_mul_phase3(&self, s: PartyIndex) -> Result<Vec<u8>> { let pid = self.pid_for_session(s).await?; self.recv_from_peer(&pid, "dkg_mul3").await }
    pub async fn send_sign_phase1(&self, t: &str, p: &[u8]) -> Result<()> { self.send_to_peer(t, "sign_phase1", p).await }
    pub async fn recv_sign_phase1(&self, s: &str) -> Result<Vec<u8>> { self.recv_from_peer(s, "sign_phase1").await }
    pub async fn send_sign_phase2(&self, t: &str, p: &[u8]) -> Result<()> { self.send_to_peer(t, "sign_phase2", p).await }
    pub async fn recv_sign_phase2(&self, s: &str) -> Result<Vec<u8>> { self.recv_from_peer(s, "sign_phase2").await }
    pub async fn send_sign_phase3(&self, t: &str, p: &[u8]) -> Result<()> { self.send_to_peer(t, "sign_phase3", p).await }
    pub async fn recv_sign_phase3(&self, s: &str) -> Result<Vec<u8>> { self.recv_from_peer(s, "sign_phase3").await }
}
