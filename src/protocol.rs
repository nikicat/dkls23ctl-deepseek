use anyhow::{Context, Result};
use dkls23_secp256k1::{
    protocols::{
        dkg::{
            BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4,
            ProofCommitment, TransmitInitMulPhase3to4,
            TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
        },
        dkg_session::DkgSession,
        sign_session::SignSession,
        signing::{Broadcast3to4, SignData, TransmitPhase1to2, TransmitPhase2to3},
        Parameters, Party, PartyIndex,
    },
};
use elliptic_curve::{
    sec1::{FromSec1Point, ToSec1Point},
    PrimeField,
};
use k256::Secp256k1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tracing::{debug, info};

use crate::network;
use crate::storage;

type Curve = Secp256k1;

fn hash_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn pubkey_hex(pk: &k256::AffinePoint) -> String {
    let encoded = pk.to_sec1_point(false);
    hex::encode(&encoded.as_bytes()[1..])
}

fn address_fn(pk: &k256::AffinePoint) -> String {
    pubkey_hex(pk)
}

// ─── singleton keygen ────────────────────────────────────────────────

pub async fn keygen_singleton(key_id: &str, peer_id: &str) -> Result<()> {
    use elliptic_curve::Field;
    use dkls23_secp256k1::utilities::rng;
    use dkls23_secp256k1::protocols::re_key::re_key;

    let secret_key = k256::Scalar::random(&mut rng::get_rng());
    let params = Parameters { threshold: 1, share_count: 1 };
    let session_id = hash_bytes(key_id.as_bytes()).to_vec();
    let (parties, _pkg) = re_key::<Curve>(&params, &session_id, &secret_key, None, address_fn);

    let party = &parties[0];
    let pk_hex = pubkey_hex(&party.pk);

    let party_json = serde_json::to_string_pretty(party)?;
    storage::save_party(key_id, peer_id, &party_json)?;
    storage::save_pubkey(key_id, &pk_hex)?;

    println!("{pk_hex}");
    info!("singleton key saved: key_id={key_id}, peer_id={peer_id}");
    Ok(())
}

// ─── distributed keygen ──────────────────────────────────────────────

pub async fn keygen_distributed(t: u8, n: u8, key_id: &str, peer_id: &str) -> Result<()> {
    let session_id = hash_bytes(key_id.as_bytes()).to_vec();

    let net = network::P2PNetwork::new(key_id, peer_id, None).await?;
    net.wait_for_peers(n as usize).await?;

    let party_index = net.session_party_index().await;
    let peer_ids = net.peer_ids().await;
    let n_peers = peer_ids.len() as u8;

    info!("All {n_peers} peers discovered. Starting DKG. My index: {party_index:?}");

    let mut session = DkgSession::<Curve>::new(
        Parameters { threshold: t, share_count: n_peers },
        party_index,
        session_id.clone(),
    );

    // ── Phase 1 ──
    let poly_fragments: Vec<k256::Scalar> = session.phase1();
    let mut received_fragments = vec![k256::Scalar::ZERO; n_peers as usize];
    received_fragments[(party_index.as_u8() - 1) as usize] =
        poly_fragments[(party_index.as_u8() - 1) as usize];

    for (i, frag) in poly_fragments.iter().enumerate() {
        let target = PartyIndex::new((i + 1) as u8).unwrap();
        if target == party_index { continue; }
        let frag_hex = hex::encode(frag.to_repr());
        net.send_phase1_frag(target, frag_hex).await?;
    }

    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let frag_hex = net.recv_phase1_frag(sender).await?;
        let bytes = hex::decode(&frag_hex)?;
        let mut arr = elliptic_curve::FieldBytes::<Curve>::default();
        arr.copy_from_slice(&bytes);
        received_fragments[(i - 1) as usize] = Option::from(k256::Scalar::from_repr(arr))
            .context("invalid scalar")?;
    }

    debug!("Phase 1 complete");

    // ── Phase 2 ──
    let (proof_commitment, zero_transmits, bip_broadcast) =
        session.phase2(&received_fragments)
            .map_err(|a| anyhow::anyhow!("phase2: {}", a.description()))?;

    let mut proofs_commitments: BTreeMap<PartyIndex, ProofCommitment<Curve>> = BTreeMap::new();
    let mut bip_broadcast_phase2: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4> = BTreeMap::new();

    proofs_commitments.insert(party_index, proof_commitment.clone());
    bip_broadcast_phase2.insert(party_index, bip_broadcast.clone());

    let proof_json = serde_json::to_vec(&proof_commitment)?;
    let bip_json = serde_json::to_vec(&bip_broadcast)?;
    for i in 1..=n_peers {
        let target = PartyIndex::new(i).unwrap();
        if target == party_index { continue; }
        net.send_proof_commitment(target, &proof_json).await?;
        net.send_bip_broadcast_phase2(target, &bip_json).await?;
    }
    for zt in &zero_transmits {
        let zt_json = serde_json::to_vec(zt)?;
        net.send_zero_phase2(zt.parties.receiver, &zt_json).await?;
    }

    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let proof_bytes = net.recv_proof_commitment(sender).await?;
        let proof: ProofCommitment<Curve> = serde_json::from_slice(&proof_bytes)?;
        proofs_commitments.insert(sender, proof);
        let bip_bytes = net.recv_bip_broadcast_phase2(sender).await?;
        let bip: BroadcastDerivationPhase2to4 = serde_json::from_slice(&bip_bytes)?;
        bip_broadcast_phase2.insert(sender, bip);
    }
    let mut zr2 = Vec::new();
    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let zt_bytes = net.recv_zero_phase2(sender).await?;
        let zt: TransmitInitZeroSharePhase2to4 = serde_json::from_slice(&zt_bytes)?;
        zr2.push(zt);
    }
    let mut zero_received_phase2: BTreeMap<PartyIndex, Vec<TransmitInitZeroSharePhase2to4>> = BTreeMap::new();
    zero_received_phase2.insert(party_index, zr2);

    debug!("Phase 2 complete");

    // ── Phase 3 ──
    let (zero_transmits_3, mul_transmits, bip_broadcast_3) =
        session.phase3()
            .map_err(|a| anyhow::anyhow!("phase3: {}", a.description()))?;

    let mut bip_broadcast_phase3: BTreeMap<PartyIndex, BroadcastDerivationPhase3to4> = BTreeMap::new();
    bip_broadcast_phase3.insert(party_index, bip_broadcast_3.clone());

    let bip3_json = serde_json::to_vec(&bip_broadcast_3)?;
    for i in 1..=n_peers {
        let target = PartyIndex::new(i).unwrap();
        if target == party_index { continue; }
        net.send_bip_broadcast_phase3(target, &bip3_json).await?;
    }
    for zt in &zero_transmits_3 {
        let zt_json = serde_json::to_vec(zt)?;
        net.send_zero_phase3(zt.parties.receiver, &zt_json).await?;
    }
    for mt in &mul_transmits {
        let mt_json = serde_json::to_vec(mt)?;
        net.send_mul_phase3(mt.parties.receiver, &mt_json).await?;
    }

    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let bip_bytes = net.recv_bip_broadcast_phase3(sender).await?;
        let bip: BroadcastDerivationPhase3to4 = serde_json::from_slice(&bip_bytes)?;
        bip_broadcast_phase3.insert(sender, bip);
    }
    let mut zr3 = Vec::new();
    let mut mr = Vec::new();
    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let zt_bytes = net.recv_zero_phase3(sender).await?;
        let zt: TransmitInitZeroSharePhase3to4 = serde_json::from_slice(&zt_bytes)?;
        zr3.push(zt);
        let mt_bytes = net.recv_mul_phase3(sender).await?;
        let mt: TransmitInitMulPhase3to4<Curve> = serde_json::from_slice(&mt_bytes)?;
        mr.push(mt);
    }
    let mut zero_received_phase3: BTreeMap<PartyIndex, Vec<TransmitInitZeroSharePhase3to4>> = BTreeMap::new();
    zero_received_phase3.insert(party_index, zr3);
    let mut mul_received: BTreeMap<PartyIndex, Vec<TransmitInitMulPhase3to4<Curve>>> = BTreeMap::new();
    mul_received.insert(party_index, mr);

    debug!("Phase 3 complete");

    // ── Phase 4 ──
    let proofs_vec: Vec<ProofCommitment<Curve>> = (1..=n_peers)
        .map(|i| proofs_commitments.get(&PartyIndex::new(i).unwrap()).cloned())
        .collect::<Option<Vec<_>>>()
        .context("missing proof commitments")?;

    let (party, pkg) = session.phase4(
        &proofs_vec,
        zero_received_phase2.get(&party_index).unwrap_or(&vec![]),
        zero_received_phase3.get(&party_index).unwrap_or(&vec![]),
        mul_received.get(&party_index).unwrap_or(&vec![]),
        &bip_broadcast_phase2,
        &bip_broadcast_phase3,
        address_fn,
    ).map_err(|a| anyhow::anyhow!("phase4: {}", a.description()))?;

    let pk_hex = pubkey_hex(pkg.verifying_key());

    let party_json = serde_json::to_string_pretty(&party)?;
    storage::save_party(key_id, &peer_ids[(party_index.as_u8() - 1) as usize], &party_json)?;
    storage::save_pubkey(key_id, &pk_hex)?;

    info!("DKG complete. Public key: {pk_hex}");
    println!("{pk_hex}");

    Ok(())
}

// ─── signing ─────────────────────────────────────────────────────────

pub async fn sign_distributed(key_id: &str, peer_id: &str, message: &str) -> Result<(String, String)> {
    // Load our key share to get the original party index and threshold
    let party_json = storage::load_party(key_id, peer_id)?;
    let party: Party<Curve> = serde_json::from_str(&party_json)?;

    let t = party.parameters.threshold;
    let _n = party.parameters.share_count;
    let our_orig_index = party.party_index;

    info!("Signing with key_id={key_id}, t={t}, n={_n}, our_orig_index={our_orig_index:?}");

    let msg_hash = hash_bytes(message.as_bytes());
    let sign_id = hash_bytes(format!("{key_id}:{message}").as_bytes());

    // Discover: wait for T peers
    let net = network::P2PNetwork::new(key_id, peer_id, Some(our_orig_index)).await?;
    net.wait_for_peers(t as usize).await?;

    let peer_ids = net.peer_ids().await;
    let active_count = peer_ids.len() as u8;
    info!("Active peers for signing: {active_count}");

    // Build counterparties: map peer_id -> original PartyIndex
    let counterparties: Vec<PartyIndex> = {
        let orig_indices = net.all_original_indices().await;
        peer_ids.iter()
            .filter(|p| *p != peer_id)
            .map(|p| *orig_indices.get(p).expect("peer has no original index"))
            .collect()
    };

    let sign_data = SignData {
        sign_id: sign_id.to_vec(),
        counterparties: counterparties.clone(),
        message_hash: msg_hash,
    };

    // Phase 1
    let (mut session, transmit_msgs) = SignSession::new(&party, sign_data.clone())
        .map_err(|a| anyhow::anyhow!("sign phase1: {}", a.description()))?;

    for tm in &transmit_msgs {
        let tm_json = serde_json::to_vec(tm)?;
        let receiver_pid = net.peer_by_original_index(tm.parties.receiver).await?;
        net.send_sign_phase1(&receiver_pid, &tm_json).await?;
    }

    // Let me restructure - use the network's built-in method
    for tm in &transmit_msgs {
        let tm_json = serde_json::to_vec(tm)?;
        // Get receiver peer_id from original party index
        let receiver_pid = net.peer_by_original_index(tm.parties.receiver).await
            .context(format!("no peer for original index {:?}", tm.parties.receiver))?;
        net.send_sign_phase1(&receiver_pid, &tm_json).await?;
    }

    // Receive phase1: wait for messages from all counterparties
    let mut received_phase1: Vec<TransmitPhase1to2> = Vec::new();
    for cp in &counterparties {
        let sender_pid = net.peer_by_original_index(*cp).await?;
        let bytes = net.recv_sign_phase1(&sender_pid).await?;
        let msg: TransmitPhase1to2 = serde_json::from_slice(&bytes)?;
        received_phase1.push(msg);
    }

    // Phase 2
    let transmit_msgs_2 = session.phase2(&received_phase1)
        .map_err(|a| anyhow::anyhow!("sign phase2: {}", a.description()))?;

    for tm in &transmit_msgs_2 {
        let receiver_pid = net.peer_by_original_index(tm.parties.receiver).await
            .context(format!("no peer for original index {:?}", tm.parties.receiver))?;
        let tm_json = serde_json::to_vec(tm)?;
        net.send_sign_phase2(&receiver_pid, &tm_json).await?;
    }

    let mut received_phase2: Vec<TransmitPhase2to3<Curve>> = Vec::new();
    for cp in &counterparties {
        let sender_pid = net.peer_by_original_index(*cp).await?;
        let bytes = net.recv_sign_phase2(&sender_pid).await?;
        let msg: TransmitPhase2to3<Curve> = serde_json::from_slice(&bytes)?;
        received_phase2.push(msg);
    }

    // Phase 3
    let broadcast_msg = session.phase3(&received_phase2)
        .map_err(|a| anyhow::anyhow!("sign phase3: {}", a.description()))?;

    let bc_json = serde_json::to_vec(&broadcast_msg)?;
    for pid in &peer_ids {
        if pid == peer_id { continue; }
        net.send_sign_phase3(pid, &bc_json).await?;
    }

    let mut broadcasts: Vec<Broadcast3to4<Curve>> = Vec::new();
    broadcasts.push(broadcast_msg);
    for cp in &counterparties {
        let sender_pid = net.peer_by_original_index(*cp).await?;
        let bytes = net.recv_sign_phase3(&sender_pid).await?;
        let msg: Broadcast3to4<Curve> = serde_json::from_slice(&bytes)?;
        broadcasts.push(msg);
    }

    // Phase 4
    let signature = session.phase4(&broadcasts, true)
        .map_err(|a| anyhow::anyhow!("sign phase4: {}", a.description()))?;

    let r_hex = hex::encode(signature.r);
    let s_hex = hex::encode(signature.s);

    info!("Signing complete: r={r_hex}, s={s_hex}");
    Ok((r_hex, s_hex))
}

// ─── reshare ──────────────────────────────────────────────────────────

pub async fn reshare_distributed(t: u8, n: u8, key_id: &str, peer_id: &str) -> Result<()> {
    let party_json = storage::load_party(key_id, peer_id)?;
    let party: Party<Curve> = serde_json::from_str(&party_json)?;

    let old_t = party.parameters.threshold;
    let required_peers = n.max(old_t) as usize;

    let refresh_sid = hash_bytes(format!("{key_id}:reshare:{t}:{n}").as_bytes());

    let net = network::P2PNetwork::new(key_id, peer_id, Some(party.party_index)).await?;
    net.wait_for_peers(required_peers).await?;

    let party_index = net.session_party_index().await;
    let peer_ids = net.peer_ids().await;
    let n_peers = peer_ids.len() as u8;

    info!("Reshare: {n_peers} peers running refresh.");

    // Phase 1
    let poly_fragments: Vec<k256::Scalar> = party.refresh_phase1();
    let mut received_fragments = vec![k256::Scalar::ZERO; n_peers as usize];
    received_fragments[(party_index.as_u8() - 1) as usize] =
        poly_fragments[(party_index.as_u8() - 1) as usize];

    for (i, frag) in poly_fragments.iter().enumerate() {
        let target = PartyIndex::new((i + 1) as u8).unwrap();
        if target == party_index { continue; }
        let frag_hex = hex::encode(frag.to_repr());
        net.send_phase1_frag(target, frag_hex).await?;
    }

    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let frag_hex = net.recv_phase1_frag(sender).await?;
        let bytes = hex::decode(&frag_hex)?;
        let mut arr = elliptic_curve::FieldBytes::<Curve>::default();
        arr.copy_from_slice(&bytes);
        received_fragments[(i - 1) as usize] = Option::from(k256::Scalar::from_repr(arr))
            .context("invalid scalar")?;
    }

    // Phase 2
    let (correction_value, proof_commitment, zero_keep, zero_transmits) =
        party.refresh_complete_phase2(&refresh_sid, &received_fragments);

    let mut proofs_commitments: Vec<ProofCommitment<Curve>> = Vec::new();
    proofs_commitments.push(proof_commitment.clone());

    let proof_json = serde_json::to_vec(&proof_commitment)?;
    for i in 1..=n_peers {
        let target = PartyIndex::new(i).unwrap();
        if target == party_index { continue; }
        net.send_proof_commitment(target, &proof_json).await?;
    }
    for zt in &zero_transmits {
        let zt_json = serde_json::to_vec(zt)?;
        net.send_zero_phase2(zt.parties.receiver, &zt_json).await?;
    }

    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let proof_bytes = net.recv_proof_commitment(sender).await?;
        let proof: ProofCommitment<Curve> = serde_json::from_slice(&proof_bytes)?;
        proofs_commitments.push(proof);
    }
    let mut zr2 = Vec::new();
    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let zt_bytes = net.recv_zero_phase2(sender).await?;
        let zt: TransmitInitZeroSharePhase2to4 = serde_json::from_slice(&zt_bytes)?;
        zr2.push(zt);
    }

    // Phase 3
    let (zero_keep2, zero_transmits_3, mul_keep, mul_transmits) =
        party.refresh_complete_phase3(&refresh_sid, &zero_keep);

    for zt in &zero_transmits_3 {
        let zt_json = serde_json::to_vec(zt)?;
        net.send_zero_phase3(zt.parties.receiver, &zt_json).await?;
    }
    for mt in &mul_transmits {
        let mt_json = serde_json::to_vec(mt)?;
        net.send_mul_phase3(mt.parties.receiver, &mt_json).await?;
    }

    let mut zr3 = Vec::new();
    let mut mr = Vec::new();
    for i in 1..=n_peers {
        let sender = PartyIndex::new(i).unwrap();
        if sender == party_index { continue; }
        let zt_bytes = net.recv_zero_phase3(sender).await?;
        let zt: TransmitInitZeroSharePhase3to4 = serde_json::from_slice(&zt_bytes)?;
        zr3.push(zt);
        let mt_bytes = net.recv_mul_phase3(sender).await?;
        let mt: TransmitInitMulPhase3to4<Curve> = serde_json::from_slice(&mt_bytes)?;
        mr.push(mt);
    }

    // Phase 4
    let new_party = party.refresh_complete_phase4(
        &refresh_sid,
        &correction_value,
        &proofs_commitments,
        &zero_keep2,
        &zr2,
        &zr3,
        &mul_keep,
        &mr,
    ).map_err(|a| anyhow::anyhow!("reshare phase4: {}", a.description()))?;

    let pk_hex = pubkey_hex(&new_party.pk);
    let new_party_json = serde_json::to_string_pretty(&new_party)?;
    storage::save_party(key_id, peer_id, &new_party_json)?;
    storage::save_pubkey(key_id, &pk_hex)?;

    info!("Reshare complete. Public key: {pk_hex}");
    println!("{pk_hex}");
    Ok(())
}

// ─── verify ──────────────────────────────────────────────────────────

pub fn verify_signature(key_id: &str, message: &str, signature_hex: &str) -> Result<bool> {
    let pubkey_hex = storage::load_pubkey(key_id)?;

    if signature_hex.len() != 128 {
        anyhow::bail!("signature must be 128 hex chars (64 bytes: r||s)");
    }

    let r_hex = &signature_hex[..64];
    let s_hex = &signature_hex[64..128];
    let msg_hash = hash_bytes(message.as_bytes());

    let pk_bytes = hex::decode(&pubkey_hex)?;
    let mut full_pk = vec![0x04u8];
    full_pk.extend_from_slice(&pk_bytes);

    use elliptic_curve::sec1::Sec1Point;
    let sec1_point = Sec1Point::<Curve>::from_bytes(&full_pk)
        .map_err(|e| anyhow::anyhow!("invalid pubkey: {e:?}"))?;
    let pk_point: k256::AffinePoint =
        Option::from(FromSec1Point::<Curve>::from_sec1_point(&sec1_point))
            .context("pubkey is not a valid affine point")?;

    use dkls23_secp256k1::protocols::signing::verify_ecdsa_signature;
    let valid = verify_ecdsa_signature::<Curve>(&msg_hash, &pk_point, r_hex, s_hex);

    Ok(valid)
}
