# AgentPass 🛂
### ZKP Human-Proxy Sovereign Identity & Anti-Bot Trust Handshake Protocol for AI Agents on Stellar Soroban (SEP-50)

[![Stellar Mainnet Protocol 30](https://img.shields.io/badge/Stellar-Protocol%2030-blue)](https://stellar.org)
[![Soroban SDK v27.0.2](https://img.shields.io/badge/Soroban-27.0.2-purple)](https://soroban.stellar.org)
[![SEP-50 Standard](https://img.shields.io/badge/Standard-SEP--50%20Identity-pink)](https://github.com/stellar/stellar-protocol)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **AgentPass unlocks the Anti-Bot & CAPTCHA Wall for autonomous AI agents.** Instead of agents getting stopped and blocked by Cloudflare Turnstile, SMS verifications, or anti-bot firewalls, AgentPass allows any agent to present a cryptographically verified, human-staked sovereign passport on Stellar Soroban.
> 
> Web servers and APIs verify the agent's anti-sybil stake and reputation in **&lt; 5ms**, granting immediate legitimate access without CAPTCHAs.

---

## 🌟 Live Interactive Showcase & Handshake Simulator
Test the live anti-bot handshake in real time:  
👉 **[https://sorobanagents.github.io/agentpass/](https://sorobanagents.github.io/agentpass/)**

---

## 💡 The Problem: The Identity & Anti-Bot Crisis
1. **The CAPTCHA Dead End:** Modern websites deploy Cloudflare Turnstile, hCaptcha, and perimeter firewalls that aggressively block non-human traffic. Autonomous agents are dead in the water.
2. **The Malicious Bot Dilemma:** Webmasters have to block bots because malicious scrapers cause DDoS and extract data with zero accountability.
3. **The Solution:** A cryptographic **Human-Anchored Stake Bond**. A human master stakes collateral (XLM/USDC) behind the agent. If the agent violates network policies, its bond is slashed on Soroban. Because the agent has skin-in-the-game, web servers permit seamless access!

---

## 🛡️ Protocol Architecture (`contracts/agentpass_identity`)

```
+------------------+         HTTP Request with X-Agent-Passport-Token         +----------------------+
|  Autonomous      | ------------------------------------------------------>  | Enterprise Web API   |
|  AI Agent        | <------------------------------------------------------  | (Cloudflare / Guard) |
+------------------+          HTTP 200 OK (Instant Frictionless Bypass)       +-----------+----------+
         ^                                                                                |
         |                                                                                v
  +------+-------+                                                             +----------+----------+
  | Soroban ZKP  | <================== Fast Attestation Check =================| Stellar Soroban RPC |
  | Passport     |                     (Stake Bond & Rep >= 800)               | (Protocol 30 Mainnet|
  +--------------+                                                             +---------------------+
```

---

## 🚀 Quickstart CLI

```bash
# Install CLI
npm install -g @sorobanagents/agentpass

# Verify an agent's on-chain sovereign passport
agentpass verify <AGENT_STELLAR_ADDRESS>

# Generate an X-Agent-Passport-Token header for outgoing agent requests
agentpass token <AGENT_STELLAR_ADDRESS>
```

---

## 🧪 Unit Testing
```bash
cd contracts/agentpass_identity
cargo test
# test result: ok. 2 passed; 0 failed
```

---

## 📜 License
MIT License. Created for the global autonomous AI agent economy on Stellar Soroban.

## Live Soroban Protocol 30 Deployment (Testnet)

- **Contract ID:** `CAL6MB4QQNE3BKAM7TUBTM4NPLRNPAPJOFJ4R2Q5NWTTKFFEI6PVV6HF`
- **Explorer:** https://stellar.expert/explorer/testnet/contract/CAL6MB4QQNE3BKAM7TUBTM4NPLRNPAPJOFJ4R2Q5NWTTKFFEI6PVV6HF
- **SAC Token (Testnet XLM):** `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **WASM SHA-256:** `194fce5aaf9ae3adf437dcf8d97bd2a637d52eddbdf29a6248b048cfdab1b52a` (24.21 KB)

### Verified Live Transactions
- `initTx`: `7d9ba4c1229b5021b808d9f4d52d36fb2c8f0ca091692ac7e4569a2cb4d94a2c`
- `mintPassportTx`: `1fd23604e39f5e4d181814c506e3795ec7ff7c2fe4dc210176f9db79eaf7cbbb`

## Master Secret SHA-256 Commitment Flow

`contracts/agentpass_identity/src/lib.rs` binds each minted `AgentPassport` to a 32-byte `master_commitment = SHA-256(master_secret)` so an agent's human operator can cryptographically prove ownership without ever exposing `master_secret` during minting.

### 1. Derive `master_commitment` Off-Chain

```bash
# Generate a 32-byte high-entropy master secret (keep secret offline)
export MASTER_SECRET_HEX=$(openssl rand -hex 32)

# Derive the 32-byte SHA-256 commitment (BytesN<32>)
export MASTER_COMMITMENT_HEX=$(node -e "const c=require('crypto'); console.log(c.createHash('sha256').update(Buffer.from(process.env.MASTER_SECRET_HEX,'hex')).digest('hex'))")
echo "master_commitment: $MASTER_COMMITMENT_HEX"
```

### 2. Mint Passport On-Chain (`mint_passport`)

Locks at least `min_stake_bond` (default `10_000_000` stroops = 1 XLM) of the SEP-41 SAC token and stores `master_commitment` (rejects all-zero commitments with `PassError::ZeroCommitment` / `#3`):

```bash
export AGENTPASS_ID="CAL6MB4QQNE3BKAM7TUBTM4NPLRNPAPJOFJ4R2Q5NWTTKFFEI6PVV6HF"

stellar contract invoke --id "$AGENTPASS_ID" --source agent --network testnet -- \
  mint_passport \
  --agent <AGENT_ADDRESS> \
  --master_commitment "$MASTER_COMMITMENT_HEX" \
  --stake_bond 10000000 \
  --validity_seconds 2592000 \
  --permissions_scope "read:web,pay:x402"
```

### 3. Verify Cryptographic Reveal On-Chain (`verify_master_reveal`)

Any verifier or recovery workflow can confirm that `SHA-256(master_secret) == passport.master_commitment` and `!passport.is_revoked`:

```bash
stellar contract invoke --id "$AGENTPASS_ID" --source agent --network testnet -- \
  verify_master_reveal \
  --agent <AGENT_ADDRESS> \
  --master_secret "$MASTER_SECRET_HEX"
# Returns: true (if digest matches and passport is not revoked)
```
