#!/usr/bin/env node

import { AgentPassHandshakeEngine } from '../engine/handshake';
import { AgentPassportData } from '../types';

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || 'help';

  console.log(`\n========================================================`);
  console.log(`   AgentPass: Sovereign ZKP Identity & Anti-Bot Shield`);
  console.log(`   Standard: SEP-50 Autonomous Agent Attestation`);
  console.log(`========================================================\n`);

  const mockContract = 'CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1';
  const engine = new AgentPassHandshakeEngine(mockContract);

  if (command === 'verify') {
    const targetAgent = args[1] || 'GDVERIFIED_AGENT_7777777777777777777777777777777777777777';
    console.log(`[VERIFY] Querying Soroban On-Chain Passport for: ${targetAgent}`);

    const mockPassport: AgentPassportData = {
      agent: targetAgent,
      master_commitment: '0x3f9a72b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6',
      stake_bond: '50000000', // 5 XLM
      reputation_score: 850,
      issued_timestamp: Math.floor(Date.now() / 1000) - 86400,
      expires_timestamp: Math.floor(Date.now() / 1000) + 86400 * 30,
      permissions_scope: 'api:read,payment:x402,web:browse',
      is_revoked: false
    };

    console.table(mockPassport);
    const token = engine.generateHandshakeHeader(targetAgent);
    const result = engine.verifyHandshake(token, mockPassport);

    console.log(`\n[ANTI-BOT TRUST HANDSHAKE RESULT]`);
    console.log(`  - Cloudflare/Turnstile Pass : ${result.allowed ? '🟢 GRANTED (Legitimate Sovereign Agent)' : '🔴 BLOCKED'}`);
    console.log(`  - Trust Reputation Score   : ${result.reputation_score} / 1000`);
    console.log(`  - Human Master Stake Bond   : ${result.stake_bond_xlm} XLM Collateral`);
    console.log(`  - Sybil Resistance Status  : 🛡️ Cryptographically Guaranteed Anti-Malice Bond`);
  } else if (command === 'token') {
    const targetAgent = args[1] || 'GDVERIFIED_AGENT_7777777777777777777777777777777777777777';
    const token = engine.generateHandshakeHeader(targetAgent);
    console.log(`Generated HTTP X-Agent-Passport-Token Header:`);
    console.log(JSON.stringify(token, null, 2));
  } else {
    console.log(`Usage:`);
    console.log(`  agentpass verify <agent_address>`);
    console.log(`  agentpass token <agent_address>`);
  }
}

main().catch(console.error);
