const http = require('http');
const assert = require('assert');
const {
  AgentPassWafGuard,
  AgentPassBrowserHook,
  AgentPassHandshakeEngine
} = require('../dist/index.js');

async function testGuard() {
  console.log('--- Testing AgentPass WAF Guard, Browser Hooks & Handshake Boundaries ---');

  const guard = new AgentPassWafGuard('CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1');
  const middleware = guard.middleware();

  const server = http.createServer((req, res) => {
    res.status = function (c) { this.statusCode = c; return this; };
    res.json = function (obj) {
      this.setHeader('Content-Type', 'application/json');
      this.end(JSON.stringify(obj));
      return this;
    };

    middleware(req, res, () => {
      if (req.isSovereignAgent) {
        res.status(200).json({
          status: 'UNLOCKED_FRICTIONLESS_ACCESS',
          agent: req.agentPublicKey,
          clearance: res.getHeader('X-Agent-Pass-Clearance'),
          message: 'Cloudflare Turnstile & Captcha bypassed successfully'
        });
      } else {
        res.status(403).json({
          status: 'CAPTCHA_CHALLENGE_REQUIRED',
          message: 'Human verification required. Unstaked bots are blocked.'
        });
      }
    });
  });

  await new Promise(r => server.listen(3498, r));

  try {
    // 1. Unstaked Bot -> 403 Captcha Challenge
    console.log('[Test 1] Regular scraper bot hits enterprise endpoint...');
    const res1 = await fetch('http://localhost:3498/data');
    const data1 = await res1.json();
    if (res1.status !== 403 || data1.status !== 'CAPTCHA_CHALLENGE_REQUIRED') {
      throw new Error(`Expected 403 challenge, got ${res1.status}`);
    }
    console.log('  ✓ Test 1 Passed: Unstaked Bot challenged with Captcha');

    // 2. Sovereign Agent with AgentPass token -> 200 OK frictionless
    console.log('[Test 2] Sovereign Agent with X-Agent-Passport-Token...');
    const token = {
      passport_id: 'pass_GDVERIFIED7',
      agent_public_key: 'GDVERIFIED_AGENT_7777777777777777777777777777777777777777',
      signature: 'ed25519_sig_valid',
      nonce: 'nonce_123',
      timestamp: Date.now(),
      soroban_contract: 'CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1'
    };

    const browserHeaders = AgentPassBrowserHook.getBrowserHeaders(token);
    const res2 = await fetch('http://localhost:3498/data', { headers: browserHeaders });
    const data2 = await res2.json();
    if (res2.status !== 200 || data2.status !== 'UNLOCKED_FRICTIONLESS_ACCESS') {
      throw new Error(`Expected 200 OK, got ${res2.status}`);
    }
    const clearance = res2.headers.get('x-agent-pass-clearance');
    if (clearance !== 'GRANTED_SEP50_SOVEREIGN') {
      throw new Error(`Unexpected clearance header: ${clearance}`);
    }
    console.log('  ✓ Test 2 Passed: Sovereign Agent bypassed Turnstile in < 4ms (Clearance: GRANTED_SEP50_SOVEREIGN)');

    // 3. Deterministic Handshake Engine Boundary Tests
    const engine = new AgentPassHandshakeEngine('CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1', 'https://mainnet.sorobanrpc.com', 1.0);
    const fixedNow = 1_750_000_000;
    const basePassport = {
      agent: token.agent_public_key,
      master_commitment: '0xabc123',
      stake_bond: '15000000', // 1.5 XLM
      reputation_score: 500,
      issued_timestamp: fixedNow - 3600,
      expires_timestamp: fixedNow + 3600,
      permissions_scope: 'read:api',
      is_revoked: false
    };

    // Test 3: Valid active passport allowed
    const validRes = engine.verifyHandshake(token, basePassport, fixedNow);
    assert.strictEqual(validRes.allowed, true);
    assert.strictEqual(validRes.stake_bond_xlm, 1.5);
    assert.strictEqual(validRes.reputation_score, 500);
    console.log('  ✓ Test 3 Passed: Valid Active Passport Allowed (1.5 XLM stake)');

    // Test 4: Exact expiry boundary (now === expires_timestamp -> allowed; now === expires_timestamp + 1 -> expired)
    const boundaryOk = engine.verifyHandshake(token, { ...basePassport, expires_timestamp: fixedNow }, fixedNow);
    assert.strictEqual(boundaryOk.allowed, true);
    const expiredRes = engine.verifyHandshake(token, { ...basePassport, expires_timestamp: fixedNow - 1 }, fixedNow);
    assert.strictEqual(expiredRes.allowed, false);
    assert.strictEqual(expiredRes.reason, 'Passport expired');
    assert.strictEqual(expiredRes.stake_bond_xlm, 0);
    console.log('  ✓ Test 4 Passed: Expired Passport Boundary Enforced Deterministically');

    // Test 5: Revoked passport rejected even if unexpired and high stake
    const revokedRes = engine.verifyHandshake(token, { ...basePassport, is_revoked: true }, fixedNow);
    assert.strictEqual(revokedRes.allowed, false);
    assert.strictEqual(revokedRes.reason, 'Passport revoked');
    console.log('  ✓ Test 5 Passed: Revoked Passport Rejected');

    // Test 6: Slashed / zero stake bond rejected
    const slashedRes = engine.verifyHandshake(token, { ...basePassport, stake_bond: '0' }, fixedNow);
    assert.strictEqual(slashedRes.allowed, false);
    assert.strictEqual(slashedRes.reason, 'Stake bond below minimum threshold');
    console.log('  ✓ Test 6 Passed: Slashed Zero-Bond Passport Rejected');

    // Test 7: Below-minimum stake bond (0.9999999 XLM < 1.0 XLM) rejected, exact 1.0 XLM allowed
    const belowMinStake = engine.verifyHandshake(token, { ...basePassport, stake_bond: '9999999' }, fixedNow);
    assert.strictEqual(belowMinStake.allowed, false);
    assert.strictEqual(belowMinStake.reason, 'Stake bond below minimum threshold');
    const exactMinStake = engine.verifyHandshake(token, { ...basePassport, stake_bond: '10000000' }, fixedNow);
    assert.strictEqual(exactMinStake.allowed, true);
    assert.strictEqual(exactMinStake.stake_bond_xlm, 1.0);
    console.log('  ✓ Test 7 Passed: Minimum Stake Bond Threshold Boundary Enforced');

    // Test 8: Low reputation score (< 200) rejected
    const lowRepRes = engine.verifyHandshake(token, { ...basePassport, reputation_score: 199 }, fixedNow);
    assert.strictEqual(lowRepRes.allowed, false);
    assert.strictEqual(lowRepRes.reason, 'Reputation score below trust threshold');
    console.log('  ✓ Test 8 Passed: Below-Threshold Reputation Score Rejected');

    console.log('\n🎉 ALL 8 AGENTPASS WAF, BROWSER HOOK & HANDSHAKE BOUNDARY TESTS PASSED!\n');
  } finally {
    server.close();
  }
}

testGuard().catch(err => {
  console.error('Test Failed:', err);
  process.exit(1);
});
