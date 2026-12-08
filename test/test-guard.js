const http = require('http');
const assert = require('assert');
const { Keypair } = require('@stellar/stellar-sdk');
const { AgentPassWafGuard, AgentPassBrowserHook } = require('../dist/index.js');

function startTestServer(middleware, port) {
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
  return new Promise(resolve => server.listen(port, () => resolve(server)));
}

async function testGuard() {
  console.log('--- Testing AgentPass WAF Guard, Browser Hooks & Optional Soroban RPC Verify ---');

  const validKeypair = Keypair.random().publicKey();
  const revokedKeypair = Keypair.random().publicKey();

  const offlineGuard = new AgentPassWafGuard('CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1');
  const serverOffline = await startTestServer(offlineGuard.middleware(), 3498);

  let rpcCalls = 0;
  const mockSorobanClient = {
    async simulateRead(caller, method, _arg) {
      rpcCalls++;
      assert.strictEqual(method, 'verify_passport');
      if (caller === validKeypair) {
        return {
          agent: validKeypair,
          stake_bond: '25000000', // 2.5 XLM
          reputation_score: 600,
          expires_timestamp: Math.floor(Date.now() / 1000) + 3600,
          is_revoked: false
        };
      }
      if (caller === revokedKeypair) {
        return {
          agent: revokedKeypair,
          stake_bond: '25000000',
          reputation_score: 600,
          expires_timestamp: Math.floor(Date.now() / 1000) + 3600,
          is_revoked: true
        };
      }
      throw new Error('Soroban RPC simulation error');
    }
  };

  const onChainGuard = new AgentPassWafGuard(
    'CAL6MB4QQNE3BKAM7TUBTM4NPLRNPAPJOFJ4R2Q5NWTTKFFEI6PVV6HF',
    300,
    1.0,
    {
      verifyOnChain: true,
      cacheTtlMs: 80,
      sorobanClient: mockSorobanClient
    }
  );
  const serverOnChain = await startTestServer(onChainGuard.middleware(), 3497);

  try {
    // Test 1: Unstaked Bot -> 403 Captcha Challenge (offline default)
    const res1 = await fetch('http://localhost:3498/data');
    const data1 = await res1.json();
    assert.strictEqual(res1.status, 403);
    assert.strictEqual(data1.status, 'CAPTCHA_CHALLENGE_REQUIRED');
    console.log('  ✓ Test 1 Passed: Unstaked Bot challenged with Captcha');

    // Test 2: Sovereign Agent offline mode -> 200 OK with zero RPC calls
    const token = {
      passport_id: 'pass_GDVERIFIED7',
      agent_public_key: validKeypair,
      signature: 'ed25519_sig_valid',
      nonce: 'nonce_123',
      timestamp: Date.now(),
      soroban_contract: 'CAQ_AGENTPASS_SOVEREIGN_MAINNET_V1'
    };
    const res2 = await fetch('http://localhost:3498/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(token)
    });
    const data2 = await res2.json();
    assert.strictEqual(res2.status, 200);
    assert.strictEqual(data2.status, 'UNLOCKED_FRICTIONLESS_ACCESS');
    assert.strictEqual(res2.headers.get('x-agent-pass-clearance'), 'GRANTED_SEP50_SOVEREIGN');
    assert.strictEqual(rpcCalls, 0);
    console.log('  ✓ Test 2 Passed: Offline Default Mode Stays Fast (0 RPC Calls)');

    // Test 3: On-chain verify_passport cache MISS -> 200 OK, rpcCalls == 1
    const res3 = await fetch('http://localhost:3497/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(token)
    });
    assert.strictEqual(res3.status, 200);
    assert.strictEqual(res3.headers.get('x-agent-pass-onchain-cache'), 'MISS');
    assert.strictEqual(rpcCalls, 1);
    console.log('  ✓ Test 3 Passed: Live Soroban verify_passport Granted Access (Cache MISS)');

    // Test 4: Second request within TTL -> Cache HIT, rpcCalls still 1
    const res4 = await fetch('http://localhost:3497/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(token)
    });
    assert.strictEqual(res4.status, 200);
    assert.strictEqual(res4.headers.get('x-agent-pass-onchain-cache'), 'HIT');
    assert.strictEqual(rpcCalls, 1);
    console.log('  ✓ Test 4 Passed: Subsequent Request Served From TTL Cache (Cache HIT)');

    // Test 5: After TTL expiry, guard re-queries Soroban RPC (rpcCalls == 2)
    await new Promise(r => setTimeout(r, 100));
    const res5 = await fetch('http://localhost:3497/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(token)
    });
    assert.strictEqual(res5.status, 200);
    assert.strictEqual(res5.headers.get('x-agent-pass-onchain-cache'), 'MISS');
    assert.strictEqual(rpcCalls, 2);
    console.log('  ✓ Test 5 Passed: Expired Cache Entry Re-Verified On-Chain');

    // Test 6: Revoked on-chain passport rejected with 403 ONCHAIN_PASSPORT_REJECTED
    const revokedToken = { ...token, agent_public_key: revokedKeypair };
    const res6 = await fetch('http://localhost:3497/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(revokedToken)
    });
    const data6 = await res6.json();
    assert.strictEqual(res6.status, 403);
    assert.strictEqual(data6.error, 'ONCHAIN_PASSPORT_REJECTED');
    console.log('  ✓ Test 6 Passed: Revoked On-Chain Passport Rejected with HTTP 403');

    // Test 7: Soroban RPC error fails closed with HTTP 403
    const unknownToken = { ...token, agent_public_key: Keypair.random().publicKey() };
    const res7 = await fetch('http://localhost:3497/data', {
      headers: AgentPassBrowserHook.getBrowserHeaders(unknownToken)
    });
    assert.strictEqual(res7.status, 403);
    console.log('  ✓ Test 7 Passed: Soroban RPC Simulation Failure Fails Closed with HTTP 403');

    console.log('\n🎉 ALL 7 AGENTPASS WAF GUARD & SOROBAN RPC VERIFICATION TESTS PASSED!\n');
  } finally {
    serverOffline.close();
    serverOnChain.close();
  }
}

testGuard().catch(err => {
  console.error('Test Failed:', err);
  process.exit(1);
});
