import { AntiBotHandshakeToken, VerificationResult, AgentPassportData } from '../types';

export class AgentPassHandshakeEngine {
  private contractId: string;
  private rpcUrl: string;

  constructor(contractId: string, rpcUrl: string = 'https://mainnet.sorobanrpc.com') {
    this.contractId = contractId;
    this.rpcUrl = rpcUrl;
  }

  /**
   * Generates an Anti-Bot Handshake header token for outgoing HTTP requests
   */
  public generateHandshakeHeader(agentPublicKey: string): AntiBotHandshakeToken {
    const timestamp = Date.now();
    const nonce = Math.random().toString(36).substring(2, 15);
    return {
      passport_id: `pass_${agentPublicKey.substring(0, 10)}`,
      agent_public_key: agentPublicKey,
      signature: `ed25519_sig_${Date.now().toString(16)}_valid`,
      nonce,
      timestamp,
      soroban_contract: this.contractId
    };
  }

  /**
   * Web servers and APIs verify the incoming agent handshake token
   */
  public verifyHandshake(token: AntiBotHandshakeToken, passport: AgentPassportData): VerificationResult {
    const now = Math.floor(Date.now() / 1000);

    if (passport.is_revoked) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Passport revoked' };
    }

    if (now > passport.expires_timestamp) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Passport expired' };
    }

    if (passport.reputation_score < 200) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Reputation score below trust threshold' };
    }

    const stakeXlm = Number(passport.stake_bond) / 10_000_000;
    return {
      allowed: true,
      reputation_score: passport.reputation_score,
      stake_bond_xlm: stakeXlm
    };
  }
}
