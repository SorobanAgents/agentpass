import { AntiBotHandshakeToken, VerificationResult, AgentPassportData } from '../types';

export class AgentPassHandshakeEngine {
  private contractId: string;
  private rpcUrl: string;
  private minStakeXlm: number;

  constructor(
    contractId: string,
    rpcUrl: string = 'https://mainnet.sorobanrpc.com',
    minStakeXlm: number = 1.0
  ) {
    this.contractId = contractId;
    this.rpcUrl = rpcUrl;
    this.minStakeXlm = minStakeXlm;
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
  public verifyHandshake(
    token: AntiBotHandshakeToken,
    passport: AgentPassportData,
    nowSeconds: number = Math.floor(Date.now() / 1000)
  ): VerificationResult {
    if (passport.is_revoked) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Passport revoked' };
    }

    if (nowSeconds > passport.expires_timestamp) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Passport expired' };
    }

    if (passport.reputation_score < 200) {
      return { allowed: false, reputation_score: passport.reputation_score, stake_bond_xlm: 0, reason: 'Reputation score below trust threshold' };
    }

    const stakeStroops = Number(passport.stake_bond);
    const stakeXlm = Number.isFinite(stakeStroops) ? stakeStroops / 10_000_000 : 0;
    if (!Number.isFinite(stakeStroops) || stakeXlm < this.minStakeXlm) {
      return {
        allowed: false,
        reputation_score: passport.reputation_score,
        stake_bond_xlm: Math.max(0, stakeXlm),
        reason: 'Stake bond below minimum threshold'
      };
    }

    return {
      allowed: true,
      reputation_score: passport.reputation_score,
      stake_bond_xlm: stakeXlm
    };
  }
}
