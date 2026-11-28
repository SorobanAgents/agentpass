export interface AgentPassportData {
  agent: string;
  master_commitment: string;
  stake_bond: string;
  reputation_score: number;
  issued_timestamp: number;
  expires_timestamp: number;
  permissions_scope: string;
  is_revoked: boolean;
}

export interface AntiBotHandshakeToken {
  passport_id: string;
  agent_public_key: string;
  signature: string;
  nonce: string;
  timestamp: number;
  soroban_contract: string;
}

export interface VerificationResult {
  allowed: boolean;
  reputation_score: number;
  stake_bond_xlm: number;
  reason?: string;
}
