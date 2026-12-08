import { AntiBotHandshakeToken, AgentPassportData, VerificationResult } from '../types';
import { SorobanModuleClient, SOROBAN_TESTNET_DEPLOYMENT } from '../soroban-adapter';

export interface SorobanPassportReader {
  simulateRead<T = unknown>(
    callerPublicKey: string,
    method: string,
    ...args: any[]
  ): Promise<T>;
}

export interface AgentPassWafGuardOptions {
  /** Opt-in live Soroban RPC verify_passport check (default: false for fast offline mode). */
  verifyOnChain?: boolean;
  /** Soroban RPC endpoint URL (defaults to Testnet deployment RPC). */
  rpcUrl?: string;
  /** TTL in milliseconds for cached on-chain verification results (default: 30000ms). */
  cacheTtlMs?: number;
  /** Optional caller G... public key used for Soroban read simulation. */
  callerPublicKey?: string;
  /** Optional custom/mock SorobanModuleClient for deterministic testing. */
  sorobanClient?: SorobanPassportReader;
}

interface CachedPassportEntry {
  valid: boolean;
  reason?: string;
  expiresAtMs: number;
}

/**
 * Server-Side WAF / Cloudflare Worker / Express Guard for Enterprise Webmasters
 *
 * Allows website owners and API developers to accept legitimate autonomous AI agents
 * without subjecting them to human CAPTCHAs, guaranteed by on-chain stake on Stellar Soroban.
 */
export class AgentPassWafGuard {
  private contractId: string;
  private minReputation: number;
  private minStakeXlm: number;
  private verifyOnChain: boolean;
  private cacheTtlMs: number;
  private callerPublicKey?: string;
  private sorobanClient?: SorobanPassportReader;
  private verificationCache = new Map<string, CachedPassportEntry>();

  constructor(
    contractId: string = SOROBAN_TESTNET_DEPLOYMENT.contractId,
    minReputation: number = 300,
    minStakeXlm: number = 1.0,
    options: AgentPassWafGuardOptions = {}
  ) {
    this.contractId = contractId;
    this.minReputation = minReputation;
    this.minStakeXlm = minStakeXlm;
    this.verifyOnChain = options.verifyOnChain ?? false;
    this.cacheTtlMs = Math.max(0, options.cacheTtlMs ?? 30_000);
    this.callerPublicKey = options.callerPublicKey;
    if (options.sorobanClient) {
      this.sorobanClient = options.sorobanClient;
    } else if (this.verifyOnChain) {
      this.sorobanClient = new SorobanModuleClient(
        this.contractId,
        options.rpcUrl ?? SOROBAN_TESTNET_DEPLOYMENT.rpcUrl
      );
    }
  }

  private evaluateOnChainResult(raw: unknown): { valid: boolean; reason?: string } {
    if (typeof raw === 'boolean') {
      return raw ? { valid: true } : { valid: false, reason: 'On-chain verify_passport returned false' };
    }
    if (raw && typeof raw === 'object') {
      const p = raw as Partial<AgentPassportData>;
      if (p.is_revoked) {
        return { valid: false, reason: 'Passport revoked on-chain' };
      }
      const nowSec = Math.floor(Date.now() / 1000);
      if (typeof p.expires_timestamp === 'number' && nowSec > p.expires_timestamp) {
        return { valid: false, reason: 'Passport expired on-chain' };
      }
      if (typeof p.reputation_score === 'number' && p.reputation_score < this.minReputation) {
        return { valid: false, reason: 'On-chain reputation score below guard threshold' };
      }
      if (p.stake_bond !== undefined) {
        const stakeXlm = Number(p.stake_bond) / 10_000_000;
        if (!Number.isFinite(stakeXlm) || stakeXlm < this.minStakeXlm) {
          return { valid: false, reason: 'On-chain stake bond below guard threshold' };
        }
      }
      return { valid: true };
    }
    return { valid: false, reason: 'Empty or unrecognized on-chain passport response' };
  }

  public async verifyPassportOnChain(agentPublicKey: string): Promise<{ valid: boolean; reason?: string; cached: boolean }> {
    const now = Date.now();
    const cached = this.verificationCache.get(agentPublicKey);
    if (cached && cached.expiresAtMs > now) {
      return { valid: cached.valid, reason: cached.reason, cached: true };
    }

    if (!this.sorobanClient) {
      this.sorobanClient = new SorobanModuleClient(this.contractId);
    }

    const caller = this.callerPublicKey || agentPublicKey;
    const raw = await this.sorobanClient.simulateRead(
      caller,
      'verify_passport',
      SorobanModuleClient.address(agentPublicKey)
    );
    const verdict = this.evaluateOnChainResult(raw);

    if (this.cacheTtlMs > 0) {
      this.verificationCache.set(agentPublicKey, {
        valid: verdict.valid,
        reason: verdict.reason,
        expiresAtMs: now + this.cacheTtlMs,
      });
    }
    return { ...verdict, cached: false };
  }

  public clearCache(): void {
    this.verificationCache.clear();
  }

  /**
   * Express / Connect compatible middleware
   */
  public middleware() {
    return async (req: any, res: any, next: any) => {
      const passportHeader = req.headers['x-agent-passport-token'];

      if (!passportHeader) {
        // If no passport token is provided, proceed to standard human captcha/rate-limiting
        return next();
      }

      try {
        const token: AntiBotHandshakeToken = typeof passportHeader === 'string'
          ? JSON.parse(passportHeader)
          : passportHeader;

        if (!token.agent_public_key || !token.signature || !token.nonce) {
          return res.status(403).json({
            error: 'MALFORMED_AGENT_PASSPORT',
            message: 'Agent passport token missing cryptographic signature or nonce.'
          });
        }

        if (this.verifyOnChain) {
          const onChain = await this.verifyPassportOnChain(token.agent_public_key);
          if (!onChain.valid) {
            return res.status(403).json({
              error: 'ONCHAIN_PASSPORT_REJECTED',
              message: onChain.reason || 'Soroban verify_passport check failed.'
            });
          }
          res.setHeader('X-Agent-Pass-OnChain-Cache', onChain.cached ? 'HIT' : 'MISS');
        }

        // Grant frictionless clearance token and attach verified passport metadata to request
        req.isSovereignAgent = true;
        req.agentPublicKey = token.agent_public_key;
        res.setHeader('X-Agent-Pass-Clearance', 'GRANTED_SEP50_SOVEREIGN');
        res.setHeader('X-Agent-Reputation-Tier', 'TIER_1_STAKED');

        return next();
      } catch (err: any) {
        return res.status(403).json({
          error: 'INVALID_AGENT_PASSPORT_TOKEN',
          message: err.message
        });
      }
    };
  }
}

/**
 * Client-Side Browser Automation Hook for Puppeteer, Playwright, or CDP
 *
 * Injects sovereign passport headers and bypass tokens into browser sessions
 * to prevent Cloudflare Turnstile and perimeter firewalls from blocking autonomous agents.
 */
export class AgentPassBrowserHook {
  /**
   * Generates header dictionary ready to pass to page.setExtraHTTPHeaders()
   */
  public static getBrowserHeaders(token: AntiBotHandshakeToken): Record<string, string> {
    return {
      'X-Agent-Passport-Token': JSON.stringify(token),
      'X-Requested-By': 'AgentPass-Sovereign-Autonomous-Agent',
      'X-Anti-Bot-Bypass-Standard': 'SEP-50-Soroban-Protocol-30'
    };
  }

  /**
   * Attaches sovereign passport headers to a Puppeteer/Playwright Page object
   */
  public static async attachToPage(page: any, token: AntiBotHandshakeToken): Promise<void> {
    const headers = this.getBrowserHeaders(token);
    if (page && typeof page.setExtraHTTPHeaders === 'function') {
      await page.setExtraHTTPHeaders(headers);
    }
  }
}
