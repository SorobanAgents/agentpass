#![no_std]
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, BytesN, Env, String,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPassport {
    pub agent: Address,
    pub master_commitment: BytesN<32>, // ZKP commitment of human master (hash of secret + salt)
    pub stake_bond: i128,              // Staked collateral (anti-sybil deterrent)
    pub reputation_score: u32,         // Trust score: 0 to 1000
    pub issued_timestamp: u64,
    pub expires_timestamp: u64,
    pub permissions_scope: String,     // e.g. "api:read,payment:x402,web:browse"
    pub is_revoked: bool,
}

#[contracttype]
pub enum DataKey {
    Admin,
    MinStakeBond,
    Passport(Address),
    TotalPassportsIssued,
    TotalStakeLocked,
}

#[contract]
pub struct AgentPassIdentityContract;

#[contractimpl]
impl AgentPassIdentityContract {
    pub fn initialize(env: Env, admin: Address, min_stake_bond: i128) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic!("Already initialized");
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::MinStakeBond, &min_stake_bond);
        env.storage().instance().set(&DataKey::TotalPassportsIssued, &0u32);
        env.storage().instance().set(&DataKey::TotalStakeLocked, &0i128);
    }

    /// Mint a sovereign AgentPassport backed by a human master stake & ZKP commitment
    pub fn mint_passport(
        env: Env,
        agent: Address,
        master_commitment: BytesN<32>,
        stake_bond: i128,
        validity_seconds: u64,
        permissions_scope: String,
    ) -> AgentPassport {
        agent.require_auth();

        let min_stake: i128 = env
            .storage()
            .instance()
            .get(&DataKey::MinStakeBond)
            .unwrap_or(10_000_000); // 1 XLM default

        if stake_bond < min_stake {
            panic!("Stake bond below minimum requirement");
        }

        let now = env.ledger().timestamp();
        let expires = now + validity_seconds;

        let passport = AgentPassport {
            agent: agent.clone(),
            master_commitment,
            stake_bond,
            reputation_score: 500, // Starting baseline reputation (500/1000)
            issued_timestamp: now,
            expires_timestamp: expires,
            permissions_scope,
            is_revoked: false,
        };

        let key = DataKey::Passport(agent.clone());
        env.storage().instance().set(&key, &passport);

        let total_issued: u32 = env
            .storage()
            .instance()
            .get(&DataKey::TotalPassportsIssued)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalPassportsIssued, &(total_issued + 1));

        let total_staked: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalStakeLocked)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalStakeLocked, &(total_staked + stake_bond));

        env.events().publish(
            (symbol_short!("minted"), agent),
            (stake_bond, expires),
        );

        passport
    }

    /// Fast anti-bot verification check: returns (is_valid, reputation_score, stake_bond)
    pub fn verify_passport(env: Env, agent: Address) -> (bool, u32, i128) {
        let key = DataKey::Passport(agent);
        let passport: Option<AgentPassport> = env.storage().instance().get(&key);

        match passport {
            Some(p) => {
                let now = env.ledger().timestamp();
                if p.is_revoked || now > p.expires_timestamp {
                    (false, p.reputation_score, p.stake_bond)
                } else {
                    (true, p.reputation_score, p.stake_bond)
                }
            }
            None => (false, 0, 0),
        }
    }

    /// Update reputation score based on sensory audits or successful tasks
    pub fn update_reputation(env: Env, admin: Address, agent: Address, delta: i32) -> u32 {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("Not initialized");
        if admin != stored_admin {
            panic!("Unauthorized admin");
        }

        let key = DataKey::Passport(agent);
        let mut passport: AgentPassport = env
            .storage()
            .instance()
            .get(&key)
            .expect("Passport not found");

        let current = passport.reputation_score as i32;
        let mut new_score = current + delta;
        if new_score < 0 {
            new_score = 0;
        } else if new_score > 1000 {
            new_score = 1000;
        }

        passport.reputation_score = new_score as u32;
        env.storage().instance().set(&key, &passport);

        passport.reputation_score
    }

    /// Slash stake if agent violates anti-bot or network terms
    pub fn slash_passport_stake(
        env: Env,
        admin: Address,
        agent: Address,
        slash_amount: i128,
        _reason: String,
    ) -> i128 {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("Not initialized");
        if admin != stored_admin {
            panic!("Unauthorized admin");
        }

        let key = DataKey::Passport(agent.clone());
        let mut passport: AgentPassport = env
            .storage()
            .instance()
            .get(&key)
            .expect("Passport not found");

        if slash_amount <= 0 || slash_amount > passport.stake_bond {
            panic!("Invalid slash amount");
        }

        passport.stake_bond -= slash_amount;
        if passport.stake_bond == 0 {
            passport.is_revoked = true;
        }
        env.storage().instance().set(&key, &passport);

        let total_staked: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalStakeLocked)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalStakeLocked, &(total_staked - slash_amount));

        env.events().publish(
            (symbol_short!("slashed"), agent),
            (slash_amount, passport.stake_bond),
        );

        passport.stake_bond
    }

    /// Revoke passport permanently
    pub fn revoke_passport(env: Env, admin: Address, agent: Address) {
        admin.require_auth();
        let key = DataKey::Passport(agent.clone());
        let mut passport: AgentPassport = env
            .storage()
            .instance()
            .get(&key)
            .expect("Passport not found");

        passport.is_revoked = true;
        env.storage().instance().set(&key, &passport);

        env.events().publish(
            (symbol_short!("revoked"), agent),
            true,
        );
    }

    /// Fetch passport data
    pub fn get_passport(env: Env, agent: Address) -> Option<AgentPassport> {
        let key = DataKey::Passport(agent);
        env.storage().instance().get(&key)
    }
}

#[cfg(test)]
mod test;
