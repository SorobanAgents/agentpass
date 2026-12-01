#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Bytes,
    BytesN, Env, String,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PassError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    ZeroCommitment = 3,
    StakeBelowMinimum = 4,
    PassportNotFound = 5,
    UnauthorizedAdmin = 6,
    InvalidSlashAmount = 7,
    PassportNotExpiredOrRevoked = 8,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPassport {
    pub agent: Address,
    pub master_commitment: BytesN<32>,
    pub stake_bond: i128,
    pub reputation_score: u32,
    pub issued_timestamp: u64,
    pub expires_timestamp: u64,
    pub permissions_scope: String,
    pub is_revoked: bool,
}

#[contracttype]
pub enum DataKey {
    Admin,
    Token,
    Treasury,
    MinStakeBond,
    Passport(Address),
    TotalPassportsIssued,
    TotalStakeLocked,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassportMintedEvent {
    pub agent: Address,
    pub stake_bond: i128,
    pub expires_timestamp: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassportSlashedEvent {
    pub agent: Address,
    pub slash_amount: i128,
    pub remaining_bond: i128,
}

#[contract]
pub struct AgentPassIdentityContract;

#[contractimpl]
impl AgentPassIdentityContract {
    pub fn initialize(
        env: Env,
        admin: Address,
        token: Address,
        treasury: Address,
        min_stake_bond: i128,
    ) -> Result<(), PassError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(PassError::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Treasury, &treasury);
        env.storage()
            .instance()
            .set(&DataKey::MinStakeBond, &min_stake_bond);
        env.storage()
            .instance()
            .set(&DataKey::TotalPassportsIssued, &0u32);
        env.storage()
            .instance()
            .set(&DataKey::TotalStakeLocked, &0i128);
        Ok(())
    }

    /// Mints an AI Passport while locking real SAC stake collateral and a SHA-256 master commitment.
    pub fn mint_passport(
        env: Env,
        agent: Address,
        master_commitment: BytesN<32>,
        stake_bond: i128,
        validity_seconds: u64,
        permissions_scope: String,
    ) -> Result<AgentPassport, PassError> {
        agent.require_auth();

        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(PassError::NotInitialized)?;
        let min_stake: i128 = env
            .storage()
            .instance()
            .get(&DataKey::MinStakeBond)
            .unwrap_or(10_000_000);

        if master_commitment == BytesN::from_array(&env, &[0u8; 32]) {
            return Err(PassError::ZeroCommitment);
        }
        if stake_bond < min_stake {
            return Err(PassError::StakeBelowMinimum);
        }

        token::Client::new(&env, &token_addr).transfer(
            &agent,
            &env.current_contract_address(),
            &stake_bond,
        );

        let now = env.ledger().timestamp();
        let expires = now + validity_seconds;
        let passport = AgentPassport {
            agent: agent.clone(),
            master_commitment,
            stake_bond,
            reputation_score: 500,
            issued_timestamp: now,
            expires_timestamp: expires,
            permissions_scope,
            is_revoked: false,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Passport(agent.clone()), &passport);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::Passport(agent.clone()), 100_000, 200_000);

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

        PassportMintedEvent {
            agent,
            stake_bond,
            expires_timestamp: expires,
        }
        .publish(&env);

        Ok(passport)
    }

    pub fn verify_passport(env: Env, agent: Address) -> (bool, u32, i128) {
        let passport: Option<AgentPassport> =
            env.storage().persistent().get(&DataKey::Passport(agent));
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

    /// Cryptographic ownership check: verifies SHA-256(master_secret) matches on-chain commitment.
    pub fn verify_master_reveal(env: Env, agent: Address, master_secret: Bytes) -> bool {
        let passport: Option<AgentPassport> =
            env.storage().persistent().get(&DataKey::Passport(agent));
        match passport {
            Some(p) => {
                let digest: BytesN<32> = env.crypto().sha256(&master_secret).into();
                digest == p.master_commitment && !p.is_revoked
            }
            None => false,
        }
    }

    pub fn update_reputation(
        env: Env,
        admin: Address,
        agent: Address,
        delta: i32,
    ) -> Result<u32, PassError> {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(PassError::NotInitialized)?;
        if admin != stored_admin {
            return Err(PassError::UnauthorizedAdmin);
        }

        let mut passport: AgentPassport = env
            .storage()
            .persistent()
            .get(&DataKey::Passport(agent.clone()))
            .ok_or(PassError::PassportNotFound)?;

        let updated = (passport.reputation_score as i32 + delta).clamp(0, 1000) as u32;
        passport.reputation_score = updated;
        env.storage()
            .persistent()
            .set(&DataKey::Passport(agent), &passport);
        Ok(updated)
    }

    /// Slashes locked SAC bond from an abusive agent directly to treasury.
    pub fn slash_passport_stake(
        env: Env,
        admin: Address,
        agent: Address,
        slash_amount: i128,
        _reason: String,
    ) -> Result<i128, PassError> {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(PassError::NotInitialized)?;
        if admin != stored_admin {
            return Err(PassError::UnauthorizedAdmin);
        }

        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(PassError::NotInitialized)?;
        let treasury: Address = env
            .storage()
            .instance()
            .get(&DataKey::Treasury)
            .ok_or(PassError::NotInitialized)?;

        let mut passport: AgentPassport = env
            .storage()
            .persistent()
            .get(&DataKey::Passport(agent.clone()))
            .ok_or(PassError::PassportNotFound)?;

        if slash_amount <= 0 || slash_amount > passport.stake_bond {
            return Err(PassError::InvalidSlashAmount);
        }

        passport.stake_bond -= slash_amount;
        if passport.stake_bond == 0 {
            passport.is_revoked = true;
        }
        env.storage()
            .persistent()
            .set(&DataKey::Passport(agent.clone()), &passport);

        let total_staked: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalStakeLocked)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalStakeLocked, &(total_staked - slash_amount));

        token::Client::new(&env, &token_addr).transfer(
            &env.current_contract_address(),
            &treasury,
            &slash_amount,
        );

        PassportSlashedEvent {
            agent,
            slash_amount,
            remaining_bond: passport.stake_bond,
        }
        .publish(&env);

        Ok(passport.stake_bond)
    }

    /// Allows unrevoked agent to reclaim remaining SAC bond after passport expiry.
    pub fn withdraw_expired_bond(env: Env, agent: Address) -> Result<i128, PassError> {
        agent.require_auth();
        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(PassError::NotInitialized)?;
        let mut passport: AgentPassport = env
            .storage()
            .persistent()
            .get(&DataKey::Passport(agent.clone()))
            .ok_or(PassError::PassportNotFound)?;

        if passport.is_revoked || env.ledger().timestamp() <= passport.expires_timestamp || passport.stake_bond <= 0 {
            return Err(PassError::PassportNotExpiredOrRevoked);
        }

        let bond = passport.stake_bond;
        passport.stake_bond = 0;
        passport.is_revoked = true;
        env.storage()
            .persistent()
            .set(&DataKey::Passport(agent.clone()), &passport);

        let total_staked: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalStakeLocked)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::TotalStakeLocked, &(total_staked - bond));

        token::Client::new(&env, &token_addr).transfer(
            &env.current_contract_address(),
            &agent,
            &bond,
        );
        Ok(bond)
    }

    pub fn revoke_passport(env: Env, admin: Address, agent: Address) -> Result<(), PassError> {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(PassError::NotInitialized)?;
        if admin != stored_admin {
            return Err(PassError::UnauthorizedAdmin);
        }

        let mut passport: AgentPassport = env
            .storage()
            .persistent()
            .get(&DataKey::Passport(agent.clone()))
            .ok_or(PassError::PassportNotFound)?;
        passport.is_revoked = true;
        env.storage()
            .persistent()
            .set(&DataKey::Passport(agent), &passport);
        Ok(())
    }

    pub fn get_passport(env: Env, agent: Address) -> Option<AgentPassport> {
        env.storage().persistent().get(&DataKey::Passport(agent))
    }
}

#[cfg(test)]
mod test;
