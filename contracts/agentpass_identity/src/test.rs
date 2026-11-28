#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    Address, BytesN, Env, String,
};

#[test]
fn test_agentpass_minting_and_verification() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(AgentPassIdentityContract, ());
    let client = AgentPassIdentityContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let agent = Address::generate(&env);

    // Initialize with 10_000_000 stroops (1 XLM) min stake
    client.initialize(&admin, &10_000_000i128);

    let master_commitment = BytesN::from_array(&env, &[7u8; 32]);
    let stake = 50_000_000i128; // 5 XLM
    let validity = 86400u64; // 1 day
    let scope = String::from_str(&env, "api:read,payment:x402");

    let passport = client.mint_passport(&agent, &master_commitment, &stake, &validity, &scope);

    assert_eq!(passport.stake_bond, stake);
    assert_eq!(passport.reputation_score, 500);
    assert_eq!(passport.is_revoked, false);

    // Verify passport
    let (is_valid, rep, bond) = client.verify_passport(&agent);
    assert_eq!(is_valid, true);
    assert_eq!(rep, 500);
    assert_eq!(bond, stake);

    // Update reputation positively (+150)
    let new_rep = client.update_reputation(&admin, &agent, &150i32);
    assert_eq!(new_rep, 650);

    // Slash stake (-20_000_000)
    let reason = String::from_str(&env, "excessive_rate_limits");
    let remaining_stake = client.slash_passport_stake(&admin, &agent, &20_000_000i128, &reason);
    assert_eq!(remaining_stake, 30_000_000i128);

    // Check verification again
    let (is_valid_after, rep_after, bond_after) = client.verify_passport(&agent);
    assert_eq!(is_valid_after, true);
    assert_eq!(rep_after, 650);
    assert_eq!(bond_after, 30_000_000i128);
}

#[test]
fn test_agentpass_revocation() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(AgentPassIdentityContract, ());
    let client = AgentPassIdentityContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let agent = Address::generate(&env);

    client.initialize(&admin, &10_000_000i128);

    let master_commitment = BytesN::from_array(&env, &[9u8; 32]);
    let stake = 10_000_000i128;
    let validity = 3600u64;
    let scope = String::from_str(&env, "web:read");

    client.mint_passport(&agent, &master_commitment, &stake, &validity, &scope);
    client.revoke_passport(&admin, &agent);

    let (is_valid, _, _) = client.verify_passport(&agent);
    assert_eq!(is_valid, false);
}
