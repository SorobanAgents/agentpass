#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    token::StellarAssetClient,
    Bytes, Env, String,
};

#[test]
fn test_sac_passport_mint_reveal_slash_and_expiry_withdraw() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let treasury = Address::generate(&env);
    let agent = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    let sac_admin = StellarAssetClient::new(&env, &sac.address());
    let token_client = token::Client::new(&env, &sac.address());
    sac_admin.mint(&agent, &100_000_000);

    let contract_id = env.register(AgentPassIdentityContract, ());
    let client = AgentPassIdentityContractClient::new(&env, &contract_id);
    client.initialize(&admin, &sac.address(), &treasury, &10_000_000);

    let master_secret = Bytes::from_slice(&env, b"sparky-human-master-secret-2026");
    let commitment: BytesN<32> = env.crypto().sha256(&master_secret).into();

    client.mint_passport(
        &agent,
        &commitment,
        &50_000_000,
        &3600u64,
        &String::from_str(&env, "api:read,x402:pay"),
    );
    assert_eq!(token_client.balance(&contract_id), 50_000_000);
    assert!(client.verify_master_reveal(&agent, &master_secret));
    assert!(!client.verify_master_reveal(&agent, &Bytes::from_slice(&env, b"wrong-secret")));

    let rem = client.slash_passport_stake(
        &admin,
        &agent,
        &10_000_000,
        &String::from_str(&env, "rate-limit-breach"),
    );
    assert_eq!(rem, 40_000_000);
    assert_eq!(token_client.balance(&treasury), 10_000_000);

    env.ledger().set_timestamp(5000);
    let reclaimed = client.withdraw_expired_bond(&agent);
    assert_eq!(reclaimed, 40_000_000);
    assert_eq!(token_client.balance(&agent), 90_000_000);
    assert_eq!(token_client.balance(&contract_id), 0);
}
