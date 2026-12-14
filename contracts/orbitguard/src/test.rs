#![cfg(test)]

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{symbol_short, token, vec, Address, Env};

const XLM: i128 = 10_000_000; // 1 XLM = 10^7 stroops

struct TestFixture {
    env: Env,
    contract_id: Address,
    token_id: Address,
    owner: Address,
    agent: Address,
    vendor: Address,
    attacker: Address,
}

impl TestFixture {
    fn client(&self) -> OrbitGuardContractClient<'_> {
        OrbitGuardContractClient::new(&self.env, &self.contract_id)
    }

    fn token_client(&self) -> token::Client<'_> {
        token::Client::new(&self.env, &self.token_id)
    }
}

fn setup_vault() -> TestFixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.sequence_number = 1_000;
    });

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let vendor = Address::generate(&env);
    let attacker = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = sac.address();
    let token_admin_client = token::StellarAssetClient::new(&env, &token_id);
    token_admin_client.mint(&owner, &(500 * XLM));

    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    let allowlist = vec![&env, vendor.clone()];
    client.init_vault(
        &owner,
        &agent,
        &token_id,
        &(5 * XLM),  // max_per_tx = 5 XLM
        &(12 * XLM), // window_cap = 12 XLM
        &100,        // window_ledgers = 100 ledgers (~8 min)
        &5_000,      // expires_at_ledger = 5000
        &allowlist,
    );
    client.deposit(&owner, &(100 * XLM));

    TestFixture {
        env,
        contract_id,
        token_id,
        owner,
        agent,
        vendor,
        attacker,
    }
}

#[test]
fn test_init_and_deposit_snapshot() {
    let f = setup_vault();
    let snap = f.client().get_snapshot();
    assert_eq!(snap.config.owner, f.owner);
    assert_eq!(snap.config.agent, f.agent);
    assert_eq!(snap.config.token, f.token_id);
    assert!(!snap.config.frozen);
    assert_eq!(snap.vault_balance, 100 * XLM);
    assert_eq!(snap.window_remaining, 12 * XLM);
    assert_eq!(snap.state.tx_count, 0);
}

#[test]
fn test_init_rejects_owner_equals_agent() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| li.sequence_number = 100);

    let owner = Address::generate(&env);
    let vendor = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    let res = client.try_init_vault(
        &owner,
        &owner,
        &sac.address(),
        &(5 * XLM),
        &(10 * XLM),
        &50,
        &500,
        &vec![&env, vendor],
    );
    assert_eq!(res, Err(Ok(OrbitError::OwnerEqualsAgent)));
}

#[test]
fn test_init_rejects_double_init() {
    let f = setup_vault();
    let res = f.client().try_init_vault(
        &f.owner,
        &f.agent,
        &f.token_id,
        &(5 * XLM),
        &(12 * XLM),
        &100,
        &5_000,
        &vec![&f.env, f.vendor.clone()],
    );
    assert_eq!(res, Err(Ok(OrbitError::AlreadyInitialized)));
}

#[test]
fn test_init_rejects_invalid_policy_parameters() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| li.sequence_number = 1_000);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let vendor = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    // window_cap < max_per_tx
    assert_eq!(
        client.try_init_vault(
            &owner,
            &agent,
            &sac.address(),
            &(10 * XLM),
            &(5 * XLM),
            &100,
            &2_000,
            &vec![&env, vendor.clone()],
        ),
        Err(Ok(OrbitError::InvalidPolicy))
    );

    // empty allowlist
    assert_eq!(
        client.try_init_vault(
            &owner,
            &agent,
            &sac.address(),
            &(5 * XLM),
            &(10 * XLM),
            &100,
            &2_000,
            &vec![&env],
        ),
        Err(Ok(OrbitError::InvalidPolicy))
    );

    // expires_at_ledger in the past
    assert_eq!(
        client.try_init_vault(
            &owner,
            &agent,
            &sac.address(),
            &(5 * XLM),
            &(10 * XLM),
            &100,
            &999,
            &vec![&env, vendor],
        ),
        Err(Ok(OrbitError::InvalidPolicy))
    );
}

#[test]
fn test_normal_agent_spend_succeeds() {
    let f = setup_vault();
    let state = f
        .client()
        .spend(&f.agent, &f.vendor, &(3 * XLM), &symbol_short!("api_402"));

    assert_eq!(state.window_spent, 3 * XLM);
    assert_eq!(state.total_spent, 3 * XLM);
    assert_eq!(state.tx_count, 1);
    assert_eq!(f.token_client().balance(&f.vendor), 3 * XLM);

    let snap = f.client().get_snapshot();
    assert_eq!(snap.vault_balance, 97 * XLM);
    assert_eq!(snap.window_remaining, 9 * XLM);
}

#[test]
fn test_prompt_injection_to_unapproved_recipient_blocked() {
    let f = setup_vault();
    let res = f.client().try_spend(
        &f.agent,
        &f.attacker,
        &(2 * XLM),
        &symbol_short!("inject"),
    );
    assert_eq!(res, Err(Ok(OrbitError::RecipientNotAllowed)));
    assert_eq!(f.token_client().balance(&f.attacker), 0);
    assert_eq!(f.client().get_snapshot().vault_balance, 100 * XLM);
}

#[test]
fn test_per_tx_cap_exceeded_blocked() {
    let f = setup_vault();
    let res = f.client().try_spend(
        &f.agent,
        &f.vendor,
        &(6 * XLM), // max_per_tx is 5 XLM
        &symbol_short!("overcap"),
    );
    assert_eq!(res, Err(Ok(OrbitError::PerTxCapExceeded)));
    assert_eq!(f.token_client().balance(&f.vendor), 0);
}

#[test]
fn test_sliding_window_cap_exceeded_blocked() {
    let f = setup_vault();
    // 5 + 5 = 10 XLM within 12 XLM window cap
    f.client()
        .spend(&f.agent, &f.vendor, &(5 * XLM), &symbol_short!("call_1"));
    f.client()
        .spend(&f.agent, &f.vendor, &(5 * XLM), &symbol_short!("call_2"));

    // Third call for 3 XLM would reach 13 XLM > 12 XLM cap -> blocked
    let res = f.client().try_spend(
        &f.agent,
        &f.vendor,
        &(3 * XLM),
        &symbol_short!("call_3"),
    );
    assert_eq!(res, Err(Ok(OrbitError::WindowCapExceeded)));
    assert_eq!(f.token_client().balance(&f.vendor), 10 * XLM);

    // Remaining 2 XLM still succeeds cleanly
    let state = f
        .client()
        .spend(&f.agent, &f.vendor, &(2 * XLM), &symbol_short!("call_ok"));
    assert_eq!(state.window_spent, 12 * XLM);
    assert_eq!(f.token_client().balance(&f.vendor), 12 * XLM);
}

#[test]
fn test_sliding_window_resets_automatically_after_window_ledgers() {
    let f = setup_vault();
    // Exhaust the 12 XLM budget in window starting at ledger 1000
    f.client()
        .spend(&f.agent, &f.vendor, &(5 * XLM), &symbol_short!("w1_a"));
    f.client()
        .spend(&f.agent, &f.vendor, &(5 * XLM), &symbol_short!("w1_b"));
    f.client()
        .spend(&f.agent, &f.vendor, &(2 * XLM), &symbol_short!("w1_c"));

    // Still blocked at ledger 1099
    f.env.ledger().with_mut(|li| li.sequence_number = 1_099);
    assert_eq!(
        f.client()
            .try_spend(&f.agent, &f.vendor, &XLM, &symbol_short!("w1_blk")),
        Err(Ok(OrbitError::WindowCapExceeded))
    );

    // At ledger 1100 (1000 + window_ledgers 100), window auto-resets!
    f.env.ledger().with_mut(|li| li.sequence_number = 1_100);
    assert_eq!(f.client().get_snapshot().window_remaining, 12 * XLM);

    let state = f
        .client()
        .spend(&f.agent, &f.vendor, &(4 * XLM), &symbol_short!("w2_ok"));
    assert_eq!(state.window_start_ledger, 1_100);
    assert_eq!(state.window_spent, 4 * XLM);
    assert_eq!(state.total_spent, 16 * XLM);
    assert_eq!(state.tx_count, 4);
}

#[test]
fn test_policy_expired_blocked() {
    let f = setup_vault();
    f.env.ledger().with_mut(|li| li.sequence_number = 5_001);

    let res = f.client().try_spend(
        &f.agent,
        &f.vendor,
        &XLM,
        &symbol_short!("expired"),
    );
    assert_eq!(res, Err(Ok(OrbitError::PolicyExpired)));
}

#[test]
fn test_owner_freeze_kill_switch_and_unfreeze_recovery() {
    let f = setup_vault();

    // Owner activates instant Kill Switch
    f.client().freeze(&f.owner);
    assert!(f.client().get_config().frozen);

    // Agent spend is deterministically blocked
    let blocked = f.client().try_spend(
        &f.agent,
        &f.vendor,
        &XLM,
        &symbol_short!("frozen"),
    );
    assert_eq!(blocked, Err(Ok(OrbitError::VaultFrozen)));

    // Owner lifts Kill Switch
    f.client().unfreeze(&f.owner);
    assert!(!f.client().get_config().frozen);

    // Agent spend recovers immediately
    let state = f
        .client()
        .spend(&f.agent, &f.vendor, &(2 * XLM), &symbol_short!("resume"));
    assert_eq!(state.total_spent, 2 * XLM);
    assert_eq!(f.token_client().balance(&f.vendor), 2 * XLM);
}

#[test]
fn test_agent_privilege_escalation_rejected() {
    let f = setup_vault();

    // Agent cannot freeze
    assert_eq!(
        f.client().try_freeze(&f.agent),
        Err(Ok(OrbitError::Unauthorized))
    );

    // Owner freezes; Agent cannot unfreeze itself
    f.client().freeze(&f.owner);
    assert_eq!(
        f.client().try_unfreeze(&f.agent),
        Err(Ok(OrbitError::Unauthorized))
    );

    // Agent cannot rewrite policy to add attacker to allowlist
    assert_eq!(
        f.client().try_update_policy(
            &f.agent,
            &(500 * XLM),
            &(500 * XLM),
            &10,
            &9_999,
            &vec![&f.env, f.attacker.clone()],
        ),
        Err(Ok(OrbitError::Unauthorized))
    );

    // Agent cannot rotate agent key or sweep vault
    assert_eq!(
        f.client().try_rotate_agent(&f.agent, &f.attacker),
        Err(Ok(OrbitError::Unauthorized))
    );
    assert_eq!(
        f.client().try_sweep(&f.agent, &f.attacker, &(10 * XLM)),
        Err(Ok(OrbitError::Unauthorized))
    );
}

#[test]
fn test_unauthorized_third_party_cannot_spend() {
    let f = setup_vault();
    let res = f.client().try_spend(
        &f.attacker,
        &f.vendor,
        &XLM,
        &symbol_short!("rogue"),
    );
    assert_eq!(res, Err(Ok(OrbitError::Unauthorized)));
}

#[test]
fn test_owner_update_policy_and_rotate_agent() {
    let f = setup_vault();
    let new_vendor = Address::generate(&f.env);
    let new_agent = Address::generate(&f.env);

    f.client().update_policy(
        &f.owner,
        &(8 * XLM),
        &(20 * XLM),
        &200,
        &9_000,
        &vec![&f.env, f.vendor.clone(), new_vendor.clone()],
    );
    f.client().rotate_agent(&f.owner, &new_agent);

    // Old agent is now rejected
    assert_eq!(
        f.client()
            .try_spend(&f.agent, &new_vendor, &XLM, &symbol_short!("old")),
        Err(Ok(OrbitError::Unauthorized))
    );

    // New agent can pay newly allowlisted vendor up to 8 XLM
    let state = f
        .client()
        .spend(&new_agent, &new_vendor, &(7 * XLM), &symbol_short!("new_ok"));
    assert_eq!(state.total_spent, 7 * XLM);
    assert_eq!(f.token_client().balance(&new_vendor), 7 * XLM);
}

#[test]
fn test_owner_emergency_sweep_works_while_frozen() {
    let f = setup_vault();
    let owner_before = f.token_client().balance(&f.owner);

    f.client().freeze(&f.owner);
    let remaining = f.client().sweep(&f.owner, &f.owner, &(80 * XLM));
    assert_eq!(remaining, 20 * XLM);
    assert_eq!(f.token_client().balance(&f.owner), owner_before + 80 * XLM);
}

#[test]
fn test_quote_spend_and_insufficient_balance() {
    let f = setup_vault();
    // Dry-run quote succeeds and reports 8 XLM remaining in window
    let rem = f.client().quote_spend(&f.agent, &f.vendor, &(4 * XLM));
    assert_eq!(rem, 8 * XLM);

    // Quote blocks attacker deterministically
    assert_eq!(
        f.client().try_quote_spend(&f.agent, &f.attacker, &XLM),
        Err(Ok(OrbitError::RecipientNotAllowed))
    );

    // Sweep down to 1 XLM so vault lacks funds for a 3 XLM spend
    f.client().sweep(&f.owner, &f.owner, &(99 * XLM));
    assert_eq!(
        f.client()
            .try_spend(&f.agent, &f.vendor, &(3 * XLM), &symbol_short!("lowbal")),
        Err(Ok(OrbitError::InsufficientVaultBalance))
    );
}

#[test]
fn test_uninitialized_vault_calls_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);
    let someone = Address::generate(&env);

    assert_eq!(client.try_get_snapshot(), Err(Ok(OrbitError::NotInitialized)));
    assert_eq!(client.try_get_config(), Err(Ok(OrbitError::NotInitialized)));
    assert_eq!(client.try_get_policy(), Err(Ok(OrbitError::NotInitialized)));
    assert_eq!(client.try_get_state(), Err(Ok(OrbitError::NotInitialized)));
    assert_eq!(
        client.try_deposit(&someone, &XLM),
        Err(Ok(OrbitError::NotInitialized))
    );
    assert_eq!(
        client.try_freeze(&someone),
        Err(Ok(OrbitError::NotInitialized))
    );
}

#[test]
fn test_zero_and_negative_amounts_rejected() {
    let f = setup_vault();

    assert_eq!(
        f.client().try_deposit(&f.owner, &0),
        Err(Ok(OrbitError::InvalidAmount))
    );
    assert_eq!(
        f.client().try_deposit(&f.owner, &(-5 * XLM)),
        Err(Ok(OrbitError::InvalidAmount))
    );
    assert_eq!(
        f.client()
            .try_spend(&f.agent, &f.vendor, &0, &symbol_short!("zero")),
        Err(Ok(OrbitError::InvalidAmount))
    );
    assert_eq!(
        f.client()
            .try_spend(&f.agent, &f.vendor, &(-1), &symbol_short!("neg")),
        Err(Ok(OrbitError::InvalidAmount))
    );
    assert_eq!(
        f.client().try_sweep(&f.owner, &f.owner, &0),
        Err(Ok(OrbitError::InvalidAmount))
    );
    assert_eq!(
        f.client().try_sweep(&f.owner, &f.owner, &(-10)),
        Err(Ok(OrbitError::InvalidAmount))
    );
}

#[test]
fn test_rotate_agent_rejects_owner_equals_agent() {
    let f = setup_vault();
    assert_eq!(
        f.client().try_rotate_agent(&f.owner, &f.owner),
        Err(Ok(OrbitError::OwnerEqualsAgent))
    );
}

#[test]
fn test_allowlist_length_cap_and_self_recipient_rejected() {
    let f = setup_vault();

    // Self-recipient (vault paying itself) is rejected
    assert_eq!(
        f.client().try_update_policy(
            &f.owner,
            &(5 * XLM),
            &(10 * XLM),
            &100,
            &6_000,
            &vec![&f.env, f.contract_id.clone()],
        ),
        Err(Ok(OrbitError::InvalidPolicy))
    );

    // Oversized allowlist (> 32 entries) is rejected to prevent iteration DoS
    let mut huge_list = Vec::new(&f.env);
    for _ in 0..33 {
        huge_list.push_back(Address::generate(&f.env));
    }
    assert_eq!(
        f.client().try_update_policy(
            &f.owner,
            &(5 * XLM),
            &(10 * XLM),
            &100,
            &6_000,
            &huge_list,
        ),
        Err(Ok(OrbitError::InvalidPolicy))
    );
}

#[test]
fn test_require_auth_invocations_match_role_boundaries() {
    let f = setup_vault();

    // Agent spend must record agent authorization
    f.client()
        .spend(&f.agent, &f.vendor, &(2 * XLM), &symbol_short!("auth_ok"));
    let spend_auths = f.env.auths();
    assert_eq!(spend_auths.len(), 1);
    assert_eq!(spend_auths[0].0, f.agent);

    // Owner freeze must record owner authorization
    f.client().freeze(&f.owner);
    let freeze_auths = f.env.auths();
    assert_eq!(freeze_auths.len(), 1);
    assert_eq!(freeze_auths[0].0, f.owner);

    // Owner sweep must record owner authorization
    f.client().sweep(&f.owner, &f.owner, &(10 * XLM));
    let sweep_auths = f.env.auths();
    assert_eq!(sweep_auths.len(), 1);
    assert_eq!(sweep_auths[0].0, f.owner);
}

#[test]
fn test_arithmetic_overflow_protected_on_window_cap() {
    let f = setup_vault();
    // Raise policy caps to i128::MAX so checked_add overflow is tested cleanly
    f.client().update_policy(
        &f.owner,
        &i128::MAX,
        &i128::MAX,
        &100,
        &6_000,
        &vec![&f.env, f.vendor.clone()],
    );
    f.client()
        .spend(&f.agent, &f.vendor, &XLM, &symbol_short!("seed"));
    // Requesting i128::MAX when window_spent = 1 XLM must return ArithmeticOverflow
    assert_eq!(
        f.client().try_quote_spend(&f.agent, &f.vendor, &i128::MAX),
        Err(Ok(OrbitError::ArithmeticOverflow))
    );
}
