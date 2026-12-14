#![no_std]

mod errors;
mod types;

#[cfg(test)]
mod test;

pub use errors::OrbitError;
pub use types::{
    AgentRotated, DataKey, PolicyUpdated, SpendPolicy, SpendSettled, SpendState, VaultConfig,
    VaultDeposited, VaultFrozenEvent, VaultInitialized, VaultSnapshot, VaultSwept,
    VaultUnfrozenEvent,
};

use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol, Vec};

const INSTANCE_BUMP_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 200_000;
const MAX_ALLOWLIST_LEN: u32 = 32;

#[contract]
pub struct OrbitGuardContract;

impl OrbitGuardContract {
    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_BUMP_THRESHOLD, INSTANCE_BUMP_AMOUNT);
    }

    fn load_config(env: &Env) -> Result<VaultConfig, OrbitError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(OrbitError::NotInitialized)
    }

    fn load_policy(env: &Env) -> Result<SpendPolicy, OrbitError> {
        env.storage()
            .instance()
            .get(&DataKey::Policy)
            .ok_or(OrbitError::NotInitialized)
    }

    fn load_state(env: &Env) -> Result<SpendState, OrbitError> {
        env.storage()
            .instance()
            .get(&DataKey::State)
            .ok_or(OrbitError::NotInitialized)
    }

    fn is_recipient_allowed(allowlist: &Vec<Address>, recipient: &Address) -> bool {
        for allowed in allowlist.iter() {
            if allowed == *recipient {
                return true;
            }
        }
        false
    }

    fn validate_policy(
        env: &Env,
        max_per_tx: i128,
        window_cap: i128,
        window_ledgers: u32,
        expires_at_ledger: u32,
        allowlist: &Vec<Address>,
    ) -> Result<(), OrbitError> {
        if max_per_tx <= 0
            || window_cap <= 0
            || window_cap < max_per_tx
            || window_ledgers == 0
            || expires_at_ledger <= env.ledger().sequence()
            || allowlist.is_empty()
            || allowlist.len() > MAX_ALLOWLIST_LEN
        {
            return Err(OrbitError::InvalidPolicy);
        }
        let vault_addr = env.current_contract_address();
        for addr in allowlist.iter() {
            if addr == vault_addr {
                return Err(OrbitError::InvalidPolicy);
            }
        }
        Ok(())
    }

    fn effective_window(
        state: &SpendState,
        policy: &SpendPolicy,
        current_ledger: u32,
    ) -> (u32, i128) {
        let window_end = state
            .window_start_ledger
            .saturating_add(policy.window_ledgers);
        if current_ledger >= window_end {
            (current_ledger, 0)
        } else {
            (state.window_start_ledger, state.window_spent)
        }
    }

    fn evaluate_spend(
        env: &Env,
        config: &VaultConfig,
        policy: &SpendPolicy,
        state: &SpendState,
        agent: &Address,
        recipient: &Address,
        amount: i128,
    ) -> Result<(u32, i128, i128), OrbitError> {
        if *agent != config.agent {
            return Err(OrbitError::Unauthorized);
        }
        if config.frozen {
            return Err(OrbitError::VaultFrozen);
        }
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }
        let current_ledger = env.ledger().sequence();
        if current_ledger > policy.expires_at_ledger {
            return Err(OrbitError::PolicyExpired);
        }
        if !Self::is_recipient_allowed(&policy.allowlist, recipient) {
            return Err(OrbitError::RecipientNotAllowed);
        }
        if amount > policy.max_per_tx {
            return Err(OrbitError::PerTxCapExceeded);
        }

        let (window_start, window_spent) = Self::effective_window(state, policy, current_ledger);
        let new_window_spent = window_spent
            .checked_add(amount)
            .ok_or(OrbitError::ArithmeticOverflow)?;
        if new_window_spent > policy.window_cap {
            return Err(OrbitError::WindowCapExceeded);
        }

        let token_client = token::Client::new(env, &config.token);
        let vault_balance = token_client.balance(&env.current_contract_address());
        if vault_balance < amount {
            return Err(OrbitError::InsufficientVaultBalance);
        }

        let window_remaining = policy.window_cap - new_window_spent;
        Ok((window_start, new_window_spent, window_remaining))
    }
}

#[contractimpl]
impl OrbitGuardContract {
    /// Initialize a dual-key OrbitGuard SAC delegated policy vault.
    /// Strict key separation is enforced on-chain: `owner != agent`.
    #[allow(clippy::too_many_arguments)]
    pub fn init_vault(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        max_per_tx: i128,
        window_cap: i128,
        window_ledgers: u32,
        expires_at_ledger: u32,
        allowlist: Vec<Address>,
    ) -> Result<(), OrbitError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(OrbitError::AlreadyInitialized);
        }
        if owner == agent {
            return Err(OrbitError::OwnerEqualsAgent);
        }
        owner.require_auth();

        Self::validate_policy(
            &env,
            max_per_tx,
            window_cap,
            window_ledgers,
            expires_at_ledger,
            &allowlist,
        )?;

        let config = VaultConfig {
            owner: owner.clone(),
            agent: agent.clone(),
            token,
            frozen: false,
        };
        let policy = SpendPolicy {
            max_per_tx,
            window_cap,
            window_ledgers,
            expires_at_ledger,
            allowlist,
        };
        let state = SpendState {
            window_start_ledger: env.ledger().sequence(),
            window_spent: 0,
            total_spent: 0,
            tx_count: 0,
        };

        env.storage().instance().set(&DataKey::Config, &config);
        env.storage().instance().set(&DataKey::Policy, &policy);
        env.storage().instance().set(&DataKey::State, &state);
        Self::bump_instance(&env);

        VaultInitialized {
            owner,
            agent,
            max_per_tx,
            window_cap,
        }
        .publish(&env);
        Ok(())
    }

    /// Deposit SAC tokens (Native XLM SAC or any Stellar Asset Contract) into the vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, OrbitError> {
        let config = Self::load_config(&env)?;
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }
        from.require_auth();

        let vault_addr = env.current_contract_address();
        let token_client = token::Client::new(&env, &config.token);
        token_client.transfer(&from, &vault_addr, &amount);

        Self::bump_instance(&env);
        let new_balance = token_client.balance(&vault_addr);
        VaultDeposited { from, amount }.publish(&env);
        Ok(new_balance)
    }

    /// Execute a policy-guarded spend signed by the delegated Agent key.
    pub fn spend(
        env: Env,
        agent: Address,
        recipient: Address,
        amount: i128,
        memo: Symbol,
    ) -> Result<SpendState, OrbitError> {
        let config = Self::load_config(&env)?;
        let policy = Self::load_policy(&env)?;
        let mut state = Self::load_state(&env)?;

        if agent != config.agent {
            return Err(OrbitError::Unauthorized);
        }
        agent.require_auth();

        let (window_start, new_window_spent, _) =
            Self::evaluate_spend(&env, &config, &policy, &state, &agent, &recipient, amount)?;

        let new_total_spent = state
            .total_spent
            .checked_add(amount)
            .ok_or(OrbitError::ArithmeticOverflow)?;
        let new_tx_count = state
            .tx_count
            .checked_add(1)
            .ok_or(OrbitError::ArithmeticOverflow)?;

        // Effects before Interactions (strict CEI): persist updated state prior to SAC transfer.
        state.window_start_ledger = window_start;
        state.window_spent = new_window_spent;
        state.total_spent = new_total_spent;
        state.tx_count = new_tx_count;

        env.storage().instance().set(&DataKey::State, &state);
        Self::bump_instance(&env);

        let vault_addr = env.current_contract_address();
        let token_client = token::Client::new(&env, &config.token);
        token_client.transfer(&vault_addr, &recipient, &amount);

        SpendSettled {
            agent,
            recipient,
            amount,
            memo,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(state)
    }

    /// Owner-only instant Kill Switch: halts all Agent spending immediately.
    pub fn freeze(env: Env, caller: Address) -> Result<(), OrbitError> {
        let mut config = Self::load_config(&env)?;
        if caller != config.owner {
            return Err(OrbitError::Unauthorized);
        }
        caller.require_auth();

        config.frozen = true;
        env.storage().instance().set(&DataKey::Config, &config);
        Self::bump_instance(&env);

        VaultFrozenEvent {
            caller,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    /// Owner-only Kill Switch recovery: resumes policy-guarded Agent spending.
    pub fn unfreeze(env: Env, caller: Address) -> Result<(), OrbitError> {
        let mut config = Self::load_config(&env)?;
        if caller != config.owner {
            return Err(OrbitError::Unauthorized);
        }
        caller.require_auth();

        config.frozen = false;
        env.storage().instance().set(&DataKey::Config, &config);
        Self::bump_instance(&env);

        VaultUnfrozenEvent {
            caller,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    /// Owner-only policy update (caps, sliding window, expiry, recipient allowlist).
    #[allow(clippy::too_many_arguments)]
    pub fn update_policy(
        env: Env,
        caller: Address,
        max_per_tx: i128,
        window_cap: i128,
        window_ledgers: u32,
        expires_at_ledger: u32,
        allowlist: Vec<Address>,
    ) -> Result<SpendPolicy, OrbitError> {
        let config = Self::load_config(&env)?;
        if caller != config.owner {
            return Err(OrbitError::Unauthorized);
        }
        caller.require_auth();

        Self::validate_policy(
            &env,
            max_per_tx,
            window_cap,
            window_ledgers,
            expires_at_ledger,
            &allowlist,
        )?;

        let policy = SpendPolicy {
            max_per_tx,
            window_cap,
            window_ledgers,
            expires_at_ledger,
            allowlist,
        };
        env.storage().instance().set(&DataKey::Policy, &policy);
        Self::bump_instance(&env);

        PolicyUpdated {
            caller,
            max_per_tx,
            window_cap,
        }
        .publish(&env);
        Ok(policy)
    }

    /// Owner-only agent key rotation (still enforces `new_agent != owner`).
    pub fn rotate_agent(
        env: Env,
        caller: Address,
        new_agent: Address,
    ) -> Result<VaultConfig, OrbitError> {
        let mut config = Self::load_config(&env)?;
        if caller != config.owner {
            return Err(OrbitError::Unauthorized);
        }
        caller.require_auth();
        if new_agent == config.owner {
            return Err(OrbitError::OwnerEqualsAgent);
        }

        config.agent = new_agent.clone();
        env.storage().instance().set(&DataKey::Config, &config);
        Self::bump_instance(&env);

        AgentRotated { caller, new_agent }.publish(&env);
        Ok(config)
    }

    /// Owner-only emergency withdrawal (works even when the vault is frozen).
    pub fn sweep(
        env: Env,
        caller: Address,
        to: Address,
        amount: i128,
    ) -> Result<i128, OrbitError> {
        let config = Self::load_config(&env)?;
        if caller != config.owner {
            return Err(OrbitError::Unauthorized);
        }
        caller.require_auth();
        if amount <= 0 {
            return Err(OrbitError::InvalidAmount);
        }

        let vault_addr = env.current_contract_address();
        let token_client = token::Client::new(&env, &config.token);
        if token_client.balance(&vault_addr) < amount {
            return Err(OrbitError::InsufficientVaultBalance);
        }
        token_client.transfer(&vault_addr, &to, &amount);

        Self::bump_instance(&env);
        let remaining = token_client.balance(&vault_addr);
        VaultSwept { caller, to, amount }.publish(&env);
        Ok(remaining)
    }

    /// Dry-run policy evaluator returning remaining window budget if spend is permitted.
    pub fn quote_spend(
        env: Env,
        agent: Address,
        recipient: Address,
        amount: i128,
    ) -> Result<i128, OrbitError> {
        let config = Self::load_config(&env)?;
        let policy = Self::load_policy(&env)?;
        let state = Self::load_state(&env)?;
        let (_, _, window_remaining) =
            Self::evaluate_spend(&env, &config, &policy, &state, &agent, &recipient, amount)?;
        Ok(window_remaining)
    }

    /// Read full vault snapshot (config, policy, live sliding window state, SAC balance).
    pub fn get_snapshot(env: Env) -> Result<VaultSnapshot, OrbitError> {
        let config = Self::load_config(&env)?;
        let policy = Self::load_policy(&env)?;
        let state = Self::load_state(&env)?;

        let current_ledger = env.ledger().sequence();
        let (_, effective_spent) = Self::effective_window(&state, &policy, current_ledger);
        let window_remaining = if effective_spent >= policy.window_cap {
            0
        } else {
            policy.window_cap - effective_spent
        };

        let token_client = token::Client::new(&env, &config.token);
        let vault_balance = token_client.balance(&env.current_contract_address());

        Ok(VaultSnapshot {
            config,
            policy,
            state,
            vault_balance,
            current_ledger,
            window_remaining,
        })
    }

    pub fn get_config(env: Env) -> Result<VaultConfig, OrbitError> {
        Self::load_config(&env)
    }

    pub fn get_policy(env: Env) -> Result<SpendPolicy, OrbitError> {
        Self::load_policy(&env)
    }

    pub fn get_state(env: Env) -> Result<SpendState, OrbitError> {
        Self::load_state(&env)
    }
}
