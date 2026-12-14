use soroban_sdk::{contractevent, contracttype, Address, Symbol, Vec};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Policy,
    State,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub frozen: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendPolicy {
    pub max_per_tx: i128,
    pub window_cap: i128,
    pub window_ledgers: u32,
    pub expires_at_ledger: u32,
    pub allowlist: Vec<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendState {
    pub window_start_ledger: u32,
    pub window_spent: i128,
    pub total_spent: i128,
    pub tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultSnapshot {
    pub config: VaultConfig,
    pub policy: SpendPolicy,
    pub state: SpendState,
    pub vault_balance: i128,
    pub current_ledger: u32,
    pub window_remaining: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultInitialized {
    #[topic]
    pub owner: Address,
    #[topic]
    pub agent: Address,
    pub max_per_tx: i128,
    pub window_cap: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultDeposited {
    #[topic]
    pub from: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendSettled {
    #[topic]
    pub agent: Address,
    #[topic]
    pub recipient: Address,
    pub amount: i128,
    pub memo: Symbol,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultFrozenEvent {
    #[topic]
    pub caller: Address,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultUnfrozenEvent {
    #[topic]
    pub caller: Address,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdated {
    #[topic]
    pub caller: Address,
    pub max_per_tx: i128,
    pub window_cap: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRotated {
    #[topic]
    pub caller: Address,
    pub new_agent: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultSwept {
    #[topic]
    pub caller: Address,
    #[topic]
    pub to: Address,
    pub amount: i128,
}
