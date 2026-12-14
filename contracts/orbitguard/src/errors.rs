use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum OrbitError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    OwnerEqualsAgent = 3,
    InvalidAmount = 4,
    InvalidPolicy = 5,
    VaultFrozen = 6,
    PolicyExpired = 7,
    RecipientNotAllowed = 8,
    PerTxCapExceeded = 9,
    WindowCapExceeded = 10,
    InsufficientVaultBalance = 11,
    Unauthorized = 12,
    ArithmeticOverflow = 13,
}
