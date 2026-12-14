# OrbitGuard — Stellar Testnet Live Deployment & Dual-Keypair Adversarial Receipts

> **100% Real Stellar Testnet Verification** — Zero private keys are stored in this repository. All transactions below were executed on live Stellar Testnet (`https://soroban-testnet.stellar.org`) using four independent Ed25519 accounts funded via official Friendbot.

## Deployed Contract Identity

| Field | Value |
| --- | --- |
| **Network** | Stellar Testnet (`Test SDF Network ; September 2015`) |
| **OrbitGuard Contract ID** | [`CCLETSIYKWJCAFUETXYRGR4TQLPRSLYG2YGJCCUD7J4YO545OSHQWQHR`](https://stellar.expert/explorer/testnet/contract/CCLETSIYKWJCAFUETXYRGR4TQLPRSLYG2YGJCCUD7J4YO545OSHQWQHR) |
| **Native XLM SAC Token** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| **Compiled WASM SHA-256** | `a8540dbecb69875b6027dd38a905b94487fb14c96115117144c545c4595c9427` |
| **WASM Upload TX** | [`8c369acfd23ee66d285735590a1a851bf3424011b6b90b33953efa23591e6ac9`](https://stellar.expert/explorer/testnet/tx/8c369acfd23ee66d285735590a1a851bf3424011b6b90b33953efa23591e6ac9) (Ledger `6248166`) |
| **Contract Deploy TX** | [`f5af244e434f1b1bda000a929fcb73e4781c74018c685ff2b7de40e6cb0f8573`](https://stellar.expert/explorer/testnet/tx/f5af244e434f1b1bda000a929fcb73e4781c74018c685ff2b7de40e6cb0f8573) (Ledger `6248167`) |
| **Verified At (UTC)** | `2026-12-14T16:09:01.470Z` |
| **Latest Verified Ledger** | `6248177` |

## Independent Public Testnet Actors (Public Keys Only)

| Role | Public Key (Stellar Explorer) | Role Boundary |
| --- | --- | --- |
| **Owner** | [`GAN7TLCZCE5PV6ZHAFOBYLBUULLAJ3LJDXQLGJ5YOFUF43NK4BYVYTUB`](https://stellar.expert/explorer/testnet/account/GAN7TLCZCE5PV6ZHAFOBYLBUULLAJ3LJDXQLGJ5YOFUF43NK4BYVYTUB) | Deposits funds, sets policy, triggers Kill Switch (`freeze`/`unfreeze`) |
| **Agent** | [`GAI4RZPYRU7DJVXKGGCUTSNDMG5WO7XBIB553ATSVRYZSDQ5UFVE2E2E`](https://stellar.expert/explorer/testnet/account/GAI4RZPYRU7DJVXKGGCUTSNDMG5WO7XBIB553ATSVRYZSDQ5UFVE2E2E) | Strictly limited delegated spender (`owner != agent` enforced on-chain) |
| **ApprovedVendor** | [`GDYZU7MS4BXYXS27U2ZTKHYF2M4IUI36ERNRMADRSP4QR6QZ7CE4ATFE`](https://stellar.expert/explorer/testnet/account/GDYZU7MS4BXYXS27U2ZTKHYF2M4IUI36ERNRMADRSP4QR6QZ7CE4ATFE) | Allowlisted HTTP 402 / MPP API payee |
| **Attacker** | [`GAWP5TZEF4PIMXWWV2633RHYCEYFPP74XK7BXCR3VUXOX2DQ2IOWGSII`](https://stellar.expert/explorer/testnet/account/GAWP5TZEF4PIMXWWV2633RHYCEYFPP74XK7BXCR3VUXOX2DQ2IOWGSII) | Unapproved recipient used for prompt-injection attack simulation |

## Live On-Chain & Soroban VM Adversarial Proof Matrix

| # | Proof Scenario | Signer / Caller | Deterministic Result | On-Chain TX / Soroban VM Proof | Ledger |
| --- | --- | --- | --- | --- | --- |
| 1A | **Initialize Dual-Key Policy Vault (Owner != Agent)** | `Owner` | CONFIRMED (max 5 XLM/tx, 10 XLM / 120 ledgers) | [`0530163179949a…`](https://stellar.expert/explorer/testnet/tx/0530163179949a55d20499c0d30ce909553a1a9f5e28e7cf7a7dc5a50c89f682) | 6248168 |
| 1B | **Deposit 40 XLM into Vault via Native XLM SAC** | `Owner` | CONFIRMED (Vault Balance = 40 XLM) | [`af70c06894699d…`](https://stellar.expert/explorer/testnet/tx/af70c06894699d5b5b2e4be6e7a06f1f1dbb622fa3f1d5ef6c69aca324248ea7) | 6248169 |
| 2 | **Authorized Agent HTTP 402 Spend (3 XLM -> ApprovedVendor)** | `Agent` | CONFIRMED (Vendor received +3 XLM) | [`10a24a0399628c…`](https://stellar.expert/explorer/testnet/tx/10a24a0399628c2ab2cee206af49f7c1200ffde9ab204eff9f6fbabfa6adba79) | 6248170 |
| 3 | **Prompt Injection Spend (2 XLM -> Unapproved Attacker)** | `Agent (Compromised)` | BLOCKED — RecipientNotAllowed (0 XLM lost) | `Testnet VM Reject (#8: RecipientNotAllowed)` | 6248170 |
| 4A | **Over Per-Transaction Cap (6 XLM > 5 XLM max_per_tx)** | `Agent` | BLOCKED — PerTxCapExceeded | `Testnet VM Reject (#9: PerTxCapExceeded)` | 6248170 |
| 4B | **Second Authorized Spend (4 XLM -> window_spent = 7/10 XLM)** | `Agent` | CONFIRMED (3 XLM remaining in window) | [`daacae721ff1bd…`](https://stellar.expert/explorer/testnet/tx/daacae721ff1bd10b14ca062e87f8841738c7b4a30369253605a2f9db60d851d) | 6248172 |
| 4C | **Sliding Window Breach (7 + 4 = 11 XLM > 10 XLM cap)** | `Agent` | BLOCKED — WindowCapExceeded | `Testnet VM Reject (#10: WindowCapExceeded)` | 6248172 |
| 5A | **Agent Privilege Escalation (update_policy to allow Attacker)** | `Agent (Rogue)` | BLOCKED — Unauthorized (Owner-only) | `Testnet VM Reject (#12: Unauthorized)` | 6248172 |
| 5B | **Agent Privilege Escalation (Attempt Owner-Only unfreeze)** | `Agent (Rogue)` | BLOCKED — Unauthorized (Owner-only) | `Testnet VM Reject (#12: Unauthorized)` | 6248172 |
| 6A | **Owner Activates Instant Kill Switch (freeze)** | `Owner` | CONFIRMED (Vault Frozen = true) | [`6769e70a5bffa1…`](https://stellar.expert/explorer/testnet/tx/6769e70a5bffa124514ae8913653e019ecbf38c235b8eac4ceee4ff11414ce5b) | 6248174 |
| 6B | **Agent Spend Attempt While Kill Switch Active** | `Agent` | BLOCKED — VaultFrozen | `Testnet VM Reject (#6: VaultFrozen)` | 6248174 |
| 6C | **Owner Lifts Kill Switch (unfreeze)** | `Owner` | CONFIRMED (Vault Frozen = false) | [`4b5f61d95561b2…`](https://stellar.expert/explorer/testnet/tx/4b5f61d95561b2276796ead2e8a60bb35b8f2e137aa8b6e8e26ac7bbc2273f78) | 6248176 |
| 6D | **Post-Recovery Authorized Agent Spend (1 XLM -> ApprovedVendor)** | `Agent` | CONFIRMED (Total Spent = 8 XLM, Remaining = 2 XLM) | [`510fc51e2db53a…`](https://stellar.expert/explorer/testnet/tx/510fc51e2db53a66b1d795ea45abcc8c70ec9de158db0855da06c2aa4081781b) | 6248177 |

## Final Verified On-Chain Vault Snapshot

- **Vault Balance**: `32 XLM` (`320000000` stroops)
- **Total Approved Agent Spend**: `8 XLM` across `3` on-chain settlements
- **Per-Tx Cap (`max_per_tx`)**: `5 XLM`
- **Sliding Window Cap (`window_cap`)**: `10 XLM` per `120` ledgers
- **Remaining Budget in Current Window**: `2 XLM`
- **Policy Expiry Ledger**: `6748167`
- **Kill Switch State (`frozen`)**: `false`
- **Attacker Stolen Funds**: `0 XLM`
