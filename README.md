# OrbitGuard — Dual-Key Soroban SAC Policy Vault & HTTP 402 Metered Gateway

> **Live Judge Console**: https://sealkeeper.github.io/orbitguard-stellar-full-orbit/  
> **80s English HD Demo Video**: [Watch Demo Player](https://sealkeeper.github.io/orbitguard-stellar-full-orbit/demo.html) · [Direct MP4](https://sealkeeper.github.io/orbitguard-stellar-full-orbit/orbitguard_demo.mp4)  
> **Stellar Testnet Contract ID**: [`CCLETSIYKWJCAFUETXYRGR4TQLPRSLYG2YGJCCUD7J4YO545OSHQWQHR`](https://stellar.expert/explorer/testnet/contract/CCLETSIYKWJCAFUETXYRGR4TQLPRSLYG2YGJCCUD7J4YO545OSHQWQHR) (Protocol 30 · `wasm32v1-none` · 15,511 bytes)  
> **Full Public Audit Ledger**: [`RECEIPTS.md`](./RECEIPTS.md) (Zero private keys stored; 100% live Stellar Testnet verification)

### Live Stellar Testnet Dual-Keypair Adversarial TX Quick-Reference (Ledgers `#6248166–#6248177`)

| # | Proof Group | Actor | On-Chain Result | Stellar Expert / Soroban VM Proof |
| --- | --- | --- | --- | --- |
| **1** | `init_vault` + `deposit` (40 XLM Native SAC) | `Owner` | Confirmed (`Owner != Agent`, 5 XLM/tx, 10 XLM / 120 ledgers) | [`05301631…`](https://stellar.expert/explorer/testnet/tx/0530163179949a55d20499c0d30ce909553a1a9f5e28e7cf7a7dc5a50c89f682) · [`af70c068…`](https://stellar.expert/explorer/testnet/tx/af70c06894699d5b5b2e4be6e7a06f1f1dbb622fa3f1d5ef6c69aca324248ea7) |
| **2** | Authorized Agent HTTP 402 Spend (`3 XLM`) | `Agent` | Confirmed (`ApprovedVendor` received real `+3 XLM`) | [`10a24a03…`](https://stellar.expert/explorer/testnet/tx/10a24a0399628c2ab2cee206af49f7c1200ffde9ab204eff9f6fbabfa6adba79) |
| **3** | Prompt Injection (`2 XLM -> Attacker`) | `Agent` | **Hard Blocked** (`0 XLM` stolen) | `Error(Contract, #8: RecipientNotAllowed)` @ `#6248170` |
| **4** | Per-Tx (`6 > 5 XLM`) & Sliding Window (`11 > 10 XLM`) | `Agent` | **Hard Blocked** (4 XLM tx [`daacae72…`](https://stellar.expert/explorer/testnet/tx/daacae721ff1bd10b14ca062e87f8841738c7b4a30369253605a2f9db60d851d) + breach rejected) | `#9: PerTxCapExceeded` · `#10: WindowCapExceeded` |
| **5** | Rogue Agent Escalation (`update_policy` & `unfreeze`) | `Agent` | **Hard Blocked** (Owner-only RBAC) | `Error(Contract, #12: Unauthorized)` @ `#6248172` |
| **6** | Kill Switch (`freeze` -> blocked -> `unfreeze` -> `1 XLM`) | `Owner`/`Agent` | Confirmed circuit breaker + recovery | [`6769e70a…`](https://stellar.expert/explorer/testnet/tx/6769e70a5bffa124514ae8913653e019ecbf38c235b8eac4ceee4ff11414ce5b) · `#6: VaultFrozen` · [`4b5f61d9…`](https://stellar.expert/explorer/testnet/tx/4b5f61d95561b2276796ead2e8a60bb35b8f2e137aa8b6e8e26ac7bbc2273f78) · [`510fc51e…`](https://stellar.expert/explorer/testnet/tx/510fc51e2db53a66b1d795ea45abcc8c70ec9de158db0855da06c2aa4081781b) |

### System Architecture

```mermaid
flowchart LR
    Owner["Owner Ed25519 Key (Policy Admin + Kill Switch)"] -->|"init_vault / deposit / freeze / sweep"| Vault["OrbitGuard Soroban Policy Vault (Protocol 30 SAC)"]
    Agent["Delegated AI Agent Key (Owner != Agent)"] -->|"POST /api/inference"| Gateway["HTTP 402 / Stellar-MPP Gateway"]
    Gateway -->|"402 Payment Required (WWW-Authenticate: Stellar-MPP)"| Agent
    Agent -->|"spend(recipient, amount, memo)"| Vault
    Vault -->|"Allowlisted + Within Per-Tx & Sliding Window Caps"| Vendor["Approved Vendor (Native XLM / USDC SAC)"]
    Vault -.->|"BLOCKED #8/#9/#10/#12/#6 (0 XLM Lost)"| Attacker["Prompt-Injection Attacker / Rogue Escalation"]
    Gateway -->|"Verify Confirmed Soroban TX + Replay Guard -> 200 OK"| Agent
```

---

## Why OrbitGuard?

Autonomous AI agents paying for APIs, data feeds, and compute on Stellar share one critical production blocker: **you cannot give an LLM an unrestricted Ed25519 private key**. A single prompt injection or runaway retry loop can drain the entire account in seconds.

**OrbitGuard** solves this natively on Stellar Soroban Protocol 30 with three integrated layers:

1. **Dual-Key Delegated SAC Policy Vault (`contracts/orbitguard`)**:
   - Enforces `owner != agent` on-chain at initialization and key rotation, strict Checks-Effects-Interactions (CEI) state ordering, and bounded allowlists (`MAX_ALLOWLIST_LEN = 32`, self-recipient rejected).
   - Protects Native XLM SAC or any Stellar Asset Contract (USDC, EURC, etc.) via `soroban_sdk::token::Client`.
   - Deterministic guardrails: `max_per_tx`, sliding ledger-window rate limit (`window_ledgers` + `window_cap` with automatic window reset), explicit recipient `allowlist`, `expires_at_ledger`, Owner instant Kill Switch (`freeze` / `unfreeze`), emergency `sweep` (works even while frozen), `quote_spend` dry-run oracle, and Protocol 30 type-safe `#[contractevent]` telemetry.
2. **HTTP 402 / Stellar-MPP Metered Micro-Payment Gateway (`packages/gateway`)**:
   - Issues standardized `402 Payment Required` (`WWW-Authenticate: Stellar-MPP`) challenges for metered AI/API endpoints.
   - Preflights vault policy bounds, verifies confirmed Soroban settlement TX hashes directly against Stellar RPC with timeout protection, and prevents both sequential and concurrent in-flight receipt replay (`409 Conflict`).
3. **Interactive Judge Control Plane & HD Demo (`docs/`)**:
   - Connects live to `https://soroban-testnet.stellar.org` (`getLatestLedger`), loads verified Testnet receipts, supports **Freighter Wallet 1-click connect** (with graceful fallback) and **Judge 1-Click Friendbot Sandbox**, and lets judges interactively trigger HTTP 402 calls, prompt injections, cap overflows, privilege escalations, Kill Switch freezes, and ledger window resets.

## Final Verified On-Chain Vault State

- **Vault Balance**: `32 XLM` · **Total Approved Spend**: `8 XLM` (`3` settlements) · **Attacker Stolen**: `0 XLM`

## Repository Structure

```text
orbitguard-stellar-full-orbit/
├── contracts/orbitguard/            # Soroban Rust Protocol 30 smart contract (21 unit tests, 0 clippy warnings)
│   ├── Cargo.toml
│   └── src/
│       ├── errors.rs                # 13 typed OrbitError variants
│       ├── types.rs                 # VaultConfig, SpendPolicy, SpendState, VaultSnapshot, #[contractevent]s
│       ├── lib.rs                   # Core SAC delegated policy vault (CEI + dual-key RBAC)
│       └── test.rs                  # 21 comprehensive unit, auth-boundary & adversarial tests
├── packages/gateway/                # Node 22 ESM HTTP 402 / Stellar-MPP Gateway & Policy SDK (14 tests)
│   ├── src/policy-client.mjs        # Error decoder, deterministic policy evaluator, HTTP 402 challenge builder
│   ├── src/server.mjs               # Metered HTTP 402 API server with concurrent replay protection
│   └── test/gateway.test.mjs        # 14 native node:test unit & integration tests
├── scripts/
│   ├── deploy_testnet_and_prove.mjs # Real Stellar Testnet WASM upload, deploy, & 6-group dual-keypair proof runner
│   └── sync_readme_from_receipts.mjs# Auto-syncs README top summary, Mermaid diagram, & links from docs/receipts.json
├── docs/                            # GitHub Pages live Judge Console + HD Demo Video
│   ├── index.html                   # Interactive Judge Control Plane
│   ├── demo.html                    # Dedicated 1280x720 HD Demo Video Player page
│   ├── orbitguard_demo.mp4          # English-narrated 1280x720 H.264/AAC walkthrough
│   ├── app.js / styles.css          # Zero-build ESM frontend + responsive dark UI
│   └── receipts.json                # Machine-readable Stellar Testnet proof manifest
├── RECEIPTS.md                      # Complete public Stellar Testnet Contract ID, public keys, & TX ledger
└── .github/workflows/ci.yml         # Ubuntu CI: cargo clippy (-D warnings) + cargo test + stellar-cli v30.0.1 WASM + Node 22 tests
```

## Quickstart & Verification

```bash
# 1. Lint & run Soroban Rust unit tests (0 warnings, 21/21 passing)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Build optimized Protocol 30 Soroban WASM (wasm32v1-none)
stellar contract build --package orbitguard

# 3. Run Node 22 HTTP 402 Gateway & Policy SDK tests (14/14 passing)
npm test

# 4. Run the HTTP 402 Metered Micro-Payment Gateway locally
ORBITGUARD_CONTRACT_ID=CCLETSIYKWJCAFUETXYRGR4TQLPRSLYG2YGJCCUD7J4YO545OSHQWQHR npm run gateway
```

## Security & Scope Transparency

- **Zero private keys committed**: Testnet deployment keys live exclusively in gitignored `keys/`; only public `G...` addresses, Contract ID `C...`, and public Testnet TX hashes are published.
- **Testnet scope**: Currently deployed and verified on Stellar Testnet with Native XLM SAC; Mainnet deployment should be preceded by an independent third-party smart-contract audit and hardware-backed Owner multisig.
