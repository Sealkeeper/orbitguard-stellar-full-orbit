import fs from 'node:fs';
import path from 'node:path';
import { formatXlm } from '../packages/gateway/src/policy-client.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const RECEIPTS_JSON = path.join(REPO_ROOT, 'docs', 'receipts.json');
const README_PATH = path.join(REPO_ROOT, 'README.md');

const repoSlug = process.env.ORBITGUARD_REPO_SLUG || 'Sealkeeper/orbitguard-stellar-soroban';
const [ownerName, repoName] = repoSlug.split('/');
const liveDemoUrl = `https://${ownerName.toLowerCase()}.github.io/${repoName}/`;
const demoVideoPageUrl = `${liveDemoUrl}demo.html`;
const demoMp4Url = `${liveDemoUrl}orbitguard_demo.mp4`;

const r = JSON.parse(fs.readFileSync(RECEIPTS_JSON, 'utf8'));
const byId = Object.fromEntries(r.proofs.map((p) => [p.id, p]));

const shortTx = (p) =>
  p?.txHash ? `[\`${p.txHash.slice(0, 8)}…\`](${p.explorerUrl})` : `\`#${p?.errorCode}: ${p?.errorName}\``;

const ledgers = r.proofs.map((p) => Number(p.ledger)).filter(Boolean);
const minLedger = Math.min(r.uploadTx.ledger, ...ledgers);
const maxLedger = Math.max(...ledgers);

const readme = `# OrbitGuard — Dual-Key Soroban SAC Policy Vault & HTTP 402 Metered Gateway

> **Live Judge Console**: ${liveDemoUrl}  
> **80s English HD Demo Video**: [Watch Demo Player](${demoVideoPageUrl}) · [Direct MP4](${demoMp4Url})  
> **Stellar Testnet Contract ID**: [\`${r.contractId}\`](${r.contractExplorerUrl}) (Protocol 30 · \`wasm32v1-none\` · ${Number(r.wasmBytes).toLocaleString()} bytes)  
> **Full Public Audit Ledger**: [\`RECEIPTS.md\`](./RECEIPTS.md) (Zero private keys stored; 100% live Stellar Testnet verification)

### Live Stellar Testnet Dual-Keypair Adversarial TX Quick-Reference (Ledgers \`#${minLedger}–#${maxLedger}\`)

| # | Proof Group | Actor | On-Chain Result | Stellar Expert / Soroban VM Proof |
| --- | --- | --- | --- | --- |
| **1** | \`init_vault\` + \`deposit\` (40 XLM Native SAC) | \`Owner\` | Confirmed (\`Owner != Agent\`, 5 XLM/tx, 10 XLM / 120 ledgers) | ${shortTx(byId['1A'])} · ${shortTx(byId['1B'])} |
| **2** | Authorized Agent HTTP 402 Spend (\`3 XLM\`) | \`Agent\` | Confirmed (\`ApprovedVendor\` received real \`+3 XLM\`) | ${shortTx(byId['2'])} |
| **3** | Prompt Injection (\`2 XLM -> Attacker\`) | \`Agent\` | **Hard Blocked** (\`0 XLM\` stolen) | \`Error(Contract, #8: RecipientNotAllowed)\` @ \`#${byId['3']?.ledger}\` |
| **4** | Per-Tx (\`6 > 5 XLM\`) & Sliding Window (\`11 > 10 XLM\`) | \`Agent\` | **Hard Blocked** (4 XLM tx ${shortTx(byId['4B'])} + breach rejected) | \`#9: PerTxCapExceeded\` · \`#10: WindowCapExceeded\` |
| **5** | Rogue Agent Escalation (\`update_policy\` & \`unfreeze\`) | \`Agent\` | **Hard Blocked** (Owner-only RBAC) | \`Error(Contract, #12: Unauthorized)\` @ \`#${byId['5A']?.ledger}\` |
| **6** | Kill Switch (\`freeze\` -> blocked -> \`unfreeze\` -> \`1 XLM\`) | \`Owner\`/\`Agent\` | Confirmed circuit breaker + recovery | ${shortTx(byId['6A'])} · \`#6: VaultFrozen\` · ${shortTx(byId['6C'])} · ${shortTx(byId['6D'])} |

### System Architecture

\`\`\`mermaid
flowchart LR
    Owner["Owner Ed25519 Key (Policy Admin + Kill Switch)"] -->|"init_vault / deposit / freeze / sweep"| Vault["OrbitGuard Soroban Policy Vault (Protocol 30 SAC)"]
    Agent["Delegated AI Agent Key (Owner != Agent)"] -->|"POST /api/inference"| Gateway["HTTP 402 / Stellar-MPP Gateway"]
    Gateway -->|"402 Payment Required (WWW-Authenticate: Stellar-MPP)"| Agent
    Agent -->|"spend(recipient, amount, memo)"| Vault
    Vault -->|"Allowlisted + Within Per-Tx & Sliding Window Caps"| Vendor["Approved Vendor (Native XLM / USDC SAC)"]
    Vault -.->|"BLOCKED #8/#9/#10/#12/#6 (0 XLM Lost)"| Attacker["Prompt-Injection Attacker / Rogue Escalation"]
    Gateway -->|"Verify Confirmed Soroban TX + Replay Guard -> 200 OK"| Agent
\`\`\`

---

## Why OrbitGuard?

Autonomous AI agents paying for APIs, data feeds, and compute on Stellar share one critical production blocker: **you cannot give an LLM an unrestricted Ed25519 private key**. A single prompt injection or runaway retry loop can drain the entire account in seconds.

**OrbitGuard** solves this natively on Stellar Soroban Protocol 30 with three integrated layers:

1. **Dual-Key Delegated SAC Policy Vault (\`contracts/orbitguard\`)**:
   - Enforces \`owner != agent\` on-chain at initialization and key rotation, strict Checks-Effects-Interactions (CEI) state ordering, and bounded allowlists (\`MAX_ALLOWLIST_LEN = 32\`, self-recipient rejected).
   - Protects Native XLM SAC or any Stellar Asset Contract (USDC, EURC, etc.) via \`soroban_sdk::token::Client\`.
   - Deterministic guardrails: \`max_per_tx\`, sliding ledger-window rate limit (\`window_ledgers\` + \`window_cap\` with automatic window reset), explicit recipient \`allowlist\`, \`expires_at_ledger\`, Owner instant Kill Switch (\`freeze\` / \`unfreeze\`), emergency \`sweep\` (works even while frozen), \`quote_spend\` dry-run oracle, and Protocol 30 type-safe \`#[contractevent]\` telemetry.
2. **HTTP 402 / Stellar-MPP Metered Micro-Payment Gateway (\`packages/gateway\`)**:
   - Issues standardized \`402 Payment Required\` (\`WWW-Authenticate: Stellar-MPP\`) challenges for metered AI/API endpoints.
   - Preflights vault policy bounds, verifies confirmed Soroban settlement TX hashes directly against Stellar RPC with timeout protection, and prevents both sequential and concurrent in-flight receipt replay (\`409 Conflict\`).
3. **Interactive Judge Control Plane & HD Demo (\`docs/\`)**:
   - Connects live to \`https://soroban-testnet.stellar.org\` (\`getLatestLedger\`), loads verified Testnet receipts, supports **Freighter Wallet 1-click connect** (with graceful fallback) and **Judge 1-Click Friendbot Sandbox**, and lets judges interactively trigger HTTP 402 calls, prompt injections, cap overflows, privilege escalations, Kill Switch freezes, and ledger window resets.

## Final Verified On-Chain Vault State

- **Vault Balance**: \`${formatXlm(r.finalSnapshot.vault_balance)} XLM\` · **Total Approved Spend**: \`${formatXlm(r.finalSnapshot.state.total_spent)} XLM\` (\`${r.finalSnapshot.state.tx_count}\` settlements) · **Attacker Stolen**: \`0 XLM\`

## Repository Structure

\`\`\`text
${repoName}/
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
\`\`\`

## Quickstart & Verification

\`\`\`bash
# 1. Lint & run Soroban Rust unit tests (0 warnings, 21/21 passing)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Build optimized Protocol 30 Soroban WASM (wasm32v1-none)
stellar contract build --package orbitguard

# 3. Run Node 22 HTTP 402 Gateway & Policy SDK tests (14/14 passing)
npm test

# 4. Run the HTTP 402 Metered Micro-Payment Gateway locally
ORBITGUARD_CONTRACT_ID=${r.contractId} npm run gateway
\`\`\`

## Security & Scope Transparency

- **Zero private keys committed**: Testnet deployment keys live exclusively in gitignored \`keys/\`; only public \`G...\` addresses, Contract ID \`C...\`, and public Testnet TX hashes are published.
- **Testnet scope**: Currently deployed and verified on Stellar Testnet with Native XLM SAC; Mainnet deployment should be preceded by an independent third-party smart-contract audit and hardware-backed Owner multisig.
`;

fs.writeFileSync(README_PATH, readme);
console.log(`Synced README.md for ${repoSlug} (Contract ID: ${r.contractId})`);
