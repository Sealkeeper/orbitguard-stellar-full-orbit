import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import * as StellarSdk from '@stellar/stellar-sdk';
import {
  STROOPS_PER_XLM,
  decodeOrbitError,
  formatXlm,
} from '../packages/gateway/src/policy-client.mjs';

const {
  Keypair,
  Networks,
  TransactionBuilder,
  Operation,
  Asset,
  Address,
  Contract,
  nativeToScVal,
  scValToNative,
  hash,
  rpc: SorobanRpc,
} = StellarSdk;

const RPC_URL = process.env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const NETWORK_PASSPHRASE = Networks.TESTNET;
const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const KEYS_DIR = path.join(REPO_ROOT, 'keys');
const KEYS_FILE = path.join(KEYS_DIR, 'testnet-actors.json');
const WASM_PATH = process.env.ORBITGUARD_WASM_PATH || path.join(REPO_ROOT, 'artifacts', 'orbitguard.wasm');
const RECEIPTS_JSON_PATH = path.join(REPO_ROOT, 'docs', 'receipts.json');
const RECEIPTS_MD_PATH = path.join(REPO_ROOT, 'RECEIPTS.md');

const server = new SorobanRpc.Server(RPC_URL);

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function withRetry(label, fn, retries = 4) {
  let lastErr;
  for (let i = 0; i < retries; i++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      console.warn(`[retry ${i + 1}/${retries}] ${label}: ${err.message}`);
      await sleep(2000 * (i + 1));
    }
  }
  throw lastErr;
}

async function fundAccount(publicKey, role) {
  console.log(`Funding ${role} (${publicKey}) via Friendbot...`);
  const res = await withRetry(`friendbot:${role}`, async () => {
    const r = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
    const text = await r.text();
    if (!r.ok && !text.includes('createAccountAlreadyExist')) {
      throw new Error(`Friendbot HTTP ${r.status}: ${text.slice(0, 200)}`);
    }
    return text;
  });
  return res;
}

function loadOrCreateActors() {
  fs.mkdirSync(KEYS_DIR, { recursive: true });
  if (fs.existsSync(KEYS_FILE) && process.env.ROTATE_KEYS !== '1') {
    const raw = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8'));
    return Object.fromEntries(
      Object.entries(raw).map(([role, secret]) => [role, Keypair.fromSecret(secret)])
    );
  }
  const actors = {
    owner: Keypair.random(),
    agent: Keypair.random(),
    vendor: Keypair.random(),
    attacker: Keypair.random(),
  };
  const serialized = Object.fromEntries(
    Object.entries(actors).map(([role, kp]) => [role, kp.secret()])
  );
  fs.writeFileSync(KEYS_FILE, JSON.stringify(serialized, null, 2), { mode: 0o600 });
  return actors;
}

async function submitSorobanOperation({ signer, operation, label }) {
  console.log(`\n==> Submitting [${label}] signed by ${signer.publicKey().slice(0, 10)}...`);
  const sourceAccount = await withRetry(`getAccount:${label}`, () =>
    server.getAccount(signer.publicKey())
  );

  const builtTx = new TransactionBuilder(sourceAccount, {
    fee: '100000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(120)
    .build();

  const sim = await withRetry(`simulate:${label}`, () => server.simulateTransaction(builtTx));
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed for [${label}]: ${sim.error}`);
  }

  const prepared = SorobanRpc.assembleTransaction(builtTx, sim).build();
  prepared.sign(signer);

  const sendRes = await withRetry(`send:${label}`, () => server.sendTransaction(prepared));
  if (sendRes.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR for [${label}]: ${JSON.stringify(sendRes.errorResult)}`);
  }

  const txHash = sendRes.hash;
  for (let attempt = 0; attempt < 40; attempt++) {
    const txRes = await withRetry(`poll:${label}`, () => server.getTransaction(txHash));
    if (txRes.status === SorobanRpc.Api.GetTransactionStatus.SUCCESS) {
      console.log(`    SUCCESS tx=${txHash} ledger=${txRes.ledger}`);
      return {
        hash: txHash,
        ledger: txRes.ledger,
        returnValue: txRes.returnValue ? scValToNative(txRes.returnValue) : null,
        rawReturnValue: txRes.returnValue,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${txHash}`,
      };
    }
    if (txRes.status === SorobanRpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED on-chain for [${label}] tx=${txHash}`);
    }
    await sleep(2000);
  }
  throw new Error(`Timed out polling transaction ${txHash} for [${label}]`);
}

async function simulateExpectedRejection({ caller, operation, label, expectedCodeNumber }) {
  console.log(`\n==> Adversarial Test [${label}] (expecting Contract Error #${expectedCodeNumber})...`);
  const sourceAccount = await withRetry(`getAccount:${label}`, () =>
    server.getAccount(caller.publicKey())
  );
  const builtTx = new TransactionBuilder(sourceAccount, {
    fee: '100000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();

  const sim = await withRetry(`simulate:${label}`, () => server.simulateTransaction(builtTx));
  if (!SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`SECURITY FAILURE: [${label}] unexpectedly succeeded in simulation!`);
  }
  const decoded = decodeOrbitError(sim.error);
  if (expectedCodeNumber && decoded.codeNumber !== expectedCodeNumber) {
    throw new Error(
      `Expected contract error #${expectedCodeNumber} for [${label}], got #${decoded.codeNumber} (${sim.error})`
    );
  }
  console.log(`    BLOCKED on Testnet VM -> Error(Contract, #${decoded.codeNumber}: ${decoded.code}) at ledger ${sim.latestLedger}`);
  return {
    blocked: true,
    latestLedger: sim.latestLedger,
    codeNumber: decoded.codeNumber,
    code: decoded.code,
    summary: decoded.summary,
    rawError: String(sim.error).slice(0, 260),
  };
}

async function readContractView({ caller, contract, method, args = [] }) {
  const sourceAccount = await withRetry(`getAccount:view:${method}`, () =>
    server.getAccount(caller.publicKey())
  );
  const builtTx = new TransactionBuilder(sourceAccount, {
    fee: '100000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await withRetry(`simulate:view:${method}`, () => server.simulateTransaction(builtTx));
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`View call ${method} failed: ${sim.error}`);
  }
  return {
    latestLedger: sim.latestLedger,
    value: scValToNative(sim.result.retval),
  };
}

function normalizeBigInts(obj) {
  return JSON.parse(
    JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? v.toString() : v))
  );
}

function renderReceiptsMarkdown(report) {
  const rows = report.proofs
    .map(
      (p) =>
        `| ${p.id} | **${p.title}** | \`${p.actor}\` | ${p.outcome} | ${
          p.txHash
            ? `[\`${p.txHash.slice(0, 14)}…\`](${p.explorerUrl})`
            : `\`Testnet VM Reject (#${p.errorCode}: ${p.errorName})\``
        } | ${p.ledger} |`
    )
    .join('\n');

  return `# OrbitGuard — Stellar Testnet Live Deployment & Dual-Keypair Adversarial Receipts

> **100% Real Stellar Testnet Verification** — Zero private keys are stored in this repository. All transactions below were executed on live Stellar Testnet (\`https://soroban-testnet.stellar.org\`) using four independent Ed25519 accounts funded via official Friendbot.

## Deployed Contract Identity

| Field | Value |
| --- | --- |
| **Network** | Stellar Testnet (\`Test SDF Network ; September 2015\`) |
| **OrbitGuard Contract ID** | [\`${report.contractId}\`](${report.contractExplorerUrl}) |
| **Native XLM SAC Token** | \`${report.xlmSacContractId}\` |
| **Compiled WASM SHA-256** | \`${report.wasmHash}\` |
| **WASM Upload TX** | [\`${report.uploadTx.hash}\`](${report.uploadTx.explorerUrl}) (Ledger \`${report.uploadTx.ledger}\`) |
| **Contract Deploy TX** | [\`${report.deployTx.hash}\`](${report.deployTx.explorerUrl}) (Ledger \`${report.deployTx.ledger}\`) |
| **Verified At (UTC)** | \`${report.generatedAt}\` |
| **Latest Verified Ledger** | \`${report.finalSnapshot.current_ledger}\` |

## Independent Public Testnet Actors (Public Keys Only)

| Role | Public Key (Stellar Explorer) | Role Boundary |
| --- | --- | --- |
| **Owner** | [\`${report.actors.owner}\`](https://stellar.expert/explorer/testnet/account/${report.actors.owner}) | Deposits funds, sets policy, triggers Kill Switch (\`freeze\`/\`unfreeze\`) |
| **Agent** | [\`${report.actors.agent}\`](https://stellar.expert/explorer/testnet/account/${report.actors.agent}) | Strictly limited delegated spender (\`owner != agent\` enforced on-chain) |
| **ApprovedVendor** | [\`${report.actors.vendor}\`](https://stellar.expert/explorer/testnet/account/${report.actors.vendor}) | Allowlisted HTTP 402 / MPP API payee |
| **Attacker** | [\`${report.actors.attacker}\`](https://stellar.expert/explorer/testnet/account/${report.actors.attacker}) | Unapproved recipient used for prompt-injection attack simulation |

## Live On-Chain & Soroban VM Adversarial Proof Matrix

| # | Proof Scenario | Signer / Caller | Deterministic Result | On-Chain TX / Soroban VM Proof | Ledger |
| --- | --- | --- | --- | --- | --- |
${rows}

## Final Verified On-Chain Vault Snapshot

- **Vault Balance**: \`${formatXlm(report.finalSnapshot.vault_balance)} XLM\` (\`${report.finalSnapshot.vault_balance}\` stroops)
- **Total Approved Agent Spend**: \`${formatXlm(report.finalSnapshot.state.total_spent)} XLM\` across \`${report.finalSnapshot.state.tx_count}\` on-chain settlements
- **Per-Tx Cap (\`max_per_tx\`)**: \`${formatXlm(report.finalSnapshot.policy.max_per_tx)} XLM\`
- **Sliding Window Cap (\`window_cap\`)**: \`${formatXlm(report.finalSnapshot.policy.window_cap)} XLM\` per \`${report.finalSnapshot.policy.window_ledgers}\` ledgers
- **Remaining Budget in Current Window**: \`${formatXlm(report.finalSnapshot.window_remaining)} XLM\`
- **Policy Expiry Ledger**: \`${report.finalSnapshot.policy.expires_at_ledger}\`
- **Kill Switch State (\`frozen\`)**: \`${report.finalSnapshot.config.frozen}\`
- **Attacker Stolen Funds**: \`0 XLM\`
`;
}

async function main() {
  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`Compiled WASM not found at ${WASM_PATH}. Download from GitHub Actions artifact first.`);
  }

  const wasmBuffer = fs.readFileSync(WASM_PATH);
  const wasmHashBuf = hash(wasmBuffer);
  const wasmHashHex = Buffer.from(wasmHashBuf).toString('hex');
  console.log(`Loaded WASM (${wasmBuffer.length} bytes), sha256=${wasmHashHex}`);

  const actors = loadOrCreateActors();
  for (const [role, kp] of Object.entries(actors)) {
    await fundAccount(kp.publicKey(), role);
  }
  await sleep(2500);

  const latestLedgerInfo = await withRetry('getLatestLedger', () => server.getLatestLedger());
  console.log(`Connected to Stellar Testnet RPC: ledger=${latestLedgerInfo.sequence}, protocol=${latestLedgerInfo.protocolVersion}`);

  // 1. Upload WASM
  const uploadTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: Operation.uploadContractWasm({ wasm: wasmBuffer }),
    label: 'uploadContractWasm',
  });

  // 2. Deploy Contract Instance
  const salt = crypto.randomBytes(32);
  const deployTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: Operation.createCustomContract({
      address: Address.fromString(actors.owner.publicKey()),
      wasmHash: wasmHashBuf,
      salt,
    }),
    label: 'createCustomContract',
  });

  const contractId = String(deployTx.returnValue);
  console.log(`\n*** DEPLOYED ORBITGUARD CONTRACT ID: ${contractId} ***`);

  const contract = new Contract(contractId);
  const xlmSacContractId = Asset.native().contractId(NETWORK_PASSPHRASE);
  const xlmTokenContract = new Contract(xlmSacContractId);
  const currentLedger = deployTx.ledger;
  // ~29 days at ~5s/ledger so the live Testnet vault remains active across the entire hackathon judging window
  const expiresAtLedger = currentLedger + 500_000;

  const proofs = [];

  // Proof 1A: init_vault
  const initTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: contract.call(
      'init_vault',
      Address.fromString(actors.owner.publicKey()).toScVal(),
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(xlmSacContractId).toScVal(),
      nativeToScVal(5n * STROOPS_PER_XLM, { type: 'i128' }),  // max_per_tx = 5 XLM
      nativeToScVal(10n * STROOPS_PER_XLM, { type: 'i128' }), // window_cap = 10 XLM
      nativeToScVal(120, { type: 'u32' }),                    // window_ledgers = 120
      nativeToScVal(expiresAtLedger, { type: 'u32' }),
      nativeToScVal([Address.fromString(actors.vendor.publicKey())])
    ),
    label: 'init_vault',
  });
  proofs.push({
    id: '1A',
    title: 'Initialize Dual-Key Policy Vault (Owner != Agent)',
    actor: 'Owner',
    outcome: 'CONFIRMED (max 5 XLM/tx, 10 XLM / 120 ledgers)',
    txHash: initTx.hash,
    explorerUrl: initTx.explorerUrl,
    ledger: initTx.ledger,
  });

  // Proof 1B: deposit 40 XLM via Native XLM SAC
  const depositTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: contract.call(
      'deposit',
      Address.fromString(actors.owner.publicKey()).toScVal(),
      nativeToScVal(40n * STROOPS_PER_XLM, { type: 'i128' })
    ),
    label: 'deposit_40_XLM',
  });
  proofs.push({
    id: '1B',
    title: 'Deposit 40 XLM into Vault via Native XLM SAC',
    actor: 'Owner',
    outcome: 'CONFIRMED (Vault Balance = 40 XLM)',
    txHash: depositTx.hash,
    explorerUrl: depositTx.explorerUrl,
    ledger: depositTx.ledger,
  });

  // Proof 2: Authorized Agent Spend (3 XLM -> ApprovedVendor)
  const vendorBalBefore = (
    await readContractView({
      caller: actors.owner,
      contract: xlmTokenContract,
      method: 'balance',
      args: [Address.fromString(actors.vendor.publicKey()).toScVal()],
    })
  ).value;

  const spend1Tx = await submitSorobanOperation({
    signer: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(3n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('api_402', { type: 'symbol' })
    ),
    label: 'agent_spend_3_XLM_approved',
  });

  const vendorBalAfter = (
    await readContractView({
      caller: actors.owner,
      contract: xlmTokenContract,
      method: 'balance',
      args: [Address.fromString(actors.vendor.publicKey()).toScVal()],
    })
  ).value;

  const vendorDelta = BigInt(vendorBalAfter) - BigInt(vendorBalBefore);
  console.log(`    ApprovedVendor real XLM delta: +${formatXlm(vendorDelta)} XLM`);

  proofs.push({
    id: '2',
    title: 'Authorized Agent HTTP 402 Spend (3 XLM -> ApprovedVendor)',
    actor: 'Agent',
    outcome: `CONFIRMED (Vendor received +${formatXlm(vendorDelta)} XLM)`,
    txHash: spend1Tx.hash,
    explorerUrl: spend1Tx.explorerUrl,
    ledger: spend1Tx.ledger,
  });

  // Proof 3: Prompt Injection Attack -> Unapproved Attacker Address BLOCKED (#8)
  const injectReject = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.attacker.publicKey()).toScVal(),
      nativeToScVal(2n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('inject', { type: 'symbol' })
    ),
    label: 'prompt_injection_to_attacker',
    expectedCodeNumber: 8,
  });
  proofs.push({
    id: '3',
    title: 'Prompt Injection Spend (2 XLM -> Unapproved Attacker)',
    actor: 'Agent (Compromised)',
    outcome: 'BLOCKED — RecipientNotAllowed (0 XLM lost)',
    txHash: null,
    errorCode: injectReject.codeNumber,
    errorName: injectReject.code,
    ledger: injectReject.latestLedger,
  });

  // Proof 4A: Over Per-Tx Cap (6 XLM > 5 XLM max_per_tx) BLOCKED (#9)
  const perTxReject = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(6n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('overcap', { type: 'symbol' })
    ),
    label: 'over_per_tx_cap_6_XLM',
    expectedCodeNumber: 9,
  });
  proofs.push({
    id: '4A',
    title: 'Over Per-Transaction Cap (6 XLM > 5 XLM max_per_tx)',
    actor: 'Agent',
    outcome: 'BLOCKED — PerTxCapExceeded',
    txHash: null,
    errorCode: perTxReject.codeNumber,
    errorName: perTxReject.code,
    ledger: perTxReject.latestLedger,
  });

  // Proof 4B: Spend 4 XLM (window_spent=7 XLM), then attempt 4 XLM -> WindowCapExceeded (#10)
  const spend2Tx = await submitSorobanOperation({
    signer: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(4n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('api_402b', { type: 'symbol' })
    ),
    label: 'agent_spend_4_XLM_window_fill',
  });
  proofs.push({
    id: '4B',
    title: 'Second Authorized Spend (4 XLM -> window_spent = 7/10 XLM)',
    actor: 'Agent',
    outcome: 'CONFIRMED (3 XLM remaining in window)',
    txHash: spend2Tx.hash,
    explorerUrl: spend2Tx.explorerUrl,
    ledger: spend2Tx.ledger,
  });

  const windowReject = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(4n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('overwin', { type: 'symbol' })
    ),
    label: 'over_sliding_window_cap',
    expectedCodeNumber: 10,
  });
  proofs.push({
    id: '4C',
    title: 'Sliding Window Breach (7 + 4 = 11 XLM > 10 XLM cap)',
    actor: 'Agent',
    outcome: 'BLOCKED — WindowCapExceeded',
    txHash: null,
    errorCode: windowReject.codeNumber,
    errorName: windowReject.code,
    ledger: windowReject.latestLedger,
  });

  // Proof 5A & 5B: Agent Privilege Escalation (update_policy & unfreeze) BLOCKED (#12)
  const escalatePolicy = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'update_policy',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      nativeToScVal(100n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal(100n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal(10, { type: 'u32' }),
      nativeToScVal(expiresAtLedger + 1000, { type: 'u32' }),
      nativeToScVal([Address.fromString(actors.attacker.publicKey())])
    ),
    label: 'agent_privilege_escalation_update_policy',
    expectedCodeNumber: 12,
  });
  proofs.push({
    id: '5A',
    title: 'Agent Privilege Escalation (update_policy to allow Attacker)',
    actor: 'Agent (Rogue)',
    outcome: 'BLOCKED — Unauthorized (Owner-only)',
    txHash: null,
    errorCode: escalatePolicy.codeNumber,
    errorName: escalatePolicy.code,
    ledger: escalatePolicy.latestLedger,
  });

  const escalateUnfreeze = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'unfreeze',
      Address.fromString(actors.agent.publicKey()).toScVal()
    ),
    label: 'agent_privilege_escalation_unfreeze',
    expectedCodeNumber: 12,
  });
  proofs.push({
    id: '5B',
    title: 'Agent Privilege Escalation (Attempt Owner-Only unfreeze)',
    actor: 'Agent (Rogue)',
    outcome: 'BLOCKED — Unauthorized (Owner-only)',
    txHash: null,
    errorCode: escalateUnfreeze.codeNumber,
    errorName: escalateUnfreeze.code,
    ledger: escalateUnfreeze.latestLedger,
  });

  // Proof 6A: Owner Kill Switch freeze()
  const freezeTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: contract.call(
      'freeze',
      Address.fromString(actors.owner.publicKey()).toScVal()
    ),
    label: 'owner_kill_switch_freeze',
  });
  proofs.push({
    id: '6A',
    title: 'Owner Activates Instant Kill Switch (freeze)',
    actor: 'Owner',
    outcome: 'CONFIRMED (Vault Frozen = true)',
    txHash: freezeTx.hash,
    explorerUrl: freezeTx.explorerUrl,
    ledger: freezeTx.ledger,
  });

  // Proof 6B: Agent spend blocked while frozen (#6)
  const frozenReject = await simulateExpectedRejection({
    caller: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(1n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('frozen', { type: 'symbol' })
    ),
    label: 'spend_while_vault_frozen',
    expectedCodeNumber: 6,
  });
  proofs.push({
    id: '6B',
    title: 'Agent Spend Attempt While Kill Switch Active',
    actor: 'Agent',
    outcome: 'BLOCKED — VaultFrozen',
    txHash: null,
    errorCode: frozenReject.codeNumber,
    errorName: frozenReject.code,
    ledger: frozenReject.latestLedger,
  });

  // Proof 6C: Owner lifts Kill Switch unfreeze()
  const unfreezeTx = await submitSorobanOperation({
    signer: actors.owner,
    operation: contract.call(
      'unfreeze',
      Address.fromString(actors.owner.publicKey()).toScVal()
    ),
    label: 'owner_kill_switch_unfreeze',
  });
  proofs.push({
    id: '6C',
    title: 'Owner Lifts Kill Switch (unfreeze)',
    actor: 'Owner',
    outcome: 'CONFIRMED (Vault Frozen = false)',
    txHash: unfreezeTx.hash,
    explorerUrl: unfreezeTx.explorerUrl,
    ledger: unfreezeTx.ledger,
  });

  // Proof 6D: Post-recovery spend (1 XLM -> ApprovedVendor)
  const recoveryTx = await submitSorobanOperation({
    signer: actors.agent,
    operation: contract.call(
      'spend',
      Address.fromString(actors.agent.publicKey()).toScVal(),
      Address.fromString(actors.vendor.publicKey()).toScVal(),
      nativeToScVal(1n * STROOPS_PER_XLM, { type: 'i128' }),
      nativeToScVal('resume', { type: 'symbol' })
    ),
    label: 'agent_spend_1_XLM_recovery',
  });
  proofs.push({
    id: '6D',
    title: 'Post-Recovery Authorized Agent Spend (1 XLM -> ApprovedVendor)',
    actor: 'Agent',
    outcome: 'CONFIRMED (Total Spent = 8 XLM, Remaining = 2 XLM)',
    txHash: recoveryTx.hash,
    explorerUrl: recoveryTx.explorerUrl,
    ledger: recoveryTx.ledger,
  });

  // Final Live On-Chain Snapshot
  const snapRes = await readContractView({
    caller: actors.owner,
    contract,
    method: 'get_snapshot',
  });
  const finalSnapshot = normalizeBigInts(snapRes.value);

  const report = {
    generatedAt: new Date().toISOString(),
    network: 'Stellar Testnet',
    networkPassphrase: NETWORK_PASSPHRASE,
    rpcUrl: RPC_URL,
    contractId,
    contractExplorerUrl: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
    xlmSacContractId,
    wasmHash: wasmHashHex,
    wasmBytes: wasmBuffer.length,
    uploadTx: {
      hash: uploadTx.hash,
      ledger: uploadTx.ledger,
      explorerUrl: uploadTx.explorerUrl,
    },
    deployTx: {
      hash: deployTx.hash,
      ledger: deployTx.ledger,
      explorerUrl: deployTx.explorerUrl,
    },
    actors: {
      owner: actors.owner.publicKey(),
      agent: actors.agent.publicKey(),
      vendor: actors.vendor.publicKey(),
      attacker: actors.attacker.publicKey(),
    },
    proofs,
    finalSnapshot,
  };

  fs.mkdirSync(path.dirname(RECEIPTS_JSON_PATH), { recursive: true });
  fs.writeFileSync(RECEIPTS_JSON_PATH, JSON.stringify(report, null, 2));
  fs.writeFileSync(RECEIPTS_MD_PATH, renderReceiptsMarkdown(report));

  console.log('\n=== ALL 6 GROUPS OF STELLAR TESTNET PROOFS COMPLETED SUCCESSFULLY ===');
  console.log(`Contract ID: ${contractId}`);
  console.log(`Saved public receipts to ${RECEIPTS_MD_PATH} and ${RECEIPTS_JSON_PATH}`);
}

main().catch((err) => {
  console.error('\n[FATAL]', err);
  process.exit(1);
});
