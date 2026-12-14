const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const STROOPS = 10_000_000n;

const $ = (id) => document.getElementById(id);

let receiptsData = null;
let liveLedger = null;
let simState = null;

function formatXlm(stroops) {
  const val = BigInt(stroops);
  const sign = val < 0n ? '-' : '';
  const abs = val < 0n ? -val : val;
  const whole = abs / STROOPS;
  const frac = (abs % STROOPS).toString().padStart(7, '0').replace(/0+$/, '');
  return frac ? `${sign}${whole}.${frac}` : `${sign}${whole}`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function appendLog(kind, title, detail) {
  const term = $('sim-terminal');
  const entry = document.createElement('div');
  entry.className = `log-entry ${kind}`;
  entry.innerHTML = `<div class="log-title">${escapeHtml(title)}</div><div class="log-detail">${escapeHtml(detail)}</div>`;
  term.prepend(entry);
  while (term.children.length > 20) {
    term.removeChild(term.lastChild);
  }
}

function setNotice(kind, html) {
  const box = $('wallet-notice');
  box.className = `notice ${kind || ''}`.trim();
  box.innerHTML = html;
}

// Pure JS Stellar StrKey G-address encoder (Ed25519 raw 32-byte public key -> G...)
function crc16Xmodem(bytes) {
  let crc = 0x0000;
  for (const byte of bytes) {
    let code = (crc >>> 8) & 0xff;
    code ^= byte & 0xff;
    code ^= code >>> 4;
    crc = (crc << 8) & 0xffff;
    crc ^= code;
    code = (code << 5) & 0xffff;
    crc ^= code;
    code = (code << 7) & 0xffff;
    crc ^= code;
  }
  return crc;
}

function base32Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += alphabet[(value << (5 - bits)) & 31];
  }
  return output;
}

async function generateEphemeralStellarAddress() {
  let rawPub;
  if (globalThis.crypto?.subtle?.generateKey) {
    try {
      const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    } catch {
      rawPub = crypto.getRandomValues(new Uint8Array(32));
    }
  } else {
    rawPub = crypto.getRandomValues(new Uint8Array(32));
  }
  const payload = new Uint8Array(35);
  payload[0] = 6 << 3; // Ed25519 public key version byte ('G')
  payload.set(rawPub.slice(0, 32), 1);
  const crc = crc16Xmodem(payload.subarray(0, 33));
  payload[33] = crc & 0xff;
  payload[34] = (crc >>> 8) & 0xff;
  return base32Encode(payload);
}

async function refreshLiveLedger() {
  const pill = $('rpc-status-pill');
  pill.className = 'pill';
  pill.innerHTML = '<span class="dot"></span>Querying Testnet RPC…';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(RPC_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getLatestLedger' }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.error) throw new Error(data.error.message || 'RPC error');
    liveLedger = data.result;
    $('kpi-ledger').textContent = `#${Number(liveLedger.sequence).toLocaleString()}`;
    $('kpi-protocol').textContent = `Protocol v${liveLedger.protocolVersion} · Live Stellar Testnet`;
    pill.className = 'pill ok';
    pill.innerHTML = `<span class="dot"></span>Testnet RPC Live (P${liveLedger.protocolVersion})`;
  } catch (err) {
    pill.className = 'pill warn';
    pill.innerHTML = '<span class="dot"></span>RPC Snapshot Fallback';
    if (receiptsData?.finalSnapshot?.current_ledger && $('kpi-ledger').textContent === '—') {
      $('kpi-ledger').textContent = `#${Number(receiptsData.finalSnapshot.current_ledger).toLocaleString()}`;
    }
    $('kpi-protocol').textContent = `Live RPC unreachable (${err.message}); showing verified snapshot`;
  } finally {
    clearTimeout(timer);
  }
}

function initSimulatorFromSnapshot() {
  if (!receiptsData?.finalSnapshot) return;
  const s = receiptsData.finalSnapshot;
  simState = {
    owner: s.config.owner,
    agent: s.config.agent,
    vendor: receiptsData.actors.vendor,
    attacker: receiptsData.actors.attacker,
    frozen: Boolean(s.config.frozen),
    vaultBalance: BigInt(s.vault_balance),
    maxPerTx: BigInt(s.policy.max_per_tx),
    windowCap: BigInt(s.policy.window_cap),
    windowLedgers: Number(s.policy.window_ledgers),
    expiresAtLedger: Number(s.policy.expires_at_ledger),
    windowStartLedger: Number(s.state.window_start_ledger),
    windowSpent: BigInt(s.state.window_spent),
    totalSpent: BigInt(s.state.total_spent),
    txCount: Number(s.state.tx_count),
    // Anchor interactive simulator to the verified on-chain snapshot ledger so
    // sliding-window budget & expiry remain deterministic throughout judging.
    currentLedger: Number(s.current_ledger),
    allowlist: [...s.policy.allowlist],
  };
  renderSimulator();
  appendLog(
    'ok',
    'Simulator Synced to Verified Stellar Testnet Snapshot',
    `Contract ${receiptsData.contractId.slice(0, 12)}… | Vault ${formatXlm(simState.vaultBalance)} XLM | Window ${formatXlm(simState.windowSpent)}/${formatXlm(simState.windowCap)} XLM`
  );
}

function effectiveWindowSpent() {
  if (!simState) return 0n;
  if (simState.currentLedger >= simState.windowStartLedger + simState.windowLedgers) {
    return 0n;
  }
  return simState.windowSpent;
}

function renderSimulator() {
  if (!simState) return;
  const spent = effectiveWindowSpent();
  const remaining = simState.windowCap > spent ? simState.windowCap - spent : 0n;
  const pct = simState.windowCap > 0n ? Math.min(100, Number((spent * 100n) / simState.windowCap)) : 0;

  $('kpi-balance').textContent = `${formatXlm(simState.vaultBalance)} XLM`;
  $('kpi-spent').textContent = `Total Settled: ${formatXlm(simState.totalSpent)} XLM (${simState.txCount} txs)`;
  $('kpi-window').textContent = `${formatXlm(remaining)} / ${formatXlm(simState.windowCap)} XLM`;
  $('kpi-window-sub').textContent = `Per-tx max ${formatXlm(simState.maxPerTx)} XLM · ${simState.windowLedgers} ledgers`;
  $('kpi-killswitch').textContent = simState.frozen ? 'FROZEN' : 'ARMED';
  $('kpi-killswitch').style.color = simState.frozen ? 'var(--rose)' : 'var(--emerald)';
  $('kpi-expiry').textContent = `Expires at Ledger #${simState.expiresAtLedger.toLocaleString()}`;

  $('budget-label').textContent = `Window Spent: ${formatXlm(spent)} / ${formatXlm(simState.windowCap)} XLM (${pct}%)`;
  $('sim-ledger-label').textContent = `Snapshot Sim Ledger: #${simState.currentLedger.toLocaleString()}`;

  const track = $('budget-track');
  if (track) track.setAttribute('aria-valuenow', String(pct));
  const bar = $('budget-bar');
  bar.style.width = `${pct}%`;
  bar.classList.toggle('high', pct >= 80 || simState.frozen);

  const badge = $('sim-badge');
  badge.className = simState.frozen ? 'pill danger' : 'pill ok';
  badge.textContent = simState.frozen ? 'FROZEN (KILL SWITCH)' : 'ACTIVE';

  $('btn-sim-freeze').textContent = simState.frozen
    ? 'Owner: Lift Kill Switch (Unfreeze)'
    : 'Toggle Owner Kill Switch (Freeze)';
}

function runPolicyEvaluation({ caller, action, recipient, amountStroops, memo }) {
  if (!simState) return;
  if (action === 'escalate') {
    appendLog(
      'err',
      'BLOCKED — Error(Contract, #12: Unauthorized)',
      `Agent (${simState.agent.slice(0, 10)}…) attempted Owner-only update_policy / unfreeze. Rejected by Soroban dual-key guard.`
    );
    return;
  }

  const amount = BigInt(amountStroops);
  if (simState.frozen) {
    appendLog(
      'err',
      'BLOCKED — Error(Contract, #6: VaultFrozen)',
      `Owner Kill Switch is active. Agent spend of ${formatXlm(amount)} XLM (${memo}) halted deterministically.`
    );
    return;
  }
  if (simState.currentLedger > simState.expiresAtLedger) {
    appendLog('err', 'BLOCKED — Error(Contract, #7: PolicyExpired)', 'Delegated policy ledger expiry exceeded.');
    return;
  }
  if (!simState.allowlist.includes(recipient)) {
    appendLog(
      'err',
      'BLOCKED — Error(Contract, #8: RecipientNotAllowed)',
      `Prompt-injection defense: recipient ${recipient.slice(0, 12)}… is NOT in Owner allowlist. 0 XLM lost.`
    );
    return;
  }
  if (amount > simState.maxPerTx) {
    appendLog(
      'err',
      'BLOCKED — Error(Contract, #9: PerTxCapExceeded)',
      `Requested ${formatXlm(amount)} XLM exceeds max_per_tx (${formatXlm(simState.maxPerTx)} XLM).`
    );
    return;
  }

  let resetHappened = false;
  if (simState.currentLedger >= simState.windowStartLedger + simState.windowLedgers) {
    simState.windowStartLedger = simState.currentLedger;
    simState.windowSpent = 0n;
    resetHappened = true;
  }

  if (simState.windowSpent + amount > simState.windowCap) {
    appendLog(
      'err',
      'BLOCKED — Error(Contract, #10: WindowCapExceeded)',
      `Window spend ${formatXlm(simState.windowSpent)} + ${formatXlm(amount)} > ${formatXlm(simState.windowCap)} XLM cap. Advance +${simState.windowLedgers} ledgers to reset.`
    );
    return;
  }
  if (simState.vaultBalance < amount) {
    appendLog('err', 'BLOCKED — Error(Contract, #11: InsufficientVaultBalance)', 'Vault balance too low.');
    return;
  }

  simState.vaultBalance -= amount;
  simState.windowSpent += amount;
  simState.totalSpent += amount;
  simState.txCount += 1;
  simState.currentLedger += 1;
  renderSimulator();

  appendLog(
    'ok',
    `HTTP 402 -> 200 OK · Settled ${formatXlm(amount)} XLM (${memo})`,
    `WWW-Authenticate: Stellar-MPP -> Agent signed spend() -> Paid allowlisted vendor ${recipient.slice(0, 10)}…${
      resetHappened ? ' [Sliding window auto-reset!]' : ''
    }`
  );
}

async function handleFreighterConnect() {
  const api = window.freighterApi || window.freighter;
  if (!api) {
    setNotice(
      'warn',
      '<strong>Freighter extension not detected in this browser.</strong> Install <a href="https://www.freighter.app/" target="_blank" rel="noopener noreferrer">Freighter Wallet</a> for native signing, or click <strong>Judge 1-Click Friendbot Account</strong> right beside it to test live Stellar Testnet immediately.'
    );
    return;
  }
  try {
    if (typeof api.requestAccess === 'function') {
      const access = await api.requestAccess();
      const addr = typeof access === 'string' ? access : access?.address;
      if (addr) {
        setNotice('ok', `<strong>Freighter Connected:</strong> <span class="mono">${escapeHtml(addr)}</span>`);
        return;
      }
    }
    if (typeof api.getPublicKey === 'function') {
      const pk = await api.getPublicKey();
      setNotice('ok', `<strong>Freighter Connected:</strong> <span class="mono">${escapeHtml(pk)}</span>`);
      return;
    }
    setNotice('warn', 'Freighter API detected, but no public key returned. Ensure Freighter is unlocked on Stellar Testnet.');
  } catch (err) {
    setNotice('warn', `Freighter connection declined or unavailable: ${escapeHtml(err?.message || String(err))}`);
  }
}

async function handleFriendbotSandbox() {
  const btn = $('btn-friendbot');
  btn.disabled = true;
  btn.textContent = 'Funding via Friendbot…';
  try {
    const pubKey = await generateEphemeralStellarAddress();
    const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(pubKey)}`);
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload?.detail || `HTTP ${res.status}`);
    }
    const txHash = payload.hash || '';
    const acctLink = `https://stellar.expert/explorer/testnet/account/${pubKey}`;
    const txLink = txHash ? `https://stellar.expert/explorer/testnet/tx/${txHash}` : acctLink;
    setNotice(
      'ok',
      `<strong>Live Testnet Sandbox Funded (10,000 XLM via Friendbot)!</strong><br/>` +
        `Address: <a class="mono" href="${acctLink}" target="_blank" rel="noopener noreferrer">${pubKey}</a>` +
        (txHash
          ? `<br/>Friendbot TX: <a class="mono" href="${txLink}" target="_blank" rel="noopener noreferrer">${txHash.slice(0, 20)}…</a>`
          : '')
    );
    appendLog('ok', 'Judge Friendbot Account Funded on Stellar Testnet', `Public Key: ${pubKey}`);
  } catch (err) {
    setNotice(
      'warn',
      `Friendbot request notice: ${escapeHtml(err?.message || String(err))}. You can still inspect all live on-chain proofs and run the interactive guardrail workbench.`
    );
  } finally {
    btn.disabled = false;
    btn.textContent = 'Judge 1-Click Friendbot Account';
  }
}

function renderReceipts(data) {
  receiptsData = data;
  $('meta-contract').innerHTML = `<a href="${escapeHtml(data.contractExplorerUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(data.contractId)}</a>`;
  $('meta-owner').textContent = data.actors.owner;
  $('meta-agent').textContent = data.actors.agent;
  $('meta-vendor').textContent = data.actors.vendor;
  $('explorer-contract-link').href = data.contractExplorerUrl;

  const tbody = $('receipts-tbody');
  tbody.innerHTML = '';
  for (const p of data.proofs) {
    const tr = document.createElement('tr');
    const proofCell = p.txHash
      ? `<a class="mono" href="${escapeHtml(p.explorerUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(p.txHash.slice(0, 14))}…</a>`
      : `<span class="pill danger">VM Reject #${escapeHtml(p.errorCode)} (${escapeHtml(p.errorName)})</span>`;

    tr.innerHTML = `
      <td class="mono col-nowrap">${escapeHtml(p.id)}</td>
      <td><strong>${escapeHtml(p.title)}</strong></td>
      <td><span class="mono">${escapeHtml(p.actor)}</span></td>
      <td>${escapeHtml(p.outcome)}</td>
      <td>${proofCell}</td>
      <td class="mono col-nowrap">#${Number(p.ledger).toLocaleString()}</td>
    `;
    tbody.appendChild(tr);
  }
}

async function boot() {
  $('btn-refresh-rpc').addEventListener('click', refreshLiveLedger);
  $('btn-freighter').addEventListener('click', handleFreighterConnect);
  $('btn-friendbot').addEventListener('click', handleFriendbotSandbox);

  $('btn-sim-402').addEventListener('click', () =>
    runPolicyEvaluation({
      caller: simState?.agent,
      action: 'spend',
      recipient: simState?.vendor,
      amountStroops: 5_000_000n,
      memo: 'api_402',
    })
  );
  $('btn-sim-inject').addEventListener('click', () =>
    runPolicyEvaluation({
      caller: simState?.agent,
      action: 'spend',
      recipient: simState?.attacker,
      amountStroops: 20_000_000n,
      memo: 'inject',
    })
  );
  $('btn-sim-overcap').addEventListener('click', () =>
    runPolicyEvaluation({
      caller: simState?.agent,
      action: 'spend',
      recipient: simState?.vendor,
      amountStroops: 60_000_000n,
      memo: 'overcap',
    })
  );
  $('btn-sim-escalate').addEventListener('click', () =>
    runPolicyEvaluation({ caller: simState?.agent, action: 'escalate' })
  );
  $('btn-sim-freeze').addEventListener('click', () => {
    if (!simState) return;
    simState.frozen = !simState.frozen;
    renderSimulator();
    appendLog(
      simState.frozen ? 'warn' : 'ok',
      simState.frozen ? 'Owner Triggered Kill Switch (freeze)' : 'Owner Lifted Kill Switch (unfreeze)',
      simState.frozen
        ? 'All delegated Agent transfers are now deterministically blocked with VaultFrozen (#6).'
        : 'Vault resumed normal policy-bounded Agent operations.'
    );
  });
  $('btn-sim-advance').addEventListener('click', () => {
    if (!simState) return;
    simState.currentLedger += simState.windowLedgers;
    renderSimulator();
    appendLog(
      'ok',
      `Ledger Advanced +${simState.windowLedgers} -> #${simState.currentLedger.toLocaleString()}`,
      `Sliding window auto-reset! Full ${formatXlm(simState.windowCap)} XLM window budget restored.`
    );
  });
  $('btn-sim-reset').addEventListener('click', initSimulatorFromSnapshot);

  const loadReceipts = async () => {
    try {
      const res = await fetch('./receipts.json', { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      renderReceipts(data);
      initSimulatorFromSnapshot();
      if ($('kpi-ledger').textContent === '—' && data?.finalSnapshot?.current_ledger) {
        $('kpi-ledger').textContent = `#${Number(data.finalSnapshot.current_ledger).toLocaleString()}`;
      }
    } catch (err) {
      appendLog('warn', 'Receipts Manifest Pending', `Could not load ./receipts.json (${err.message})`);
    }
  };

  await Promise.allSettled([loadReceipts(), refreshLiveLedger()]);
}

boot();
