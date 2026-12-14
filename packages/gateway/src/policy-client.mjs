/**
 * OrbitGuard Policy & HTTP 402 / MPP Metered Micro-Payment Engine
 * Pure Node 22 ESM module with zero unsafe shortcuts.
 */

export const STROOPS_PER_XLM = 10_000_000n;

export const ORBIT_ERROR_MAP = Object.freeze({
  1: { code: 'AlreadyInitialized', summary: 'Vault has already been initialized' },
  2: { code: 'NotInitialized', summary: 'Vault has not been initialized' },
  3: { code: 'OwnerEqualsAgent', summary: 'Dual-key isolation violated: owner must not equal agent' },
  4: { code: 'InvalidAmount', summary: 'Transfer amount must be positive' },
  5: { code: 'InvalidPolicy', summary: 'Invalid policy parameters (caps, window, expiry, or allowlist)' },
  6: { code: 'VaultFrozen', summary: 'Kill Switch active: vault is frozen by Owner' },
  7: { code: 'PolicyExpired', summary: 'Delegated agent policy has expired past expires_at_ledger' },
  8: { code: 'RecipientNotAllowed', summary: 'Prompt-injection defense: recipient is not in Owner allowlist' },
  9: { code: 'PerTxCapExceeded', summary: 'Requested spend exceeds per-transaction cap (max_per_tx)' },
  10: { code: 'WindowCapExceeded', summary: 'Requested spend exceeds sliding ledger window cap (window_cap)' },
  11: { code: 'InsufficientVaultBalance', summary: 'Vault SAC token balance is insufficient' },
  12: { code: 'Unauthorized', summary: 'Privilege escalation blocked: caller lacks required Owner/Agent role' },
  13: { code: 'ArithmeticOverflow', summary: 'Checked arithmetic overflow prevented' },
});

/**
 * Decode a Soroban host error string such as "HostError: Error(Contract, #8)" into a structured object.
 */
export function decodeOrbitError(errorMessage) {
  const text = String(errorMessage ?? '');
  const match = text.match(/Error\(Contract,\s*#(\d+)\)/i);
  if (!match) {
    return { contractError: false, codeNumber: null, code: 'UnknownError', summary: text };
  }
  const codeNumber = Number(match[1]);
  const info = ORBIT_ERROR_MAP[codeNumber] ?? {
    code: `ContractError_${codeNumber}`,
    summary: `Contract error #${codeNumber}`,
  };
  return {
    contractError: true,
    codeNumber,
    code: info.code,
    summary: info.summary,
  };
}

/**
 * Format stroops (BigInt or numeric string) into human-readable XLM string.
 */
export function formatXlm(stroops) {
  const val = BigInt(stroops);
  const sign = val < 0n ? '-' : '';
  const abs = val < 0n ? -val : val;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0').replace(/0+$/, '');
  return frac ? `${sign}${whole}.${frac}` : `${sign}${whole}`;
}

export function parsePositiveStroops(value) {
  if (typeof value === 'bigint') {
    return value > 0n ? value : null;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value <= 0) return null;
    return BigInt(value);
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    const parsed = BigInt(value.trim());
    return parsed > 0n ? parsed : null;
  }
  return null;
}

/**
 * Mirror of the Soroban contract's deterministic policy evaluator for off-chain preflight checks
 * and unit-tested HTTP 402 quote validation.
 */
export function evaluateSpendPolicy({ config, policy, state, vaultBalance, currentLedger }, req) {
  if (req.agent !== config.agent) {
    return { allowed: false, errorCode: 12, ...ORBIT_ERROR_MAP[12] };
  }
  if (config.frozen) {
    return { allowed: false, errorCode: 6, ...ORBIT_ERROR_MAP[6] };
  }
  const amount = parsePositiveStroops(req.amountStroops);
  if (amount === null) {
    return { allowed: false, errorCode: 4, ...ORBIT_ERROR_MAP[4] };
  }
  if (Number(currentLedger) > Number(policy.expiresAtLedger)) {
    return { allowed: false, errorCode: 7, ...ORBIT_ERROR_MAP[7] };
  }
  if (!Array.isArray(policy.allowlist) || !policy.allowlist.includes(req.recipient)) {
    return { allowed: false, errorCode: 8, ...ORBIT_ERROR_MAP[8] };
  }
  if (amount > BigInt(policy.maxPerTx)) {
    return { allowed: false, errorCode: 9, ...ORBIT_ERROR_MAP[9] };
  }

  const windowEnd = Number(state.windowStartLedger) + Number(policy.windowLedgers);
  const windowReset = Number(currentLedger) >= windowEnd;
  const effectiveSpent = windowReset ? 0n : BigInt(state.windowSpent);
  const newWindowSpent = effectiveSpent + amount;

  if (newWindowSpent > BigInt(policy.windowCap)) {
    return { allowed: false, errorCode: 10, ...ORBIT_ERROR_MAP[10] };
  }
  if (BigInt(vaultBalance) < amount) {
    return { allowed: false, errorCode: 11, ...ORBIT_ERROR_MAP[11] };
  }

  return {
    allowed: true,
    windowReset,
    windowRemaining: BigInt(policy.windowCap) - newWindowSpent,
    newWindowSpent,
  };
}

/**
 * Build a standardized HTTP 402 / MPP Stellar Soroban payment challenge header & payload.
 */
export function buildHttp402Challenge({
  contractId,
  networkPassphrase = 'Test SDF Network ; September 2015',
  vendorAddress,
  amountStroops,
  memo = 'api_402',
  nonce,
}) {
  const amount = BigInt(amountStroops);
  if (amount <= 0n) {
    throw new Error('Challenge amountStroops must be positive');
  }
  const challengeId = nonce || `mpp-${Date.now().toString(36)}`;
  const headerValue = [
    'Stellar-MPP realm="orbitguard"',
    `contract="${contractId}"`,
    `method="spend"`,
    `recipient="${vendorAddress}"`,
    `amount_stroops="${amount.toString()}"`,
    `memo="${memo}"`,
    `nonce="${challengeId}"`,
  ].join(', ');

  return {
    status: 402,
    headers: {
      'WWW-Authenticate': headerValue,
      'X-OrbitGuard-Contract': contractId,
      'X-OrbitGuard-Amount-Stroops': amount.toString(),
    },
    body: {
      error: 'Payment Required',
      protocol: 'HTTP-402-Stellar-MPP',
      contractId,
      networkPassphrase,
      method: 'spend',
      recipient: vendorAddress,
      amountStroops: amount.toString(),
      amountXlm: formatXlm(amount),
      memo,
      nonce: challengeId,
    },
  };
}

/**
 * Query Stellar Soroban JSON-RPC `getLatestLedger` directly via fetch.
 */
export async function fetchLatestLedger(rpcUrl = 'https://soroban-testnet.stellar.org', fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getLatestLedger' }),
  });
  if (!res.ok) {
    throw new Error(`Soroban RPC HTTP ${res.status}`);
  }
  const json = await res.json();
  if (json.error) {
    throw new Error(json.error.message || 'Soroban RPC error');
  }
  return json.result;
}
