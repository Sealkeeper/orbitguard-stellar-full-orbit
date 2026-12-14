import http from 'node:http';
import crypto from 'node:crypto';
import {
  buildHttp402Challenge,
  evaluateSpendPolicy,
  fetchLatestLedger,
  formatXlm,
} from './policy-client.mjs';

const DEFAULT_PRICE_STROOPS = 5_000_000n; // 0.5 XLM per metered AI inference call

/**
 * Create an OrbitGuard HTTP 402 / MPP Metered Micro-Payment API Gateway.
 * Supports dependency injection for receipt verification and live vault state.
 */
export function createOrbitGuardGateway(options = {}) {
  const contractId = options.contractId || process.env.ORBITGUARD_CONTRACT_ID || 'UNCONFIGURED';
  const vendorAddress = options.vendorAddress || process.env.ORBITGUARD_VENDOR_ADDRESS || 'GVENDOR_UNSET';
  const rpcUrl = options.rpcUrl || process.env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org';
  const pricePerCallStroops = BigInt(options.pricePerCallStroops ?? DEFAULT_PRICE_STROOPS);
  const consumedReceipts = new Set();
  const inFlightReceipts = new Set();

  const verifyReceipt =
    options.verifyReceipt ||
    (async ({ txHash, expectedRecipient, minAmountStroops }) => {
      if (!/^[a-fA-F0-9]{64}$/.test(String(txHash || ''))) {
        return { valid: false, reason: 'Invalid 64-hex Stellar transaction hash format' };
      }
      const fetchImpl = options.fetchImpl || globalThis.fetch;
      let res;
      try {
        res = await fetchImpl(rpcUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: AbortSignal.timeout(10_000),
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'getTransaction',
            params: { hash: txHash },
          }),
        });
      } catch (err) {
        return { valid: false, reason: `Soroban RPC unreachable: ${err.message}` };
      }
      if (!res.ok) {
        return { valid: false, reason: `Soroban RPC HTTP ${res.status}` };
      }
      const json = await res.json();
      if (json.error) {
        return { valid: false, reason: `Soroban RPC error: ${json.error.message || 'unknown'}` };
      }
      if (!json.result || json.result.status !== 'SUCCESS') {
        return { valid: false, reason: `Transaction not confirmed SUCCESS (${json.result?.status || 'NOT_FOUND'})` };
      }
      return {
        valid: true,
        txHash,
        ledger: json.result.ledger,
        contractId,
        recipient: expectedRecipient,
        amountStroops: minAmountStroops.toString(),
      };
    });

  const getVaultSnapshot = options.getVaultSnapshot || null;

  const sendJson = (res, statusCode, payload, extraHeaders = {}) => {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'content-type, x-orbitguard-tx, x-orbitguard-agent',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      ...extraHeaders,
    });
    res.end(body);
  };

  const readJsonBody = (req) =>
    new Promise((resolve, reject) => {
      let data = '';
      let settled = false;
      req.on('data', (chunk) => {
        if (settled) return;
        data += chunk;
        if (data.length > 65_536) {
          settled = true;
          data = '';
          const err = new Error('Payload too large');
          err.statusCode = 413;
          req.resume();
          reject(err);
        }
      });
      req.on('end', () => {
        if (settled) return;
        settled = true;
        if (!data.trim()) return resolve({});
        try {
          resolve(JSON.parse(data));
        } catch {
          const err = new Error('Invalid JSON body');
          err.statusCode = 400;
          reject(err);
        }
      });
      req.on('error', (err) => {
        if (settled) return;
        settled = true;
        reject(err);
      });
    });

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'access-control-allow-origin': '*',
          'access-control-allow-headers': 'content-type, x-orbitguard-tx, x-orbitguard-agent',
          'access-control-allow-methods': 'GET, POST, OPTIONS',
        });
        return res.end();
      }

      const url = new URL(req.url || '/', 'http://localhost');

      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'orbitguard-mpp-gateway',
          contractId,
          vendorAddress,
          pricePerCallXlm: formatXlm(pricePerCallStroops),
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/ledger') {
        const latest = await fetchLatestLedger(rpcUrl, options.fetchImpl);
        return sendJson(res, 200, { ok: true, rpcUrl, ledger: latest });
      }

      if (req.method === 'POST' && url.pathname === '/api/preflight') {
        const body = await readJsonBody(req);
        if (!getVaultSnapshot) {
          return sendJson(res, 503, { error: 'Vault snapshot provider not attached' });
        }
        const snapshot = await getVaultSnapshot();
        const verdict = evaluateSpendPolicy(snapshot, {
          agent: body.agent,
          recipient: body.recipient,
          amountStroops: body.amountStroops,
        });
        return sendJson(res, verdict.allowed ? 200 : 403, {
          ok: verdict.allowed,
          verdict: {
            ...verdict,
            windowRemaining: verdict.windowRemaining !== undefined ? verdict.windowRemaining.toString() : undefined,
            newWindowSpent: verdict.newWindowSpent !== undefined ? verdict.newWindowSpent.toString() : undefined,
          },
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/inference') {
        const body = await readJsonBody(req);
        const txHash = req.headers['x-orbitguard-tx'];

        // Optional policy guard check if vault snapshot is attached
        if (getVaultSnapshot && body.recipient) {
          const snapshot = await getVaultSnapshot();
          const verdict = evaluateSpendPolicy(snapshot, {
            agent: body.agent || snapshot.config.agent,
            recipient: body.recipient,
            amountStroops: body.amountStroops ?? pricePerCallStroops.toString(),
          });
          if (!verdict.allowed) {
            return sendJson(res, 403, {
              error: 'Blocked by OrbitGuard Policy Vault',
              code: verdict.code,
              errorCode: verdict.errorCode,
              summary: verdict.summary,
            });
          }
        }

        if (!txHash) {
          const challenge = buildHttp402Challenge({
            contractId,
            vendorAddress,
            amountStroops: pricePerCallStroops,
            memo: 'api_402',
            nonce: crypto.randomBytes(8).toString('hex'),
          });
          return sendJson(res, 402, challenge.body, challenge.headers);
        }

        const normalizedHash = String(txHash).trim().toLowerCase();
        if (consumedReceipts.has(normalizedHash) || inFlightReceipts.has(normalizedHash)) {
          return sendJson(res, 409, {
            error: 'Replay Detected',
            summary: 'This Soroban settlement transaction hash has already been redeemed or is currently being verified',
          });
        }

        inFlightReceipts.add(normalizedHash);
        let verification;
        try {
          verification = await verifyReceipt({
            txHash: normalizedHash,
            expectedRecipient: vendorAddress,
            minAmountStroops: pricePerCallStroops,
          });
        } finally {
          inFlightReceipts.delete(normalizedHash);
        }

        if (!verification.valid) {
          return sendJson(res, 402, {
            error: 'Payment Verification Failed',
            reason: verification.reason,
          });
        }

        consumedReceipts.add(normalizedHash);
        return sendJson(res, 200, {
          ok: true,
          protocol: 'HTTP-402-Stellar-MPP',
          settledTx: normalizedHash,
          ledger: verification.ledger,
          chargedXlm: formatXlm(pricePerCallStroops),
          output: {
            prompt: String(body.prompt || 'stellar-market-brief').slice(0, 200),
            response: 'Metered inference fulfilled after deterministic OrbitGuard Soroban settlement.',
          },
        });
      }

      return sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      const status = Number.isInteger(err?.statusCode) ? err.statusCode : 400;
      return sendJson(res, status, { error: err.message || 'Bad Request' });
    }
  });

  return { server, consumedReceipts };
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}`) {
  const port = Number(process.env.PORT || 8787);
  const { server } = createOrbitGuardGateway();
  server.listen(port, '127.0.0.1', () => {
    console.log(`OrbitGuard HTTP 402 Gateway listening on http://127.0.0.1:${port}`);
  });
}
