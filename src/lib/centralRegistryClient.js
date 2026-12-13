'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { canonicalJson, getPublicRealmIdentity, signRelayPayload } = require('./realmIdentity');

const DEFAULT_AUTH_SERVER_URL = 'https://auth.catrealm.app';
const MAX_RESPONSE_BYTES = 64 * 1024;

function signedRegistryHeaders({ action, code, method, path, body = null }) {
  const identity = getPublicRealmIdentity();
  const envelope = {
    type: 'catrealm-central-registry-v1',
    action,
    code,
    method: method.toUpperCase(),
    path,
    bodyHash: crypto.createHash('sha256').update(canonicalJson(body ?? {})).digest('hex'),
    issuedAt: Math.floor(Date.now() / 1000),
    nonce: crypto.randomBytes(16).toString('base64url'),
    realmInstanceId: identity.realmInstanceId,
  };
  const { signature, realmPublicKeyPem } = signRelayPayload(envelope);
  return {
    'X-CatRealm-Registry-Payload': Buffer.from(JSON.stringify(envelope)).toString('base64url'),
    'X-CatRealm-Registry-Public-Key': Buffer.from(realmPublicKeyPem).toString('base64url'),
    'X-CatRealm-Registry-Signature': signature,
  };
}

function requestCentralRegistry({ authServerUrl = DEFAULT_AUTH_SERVER_URL, path, method, action, code, body = null, timeoutMs = 10000 }) {
  return new Promise((resolve) => {
    try {
      const apiUrl = new URL(path, authServerUrl);
      if (!['http:', 'https:'].includes(apiUrl.protocol)) throw new Error('Invalid Central URL');
      const businessBody = body == null ? null : JSON.stringify(body);
      const headers = {
        ...signedRegistryHeaders({ action, code, method, path: apiUrl.pathname, body }),
        ...(businessBody ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(businessBody) } : {}),
      };
      const client = apiUrl.protocol === 'https:' ? https : http;
      const request = client.request({
        hostname: apiUrl.hostname,
        port: apiUrl.port,
        path: `${apiUrl.pathname}${apiUrl.search}`,
        method,
        headers,
      }, (response) => {
        const chunks = [];
        let bytes = 0;
        response.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > MAX_RESPONSE_BYTES) {
            request.destroy(new Error('Central registry response too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => {
          let data = null;
          try { data = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null; } catch {}
          const status = Number(response.statusCode || 500);
          const ok = status >= 200 && status < 300;
          resolve({ ok, status, data, error: data?.error || (!ok ? `Central registry returned ${status}` : null) });
        });
      });
      request.setTimeout(timeoutMs, () => request.destroy(new Error('Central registry request timed out')));
      request.on('error', (error) => resolve({ ok: false, status: 502, data: null, error: error.message }));
      if (businessBody) request.write(businessBody);
      request.end();
    } catch (error) {
      resolve({ ok: false, status: 500, data: null, error: error.message || 'Invalid Central registry request' });
    }
  });
}

module.exports = { signedRegistryHeaders, requestCentralRegistry };
