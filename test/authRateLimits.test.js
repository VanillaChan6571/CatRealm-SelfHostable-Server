const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { apiLimiter, authRouteLimiter } = require('../src/middleware/rateLimits');

test('opening account claim settings does not spend sign-in or claim attempts', async t => {
  const previousSecret = process.env.JWT_SECRET;
  process.env.JWT_SECRET = 'synthetic-realm-rate-limit-secret';
  t.after(() => {
    if (previousSecret === undefined) delete process.env.JWT_SECRET;
    else process.env.JWT_SECRET = previousSecret;
  });
  const aliceToken = jwt.sign({ id: 'alice' }, process.env.JWT_SECRET);
  const bobToken = jwt.sign({ id: 'bob' }, process.env.JWT_SECRET);
  const app = express();
  app.use('/api', apiLimiter);
  app.use('/api/auth', authRouteLimiter, (_req, res) => res.json({ ok: true }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));

  const base = `http://127.0.0.1:${server.address().port}`;
  const request = (path, method = 'GET', token = null) => fetch(`${base}/api/auth${path}`, {
    method,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  const expectStatus = async (path, method, expected, attempt, token = null) => {
    const response = await request(path, method, token);
    assert.equal(response.status, expected, `${method} ${path} request ${attempt}`);
    await response.arrayBuffer();
    return response;
  };

  // Opening settings and refreshing identity are reads, even when repeated.
  for (const path of ['/account-claim', '/me', '/needs-admin']) {
    for (let attempt = 1; attempt <= 31; attempt++) {
      await expectStatus(path, 'GET', 200, attempt, aliceToken);
    }
  }

  // Credential guesses keep their original 30-per-15-minute budget.
  for (let attempt = 1; attempt <= 30; attempt++) {
    await expectStatus('/login', 'POST', 200, attempt);
  }
  await expectStatus('/login', 'POST', 429, 31);
  await expectStatus('/register', 'POST', 429, 1);
  await expectStatus('/register/totp/start', 'POST', 429, 1);
  await expectStatus('/register/totp/confirm', 'POST', 429, 1);

  // Account-claim mutations have an independent strict budget. Both owner
  // setup tokens and local account claims spend it, but status reads do not.
  await expectStatus('/claim-admin', 'POST', 200, 1, aliceToken);
  for (let attempt = 2; attempt <= 30; attempt++) {
    await expectStatus('/account-claim/password', 'POST', 200, attempt, aliceToken);
  }
  await expectStatus('/account-claim/password', 'POST', 429, 31, aliceToken);
  await expectStatus('/account-claim/password', 'POST', 200, 1, bobToken);

  // Central sign-in remains available after those buckets fill and is still
  // bounded separately. Status reads do not consume any of them.
  for (let attempt = 1; attempt <= 120; attempt++) {
    await expectStatus('/central', 'POST', 200, attempt);
  }
  await expectStatus('/central', 'POST', 429, 121);
  await expectStatus('/leave', 'POST', 429, 1, aliceToken);
  await expectStatus('/account-claim', 'GET', 200, 32, aliceToken);
});
