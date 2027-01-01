const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { PassThrough, Readable } = require('node:stream');
const axios = require('axios');
const express = require('express');
const router = require('../src/routes/embedMedia');
const { createEmbedProxyToken } = require('../src/embedProxyToken');

async function startProxy(t, get) {
  const originalGet = axios.get;
  axios.get = get;
  t.after(() => { axios.get = originalGet; });

  const app = express();
  app.use('/proxy', router);
  const server = http.createServer(app);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return server.address().port;
}

function proxyPath(url = 'https://video.twimg.com/media/test.mp4') {
  return `/proxy?token=${encodeURIComponent(createEmbedProxyToken(url))}`;
}

test('closing a media client destroys its upstream stream and aborts the download', async (t) => {
  const upstream = new PassThrough();
  let signal;
  const port = await startProxy(t, async (_url, options) => {
    signal = options.signal;
    return { status: 200, headers: { 'content-type': 'video/mp4' }, data: upstream };
  });

  const closed = once(upstream, 'close');
  const client = http.get({ host: '127.0.0.1', port, path: proxyPath() }, (response) => {
    response.once('data', () => response.destroy());
  });
  client.on('error', () => {});
  upstream.write(Buffer.alloc(1024));

  await closed;
  assert.equal(upstream.destroyed, true);
  assert.equal(signal.aborted, true);
});

test('closing a client before upstream headers aborts the pending request', { timeout: 3000 }, async (t) => {
  let started;
  const requested = new Promise((resolve) => { started = resolve; });
  let aborted;
  const cancelled = new Promise((resolve) => { aborted = resolve; });
  const port = await startProxy(t, async (_url, options) => {
    started();
    return new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => {
        aborted();
        reject(new Error('cancelled'));
      }, { once: true });
    });
  });

  const client = http.get({ host: '127.0.0.1', port, path: proxyPath() });
  client.on('error', () => {});
  await requested;
  client.destroy();
  await cancelled;
});

test('redirect response streams are closed before following or rejecting a redirect', async (t) => {
  const redirects = [];
  const urls = [];
  const port = await startProxy(t, async (url) => {
    urls.push(url);
    const stream = new PassThrough();
    redirects.push(stream);
    return urls.length === 1
      ? { status: 302, headers: { location: 'https://pbs.twimg.com/media/final.jpg' }, data: stream }
      : { status: 200, headers: { 'content-type': 'image/jpeg' }, data: Readable.from(['image']) };
  });

  const response = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: proxyPath() }, resolve).on('error', reject);
  });
  let body = '';
  for await (const chunk of response) body += chunk;
  assert.equal(response.statusCode, 200);
  assert.equal(body, 'image');
  assert.deepEqual(urls, ['https://video.twimg.com/media/test.mp4', 'https://pbs.twimg.com/media/final.jpg']);
  assert.equal(redirects[0].destroyed, true);
});

test('a rejected redirect also closes its upstream response', async (t) => {
  const redirect = new PassThrough();
  const port = await startProxy(t, async () => ({
    status: 302,
    headers: { location: 'https://example.com/disallowed' },
    data: redirect,
  }));

  const response = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: proxyPath() }, resolve).on('error', reject);
  });
  for await (const _chunk of response) {} // Drain the 502 response.
  assert.equal(response.statusCode, 502);
  assert.equal(redirect.destroyed, true);
});

test('a rejected upstream HTTP response closes its response stream', async (t) => {
  const rejected = new PassThrough();
  const port = await startProxy(t, async () => {
    const error = new Error('upstream returned 404');
    error.response = { status: 404, data: rejected };
    throw error;
  });

  const response = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: proxyPath() }, resolve).on('error', reject);
  });
  for await (const _chunk of response) {} // Drain the 502 response.
  assert.equal(response.statusCode, 502);
  assert.equal(rejected.destroyed, true);
});
