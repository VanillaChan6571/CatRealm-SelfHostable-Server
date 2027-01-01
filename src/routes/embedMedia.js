const router = require('express').Router();
const axios = require('axios');
const { pipeline } = require('node:stream/promises');
const { verifyEmbedProxyToken, isAllowedEmbedProxyHost } = require('../embedProxyToken');

const MAX_REDIRECTS = 3;

async function fetchProxyStream(url, rangeHeader, signal, depth = 0) {
  let response;
  try {
    response = await axios.get(url, {
      timeout: 12000,
      signal,
      responseType: 'stream',
      maxRedirects: 0,
      validateStatus: (status) => status >= 200 && status < 400,
      headers: {
        'User-Agent': 'CatRealm-EmbedProxy/1.0',
        Accept: 'video/*,image/*,audio/*,*/*;q=0.8',
        ...(rangeHeader ? { Range: rangeHeader } : {}),
      },
    });
  } catch (error) {
    error.response?.data?.destroy();
    throw error;
  }

  if (response.status >= 300 && response.status < 400) {
    let nextUrl;
    try {
      if (depth >= MAX_REDIRECTS) {
        throw new Error('Too many redirects');
      }
      const location = response.headers.location;
      if (!location) {
        throw new Error('Redirect without location');
      }
      nextUrl = new URL(location, url);
      if (!isAllowedEmbedProxyHost(nextUrl.hostname)) {
        throw new Error('Redirect target not allowed');
      }
    } finally {
      response.data?.destroy();
    }
    return fetchProxyStream(nextUrl.toString(), rangeHeader, signal, depth + 1);
  }

  return response;
}

function applyResponseHeaders(res, headers) {
  const passThrough = [
    'content-type',
    'content-length',
    'accept-ranges',
    'content-range',
    'etag',
    'last-modified',
    'expires',
    'cache-control',
  ];

  for (const name of passThrough) {
    const value = headers?.[name];
    if (value !== undefined && value !== null && value !== '') {
      res.setHeader(name, value);
    }
  }

  if (!headers?.['cache-control']) {
    res.setHeader('cache-control', 'public, max-age=3600');
  }
  res.setHeader('x-content-type-options', 'nosniff');
}

async function handleProxyRequest(req, res, headOnly = false) {
  const token = String(req.query.token || '').trim();
  if (!token) {
    return res.status(400).json({ error: 'token query is required' });
  }

  const verified = verifyEmbedProxyToken(token);
  if (!verified) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }

  const controller = new AbortController();
  let upstream;
  const onClose = () => {
    if (res.writableFinished) return;
    controller.abort();
    upstream?.data?.destroy();
  };
  res.once('close', onClose);

  try {
    upstream = await fetchProxyStream(verified.url, req.headers.range ? String(req.headers.range) : null, controller.signal);
    if (controller.signal.aborted || res.destroyed) return;
    res.status(upstream.status || 200);
    applyResponseHeaders(res, upstream.headers);

    if (headOnly) {
      upstream.data.destroy();
      return res.end();
    }

    await pipeline(upstream.data, res);
  } catch {
    if (controller.signal.aborted || res.destroyed) return;
    if (res.headersSent) {
      res.destroy();
      return;
    }
    return res.status(502).json({ error: 'Unable to fetch media' });
  } finally {
    res.off('close', onClose);
    upstream?.data?.destroy();
  }
}

router.get('/', async (req, res) => handleProxyRequest(req, res, false));
router.head('/', async (req, res) => handleProxyRequest(req, res, true));

module.exports = router;
