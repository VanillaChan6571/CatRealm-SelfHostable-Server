const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readCgroupMemory, readOtherProcesses, formatMemoryLine, appendCapped } = require('../src/lib/memoryReport');

const MB = 1024 * 1024;
const files = (map) => (file) => (file in map ? map[file] : null);

test('reads the container total and its anon/file/shmem split from cgroup v2', () => {
  const cgroup = readCgroupMemory(files({
    '/sys/fs/cgroup/memory.current': `${400 * MB}\n`,
    '/sys/fs/cgroup/memory.max': `${640 * MB}\n`,
    '/sys/fs/cgroup/memory.stat': `anon ${250 * MB}\nfile ${100 * MB}\nkernel 1234\nshmem ${60 * MB}\n`,
  }));
  assert.deepEqual(cgroup, { current: 400 * MB, limit: 640 * MB, anon: 250 * MB, file: 100 * MB, shmem: 60 * MB });
});

test('no cgroup section outside a container', () => {
  assert.equal(readCgroupMemory(files({})), null);
});

test('lists other processes by resident memory, skipping this one and exited ones', () => {
  const status = (name, kb) => `Name:\t${name}\nVmRSS:\t   ${kb} kB\n`;
  const procs = readOtherProcesses(files({
    [`/proc/${process.pid}/status`]: status('node', 999999),
    '/proc/41/status': status('ffmpeg', 200 * 1024),
    '/proc/42/status': status('MainThread', 50 * 1024),
    '/proc/42/cmdline': '/usr/bin/python3\0/usr/local/bin/yt-dlp\0--no-playlist\0',
    '/proc/43/status': 'Name:\tkthreadd\n',
  }), () => [String(process.pid), '41', '42', '43', '44', 'self']);
  assert.deepEqual(procs, [{ name: 'ffmpeg', rss: 200 * MB }, { name: 'python3:yt-dlp', rss: 50 * MB }]);
});

test('one line shows node, the container and other processes', () => {
  const line = formatMemoryLine({
    now: new Date('2026-12-11T00:00:00Z'),
    usage: { rss: 120 * MB, heapUsed: 22 * MB, heapTotal: 50 * MB, external: 5 * MB, arrayBuffers: 1 * MB },
    cgroup: { current: 400 * MB, limit: 640 * MB, anon: 250 * MB, file: 90 * MB, shmem: 60 * MB },
    others: [{ name: 'ffmpeg', rss: 200 * MB }],
  });
  assert.equal(line, '2026-12-11T00:00:00.000Z | node rss=120MB heap=22/50MB external=5MB buffers=1MB | container=400/640MB anon=250MB file=90MB shmem=60MB | others=200MB(1: ffmpeg:200MB)');
});

test('the log rotates at 1MB and keeps one old file', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catrealm-memlog-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const log = path.join(dir, 'logs', 'memory.log');
  appendCapped('first', log);
  fs.appendFileSync(log, 'x'.repeat(MB));
  appendCapped('second', log);
  assert.equal(fs.readFileSync(log, 'utf8'), 'second\n');
  assert.ok(fs.readFileSync(`${log}.1`, 'utf8').startsWith('first\n'));
});
