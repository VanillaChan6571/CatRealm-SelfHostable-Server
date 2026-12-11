// Periodic memory log, so a realm that runs out of memory leaves a trail.
// Each line splits Node's own memory from the container's: if the container
// grows while Node stays flat, the memory is elsewhere (tmpfs, other processes).
const fs = require('fs');
const path = require('path');

const MB = 1024 * 1024;
const LOG_PATH = path.join(__dirname, '..', '..', 'data', 'logs', 'memory.log');
const MAX_LOG_BYTES = 1024 * 1024; // then rotate to memory.log.1, keeping one old file
const INTERVAL_MS = 5 * 60 * 1000;

const toMb = (bytes) => Math.round(bytes / MB);

function readText(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

/** cgroup v2 totals for the whole container, or null outside one. */
function readCgroupMemory(read = readText) {
  const current = Number(read('/sys/fs/cgroup/memory.current'));
  const stat = read('/sys/fs/cgroup/memory.stat');
  if (!Number.isFinite(current) || current <= 0 || !stat) return null;
  const fields = Object.fromEntries(stat.split('\n').map((line) => line.split(' ')).filter(([, v]) => v !== undefined).map(([k, v]) => [k, Number(v)]));
  const max = (read('/sys/fs/cgroup/memory.max') || '').trim();
  return {
    current,
    limit: /^\d+$/.test(max) ? Number(max) : null,
    anon: fields.anon || 0, // process memory, every process in the container
    file: fields.file || 0, // page cache, mostly reclaimable
    shmem: fields.shmem || 0, // tmpfs such as /tmp: counted, never reclaimed
  };
}

// "node:pterodactyl-bootstrap.js", "python3:yt-dlp", "ffmpeg": the thread name alone says "MainThread".
function processName(cmdline) {
  const [cmd, arg] = (cmdline || '').split('\0').filter(Boolean).map((part) => path.basename(part));
  if (!cmd) return null;
  return /^(node|python3?|sh|bash)$/.test(cmd) && arg && !arg.startsWith('-') ? `${cmd}:${arg}` : cmd;
}

/** Resident memory of every other process in the container (yt-dlp, ffmpeg, npm, bots). */
function readOtherProcesses(read = readText, listPids = () => fs.readdirSync('/proc')) {
  let pids;
  try {
    pids = listPids().filter((name) => /^\d+$/.test(name) && Number(name) !== process.pid && Number(name) !== process.ppid);
  } catch {
    return null;
  }
  const procs = [];
  for (const pid of pids) {
    const status = read(`/proc/${pid}/status`);
    const rss = status && status.match(/^VmRSS:\s+(\d+) kB/m);
    if (!rss) continue; // kernel threads and processes that already exited
    const name = processName(read(`/proc/${pid}/cmdline`)) || (status.match(/^Name:\s+(.+)$/m) || [])[1] || '?';
    procs.push({ name, rss: Number(rss[1]) * 1024 });
  }
  procs.sort((a, b) => b.rss - a.rss);
  return procs;
}

function formatMemoryLine({ usage = process.memoryUsage(), cgroup = readCgroupMemory(), others = readOtherProcesses(), now = new Date() } = {}) {
  const parts = [
    now.toISOString(),
    `node rss=${toMb(usage.rss)}MB heap=${toMb(usage.heapUsed)}/${toMb(usage.heapTotal)}MB external=${toMb(usage.external)}MB buffers=${toMb(usage.arrayBuffers)}MB`,
  ];
  if (cgroup) {
    parts.push(`container=${toMb(cgroup.current)}${cgroup.limit ? `/${toMb(cgroup.limit)}` : ''}MB anon=${toMb(cgroup.anon)}MB file=${toMb(cgroup.file)}MB shmem=${toMb(cgroup.shmem)}MB`);
  }
  if (others && others.length) {
    const top = others.slice(0, 3).map((p) => `${p.name}:${toMb(p.rss)}MB`).join(',');
    parts.push(`others=${toMb(others.reduce((sum, p) => sum + p.rss, 0))}MB(${others.length}: ${top})`);
  }
  return parts.join(' | ');
}

function appendCapped(line, logPath = LOG_PATH) {
  try {
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    if ((fs.statSync(logPath, { throwIfNoEntry: false })?.size || 0) >= MAX_LOG_BYTES) {
      fs.renameSync(logPath, `${logPath}.1`);
    }
    fs.appendFileSync(logPath, `${line}\n`);
  } catch {
    // Logging must never take the realm down (read-only or full disk).
  }
}

/** Writes a line now and every 5 minutes; returns the first line for the console. */
function startMemoryReport() {
  const report = () => {
    const line = formatMemoryLine();
    appendCapped(line);
    return line;
  };
  const first = report();
  setInterval(report, INTERVAL_MS).unref();
  return first;
}

module.exports = { LOG_PATH, readCgroupMemory, readOtherProcesses, formatMemoryLine, appendCapped, startMemoryReport };
