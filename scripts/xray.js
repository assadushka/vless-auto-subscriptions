/**
 * Реальная проверка VLESS-конфигов через xray-core (URL-тест: GET /generate_204).
 * Поддерживает tcp, ws, grpc, xhttp, httpupgrade, tls и reality.
 */

const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { isPrivateOrLocalHost, hasControlChars, isValidRealitySni } = require('./security');

const TEST_TARGETS = [
  { host: 'www.gstatic.com', port: 443, path: '/generate_204' },
  { host: 'cp.cloudflare.com', port: 443, path: '/generate_204' },
  { host: 'vk.com', port: 443, path: '/robots.txt' },
];

function findXrayBinary() {
  const fromEnv = process.env.XRAY_BIN;
  if (fromEnv && fs.existsSync(fromEnv)) return fromEnv;

  const cmd = process.platform === 'win32' ? 'where' : 'which';
  try {
    const out = execFileSync(cmd, ['xray'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const first = out.split(/\r?\n/).find((l) => l.trim());
    if (first && fs.existsSync(first.trim())) return first.trim();
  } catch {}
  return null;
}

function vlessToOutbound(link, tag = 'proxy') {
  let url;
  try {
    url = new URL(link);
  } catch {
    return null;
  }
  const id = decodeURIComponent(url.username || '');
  const address = url.hostname.replace(/^\[|\]$/g, '');
  const port = parseInt(url.port, 10) || 443;
  if (!id || !address || isPrivateOrLocalHost(address)) return null;

  const q = url.searchParams;
  const network = (q.get('type') || 'tcp').toLowerCase();
  const security = (q.get('security') || 'none').toLowerCase();
  const sni = q.get('sni') || '';
  const wsHost = q.get('host') || '';
  const rawPathParam = q.get('path') || '';
  if (hasControlChars(sni) || hasControlChars(wsHost) || hasControlChars(rawPathParam)) return null;
  const fp = q.get('fp') || '';
  const alpn = q.get('alpn') || '';
  const flow = q.get('flow') || '';
  const encryption = q.get('encryption') || 'none';

  const streamSettings = { network, security };

  if (network === 'ws') {
    const rawPath = q.get('path') || '/';
    streamSettings.wsSettings = {
      path: rawPath.startsWith('/') ? rawPath : `/${rawPath}`,
      ...(wsHost ? { host: wsHost } : {}),
    };
  } else if (network === 'grpc') {
    streamSettings.grpcSettings = {
      serviceName: q.get('serviceName') || '',
      multiMode: q.get('mode') === 'multi',
    };
  } else if (network === 'xhttp' || network === 'splithttp') {
    streamSettings.network = 'xhttp';
    const rawPath = q.get('path') || '/';
    streamSettings.xhttpSettings = {
      path: rawPath.startsWith('/') ? rawPath : `/${rawPath}`,
      ...(wsHost ? { host: wsHost } : {}),
      mode: q.get('mode') || 'auto',
    };
  } else if (network === 'httpupgrade') {
    const rawPath = q.get('path') || '/';
    streamSettings.httpupgradeSettings = {
      path: rawPath.startsWith('/') ? rawPath : `/${rawPath}`,
      ...(wsHost ? { host: wsHost } : {}),
    };
  }

  if (security === 'tls' || security === 'xtls') {
    streamSettings.security = 'tls';
    streamSettings.tlsSettings = {
      ...(sni && !net.isIP(sni) ? { serverName: sni } : {}),
      ...(alpn ? { alpn: alpn.split(',').map((s) => s.trim()).filter(Boolean) } : {}),
      ...(fp ? { fingerprint: fp } : {}),
    };
  } else if (security === 'reality') {
    const pbk = q.get('pbk') || '';
    const realSni = sni || address;
    if (!pbk || !isValidRealitySni(realSni)) return null;
    streamSettings.realitySettings = {
      serverName: realSni,
      fingerprint: fp || 'chrome',
      publicKey: pbk,
      shortId: q.get('sid') || '',
      spiderX: q.get('spx') || '',
    };
  }

  return {
    tag,
    protocol: 'vless',
    settings: {
      address,
      port,
      id,
      encryption,
      ...(flow ? { flow } : {}),
    },
    streamSettings,
  };
}

function getFreePorts(count) {
  return Promise.all(
    Array.from({ length: count }, () =>
      new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, '127.0.0.1', () => {
          const { port } = srv.address();
          srv.close(() => resolve(port));
        });
        srv.on('error', reject);
      })
    )
  );
}

function probeViaHttpProxy(proxyPort, timeoutMs = 5000, target = TEST_TARGETS[0]) {
  const start = Date.now();
  return new Promise((resolve) => {
    let finished = false;
    let rawSock = null;
    let tlsSock = null;
    const done = (val) => {
      if (finished) return;
      finished = true;
      if (tlsSock) tlsSock.destroy();
      if (rawSock) rawSock.destroy();
      resolve(val);
    };

    const timer = setTimeout(() => done(null), timeoutMs);
    const finish = (val) => {
      clearTimeout(timer);
      done(val);
    };

    rawSock = net.connect(proxyPort, '127.0.0.1', () => {
      rawSock.write(`CONNECT ${target.host}:${target.port} HTTP/1.1\r\nHost: ${target.host}:${target.port}\r\n\r\n`);
    });

    let connectBuf = '';
    const onConnectData = (chunk) => {
      connectBuf += chunk.toString('utf8');
      const headerEnd = connectBuf.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      rawSock.removeListener('data', onConnectData);
      const statusLine = connectBuf.split('\r\n')[0];
      if (!/^HTTP\/\d\.\d\s+200\b/i.test(statusLine)) {
        return finish(null);
      }

      tlsSock = tls.connect({ socket: rawSock, servername: target.host, rejectUnauthorized: true }, () => {
        tlsSock.write(`GET ${target.path} HTTP/1.1\r\nHost: ${target.host}\r\nConnection: close\r\n\r\n`);
      });

      let httpBuf = '';
      tlsSock.on('data', (d) => {
        httpBuf += d.toString('utf8');
        const lineEnd = httpBuf.indexOf('\n');
        if (lineEnd === -1 && httpBuf.length < 128) return;
        const firstLine = (lineEnd === -1 ? httpBuf : httpBuf.slice(0, lineEnd)).trim();
        if (/^HTTP\/\d\.\d\s+(204|200)\b/i.test(firstLine)) {
          finish(Date.now() - start);
        } else {
          finish(null);
        }
      });
      tlsSock.on('error', () => finish(null));
      tlsSock.on('end', () => finish(null));
    };

    rawSock.on('data', onConnectData);
    rawSock.on('error', () => finish(null));
    rawSock.on('end', () => finish(null));
  });
}

async function waitForPort(port, timeoutMs = 3000, isExited = () => false) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (isExited()) return false;
    const ok = await new Promise((resolve) => {
      const s = net.connect(port, '127.0.0.1', () => {
        s.destroy();
        resolve(true);
      });
      s.on('error', () => resolve(false));
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
}

async function runXrayBatch(xrayBin, batch, timeoutMs = 5000, target = TEST_TARGETS[0]) {
  const valid = batch
    .map((item, idx) => ({ item, outbound: vlessToOutbound(item.link, `proxy-${idx}`) }))
    .filter((x) => x.outbound !== null);
  if (valid.length === 0) return [];

  const ports = await getFreePorts(valid.length);
  const config = {
    log: { loglevel: 'none' },
    inbounds: valid.map((_, i) => ({
      tag: `in-${i}`,
      listen: '127.0.0.1',
      port: ports[i],
      protocol: 'http',
    })),
    outbounds: valid.map((x) => x.outbound),
    routing: {
      rules: valid.map((x, i) => ({
        type: 'field',
        inboundTag: [`in-${i}`],
        outboundTag: x.outbound.tag,
      })),
    },
  };

  const tmpFile = path.join(os.tmpdir(), `xray-test-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(tmpFile, JSON.stringify(config), 'utf8');

  const proc = spawn(xrayBin, ['run', '-c', tmpFile], { stdio: ['ignore', 'pipe', 'pipe'] });
  let exited = false;
  let output = '';
  proc.stdout.on('data', (d) => { output += d.toString(); });
  proc.stderr.on('data', (d) => { output += d.toString(); });
  proc.on('exit', () => {
    exited = true;
  });

  try {
    const ready = await waitForPort(ports[0], 3000, () => exited);
    if (!ready || exited) {
      const errLine = output.split(/\r?\n/).find((l) => /failed|error/i.test(l)) || 'xray failed to start';
      throw new Error(errLine);
    }

    const latencies = await Promise.all(ports.map((p) => probeViaHttpProxy(p, timeoutMs, target)));
    const alive = [];
    for (let i = 0; i < valid.length; i++) {
      if (latencies[i] !== null) {
        alive.push({ ...valid[i].item, latency: latencies[i] });
      }
    }
    return alive;
  } finally {
    if (!exited) proc.kill('SIGKILL');
    try {
      fs.unlinkSync(tmpFile);
    } catch {}
  }
}

async function runWithTarget(xrayBin, candidates, batchSize, timeoutMs, target) {
  const results = [];
  for (let i = 0; i < candidates.length; i += batchSize) {
    const batch = candidates.slice(i, i + batchSize);
    try {
      results.push(...(await runXrayBatch(xrayBin, batch, timeoutMs, target)));
    } catch {
      for (const item of batch) {
        try {
          results.push(...(await runXrayBatch(xrayBin, [item], timeoutMs, target)));
        } catch {}
      }
    }
  }
  return results;
}

async function testWithXray(xrayBin, candidates, { batchSize = 15, timeoutMs = 5000 } = {}) {
  for (let t = 0; t < TEST_TARGETS.length; t++) {
    const target = TEST_TARGETS[t];
    const results = await runWithTarget(xrayBin, candidates, batchSize, timeoutMs, target);
    if (results.length > 0) {
      return { results, targetHost: target.host, usedFallbackTarget: t > 0 };
    }
    if (t + 1 < TEST_TARGETS.length && candidates.length > 0) {
      console.warn(`  ⚠️  AutoDoctor: 0 passed via ${target.host}, retrying via ${TEST_TARGETS[t + 1].host}...`);
    }
  }
  return { results: [], targetHost: TEST_TARGETS[TEST_TARGETS.length - 1].host, usedFallbackTarget: true };
}

module.exports = {
  TEST_TARGETS,
  findXrayBinary,
  vlessToOutbound,
  probeViaHttpProxy,
  testWithXray,
};
