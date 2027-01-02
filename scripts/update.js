#!/usr/bin/env node

/**
 * Скрипт для обновления VLESS подписок.
 * Тестирует конфиги, выбирает несколько самых быстрых, создаёт .txt файлы.
 *
 * Принципы:
 *  - рабочий файл подписки никогда не затирается заглушкой;
 *  - файл переписывается только если изменился его реальный контент
 *    (без даты и без пинга в имени), поэтому коммиты идут только при смене конфигов;
 *  - выбор стабилен: пинг округляется до корзин, при равенстве сортируем по ссылке.
 */

const dns = require('dns').promises;
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const { findXrayBinary, testWithXray } = require('./xray');
const { buildDoctorReport, writeDoctorOutputs } = require('./doctor');
const { isPrivateOrLocalHost, hasControlChars, isValidRealitySni } = require('./security');

const ROOT = path.join(__dirname, '..');

const LOCAL_SOURCES_FILE = path.join(ROOT, 'sources.local.json');

function loadSources(env = process.env) {
  const raw = env.SOURCES_CONFIG;
  if (raw && raw.trim()) {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) throw new Error('SOURCES_CONFIG must be a JSON array');
    return parsed;
  }
  if (fs.existsSync(LOCAL_SOURCES_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(LOCAL_SOURCES_FILE, 'utf8'));
    if (!Array.isArray(parsed)) throw new Error('sources.local.json must be a JSON array');
    return parsed;
  }
  return [];
}

const TYPE_INFO = {
  Mobile: { title: 'Mobile', tag: 'MOB', profile: 'VLESS Node Monitor' },
  Desktop: { title: 'Desktop', tag: 'PC', profile: 'VLESS Node Monitor' },
  Whitelist: { title: 'Alt', tag: 'ALT', profile: 'VLESS Node Monitor' },
};

const TOP_N = 5;                 // лимит по умолчанию
const LIMIT_BY_TYPE = {
  Mobile: 15,
  Desktop: 15,
  Whitelist: 15,
};
const XRAY_CANDIDATES = 45;      // сколько кандидатов проверять через xray-core
const MAX_LINKS = 500;           // сколько ссылок максимум тестировать
const CONCURRENCY = 20;          // параллельных проверок
const CONNECT_TIMEOUT_MS = 2500; // таймаут проверки одного сервера
const LATENCY_BUCKET_MS = 50;    // округление пинга для стабильного выбора
const MAX_XRAY_LATENCY_MS = parseInt(process.env.MAX_XRAY_LATENCY_MS || '2500', 10) || 2500;
const FETCH_TIMEOUT_MS = 10000;
const GEO_CACHE_FILE = path.join(ROOT, 'geo-cache.json');

// ---------- Утилиты ----------

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

async function fetchText(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

function getServerKey(link) {
  try {
    const url = new URL(link);
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (isPrivateOrLocalHost(host)) return null;
    const port = parseInt(url.port, 10) || 443;
    const sni = (url.searchParams.get('sni') || '').toLowerCase();
    const security = (url.searchParams.get('security') || '').toLowerCase();
    const pathParam = url.searchParams.get('path') || '';
    const wsHost = url.searchParams.get('host') || '';
    if (hasControlChars(sni) || hasControlChars(pathParam) || hasControlChars(wsHost)) return null;
    if (security === 'reality' && !isValidRealitySni(sni)) return null;
    const type = (url.searchParams.get('type') || 'tcp').toLowerCase();
    return `${host}:${port}|${sni}|${pathParam}|${type}`;
  } catch {
    return null;
  }
}

function parseLinks(text) {
  const raw = text.match(/vless:\/\/[^\s]+/g) || [];
  const seen = new Set();
  const unique = [];
  for (const link of raw) {
    const key = getServerKey(link);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    unique.push(link);
  }
  return unique;
}

// ---------- Проверка сервера ----------

async function testLatency(link, { allowPrivate = false } = {}) {
  let url;
  try {
    url = new URL(link);
  } catch {
    return null;
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!allowPrivate && isPrivateOrLocalHost(host)) return null;
  const port = parseInt(url.port, 10) || 443;
  const security = url.searchParams.get('security');
  const type = (url.searchParams.get('type') || 'tcp').toLowerCase();
  const wsHostParam = url.searchParams.get('host') || '';
  const sniParam = url.searchParams.get('sni') || '';
  const pathParam = url.searchParams.get('path') || '';
  if (hasControlChars(wsHostParam) || hasControlChars(sniParam) || hasControlChars(pathParam)) return null;
  const isTLS = security === 'tls' || security === 'xtls';
  const start = Date.now();

  return new Promise((resolve) => {
    let finished = false;
    let socket;
    const done = (value) => {
      if (finished) return;
      finished = true;
      if (socket) socket.destroy();
      resolve(value);
    };

    const onConnected = () => {
      if (type !== 'ws') {
        done(Date.now() - start);
        return;
      }
      const wsHost = url.searchParams.get('host') || url.searchParams.get('sni') || host;
      const rawPath = url.searchParams.get('path') || '/';
      const wsPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
      const req =
        `GET ${wsPath} HTTP/1.1\r\n` +
        `Host: ${wsHost}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n` +
        `Sec-WebSocket-Version: 13\r\n\r\n`;
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        const lineEnd = buffer.indexOf('\n');
        if (lineEnd === -1 && buffer.length < 256) return;
        const firstLine = (lineEnd === -1 ? buffer : buffer.slice(0, lineEnd)).trim();
        if (/^HTTP\/\d\.\d\s+101\b/i.test(firstLine)) {
          done(Date.now() - start);
        } else {
          done(null);
        }
      });
      socket.on('end', () => done(null));
      socket.write(req);
    };

    try {
      if (isTLS) {
        const sni = url.searchParams.get('sni') || host;
        const tlsOptions = { host, port, rejectUnauthorized: false };
        if (sni && !net.isIP(sni)) tlsOptions.servername = sni;
        socket = tls.connect(tlsOptions, onConnected);
      } else {
        socket = net.connect(port, host, onConnected);
      }
      socket.on('error', () => done(null));
      socket.setTimeout(CONNECT_TIMEOUT_MS, () => done(null));
    } catch {
      done(null);
    }
  });
}

// ---------- Геолокация (HTTPS + файловый кэш) ----------

let geoCache = {};
let geoCacheDirty = false;

function loadGeoCache() {
  try {
    geoCache = JSON.parse(fs.readFileSync(GEO_CACHE_FILE, 'utf8'));
  } catch {
    geoCache = {};
  }
}

function saveGeoCache() {
  if (!geoCacheDirty) return;
  const sorted = Object.fromEntries(Object.entries(geoCache).sort(([a], [b]) => a.localeCompare(b)));
  fs.writeFileSync(GEO_CACHE_FILE, JSON.stringify(sorted, null, 2) + '\n', 'utf8');
}

async function getCountryCode(host) {
  if (geoCache[host]) return geoCache[host];
  try {
    const { address } = await dns.lookup(host);
    const res = await fetch(`https://ipwho.is/${address}?fields=success,country_code`, {
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 429) {
      console.warn(`Geo lookup rate limited for ${host}`);
      return '??';
    }
    const data = await res.json();
    if (data.success && data.country_code) {
      geoCache[host] = data.country_code;
      geoCacheDirty = true;
      return data.country_code;
    }
  } catch (e) {
    console.warn(`Geo lookup failed for ${host}: ${e.message}`);
  }
  return '??';
}

function getFlagEmoji(countryCode) {
  if (typeof countryCode !== 'string' || !/^[A-Za-z]{2}$/.test(countryCode)) return '🏴';
  const codePoints = countryCode
    .toUpperCase()
    .split('')
    .map((char) => 127397 + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
}

// ---------- Выбор и генерация ----------

function getBackendKey(link) {
  try {
    const url = new URL(link);
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const sni = (url.searchParams.get('host') || url.searchParams.get('sni') || '').toLowerCase();
    const target = sni || host;
    const parts = target.split('.');
    if (parts.length >= 3 && !/\.(workers\.dev|pages\.dev|cloudfront\.net|herokuapp\.com|github\.io)$/.test(target)) {
      return parts.slice(-2).join('.');
    }
    return target;
  } catch {
    return null;
  }
}

function isWebSocket(link) {
  try {
    return (new URL(link).searchParams.get('type') || 'tcp').toLowerCase() === 'ws';
  } catch {
    return false;
  }
}

function isReality(link) {
  try {
    return (new URL(link).searchParams.get('security') || '').toLowerCase() === 'reality';
  } catch {
    return false;
  }
}

function getHostKey(link) {
  try {
    return new URL(link).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return null;
  }
}

function isMobileFriendly(link) {
  try {
    const url = new URL(link);
    const sni = (url.searchParams.get('sni') || '').toLowerCase();
    const hash = safeDecode(url.hash || '').toLowerCase();
    if (hash.includes('cidr')) return true;
    if (sni.endsWith('.ru') || sni.endsWith('.su')) return true;
    return /(^|\.)(vk\.com|yandex\.(ru|net)|mail\.ru|ok\.ru|ozon\.ru|wildberries\.ru|avito\.ru|gosuslugi\.ru|rutube\.ru|kinopoisk\.ru|sberbank\.ru|tinkoff\.ru|tbank\.ru)$/.test(
      sni
    );
  } catch {
    return false;
  }
}

function selectBest(results, n = TOP_N, sourceType = 'Desktop') {
  const sorted = [...results].sort((a, b) => {
    if (sourceType === 'Mobile') {
      const mobDiff = Number(isMobileFriendly(b.link)) - Number(isMobileFriendly(a.link));
      if (mobDiff !== 0) return mobDiff;
      const realDiff = Number(isReality(b.link)) - Number(isReality(a.link));
      if (realDiff !== 0) return realDiff;
    }
    const ba = Math.floor(a.latency / LATENCY_BUCKET_MS);
    const bb = Math.floor(b.latency / LATENCY_BUCKET_MS);
    return ba - bb || a.link.localeCompare(b.link);
  });
  const seenServers = new Set();
  const seenBackends = new Set();
  const seenHosts = new Set();
  const picked = [];
  const fallback = [];

  for (const item of sorted) {
    const serverKey = getServerKey(item.link) || item.link;
    if (seenServers.has(serverKey)) continue;
    seenServers.add(serverKey);

    const backendKey = getBackendKey(item.link) || serverKey;
    const hostKey = getHostKey(item.link) || serverKey;
    if (!seenBackends.has(backendKey) && !seenHosts.has(hostKey)) {
      seenBackends.add(backendKey);
      seenHosts.add(hostKey);
      picked.push(item);
      if (picked.length >= n) break;
    } else {
      fallback.push(item);
    }
  }

  for (const item of fallback) {
    if (picked.length >= n) break;
    picked.push(item);
  }
  return picked;
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function generateSubscriptionFile(type, configs) {
  const info = TYPE_INFO[type] || TYPE_INFO.Desktop;
  const title = info.title;
  const configType = info.tag;

  let content = `# profile-title: ${info.profile} | ${title}\n`;
  content += `profile-update-interval: 5\n`;
  content += `Count: ${configs.length}\n\n`;

  for (const config of configs) {
    const flag = getFlagEmoji(config.countryCode);
    const [base, ...rest] = config.link.split('#');
    const originalName = config.originalName || (rest.length ? safeDecode(rest.join('#')) : 'Node');
    const newHash = `${flag} ${config.countryCode || '??'}, ${originalName} | [${configType}]`;
    content += `${base}#${encodeURIComponent(newHash)}\n`;
  }

  return content;
}

function writeIfChanged(file, content) {
  const target = path.join(ROOT, file);
  let current = null;
  try {
    current = fs.readFileSync(target, 'utf8');
  } catch {}
  if (current === content) return false;
  fs.writeFileSync(target, content, 'utf8');
  return true;
}

// ---------- Основная логика ----------

async function fetchSourceLinks(source) {
  const urls = source.urls || (source.url ? [source.url] : []);
  const settled = await Promise.allSettled(urls.map((u) => fetchText(u)));
  const texts = [];
  const urlResults = [];
  settled.forEach((res, i) => {
    if (res.status === 'fulfilled') {
      texts.push(res.value);
      urlResults.push({ index: i + 1, ok: true });
    } else {
      const error = res.reason?.message || String(res.reason);
      console.warn(`  ⚠️  Failed to fetch URL #${i + 1}: ${error}`);
      urlResults.push({ index: i + 1, ok: false, error });
    }
  });
  return {
    links: texts.length > 0 ? parseLinks(texts.join('\n')).slice(0, MAX_LINKS) : [],
    urlResults,
  };
}

async function updateSource(source, xrayBin) {
  console.log(`Processing ${source.name}...`);
  const baseReport = {
    name: source.name,
    outputFile: source.outputFile,
    urlResults: [],
    linksTotal: 0,
    socketAlive: 0,
    xrayTotal: 0,
    xrayPassed: 0,
    xrayTarget: null,
    mode: xrayBin ? 'xray' : 'socket-only',
    ok: false,
    changed: false,
    note: '',
  };

  try {
    const { links, urlResults } = await fetchSourceLinks(source);
    baseReport.urlResults = urlResults;
    baseReport.linksTotal = links.length;
    if (links.length === 0) {
      baseReport.note = 'нет ссылок из источников';
      console.warn(`⚠️  No links fetched for ${source.name}; keeping existing ${source.outputFile}`);
      return baseReport;
    }
    console.log(`  ${links.length} links to test`);

    const tested = await mapLimit(links, CONCURRENCY, async (link) => {
      const latency = await testLatency(link);
      return latency === null ? null : { link, latency };
    });
    const alive = tested.filter(Boolean);
    baseReport.socketAlive = alive.length;

    if (alive.length === 0) {
      baseReport.note = 'ни один сервер не прошёл сокет-проверку';
      console.warn(`⚠️  No working configs for ${source.name}; keeping existing ${source.outputFile}`);
      return baseReport;
    }

    let pool = alive;
    if (xrayBin) {
      const candidates = selectBest(alive, XRAY_CANDIDATES, source.type);
      baseReport.xrayTotal = candidates.length;
      console.log(`  ${candidates.length} candidates -> xray URL-test...`);
      const xrayRes = await testWithXray(xrayBin, candidates);
      baseReport.xrayPassed = xrayRes.results.length;
      baseReport.xrayTarget = xrayRes.targetHost;
      console.log(`  ${xrayRes.results.length}/${candidates.length} passed xray URL-test (${xrayRes.targetHost})`);

      if (xrayRes.results.length > 0) {
        const fast = xrayRes.results.filter((r) => r.latency <= MAX_XRAY_LATENCY_MS);
        pool = fast.length > 0 ? fast : xrayRes.results;
        baseReport.mode = xrayRes.usedFallbackTarget ? 'xray-fallback' : 'xray';
      } else {
        baseReport.mode = 'socket-fallback';
        console.warn(`⚠️  AutoDoctor: 0 passed xray for ${source.name}; falling back to socket-verified pool`);
      }
    }

    const limit = LIMIT_BY_TYPE[source.type] || TOP_N;
    const best = selectBest(pool, limit, source.type);
    for (const config of best) {
      const url = new URL(config.link);
      config.countryCode = await getCountryCode(url.hostname);
      const hash = config.link.split('#').slice(1).join('#');
      config.originalName = hash ? safeDecode(hash) : 'Node';
    }

    const changed = writeIfChanged(source.outputFile, generateSubscriptionFile(source.type, best));
    console.log(
      `✅ ${source.outputFile}: ${best.length} config(s), best ${best[0].latency}ms, ${changed ? 'changed' : 'unchanged'}`
    );
    return { ...baseReport, ok: true, changed };
  } catch (error) {
    baseReport.note = error.message;
    console.error(`❌ Failed to process ${source.name}: ${error.message}; keeping existing file`);
    return baseReport;
  }
}

async function main() {
  console.log('🚀 Starting VLESS subscriptions update...');
  console.log(`📅 ${new Date().toISOString()}`);

  const onlyType = (process.env.ONLY_TYPE || '').trim();
  const sources = loadSources().filter((s) => !onlyType || s.type === onlyType);
  if (sources.length === 0) {
    console.warn('⚠️  No sources configured (set SOURCES_CONFIG env or sources.local.json)');
    return;
  }

  loadGeoCache();
  const xrayBin = findXrayBinary();
  if (xrayBin) {
    console.log(`🔎 Real URL-test enabled via ${xrayBin}`);
  } else {
    console.warn('⚠️  xray binary not found; falling back to socket/WS check only');
  }

  // Источники обрабатываем последовательно, чтобы не превышать лимиты геолокации
  const results = [];
  for (const source of sources) results.push(await updateSource(source, xrayBin));
  saveGeoCache();

  const successful = results.filter((r) => r.ok).length;
  console.log(`\n📊 Summary: ${successful}/${sources.length} sources updated`);

  const doctorReport = buildDoctorReport(results, { xrayAvailable: Boolean(xrayBin), rootDir: ROOT });
  writeDoctorOutputs(doctorReport);
  console.log('\n' + doctorReport.markdown);

  if (successful === 0) {
    console.error('❌ All sources failed');
    process.exitCode = 1;
  } else if (successful < sources.length) {
    console.warn('⚠️  Some sources failed; their files were left untouched');
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error('❌ Fatal error:', error);
    process.exit(1);
  });
}

module.exports = {
  main,
  testLatency,
  getFlagEmoji,
  selectBest,
  generateSubscriptionFile,
  parseLinks,
  getServerKey,
  getBackendKey,
  loadSources,
  isMobileFriendly,
};
