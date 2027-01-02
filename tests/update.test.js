const test = require('node:test');
const assert = require('node:assert');
const { getFlagEmoji, selectBest, generateSubscriptionFile, parseLinks, getServerKey, testLatency, loadSources } = require('../scripts/update.js');
const { vlessToOutbound, probeViaHttpProxy } = require('../scripts/xray.js');
const { checkOutputFile, buildDoctorReport } = require('../scripts/doctor.js');
const { isPrivateOrLocalHost, hasControlChars, isValidRealitySni } = require('../scripts/security.js');

test('getFlagEmoji: валидный код и защита от мусора', () => {
  assert.strictEqual(getFlagEmoji('DE'), '🇩🇪');
  assert.strictEqual(getFlagEmoji('??'), '🏴');
  assert.strictEqual(getFlagEmoji(undefined), '🏴');
  assert.strictEqual(getFlagEmoji('RUS'), '🏴');
});

test('parseLinks: находит и дедуплицирует по host+port+sni+path', () => {
  const text = [
    'vless://u1@1.1.1.1:443?type=ws&sni=a.com&path=/ws#x',
    'foo',
    'vless://u2@1.1.1.1:443?path=/ws&sni=a.com&type=ws#y',
    'vless://u3@2.2.2.2:443?type=ws&sni=b.com&path=/#z',
  ].join('\n');
  assert.deepStrictEqual(parseLinks(text), [
    'vless://u1@1.1.1.1:443?type=ws&sni=a.com&path=/ws#x',
    'vless://u3@2.2.2.2:443?type=ws&sni=b.com&path=/#z',
  ]);
  assert.strictEqual(getServerKey('vless://u1@1.1.1.1:443?type=ws&sni=a.com&path=/ws#x'), '1.1.1.1:443|a.com|/ws|ws');
});

test('selectBest: разные домены, REALITY для Mobile, сортировка по задержке для Desktop', () => {
  const items = [
    { link: 'vless://u@1.1.1.1:443?type=ws&sni=cf.example.com', latency: 10 },
    { link: 'vless://u@2.2.2.2:443?type=ws&sni=cf2.example.com', latency: 15 },
    { link: 'vless://u@5.5.5.5:443?type=xhttp&security=reality&sni=x.example.net', latency: 5 },
    { link: 'vless://u@6.6.6.6:443?type=grpc&security=reality&sni=id.vk.com', latency: 80 },
    { link: 'vless://u@3.3.3.3:443?type=ws&sni=other.example.org', latency: 120 },
    { link: 'vless://u@4.4.4.4:443?type=tcp&sni=third.example.io', latency: 200 },
  ];
  const desktop = selectBest(items, 4, 'Desktop');
  assert.deepStrictEqual(
    desktop.map((x) => x.link),
    [
      'vless://u@1.1.1.1:443?type=ws&sni=cf.example.com',
      'vless://u@5.5.5.5:443?type=xhttp&security=reality&sni=x.example.net',
      'vless://u@6.6.6.6:443?type=grpc&security=reality&sni=id.vk.com',
      'vless://u@3.3.3.3:443?type=ws&sni=other.example.org',
    ]
  );

  const mobile = selectBest(items, 2, 'Mobile');
  assert.deepStrictEqual(
    mobile.map((x) => x.link),
    [
      'vless://u@6.6.6.6:443?type=grpc&security=reality&sni=id.vk.com',
      'vless://u@5.5.5.5:443?type=xhttp&security=reality&sni=x.example.net',
    ]
  );
});

test('testLatency: проверяет WebSocket 101 Switching Protocols', async () => {
  const http = require('node:http');
  const server = http.createServer((req, res) => {
    res.writeHead(404);
    res.end();
  });
  server.on('upgrade', (req, socket) => {
    if (req.url === '/ok') {
      socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
    } else {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    }
    socket.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const blocked = await testLatency(`vless://u@127.0.0.1:${port}?type=ws&security=none&path=/ok#ok`);
    const ok = await testLatency(`vless://u@127.0.0.1:${port}?type=ws&security=none&path=/ok#ok`, { allowPrivate: true });
    const bad = await testLatency(`vless://u@127.0.0.1:${port}?type=ws&security=none&path=/bad#bad`, { allowPrivate: true });
    assert.strictEqual(blocked, null);
    assert.ok(typeof ok === 'number' && ok >= 0);
    assert.strictEqual(bad, null);
  } finally {
    server.close();
  }
});

test('vlessToOutbound: корректно собирает ws+tls, xhttp и reality', () => {
  const ws = vlessToOutbound('vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=/vless#n');
  assert.strictEqual(ws.protocol, 'vless');
  assert.strictEqual(ws.settings.address, '1.2.3.4');
  assert.strictEqual(ws.streamSettings.network, 'ws');
  assert.strictEqual(ws.streamSettings.security, 'tls');
  assert.strictEqual(ws.streamSettings.wsSettings.path, '/vless');
  assert.strictEqual(ws.streamSettings.wsSettings.host, 'cdn.example.com');

  const reality = vlessToOutbound('vless://11111111-1111-1111-1111-111111111111@5.6.7.8:443?type=xhttp&security=reality&sni=ya.ru&pbk=KEY123&sid=aa#r');
  assert.strictEqual(reality.streamSettings.network, 'xhttp');
  assert.strictEqual(reality.streamSettings.security, 'reality');
  assert.strictEqual(reality.streamSettings.realitySettings.publicKey, 'KEY123');

  const badReality = vlessToOutbound('vless://11111111-1111-1111-1111-111111111111@5.6.7.8:443?type=tcp&security=reality#bad');
  assert.strictEqual(badReality, null);
});

test('probeViaHttpProxy: возвращает null при отказе прокси в CONNECT', async () => {
  const net = require('node:net');
  const srv = net.createServer((sock) => {
    sock.once('data', () => {
      sock.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      sock.end();
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const res = await probeViaHttpProxy(port, 2000);
    assert.strictEqual(res, null);
  } finally {
    srv.close();
  }
});

test('security: блокирует приватные/loopback IP и CRLF-инъекции', () => {
  assert.strictEqual(isPrivateOrLocalHost('127.0.0.1'), true);
  assert.strictEqual(isPrivateOrLocalHost('169.254.169.254'), true);
  assert.strictEqual(isPrivateOrLocalHost('10.0.0.1'), true);
  assert.strictEqual(isPrivateOrLocalHost('192.168.1.1'), true);
  assert.strictEqual(isPrivateOrLocalHost('::1'), true);
  assert.strictEqual(isPrivateOrLocalHost('localhost'), true);
  assert.strictEqual(isPrivateOrLocalHost('1.1.1.1'), false);
  assert.strictEqual(isPrivateOrLocalHost('example.com'), false);

  assert.strictEqual(hasControlChars('/ws\r\nEvil: 1'), true);
  assert.strictEqual(hasControlChars('/ws'), false);

  const filtered = parseLinks([
    'vless://u@127.0.0.1:443?type=ws#local',
    'vless://u@169.254.169.254:80?type=tcp#meta',
    'vless://u@1.1.1.1:443?type=ws&path=/%0d%0aX:1#crlf',
    'vless://u@8.8.8.8:443?type=ws&path=/ok#ok',
  ].join('\n'));
  assert.deepStrictEqual(filtered, ['vless://u@8.8.8.8:443?type=ws&path=/ok#ok']);
  assert.strictEqual(vlessToOutbound('vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443#ssrf'), null);

  assert.strictEqual(isValidRealitySni('fuck.rkn'), false);
  assert.strictEqual(isValidRealitySni('cloudflare.com'), false);
  assert.strictEqual(isValidRealitySni('www.cloudflare.com'), false);
  assert.strictEqual(isValidRealitySni('id.vk.com'), true);
  assert.strictEqual(isValidRealitySni('www.amazon.com'), true);
  assert.strictEqual(vlessToOutbound('vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=fuck.rkn&pbk=KEY#bad'), null);
});

test('doctor: checkOutputFile и buildDoctorReport выявляют дубликаты и сбои источников', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'doctor-test-'));
  const okFile = path.join(tmpDir, 'ok.txt');
  fs.writeFileSync(okFile, 'vless://a@1.1.1.1:443#1\nvless://b@2.2.2.2:443#2\n');
  assert.deepStrictEqual(checkOutputFile(okFile), { exists: true, count: 2, duplicates: 0, ok: true });

  const dupFile = path.join(tmpDir, 'dup.txt');
  fs.writeFileSync(dupFile, 'vless://a@1.1.1.1:443#1\nvless://a@1.1.1.1:443#1\n');
  assert.strictEqual(checkOutputFile(dupFile).ok, false);

  const report = buildDoctorReport(
    [
      {
        name: 'Mobile',
        outputFile: 'ok.txt',
        urlResults: [{ index: 1, ok: true }, { index: 2, ok: false, error: 'HTTP 404' }],
        linksTotal: 10,
        socketAlive: 5,
        xrayTotal: 5,
        xrayPassed: 2,
        xrayTarget: 'www.gstatic.com',
        mode: 'xray',
        ok: true,
      },
    ],
    { xrayAvailable: true, rootDir: tmpDir }
  );
  assert.strictEqual(report.healthy, false);
  assert.match(report.markdown, /HTTP 404/);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('loadSources: читает SOURCES_CONFIG из JSON env', () => {
  const res = loadSources({
    SOURCES_CONFIG: JSON.stringify([{ name: 'M', urls: ['https://example.com/a.txt'], type: 'Mobile', outputFile: 'm.txt' }]),
  });
  assert.strictEqual(res.length, 1);
  assert.strictEqual(res[0].name, 'M');
  assert.deepStrictEqual(loadSources({}), []);
});

test('generateSubscriptionFile: альтернативный профиль получает нейтральный заголовок и тег', () => {
  const content = generateSubscriptionFile('Whitelist', [
    { link: 'vless://u@1.1.1.1:443#x', countryCode: 'EE', originalName: 'Node' },
  ]);
  assert.match(content, /VLESS Node Monitor \| Alt/);
  assert.match(content, /%5BALT%5D/);
});

test('generateSubscriptionFile: без даты и пинга, с количеством', () => {
  const content = generateSubscriptionFile('Mobile', [
    { link: 'vless://u@1.1.1.1:443?security=tls#old', countryCode: 'DE', originalName: 'Node 1' },
  ]);
  assert.match(content, /Count: 1/);
  assert.doesNotMatch(content, /Date\/Time/);
  assert.doesNotMatch(content, /\d+ms/);
  assert.match(content, /vless:\/\/u@1\.1\.1\.1:443\?security=tls#/);
});
