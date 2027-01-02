/**
 * Проверки безопасности входных ссылок (защита от SSRF и CRLF-инъекций).
 */

const net = require('net');

function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true;                          // 0.0.0.0/8
  if (a === 10) return true;                         // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16
  if (a >= 224) return true;                         // multicast / reserved
  return false;
}

function isPrivateOrLocalHost(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') return true;
  const host = rawHost.replace(/^\[|\]$/g, '').trim().toLowerCase();
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }

  const ipType = net.isIP(host);
  if (ipType === 4) return isPrivateIPv4(host);
  if (ipType === 6) {
    if (host === '::' || host === '::1') return true;
    const mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIPv4(mapped[1]);
    if (host.startsWith('fc') || host.startsWith('fd')) return true; // ULA fc00::/7
    if (/^fe[89ab]/.test(host)) return true;                        // link-local fe80::/10
  }
  return false;
}

function hasControlChars(value) {
  return typeof value === 'string' && /[\r\n\0]/.test(value);
}

function isValidRealitySni(sni) {
  if (!sni || typeof sni !== 'string') return false;
  const host = sni.trim().toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) return false;
  if (host.endsWith('.rkn') || host.endsWith('.invalid') || host.endsWith('.test')) return false;
  if (
    host === 'cloudflare.com' ||
    host.endsWith('.cloudflare.com') ||
    host.endsWith('.workers.dev') ||
    host.endsWith('.pages.dev')
  ) {
    return false;
  }
  return true;
}

module.exports = {
  isPrivateOrLocalHost,
  hasControlChars,
  isValidRealitySni,
};
