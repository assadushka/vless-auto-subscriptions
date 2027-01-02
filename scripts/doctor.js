/**
 * Автодоктор: проверка здоровья источников, итоговых файлов подписок,
 * формирование отчёта для GITHUB_STEP_SUMMARY и алерта для GitHub Issues.
 */

const fs = require('fs');
const path = require('path');

function checkOutputFile(filePath) {
  if (!fs.existsSync(filePath)) {
    return { exists: false, count: 0, duplicates: 0, ok: false };
  }
  const content = fs.readFileSync(filePath, 'utf8');
  const links = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith('vless://'));
  const uniqueCount = new Set(links).size;
  const duplicates = links.length - uniqueCount;
  return {
    exists: true,
    count: links.length,
    duplicates,
    ok: links.length > 0 && duplicates === 0,
  };
}

function buildDoctorReport(sourceReports, { xrayAvailable, rootDir }) {
  const issues = [];
  const rows = [];

  for (const r of sourceReports) {
    const fileStatus = checkOutputFile(path.join(rootDir, r.outputFile));
    const failedUrls = r.urlResults.filter((u) => !u.ok);
    for (const u of failedUrls) {
      issues.push(`${r.name}: недоступен источник URL #${u.index || '?'} (${u.error})`);
    }
    if (!r.ok) {
      issues.push(`${r.name}: не удалось обновить подписку (${r.note || 'ошибка'})`);
    } else if (r.mode === 'socket-fallback') {
      issues.push(`${r.name}: xray не пропустил ни одного конфига, использован сокет-fallback`);
    }
    if (!fileStatus.ok) {
      issues.push(`${r.outputFile}: файл пустой, отсутствует или содержит дубликаты`);
    }

    const urlSummary = `${r.urlResults.length - failedUrls.length}/${r.urlResults.length}`;
    const xraySummary = r.xrayTotal > 0 ? `${r.xrayPassed}/${r.xrayTotal} (${r.xrayTarget || '-'})` : '—';
    const fileSummary = fileStatus.ok ? `OK (${fileStatus.count})` : `ERR (${fileStatus.count})`;

    rows.push(
      `| ${r.name} | ${urlSummary} | ${r.socketAlive}/${r.linksTotal} | ${xraySummary} | ${r.mode} | ${fileSummary} |`
    );
  }

  const lines = [
    '### AutoDoctor Report',
    '',
    `xray-core: ${xrayAvailable ? 'available' : 'missing (socket-only mode)'}`,
    '',
    '| Источник | URL | Сокет | Xray URL-тест | Режим | Файл |',
    '|---|---|---|---|---|---|',
    ...rows,
  ];

  if (issues.length > 0) {
    lines.push('', '**Обнаруженные проблемы:**', ...issues.map((i) => `- ${i}`));
  } else {
    lines.push('', 'Состояние: все проверки пройдены.');
  }

  return {
    markdown: lines.join('\n') + '\n',
    issues,
    healthy: issues.length === 0,
  };
}

function writeDoctorOutputs(report) {
  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, '\n' + report.markdown, 'utf8');
    } catch {}
  }

  const alertFile = process.env.DOCTOR_ALERT_FILE;
  if (alertFile) {
    if (!report.healthy) {
      fs.writeFileSync(alertFile, report.markdown, 'utf8');
    } else if (fs.existsSync(alertFile)) {
      try {
        fs.unlinkSync(alertFile);
      } catch {}
    }
  }
}

module.exports = {
  checkOutputFile,
  buildDoctorReport,
  writeDoctorOutputs,
};
