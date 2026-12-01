import type { RawLogEntry, SampleDatasetId } from '../types/security';

export interface BuiltInDataset {
  id: Exclude<SampleDatasetId, 'custom' | 'none' | 'url'>;
  name: string;
  shortLabel: string;
  description: string;
  entries: RawLogEntry[];
}

function makeTimestamp(baseMinuteOffset: number, secondOffset = 0): string {
  const base = Date.UTC(2026, 11, 1, 8, 0, 0);
  const dt = new Date(base + baseMinuteOffset * 60_000 + secondOffset * 1000);
  return dt.toISOString().replace('.000Z', 'Z');
}

const NORMAL_IPS = [
  '10.24.14.18',
  '10.24.14.29',
  '10.24.18.102',
  '10.24.19.44',
  '10.24.21.77',
  '172.16.4.12',
  '172.16.4.35',
  '192.168.12.88',
];

function buildBaselineEntries(count = 48): RawLogEntry[] {
  const ports = [443, 443, 443, 443, 80, 53, 443, 5432];
  const statuses = [200, 200, 200, 200, 204, 304, 200, 200];
  const entries: RawLogEntry[] = [];

  for (let i = 0; i < count; i++) {
    const ip = NORMAL_IPS[i % NORMAL_IPS.length];
    const port = ports[i % ports.length];
    const status = i === 19 ? 404 : statuses[i % statuses.length];
    const jitter = ((i * 7919) % 2900) + 1850;
    const minuteOffset = Math.floor(i * 1.25);
    const secondOffset = (i * 17) % 55;

    entries.push({
      id: `base-${i + 1}`,
      timestamp: makeTimestamp(minuteOffset, secondOffset),
      sourceIp: ip,
      destinationPort: port,
      statusCode: status,
      bytesTransferred: jitter,
    });
  }

  return entries;
}

function buildSshBruteForceEntries(): RawLogEntry[] {
  const entries: RawLogEntry[] = buildBaselineEntries(42).map((e, idx) => ({
    ...e,
    id: `ssh-base-${idx + 1}`,
  }));

  // Attacker 1: Sustained SSH Brute-Force burst on port 22
  const bruteIp = '185.220.101.47';
  const bruteStatuses = [401, 401, 401, 403, 401, 429, 401, 401, 403, 401, 401, 401, 429, 401];
  bruteStatuses.forEach((status, idx) => {
    entries.push({
      id: `ssh-brute-${idx + 1}`,
      timestamp: makeTimestamp(18 + Math.floor(idx / 3), (idx * 7) % 58),
      sourceIp: bruteIp,
      destinationPort: 22,
      statusCode: status,
      bytesTransferred: 520 + ((idx * 37) % 180),
    });
  });

  // Attacker 2: Multi-Port Reconnaissance Sweep
  const scannerIp = '45.155.205.91';
  const scanPorts = [21, 22, 23, 25, 80, 443, 3306, 3389, 5432, 6379, 8080];
  scanPorts.forEach((port, idx) => {
    entries.push({
      id: `ssh-scan-${idx + 1}`,
      timestamp: makeTimestamp(32 + Math.floor(idx / 4), (idx * 4) % 56),
      sourceIp: scannerIp,
      destinationPort: port,
      statusCode: port === 80 || port === 443 ? 404 : 403,
      bytesTransferred: 310 + ((idx * 29) % 140),
    });
  });

  return entries.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

function buildSqliSpikeEntries(): RawLogEntry[] {
  const entries: RawLogEntry[] = buildBaselineEntries(42).map((e, idx) => ({
    ...e,
    id: `sqli-base-${idx + 1}`,
  }));

  // Attacker 1: Automated SQLi Fuzzing + High-Payload Data Exfiltration on 443/8443
  const sqliIp = '91.240.118.172';
  const sqliEvents = [
    { port: 443, status: 400, bytes: 1840 },
    { port: 443, status: 500, bytes: 24900 },
    { port: 443, status: 500, bytes: 31200 },
    { port: 8443, status: 403, bytes: 1420 },
    { port: 443, status: 200, bytes: 1842900 },
    { port: 443, status: 200, bytes: 3410500 },
    { port: 8443, status: 500, bytes: 48200 },
    { port: 443, status: 200, bytes: 4290100 },
    { port: 443, status: 403, bytes: 1950 },
    { port: 443, status: 500, bytes: 29400 },
    { port: 8443, status: 200, bytes: 2680400 },
    { port: 443, status: 400, bytes: 1620 },
  ];

  sqliEvents.forEach((item, idx) => {
    entries.push({
      id: `sqli-atk1-${idx + 1}`,
      timestamp: makeTimestamp(22 + Math.floor(idx / 2), (idx * 9) % 55),
      sourceIp: sqliIp,
      destinationPort: item.port,
      statusCode: item.status,
      bytesTransferred: item.bytes,
    });
  });

  // Attacker 2: Secondary API Scraping / Credential Enumeration Spike on 8080
  const apiAbuseIp = '194.26.135.84';
  const apiStatuses = [429, 403, 500, 429, 401, 429, 502, 403, 429, 500];
  apiStatuses.forEach((status, idx) => {
    entries.push({
      id: `sqli-atk2-${idx + 1}`,
      timestamp: makeTimestamp(38 + Math.floor(idx / 3), (idx * 5) % 58),
      sourceIp: apiAbuseIp,
      destinationPort: 8080,
      statusCode: status,
      bytesTransferred: status === 500 ? 19400 : 1280 + idx * 45,
    });
  });

  return entries.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

export const BUILT_IN_DATASETS: BuiltInDataset[] = [
  {
    id: 'baseline',
    name: 'Normal Baseline Traffic',
    shortLabel: 'Normal Baseline',
    description:
      '48 standard enterprise HTTP/HTTPS, DNS, and internal DB requests with nominal payload variance.',
    entries: buildBaselineEntries(48),
  },
  {
    id: 'ssh_bruteforce',
    name: 'SSH Brute-Force & Port Scan Attack',
    shortLabel: 'SSH Brute-Force & Scan',
    description:
      '67 events capturing credential stuffing on port 22 alongside an 11-port reconnaissance sweep.',
    entries: buildSshBruteForceEntries(),
  },
  {
    id: 'sqli_spike',
    name: 'Web App SQLi / API Spike',
    shortLabel: 'Web SQLi / API Spike',
    description:
      '64 events featuring SQL injection 500/403 bursts and multi-megabyte data exfiltration spikes.',
    entries: buildSqliSpikeEntries(),
  },
];
