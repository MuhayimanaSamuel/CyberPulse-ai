import type { RawLogEntry } from '../types/security';

export interface CsvParseResult {
  entries: RawLogEntry[];
  error: string | null;
  warnings: string[];
}

const REQUIRED_COLUMNS = [
  'timestamp',
  'source_ip',
  'destination_port',
  'status_code',
  'bytes_transferred',
] as const;

function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function normalizeHeader(header: string): string {
  return header
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_');
}

export function parseSecurityCsv(csvText: string): CsvParseResult {
  const lines = csvText
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  if (lines.length < 2) {
    return {
      entries: [],
      error:
        'CSV file must include a header row and at least one telemetry record.',
      warnings: [],
    };
  }

  const headerCells = parseCsvLine(lines[0]).map(normalizeHeader);
  const columnIndex: Record<string, number> = {};
  headerCells.forEach((col, idx) => {
    columnIndex[col] = idx;
  });

  const missingColumns = REQUIRED_COLUMNS.filter(
    (col) => columnIndex[col] === undefined,
  );

  if (missingColumns.length > 0) {
    return {
      entries: [],
      error: `Missing required CSV columns: ${missingColumns.join(', ')}. Expected: timestamp, source_ip, destination_port, status_code, bytes_transferred.`,
      warnings: [],
    };
  }

  const entries: RawLogEntry[] = [];
  const warnings: string[] = [];

  for (let rowIdx = 1; rowIdx < lines.length; rowIdx++) {
    const cells = parseCsvLine(lines[rowIdx]);
    const timestamp = cells[columnIndex.timestamp] ?? '';
    const sourceIp = cells[columnIndex.source_ip] ?? '';
    const destinationPort = Number(cells[columnIndex.destination_port]);
    const statusCode = Number(cells[columnIndex.status_code]);
    const bytesTransferred = Number(cells[columnIndex.bytes_transferred]);

    if (
      !timestamp ||
      !sourceIp ||
      !Number.isFinite(destinationPort) ||
      !Number.isFinite(statusCode) ||
      !Number.isFinite(bytesTransferred)
    ) {
      warnings.push(`Skipped malformed row ${rowIdx + 1}`);
      continue;
    }

    entries.push({
      id: `evt-${rowIdx}-${sourceIp}-${destinationPort}`,
      timestamp,
      sourceIp,
      destinationPort: Math.max(0, Math.round(destinationPort)),
      statusCode: Math.max(0, Math.round(statusCode)),
      bytesTransferred: Math.max(0, Math.round(bytesTransferred)),
    });
  }

  if (entries.length === 0) {
    return {
      entries: [],
      error:
        'No valid telemetry rows were found. Verify numeric fields (destination_port, status_code, bytes_transferred).',
      warnings,
    };
  }

  return { entries, error: null, warnings };
}

export function parseSecurityJson(jsonText: string): CsvParseResult {
  try {
    const parsed = JSON.parse(jsonText);
    const rows = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.logs)
        ? parsed.logs
        : Array.isArray(parsed?.data)
          ? parsed.data
          : null;

    if (!rows || rows.length === 0) {
      return {
        entries: [],
        error:
          'JSON response did not contain a non-empty array of telemetry records.',
        warnings: [],
      };
    }

    const entries: RawLogEntry[] = [];
    const warnings: string[] = [];

    rows.forEach((row: Record<string, unknown>, idx: number) => {
      const timestamp = String(row.timestamp ?? row.time ?? '');
      const sourceIp = String(row.source_ip ?? row.sourceIp ?? row.ip ?? '');
      const destinationPort = Number(
        row.destination_port ?? row.destinationPort ?? row.port,
      );
      const statusCode = Number(row.status_code ?? row.statusCode ?? row.status);
      const bytesTransferred = Number(
        row.bytes_transferred ?? row.bytesTransferred ?? row.bytes,
      );

      if (
        !timestamp ||
        !sourceIp ||
        !Number.isFinite(destinationPort) ||
        !Number.isFinite(statusCode) ||
        !Number.isFinite(bytesTransferred)
      ) {
        warnings.push(`Skipped malformed JSON record ${idx + 1}`);
        return;
      }

      entries.push({
        id: `url-${idx + 1}-${sourceIp}-${destinationPort}`,
        timestamp,
        sourceIp,
        destinationPort: Math.max(0, Math.round(destinationPort)),
        statusCode: Math.max(0, Math.round(statusCode)),
        bytesTransferred: Math.max(0, Math.round(bytesTransferred)),
      });
    });

    if (entries.length === 0) {
      return {
        entries: [],
        error:
          'No valid telemetry records found in JSON. Expected fields: timestamp, source_ip, destination_port, status_code, bytes_transferred.',
        warnings,
      };
    }

    return { entries, error: null, warnings };
  } catch {
    return {
      entries: [],
      error: 'Invalid JSON syntax returned from URL.',
      warnings: [],
    };
  }
}

export function buildSampleCsvTemplate(): string {
  return [
    'timestamp,source_ip,destination_port,status_code,bytes_transferred',
    '2026-12-01T08:00:12Z,10.24.14.18,443,200,4120',
    '2026-12-01T08:01:05Z,10.24.19.44,443,200,3890',
    '2026-12-01T08:01:44Z,185.220.101.47,22,401,612',
    '2026-12-01T08:01:47Z,185.220.101.47,22,401,598',
    '2026-12-01T08:01:51Z,185.220.101.47,22,403,640',
    '2026-12-01T08:02:18Z,91.240.118.172,443,500,2480190',
  ].join('\n');
}
