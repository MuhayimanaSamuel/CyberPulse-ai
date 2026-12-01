import type {
  AnalyzedLogEvent,
  DatasetSummary,
  RawLogEntry,
  SuspiciousIpSummary,
  ThreatSeverity,
  TimeBucket,
} from '../types/security';

const SENSITIVE_PORTS = new Set([
  21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 4444, 5432, 6379, 8080, 8443, 9200,
]);

export function calculateMean(values: number[]): number {
  if (values.length === 0) return 0;
  const total = values.reduce((acc, v) => acc + v, 0);
  return total / values.length;
}

export function calculateStdDev(values: number[], mean: number): number {
  if (values.length <= 1) return 0;
  const variance =
    values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

export function calculateZScore(
  value: number,
  mean: number,
  stdDev: number,
): number {
  if (stdDev <= 0.0001) return 0;
  return (value - mean) / stdDev;
}

function parseTimestampMs(ts: string, fallbackIndex: number): number {
  const parsed = Date.parse(ts);
  if (Number.isFinite(parsed)) return parsed;
  return Date.UTC(2026, 11, 1, 8, 0, 0) + fallbackIndex * 60_000;
}

function formatShortTime(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function classifyEvent(params: {
  port: number;
  statusCode: number;
  bytesZScore: number;
  ipVolumeZScore: number;
  ipFailureRate: number;
  ipRequestCount: number;
  ipDistinctPorts: number;
  bytesTransferred: number;
}): {
  anomalyScore: number;
  severity: ThreatSeverity;
  mitreId: string;
  classification: string;
  triggers: string[];
} {
  const {
    port,
    statusCode,
    bytesZScore,
    ipVolumeZScore,
    ipFailureRate,
    ipRequestCount,
    ipDistinctPorts,
    bytesTransferred,
  } = params;

  let score = 0;
  const triggers: string[] = [];

  const isAuthOrError = statusCode >= 400;
  const isServerError = statusCode >= 500;
  const isAuthDenied = statusCode === 401 || statusCode === 403 || statusCode === 429;
  const isSensitivePort = SENSITIVE_PORTS.has(port);

  // 1. Statistical Payload Z-Score check (|Z| >= 1.5)
  if (Math.abs(bytesZScore) >= 2.0) {
    score += 42;
    triggers.push(`Payload Z-score ${bytesZScore.toFixed(2)} (threshold ±2.0)`);
  } else if (Math.abs(bytesZScore) >= 1.4 && bytesTransferred > 15_000) {
    score += 24;
    triggers.push(`Elevated payload Z-score ${bytesZScore.toFixed(2)}`);
  }

  // 2. Source IP Request Frequency Z-Score
  if (ipVolumeZScore >= 1.8) {
    score += 25;
    triggers.push(`IP burst Z-score ${ipVolumeZScore.toFixed(2)}`);
  } else if (ipVolumeZScore >= 1.2) {
    score += 14;
    triggers.push(`Above-baseline IP rate (Z=${ipVolumeZScore.toFixed(2)})`);
  }

  // 3. Port Scan Breadth Detection
  if (ipDistinctPorts >= 5) {
    score += 40;
    triggers.push(`Multi-port sweep (${ipDistinctPorts} distinct ports)`);
  } else if (ipDistinctPorts >= 3) {
    score += 20;
    triggers.push(`Multiple ports probed (${ipDistinctPorts} ports)`);
  }

  // 4. High IP Failure Rate
  if (ipRequestCount >= 4 && ipFailureRate >= 0.7) {
    score += 32;
    triggers.push(`High IP failure rate (${Math.round(ipFailureRate * 100)}%)`);
  } else if (ipRequestCount >= 3 && ipFailureRate >= 0.5) {
    score += 18;
    triggers.push(`Elevated IP failure rate (${Math.round(ipFailureRate * 100)}%)`);
  }

  // 5. Sensitive Port + Error Correlation
  if (port === 22 && isAuthDenied) {
    score += 32;
    triggers.push(`SSH auth rejection (HTTP/Code ${statusCode})`);
  } else if (isSensitivePort && isAuthOrError) {
    score += 18;
    triggers.push(`Error ${statusCode} on sensitive port ${port}`);
  } else if (isServerError) {
    score += 24;
    triggers.push(`Server fault status ${statusCode}`);
  }

  const clampedScore = Math.min(100, Math.max(0, Math.round(score)));

  let severity: ThreatSeverity = 'Normal';
  if (clampedScore >= 75) {
    severity = 'Critical';
  } else if (clampedScore >= 50) {
    severity = 'High';
  } else if (clampedScore >= 28) {
    severity = 'Medium';
  }

  let mitreId = 'Nominal';
  let classification = 'Nominal Baseline Traffic';

  if (severity !== 'Normal') {
    if (ipDistinctPorts >= 4) {
      mitreId = 'T1046';
      classification = 'Network Service Discovery (Port Scan)';
    } else if (port === 22 && (isAuthDenied || ipFailureRate >= 0.6)) {
      mitreId = 'T1110';
      classification = 'SSH Credential Brute Force';
    } else if (bytesZScore >= 1.8 && bytesTransferred >= 500_000) {
      mitreId = 'T1041';
      classification = 'Anomalous Payload / Data Exfiltration Spike';
    } else if (
      (port === 443 || port === 8443 || port === 80 || port === 8080) &&
      (isServerError || (ipFailureRate >= 0.6 && ipRequestCount >= 4))
    ) {
      mitreId = 'T1190';
      classification =
        statusCode === 429
          ? 'API Rate Abuse & Enumeration'
          : 'Web / SQLi Exploitation Attempt';
    } else if (isSensitivePort) {
      mitreId = 'T1021';
      classification = `Unusual Remote Service Activity (Port ${port})`;
    } else {
      mitreId = 'T1498';
      classification = 'Statistical Traffic Anomaly';
    }
  }

  return {
    anomalyScore: clampedScore,
    severity,
    mitreId,
    classification,
    triggers,
  };
}

export function analyzeSecurityLogs(
  rawEntries: RawLogEntry[],
  datasetName: string,
): DatasetSummary {
  if (rawEntries.length === 0) {
    return {
      datasetName,
      totalLogs: 0,
      anomaliesFlagged: 0,
      anomalyRatePct: 0,
      topThreatVector: 'No Data Loaded',
      systemRiskScore: 0,
      systemRiskLabel: 'Low',
      meanBytes: 0,
      stdDevBytes: 0,
      meanIpVolume: 0,
      stdDevIpVolume: 0,
      timeSpanLabel: '—',
      events: [],
      timeBuckets: [],
      suspiciousIps: [],
    };
  }

  const enrichedWithMs = rawEntries
    .map((entry, idx) => ({
      ...entry,
      epochMs: parseTimestampMs(entry.timestamp, idx),
    }))
    .sort((a, b) => a.epochMs - b.epochMs);

  const allBytes = enrichedWithMs.map((e) => e.bytesTransferred);
  const meanBytes = calculateMean(allBytes);
  const stdDevBytes = calculateStdDev(allBytes, meanBytes);

  // Aggregate per-IP statistics first
  const ipStatsMap = new Map<
    string,
    {
      totalRequests: number;
      errorCount: number;
      ports: Set<number>;
      bytesTotal: number;
    }
  >();

  for (const entry of enrichedWithMs) {
    const prev = ipStatsMap.get(entry.sourceIp) ?? {
      totalRequests: 0,
      errorCount: 0,
      ports: new Set<number>(),
      bytesTotal: 0,
    };
    prev.totalRequests += 1;
    if (entry.statusCode >= 400) {
      prev.errorCount += 1;
    }
    prev.ports.add(entry.destinationPort);
    prev.bytesTotal += entry.bytesTransferred;
    ipStatsMap.set(entry.sourceIp, prev);
  }

  const ipVolumes = Array.from(ipStatsMap.values()).map((s) => s.totalRequests);
  const meanIpVolume = calculateMean(ipVolumes);
  const stdDevIpVolume = calculateStdDev(ipVolumes, meanIpVolume);

  // Score every event
  const analyzedEvents: AnalyzedLogEvent[] = enrichedWithMs.map((entry) => {
    const ipStat = ipStatsMap.get(entry.sourceIp)!;
    const bytesZScore = calculateZScore(
      entry.bytesTransferred,
      meanBytes,
      stdDevBytes,
    );
    const ipVolumeZScore = calculateZScore(
      ipStat.totalRequests,
      meanIpVolume,
      stdDevIpVolume,
    );
    const ipFailureRate = ipStat.errorCount / ipStat.totalRequests;
    const ipDistinctPorts = ipStat.ports.size;

    const classificationResult = classifyEvent({
      port: entry.destinationPort,
      statusCode: entry.statusCode,
      bytesZScore,
      ipVolumeZScore,
      ipFailureRate,
      ipRequestCount: ipStat.totalRequests,
      ipDistinctPorts,
      bytesTransferred: entry.bytesTransferred,
    });

    return {
      ...entry,
      bytesZScore: Number(bytesZScore.toFixed(2)),
      ipVolumeZScore: Number(ipVolumeZScore.toFixed(2)),
      ipFailureRate: Number(ipFailureRate.toFixed(2)),
      ipDistinctPorts,
      anomalyScore: classificationResult.anomalyScore,
      isFlagged: classificationResult.severity !== 'Normal',
      severity: classificationResult.severity,
      mitreId: classificationResult.mitreId,
      classification: classificationResult.classification,
      triggers: classificationResult.triggers,
    };
  });

  // Build time buckets (up to 12 evenly spaced buckets)
  const minMs = analyzedEvents[0].epochMs;
  const maxMs = analyzedEvents[analyzedEvents.length - 1].epochMs;
  const spanMs = Math.max(60_000, maxMs - minMs);
  const bucketCount = Math.min(12, Math.max(6, Math.ceil(analyzedEvents.length / 5)));
  const bucketSizeMs = spanMs / bucketCount;

  const timeBuckets: TimeBucket[] = Array.from({ length: bucketCount }, (_, i) => {
    const bucketStart = minMs + i * bucketSizeMs;
    return {
      label: formatShortTime(bucketStart),
      timestampMs: bucketStart,
      totalRequests: 0,
      anomalies: 0,
      totalBytes: 0,
    };
  });

  for (const ev of analyzedEvents) {
    const idx = Math.min(
      bucketCount - 1,
      Math.max(0, Math.floor((ev.epochMs - minMs) / bucketSizeMs)),
    );
    timeBuckets[idx].totalRequests += 1;
    if (ev.isFlagged) {
      timeBuckets[idx].anomalies += 1;
    }
    timeBuckets[idx].totalBytes += ev.bytesTransferred;
  }

  // Build Suspicious IPs Summary
  const ipEventsMap = new Map<string, AnalyzedLogEvent[]>();
  for (const ev of analyzedEvents) {
    const arr = ipEventsMap.get(ev.sourceIp) ?? [];
    arr.push(ev);
    ipEventsMap.set(ev.sourceIp, arr);
  }

  const suspiciousIps: SuspiciousIpSummary[] = Array.from(ipEventsMap.entries())
    .map(([sourceIp, evs]) => {
      const stat = ipStatsMap.get(sourceIp)!;
      const flagged = evs.filter((e) => e.isFlagged);
      const maxAnomalyScore = Math.max(...evs.map((e) => e.anomalyScore));
      const maxZScore = Math.max(
        ...evs.map((e) => Math.max(Math.abs(e.bytesZScore), Math.abs(e.ipVolumeZScore))),
      );

      // Pick highest-severity classification among events for this IP
      const topEvent = [...evs].sort((a, b) => b.anomalyScore - a.anomalyScore)[0];

      return {
        sourceIp,
        totalRequests: stat.totalRequests,
        flaggedCount: flagged.length,
        failureRatePct: Math.round((stat.errorCount / stat.totalRequests) * 100),
        distinctPorts: Array.from(stat.ports).sort((a, b) => a - b),
        maxZScore: Number(maxZScore.toFixed(2)),
        maxAnomalyScore,
        avgBytes: Math.round(stat.bytesTotal / stat.totalRequests),
        primaryVector: topEvent.classification,
        severity: topEvent.severity,
      };
    })
    .sort((a, b) => b.maxAnomalyScore - a.maxAnomalyScore || b.flaggedCount - a.flaggedCount);

  const flaggedEvents = analyzedEvents.filter((e) => e.isFlagged);
  const anomaliesFlagged = flaggedEvents.length;
  const anomalyRatePct = Number(
    ((anomaliesFlagged / analyzedEvents.length) * 100).toFixed(1),
  );

  // Top Threat Vector calculation by frequency & severity weight
  let topThreatVector = 'Nominal Baseline Traffic';
  if (flaggedEvents.length > 0) {
    const vectorWeightMap = new Map<string, number>();
    for (const ev of flaggedEvents) {
      const weight =
        ev.severity === 'Critical' ? 4 : ev.severity === 'High' ? 2.5 : 1;
      vectorWeightMap.set(
        ev.classification,
        (vectorWeightMap.get(ev.classification) ?? 0) + weight,
      );
    }
    topThreatVector = Array.from(vectorWeightMap.entries()).sort(
      (a, b) => b[1] - a[1],
    )[0][0];
  }

  // Overall System Risk Score (0-100)
  const criticalCount = flaggedEvents.filter((e) => e.severity === 'Critical').length;
  const highCount = flaggedEvents.filter((e) => e.severity === 'High').length;
  const avgFlaggedScore =
    flaggedEvents.length > 0
      ? calculateMean(flaggedEvents.map((e) => e.anomalyScore))
      : 0;

  const rawRisk =
    flaggedEvents.length === 0
      ? 6
      : Math.min(
          98,
          Math.round(
            avgFlaggedScore * 0.6 +
              Math.min(35, (anomaliesFlagged / analyzedEvents.length) * 95) +
              (criticalCount > 0 ? 14 : highCount > 0 ? 7 : 0),
          ),
        );

  const systemRiskLabel: DatasetSummary['systemRiskLabel'] =
    rawRisk >= 75
      ? 'Critical'
      : rawRisk >= 50
        ? 'High'
        : rawRisk >= 25
          ? 'Elevated'
          : 'Low';

  const timeSpanLabel = `${formatShortTime(minMs)} – ${formatShortTime(maxMs)} UTC`;

  return {
    datasetName,
    totalLogs: analyzedEvents.length,
    anomaliesFlagged,
    anomalyRatePct,
    topThreatVector,
    systemRiskScore: rawRisk,
    systemRiskLabel,
    meanBytes: Math.round(meanBytes),
    stdDevBytes: Math.round(stdDevBytes),
    meanIpVolume: Number(meanIpVolume.toFixed(1)),
    stdDevIpVolume: Number(stdDevIpVolume.toFixed(1)),
    timeSpanLabel,
    events: analyzedEvents,
    timeBuckets,
    suspiciousIps,
  };
}
