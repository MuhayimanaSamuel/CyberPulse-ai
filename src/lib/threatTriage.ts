import type {
  AnalyzedLogEvent,
  DatasetSummary,
  ThreatTriageReport,
} from '../types/security';

export function generateRuleBasedTriage(
  event: AnalyzedLogEvent,
  summary: DatasetSummary,
): ThreatTriageReport {
  const ipSummary = summary.suspiciousIps.find(
    (ip) => ip.sourceIp === event.sourceIp,
  );
  const totalIpReqs = ipSummary?.totalRequests ?? 1;
  const failPct = ipSummary?.failureRatePct ?? (event.statusCode >= 400 ? 100 : 0);
  const distinctPortsList = ipSummary?.distinctPorts.join(', ') ?? String(event.destinationPort);

  const statisticalEvidence = [
    {
      label: 'Payload Bytes Z-Score',
      value: `${event.bytesZScore >= 0 ? '+' : ''}${event.bytesZScore.toFixed(2)}σ`,
      threshold: '±2.00σ',
      elevated: Math.abs(event.bytesZScore) >= 1.5,
    },
    {
      label: 'IP Burst Volume Z-Score',
      value: `${event.ipVolumeZScore >= 0 ? '+' : ''}${event.ipVolumeZScore.toFixed(2)}σ`,
      threshold: '+1.80σ',
      elevated: event.ipVolumeZScore >= 1.2,
    },
    {
      label: 'Source IP Failure Rate',
      value: `${failPct}% (${totalIpReqs} reqs)`,
      threshold: '≥ 60%',
      elevated: totalIpReqs >= 3 && failPct >= 50,
    },
    {
      label: 'Port Scan Breadth',
      value: `${event.ipDistinctPorts} port${event.ipDistinctPorts === 1 ? '' : 's'}`,
      threshold: '≥ 4 ports',
      elevated: event.ipDistinctPorts >= 3,
    },
  ];

  // Tailored Triage by MITRE Classification
  if (event.mitreId === 'T1110') {
    return {
      severity: event.severity,
      mitreId: 'T1110 — Brute Force',
      classification: event.classification,
      confidencePct: Math.min(99, Math.max(76, event.anomalyScore + 10)),
      technicalRootCause: `Source IP ${event.sourceIp} generated ${totalIpReqs} rapid connection attempts targeting SSH port ${event.destinationPort} with a ${failPct}% authentication rejection rate (status ${event.statusCode}). Packet payload size (${event.bytesTransferred} B) aligns with automated credential-stuffing handshakes.`,
      statisticalEvidence,
      remediationSteps: [
        {
          phase: 'Contain',
          title: 'Immediate Perimeter IP Block',
          action: `Block ${event.sourceIp} at edge firewall/security group and terminate any active SSH sessions originating from this ASN.`,
        },
        {
          phase: 'Eradicate',
          title: 'Audit Authentication Logs',
          action: `Inspect /var/log/auth.log and PAM records across bastion hosts to confirm zero successful logins from ${event.sourceIp}.`,
        },
        {
          phase: 'Harden',
          title: 'Enforce Key-Only SSH & Bastion Access',
          action:
            'Disable PasswordAuthentication in sshd_config, enforce FIDO2/Ed25519 keys, and place port 22 behind Zero-Trust VPN or AWS SSM Session Manager.',
        },
        {
          phase: 'Detect',
          title: 'Deploy Automated Rate Limiting',
          action:
            'Enable Fail2Ban or CrowdSec banning after 5 failed SSH attempts within 120 seconds, forwarding alerts to SIEM.',
        },
      ],
      detectionRuleSnippet: `iptables -I INPUT -s ${event.sourceIp} -p tcp --dport ${event.destinationPort} -j DROP`,
    };
  }

  if (event.mitreId === 'T1046') {
    return {
      severity: event.severity,
      mitreId: 'T1046 — Network Service Discovery',
      classification: event.classification,
      confidencePct: Math.min(98, Math.max(78, event.anomalyScore + 8)),
      technicalRootCause: `Source IP ${event.sourceIp} probed ${event.ipDistinctPorts} distinct destination ports (${distinctPortsList}) within the observation window, exhibiting a ${failPct}% rejection rate typical of SYN/connect reconnaissance scans (e.g., Nmap/Masscan).`,
      statisticalEvidence,
      remediationSteps: [
        {
          phase: 'Contain',
          title: 'Quarantine Scanner Source IP',
          action: `Apply an immediate ingress ACL deny for ${event.sourceIp} across perimeter load balancers and cloud VPC NACLs.`,
        },
        {
          phase: 'Eradicate',
          title: 'Verify Exposed Service Surface',
          action: `Confirm ports ${distinctPortsList} are intentionally closed or firewalled from public internet ingress.`,
        },
        {
          phase: 'Harden',
          title: 'Enforce Default-Deny Ingress Policy',
          action:
            'Restrict database/admin ports (22, 3306, 3389, 5432, 6379) strictly to private VPC subnets and internal security groups.',
        },
        {
          phase: 'Detect',
          title: 'Correlate Port-Sweep Telemetry',
          action:
            'Trigger SIEM alert whenever a single external IP touches >= 4 distinct ports with > 70% closed/refused responses within 5 minutes.',
        },
      ],
      detectionRuleSnippet: `alert tcp ${event.sourceIp} any -> $HOME_NET any (msg:"CyberPulse T1046 Multi-Port Scan"; threshold:type threshold, track by_src, count 5, seconds 60; sid:1001046;)`,
    };
  }

  if (event.mitreId === 'T1041') {
    return {
      severity: event.severity,
      mitreId: 'T1041 — Exfiltration Over C2 / App Channel',
      classification: event.classification,
      confidencePct: Math.min(99, Math.max(82, event.anomalyScore + 5)),
      technicalRootCause: `Payload transfer of ${event.bytesTransferred.toLocaleString()} bytes on port ${event.destinationPort} produced a statistical Z-score of ${event.bytesZScore.toFixed(2)}σ against the dataset mean (${summary.meanBytes.toLocaleString()} B). Combined with ${failPct}% error rate from ${event.sourceIp}, this strongly indicates bulk database extraction following injection or broken access control.`,
      statisticalEvidence,
      remediationSteps: [
        {
          phase: 'Contain',
          title: 'Revoke Tokens & Block Egress/Ingress',
          action: `Block ${event.sourceIp} at WAF/CDN, invalidate active JWT/session cookies issued to this client, and throttle large response payloads.`,
        },
        {
          phase: 'Eradicate',
          title: 'Inspect Application & DB Query Logs',
          action: `Trace requests around ${event.timestamp} on port ${event.destinationPort} to identify which API endpoint or SQL query returned ${(event.bytesTransferred / 1024).toFixed(1)} KB.`,
        },
        {
          phase: 'Harden',
          title: 'Enforce Strict Pagination & Row Limits',
          action:
            'Cap API response sizes at the gateway, enforce parameterized ORM queries, and implement object-level authorization checks (BOLA mitigation).',
        },
        {
          phase: 'Detect',
          title: 'Add Payload Z-Score Alerting',
          action:
            'Configure DLP/WAF anomaly threshold for single HTTP responses exceeding 500 KB or Z-score > 2.5σ on sensitive API routes.',
        },
      ],
      detectionRuleSnippet: `SecRule REMOTE_ADDR "@ipMatch ${event.sourceIp}" "id:9001041,phase:1,deny,status:403,msg:'Blocked anomalous exfiltration spike'"`,
    };
  }

  if (event.mitreId === 'T1190' || event.mitreId === 'T1021') {
    return {
      severity: event.severity,
      mitreId:
        event.mitreId === 'T1190'
          ? 'T1190 — Exploit Public-Facing Application'
          : 'T1021 — Remote Services Abuse',
      classification: event.classification,
      confidencePct: Math.min(96, Math.max(72, event.anomalyScore + 12)),
      technicalRootCause: `Source IP ${event.sourceIp} triggered repeated ${event.statusCode} fault/denial responses (${failPct}% error density across ${totalIpReqs} requests) against port ${event.destinationPort}, indicating automated SQLi/fuzzing probes or API enumeration.`,
      statisticalEvidence,
      remediationSteps: [
        {
          phase: 'Contain',
          title: 'Enable WAF Challenge / IP Deny',
          action: `Place ${event.sourceIp} on temporary WAF blocklist and enforce strict rate limiting on port ${event.destinationPort} endpoints.`,
        },
        {
          phase: 'Eradicate',
          title: 'Inspect HTTP 500 Stack Traces',
          action: `Review application error logs at ${event.timestamp} for SQL syntax errors, unhandled exceptions, or malformed input payloads.`,
        },
        {
          phase: 'Harden',
          title: 'Apply Parameterized Queries & Input Schemas',
          action:
            'Enforce strict JSON/query schema validation (Zod/OpenAPI) and verify zero dynamic SQL string interpolation across backend handlers.',
        },
        {
          phase: 'Detect',
          title: 'Correlate 4xx/5xx Spike Alerts',
          action:
            'Alert SOC when any client IP exceeds 50% 4xx/5xx responses across >= 5 requests within a 5-minute sliding window.',
        },
      ],
      detectionRuleSnippet: `nginx_limit_req zone=api_strict burst=10 nodelay; # + WAF block ${event.sourceIp} on port ${event.destinationPort}`,
    };
  }

  if (event.severity !== 'Normal') {
    return {
      severity: event.severity,
      mitreId: `${event.mitreId} — Statistical Anomaly`,
      classification: event.classification,
      confidencePct: Math.min(92, Math.max(65, event.anomalyScore + 10)),
      technicalRootCause: `Event from ${event.sourceIp} on port ${event.destinationPort} deviated from baseline telemetry (${event.triggers.join('; ') || 'elevated composite risk score'}).`,
      statisticalEvidence,
      remediationSteps: [
        {
          phase: 'Contain',
          title: 'Monitor & Throttle Source IP',
          action: `Apply adaptive rate limiting to ${event.sourceIp} while validating legitimacy against known corporate NAT gateways.`,
        },
        {
          phase: 'Eradicate',
          title: 'Correlate Endpoint Telemetry',
          action: `Cross-reference ${event.timestamp} with reverse-proxy and host process logs for port ${event.destinationPort}.`,
        },
        {
          phase: 'Harden',
          title: 'Tighten Service Access Controls',
          action:
            'Ensure mutual TLS or authenticated gateway policies govern traffic on non-standard ports.',
        },
        {
          phase: 'Detect',
          title: 'Baseline Drift Review',
          action:
            'Retain event in SOC watchlist and escalate if repeated bursts occur over the next 24 hours.',
        },
      ],
      detectionRuleSnippet: `src_ip="${event.sourceIp}" AND dest_port=${event.destinationPort} AND status>=400 | stats count by src_ip`,
    };
  }

  return {
    severity: 'Normal',
    mitreId: 'Nominal Baseline',
    classification: 'Nominal Baseline Telemetry',
    confidencePct: 96,
    technicalRootCause: `Event from ${event.sourceIp} to port ${event.destinationPort} (${event.statusCode}, ${event.bytesTransferred.toLocaleString()} B) sits within expected statistical bounds (Z-score ${event.bytesZScore.toFixed(2)}σ). No malicious pattern detected.`,
    statisticalEvidence,
    remediationSteps: [
      {
        phase: 'Detect',
        title: 'Continue Passive Telemetry Collection',
        action:
          'No containment required. Retain log in cold SIEM storage for 90-day compliance and baseline modeling.',
      },
    ],
    detectionRuleSnippet: `# Nominal traffic baseline: ${event.sourceIp} -> :${event.destinationPort} (${event.statusCode})`,
  };
}
