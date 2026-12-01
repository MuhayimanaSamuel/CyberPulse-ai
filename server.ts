import 'dotenv/config';
import dns from 'dns/promises';
import express from 'express';
import net from 'net';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase();
    if (
      normalized === '::1' ||
      normalized === '::' ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('fe80') ||
      normalized.startsWith('::ffff:127.') ||
      normalized.startsWith('::ffff:10.') ||
      normalized.startsWith('::ffff:192.168.')
    ) {
      return true;
    }
    return false;
  }

  return true;
}

async function validateExternalUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid URL format. Include https:// or http://.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are supported.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new Error('Local or internal hostnames are not permitted.');
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error('Private or reserved IP addresses are not permitted.');
    }
    return parsed;
  }

  const resolved = await dns.lookup(hostname, { all: true });
  if (resolved.length === 0) {
    throw new Error(`Unable to resolve hostname: ${hostname}`);
  }
  for (const record of resolved) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new Error('URL resolves to a private or reserved network address.');
    }
  }

  return parsed;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.post('/api/fetch-csv-url', async (req, res) => {
    const rawUrl = req.body?.url;
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
      res.status(400).json({ error: 'Please provide a valid URL.' });
      return;
    }

    try {
      const targetUrl = await validateExternalUrl(rawUrl);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);

      const response = await fetch(targetUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          Accept: 'text/csv, application/json, text/plain;q=0.9, */*;q=0.5',
          'User-Agent': 'CyberPulse-AI-Telemetry-Fetcher/1.0',
        },
      });
      clearTimeout(timeout);

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        res.status(400).json({
          error: location
            ? `URL returned a redirect (${response.status}). Please paste the direct destination URL.`
            : `URL returned redirect status ${response.status}.`,
        });
        return;
      }

      if (!response.ok) {
        res.status(502).json({
          error: `Remote server returned HTTP ${response.status} (${response.statusText || 'Error'}).`,
        });
        return;
      }

      const contentLengthHeader = response.headers.get('content-length');
      if (contentLengthHeader && Number(contentLengthHeader) > 5 * 1024 * 1024) {
        res.status(413).json({
          error: 'Remote file exceeds the 5 MB telemetry ingestion limit.',
        });
        return;
      }

      const text = await response.text();
      if (Buffer.byteLength(text, 'utf8') > 5 * 1024 * 1024) {
        res.status(413).json({
          error: 'Remote file exceeds the 5 MB telemetry ingestion limit.',
        });
        return;
      }

      res.json({
        content: text,
        contentType: response.headers.get('content-type') ?? 'text/plain',
        finalUrl: targetUrl.toString(),
      });
    } catch (err) {
      const message =
        err instanceof Error
          ? err.name === 'AbortError'
            ? 'Request timed out after 8 seconds.'
            : err.message
          : 'Failed to fetch URL.';
      res.status(400).json({ error: message });
    }
  });

  app.post('/api/analyze-threat', async (req, res) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      res.status(503).json({
        error:
          'Deep AI analysis requires GEMINI_API_KEY to be configured in the server environment. Built-in rule-based CISO triage remains active.',
      });
      return;
    }

    const { event, ipContext, datasetStats } = req.body ?? {};
    if (!event || !event.sourceIp) {
      res.status(400).json({ error: 'Missing required security event payload.' });
      return;
    }

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });

      const prompt = `Analyze this network/application security telemetry event and provide a concise, actionable CISO incident triage brief.

Event Telemetry:
- Timestamp: ${event.timestamp}
- Source IP: ${event.sourceIp}
- Destination Port: ${event.destinationPort}
- HTTP/Protocol Status Code: ${event.statusCode}
- Bytes Transferred: ${event.bytesTransferred}
- Statistical Anomaly Score: ${event.anomalyScore}/100 (${event.severity})
- Payload Bytes Z-Score: ${event.bytesZScore}
- Rule-Based Classification: ${event.classification} (${event.mitreId})

Peer Source IP Context:
- Total Requests from IP: ${ipContext?.totalRequests ?? 1}
- IP Error/Failure Rate: ${ipContext?.failureRatePct ?? 0}%
- Distinct Destination Ports Touched: ${ipContext?.distinctPorts?.join(', ') ?? event.destinationPort}

Dataset Baseline Context:
- Total Logs Analyzed: ${datasetStats?.totalLogs ?? 0}
- Mean Bytes Transferred: ${datasetStats?.meanBytes ?? 0}
- System Risk Score: ${datasetStats?.systemRiskScore ?? 0}/100`;

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: prompt,
        config: {
          systemInstruction:
            'You are a Principal CISO and Incident Response Architect. Return crisp, technically rigorous threat intelligence, attacker TTP correlation, and immediate containment commands.',
          thinkingConfig: {
            thinkingLevel: ThinkingLevel.LOW,
          },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              executiveSummary: {
                type: Type.STRING,
                description: '2-3 sentence CISO executive summary of the threat and blast radius.',
              },
              attackerTtpHypothesis: {
                type: Type.STRING,
                description: 'Likely attacker methodology, tooling, and MITRE ATT&CK progression.',
              },
              containmentCommand: {
                type: Type.STRING,
                description:
                  'One concrete, copyable firewall/WAF/SIEM mitigation command or rule targeting the exact IP and port.',
              },
              recommendedPlaybookSteps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3-4 concise, ordered incident response actions.',
              },
            },
            required: [
              'executiveSummary',
              'attackerTtpHypothesis',
              'containmentCommand',
              'recommendedPlaybookSteps',
            ],
          },
        },
      });

      const rawText = (response.text ?? '{}').trim();
      const parsed = JSON.parse(rawText);
      res.json({ analysis: parsed });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unexpected error calling Gemini API.';
      res.status(502).json({
        error: `Gemini analysis unavailable (${message}). Built-in rule-based triage remains active.`,
      });
    }
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CyberPulse AI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
