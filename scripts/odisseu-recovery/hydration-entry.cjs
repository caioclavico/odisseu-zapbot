// Appended to hydration.cjs for execution inside the exact Node container.
// This probe has no ability to publish a release or mutate application state.
(async () => {
  const fs = require('node:fs');
  const { createClient } = require('/app/src/js/adapters/http/platform-jvm-client.cjs');
  const token = fs.readFileSync('/run/secrets/bridge_http_token', 'utf8').trim();
  const url = process.env.PLATFORM_JVM_URL || process.env.POKEMON_JVM_URL;
  const parsed = new URL(url);
  if (!/^[a-f0-9]{64}$/.test(token) || parsed.protocol !== 'http:' ||
      parsed.hostname !== 'odisseu-a6-jvm' || parsed.port !== '18090' ||
      parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash ||
      process.env.PLATFORM_JVM_ALLOW_PRIVATE_HOST !== 'true') throw new Error('probe configuration');
  const client = createClient({
    baseUrl: url, token, allowPrivateHost: true,
    connectTimeoutMs: Number(process.env.PLATFORM_JVM_CONNECT_TIMEOUT_MS || 3000),
    timeoutMs: Number(process.env.PLATFORM_JVM_TIMEOUT_MS || 8000)
  });
  try {
    const ok = await module.exports.hydrate(client, {
      record: event => process.stdout.write('NODE_HYDRATION ' + JSON.stringify(event) + '\n')
    });
    if (!ok) { process.exitCode = 2; return; }
    process.stdout.write('NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS\n');
  } finally {
    client.close();
  }
})().catch(() => { process.stderr.write('NODE_HYDRATION_PROBE_REFUSED\n'); process.exitCode = 2; });
