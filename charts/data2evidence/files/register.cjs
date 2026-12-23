// Run inside Trex so the Hub broker never needs a Trex administrator key.
const { setTimeout: sleep } = require('node:timers/promises');
const env = process.env;
const issuer = 'https://' + env.PUBLIC_HOST + '/jh-auth';
const provider = {
  displayName: 'JupyterHub', clientId: 'd2e-hub', clientSecret: env.HUB_PROVIDER_SECRET,
  issuer, discoveryUrl: 'http://127.0.0.1:9081/jh-auth/.well-known/openid-configuration',
  authorizationEndpoint: issuer + '/authorize', autoProvision: true, groupsSource: 'none',
};

async function register() {
  for (let attempt = 0; attempt < 90; attempt++) {
    try {
      const response = await fetch('http://127.0.0.1:33001/trex/admin/federation/providers/jupyterhub', {
        method: 'PUT', redirect: 'error', signal: AbortSignal.timeout(4000),
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + env.TREX__SERVICE_ROLE_KEY },
        body: JSON.stringify(provider),
      });
      if (response.status === 204) return;
      console.error('Hub provider registration returned', response.status);
      if ([400, 401, 403].includes(response.status)) break;
    } catch { /* The HTTP server may still be starting. */ }
    await sleep(3000);
  }
  throw new Error('Could not register JupyterHub provider');
}
register();
