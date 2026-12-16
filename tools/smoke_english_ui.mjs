import { JSDOM, CookieJar, VirtualConsole } from 'jsdom';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const state = await mkdtemp(join(tmpdir(), 'goip-en-ui-'));
const backend = process.env.GOIP_TEST_BACKEND || 'sqlite';
const server = spawn(process.env.GOIP_TEST_PYTHON || 'python3',
  ['tools/english_ui_fixture.py', '--state', state, '--backend', backend], { cwd: root, stdio: 'ignore' });
let dom;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function waitFor(test, label) {
  const deadline = Date.now() + 12000;
  while (Date.now() < deadline) {
    if (server.exitCode !== null) throw new Error('Portal fixture exited (' + server.exitCode + ')');
    if (await test()) return;
    await pause(30);
  }
  throw new Error('Timeout: ' + label);
}
function english(text, label) {
  assert.ok(!/[\u0400-\u04ff]/u.test(text), 'Non-English system text: ' + label);
}
try {
  const fixturePath = join(state, 'fixture.json');
  await waitFor(async () => { try { await access(fixturePath); return true; } catch { return false; } }, 'fixture');
  const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
  const jar = new CookieJar();
  const console = new VirtualConsole();
  const failures = [];
  let softsimWrites = 0;
  const pptpDevice = 'a'.repeat(32);
  const pptpSerial = 'GOIP1E1BT160110648';
  const pptp = {available: true, active: false, enabled: true, server: '192.0.2.10',
    sim_server: '10.243.84.1', peers: [], revoked: [], waiting: [{device_id: pptpDevice, reason: 'radmin_pending'}],
    listener_state: 'failed', startup_error: 'The VPS does not expose /dev/net/tun.',
    sim_listener: {listening: [], error: 'The Remote SIM listener service is not running.'},
    sim_settings: {ports: {tcp: {port: 56012, base_port: 56012}, tcp_rc4: {port: 56212, base_port: 56012}},
      devices: {[pptpDevice]: {kind: 'gateway', base_id: 90111, transport: 'tcp_rc4', data_format: 'long'}}},
    firewall: {backend: 'nftables', tcp_1723: 'missing', gre: 'present'}};
  console.on('jsdomError', error => {
    if (!String(error.message).includes('Could not parse CSS')) failures.push(String(error.message));
  });
  const response = await fetch(fixture.url);
  assert.equal(response.headers.get('content-language'), 'en');
  dom = new JSDOM(await response.text(), {
    url: fixture.url, resources: 'usable', runScripts: 'dangerously',
    pretendToBeVisual: true, cookieJar: jar, virtualConsole: console,
    beforeParse(window) {
      // jsdom does not implement native dialog methods. This harness checks
      // application text/workflows, not browser dialog or layout behavior.
      window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
      window.HTMLDialogElement.prototype.close = function () { this.open = false; };
      window.fetch = async (path, options = {}) => {
        // The UI fixture uses HTTP and has no privileged socket service.
        if (backend === 'postgres' && window.location.hash === '#pptp' && path === '/api/v1/devices?limit=500') {
          return Response.json({items: [{id: pptpDevice, kind: 'gateway', enabled: 1, name: 'PPTP test gateway'}]});
        }
        if (backend === 'postgres' && String(path).startsWith('/api/v1/server/pptp')) {
          if (path === '/api/v1/server/pptp/firewall' && options.method === 'POST') {
            assert.deepEqual(JSON.parse(options.body), {});
            pptp.firewall.tcp_1723 = 'present';
            return Response.json({ok: true});
          }
          if (options.method === 'PATCH') {
            const body = JSON.parse(options.body);
            assert.deepEqual(body, {enabled: true});
            pptp.active = true;
            pptp.listener_state = 'running';
            pptp.startup_error = null;
            return Response.json({ok: true});
          }
          return Response.json(pptp);
        }
        if (options.method === 'POST' && String(path).startsWith('/api/v1/software-sims')) softsimWrites++;
        const headers = new Headers(options.headers || {});
        headers.set('Cookie', jar.getCookieStringSync(fixture.url));
        headers.set('Origin', fixture.url);
        let signal;
        if (options.signal) {
          const controller = new AbortController();
          signal = controller.signal;
          if (options.signal.aborted) controller.abort();
          else options.signal.addEventListener('abort', () => controller.abort(), { once: true });
        }
        const result = await fetch(new URL(path, fixture.url), { ...options, headers, signal });
        for (const cookie of result.headers.getSetCookie()) jar.setCookieSync(cookie, fixture.url);
        return result;
      };
    }
  });
  const window = dom.window, document = window.document;
  assert.equal(document.documentElement.lang, 'en');
  await waitFor(() => !document.querySelector('#login').hidden, 'login');
  const form = document.querySelector('#login-form');
  form.elements.username.value = fixture.username;
  form.elements.password.value = 'wrong-password';
  form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
  await waitFor(() => document.querySelector('#login-error').textContent.length > 0, 'login error');
  assert.equal(document.querySelector('#login-error').textContent, 'Invalid username or password');
  form.elements.password.value = fixture.password;
  form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
  await waitFor(() => document.querySelectorAll('#nav a').length === (backend === 'postgres' ? 27 : 20), 'navigation');
  const routes = [...document.querySelectorAll('#nav a')].map(a => [a.getAttribute('href'), a.textContent]);
  let dialogs = 0;
  let network = false;
  let softsim = false;
  let simSummary = false;
  for (const [hash, title] of routes) {
    window.location.hash = hash;
    await waitFor(() => document.querySelector('#content h1')?.textContent === title &&
      !document.querySelector('#content .loading'), hash);
    english(document.querySelector('#content').textContent, hash);
    if (hash === '#pptp') {
      assert.equal(document.querySelector('#pptp-listener').textContent, 'Failed');
      assert.match(document.querySelector('#pptp-diagnostic').textContent, /\/dev\/net\/tun/);
      assert.equal(document.querySelector('#pptp-sim-server').hidden, true);
      document.querySelector('#pptp-start').click();
      assert.equal(document.querySelector('#pptp-listener').textContent, 'Starting');
      await waitFor(() => document.querySelector('#pptp-listener')?.textContent === 'Running', 'PPTP startup retry');
      assert.equal(document.querySelector('#pptp-sim-settings').hidden, true);
      assert.match(document.querySelector('#pptp-sim-diagnostic').textContent, /Remote SIM listener service is not running/);
      pptp.sim_listener = {listening: ['tcp', 'tcp_rc4'], error: null};
      await waitFor(() => document.querySelector('#pptp-sim-settings')?.hidden === false, 'SIM settings auto refresh');
      assert.equal(document.querySelector('#pptp-sim-address').textContent, '10.243.84.1');
      assert.match(document.querySelector('#pptp-sim-details').textContent, /Firmware base port56012/);
      assert.match(document.querySelector('#pptp-sim-details').textContent, /Listener port56212/);
      assert.match(document.querySelector('#pptp-sim-details').textContent, /90111/);
      assert.equal(document.querySelector('#pptp-firewall-tcp').textContent, 'Rule missing');
      assert.equal(document.querySelector('#pptp-firewall-gre').textContent, 'Rule present');
      document.querySelector('#pptp-firewall-apply').click();
      await waitFor(() => document.querySelector('#pptp-firewall-tcp')?.textContent === 'Rule present', 'PPTP firewall repair');
      assert.match(document.querySelector('#pptp-accounts').textContent, /Waiting for an accepted RADMIN registration/);
      pptp.peers = [{device_id: pptpDevice, username: pptpSerial, address: '10.243.84.10', connected: false}];
      await waitFor(() => document.querySelector('[data-pptp-revoke]'), 'PPTP device account');
      assert.match(document.querySelector('#content').textContent, /10\.243\.84\.10/);
      assert.match(document.querySelector('#content').textContent, new RegExp(pptpSerial));
      assert.doesNotMatch(document.querySelector('#pptp-accounts').textContent, /Waiting for an accepted RADMIN registration/);
      assert.equal(document.querySelector('#content input[type=password]'), null);
    }
    if (hash === '#webhooks' && backend === 'postgres') {
      assert.match(document.querySelector('#content').textContent, /Open the portal over HTTPS to use integrations/);
      assert.equal(document.querySelector('[data-integration]'), null);
    }
    if (hash === '#dashboard' && backend === 'postgres') {
      await waitFor(() => {
        const alert = document.querySelector('.noc-notice.problem');
        if (alert) throw new Error(alert.textContent);
        return document.querySelectorAll('.noc-metric').length === 8;
      }, 'NOC snapshot');
      assert.ok(document.querySelector('.noc-map .site-online'));
      document.querySelector('.noc-metric').click();
      await waitFor(() => document.querySelector('.noc-dialog tbody tr'), 'scoped drilldown');
      document.querySelector('.noc-dialog-head button').click();
      dialogs++;
    }
    if (hash === '#sim-summary') {
      await waitFor(() => document.querySelector('#subscription-filters'), 'SIM summary filters');
      assert.ok(document.querySelector('a[href^="/api/v1/sims/summary/export"]'));
      document.querySelector('[data-subscription="policies"]').click();
      await waitFor(() => document.querySelector('[data-subscription="add"]'), 'Activity policies');
      document.querySelector('[data-subscription="add"]').click();
      await waitFor(() => document.querySelector('#subscription-policy textarea'), 'Activity policy editor');
      english(document.querySelector('#modal').textContent, 'activity policy editor');
      document.querySelector('#modal [data-close]').click();
      dialogs++;
      document.querySelector('[data-subscription="free-numbers"]').click();
      await waitFor(() => document.querySelector('[data-subscription="free-add"]'), 'Free call directory');
      document.querySelector('[data-subscription="free-add"]').click();
      await waitFor(() => document.querySelector('#subscription-free-home [name=source_url]'), 'Home free call entry');
      english(document.querySelector('#modal').textContent, 'home free call entry');
      document.querySelector('#modal [data-close]').click();
      dialogs++;
      document.querySelector('[data-subscription="free-numbers"]').click();
      await waitFor(() => document.querySelector('[data-subscription="free-add-roaming"]'), 'Roaming free call directory');
      document.querySelector('[data-subscription="free-add-roaming"]').click();
      const roamingNumber = document.querySelector('#subscription-free-roaming');
      assert.ok(roamingNumber);
      english(roamingNumber.textContent, 'roaming free call entry');
      roamingNumber.elements.home_plmn.value = '00101';
      roamingNumber.elements.serving_plmn.value = '00102';
      roamingNumber.elements.dial.value = '+12025550129';
      roamingNumber.elements.source_note.value = 'Synthetic roaming fixture';
      roamingNumber.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await waitFor(() => document.querySelector('#modal').textContent.includes('+12025550129'), 'Saved roaming free call number');
      document.querySelector('#modal [data-close]').click();
      dialogs++;
      simSummary = true;
    }
    if (hash === '#softsim') {
      await waitFor(() => document.querySelector('[data-softsim="create"]'), 'SoftSIM catalog');
      document.querySelector('[data-softsim="create"]').click();
      const provisioning = document.querySelector('#softsim-form');
      assert.ok(provisioning);
      assert.equal(provisioning.elements.ki.type, 'password');
      assert.equal(provisioning.elements.opc.type, 'password');
      assert.equal(provisioning.elements.imsi.type, 'text');
      assert.equal(provisioning.elements.iccid.type, 'text');
      provisioning.elements.imsi.value = '250010000000001';
      assert.equal(provisioning.elements.group_id.required, false);
      assert.equal(provisioning.elements.mcc, undefined);
      assert.equal(provisioning.elements.mnc, undefined);
      assert.equal(provisioning.elements.mnc_length.value, '');
      assert.equal(provisioning.elements.initial_sqn.disabled, true);
      provisioning.elements.template.value = 'usim-aka-v1';
      provisioning.elements.template.dispatchEvent(new window.Event('change', { bubbles: true }));
      assert.equal(provisioning.elements.initial_sqn.disabled, false);
      provisioning.elements.ki.value = '01'.repeat(16);
      provisioning.elements.opc.value = '02'.repeat(16);
      const eye = provisioning.elements.ki.closest('.credential-field').querySelector('[data-eye]');
      eye.click();
      assert.equal(provisioning.elements.ki.type, 'text');
      assert.equal(eye.getAttribute('aria-pressed'), 'true');
      eye.click();
      assert.equal(provisioning.elements.ki.type, 'password');
      eye.click();
      provisioning.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await waitFor(() => provisioning.querySelector('#form-error').textContent.includes('HTTPS'), 'SoftSIM HTTPS gate');
      assert.equal(provisioning.elements.ki.value, '');
      assert.equal(provisioning.elements.ki.type, 'password');
      assert.equal(provisioning.elements.opc.value, '');
      assert.equal(provisioning.elements.imsi.value, '250010000000001');
      assert.equal(softsimWrites, 0);
      document.querySelector('#modal [data-close]').click();
      softsim = true;
      dialogs++;
    }
    if (hash === '#node-legs' && backend === 'postgres') {
      const rows = [...document.querySelectorAll('#node-legs tbody tr')].map(row => row.textContent);
      assert.equal(rows.length, 2);
      assert.equal(document.querySelector('#node-leg-filters .count').textContent, '2 records');
      assert.match(rows[0], /Route 42Generation 1.*Card device endEpoch 3.*Unknown deviceSlot 2 · wire 702/s);
      assert.match(rows[0], /Through a transit node.*LiveLive since .*Epoch 3 · Delivery mode reported.*Not reported yet/s);
      assert.match(rows[1], /dom-lineRoute 41 · Generation 2.*Owner endEpoch 3.*Fixture gatewayLine 1 · wire 601/s);
      assert.match(rows[1], /Direct\s+The other end · Card lostClosed /);
      assert.match(rows[1], /Epoch 3 · Delivery mode reported · Bank lost · Card exchange open · RTT 42 ms · 12 samples · 0 lostObserved reset acknowledged\s+Reported/);
      english(document.querySelector('#content').textContent, 'node legs');
      const filters = document.querySelector('#node-leg-filters');
      filters.elements.role.value = 'owner';
      filters.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await waitFor(() => document.querySelector('#node-leg-filters .count')?.textContent === '1 record', 'owner legs');
      assert.match(document.querySelector('#node-legs tbody tr').textContent, /dom-line/);
      const again = document.querySelector('#node-leg-filters');
      again.elements.role.value = '';
      again.elements.route_id.value = '42';
      again.elements.open.checked = true;
      again.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await waitFor(() => /Route 42/.test(document.querySelector('#node-legs tbody tr')?.textContent || ''), 'open legs');
      assert.equal(document.querySelectorAll('#node-legs tbody tr').length, 1);
      assert.equal(window.location.hash, '#node-legs?route_id=42&open=1');
    }
    if (hash === '#node-routes' && backend === 'postgres') {
      const row = document.querySelector('#node-routes tbody tr');
      assert.match(row.textContent, /dom-route.*Route \d+/);
      assert.match(row.textContent, /Outcome unknown.*Generation 1 · Card lost/s);
      assert.match(row.textContent, /Direct.*Active/s);
      assert.match(row.textContent, /601Heartbeat \d\d\/\d\d, \d\d:\d\d · epoch 3/);
      assert.equal(document.querySelector('#node-route-filters .count').textContent, '2 routes');
      row.querySelector('a').click();
      await waitFor(() => document.querySelector('#route-generations'), 'route generations');
      const generation = document.querySelector('#route-generations tbody tr').textContent;
      const ends = [...document.querySelectorAll('#route-generations tbody td')].slice(2, 4).map(cell => cell.textContent);
      assert.match(ends[0], /^This end · Card lost/);
      assert.match(ends[1], /^The other end · Card lost/);
      assert.match(generation, /Epoch 3 · Delivery mode reported · Bank lost · Card exchange open · RTT 42 ms · 12 samples · 0 lost/);
      assert.match(generation, /The other end · Card lost.*Epoch 3 · Delivery mode reported · Card exchange openOutcome unknown$/s);
      assert.match(generation, /Gateway epoch 3 · 0 renewals/);
      english(document.querySelector('#content').textContent, 'node route');
      assert.equal(document.querySelector('#content h1').textContent, 'Node Link route dom-route');
      document.querySelector('#content a[href="#node-routes"]').click();
      await waitFor(() => document.querySelector('#node-route-filters'), 'route list');
      const filters = document.querySelector('#node-route-filters');
      filters.elements.state.value = 'released';
      filters.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await waitFor(() => document.querySelector('#node-routes tbody tr')?.textContent.includes('dom-old'),
        'released routes');
      assert.equal(document.querySelectorAll('#node-routes tbody tr').length, 1);
      assert.match(document.querySelector('#node-routes tbody tr').textContent, /No generation records.*Released/s);
      assert.equal(document.querySelector('#node-route-filters .count').textContent, '1 route');
      document.querySelector('#node-routes tbody a').click();
      await waitFor(() => document.querySelector('#content h1')?.textContent === 'Node Link route dom-old', 'pruned route');
      assert.match(document.querySelector('#content .empty').textContent, /kept for 30 days after its last grant ends and both ends report it closed/);
    }
    if (hash === '#lines' && backend === 'postgres') {
      await waitFor(() => document.querySelectorAll('#network-panel .network-r').length === 2, 'network badges');
      const currentLine = [...document.querySelectorAll('#records-table tbody tr')]
        .find(row => row.textContent.includes('Fixture carrier'));
      assert.ok(currentLine);
      assert.equal(currentLine.querySelector('.badge.good')?.textContent, 'Registered');
      assert.match(currentLine.textContent, /Registered17Fixture carrier/);
      assert.match(document.querySelector('#records-table thead').textContent, /RSSI.*Last GSM report/);
      const current = document.querySelector('#network-panel .network-r[aria-label="Roaming"]');
      const stale = document.querySelector('#network-panel .network-r.network-stale');
      assert.match(current.title, /CS.*CREG_query/);
      assert.ok(current.parentElement.querySelector('.good'));
      assert.match(stale.title, /seconds old/);
      assert.match(document.querySelector('#network-panel').textContent, /RegisteredRoaming unknownGateway report/);
      assert.match(document.querySelector('#network-panel select[name="domain"]').textContent, /Voice \(CS\).*Mobile data \(PS\).*LTE \(EPS\)/);
      english(document.querySelector('#network-panel').textContent, 'network summary');
      currentLine.querySelector('[data-detail]').click();
      assert.match(document.querySelector('#modal .detail-grid').textContent, /Cell ID and LACLAC:001A,CELL ID:00AB/);
      assert.match(document.querySelector('#modal .detail-grid').textContent, /GPRS attachedYes/);
      await waitFor(() => document.querySelector('.network-detail')?.textContent.includes('Voice (CS)'), 'gateway voice report');
      assert.doesNotMatch(document.querySelector('.network-detail').textContent, /Mobile data|LTE|Other reports|Unknown operator/i);
      document.querySelector('#modal [data-close]').click();
      const observedLine = [...document.querySelectorAll('#records-table tbody tr')]
        .find(row => row.textContent.includes('Fixture subscription'));
      observedLine.querySelector('[data-detail]').click();
      await waitFor(() => document.querySelector('.network-detail')?.textContent.includes('Cell 00AB (16 bits)'), 'network details');
      document.querySelector('#modal [data-close]').click();
      network = true;
    }
    const create = document.querySelector('#content [data-action="create"]');
    if (create) {
      create.click();
      await waitFor(() => document.querySelector('#modal').open, 'dialog ' + hash);
      english(document.querySelector('#modal').textContent, 'dialog ' + hash);
      document.querySelector('#modal [data-close]').click();
      dialogs++;
    }
  }
  assert.deepEqual(failures, []);
  process.stdout.write(JSON.stringify({ sections: routes.length, dialogs, network, softsim, simSummary,
    login_error: 'English', html_language: 'en', content_language: 'en',
    check_type: 'DOM integration; not a visual browser/layout test' }) + '\n');
} finally {
  dom?.window.close();
  server.kill('SIGTERM');
  await pause(150);
  await rm(state, { recursive: true, force: true });
}
