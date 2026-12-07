import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { formatFsStepError } from '../src/state.js';
import { bindTianaRemoteWeb, buildOwnerMismatchError } from '../src/tiana-cli.js';
import { buildConnectCommand, createShellUI } from '../web-src/shell-ui.js';

function createFakeTianaScript(dir, responses) {
  const scriptPath = join(dir, 'fake-tiana.mjs');
  const dataPath = join(dir, 'fake-tiana-responses.json');
  writeFileSync(dataPath, JSON.stringify(responses, null, 2));
  writeFileSync(
    scriptPath,
    `#!/usr/bin/env node
import { readFileSync } from 'node:fs';
const args = process.argv.slice(2);
const responses = JSON.parse(readFileSync(${JSON.stringify(dataPath)}, 'utf8'));
const key = args.slice(0, 3).join(' ');
for (const [prefix, payload] of Object.entries(responses)) {
  if (args.join(' ').startsWith(prefix)) {
    process.stdout.write(JSON.stringify(payload));
    process.exit(0);
  }
}
process.stderr.write('unexpected tiana args: ' + args.join(' '));
process.exit(1);
`,
    { mode: 0o755 },
  );
  chmodSync(scriptPath, 0o755);
  return scriptPath;
}

test('formatFsStepError surfaces step, target path, EDQUOT (-122), and TMPDIR hint', () => {
  const raw = Object.assign(new Error('Unknown system error -122: Unknown system error -122, write'), {
    errno: -122,
    code: 'Unknown system error -122',
    syscall: 'write',
  });
  const wrapped = formatFsStepError(raw, {
    step: '更新云端函数参数 DSH_REMOTE_POLICY (fn-test)：写入临时参数文件',
    targetPath: '/tmp/dsh-remote-params-abc/parameters.json',
    isTemp: true,
  });

  assert.match(wrapped.message, /更新云端函数参数 DSH_REMOTE_POLICY \(fn-test\)：写入临时参数文件/);
  assert.match(wrapped.message, /\/tmp\/dsh-remote-params-abc\/parameters\.json/);
  assert.match(wrapped.message, /EDQUOT/);
  assert.match(wrapped.message, /errno=-122/);
  assert.match(wrapped.message, /TMPDIR=/);
  assert.equal(wrapped.errno, -122);
  assert.equal(wrapped.syscall, 'write');
  assert.equal(wrapped.cause, raw);
});

test('buildOwnerMismatchError includes CLI and Web switch instructions', () => {
  const err = buildOwnerMismatchError({
    expectedOwnerUserId: 'prn-owner-1',
    source: 'cli_flag',
    webId: 'i2hwj3kqfkgy',
    spaceId: 'ten-space-1',
    status: {
      user: { user_id: 'prn-water-2', tenant_id: 'ten-space-1', display_name: 'water', email: '' },
      space: { tenant_id: 'ten-space-1', display_name: '动感地带', role: 'tenant_admin' },
    },
    rebind: true,
  });

  assert.equal(err.code, 'OWNER_MISMATCH');
  assert.match(err.message, /water/);
  assert.match(err.message, /prn-owner-1/);
  assert.match(err.message, /tiana logout && tiana login/);
  assert.match(err.message, /Web 端切换账号/);
  assert.match(err.message, /--app i2hwj3kqfkgy --space ten-space-1 --owner prn-owner-1 --rebind/);
});

test('bindTianaRemoteWeb fails closed on --owner mismatch before touching cloud or state', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-remote-owner-flag-'));
  try {
    const tianaBin = createFakeTianaScript(dir, {
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-water', tenant_id: 'ten-shared', display_name: 'water', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_admin' },
        },
      },
    });
    const statePath = join(dir, 'state.json');

    await assert.rejects(
      () => bindTianaRemoteWeb({
        webId: 'i2hwj3kqfkgy',
        spaceId: 'ten-shared',
        expectedOwnerUserId: 'prn-other-owner',
        rebind: true,
        statePath,
        skipLocalPreflight: true,
        tianaBin,
        log: () => {},
      }),
      (err) => {
        assert.equal(err.code, 'OWNER_MISMATCH');
        assert.equal(err.mismatchSource, 'cli_flag');
        assert.match(err.message, /tiana logout && tiana login/);
        assert.match(err.message, /Web 端切换账号/);
        return true;
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bindTianaRemoteWeb fails closed when cloud DSH_REMOTE_POLICY belongs to another owner even with --rebind', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-remote-owner-policy-'));
  try {
    const tianaBin = createFakeTianaScript(dir, {
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-water', tenant_id: 'ten-shared', display_name: 'water', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_admin' },
        },
      },
      'web list --json': {
        data: {
          items: [{
            id: 'i2hwj3kqfkgy',
            name: 'DSH Remote',
            tenant_id: 'ten-shared',
            endpoint: 'https://i2hwj3kqfkgy.tianacloud.site/web/i2hwj3kqfkgy/',
            enabled: true,
          }],
        },
      },
      'web functions get': {
        data: {
          can_manage: true,
          function_instance_ids: ['fn-Deu2RH9nCQ7Gqm38lnI9827A'],
          project_revision: 3,
        },
      },
      'function show': {
        data: {
          instance: {
            id: 'fn-Deu2RH9nCQ7Gqm38lnI9827A',
            display_name: 'DSH Remote Relay',
            product_state: 'ACTIVE',
            url: 'https://ep-test.ep.tianacloud.com',
          },
        },
      },
      'token create': {
        data: {
          token: 'tia_test_token',
          token_id: 'tok_test',
        },
      },
      'function parameters get': {
        data: {
          parameters: {
            DSH_REMOTE_POLICY: {
              kind: 'plain',
              value: JSON.stringify({
                version: 1,
                webId: 'i2hwj3kqfkgy',
                origin: 'https://i2hwj3kqfkgy.tianacloud.site',
                ownerUserId: 'prn-original-owner',
                ownerTenantId: 'ten-shared',
                hostId: 'old-host',
                hostName: 'old-host',
                hostDigest: 'abc',
              }),
            },
          },
        },
      },
    });
    const statePath = join(dir, 'state.json');

    await assert.rejects(
      () => bindTianaRemoteWeb({
        webId: 'i2hwj3kqfkgy',
        spaceId: 'ten-shared',
        rebind: true,
        statePath,
        skipLocalPreflight: true,
        tianaBin,
        probeRelayHealth: async () => ({ ok: true, paired: true, hostConnected: false }),
        log: () => {},
      }),
      (err) => {
        assert.equal(err.code, 'OWNER_MISMATCH');
        assert.equal(err.mismatchSource, 'cloud_policy');
        assert.match(err.message, /prn-original-owner/);
        assert.match(err.message, /tiana logout && tiana login/);
        assert.match(err.message, /Web 端切换账号/);
        return true;
      },
    );

    // Ensure state.json was NOT written with pendingBind
    assert.throws(() => readFileSync(statePath, 'utf8'), { code: 'ENOENT' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('shell-ui provides one-click copy buttons with --owner for both onboarding bind and offline rebind commands', async (t) => {
  class Element extends EventTarget {
    constructor(tagName) {
      super();
      this.tagName = tagName;
      this.children = [];
      this.style = {};
      this.dataset = {};
      this.parentElement = null;
      this.isConnected = true;
    }

    append(...children) {
      for (const child of children) {
        if (child && typeof child === 'object') child.parentElement = this;
        this.children.push(child);
      }
    }

    replaceChildren(...children) {
      this.children.length = 0;
      this.append(...children);
    }

    setAttribute(name, value) { this[name] = value; }
  }

  const root = new Element('div');
  const getElementById = (id, node = root) => {
    if (node.id === id) return node;
    for (const child of node.children ?? []) {
      const found = getElementById(id, child);
      if (found) return found;
    }
    return null;
  };
  globalThis.document = { createElement: (tag) => new Element(tag), getElementById, querySelector: () => null };
  t.after(() => { delete globalThis.document; });
  const writeText = t.mock.fn(async () => {});
  t.mock.getter(globalThis, 'navigator', () => ({ clipboard: { writeText } }));
  t.mock.timers.enable({ apis: ['setTimeout'] });

  const shell = createShellUI(root);

  // 1. Onboarding bind command + one-click copy
  const expectedBind = buildConnectCommand({
    webId: 'i2hwj3kqfkgy',
    tenantId: 'ten-shared',
    ownerUserId: 'prn-owner-1',
  });
  assert.equal(
    expectedBind,
    'npx --yes @tianacloud/dsh-remote@latest connect --app i2hwj3kqfkgy --space ten-shared --owner prn-owner-1',
  );
  shell.showOnboarding({ webId: 'i2hwj3kqfkgy', tenantId: 'ten-shared', ownerUserId: 'prn-owner-1' });
  const bindCode = getElementById('dsh-remote-onboarding-cmd');
  const bindCopyBtn = getElementById('dsh-remote-copy-cmd');
  assert.equal(bindCode.textContent, expectedBind);
  assert.ok(bindCopyBtn);
  bindCopyBtn.dispatchEvent(new Event('click'));
  await Promise.resolve();
  assert.deepEqual(writeText.mock.calls.at(-1)?.arguments, [expectedBind]);
  assert.equal(bindCopyBtn.textContent, '已复制');

  // 2. Host offline rebind command + one-click copy
  const expectedRebind = buildConnectCommand({
    webId: 'i2hwj3kqfkgy',
    tenantId: 'ten-shared',
    ownerUserId: 'prn-owner-1',
    rebind: true,
  });
  assert.equal(
    expectedRebind,
    'npx --yes @tianacloud/dsh-remote@latest connect --app i2hwj3kqfkgy --space ten-shared --owner prn-owner-1 --rebind',
  );
  shell.showHostOffline({
    webId: 'i2hwj3kqfkgy',
    tenantId: 'ten-shared',
    ownerUserId: 'prn-owner-1',
    hostId: 'sr-ws',
    hostName: 'sr-ws',
  });
  const rebindCode = getElementById('dsh-remote-rebind-cmd');
  const rebindCopyBtn = getElementById('dsh-remote-copy-rebind-cmd');
  assert.equal(rebindCode.textContent, expectedRebind);
  assert.ok(rebindCopyBtn);
  assert.equal(rebindCopyBtn.textContent, '复制命令');
  rebindCopyBtn.dispatchEvent(new Event('click'));
  await Promise.resolve();
  assert.deepEqual(writeText.mock.calls.at(-1)?.arguments, [expectedRebind]);
  assert.equal(rebindCopyBtn.textContent, '已复制');
  t.mock.timers.tick(1800);
  assert.equal(rebindCopyBtn.textContent, '复制命令');
});

import { saveRemoteState } from '../src/state.js';
import { syncCloudWebApp } from '../src/tiana-cli.js';

test('showHostOffline preserves expanded rebind <details> across repeated offline polling cycles', (t) => {
  class Element extends EventTarget {
    constructor(tagName) {
      super();
      this.tagName = tagName;
      this.children = [];
      this.style = {};
      this.dataset = {};
      this.parentElement = null;
      this.isConnected = true;
      this.open = false;
    }
    append(...children) {
      for (const child of children) {
        if (child && typeof child === 'object') child.parentElement = this;
        this.children.push(child);
      }
    }
    replaceChildren(...children) {
      this.children.length = 0;
      this.append(...children);
    }
    setAttribute(name, value) { this[name] = value; }
  }

  const root = new Element('div');
  const getElementById = (id, node = root) => {
    if (node.id === id) return node;
    for (const child of node.children ?? []) {
      const found = getElementById(id, child);
      if (found) return found;
    }
    return null;
  };
  globalThis.document = { createElement: (tag) => new Element(tag), getElementById, querySelector: () => null };
  t.after(() => { delete globalThis.document; });

  const shell = createShellUI(root);
  shell.showHostOffline({
    webId: 'i2hwj3kqfkgy',
    tenantId: 'ten-shared',
    ownerUserId: 'prn-owner-1',
    hostId: 'sr-ws',
    hostName: 'sr-ws',
  });
  const detailsBefore = getElementById('dsh-remote-rebind-details');
  assert.ok(detailsBefore);
  detailsBefore.open = true;

  // Simulate repeated offline backoff poll calling showHostOffline again
  shell.showHostOffline({
    webId: 'i2hwj3kqfkgy',
    tenantId: 'ten-shared',
    ownerUserId: 'prn-owner-1',
    hostId: 'sr-ws',
    hostName: 'sr-ws-renamed',
  });
  const detailsAfter = getElementById('dsh-remote-rebind-details');
  assert.equal(detailsAfter, detailsBefore);
  assert.equal(detailsAfter.open, true);
  assert.match(getElementById('dsh-remote-rebind-cmd').textContent, /--owner prn-owner-1 --rebind/);
});

test('syncCloudWebApp publishes updated .tweb shell, persists fingerprint, skips when up-to-date, and stays safe in auto mode', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-remote-sync-web-'));
  try {
    const statePath = join(dir, 'state.json');
    saveRemoteState({
      version: 2,
      configVersion: 2,
      enabled: true,
      updatedAt: '2026-12-07T00:00:00.000Z',
      owner: { userId: 'prn-owner-1', tenantId: 'ten-shared', displayName: 'owner', email: '' },
      host: { hostId: 'sr-ws', hostName: 'sr-ws', registrationKey: 'k1' },
      e2ee: { algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM', secret: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', fingerprint: '0000:0000:0000' },
      function: { id: 'fn-Deu2RH9nCQ7Gqm38lnI9827A', url: 'https://ep-test.ep.tianacloud.com', token: 'tok', tokenId: 'tid', expiresAt: 1999999999 },
      web: { id: 'i2hwj3kqfkgy', name: 'DSH Remote', endpoint: 'https://i2hwj3kqfkgy.tianacloud.site/web/i2hwj3kqfkgy/' },
    }, statePath);

    const tianaBin = createFakeTianaScript(dir, {
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-owner-1', tenant_id: 'ten-shared', display_name: 'owner', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_owner' },
        },
      },
      'web list --json': {
        data: {
          items: [{
            id: 'i2hwj3kqfkgy',
            name: 'DSH Remote',
            tenant_id: 'ten-shared',
            endpoint: 'https://i2hwj3kqfkgy.tianacloud.site/web/i2hwj3kqfkgy/',
            enabled: true,
          }],
        },
      },
      'web functions get': {
        data: {
          can_manage: true,
          function_instance_ids: ['fn-Deu2RH9nCQ7Gqm38lnI9827A'],
          project_revision: 5,
        },
      },
      'web publish': {
        data: {
          publish_id: 'pub-123',
          state: 'REMOTE_COMMITTED',
          uploaded: true,
        },
      },
    });

    // 1. First sync publishes and persists shellSourceSha256
    const first = await syncCloudWebApp({ statePath, tianaBin, log: () => {} });
    assert.equal(first.synced, true);
    assert.equal(first.webId, 'i2hwj3kqfkgy');
    assert.ok(first.shellSourceSha256);

    const saved = JSON.parse(readFileSync(statePath, 'utf8'));
    assert.equal(saved.web.shellSourceSha256, first.shellSourceSha256);
    assert.equal(saved.web.shellVersion, first.shellVersion);

    // 2. Second sync skips immediately as up_to_date
    const second = await syncCloudWebApp({ statePath, tianaBin, log: () => {} });
    assert.equal(second.synced, false);
    assert.equal(second.skipped, true);
    assert.equal(second.reason, 'up_to_date');

    // 3. Auto mode skips cleanly on owner mismatch without throwing
    const otherBin = createFakeTianaScript(dir, {
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-someone-else', tenant_id: 'ten-shared', display_name: 'other', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_admin' },
        },
      },
    });
    const autoSkip = await syncCloudWebApp({ statePath, tianaBin: otherBin, force: true, auto: true, log: () => {} });
    assert.equal(autoSkip.synced, false);
    assert.equal(autoSkip.skipped, true);
    assert.equal(autoSkip.reason, 'owner_mismatch');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bindTianaRemoteWeb fails closed in shared space when MGR omits owner_id and Relay has no verifiedAppOwnerId', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-remote-shared-proof-'));
  try {
    const tianaBin = createFakeTianaScript(dir, {
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-water', tenant_id: 'ten-shared', display_name: 'water', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_admin', is_default: false, can_manage: true },
        },
      },
      'web list --json': {
        data: {
          items: [{
            id: 'i2hwj3kqfkgy',
            name: 'DSH Remote',
            tenant_id: 'ten-shared',
            owner_id: '',
            endpoint: 'https://i2hwj3kqfkgy.tianacloud.site/web/i2hwj3kqfkgy/',
            enabled: true,
          }],
        },
      },
      'web functions get': {
        data: {
          can_manage: true,
          function_instance_ids: ['fn-Deu2RH9nCQ7Gqm38lnI9827A'],
          project_revision: 3,
        },
      },
      'function show': {
        data: {
          instance: {
            id: 'fn-Deu2RH9nCQ7Gqm38lnI9827A',
            display_name: 'DSH Remote Relay',
            product_state: 'ACTIVE',
            url: 'https://ep-test.ep.tianacloud.com',
          },
        },
      },
      'token create': {
        data: { token: 'tia_test_token', token_id: 'tok_test' },
      },
      'function parameters get': {
        data: { parameters: {} },
      },
    });
    const statePath = join(dir, 'state.json');

    await assert.rejects(
      () => bindTianaRemoteWeb({
        webId: 'i2hwj3kqfkgy',
        spaceId: 'ten-shared',
        statePath,
        skipLocalPreflight: true,
        tianaBin,
        probeRelayHealth: async () => ({ ok: true, paired: false }),
        log: () => {},
      }),
      (err) => {
        assert.equal(err.code, 'SHARED_SPACE_OWNER_PROOF_REQUIRED');
        assert.match(err.message, /共享空间/);
        return true;
      },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bindTianaRemoteWeb rejects non-owner admin when Relay verifiedAppOwnerId differs, and allows real AppOwner --force-rebind recovery', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-remote-relay-owner-'));
  try {
    const commonMocks = {
      'web list --json': {
        data: {
          items: [{
            id: 'i2hwj3kqfkgy',
            name: 'DSH Remote',
            tenant_id: 'ten-shared',
            owner_id: '',
            endpoint: 'https://i2hwj3kqfkgy.tianacloud.site/web/i2hwj3kqfkgy/',
            enabled: true,
          }],
        },
      },
      'web functions get': {
        data: {
          can_manage: true,
          function_instance_ids: ['fn-Deu2RH9nCQ7Gqm38lnI9827A'],
          project_revision: 3,
        },
      },
      'function show': {
        data: {
          instance: {
            id: 'fn-Deu2RH9nCQ7Gqm38lnI9827A',
            display_name: 'DSH Remote Relay',
            product_state: 'ACTIVE',
            url: 'https://ep-test.ep.tianacloud.com',
          },
        },
      },
      'token create': {
        data: { token: 'tia_test_token', token_id: 'tok_test' },
      },
      'function parameters get': {
        data: {
          parameters: {
            DSH_REMOTE_POLICY: {
              kind: 'plain',
              value: JSON.stringify({
                version: 1,
                webId: 'i2hwj3kqfkgy',
                origin: 'https://i2hwj3kqfkgy.tianacloud.site',
                ownerUserId: 'prn-water',
                ownerTenantId: 'ten-shared',
                hostId: 'old-host',
                hostName: 'old-host',
                hostDigest: 'abc',
              }),
            },
          },
        },
      },
      'function parameters set': { data: { ok: true } },
    };

    // 1. Non-owner admin (prn-water) rejected by Relay verifiedAppOwnerId (prn-real-owner)
    const adminBin = createFakeTianaScript(dir, {
      ...commonMocks,
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-water', tenant_id: 'ten-shared', display_name: 'water', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_admin', is_default: false, can_manage: true },
        },
      },
    });
    await assert.rejects(
      () => bindTianaRemoteWeb({
        webId: 'i2hwj3kqfkgy',
        spaceId: 'ten-shared',
        forceRebind: true,
        statePath: join(dir, 'admin-state.json'),
        skipLocalPreflight: true,
        tianaBin: adminBin,
        probeRelayHealth: async () => ({ ok: true, paired: true, verifiedAppOwnerId: 'prn-real-owner' }),
        log: () => {},
      }),
      (err) => {
        assert.equal(err.code, 'OWNER_MISMATCH');
        assert.equal(err.mismatchSource, 'relay_gateway');
        return true;
      },
    );

    // 2. Real AppOwner (prn-real-owner) recovers hijacked policy with --force-rebind
    const ownerDir = mkdtempSync(join(dir, 'owner-'));
    const ownerBin = createFakeTianaScript(ownerDir, {
      ...commonMocks,
      'status --json': {
        data: {
          logged_in: true,
          user: { user_id: 'prn-real-owner', tenant_id: 'ten-shared', display_name: '周杰棍', email: '' },
          space: { tenant_id: 'ten-shared', display_name: '动感地带', role: 'tenant_owner', is_default: false, can_manage: true },
        },
      },
    });
    const recovered = await bindTianaRemoteWeb({
      webId: 'i2hwj3kqfkgy',
      spaceId: 'ten-shared',
      forceRebind: true,
      statePath: join(ownerDir, 'state.json'),
      skipLocalPreflight: true,
      tianaBin: ownerBin,
      probeRelayHealth: async () => ({ ok: true, paired: true, verifiedAppOwnerId: 'prn-real-owner' }),
      log: () => {},
    });
    assert.equal(recovered.owner.userId, 'prn-real-owner');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
