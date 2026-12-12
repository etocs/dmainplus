const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { once } = require('node:events');
const { spawnSync } = require('node:child_process');

let dir, server, origin, token;
before(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dmainplus-test-'));
  process.env.DMAINPLUS_DATA_DIR = dir;
  for (const key of ['APP_SECRET', 'DEFAULT_USER_PASSWORD', 'DEFAULT_ADMIN_PASSWORD']) {
    process.env[key] = crypto.randomBytes(24).toString('hex');
  }
  server = require('../server').listen(0, '127.0.0.1');
  await once(server, 'listening');
  origin = 'http://127.0.0.1:' + server.address().port;
  const login = await request('login', { password: process.env.DEFAULT_ADMIN_PASSWORD });
  assert.equal(login.status, 200);
  token = (await login.json()).token;
  assert.ok(token);
});

after(async () => {
  if (server) {
    const stopped = once(server, 'close');
    server.close();
    server.closeIdleConnections?.();
    await stopped;
  }
  if (dir) await fs.rm(dir, { recursive: true, force: true });
});

async function request(route, data) {
  const response = await fetch(origin + '/api/admin/' + route, {
    method: data === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(token && { Authorization: 'Bearer ' + token }) },
    body: JSON.stringify(data)
  });
  assert.equal(response.headers.get('cache-control'), 'no-store');
  return response;
}

test('clearing the announcement survives disk reload', async () => {
  assert.equal((await request('announcement', { announcement: '' })).status, 200);
  assert.equal((await (await request('data')).json()).announcement, '');
  assert.equal(JSON.parse(await fs.readFile(path.join(dir, 'data.json'), 'utf8')).announcement, '');
});

test('parallel edits keep every domain and the new announcement', async () => {
  const urls = Array.from({ length: 8 }, (_, i) => 'https://d' + i + '.example.invalid/');
  const replies = await Promise.all([
    ...urls.map(url => request('domains', { url })),
    request('announcement', { announcement: 'saved' })
  ]);
  assert.ok(replies.every(r => r.ok));
  const { domains, announcement } = await (await request('data')).json();
  assert.equal(announcement, 'saved');
  assert.ok(urls.every(url => domains.some(d => d.url === url)));
  assert.deepEqual(await fs.readdir(dir), ['data.json']);
  if (process.platform !== 'win32') {
    assert.equal((await fs.stat(path.join(dir, 'data.json'))).mode & 0o077, 0);
  }
});

test('a failed write path does not poison the queue or overwrite invalid JSON', async () => {
  const file = path.join(dir, 'data.json');
  const original = await fs.readFile(file);
  try {
    await fs.writeFile(file, '{');
    assert.equal((await request('announcement', { announcement: 'new' })).status, 500);
    assert.equal(await fs.readFile(file, 'utf8'), '{');
  } finally {
    await fs.writeFile(file, original);
  }
  assert.equal((await request('announcement', { announcement: 'recovered' })).status, 200);
  assert.equal((await (await request('data')).json()).announcement, 'recovered');
});

test('malformed input gets an uncacheable client error', async () => {
  const response = await fetch(origin + '/api/admin/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{'
  });
  assert.equal(response.status, 400);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('refuses storage below the public directory', () => {
  const result = spawnSync(process.execPath, ['-e', 'require("./server")'], {
    cwd: path.join(__dirname, '..'), encoding: 'utf8',
    env: { ...process.env, DMAINPLUS_DATA_DIR: path.join(__dirname, '..', 'public', 'private') }
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /DMAINPLUS_DATA_DIR cannot be inside public/);
});

test('unconfigured servers use independent session keys', async () => {
  const instances = [];
  const saved = { APP_SECRET: process.env.APP_SECRET, JWT_SECRET: process.env.JWT_SECRET };
  const moduleName = require.resolve('../server');
  const previous = require.cache[moduleName];
  try {
    delete process.env.APP_SECRET;
    delete process.env.JWT_SECRET;
    for (let i = 0; i < 2; i++) {
      delete require.cache[moduleName];
      const instance = require('../server').listen(0, '127.0.0.1');
      instances.push(instance);
      await once(instance, 'listening');
    }
    const bases = instances.map(s => 'http://127.0.0.1:' + s.address().port + '/api/admin/');
    const response = await fetch(bases[0] + 'login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: process.env.DEFAULT_ADMIN_PASSWORD })
    });
    const auth = { headers: { Authorization: 'Bearer ' + (await response.json()).token } };
    assert.equal((await fetch(bases[0] + 'data', auth)).status, 200);
    assert.equal((await fetch(bases[1] + 'data', auth)).status, 401);
  } finally {
    require.cache[moduleName] = previous;
    for (const key of ['APP_SECRET', 'JWT_SECRET']) {
      if (saved[key] !== undefined) process.env[key] = saved[key];
    }
    await Promise.all(instances.map(instance => new Promise(resolve => {
      instance.close(resolve);
      instance.closeIdleConnections?.();
    })));
  }
});
