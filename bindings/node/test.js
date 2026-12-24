// Run through ci/test-bindings.sh, which sets HTK_NODE and HTK_FIXTURE.
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { Vault, inspect } = require(process.env.HTK_NODE);

const read = (n) => fs.readFileSync(path.join(process.env.HTK_FIXTURE, n));
const NOW = 1781481600;
const LATE = NOW + 400 * 86400;
const ids = [read('master.pub'), read('secret.bin'),
  { board: 'board', volume: 'volume', guid: 'guid', cpu: 'cpu' }];
const code = (c) => ({ message: c });

test('lesson, expiry and renewal', () => {
  const v = Vault.create(...ids, 'PC-01', NOW);
  const template = read('pumpkin.py.htk');
  assert.throws(() => v.decrypt('blocks', template, NOW), code('HTK_E_LICENCE'));
  v.importLicence(read('licence.htkl'), NOW);
  assert.equal(JSON.parse(v.status(NOW)).state, 'active');
  assert.equal(v.decrypt('blocks', template, NOW).toString(), "print('pumpkin')\n");
  const work = v.encrypt('blocks', 'a.sb3', '', Buffer.from('project'), NOW);
  assert.equal(JSON.parse(inspect(work)).meta.school_id, 'TEST');
  assert.throws(() => v.decrypt('blocks', work, LATE), code('HTK_E_EXPIRED'));
  const v2 = Vault.load(...ids, v.save());
  assert.equal(JSON.parse(v2.redeemCode(read('renew.txt').toString(), LATE)).action, 'renewed');
  assert.equal(v2.decrypt('blocks', work, LATE).toString(), 'project');
});

test('errors', () => {
  assert.throws(() => inspect(Buffer.from('nope')), code('HTK_E_INTEGRITY'));
  assert.throws(() => Vault.load(...ids, Buffer.from('junk')), code('HTK_E_INTEGRITY'));
  assert.throws(() => Vault.create(Buffer.alloc(3), ids[1], ids[2], 'x', NOW), code('HTK_E_INPUT'));
});
