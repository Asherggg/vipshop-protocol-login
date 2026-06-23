'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { DEFAULT_YUNMA_TYPE, buildYunmaPayload, adjustYunmaPoints } = require('./main');

test('default YunMa type uses Vipshop dual-image mode 30026', () => {
  assert.equal(DEFAULT_YUNMA_TYPE, '30026');
});

test('buildYunmaPayload sends prompt image and click image separately for 30026', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vip-yunma-'));
  const qPath = path.join(dir, 'q.bin');
  const aPath = path.join(dir, 'a.bin');
  fs.writeFileSync(qPath, 'prompt');
  fs.writeFileSync(aPath, 'target');

  const payload = buildYunmaPayload({ token: 'tok', type: '30026', imagePath: qPath, image2Path: aPath });

  assert.deepEqual(payload, {
    token: 'tok',
    type: '30026',
    image: Buffer.from('prompt').toString('base64'),
    image2: Buffer.from('target').toString('base64'),
  });
});

test('adjustYunmaPoints does not subtract prompt image height for 30026', () => {
  assert.deepEqual(adjustYunmaPoints([[10, 120], [30, 140]], { type: '30026', offsetY: 80 }), [[10, 120], [30, 140]]);
});

test('legacy 30009 still subtracts prompt image height from combined-image coordinates', () => {
  assert.deepEqual(adjustYunmaPoints([[10, 120], [30, 140]], { type: '30009', offsetY: 80 }), [[10, 40], [30, 60]]);
});
