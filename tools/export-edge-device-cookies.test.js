'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { filterDeviceCookies, parseArgs } = require('./export-edge-device-cookies');

test('filterDeviceCookies keeps device fingerprint cookies and excludes login session cookies', () => {
  const cookies = [
    { domain: '.vip.com', name: 'mars_cid', value: 'cid' },
    { domain: '.vip.com', name: 'vip_sec_fp_wtk', value: 'wtk' },
    { domain: 'passport.vip.com', name: 'smidV2', value: 'smid' },
    { domain: 'passport.vip.com', name: '.thumbcache_abc', value: 'thumb' },
    { domain: '.vip.com', name: 'PASSPORT_ACCESS_TOKEN', value: 'access-token' },
    { domain: '.vip.com', name: 'VipUID', value: 'vip-uid' },
    { domain: '.vip.com', name: 'VipRUID', value: 'vip-ruid' },
    { domain: 'example.com', name: 'mars_sid', value: 'wrong-domain' },
    { domain: '.vip.com', name: 'mars_sid', value: '' },
  ];

  const out = filterDeviceCookies(cookies);

  assert.deepEqual(out, {
    mars_cid: 'cid',
    vip_sec_fp_wtk: 'wtk',
    smidV2: 'smid',
    '.thumbcache_abc': 'thumb',
  });
});

test('parseArgs uses safe defaults for reusable Windows Edge export', () => {
  const args = parseArgs(['--out', 'captures/out.json', '--profile', 'Default', '--port', '9333', '--close-existing-edge']);

  assert.equal(args.out, 'captures/out.json');
  assert.equal(args.profile, 'Default');
  assert.equal(args.port, 9333);
  assert.equal(args.closeExistingEdge, true);
  assert.equal(args.keepEdge, false);
});
