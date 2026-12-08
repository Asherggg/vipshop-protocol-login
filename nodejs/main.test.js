'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  DEFAULT_YUNMA_TYPE,
  SLIDER_YUNMA_TYPE,
  parseArgs,
  buildYunmaPayload,
  adjustYunmaPoints,
  isSliderCaptcha,
  imageDimensions,
  sliderSolution,
  solveCaptcha,
} = require('./main');

const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEUlEQVR4nGP4z8DwH4QZYAwAR8oH+WdZbrcAAAAASUVORK5CYII=', 'base64');
const jpeg = Buffer.from('ffd8ffe000104a46494600010200000100010000ffc000110800b4012c03012200021101031101ffd9', 'hex');

test('default YunMa type uses Vipshop dual-image mode 30026', () => {
  assert.equal(DEFAULT_YUNMA_TYPE, '30026');
});

test('slider captcha detection and geometry use YunMa type 22222', () => {
  assert.equal(SLIDER_YUNMA_TYPE, '22222');
  assert.equal(parseArgs(['--yunma-slider-type', '22222']).yunmaSliderType, '22222');
  assert.equal(isSliderCaptcha({ captchaType: 12 }), true);
  assert.equal(isSliderCaptcha({ templateId: 'https://captcha.vipstatic.com/slider_translate_trigger-test.js' }), true);
  assert.equal(isSliderCaptcha({ captchaType: 1 }, { qp: 'question', ap: 'answer', qh: 2 }), false);
  assert.deepEqual(imageDimensions(png), { width: 2, height: 2, format: 'png' });
  assert.deepEqual(imageDimensions(jpeg), { width: 300, height: 180, format: 'jpeg' });
  assert.throws(() => imageDimensions(Buffer.alloc(0)), /empty or truncated/);
  assert.throws(() => imageDimensions(Buffer.alloc(30)), /Unsupported captcha image/);

  const solved = sliderSolution({ recognizedX: '173.32', background: { width: 300, height: 180 },
    piece: { width: 47, height: 47 }, info: { il: 4, ss: 0.85 } });
  assert.equal(solved.slidePercent, 0.8);
  assert.throws(() => sliderSolution({ recognizedX: '173,30', background: { width: 300, height: 180 },
    piece: { width: 47 }, info: { il: 4, ss: 0.85 } }), /Invalid Yunma slider coordinate/);
});

test('slider flow calls Yunma 22222 and submits slidePercent without click fields', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vip-slider-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const piece = Buffer.from(png);
  piece.writeUInt32BE(47, 16);
  piece.writeUInt32BE(47, 20);
  const calls = { yunma: [], images: [], checks: [] };
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (url === 'https://captcha-pc.vip.com/getURL') {
      return Response.json({ code: 0, data: { qp: 'piece', bp: 'background', ss: 0.85, il: 4 } });
    }
    if (String(url).startsWith('https://captcha-pc.vip.com/getImage?')) {
      const imageId = new URL(url).searchParams.get('imageId');
      calls.images.push(imageId);
      return new Response(imageId === 'piece' ? piece : jpeg);
    }
    if (url === 'https://api.jfbym.com/api/YmServer/customApi') {
      calls.yunma.push(JSON.parse(options.body));
      return Response.json({ code: 10000, data: { data: '173.32' } });
    }
    if (url === 'https://captcha-pc.vip.com/check') {
      const body = new URLSearchParams(options.body);
      calls.checks.push(JSON.parse(body.get('data')));
      return Response.json({ code: 0, data: { ticket: 'slider-ticket' } });
    }
    throw new Error(`Unexpected request: ${url}`);
  });

  const result = await solveCaptcha({
    jar: { header: () => '', get: () => 'test-device', setFromSetCookie: () => {} },
    flow: { captchaId: 'test-challenge', captchaType: 12,
      templateId: 'https://captcha.vipstatic.com/slider_translate_trigger-test.js' },
    saveDir: dir,
    yunmaToken: 'test-token',
  });

  assert.equal(result.kind, 'slider');
  assert.equal(result.ticket, 'slider-ticket');
  assert.equal(result.solution.slidePercent, 0.8);
  assert.deepEqual(calls.images, ['piece', 'background']);
  assert.equal(calls.yunma[0].type, '22222');
  assert.equal(calls.yunma[0].extra, 'true');
  assert.equal(calls.yunma[0].image, jpeg.toString('base64'));
  assert.equal(calls.checks[0].slidePercent, 0.8);
  assert.equal(calls.checks[0].points, undefined);
  assert.equal(calls.checks[0].antiCacheTime, undefined);
  assert.equal(path.extname(result.images.backgroundPath), '.jpg');
});

test('click flow keeps the existing 30026 dual-image payload and point submission', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vip-click-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const calls = { yunma: [], checks: [] };
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (url === 'https://captcha-pc.vip.com/getURL') {
      return Response.json({ code: 0, data: { qp: 'question', ap: 'answer', qh: 10 } });
    }
    if (String(url).startsWith('https://captcha-pc.vip.com/getImage?')) return new Response(png);
    if (url === 'https://api.jfbym.com/api/YmServer/customApi') {
      calls.yunma.push(JSON.parse(options.body));
      return Response.json({ code: 10000, data: { data: '1,3|0,2|1,2' } });
    }
    if (url === 'https://captcha-pc.vip.com/check') {
      const body = new URLSearchParams(options.body);
      calls.checks.push(JSON.parse(body.get('data')));
      return Response.json({ code: 0, data: { ticket: 'click-ticket' } });
    }
    throw new Error(`Unexpected request: ${url}`);
  });

  const result = await solveCaptcha({
    jar: { header: () => '', get: () => 'test-device', setFromSetCookie: () => {} },
    flow: { captchaId: 'test-click', captchaType: 1,
      templateId: 'https://captcha.vipstatic.com/click-test.js' },
    saveDir: dir,
    yunmaToken: 'test-token',
    yunmaType: '30026',
  });

  assert.equal(result.kind, 'click');
  assert.equal(result.ticket, 'click-ticket');
  assert.deepEqual(result.points, [[1, 3], [0, 2], [1, 2]]);
  assert.equal(calls.yunma[0].type, '30026');
  assert.equal(calls.yunma[0].image2, png.toString('base64'));
  assert.deepEqual(calls.checks[0].points, ['1', '3', '0', '2', '1', '2']);
  assert.equal(calls.checks[0].slidePercent, undefined);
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
