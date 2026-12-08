"use strict";

const SLIDER_YUNMA_TYPE = "22222";
const SLIDER_CANVAS = { width: 300, height: 180 };

function isSliderCaptcha(flow, info = {}) {
  return Number(flow.captchaType) === 12
    || /slider_translate(?:_trigger)?[-.]/i.test(String(flow.templateId || ""))
    || Boolean(info.bp && info.qp && !info.ap && info.ss !== undefined);
}

function imageDimensions(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24) throw new Error("Captcha image is empty or truncated");
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  let size;
  if (buffer.subarray(0, 8).equals(png)) {
    size = { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20), format: "png" };
  } else if (buffer[0] === 0xff && buffer[1] === 0xd8) {
    const sof = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
    let offset = 2;
    while (offset + 4 <= buffer.length) {
      if (buffer[offset++] !== 0xff) break;
      while (buffer[offset] === 0xff) offset += 1;
      const marker = buffer[offset++];
      if (marker === 0xd9 || marker === 0xda) break;
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
      if (offset + 2 > buffer.length) break;
      const length = buffer.readUInt16BE(offset);
      if (length < 2 || offset + length > buffer.length) break;
      if (sof.has(marker) && length >= 8) {
        size = { width: buffer.readUInt16BE(offset + 5), height: buffer.readUInt16BE(offset + 3), format: "jpeg" };
        break;
      }
      offset += length;
    }
  }
  if (!size || size.width <= 0 || size.height <= 0) throw new Error("Unsupported captcha image; expected PNG or JPEG");
  return size;
}

function sliderSolution({ recognizedX, background, piece, info }) {
  const value = typeof recognizedX === "number" ? String(recognizedX) : String(recognizedX ?? "").trim();
  if (!/^\d+(?:\.\d+)?$/.test(value)) throw new Error("Invalid Yunma slider coordinate");
  const gapX = Number(value);
  if (!Number.isFinite(gapX) || gapX <= 0 || gapX >= background.width) throw new Error("Yunma slider coordinate is outside the background");
  const initialLeft = Number(info.il || 5);
  const slideScale = Number(info.ss || 1);
  if (!Number.isFinite(initialLeft) || initialLeft < 0 || !Number.isFinite(slideScale) || slideScale <= 0) {
    throw new Error("Invalid platform slider geometry");
  }
  // The platform fits the background into a 300x180 canvas but keeps the piece at native size.
  const scale = Math.min(SLIDER_CANVAS.width / background.width, SLIDER_CANVAS.height / background.height);
  const drawnWidth = Math.round(background.width * scale);
  const leftPadding = Math.round((SLIDER_CANVAS.width - drawnWidth) / 2);
  const gapLeft = leftPadding + gapX * drawnWidth / background.width;
  const travel = (SLIDER_CANVAS.width - piece.width - initialLeft) * slideScale;
  const slidePercent = (gapLeft - initialLeft) / travel;
  if (!Number.isFinite(slidePercent) || travel <= 0 || slidePercent <= 0 || slidePercent > 1) {
    throw new Error("Yunma slider coordinate is outside the platform travel range");
  }
  return { gapX, gapLeft, initialLeft, slideScale, slidePercent: Number(slidePercent.toFixed(4)) };
}

module.exports = { SLIDER_YUNMA_TYPE, isSliderCaptcha, imageDimensions, sliderSolution };
