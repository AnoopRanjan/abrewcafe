/* Pure-JavaScript QR Code SVG Generator (Versions 1-6, ECC Level M, Byte Mode) */
(function (global) {
  "use strict";

  const VERSION_INFO = {
    1: { size: 21, totalCw: 26, eccCw: 10, blocks: [[1, 16]], align: [] },
    2: { size: 25, totalCw: 44, eccCw: 16, blocks: [[1, 28]], align: [6, 18] },
    3: { size: 29, totalCw: 70, eccCw: 26, blocks: [[1, 44]], align: [6, 22] },
    4: { size: 33, totalCw: 100, eccCw: 36, blocks: [[2, 32]], align: [6, 26] },
    5: { size: 37, totalCw: 134, eccCw: 48, blocks: [[2, 43]], align: [6, 30] },
    6: { size: 41, totalCw: 172, eccCw: 64, blocks: [[4, 27]], align: [6, 34] },
  };

  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGenPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const root = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], root);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, eccLen) {
    const gen = rsGenPoly(eccLen);
    const res = data.concat(new Array(eccLen).fill(0));
    for (let i = 0; i < data.length; i++) {
      const factor = res[i];
      if (factor !== 0) {
        for (let j = 0; j < gen.length; j++) {
          res[i + j] ^= gfMul(gen[j], factor);
        }
      }
    }
    return res.slice(data.length);
  }

  function toUtf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return Array.from(new TextEncoder().encode(str));
    }
    const bytes = [];
    for (let i = 0; i < str.length; i++) {
      bytes.push(str.charCodeAt(i) & 0xff);
    }
    return bytes;
  }

  function selectVersion(len) {
    for (let v = 1; v <= 6; v++) {
      const info = VERSION_INFO[v];
      const dataCw = info.blocks.reduce((acc, [c, w]) => acc + c * w, 0);
      if (4 + 8 + len * 8 <= dataCw * 8) return v;
    }
    return 6;
  }

  function encodeData(payload, version) {
    const info = VERSION_INFO[version];
    const dataCw = info.blocks.reduce((acc, [c, w]) => acc + c * w, 0);
    const maxBytes = dataCw;
    const clipped = payload.slice(0, Math.max(1, maxBytes - 2));
    const bits = [];

    function pushBits(val, len) {
      for (let s = len - 1; s >= 0; s--) bits.push((val >> s) & 1);
    }

    pushBits(0b0100, 4);
    pushBits(clipped.length, 8);
    clipped.forEach((b) => pushBits(b, 8));

    const maxBits = dataCw * 8;
    pushBits(0, Math.min(4, maxBits - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);

    const codewords = [];
    for (let i = 0; i < bits.length; i += 8) {
      let bv = 0;
      for (let k = 0; k < 8; k++) bv = (bv << 1) | bits[i + k];
      codewords.push(bv);
    }

    const pad = [0xec, 0x11];
    let pIdx = 0;
    while (codewords.length < dataCw) {
      codewords.push(pad[pIdx % 2]);
      pIdx++;
    }

    const dataBlocks = [];
    const eccBlocks = [];
    const numBlocks = info.blocks.reduce((a, [c]) => a + c, 0);
    const eccPerBlock = Math.floor(info.eccCw / numBlocks);
    let pos = 0;
    for (const [count, cwLen] of info.blocks) {
      for (let i = 0; i < count; i++) {
        const blk = codewords.slice(pos, pos + cwLen);
        pos += cwLen;
        dataBlocks.push(blk);
        eccBlocks.push(rsRemainder(blk, eccPerBlock));
      }
    }

    const out = [];
    const maxD = Math.max(...dataBlocks.map((b) => b.length));
    for (let i = 0; i < maxD; i++) {
      for (const b of dataBlocks) if (i < b.length) out.push(b[i]);
    }
    for (let i = 0; i < eccPerBlock; i++) {
      for (const e of eccBlocks) out.push(e[i]);
    }
    return out;
  }

  function drawFinder(grid, reserved, r, c) {
    const size = grid.length;
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const rr = r + dr;
        const cc = c + dc;
        if (rr >= 0 && rr < size && cc >= 0 && cc < size) {
          reserved[rr][cc] = true;
          if (dr === -1 || dr === 7 || dc === -1 || dc === 7) {
            grid[rr][cc] = 0;
          } else if (
            dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
          ) {
            grid[rr][cc] = 1;
          } else {
            grid[rr][cc] = 0;
          }
        }
      }
    }
  }

  function drawAlignment(grid, reserved, r, c) {
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const rr = r + dr;
        const cc = c + dc;
        reserved[rr][cc] = true;
        grid[rr][cc] = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0) ? 1 : 0;
      }
    }
  }

  function buildBase(version) {
    const info = VERSION_INFO[version];
    const size = info.size;
    const grid = Array.from({ length: size }, () => new Array(size).fill(0));
    const reserved = Array.from({ length: size }, () => new Array(size).fill(false));

    drawFinder(grid, reserved, 0, 0);
    drawFinder(grid, reserved, 0, size - 7);
    drawFinder(grid, reserved, size - 7, 0);

    for (let i = 8; i < size - 8; i++) {
      reserved[6][i] = true;
      reserved[i][6] = true;
      const v = i % 2 === 0 ? 1 : 0;
      grid[6][i] = v;
      grid[i][6] = v;
    }

    for (const r of info.align) {
      for (const c of info.align) {
        if (!reserved[r][c]) drawAlignment(grid, reserved, r, c);
      }
    }

    reserved[4 * version + 9][8] = true;
    grid[4 * version + 9][8] = 1;

    for (let i = 0; i < 9; i++) {
      if (i !== 6) {
        reserved[8][i] = true;
        reserved[i][8] = true;
      }
    }
    for (let i = size - 8; i < size; i++) {
      reserved[8][i] = true;
      reserved[i][8] = true;
    }

    return { grid, reserved };
  }

  function placeCodewords(grid, reserved, codewords) {
    const size = grid.length;
    const bits = [];
    for (const cw of codewords) {
      for (let s = 7; s >= 0; s--) bits.push((cw >> s) & 1);
    }
    let idx = 0;
    let col = size - 1;
    let upward = true;
    while (col > 0) {
      if (col === 6) col--;
      for (let step = 0; step < size; step++) {
        const row = upward ? size - 1 - step : step;
        for (const dc of [0, -1]) {
          const c = col + dc;
          if (!reserved[row][c]) {
            grid[row][c] = idx < bits.length ? bits[idx++] : 0;
          }
        }
      }
      col -= 2;
      upward = !upward;
    }
  }

  function formatBits(maskId) {
    const data = maskId;
    let rem = data << 10;
    const gen = 0b10100110111;
    for (let s = 14; s >= 10; s--) {
      if (rem & (1 << s)) rem ^= gen << (s - 10);
    }
    return ((data << 10) | rem) ^ 0b101010000010010;
  }

  function applyMask(baseGrid, reserved, maskId) {
    const size = baseGrid.length;
    const out = Array.from({ length: size }, () => new Array(size).fill(0));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        let val = baseGrid[r][c];
        if (!reserved[r][c]) {
          let inv = false;
          if (maskId === 0) inv = (r + c) % 2 === 0;
          else if (maskId === 1) inv = r % 2 === 0;
          else if (maskId === 2) inv = c % 3 === 0;
          else if (maskId === 3) inv = (r + c) % 3 === 0;
          else if (maskId === 4) inv = (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
          else if (maskId === 5) inv = ((r * c) % 2) + ((r * c) % 3) === 0;
          else if (maskId === 6) inv = (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
          else if (maskId === 7) inv = (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
          if (inv) val ^= 1;
        }
        out[r][c] = val;
      }
    }

    const fmt = formatBits(maskId);
    const bits = [];
    for (let i = 14; i >= 0; i--) bits.push((fmt >> i) & 1);

    const hCoords = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    ];
    for (let i = 0; i < 7; i++) hCoords.push([8, size - 7 + i]);

    const vCoords = [];
    for (let i = 0; i < 7; i++) vCoords.push([size - 1 - i, 8]);
    vCoords.push([8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]);

    hCoords.forEach(([r, c], i) => { out[r][c] = bits[i]; });
    vCoords.forEach(([r, c], i) => { if (i !== 7) out[r][c] = bits[i]; });
    return out;
  }

  function penalty(mat) {
    const n = mat.length;
    let score = 0;
    for (let r = 0; r < n; r++) {
      let run = 1;
      for (let c = 1; c < n; c++) {
        if (mat[r][c] === mat[r][c - 1]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (let c = 0; c < n; c++) {
      let run = 1;
      for (let r = 1; r < n; r++) {
        if (mat[r][c] === mat[r - 1][c]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (let r = 0; r < n - 1; r++) {
      for (let c = 0; c < n - 1; c++) {
        const v = mat[r][c];
        if (mat[r][c + 1] === v && mat[r + 1][c] === v && mat[r + 1][c + 1] === v) score += 3;
      }
    }
    return score;
  }

  function generateQrSvg(text, darkColor = "#282C3F", lightColor = "#FFFFFF", quiet = 3) {
    const payload = toUtf8Bytes(String(text || "https://www.swiggy.com"));
    const version = selectVersion(payload.length);
    const cw = encodeData(payload, version);
    const { grid, reserved } = buildBase(version);
    placeCodewords(grid, reserved, cw);

    let best = null;
    let bestScore = Infinity;
    for (let m = 0; m < 8; m++) {
      const cand = applyMask(grid, reserved, m);
      const sc = penalty(cand);
      if (sc < bestScore) {
        bestScore = sc;
        best = cand;
      }
    }

    const size = best.length;
    const total = size + quiet * 2;
    let d = "";
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (best[r][c]) {
          d += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }
    return (
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges">` +
      `<rect width="${total}" height="${total}" fill="${lightColor}"/>` +
      `<path d="${d}" fill="${darkColor}"/></svg>`
    );
  }

  global.ABrewQR = { generateQrSvg };
})(window);
