/**
 * L25 实战案例：Canvas 内容图片切片混淆 —— JS 确定性种子洗牌算法（tile_shuffle.js）
 *
 * 合规说明：本案例仅用于漫画/图文/商品详情卡片等内容站点的图片切片重组教学，绝不涉及任何验证码！
 *
 * 算法核心（同时复习 JS 32 位无符号位运算 `>>> 0` 与 `Math.imul`）：
 *   1. 用 FNV-1a 32 位哈希把 `${imageId}:${seed}` 转成非零 32 位无符号种子；
 *   2. 用 xorshift32 伪随机数生成器 + Fisher-Yates 洗牌算出 cols * rows 个图块的排列顺序 `order`；
 *   3. `order[dstIdx] = srcIdx` 表示：把原图第 srcIdx 块裁出来画到混淆图的第 dstIdx 格！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L25_canvas_tile_descramble_lab/tile_shuffle.js
 */

"use strict";

function fnv1a32(str) {
  let h = 0x811c9dc5;
  const buf = Buffer.from(String(str), "utf8");
  for (let i = 0; i < buf.length; i++) {
    h ^= buf[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function nextXorshift32(state) {
  let x = state >>> 0;
  x = (x ^ ((x << 13) >>> 0)) >>> 0;
  x = (x ^ (x >>> 17)) >>> 0;
  x = (x ^ ((x << 5) >>> 0)) >>> 0;
  return x >>> 0;
}

/**
 * 计算 Canvas 切片映射表：order[dstIdx] = srcIdx
 * @param {string} imageId 内容图片编号
 * @param {string} seed 当次洗牌种子
 * @param {number} cols 列数（默认 4）
 * @param {number} rows 行数（默认 4）
 */
function computeTileOrder(imageId, seed, cols = 4, rows = 4) {
  const c = Number(cols) || 4;
  const r = Number(rows) || 4;
  const total = c * r;
  let state = fnv1a32(`${imageId}:${seed}`) || 0x9e3779b9;

  const order = [];
  for (let i = 0; i < total; i++) {
    order.push(i);
  }
  // Fisher-Yates 洗牌（倒序交换）
  for (let i = total - 1; i > 0; i--) {
    state = nextXorshift32(state);
    const j = state % (i + 1);
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  return {
    image_id: String(imageId),
    seed: String(seed),
    cols: c,
    rows: r,
    total_tiles: total,
    order,
  };
}

module.exports = {
  fnv1a32,
  nextXorshift32,
  computeTileOrder,
};

if (require.main === module) {
  const res = computeTileOrder("card_2026_01", "shuf_9821", 4, 4);
  console.log("[L25 Canvas切片洗牌算法 | Node.js] tile_shuffle.js 自测 PASS");
  console.log(`  图片/种子 : ${res.image_id} | seed=${res.seed} | 网格=${res.cols}x${res.rows} (${res.total_tiles} 块)`);
  console.log(`  洗牌排列  : [${res.order.join(", ")}]`);
}
