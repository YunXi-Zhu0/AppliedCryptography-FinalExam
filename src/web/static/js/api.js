/**
 * 文件名称：src/web/static/js/api.js
 * 模块职责：统一前端 API 适配层与工具函数 —— 通过 HTTP 托管时自动直连 FastAPI 真实密码学后端，本地 file:// 打开时优雅降级为演示 Mock。
 * 来源标注：[AI-Generated] + [Human-Audited & Fixed]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});
  // 当通过 FastAPI（http/https）访问时默认直连真实密码学后端；仅直接双击本地 file:// 时启用离线演示降级
  const USE_MOCK = Boolean(global.location && global.location.protocol === "file:");

  /* ======================== 通用格式化与交互工具 ======================== */
  const utils = {
    // HTML 特殊字符转义，防止动态渲染产生 XSS 风险
    escapeHtml(str) {
      return String(str == null ? "" : str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    },

    // 将长十六进制字符串缩略为「前 N 位…后 M 位」便于卡片紧凑排布
    shortHash(hex, head = 10, tail = 8) {
      if (!hex) return "--";
      const s = String(hex);
      if (s.length <= head + tail + 3) return s;
      return `${s.slice(0, head)}…${s.slice(-tail)}`;
    },

    // 高亮展示 PoW 区块哈希前导零，直观呈现工作量证明难度目标
    formatHashHtml(hex, short = true) {
      const text = short ? utils.shortHash(hex, 10, 8) : String(hex || "");
      const match = text.match(/^(0+)(.*)$/);
      if (!match) return utils.escapeHtml(text);
      return `<span class="hash-zeros">${utils.escapeHtml(match[1])}</span>${utils.escapeHtml(match[2])}`;
    },

    // 将 Unix 秒级时间戳格式化为可读本地时间
    formatTime(ts) {
      const d = new Date(Number(ts) * 1000);
      const pad = (n) => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    },

    // 轻量全局 Toast 提示条
    toast(message, tone = "info") {
      const box = document.getElementById("toast-container");
      if (!box) return;
      const item = document.createElement("div");
      item.className = `toast ${tone === "valid" ? "is-valid" : tone === "danger" ? "is-danger" : ""}`;
      item.textContent = message;
      box.appendChild(item);
      setTimeout(() => {
        item.style.opacity = "0";
        item.style.transition = "opacity 0.25s ease";
        setTimeout(() => item.remove(), 260);
      }, 2800);
    },

    // 复制文本至剪贴板
    async copyText(text, label = "内容") {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        utils.toast(`已复制${label}到剪贴板`, "valid");
      } catch (_err) {
        utils.toast("复制失败，请手动选中复制", "danger");
      }
    },
  };

  ChainLab.utils = utils;

  /* ======================== 真实 FastAPI Fetch 请求封装 ======================== */
  async function requestJson(url, options = {}) {
    const fetchOpts = {
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    };
    const resp = await fetch(url, fetchOpts);
    const contentType = resp.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const detail =
        payload && typeof payload === "object"
          ? payload.detail || JSON.stringify(payload)
          : String(payload || `请求失败 (${resp.status})`);
      throw new Error(detail);
    }
    return payload;
  }

  // 缓存最近一次从 /api/status 或 /api/mine 拿到的挖矿统计，避免多余往返
  let cachedLastMineStats = null;

  const liveApi = {
    isMockMode: () => false,

    async getStatus() {
      const data = await requestJson("/api/status");
      if (data.last_mine_stats) cachedLastMineStats = data.last_mine_stats;
      return data;
    },

    async getChain() {
      return requestJson("/api/chain");
    },

    async getBlock(blockIndex) {
      return requestJson(`/api/blocks/${encodeURIComponent(blockIndex)}`);
    },

    async validateChain() {
      return requestJson("/api/chain/validate");
    },

    async resetChain() {
      const res = await requestJson("/api/chain/reset", { method: "POST" });
      if (res.status && res.status.last_mine_stats) {
        cachedLastMineStats = res.status.last_mine_stats;
      }
      return res;
    },

    async exportChainJson() {
      const data = await requestJson("/api/chain/export");
      return JSON.stringify(data, null, 2);
    },

    async importChainJson(snapshotStr) {
      return requestJson("/api/chain/import", {
        method: "POST",
        body: JSON.stringify({ snapshot: snapshotStr }),
      });
    },

    async getBlockMerkle(blockIndex) {
      return requestJson(`/api/blocks/${encodeURIComponent(blockIndex)}/merkle`);
    },

    async getMerkleProof(blockIndex, txIndex) {
      return requestJson(
        `/api/blocks/${encodeURIComponent(blockIndex)}/merkle/proof/${encodeURIComponent(txIndex)}`
      );
    },

    async verifyMerkleProof({ tx_id, proof, expected_root, tamper_demo = false }) {
      return requestJson("/api/merkle/verify", {
        method: "POST",
        body: JSON.stringify({ tx_id, proof, expected_root, tamper_demo }),
      });
    },

    async getWallets() {
      return requestJson("/api/wallets");
    },

    async createWallet(customLabel) {
      return requestJson("/api/wallets", {
        method: "POST",
        body: JSON.stringify(customLabel ? { label: customLabel } : {}),
      });
    },

    async getMempool() {
      return requestJson("/api/mempool");
    },

    async getLastMineStats() {
      if (cachedLastMineStats) return cachedLastMineStats;
      const status = await liveApi.getStatus();
      return status.last_mine_stats || null;
    },

    async submitTransaction({ sender, recipient, amount }) {
      return requestJson("/api/transactions", {
        method: "POST",
        body: JSON.stringify({ sender, recipient, amount }),
      });
    },

    async setDifficulty({ difficulty, dynamic_difficulty }) {
      const body = {};
      if (difficulty !== undefined) body.difficulty = Number(difficulty);
      if (dynamic_difficulty !== undefined) body.dynamic_difficulty = Boolean(dynamic_difficulty);
      return requestJson("/api/difficulty", {
        method: "PUT",
        body: JSON.stringify(body),
      });
    },

    async mineBlock({ miner_address }) {
      const res = await requestJson("/api/mine", {
        method: "POST",
        body: JSON.stringify({ miner_address }),
      });
      if (res.stats) cachedLastMineStats = res.stats;
      return res;
    },

    async runTamperSimulation({ block_index = 1, new_amount = 9999, apply_to_live_chain = false }) {
      return requestJson("/api/security/tamper", {
        method: "POST",
        body: JSON.stringify({
          block_index: Number(block_index),
          new_amount: Number(new_amount),
          apply_to_live_chain: Boolean(apply_to_live_chain),
          compare_both: true,
        }),
      });
    },

    async runAttack51Simulation({ attacker_hashrate = 65, min_confirmations = 6, checkpoint_height = 2 }) {
      return requestJson("/api/security/attack-51", {
        method: "POST",
        body: JSON.stringify({
          attacker_hashrate: Number(attacker_hashrate),
          min_confirmations: Number(min_confirmations),
          checkpoint_height: Number(checkpoint_height),
          compare_both: true,
        }),
      });
    },

    async runDoubleSpendSimulation({ amount = 80 }) {
      return requestJson("/api/security/double-spend", {
        method: "POST",
        body: JSON.stringify({
          amount: Number(amount),
          compare_both: true,
        }),
      });
    },

    async runTimestampSimulation({ mode = "past" }) {
      return requestJson("/api/security/timestamp-attack", {
        method: "POST",
        body: JSON.stringify({
          mode,
          compare_both: true,
        }),
      });
    },

    async getAiReport() {
      return requestJson("/api/security/ai-report");
    },
  };

  /* ======================== 离线 file:// 降级轻量提示（引导启动 FastAPI） ======================== */
  const offlineFallbackApi = new Proxy(
    { isMockMode: () => true },
    {
      get(target, prop) {
        if (prop in target) return target[prop];
        return async () => {
          throw new Error("当前以本地 file:// 方式打开，请运行 python src/run.py 后访问 http://127.0.0.1:8000/");
        };
      },
    }
  );

  ChainLab.api = USE_MOCK ? offlineFallbackApi : liveApi;
})(window);
