/**
 * 文件名称：src/web/static/js/main.js
 * 模块职责：控制台主入口 —— 标签页切换路由、全局状态指标条刷新、浅/深色主题切换与复制代理
 * 来源标注：[AI-Generated]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});

  // 刷新顶部实时状态指标条（KPI Strip）
  async function refreshKpiStrip() {
    const status = await ChainLab.api.getStatus();
    document.getElementById("kpi-height").textContent = `#${status.height} (${status.block_count} 块)`;
    document.getElementById("kpi-difficulty").textContent = `d = ${status.difficulty}${status.dynamic_difficulty ? " (动态)" : ""}`;
    document.getElementById("kpi-mempool").textContent = `${status.mempool_count} 笔待打包`;
    document.getElementById("kpi-wallets").textContent = `${status.wallet_count} 个账户`;

    const tipEl = document.getElementById("kpi-tip-hash");
    tipEl.innerHTML = ChainLab.utils.formatHashHtml(status.tip_hash, true);
    tipEl.title = status.tip_hash;

    const integrityEl = document.getElementById("kpi-integrity");
    if (status.is_valid) {
      integrityEl.className = "status-badge is-valid";
      integrityEl.textContent = "● 全链校验完整";
    } else {
      integrityEl.className = "status-badge is-danger";
      integrityEl.textContent = `● 区块 #${status.broken_index} 起受损`;
    }
  }

  // 全局刷新入口（变更链状态后同步更新 KPI 与浏览器/钱包视图）
  ChainLab.refreshAll = async function () {
    await refreshKpiStrip();
    await Promise.all([ChainLab.explorer.render(), ChainLab.walletView.render()]);
  };

  // 初始化四大标签页切换逻辑
  function initTabs() {
    const tabs = document.querySelectorAll(".nav-tab");
    const panels = document.querySelectorAll(".view-panel");

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const target = tab.getAttribute("data-tab");
        tabs.forEach((t) => {
          const active = t === tab;
          t.classList.toggle("is-active", active);
          t.setAttribute("aria-selected", active ? "true" : "false");
        });
        panels.forEach((panel) => {
          panel.classList.toggle("is-active", panel.id === `view-${target}`);
        });
      });
    });
  }

  // 初始化浅色 / 深色主题切换（默认浅色以适配论文与答辩截图）
  function initThemeToggle() {
    const html = document.documentElement;
    const btn = document.getElementById("theme-toggle-btn");
    const sun = document.getElementById("theme-icon-sun");
    const moon = document.getElementById("theme-icon-moon");

    const applyTheme = (theme) => {
      html.setAttribute("data-theme", theme);
      sun.classList.toggle("is-hidden", theme === "dark");
      moon.classList.toggle("is-hidden", theme !== "dark");
      try {
        localStorage.setItem("chainlab-theme", theme);
      } catch (_e) {
        // 忽略隐私模式或本地存储受限场景
      }
    };

    try {
      const saved = localStorage.getItem("chainlab-theme");
      if (saved === "dark" || saved === "light") applyTheme(saved);
    } catch (_e) {
      // 默认使用 light
    }

    btn.addEventListener("click", () => {
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    });
  }

  // 全局事件代理：点击任意带 data-copy 属性的哈希胶囊即可复制全文
  function initCopyDelegation() {
    document.addEventListener("click", (ev) => {
      const pill = ev.target.closest("[data-copy]");
      if (!pill) return;
      ev.stopPropagation();
      const val = pill.getAttribute("data-copy");
      const label = pill.getAttribute("data-copy-label") || "哈希值";
      ChainLab.utils.copyText(val, label);
    });
  }

  // 页面加载完成统一启动
  document.addEventListener("DOMContentLoaded", async () => {
    initTabs();
    initThemeToggle();
    initCopyDelegation();

    // 按当前连接模式更新顶栏状态胶囊
    const modePill = document.getElementById("mode-pill");
    if (modePill && ChainLab.api.isMockMode()) {
      modePill.classList.remove("is-live");
      modePill.innerHTML = `<span class="dot"></span>需启动 FastAPI 服务`;
    }

    ChainLab.explorer.bindEvents();
    ChainLab.walletView.bindEvents();
    ChainLab.securityView.bindEvents();

    try {
      await ChainLab.refreshAll();
      await ChainLab.securityView.render();
      await ChainLab.aiReportView.render();
    } catch (err) {
      ChainLab.utils.toast(err.message || "后端接口连接失败，请确认已运行 python src/run.py", "danger");
    }
  });
})(window);
