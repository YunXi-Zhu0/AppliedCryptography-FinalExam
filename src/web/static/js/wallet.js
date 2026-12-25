/**
 * 文件名称：src/web/static/js/wallet.js
 * 模块职责：钱包与交易面板 —— ECDSA 钱包卡片、签名转账签发、PoW 挖矿控制与 Mempool 队列
 * 来源标注：[AI-Generated]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});
  const revealedPrivKeys = new Set();

  // 渲染钱包账户卡片网格
  function renderWallets(wallets) {
    const grid = document.getElementById("wallet-grid");
    if (!grid) return;
    const { escapeHtml, shortHash } = ChainLab.utils;

    grid.innerHTML = wallets
      .map((w) => {
        const isShown = revealedPrivKeys.has(w.address);
        const privDisplay = isShown ? shortHash(w.private_key, 10, 6) : "••••••••••••••••";
        return `
          <article class="wallet-card">
            <div class="wallet-card-top">
              <span class="wallet-name">${escapeHtml(w.label)}</span>
              <span class="wallet-balance mono">${w.balance.toFixed(2)} BC</span>
            </div>
            <div class="wallet-field">
              <span class="wallet-field-label">钱包地址</span>
              <span class="hash-pill" data-copy="${escapeHtml(w.address)}" data-copy-label="钱包地址" title="${escapeHtml(w.address)}">
                ${escapeHtml(shortHash(w.address, 10, 6))}
              </span>
            </div>
            <div class="wallet-field">
              <span class="wallet-field-label">SECP256k1 公钥</span>
              <span class="hash-pill" data-copy="${escapeHtml(w.public_key)}" data-copy-label="公钥" title="${escapeHtml(w.public_key)}">
                ${escapeHtml(shortHash(w.public_key, 10, 6))}
              </span>
            </div>
            <div class="wallet-field">
              <span class="wallet-field-label">私钥（脱敏）</span>
              <span class="wallet-priv-wrap">
                <code class="mono" style="font-size:11.5px;color:var(--text-secondary)">${escapeHtml(privDisplay)}</code>
                <button class="btn btn-secondary btn-sm" type="button" data-toggle-priv="${escapeHtml(w.address)}">
                  ${isShown ? "隐藏" : "显示"}
                </button>
              </span>
            </div>
            <div class="wallet-nonce-bar mono">
              <span>已确认 Nonce: <strong>${w.confirmed_nonce}</strong></span>
              <span>待定 Nonce: <strong>${w.pending_nonce}</strong></span>
            </div>
          </article>
        `;
      })
      .join("");

    // 绑定私钥脱敏显隐切换
    grid.querySelectorAll("[data-toggle-priv]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const addr = btn.getAttribute("data-toggle-priv");
        if (revealedPrivKeys.has(addr)) revealedPrivKeys.delete(addr);
        else revealedPrivKeys.add(addr);
        walletView.render();
      });
    });
  }

  // 同步填充转账发送方/接收方与矿工下拉选项
  function syncSelectOptions(wallets) {
    const senderSel = document.getElementById("tx-sender");
    const recSel = document.getElementById("tx-recipient");
    const minerSel = document.getElementById("mine-miner");
    if (!senderSel || !recSel || !minerSel) return;

    const prevSender = senderSel.value;
    const prevRec = recSel.value;
    const prevMiner = minerSel.value;

    const opts = wallets
      .map((w) => `<option value="${ChainLab.utils.escapeHtml(w.address)}">${ChainLab.utils.escapeHtml(w.label)}（余额 ${w.balance.toFixed(2)} BC）</option>`)
      .join("");

    senderSel.innerHTML = opts;
    recSel.innerHTML = opts;
    minerSel.innerHTML = opts;

    if (prevSender && wallets.some((w) => w.address === prevSender)) senderSel.value = prevSender;
    if (prevRec && wallets.some((w) => w.address === prevRec)) recSel.value = prevRec;
    else if (wallets.length > 1) recSel.value = wallets[1].address;

    if (prevMiner && wallets.some((w) => w.address === prevMiner)) minerSel.value = prevMiner;
    else if (wallets.length > 0) minerSel.value = wallets[wallets.length - 1].address;
  }

  // 渲染 Mempool 待打包交易池表格
  function renderMempool(mempool) {
    const tbody = document.getElementById("mempool-tbody");
    const hint = document.getElementById("mempool-count-hint");
    if (!tbody) return;
    const { escapeHtml, shortHash, formatTime } = ChainLab.utils;

    hint.textContent = `${mempool.length} 笔待打包交易`;
    if (mempool.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">当前交易池为空 — 可在上方发起签名转账，或直接执行空块挖矿获取 Coinbase 奖励。</td></tr>`;
      return;
    }

    tbody.innerHTML = mempool
      .map(
        (tx) => `
        <tr>
          <td><span class="hash-pill" data-copy="${escapeHtml(tx.tx_id)}" data-copy-label="交易哈希">${escapeHtml(shortHash(tx.tx_id, 10, 6))}</span></td>
          <td><strong>${escapeHtml(tx.sender_label)}</strong> → ${escapeHtml(tx.recipient_label)}</td>
          <td class="mono" style="font-weight:700;color:var(--accent-primary)">${tx.amount.toFixed(2)} BC</td>
          <td class="mono">#${tx.nonce}</td>
          <td><span class="status-badge is-valid">ECDSA 验签通过</span></td>
          <td class="mono" style="color:var(--text-muted)">${formatTime(tx.timestamp)}</td>
        </tr>
      `
      )
      .join("");
  }

  // 刷新 PoW 难度指示器与最近一次挖矿仪表盘
  function renderMineStats(status, stats) {
    document.querySelectorAll("#difficulty-picker .seg-btn").forEach((btn) => {
      btn.classList.toggle("is-active", Number(btn.getAttribute("data-diff")) === status.difficulty);
    });
    const dynToggle = document.getElementById("toggle-dynamic-diff");
    if (dynToggle) dynToggle.checked = Boolean(status.dynamic_difficulty);

    if (stats) {
      document.getElementById("mine-time-ms").textContent = `${stats.mining_time_ms} ms`;
      document.getElementById("mine-attempts").textContent = Number(stats.hash_attempts).toLocaleString();
      document.getElementById("mine-nonce").textContent = stats.nonce;
      document.getElementById("mine-hash").innerHTML = ChainLab.utils.formatHashHtml(stats.hash, true);
    }
  }

  const walletView = {
    async render() {
      const [wallets, mempool, status, stats] = await Promise.all([
        ChainLab.api.getWallets(),
        ChainLab.api.getMempool(),
        ChainLab.api.getStatus(),
        ChainLab.api.getLastMineStats(),
      ]);
      renderWallets(wallets);
      syncSelectOptions(wallets);
      renderMempool(mempool);
      renderMineStats(status, stats);
    },

    bindEvents() {
      // 一键创建新 ECDSA 钱包
      document.getElementById("btn-create-wallet").addEventListener("click", async () => {
        const w = await ChainLab.api.createWallet();
        await ChainLab.refreshAll();
        ChainLab.utils.toast(`已创建 SECP256k1 钱包：${w.label}（可通过转账或挖矿获取余额）`, "valid");
      });

      // 提交签名转账至 Mempool
      document.getElementById("tx-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const sender = document.getElementById("tx-sender").value;
        const recipient = document.getElementById("tx-recipient").value;
        const amount = document.getElementById("tx-amount").value;
        try {
          const tx = await ChainLab.api.submitTransaction({ sender, recipient, amount });
          const preview = document.getElementById("tx-signature-preview");
          preview.classList.remove("is-hidden");
          preview.innerHTML = `
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong style="color:var(--accent-primary)">签名交易已入池（Nonce = ${tx.nonce}）</strong>
              <span class="status-badge is-valid">六重入池校验通过</span>
            </div>
            <div class="mono" style="word-break:break-all"><span style="color:var(--text-muted)">TxID：</span>${ChainLab.utils.escapeHtml(tx.tx_id)}</div>
            <div class="mono" style="word-break:break-all"><span style="color:var(--text-muted)">ECDSA 签名：</span>${ChainLab.utils.escapeHtml(tx.signature.slice(0, 72))}…</div>
          `;
          await ChainLab.refreshAll();
          ChainLab.utils.toast(`交易已签名并进入 Mempool（${tx.amount.toFixed(2)} BC）`, "valid");
        } catch (err) {
          ChainLab.utils.toast(err.message || "交易提交失败", "danger");
        }
      });

      // PoW 难度调节
      document.querySelectorAll("#difficulty-picker .seg-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const diff = Number(btn.getAttribute("data-diff"));
          await ChainLab.api.setDifficulty({ difficulty: diff });
          await ChainLab.refreshAll();
          ChainLab.utils.toast(`PoW 挖矿难度已调整为 d = ${diff}`, "info");
        });
      });

      // 动态难度调节开关
      document.getElementById("toggle-dynamic-diff").addEventListener("change", async (ev) => {
        await ChainLab.api.setDifficulty({ dynamic_difficulty: ev.target.checked });
        ChainLab.utils.toast(ev.target.checked ? "已开启模拟动态难度调节" : "已切换为手动固定难度", "info");
      });

      // 执行 PoW 挖矿（高难度时提供按钮加载态提示）
      document.getElementById("btn-mine-block").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        const minerAddr = document.getElementById("mine-miner").value;
        btn.disabled = true;
        const origText = btn.textContent;
        btn.textContent = "正在求解 PoW 工作量证明...";
        try {
          const { block, stats } = await ChainLab.api.mineBlock({ miner_address: minerAddr });
          await ChainLab.refreshAll();
          ChainLab.utils.toast(
            `新区块 #${block.header.index} 出块成功！耗时 ${stats.mining_time_ms} ms，尝试 ${stats.hash_attempts} 次`,
            "valid"
          );
        } catch (err) {
          ChainLab.utils.toast(err.message || "PoW 挖矿失败", "danger");
        } finally {
          btn.disabled = false;
          btn.textContent = origText;
        }
      });
    },
  };

  ChainLab.walletView = walletView;
})(window);
