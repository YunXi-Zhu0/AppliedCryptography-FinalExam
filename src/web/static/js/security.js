/**
 * 文件名称：src/web/static/js/security.js
 * 模块职责：攻防演练控制台 —— 4 类攻击参数配置与「防御关闭 vs 防御开启」双栏可视化对照
 * 来源标注：[AI-Generated]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});

  const secState = {
    activeAttack: "tamper",
    params: {
      tamper: { block_index: 1, new_amount: 9999, apply_to_live_chain: false },
      attack51: { attacker_hashrate: 65, min_confirmations: 6, checkpoint_height: 2 },
      double_spend: { amount: 80 },
      timestamp: { mode: "past" },
    },
  };

  // 按当前攻击类型动态渲染参数栏
  function renderParamsBar() {
    const bar = document.getElementById("attack-params-bar");
    if (!bar) return;

    const a = secState.activeAttack;
    const p = secState.params[a];

    if (a === "tamper") {
      bar.innerHTML = `
        <label class="param-inline">目标历史区块高度
          <input id="p-tamper-idx" class="input mono" type="number" min="1" max="10" value="${p.block_index}" style="width:72px" />
        </label>
        <label class="param-inline">恶意篡改交易金额
          <input id="p-tamper-amt" class="input mono" type="number" min="1" value="${p.new_amount}" style="width:105px" />
        </label>
        <label class="switch-inline">
          <input id="p-tamper-live" type="checkbox" ${p.apply_to_live_chain ? "checked" : ""} />
          <span>同步作用于展示链（切回区块浏览器观察红色断链）</span>
        </label>
      `;
    } else if (a === "attack51") {
      bar.innerHTML = `
        <label class="param-inline">攻击者算力占比 (%)
          <input id="p-51-hr" class="input mono" type="number" min="51" max="90" value="${p.attacker_hashrate}" style="width:76px" />
        </label>
        <label class="param-inline">最小确认数阈值
          <input id="p-51-conf" class="input mono" type="number" min="2" max="12" value="${p.min_confirmations}" style="width:72px" />
        </label>
        <label class="param-inline">关键检查点高度
          <input id="p-51-cp" class="input mono" type="number" min="1" max="6" value="${p.checkpoint_height}" style="width:72px" />
        </label>
      `;
    } else if (a === "double_spend") {
      bar.innerHTML = `
        <label class="param-inline">双花测试金额（账户总余额 100.00 BC）
          <input id="p-ds-amt" class="input mono" type="number" min="55" max="100" value="${p.amount}" style="width:96px" />
        </label>
        <span class="card-hint">同一发送方连续向 Bob 与 Charlie 发起同 Nonce 冲突转账，对比池锁与 Nonce 拦截效果。</span>
      `;
    } else {
      bar.innerHTML = `
        <label class="param-inline">恶意时间戳方向
          <select id="p-ts-mode" class="input">
            <option value="past" ${p.mode === "past" ? "selected" : ""}>极端过去时间（企图压低难度）</option>
            <option value="future" ${p.mode === "future" ? "selected" : ""}>极端未来时间（超出 +2h 漂移上限）</option>
          </select>
        </label>
        <span class="card-hint">对比关闭校验与启用 MTP（中位时间过去值）+ 最大未来漂移限制的判定结果。</span>
      `;
    }
  }

  // 收集当前参数栏输入值
  function readCurrentParams() {
    const a = secState.activeAttack;
    if (a === "tamper") {
      secState.params.tamper = {
        block_index: Number(document.getElementById("p-tamper-idx")?.value || 1),
        new_amount: Number(document.getElementById("p-tamper-amt")?.value || 9999),
        apply_to_live_chain: Boolean(document.getElementById("p-tamper-live")?.checked),
      };
    } else if (a === "attack51") {
      secState.params.attack51 = {
        attacker_hashrate: Number(document.getElementById("p-51-hr")?.value || 65),
        min_confirmations: Number(document.getElementById("p-51-conf")?.value || 6),
        checkpoint_height: Number(document.getElementById("p-51-cp")?.value || 2),
      };
    } else if (a === "double_spend") {
      secState.params.double_spend = {
        amount: Number(document.getElementById("p-ds-amt")?.value || 80),
      };
    } else {
      secState.params.timestamp = {
        mode: document.getElementById("p-ts-mode")?.value || "past",
      };
    }
    return secState.params[a];
  }

  // 构建逐字符雪崩对比 HTML
  function buildAvalancheDiffHtml(origHex, newHex) {
    let html = "";
    for (let i = 0; i < newHex.length; i++) {
      const same = origHex[i] === newHex[i];
      html += `<span class="${same ? "ch-same" : "ch-diff"}">${ChainLab.utils.escapeHtml(newHex[i])}</span>`;
    }
    return html;
  }

  // 生成 51% 算力攻击双轨分叉链原生 SVG
  function buildForkSvg(data, defended) {
    const nodesHonest = [0, 1, 2, 3, 4];
    const nodesEvil = [2, 3, 4, 5, 6];
    const xOf = (idx) => 34 + idx * 66;

    let svg = `<svg viewBox="0 0 470 136" style="width:100%;height:136px;display:block" role="img" aria-label="分叉链对比图">`;
    // 诚实链连线与节点
    svg += `<text x="6" y="42" font-size="10.5" font-weight="700" fill="var(--status-valid)">诚实链</text>`;
    nodesHonest.forEach((h, i) => {
      const x = xOf(h) + 32;
      if (i > 0) {
        svg += `<line x1="${xOf(nodesHonest[i - 1]) + 52}" y1="38" x2="${x - 20}" y2="38" stroke="var(--status-valid)" stroke-width="2" />`;
      }
      const faded = !defended && h > data.fork_height;
      svg += `<rect x="${x - 20}" y="25" width="40" height="26" rx="5" fill="${faded ? "var(--bg-surface)" : "var(--status-valid-bg)"}" stroke="var(--status-valid)" stroke-dasharray="${faded ? "3 2" : "none"}" stroke-width="1.6" />`;
      svg += `<text x="${x}" y="42" text-anchor="middle" font-size="11" font-family="var(--font-mono)" fill="var(--text-primary)">#${h}</text>`;
    });

    // Checkpoint 防线（仅防御开启侧高亮）
    if (defended) {
      const cpX = xOf(data.checkpoint_height) + 32;
      svg += `<line x1="${cpX}" y1="16" x2="${cpX}" y2="124" stroke="var(--accent-primary)" stroke-width="1.8" stroke-dasharray="4 3" />`;
      svg += `<text x="${cpX + 5}" y="14" font-size="10" font-weight="700" fill="var(--accent-primary)">Checkpoint #${data.checkpoint_height}</text>`;
    }

    // 攻击私有分叉链
    svg += `<text x="6" y="100" font-size="10.5" font-weight="700" fill="var(--status-danger)">攻击链</text>`;
    const forkX = xOf(data.fork_height) + 32;
    svg += `<path d="M ${forkX} 51 C ${forkX} 82, ${xOf(2) + 12} 96, ${xOf(2) + 12} 96" fill="none" stroke="var(--status-danger)" stroke-width="2" stroke-dasharray="${defended ? "4 3" : "none"}" />`;

    nodesEvil.forEach((h, i) => {
      const x = xOf(h) + 32;
      if (i > 0) {
        svg += `<line x1="${xOf(nodesEvil[i - 1]) + 52}" y1="96" x2="${x - 20}" y2="96" stroke="var(--status-danger)" stroke-width="2" stroke-dasharray="${defended ? "4 3" : "none"}" />`;
      }
      svg += `<rect x="${x - 20}" y="83" width="40" height="26" rx="5" fill="${defended ? "var(--bg-surface)" : "var(--status-danger-bg)"}" stroke="var(--status-danger)" stroke-width="1.6" />`;
      svg += `<text x="${x}" y="100" text-anchor="middle" font-size="11" font-family="var(--font-mono)" fill="var(--status-danger)">#${h}'</text>`;
    });

    svg += `<text x="462" y="128" text-anchor="end" font-size="10.5" font-weight="700" fill="${defended ? "var(--status-valid)" : "var(--status-danger)"}">${defended ? "已拒绝私有链重组 · 诚实主链锁定" : "私有链更长 · 触发主链 Reorg 覆盖"}</text>`;
    svg += `</svg>`;
    return svg;
  }

  // 按攻击类型构建专属可视化区 HTML
  function buildVisualHtml(data, defended) {
    const { escapeHtml, shortHash, formatTime } = ChainLab.utils;

    if (data.attack_type === "tamper") {
      if (!defended) {
        return `
          <div class="avalanche-row">
            <div class="avalanche-label">区块 #${data.block_index} 交易金额被直接改写（未重算校验哈希）</div>
            <div class="avalanche-hash">原金额：${Number(data.orig_amount).toFixed(2)} BC  →  伪造金额：<strong style="color:var(--status-danger)">${Number(data.new_amount).toFixed(2)} BC</strong></div>
          </div>
          <div class="avalanche-label">账本展示旧哈希（伪装有效，未发现数据失真）：</div>
          <div class="avalanche-hash">${escapeHtml(data.orig_hash)}</div>
        `;
      }
      return `
        <div class="avalanche-row">
          <div class="avalanche-label">原始合法区块头哈希</div>
          <div class="avalanche-hash">${escapeHtml(data.orig_hash)}</div>
        </div>
        <div class="avalanche-row">
          <div class="avalanche-label">篡改后重算哈希（红字为雪崩翻转位）</div>
          <div class="avalanche-hash">${buildAvalancheDiffHtml(data.orig_hash, data.new_hash)}</div>
        </div>
        <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--text-secondary)">
          <span>SHA-256 汉明距离：<strong>${data.avalanche.diff_bits} / ${data.avalanche.total_bits} bit</strong></span>
          <strong style="color:var(--status-danger)">差异率 ${data.avalanche.ratio_pct}%</strong>
        </div>
        <div class="progress-track"><div class="progress-fill is-danger" style="width:${data.avalanche.ratio_pct}%"></div></div>
      `;
    }

    if (data.attack_type === "attack51") {
      return buildForkSvg(data, defended);
    }

    if (data.attack_type === "double_spend") {
      const lockedPct = Math.min(100, Math.round((data.amount / data.balance) * 100));
      return `
        <div class="ds-pair">
          <div class="ds-card is-ok">
            <div style="font-weight:700;margin-bottom:3px">Tx1 → ${escapeHtml(data.tx1.to)}</div>
            <div class="mono">金额：${data.tx1.amount} BC ｜ Nonce=${data.tx1.nonce}</div>
            <div class="mono" style="color:var(--text-muted)">${shortHash(data.tx1.id, 8, 6)} · 已入池</div>
          </div>
          <div class="ds-card ${defended ? "is-blocked" : "is-ok"}">
            <div style="font-weight:700;margin-bottom:3px">Tx2 → ${escapeHtml(data.tx2.to)}</div>
            <div class="mono">金额：${data.tx2.amount} BC ｜ Nonce=${data.tx2.nonce}</div>
            <div class="mono" style="color:${defended ? "var(--status-danger)" : "var(--status-warn)"}">
              ${defended ? "已拦截（Nonce 冲突 / 余额不足）" : "异常放行（双花生效）"}
            </div>
          </div>
        </div>
        <div style="font-size:11.5px;display:flex;justify-content:space-between;color:var(--text-secondary)">
          <span>账户总额 ${data.balance} BC · ${defended ? `Pending 已锁定 ${data.amount} BC` : `无锁定，累计放行 ${data.amount * 2} BC`}</span>
          <strong>${defended ? `剩余可用 ${data.balance - data.amount} BC` : "超额透支"}</strong>
        </div>
        <div class="progress-track">
          <div class="progress-fill ${defended ? "is-valid" : "is-danger"}" style="width:${defended ? lockedPct : 100}%"></div>
        </div>
      `;
    }

    // 时间戳篡改专属水平刻度轴
    return `
      <div class="ts-axis-wrap">
        <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--text-secondary)">
          <span>恶意区块时间戳：<strong class="mono" style="color:var(--status-danger)">${formatTime(data.evil_ts)}</strong></span>
          <span>${defended ? "落于合法窗外 → 拒绝" : "未设边界 → 放行"}</span>
        </div>
        <div class="ts-bar">
          ${defended ? '<div class="ts-valid-zone" title="合法时间窗口（MTP ~ Now+2h）"></div>' : ""}
          <div class="ts-marker" style="left:${data.marker_pct}%" title="恶意构造时间戳位置">
            <span class="ts-marker-dot"></span>
          </div>
        </div>
        <div class="ts-ticks mono">
          <span>过去异常区</span>
          <span>MTP 下限 (${formatTime(data.mtp).slice(11)})</span>
          <span>未来上限 (+2h)</span>
        </div>
      </div>
    `;
  }

  // 渲染单侧对照栏（指标 + 专属可视化 + 时间线日志）
  function renderSide(prefix, sideData, fullData, defended) {
    const { escapeHtml } = ChainLab.utils;
    document.getElementById(`${prefix}-outcome-badge`).textContent = sideData.outcome;

    document.getElementById(`${prefix}-metrics`).innerHTML = sideData.metrics
      .map(
        (m) => `
          <div class="metric-tile">
            <span class="metric-label">${escapeHtml(m.label)}</span>
            <strong class="metric-val mono">${escapeHtml(m.value)}</strong>
          </div>
        `
      )
      .join("");

    document.getElementById(`${prefix}-visual`).innerHTML = buildVisualHtml(fullData, defended);

    document.getElementById(`${prefix}-logs`).innerHTML = sideData.logs
      .map(
        (log, i) => `
          <li class="step-item ${log.status === "danger" ? "is-danger" : log.status === "valid" ? "is-valid" : ""}">
            <span class="step-num">${i + 1}</span>
            <div>
              <div class="step-title">${escapeHtml(log.title)}</div>
              <div class="step-detail">${escapeHtml(log.detail)}</div>
            </div>
          </li>
        `
      )
      .join("");
  }

  const securityView = {
    async runCurrentSimulation(showToast = true) {
      const params = readCurrentParams();
      let res;
      if (secState.activeAttack === "tamper") {
        res = await ChainLab.api.runTamperSimulation(params);
      } else if (secState.activeAttack === "attack51") {
        res = await ChainLab.api.runAttack51Simulation(params);
      } else if (secState.activeAttack === "double_spend") {
        res = await ChainLab.api.runDoubleSpendSimulation(params);
      } else {
        res = await ChainLab.api.runTimestampSimulation(params);
      }

      renderSide("vuln", res.vulnerable, res, false);
      renderSide("def", res.defended, res, true);

      // 若勾选作用于展示链，同步刷新顶部状态条与区块浏览器
      if (res.applied_live) {
        await ChainLab.refreshAll();
        if (showToast) {
          ChainLab.utils.toast(`已将区块 #${res.block_index} 篡改同步至展示链，可切回「区块浏览器」查看红色断链`, "danger");
        }
      } else if (showToast) {
        ChainLab.utils.toast("双模式攻防对照模拟完成", "valid");
      }
    },

    async render() {
      renderParamsBar();
      await securityView.runCurrentSimulation(false);
    },

    bindEvents() {
      document.querySelectorAll("#attack-tabs .attack-tab").forEach((btn) => {
        btn.addEventListener("click", async () => {
          secState.activeAttack = btn.getAttribute("data-attack");
          document.querySelectorAll("#attack-tabs .attack-tab").forEach((b) => b.classList.remove("is-active"));
          btn.classList.add("is-active");
          renderParamsBar();
          await securityView.runCurrentSimulation(false);
        });
      });

      document.getElementById("btn-run-attack").addEventListener("click", () => {
        securityView.runCurrentSimulation(true);
      });
    },
  };

  ChainLab.securityView = securityView;
})(window);
