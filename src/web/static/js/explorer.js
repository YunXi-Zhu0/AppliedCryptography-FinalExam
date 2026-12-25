/**
 * 文件名称：src/web/static/js/explorer.js
 * 模块职责：区块浏览器视图 —— 横向链式卡片拓扑、区块头详情、原生 SVG Merkle 树与独立 SPV 验真
 * 来源标注：[AI-Generated]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});

  const explorerState = {
    selectedBlockIndex: 2, // 默认选中包含 4 笔交易的区块 #2，使 SVG 二叉树初始展示更饱满
    selectedTxIndex: 1,
    currentProof: null,
  };

  // 渲染横向链式拓扑卡片轨道
  function renderChainTrack(blocks, validation) {
    const track = document.getElementById("chain-track");
    if (!track) return;

    const brokenIdx = validation.broken_index;
    track.innerHTML = blocks
      .map((blk, i) => {
        const isTampered = brokenIdx !== null && i >= brokenIdx;
        const isSelected = i === explorerState.selectedBlockIndex;
        const isBrokenLink = brokenIdx !== null && i > brokenIdx;
        const { escapeHtml, formatHashHtml, shortHash } = ChainLab.utils;

        const arrowHtml =
          i === 0
            ? ""
            : `<div class="chain-link ${isBrokenLink ? "is-broken" : ""}" title="${isBrokenLink ? "前序哈希断链" : "prev_hash 校验一致"}">
                <svg width="36" height="18" viewBox="0 0 36 18" fill="none">
                  <line x1="2" y1="9" x2="28" y2="9" stroke="currentColor" stroke-width="2" ${isBrokenLink ? 'stroke-dasharray="4 3"' : ""}></line>
                  <polyline points="23,4 30,9 23,14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></polyline>
                </svg>
                <span class="chain-link-label">${isBrokenLink ? "断链" : "链接"}</span>
              </div>`;

        return `
          <div class="block-node-wrap">
            ${arrowHtml}
            <article class="block-card ${isTampered ? "is-tampered" : ""} ${isSelected ? "is-selected" : ""}" data-block-index="${i}">
              <div class="block-card-top">
                <span class="block-index mono">Block #${blk.header.index}</span>
                <span class="status-badge ${isTampered ? "is-danger" : "is-valid"}">
                  ${isTampered ? (i === brokenIdx ? "已篡改" : "级联失效") : i === 0 ? "创世块" : "有效"}
                </span>
              </div>
              <div class="block-meta-row">
                <span class="block-meta-label">Hash</span>
                <span class="hash-pill" data-copy="${escapeHtml(blk.hash)}" data-copy-label="区块哈希" title="${escapeHtml(blk.hash)}">
                  ${formatHashHtml(blk.hash, true)}
                </span>
              </div>
              <div class="block-meta-row">
                <span class="block-meta-label">Prev</span>
                <span class="mono" style="font-size:11.5px;color:var(--text-secondary)" title="${escapeHtml(blk.header.previous_hash)}">
                  ${escapeHtml(shortHash(blk.header.previous_hash, 8, 6))}
                </span>
              </div>
              <div class="block-footer-stats mono">
                <span>Tx: ${blk.transactions.length}</span>
                <span>Diff: ${blk.header.difficulty}</span>
                <span>Nonce: ${blk.header.nonce}</span>
              </div>
            </article>
          </div>
        `;
      })
      .join("");

    // 绑定区块点击选中事件
    track.querySelectorAll(".block-card").forEach((card) => {
      card.addEventListener("click", (ev) => {
        if (ev.target.closest(".hash-pill")) return;
        const idx = Number(card.getAttribute("data-block-index"));
        explorerState.selectedBlockIndex = idx;
        explorerState.selectedTxIndex = 0;
        explorer.render();
      });
    });
  }

  // 渲染选中区块的详细字段与交易列表
  function renderBlockDetail(blk, isTampered) {
    const { escapeHtml, formatTime, shortHash } = ChainLab.utils;
    const titleEl = document.getElementById("detail-block-title");
    const badgeEl = document.getElementById("detail-block-badge");
    const kvEl = document.getElementById("block-header-kv");
    const txEl = document.getElementById("block-tx-list");

    titleEl.textContent = `区块 #${blk.header.index} 区块头与交易体`;
    badgeEl.className = `status-badge ${isTampered ? "is-danger" : "is-valid"}`;
    badgeEl.textContent = isTampered ? "完整性受损" : "密码学校验有效";

    const rows = [
      ["区块高度", `#${blk.header.index}（矿工：${blk.miner}）`],
      ["出块时间", `${formatTime(blk.header.timestamp)} (Unix: ${blk.header.timestamp})`],
      ["前序哈希", blk.header.previous_hash],
      ["Merkle Root", blk.header.merkle_root],
      ["当前哈希", blk.hash],
      ["PoW 参数", `Difficulty = ${blk.header.difficulty} · Nonce = ${blk.header.nonce} · ${blk.hash_attempts} 次尝试 (${blk.mining_time_ms} ms)`],
    ];

    kvEl.innerHTML = rows
      .map(
        ([k, v]) => `
          <div class="kv-key">${escapeHtml(k)}</div>
          <div class="kv-val mono">${escapeHtml(v)}</div>
        `
      )
      .join("");

    if (explorerState.selectedTxIndex >= blk.transactions.length) {
      explorerState.selectedTxIndex = 0;
    }

    txEl.innerHTML = blk.transactions
      .map((tx, idx) => {
        const isCoinbase = tx.sender === "COINBASE";
        const isSel = idx === explorerState.selectedTxIndex;
        return `
          <div class="tx-row ${isSel ? "is-selected" : ""} ${tx.tampered ? "is-tampered" : ""}" data-tx-index="${idx}">
            <div class="tx-row-top">
              <span class="tx-flow">
                ${isCoinbase ? '<span class="status-badge is-crypto">COINBASE</span> ' : ""}
                ${escapeHtml(tx.sender_label)} → ${escapeHtml(tx.recipient_label)}
              </span>
              <span class="tx-amount mono">${tx.amount.toFixed(2)} BC</span>
            </div>
            <div class="tx-row-sub mono">
              <span title="${escapeHtml(tx.tx_id)}">TxID: ${escapeHtml(shortHash(tx.tx_id, 10, 8))}</span>
              <span>Nonce: ${tx.nonce}${tx.tampered ? " · [已被篡改]" : ""}</span>
            </div>
          </div>
        `;
      })
      .join("");

    txEl.querySelectorAll(".tx-row").forEach((row) => {
      row.addEventListener("click", () => {
        explorerState.selectedTxIndex = Number(row.getAttribute("data-tx-index"));
        explorer.renderMerkleAndProof();
        txEl.querySelectorAll(".tx-row").forEach((r) => r.classList.remove("is-selected"));
        row.classList.add("is-selected");
      });
    });
  }

  // 使用原生 SVG 绘制分层 Merkle 二叉树并高亮 Proof 路径
  function renderMerkleSvg(merkleData, proofData) {
    const wrap = document.getElementById("merkle-svg-wrapper");
    if (!wrap) return;

    const levels = merkleData.levels; // 0 为叶子层，levels.length - 1 为 Root 层
    const depth = levels.length;
    const svgWidth = 640;
    const svgHeight = 240;
    const padX = 56;
    const padY = 34;
    const nodeW = 96;
    const nodeH = 32;

    // 整理需要高亮的兄弟节点与路径节点坐标集合
    const proofSet = new Set(proofData.proof.map((p) => `${p.level}:${p.index}`));
    const pathSet = new Set();
    let cur = proofData.tx_index;
    for (let lvl = 0; lvl < depth; lvl++) {
      pathSet.add(`${lvl}:${cur}`);
      cur = Math.floor(cur / 2);
    }

    // 计算每层每个节点的中心坐标（Root 在顶层 y 最小）
    const coords = [];
    for (let lvl = 0; lvl < depth; lvl++) {
      const count = levels[lvl].length;
      const rowFromTop = depth - 1 - lvl;
      const y = depth === 1 ? svgHeight / 2 : padY + (rowFromTop * (svgHeight - padY * 2)) / (depth - 1);
      const rowCoords = [];
      for (let i = 0; i < count; i++) {
        const x = count === 1 ? svgWidth / 2 : padX + (i * (svgWidth - padX * 2)) / (count - 1);
        rowCoords.push({ x, y, hash: levels[lvl][i] });
      }
      coords.push(rowCoords);
    }

    // 先绘制父子连线
    let linesSvg = "";
    for (let lvl = 0; lvl < depth - 1; lvl++) {
      const children = coords[lvl];
      const parents = coords[lvl + 1];
      children.forEach((child, cIdx) => {
        const pIdx = Math.floor(cIdx / 2);
        const parent = parents[pIdx];
        const onPath = pathSet.has(`${lvl}:${cIdx}`);
        const isProofEdge = proofSet.has(`${lvl}:${cIdx}`);
        const stroke = onPath ? "var(--accent-primary)" : isProofEdge ? "var(--crypto-highlight)" : "var(--border-strong)";
        const width = onPath || isProofEdge ? 2.2 : 1.3;
        linesSvg += `<line x1="${child.x}" y1="${child.y - nodeH / 2}" x2="${parent.x}" y2="${parent.y + nodeH / 2}" stroke="${stroke}" stroke-width="${width}" />`;
      });
    }

    // 再绘制各层节点矩形与短哈希文本
    let nodesSvg = "";
    for (let lvl = 0; lvl < depth; lvl++) {
      coords[lvl].forEach((pt, idx) => {
        const key = `${lvl}:${idx}`;
        const isRoot = lvl === depth - 1;
        const isTarget = lvl === 0 && idx === proofData.tx_index;
        const isProof = proofSet.has(key);
        const isPath = pathSet.has(key);

        let fill = "var(--bg-surface)";
        let stroke = "var(--border-strong)";
        let label = lvl === 0 ? `L${idx}` : `H${lvl}.${idx}`;

        if (isRoot) {
          fill = "var(--status-valid-bg)";
          stroke = "var(--status-valid)";
          label = "ROOT";
        } else if (isTarget) {
          fill = "var(--accent-primary-bg)";
          stroke = "var(--accent-primary)";
          label = `TX#${idx}`;
        } else if (isProof) {
          fill = "var(--crypto-highlight-bg)";
          stroke = "var(--crypto-highlight)";
          label = `PROOF`;
        } else if (isPath) {
          fill = "var(--accent-primary-bg)";
          stroke = "var(--accent-primary)";
        }

        nodesSvg += `
          <g>
            <rect x="${pt.x - nodeW / 2}" y="${pt.y - nodeH / 2}" width="${nodeW}" height="${nodeH}" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="${isTarget || isProof || isRoot ? 2 : 1.2}" />
            <text x="${pt.x}" y="${pt.y - 2}" text-anchor="middle" font-size="9.5" font-weight="700" fill="${stroke}" font-family="var(--font-mono)">${label}</text>
            <text x="${pt.x}" y="${pt.y + 10}" text-anchor="middle" font-size="10" fill="var(--text-primary)" font-family="var(--font-mono)">${pt.hash.slice(0, 8)}…</text>
          </g>
        `;
      });
    }

    wrap.innerHTML = `<svg class="merkle-svg" viewBox="0 0 ${svgWidth} ${svgHeight}" role="img" aria-label="Merkle 树结构图">${linesSvg}${nodesSvg}</svg>`;
  }

  // 渲染 Proof 路径标签并重置 SPV 验证结果区
  function renderProofPanel(proofData) {
    const { escapeHtml, shortHash } = ChainLab.utils;
    explorerState.currentProof = proofData;
    const labelEl = document.getElementById("spv-target-label");
    const chipsEl = document.getElementById("spv-proof-steps");
    const resEl = document.getElementById("spv-verify-result");

    labelEl.textContent = `目标交易 Tx#${proofData.tx_index}（${shortHash(proofData.tx_id, 10, 6)}）· 共需 ${proofData.proof.length} 个兄弟证明节点`;

    if (proofData.proof.length === 0) {
      chipsEl.innerHTML = `<span class="proof-chip mono">单交易区块：叶子哈希即为 Merkle Root</span>`;
    } else {
      chipsEl.innerHTML = proofData.proof
        .map(
          (step, i) =>
            `<span class="proof-chip mono" title="${escapeHtml(step.hash)}">Step ${i + 1} [${step.position === "left" ? "左兄弟" : "右兄弟"}]: ${escapeHtml(step.hash.slice(0, 10))}…</span>`
        )
        .join("");
    }
    resEl.className = "spv-result is-hidden";
    resEl.textContent = "";
  }

  const explorer = {
    async renderMerkleAndProof() {
      const merkleData = await ChainLab.api.getBlockMerkle(explorerState.selectedBlockIndex);
      const proofData = await ChainLab.api.getMerkleProof(
        explorerState.selectedBlockIndex,
        explorerState.selectedTxIndex
      );
      renderMerkleSvg(merkleData, proofData);
      renderProofPanel(proofData);
    },

    async render() {
      const { blocks, validation } = await ChainLab.api.getChain();
      if (explorerState.selectedBlockIndex >= blocks.length) {
        explorerState.selectedBlockIndex = blocks.length - 1;
      }
      renderChainTrack(blocks, validation);

      const blk = blocks[explorerState.selectedBlockIndex];
      const isTampered = validation.broken_index !== null && explorerState.selectedBlockIndex >= validation.broken_index;
      renderBlockDetail(blk, isTampered);
      await explorer.renderMerkleAndProof();
    },

    bindEvents() {
      // 一键全链校验
      document.getElementById("btn-validate-chain").addEventListener("click", async () => {
        const res = await ChainLab.api.validateChain();
        const banner = document.getElementById("chain-validation-banner");
        banner.classList.remove("is-hidden", "is-valid", "is-danger");
        if (res.is_valid) {
          banner.classList.add("is-valid");
          banner.innerHTML = `<strong>全链完整性校验通过：</strong>全部区块的前序链接、Merkle Root、PoW 难度与交易状态均一致。`;
          ChainLab.utils.toast("全链完整性校验通过", "valid");
        } else {
          banner.classList.add("is-danger");
          banner.innerHTML = `<strong>检测到链完整性破坏（自区块 #${res.broken_index} 起失效）：</strong>${ChainLab.utils.escapeHtml(res.errors[0])}`;
          ChainLab.utils.toast(`校验告警：区块 #${res.broken_index} 受损`, "danger");
        }
      });

      // 导出全链 JSON 快照
      document.getElementById("btn-export-json").addEventListener("click", async () => {
        const jsonStr = await ChainLab.api.exportChainJson();
        const blob = new Blob([jsonStr], { type: "application/json;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `chainlab-snapshot-${Date.now()}.json`;
        a.click();
        URL.revokeObjectURL(url);
        ChainLab.utils.toast("已导出当前链 JSON 快照", "valid");
      });

      // 导入并校验全链 JSON 快照（拒绝任何被篡改的非法快照）
      const importBtn = document.getElementById("btn-import-json");
      const importInput = document.getElementById("input-import-json");
      if (importBtn && importInput) {
        importBtn.addEventListener("click", () => {
          importInput.value = "";
          importInput.click();
        });
        importInput.addEventListener("change", async (ev) => {
          const file = ev.target.files && ev.target.files[0];
          if (!file) return;
          try {
            const text = await file.text();
            await ChainLab.api.importChainJson(text);
            explorerState.selectedBlockIndex = 0;
            explorerState.selectedTxIndex = 0;
            document.getElementById("chain-validation-banner").classList.add("is-hidden");
            await ChainLab.refreshAll();
            ChainLab.utils.toast("链快照通过全链密码学校验并已成功恢复", "valid");
          } catch (err) {
            ChainLab.utils.toast(err.message || "快照校验失败，已拒绝导入", "danger");
          }
        });
      }

      // 重置演示链
      document.getElementById("btn-reset-chain").addEventListener("click", async () => {
        await ChainLab.api.resetChain();
        explorerState.selectedBlockIndex = 2;
        explorerState.selectedTxIndex = 1;
        document.getElementById("chain-validation-banner").classList.add("is-hidden");
        await ChainLab.refreshAll();
        ChainLab.utils.toast("已重置为干净的初始演示链", "valid");
      });

      // 执行 SPV 独立验真（正常 / 篡改演示）
      const runSpv = async (tamperDemo) => {
        const p = explorerState.currentProof;
        if (!p) return;
        const result = await ChainLab.api.verifyMerkleProof({
          tx_id: p.tx_id,
          proof: p.proof,
          expected_root: p.header_merkle_root,
          tamper_demo: tamperDemo,
        });
        const resEl = document.getElementById("spv-verify-result");
        resEl.className = `spv-result ${result.is_valid ? "is-valid" : "is-danger"}`;
        resEl.innerHTML = `${ChainLab.utils.escapeHtml(result.message)}<br><span class="mono" style="font-size:11.5px;font-weight:500">推导根：${ChainLab.utils.shortHash(result.computed_root, 14, 10)} ｜ 区块头根：${ChainLab.utils.shortHash(result.expected_root, 14, 10)}</span>`;
      };

      document.getElementById("btn-spv-verify").addEventListener("click", () => runSpv(false));
      document.getElementById("btn-spv-tamper").addEventListener("click", () => runSpv(true));
    },
  };

  ChainLab.explorer = explorer;
})(window);
