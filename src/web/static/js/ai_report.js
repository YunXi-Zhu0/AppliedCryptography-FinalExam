/**
 * 文件名称：src/web/static/js/ai_report.js
 * 模块职责：AI 系统安全评价视图 —— 维度评级概览、攻击面矩阵与「AI 初版缺陷 vs 人工修复」代码 Diff
 * 来源标注：[AI-Generated]
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});

  const aiReportView = {
    async render() {
      const data = await ChainLab.api.getAiReport();
      const { escapeHtml } = ChainLab.utils;

      const metaEl = document.getElementById("ai-report-meta");
      if (metaEl) metaEl.textContent = data.meta;

      // 1. 安全维度评分卡片组
      document.getElementById("ai-score-grid").innerHTML = data.scores
        .map(
          (s) => `
          <div class="score-card">
            <div class="score-top">
              <span class="score-name">${escapeHtml(s.name)}</span>
              <span class="status-badge ${s.tone === "valid" ? "is-valid" : "is-warn"}">${escapeHtml(s.grade)}</span>
            </div>
            <div class="score-num mono">${s.score}<span style="font-size:12px;color:var(--text-muted);font-weight:500"> / 100</span></div>
            <div class="progress-track">
              <div class="progress-fill ${s.tone === "valid" ? "is-valid" : "is-warn"}" style="width:${s.score}%"></div>
            </div>
          </div>
        `
        )
        .join("");

      // 2. 模块攻击面与防御矩阵表
      document.getElementById("ai-matrix-tbody").innerHTML = data.matrix
        .map(
          (row) => `
          <tr>
            <td class="mono" style="font-weight:700">${escapeHtml(row.module)}</td>
            <td>${escapeHtml(row.algo)}</td>
            <td style="color:var(--text-secondary)">${escapeHtml(row.surface)}</td>
            <td>${escapeHtml(row.defense)}</td>
            <td><span class="status-badge is-valid">${escapeHtml(row.grade)}</span></td>
          </tr>
        `
        )
        .join("");

      // 3. AI 初始缺陷 vs 人工审计修复手风琴对照列表（默认展开首条便于直观展示）
      const auditContainer = document.getElementById("ai-audit-list");
      auditContainer.innerHTML = data.audits
        .map(
          (item, idx) => `
          <div class="audit-item ${idx === 0 ? "is-open" : ""}">
            <button class="audit-summary" type="button">
              <span class="audit-summary-left">
                <span class="audit-id">${escapeHtml(item.id)}</span>
                <span class="status-badge ${item.severity === "高危" ? "is-danger" : "is-warn"}">${escapeHtml(item.severity)}</span>
                <strong>${escapeHtml(item.title)}</strong>
                <span class="mono" style="font-size:12px;color:var(--text-muted)">${escapeHtml(item.module)}</span>
              </span>
              <span class="card-hint">展开 / 收起 Diff</span>
            </button>
            <div class="audit-body">
              <div class="audit-desc-grid">
                <div><strong>原缺陷原理：</strong><span style="color:var(--text-secondary)">${escapeHtml(item.risk)}</span></div>
                <div><strong>人工审计修复方案：</strong><span style="color:var(--text-secondary)">${escapeHtml(item.fix)}</span></div>
              </div>
              <div class="diff-grid">
                <div class="diff-pane is-before">
                  <div class="diff-pane-head">- AI 初版缺陷代码（待修复）</div>
                  <pre class="diff-code">${escapeHtml(item.before)}</pre>
                </div>
                <div class="diff-pane is-after">
                  <div class="diff-pane-head">+ 人工安全审计修复后代码（最终版本）</div>
                  <pre class="diff-code">${escapeHtml(item.after)}</pre>
                </div>
              </div>
            </div>
          </div>
        `
        )
        .join("");

      auditContainer.querySelectorAll(".audit-summary").forEach((btn) => {
        btn.addEventListener("click", () => {
          btn.closest(".audit-item").classList.toggle("is-open");
        });
      });

      // 4. 系统局限性与工程改进建议
      document.getElementById("ai-limitations-grid").innerHTML = `
        <div class="card">
          <div class="card-header">
            <span class="card-title">当前教学原型局限性分析</span>
            <span class="status-badge is-warn">客观评估</span>
          </div>
          <ul class="bullet-list">
            ${data.limitations.map((text) => `<li>${escapeHtml(text)}</li>`).join("")}
          </ul>
        </div>
        <div class="card">
          <div class="card-header">
            <span class="card-title">面向生产级系统的工程改进建议</span>
            <span class="status-badge is-valid">演进方向</span>
          </div>
          <ul class="bullet-list">
            ${data.recommendations.map((text) => `<li>${escapeHtml(text)}</li>`).join("")}
          </ul>
        </div>
      `;
    },
  };

  ChainLab.aiReportView = aiReportView;
})(window);
