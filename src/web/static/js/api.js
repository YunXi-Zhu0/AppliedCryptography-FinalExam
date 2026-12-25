/**
 * 文件名称：src/web/static/js/api.js
 * 模块职责：统一前端 API 适配层与工具函数（当前阶段启用前端 Mock 原型数据，字段契约严格对齐阶段四 FastAPI 接口）
 * 来源标注：[AI-Generated]
 * 说明：本文件中的 mockHexHash 仅用于最小前端展示层原型演示，不承担密码学安全保证；阶段二/三完成后可切换 USE_MOCK=false 对接真实后端。
 */
(function (global) {
  "use strict";

  const ChainLab = (global.ChainLab = global.ChainLab || {});
  const USE_MOCK = true;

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

    // 轻量提示条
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
      }, 2400);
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

  /* ======================== 原型演示用确定性伪哈希工具 ======================== */
  // 仅用于前端展示层原型生成稳定的 64 位十六进制串，不替代真实 SHA-256
  function mockHexHash(seed, leadingZeros = 0) {
    const str = String(seed);
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    let out = "";
    for (let round = 0; round < 8; round++) {
      for (let i = 0; i < str.length; i++) {
        const ch = str.charCodeAt(i) + round * 31;
        h1 = Math.imul(h1 ^ ch, 2654435761);
        h2 = Math.imul(h2 ^ ch, 1597334677);
      }
      h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
      h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
      out += (h1 >>> 0).toString(16).padStart(8, "0");
    }
    if (leadingZeros > 0) {
      return "0".repeat(leadingZeros) + out.slice(leadingZeros);
    }
    return out;
  }

  // 构建前端展示用 Merkle 树分层结构（叶子加 00 前缀、内部加 01 前缀）
  function buildMockMerkle(txIds) {
    if (!txIds || txIds.length === 0) {
      const emptyRoot = mockHexHash("EMPTY_MERKLE");
      return { merkle_root: emptyRoot, levels: [[emptyRoot]] };
    }
    let current = txIds.map((id) => mockHexHash(`00:${id}`));
    const levels = [current];
    while (current.length > 1) {
      const next = [];
      for (let i = 0; i < current.length; i += 2) {
        const left = current[i];
        const right = i + 1 < current.length ? current[i + 1] : current[i];
        next.push(mockHexHash(`01:${left}:${right}`));
      }
      levels.push(next);
      current = next;
    }
    return { merkle_root: current[0], levels };
  }

  // 计算两段 64 位十六进制哈希的模拟比特差异（汉明距离）
  function calcHexAvalanche(hashA, hashB) {
    let diffBits = 0;
    const len = Math.min(hashA.length, hashB.length);
    for (let i = 0; i < len; i++) {
      const xor = parseInt(hashA[i], 16) ^ parseInt(hashB[i], 16);
      for (let b = 0; b < 4; b++) {
        if ((xor >> b) & 1) diffBits++;
      }
    }
    return {
      diff_bits: diffBits,
      total_bits: len * 4,
      ratio_pct: Number(((diffBits / (len * 4)) * 100).toFixed(2)),
    };
  }

  /* ======================== 内存模拟状态机（原型演示数据） ======================== */
  let state = null;

  function makeWallet(label, seedKey, balance, confirmedNonce) {
    const priv = mockHexHash(`PRIV:${seedKey}`);
    const pub = mockHexHash(`PUB:${priv}`) + mockHexHash(`PUB2:${priv}`).slice(0, 64);
    const addr = `BC1${mockHexHash(`ADDR:${pub}`).slice(0, 26)}`;
    return {
      label,
      address: addr,
      public_key: pub,
      private_key: priv,
      balance,
      confirmed_nonce: confirmedNonce,
      pending_nonce: confirmedNonce,
    };
  }

  function makeTx(senderLabel, senderAddr, recipientLabel, recipientAddr, amount, nonce, timestamp, pubKey) {
    const payload = `${senderAddr}|${recipientAddr}|${amount}|${nonce}|${timestamp}`;
    const txId = mockHexHash(`TX:${payload}`);
    const sig = senderAddr === "COINBASE" ? "SYSTEM_COINBASE_NO_SIG" : mockHexHash(`SIG:${payload}`) + mockHexHash(`SIG2:${payload}`);
    return {
      tx_id: txId,
      sender: senderAddr,
      sender_label: senderLabel,
      recipient: recipientAddr,
      recipient_label: recipientLabel,
      amount: Number(amount),
      nonce,
      timestamp,
      public_key: pubKey || "",
      signature: sig,
      tampered: false,
    };
  }

  function buildBlock(index, previousHash, transactions, difficulty, nonce, timestamp, minerLabel, miningTimeMs, hashAttempts) {
    const merkle = buildMockMerkle(transactions.map((t) => t.tx_id));
    const headerSeed = `${index}|${timestamp}|${previousHash}|${merkle.merkle_root}|${difficulty}|${nonce}`;
    const hash = mockHexHash(headerSeed, difficulty);
    return {
      header: {
        index,
        timestamp,
        previous_hash: previousHash,
        merkle_root: merkle.merkle_root,
        difficulty,
        nonce,
      },
      transactions,
      hash,
      expected_hash: hash,
      miner: minerLabel,
      mining_time_ms: miningTimeMs,
      hash_attempts: hashAttempts,
      tampered: false,
    };
  }

  // 初始化一套干净且信息饱满的 4 区块演示链
  function createInitialState() {
    const baseTs = 1766670000;
    const alice = makeWallet("Alice（测试账户）", "alice-01", 128.5, 2);
    const bob = makeWallet("Bob（商户账户）", "bob-02", 84.0, 1);
    const charlie = makeWallet("Charlie（用户账户）", "charlie-03", 57.5, 0);
    const miner = makeWallet("Miner-01（矿工节点）", "miner-04", 150.0, 0);
    const wallets = [alice, bob, charlie, miner];

    // Block #0 创世块
    const b0Txs = [
      makeTx("COINBASE", "COINBASE", alice.label, alice.address, 150, 0, baseTs, ""),
      makeTx("COINBASE", "COINBASE", bob.label, bob.address, 60, 0, baseTs, ""),
      makeTx("COINBASE", "COINBASE", charlie.label, charlie.address, 50, 0, baseTs, ""),
    ];
    const b0 = buildBlock(0, "0".repeat(64), b0Txs, 2, 1024, baseTs, "Genesis", 1.8, 256);

    // Block #1
    const b1Txs = [
      makeTx("COINBASE", "COINBASE", miner.label, miner.address, 50, 0, baseTs + 90, ""),
      makeTx(alice.label, alice.address, bob.label, bob.address, 25.0, 1, baseTs + 75, alice.public_key),
      makeTx(bob.label, bob.address, charlie.label, charlie.address, 10.0, 1, baseTs + 82, bob.public_key),
    ];
    const b1 = buildBlock(1, b0.hash, b1Txs, 3, 4812, baseTs + 90, miner.label, 14.6, 4812);

    // Block #2
    const b2Txs = [
      makeTx("COINBASE", "COINBASE", miner.label, miner.address, 50, 0, baseTs + 185, ""),
      makeTx(alice.label, alice.address, charlie.label, charlie.address, 12.5, 2, baseTs + 160, alice.public_key),
      makeTx(bob.label, bob.address, alice.label, alice.address, 16.0, 2, baseTs + 170, bob.public_key),
      makeTx(charlie.label, charlie.address, bob.label, bob.address, 15.0, 1, baseTs + 178, charlie.public_key),
    ];
    const b2 = buildBlock(2, b1.hash, b2Txs, 3, 6297, baseTs + 185, miner.label, 19.2, 6297);

    // Block #3
    const b3Txs = [
      makeTx("COINBASE", "COINBASE", miner.label, miner.address, 50, 0, baseTs + 280, ""),
      makeTx(bob.label, bob.address, charlie.label, charlie.address, 7.5, 3, baseTs + 260, bob.public_key),
    ];
    const b3 = buildBlock(3, b2.hash, b3Txs, 3, 3915, baseTs + 280, miner.label, 11.4, 3915);

    // 默认放入 2 笔 Mempool 待打包交易，方便刚打开钱包页即直观可见
    const mp1 = makeTx(alice.label, alice.address, bob.label, bob.address, 8.5, 3, baseTs + 320, alice.public_key);
    const mp2 = makeTx(charlie.label, charlie.address, alice.label, alice.address, 4.0, 1, baseTs + 335, charlie.public_key);
    alice.pending_nonce = 3;
    charlie.pending_nonce = 1;

    return {
      difficulty: 3,
      dynamic_difficulty: false,
      blocks: [b0, b1, b2, b3],
      wallets,
      mempool: [mp1, mp2],
      last_mine_stats: {
        mining_time_ms: b3.mining_time_ms,
        hash_attempts: b3.hash_attempts,
        nonce: b3.header.nonce,
        hash: b3.hash,
      },
      wallet_seq: 5,
    };
  }

  state = createInitialState();

  // 校验当前模拟链完整性并返回精准受损高度
  function evaluateChainValidation() {
    const errors = [];
    let brokenIndex = null;
    for (let i = 0; i < state.blocks.length; i++) {
      const blk = state.blocks[i];
      const recomputedMerkle = buildMockMerkle(blk.transactions.map((t) => t.tx_id)).merkle_root;
      if (blk.tampered || recomputedMerkle !== blk.header.merkle_root) {
        if (brokenIndex === null) brokenIndex = i;
        errors.push(`区块 #${i} 交易体或 Merkle Root 不一致，重算根哈希发生雪崩偏移`);
      }
      if (i > 0) {
        const prev = state.blocks[i - 1];
        if (blk.header.previous_hash !== prev.hash || (brokenIndex !== null && i > brokenIndex)) {
          errors.push(`区块 #${i} 因前序区块 #${i - 1} 校验失效产生级联断链`);
        }
      }
    }
    return {
      is_valid: errors.length === 0,
      broken_index: brokenIndex,
      errors,
    };
  }

  /* ======================== 对外 API 接口（Mock 契约层） ======================== */
  const api = {
    isMockMode: () => USE_MOCK,

    async getStatus() {
      const val = evaluateChainValidation();
      const tip = state.blocks[state.blocks.length - 1];
      return {
        height: state.blocks.length - 1,
        block_count: state.blocks.length,
        difficulty: state.difficulty,
        dynamic_difficulty: state.dynamic_difficulty,
        mempool_count: state.mempool.length,
        wallet_count: state.wallets.length,
        tip_hash: tip.hash,
        is_valid: val.is_valid,
        broken_index: val.broken_index,
      };
    },

    async getChain() {
      return {
        blocks: state.blocks,
        validation: evaluateChainValidation(),
      };
    },

    async validateChain() {
      return evaluateChainValidation();
    },

    async resetChain() {
      state = createInitialState();
      return { ok: true };
    },

    async exportChainJson() {
      return JSON.stringify(
        {
          exported_at: new Date().toISOString(),
          mode: "ui-prototype-mock",
          difficulty: state.difficulty,
          blocks: state.blocks,
        },
        null,
        2
      );
    },

    async getBlockMerkle(blockIndex) {
      const blk = state.blocks[blockIndex];
      if (!blk) throw new Error(`区块 #${blockIndex} 不存在`);
      const tree = buildMockMerkle(blk.transactions.map((t) => t.tx_id));
      return {
        block_index: blockIndex,
        merkle_root: tree.merkle_root,
        header_merkle_root: blk.header.merkle_root,
        levels: tree.levels,
      };
    },

    async getMerkleProof(blockIndex, txIndex) {
      const blk = state.blocks[blockIndex];
      if (!blk) throw new Error("区块不存在");
      const tx = blk.transactions[txIndex];
      if (!tx) throw new Error("交易不存在");
      const tree = buildMockMerkle(blk.transactions.map((t) => t.tx_id));
      const proof = [];
      let idx = txIndex;
      for (let lvl = 0; lvl < tree.levels.length - 1; lvl++) {
        const nodes = tree.levels[lvl];
        const isRight = idx % 2 === 1;
        const sibIdx = isRight ? idx - 1 : Math.min(idx + 1, nodes.length - 1);
        proof.push({
          level: lvl,
          index: sibIdx,
          position: isRight ? "left" : "right",
          hash: nodes[sibIdx],
        });
        idx = Math.floor(idx / 2);
      }
      return {
        block_index: blockIndex,
        tx_index: txIndex,
        tx_id: tx.tx_id,
        merkle_root: tree.merkle_root,
        header_merkle_root: blk.header.merkle_root,
        proof,
      };
    },

    async verifyMerkleProof({ tx_id, proof, expected_root, tamper_demo = false }) {
      let current = mockHexHash(`00:${tx_id}`);
      const steps = proof.map((step, i) => {
        // 若演示篡改，则翻转第一步兄弟哈希的首字符
        const usedHash =
          tamper_demo && i === 0
            ? (step.hash[0] === "f" ? "0" : "f") + step.hash.slice(1)
            : step.hash;
        current =
          step.position === "left"
            ? mockHexHash(`01:${usedHash}:${current}`)
            : mockHexHash(`01:${current}:${usedHash}`);
        return { ...step, usedHash, combined: current };
      });
      const isValid = current === expected_root;
      return {
        is_valid: isValid,
        computed_root: current,
        expected_root,
        tamper_demo,
        steps,
        message: isValid
          ? "SPV 验真通过：由目标交易与 Proof 路径逐层推导得到的根哈希与区块头 Merkle Root 完全一致。"
          : "SPV 验真失败：证明路径被篡改或交易内容异常，推导根哈希与区块头 Merkle Root 发生雪崩偏离！",
      };
    },

    async getWallets() {
      return state.wallets;
    },

    async createWallet(customLabel) {
      const idx = state.wallet_seq++;
      const label = customLabel || `NodeUser-${idx}`;
      const w = makeWallet(label, `user-${idx}-${Date.now()}`, 50.0, 0);
      state.wallets.push(w);
      return w;
    },

    async getMempool() {
      return state.mempool;
    },

    async getLastMineStats() {
      return state.last_mine_stats;
    },

    async submitTransaction({ sender, recipient, amount }) {
      const val = Number(amount);
      if (!Number.isFinite(val) || val <= 0) {
        throw new Error("交易金额必须严格大于 0");
      }
      if (sender === recipient) {
        throw new Error("发送方与接收方不能为同一账户");
      }
      const sw = state.wallets.find((w) => w.address === sender);
      const rw = state.wallets.find((w) => w.address === recipient);
      if (!sw || !rw) throw new Error("未找到指定钱包账户");

      // 计算该账户在 Mempool 中已锁定支出，防止同池双花
      const locked = state.mempool
        .filter((t) => t.sender === sender)
        .reduce((acc, t) => acc + t.amount, 0);
      if (sw.balance - locked < val) {
        throw new Error(`可用余额不足：总余额 ${sw.balance.toFixed(2)}，已锁定 ${locked.toFixed(2)}，剩余可用 ${(sw.balance - locked).toFixed(2)}`);
      }

      const nextNonce = sw.pending_nonce + 1;
      const now = Math.floor(Date.now() / 1000);
      const tx = makeTx(sw.label, sw.address, rw.label, rw.address, val, nextNonce, now, sw.public_key);
      sw.pending_nonce = nextNonce;
      state.mempool.push(tx);
      return tx;
    },

    async setDifficulty({ difficulty, dynamic_difficulty }) {
      if (difficulty !== undefined) {
        state.difficulty = Math.max(1, Math.min(5, Number(difficulty)));
      }
      if (dynamic_difficulty !== undefined) {
        state.dynamic_difficulty = Boolean(dynamic_difficulty);
      }
      return { difficulty: state.difficulty, dynamic_difficulty: state.dynamic_difficulty };
    },

    async mineBlock({ miner_address }) {
      const miner = state.wallets.find((w) => w.address === miner_address) || state.wallets[state.wallets.length - 1];
      const prev = state.blocks[state.blocks.length - 1];
      const now = Math.floor(Date.now() / 1000);
      const coinbase = makeTx("COINBASE", "COINBASE", miner.label, miner.address, 50.0, 0, now, "");
      const packaged = [coinbase, ...state.mempool];

      // 根据难度模拟符合指数级规律的尝试次数与耗时，便于展示演示
      const baseAttempts = Math.pow(16, state.difficulty);
      const attempts = Math.max(12, Math.round(baseAttempts * (0.62 + Math.random() * 0.55)));
      const timeMs = Number(((attempts / 310) + Math.random() * 2.5).toFixed(1));
      const nonce = Math.floor(1000 + Math.random() * 90000);

      const newBlock = buildBlock(
        prev.header.index + 1,
        prev.hash,
        packaged,
        state.difficulty,
        nonce,
        now,
        miner.label,
        timeMs,
        attempts
      );
      state.blocks.push(newBlock);

      // 更新钱包余额与已确认 Nonce
      miner.balance = Number((miner.balance + 50.0).toFixed(2));
      for (const tx of state.mempool) {
        const sw = state.wallets.find((w) => w.address === tx.sender);
        const rw = state.wallets.find((w) => w.address === tx.recipient);
        if (sw) {
          sw.balance = Number((sw.balance - tx.amount).toFixed(2));
          sw.confirmed_nonce = Math.max(sw.confirmed_nonce, tx.nonce);
        }
        if (rw) {
          rw.balance = Number((rw.balance + tx.amount).toFixed(2));
        }
      }
      state.mempool = [];
      state.last_mine_stats = {
        mining_time_ms: timeMs,
        hash_attempts: attempts,
        nonce,
        hash: newBlock.hash,
      };
      return { block: newBlock, stats: state.last_mine_stats };
    },

    /* ---------------- 4 类攻防演练模拟（双模式对照） ---------------- */
    async runTamperSimulation({ block_index = 1, new_amount = 9999, apply_to_live_chain = false }) {
      const idx = Math.max(1, Math.min(state.blocks.length - 1, Number(block_index)));
      const blk = state.blocks[idx];
      const targetTx = blk.transactions.find((t) => t.sender !== "COINBASE") || blk.transactions[0];
      const origAmount = targetTx.amount;
      const origMerkle = blk.header.merkle_root;
      const origHash = blk.hash;

      const fakeTxId = mockHexHash(`TAMPERED:${targetTx.tx_id}:${new_amount}`);
      const newTxIds = blk.transactions.map((t) => (t.tx_id === targetTx.tx_id ? fakeTxId : t.tx_id));
      const newMerkle = buildMockMerkle(newTxIds).merkle_root;
      const newHash = mockHexHash(`TAMPER_BLK:${idx}:${newMerkle}:${blk.header.nonce}`);
      const avalanche = calcHexAvalanche(origHash, newHash);

      if (apply_to_live_chain) {
        targetTx.amount = Number(new_amount);
        targetTx.tx_id = fakeTxId;
        targetTx.tampered = true;
        blk.tampered = true;
      }

      return {
        attack_type: "tamper",
        block_index: idx,
        orig_amount: origAmount,
        new_amount: Number(new_amount),
        orig_merkle: origMerkle,
        new_merkle: newMerkle,
        orig_hash: origHash,
        new_hash: newHash,
        avalanche,
        cascade_count: state.blocks.length - idx,
        applied_live: apply_to_live_chain,
        vulnerable: {
          outcome: "篡改成功（伪造账本被静默接受）",
          metrics: [
            { label: "目标高度", value: `#${idx}` },
            { label: "金额变更", value: `${origAmount} → ${new_amount}` },
            { label: "完整性校验", value: "已关闭" },
          ],
          logs: [
            { status: "warn", title: `定位历史区块 #${idx}`, detail: `锁定普通转账交易，原始金额为 ${origAmount}。` },
            { status: "danger", title: "直接改写区块交易体", detail: `将交易金额恶意修改为 ${new_amount}，未触发任何签名与哈希校验。` },
            { status: "danger", title: "账本呈现伪造余额", detail: "由于关闭了 Merkle Root 与区块头双哈希校验，恶意账本被错误视作合法状态。" },
          ],
        },
        defended: {
          outcome: "防御拦截（精准定位受损高度）",
          metrics: [
            { label: "首个失效块", value: `#${idx}` },
            { label: "雪崩差异率", value: `${avalanche.ratio_pct}%` },
            { label: "级联失效数", value: `${state.blocks.length - idx} 块` },
          ],
          logs: [
            { status: "info", title: `重算区块 #${idx} Merkle 树`, detail: "检测到重建 Merkle Root 与区块头声明根值完全失配。" },
            { status: "valid", title: "触发 SHA-256 雪崩效应告警", detail: `区块头哈希 ${avalanche.diff_bits}/${avalanche.total_bits} 比特翻转（${avalanche.ratio_pct}%），PoW 前导零失效。` },
            { status: "valid", title: "拦截并标红级联断链", detail: `从区块 #${idx} 起至链尾共 ${state.blocks.length - idx} 个区块被拒绝，原合法链受到保护。` },
          ],
        },
      };
    },

    async runAttack51Simulation({ attacker_hashrate = 65, min_confirmations = 6, checkpoint_height = 2 }) {
      const hr = Number(attacker_hashrate);
      const conf = Number(min_confirmations);
      const cp = Number(checkpoint_height);
      const forkHeight = 1;
      const honestTip = forkHeight + conf;
      const attackerTip = honestTip + 2;

      return {
        attack_type: "attack51",
        fork_height: forkHeight,
        honest_tip: honestTip,
        attacker_tip: attackerTip,
        checkpoint_height: cp,
        min_confirmations: conf,
        attacker_hashrate: hr,
        vulnerable: {
          outcome: "51% 重组成功（原交易被回滚抹除）",
          metrics: [
            { label: "攻击者算力", value: `${hr}%` },
            { label: "私有链长度", value: `${attackerTip + 1} 块` },
            { label: "受害交易状态", value: "已回滚作废" },
          ],
          logs: [
            { status: "info", title: `在区块 #${forkHeight} 后发送商户交易`, detail: "诚实节点将其打包入主链，商户在轻信浅确认后发货。" },
            { status: "warn", title: `攻击者以 ${hr}% 算力秘密分叉挖矿`, detail: `从 #${forkHeight} 分叉构建不含该支付交易的私有链，高度追赶至 #${attackerTip}。` },
            { status: "danger", title: "广播更长私有链触发 Reorg", detail: "节点仅按「最长链原则」无条件切换主链，诚实分支被抛弃，原交易被彻底双花回滚。" },
          ],
        },
        defended: {
          outcome: "防御拦截（拒绝深度链重组）",
          metrics: [
            { label: "最小确认阈值", value: `${conf} 确认` },
            { label: "关键检查点", value: `高度 #${cp}` },
            { label: "受害交易状态", value: "安全留存" },
          ],
          logs: [
            { status: "info", title: "检测到私有分叉链广播", detail: `分叉点位于高度 #${forkHeight}，尝试回滚深度达 ${honestTip - forkHeight} 个区块。` },
            { status: "valid", title: "触发检查点与确认深度红线", detail: `回滚路径跨越不可逆检查点 #${cp}，且超出最大允许重组深度阈值。` },
            { status: "valid", title: "节点拒绝切换主链", detail: "恶意私有链被隔离丢弃，诚实链与已确认商户交易保持最终性。" },
          ],
        },
      };
    },

    async runDoubleSpendSimulation({ amount = 80 }) {
      const amt = Number(amount);
      const balance = 100;
      return {
        attack_type: "double_spend",
        balance,
        amount: amt,
        tx1: { id: mockHexHash(`DS_TX1:${amt}`), to: "Bob（商户）", amount: amt, nonce: 4 },
        tx2: { id: mockHexHash(`DS_TX2:${amt}`), to: "Charlie（同伙）", amount: amt, nonce: 4 },
        vulnerable: {
          outcome: "双花成功（同一资金重复支出）",
          metrics: [
            { label: "账户初始余额", value: `${balance.toFixed(2)}` },
            { label: "两笔总支出", value: `${(amt * 2).toFixed(2)}` },
            { label: "池内状态", value: "双双放行" },
          ],
          logs: [
            { status: "info", title: "签发 Tx1 支付商户 Bob", detail: `Alice 使用余额 ${balance} 向 Bob 转账 ${amt}（Nonce=4）。` },
            { status: "danger", title: "关闭 Nonce 与 Pending 余额锁定", detail: `同秒构造冲突交易 Tx2 向 Charlie 再转 ${amt}，因未核查待确认支出与同 Nonce 冲突被同时放行。` },
            { status: "danger", title: "账本透支或商户遭欺诈", detail: `总支出 ${(amt * 2).toFixed(2)} 远超账户实际余额 ${balance.toFixed(2)}，零确认商户蒙受双花损失。` },
          ],
        },
        defended: {
          outcome: "防御拦截（入池阶段即时阻断）",
          metrics: [
            { label: "已锁定 Pending", value: `${amt.toFixed(2)}` },
            { label: "剩余可用余额", value: `${Math.max(0, balance - amt).toFixed(2)}` },
            { label: "Tx2 处理结果", value: "入池拒绝" },
          ],
          logs: [
            { status: "valid", title: "Tx1 通过六重入池校验", detail: `验证 ECDSA 签名、公钥-地址绑定与 Nonce=4 合法，实时锁定待支出余额 ${amt}。` },
            { status: "valid", title: "拦截同 Nonce 冲突交易 Tx2", detail: "Mempool 检测到发送方 Nonce=4 已被占用，且扣除 Pending 锁定后可用余额不足。" },
            { status: "valid", title: "双花企图被彻底阻断", detail: "Tx2 在入池入口即返回 400 拒绝，配合多确认机制保障商户资金安全。" },
          ],
        },
      };
    },

    async runTimestampSimulation({ mode = "past" }) {
      const isPast = mode === "past";
      const mtp = 1766670240;
      const now = 1766670360;
      const maxFuture = now + 7200;
      const evilTs = isPast ? mtp - 3600 : maxFuture + 5400;

      return {
        attack_type: "timestamp",
        mode,
        mtp,
        now,
        max_future: maxFuture,
        evil_ts: evilTs,
        marker_pct: isPast ? 14 : 88,
        vulnerable: {
          outcome: isPast ? "过去时间篡改上链（难度被压低）" : "未来时间篡改上链（破坏出块节奏）",
          metrics: [
            { label: "恶意时间戳偏移", value: isPast ? "-60 分钟" : "+210 分钟" },
            { label: "MTP / 漂移校验", value: "已关闭" },
            { label: "难度调节影响", value: isPast ? "异常下调 -1" : "时间轴漂移" },
          ],
          logs: [
            { status: "warn", title: isPast ? "构造极端过去时间戳区块" : "构造极端未来时间戳区块", detail: `恶意矿工将新块 timestamp 设为 ${utils.formatTime(evilTs)} 并完成 PoW 求解。` },
            { status: "danger", title: "缺少时间窗协议约束", detail: "节点未校验中位时间过去值（MTP）及最大未来漂移上限，直接接收非法区块。" },
            { status: "danger", title: "干扰全网动态难度调节", detail: "伪造的出块间隔扭曲后续窗口平均耗时统计，降低全网共识安全性。" },
          ],
        },
        defended: {
          outcome: "防御拦截（超出合法时间窗）",
          metrics: [
            { label: "MTP 下限", value: utils.formatTime(mtp).slice(11) },
            { label: "未来漂移上限", value: "+120 分钟" },
            { label: "区块判定", value: "协议拒绝" },
          ],
          logs: [
            { status: "info", title: "计算前序区块中位时间（MTP）", detail: `当前链 MTP 下限为 ${utils.formatTime(mtp)}，合法最大未来时间为 ${utils.formatTime(maxFuture)}。` },
            { status: "valid", title: isPast ? "命中 MTP 下限违例" : "命中最大未来漂移违例", detail: isPast ? "新块时间不大于前序中位时间 MTP，判定为历史时间倒拨攻击。" : "新块时间超出本地节点时间 + 2 小时容忍阈值，判定为未来时间伪造。" },
            { status: "valid", title: "拒绝恶意块上链", detail: "主链时间单调性与动态难度调节机制保持稳健。" },
          ],
        },
      };
    },

    /* ---------------- AI 系统安全评价与人工审计 Diff 示例数据 ---------------- */
    async getAiReport() {
      return {
        meta: "基于规划预设的 7 项核心密码学审计案例 · 阶段五将替换为最终实测定稿",
        scores: [
          { name: "哈希与链完整性", score: 96, grade: "优", tone: "valid" },
          { name: "ECDSA 签验安全", score: 94, grade: "优", tone: "valid" },
          { name: "Merkle 存在性证明", score: 95, grade: "优", tone: "valid" },
          { name: "交易状态机防双花", score: 92, grade: "优", tone: "valid" },
          { name: "PoW 共识与抗攻击", score: 86, grade: "良", tone: "warn" },
        ],
        matrix: [
          {
            module: "hash_utils.py",
            algo: "规范化 JSON + Double SHA-256",
            surface: "字典键顺序漂移、长度扩展攻击、PoW 非法字符串绕过",
            defense: "sort_keys=True 确定性序列化、双哈希、64 位合法十六进制与前导零双重校验",
            grade: "高可靠",
          },
          {
            module: "wallet.py",
            algo: "ECDSA (SECP256k1) + RFC6979",
            surface: "随机数 k 复用泄露私钥、签名延展性（High-S）、公钥-地址解绑冒充",
            defense: "确定性签名 + Low-S 规范化 + derive_address(pubkey)==sender 强制绑定",
            grade: "高可靠",
          },
          {
            module: "merkle.py",
            algo: "域分离 Merkle 二叉树 + SPV",
            surface: "叶子与内部节点哈希混淆引发第二原像攻击、奇数节点边界缺陷",
            defense: "0x00 叶子前缀 / 0x01 内部前缀域分离，独立无状态 SPV Proof 校验",
            grade: "高可靠",
          },
          {
            module: "blockchain.py",
            algo: "账户状态机 + Mempool 六重校验",
            surface: "历史重放攻击、负金额增发、浮点精度误差、同池双花",
            defense: "Decimal 精确金额、严格递增 Nonce、Pending 余额实时锁定、全链重放验证",
            grade: "高可靠",
          },
          {
            module: "security/*.py",
            algo: "确认数 / Checkpoint / MTP 策略",
            surface: "51% 私有分叉重组、极端过去/未来时间戳操纵难度",
            defense: "最小确认深度 + 关键高度检查点 + MTP 与最大未来漂移双边界校验",
            grade: "教学完备",
          },
        ],
        audits: [
          {
            id: "AUDIT-01",
            module: "core/models.py",
            severity: "高危",
            title: "交易签名载荷遗漏 nonce 与 public_key 字段",
            risk: "AI 初版仅对 sender/recipient/amount 计算签名摘要，攻击者可截获历史合法签名无限重放，或在转发阶段替换非绑定公钥。",
            fix: "重构 signing_payload()，将 sender、recipient、amount、timestamp、nonce、public_key 全部纳入规范化 JSON 签名载荷。",
            before: `# [AI 初版存在漏洞] 遗漏 nonce 与 public_key\ndef signing_payload(self) -> bytes:\n    data = {\n        "sender": self.sender,\n        "recipient": self.recipient,\n        "amount": self.amount,\n    }\n    return json.dumps(data).encode()`,
            after: `# [Human-Audited & Fixed] 覆盖全部核心字段并确定性序列化\ndef signing_payload(self) -> bytes:\n    data = {\n        "sender": self.sender,\n        "recipient": self.recipient,\n        "amount": str(self.amount),\n        "timestamp": self.timestamp,\n        "nonce": self.nonce,\n        "public_key": self.public_key,\n    }\n    return canonical_json(data).encode("utf-8")`,
          },
          {
            id: "AUDIT-02",
            module: "crypto/hash_utils.py",
            severity: "高危",
            title: "区块哈希直接对未排序 JSON 序列化，存在哈希漂移",
            risk: "未固定 sort_keys 与分隔符，跨模块反序列化或不同字典插入顺序会导致同一区块算出不同哈希值。",
            fix: "封装 canonical_json() 强制 sort_keys=True 与紧凑分隔符 (',', ':')，全系统统一调用。",
            before: `# [AI 初版存在漏洞] 键顺序与空白符未标准化\ndef hash_object(obj: dict) -> str:\n    raw = json.dumps(obj).encode()\n    return hashlib.sha256(raw).hexdigest()`,
            after: `# [Human-Audited & Fixed] 确定性序列化 + 双 SHA-256\ndef canonical_json(obj: Any) -> str:\n    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)\n\ndef double_sha256_hex(data: bytes) -> str:\n    return hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()`,
          },
          {
            id: "AUDIT-03",
            module: "core/models.py",
            severity: "高危",
            title: "交易金额使用 float 引发精度丢失与负值/NaN 边界漏洞",
            risk: "浮点数存在 0.1 + 0.2 != 0.3 误差，且未拦截 NaN/Infinity/负数金额，可构造负转账实现凭空增发。",
            fix: "改用 Decimal 精确表示金额，入池前强制校验 finite 且 amount > 0。",
            before: `# [AI 初版存在漏洞] 浮点计算且缺少 NaN/负值防护\namount: float\nif tx.amount != 0:\n    balances[tx.recipient] += tx.amount`,
            after: `# [Human-Audited & Fixed] Decimal 精度校验与严格正数约束\namount = Decimal(str(tx.amount))\nif not amount.is_finite() or amount <= Decimal("0"):\n    raise ValueError("交易金额必须为有限正数")`,
          },
          {
            id: "AUDIT-04",
            module: "crypto/hash_utils.py",
            severity: "中危",
            title: "PoW 难度校验仅检查 startswith，可被伪造字符串绕过",
            risk: "仅判断 block_hash.startswith('0' * d) 未限制总长度与十六进制字符集，输入 '0000XYZ' 即可通过校验。",
            fix: "增加长度等于 64 且全部属于小写十六进制字符集的正则/集合校验。",
            before: `# [AI 初版存在漏洞] 未校验 64 位十六进制合法性\ndef meets_difficulty(block_hash: str, difficulty: int) -> bool:\n    return block_hash.startswith("0" * difficulty)`,
            after: `# [Human-Audited & Fixed] 格式与前导零双重强校验\nHEX_CHARS = set("0123456789abcdef")\ndef meets_difficulty(block_hash: str, difficulty: int) -> bool:\n    if len(block_hash) != 64 or not set(block_hash).issubset(HEX_CHARS):\n        return False\n    return block_hash.startswith("0" * difficulty)`,
          },
          {
            id: "AUDIT-05",
            module: "crypto/merkle.py",
            severity: "中危",
            title: "Merkle 树未做叶子与内部节点域分离",
            risk: "叶子节点与内部拼接节点使用相同哈希域，理论上存在将内部节点伪装为叶子节点的第二原像攻击风险。",
            fix: "参照 RFC 6962 规范，叶子哈希加 0x00 前缀、内部节点拼接加 0x01 前缀。",
            before: `# [AI 初版存在漏洞] 叶子与内部节点无域分离\nleaf = sha256(tx_bytes)\nparent = sha256(left + right)`,
            after: `# [Human-Audited & Fixed] 0x00 / 0x01 前缀域分离防第二原像攻击\nleaf = sha256(b"\\x00" + tx_bytes)\nparent = sha256(b"\\x01" + left + right)`,
          },
          {
            id: "AUDIT-06",
            module: "crypto/wallet.py",
            severity: "高危",
            title: "ECDSA 签名采用随机 k 且未执行 Low-S 规范化",
            risk: "弱随机源下 k 值复用可直接代数反推私钥；未限制 s <= N/2 存在交易签名延展性（Malleability）隐患。",
            fix: "启用 RFC6979 确定性签名，并强制执行 sigencode_string_canonize（Low-S 规范）。",
            before: `# [AI 初版存在漏洞] 非确定性签名且未限制 Low-S\nsig = sk.sign(payload, hashfunc=hashlib.sha256)`,
            after: `# [Human-Audited & Fixed] RFC6979 确定性签名 + Low-S 规范化\nsig = sk.sign_deterministic(\n    payload,\n    hashfunc=hashlib.sha256,\n    sigencode=ecdsa.util.sigencode_string_canonize,\n)`,
          },
          {
            id: "AUDIT-07",
            module: "core/blockchain.py",
            severity: "中危",
            title: "区块接收未校验时间戳合法性，易遭难度操纵",
            risk: "恶意矿工可随意填写过去或未来时间戳，误导动态难度算法并扰乱区块时间顺序。",
            fix: "引入中位时间过去值（MTP）下限校验与最大未来漂移（+2 小时）上限拦截。",
            before: `# [AI 初版存在漏洞] 直接信任矿工上报的时间戳\ndef accept_block(self, block):\n    self.chain.append(block)`,
            after: `# [Human-Audited & Fixed] MTP 下限 + 未来漂移双重校验\nif block.header.timestamp <= self.get_median_time_past():\n    raise ValueError("区块时间戳早于或等于 MTP 下限")\nif block.header.timestamp > time.time() + MAX_FUTURE_DRIFT:\n    raise ValueError("区块时间戳超出允许的最大未来漂移")`,
          },
        ],
        limitations: [
          "当前系统运行在单进程内存与 JSON 持久化模式下，尚未实现真实 P2P 网络广播、Gossip 同步与女巫攻击（Sybil Attack）防护。",
          "PoW 教学难度范围限定在 1–5（便于演示与秒级出块），远低于比特币主网全网算力安全边际。",
          "演示钱包为方便密码学验签教学，在内存中保存测试私钥；真实生产环境须引入助记词（BIP-39）、硬件安全模块（HSM）与密钥加密存储。",
        ],
        recommendations: [
          "引入基于 WebSocket / libp2p 的多节点分布式网络层，真实模拟网络分区与孤块传播延迟。",
          "结合 UTXO 模型或账户状态 Trie（MPT），增强轻节点对账户余额的状态存在性证明能力。",
          "在自动化 CI 流程中集成静态安全扫描（Bandit）与属性模糊测试（Hypothesis），形成持续密码学审计闭环。",
        ],
      };
    },
  };

  ChainLab.api = api;
})(window);
