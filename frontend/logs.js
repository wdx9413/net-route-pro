/* exported logFeature */
var logFeature = (() => {
  function render(data, { button, date, esc, logView, logQuery, logOrder }) {
    const connectionRows = logView === "connections" ? data.items.map((item) => {
      const host = String(item.host || "");
      const isIp = host.includes(":") || /^\d+(\.\d+){3}$/.test(host);
      const canRoute = /^[a-z0-9.-]+$/i.test(host) || isIp;
      const fallback = !item.rule || item.rule === "MATCH";
      const label = fallback ? "添加出口" : "更换出口";
      const action = canRoute
        ? `<button data-action="connection-route" data-id="${esc(item.record_id)}" data-host="${esc(isIp ? "" : host)}" data-ip="${esc(isIp ? host : "")}">${label}</button><button data-action="connection-block" data-process="${esc(item.process || "")}" data-port="${esc(item.port || "")}" data-host="${esc(isIp ? "" : host)}" data-ip="${esc(isIp ? host : "")}">阻断</button>`
        : "—";
      const up = item.upload ?? 0, down = item.download ?? 0;
      const rate = item.duration_ms > 0 ? ((up + down) * 1000 / item.duration_ms / 1024).toFixed(1) + " KiB/s" : "—";
      const activity = item.last_activity == null ? "未观测到流量变化" :
        `最近活动 ${date(item.last_activity)} · 空闲约 ${Math.max(0,item.last_seen-item.last_activity).toFixed(1)} 秒`;
      return `<tr><td><time>${date(item.started_at)}</time></td><td>${esc(host || item.destination || "未知地址")}<br><span class="muted">${esc(item.destination)} · ${esc(item.protocol)} · ${esc(item.process || "未知应用")}</span></td><td>${esc(item.rule || "未知")}<br>${esc(item.rule_payload)}</td><td>${esc(item.chains.join(" → ") || "—")}</td><td>${(item.duration_ms / 1000).toFixed(1)} 秒（估算）<br><span class="badge">${item.status === "active" ? "活动" : item.status === "interrupted" ? "中断" : "已结束"}</span><br><small>↑ ${(up/1024).toFixed(1)} KiB · ↓ ${(down/1024).toFixed(1)} KiB<br>平均合计 ${rate}<br>${activity}</small></td><td>${action}</td></tr>`;
    }).join("") : "";
    const eventRows = logView !== "connections" ? data.items.map((item) => `<tr><td><time>${date(item.time)}</time><br><span class="badge">${esc(item.kind)}</span></td><td colspan="4" class="message">${esc(item.message)}</td><td>${item.host ? button("添加出口", "host-rule", item.host) : "—"}</td></tr>`).join("") : "";
    const tabs = `<div class="log-tabs"><button data-action="log-view-connections" aria-pressed="${logView === "connections"}">连接</button><button data-action="log-view-events" aria-pressed="${logView === "events"}">事件</button><button data-action="log-view-blocked" aria-pressed="${logView === "blocked"}">阻断记录</button>${logView === "connections" ? `<button data-action="log-sort">${logOrder === "duration" ? "按时间排序" : "时长从高到低"}</button>` : ""}</div>`;
    const empty = logQuery ? "没有匹配日志" : logView === "connections" ? "暂无连接记录" : "暂无记录";
    const hint = logView === "connections" ? '<p class="help">存活和空闲均估算到最后一次采样。长连接可承载多次请求，存活时长不代表请求延迟。</p>' : "";
    const stats = data.stats ? `<details><summary>本机流量排行 · 保留的连接采样</summary><div class="traffic-grid">${Object.entries(data.stats).map(([key,rows]) =>
      `<section><strong>${esc(key)}</strong>${rows.map(([name,count,bytes]) => `<p>${esc(name)} · ${count} 次 · ${(bytes/1048576).toFixed(2)} MiB</p>`).join("") || "<p>暂无数据</p>"}</section>`).join("")}</div></details>` : "";
    return tabs + stats + (logView === "blocked" ? '<p class="help">筛选本机最近 2000 条事件中的阻断。核心断开或管理端未运行时可能缺失。</p>' : hint) + (logView === "connections" && data.sampling && !data.sampling.available ? '<p class="help">连接采样暂不可用。</p>' : "") + `<form class="search" id="search-form" novalidate><input aria-label="搜索日志" name="q" value="${esc(logQuery)}" placeholder="搜索 host、规则或出口"><button>搜索</button><button type="button" data-action="clear-search">清空</button></form><div class="table-wrap${data.items.length ? "" : " is-empty"}"><table><thead><tr><th>开始时间</th>${logView === "connections" ? "<th>Host / 目标</th><th>命中规则</th><th>出口链</th><th>连接存活时长与流量</th>" : '<th colspan="4">事件内容</th>'}<th>操作</th></tr></thead><tbody>${logView === "connections" ? connectionRows || `<tr><td colspan="6" class="empty">${empty}</td></tr>` : eventRows || `<tr><td colspan="6" class="empty">${empty}</td></tr>`}</tbody></table></div><div class="pagination"><span>共 ${data.total} 条 · 第 ${data.page} 页</span><div>${button("上一页", "prev", "", data.page === 1 ? "disabled" : "")}${button("下一页", "next", "", data.page * 50 >= data.total ? "disabled" : "")}</div></div>`;
  }

  return { render };
})();
