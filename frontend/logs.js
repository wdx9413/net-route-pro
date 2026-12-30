/* exported logFeature */
var logFeature = (() => {
  function render(data, { button, date, esc, logView, logQuery, logOrder, targetName, normalizeDomain, exactLogRule, savedRule }) {
    const join = host=>button("加入规则","join-rule",host);
    const change = host=>button("更换规则","change-rule",host);
    const fallbackView = logView === "fallback" || logView === "fallback-all";
    const showAssigned = logView === "fallback-all";
    function exitLabel(chains) {
      const outlet = chains.find(name=>name.startsWith("SUB::exit-"));
      return outlet ? targetName(outlet.slice("SUB::exit-".length)) : chains.map(name => name === "DIRECT" ? "直连" : name).join(" → ") || "—";
    }
    const ruleLabels = {domain:"精确域名",domainsuffix:"域名后缀",domainkeyword:"域名关键词",
      geosite:"域名集合",geoip:"地区网段",ipcidr:"IP 网段",dstport:"目标端口",processname:"应用"};
    const connectionRows = logView === "connections" ? data.items.map((item) => {
      const host = String(item.host || "");
      const isIp = host.includes(":") || /^\d+(\.\d+){3}$/.test(host);
      const fallback = /^match$/i.test(item.rule);
      const domain = isIp ? "" : normalizeDomain(host);
      const ip = isIp ? host : "";
      const assigned = domain && savedRule(domain);
      const pick = fallback && !assigned ? join(domain) : change(domain);
      const actions = domain || ip
        ? (domain && !/^[\d.]+$/.test(domain) ? pick : "") +
          button(exactLogRule(domain,ip) ? "编辑规则" : "创建规则", "connection-route", item.record_id,
            `data-host="${esc(domain)}" data-ip="${esc(ip)}"`)
        : "—";
      const up = item.upload ?? 0, down = item.download ?? 0;
      const rate = item.duration_ms > 0 ? ((up + down) * 1000 / item.duration_ms / 1024).toFixed(1) + " KiB/s" : "—";
      const activity = item.last_activity == null ? "未观测到流量变化" :
        `最近活动 ${date(item.last_activity)} · 空闲约 ${Math.max(0,item.last_seen-item.last_activity).toFixed(1)} 秒`;
      const kind = String(item.rule || "").toLowerCase().replaceAll("-","");
      const hit = fallback ? "兜底" : ruleLabels[kind] || item.rule || "未知";
      const status = item.status === "active" ? "活动" : item.status === "interrupted" ? "中断" : "已结束";
      const technical = [item.destination,item.protocol,item.process || "未知应用"].filter(Boolean).join(" · ");
      return `<tr>
        <td><details class="log-detail"><summary>${esc(host || item.destination || "未知地址")}</summary>
          <div>${esc(technical)}<br>${esc([item.rule,item.rule_payload].filter(Boolean).join(" · "))}<br>${esc(item.chains.join(" → "))}</div>
          <div>↑ ${(up/1024).toFixed(1)} KiB · ↓ ${(down/1024).toFixed(1)} KiB<br>平均合计 ${rate}<br>${activity}</div>
        </details><time>${date(item.started_at)}</time></td>
        <td>${esc(hit)}${assigned ? `<small>已保存 · ${esc(assigned.name)}</small>` : ""}</td>
        <td>${esc(exitLabel(item.chains))}</td>
        <td>${(item.duration_ms / 1000).toFixed(1)} 秒（估算）<small>${status}</small></td>
        <td><div class="log-actions">${actions}</div></td></tr>`;
    }).join("") : "";
    const eventRows = !fallbackView && logView !== "connections" ? data.items.map((item) => `<tr><td><time>${date(item.time)}</time><br><span class="badge">${esc(item.kind)}</span></td><td class="message">${esc(item.message)}</td><td>${item.host ? button("创建规则", "host-rule", item.host) : "—"}</td></tr>`).join("") : "";
    const tabs = `<div class="log-tabs"><button data-action="log-view-connections" aria-pressed="${logView === "connections"}">连接</button><button data-action="log-view-fallback" aria-pressed="${fallbackView}">兜底域名</button><button data-action="log-view-events" aria-pressed="${logView === "events"}">事件</button><button data-action="log-view-blocked" aria-pressed="${logView === "blocked"}">阻断记录</button>${logView === "connections" ? `<button data-action="log-sort">${logOrder === "duration" ? "按时间排序" : "时长从高到低"}</button>` : ""}</div>`;
    const empty = logQuery ? "没有匹配日志" : logView === "connections" ? "暂无连接记录" : "暂无记录";
    const hint = logView === "connections" ? '<p class="help">展开域名查看流量和原始记录。时长按采样估算，不代表请求延迟。</p>' : "";
    const stats = data.stats ? `<details><summary>本机流量排行 · 保留的连接采样</summary><div class="traffic-grid">${Object.entries(data.stats).map(([key,rows]) =>
      `<section><strong>${esc(key)}</strong>${rows.map(([name,count,bytes]) => `<p>${esc(name)} · ${count} 次 · ${(bytes/1048576).toFixed(2)} MiB</p>`).join("") || "<p>暂无数据</p>"}</section>`).join("")}</div></details>` : "";
    const search = `<form class="search" id="search-form" novalidate><input aria-label="搜索日志" name="q" value="${esc(logQuery)}" placeholder="${fallbackView ? "搜索域名" : "搜索域名、规则或出口"}"><button>搜索</button><button type="button" data-action="clear-search">清空</button></form>`;
    const pager = `<div class="pagination"><span>共 ${data.total} 条 · 第 ${data.page} 页</span><div>${button("上一页", "prev", "", data.page === 1 ? "disabled" : "")}${button("下一页", "next", "", data.page * 50 >= data.total ? "disabled" : "")}</div></div>`;
    const sampling = (fallbackView || logView === "connections") && data.sampling && !data.sampling.available
      ? '<p class="help">连接采样暂不可用。</p>' : "";
    if (fallbackView) {
      const toggle = showAssigned ? button("只看待分配","log-view-fallback") : button("显示已分配","log-view-fallback-all");
      const rows = data.items.map(item=>{
        const chain = exitLabel(item.chains);
        const action = item.assigned ? `<div class="log-actions assigned"><span class="muted">已指定 · ${esc([item.assigned_rule,targetName(item.assigned)].filter(Boolean).join(" → "))}</span>${change(item.host)}</div>` :
          `<div class="log-actions">${join(item.host)}${button("创建规则","assign-fallback",item.host)}</div>`;
        return `<tr><td>${esc(item.host)}</td><td>${esc(chain)}</td><td><time>${date(item.last_seen)}</time></td><td>${action}</td></tr>`;
      }).join("");
      const none = data.disabled ? "本机记录已关闭" : logQuery ? "没有匹配的域名" : showAssigned ? "暂无兜底域名" : "暂无待分配的兜底域名";
      return tabs + `<div class="fallback-tools">${search}${toggle}</div>
        <p class="help">按域名合并实际命中兜底的连接。${showAssigned ? "包含已有精确或后缀规则的域名。" : "已有精确或后缀规则的域名默认隐藏。"}</p>
        ${data.disabled ? "" : sampling}
        <div class="table-wrap log-table fallback-list"><table><thead><tr><th>域名</th><th>最近兜底出口</th><th>最近出现</th><th>操作</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4" class="empty">${none}</td></tr>`}</tbody></table></div>` + pager;
    }
    const connections = logView === "connections";
    const headers = connections ? ["域名 / 开始时间","当时命中","出口","连接时长","操作"] : ["时间","事件内容","操作"];
    const rows = connections ? connectionRows : eventRows;
    const note = logView === "blocked" ? '<p class="help">筛选本机最近 2000 条事件中的阻断。核心断开或管理端未运行时可能缺失。</p>' : hint;
    return tabs + sampling + search + `<div class="table-wrap log-table ${connections ? "connection-list" : "event-list"}">
      <table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join("")}</tr></thead>
      <tbody>${rows || `<tr><td colspan="${headers.length}" class="empty">${empty}</td></tr>`}</tbody></table></div>` +
      pager + note + stats;

  }

  return { render };
})();
