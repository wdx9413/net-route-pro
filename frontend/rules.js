/* exported ruleFeature */
var ruleFeature = (() => {
  const glyph = (path) => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${path}"/></svg>`;
  function render(config, { button, esc, targetName }) {
    const rules = config.rules;
    const last = rules.length - 1;
    const move = (rule, direction, label, edge) => button(
      glyph("m6 15 6-6 6 6"), `${direction}-rule`, rule.id,
      `aria-label="${label}" title="${label}" ${edge ? "disabled" : "data-movable"}`,
    );
    const rows = rules.map((rule, index) => {
      const local = rule.kind === "local";
      const fallback = rule.kind === "fallback";
      const keyword = rule.domain_match === "keyword";
      const sites = (rule.geosite || []).map(tag => `GEOSITE ${tag}`);
      const addresses = (rule.geoip || []).map(tag => `GEOIP ${tag}`);
      const geoSummary = [sites[0], addresses[0]].filter(Boolean).join(" · ");
      const source = rules.find(x => x.id === rule.use_set);
      const items = [rule.transport?.toUpperCase(), rule.scene, rule.expires_at && (rule.expires_at*1000 <= Date.now() ? "已过期" : "到期 " + new Date(rule.expires_at*1000).toLocaleString("zh-CN")),...(source ? ["引用 " + source.name] : []), ...(rule.processes || []),
        ...(rule.interface_when ? [rule.interface_when + (rule.absent ? " 不存在" : " 存在")] : []), ...(rule.domains || []), ...(rule.cidrs || []), ...sites, ...addresses].filter(Boolean);
      const matches = fallback ? "其余所有流量" : items.join(" · ") || (rule.ports?.length ? "全部目标（仅按端口）" : "无匹配项");
      const description = `<p class="domains">${esc(matches)}</p>`;
      const targetOutlet = (config.outlets || []).find((outlet) => outlet.id === rule.target);
      const defaultPlatforms = rule.id === "corporate-network"
        ? ["Darwin"]
        : targetOutlet?.interface === "system"
          ? ["Darwin", "Windows"]
          : ["Darwin", "Windows"];
      const platforms = (rule.platforms || defaultPlatforms)
        .map((id) => ({ Darwin: "macOS", Windows: "Windows" })[id] || id)
        .join(" / ");
      const action = rule.enabled ? "停用" : "启用";
      const state = fallback ? "兜底 · 始终启用" : rule.enabled ? "已启用" : "已停用";
      const name = esc(fallback ? "默认访问策略" : rule.name);
      const controls = `
        <span class="rule-state">${state}</span>
        ${fallback ? "" : button(`<span class="visually-hidden">${action}</span>`, "toggle-rule", rule.id,
          `role="switch" aria-checked="${rule.enabled}" aria-label="启用 ${name}" title="${action} ${name}"`)}
        ${button(glyph("m15 5 4 4M4 20l4.5-1L21 6.5 17.5 3 5 15.5Z"), fallback ? "fallback" : "edit-rule", rule.id, `aria-label="编辑 ${name}" title="编辑"`)}
        ${local || fallback ? "" : move(rule, "up", "上移", rule === rules[1]) + move(rule, "down", "下移", rule === rules[last - 1]) + button(glyph("M4 7h16M9 7V4h6v3m-9 0 1 14h10l1-14m-8 4v6m4-6v6"), "delete-rule", rule.id, `aria-label="删除 ${name}" title="删除"`)}
      `;
      return `<section ${fallback ? 'id="fallback-rule"' : local ? 'id="local-rule"' : ""} class="rule-row ${rule.enabled ? "" : "disabled"}">
        <span class="order">${String(index + 1).padStart(2, "0")}</span>
        <div class="rule-main">
          <h3>${name}</h3>
          <div class="rule-meta">${esc(platforms)}${keyword ? ' <span class="badge">域名关键词</span>' : ""}${rule.ports?.length ? ` <span class="badge">端口 ${esc(rule.ports.join(" · "))}</span>` : ""}</div>
          ${items.length > 3 ? `<details class="rule-matches"><summary>${items.length} 个匹配项${geoSummary ? ` · ${esc(geoSummary)}` : ""}</summary>${description}</details>` : description}
        </div>
        <div class="destination">${glyph("M3 12h17m-6-6 6 6-6 6")}<span class="exit ${rule.target.startsWith("REJECT") ? "blocked" : ""}">${esc(targetName(rule.target))}${rule.strict ? " · 禁直连" : ""}${rule.backup || rule.backup_node ? " · 备用 " + esc(rule.backup_node || targetName(rule.backup)) : ""}</span></div>
        <div class="rule-actions" role="group" aria-label="${name}的操作">${controls}</div>
      </section>`;
    });
    return `<div class="section-head rule-heading">
      <label class="rule-search">${glyph("M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm-2 5 6 6")}<input type="search" id="rule-filter" aria-label="筛选规则" placeholder="搜索规则、条件或出口" autocomplete="off"></label>
      ${config.scene || rules.some(r => r.scene) ? button("场景 · "+esc(config.scene || "通用"), "scene") : ""}${button("备份与恢复", "backup-rules")}
      ${button("测试规则", "test-rule")}
      ${button(glyph("M12 4v16M4 12h16") + "添加规则", "new-rule", "", 'class="primary"')}</div>
      <div class="rule-list">
        <div class="rule-caption"><h2>规则顺序 <span class="badge">${rows.length}</span></h2><span>从上到下匹配，首条生效</span></div>
        ${rows.join("")}
        <p class="empty" id="rules-empty" role="status" hidden>没有匹配的规则，换个关键词试试。</p>
      </div>${button("撤销上次保存", "restore")}`;
  }

  function bindFilter(root, previous = "") {
    const filter = root.querySelector("#rule-filter");
    const rows = [...root.querySelectorAll(".rule-row")];
    const contents = rows.map(row => row.textContent.toLowerCase());
    filter.value = previous;
    filter.oninput = () => {
      const query = filter.value.trim().toLowerCase();
      rows.forEach((row, i) => { row.hidden = !contents[i].includes(query); });
      root.querySelectorAll("[data-movable]").forEach(button => { button.disabled = !!query; });
      const count = rows.filter(row => !row.hidden).length;
      root.querySelector(".rule-caption .badge").textContent = query ? count + " / " + rows.length : rows.length;
      root.querySelector("#rules-empty").hidden = count > 0;
    };
    if (previous) filter.oninput();
  }
  return { render, bindFilter };
})();
