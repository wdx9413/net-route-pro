"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
let state,
  page = "rules",
  editRevision,
  submitEdit,
  dirty = false,
  busy = false,
  logPage = 1,
  logQuery = "",
  requestId = 0,
  profileRequest = 0,
  editorRequest = 0,
  logView = 'connections',
  logOrder = 'recent';
let nodeBrowser = { sourceId: "", query: "", delays: {}, probing: new Set(), batchTesting: false, batchDone: 0, batchTotal: 0 };
let nodeBrowserGeneration = 0;
const names = {
  rules: "规则列表",
  subscriptions: "外部订阅",
  exits: "出口管理",
  logs: "日志记录",
  performance: "网络检测",
  environment: "环境检测",
  guide: "使用说明",
};
const button = (text, action, id = "", extra = "") =>
  `<button data-action="${action}" data-id="${esc(id)}" ${extra}>${text}</button>`;
const outlets = () =>
  state.config.outlets || [
    { id: "DIRECT", name: "国内直连", type: "direct" },
    { id: "CORPORATE", name: "本地网络", type: "direct" },
    ...state.config.subscriptions.map((s) => ({
      ...s,
      type: "proxy",
      source: s.id,
      dns_mode: "custom",
      dns_servers: state.config.dns.public_servers || [],
    })),
  ];
const blockActions = [["REJECT", "禁止访问"], ["REJECT-DROP", "禁止访问 · 静默丢弃"]];
const targetName = (id) => blockActions.find(([key]) => key === id)?.[1] || outlets().find((s) => s.id === id)?.name || id;
const isProtectedExit = (x) =>
  x.id === "CORPORATE" || (x.type === "direct" && x.interface === "system");
const platformName = (platform) =>
  ({ Darwin: "macOS", Windows: "Windows" })[platform] || platform || "未知系统";
const platformOptions = [
  ["Darwin", "macOS"],
  ["Windows", "Windows"],
];
const rulePlatforms = (rule) =>
  rule.platforms ||
  (rule.id === "corporate-network"
    ? ["Darwin"]
    : outlets().find((outlet) => outlet.id === rule.target)?.interface === "system"
      ? ["Darwin", "Windows"]
      : platformOptions.map(([id]) => id));
function platformsField(platforms) {
  const selected = new Set(platforms);
  return `<fieldset class="field platform-field"><legend>规则生效平台</legend><div class="platform-options">${platformOptions
    .map(
      ([id, label]) =>
        `<label><input type="checkbox" name="platforms" value="${id}" ${selected.has(id) ? "checked" : ""}>${label}</label>`,
    )
    .join("")}</div><small class="help">只在勾选的平台启用这条规则；兜底规则始终对两端生效。</small></fieldset>`;
}
const date = (t) =>
  t
    ? new Intl.DateTimeFormat("zh-CN", {
        timeZone: "Asia/Shanghai",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).format(t * 1000)
    : "尚未更新";
function notify(message, error = false) {
  const n = $("#notice");
  n.hidden = !error && message === $("#pending").textContent + "。";
  n.className = error ? "error" : "";
  n.textContent = message;
}
async function api(path, body) {
  const response = await fetch(
    path,
    body
      ? {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": state.csrf,
          },
          body: JSON.stringify(body),
        }
      : {},
  );
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data.error), {canSkipDomains:data.can_skip_invalid_domains === true});
  return data;
}
let tunActive = false;
function setReuseAvailability(active) {
  tunActive = active;
  $("#test-reuse").disabled = !active;
  $("#reuse-result").textContent = active
    ? "按当前规则访问 Google 204，与列表所选节点无关。"
    : "测当前出口需开启 TUN。节点和分组可直接测速。";
}
function showStatusMessage(message, phase) {
  setReuseAvailability(false);
  $(".statusbar").dataset.running = phase;
  $("#status").textContent = message;
  $("#pending").textContent = "";
  $("#apply").hidden = $("#apply").disabled = true;
}
async function refreshStatus(seq) {
  try {
    const status = await api("/api/status");
    if (seq !== profileRequest) return;
    setReuseAvailability(Boolean(status.tun));
    $(".statusbar").dataset.running = String(status.running);
    $("#status").textContent = status.running
      ? `代理运行中 · ${status.version}${status.tun ? " · TUN 已开启" : " · TUN 未开启"}`
      : "代理未运行";
    $("#pending").textContent = status.running
      ? status.pending ? "有修改待应用" : "运行配置与保存配置一致"
      : "配置已保存；下次启动直接使用";
    $("#apply").hidden = $("#apply").disabled = !status.running;
  } catch {
    if (seq === profileRequest) showStatusMessage("无法读取代理状态，请刷新重试", "unknown");
  }
}
async function reload() {
  const seq = ++profileRequest;
  requestId++;
  showStatusMessage("正在读取代理状态…", "loading");
  try {
    const next = await api("/api/profile");
    if (seq !== profileRequest) return;
    state = next;
    if ($("#notice").classList.contains("error")) $("#notice").hidden = true;
    $("#check").disabled = false;
    $("#platform").textContent = `当前设备：${platformName(state.runtime?.platform)}`;
    // A stopped core can take seconds to refuse a loopback connection on Windows.
    void refreshStatus(seq);
    await render();
  } catch (e) {
    if (seq !== profileRequest) return;
    editorRequest++;
    state = undefined;
    $("#environment").hidden = $("#performance").hidden = $("#guide").hidden = true;
    $("#toolbar").hidden = $("#content").hidden = false;
    $("#check").disabled = true;
    showStatusMessage("无法读取代理状态", "unknown");
    notify(e.message || "无法连接本机服务，请重启管理页面。", true);
    $("#content").innerHTML =
      '<p class="empty">读取失败，请确认管理服务正在运行，再点击刷新。</p>';
  } finally {
    if (seq === profileRequest) $("#content").setAttribute("aria-busy", "false");
  }
}
async function act(payload) {
  if (busy) return false;
  busy = true;
  const locked = /** @type {NodeListOf<HTMLButtonElement>} */ (
    document.querySelectorAll("#content button:enabled, #editor button:enabled, #toolbar button:enabled, #quit-app:enabled")
  );
  locked.forEach((b) => { b.disabled = true; });
  $("#content").setAttribute("aria-busy", "true");
  let failure;
  try {
    const result = await api("/api/action", {
      revision: state.revision,
      ...payload,
    });
    notify(result.message);
    await reload();
  } catch (e) {
    if (payload.op !== "update") notify(e.message, true);
    failure = e;
  } finally {
    busy = false;
    locked.forEach((b) => {
      if (failure || !b.matches("#check, #apply")) b.disabled = false;
    });
    $("#content").setAttribute("aria-busy", "false");
  }
  if (failure) throw failure;
  return true;
}

function field(label, name, value = "", type = "text", help = "") {
  const id = "f-" + name;
  return `<label class="field" for="${id}"><span>${esc(label)}</span>${type === "textarea" ? `<textarea class="resize-none" id="${id}" name="${name}" aria-describedby="${id}-help">${esc(value)}</textarea>` : `<input id="${id}" name="${name}" type="${type}" value="${esc(value)}" autocomplete="${type === "password" ? "new-password" : "off"}" aria-describedby="${id}-help">`}<small class="help" id="${id}-help">${esc(help)}</small></label>`;
}
function select(label, name, options, value) {
  return `<label class="field" for="f-${name}"><span>${esc(label)}</span><select id="f-${name}" name="${name}">${options.map((o) => `<option value="${esc(o[0])}"${o[0] === value ? " selected" : ""}>${esc(o[1])}</option>`).join("")}</select></label>`;
}
const targets = () => outlets().map((s) => [s.id, s.name]);
const lines = (text) => text.split(/[\s,，]+/).filter(Boolean);
function normalizeDomain(value) {
  let host = value.replace(/[.。．｡]+$/, "").toLowerCase();
  if (/[^\x20-\x7e]/.test(host)) {
    if (
      /[/?#@:\\*[\]]/.test(host) ||
      host.split(/[.。．｡]/).some((l) => !l || l.startsWith("-") || l.endsWith("-"))
    )
      return "";
    try {
      host = new URL("https://" + host).hostname;
    } catch {
      return "";
    }
  }
  return host.length <= 253 &&
    /^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(host) &&
    host.split(".").every((l) => l.length <= 63)
    ? host
    : "";
}
function valid(name, message) {
  const e = $(`[name="${name}"]`);
  const details = e.closest("details");
  if (details) details.open = true;
  e.setAttribute("aria-invalid", "true");
  e.setAttribute("aria-errormessage", "form-error");
  e.focus();
  throw new Error(message);
}
function requireText(f, name) {
  const value = String(f.get(name) || "").trim();
  if (!value) valid(name, "请填写此项。");
  return value;
}
async function networkChoices() {
  const current = ++editorRequest;
  try {
    const { choices } = await api("/api/network");
    return current === editorRequest ? choices : null;
  } catch (error) {
    if (current === editorRequest) throw error;
    return null;
  }
}
const main = $("main");
const editor = $("#editor");
const nodes = $("#node-browser");
const confirmation = $("#confirmation");
// The node list is a separate workspace. Dialogs leave its content and
// scroll position intact, including when a confirmation overlays the editor.
function showDialog(dialog) {
  if (dialog.hidden) {
    dialog.hidden = false;
    dialog.showModal();
  }
}
function closeDialog(dialog) {
  dialog.close();
  dialog.hidden = true;
}
function openEditor(title, html, fn, submitLabel = "保存", trackChanges = true) {
  editor.trackChanges = trackChanges;
  editorRequest++;
  editRevision = state.revision;
  submitEdit = fn;
  $("#edit-form button.primary").textContent = submitLabel;
  $("#edit-form button.primary").disabled = false;
  $("#editor-title").textContent = title;
  $("#fields").innerHTML = html;
  $("#form-error").textContent = "";
  dirty = false;
  showDialog(editor);
  $("#fields").scrollTop = 0;
  $("#editor-title").focus({preventScroll:true});
}
function confirmAction(title, text, ok = "确认", danger = false) {
  return new Promise((resolve) => {
    if (!confirmation.hidden) return resolve(false);
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    $("#confirm-text").tabIndex = text.includes("\n") ? 0 : -1;
    $("#confirm-text").scrollTop = 0;
    $("#confirm-ok").textContent = ok;
    $("#confirm-ok").classList.toggle("danger",danger);
    if (editor.hidden) editorRequest++;
    const done = (value) => {
      closeDialog(confirmation);
      resolve(value);
    };
    $("#confirm-ok").onclick = () => done(true);
    $("#confirm-cancel").onclick = () => done(false);
    showDialog(confirmation);
    $("#confirm-cancel").focus();
  });
}
function dismissEditor() {
  closeDialog(editor);
  $("#fields").textContent = "";
  dirty = false;
}
async function closeEditor() {
  editorRequest++;
  if (
    dirty &&
    !(await confirmAction(
      "放弃未保存的修改？",
      "当前表单内容尚未保存。",
      "放弃修改", true,
    ))
  )
    return;
  dismissEditor();
}
const scenes = ["办公","家庭","热点"];
const sceneOptions = scenes.map(s => [s,s]);
function editScene() {
  const c = state.config;
  openEditor("切换场景", select("当前模式","scene",[["","只用通用规则"], ...sceneOptions, ["自动","自动识别"]],c.scene) +
    '<p class="help">应用后生效。自动模式按以下顺序匹配主网卡或系统路由中的网卡，未匹配时只用通用规则。同一网卡无法区分不同 Wi-Fi。</p>' +
    scenes.map(s => field(s+"网卡（可选）",s,c.scene_links?.[s])).join(""),
    f => act({op:"scene",revision:editRevision,scene:f.get("scene"),
      scene_links:Object.fromEntries(scenes.map(s => [s,f.get(s).trim()]).filter(pair => pair[1]))}));
}
function filePicker(id, accept, title, help) {
  return `<label class="file-picker" for="${id}">
    <input type="file" id="${id}" name="file" accept="${accept}" aria-label="${title}" aria-describedby="${id}-help">
    <span>${title}</span><span class="file-name" aria-hidden="true">未选择文件</span>
    <small class="help" id="${id}-help">${help}</small></label>`;
}
function bindFilePicker(id) {
  const input = $(id);
  input.onchange = () => {
    input.parentElement.querySelector(".file-name").textContent = input.files[0]?.name || "未选择文件";
  };
}
async function ruleBackup() {
  const current = ++editorRequest;
  const data = JSON.stringify(await api("/api/action",{op:"backup_rules"}),null,2);
  if (current !== editorRequest) return;
  openEditor("备份与恢复规则",
    '<div class="backup-head"><h3>当前规则</h3>' +
    `<a download="via-switch-pro.json" href="data:application/json;charset=utf-8,${encodeURIComponent(data)}">下载规则备份</a></div>` +
    '<p class="help">只备份自定义规则和兜底出口。文件可能含内部地址、应用名和备用节点名，请妥善保管。</p>' +
    '<details class="backup-content"><summary>查看或复制备份内容</summary>' +
    field("当前备份","current",data,"textarea") + '</details>' +
    '<h3 class="restore-title">从备份恢复</h3>' +
    filePicker("rule-file",".json","选择 JSON 文件","换设备后请核对平台、进程、网卡与场景。") +
    '<button type="button" id="clear-rule-file" hidden>移除文件</button>' +
    field("或粘贴备份内容","restore","","textarea"), async f => {
      const seq = editorRequest;
      const file = $("#rule-file").files[0];
      const raw = file ? await readYaml(file) : requireText(f,"restore");
      if (seq !== editorRequest) return false;
      checkImportSize(new window.Blob([raw]).size);
      const source = file ? "file" : "restore";
      let doc;
      try { doc = JSON.parse(raw); } catch { valid(source,"无法读取 JSON，请检查备份内容。"); }
      if (!Array.isArray(doc?.rules)) valid(source,"缺少规则列表。");
      const ids = [...new Set([doc.fallback,...doc.rules.flatMap(r => [r?.target,r?.backup])])]
        .filter(id => id && !blockActions.some(([key]) => key === id));
      const revision = editRevision;
      openEditor("核对本机出口", `<p>将替换自定义规则，共 ${doc.rules.length} 条。兜底动作 · ${esc(doc.fallback)}</p>` +
        ids.map((id,i) => select("原出口 "+id,"map"+i,[["","请选择本机出口"],...targets()],id)).join(""), async form => {
          const mapping = Object.fromEntries(ids.map((id,i) => [id,requireText(form,"map"+i)]));
          const request = {document:doc,mapping,revision};
          checkImportSize(new window.Blob([JSON.stringify(request)]).size);
          const seq = editorRequest;
          const preview = await api("/api/action",{op:"preview_rules",...request});
          if (seq !== editorRequest) return false;
          if (!await confirmAction("替换自定义规则和兜底动作？",["恢复 "+preview.count+" 条规则，保留本机规则。保存后需应用。",...preview.warnings].join("\n"),"确认恢复")) return false;
          return act({op:"restore_rules",...request});
        },"预览恢复");
      return false;
    },"核对出口");
  $("#f-current").readOnly = true;
  bindFilePicker("#rule-file");
  const picker = $("#rule-file"), clear = $("#clear-rule-file");
  picker.addEventListener("change", () => {
    clear.hidden = !picker.files.length;
    $("#f-restore").disabled = !clear.hidden;
  });
  clear.onclick = () => {
    picker.value = "";
    picker.dispatchEvent(new Event("change"));
    $("#f-restore").focus();
  };
}
function testRule() {
  openEditor("测试已保存的规则",
    field("域名或 IP", "host", "", "text", "只在本机推演，不发起连接。") +
    field("目标端口", "port", "443", "number") + select("传输协议","transport",[["tcp","TCP"],["udp","UDP"]],"tcp") +
    field("进程名（可选）", "process") + field("已知目标 IP（可选）", "ip") +
    '<output id="test-result" aria-live="polite"></output>', async f => {
      const out = $("#test-result");
      const { hits, observation, status, history, scene, snapshot, overdue } = await api("/api/action", {op:"test_rule", ...Object.fromEntries(f), host:requireText(f,"host")});
      out.textContent = [
        `保存配置推演 · ${scene || "通用"} · ${!status.running ? "核心未运行" : overdue ? "到期刷新待确认" : status.pending ? "有未应用修改" : "已应用"}`,
        snapshot ? "网卡快照 " + date(snapshot) : "没有快照，按网卡不存在推演",
        ...hits, "", "最近观测（历史样本，可能来自旧配置）",
        observation ? [date(observation.last_seen),observation.process,observation.rule,observation.rule_payload,
          observation.chains.join(" → ")].filter(Boolean).join(" · ") : history ? "没有匹配的连接" : "已关闭本机记录"
      ].join("\n");
      return false;
    }, "测试", false);
}
function outletField(name, options, value, manage) {
  const field = select("访问出口", name, options, value);
  return manage ? '<div class="rule-outlet">' + field +
    '<button type="button" data-action="goto-exits">管理出口</button></div>' : field;
}
function accessFields(rule, name, manage = false) {
  const blocked = rule.target.startsWith("REJECT");
  const options = targets();
  const selected = blocked ? rule.saved_route?.target : rule.target;
  if (!options.some(([id]) => id === selected)) options.unshift(["", "请选择访问出口"]);
  return select("访问策略", "access", [["allow","允许访问"],["deny","禁止访问"]], blocked ? "deny" : "allow") +
    outletField(name, options, selected, manage) +
    '<details id="deny-options"><summary>阻断方式</summary>' +
    select("命中时", "deny_mode", [["REJECT","立即拒绝"],["REJECT-DROP","静默丢弃，等待超时"]], rule.target) + '</details>';
}
function bindAccess(name) {
  const access = $("#f-access"), outlet = $("#f-" + name);
  const update = () => {
    const deny = access.value === "deny";
    outlet.parentElement.hidden = outlet.disabled = deny;
    $("#deny-options").hidden = !deny;
    $("[data-action=goto-exits]")?.parentElement.toggleAttribute("hidden", deny);
    outlet.onchange?.();
  };
  access.onchange = update;
  update();
}
function selectedAction(form, name) {
  if (form.get("access") === "deny") return form.get("deny_mode");
  if (!form.get(name)) valid(name, "请选择访问出口。");
  return form.get(name);
}
function editRule(id, host = "", ip = "", beforeId = "", selectTarget = false) {
  const existing = state.config.rules.find((r) => r.id === id);
  const r = existing || {
    id: "r" + Date.now().toString(36),
    name: host ? host + " 的访问规则" : "",
    domains: host ? [host] : [],
    cidrs: ip ? [ip.includes(":") ? ip + "/128" : ip + "/32"] : [],
    target: selectTarget ? "" : state.config.rules.find((r) => r.kind === "fallback").target,
    platforms: platformOptions.map(([id]) => id),
    enabled: true,
    kind: 'domain',
    domain_match: host ? 'exact' : 'suffix',
  };
  const local = r.kind === "local";
  const fromLog = host || ip;
  const sets = state.config.rules.filter(x => x.kind === "domain" && x.id !== r.id && !x.use_set &&
    [x.domains,x.cidrs,x.geosite,x.geoip].some(v => v?.length)).map(x => [x.id,x.name]);
  const proxies = outlets().filter(x => x.type === "proxy");
  openEditor(
    id ? "编辑规则" : host || ip ? "创建规则" : "添加规则",
    field("规则名称", "name", r.name) + '<div class="rule-pair">' +
      (local ? outletField("target", targets(), r.target, !fromLog) : accessFields(r, "target", !fromLog)) + "</div>" +
      (local ? "" : `<div id="failover" hidden>
        <label class="checklabel"><input id="auto-backup" type="checkbox" name="auto_backup"> 此规则的主出口不可用时切换备用线路</label>
        <div id="backup-choice"></div></div>`) +
      '<p id="block-note" class="help" hidden>只禁止命中的新连接。新规则排在本机规则之后，已有规则保留原顺序，前面的放行规则可能优先生效。</p>' +
      (fromLog && existing ? '<p class="help">正在编辑整条规则，修改会影响其中的所有地址。</p>' : "") +
      '<div class="rule-pair">' + field(
        "域名",
        "domains",
        (r.domains || []).join("\n"),
        "textarea",
        "每行一个，不带 * 或 URL 路径。中文域名会自动转为 Punycode。",
      ) +
      field("IP 网段", "cidrs", (r.cidrs || []).join("\n"), "textarea", "每行一个 IP 或网段，如 192.0.2.1 或 192.0.2.0/24。") + "</div>" +
      select("域名匹配", "domain_match", [["suffix", "域名及其子域名"], ["exact", "仅匹配此域名"], ["keyword", "包含指定关键词"]], r.domain_match || 'suffix') +
      `<details class="geo-options" ${r.geosite?.length || r.geoip?.length ? "open" : ""}><summary>地理分类 · GEOSITE 和 GEOIP</summary><div class="geo-fields">` +
      field("GEOSITE 域名集合", "geosite", (r.geosite || []).join("\n"), "textarea", "每行一个标签，如 cn、google。") +
      field("GEOIP 地址集合", "geoip", (r.geoip || []).join("\n"), "textarea", "每行一个标签，如 cn、lan。") +
      '</div></details><label class="checklabel" hidden><input type="checkbox" id="f-no_resolve" name="no_resolve"> 匹配网段和 GEOIP 时跳过 DNS 解析<small class="help">默认仅网段跳过解析。勾选或取消会同时修改两类条件。</small></label>' +
      (r.scene ? select("适用场景","scene",[["","所有场景"],...sceneOptions],r.scene) : "") +
      (r.expires_at ? select("有效期","duration",[["keep","保留原到期时间 "+date(r.expires_at)],["","永久"]],"keep") : "") +
      `<details id="advanced" ${r.use_set || r.processes?.length || r.interface_when || r.strict || r.transport || r.ports?.length ? "open" : ""}><summary>更多条件 · 应用、端口和地址引用</summary>` +
      (local ? "" : select("复用其他规则的地址集合", "use_set", [["","使用本条地址"],...sets], r.use_set) +
        '<small class="help">引用时请留空本条地址。来源规则停用后仍可复用，修改地址将同步生效。</small>' +
        select("快速选择应用","recent",[["","手动填写"],["*","所有应用（清空进程限制）"],...(state.config.recent_apps || []).map(p => [p,p])],"") +
        field("仅限这些进程", "processes", (r.processes || []).join("\n"), "textarea", "每行一个进程名，如 curl 或 chrome.exe。未识别进程时跳过本条。") +
        (r.interface_when ? field("网卡名", "interface_when", r.interface_when, "text", "留空始终生效。按系统路由中的网卡切换，如 en0 或 utun4。") +
        select("生效时机", "absent", [["no","网卡存在时"],["yes","网卡不存在时"]], r.absent ? "yes" : "no") : "") +
        `<div id="protection"><label class="checklabel"><input type="checkbox" name="strict" ${(r.saved_route || r).strict ? "checked" : ""}>仅允许代理线路（拒绝含直连成员的分组）</label>` +
        '</div>') +
      platformsField(rulePlatforms(r)) +
      select("匹配连接协议","transport",[["","全部（TCP 和 UDP）"],["tcp","TCP"],["udp","UDP"]],r.transport) +
      field("目标端口（可选）", "ports", (r.ports || []).join("\n"), "textarea", "留空匹配全部端口。每行一个端口或范围，如 443 或 8000-9000。仅填端口时匹配所有目标。") +
      "</details>" +
      `<label class="checklabel"><input name="enabled" type="checkbox" ${r.enabled ? "checked" : ""}> 启用这条规则</label>`,
    async (f) => {
      const rawDomains = lines(String(f.get("domains")));
      const cidrs = lines(String(f.get("cidrs")));
      const geosite = [...new Set(lines(String(f.get("geosite"))))];
      const geoip = [...new Set(lines(String(f.get("geoip"))))];
      const portText = lines(String(f.get("ports")));
      const platforms = f.getAll("platforms");
      if (!platforms.length) valid("platforms", "请至少选择一个生效平台。");
      if (portText.length > 100 || portText.some(p => {
        const [lo,hi] = p.split("-").map(Number);
        return !/^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?$/.test(p) || lo > 65535 || hi !== undefined && (hi <= lo || hi > 65535);
      }))
        valid("ports", "请填写 1 至 65535 的端口，每行一个，最多 100 项。");
      const processes = String(f.get("processes") || "").split("\n").map(v => v.trim()).filter(Boolean);
      if (!processes.length && !f.get("use_set") && !rawDomains.length && !cidrs.length && !geosite.length && !geoip.length && !portText.length)
        valid("domains", "请至少填写一项域名、网段、GEOSITE、GEOIP 或目标端口。");
      const keyword = f.get("domain_match") === "keyword";
      if (keyword && rawDomains.some(d => !/^(?=.*[A-Za-z0-9])[A-Za-z0-9._-]{1,253}$/.test(d)))
        valid("domains", "关键词需包含字母或数字，仅支持英文字母、数字、点、下划线和短横线。");
      const domains = keyword ? rawDomains.map(d => d.toLowerCase()) : rawDomains.map(normalizeDomain);
      if (domains.some((d) => !d))
        valid("domains", "请填写有效域名，不要包含星号或 URL。");
      const target = selectedAction(f, "target");
      if ((fromLog || (existing && !r.target.startsWith("REJECT"))) && target.startsWith("REJECT") && !await confirmAction("确认阻断范围？",
        [processes.join("、") || "所有应用",portText.join("、") || "全部端口",...domains,...cidrs,...geosite,...geoip,sets.find(([id]) => id === f.get("use_set"))?.[1]].filter(Boolean).join(" · "),"保存阻断")) return false;
      const insertBefore = !id && target.startsWith("REJECT") ? state.config.rules[1].id : beforeId;
      const duration = f.get("duration");
      const backup = f.has("auto_backup") ? f.get("backup") : "";
      if (f.has("auto_backup") && !backup) valid("backup","请选择备用线路，或关闭自动切换。");
      const byNode = backup.startsWith("node:");
      return act({
        op: "rule",
        revision: editRevision,
        ...(insertBefore ? { before_id: insertBefore } : {}),
        item: {
          ...r,
          kind: r.kind || 'domain',
          platforms,
          domain_match: f.get('domain_match'),
          name: requireText(f, "name"),
          domains: [...new Set(domains)],
          cidrs, geosite, geoip,
          ...(!local && Object.fromEntries(Object.entries({
            scene:f.get("scene") || "", expires_at:duration === "keep" ? r.expires_at : 0,
            processes:processes.length || r.processes ? processes : undefined, use_set:f.get("use_set"),
            interface_when:String(f.get("interface_when") || "").trim(), absent:f.get("absent") === "yes",
            strict:f.has("strict"), backup:byNode ? "" : backup, backup_node:byNode ? backup.slice(5) : ""
          }).filter(([key,value]) => value || key in r))),
          ...(skipDns.indeterminate || skipDns.parentElement.hidden ? {} : { no_resolve: f.has("no_resolve") }),
          ports: [...new Set(portText.map(p => p.includes("-") ? p : Number(p)))],
          ...(f.get("transport") ? {transport:f.get("transport")} : "transport" in r ? {transport:""} : {}),
          target,
          enabled: f.has("enabled"),
        },
      });
    },
  );
  const match = $("#f-domain_match");
  const domainField = $("#f-domains").parentElement;
  const originalHint = domainField.querySelector("small").textContent;
  match.onchange = () => {
    const keyword = match.value === "keyword";
    domainField.querySelector("span").textContent = keyword ? "域名关键词" : "域名";
    domainField.querySelector("small").textContent = keyword
      ? "每行一个，匹配域名任意位置，不区分大小写。例如 git 也会匹配 digital.example，容易误拦。"
      : originalHint;
  };
  match.onchange();
  if (!local) $("#f-recent").onchange = e => {
    const value = e.target.value;
    if (value) $("#f-processes").value = value === "*" ? "" : value;
    e.target.value = "";
  };
  const action = $("#f-target");
  action.onchange = () => {
    $("#block-note").hidden = !action.disabled;
    if (!local) {
      const outlet = !action.disabled && proxies.find(x => x.id === action.value);
      const route = r.saved_route || r;
      const toggle = $("#auto-backup");
      const strict = $("[name=strict]");
      $("#protection").hidden = $("#failover").hidden = strict.disabled = toggle.disabled = !outlet;
      toggle.checked = !!outlet && action.value === route.target && !!(route.backup || route.backup_node);
      function updateBackup() {
        const box = $("#backup-choice");
        const chosen = $("#f-backup")?.value ?? (route.backup_node ? "node:"+route.backup_node : route.backup);
        box.replaceChildren();
        if (!toggle.checked) return;
        const source = state.config.subscriptions.find(s => s.id === outlet.source);
        const mainNode = outlet.selected_node || outlet.target;
        const pool = state.config.mihomo?.smart_nodes?.[outlet.id];
        const excluded = new Set([mainNode,outlet.backup_node,...source.excluded_backups || [],...pool || []]);
        const options = [
          ["","请选择备用线路"],
          ...source.nodes.filter(n => !excluded.has(n)).map(n => ["node:"+n, "节点 · "+n]),
          ...proxies.filter(o => o.id !== outlet.id).map(o => [o.id,"出口 · "+o.name]),
          ...targets().filter(([id]) => id === "DIRECT" && !strict.checked && !outlets().some(o => o.id === id && o.interface === "system")).map(([id]) => [id,"直连 · "+targetName(id)+"（不经过代理）"])
        ];
        box.innerHTML = select("备用线路","backup",options,chosen) +
          `<small class="help">主用 · ${esc(pool ? "智能选路" : mainNode || outlet.name)}。按需每 5 分钟检测 Google 204。主线路恢复后优先使用，切换仅影响新连接。</small>`;
      }
      toggle.onchange = strict.onchange = updateBackup;
      $("#backup-choice").replaceChildren();
      updateBackup();
    }
  };
  if (!local) bindAccess("target");
  const skipDns = $("#f-no_resolve");
  let noResolve = r.no_resolve;
  skipDns.onchange = () => { noResolve = skipDns.checked; };
  function updateDnsChoice() {
    const cidr = !!lines($("#f-cidrs").value).length;
    const geo = !!lines($("#f-geoip").value).length;
    skipDns.parentElement.hidden = !cidr && !geo;
    // 同时含两类条件的旧规则，保留各自默认值，直到用户明确选择。
    skipDns.indeterminate = noResolve === undefined && cidr && geo;
    skipDns.checked = noResolve ?? (cidr && !geo);
  }
  $("#f-cidrs").oninput = $("#f-geoip").oninput = updateDnsChoice;
  updateDnsChoice();
}
function editSubscription(id) {
  const s = state.config.subscriptions.find((s) => s.id === id) || {
    id: "s" + Date.now().toString(36),
    name: "",
    target: "",
    selections: {},
  };
  openEditor(
    id ? "编辑订阅来源" : "添加外部订阅",
    field("订阅名称", "name", s.name) +
      field(
        "订阅地址",
        "url",
        s.url === templateUrl ? "" : s.url || "",
        "url",
        id
          ? "修改地址后自动更新缓存。"
          : "Clash 格式 HTTPS 链接。保存后自动更新缓存，再到出口管理选择节点。",
      ),
    async (f) => {
      const url = String(f.get("url")).trim();
      if (!id && !url) valid("url", "请填写订阅地址。");
      if (url && !url.startsWith("https://"))
        valid("url", "订阅地址必须以 https:// 开头。");
      const saved = await act({
        op: "subscription",
        revision: editRevision,
        item: {
          id: s.id,
          name: requireText(f, "name"),
          url,
          target: s.target,
          selections: s.selections,
        },
      });
      if (saved && url && (url !== s.url || s.cached === false)) {
        dismissEditor();
        notify("地址已保存，正在下载订阅…");
        try {
          await act({ op: "update", id: s.id });
        } catch (error) {
          notify("地址已保存。" + error.message + "可点击“更新缓存”重试。", true);
        }
        return false;
      }
      return saved;
    },
  );
}
const importKinds = [["yaml", "粘贴 YAML"], ["file", "本地 YAML 文件"], ["links", "粘贴节点链接"], ["https", "HTTPS 订阅地址"]];
const templateUrl = "https://example.invalid/subscription";
function emptySubscription(s) {
  return s.id === "primary" && s.url === templateUrl && !s.cached && !s.target;
}
function editImport(id) {
  const sources = state.config.subscriptions;
  const emptyDefault = sources.find(emptySubscription);
  if (!id && emptyDefault) id = emptyDefault.id;
  const sourceName = (value) => sources.find(s => s.id === value)?.name || "";
  openEditor(
    "导入订阅",
    '<div id="import-fields"><div class="import-options">' +
      select("保存到", "source_id", [["", "新建订阅"], ...sources.map(s => [s.id, emptySubscription(s) ? s.name : `替换 · ${s.name}（${s.id}）`])], id) +
      field("订阅名称", "name", sourceName(id)) + '</div>' +
      select("导入方式", "kind", importKinds, emptyDefault && id === emptyDefault.id ? "https" : "yaml") +
      field("YAML 内容", "yaml", "", "textarea", "粘贴包含节点或分组的 Clash 配置。导入后保存在本机。") +
      filePicker("f-file",".yaml,.yml","选择 YAML 文件","请选择 UTF-8 编码的 Clash 配置文件。") +
      field("节点链接", "links", "", "textarea", "支持 VLESS、Hysteria 2、Trojan 和 SS，每行一个链接。") +
      field("订阅地址", "https", "", "url", "预览时将通过本机服务读取 HTTPS 订阅。后续更新缓存只更新节点和分组。") +
      '<label class="checklabel"><input id="f-include_rules" type="checkbox" name="include_rules"> 同时导入分流规则和兜底出口</label>' +
      '<p class="help">请只导入可信来源。勾选后，规则会排在现有自定义规则前，MATCH 会修改兜底。请求总大小不超过 256,000 字节。</p></div>',
    previewImport, "预览导入",
  );
  bindFilePicker("#f-file");
  let previousName = sourceName(id);
  $("#f-source_id").onchange = () => {
    const name = $("#f-name");
    const next = sourceName($("#f-source_id").value);
    if (!name.value.trim() || name.value === previousName) name.value = next;
    previousName = next;
  };
  function showSource() {
    const kind = $("#f-kind").value;
    for (const [key] of importKinds) {
      const input = $("#f-" + key);
      input.parentElement.hidden = input.disabled = key !== kind;
      input.spellcheck = false;
    }
    const rules = $("#f-include_rules");
    rules.parentElement.hidden = rules.disabled = kind === "links";
    if (rules.disabled) rules.checked = false;
  }
  $("#f-kind").onchange = showSource;
  showSource();
}
function checkImportSize(bytes) {
  if (bytes > 256000) throw new Error("导入请求超过 256,000 字节，请精简内容后重新预览。");
}
async function readYaml(file) {
  if (!file) valid("file", "请选择 YAML 文件。");
  checkImportSize(file.size);
  const bytes = await new Promise((resolve, reject) => {
    const reader = new window.FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("读取文件失败，请重新选择。"));
    reader.readAsArrayBuffer(file);
  });
  try {
    return new window.TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("文件不是有效的 UTF-8，请转换编码后重试。");
  }
}
function importSummary(snapshot, preview) {
  // 分组名称和规则目标也可能含有链接或凭据。预览只展示可公开的摘要字段。
  const privateText = /:\/\/|[\r\n]|:[^:\s@]+@|(?:token|secret|password|passwd|uuid|api[-_]?key)\s*[:=]|\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b/i;
  const safe = value => privateText.test(value) ? "已隐藏" : value;
  const replaced = state.config.subscriptions.find(s => s.id === snapshot.source_id);
  return [
    replaced ? `替换订阅“${safe(replaced.name)}”，保存为“${safe(snapshot.name)}”` : `新建订阅“${safe(snapshot.name)}”`,
    `${preview.nodes} 个节点 · ${preview.groups} 个分组`,
    `选用分组或节点“${safe(preview.target)}”`,
    preview.fallback ? `兜底出口将改为“${safe(preview.fallback)}”` : "兜底出口保持不变",
    preview.rules.length ? `将在现有自定义规则之前插入 ${preview.rules.length} 条分流规则` : "不导入分流规则",
    ...(preview.warnings || []).map(w => "注意 · "+safe(w)),
    ...preview.rules.map(rule => `${safe(rule.match)} → ${safe(rule.target)}`),
  ].join("\n");
}
async function previewImport(f) {
  const submit = $("#edit-form button.primary");
  if (submit.disabled) return false;
  const fields = $("#import-fields");
  const name = requireText(f, "name");
  const kind = String(f.get("kind"));
  const fileInput = $("#f-file");
  const file = fileInput.files[0];
  const seq = editorRequest;
  function stale() {
    if (seq !== editorRequest || editor.hidden) return true;
    const current = new FormData($("#edit-form"));
    const changed = fileInput.files[0] !== file || ["name", "source_id", "kind", "include_rules", kind]
      .some(key => key !== "file" && current.get(key) !== f.get(key));
    if (editRevision === state.revision && !changed) return false;
    $("#form-error").textContent = changed ? "内容已变化，请重新预览。" : "配置已变化，请返回后重新导入。";
    return true;
  }
  submit.disabled = true;
  submit.textContent = "正在预览…";
  try {
    const content = kind === "file" ? await readYaml(file) : String(f.get(kind));
    if (stale()) return false;
    if (!content.trim()) valid(kind, "请提供非空的订阅内容。");
    if (kind === "https" && (!/^https:\/\//i.test(content) || $("#f-https").validity.typeMismatch))
      valid(kind, "请填写完整的 HTTPS 订阅地址。");
    const snapshot = {
      revision: editRevision, name, source_id: f.get("source_id"), kind: kind === "file" ? "yaml" : kind,
      content, include_rules: f.has("include_rules"),
    };
    function requestPreview() {
      const request = { op: "preview_import", ...snapshot };
      checkImportSize(new window.Blob([JSON.stringify(request)]).size);
      return api("/api/action", request);
    }
    let result;
    try {
      result = await requestPreview();
    } catch (error) {
      if (!error.canSkipDomains) throw error;
      if (stale()) return false;
      const retry = await confirmAction("放行域名格式有误", error.message +
        "。可以跳过格式错误的放行域名并重新预览。被跳过的地址会继续匹配后续规则，阻断规则仍严格校验。", "跳过并重新预览");
      if (!retry || stale()) return false;
      snapshot.skip_invalid_domains = true;
      result = await requestPreview();
    }
    if (stale()) return false;
    const { preview } = result;
    if (!preview?.digest) throw new Error("预览结果不完整，请重新预览。");
    const payload = { op: "import", ...snapshot, digest: preview.digest };
    checkImportSize(new window.Blob([JSON.stringify(payload)]).size);
    fields.hidden = true;
    const confirmed = await confirmAction("导入预览", importSummary(snapshot, preview), "确认导入");
    if (!confirmed || stale()) return false;
    submit.textContent = "正在导入…";
    return await act(payload);
  } catch (error) {
    if (!stale()) throw error;
  } finally {
    if (fields.isConnected) {
      submit.disabled = false;
      submit.textContent = "预览导入";
      if (fields.hidden) {
        fields.hidden = false;
        submit.focus();
      }
    }
  }
  return false;
}
async function editExit(id, type = "direct") {
  const c = state.config;
  const row = outlets().find((x) => x.id === id) || {
    id: "e" + Date.now().toString(36),
    name: "",
    type,
    interface: "auto",
    service: c.network.service,
    dns_mode: type === "direct" ? "interface" : "custom",
    dns_servers: type === "direct" ? [] : c.dns.public_servers,
    selections: {},
    source: "",
    target: "",
  };
  const choices = row.type === "direct" ? await networkChoices() : [];
  if (!choices) return;
  const networks = choices.map((n) => [n.id, n.label]);
  // 配置会在机器之间同步，service 只是本机命名（macOS 的 Wi-Fi、Windows 的 default）。
  // 只有网卡本身也丢失时才提示重选，否则按网卡回退预选，避免留下无法保存的空选项。
  const exact = choices.find(
    (n) => n.interface === row.interface && n.service === row.service,
  );
  const selected = exact || choices.find((n) => n.interface === row.interface);
  if (row.type === "direct" && !selected)
    networks.unshift(["", "原网卡未检测到，请重新选择"]);
  let selection = { ...row.selections };
  let capture = () => {};
  openEditor(
    id ? "编辑出口" : "添加出口",
    field("出口名称", "name", row.name) +
      (row.type === "direct"
        ? select(
            "网络路径",
            "network_choice",
            networks,
            selected ? selected.id : "",
          ) +
          (id && selected && !exact
            ? '<p class="help">原网卡名称在本机不存在（配置会在机器之间同步），已按网卡回退选择；保存会把该出口的网卡命名更新为本机值。</p>'
            : "")
        : select(
            "订阅来源",
            "source",
            [["", "请选择订阅"], ...c.subscriptions.map((x) => [x.id, x.name])],
            row.source,
          ) + '<div id="exit-node-fields"></div>') +
      "<details><summary>DNS 设置</summary>" +
      select(
        "DNS 方式",
        "dns_mode",
        row.type === "direct"
          ? [
              ["interface", "跟随网卡"],
              ["custom", "指定 DNS"],
            ]
          : [["custom", "通过此代理查询"]],
        row.dns_mode,
      ) +
      field(
        "DNS 地址",
        "dns_servers",
        row.dns_servers.join("\n"),
        "textarea",
        "每行一个 IP 或 HTTPS DNS 地址；跟随系统网络时自动读取 VPN DNS，必须留空。",
      ) +
      "</details>",
    (f) => {
      capture();
      const item = {
        id: row.id,
        name: requireText(f, "name"),
        type: row.type,
        dns_mode: f.get("dns_mode"),
        dns_servers: lines(String(f.get("dns_servers"))),
      };
      if (f.get("network_choice") === "system") {
        item.dns_mode = "interface";
        item.dns_servers = [];
      }
      if (row.type === "proxy")
        Object.assign(item, {
          source: requireText(f, "source"),
          target: requireText(f, "target"),
          selections: selection,
          ...(f.get("outlet_backup") ? {backup_node:f.get("outlet_backup")} : {}),
        });
      return act({
        op: "exit",
        revision: editRevision,
        item,
        network_choice: f.get("network_choice"),
      });
    },
  );
  if (row.type === "direct") {
    function syncSystemDns() {
      const system = $("#f-network_choice").value === "system";
      $("#f-dns_mode").disabled = system;
      $("#f-dns_servers").disabled = system;
      if (system) {
        $("#f-dns_mode").value = "interface";
        $("#f-dns_servers").value = "";
      }
    }
    $("#f-network_choice").onchange = syncSystemDns;
    syncSystemDns();
  }
  if (row.type === "proxy") {
    function updateSource() {
      const source = c.subscriptions.find((x) => x.id === $("#f-source").value);
      selection =
        source && source.id === row.source ? { ...row.selections } : {};
      const groups = source ? source.groups : [],
        nodes = source ? source.nodes : [];
      const target = source && source.id === row.source ? row.target : "";
      $("#exit-node-fields").innerHTML =
        select(
          "出口分组或节点",
          "target",
          [
            ["", nodes.length ? "请选择分组或节点" : "请选择，未更新订阅请先更新缓存"],
            ...groups.map((g) => [g.name, "分组 · " + g.name]),
            ...nodes.map((n) => [n, "节点 · " + n]),
          ],
          target,
        ) + '<div id="subscription-members"></div>' +
        select("出口备用节点", "outlet_backup", [
          ["","不启用"],
          ...nodes.filter(n => !source.excluded_backups?.includes(n)).map(n => [n,n])
        ], source?.id === row.source ? row.backup_node : "") +
        '<small class="help">同一订阅内选择不同节点。出口先尝试备用节点，仍不可用时再按规则切换备用线路。按需每 5 分钟检测，仅影响新连接。</small>';
      capture = bindNodeSelection({ groups }, selection);
    }
    $("#f-source").onchange = updateSource;
    updateSource();
  }
}
function bindNodeSelection(s, selections) {
  const manual = s.groups.filter((g) => g.type === "select");
  function captureSelections() {
    manual.forEach((g, i) => {
      const input = $("#f-group" + i);
      if (input) selections[g.name] = input.value;
    });
  }
  function renderMembers() {
    const container = $("#subscription-members");
    container.innerHTML = "";
    let name = $("#f-target").value;
    const visited = new Set();
    let group;
    while (
      (group = s.groups.find((g) => g.name === name)) &&
      !visited.has(name)
    ) {
      visited.add(name);
      if (group.type !== "select") {
        container.insertAdjacentHTML(
          "beforeend",
          '<p class="help">' +
            esc(group.name) +
            "：本机不执行订阅的自动策略，默认使用组内首个成员。如需指定线路，请直接选择节点。</p>",
        );
        break;
      }
      const index = manual.indexOf(group);
      const member = selections[name] || group.proxies[0];
      container.insertAdjacentHTML(
        "beforeend",
        select(
          "节点 · " + name,
          "group" + index,
          group.proxies.map((n) => [n, n]),
          member,
        ),
      );
      $("#f-group" + index).onchange = () => {
        captureSelections();
        renderMembers();
        $("#f-group" + index).focus();
      };
      name = member;
    }
  }
  $("#f-target").onchange = () => {
    captureSelections();
    renderMembers();
  };
  renderMembers();
  return captureSelections;
}

function editFallback() {
  const c = state.config;
  const fallback = c.rules.find((r) => r.kind === "fallback");
  openEditor(
    "默认访问策略",
    accessFields(fallback, "fallback_target") +
      '<p class="help">只影响未命中其他规则的流量。新增或调整出口请前往出口管理。运行中保存后可点击“应用”；停止时下次启动生效。</p>',
    async (f) => {
      const value = selectedAction(f, "fallback_target");
      if (value.startsWith("REJECT") && !await confirmAction("开启白名单模式？", "所有未命中前面规则的接管流量都会被阻断。请先检查允许访问的规则。", "确认限制")) return false;
      return act({
        op: "fallback",
        revision: editRevision,
        target: value,
        interface: "",
      });
    },
  );
  bindAccess("fallback_target");
}
const geoVersion = () => state.geo?.version || "内置离线版";
async function updateGeo() {
  const result = $("#geo-result");
  const before = state.config;
  const settings = c => JSON.stringify([c.network, c.update_interval_hours, c.dns.corporate_servers]);
  result.className = "help";
  result.textContent = "正在下载并校验地理数据库…";
  try {
    await act({ op: "update_geo", revision: editRevision });
    // 更新数据库也会修改修订号。若网络设置被其他页面改过，保留旧修订号以触发冲突保护。
    if (state && result.isConnected) {
      if (settings(before) === settings(state.config)) editRevision = state.revision;
      $("#geo-version").textContent = geoVersion();
    }
    result.textContent = $("#notice").textContent;
  } catch (error) {
    result.className = "error";
    result.textContent = error.message;
  }
}
async function editSettings() {
  const choices = await networkChoices();
  if (!choices) return;
  const c = state.config;
  const current = choices.find(
    (row) =>
      row.interface === c.network.interface &&
      row.service === c.network.service,
  );
  const options = choices.filter((row) => row.interface !== "system").map((row) => [row.id, row.label]);
  if (!current)
    options.unshift([
      "",
      `保留当前配置：${c.network.service} · ${c.network.interface}（未检测到）`,
    ]);
  openEditor(
    "运行网络与更新设置",
    select(
      "本地网络使用的网卡",
      "network_choice",
      options,
      current ? current.id : "",
    ) +
      '<p class="help">请选择当前已连接的本地 Wi-Fi 或有线网卡，DNS 服务会同步关联。修改后需停止并重新启动代理。</p>' +
      select(
        "自动更新订阅缓存",
        "update_interval_hours",
        [
          ["0", "关闭 · 手动更新"],
          ["6", "每 6 小时"],
          ["24", "每天"],
        ],
        String(c.update_interval_hours),
      ) +
      field(
        "本地 DNS",
        "corporate_dns",
        c.dns.corporate_servers.join("\n"),
        "textarea",
        "留空自动读取所选网卡的 DNS；每行一个 IP。DNS 修改需停止后重新启动代理。",
      ) +
      select("本机连接与事件记录", "history_days", [["-1","按条数滚动保留"],["1","最多 1 天"],["7","最多 7 天"],["30","最多 30 天"],["0","清空并关闭记录"]], String(c.history_days ?? -1)) +
      '<small class="help">仅管理控制台连接与事件，不影响核心诊断文件。缩短保留时间会删除过期记录。</small>' +
      `<label class="checklabel"><input type="checkbox" name="pause_on_exit" ${c.mihomo?.pause_on_exit ? "checked" : ""}>核心意外退出时暂停主网卡（实验）</label>
      <p class="help">重启代理后生效。会中断这张网卡上的所有应用，停止代理可恢复。其他网卡和检测前的流量不受保护。远程使用请勿开启。</p>` +
      `<div class="section-head geo-update"><h3>地理数据库 <span class="muted" id="geo-version">${esc(geoVersion())}</span></h3>
        ${button("更新地理数据库", "update-geo", "", 'type="button"')}</div>
      <p class="help">GEOSITE 和 GEOIP 默认使用内置离线数据。手动更新后，若版本有变化，请重启代理。</p>
      <p id="geo-result" role="status"></p>`,
    async (f) => {
      const days = Number(f.get("history_days"));
      const changed = days !== (c.history_days ?? -1);
      if (changed && days >= 0 && !await confirmAction("调整本机记录？", "超过期限的记录将被清除。关闭记录会清空连接、阻断与事件历史，无法撤销。", "确认调整")) return false;
      const pause = f.has("pause_on_exit");
      if (pause && !c.mihomo?.pause_on_exit && !await confirmAction("允许暂停主网卡？","核心退出后将暂停主网卡，直到你停止代理。若管理程序也异常退出，需从系统设置重新启用网卡。","开启")) return false;
      return act({
        op: "settings",
        ...(changed ? {history_days:days} : {}),
        ...(pause || c.mihomo?.pause_on_exit ? {pause_on_exit:pause} : {}),
        revision: editRevision,
        network_choice: f.get("network_choice"),
        update_interval_hours: Number(f.get("update_interval_hours")),
        corporate_dns: lines(String(f.get("corporate_dns"))),
      });
    },
  );
}
const renderRules = (c) =>
  window.ruleFeature.render(c, { button, esc, targetName });

const renderExits = () =>
  '<div class="section-head intro"><p class="muted">规则通过出口选择网络路径。多个订阅出口可以共用一个订阅。</p>' +
  button("网络与更新设置", "settings") +
  "</div>" +
  ["direct", "proxy"]
    .map(
      (type) =>
        '<div class="grid outlets"><div class="section-head"><h2>' +
        (type === "direct" ? "本机网络出口" : "订阅出口") +
        "</h2>" +
        button("添加出口", type === "direct" ? "new-direct" : "new-proxy") +
        "</div>" +
        outlets()
          .filter((x) => x.type === type)
          .map(
            (x) =>
              '<section class="panel"><h3>' +
              esc(x.name) +
              '</h3><p class="exit">' +
              esc(
                type === "direct"
                  ? x.interface === "system" ? "跟随系统网络（含 VPN）" : x.interface === "auto" ? "自动选择网卡" : x.interface || "跟随本地网卡"
                  : x.target ? x.target + (x.backup_node ? " · 备用 " + x.backup_node : "") : "尚未选择节点",
              ) +
              '</p><p class="muted">' +
              esc(
                x.dns_mode === "interface" ? "DNS 跟随网卡" : "指定 DNS",
              ) +
              '</p><div class="row-actions">' +
              button("编辑", "edit-exit", x.id) +
              (type === "proxy" ? button("检测与保护", "inspect-exit", x.id) : "") +
              (isProtectedExit(x) ? "" : button("删除", "delete-exit", x.id)) +
              "</div></section>",
          )
          .join("") +
        "</div>",
    )
    .join("");

function welcome() {
  return `<section id="welcome" class="first-use">
    <h2>连接第一条线路</h2>
    <p>ViaSwitch Pro 是免费客户端。线路由你选择的服务商提供。</p>
    <details><summary>还没有订阅？查看服务商</summary>
      <p>以下为第三方邀请链接，注册或购买后我们可能获得奖励。服务可能收费，顺序不代表排名。也可使用其他服务商。</p>
      <div class="providers">${[["mojie","魔戒机场"],["linkcube","LinkCube"],["peiqian","赔钱机场"],["kitty","Kitty NetWork"],["nanocloud","NanoCloud"]]
        .map(([id,name]) => button(name+' <span>去注册 ↗</span>',"register",id)).join("")}</div>
      <p>在浏览器完成注册后，找到「复制订阅」并选择 Clash 格式，再回到这里粘贴。遇到证书警告请停止访问。</p>
    </details>
    <form id="setup-form">
      <label class="field">已有订阅 · Clash 订阅地址
        <input type="password" id="setup-url" autocomplete="off" placeholder="粘贴 https:// 开头的订阅地址" spellcheck="false">
      </label>
      <p>只导入节点和分组，保留本机分流规则。请勿粘贴注册链接或分享订阅地址。</p>
      <label class="checklabel"><input type="checkbox" id="setup-test" checked> 测速选节点 · 前 4 个候选各测 3 次 Google 204</label>
      <button class="primary">检查订阅</button>
    </form>
    <div id="setup-result" role="status"></div>
    <div class="setup-tools">${button("其他导入方式","import-sub")}${button("暂时跳过","skip-setup")}</div>
  </section>`;
}

function bindSetup() {
  const form = $("#setup-form"), input = $("#setup-url"), result = $("#setup-result");
  const next = form.querySelector("button");
  const probe = $("#setup-test");
  probe.onchange = input.oninput = () => { result.replaceChildren(); next.hidden = false; };
  form.onsubmit = async e => {
    e.preventDefault();
    if (next.disabled || next.hidden) return;
    const content = input.value.trim();
    if (!/^https:\/\/[^/\s]+/i.test(content)) {
      result.textContent = "请粘贴服务商提供的 HTTPS 订阅地址。";
      input.focus();
      return;
    }
    const snapshot = {revision:state.revision, kind:probe.checked ? "setup_test" : "setup", source_id:"primary",
      name:state.config.subscriptions[0].name, content, include_rules:false};
    probe.disabled = next.disabled = input.disabled = true;
    result.textContent = "正在读取订阅并检查节点…";
    try {
      const {preview} = await api("/api/action", {op:"preview_import", ...snapshot});
      if (!form.isConnected) return;
      next.hidden = true;
      result.innerHTML = `<strong>${preview.nodes} 个节点 · 已选 ${esc(preview.target)}</strong>
        <p>${preview.measurement ? `已测 ${preview.measurement.count} 个，所选节点 3 次成功，中位数 ${preview.measurement.median} ms。` : "按订阅顺序选择独立节点，未测速。"}开启 TUN 后按本机规则接管流量，系统可能要求授权。</p>
        <button class="primary">保存并开启 TUN</button> <button>仅保存</button>`;
      for (const save of result.querySelectorAll("button")) {
        save.onclick = async () => {
          if (busy) return;
          input.disabled = true;
          try {
            await act({op:"import", ...snapshot, digest:preview.digest});
            if (!save.classList.contains("primary")) return;
            const toggle = $("#toggle-tun");
            if (toggle.dataset.op === "start" && !toggle.disabled) toggle.click();
            else notify("订阅已保存。请检查左侧代理状态，手动开启或应用。");
          } catch {
            input.disabled = next.hidden = false;
            result.textContent = "保存失败，请重新检查订阅。";
          }
        };
      }
    } catch (err) {
      result.textContent = err.message;
    } finally {
      probe.disabled = next.disabled = input.disabled = false;
    }
  };
}

function quotaText(q) {
  if (!q) return "";
  const items = [];
  if (q.total && q.upload != null && q.download != null)
    items.push("剩余 " + (Math.max(0,q.total-q.upload-q.download)/1073741824).toFixed(2) + " GiB");
  if (q.expire && q.expire < 253402300800) items.push(date(q.expire)+" 到期");
  return esc(items.join(" · "));
}
function renderSubscriptions(c) {
  const sources = c.subscriptions.filter(s => !emptySubscription(s));
  const fresh = $("#desktop[data-pro]") && !sources.length && c.subscriptions.some(emptySubscription);
  if (fresh && !c.setup_done) return welcome();
  if (!sources.length) return `
    <section class="subscriptions first-use">
      <h2>订阅来源与缓存 <span class="badge">0</span></h2>
      <p>还没有外部订阅。导入订阅链接、YAML 文件或节点后，可以在「分组与节点」测速。</p>
      <div class="subscription-tools">
        ${button("导入第一条线路", "import-sub", "", 'class="primary"')}
        ${fresh ? button("开始引导","show-setup") : button("添加订阅", "new-sub")}
      </div>
    </section>`;
  const ready = sources.some(s => s.nodes.length);
  return `
  <p class="intro muted">${ready ? "到「分组与节点」测速，在「出口管理」选择节点。" : "还没有可用节点，请检查订阅地址并更新缓存。"}代理运行时，更新后需点「应用」。</p>
  <div class="grid subscriptions">
    <div class="section-head"><h2>订阅来源与缓存 <span class="badge">${sources.length}</span></h2>
      <div class="subscription-tools">${button("导入订阅", "import-sub")}${button("添加订阅", "new-sub")}</div></div>
    ${sources.map((s) => `
      <section class="panel">
        <div><h3>${esc(s.name)}</h3><p class="source-address">${s.local ? "本地导入" : s.url && s.url !== templateUrl ? esc(s.url.split("/").slice(0,3).join("/").split("?")[0]) : "未设置订阅地址"}</p></div>
        <div>${s.nodes.length} 个节点 · ${s.groups.length} 个分组<p>${quotaText(s.quota)}</p><p class="muted">${s.local ? "导入时间" : "缓存更新"}：${date(s.updated_at)}</p></div>
        <div class="row-actions">${s.local ? button("重新导入", "import-sub", s.id) : button("编辑订阅", "edit-sub", s.id) + button("更新缓存", "update", s.id)}${button("分组与节点", "browse-nodes", s.id)}${button("删除", "delete-sub", s.id)}</div>
        <p class="subscription-error error" role="alert" hidden></p>
      </section>`).join("")}
  </div>`;

}

function selectedSubscription() {
  return state.config.subscriptions.find((source) => source.id === nodeBrowser.sourceId);
}
function nodeStatistics(history, readings) {
  const samples = history.concat(readings).slice(-12);
  const good = readings.filter(Number.isFinite).sort((a,b) => a-b);
  const n = good.length;
  const success = `成功 ${n}/${readings.length} · 最近 ${samples.filter(Number.isFinite).length}/${samples.length}`;
  if (!readings.some(Number.isFinite)) {
    const error = readings.includes("failed") ? "本轮失败" : "本轮超时";
    return {samples, error, summary: success};
  }
  const delay = (good[Math.floor((n-1)/2)] + good[Math.floor(n/2)]) / 2;
  const p95 = good[Math.ceil(.95*n)-1];
  const spread = n > 1 ? `P95 ${p95} ms · 极差 ${good[n-1]-good[0]} ms` : "单次样本";
  const latest = readings.map(value => Number.isFinite(value) ? value : value === null ? "超时" : "失败");
  return {samples, delay, count:n, summary: `本轮 ${latest.join(" / ")} ms · ${spread} · ${success}`};
}
function nodeDelayMarkup(index) {
  const result = nodeBrowser.delays[index];
  if (nodeBrowser.probing.has(index)) return '<span class="node-delay pending">测速中…</span>';
  const detail = result?.summary ? `<small class="node-stats">${esc(result.summary)}</small>` : "";
  if (result?.delay !== undefined) return `<span class="node-delay good">${result.count === 1 ? "单次" : "P50"} ${result.delay} ms</span>${detail}`;
  if (result?.error) {
    const label = /未加载/.test(result.error) ? "未加载" : /超时|timeout/i.test(result.error) ? "超时" : result.label || "测试失败";
    return `<span class="node-delay failed" title="${esc(result.error)}">${label}</span>${detail}`;
  }
  return '<span class="node-delay muted">未测试</span>';
}
function renderNodeBrowserContent() {
  const source = selectedSubscription();
  if (!source) return;
  const query = nodeBrowser.query.trim().toLocaleLowerCase();
  const matches = (value) => String(value ?? "").toLocaleLowerCase().includes(query);
  const groupsByName = new Map(source.groups.map((group) => [group.name.replace(/^SUB::/, ""), group]));
  const nodesByName = new Map(source.nodes.map((name, index) => [name, index]));
  const hasMatch = (group, seen = new Set()) => {
    const key = group.name.replace(/^SUB::/, "");
    if (matches(group.name) || seen.has(key)) return matches(group.name);
    seen.add(key);
    return group.proxies.some((name) => {
      const nested = groupsByName.get(String(name).replace(/^SUB::/, ""));
      return matches(name) || (nested && hasMatch(nested, new Set(seen)));
    });
  };
  const renderGroupMembers = (group, path = new Set(), depth = 0, includeAll = false, uiPath = []) => {
    const key = group.name.replace(/^SUB::/, "");
    if (depth > 6 || path.has(key)) return '<p class="muted node-empty">分组引用已折叠。</p>';
    const nextPath = new Set(path).add(key);
    let entries = group.proxies.map((name) => {
      const index = nodesByName.get(name);
      const nested = groupsByName.get(String(name).replace(/^SUB::/, ""));
      return index !== undefined
        ? { kind: "node", name, index }
        : nested
          ? { kind: "group", name, group: nested }
          : { kind: "other", name };
    });
    entries = entries.filter((entry) => includeAll || !query || matches(group.name) || matches(entry.name) || (entry.group && hasMatch(entry.group, new Set(nextPath))));
    if (nodeBrowser.sortByDelay === "delay") {
      const ordered = entries.filter((entry) => entry.kind === "node").sort((a, b) => {
        const aDelay = nodeBrowser.delays[a.index]?.delay;
        const bDelay = nodeBrowser.delays[b.index]?.delay;
        if (aDelay === undefined && bDelay !== undefined) return 1;
        if (bDelay === undefined && aDelay !== undefined) return -1;
        return (aDelay ?? 0) - (bDelay ?? 0) || a.index - b.index;
      });
      let cursor = 0;
      entries = entries.map((entry) => entry.kind === "node" ? ordered[cursor++] : entry);
    }
    return entries.map((entry) => {
      if (entry.kind === "node") {
        const marked = source.preferences?.stars?.includes(entry.name);
        return `<div class="node-row" data-node-index="${entry.index}"><span class="node-name" title="${esc(entry.name)}">${esc(entry.name)}</span><span data-node-delay="${entry.index}" aria-live="polite">${nodeDelayMarkup(entry.index)}</span><button type="button" data-action="test-node" data-id="${entry.index}" ${nodeBrowser.probing.has(entry.index) || nodeBrowser.batchTesting ? "disabled" : ""}>测试</button><button data-action="favorite" data-id="${entry.index}" aria-pressed="${!!marked}" aria-label="收藏 ${esc(entry.name)}">${marked ? "★" : "☆"}</button><button data-action="use-node" data-id="${entry.index}">选用</button></div>`;
      }
      if (entry.kind === "group") {
        const childPath = [...uiPath, entry.group.name];
        const groupKey = JSON.stringify(childPath);
        const children = nodeBrowser.expandedGroups.has(groupKey) ? renderGroupMembers(entry.group, nextPath, depth + 1, includeAll || matches(group.name), childPath) : "";
        return `<details class="node-subgroup" data-group-key="${esc(groupKey)}" ${nodeBrowser.expandedGroups.has(groupKey) ? "open" : ""}>${groupHeader(entry.group)}<div class="node-list nested">${children}</div></details>`;
      }
      return `<div class="node-member">${esc(entry.name)}</div>`;
    }).join("") || '<p class="muted node-empty">没有匹配的节点。</p>';
  };
  const groupHeader = (group) => {
    const id = source.groups.indexOf(group);
    const indexes = new Set();
    const seen = new Set();
    function collect(item) {
      if (!item || seen.has(item)) return;
      seen.add(item);
      for (const name of item.proxies) {
        if (nodesByName.has(name)) indexes.add(nodesByName.get(name));
        else collect(groupsByName.get(String(name).replace(/^SUB::/, "")));
      }
    }
    collect(group);
    nodeBrowser.groupNodes.set(id, [...indexes]);
    return `<summary><span class="group-title"><strong>${esc(group.name)}</strong><span class="badge">${esc(group.type)}</span><span class="group-count">${group.proxies.length} 项</span><span class="group-result" role="status"></span></span><button type="button" data-action="test-group" data-id="${id}" aria-label="测试${esc(group.name)}分组的全部 ${indexes.size} 个节点">测整组 · ${indexes.size}</button></summary>`;
  };
  const groups = source.groups.filter((group) => !query || hasMatch(group));
  const renderGroup = (group) => {
    const groupKey = JSON.stringify([group.name]);
    const children = nodeBrowser.expandedGroups.has(groupKey) ? renderGroupMembers(group, new Set(), 0, matches(group.name), [group.name]) : "";
    return `<details class="node-group" data-group-key="${esc(groupKey)}" ${nodeBrowser.expandedGroups.has(groupKey) ? "open" : ""}>${groupHeader(group)}<div class="node-list group-nodes">${children}</div></details>`;
  };
  // 节点链接不带分组，沿用分组成员的转义、排序和测速逻辑显示完整列表。
  const saved = nodeBrowser.filter;
  const groupContent = saved ? `<div class="node-list">${renderGroupMembers({name:"",proxies:(source.preferences?.[saved] || []).filter(n=>nodesByName.has(n))})}</div>`
    : source.groups.length ? groups.map(renderGroup).join("")
    : `<div class="node-list">${renderGroupMembers({ name: "", proxies: source.nodes })}</div>`;
  $("#node-browser-content").innerHTML = `<section class="node-section"><h3>分组 <span class="badge">${groups.length} / ${source.groups.length}</span></h3>${groupContent || '<p class="empty node-empty">没有匹配的分组或节点。</p>'}</section>`;
  if (saved || !source.groups.length) $("#node-browser-content h3").textContent = "节点";
  updateNodeBrowserControls();
}
function updateNodeBrowserControls() {
  const source = selectedSubscription();
  if (!source) return;
  const busyTesting = nodeBrowser.batchTesting || nodeBrowser.probing.size > 0;
  $("#test-all-nodes").disabled = source.nodes.length === 0 || busyTesting;
  document.querySelectorAll("[data-action=test-group]").forEach(button => {
    const id = Number(button.dataset.id);
    const count = nodeBrowser.groupNodes.get(id).length;
    button.disabled = busyTesting || !count;
    const probingGroup = nodeBrowser.batchTesting && nodeBrowser.batchGroup === id;
    const label = probingGroup ? `测速中 ${nodeBrowser.batchDone}/${count}` : `测整组 · ${count}`;
    if (button.textContent !== label) button.textContent = label;
    const result = button.previousElementSibling.querySelector(".group-result");
    const text = nodeBrowser.groupResults.get(id) ?? "";
    if (result.textContent !== text) result.textContent = text;
  });
  $("#test-all-nodes").textContent = nodeBrowser.batchTesting ? `测速中 ${nodeBrowser.batchDone}/${nodeBrowser.batchTotal}` : `测试全部节点 · ${source.nodes.length}`;
  $("#test-all-nodes").setAttribute("aria-busy", String(nodeBrowser.batchTesting));
  $("#sort-nodes").textContent = nodeBrowser.sortByDelay === "delay" ? "恢复订阅顺序" : "按延时排序";
  $("#sort-nodes").setAttribute("aria-pressed", String(nodeBrowser.sortByDelay === "delay"));
  const nodeButtons = /** @type {NodeListOf<HTMLButtonElement>} */ (document.querySelectorAll("[data-action='test-node']"));
  nodeButtons.forEach((button) => {
    button.disabled = nodeBrowser.batchTesting || nodeBrowser.probing.has(Number(button.dataset.id));
  });
}
function updateNodeBrowserRows(index) {
  document.querySelectorAll(`[data-node-index="${index}"]`).forEach((row) => {
    row.querySelector("[data-node-delay]").innerHTML = nodeDelayMarkup(index);
    const button = /** @type {HTMLButtonElement} */ (row.querySelector("[data-action='test-node']"));
    button.disabled = nodeBrowser.batchTesting || nodeBrowser.probing.has(index);
  });
}
function sortNodeRowsByDelay() {
  if (nodeBrowser.sortByDelay !== "delay") return;
  const focusIndex = document.activeElement?.closest("[data-node-index]")?.getAttribute("data-node-index");
  document.querySelectorAll("#node-browser-content .node-list").forEach((list) => {
    const rows = /** @type {HTMLElement[]} */ ([...list.children].filter((child) => child.matches(".node-row")));
    rows.sort((a, b) => {
      const aDelay = nodeBrowser.delays[Number(a.dataset.nodeIndex)]?.delay;
      const bDelay = nodeBrowser.delays[Number(b.dataset.nodeIndex)]?.delay;
      if (aDelay === undefined && bDelay !== undefined) return 1;
      if (bDelay === undefined && aDelay !== undefined) return -1;
      return (aDelay ?? 0) - (bDelay ?? 0) || Number(a.dataset.nodeIndex) - Number(b.dataset.nodeIndex);
    });
    rows.forEach((row) => list.appendChild(row));
  });
  if (focusIndex !== undefined) {
    $(`#node-browser-content [data-node-index="${focusIndex}"] [data-action='test-node']`)?.focus();
  }
}
function openNodeBrowser(sourceId) {
  const source = state.config.subscriptions.find((item) => item.id === sourceId);
  if (!source) return;
  nodeBrowser = { sourceId, groupNodes: new Map(), groupResults: new Map(), query: "", delays: {}, probing: new Set(), batchTesting: false, batchDone: 0, batchTotal: 0, sortByDelay: "source", expandedGroups: new Set(), generation: ++nodeBrowserGeneration };
  setReuseAvailability(tunActive);
  $("#node-browser-title").textContent = source.name + " · 分组与节点";
  $("#node-browser-summary").textContent = `${source.groups.length} 个分组 · ${source.nodes.length} 个节点。HTTPS · www.gstatic.com/generate_204 · 每次 5 秒。每节点测 3 次，P50 和 P95 只算本轮成功样本。最近成功率保留 12 次。`;
  $("#node-filter").value = "";
  $("#node-search").value = "";
  renderNodeBrowserContent();
  if (nodes.hidden) {
    editorRequest++;
    nodes.origin = {scroll:main.scrollTop, focus:document.activeElement};
    $("#overview").hidden = true;
    nodes.hidden = false;
  }
  main.scrollTop = 0;
  $("#node-browser-title").focus();
}
function clearOverlappingResults(indexes) {
  for (const id of nodeBrowser.groupResults.keys()) {
    if (nodeBrowser.groupNodes.get(id).some(index => indexes.has(index))) {
      nodeBrowser.groupResults.delete(id);
    }
  }
}
async function measureNode(index) {
  const source = selectedSubscription();
  if (!source || nodeBrowser.probing.has(index)) return;
  const generation = nodeBrowser.generation;
  if (!nodeBrowser.batchTesting) clearOverlappingResults(new Set([index]));
  nodeBrowser.probing.add(index);
  updateNodeBrowserControls();
  updateNodeBrowserRows(index);
  try {
    const result = await api("/api/action", { op: "delay", source_id: source.id, name: source.nodes[index], kind: "node", repeat: true });
    if (nodeBrowser.generation !== generation) return;
    const history = nodeBrowser.delays[index]?.samples ?? [];
    nodeBrowser.delays[index] = nodeStatistics(history, result.samples ?? [result.delay]);
  } catch (error) {
    if (nodeBrowser.generation !== generation) return;
    const timeout = /超时|timeout/i.test(error.message);
    const samples = nodeBrowser.delays[index]?.samples ?? [];
    nodeBrowser.delays[index] = timeout ? nodeStatistics(samples, [null]) : {samples, error: error.message, label: "失败"};
  } finally {
    if (nodeBrowser.generation === generation) {
      nodeBrowser.probing.delete(index);
      updateNodeBrowserRows(index);
      sortNodeRowsByDelay();
      updateNodeBrowserControls();
    }
  }
}
async function measureAllNodes(groupId) {
  const source = selectedSubscription();
  if (!source || nodeBrowser.batchTesting || nodeBrowser.probing.size) return;
  const indexes = groupId === undefined ? [...source.nodes.keys()] : nodeBrowser.groupNodes.get(groupId);
  const generation = nodeBrowser.generation;
  nodeBrowser.batchGroup = groupId;
  const tested = new Set(indexes);
  clearOverlappingResults(tested);
  nodeBrowser.batchTesting = true;
  nodeBrowser.batchDone = 0;
  nodeBrowser.batchTotal = indexes.length;
  updateNodeBrowserControls();
  let cursor = 0;
  const worker = async () => {
    while (cursor < indexes.length && nodeBrowser.generation === generation) {
      const index = indexes[cursor++];
      await measureNode(index);
      if (nodeBrowser.generation !== generation) return;
      nodeBrowser.batchDone++;
      updateNodeBrowserControls();
    }
  };
  await Promise.all(Array.from({ length: Math.min(2, indexes.length) }, worker));
  if (nodeBrowser.generation !== generation) return;
  for (const [id, members] of nodeBrowser.groupNodes) {
    if (members.length && members.every(index => tested.has(index))) {
      const passed = members.filter(index => Number.isFinite(nodeBrowser.delays[index].delay));
      nodeBrowser.groupResults.set(id, `成功 ${passed.length}/${members.length}`);
    }
  }
  nodeBrowser.batchTesting = false;
  updateNodeBrowserControls();
}

const pages = {
  rules: renderRules,
  subscriptions: renderSubscriptions,
  exits: renderExits,
};

async function render() {
  editorRequest++;
  const route = location.hash.slice(1);
  page = Object.keys(names).includes(route) ? route : "rules";
  $("#title").textContent = names[page];
  document.title = names[page] + " · " + $("#product-name").textContent;
  document.querySelectorAll("nav a").forEach((a) => {
    if (a.getAttribute("data-page") === page) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  const utility = ["guide", "performance", "environment"].includes(page);
  $("#toolbar").hidden = $("#pending").hidden = $("#content").hidden = utility;
  $("#environment").hidden = page !== "environment";
  $("#guide").hidden = page !== "guide";
  $("#performance").hidden = page !== "performance";
  if (utility) {
    $("#notice").hidden = true;
    if (page !== "guide") document.getElementById(page).dispatchEvent(new Event("activate"));
    return;
  }
  const pageRender = pages[page];
  if (pageRender) {
    const query = $("#rule-filter")?.value;
    $("#content").innerHTML = pageRender(state.config);
    if ($("#setup-form")) bindSetup();
    if (page === "rules") window.ruleFeature.bindFilter($("#content"),query);
  } else await renderLogs();
}
function exactLogRule(host, ip) {
  const cidr = ip ? ip + (ip.includes(":") ? "/128" : "/32") : "";
  return state.config.rules.find(r=>r.kind==="domain" &&
    (host && r.domain_match==="exact" && r.domains.includes(host) || cidr && r.cidrs?.includes(cidr)));
}

function generalDomainRules() {
  return state.config.rules.filter(r=>r.kind==="domain" && r.enabled && r.domains.length &&
    rulePlatforms(r).includes(state.runtime.platform) && r.domain_match!=="keyword" &&
    !r.ports?.length && !r.processes?.length && !r.transport && !r.use_set && !r.interface_when &&
    !r.expires_at && !r.scene);
}
function savedDomainRule(eligible, host) {
  return eligible.find(r=>r.domains.some(d=>d===host || (r.domain_match!=="exact" && host.endsWith("."+d))));
}
function chooseLogRule(host, change) {
  const rules = state.config.rules;
  const eligible = generalDomainRules();
  const existing = savedDomainRule(eligible, host);
  if (!change && existing) return notify(host + " 已在规则「" + existing.name + "」中，保存的修改需应用后才会生效。");
  const editable = rule=>!rule.target.startsWith("REJECT") && !rules.some(other=>other.use_set===rule.id);
  if (existing && !editable(existing)) return notify("阻断或共享规则请到规则列表调整。",true);
  const move = existing?.domains.includes(host);
  const removeEmpty = move && existing.domains.length===1 && !["cidrs","geoip","geosite"].some(k=>existing[k]?.length);
  const choices = eligible.filter(r=>r!==existing && editable(r));
  if (!choices.length) return notify("没有可加入的通用域名规则，请点「创建规则」。",true);
  openEditor(change ? "更换规则" : "加入规则",
    `<p class="fallback-host">${esc(host)}</p>` +
    (existing ? `<p>当前规则 · ${esc(existing.name)}</p>` : "") +
    select("已有规则","rule_id",[["","请选择规则"],...choices.map(r=>[r.id,r.name])],"") +
    '<p class="help" id="join-scope"></p><p class="help">保存后需应用并重新连接。</p>',
    async form=>{
      const rule=choices.find(r=>r.id===form.get("rule_id"));
      if (!rule) valid("rule_id","请选择要加入的规则。");
      if (!change) return act({op:"rule",revision:editRevision,item:{...rule,domains:[...rule.domains,host]}});
      if (removeEmpty && !await confirmAction("移除空规则？",`移走 ${host} 后，「${existing.name}」将为空，确认同时移除该规则？`,"更换并移除")) return false;
      return act({op:"change_domain_rule",revision:editRevision,host,rule_id:rule.id,
        ...(removeEmpty ? {remove_empty:existing.id} : {})});
    },"保存到规则");
  const picker=$("#f-rule_id");
  picker.onchange=()=>{
    const rule=choices.find(r=>r.id===picker.value);
    $("#join-scope").textContent=!rule ? "" : rule.domain_match==="exact" ?
      (move && existing.domain_match!=="exact" ? "仅移动这个域名，子域名将不再由原后缀匹配。" : "仅匹配这个完整域名。") :
      "后缀匹配，包含子域名，不扩大到上级域名。";
  };
}

async function renderLogs() {
  const current = ++requestId;
  $("#content").innerHTML = '<p class="muted">正在读取日志…</p>';
  try {
    const data = await api("/api/logs?q=" + encodeURIComponent(logQuery) + "&page=" + logPage + "&view=" + logView + "&order=" + logOrder);
    if (current !== requestId || page !== "logs") return;
    logPage = data.page;
    const eligible = generalDomainRules();
    $("#content").innerHTML = window.logFeature.render(data, {
      button, date, esc, logView, logQuery, logOrder, targetName, normalizeDomain, exactLogRule,
      savedRule: host => savedDomainRule(eligible, host),
    });
  } catch (e) {
    if (current !== requestId || page !== "logs") return;
    notify(e.message, true);
    $("#content").innerHTML =
      '<p class="empty">日志读取失败，请点击刷新重试。</p>';
  }
}
$("#edit-form").oninput = () => {
  dirty = editor.trackChanges;
};
$("#edit-form").onsubmit = async (e) => {
  e.preventDefault();
  if (busy) return;
  $("#form-error").textContent = "";
  for (const input of editor.querySelectorAll("[aria-invalid]")) {
    input.removeAttribute("aria-invalid");
    input.removeAttribute("aria-errormessage");
  }
  try {
    if (await submitEdit(new FormData(e.currentTarget))) dismissEditor();
  } catch (err) {
    $("#form-error").textContent = err.message;
    if (!$("#fields [aria-invalid=true]")) $("#form-error").focus();
  }
};
$("#cancel-form").onsubmit = (e) => {
  e.preventDefault();
  closeEditor();
};
let nodeSearchTimer;
$("#node-search").addEventListener("input", (e) => {
  nodeBrowser.query = e.currentTarget.value;
  clearTimeout(nodeSearchTimer);
  nodeSearchTimer = setTimeout(renderNodeBrowserContent, 120);
});
$("#node-filter").onchange = e => {
  nodeBrowser.filter = e.target.value;
  renderNodeBrowserContent();
};
$("#sort-nodes-form").addEventListener("submit", (e) => {
  e.preventDefault();
  nodeBrowser.sortByDelay = nodeBrowser.sortByDelay === "delay" ? "source" : "delay";
  renderNodeBrowserContent();
});
$("#node-browser-content").addEventListener("toggle", (e) => {
  const details = e.target.closest("details[data-group-key]");
  if (!details) return;
  const key = details.dataset.groupKey;
  if (details.open === nodeBrowser.expandedGroups.has(key)) return;
  if (details.open) nodeBrowser.expandedGroups.add(key);
  else nodeBrowser.expandedGroups.delete(key);
  renderNodeBrowserContent();
}, true);
$("#test-reuse").onclick = async () => {
  const button = $("#test-reuse");
  const result = $("#reuse-result");
  const generation = nodeBrowser.generation;
  button.disabled = true;
  result.textContent = "正在连续请求 Google 204…";
  try {
    const {first, reused} = await api("/api/action", {op:"reuse_delay"});
    if (generation === nodeBrowser.generation)
      result.textContent = `当前出口 · 首次 ${first} ms · ` + (reused == null ? "未复用连接" : `复用 ${reused} ms`);
  } catch (error) {
    if (generation === nodeBrowser.generation) result.textContent = error.message;
  } finally {
    button.disabled = !tunActive;
  }
};
$("#test-all-form").addEventListener("submit", (e) => {
  e.preventDefault();
  measureAllNodes().catch(() => {});
});
function closeNodes() {
  clearTimeout(nodeSearchTimer);
  nodeBrowser.generation = ++nodeBrowserGeneration;
  nodeBrowser.query = "";
  if (nodes.hidden) return;
  nodes.hidden = true;
  $("#overview").hidden = false;
  main.scrollTop = nodes.origin.scroll;
  nodes.origin.focus.focus({preventScroll:true});
  nodes.origin = null;
}
$("#node-browser-close").onclick = $("#node-browser-done").onclick = closeNodes;
function cancelTopLayer(e) {
  if (!confirmation.hidden || !editor.hidden) e.preventDefault();
  if (busy) return;
  if (!confirmation.hidden) $("#confirm-cancel").click();
  else if (!editor.hidden) closeEditor();
  else if (!nodes.hidden) closeNodes();
}
editor.oncancel = confirmation.oncancel = cancelTopLayer;
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !e.isComposing) cancelTopLayer(e);
});
$("#toolbar").onsubmit = (e) => {
  e.preventDefault();
  if (e.submitter.value === "refresh" && (!editor.hidden || !confirmation.hidden || !nodes.hidden)) refreshStatus(profileRequest);
  else if (e.submitter.value === "refresh") reload();
  else act({ op: e.submitter.value }).catch(() => {});
};
async function navigate() {
  if (!state) return reload();
  const target = location.hash;
  if (!confirmation.hidden || busy) {
    history.replaceState(null, "", "#" + page);
    return;
  }
  if (!editor.hidden) {
    await closeEditor();
    if (!editor.hidden) {
      history.replaceState(null, "", "#" + page);
      return;
    }
    history.replaceState(null, "", target);
  }
  if (!nodes.hidden) closeNodes();
  main.scrollTop = 0;
  $("#notice").hidden = true;
  render();
}
window.addEventListener("hashchange", navigate);
$(".sidebar").addEventListener("click", e => {
  const link = e.target.closest("a");
  if (link && link.hash === location.hash) {
    e.preventDefault();
    navigate();
  }
});
document.addEventListener("click", async (e) => {
  const target = /** @type {Element} */ (e.target);
  const b = /** @type {HTMLElement | null} */ (target.closest("[data-action]"));
  if (
    !b ||
    busy ||
    [
      "refresh",
      "check",
      "apply",
      "close-editor",
      "cancel-editor",
      "confirm-cancel",
      "confirm-ok",
    ].includes(b.dataset.action)
  )
    return;
  const a = b.dataset.action,
    id = b.dataset.id;
  try {
    if (a === "browse-nodes") openNodeBrowser(id);
    else if (a === "favorite" || a === "use-node") {
      const source = selectedSubscription();
      const name = source.nodes[Number(id)];
      const request = {revision:state.revision,source_id:source.id,name};
      if (a === "favorite") {
        b.disabled = true;
        try {
          source.preferences = (await api("/api/action",{op:"favorite",...request})).preferences;
          renderNodeBrowserContent();
        } finally { b.disabled = false; }
      } else {
        if (!await confirmAction("切换到 "+name+"？","所有使用「"+source.name+"」默认出口的规则将一起切换。运行中会同时应用其他已保存的改动。","选用")) return;
        closeNodes();
        await act({op:"use_node",...request});

      }
    }
    else if (a === "test-group") {
      e.preventDefault();
      await measureAllNodes(Number(id));
    } else if (a === "test-node") await measureNode(Number(id));
    else if (a === "new-rule") editRule("");
    else if (a === "goto-exits") { await closeEditor(); if (editor.hidden) location.hash = "#exits"; }
    else if (a === "edit-rule") editRule(id);
    else if (a === "host-rule") editRule("", id);
    else if (a === "new-sub" || a === "edit-sub") editSubscription(id);
    else if (a === "import-sub") editImport(id);
    else if (a === "show-setup") {
      $("#content").innerHTML = welcome();
      bindSetup();
    } else if (a === "skip-setup") {
      await act({op:"skip_setup"});
      notify("已跳过。可在「外部订阅」重新开始引导。");
    } else if (a === "register") {
      const response = await fetch("/desktop/register/"+id, {method:"POST", headers:{"X-Desktop":"control"}});
      if (!response.ok) throw new Error("无法打开系统浏览器，请检查默认浏览器设置。");
      notify("请在浏览器中注册，复制 Clash 订阅地址后回到这里。");
    }
    else if (a === "scene") editScene();
    else if (a === "backup-rules") await ruleBackup();
    else if (a === "test-rule") testRule();
    else if (a === "assign-fallback") editRule("",id,"",state.config.rules.at(-1).id,true);
    else if (a === "join-rule" || a === "change-rule") chooseLogRule(id,a === "change-rule");
    else if (["log-view-fallback","log-view-fallback-all","log-view-blocked","log-view-connections","log-view-events"].includes(a)) {
      logView = a.slice(9);
      logPage = 1;
      await renderLogs();
    }
    else if (a === "log-sort") { logOrder = logOrder === "duration" ? "recent" : "duration"; logPage = 1; await renderLogs(); }
    else if (a === "connection-route") {
      const host = b.dataset.host || "", ip = b.dataset.ip || "";
      const exact = exactLogRule(host,ip);
      editRule(exact?.id || "", host, ip, state.config.rules[1].id);
    }
    else if (a === "settings") await editSettings();
    else if (a === "update-geo") await updateGeo();
    else if (a === "fallback") editFallback();
    else if (a === "inspect-exit") {
      $("#environment").dataset.exit = id;
      location.hash = "environment";
    }
    else if (a === "edit-exit") await editExit(id);
    else if (a === "new-direct" || a === "new-proxy")
      await editExit("", a === "new-direct" ? "direct" : "proxy");
    else if (a === "update") {
      const error = b.closest(".panel").querySelector(".subscription-error");
      error.hidden = true;
      $("#notice").hidden = true;
      try {
        await act({ op: "update", id });
      } catch (err) {
        error.textContent = "更新失败，" + err.message;
        error.hidden = false;
      }
    }
    else if (a === "restore") {
      if (
        await confirmAction(
          "撤销上次保存？",
          "恢复到上一次保存之前的配置；不会自动应用到代理。",
          "恢复配置",
        )
      )
        await act({ op: "restore" });
    } else if (a === "clear-search") {
      logQuery = "";
      logPage = 1;
      await renderLogs();
      $("#search-form input")?.focus();
    } else if (a === "prev" || a === "next") {
      logPage += a === "prev" ? -1 : 1;
      await renderLogs();
    } else {
      const [verb, type] = a.split("-");
      const collection = {
        rule: "rules",
        sub: "subscriptions",
        exit: "exits",
      }[type];
      if (verb === "delete") {
        const label = {rule:"规则",sub:"订阅",exit:"出口"}[type];
        const list = type === "exit" ? outlets() : state.config[collection];
        const item = list.find(row=>row.id===id);
        if (
          await confirmAction(
            `删除${label}「${item.name}」？`,
            "可在「规则列表」撤销删除，直到下一次保存。",
            "删除", true,
          )
        )
          await act({ op: "delete", collection, id });
      } else if (verb === "toggle") {
        const rule = state.config.rules.find(r => r.id === id);
        if (rule?.enabled && rule.target.startsWith("REJECT") &&
            !await confirmAction("停用禁止访问规则？","停用后将继续匹配其他规则，可能恢复访问。","停用")) return;
        await act({ op: "toggle", collection, id });
      }
      else if (verb === "up" || verb === "down")
        await act({ op: "move", direction: verb, collection, id });
    }
  } catch (err) {
    notify(err.message, true);
  }
});
document.addEventListener("submit", (e) => {
  const form = /** @type {HTMLFormElement} */ (e.target);
  if (form.id === "search-form") {
    e.preventDefault();
    logQuery = String(new FormData(form).get("q"));
    logPage = 1;
    renderLogs();
  }
});
reload();

window.addEventListener("beforeunload", (e) => {
  if (dirty && !document.body.hasAttribute("data-quitting")) {
    e.preventDefault();
    e.returnValue = "";
  }
});
