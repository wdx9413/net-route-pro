"use strict";
{
  const panel = document.getElementById("environment");
  const el = name => /** @type {any} */(document.getElementById("env-" + name));
  const call = (op, data = {}) => api("/api/action", {op:"env_" + op, revision:state.revision, ...data});
  const follow = () => el("exit").value === "@rules";
  const region = code => code === "CN" ? "中国" : Array.from(el("country").options).find(o => o.value === code)?.text || code;
  const time = seconds => new Date(seconds * 1000).toLocaleString();
  const modes = {notify:"变化时提醒", country:"保持所在地区", ip:"锁定参考 IP"};
  const reports = new Map();
  const exitName = key => state.config.outlets.find(o => o.id === key)?.name || "系统网络";
  let view, report, working = false, timer;
  function settings(exit = follow() ? view.settings.exit : el("exit").value) {
    return {country:el("country").value, exit, mode:el("mode").value,
      scope:el("scope").value, watch:!follow() && Boolean(exit) && el("watch").checked};
  }
  function message(text, error = false) {
    el("feedback").textContent = error ? text : "";
    el("message").textContent = text;
    el("message").className = error ? "error" : "muted";
  }
  async function task(fn) {
    if (working) return;
    working = true;
    panel.setAttribute("aria-busy","true");
    panel.inert = true;
    try {
      await fn();
    } catch (err) { message(err.message, true); }
    finally {
      working = false;
      panel.inert = false;
      panel.setAttribute("aria-busy","false");
    }
  }
  function text(tag, value, kind = "") {
    const element = document.createElement(tag);
    element.textContent = value;
    element.className = kind;
    return element;
  }
  function row(section, title, value, kind = "") {
    const line = text("div","","env-row");
    const result = text("strong",value,kind);
    line.append(text("span",title),result);
    el(section).append(line);
    return result;
  }
  function compare(value, expected) {
    return value && expected && value !== expected ? "env-warn" : "";
  }
  function selectedServices() {
    return Array.from(el("service").querySelectorAll("input:checked"),input=>input.value);
  }
  function routes(full = false) {
    const selected = selectedServices();
    const defaults = full ? view.plan.concat(view.extra) : view.plan;
    const plan = defaults.filter(r=>selected.includes(r.service));
    if (follow()) return plan;
    const exit = el("exit").value;
    return plan.map(r=>r.blocked ? r : {...r,exit,label:exitName(exit),rule:"指定线路",pending:""});
  }
  function official(probe) {
    const components = Object.entries(probe?.components || {});
    const affected = components.filter(([,v])=>v!=="operational").map(([key])=>key);
    if (affected.length) return {issue:true,label:affected.join("、") + " 异常或维护中"};
    return {issue:false,label:components.length === 4 ? "四项服务正常" : "状态未确认"};
  }
  function responseStatus(service, codes) {
    if (codes.includes(403)) return "网站拒绝检测";
    if (codes.includes(429)) return "请求受限";
    if (codes.some(code=>code>=500)) return "服务出错";
    return service === "Claude" ? "已响应，未验证登录" : "已响应";
  }
  function issue(label,probe) {
    if (!probe) return "";
    if (probe.signal==="region") return "地区不支持";
    if (probe.signal==="challenge") return "已响应，网页需验证";
    if (!probe.code) return label + " 未响应";
    if (probe.code===403) return label + (label==="登录页" ? "拒绝检测" : " 拒绝检测");
    if (probe.code===429) return label + " 请求受限";
    if (probe.code>=500) return label + " 服务出错";
    return "";
  }
  function claudeSummary(entries) {
    const probes = new Map(entries.map(r=>[r.host,reports.get(r.exit)?.sites?.[r.host]]));
    const web = probes.get("claude.ai"), api = probes.get("api.anthropic.com");
    const login = web?.checks?.["/login"];
    const errors = [issue("API",api),issue("登录页",login),
      web?.checks && issue("网页",web)].filter(Boolean);
    if (errors.length) return [...new Set(errors)].join(" · ");
    if (web?.code === 200 && login?.code === 200 && api?.signal==="auth") return "网页和 API 已响应";
    return "";
  }
  function probeLabel(probe) {
    const labels = {challenge:"浏览器验证",auth:"API 已响应，需认证",redirect:"网页跳转",region:"地区不支持"};
    const kind = labels[probe.signal] || (probe.code === 403 ? "网站拒绝检测" : "");
    const ws = "websocket" in probe && (probe.websocket ? "WebSocket 握手成功" : "WebSocket 未验证");
    return [kind, ws, "HTTP " + probe.code, probe.ms + " ms"].filter(Boolean).join(" · ");
  }
  function drawRoutes(plan, routing) {
    const box = el("routes");
    const open = new Set(Array.from(box.querySelectorAll("details[open]"),item=>item.dataset.service));
    box.replaceChildren();
    el("routing").hidden = !plan.length;
    for (const service of new Set(plan.map(r => r.service))) {
      const items = plan.filter(r => r.service === service);
      const entries = items.filter(r=>!r.purpose);
      const labels = [...new Set(entries.map(r => r.label))];
      const candidate = entries.some(r=>r.pending);
      const split = new Set(entries.map(r => r.exit || r.label)).size > 1;
      const details = document.createElement("details");
      const summary = text("summary","","env-line");
      const name = text("strong",service,"env-brand");
      const badge = text("b",({Claude:"✳",ChatGPT:"◎",Google:"G"})[service]);
      badge.setAttribute("aria-hidden","true");
      badge.dataset.brand = service;
      name.prepend(badge);
      const targets = entries.filter(r=>r.exit);
      const tested = targets.filter(r=>reports.get(r.exit)?.sites?.[r.host]);
      const missing = !tested.length && targets.some(r=>reports.has(r.exit));
      const reached = tested.filter(r=>reports.get(r.exit).sites?.[r.host]?.code > 0);
      const codes = reached.map(r=>reports.get(r.exit).sites[r.host].code);
      const source = items.find(r=>r.host === "status.claude.com");
      const health = source && official(reports.get(source.exit)?.sites?.[source.host]);
      const problems = [health?.issue && "官方服务异常",claudeSummary(entries)].filter(Boolean);
      const status = !targets.length ? "已跳过" : missing ? "未检测" : !tested.length ? "待检测" :
        problems.length ? (reached.length && reached.length<targets.length ? "部分连接成功 · " : "") + problems.join(" · ") : !reached.length ? "未收到响应" :
        reached.length === targets.length && targets.length < entries.length ? "部分已跳过" :
        reached.length !== entries.length ? "部分连接成功" :
        responseStatus(service,codes);
      const differences = follow() ? routing?.differences : null;
      const changed = items.some(r=>differences?.[r.host]);
      const shared = items.filter(r=>r.purpose && ["hcaptcha.com","challenges.cloudflare.com","sso.claude.com"].includes(r.host));
      const separate = shared.some(r=>r.exit && !targets.some(t=>t.exit===r.exit));
      const skipped = shared.some(r=>!r.exit);
      const drift = follow() && items.some(r=>routing?.recent?.[r.host]?.different);
      const route = drift ? "最近连接与规则不同" : changed ? "规则未同步" : split ? "出口不一致" : labels[0] +
        (candidate ? "（候选）" : separate ? "（验证走其他线路）" : skipped ? "（验证未全测）" : "");
      summary.append(name,text("span",route,drift || changed || split || separate || skipped ? "env-warn" : ""),
        text("span",status,!tested.length && !missing ? "muted" : status.endsWith("已响应") || status==="已响应，未验证登录" ? "muted" : "env-warn"));
      details.append(summary);
      for (const r of items) {
        const sample = reports.get(r.exit);
        const probe = sample?.sites?.[r.host];
        const line = text("div","","env-line env-host");
        const old = differences?.[r.host];
        const recent = routing?.recent?.[r.host];
        const note = (recent ? " · 最近连接 → " + recent.label + "（" + time(recent.time) + "）" : "") + (old ? " · 上次应用 → " + old : "") +
          (r.purpose && sample?.stability?.changed ? " · 多个公网 IP" : "");
        line.append(text("span",[r.purpose,r.host + (probe?.path || "")].filter(Boolean).join(" · ")),
          text("span",[r.rule,r.label].filter(Boolean).join(" → ") + (r.pending ? " · 可能先命中「" + r.pending + "」" : "") + note),
          text("span",!r.exit ? "未发请求" : !sample ? "待检测" :
            r === source ? health.label : probe?.code ? probeLabel(probe) : probe ? probe.error || "未收到响应" : "未检测"));
        details.append(line);
        if (probe?.checks) {
          const checks = probe.checks;
          const code = path=>checks[path].code ? "HTTP " + checks[path].code : checks[path].error || "未确认";
          const trace = checks["/cdn-cgi/trace"];
          const parts = checks["/login"] ? ["登录页 " + code("/login"), "公开资源 " + code("/robots.txt")] : [];
          parts.push("站点地区 " + (trace.country ? region(trace.country) : "未确认"),trace.ip || "未取得站点 IP");
          details.append(text("p",[...parts,trace.comparison].filter(Boolean).join(" · "),"env-claude"));
        }
      }
      if (source && targets.some(r=>reports.has(r.exit))) {
        const countries = [...new Set(targets.map(r=>reports.get(r.exit)).filter(s=>s?.main.country)
          .map(s=>region(s.main.country) + (s.listed ? "在支持地区名单内" : "需核对支持地区")))];
        const hint = status.includes("网页需验证") ? "请在浏览器中完成网页验证。" :
          codes.includes(403) ? "部分站点拒绝了匿名检测。" : "";
        const account = "匿名请求不能判断账号是否停用。可在 Claude 设置 → 账号中核对登录设备和最近活动。";
        details.append(text("p",[...countries,hint + account].join(" · "),"env-host muted"));
      }
      details.dataset.service = service;
      details.open = open.has(service);
      box.append(details);
    }
  }
  function languagePlan(language) {
    const names = new Intl.DisplayNames("zh-CN",{type:"language",languageDisplay:"standard"});
    return "自动跟随出口 · " + names.of(language);
  }
  function refreshLanguage() {
    const system = el("system-language");
    if (system && report?.expected?.systemLanguage && report.target===report.main.country) {
      const target = report.expected.systemLanguage;
      const current = report.host.systemLanguage;
      system.textContent = current + (view.choices.includes("systemLanguage") && target !== current ? " → " + target + "（待调整）" : "");
    }
    const item = el("language-plan");
    if (item) item.textContent = view.choices.includes("language") ? languagePlan(report.expected.language) : "沿用原设置";
  }
  function showRouting(routing) {
    const status = !follow() ? "指定线路单测，实际使用仍按分流规则" : {
      same:"所选服务的预计出口与上次应用一致",
      changed:"部分域名的出口有变化，展开服务查看",
      unknown:"未能核对全部规则，请查看连接日志",
      offline:"代理未运行，按已保存规则单测"
    }[routing.status];
    row("network","分流规则",status,follow() && routing.status==="changed" ? "env-warn" : "");
  }
  function addressChange(family,sample) {
    const prefix = family==="6" ? (sample.prefixes>1 ? "网段变化" : "网段未变") + "（/64）" : "";
    return [sample.unique + " 个地址",prefix].filter(Boolean).join("，");
  }
  function diagnostics(info,device) {
    for (const [family,data] of Object.entries(info.families || {})) {
      row("network","出口 IPv" + family,data.ips.join("、") + (data.drift ? " · 与上次不同" : ""),data.drift ? "env-warn" : "");
      for (const [source,site] of Object.entries(data.sites)) {
        const windows = site.windows.map(({count,unique,prefixes},i)=>["24 小时","7 天","30 天"][i] +
          (count ? " " + count + " 次检测，" + unique + " 个地址" +
            (prefixes>1 ? "，" + prefixes + " 个 /64 网段" : "") : " 无记录"));
        const result = site.unique>1 ? addressChange(family,site) : site.samples<2 ? "样本不足" : site.samples+" 次一致";
        row("details",source + " · IPv" + family,"本次" + result + " · " + windows.join(" / "));
      }
    }
    const q = info.quality;
    if (q) {
      row("network","代理 HTTPS",[q.success + "/" + q.total + " 次成功",
        q.median!==null && "中位耗时 " + q.median + " ms",
        q.jitter!==null && "平均波动 " + q.jitter + " ms", ...q.errors].filter(Boolean).join(" · "),
        q.errors.length ? "env-warn" : "");
      row("network","流式连接（公共测试）",q.stream);
      const skew = Math.abs(q.clock);
      row("details","系统时间",q.clock===null ? "未验证" : skew>60 ? "与网络时间相差约 " + skew + " 秒，请校时" :
        "与网络时间相差不超过 1 分钟",skew>60 ? "env-warn" : "");
    }
    if (device?.resolver) {
      const dns = device.resolver;
      const mismatch = compare(dns.country,info.target);
      row("network",dns.core ? "代理核心 DNS 出口" : "系统 DNS 出口",dns.ip ? [region(dns.country),dns.ip,mismatch && "地区不同，可能使用公共解析器"].filter(Boolean).join(" · ") :
        "未取得解析器地址，无法判断");
      row("network","系统网络丢包",device.loss===null ? "未验证，可能不支持 ping" : device.loss + "%（4 次 ping）");
    }
    const profile = info.browser;
    if (profile) {
      const flags = [profile.proxy && "使用了单独代理",profile.extensions && profile.extensions + " 个扩展可影响网络"].filter(Boolean);
      row("details","独立浏览器",flags.join(" · ") || profile.state);
    }
  }
  function deviceAdvice(info) {
    const clock = info.quality?.clock;
    if (Math.abs(clock)>60)
      return "电脑时间比网络时间" + (clock>0 ? "快" : "慢") + "约 " + Math.abs(clock) + " 秒，请开启自动设置日期与时间后复测。";
    const errors = new Set(["证书验证失败","TLS 握手失败"]);
    for (const [host,site] of Object.entries(info.sites || {})) {
      const failed = [site,...Object.values(site.checks || {})].find(item=>errors.has(item.error));
      if (failed) return host + " " + failed.error + "。请核对系统日期、证书和代理设置。";
    }
    if (info.quality?.errors.some(error=>errors.has(error)))
      return "公共测试站点的安全连接失败，请核对系统日期、证书和代理设置。";
    const failedDNS = Object.entries(info.device?.dns || {}).filter(([,ok])=>!ok).map(([name])=>name);
    if (failedDNS.length) return failedDNS.join("、") + " 首页域名在本机解析失败，请检查系统 DNS。";
    if (info.browser?.proxy) return "独立浏览器另设了代理，实际线路可能不同。请核对该窗口的代理设置。";
    if (info.browser?.extensions) return "若只有独立浏览器无法登录，请检查该窗口中能影响网络的扩展。";
    return "";
  }
  function display(info) {
    const device = info?.device;
    report = info;
    const prefs = settings(info?.exit);
    const local = info?.host || view.host;
    const main = info?.main;
    const expected = info?.expected || {};
    const history = info?.history || [];
    el("result").hidden = !info;
    el("headline").textContent = main?.country ? [region(main.country), main.city].filter(Boolean).join(" · ") : "未确认出口地区";
    el("subtitle").textContent = [info && exitName(info.exit),info?.name,main?.ip,main?.isp,
      main?.elapsed && main.elapsed + " ms"].filter(Boolean).join(" · ");
    el("protect").hidden = follow() || !info || info.failed || !prefs.exit || !view.used.includes(prefs.exit);
    el("quick").disabled = !availableFields().length;
    el("fields").hidden = !view.desktop;
    for (const id of ["quality","network","local","details"]) el(id).replaceChildren();
    if (main?.ip) row("quality","参考出口 IP",main.ip);
    row("quality","IP 信誉","未查询").id = "env-risk";
    el("risk").parentElement.hidden = !info?.risk;
    if (info?.risk) drawRisk(info.risk);
    if (info?.stability) {
      const {count,addresses,sources,repeats,changed} = info.stability;
      const families = Object.entries(info.families || {});
      const changedSites = [], recent = [];
      for (const [family,data] of families) {
        for (const [source,site] of Object.entries(data.sites)) {
          const label = "IPv" + family + " · " + source + " ";
          if (site.unique>1) changedSites.push(label + addressChange(family,site));
          if (site.windows[0].unique>1) recent.push(label + addressChange(family,site.windows[0]));
        }
      }
      const comparable = families.every(([,data])=>Object.values(data.sites).some(site=>site.samples>=2));
      const summary = changed ? changedSites.join("、") || "不同网站看到 " + addresses + " 个公网 IP" :
        !comparable || repeats<2 ? "样本不足" : addresses===1 ? count + " 次一致" :
        families.length===2 ? "IPv4、IPv6 均未变化" : "IPv4、IPv6 分别比对，样本不足";
      if (recent.length && !changed) {
        row("quality","近 24 小时 IP 变化",recent.join("、"),"env-warn");
        row("details","本次 IP 稳定性",summary);
      } else row("quality","本次 IP 稳定性",summary,changed ? "env-warn" : "");
      row("details","查 IP 网站采样",count + " / 4 次成功" + (sources === 1 ? "，仅一个来源" : ""));
    }
    if (info) diagnostics(info,device);
    if (!info?.families && history.length > 1) row("details","公网 IP",info.drift ? "和上次不同" : "和上次相同");
    if (device?.routing) {
      showRouting(device.routing);
      const recent = Object.values(device.routing.recent || {});
      row("network","近 15 分钟连接",recent.length ? "观察到 " + recent.length + " 个域名，展开服务查看实际线路" : "没有可核对的记录");
    }
    for (const family of ["4","6"]) {
      const sample = (device || info)?.system[family];
      if (sample) {
        const different = compare(sample.country,info.target);
        const path = device?.routing?.echo[family] || (different ? "系统网络与所选出口地区不同" : "系统网络");
        row("network","系统 IPv" + family + "（查 IP 网站）",sample.ip ?
          [region(sample.country),sample.ip,path].filter(Boolean).join(" · ") : "未取得样本");
      }
    }
    if (info) row("network","代理 DNS 设置",info.dns ? "已启用" : "未确认");
    if (device) {
      for (const [name,ok] of Object.entries(device.dns))
        row("network",name + " 首页域名解析",ok ? "成功" : "失败",ok ? "" : "env-warn");
      if (!local.systemLanguage) row("details","系统首选语言",device.language || "未确认");
      const flags = [device.gateway && "Claude 网关",device.proxy && "HTTPS_PROXY",device.allProxy && "ALL_PROXY"].filter(Boolean);
      row("details","ViaSwitch 进程环境",flags.join("、") || "未发现代理变量");
    }
    if (info?.ice) row("network","当前窗口 WebRTC",info.ice,info.iceKind).id = "env-ice";
    const advice = el("advice");
    advice.textContent = info ? deviceAdvice(info) : "";
    advice.hidden = !advice.textContent;
    row("local","时区",local.zone || "无法读取");
    row("local","地区格式",local.region || "无法读取");
    if (local.systemLanguage) row("local","系统首选语言",local.systemLanguage).id = "env-system-language";
    row("details","ViaSwitch 窗口语言",navigator.language + " · 仅此窗口");
    if (expected.language && main.country === info.target) {
      row("details","独立浏览器语言偏好","").id = "env-language-plan";
    }
    refreshLanguage();
    row("details","ViaSwitch 窗口时区",Intl.DateTimeFormat().resolvedOptions().timeZone);
    if (view.route) row("details","已调整的出口",exitName(view.route.exit) + " · " + modes[view.route.mode] + " · " + view.route.nodes.join("、"));
    if (info) {
      if (main.ip) row("details","IP 来源",main.source || "ipwho.is");
      row("details","连接检测","仅测试匿名请求，登录和实际功能请在对应应用确认。");
      row("details","代理状态",info.failed ? "未确认" : info.tun ? info.pending ? "运行中，有待应用修改" : "TUN 运行中" : "TUN 未开启");
      row("details","检测时间",time(info.time));
      for (const family of ["4","6"])
        if (info.observed[family]) row("details","IPv" + family + " 回显站点连接链",info.observed[family]);
      if (info.dns) row("details","核心解析回测",info.resolved ? "ipwho.is 解析成功" : "未确认");
      if (main.asn) row("details","网络编号","AS" + main.asn);
      if (main.zone) row("details","出口时区",main.zone);
      if (!info.families) for (const entry of history.slice().reverse()) row("details",time(entry.time),region(entry.country) + " · " + entry.ip);
    }

    const mismatch = main?.country && main.country !== info.target;
    const alert = info?.conflicts ? "同一线路测到多个地区，请核对分流后重新检测。" : info?.failed ? "该线路检测未完成，请重试。" : info?.alert || view.alert || (mismatch ? "实际出口与目标地区不同，请核对所选节点。" :
      info && !main.ip ? info.tested === 0 && info.exit ? "没有可独立检测的节点，请检查订阅缓存和节点选择。" : "未取得公网样本，请检查线路和证书后重试。" : "");
    message(alert,Boolean(alert));
  }
  function reset() {
    reports.clear();
    el("service").hidden = !el("exit").value;
    el("advanced").hidden = follow() || !el("exit").value;
    const proxy = el("exit").value;
    el("consent").textContent = (proxy ? "出口" : "本机公网") + " IP 交由 IPQuery" +
      (view.abuse ? " 和 AbuseIPDB" : "") + " 查询信誉。本机连接 icanhazip.com、ipwho.is、Google STUN。" +
      (proxy ? "另测 Cloudflare、Wikimedia 和 Akamai，解析器 IP 交由 ipwho.is 或 IPQuery 定位。" : "");
    drawRoutes(el("exit").value ? routes() : []);
    display(null);
    el("full").disabled = !el("service").hidden && !selectedServices().length;
    if (el("full").disabled) message("请至少选择一项服务。");
  }
  async function loadView() {
    view = await call("view");
    const options = state.config.outlets.filter(o=>o.type==="proxy").map(o=>new Option(o.name,o.id));
    el("exit").replaceChildren(new Option("跟随分流规则","@rules"),...options,new Option("仅检测系统公网",""));
    for (const key of ["country","mode","scope"]) el(key).value = view.settings[key];
    el("exit").value = panel.dataset.exit || (view.follow ? "@rules" : view.settings.exit);
    delete panel.dataset.exit;
    el("watch").checked = view.settings.watch;
    el("restore").disabled = !view.route && !(view.recovery && view.desktop);
    el("restore").title = el("restore").disabled ? "暂无可恢复的调整" : "恢复 ViaSwitch 调整前的设置";
    reset();
  }
  async function check(preferred) {
    reset();
    const plan = el("exit").value ? routes(true) : [];
    const services = selectedServices();
    const keys = follow() ? [...new Set(plan.map(r=>r.exit).filter(Boolean))] : [el("exit").value];
    const skipped = "没有可检测的代理出口，已跳过直连、拒绝和待确认的域名。";
    if (!keys.length) return message(skipped);
    let incomplete = false;
    for (const key of keys) {
      message("正在检测 " + exitName(key) + "…");
      const params = key ? {services,full:true,specified:!follow(),settings:{...settings(key),scope:"split"}} :
        {settings:{...settings(key),scope:"all"}};
      let sample;
      try { sample = await call("check",params); }
      catch (error) {
        if (keys.length === 1) throw error;
        incomplete = true;
        sample = {exit:key,failed:true,main:{},sites:{},system:{},observed:{},exceptions:[],time:Date.now()/1000};
      }
      if (sample.main.ip || sample.hasAddresses) {
        message("正在查询 " + exitName(key) + " 的 IP 信誉…");
        try { sample.risk = await call("reputation",{token:sample.token,abuse:view.abuse}); }
        catch { sample.risk = {failed:true}; }
      }
      reports.set(key,sample);
      drawRoutes(plan);
    }
    message("正在检查本机网络和当前窗口…");
    if (el("exit").value) {
      let device;
      try { device = await call("device",{services,specified:!follow()}); }
      catch { incomplete = true; }
      for (const sample of reports.values()) sample.device = device;
      drawRoutes(plan,device?.routing);
    }
    try { await rtc(); }
    catch {
      for (const sample of reports.values()) sample.ice = "未确认";
    }
    const primaryKeys = follow() ? [...new Set(plan.filter(r=>!r.purpose && r.exit).map(r=>r.exit))] : keys;
    const focus = el("focus");
    focus.replaceChildren(...keys.map(key=>new Option([exitName(key),region(reports.get(key).main.country)].filter(Boolean).join(" · "),key)));
    focus.hidden = keys.length < 2;
    focus.value = reports.has(preferred) ? preferred : primaryKeys.find(k=>reports.get(k).main.country) || keys[0];
    display(reports.get(focus.value));
    const changing = primaryKeys.filter(k=>reports.get(k).stability?.changed).map(exitName);
    if (changing.length) message(changing.join("、") + " 在本次检测中使用了多个公网 IP。请查看各站点的检测结果。" +
      (incomplete ? "部分检测未完成。" : ""),true);
    else if (incomplete) message("部分检测未完成，已保留其他结果。",true);
    else if (primaryKeys.length > 1 && new Set(primaryKeys.map(k=>reports.get(k).main.country).filter(Boolean)).size > 1)
      message("检测到不同地区的出口，请选择要对齐的线路。");
  }
  function field(key, label, checked = false) {
    const wrapper = text("label","","checklabel");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = key;
    input.checked = checked;
    wrapper.append(input," " + label);
    el("fields").append(wrapper);
  }
  function availableFields() {
    if (!view.desktop || report?.conflicts || !report?.main.country || report.main.country !== report.target) return [];
    return view.choices.filter(key=>key==="rtc" || (report.expected[key] && (key==="language" || report.host[key])));
  }
  function resetOptions() {
    for (const key of ["country","mode","scope"]) el(key).value = view.settings[key];
    el("watch").checked = !follow() && el("exit").value === view.settings.exit && view.settings.watch;
  }
  function review() {
    el("fields").replaceChildren();
    el("feedback").textContent = "";
    resetOptions();
    const known = report?.main.country && report.main.country === report.target;
    el("target").textContent = !view.desktop ? "本机调整请使用桌面客户端。" :
      known ? "对齐到" + region(report.target) + " · " + exitName(report.exit) : "检测后按所选出口调整。";
    if (view.desktop) {
      const expected = known ? report.expected : {};
      for (const [key,title] of [["zone","系统时区"],["region","地区格式"]]) {
        const actual = report?.host[key];
        const value = !known ? "" : !expected[key] || !actual ? "未确认，本次跳过" :
          expected[key] === actual ? "已符合" : actual + " → " + expected[key];
        field(key,title + "  " + value,view.choices.includes(key));
      }
      if ("systemLanguage" in (report?.host || view.host)) {
        const label = expected.systemLanguage ? languagePlan(expected.systemLanguage) : "自动跟随出口";
        field("systemLanguage","系统首选语言 · 勾选后" + label,view.choices.includes("systemLanguage"));
      }
      field("language","独立浏览器语言 · 勾选后" + (expected.language ? languagePlan(expected.language) : "自动跟随出口"),view.choices.includes("language"));
      field("rtc","限制独立浏览器的 WebRTC 直连",view.choices.includes("rtc"));
    }
    el("impact").textContent = "点「应用」只保存选择。WebRTC 限制只作用于独立浏览器。更改系统首选语言会影响其他应用，可能需要重新登录。";
    el("review").showModal();
  }
  function cancelOptions() {
    resetOptions();
    el("review").close();
  }
  async function saveOptions() {
    const fields = view.desktop ? Array.from(el("fields").querySelectorAll("input:checked"),item=>item.value) : view.choices;
    if (view.desktop && !el("fields").querySelector("[value=systemLanguage]") && view.choices.includes("systemLanguage")) fields.push("systemLanguage");
    const prefs = settings();
    const changed = follow() !== view.follow || Object.keys(prefs).some(key=>prefs[key] !== view.settings[key]);
    if (changed) {
      await call("settings",{settings:prefs,follow:follow(),fields});
      el("review").close();
      await loadView();
      message("选项已保存，线路偏好已变化，请重新检测。");
    } else {
      await call("choices",{fields});
      view.choices = fields;
      el("review").close();
      refreshLanguage();
      el("quick").disabled = !availableFields().length;
      message("选项已保存。");
    }
  }
  async function protect() {
    if (Date.now()/1000 - report.time >= 175) await check();
    const prefs = settings();
    let result = report;
    if (prefs.mode !== "ip" && (!result.verified.length || prefs.mode === "country")) {
      message("正在核验候选节点…");
      result = await call("scan",{settings:prefs});
    }
    if (!result.verified.length) throw new Error("未找到符合目标地区的节点，请在出口管理中重新选择。");
    const names = prefs.mode === "country" ? result.verified : result.verified.slice(0,1);
    const impact = prefs.mode === "notify" ? "固定使用该节点，地址变化时提醒。" : "每分钟联网复核，无法核验时拒绝该出口的新连接。";
    if (!await confirmAction("确认调整出口",exitName(prefs.exit) + " → " + names.join("、") + (prefs.mode === "ip" ? " · " + result.main.ip : "") + "。" + impact +
        "将替换原有的环境选路，覆盖该出口的主备与智能选路。", "应用保护")) {
      if (result !== report) await check();
      return;
    }
    if (Date.now()/1000 - result.time >= 175) {
      await check();
      return message("已刷新检测结果，请核对后重新确认保护。");
    }
    await applyFields(["route"],result.token);
  }
  async function applyFields(fields,token) {
    const key = report.exit;
    const selection = el("exit").value;
    message("正在应用并复检…");
    let result;
    try {
      result = await call("apply",{fields,token});
    } catch (error) {
      await reload();
      await loadView();
      throw new Error(error.message + " 部分设置可能已经生效，请核对或恢复。");
    }
    await reload();
    await loadView();
    el("exit").value = selection;
    try {
      await check(key);
      message(result.message + " " + el("message").textContent, result.warning);
    } catch (err) { message(result.message + " 复检失败。" + err.message,true); }
  }
  async function apply() {
    if (Date.now()/1000 - report.time >= 175) {
      const previous = report;
      await check(previous.exit);
      if (el("quick").disabled) return message("出口已变化，请核对最新检测结果。",true);
      if (previous.exit !== report.exit || previous.target !== report.target ||
          JSON.stringify(previous.expected) !== JSON.stringify(report.expected) ||
          JSON.stringify(previous.host) !== JSON.stringify(report.host))
        return message("检测结果有变化，请重新检测后再调整。",true);
    }
    await applyFields(availableFields(),report.token);
  }
  function drawRisk(result) {
    const results = result.results || [result];
    const labels = new Set();
    let failed = 0, partial = false;
    for (const item of results) {
      const source = item.ip ? "IPQuery · " + item.ip : "IPQuery";
      if (item.failed) {
        row("details",source,"查询失败");
        failed++;
        continue;
      }
      const reported = Number.parseInt(item.abuse,10) > 0;
      for (const flag of item.flags) labels.add(flag);
      if (reported) labels.add("有举报记录");
      if (item.checked !== 3 || item.abuse === "未确认") partial = true;
      const data = [item.network,...item.flags].filter(Boolean);
      row("details",source + " · " + time(item.time), data.join("、") || (item.checked === 3 ? "未标记代理、VPN 或 Tor，网络类型未知" : "部分标签未返回"));
      if (item.abuse) row("details","AbuseIPDB · 近 30 天举报",item.abuse);
    }
    const missing = failed > 0 || partial;
    el("risk").textContent = failed === results.length ? "查询失败，稍后再试" :
      labels.size ? Array.from(labels).join("、") + (missing ? "（部分未查到）" : "") :
        missing ? "信息不完整" : "未标记代理、VPN 或 Tor";
    el("risk").className = labels.size || missing ? "env-warn" : "";
  }
  async function rtc() {
    if (!window.RTCPeerConnection) throw new Error("此窗口不支持 WebRTC 检测。");
    const pc = new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});
    try {
      const addresses = new Set();
      const done = new Promise(resolve=>{
        const timeout = setTimeout(resolve,4500);
        pc.onicecandidate = ({candidate})=>{
          if (!candidate) { clearTimeout(timeout); resolve(null); }
          else if (candidate.type === "srflx" && candidate.address) addresses.add(candidate.address);
        };
      });
      pc.createDataChannel("check");
      await pc.setLocalDescription(await pc.createOffer());
      await done;
      const result = addresses.size ? "观察到 " + addresses.size + " 个公网候选" : "未取得公网候选";
      for (const sample of reports.values()) {
        sample.ice = result;
        sample.iceKind = "";
        if (addresses.size && sample.main.ip) {
          try {
            const match = await call("rtc",{token:sample.token, addresses:Array.from(addresses).slice(0,8)});
            if (match.same===null) { sample.ice="缺少同类 IP 样本，无法比较"; continue; }
            sample.ice = match.same ? "与出口一致" : "与出口不同，请核对分流";
            sample.iceKind = match.same ? "env-ok" : follow() && reports.size===1 ? "env-warn" : "";
          } catch { sample.ice = "未确认，请重新检测"; }
        }
      }
    } finally { pc.close(); }
  }
  panel.addEventListener("activate",()=>{
    void task(loadView);
    clearInterval(timer);
    timer = setInterval(()=>{
      if (panel.hidden) return clearInterval(timer);
      if (!working && view && (view.settings.watch || view.route))
        void call("alert").then(data=>{ if (data.alert) message(data.alert,true); }).catch(()=>{});
    },30000);
  });
  el("service").onchange = reset;
  el("exit").onchange = ()=>{
    el("watch").checked = !follow() && el("exit").value === view.settings.exit && view.settings.watch;
    reset();
  };
  el("focus").onchange = ()=>display(reports.get(el("focus").value));
  el("protect").onclick = ()=>task(protect);
  el("restore").onclick = ()=>task(async()=>{
    const actions = [];
    if (view.route) actions.push("撤销出口保护");
    if (view.desktop && view.recovery) actions.push("恢复" + (view.recoveryFields?.join("、") || "已记录的本机设置"));
    if (!await confirmAction("恢复调整前的设置？",actions.join("，并") + "。保留分流规则、选项偏好和独立浏览器资料。","恢复")) return;
    let result;
    try {
      result = await call("restore");
    } finally {
      await reload();
      await loadView();
    }
    message(result.message);
  });
  el("full").onclick = ()=>task(check);
  el("quick").onclick = ()=>task(apply);
  el("configure").onclick = review;
  el("apply").onclick = ()=>task(saveOptions);
  el("back").onclick = cancelOptions;
  el("review").oncancel = event=>{
    event.preventDefault();
    cancelOptions();
  };
}
