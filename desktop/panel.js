/* global confirmAction */
(() => {
  const panel = document.getElementById("desktop");
  const toggle = /** @type {HTMLButtonElement} */ (document.getElementById("toggle-tun"));
  const login = panel.querySelector("input");
  const repair = /** @type {HTMLButtonElement} */ (document.getElementById("repair"));
  const output = panel.querySelector("output");
  const labels = {idle:"开启 TUN", starting:"取消启动", running:"停止 TUN",
    stopping:"正在停止…", recovering:"恢复网络中…"};
  let previous;
  let confirmedLogin = false;
  let pending;
  let quitting = false;
  const quit = /** @type {HTMLButtonElement} */ (document.getElementById("quit-app"));
  const hide = document.getElementById("hide-app");
  hide.onclick = async () => {
    try {
      const response = await fetch("/desktop/hide", {method:"POST", headers:{"X-Desktop":"control"}});
      if (!response.ok) throw new Error();
    } catch {
      output.textContent = "收起失败，请用窗口关闭按钮重试。";
    }
  };
  quit.onclick = async () => {
    if (!await confirmAction("完全退出应用？", "未保存的修改会丢失。退出将停止本应用启动的代理，并尝试恢复网络。", "完全退出", true)) return;
    quitting = true;
    document.body.setAttribute("data-quitting","");
    pending?.controller.abort();
    pending = null;
    hide.disabled = quit.disabled = toggle.disabled = repair.disabled = login.disabled = true;
    output.textContent = "正在退出，请等待网络恢复…";
    try {
      const response = await fetch("/desktop/quit", {method:"POST", headers:{"X-Desktop":"control"}});
      if (!response.ok) throw new Error();
    } catch {
      document.body.removeAttribute("data-quitting");
      quitting = hide.disabled = quit.disabled = false;
      output.textContent = "退出请求失败，请重试。";
    }
  };
  async function request(op) {
    if (quitting) return;
    if (pending) {
      if (op === "status" || pending.op !== "status") return;
      pending.controller.abort();
    }
    const controller = new AbortController();
    pending = { op, controller };
    if (op !== "status") toggle.disabled = repair.disabled = login.disabled = true;
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch("/desktop/" + op, {
        method:"POST", headers:{"X-Desktop":"control"}, signal:controller.signal
      });
      if (!response.ok) throw new Error();
      const {phase, error, login: enabled} = await response.json();
      if (controller.signal.aborted || !Object.keys(labels).includes(phase) || typeof enabled !== "boolean") throw new Error();
      panel.dataset.phase = phase;
      const external = phase === "idle" && document.querySelector(".statusbar")?.dataset.running === "true";
      toggle.textContent = external ? "代理由其他进程管理" : labels[phase];
      toggle.disabled = external || ["recovering","stopping"].includes(phase);
      toggle.dataset.op = phase === "idle" ? "start" : "stop";
      repair.disabled = external || phase !== "idle";
      login.disabled = false;
      login.checked = confirmedLogin = enabled;
      output.textContent = error;
      if (previous && previous !== phase && ["idle","running"].includes(phase))
        document.getElementById("refresh").click();
      previous = phase;
    } catch {
      if (pending?.controller !== controller) return;
      toggle.disabled = repair.disabled = login.disabled = true;
      panel.dataset.phase = "error";
      toggle.textContent = "等待同步…";
      delete toggle.dataset.op;
      login.checked = confirmedLogin;
      output.textContent = "无法连接桌面服务，正在重试。";
    } finally {
      clearTimeout(timer);
      if (pending?.controller === controller) pending = null;
    }
  }
  toggle.onclick = () => request(toggle.dataset.op);
  repair.onclick = () => request("recover");
  login.onchange = () => request(login.checked ? "login" : "logout");
  request("status");
  const poll = () => { if (!document.hidden) request("status"); };
  let timer = setInterval(poll, 2000);
  document.addEventListener("visibilitychange", () => {
    clearInterval(timer);
    if (!document.hidden) {
      poll();
      timer = setInterval(poll, 2000);
    }
  });
})();
