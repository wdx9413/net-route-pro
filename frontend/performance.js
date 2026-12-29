/* global api */
"use strict";
{
  const panel = document.getElementById("performance");
  const status = document.getElementById("statistics");
  const body = panel.querySelector("tbody");
  const button = /** @type {HTMLButtonElement} */ (document.getElementById("refresh-stats"));
  const probe = /** @type {HTMLButtonElement} */ (document.getElementById("probe-once"));
  const result = document.getElementById("probe-result");
  async function showPerformance() {
    button.disabled = probe.disabled = true;
    status.textContent = "正在汇总本地记录…";
    body.replaceChildren();
    body.closest("div").hidden = document.getElementById("traffic").hidden = true;
    try {
      const response = await fetch("/api/performance", { cache: "no-store" });
      if (!response.ok) throw new Error();
      const { rows, skipped, legacy, last, traffic } = await response.json();
      for (const item of rows) {
        const row = body.insertRow();
        for (const key of ["name", "count", "failures", "p50", "p95", "p99", "tls"]) {
          const cell = row.insertCell();
          cell.textContent = item[key] ?? "—";
          if (key === "failures" && item.failures) cell.className = "perf-alert";
        }
      }
      const time = last ? new Date(last).toLocaleString() : "暂无记录";
      status.textContent = `最近检测：${time}。` +
        (rows.length ? `耗时单位为毫秒，仅统计成功样本。已跳过 ${skipped} 次重复重载。` : "") +
        (legacy && last ? "旧日志优先记录异常，分位数可能偏高。" : "");
      body.closest("div").hidden = !rows.length;
      if (traffic) {
        const speed = value => value == null ? "—" : (value / 1024).toFixed(1) + " KiB/s";
        const memory = traffic.memory == null ? "—" : (traffic.memory / 1048576).toFixed(1) + " MiB";
        document.getElementById("traffic-count").textContent = traffic.connections;
        document.getElementById("traffic-memory").textContent = memory;
        document.getElementById("traffic-down").textContent = speed(traffic.download_bytes_per_second);
        document.getElementById("traffic-up").textContent = speed(traffic.upload_bytes_per_second);
        document.getElementById("sample-time").textContent = "流量采样于 " + new Date(traffic.sampled_at * 1000).toLocaleString();
        document.getElementById("traffic").hidden = false;
      }
    } catch {
      status.textContent = "无法读取本地记录，请稍后重试。";
    } finally {
      button.disabled = probe.disabled = false;
    }
  }
  panel.addEventListener("activate", () => {
    if (!button.disabled) void showPerformance();
  });
  button.addEventListener("click", showPerformance);
  probe.onclick = async () => {
    probe.disabled = button.disabled = true;
    result.textContent = "正在检测当前 TUN 线路…";
    try {
      const {tested, failed} = await api("/api/action", {op: "probe_once"});
      result.textContent = `本次检测 ${tested} 个站点，${failed} 个失败。`;
      await showPerformance();
    } catch (error) {
      result.textContent = error.message;
    } finally {
      probe.disabled = button.disabled = false;
    }
  };
}
