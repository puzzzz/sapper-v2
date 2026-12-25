const probe = document.getElementById("model-probe");
if (probe) {
  probe.addEventListener("click", async () => {
    const form = probe.closest("form");
    const status = document.getElementById("model-probe-status");
    const fields = new URLSearchParams();
    for (const name of ["csrf", "model_base_url", "model_id", "model_key", "model_scout", "model_soldier", "model_general"]) {
      fields.set(name, form.elements.namedItem(name).value);
    }
    probe.disabled = true;
    status.textContent = "正在检查文本与工具调用…";
    try {
      const response = await fetch("/model/check", {
        method: "POST",
        credentials: "same-origin",
        headers: {"Content-Type": "application/x-www-form-urlencoded"},
        body: fields,
      });
      const result = await response.json();
      status.textContent = result.message || "检查未完成";
      status.className = response.ok ? "probe-ok" : "probe-error";
    } catch (_) {
      status.textContent = "连接检查失败，请检查网络或服务日志";
      status.className = "probe-error";
    } finally {
      probe.disabled = false;
    }
  });
  for (const name of ["model_base_url", "model_id", "model_key", "model_scout", "model_soldier", "model_general"]) {
    probe.closest("form").elements.namedItem(name).addEventListener("input", () => {
      const status = document.getElementById("model-probe-status");
      status.textContent = "";
      status.className = "muted";
    });
  }
}
