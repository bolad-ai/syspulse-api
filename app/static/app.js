(() => {
  const SESSION_KEY = "syspulse_api_key";
  const EPHEMERAL_PORT_START = 49152;
  const COMMON_PORTS = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    135: "Windows RPC",
    139: "NetBIOS / SMB",
    443: "HTTPS",
    445: "SMB File Sharing",
    1433: "SQL Server",
    3000: "Dev Web Server",
    3306: "MySQL",
    3389: "RDP",
    5000: "Dev Web Server",
    5037: "Android ADB",
    5040: "Windows Connected Devices",
    5173: "Vite Dev Server",
    5432: "PostgreSQL",
    6379: "Redis",
    7680: "Windows Delivery Optimization",
    8000: "HTTP (SysPulse / Alt)",
    8080: "HTTP Proxy / Alt",
    8443: "HTTPS Alt",
    27017: "MongoDB",
  };
  let currentSnapshot = null;
  let showEphemeralPorts = false;
  let selectedPort = null;
  let openProbeIndex = null;
  let openInterfaceIndex = null;

  const $ = (id) => document.getElementById(id);

  function getApiKey() {
    try {
      return sessionStorage.getItem(SESSION_KEY) || "";
    } catch {
      return "";
    }
  }

  function setApiKey(value) {
    try {
      if (value) {
        sessionStorage.setItem(SESSION_KEY, value);
      } else {
        sessionStorage.removeItem(SESSION_KEY);
      }
    } catch {
      // sessionStorage may be disabled in strict privacy contexts
    }
    updateAuthButton();
  }

  function updateAuthButton() {
    const hasKey = Boolean(getApiKey());
    const btn = $("auth-toggle");
    const label = $("auth-button-label");
    btn.classList.toggle("has-key", hasKey);
    label.textContent = hasKey ? "API Key Set" : "API Key";
  }

  function showAlert(message, kind = "error") {
    const area = $("toast-area");
    $("toast-text").textContent = message;
    area.classList.remove("hidden", "alert-info");
    if (kind === "info") area.classList.add("alert-info");
  }

  function hideAlert() {
    $("toast-area").classList.add("hidden");
  }

  function setLoading(buttonId, loading) {
    const btn = $(buttonId);
    btn.disabled = loading;
    btn.querySelector(".spinner").classList.toggle("hidden", !loading);
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 GB";
    const gb = bytes / (1024 ** 3);
    if (gb >= 1) return `${gb.toFixed(1)} GB`;
    const mb = bytes / (1024 ** 2);
    return `${mb.toFixed(0)} MB`;
  }

  function formatMs(val) {
    return val === null || val === undefined ? "—" : `${val} ms`;
  }

  function levelForPercent(pct) {
    if (pct >= 90) return { cls: "bad", label: "Critical", pill: "pill-bad" };
    if (pct >= 75) return { cls: "warn", label: "Elevated", pill: "pill-warn" };
    return { cls: "ok", label: "Healthy", pill: "pill-ok" };
  }

  function buildHeaders() {
    const headers = { "Content-Type": "application/json" };
    const key = getApiKey();
    if (key) headers["X-API-Key"] = key;
    return headers;
  }

  async function apiPost(path, body) {
    const response = await fetch(path, {
      method: "POST",
      headers: buildHeaders(),
      body: JSON.stringify(body),
    });

    if (response.status === 401) {
      $("auth-dialog").showModal();
      throw new Error("Authentication required. Enter your API key to access this host.");
    }

    if (!response.ok) {
      let detail = `Request failed (${response.status})`;
      try {
        const data = await response.json();
        if (typeof data.detail === "string") detail = data.detail;
      } catch {
        // Keep generic detail if body isn't JSON
      }
      throw new Error(detail);
    }

    return response.json();
  }

  function renderMetric(prefix, percent, footText) {
    const clamped = Math.max(0, Math.min(100, percent));
    const level = levelForPercent(clamped);
    $(`${prefix}-value`).textContent = `${clamped.toFixed(1)}%`;

    const badge = $(`${prefix}-badge`);
    badge.className = `pill ${level.pill}`;
    badge.textContent = level.label;

    const bar = $(`${prefix}-bar`);
    bar.style.width = `${clamped}%`;
    bar.className = `meter-fill level-${level.cls}`;

    if (footText) $(`${prefix}-foot`).textContent = footText;
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeCell(text, className) {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text;
    return td;
  }

  function describeProbeStatus(probe) {
    if (!probe.error) {
      if (probe.status && probe.status < 400) {
        return `Endpoint responded with HTTP ${probe.status}.`;
      }
      return probe.status
        ? `Endpoint responded with HTTP ${probe.status} (check application logs or auth).`
        : "Probe completed without an HTTP status code.";
    }
    const err = probe.error;
    if (err.startsWith("dns:")) {
      return "DNS lookup failed — the hostname could not be resolved or outbound DNS is unavailable.";
    }
    if (err.includes("SSLCertVerificationError")) {
      return "TLS certificate verification failed — check system CA certificates, proxy/SSL inspection, or clock skew.";
    }
    if (err.startsWith("tls:")) {
      return "TLS handshake failed before an HTTP response could be read.";
    }
    if (err.startsWith("tcp:")) {
      return "TCP connection failed — the host may be unreachable, filtered by a firewall, or timing out.";
    }
    return "HTTP request failed while fetching the target endpoint.";
  }

  function appendToLogContext(line) {
    const box = $("log-excerpt");
    const existing = box.value.trim();
    const next = existing ? `${existing}\n${line}` : line;
    box.value = next.slice(0, 10000);
    $("log-count").textContent = `${box.value.length.toLocaleString()} / 10,000 characters`;
    box.scrollIntoView({ behavior: "smooth", block: "center" });
    box.focus({ preventScroll: true });
    showAlert("Added details to Log Context. Click Generate Incident Brief to analyze.", "info");
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showAlert(`Copied ${label} to clipboard.`, "info");
    } catch {
      showAlert(`Could not copy automatically: ${text}`);
    }
  }

  function makeActionButton(label, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-secondary btn-xs";
    btn.textContent = label;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      onClick();
    });
    return btn;
  }

  function makeKvItem(label, value) {
    const span = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = label;
    const val = document.createElement("span");
    val.className = "detail-mono";
    val.textContent = value;
    span.appendChild(strong);
    span.appendChild(val);
    return span;
  }

  function bindRowActivation(tr, onToggle) {
    tr.tabIndex = 0;
    tr.setAttribute("role", "button");
    tr.addEventListener("click", onToggle);
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onToggle();
      }
    });
  }

  function renderSnapshot(snap) {
    currentSnapshot = snap;
    const collectedDate = new Date(snap.collected_at);
    const timeText = Number.isNaN(collectedDate.getTime())
      ? snap.collected_at
      : collectedDate.toLocaleString();

    $("last-updated").textContent = `Updated ${timeText}`;
    $("platform-meta").textContent = `${snap.platform} host • ${snap.interfaces.length} interfaces`;

    renderMetric("cpu", snap.cpu_percent);
    renderMetric("mem", snap.memory.percent, `Total ${formatBytes(snap.memory.total_bytes)}`);
    renderMetric("disk", snap.disk.percent, `Total ${formatBytes(snap.disk.total_bytes)}`);

    // Probes summary
    const probes = snap.probes || [];
    const healthyProbes = probes.filter((p) => !p.error && p.status && p.status < 400).length;
    const probePct = probes.length ? (healthyProbes / probes.length) * 100 : 100;
    $("probe-value").textContent = probes.length ? `${healthyProbes} / ${probes.length}` : "0";
    $("probe-foot").textContent = probes.length
      ? `${probes.length - healthyProbes} failing or unreachable`
      : "No probes configured";

    const probeBadge = $("probe-badge");
    const probeBar = $("probe-bar");
    probeBar.style.width = probes.length ? `${probePct}%` : "0%";
    if (!probes.length) {
      probeBadge.className = "pill pill-muted";
      probeBadge.textContent = "None";
      probeBar.className = "meter-fill";
    } else if (healthyProbes === probes.length) {
      probeBadge.className = "pill pill-ok";
      probeBadge.textContent = "Healthy";
      probeBar.className = "meter-fill level-ok";
    } else if (healthyProbes > 0) {
      probeBadge.className = "pill pill-warn";
      probeBadge.textContent = "Degraded";
      probeBar.className = "meter-fill level-warn";
    } else {
      probeBadge.className = "pill pill-bad";
      probeBadge.textContent = "Down";
      probeBar.className = "meter-fill level-bad";
    }

    // Probes table
    renderProbes(probes);

    // Interfaces table
    renderInterfaces(snap.interfaces || []);

    // Listening ports (grouped by port, dynamic ports hidden by default)
    renderPorts(snap.listening_ports || []);

    // Warnings
    const warnings = snap.warnings || [];
    const warningsBox = $("warnings-box");
    const warningsList = $("warnings-list");
    clearChildren(warningsList);
    if (warnings.length) {
      warnings.forEach((w) => {
        const li = document.createElement("li");
        li.textContent = w;
        warningsList.appendChild(li);
      });
      warningsBox.classList.remove("hidden");
    } else {
      warningsBox.classList.add("hidden");
    }

    // Logs
    const logs = snap.logs || [];
    if (logs.length) {
      $("logs-count").textContent = String(logs.length);
      $("logs-pre").textContent = logs.join("\n");
      $("logs-panel").classList.remove("hidden");
    } else {
      $("logs-panel").classList.add("hidden");
    }

    // Raw JSON kept collapsed
    $("raw-pre").textContent = JSON.stringify(snap, null, 2);
    $("raw-panel").classList.remove("hidden");
  }

  function renderProbes(probes) {
    const probesBody = $("probes-tbody");
    clearChildren(probesBody);
    if (!probes.length) {
      const tr = document.createElement("tr");
      const td = makeCell("No probes configured.", "table-empty");
      td.colSpan = 6;
      tr.appendChild(td);
      probesBody.appendChild(tr);
      return;
    }

    probes.forEach((p, idx) => {
      const isOpen = openProbeIndex === idx;
      const tr = document.createElement("tr");
      tr.className = `row-interactive${isOpen ? " is-open" : ""}`;
      tr.setAttribute("aria-expanded", String(isOpen));

      const urlTd = document.createElement("td");
      urlTd.className = "url-cell";
      const lead = document.createElement("span");
      lead.className = "row-lead";
      const chevron = document.createElement("span");
      chevron.className = "row-chevron";
      chevron.setAttribute("aria-hidden", "true");
      const urlText = document.createElement("span");
      urlText.textContent = p.url;
      lead.appendChild(chevron);
      lead.appendChild(urlText);
      urlTd.appendChild(lead);
      tr.appendChild(urlTd);

      const statusTd = document.createElement("td");
      const pill = document.createElement("span");
      if (p.error) {
        pill.className = "pill pill-bad status-pill-wrap";
        pill.textContent = p.error;
      } else if (p.status && p.status < 400) {
        pill.className = "pill pill-ok";
        pill.textContent = `HTTP ${p.status}`;
      } else {
        pill.className = "pill pill-warn";
        pill.textContent = p.status ? `HTTP ${p.status}` : "Unknown";
      }
      statusTd.appendChild(pill);
      tr.appendChild(statusTd);

      tr.appendChild(makeCell(formatMs(p.dns_ms), "num"));
      tr.appendChild(makeCell(formatMs(p.tcp_ms), "num"));
      tr.appendChild(makeCell(formatMs(p.tls_ms), "num"));
      tr.appendChild(makeCell(formatMs(p.http_ms), "num"));

      bindRowActivation(tr, () => {
        openProbeIndex = openProbeIndex === idx ? null : idx;
        renderProbes(probes);
      });
      probesBody.appendChild(tr);

      if (isOpen) {
        const detailTr = document.createElement("tr");
        const detailTd = document.createElement("td");
        detailTd.colSpan = 6;
        detailTd.className = "row-detail-cell";

        const card = document.createElement("div");
        card.className = "detail-card";

        const desc = document.createElement("p");
        desc.className = "detail-desc";
        desc.textContent = describeProbeStatus(p);
        card.appendChild(desc);

        const phases = [
          { key: "dns", label: "DNS", val: p.dns_ms, color: "#38bdf8" },
          { key: "tcp", label: "TCP", val: p.tcp_ms, color: "#a78bfa" },
          { key: "tls", label: "TLS", val: p.tls_ms, color: "#f59e0b" },
          { key: "http", label: "HTTP", val: p.http_ms, color: "#22c55e" },
        ].filter((s) => typeof s.val === "number" && s.val > 0);
        const totalMs = phases.reduce((sum, s) => sum + s.val, 0);

        if (totalMs > 0) {
          const bar = document.createElement("div");
          bar.className = "latency-bar";
          phases.forEach((s) => {
            const seg = document.createElement("div");
            seg.className = `lat-seg lat-${s.key}`;
            seg.style.width = `${(s.val / totalMs) * 100}%`;
            seg.title = `${s.label}: ${s.val} ms`;
            bar.appendChild(seg);
          });
          card.appendChild(bar);

          const legend = document.createElement("div");
          legend.className = "latency-legend";
          phases.forEach((s) => {
            const item = document.createElement("span");
            item.className = "legend-item";
            const dot = document.createElement("span");
            dot.className = "legend-dot";
            dot.style.background = s.color;
            const txt = document.createElement("span");
            txt.textContent = `${s.label} ${s.val} ms`;
            item.appendChild(dot);
            item.appendChild(txt);
            legend.appendChild(item);
          });
          const totalItem = document.createElement("span");
          totalItem.className = "legend-item";
          totalItem.textContent = `Total ${totalMs.toFixed(1)} ms`;
          legend.appendChild(totalItem);
          card.appendChild(legend);
        }

        const actions = document.createElement("div");
        actions.className = "detail-actions";
        if (/^https?:\/\//i.test(p.url)) {
          const openLink = document.createElement("a");
          openLink.href = p.url;
          openLink.target = "_blank";
          openLink.rel = "noopener noreferrer";
          openLink.className = "btn btn-secondary btn-xs";
          openLink.textContent = "Open URL";
          actions.appendChild(openLink);
        }
        const summaryLine = p.error
          ? `Probe failed for ${p.url}: ${p.error} (dns=${p.dns_ms ?? "n/a"}ms tcp=${p.tcp_ms ?? "n/a"}ms)`
          : `Probe OK for ${p.url}: HTTP ${p.status} (${totalMs.toFixed(1)}ms total)`;
        actions.appendChild(makeActionButton("Copy summary", () => copyText(summaryLine, "probe summary")));
        actions.appendChild(makeActionButton("Add to Log Context", () => appendToLogContext(summaryLine)));
        card.appendChild(actions);

        detailTd.appendChild(card);
        detailTr.appendChild(detailTd);
        probesBody.appendChild(detailTr);
      }
    });
  }

  function renderInterfaces(interfaces) {
    const ifBody = $("interfaces-tbody");
    clearChildren(ifBody);
    if (!interfaces.length) {
      const tr = document.createElement("tr");
      const td = makeCell("No interfaces reported.", "table-empty");
      td.colSpan = 4;
      tr.appendChild(td);
      ifBody.appendChild(tr);
      return;
    }

    interfaces.forEach((iface, idx) => {
      const isOpen = openInterfaceIndex === idx;
      const tr = document.createElement("tr");
      tr.className = `row-interactive${isOpen ? " is-open" : ""}`;
      tr.setAttribute("aria-expanded", String(isOpen));

      const nameTd = document.createElement("td");
      const lead = document.createElement("span");
      lead.className = "row-lead";
      const chevron = document.createElement("span");
      chevron.className = "row-chevron";
      chevron.setAttribute("aria-hidden", "true");
      const nameText = document.createElement("span");
      nameText.textContent = iface.name;
      lead.appendChild(chevron);
      lead.appendChild(nameText);
      nameTd.appendChild(lead);
      tr.appendChild(nameTd);

      const stateTd = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = iface.is_up ? "pill pill-ok" : "pill pill-muted";
      pill.textContent = iface.is_up ? "Up" : "Down";
      stateTd.appendChild(pill);
      tr.appendChild(stateTd);

      tr.appendChild(makeCell(String(iface.errors), "num"));
      tr.appendChild(makeCell(String(iface.drops), "num"));

      bindRowActivation(tr, () => {
        openInterfaceIndex = openInterfaceIndex === idx ? null : idx;
        renderInterfaces(interfaces);
      });
      ifBody.appendChild(tr);

      if (isOpen) {
        const detailTr = document.createElement("tr");
        const detailTd = document.createElement("td");
        detailTd.colSpan = 4;
        detailTd.className = "row-detail-cell";

        const card = document.createElement("div");
        card.className = "detail-card";

        const desc = document.createElement("p");
        desc.className = "detail-desc";
        if (iface.errors > 0 || iface.drops > 0) {
          desc.textContent = `Interface has ${iface.errors} error(s) and ${iface.drops} dropped packet(s).`;
        } else {
          desc.textContent = iface.is_up
            ? "Link is active with no recorded errors or packet drops."
            : "Link is currently inactive/disconnected.";
        }
        card.appendChild(desc);

        const actions = document.createElement("div");
        actions.className = "detail-actions";
        const line = `Interface ${iface.name}: state=${iface.is_up ? "up" : "down"} errors=${iface.errors} drops=${iface.drops}`;
        actions.appendChild(makeActionButton("Copy", () => copyText(line, "interface info")));
        actions.appendChild(makeActionButton("Add to Log Context", () => appendToLogContext(line)));
        card.appendChild(actions);

        detailTd.appendChild(card);
        detailTr.appendChild(detailTd);
        ifBody.appendChild(detailTr);
      }
    });
  }

  function scopeForAddress(addr) {
    if (addr === "0.0.0.0" || addr === "::") return { key: "all", label: "All", rank: 3 };
    if (addr === "127.0.0.1" || addr === "::1") return { key: "local", label: "Local", rank: 1 };
    return { key: "lan", label: "LAN", rank: 2 };
  }

  function groupPorts(rawPorts) {
    const byPort = new Map();
    rawPorts.forEach((p) => {
      const scope = scopeForAddress(p.address);
      const existing = byPort.get(p.port);
      if (!existing) {
        byPort.set(p.port, { port: p.port, scope, addresses: [p.address] });
      } else {
        if (!existing.addresses.includes(p.address)) existing.addresses.push(p.address);
        if (scope.rank > existing.scope.rank) existing.scope = scope;
      }
    });
    return Array.from(byPort.values()).sort((a, b) => a.port - b.port);
  }

  function renderPorts(rawPorts) {
    const grouped = groupPorts(rawPorts);
    const servicePorts = grouped.filter((p) => p.port < EPHEMERAL_PORT_START);
    const ephemeralPorts = grouped.filter((p) => p.port >= EPHEMERAL_PORT_START);
    const visible = showEphemeralPorts ? grouped : servicePorts;

    $("ports-count").textContent = ephemeralPorts.length
      ? `${servicePorts.length} service · ${ephemeralPorts.length} dynamic`
      : `${grouped.length}`;

    $("ports-meta").textContent = grouped.length
      ? showEphemeralPorts
        ? `Showing all ${grouped.length} unique ports (${rawPorts.length} bindings).`
        : `Showing ${servicePorts.length} service port${servicePorts.length === 1 ? "" : "s"} (${rawPorts.length} total bindings).`
      : "No listening ports reported.";

    const toggleBtn = $("ports-toggle-ephemeral");
    if (ephemeralPorts.length) {
      toggleBtn.classList.remove("hidden");
      toggleBtn.textContent = showEphemeralPorts
        ? "Hide dynamic ports"
        : `Show ${ephemeralPorts.length} dynamic`;
    } else {
      toggleBtn.classList.add("hidden");
    }

    const portsEl = $("ports-container");
    clearChildren(portsEl);
    if (!visible.length) {
      const span = document.createElement("span");
      span.className = "meta-sub";
      span.textContent = ephemeralPorts.length
        ? "No standard service ports detected."
        : "No listening ports reported.";
      portsEl.appendChild(span);
      return;
    }

    visible.forEach((item) => {
      const isSelected = selectedPort === item.port;
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `port-chip${isSelected ? " is-selected" : ""}`;
      chip.setAttribute("aria-pressed", String(isSelected));
      chip.title = `Click for details — bound on ${item.addresses.join(", ")}`;

      const num = document.createElement("span");
      num.textContent = `:${item.port}`;

      const badge = document.createElement("span");
      badge.className = `port-scope port-scope-${item.scope.key}`;
      badge.textContent = item.scope.label;

      chip.appendChild(num);
      chip.appendChild(badge);
      chip.addEventListener("click", () => {
        selectedPort = selectedPort === item.port ? null : item.port;
        renderPorts(rawPorts);
      });
      portsEl.appendChild(chip);
    });

    const selectedItem = visible.find((p) => p.port === selectedPort);
    renderPortDetail(selectedItem || null);
  }

  function renderPortDetail(item) {
    const detail = $("port-detail");
    clearChildren(detail);
    if (!item) {
      detail.classList.add("hidden");
      return;
    }

    detail.classList.remove("hidden");
    const isDynamic = item.port >= EPHEMERAL_PORT_START;
    const serviceName = COMMON_PORTS[item.port] || (isDynamic ? "Dynamic / ephemeral port" : "Custom / unregistered service");
    const exposureNote = item.scope.key === "all"
      ? "Listening on all network interfaces — potentially reachable from outside this machine depending on firewall rules."
      : item.scope.key === "lan"
        ? "Bound to a specific LAN/network interface address."
        : "Bound to localhost only — not directly reachable from other devices.";

    const head = document.createElement("div");
    head.className = "detail-head";
    const title = document.createElement("span");
    title.className = "detail-title";
    title.textContent = `Port :${item.port} — ${serviceName}`;
    const badge = document.createElement("span");
    badge.className = `port-scope port-scope-${item.scope.key}`;
    badge.textContent = item.scope.label;
    title.appendChild(badge);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn";
    closeBtn.setAttribute("aria-label", "Close port details");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => {
      selectedPort = null;
      if (currentSnapshot) renderPorts(currentSnapshot.listening_ports || []);
    });
    head.appendChild(title);
    head.appendChild(closeBtn);
    detail.appendChild(head);

    const desc = document.createElement("p");
    desc.className = "detail-desc";
    desc.textContent = exposureNote;
    detail.appendChild(desc);

    const kv = document.createElement("div");
    kv.className = "detail-kv";
    kv.appendChild(makeKvItem("Type", isDynamic ? "Dynamic (≥49152)" : "Service (<49152)"));
    kv.appendChild(makeKvItem("Bindings", item.addresses.map((a) => `${a}:${item.port}`).join(", ")));
    detail.appendChild(kv);

    const actions = document.createElement("div");
    actions.className = "detail-actions";
    const primaryBind = `${item.addresses[0]}:${item.port}`;
    actions.appendChild(makeActionButton("Copy address", () => copyText(primaryBind, primaryBind)));
    const logLine = `Listening port :${item.port} (${serviceName}, scope=${item.scope.label}, bound=${item.addresses.join(",")})`;
    actions.appendChild(makeActionButton("Add to Log Context", () => appendToLogContext(logLine)));
    detail.appendChild(actions);
  }

  function renderBrief(brief) {
    $("brief-empty").classList.add("hidden");
    $("brief-content").classList.remove("hidden");

    const badge = $("severity-badge");
    badge.className = `severity severity-${brief.severity}`;
    badge.textContent = brief.severity;

    $("brief-summary").textContent = brief.summary;

    const evidenceEl = $("brief-evidence");
    clearChildren(evidenceEl);
    (brief.evidence || []).forEach((item) => {
      const li = document.createElement("li");
      li.textContent = item;
      evidenceEl.appendChild(li);
    });

    const checklistEl = $("brief-checklist");
    clearChildren(checklistEl);
    (brief.remediation_checklist || []).forEach((item) => {
      const li = document.createElement("li");
      const label = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      const span = document.createElement("span");
      span.textContent = item;
      label.appendChild(cb);
      label.appendChild(span);
      li.appendChild(label);
      checklistEl.appendChild(li);
    });
  }

  async function checkHealth() {
    const pill = $("health-pill");
    const label = $("health-label");
    try {
      const res = await fetch("/health");
      if (!res.ok) throw new Error();
      pill.className = "status-pill status-online";
      label.textContent = "Online";
    } catch {
      pill.className = "status-pill status-offline";
      label.textContent = "Offline";
    }
  }

  async function onCollect() {
    hideAlert();
    setLoading("collect-btn", true);
    try {
      const snap = await apiPost("/collect", {});
      renderSnapshot(snap);
    } catch (err) {
      showAlert(err.message || "Failed to collect telemetry.");
    } finally {
      setLoading("collect-btn", false);
    }
  }

  async function onSummarize() {
    hideAlert();
    setLoading("summarize-btn", true);
    try {
      const payload = { log_excerpt: $("log-excerpt").value };
      if (currentSnapshot) payload.snapshot = currentSnapshot;
      const brief = await apiPost("/summarize", payload);
      renderBrief(brief);
    } catch (err) {
      showAlert(err.message || "Failed to generate incident brief.");
    } finally {
      setLoading("summarize-btn", false);
    }
  }

  // Wire events
  $("toast-close").addEventListener("click", hideAlert);
  $("collect-btn").addEventListener("click", onCollect);
  $("summarize-btn").addEventListener("click", onSummarize);

  $("log-excerpt").addEventListener("input", () => {
    const len = $("log-excerpt").value.length;
    $("log-count").textContent = `${len.toLocaleString()} / 10,000 characters`;
  });

  $("clear-log-btn").addEventListener("click", () => {
    $("log-excerpt").value = "";
    $("log-count").textContent = "0 / 10,000 characters";
  });

  $("ports-toggle-ephemeral").addEventListener("click", () => {
    showEphemeralPorts = !showEphemeralPorts;
    if (!showEphemeralPorts && selectedPort !== null && selectedPort >= EPHEMERAL_PORT_START) {
      selectedPort = null;
    }
    if (currentSnapshot) renderPorts(currentSnapshot.listening_ports || []);
  });

  const probesCard = $("kpi-probes-card");
  function jumpToProbes() {
    const panel = $("probes-panel");
    panel.scrollIntoView({ behavior: "smooth", block: "center" });
    panel.classList.remove("panel-highlight");
    void panel.offsetWidth;
    panel.classList.add("panel-highlight");
  }
  probesCard.addEventListener("click", jumpToProbes);
  probesCard.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      jumpToProbes();
    }
  });

  const dialog = $("auth-dialog");
  const authToggle = $("auth-toggle");
  authToggle.addEventListener("click", () => {
    $("api-key-input").value = "";
    authToggle.setAttribute("aria-expanded", "true");
    dialog.showModal();
  });

  dialog.addEventListener("close", () => {
    authToggle.setAttribute("aria-expanded", "false");
  });

  $("auth-close").addEventListener("click", () => dialog.close());
  $("auth-clear").addEventListener("click", () => {
    setApiKey("");
    $("api-key-input").value = "";
    dialog.close();
    showAlert("API key removed from this session.", "info");
  });

  $("auth-form").addEventListener("submit", () => {
    const entered = $("api-key-input").value.trim();
    if (entered) {
      setApiKey(entered);
      showAlert("API key saved for this tab session.", "info");
    }
    $("api-key-input").value = "";
  });

  updateAuthButton();
  checkHealth();
})();
