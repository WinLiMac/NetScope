/* NetScope frontend controller. */
(function () {
  "use strict";

  const $ = (selector, root) => (root || document).querySelector(selector);
  const $$ = (selector) => Array.from(document.querySelectorAll(selector));
  const charts = window.NetScopeCharts;

  const state = {
    view: "dashboard",
    scan: null,
    wasRunning: false,
    devices: [],
    scans: [],
    topology: null,
    traffic: null,
    seriesRx: [],
    seriesTx: [],
    sort: { key: "ip", dir: 1 },
    selectedScanId: null,
  };

  const METHOD_LABELS = {
    icmp: "ICMP", arp: "ARP", local_interface: "Interface locale", system_gateway: "Passerelle"
  };

  // ------------------------------------------------------------------ helpers
  async function api(path, options) {
    const init = Object.assign({ headers: {} }, options || {});
    init.headers = Object.assign({}, init.headers);
    if (init.body && typeof init.body !== "string") {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(init.body);
    }
    const response = await fetch(path, init);
    if (!response.ok) {
      let payload = null;
      try { payload = await response.json(); } catch (_) { /* non-JSON error */ }
      const message = payload && payload.error && payload.error.message
        ? payload.error.message : response.status + " " + response.statusText;
      throw new Error(message);
    }
    if (response.status === 204) return null;
    const contentType = response.headers.get("content-type") || "";
    return contentType.indexOf("json") !== -1 ? response.json() : response.text();
  }

  function escapeHtml(value) {
    return charts.esc(value);
  }

  function toast(message, type) {
    const stack = $("#toasts");
    const node = document.createElement("div");
    node.className = "toast " + (type || "info");
    node.textContent = message;
    stack.appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transform = "translateX(16px)";
      setTimeout(() => node.remove(), 250);
    }, 4600);
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (isNaN(date.getTime())) return String(value);
    return date.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
  }

  function formatDuration(ms) {
    if (ms === null || ms === undefined) return "—";
    return Number(ms) >= 1000 ? (Number(ms) / 1000).toFixed(2) + " s" : Number(ms) + " ms";
  }

  function methodLabel(value) {
    return METHOD_LABELS[value] || value || "—";
  }

  function statusBadge(device) {
    if (device.is_new) return '<span class="status-dot new"></span>Nouveau';
    if (device.is_local) return '<span class="status-dot local"></span>Cette machine';
    return '<span class="status-dot"></span>Connu';
  }

  function runStateBadge(status) {
    const map = {
      completed: "green", running: "amber", queued: "amber", cancelling: "amber",
      cancelled: "red", failed: "red"
    };
    return '<span class="badge ' + (map[status] || "ghost") + '">' + escapeHtml(status || "—") + "</span>";
  }

  function deviceRow(device, full) {
    const rtt = device.response_ms !== null && device.response_ms !== undefined
      ? Number(device.response_ms).toFixed(1) + " ms" : "—";
    const cells = [
      '<td class="mono">' + escapeHtml(device.ip) + "</td>",
      '<td class="mono">' + escapeHtml(device.mac || "—") + "</td>",
      "<td>" + escapeHtml(device.hostname || "—") + "</td>",
      "<td>" + escapeHtml(device.vendor || "—") + "</td>",
    ];
    if (full) {
      cells.push("<td>" + methodLabel(device.discovery_method) + "</td>");
      cells.push('<td class="mono">' + rtt + "</td>");
      cells.push('<td class="mono">' + escapeHtml(formatDate(device.device_last_seen || device.observed_at)) + "</td>");
      cells.push("<td>" + statusBadge(device) + "</td>");
    } else {
      cells.push("<td>" + methodLabel(device.discovery_method) + "</td>");
      cells.push("<td>" + statusBadge(device) + "</td>");
    }
    return '<tr class="clickable" data-device="' + escapeHtml(device.device_key || device.ip) + '">' +
      cells.join("") + "</tr>";
  }

  // ---------------------------------------------------------------- navigation
  function setView(name) {
    state.view = name;
    $$(".view").forEach((section) => section.classList.toggle("active", section.id === "view-" + name));
    $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
    $("#sidebar").classList.remove("open");
    if (name === "topology" && state.selectedScanId && !state.topology) loadTopology(state.selectedScanId);
    if (name === "traffic" && !state.traffic) refreshLiveTraffic();
  }

  // --------------------------------------------------------------- network info
  async function loadNetwork() {
    try {
      const info = await api("/api/network");
      const label = info.suggested_target
        ? info.suggested_target + " · GW " + (info.gateway || "—")
        : "Aucun réseau autorisé";
      $("#network-label").textContent = label;
      $("#network-label").title = (info.interfaces || []).map((i) =>
        i.description + " — " + i.ip + "/" + i.netmask).join("\n");
    } catch (error) {
      $("#network-label").textContent = "Réseau inconnu";
      toast("Réseau indisponible : " + error.message, "error");
    }
  }

  async function loadHealth() {
    try {
      const health = await api("/api/health");
      $("#version-label").textContent = "NetScope v" + health.version;
      $("#system-info").innerHTML =
        "<dt>Version</dt><dd>" + escapeHtml(health.version) + "</dd>" +
        "<dt>Plateforme</dt><dd>" + escapeHtml(health.platform) + "</dd>" +
        "<dt>Python</dt><dd>" + escapeHtml(health.python) + "</dd>" +
        "<dt>Base de données</dt><dd>data/" + escapeHtml(health.database) + "</dd>";
    } catch (error) {
      toast("Santé du service : " + error.message, "error");
    }
  }

  async function loadConfig() {
    try {
      const config = await api("/api/config");
      $("#cfg-networks").value = (config.allowed_networks || []).join("\n");
      $("#cfg-private").checked = !!config.allow_private_only;
      $("#cfg-max-hosts").value = config.max_hosts_per_scan;
      $("#cfg-timeout").value = config.ping_timeout_ms;
      $("#cfg-workers").value = config.max_workers;
      $("#cfg-hostnames").checked = !!config.resolve_hostnames;
      $("#cfg-sample").value = config.traffic_sample_ms;
      $("#cfg-records").value = config.max_connections_stored;
    } catch (error) {
      toast("Configuration : " + error.message, "error");
    }
  }

  async function saveConfig() {
    const networks = $("#cfg-networks").value.split(/[\n,;]+/)
      .map((line) => line.trim()).filter(Boolean);
    const payload = {
      allowed_networks: networks,
      allow_private_only: $("#cfg-private").checked,
      max_hosts_per_scan: Number($("#cfg-max-hosts").value),
      ping_timeout_ms: Number($("#cfg-timeout").value),
      max_workers: Number($("#cfg-workers").value),
      resolve_hostnames: $("#cfg-hostnames").checked,
      traffic_sample_ms: Number($("#cfg-sample").value),
      max_connections_stored: Number($("#cfg-records").value),
    };
    try {
      await api("/api/config", { method: "PUT", body: payload });
      toast("Configuration enregistrée.", "success");
      await loadConfig();
      await loadNetwork();
    } catch (error) {
      toast("Enregistrement impossible : " + error.message, "error");
    }
  }

  async function loadOuiStatus() {
    try {
      const status = await api("/api/oui/status");
      $("#oui-status").innerHTML = "Source : <strong>" + escapeHtml(status.source) +
        "</strong> · " + escapeHtml(status.entries) + " entrées · " +
        escapeHtml(status.file) + " · " + escapeHtml(formatDate(status.updated_at));
    } catch (error) {
      $("#oui-status").textContent = error.message;
    }
  }

  async function updateOui() {
    const button = $("#oui-update");
    button.disabled = true;
    button.textContent = "Import en cours…";
    try {
      const result = await api("/api/oui/update", { method: "POST", body: { confirm: true } });
      toast("Base IEEE importée : " + result.entries + " fabricants.", "success");
      await loadOuiStatus();
    } catch (error) {
      toast("Import OUI : " + error.message, "error");
    } finally {
      button.disabled = false;
      button.textContent = "Importer la base IEEE OUI";
    }
  }

  // --------------------------------------------------------------------- scans
  async function startScan() {
    const button = $("#scan-btn");
    button.disabled = true;
    try {
      const result = await api("/api/scans", { method: "POST", body: {} });
      state.wasRunning = true;
      $("#scan-panel-title").textContent = "Analyse en cours";
      $("#scan-panel-sub").textContent = "Découverte ICMP, table ARP, OUI et connexions en cours…";
      $("#scan-target").textContent = result.target;
      $("#cancel-scan-btn").hidden = false;
      $("#scan-progress").classList.add("indeterminate");
      toast("Analyse #" + result.scan_id + " démarrée sur " + result.target, "info");
      await refreshScanStatus();
    } catch (error) {
      toast("Analyse impossible : " + error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  async function cancelScan() {
    try {
      const result = await api("/api/scans/cancel", { method: "POST" });
      toast(result.message, result.cancelled ? "info" : "error");
    } catch (error) {
      toast("Annulation : " + error.message, "error");
    }
  }

  async function refreshScanStatus() {
    try {
      const status = await api("/api/scans/status");
      const running = !!status.running;
      $("#scan-btn").disabled = running;
      $("#cancel-scan-btn").hidden = !running;
      $("#live-status").className = "live-status " + (running ? "busy" : "ready");
      $("#live-status").innerHTML = "<span></span> " + (running ? "Analyse en cours" : "Prêt");

      if (running) {
        $("#scan-progress").classList.add("indeterminate");
        $("#scan-progress").style.width = Math.max(4, status.progress || 0) + "%";
        $("#scan-panel-title").textContent = "Analyse #" + status.scan_id + " en cours";
        $("#scan-message").textContent = status.message || "—";
        $("#scan-target").textContent = status.target || "—";
        state.wasRunning = true;
      } else {
        $("#scan-progress").classList.remove("indeterminate");
        $("#scan-progress").style.width = state.wasRunning ? "100%" : "0%";
        $("#scan-message").textContent = state.wasRunning
          ? "Analyse terminée" : ($("#scan-message").textContent || "En attente");
        if (state.wasRunning && status.scan_id) {
          state.wasRunning = false;
          state.selectedScanId = status.scan_id;
          $("#scan-panel-title").textContent = "Dernière analyse #" + status.scan_id;
          if (status.scan && status.scan.status === "failed") {
            toast("Analyse en échec : " + (status.scan.error || "voir les journaux"), "error");
          } else {
            toast("Analyse terminée : " + (status.scan ? status.scan.device_count : 0) + " appareils.", "success");
          }
          await Promise.all([loadScanDetail(status.scan_id), refreshDevices(), refreshScans()]);
          state.topology = null;
        } else if (status.scan_id && !state.scan) {
          if (status.scan && status.scan.status === "completed") {
            state.selectedScanId = status.scan_id;
          }
          $("#scan-panel-title").textContent = "Dernière analyse #" + status.scan_id;
          await loadScanDetail(status.scan_id);
        }
      }
    } catch (error) {
      $("#live-status").className = "live-status error";
      $("#live-status").innerHTML = "<span></span> Erreur";
      console.error(error);
    }
  }

  async function loadScanDetail(scanId) {
    const scan = await api("/api/scans/" + scanId);
    state.scan = scan;
    const connections = scan.connections_summary || {};
    $('[data-stat="devices"]', $("#dashboard-stats")).textContent = scan.device_count;
    $('[data-stat="new"]', $("#dashboard-stats")).textContent = scan.new_device_count;
    $('[data-stat="connections"]', $("#dashboard-stats")).textContent = connections.total || 0;
    $('[data-stat="duration"]', $("#dashboard-stats")).textContent = formatDuration(scan.duration_ms);
    $("#last-scan-badge").textContent = "#" + scan.id + " · " + formatDate(scan.started_at);
    $("#scan-panel-sub").textContent = "Statut : " + scan.status +
      " · passerelle " + (scan.gateway || "—") + " · " + (scan.error || "");
    $("#scan-target").textContent = scan.target;
    charts.donut($("#dashboard-protocols"), connections.by_service || [], "connexions");
    const preview = (scan.devices || []).slice(0, 8);
    $("#dashboard-devices tbody").innerHTML = preview.length
      ? preview.map((device) => deviceRow(device, false)).join("")
      : '<tr><td colspan="6" class="empty">Aucun appareil détecté.</td></tr>';
    if (scan.traffic) {
      const rates = scan.traffic.rates || {};
      state.seriesRx.push(rates.bytes_received_per_s || 0);
      state.seriesTx.push(rates.bytes_sent_per_s || 0);
      drawTrafficChart();
    }
  }

  // ------------------------------------------------------------------- devices
  async function refreshDevices() {
    try {
      const result = await api("/api/devices");
      state.devices = result.devices || [];
      renderDevices();
      const preview = state.devices.slice(0, 8);
      $("#dashboard-devices tbody").innerHTML = preview.length
        ? preview.map((device) => deviceRow(device, false)).join("")
        : '<tr><td colspan="6" class="empty">Aucun appareil détecté.</td></tr>';
    } catch (error) {
      toast("Inventaire : " + error.message, "error");
    }
  }

  function renderDevices() {
    const query = ($("#device-search").value || "").toLowerCase().trim();
    const filter = $("#device-filter").value;
    let devices = state.devices.filter((device) => {
      const haystack = [device.ip, device.mac, device.hostname, device.vendor]
        .map((v) => (v || "").toLowerCase()).join(" ");
      if (query && haystack.indexOf(query) === -1) return false;
      if (filter === "new") return !!device.is_new;
      if (filter === "local") return !!device.is_local;
      if (filter === "icmp" || filter === "arp") return device.discovery_method === filter;
      return true;
    });

    const key = state.sort.key;
    devices.sort((a, b) => {
      let av = a[key], bv = b[key];
      if (key === "ip") {
        av = Number(a.ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0));
        bv = Number(b.ip.split(".").reduce((acc, part) => acc * 256 + Number(part), 0));
      } else if (key === "rtt") {
        av = av === null || av === undefined ? -1 : Number(av);
        bv = bv === null || bv === undefined ? -1 : Number(bv);
      } else {
        av = String(av || "").toLowerCase();
        bv = String(bv || "").toLowerCase();
      }
      return av < bv ? -state.sort.dir : av > bv ? state.sort.dir : 0;
    });

    $("#devices-count").textContent = devices.length + " appareil" + (devices.length > 1 ? "s" : "");
    $("#device-filter-info").textContent = state.devices.length + " au total";
    $("#devices-table tbody").innerHTML = devices.length
      ? devices.map((device) => deviceRow(device, true)).join("")
      : '<tr><td colspan="8" class="empty">Aucun appareil ne correspond au filtre.</td></tr>';
  }

  async function showDeviceDetails(deviceKey) {
    const device = state.devices.find((item) => (item.device_key || item.ip) === deviceKey);
    if (!device) return;
    const kv = [
      ["Adresse IP", device.ip], ["Adresse MAC", device.mac || "—"],
      ["Nom d'hôte", device.hostname || "—"], ["Fabricant", device.vendor || "—"],
      ["Source OUI", device.vendor_source || "—"],
      ["Détection", methodLabel(device.discovery_method)],
      ["RTT ICMP", device.response_ms === null || device.response_ms === undefined ? "—" : Number(device.response_ms).toFixed(1) + " ms"],
      ["Première détection", formatDate(device.device_first_seen || device.first_seen)],
      ["Dernière détection", formatDate(device.device_last_seen || device.last_seen)],
      ["Nombre d'observations", device.sightings || 1],
    ].map(([label, value]) => "<dt>" + escapeHtml(label) + "</dt><dd>" + escapeHtml(value) + "</dd>").join("");
    openModal(device.hostname || device.ip, '<dl class="kv">' + kv + '</dl><h2 style="margin:22px 0 10px">Historique</h2><p class="hint">Chargement…</p>');
    try {
      const result = await api("/api/devices/" + encodeURIComponent(deviceKey) + "/history");
      const rows = result.observations.map((obs) => "<tr><td>#" + obs.scan_id + "</td><td>" +
        escapeHtml(formatDate(obs.started_at)) + "</td><td>" + escapeHtml(obs.ip) + "</td><td>" +
        escapeHtml(obs.hostname || "—") + "</td><td>" + escapeHtml(obs.vendor || "—") +
        "</td><td>" + (obs.is_new ? "Nouveau" : "Connu") + "</td></tr>").join("");
      $("#modal-body").innerHTML = '<dl class="kv">' + kv + '</dl>' +
        '<h2 style="margin:22px 0 10px">Historique des observations</h2>' +
        '<div class="table-scroll"><table class="data-table compact"><thead><tr><th>Analyse</th><th>Date</th><th>IP</th><th>Hôte</th><th>Fabricant</th><th>Statut</th></tr></thead><tbody>' +
        rows + "</tbody></table></div>";
    } catch (error) {
      toast("Historique : " + error.message, "error");
    }
  }

  // -------------------------------------------------------------------- scans
  async function refreshScans() {
    try {
      const result = await api("/api/scans");
      state.scans = result.scans || [];
      const rows = state.scans.map((scan) => {
        const actions = '<div class="row-actions">' +
          '<button class="btn btn-ghost btn-sm" data-action="detail" data-id="' + scan.id + '">Détails</button>' +
          '<button class="btn btn-ghost btn-sm" data-action="json" data-id="' + scan.id + '">JSON</button>' +
          '<button class="btn btn-ghost btn-sm" data-action="html" data-id="' + scan.id + '">HTML</button>' +
          '<button class="icon-btn" data-action="delete" data-id="' + scan.id + '" title="Supprimer">✕</button></div>';
        return "<tr><td class=\"mono\">#" + scan.id + "</td><td class=\"mono\">" +
          escapeHtml(formatDate(scan.started_at)) + "</td><td class=\"mono\">" +
          escapeHtml(scan.target) + "</td><td>" + scan.device_count + "</td><td>" +
          scan.new_device_count + "</td><td class=\"mono\">" + formatDuration(scan.duration_ms) +
          "</td><td>" + runStateBadge(scan.status) + "</td><td>" + actions + "</td></tr>";
      }).join("");
      $("#history-table tbody").innerHTML = rows ||
        '<tr><td colspan="8" class="empty">Aucune analyse enregistrée.</td></tr>';

      const options = state.scans.map((scan) =>
        '<option value="' + scan.id + '">#' + scan.id + " — " + escapeHtml(scan.target) +
        " — " + escapeHtml(formatDate(scan.started_at)) + "</option>").join("");
      const preferred = state.scans.find((scan) => scan.status === "completed") || state.scans[0];
      const stillValid = state.scans.some((scan) => String(scan.id) === String(state.selectedScanId));
      const selected = stillValid ? state.selectedScanId : (preferred && preferred.id) || "";
      $("#topology-scan").innerHTML = options || '<option value="">Aucune analyse</option>';
      $("#report-scan").innerHTML = options || '<option value="">Aucune analyse</option>';
      state.selectedScanId = selected ? Number(selected) : null;
      if (selected) {
        $("#topology-scan").value = String(selected);
        $("#report-scan").value = String(selected);
      } else {
        state.topology = null;
        $("#topology-svg").innerHTML = "";
      }
    } catch (error) {
      toast("Historique : " + error.message, "error");
    }
  }

  async function showScanDetails(scanId) {
    try {
      const scan = await api("/api/scans/" + scanId);
      const c = scan.connections_summary || {};
      const kv = [
        ["Identifiant", "#" + scan.id], ["Réseau", scan.target],
        ["Passerelle", scan.gateway || "—"], ["Début", formatDate(scan.started_at)],
        ["Fin", formatDate(scan.finished_at)], ["Statut", scan.status],
        ["Appareils", scan.device_count], ["Nouveaux appareils", scan.new_device_count],
        ["Connexions observées", c.total || 0], ["Durée", formatDuration(scan.duration_ms)],
        ["Erreur", scan.error || "—"],
      ].map(([label, value]) => "<dt>" + escapeHtml(label) + "</dt><dd>" + escapeHtml(value) + "</dd>").join("");
      const devices = (scan.devices || []).map((device) =>
        "<tr><td>" + escapeHtml(device.ip) + "</td><td>" + escapeHtml(device.mac || "—") +
        "</td><td>" + escapeHtml(device.hostname || "—") + "</td><td>" +
        escapeHtml(device.vendor || "—") + "</td><td>" + statusBadge(device) + "</td></tr>").join("");
      openModal("Analyse #" + scan.id, '<dl class="kv">' + kv + '</dl>' +
        '<h2 style="margin:22px 0 10px">Appareils</h2><div class="table-scroll"><table class="data-table compact">' +
        "<thead><tr><th>IP</th><th>MAC</th><th>Hôte</th><th>Fabricant</th><th>État</th></tr></thead><tbody>" +
        (devices || '<tr><td colspan="5" class="empty">Aucun appareil</td></tr>') + "</tbody></table></div>");
    } catch (error) {
      toast("Détails : " + error.message, "error");
    }
  }

  async function deleteScan(scanId) {
    if (!window.confirm("Supprimer définitivement l'analyse #" + scanId + " ?")) return;
    try {
      await api("/api/scans/" + scanId, { method: "DELETE" });
      toast("Analyse #" + scanId + " supprimée.", "success");
      if (state.selectedScanId === Number(scanId)) state.selectedScanId = null;
      state.topology = null;
      await refreshScans();
    } catch (error) {
      toast("Suppression : " + error.message, "error");
    }
  }

  // ------------------------------------------------------------------ topology
  const topo = new window.NetScopeTopology($("#topology-svg"), $("#topology-canvas"), function (node) {
    const inspector = $("#node-inspector");
    if (!node) {
      inspector.innerHTML = '<p class="empty">Sélectionnez un nœud pour afficher ses détails.</p>';
      return;
    }
    const entries = [
      ["Adresse IP", node.ip], ["Type", node.type], ["MAC", node.mac || "—"],
      ["Fabricant", node.vendor || "—"], ["Nom", node.label],
      ["Méthode", methodLabel(node.discovery_method)],
      ["RTT", node.response_ms === null ? "—" : Number(node.response_ms).toFixed(1) + " ms"],
      ["État", node.is_new ? "Nouvel appareil" : "Connu"],
    ].map(([label, value]) => "<dt>" + escapeHtml(label) + "</dt><dd>" + escapeHtml(value) + "</dd>").join("");
    inspector.innerHTML = '<h2 style="margin-bottom:14px">Nœud sélectionné</h2><dl class="kv">' + entries + "</dl>";
  });

  async function loadTopology(scanId) {
    if (!scanId) return;
    try {
      const data = await api("/api/scans/" + scanId + "/topology");
      state.topology = data;
      topo.setData(data);
      toast("Carte chargée : " + data.stats.nodes + " nœuds, " + data.edges.length + " liaisons.", "success");
    } catch (error) {
      toast("Topologie : " + error.message, "error");
    }
  }

  // ------------------------------------------------------------------- traffic
  function drawTrafficChart() {
    charts.line($("#traffic-chart"), [
      { label: "Réception", color: "#38bdf8", values: state.seriesRx },
      { label: "Envoi", color: "#34d399", values: state.seriesTx, fill: false },
    ], { label: "Débits en octets par seconde" });
  }

  async function refreshLiveTraffic(quiet) {
    try {
      const snapshot = await api("/api/traffic?sample_ms=600&max_records=150");
      state.traffic = snapshot;
      const rates = snapshot.rates || {};
      const totals = snapshot.totals || {};
      const connections = snapshot.connections || {};
      $('[data-stat="rx"]', $("#traffic-stats")).textContent = charts.formatBytes(totals.bytes_recv || 0);
      $('[data-stat="tx"]', $("#traffic-stats")).textContent = charts.formatBytes(totals.bytes_sent || 0);
      $('[data-stat="rx-rate"]', $("#traffic-stats")).textContent =
        charts.formatBytes(rates.bytes_received_per_s || 0) + "/s · " +
        (rates.packets_received_per_s || 0).toFixed(0) + " pkts/s";
      $('[data-stat="tx-rate"]', $("#traffic-stats")).textContent =
        charts.formatBytes(rates.bytes_sent_per_s || 0) + "/s · " +
        (rates.packets_sent_per_s || 0).toFixed(0) + " pkts/s";
      $('[data-stat="connections"]', $("#traffic-stats")).textContent = connections.total || 0;
      $('[data-stat="errors"]', $("#traffic-stats")).textContent =
        (snapshot.errors || 0) + " / " + (snapshot.discards || 0);
      $("#traffic-source").textContent = snapshot.source || "compteurs indisponibles";

      charts.donut($("#traffic-services"), connections.by_service || [], "connexions");
      charts.donut($("#traffic-transport"), connections.by_transport || [], "sockets");
      charts.bars($("#traffic-states"), connections.by_state || []);
      $("#remote-table tbody").innerHTML = (connections.top_remote_hosts || []).length
        ? connections.top_remote_hosts.map((host) => "<tr><td class=\"mono\">" +
          escapeHtml(host.address) + "</td><td>" + host.connections + "</td></tr>").join("")
        : '<tr><td colspan="2" class="empty">—</td></tr>';
      $("#connections-table tbody").innerHTML = (connections.records || []).length
        ? connections.records.map((record) => "<tr><td>" + escapeHtml(record.transport) +
          "</td><td class=\"mono\">" + escapeHtml(record.local_address + ":" + (record.local_port || "")) +
          "</td><td class=\"mono\">" + escapeHtml(record.remote_address + ":" + (record.remote_port || "")) +
          "</td><td>" + escapeHtml(record.state || "—") + "</td><td>" + escapeHtml(record.service) +
          "</td><td class=\"mono\">" + escapeHtml(record.pid || "—") + "</td></tr>").join("")
        : '<tr><td colspan="6" class="empty">Aucune connexion observée.</td></tr>';
      $("#connections-truncated").textContent = connections.truncated ? "affichage tronqué" : "";

      state.seriesRx.push(rates.bytes_received_per_s || 0);
      state.seriesTx.push(rates.bytes_sent_per_s || 0);
      if (state.seriesRx.length > 40) { state.seriesRx.shift(); state.seriesTx.shift(); }
      drawTrafficChart();
      if (!quiet) toast("Compteurs réseau actualisés.", "success");
    } catch (error) {
      toast("Trafic : " + error.message, "error");
    }
  }

  // ------------------------------------------------------------------- reports
  function downloadReport(kind) {
    const scanId = $("#report-scan").value;
    if (!scanId) { toast("Aucune analyse à exporter.", "error"); return; }
    const anchor = document.createElement("a");
    anchor.href = "/api/scans/" + scanId + "/report/" + kind + "?download=1";
    anchor.download = "netscope-scan-" + scanId + "." + kind;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  }

  async function previewReport() {
    const scanId = $("#report-scan").value;
    if (!scanId) { toast("Aucune analyse à prévisualiser.", "error"); return; }
    try {
      const html = await api("/api/scans/" + scanId + "/report/html");
      openModal("Aperçu du rapport #" + scanId,
        '<iframe title="Rapport NetScope" sandbox="allow-same-origin" srcdoc="' +
        html.replace(/"/g, "&quot;") + '"></iframe>');
    } catch (error) {
      toast("Rapport : " + error.message, "error");
    }
  }

  // -------------------------------------------------------------------- modal
  function openModal(title, html) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = html;
    $("#modal").hidden = false;
  }
  function closeModal() { $("#modal").hidden = true; }

  // ------------------------------------------------------------------- binding
  function bindEvents() {
    $$("[data-view]").forEach((element) => {
      element.addEventListener("click", (event) => {
        event.preventDefault();
        setView(element.dataset.view);
      });
    });
    $("#menu-toggle").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
    $("#scan-btn").addEventListener("click", startScan);
    $("#cancel-scan-btn").addEventListener("click", cancelScan);
    $("#device-search").addEventListener("input", renderDevices);
    $("#device-filter").addEventListener("change", renderDevices);
    $$("#devices-table th[data-sort]").forEach((header) => {
      header.addEventListener("click", () => {
        const key = header.dataset.sort;
        state.sort.dir = state.sort.key === key ? -state.sort.dir : 1;
        state.sort.key = key;
        renderDevices();
      });
    });
    $("#devices-table").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-device]");
      if (row) showDeviceDetails(row.dataset.device);
    });
    $("#dashboard-devices").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-device]");
      if (row) showDeviceDetails(row.dataset.device);
    });
    $("#refresh-traffic").addEventListener("click", () => refreshLiveTraffic());
    $("#traffic-refresh").addEventListener("click", () => refreshLiveTraffic());
    $("#topology-scan").addEventListener("change", (event) => {
      state.selectedScanId = Number(event.target.value);
      state.topology = null;
      loadTopology(state.selectedScanId);
    });
    $("#zoom-in").addEventListener("click", () => topo.zoom(1.18));
    $("#zoom-out").addEventListener("click", () => topo.zoom(1 / 1.18));
    $("#zoom-reset").addEventListener("click", () => topo.reset());
    $("#history-table").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-action]");
      if (!button) return;
      const id = button.dataset.id;
      if (button.dataset.action === "detail") showScanDetails(id);
      if (button.dataset.action === "json") window.location.href = "/api/scans/" + id + "/report/json";
      if (button.dataset.action === "html") window.location.href = "/api/scans/" + id + "/report/html?download=1";
      if (button.dataset.action === "delete") deleteScan(id);
    });
    $("#report-html-download").addEventListener("click", () => downloadReport("html"));
    $("#report-json-download").addEventListener("click", () => downloadReport("json"));
    $("#report-html-preview").addEventListener("click", previewReport);
    $("#cfg-save").addEventListener("click", saveConfig);
    $("#oui-update").addEventListener("click", updateOui);
    $("#modal-close").addEventListener("click", closeModal);
    $("#modal").addEventListener("click", (event) => {
      if (event.target === $("#modal")) closeModal();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeModal();
    });
  }

  // --------------------------------------------------------------------- start
  async function init() {
    bindEvents();
    await Promise.allSettled([
      loadHealth(), loadNetwork(), loadConfig(), loadOuiStatus(),
      refreshDevices(), refreshScans(), refreshScanStatus(), refreshLiveTraffic(true),
    ]);
    setInterval(refreshScanStatus, 2500);
    setInterval(() => { if (document.visibilityState === "visible") refreshDevices(); }, 15000);
    setInterval(() => {
      if (document.visibilityState === "visible" &&
          (state.view === "dashboard" || state.view === "traffic")) {
        refreshLiveTraffic(true);
      }
    }, 9000);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
