/* ==========================================================================
   NetScan – Network Port Scanner Frontend Script
   Clean, modular Vanilla JavaScript with XSS-safe DOM rendering.
   ========================================================================== */

(function () {
  "use strict";

  // ------------------------------------------------------------------------
  // Shared Utilities
  // ------------------------------------------------------------------------

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function statusBadgeHtml(status) {
    const normalized = String(status || "").toLowerCase();
    if (normalized === "open") {
      return '<span class="badge badge-open">Open</span>';
    }
    if (normalized === "closed") {
      return '<span class="badge badge-closed">Closed</span>';
    }
    return '<span class="badge badge-inconclusive">Inconclusive</span>';
  }

  function showAlert(element, message, type) {
    if (!element) return;
    element.textContent = message;
    element.className = "inline-alert alert-" + (type || "info");
  }

  function hideAlert(element) {
    if (!element) return;
    element.textContent = "";
    element.className = "inline-alert hidden";
  }

  function csvCell(value) {
    const str = String(value === null || value === undefined ? "" : value);
    // Neutralize potential spreadsheet formula injection and escape quotes
    const safe = /^[=+\-@]/.test(str) ? "'" + str : str;
    return '"' + safe.replace(/"/g, '""') + '"';
  }

  function exportResultsToCsv(filename, results) {
    const headers = [
      "Serial Number",
      "Port Number",
      "Protocol",
      "Common Service",
      "Port Status",
      "Detail",
      "Risk Information",
    ];
    const lines = [headers.map(csvCell).join(",")];

    results.forEach(function (row, index) {
      lines.push(
        [
          row.serial_number || index + 1,
          row.port,
          row.protocol || "TCP",
          row.service,
          row.status,
          row.detail || "",
          row.risk_info || "",
        ]
          .map(csvCell)
          .join(",")
      );
    });

    const blob = new Blob([lines.join("\r\n")], {
      type: "text/csv;charset=utf-8;",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  }

  // ------------------------------------------------------------------------
  // Responsive Sidebar Navigation
  // ------------------------------------------------------------------------

  function initSidebar() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    const toggleBtn = document.getElementById("menuToggleBtn");

    if (!sidebar || !toggleBtn) return;

    function closeMenu() {
      sidebar.classList.remove("open");
      if (backdrop) backdrop.classList.remove("visible");
    }

    toggleBtn.addEventListener("click", function () {
      const isOpen = sidebar.classList.toggle("open");
      if (backdrop) {
        backdrop.classList.toggle("visible", isOpen);
      }
    });

    if (backdrop) {
      backdrop.addEventListener("click", closeMenu);
    }
  }

  // ------------------------------------------------------------------------
  // Dashboard Page
  // ------------------------------------------------------------------------

  function renderPortDistributionChart(openCount, closedCount, inconclusiveCount) {
    const container = document.getElementById("portDistributionChart");
    if (!container) return;

    const total = openCount + closedCount + inconclusiveCount;
    if (total === 0) {
      container.innerHTML =
        '<p class="empty-state">No scan data available yet. Run a scan to view open vs closed port distribution.</p>';
      return;
    }

    const radius = 70;
    const circumference = 2 * Math.PI * radius;
    const openFraction = openCount / total;
    const closedFraction = closedCount / total;
    const inconcFraction = inconclusiveCount / total;

    const openDash = openFraction * circumference;
    const closedDash = closedFraction * circumference;
    const inconcDash = inconcFraction * circumference;

    const openPct = ((openCount / total) * 100).toFixed(1);
    const closedPct = ((closedCount / total) * 100).toFixed(1);
    const inconcPct = ((inconclusiveCount / total) * 100).toFixed(1);

    container.innerHTML = `
      <svg width="190" height="190" viewBox="0 0 190 190" aria-label="Open vs Closed Port Chart">
        <circle cx="95" cy="95" r="${radius}" fill="none" stroke="#F3F4F6" stroke-width="24"></circle>
        <circle cx="95" cy="95" r="${radius}" fill="none" stroke="#22C55E" stroke-width="24"
          stroke-dasharray="${openDash} ${circumference}"
          transform="rotate(-90 95 95)"></circle>
        <circle cx="95" cy="95" r="${radius}" fill="none" stroke="#EF4444" stroke-width="24"
          stroke-dasharray="${closedDash} ${circumference}"
          stroke-dashoffset="${-openDash}"
          transform="rotate(-90 95 95)"></circle>
        ${
          inconclusiveCount > 0
            ? `<circle cx="95" cy="95" r="${radius}" fill="none" stroke="#6B7280" stroke-width="24"
                stroke-dasharray="${inconcDash} ${circumference}"
                stroke-dashoffset="${-(openDash + closedDash)}"
                transform="rotate(-90 95 95)"></circle>`
            : ""
        }
        <text x="95" y="90" text-anchor="middle" font-size="22" font-weight="800" fill="#1A1A1A">${total}</text>
        <text x="95" y="112" text-anchor="middle" font-size="12" font-weight="600" fill="#52525B">Ports Checked</text>
      </svg>
      <div class="chart-legend">
        <div class="legend-item">
          <span class="legend-label"><span class="legend-swatch" style="background:#22C55E;"></span>Open</span>
          <strong>${openCount} (${openPct}%)</strong>
        </div>
        <div class="legend-item">
          <span class="legend-label"><span class="legend-swatch" style="background:#EF4444;"></span>Closed</span>
          <strong>${closedCount} (${closedPct}%)</strong>
        </div>
        <div class="legend-item">
          <span class="legend-label"><span class="legend-swatch" style="background:#6B7280;"></span>Inconclusive</span>
          <strong>${inconclusiveCount} (${inconcPct}%)</strong>
        </div>
      </div>
    `;
  }

  async function initDashboardPage() {
    try {
      const response = await fetch("/api/dashboard");
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Failed to load dashboard.");

      document.getElementById("statTotalScans").textContent = data.total_scans;
      document.getElementById("statOpenPorts").textContent = data.total_open_ports;
      document.getElementById("statClosedPorts").textContent = data.total_closed_ports;
      document.getElementById("statLastTarget").textContent = data.last_scanned_target;
      document.getElementById("dashLastScanTime").textContent = data.last_scan_datetime;

      renderPortDistributionChart(
        data.total_open_ports || 0,
        data.total_closed_ports || 0,
        data.total_inconclusive_ports || 0
      );

      const tbody = document.getElementById("recentScansBody");
      if (!data.recent_scans || data.recent_scans.length === 0) {
        tbody.innerHTML =
          '<tr><td colspan="9" class="empty-cell">No scans recorded yet. Click <strong>Quick Start Scan</strong> to run your first authorized scan.</td></tr>';
        return;
      }

      tbody.innerHTML = data.recent_scans
        .map(function (scan) {
          return `
            <tr>
              <td>#${escapeHtml(scan.id)}</td>
              <td><strong>${escapeHtml(scan.target_input)}</strong> <span class="meta-text">(${escapeHtml(scan.target_ip)})</span></td>
              <td>${escapeHtml(scan.scan_type)}</td>
              <td>${escapeHtml(scan.total_ports)}</td>
              <td><span class="badge badge-open">${escapeHtml(scan.open_ports)}</span></td>
              <td><span class="badge badge-closed">${escapeHtml(scan.closed_ports)}</span></td>
              <td>${escapeHtml(scan.duration_seconds)}s</td>
              <td>${escapeHtml(scan.created_at)}</td>
              <td><a href="/history?scan_id=${encodeURIComponent(scan.id)}" class="btn btn-secondary btn-sm">Details</a></td>
            </tr>
          `;
        })
        .join("");
    } catch (err) {
      const tbody = document.getElementById("recentScansBody");
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
      }
    }
  }

  // ------------------------------------------------------------------------
  // Port Scanner Page
  // ------------------------------------------------------------------------

  function initScannerPage() {
    const scanForm = document.getElementById("scanForm");
    const scanModeSelect = document.getElementById("scanMode");
    const startPortInput = document.getElementById("startPort");
    const endPortInput = document.getElementById("endPort");
    const targetInput = document.getElementById("targetInput");
    const timeoutInput = document.getElementById("timeoutInput");

    const startBtn = document.getElementById("startScanBtn");
    const cancelBtn = document.getElementById("cancelScanBtn");
    const clearBtn = document.getElementById("clearResultsBtn");
    const exportCsvBtn = document.getElementById("exportCurrentCsvBtn");
    const alertBox = document.getElementById("scannerAlert");

    const progressSection = document.getElementById("progressSection");
    const progressTitle = document.getElementById("progressTitle");
    const progressMeta = document.getElementById("progressMeta");
    const scanStatusBadge = document.getElementById("scanStatusBadge");
    const progressBarFill = document.getElementById("progressBarFill");
    const progressCountText = document.getElementById("progressCountText");
    const progressPercentText = document.getElementById("progressPercentText");

    const metaResolvedIp = document.getElementById("metaResolvedIp");
    const metaOpenCount = document.getElementById("metaOpenCount");
    const metaClosedCount = document.getElementById("metaClosedCount");
    const metaInconclusiveCount = document.getElementById("metaInconclusiveCount");
    const metaDuration = document.getElementById("metaDuration");

    const resultSearchInput = document.getElementById("resultSearchInput");
    const statusFilterSelect = document.getElementById("statusFilterSelect");
    const serviceFilterSelect = document.getElementById("serviceFilterSelect");
    const resultsBody = document.getElementById("scanResultsBody");

    let activeScanId = null;
    let pollTimerId = null;
    let latestResults = [];
    let lastTargetLabel = "localhost";

    function updatePortInputsForMode() {
      const mode = scanModeSelect.value;
      if (mode === "quick") {
        startPortInput.disabled = true;
        endPortInput.disabled = true;
        startPortInput.value = "";
        endPortInput.value = "";
      } else if (mode === "standard") {
        startPortInput.disabled = true;
        endPortInput.disabled = true;
        startPortInput.value = "1";
        endPortInput.value = "1024";
      } else {
        startPortInput.disabled = false;
        endPortInput.disabled = false;
        if (!startPortInput.value) startPortInput.value = "1";
        if (!endPortInput.value) endPortInput.value = "100";
      }
    }

    function populateServiceFilter(results) {
      const currentVal = serviceFilterSelect.value;
      const services = Array.from(
        new Set(
          results.map(function (r) {
            return r.service;
          })
        )
      ).sort();

      serviceFilterSelect.innerHTML =
        '<option value="all">All Services</option>' +
        services
          .map(function (svc) {
            return `<option value="${escapeHtml(svc)}">${escapeHtml(svc)}</option>`;
          })
          .join("");

      if (services.includes(currentVal)) {
        serviceFilterSelect.value = currentVal;
      }
    }

    function renderFilteredResults() {
      const query = resultSearchInput.value.trim().toLowerCase();
      const statusFilter = statusFilterSelect.value;
      const serviceFilter = serviceFilterSelect.value;

      if (latestResults.length === 0) {
        resultsBody.innerHTML =
          '<tr><td colspan="6" class="empty-cell">No scan results yet. Configure a target above and click <strong>Start Scan</strong>.</td></tr>';
        return;
      }

      const filtered = latestResults.filter(function (row) {
        const matchesStatus =
          statusFilter === "all" || row.status === statusFilter;
        const matchesService =
          serviceFilter === "all" || row.service === serviceFilter;
        const matchesQuery =
          !query ||
          String(row.port).includes(query) ||
          row.service.toLowerCase().includes(query) ||
          row.detail.toLowerCase().includes(query) ||
          row.risk_info.toLowerCase().includes(query);
        return matchesStatus && matchesService && matchesQuery;
      });

      if (filtered.length === 0) {
        resultsBody.innerHTML =
          '<tr><td colspan="6" class="empty-cell">No ports match your current search or filter criteria.</td></tr>';
        return;
      }

      resultsBody.innerHTML = filtered
        .map(function (row) {
          return `
            <tr>
              <td>${escapeHtml(row.serial_number)}</td>
              <td><strong>${escapeHtml(row.port)}</strong></td>
              <td>${escapeHtml(row.protocol)}</td>
              <td>${escapeHtml(row.service)}</td>
              <td>
                ${statusBadgeHtml(row.status)}
                <div class="field-hint">${escapeHtml(row.detail)}</div>
              </td>
              <td>${escapeHtml(row.risk_info)}</td>
            </tr>
          `;
        })
        .join("");
    }

    function setScanningUiState(isRunning) {
      startBtn.disabled = isRunning;
      cancelBtn.disabled = !isRunning;
      scanModeSelect.disabled = isRunning;
      targetInput.disabled = isRunning;
      timeoutInput.disabled = isRunning;
      if (isRunning) {
        startPortInput.disabled = true;
        endPortInput.disabled = true;
      } else {
        updatePortInputsForMode();
      }
    }

    function updateProgressUi(snapshot) {
      progressSection.classList.remove("hidden");
      progressTitle.textContent =
        "Target: " + snapshot.target_input + " (" + snapshot.scan_type + ")";
      progressMeta.textContent =
        "Range: " + snapshot.port_range + " | Started: " + snapshot.created_at;

      const pct = snapshot.progress_percent || 0;
      progressBarFill.style.width = pct + "%";
      progressCountText.textContent =
        snapshot.ports_scanned + " / " + snapshot.total_ports + " ports checked";
      progressPercentText.textContent = pct + "%";

      metaResolvedIp.textContent = snapshot.target_ip || "—";
      metaOpenCount.textContent = snapshot.open_ports;
      metaClosedCount.textContent = snapshot.closed_ports;
      metaInconclusiveCount.textContent = snapshot.inconclusive_ports;
      metaDuration.textContent = snapshot.duration_seconds + "s";

      if (snapshot.status === "completed") {
        scanStatusBadge.textContent = "Completed";
        scanStatusBadge.className = "badge badge-green";
      } else if (snapshot.status === "cancelled") {
        scanStatusBadge.textContent = "Cancelled";
        scanStatusBadge.className = "badge badge-red";
      } else if (snapshot.status === "failed") {
        scanStatusBadge.textContent = "Failed";
        scanStatusBadge.className = "badge badge-red";
      } else {
        scanStatusBadge.textContent = "Running";
        scanStatusBadge.className = "badge badge-yellow";
      }

      latestResults = snapshot.results || [];
      exportCsvBtn.disabled = latestResults.length === 0;
      populateServiceFilter(latestResults);
      renderFilteredResults();
    }

    async function pollScanStatus() {
      if (!activeScanId) return;
      try {
        const res = await fetch("/api/scan/status/" + encodeURIComponent(activeScanId));
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || "Unable to fetch scan status.");
        }

        updateProgressUi(data);

        if (data.status === "running") {
          pollTimerId = setTimeout(pollScanStatus, 350);
        } else {
          setScanningUiState(false);
          activeScanId = null;
          if (data.status === "completed") {
            showAlert(
              alertBox,
              `Scan completed in ${data.duration_seconds}s and saved to Scan History (Scan #${data.history_id}).`,
              "success"
            );
          } else if (data.status === "cancelled") {
            showAlert(alertBox, "Scan was cancelled by user.", "info");
          } else if (data.status === "failed") {
            showAlert(alertBox, data.error || "Scan failed.", "error");
          }
        }
      } catch (err) {
        setScanningUiState(false);
        activeScanId = null;
        showAlert(alertBox, err.message, "error");
      }
    }

    scanModeSelect.addEventListener("change", updatePortInputsForMode);
    resultSearchInput.addEventListener("input", renderFilteredResults);
    statusFilterSelect.addEventListener("change", renderFilteredResults);
    serviceFilterSelect.addEventListener("change", renderFilteredResults);

    scanForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      hideAlert(alertBox);

      if (pollTimerId) {
        clearTimeout(pollTimerId);
        pollTimerId = null;
      }

      const payload = {
        target: targetInput.value.trim(),
        scan_mode: scanModeSelect.value,
        start_port: startPortInput.value ? Number(startPortInput.value) : null,
        end_port: endPortInput.value ? Number(endPortInput.value) : null,
        timeout: Number(timeoutInput.value),
      };

      lastTargetLabel = payload.target || "localhost";
      setScanningUiState(true);

      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();

        if (!res.ok) {
          throw new Error(data.error || "Failed to start scan.");
        }

        activeScanId = data.scan_id;
        latestResults = [];
        exportCsvBtn.disabled = true;
        pollScanStatus();
      } catch (err) {
        setScanningUiState(false);
        showAlert(alertBox, err.message, "error");
      }
    });

    cancelBtn.addEventListener("click", async function () {
      if (!activeScanId) return;
      cancelBtn.disabled = true;
      try {
        await fetch("/api/scan/cancel/" + encodeURIComponent(activeScanId), {
          method: "POST",
        });
      } catch (_err) {
        // Status poller handles UI cleanup
      }
    });

    clearBtn.addEventListener("click", function () {
      if (pollTimerId) {
        clearTimeout(pollTimerId);
        pollTimerId = null;
      }
      activeScanId = null;
      latestResults = [];
      exportCsvBtn.disabled = true;
      progressSection.classList.add("hidden");
      hideAlert(alertBox);
      resultSearchInput.value = "";
      statusFilterSelect.value = "all";
      serviceFilterSelect.innerHTML = '<option value="all">All Services</option>';
      renderFilteredResults();
    });

    exportCsvBtn.addEventListener("click", function () {
      if (latestResults.length === 0) return;
      const safeName = lastTargetLabel.replace(/[^a-zA-Z0-9._-]/g, "_");
      exportResultsToCsv(`netscan_${safeName}.csv`, latestResults);
    });

    updatePortInputsForMode();
  }

  // ------------------------------------------------------------------------
  // Scan History Page
  // ------------------------------------------------------------------------

  function initHistoryPage() {
    const searchInput = document.getElementById("historySearchInput");
    const historyBody = document.getElementById("historyTableBody");
    const historyAlert = document.getElementById("historyAlert");

    const modal = document.getElementById("historyModal");
    const modalTitle = document.getElementById("modalTitle");
    const modalSubtitle = document.getElementById("modalSubtitle");
    const modalSummaryRow = document.getElementById("modalSummaryRow");
    const modalResultsBody = document.getElementById("modalResultsBody");
    const modalSearchInput = document.getElementById("modalSearchInput");
    const modalStatusFilter = document.getElementById("modalStatusFilter");
    const modalExportBtn = document.getElementById("modalExportCsvBtn");
    const closeModalBtn = document.getElementById("closeModalBtn");

    let currentModalRecord = null;
    let searchDebounce = null;

    function renderModalResults() {
      if (!currentModalRecord) return;
      const q = modalSearchInput.value.trim().toLowerCase();
      const status = modalStatusFilter.value;

      const rows = (currentModalRecord.results || []).filter(function (row) {
        const matchStatus = status === "all" || row.status === status;
        const matchQuery =
          !q ||
          String(row.port).includes(q) ||
          row.service.toLowerCase().includes(q) ||
          row.risk_info.toLowerCase().includes(q);
        return matchStatus && matchQuery;
      });

      if (rows.length === 0) {
        modalResultsBody.innerHTML =
          '<tr><td colspan="6" class="empty-cell">No matching port records found.</td></tr>';
        return;
      }

      modalResultsBody.innerHTML = rows
        .map(function (row) {
          return `
            <tr>
              <td>${escapeHtml(row.serial_number)}</td>
              <td><strong>${escapeHtml(row.port)}</strong></td>
              <td>${escapeHtml(row.protocol)}</td>
              <td>${escapeHtml(row.service)}</td>
              <td>${statusBadgeHtml(row.status)}</td>
              <td>${escapeHtml(row.risk_info)}</td>
            </tr>
          `;
        })
        .join("");
    }

    async function openScanModal(scanId) {
      try {
        const res = await fetch("/api/history/" + encodeURIComponent(scanId));
        const record = await res.json();
        if (!res.ok) throw new Error(record.error || "Failed to load scan details.");

        currentModalRecord = record;
        modalTitle.textContent = `Scan #${record.id} — ${record.target_input}`;
        modalSubtitle.textContent = `Target IP: ${record.target_ip} | ${record.scan_type} (${record.port_range}) | ${record.created_at}`;

        modalSummaryRow.innerHTML = `
          <div class="mini-chip">Total Ports: <strong>${escapeHtml(record.total_ports)}</strong></div>
          <div class="mini-chip">Open: <strong class="text-green">${escapeHtml(record.open_ports)}</strong></div>
          <div class="mini-chip">Closed: <strong class="text-red">${escapeHtml(record.closed_ports)}</strong></div>
          <div class="mini-chip">Inconclusive: <strong>${escapeHtml(record.inconclusive_ports)}</strong></div>
          <div class="mini-chip">Duration: <strong>${escapeHtml(record.duration_seconds)}s</strong></div>
        `;

        modalSearchInput.value = "";
        modalStatusFilter.value = "all";
        renderModalResults();
        modal.classList.remove("hidden");
      } catch (err) {
        showAlert(historyAlert, err.message, "error");
      }
    }

    async function exportScanCsvById(scanId) {
      try {
        const res = await fetch("/api/history/" + encodeURIComponent(scanId));
        const record = await res.json();
        if (!res.ok) throw new Error(record.error || "Failed to export scan.");
        const safeTarget = String(record.target_input).replace(/[^a-zA-Z0-9._-]/g, "_");
        exportResultsToCsv(`netscan_scan_${record.id}_${safeTarget}.csv`, record.results || []);
      } catch (err) {
        showAlert(historyAlert, err.message, "error");
      }
    }

    async function deleteScanRecord(scanId) {
      if (!window.confirm(`Delete Scan #${scanId} permanently?`)) return;
      try {
        const res = await fetch("/api/history/" + encodeURIComponent(scanId), {
          method: "DELETE",
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to delete scan record.");
        showAlert(historyAlert, data.message, "success");
        loadHistory(searchInput.value.trim());
      } catch (err) {
        showAlert(historyAlert, err.message, "error");
      }
    }

    async function loadHistory(query) {
      try {
        const url = query
          ? "/api/history?q=" + encodeURIComponent(query)
          : "/api/history";
        const res = await fetch(url);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to fetch scan history.");

        if (!data.scans || data.scans.length === 0) {
          historyBody.innerHTML =
            '<tr><td colspan="10" class="empty-cell">No scan records found.</td></tr>';
          return;
        }

        historyBody.innerHTML = data.scans
          .map(function (scan) {
            return `
              <tr>
                <td>#${escapeHtml(scan.id)}</td>
                <td><strong>${escapeHtml(scan.target_input)}</strong><div class="field-hint">${escapeHtml(scan.target_ip)}</div></td>
                <td>${escapeHtml(scan.created_at)}</td>
                <td>${escapeHtml(scan.scan_type)}<div class="field-hint">${escapeHtml(scan.port_range)}</div></td>
                <td>${escapeHtml(scan.total_ports)}</td>
                <td><span class="badge badge-open">${escapeHtml(scan.open_ports)}</span></td>
                <td><span class="badge badge-closed">${escapeHtml(scan.closed_ports)}</span></td>
                <td><span class="badge badge-inconclusive">${escapeHtml(scan.inconclusive_ports)}</span></td>
                <td>${escapeHtml(scan.duration_seconds)}s</td>
                <td>
                  <div class="table-actions">
                    <button type="button" class="btn btn-secondary btn-sm" data-action="view" data-id="${escapeHtml(scan.id)}">View</button>
                    <button type="button" class="btn btn-primary btn-sm" data-action="csv" data-id="${escapeHtml(scan.id)}">CSV</button>
                    <button type="button" class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(scan.id)}">Delete</button>
                  </div>
                </td>
              </tr>
            `;
          })
          .join("");
      } catch (err) {
        historyBody.innerHTML = `<tr><td colspan="10" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
      }
    }

    historyBody.addEventListener("click", function (event) {
      const btn = event.target.closest("button[data-action]");
      if (!btn) return;
      const action = btn.getAttribute("data-action");
      const scanId = btn.getAttribute("data-id");

      if (action === "view") {
        openScanModal(scanId);
      } else if (action === "csv") {
        exportScanCsvById(scanId);
      } else if (action === "delete") {
        deleteScanRecord(scanId);
      }
    });

    searchInput.addEventListener("input", function () {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(function () {
        loadHistory(searchInput.value.trim());
      }, 220);
    });

    modalSearchInput.addEventListener("input", renderModalResults);
    modalStatusFilter.addEventListener("change", renderModalResults);

    modalExportBtn.addEventListener("click", function () {
      if (!currentModalRecord) return;
      const safeTarget = String(currentModalRecord.target_input).replace(/[^a-zA-Z0-9._-]/g, "_");
      exportResultsToCsv(
        `netscan_scan_${currentModalRecord.id}_${safeTarget}.csv`,
        currentModalRecord.results || []
      );
    });

    closeModalBtn.addEventListener("click", function () {
      modal.classList.add("hidden");
      currentModalRecord = null;
    });

    modal.addEventListener("click", function (event) {
      if (event.target === modal) {
        modal.classList.add("hidden");
        currentModalRecord = null;
      }
    });

    loadHistory("");

    // Support direct ?scan_id=<id> deep linking from Dashboard
    const params = new URLSearchParams(window.location.search);
    const requestedId = params.get("scan_id");
    if (requestedId) {
      openScanModal(requestedId);
    }
  }

  // ------------------------------------------------------------------------
  // Port Reference Page
  // ------------------------------------------------------------------------

  function initPortsPage() {
    const searchInput = document.getElementById("portRefSearchInput");
    const tbody = document.getElementById("portReferenceBody");
    let debounceTimer = null;

    async function loadPorts(query) {
      try {
        const url = query
          ? "/api/ports?q=" + encodeURIComponent(query)
          : "/api/ports";
        const res = await fetch(url);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to load port reference.");

        if (!data.ports || data.ports.length === 0) {
          tbody.innerHTML =
            '<tr><td colspan="6" class="empty-cell">No matching ports found.</td></tr>';
          return;
        }

        tbody.innerHTML = data.ports
          .map(function (item) {
            return `
              <tr>
                <td><span class="code-tag">${escapeHtml(item.port)}</span></td>
                <td><strong>${escapeHtml(item.service)}</strong></td>
                <td>${escapeHtml(item.protocol)}</td>
                <td>${escapeHtml(item.purpose)}</td>
                <td>${escapeHtml(item.explanation)}</td>
                <td>${escapeHtml(item.security_considerations)}</td>
              </tr>
            `;
          })
          .join("");
      } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
      }
    }

    searchInput.addEventListener("input", function () {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(function () {
        loadPorts(searchInput.value.trim());
      }, 180);
    });

    loadPorts("");
  }

  // ------------------------------------------------------------------------
  // Bootstrap Active Page
  // ------------------------------------------------------------------------

  document.addEventListener("DOMContentLoaded", function () {
    initSidebar();

    const activePage = document.body.getAttribute("data-page");
    if (activePage === "dashboard") {
      initDashboardPage();
    } else if (activePage === "scanner") {
      initScannerPage();
    } else if (activePage === "history") {
      initHistoryPage();
    } else if (activePage === "ports") {
      initPortsPage();
    }
  });
})();
