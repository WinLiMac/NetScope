/* NetScope — small dependency-free SVG charts. */
(function (global) {
  "use strict";

  const NS = "http://www.w3.org/2000/svg";
  const COLORS = ["#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#f472b6",
    "#22d3ee", "#fb923c", "#818cf8", "#4ade80", "#e879f9"];
  let gradientId = 0;

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function empty(host, message) {
    host.innerHTML = '<p class="empty">' + esc(message || "Aucune donnée disponible.") + "</p>";
  }

  function donut(host, items, totalLabel) {
    if (!host) return;
    const data = (items || []).filter((item) => Number(item.count) > 0);
    if (!data.length) return empty(host, "Aucune donnée disponible.");

    const total = data.reduce((sum, item) => sum + Number(item.count), 0);
    const radius = 62;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    let circles = "";
    data.forEach(function (item, index) {
      const length = circumference * Number(item.count) / total;
      circles += '<circle cx="90" cy="90" r="' + radius + '" fill="none" stroke="' +
        COLORS[index % COLORS.length] + '" stroke-width="20" stroke-linecap="butt" ' +
        'stroke-dasharray="' + length.toFixed(2) + " " + (circumference - length).toFixed(2) +
        '" stroke-dashoffset="' + (-offset).toFixed(2) + '" transform="rotate(-90 90 90)"/>';
      offset += length;
    });

    const legend = data.map(function (item, index) {
      return '<li><i class="dot" style="background:' + COLORS[index % COLORS.length] +
        '"></i><span>' + esc(item.name) + '</span><span class="value">' +
        Number(item.count) + " (" + Number(item.percent || (Number(item.count) * 100 / total)).toFixed(1) + "%)</span></li>";
    }).join("");

    host.innerHTML = '<div class="chart-flex"><svg viewBox="0 0 180 180" role="img" aria-label="Répartition">' +
      circles + '<text x="90" y="87" class="chart-total">' + total + '</text>' +
      '<text x="90" y="103" class="chart-subtotal">' + esc(totalLabel || "total") + '</text>' +
      '</svg><ul class="chart-legend">' + legend + "</ul></div>";
  }

  function line(host, series, options) {
    if (!host) return;
    const opts = options || {};
    const width = 620, height = 230, padL = 46, padR = 12, padT = 12, padB = 26;
    const usableW = width - padL - padR, usableH = height - padT - padB;
    const chartSeries = (series || []).filter((s) => s.values && s.values.length);
    if (!chartSeries.length) return empty(host, opts.empty || "Aucune mesure disponible.");

    const maxLen = Math.max.apply(null, chartSeries.map((s) => s.values.length));
    let maxValue = 0;
    chartSeries.forEach((s) => s.values.forEach((v) => { if (Number(v) > maxValue) maxValue = Number(v); }));
    if (maxValue <= 0) maxValue = 1;
    maxValue *= 1.15;

    function x(index) {
      return padL + (maxLen <= 1 ? usableW : (index / (maxLen - 1)) * usableW);
    }
    function y(value) {
      return padT + usableH - (Number(value) / maxValue) * usableH;
    }

    let grid = "";
    for (let step = 0; step <= 4; step++) {
      const gy = padT + (usableH / 4) * step;
      const label = formatShort(maxValue - (maxValue / 4) * step);
      grid += '<line class="chart-grid" x1="' + padL + '" y1="' + gy + '" x2="' +
        (width - padR) + '" y2="' + gy + '"/>' +
        '<text class="chart-axis" x="' + (padL - 7) + '" y="' + (gy + 3) + '" text-anchor="end">' +
        esc(label) + "</text>";
    }

    const gid = "grad-" + (++gradientId);
    let defs = '<defs><linearGradient id="' + gid + '" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0%" stop-color="#38bdf8" stop-opacity=".28"/>' +
      '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0"/></linearGradient></defs>';
    let paths = "";
    chartSeries.forEach(function (s) {
      const points = s.values.map((v, i) => x(i).toFixed(1) + "," + y(v).toFixed(1));
      const linePath = "M" + points.join(" L");
      if (s.fill !== false) {
        const area = linePath + " L" + x(s.values.length - 1).toFixed(1) + "," + (padT + usableH) +
          " L" + x(0).toFixed(1) + "," + (padT + usableH) + " Z";
        paths += '<path d="' + area + '" fill="url(#' + gid + ')" opacity="' + (s === chartSeries[0] ? 1 : .35) + '"/>';
      }
      paths += '<path d="' + linePath + '" fill="none" stroke="' + (s.color || "#38bdf8") +
        '" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>';
      if (s.values.length <= 30) {
        points.forEach((p) => {
          const xy = p.split(",");
          paths += '<circle cx="' + xy[0] + '" cy="' + xy[1] + '" r="2.6" fill="' +
            (s.color || "#38bdf8") + '"/>';
        });
      }
    });

    host.innerHTML = defs + '<svg viewBox="0 0 ' + width + " " + height + '" role="img" aria-label="' +
      esc(opts.label || "Évolution des débits") + '">' + grid + paths +
      '<text class="chart-axis" x="' + padL + '" y="' + (height - 6) + '">il y a ' + maxLen + ' mesures</text>' +
      '<text class="chart-axis" x="' + (width - padR) + '" y="' + (height - 6) + '" text-anchor="end">maintenant</text>' +
      "</svg>";
  }

  function bars(host, items) {
    if (!host) return;
    const data = (items || []).filter((item) => Number(item.count) > 0);
    if (!data.length) return empty(host, "Aucune donnée disponible.");
    const max = Math.max.apply(null, data.map((item) => Number(item.count)));
    host.innerHTML = '<div class="chart-legend">' + data.map(function (item, index) {
      const width = Math.max(3, Number(item.count) / max * 100);
      return '<div style="display:flex;align-items:center;gap:10px;margin:7px 0;font-size:11px">' +
        '<span style="width:110px;color:#8296b0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' +
        esc(item.name) + '</span><span style="flex:1;background:#0a1524;border-radius:99px;height:8px;overflow:hidden">' +
        '<span style="display:block;height:100%;width:' + width.toFixed(1) + '%;background:' +
        COLORS[index % COLORS.length] + ';border-radius:99px"></span></span>' +
        '<span style="width:34px;text-align:right;font-variant-numeric:tabular-nums">' + Number(item.count) + "</span></div>";
    }).join("") + "</div>";
  }

  function formatShort(value) {
    if (value >= 1048576) return (value / 1048576).toFixed(1) + " Mi";
    if (value >= 1024) return (value / 1024).toFixed(1) + " Ki";
    if (value >= 1000) return (value / 1000).toFixed(1) + " k";
    return String(Math.round(value));
  }

  function formatBytes(value) {
    const num = Number(value) || 0;
    const units = ["o", "Ko", "Mo", "Go", "To"];
    let index = 0;
    let current = num;
    while (current >= 1024 && index < units.length - 1) { current /= 1024; index++; }
    return current.toFixed(index ? 1 : 0) + " " + units[index];
  }

  global.NetScopeCharts = { donut: donut, line: line, bars: bars, formatBytes: formatBytes, esc: esc, NS: NS };
})(window);
