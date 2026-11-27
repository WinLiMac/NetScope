/* NetScope — interactive SVG network map (drag, pan, zoom, inspect). */
(function (global) {
  "use strict";

  const esc = global.NetScopeCharts.esc;
  const COLORS = { gateway: "#fbbf24", local: "#38bdf8", device: "#a78bfa" };

  class TopologyView {
    constructor(svg, canvas, onSelect) {
      this.svg = svg;
      this.canvas = canvas;
      this.onSelect = onSelect || function () {};
      this.data = { nodes: [], edges: [] };
      this.view = { x: 0, y: 0, k: 1 };
      this.nodes = [];
      this.selectedId = null;
      this.drag = null;
      this.pan = null;
      this._bind();
    }

    setData(data) {
      this.data = data || { nodes: [], edges: [] };
      this.selectedId = null;
      this._layout();
      this.render();
      this.onSelect(null);
    }

    _layout() {
      const width = Math.max(600, this.canvas.clientWidth || 900);
      const height = Math.max(420, this.canvas.clientHeight || 540);
      this.width = width;
      this.height = height;
      const nodes = this.data.nodes || [];
      const gateway = nodes.find((n) => n.type === "gateway");
      const locals = nodes.filter((n) => n.type === "local");
      const others = nodes.filter((n) => n.type !== "gateway" && n.type !== "local");
      const cx = width / 2, cy = height / 2;
      const radius = Math.min(width, height) * 0.34;

      this.nodes = nodes.map(function (node) {
        return { data: node, x: cx, y: cy };
      });
      if (gateway) {
        const target = this.nodes.find((n) => n.data.id === gateway.id);
        target.x = cx;
        target.y = cy;
      }
      locals.forEach((node, index) => {
        const target = this.nodes.find((n) => n.data.id === node.id);
        target.x = cx - radius * 0.45;
        target.y = cy + (index - (locals.length - 1) / 2) * 56;
      });
      others.forEach((node, index) => {
        const target = this.nodes.find((n) => n.data.id === node.id);
        const angle = others.length === 1 ? -Math.PI / 2 :
          (-Math.PI / 2) + (index / others.length) * Math.PI * 2;
        target.x = cx + Math.cos(angle) * radius;
        target.y = cy + Math.sin(angle) * radius;
      });
    }

    render() {
      const edges = (this.data.edges || []).map(function (edge, index) {
        return '<line class="topo-edge ' + (edge.kind === "connection" ? "connection" : "") +
          '" data-edge="1" data-source="' + esc(edge.source) + '" data-target="' +
          esc(edge.target) + '"><title>' + esc(edge.label || edge.kind) + "</title></line>";
      }).join("");

      const nodes = this.nodes.map(function (node, index) {
        const data = node.data;
        const color = COLORS[data.type] || COLORS.device;
        const label = (data.label || data.ip || "").slice(0, 26);
        const sub = data.ip || "";
        return '<g class="topo-node' + (data.type === "gateway" ? " gateway" : "") +
          (this.selectedId === data.id ? " selected" : "") + '" data-node="' + esc(data.id) +
          '" transform="translate(' + node.x.toFixed(1) + "," + node.y.toFixed(1) +
          ')" style="color:' + color + ";animation-delay:" + Math.min(index * 35, 700) + 'ms">' +
          '<circle class="body" r="' + (data.type === "gateway" ? 19 : 15) + '" fill="#122033" stroke="' +
          color + '"/><circle r="5" fill="' + color + '"/>' +
          (data.is_new ? '<circle r="21" fill="none" stroke="' + color + '" stroke-opacity=".35" stroke-width="2"/>' : "") +
          '<text y="32">' + esc(label) + '</text><text class="sub" y="44">' + esc(sub) + "</text></g>";
      }, this).join("");

      this.svg.setAttribute("viewBox", "0 0 " + this.width + " " + this.height);
      this.svg.innerHTML = '<g class="viewport" transform="translate(' + this.view.x + "," +
        this.view.y + ') scale(' + this.view.k + ')">' + edges + nodes + "</g>";
      this._syncEdges();
    }

    _syncEdges() {
      const byId = {};
      this.nodes.forEach((n) => { byId[n.data.id] = n; });
      this.svg.querySelectorAll("line[data-edge]").forEach((line) => {
        const a = byId[line.getAttribute("data-source")];
        const b = byId[line.getAttribute("data-target")];
        if (!a || !b) return;
        line.setAttribute("x1", a.x.toFixed(1));
        line.setAttribute("y1", a.y.toFixed(1));
        line.setAttribute("x2", b.x.toFixed(1));
        line.setAttribute("y2", b.y.toFixed(1));
      });
    }

    _point(event) {
      const rect = this.svg.getBoundingClientRect();
      return {
        x: (event.clientX - rect.left) * (this.width / rect.width),
        y: (event.clientY - rect.top) * (this.height / rect.height),
      };
    }

    _bind() {
      const self = this;
      this.svg.addEventListener("pointerdown", function (event) {
        const group = event.target.closest("[data-node]");
        const point = self._point(event);
        if (group) {
          const node = self.nodes.find((n) => n.data.id === group.getAttribute("data-node"));
          if (!node) return;
          self.drag = { node: node, start: point, x: node.x, y: node.y, moved: false };
        } else {
          self.pan = { start: point, x: self.view.x, y: self.view.y };
        }
        self.svg.setPointerCapture(event.pointerId);
        event.preventDefault();
      });

      this.svg.addEventListener("pointermove", function (event) {
        const point = self._point(event);
        if (self.drag) {
          const dx = (point.x - self.drag.start.x) / self.view.k;
          if (Math.abs(dx) + Math.abs(point.y - self.drag.start.y) > 3) self.drag.moved = true;
          self.drag.node.x = self.drag.x + dx;
          self.drag.node.y = self.drag.y + (point.y - self.drag.start.y) / self.view.k;
          const group = self.svg.querySelector('[data-node="' + CSS.escape(self.drag.node.data.id) + '"]');
          if (group) group.setAttribute("transform", "translate(" + self.drag.node.x.toFixed(1) + "," + self.drag.node.y.toFixed(1) + ")");
          self._syncEdges();
        } else if (self.pan) {
          self.view.x = self.pan.x + (point.x - self.pan.start.x);
          self.view.y = self.pan.y + (point.y - self.pan.start.y);
          self._applyView();
        }
      });

      function endPointer(event) {
        if (self.drag && !self.drag.moved) self.select(self.drag.node.data.id);
        self.drag = null;
        self.pan = null;
        if (self.svg.hasPointerCapture && self.svg.hasPointerCapture(event.pointerId)) {
          self.svg.releasePointerCapture(event.pointerId);
        }
      }
      this.svg.addEventListener("pointerup", endPointer);
      this.svg.addEventListener("pointercancel", endPointer);

      this.svg.addEventListener("wheel", function (event) {
        event.preventDefault();
        const point = self._point(event);
        const factor = event.deltaY < 0 ? 1.12 : 1 / 1.12;
        self._zoomAt(point, factor);
      }, { passive: false });
    }

    _applyView() {
      const viewport = this.svg.querySelector(".viewport");
      if (viewport) {
        viewport.setAttribute("transform", "translate(" + this.view.x.toFixed(1) + "," +
          this.view.y.toFixed(1) + ") scale(" + this.view.k.toFixed(3) + ")");
      }
    }

    _zoomAt(point, factor) {
      const next = Math.max(0.45, Math.min(3.2, this.view.k * factor));
      const ratio = next / this.view.k;
      this.view.x = point.x - (point.x - this.view.x) * ratio;
      this.view.y = point.y - (point.y - this.view.y) * ratio;
      this.view.k = next;
      this._applyView();
    }

    zoom(factor) {
      this._zoomAt({ x: this.width / 2, y: this.height / 2 }, factor);
    }

    reset() {
      this.view = { x: 0, y: 0, k: 1 };
      this._applyView();
    }

    select(id) {
      this.selectedId = id;
      this.svg.querySelectorAll(".topo-node").forEach((node) => {
        node.classList.toggle("selected", node.getAttribute("data-node") === id);
      });
      const node = this.nodes.find((n) => n.data.id === id);
      this.onSelect(node ? node.data : null);
    }
  }

  global.NetScopeTopology = TopologyView;
})(window);
