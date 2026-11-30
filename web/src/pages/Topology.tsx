// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type TopoEdge, type TopoNode, type TopoSuggestion, type User } from "../api";
import { navigate } from "../router";
import { ErrorBanner, formatDateTime, useAction } from "../ui";
import { usePoll } from "../usePoll";
import { bounds, filterGraph, layout, layoutKey, nodeType, zoomAt, type Filter, type Point } from "../topoLayout";

/**
 * Topology map: systems and devices with live status, linked by LLDP/CDP neighbours, the dependencies used for
 * follow-on faults (hypervisor → guest, site collector → device, set by an administrator) and links drawn by
 * hand. The layout is deterministic; operators can pin positions and draw links, administrators confirm
 * dependencies suggested by discovered links.
 */

const NEIGHBOR_SOURCES = ["lldp", "cdp"];
const DEP_SOURCES = ["proxmox", "vsphere", "collector", "parent"];

const statusColor: Record<string, string> = {
  ok: "var(--ok)",
  warning: "var(--warn)",
  critical: "var(--bad)",
  down: "var(--bad)",
  maintenance: "var(--brand-accent)",
  unknown: "var(--neutral)",
};

type View = { x: number; y: number; k: number };
// a pan that starts on a node (outside edit mode) opens the node when the pointer did not move
type Drag = { kind: "pan"; sx: number; sy: number; view: View; node?: string; moved?: boolean } | { kind: "node"; id: string; sx: number; sy: number; start: Point; moved: boolean };

export function TopologyPage({ user }: { user: User }) {
  const { t, i18n } = useTranslation();
  const load = useCallback(() => api.topology(), []);
  const topo = usePoll(load, 30_000);
  const action = useAction();
  const canEdit = user.role === "admin" || user.role === "operator";
  const isAdmin = user.role === "admin";

  const [filter, setFilter] = useState<Filter>({ tenant: "", site: "", type: "" });
  const [editing, setEditing] = useState(false);
  const [selected, setSelected] = useState<string>();
  const [linkFrom, setLinkFrom] = useState<string>();
  const [linkLabel, setLinkLabel] = useState("");
  // positions dragged in this session, until the map is reloaded with them pinned
  const [moved, setMoved] = useState<Record<string, Point>>({});

  const data = topo.data;
  const all = useMemo(() => data ?? { nodes: [], edges: [], suggestions: [], walks: [] }, [data]);
  const { nodes, edges } = useMemo(() => filterGraph(all.nodes, all.edges, filter), [all, filter]);
  const byId = useMemo(() => new Map(all.nodes.map((n) => [n.id, n])), [all]);

  // layout of what is shown; pinned nodes keep their place
  // recalculated only when nodes, edges or pins change, not when a poll brings new states (the O(n²) layout
  // would run every 30 seconds otherwise)
  const shape = useRef({ nodes, edges });
  shape.current = { nodes, edges };
  const key = useMemo(() => layoutKey(nodes, edges), [nodes, edges]);
  const positions = useMemo(() => {
    const { nodes: ns, edges: es } = shape.current;
    return layout(ns.map((n) => ({ id: n.id, group: n.site ?? "", x: n.x, y: n.y })), es);
  }, [key]);
  const pos = (id: string) => moved[id] ?? positions.get(id) ?? { x: 0, y: 0 };

  // view: pan and zoom; fitted once to the first data
  const svgRef = useRef<SVGSVGElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const fitted = useRef(false);
  const fit = useCallback(() => {
    const el = svgRef.current;
    if (!el) return;
    const b = bounds(positions.values());
    const w = el.clientWidth || 800;
    const h = el.clientHeight || 600;
    const k = Math.min(2, Math.max(0.1, Math.min(w / b.w, h / b.h)));
    setView({ k, x: (w - b.w * k) / 2 - b.x * k, y: (h - b.h * k) / 2 - b.y * k });
  }, [positions]);
  useEffect(() => {
    if (!fitted.current && data && nodes.length > 0) {
      fitted.current = true;
      fit();
    }
  }, [data, nodes.length, fit]);
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      setView((v) => zoomAt(v, e.clientX - r.left, e.clientY - r.top, e.deltaY < 0 ? 1.15 : 1 / 1.15));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [data]);

  // labels keep a readable size on screen when zoomed out
  const labelSize = Math.round((11 / Math.min(1, Math.max(view.k, 0.35))) * 10) / 10;

  const drag = useRef<Drag | null>(null);
  const onBackgroundDown = (e: ReactPointerEvent) => {
    drag.current = { kind: "pan", sx: e.clientX, sy: e.clientY, view };
    (e.target as Element).setPointerCapture?.(e.pointerId);
  };
  const onNodeDown = (e: ReactPointerEvent, id: string) => {
    e.stopPropagation();
    (e.target as Element).setPointerCapture?.(e.pointerId);
    // nodes are moved (and pinned) only in edit mode; otherwise dragging a node pans the map
    if (!editing || !canEdit || byId.get(id)?.kind === "external") {
      drag.current = { kind: "pan", sx: e.clientX, sy: e.clientY, view, node: id };
      return;
    }
    drag.current = { kind: "node", id, sx: e.clientX, sy: e.clientY, start: pos(id), moved: false };
    (e.target as Element).setPointerCapture?.(e.pointerId);
  };
  const onMove = (e: ReactPointerEvent) => {
    const d = drag.current;
    if (!d) return;
    if (d.kind === "pan") {
      if (!d.moved && Math.hypot(e.clientX - d.sx, e.clientY - d.sy) < 4) return;
      d.moved = true;
      setView({ ...d.view, x: d.view.x + e.clientX - d.sx, y: d.view.y + e.clientY - d.sy });
      return;
    }
    const dx = (e.clientX - d.sx) / view.k;
    const dy = (e.clientY - d.sy) / view.k;
    if (!d.moved && Math.hypot(dx, dy) < 4) return;
    // only systems and neighbours of the user's tenants can be pinned
    d.moved = true;
    setMoved((m) => ({ ...m, [d.id]: { x: d.start.x + dx, y: d.start.y + dy } }));
  };
  const onUp = () => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    if (d.kind === "pan") {
      if (d.node && !d.moved) clickNode(d.node);
      return;
    }
    if (d.moved) {
      const p = moved[d.id];
      if (p) void action.run(() => api.saveTopologyPositions({ pin: [{ node: d.id, x: p.x, y: p.y }] })).then(topo.refresh);
      return;
    }
    clickNode(d.id);
  };

  const clickNode = (id: string) => {
    const n = byId.get(id);
    if (!n) return;
    if (editing) {
      if (linkFrom && linkFrom !== id && n.kind === "system") {
        const a = byId.get(linkFrom);
        if (a?.tenant && a.name && n.tenant && n.name) {
          void action
            .run(() => api.createTopologyLink({ a: { tenant: a.tenant!, host: a.name! }, b: { tenant: n.tenant!, host: n.name! }, label: linkLabel }))
            .then(() => {
              setLinkFrom(undefined);
              setLinkLabel("");
              topo.refresh();
            });
        }
        return;
      }
      setSelected(id === selected ? undefined : id);
      return;
    }
    if (n.hostId) navigate(`/hosts/${n.hostId}`);
    else setSelected(id === selected ? undefined : id);
  };

  const pinAll = () =>
    void action
      .run(() => api.saveTopologyPositions({ pin: nodes.filter((n) => n.kind !== "external").map((n) => ({ node: n.id, ...pos(n.id) })) }))
      .then(topo.refresh);
  const unpin = (id: string) =>
    void action.run(() => api.saveTopologyPositions({ unpin: [id] })).then(() => {
      setMoved((m) => {
        const c = { ...m };
        delete c[id];
        return c;
      });
      topo.refresh();
    });

  // filter choices
  const tenants = [...new Set(all.nodes.map((n) => n.tenant).filter(Boolean))].sort() as string[];
  const sites = [...new Set(all.nodes.map((n) => n.site).filter(Boolean))].sort() as string[];
  const types = [...new Set(all.nodes.filter((n) => n.kind !== "external").map(nodeType))].sort();

  const sel = selected ? byId.get(selected) : undefined;
  const nodeLabel = (n: TopoNode) => (n.kind === "external" ? t("topology.external") : (n.name ?? ""));
  const typeLabel = (v: string) => t(`topology.types.${v}`, { defaultValue: v });
  const sourceLabel = (s: string) => t(`topology.sources.${s}`, { defaultValue: s });

  const edgeTitle = (e: TopoEdge) => {
    const a = byId.get(e.from);
    const b = byId.get(e.to);
    const end = (n: TopoNode | undefined, port?: string) => `${n ? nodeLabel(n) : "?"}${port ? ` (${port})` : ""}`;
    return `${end(a, e.fromPort)} – ${end(b, e.toPort)}\n${e.sources.map(sourceLabel).join(", ")}${e.label ? `\n${e.label}` : ""}`;
  };

  return (
    <div className="topology-page">
      <div className="toolbar">
        <h1 className="page-title">{t("topology.title")}</h1>
        <span className="toolbar-spacer" />
        {tenants.length > 1 && (
          <select aria-label={t("topology.filter.tenant")} value={filter.tenant} onChange={(e) => setFilter({ ...filter, tenant: e.target.value })}>
            <option value="">{t("topology.filter.allTenants")}</option>
            {tenants.map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        )}
        <select aria-label={t("topology.filter.site")} value={filter.site} onChange={(e) => setFilter({ ...filter, site: e.target.value })}>
          <option value="">{t("topology.filter.allSites")}</option>
          {sites.map((v) => (
            <option key={v}>{v}</option>
          ))}
        </select>
        <select aria-label={t("topology.filter.type")} value={filter.type} onChange={(e) => setFilter({ ...filter, type: e.target.value })}>
          <option value="">{t("topology.filter.allTypes")}</option>
          {types.map((v) => (
            <option key={v} value={v}>
              {typeLabel(v)}
            </option>
          ))}
        </select>
        <button type="button" className="btn" onClick={() => setView((v) => zoomAt(v, 400, 300, 1.25))} aria-label={t("topology.zoomIn")}>
          +
        </button>
        <button type="button" className="btn" onClick={() => setView((v) => zoomAt(v, 400, 300, 0.8))} aria-label={t("topology.zoomOut")}>
          −
        </button>
        <button type="button" className="btn" onClick={fit}>
          {t("topology.fit")}
        </button>
        {canEdit && (
          <button
            type="button"
            className={editing ? "btn btn-primary" : "btn"}
            aria-pressed={editing}
            onClick={() => {
              setEditing(!editing);
              setLinkFrom(undefined);
            }}
          >
            {t("topology.edit")}
          </button>
        )}
      </div>
      <ErrorBanner text={action.error ?? (topo.error && !data ? t("errors.generic") : undefined)} />
      {editing && (
        <div className="card topology-editbar">
          <span className="muted small">{linkFrom ? t("topology.linkPickSecond", { name: nodeLabel(byId.get(linkFrom)!) }) : t("topology.editHint")}</span>
          {linkFrom && (
            <>
              <input type="text" value={linkLabel} maxLength={100} placeholder={t("topology.linkLabel")} onChange={(e) => setLinkLabel(e.target.value)} />
              <button type="button" className="btn btn-small" onClick={() => setLinkFrom(undefined)}>
                {t("common.cancel")}
              </button>
            </>
          )}
          <span className="toolbar-spacer" />
          <button type="button" className="btn btn-small" disabled={action.busy} onClick={pinAll}>
            {t("topology.pinAll")}
          </button>
        </div>
      )}

      <div className="card topology-card">
        {data && nodes.length === 0 ? (
          <p className="muted">{t("topology.empty")}</p>
        ) : (
          <svg
            ref={svgRef}
            className="topology-svg"
            role="img"
            aria-label={t("topology.title")}
            onPointerDown={onBackgroundDown}
            onPointerMove={onMove}
            onPointerUp={onUp}
            onPointerCancel={() => (drag.current = null)}
          >
            <defs>
              <marker id="topo-arrow" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M0,0 L10,5 L0,10 z" fill="var(--text-muted)" />
              </marker>
            </defs>
            <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
              {edges.map((e) => {
                const a = pos(e.from);
                const b = pos(e.to);
                const cable = e.sources.some((s) => NEIGHBOR_SOURCES.includes(s));
                const manual = e.sources.includes("link");
                const dep = e.sources.some((s) => DEP_SOURCES.includes(s));
                const cls = cable ? "topo-edge cable" : manual ? "topo-edge manual" : "topo-edge dep";
                return (
                  <g
                    key={e.id}
                    className={editing && e.linkId ? "topo-edge-wrap deletable" : "topo-edge-wrap"}
                    onPointerDown={(ev) => ev.stopPropagation()}
                    onClick={() => {
                      if (editing && e.linkId && window.confirm(t("topology.deleteLink"))) {
                        void action.run(() => api.deleteTopologyLink(e.linkId!)).then(topo.refresh);
                      }
                    }}
                  >
                    <title>{edgeTitle(e)}</title>
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="topo-edge-hit" />
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={cls} markerEnd={dep && !cable ? "url(#topo-arrow)" : undefined} />
                    {view.k > 0.7 && (e.label || (cable && (e.fromPort || e.toPort))) && (
                      <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 4} className="topo-edge-label">
                        {e.label || [e.fromPort, e.toPort].filter(Boolean).join(" ↔ ")}
                      </text>
                    )}
                  </g>
                );
              })}
              {nodes.map((n) => {
                const p = pos(n.id);
                const color = statusColor[n.status] ?? statusColor.unknown;
                const pinned = (n.x !== undefined || moved[n.id]) && n.kind !== "external";
                const network = n.type === "network";
                return (
                  <g
                    key={n.id}
                    transform={`translate(${p.x},${p.y})`}
                    className={`topo-node kind-${n.kind}${selected === n.id || linkFrom === n.id ? " selected" : ""}`}
                    onPointerDown={(ev) => onNodeDown(ev, n.id)}
                  >
                    <title>{`${nodeLabel(n)}${n.tenant ? ` (${n.tenant})` : ""}\n${t(`topology.status.${n.status}`)}${n.detail ? `\n${n.detail}` : ""}`}</title>
                    {network ? (
                      <rect x={-13} y={-13} width={26} height={26} rx={5} fill={color} className="topo-shape" />
                    ) : (
                      <circle r={n.kind === "system" ? 13 : 10} fill={n.kind === "system" ? color : "var(--surface)"} stroke={color} className="topo-shape" />
                    )}
                    {pinned && <circle r={3} cx={11} cy={-11} className="topo-pin" />}
                    <text y={16 + labelSize} className="topo-label" style={{ fontSize: labelSize }}>
                      {nodeLabel(n)}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}
        <div className="topology-legend muted small">
          {(["ok", "warning", "critical", "down", "maintenance", "unknown"] as const).map((s) => (
            <span key={s} className="status-count">
              <span className="topo-dot" style={{ background: statusColor[s] }} />
              {t(`topology.status.${s}`)}
            </span>
          ))}
          <span className="status-count">
            <svg width="28" height="8" aria-hidden="true">
              <line x1="0" y1="4" x2="28" y2="4" className="topo-edge cable" />
            </svg>
            {t("topology.legend.cable")}
          </span>
          <span className="status-count">
            <svg width="28" height="8" aria-hidden="true">
              <line x1="0" y1="4" x2="28" y2="4" className="topo-edge dep" />
            </svg>
            {t("topology.legend.dependency")}
          </span>
          <span className="status-count">
            <svg width="28" height="8" aria-hidden="true">
              <line x1="0" y1="4" x2="28" y2="4" className="topo-edge manual" />
            </svg>
            {t("topology.legend.manual")}
          </span>
        </div>
      </div>

      {sel && (
        <div className="card">
          <div className="card-head">
            <h2>{nodeLabel(sel)}</h2>
            <div className="row">
              {sel.hostId && (
                <a className="btn btn-small" href={`#/hosts/${sel.hostId}`}>
                  {t("topology.open")}
                </a>
              )}
              {editing && sel.kind === "system" && (
                <button type="button" className="btn btn-small" onClick={() => setLinkFrom(sel.id)}>
                  {t("topology.linkFrom")}
                </button>
              )}
              {editing && (sel.x !== undefined || moved[sel.id]) && (
                <button type="button" className="btn btn-small" onClick={() => unpin(sel.id)}>
                  {t("topology.unpin")}
                </button>
              )}
            </div>
          </div>
          <p className="muted small">
            {[sel.tenant, sel.site, sel.kind === "system" ? typeLabel(nodeType(sel)) : t(`topology.types.${sel.kind}`), t(`topology.status.${sel.status}`)]
              .filter(Boolean)
              .join(" · ")}
          </p>
          {sel.detail && <p className="small">{sel.detail}</p>}
          <ul className="small">
            {all.edges
              .filter((e) => e.from === sel.id || e.to === sel.id)
              .map((e) => (
                <li key={e.id}>{edgeTitle(e).replace(/\n/g, " · ")}</li>
              ))}
          </ul>
        </div>
      )}

      {isAdmin && all.suggestions.length > 0 && (
        <Suggestions list={all.suggestions} byId={byId} onDone={topo.refresh} />
      )}

      {all.walks.length > 0 && (
        <details className="card">
          <summary>{t("topology.walks.title", { count: all.walks.length })}</summary>
          <p className="muted small">{t("topology.walks.intro")}</p>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("topology.walks.device")}</th>
                  <th>{t("topology.walks.collector")}</th>
                  <th>{t("topology.walks.walkedAt")}</th>
                  <th>{t("topology.walks.neighbors")}</th>
                  <th>{t("topology.walks.error")}</th>
                </tr>
              </thead>
              <tbody>
                {all.walks.map((w) => (
                  <tr key={`${w.tenant}/${w.device}`}>
                    <td>
                      {w.device} <span className="muted small">{w.tenant}</span>
                    </td>
                    <td>{w.collector || t("topology.walks.central")}</td>
                    <td>{formatDateTime(i18n.resolvedLanguage, w.walkedAt)}</td>
                    <td>{w.neighbors}</td>
                    <td className={w.error ? "error" : "muted"}>{w.error || "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}

/** Dependencies suggested by discovered links: nothing changes until an administrator confirms one. */
function Suggestions({ list, byId, onDone }: { list: TopoSuggestion[]; byId: Map<string, TopoNode>; onDone: () => void }) {
  const { t } = useTranslation();
  const action = useAction();
  const name = (id: string) => byId.get(id)?.name ?? id;
  return (
    <section className="card">
      <h2>{t("topology.suggestions.title")}</h2>
      <p className="muted small">{t("topology.suggestions.intro")}</p>
      <ErrorBanner text={action.error} />
      <ul className="topology-suggestions">
        {list.map((s) => (
          <li key={`${s.child}|${s.parent}`}>
            <span>{t("topology.suggestions.item", { child: name(s.child), parent: name(s.parent), via: s.via.toUpperCase() })}</span>
            <span className="row">
              <button
                type="button"
                className="btn btn-small btn-primary"
                disabled={action.busy}
                onClick={() => void action.run(() => api.setHostParent(s.childHostId, { tenant: s.parentTenant, host: s.parentHost })).then(onDone)}
              >
                {t("topology.suggestions.confirm")}
              </button>
              <button
                type="button"
                className="btn btn-small"
                disabled={action.busy}
                onClick={() => void action.run(() => api.dismissTopologySuggestion(s.child, s.parent)).then(onDone)}
              >
                {t("topology.suggestions.dismiss")}
              </button>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
