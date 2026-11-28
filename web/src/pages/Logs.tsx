// SPDX-License-Identifier: AGPL-3.0-only
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type FieldValue, type LogClass, type LogEntry, type LogParams, type LogSearch, type SavedSearch } from "../api";
import { Chart } from "../components/Chart";
import { UnknownSenders } from "../components/UnknownSenders";
import { Empty, RangePicker, RANGES, type Range } from "../components/widgets";
import { formatValue } from "../format";
import { useErrorText } from "../ui";
import { LOG_COLORS } from "./Dashboard";

const LIVE_MS = 5_000;
const PAGE = 200;
const CLASSES: LogClass[] = ["error", "warning", "info"];
const ERROR_LEVELS = ["emerg", "emergency", "alert", "crit", "critical", "err", "error", "fatal", "panic"];
const WARNING_LEVELS = ["warn", "warning"];
/** fields shown as columns or meta data, not repeated in the detail list */
const HIDDEN_FIELDS = new Set(["_msg", "_time", "_stream", "_stream_id"]);

export function levelClassOf(level: string | undefined): LogClass {
  const l = (level ?? "").toLowerCase();
  if (ERROR_LEVELS.includes(l)) return "error";
  if (WARNING_LEVELS.includes(l)) return "warning";
  return "info";
}

/** Windows event log lines are JSON; show their message text. */
export function messageOf(e: LogEntry): string {
  const m = e._msg ?? "";
  if (m.startsWith("{")) {
    try {
      const j = JSON.parse(m) as { message?: string };
      if (typeof j.message === "string" && j.message) return j.message;
    } catch {
      /* not JSON */
    }
  }
  return m;
}

type Filters = { tenant: string[]; host: string[]; source: string[]; level: LogClass[] };

/** Link to a new log alert rule prefilled with the search. */
function ruleHref(p: LogParams): string {
  const u = new URLSearchParams({ logrule: "new" });
  if (p.q) u.set("q", p.q);
  for (const k of ["tenant", "host", "source", "level"] as const) for (const v of p[k] ?? []) u.append(k, v);
  return "#/settings/rules?" + u.toString();
}

function paramsFromUrl(p: URLSearchParams): { q: string; filters: Filters; range: Range; start?: string; end?: string } {
  const range = (RANGES as readonly string[]).includes(p.get("range") ?? "") ? (p.get("range") as Range) : "1h";
  return {
    q: p.get("q") ?? "",
    filters: {
      tenant: p.getAll("tenant"),
      host: p.getAll("host"),
      source: p.getAll("source"),
      level: p.getAll("level").filter((l): l is LogClass => (CLASSES as string[]).includes(l)),
    },
    range,
    start: p.get("start") ?? undefined,
    end: p.get("end") ?? undefined,
  };
}

export function LogsPage({ params, canCreateRule }: { params: URLSearchParams; canCreateRule?: boolean }) {
  const { t } = useTranslation();
  return (
    <>
      <h1 className="page-title">{t("logs.title")}</h1>
      <LogExplorer params={params} syncUrl canCreateRule={canCreateRule} />
      <UnknownSendersCard canAdd={canCreateRule} />
    </>
  );
}

/** Syslog senders without device (loaded when opened); admins can add them as devices. */
function UnknownSendersCard({ canAdd }: { canAdd?: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <section className="card">
      <details className="advanced" onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary>{t("unknownSenders.title")}</summary>
        <p className="muted small">{t("unknownSenders.logsIntro")}</p>
        {open && <UnknownSenders addLinks={canAdd} />}
      </details>
    </section>
  );
}

export function LogExplorer({
  params,
  fixed,
  syncUrl,
  canCreateRule,
}: {
  params: URLSearchParams;
  fixed?: { tenant: string; host: string };
  syncUrl?: boolean;
  /** admins: offer to turn the current search into a log alert rule */
  canCreateRule?: boolean;
}) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const init = useMemo(() => paramsFromUrl(params), [params]);

  const [text, setText] = useState(init.q);
  const [q, setQ] = useState(init.q);
  const [filters, setFilters] = useState<Filters>(init.filters);
  const [range, setRange] = useState<Range>(init.range);
  const [custom, setCustom] = useState<{ start: string; end: string } | undefined>(
    init.start ? { start: init.start, end: init.end ?? new Date().toISOString() } : undefined,
  );
  const [live, setLive] = useState(false);
  const [result, setResult] = useState<LogSearch>();
  const [facets, setFacets] = useState<Record<string, FieldValue[]>>({});
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [more, setMore] = useState(false);
  const [expanded, setExpanded] = useState<string>();
  const [saved, setSaved] = useState<SavedSearch[]>([]);
  const seq = useRef(0);

  const logParams = useMemo<LogParams>(() => {
    const p: LogParams = {
      q: q || undefined,
      tenant: fixed ? [fixed.tenant] : filters.tenant,
      host: fixed ? [fixed.host] : filters.host,
      source: filters.source,
      level: filters.level,
    };
    if (custom) {
      p.start = custom.start;
      p.end = custom.end;
    } else p.range = range;
    return p;
  }, [q, filters, range, custom, fixed]);

  const run = useCallback(
    (withFacets: boolean) => {
      const id = ++seq.current;
      setLoading(true);
      const search = api.searchLogs({ ...logParams, limit: PAGE });
      const fac = withFacets ? api.logFacets(logParams) : Promise.resolve(undefined);
      Promise.all([search, fac])
        .then(([r, f]) => {
          if (id !== seq.current) return;
          setResult(r);
          if (f) setFacets(f.facets);
          setError(undefined);
        })
        .catch((e) => id === seq.current && setError(errorText(e)))
        .finally(() => id === seq.current && setLoading(false));
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [logParams],
  );

  useEffect(() => run(true), [run]);

  useEffect(() => {
    if (!live) return;
    const iv = window.setInterval(() => run(false), LIVE_MS);
    return () => window.clearInterval(iv);
  }, [live, run]);

  useEffect(() => {
    if (!syncUrl) return;
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(logParams)) for (const x of Array.isArray(v) ? v : v ? [v] : []) p.append(k, String(x));
    history.replaceState(null, "", `#/logs${p.size ? "?" + p : ""}`);
  }, [logParams, syncUrl]);

  useEffect(() => {
    api.savedSearches().then((r) => setSaved(r.searches), () => undefined);
  }, []);

  const loadMore = () => {
    const entries = result?.entries ?? [];
    const last = entries[entries.length - 1]?._time;
    if (!last) return;
    setMore(true);
    const p: LogParams = { ...logParams, range: undefined, end: last };
    p.start = custom?.start ?? new Date(Date.now() - rangeMs(range)).toISOString();
    api
      .searchLogs({ ...p, limit: PAGE, hits: false })
      .then((r) => {
        const seen = new Set(entries.map(entryKey));
        setResult((cur) => cur && { ...cur, entries: [...cur.entries, ...r.entries.filter((e) => !seen.has(entryKey(e)))], truncated: r.truncated });
      })
      .catch((e) => setError(errorText(e)))
      .finally(() => setMore(false));
  };

  const toggle = (field: keyof Filters, value: string) =>
    setFilters((f) => {
      const cur = f[field] as string[];
      return { ...f, [field]: cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value] };
    });

  const applySaved = (s: SavedSearch) => {
    const p = s.params;
    setText(p.q ?? "");
    setQ(p.q ?? "");
    setFilters({ tenant: fixed ? [] : (p.tenant ?? []), host: fixed ? [] : (p.host ?? []), source: p.source ?? [], level: p.level ?? [] });
    if (p.range && (RANGES as readonly string[]).includes(p.range)) {
      setRange(p.range as Range);
      setCustom(undefined);
    }
  };

  const saveCurrent = () => {
    const name = window.prompt(t("logs.saveName"));
    if (!name?.trim()) return;
    const { start: _s, end: _e, ...rest } = logParams;
    const params: LogParams = { ...rest, range: custom ? range : rest.range };
    if (fixed) {
      params.tenant = [fixed.tenant];
      params.host = [fixed.host];
    }
    api.saveSearch(name.trim(), params).then(
      (s) => setSaved((list) => [...list.filter((x) => x.name !== s.name), s].sort((a, b) => a.name.localeCompare(b.name))),
      (e) => setError(errorText(e)),
    );
  };

  const hits = result?.hits;
  const hitSeries = useMemo(
    () =>
      hits
        ? CLASSES.map((c) => ({ label: t(`logs.class.${c}`), values: hits.series[c] ?? [], color: LOG_COLORS[c] }))
        : [],
    [hits, t],
  );

  const facetFields = (["tenant", "host", "source", "level"] as const).filter((f) => !fixed || (f !== "tenant" && f !== "host"));

  return (
    <div className="logs">
      <form
        className="logs-bar"
        onSubmit={(e) => {
          e.preventDefault();
          if (text === q) run(true);
          else setQ(text);
        }}
      >
        <input
          type="search"
          className="logs-search"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={t("logs.searchPlaceholder")}
          aria-label={t("logs.search")}
        />
        <button type="submit" className="btn btn-primary" disabled={loading}>
          {t("logs.search")}
        </button>
        {custom ? (
          <span className="chip-active">
            {t("logs.customRange", { start: fmtTime(lang, custom.start, false), end: fmtTime(lang, custom.end, false) })}
            <button type="button" className="chip-x" aria-label={t("logs.clearRange")} onClick={() => setCustom(undefined)}>
              ×
            </button>
          </span>
        ) : (
          <RangePicker value={range} onChange={setRange} />
        )}
        <label className="check small">
          <input type="checkbox" checked={live} disabled={!!custom} onChange={(e) => setLive(e.target.checked)} />
          {t("logs.live")}
        </label>
        <span className="toolbar-spacer" />
        <select
          aria-label={t("logs.saved")}
          value=""
          onChange={(e) => {
            const s = saved.find((x) => String(x.id) === e.target.value);
            if (s) applySaved(s);
          }}
        >
          <option value="">{saved.length ? t("logs.saved") : t("logs.noSaved")}</option>
          {saved.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
        <button type="button" className="btn" onClick={saveCurrent}>
          {t("logs.save")}
        </button>
        {canCreateRule && (
          <a className="btn" href={ruleHref(logParams)} title={t("logs.asRuleHint")}>
            {t("logs.asRule")}
          </a>
        )}
      </form>
      <p className="muted small logs-help">{t("logs.syntaxHelp")}</p>

      <div className="logs-layout">
        <aside className="card logs-facets">
          {facetFields.map((field) => (
            <FacetGroup
              key={field}
              title={t(`logs.facet.${field}`)}
              values={facets[field] ?? []}
              selected={filters[field] as string[]}
              label={(v) => (field === "level" ? t(`logs.class.${v}`) : v || t("logs.empty"))}
              onToggle={(v) => toggle(field, v)}
            />
          ))}
          {saved.length > 0 && (
            <div className="facet">
              <h3>{t("logs.saved")}</h3>
              <ul className="facet-list">
                {saved.map((s) => (
                  <li key={s.id} className="saved-item">
                    <button type="button" className="link-btn" onClick={() => applySaved(s)}>
                      {s.name}
                    </button>
                    <button
                      type="button"
                      className="chip-x"
                      aria-label={t("common.delete")}
                      onClick={() => {
                        if (window.confirm(t("logs.confirmDelete", { name: s.name })))
                          api.deleteSavedSearch(s.id).then(() => setSaved((l) => l.filter((x) => x.id !== s.id)));
                      }}
                    >
                      ×
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>

        <div className="logs-main">
          {error && <div className="banner-error">{error}</div>}
          {hits && (
            <section className="card">
              <div className="card-head">
                <h2>{t("logs.hits", { count: hits.total, formatted: formatValue(lang, hits.total, "count") })}</h2>
                <span className="muted small">{t("logs.zoomHint")}</span>
              </div>
              <Chart
                times={hits.times}
                series={hitSeries}
                unit="count"
                bars
                height={130}
                onSelect={(from, to) => {
                  setLive(false);
                  setCustom({ start: new Date(from * 1000).toISOString(), end: new Date(to * 1000).toISOString() });
                }}
              />
            </section>
          )}

          <section className="card">
            {loading && !result ? (
              <p className="muted">{t("common.loading")}</p>
            ) : !result || result.entries.length === 0 ? (
              <Empty>{t("logs.noResults")}</Empty>
            ) : (
              <>
                <div className="table-wrap">
                  <table className="logs-table">
                    <thead>
                      <tr>
                        <th>{t("logs.time")}</th>
                        <th>{t("logs.level")}</th>
                        {!fixed && <th>{t("logs.host")}</th>}
                        <th>{t("logs.source")}</th>
                        <th className="wide">{t("logs.message")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.entries.map((e) => {
                        const k = entryKey(e);
                        const open = expanded === k;
                        return (
                          <Fragment key={k}>
                            <tr className={`log-row log-${levelClassOf(e.level)} ${open ? "open" : ""}`} onClick={() => setExpanded(open ? undefined : k)}>
                              <td className="num">{fmtTime(lang, e._time, true)}</td>
                              <td>
                                <LevelBadge level={e.level} />
                              </td>
                              {!fixed && <td>{e.host || "–"}</td>}
                              <td>{e.source || e.service || "–"}</td>
                              <td className="log-msg">{messageOf(e)}</td>
                            </tr>
                            {open && (
                              <tr className="log-detail">
                                <td colSpan={fixed ? 4 : 5}>
                                  <LogDetail entry={e} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {result.truncated && (
                  <button type="button" className="btn load-more" onClick={loadMore} disabled={more}>
                    {t("logs.loadMore")}
                  </button>
                )}
              </>
            )}
            {result && (
              <details className="muted small query-details">
                <summary>{t("logs.showQuery")}</summary>
                <code>{result.query}</code>
              </details>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}

function rangeMs(r: Range) {
  const n = parseInt(r, 10);
  return r.endsWith("d") ? n * 86400_000 : n * 3600_000;
}

function entryKey(e: LogEntry) {
  return `${e._stream_id ?? ""}|${e._time ?? ""}|${(e._msg ?? "").slice(0, 64)}`;
}

function fmtTime(lang: string | undefined, iso: string | undefined, ms: boolean) {
  if (!iso) return "–";
  return new Intl.DateTimeFormat(lang, {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    ...(ms ? { fractionalSecondDigits: 3 } : {}),
  }).format(new Date(iso));
}

function LevelBadge({ level }: { level?: string }) {
  if (!level) return <span className="muted">–</span>;
  const c = levelClassOf(level);
  const cls = c === "error" ? "badge-down" : c === "warning" ? "badge-warn" : "badge-info";
  return <span className={`badge ${cls}`}>{level}</span>;
}

function FacetGroup(props: { title: string; values: FieldValue[]; selected: string[]; label: (v: string) => string; onToggle: (v: string) => void }) {
  const { i18n } = useTranslation();
  // keep selected values visible even if they have no hits in the current range
  const values = [...props.values];
  for (const s of props.selected) if (!values.some((v) => v.value === s)) values.push({ value: s, hits: 0 });
  if (values.length === 0) return null;
  return (
    <div className="facet">
      <h3>{props.title}</h3>
      <ul className="facet-list">
        {values.map((v) => (
          <li key={v.value}>
            <label className="facet-item">
              <input type="checkbox" checked={props.selected.includes(v.value)} onChange={() => props.onToggle(v.value)} />
              <span className="facet-name">{props.label(v.value)}</span>
              <span className="muted small num">{formatValue(i18n.resolvedLanguage, v.hits, "count")}</span>
            </label>
          </li>
        ))}
      </ul>
    </div>
  );
}

function LogDetail({ entry }: { entry: LogEntry }) {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const [ctx, setCtx] = useState<{ before: LogEntry[]; after: LogEntry[] }>();
  const [err, setErr] = useState<string>();
  const fields = Object.entries(entry).filter(([k]) => !HIDDEN_FIELDS.has(k));
  const msg = entry._msg ?? "";

  return (
    <div className="log-detail-body" onClick={(e) => e.stopPropagation()}>
      <pre className="code log-full">{msg.startsWith("{") ? prettyJSON(msg) : msg}</pre>
      <dl className="field-list">
        {fields.map(([k, v]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </Fragment>
        ))}
      </dl>
      {entry._stream_id && entry._time && (
        <button
          type="button"
          className="btn btn-small"
          onClick={() =>
            api.logContext(entry._stream_id, entry._time).then(
              (r) => setCtx(r),
              (e) => setErr(errorText(e)),
            )
          }
        >
          {t("logs.context")}
        </button>
      )}
      {err && <p className="error small">{err}</p>}
      {ctx && (
        <div className="log-context">
          {[...ctx.before, ...ctx.after].map((e) => {
            const current = e._time === entry._time && e._msg === entry._msg;
            return (
              <div key={entryKey(e)} className={`ctx-line ${current ? "current" : ""} log-${levelClassOf(e.level)}`}>
                <span className="num muted">{fmtTime(i18n.resolvedLanguage, e._time, true)}</span> {messageOf(e)}
              </div>
            );
          })}
          {ctx.before.length + ctx.after.length === 0 && <Empty>{t("logs.noResults")}</Empty>}
        </div>
      )}
    </div>
  );
}

function prettyJSON(s: string) {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}
