// SPDX-License-Identifier: AGPL-3.0-only
// Security score and compliance view: the score of a tenant and its systems with every deduction, the daily trend and
// the mapping of Ironwatch data to framework controls. The API only returns the user's own tenants.
import { Fragment, useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type ScoreCoverage, type ScoreDeduction, type ScoreSnapshot, type ScoreSystem, type SignalStatus } from "../api";
import { Chart } from "../components/Chart";
import { Empty, Tile, useStoredState } from "../components/widgets";
import { formatDateTime, useErrorText } from "../ui";
import { usePoll } from "../usePoll";

function tone(score: number | null | undefined): "ok" | "warn" | "bad" | "neutral" {
  if (score === null || score === undefined) return "neutral";
  return score >= 80 ? "ok" : score >= 50 ? "warn" : "bad";
}

function ScoreBadge({ score }: { score: number | null | undefined }) {
  const cls = { ok: "badge-up", warn: "badge-warn", bad: "badge-down", neutral: "badge-off" }[tone(score)];
  return <span className={`badge ${cls} num`}>{score ?? "–"}</span>;
}

const STATUS_CLASS: Record<SignalStatus, string> = { ok: "badge-up", findings: "badge-down", partial: "badge-warn", no_data: "badge-off", not_covered: "badge-off" };

function StatusBadge({ status, count }: { status: SignalStatus; count?: number }) {
  const { t } = useTranslation();
  return (
    <span className={`badge ${STATUS_CLASS[status]}`}>
      {t(`score.status.${status}`)}
      {status === "findings" && count ? ` (${count})` : ""}
    </span>
  );
}

/** One deduction: reason, examples and a link to the list of findings. */
function DeductionRow({ d, tenantLevel }: { d: ScoreDeduction; tenantLevel?: boolean }) {
  const { t } = useTranslation();
  return (
    <tr>
      <td className="num nowrap">−{d.points.toLocaleString(undefined, { maximumFractionDigits: 1 })}</td>
      <td>
        <div>{t(`score.cat.${d.category}`, { count: d.count })}</div>
        {d.items && d.items.length > 0 && (
          <div className="muted small">
            {d.items.join(", ")}
            {d.count > d.items.length && d.category !== "config_audit" ? " …" : ""}
          </div>
        )}
        {d.capped && !tenantLevel && <div className="muted small">{t("score.capped")}</div>}
      </td>
      <td className="nowrap">
        {d.link && (
          <a href={`#${d.link}`} className="small">
            {t("score.show")}
          </a>
        )}
      </td>
    </tr>
  );
}

function DeductionTable({ list, tenantLevel }: { list: ScoreDeduction[]; tenantLevel?: boolean }) {
  const { t } = useTranslation();
  if (list.length === 0) return <Empty>{t("score.noDeductions")}</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("score.col.points")}</th>
            <th>{t("score.col.reason")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {list.map((d) => (
            <DeductionRow key={d.category} d={d} tenantLevel={tenantLevel} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TrendChart({ snapshots, label }: { snapshots: ScoreSnapshot[] | undefined; label: string }) {
  const { t } = useTranslation();
  if (!snapshots) return null;
  if (snapshots.length < 2) return <Empty>{t("score.trendEmpty")}</Empty>;
  const times = snapshots.map((s) => Date.parse(`${s.day}T12:00:00Z`) / 1000);
  return <Chart times={times} unit="count" yMax={100} height={180} series={[{ label, values: snapshots.map((s) => s.score), color: "#2563eb" }]} />;
}

function SystemDetail({ tenant, sys }: { tenant: string; sys: ScoreSystem }) {
  const { t } = useTranslation();
  const fetchHistory = useCallback(() => api.securityScoreHistory(tenant, sys.host), [tenant, sys.host]);
  const hist = usePoll(fetchHistory, 3_600_000);
  return (
    <div className="score-detail">
      <DeductionTable list={sys.deductions} />
      {sys.sca && sys.sca.length > 0 && (
        <>
          <h3>{t("score.sca")}</h3>
          <ul className="small">
            {sys.sca.map((p) => (
              <li key={p.id}>
                {p.name}: {t("score.scaResult", { score: p.score, pass: p.pass, fail: p.fail })}
              </li>
            ))}
          </ul>
        </>
      )}
      <h3>{t("score.trend")}</h3>
      <TrendChart snapshots={hist.data?.snapshots} label={sys.host} />
    </div>
  );
}

function CoverageNote({ c }: { c: ScoreCoverage }) {
  const { t } = useTranslation();
  const missing = (["wazuh", "sca", "kev", "epss", "eol", "images"] as const).filter((k) => !c[k] && (k === "wazuh" || c.wazuh || k === "images"));
  if (missing.length === 0 && !c.partial && !c.incomplete) return null;
  return (
    <div className={`${c.wazuh && !c.partial && !c.incomplete ? "banner-maint" : "banner-warn"} section`}>
      {!c.wazuh && <div>{t("score.coverage.noWazuh")}</div>}
      {c.partial && <div>{t("score.coverage.partial")}</div>}
      {c.incomplete && <div>{t("score.coverage.incomplete")}</div>}
      {missing.length > 0 && <div className="small">{t("score.coverage.missing", { list: missing.map((k) => t(`score.coverage.${k}`)).join(", ") })}</div>}
    </div>
  );
}

export function SecurityScorePage() {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const [tenant, setTenant] = useStoredState<string>("score.tenant", "");
  const fetchScore = useCallback(() => api.securityScore(tenant || undefined), [tenant]);
  const sc = usePoll(fetchScore, 300_000);
  const data = sc.data;
  const current = data?.tenant?.tenant ?? "";
  const fetchHistory = useCallback(() => (current ? api.securityScoreHistory(current) : Promise.resolve({ snapshots: [] })), [current]);
  const hist = usePoll(fetchHistory, 3_600_000);
  const fetchCompliance = useCallback(() => (current ? api.securityCompliance(current) : Promise.resolve(undefined)), [current]);
  const comp = usePoll(fetchCompliance, 300_000);
  const [open, setOpen] = useState<string | null>(null);
  const [framework, setFramework] = useStoredState<string>("score.framework", "cis-v8");
  const lang = i18n.resolvedLanguage?.startsWith("de") ? "de" : "en";
  // a stored tenant the user may no longer see (404): fall back to the first one
  useEffect(() => {
    if (sc.error && !sc.data && tenant) setTenant("");
  }, [sc.error, sc.data, tenant, setTenant]);

  if (sc.error && !data) {
    return (
      <section className="card section">
        <h2>{t("score.title")}</h2>
        <Empty>{errorText(sc.error)}</Empty>
      </section>
    );
  }
  const tn = data?.tenant;
  const fw = comp.data?.frameworks.find((f) => f.id === framework) ?? comp.data?.frameworks[0];

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{t("score.title")}</h1>
        {data && data.tenants.length > 1 && (
          <select value={current} onChange={(e) => setTenant(e.target.value)} aria-label={t("score.tenant")}>
            {data.tenants.map((x) => (
              <option key={x.tenant} value={x.tenant}>
                {x.tenant} ({x.score ?? "–"})
              </option>
            ))}
          </select>
        )}
        <span className="toolbar-spacer" />
        <a href="#/security" className="small">
          {t("score.toSecurity")}
        </a>
      </div>

      {data && data.tenants.length === 0 && <Empty>{t("score.noTenants")}</Empty>}
      {data?.coverage && <CoverageNote c={data.coverage} />}

      {tn && (
        <>
          <div className="grid-2 section">
            <section className="card">
              <div className="tiles">
                <Tile label={t("score.tenantScore", { tenant: tn.tenant })} value={tn.score ?? "–"} tone={tone(tn.score)} sub={t("score.systems", { count: tn.systems.length })} />
              </div>
              <h2>{t("score.why", { score: tn.score ?? "–" })}</h2>
              <p className="muted small">{t("score.whyHint")}</p>
              <DeductionTable list={tn.deductions} tenantLevel />
              <p className="muted small">{t("score.computedAt", { time: formatDateTime(i18n.resolvedLanguage, data.computedAt) })}</p>
            </section>
            <section className="card">
              <h2>{t("score.trend")}</h2>
              <TrendChart snapshots={hist.data?.snapshots} label={tn.tenant} />
              <details className="small">
                <summary>{t("score.formula")}</summary>
                <p className="muted">{t("score.formulaText", { epss: Math.round(data.epss * 100) })}</p>
                <table>
                  <thead>
                    <tr>
                      <th>{t("score.col.category")}</th>
                      <th>{t("score.col.per")}</th>
                      <th>{t("score.col.cap")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(data.weights).map(([cat, w]) => (
                      <tr key={cat}>
                        <td>{t(`score.catName.${cat}`)}</td>
                        <td className="num">{w.per}</td>
                        <td className="num">{w.cap}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            </section>
          </div>

          <section className="card section">
            <h2>{t("score.systemsTitle")}</h2>
            {tn.systems.length === 0 ? (
              <Empty>{t("score.noSystems")}</Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t("score.col.system")}</th>
                      <th>{t("score.col.score")}</th>
                      <th>{t("score.col.top")}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {tn.systems.map((s) => {
                      const k = s.host.toLowerCase();
                      const expanded = open === k;
                      return (
                        <Fragment key={k}>
                          <tr>
                            <td>{s.hostId ? <a href={`#/hosts/${s.hostId}`}>{s.host}</a> : s.host}</td>
                            <td>
                              <ScoreBadge score={s.score} />
                            </td>
                            <td className="small">
                              {s.deductions
                                .slice(0, 3)
                                .map((d) => `${t(`score.catName.${d.category}`)} −${d.points}`)
                                .join(" · ") || t("score.noDeductions")}
                            </td>
                            <td>
                              <button type="button" className="link-btn" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : k)}>
                                {expanded ? t("score.hide") : t("score.details")}
                              </button>
                            </td>
                          </tr>
                          {expanded && (
                            <tr>
                              <td colSpan={4}>
                                <SystemDetail tenant={tn.tenant} sys={s} />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card section">
            <div className="card-head">
              <h2>{t("score.compliance")}</h2>
              {comp.data && comp.data.frameworks.length > 1 && (
                <select value={fw?.id ?? ""} onChange={(e) => setFramework(e.target.value)} aria-label={t("score.framework")}>
                  {comp.data.frameworks.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
              )}
            </div>
            <p className="muted small">{t("score.complianceHint")}</p>
            {comp.error && <div className="banner-error">{errorText(comp.error)}</div>}
            {fw && (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t("score.col.control")}</th>
                      <th>{t("score.col.status")}</th>
                      <th>{t("score.col.data")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {fw.controls.map((c) => (
                      <tr key={c.id}>
                        <td>
                          <span className="num">{c.id}</span> {c.title[lang] ?? c.title.en}
                        </td>
                        <td>
                          <StatusBadge status={c.status} />
                        </td>
                        <td className="small">
                          {c.signals.length === 0
                            ? t("score.noSignals")
                            : c.signals.map((s, i) => (
                                <span key={s.id} className="nowrap">
                                  {i > 0 && " · "}
                                  {t(`score.signal.${s.id}`)} <StatusBadge status={s.status} count={s.count} />
                                </span>
                              ))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
