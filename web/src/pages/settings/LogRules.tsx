// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type LogClass, type LogMatch, type LogRule, type LogRuleInput, type Severity } from "../../api";
import { splitRoute, useRoute } from "../../router";
import { ErrorBanner, Field, useAction } from "../../ui";

const SEVERITIES: Severity[] = ["info", "warning", "critical"];
const CLASSES: LogClass[] = ["error", "warning", "info"];
const WINDOWS = [1, 5, 10, 15, 30, 60, 240, 1440];

const list = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

/** A log rule prefilled from the log explorer (#/settings/rules?logrule=new&q=…&host=…). */
function fromParams(p: URLSearchParams): LogRuleInput | undefined {
  if (p.get("logrule") !== "new") return undefined;
  return {
    name: "",
    filter: {
      text: p.get("q") ?? "",
      tenants: p.getAll("tenant"),
      hosts: p.getAll("host"),
      sources: p.getAll("source"),
      levels: p.getAll("level").filter((l): l is LogClass => (CLASSES as string[]).includes(l)),
    },
    threshold: 1,
    windowMinutes: 5,
    severity: "warning",
    enabled: true,
  };
}

export function LogRulesCard() {
  const { t } = useTranslation();
  const route = useRoute();
  const [rules, setRules] = useState<LogRule[]>([]);
  const [editing, setEditing] = useState<LogRule | LogRuleInput | undefined>(() => fromParams(splitRoute(route).params));
  const load = useAction();

  const reload = () => void load.run(async () => setRules((await api.logRules()).rules));
  useEffect(reload, []);

  const windowText = (m: number) => (m < 60 ? t("settings.notifications.minutes", { n: m }) : t("settings.notifications.hours", { count: m / 60 }));

  return (
    <section className="card" id="log-rules">
      <h2>{t("settings.logRules.title")}</h2>
      <p className="muted small">{t("settings.logRules.intro")}</p>
      <ErrorBanner text={load.error} />
      {rules.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.rules.rule")}</th>
                <th>{t("settings.logRules.search")}</th>
                <th>{t("settings.logRules.condition")}</th>
                <th>{t("alerts.severity")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className={r.enabled ? undefined : "row-muted"}>
                  <td className="strong wrap">{r.name}</td>
                  <td className="small wrap">
                    <FilterText rule={r} />
                  </td>
                  <td className="small">{t("settings.logRules.conditionText", { count: r.threshold, window: windowText(r.windowMinutes) })}</td>
                  <td>{t(`severity.${r.severity}`)}</td>
                  <td className="actions">
                    <button type="button" className="btn btn-small" onClick={() => setEditing(r)}>
                      {t("common.edit")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-small btn-danger"
                      onClick={() => {
                        if (window.confirm(t("settings.logRules.confirmDelete", { name: r.name }))) void load.run(() => api.deleteLogRule(r.id)).then(reload);
                      }}
                    >
                      {t("common.delete")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing ? (
        <LogRuleForm
          key={"id" in editing ? editing.id : "new"}
          initial={editing}
          windowText={windowText}
          onDone={() => {
            setEditing(undefined);
            if (window.location.hash.includes("logrule=")) window.history.replaceState(null, "", "#/settings/rules");
            reload();
          }}
        />
      ) : (
        <div className="row add-row">
          <button
            type="button"
            className="btn"
            onClick={() => setEditing({ name: "", filter: { text: "", levels: ["error"] }, threshold: 5, windowMinutes: 5, severity: "warning", enabled: true })}
          >
            {t("settings.logRules.add")}
          </button>
          <span className="muted small">{t("settings.logRules.addHint")}</span>
        </div>
      )}
    </section>
  );
}

function FilterText({ rule }: { rule: LogRuleInput }) {
  const { t } = useTranslation();
  const f = rule.filter;
  const parts: string[] = [];
  if (f.text) parts.push(f.text);
  if (f.levels?.length) parts.push(f.levels.map((l) => t(`logs.class.${l}`)).join("/"));
  if (f.hosts?.length) parts.push(`${t("logs.facet.host")}: ${f.hosts.join(", ")}`);
  if (f.sources?.length) parts.push(`${t("logs.facet.source")}: ${f.sources.join(", ")}`);
  if (f.tenants?.length) parts.push(`${t("logs.facet.tenant")}: ${f.tenants.join(", ")}`);
  return <code className="wrap">{parts.join(" · ")}</code>;
}

function LogRuleForm(props: { initial: LogRule | LogRuleInput; windowText: (m: number) => string; onDone: () => void }) {
  const { t } = useTranslation();
  const init = props.initial;
  const [name, setName] = useState(init.name);
  const [text, setText] = useState(init.filter.text ?? "");
  const [levels, setLevels] = useState<LogClass[]>(init.filter.levels ?? []);
  const [hosts, setHosts] = useState((init.filter.hosts ?? []).join(", "));
  const [sources, setSources] = useState((init.filter.sources ?? []).join(", "));
  const [tenants, setTenants] = useState((init.filter.tenants ?? []).join(", "));
  const [threshold, setThreshold] = useState(String(init.threshold));
  const [windowMinutes, setWindowMinutes] = useState(init.windowMinutes);
  const [severity, setSeverity] = useState<Severity>(init.severity);
  const [enabled, setEnabled] = useState(init.enabled);
  const [result, setResult] = useState<LogMatch[]>();
  const save = useAction();
  const test = useAction();

  const input = (): LogRuleInput => ({
    name,
    filter: { text, levels, hosts: list(hosts), sources: list(sources), tenants: list(tenants) },
    threshold: Number(threshold),
    windowMinutes,
    severity,
    enabled,
  });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await save.run(() => ("id" in init ? api.updateLogRule(init.id, input()) : api.createLogRule(input())));
    if (ok) props.onDone();
  };
  const runTest = () => {
    setResult(undefined);
    void test.run(async () => setResult((await api.testLogRule(input())).matches));
  };
  const err = (f: string) => (save.field === f ? save.error : test.field === f ? test.error : undefined);

  return (
    <form className="form channel-form" onSubmit={submit}>
      <h3>{"id" in init ? t("settings.logRules.editTitle", { name: init.name }) : t("settings.logRules.newTitle")}</h3>
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <Field label={t("settings.notifications.name")} error={err("name")}>
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder={t("settings.logRules.namePlaceholder")} />
        </Field>
        <Field label={t("settings.logRules.text")} hint={t("logs.syntaxHelp")} error={err("filter.text") ?? err("filter")}>
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder={'"failed password"'} />
        </Field>
        <Field label={t("settings.logRules.hosts")} hint={t("settings.logRules.listHint")}>
          <input value={hosts} onChange={(e) => setHosts(e.target.value)} />
        </Field>
        <Field label={t("settings.logRules.sources")} hint={t("settings.logRules.listHint")}>
          <input value={sources} onChange={(e) => setSources(e.target.value)} placeholder="journal, syslog, eventlog" />
        </Field>
        <Field label={t("settings.logRules.tenants")} hint={t("settings.logRules.tenantsHint")}>
          <input value={tenants} onChange={(e) => setTenants(e.target.value)} />
        </Field>
        <Field label={t("settings.logRules.threshold")} error={err("threshold")}>
          <input type="number" required min={1} max={1000000} value={threshold} onChange={(e) => setThreshold(e.target.value)} />
        </Field>
        <Field label={t("settings.logRules.window")} error={err("windowMinutes")}>
          <select value={windowMinutes} onChange={(e) => setWindowMinutes(Number(e.target.value))}>
            {[...new Set([...WINDOWS, windowMinutes])]
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {props.windowText(m)}
                </option>
              ))}
          </select>
        </Field>
        <Field label={t("alerts.severity")} error={err("severity")}>
          <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {t(`severity.${s}`)}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="row">
        <span className="field-label">{t("logs.facet.level")}:</span>
        {CLASSES.map((c) => (
          <label key={c} className="check">
            <input type="checkbox" checked={levels.includes(c)} onChange={(e) => setLevels(e.target.checked ? [...levels, c] : levels.filter((x) => x !== c))} />
            {t(`logs.class.${c}`)}
          </label>
        ))}
        <span className="muted small">{t("settings.logRules.levelsHint")}</span>
      </div>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.rules.active")}
      </label>

      <div className="log-rule-test">
        <button type="button" className="btn" disabled={test.busy} onClick={runTest}>
          {t("settings.logRules.test")}
        </button>
        <span className="muted small">{t("settings.logRules.testHint", { window: props.windowText(windowMinutes) })}</span>
        {test.error && !test.field && <ErrorBanner text={test.error} />}
        {result &&
          (result.length === 0 ? (
            <p className="muted small">{t("settings.logRules.noMatches")}</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("logs.facet.host")}</th>
                    <th>{t("logs.facet.tenant")}</th>
                    <th>{t("settings.logRules.matches")}</th>
                    <th>{t("settings.logRules.latest")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.map((m) => (
                    <tr key={m.tenant + "|" + m.host}>
                      <td className="strong">{m.host || "–"}</td>
                      <td>{m.tenant || "–"}</td>
                      <td className="nowrap">
                        {m.count}{" "}
                        {m.fires ? <span className="badge badge-warn">{t("settings.logRules.wouldFire")}</span> : <span className="badge badge-off">{t("settings.logRules.belowThreshold")}</span>}
                      </td>
                      <td className="small wrap">
                        {(m.samples ?? []).map((s, i) => (
                          <div key={i} className="log-sample">
                            {s}
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </div>

      <div className="row">
        <button className="btn btn-primary" disabled={save.busy}>
          {t("common.save")}
        </button>
        <button type="button" className="btn" onClick={props.onDone}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
