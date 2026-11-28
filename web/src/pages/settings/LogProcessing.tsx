// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type LogProcInput, type LogProcRule, type LogProcSample, type LogProcSpec, type MaskPreset } from "../../api";
import { ErrorBanner, Field, useAction } from "../../ui";

const PRESETS: MaskPreset[] = ["email", "ipv4", "ipv6", "iban", "secret", "custom"];

const list = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

/** "status, path=req.path" ↔ [{name: status, key: status}, {name: path, key: req.path}] */
function parseFields(s: string) {
  return list(s).map((f) => {
    const [name, key] = f.split("=").map((x) => x.trim());
    return { name, key: key || name };
  });
}
function fieldsText(fields: { name: string; key: string }[] = []) {
  return fields.map((f) => (f.key && f.key !== f.name ? `${f.name}=${f.key}` : f.name)).join(", ");
}

export function LogProcessingSettings() {
  const { t } = useTranslation();
  const [rules, setRules] = useState<LogProcRule[]>([]);
  const [sources, setSources] = useState<string[]>([]);
  const [editing, setEditing] = useState<LogProcRule | LogProcInput>();
  const load = useAction();

  const reload = () =>
    void load.run(async () => {
      const r = await api.logProcessing();
      setRules(r.rules);
      setSources(r.sources);
    });
  useEffect(reload, []);

  return (
    <section className="card">
      <h2>{t("settings.logProcessing.title")}</h2>
      <p className="muted small">{t("settings.logProcessing.intro")}</p>
      <p className="muted small">{t("settings.logProcessing.notes")}</p>
      <ErrorBanner text={load.error} />
      {rules.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.rules.rule")}</th>
                <th>{t("settings.logProcessing.action")}</th>
                <th>{t("settings.logProcessing.scope")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className={r.enabled ? undefined : "row-muted"}>
                  <td className="strong wrap">{r.name}</td>
                  <td className="small wrap">
                    <ActionText spec={r.spec} />
                  </td>
                  <td className="small wrap">
                    <ScopeText spec={r.spec} />
                  </td>
                  <td className="actions">
                    <button type="button" className="btn btn-small" onClick={() => setEditing(r)}>
                      {t("common.edit")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-small btn-danger"
                      onClick={() => {
                        if (window.confirm(t("settings.logProcessing.confirmDelete", { name: r.name }))) void load.run(() => api.deleteLogProcessing(r.id)).then(reload);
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
      ) : (
        !load.busy && <p className="muted small">{t("settings.logProcessing.empty")}</p>
      )}
      {editing ? (
        <RuleForm
          key={"id" in editing ? editing.id : "new"}
          initial={editing}
          sources={sources}
          onDone={() => {
            setEditing(undefined);
            reload();
          }}
        />
      ) : (
        <div className="row add-row">
          <button
            type="button"
            className="btn"
            onClick={() => setEditing({ name: "", enabled: true, spec: { scope: {}, action: "mask", mask: { preset: "email", mode: "hash" } } })}
          >
            {t("settings.logProcessing.add")}
          </button>
        </div>
      )}
    </section>
  );
}

function ActionText({ spec }: { spec: LogProcSpec }) {
  const { t } = useTranslation();
  if (spec.action === "mask" && spec.mask) {
    const what = spec.mask.preset === "custom" ? <code>{spec.mask.pattern}</code> : t(`settings.logProcessing.presets.${spec.mask.preset}`);
    return (
      <>
        {t("settings.logProcessing.actions.mask")}: {what}
        {spec.mask.mode === "hash" && <> <span className="badge badge-off">{t("settings.logProcessing.pseudonym")}</span></>}
      </>
    );
  }
  const e = spec.extract;
  return (
    <>
      {t("settings.logProcessing.actions.extract")}: <code className="wrap">{e?.format === "regex" ? e.pattern : fieldsText(e?.fields)}</code>
    </>
  );
}

function ScopeText({ spec }: { spec: LogProcSpec }) {
  const { t } = useTranslation();
  const s = spec.scope;
  const parts: string[] = [];
  if (s.tenants?.length) parts.push(`${t("settings.logProcessing.tenants")}: ${s.tenants.join(", ")}`);
  if (s.hosts?.length) parts.push(`${t("settings.logProcessing.hosts")}: ${s.hosts.join(", ")}`);
  if (s.sources?.length) parts.push(s.sources.map((x) => t(`settings.logProcessing.source.${x}`)).join(", "));
  return <>{parts.length ? parts.join(" · ") : t("settings.logProcessing.all")}</>;
}

function RuleForm(props: { initial: LogProcRule | LogProcInput; sources: string[]; onDone: () => void }) {
  const { t } = useTranslation();
  const init = props.initial;
  const sp = init.spec;
  const [name, setName] = useState(init.name);
  const [enabled, setEnabled] = useState(init.enabled);
  const [action, setAction] = useState(sp.action);
  const [preset, setPreset] = useState<MaskPreset>(sp.mask?.preset ?? "email");
  const [maskPattern, setMaskPattern] = useState(sp.mask?.pattern ?? "");
  const [mode, setMode] = useState(sp.mask?.mode ?? "hash");
  const [format, setFormat] = useState(sp.extract?.format ?? "regex");
  const [regex, setRegex] = useState(sp.extract?.format === "regex" ? (sp.extract.pattern ?? "") : "");
  const [fields, setFields] = useState(fieldsText(sp.extract?.fields));
  const [tenants, setTenants] = useState((sp.scope.tenants ?? []).join(", "));
  const [hosts, setHosts] = useState((sp.scope.hosts ?? []).join(", "));
  const [sources, setSources] = useState<string[]>(sp.scope.sources ?? []);
  const [lines, setLines] = useState("");
  const [result, setResult] = useState<{ fromLogs: boolean; samples: LogProcSample[] }>();
  const save = useAction();
  const test = useAction();

  const input = (): LogProcInput => ({
    name,
    enabled,
    spec: {
      scope: { tenants: list(tenants), hosts: list(hosts), sources },
      action,
      ...(action === "mask"
        ? { mask: { preset, mode: preset === "secret" ? "redact" : mode, pattern: preset === "custom" ? maskPattern : undefined } }
        : { extract: format === "regex" ? { format, pattern: regex } : { format, fields: parseFields(fields) } }),
    },
  });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await save.run(() => ("id" in init ? api.updateLogProcessing(init.id, input()) : api.createLogProcessing(input())));
    if (ok) props.onDone();
  };
  const runTest = () => {
    setResult(undefined);
    void test.run(async () => setResult(await api.testLogProcessing({ ...input(), lines: lines.split("\n").filter((l) => l.trim()) })));
  };
  const err = (...fs: string[]) => {
    for (const f of fs) {
      if (save.field === f) return save.error;
      if (test.field === f) return test.error;
    }
    return undefined;
  };
  const L = (k: string) => t(`settings.logProcessing.${k}`);

  return (
    <form className="form channel-form" onSubmit={submit}>
      <h3>{"id" in init ? t("settings.logProcessing.editTitle", { name: init.name }) : L("newTitle")}</h3>
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <Field label={t("settings.notifications.name")} error={err("name")}>
          <input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder={L("namePlaceholder")} />
        </Field>
        <Field label={L("action")} error={err("spec.action")}>
          <select value={action} onChange={(e) => setAction(e.target.value as LogProcSpec["action"])}>
            {(["mask", "extract"] as const).map((a) => (
              <option key={a} value={a}>
                {L(`actions.${a}`)}
              </option>
            ))}
          </select>
        </Field>
        {action === "mask" ? (
          <>
            <Field label={L("preset")} error={err("spec.mask.preset")}>
              <select value={preset} onChange={(e) => setPreset(e.target.value as MaskPreset)}>
                {PRESETS.map((p) => (
                  <option key={p} value={p}>
                    {L(`presets.${p}`)}
                  </option>
                ))}
              </select>
            </Field>
            {preset === "custom" && (
              <Field label={L("pattern")} hint={L("maskPatternHint")} error={err("spec.mask.pattern")}>
                <input required value={maskPattern} onChange={(e) => setMaskPattern(e.target.value)} placeholder="KD-\d{6}" />
              </Field>
            )}
            <Field label={L("mode")} hint={preset === "secret" ? L("secretRedactOnly") : L("modeHint")} error={err("spec.mask.mode")}>
              <select value={preset === "secret" ? "redact" : mode} disabled={preset === "secret"} onChange={(e) => setMode(e.target.value as "redact" | "hash")}>
                {(["redact", "hash"] as const).map((m) => (
                  <option key={m} value={m}>
                    {L(`modes.${m}`)}
                  </option>
                ))}
              </select>
            </Field>
          </>
        ) : (
          <>
            <Field label={L("format")} error={err("spec.extract.format")}>
              <select value={format} onChange={(e) => setFormat(e.target.value as "logfmt" | "regex")}>
                {(["regex", "logfmt"] as const).map((f) => (
                  <option key={f} value={f}>
                    {L(`formats.${f}`)}
                  </option>
                ))}
              </select>
            </Field>
            {format === "regex" ? (
              <Field label={L("pattern")} hint={L("regexHint")} error={err("spec.extract.pattern")}>
                <input required value={regex} onChange={(e) => setRegex(e.target.value)} placeholder="took (?P<duration_ms>\d+)ms" />
              </Field>
            ) : (
              <Field label={L("fields")} hint={L("fieldsHint")} error={err("spec.extract.fields")}>
                <input required value={fields} onChange={(e) => setFields(e.target.value)} placeholder="status, path=req.path" />
              </Field>
            )}
          </>
        )}
        <Field label={L("tenants")} hint={L("listHint")} error={err("spec.scope")}>
          <input value={tenants} onChange={(e) => setTenants(e.target.value)} />
        </Field>
        <Field label={L("hosts")} hint={L("listHint")}>
          <input value={hosts} onChange={(e) => setHosts(e.target.value)} />
        </Field>
      </div>
      <div className="row">
        <span className="field-label">{L("sources")}:</span>
        {props.sources.map((s) => (
          <label key={s} className="check">
            <input type="checkbox" checked={sources.includes(s)} onChange={(e) => setSources(e.target.checked ? [...sources, s] : sources.filter((x) => x !== s))} />
            {L(`source.${s}`)}
          </label>
        ))}
        <span className="muted small">{L("sourcesHint")}</span>
      </div>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.rules.active")}
      </label>

      <div className="log-rule-test log-proc-test">
        <Field label={L("testLines")} hint={L("testLinesHint")} error={err("lines")}>
          <textarea value={lines} onChange={(e) => setLines(e.target.value)} spellCheck={false} />
        </Field>
        <button type="button" className="btn" disabled={test.busy} onClick={runTest}>
          {L("test")}
        </button>
        {test.error && !test.field?.startsWith("spec") && test.field !== "lines" && test.field !== "name" && <ErrorBanner text={test.error} />}
        {result &&
          (result.samples.length === 0 ? (
            <p className="muted small">{L("noSamples")}</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    {result.fromLogs && <th>{t("logs.facet.host")}</th>}
                    <th>{L("before")}</th>
                    <th>{L("after")}</th>
                    <th>{L("fields")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.samples.map((s, i) => (
                    <tr key={i}>
                      {result.fromLogs && (
                        <td className="small nowrap">
                          {s.host || "–"}
                          <div className="muted">{s.source && L(`source.${s.source}`)}</div>
                        </td>
                      )}
                      <td className="log-sample">{s.before}</td>
                      <td className={s.after !== s.before ? "log-sample changed" : "log-sample muted"}>{s.after !== s.before ? s.after : L("unchanged")}</td>
                      <td className="log-sample">
                        {Object.entries(s.fields).map(([k, v]) => (
                          <div key={k}>
                            <strong>{k}</strong>={v}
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
