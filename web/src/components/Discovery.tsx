// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type Agent, type Suggestion } from "../api";
import { ErrorBanner, useAction } from "../ui";

/** A random password for a new monitoring user (letters and digits only, so it fits into any connection string). */
function randomPassword() {
  const b = new Uint8Array(18);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** The one command that gives the agent read access to a database, and the connection that goes with it. */
function databaseSetup(s: Suggestion, os: string, pw: string): { command: string; dsn: string } {
  if (s.key === "postgres" && s.defaultDsn) {
    // peer authentication: the agent runs as OS user "alloy" and needs no password
    return { command: `sudo -u postgres psql -c "CREATE ROLE alloy LOGIN; GRANT pg_monitor TO alloy;"`, dsn: s.defaultDsn };
  }
  switch (s.key) {
    case "postgres":
      return {
        command: `psql -U postgres -c "CREATE ROLE ironwatch LOGIN PASSWORD '${pw}'; GRANT pg_monitor TO ironwatch;"`,
        dsn: `postgresql://ironwatch:${pw}@localhost:5432/postgres?sslmode=disable`,
      };
    case "mysql":
      return {
        command:
          (os === "windows" ? "mysql -u root -p -e " : "sudo mysql -e ") +
          `"CREATE USER IF NOT EXISTS 'ironwatch'@'localhost' IDENTIFIED BY '${pw}'; GRANT PROCESS, REPLICATION CLIENT, SELECT ON *.* TO 'ironwatch'@'localhost';"`,
        dsn: `ironwatch:${pw}@tcp(localhost:3306)/`,
      };
    case "redis":
      // ACL user (Redis 6+) that may only read INFO; CONFIG REWRITE keeps it after a restart (with an aclfile: ACL SAVE)
      return {
        command: `redis-cli ACL SETUSER ironwatch on ">${pw}" -@all +@connection +info +latency && redis-cli CONFIG REWRITE`,
        dsn: `redis://ironwatch:${pw}@localhost:6379`,
      };
    case "mongodb":
      return {
        command: `mongosh admin --eval 'db.createUser({user: "ironwatch", pwd: "${pw}", roles: [{role: "clusterMonitor", db: "admin"}, {role: "read", db: "local"}]})'`,
        dsn: `mongodb://ironwatch:${pw}@localhost:27017/admin`,
      };
    default: // mssql
      return {
        command: `sqlcmd -E -Q "CREATE LOGIN ironwatch WITH PASSWORD='${pw}'; GRANT VIEW SERVER STATE TO ironwatch; GRANT VIEW ANY DEFINITION TO ironwatch;"`,
        dsn: `sqlserver://ironwatch:${pw}@localhost:1433`,
      };
  }
}

/**
 * Services the agents found on their systems that are not monitored yet, each with a button to monitor it.
 * With `host`, only that system (detail page); otherwise all agents (settings).
 */
export function DiscoveryCard({ host }: { host?: { tenant: string; host: string } }) {
  const { t } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const load = useAction();
  const reload = () => void load.run(async () => setAgents((await api.agents()).agents));
  useEffect(reload, []);

  const rows = agents
    .filter((a) => !host || (a.tenant === host.tenant && a.agentId.toLowerCase() === host.host.toLowerCase()))
    .flatMap((a) => (a.suggestions ?? []).map((s) => ({ agent: a, s })));
  if (rows.length === 0) return load.error && !host ? <ErrorBanner text={load.error} /> : null;

  return (
    <section className="card discovery">
      <h2>{t("discovery.title")}</h2>
      <p className="muted small">{t("discovery.intro")}</p>
      <ErrorBanner text={load.error} />
      <div className="discovery-list">
        {rows.map(({ agent, s }) => (
          <SuggestionRow key={agent.id + s.key} agent={agent} s={s} showHost={!host} onDone={reload} />
        ))}
      </div>
    </section>
  );
}

function SuggestionRow({ agent, s, showHost, onDone }: { agent: Agent; s: Suggestion; showHost: boolean; onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAction();
  const [open, setOpen] = useState(false);
  const [pw] = useState(randomPassword);
  const setup = s.needsDsn ? databaseSetup(s, agent.os, pw) : undefined;
  const [dsn, setDsn] = useState(setup?.dsn ?? "");
  const [done, setDone] = useState(false);

  const monitor = async () => {
    const ok = await act.run(() => api.monitorService(agent.id, s.key, s.needsDsn ? dsn : undefined));
    if (ok) {
      setDone(true);
      window.setTimeout(onDone, 1500);
    }
  };

  return (
    <div className="discovery-row">
      <div className="discovery-head">
        <span className="strong">{t(`discovery.service.${s.key}`)}</span>
        {showHost && (
          <span className="muted small">
            {agent.agentId} · {agent.tenant}
          </span>
        )}
        <span className="muted small">{t(`discovery.what.${s.module}`)}</span>
        <span className="spacer" />
        {done ? (
          <span className="ok-text small">{t("discovery.done")}</span>
        ) : s.needsAccess ? (
          <button type="button" className="btn btn-small" onClick={() => setOpen(!open)}>
            {t("discovery.howTo")}
          </button>
        ) : s.needsDsn && !open ? (
          <button type="button" className="btn btn-small btn-primary" onClick={() => setOpen(true)}>
            {t("discovery.monitor")}…
          </button>
        ) : (
          <button type="button" className="btn btn-small btn-primary" disabled={act.busy} onClick={() => void monitor()}>
            {t("discovery.monitor")}
          </button>
        )}
      </div>
      {act.error && <ErrorBanner text={act.error} />}
      {open && s.needsAccess && (
        <div className="discovery-detail small">
          <p>{t("discovery.dockerAccess")}</p>
          <code className="block">IRONWATCH_DOCKER=1</code>
        </div>
      )}
      {open && setup && !done && (
        <div className="discovery-detail small">
          <p>{t(s.defaultDsn ? "discovery.dbPeer" : "discovery.dbUser")}</p>
          <code className="block">{setup.command}</code>
          {!s.defaultDsn && (
            <label className="field">
              <span className="field-label">{t("discovery.dsn")}</span>
              <input value={dsn} onChange={(e) => setDsn(e.target.value)} spellCheck={false} />
            </label>
          )}
          <div className="row">
            <button type="button" className="btn btn-primary" disabled={act.busy} onClick={() => void monitor()}>
              {t("discovery.monitorNow")}
            </button>
            <button type="button" className="btn" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
