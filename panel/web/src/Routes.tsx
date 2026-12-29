import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import * as cal from "./calendar";
import { api, ApiError } from "./api";
import type { Domain, RouteCheck, RouteKind, RouteSpec, ServerInfo } from "./api";
import { describeError } from "./ops";
import { useApp } from "./store";
import { Card, Icon } from "./ui";

/** A way's name: `Cloudflare · cdn.example.com`, `Proxy · 127.0.0.1:1080`. */
export function routeName(t: (k: string, v?: Record<string, string | number>) => string, r: RouteSpec, domains: Domain[]): string {
  const kind = t(`route.${r.kind}`);
  if (r.domain) return `${kind} · ${domains.find((d) => d.id === r.domain)?.name ?? "?"}`;
  if (r.proxy) return `${kind} · ${proxyAddr(r.proxy)}`;
  if (r.host) return `${kind} · ${r.host}`;
  return kind;
}

/** A proxy's address without its user name and password. */
export const proxyAddr = (p: string) => p.replace(/^socks5h?:\/\//, "").replace(/^.*@/, "");

/** Whether `p` reads as socks5://[user:password@]host:port */
export const proxyOk = (p: string) => /^socks5h?:\/\/([^:@\s]+:[^@\s]*@)?[^:@\s/]+(:\d{1,5})$/.test(p.trim()) || /^socks5h?:\/\/([^:@\s]+:[^@\s]*@)?\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(p.trim());

/** The way a server's link came by now, as a short label for its card. */
export function viaLabel(t: (k: string, v?: Record<string, string | number>) => string, via: string | null | undefined): string {
  if (!via) return "";
  const kind = via.split(/[ /(]/)[0] as RouteKind;
  const rest = via.slice(kind.length).replace(/^\//, "").trim();
  return `${t(`route.${kind}`)}${rest ? ` ${rest}` : ""}`;
}

/** Whether an agent of this version follows a new list at once (an older one: after it is restarted). */
export function followsAtOnce(version: string | null | undefined): boolean {
  const [a = 0, b = 0, c = 0] = (version ?? "").split(/[.-]/).map(Number);
  return a > 2 || (a === 2 && (b > 9 || (b === 9 && c >= 3)));
}

/** What the panel keeps of the list shown: a proxy way only once it has a proxy. */
const kept = (list: RouteSpec[]) => list.filter((r) => r.kind !== "proxy" || !!r.proxy?.trim()).map((r) => (r.proxy ? { ...r, proxy: r.proxy.trim() } : r));

/**
 * A server's ways to the panel, in its Edit form: the order its agent tries them in, which are on, a proxy of
 * its own, and a check of each now. `direct` is drawn under the direct way (the address, port and protocol it
 * dials, which need a new code). `links` are the private links between the server and the panel's, by the panel's
 * address on each: the agent can also reach the panel across them.
 */
export function RoutesField({ server, directAt, direct, links }: { server: ServerInfo; directAt: string; direct: ReactNode; links: { name: string; addr: string }[] }) {
  const { t, toast } = useApp();
  // Every way the panel has, in the order the agent tries them; the proxy is one entry of it (empty until typed).
  const [list, setList] = useState<RouteSpec[] | null>(null);
  const [saved, setSaved] = useState("");
  const [domains, setDomains] = useState<Domain[]>([]);
  const [checks, setChecks] = useState<RouteCheck[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const names = new Map([[server.id, server.name]]);
  const err = (e: unknown) => (e instanceof ApiError ? describeError(t, e.code, names) : String(e));

  useEffect(() => {
    let alive = true;
    api
      .routes(server.id)
      .then((r) => {
        if (!alive) return;
        // The ways the server's list does not have are shown too, off, after it.
        const have = r.list;
        const all: RouteSpec[] = [
          ...have,
          ...(have.some((x) => x.kind === "direct") ? [] : [{ kind: "direct", on: false } as RouteSpec]),
          ...r.domains.filter((d) => !have.some((x) => x.domain === d.id)).map((d) => ({ kind: d.kind, on: false, domain: d.id }) as RouteSpec),
          ...(have.some((x) => x.kind === "proxy") ? [] : [{ kind: "proxy", on: false, proxy: "" } as RouteSpec]),
        ];
        setList(all);
        setSaved(JSON.stringify(kept(all)));
        setDomains(r.domains);
      })
      .catch((e) => alive && setError(err(e)));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [server.id]);

  const move = (i: number, by: number) => {
    if (!list || i + by < 0 || i + by >= list.length) return;
    const next = [...list];
    [next[i], next[i + by]] = [next[i + by], next[i]];
    setList(next);
  };
  const change = (i: number, to: Partial<RouteSpec>) => list && setList(list.map((r, k) => (k === i ? { ...r, ...to } : r)));
  const proxyBad = (r: RouteSpec) => r.kind === "proxy" && (r.on || !!r.proxy?.trim()) && !proxyOk(r.proxy ?? "");
  const anyOn = !!list?.some((r) => r.on);
  const dirty = !!list && JSON.stringify(kept(list)) !== saved;
  // The panel dials this one (reverse): its agent uses the list once it dials the panel again.
  const reverse = !!server.reverse;

  const check = async () => {
    setChecking(true);
    setError("");
    try {
      setChecks((await api.checkRoutes(server.id)).checks);
    } catch (e) {
      setError(err(e));
    }
    setChecking(false);
  };

  const save = async () => {
    if (!list) return;
    setBusy(true);
    setError("");
    let sent = false;
    try {
      const send = kept(list);
      sent = (await api.setRoutes(server.id, send)).sent;
      setSaved(JSON.stringify(send));
      setChecks(null);
      if (sent) toast(t("route.saved", { name: server.name }), "ok");
      else toast(t("route.savedLater", { name: server.name }));
    } catch (e) {
      setError(err(e));
    }
    setBusy(false);
    if (sent && !reverse) await check();
  };

  // A way's last check: the agent names ways as `cloudflare (cdn.example.com)`, `proxy (127.0.0.1:1080)`, `direct`.
  const shownChecks = server.online ? (checks ?? server.health?.route_checks ?? []) : [];
  const checkName = (r: RouteSpec) => (r.host ? `direct (${r.host})` : r.domain ? `${r.kind} (${domains.find((d) => d.id === r.domain)?.name})` : r.proxy ? `proxy (${proxyAddr(r.proxy)})` : r.kind);
  const via = server.online && !reverse ? (server.health?.via ?? "") : "";

  const linkOf = (r: RouteSpec) => links.find((l) => l.addr === r.host);
  const moreLinks = followsAtOnce(server.version) && !reverse ? links.filter((l) => !list?.some((r) => r.host === l.addr)) : [];
  // A way across a link goes right after the ones that are on: it is on itself.
  const addLink = (addr: string) => {
    if (!list) return;
    const at = list.reduce((n, r, i) => (r.on ? i + 1 : n), 0);
    setList([...list.slice(0, at), { kind: "direct", on: true, host: addr }, ...list.slice(at)]);
  };

  return (
    <div className="field">
      <span className="label">{t("route.button")}</span>
      <span className="help">{t("route.what")}</span>
      {!list && !error && <p className="muted small">{t("route.reading")}</p>}
      {list && (
        <ol className="route-list">
          {list.map((r, i) => {
            const label = checkName(r);
            const c = r.on ? shownChecks.find((x) => x.route === label) : undefined;
            const now = !!via && (via === label || via.startsWith(`${label}/`));
            const domain = r.domain ? domains.find((d) => d.id === r.domain) : undefined;
            const link = linkOf(r);
            const name = r.kind === "proxy" ? t("route.proxy") : link ? link.name : routeName(t, r, domains);
            return (
              <li key={`${r.kind}-${r.domain ?? r.host ?? ""}`} className={r.on ? "" : "off"} aria-current={now || undefined}>
                <div className="route-row">
                  <label className="check">
                    <input type="checkbox" checked={r.on} onChange={() => change(i, { on: !r.on })} />
                    <span>{name}</span>
                  </label>
                  {now && <span className="badge">{t("route.now")}</span>}
                  {c && (
                    <span className={`small ${c.ok ? "ok" : "err"}`} title={c.error ?? ""}>
                      {c.ok ? t("route.works", { ms: c.ms ?? 0 }) : t("route.fails")}
                    </span>
                  )}
                  <span className="grow" />
                  <button className="btn btn-quiet btn-sm" type="button" aria-label={`${t("route.up")}: ${name}`} disabled={i === 0} onClick={() => move(i, -1)}>
                    ↑
                  </button>
                  <button className="btn btn-quiet btn-sm" type="button" aria-label={`${t("route.down")}: ${name}`} disabled={i === list.length - 1} onClick={() => move(i, 1)}>
                    ↓
                  </button>
                </div>
                {r.host && (
                  <div className="route-more">
                    <span className="help">
                      {t("route.linkAt")} <code dir="ltr">{r.host}</code>
                    </span>
                  </div>
                )}
                {r.kind === "direct" && !r.host && (
                  <div className="route-more">
                    <span className="help">{directAt}</span>
                    {direct}
                  </div>
                )}
                {domain && (
                  <div className="route-more">
                    <span className="help">
                      {t("route.cdnAt")} <code dir="ltr">{(domain.clean_ip || domain.name) + ":" + domain.port}</code>
                    </span>
                  </div>
                )}
                {r.kind === "proxy" && (r.on || !!r.proxy) && (
                  <div className="route-more">
                    <input
                      className="text mono"
                      dir="ltr"
                      aria-label={t("route.proxy")}
                      placeholder="socks5://127.0.0.1:10808"
                      value={r.proxy ?? ""}
                      onChange={(e) => change(i, { proxy: e.target.value })}
                    />
                    <span className="help">{t("route.proxyHelp")}</span>
                    {proxyBad(r) && <span className="err">{t("route.proxyBad")}</span>}
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
      {list && moreLinks.length > 0 && (
        <>
          <span className="help">{t("route.addLink")}</span>
          <div className="addr-picks" role="group" aria-label={t("route.addLink")}>
            {moreLinks.map((l) => (
              <button key={l.addr} type="button" className="addr-pick" onClick={() => addLink(l.addr)}>
                <span>+ {l.name}</span>
                <code dir="ltr">{l.addr}</code>
              </button>
            ))}
          </div>
        </>
      )}
      {list && !anyOn && <span className="err">{t("route.noneOn")}</span>}
      {list && domains.length === 0 && <span className="help">{t("route.noDomains")}</span>}
      {error && (
        <span className="err" role="alert">
          {error}
        </span>
      )}
      {dirty && server.online && !followsAtOnce(server.version) && <span className="help">{t("route.oldAgent", { v: server.version ?? "?" })}</span>}
      {list && (
        <div className="route-acts">
          <button className="btn btn-primary btn-sm" type="button" disabled={!dirty || !anyOn || busy || list.some(proxyBad)} onClick={() => void save()}>
            {t("route.save")}
          </button>
          {!reverse && (
            <button className="btn btn-ghost btn-sm" type="button" disabled={!server.online || checking || busy || dirty} onClick={() => void check()}>
              <Icon name="refresh" size={16} />
              {checking ? t("route.checking") : t("route.check")}
            </button>
          )}
          {dirty && <span className="help">{t("route.unsaved")}</span>}
        </div>
      )}
      {!server.online && <span className="help">{t("route.local")}</span>}
    </div>
  );
}

/** Settings: the panel's domains on CDNs, a certificate for each, and how to point them at the panel. */
/** Days left on a certificate that ends at `until` (Unix seconds): negative once it has ended. */
export function certDaysLeft(until: number, now = Date.now()): number {
  return Math.floor((until * 1000 - now) / 86_400_000);
}

/** A domain's certificate: until when, how many days are left (coloured as it nears its end), and a button that asks for it again. */
function CertCell({ d, busy, onGet }: { d: Domain; busy: string; onGet: () => void }) {
  const { t, lang, digitsOf, num } = useApp();
  const getting = busy === `cert-${d.id}`;
  if (!d.cert) {
    return (
      <button className="btn btn-quiet btn-sm" type="button" disabled={!!busy} onClick={onGet}>
        {getting ? t("dom.certGetting") : t("dom.certGet")}
      </button>
    );
  }
  let line = <span className="ok">{t("dom.certYes")}</span>;
  if (d.cert_until) {
    const days = certDaysLeft(d.cert_until);
    const kind: cal.CalendarKind = lang === "fa" ? "jalali" : "gregorian";
    const { y, m, d: day } = cal.dateOf(kind, Math.floor(d.cert_until / 86400));
    const month = cal.MONTHS[kind][lang][m - 1];
    const date = digitsOf(lang === "fa" ? `${day} ${month} ${y}` : `${month} ${day}, ${y}`);
    const cls = days < 0 ? "err" : days <= 14 ? "warn-text" : "ok";
    line = (
      <span className={cls} title={t("dom.certRenewsItself")}>
        {days < 0 ? t("dom.certEnded", { date }) : t("dom.certUntil", { date, days: num(days) })}
      </span>
    );
  }
  return (
    <div className="dom-cert">
      {line}
      <button className="linklike small" type="button" disabled={!!busy} onClick={onGet} title={t("dom.certRenewWhy")}>
        <Icon name="refresh" size={14} />
        {getting ? t("dom.certGetting") : t("dom.certRenew")}
      </button>
    </div>
  );
}

export function DomainsCard() {
  const { t, toast } = useApp();
  const [domains, setDomains] = useState<Domain[] | null>(null);
  const [cdnPort, setCdnPort] = useState(2053);
  const [cfPorts, setCfPorts] = useState<number[]>([443, 2053, 2083, 2087, 2096, 8443]);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"cloudflare" | "arvan">("cloudflare");
  const [cleanIp, setCleanIp] = useState("");
  const [port, setPort] = useState("2053");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const load = () =>
    api
      .domains()
      .then((r) => {
        setDomains(r.domains);
        setCdnPort(r.cdn_port);
        setCfPorts(r.cloudflare_ports);
      })
      .catch((e) => setError(e instanceof ApiError ? describeError(t, e.code) : String(e)));
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const portNum = Number(port);
  const portOk = Number.isInteger(portNum) && portNum > 0 && portNum < 65536 && (kind !== "cloudflare" || cfPorts.includes(portNum));

  const add = async () => {
    setBusy("add");
    setError("");
    try {
      await api.addDomain(name.trim(), kind, cleanIp.trim(), portNum);
      setName("");
      setCleanIp("");
      toast(t("dom.added"), "ok");
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? describeError(t, e.code) : String(e));
    }
    setBusy("");
  };
  const remove = async (d: Domain) => {
    setBusy(d.id);
    try {
      await api.deleteDomain(d.id);
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? describeError(t, e.code) : String(e));
    }
    setBusy("");
  };
  const cert = async (d: Domain) => {
    setBusy(`cert-${d.id}`);
    setError("");
    try {
      const r = await api.domainCert(d.id);
      if (r.ok) toast(t("dom.certDone", { name: d.name }), "ok");
      else setError(t("dom.certFailed", { name: d.name, why: r.error ?? "" }));
      await load();
    } catch (e) {
      setError(e instanceof ApiError ? describeError(t, e.code) : String(e));
    }
    setBusy("");
  };

  return (
    <Card title={t("dom.title")} sub={t("dom.sub", { port: cdnPort })}>
      <p className="muted small">{t("dom.what", { port: cdnPort })}</p>
      {domains && domains.length > 0 && (
        <table className="plain-table small">
          <thead>
            <tr>
              <th>{t("dom.name")}</th>
              <th>{t("dom.kind")}</th>
              <th>{t("dom.dial")}</th>
              <th>{t("dom.cert")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {domains.map((d) => (
              <tr key={d.id}>
                <td className="mono" dir="ltr">
                  {d.name}
                </td>
                <td>{t(`route.${d.kind}`)}</td>
                <td className="mono" dir="ltr">
                  {(d.clean_ip || d.name) + ":" + d.port}
                </td>
                <td>
                  <CertCell d={d} busy={busy} onGet={() => void cert(d)} />
                </td>
                <td>
                  <button className="btn btn-quiet btn-sm" type="button" aria-label={t("dom.delete", { name: d.name })} disabled={!!busy} onClick={() => void remove(d)}>
                    <Icon name="trash" size={16} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="dom-add">
        <div className="field">
          <label htmlFor="dom-name">{t("dom.name")}</label>
          <input className="text mono" id="dom-name" dir="ltr" placeholder="kariz.example.com" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="dom-kind">{t("dom.kind")}</label>
          <select
            className="text"
            id="dom-kind"
            value={kind}
            onChange={(e) => {
              const k = e.target.value as "cloudflare" | "arvan";
              setKind(k);
              if (k === "cloudflare" && !cfPorts.includes(Number(port))) setPort(String(cdnPort));
            }}
          >
            <option value="cloudflare">{t("route.cloudflare")}</option>
            <option value="arvan">{t("route.arvan")}</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="dom-port">{t("dom.port")}</label>
          <input className="text mono" id="dom-port" dir="ltr" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
          {!portOk && <span className="err">{t(kind === "cloudflare" ? "dom.portCf" : "dom.portBad", { list: cfPorts.join(", ") })}</span>}
        </div>
        <div className="field">
          <label htmlFor="dom-ip">{t("dom.cleanIp")}</label>
          <input className="text mono" id="dom-ip" dir="ltr" placeholder={t("dom.cleanIpPh")} value={cleanIp} onChange={(e) => setCleanIp(e.target.value)} />
        </div>
        <button className="btn btn-primary btn-sm" type="button" disabled={!name.trim() || !portOk || busy === "add"} onClick={() => void add()}>
          {t("dom.add")}
        </button>
      </div>
      <p className="help small">{t(kind === "cloudflare" ? "dom.howCf" : "dom.howAr", { port: cdnPort })}</p>
      {error && <p className="err small">{error}</p>}
    </Card>
  );
}
