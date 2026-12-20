import { useEffect, useState } from "react";
import * as cal from "./calendar";
import { api, ApiError } from "./api";
import type { Domain, RouteCheck, RouteKind, RouteSpec, ServerInfo } from "./api";
import { describeError } from "./ops";
import { useApp } from "./store";
import { Card, Dialog, Icon } from "./ui";

/** A way's name: `Cloudflare · cdn.example.com`, `Proxy · 127.0.0.1:1080`. */
export function routeName(t: (k: string, v?: Record<string, string | number>) => string, r: RouteSpec, domains: Domain[]): string {
  const kind = t(`route.${r.kind}`);
  if (r.domain) return `${kind} · ${domains.find((d) => d.id === r.domain)?.name ?? "?"}`;
  if (r.proxy) return `${kind} · ${proxyAddr(r.proxy)}`;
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

/**
 * A server's ways to the panel: the order its agent tries them in, which are on, a proxy of its own, a check of
 * each now, and the way its link came by.
 */
export function RoutesDialog({ server, onClose }: { server: ServerInfo; onClose: () => void }) {
  const { t, toast } = useApp();
  // The list in the order the agent tries it; the proxy is one entry of it.
  const [list, setList] = useState<RouteSpec[] | null>(null);
  const [domains, setDomains] = useState<Domain[]>([]);
  // What is typed for the proxy (it goes into the list once it reads as a proxy).
  const [proxy, setProxy] = useState("");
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
        // Every way the panel has is listed: the ones the server's list does not have, off, after it.
        const have = r.list;
        const more: RouteSpec[] = [
          ...(have.some((x) => x.kind === "direct") ? [] : [{ kind: "direct", on: false } as RouteSpec]),
          ...r.domains.filter((d) => !have.some((x) => x.domain === d.id)).map((d) => ({ kind: d.kind, on: false, domain: d.id }) as RouteSpec),
        ];
        setList([...have, ...more]);
        setDomains(r.domains);
        setProxy(have.find((x) => x.kind === "proxy")?.proxy ?? "");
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
  const toggle = (i: number) => list && setList(list.map((r, k) => (k === i ? { ...r, on: !r.on } : r)));
  const typeProxy = (v: string) => {
    setProxy(v);
    if (!list) return;
    const at = list.findIndex((x) => x.kind === "proxy");
    if (!v.trim()) setList(list.filter((x) => x.kind !== "proxy"));
    else if (proxyOk(v) && at >= 0) setList(list.map((x, k) => (k === at ? { ...x, proxy: v.trim() } : x)));
    else if (proxyOk(v)) setList([...list, { kind: "proxy", on: true, proxy: v.trim() }]);
  };
  const proxyBad = !!proxy.trim() && !proxyOk(proxy);
  const anyOn = !!list?.some((r) => r.on);

  const save = async () => {
    if (!list) return;
    setBusy(true);
    setError("");
    try {
      const r = await api.setRoutes(server.id, list);
      if (r.sent) toast(t("route.saved", { name: server.name }), "ok");
      else toast(t("route.savedLater", { name: server.name }));
      onClose();
    } catch (e) {
      setError(err(e));
    }
    setBusy(false);
  };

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

  // A way's last check: the agent names ways as `cloudflare (cdn.example.com)`, `proxy (127.0.0.1:1080)`, `direct`.
  const shownChecks = checks ?? server.health?.route_checks ?? [];
  const checkOf = (r: RouteSpec) => {
    const label = r.domain ? `${r.kind} (${domains.find((d) => d.id === r.domain)?.name})` : r.proxy ? `proxy (${proxyAddr(r.proxy)})` : r.kind;
    return shownChecks.find((c) => c.route === label);
  };

  return (
    <Dialog
      title={t("route.title", { name: server.name })}
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost btn-sm" type="button" onClick={onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-ghost btn-sm" type="button" disabled={!server.online || checking} onClick={() => void check()}>
            <Icon name="refresh" size={16} />
            {checking ? t("route.checking") : t("route.check")}
          </button>
          <button className="btn btn-primary btn-sm" type="button" disabled={!list || !anyOn || busy || proxyBad} onClick={() => void save()}>
            {t("route.save")}
          </button>
        </>
      }
    >
      <p className="muted small">{t("route.what")}</p>
      {server.health?.via && <p className="small">{t("route.via", { via: viaLabel(t, server.health.via) })}</p>}
      {!list && !error && <p className="muted small">{t("route.reading")}</p>}
      {list && (
        <ol className="route-list">
          {list.map((r, i) => {
            const c = checkOf(r);
            return (
              <li key={`${r.kind}-${r.domain ?? ""}`} className={r.on ? "" : "off"}>
                <label className="check">
                  <input type="checkbox" checked={r.on} onChange={() => toggle(i)} />
                  <span>{routeName(t, r, domains)}</span>
                </label>
                {c && (
                  <span className={`small ${c.ok ? "ok" : "err"}`} title={c.error ?? ""}>
                    {c.ok ? t("route.works", { ms: c.ms ?? 0 }) : t("route.fails")}
                  </span>
                )}
                <span className="grow" />
                <button className="btn btn-quiet btn-sm" type="button" aria-label={t("route.up")} disabled={i === 0} onClick={() => move(i, -1)}>
                  ↑
                </button>
                <button className="btn btn-quiet btn-sm" type="button" aria-label={t("route.down")} disabled={i === list.length - 1} onClick={() => move(i, 1)}>
                  ↓
                </button>
              </li>
            );
          })}
        </ol>
      )}
      {list && !anyOn && <p className="err small">{t("route.noneOn")}</p>}
      {list && domains.length === 0 && <p className="help small">{t("route.noDomains")}</p>}
      <div className="field">
        <label htmlFor="route-proxy">{t("route.proxy")}</label>
        <input className="text mono" id="route-proxy" dir="ltr" placeholder="socks5://127.0.0.1:10808" value={proxy} onChange={(e) => typeProxy(e.target.value)} />
        <span className="help">{t("route.proxyHelp")}</span>
        {proxyBad && <span className="err">{t("route.proxyBad")}</span>}
      </div>
      <p className="help small">{t("route.local")}</p>
      {error && <p className="err small">{error}</p>}
    </Dialog>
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
