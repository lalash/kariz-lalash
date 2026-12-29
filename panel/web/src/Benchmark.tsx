import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, LINK_KINDS, api, isPrivatePath, kindLabel, type LinkKind } from "./api";
import type { Bench, BenchCandidate, BenchScope, Link, ServerInfo } from "./api";
import { describeError, useOp } from "./ops";
import { useApp } from "./store";
import { Icon, useAgo } from "./ui";

/**
 * What using a benchmark result sets: the core transport, the direction, the network of a GRE or VXLAN path, and for a
 * path over the public addresses the address it dialed (an IPv6 one for the IPv6 path).
 */
export interface BenchChoice {
  transport: string;
  mode: "reverse" | "direct";
  network: string | null;
  path: "public" | "ipv6" | "gre" | "vxlan" | "ipip" | "fou" | "obfs" | "faketcp" | "awg";
  host: string | null;
  /** The server name a wss result was measured with. */
  sni: string | null;
}

export const choiceOf = (c: BenchCandidate): BenchChoice => ({
  transport: c.transport,
  mode: c.mode,
  network: isPrivatePath(c.path) ? c.network : null,
  path: c.path,
  host: isPrivatePath(c.path) ? null : c.host,
  sni: c.sni ?? null,
});

/** Whether a host is an IPv6 address (with or without brackets). */
export const isV6 = (host: string) => host.replace(/^\[|\]$/g, "").includes(":");

const LABELS: Record<string, string> = { tcpmux: "TCP", kcp: "KCP", ws: "WS", wss: "WSS", quic: "QUIC", paqet: "Paqet", gre: "Kernel" };

/** What the benchmark can try, by group: the directions, the transports (TCP-like, over UDP, raw, the kernel's) and the paths. */
const MODES = ["reverse", "direct"];
const TRANSPORT_GROUPS: { key: string; items: string[] }[] = [
  { key: "tcp", items: ["tcpmux", "ws", "wss"] },
  { key: "udp", items: ["kcp", "quic"] },
  { key: "raw", items: ["paqet"] },
  { key: "kernel", items: ["gre"] },
];
const TRANSPORTS = TRANSPORT_GROUPS.flatMap((g) => g.items);

/** The kinds of link the benchmark's button tries, one after another: the first is the lightest, the last passes the most filters. */
const LINK_TRIES: LinkKind[] = ["gre", "fou", "obfs"];
/** Why a link of one kind could not be made where another kind may: blocked on the way, or a server that cannot make it. */
const KIND_FAILED = /^(gre_blocked|fou_blocked|no_gre|no_fou|old_agent_kind)(:|$)/;

/** What is left out of a benchmark, kept in this browser: what is not listed is tried, so a new kind is tried too. */
interface Skipped {
  modes: string[];
  transports: string[];
  paths: string[];
}
const SCOPE_KEY = "kariz.bench.skip";
const NO_SKIP: Skipped = { modes: [], transports: [], paths: [] };

function loadSkipped(): Skipped {
  try {
    const v = JSON.parse(localStorage.getItem(SCOPE_KEY) ?? "null") as Partial<Skipped> | null;
    const list = (x: unknown) => (Array.isArray(x) ? x.filter((s): s is string => typeof s === "string") : []);
    return v ? { modes: list(v.modes), transports: list(v.transports), paths: list(v.paths) } : NO_SKIP;
  } catch {
    return NO_SKIP;
  }
}

/** The request's lists: only what is kept, or nothing (all) when nothing of a group is left out. */
function scopeOf(skip: Skipped, paths: string[]): BenchScope {
  const keep = (all: string[], off: string[]) => (off.some((x) => all.includes(x)) ? all.filter((x) => !off.includes(x)) : []);
  return { modes: keep(MODES, skip.modes), transports: keep(TRANSPORTS, skip.transports), paths: keep(paths, skip.paths) };
}

/**
 * Which directions, transports and paths a benchmark tries, as toggles in groups (as C-Tunnel's connection test lets
 * one pick whole families), with a few quick choices. `paths` are the ones this pair has: IPv4, IPv6 and the kinds
 * of private link between the two servers.
 */
function ScopePicker({ skip, paths, onChange }: { skip: Skipped; paths: string[]; onChange: (s: Skipped) => void }) {
  const { t } = useApp();
  const [open, setOpen] = useState(false);
  const on = (list: string[], x: string) => !list.includes(x);
  const flip = (field: keyof Skipped, x: string) =>
    onChange({ ...skip, [field]: skip[field].includes(x) ? skip[field].filter((y) => y !== x) : [...skip[field], x] });
  const setGroup = (field: keyof Skipped, items: string[], value: boolean) =>
    onChange({ ...skip, [field]: value ? skip[field].filter((y) => !items.includes(y)) : [...new Set([...skip[field], ...items])] });
  const scope = scopeOf(skip, paths);
  const count = (picked: string[] | undefined, all: string[]) => (picked?.length ? picked.length : all.length);
  const all = !scope.modes?.length && !scope.transports?.length && !scope.paths?.length;
  const empty = MODES.every((m) => !on(skip.modes, m)) || TRANSPORTS.every((x) => !on(skip.transports, x)) || paths.every((p) => !on(skip.paths, p));
  const summary = all
    ? t("bench.scope.all")
    : t("bench.scope.some", {
        modes: scope.modes?.length === 1 ? t(`bench.mode.${scope.modes[0]}`) : t("bench.scope.bothWays"),
        transports: String(count(scope.transports, TRANSPORTS)),
        paths: String(count(scope.paths, paths)),
      });
  const privatePaths = paths.filter(isPrivatePath);
  const quick: [string, Skipped][] = [
    ["all", NO_SKIP],
    ["direct", { ...NO_SKIP, modes: ["reverse"] }],
    ["reverse", { ...NO_SKIP, modes: ["direct"] }],
    ...(privatePaths.length ? ([["links", { ...NO_SKIP, paths: paths.filter((p) => !isPrivatePath(p)) }]] as [string, Skipped][]) : []),
    ...(privatePaths.length ? ([["kernel", { ...NO_SKIP, modes: ["reverse"], transports: TRANSPORTS.filter((x) => x !== "gre") }]] as [string, Skipped][]) : []),
  ];
  const chip = (field: keyof Skipped, x: string, label: string) => (
    <button key={x} type="button" className="chip bench-chip" aria-pressed={on(skip[field], x)} onClick={() => flip(field, x)}>
      {label}
    </button>
  );
  return (
    <div className="bench-scope">
      <button className="linklike small" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name="settings" size={14} />
        {t("bench.scope.title")}: <b>{summary}</b>
      </button>
      {open && (
        <div className="bench-scope-body">
          <div className="bench-scope-row" role="group" aria-label={t("bench.scope.quick")}>
            {quick.map(([k, s]) => (
              <button key={k} type="button" className="btn btn-sm btn-ghost" onClick={() => onChange(s)}>
                {t(`bench.scope.q.${k}`)}
              </button>
            ))}
          </div>
          <div className="bench-scope-row" role="group" aria-label={t("bench.scope.modes")}>
            <span className="small muted">{t("bench.scope.modes")}</span>
            {MODES.map((m) => chip("modes", m, t(`bench.mode.${m}`)))}
          </div>
          {TRANSPORT_GROUPS.map((g) => (
            <div key={g.key} className="bench-scope-row" role="group" aria-label={t(`bench.scope.g.${g.key}`)}>
              <label className="small muted bench-scope-group">
                <input
                  type="checkbox"
                  checked={g.items.every((x) => on(skip.transports, x))}
                  onChange={(e) => setGroup("transports", g.items, e.target.checked)}
                />
                {t(`bench.scope.g.${g.key}`)}
              </label>
              {g.items.map((x) => chip("transports", x, LABELS[x] ?? x))}
            </div>
          ))}
          <div className="bench-scope-row" role="group" aria-label={t("bench.scope.paths")}>
            <span className="small muted">{t("bench.scope.paths")}</span>
            {paths.map((p) => chip("paths", p, p === "public" ? "IPv4" : p === "ipv6" ? "IPv6" : kindLabel(p)))}
          </div>
          <p className="small muted">{t("bench.scope.note")}</p>
          {empty && <p className="err small">{t("bench.scope.empty")}</p>}
        </div>
      )}
    </div>
  );
}
/** A transport as the benchmark shows it. */
export const benchLabel = (transport: string) => LABELS[transport] ?? transport.toUpperCase();

/** A server name a wss test can send: a domain. */
const SNI = /^(?=.*[a-z])[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i;

/** About how long each stage takes, in seconds, for the time-left estimate (every candidate that gets through is measured for speed). */
const PROBE_SECONDS = 9;
const SPEED_SECONDS = 5.5;

type T = (k: string, v?: Record<string, string | number>) => string;

/** A failure in words: most are "no answer", which is what a filter or a firewall looks like. */
function reason(t: T, error: string | null, names: Map<string, string>): string {
  const e = (error ?? "").toLowerCase();
  if (e === "agent_old") return t("bench.err.old");
  if (e.startsWith("no_address:")) return t("bench.err.noAddr", { name: names.get(e.split(":")[1]) ?? e.split(":")[1] });
  if (e === "busy") return t("bench.err.agentBusy");
  if (e.includes("refused")) return t("bench.err.refused");
  if (e.includes("reset") || e.includes("broken pipe") || e.includes("closed")) return t("bench.err.reset");
  if (e.includes("nothing came back")) return t("bench.err.silent");
  if (e.includes("timed out") || e.includes("in time") || e.includes("nobody came") || e.includes("timeout")) return t("bench.err.timeout");
  if (e.includes("not connected")) return t("bench.err.offline");
  return error ?? t("bench.err.unknown");
}

const speedOf = (c: BenchCandidate) => (c.download_mbps != null && c.upload_mbps != null ? 0.7 * c.download_mbps + 0.3 * c.upload_mbps : null);
const tone = (score: number) => (score >= 80 ? "good" : score >= 60 ? "mid" : "low");

function ScoreRing({ score, size = 64 }: { score: number; size?: number }) {
  const { t, num } = useApp();
  const r = 30;
  const c = 2 * Math.PI * r;
  return (
    <div className={`score-ring ${tone(score)}`} style={{ width: size, height: size }} role="img" aria-label={t("bench.scoreOf", { n: num(score) })}>
      <svg viewBox="0 0 72 72" aria-hidden="true">
        <circle cx="36" cy="36" r={r} className="track" />
        <circle cx="36" cy="36" r={r} className="fill" strokeDasharray={`${(score / 100) * c} ${c}`} />
      </svg>
      <b className="num">{num(score)}</b>
    </div>
  );
}

/** The small marks of a candidate's path: IPv6, GRE or VXLAN, a server name. */
function PathTags({ c }: { c: BenchCandidate }) {
  return (
    <>
      {c.path === "ipv6" && <span className="tag via">IPv6</span>}
      {isPrivatePath(c.path) && <span className="tag via">{kindLabel(c.path)}</span>}
      {c.sni && (
        <span className="tag via" title={c.sni}>
          SNI
        </span>
      )}
    </>
  );
}

/**
 * The benchmark between two servers: which transport, in which direction, gets through best. Shows the last
 * result of the pair if there is one, runs a new one (about 20 seconds, followed live), and offers each result
 * with `onApply`. `isCurrent` marks the one the tunnel (or the wizard) has now. `sni` is a server name to try
 * wss with too (the tunnel's own); it can be typed before a run.
 */
export function BenchPanel({
  entry,
  exit,
  profile,
  port,
  servers,
  applyLabel,
  currentLabel,
  isCurrent,
  context,
  sni: sniGiven = "",
  onApply,
}: {
  entry: string;
  exit: string;
  profile: string;
  /** The port the tunnel would listen on: tried first, so a filter on it shows. 0: any. */
  port: number;
  servers: ServerInfo[];
  applyLabel: string;
  currentLabel: string;
  isCurrent?: (c: BenchCandidate) => boolean;
  /** Where it is: the wizard (the current one is what is picked there) or a tunnel's page (what it runs on). */
  context: "wizard" | "tunnel";
  sni?: string;
  onApply: (choice: BenchChoice, c: BenchCandidate) => void;
}) {
  const { t, num, digitsOf } = useApp();
  const ago = useAgo();
  const [bench, setBench] = useState<Bench | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now());
  const [showDetails, setShowDetails] = useState(false);
  const [sni, setSni] = useState(sniGiven);
  const [sniOpen, setSniOpen] = useState(!!sniGiven);
  const names = new Map(servers.map((s) => [s.id, s.name]));
  const name = (id: string) => names.get(id) ?? id;
  const running = !!bench && (bench.state === "probe" || bench.state === "speed");
  const runId = useRef<string | null>(null);
  const uid = useId();
  const sniBad = sni.trim() !== "" && !SNI.test(sni.trim());
  // The private network links: a pair without one has no kernel (GRE) candidate, so the
  // benchmark offers to make one and run again: GRE, and where GRE does not get through FOU,
  // then NeoObfs (`linkTry`: the one being tried).
  const [links, setLinks] = useState<Link[] | null>(null);
  const [linkOpId, setLinkOpId] = useState<string | null>(null);
  const [linkTry, setLinkTry] = useState(0);
  const [linkMade, setLinkMade] = useState<LinkKind | null>(null);
  const [linkAsking, setLinkAsking] = useState(false);
  const [linkError, setLinkError] = useState("");
  const linkOp = useOp(linkOpId);
  const linking = linkAsking || (!!linkOpId && (linkOp?.id !== linkOpId || linkOp.state === "running"));
  const loadLinks = () =>
    api
      .networks()
      .then((r) => setLinks(r.links))
      .catch(() => setLinks(null));
  const linked = !!links?.some((l) => (l.a === entry && l.b === exit) || (l.a === exit && l.b === entry));
  // What a run tries (the picker), and the paths this pair has: IPv4, IPv6, and its private links' kinds.
  const [skip, setSkipRaw] = useState<Skipped>(loadSkipped);
  const setSkip = (s: Skipped) => {
    setSkipRaw(s);
    try {
      localStorage.setItem(SCOPE_KEY, JSON.stringify(s));
    } catch {
      /* private mode: kept for this page only */
    }
  };
  const pairKinds = LINK_KINDS.filter((k) => links?.some((l) => l.kind === k && ((l.a === entry && l.b === exit) || (l.a === exit && l.b === entry))));
  const scopePaths = ["public", "ipv6", ...pairKinds];

  useEffect(() => {
    setSni(sniGiven);
    if (sniGiven) setSniOpen(true);
  }, [sniGiven]);

  // The last result of this pair, if there is one.
  useEffect(() => {
    let alive = true;
    setLoaded(false);
    setBench(null);
    setLinkMade(null);
    setLinkError("");
    api
      .benchLast(entry, exit)
      .then((r) => alive && setBench(r.bench))
      .catch(() => {})
      .finally(() => alive && setLoaded(true));
    return () => {
      alive = false;
    };
  }, [entry, exit]);

  useEffect(() => {
    setLinks(null);
    setLinkOpId(null);
    setLinkError("");
    void loadLinks();
  }, [entry, exit]); // eslint-disable-line react-hooks/exhaustive-deps

  // A run is followed until it ends.
  useEffect(() => {
    if (!running || !bench) return;
    const id = bench.id;
    runId.current = id;
    const poll = setInterval(() => {
      void api
        .benchState(id)
        .then((b) => runId.current === id && setBench(b))
        .catch(() => {});
    }, 400);
    const clock = setInterval(() => setNow(Date.now()), 250);
    return () => {
      clearInterval(poll);
      clearInterval(clock);
    };
  }, [running, bench?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const start = async () => {
    if (sniBad) return;
    setError("");
    setStarting(true);
    setShowDetails(false);
    try {
      const { id } = await api.benchStart(entry, exit, profile, port, sni.trim() || undefined, scopeOf(skip, scopePaths));
      setNow(Date.now());
      setBench(await api.benchState(id));
    } catch (e) {
      const code = e instanceof ApiError ? e.code : String(e);
      if (code.startsWith("offline:")) setError(t("bench.err.serverOff", { name: name(code.split(":")[1]) }));
      else if (code === "busy") setError(t("bench.err.running"));
      else if (code === "nothing_to_test") setError(t("bench.err.nothing"));
      else setError(t("bench.err.start", { why: code }));
    } finally {
      setStarting(false);
    }
  };

  const makeLink = async (turn = 0) => {
    setLinkError("");
    setLinkMade(null);
    setLinkTry(turn);
    setLinkAsking(true);
    try {
      setLinkOpId((await api.linkPair(entry, exit, LINK_TRIES[turn])).op);
    } catch (e) {
      setLinkOpId(null);
      setLinkError(describeError(t, e instanceof ApiError ? e.code : String(e), names));
    } finally {
      setLinkAsking(false);
    }
  };

  // The link is made: the benchmark runs again, with the kernel tunnel across it.
  useEffect(() => {
    if (!linkOp || linkOp.state === "running") return;
    if (linkOp.state === "failed") {
      if (linkTry + 1 < LINK_TRIES.length && KIND_FAILED.test(linkOp.error ?? "")) {
        void makeLink(linkTry + 1);
        return;
      }
      setLinkError(describeError(t, linkOp.error ?? "", names));
      setLinkOpId(null);
      return;
    }
    setLinkOpId(null);
    if (linkTry > 0) setLinkMade(LINK_TRIES[linkTry]);
    void loadLinks().then(() => start());
  }, [linkOp?.id, linkOp?.state]); // eslint-disable-line react-hooks/exhaustive-deps

  const stop = () => {
    if (bench) void api.benchStop(bench.id).catch(() => {});
  };

  const startButton = (label: string, primary: boolean) => (
    <button className={`btn btn-sm ${primary ? "btn-primary" : "btn-ghost"}`} type="button" disabled={starting} onClick={() => void start()}>
      {primary && <span className="shine" />}
      <Icon name={primary ? "gauge" : "refresh"} size={18} />
      {starting ? t("bench.starting") : label}
    </button>
  );

  // The server name to try wss with: a quiet link, the field once it is opened.
  const sniField = (
    <div className="bench-sni">
      {sniOpen ? (
        <div className="bench-sni-field">
          <label className="small muted" htmlFor={`${uid}-sni`}>
            {t("bench.sni.label")}
          </label>
          <input
            id={`${uid}-sni`}
            className="text mono"
            dir="ltr"
            value={sni}
            placeholder="cdn.example.com"
            aria-invalid={sniBad || undefined}
            aria-describedby={`${uid}-sni-hint`}
            onChange={(e) => setSni(e.target.value.trim())}
          />
          <span id={`${uid}-sni-hint`} className={`small ${sniBad ? "err" : "muted"}`}>
            {sniBad ? t("bench.sni.bad") : t("bench.sni.hint")}
          </span>
        </div>
      ) : (
        <button className="linklike small" type="button" onClick={() => setSniOpen(true)}>
          <Icon name="plus" size={14} />
          {t("bench.sni.add")}
        </button>
      )}
    </div>
  );

  // No private link between the two: say why the kernel tunnel is missing, and offer one.
  const linkOffer = links && !linked && (
    <div className="bench-link-offer">
      <Icon name="link" size={18} />
      <p className="small">{t("bench.link.none")}</p>
      <button className="btn btn-sm btn-ghost" type="button" disabled={linking || starting} onClick={() => void makeLink()}>
        {linking ? t("bench.link.making", { kind: kindLabel(LINK_TRIES[linkTry]) }) : t("bench.link.make")}
      </button>
      {linking && linkTry > 0 && (
        <p className="small wide" role="status">
          {t("bench.link.next", { before: kindLabel(LINK_TRIES[linkTry - 1]), kind: kindLabel(LINK_TRIES[linkTry]) })}
        </p>
      )}
      {linkError && (
        <p className="err small" role="alert">
          {linkError}
        </p>
      )}
    </div>
  );

  // The link was made with another kind than GRE: say which, and why.
  const linkNote = linkMade && linked && <p className="small muted">{t("bench.link.other", { kind: kindLabel(linkMade) })}</p>;

  const scopePicker = <ScopePicker skip={skip} paths={scopePaths} onChange={setSkip} />;

  const errorLine = error && (
    <p className="err small" role="alert">
      {error}
    </p>
  );

  if (!loaded) return <div className="bench-skel" aria-busy="true" />;

  // ---- nothing yet ----
  if (!bench) {
    return (
      <div className="bench">
        <div className="bench-intro">
          <span className="bench-intro-icon" aria-hidden="true">
            <Icon name="gauge" size={20} />
          </span>
          <div className="bench-intro-text">
            <h4>{t("bench.intro")}</h4>
            <p>{t("bench.facts")}</p>
          </div>
          {startButton(t("bench.run"), true)}
        </div>
        {scopePicker}
        {linkOffer}
        {linkNote}
        {sniField}
        {errorLine}
      </div>
    );
  }

  const cands = bench.candidates;
  const modes = (["reverse", "direct"] as const).filter((m) => cands.some((c) => c.mode === m));
  const listenerOf = (m: "reverse" | "direct") => (m === "reverse" ? bench.entry : bench.exit);

  // ---- running ----
  if (running) {
    const elapsed = Math.max(0, (now - bench.started) / 1000);
    const probed = cands.filter((c) => c.state !== "wait" && c.state !== "probe").length;
    const measured = cands.filter((c) => c.download_mbps != null || (c.state === "fail" && c.latency)).length;
    const measuring = cands.some((c) => c.state === "speed");
    // Before the speed stage, about two in three get through; after it starts, the ones that did.
    const toMeasure = bench.state === "probe" ? Math.max(1, Math.round(cands.length * 0.66)) : Math.max(1, cands.filter((c) => c.state === "ok" || c.state === "speed" || c.download_mbps != null).length);
    const fraction =
      bench.state === "probe"
        ? 0.25 * (probed / Math.max(1, cands.length))
        : 0.25 + 0.75 * Math.min(1, (measured + (measuring ? 0.5 : 0)) / toMeasure);
    const left =
      bench.state === "probe"
        ? Math.max(1, PROBE_SECONDS - elapsed) + toMeasure * SPEED_SECONDS
        : Math.max(1, (toMeasure - measured - (measuring ? 0.5 : 0)) * SPEED_SECONDS);
    return (
      <div className="bench is-running">
        <div className="bench-run-head">
          <b>{t(`bench.stage.${bench.state}`)}</b>
          {bench.state === "probe" && <span className="small muted num">{t("bench.count", { n: num(probed), all: num(cands.length) })}</span>}
          <span className="grow" />
          <span className="bench-left num" aria-hidden="true">
            {t("bench.left", { n: num(Math.ceil(left)) })}
          </span>
          <button className="btn btn-ghost btn-sm" type="button" onClick={stop}>
            <Icon name="pause" size={16} />
            {t("bench.stop")}
          </button>
        </div>
        <div className="bench-bar" role="progressbar" aria-label={t("bench.progress")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(fraction * 100)}>
          <i style={{ width: `${Math.max(4, fraction * 100)}%` }} />
        </div>
        <p className="sr-only" role="status">
          {t(`bench.stage.${bench.state}`)}
        </p>
        <BenchChart cands={cands} live />
        <BenchTable cands={cands} live names={names} />
      </div>
    );
  }

  // ---- results ----
  const ok = cands.filter((c) => c.state === "ok");
  const ranked = cands.filter((c) => c.score != null).sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
  const best = ranked[0];
  const finishedAgo = bench.finished ? ago(Math.max(0, (Date.now() - bench.finished) / 1000)) : null;
  const tookSecs = bench.finished ? Math.round((bench.finished - bench.started) / 1000) : null;
  const testedPort = cands.find((c) => c.port != null)?.port ?? null;
  const old = bench.finished != null && Date.now() - bench.finished > 24 * 3600 * 1000;
  const current = isCurrent ? ranked.find(isCurrent) : undefined;
  const isCurrentTransport = isCurrent ? cands.find(isCurrent)?.transport : undefined;
  // Every candidate in one table: the ranking (all that were measured for speed), what got through without a
  // speed test, what did not get through, what was not reached.
  const rest = [...ok.filter((c) => c.score == null), ...cands.filter((c) => c.state === "fail"), ...cands.filter((c) => c.state === "skip")];

  // Why the best is the best, in a few words.
  const whys: string[] = [];
  if (best) {
    const fastest = Math.max(...ranked.map((c) => speedOf(c) ?? 0));
    const quickest = Math.min(...ok.map((c) => c.latency?.p50_ms ?? Infinity));
    const share = fastest > 0 ? (speedOf(best) ?? 0) / fastest : 0;
    if (share >= 1) whys.push(t("bench.why.fastest"));
    else if (share >= 0.75) whys.push(t("bench.why.nearFastest", { pct: num(Math.round(share * 100)) }));
    if ((best.latency?.p50_ms ?? Infinity) <= quickest) whys.push(t("bench.why.quickest"));
    if ((best.parts?.stability ?? 0) >= 95) whys.push(t("bench.why.steady"));
    const runner = ranked.find((c) => c.transport !== best.transport && speedOf(c));
    const ratio = runner ? (speedOf(best) ?? 0) / (speedOf(runner) ?? 1) : 0;
    if (runner && ratio >= 1.15) whys.push(t("bench.why.times", { x: num(ratio, 1), other: benchLabel(runner.transport) }));
    if (!whys.length) whys.push(t("bench.why.balance"));
  }

  // A direction where nothing got through says which server takes no connections.
  const blockedMode = modes.length === 2 ? modes.find((m) => ok.length > 0 && !ok.some((c) => c.mode === m)) : undefined;
  const better = best && current && current.key !== best.key && (best.score ?? 0) - (current.score ?? 0) >= 8 ? current : undefined;
  const betterThanNone = best && isCurrent && !current && !ok.some(isCurrent);
  const missing6 = bench.ipv6?.startsWith("missing:") ? bench.ipv6.slice("missing:".length) : null;

  // One note at most, the one that matters most.
  type Note = { kind: "" | "good" | "warn" | "err"; icon: string; text: string };
  const notes: Note[] = [];
  if (bench.state === "failed") notes.push({ kind: "err", icon: "alert", text: t("bench.err.run", { why: bench.error ?? "" }) });
  if (bench.state === "stopped") notes.push({ kind: "", icon: "pause", text: t("bench.stopped") });
  if (blockedMode)
    notes.push({
      kind: "warn",
      icon: "alert",
      text: t("bench.blocked", { mode: t(`bench.mode.${blockedMode}`), name: `⁨${name(listenerOf(blockedMode))}⁩`, other: t(`bench.mode.${blockedMode === "reverse" ? "direct" : "reverse"}`) }),
    });
  if (better)
    notes.push({
      kind: "good",
      icon: "bolt",
      text: t(context === "wizard" ? "bench.betterPick" : "bench.better", { best: benchLabel(best!.transport), by: num((best!.score ?? 0) - (better.score ?? 0)), now: benchLabel(better.transport) }),
    });
  if (betterThanNone) notes.push({ kind: "", icon: "info", text: t(context === "wizard" ? "bench.pickFailed" : "bench.currentFailed", { now: benchLabel(isCurrentTransport ?? "") }) });
  if (bench.profile !== profile) notes.push({ kind: "", icon: "info", text: t("bench.otherProfile", { p: t(`wz.pf.${bench.profile}`) }) });
  if (old) notes.push({ kind: "", icon: "info", text: t("bench.old") });
  const note = notes[0];

  const applyButton = (c: BenchCandidate, quiet: boolean) =>
    isCurrent?.(c) ? (
      <span className="bench-is-now">
        <Icon name="check" size={16} />
        {currentLabel}
      </span>
    ) : (
      <button
        className={`btn btn-sm ${quiet ? "btn-quiet" : "btn-primary"}`}
        type="button"
        onClick={() => onApply(choiceOf(c), c)}
        aria-label={quiet ? `${applyLabel}: ${benchLabel(c.transport)} ${t(`bench.mode.${c.mode}`)}` : undefined}
      >
        {!quiet && <span className="shine" />}
        {!quiet && <Icon name="check" size={18} />}
        {applyLabel}
      </button>
    );

  const mbps = (v: number | null) => (v != null ? num(v, v < 10 ? 1 : 0) : "—");

  return (
    <div className="bench">
      {note && (
        <p className={`bench-note ${note.kind}`} role={note.kind === "err" ? "alert" : undefined}>
          <Icon name={note.icon} size={16} />
          {note.text}
        </p>
      )}

      {best ? (
        <section className={`bench-best ${tone(best.score ?? 0)}`} aria-label={t("bench.recommended")}>
          <ScoreRing score={best.score ?? 0} />
          <div className="bench-best-main">
            <span className="bench-kicker">{t("bench.recommended")}</span>
            <h4>
              <span className="mono" dir="ltr">
                {benchLabel(best.transport)}
              </span>
              <span className="bench-chips">
                <span className="tag">{t(`bench.mode.${best.mode}`)}</span>
                <PathTags c={best} />
                {isCurrent?.(best) && <span className="tag now">{currentLabel}</span>}
              </span>
            </h4>
            <p className="bench-why">{whys.join(t("bench.and"))}</p>
          </div>
          <div className="bench-best-act">{applyButton(best, false)}</div>
          <dl className="bench-metrics">
            <div>
              <dt>{t("bench.m.down")}</dt>
              <dd className="num">
                {mbps(best.download_mbps)} <small dir="ltr">Mbps</small>
              </dd>
            </div>
            <div>
              <dt>{t("bench.m.up")}</dt>
              <dd className="num">
                {mbps(best.upload_mbps)} <small dir="ltr">Mbps</small>
              </dd>
            </div>
            <div>
              <dt>{t("bench.m.rtt")}</dt>
              <dd className="num">
                {best.latency ? num(best.latency.p50_ms, best.latency.p50_ms < 10 ? 1 : 0) : "—"} <small dir="ltr">ms</small>
              </dd>
            </div>
            <button className="linklike small bench-details-toggle" type="button" aria-expanded={showDetails} onClick={() => setShowDetails(!showDetails)}>
              {t("bench.details")}
              <Icon name="chevron" size={14} />
            </button>
          </dl>
          {showDetails && (
            <div className="bench-details">
              <dl className="bench-metrics small-metrics">
                <div>
                  <dt>{t("bench.m.jitter")}</dt>
                  <dd className="num">
                    {best.latency ? num(best.latency.jitter_ms, 1) : "—"} <small dir="ltr">ms</small>
                  </dd>
                </div>
                <div>
                  <dt>{t("bench.m.loss")}</dt>
                  <dd className="num">{best.latency ? t("bench.pctOf", { n: num(lossOf(best), 0) }) : "—"}</dd>
                </div>
                <div>
                  <dt>{t("bench.m.addr")}</dt>
                  <dd className="mono small" dir="ltr">
                    {best.host}
                    {best.sni ? ` · ${best.sni}` : ""}
                  </dd>
                </div>
              </dl>
              {best.parts && (
                <div className="bench-part-bars">
                  {(["speed", "latency", "stability"] as const).map((k) => (
                    <div key={k}>
                      <span>{t(`bench.part.${k}`)}</span>
                      <span className="bar" aria-hidden="true">
                        <i style={{ width: `${best.parts![k]}%` }} />
                      </span>
                      <b className="num">{num(best.parts![k])}</b>
                    </div>
                  ))}
                </div>
              )}
              <p className="small muted">{t(`bench.weights.${bench.profile}`)}</p>
            </div>
          )}
        </section>
      ) : (
        bench.state !== "failed" && (
          <div className="bench-none">
            <Icon name="alert" size={20} />
            <div>
              <h4>{t("bench.none")}</h4>
              <ul>
                <li>{t("bench.none.1", { port: testedPort ? digitsOf(String(testedPort)) : t("bench.thePort") })}</li>
                <li>{t("bench.none.2")}</li>
                <li>{t("bench.none.3")}</li>
              </ul>
            </div>
          </div>
        )
      )}

      {ranked.length > 0 && <BenchChart cands={cands} />}
      <BenchTable cands={[...ranked, ...rest]} ranked names={names} action={(c) => (c.state === "ok" && c !== best ? applyButton(c, true) : null)} />


      <div className="bench-foot">
        <span className="grow" />
        <span className="small muted">
          {[finishedAgo && t("bench.when", { ago: finishedAgo }), tookSecs != null && t("bench.took", { n: num(tookSecs) }), testedPort != null && digitsOf(t("bench.port", { port: String(testedPort) }))]
            .filter(Boolean)
            .join(" — ")}
        </span>
        {startButton(t("bench.again"), false)}
      </div>

      {missing6 && <p className="small muted">{t("bench.ipv6.missing", { name: `⁨${name(missing6)}⁩` })}</p>}
      {cands.some((c) => isPrivatePath(c.path)) && <p className="small muted">{t("bench.gre.why")}</p>}
      <p className="small muted">{t("bench.snapshot")}</p>

      {scopePicker}
      {linkOffer}
      {linkNote}
      {sniField}
      {errorLine}
    </div>
  );
}

/** Lost round trips of a candidate's probe, in percent. */
function lossOf(c: BenchCandidate): number {
  const l = c.latency;
  if (!l || l.sent === 0) return 0;
  return (100 * Math.max(0, l.sent - l.received)) / l.sent;
}

/** A candidate's name in a chart or table: its transport, and what sets it apart (the direction, the path). */
function shortName(t: T, c: BenchCandidate): string {
  const path = c.path === "ipv6" ? " v6" : isPrivatePath(c.path) ? ` ${kindLabel(c.path)}` : "";
  return `${benchLabel(c.transport)}${path}${c.sni ? " SNI" : ""} · ${t(`bench.mode.${c.mode}`)}`;
}

/** The order of a live run: the measured ones by speed, the one being measured, what got through, what is being probed or waits, what failed. */
function liveOrder(cands: BenchCandidate[]): BenchCandidate[] {
  const rank = (c: BenchCandidate) =>
    c.download_mbps != null ? 0 : c.state === "speed" ? 1 : c.state === "ok" ? 2 : c.state === "probe" ? 3 : c.state === "wait" ? 4 : c.state === "fail" ? 5 : 6;
  return [...cands].sort((a, b) => rank(a) - rank(b) || (speedOf(b) ?? 0) - (speedOf(a) ?? 0) || (a.latency?.p50_ms ?? 1e9) - (b.latency?.p50_ms ?? 1e9));
}

/**
 * Download and upload of every candidate measured so far, as columns: it grows while the run goes on (the one
 * being measured shows as a pulsing column), and stays with the result.
 */
function BenchChart({ cands, live = false }: { cands: BenchCandidate[]; live?: boolean }) {
  const { t, num } = useApp();
  const shown = liveOrder(cands).filter((c) => c.download_mbps != null || (live && c.state === "speed"));
  if (!shown.length) {
    return live ? (
      <div className="bench-chart is-empty">
        <span className="small muted">{t("bench.chart.wait")}</span>
      </div>
    ) : null;
  }
  const top = Math.max(1, ...shown.flatMap((c) => [c.download_mbps ?? 0, c.upload_mbps ?? 0]));
  // A round top for the scale: 1, 2 or 5 times a power of ten.
  const step = 10 ** Math.floor(Math.log10(top));
  const scale = [1, 2, 5, 10].map((m) => m * step).find((v) => v >= top) ?? top;
  const [W, H, left, bottom, topPad] = [Math.max(480, 40 + shown.length * 54), 210, 40, 58, 12];
  const plot = H - bottom - topPad;
  const y = (v: number) => topPad + plot - (Math.min(v, scale) / scale) * plot;
  const col = (W - left) / shown.length;
  const bar = Math.min(16, col / 3);
  return (
    <figure className="bench-chart" aria-label={t("bench.chart.title")}>
      <figcaption className="bench-chart-key small">
        <span>
          <i className="k-down" aria-hidden="true" />
          {t("bench.m.down")}
        </span>
        <span>
          <i className="k-up" aria-hidden="true" />
          {t("bench.m.up")}
        </span>
        <span className="muted" dir="ltr">
          Mbps
        </span>
      </figcaption>
      <div className="bench-chart-scroll" dir="ltr">
        <svg viewBox={`0 0 ${W} ${H}`} style={{ minWidth: W, maxWidth: W * 1.25 }} role="img">
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <g key={f}>
              <line className="grid" x1={left} x2={W} y1={y(scale * f)} y2={y(scale * f)} />
              <text className="tick" x={left - 6} y={y(scale * f) + 4} textAnchor="end">
                {num(scale * f, scale * f < 10 && f > 0 ? 1 : 0)}
              </text>
            </g>
          ))}
          {shown.map((c, i) => {
            const x = left + i * col + col / 2;
            const measuring = c.download_mbps == null;
            const d = c.download_mbps ?? 0;
            const u = c.upload_mbps ?? 0;
            return (
              <g key={c.key} className={measuring ? "is-measuring" : undefined}>
                <title>{`${shortName(t, c)}: ↓ ${num(d, 1)} ↑ ${num(u, 1)} Mbps`}</title>
                {measuring ? (
                  <rect className="b-live" x={x - bar} y={y(scale * 0.35)} width={bar * 2 + 2} height={y(0) - y(scale * 0.35)} rx={3} />
                ) : (
                  <>
                    <rect className="b-down" x={x - bar - 1} y={y(d)} width={bar} height={Math.max(1, y(0) - y(d))} rx={3} />
                    <rect className="b-up" x={x + 1} y={y(u)} width={bar} height={Math.max(1, y(0) - y(u))} rx={3} />
                    <text className="val" x={x - bar / 2 - 1} y={y(d) - 4} textAnchor="middle">
                      {num(d, d < 10 ? 1 : 0)}
                    </text>
                  </>
                )}
                <text className="lbl" x={x} y={H - bottom + 16} textAnchor="end" transform={`rotate(-35 ${x} ${H - bottom + 16})`}>
                  {benchLabel(c.transport)}
                  {c.path === "ipv6" ? " v6" : isPrivatePath(c.path) ? ` ${c.path === "vxlan" ? "VX" : kindLabel(c.path)}` : ""}
                  {c.mode === "reverse" ? " ⟲" : " →"}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      {live && <p className="small muted bench-chart-note">{t("bench.chart.note")}</p>}
    </figure>
  );
}

/**
 * Every candidate in one table, with all it measured: download and upload (with a bar against the fastest), the
 * round trip, jitter, loss and the round trip while data moves, and its score. While a run goes on, its rows fill
 * in as each candidate is measured.
 */
function BenchTable({
  cands,
  live = false,
  ranked = false,
  names,
  action,
}: {
  cands: BenchCandidate[];
  live?: boolean;
  ranked?: boolean;
  names: Map<string, string>;
  action?: (c: BenchCandidate) => ReactNode;
}) {
  const { t, num } = useApp();
  const rows = live ? liveOrder(cands) : cands;
  const fastest = Math.max(1, ...cands.flatMap((c) => [c.download_mbps ?? 0, c.upload_mbps ?? 0]));
  const ms = (v: number | undefined | null) => (v != null ? num(v, v < 10 ? 1 : 0) : "—");
  const speed = (v: number | null, c: BenchCandidate, kind: "down" | "up") =>
    v != null ? (
      <>
        <b className="num">{num(v, v < 10 ? 1 : 0)}</b>
        <span className={`bench-tbar ${kind}`} aria-hidden="true">
          <i style={{ width: `${Math.max(2, (v / fastest) * 100)}%` }} />
        </span>
      </>
    ) : c.state === "speed" ? (
      <span className="bench-tbar live" aria-label={t("bench.measuring")}>
        <i />
      </span>
    ) : (
      <span className="muted">—</span>
    );
  let pos = 0;
  return (
    <div className="bench-table-wrap">
      <table className="bench-table">
        <caption className="sr-only">{t("bench.all")}</caption>
        <thead>
          <tr>
            <th scope="col" className="c-pos">
              #
            </th>
            <th scope="col">{t("bench.col.method")}</th>
            <th scope="col" className="c-num">
              {t("bench.m.down")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.m.up")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.m.rtt")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.m.jitter")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.m.loss")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.m.loaded")}
            </th>
            <th scope="col" className="c-num">
              {t("bench.col.score")}
            </th>
            {action && <th scope="col" className="sr-only-th" />}
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => {
            const failed = c.state === "fail" || c.state === "skip";
            const n = ranked && c.score != null ? ++pos : null;
            return (
              <tr key={c.key} className={`st-${c.state}`}>
                <td className="c-pos num">
                  {n != null ? (
                    num(n)
                  ) : c.state === "fail" ? (
                    <Icon name="x" size={14} />
                  ) : c.state === "probe" || c.state === "speed" ? (
                    <span className="bench-spin" aria-hidden="true" />
                  ) : c.state === "ok" ? (
                    <Icon name="check" size={14} />
                  ) : (
                    <span className="bench-glyph" aria-hidden="true" />
                  )}
                </td>
                <th scope="row" className="c-method">
                  <span className="bench-t mono" dir="ltr">
                    {benchLabel(c.transport)}
                  </span>
                  <span className="bench-chips">
                    <span className="tag">{t(`bench.mode.${c.mode}`)}</span>
                    <PathTags c={c} />
                  </span>
                </th>
                {failed ? (
                  <td className="c-why small" colSpan={7}>
                    {c.state === "skip" ? t("bench.st.skip") : reason(t, c.error, names)}
                  </td>
                ) : c.state === "wait" || c.state === "probe" ? (
                  <td className="c-why small muted" colSpan={7}>
                    {t(`bench.st.${c.state}`)}
                  </td>
                ) : (
                  <>
                    <td className="c-num c-speed">{speed(c.download_mbps, c, "down")}</td>
                    <td className="c-num c-speed">{speed(c.upload_mbps, c, "up")}</td>
                    <td className="c-num num">{ms(c.latency?.p50_ms)}</td>
                    <td className="c-num num">{ms(c.latency?.jitter_ms)}</td>
                    <td className="c-num num">{c.latency ? t("bench.pctOf", { n: num(lossOf(c), 0) }) : "—"}</td>
                    <td className="c-num num">{ms(c.loaded?.p50_ms)}</td>
                    <td className="c-num">{c.score != null ? <b className={`bench-score-n ${tone(c.score)}`}>{num(c.score)}</b> : <span className="muted">—</span>}</td>
                  </>
                )}
                {action && <td className="c-act">{action(c)}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
