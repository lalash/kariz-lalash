import { useEffect, useState } from "react";
import { api, ApiError } from "./api";
import type { BoostState } from "./api";
import { describeError } from "./ops";
import { useApp } from "./store";
import { Dialog, Icon } from "./ui";

/** The short name of a kernel setting: `net.ipv4.tcp_rmem` is shown as `tcp_rmem`. */
const shortKey = (key: string) => key.split(".").pop() ?? key;

/**
 * A server's network boost: BBR, fq and larger buffers for every TCP connection of the server, with the values
 * it had before kept and put back when it is turned off.
 */
export function BoostDialog({ server, name, offline, onClose }: { server: string; name: string; offline: boolean; onClose: () => void }) {
  const { t, toast } = useApp();
  const [state, setState] = useState<BoostState | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const names = new Map([[server, name]]);

  useEffect(() => {
    if (offline) return;
    let alive = true;
    api
      .boost(server)
      .then((s) => alive && setState(s))
      .catch((e) => alive && setError(e instanceof ApiError ? describeError(t, e.code, names) : String(e)));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [server, offline]);

  const flip = async (on: boolean) => {
    setBusy(true);
    setError("");
    try {
      const s = await api.setBoost(server, on);
      setState(s);
      if (s.error) setError(t("boost.partly", { why: s.error }));
      else toast(t(on ? "boost.onDone" : "boost.offDone", { name }), "ok");
    } catch (e) {
      setError(e instanceof ApiError ? describeError(t, e.code, names) : String(e));
    }
    setBusy(false);
  };

  const on = !!state?.on;
  return (
    <Dialog
      title={t("boost.title", { name })}
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-ghost btn-sm" type="button" onClick={onClose}>
            {t("close")}
          </button>
          {state && (
            <button className={`btn btn-sm ${on ? "btn-ghost" : "btn-primary"}`} type="button" disabled={busy} onClick={() => void flip(!on)}>
              <Icon name={on ? "restart" : "bolt"} size={16} />
              {t(on ? "boost.turnOff" : "boost.turnOn")}
            </button>
          )}
        </>
      }
    >
      <p className="muted small">{t("boost.what")}</p>
      <p className="small">{t("boost.which")}</p>
      {offline && <p className="err small">{t("boost.offline")}</p>}
      {!offline && !state && !error && <p className="muted small">{t("boost.reading")}</p>}
      {state && (
        <>
          <p className="small">
            <span className={`badge ${on ? "" : "muted"}`}>{t(on ? "boost.isOn" : "boost.isOff")}</span>
            {!state.bbr && <span className="err"> {t("boost.noBbr")}</span>}
          </p>
          <div>
            <table className="plain-table small">
              <thead>
                <tr>
                  <th>{t("boost.setting")}</th>
                  <th>{t("boost.now")}</th>
                  <th>{t(on ? "boost.before" : "boost.after")}</th>
                </tr>
              </thead>
              <tbody>
                {state.settings.map((s) => {
                  const other = on ? s.before : s.boosted;
                  const same = (s.now ?? "") === s.boosted;
                  return (
                    <tr key={s.key}>
                      <td className="mono" dir="ltr" title={s.key}>
                        {shortKey(s.key)}
                      </td>
                      <td className={`mono ${same ? "" : "muted"}`} dir="ltr">
                        {s.now ?? "—"}
                      </td>
                      <td className="mono muted" dir="ltr">
                        {other ?? "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {state.elsewhere.length > 0 && <p className="small muted">{t("boost.elsewhere", { files: state.elsewhere.join(", ") })}</p>}
        </>
      )}
      {error && <p className="err small">{error}</p>}
    </Dialog>
  );
}
