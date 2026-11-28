import { useCallback, useEffect, useRef, useState, type ClipboardEvent, type KeyboardEvent } from "react";
import { ApiError, api } from "../api/client";
import type { ShellSessionInfo } from "../api/types";
import { Screen, keyToInput } from "../lib/vt";
import { Button } from "./Button";
import { Card, CardBody, CardHeader } from "./Card";

const COLS = 120, ROWS = 32;
const MAX_CHUNK = 4096;
const ENDED: Record<string, string> = {
  closed_by_admin: "You ended the session.", shell_exited: "The shell exited.", expired: "The session reached its 30-minute limit.",
  idle: "The session was idle for 10 minutes.", recording_limit: "The session reached its recording limit.",
};
const REFUSED: Record<string, string> = {
  reauthentication_required: "For live shell you need to have signed in within the last 10 minutes. Sign in again, then retry.",
  shell_not_allowed_by_policy: "This device's policy doesn't allow live shell. An admin can allow it under Policies.",
  session_exists: "A live shell is already open on this Mac.",
  unsupported_device: "Live shell is available for active Macs only.",
};

const toB64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** Recorded, admin-only root shell on one Mac. Output is shown as text only. */
export function LiveShell({ deviceId }: { deviceId: string }) {
  const [reason, setReason] = useState("");
  const [session, setSession] = useState<ShellSessionInfo | null>(null);
  const [status, setStatus] = useState<"idle" | "waiting" | "active" | "closed">("idle");
  const [ended, setEnded] = useState<string | null>(null);
  const [error, setError] = useState<{ code: string; text: string } | null>(null);
  const [, setTick] = useState(0);
  const [recording, setRecording] = useState<string | null>(null);
  const screenRef = useRef(new Screen(COLS, ROWS));
  const pending = useRef("");
  const flushTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);

  const open = async () => {
    setError(null);
    try {
      const s = await api.openShell(deviceId, reason.trim());
      screenRef.current = new Screen(COLS, ROWS);
      setSession(s);
      setStatus("waiting");
      setEnded(null);
      setRecording(null);
    } catch (e) {
      const code = e instanceof ApiError ? e.code : "error";
      setError({ code, text: REFUSED[code] ?? (e instanceof ApiError ? e.message : "Couldn't open a live shell.") });
    }
  };

  // Output: long-poll until the session ends.
  useEffect(() => {
    if (!session) return;
    let after = 0;
    let stop = false;
    const decoder = new TextDecoder();
    void api.shellInput(session.id, { kind: "resize", cols: COLS, rows: ROWS }).catch(() => undefined);
    (async () => {
      let failures = 0;
      while (!stop && live.current) {
        try {
          const started = Date.now();
          const out = await api.shellOutput(session.id, after, 9);
          failures = 0;
          // Never spin: if the server answered early with nothing new, pause before asking again.
          if (!out.items.length && out.status !== "closed" && Date.now() - started < 300) await new Promise((r) => setTimeout(r, 500));
          for (const c of out.items) {
            after = Math.max(after, c.seq);
            if (c.data) screenRef.current.write(decoder.decode(fromB64(c.data), { stream: true }));
          }
          if (out.items.length) setTick((t) => t + 1);
          if (out.status === "active") setStatus("active");
          if (out.status === "closed") {
            setStatus("closed");
            setEnded(ENDED[out.close_reason ?? ""] ?? (out.close_reason?.startsWith("refused_") ? "The Mac refused the session." : "The session ended."));
            return;
          }
        } catch {
          if (++failures > 5) { setStatus("closed"); setEnded("Lost contact with the console."); return; }
          await new Promise((r) => setTimeout(r, 1000));
        }
      }
    })();
    return () => { stop = true; };
  }, [session]);

  const flush = useCallback(() => {
    flushTimer.current = null;
    if (!session || !pending.current) return;
    const text = pending.current.slice(0, MAX_CHUNK);
    pending.current = pending.current.slice(text.length);
    void api.shellInput(session.id, { kind: "data", data: toB64(text) })
      .catch((e) => setError({ code: "input", text: e instanceof ApiError ? e.message : "Input wasn't delivered." }))
      .finally(() => { if (pending.current) flushTimer.current = setTimeout(flush, 0); });
  }, [session]);

  const send = (s: string) => {
    if (status === "closed") return;
    pending.current += s;
    if (!flushTimer.current) flushTimer.current = setTimeout(flush, 40);
  };
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const input = keyToInput(e);
    if (input === null) return;
    e.preventDefault();
    send(input);
  };
  const onPaste = (e: ClipboardEvent<HTMLDivElement>) => {
    e.preventDefault();
    send(e.clipboardData.getData("text").replace(/\r?\n/g, "\r"));
  };
  const end = async () => {
    if (!session) return;
    try { await api.closeShell(session.id); } catch { /* the output loop reports the final state */ }
  };
  const viewRecording = async () => {
    if (!session) return;
    try {
      const t = await api.shellTranscript(session.id);
      const dec = new TextDecoder();
      setRecording(t.items.map((c) => `${c.direction === "in" ? "⟩ " : ""}${dec.decode(fromB64(c.data))}`).join(""));
    } catch { setError({ code: "recording", text: "Couldn't load the recording." }); }
  };

  return (
    <Card>
      <CardHeader title="Live shell" description="A recorded root shell on this Mac. Needs the group policy, a local opt-in on the Mac (sudo hachimanctl shell allow) and a recent sign-in." />
      <CardBody className="space-y-3">
        {(status === "idle" || status === "closed") && (
          <div className="flex flex-wrap items-end gap-2">
            <label className="flex min-w-60 flex-1 flex-col gap-1 text-xs text-muted">Reason (recorded in the audit log)
              <input value={reason} maxLength={256} onChange={(e) => setReason(e.target.value)} placeholder="IR-42: triage suspicious launch agent"
                className="h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent" />
            </label>
            <Button variant="danger" disabled={!reason.trim()} onClick={() => void open()}>Open live shell</Button>
          </div>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error.text}{" "}
            {error.code === "reauthentication_required" && <a className="underline" href="/cdn-cgi/access/logout">Sign in again</a>}
          </p>
        )}
        {session && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
              <span role="status">{status === "waiting" ? "Waiting for the Mac to start the shell…" : status === "active" ? "Connected. Everything typed and shown is recorded." : ended}</span>
              <span className="flex gap-2">
                {status !== "closed" && <Button size="sm" variant="danger" onClick={() => void end()}>End session</Button>}
                {status === "closed" && <Button size="sm" variant="ghost" onClick={() => void viewRecording()}>View recording</Button>}
              </span>
            </div>
            <div role="textbox" aria-label="Live shell terminal" aria-multiline="true" tabIndex={0} onKeyDown={onKey} onPaste={onPaste}
              className="max-h-[32rem] overflow-auto rounded-md bg-[#0b0d10] p-3 font-mono text-xs leading-5 text-[#d7dae0] outline-none focus:ring-2 focus:ring-accent">
              <pre className="whitespace-pre">{screenRef.current.lines().join("\n")}</pre>
            </div>
          </>
        )}
        {recording !== null && (
          <pre aria-label="Session recording" className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-subtle p-3 font-mono text-xs">{recording}</pre>
        )}
      </CardBody>
    </Card>
  );
}
