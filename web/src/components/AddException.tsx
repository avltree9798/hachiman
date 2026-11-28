import { useState } from "react";
import { ApiError, api } from "../api/client";
import { exceptionSuggestions } from "../lib/exceptions";
import { Button } from "./Button";

const EXPIRY = [["", "Never"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"]] as const;
const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";

/** Except known-good software from one rule, from an alert's own evidence. */
export function AddException({ ruleId, evidence, targetSha256, onDone }: {
  ruleId: string; evidence: unknown; targetSha256?: string | null; onDone: (message: string) => void;
}) {
  const options = exceptionSuggestions(evidence, targetSha256);
  const [choice, setChoice] = useState(0);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("");
  const [error, setError] = useState<string | null>(null);
  if (options.length === 0) return <p className="text-sm text-muted">This alert has no file hash, signing identity or path to base an exception on.</p>;
  const save = async () => {
    setError(null);
    const o = options[choice]!;
    try {
      await api.createException({ rule_id: ruleId, match_type: o.match_type, value: o.value, reason: reason.trim(),
        ...(days ? { expires_at: new Date(Date.now() + Number(days) * 86_400_000).toISOString().replace(/\.\d+Z$/, "Z") } : {}) });
      onDone(`Exception added. New ${ruleId} alerts matching it are recorded as false positives, with no notification or automatic response.`);
    } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't add the exception."); }
  };
  return (
    <div className="space-y-2 text-sm">
      <fieldset className="space-y-1">
        <legend className="text-xs text-muted">Stop {ruleId} alerting on</legend>
        {options.map((o, i) => (
          <label key={`${o.match_type}:${o.value}`} className="flex items-start gap-2">
            <input type="radio" name="exception" checked={choice === i} onChange={() => setChoice(i)} className="mt-1" />
            <span className="break-all">{o.label}</span>
          </label>
        ))}
      </fieldset>
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-60 flex-1 flex-col gap-1 text-xs text-muted">Why is this safe? (recorded)
          <input className={input} value={reason} maxLength={256} onChange={(e) => setReason(e.target.value)} placeholder="Vendor's own updater" />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted">Expires
          <select className={`select ${input} pr-7`} value={days} onChange={(e) => setDays(e.target.value)}>
            {EXPIRY.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
        <Button variant="primary" disabled={!reason.trim()} onClick={() => void save()}>Add exception</Button>
      </div>
      {error && <p role="alert" className="text-danger">{error}</p>}
    </div>
  );
}
