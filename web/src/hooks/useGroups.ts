import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Group } from "../api/types";

/** Groups for pickers and filters. Failure leaves an empty list (filters still work). */
export function useGroups(): Group[] {
  const [groups, setGroups] = useState<Group[]>([]);
  useEffect(() => {
    let live = true;
    api.groups().then((r) => { if (live && Array.isArray(r?.items)) setGroups(r.items); }).catch(() => undefined);
    return () => { live = false; };
  }, []);
  return groups;
}

export const groupOptions = (groups: Group[]) => [
  { value: "", label: "Any" }, { value: "none", label: "Ungrouped" }, ...groups.map((g) => ({ value: g.id, label: g.name })),
];
