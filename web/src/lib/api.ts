import type { Case, LiveLog, Report, StepName } from "./types.ts";

const OLD_ENGINE = "The engine on this laptop is an older version. Stop it and start it again.";

async function request(path: string, init?: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new Error("The engine did not answer. Check that it is still running on this laptop, then try again.");
  }
  if (!response.ok) {
    const detail = (await response.json().catch(() => null))?.detail;
    throw new Error(typeof detail === "string" ? detail : `The engine could not finish (error ${response.status}).`);
  }
  return response;
}

/** Runs one investigation. No files means the live logs. onStep is called as the engine finishes each real step. */
export async function investigate(onStep: (step: StepName, count: number) => void, files?: File[]): Promise<Case> {
  let body: FormData | undefined;
  if (files) {
    body = new FormData();
    for (const f of files) body.append("files", f);
  }
  const response = await request(`${files ? "/cases" : "/cases/live"}?stream=true`, { method: "POST", body });
  if (!response.body || !response.headers.get("content-type")?.includes("ndjson")) throw new Error(OLD_ENGINE);

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let waiting: string[] = [];
  for (;;) {
    const { done, value } = await reader.read().catch(() => ({ done: true, value: undefined }));
    if (done || value === undefined) throw new Error("The engine stopped before it finished. Try again.");
    const parts = value.split("\n");
    waiting.push(parts[0]);
    for (const next of parts.slice(1)) {
      const row = JSON.parse(waiting.join(""));
      waiting = [next];
      if (row.step === "case") return row.value;
      onStep(row.step, row.value);
    }
  }
}

/** Loads a finished case again. The engine re-checks the file hashes. */
export async function getCase(id: string): Promise<Case> {
  const result: Case = await (await request(`/cases/${encodeURIComponent(id)}`)).json();
  if (!result.actions || !result.lost_logs) throw new Error("It was made by an older version of the engine.");
  return result;
}

/** The engine writes it, with or without AI. It always comes back with a full report. */
export async function writeReport(id: string): Promise<Report> {
  const response = await fetch(`/cases/${encodeURIComponent(id)}/report`, { method: "POST" }).catch(() => null);
  if (response?.status === 405) throw new Error(OLD_ENGINE);
  if (!response?.ok) throw new Error("The report could not be written. Check that the engine is still running on this laptop, then try again.");
  return response.json();
}

export async function liveStatus(): Promise<LiveLog[]> {
  const response = await request("/live");
  if (!response.headers.get("content-type")?.includes("json")) throw new Error(OLD_ENGINE);
  return (await response.json()).logs;
}
