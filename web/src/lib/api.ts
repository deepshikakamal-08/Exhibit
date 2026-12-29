import type { Case } from "./types.ts";

/** Runs one investigation. No files means the live logs. Throws an Error with a message that is safe to show. */
export async function investigate(files?: File[]): Promise<Case> {
  let body: FormData | undefined;
  if (files) {
    body = new FormData();
    for (const f of files) body.append("files", f);
  }
  let response: Response;
  try {
    response = await fetch(files ? "/cases" : "/cases/live", { method: "POST", body });
  } catch {
    throw new Error("The engine did not answer. Check that it is still running on this laptop, then try again.");
  }
  if (!response.ok) {
    const detail = (await response.json().catch(() => null))?.detail;
    throw new Error(typeof detail === "string" ? detail : `The engine could not finish (error ${response.status}).`);
  }
  return response.json();
}
