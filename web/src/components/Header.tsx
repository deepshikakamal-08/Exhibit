import { useRef } from "react";

interface Props { busy: boolean; hasCase: boolean; onLive: () => void; onUpload: (files: File[]) => void; onStartNew: () => void; onReport: () => void; writing: boolean }

export function Header({ busy, hasCase, onLive, onUpload, onStartNew, onReport, writing }: Props) {
  const picker = useRef<HTMLInputElement>(null);
  return (
    <header className="flex flex-wrap items-center justify-between gap-x-8 gap-y-4 border-b-4 border-ink py-5 print:hidden">
      <h1 className="text-3xl font-extrabold sm:text-4xl">Exhibit A</h1>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        {hasCase && (
          <button type="button" disabled={busy} onClick={onStartNew}
            className="min-h-11 text-lg underline decoration-2 underline-offset-4 disabled:opacity-50">
            Start screen and past cases
          </button>
        )}
        <button type="button" disabled={busy} onClick={() => picker.current?.click()}
          className="min-h-11 text-lg underline decoration-2 underline-offset-4 disabled:opacity-50">
          Upload logs
        </button>
        <input ref={picker} type="file" multiple hidden aria-label="Log files" accept=".log,.csv,.jsonl,.txt,.json"
          onChange={(e) => {
            const files = [...(e.target.files ?? [])];
            e.target.value = ""; // so the same files can be chosen again
            if (files.length) onUpload(files);
          }} />
        {hasCase && (
          <button type="button" disabled={busy || writing} onClick={onReport}
            className="min-h-14 border-2 border-ink bg-white px-6 text-xl font-bold hover:bg-paper disabled:opacity-60">
            {writing ? "Writing…" : "Write report"}
          </button>
        )}
        {hasCase && (
          <button type="button" disabled={busy} onClick={onLive}
            className="min-h-14 bg-ink px-7 text-xl font-bold text-paper hover:bg-black disabled:opacity-60">
            {busy ? "Investigating…" : "Investigate live logs again"}
          </button>
        )}
      </div>
    </header>
  );
}
