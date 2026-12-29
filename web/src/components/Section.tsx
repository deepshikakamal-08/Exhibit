import type { ReactNode, Ref } from "react";

interface Props { title: string; intro?: ReactNode; children: ReactNode; ref?: Ref<HTMLElement> }

export function Section({ title, intro, children, ref }: Props) {
  return (
    <section ref={ref} tabIndex={-1} aria-label={title} className="mt-12 scroll-my-4 outline-none">
      <h2 className="text-2xl font-bold sm:text-3xl">{title}</h2>
      {intro && <div className="mt-1 max-w-3xl text-lg text-soft">{intro}</div>}
      <div className="mt-5">{children}</div>
    </section>
  );
}

export function TextButton({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" onClick={onClick} className="mt-4 min-h-11 text-lg underline decoration-2 underline-offset-4">
      {children}
    </button>
  );
}
