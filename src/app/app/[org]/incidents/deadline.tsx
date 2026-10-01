"use client";
import { useEffect, useState } from "react";

function remaining(ms: number) {
  const abs = Math.abs(ms);
  const h = Math.floor(abs / 3_600_000);
  const m = Math.floor((abs % 3_600_000) / 60_000);
  const d = Math.floor(h / 24);
  const text = d >= 2 ? `${d} days` : `${h} h ${m} min`;
  return ms >= 0 ? `in ${text}` : `${text} overdue`;
}

/** Live countdown to a reporting deadline (time shown in the viewer's timezone). */
export function Deadline({ title, due, done = false }: { title: string; due: string; done?: boolean }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    const tick = () => setNow(Date.now());
    tick();
    const t = setInterval(tick, 30_000);
    return () => clearInterval(t);
  }, []);
  const d = new Date(due);
  const left = now === null ? null : d.getTime() - now;
  const tone = done ? "ok" : left === null ? "" : left < 0 ? "bad" : left < 6 * 3_600_000 ? "warn" : "info";
  return (
    <span className="rs-stack" style={{ gap: 2 }}>
      <span className={`rs-chip ${tone}`}>{done ? `${title} submitted` : `${title} ${left === null ? "" : remaining(left)}`}</span>
      <time className="rs-small rs-muted" dateTime={due} suppressHydrationWarning>
        {d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}
      </time>
    </span>
  );
}
