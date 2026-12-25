import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const dateTime = new Intl.DateTimeFormat("ja-JP", { dateStyle: "short", timeStyle: "medium" });
const time = new Intl.DateTimeFormat("ja-JP", { hour: "2-digit", minute: "2-digit" });
const day = new Intl.DateTimeFormat("ja-JP", {
  year: "numeric",
  month: "long",
  day: "numeric",
  weekday: "short",
});

export const formatDateTime = (value: string | null) =>
  value ? dateTime.format(new Date(value)) : "なし";
export const formatTime = (value: string) => time.format(new Date(value));
export const formatDay = (value: string) => day.format(new Date(value));

export function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** HTTP接続ではcrypto.randomUUIDを使えないため、乱数から作る。 */
export function randomId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

/** ExcelでそのままCSVを開けるように、BOMを付けて保存する。 */
export function saveCsv(filename: string, rows: string[][]) {
  const body = rows
    .map((row) => row.map((cell) => `"${cell.replaceAll('"', '""')}"`).join(","))
    .join("\r\n");
  const url = URL.createObjectURL(
    new Blob(["\ufeff", body, "\r\n"], { type: "text/csv;charset=utf-8" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
