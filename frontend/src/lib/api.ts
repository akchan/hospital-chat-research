export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function parse<T>(response: Response): Promise<T> {
  const data: unknown = await response.json().catch(() => null);
  if (response.ok) return data as T;
  const detail =
    data && typeof data === "object" && "detail" in data && typeof data.detail === "string"
      ? data.detail
      : response.status === 413
        ? "ファイルが大きすぎます。50MBまで送れます"
        : "サーバでエラーが起きました。時間をおいてやり直してください";
  throw new ApiError(response.status, detail);
}

/** この時間内に操作があった通信だけが、無操作の期限を延ばす。 */
const ACTIVE_MS = 60_000;
let operatedAt = -Infinity;
// scrollは新着に合わせた自動の移動でも起きるため、使わない
for (const type of ["pointerdown", "keydown", "wheel"]) {
  window.addEventListener(type, () => (operatedAt = Date.now()), { capture: true, passive: true });
}

async function send(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers);
  // 通知を受けた自動の取得などで、期限が延び続けないようにする
  if (Date.now() - operatedAt > ACTIVE_MS) headers.set("X-Idle", "1");
  try {
    return await fetch(`/api${path}`, { ...init, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "サーバに接続できません。ネットワークを確認してください");
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await send(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return parse<T>(response);
}

/**
 * 取得した内容をファイルとして保存する。断られた場合は、理由を画面に出せるようにする。
 * 絞り込みの条件がダウンロードの履歴に残らないよう、本文で送る。
 */
export async function downloadFile(path: string, filename: string, body: object): Promise<void> {
  const response = await send(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) return parse<undefined>(response);
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  // すぐに取り消すと、保存が始まる前に失敗するブラウザがある
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export async function uploadFile(channelId: number, file: File): Promise<Attachment> {
  const response = await send(`/channels/${channelId}/files`, {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      // URLに入れるとアクセスログに残るため、ヘッダーで送る
      "X-File-Name": encodeURIComponent(file.name),
    },
    body: file,
  });
  return parse<Attachment>(response);
}

export const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : "エラーが起きました";

export type Step = "pending" | "totp" | "change_password" | "enroll_totp" | "ready";

export interface Me {
  step: Step;
  id: number;
  login_id: string;
  display_name: string;
  department: string;
  is_admin: boolean;
  has_applications: boolean;
  /** 管理者の重要な操作で、本人確認のために入力するもの */
  reauth: "code" | "password";
}

export interface Person {
  id: number;
  name: string;
  department: string;
  active: boolean;
}

export interface ChannelSummary {
  id: number;
  name: string | null;
  title: string;
  member_count: number;
  unread: number;
  is_new: boolean;
  last_at: string;
}

export interface Channel {
  id: number;
  name: string | null;
  title: string;
  owner_id: number | null;
  members: Person[];
}

export interface Attachment {
  id: string;
  name: string;
  size: number;
  preview: "image" | "audio" | null;
  warning: "executable" | "macro" | "unscannable" | null;
  /** 保存容量の上限を超えて削除され、名前と大きさだけが残っている */
  removed: boolean;
}

export type ReactionKind = "like" | "heart" | "eyes" | "pray" | "tada";

export interface Message {
  id: number;
  kind: "user" | "created" | "invited" | "left" | "removed" | "owner" | "renamed";
  author: Person;
  target: Person | null;
  body: string;
  created_at: string;
  deleted: boolean;
  mine: boolean;
  files: Attachment[];
  reactions: { kind: ReactionKind; count: number; mine: boolean }[];
  read_count: number;
}

export interface AdminUser {
  id: number;
  login_id: string;
  display_name: string;
  department: string;
  status: "pending" | "approved" | "rejected" | "suspended";
  is_admin: boolean;
  created_at: string;
  last_login_at: string | null;
  locked: boolean;
  totp: boolean;
}

export interface UserList {
  users: AdminUser[];
  total: number;
  page_size: number;
  departments: string[];
}

export interface TokenBatch {
  id: number;
  issued_at: string;
  issued_by: string;
  expires_at: string;
  revoked: boolean;
  expired: boolean;
  count: number;
  used: number;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: number | null;
  actor_login_id: string | null;
  actor_name: string | null;
  action: string;
  target: string | null;
  ip: string | null;
  attention: boolean;
  detail: Record<string, unknown>;
}
