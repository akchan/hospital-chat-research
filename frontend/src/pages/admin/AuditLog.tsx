import { useMutation, useQuery } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";
import { Cell, Pager, Table } from "./parts";
import { Alert, Badge, Button, Input, Select } from "@/components/ui";
import { api, downloadFile, errorMessage, type AuditEntry } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";

const ACTIONS: Record<string, string> = {
  "admin.created": "最初の管理者を作成",
  "admin.granted": "管理者権限を付与",
  "admin.recovered": "復旧コマンドを実行",
  "admin.revoked": "管理者権限を解除",
  "audit.exported": "監査ログをCSVで保存",
  "audit.viewed": "監査ログを閲覧",
  "backup.restored": "バックアップから復元",
  "channel.created": "チャンネルを作成",
  "channel.invited": "チャンネルに招待",
  "channel.left": "チャンネルから退出",
  "channel.owner_changed": "チャンネル管理者を変更",
  "channel.removed": "メンバーを退出させる",
  "channel.renamed": "チャンネル名を変更",
  "channel.viewed": "チャンネルを閲覧",
  "file.bulk_download": "大量のダウンロード",
  "file.discarded": "未投稿のファイルを取り消し",
  "file.downloaded": "ファイルをダウンロード",
  "file.previewed": "ファイルをプレビュー",
  "file.removed_over_quota": "容量超過でファイルを削除",
  "file.uploaded": "ファイルをアップロード",
  "file.virus_found": "ウイルスを検出",
  "key.replaced": "暗号化の鍵を交換",
  "login.failed": "ログインに失敗",
  "login.ip_blocked": "接続元を制限",
  "login.locked": "ログインを制限",
  "login.password_accepted": "パスワードを確認",
  "login.succeeded": "ログイン",
  "login.unlocked": "ログイン制限を解除",
  logout: "ログアウト",
  "logout.all": "全端末からログアウト",
  "message.deleted": "メッセージを削除",
  "message.posted": "メッセージを投稿",
  "password.change_blocked": "パスワードの変更を制限",
  "password.changed": "パスワードを変更",
  "password.reset": "パスワードをリセット",
  "registration.approved": "登録を承認",
  "registration.conflict": "登録済みの職員番号で申請",
  "registration.rejected": "登録を却下",
  "registration.submitted": "登録を申請",
  "sessions.ended": "全員のログインを解除",
  "reauth.failed": "本人確認に失敗",
  "reauth.blocked": "本人確認を制限",
  "token.issued": "登録用トークンを発行",
  "token.revoked": "登録用トークンを失効",
  "totp.enrolled": "二要素認証を登録",
  "totp.reset": "二要素認証を解除",
  "user.left_all": "全チャンネルから退出",
  "user.profile_changed": "氏名・所属を変更",
  "user.resumed": "利用を再開",
  "user.suspended": "利用を停止",
  "users.exported": "ユーザ一覧をCSVで保存",
  "users.seeded": "テスト用のユーザを作成",
};

interface AuditPage {
  entries: AuditEntry[];
  more: boolean;
  actions: string[];
}

/** 日付の欄はその端末の時刻で解釈し、サーバにはUTCで送る。 */
function dayStart(value: string, offset = 0) {
  const date = new Date(`${value}T00:00:00`);
  date.setDate(date.getDate() + offset);
  return date.toISOString();
}

export function AuditLog() {
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [attention, setAttention] = useState(false);
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [page, setPage] = useState(1);
  const deferredActor = useDeferredValue(actor.trim());
  // 絞り込みの条件がURLに残らないよう、本文で送る
  const filter = {
    actor: deferredActor,
    action,
    attention,
    since: since ? dayStart(since) : null,
    until: until ? dayStart(until, 1) : null,
  };
  const list = useQuery({
    queryKey: ["admin", "audit", filter, page],
    queryFn: () => api<AuditPage>("POST", "/admin/audit", { ...filter, page }),
    placeholderData: (previous) => previous,
  });
  const save = useMutation({
    mutationFn: () => downloadFile("/admin/audit.csv", "audit.csv", filter),
  });
  const reset = <T,>(set: (value: T) => void) => {
    return (value: T) => {
      set(value);
      setPage(1);
      save.reset();
    };
  };
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Input
          type="search"
          aria-label="操作した人で絞り込み"
          placeholder="氏名か職員番号"
          className="w-44"
          maxLength={50}
          value={actor}
          onChange={(event) => reset(setActor)(event.target.value)}
        />
        <Select
          aria-label="操作で絞り込み"
          value={action}
          onChange={(event) => reset(setAction)(event.target.value)}
        >
          <option value="">すべての操作</option>
          {list.data?.actions.map((name) => (
            <option key={name} value={name}>
              {ACTIONS[name] ?? name}
            </option>
          ))}
        </Select>
        <Input
          type="date"
          aria-label="開始日"
          className="w-40"
          value={since}
          onChange={(event) => reset(setSince)(event.target.value)}
        />
        〜
        <Input
          type="date"
          aria-label="終了日"
          className="w-40"
          value={until}
          onChange={(event) => reset(setUntil)(event.target.value)}
        />
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            className="size-4 accent-primary"
            checked={attention}
            onChange={(event) => reset(setAttention)(event.target.checked)}
          />
          要確認だけ
        </label>
        <span className="flex-1" />
        <Button variant="outline" disabled={save.isPending} onClick={() => save.mutate()}>
          CSVで保存
        </Button>
      </div>
      {list.isError && <Alert>{errorMessage(list.error)}</Alert>}
      {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
      <Table headers={["日時", "操作した人", "操作", "対象", "接続元IP", "詳細"]}>
        {list.data?.entries.map((entry) => (
          <tr key={entry.id}>
            <Cell className="whitespace-nowrap">{formatDateTime(entry.at)}</Cell>
            <Cell>
              {entry.actor_name ?? "なし"}
              {entry.actor_login_id && (
                <span className="block font-mono text-xs text-muted-foreground">
                  {entry.actor_login_id}
                </span>
              )}
            </Cell>
            <Cell>
              {ACTIONS[entry.action] ?? entry.action}
              {entry.attention && (
                <Badge tone="warning" className="ml-1.5">
                  要確認
                </Badge>
              )}
            </Cell>
            <Cell className="font-mono text-xs">{entry.target}</Cell>
            <Cell className="font-mono text-xs">{entry.ip}</Cell>
            <Cell className="max-w-64 text-xs break-all text-muted-foreground">
              {Object.entries(entry.detail)
                .map(([key, value]) => `${key}: ${JSON.stringify(value)}`)
                .join(" / ")}
            </Cell>
          </tr>
        ))}
      </Table>
      <Pager page={page} hasNext={list.data?.more ?? false} onChange={setPage} />
    </div>
  );
}
