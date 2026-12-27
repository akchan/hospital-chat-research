import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ReauthField } from "./parts";
import { Alert, Button, Dialog, Field, Input } from "@/components/ui";
import { api, errorMessage, type AdminUser } from "@/lib/api";
import { leaveApp } from "@/lib/session";
import { formatDateTime } from "@/lib/utils";

interface Action {
  key: string;
  label: string;
  title: string;
  text: string;
  path: string;
  body?: Record<string, unknown>;
  /** 本人確認の方法を入力させ、監査ログに残す */
  identity?: boolean;
  /** 操作している管理者本人のコードかパスワードを入力させる */
  reauth?: boolean;
  /** 自分に対して行うと、ログインし直しが必要になる */
  endsSession?: boolean;
  destructive?: boolean;
  disabled?: boolean;
  done: string;
}

function actionsFor(user: AdminUser, isSelf: boolean, channels: number | undefined): Action[] {
  const list: (Action | false)[] = [
    user.status === "approved" && {
      key: "suspend",
      label: "利用を停止",
      title: "利用を停止しますか",
      text: `すべての端末からログアウトされ、再開するまでログインできません。参加中のすべてのチャンネルからも退出します。投稿は残ります。${user.is_admin ? "管理者権限も外れます。" : ""}`,
      path: "suspend",
      // 管理者権限が外れるため、本人確認を求める
      reauth: user.is_admin,
      endsSession: true,
      destructive: true,
      done: "利用を停止しました",
    },
    user.status === "suspended" && {
      key: "resume",
      label: "利用を再開",
      title: "利用を再開しますか",
      text: "以前と同じパスワードと二要素認証でログインできるようになります。チャンネルには戻らないため、各チャンネルの参加者からの招待が必要です。管理者権限は戻りません。",
      path: "resume",
      done: "利用を再開しました",
    },
    {
      key: "leave-all",
      label: "全チャンネルから退出",
      title: "全チャンネルから退出させますか",
      text: `参加中の${channels ?? "すべての"}チャンネルから退出させます。もう一度参加するには、各チャンネルの参加者からの招待が必要です。`,
      path: "leave-all",
      disabled: channels === 0,
      destructive: true,
      done: "全チャンネルから退出させました",
    },
    {
      key: "logout-all",
      label: "全端末からログアウト",
      title: "全端末からログアウトさせますか",
      text: "端末の紛失などで、ログイン中の端末を使えなくします。",
      path: "logout-all",
      // 停止した時点で、すべての端末からログアウトしている
      disabled: user.status === "suspended",
      endsSession: true,
      done: "全端末からログアウトさせました",
    },
    !isSelf && {
      key: "reset-password",
      label: "パスワードをリセット",
      title: "適切に本人確認を行いましたか？",
      text: "仮パスワードを発行します。以前のパスワードは使えなくなり、すべての端末からログアウトされます。",
      path: "reset-password",
      identity: true,
      reauth: true,
      destructive: true,
      done: "仮パスワードを発行しました",
    },
    !isSelf &&
      user.totp && {
        key: "reset-totp",
        label: "二要素認証を解除",
        title: "適切に本人確認を行いましたか？",
        text: "登録済みの認証アプリを使えなくします。次にログインしたとき、二要素認証を登録し直します。",
        path: "reset-totp",
        identity: true,
        reauth: true,
        destructive: true,
        done: "二要素認証を解除しました",
      },
    user.locked && {
      key: "unlock",
      label: "ログイン制限を解除",
      title: "ログイン制限を解除しますか",
      text: "ログインの失敗回数を0に戻し、すぐにログインできるようにします。",
      path: "unlock",
      done: "ログイン制限を解除しました",
    },
    user.is_admin
      ? {
          key: "revoke-admin",
          label: "管理者権限を解除",
          title: "管理者権限を解除しますか",
          text: "管理画面を使えなくなります。",
          path: "admin",
          body: { is_admin: false },
          reauth: true,
          destructive: true,
          done: "管理者権限を解除しました",
        }
      : user.status === "approved" && {
          key: "grant-admin",
          label: "管理者にする",
          title: "管理者権限を付与しますか",
          text: "ユーザの承認や停止、パスワードのリセット、監査ログの閲覧ができるようになります。対象者はいったんログアウトされます。",
          path: "admin",
          body: { is_admin: true },
          reauth: true,
          done: "管理者権限を付与しました",
        },
  ];
  return list.filter((action) => action !== false);
}

export function UserDialog({
  user,
  isSelf,
  onClose,
}: {
  user: AdminUser;
  isSelf: boolean;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const [action, setAction] = useState<Action | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [credential, setCredential] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const channels = useQuery({
    queryKey: ["admin", "channel-count", user.id],
    queryFn: () => api<{ count: number }>("GET", `/admin/users/${user.id}/channel-count`),
  });
  const run = useMutation({
    mutationFn: (target: Action) =>
      api<{ password?: string }>(
        "POST",
        `/admin/users/${user.id}/${target.path}`,
        target.reauth
          ? { ...target.body, ...(target.identity && { confirmation }), credential }
          : target.body,
      ),
    onError: () => setCredential(""),
    onSuccess: async (result, target) => {
      setPassword(result.password ?? null);
      setDone(target.done);
      setAction(null);
      setConfirmation("");
      if (isSelf && target.endsSession) leaveApp();
      await client.invalidateQueries({ queryKey: ["admin"] });
      await client.invalidateQueries({ queryKey: ["me"] });
    },
  });

  if (action) {
    return (
      <Dialog title={action.title} onClose={() => setAction(null)}>
        <form
          className="grid gap-4 text-sm"
          onSubmit={(event) => {
            event.preventDefault();
            run.mutate(action);
          }}
        >
          <p className="font-medium">
            {user.display_name}（{user.login_id}）
          </p>
          <p>{action.text}</p>
          {action.identity && (
            <Field
              label="確認方法"
              hint="例：職員証を対面で確認した。入力した内容は監査ログに記録されます"
            >
              {(props) => (
                <Input
                  {...props}
                  required
                  autoFocus
                  maxLength={200}
                  value={confirmation}
                  onChange={(event) => setConfirmation(event.target.value)}
                />
              )}
            </Field>
          )}
          {action.reauth && (
            <ReauthField value={credential} onChange={setCredential} autoFocus={!action.identity} />
          )}
          {run.isError && <Alert>{errorMessage(run.error)}</Alert>}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setAction(null)}>
              キャンセル
            </Button>
            <Button
              type="submit"
              variant={action.destructive ? "destructive" : "default"}
              disabled={run.isPending || (action.identity && confirmation.trim() === "")}
            >
              {action.label}
            </Button>
          </div>
        </form>
      </Dialog>
    );
  }

  return (
    <Dialog title={`${user.display_name}（${user.login_id}）`} onClose={onClose}>
      <div className="grid gap-5 text-sm">
        {done && <Alert tone="primary">{done}</Alert>}
        {password && (
          <div className="rounded-md bg-warning-soft p-3">
            <p className="mb-2 text-warning">
              この仮パスワードを本人に伝えてください。画面を閉じると二度と表示できません。24時間で使えなくなります。
            </p>
            <output aria-label="仮パスワード" className="font-mono text-base select-all">
              {password}
            </output>
          </div>
        )}
        <dl className="grid grid-cols-[7rem_1fr] gap-y-1">
          <dt className="text-muted-foreground">登録日時</dt>
          <dd>{formatDateTime(user.created_at)}</dd>
          <dt className="text-muted-foreground">最終ログイン</dt>
          <dd>{formatDateTime(user.last_login_at)}</dd>
          <dt className="text-muted-foreground">二要素認証</dt>
          <dd>{user.totp ? "登録済み" : "未登録"}</dd>
          <dt className="text-muted-foreground">参加チャンネル</dt>
          <dd>{channels.data ? `${channels.data.count}件` : ""}</dd>
        </dl>
        <ProfileForm user={user} onSaved={() => setDone("氏名と所属を変更しました")} />
        <div className="grid grid-cols-2 gap-2 border-t pt-4">
          {actionsFor(user, isSelf, channels.data?.count).map((item) => (
            <Button
              key={item.key}
              variant="outline"
              disabled={item.disabled}
              className={item.destructive ? "text-destructive" : undefined}
              onClick={() => {
                run.reset();
                setDone(null);
                setPassword(null);
                setCredential("");
                setAction(item);
              }}
            >
              {item.label}
            </Button>
          ))}
        </div>
      </div>
    </Dialog>
  );
}

function ProfileForm({ user, onSaved }: { user: AdminUser; onSaved: () => void }) {
  const client = useQueryClient();
  const [name, setName] = useState(user.display_name);
  const [department, setDepartment] = useState(user.department);
  const save = useMutation({
    mutationFn: () => api("PATCH", `/admin/users/${user.id}`, { display_name: name, department }),
    onSuccess: async () => {
      onSaved();
      await client.invalidateQueries({ queryKey: ["admin"] });
      await client.invalidateQueries({ queryKey: ["me"] });
    },
  });
  const changed = name !== user.display_name || department !== user.department;
  return (
    <form
      className="grid gap-3 border-t pt-4"
      onSubmit={(event) => {
        event.preventDefault();
        save.mutate();
      }}
    >
      <Field label="氏名">
        {(props) => (
          <Input
            {...props}
            required
            maxLength={50}
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
        )}
      </Field>
      <Field label="所属" hint="所属を変えても、参加中のチャンネルは変わりません">
        {(props) => (
          <Input
            {...props}
            required
            maxLength={50}
            value={department}
            onChange={(event) => setDepartment(event.target.value)}
          />
        )}
      </Field>
      {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
      <Button type="submit" variant="outline" disabled={!changed || save.isPending}>
        氏名と所属を保存
      </Button>
    </form>
  );
}
