import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { PasswordForm } from "@/components/PasswordForm";
import { Alert, Button, Card, ConfirmDialog } from "@/components/ui";
import { api, errorMessage, type Me } from "@/lib/api";
import { leaveApp } from "@/lib/session";

export function AccountPage({ me }: { me: Me }) {
  const [changed, setChanged] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const logoutAll = useMutation({
    mutationFn: () => api("POST", "/auth/logout-all"),
    onSuccess: leaveApp,
  });
  return (
    <main className="h-full overflow-y-auto">
      <div className="mx-auto grid max-w-xl gap-5 p-4 sm:p-8">
        <h1 className="text-xl font-semibold">アカウント</h1>
        <Card>
          <dl className="grid grid-cols-[6rem_1fr] gap-y-2 text-sm">
            <dt className="text-muted-foreground">氏名</dt>
            <dd>{me.display_name}</dd>
            <dt className="text-muted-foreground">所属</dt>
            <dd>{me.department}</dd>
            <dt className="text-muted-foreground">職員番号</dt>
            <dd className="font-mono">{me.login_id}</dd>
          </dl>
          <p className="mt-3 text-xs text-muted-foreground">
            氏名と所属の変更は、管理者に連絡してください。
          </p>
        </Card>
        <Card>
          <h2 className="mb-1 font-semibold">パスワードの変更</h2>
          <p className="mb-4 text-sm text-muted-foreground">
            変更すると、他の端末ではログアウトされます。
          </p>
          <div className="grid gap-4">
            {changed && <Alert tone="primary">パスワードを変更しました</Alert>}
            <PasswordForm loginId={me.login_id} onDone={() => setChanged(true)} />
          </div>
        </Card>
        <Card>
          <h2 className="mb-1 font-semibold">すべての端末からログアウト</h2>
          <p className="mb-4 text-sm text-muted-foreground">
            端末を紛失したときや、共用の端末でログアウトを忘れたときに使います。
          </p>
          <Button variant="outline" onClick={() => setConfirming(true)}>
            すべての端末からログアウト
          </Button>
        </Card>
        {confirming && (
          <ConfirmDialog
            title="すべての端末からログアウトしますか"
            action="ログアウトする"
            pending={logoutAll.isPending}
            error={logoutAll.isError ? errorMessage(logoutAll.error) : undefined}
            onConfirm={() => logoutAll.mutate()}
            onClose={() => setConfirming(false)}
          >
            <p>この端末を含めて、ログインし直しが必要になります。</p>
          </ConfirmDialog>
        )}
      </div>
    </main>
  );
}
