import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { PasswordForm } from "./PasswordForm";
import { Alert, Button, ConfirmDialog, Dialog } from "./ui";
import { api, errorMessage, type Me } from "@/lib/api";
import { leaveApp } from "@/lib/session";

export function AccountDialog({ me, onClose }: { me: Me; onClose: () => void }) {
  const [changed, setChanged] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const logoutAll = useMutation({
    mutationFn: () => api("POST", "/auth/logout-all"),
    onSuccess: leaveApp,
  });
  return (
    <Dialog title="アカウント" onClose={onClose}>
      <div className="grid gap-5">
        <section>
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
        </section>
        <section className="border-t pt-5">
          <h3 className="mb-4 font-semibold">パスワードの変更</h3>
          <div className="grid gap-4">
            {changed && <Alert tone="primary">パスワードを変更しました</Alert>}
            <PasswordForm loginId={me.login_id} onDone={() => setChanged(true)} />
          </div>
        </section>
        <section className="border-t pt-5">
          <h3 className="mb-1 font-semibold">すべての端末からログアウト</h3>
          <p className="mb-4 text-sm text-muted-foreground">
            端末を紛失したときや、共用の端末でログアウトを忘れたときに使います。
          </p>
          <Button variant="outline" onClick={() => setConfirming(true)}>
            すべての端末からログアウト
          </Button>
        </section>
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
    </Dialog>
  );
}
