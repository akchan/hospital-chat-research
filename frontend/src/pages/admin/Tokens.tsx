import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Cell, ReauthField, Table } from "./parts";
import { Alert, Badge, Button, Card, ConfirmDialog, Dialog, Field, Input } from "@/components/ui";
import { api, errorMessage, type TokenBatch } from "@/lib/api";
import { formatDateTime, saveCsv } from "@/lib/utils";

interface Issued {
  id: number;
  expires_at: string;
  tokens: string[];
}

export function Tokens() {
  const client = useQueryClient();
  const [count, setCount] = useState("10");
  const [credential, setCredential] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [revoking, setRevoking] = useState<TokenBatch | null>(null);
  const batches = useQuery({
    queryKey: ["admin", "tokens"],
    queryFn: () => api<TokenBatch[]>("GET", "/admin/token-batches"),
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["admin", "tokens"] });
  const issue = useMutation({
    mutationFn: () =>
      api<Issued>("POST", "/admin/token-batches", { count: Number(count), credential }),
    onError: () => setCredential(""),
    onSuccess: async (result) => {
      setCredential("");
      setIssued(result);
      await refresh();
    },
  });
  const revoke = useMutation({
    mutationFn: (id: number) => api("POST", `/admin/token-batches/${id}/revoke`),
    onSuccess: async () => {
      setRevoking(null);
      await refresh();
    },
  });
  return (
    <div className="grid gap-5">
      <Card>
        <h2 className="mb-1 font-semibold">トークンの発行</h2>
        <p className="mb-4 text-sm text-muted-foreground">
          利用を申請する人に1つずつ、院内便など安全な方法で渡してください。トークンは1回だけ使えます。誰に渡したかはシステムに記録されません。
        </p>
        <form
          className="grid max-w-sm gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            issue.mutate();
          }}
        >
          <Field label="発行数（500まで）">
            {(props) => (
              <Input
                {...props}
                type="number"
                min={1}
                max={500}
                required
                className="w-32"
                value={count}
                onChange={(event) => setCount(event.target.value)}
              />
            )}
          </Field>
          <ReauthField value={credential} onChange={setCredential} />
          {issue.isError && <Alert>{errorMessage(issue.error)}</Alert>}
          <Button type="submit" className="justify-self-start" disabled={issue.isPending}>
            発行する
          </Button>
        </form>
      </Card>
      {batches.isError && <Alert>{errorMessage(batches.error)}</Alert>}
      <Table headers={["発行番号", "発行日時", "発行者", "期限", "使用済み", "状態", ""]}>
        {batches.data?.map((batch) => (
          <tr key={batch.id}>
            <Cell>{batch.id}</Cell>
            <Cell className="whitespace-nowrap">{formatDateTime(batch.issued_at)}</Cell>
            <Cell>{batch.issued_by}</Cell>
            <Cell className="whitespace-nowrap">{formatDateTime(batch.expires_at)}</Cell>
            <Cell>
              {batch.used} / {batch.count}
            </Cell>
            <Cell>
              {batch.revoked ? (
                <Badge tone="destructive">失効</Badge>
              ) : batch.expired ? (
                <Badge>期限切れ</Badge>
              ) : (
                <Badge tone="primary">有効</Badge>
              )}
            </Cell>
            <Cell className="text-right">
              {!batch.revoked && !batch.expired && batch.used < batch.count && (
                <Button size="sm" variant="outline" onClick={() => setRevoking(batch)}>
                  失効させる
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      {issued && (
        <Dialog
          title={`発行番号 ${issued.id} のトークン（${issued.tokens.length}件）`}
          onClose={() => setIssued(null)}
        >
          <div className="grid gap-4 text-sm">
            <Alert tone="warning">この画面を閉じると、トークンは二度と表示できません。</Alert>
            <ul
              aria-label="発行したトークン"
              className="max-h-64 overflow-y-auto rounded-md border p-3 font-mono select-text"
            >
              {issued.tokens.map((token) => (
                <li key={token}>{token}</li>
              ))}
            </ul>
            <Button
              onClick={() =>
                saveCsv(`tokens-${issued.id}.csv`, [
                  ["発行番号", "登録用トークン", "期限"],
                  ...issued.tokens.map((token) => [
                    String(issued.id),
                    token,
                    formatDateTime(issued.expires_at),
                  ]),
                ])
              }
            >
              CSVで保存
            </Button>
          </div>
        </Dialog>
      )}
      {revoking && (
        <ConfirmDialog
          title={`発行番号 ${revoking.id} を失効させますか`}
          action="失効させる"
          pending={revoke.isPending}
          error={revoke.isError ? errorMessage(revoke.error) : undefined}
          onConfirm={() => revoke.mutate(revoking.id)}
          onClose={() => setRevoking(null)}
        >
          <p>
            未使用の{revoking.count - revoking.used}
            件が使えなくなります。登録済みのユーザには影響しません。
          </p>
        </ConfirmDialog>
      )}
    </div>
  );
}
