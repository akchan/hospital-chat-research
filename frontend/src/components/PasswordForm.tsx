import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Alert, Button, Field, Input } from "./ui";
import { api, errorMessage } from "@/lib/api";

export const PASSWORD_HINT = "13文字以上で、英字と数字の両方を入れてください";

export function PasswordForm({ loginId, onDone }: { loginId: string; onDone?: () => void }) {
  const client = useQueryClient();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const mismatch = again !== "" && next !== again;
  const change = useMutation({
    mutationFn: () =>
      api("POST", "/auth/password", { current_password: current, new_password: next }),
    onSuccess: async () => {
      setCurrent("");
      setNext("");
      setAgain("");
      onDone?.();
      await client.invalidateQueries({ queryKey: ["me"] });
    },
  });
  return (
    <form
      className="grid gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        change.mutate();
      }}
    >
      {/* パスワードマネージャーが、どの職員番号のパスワードかを判別するために使う */}
      <input type="text" name="username" autoComplete="username" value={loginId} readOnly hidden />
      <Field label="現在のパスワード">
        {(props) => (
          <Input
            {...props}
            type="password"
            name="current-password"
            autoComplete="current-password"
            required
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
          />
        )}
      </Field>
      <Field label="新しいパスワード" hint={PASSWORD_HINT}>
        {(props) => (
          <Input
            {...props}
            type="password"
            name="new-password"
            autoComplete="new-password"
            required
            minLength={13}
            maxLength={128}
            value={next}
            onChange={(event) => setNext(event.target.value)}
          />
        )}
      </Field>
      <Field label="新しいパスワード（もう一度）">
        {(props) => (
          <Input
            {...props}
            type="password"
            name="confirm-password"
            autoComplete="new-password"
            required
            value={again}
            onChange={(event) => setAgain(event.target.value)}
          />
        )}
      </Field>
      {mismatch && <Alert>新しいパスワードが一致していません</Alert>}
      {change.isError && <Alert>{errorMessage(change.error)}</Alert>}
      <Button type="submit" disabled={change.isPending || next === "" || next !== again}>
        パスワードを変更
      </Button>
    </form>
  );
}
