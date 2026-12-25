import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { PASSWORD_HINT } from "@/components/PasswordForm";
import { Alert, Button, buttonVariants, Field, Input } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { AuthCard } from "./AuthCard";

const empty = {
  token: "",
  login_id: "",
  display_name: "",
  department: "",
  password: "",
};

export function RegisterPage() {
  const [form, setForm] = useState(empty);
  const [again, setAgain] = useState("");
  const register = useMutation({ mutationFn: () => api("POST", "/register", form) });

  if (register.isSuccess) {
    return (
      <AuthCard title="申請を受け付けました">
        <p className="mb-6 text-sm">管理者が承認すると、ログインして利用できます。</p>
        <Link to="/login" className={buttonVariants()}>
          ログイン画面へ
        </Link>
      </AuthCard>
    );
  }
  const bind = (key: keyof typeof empty) => ({
    value: form[key],
    required: true,
    onChange: (event: { target: { value: string } }) =>
      setForm({ ...form, [key]: event.target.value }),
  });
  return (
    <AuthCard title="利用の申請">
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          register.mutate();
        }}
      >
        <Field label="登録用トークン" hint="管理者から受け取った16文字のトークンです">
          {(props) => (
            <Input
              {...props}
              {...bind("token")}
              name="token"
              autoComplete="off"
              autoCapitalize="characters"
              className="font-mono uppercase"
              maxLength={32}
            />
          )}
        </Field>
        <Field label="職員番号" hint="ログインに使います。他の利用者には表示されません">
          {(props) => (
            <Input
              {...props}
              {...bind("login_id")}
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              maxLength={32}
            />
          )}
        </Field>
        <Field label="氏名">
          {(props) => (
            <Input
              {...props}
              {...bind("display_name")}
              name="name"
              autoComplete="name"
              maxLength={50}
            />
          )}
        </Field>
        <Field label="所属">
          {(props) => <Input {...props} {...bind("department")} name="department" maxLength={50} />}
        </Field>
        <Field label="パスワード" hint={PASSWORD_HINT}>
          {(props) => (
            <Input
              {...props}
              {...bind("password")}
              type="password"
              name="new-password"
              autoComplete="new-password"
              minLength={13}
              maxLength={128}
            />
          )}
        </Field>
        <Field label="パスワード（もう一度）">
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
        {again !== "" && again !== form.password && <Alert>パスワードが一致していません</Alert>}
        {register.isError && <Alert>{errorMessage(register.error)}</Alert>}
        <Button type="submit" disabled={register.isPending || again !== form.password}>
          申請する
        </Button>
        <Link to="/login" className="text-center text-sm text-primary underline">
          ログイン画面に戻る
        </Link>
      </form>
    </AuthCard>
  );
}
