import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { PasswordForm } from "@/components/PasswordForm";
import { Alert, Button, buttonVariants, Field, Input } from "@/components/ui";
import { api, ApiError, errorMessage, type Me } from "@/lib/api";
import { leaveApp } from "@/lib/session";
import { AuthCard } from "./AuthCard";

export function LoginPage({ me }: { me: Me | null }) {
  switch (me?.step) {
    case "pending":
      return (
        <AuthCard title="承認待ちです">
          <p className="mb-6 text-sm">
            登録の申請を受け付けました。管理者が承認すると利用できます。承認後にもう一度ログインしてください。
          </p>
          <BackToLogin />
        </AuthCard>
      );
    case "totp":
      return <TotpStep />;
    case "change_password":
      return (
        <AuthCard title="パスワードを変更してください">
          <p className="mb-5 text-sm">
            仮パスワードでログインしています。続けるには、新しいパスワードを設定してください。
          </p>
          <div className="grid gap-4">
            <PasswordForm loginId={me.login_id} />
            <BackToLogin />
          </div>
        </AuthCard>
      );
    case "enroll_totp":
      return <EnrollStep />;
    default:
      return <PasswordStep />;
  }
}

function BackToLogin() {
  const logout = useMutation({
    mutationFn: () => api("POST", "/auth/logout"),
    onSettled: leaveApp,
  });
  return (
    <Button variant="ghost" onClick={() => logout.mutate()}>
      ログイン画面に戻る
    </Button>
  );
}

function PasswordStep() {
  const client = useQueryClient();
  const [loginId, setLoginId] = useState("");
  const [password, setPassword] = useState("");
  const login = useMutation({
    mutationFn: () => api("POST", "/auth/login", { login_id: loginId, password }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["me"] }),
    onError: () => setPassword(""),
  });
  return (
    <AuthCard title="ログイン">
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          login.mutate();
        }}
      >
        <Field label="職員番号">
          {(props) => (
            <Input
              {...props}
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              required
              autoFocus
              value={loginId}
              onChange={(event) => setLoginId(event.target.value)}
            />
          )}
        </Field>
        <Field label="パスワード">
          {(props) => (
            <Input
              {...props}
              type="password"
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          )}
        </Field>
        {login.isError && <Alert>{errorMessage(login.error)}</Alert>}
        <Button type="submit" disabled={login.isPending}>
          ログイン
        </Button>
      </form>
      <p className="mt-6 text-sm text-muted-foreground">
        はじめて使う場合は、管理者から受け取った登録用トークンで
        <Link to="/register" className="text-primary underline">
          利用を申請
        </Link>
        してください。パスワードを忘れた場合は、管理者に連絡してください。
      </p>
    </AuthCard>
  );
}

function CodeForm({
  path,
  submit,
  children,
}: {
  path: string;
  submit: string;
  children?: ReactNode;
}) {
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const verify = useMutation({
    mutationFn: () => api("POST", path, { code: code.replace(/\s/g, "") }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["me"] }),
    onError: async (error) => {
      setCode("");
      // 制限時間を過ぎたときや利用が止められたときは、最初からやり直す
      if (error instanceof ApiError && error.status === 401) {
        await client.invalidateQueries({ queryKey: ["me"] });
      }
    },
  });
  return (
    <form
      className="grid gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        verify.mutate();
      }}
    >
      {children}
      <Field label="6桁のコード">
            name="code"
        {(props) => (
          <Input
            {...props}
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            autoFocus
            maxLength={7}
            className="text-center font-mono text-lg tracking-widest"
            value={code}
            onChange={(event) => setCode(event.target.value)}
          />
        )}
      </Field>
      {verify.isError && <Alert>{errorMessage(verify.error)}</Alert>}
      <Button type="submit" disabled={verify.isPending}>
        {submit}
      </Button>
      <BackToLogin />
    </form>
  );
}

function TotpStep() {
  return (
    <AuthCard title="二要素認証">
      <CodeForm path="/auth/totp" submit="確認">
        <p className="text-sm">認証アプリに表示されているコードを、5分以内に入力してください。</p>
      </CodeForm>
      <p className="mt-6 text-xs text-muted-foreground">
        端末を紛失した、機種を変更したなどでコードが分からない場合は、管理者に連絡してください。
      </p>
    </AuthCard>
  );
}

interface Setup {
  secret: string;
  uri: string;
  qr: string;
}

function EnrollStep() {
  const setup = useQuery({
    queryKey: ["totp-setup"],
    queryFn: () => api<Setup>("POST", "/auth/totp/setup"),
    staleTime: Infinity,
    gcTime: 0,
  });
  return (
    <AuthCard title="二要素認証の登録">
      {setup.isError && <Alert>{errorMessage(setup.error)}</Alert>}
      {setup.data && (
        <CodeForm path="/auth/totp/activate" submit="登録して始める">
          <p className="text-sm">
            Google AuthenticatorやMicrosoft
            Authenticatorなどの認証アプリでQRコードを読み取り、表示された6桁のコードを入力してください。
          </p>
          <img
            src={setup.data.qr}
            alt="認証アプリに登録するQRコード"
            className="mx-auto size-48 rounded-md border"
          />
          <a href={setup.data.uri} className={buttonVariants({ variant: "outline" })}>
            この端末の認証アプリで開く
          </a>
          <div className="rounded-md bg-muted p-3 text-sm">
            <p className="mb-1 text-xs text-muted-foreground">
              読み取れない場合は、このキーを認証アプリに入力してください
            </p>
            <output aria-label="手入力用のキー" className="font-mono break-all select-all">
              {setup.data.secret}
            </output>
          </div>
        </CodeForm>
      )}
    </AuthCard>
  );
}
