import { useMutation } from "@tanstack/react-query";
import { LogOut, MessagesSquare, Settings, UserRound } from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet } from "react-router";
import { AccountDialog } from "@/components/AccountDialog";
import { Alert, Button, Dialog } from "@/components/ui";
import { api, type Me } from "@/lib/api";
import { leaveApp, useServerEvents } from "@/lib/session";
import { cn } from "@/lib/utils";

const link = ({ isActive }: { isActive: boolean }) =>
  cn(
    "flex h-9 items-center gap-1.5 rounded-md px-3 text-sm font-medium hover:bg-muted [&_svg]:size-4",
    isActive && "bg-primary-soft text-primary-hover",
  );

export function Layout() {
  useServerEvents();
  return (
    <div className="flex h-dvh flex-col">
      <Outlet />
    </div>
  );
}

export function Brand() {
  return (
    <span className="flex items-center gap-2 font-semibold text-primary">
      <MessagesSquare className="size-5" aria-hidden /> 院内チャット
    </span>
  );
}

/** 管理画面の上部に出すメニュー。 */
export function MenuBar({ me }: { me: Me }) {
  return (
    <header className="flex h-14 shrink-0 items-center gap-1 border-b bg-surface px-3 sm:px-4">
      <div className="mr-2 hidden sm:block">
        <Brand />
      </div>
      <nav className="flex gap-1">
        <NavLink to="/" className={link}>
          <MessagesSquare aria-hidden /> チャット
        </NavLink>
        <AdminLink me={me} />
      </nav>
      <div className="ml-auto flex min-w-0 items-center gap-1">
        <AccountButton me={me} />
        <LogoutButton />
      </div>
    </header>
  );
}

/** チャンネル一覧の下に出す、自分のアカウントと管理画面への操作。 */
export function UserBar({ me }: { me: Me }) {
  return (
    <div className="flex shrink-0 items-center gap-1 border-t p-3">
      <div className="flex min-w-0 flex-1">
        <AccountButton me={me} />
      </div>
      {me.is_admin && <AdminLink me={me} />}
      <LogoutButton />
    </div>
  );
}

function AdminLink({ me }: { me: Me }) {
  return (
    <NavLink to="/admin" className={(state) => cn(link(state), "shrink-0")}>
      <Settings aria-hidden /> 管理
      {me.has_applications && (
        <span className="size-2 rounded-full bg-destructive">
          <span className="sr-only">未処理の申請あり</span>
        </span>
      )}
    </NavLink>
  );
}

function AccountButton({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        className={cn(link({ isActive: false }), "min-w-0")}
        aria-label={`アカウント（${me.display_name}）`}
        title="アカウント"
        aria-haspopup="dialog"
        onClick={() => setOpen(true)}
      >
        <UserRound className="shrink-0" aria-hidden />
        <span className="truncate">{me.display_name}</span>
      </button>
      {open && <AccountDialog me={me} onClose={() => setOpen(false)} />}
    </>
  );
}

function LogoutButton() {
  const logout = useMutation({
    mutationFn: () => api("POST", "/auth/logout"),
    onSuccess: leaveApp,
  });
  return (
    <>
      <Button
        variant="ghost"
        size="icon"
        aria-label="ログアウト"
        title="ログアウト"
        disabled={logout.isPending}
        onClick={() => logout.mutate()}
      >
        <LogOut />
      </Button>
      {logout.isError && (
        <Dialog title="ログアウト" onClose={() => logout.reset()}>
          <Alert>ログアウトできませんでした。もう一度やり直してください</Alert>
        </Dialog>
      )}
    </>
  );
}
