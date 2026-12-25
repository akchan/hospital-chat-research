import { useMutation } from "@tanstack/react-query";
import { LogOut, MessagesSquare, Settings, UserRound } from "lucide-react";
import { NavLink, Outlet } from "react-router";
import { Button } from "@/components/ui";
import { api, type Me } from "@/lib/api";
import { leaveApp, useServerEvents } from "@/lib/session";
import { cn } from "@/lib/utils";

const link = ({ isActive }: { isActive: boolean }) =>
  cn(
    "flex h-9 items-center gap-1.5 rounded-md px-3 text-sm font-medium hover:bg-muted [&_svg]:size-4",
    isActive && "bg-primary-soft text-primary-hover",
  );

export function Layout({ me }: { me: Me }) {
  useServerEvents();
  const logout = useMutation({
    mutationFn: () => api("POST", "/auth/logout"),
    onSuccess: leaveApp,
  });
  return (
    <div className="flex h-dvh flex-col">
      <header className="flex h-14 shrink-0 items-center gap-1 border-b bg-surface px-3 sm:px-4">
        <span className="mr-2 hidden items-center gap-2 font-semibold text-primary sm:flex">
          <MessagesSquare className="size-5" aria-hidden /> 院内チャット
        </span>
        <nav className="flex gap-1">
          <NavLink to="/" className={link}>
            <MessagesSquare aria-hidden /> チャット
          </NavLink>
          {me.is_admin && (
            <NavLink to="/admin" className={link}>
              <Settings aria-hidden /> 管理
              {me.has_applications && (
                <span className="size-2 rounded-full bg-destructive">
                  <span className="sr-only">未処理の申請あり</span>
                </span>
              )}
            </NavLink>
          )}
        </nav>
        <div className="ml-auto flex min-w-0 items-center gap-1">
          <NavLink to="/account" className={(state) => cn(link(state), "min-w-0")}>
            <UserRound aria-hidden />
            <span className="truncate">{me.display_name}</span>
          </NavLink>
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
        </div>
      </header>
      {logout.isError && (
        <p role="alert" className="bg-destructive-soft px-4 py-2 text-sm text-destructive">
          ログアウトできませんでした。もう一度やり直してください
        </p>
      )}
      <div className="min-h-0 flex-1">
        <Outlet />
      </div>
    </div>
  );
}
