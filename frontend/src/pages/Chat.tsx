import { useQuery } from "@tanstack/react-query";
import { Hash, Plus } from "lucide-react";
import { useState } from "react";
import { NavLink, useParams } from "react-router";
import { NewChannelDialog } from "@/components/ChannelDialogs";
import { ChannelView } from "@/components/ChannelView";
import { Alert } from "@/components/ui";
import { api, errorMessage, type ChannelSummary, type Me } from "@/lib/api";
import { Brand, UserBar } from "@/pages/Layout";
import { cn, formatDay, formatTime } from "@/lib/utils";

const isToday = (value: string) => new Date(value).toDateString() === new Date().toDateString();

export function ChatPage({ me }: { me: Me }) {
  const { id } = useParams();
  const channelId = id && /^\d+$/.test(id) ? Number(id) : null;
  const [creating, setCreating] = useState(false);
  const channels = useQuery({
    queryKey: ["channels"],
    queryFn: () => api<ChannelSummary[]>("GET", "/channels"),
  });
  return (
    <div className="flex min-h-0 flex-1">
      <aside
        className={cn(
          "w-full flex-col border-r bg-surface sm:flex sm:w-72 lg:w-80",
          channelId === null ? "flex" : "hidden",
        )}
      >
        <h1 className="flex h-13 shrink-0 items-center border-b px-4">
          <Brand />
        </h1>
        <nav aria-label="チャンネル一覧" className="min-h-0 flex-1 overflow-y-auto p-2">
          {channels.isError && <Alert>{errorMessage(channels.error)}</Alert>}
          {channels.data?.length === 0 && (
            <p className="p-3 text-sm text-muted-foreground">
              参加しているチャンネルはありません。「新規作成」から始めてください。
            </p>
          )}
          {channels.data?.map((channel) => (
            <NavLink
              key={channel.id}
              to={`/channels/${channel.id}`}
              className={({ isActive }) =>
                cn(
                  "mb-0.5 block rounded-md px-3 py-2 hover:bg-muted",
                  isActive && "bg-primary-soft hover:bg-primary-soft",
                )
              }
            >
              <span className="flex items-center gap-2">
                {channel.is_new && (
                  <span className="size-2 shrink-0 rounded-full bg-primary" title="新しい招待">
                    <span className="sr-only">新しい招待</span>
                  </span>
                )}
                {/* 名前は自由に付けられるため、氏名を並べた自動の表示と区別する */}
                {channel.name !== null && (
                  <span className="shrink-0 text-muted-foreground" title="名前を付けたチャンネル">
                    <Hash className="size-3.5" aria-hidden />
                    <span className="sr-only">名前を付けたチャンネル</span>
                  </span>
                )}
                <span
                  className={cn(
                    "flex-1 truncate text-sm",
                    (channel.unread > 0 || channel.is_new) && "font-semibold",
                  )}
                >
                  {channel.title}
                </span>
                <span className="text-xs text-muted-foreground">
                  {isToday(channel.last_at)
                    ? formatTime(channel.last_at)
                    : formatDay(channel.last_at).replace(/^\d+年/, "")}
                </span>
              </span>
              <span className="flex items-center gap-2 text-xs text-muted-foreground">
                <span className="flex-1">{channel.member_count}人</span>
                {channel.unread > 0 && (
                  <span
                    aria-label={channel.unread > 99 ? "未読100件以上" : `未読${channel.unread}件`}
                    className="min-w-5 rounded-full bg-primary px-1.5 text-center leading-5 font-semibold text-white"
                  >
                    {channel.unread > 99 ? "99+" : channel.unread}
                  </span>
                )}
              </span>
            </NavLink>
          ))}
          <button
            type="button"
            className="flex w-full items-center gap-2 rounded-md px-3 py-2.5 text-sm text-primary-hover hover:bg-muted"
            onClick={() => setCreating(true)}
          >
            <Plus className="size-4" aria-hidden /> 新規作成
          </button>
        </nav>
        <UserBar me={me} />
      </aside>
      <main className={cn("min-w-0 flex-1", channelId === null && "hidden sm:block")}>
        {channelId === null ? (
          <p className="flex h-full items-center justify-center text-sm text-muted-foreground">
            チャンネルを選んでください
          </p>
        ) : (
          <ChannelView key={channelId} channelId={channelId} />
        )}
      </main>
      {creating && <NewChannelDialog onClose={() => setCreating(false)} />}
    </div>
  );
}
