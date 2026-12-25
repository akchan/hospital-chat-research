import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { NavLink, useParams } from "react-router";
import { NewChannelDialog } from "@/components/ChannelDialogs";
import { ChannelView } from "@/components/ChannelView";
import { Alert, Button } from "@/components/ui";
import { api, errorMessage, type ChannelSummary } from "@/lib/api";
import { cn, formatDay, formatTime } from "@/lib/utils";

const isToday = (value: string) => new Date(value).toDateString() === new Date().toDateString();

export function ChatPage() {
  const { id } = useParams();
  const channelId = id && /^\d+$/.test(id) ? Number(id) : null;
  const [creating, setCreating] = useState(false);
  const channels = useQuery({
    queryKey: ["channels"],
    queryFn: () => api<ChannelSummary[]>("GET", "/channels"),
  });
  return (
    <div className="flex h-full">
      <aside
        className={cn(
          "w-full flex-col border-r bg-surface sm:flex sm:w-72 lg:w-80",
          channelId === null ? "flex" : "hidden",
        )}
      >
        <div className="flex items-center justify-between border-b px-4 py-2.5">
          <h1 className="text-sm font-semibold">チャンネル</h1>
          <Button size="sm" variant="outline" onClick={() => setCreating(true)}>
            <Plus /> 新規作成
          </Button>
        </div>
        <nav aria-label="チャンネル一覧" className="min-h-0 flex-1 overflow-y-auto p-2">
          {channels.isError && <Alert>{errorMessage(channels.error)}</Alert>}
          {channels.data?.length === 0 && (
            <p className="p-3 text-sm text-muted-foreground">
              参加しているチャンネルはありません。「新規作成」から相手を選んで始めてください。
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
              <span className="flex items-baseline gap-2">
                <span
                  className={cn("flex-1 truncate text-sm", channel.unread > 0 && "font-semibold")}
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
                    aria-label={`未読${channel.unread}件`}
                    className="min-w-5 rounded-full bg-primary px-1.5 text-center leading-5 font-semibold text-white"
                  >
                    {channel.unread > 99 ? "99+" : channel.unread}
                  </span>
                )}
              </span>
            </NavLink>
          ))}
        </nav>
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
