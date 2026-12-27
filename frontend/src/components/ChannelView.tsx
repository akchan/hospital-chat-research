import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Hash, LogOut, Pencil, UserPlus, Users } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { InviteDialog, LeaveDialog, MembersDialog, RenameDialog } from "./ChannelDialogs";
import { Composer } from "./Composer";
import { MessageItem, SystemNote } from "./MessageItem";
import { Alert, Button, buttonVariants } from "./ui";
import {
  api,
  errorMessage,
  type Channel,
  type ChannelSummary,
  type Message,
  type Person,
} from "@/lib/api";
import { useMe } from "@/lib/session";
import { cn, formatDay } from "@/lib/utils";

interface Page {
  messages: Message[];
  more: boolean;
}

type DialogName = "invite" | "members" | "rename" | "leave";

/** 名前を付けたチャンネルは、名前だけでは誰とのやり取りか分からないため、氏名を併記する。 */
function memberNames(members: Person[], me: number | undefined) {
  const others = members.filter((user) => user.id !== me);
  if (others.length === 0) return "（参加者は自分だけ）";
  const names = others.slice(0, 4).map((user) => user.name);
  const rest = others.length - names.length;
  return names.join("、") + (rest > 0 ? ` ほか${rest}人` : "");
}

export function ChannelView({ channelId }: { channelId: number }) {
  const [dialog, setDialog] = useState<DialogName | null>(null);
  const me = useMe().data?.id;
  const channel = useQuery({
    queryKey: ["channel", channelId],
    queryFn: () => api<Channel>("GET", `/channels/${channelId}`),
  });
  const messages = useInfiniteQuery({
    queryKey: ["messages", channelId],
    queryFn: ({ pageParam }) =>
      api<Page>(
        "GET",
        `/channels/${channelId}/messages${pageParam === null ? "" : `?before=${pageParam}`}`,
      ),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => (last.more ? last.messages.at(-1)?.id : undefined),
    // 開き直したときは必ず取り直す。閲覧の記録にも必要
    gcTime: 0,
    // 隠れた画面で取得すると、見ていないメッセージが閲覧として記録される
    refetchOnReconnect: () => document.visibilityState === "visible",
  });
  useClosingNotice(channelId);

  const items = messages.data?.pages.flatMap((page) => page.messages).reverse() ?? [];
  const latest = items.at(-1)?.id ?? 0;
  useReadMark(channelId, latest);
  const scroller = useStickyScroll(!channel.isError, items.at(0)?.id ?? 0, latest);

  // 退出させられたときに開いていた画面を、招待し直されたときに表示しない
  if (channel.isError && dialog) setDialog(null);
  if (channel.isError) {
    return (
      <div className="grid gap-3 p-6">
        <Alert>{errorMessage(channel.error)}</Alert>
        <Link to="/" className="text-sm text-primary underline">
          チャンネル一覧に戻る
        </Link>
      </div>
    );
  }
  const data = channel.data;
  const actions = [
    { name: "members", label: "参加者", icon: Users },
    { name: "invite", label: "招待", icon: UserPlus },
    { name: "rename", label: "名前を変更", icon: Pencil },
    { name: "leave", label: "退出", icon: LogOut },
  ] as const;
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-13 shrink-0 items-center gap-1 border-b bg-surface px-2 sm:px-4">
        <Link
          to="/"
          aria-label="一覧に戻る"
          className={cn(buttonVariants({ variant: "ghost", size: "icon" }), "sm:hidden")}
        >
          <ArrowLeft />
        </Link>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1">
            {data?.name && (
              <Hash
                role="img"
                aria-label="名前を付けたチャンネル"
                className="size-4 shrink-0 text-muted-foreground"
              />
            )}
            <h2 className="min-w-0 truncate font-semibold">{data?.title}</h2>
          </div>
          {data?.name && (
            <p className="truncate text-xs text-muted-foreground">
              {memberNames(data.members, me)}
            </p>
          )}
        </div>
        {data &&
          actions.map(({ name, label, icon: Icon }) => (
            <Button
              key={name}
              variant="ghost"
              size="sm"
              title={label}
              aria-label={label}
              onClick={() => setDialog(name)}
            >
              <Icon />
              <span className="hidden xl:inline">{label}</span>
              {name === "members" && data.members.length}
            </Button>
          ))}
      </div>
      <div ref={scroller} className="min-h-0 flex-1 overflow-y-auto px-3 py-4 sm:px-6">
        {messages.isError && <Alert>{errorMessage(messages.error)}</Alert>}
        {messages.hasNextPage && (
          <div className="mb-4 text-center">
            <Button
              variant="outline"
              size="sm"
              disabled={messages.isFetchingNextPage}
              onClick={() => void messages.fetchNextPage()}
            >
              以前のメッセージを表示
            </Button>
          </div>
        )}
        <ol aria-label="メッセージ">
          {items.map((message, index) => {
            const previous = items[index - 1];
            const date = formatDay(message.created_at);
            const newDay = !previous || formatDay(previous.created_at) !== date;
            return (
              <li key={message.id}>
                {newDay && <SystemNote>{date}</SystemNote>}
                <MessageItem
                  message={message}
                  channelId={channelId}
                  continued={
                    !newDay && previous.kind === "user" && previous.author.id === message.author.id
                  }
                />
              </li>
            );
          })}
        </ol>
      </div>
      <Composer channelId={channelId} />
      {data && dialog === "invite" && (
        <InviteDialog channel={data} onClose={() => setDialog(null)} />
      )}
      {data && dialog === "members" && (
        <MembersDialog channel={data} onClose={() => setDialog(null)} />
      )}
      {data && dialog === "rename" && (
        <RenameDialog channel={data} onClose={() => setDialog(null)} />
      )}
      {data && dialog === "leave" && <LeaveDialog channel={data} onClose={() => setDialog(null)} />}
    </div>
  );
}

/** 閲覧の終わりをサーバに伝える。伝わらなくても、5分後にサーバ側で終了と扱う。 */
function useClosingNotice(channelId: number) {
  useEffect(() => {
    const path = `/api/channels/${channelId}/close`;
    const close = () => void navigator.sendBeacon(path);
    window.addEventListener("pagehide", close);
    return () => {
      window.removeEventListener("pagehide", close);
      close();
    };
  }, [channelId]);
}

/** 画面が見えているときだけ、最新のメッセージまで既読にする。 */
function useReadMark(channelId: number, latest: number) {
  const client = useQueryClient();
  const sent = useRef(0);
  useEffect(() => {
    const mark = () => {
      if (latest <= sent.current || document.visibilityState !== "visible") return;
      sent.current = latest;
      api("POST", `/channels/${channelId}/read`, { message_id: latest })
        .then(() =>
          client.setQueryData<ChannelSummary[]>(["channels"], (channels) =>
            channels?.map((channel) =>
              channel.id === channelId ? { ...channel, unread: 0, is_new: false } : channel,
            ),
          ),
        )
        .catch(() => {
          sent.current = 0;
        });
    };
    mark();
    document.addEventListener("visibilitychange", mark);
    return () => document.removeEventListener("visibilitychange", mark);
  }, [channelId, latest, client]);
}

/** 一番下を見ているときは新着に合わせて動かし、過去の分を読み足したときは位置を保つ。 */
function useStickyScroll(shown: boolean, first: number, latest: number) {
  const ref = useRef<HTMLDivElement>(null);
  const state = useRef({ first: 0, height: 0, bottom: true });
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    state.current = { first: 0, height: 0, bottom: true };
    let top = element.scrollTop;
    const onScroll = () => {
      if (element.scrollHeight - element.scrollTop - element.clientHeight < 80) {
        state.current.bottom = true;
      } else if (element.scrollTop < top) {
        // 上に動かしたときだけ解除する。画像の読み込みで一番下から離れた場合は含めない
        state.current.bottom = false;
      }
      top = element.scrollTop;
    };
    // 画像の読み込みや入力欄の大きさで高さが変わったときも、一番下を保つ
    const observer = new ResizeObserver(() => {
      if (state.current.bottom) element.scrollTop = element.scrollHeight;
      state.current.height = element.scrollHeight;
    });
    element.addEventListener("scroll", onScroll, { passive: true });
    observer.observe(element);
    if (element.lastElementChild) observer.observe(element.lastElementChild);
    return () => {
      element.removeEventListener("scroll", onScroll);
      observer.disconnect();
    };
    // エラー表示から戻ると要素が作り直されるため、そのたびに付け直す
  }, [shown]);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const previous = state.current;
    if (previous.first && first < previous.first) {
      element.scrollTop += element.scrollHeight - previous.height;
    } else if (previous.bottom) {
      element.scrollTop = element.scrollHeight;
    }
    state.current = { ...previous, first, height: element.scrollHeight };
  }, [shown, first, latest]);
  return ref;
}
