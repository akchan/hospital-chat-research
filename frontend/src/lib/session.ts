import {
  queryOptions,
  useQuery,
  useQueryClient,
  type InfiniteData,
  type QueryClient,
} from "@tanstack/react-query";
import { useEffect } from "react";
import { api, ApiError, type ChannelSummary, type Me, type Message } from "./api";

export const meQuery = queryOptions({
  queryKey: ["me"],
  queryFn: async ({ client }) => {
    const previous = client.getQueryData<Me | null>(["me"]);
    try {
      const me = await api<Me>("GET", "/me");
      // 別のタブで他の人がログインした場合に、前の人のデータを残さない
      if (previous && previous.id !== me.id) window.location.replace("/");
      return me;
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 401) throw error;
      if (previous) leaveApp();
      return null;
    }
  },
  staleTime: 60_000,
});

export const useMe = () => useQuery(meQuery);

/** ページごと読み込み直し、表示していた内容をメモリからも消す。 */
export function leaveApp() {
  window.location.replace("/login");
}

type ServerEvent =
  | { type: "channel" | "posted" | "updated"; channel_id: number }
  | { type: "read"; channel_id: number; counts: Record<string, number> }
  | { type: "resync" }
  | { type: "logout" };

type Pages = InfiniteData<{ messages: Message[]; more: boolean }, number | null>;

const updateReadCounts = (counts: Record<string, number>) => (data: Pages | undefined) =>
  data && {
    ...data,
    pages: data.pages.map((page) => ({
      ...page,
      messages: page.messages.map((message) => {
        const count = counts[message.id];
        return count === undefined || count === message.read_count
          ? message
          : { ...message, read_count: count };
      }),
    })),
  };

/**
 * 開いているチャンネルへの投稿なら、一覧を取り直さずに並び順だけを更新する。
 * 一覧の取得が必要な場合はfalseを返す。
 */
function markSeen(client: QueryClient, channelId: number): boolean {
  const open = client
    .getQueryCache()
    .find({ queryKey: ["messages", channelId], exact: true })
    ?.isActive();
  const channels = client.getQueryData<ChannelSummary[]>(["channels"]);
  const current = channels?.find((channel) => channel.id === channelId);
  if (!open || !channels || !current || document.visibilityState !== "visible") return false;
  client.setQueryData<ChannelSummary[]>(
    ["channels"],
    [
      { ...current, last_at: new Date().toISOString() },
      ...channels.filter((channel) => channel.id !== channelId),
    ],
  );
  return true;
}

/** 開いているチャンネルに、新しいメッセージだけを読み足す。 */
async function appendNew(client: QueryClient, channelId: number) {
  const queryKey = ["messages", channelId];
  const latest = client.getQueryData<Pages>(queryKey)?.pages[0]?.messages[0]?.id;
  if (latest !== undefined) {
    try {
      const added = await api<Pages["pages"][number]>(
        "GET",
        `/channels/${channelId}/messages?after=${latest}`,
      );
      if (!added.more) {
        client.setQueryData<Pages>(queryKey, (data) => {
          const [first, ...rest] = data?.pages ?? [];
          if (!data || !first) return data;
          const known = new Set(first.messages.map((message) => message.id));
          const fresh = added.messages.filter((message) => !known.has(message.id));
          return {
            ...data,
            pages: [{ ...first, messages: [...fresh, ...first.messages] }, ...rest],
          };
        });
        return;
      }
    } catch {
      // 失敗したときは、下で全体を取り直す
    }
  }
  await client.invalidateQueries({ queryKey });
}

/** 更新の通知を受け取り、該当するデータを取り直す。 */
export function useServerEvents() {
  const client = useQueryClient();
  useEffect(() => {
    let source: EventSource | undefined;
    let timer: number | undefined;
    let stopped = false;

    let flushing: number | undefined;
    const changed = new Set<string>();
    const posted = new Set<number>();
    const visible = () => document.visibilityState === "visible";

    const flush = () => {
      flushing = undefined;
      for (const id of posted) {
        const covered = [["messages"], ["messages", id]].some((key) =>
          changed.has(JSON.stringify(key)),
        );
        // メッセージを取得すると閲覧の記録になるため、画面が隠れている間は保留する
        if (!visible()) continue;
        if (!covered) void appendNew(client, id);
        posted.delete(id);
      }
      for (const key of changed) {
        const queryKey = JSON.parse(key) as unknown[];
        if (queryKey[0] === "messages" && !visible()) continue;
        void client.invalidateQueries({ queryKey });
        changed.delete(key);
      }
    };

    const schedule = () => {
      flushing ??= window.setTimeout(flush, 200 + Math.random() * 600);
    };

    /** 続けて届いた通知をまとめ、大人数のチャンネルで一斉に取得が起きないようにずらす。 */
    const refresh = (...keys: (string | number)[][]) => {
      for (const key of keys) changed.add(JSON.stringify(key));
      schedule();
    };

    const resume = () => {
      if (visible() && (changed.size > 0 || posted.size > 0)) schedule();
    };
    document.addEventListener("visibilitychange", resume);

    const connect = () => {
      source = new EventSource("/api/events");
      source.onmessage = (message: MessageEvent<string>) => {
        const event = JSON.parse(message.data) as ServerEvent;
        if (event.type === "logout") {
          source?.close();
          leaveApp();
        } else if (event.type === "read") {
          client.setQueryData(["messages", event.channel_id], updateReadCounts(event.counts));
        } else if (event.type === "updated") {
          // リアクションでは一覧も参加者も変わらないため、表示中のメッセージだけを取り直す
          refresh(["messages", event.channel_id]);
        } else if (event.type === "resync") {
          void client.invalidateQueries({ predicate: (query) => query.queryKey[0] !== "messages" });
          refresh(["messages"]);
        } else {
          const id = event.channel_id;
          if (event.type === "channel") {
            refresh(["messages", id], ["channels"], ["channel", id]);
          } else {
            posted.add(id);
            refresh(...(markSeen(client, id) ? [] : [["channels"]]));
          }
        }
      };
      source.onerror = () => {
        // 通信の切断はブラウザが再接続する。拒否された場合だけ、ログイン状態を調べる
        if (source?.readyState !== EventSource.CLOSED || stopped) return;
        void client
          .fetchQuery({ ...meQuery, staleTime: 0 })
          .then((me) => {
            if (me === null) leaveApp();
          })
          .catch(() => undefined);
        timer = window.setTimeout(connect, 3000 + Math.random() * 4000);
      };
    };
    connect();
    return () => {
      document.removeEventListener("visibilitychange", resume);
      stopped = true;
      source?.close();
      window.clearTimeout(timer);
      window.clearTimeout(flushing);
    };
  }, [client]);
}
