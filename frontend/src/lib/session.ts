import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, ApiError, type Me } from "./api";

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
  { type: "channel" | "read"; channel_id: number } | { type: "resync" } | { type: "logout" };

/** 更新の通知を受け取り、該当するデータを取り直す。 */
export function useServerEvents() {
  const client = useQueryClient();
  useEffect(() => {
    let source: EventSource | undefined;
    let timer: number | undefined;
    let stopped = false;

    const connect = () => {
      source = new EventSource("/api/events");
      source.onmessage = (message: MessageEvent<string>) => {
        const event = JSON.parse(message.data) as ServerEvent;
        if (event.type === "logout") {
          source?.close();
          leaveApp();
        } else if (event.type === "resync") {
          void client.invalidateQueries();
        } else {
          void client.invalidateQueries({ queryKey: ["messages", event.channel_id] });
          if (event.type === "channel") {
            void client.invalidateQueries({ queryKey: ["channels"] });
            void client.invalidateQueries({ queryKey: ["channel", event.channel_id] });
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
      stopped = true;
      source?.close();
      window.clearTimeout(timer);
    };
  }, [client]);
}
