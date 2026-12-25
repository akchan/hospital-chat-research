import { useMutation, useQueryClient } from "@tanstack/react-query";
import { SmilePlus, Trash2 } from "lucide-react";
import { useState } from "react";
import { FileList } from "./FileList";
import { ConfirmDialog } from "./ui";
import { api, errorMessage, type Message, type ReactionKind } from "@/lib/api";
import { cn, formatDateTime, formatTime } from "@/lib/utils";

const REACTIONS: { kind: ReactionKind; emoji: string; label: string }[] = [
  { kind: "like", emoji: "👍", label: "いいね" },
  { kind: "heart", emoji: "❤️", label: "ハート" },
  { kind: "eyes", emoji: "👀", label: "見ました" },
  { kind: "pray", emoji: "🙏", label: "お願い・感謝" },
  { kind: "tada", emoji: "🎉", label: "お祝い" },
];

function systemText({ kind, author, target, body }: Message) {
  switch (kind) {
    case "created":
      return `${author.name}さんがチャンネルを作りました`;
    case "invited":
      return `${author.name}さんが${target?.name ?? ""}さんを招待しました`;
    case "left":
      return `${author.name}さんが退出しました`;
    default:
      return body
        ? `${author.name}さんがチャンネル名を「${body}」に変更しました`
        : `${author.name}さんがチャンネル名をなくしました`;
  }
}

/** http(s)のURLだけをリンクにする。それ以外は文字のまま表示する。 */
function Linkified({ text }: { text: string }) {
  return text.split(/(https?:\/\/[^\s<>"'「」（）、。]+)/g).map((part, index) =>
    index % 2 === 1 ? (
      <a
        key={index}
        href={part}
        target="_blank"
        rel="noopener noreferrer"
        className="text-primary underline"
      >
        {part}
      </a>
    ) : (
      part
    ),
  );
}

export function MessageItem({ message, channelId }: { message: Message; channelId: number }) {
  if (message.kind !== "user") {
    return (
      <p className="my-2 text-center text-xs text-muted-foreground">
        {systemText(message)} {formatTime(message.created_at)}
      </p>
    );
  }
  return (
    <article
      aria-label={`${message.author.name}のメッセージ`}
      className="group rounded-md px-2 py-2 hover:bg-muted/60"
    >
      <p className="flex flex-wrap items-baseline gap-x-2">
        <span className={cn("text-sm font-semibold", message.mine && "text-primary-hover")}>
          {message.author.name}
        </span>
        <span className="text-xs text-muted-foreground">{message.author.department}</span>
        <time
          dateTime={message.created_at}
          title={formatDateTime(message.created_at)}
          className="text-xs text-muted-foreground"
        >
          {formatTime(message.created_at)}
        </time>
      </p>
      {message.deleted ? (
        <p className="text-sm text-muted-foreground italic">このメッセージは削除されました</p>
      ) : (
        <>
          {message.body && (
            <p className="text-sm break-words whitespace-pre-wrap">
              <Linkified text={message.body} />
            </p>
          )}
          <FileList files={message.files} />
          <Footer message={message} channelId={channelId} />
        </>
      )}
    </article>
  );
}

function Footer({ message, channelId }: { message: Message; channelId: number }) {
  const client = useQueryClient();
  const [choosing, setChoosing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const refresh = () => client.invalidateQueries({ queryKey: ["messages", channelId] });
  const react = useMutation({
    mutationFn: ({ kind, on }: { kind: ReactionKind; on: boolean }) =>
      api(on ? "PUT" : "DELETE", `/messages/${message.id}/reactions/${kind}`),
    onSettled: refresh,
  });
  const remove = useMutation({
    mutationFn: () => api("DELETE", `/messages/${message.id}`),
    onSuccess: async () => {
      setDeleting(false);
      await refresh();
    },
  });
  const current = new Map(message.reactions.map((reaction) => [reaction.kind, reaction]));
  const shown = REACTIONS.filter(({ kind }) => choosing || current.has(kind));
  const quiet =
    "rounded p-1 text-muted-foreground opacity-60 group-hover:opacity-100 hover:bg-muted focus-visible:opacity-100";
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1 text-xs">
      {shown.map(({ kind, emoji, label }) => {
        const reaction = current.get(kind);
        return (
          <button
            key={kind}
            type="button"
            aria-label={`${label} ${reaction?.count ?? 0}`}
            aria-pressed={reaction?.mine ?? false}
            title={label}
            disabled={react.isPending}
            className={cn(
              "flex h-7 items-center gap-1 rounded-full border bg-surface px-2",
              reaction?.mine && "border-primary bg-primary-soft",
            )}
            onClick={() => {
              setChoosing(false);
              react.mutate({ kind, on: !reaction?.mine });
            }}
          >
            <span aria-hidden>{emoji}</span>
            {reaction && <span>{reaction.count}</span>}
          </button>
        );
      })}
      <button
        type="button"
        className={quiet}
        aria-label="リアクションを付ける"
        title="リアクションを付ける"
        aria-expanded={choosing}
        onClick={() => setChoosing(!choosing)}
      >
        <SmilePlus className="size-4" />
      </button>
      {message.mine && (
        <button
          type="button"
          className={quiet}
          aria-label="削除"
          title="削除"
          onClick={() => setDeleting(true)}
        >
          <Trash2 className="size-4" />
        </button>
      )}
      {message.read_count > 0 && (
        <span className="ml-1 text-muted-foreground">既読 {message.read_count}</span>
      )}
      {deleting && (
        <ConfirmDialog
          title="メッセージを削除しますか"
          action="削除する"
          pending={remove.isPending}
          error={remove.isError ? errorMessage(remove.error) : undefined}
          onConfirm={() => remove.mutate()}
          onClose={() => setDeleting(false)}
        >
          <p>本文と添付ファイルが、参加者全員の画面から削除されます。元には戻せません。</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
