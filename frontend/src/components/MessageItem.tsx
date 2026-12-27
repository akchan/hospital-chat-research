import { useMutation, useQueryClient } from "@tanstack/react-query";
import { SmilePlus, Trash2 } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { FileList } from "./FileList";
import { ConfirmDialog } from "./ui";
import { api, errorMessage, type Message, type Person, type ReactionKind } from "@/lib/api";
import { cn, formatDateTime, formatTime } from "@/lib/utils";

const REACTIONS: { kind: ReactionKind; emoji: string; label: string }[] = [
  { kind: "like", emoji: "👍", label: "いいね" },
  { kind: "heart", emoji: "❤️", label: "ハート" },
  { kind: "eyes", emoji: "👀", label: "見ました" },
  { kind: "pray", emoji: "🙏", label: "お願い・感謝" },
  { kind: "tada", emoji: "🎉", label: "お祝い" },
];

function systemText({ kind, author, target }: Message) {
  switch (kind) {
    case "created":
      return `${author.name}さんがチャンネルを作りました`;
    case "invited":
      return `${author.name}さんが${target?.name ?? ""}さんを招待しました`;
    case "left":
      return `${author.name}さんが退出しました`;
    case "removed":
      return `${author.name}さんが${target?.name ?? ""}さんを退出させました`;
    case "owner":
      return `${target?.name ?? ""}さんがチャンネル管理者になりました`;
    default:
      return `${author.name}さんがチャンネル名を変更しました`;
  }
}

/** このアプリのAPIを指すURLか。リンクにすると、ファイルの警告を表示せずに保存できてしまう。 */
function pointsToApi(value: string) {
  try {
    const url = new URL(value);
    if (url.host !== location.host) return false;
    // nginxと同じように、%の表記と連続した「/」を解いてから調べる
    const path = decodeURIComponent(url.pathname)
      .replace(/\/{2,}/g, "/")
      .replace(/[?#]/g, "_");
    return new URL(path, url.origin).pathname.startsWith("/api/");
  } catch {
    // 解釈できないURLは、リンクにしない
    return true;
  }
}

/** http(s)のURLだけをリンクにする。それ以外は文字のまま表示する。 */
function Linkified({ text }: { text: string }) {
  return text.split(/(https?:\/\/[^\s<>"'「」（）、。]+)/g).map((part, index) =>
    index % 2 === 1 && !pointsToApi(part) ? (
      <a
        key={index}
        href={part}
        target="_blank"
        rel="noopener noreferrer"
        // 前後の文字の表示の向きに影響されないようにする
        dir="ltr"
        className="text-primary-hover underline [unicode-bidi:isolate]"
      >
        {part}
      </a>
    ) : (
      part
    ),
  );
}

/** 日付や入退室など、発言ではない行。 */
export function SystemNote({ children }: { children: ReactNode }) {
  return (
    <p className="mx-auto my-3 w-fit max-w-full rounded-full bg-muted px-3 py-0.5 text-center text-xs text-muted-foreground">
      {children}
    </p>
  );
}

/** 所属は、氏名にマウスを載せるか、氏名をタップしたときに表示する。 */
function AuthorName({ author }: { author: Person }) {
  const id = useId();
  return (
    <span className="group/name relative mb-0.5 w-fit max-w-full">
      <button
        type="button"
        aria-describedby={id}
        className="block max-w-full cursor-default truncate rounded text-xs text-muted-foreground"
      >
        {author.name}
      </button>
      <span
        id={id}
        role="tooltip"
        className="absolute top-full left-0 z-10 mt-1 hidden w-max max-w-60 rounded-md bg-foreground px-2.5 py-1 text-xs wrap-anywhere text-white shadow-md group-focus-within/name:block group-hover/name:block"
      >
        {author.department}
      </span>
    </span>
  );
}

export function MessageItem({
  message,
  channelId,
  continued,
}: {
  message: Message;
  channelId: number;
  /** 同じ人の投稿が続いているか。続いていれば氏名を省く */
  continued: boolean;
}) {
  if (message.kind !== "user") {
    return (
      <SystemNote>
        {systemText(message)} {formatTime(message.created_at)}
      </SystemNote>
    );
  }
  return <UserMessage message={message} channelId={channelId} continued={continued} />;
}

function UserMessage({
  message,
  channelId,
  continued,
}: {
  message: Message;
  channelId: number;
  continued: boolean;
}) {
  const { author, mine } = message;
  const client = useQueryClient();
  const [choosing, setChoosing] = useState(false);
  const refresh = () => client.invalidateQueries({ queryKey: ["messages", channelId] });
  return (
    <article
      aria-label={`${author.name}のメッセージ`}
      className={cn("group flex gap-2 pt-1", !continued && "pt-2.5", mine && "justify-end")}
    >
      {!mine && (
        <span
          aria-hidden
          className={cn(
            "flex size-9 shrink-0 items-center justify-center rounded-full bg-primary-soft text-sm font-semibold text-primary-hover select-none",
            continued && "invisible h-0",
          )}
        >
          {[...author.name][0]}
        </span>
      )}
      <div
        className={cn(
          "flex max-w-[88%] min-w-0 flex-col sm:max-w-[75%]",
          mine ? "items-end" : "items-start",
        )}
      >
        {!mine && !continued && <AuthorName author={author} />}
        <div className={cn("flex max-w-full items-end gap-1.5", mine && "flex-row-reverse")}>
          <div className={cn("flex min-w-0 flex-col gap-1.5", mine ? "items-end" : "items-start")}>
            {(message.deleted || message.body) && (
              <p
                className={cn(
                  "w-fit max-w-full rounded-2xl border px-3 py-2 text-sm wrap-anywhere whitespace-pre-wrap shadow-xs",
                  mine
                    ? "rounded-tr-sm border-primary/25 bg-primary-soft"
                    : "rounded-tl-sm bg-surface",
                  message.deleted && "text-muted-foreground italic",
                )}
              >
                {message.deleted ? (
                  "このメッセージは削除されました"
                ) : (
                  <Linkified text={message.body} />
                )}
              </p>
            )}
            {!message.deleted && <FileList files={message.files} />}
          </div>
          <div
            className={cn(
              "flex shrink-0 flex-col text-[0.6875rem] leading-tight whitespace-nowrap text-muted-foreground",
              mine ? "items-end" : "items-start",
            )}
          >
            {message.read_count > 0 && <span>既読 {message.read_count}</span>}
            <time dateTime={message.created_at} title={formatDateTime(message.created_at)}>
              {formatTime(message.created_at)}
            </time>
          </div>
          {!message.deleted && (
            <div className="flex shrink-0">
              {!mine && (
                <button
                  type="button"
                  className={ACTION}
                  aria-label="リアクションを付ける"
                  title="リアクションを付ける"
                  aria-expanded={choosing}
                  onClick={() => setChoosing(!choosing)}
                >
                  <SmilePlus className="size-4" />
                </button>
              )}
              {mine && <DeleteButton message={message} onDeleted={refresh} />}
            </div>
          )}
        </div>
        {!message.deleted && (
          <Reactions
            message={message}
            choosing={choosing}
            onChosen={() => setChoosing(false)}
            onSettled={refresh}
          />
        )}
      </div>
    </article>
  );
}

const ACTION =
  "rounded p-1 text-muted-foreground opacity-70 group-hover:opacity-100 hover:bg-muted focus-visible:opacity-100";

function Reactions({
  message,
  choosing,
  onChosen,
  onSettled,
}: {
  message: Message;
  choosing: boolean;
  onChosen: () => void;
  onSettled: () => Promise<void>;
}) {
  const react = useMutation({
    mutationFn: ({ kind, on }: { kind: ReactionKind; on: boolean }) =>
      api(on ? "PUT" : "DELETE", `/messages/${message.id}/reactions/${kind}`),
    onSettled,
  });
  const current = new Map(message.reactions.map((reaction) => [reaction.kind, reaction]));
  const shown = REACTIONS.filter(({ kind }) => choosing || current.has(kind));
  if (shown.length === 0) return null;
  return (
    <div className={cn("mt-1 flex flex-wrap gap-1 text-xs", message.mine && "justify-end")}>
      {shown.map(({ kind, emoji, label }) => {
        const reaction = current.get(kind);
        return (
          <button
            key={kind}
            type="button"
            aria-label={`${label} ${reaction?.count ?? 0}`}
            aria-pressed={reaction?.mine ?? false}
            title={label}
            // 自分の投稿には付けられない。以前に付けたものは取り消せる
            disabled={react.isPending || (message.mine && !reaction?.mine)}
            className={cn(
              "flex h-7 items-center gap-1 rounded-full border bg-surface px-2",
              reaction?.mine && "border-primary bg-primary-soft",
            )}
            onClick={() => {
              onChosen();
              react.mutate({ kind, on: !reaction?.mine });
            }}
          >
            <span aria-hidden>{emoji}</span>
            {reaction && <span>{reaction.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

function DeleteButton({
  message,
  onDeleted,
}: {
  message: Message;
  onDeleted: () => Promise<void>;
}) {
  const [confirming, setConfirming] = useState(false);
  const remove = useMutation({
    mutationFn: () => api("DELETE", `/messages/${message.id}`),
    onSuccess: async () => {
      setConfirming(false);
      await onDeleted();
    },
  });
  return (
    <>
      <button
        type="button"
        className={ACTION}
        aria-label="削除"
        title="削除"
        onClick={() => setConfirming(true)}
      >
        <Trash2 className="size-4" />
      </button>
      {confirming && (
        <ConfirmDialog
          title="メッセージを削除しますか"
          action="削除する"
          pending={remove.isPending}
          error={remove.isError ? errorMessage(remove.error) : undefined}
          onConfirm={() => remove.mutate()}
          onClose={() => setConfirming(false)}
        >
          <p>本文と添付ファイルが、参加者全員の画面から削除されます。元には戻せません。</p>
        </ConfirmDialog>
      )}
    </>
  );
}
