import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Paperclip, SendHorizontal, X } from "lucide-react";
import { useRef, useState } from "react";
import { Alert, Button, Textarea } from "./ui";
import { api, errorMessage, uploadFile, type Attachment } from "@/lib/api";
import { cn, formatSize, randomId } from "@/lib/utils";

const MAX_FILES = 5;
const MAX_BYTES = 50 * 1024 * 1024;
// これを超えてアップロードすると、サーバは未投稿の古いファイルから削除する
const MAX_TOTAL_BYTES = 100 * 1024 * 1024;

export function Composer({ channelId }: { channelId: number }) {
  const client = useQueryClient();
  const [body, setBody] = useState("");
  const [files, setFiles] = useState<Attachment[]>([]);
  const [uploading, setUploading] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  // 送信に失敗してやり直したとき、二重に投稿されないようにする
  const clientId = useRef(randomId());

  const post = useMutation({
    mutationFn: (sent: { body: string; file_ids: string[] }) =>
      api("POST", `/channels/${channelId}/messages`, { ...sent, client_id: clientId.current }),
    onSuccess: async (_, sent) => {
      clientId.current = randomId();
      // 送信中に続けて入力した分は残す
      setBody((current) =>
        current.startsWith(sent.body) ? current.slice(sent.body.length) : current,
      );
      setFiles((current) => current.filter((file) => !sent.file_ids.includes(file.id)));
      setError(null);
      await client.invalidateQueries({ queryKey: ["messages", channelId] });
      await client.invalidateQueries({ queryKey: ["channels"] });
    },
    onError: (cause) => setError(errorMessage(cause)),
  });

  const add = async (picked: File[]) => {
    setError(null);
    if (files.length + picked.length > MAX_FILES) {
      setError(`添付できるのは${MAX_FILES}件までです`);
      return;
    }
    const total = [...files, ...picked.filter((file) => file.size <= MAX_BYTES)].reduce(
      (sum, file) => sum + file.size,
      0,
    );
    if (total > MAX_TOTAL_BYTES) {
      setError("添付できるのは合計100MBまでです");
      return;
    }
    for (const file of picked) {
      if (file.size > MAX_BYTES) {
        setError(`${file.name}: 50MBを超えるファイルは送れません`);
        continue;
      }
      setUploading(file.name);
      try {
        const uploaded = await uploadFile(channelId, file);
        setFiles((current) => [...current, uploaded]);
      } catch (cause) {
        setError(`${file.name}: ${errorMessage(cause)}`);
      }
    }
    setUploading(null);
  };

  const discard = (id: string) => {
    setFiles((current) => current.filter((file) => file.id !== id));
    // 失敗しても、未投稿のファイルは24時間後に削除される
    api("DELETE", `/files/${id}`).catch(() => undefined);
  };

  const ready = (body.trim() !== "" || files.length > 0) && !uploading && !post.isPending;
  const submit = () => {
    if (ready) post.mutate({ body, file_ids: files.map((file) => file.id) });
  };
  return (
    <form
      aria-label="投稿"
      className={cn("border-t bg-surface p-3 sm:px-6", dragging && "bg-primary-soft")}
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(event) => {
        event.preventDefault();
        setDragging(false);
        if (!uploading) void add([...event.dataTransfer.files]);
      }}
    >
      {error && (
        <div className="mb-2">
          <Alert>{error}</Alert>
        </div>
      )}
      {(files.length > 0 || uploading) && (
        <ul aria-label="添付するファイル" className="mb-2 flex flex-wrap gap-2 text-xs">
          {files.map((file) => (
            <li key={file.id} className="flex max-w-full items-center gap-2 rounded-md border px-2">
              <span className="truncate">{file.name}</span>
              <span className="whitespace-nowrap text-muted-foreground">
                {formatSize(file.size)}
              </span>
              <button
                type="button"
                className="py-1.5"
                aria-label={`${file.name}を取り消す`}
                onClick={() => discard(file.id)}
              >
                <X className="size-3.5" />
              </button>
            </li>
          ))}
          {uploading && (
            <li role="status" className="px-2 py-1.5 text-muted-foreground">
              {uploading} をアップロードして検査中
            </li>
          )}
        </ul>
      )}
      <div className="flex items-end gap-2">
        <input
          ref={picker}
          type="file"
          multiple
          hidden
          aria-label="添付ファイル"
          onChange={(event) => {
            const picked = [...(event.target.files ?? [])];
            event.target.value = "";
            void add(picked);
          }}
        />
        <Button
          variant="outline"
          size="icon"
          aria-label="ファイルを添付"
          title="ファイルを添付"
          disabled={uploading !== null || files.length >= MAX_FILES}
          onClick={() => picker.current?.click()}
        >
          <Paperclip />
        </Button>
        <Textarea
          aria-label="メッセージ"
          placeholder="メッセージを入力"
          title="Enterで送信、Shift+Enterで改行"
          enterKeyHint="send"
          rows={Math.min(8, Math.max(1, body.split("\n").length))}
          maxLength={4000}
          className="min-h-9 resize-none"
          value={body}
          onChange={(event) => setBody(event.target.value)}
          onKeyDown={(event) => {
            if (event.key !== "Enter" || event.shiftKey) return;
            // 日本語の変換を確定するEnterでは送信しない。Safariは確定後に届くため、229でも判定する
            if (event.nativeEvent.isComposing || event.keyCode === 229) return;
            event.preventDefault();
            submit();
          }}
        />
        <Button type="submit" size="icon" aria-label="送信" title="送信" disabled={!ready}>
          <SendHorizontal />
        </Button>
      </div>
      {body.length > 3500 && (
        <p className="mt-1 text-right text-xs text-muted-foreground">{body.length} / 4000文字</p>
      )}
    </form>
  );
}
