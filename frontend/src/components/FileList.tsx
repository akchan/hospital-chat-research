import { Download, FileText, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Badge, Button, buttonVariants, ConfirmDialog, Dialog } from "./ui";
import type { Attachment } from "@/lib/api";
import { formatSize } from "@/lib/utils";

const WARNINGS = {
  executable: {
    label: "実行できるファイル",
    text: "開くとプログラムが動く可能性があります。送信者に確認できない場合は開かないでください。",
  },
  macro: {
    label: "マクロ付き",
    text: "マクロ（自動で動くプログラム）が含まれています。送信者に確認できない場合は、マクロを有効にしないでください。",
  },
  unscannable: {
    label: "検査できないファイル",
    text: "暗号化されているなどの理由で、中身のウイルス検査ができていません。送信者に確認できない場合は開かないでください。",
  },
};

const fileUrl = (file: Attachment) => `/api/files/${file.id}`;

function save(file: Attachment) {
  const link = document.createElement("a");
  link.href = fileUrl(file);
  link.download = file.name;
  link.click();
}

/** 長い名前は中央を省略し、末尾の拡張子が必ず見えるようにする。 */
function FileName({ name }: { name: string }) {
  const characters = [...name];
  const dot = characters.lastIndexOf(".");
  const extension = dot < 0 ? 0 : characters.length - dot;
  const split = Math.max(0, characters.length - Math.min(Math.max(extension + 4, 8), 20));
  return (
    <span className="flex min-w-0" title={name}>
      <span className="overflow-hidden text-ellipsis whitespace-pre">
        {characters.slice(0, split).join("")}
      </span>
      <span className="shrink-0 whitespace-pre">{characters.slice(split).join("")}</span>
    </span>
  );
}

export function FileList({ files }: { files: Attachment[] }) {
  const [enlarged, setEnlarged] = useState<Attachment | null>(null);
  const [warned, setWarned] = useState<Attachment | null>(null);
  if (files.length === 0) return null;
  const removed = files.filter((file) => file.removed);
  const kept = files.filter((file) => !file.removed);
  return (
    <ul aria-label="添付ファイル" className="grid max-w-md grid-cols-[minmax(0,1fr)] gap-1.5">
      {removed.map((file) => (
        <li
          key={file.id}
          className="flex min-w-0 items-center gap-2 rounded-2xl border border-dashed bg-surface p-2.5 text-sm text-muted-foreground"
        >
          <FileText className="size-4 shrink-0" aria-hidden />
          <span className="min-w-0 flex-1">
            <FileName name={file.name} />
            <span className="block text-xs">
              {formatSize(file.size)}・保存容量の上限を超えたため削除されました
            </span>
          </span>
        </li>
      ))}
      {kept.map((file) => (
        <li key={file.id} className="min-w-0 rounded-2xl border bg-surface p-2.5 shadow-xs">
          {file.preview === "image" && (
            <button
              type="button"
              className="mb-2 block"
              aria-label={`${file.name}を拡大`}
              onClick={() => setEnlarged(file)}
            >
              <img
                src={`${fileUrl(file)}?inline=1`}
                alt={file.name}
                loading="lazy"
                className="max-h-60 max-w-full rounded object-contain"
              />
            </button>
          )}
          {file.preview === "audio" && (
            <audio
              controls
              preload="none"
              src={`${fileUrl(file)}?inline=1`}
              aria-label={file.name}
              className="mb-2 h-10 w-full"
            />
          )}
          <div className="flex items-center gap-2 text-sm">
            <FileText className="size-4 shrink-0 text-muted-foreground" aria-hidden />
            <span className="min-w-0 flex-1">
              <FileName name={file.name} />
              <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                {formatSize(file.size)}
                {file.warning && (
                  <Badge tone="warning">
                    <TriangleAlert className="size-3" aria-hidden />
                    {WARNINGS[file.warning].label}
                  </Badge>
                )}
              </span>
            </span>
            {file.warning ? (
              // リンクにすると、中クリックなどで警告を表示せずに保存できる
              <Button
                variant="outline"
                size="icon"
                aria-label={`${file.name}をダウンロード`}
                title="ダウンロード"
                onClick={() => setWarned(file)}
              >
                <Download />
              </Button>
            ) : (
              <a
                href={fileUrl(file)}
                download={file.name}
                aria-label={`${file.name}をダウンロード`}
                title="ダウンロード"
                className={buttonVariants({ variant: "outline", size: "icon" })}
              >
                <Download />
              </a>
            )}
          </div>
        </li>
      ))}
      {enlarged && (
        <Dialog wide title={enlarged.name} onClose={() => setEnlarged(null)}>
          <img
            src={`${fileUrl(enlarged)}?inline=1`}
            alt={enlarged.name}
            className="mx-auto max-h-[75dvh] max-w-full object-contain"
          />
        </Dialog>
      )}
      {warned?.warning && (
        <ConfirmDialog
          title="このファイルをダウンロードしますか"
          action="ダウンロードする"
          pending={false}
          onConfirm={() => {
            save(warned);
            setWarned(null);
          }}
          onClose={() => setWarned(null)}
        >
          <p className="font-medium break-all">{warned.name}</p>
          <p>{WARNINGS[warned.warning].text}</p>
        </ConfirmDialog>
      )}
    </ul>
  );
}
