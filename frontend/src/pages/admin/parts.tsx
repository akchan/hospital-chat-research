import type { ComponentProps, ReactNode } from "react";
import { Button } from "@/components/ui";
import { cn } from "@/lib/utils";

export function Table({ headers, children }: { headers: ReactNode[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-lg border bg-surface">
      <table className="w-full text-left text-sm">
        <thead className="border-b bg-muted text-xs text-muted-foreground">
          <tr>
            {headers.map((header, index) => (
              <th key={index} scope="col" className="px-3 py-2 font-medium whitespace-nowrap">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y">{children}</tbody>
      </table>
    </div>
  );
}

export function Cell({ className, ...props }: ComponentProps<"td">) {
  return <td className={cn("px-3 py-2 align-middle", className)} {...props} />;
}

export function Pager({
  page,
  hasNext,
  onChange,
  children,
}: {
  page: number;
  hasNext: boolean;
  onChange: (page: number) => void;
  children?: ReactNode;
}) {
  return (
    <div className="flex items-center gap-2 text-sm">
      <span className="flex-1 text-muted-foreground">{children}</span>
      <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => onChange(page - 1)}>
        前へ
      </Button>
      <span>{page}ページ</span>
      <Button size="sm" variant="outline" disabled={!hasNext} onClick={() => onChange(page + 1)}>
        次へ
      </Button>
    </div>
  );
}
