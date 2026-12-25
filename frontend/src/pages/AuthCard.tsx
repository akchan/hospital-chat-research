import { MessagesSquare } from "lucide-react";
import type { ReactNode } from "react";

export function AuthCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="flex min-h-full items-center justify-center p-4">
      <div className="w-full max-w-md rounded-xl border bg-surface p-6 sm:p-8">
        <p className="mb-6 flex items-center gap-2 font-semibold text-primary">
          <MessagesSquare className="size-5" aria-hidden /> 院内チャット
        </p>
        <h1 className="mb-5 text-xl font-semibold">{title}</h1>
        {children}
      </div>
    </main>
  );
}
