import { Navigate, NavLink, Route, Routes } from "react-router";
import { Applications } from "./Applications";
import { AuditLog } from "./AuditLog";
import { Tokens } from "./Tokens";
import { Users } from "./Users";
import type { Me } from "@/lib/api";
import { cn } from "@/lib/utils";

const TABS = [
  { path: "tokens", label: "登録用トークン" },
  { path: "applications", label: "登録申請" },
  { path: "users", label: "ユーザ" },
  { path: "audit", label: "監査ログ" },
];

export default function AdminPage({ me }: { me: Me }) {
  return (
    <main className="min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto grid max-w-6xl gap-5 p-4 sm:p-8">
        <h1 className="text-xl font-semibold">管理</h1>
        <nav aria-label="管理メニュー" className="flex gap-1 overflow-x-auto border-b">
          {TABS.map(({ path, label }) => (
            <NavLink
              key={path}
              to={`/admin/${path}`}
              className={({ isActive }) =>
                cn(
                  "-mb-px border-b-2 border-transparent px-4 py-2 text-sm whitespace-nowrap text-muted-foreground",
                  isActive && "border-primary font-semibold text-primary-hover",
                )
              }
            >
              {label}
            </NavLink>
          ))}
        </nav>
        <Routes>
          <Route path="applications" element={<Applications />} />
          <Route path="users" element={<Users me={me} />} />
          <Route path="tokens" element={<Tokens />} />
          <Route path="audit" element={<AuditLog />} />
          <Route path="*" element={<Navigate to="/admin/applications" replace />} />
        </Routes>
      </div>
    </main>
  );
}
