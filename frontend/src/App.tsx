import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router";
import { Alert } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { useMe } from "@/lib/session";
import { ChatPage } from "@/pages/Chat";
import { Layout, MenuBar } from "@/pages/Layout";
import { LoginPage } from "@/pages/Login";
import { RegisterPage } from "@/pages/Register";

const AdminPage = lazy(() => import("@/pages/admin/Admin"));

const Loading = () => <p className="p-8 text-sm text-muted-foreground">読み込み中</p>;

export function App() {
  const me = useMe();
  if (me.isPending) return <Loading />;
  if (me.isError) {
    return (
      <div className="mx-auto max-w-md p-8">
        <Alert>{errorMessage(me.error)}</Alert>
      </div>
    );
  }
  if (me.data?.step !== "ready") {
    return (
      <Routes>
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/login" element={<LoginPage me={me.data} />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }
  return (
    <Suspense fallback={<Loading />}>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<ChatPage me={me.data} />} />
          <Route path="/channels/:id" element={<ChatPage me={me.data} />} />
          {me.data.is_admin && (
            <Route
              path="/admin/*"
              element={
                <>
                  <MenuBar me={me.data} />
                  <AdminPage me={me.data} />
                </>
              }
            />
          )}
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
