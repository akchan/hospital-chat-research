import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { App } from "./App";
import "./index.css";
import { ApiError } from "./lib/api";

const client = new QueryClient({
  queryCache: new QueryCache({
    // 期限切れなどでログインが無効になったら、ログイン画面に移る
    onError: (error, query) => {
      if (error instanceof ApiError && error.status === 401 && query.queryKey[0] !== "me") {
        void client.invalidateQueries({ queryKey: ["me"] });
      }
    },
  }),
  defaultOptions: {
    queries: {
      // 権限がない、見つからないなどの応答は、繰り返しても変わらない。429（回数の制限）だけは待てば通る
      retry: (count, error) =>
        count < 2 &&
        !(
          error instanceof ApiError &&
          error.status >= 400 &&
          error.status < 500 &&
          error.status !== 429
        ),
      staleTime: 10_000,
    },
  },
});

// ログアウト後に「戻る」を押したとき、保存されていた画面を表示させない
window.addEventListener("pageshow", (event) => {
  if (event.persisted) window.location.reload();
});

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <QueryClientProvider client={client}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>
    </StrictMode>,
  );
}
