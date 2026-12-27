import { useMutation, useQuery } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";
import { Cell, Pager, Table } from "./parts";
import { UserDialog } from "./UserDialog";
import { Alert, Badge, Button, Input, Select } from "@/components/ui";
import { api, downloadFile, errorMessage, type Me, type UserList } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";

export function Users({ me }: { me: Me }) {
  const [text, setText] = useState("");
  const [status, setStatus] = useState("registered");
  const [inactive, setInactive] = useState(false);
  const [page, setPage] = useState(1);
  const [openId, setOpenId] = useState<number | null>(null);
  const q = useDeferredValue(text.trim());
  // 検索の言葉がURLに残らないよう、本文で送る
  const filter = { q, status, inactive };
  const list = useQuery({
    queryKey: ["admin", "users", filter, page],
    queryFn: () => api<UserList>("POST", "/admin/users", { ...filter, page }),
    placeholderData: (previous) => previous,
  });
  const save = useMutation({
    mutationFn: () => downloadFile("/admin/users.csv", "users.csv", filter),
  });
  const opened = list.data?.users.find((user) => user.id === openId);
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="search"
          aria-label="ユーザを検索"
          placeholder="氏名、所属、職員番号"
          className="w-60"
          maxLength={50}
          value={text}
          onChange={(event) => {
            setText(event.target.value);
            setPage(1);
          }}
        />
        <Select
          aria-label="状態で絞り込み"
          value={status}
          onChange={(event) => {
            setStatus(event.target.value);
            setPage(1);
          }}
        >
          <option value="registered">利用中と停止中</option>
          <option value="approved">利用中</option>
          <option value="suspended">停止中</option>
          <option value="rejected">却下した申請</option>
        </Select>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-primary"
            checked={inactive}
            onChange={(event) => {
              setInactive(event.target.checked);
              setPage(1);
            }}
          />
          90日以上ログインなし
        </label>
        <span className="flex-1" />
        <Button variant="outline" disabled={save.isPending} onClick={() => save.mutate()}>
          CSVで保存
        </Button>
      </div>
      {list.isError && <Alert>{errorMessage(list.error)}</Alert>}
      {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
      <Table headers={["職員番号", "氏名", "所属", "状態", "最終ログイン", ""]}>
        {list.data?.users.map((user) => (
          <tr key={user.id}>
            <Cell className="font-mono">{user.login_id}</Cell>
            <Cell>{user.display_name}</Cell>
            <Cell>{user.department}</Cell>
            <Cell>
              <span className="flex flex-wrap gap-1">
                {user.status === "approved" && <Badge tone="primary">利用中</Badge>}
                {user.status === "suspended" && <Badge tone="destructive">停止中</Badge>}
                {user.status === "rejected" && <Badge>却下</Badge>}
                {user.is_admin && <Badge tone="warning">管理者</Badge>}
                {user.locked && <Badge tone="destructive">ログイン制限中</Badge>}
              </span>
            </Cell>
            <Cell className="whitespace-nowrap">{formatDateTime(user.last_login_at)}</Cell>
            <Cell className="text-right">
              {user.status !== "rejected" && (
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${user.display_name}（${user.login_id}）を管理`}
                  onClick={() => setOpenId(user.id)}
                >
                  管理
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      <Pager
        page={page}
        hasNext={(list.data?.total ?? 0) > page * (list.data?.page_size ?? 50)}
        onChange={setPage}
      >
        {list.data?.total ?? 0}件
      </Pager>
      {opened && (
        <UserDialog
          key={opened.id}
          user={opened}
          isSelf={opened.id === me.id}
          onClose={() => setOpenId(null)}
        />
      )}
    </div>
  );
}
