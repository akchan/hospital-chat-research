import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Cell, Pager, Table } from "./parts";
import { Alert, Button, ConfirmDialog, Select } from "@/components/ui";
import { api, errorMessage, type UserList } from "@/lib/api";
import { formatDateTime } from "@/lib/utils";

export function Applications() {
  const client = useQueryClient();
  const [department, setDepartment] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<number[]>([]);
  const [deciding, setDeciding] = useState<"approve" | "reject" | null>(null);
  const list = useQuery({
    queryKey: ["admin", "users", "pending", department, page],
    queryFn: () => api<UserList>("POST", "/admin/users", { status: "pending", department, page }),
  });
  const users = list.data?.users ?? [];
  const ids = selected.filter((id) => users.some((user) => user.id === id));
  const targets = users.filter((user) => ids.includes(user.id));
  const decide = useMutation({
    mutationFn: (approve: boolean) =>
      api("POST", "/admin/applications/decide", { user_ids: ids, approve }),
    onSuccess: () => {
      setSelected([]);
      setDeciding(null);
    },
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: ["admin", "users"] });
      await client.invalidateQueries({ queryKey: ["me"] });
    },
  });
  const allSelected = users.length > 0 && ids.length === users.length;
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          aria-label="所属で絞り込み"
          value={department}
          onChange={(event) => {
            setDepartment(event.target.value);
            setPage(1);
            setSelected([]);
          }}
        >
          <option value="">すべての所属</option>
          {list.data?.departments.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </Select>
        <span className="flex-1" />
        <Button variant="outline" disabled={ids.length === 0} onClick={() => setDeciding("reject")}>
          却下
        </Button>
        <Button disabled={ids.length === 0} onClick={() => setDeciding("approve")}>
          承認（{ids.length}件）
        </Button>
      </div>
      {list.isError && <Alert>{errorMessage(list.error)}</Alert>}
      {list.data?.total === 0 ? (
        <p className="text-sm text-muted-foreground">承認待ちの申請はありません</p>
      ) : (
        <>
          <Table
            headers={[
              <input
                key="all"
                type="checkbox"
                aria-label="表示中の申請をすべて選択"
                className="size-4 accent-primary"
                checked={allSelected}
                onChange={() => setSelected(allSelected ? [] : users.map((user) => user.id))}
              />,
              "職員番号",
              "氏名",
              "所属",
              "申請日時",
            ]}
          >
            {users.map((user) => (
              <tr key={user.id}>
                <Cell className="w-10">
                  <input
                    type="checkbox"
                    aria-label={`${user.display_name}（${user.login_id}）を選択`}
                    className="size-4 accent-primary"
                    checked={ids.includes(user.id)}
                    onChange={() =>
                      setSelected(
                        ids.includes(user.id)
                          ? ids.filter((id) => id !== user.id)
                          : [...ids, user.id],
                      )
                    }
                  />
                </Cell>
                <Cell className="font-mono">{user.login_id}</Cell>
                <Cell>{user.display_name}</Cell>
                <Cell>{user.department}</Cell>
                <Cell className="whitespace-nowrap">{formatDateTime(user.created_at)}</Cell>
              </tr>
            ))}
          </Table>
          <Pager
            page={page}
            hasNext={(list.data?.total ?? 0) > page * (list.data?.page_size ?? 50)}
            onChange={setPage}
          >
            {list.data?.total}件
          </Pager>
        </>
      )}
      {deciding && (
        <ConfirmDialog
          title={
            deciding === "approve"
              ? `${ids.length}件の申請を承認しますか`
              : `${ids.length}件の申請を却下しますか`
          }
          action={deciding === "approve" ? "承認する" : "却下する"}
          destructive={deciding === "reject"}
          pending={decide.isPending}
          error={decide.isError ? errorMessage(decide.error) : undefined}
          onConfirm={() => decide.mutate(deciding === "approve")}
          onClose={() => setDeciding(null)}
        >
          <p>
            {deciding === "approve"
              ? "職員番号、氏名、所属が職員名簿と一致していることを確認してください。"
              : "却下した人は、新しいトークンを使って同じ職員番号で申請し直せます。"}
          </p>
          <ul
            aria-label="対象者"
            className="max-h-60 divide-y overflow-y-auto rounded-md border px-3"
          >
            {targets.map((user) => (
              <li key={user.id} className="py-1.5 break-words">
                <span className="mr-2 font-mono">{user.login_id}</span>
                {user.display_name}（{user.department}）
              </li>
            ))}
          </ul>
        </ConfirmDialog>
      )}
    </div>
  );
}
