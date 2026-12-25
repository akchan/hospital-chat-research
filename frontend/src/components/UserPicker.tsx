import { useInfiniteQuery } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";
import { Alert, Button, Field, Input } from "./ui";
import { api, errorMessage, type Person } from "@/lib/api";

export function UserPicker({
  selected,
  onChange,
  excludeChannel,
}: {
  selected: Person[];
  onChange: (users: Person[]) => void;
  excludeChannel?: number;
}) {
  const [text, setText] = useState("");
  const query = useDeferredValue(text.trim());
  const users = useInfiniteQuery({
    queryKey: ["users", query, excludeChannel ?? null],
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ q: query, page: String(pageParam) });
      if (excludeChannel !== undefined) params.set("exclude_channel", String(excludeChannel));
      return api<{ users: Person[]; more: boolean }>("GET", `/users?${params}`);
    },
    initialPageParam: 1,
    getNextPageParam: (last, _, page) => (last.more ? page + 1 : undefined),
  });
  const found = users.data?.pages.flatMap((page) => page.users) ?? [];
  const isSelected = (user: Person) => selected.some((other) => other.id === user.id);
  const toggle = (user: Person) =>
    onChange(
      isSelected(user) ? selected.filter((other) => other.id !== user.id) : [...selected, user],
    );
  return (
    <div className="grid gap-3">
      <Field label="相手を検索" hint="氏名か所属で検索できます">
        {(props) => (
          <Input
            {...props}
            type="search"
            maxLength={50}
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
        )}
      </Field>
      {selected.length > 0 && (
        <ul aria-label="選択中" className="flex flex-wrap gap-1.5">
          {selected.map((user) => (
            <li key={user.id}>
              <button
                type="button"
                className="rounded-full bg-primary-soft px-2.5 py-1 text-xs text-primary-hover"
                aria-label={`${user.name}を外す`}
                onClick={() => toggle(user)}
              >
                {user.name} ×
              </button>
            </li>
          ))}
        </ul>
      )}
      {users.isError && <Alert>{errorMessage(users.error)}</Alert>}
      <div className="h-56 overflow-y-auto rounded-md border">
        {users.isSuccess && found.length === 0 && (
          <p className="p-3 text-sm text-muted-foreground">該当する人はいません</p>
        )}
        {found.map((user) => (
          <label
            key={user.id}
            className="flex cursor-pointer items-center gap-3 border-b px-3 py-2 text-sm last:border-0 hover:bg-muted"
          >
            <input
              type="checkbox"
              className="size-4 accent-primary"
              checked={isSelected(user)}
              onChange={() => toggle(user)}
            />
            <span className="flex-1">{user.name}</span>
            <span className="text-xs text-muted-foreground">{user.department}</span>
          </label>
        ))}
        {users.hasNextPage && (
          <Button
            variant="ghost"
            className="w-full"
            disabled={users.isFetchingNextPage}
            onClick={() => void users.fetchNextPage()}
          >
            続きを表示
          </Button>
        )}
      </div>
    </div>
  );
}
