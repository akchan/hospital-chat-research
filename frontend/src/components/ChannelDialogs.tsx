import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router";
import { UserPicker } from "./UserPicker";
import { Alert, Badge, Button, ConfirmDialog, Dialog, Field, Input } from "./ui";
import { api, errorMessage, type Channel, type Person } from "@/lib/api";

const NAME_HINT = "空欄にすると、参加者の名前が表示されます";

export function NewChannelDialog({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<Person[]>([]);
  const create = useMutation({
    mutationFn: () =>
      api<{ id: number }>("POST", "/channels", {
        name,
        member_ids: selected.map((user) => user.id),
      }),
    onSuccess: async ({ id }) => {
      await client.invalidateQueries({ queryKey: ["channels"] });
      onClose();
      await navigate(`/channels/${id}`);
    },
  });
  return (
    <Dialog title="チャンネルを作る" onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          create.mutate();
        }}
      >
        <Field label="チャンネル名（任意）" hint={NAME_HINT}>
          {(props) => (
            <Input
              {...props}
              maxLength={50}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          )}
        </Field>
        <UserPicker selected={selected} onChange={setSelected} />
        <p className="text-xs text-muted-foreground">
          誰も選ばずに作り、後から招待することもできます。
        </p>
        {create.isError && <Alert>{errorMessage(create.error)}</Alert>}
        <Button type="submit" disabled={create.isPending}>
          作成する
        </Button>
      </form>
    </Dialog>
  );
}

export function InviteDialog({ channel, onClose }: { channel: Channel; onClose: () => void }) {
  const client = useQueryClient();
  const [selected, setSelected] = useState<Person[]>([]);
  const invite = useMutation({
    mutationFn: () =>
      api("POST", `/channels/${channel.id}/invite`, { user_ids: selected.map((user) => user.id) }),
    onSuccess: async () => {
      onClose();
      await client.invalidateQueries({ queryKey: ["channel", channel.id] });
      await client.invalidateQueries({ queryKey: ["users"] });
    },
  });
  return (
    <Dialog title="メンバーを招待" onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          invite.mutate();
        }}
      >
        <UserPicker selected={selected} onChange={setSelected} excludeChannel={channel.id} />
        <p className="text-xs text-muted-foreground">
          招待された人には、招待より後のメッセージだけが表示されます。
        </p>
        {invite.isError && <Alert>{errorMessage(invite.error)}</Alert>}
        <Button type="submit" disabled={selected.length === 0 || invite.isPending}>
          招待する
        </Button>
      </form>
    </Dialog>
  );
}

export function MembersDialog({ channel, onClose }: { channel: Channel; onClose: () => void }) {
  return (
    <Dialog title={`参加者（${channel.members.length}人）`} onClose={onClose}>
      <ul aria-label="参加者" className="divide-y">
        {channel.members.map((user) => (
          <li key={user.id} className="flex items-center gap-2 py-2 text-sm">
            <span className="flex-1">{user.name}</span>
            {!user.active && <Badge>停止中</Badge>}
            <span className="text-xs text-muted-foreground">{user.department}</span>
          </li>
        ))}
      </ul>
    </Dialog>
  );
}

export function RenameDialog({ channel, onClose }: { channel: Channel; onClose: () => void }) {
  const client = useQueryClient();
  const [name, setName] = useState(channel.name ?? "");
  const rename = useMutation({
    mutationFn: () => api("PATCH", `/channels/${channel.id}`, { name }),
    onSuccess: async () => {
      onClose();
      await client.invalidateQueries({ queryKey: ["channel", channel.id] });
      await client.invalidateQueries({ queryKey: ["channels"] });
    },
  });
  return (
    <Dialog title="チャンネル名を変更" onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          rename.mutate();
        }}
      >
        <Field label="チャンネル名" hint={NAME_HINT}>
          {(props) => (
            <Input
              {...props}
              maxLength={50}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          )}
        </Field>
        {rename.isError && <Alert>{errorMessage(rename.error)}</Alert>}
        <Button type="submit" disabled={rename.isPending}>
          変更する
        </Button>
      </form>
    </Dialog>
  );
}

export function LeaveDialog({ channel, onClose }: { channel: Channel; onClose: () => void }) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const leave = useMutation({
    mutationFn: () => api("POST", `/channels/${channel.id}/leave`),
    onSuccess: async () => {
      onClose();
      await navigate("/");
      client.removeQueries({ queryKey: ["messages", channel.id] });
      client.removeQueries({ queryKey: ["channel", channel.id] });
      await client.invalidateQueries({ queryKey: ["channels"] });
    },
  });
  return (
    <ConfirmDialog
      title="チャンネルから退出しますか"
      action="退出する"
      pending={leave.isPending}
      error={leave.isError ? errorMessage(leave.error) : undefined}
      onConfirm={() => leave.mutate()}
      onClose={onClose}
    >
      <p>
        退出すると、これまでのメッセージとファイルを見られなくなります。もう一度招待されても、表示されるのは再参加より後のメッセージだけです。
      </p>
    </ConfirmDialog>
  );
}
