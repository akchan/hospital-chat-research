# 運用手順書

コマンドは、リポジトリのフォルダで実行します。

## 1. 構成

```mermaid
flowchart LR
    phone[スマートフォンのブラウザ] -- "HTTP 8080" --> nginx
    subgraph host[院内サーバ]
        nginx["nginx<br>画面の配信と中継"] -- "/api/" --> api["api<br>FastAPI（1プロセス）"]
        api -- ファイルの検査 --> clamav["clamav<br>外部と通信できない"]
        api -- "形式の判定（UNIXソケット）" --> inspector["inspector<br>ネットワークなし"]
        updater[clamav-updater] -- 定義ファイル --> clamav
        api --- db[("db<br>SQLite")]
        api --- files[("files<br>添付ファイル")]
        api --- keys[("keys<br>暗号化の鍵")]
        db -.-> backup["backup、restore<br>実行するときだけ起動"]
        files -.-> backup
        backup --- backups[("backups")]
        files -. 読み取り専用 .-> nginx
    end
    updater -- HTTPS --> mirror[ClamAVの配布元または院内ミラー]
    api -. 設定した場合 .-> syslog[syslogサーバ]
```

ホストに公開するのはnginxの8080番だけです。ファイアウォールでも、院内ネットワークからの8080番だけを許可します。nginxとclamav-updater以外のコンテナは、外部に接続できません（syslogへ転送する場合のapiを除く）。

バックアップの取得と復元は、専用のコンテナ（`backup` と `restore`）で行います。`backups` ボリュームは他のコンテナから見えないため、apiが乗っ取られても、取得済みのバックアップは読み取りも削除もできません。稼働中のDB、添付ファイル、暗号化の鍵は、apiの処理に必要なため、この方法では守れません。`docker compose up` では起動せず、3章のコマンドを実行している間だけ動きます。

| ボリューム | 内容 | 失ったとき |
|---|---|---|
| `db` | アカウント、メッセージ、監査ログ | バックアップから復元する |
| `files` | 添付ファイル | バックアップから復元する |
| `keys` | 二要素認証の秘密鍵を暗号化する鍵 | 保管したものを戻す。なければ交換し、全員が二要素認証を登録し直す（5.4） |
| `backups` | バックアップ | 別の場所に写したものを使う |
| `clamav_data` | ウイルスの定義ファイル | 自動で取得し直す |
| `inspector` | apiとinspectorをつなぐソケット（メモリ上） | 起動時に作り直す |

## 2. 日常の確認

```sh
docker compose ps                        # 5つとも healthy であること
docker compose logs --since 24h api      # 警告とディスクの空き
```

- 管理画面の「監査ログ」を「要確認」で絞り込み、毎日確認します。ログインや本人確認の制限の発動、管理者権限の付与、パスワードのリセット、大量ダウンロード、ウイルスの検出などが表示されます。
- `api` のログに「想定外の例外」があれば、アプリの不具合の可能性があります。例外の種類と発生箇所が書かれています。トレースバックは同じ箇所につき1時間に1回だけ出るため、見当たらなければさかのぼって探します。
- ウイルスの定義が更新されているかを、`docker compose logs --since 24h clamav-updater` で確認します。
- `clamav` か `inspector` が `unhealthy` の場合や止まっている場合は、アップロードだけが拒否されます。`docker compose restart inspector` のように、そのコンテナを再起動します。
- ディスクの空きは、5分ごとにapiのログに出ます。設定値（初期値5GB）を下回ると警告になり、アップロードが拒否されます。バックアップも、取得するとこの値を下回る場合は始まりません。

## 3. バックアップ

### 3.1 取得

稼働中に実行できます。DBと添付ファイルを写し、整合性を検査してから完成とします。

```sh
docker compose run --rm -T backup     # 取得する
docker compose run --rm -T restore    # 一覧を表示する。復元はしない
```

初期設定では新しい7世代を残し、古いものから削除します。毎日2時に実行する場合は、サーバのcronに次のように登録します。

```cron
0 2 * * * cd /opt/hospital-chat && docker compose exec -T api true && docker compose run --rm -T backup || logger -p user.err "hospital-chat backup failed"
```

`exec -T api true` は、apiが動いているときだけ取得するために付けます。侵害の調査などでapiを止めている間も取得を続けると、止める前の世代が毎日1つずつ削除されるためです。

古い世代は、新しい世代が完成してから削除します。保存先には、DBと添付ファイルの合計の「残す世代数+1」倍（初期設定では8倍）に、`MIN_FREE_MB`（初期値5GB）を加えた容量が必要です。足りなければ `BACKUP_KEEP` を減らすか、別のディスクに置きます（3.5）。

`BACKUP_KEEP` を減らしても、超えた分が削除されるのは次の取得が成功した後です。空きが足りずに取得できない場合は、3.2で保管済みの古い世代を手動で削除します。

```sh
docker compose run --rm -T backup rm -r /backups/backup-20270101T170000Z
```

失敗すると理由を表示し、0以外の終了コードで終わります。途中まで作ったものは削除し、以前の世代は残します。

- 空きが、DBと添付ファイルの合計に `MIN_FREE_MB` を加えた量より少ないときは、写し始める前に終わり、必要量と空きを表示します。
- 別のバックアップが実行中のときは、後から実行した方が失敗します。
- 強制終了などで `.partial` の付いたフォルダが残った場合は、次の実行時に削除します。

### 3.2 別の場所への保管

`backups` ボリュームは同じサーバにあるため、サーバの故障やランサムウェアの被害では同時に失われます。取得のたびに、別の場所へ写します。

```sh
docker compose run --rm -T restore tar -C /backups -cf - backup-20270101T170000Z \
    | tar -C /mnt/backup -xf -
```

コピー先のフォルダに `chat.sqlite3`、`files`、`manifest.json` があることを確認します。

- 直近の2世代は、すぐに復元できる場所に置きます。3世代目以降は、書き込みも削除もできない場所（ネットワークから切り離した媒体、WORM対応のストレージなど）に移します。
- バックアップには患者情報が含まれることがあります。暗号化したディスクに置き、アクセスできる人を限ります。

### 3.3 暗号化の鍵

鍵はバックアップに含まれません。DBと鍵が同時に漏れると、二要素認証の秘密鍵を解読されるためです。初回起動の後に1度だけ取り出し、バックアップとは別の場所（金庫に入れた媒体など）に保管します。

```sh
mkdir -p -m 700 keys-copy
docker compose cp api:/keys/totp.key ./keys-copy/totp.key
```

取り出したものを保管場所に移したら、サーバに残った `keys-copy` は削除します。

### 3.4 復元

復元すると、バックアップより後の投稿やアカウントの変更は失われます。

1. APIを止めます。

   ```sh
   docker compose stop nginx api
   ```

2. バックアップを選んで復元します。

   ```sh
   docker compose run --rm -T restore
   docker compose run --rm -T restore python -m app.cli restore backup-20270101T170000Z
   ```

3. 表示された「復元前との違い」を確認します。停止した職員や、解除した管理者権限が元に戻っていることがあります。表示を控え、再開した直後に管理画面で直します。急ぐ必要がある場合は、`nginx` を起動する前にネットワークからの接続を遮断しておきます。

4. 再開します。

   ```sh
   docker compose up --detach --wait
   ```

- 全員のログインが解除され、未使用の登録用トークンはすべて失効します。トークンは発行し直します。
- 復元したことは、監査ログに「要確認」として残ります。
- 現在のDBが壊れていても復元できます。その場合、復元前との違いは表示されません。
- 暗号化の鍵を交換する前に取得したバックアップを復元した場合は、再開する前に、もう一度鍵を交換します（5.4）。
- 復元前のDBは、`db` ボリュームに `before-restore-日時.sqlite3` という名前で残ります。バックアップより後の監査ログを調べるときに使います。削除済みの本文が含まれることもあるため、不要になったら削除します。

別のサーバに復元する場合は、起動する前に、保管しておいた鍵とバックアップをボリュームに入れます。

```sh
docker compose build
tar -C ./keys-copy -cf - totp.key \
    | docker compose run --rm -T --no-deps api tar -C /keys -xf -
tar -C /mnt/backup -cf - backup-20270101T170000Z \
    | docker compose run --rm -T backup tar -C /backups -xf -
```

サーバに残った `keys-copy` は削除します。この後は、上の手順2から進めます。元のDBがないため、復元前との違いは表示されません。バックアップを取得した後に停止した職員がいれば、再開した直後に停止し直します。

年に1度は、本番とは別のサーバで復元の訓練を行います。

### 3.5 別のディスクに置く

`backups` ボリュームは、初期設定ではDBと同じディスクにあります。別のディスク（例では `/mnt/backup-disk`）に置く場合は、中にフォルダを作り、`compose.override.yaml` で指定します。

```sh
sudo install -d -m 700 -o 10001 -g 10001 /mnt/backup-disk/hospital-chat
```

```yaml
volumes:
  backups:
    driver_opts: { type: none, o: bind, device: /mnt/backup-disk/hospital-chat }
```

すでに運用している場合は、`compose.override.yaml` を作る前に、これまでのバックアップを移してボリュームを削除します。利用を止める必要はありません。

```sh
docker compose run --rm -T restore tar -C /backups -cf - . \
    | sudo tar -C /mnt/backup-disk/hospital-chat --numeric-owner -xpf -
sudo ls -l /mnt/backup-disk/hospital-chat    # 全世代が写っていて、所有者が10001であること
docker volume rm hospital-chat_backups
```

どちらの場合も、最後に3.1のコマンドで取得と一覧の表示を試します。フォルダがないと取得は失敗します。同じサーバの中にあるため、3.2の保管も続けます。

## 4. アカウントの管理

### 4.1 棚卸し（3か月ごと）

1. 「管理」の「ユーザ」から、一覧をCSVで出力します。
2. 人事の名簿と照合し、退職者と長期休職者のアカウントを停止します。復職時に再開しても、チャンネルへの参加は戻りません。
3. 90日以上ログインのないユーザを絞り込み、利用を続けるかを所属長に確認します。
4. 管理者権限を持つ人が、必要な人数に収まっているかを確認します。
5. 使っていない登録用トークンを失効させます。
6. 実施日、実施者、変更の内容を記録します。

### 4.2 退職と異動

- 退職した人は、その日のうちに停止します。停止すると全チャンネルから退出します。過去の投稿と氏名は残ります。
- 異動した人は、所属を変更します。所属を変えてもチャンネルへの参加は続くため、前の部署の情報を見せない場合は「全チャンネルからの退出」も実行します。

### 4.3 本人確認

パスワードのリセットと二要素認証の解除は、なりすましに使われるおそれがあります。職員証を対面で見る、登録済みの内線にかけ直すなど、院内で決めた方法で本人を確認し、その方法を画面に入力します。

次の操作では、操作する管理者自身の6桁コードも入力します。二要素認証を無効にしている場合は、自分のパスワードを入力します。

- パスワードのリセット
- 二要素認証の解除
- 管理者権限の付与と解除
- 登録用トークンの発行

1つのコードで実行できる操作は1つだけです。ログインや直前の操作に使ったコードは使えないため、認証アプリに次のコードが表示されるのを待ちます。登録用トークンは500件まで一度に発行できるので、必要な数をまとめて発行します。

コードを間違えると、監査ログに「本人確認に失敗」が残り、15分間に10回間違えると「本人確認を制限」が「要確認」として残ります。管理者に心当たりがなければ、ログイン中の端末やCookieを他人に使われているおそれがあります。その管理者の「全端末からログアウト」を実行し、5章の手順で調べます。

### 4.4 管理者がログインできないとき

自分のパスワードのリセットと二要素認証の解除は、管理画面ではできません。パスワードを変更する場合は、チャンネル一覧の下にある自分の氏名を押して開く画面を使います。スマートフォンの変更や紛失で認証アプリを使えない場合は、他の管理者に解除を依頼します。他に管理者がいない場合や、管理者が誰もログインできない場合は、サーバで次のコマンドを実行します。

```sh
docker compose exec api python -m app.cli recover-admin <職員番号>
```

仮パスワードを発行し、二要素認証の登録を解除します。使用したことは、監査ログに「要確認」として残ります。

## 5. 侵害が疑われるとき

不審なログイン、身に覚えのない投稿、大量ダウンロードの記録、ウイルスの検出が続く場合などの手順です。院内のインシデント対応の担当者に、最初に連絡します。

### 5.1 特定のアカウントだけが疑わしい場合

1. 「ユーザ」で対象者を停止します。その時点で、すべての端末のログインが解除され、全チャンネルから退出します。再開した後は、各チャンネルの参加者に招待を依頼します。
2. 監査ログを対象者で絞り込み、CSVで保存します。接続元IP、閲覧したチャンネル、取得したファイルを調べます。
3. 本人に状況を確認し、パスワードのリセットと二要素認証の解除を行ってから再開します。

### 5.2 サーバや管理者のアカウントが疑わしい場合

1. サーバをネットワークから切り離します。電源は切りません。
2. 利用を止めます。コンテナとボリュームは削除しません（`down --volumes` を実行しません）。古い世代が削除されないよう、調査が終わるまでバックアップも取得しません。cronに登録した取得を止めます。

   ```sh
   docker compose stop nginx
   ```

3. 証跡を保全します。日時、操作した人、実行したコマンドも記録します。

   ```sh
   mkdir -m 700 evidence
   docker compose logs --timestamps --no-color > evidence/containers.log
   docker compose stop api
   docker compose cp api:/data/db evidence/db
   docker compose cp api:/data/files evidence/files
   (cd evidence && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
   ```

   syslogへ転送している場合は、転送先の記録と照合します。サーバを操作できる人はDBを書き換えられるため、件数や内容に差がないかを調べます。

4. 影響の範囲を調べ、個人情報保護委員会や所管官庁への報告が必要かを、院内の規程に従って判断します。
5. サーバを作り直し、侵害より前のバックアップから復元します（3.4）。侵害された時期が分からない場合は、書き込みできない場所に保管した世代を使います。
6. 暗号化の鍵も漏れた可能性がある場合は、起動する前に、保管しておいた鍵を戻す代わりに新しい鍵に交換します（5.4）。サーバの管理者権限を奪われた場合や、`keys` ボリュームの中身を読まれた場合は、漏れたものとして扱います。

### 5.3 全員のログインを解除する

DBに保存しているセッションをすべて削除します。

```sh
docker compose stop api
docker compose run --rm --no-deps api python -c \
    "import sqlite3; c = sqlite3.connect('/data/db/chat.sqlite3'); c.execute('DELETE FROM sessions'); c.commit()"
docker compose up --detach --wait
```

この操作はアプリの監査ログに残らないため、実施した日時と理由を別に記録します。

### 5.4 二要素認証の暗号化の鍵を交換する

鍵が漏れた可能性がある場合と、鍵を失って保管したものも戻せない場合に実行します。交換すると、登録済みの認証アプリは全員が使えなくなり、全員のログインが解除されます。監査ログには「要確認」として残ります。

1. APIを止め、鍵を交換します。

   ```sh
   docker compose stop nginx api
   docker compose run --rm --no-deps api python -m app.cli replace-key
   docker compose up --detach --wait
   ```

   交換に失敗したと表示されたら、起動する前にもう一度 `replace-key` を実行します。

2. 管理者の1人が `recover-admin` で仮パスワードを受け取り（4.4）、ログインして認証アプリを登録し直します。

3. 他の管理者と利用者は、管理画面から1人ずつ二要素認証を解除します。先に4.3の方法で本人を確認します。解除された人は、次にログインするときに認証アプリを登録し直します。解除には1人ごとに管理者の新しいコードが要り、30秒に1人ほどしか進まないため、先に他の管理者を解除して分担します。

4. 新しい鍵を取り出し、保管していた古い鍵と入れ替えます（3.3）。

全員の登録を一度に消すコマンドは用意していません。パスワードも漏れていた場合に、本人より先に他人が認証アプリを登録できてしまうためです。

交換する前に取得したバックアップを復元した場合は、起動する前に、もう一度 `replace-key` を実行します。

## 6. 更新

1. 変更内容を確認し、`scripts/check.sh` を実行します。
2. バックアップを取得します。
3. 更新します。DBの形式の変更は、起動時に自動で適用されます。

   ```sh
   docker compose up --detach --build --wait
   ```

2026-12-26より前のバージョンから更新すると、ウイルスの定義ファイルを新しいボリューム（`clamav_data`）に取得し直します。古いボリュームは使わなくなるため、更新後に削除できます。

```sh
docker volume rm hospital-chat_clamav_db
```

同じ更新で、バックアップのコマンドが変わります。apiからは取得できなくなるため、cronの登録を3.1の内容に書き換えます。更新の直前のバックアップだけは、これまでのコマンド（`docker compose exec -T api python -m app.cli backup`）で取得します。取得済みのバックアップは、更新後もそのまま使えます。

同じ更新で、apiは外部に接続できなくなります。監査ログをsyslogに転送している場合は、更新の前に7.1の `compose.override.yaml` を作ります。

依存パッケージとイメージのバージョンは固定しています。月に1度は `scripts/check.sh` で既知の脆弱性を調べ、見つかったら更新します。使っているソフトウェアの一覧は、`scripts/sbom.sh` で出力できます。

`scripts/check.sh` が調べるのはPythonとnpmのパッケージだけで、イメージは対象外です。月に1度、[ClamAV](https://hub.docker.com/r/clamav/clamav/tags)、[nginx](https://hub.docker.com/r/nginxinc/nginx-unprivileged/tags)、[Python](https://hub.docker.com/_/python/tags)、[Node.js](https://hub.docker.com/_/node/tags) の新しいイメージがないかを確認し、`compose.yaml`、`nginx/Dockerfile`、`backend/Dockerfile` を更新します。

ClamAVのイメージに入っているlibxml2は、`scripts/sbom.sh` の一覧には出ません。脆弱性が公表されたときは、`docker compose exec clamav sh -c 'ls /usr/lib/libxml2.so.*'` でバージョンを調べます（`16.1.4` は2.15.4を表します）。

## 7. 設定

`.env.example` に、変更できる項目をまとめています。変更後は `docker compose up --detach --wait` を実行します。`nginx/nginx.conf` はイメージに入っているため、変更後は `--build` も付けます。

### 7.1 監査ログの転送

`.env` に転送先を書きます。

```sh
SYSLOG_HOST=syslog.example.internal
SYSLOG_PORT=6514
SYSLOG_PROTOCOL=tls
SYSLOG_CA_FILE=/syslog-ca.pem
```

apiは外部に接続できないため、`compose.override.yaml` を作り、転送用のネットワークを足します。転送しない場合は作りません。

```yaml
services:
  api:
    networks: [syslog]
    # 院内の認証局を使う場合だけ、証明書をコンテナに見せる
    volumes: ["./syslog-ca.pem:/syslog-ca.pem:ro"]
networks:
  syslog:
```

このネットワークを足すと、apiは転送先以外にも接続できるようになります。必要に応じて、7.4の方法で転送先だけに制限します。

### 7.2 インターネットに接続できない場合

`clamav/freshclam.conf` の `DatabaseMirror` を、院内のミラーに変更し、`docker compose restart clamav-updater` を実行します。ミラーがなければ、同梱された定義のまま検査が続くため、新しいウイルスを検出できません。

### 7.3 大量のアクセスへの対策

nginxは、接続元のIPアドレスごとに、リクエストの頻度（毎秒100件）と、同時に処理する数（200件）を制限します。画面を開いている間は、更新通知のために1タブで1件を使います。NATの内側などで多くの人が同じIPアドレスになる場合は、`nginx/nginx.conf` の `rate`、`burst`、`limit_conn` の値を人数に合わせて引き上げます。

リクエストを送り終えていない接続は、nginxでは数えられません。Linuxのサーバでは、ファイアウォールでも接続元ごとの接続数を制限します。Dockerが公開するポートへの通信は `INPUT` チェーンを通らないため、`DOCKER-USER` チェーンに規則を入れます。

```sh
sudo iptables -I DOCKER-USER -p tcp --syn -m conntrack --ctorigdstport 8080 --ctdir ORIGINAL \
    -m connlimit --connlimit-above 200 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
```

- 8080は、`HTTP_PORT` で公開しているポートに合わせます。
- 多くの人が同じIPアドレスになる場合は、200も引き上げます。1つのブラウザが最大6本の接続を使います。
- サーバを再起動すると規則はなくなります。OSの起動時に、Dockerの後で実行されるように登録します。
- 前段にプロキシを置く場合は、プロキシの側で制限します。すべての接続がプロキシのIPアドレスから来るため、この規則を入れると全員が制限を受けます。

### 7.4 コンテナから外部への通信の制限

ポートを公開するnginxは、Dockerの設定だけでは外部への接続を止められません。Linuxのサーバでは、nginxから始まる接続を `DOCKER-USER` チェーンで拒否します。利用者からの接続への応答は止まりません。

```sh
edge=br-$(docker network inspect --format '{{slice .Id 0 12}}' hospital-chat_edge)
sudo iptables -I DOCKER-USER -i "$edge" -m conntrack --ctstate NEW -j REJECT
```

- サーバを再起動すると規則はなくなります。`docker compose down` の後に起動した場合も、規則に書いたインターフェースの名前（`br-` で始まるもの）が変わります。どちらの場合も入れ直します。
- syslogへの転送を使う場合は、ネットワーク名を `hospital-chat_syslog` に替え、`-i` の後に `! -d 転送先のIPアドレス` を足した規則も入れます。
- コンテナからサーバ自身への接続は、このチェーンを通りません。SSHなどサーバで動くサービスは、`INPUT` チェーンで接続元を管理用の端末に限ります。
