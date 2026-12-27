import { expect, test, type Page } from "@playwright/test";
import {
  approve,
  createChannel,
  enroll,
  fillLogin,
  loadAccount,
  loadTokens,
  login,
  newAccount,
  newPage,
  newPassword,
  nextCode,
  openAccount,
  register,
  send,
  statePath,
  watch,
} from "./helpers.js";

test.describe("一般ユーザ", () => {
  test.use({ storageState: statePath("alice") });

  test("投稿者本人が削除すると、相手の画面からも本文とファイルがなくなる", async ({
    page,
    browser,
  }) => {
    const problems = watch(page);
    await createChannel(page, "削除の確認", [loadAccount("bob").name]);
    const other = await (await browser.newContext({ storageState: statePath("bob") })).newPage();
    await other.goto(page.url());
    await page
      .getByLabel("添付ファイル", { exact: true })
      .setInputFiles({ name: "memo.txt", mimeType: "text/plain", buffer: Buffer.from("memo") });
    await expect(page.getByRole("button", { name: "memo.txtを取り消す" })).toBeVisible();
    await send(page, "間違えた投稿");
    await expect(other.getByText("間違えた投稿")).toBeVisible();
    const href = await other
      .getByRole("link", { name: "memo.txtをダウンロード" })
      .getAttribute("href");
    await expect(other.getByRole("article").getByRole("button", { name: "削除" })).toHaveCount(0);

    await page.getByRole("button", { name: "削除" }).click();
    await page.getByRole("button", { name: "削除する" }).click();
    await expect(other.getByText("このメッセージは削除されました")).toBeVisible();
    await expect(other.getByText("間違えた投稿")).toHaveCount(0);
    expect((await other.request.get(href ?? "")).status()).toBe(404);
    expect(problems).toEqual([]);
  });

  test("ウイルスを含むファイルは受け付けない", async ({ page }) => {
    await createChannel(page, "検査の確認", [loadAccount("bob").name]);
    // 検査用の無害な文字列（EICAR）。このファイル自体が検出されないよう、分けて書く
    const eicar = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"];
    await page.getByLabel("添付ファイル", { exact: true }).setInputFiles({
      name: "eicar.txt",
      mimeType: "text/plain",
      buffer: Buffer.from(eicar.join("")),
    });
    await expect(page.getByRole("alert")).toContainText("ウイルスが検出されたため");
    await expect(page.getByRole("list", { name: "添付するファイル" })).toHaveCount(0);
  });

  test("実行できるファイルは、確認してからダウンロードする", async ({ page }) => {
    await createChannel(page, "警告の確認", [loadAccount("bob").name]);
    await page.getByLabel("添付ファイル", { exact: true }).setInputFiles({
      name: "写真.png.bat",
      mimeType: "image/png",
      buffer: Buffer.from("echo hello"),
    });
    await expect(page.getByRole("button", { name: "写真.png.batを取り消す" })).toBeVisible();
    await send(page, "バッチファイル");
    // 警告があるファイルは、リンクではなくボタンにする
    await expect(page.getByRole("link", { name: "写真.png.batをダウンロード" })).toHaveCount(0);
    await page.getByRole("button", { name: "写真.png.batをダウンロード" }).click();
    await expect(page.getByRole("dialog")).toContainText("プログラムが動く可能性があります");
    const waiting = page.waitForEvent("download");
    await page.getByRole("button", { name: "ダウンロードする" }).click();
    expect((await waiting).suggestedFilename()).toBe("写真.png.bat");
  });

  test("名前を付けたチャンネルは、印と参加者の氏名で区別できる", async ({ page }) => {
    const { name } = loadAccount("bob");
    await createChannel(page, name, [name]);
    const icon = page.getByRole("img", { name: "名前を付けたチャンネル" });
    await expect(icon).toBeVisible();
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
    const listed = page.getByRole("link", { name: /名前を付けたチャンネル/ });
    await expect(listed.filter({ hasText: name })).toHaveCount(1);
  });

  test("このアプリのAPIを指すURLは、リンクにしない", async ({ page }) => {
    await createChannel(page, "リンクの確認", []);
    const api = new URL(`/api/files/${"0".repeat(32)}`, page.url()).href;
    await send(page, `${api} https://example.com/`);
    const links = page.getByRole("article").getByRole("link");
    await expect(links).toHaveCount(1);
    await expect(links).toHaveAttribute("href", "https://example.com/");
    await expect(links).toHaveAttribute("dir", "ltr");
  });

  test("一般ユーザは管理画面を開けない", async ({ page }) => {
    await page.goto("/admin/users");
    await expect(page.getByRole("navigation", { name: "チャンネル一覧" })).toBeVisible();
    await expect(page.getByRole("link", { name: "管理" })).toHaveCount(0);
    const origin = new URL(test.info().project.use.baseURL ?? "").origin;
    const list = await page.request.post("/api/admin/users", {
      data: {},
      headers: { Origin: origin },
    });
    expect(list.status()).toBe(403);
  });

  test("相手を選ばずにチャンネルを作り、後から招待できる", async ({ page }) => {
    await createChannel(page, "", []);
    await expect(page.getByRole("heading", { name: "（参加者は自分だけ）" })).toBeVisible();
    await send(page, "準備中です");
    await page.getByRole("button", { name: "招待", exact: true }).click();
    const dialog = page.getByRole("dialog");
    const { name } = loadAccount("bob");
    await dialog.getByLabel("相手を検索").fill(name);
    await dialog.getByRole("checkbox", { name }).check();
    await dialog.getByRole("button", { name: "招待する" }).click();
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
  });

  test("Enterで送信し、Shift+Enterと変換の確定では送信しない", async ({ page, browser }) => {
    await createChannel(page, "入力の確認", []);
    const input = page.getByRole("textbox", { name: "メッセージ" });
    await input.pressSequentially("1行目");
    await input.press("Shift+Enter");
    await input.pressSequentially("2行目");
    for (const composing of [{ isComposing: true }, { keyCode: 229 }]) {
      await input.dispatchEvent("keydown", { key: "Enter", ...composing });
    }
    await expect(input).toHaveValue("1行目\n2行目");

    // 応答を待つ間に入力した分は、送信後も残る
    await page.route("**/messages", async (route) => {
      if (route.request().method() === "POST") await new Promise((done) => setTimeout(done, 500));
      await route.continue();
    });
    await input.press("Enter");
    await input.pressSequentially("続き");
    await expect(page.getByRole("article")).toHaveText(/1行目\n2行目/, { useInnerText: true });
    await expect(input).toHaveValue("続き");
    await input.press("Enter");
    await expect(page.getByRole("article")).toHaveCount(2);
    await expect(input).toHaveValue("");

    // タッチ操作の端末でも、同じキーで操作できる
    const phone = await browser.newContext({
      storageState: statePath("alice"),
      hasTouch: true,
      isMobile: true,
    });
    const touch = await phone.newPage();
    await touch.goto(page.url());
    const field = touch.getByRole("textbox", { name: "メッセージ" });
    await field.pressSequentially("電話");
    await field.press("Shift+Enter");
    await expect(field).toHaveValue("電話\n");
    await field.pressSequentially("から");
    await field.press("Enter");
    await expect(touch.getByRole("article")).toHaveCount(3);
    await expect(field).toHaveValue("");
    await phone.close();
  });

  test("長い名前のファイルでも、時刻を吹き出しのすぐ横に表示する", async ({ page }) => {
    await createChannel(page, "長い名前の確認", []);
    await page.getByLabel("添付ファイル", { exact: true }).setInputFiles({
      name: `${"長い名前の資料".repeat(12)}.txt`,
      mimeType: "text/plain",
      buffer: Buffer.from("memo"),
    });
    await expect(page.getByRole("button", { name: /を取り消す$/ })).toBeVisible();
    await page.getByRole("button", { name: "送信" }).click();
    const message = page.getByRole("article");
    for (const width of [1280, 375]) {
      await page.setViewportSize({ width, height: 700 });
      const card = await message.getByRole("listitem").boundingBox();
      const time = await message.getByRole("time").boundingBox();
      if (!card || !time) throw new Error("表示されていません");
      // 自分の投稿では、時刻が吹き出しの左に付く
      const gap = card.x - (time.x + time.width);
      expect(gap).toBeGreaterThanOrEqual(0);
      expect(gap).toBeLessThan(12);
      expect(card.x + card.width).toBeLessThanOrEqual(width);
      expect(time.x).toBeGreaterThanOrEqual(0);
      // 名前の中央を省略し、拡張子は吹き出しの中に表示する
      const end = await message
        .getByTitle(/\.txt$/)
        .locator("span")
        .last()
        .boundingBox();
      if (!end) throw new Error("拡張子が表示されていません");
      expect(end.x + end.width).toBeLessThanOrEqual(card.x + card.width);
    }
    await page.screenshot({ path: "screenshots/12-long-name.png" });
  });

  test("招待されたチャンネルには、開くまで印が付く", async ({ page, browser }) => {
    const other = await (await browser.newContext({ storageState: statePath("bob") })).newPage();
    await other.goto("/");
    await createChannel(page, "印の確認", [loadAccount("bob").name]);
    const link = other.getByRole("link", { name: "印の確認" });
    await expect(link).toContainText("新しい招待");
    await other.screenshot({ path: "screenshots/13-new-channel.png" });
    await link.click();
    await expect(link).not.toContainText("新しい招待");
    await other.goto("/");
    await expect(link).toBeVisible();
    await expect(link).not.toContainText("新しい招待");
  });

  test("画面が隠れている間は新着を取得せず、戻ったときに取得する", async ({ page, browser }) => {
    await createChannel(page, "隠れた画面の確認", [loadAccount("bob").name]);
    const other = await (await browser.newContext({ storageState: statePath("bob") })).newPage();
    await other.goto(page.url());
    // 作成直後の通知による取得が終わるまで待つ
    await page.waitForTimeout(2000);
    // テストではタブを隠せないため、ブラウザが返す状態を差し替える
    const setVisibility = (state: "hidden" | "visible") =>
      page.evaluate((value) => {
        Object.defineProperty(document, "visibilityState", {
          configurable: true,
          get: () => value,
        });
        document.dispatchEvent(new Event("visibilitychange"));
      }, state);
    let fetched = 0;
    page.on("request", (request) => {
      const { pathname } = new URL(request.url());
      if (request.method() === "GET" && pathname.endsWith("/messages")) fetched += 1;
    });
    await setVisibility("hidden");
    await send(other, "隠れている間の投稿");
    // 通知をまとめる時間（最大0.8秒）より長く待つ
    await page.waitForTimeout(2000);
    expect(fetched).toBe(0);
    await setVisibility("visible");
    await expect(page.getByRole("article").filter({ hasText: "隠れている間の投稿" })).toBeVisible();
  });

  test("スマートフォンの幅でも操作できる", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 700 });
    await createChannel(page, "スマホの確認", [loadAccount("bob").name]);
    await send(page, "スマートフォンから投稿");
    await page.screenshot({ path: "screenshots/06-mobile.png" });
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
    await page.getByRole("link", { name: "一覧に戻る" }).click();
    await expect(page.getByRole("button", { name: "新規作成" })).toBeVisible();
    await page.screenshot({ path: "screenshots/11-mobile-list.png" });
  });
});

test("チャンネル管理者は、メンバーを退出させ、管理者を引き継げる", async ({ browser }) => {
  const open = async (name: string) =>
    (await browser.newContext({ storageState: statePath(name) })).newPage();
  const [page, other] = [await open("alice"), await open("bob")];
  const [alice, bob] = [loadAccount("alice"), loadAccount("bob")];
  const members = (target: Page) => target.getByRole("button", { name: "参加者" }).click();
  await createChannel(page, "管理者の確認", [bob.name]);
  await other.goto(page.url());

  // 管理者でない人には、操作のボタンが出ない
  await members(other);
  const list = other.getByRole("list", { name: "参加者" });
  await expect(list.getByRole("listitem").filter({ hasText: alice.name })).toContainText(
    "チャンネル管理者",
  );
  await expect(list.getByRole("button")).toHaveCount(0);

  await members(page);
  await page.screenshot({ path: "screenshots/09-members.png" });
  await page.getByRole("button", { name: `${bob.name}を退出させる` }).click();
  await page.getByRole("button", { name: "退出させる", exact: true }).click();
  await expect(other.getByRole("alert")).toContainText("見る権限がありません");
  await page.getByRole("button", { name: "閉じる" }).click();
  await expect(page.getByText(`${alice.name}さんが${bob.name}さんを退出させました`)).toBeVisible();

  // 自動で選ばれるのは、先に招待した人になる
  for (const name of [loadAccount("admin").name, bob.name]) {
    await page.getByRole("button", { name: "招待", exact: true }).click();
    await page.getByLabel("相手を検索").fill(name);
    await page.getByRole("checkbox", { name }).check();
    await page.getByRole("button", { name: "招待する" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
  }
  // 退出させられた画面は、招待し直されると元に戻る。開いていた参加者一覧は表示しない
  await expect(other.getByRole("heading", { name: "管理者の確認" })).toBeVisible();
  await expect(other.getByRole("dialog")).toBeHidden();
  await page.getByRole("button", { name: "退出", exact: true }).click();
  await page.getByLabel("次のチャンネル管理者").selectOption({ label: `${bob.name}（薬剤部）` });
  await page.getByRole("button", { name: "退出する" }).click();
  await other.reload();
  await expect(other.getByText(`${bob.name}さんがチャンネル管理者になりました`)).toBeVisible();
});

test("パスワードを変更すると、別の端末だけがログアウトされる", async ({ browser }) => {
  const admin = await (await browser.newContext({ storageState: statePath("admin") })).newPage();
  const [page, another] = [await newPage(browser), await newPage(browser)];
  const emi = newAccount("e0005", "江川 五");
  await register(page, loadTokens()[0] ?? "", emi, "総務部");
  await approve(admin, [emi]);
  await fillLogin(page, emi.loginId, emi.password);
  await enroll(page, emi);
  await login(another, emi);

  await openAccount(page);
  // パスワードマネージャーが、職員番号と新しいパスワードを組み合わせるための欄
  await expect(page.locator('input[autocomplete="username"]')).toHaveValue(emi.loginId);
  await page.getByLabel("現在のパスワード").fill(emi.password);
  const password = newPassword();
  await page.getByLabel("新しいパスワード", { exact: true }).fill(password);
  await page.getByLabel("新しいパスワード（確認）").fill(password);
  const reconnected = page.waitForResponse("**/api/events");
  await page.getByRole("button", { name: "パスワードを変更" }).click();
  await expect(another).toHaveURL(/\/login$/);
  expect((await reconnected).status()).toBe(200);
  await expect(page.getByText("パスワードを変更しました")).toBeVisible();
  await page.screenshot({ path: "screenshots/10-account.png" });
  await page.getByRole("button", { name: "閉じる" }).click();
  await expect(page.getByRole("navigation", { name: "チャンネル一覧" })).toBeVisible();
});

test("管理者による認証の復旧と監査ログ", async ({ browser }) => {
  const admin = await (await browser.newContext({ storageState: statePath("admin") })).newPage();
  const page = await newPage(browser);
  const problems = [watch(admin), watch(page)];
  // 管理者のコードを使うテストは、並行して実行されるなかでこの1つだけにする
  const operator = loadAccount("admin");
  const dan = newAccount("d0004", "伊達 四");

  await register(page, loadTokens()[1] ?? "", dan, "事務部");
  await approve(admin, [dan]);
  await fillLogin(page, dan.loginId, dan.password);
  await enroll(page, dan);

  const manage = async (target = dan) => {
    await admin.goto("/admin/users");
    await admin.getByRole("button", { name: `${target.name}（${target.loginId}）を管理` }).click();
  };

  await test.step("全端末からログアウトすると、別の端末も使えなくなる", async () => {
    const another = await newPage(browser);
    await login(another, dan);
    await openAccount(another);
    await another.getByRole("button", { name: "すべての端末からログアウト" }).click();
    await another.getByRole("button", { name: "ログアウトする" }).click();
    await expect(another).toHaveURL(/\/login$/);
    await expect(page).toHaveURL(/\/login$/);
    await login(page, dan);
  });

  await test.step("管理者は、自分のパスワードと二要素認証をリセットできない", async () => {
    await manage(operator);
    await expect(admin.getByRole("button", { name: "全端末からログアウト" })).toBeVisible();
    await expect(admin.getByRole("button", { name: "パスワードをリセット" })).toHaveCount(0);
    await expect(admin.getByRole("button", { name: "二要素認証を解除" })).toHaveCount(0);
  });

  await test.step("パスワードのリセットには、本人確認の方法と管理者のコードが必要", async () => {
    await manage();
    await admin.getByRole("button", { name: "パスワードをリセット" }).click();
    await expect(admin.getByRole("dialog")).toContainText("適切に本人確認を行いましたか？");
    const submit = admin.getByRole("button", { name: "パスワードをリセット" });
    await expect(submit).toBeDisabled();
    await admin.getByLabel("確認方法").fill("職員証を対面で確認");
    const code = admin.getByLabel("あなたの6桁のコード");
    await code.fill("000000");
    await submit.click();
    await expect(admin.getByRole("alert")).toContainText("次のコード");
    await expect(code).toHaveValue("");
    await code.fill(await nextCode(operator));
    await submit.click();
    const temporary = await admin.getByLabel("仮パスワード").innerText();
    await expect(page).toHaveURL(/\/login$/);

    const old = dan.password;
    dan.password = temporary;
    await fillLogin(page, dan.loginId, old);
    await expect(page.getByRole("alert")).toBeVisible();
    await fillLogin(page, dan.loginId, temporary);
    // リセット後も、二要素認証は省略できない
    await expect(page.getByRole("heading", { name: "二要素認証" })).toBeVisible();
  });

  await test.step("二要素認証を解除すると、登録し直しになる", async () => {
    await manage();
    await admin.getByRole("button", { name: "二要素認証を解除" }).click();
    await admin.getByLabel("確認方法").fill("職員証を対面で確認");
    await admin.getByLabel("あなたの6桁のコード").fill(await nextCode(operator));
    await admin.getByRole("button", { name: "二要素認証を解除" }).click();
    await expect(admin.getByText("二要素認証を解除しました")).toBeVisible();
    await fillLogin(page, dan.loginId, dan.password);
    await expect(page.getByRole("heading", { name: "パスワードを変更してください" })).toBeVisible();
  });

  await test.step("監査ログで、要確認の操作だけを表示できる", async () => {
    await admin.goto("/admin/audit");
    await admin.getByLabel("要確認だけ").check();
    const row = admin.getByRole("row").filter({ hasText: "パスワードをリセット" }).first();
    await expect(row).toContainText("職員証を対面で確認");
    await admin.screenshot({ path: "screenshots/07-audit.png" });
    const waiting = admin.waitForEvent("download");
    await admin.getByRole("button", { name: "CSVで保存" }).click();
    expect((await waiting).suggestedFilename()).toBe("audit.csv");
  });
  expect(problems.flat()).toEqual([]);
});

test("別のサイトからの操作と、接続元の偽装を受け付けない", async ({ browser }) => {
  const context = await browser.newContext({ storageState: statePath("admin") });
  const forged = await context.request.post("/api/admin/token-batches", {
    data: { count: 1 },
    headers: { Origin: "http://evil.example" },
  });
  expect(forged.status()).toBe(403);
  const plain = await browser.newContext();
  const base = new URL(test.info().project.use.baseURL ?? "");
  await plain.request.post("/api/auth/login", {
    data: { login_id: "nobody", password: "x" },
    headers: { Origin: base.origin, "X-Real-IP": "203.0.113.9", "X-Forwarded-For": "203.0.113.9" },
  });
  const audit = await context.request.post("/api/admin/audit", {
    data: { action: "login.failed" },
    headers: { Origin: base.origin },
  });
  expect(await audit.text()).not.toContain("203.0.113.9");
  expect((await plain.request.get("/_files/anything")).status()).toBe(404);
});
