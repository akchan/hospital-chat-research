import { readFileSync } from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  approve,
  createChannel,
  enroll,
  fillLogin,
  issueTokens,
  login,
  newAccount,
  newPage,
  newPassword,
  register,
  saveState,
  saveTokens,
  send,
  watch,
} from "./helpers.js";

const FILES = ["photo.png", "photo.jpg", "drawing.svg", "page.html"];
const WARNED = ["drawing.svg", "page.html"];
const fixture = (name: string) => path.resolve("fixtures", name);

/** 初回起動から利用停止までを、利用者と同じ順に画面で操作する。 */
test("初回起動からユーザ停止まで", async ({ browser }) => {
  test.setTimeout(240_000);
  const [adminPage, alicePage, bobPage, carolPage] = await Promise.all([
    newPage(browser),
    newPage(browser),
    newPage(browser),
    newPage(browser),
  ]);
  const problems = [adminPage, alicePage, bobPage, carolPage].map(watch);
  const admin = newAccount("admin", "管理者");
  const alice = newAccount("a0001", "青木 一");
  const bob = newAccount("b0002", "馬場 二");
  const carol = newAccount("c0003", "千葉 三");
  let spareTokens: string[] = [];

  await test.step("初回起動：ログに出力された仮パスワードで管理者がログインする", async () => {
    const first = process.env.FIRST_ADMIN_PASSWORD;
    if (!first) throw new Error("FIRST_ADMIN_PASSWORD を指定してください");
    await fillLogin(adminPage, admin.loginId, first);
    await expect(
      adminPage.getByRole("heading", { name: "パスワードを変更してください" }),
    ).toBeVisible();
    // 変更するまでは、URLを直接開いても他の画面に進めない
    await adminPage.goto("/admin/users");
    await expect(adminPage).toHaveURL(/\/login$/);
    await adminPage.getByLabel("現在のパスワード").fill(first);
  });

  await test.step("管理者設定：パスワードを変更し、二要素認証を登録する", async () => {
    admin.password = newPassword();
    await adminPage.getByLabel("新しいパスワード", { exact: true }).fill(admin.password);
    await adminPage.getByLabel("新しいパスワード（確認）").fill(admin.password);
    await adminPage.getByRole("button", { name: "パスワードを変更" }).click();
    await enroll(adminPage, admin);
    await adminPage.screenshot({ path: "screenshots/01-admin.png" });
  });

  await test.step("ユーザ登録：トークンで申請し、承認されるまで使えない", async () => {
    const tokens = await issueTokens(adminPage, admin, 5);
    spareTokens = tokens.slice(3);
    await register(alicePage, tokens[0] ?? "", alice, "看護部");
    await register(bobPage, tokens[1] ?? "", bob, "薬剤部");
    await register(carolPage, tokens[2] ?? "", carol, "放射線部");
    await fillLogin(alicePage, alice.loginId, alice.password);
    await expect(alicePage.getByRole("heading", { name: "承認待ちです" })).toBeVisible();
    await approve(adminPage, [alice, bob, carol]);
    await adminPage.screenshot({ path: "screenshots/02-applications.png" });
  });

  await test.step("初回ログイン：全員が二要素認証を登録する", async () => {
    for (const [page, account] of [
      [alicePage, alice],
      [bobPage, bob],
      [carolPage, carol],
    ] as const) {
      await page.context().clearCookies();
      await fillLogin(page, account.loginId, account.password);
      await enroll(page, account);
    }
  });

  await test.step("チャンネルでの投稿：相手の画面に、再読み込みなしで表示される", async () => {
    await createChannel(alicePage, "病棟と薬剤部", [bob.name]);
    await bobPage.getByRole("link", { name: /病棟と薬剤部/ }).click();
    await send(alicePage, "おはようございます\n<b>太字</b> https://example.com/a?b=1");
    const received = bobPage.getByRole("article").filter({ hasText: "おはようございます" });
    await expect(received).toContainText("<b>太字</b>");
    await expect(received.getByRole("link")).toHaveAttribute("href", "https://example.com/a?b=1");
    await send(bobPage, "承知しました");
    await expect(alicePage.getByText("承知しました")).toBeVisible();
    await expect(
      alicePage.getByRole("article").filter({ hasText: "おはようございます" }),
    ).toContainText("既読 1");
  });

  await test.step("吹き出し：自分は右、相手は左に並び、所属は氏名から確認できる", async () => {
    const [mine, theirs] = ["承知しました", "おはようございます"].map((text) =>
      bobPage.getByRole("article").filter({ hasText: text }).getByText(text),
    );
    const area = await bobPage.getByRole("list", { name: "メッセージ" }).boundingBox();
    const [right, left] = [await mine?.boundingBox(), await theirs?.boundingBox()];
    if (!area || !right || !left) throw new Error("吹き出しが表示されていません");
    expect(area.x + area.width - (right.x + right.width)).toBeLessThan(5);
    expect(left.x - area.x).toBeLessThan(60);

    const received = bobPage.getByRole("article").filter({ hasText: "おはようございます" });
    const department = received.getByRole("tooltip", { name: "看護部" });
    await expect(department).toBeHidden();
    await received.getByRole("button", { name: alice.name }).hover();
    await expect(department).toBeVisible();
    await bobPage.screenshot({ path: "screenshots/08-bubbles.png" });
  });

  await test.step("リアクション：人数だけが表示される", async () => {
    const received = bobPage.getByRole("article").filter({ hasText: "おはようございます" });
    await received.getByRole("button", { name: "リアクションを付ける" }).click();
    await received.getByRole("button", { name: /^ハート/ }).click();
    // 自分の投稿には、人数だけが表示される
    await expect(alicePage.getByRole("button", { name: "ハート 1" })).toBeDisabled();
    await expect(
      alicePage
        .getByRole("article")
        .filter({ hasText: "おはようございます" })
        .getByRole("button", { name: "リアクションを付ける" }),
    ).toHaveCount(0);
  });

  await test.step("ファイルアップロード：png、jpg、svg、html", async () => {
    await alicePage.getByLabel("添付ファイル", { exact: true }).setInputFiles(FILES.map(fixture));
    const pending = alicePage.getByRole("list", { name: "添付するファイル" });
    for (const name of FILES) {
      await expect(pending.getByRole("button", { name: `${name}を取り消す` })).toBeVisible();
    }
    await send(alicePage, "資料です");
    const message = bobPage.getByRole("article").filter({ hasText: "資料です" });
    // 画像だけをプレビューし、スクリプトを含められるSVGとHTMLは表示しない
    for (const name of ["photo.png", "photo.jpg"]) {
      const image = message.getByRole("img", { name });
      await expect(image).toBeVisible();
      await expect
        .poll(() => image.evaluate((element) => (element as HTMLImageElement).naturalWidth))
        .toBe(480);
    }
    await expect(message.getByRole("img", { name: "drawing.svg" })).toHaveCount(0);
    await expect(message.getByRole("img", { name: "page.html" })).toHaveCount(0);
    await bobPage.screenshot({ path: "screenshots/03-files.png" });
  });

  await test.step("ダウンロード：4つとも、送ったものと同じ内容が保存される", async () => {
    for (const name of FILES) {
      const waiting = bobPage.waitForEvent("download");
      // SVGとHTMLは、警告を確認してから保存する
      if (WARNED.includes(name)) {
        await bobPage.getByRole("button", { name: `${name}をダウンロード` }).click();
        await bobPage.getByRole("button", { name: "ダウンロードする" }).click();
      } else {
        await bobPage.getByRole("link", { name: `${name}をダウンロード` }).click();
      }
      const download = await waiting;
      expect(download.suggestedFilename()).toBe(name);
      expect(readFileSync(await download.path())).toEqual(readFileSync(fixture(name)));
    }
    // URLを直接開いても、画面には表示されずダウンロードになる
    const saved = bobPage.waitForEvent("download");
    await bobPage.getByRole("button", { name: "page.htmlをダウンロード" }).click();
    await bobPage.getByRole("button", { name: "ダウンロードする" }).click();
    const response = await bobPage.request.get(`${(await saved).url()}?inline=1`);
    expect(response.headers()["content-disposition"]).toMatch(/^attachment;/);
    expect(response.headers()["content-type"]).toBe("application/octet-stream");
    expect(response.headers()["x-content-type-options"]).toBe("nosniff");
    expect(response.headers()["content-security-policy"]).toContain("sandbox");
  });

  await test.step("チャンネル招待：招待された人には、招待より後だけが見える", async () => {
    const channelUrl = alicePage.url();
    await carolPage.goto(channelUrl);
    await expect(carolPage.getByRole("alert")).toContainText("見る権限がありません");
    await alicePage.getByRole("button", { name: "招待" }).click();
    const dialog = alicePage.getByRole("dialog");
    await dialog.getByLabel("相手を検索").fill("放射線部");
    await dialog.getByRole("checkbox", { name: carol.name }).check();
    await dialog.getByRole("button", { name: "招待する" }).click();
    await expect(dialog).toBeHidden();

    await carolPage.goto("/");
    await carolPage.getByRole("link", { name: /病棟と薬剤部/ }).click();
    await expect(
      carolPage.getByText(`${alice.name}さんが${carol.name}さんを招待しました`),
    ).toBeVisible();
    await expect(carolPage.getByText("おはようございます")).toHaveCount(0);
    await expect(carolPage.getByText("資料です")).toHaveCount(0);
    await send(alicePage, "千葉さんも確認をお願いします");
    await expect(carolPage.getByText("千葉さんも確認をお願いします")).toBeVisible();
    await alicePage.screenshot({ path: "screenshots/04-invited.png" });
  });

  await test.step("チャンネル退出：退出後は見られない", async () => {
    await bobPage.getByRole("button", { name: "退出" }).click();
    await bobPage.getByRole("button", { name: "退出する" }).click();
    await expect(bobPage.getByText("参加しているチャンネルはありません")).toBeVisible();
    await expect(alicePage.getByText(`${bob.name}さんが退出しました`)).toBeVisible();
    await bobPage.goto(alicePage.url());
    await expect(bobPage.getByRole("alert")).toContainText("見る権限がありません");
  });

  await test.step("ユーザ停止：開いている画面が閉じ、ログインもできなくなる", async () => {
    await adminPage.goto("/admin/users");
    await adminPage
      .getByRole("button", { name: `${carol.name}（${carol.loginId}）を管理` })
      .click();
    await adminPage.getByRole("button", { name: "利用を停止" }).click();
    await adminPage.getByRole("button", { name: "利用を停止" }).click();
    await expect(adminPage.getByText("利用を停止しました")).toBeVisible();
    await expect(adminPage.getByRole("button", { name: "全端末からログアウト" })).toBeDisabled();
    await expect(adminPage.getByRole("button", { name: "全チャンネルから退出" })).toBeDisabled();
    await adminPage.screenshot({ path: "screenshots/05-suspended.png" });
    await expect(alicePage.getByText(`${carol.name}さんが退出しました`)).toBeVisible();

    await expect(carolPage).toHaveURL(/\/login$/);
    await expect(carolPage.getByRole("button", { name: "ログイン", exact: true })).toBeVisible();
    await fillLogin(carolPage, carol.loginId, carol.password);
    await expect(carolPage.getByRole("alert")).toContainText("一時的にログインできない状態です");
  });

  await test.step("ログアウトして、もう一度ログインする", async () => {
    await bobPage.goto("/");
    await bobPage.getByRole("button", { name: "ログアウト" }).click();
    await expect(bobPage).toHaveURL(/\/login$/);
    await login(bobPage, bob);
  });

  expect(problems.flat()).toEqual([]);
  await saveState("admin", adminPage.context(), admin);
  await saveState("alice", alicePage.context(), alice);
  await saveState("bob", bobPage.context(), bob);
  saveTokens(spareTokens);
});
