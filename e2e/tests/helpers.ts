import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";

const STATE_DIR = path.resolve("test-results-state");
const PERIOD = 30;

export interface Account {
  loginId: string;
  name: string;
  password: string;
  /** 二要素認証の登録画面に表示された、手入力用のキー */
  secret: string;
  lastStep: number;
}

/** 固定のパスワードを書かないよう、実行のたびに作る。 */
export const newPassword = () => `Aa1-${randomBytes(12).toString("base64url")}`;

/** 認証アプリと同じ計算（RFC 6238）。サーバ側に、確認を省く仕組みはない。 */
function totp(secret: string, step: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hash = createHmac("sha1", key).update(counter).digest();
  const offset = (hash.at(-1) ?? 0) & 0xf;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** 使用済みのコードは拒否されるため、まだ使っていない時間枠のコードを返す。 */
export async function nextCode(account: Account): Promise<string> {
  const current = () => Math.floor(Date.now() / 1000 / PERIOD);
  const step = Math.max(current(), account.lastStep + 1);
  while (step > current() + 1) await new Promise((done) => setTimeout(done, 500));
  account.lastStep = step;
  return totp(account.secret, step);
}

export async function fillLogin(page: Page, loginId: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("職員番号").fill(loginId);
  await page.getByLabel("パスワード").fill(password);
  await page.getByRole("button", { name: "ログイン", exact: true }).click();
}

export async function enroll(page: Page, account: Account) {
  await expect(page.getByRole("heading", { name: "二要素認証の登録" })).toBeVisible();
  account.secret = await page.getByLabel("手入力用のキー").innerText();
  await page.getByLabel("6桁のコード").fill(await nextCode(account));
  await page.getByRole("button", { name: "登録して始める" }).click();
  await expect(page.getByRole("navigation", { name: "チャンネル一覧" })).toBeVisible();
}

export async function login(page: Page, account: Account) {
  await fillLogin(page, account.loginId, account.password);
  await page.getByLabel("6桁のコード").fill(await nextCode(account));
  await page.getByRole("button", { name: "確認" }).click();
  await expect(page.getByRole("navigation", { name: "チャンネル一覧" })).toBeVisible();
}

export async function openAccount(page: Page) {
  await page.getByRole("button", { name: "アカウント" }).click();
}

export async function issueTokens(admin: Page, account: Account, count: number): Promise<string[]> {
  await admin.goto("/admin/tokens");
  await admin.getByLabel("発行数（500まで）").fill(String(count));
  await admin.getByLabel("あなたの6桁のコード").fill(await nextCode(account));
  await admin.getByRole("button", { name: "発行する" }).click();
  const list = admin.getByRole("list", { name: "発行したトークン" });
  await expect(list.getByRole("listitem")).toHaveCount(count);
  const tokens = await list.getByRole("listitem").allInnerTexts();
  await admin.getByRole("button", { name: "閉じる" }).click();
  return tokens;
}

export async function register(page: Page, token: string, account: Account, department: string) {
  await page.goto("/login");
  await page.getByRole("link", { name: "新規登録はコチラ" }).click();
  await page.getByLabel("登録用トークン").fill(token);
  await page.getByLabel("職員番号").fill(account.loginId);
  await page.getByLabel("氏名").fill(account.name);
  await page.getByLabel("所属").fill(department);
  await page.getByLabel("パスワード", { exact: true }).fill(account.password);
  await page.getByLabel("パスワード（確認）").fill(account.password);
  await page.getByRole("button", { name: "申請する" }).click();
  await expect(page.getByRole("heading", { name: "申請を受け付けました" })).toBeVisible();
}

export async function approve(admin: Page, accounts: Account[]) {
  await admin.goto("/admin/applications");
  for (const account of accounts) {
    await admin.getByLabel(`${account.name}（${account.loginId}）を選択`).check();
  }
  await admin.getByRole("button", { name: `承認（${accounts.length}件）` }).click();
  const targets = admin.getByRole("dialog").getByRole("list", { name: "対象者" });
  for (const account of accounts) {
    const target = targets.getByRole("listitem").filter({ hasText: account.loginId });
    await expect(target).toContainText(account.name);
  }
  await admin.getByRole("button", { name: "承認する" }).click();
  await expect(admin.getByRole("dialog")).toBeHidden();
}

export const newAccount = (loginId: string, name: string): Account => ({
  loginId,
  name,
  password: newPassword(),
  secret: "",
  lastStep: 0,
});

/** 画面のエラー、CSP違反、意図しないスクリプトの実行を集める。 */
export function watch(page: Page): string[] {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(`pageerror: ${error.message}`));
  page.on("dialog", (dialog) => {
    problems.push(`dialog: ${dialog.message()}`);
    void dialog.dismiss();
  });
  page.on("console", (message) => {
    // 401などの応答はブラウザが自動でエラーとして出力するため、除く
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) {
      problems.push(`console: ${message.text()}`);
    }
  });
  return problems;
}

export async function newPage(browser: Browser): Promise<Page> {
  const context = await browser.newContext();
  return context.newPage();
}

/** ログイン済みの状態を保存し、別のテストで使い回す。 */
export async function saveState(name: string, context: BrowserContext, account: Account) {
  mkdirSync(STATE_DIR, { recursive: true });
  await context.storageState({ path: statePath(name) });
  writeFileSync(path.join(STATE_DIR, `${name}.account.json`), JSON.stringify(account));
}

export const statePath = (name: string) => path.join(STATE_DIR, `${name}.json`);

export const loadAccount = (name: string): Account =>
  JSON.parse(readFileSync(path.join(STATE_DIR, `${name}.account.json`), "utf8")) as Account;

/** 並行するテストが管理者の同じコードを使わないよう、トークンは先に発行しておく。 */
export const saveTokens = (tokens: string[]) =>
  writeFileSync(path.join(STATE_DIR, "tokens.json"), JSON.stringify(tokens));

export const loadTokens = (): string[] =>
  JSON.parse(readFileSync(path.join(STATE_DIR, "tokens.json"), "utf8")) as string[];

export async function createChannel(page: Page, name: string, people: string[]) {
  await page.goto("/");
  await page.getByRole("button", { name: "新規作成" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("チャンネル名（任意）").fill(name);
  for (const person of people) {
    await dialog.getByLabel("相手を検索").fill(person);
    await dialog.getByRole("checkbox", { name: person }).check();
  }
  await dialog.getByRole("button", { name: "作成する" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name: "参加者" })).toBeVisible();
}

export async function send(page: Page, text: string) {
  await page.getByRole("textbox", { name: "メッセージ" }).fill(text);
  await page.getByRole("button", { name: "送信" }).click();
  await expect(page.getByRole("article").filter({ hasText: text })).toBeVisible();
}
