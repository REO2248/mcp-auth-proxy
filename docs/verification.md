# 実機検証チェックリスト

自動テストでは確認できない項目です。各項目には、検証日、確認したもの（クライアント名と画面の版、Cloudflare のプラン）、結果（pass / fail / not tested）を記録してください。**スクリーンショットやログに token・code・上流の資格情報を残さないこと。**

## 0. 準備

- [ ] 管理下のテスト用上流 MCP サーバーを用意する。固定ヘッダーで保護し、テスト専用の資格情報を使う。2025 系と 2026-07-28 系の両方が望ましい。
- [ ] 新しい Cloudflare アカウント、またはテスト用の Worker 名にデプロイし、`/healthz` が `ok` を返すことを確認する。

## 1. デプロイ

- [ ] **Deploy to Cloudflare ボタン（Free プラン）**: 公開リポジトリから新規に作成する。
  - Worker と SQLite DO が自動で作られること。
  - `TOKEN_KEY` と `ADMIN_SECRET` の入力欄に説明文が表示されること。
  - Secrets を設定する前は `/healthz` が 503 を返し、設定後は 200 を返すこと。
- [ ] **CLI**: `npx wrangler deploy` を実行した後に `wrangler secret put` を2回実行する手順で、同じ結果になること。
- [ ] **Rate Limiting binding**: README の手順で `ratelimits` を追加した構成が、Free プランでデプロイできるか。できない場合は README に「Free では不可」と記録する。
- [ ] 実際の Free プランで、1回の MCP 呼び出しの CPU 時間が上限（10 ms）に収まっていることをダッシュボードで確認する。

## 2. クライアント（各クライアントで `/mcp` と `/mcp/<label>` の両方を試す）

| 確認項目 | ChatGPT | Gemini App | Claude Web |
|---|---|---|---|
| カスタム MCP URL の登録 | | | |
| 使われた登録方式（CIMD / DCR / 手動） | | | |
| DCR の場合の `token_endpoint_auth_method` | | | |
| 認可要求に `resource` が含まれるか | | | |
| PRM の `authorization_servers` に従うか（ラベル付き URL が動くか） | | | |
| callback URL と RFC 9207 `iss` の処理 | | | |
| 認可画面 → callback → tools/list | | | |
| tools/call（JSON と SSE） | | | |
| 15 分後の refresh（rotation で失敗しないか） | | | |
| refresh の同時実行や再試行で再認可を求められるか | | | |
| 接続を削除したときに revoke が呼ばれるか | | | |
| 再認可（同じ URL で上流を変えた場合） | | | |
| MCP リクエストに `Origin` ヘッダーが付くか | | | |

- **ChatGPT**: CIMD（`https://chatgpt.com/oauth/client.json`）で、token endpoint の認証に `none` を使うか。
- **Gemini**: rotation する refresh で接続が切れないか。切れる場合、Gemini の DCR 登録が confidential client なら、`ROTATE_CONFIDENTIAL_REFRESH=false` の採用を検討する（SPEC §8）。public client なら仕様上は変更できないので、記録して判断を仰ぐ。
- **Claude Web**: CIMD の client_id URL を記録する。

## 3. Cloudflare Access（任意機能）

- [ ] `AUTH_MODE=access` にし、Access の self-hosted アプリケーションを `<worker>.workers.dev/authorize` のパスで作成する。workers.dev でパス単位の保護ができるかどうかを記録する。できなければ独自ドメインで確認する。
- [ ] `/authorize/...` に Access のログインが出ること。`/token/...`・`/register/...`・`/.well-known/...`・`/mcp...` には出ないこと。
- [ ] Access を通らない経路（別の hostname、preview）で認可フォームを POST しても 403 になること。

## 4. ネットワーク境界（管理下の宛先だけで行う）

- [ ] 自分が管理するドメインに、`127.0.0.1`、`10.0.0.1`、`169.254.169.254`、`::1` を指す A / AAAA レコードを作る。それを上流に指定し、Worker の fetch が到達しないこと（エラーになること）を確認する。
- [ ] 同じ zone の、Access / WAF で保護されたホストを上流にしたとき、保護を迂回しないこと（`global_fetch_strictly_public`）。
- [ ] 上流が 302 を返したとき、redirect 先に通信が発生しないこと（redirect 先のアクセスログで確認する）。

## 5. ストリーミングとサイズ

- [ ] 上流が gzip / br で返した JSON と SSE が、正しく解凍されて届くこと。
- [ ] クライアントが SSE を切断したとき、上流側の接続も閉じること。
- [ ] 15 分を超える SSE が期限で終了し、クライアントが再接続またはエラー処理をすること。
- [ ] 長い state と長い redirect URI でも、callback URL が各クライアントで受理されること。
