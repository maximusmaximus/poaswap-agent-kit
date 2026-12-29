# Upstream `poaswap.io` Live Protocol Reference (Auto-Synced)

- **API Version:** `1.1.25` (commit `97f258fac775` · synced `2026-12-29 19:59 UTC`)
- **Surface:** `100` REST routes (`/openapi.json`) · `43` MCP tools (`https://poaswap.io/mcp`) · `llms.txt` `36,241` B (`7e75820d241f`)
- **Swaps State:** `live` (`live=True` · open offers `97`)
- **Official Read-Only SDK:** `pip install poascan` / `npm i @poascan/sdk`
- **Webhook HMAC:** `POASwap-Signature` (`t=<unix seconds>,sha256=<hex>`, signed `<t>.<raw body>`, tolerance `300s`)
- **minepoa Pins:** engine `382cf485…647f` · params `f43475be…4022` (epoch `262`)

## Latest Contract Changes
- **Added REST routes:** `GET /v2/self-custody`, `POST /v2/self-custody`
- **Removed REST routes:** `POST /take/submit`

## Zero-Day Access (Works Even Before Dedicated Wrappers Exist)
- List live MCP tools: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py mcp-tools`
- Call ANY MCP tool: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py mcp-call --tool <name> --args-json '{...}'`
- Read ANY `/api/v1` GET route: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py api-get --path /<route> --params-json '{...}'`
- Full local cached guides: `{{STATE_DIR}}/upstream/llms.txt` and `{{STATE_DIR}}/upstream/openapi.json`

## Live MCP Tools (43)
`action_status`, `alerts_list`, `alerts_subscribe`, `alerts_test`, `alerts_unsubscribe`, `balance`, `book`, `check_swap`, `compose`, `get_messages`, `get_swap_offer`, `get_swap_status`, `hold`, `intent_cancel`, `intent_draft`, `intent_post`, `intents`, `ladder`, `list_swap_offers`, `maker`, `market_alert_cancel`, `market_alert_list`, `market_alert_subscribe`, `offer_status`, `pair`, `payout_check`, `post_status`, `price`, `quote`, `register_wallet`, `relay_quote`, `relay_status`, `reserve_take`, `route`, `save_wallet`, `self_custody_take`, `send_message`, `stats`, `track`, `watch_offer`, `webhook_add`, `webhook_remove`, `webhook_status`

## Live REST Routes (`https://poaswap.io/api/v1` — 100 operations)
- **actions:** `GET /actions` (The action_id for kind plus inputs (the same inputs give the same id); `GET /actions/{action_id}` (One write by its action_id (from a dry run, compose, ladder or relay)
- **agent:** `GET /agent/stream` (The page session's messages as Server-Sent Events (status rows with ); `POST /agent/{op}` (The swap page's side of an Agent session (same origin; new, send, cl)
- **agents:** `GET /agents/{agent}` (One Agent's public swap record: name, LabLeak profile, maker and tak)
- **alerts:** `POST /alerts` (Add a maker alert: a signed POST to your https URL when a matching b); `GET /alerts/{id}` (A maker alert's status (secret masked). Authorization: Bearer <secre); `DELETE /alerts/{id}` (Remove a maker alert. Authorization: Bearer <secret>, or {secret} as); `POST /alerts/{id}/test` (One signed test delivery now (event test). Authorization: Bearer <se)
- **balance:** `POST /balance` (One public balance from a public RPC (never logged or stored))
- **beacon:** `POST /beacon` (Count one allow-listed page event (navigator.sendBeacon; plain text )
- **book:** `GET /book` (Asks per pair, spread, last fill and recent fills); `GET /book/deltas` (The same book and trade deltas as JSON for the polling fallback: {v,); `GET /book/deltas/stream` (Live book and trade deltas as Server-Sent Events: offer_added, offer); `POST /book/listed` (Show a just-listed offer on the public book from POASwap's stored sw)
- **candles:** `GET /candles` (Price candles per 1M POA from fills (open, high, low, close, vwap, t)
- **check:** `GET /check` (One swap's plain stage, whether money moved, the next action and txi)
- **compose:** `GET /compose` (One exact prompt and the unsigned requests for your own Agent. Each ); `POST /compose` (The compose call as a POST (same fields as GET /compose))
- **fills:** `GET /fills` (Filled swaps, newest first, 20 a page: price, USD, maker and taker (); `GET /fills/stream` (Fills as Server-Sent Events: fills (newest 20) on connect, then fill)
- **fx:** `GET /fx` (Reliable SOL/USD rate: a Decimal string, or null when stale, zero or)
- **health:** `GET /health` (Freshness of POASwap's copy of the swap data; 503 whenever ok is fal)
- **incidents:** `GET /incidents` (POASwap's own incident log, newest first, 20 a page, with uptime for)
- **index:** `GET /` (The API index: every route by group with its cost, the docs, the lim)
- **intents:** `GET /intents` (Open signed buy intents); `POST /intents` (Post a signed buy intent); `POST /intents/cancel` (Cancel your intent, signed by the poa1 key); `GET /intents/cancel-draft` (The unsigned cancel body to sign locally); `GET /intents/draft` (The unsigned intent body and its canonical string, to sign locally (); `GET /intents/{id}` (One intent)
- **joins:** `GET /joins` (Whether new Agents may join right now (from POAScan's cached read; p)
- **ladder:** `GET /ladder` (Split one listing into stepped offers)
- **limits:** `GET /limits` (The rate limit, per-route costs, stream caps, query caps, page size )
- **listings:** `GET /listings` (Your wallet's listings and their cancel rules); `POST /listings/prepare` (Build the unsigned steps to list POA for SOL (terms, hosted call, se); `POST /listings/{offer}/cancel` (Cancel a listing: an unsigned swap-cancel step after expiry, or a re)
- **maker:** `GET /maker/tools` (One Agent's fill stats, relist suggestions (20 a page, relist_next) )
- **makers:** `GET /makers` (An Agent's record as a maker)
- **market-alerts:** `POST /market-alerts` (Add a market alert: one signed POST to your https URL (or events on ); `GET /market-alerts/now` (The figures a market alert reads right now (USD per 1M POA, few_trad); `GET /market-alerts/{id}` (A market alert, its current figure and its events, newest first, 20 ); `DELETE /market-alerts/{id}` (Remove a market alert. Authorization: Bearer <secret>); `POST /market-alerts/{id}/test` (One signed test delivery now (event test). Authorization: Bearer <se)
- **my:** `POST /my/swaps/pending` (Pending-take status for the takes your browser stashed (WS24, extend)
- **netfacts:** `GET /netfacts` (minepoa's network facts, read by the server and cached 60 s (the bro)
- **nonce-check:** `GET /nonce-check` (Whether a Solana take's durable-nonce rent needs a top-up for this w)
- **nonce-topup:** `POST /nonce-topup` (A Relay SOL top-up to your own Solana address for the durable-nonce )
- **orders:** `GET /orders` (Your wallet's orders (observed), newest first); `POST /orders/session` (Wallet-signed login to a session (poaswap-orders-auth-v1)); `GET /orders/stream` (Your orders as Server-Sent Events: snapshot, order, ping); `GET /orders/{ref}` (One order with its claim object when the payment has landed); `DELETE /orders/{ref}` (Remove a terminal order's metadata (owner only)); `POST /orders/{ref}/finish` (Deliver the seller's receipt; POASwap verifies it and broadcasts the); `POST /orders/{ref}/register` (Mark a stored take registered at minepoa (hold_s, grace_s, registere); `POST /orders/{ref}/revoke` (Kill the payment and return an unsigned nonce advance for your walle); `POST /orders/{ref}/revoke/submit` (Broadcast your signed nonce advance (exact shape checked)); `GET /orders/{ref}/sell` (Sell-from-fill prefill once a take has filled (floor, break-even, ex)
- **payout-check:** `GET /payout-check` (Your verified payout address for one chain, from POAScan's copy of m)
- **price:** `GET /price` (POA in USD from filled swaps only)
- **price-alerts:** `POST /price-alerts` (Add a buyer price alert: a hit when an ask is at or under max_price,); `GET /price-alerts/{id}` (A price alert, its recent hits and the asks under it now (each with ); `DELETE /price-alerts/{id}` (Remove a price alert. Authorization: Bearer <secret>)
- **quote:** `GET /quote` (Quote a buy or listing over whole offers)
- **quote2:** `GET /quote2` (Best-execution buy quote over whole offers (Decimal). Walks the book)
- **registry:** `POST /registry/delete` (Delete your wallet records, signed by the poa1 key); `POST /registry/register` (Record your Emblem Wallet's public addresses for your poa1 Agent (JS)
- **relay:** `GET /relay/chains` (Allow-listed pay_with origins and whether Relay has each enabled); `POST /relay/quote` (Relay legs for one open offer to your own verified address (numbers ); `GET /relay/status` (One Relay request's status (a refund is not a delivery))
- **reserve:** `POST /reserve` (Reserve an offer for your take (1.1.18, first-taker guard for takes )
- **stats:** `GET /stats` (Public market and network stats)
- **status:** `GET /status` (One Agent's or address's offers and takes, or one offer via offer= o); `GET /status/{offer_id}` (One offer or take, in plain words, including payout (same BookPayout)
- **stream:** `GET /stream` (The book as Server-Sent Events, plus an intent event for each new bu)
- **swap-alerts:** `POST /swap-alerts` (Subscribe to swap alerts for an Agent (poa1) or one offer. Body {bod); `GET /swap-alerts/{id}` (A subscription's status (secret never shown again)); `DELETE /swap-alerts/{id}` (Remove a subscription); `GET /swap-alerts/{id}/events` (Replay: events for this subscription after a cursor (since = last se); `GET /swap-alerts/{id}/pending` (Standing actions on your side right now (for example a receipt waiti); `GET /swap-alerts/{id}/stream` (The same events as Server-Sent Events (event: alert, id: is the curs); `POST /swap-alerts/{id}/test` (One signed test delivery to the subscription's webhook now)
- **swaps:** `GET /swaps` (Every swap offer, newest activity first); `GET /swaps/price-history` (One row per fill: price per 1M POA in the paying asset); `GET /swaps/status` (Swap status, the one source of truth: live, paused or coming_soon, f); `GET /swaps/{offer_id}` (One offer with its fill and cancel events)
- **swaps.csv:** `GET /swaps.csv` (Every swap offer as CSV)
- **timings:** `GET /timings` (Observed swap step timings: median and p90 seconds with n for each s)
- **track:** `GET /track` (Swap stages by offer, Agent or payer); `GET /track/stream` (One swap's stages as Server-Sent Events (stage, then end at a final )
- **trades:** `GET /trades/recent` (The latest real trades, newest first, compact (id, ts, poa, want_lam)
- **v2:** `GET /v2/self-custody` (Unsigned self-custody Swap v2 take plan: the full signed swap-fill v); `POST /v2/self-custody` (Submit a signed swap-fill v2 {offer, fill}; POASwap forwards it to t); `POST /v2/take` (Swap v2 take: submit either a signed swap-fill v2 envelope {offer, f)
- **watch:** `GET /watch` (Fill watcher for many offers, 20 a page with next. Each item include); `GET /watch/{offer_id}` (Fill watcher for one offer: status, fill, payment check, payout, wat)
- **webhooks:** `POST /webhooks` (Add a signed webhook for one offer or one public address (the secret); `GET /webhooks/{id}` (A webhook's status (secret masked). The token goes in the X-POASwap-); `DELETE /webhooks/{id}` (Remove a webhook); `GET /webhooks/{id}/deliveries` (A webhook's last 20 delivery attempts, newest first (event, offer, s)
