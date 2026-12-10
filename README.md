# ALTCHA proof-of-work item plug-in for Oracle APEX

[Magyar változat](README.hu.md)

A page item plug-in that protects forms such as login, sign-up and contact pages from automated submissions without a third-party CAPTCHA service. The browser solves a small SHA-256 puzzle that the database issued and signed. On submit, the item's validation checks four things: the proof of work, the HMAC signature, the expiry and single use.

![Login page with the verification item](docs/login-demo.png)

- **No external service:** no cookies, no tracking and no image puzzles. Nothing leaves your APEX instance.
- **No extra grants:** the cryptography uses `STANDARD_HASH` and `UTL_RAW`, so the parsing schema needs no `DBMS_CRYPTO` grant.
- **Accessible:** the widget is a keyboard-operable checkbox with a live status text. By default it solves the puzzle on page load, so most users only see "Verified".
- **Translatable:** all texts are application text messages; Hungarian is included.
- **Payload format:** the item value uses the [ALTCHA](https://altcha.org) v1 payload format (base64 JSON). The browser code is a small standalone implementation, not the ALTCHA widget. This project is not affiliated with ALTCHA.

## How it works

1. **Issue:** on page load the widget calls the plug-in's AJAX callback. The database picks a random number `n ≤ max`, a salt with an expiry (`…?expires=<unix time>`), `challenge = SHA-256(salt ‖ n)` and `signature = HMAC-SHA256(challenge, secret)`. It sends everything except `n`.
2. **Solve:** the browser tries `0, 1, 2, …` until `SHA-256(salt ‖ i) = challenge`. The search runs in a Web Worker; if the page's Content Security Policy forbids `blob:` workers, it runs on the main thread in short slices instead.
3. **Verify:** the result is stored in the item. The validation callback recomputes the hash and the signature, checks the expiry and, with replay protection on, records the signature in `ALTCHA_USED`. A second submission of the same solution is then refused.

A failed validation never re-renders the old value, and after every submit the widget fetches a fresh challenge. Submits without a page reload, where APEX shows errors inline, are covered too.

## Requirements

- **Oracle APEX:** 24.2 or later (tested on 26.2).
- **Oracle Database:** 19c or later (tested on 23ai Free).

## Installation

1. **Import the plug-in:** in the application, go to Shared Components > Plug-ins > Import and select [`plugin/item_type_plugin_dev_armands_altcha.sql`](plugin/item_type_plugin_dev_armands_altcha.sql).
   **APEXlang source:** if the application is kept as an APEXlang split export (APEX 26.2), copy [`plugin/apexlang/altchaProofOfWork/`](plugin/apexlang/altchaProofOfWork) to `shared-components/plugins/item/` instead. Then add the component setting to `shared-components/component-settings.apx`:

   ```
   componentSetting (
       type: item
       name: plugin/altchaProofOfWork
       settings {
           hmacSecretPlSqlExpression: my_secrets_pkg.get('ALTCHA')
       }
   )
   ```

   The page item is then `type: plugin/altchaProofOfWork`.
2. **Create the replay table:** run [`install/altcha_used.sql`](install/altcha_used.sql) in the parsing schema. This is recommended; the file also contains a daily purge job you can enable.
3. **Set the secret:** under Shared Components > Component Settings > ALTCHA Proof-of-Work, enter a **PL/SQL expression** that returns the HMAC secret (at least 16 characters). Keep the secret itself out of the application export, for example:

   ```sql
   -- in the parsing schema
   create table app_secrets (name varchar2(30) primary key, value varchar2(200) not null);
   insert into app_secrets values ('ALTCHA', dbms_random.string('x', 40));
   create or replace function altcha_secret return varchar2 is
     l_value app_secrets.value%type;
   begin
     select value into l_value from app_secrets where name = 'ALTCHA';
     return l_value;
   end;
   /
   -- the component setting (a PL/SQL expression cannot contain a subquery)
   altcha_secret
   ```

4. **Add the item:** create a page item of type **ALTCHA Proof-of-Work** on the form, for example on the login page before the button.
5. **Hungarian texts (optional):** run `@install/messages_hu.sql <application id>`, then publish the translated application again.

## Attributes

| Scope | Attribute | Default | Meaning |
|---|---|---|---|
| Application | HMAC Secret (PL/SQL Expression) | – | Signs and verifies challenges. Changing it invalidates challenges in flight. |
| Item | Difficulty (Maximum Number) | 100000 | Upper bound of the search. The expected work is half of it; in Chromium on a laptop the default takes a few hundred milliseconds. Test on the slowest devices you support. |
| Item | Challenge Expiry | 600 s | How long a challenge stays valid. |
| Item | Solve on Page Load | Yes | When off, the user starts the work by clicking the box. |
| Item | Replay Protection | Yes | Accept each solution once (needs `ALTCHA_USED`). |

## Text messages

| Name | Default text |
|---|---|
| `DEV_ARMANDS_ALTCHA.IDLE` | I am not a robot |
| `DEV_ARMANDS_ALTCHA.WORKING` | Verifying… |
| `DEV_ARMANDS_ALTCHA.DONE` | Verified |
| `DEV_ARMANDS_ALTCHA.ERROR` | Verification failed. Click to try again. |
| `DEV_ARMANDS_ALTCHA.REQUIRED` | Please complete the verification. |
| `DEV_ARMANDS_ALTCHA.EXPIRED` | The verification expired. Please verify again. |
| `DEV_ARMANDS_ALTCHA.INVALID` | The verification failed. Please verify again. |

## Security notes

- **Limits of proof of work:** proof of work raises the cost of each submission; it does not tell humans from machines. A determined attacker with compute can still solve challenges. Combine it with rate limiting, such as APEX's built-in login throttling, for brute-force protection.
- **Server binding:** a challenge cannot be forged without the secret. A changed salt (for example, a later expiry) fails the hash check. A self-made challenge fails the signature check.
- **Replay protection:** without the replay table, a solution stays reusable until it expires. With replay protection on but the table missing, the validation rejects every submission with a message that names the missing table; it does not let them through.
- **Debug log:** the failure reason (`WORK`, `SIGNATURE`, `EXPIRED`, `REPLAYED`, …) is written to the APEX debug log. Users only see the generic message.

## Development

```
src/altcha_plugin.plsql   plug-in PL/SQL (render, ajax, validation callbacks)
src/altcha.js, altcha.css widget
scripts/build.py          generates the plug-in file and the test package
plugin/                   importable plug-in: SQL export and APEXlang folder (generated, committed)
tests/run_tests.sql       29 PL/SQL tests: hash and HMAC vectors, issue, solve, tampering, expiry, replay
tests/solver.test.mjs     Node tests for the browser solver
```

```
python3 scripts/build.py
node --test tests/solver.test.mjs
sql user/password@db @tests/run_tests.sql     # in a scratch schema; cleans up after itself
```

CI runs all three steps against Oracle Database 23ai Free. It also checks that the generated files are committed.

## Licence

MIT. See [LICENSE](LICENSE).
